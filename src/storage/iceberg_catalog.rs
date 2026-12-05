//! Live Bidirectional Apache Iceberg v2 REST Catalog & Zero-Copy External Parquet/Iceberg Federation.
//!
//! Pillar 9 of TrajectDB v1.4.0:
//! - **Part 1 (`IcebergRestCatalog`)**: Persistent, thread-safe, spec-compliant Apache Iceberg v2
//!   REST Catalog (`GET /v1/config`, namespaces CRUD, tables CRUD, atomic optimistic-concurrency
//!   `commit_table_snapshot` enforcing `assert-ref-snapshot-id`, live `register_exported_table`,
//!   and fail-closed tenant namespace ACL `namespace_allowed`).
//! - **Part 2 (`ExternalTableRegistry` + Zero-Copy Readers)**: Fail-closed location validator
//!   (`validate_external_location`), persistent external table registry (`external_tables.json`),
//!   official Apache Parquet Arrow reader with `ProjectionMask::roots` zero-copy columnar pushdown
//!   and zip-bomb memory/row guardrails, and a zero-crate pure-Rust binary Apache Avro OCF 1.11.1
//!   reader powering zero-copy Apache Iceberg v2 table federation across local storage and attached
//!   `ObjectStore` backends.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use arrow_array::{
    Array, BinaryArray, BinaryViewArray, BooleanArray, Date32Array, Date64Array, Decimal128Array,
    FixedSizeBinaryArray, FixedSizeListArray, Float16Array, Float32Array, Float64Array, Int16Array,
    Int32Array, Int64Array, Int8Array, LargeBinaryArray, LargeListArray, LargeStringArray,
    ListArray, RecordBatch, StringArray, StringViewArray, StructArray, Time32MillisecondArray,
    Time32SecondArray, Time64MicrosecondArray, Time64NanosecondArray, TimestampMicrosecondArray,
    TimestampMillisecondArray, TimestampNanosecondArray, TimestampSecondArray, UInt16Array,
    UInt32Array, UInt64Array, UInt8Array,
};
use arrow_schema::{DataType, TimeUnit};
use bytes::Bytes;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use parquet::arrow::ProjectionMask;
use parquet::file::reader::ChunkReader;

use crate::codec::base64::base64_encode;
use crate::codec::json::{self, JsonValue};
use crate::codec::varint::decode_i64;
use crate::crypto::blake3;
use crate::error::{DbError, Result};
use crate::model::ids::now_unix_nanos;
use crate::storage::custom_tables::is_reserved_table_name;
use crate::storage::iceberg::IcebergSnapshotReport;
use crate::storage::object_store::ObjectStore;

// =============================================================================
// Security & Resource Guardrail Constants
// =============================================================================

/// Canonical external table scan result: `(column_names, row_maps)`.
pub type ExternalRowSet = (Vec<String>, Vec<BTreeMap<String, JsonValue>>);

/// Maximum single external file size (256 MiB) before failing closed with `PayloadTooLarge`.
pub const MAX_EXTERNAL_FILE_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum total rows materialized from a single external Parquet/Iceberg scan (1,000,000 rows).
pub const MAX_EXTERNAL_ROWS: usize = 1_000_000;
/// Maximum cumulative decompressed cell bytes (256 MiB) preventing Parquet/Avro zip-bomb OOM.
pub const MAX_EXTERNAL_CELL_BYTES: usize = 256 * 1024 * 1024;
/// Maximum active Parquet data files traversed in a single Iceberg snapshot scan.
pub const MAX_ICEBERG_DATA_FILES: usize = 256;

const MAX_IDENT_LEN: usize = 128;
const MAX_AVRO_DEPTH: usize = 32;
const MAX_AVRO_HEADER_ENTRIES: usize = 4096;
const MAX_AVRO_RECORDS: usize = 1_000_000;
const MAX_AVRO_COLLECTION_ELEMS: usize = 1_000_000;
const PARQUET_READ_BATCH_ROWS: usize = 8192;

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

// =============================================================================
// Shared Validation & Atomic Filesystem Helpers
// =============================================================================

/// Strictly validate an Apache Iceberg namespace, table, or external table identifier:
/// non-empty, at most 128 characters, ASCII `[A-Za-z0-9_-]` only.
/// Rejects `..`, `/`, `\`, `%`, null bytes, whitespace, dots, and control characters.
pub fn validate_iceberg_ident(s: &str) -> Result<()> {
    if s.is_empty() || s.len() > MAX_IDENT_LEN {
        return Err(DbError::InvalidArgument(format!(
            "invalid Iceberg identifier '{}': must be 1..={MAX_IDENT_LEN} ASCII [A-Za-z0-9_-] chars",
            s.escape_debug()
        )));
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(DbError::InvalidArgument(format!(
            "invalid Iceberg identifier '{}': only ASCII [A-Za-z0-9_-] allowed",
            s.escape_debug()
        )));
    }
    Ok(())
}

fn reject_control_and_nul(s: &str, label: &str) -> Result<()> {
    if s.is_empty() {
        return Err(DbError::InvalidArgument(format!("{label} cannot be empty")));
    }
    if s.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(DbError::InvalidArgument(format!(
            "{label} contains forbidden null or control characters"
        )));
    }
    Ok(())
}

fn ensure_non_symlink_dir(dir: &Path) -> Result<()> {
    if let Ok(md) = fs::symlink_metadata(dir)
        && md.file_type().is_symlink()
    {
        return Err(DbError::InvalidArgument(format!(
            "refusing symlinked directory '{}'",
            dir.display()
        )));
    }
    fs::create_dir_all(dir).map_err(DbError::Io)?;
    if fs::symlink_metadata(dir)?.file_type().is_symlink() {
        return Err(DbError::InvalidArgument(format!(
            "refusing symlinked directory '{}'",
            dir.display()
        )));
    }
    Ok(())
}

/// Crash-safe atomic persistence: write temp file with `create_new`, `sync_all`, atomic `rename`,
/// and parent directory `sync_all`.
fn atomic_write_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    ensure_non_symlink_dir(parent)?;
    if let Ok(md) = fs::symlink_metadata(path)
        && md.file_type().is_symlink()
    {
        return Err(DbError::InvalidArgument(format!(
            "refusing to overwrite symlink '{}'",
            path.display()
        )));
    }
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("catalog");
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(
        ".{fname}.{}.{}.{}.tmp",
        std::process::id(),
        seq,
        now_unix_nanos()
    ));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(DbError::Io)?;
    if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(DbError::Io(e));
    }
    drop(f);
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(DbError::Io(e));
    }
    if let Ok(dir_file) = File::open(parent) {
        let _ = dir_file.sync_all();
    }
    Ok(())
}

#[cfg(unix)]
fn unix_o_nofollow() -> i32 {
    #[cfg(target_os = "macos")]
    {
        0x0100
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        0x8000
    }
    #[cfg(all(target_os = "linux", not(target_arch = "aarch64")))]
    {
        0x20000
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        0
    }
}

fn open_read_nofollow(path: &Path) -> Result<File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = unix_o_nofollow();
        if flags != 0 {
            opts.custom_flags(flags);
        }
    }
    let file = opts.open(path).map_err(DbError::Io)?;
    let meta = file.metadata().map_err(DbError::Io)?;
    if !meta.is_file() {
        return Err(DbError::InvalidArgument(format!(
            "external path '{}' is not a regular file",
            path.display()
        )));
    }
    Ok(file)
}

fn read_file_bounded_nofollow(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let f = open_read_nofollow(path)?;
    let file_len = f.metadata().map_err(DbError::Io)?.len();
    if file_len > max_bytes {
        return Err(DbError::PayloadTooLarge(format!(
            "external file '{}' size {file_len} bytes exceeds {max_bytes} byte limit",
            path.display()
        )));
    }
    let cap = usize::try_from(file_len).unwrap_or(0).min(16 * 1024 * 1024);
    let mut buf = Vec::with_capacity(cap);
    let mut limited = f.take(max_bytes.saturating_add(1));
    limited.read_to_end(&mut buf).map_err(DbError::Io)?;
    if (buf.len() as u64) > max_bytes {
        return Err(DbError::PayloadTooLarge(format!(
            "external file '{}' exceeded {max_bytes} byte read cap",
            path.display()
        )));
    }
    Ok(buf)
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

// =============================================================================
// Part 1: Live Bidirectional Apache Iceberg v2 REST Catalog
// =============================================================================

/// Apache Iceberg v2 schema field definition for `IcebergRestCatalog::create_table`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcebergFieldDef {
    pub id: i32,
    pub name: String,
    pub field_type: String,
    pub required: bool,
    pub doc: Option<String>,
}

impl IcebergFieldDef {
    pub fn new(
        id: i32,
        name: impl Into<String>,
        field_type: impl Into<String>,
        required: bool,
    ) -> Self {
        Self {
            id,
            name: name.into(),
            field_type: field_type.into(),
            required,
            doc: None,
        }
    }

    pub fn with_doc(mut self, doc: impl Into<String>) -> Self {
        self.doc = Some(doc.into());
        self
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("id".into(), JsonValue::Int(self.id as i64));
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert("required".into(), JsonValue::Bool(self.required));
        m.insert("type".into(), JsonValue::String(self.field_type.clone()));
        if let Some(ref d) = self.doc {
            m.insert("doc".into(), JsonValue::String(d.clone()));
        }
        JsonValue::Object(m)
    }
}

/// Snapshot commit payload for `IcebergRestCatalog::commit_table_snapshot`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcebergSnapshotCommit {
    pub snapshot_id: i64,
    pub manifest_list: String,
    pub schema_id: i32,
    pub timestamp_ms: Option<i64>,
    pub operation: String,
    pub summary: BTreeMap<String, String>,
    pub ref_name: Option<String>,
}

impl IcebergSnapshotCommit {
    pub fn append(snapshot_id: i64, manifest_list: impl Into<String>) -> Self {
        Self {
            snapshot_id,
            manifest_list: manifest_list.into(),
            schema_id: 0,
            timestamp_ms: None,
            operation: "append".into(),
            summary: BTreeMap::new(),
            ref_name: None,
        }
    }
}

#[derive(Debug, Clone)]
struct CatalogTableEntry {
    table_location: String,
    metadata_location: String,
    metadata: JsonValue,
}

impl CatalogTableEntry {
    fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "table_location".into(),
            JsonValue::String(self.table_location.clone()),
        );
        m.insert(
            "metadata_location".into(),
            JsonValue::String(self.metadata_location.clone()),
        );
        m.insert("metadata".into(), self.metadata.clone());
        JsonValue::Object(m)
    }

    fn from_json(v: &JsonValue) -> Result<Self> {
        let table_location = v
            .get("table_location")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("catalog table entry missing table_location".into()))?
            .to_string();
        let metadata_location = v
            .get("metadata_location")
            .and_then(|x| x.as_str())
            .ok_or_else(|| {
                DbError::Corruption("catalog table entry missing metadata_location".into())
            })?
            .to_string();
        let metadata = v
            .get("metadata")
            .cloned()
            .ok_or_else(|| DbError::Corruption("catalog table entry missing metadata".into()))?;
        Ok(Self {
            table_location,
            metadata_location,
            metadata,
        })
    }
}

#[derive(Debug, Clone, Default)]
struct CatalogNamespaceEntry {
    properties: BTreeMap<String, String>,
    tables: BTreeMap<String, CatalogTableEntry>,
}

impl CatalogNamespaceEntry {
    fn to_json(&self) -> JsonValue {
        let mut props = BTreeMap::new();
        for (k, v) in &self.properties {
            props.insert(k.clone(), JsonValue::String(v.clone()));
        }
        let mut tables = BTreeMap::new();
        for (name, entry) in &self.tables {
            tables.insert(name.clone(), entry.to_json());
        }
        let mut m = BTreeMap::new();
        m.insert("properties".into(), JsonValue::Object(props));
        m.insert("tables".into(), JsonValue::Object(tables));
        JsonValue::Object(m)
    }

    fn from_json(v: &JsonValue) -> Result<Self> {
        let mut properties = BTreeMap::new();
        if let Some(pm) = v.get("properties").and_then(|x| x.as_object()) {
            for (k, val) in pm {
                if let Some(s) = val.as_str() {
                    properties.insert(k.clone(), s.to_string());
                }
            }
        }
        let mut tables = BTreeMap::new();
        if let Some(tm) = v.get("tables").and_then(|x| x.as_object()) {
            for (name, entry_val) in tm {
                validate_iceberg_ident(name)?;
                tables.insert(name.clone(), CatalogTableEntry::from_json(entry_val)?);
            }
        }
        Ok(Self { properties, tables })
    }
}

#[derive(Debug, Clone, Default)]
struct CatalogState {
    namespaces: BTreeMap<String, CatalogNamespaceEntry>,
}

impl CatalogState {
    fn to_json(&self) -> JsonValue {
        let mut ns_map = BTreeMap::new();
        for (ns, entry) in &self.namespaces {
            ns_map.insert(ns.clone(), entry.to_json());
        }
        let mut root = BTreeMap::new();
        root.insert("version".into(), JsonValue::Int(1));
        root.insert("namespaces".into(), JsonValue::Object(ns_map));
        JsonValue::Object(root)
    }

    fn from_json(v: &JsonValue) -> Result<Self> {
        let mut namespaces = BTreeMap::new();
        if let Some(ns_obj) = v.get("namespaces").and_then(|x| x.as_object()) {
            for (ns, entry_val) in ns_obj {
                validate_iceberg_ident(ns)?;
                namespaces.insert(ns.clone(), CatalogNamespaceEntry::from_json(entry_val)?);
            }
        }
        Ok(Self { namespaces })
    }
}

fn iceberg_error(code: u16, err_type: &str, message: impl Into<String>) -> (u16, JsonValue) {
    let mut inner = BTreeMap::new();
    inner.insert("message".into(), JsonValue::String(message.into()));
    inner.insert("type".into(), JsonValue::String(err_type.into()));
    inner.insert("code".into(), JsonValue::Int(code as i64));
    let mut outer = BTreeMap::new();
    outer.insert("error".into(), JsonValue::Object(inner));
    (code, JsonValue::Object(outer))
}

fn string_map_to_json(props: &BTreeMap<String, String>) -> JsonValue {
    let mut m = BTreeMap::new();
    for (k, v) in props {
        m.insert(k.clone(), JsonValue::String(v.clone()));
    }
    JsonValue::Object(m)
}

fn load_table_result_json(metadata_location: &str, metadata: &JsonValue) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert(
        "metadata-location".into(),
        JsonValue::String(metadata_location.to_string()),
    );
    m.insert("metadata".into(), metadata.clone());
    m.insert("config".into(), JsonValue::Object(BTreeMap::new()));
    JsonValue::Object(m)
}

fn commit_table_result_json(metadata_location: &str, metadata: &JsonValue) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert(
        "metadata-location".into(),
        JsonValue::String(metadata_location.to_string()),
    );
    m.insert("metadata".into(), metadata.clone());
    JsonValue::Object(m)
}

fn extract_current_snapshot_id(metadata: &JsonValue, ref_name: &str) -> Option<i64> {
    if ref_name == "main"
        && let Some(id) = metadata
            .get("current-snapshot-id")
            .and_then(|v| v.as_i64())
            .filter(|&id| id >= 0)
    {
        return Some(id);
    }
    metadata
        .get("refs")
        .and_then(|r| r.get(ref_name))
        .and_then(|entry| entry.get("snapshot-id"))
        .and_then(|v| v.as_i64())
        .filter(|&id| id >= 0)
}

fn validate_catalog_location_uri(loc: &str) -> Result<()> {
    reject_control_and_nul(loc, "table location")?;
    if loc.contains("..") {
        return Err(DbError::InvalidArgument(
            "table location cannot contain '..' traversal".into(),
        ));
    }
    if let Some((scheme, rest)) = loc.split_once("://") {
        let lower = scheme.to_ascii_lowercase();
        if !matches!(lower.as_str(), "file" | "s3" | "gs") {
            return Err(DbError::InvalidArgument(format!(
                "unsupported table location scheme '{scheme}://'"
            )));
        }
        if rest.is_empty() {
            return Err(DbError::InvalidArgument(
                "table location URI path cannot be empty".into(),
            ));
        }
        if lower == "file" && !rest.starts_with('/') {
            return Err(DbError::InvalidArgument(
                "file:// table location must be an absolute path (file:///...)".into(),
            ));
        }
    }
    Ok(())
}

/// Persistent, thread-safe, spec-compliant **Apache Iceberg v2 REST Catalog**.
///
/// Stores catalog state atomically in `<catalog_dir>/catalog_state.json` and writes
/// spec-compliant `v{seq}.metadata.json` + `version-hint.text` files for every table
/// creation and snapshot commit.
pub struct IcebergRestCatalog {
    catalog_dir: PathBuf,
    state_path: PathBuf,
    warehouse_uri: String,
    state: RwLock<CatalogState>,
}

impl IcebergRestCatalog {
    /// Open or initialize an `IcebergRestCatalog` rooted at `catalog_dir`.
    pub fn open(catalog_dir: impl AsRef<Path>, warehouse_uri: impl Into<String>) -> Result<Self> {
        let dir = catalog_dir.as_ref().to_path_buf();
        ensure_non_symlink_dir(&dir)?;
        let warehouse_uri = warehouse_uri.into();
        if !warehouse_uri.is_empty() {
            reject_control_and_nul(&warehouse_uri, "warehouse_uri")?;
        }
        let state_path = dir.join("catalog_state.json");
        let loaded = if state_path.exists() {
            let raw = read_file_bounded_nofollow(&state_path, MAX_EXTERNAL_FILE_BYTES)?;
            let text = std::str::from_utf8(&raw)
                .map_err(|e| DbError::Corruption(format!("catalog_state.json UTF-8 error: {e}")))?;
            let parsed = json::parse(text)?;
            CatalogState::from_json(&parsed)?
        } else {
            CatalogState::default()
        };
        Ok(Self {
            catalog_dir: dir,
            state_path,
            warehouse_uri,
            state: RwLock::new(loaded),
        })
    }

    /// Return the catalog root directory on disk.
    pub fn catalog_dir(&self) -> &Path {
        &self.catalog_dir
    }

    /// Fail-closed tenant namespace ACL:
    /// - Admins (`is_admin == true`) may access any namespace.
    /// - Non-admin principals may ONLY access namespaces matching their `tenant_scopes`
    ///   (wildcard `"*"` or case-insensitive exact match on `namespace`).
    pub fn namespace_allowed(namespace: &str, is_admin: bool, tenant_scopes: &[String]) -> bool {
        if is_admin {
            return true;
        }
        if namespace.is_empty() {
            return false;
        }
        tenant_scopes.iter().any(|t| {
            if t == "*" || t.eq_ignore_ascii_case(namespace) {
                return true;
            }
            if let Some(rls_body) = t.strip_prefix("rls:") {
                for pred in rls_body.split('&') {
                    if let Some((col, val)) = pred.split_once('=')
                        && matches!(
                            col.trim(),
                            "project_id" | "tenant_id" | "org_id" | "workspace_id"
                        )
                        && !val.is_empty()
                        && val.eq_ignore_ascii_case(namespace)
                    {
                        return true;
                    }
                }
            }
            false
        })
    }

    fn persist_state(&self, state: &CatalogState) -> Result<()> {
        let serialized = state.to_json().to_canonical_string();
        atomic_write_file(&self.state_path, serialized.as_bytes())
    }

    fn table_metadata_dir(&self, namespace: &str, name: &str) -> PathBuf {
        self.catalog_dir
            .join("warehouse")
            .join(namespace)
            .join(name)
            .join("metadata")
    }

    /// `GET /v1/config` — Iceberg REST Catalog configuration endpoint.
    pub fn get_config(&self) -> (u16, JsonValue) {
        let mut defaults = BTreeMap::new();
        defaults.insert(
            "warehouse".into(),
            JsonValue::String(self.warehouse_uri.clone()),
        );
        let mut overrides = BTreeMap::new();
        overrides.insert("prefix".into(), JsonValue::String("trajectdb".into()));
        let mut body = BTreeMap::new();
        body.insert("defaults".into(), JsonValue::Object(defaults));
        body.insert("overrides".into(), JsonValue::Object(overrides));
        (200, JsonValue::Object(body))
    }

    /// `GET /v1/namespaces` — list catalog namespaces, optionally filtered by tenant scopes.
    pub fn list_namespaces(&self, allowed_tenants: Option<&[String]>) -> (u16, JsonValue) {
        let guard = match self.state.read() {
            Ok(g) => g,
            Err(_) => {
                return iceberg_error(500, "InternalServerError", "catalog lock poisoned");
            }
        };
        let namespaces: Vec<JsonValue> = guard
            .namespaces
            .keys()
            .filter(|ns| match allowed_tenants {
                None => true,
                Some(scopes) => Self::namespace_allowed(ns, false, scopes),
            })
            .map(|ns| JsonValue::Array(vec![JsonValue::String(ns.clone())]))
            .collect();
        let mut body = BTreeMap::new();
        body.insert("namespaces".into(), JsonValue::Array(namespaces));
        (200, JsonValue::Object(body))
    }

    /// `POST /v1/namespaces` — create a new namespace (200 OK or 409 Conflict if exists).
    pub fn create_namespace(
        &self,
        namespace: &str,
        properties: BTreeMap<String, String>,
    ) -> (u16, JsonValue) {
        if let Err(e) = validate_iceberg_ident(namespace) {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }
        let mut guard = match self.state.write() {
            Ok(g) => g,
            Err(_) => {
                return iceberg_error(500, "InternalServerError", "catalog lock poisoned");
            }
        };
        if guard.namespaces.contains_key(namespace) {
            return iceberg_error(
                409,
                "NamespaceAlreadyExistsException",
                format!("Namespace already exists: {namespace}"),
            );
        }
        let mut next = guard.clone();
        next.namespaces.insert(
            namespace.to_string(),
            CatalogNamespaceEntry {
                properties: properties.clone(),
                tables: BTreeMap::new(),
            },
        );
        if let Err(e) = self.persist_state(&next) {
            return iceberg_error(500, "InternalServerError", e.to_string());
        }
        *guard = next;

        let mut body = BTreeMap::new();
        body.insert(
            "namespace".into(),
            JsonValue::Array(vec![JsonValue::String(namespace.to_string())]),
        );
        body.insert("properties".into(), string_map_to_json(&properties));
        (200, JsonValue::Object(body))
    }

    /// `GET /v1/namespaces/{ns}` — retrieve namespace metadata (200 OK or 404 Not Found).
    pub fn get_namespace(&self, namespace: &str) -> (u16, JsonValue) {
        if let Err(e) = validate_iceberg_ident(namespace) {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }
        let guard = match self.state.read() {
            Ok(g) => g,
            Err(_) => {
                return iceberg_error(500, "InternalServerError", "catalog lock poisoned");
            }
        };
        let Some(entry) = guard.namespaces.get(namespace) else {
            return iceberg_error(
                404,
                "NoSuchNamespaceException",
                format!("Namespace does not exist: {namespace}"),
            );
        };
        let mut body = BTreeMap::new();
        body.insert(
            "namespace".into(),
            JsonValue::Array(vec![JsonValue::String(namespace.to_string())]),
        );
        body.insert("properties".into(), string_map_to_json(&entry.properties));
        (200, JsonValue::Object(body))
    }

    /// `DELETE /v1/namespaces/{ns}` — drop an empty namespace (204 No Content, 409 if non-empty, 404 if missing).
    pub fn drop_namespace(&self, namespace: &str) -> (u16, JsonValue) {
        if let Err(e) = validate_iceberg_ident(namespace) {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }
        let mut guard = match self.state.write() {
            Ok(g) => g,
            Err(_) => {
                return iceberg_error(500, "InternalServerError", "catalog lock poisoned");
            }
        };
        let Some(entry) = guard.namespaces.get(namespace) else {
            return iceberg_error(
                404,
                "NoSuchNamespaceException",
                format!("Namespace does not exist: {namespace}"),
            );
        };
        if !entry.tables.is_empty() {
            return iceberg_error(
                409,
                "NamespaceNotEmptyException",
                format!("Namespace is not empty: {namespace}"),
            );
        }
        let mut next = guard.clone();
        next.namespaces.remove(namespace);
        if let Err(e) = self.persist_state(&next) {
            return iceberg_error(500, "InternalServerError", e.to_string());
        }
        *guard = next;
        (204, JsonValue::Null)
    }

    /// `GET /v1/namespaces/{ns}/tables` — list table identifiers in a namespace.
    pub fn list_tables(&self, namespace: &str) -> (u16, JsonValue) {
        if let Err(e) = validate_iceberg_ident(namespace) {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }
        let guard = match self.state.read() {
            Ok(g) => g,
            Err(_) => {
                return iceberg_error(500, "InternalServerError", "catalog lock poisoned");
            }
        };
        let Some(ns_entry) = guard.namespaces.get(namespace) else {
            return iceberg_error(
                404,
                "NoSuchNamespaceException",
                format!("Namespace does not exist: {namespace}"),
            );
        };
        let identifiers: Vec<JsonValue> = ns_entry
            .tables
            .keys()
            .map(|tbl| {
                let mut id = BTreeMap::new();
                id.insert(
                    "namespace".into(),
                    JsonValue::Array(vec![JsonValue::String(namespace.to_string())]),
                );
                id.insert("name".into(), JsonValue::String(tbl.clone()));
                JsonValue::Object(id)
            })
            .collect();
        let mut body = BTreeMap::new();
        body.insert("identifiers".into(), JsonValue::Array(identifiers));
        (200, JsonValue::Object(body))
    }

    /// `POST /v1/namespaces/{ns}/tables` — create an Iceberg v2 table, persist its initial
    /// `v0.metadata.json` + `version-hint.text` atomically on disk, and register it in the catalog.
    pub fn create_table(
        &self,
        namespace: &str,
        name: &str,
        fields: Vec<IcebergFieldDef>,
        properties: BTreeMap<String, String>,
        location: Option<String>,
    ) -> (u16, JsonValue) {
        if let Err(e) = validate_iceberg_ident(namespace) {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }
        if let Err(e) = validate_iceberg_ident(name) {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }
        if let Some(ref loc) = location
            && let Err(e) = validate_catalog_location_uri(loc)
        {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }

        // Validate & normalize schema fields (1-indexed positive unique IDs per Iceberg v2 spec).
        let mut normalized_fields = Vec::with_capacity(fields.len());
        let mut seen_ids = std::collections::HashSet::with_capacity(fields.len());
        let mut seen_names = std::collections::HashSet::with_capacity(fields.len());
        let mut next_auto_id: i32 = 1;
        let mut last_column_id: i32 = 0;

        for mut f in fields {
            if let Err(e) = reject_control_and_nul(&f.name, "field name") {
                return iceberg_error(400, "BadRequestException", e.to_string());
            }
            if let Err(e) = reject_control_and_nul(&f.field_type, "field type") {
                return iceberg_error(400, "BadRequestException", e.to_string());
            }
            if !seen_names.insert(f.name.clone()) {
                return iceberg_error(
                    400,
                    "BadRequestException",
                    format!("duplicate schema field name '{}'", f.name),
                );
            }
            if f.id <= 0 {
                while seen_ids.contains(&next_auto_id) {
                    next_auto_id = next_auto_id.saturating_add(1);
                }
                f.id = next_auto_id;
                next_auto_id = next_auto_id.saturating_add(1);
            }
            if !seen_ids.insert(f.id) {
                return iceberg_error(
                    400,
                    "BadRequestException",
                    format!("duplicate schema field id {}", f.id),
                );
            }
            if f.id > last_column_id {
                last_column_id = f.id;
            }
            normalized_fields.push(f.to_json());
        }

        let mut guard = match self.state.write() {
            Ok(g) => g,
            Err(_) => {
                return iceberg_error(500, "InternalServerError", "catalog lock poisoned");
            }
        };
        let Some(ns_entry) = guard.namespaces.get(namespace) else {
            return iceberg_error(
                404,
                "NoSuchNamespaceException",
                format!("Namespace does not exist: {namespace}"),
            );
        };
        if ns_entry.tables.contains_key(name) {
            return iceberg_error(
                409,
                "AlreadyExistsException",
                format!("Table already exists: {namespace}.{name}"),
            );
        }

        let meta_dir = self.table_metadata_dir(namespace, name);
        let default_loc = if self.warehouse_uri.is_empty() {
            format!(
                "file://{}",
                self.catalog_dir
                    .join("warehouse")
                    .join(namespace)
                    .join(name)
                    .display()
            )
        } else {
            format!(
                "{}/{}/{}",
                self.warehouse_uri.trim_end_matches('/'),
                namespace,
                name
            )
        };
        let table_location = location.unwrap_or(default_loc);
        let table_uuid =
            build_uuid_v4_deterministic(format!("{namespace}.{name}:{table_location}").as_bytes());
        let now_ms = (now_unix_nanos() / 1_000_000) as i64;

        let mut schema = BTreeMap::new();
        schema.insert("type".into(), JsonValue::String("struct".into()));
        schema.insert("schema-id".into(), JsonValue::Int(0));
        schema.insert("fields".into(), JsonValue::Array(normalized_fields));

        let mut pspec = BTreeMap::new();
        pspec.insert("spec-id".into(), JsonValue::Int(0));
        pspec.insert("fields".into(), JsonValue::Array(Vec::new()));

        let mut sort_order = BTreeMap::new();
        sort_order.insert("order-id".into(), JsonValue::Int(0));
        sort_order.insert("fields".into(), JsonValue::Array(Vec::new()));

        let mut merged_props = BTreeMap::new();
        merged_props.insert("write.format.default".into(), "parquet".into());
        merged_props.insert("write.parquet.compression-codec".into(), "zstd".into());
        for (k, v) in properties {
            merged_props.insert(k, v);
        }

        let mut meta = BTreeMap::new();
        meta.insert("format-version".into(), JsonValue::Int(2));
        meta.insert("table-uuid".into(), JsonValue::String(table_uuid));
        meta.insert("location".into(), JsonValue::String(table_location.clone()));
        meta.insert("last-sequence-number".into(), JsonValue::Int(0));
        meta.insert("last-updated-ms".into(), JsonValue::Int(now_ms));
        meta.insert("last-column-id".into(), JsonValue::Int(last_column_id as i64));
        meta.insert("current-schema-id".into(), JsonValue::Int(0));
        meta.insert(
            "schemas".into(),
            JsonValue::Array(vec![JsonValue::Object(schema)]),
        );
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
        meta.insert("properties".into(), string_map_to_json(&merged_props));
        meta.insert("snapshots".into(), JsonValue::Array(Vec::new()));
        meta.insert("snapshot-log".into(), JsonValue::Array(Vec::new()));
        meta.insert("metadata-log".into(), JsonValue::Array(Vec::new()));
        meta.insert("refs".into(), JsonValue::Object(BTreeMap::new()));

        let metadata_val = JsonValue::Object(meta);
        let meta_file_path = meta_dir.join("v0.metadata.json");
        let hint_file_path = meta_dir.join("version-hint.text");
        if let Err(e) = atomic_write_file(&meta_file_path, metadata_val.to_canonical_string().as_bytes())
        {
            return iceberg_error(500, "InternalServerError", e.to_string());
        }
        if let Err(e) = atomic_write_file(&hint_file_path, b"0\n") {
            return iceberg_error(500, "InternalServerError", e.to_string());
        }

        let metadata_location = meta_file_path.to_string_lossy().into_owned();
        let mut next = guard.clone();
        if let Some(ns_mut) = next.namespaces.get_mut(namespace) {
            ns_mut.tables.insert(
                name.to_string(),
                CatalogTableEntry {
                    table_location,
                    metadata_location: metadata_location.clone(),
                    metadata: metadata_val.clone(),
                },
            );
        }
        if let Err(e) = self.persist_state(&next) {
            return iceberg_error(500, "InternalServerError", e.to_string());
        }
        *guard = next;

        (200, load_table_result_json(&metadata_location, &metadata_val))
    }

    /// Register a live TrajectDB-exported Iceberg v2 table directly into the REST catalog.
    /// Automatically creates `namespace` if it does not yet exist and ensures Iceberg v2 `refs.main`
    /// is populated for full REST specification compliance.
    pub fn register_exported_table(
        &self,
        namespace: &str,
        name: &str,
        report: &IcebergSnapshotReport,
        mut metadata_json: JsonValue,
    ) -> Result<()> {
        validate_iceberg_ident(namespace)?;
        validate_iceberg_ident(name)?;
        validate_catalog_location_uri(&report.table_location)?;
        reject_control_and_nul(&report.metadata_path, "metadata_path")?;

        let JsonValue::Object(ref mut meta_obj) = metadata_json else {
            return Err(DbError::InvalidArgument(
                "exported Iceberg metadata_json must be a JSON object".into(),
            ));
        };
        let fmt_ver = meta_obj
            .get("format-version")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        if fmt_ver != 2 {
            return Err(DbError::InvalidArgument(format!(
                "expected Iceberg format-version 2, got {fmt_ver}"
            )));
        }
        if !meta_obj.contains_key("refs") {
            let mut main_ref = BTreeMap::new();
            main_ref.insert("snapshot-id".into(), JsonValue::Int(report.snapshot_id));
            main_ref.insert("type".into(), JsonValue::String("branch".into()));
            let mut refs = BTreeMap::new();
            refs.insert("main".into(), JsonValue::Object(main_ref));
            meta_obj.insert("refs".into(), JsonValue::Object(refs));
        }
        if !meta_obj.contains_key("metadata-log") {
            meta_obj.insert("metadata-log".into(), JsonValue::Array(Vec::new()));
        }

        let mut guard = self
            .state
            .write()
            .map_err(|_| DbError::LockPoisoned("IcebergRestCatalog state lock poisoned".into()))?;
        let mut next = guard.clone();
        let ns_entry = next.namespaces.entry(namespace.to_string()).or_default();
        ns_entry.tables.insert(
            name.to_string(),
            CatalogTableEntry {
                table_location: report.table_location.clone(),
                metadata_location: report.metadata_path.clone(),
                metadata: metadata_json,
            },
        );
        self.persist_state(&next)?;
        *guard = next;
        Ok(())
    }

    /// `GET /v1/namespaces/{ns}/tables/{table}` — load Iceberg v2 table metadata (`LoadTableResult`).
    pub fn load_table(&self, namespace: &str, name: &str) -> (u16, JsonValue) {
        if let Err(e) = validate_iceberg_ident(namespace) {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }
        if let Err(e) = validate_iceberg_ident(name) {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }
        let guard = match self.state.read() {
            Ok(g) => g,
            Err(_) => {
                return iceberg_error(500, "InternalServerError", "catalog lock poisoned");
            }
        };
        let Some(ns_entry) = guard.namespaces.get(namespace) else {
            return iceberg_error(
                404,
                "NoSuchNamespaceException",
                format!("Namespace does not exist: {namespace}"),
            );
        };
        let Some(table) = ns_entry.tables.get(name) else {
            return iceberg_error(
                404,
                "NoSuchTableException",
                format!("Table does not exist: {namespace}.{name}"),
            );
        };
        (
            200,
            load_table_result_json(&table.metadata_location, &table.metadata),
        )
    }

    /// `POST /v1/namespaces/{ns}/tables/{table}` — atomic optimistic-concurrency snapshot commit.
    ///
    /// Enforces `assert-ref-snapshot-id`: returns **409 Conflict (`CommitFailedException`)** if
    /// `expected_snapshot_id` does not match the current snapshot ID of the target ref (`main` by
    /// default), preventing lost updates under concurrent writers.
    pub fn commit_table_snapshot(
        &self,
        namespace: &str,
        name: &str,
        expected_snapshot_id: Option<i64>,
        new_snapshot: IcebergSnapshotCommit,
    ) -> (u16, JsonValue) {
        if let Err(e) = validate_iceberg_ident(namespace) {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }
        if let Err(e) = validate_iceberg_ident(name) {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }
        if new_snapshot.snapshot_id <= 0 {
            return iceberg_error(
                400,
                "BadRequestException",
                "snapshot_id must be a positive 64-bit integer",
            );
        }
        if let Err(e) = reject_control_and_nul(&new_snapshot.manifest_list, "manifest_list") {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }
        if !new_snapshot.manifest_list.is_empty()
            && let Err(e) = validate_catalog_location_uri(&new_snapshot.manifest_list)
        {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }
        let ref_name = new_snapshot
            .ref_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("main");
        if let Err(e) = validate_iceberg_ident(ref_name) {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }

        let mut guard = match self.state.write() {
            Ok(g) => g,
            Err(_) => {
                return iceberg_error(500, "InternalServerError", "catalog lock poisoned");
            }
        };
        let Some(ns_entry) = guard.namespaces.get(namespace) else {
            return iceberg_error(
                404,
                "NoSuchNamespaceException",
                format!("Namespace does not exist: {namespace}"),
            );
        };
        let Some(existing_table) = ns_entry.tables.get(name) else {
            return iceberg_error(
                404,
                "NoSuchTableException",
                format!("Table does not exist: {namespace}.{name}"),
            );
        };

        let current_snap = extract_current_snapshot_id(&existing_table.metadata, ref_name);
        if expected_snapshot_id != current_snap {
            return iceberg_error(
                409,
                "CommitFailedException",
                format!(
                    "Requirement failed: assert-ref-snapshot-id on '{ref_name}' expected {expected_snapshot_id:?}, actual {current_snap:?}"
                ),
            );
        }

        // Prevent duplicate snapshot IDs in table history.
        if let Some(snaps) = existing_table
            .metadata
            .get("snapshots")
            .and_then(|v| v.as_array())
            && snaps
                .iter()
                .any(|s| s.get("snapshot-id").and_then(|v| v.as_i64()) == Some(new_snapshot.snapshot_id))
        {
            return iceberg_error(
                409,
                "CommitFailedException",
                format!(
                    "Snapshot ID {} already exists in table {namespace}.{name}",
                    new_snapshot.snapshot_id
                ),
            );
        }

        let JsonValue::Object(mut updated_meta) = existing_table.metadata.clone() else {
            return iceberg_error(
                500,
                "InternalServerError",
                "corrupt table metadata: root is not a JSON object",
            );
        };

        let prev_seq = updated_meta
            .get("last-sequence-number")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let Some(new_seq) = prev_seq.checked_add(1) else {
            return iceberg_error(
                500,
                "InternalServerError",
                "table sequence number overflow",
            );
        };
        let prev_updated_ms = updated_meta
            .get("last-updated-ms")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let ts_ms = new_snapshot
            .timestamp_ms
            .unwrap_or_else(|| (now_unix_nanos() / 1_000_000) as i64);

        // Append previous metadata location to `metadata-log`.
        let mut meta_log = updated_meta
            .get("metadata-log")
            .and_then(|v| v.as_array())
            .map(<[JsonValue]>::to_vec)
            .unwrap_or_default();
        let mut prev_log_entry = BTreeMap::new();
        prev_log_entry.insert("timestamp-ms".into(), JsonValue::Int(prev_updated_ms));
        prev_log_entry.insert(
            "metadata-file".into(),
            JsonValue::String(existing_table.metadata_location.clone()),
        );
        meta_log.push(JsonValue::Object(prev_log_entry));
        updated_meta.insert("metadata-log".into(), JsonValue::Array(meta_log));

        // Build snapshot summary object with guaranteed `"operation"`.
        let mut summary = BTreeMap::new();
        let op = if new_snapshot.operation.trim().is_empty() {
            "append".to_string()
        } else {
            new_snapshot.operation.clone()
        };
        summary.insert("operation".into(), JsonValue::String(op));
        for (k, v) in &new_snapshot.summary {
            summary.insert(k.clone(), JsonValue::String(v.clone()));
        }

        let mut snap_obj = BTreeMap::new();
        snap_obj.insert("sequence-number".into(), JsonValue::Int(new_seq));
        snap_obj.insert(
            "snapshot-id".into(),
            JsonValue::Int(new_snapshot.snapshot_id),
        );
        if let Some(parent_id) = current_snap {
            snap_obj.insert("parent-snapshot-id".into(), JsonValue::Int(parent_id));
        }
        snap_obj.insert("timestamp-ms".into(), JsonValue::Int(ts_ms));
        snap_obj.insert("summary".into(), JsonValue::Object(summary));
        snap_obj.insert(
            "manifest-list".into(),
            JsonValue::String(new_snapshot.manifest_list),
        );
        snap_obj.insert(
            "schema-id".into(),
            JsonValue::Int(new_snapshot.schema_id as i64),
        );

        let mut snapshots = updated_meta
            .get("snapshots")
            .and_then(|v| v.as_array())
            .map(<[JsonValue]>::to_vec)
            .unwrap_or_default();
        snapshots.push(JsonValue::Object(snap_obj));
        updated_meta.insert("snapshots".into(), JsonValue::Array(snapshots));

        let mut snapshot_log = updated_meta
            .get("snapshot-log")
            .and_then(|v| v.as_array())
            .map(<[JsonValue]>::to_vec)
            .unwrap_or_default();
        let mut snap_log_entry = BTreeMap::new();
        snap_log_entry.insert("timestamp-ms".into(), JsonValue::Int(ts_ms));
        snap_log_entry.insert(
            "snapshot-id".into(),
            JsonValue::Int(new_snapshot.snapshot_id),
        );
        snapshot_log.push(JsonValue::Object(snap_log_entry));
        updated_meta.insert("snapshot-log".into(), JsonValue::Array(snapshot_log));

        let mut refs = updated_meta
            .get("refs")
            .and_then(|v| v.as_object())
            .cloned()
            .unwrap_or_default();
        let mut branch_ref = BTreeMap::new();
        branch_ref.insert(
            "snapshot-id".into(),
            JsonValue::Int(new_snapshot.snapshot_id),
        );
        branch_ref.insert("type".into(), JsonValue::String("branch".into()));
        refs.insert(ref_name.to_string(), JsonValue::Object(branch_ref));
        updated_meta.insert("refs".into(), JsonValue::Object(refs));

        if ref_name == "main" {
            updated_meta.insert(
                "current-snapshot-id".into(),
                JsonValue::Int(new_snapshot.snapshot_id),
            );
        }
        updated_meta.insert("last-sequence-number".into(), JsonValue::Int(new_seq));
        updated_meta.insert("last-updated-ms".into(), JsonValue::Int(ts_ms));

        let new_metadata_val = JsonValue::Object(updated_meta);
        let meta_dir = self.table_metadata_dir(namespace, name);
        let new_meta_path = meta_dir.join(format!("v{new_seq}.metadata.json"));
        let hint_path = meta_dir.join("version-hint.text");

        if let Err(e) = atomic_write_file(
            &new_meta_path,
            new_metadata_val.to_canonical_string().as_bytes(),
        ) {
            return iceberg_error(500, "InternalServerError", e.to_string());
        }
        if let Err(e) = atomic_write_file(&hint_path, format!("{new_seq}\n").as_bytes()) {
            return iceberg_error(500, "InternalServerError", e.to_string());
        }

        let new_metadata_location = new_meta_path.to_string_lossy().into_owned();
        let mut next = guard.clone();
        if let Some(ns_mut) = next.namespaces.get_mut(namespace)
            && let Some(tbl_mut) = ns_mut.tables.get_mut(name)
        {
            tbl_mut.metadata_location = new_metadata_location.clone();
            tbl_mut.metadata = new_metadata_val.clone();
        }
        if let Err(e) = self.persist_state(&next) {
            return iceberg_error(500, "InternalServerError", e.to_string());
        }
        *guard = next;

        (
            200,
            commit_table_result_json(&new_metadata_location, &new_metadata_val),
        )
    }

    /// `DELETE /v1/namespaces/{ns}/tables/{table}` — drop a table from the catalog (204 or 404).
    pub fn drop_table(&self, namespace: &str, name: &str) -> (u16, JsonValue) {
        if let Err(e) = validate_iceberg_ident(namespace) {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }
        if let Err(e) = validate_iceberg_ident(name) {
            return iceberg_error(400, "BadRequestException", e.to_string());
        }
        let mut guard = match self.state.write() {
            Ok(g) => g,
            Err(_) => {
                return iceberg_error(500, "InternalServerError", "catalog lock poisoned");
            }
        };
        let Some(ns_entry) = guard.namespaces.get(namespace) else {
            return iceberg_error(
                404,
                "NoSuchNamespaceException",
                format!("Namespace does not exist: {namespace}"),
            );
        };
        if !ns_entry.tables.contains_key(name) {
            return iceberg_error(
                404,
                "NoSuchTableException",
                format!("Table does not exist: {namespace}.{name}"),
            );
        }
        let mut next = guard.clone();
        if let Some(ns_mut) = next.namespaces.get_mut(namespace) {
            ns_mut.tables.remove(name);
        }
        if let Err(e) = self.persist_state(&next) {
            return iceberg_error(500, "InternalServerError", e.to_string());
        }
        *guard = next;
        (204, JsonValue::Null)
    }
}

// =============================================================================
// Part 2: Zero-Copy External Parquet & Iceberg v2 Federation
// =============================================================================

/// Validated external data location after strict SSRF & path-containment enforcement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExternalLocation {
    /// Canonicalized local filesystem path strictly contained inside `allowed_local_dir`.
    LocalPath(PathBuf),
    /// Cloud object-store URI (`gs://` or `s3://`), strictly dispatched through the DB's `ObjectStore`.
    ObjectStoreUri { scheme: String, key: String },
}

fn validate_local_external_path(path: &Path, allowed_local_dir: &Path) -> Result<PathBuf> {
    if path.as_os_str().is_empty() {
        return Err(DbError::InvalidArgument(
            "external local path cannot be empty".into(),
        ));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(DbError::InvalidArgument(
                "external path cannot contain '..' traversal".into(),
            ));
        }
    }
    let canon_allowed = fs::canonicalize(allowed_local_dir).map_err(|e| {
        DbError::InvalidArgument(format!(
            "allowed external directory '{}' is inaccessible: {e}",
            allowed_local_dir.display()
        ))
    })?;
    if !canon_allowed.is_dir() {
        return Err(DbError::InvalidArgument(format!(
            "allowed external path '{}' is not a directory",
            canon_allowed.display()
        )));
    }
    let resolved = if path.is_absolute() {
        path.to_path_buf()
    } else {
        canon_allowed.join(path)
    };

    // Inspect leaf directly via `symlink_metadata` so even dangling symlinks are rejected!
    match fs::symlink_metadata(&resolved) {
        Ok(md) => {
            if md.file_type().is_symlink() {
                return Err(DbError::InvalidArgument(format!(
                    "external path '{}' cannot follow symlinks",
                    resolved.display()
                )));
            }
            let canon_target = fs::canonicalize(&resolved).map_err(DbError::Io)?;
            if !canon_target.starts_with(&canon_allowed) {
                return Err(DbError::InvalidArgument(format!(
                    "external path '{}' escapes allowed directory '{}'",
                    resolved.display(),
                    canon_allowed.display()
                )));
            }
            Ok(canon_target)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let parent = resolved.parent().ok_or_else(|| {
                DbError::InvalidArgument("external path has no parent directory".into())
            })?;
            if !parent.exists() {
                return Err(DbError::InvalidArgument(format!(
                    "external path parent '{}' does not exist inside allowed directory '{}'",
                    parent.display(),
                    canon_allowed.display()
                )));
            }
            let canon_parent = fs::canonicalize(parent).map_err(DbError::Io)?;
            if !canon_parent.starts_with(&canon_allowed) {
                return Err(DbError::InvalidArgument(format!(
                    "external path '{}' is outside allowed directory '{}'",
                    resolved.display(),
                    canon_allowed.display()
                )));
            }
            let fname = resolved
                .file_name()
                .ok_or_else(|| DbError::InvalidArgument("external path missing filename".into()))?;
            Ok(canon_parent.join(fname))
        }
        Err(e) => Err(DbError::Io(e)),
    }
}

/// Strictly validate an external Parquet/Iceberg location against SSRF, scheme smuggling,
/// path traversal (`..`), and symlink escapes outside `allowed_local_dir`.
///
/// - Rejects null bytes, control chars, `http://`, `https://`, `ftp://`, `gopher://`, and any
///   non-allowlisted URI scheme.
/// - Accepts `gs://...` and `s3://...` strictly as `ExternalLocation::ObjectStoreUri`.
/// - Accepts local paths and `file:///...` ONLY if canonicalized path stays strictly inside
///   canonicalized `allowed_local_dir`.
pub fn validate_external_location(
    location: &str,
    allowed_local_dir: &Path,
) -> Result<ExternalLocation> {
    reject_control_and_nul(location, "external location")?;
    let trimmed = location.trim();
    if trimmed.is_empty() {
        return Err(DbError::InvalidArgument(
            "external location cannot be empty".into(),
        ));
    }

    if let Some((raw_scheme, rest)) = trimmed.split_once("://") {
        let scheme = raw_scheme.to_ascii_lowercase();
        match scheme.as_str() {
            "gs" | "s3" => {
                if rest.is_empty() {
                    return Err(DbError::InvalidArgument(format!(
                        "empty object-store key in '{trimmed}'"
                    )));
                }
                if rest.contains('\\')
                    || rest.split('/').any(|seg| seg == "..")
                {
                    return Err(DbError::InvalidArgument(format!(
                        "unsafe object-store URI '{trimmed}': path traversal forbidden"
                    )));
                }
                let key = rest.trim_start_matches('/').to_string();
                if key.is_empty() {
                    return Err(DbError::InvalidArgument(format!(
                        "empty object-store key in '{trimmed}'"
                    )));
                }
                return Ok(ExternalLocation::ObjectStoreUri { scheme, key });
            }
            "file" => {
                if !rest.starts_with('/') {
                    return Err(DbError::InvalidArgument(format!(
                        "file:// external location must have an empty host and absolute path: '{trimmed}'"
                    )));
                }
                let canon = validate_local_external_path(Path::new(rest), allowed_local_dir)?;
                return Ok(ExternalLocation::LocalPath(canon));
            }
            _ => {
                return Err(DbError::InvalidArgument(format!(
                    "forbidden or unsupported external URI scheme '{raw_scheme}://' (SSRF protection)"
                )));
            }
        }
    }

    // Reject scheme-without-slashes smuggling (e.g. `http:169.254.169.254`, `file:/etc/passwd`).
    let lower = trimmed.to_ascii_lowercase();
    for blocked in ["http:", "https:", "ftp:", "ftps:", "gopher:", "file:", "data:", "javascript:"] {
        if lower.starts_with(blocked) {
            return Err(DbError::InvalidArgument(format!(
                "forbidden external URI scheme in '{trimmed}'"
            )));
        }
    }

    let canon = validate_local_external_path(Path::new(trimmed), allowed_local_dir)?;
    Ok(ExternalLocation::LocalPath(canon))
}

/// Supported external zero-copy table federation engines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalTableEngine {
    Parquet,
    Iceberg,
}

impl ExternalTableEngine {
    pub fn as_str(&self) -> &'static str {
        match self {
            ExternalTableEngine::Parquet => "parquet",
            ExternalTableEngine::Iceberg => "iceberg",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "parquet" => Ok(ExternalTableEngine::Parquet),
            "iceberg" => Ok(ExternalTableEngine::Iceberg),
            other => Err(DbError::InvalidArgument(format!(
                "unsupported external table engine '{other}' (expected Parquet or Iceberg)"
            ))),
        }
    }
}

/// Persisted external table metadata entry (`CREATE EXTERNAL TABLE ... ENGINE = Parquet|Iceberg(...)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalTableDef {
    pub name: String,
    pub engine: ExternalTableEngine,
    pub location: String,
    pub created_ns: u64,
}

impl ExternalTableDef {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert(
            "engine".into(),
            JsonValue::String(self.engine.as_str().into()),
        );
        m.insert("location".into(), JsonValue::String(self.location.clone()));
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let name = v
            .get("name")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("external table def missing name".into()))?
            .to_string();
        validate_iceberg_ident(&name)?;
        let engine_s = v
            .get("engine")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("external table def missing engine".into()))?;
        let engine = ExternalTableEngine::parse(engine_s)?;
        let location = v
            .get("location")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("external table def missing location".into()))?
            .to_string();
        reject_control_and_nul(&location, "external table location")?;
        let created_ns = v
            .get("created_ns")
            .and_then(|x| x.as_u64())
            .unwrap_or_else(now_unix_nanos);
        Ok(Self {
            name,
            engine,
            location,
            created_ns,
        })
    }
}

/// Crash-safe persistent registry of external Parquet & Iceberg v2 tables (`<data_dir>/external_tables.json`).
pub struct ExternalTableRegistry {
    state_path: PathBuf,
    tables: RwLock<BTreeMap<String, ExternalTableDef>>,
}

impl ExternalTableRegistry {
    /// Open or initialize `<data_dir>/external_tables.json`.
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self> {
        let dir = data_dir.as_ref();
        ensure_non_symlink_dir(dir)?;
        let state_path = dir.join("external_tables.json");
        let mut tables = BTreeMap::new();
        if state_path.exists() {
            let raw = read_file_bounded_nofollow(&state_path, MAX_EXTERNAL_FILE_BYTES)?;
            let text = std::str::from_utf8(&raw).map_err(|e| {
                DbError::Corruption(format!("external_tables.json UTF-8 error: {e}"))
            })?;
            let parsed = json::parse(text)?;
            if let Some(arr) = parsed.get("tables").and_then(|v| v.as_array()) {
                for item in arr {
                    let def = ExternalTableDef::from_json(item)?;
                    tables.insert(def.name.to_ascii_lowercase(), def);
                }
            }
        }
        Ok(Self {
            state_path,
            tables: RwLock::new(tables),
        })
    }

    fn persist_locked(&self, map: &BTreeMap<String, ExternalTableDef>) -> Result<()> {
        let arr: Vec<JsonValue> = map.values().map(ExternalTableDef::to_json).collect();
        let mut root = BTreeMap::new();
        root.insert("version".into(), JsonValue::Int(1));
        root.insert("tables".into(), JsonValue::Array(arr));
        let serialized = JsonValue::Object(root).to_canonical_string();
        atomic_write_file(&self.state_path, serialized.as_bytes())
    }

    /// Register a new external Parquet or Iceberg table after validating identifier, reserved-name
    /// isolation, and strict location security (`validate_external_location`).
    pub fn register(
        &self,
        name: &str,
        engine: ExternalTableEngine,
        location: &str,
        allowed_local_dir: &Path,
    ) -> Result<ExternalTableDef> {
        validate_iceberg_ident(name)?;
        if is_reserved_table_name(name) {
            return Err(DbError::InvalidArgument(format!(
                "cannot shadow reserved built-in table '{name}'"
            )));
        }
        let _ = validate_external_location(location, allowed_local_dir)?;
        let key = name.to_ascii_lowercase();
        let mut guard = self.tables.write().map_err(|_| {
            DbError::LockPoisoned("ExternalTableRegistry lock poisoned".into())
        })?;
        if guard.contains_key(&key) {
            return Err(DbError::InvalidArgument(format!(
                "external table '{name}' already exists"
            )));
        }
        let def = ExternalTableDef {
            name: name.to_string(),
            engine,
            location: location.to_string(),
            created_ns: now_unix_nanos(),
        };
        let mut next = guard.clone();
        next.insert(key, def.clone());
        self.persist_locked(&next)?;
        *guard = next;
        Ok(def)
    }

    /// Drop an external table registration. Returns `Ok(true)` if removed, `Ok(false)` if absent.
    pub fn drop(&self, name: &str) -> Result<bool> {
        validate_iceberg_ident(name)?;
        let key = name.to_ascii_lowercase();
        let mut guard = self.tables.write().map_err(|_| {
            DbError::LockPoisoned("ExternalTableRegistry lock poisoned".into())
        })?;
        if !guard.contains_key(&key) {
            return Ok(false);
        }
        let mut next = guard.clone();
        next.remove(&key);
        self.persist_locked(&next)?;
        *guard = next;
        Ok(true)
    }

    /// Look up an external table definition by name (case-insensitive).
    pub fn get(&self, name: &str) -> Result<Option<ExternalTableDef>> {
        let key = name.trim().to_ascii_lowercase();
        let guard = self.tables.read().map_err(|_| {
            DbError::LockPoisoned("ExternalTableRegistry lock poisoned".into())
        })?;
        Ok(guard.get(&key).cloned())
    }

    /// List all registered external tables in deterministic sorted order.
    pub fn list(&self) -> Result<Vec<ExternalTableDef>> {
        let guard = self.tables.read().map_err(|_| {
            DbError::LockPoisoned("ExternalTableRegistry lock poisoned".into())
        })?;
        Ok(guard.values().cloned().collect())
    }
}

// =============================================================================
// Official Apache Parquet Reader with Columnar Projection Pushdown & Zip-Bomb Caps
// =============================================================================

fn format_decimal128(val: i128, scale: i8) -> String {
    if scale == 0 {
        return val.to_string();
    }
    if scale < 0 {
        let zeros = (-scale) as usize;
        return format!("{val}{}", "0".repeat(zeros));
    }
    let neg = val < 0;
    let digits = val.unsigned_abs().to_string();
    let s = scale as usize;
    if digits.len() <= s {
        format!(
            "{}0.{}{}",
            if neg { "-" } else { "" },
            "0".repeat(s - digits.len()),
            digits
        )
    } else {
        let split = digits.len() - s;
        format!(
            "{}{}.{}",
            if neg { "-" } else { "" },
            &digits[..split],
            &digits[split..]
        )
    }
}

fn arrow_cell_to_json(
    array: &dyn Array,
    row_idx: usize,
    cell_bytes_acc: &mut usize,
    max_cell_bytes: usize,
) -> Result<JsonValue> {
    let charge = |acc: &mut usize, delta: usize| -> Result<()> {
        *acc = acc.saturating_add(delta);
        if *acc > max_cell_bytes {
            return Err(DbError::PayloadTooLarge(format!(
                "external Parquet scan exceeded {max_cell_bytes} byte decompressed cell budget (zip-bomb protection)"
            )));
        }
        Ok(())
    };

    if array.is_null(row_idx) {
        charge(cell_bytes_acc, 1)?;
        return Ok(JsonValue::Null);
    }

    match array.data_type() {
        DataType::Null => {
            charge(cell_bytes_acc, 1)?;
            Ok(JsonValue::Null)
        }
        DataType::Boolean => {
            let a = array
                .as_any()
                .downcast_ref::<BooleanArray>()
                .ok_or_else(|| DbError::Codec("Arrow BooleanArray downcast failed".into()))?;
            charge(cell_bytes_acc, 1)?;
            Ok(JsonValue::Bool(a.value(row_idx)))
        }
        DataType::Int8 => {
            let a = array
                .as_any()
                .downcast_ref::<Int8Array>()
                .ok_or_else(|| DbError::Codec("Arrow Int8Array downcast failed".into()))?;
            charge(cell_bytes_acc, 1)?;
            Ok(JsonValue::Int(a.value(row_idx) as i64))
        }
        DataType::Int16 => {
            let a = array
                .as_any()
                .downcast_ref::<Int16Array>()
                .ok_or_else(|| DbError::Codec("Arrow Int16Array downcast failed".into()))?;
            charge(cell_bytes_acc, 2)?;
            Ok(JsonValue::Int(a.value(row_idx) as i64))
        }
        DataType::Int32 => {
            let a = array
                .as_any()
                .downcast_ref::<Int32Array>()
                .ok_or_else(|| DbError::Codec("Arrow Int32Array downcast failed".into()))?;
            charge(cell_bytes_acc, 4)?;
            Ok(JsonValue::Int(a.value(row_idx) as i64))
        }
        DataType::Int64 => {
            let a = array
                .as_any()
                .downcast_ref::<Int64Array>()
                .ok_or_else(|| DbError::Codec("Arrow Int64Array downcast failed".into()))?;
            charge(cell_bytes_acc, 8)?;
            Ok(JsonValue::Int(a.value(row_idx)))
        }
        DataType::UInt8 => {
            let a = array
                .as_any()
                .downcast_ref::<UInt8Array>()
                .ok_or_else(|| DbError::Codec("Arrow UInt8Array downcast failed".into()))?;
            charge(cell_bytes_acc, 1)?;
            Ok(JsonValue::Int(a.value(row_idx) as i64))
        }
        DataType::UInt16 => {
            let a = array
                .as_any()
                .downcast_ref::<UInt16Array>()
                .ok_or_else(|| DbError::Codec("Arrow UInt16Array downcast failed".into()))?;
            charge(cell_bytes_acc, 2)?;
            Ok(JsonValue::Int(a.value(row_idx) as i64))
        }
        DataType::UInt32 => {
            let a = array
                .as_any()
                .downcast_ref::<UInt32Array>()
                .ok_or_else(|| DbError::Codec("Arrow UInt32Array downcast failed".into()))?;
            charge(cell_bytes_acc, 4)?;
            Ok(JsonValue::Int(a.value(row_idx) as i64))
        }
        DataType::UInt64 => {
            let a = array
                .as_any()
                .downcast_ref::<UInt64Array>()
                .ok_or_else(|| DbError::Codec("Arrow UInt64Array downcast failed".into()))?;
            let v = a.value(row_idx);
            charge(cell_bytes_acc, 8)?;
            if v <= i64::MAX as u64 {
                Ok(JsonValue::Int(v as i64))
            } else {
                Ok(JsonValue::String(v.to_string()))
            }
        }
        DataType::Float16 => {
            let a = array
                .as_any()
                .downcast_ref::<Float16Array>()
                .ok_or_else(|| DbError::Codec("Arrow Float16Array downcast failed".into()))?;
            let f = a.value(row_idx).to_f64();
            charge(cell_bytes_acc, 2)?;
            if f.is_finite() {
                Ok(JsonValue::Float(f))
            } else {
                Ok(JsonValue::Null)
            }
        }
        DataType::Float32 => {
            let a = array
                .as_any()
                .downcast_ref::<Float32Array>()
                .ok_or_else(|| DbError::Codec("Arrow Float32Array downcast failed".into()))?;
            let f = a.value(row_idx) as f64;
            charge(cell_bytes_acc, 4)?;
            if f.is_finite() {
                Ok(JsonValue::Float(f))
            } else {
                Ok(JsonValue::Null)
            }
        }
        DataType::Float64 => {
            let a = array
                .as_any()
                .downcast_ref::<Float64Array>()
                .ok_or_else(|| DbError::Codec("Arrow Float64Array downcast failed".into()))?;
            let f = a.value(row_idx);
            charge(cell_bytes_acc, 8)?;
            if f.is_finite() {
                Ok(JsonValue::Float(f))
            } else {
                Ok(JsonValue::Null)
            }
        }
        DataType::Utf8 => {
            let a = array
                .as_any()
                .downcast_ref::<StringArray>()
                .ok_or_else(|| DbError::Codec("Arrow StringArray downcast failed".into()))?;
            let s = a.value(row_idx);
            charge(cell_bytes_acc, s.len().max(1))?;
            Ok(JsonValue::String(s.to_string()))
        }
        DataType::LargeUtf8 => {
            let a = array
                .as_any()
                .downcast_ref::<LargeStringArray>()
                .ok_or_else(|| DbError::Codec("Arrow LargeStringArray downcast failed".into()))?;
            let s = a.value(row_idx);
            charge(cell_bytes_acc, s.len().max(1))?;
            Ok(JsonValue::String(s.to_string()))
        }
        DataType::Utf8View => {
            let a = array
                .as_any()
                .downcast_ref::<StringViewArray>()
                .ok_or_else(|| DbError::Codec("Arrow StringViewArray downcast failed".into()))?;
            let s = a.value(row_idx);
            charge(cell_bytes_acc, s.len().max(1))?;
            Ok(JsonValue::String(s.to_string()))
        }
        DataType::Binary => {
            let a = array
                .as_any()
                .downcast_ref::<BinaryArray>()
                .ok_or_else(|| DbError::Codec("Arrow BinaryArray downcast failed".into()))?;
            let b = a.value(row_idx);
            charge(cell_bytes_acc, b.len().max(1))?;
            Ok(JsonValue::String(base64_encode(b)))
        }
        DataType::LargeBinary => {
            let a = array
                .as_any()
                .downcast_ref::<LargeBinaryArray>()
                .ok_or_else(|| DbError::Codec("Arrow LargeBinaryArray downcast failed".into()))?;
            let b = a.value(row_idx);
            charge(cell_bytes_acc, b.len().max(1))?;
            Ok(JsonValue::String(base64_encode(b)))
        }
        DataType::BinaryView => {
            let a = array
                .as_any()
                .downcast_ref::<BinaryViewArray>()
                .ok_or_else(|| DbError::Codec("Arrow BinaryViewArray downcast failed".into()))?;
            let b = a.value(row_idx);
            charge(cell_bytes_acc, b.len().max(1))?;
            Ok(JsonValue::String(base64_encode(b)))
        }
        DataType::FixedSizeBinary(_) => {
            let a = array
                .as_any()
                .downcast_ref::<FixedSizeBinaryArray>()
                .ok_or_else(|| DbError::Codec("Arrow FixedSizeBinaryArray downcast failed".into()))?;
            let b = a.value(row_idx);
            charge(cell_bytes_acc, b.len().max(1))?;
            Ok(JsonValue::String(base64_encode(b)))
        }
        DataType::Timestamp(unit, _) => {
            charge(cell_bytes_acc, 8)?;
            let v = match unit {
                TimeUnit::Second => array
                    .as_any()
                    .downcast_ref::<TimestampSecondArray>()
                    .ok_or_else(|| DbError::Codec("TimestampSecondArray downcast failed".into()))?
                    .value(row_idx),
                TimeUnit::Millisecond => array
                    .as_any()
                    .downcast_ref::<TimestampMillisecondArray>()
                    .ok_or_else(|| {
                        DbError::Codec("TimestampMillisecondArray downcast failed".into())
                    })?
                    .value(row_idx),
                TimeUnit::Microsecond => array
                    .as_any()
                    .downcast_ref::<TimestampMicrosecondArray>()
                    .ok_or_else(|| {
                        DbError::Codec("TimestampMicrosecondArray downcast failed".into())
                    })?
                    .value(row_idx),
                TimeUnit::Nanosecond => array
                    .as_any()
                    .downcast_ref::<TimestampNanosecondArray>()
                    .ok_or_else(|| {
                        DbError::Codec("TimestampNanosecondArray downcast failed".into())
                    })?
                    .value(row_idx),
            };
            Ok(JsonValue::Int(v))
        }
        DataType::Date32 => {
            let a = array
                .as_any()
                .downcast_ref::<Date32Array>()
                .ok_or_else(|| DbError::Codec("Arrow Date32Array downcast failed".into()))?;
            charge(cell_bytes_acc, 4)?;
            Ok(JsonValue::Int(a.value(row_idx) as i64))
        }
        DataType::Date64 => {
            let a = array
                .as_any()
                .downcast_ref::<Date64Array>()
                .ok_or_else(|| DbError::Codec("Arrow Date64Array downcast failed".into()))?;
            charge(cell_bytes_acc, 8)?;
            Ok(JsonValue::Int(a.value(row_idx)))
        }
        DataType::Time32(unit) => {
            charge(cell_bytes_acc, 4)?;
            let v = match unit {
                TimeUnit::Second => array
                    .as_any()
                    .downcast_ref::<Time32SecondArray>()
                    .ok_or_else(|| DbError::Codec("Time32SecondArray downcast failed".into()))?
                    .value(row_idx),
                TimeUnit::Millisecond => array
                    .as_any()
                    .downcast_ref::<Time32MillisecondArray>()
                    .ok_or_else(|| DbError::Codec("Time32MillisecondArray downcast failed".into()))?
                    .value(row_idx),
                _ => {
                    return Err(DbError::Codec(format!(
                        "unexpected Time32 unit {unit:?}"
                    )));
                }
            };
            Ok(JsonValue::Int(v as i64))
        }
        DataType::Time64(unit) => {
            charge(cell_bytes_acc, 8)?;
            let v = match unit {
                TimeUnit::Microsecond => array
                    .as_any()
                    .downcast_ref::<Time64MicrosecondArray>()
                    .ok_or_else(|| DbError::Codec("Time64MicrosecondArray downcast failed".into()))?
                    .value(row_idx),
                TimeUnit::Nanosecond => array
                    .as_any()
                    .downcast_ref::<Time64NanosecondArray>()
                    .ok_or_else(|| DbError::Codec("Time64NanosecondArray downcast failed".into()))?
                    .value(row_idx),
                _ => {
                    return Err(DbError::Codec(format!(
                        "unexpected Time64 unit {unit:?}"
                    )));
                }
            };
            Ok(JsonValue::Int(v))
        }
        DataType::Decimal128(_, scale) => {
            let a = array
                .as_any()
                .downcast_ref::<Decimal128Array>()
                .ok_or_else(|| DbError::Codec("Arrow Decimal128Array downcast failed".into()))?;
            let raw = a.value(row_idx);
            if *scale == 0
                && let Ok(i) = i64::try_from(raw)
            {
                charge(cell_bytes_acc, 16)?;
                return Ok(JsonValue::Int(i));
            }
            let formatted = format_decimal128(raw, *scale);
            charge(cell_bytes_acc, formatted.len().max(16))?;
            Ok(JsonValue::String(formatted))
        }
        DataType::List(_) => {
            let a = array
                .as_any()
                .downcast_ref::<ListArray>()
                .ok_or_else(|| DbError::Codec("Arrow ListArray downcast failed".into()))?;
            let sub = a.value(row_idx);
            let mut out = Vec::with_capacity(sub.len());
            for i in 0..sub.len() {
                out.push(arrow_cell_to_json(
                    sub.as_ref(),
                    i,
                    cell_bytes_acc,
                    max_cell_bytes,
                )?);
            }
            Ok(JsonValue::Array(out))
        }
        DataType::LargeList(_) => {
            let a = array
                .as_any()
                .downcast_ref::<LargeListArray>()
                .ok_or_else(|| DbError::Codec("Arrow LargeListArray downcast failed".into()))?;
            let sub = a.value(row_idx);
            let mut out = Vec::with_capacity(sub.len());
            for i in 0..sub.len() {
                out.push(arrow_cell_to_json(
                    sub.as_ref(),
                    i,
                    cell_bytes_acc,
                    max_cell_bytes,
                )?);
            }
            Ok(JsonValue::Array(out))
        }
        DataType::FixedSizeList(_, _) => {
            let a = array
                .as_any()
                .downcast_ref::<FixedSizeListArray>()
                .ok_or_else(|| DbError::Codec("Arrow FixedSizeListArray downcast failed".into()))?;
            let sub = a.value(row_idx);
            let mut out = Vec::with_capacity(sub.len());
            for i in 0..sub.len() {
                out.push(arrow_cell_to_json(
                    sub.as_ref(),
                    i,
                    cell_bytes_acc,
                    max_cell_bytes,
                )?);
            }
            Ok(JsonValue::Array(out))
        }
        DataType::Struct(fields) => {
            let a = array
                .as_any()
                .downcast_ref::<StructArray>()
                .ok_or_else(|| DbError::Codec("Arrow StructArray downcast failed".into()))?;
            let mut m = BTreeMap::new();
            for (fi, field) in fields.iter().enumerate() {
                let val = arrow_cell_to_json(
                    a.column(fi).as_ref(),
                    row_idx,
                    cell_bytes_acc,
                    max_cell_bytes,
                )?;
                m.insert(field.name().clone(), val);
            }
            Ok(JsonValue::Object(m))
        }
        other => Err(DbError::Codec(format!(
            "unsupported Parquet/Arrow column data type '{other}'"
        ))),
    }
}

fn append_record_batch_rows(
    batch: &RecordBatch,
    out_rows: &mut Vec<BTreeMap<String, JsonValue>>,
    max_rows: usize,
    cell_bytes_acc: &mut usize,
    max_cell_bytes: usize,
) -> Result<()> {
    let schema = batch.schema();
    let num_rows = batch.num_rows();
    if out_rows.len().saturating_add(num_rows) > max_rows {
        return Err(DbError::PayloadTooLarge(format!(
            "external Parquet scan exceeded {max_rows} row limit"
        )));
    }
    let col_names: Vec<&str> = schema.fields().iter().map(|f| f.name().as_str()).collect();
    for r in 0..num_rows {
        let mut row_map = BTreeMap::new();
        for (ci, &col_name) in col_names.iter().enumerate() {
            let val = arrow_cell_to_json(
                batch.column(ci).as_ref(),
                r,
                cell_bytes_acc,
                max_cell_bytes,
            )?;
            row_map.insert(col_name.to_string(), val);
        }
        out_rows.push(row_map);
    }
    Ok(())
}

fn read_parquet_source_to_rows_bounded<T: ChunkReader + 'static>(
    source: T,
    projected_columns: Option<&[String]>,
    allow_missing_projected: bool,
    max_rows: usize,
    cell_bytes_acc: &mut usize,
    max_cell_bytes: usize,
) -> Result<ExternalRowSet> {
    let mut builder = ParquetRecordBatchReaderBuilder::try_new(source)
        .map_err(|e| DbError::Corruption(format!("Parquet reader open failed: {e}")))?;

    // Fast O(1) footer pre-check before decompressing any row group.
    let declared_rows = builder.metadata().file_metadata().num_rows();
    if declared_rows > 0 && usize::try_from(declared_rows).is_ok_and(|n| n > max_rows)
        || (declared_rows > 0 && usize::try_from(declared_rows).is_err())
    {
        return Err(DbError::PayloadTooLarge(format!(
            "Parquet file declares {declared_rows} rows, exceeding {max_rows} row limit"
        )));
    }

    let arrow_schema = builder.schema().clone();
    let mut missing_projected: Vec<String> = Vec::new();
    let output_columns: Vec<String> = if let Some(proj) = projected_columns {
        let mut root_indices: Vec<usize> = Vec::new();
        let mut ordered_cols: Vec<String> = Vec::new();
        for wanted in proj {
            let found = arrow_schema
                .fields()
                .iter()
                .enumerate()
                .find(|(_, f)| f.name() == wanted)
                .or_else(|| {
                    arrow_schema
                        .fields()
                        .iter()
                        .enumerate()
                        .find(|(_, f)| f.name().eq_ignore_ascii_case(wanted))
                });
            if let Some((idx, field)) = found {
                if !root_indices.contains(&idx) {
                    root_indices.push(idx);
                }
                if !ordered_cols.iter().any(|c| c == field.name()) {
                    ordered_cols.push(field.name().clone());
                }
            } else if allow_missing_projected {
                if !ordered_cols.iter().any(|c| c == wanted) {
                    ordered_cols.push(wanted.clone());
                    missing_projected.push(wanted.clone());
                }
            } else {
                return Err(DbError::InvalidArgument(format!(
                    "projected column '{wanted}' not found in Parquet schema"
                )));
            }
        }
        if proj.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        if root_indices.is_empty() {
            // All requested columns were schema-evolved columns absent from this older file.
            let num_rows = declared_rows.max(0) as usize;
            if num_rows > max_rows {
                return Err(DbError::PayloadTooLarge(format!(
                    "external Parquet scan exceeded {max_rows} row limit"
                )));
            }
            let mut rows = Vec::with_capacity(num_rows);
            for _ in 0..num_rows {
                let mut m = BTreeMap::new();
                for col in &ordered_cols {
                    *cell_bytes_acc = cell_bytes_acc.saturating_add(1);
                    if *cell_bytes_acc > max_cell_bytes {
                        return Err(DbError::PayloadTooLarge(format!(
                            "external Parquet scan exceeded {max_cell_bytes} byte decompressed cell budget"
                        )));
                    }
                    m.insert(col.clone(), JsonValue::Null);
                }
                rows.push(m);
            }
            return Ok((ordered_cols, rows));
        }
        let mask = ProjectionMask::roots(builder.parquet_schema(), root_indices);
        builder = builder.with_projection(mask);
        ordered_cols
    } else {
        arrow_schema
            .fields()
            .iter()
            .map(|f| f.name().clone())
            .collect()
    };

    // Pre-screen Parquet footer uncompressed size and dynamically size batches so a small
    // Zstd-compressed Parquet file with giant repeated strings/blobs cannot OOM a single batch!
    let mut total_uncompressed_bytes: u64 = 0;
    let mut total_meta_rows: u64 = 0;
    for rg in builder.metadata().row_groups() {
        total_uncompressed_bytes =
            total_uncompressed_bytes.saturating_add(rg.total_byte_size().max(0) as u64);
        total_meta_rows = total_meta_rows.saturating_add(rg.num_rows().max(0) as u64);
    }
    if projected_columns.is_none()
        && max_cell_bytes >= 64 * 1024
        && total_uncompressed_bytes > (max_cell_bytes as u64).saturating_mul(4)
    {
        return Err(DbError::PayloadTooLarge(format!(
            "external Parquet uncompressed footprint ({total_uncompressed_bytes} B) exceeds safety budget"
        )));
    }
    let avg_row_bytes = total_uncompressed_bytes
        .checked_div(total_meta_rows)
        .map_or(64, |v| v.max(1) as usize);
    let safe_batch_rows = ((4 * 1024 * 1024) / avg_row_bytes).clamp(32, PARQUET_READ_BATCH_ROWS);

    let reader = builder
        .with_batch_size(safe_batch_rows)
        .build()
        .map_err(|e| DbError::Corruption(format!("Parquet batch reader build failed: {e}")))?;

    let mut rows = Vec::new();
    for batch_res in reader {
        let batch = batch_res
            .map_err(|e| DbError::Corruption(format!("Parquet batch decode failed: {e}")))?;
        let start_idx = rows.len();
        append_record_batch_rows(&batch, &mut rows, max_rows, cell_bytes_acc, max_cell_bytes)?;
        if !missing_projected.is_empty() {
            for row in &mut rows[start_idx..] {
                for col in &missing_projected {
                    row.insert(col.clone(), JsonValue::Null);
                }
            }
        }
    }

    Ok((output_columns, rows))
}

/// Read an Apache Parquet byte buffer into `(column_names, row_maps)` with optional zero-copy
/// columnar projection pushdown (`ProjectionMask::roots`), enforcing `MAX_EXTERNAL_FILE_BYTES`,
/// `MAX_EXTERNAL_ROWS`, and `MAX_EXTERNAL_CELL_BYTES`.
pub fn read_parquet_bytes_to_rows(
    bytes: &[u8],
    projected_columns: Option<&[String]>,
) -> Result<ExternalRowSet> {
    if (bytes.len() as u64) > MAX_EXTERNAL_FILE_BYTES {
        return Err(DbError::PayloadTooLarge(format!(
            "Parquet payload {} bytes exceeds {MAX_EXTERNAL_FILE_BYTES} byte limit",
            bytes.len()
        )));
    }
    read_parquet_bytes_to_rows_bounded(
        bytes,
        projected_columns,
        MAX_EXTERNAL_ROWS,
        MAX_EXTERNAL_CELL_BYTES,
    )
}

/// Bounded variant of [`read_parquet_bytes_to_rows`] accepting explicit row & cell-byte caps.
pub fn read_parquet_bytes_to_rows_bounded(
    bytes: &[u8],
    projected_columns: Option<&[String]>,
    max_rows: usize,
    max_cell_bytes: usize,
) -> Result<ExternalRowSet> {
    let mut cell_bytes_acc = 0usize;
    read_parquet_source_to_rows_bounded(
        Bytes::copy_from_slice(bytes),
        projected_columns,
        false,
        max_rows,
        &mut cell_bytes_acc,
        max_cell_bytes,
    )
}

/// Read a local Apache Parquet file directly via OS `File` `ChunkReader` with optional
/// `ProjectionMask::roots` columnar pushdown, enforcing strict confinement inside
/// `allowed_local_dir`, `O_NOFOLLOW`, `MAX_EXTERNAL_FILE_BYTES`, `MAX_EXTERNAL_ROWS`, and
/// `MAX_EXTERNAL_CELL_BYTES`.
pub fn read_parquet_file_to_rows(
    path: impl AsRef<Path>,
    allowed_local_dir: &Path,
    projected_columns: Option<&[String]>,
) -> Result<ExternalRowSet> {
    read_parquet_file_to_rows_bounded(
        path,
        allowed_local_dir,
        projected_columns,
        MAX_EXTERNAL_FILE_BYTES,
        MAX_EXTERNAL_ROWS,
        MAX_EXTERNAL_CELL_BYTES,
    )
}

/// Bounded variant of [`read_parquet_file_to_rows`] accepting explicit file/row/cell caps.
pub fn read_parquet_file_to_rows_bounded(
    path: impl AsRef<Path>,
    allowed_local_dir: &Path,
    projected_columns: Option<&[String]>,
    max_file_bytes: u64,
    max_rows: usize,
    max_cell_bytes: usize,
) -> Result<ExternalRowSet> {
    let safe_path = validate_local_external_path(path.as_ref(), allowed_local_dir)?;
    let file = open_read_nofollow(&safe_path)?;
    let file_len = file.metadata().map_err(DbError::Io)?.len();
    if file_len > max_file_bytes {
        return Err(DbError::PayloadTooLarge(format!(
            "Parquet file '{}' size {file_len} bytes exceeds {max_file_bytes} byte limit",
            safe_path.display()
        )));
    }
    let mut cell_bytes_acc = 0usize;
    read_parquet_source_to_rows_bounded(
        file,
        projected_columns,
        false,
        max_rows,
        &mut cell_bytes_acc,
        max_cell_bytes,
    )
}

// =============================================================================
// Zero-Crate Pure-Rust Binary Apache Avro OCF 1.11.1 Reader (`Obj\x01`)
// =============================================================================

fn avro_read_bytes<'a>(data: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    let len_i64 = decode_i64(data, pos)?;
    if len_i64 < 0 {
        return Err(DbError::Corruption(format!(
            "negative Avro byte/string length {len_i64}"
        )));
    }
    let len = usize::try_from(len_i64)
        .map_err(|_| DbError::Corruption("Avro byte length overflow".into()))?;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| DbError::Corruption("Avro slice offset overflow".into()))?;
    if end > data.len() {
        return Err(DbError::Corruption("unexpected EOF in Avro bytes/string".into()));
    }
    let slice = &data[*pos..end];
    *pos = end;
    Ok(slice)
}

fn avro_read_string(data: &[u8], pos: &mut usize) -> Result<String> {
    let bytes = avro_read_bytes(data, pos)?;
    std::str::from_utf8(bytes)
        .map(|s| s.to_string())
        .map_err(|e| DbError::Corruption(format!("invalid UTF-8 in Avro string: {e}")))
}

fn collect_avro_named_types(
    schema: &JsonValue,
    enclosing_ns: Option<&str>,
    out: &mut BTreeMap<String, JsonValue>,
    depth: usize,
) -> Result<()> {
    if depth > MAX_AVRO_DEPTH {
        return Err(DbError::Corruption("Avro schema nesting exceeds depth cap".into()));
    }
    match schema {
        JsonValue::Array(branches) => {
            for b in branches {
                collect_avro_named_types(b, enclosing_ns, out, depth + 1)?;
            }
        }
        JsonValue::Object(obj) => {
            if let Some(ty) = obj.get("type").and_then(|v| v.as_str()) {
                match ty {
                    "record" => {
                        let ns = obj
                            .get("namespace")
                            .and_then(|v| v.as_str())
                            .or(enclosing_ns);
                        if let Some(name) = obj.get("name").and_then(|v| v.as_str()) {
                            out.insert(name.to_string(), schema.clone());
                            if let Some(ns_str) = ns
                                && !name.contains('.')
                                && !ns_str.is_empty()
                            {
                                out.insert(format!("{ns_str}.{name}"), schema.clone());
                            }
                        }
                        if let Some(fields) = obj.get("fields").and_then(|v| v.as_array()) {
                            for f in fields {
                                if let Some(ft) = f.get("type") {
                                    collect_avro_named_types(ft, ns, out, depth + 1)?;
                                }
                            }
                        }
                    }
                    "enum" | "fixed" => {
                        let ns = obj
                            .get("namespace")
                            .and_then(|v| v.as_str())
                            .or(enclosing_ns);
                        if let Some(name) = obj.get("name").and_then(|v| v.as_str()) {
                            out.insert(name.to_string(), schema.clone());
                            if let Some(ns_str) = ns
                                && !name.contains('.')
                                && !ns_str.is_empty()
                            {
                                out.insert(format!("{ns_str}.{name}"), schema.clone());
                            }
                        }
                    }
                    "array" => {
                        if let Some(items) = obj.get("items") {
                            collect_avro_named_types(items, enclosing_ns, out, depth + 1)?;
                        }
                    }
                    "map" => {
                        if let Some(values) = obj.get("values") {
                            collect_avro_named_types(values, enclosing_ns, out, depth + 1)?;
                        }
                    }
                    _ => {}
                }
            } else if let Some(inner) = obj.get("type") {
                collect_avro_named_types(inner, enclosing_ns, out, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Cumulative allocation guardrail across all recursive `decode_avro_datum` calls
/// (blocks zero-byte amplification zip-bombs such as `array<null>` or nested empty records!).
struct AvroDecodeBudget {
    remaining_nodes: usize,
    remaining_bytes: usize,
}

impl AvroDecodeBudget {
    fn new(max_bytes: usize) -> Self {
        Self {
            remaining_nodes: 2_000_000,
            remaining_bytes: max_bytes.max(64 * 1024),
        }
    }

    #[inline]
    fn charge_node(&mut self, approx_bytes: usize) -> Result<()> {
        if self.remaining_nodes == 0 {
            return Err(DbError::PayloadTooLarge(
                "Avro OCF cumulative decoded node count exceeds safety cap".into(),
            ));
        }
        self.remaining_nodes -= 1;
        let cost = approx_bytes.max(1);
        if cost > self.remaining_bytes {
            return Err(DbError::PayloadTooLarge(
                "Avro OCF cumulative decoded memory exceeds safety cap".into(),
            ));
        }
        self.remaining_bytes -= cost;
        Ok(())
    }
}

fn decode_avro_datum(
    data: &[u8],
    pos: &mut usize,
    schema: &JsonValue,
    named_types: &BTreeMap<String, JsonValue>,
    depth: usize,
    budget: &mut AvroDecodeBudget,
) -> Result<JsonValue> {
    if depth > MAX_AVRO_DEPTH {
        return Err(DbError::Corruption("Avro datum nesting exceeds depth cap".into()));
    }
    budget.charge_node(16)?;
    match schema {
        JsonValue::String(ty) => match ty.as_str() {
            "null" => Ok(JsonValue::Null),
            "boolean" => {
                if *pos >= data.len() {
                    return Err(DbError::Corruption("unexpected EOF in Avro boolean".into()));
                }
                let b = data[*pos];
                *pos += 1;
                match b {
                    0 => Ok(JsonValue::Bool(false)),
                    1 => Ok(JsonValue::Bool(true)),
                    _ => Err(DbError::Corruption(format!("invalid Avro boolean byte {b}"))),
                }
            }
            "int" => {
                let v = decode_i64(data, pos)?;
                if v < i32::MIN as i64 || v > i32::MAX as i64 {
                    return Err(DbError::Corruption(format!("Avro int out of range: {v}")));
                }
                Ok(JsonValue::Int(v))
            }
            "long" => Ok(JsonValue::Int(decode_i64(data, pos)?)),
            "float" => {
                let end = pos
                    .checked_add(4)
                    .ok_or_else(|| DbError::Corruption("Avro float offset overflow".into()))?;
                if end > data.len() {
                    return Err(DbError::Corruption("unexpected EOF in Avro float".into()));
                }
                let arr: [u8; 4] = data[*pos..end]
                    .try_into()
                    .map_err(|_| DbError::Corruption("Avro float slice mismatch".into()))?;
                *pos = end;
                let f = f32::from_le_bytes(arr) as f64;
                Ok(if f.is_finite() {
                    JsonValue::Float(f)
                } else {
                    JsonValue::Null
                })
            }
            "double" => {
                let end = pos
                    .checked_add(8)
                    .ok_or_else(|| DbError::Corruption("Avro double offset overflow".into()))?;
                if end > data.len() {
                    return Err(DbError::Corruption("unexpected EOF in Avro double".into()));
                }
                let arr: [u8; 8] = data[*pos..end]
                    .try_into()
                    .map_err(|_| DbError::Corruption("Avro double slice mismatch".into()))?;
                *pos = end;
                let f = f64::from_le_bytes(arr);
                Ok(if f.is_finite() {
                    JsonValue::Float(f)
                } else {
                    JsonValue::Null
                })
            }
            "string" => {
                let s = avro_read_string(data, pos)?;
                budget.charge_node(s.len())?;
                Ok(JsonValue::String(s))
            }
            "bytes" => {
                let b = avro_read_bytes(data, pos)?;
                budget.charge_node(b.len().saturating_mul(2))?;
                Ok(JsonValue::String(base64_encode(b)))
            }
            named => {
                let target = named_types.get(named).ok_or_else(|| {
                    DbError::Corruption(format!("unknown Avro schema type '{named}'"))
                })?;
                decode_avro_datum(data, pos, target, named_types, depth + 1, budget)
            }
        },
        JsonValue::Array(branches) => {
            let idx = decode_i64(data, pos)?;
            if idx < 0 || (idx as usize) >= branches.len() {
                return Err(DbError::Corruption(format!(
                    "Avro union branch index {idx} out of bounds (len {})",
                    branches.len()
                )));
            }
            decode_avro_datum(
                data,
                pos,
                &branches[idx as usize],
                named_types,
                depth + 1,
                budget,
            )
        }
        JsonValue::Object(obj) => {
            let Some(ty_val) = obj.get("type") else {
                return Err(DbError::Corruption("Avro schema object missing 'type'".into()));
            };
            let Some(ty) = ty_val.as_str() else {
                return decode_avro_datum(data, pos, ty_val, named_types, depth + 1, budget);
            };
            match ty {
                "record" => {
                    let fields = obj
                        .get("fields")
                        .and_then(|v| v.as_array())
                        .ok_or_else(|| {
                            DbError::Corruption("Avro record schema missing 'fields'".into())
                        })?;
                    let mut record = BTreeMap::new();
                    for f in fields {
                        let fname = f
                            .get("name")
                            .and_then(|v| v.as_str())
                            .ok_or_else(|| {
                                DbError::Corruption("Avro record field missing 'name'".into())
                            })?;
                        let ftype = f.get("type").ok_or_else(|| {
                            DbError::Corruption("Avro record field missing 'type'".into())
                        })?;
                        let val =
                            decode_avro_datum(data, pos, ftype, named_types, depth + 1, budget)?;
                        record.insert(fname.to_string(), val);
                    }
                    Ok(JsonValue::Object(record))
                }
                "enum" => {
                    let symbols = obj
                        .get("symbols")
                        .and_then(|v| v.as_array())
                        .ok_or_else(|| {
                            DbError::Corruption("Avro enum schema missing 'symbols'".into())
                        })?;
                    let idx = decode_i64(data, pos)?;
                    if idx < 0 || (idx as usize) >= symbols.len() {
                        return Err(DbError::Corruption(format!(
                            "Avro enum index {idx} out of range"
                        )));
                    }
                    let sym = symbols[idx as usize]
                        .as_str()
                        .ok_or_else(|| DbError::Corruption("Avro enum symbol not string".into()))?;
                    Ok(JsonValue::String(sym.to_string()))
                }
                "fixed" => {
                    let sz_u64 = obj
                        .get("size")
                        .and_then(|v| v.as_u64())
                        .ok_or_else(|| {
                            DbError::Corruption("Avro fixed schema missing 'size'".into())
                        })?;
                    let sz = usize::try_from(sz_u64)
                        .map_err(|_| DbError::Corruption("Avro fixed size overflow".into()))?;
                    let end = pos
                        .checked_add(sz)
                        .ok_or_else(|| DbError::Corruption("Avro fixed offset overflow".into()))?;
                    if end > data.len() {
                        return Err(DbError::Corruption("unexpected EOF in Avro fixed".into()));
                    }
                    let slice = &data[*pos..end];
                    *pos = end;
                    budget.charge_node(slice.len().saturating_mul(2))?;
                    Ok(JsonValue::String(base64_encode(slice)))
                }
                "array" => {
                    let items_schema = obj.get("items").ok_or_else(|| {
                        DbError::Corruption("Avro array schema missing 'items'".into())
                    })?;
                    let mut items = Vec::new();
                    loop {
                        let raw_count = decode_i64(data, pos)?;
                        if raw_count == 0 {
                            break;
                        }
                        let count = if raw_count < 0 {
                            let c = raw_count
                                .checked_neg()
                                .ok_or_else(|| DbError::Corruption("Avro array count overflow".into()))?;
                            let _byte_size = decode_i64(data, pos)?;
                            c as usize
                        } else {
                            raw_count as usize
                        };
                        if items.len().saturating_add(count) > MAX_AVRO_COLLECTION_ELEMS
                            || count > budget.remaining_nodes
                        {
                            return Err(DbError::PayloadTooLarge(
                                "Avro array element count exceeds safety cap".into(),
                            ));
                        }
                        for _ in 0..count {
                            items.push(decode_avro_datum(
                                data,
                                pos,
                                items_schema,
                                named_types,
                                depth + 1,
                                budget,
                            )?);
                        }
                    }
                    Ok(JsonValue::Array(items))
                }
                "map" => {
                    let vals_schema = obj.get("values").ok_or_else(|| {
                        DbError::Corruption("Avro map schema missing 'values'".into())
                    })?;
                    let mut map = BTreeMap::new();
                    loop {
                        let raw_count = decode_i64(data, pos)?;
                        if raw_count == 0 {
                            break;
                        }
                        let count = if raw_count < 0 {
                            let c = raw_count
                                .checked_neg()
                                .ok_or_else(|| DbError::Corruption("Avro map count overflow".into()))?;
                            let _byte_size = decode_i64(data, pos)?;
                            c as usize
                        } else {
                            raw_count as usize
                        };
                        if map.len().saturating_add(count) > MAX_AVRO_COLLECTION_ELEMS
                            || count > budget.remaining_nodes
                        {
                            return Err(DbError::PayloadTooLarge(
                                "Avro map entry count exceeds safety cap".into(),
                            ));
                        }
                        for _ in 0..count {
                            let k = avro_read_string(data, pos)?;
                            budget.charge_node(k.len())?;
                            let v = decode_avro_datum(
                                data,
                                pos,
                                vals_schema,
                                named_types,
                                depth + 1,
                                budget,
                            )?;
                            map.insert(k, v);
                        }
                    }
                    Ok(JsonValue::Object(map))
                }
                primitive => decode_avro_datum(
                    data,
                    pos,
                    &JsonValue::String(primitive.to_string()),
                    named_types,
                    depth + 1,
                    budget,
                ),
            }
        }
        _ => Err(DbError::Corruption("invalid Avro schema node".into())),
    }
}

/// Decoded Apache Avro OCF file header metadata and records.
#[derive(Debug, Clone)]
pub struct AvroOcfFile {
    pub metadata: BTreeMap<String, Vec<u8>>,
    pub records: Vec<JsonValue>,
}

/// Pure-Rust binary Apache Avro Object Container File (OCF 1.11.1, `Obj\x01`) decoder.
///
/// Validates `Obj\x01` magic, parses header metadata map (`avro.schema`, `avro.codec`),
/// verifies every block's trailing 16-byte sync marker, supports `"null"` and `"zstandard"`
/// codecs with bounded decompression, and decodes every datum using the embedded Avro schema.
pub fn decode_avro_ocf(bytes: &[u8], max_decompressed_bytes: usize) -> Result<AvroOcfFile> {
    if bytes.len() < 20 || &bytes[0..4] != b"Obj\x01" {
        return Err(DbError::Corruption(
            "invalid Avro OCF file: missing 'Obj\\x01' magic header".into(),
        ));
    }
    let mut pos = 4usize;

    // 1. Parse file header metadata map (`map<bytes>`).
    let mut metadata: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    loop {
        let raw_count = decode_i64(bytes, &mut pos)?;
        if raw_count == 0 {
            break;
        }
        let count = if raw_count < 0 {
            let c = raw_count
                .checked_neg()
                .ok_or_else(|| DbError::Corruption("Avro header map count overflow".into()))?;
            let _block_bytes = decode_i64(bytes, &mut pos)?;
            c as usize
        } else {
            raw_count as usize
        };
        if metadata.len().saturating_add(count) > MAX_AVRO_HEADER_ENTRIES {
            return Err(DbError::PayloadTooLarge(
                "Avro OCF header metadata entry count exceeds limit".into(),
            ));
        }
        for _ in 0..count {
            let key = avro_read_string(bytes, &mut pos)?;
            let val = avro_read_bytes(bytes, &mut pos)?.to_vec();
            metadata.insert(key, val);
        }
    }

    // 2. Read 16-byte sync marker.
    if pos.checked_add(16).is_none_or(|end| end > bytes.len()) {
        return Err(DbError::Corruption(
            "truncated Avro OCF header: missing 16-byte sync marker".into(),
        ));
    }
    let mut header_sync = [0u8; 16];
    header_sync.copy_from_slice(&bytes[pos..pos + 16]);
    pos += 16;

    // 3. Parse embedded `avro.schema` & `avro.codec`.
    let schema_bytes = metadata
        .get("avro.schema")
        .ok_or_else(|| DbError::Corruption("Avro OCF header missing 'avro.schema'".into()))?;
    let schema_str = std::str::from_utf8(schema_bytes)
        .map_err(|e| DbError::Corruption(format!("Avro OCF schema UTF-8 error: {e}")))?;
    let schema = json::parse(schema_str)?;
    let mut named_types = BTreeMap::new();
    collect_avro_named_types(&schema, None, &mut named_types, 0)?;

    let codec = metadata
        .get("avro.codec")
        .and_then(|b| std::str::from_utf8(b).ok())
        .unwrap_or("null");

    // 4. Decode all data blocks until EOF, verifying 16-byte sync marker on every block.
    let mut records = Vec::new();
    let mut total_decompressed = 0usize;
    let mut budget = AvroDecodeBudget::new(max_decompressed_bytes);
    while pos < bytes.len() {
        let obj_count_i64 = decode_i64(bytes, &mut pos)?;
        let block_len_i64 = decode_i64(bytes, &mut pos)?;
        if obj_count_i64 < 0 || block_len_i64 < 0 {
            return Err(DbError::Corruption(
                "negative Avro OCF block object count or byte length".into(),
            ));
        }
        let obj_count = usize::try_from(obj_count_i64)
            .map_err(|_| DbError::Corruption("Avro OCF object count overflow".into()))?;
        let block_len = usize::try_from(block_len_i64)
            .map_err(|_| DbError::Corruption("Avro OCF block length overflow".into()))?;
        if records.len().saturating_add(obj_count) > MAX_AVRO_RECORDS {
            return Err(DbError::PayloadTooLarge(
                "Avro OCF record count exceeds safety cap".into(),
            ));
        }
        let payload_end = pos
            .checked_add(block_len)
            .ok_or_else(|| DbError::Corruption("Avro OCF block offset overflow".into()))?;
        let sync_end = payload_end
            .checked_add(16)
            .ok_or_else(|| DbError::Corruption("Avro OCF sync offset overflow".into()))?;
        if sync_end > bytes.len() {
            return Err(DbError::Corruption(
                "truncated Avro OCF data block or missing sync marker".into(),
            ));
        }
        let raw_block = &bytes[pos..payload_end];
        let block_sync = &bytes[payload_end..sync_end];
        if block_sync != header_sync {
            return Err(DbError::Corruption(
                "Avro OCF block sync marker mismatch".into(),
            ));
        }
        pos = sync_end;

        let decompressed_owned: Vec<u8>;
        let block_slice: &[u8] = match codec {
            "null" => {
                total_decompressed = total_decompressed.saturating_add(raw_block.len());
                if total_decompressed > max_decompressed_bytes {
                    return Err(DbError::PayloadTooLarge(format!(
                        "Avro OCF decoded payload exceeds {max_decompressed_bytes} byte cap"
                    )));
                }
                raw_block
            }
            "zstandard" => {
                let remaining_cap = max_decompressed_bytes.saturating_sub(total_decompressed);
                let decoder = zstd::stream::read::Decoder::new(raw_block).map_err(|e| {
                    DbError::Corruption(format!("Avro OCF zstandard init error: {e}"))
                })?;
                let mut buf = Vec::new();
                decoder
                    .take((remaining_cap as u64).saturating_add(1))
                    .read_to_end(&mut buf)
                    .map_err(|e| {
                        DbError::Corruption(format!("Avro OCF zstandard decode error: {e}"))
                    })?;
                if buf.len() > remaining_cap {
                    return Err(DbError::PayloadTooLarge(format!(
                        "Avro OCF zstandard payload exceeds {max_decompressed_bytes} byte cap"
                    )));
                }
                total_decompressed = total_decompressed.saturating_add(buf.len());
                decompressed_owned = buf;
                &decompressed_owned
            }
            other => {
                return Err(DbError::Codec(format!(
                    "unsupported Avro OCF codec '{other}'"
                )));
            }
        };

        let mut bpos = 0usize;
        for _ in 0..obj_count {
            let rec =
                decode_avro_datum(block_slice, &mut bpos, &schema, &named_types, 0, &mut budget)?;
            records.push(rec);
        }
    }

    Ok(AvroOcfFile { metadata, records })
}

// =============================================================================
// Zero-Copy Apache Iceberg v2 Table Reader (Local FS & ObjectStore)
// =============================================================================

#[derive(Clone)]
enum IcebergSource {
    Local {
        table_root: PathBuf,
        allowed_local_dir: PathBuf,
    },
    Remote {
        scheme: String,
        table_prefix: String,
        store: Arc<dyn ObjectStore>,
    },
}

fn parse_metadata_version_num(fname: &str) -> Option<i64> {
    let rest = fname.strip_prefix('v')?.strip_suffix(".metadata.json")?;
    rest.parse::<i64>().ok()
}

fn resolve_local_iceberg_metadata_path(
    target: &Path,
    allowed_local_dir: &Path,
) -> Result<(PathBuf, PathBuf)> {
    let md = fs::symlink_metadata(target).map_err(DbError::Io)?;
    if md.file_type().is_symlink() {
        return Err(DbError::InvalidArgument(format!(
            "refusing symlinked Iceberg target '{}'",
            target.display()
        )));
    }
    if md.is_file() {
        let meta_dir = target
            .parent()
            .ok_or_else(|| DbError::InvalidArgument("metadata file has no parent".into()))?;
        let table_root = meta_dir.parent().unwrap_or(meta_dir).to_path_buf();
        return Ok((table_root, target.to_path_buf()));
    }

    let meta_dir = validate_local_external_path(&target.join("metadata"), allowed_local_dir)?;
    let hint_path = meta_dir.join("version-hint.text");
    if hint_path.exists() {
        let safe_hint = validate_local_external_path(&hint_path, allowed_local_dir)?;
        let hint_bytes = read_file_bounded_nofollow(&safe_hint, 4096)?;
        let hint_str = std::str::from_utf8(&hint_bytes)
            .map_err(|e| DbError::Corruption(format!("version-hint.text UTF-8 error: {e}")))?
            .trim();
        if let Ok(ver) = hint_str.parse::<i64>() {
            let candidate =
                validate_local_external_path(&meta_dir.join(format!("v{ver}.metadata.json")), allowed_local_dir)?;
            if candidate.exists() {
                return Ok((target.to_path_buf(), candidate));
            }
        } else if !hint_str.is_empty()
            && !hint_str.contains('/')
            && !hint_str.contains('\\')
            && !hint_str.contains("..")
        {
            let fname = if hint_str.ends_with(".metadata.json") {
                hint_str.to_string()
            } else {
                format!("{hint_str}.metadata.json")
            };
            let candidate = validate_local_external_path(&meta_dir.join(fname), allowed_local_dir)?;
            if candidate.exists() {
                return Ok((target.to_path_buf(), candidate));
            }
        }
    }

    // Fallback: pick highest `v{N}.metadata.json` in `metadata/`.
    let mut best_num: Option<(i64, PathBuf)> = None;
    let mut best_lex: Option<(String, PathBuf)> = None;
    for entry in fs::read_dir(&meta_dir).map_err(DbError::Io)? {
        let entry = entry.map_err(DbError::Io)?;
        let fname = entry.file_name().to_string_lossy().into_owned();
        if !fname.ends_with(".metadata.json") {
            continue;
        }
        let candidate = validate_local_external_path(&entry.path(), allowed_local_dir)?;
        if let Some(num) = parse_metadata_version_num(&fname) {
            if best_num.as_ref().is_none_or(|(b, _)| num > *b) {
                best_num = Some((num, candidate));
            }
        } else if best_lex.as_ref().is_none_or(|(b, _)| fname > *b) {
            best_lex = Some((fname, candidate));
        }
    }
    if let Some(p) = best_num
        .map(|(_, p)| p)
        .or_else(|| best_lex.map(|(_, p)| p))
    {
        return Ok((target.to_path_buf(), p));
    }
    Err(DbError::NotFound(format!(
        "no Iceberg metadata.json found under '{}'",
        meta_dir.display()
    )))
}

fn resolve_remote_iceberg_metadata_key(
    store: &Arc<dyn ObjectStore>,
    key: &str,
) -> Result<(String, String)> {
    let trimmed = key.trim_matches('/');
    if trimmed.ends_with(".metadata.json") {
        let prefix = trimmed
            .rsplit_once("/metadata/")
            .map(|(p, _)| p.to_string())
            .unwrap_or_default();
        return Ok((prefix, trimmed.to_string()));
    }
    let hint_key = format!("{trimmed}/metadata/version-hint.text");
    if let Ok(hint_bytes) = store.get(&hint_key)
        && let Ok(hint_str) = std::str::from_utf8(&hint_bytes)
    {
        let h = hint_str.trim();
        if let Ok(ver) = h.parse::<i64>() {
            let candidate = format!("{trimmed}/metadata/v{ver}.metadata.json");
            if store.exists(&candidate)? {
                return Ok((trimmed.to_string(), candidate));
            }
        }
    }
    let meta_prefix = format!("{trimmed}/metadata/");
    let keys = store.list(&meta_prefix)?;
    let mut best_num: Option<(i64, String)> = None;
    let mut best_lex: Option<String> = None;
    for k in keys {
        if !k.ends_with(".metadata.json") {
            continue;
        }
        let fname = k.rsplit('/').next().unwrap_or(&k);
        if let Some(num) = parse_metadata_version_num(fname) {
            if best_num.as_ref().is_none_or(|(b, _)| num > *b) {
                best_num = Some((num, k));
            }
        } else if best_lex.as_ref().is_none_or(|b| k > *b) {
            best_lex = Some(k);
        }
    }
    if let Some(meta_key) = best_num.map(|(_, k)| k).or(best_lex) {
        return Ok((trimmed.to_string(), meta_key));
    }
    Err(DbError::NotFound(format!(
        "no Iceberg metadata.json found under object-store prefix '{meta_prefix}'"
    )))
}

impl IcebergSource {
    /// Validate and resolve a manifest-list, manifest, or Parquet file URI referenced inside
    /// Iceberg metadata, enforcing strict source-domain pinning AND `allowed_local_dir` confinement!
    fn resolve_artifact_location(&self, uri: &str) -> Result<ExternalLocation> {
        reject_control_and_nul(uri, "Iceberg referenced file URI")?;
        let trimmed = uri.trim();
        match self {
            IcebergSource::Local {
                table_root,
                allowed_local_dir,
            } => {
                // If relative path without scheme, anchor inside `table_root` before validation.
                let candidate = if !trimmed.contains("://") && !trimmed.starts_with('/') {
                    if trimmed.contains("..") {
                        return Err(DbError::InvalidArgument(
                            "Iceberg manifest path cannot contain '..' traversal".into(),
                        ));
                    }
                    table_root.join(trimmed).to_string_lossy().into_owned()
                } else {
                    trimmed.to_string()
                };
                match validate_external_location(&candidate, allowed_local_dir)? {
                    ExternalLocation::LocalPath(p) => Ok(ExternalLocation::LocalPath(p)),
                    ExternalLocation::ObjectStoreUri { .. } => Err(DbError::InvalidArgument(
                        format!(
                            "local Iceberg table cannot reference remote URI '{trimmed}'"
                        ),
                    )),
                }
            }
            IcebergSource::Remote {
                scheme,
                table_prefix,
                ..
            } => {
                let candidate = if !trimmed.contains("://") && !trimmed.starts_with('/') {
                    if trimmed.contains("..") || trimmed.contains('\\') {
                        return Err(DbError::InvalidArgument(
                            "Iceberg manifest path cannot contain '..' traversal".into(),
                        ));
                    }
                    if table_prefix.is_empty() {
                        format!("{scheme}://{trimmed}")
                    } else {
                        format!("{scheme}://{table_prefix}/{trimmed}")
                    }
                } else {
                    trimmed.to_string()
                };
                // Remote tables MUST NEVER access the local filesystem!
                let Some((raw_scheme, rest)) = candidate.split_once("://") else {
                    return Err(DbError::InvalidArgument(format!(
                        "remote Iceberg table cannot reference local path '{trimmed}'"
                    )));
                };
                let lower = raw_scheme.to_ascii_lowercase();
                if !matches!(lower.as_str(), "s3" | "gs") {
                    return Err(DbError::InvalidArgument(format!(
                        "remote Iceberg table cannot reference scheme '{raw_scheme}://'"
                    )));
                }
                if rest.is_empty()
                    || rest.contains('\\')
                    || rest.split('/').any(|seg| seg == "..")
                {
                    return Err(DbError::InvalidArgument(format!(
                        "unsafe remote Iceberg artifact URI '{trimmed}'"
                    )));
                }
                let key = rest.trim_start_matches('/').to_string();
                if key.is_empty() {
                    return Err(DbError::InvalidArgument(format!(
                        "empty object-store key in '{trimmed}'"
                    )));
                }
                // Pin every remote Iceberg manifest/data artifact strictly beneath `table_prefix`
                // so a crafted manifest can NEVER read sibling tenants' objects or WAL/segments!
                if !table_prefix.is_empty() {
                    let expected_pfx = format!("{}/", table_prefix.trim_end_matches('/'));
                    if key != table_prefix.trim_end_matches('/') && !key.starts_with(&expected_pfx) {
                        return Err(DbError::InvalidArgument(format!(
                            "remote Iceberg artifact '{key}' escapes table prefix '{table_prefix}'"
                        )));
                    }
                }
                Ok(ExternalLocation::ObjectStoreUri { scheme: lower, key })
            }
        }
    }

    fn read_artifact_bytes(&self, uri: &str, max_file_bytes: u64) -> Result<Vec<u8>> {
        match (self, self.resolve_artifact_location(uri)?) {
            (IcebergSource::Local { .. }, ExternalLocation::LocalPath(p)) => {
                read_file_bounded_nofollow(&p, max_file_bytes)
            }
            (IcebergSource::Remote { store, .. }, ExternalLocation::ObjectStoreUri { key, .. }) => {
                // Bounded range fetch (`0..=max_file_bytes` -> at most `max_file_bytes + 1` bytes)
                // so a giant remote object can NEVER OOM RAM before size validation!
                let bytes = store.get_range(&key, 0, max_file_bytes)?;
                if (bytes.len() as u64) > max_file_bytes {
                    return Err(DbError::PayloadTooLarge(format!(
                        "remote Iceberg artifact '{key}' size {} bytes exceeds {max_file_bytes} byte limit",
                        bytes.len()
                    )));
                }
                Ok(bytes)
            }
            _ => Err(DbError::InvalidArgument(
                "Iceberg artifact location domain mismatch".into(),
            )),
        }
    }
}

fn extract_iceberg_schema_columns(metadata: &JsonValue) -> Vec<String> {
    let current_id = metadata
        .get("current-schema-id")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let Some(schemas) = metadata.get("schemas").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let chosen = schemas
        .iter()
        .find(|s| s.get("schema-id").and_then(|v| v.as_i64()) == Some(current_id))
        .or_else(|| schemas.first());
    let Some(schema_obj) = chosen else {
        return Vec::new();
    };
    schema_obj
        .get("fields")
        .and_then(|v| v.as_array())
        .map(|fields| {
            fields
                .iter()
                .filter_map(|f| f.get("name").and_then(|n| n.as_str()).map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Zero-copy read of an Apache Iceberg v2 table (from local filesystem OR attached `ObjectStore`)
/// returning `(column_names, rows)` with optional columnar projection pushdown.
///
/// Pipeline:
/// 1. `version-hint.text` -> `metadata/v{N}.metadata.json` (or newest `v*.metadata.json`)
/// 2. Locate `current-snapshot-id` -> snapshot `manifest-list` Avro OCF
/// 3. Decode binary Avro OCF `manifest-list` -> active DATA `manifest_path`s
/// 4. Decode each binary Avro OCF `manifest` -> active (`status != 2`) Parquet `file_path`s
/// 5. Validate EVERY referenced artifact path stays strictly inside `allowed_local_dir`
///    (or the attached `ObjectStore` for remote tables) and read via official Parquet Arrow reader!
pub fn read_iceberg_table_to_rows(
    table_location: &str,
    allowed_local_dir: &Path,
    object_store: Option<&Arc<dyn ObjectStore>>,
    projected_columns: Option<&[String]>,
) -> Result<ExternalRowSet> {
    read_iceberg_table_to_rows_bounded(
        table_location,
        allowed_local_dir,
        object_store,
        projected_columns,
        MAX_EXTERNAL_FILE_BYTES,
        MAX_EXTERNAL_ROWS,
        MAX_EXTERNAL_CELL_BYTES,
        MAX_ICEBERG_DATA_FILES,
    )
}

/// Bounded variant of [`read_iceberg_table_to_rows`] accepting explicit file, row, cell, and data-file caps.
#[allow(clippy::too_many_arguments)]
pub fn read_iceberg_table_to_rows_bounded(
    table_location: &str,
    allowed_local_dir: &Path,
    object_store: Option<&Arc<dyn ObjectStore>>,
    projected_columns: Option<&[String]>,
    max_file_bytes: u64,
    max_rows: usize,
    max_cell_bytes: usize,
    max_data_files: usize,
) -> Result<ExternalRowSet> {
    let loc = validate_external_location(table_location, allowed_local_dir)?;
    let (source, metadata_bytes) = match loc {
        ExternalLocation::LocalPath(local_path) => {
            let (table_root, meta_path) =
                resolve_local_iceberg_metadata_path(&local_path, allowed_local_dir)?;
            let bytes = read_file_bounded_nofollow(&meta_path, max_file_bytes)?;
            (
                IcebergSource::Local {
                    table_root,
                    allowed_local_dir: allowed_local_dir.to_path_buf(),
                },
                bytes,
            )
        }
        ExternalLocation::ObjectStoreUri { scheme, key } => {
            let store = object_store.ok_or_else(|| {
                DbError::InvalidArgument(format!(
                    "object_store is required to read remote Iceberg table '{table_location}'"
                ))
            })?;
            let (table_prefix, meta_key) = resolve_remote_iceberg_metadata_key(store, &key)?;
            let bytes = store.get(&meta_key)?;
            if (bytes.len() as u64) > max_file_bytes {
                return Err(DbError::PayloadTooLarge(format!(
                    "Iceberg metadata '{meta_key}' exceeds {max_file_bytes} byte limit"
                )));
            }
            (
                IcebergSource::Remote {
                    scheme,
                    table_prefix,
                    store: Arc::clone(store),
                },
                bytes,
            )
        }
    };

    let meta_str = std::str::from_utf8(&metadata_bytes)
        .map_err(|e| DbError::Corruption(format!("Iceberg metadata.json UTF-8 error: {e}")))?;
    let metadata = json::parse(meta_str)?;
    let fmt_ver = metadata
        .get("format-version")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    if fmt_ver != 1 && fmt_ver != 2 {
        return Err(DbError::Corruption(format!(
            "unsupported Iceberg metadata format-version {fmt_ver}"
        )));
    }

    let schema_columns = extract_iceberg_schema_columns(&metadata);
    let fallback_columns = if let Some(proj) = projected_columns {
        proj.to_vec()
    } else {
        schema_columns.clone()
    };

    let Some(current_snap_id) = extract_current_snapshot_id(&metadata, "main") else {
        return Ok((fallback_columns, Vec::new()));
    };

    let snapshots = metadata
        .get("snapshots")
        .and_then(|v| v.as_array())
        .ok_or_else(|| DbError::Corruption("Iceberg metadata missing 'snapshots' array".into()))?;
    let snap = snapshots
        .iter()
        .find(|s| s.get("snapshot-id").and_then(|v| v.as_i64()) == Some(current_snap_id))
        .ok_or_else(|| {
            DbError::Corruption(format!(
                "Iceberg current-snapshot-id {current_snap_id} not found in snapshots"
            ))
        })?;
    let manifest_list_uri = snap
        .get("manifest-list")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            DbError::Corruption("Iceberg snapshot missing 'manifest-list' path".into())
        })?;

    // Decode manifest-list binary Avro OCF.
    let ml_bytes = source.read_artifact_bytes(manifest_list_uri, max_file_bytes)?;
    let ml_ocf = decode_avro_ocf(&ml_bytes, max_cell_bytes.min(max_file_bytes as usize))?;

    let mut manifest_uris: Vec<String> = Vec::new();
    let max_manifests = max_data_files.max(1).saturating_mul(4);
    for rec in &ml_ocf.records {
        // Iceberg v2: content == 0 is DATA manifest, content == 1 is DELETES manifest.
        let content = rec.get("content").and_then(|v| v.as_i64()).unwrap_or(0);
        if content != 0 {
            continue;
        }
        if let Some(mpath) = rec
            .get("manifest_path")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            if manifest_uris.len() >= max_manifests {
                return Err(DbError::PayloadTooLarge(format!(
                    "Iceberg snapshot exceeds {max_manifests} manifest limit"
                )));
            }
            manifest_uris.push(mpath.to_string());
        }
    }

    // Decode each manifest binary Avro OCF and collect active (`status != 2`) Parquet data files.
    let mut data_file_uris: Vec<String> = Vec::new();
    for m_uri in &manifest_uris {
        let mf_bytes = source.read_artifact_bytes(m_uri, max_file_bytes)?;
        let mf_ocf = decode_avro_ocf(&mf_bytes, max_cell_bytes.min(max_file_bytes as usize))?;
        for entry in &mf_ocf.records {
            let status = entry.get("status").and_then(|v| v.as_i64()).unwrap_or(1);
            if status == 2 {
                // DELETED entry — skip!
                continue;
            }
            let Some(data_file) = entry.get("data_file") else {
                continue;
            };
            let content = data_file
                .get("content")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            if content != 0 {
                continue;
            }
            let file_format = data_file
                .get("file_format")
                .and_then(|v| v.as_str())
                .unwrap_or("PARQUET");
            if !file_format.eq_ignore_ascii_case("PARQUET") {
                return Err(DbError::InvalidArgument(format!(
                    "unsupported Iceberg data file format '{file_format}' (only PARQUET supported)"
                )));
            }
            let file_path = data_file
                .get("file_path")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    DbError::Corruption("Iceberg manifest entry missing data_file.file_path".into())
                })?;
            if data_file_uris.len() >= max_data_files {
                return Err(DbError::PayloadTooLarge(format!(
                    "Iceberg snapshot exceeds {max_data_files} active data file limit"
                )));
            }
            data_file_uris.push(file_path.to_string());
        }
    }

    if data_file_uris.is_empty() {
        return Ok((fallback_columns, Vec::new()));
    }

    // Validate projected columns against table schema if schema is known.
    if let Some(proj) = projected_columns
        && !schema_columns.is_empty()
    {
        for col in proj {
            if !schema_columns.iter().any(|sc| sc.eq_ignore_ascii_case(col)) {
                return Err(DbError::InvalidArgument(format!(
                    "projected column '{col}' not found in Iceberg table schema"
                )));
            }
        }
    }

    let mut result_columns: Vec<String> = Vec::new();
    let mut all_rows: Vec<BTreeMap<String, JsonValue>> = Vec::new();
    let mut cell_bytes_acc = 0usize;

    for data_uri in &data_file_uris {
        let remaining_rows = max_rows.saturating_sub(all_rows.len());
        let (cols, mut rows) = match (&source, source.resolve_artifact_location(data_uri)?) {
            (IcebergSource::Local { .. }, ExternalLocation::LocalPath(p)) => {
                let file = open_read_nofollow(&p)?;
                let file_len = file.metadata().map_err(DbError::Io)?.len();
                if file_len > max_file_bytes {
                    return Err(DbError::PayloadTooLarge(format!(
                        "Iceberg Parquet file '{}' size {file_len} exceeds {max_file_bytes} byte limit",
                        p.display()
                    )));
                }
                read_parquet_source_to_rows_bounded(
                    file,
                    projected_columns,
                    true,
                    remaining_rows,
                    &mut cell_bytes_acc,
                    max_cell_bytes,
                )?
            }
            (IcebergSource::Remote { store, .. }, ExternalLocation::ObjectStoreUri { key, .. }) => {
                let bytes = store.get(&key)?;
                if (bytes.len() as u64) > max_file_bytes {
                    return Err(DbError::PayloadTooLarge(format!(
                        "remote Iceberg Parquet file '{key}' size {} exceeds {max_file_bytes} byte limit",
                        bytes.len()
                    )));
                }
                read_parquet_source_to_rows_bounded(
                    Bytes::from(bytes),
                    projected_columns,
                    true,
                    remaining_rows,
                    &mut cell_bytes_acc,
                    max_cell_bytes,
                )?
            }
            _ => {
                return Err(DbError::InvalidArgument(
                    "Iceberg data file domain mismatch".into(),
                ));
            }
        };

        if result_columns.is_empty() {
            result_columns = cols;
        }
        all_rows.append(&mut rows);
    }

    if result_columns.is_empty() {
        result_columns = fallback_columns;
    }

    Ok((result_columns, all_rows))
}

/// Dispatch zero-copy external table read for any [`ExternalTableDef`] (`Parquet` or `Iceberg`),
/// supporting both local sandboxed files and attached `ObjectStore` (`s3://`/`gs://`).
pub fn read_external_table_to_rows(
    def: &ExternalTableDef,
    allowed_local_dir: &Path,
    object_store: Option<&Arc<dyn ObjectStore>>,
    projected_columns: Option<&[String]>,
) -> Result<ExternalRowSet> {
    match def.engine {
        ExternalTableEngine::Iceberg => read_iceberg_table_to_rows(
            &def.location,
            allowed_local_dir,
            object_store,
            projected_columns,
        ),
        ExternalTableEngine::Parquet => {
            match validate_external_location(&def.location, allowed_local_dir)? {
                ExternalLocation::LocalPath(p) => {
                    read_parquet_file_to_rows(&p, allowed_local_dir, projected_columns)
                }
                ExternalLocation::ObjectStoreUri { key, .. } => {
                    let store = object_store.ok_or_else(|| {
                        DbError::InvalidArgument(format!(
                            "object_store is required to read remote Parquet table '{}'",
                            def.name
                        ))
                    })?;
                    let bytes = store.get(&key)?;
                    read_parquet_bytes_to_rows(&bytes, projected_columns)
                }
            }
        }
    }
}

// =============================================================================
// Comprehensive & Adversarial Unit Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::arrow_parquet::{encode_zstd_parquet_bytes, write_zstd_parquet_file};
    use crate::codec::varint::encode_i64;
    use crate::storage::iceberg::{export_iceberg_v2_local, export_iceberg_v2_object_store};
    use crate::storage::object_store::InMemoryObjectStore;
    use arrow_array::builder::{
        BinaryBuilder, Date32Builder, Decimal128Builder, Float32Builder, Int16Builder,
        Int32Builder, Int8Builder, LargeStringBuilder, TimestampMicrosecondBuilder, UInt32Builder,
        UInt64Builder,
    };
    use arrow_schema::{Field, Schema};
    use parquet::arrow::ArrowWriter;

    fn fresh_temp_dir(prefix: &str) -> PathBuf {
        let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_{prefix}_{}_{}_{}",
            std::process::id(),
            seq,
            now_unix_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_iceberg_rest_catalog_full_lifecycle_occ_persistence_and_rbac() {
        let dir = fresh_temp_dir("iceberg_rest_cat");
        let cat_dir = dir.join("iceberg_catalog");
        let warehouse = format!("file://{}", cat_dir.join("warehouse").display());

        let cat = IcebergRestCatalog::open(&cat_dir, &warehouse).unwrap();

        // 1. GET /v1/config
        let (st, cfg) = cat.get_config();
        assert_eq!(st, 200);
        assert_eq!(
            cfg.get("defaults")
                .and_then(|d| d.get("warehouse"))
                .and_then(|w| w.as_str()),
            Some(warehouse.as_str())
        );
        assert_eq!(
            cfg.get("overrides")
                .and_then(|o| o.get("prefix"))
                .and_then(|p| p.as_str()),
            Some("trajectdb")
        );

        // 2. Namespace CRUD + conflict + RBAC tenant ACL
        let mut ns_props = BTreeMap::new();
        ns_props.insert("owner".into(), "team_alpha".into());
        let (st, _) = cat.create_namespace("acme", ns_props.clone());
        assert_eq!(st, 200);
        let (st, _) = cat.create_namespace("acme", BTreeMap::new());
        assert_eq!(st, 409, "duplicate namespace must return 409 Conflict");
        let (st, _) = cat.create_namespace("globex", BTreeMap::new());
        assert_eq!(st, 200);
        let (st, _) = cat.create_namespace("acme_other", BTreeMap::new());
        assert_eq!(st, 200);

        let (st, got_ns) = cat.get_namespace("acme");
        assert_eq!(st, 200);
        assert_eq!(
            got_ns
                .get("properties")
                .and_then(|p| p.get("owner"))
                .and_then(|v| v.as_str()),
            Some("team_alpha")
        );
        assert_eq!(cat.get_namespace("missing_ns").0, 404);

        // Strict RBAC namespace_allowed checks (zero-leak tenant isolation!)
        assert!(IcebergRestCatalog::namespace_allowed("acme", true, &[]));
        assert!(IcebergRestCatalog::namespace_allowed(
            "acme",
            false,
            &["*".into()]
        ));
        assert!(IcebergRestCatalog::namespace_allowed(
            "ACME",
            false,
            &["acme".into()]
        ));
        assert!(
            !IcebergRestCatalog::namespace_allowed("acme_other", false, &["acme".into()]),
            "prefix-matching tenant must NOT leak into acme_other!"
        );
        assert!(!IcebergRestCatalog::namespace_allowed(
            "globex",
            false,
            &["acme".into()]
        ));
        assert!(!IcebergRestCatalog::namespace_allowed("acme", false, &[]));

        // Tenant-filtered list_namespaces
        let (st, acme_list) = cat.list_namespaces(Some(&["acme".into()]));
        assert_eq!(st, 200);
        assert_eq!(
            acme_list
                .get("namespaces")
                .and_then(|v| v.as_array())
                .unwrap()
                .len(),
            1
        );
        let (st, all_list) = cat.list_namespaces(None);
        assert_eq!(st, 200);
        assert_eq!(
            all_list
                .get("namespaces")
                .and_then(|v| v.as_array())
                .unwrap()
                .len(),
            3
        );
        let (st, wild_list) = cat.list_namespaces(Some(&["*".into()]));
        assert_eq!(st, 200);
        assert_eq!(
            wild_list
                .get("namespaces")
                .and_then(|v| v.as_array())
                .unwrap()
                .len(),
            3
        );

        // 3. Create table + verify metadata.json on disk + duplicate 409
        let fields = vec![
            IcebergFieldDef::new(1, "trace_id", "string", true),
            IcebergFieldDef::new(2, "cost_usd", "double", false),
            IcebergFieldDef::new(3, "tokens", "long", false),
        ];
        let (st, created) =
            cat.create_table("acme", "agent_spans", fields.clone(), BTreeMap::new(), None);
        assert_eq!(st, 200);
        let meta_loc = created
            .get("metadata-location")
            .and_then(|v| v.as_str())
            .unwrap()
            .to_string();
        assert!(Path::new(&meta_loc).exists(), "v0.metadata.json must exist on disk");
        let meta_obj = created.get("metadata").unwrap();
        assert_eq!(meta_obj.get("format-version").and_then(|v| v.as_i64()), Some(2));
        assert!(meta_obj.get("table-uuid").and_then(|v| v.as_str()).is_some());
        assert_eq!(
            cat.create_table("acme", "agent_spans", fields, BTreeMap::new(), None)
                .0,
            409
        );

        // Non-empty namespace drop returns 409!
        assert_eq!(cat.drop_namespace("acme").0, 409);

        // List & load table
        let (st, tbls) = cat.list_tables("acme");
        assert_eq!(st, 200);
        let ids = tbls.get("identifiers").and_then(|v| v.as_array()).unwrap();
        assert_eq!(ids.len(), 1);
        assert_eq!(ids[0].get("name").and_then(|v| v.as_str()), Some("agent_spans"));

        let (st, loaded) = cat.load_table("acme", "agent_spans");
        assert_eq!(st, 200);
        assert_eq!(
            loaded.get("metadata-location").and_then(|v| v.as_str()),
            Some(meta_loc.as_str())
        );

        // 4. Optimistic concurrency commit_table_snapshot
        // Wrong expected snapshot on fresh empty table (expected Some(999) when actual None) -> 409!
        let (st, _) = cat.commit_table_snapshot(
            "acme",
            "agent_spans",
            Some(999),
            IcebergSnapshotCommit::append(1001, "file:///tmp/snap-1001.avro"),
        );
        assert_eq!(st, 409, "mismatched expected snapshot must return 409 Conflict");

        // Correct expected snapshot None -> succeeds with 200, seq = 1!
        let (st, c1) = cat.commit_table_snapshot(
            "acme",
            "agent_spans",
            None,
            IcebergSnapshotCommit::append(1001, "file:///tmp/snap-1001.avro"),
        );
        assert_eq!(st, 200);
        let c1_meta = c1.get("metadata").unwrap();
        assert_eq!(c1_meta.get("last-sequence-number").and_then(|v| v.as_i64()), Some(1));
        assert_eq!(c1_meta.get("current-snapshot-id").and_then(|v| v.as_i64()), Some(1001));
        assert_eq!(
            c1_meta
                .get("refs")
                .and_then(|r| r.get("main"))
                .and_then(|m| m.get("snapshot-id"))
                .and_then(|v| v.as_i64()),
            Some(1001)
        );
        let c1_loc = c1.get("metadata-location").and_then(|v| v.as_str()).unwrap();
        assert!(c1_loc.ends_with("v1.metadata.json"));
        assert!(Path::new(c1_loc).exists());

        // Stale OCC commit (still passing None instead of Some(1001)) -> 409 Conflict!
        let (st, _) = cat.commit_table_snapshot(
            "acme",
            "agent_spans",
            None,
            IcebergSnapshotCommit::append(1002, "file:///tmp/snap-1002.avro"),
        );
        assert_eq!(st, 409, "stale snapshot commit must return 409 Conflict");

        // Fresh OCC commit passing Some(1001) -> succeeds with 200, seq = 2!
        let (st, c2) = cat.commit_table_snapshot(
            "acme",
            "agent_spans",
            Some(1001),
            IcebergSnapshotCommit::append(1002, "file:///tmp/snap-1002.avro"),
        );
        assert_eq!(st, 200);
        assert_eq!(
            c2.get("metadata")
                .and_then(|m| m.get("last-sequence-number"))
                .and_then(|v| v.as_i64()),
            Some(2)
        );
        assert_eq!(
            c2.get("metadata")
                .and_then(|m| m.get("snapshot-log"))
                .and_then(|v| v.as_array())
                .unwrap()
                .len(),
            2
        );
        let hint_path = cat_dir
            .join("warehouse")
            .join("acme")
            .join("agent_spans")
            .join("metadata")
            .join("version-hint.text");
        assert_eq!(fs::read_to_string(&hint_path).unwrap().trim(), "2");

        // 5. Persistence across reopen!
        drop(cat);
        let reopened = IcebergRestCatalog::open(&cat_dir, &warehouse).unwrap();
        let (st, reloaded) = reopened.load_table("acme", "agent_spans");
        assert_eq!(st, 200);
        assert_eq!(
            reloaded
                .get("metadata")
                .and_then(|m| m.get("current-snapshot-id"))
                .and_then(|v| v.as_i64()),
            Some(1002)
        );

        // 6. Drop table then drop namespace
        assert_eq!(reopened.drop_table("acme", "agent_spans").0, 204);
        assert_eq!(reopened.drop_table("acme", "agent_spans").0, 404);
        assert_eq!(reopened.drop_namespace("acme").0, 204);
        assert_eq!(reopened.drop_namespace("acme").0, 404);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_external_parquet_roundtrip_projection_and_rich_arrow_types() {
        let dir = fresh_temp_dir("ext_parquet_rt");
        let pq_path = dir.join("telemetry.parquet");

        let cols = vec![
            "trace_id".into(),
            "model".into(),
            "tokens".into(),
            "cost_usd".into(),
            "passed".into(),
            "token_ids".into(),
        ];
        let rows = vec![
            vec![
                JsonValue::String("tr-001".into()),
                JsonValue::String("model-a".into()),
                JsonValue::Int(1250),
                JsonValue::Float(0.015),
                JsonValue::Bool(true),
                JsonValue::Array(vec![JsonValue::Int(10), JsonValue::Int(20)]),
            ],
            vec![
                JsonValue::String("tr-002".into()),
                JsonValue::Null,
                JsonValue::Null,
                JsonValue::Float(0.042),
                JsonValue::Bool(false),
                JsonValue::Null,
            ],
        ];
        write_zstd_parquet_file(&pq_path, &cols, &rows).unwrap();

        // Full scan via ExternalTableRegistry + read_external_table_to_rows
        let reg = ExternalTableRegistry::open(&dir).unwrap();
        let def = reg
            .register(
                "ext_telemetry",
                ExternalTableEngine::Parquet,
                &pq_path.to_string_lossy(),
                &dir,
            )
            .unwrap();
        assert_eq!(reg.list().unwrap().len(), 1);
        assert_eq!(reg.get("EXT_TELEMETRY").unwrap().unwrap().name, "ext_telemetry");

        let (got_cols, got_rows) = read_external_table_to_rows(&def, &dir, None, None).unwrap();
        assert_eq!(got_cols, cols);
        assert_eq!(got_rows.len(), 2);
        assert_eq!(got_rows[0].get("trace_id"), Some(&JsonValue::String("tr-001".into())));
        assert_eq!(got_rows[0].get("tokens"), Some(&JsonValue::Int(1250)));
        assert_eq!(got_rows[0].get("passed"), Some(&JsonValue::Bool(true)));
        assert_eq!(
            got_rows[0].get("token_ids"),
            Some(&JsonValue::Array(vec![JsonValue::Int(10), JsonValue::Int(20)]))
        );
        assert_eq!(got_rows[1].get("model"), Some(&JsonValue::Null));
        assert_eq!(got_rows[1].get("tokens"), Some(&JsonValue::Null));
        assert_eq!(got_rows[1].get("passed"), Some(&JsonValue::Bool(false)));

        // Column projection pushdown (reversed column order!)
        let proj = vec!["cost_usd".to_string(), "trace_id".to_string()];
        let (p_cols, p_rows) = read_parquet_file_to_rows(&pq_path, &dir, Some(&proj)).unwrap();
        assert_eq!(p_cols, proj);
        assert_eq!(p_rows.len(), 2);
        assert_eq!(p_rows[0].len(), 2);
        assert!(!p_rows[0].contains_key("model"));
        assert_eq!(p_rows[0].get("trace_id"), Some(&JsonValue::String("tr-001".into())));
        assert_eq!(p_rows[1].get("cost_usd"), Some(&JsonValue::Float(0.042)));

        // Rich Arrow types: Int8, Int16, Int32, UInt32, UInt64, Float32, LargeUtf8, Binary, Timestamp, Date32, Decimal128
        let rich_schema = Arc::new(Schema::new(vec![
            Field::new("i8", DataType::Int8, true),
            Field::new("i16", DataType::Int16, true),
            Field::new("i32", DataType::Int32, true),
            Field::new("u32", DataType::UInt32, true),
            Field::new("u64", DataType::UInt64, true),
            Field::new("f32", DataType::Float32, true),
            Field::new("lstr", DataType::LargeUtf8, true),
            Field::new("bin", DataType::Binary, true),
            Field::new("ts", DataType::Timestamp(TimeUnit::Microsecond, None), true),
            Field::new("dt", DataType::Date32, true),
            Field::new("dec", DataType::Decimal128(10, 2), true),
        ]));
        let mut i8b = Int8Builder::new();
        i8b.append_value(-7);
        let mut i16b = Int16Builder::new();
        i16b.append_value(32000);
        let mut i32b = Int32Builder::new();
        i32b.append_value(-123456);
        let mut u32b = UInt32Builder::new();
        u32b.append_value(4_000_000_000);
        let mut u64b = UInt64Builder::new();
        u64b.append_value(u64::MAX);
        let mut f32b = Float32Builder::new();
        f32b.append_value(1.5);
        let mut lsb = LargeStringBuilder::new();
        lsb.append_value("large-hello");
        let mut binb = BinaryBuilder::new();
        binb.append_value(b"\xde\xad\xbe\xef");
        let mut tsb = TimestampMicrosecondBuilder::new();
        tsb.append_value(1_700_000_000_123_456);
        let mut dtb = Date32Builder::new();
        dtb.append_value(19_700);
        let mut decb = Decimal128Builder::new().with_data_type(DataType::Decimal128(10, 2));
        decb.append_value(-12345);

        let batch = RecordBatch::try_new(
            rich_schema.clone(),
            vec![
                Arc::new(i8b.finish()),
                Arc::new(i16b.finish()),
                Arc::new(i32b.finish()),
                Arc::new(u32b.finish()),
                Arc::new(u64b.finish()),
                Arc::new(f32b.finish()),
                Arc::new(lsb.finish()),
                Arc::new(binb.finish()),
                Arc::new(tsb.finish()),
                Arc::new(dtb.finish()),
                Arc::new(decb.finish()),
            ],
        )
        .unwrap();
        let mut pq_buf = Vec::new();
        let mut writer = ArrowWriter::try_new(&mut pq_buf, rich_schema, None).unwrap();
        writer.write(&batch).unwrap();
        writer.close().unwrap();

        let (_, rich_rows) = read_parquet_bytes_to_rows(&pq_buf, None).unwrap();
        assert_eq!(rich_rows.len(), 1);
        let r0 = &rich_rows[0];
        assert_eq!(r0.get("i8"), Some(&JsonValue::Int(-7)));
        assert_eq!(r0.get("i16"), Some(&JsonValue::Int(32000)));
        assert_eq!(r0.get("i32"), Some(&JsonValue::Int(-123456)));
        assert_eq!(r0.get("u32"), Some(&JsonValue::Int(4_000_000_000)));
        assert_eq!(
            r0.get("u64"),
            Some(&JsonValue::String(u64::MAX.to_string()))
        );
        assert_eq!(r0.get("f32"), Some(&JsonValue::Float(1.5)));
        assert_eq!(r0.get("lstr"), Some(&JsonValue::String("large-hello".into())));
        assert_eq!(
            r0.get("bin"),
            Some(&JsonValue::String(base64_encode(b"\xde\xad\xbe\xef")))
        );
        assert_eq!(r0.get("ts"), Some(&JsonValue::Int(1_700_000_000_123_456)));
        assert_eq!(r0.get("dt"), Some(&JsonValue::Int(19_700)));
        assert_eq!(r0.get("dec"), Some(&JsonValue::String("-123.45".into())));

        // Verify persistence of ExternalTableRegistry across reopen & drop
        drop(reg);
        let reg2 = ExternalTableRegistry::open(&dir).unwrap();
        assert_eq!(reg2.list().unwrap().len(), 1);
        assert!(reg2.drop("ext_telemetry").unwrap());
        assert!(!reg2.drop("ext_telemetry").unwrap());
        assert!(reg2.list().unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_bidirectional_iceberg_v2_roundtrip_local_and_object_store() {
        let dir = fresh_temp_dir("iceberg_bidir");
        let table_dir = dir.join("spans_lakehouse");
        let cat_dir = dir.join("iceberg_catalog");

        let cols = vec![
            "trace_id".into(),
            "model".into(),
            "latency_ms".into(),
            "cost_usd".into(),
            "ok".into(),
        ];
        let rows = vec![
            vec![
                JsonValue::String("tr-alpha".into()),
                JsonValue::String("model-v1".into()),
                JsonValue::Int(140),
                JsonValue::Float(0.0125),
                JsonValue::Bool(true),
            ],
            vec![
                JsonValue::String("tr-beta".into()),
                JsonValue::String("model-v2".into()),
                JsonValue::Int(285),
                JsonValue::Float(0.031),
                JsonValue::Bool(false),
            ],
            vec![
                JsonValue::String("tr-gamma".into()),
                JsonValue::Null,
                JsonValue::Null,
                JsonValue::Null,
                JsonValue::Null,
            ],
        ];

        // 1. Export real Apache Iceberg v2 table (v1.metadata.json + Avro OCF manifest-list & manifest + Zstd Parquet)
        let report = export_iceberg_v2_local(&table_dir, "agent_spans", &cols, &rows).unwrap();
        let meta_text = fs::read_to_string(&report.metadata_path).unwrap();
        let meta_json = json::parse(&meta_text).unwrap();

        // 2. Register exported table live into IcebergRestCatalog
        let catalog =
            IcebergRestCatalog::open(&cat_dir, format!("file://{}", dir.display())).unwrap();
        catalog
            .register_exported_table("analytics", "agent_spans", &report, meta_json)
            .unwrap();
        let (st, loaded) = catalog.load_table("analytics", "agent_spans");
        assert_eq!(st, 200);
        assert_eq!(
            loaded
                .get("metadata")
                .and_then(|m| m.get("current-snapshot-id"))
                .and_then(|v| v.as_i64()),
            Some(report.snapshot_id)
        );

        // 3. Read back zero-copy via read_iceberg_table_to_rows (full scan + projection)
        let (read_cols, read_rows) =
            read_iceberg_table_to_rows(&report.table_location, &dir, None, None).unwrap();
        assert_eq!(read_cols, cols);
        assert_eq!(read_rows.len(), 3);
        assert_eq!(
            read_rows[0].get("trace_id"),
            Some(&JsonValue::String("tr-alpha".into()))
        );
        assert_eq!(read_rows[0].get("latency_ms"), Some(&JsonValue::Int(140)));
        assert_eq!(read_rows[0].get("cost_usd"), Some(&JsonValue::Float(0.0125)));
        assert_eq!(read_rows[0].get("ok"), Some(&JsonValue::Bool(true)));
        assert_eq!(
            read_rows[1].get("model"),
            Some(&JsonValue::String("model-v2".into()))
        );
        assert_eq!(read_rows[1].get("ok"), Some(&JsonValue::Bool(false)));
        assert_eq!(
            read_rows[2].get("trace_id"),
            Some(&JsonValue::String("tr-gamma".into()))
        );
        assert_eq!(read_rows[2].get("model"), Some(&JsonValue::Null));
        assert_eq!(read_rows[2].get("latency_ms"), Some(&JsonValue::Null));

        // Projected Iceberg scan
        let proj = vec!["trace_id".into(), "ok".into()];
        let (p_cols, p_rows) =
            read_iceberg_table_to_rows(&report.table_location, &dir, None, Some(&proj)).unwrap();
        assert_eq!(p_cols, proj);
        assert_eq!(p_rows.len(), 3);
        assert_eq!(p_rows[0].len(), 2);
        assert_eq!(p_rows[0].get("ok"), Some(&JsonValue::Bool(true)));

        // 4. Remote ObjectStore bidirectional Iceberg v2 roundtrip (s3:// via InMemoryObjectStore!)
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::default());
        let remote_rep =
            export_iceberg_v2_object_store(&store, "lakehouse", "remote_spans", &cols, &rows)
                .unwrap();
        let (r_cols, r_rows) =
            read_iceberg_table_to_rows(&remote_rep.table_location, &dir, Some(&store), None)
                .unwrap();
        assert_eq!(r_cols, cols);
        assert_eq!(r_rows.len(), 3);
        assert_eq!(r_rows, read_rows);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_adversarial_security_traversal_symlink_ssrf_and_malicious_manifest() {
        let dir = fresh_temp_dir("iceberg_sec");
        let allowed = dir.join("sandbox");
        let outside = dir.join("outside");
        fs::create_dir_all(&allowed).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let secret_pq = outside.join("secret.parquet");
        write_zstd_parquet_file(
            &secret_pq,
            &["secret".into()],
            &[vec![JsonValue::String("top-secret".into())]],
        )
        .unwrap();

        // 1. Invalid Iceberg identifiers MUST be rejected!
        for bad in [
            "",
            "../evil",
            "a/b",
            "a\\b",
            "foo%20bar",
            "bad\0null",
            "ctrl\nchar",
            "has.dot",
            "..",
            &"a".repeat(129),
        ] {
            assert!(
                validate_iceberg_ident(bad).is_err(),
                "must reject invalid ident: {bad:?}"
            );
        }
        assert!(validate_iceberg_ident("valid_ns-01").is_ok());

        // 2. Path traversal, outside absolute paths, and SSRF schemes MUST be rejected!
        assert!(validate_external_location("../../etc/passwd", &allowed).is_err());
        assert!(validate_external_location("/etc/passwd", &allowed).is_err());
        assert!(validate_external_location("file:///etc/passwd", &allowed).is_err());
        assert!(validate_external_location("file://localhost/etc/passwd", &allowed).is_err());
        assert!(
            validate_external_location(&secret_pq.to_string_lossy(), &allowed).is_err(),
            "file outside allowed_local_dir must be rejected"
        );
        for ssrf in [
            "http://169.254.169.254/latest/meta-data/",
            "https://example.com/evil.parquet",
            "ftp://example.com/a.parquet",
            "gopher://127.0.0.1:6379/_INFO",
            "http:169.254.169.254",
            "s3://bucket/../../etc/passwd",
            "gs://bucket/a\0b.parquet",
        ] {
            assert!(
                validate_external_location(ssrf, &allowed).is_err(),
                "must reject SSRF/traversal URI: {ssrf}"
            );
        }

        // Valid object store URIs parse cleanly as ObjectStoreUri (never raw HTTP!)
        assert_eq!(
            validate_external_location("gs://demo-bucket/prefix/data.parquet", &allowed).unwrap(),
            ExternalLocation::ObjectStoreUri {
                scheme: "gs".into(),
                key: "demo-bucket/prefix/data.parquet".into()
            }
        );
        assert_eq!(
            validate_external_location("s3://demo-bucket/prefix/data.parquet", &allowed).unwrap(),
            ExternalLocation::ObjectStoreUri {
                scheme: "s3".into(),
                key: "demo-bucket/prefix/data.parquet".into()
            }
        );

        // 3. Symlink escape outside allowed_local_dir MUST be rejected!
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let evil_link = allowed.join("escape.parquet");
            symlink(&secret_pq, &evil_link).unwrap();
            assert!(
                validate_external_location(&evil_link.to_string_lossy(), &allowed).is_err(),
                "symlink to outside file must be rejected"
            );
            assert!(
                read_parquet_file_to_rows(&evil_link, &allowed, None).is_err(),
                "read_parquet_file_to_rows must reject symlink escape"
            );

            let evil_dir_link = allowed.join("dir_escape");
            symlink(&outside, &evil_dir_link).unwrap();
            assert!(
                validate_external_location(
                    &evil_dir_link.join("secret.parquet").to_string_lossy(),
                    &allowed
                )
                .is_err(),
                "directory symlink escape must be rejected"
            );
        }

        // 4. Malicious Iceberg manifest pointing `file_path` outside `allowed_local_dir` MUST be rejected!
        let evil_table = allowed.join("evil_iceberg");
        let rep = export_iceberg_v2_local(
            &evil_table,
            "evil_tbl",
            &["k".into()],
            &[vec![JsonValue::String("ok".into())]],
        )
        .unwrap();

        // Forge a syntactically valid Avro OCF manifest whose `data_file.file_path` points to `secret_pq` outside `allowed`!
        let manifest_schema = r#"{"type":"record","name":"manifest_entry","fields":[{"name":"status","type":"int"},{"name":"data_file","type":{"type":"record","name":"r2","fields":[{"name":"content","type":"int"},{"name":"file_path","type":"string"},{"name":"file_format","type":"string"}]}}]}"#;
        let mut datum = Vec::new();
        encode_i64(1, &mut datum); // status = ADDED
        encode_i64(0, &mut datum); // content = DATA
        let evil_uri = format!("file://{}", secret_pq.display());
        encode_i64(evil_uri.len() as i64, &mut datum);
        datum.extend_from_slice(evil_uri.as_bytes());
        encode_i64(7, &mut datum);
        datum.extend_from_slice(b"PARQUET");

        let sync = [0x42u8; 16];
        let mut evil_ocf = Vec::new();
        evil_ocf.extend_from_slice(b"Obj\x01");
        encode_i64(2, &mut evil_ocf);
        encode_i64(11, &mut evil_ocf);
        evil_ocf.extend_from_slice(b"avro.schema");
        encode_i64(manifest_schema.len() as i64, &mut evil_ocf);
        evil_ocf.extend_from_slice(manifest_schema.as_bytes());
        encode_i64(10, &mut evil_ocf);
        evil_ocf.extend_from_slice(b"avro.codec");
        encode_i64(4, &mut evil_ocf);
        evil_ocf.extend_from_slice(b"null");
        evil_ocf.push(0x00);
        evil_ocf.extend_from_slice(&sync);
        encode_i64(1, &mut evil_ocf);
        encode_i64(datum.len() as i64, &mut evil_ocf);
        evil_ocf.extend_from_slice(&datum);
        evil_ocf.extend_from_slice(&sync);

        fs::write(&rep.manifest_path, &evil_ocf).unwrap();
        let err = read_iceberg_table_to_rows(&rep.table_location, &allowed, None, None)
            .expect_err("malicious Iceberg manifest referencing outside file MUST fail!");
        assert!(
            matches!(err, DbError::InvalidArgument(_)),
            "expected InvalidArgument for sandbox escape, got: {err:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_zip_bomb_row_and_cell_byte_caps_enforced() {
        let cols = vec!["id".into(), "payload".into()];
        let rows: Vec<Vec<JsonValue>> = (0..50)
            .map(|i| vec![JsonValue::Int(i), JsonValue::String("X".repeat(256))])
            .collect();
        let pq_bytes = encode_zstd_parquet_bytes(&cols, &rows).unwrap();

        // Row cap enforcement (50 rows > cap 10)
        let row_err = read_parquet_bytes_to_rows_bounded(&pq_bytes, None, 10, 1024 * 1024)
            .expect_err("must reject when row count exceeds max_rows");
        assert!(matches!(row_err, DbError::PayloadTooLarge(_)));

        // Decompressed cell-byte zip-bomb cap enforcement (50 * ~264 bytes > cap 1024)
        let cell_err = read_parquet_bytes_to_rows_bounded(&pq_bytes, None, 1000, 1024)
            .expect_err("must reject when decompressed cell bytes exceed max_cell_bytes");
        assert!(matches!(cell_err, DbError::PayloadTooLarge(_)));

        // Within bounds succeeds cleanly
        let (_, ok_rows) = read_parquet_bytes_to_rows_bounded(&pq_bytes, None, 100, 65536).unwrap();
        assert_eq!(ok_rows.len(), 50);

        // Corrupt Avro sync marker must be rejected!
        let mut bad_avro = b"Obj\x01".to_vec();
        bad_avro.extend_from_slice(&[0u8; 32]);
        assert!(decode_avro_ocf(&bad_avro, 1024).is_err());
    }

    #[test]
    fn test_concurrent_occ_commits_exactly_one_winner() {
        let dir = fresh_temp_dir("iceberg_occ_race");
        let cat = Arc::new(
            IcebergRestCatalog::open(dir.join("cat"), "file:///tmp/wh").unwrap(),
        );
        assert_eq!(cat.create_namespace("race_ns", BTreeMap::new()).0, 200);
        let fields = vec![IcebergFieldDef::new(0, "id", "long", true)];
        assert_eq!(
            cat.create_table("race_ns", "race_tbl", fields, BTreeMap::new(), None)
                .0,
            200
        );

        // Empty newly-created table is also readable zero-copy with exact schema and 0 rows!
        let (_, loaded) = cat.load_table("race_ns", "race_tbl");
        let meta_loc = loaded
            .get("metadata-location")
            .and_then(|v| v.as_str())
            .unwrap();
        let (empty_cols, empty_rows) =
            read_iceberg_table_to_rows(meta_loc, &dir, None, None).unwrap();
        assert_eq!(empty_cols, vec!["id".to_string()]);
        assert!(empty_rows.is_empty());

        // 8 concurrent writers race with expected_snapshot_id = None -> EXACTLY 1 wins (200), 7 get 409!
        let mut handles = Vec::new();
        for tid in 1i64..=8 {
            let c = Arc::clone(&cat);
            handles.push(std::thread::spawn(move || {
                c.commit_table_snapshot(
                    "race_ns",
                    "race_tbl",
                    None,
                    IcebergSnapshotCommit::append(
                        5000 + tid,
                        format!("file:///tmp/snap-{tid}.avro"),
                    ),
                )
                .0
            }));
        }
        let statuses: Vec<u16> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let winners = statuses.iter().filter(|&&s| s == 200).count();
        let conflicts = statuses.iter().filter(|&&s| s == 409).count();
        assert_eq!(winners, 1, "exactly one concurrent OCC writer must win");
        assert_eq!(conflicts, 7, "all 7 losing OCC writers must receive 409 Conflict");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_iceberg_multi_file_deleted_status_zstd_avro_and_cross_domain_pinning() {
        let dir = fresh_temp_dir("iceberg_multi");
        let allowed = dir.join("sandbox");
        let sibling_evil = dir.join("sandbox_evil");
        fs::create_dir_all(&allowed).unwrap();
        fs::create_dir_all(&sibling_evil).unwrap();

        // Sibling prefix directory MUST NOT bypass `starts_with`!
        let sibling_pq = sibling_evil.join("leak.parquet");
        write_zstd_parquet_file(
            &sibling_pq,
            &["x".into()],
            &[vec![JsonValue::Int(999)]],
        )
        .unwrap();
        assert!(
            validate_external_location(&sibling_pq.to_string_lossy(), &allowed).is_err(),
            "sibling prefix dir sandbox_evil must NOT pass sandbox containment!"
        );

        // ExternalTableRegistry rejects reserved built-in table names & SSRF locations!
        let reg = ExternalTableRegistry::open(&allowed).unwrap();
        assert!(reg
            .register("spans", ExternalTableEngine::Parquet, "s3://b/k.parquet", &allowed)
            .is_err());
        assert!(reg
            .register(
                "evil_ssrf",
                ExternalTableEngine::Parquet,
                "http://169.254.169.254/latest/meta-data/",
                &allowed
            )
            .is_err());

        // Multi-file Iceberg v2 table with EXISTING (0), ADDED (1), and DELETED (2) entries in a Zstd Avro OCF manifest!
        let tbl_dir = allowed.join("multi_tbl");
        let data_dir = tbl_dir.join("data");
        let meta_dir = tbl_dir.join("metadata");
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&meta_dir).unwrap();

        let p1 = data_dir.join("part1.parquet");
        let p2 = data_dir.join("part2.parquet");
        let p_del = data_dir.join("deleted.parquet");
        let cols = vec!["id".into(), "tag".into()];
        write_zstd_parquet_file(&p1, &cols, &[vec![JsonValue::Int(1), JsonValue::String("existing".into())]]).unwrap();
        write_zstd_parquet_file(&p2, &cols, &[vec![JsonValue::Int(2), JsonValue::String("added".into())]]).unwrap();
        write_zstd_parquet_file(&p_del, &cols, &[vec![JsonValue::Int(99), JsonValue::String("deleted".into())]]).unwrap();

        let write_str = |s: &str, out: &mut Vec<u8>| {
            encode_i64(s.len() as i64, out);
            out.extend_from_slice(s.as_bytes());
        };
        let manifest_schema = r#"{"type":"record","name":"manifest_entry","fields":[{"name":"status","type":"int"},{"name":"data_file","type":{"type":"record","name":"r2","fields":[{"name":"content","type":"int"},{"name":"file_path","type":"string"},{"name":"file_format","type":"string"}]}}]}"#;
        let mut raw_records = Vec::new();
        for (status, path) in [(0i64, &p1), (1i64, &p2), (2i64, &p_del)] {
            encode_i64(status, &mut raw_records);
            encode_i64(0, &mut raw_records); // content = DATA
            let uri = format!("file://{}", path.display());
            write_str(&uri, &mut raw_records);
            write_str("PARQUET", &mut raw_records);
        }
        let zstd_block = zstd::bulk::compress(&raw_records, 3).unwrap();
        let sync = [0x99u8; 16];
        let mut mf_ocf = Vec::new();
        mf_ocf.extend_from_slice(b"Obj\x01");
        encode_i64(2, &mut mf_ocf);
        write_str("avro.schema", &mut mf_ocf);
        write_str(manifest_schema, &mut mf_ocf);
        write_str("avro.codec", &mut mf_ocf);
        write_str("zstandard", &mut mf_ocf);
        mf_ocf.push(0x00);
        mf_ocf.extend_from_slice(&sync);
        encode_i64(3, &mut mf_ocf); // 3 records in block
        encode_i64(zstd_block.len() as i64, &mut mf_ocf);
        mf_ocf.extend_from_slice(&zstd_block);
        mf_ocf.extend_from_slice(&sync);

        let mf_path = meta_dir.join("m0.avro");
        fs::write(&mf_path, &mf_ocf).unwrap();

        let ml_schema = r#"{"type":"record","name":"manifest_file","fields":[{"name":"manifest_path","type":"string"},{"name":"content","type":"int"}]}"#;
        let mut ml_datum = Vec::new();
        write_str(&format!("file://{}", mf_path.display()), &mut ml_datum);
        encode_i64(0, &mut ml_datum); // DATA manifest
        let mut ml_ocf = Vec::new();
        ml_ocf.extend_from_slice(b"Obj\x01");
        encode_i64(2, &mut ml_ocf);
        write_str("avro.schema", &mut ml_ocf);
        write_str(ml_schema, &mut ml_ocf);
        write_str("avro.codec", &mut ml_ocf);
        write_str("null", &mut ml_ocf);
        ml_ocf.push(0x00);
        ml_ocf.extend_from_slice(&sync);
        encode_i64(1, &mut ml_ocf);
        encode_i64(ml_datum.len() as i64, &mut ml_ocf);
        ml_ocf.extend_from_slice(&ml_datum);
        ml_ocf.extend_from_slice(&sync);

        let ml_path = meta_dir.join("snap-1.avro");
        fs::write(&ml_path, &ml_ocf).unwrap();

        let meta_json = format!(
            r#"{{"format-version":2,"current-schema-id":0,"schemas":[{{"schema-id":0,"type":"struct","fields":[{{"id":1,"name":"id","required":false,"type":"long"}},{{"id":2,"name":"tag","required":false,"type":"string"}}]}}],"current-snapshot-id":777,"snapshots":[{{"snapshot-id":777,"manifest-list":"file://{}"}}]}}"#,
            ml_path.display()
        );
        fs::write(meta_dir.join("v1.metadata.json"), meta_json).unwrap();
        fs::write(meta_dir.join("version-hint.text"), "1\n").unwrap();

        let (got_cols, got_rows) =
            read_iceberg_table_to_rows(&tbl_dir.to_string_lossy(), &allowed, None, None).unwrap();
        assert_eq!(got_cols, cols);
        assert_eq!(got_rows.len(), 2, "DELETED (status=2) Parquet file must be excluded!");
        assert_eq!(got_rows[0].get("tag"), Some(&JsonValue::String("existing".into())));
        assert_eq!(got_rows[1].get("tag"), Some(&JsonValue::String("added".into())));

        // Bounded data-file cap enforcement (2 active files > max_data_files 1)
        let cap_err = read_iceberg_table_to_rows_bounded(
            &tbl_dir.to_string_lossy(),
            &allowed,
            None,
            None,
            MAX_EXTERNAL_FILE_BYTES,
            MAX_EXTERNAL_ROWS,
            MAX_EXTERNAL_CELL_BYTES,
            1,
        )
        .expect_err("must reject when active data files exceed max_data_files");
        assert!(matches!(cap_err, DbError::PayloadTooLarge(_)));

        // Cross-domain pinning: remote s3:// Iceberg metadata referencing local file:// MUST be rejected!
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::default());
        let evil_remote_meta = format!(
            r#"{{"format-version":2,"current-schema-id":0,"schemas":[],"current-snapshot-id":1,"snapshots":[{{"snapshot-id":1,"manifest-list":"file://{}"}}]}}"#,
            ml_path.display()
        );
        store
            .put("evil_remote/metadata/v1.metadata.json", evil_remote_meta.as_bytes())
            .unwrap();
        store
            .put("evil_remote/metadata/version-hint.text", b"1\n")
            .unwrap();
        let cross_err =
            read_iceberg_table_to_rows("s3://evil_remote", &allowed, Some(&store), None)
                .expect_err("remote s3:// Iceberg table referencing local file:// MUST be rejected!");
        assert!(matches!(cross_err, DbError::InvalidArgument(_)));

        let _ = fs::remove_dir_all(&dir);
    }
}
