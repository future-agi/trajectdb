//! ClickHouse-compatible In-Memory Dictionaries (`CREATE DICTIONARY`,
//! `dictGet`, `dictGetOrDefault`, `dictHas`, `RELOAD DICTIONARY`,
//! `DROP DICTIONARY`) persisted atomically to `<data_dir>/dictionaries/<name>.json`.
//!
//! Hardened for production multi-tenant deployments:
//! - Multi-tenant ownership (`owner_role`, `tenant_scope`) + `check_owner_access` (P0 #6)
//! - Admin-gated `FILE` (`JsonFile`) dictionaries with canonicalized allowlist,
//!   `is_file()` device/FIFO rejection, `MAX_DICT_FILE_BYTES = 32 MiB` bounded reads
//!   via `Read::take(limit + 1)` executed OUTSIDE the store write lock (P0 #8)
//! - `LIFETIME` TTL auto-refresh (`last_loaded_epoch_secs`)
//! - Per-dictionary and per-row tenant RLS filtering (`dict_get_scoped`,
//!   `dict_get_or_default_scoped`, `dict_has_scoped`, `reload_dictionary_from_table_scoped`)
//! - Single-file corrupt quarantine on startup so one bad file never bricks DB open.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(test)]
use std::sync::Mutex;
use std::sync::{Arc, OnceLock, RwLock};

use crate::codec::json::{self, JsonValue};
use crate::crypto::aead::{is_aead_envelope, KeyRing};
use crate::error::{DbError, Result};
use crate::model::ids::now_unix_nanos;
use crate::security::{GrantedRole, RlsPolicy};
use crate::storage::custom_tables::{
    atomic_write_bytes, check_create_owner, check_owner_access, quarantine_corrupt_file,
    remove_file_if_exists, validate_identifier, CustomTableStore,
};

/// Ownership, schema, and unique identity metadata for a custom table backing a dictionary source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceTableMeta {
    pub owner_role: Option<String>,
    pub tenant_scope: Option<String>,
    pub declared_columns_lower: HashSet<String>,
    pub allow_extra_columns: bool,
    pub table_uuid: String,
    pub created_ns: u64,
}

impl SourceTableMeta {
    /// Stable identity string disambiguating `DROP TABLE` + `CREATE TABLE` recreations under the
    /// same table name (even on legacy pre-UUID metadata via `created_ns`).
    pub fn identity(&self) -> String {
        source_table_identity(&self.table_uuid, self.created_ns)
    }
}

#[inline]
fn source_table_identity(table_uuid: &str, created_ns: u64) -> String {
    if !table_uuid.is_empty() {
        table_uuid.to_string()
    } else {
        format!("legacy:{created_ns}")
    }
}

/// Sentinel identity recorded when a backing source table is dropped or renamed so stale cached
/// dictionary rows can never be re-exposed if a different table is created under the same name.
const INVALIDATED_SOURCE_IDENTITY: &str = "__invalidated__";

/// Caller RBAC + RLS authorization snapshot for dictionary reads (`dictGet*`, `dictHas`).
///
/// Captured once per query from the auth cache so per-row lookups take no database locks
/// and enforce source-table `SELECT` grants, dictionary/source ownership, and row policies.
/// Source-table metadata is populated lazily on first dictionary access (or warmed ahead of
/// DML write locks via [`Self::warm_source_table_meta`]).
pub struct DictReadScope {
    pub role_name: String,
    pub is_superuser: bool,
    pub is_admin: bool,
    pub tenant_scope: Option<String>,
    pub grants: Arc<GrantedRole>,
    /// Active RLS policies bound to this role (table-specific, `spans`, and wildcard `*`).
    pub rls_policies: Vec<RlsPolicy>,
    source_table_meta: OnceLock<HashMap<String, SourceTableMeta>>,
    custom_tables: Option<Arc<CustomTableStore>>,
}

impl DictReadScope {
    pub fn new(
        role_name: String,
        is_superuser: bool,
        is_admin: bool,
        tenant_scope: Option<String>,
        grants: Arc<GrantedRole>,
        rls_policies: Vec<RlsPolicy>,
        custom_tables: Option<Arc<CustomTableStore>>,
    ) -> Self {
        Self {
            role_name,
            is_superuser,
            is_admin,
            tenant_scope,
            grants,
            rls_policies,
            source_table_meta: OnceLock::new(),
            custom_tables,
        }
    }

    #[cfg(test)]
    fn with_static_meta(
        role_name: String,
        is_superuser: bool,
        is_admin: bool,
        tenant_scope: Option<String>,
        grants: Arc<GrantedRole>,
        rls_policies: Vec<RlsPolicy>,
        meta: HashMap<String, SourceTableMeta>,
    ) -> Self {
        let cell = OnceLock::new();
        let _ = cell.set(meta);
        Self {
            role_name,
            is_superuser,
            is_admin,
            tenant_scope,
            grants,
            rls_policies,
            source_table_meta: cell,
            custom_tables: None,
        }
    }

    /// Populate the source-table metadata cache eagerly (call before entering DML table write locks).
    pub fn warm_source_table_meta(&self) {
        let _ = self.source_table_meta_map();
    }

    fn source_table_meta_map(&self) -> &HashMap<String, SourceTableMeta> {
        self.source_table_meta.get_or_init(|| {
            self.custom_tables
                .as_ref()
                .and_then(|ct| ct.source_table_meta_snapshot().ok())
                .unwrap_or_default()
        })
    }

    fn source_table_meta(&self, table_low: &str) -> Option<&SourceTableMeta> {
        self.source_table_meta_map().get(table_low)
    }
}

#[inline]
fn dict_read_denied(role_name: &str, dict_name: &str) -> DbError {
    DbError::PermissionDenied(format!(
        "permission denied for role '{role_name}' on dictionary '{dict_name}'"
    ))
}

/// Maximum file size permitted for `FILE` (`JsonFile`) dictionary sources (32 MiB, P0 #8).
pub const MAX_DICT_FILE_BYTES: u64 = 32 * 1024 * 1024;

/// Maximum distinct undeclared source column names tracked per table-backed dictionary for
/// `ON spans` policy matching. Exceeding this cap marks the dictionary overflowed (fail-closed).
const MAX_OBSERVED_EXTRA_COLS: usize = 1024;

/// ClickHouse dictionary memory layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DictionaryLayout {
    /// Single unsigned integer primary key (`LAYOUT(FLAT())`).
    Flat,
    /// Single primary key in an O(1) hash table (`LAYOUT(HASHED())`).
    Hashed,
    /// Single or composite primary key in a hash table (`LAYOUT(COMPLEX_KEY_HASHED())`).
    ComplexKeyHashed,
}

impl DictionaryLayout {
    pub fn as_str(&self) -> &'static str {
        match self {
            DictionaryLayout::Flat => "FLAT",
            DictionaryLayout::Hashed => "HASHED",
            DictionaryLayout::ComplexKeyHashed => "COMPLEX_KEY_HASHED",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "FLAT" => Ok(DictionaryLayout::Flat),
            "HASHED" => Ok(DictionaryLayout::Hashed),
            "COMPLEX_KEY_HASHED" | "COMPLEXKEYHASHED" => Ok(DictionaryLayout::ComplexKeyHashed),
            other => Err(DbError::InvalidArgument(format!(
                "unsupported dictionary layout '{other}'"
            ))),
        }
    }
}

/// Attribute data type inside a ClickHouse dictionary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DictionaryAttrType {
    String,
    Int64,
    UInt64,
    Float64,
    Bool,
    DateTime64,
    Uuid,
    Nullable(Box<DictionaryAttrType>),
}

impl DictionaryAttrType {
    pub fn as_ch_str(&self) -> String {
        match self {
            DictionaryAttrType::String => "String".into(),
            DictionaryAttrType::Int64 => "Int64".into(),
            DictionaryAttrType::UInt64 => "UInt64".into(),
            DictionaryAttrType::Float64 => "Float64".into(),
            DictionaryAttrType::Bool => "Bool".into(),
            DictionaryAttrType::DateTime64 => "DateTime64(6)".into(),
            DictionaryAttrType::Uuid => "UUID".into(),
            DictionaryAttrType::Nullable(inner) => format!("Nullable({})", inner.as_ch_str()),
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        let s = raw.trim();
        if s.len() > 10 && s[..8].eq_ignore_ascii_case("nullable") {
            let rest = s[8..].trim();
            if rest.starts_with('(') && rest.ends_with(')') {
                return Ok(DictionaryAttrType::Nullable(Box::new(Self::parse(
                    &rest[1..rest.len() - 1],
                )?)));
            }
        }
        let lower = s.to_ascii_lowercase();
        if lower.starts_with("datetime") {
            return Ok(DictionaryAttrType::DateTime64);
        }
        match lower.as_str() {
            "string" | "text" => Ok(DictionaryAttrType::String),
            "uuid" => Ok(DictionaryAttrType::Uuid),
            "int8" | "int16" | "int32" | "int64" | "int" => Ok(DictionaryAttrType::Int64),
            "uint8" | "uint16" | "uint32" | "uint64" => Ok(DictionaryAttrType::UInt64),
            "float32" | "float64" | "float" | "double" => Ok(DictionaryAttrType::Float64),
            "bool" | "boolean" => Ok(DictionaryAttrType::Bool),
            _ => Err(DbError::InvalidArgument(format!(
                "unsupported dictionary attribute type '{s}'"
            ))),
        }
    }

    pub fn is_nullable(&self) -> bool {
        matches!(self, DictionaryAttrType::Nullable(_))
    }

    pub(crate) fn coerce(&self, v: &JsonValue) -> DictValue {
        if matches!(v, JsonValue::Null) {
            return DictValue::Null;
        }
        match self {
            DictionaryAttrType::Nullable(inner) => inner.coerce(v),
            DictionaryAttrType::String | DictionaryAttrType::Uuid => match v {
                JsonValue::String(s) => DictValue::String(s.clone()),
                other => DictValue::String(other.to_canonical_string()),
            },
            DictionaryAttrType::Int64 | DictionaryAttrType::DateTime64 => v
                .as_i64()
                .map(DictValue::Int64)
                .unwrap_or_else(|| DictValue::String(v.to_canonical_string())),
            DictionaryAttrType::UInt64 => v
                .as_u64()
                .map(DictValue::UInt64)
                .unwrap_or(DictValue::UInt64(0)),
            DictionaryAttrType::Float64 => v
                .as_f64()
                .filter(|f| f.is_finite())
                .map(DictValue::Float64)
                .unwrap_or(DictValue::Float64(0.0)),
            DictionaryAttrType::Bool => match v {
                JsonValue::Bool(b) => DictValue::Bool(*b),
                JsonValue::Int(i) => DictValue::Bool(*i != 0),
                JsonValue::String(s) => {
                    DictValue::Bool(s == "1" || s.eq_ignore_ascii_case("true"))
                }
                _ => DictValue::Bool(false),
            },
        }
    }
}

/// Typed value stored in or returned from a ClickHouse dictionary.
#[derive(Debug, Clone, PartialEq)]
pub enum DictValue {
    Null,
    String(String),
    Int64(i64),
    UInt64(u64),
    Float64(f64),
    Bool(bool),
}

impl DictValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            DictValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            DictValue::Int64(i) => Some(*i),
            DictValue::UInt64(u) => i64::try_from(*u).ok(),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            DictValue::UInt64(u) => Some(*u),
            DictValue::Int64(i) if *i >= 0 => Some(*i as u64),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            DictValue::Float64(f) => Some(*f),
            DictValue::Int64(i) => Some(*i as f64),
            DictValue::UInt64(u) => Some(*u as f64),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            DictValue::Bool(b) => Some(*b),
            DictValue::Int64(i) => Some(*i != 0),
            DictValue::UInt64(u) => Some(*u != 0),
            _ => None,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, DictValue::Null)
    }

    pub fn to_key_string(&self) -> String {
        match self {
            DictValue::Null => String::new(),
            DictValue::String(s) => s.clone(),
            DictValue::Int64(i) => i.to_string(),
            DictValue::UInt64(u) => u.to_string(),
            DictValue::Float64(f) => format!("{f}"),
            DictValue::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        match self {
            DictValue::Null => JsonValue::Null,
            DictValue::String(s) => JsonValue::String(s.clone()),
            DictValue::Int64(i) => JsonValue::Int(*i),
            DictValue::UInt64(u) => {
                if *u <= i64::MAX as u64 {
                    JsonValue::Int(*u as i64)
                } else {
                    JsonValue::String(u.to_string())
                }
            }
            DictValue::Float64(f) => JsonValue::Float(*f),
            DictValue::Bool(b) => JsonValue::Bool(*b),
        }
    }

    pub fn from_json(v: &JsonValue) -> Self {
        match v {
            JsonValue::Null => DictValue::Null,
            JsonValue::Bool(b) => DictValue::Bool(*b),
            JsonValue::Int(i) => DictValue::Int64(*i),
            JsonValue::Float(f) => DictValue::Float64(*f),
            JsonValue::String(s) => DictValue::String(s.clone()),
            other => DictValue::String(other.to_canonical_string()),
        }
    }
}

/// Lookup key passed to `dict_get`, `dict_get_or_default`, and `dict_has`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum DictKey {
    Single(String),
    Complex(Vec<String>),
}

impl DictKey {
    pub fn single(k: impl Into<String>) -> Self {
        DictKey::Single(k.into())
    }

    pub fn from_u64(k: u64) -> Self {
        DictKey::Single(k.to_string())
    }

    pub fn complex<I, S>(parts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        DictKey::Complex(parts.into_iter().map(Into::into).collect())
    }
}

/// Attribute declaration inside a [`DictionaryDef`].
#[derive(Debug, Clone, PartialEq)]
pub struct DictionaryAttrDef {
    pub name: String,
    pub attr_type: DictionaryAttrType,
    pub default_value: DictValue,
}

impl DictionaryAttrDef {
    pub fn new(
        name: impl Into<String>,
        attr_type: DictionaryAttrType,
        default_value: DictValue,
    ) -> Self {
        Self {
            name: name.into(),
            attr_type,
            default_value,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert(
            "type".into(),
            JsonValue::String(self.attr_type.as_ch_str()),
        );
        m.insert("default".into(), self.default_value.to_json());
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let name = v
            .get("name")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("dictionary attribute missing name".into()))?
            .to_string();
        let type_str = v
            .get("type")
            .and_then(|x| x.as_str())
            .unwrap_or("String");
        let attr_type = DictionaryAttrType::parse(type_str)?;
        let default_value = v
            .get("default")
            .map(|dv| attr_type.coerce(dv))
            .unwrap_or(DictValue::Null);
        Ok(Self {
            name,
            attr_type,
            default_value,
        })
    }
}

/// Backing data source for a ClickHouse dictionary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DictionarySource {
    Inline,
    Table(String),
    JsonFile(PathBuf),
}

impl DictionarySource {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        match self {
            DictionarySource::Inline => {
                m.insert("kind".into(), JsonValue::String("Inline".into()));
            }
            DictionarySource::Table(t) => {
                m.insert("kind".into(), JsonValue::String("Table".into()));
                m.insert("table".into(), JsonValue::String(t.clone()));
            }
            DictionarySource::JsonFile(p) => {
                m.insert("kind".into(), JsonValue::String("JsonFile".into()));
                m.insert(
                    "path".into(),
                    JsonValue::String(p.to_string_lossy().into_owned()),
                );
            }
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let kind = v.get("kind").and_then(|x| x.as_str()).unwrap_or("Inline");
        match kind {
            "Inline" => Ok(DictionarySource::Inline),
            "Table" => {
                let table = v
                    .get("table")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| {
                        DbError::InvalidArgument("Table dictionary source missing table".into())
                    })?
                    .to_string();
                Ok(DictionarySource::Table(table))
            }
            "JsonFile" => {
                let path = v
                    .get("path")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| {
                        DbError::InvalidArgument("JsonFile dictionary source missing path".into())
                    })?;
                Ok(DictionarySource::JsonFile(PathBuf::from(path)))
            }
            other => Err(DbError::InvalidArgument(format!(
                "unknown dictionary source kind '{other}'"
            ))),
        }
    }
}

/// Complete definition of a ClickHouse dictionary.
#[derive(Debug, Clone, PartialEq)]
pub struct DictionaryDef {
    pub name: String,
    pub layout: DictionaryLayout,
    pub primary_keys: Vec<String>,
    pub attributes: Vec<DictionaryAttrDef>,
    pub source: DictionarySource,
    pub lifetime_secs: u64,
    pub created_ns: u64,
    pub last_reloaded_ns: u64,
    /// Unix epoch seconds of the most recent successful load/reload (used for `LIFETIME` TTL).
    pub last_loaded_epoch_secs: u64,
    /// Owning RBAC role (`None` for admin/unscoped dictionaries).
    pub owner_role: Option<String>,
    /// Optional tenant/project scope bound at creation time.
    pub tenant_scope: Option<String>,
}

impl DictionaryDef {
    pub fn new(
        name: impl Into<String>,
        layout: DictionaryLayout,
        primary_keys: Vec<String>,
        attributes: Vec<DictionaryAttrDef>,
        source: DictionarySource,
        lifetime_secs: u64,
    ) -> Self {
        let now = now_unix_nanos();
        Self {
            name: name.into(),
            layout,
            primary_keys,
            attributes,
            source,
            lifetime_secs,
            created_ns: now,
            last_reloaded_ns: now,
            last_loaded_epoch_secs: now / 1_000_000_000,
            owner_role: None,
            tenant_scope: None,
        }
    }

    pub fn with_owner_role(mut self, owner_role: Option<String>) -> Self {
        self.owner_role = owner_role.filter(|s| !s.trim().is_empty());
        self
    }

    pub fn with_tenant_scope(mut self, tenant_scope: Option<String>) -> Self {
        self.tenant_scope = tenant_scope.filter(|s| !s.trim().is_empty());
        self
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

    /// Compare with the ownership stamp CREATE would assign, including unowned
    /// admin-created dictionaries. REPLACE uses the ordinary admin access check.
    pub(crate) fn check_create_scope(
        &self,
        caller_role: Option<&str>,
        is_admin: bool,
        caller_tenant: Option<&str>,
    ) -> Result<()> {
        check_create_owner(
            &self.name,
            self.owner_role.as_deref(),
            self.tenant_scope.as_deref(),
            if is_admin { None } else { caller_role },
            if is_admin { None } else { caller_tenant },
        )
    }

    /// FutureAGI `trace_dict` preset (`015_traces_and_trace_dict.sql`).
    pub fn futureagi_trace_dict() -> Self {
        Self::new(
            "trace_dict",
            DictionaryLayout::ComplexKeyHashed,
            vec!["id".into()],
            vec![
                DictionaryAttrDef::new(
                    "project_id",
                    DictionaryAttrType::Uuid,
                    DictValue::String(String::new()),
                ),
                DictionaryAttrDef::new(
                    "name",
                    DictionaryAttrType::Nullable(Box::new(DictionaryAttrType::String)),
                    DictValue::Null,
                ),
                DictionaryAttrDef::new(
                    "session_id",
                    DictionaryAttrType::Nullable(Box::new(DictionaryAttrType::Uuid)),
                    DictValue::Null,
                ),
                DictionaryAttrDef::new(
                    "external_id",
                    DictionaryAttrType::Nullable(Box::new(DictionaryAttrType::String)),
                    DictValue::Null,
                ),
                DictionaryAttrDef::new(
                    "tags",
                    DictionaryAttrType::String,
                    DictValue::String("[]".into()),
                ),
                DictionaryAttrDef::new(
                    "error_analysis_status",
                    DictionaryAttrType::String,
                    DictValue::String("PENDING".into()),
                ),
                DictionaryAttrDef::new(
                    "is_deleted",
                    DictionaryAttrType::UInt64,
                    DictValue::UInt64(0),
                ),
            ],
            DictionarySource::Table("traces_v2".into()),
            60,
        )
    }

    /// FutureAGI `trace_sessions_dict` preset (`018_trace_sessions.sql`).
    pub fn futureagi_trace_sessions_dict() -> Self {
        Self::new(
            "trace_sessions_dict",
            DictionaryLayout::ComplexKeyHashed,
            vec!["trace_session_id".into()],
            vec![
                DictionaryAttrDef::new(
                    "project_id",
                    DictionaryAttrType::Uuid,
                    DictValue::String(String::new()),
                ),
                DictionaryAttrDef::new(
                    "external_session_id",
                    DictionaryAttrType::String,
                    DictValue::String(String::new()),
                ),
                DictionaryAttrDef::new(
                    "is_deleted",
                    DictionaryAttrType::UInt64,
                    DictValue::UInt64(0),
                ),
            ],
            DictionarySource::Table("trace_sessions".into()),
            120,
        )
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert(
            "layout".into(),
            JsonValue::String(self.layout.as_str().to_string()),
        );
        m.insert(
            "primary_keys".into(),
            JsonValue::Array(
                self.primary_keys
                    .iter()
                    .map(|k| JsonValue::String(k.clone()))
                    .collect(),
            ),
        );
        m.insert(
            "attributes".into(),
            JsonValue::Array(self.attributes.iter().map(|a| a.to_json()).collect()),
        );
        m.insert("source".into(), self.source.to_json());
        m.insert(
            "lifetime_secs".into(),
            JsonValue::Int(self.lifetime_secs as i64),
        );
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        m.insert(
            "last_reloaded_ns".into(),
            JsonValue::Int(self.last_reloaded_ns as i64),
        );
        m.insert(
            "last_loaded_epoch_secs".into(),
            JsonValue::Int(self.last_loaded_epoch_secs as i64),
        );
        if let Some(ref owner) = self.owner_role {
            m.insert("owner_role".into(), JsonValue::String(owner.clone()));
        }
        if let Some(ref tenant) = self.tenant_scope {
            m.insert("tenant_scope".into(), JsonValue::String(tenant.clone()));
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let name = v
            .get("name")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("dictionary missing name".into()))?
            .to_string();
        let layout = DictionaryLayout::parse(
            v.get("layout").and_then(|x| x.as_str()).unwrap_or("HASHED"),
        )?;
        let primary_keys: Vec<String> = v
            .get("primary_keys")
            .and_then(|x| x.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|k| k.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let mut attributes = Vec::new();
        if let Some(arr) = v.get("attributes").and_then(|x| x.as_array()) {
            for item in arr {
                attributes.push(DictionaryAttrDef::from_json(item)?);
            }
        }
        let source = match v.get("source") {
            Some(s) => DictionarySource::from_json(s)?,
            None => DictionarySource::Inline,
        };
        let lifetime_secs = v
            .get("lifetime_secs")
            .and_then(|x| x.as_u64())
            .unwrap_or(60);
        let now = now_unix_nanos();
        let created_ns = v.get("created_ns").and_then(|x| x.as_u64()).unwrap_or(now);
        let last_reloaded_ns = v
            .get("last_reloaded_ns")
            .and_then(|x| x.as_u64())
            .unwrap_or(now);
        let last_loaded_epoch_secs = v
            .get("last_loaded_epoch_secs")
            .and_then(|x| x.as_u64())
            .unwrap_or(last_reloaded_ns / 1_000_000_000);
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
        Ok(Self {
            name,
            layout,
            primary_keys,
            attributes,
            source,
            lifetime_secs,
            created_ns,
            last_reloaded_ns,
            last_loaded_epoch_secs,
            owner_role,
            tenant_scope,
        })
    }
}

struct LoadedDictionary {
    def: DictionaryDef,
    /// Map of attribute name -> index in `def.attributes` for O(1) validation.
    attr_index: HashMap<String, usize>,
    /// Map of lowercased attribute name -> index in `def.attributes` for O(1) RLS evaluation.
    attr_index_lower: HashMap<String, usize>,
    /// Canonical encoded key -> (attribute name -> typed value).
    entries: HashMap<String, HashMap<String, DictValue>>,
    /// Preserved primary key column values per canonical key for lossless persistence + RLS.
    key_columns: HashMap<String, Vec<String>>,
    /// Sparse per-row overrides for declared columns (primary keys or attributes) whose raw
    /// source value was absent (`None`), SQL `NULL` (`Some(DictValue::Null)`), or altered by
    /// attribute coercion / `DEFAULT` substitution. Empty in the common case where every declared
    /// column is present, non-null, and unaltered; never duplicates undeclared source columns.
    raw_attr_overrides: HashMap<String, HashMap<String, Option<DictValue>>>,
    /// Lowercased undeclared extra column names observed on rows loaded from a custom table
    /// with `allow_extra_columns = true`. Bounded to [`MAX_OBSERVED_EXTRA_COLS`] distinct names
    /// and persisted so `ON spans` policy applicability matches table `SELECT` across restarts
    /// and snapshots.
    observed_source_extra_cols: BTreeSet<String>,
    /// `true` when the loaded source rows carried more than [`MAX_OBSERVED_EXTRA_COLS`] distinct
    /// extra column names (causes `ON spans` applicability to fail closed for safety).
    observed_extra_cols_overflowed: bool,
    /// Unique identity of the backing custom table (`table_uuid` or `legacy:<created_ns>`) at the
    /// time rows were loaded, or [`INVALIDATED_SOURCE_IDENTITY`] after `DROP TABLE`/`RENAME TABLE`.
    /// Prevents stale cached rows from being re-exposed if a different table is created under the
    /// same name before an explicit `RELOAD DICTIONARY`.
    source_table_identity: Option<String>,
    /// `true` when `raw_attr_overrides` faithfully reflects source values (false only for legacy
    /// v1 persisted files loaded from disk before `raw_rls_v = 2`).
    has_raw_rls_values: bool,
    /// `true` when `observed_source_extra_cols` was populated from source rows (`raw_rls_v >= 3`
    /// for table-backed dictionaries, or non-table dictionaries). `false` for pre-v3 persisted
    /// table dictionaries so `allow_extra_columns = true` sources fail closed on `ON spans` until
    /// reloaded.
    has_observed_extra_cols: bool,
    /// Monotonic generation stamped on every store mutation (`CREATE`, `RELOAD`, `UPSERT`,
    /// invalidation, snapshot install) so a passive `LIFETIME` refresh reading a file outside the
    /// write lock discards its stale result if any concurrent mutation ran in between.
    reload_gen: u64,
}

impl LoadedDictionary {
    fn new(def: DictionaryDef) -> Self {
        let level2_rls = crate::cluster::apply_level::apply_semantics_at_least(
            crate::cluster::apply_level::LEVEL_DICTIONARY_READ_ACCESS_CONTROL,
        );
        let is_table_source = matches!(def.source, DictionarySource::Table(_));
        let attr_index = def
            .attributes
            .iter()
            .enumerate()
            .map(|(i, a)| (a.name.clone(), i))
            .collect();
        let attr_index_lower = def
            .attributes
            .iter()
            .enumerate()
            .map(|(i, a)| (a.name.to_ascii_lowercase(), i))
            .collect();
        Self {
            def,
            attr_index,
            attr_index_lower,
            entries: HashMap::new(),
            key_columns: HashMap::new(),
            raw_attr_overrides: HashMap::new(),
            observed_source_extra_cols: BTreeSet::new(),
            observed_extra_cols_overflowed: false,
            source_table_identity: None,
            has_raw_rls_values: level2_rls,
            has_observed_extra_cols: !is_table_source || level2_rls,
            reload_gen: 0,
        }
    }

    fn is_expired(&self) -> bool {
        if self.def.lifetime_secs == 0 {
            return false;
        }
        let now_secs = now_unix_nanos() / 1_000_000_000;
        now_secs.saturating_sub(self.def.last_loaded_epoch_secs) >= self.def.lifetime_secs
    }

    fn row_visible_to_tenant(&self, canon_key: &str, caller_tenant: &str) -> bool {
        if let Some(attrs) = self.entries.get(canon_key) {
            for col in ["project_id", "tenant_id", "org_id"] {
                if let Some(val) = attrs.get(col) {
                    let s = val.to_key_string();
                    if !s.is_empty() && !s.eq_ignore_ascii_case(caller_tenant) {
                        return false;
                    }
                }
            }
        }
        if let Some(pk_vals) = self.key_columns.get(canon_key) {
            for (pk_name, pk_val) in self.def.primary_keys.iter().zip(pk_vals.iter()) {
                if matches!(pk_name.as_str(), "project_id" | "tenant_id" | "org_id")
                    && !pk_val.is_empty()
                    && !pk_val.eq_ignore_ascii_case(caller_tenant)
                {
                    return false;
                }
            }
        }
        true
    }

    fn row_column_matches_policy(&self, canon_key: &str, col_low: &str, expected: &str) -> bool {
        if let Some(ov) = self
            .raw_attr_overrides
            .get(canon_key)
            .and_then(|m| m.get(col_low))
        {
            return match ov {
                None => false,
                Some(raw_val) => !raw_val.is_null() && raw_val.to_key_string() == expected,
            };
        }
        if let Some(&idx) = self.attr_index_lower.get(col_low) {
            let attr_name = &self.def.attributes[idx].name;
            return self
                .entries
                .get(canon_key)
                .and_then(|m| m.get(attr_name))
                .is_some_and(|v| !v.is_null() && v.to_key_string() == expected);
        }
        if let Some(pk_idx) = self
            .def
            .primary_keys
            .iter()
            .position(|pk| pk.eq_ignore_ascii_case(col_low))
        {
            return self
                .key_columns
                .get(canon_key)
                .and_then(|vals| vals.get(pk_idx))
                .is_some_and(|s| s == expected);
        }
        false
    }

    fn row_satisfies_rls_policies(&self, canon_key: &str, policies: &[&RlsPolicy]) -> bool {
        if !self.has_raw_rls_values || !self.entries.contains_key(canon_key) {
            return false;
        }
        for pol in policies {
            if pol.filter_value.eq_ignore_ascii_case("NULL") {
                return false;
            }
            let col_low = pol.filter_column.to_ascii_lowercase();
            if !self.row_column_matches_policy(canon_key, &col_low, &pol.filter_value) {
                return false;
            }
        }
        true
    }

    fn authorize_read<'a>(
        &self,
        dict_name: &str,
        scope: &'a DictReadScope,
    ) -> Result<Vec<&'a RlsPolicy>> {
        if scope.is_superuser {
            return Ok(Vec::new());
        }
        let def = &self.def;
        if (def.owner_role.is_some() || def.tenant_scope.is_some())
            && def
                .check_owner_access(
                    Some(&scope.role_name),
                    scope.is_admin,
                    scope.tenant_scope.as_deref(),
                )
                .is_err()
        {
            return Err(dict_read_denied(&scope.role_name, dict_name));
        }

        let dict_low = def.name.to_ascii_lowercase();
        let applicable_policies: Vec<&RlsPolicy> = match &def.source {
            DictionarySource::Table(src_table) => {
                let src_bare = src_table
                    .rsplit_once('.')
                    .map(|(_, bare)| bare)
                    .unwrap_or(src_table.as_str());
                let src_low = src_bare.to_ascii_lowercase();
                if !scope.grants.allows_table(&src_low) {
                    return Err(dict_read_denied(&scope.role_name, dict_name));
                }
                let Some(src_meta) = scope.source_table_meta(&src_low) else {
                    // Fail closed when the backing source table has been dropped, renamed, or
                    // cannot be inspected so ownership and `ON spans` RLS are never bypassed.
                    return Err(dict_read_denied(&scope.role_name, dict_name));
                };
                if let Some(ref bound_id) = self.source_table_identity
                    && bound_id != &src_meta.identity()
                {
                    // Backing source table was dropped/renamed (and possibly recreated under a
                    // different table identity). Fail closed until explicitly reloaded.
                    return Err(dict_read_denied(&scope.role_name, dict_name));
                }
                if !scope.is_admin
                    && (src_meta.owner_role.is_some() || src_meta.tenant_scope.is_some())
                    && check_owner_access(
                        src_meta.owner_role.as_deref(),
                        src_meta.tenant_scope.as_deref(),
                        Some(&scope.role_name),
                        false,
                        scope.tenant_scope.as_deref(),
                    )
                    .is_err()
                {
                    return Err(dict_read_denied(&scope.role_name, dict_name));
                }
                scope
                    .rls_policies
                    .iter()
                    .filter(|p| {
                        if p.table_name.eq_ignore_ascii_case(&src_low)
                            || p.table_name.eq_ignore_ascii_case(&dict_low)
                            || p.table_name == "*"
                        {
                            return true;
                        }
                        // Match table SELECT: non-admin `ON spans` policies apply to
                        // custom-table-backed dictionaries whenever the source table declares the
                        // policy column, any loaded source row carried it as an extra column, or
                        // extra-column tracking overflowed / predates `raw_rls_v = 3` on an
                        // `allow_extra_columns = true` source (fail-closed on legacy files).
                        if !scope.is_admin && p.table_name.eq_ignore_ascii_case("spans") {
                            let col_low = p.filter_column.to_ascii_lowercase();
                            return src_meta.declared_columns_lower.contains(&col_low)
                                || self.observed_source_extra_cols.contains(&col_low)
                                || self.observed_extra_cols_overflowed
                                || (!self.has_observed_extra_cols && src_meta.allow_extra_columns);
                        }
                        false
                    })
                    .collect()
            }
            DictionarySource::Inline | DictionarySource::JsonFile(_) => {
                let is_owner = def
                    .owner_role
                    .as_deref()
                    .is_some_and(|o| o.eq_ignore_ascii_case(&scope.role_name));
                if !is_owner && !scope.grants.allows_table(&dict_low) {
                    return Err(dict_read_denied(&scope.role_name, dict_name));
                }
                scope
                    .rls_policies
                    .iter()
                    .filter(|p| {
                        if p.table_name.eq_ignore_ascii_case(&dict_low) || p.table_name == "*" {
                            return true;
                        }
                        if !scope.is_admin && p.table_name.eq_ignore_ascii_case("spans") {
                            return def
                                .primary_keys
                                .iter()
                                .any(|pk| pk.eq_ignore_ascii_case(&p.filter_column))
                                || def
                                    .attributes
                                    .iter()
                                    .any(|a| a.name.eq_ignore_ascii_case(&p.filter_column));
                        }
                        false
                    })
                    .collect()
            }
        };

        if !applicable_policies.is_empty() && !self.has_raw_rls_values {
            return Err(dict_read_denied(&scope.role_name, dict_name));
        }

        // Fail closed if any applicable row policy references a column absent from the dictionary.
        for pol in &applicable_policies {
            let has_col = def
                .primary_keys
                .iter()
                .any(|pk| pk.eq_ignore_ascii_case(&pol.filter_column))
                || def
                    .attributes
                    .iter()
                    .any(|a| a.name.eq_ignore_ascii_case(&pol.filter_column));
            if !has_col {
                return Err(dict_read_denied(&scope.role_name, dict_name));
            }
        }

        Ok(applicable_policies)
    }

    fn canonicalize_lookup_key(&self, key: &DictKey) -> Result<String> {
        let pk_len = self.def.primary_keys.len();
        match (self.def.layout, key) {
            (DictionaryLayout::Flat, DictKey::Single(s)) => {
                let parsed = s.trim().parse::<u64>().map_err(|_| {
                    DbError::InvalidArgument(format!(
                        "FLAT dictionary '{}' requires UInt64 key, got '{s}'",
                        self.def.name
                    ))
                })?;
                Ok(parsed.to_string())
            }
            (DictionaryLayout::Flat, DictKey::Complex(parts)) if parts.len() == 1 => {
                let parsed = parts[0].trim().parse::<u64>().map_err(|_| {
                    DbError::InvalidArgument(format!(
                        "FLAT dictionary '{}' requires UInt64 key, got '{}'",
                        self.def.name, parts[0]
                    ))
                })?;
                Ok(parsed.to_string())
            }
            (DictionaryLayout::Hashed, DictKey::Single(s)) if pk_len == 1 => Ok(s.clone()),
            (DictionaryLayout::Hashed, DictKey::Complex(parts))
                if pk_len == 1 && parts.len() == 1 =>
            {
                Ok(parts[0].clone())
            }
            (DictionaryLayout::ComplexKeyHashed, DictKey::Single(s)) if pk_len == 1 => {
                Ok(encode_complex_key(&[s.as_str()]))
            }
            (DictionaryLayout::ComplexKeyHashed, DictKey::Complex(parts))
                if parts.len() == pk_len =>
            {
                let refs: Vec<&str> = parts.iter().map(|s| s.as_str()).collect();
                Ok(encode_complex_key(&refs))
            }
            _ => Err(DbError::InvalidArgument(format!(
                "key arity/layout mismatch for dictionary '{}' (layout={}, primary_keys={pk_len})",
                self.def.name,
                self.def.layout.as_str()
            ))),
        }
    }

    fn upsert_row(&mut self, row: &BTreeMap<String, DictValue>) -> Result<()> {
        let case_insensitive_match = self.has_raw_rls_values
            && crate::cluster::apply_level::apply_semantics_at_least(
                crate::cluster::apply_level::LEVEL_DICTIONARY_READ_ACCESS_CONTROL,
            );
        let mut pk_vals = Vec::with_capacity(self.def.primary_keys.len());
        let mut overrides: HashMap<String, Option<DictValue>> = HashMap::new();
        for pk in &self.def.primary_keys {
            let v = row
                .get(pk)
                .or_else(|| {
                    case_insensitive_match.then(|| {
                        row.iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case(pk))
                            .map(|(_, val)| val)
                    })?
                })
                .ok_or_else(|| {
                    DbError::InvalidArgument(format!(
                        "row for dictionary '{}' missing primary key column '{pk}'",
                        self.def.name
                    ))
                })?;
            if v.is_null() {
                overrides.insert(pk.to_ascii_lowercase(), Some(DictValue::Null));
            }
            pk_vals.push(v.to_key_string());
        }
        let dict_key = if pk_vals.len() == 1 {
            DictKey::Single(pk_vals[0].clone())
        } else {
            DictKey::Complex(pk_vals.clone())
        };
        let canonical = self.canonicalize_lookup_key(&dict_key)?;

        let mut attrs = HashMap::with_capacity(self.def.attributes.len());
        for attr in &self.def.attributes {
            let raw_val = row.get(&attr.name).or_else(|| {
                case_insensitive_match.then(|| {
                    row.iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(&attr.name))
                        .map(|(_, val)| val)
                })?
            });
            let val = match raw_val {
                Some(DictValue::Null) => {
                    if attr.attr_type.is_nullable() {
                        DictValue::Null
                    } else {
                        overrides.insert(attr.name.to_ascii_lowercase(), Some(DictValue::Null));
                        attr.default_value.clone()
                    }
                }
                Some(v) => {
                    let coerced = attr.attr_type.coerce(&v.to_json());
                    if coerced.is_null() || coerced.to_key_string() != v.to_key_string() {
                        overrides.insert(attr.name.to_ascii_lowercase(), Some(v.clone()));
                    }
                    coerced
                }
                None => {
                    overrides.insert(attr.name.to_ascii_lowercase(), None);
                    attr.default_value.clone()
                }
            };
            attrs.insert(attr.name.clone(), val);
        }

        self.entries.insert(canonical.clone(), attrs);
        self.key_columns.insert(canonical.clone(), pk_vals);
        if overrides.is_empty() {
            self.raw_attr_overrides.remove(&canonical);
        } else {
            self.raw_attr_overrides.insert(canonical, overrides);
        }
        Ok(())
    }

    fn to_persisted_json(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert("version".into(), JsonValue::Int(1));
        if self.has_raw_rls_values {
            let v = if self.has_observed_extra_cols { 3 } else { 2 };
            root.insert("raw_rls_v".into(), JsonValue::Int(v));
        }
        if !self.observed_source_extra_cols.is_empty() {
            root.insert(
                "observed_extra_cols".into(),
                JsonValue::Array(
                    self.observed_source_extra_cols
                        .iter()
                        .map(|c| JsonValue::String(c.clone()))
                        .collect(),
                ),
            );
        }
        if self.observed_extra_cols_overflowed {
            root.insert("observed_extra_cols_overflowed".into(), JsonValue::Bool(true));
        }
        if let Some(ref src_id) = self.source_table_identity {
            root.insert("source_table_id".into(), JsonValue::String(src_id.clone()));
        }
        root.insert("def".into(), self.def.to_json());

        let mut sorted_keys: Vec<&String> = self.entries.keys().collect();
        sorted_keys.sort();
        let mut rows = Vec::with_capacity(sorted_keys.len());
        for canon_key in sorted_keys {
            let mut row_obj = BTreeMap::new();
            let overrides = if self.has_raw_rls_values {
                self.raw_attr_overrides.get(canon_key)
            } else {
                None
            };
            if let Some(pk_vals) = self.key_columns.get(canon_key) {
                for (pk_name, pk_val) in self.def.primary_keys.iter().zip(pk_vals.iter()) {
                    let pk_low = pk_name.to_ascii_lowercase();
                    let val = if let Some(Some(raw)) = overrides.and_then(|m| m.get(&pk_low)) {
                        raw.to_json()
                    } else {
                        JsonValue::String(pk_val.clone())
                    };
                    row_obj.insert(pk_name.clone(), val);
                }
            }
            if let Some(attrs) = self.entries.get(canon_key) {
                for attr in &self.def.attributes {
                    let attr_low = attr.name.to_ascii_lowercase();
                    if let Some(ov) = overrides.and_then(|m| m.get(&attr_low)) {
                        if let Some(raw) = ov {
                            row_obj.insert(attr.name.clone(), raw.to_json());
                        }
                        continue;
                    }
                    if let Some(val) = attrs.get(&attr.name) {
                        row_obj.insert(attr.name.clone(), val.to_json());
                    }
                }
            }
            rows.push(JsonValue::Object(row_obj));
        }
        root.insert("rows".into(), JsonValue::Array(rows));
        JsonValue::Object(root)
    }

    fn from_persisted_json(v: &JsonValue) -> Result<Self> {
        let def_val = v
            .get("def")
            .ok_or_else(|| DbError::Corruption("dictionary file missing 'def'".into()))?;
        let def = DictionaryDef::from_json(def_val)?;
        let raw_rls_v = v
            .get("raw_rls_v")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let has_raw_rls_values = raw_rls_v >= 2;
        let is_table_source = matches!(def.source, DictionarySource::Table(_));
        let has_observed_extra_cols = !is_table_source || raw_rls_v >= 3;
        let mut loaded = Self::new(def);
        if let Some(arr) = v.get("observed_extra_cols").and_then(|x| x.as_array()) {
            for item in arr {
                if let Some(col) = item.as_str()
                    && !col.is_empty()
                {
                    let low = col.to_ascii_lowercase();
                    if loaded.observed_source_extra_cols.len() < MAX_OBSERVED_EXTRA_COLS {
                        loaded.observed_source_extra_cols.insert(low);
                    } else if !loaded.observed_source_extra_cols.contains(&low) {
                        loaded.observed_extra_cols_overflowed = true;
                    }
                }
            }
        }
        if v.get("observed_extra_cols_overflowed")
            .and_then(|x| x.as_bool())
            .unwrap_or(false)
        {
            loaded.observed_extra_cols_overflowed = true;
        }
        if let Some(src_id) = v
            .get("source_table_id")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
        {
            loaded.source_table_identity = Some(src_id.to_string());
        }
        loaded.has_raw_rls_values = has_raw_rls_values;
        loaded.has_observed_extra_cols = has_observed_extra_cols;
        if let Some(arr) = v.get("rows").and_then(|x| x.as_array()) {
            for item in arr {
                if let JsonValue::Object(map) = item {
                    let row = json_object_to_dict_row(map);
                    loaded.upsert_row(&row)?;
                }
            }
        }
        Ok(loaded)
    }
}

fn encode_complex_key(parts: &[&str]) -> String {
    let mut out = String::new();
    for part in parts {
        out.push_str(&part.len().to_string());
        out.push(':');
        out.push_str(part);
        out.push('|');
    }
    out
}

fn json_object_to_dict_row(map: &BTreeMap<String, JsonValue>) -> BTreeMap<String, DictValue> {
    map.iter()
        .map(|(k, v)| (k.clone(), DictValue::from_json(v)))
        .collect()
}

/// One piece of [`DictionaryStore::export_state_parts`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DictStateExportPart {
    /// The export document with every dictionary's `rows` left empty.
    Defs(String),
    /// `{"dict":<name>,"rows":[...]}` for one dictionary.
    Part(String),
}

/// Rebuilds the dictionaries of [`DictionaryStore::export_state_parts`] one part at a time.
/// Nothing reaches the store or its files until [`DictionaryStore::finish_state_import`].
pub struct DictStateImport {
    dicts: HashMap<String, LoadedDictionary>,
}

impl DictStateImport {
    /// Start from the definitions document ([`DictStateExportPart::Defs`]).
    pub fn begin(defs: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(defs).map_err(|e| DbError::Corruption(e.to_string()))?;
        let parsed = json::parse(text)?;
        let mut dicts = HashMap::new();
        if let Some(arr) = parsed.get("dictionaries").and_then(|x| x.as_array()) {
            for item in arr {
                let loaded = LoadedDictionary::from_persisted_json(item)?;
                validate_identifier(&loaded.def.name)?;
                dicts.insert(loaded.def.name.clone(), loaded);
            }
        }
        Ok(Self { dicts })
    }

    /// Add one [`DictStateExportPart::Part`]: rows of a dictionary that the definitions
    /// document lists, applied in order as a whole document applies them.
    pub fn add_part(&mut self, part: &[u8]) -> Result<()> {
        let text = std::str::from_utf8(part).map_err(|e| DbError::Corruption(e.to_string()))?;
        let parsed = json::parse(text)?;
        let name = parsed
            .get("dict")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("dictionary row part names no dictionary".into()))?;
        let loaded = self.dicts.get_mut(name).ok_or_else(|| {
            DbError::Corruption(format!(
                "dictionary row part for '{name}', which the definitions do not list"
            ))
        })?;
        if let Some(rows) = parsed.get("rows") {
            let rows = rows.as_array().ok_or_else(|| {
                DbError::Corruption(format!("dictionary '{name}' has an invalid row part"))
            })?;
            for item in rows {
                if let JsonValue::Object(map) = item {
                    let row = json_object_to_dict_row(map);
                    loaded.upsert_row(&row)?;
                }
            }
        }
        Ok(())
    }

    /// Join a definitions document and its parts into the single document that
    /// [`DictionaryStore::import_state_bytes`] reads, for a receiver that does not accept
    /// parts. The result has no size bound; the caller checks it.
    pub fn assemble_document(defs: &str, parts: &[String]) -> Result<String> {
        let mut root = json::parse(defs)?;
        let JsonValue::Object(root_map) = &mut root else {
            return Err(DbError::Corruption(
                "dictionary definitions document is not an object".into(),
            ));
        };
        let Some(JsonValue::Array(dicts)) = root_map.get_mut("dictionaries") else {
            return Err(DbError::Corruption(
                "dictionary definitions document lists no dictionaries".into(),
            ));
        };
        let mut index: HashMap<String, usize> = HashMap::with_capacity(dicts.len());
        for (i, dict) in dicts.iter().enumerate() {
            let name = dict
                .get("def")
                .and_then(|d| d.get("name"))
                .and_then(|n| n.as_str())
                .ok_or_else(|| DbError::Corruption("dictionary file missing 'def'".into()))?;
            index.insert(name.to_string(), i);
        }
        for part in parts {
            let JsonValue::Object(mut fields) = json::parse(part)? else {
                return Err(DbError::Corruption("dictionary row part is not an object".into()));
            };
            let Some(JsonValue::String(name)) = fields.remove("dict") else {
                return Err(DbError::Corruption(
                    "dictionary row part names no dictionary".into(),
                ));
            };
            let i = *index.get(&name).ok_or_else(|| {
                DbError::Corruption(format!(
                    "dictionary row part for '{name}', which the definitions do not list"
                ))
            })?;
            let Some(value) = fields.remove("rows") else {
                continue;
            };
            let JsonValue::Array(rows) = value else {
                return Err(DbError::Corruption(format!(
                    "dictionary '{name}' has an invalid row part"
                )));
            };
            let JsonValue::Object(dict) = &mut dicts[i] else {
                return Err(DbError::Corruption(format!(
                    "exported dictionary '{name}' is not an object"
                )));
            };
            match dict
                .entry("rows".to_string())
                .or_insert_with(|| JsonValue::Array(Vec::new()))
            {
                JsonValue::Array(existing) => existing.extend(rows),
                _ => {
                    return Err(DbError::Corruption(format!(
                        "exported dictionary '{name}' has an invalid rows field"
                    )));
                }
            }
        }
        Ok(root.to_canonical_string())
    }
}

fn custom_row_matches_tenant(row: &BTreeMap<String, JsonValue>, tenant: &str) -> bool {
    for col in ["project_id", "tenant_id", "org_id", "workspace_id"] {
        if let Some(val) = row.get(col) {
            let s = match val {
                JsonValue::String(s) => s.as_str(),
                JsonValue::Null => continue,
                _ => continue,
            };
            if !s.is_empty() {
                return s.eq_ignore_ascii_case(tenant);
            }
        }
    }
    false
}

fn custom_row_matches_rls_filters(
    row: &BTreeMap<String, JsonValue>,
    rls_filters: &[(String, String)],
) -> bool {
    for (col, expected) in rls_filters {
        let matched = row.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case(col)
                && match v {
                    JsonValue::String(s) => s.eq_ignore_ascii_case(expected),
                    JsonValue::Int(i) => i.to_string() == *expected,
                    JsonValue::Bool(b) => b.to_string().eq_ignore_ascii_case(expected),
                    _ => false,
                }
        });
        if !matched {
            return false;
        }
    }
    true
}

#[cfg(test)]
type ReloadHook = Box<dyn FnOnce() + Send>;

/// Concurrent, durably-persisted ClickHouse Dictionary catalog and lookup store.
pub struct DictionaryStore {
    root_dir: PathBuf,
    allowed_file_dirs: RwLock<Vec<PathBuf>>,
    dicts: RwLock<HashMap<String, LoadedDictionary>>,
    key_ring: RwLock<Option<KeyRing>>,
    /// When `true`, rejects all mutating dictionary operations (stateless read-only replica guard).
    read_only: AtomicBool,
    /// Store-wide monotonic generation counter assigned to every installed or mutated dictionary
    /// entry under the write lock (detects concurrent `RELOAD`, `CREATE OR REPLACE`, or
    /// `DROP`+`CREATE` during off-lock passive `LIFETIME` refreshes).
    next_reload_gen: AtomicU64,
    #[cfg(test)]
    reload_before_write_lock_hook: Mutex<Option<ReloadHook>>,
}

impl DictionaryStore {
    /// Open or initialize `<data_dir>/dictionaries/`, loading all persisted `*.json`
    /// dictionaries (quarantining any single corrupt unencrypted file instead of bricking open).
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self> {
        Self::open_with_keyring(data_dir, None)
    }

    /// Open or initialize `<data_dir>/dictionaries/` with optional KMS `KeyRing` AES-256-GCM
    /// (`TAE2`) encryption-at-rest. Encrypted files fail closed on missing/wrong key or tamper.
    pub fn open_with_keyring(
        data_dir: impl AsRef<Path>,
        key_ring: Option<KeyRing>,
    ) -> Result<Self> {
        let root_dir = data_dir.as_ref().join("dictionaries");
        fs::create_dir_all(&root_dir)?;

        let active_kr = key_ring.as_ref().filter(|kr| kr.has_master_key());
        let mut dicts = HashMap::new();
        let next_reload_gen = AtomicU64::new(1);
        for entry in fs::read_dir(&root_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with('.'))
            {
                continue;
            }
            match load_persisted_dict_file(&path, active_kr) {
                DictLoadOutcome::Loaded(loaded) => {
                    let mut loaded = *loaded;
                    loaded.reload_gen = next_reload_gen.fetch_add(1, Ordering::Relaxed);
                    dicts.insert(loaded.def.name.clone(), loaded);
                }
                DictLoadOutcome::FailClosed(err) => {
                    return Err(err);
                }
                DictLoadOutcome::LegacyCorrupt(err) => {
                    quarantine_corrupt_file(&path, &format!("dictionary file: {err}"));
                }
            }
        }

        Ok(Self {
            root_dir,
            allowed_file_dirs: RwLock::new(Vec::new()),
            dicts: RwLock::new(dicts),
            key_ring: RwLock::new(key_ring),
            read_only: AtomicBool::new(false),
            next_reload_gen,
            #[cfg(test)]
            reload_before_write_lock_hook: Mutex::new(None),
        })
    }

    #[inline]
    fn bump_reload_gen(&self) -> u64 {
        self.next_reload_gen.fetch_add(1, Ordering::Relaxed)
    }

    /// Enable or disable read-only replica mode on this dictionary store.
    /// When enabled, every mutating method fails closed with `DbError::PermissionDenied`.
    pub fn set_read_only(&self, ro: bool) {
        self.read_only.store(ro, Ordering::Release);
    }

    /// Returns `true` when this dictionary store is in read-only mode.
    #[inline]
    pub fn is_read_only(&self) -> bool {
        self.read_only.load(Ordering::Acquire)
    }

    #[inline]
    fn ensure_writable(&self) -> Result<()> {
        if self.is_read_only() {
            return Err(DbError::PermissionDenied(
                "read-only replica: dictionary mutations are disabled".into(),
            ));
        }
        Ok(())
    }

    /// Live-rotate or attach the KMS `KeyRing` used to encrypt future persisted dictionary files.
    pub fn set_key_ring(&self, key_ring: Option<KeyRing>) {
        if let Ok(mut g) = self.key_ring.write() {
            *g = key_ring;
        }
    }

    /// Return a clone of the currently attached KMS `KeyRing`, if any.
    pub fn key_ring_clone(&self) -> Option<KeyRing> {
        self.key_ring.read().ok().and_then(|g| g.clone())
    }

    #[inline]
    fn active_master_key_ring(&self) -> Option<KeyRing> {
        self.key_ring
            .read()
            .ok()
            .and_then(|g| g.clone())
            .filter(|kr| kr.has_master_key())
    }

    /// Configure canonicalized directory allowlist for `FILE` (`JsonFile`)
    /// dictionary sources (P0 #8). Symlinks and paths resolving outside these
    /// directories are rejected.
    pub fn set_allowed_file_dirs(&self, dirs: Vec<PathBuf>) -> Result<()> {
        let mut canonical = Vec::with_capacity(dirs.len());
        for dir in dirs {
            let resolved = fs::canonicalize(&dir).unwrap_or(dir);
            canonical.push(resolved);
        }
        let mut guard = self
            .allowed_file_dirs
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        *guard = canonical;
        Ok(())
    }

    /// Builder variant of [`Self::set_allowed_file_dirs`].
    pub fn with_allowed_file_dirs(self, dirs: Vec<PathBuf>) -> Self {
        let _ = self.set_allowed_file_dirs(dirs);
        self
    }

    /// Return currently configured allowed directories for `FILE` dictionaries.
    pub fn allowed_file_dirs(&self) -> Result<Vec<PathBuf>> {
        let guard = self
            .allowed_file_dirs
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(guard.clone())
    }

    /// Create a dictionary (`CREATE DICTIONARY`) with full P0 #6 + P0 #8 security
    /// enforcement:
    /// - `FILE` (`JsonFile`) sources require `is_admin == true`, canonicalized
    ///   containment in `allowed_file_dirs` (when configured; fails closed if
    ///   empty when `require_allowlist` is enabled via `create_dictionary_checked`),
    ///   `metadata.is_file()` (rejecting `/dev/zero`, FIFOs, symlinks outside
    ///   allowlist), and bounded `MAX_DICT_FILE_BYTES` read BEFORE acquiring write lock.
    /// - `CREATE OR REPLACE` verifies `check_owner_access` on any existing dictionary.
    pub fn create_dictionary_checked(
        &self,
        def: DictionaryDef,
        replace: bool,
        caller_role: Option<&str>,
        is_admin: bool,
        caller_tenant: Option<&str>,
    ) -> Result<()> {
        self.create_dictionary_with_status(def, replace, false, caller_role, is_admin, caller_tenant)
            .map(|_| ())
    }

    /// Return false for a same-scope IF NOT EXISTS no-op, so only the writer
    /// that installed the definition reloads a table-backed dictionary.
    pub(crate) fn create_dictionary_with_status(
        &self,
        def: DictionaryDef,
        replace: bool,
        if_not_exists: bool,
        caller_role: Option<&str>,
        is_admin: bool,
        caller_tenant: Option<&str>,
    ) -> Result<bool> {
        self.ensure_writable()?;
        validate_dict_def(&def)?;

        let skip_existing = |existing: &DictionaryDef| -> Result<bool> {
            if replace {
                existing.check_owner_access(caller_role, is_admin, caller_tenant)?;
                return Ok(false);
            }
            existing.check_create_scope(caller_role, is_admin, caller_tenant)?;
            if if_not_exists {
                return Ok(true);
            }
            Err(DbError::InvalidArgument(format!(
                "dictionary '{}' already exists",
                existing.name
            )))
        };
        {
            let guard = self
                .dicts
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if let Some(existing) = guard.get(&def.name)
                && skip_existing(&existing.def)?
            {
                return Ok(false);
            }
        }

        // Enforce P0 #8 FILE dictionary security & perform bounded disk I/O OUTSIDE write lock!
        let mut loaded = LoadedDictionary::new(def);
        if let DictionarySource::JsonFile(ref path) = loaded.def.source.clone() {
            if !is_admin {
                return Err(DbError::PermissionDenied(
                    "FILE dictionary source requires admin privileges".into(),
                ));
            }
            if crate::engine::in_replicated_apply()
                || crate::cluster::multi_raft::current_raft_apply_entry().is_some()
            {
                return Err(DbError::PermissionDenied(
                    "FILE dictionary source rejected: no allowed_file_dirs configured".into(),
                ));
            }
            let allowed = self.allowed_file_dirs()?;
            if allowed.is_empty() {
                return Err(DbError::PermissionDenied(
                    "FILE dictionary source rejected: no allowed_file_dirs configured".into(),
                ));
            }
            let canon = validate_dict_file_path(path, &allowed, true)?;
            load_json_file_bounded(&canon, &mut loaded)?;
            let now = now_unix_nanos();
            loaded.def.last_reloaded_ns = now;
            loaded.def.last_loaded_epoch_secs = now / 1_000_000_000;
        }

        let mut guard = self
            .dicts
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if let Some(existing) = guard.get(&loaded.def.name)
            && skip_existing(&existing.def)?
        {
            return Ok(false);
        }
        loaded.reload_gen = self.bump_reload_gen();
        self.persist_dict_file(&loaded)?;
        guard.insert(loaded.def.name.clone(), loaded);
        Ok(true)
    }

    /// Create a dictionary (`CREATE DICTIONARY`). If `replace` is true, acts as
    /// `CREATE OR REPLACE DICTIONARY`. For `JsonFile`, validates `is_file()`,
    /// allowlist (if configured), and bounded `MAX_DICT_FILE_BYTES` read OUTSIDE
    /// the store write lock.
    pub fn create_dictionary(&self, def: DictionaryDef, replace: bool) -> Result<()> {
        self.ensure_writable()?;
        validate_dict_def(&def)?;

        // Read and parse any JsonFile source OUTSIDE the write lock (P0 #8)!
        let mut loaded = LoadedDictionary::new(def);
        if let DictionarySource::JsonFile(ref path) = loaded.def.source.clone() {
            let allowed = self.allowed_file_dirs()?;
            if path.exists() || !allowed.is_empty() {
                let canon = validate_dict_file_path(path, &allowed, !allowed.is_empty())?;
                load_json_file_bounded(&canon, &mut loaded)?;
                let now = now_unix_nanos();
                loaded.def.last_reloaded_ns = now;
                loaded.def.last_loaded_epoch_secs = now / 1_000_000_000;
            }
        }

        let mut guard = self
            .dicts
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if !replace && guard.contains_key(&loaded.def.name) {
            return Err(DbError::InvalidArgument(format!(
                "dictionary '{}' already exists",
                loaded.def.name
            )));
        }
        loaded.reload_gen = self.bump_reload_gen();
        self.persist_dict_file(&loaded)?;
        guard.insert(loaded.def.name.clone(), loaded);
        Ok(())
    }

    /// Drop a dictionary (`DROP DICTIONARY`) and remove its persisted `.json` file.
    pub fn drop_dictionary(&self, name: &str) -> Result<bool> {
        self.ensure_writable()?;
        validate_identifier(name)?;
        let mut guard = self
            .dicts
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let existed = guard.remove(name).is_some();
        if existed {
            remove_file_if_exists(&self.dict_path(name))?;
        }
        Ok(existed)
    }

    /// Drop a dictionary after enforcing `check_owner_access` (P0 #6).
    pub fn drop_dictionary_checked(
        &self,
        name: &str,
        caller_role: Option<&str>,
        is_admin: bool,
        caller_tenant: Option<&str>,
    ) -> Result<bool> {
        self.ensure_writable()?;
        validate_identifier(name)?;
        let mut guard = self
            .dicts
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if let Some(existing) = guard.get(name) {
            existing
                .def
                .check_owner_access(caller_role, is_admin, caller_tenant)?;
        } else {
            return Ok(false);
        }
        guard.remove(name);
        remove_file_if_exists(&self.dict_path(name))?;
        Ok(true)
    }

    /// Upsert rows into a dictionary and atomically persist to disk.
    pub fn upsert_rows(
        &self,
        dict_name: &str,
        rows: Vec<BTreeMap<String, DictValue>>,
    ) -> Result<usize> {
        self.ensure_writable()?;
        let mut guard = self
            .dicts
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let loaded = guard
            .get_mut(dict_name)
            .ok_or_else(|| DbError::NotFound(format!("dictionary '{dict_name}' not found")))?;
        for row in &rows {
            loaded.upsert_row(row)?;
        }
        let now = now_unix_nanos();
        loaded.def.last_reloaded_ns = now;
        loaded.def.last_loaded_epoch_secs = now / 1_000_000_000;
        loaded.reload_gen = self.bump_reload_gen();
        self.persist_dict_file(loaded)?;
        Ok(rows.len())
    }

    /// Returns `true` when `dict_name`'s `LIFETIME` TTL has elapsed since its
    /// last successful load/reload.
    pub fn is_expired(&self, dict_name: &str) -> Result<bool> {
        let guard = self
            .dicts
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let loaded = guard
            .get(dict_name)
            .ok_or_else(|| DbError::NotFound(format!("dictionary '{dict_name}' not found")))?;
        Ok(loaded.is_expired())
    }

    /// Auto-refresh a `JsonFile` dictionary outside locks if its `LIFETIME` TTL expired.
    /// Passive wall-clock refreshes preserve `has_raw_rls_values = false` on pre-upgrade
    /// dictionaries so local reads never silently change level-2 Multi-Raft row-policy
    /// eligibility on one replica ahead of unrefreshed followers.
    fn maybe_auto_refresh_file(&self, dict_name: &str) {
        if self.is_read_only()
            || crate::engine::in_replicated_apply()
            || crate::cluster::multi_raft::current_raft_apply_entry().is_some()
        {
            return;
        }
        let needs_refresh = {
            let Ok(guard) = self.dicts.read() else {
                return;
            };
            guard.get(dict_name).is_some_and(|d| {
                matches!(d.def.source, DictionarySource::JsonFile(_)) && d.is_expired()
            })
        };
        if needs_refresh {
            let _ = self.reload_dictionary_inner(dict_name, true);
        }
    }

    /// Verify upfront whether `scope` is permitted to read `dict_name` (enforcing source-table
    /// `SELECT` grants, dictionary/source ownership, source-table identity, row-policy
    /// applicability, and no-enumeration for missing dictionaries for all non-superusers).
    pub fn authorize_dictionary_read(&self, dict_name: &str, scope: &DictReadScope) -> Result<()> {
        self.authorize_dictionary_read_for_replicated_write(dict_name, scope, false)
    }

    /// Authorize a dictionary read, optionally requiring that no row policies apply (used on a
    /// Multi-Raft leader while the shard apply level is below
    /// `LEVEL_DICTIONARY_READ_ACCESS_CONTROL`, so level-1 legacy apply cannot bypass row policies).
    pub fn authorize_dictionary_read_for_replicated_write(
        &self,
        dict_name: &str,
        scope: &DictReadScope,
        require_no_row_policies: bool,
    ) -> Result<()> {
        if scope.is_superuser {
            return Ok(());
        }
        let guard = self
            .dicts
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let Some(loaded) = guard.get(dict_name) else {
            return Err(dict_read_denied(&scope.role_name, dict_name));
        };
        let policies = loaded.authorize_read(dict_name, scope)?;
        if require_no_row_policies && !policies.is_empty() {
            return Err(dict_read_denied(&scope.role_name, dict_name));
        }
        Ok(())
    }

    /// Invalidate every table-backed dictionary bound to `table_name` (called on `DROP TABLE` /
    /// `RENAME TABLE`) so stale cached rows can never be re-exposed if a different table is later
    /// created under the same name before an explicit `RELOAD DICTIONARY`.
    pub fn invalidate_table_source(&self, table_name: &str) {
        if self.is_read_only()
            || !crate::cluster::apply_level::apply_semantics_at_least(
                crate::cluster::apply_level::LEVEL_DICTIONARY_READ_ACCESS_CONTROL,
            )
        {
            return;
        }
        let target_low = table_name
            .rsplit_once('.')
            .map(|(_, bare)| bare)
            .unwrap_or(table_name)
            .to_ascii_lowercase();
        let Ok(mut guard) = self.dicts.write() else {
            return;
        };
        for loaded in guard.values_mut() {
            if let DictionarySource::Table(ref src) = loaded.def.source {
                let src_low = src
                    .rsplit_once('.')
                    .map(|(_, bare)| bare)
                    .unwrap_or(src.as_str())
                    .to_ascii_lowercase();
                if src_low == target_low {
                    loaded.source_table_identity = Some(INVALIDATED_SOURCE_IDENTITY.to_string());
                    loaded.reload_gen = self.bump_reload_gen();
                    let _ = self.persist_dict_file(loaded);
                }
            }
        }
    }

    /// Full RBAC + RLS authorized `dictGet` lookup.
    ///
    /// Single read-lock hot path: authorizes dictionary ownership, source-table `SELECT`
    /// privilege, source-table ownership, and row-policy applicability BEFORE any file refresh,
    /// schema validation, or key lookup. Only drops and re-acquires the lock on the rare expired
    /// `JsonFile` refresh path. Rows excluded by applicable row policies return `Ok(None)`,
    /// indistinguishable from missing keys.
    pub fn dict_get_authorized(
        &self,
        dict_name: &str,
        attr_name: &str,
        key: &DictKey,
        scope: &DictReadScope,
    ) -> Result<Option<DictValue>> {
        if scope.is_superuser {
            return self.dict_get_scoped(dict_name, attr_name, key, None, true);
        }
        self.dict_get_authorized_inner(dict_name, attr_name, key, scope, true)
    }

    fn dict_get_authorized_inner(
        &self,
        dict_name: &str,
        attr_name: &str,
        key: &DictKey,
        scope: &DictReadScope,
        allow_file_refresh: bool,
    ) -> Result<Option<DictValue>> {
        let guard = self
            .dicts
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let Some(loaded) = guard.get(dict_name) else {
            return Err(dict_read_denied(&scope.role_name, dict_name));
        };
        let policies = loaded.authorize_read(dict_name, scope)?;
        if allow_file_refresh
            && !self.is_read_only()
            && !crate::engine::in_replicated_apply()
            && crate::cluster::multi_raft::current_raft_apply_entry().is_none()
            && matches!(loaded.def.source, DictionarySource::JsonFile(_))
            && loaded.is_expired()
        {
            drop(guard);
            let _ = self.reload_dictionary_inner(dict_name, true);
            return self.dict_get_authorized_inner(dict_name, attr_name, key, scope, false);
        }
        if !loaded.attr_index.contains_key(attr_name) {
            return Err(DbError::NotFound(format!(
                "attribute '{attr_name}' not found in dictionary '{dict_name}'"
            )));
        }
        let canon = loaded.canonicalize_lookup_key(key)?;
        if !loaded.entries.contains_key(&canon) {
            return Ok(None);
        }
        if !policies.is_empty() && !loaded.row_satisfies_rls_policies(&canon, &policies) {
            return Ok(None);
        }
        Ok(loaded
            .entries
            .get(&canon)
            .and_then(|row| row.get(attr_name).cloned()))
    }

    /// Full RBAC + RLS authorized `dictHas` lookup.
    ///
    /// Single read-lock hot path: checks authorization BEFORE any file refresh or key
    /// canonicalization; rows excluded by applicable row policies return `Ok(false)`.
    pub fn dict_has_authorized(
        &self,
        dict_name: &str,
        key: &DictKey,
        scope: &DictReadScope,
    ) -> Result<bool> {
        if scope.is_superuser {
            return self.dict_has_scoped(dict_name, key, None, true);
        }
        self.dict_has_authorized_inner(dict_name, key, scope, true)
    }

    fn dict_has_authorized_inner(
        &self,
        dict_name: &str,
        key: &DictKey,
        scope: &DictReadScope,
        allow_file_refresh: bool,
    ) -> Result<bool> {
        let guard = self
            .dicts
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let Some(loaded) = guard.get(dict_name) else {
            return Err(dict_read_denied(&scope.role_name, dict_name));
        };
        let policies = loaded.authorize_read(dict_name, scope)?;
        if allow_file_refresh
            && !self.is_read_only()
            && !crate::engine::in_replicated_apply()
            && crate::cluster::multi_raft::current_raft_apply_entry().is_none()
            && matches!(loaded.def.source, DictionarySource::JsonFile(_))
            && loaded.is_expired()
        {
            drop(guard);
            let _ = self.reload_dictionary_inner(dict_name, true);
            return self.dict_has_authorized_inner(dict_name, key, scope, false);
        }
        let canon = loaded.canonicalize_lookup_key(key)?;
        if !loaded.entries.contains_key(&canon) {
            return Ok(false);
        }
        Ok(policies.is_empty() || loaded.row_satisfies_rls_policies(&canon, &policies))
    }

    /// ClickHouse `dictGet(dict_name, attr_name, key)`.
    ///
    /// Returns `Ok(None)` when `key` is absent from the dictionary, or
    /// `Ok(Some(value))` when `key` is found (preserving `DictValue::Null` for
    /// nullable attributes whose stored value is NULL).
    pub fn dict_get(
        &self,
        dict_name: &str,
        attr_name: &str,
        key: &DictKey,
    ) -> Result<Option<DictValue>> {
        self.dict_get_scoped(dict_name, attr_name, key, None, true)
    }

    /// Tenant-RLS-enforcing `dictGet` (P0 #6 / P0 #7):
    /// - Denies access (`PermissionDenied`) if the dictionary is scoped to a
    ///   different tenant (`def.tenant_scope`) and `!is_admin`.
    /// - Hides individual rows whose `project_id`/`tenant_id`/`org_id` does not
    ///   match `caller_tenant` when `!is_admin`.
    /// - Triggers `LIFETIME` auto-refresh for expired `JsonFile` dictionaries.
    pub fn dict_get_scoped(
        &self,
        dict_name: &str,
        attr_name: &str,
        key: &DictKey,
        caller_tenant: Option<&str>,
        is_admin: bool,
    ) -> Result<Option<DictValue>> {
        self.maybe_auto_refresh_file(dict_name);
        let guard = self
            .dicts
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let loaded = guard
            .get(dict_name)
            .ok_or_else(|| DbError::NotFound(format!("dictionary '{dict_name}' not found")))?;
        if !is_admin
            && let Some(ref dt) = loaded.def.tenant_scope
            && !caller_tenant.is_some_and(|ct| ct.eq_ignore_ascii_case(dt))
        {
            return Err(DbError::PermissionDenied(format!(
                "cross-tenant read denied for dictionary '{dict_name}'"
            )));
        }
        if !loaded.attr_index.contains_key(attr_name) {
            return Err(DbError::NotFound(format!(
                "attribute '{attr_name}' not found in dictionary '{dict_name}'"
            )));
        }
        let canon = loaded.canonicalize_lookup_key(key)?;
        if !is_admin
            && let Some(ct) = caller_tenant
            && !loaded.row_visible_to_tenant(&canon, ct)
        {
            return Ok(None);
        }
        Ok(loaded
            .entries
            .get(&canon)
            .and_then(|row| row.get(attr_name).cloned()))
    }

    /// ClickHouse `dictGetOrDefault(dict_name, attr_name, key, default)`.
    pub fn dict_get_or_default(
        &self,
        dict_name: &str,
        attr_name: &str,
        key: &DictKey,
        default: DictValue,
    ) -> Result<DictValue> {
        Ok(self
            .dict_get(dict_name, attr_name, key)?
            .unwrap_or(default))
    }

    /// Tenant-RLS-enforcing `dictGetOrDefault` (P0 #6 / P0 #7).
    pub fn dict_get_or_default_scoped(
        &self,
        dict_name: &str,
        attr_name: &str,
        key: &DictKey,
        default: DictValue,
        caller_tenant: Option<&str>,
        is_admin: bool,
    ) -> Result<DictValue> {
        Ok(self
            .dict_get_scoped(dict_name, attr_name, key, caller_tenant, is_admin)?
            .unwrap_or(default))
    }

    /// Lookup `dict_get`, falling back to the attribute's configured schema
    /// default value when `key` is absent.
    pub fn dict_get_or_attr_default(
        &self,
        dict_name: &str,
        attr_name: &str,
        key: &DictKey,
    ) -> Result<DictValue> {
        self.maybe_auto_refresh_file(dict_name);
        let guard = self
            .dicts
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let loaded = guard
            .get(dict_name)
            .ok_or_else(|| DbError::NotFound(format!("dictionary '{dict_name}' not found")))?;
        let attr_idx = *loaded.attr_index.get(attr_name).ok_or_else(|| {
            DbError::NotFound(format!(
                "attribute '{attr_name}' not found in dictionary '{dict_name}'"
            ))
        })?;
        let canon = loaded.canonicalize_lookup_key(key)?;
        Ok(loaded
            .entries
            .get(&canon)
            .and_then(|row| row.get(attr_name).cloned())
            .unwrap_or_else(|| loaded.def.attributes[attr_idx].default_value.clone()))
    }

    /// ClickHouse `dictHas(dict_name, key)` — returns `true` iff `key` exists in dictionary.
    pub fn dict_has(&self, dict_name: &str, key: &DictKey) -> Result<bool> {
        self.dict_has_scoped(dict_name, key, None, true)
    }

    /// Tenant-RLS-enforcing `dictHas` (P0 #6 / P0 #7).
    pub fn dict_has_scoped(
        &self,
        dict_name: &str,
        key: &DictKey,
        caller_tenant: Option<&str>,
        is_admin: bool,
    ) -> Result<bool> {
        self.maybe_auto_refresh_file(dict_name);
        let guard = self
            .dicts
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let loaded = guard
            .get(dict_name)
            .ok_or_else(|| DbError::NotFound(format!("dictionary '{dict_name}' not found")))?;
        if !is_admin
            && let Some(ref dt) = loaded.def.tenant_scope
            && !caller_tenant.is_some_and(|ct| ct.eq_ignore_ascii_case(dt))
        {
            return Err(DbError::PermissionDenied(format!(
                "cross-tenant read denied for dictionary '{dict_name}'"
            )));
        }
        let canon = loaded.canonicalize_lookup_key(key)?;
        if !loaded.entries.contains_key(&canon) {
            return Ok(false);
        }
        if !is_admin
            && let Some(ct) = caller_tenant
            && !loaded.row_visible_to_tenant(&canon, ct)
        {
            return Ok(false);
        }
        Ok(true)
    }

    /// Reload a dictionary (`RELOAD DICTIONARY`).
    ///
    /// - `JsonFile(path)`: validates allowlist + `is_file()` + `MAX_DICT_FILE_BYTES`
    ///   and reads/parses the file **OUTSIDE** the store write lock before swapping
    ///   atomically (P0 #8)!
    /// - `Inline` / `Table`: updates reload timestamp.
    pub fn reload_dictionary(&self, dict_name: &str) -> Result<usize> {
        self.reload_dictionary_inner(dict_name, false)
    }

    fn reload_dictionary_inner(
        &self,
        dict_name: &str,
        preserve_legacy_rls_flag: bool,
    ) -> Result<usize> {
        self.ensure_writable()?;
        let (def_snapshot, prev_has_raw_rls_values, prev_reload_gen) = {
            let guard = self
                .dicts
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let d = guard
                .get(dict_name)
                .ok_or_else(|| DbError::NotFound(format!("dictionary '{dict_name}' not found")))?;
            (d.def.clone(), d.has_raw_rls_values, d.reload_gen)
        };

        if let DictionarySource::JsonFile(ref path) = def_snapshot.source {
            if crate::engine::in_replicated_apply()
                || crate::cluster::multi_raft::current_raft_apply_entry().is_some()
            {
                return Err(DbError::PermissionDenied(
                    "FILE dictionary source rejected: no allowed_file_dirs configured".into(),
                ));
            }
            let allowed = self.allowed_file_dirs()?;
            let canon = validate_dict_file_path(path, &allowed, !allowed.is_empty())?;
            let mut fresh = LoadedDictionary::new(def_snapshot);
            // Passive LIFETIME auto-refresh is driven by local wall-clock reads outside any Raft
            // apply scope and must preserve both `!has_raw_rls_values` AND case-sensitive key
            // matching (`upsert_row` checks `self.has_raw_rls_values`) for any legacy or
            // level-1-loaded dictionary. Only explicit `RELOAD DICTIONARY` /
            // `SYSTEM RELOAD DICTIONARIES` at level 2+ (or direct standalone) upgrades it.
            if preserve_legacy_rls_flag && !prev_has_raw_rls_values {
                fresh.has_raw_rls_values = false;
            }
            load_json_file_bounded(&canon, &mut fresh)?;
            let now = now_unix_nanos();
            fresh.def.last_reloaded_ns = now;
            fresh.def.last_loaded_epoch_secs = now / 1_000_000_000;

            #[cfg(test)]
            if preserve_legacy_rls_flag {
                let hook = self
                    .reload_before_write_lock_hook
                    .lock()
                    .ok()
                    .and_then(|mut g| g.take());
                if let Some(f) = hook {
                    f();
                }
            }

            let mut guard = self
                .dicts
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let loaded = guard
                .get_mut(dict_name)
                .ok_or_else(|| DbError::NotFound(format!("dictionary '{dict_name}' not found")))?;
            if preserve_legacy_rls_flag
                && (loaded.reload_gen != prev_reload_gen
                    || (!loaded.has_raw_rls_values && fresh.has_raw_rls_values))
            {
                // A concurrent explicit RELOAD, CREATE OR REPLACE, DROP+CREATE, or other refresh
                // advanced this dictionary while reading outside the lock; discard this stale
                // passive refresh so explicit (e.g. level-2) reloads always win.
                return Ok(loaded.entries.len());
            }
            fresh.reload_gen = self.bump_reload_gen();
            self.persist_dict_file(&fresh)?;
            let count = fresh.entries.len();
            *loaded = fresh;
            return Ok(count);
        }

        let mut guard = self
            .dicts
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let loaded = guard
            .get_mut(dict_name)
            .ok_or_else(|| DbError::NotFound(format!("dictionary '{dict_name}' not found")))?;
        let now = now_unix_nanos();
        loaded.def.last_reloaded_ns = now;
        loaded.def.last_loaded_epoch_secs = now / 1_000_000_000;
        loaded.reload_gen = self.bump_reload_gen();
        self.persist_dict_file(loaded)?;
        Ok(loaded.entries.len())
    }

    /// Reload a `DictionarySource::Table(table_name)` dictionary from a
    /// [`CustomTableStore`] using `FINAL` LWW resolution.
    pub fn reload_dictionary_from_table(
        &self,
        dict_name: &str,
        custom_tables: &CustomTableStore,
    ) -> Result<usize> {
        self.reload_dictionary_from_table_scoped(dict_name, custom_tables, None, true)
    }

    /// Tenant-RLS-aware reload of a `DictionarySource::Table(table_name)`
    /// dictionary from [`CustomTableStore`] (P0 #6 / P0 #7).
    ///
    /// When `!is_admin` and `tenant_filter` (or the dictionary's own `tenant_scope`)
    /// is set, ONLY rows matching that tenant are loaded into the dictionary, and
    /// the source table's own `tenant_scope` is verified!
    pub fn reload_dictionary_from_table_scoped(
        &self,
        dict_name: &str,
        custom_tables: &CustomTableStore,
        tenant_filter: Option<&str>,
        is_admin: bool,
    ) -> Result<usize> {
        self.reload_dictionary_from_table_with_rls(
            dict_name,
            custom_tables,
            None,
            tenant_filter,
            &[],
            is_admin,
        )
    }

    pub fn reload_dictionary_from_table_with_rls(
        &self,
        dict_name: &str,
        custom_tables: &CustomTableStore,
        caller_role: Option<&str>,
        tenant_filter: Option<&str>,
        rls_filters: &[(String, String)],
        is_admin: bool,
    ) -> Result<usize> {
        self.ensure_writable()?;
        let (def_snapshot, table_name) = {
            let guard = self
                .dicts
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let loaded = guard
                .get(dict_name)
                .ok_or_else(|| DbError::NotFound(format!("dictionary '{dict_name}' not found")))?;
            let tname = match &loaded.def.source {
                DictionarySource::Table(t) => t.clone(),
                _ => {
                    return Err(DbError::InvalidArgument(format!(
                        "dictionary '{dict_name}' is not backed by a Table source"
                    )));
                }
            };
            (loaded.def.clone(), tname)
        };

        let effective_tenant: Option<String> = if is_admin {
            tenant_filter.map(|s| s.to_string())
        } else {
            tenant_filter
                .map(|s| s.to_string())
                .or_else(|| def_snapshot.tenant_scope.clone())
        };

        let src_schema = custom_tables.describe_table(&table_name)?;
        if !is_admin {
            if src_schema.owner_role.is_some() || src_schema.tenant_scope.is_some() {
                src_schema.check_owner_access(
                    caller_role.or(def_snapshot.owner_role.as_deref()),
                    false,
                    effective_tenant.as_deref(),
                )?;
            }
            if let Some(ref st) = src_schema.tenant_scope
                && !effective_tenant
                    .as_deref()
                    .is_some_and(|ct| ct.eq_ignore_ascii_case(st))
            {
                return Err(DbError::PermissionDenied(format!(
                    "cross-tenant dictionary load denied for source table '{table_name}'"
                )));
            }
        }

        let declared_lower: HashSet<String> = if src_schema.allow_extra_columns {
            src_schema
                .columns
                .iter()
                .map(|c| c.name.to_ascii_lowercase())
                .collect()
        } else {
            HashSet::new()
        };

        // Scan and build fresh dictionary OUTSIDE store write lock!
        let src_identity = source_table_identity(&src_schema.table_uuid, src_schema.created_ns);
        let rows = custom_tables.scan_rows_arc(&table_name, true)?;
        let mut fresh = LoadedDictionary::new(def_snapshot);
        if fresh.has_raw_rls_values {
            fresh.source_table_identity = Some(src_identity);
        }
        for row in rows {
            if let Some(ref tenant) = effective_tenant
                && !custom_row_matches_tenant(&row, tenant)
            {
                continue;
            }
            if !is_admin && !rls_filters.is_empty() && !custom_row_matches_rls_filters(&row, rls_filters) {
                continue;
            }
            if fresh.has_raw_rls_values
                && src_schema.allow_extra_columns
                && !fresh.observed_extra_cols_overflowed
            {
                for col_name in row.keys() {
                    if col_name.starts_with("__trajectdb_") {
                        continue;
                    }
                    let low = col_name.to_ascii_lowercase();
                    if !declared_lower.contains(&low)
                        && !fresh.observed_source_extra_cols.contains(&low)
                    {
                        if fresh.observed_source_extra_cols.len() < MAX_OBSERVED_EXTRA_COLS {
                            fresh.observed_source_extra_cols.insert(low);
                        } else {
                            fresh.observed_extra_cols_overflowed = true;
                            break;
                        }
                    }
                }
            }
            let dict_row = json_object_to_dict_row(&row);
            fresh.upsert_row(&dict_row)?;
        }
        let now = now_unix_nanos();
        fresh.def.last_reloaded_ns = now;
        fresh.def.last_loaded_epoch_secs = now / 1_000_000_000;

        let mut guard = self
            .dicts
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let loaded = guard
            .get_mut(dict_name)
            .ok_or_else(|| DbError::NotFound(format!("dictionary '{dict_name}' not found")))?;
        fresh.reload_gen = self.bump_reload_gen();
        self.persist_dict_file(&fresh)?;
        let count = fresh.entries.len();
        *loaded = fresh;
        Ok(count)
    }

    /// List all registered dictionary definitions sorted by name.
    pub fn list_dictionaries(&self) -> Result<Vec<DictionaryDef>> {
        let guard = self
            .dicts
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut out: Vec<DictionaryDef> = guard.values().map(|d| d.def.clone()).collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Returns `true` when no dictionaries are registered in the store.
    pub fn is_empty(&self) -> bool {
        self.dicts.read().map(|g| g.is_empty()).unwrap_or(false)
    }

    /// Fetch metadata definition of a single dictionary.
    pub fn get_dictionary(&self, name: &str) -> Result<Option<DictionaryDef>> {
        let guard = self
            .dicts
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(guard.get(name).map(|d| d.def.clone()))
    }

    /// Number of keys currently loaded in `dict_name`.
    pub fn entry_count(&self, dict_name: &str) -> Result<usize> {
        let guard = self
            .dicts
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let loaded = guard
            .get(dict_name)
            .ok_or_else(|| DbError::NotFound(format!("dictionary '{dict_name}' not found")))?;
        Ok(loaded.entries.len())
    }

    /// Export all dictionaries (definitions + rows) as JSON bytes for stateless S3 persistence.
    pub fn export_state_bytes(&self) -> Result<Vec<u8>> {
        let guard = self
            .dicts
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut names: Vec<&String> = guard.keys().collect();
        names.sort();
        let arr: Vec<JsonValue> = names
            .into_iter()
            .map(|n| guard[n].to_persisted_json())
            .collect();
        let mut root = BTreeMap::new();
        root.insert("version".into(), JsonValue::Int(1));
        root.insert("dictionaries".into(), JsonValue::Array(arr));
        Ok(JsonValue::Object(root).to_canonical_string().into_bytes())
    }

    /// Export the state of [`Self::export_state_bytes`] as a definitions document followed by
    /// bounded row parts, so a Multi-Raft snapshot never needs one chunk for every dictionary.
    ///
    /// `emit` receives [`DictStateExportPart::Defs`] first, also when there are no
    /// dictionaries, then the row parts of each dictionary in name order. A part holds at most
    /// `target_part_bytes` of JSON unless one row is larger, which then travels alone.
    /// [`DictStateImport`] followed by [`Self::finish_state_import`] installs exactly what
    /// [`Self::import_state_bytes`] would.
    pub fn export_state_parts<F>(&self, target_part_bytes: usize, mut emit: F) -> Result<()>
    where
        F: FnMut(DictStateExportPart) -> Result<()>,
    {
        let mut exported: Vec<(String, JsonValue, Vec<JsonValue>)> = Vec::new();
        {
            let guard = self
                .dicts
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let mut names: Vec<&String> = guard.keys().collect();
            names.sort();
            for name in names {
                let mut header = guard[name].to_persisted_json();
                let rows = match &mut header {
                    JsonValue::Object(map) => match map.insert("rows".into(), JsonValue::Array(Vec::new())) {
                        Some(JsonValue::Array(rows)) => rows,
                        _ => Vec::new(),
                    },
                    _ => Vec::new(),
                };
                exported.push((name.clone(), header, rows));
            }
        }
        let headers: Vec<JsonValue> = exported.iter().map(|(_, h, _)| h.clone()).collect();
        let mut root = BTreeMap::new();
        root.insert("version".into(), JsonValue::Int(1));
        root.insert("dictionaries".into(), JsonValue::Array(headers));
        emit(DictStateExportPart::Defs(
            JsonValue::Object(root).to_canonical_string(),
        ))?;
        for (name, _, rows) in exported {
            let owner = JsonValue::String(name).to_canonical_string();
            crate::storage::materialized_views::emit_json_array_parts(
                "dict",
                &owner,
                "rows",
                rows,
                target_part_bytes,
                |s| emit(DictStateExportPart::Part(s)),
            )?;
        }
        Ok(())
    }

    /// Hydrate dictionaries from bytes produced by [`Self::export_state_bytes`].
    pub fn import_state_bytes(&self, bytes: &[u8]) -> Result<()> {
        self.import_state_bytes_with_id_remap(bytes, &HashMap::new())
    }

    /// Hydrate dictionaries from bytes produced by [`Self::export_state_bytes`], remapping any
    /// live `source_table_id` entries through `id_remap` so snapshot-installed replicas stay bound
    /// to freshly assigned local table UUIDs while stale/invalidated bindings remain fail-closed.
    pub fn import_state_bytes_with_id_remap(
        &self,
        bytes: &[u8],
        id_remap: &HashMap<String, String>,
    ) -> Result<()> {
        self.ensure_writable()?;
        let text = std::str::from_utf8(bytes).map_err(|e| DbError::Corruption(e.to_string()))?;
        let parsed = json::parse(text)?;
        let mut fresh = HashMap::new();
        if let Some(arr) = parsed.get("dictionaries").and_then(|x| x.as_array()) {
            for item in arr {
                let loaded = LoadedDictionary::from_persisted_json(item)?;
                validate_identifier(&loaded.def.name)?;
                fresh.insert(loaded.def.name.clone(), loaded);
            }
        }
        self.install_imported_with_remap(fresh, id_remap)
    }

    /// Install the dictionaries that `import` rebuilt from [`Self::export_state_parts`],
    /// replacing every loaded dictionary exactly as [`Self::import_state_bytes`] does. An
    /// import with no dictionaries removes every local one.
    pub fn finish_state_import(&self, import: DictStateImport) -> Result<()> {
        self.finish_state_import_with_id_remap(import, &HashMap::new())
    }

    /// Variant of [`Self::finish_state_import`] that remaps live `source_table_id` bindings
    /// through `id_remap` before persisting dictionary files.
    pub fn finish_state_import_with_id_remap(
        &self,
        import: DictStateImport,
        id_remap: &HashMap<String, String>,
    ) -> Result<()> {
        self.ensure_writable()?;
        self.install_imported_with_remap(import.dicts, id_remap)
    }

    /// Remap currently loaded dictionaries' `source_table_identity` bindings through `id_remap`
    /// and persist any updated dictionary files. Used when a snapshot stream delivers custom
    /// table schemas after dictionary state.
    pub fn remap_source_table_identities(&self, id_remap: &HashMap<String, String>) -> Result<()> {
        if id_remap.is_empty() {
            return Ok(());
        }
        self.ensure_writable()?;
        let mut guard = self
            .dicts
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        for loaded in guard.values_mut() {
            if let Some(ref cur) = loaded.source_table_identity
                && let Some(new_id) = id_remap.get(cur)
                && new_id != cur
            {
                loaded.source_table_identity = Some(new_id.clone());
                loaded.reload_gen = self.bump_reload_gen();
                self.persist_dict_file(loaded)?;
            }
        }
        Ok(())
    }

    /// Replace every loaded dictionary with `fresh` and rewrite the dictionary files.
    fn install_imported_with_remap(
        &self,
        mut fresh: HashMap<String, LoadedDictionary>,
        id_remap: &HashMap<String, String>,
    ) -> Result<()> {
        if !id_remap.is_empty() {
            for loaded in fresh.values_mut() {
                if let Some(ref cur) = loaded.source_table_identity
                    && let Some(new_id) = id_remap.get(cur)
                {
                    loaded.source_table_identity = Some(new_id.clone());
                }
            }
        }
        for loaded in fresh.values_mut() {
            loaded.reload_gen = self.bump_reload_gen();
        }
        let mut guard = self
            .dicts
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let old_names: Vec<String> = guard.keys().cloned().collect();
        *guard = fresh;
        for old_name in old_names {
            if !guard.contains_key(&old_name) {
                let _ = fs::remove_file(self.dict_path(&old_name));
            }
        }
        for loaded in guard.values() {
            self.persist_dict_file(loaded)?;
        }
        Ok(())
    }

    fn dict_path(&self, name: &str) -> PathBuf {
        self.root_dir.join(format!("{name}.json"))
    }

    fn persist_dict_file(&self, loaded: &LoadedDictionary) -> Result<()> {
        self.ensure_writable()?;
        let plain = loaded.to_persisted_json().to_canonical_string().into_bytes();
        let disk_bytes = if let Some(ref kr) = self.active_master_key_ring() {
            kr.encrypt(&dict_file_aad(&loaded.def.name), &plain)?
        } else {
            plain
        };
        atomic_write_bytes(&self.dict_path(&loaded.def.name), &disk_bytes)
    }
}

fn validate_dict_def(def: &DictionaryDef) -> Result<()> {
    validate_identifier(&def.name)?;
    if def.primary_keys.is_empty() {
        return Err(DbError::InvalidArgument(format!(
            "dictionary '{}' must declare at least one primary key",
            def.name
        )));
    }
    if matches!(
        def.layout,
        DictionaryLayout::Flat | DictionaryLayout::Hashed
    ) && def.primary_keys.len() != 1
    {
        return Err(DbError::InvalidArgument(format!(
            "dictionary '{}' with layout {} must have exactly 1 primary key",
            def.name,
            def.layout.as_str()
        )));
    }
    Ok(())
}

/// Validate a `FILE` dictionary source path (P0 #8):
/// - Canonicalizes path (resolving all symlinks and `..`)
/// - Requires `metadata.is_file()` (rejecting `/dev/zero`, FIFOs, sockets, dirs)
/// - When `enforce_allowlist` is true, requires canonical path to reside inside
///   one of `allowed_dirs`.
fn validate_dict_file_path(
    path: &Path,
    allowed_dirs: &[PathBuf],
    enforce_allowlist: bool,
) -> Result<PathBuf> {
    let canonical = fs::canonicalize(path).map_err(|e| {
        DbError::PermissionDenied(format!(
            "FILE dictionary path '{}' cannot be resolved: {e}",
            path.display()
        ))
    })?;
    let meta = fs::metadata(&canonical).map_err(|e| {
        DbError::PermissionDenied(format!(
            "FILE dictionary path '{}' metadata error: {e}",
            canonical.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(DbError::PermissionDenied(format!(
            "FILE dictionary path '{}' is not a regular file",
            canonical.display()
        )));
    }
    if enforce_allowlist {
        let permitted = allowed_dirs.iter().any(|dir| {
            let canon_dir = fs::canonicalize(dir).unwrap_or_else(|_| dir.clone());
            canonical.starts_with(&canon_dir)
        });
        if !permitted {
            return Err(DbError::PermissionDenied(format!(
                "FILE dictionary path '{}' is outside allowed_file_dirs",
                canonical.display()
            )));
        }
    }
    Ok(canonical)
}

enum DictLoadOutcome {
    Loaded(Box<LoadedDictionary>),
    FailClosed(DbError),
    LegacyCorrupt(DbError),
}

#[inline]
fn dict_file_aad(dict_name: &str) -> Vec<u8> {
    format!("trajectdb:dict:{dict_name}").into_bytes()
}

fn load_persisted_dict_file(path: &Path, active_kr: Option<&KeyRing>) -> DictLoadOutcome {
    let raw = match fs::read(path) {
        Ok(b) => b,
        Err(e) => return DictLoadOutcome::FailClosed(DbError::Io(e)),
    };
    let is_env = is_aead_envelope(&raw);
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    let plain = if is_env {
        let Some(kr) = active_kr else {
            return DictLoadOutcome::FailClosed(DbError::Corruption(format!(
                "dictionary file '{}' is AEAD-encrypted but no KMS KeyRing was provided",
                path.display()
            )));
        };
        match kr.decrypt(&dict_file_aad(stem), &raw) {
            Ok(p) => p,
            Err(e) => return DictLoadOutcome::FailClosed(e),
        }
    } else if active_kr.is_some() {
        return DictLoadOutcome::FailClosed(DbError::Corruption(format!(
            "plaintext or tampered dictionary file '{}' rejected while KMS KeyRing is configured",
            path.display()
        )));
    } else {
        raw
    };
    let text = match String::from_utf8(plain) {
        Ok(s) => s,
        Err(e) => {
            let err = DbError::Corruption(format!("dictionary file invalid UTF-8: {e}"));
            return if is_env {
                DictLoadOutcome::FailClosed(err)
            } else {
                DictLoadOutcome::LegacyCorrupt(err)
            };
        }
    };
    let parsed = match json::parse(&text) {
        Ok(v) => v,
        Err(e) => {
            return if is_env {
                DictLoadOutcome::FailClosed(e)
            } else {
                DictLoadOutcome::LegacyCorrupt(e)
            };
        }
    };
    match LoadedDictionary::from_persisted_json(&parsed) {
        Ok(loaded) => DictLoadOutcome::Loaded(Box::new(loaded)),
        Err(e) => {
            if is_env {
                DictLoadOutcome::FailClosed(e)
            } else {
                DictLoadOutcome::LegacyCorrupt(e)
            }
        }
    }
}

/// Bounded streaming read of a JSON / NDJSON dictionary file capped at
/// `MAX_DICT_FILE_BYTES` (32 MiB) via `Read::take(limit + 1)` (P0 #8).
fn load_json_file_bounded(path: &Path, target: &mut LoadedDictionary) -> Result<()> {
    let file = File::open(path)?;
    let mut buf = Vec::new();
    file.take(MAX_DICT_FILE_BYTES + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_DICT_FILE_BYTES {
        return Err(DbError::PayloadTooLarge(format!(
            "FILE dictionary '{}' exceeds MAX_DICT_FILE_BYTES ({} bytes)",
            path.display(),
            MAX_DICT_FILE_BYTES
        )));
    }
    let raw = String::from_utf8(buf)
        .map_err(|e| DbError::Json(format!("dictionary file invalid UTF-8: {e}")))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.starts_with('[') {
        let parsed = json::parse(trimmed)?;
        if let Some(arr) = parsed.as_array() {
            for item in arr {
                if let JsonValue::Object(map) = item {
                    let row = json_object_to_dict_row(map);
                    target.upsert_row(&row)?;
                }
            }
        }
    } else {
        for line in trimmed.lines() {
            let l = line.trim();
            if l.is_empty() {
                continue;
            }
            let parsed = json::parse(l)?;
            if let JsonValue::Object(map) = &parsed {
                let row = json_object_to_dict_row(map);
                target.upsert_row(&row)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod state_parts_tests {
    use super::*;

    fn temp_store(tag: &str) -> (PathBuf, DictionaryStore) {
        let dir = std::env::temp_dir().join(format!(
            "tdb_dict_parts_{tag}_{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let store = DictionaryStore::open(&dir).unwrap();
        (dir, store)
    }

    fn hashed_def(name: &str) -> DictionaryDef {
        DictionaryDef::new(
            name,
            DictionaryLayout::Hashed,
            vec!["id".into()],
            vec![DictionaryAttrDef::new(
                "label",
                DictionaryAttrType::String,
                DictValue::String(String::new()),
            )],
            DictionarySource::Inline,
            0,
        )
    }

    fn fill(store: &DictionaryStore, name: &str, rows: usize) {
        store.create_dictionary(hashed_def(name), false).unwrap();
        let rows = (0..rows)
            .map(|i| {
                BTreeMap::from([
                    ("id".to_string(), DictValue::String(format!("k{i:04}"))),
                    ("label".to_string(), DictValue::String(format!("{name}-{i}-{}", "x".repeat(40)))),
                ])
            })
            .collect();
        store.upsert_rows(name, rows).unwrap();
    }

    fn export_parts(store: &DictionaryStore, target: usize) -> (String, Vec<String>) {
        let mut defs = None;
        let mut parts = Vec::new();
        store
            .export_state_parts(target, |part| {
                match part {
                    DictStateExportPart::Defs(d) => {
                        assert!(defs.is_none(), "one definitions document per export");
                        assert!(parts.is_empty(), "the definitions come first");
                        defs = Some(d);
                    }
                    DictStateExportPart::Part(p) => parts.push(p),
                }
                Ok(())
            })
            .unwrap();
        (defs.expect("the definitions document is always emitted"), parts)
    }

    #[test]
    fn row_parts_are_bounded_and_install_the_same_state_as_one_document() {
        let (dir_a, src) = temp_store("src");
        fill(&src, "alpha", 120);
        fill(&src, "beta", 3);
        let whole = src.export_state_bytes().unwrap();

        let (defs, parts) = export_parts(&src, 1024);
        assert!(parts.len() > 2, "120 rows of about 80 bytes need several 1 KiB parts");
        for part in &parts {
            assert!(part.len() <= 1024, "part of {} bytes exceeds the target", part.len());
        }

        // The rebuilt document is the one-document export, byte for byte.
        let assembled = DictStateImport::assemble_document(&defs, &parts).unwrap();
        assert_eq!(assembled.as_bytes(), whole.as_slice());

        // Parts replace every local dictionary, as a whole document does.
        let (dir_b, dst) = temp_store("dst");
        fill(&dst, "stale", 2);
        let mut import = DictStateImport::begin(defs.as_bytes()).unwrap();
        for part in &parts {
            import.add_part(part.as_bytes()).unwrap();
        }
        dst.finish_state_import(import).unwrap();
        assert_eq!(dst.export_state_bytes().unwrap(), whole);
        assert!(dst.get_dictionary("stale").unwrap().is_none());
        assert_eq!(dst.entry_count("alpha").unwrap(), 120);
        drop(dst);
        // The rewritten files reload to the same state.
        let reopened = DictionaryStore::open(&dir_b).unwrap();
        assert_eq!(reopened.export_state_bytes().unwrap(), whole);

        let _ = fs::remove_dir_all(dir_a);
        let _ = fs::remove_dir_all(dir_b);
    }

    #[test]
    fn empty_export_still_clears_the_receiver() {
        let (dir_a, src) = temp_store("empty_src");
        let (defs, parts) = export_parts(&src, 1024);
        assert!(parts.is_empty());
        let (dir_b, dst) = temp_store("empty_dst");
        fill(&dst, "stale", 2);
        dst.finish_state_import(DictStateImport::begin(defs.as_bytes()).unwrap())
            .unwrap();
        assert!(dst.list_dictionaries().unwrap().is_empty());
        let _ = fs::remove_dir_all(dir_a);
        let _ = fs::remove_dir_all(dir_b);
    }

    #[test]
    fn a_part_for_an_unlisted_dictionary_is_refused() {
        let (dir, src) = temp_store("unlisted");
        fill(&src, "alpha", 2);
        let (defs, _) = export_parts(&src, 1024);
        let mut import = DictStateImport::begin(defs.as_bytes()).unwrap();
        let err = import
            .add_part(br#"{"dict":"ghost","rows":[{"id":"1","label":"x"}]}"#)
            .unwrap_err();
        assert!(matches!(err, DbError::Corruption(_)), "{err}");
        assert!(DictStateImport::assemble_document(
            &defs,
            &[r#"{"dict":"ghost","rows":[]}"#.to_string()]
        )
        .is_err());
        let _ = fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod access_control_tests {
    use super::*;
    use crate::security::RoleDef;

    fn temp_store(tag: &str) -> (PathBuf, DictionaryStore) {
        let dir = std::env::temp_dir().join(format!(
            "tdb_dict_acl_{tag}_{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let store = DictionaryStore::open(&dir).unwrap();
        (dir, store)
    }

    fn src_meta(table: &str, cols: &[&str]) -> HashMap<String, SourceTableMeta> {
        HashMap::from([(
            table.to_ascii_lowercase(),
            SourceTableMeta {
                owner_role: None,
                tenant_scope: None,
                declared_columns_lower: cols.iter().map(|c| c.to_ascii_lowercase()).collect(),
                allow_extra_columns: true,
                table_uuid: format!("uuid_{}", table.to_ascii_lowercase()),
                created_ns: 1,
            },
        )])
    }

    fn make_scope(
        role_name: &str,
        is_superuser: bool,
        allowed_tables: &[&str],
        rls_policies: Vec<RlsPolicy>,
        source_meta: HashMap<String, SourceTableMeta>,
    ) -> DictReadScope {
        make_scope_full(role_name, is_superuser, is_superuser, None, allowed_tables, rls_policies, source_meta)
    }

    fn make_scope_full(
        role_name: &str,
        is_superuser: bool,
        is_admin: bool,
        tenant_scope: Option<&str>,
        allowed_tables: &[&str],
        rls_policies: Vec<RlsPolicy>,
        source_meta: HashMap<String, SourceTableMeta>,
    ) -> DictReadScope {
        let grants = Arc::new(GrantedRole::from(RoleDef {
            role_name: role_name.to_string(),
            is_superuser,
            can_write: false,
            can_admin: is_admin && !is_superuser,
            allowed_tables: allowed_tables.iter().map(|s| s.to_string()).collect::<HashSet<_>>(),
            api_key: None,
            created_ns: 0,
        }));
        DictReadScope::with_static_meta(
            role_name.to_string(),
            is_superuser,
            is_admin,
            tenant_scope.map(str::to_string),
            grants,
            rls_policies,
            source_meta,
        )
    }

    #[test]
    fn table_dictionary_enforces_source_select_grant_and_hides_missing_names() {
        let (dir, store) = temp_store("select_grant");
        let def = DictionaryDef::new(
            "payroll_dict",
            DictionaryLayout::Hashed,
            vec!["emp_id".into()],
            vec![DictionaryAttrDef::new(
                "salary",
                DictionaryAttrType::String,
                DictValue::String(String::new()),
            )],
            DictionarySource::Table("payroll".into()),
            0,
        );
        store.create_dictionary(def, false).unwrap();
        store
            .upsert_rows(
                "payroll_dict",
                vec![BTreeMap::from([
                    ("emp_id".to_string(), DictValue::UInt64(2)),
                    ("salary".to_string(), DictValue::String("250000".into())),
                ])],
            )
            .unwrap();

        let analyst = make_scope("analyst", false, &["public_info"], Vec::new(), HashMap::new());
        let err_existing = store
            .dict_get_authorized("payroll_dict", "salary", &DictKey::from_u64(2), &analyst)
            .unwrap_err();
        let err_missing = store
            .dict_get_authorized("ghost_dict", "salary", &DictKey::from_u64(2), &analyst)
            .unwrap_err();
        assert!(matches!(err_existing, DbError::PermissionDenied(_)));
        assert!(matches!(err_missing, DbError::PermissionDenied(_)));
        assert!(matches!(
            store.dict_has_authorized("payroll_dict", &DictKey::from_u64(2), &analyst),
            Err(DbError::PermissionDenied(_))
        ));

        let payroll_reader = make_scope(
            "hr",
            false,
            &["payroll"],
            Vec::new(),
            src_meta("payroll", &["emp_id", "salary"]),
        );
        assert_eq!(
            store
                .dict_get_authorized("payroll_dict", "salary", &DictKey::from_u64(2), &payroll_reader)
                .unwrap(),
            Some(DictValue::String("250000".into()))
        );
        assert!(store
            .dict_has_authorized("payroll_dict", &DictKey::from_u64(2), &payroll_reader)
            .unwrap());

        // Missing source-table metadata (dropped/renamed source) fails closed for non-superusers.
        let orphaned_reader = make_scope("hr", false, &["payroll"], Vec::new(), HashMap::new());
        assert!(matches!(
            store.dict_get_authorized("payroll_dict", "salary", &DictKey::from_u64(2), &orphaned_reader),
            Err(DbError::PermissionDenied(_))
        ));
        assert!(matches!(
            store.dict_has_authorized("payroll_dict", &DictKey::from_u64(2), &orphaned_reader),
            Err(DbError::PermissionDenied(_))
        ));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn table_dictionary_enforces_rls_filtering_and_fails_closed_when_column_absent() {
        let (dir, store) = temp_store("rls");
        let with_col = DictionaryDef::new(
            "orders_dict",
            DictionaryLayout::Hashed,
            vec!["id".into()],
            vec![
                DictionaryAttrDef::new(
                    "customer",
                    DictionaryAttrType::String,
                    DictValue::String(String::new()),
                ),
                DictionaryAttrDef::new(
                    "note",
                    DictionaryAttrType::String,
                    DictValue::String(String::new()),
                ),
            ],
            DictionarySource::Table("orders".into()),
            0,
        );
        let without_col = DictionaryDef::new(
            "orders_notes_only",
            DictionaryLayout::Hashed,
            vec!["id".into()],
            vec![DictionaryAttrDef::new(
                "note",
                DictionaryAttrType::String,
                DictValue::String(String::new()),
            )],
            DictionarySource::Table("orders".into()),
            0,
        );
        store.create_dictionary(with_col, false).unwrap();
        store.create_dictionary(without_col, false).unwrap();
        store
            .upsert_rows(
                "orders_dict",
                vec![
                    BTreeMap::from([
                        ("id".to_string(), DictValue::UInt64(1)),
                        ("customer".to_string(), DictValue::String("A".into())),
                        ("note".to_string(), DictValue::String("alpha".into())),
                    ]),
                    BTreeMap::from([
                        ("id".to_string(), DictValue::UInt64(2)),
                        ("customer".to_string(), DictValue::String("B".into())),
                        ("note".to_string(), DictValue::String("beta_secret".into())),
                    ]),
                ],
            )
            .unwrap();
        store
            .upsert_rows(
                "orders_notes_only",
                vec![BTreeMap::from([
                    ("id".to_string(), DictValue::UInt64(2)),
                    ("note".to_string(), DictValue::String("beta_secret".into())),
                ])],
            )
            .unwrap();

        let policy = RlsPolicy {
            policy_name: "orders_a".into(),
            table_name: "orders".into(),
            role_name: "tenant_a".into(),
            filter_column: "customer".into(),
            filter_value: "A".into(),
            created_ns: 0,
        };
        let tenant_a = make_scope(
            "tenant_a",
            false,
            &["orders"],
            vec![policy],
            src_meta("orders", &["id", "customer", "note"]),
        );
        let admin = make_scope("admin", true, &[], Vec::new(), HashMap::new());

        assert_eq!(
            store
                .dict_get_authorized("orders_dict", "note", &DictKey::from_u64(1), &tenant_a)
                .unwrap(),
            Some(DictValue::String("alpha".into()))
        );
        assert_eq!(
            store
                .dict_get_authorized("orders_dict", "note", &DictKey::from_u64(2), &tenant_a)
                .unwrap(),
            None
        );
        assert!(!store
            .dict_has_authorized("orders_dict", &DictKey::from_u64(2), &tenant_a)
            .unwrap());

        assert!(matches!(
            store.dict_get_authorized("orders_notes_only", "note", &DictKey::from_u64(2), &tenant_a),
            Err(DbError::PermissionDenied(_))
        ));
        assert!(matches!(
            store.dict_has_authorized("orders_notes_only", &DictKey::from_u64(2), &tenant_a),
            Err(DbError::PermissionDenied(_))
        ));

        assert_eq!(
            store
                .dict_get_authorized("orders_notes_only", "note", &DictKey::from_u64(2), &admin)
                .unwrap(),
            Some(DictValue::String("beta_secret".into()))
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn owner_and_inline_dictionary_access_checks_block_other_roles() {
        let (dir, store) = temp_store("owner_inline");
        let owned = DictionaryDef::new(
            "role_a_dict",
            DictionaryLayout::Hashed,
            vec!["id".into()],
            vec![DictionaryAttrDef::new(
                "val",
                DictionaryAttrType::String,
                DictValue::String(String::new()),
            )],
            DictionarySource::Table("shared_src".into()),
            0,
        )
        .with_owner_role(Some("role_a".into()));
        let inline_admin = DictionaryDef::new(
            "secret_inline",
            DictionaryLayout::Hashed,
            vec!["id".into()],
            vec![DictionaryAttrDef::new(
                "val",
                DictionaryAttrType::String,
                DictValue::String(String::new()),
            )],
            DictionarySource::Inline,
            0,
        );
        store.create_dictionary(owned, false).unwrap();
        store.create_dictionary(inline_admin, false).unwrap();
        for name in ["role_a_dict", "secret_inline"] {
            store
                .upsert_rows(
                    name,
                    vec![BTreeMap::from([
                        ("id".to_string(), DictValue::UInt64(1)),
                        ("val".to_string(), DictValue::String("top_secret".into())),
                    ])],
                )
                .unwrap();
        }

        let role_a = make_scope(
            "role_a",
            false,
            &["shared_src"],
            Vec::new(),
            src_meta("shared_src", &["id", "val"]),
        );
        let role_b = make_scope(
            "role_b",
            false,
            &["shared_src"],
            Vec::new(),
            src_meta("shared_src", &["id", "val"]),
        );
        assert_eq!(
            store
                .dict_get_authorized("role_a_dict", "val", &DictKey::from_u64(1), &role_a)
                .unwrap(),
            Some(DictValue::String("top_secret".into()))
        );
        assert!(matches!(
            store.dict_get_authorized("role_a_dict", "val", &DictKey::from_u64(1), &role_b),
            Err(DbError::PermissionDenied(_))
        ));
        assert!(matches!(
            store.dict_get_authorized("secret_inline", "val", &DictKey::from_u64(1), &role_b),
            Err(DbError::PermissionDenied(_))
        ));

        let inline_reader =
            make_scope("reader", false, &["secret_inline"], Vec::new(), HashMap::new());
        assert_eq!(
            store
                .dict_get_authorized("secret_inline", "val", &DictKey::from_u64(1), &inline_reader)
                .unwrap(),
            Some(DictValue::String("top_secret".into()))
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rls_uses_raw_source_values_over_defaults_and_blocks_wildcard_enumeration() {
        let (dir, store) = temp_store("raw_rls_and_enum");
        let def = DictionaryDef::new(
            "orders_default_a",
            DictionaryLayout::Hashed,
            vec!["id".into()],
            vec![
                DictionaryAttrDef::new(
                    "customer",
                    DictionaryAttrType::String,
                    DictValue::String("A".into()),
                ),
                DictionaryAttrDef::new(
                    "note",
                    DictionaryAttrType::String,
                    DictValue::String(String::new()),
                ),
            ],
            DictionarySource::Table("orders".into()),
            0,
        );
        store.create_dictionary(def, false).unwrap();
        // Uppercase `Customer` key in source + NULL customer row must NOT inherit DEFAULT 'A'.
        store
            .upsert_rows(
                "orders_default_a",
                vec![
                    BTreeMap::from([
                        ("id".to_string(), DictValue::UInt64(1)),
                        ("Customer".to_string(), DictValue::String("A".into())),
                        ("note".to_string(), DictValue::String("ok_a".into())),
                    ]),
                    BTreeMap::from([
                        ("id".to_string(), DictValue::UInt64(2)),
                        ("Customer".to_string(), DictValue::String("B".into())),
                        ("note".to_string(), DictValue::String("secret_b".into())),
                    ]),
                    BTreeMap::from([
                        ("id".to_string(), DictValue::UInt64(3)),
                        ("Customer".to_string(), DictValue::Null),
                        ("note".to_string(), DictValue::String("secret_null".into())),
                    ]),
                ],
            )
            .unwrap();

        let pol = RlsPolicy {
            policy_name: "orders_a".into(),
            table_name: "orders".into(),
            role_name: "tenant_a".into(),
            filter_column: "customer".into(),
            filter_value: "A".into(),
            created_ns: 0,
        };
        let tenant_a = make_scope(
            "tenant_a",
            false,
            &["orders"],
            vec![pol],
            src_meta("orders", &["id", "customer", "note"]),
        );
        assert_eq!(
            store
                .dict_get_authorized("orders_default_a", "note", &DictKey::from_u64(1), &tenant_a)
                .unwrap(),
            Some(DictValue::String("ok_a".into()))
        );
        assert_eq!(
            store
                .dict_get_authorized("orders_default_a", "note", &DictKey::from_u64(2), &tenant_a)
                .unwrap(),
            None
        );
        assert_eq!(
            store
                .dict_get_authorized("orders_default_a", "note", &DictKey::from_u64(3), &tenant_a)
                .unwrap(),
            None
        );

        // Non-superuser with wildcard SELECT ON * gets identical PermissionDenied for missing dict.
        let wildcard = make_scope("wild", false, &["*"], Vec::new(), HashMap::new());
        assert!(matches!(
            store.authorize_dictionary_read("missing_dict", &wildcard),
            Err(DbError::PermissionDenied(_))
        ));
        assert!(matches!(
            store.dict_get_authorized("missing_dict", "note", &DictKey::from_u64(1), &wildcard),
            Err(DbError::PermissionDenied(_))
        ));

        // `can_admin` non-superuser with an `ON spans` policy is NOT tenant-filtered.
        let spans_pol = RlsPolicy {
            policy_name: "spans_a".into(),
            table_name: "spans".into(),
            role_name: "ops_admin".into(),
            filter_column: "customer".into(),
            filter_value: "A".into(),
            created_ns: 0,
        };
        let ops_admin = make_scope_full(
            "ops_admin",
            false,
            true,
            Some("proj_a"),
            &["*"],
            vec![spans_pol],
            src_meta("orders", &["id", "customer", "note"]),
        );
        assert_eq!(
            store
                .dict_get_authorized("orders_default_a", "note", &DictKey::from_u64(2), &ops_admin)
                .unwrap(),
            Some(DictValue::String("secret_b".into()))
        );

        // Restart / reopen preserves raw RLS override semantics identically (NULL still denied).
        let reopened = DictionaryStore::open(&dir).unwrap();
        assert_eq!(
            reopened
                .dict_get_authorized("orders_default_a", "note", &DictKey::from_u64(1), &tenant_a)
                .unwrap(),
            Some(DictValue::String("ok_a".into()))
        );
        assert_eq!(
            reopened
                .dict_get_authorized("orders_default_a", "note", &DictKey::from_u64(3), &tenant_a)
                .unwrap(),
            None
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn dual_tenant_columns_enforce_only_policy_column_and_match_after_reopen() {
        let (dir, store) = temp_store("dual_tenant_cols");
        let def = DictionaryDef::new(
            "dual_dict",
            DictionaryLayout::Hashed,
            vec!["id".into()],
            vec![
                DictionaryAttrDef::new(
                    "project_id",
                    DictionaryAttrType::String,
                    DictValue::String(String::new()),
                ),
                DictionaryAttrDef::new(
                    "val",
                    DictionaryAttrType::String,
                    DictValue::String(String::new()),
                ),
            ],
            DictionarySource::Table("dual_tbl".into()),
            0,
        );
        store.create_dictionary(def, false).unwrap();
        // Source rows carry both `project_id` and an undeclared `org_id` with a different value.
        store
            .upsert_rows(
                "dual_dict",
                vec![
                    BTreeMap::from([
                        ("id".to_string(), DictValue::UInt64(1)),
                        ("project_id".to_string(), DictValue::String("proj_a".into())),
                        ("org_id".to_string(), DictValue::String("org_shared".into())),
                        ("val".to_string(), DictValue::String("visible_a".into())),
                    ]),
                    BTreeMap::from([
                        ("id".to_string(), DictValue::UInt64(2)),
                        ("project_id".to_string(), DictValue::String("proj_b".into())),
                        ("org_id".to_string(), DictValue::String("org_shared".into())),
                        ("val".to_string(), DictValue::String("hidden_b".into())),
                    ]),
                ],
            )
            .unwrap();

        let pol = RlsPolicy {
            policy_name: "spans_proj_a".into(),
            table_name: "spans".into(),
            role_name: "tenant_a".into(),
            filter_column: "project_id".into(),
            filter_value: "proj_a".into(),
            created_ns: 0,
        };
        let meta = HashMap::from([(
            "dual_tbl".to_string(),
            SourceTableMeta {
                owner_role: None,
                tenant_scope: None,
                declared_columns_lower: HashSet::from([
                    "id".into(),
                    "project_id".into(),
                    "org_id".into(),
                    "val".into(),
                ]),
                allow_extra_columns: true,
                table_uuid: "uuid_dual_tbl".into(),
                created_ns: 1,
            },
        )]);
        let tenant_a = make_scope_full(
            "tenant_a",
            false,
            false,
            Some("proj_a"),
            &["dual_tbl"],
            vec![pol],
            meta,
        );

        // Before reopen, after reopen, and after snapshot parts import: row 1 matches
        // `project_id = 'proj_a'` even though undeclared `org_id` differs.
        let reopened = DictionaryStore::open(&dir).unwrap();
        let (snap_dir, snap_store) = temp_store("dual_tenant_snap");
        let mut defs_doc = String::new();
        let mut parts = Vec::new();
        store
            .export_state_parts(64, |p| {
                match p {
                    DictStateExportPart::Defs(d) => defs_doc = d,
                    DictStateExportPart::Part(s) => parts.push(s),
                }
                Ok(())
            })
            .unwrap();
        let mut imp = DictStateImport::begin(defs_doc.as_bytes()).unwrap();
        for p in &parts {
            imp.add_part(p.as_bytes()).unwrap();
        }
        snap_store.finish_state_import(imp).unwrap();

        for s in [&store, &reopened, &snap_store] {
            assert_eq!(
                s.dict_get_authorized("dual_dict", "val", &DictKey::from_u64(1), &tenant_a)
                    .unwrap(),
                Some(DictValue::String("visible_a".into()))
            );
            assert_eq!(
                s.dict_get_authorized("dual_dict", "val", &DictKey::from_u64(2), &tenant_a)
                    .unwrap(),
                None
            );
            assert!(s
                .dict_has_authorized("dual_dict", &DictKey::from_u64(1), &tenant_a)
                .unwrap());
            assert!(!s
                .dict_has_authorized("dual_dict", &DictKey::from_u64(2), &tenant_a)
                .unwrap());
        }

        let _ = fs::remove_dir_all(dir);
        let _ = fs::remove_dir_all(snap_dir);
    }

    #[test]
    fn recreated_source_table_with_new_identity_fails_closed_until_reloaded() {
        let (dir, store) = temp_store("recreated_source_id");
        let def = DictionaryDef::new(
            "bound_dict",
            DictionaryLayout::Hashed,
            vec!["id".into()],
            vec![DictionaryAttrDef::new(
                "secret",
                DictionaryAttrType::String,
                DictValue::String(String::new()),
            )],
            DictionarySource::Table("src_tbl".into()),
            0,
        );
        store.create_dictionary(def, false).unwrap();
        store
            .upsert_rows(
                "bound_dict",
                vec![BTreeMap::from([
                    ("id".to_string(), DictValue::UInt64(1)),
                    ("secret".to_string(), DictValue::String("old_tenant_secret".into())),
                ])],
            )
            .unwrap();
        // Bind dictionary to original table UUID `uuid_old`.
        {
            let mut guard = store.dicts.write().unwrap();
            let loaded = guard.get_mut("bound_dict").unwrap();
            loaded.source_table_identity = Some("uuid_old".into());
            store.persist_dict_file(loaded).unwrap();
        }

        let old_meta = HashMap::from([(
            "src_tbl".to_string(),
            SourceTableMeta {
                owner_role: None,
                tenant_scope: None,
                declared_columns_lower: HashSet::from(["id".into(), "secret".into()]),
                allow_extra_columns: true,
                table_uuid: "uuid_old".into(),
                created_ns: 1,
            },
        )]);
        let new_meta = HashMap::from([(
            "src_tbl".to_string(),
            SourceTableMeta {
                owner_role: None,
                tenant_scope: None,
                declared_columns_lower: HashSet::from(["id".into(), "secret".into()]),
                allow_extra_columns: true,
                table_uuid: "uuid_new_recreated".into(),
                created_ns: 2,
            },
        )]);

        let reader_old = make_scope("reader", false, &["src_tbl"], Vec::new(), old_meta);
        let reader_new = make_scope("reader", false, &["src_tbl"], Vec::new(), new_meta);
        assert_eq!(
            store
                .dict_get_authorized("bound_dict", "secret", &DictKey::from_u64(1), &reader_old)
                .unwrap(),
            Some(DictValue::String("old_tenant_secret".into()))
        );
        // Recreated table with different identity MUST fail closed before AND after reopen.
        let reopened = DictionaryStore::open(&dir).unwrap();
        for s in [&store, &reopened] {
            assert!(matches!(
                s.dict_get_authorized("bound_dict", "secret", &DictKey::from_u64(1), &reader_new),
                Err(DbError::PermissionDenied(_))
            ));
            assert!(matches!(
                s.dict_has_authorized("bound_dict", &DictKey::from_u64(1), &reader_new),
                Err(DbError::PermissionDenied(_))
            ));
        }
        // `invalidate_table_source` also invalidates even against `old_meta`.
        store.invalidate_table_source("src_tbl");
        assert!(matches!(
            store.dict_get_authorized("bound_dict", "secret", &DictKey::from_u64(1), &reader_old),
            Err(DbError::PermissionDenied(_))
        ));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn legacy_row_visible_to_tenant_ignores_workspace_id() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_dict_ws_legacy_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        let store = DictionaryStore::open(&dir).unwrap();
        let def = DictionaryDef::new(
            "ws_dict",
            DictionaryLayout::Hashed,
            vec!["id".into()],
            vec![
                DictionaryAttrDef::new(
                    "workspace_id",
                    DictionaryAttrType::String,
                    DictValue::String(String::new()),
                ),
                DictionaryAttrDef::new(
                    "v",
                    DictionaryAttrType::String,
                    DictValue::String(String::new()),
                ),
            ],
            DictionarySource::Inline,
            0,
        );
        store.create_dictionary(def, true).unwrap();
        store
            .upsert_rows(
                "ws_dict",
                vec![BTreeMap::from([
                    ("id".to_string(), DictValue::UInt64(1)),
                    ("workspace_id".to_string(), DictValue::String("wsB".into())),
                    ("v".to_string(), DictValue::String("x".into())),
                ])],
            )
            .unwrap();
        assert_eq!(
            store
                .dict_get_scoped("ws_dict", "v", &DictKey::Single("1".into()), Some("wsA"), false)
                .unwrap(),
            Some(DictValue::String("x".into()))
        );
        assert!(
            store
                .dict_has_scoped("ws_dict", &DictKey::Single("1".into()), Some("wsA"), false)
                .unwrap()
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn import_id_remap_preserves_live_binding_and_keeps_invalidated_binding_closed() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_dict_id_remap_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        let src = DictionaryStore::open(dir.join("src")).unwrap();
        let dst = DictionaryStore::open(dir.join("dst")).unwrap();
        for name in ["live_dict", "stale_dict"] {
            let def = DictionaryDef::new(
                name,
                DictionaryLayout::Hashed,
                vec!["id".into()],
                vec![DictionaryAttrDef::new(
                    "secret",
                    DictionaryAttrType::String,
                    DictValue::String(String::new()),
                )],
                DictionarySource::Table("src_tbl".into()),
                0,
            );
            src.create_dictionary(def, true).unwrap();
            src.upsert_rows(
                name,
                vec![BTreeMap::from([
                    ("id".to_string(), DictValue::UInt64(1)),
                    ("secret".to_string(), DictValue::String("val".into())),
                ])],
            )
            .unwrap();
        }
        {
            let mut guard = src.dicts.write().unwrap();
            guard.get_mut("live_dict").unwrap().source_table_identity = Some("old_live_uuid".into());
            guard.get_mut("stale_dict").unwrap().source_table_identity = Some("old_dropped_uuid".into());
        }
        let exported = src.export_state_bytes().unwrap();
        let remap = HashMap::from([("old_live_uuid".to_string(), "new_snap_uuid".to_string())]);
        dst.import_state_bytes_with_id_remap(&exported, &remap).unwrap();

        let dst_meta = HashMap::from([(
            "src_tbl".to_string(),
            SourceTableMeta {
                owner_role: None,
                tenant_scope: None,
                declared_columns_lower: HashSet::from(["id".into(), "secret".into()]),
                allow_extra_columns: true,
                table_uuid: "new_snap_uuid".into(),
                created_ns: 1,
            },
        )]);
        let scope = make_scope("reader", false, &["src_tbl"], Vec::new(), dst_meta);
        assert_eq!(
            dst.dict_get_authorized("live_dict", "secret", &DictKey::from_u64(1), &scope)
                .unwrap(),
            Some(DictValue::String("val".into()))
        );
        assert!(matches!(
            dst.dict_get_authorized("stale_dict", "secret", &DictKey::from_u64(1), &scope),
            Err(DbError::PermissionDenied(_))
        ));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn passive_lifetime_refresh_does_not_overwrite_concurrent_level_2_reload() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_dict_passive_vs_l2_race_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file_dir = dir.join("files");
        fs::create_dir_all(&file_dir).unwrap();
        let data_file = file_dir.join("race.ndjson");
        fs::write(
            &data_file,
            r#"{"id":1,"tenant_id":"A","Secret":"mixed_v2","tag":"t2"}"#,
        )
        .unwrap();

        let store = Arc::new(DictionaryStore::open(&dir).unwrap());
        store.set_allowed_file_dirs(vec![file_dir.clone()]).unwrap();

        let def = DictionaryDef::new(
            "race_file_dict",
            DictionaryLayout::Hashed,
            vec!["id".into()],
            vec![
                DictionaryAttrDef::new(
                    "tenant_id",
                    DictionaryAttrType::String,
                    DictValue::String(String::new()),
                ),
                DictionaryAttrDef::new(
                    "secret",
                    DictionaryAttrType::String,
                    DictValue::String("fallback".into()),
                ),
                DictionaryAttrDef::new(
                    "tag",
                    DictionaryAttrType::String,
                    DictValue::String("init".into()),
                ),
            ],
            DictionarySource::JsonFile(data_file.clone()),
            1,
        );
        // Install at apply level 1 so the dictionary starts legacy (`has_raw_rls_values = false`)
        // and force its LIFETIME to be expired.
        {
            let _l1 = crate::cluster::apply_level::ApplyLevelScope::enter(
                crate::cluster::apply_level::APPLY_LEVEL_UNSTAMPED,
            );
            store.create_dictionary(def.clone(), true).unwrap();
        }
        {
            let mut guard = store.dicts.write().unwrap();
            let loaded = guard.get_mut("race_file_dict").unwrap();
            assert!(!loaded.has_raw_rls_values);
            loaded.def.last_loaded_epoch_secs = 1;
            loaded.def.last_reloaded_ns = 1_000_000_000;
            store.persist_dict_file(loaded).unwrap();
        }
        assert!(store.is_expired("race_file_dict").unwrap());

        // Inject an explicit level-2 RELOAD right after the passive LIFETIME refresh finishes
        // reading the file outside the lock and right before it acquires the write lock.
        let hook_ran = Arc::new(AtomicBool::new(false));
        let hook_ran_c = Arc::clone(&hook_ran);
        let store_c = Arc::clone(&store);
        *store.reload_before_write_lock_hook.lock().unwrap() = Some(Box::new(move || {
            hook_ran_c.store(true, Ordering::SeqCst);
            let _l2 = crate::cluster::apply_level::ApplyLevelScope::enter(
                crate::cluster::apply_level::LEVEL_DICTIONARY_READ_ACCESS_CONTROL,
            );
            store_c.reload_dictionary("race_file_dict").unwrap();
        }));

        // Trigger passive LIFETIME refresh via a local read outside apply scope.
        let super_scope = make_scope("admin", true, &["*"], Vec::new(), HashMap::new());
        let val = store
            .dict_get_authorized(
                "race_file_dict",
                "secret",
                &DictKey::from_u64(1),
                &super_scope,
            )
            .unwrap();
        assert!(
            hook_ran.load(Ordering::SeqCst),
            "concurrent level-2 reload hook must have executed during passive refresh"
        );
        assert_eq!(
            val,
            Some(DictValue::String("mixed_v2".into())),
            "passive refresh must not overwrite concurrent level-2 case-insensitive rows"
        );

        // Verify in-memory flag and on-disk persisted JSON kept level-2 `raw_rls_v = 3`.
        {
            let guard = store.dicts.read().unwrap();
            let loaded = guard.get("race_file_dict").unwrap();
            assert!(
                loaded.has_raw_rls_values,
                "concurrent level-2 RELOAD must preserve has_raw_rls_values=true"
            );
        }
        let persisted = fs::read_to_string(dir.join("dictionaries/race_file_dict.json")).unwrap();
        assert!(
            persisted.contains("\"raw_rls_v\":3"),
            "persisted file must retain raw_rls_v=3, got: {persisted}"
        );

        // Non-superuser row-policy reader at level 2 must succeed (not PermissionDenied).
        let tenant_a_scope = make_scope(
            "reader_a",
            false,
            &["race_file_dict"],
            vec![RlsPolicy {
                policy_name: "p_a".into(),
                table_name: "race_file_dict".into(),
                role_name: "reader_a".into(),
                filter_column: "tenant_id".into(),
                filter_value: "A".into(),
                created_ns: 0,
            }],
            HashMap::new(),
        );
        let rls_val = {
            let _l2 = crate::cluster::apply_level::ApplyLevelScope::enter(
                crate::cluster::apply_level::LEVEL_DICTIONARY_READ_ACCESS_CONTROL,
            );
            store
                .dict_get_authorized(
                    "race_file_dict",
                    "secret",
                    &DictKey::from_u64(1),
                    &tenant_a_scope,
                )
                .unwrap()
        };
        assert_eq!(rls_val, Some(DictValue::String("mixed_v2".into())));

        // Verify a concurrent CREATE OR REPLACE during passive refresh is also never overwritten.
        {
            let mut guard = store.dicts.write().unwrap();
            let loaded = guard.get_mut("race_file_dict").unwrap();
            loaded.def.last_loaded_epoch_secs = 1;
            loaded.def.last_reloaded_ns = 1_000_000_000;
        }
        let data_file_v3 = file_dir.join("race_v3.ndjson");
        fs::write(
            &data_file_v3,
            r#"{"id":1,"tenant_id":"A","Secret":"replaced_v3","tag":"t3"}"#,
        )
        .unwrap();
        let mut def_v3 = def;
        def_v3.source = DictionarySource::JsonFile(data_file_v3);
        let hook2_ran = Arc::new(AtomicBool::new(false));
        let hook2_ran_c = Arc::clone(&hook2_ran);
        let store_c2 = Arc::clone(&store);
        *store.reload_before_write_lock_hook.lock().unwrap() = Some(Box::new(move || {
            hook2_ran_c.store(true, Ordering::SeqCst);
            store_c2.create_dictionary(def_v3, true).unwrap();
        }));
        let val_v3 = store
            .dict_get_authorized(
                "race_file_dict",
                "secret",
                &DictKey::from_u64(1),
                &super_scope,
            )
            .unwrap();
        assert!(hook2_ran.load(Ordering::SeqCst));
        assert_eq!(
            val_v3,
            Some(DictValue::String("replaced_v3".into())),
            "stale passive refresh must not overwrite concurrent CREATE OR REPLACE"
        );

        let _ = fs::remove_dir_all(dir);
    }
}
