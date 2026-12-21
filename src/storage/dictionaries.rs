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

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::RwLock;

use crate::codec::json::{self, JsonValue};
use crate::crypto::aead::{is_aead_envelope, KeyRing};
use crate::error::{DbError, Result};
use crate::model::ids::now_unix_nanos;
use crate::storage::custom_tables::{
    atomic_write_bytes, check_create_owner, check_owner_access, quarantine_corrupt_file,
    remove_file_if_exists, validate_identifier, CustomTableStore,
};

/// Maximum file size permitted for `FILE` (`JsonFile`) dictionary sources (32 MiB, P0 #8).
pub const MAX_DICT_FILE_BYTES: u64 = 32 * 1024 * 1024;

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
    /// Canonical encoded key -> (attribute name -> typed value).
    entries: HashMap<String, HashMap<String, DictValue>>,
    /// Preserved primary key column values per canonical key for lossless persistence + RLS.
    key_columns: HashMap<String, Vec<String>>,
}

impl LoadedDictionary {
    fn new(def: DictionaryDef) -> Self {
        let attr_index = def
            .attributes
            .iter()
            .enumerate()
            .map(|(i, a)| (a.name.clone(), i))
            .collect();
        Self {
            def,
            attr_index,
            entries: HashMap::new(),
            key_columns: HashMap::new(),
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
                if matches!(
                    pk_name.as_str(),
                    "project_id" | "tenant_id" | "org_id"
                ) && !pk_val.is_empty()
                    && !pk_val.eq_ignore_ascii_case(caller_tenant)
                {
                    return false;
                }
            }
        }
        true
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
        let mut pk_vals = Vec::with_capacity(self.def.primary_keys.len());
        for pk in &self.def.primary_keys {
            let v = row.get(pk).ok_or_else(|| {
                DbError::InvalidArgument(format!(
                    "row for dictionary '{}' missing primary key column '{pk}'",
                    self.def.name
                ))
            })?;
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
            let val = match row.get(&attr.name) {
                Some(DictValue::Null) => {
                    if attr.attr_type.is_nullable() {
                        DictValue::Null
                    } else {
                        attr.default_value.clone()
                    }
                }
                Some(v) => attr.attr_type.coerce(&v.to_json()),
                None => attr.default_value.clone(),
            };
            attrs.insert(attr.name.clone(), val);
        }

        self.entries.insert(canonical.clone(), attrs);
        self.key_columns.insert(canonical, pk_vals);
        Ok(())
    }

    fn to_persisted_json(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert("version".into(), JsonValue::Int(1));
        root.insert("def".into(), self.def.to_json());

        let mut sorted_keys: Vec<&String> = self.entries.keys().collect();
        sorted_keys.sort();
        let mut rows = Vec::with_capacity(sorted_keys.len());
        for canon_key in sorted_keys {
            let mut row_obj = BTreeMap::new();
            if let Some(pk_vals) = self.key_columns.get(canon_key) {
                for (pk_name, pk_val) in self.def.primary_keys.iter().zip(pk_vals.iter()) {
                    row_obj.insert(pk_name.clone(), JsonValue::String(pk_val.clone()));
                }
            }
            if let Some(attrs) = self.entries.get(canon_key) {
                for attr in &self.def.attributes {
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
        let mut loaded = Self::new(def);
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

/// Concurrent, durably-persisted ClickHouse Dictionary catalog and lookup store.
pub struct DictionaryStore {
    root_dir: PathBuf,
    allowed_file_dirs: RwLock<Vec<PathBuf>>,
    dicts: RwLock<HashMap<String, LoadedDictionary>>,
    key_ring: RwLock<Option<KeyRing>>,
    /// When `true`, rejects all mutating dictionary operations (stateless read-only replica guard).
    read_only: AtomicBool,
    /// When `true` (always enabled on `TrajectDb` / server instances), `FILE` dictionary reloads
    /// and `LIFETIME` auto-refreshes fail closed whenever `allowed_file_dirs` is empty.
    require_file_allowlist: AtomicBool,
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
                    let loaded = *loaded;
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
            require_file_allowlist: AtomicBool::new(false),
        })
    }

    /// Require a non-empty `allowed_file_dirs` allowlist for all `FILE` dictionary reloads and
    /// `LIFETIME` auto-refreshes (enabled on all `TrajectDb` / server instances so removing
    /// `--dictionary-allowed-file-dirs` disables `FILE` sources completely).
    pub fn set_require_file_allowlist(&self, required: bool) {
        self.require_file_allowlist.store(required, Ordering::Release);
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
    fn maybe_auto_refresh_file(&self, dict_name: &str) {
        if self.is_read_only()
            || crate::engine::in_replicated_apply()
            || crate::cluster::multi_raft::current_raft_apply_entry().is_some()
        {
            return;
        }
        if self.require_file_allowlist.load(Ordering::Acquire)
            && self.allowed_file_dirs().map_or(true, |a| a.is_empty())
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
            let _ = self.reload_dictionary(dict_name);
        }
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
        self.ensure_writable()?;
        let def_snapshot = {
            let guard = self
                .dicts
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            guard
                .get(dict_name)
                .map(|d| d.def.clone())
                .ok_or_else(|| DbError::NotFound(format!("dictionary '{dict_name}' not found")))?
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
            let require_allowlist = self.require_file_allowlist.load(Ordering::Acquire);
            if require_allowlist && allowed.is_empty() {
                return Err(DbError::PermissionDenied(
                    "FILE dictionary source rejected: no allowed_file_dirs configured".into(),
                ));
            }
            let canon =
                validate_dict_file_path(path, &allowed, require_allowlist || !allowed.is_empty())?;
            let mut fresh = LoadedDictionary::new(def_snapshot);
            load_json_file_bounded(&canon, &mut fresh)?;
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

        if !is_admin {
            let src_schema = custom_tables.describe_table(&table_name)?;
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

        // Scan and build fresh dictionary OUTSIDE store write lock!
        let rows = custom_tables.scan_rows_arc(&table_name, true)?;
        let mut fresh = LoadedDictionary::new(def_snapshot);
        for row in rows {
            if let Some(ref tenant) = effective_tenant
                && !custom_row_matches_tenant(&row, tenant)
            {
                continue;
            }
            if !is_admin && !rls_filters.is_empty() && !custom_row_matches_rls_filters(&row, rls_filters) {
                continue;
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
        self.install_imported(fresh)
    }

    /// Install the dictionaries that `import` rebuilt from [`Self::export_state_parts`],
    /// replacing every loaded dictionary exactly as [`Self::import_state_bytes`] does. An
    /// import with no dictionaries removes every local one.
    pub fn finish_state_import(&self, import: DictStateImport) -> Result<()> {
        self.ensure_writable()?;
        self.install_imported(import.dicts)
    }

    /// Replace every loaded dictionary with `fresh` and rewrite the dictionary files.
    fn install_imported(&self, fresh: HashMap<String, LoadedDictionary>) -> Result<()> {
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
