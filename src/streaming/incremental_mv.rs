//! True O(1) Incremental Rollup Materialized Views (`AggregatingMergeTree` / `SummingMergeTree`).
//!
//! Maintains pre-aggregated time-bucketed sketches (`COUNT`, `SUM`, `MIN`, `MAX`, `AVG`,
//! `DdSketch` for mergeable relative-error `P50`/`P95`/`P99`, and `HllSketch` for mergeable
//! `COUNT(DISTINCT ...)`) incrementally on every ingested [`Span`] in O(1) with zero table
//! re-scans, strict multi-tenant isolation, bounded cardinality protection, query planner
//! acceleration matching, and atomic KMS-encrypted binary snapshots (`TIMV01` + CRC32C).

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::{Arc, RwLock};

use crate::cluster::ddsketch::DdSketch;
use crate::cluster::hll::{hash64_bytes, hash64_trace_id_hex, HllSketch};
use crate::codec::json::{self, JsonValue};
use crate::crypto::aead::KeyRing;
use crate::error::{DbError, Result};
use crate::model::ids::{now_unix_nanos, SpanId, TraceId};
use crate::model::span::{lww_winner_replaces, Span};
use crate::streaming::{
    load_sealed_envelope, save_sealed_envelope, MAX_STREAMING_STATE_FILE_BYTES,
};

/// Binary magic header for incremental rollup MV snapshots (`TIMV01`).
pub const INCREMENTAL_MV_MAGIC: &[u8; 6] = b"TIMV01";
const INCREMENTAL_MV_AAD: &[u8] = b"trajectdb.streaming.incremental_mv.v1";

/// Default maximum distinct `(time_bucket, group_key)` entries allowed per rollup view.
pub const DEFAULT_MAX_GROUPS_PER_VIEW: usize = 100_000;
/// Hard upper bound on `max_groups_per_view` to prevent unbounded memory growth.
pub const MAX_GROUPS_PER_VIEW_CAP: usize = 1_000_000;
/// Hard upper bound on `group_by_fields` per rollup view.
pub const MAX_GROUP_BY_FIELDS: usize = 32;
/// Hard upper bound on `where_filters` per rollup view.
pub const MAX_WHERE_FILTERS: usize = 64;
/// Hard upper bound on any single materialized dimension string in bytes (4 KiB).
pub const MAX_DIM_VALUE_BYTES: usize = 4 * 1024;
/// Hard decode guardrails against malformed snapshot files.
pub const MAX_SNAPSHOT_VIEWS: usize = 4_096;
const MAX_SNAPSHOT_BUCKETS_PER_VIEW: usize = 1_000_000;
const MAX_SNAPSHOT_GROUPS_PER_BUCKET: usize = 2_000_000;
const MAX_SNAPSHOT_METRICS_PER_VIEW: usize = 128;
/// Leave headroom for sealed envelope header (16B) + KMS AEAD overhead so saved snapshots always
/// reload cleanly under `MAX_STREAMING_STATE_FILE_BYTES`.
const MAX_SNAPSHOT_PAYLOAD_BYTES: usize = MAX_STREAMING_STATE_FILE_BYTES - 1024;

/// Library-test fault injection for [`IncrementalRollupEngine::save_snapshot`]: every save to a
/// registered snapshot path fails until the path is cleared, while loads keep working. Paths are
/// unique per test directory, so tests running in parallel do not affect each other.
#[cfg(test)]
pub(crate) mod save_faults {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    use crate::error::{DbError, Result};

    /// `(snapshot path, fail with PayloadTooLarge instead of a storage error)`.
    static FAULTS: Mutex<Vec<(PathBuf, bool)>> = Mutex::new(Vec::new());

    pub(crate) fn set(path: &Path, payload_too_large: bool) {
        let mut faults = FAULTS.lock().unwrap_or_else(|p| p.into_inner());
        faults.retain(|(p, _)| p != path);
        faults.push((path.to_path_buf(), payload_too_large));
    }

    pub(crate) fn clear(path: &Path) {
        FAULTS
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|(p, _)| p != path);
    }

    pub(super) fn check(path: &Path) -> Result<()> {
        let faults = FAULTS.lock().unwrap_or_else(|p| p.into_inner());
        match faults.iter().find(|(p, _)| p == path) {
            Some((_, true)) => Err(DbError::PayloadTooLarge(
                "injected rollup snapshot save failure".into(),
            )),
            Some((_, false)) => Err(DbError::Storage(
                "injected rollup snapshot save failure".into(),
            )),
            None => Ok(()),
        }
    }
}

// ============================================================================
// Declarative View Definition & Filter / Metric Specs
// ============================================================================

/// Predicate filter evaluated against incoming spans or pre-aggregated rollup dimensions.
#[derive(Debug, Clone, PartialEq)]
pub enum RollupFilter {
    Eq { field: String, value: String },
    NotEq { field: String, value: String },
    In { field: String, values: Vec<String> },
    Gt { field: String, value: f64 },
    Gte { field: String, value: f64 },
    Lt { field: String, value: f64 },
    Lte { field: String, value: f64 },
}

impl RollupFilter {
    pub fn field_name(&self) -> &str {
        match self {
            Self::Eq { field, .. }
            | Self::NotEq { field, .. }
            | Self::In { field, .. }
            | Self::Gt { field, .. }
            | Self::Gte { field, .. }
            | Self::Lt { field, .. }
            | Self::Lte { field, .. } => field,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        match self {
            Self::Eq { field, value } => {
                m.insert("op".into(), JsonValue::String("eq".into()));
                m.insert("field".into(), JsonValue::String(field.clone()));
                m.insert("value".into(), JsonValue::String(value.clone()));
            }
            Self::NotEq { field, value } => {
                m.insert("op".into(), JsonValue::String("ne".into()));
                m.insert("field".into(), JsonValue::String(field.clone()));
                m.insert("value".into(), JsonValue::String(value.clone()));
            }
            Self::In { field, values } => {
                m.insert("op".into(), JsonValue::String("in".into()));
                m.insert("field".into(), JsonValue::String(field.clone()));
                m.insert(
                    "values".into(),
                    JsonValue::Array(
                        values
                            .iter()
                            .map(|s| JsonValue::String(s.clone()))
                            .collect(),
                    ),
                );
            }
            Self::Gt { field, value } => {
                m.insert("op".into(), JsonValue::String("gt".into()));
                m.insert("field".into(), JsonValue::String(field.clone()));
                m.insert("value".into(), JsonValue::Float(*value));
            }
            Self::Gte { field, value } => {
                m.insert("op".into(), JsonValue::String("gte".into()));
                m.insert("field".into(), JsonValue::String(field.clone()));
                m.insert("value".into(), JsonValue::Float(*value));
            }
            Self::Lt { field, value } => {
                m.insert("op".into(), JsonValue::String("lt".into()));
                m.insert("field".into(), JsonValue::String(field.clone()));
                m.insert("value".into(), JsonValue::Float(*value));
            }
            Self::Lte { field, value } => {
                m.insert("op".into(), JsonValue::String("lte".into()));
                m.insert("field".into(), JsonValue::String(field.clone()));
                m.insert("value".into(), JsonValue::Float(*value));
            }
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let op = v
            .get("op")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Codec("RollupFilter missing op".into()))?;
        let field = v
            .get("field")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Codec("RollupFilter missing field".into()))?
            .to_string();
        match op {
            "eq" => Ok(Self::Eq {
                field,
                value: v
                    .get("value")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string(),
            }),
            "ne" => Ok(Self::NotEq {
                field,
                value: v
                    .get("value")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string(),
            }),
            "in" => {
                let values = v
                    .get("values")
                    .and_then(|x| x.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                Ok(Self::In { field, values })
            }
            "gt" => Ok(Self::Gt {
                field,
                value: v.get("value").and_then(|x| x.as_f64()).unwrap_or(0.0),
            }),
            "gte" => Ok(Self::Gte {
                field,
                value: v.get("value").and_then(|x| x.as_f64()).unwrap_or(0.0),
            }),
            "lt" => Ok(Self::Lt {
                field,
                value: v.get("value").and_then(|x| x.as_f64()).unwrap_or(0.0),
            }),
            "lte" => Ok(Self::Lte {
                field,
                value: v.get("value").and_then(|x| x.as_f64()).unwrap_or(0.0),
            }),
            other => Err(DbError::Codec(format!("unknown RollupFilter op '{other}'"))),
        }
    }

    fn matches_dim_str(&self, val: &str) -> bool {
        match self {
            Self::Eq { value, .. } => val == value,
            Self::NotEq { value, .. } => val != value,
            Self::In { values, .. } => values.iter().any(|x| x == val),
            Self::Gt { value, .. } => val.parse::<f64>().is_ok_and(|n| n > *value),
            Self::Gte { value, .. } => val.parse::<f64>().is_ok_and(|n| n >= *value),
            Self::Lt { value, .. } => val.parse::<f64>().is_ok_and(|n| n < *value),
            Self::Lte { value, .. } => val.parse::<f64>().is_ok_and(|n| n <= *value),
        }
    }
}

/// Aggregate metric maintained incrementally in O(1) per span.
#[derive(Debug, Clone, PartialEq)]
pub enum RollupMetricSpec {
    Count { alias: String },
    Sum { field: String, alias: String },
    Min { field: String, alias: String },
    Max { field: String, alias: String },
    Avg { field: String, alias: String },
    QuantileDDSketch { field: String, alias: String, alpha: f64 },
    UniqHll { field: String, alias: String },
}

impl RollupMetricSpec {
    pub fn count() -> Self {
        Self::Count {
            alias: "count".into(),
        }
    }

    pub fn sum(field: impl Into<String>) -> Self {
        let f = field.into();
        Self::Sum {
            alias: format!("sum_{f}"),
            field: f,
        }
    }

    pub fn min(field: impl Into<String>) -> Self {
        let f = field.into();
        Self::Min {
            alias: format!("min_{f}"),
            field: f,
        }
    }

    pub fn max(field: impl Into<String>) -> Self {
        let f = field.into();
        Self::Max {
            alias: format!("max_{f}"),
            field: f,
        }
    }

    pub fn avg(field: impl Into<String>) -> Self {
        let f = field.into();
        Self::Avg {
            alias: format!("avg_{f}"),
            field: f,
        }
    }

    /// Relative-error `DdSketch` quantile tracker (default `alpha = 0.005` => `<= 0.5%` rel error).
    pub fn quantile_ddsketch(field: impl Into<String>) -> Self {
        let f = field.into();
        Self::QuantileDDSketch {
            alias: format!("quantiles_{f}"),
            field: f,
            alpha: 0.005,
        }
    }

    pub fn uniq_hll(field: impl Into<String>) -> Self {
        let f = field.into();
        Self::UniqHll {
            alias: format!("uniq_{f}"),
            field: f,
        }
    }

    pub fn alias(&self) -> &str {
        match self {
            Self::Count { alias }
            | Self::Sum { alias, .. }
            | Self::Min { alias, .. }
            | Self::Max { alias, .. }
            | Self::Avg { alias, .. }
            | Self::QuantileDDSketch { alias, .. }
            | Self::UniqHll { alias, .. } => alias,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        match self {
            Self::Count { alias } => {
                m.insert("kind".into(), JsonValue::String("count".into()));
                m.insert("alias".into(), JsonValue::String(alias.clone()));
            }
            Self::Sum { field, alias } => {
                m.insert("kind".into(), JsonValue::String("sum".into()));
                m.insert("field".into(), JsonValue::String(field.clone()));
                m.insert("alias".into(), JsonValue::String(alias.clone()));
            }
            Self::Min { field, alias } => {
                m.insert("kind".into(), JsonValue::String("min".into()));
                m.insert("field".into(), JsonValue::String(field.clone()));
                m.insert("alias".into(), JsonValue::String(alias.clone()));
            }
            Self::Max { field, alias } => {
                m.insert("kind".into(), JsonValue::String("max".into()));
                m.insert("field".into(), JsonValue::String(field.clone()));
                m.insert("alias".into(), JsonValue::String(alias.clone()));
            }
            Self::Avg { field, alias } => {
                m.insert("kind".into(), JsonValue::String("avg".into()));
                m.insert("field".into(), JsonValue::String(field.clone()));
                m.insert("alias".into(), JsonValue::String(alias.clone()));
            }
            Self::QuantileDDSketch {
                field,
                alias,
                alpha,
            } => {
                m.insert("kind".into(), JsonValue::String("ddsketch".into()));
                m.insert("field".into(), JsonValue::String(field.clone()));
                m.insert("alias".into(), JsonValue::String(alias.clone()));
                m.insert("alpha".into(), JsonValue::Float(*alpha));
            }
            Self::UniqHll { field, alias } => {
                m.insert("kind".into(), JsonValue::String("hll".into()));
                m.insert("field".into(), JsonValue::String(field.clone()));
                m.insert("alias".into(), JsonValue::String(alias.clone()));
            }
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let kind = v
            .get("kind")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Codec("RollupMetricSpec missing kind".into()))?;
        let alias = v
            .get("alias")
            .and_then(|x| x.as_str())
            .unwrap_or(kind)
            .to_string();
        let field = || -> Result<String> {
            v.get("field")
                .and_then(|x| x.as_str())
                .map(|s| s.to_string())
                .ok_or_else(|| DbError::Codec(format!("RollupMetricSpec '{kind}' missing field")))
        };
        match kind {
            "count" => Ok(Self::Count { alias }),
            "sum" => Ok(Self::Sum {
                field: field()?,
                alias,
            }),
            "min" => Ok(Self::Min {
                field: field()?,
                alias,
            }),
            "max" => Ok(Self::Max {
                field: field()?,
                alias,
            }),
            "avg" => Ok(Self::Avg {
                field: field()?,
                alias,
            }),
            "ddsketch" => Ok(Self::QuantileDDSketch {
                field: field()?,
                alias,
                alpha: v.get("alpha").and_then(|x| x.as_f64()).unwrap_or(0.005),
            }),
            "hll" => Ok(Self::UniqHll {
                field: field()?,
                alias,
            }),
            other => Err(DbError::Codec(format!(
                "unknown RollupMetricSpec kind '{other}'"
            ))),
        }
    }
}

/// Declarative definition of an incremental O(1) rollup materialized view.
#[derive(Debug, Clone)]
pub struct RollupViewDef {
    pub name: String,
    pub tenant_id: String,
    /// Fixed tumbling time-bucket width in nanoseconds (e.g., `60_000_000_000` for 60s).
    pub time_bucket_ns: u64,
    /// Dimension fields to group by (e.g., `org_id`, `project_id`, `model`, `agent_name`, `status`).
    pub group_by_fields: Vec<String>,
    /// Optional predicate filters restricting which spans enter this rollup.
    pub where_filters: Vec<RollupFilter>,
    /// Incremental aggregates maintained per `(time_bucket, group_key)`.
    pub metrics: Vec<RollupMetricSpec>,
    /// Hard cardinality cap protecting against high-cardinality OOM attacks.
    pub max_groups_per_view: usize,
    pub created_ns: u64,
}

impl RollupViewDef {
    pub fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() || self.name.len() > 128 {
            return Err(DbError::InvalidArgument(
                "rollup view name must be 1..=128 characters".into(),
            ));
        }
        if self.time_bucket_ns == 0 {
            return Err(DbError::InvalidArgument(
                "rollup view time_bucket_ns must be > 0".into(),
            ));
        }
        if self.group_by_fields.len() > MAX_GROUP_BY_FIELDS {
            return Err(DbError::InvalidArgument(format!(
                "rollup view group_by_fields count ({}) exceeds cap {MAX_GROUP_BY_FIELDS}",
                self.group_by_fields.len()
            )));
        }
        if self.where_filters.len() > MAX_WHERE_FILTERS {
            return Err(DbError::InvalidArgument(format!(
                "rollup view where_filters count ({}) exceeds cap {MAX_WHERE_FILTERS}",
                self.where_filters.len()
            )));
        }
        if self.metrics.is_empty() || self.metrics.len() > MAX_SNAPSHOT_METRICS_PER_VIEW {
            return Err(DbError::InvalidArgument(format!(
                "rollup view metrics count must be in 1..={MAX_SNAPSHOT_METRICS_PER_VIEW}"
            )));
        }
        if self.max_groups_per_view == 0 || self.max_groups_per_view > MAX_GROUPS_PER_VIEW_CAP {
            return Err(DbError::InvalidArgument(format!(
                "rollup view max_groups_per_view must be in 1..={MAX_GROUPS_PER_VIEW_CAP}"
            )));
        }
        Ok(())
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert("tenant_id".into(), JsonValue::String(self.tenant_id.clone()));
        m.insert(
            "time_bucket_ns".into(),
            JsonValue::Int(self.time_bucket_ns as i64),
        );
        m.insert(
            "group_by_fields".into(),
            JsonValue::Array(
                self.group_by_fields
                    .iter()
                    .map(|g| JsonValue::String(g.clone()))
                    .collect(),
            ),
        );
        m.insert(
            "where_filters".into(),
            JsonValue::Array(self.where_filters.iter().map(|f| f.to_json()).collect()),
        );
        m.insert(
            "metrics".into(),
            JsonValue::Array(self.metrics.iter().map(|s| s.to_json()).collect()),
        );
        m.insert(
            "max_groups_per_view".into(),
            JsonValue::Int(self.max_groups_per_view as i64),
        );
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let def = Self {
            name: v
                .get("name")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::Codec("RollupViewDef missing name".into()))?
                .to_string(),
            tenant_id: v
                .get("tenant_id")
                .and_then(crate::model::span::tenant_value)
                .unwrap_or_default()
                .into_owned(),
            time_bucket_ns: v
                .get("time_bucket_ns")
                .and_then(|x| x.as_u64())
                .ok_or_else(|| DbError::Codec("RollupViewDef missing time_bucket_ns".into()))?,
            group_by_fields: v
                .get("group_by_fields")
                .and_then(|x| x.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default(),
            where_filters: v
                .get("where_filters")
                .and_then(|x| x.as_array())
                .map(|a| a.iter().map(RollupFilter::from_json).collect::<Result<Vec<_>>>())
                .transpose()?
                .unwrap_or_default(),
            metrics: v
                .get("metrics")
                .and_then(|x| x.as_array())
                .map(|a| {
                    a.iter()
                        .map(RollupMetricSpec::from_json)
                        .collect::<Result<Vec<_>>>()
                })
                .transpose()?
                .unwrap_or_default(),
            max_groups_per_view: v
                .get("max_groups_per_view")
                .and_then(|x| x.as_u64())
                .unwrap_or(DEFAULT_MAX_GROUPS_PER_VIEW as u64) as usize,
            created_ns: v
                .get("created_ns")
                .and_then(|x| x.as_u64())
                .unwrap_or_else(now_unix_nanos),
        };
        def.validate()?;
        Ok(def)
    }
}

// ============================================================================
// Pre-Compiled Zero-Allocation Field Extractors
// ============================================================================

#[derive(Debug, Clone)]
enum DimField {
    Model,
    Provider,
    AgentName,
    AgentVersion,
    Status,
    Kind,
    ToolName,
    UserId,
    SessionId,
    ConversationId,
    FinishReason,
    ExperimentId,
    Name,
    OperationName,
    EmbodimentId,
    OrgId,
    ProjectId,
    TenantId,
    Attr(String),
}

/// Strip a case-insensitive `"attributes."` or `"attr."` prefix while preserving the exact
/// original casing of the attribute key (UTF-8 char-boundary safe via ASCII byte prefix check).
#[inline]
fn strip_attr_prefix_case_insensitive(trimmed: &str) -> Option<&str> {
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 11 && bytes[..11].eq_ignore_ascii_case(b"attributes.") {
        Some(&trimmed[11..])
    } else if bytes.len() >= 5 && bytes[..5].eq_ignore_ascii_case(b"attr.") {
        Some(&trimmed[5..])
    } else {
        None
    }
}

/// Truncate a dimension string to at most `max_bytes` on a valid UTF-8 char boundary.
#[inline]
fn truncate_dim_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

impl DimField {
    fn compile(name: &str) -> Self {
        let trimmed = name.trim();
        if let Some(attr) = strip_attr_prefix_case_insensitive(trimmed) {
            return Self::Attr(attr.to_string());
        }
        let lower = trimmed.to_ascii_lowercase();
        match lower.as_str() {
            "model" => Self::Model,
            "provider" => Self::Provider,
            "agent_name" => Self::AgentName,
            "agent_version" => Self::AgentVersion,
            "status" => Self::Status,
            "kind" => Self::Kind,
            "tool_name" => Self::ToolName,
            "user_id" => Self::UserId,
            "session_id" => Self::SessionId,
            "conversation_id" => Self::ConversationId,
            "finish_reason" => Self::FinishReason,
            "experiment_id" => Self::ExperimentId,
            "name" => Self::Name,
            "operation_name" => Self::OperationName,
            "embodiment_id" => Self::EmbodimentId,
            "org_id" => Self::OrgId,
            "project_id" => Self::ProjectId,
            "tenant_id" => Self::TenantId,
            _ => Self::Attr(name.trim().to_string()),
        }
    }

    #[inline(always)]
    fn extract<'a>(&self, span: &'a Span) -> Cow<'a, str> {
        match self {
            Self::Model => Cow::Borrowed(&span.model),
            Self::Provider => Cow::Borrowed(&span.provider),
            Self::AgentName => Cow::Borrowed(&span.agent_name),
            Self::AgentVersion => Cow::Borrowed(&span.agent_version),
            Self::Status => Cow::Borrowed(span.status.as_str()),
            Self::Kind => Cow::Borrowed(span.kind.as_str()),
            Self::ToolName => Cow::Borrowed(&span.tool_name),
            Self::UserId => Cow::Borrowed(&span.user_id),
            Self::SessionId => Cow::Borrowed(&span.session_id),
            Self::ConversationId => Cow::Borrowed(&span.conversation_id),
            Self::FinishReason => Cow::Borrowed(&span.finish_reason),
            Self::ExperimentId => Cow::Borrowed(&span.experiment_id),
            Self::Name => Cow::Borrowed(&span.name),
            Self::OperationName => Cow::Borrowed(&span.operation_name),
            Self::EmbodimentId => Cow::Borrowed(&span.embodiment_id),
            Self::OrgId => attr_to_cow(span, "org_id"),
            Self::ProjectId => attr_to_cow(span, "project_id"),
            Self::TenantId => {
                if let Some(v) = span.attributes.get("tenant_id") {
                    json_val_to_cow(v)
                } else {
                    attr_to_cow(span, "project_id")
                }
            }
            Self::Attr(k) => attr_to_cow(span, k),
        }
    }
}

#[inline(always)]
fn attr_to_cow<'a>(span: &'a Span, key: &str) -> Cow<'a, str> {
    match span.attributes.get(key) {
        Some(v) => json_val_to_cow(v),
        None => Cow::Borrowed(""),
    }
}

#[inline(always)]
fn json_val_to_cow<'a>(v: &'a JsonValue) -> Cow<'a, str> {
    match v {
        JsonValue::String(s) => Cow::Borrowed(s.as_str()),
        JsonValue::Int(i) => Cow::Owned(i.to_string()),
        JsonValue::Float(f) => Cow::Owned(f.to_string()),
        JsonValue::Bool(b) => Cow::Borrowed(if *b { "true" } else { "false" }),
        JsonValue::Null => Cow::Borrowed(""),
        other => Cow::Owned(other.to_canonical_string()),
    }
}

#[derive(Debug, Clone)]
enum NumField {
    DurationMs,
    DurationNs,
    CostUsd,
    InputTokens,
    OutputTokens,
    TotalTokens,
    CacheReadTokens,
    CacheWriteTokens,
    ReasoningTokens,
    StepIndex,
    Attr(String),
}

impl NumField {
    fn compile(name: &str) -> Self {
        let trimmed = name.trim();
        if let Some(attr) = strip_attr_prefix_case_insensitive(trimmed) {
            return Self::Attr(attr.to_string());
        }
        let lower = trimmed.to_ascii_lowercase();
        match lower.as_str() {
            "duration_ms" | "latency_ms" => Self::DurationMs,
            "duration_ns" => Self::DurationNs,
            "cost_usd" | "cost" => Self::CostUsd,
            "input_tokens" | "prompt_tokens" => Self::InputTokens,
            "output_tokens" | "completion_tokens" => Self::OutputTokens,
            "total_tokens" => Self::TotalTokens,
            "cache_read_tokens" => Self::CacheReadTokens,
            "cache_write_tokens" => Self::CacheWriteTokens,
            "reasoning_tokens" => Self::ReasoningTokens,
            "step_index" => Self::StepIndex,
            _ => Self::Attr(name.trim().to_string()),
        }
    }

    #[inline(always)]
    fn extract(&self, span: &Span) -> Option<f64> {
        let v = match self {
            Self::DurationMs => span.duration_ms(),
            Self::DurationNs => span.duration_ns() as f64,
            Self::CostUsd => span.cost_usd,
            Self::InputTokens => span.input_tokens as f64,
            Self::OutputTokens => span.output_tokens as f64,
            Self::TotalTokens => span.total_tokens() as f64,
            Self::CacheReadTokens => span.cache_read_tokens as f64,
            Self::CacheWriteTokens => span.cache_write_tokens as f64,
            Self::ReasoningTokens => span.reasoning_tokens as f64,
            Self::StepIndex => span.step_index as f64,
            Self::Attr(k) => span.attributes.get(k)?.as_f64()?,
        };
        if v.is_finite() { Some(v) } else { None }
    }
}

#[derive(Debug, Clone)]
enum HllField {
    TraceId,
    SpanId,
    UserId,
    SessionId,
    ConversationId,
    Dim(DimField),
}

impl HllField {
    fn compile(name: &str) -> Self {
        match name.trim().to_ascii_lowercase().as_str() {
            "trace_id" => Self::TraceId,
            "span_id" => Self::SpanId,
            "user_id" => Self::UserId,
            "session_id" => Self::SessionId,
            "conversation_id" => Self::ConversationId,
            _ => Self::Dim(DimField::compile(name)),
        }
    }

    #[inline(always)]
    fn hash_span(&self, span: &Span) -> Option<u64> {
        match self {
            Self::TraceId => {
                if let Some(raw) = span.raw_trace_id() {
                    Some(hash64_bytes(raw.as_bytes()))
                } else {
                    Some(hash64_trace_id_hex(&span.trace_id.0))
                }
            }
            Self::SpanId => {
                if let Some(raw) = span.raw_span_id() {
                    Some(hash64_bytes(raw.as_bytes()))
                } else {
                    Some(hash64_bytes(&span.span_id.0))
                }
            }
            Self::UserId => {
                if span.user_id.is_empty() {
                    None
                } else {
                    Some(hash64_bytes(span.user_id.as_bytes()))
                }
            }
            Self::SessionId => {
                if span.session_id.is_empty() {
                    None
                } else {
                    Some(hash64_bytes(span.session_id.as_bytes()))
                }
            }
            Self::ConversationId => {
                if span.conversation_id.is_empty() {
                    None
                } else {
                    Some(hash64_bytes(span.conversation_id.as_bytes()))
                }
            }
            Self::Dim(d) => {
                let s = d.extract(span);
                if s.is_empty() {
                    None
                } else {
                    Some(hash64_bytes(s.as_bytes()))
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
enum CompiledFilter {
    Eq(DimField, String),
    NotEq(DimField, String),
    In(DimField, Vec<String>),
    Gt(NumField, f64),
    Gte(NumField, f64),
    Lt(NumField, f64),
    Lte(NumField, f64),
}

impl CompiledFilter {
    fn compile(f: &RollupFilter) -> Self {
        match f {
            RollupFilter::Eq { field, value } => Self::Eq(DimField::compile(field), value.clone()),
            RollupFilter::NotEq { field, value } => {
                Self::NotEq(DimField::compile(field), value.clone())
            }
            RollupFilter::In { field, values } => {
                Self::In(DimField::compile(field), values.clone())
            }
            RollupFilter::Gt { field, value } => Self::Gt(NumField::compile(field), *value),
            RollupFilter::Gte { field, value } => Self::Gte(NumField::compile(field), *value),
            RollupFilter::Lt { field, value } => Self::Lt(NumField::compile(field), *value),
            RollupFilter::Lte { field, value } => Self::Lte(NumField::compile(field), *value),
        }
    }

    #[inline(always)]
    fn matches(&self, span: &Span) -> bool {
        match self {
            Self::Eq(d, v) => d.extract(span).as_ref() == v.as_str(),
            Self::NotEq(d, v) => d.extract(span).as_ref() != v.as_str(),
            Self::In(d, vals) => {
                let extracted = d.extract(span);
                vals.iter().any(|x| x.as_str() == extracted.as_ref())
            }
            Self::Gt(n, v) => n.extract(span).is_some_and(|x| x > *v),
            Self::Gte(n, v) => n.extract(span).is_some_and(|x| x >= *v),
            Self::Lt(n, v) => n.extract(span).is_some_and(|x| x < *v),
            Self::Lte(n, v) => n.extract(span).is_some_and(|x| x <= *v),
        }
    }
}

#[derive(Debug, Clone)]
enum CompiledMetric {
    Count,
    Sum(NumField),
    Min(NumField),
    Max(NumField),
    Avg(NumField),
    QuantileDDSketch { field: NumField, alpha: f64 },
    UniqHll(HllField),
}

impl CompiledMetric {
    fn compile(spec: &RollupMetricSpec) -> Self {
        match spec {
            RollupMetricSpec::Count { .. } => Self::Count,
            RollupMetricSpec::Sum { field, .. } => Self::Sum(NumField::compile(field)),
            RollupMetricSpec::Min { field, .. } => Self::Min(NumField::compile(field)),
            RollupMetricSpec::Max { field, .. } => Self::Max(NumField::compile(field)),
            RollupMetricSpec::Avg { field, .. } => Self::Avg(NumField::compile(field)),
            RollupMetricSpec::QuantileDDSketch { field, alpha, .. } => Self::QuantileDDSketch {
                field: NumField::compile(field),
                alpha: *alpha,
            },
            RollupMetricSpec::UniqHll { field, .. } => Self::UniqHll(HllField::compile(field)),
        }
    }

    fn init_state(&self) -> MetricState {
        match self {
            Self::Count => MetricState::Count(0),
            Self::Sum(_) => MetricState::Sum(0.0),
            Self::Min(_) => MetricState::Min(None),
            Self::Max(_) => MetricState::Max(None),
            Self::Avg(_) => MetricState::Avg { sum: 0.0, count: 0 },
            Self::QuantileDDSketch { alpha, .. } => {
                MetricState::QuantileDDSketch(DdSketch::new(*alpha))
            }
            Self::UniqHll(_) => MetricState::UniqHll(HllSketch::new()),
        }
    }
}

// ============================================================================
// Associative Mergeable Metric State
// ============================================================================

#[derive(Debug, Clone)]
enum MetricState {
    Count(u64),
    Sum(f64),
    Min(Option<f64>),
    Max(Option<f64>),
    Avg { sum: f64, count: u64 },
    QuantileDDSketch(DdSketch),
    UniqHll(HllSketch),
}

impl MetricState {
    fn matches_spec(&self, spec: &RollupMetricSpec) -> bool {
        matches!(
            (self, spec),
            (MetricState::Count(_), RollupMetricSpec::Count { .. })
                | (MetricState::Sum(_), RollupMetricSpec::Sum { .. })
                | (MetricState::Min(_), RollupMetricSpec::Min { .. })
                | (MetricState::Max(_), RollupMetricSpec::Max { .. })
                | (MetricState::Avg { .. }, RollupMetricSpec::Avg { .. })
                | (
                    MetricState::QuantileDDSketch(_),
                    RollupMetricSpec::QuantileDDSketch { .. }
                )
                | (MetricState::UniqHll(_), RollupMetricSpec::UniqHll { .. })
        )
    }

    #[inline(always)]
    fn update_returning_contrib(&mut self, metric: &CompiledMetric, span: &Span) -> Option<f64> {
        match (self, metric) {
            (MetricState::Count(c), CompiledMetric::Count) => {
                *c = c.saturating_add(1);
                Some(1.0)
            }
            (MetricState::Sum(s), CompiledMetric::Sum(f)) => {
                if let Some(v) = f.extract(span) {
                    *s += v;
                    Some(v)
                } else {
                    None
                }
            }
            (MetricState::Min(m), CompiledMetric::Min(f)) => {
                if let Some(v) = f.extract(span) {
                    *m = Some(match *m {
                        Some(cur) if cur <= v => cur,
                        _ => v,
                    });
                    Some(v)
                } else {
                    None
                }
            }
            (MetricState::Max(m), CompiledMetric::Max(f)) => {
                if let Some(v) = f.extract(span) {
                    *m = Some(match *m {
                        Some(cur) if cur >= v => cur,
                        _ => v,
                    });
                    Some(v)
                } else {
                    None
                }
            }
            (MetricState::Avg { sum, count }, CompiledMetric::Avg(f)) => {
                if let Some(v) = f.extract(span) {
                    *sum += v;
                    *count = count.saturating_add(1);
                    Some(v)
                } else {
                    None
                }
            }
            (MetricState::QuantileDDSketch(sk), CompiledMetric::QuantileDDSketch { field, .. }) => {
                if let Some(v) = field.extract(span) {
                    sk.add(v);
                    Some(v)
                } else {
                    None
                }
            }
            (MetricState::UniqHll(hll), CompiledMetric::UniqHll(field)) => {
                if let Some(h) = field.hash_span(span) {
                    hll.insert_hash(h);
                    Some(1.0)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// Retract a prior contribution. Returns `true` if cleanly retracted, or `false` if this
    /// metric is non-retractable (`Min`/`Max`/`QuantileDDSketch`/`UniqHll`).
    fn retract_contrib(&mut self, contrib: Option<f64>) -> bool {
        let Some(v) = contrib else {
            return true;
        };
        match self {
            MetricState::Count(c) => {
                *c = c.saturating_sub(1);
                true
            }
            MetricState::Sum(s) => {
                *s -= v;
                if s.abs() < 1e-12 {
                    *s = 0.0;
                }
                true
            }
            MetricState::Avg { sum, count } => {
                *sum -= v;
                *count = count.saturating_sub(1);
                if *count == 0 {
                    *sum = 0.0;
                }
                true
            }
            MetricState::Min(_)
            | MetricState::Max(_)
            | MetricState::QuantileDDSketch(_)
            | MetricState::UniqHll(_) => false,
        }
    }

    fn merge(&mut self, other: &MetricState) -> Result<()> {
        match (self, other) {
            (MetricState::Count(a), MetricState::Count(b)) => {
                *a = a.saturating_add(*b);
            }
            (MetricState::Sum(a), MetricState::Sum(b)) => {
                *a += *b;
            }
            (MetricState::Min(a), MetricState::Min(b)) => {
                if let Some(bv) = *b {
                    *a = Some(match *a {
                        Some(av) if av <= bv => av,
                        _ => bv,
                    });
                }
            }
            (MetricState::Max(a), MetricState::Max(b)) => {
                if let Some(bv) = *b {
                    *a = Some(match *a {
                        Some(av) if av >= bv => av,
                        _ => bv,
                    });
                }
            }
            (
                MetricState::Avg {
                    sum: sa,
                    count: ca,
                },
                MetricState::Avg {
                    sum: sb,
                    count: cb,
                },
            ) => {
                *sa += *sb;
                *ca = ca.saturating_add(*cb);
            }
            (MetricState::QuantileDDSketch(a), MetricState::QuantileDDSketch(b)) => {
                a.try_merge(b)?;
            }
            (MetricState::UniqHll(a), MetricState::UniqHll(b)) => {
                a.merge(b);
            }
            _ => {
                return Err(DbError::Corruption(
                    "mismatched MetricState variants during rollup merge".into(),
                ));
            }
        }
        Ok(())
    }

    fn encode_bin(&self, out: &mut Vec<u8>) {
        match self {
            MetricState::Count(c) => {
                out.push(0);
                out.extend_from_slice(&c.to_le_bytes());
            }
            MetricState::Sum(s) => {
                out.push(1);
                out.extend_from_slice(&s.to_le_bytes());
            }
            MetricState::Min(opt) => {
                out.push(2);
                match opt {
                    Some(v) => {
                        out.push(1);
                        out.extend_from_slice(&v.to_le_bytes());
                    }
                    None => out.push(0),
                }
            }
            MetricState::Max(opt) => {
                out.push(3);
                match opt {
                    Some(v) => {
                        out.push(1);
                        out.extend_from_slice(&v.to_le_bytes());
                    }
                    None => out.push(0),
                }
            }
            MetricState::Avg { sum, count } => {
                out.push(4);
                out.extend_from_slice(&sum.to_le_bytes());
                out.extend_from_slice(&count.to_le_bytes());
            }
            MetricState::QuantileDDSketch(sk) => {
                out.push(5);
                let bytes = sk.to_bytes();
                out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
                out.extend_from_slice(&bytes);
            }
            MetricState::UniqHll(hll) => {
                out.push(6);
                let bytes = hll.to_bytes();
                out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
                out.extend_from_slice(&bytes);
            }
        }
    }

    fn decode_bin(data: &[u8], pos: &mut usize) -> Result<Self> {
        let tag = read_u8(data, pos)?;
        match tag {
            0 => Ok(MetricState::Count(read_u64_le(data, pos)?)),
            1 => Ok(MetricState::Sum(read_f64_le(data, pos)?)),
            2 => {
                let has = read_u8(data, pos)?;
                if has != 0 {
                    Ok(MetricState::Min(Some(read_f64_le(data, pos)?)))
                } else {
                    Ok(MetricState::Min(None))
                }
            }
            3 => {
                let has = read_u8(data, pos)?;
                if has != 0 {
                    Ok(MetricState::Max(Some(read_f64_le(data, pos)?)))
                } else {
                    Ok(MetricState::Max(None))
                }
            }
            4 => {
                let sum = read_f64_le(data, pos)?;
                let count = read_u64_le(data, pos)?;
                Ok(MetricState::Avg { sum, count })
            }
            5 => {
                let len = read_u32_le(data, pos)? as usize;
                let slice = read_slice(data, pos, len)?;
                Ok(MetricState::QuantileDDSketch(DdSketch::from_bytes(slice)?))
            }
            6 => {
                let len = read_u32_le(data, pos)? as usize;
                let slice = read_slice(data, pos, len)?;
                Ok(MetricState::UniqHll(HllSketch::from_bytes(slice)?))
            }
            other => Err(DbError::Corruption(format!(
                "unknown MetricState binary tag {other}"
            ))),
        }
    }

    fn materialize(&self, quantiles: &[f64]) -> RollupMetricValue {
        match self {
            MetricState::Count(c) => RollupMetricValue::Count(*c),
            MetricState::Sum(s) => RollupMetricValue::Sum(*s),
            MetricState::Min(m) => RollupMetricValue::Min(*m),
            MetricState::Max(m) => RollupMetricValue::Max(*m),
            MetricState::Avg { sum, count } => RollupMetricValue::Avg {
                avg: if *count > 0 {
                    *sum / (*count as f64)
                } else {
                    0.0
                },
                sum: *sum,
                count: *count,
            },
            MetricState::QuantileDDSketch(sk) => {
                let mut values = BTreeMap::new();
                for &q in quantiles {
                    let label = format_quantile_label(q);
                    values.insert(label, sk.quantile(q));
                }
                RollupMetricValue::Quantiles {
                    count: sk.len(),
                    values,
                    sketch: sk.clone(),
                }
            }
            MetricState::UniqHll(hll) => RollupMetricValue::UniqHll {
                estimate: hll.estimate(),
            },
        }
    }
}

fn format_quantile_label(q: f64) -> String {
    let pct = q * 100.0;
    if (pct - pct.round()).abs() < 1e-6 {
        format!("p{}", pct.round() as u32)
    } else {
        format!("p{pct:.2}")
    }
}

// ============================================================================
// Query Result & Planner Acceleration Types
// ============================================================================

/// Materialized metric value in a [`RollupRow`].
#[derive(Debug, Clone)]
pub enum RollupMetricValue {
    Count(u64),
    Sum(f64),
    Min(Option<f64>),
    Max(Option<f64>),
    Avg {
        avg: f64,
        sum: f64,
        count: u64,
    },
    Quantiles {
        count: u64,
        values: BTreeMap<String, f64>,
        sketch: DdSketch,
    },
    UniqHll {
        estimate: u64,
    },
}

impl RollupMetricValue {
    pub fn to_json(&self) -> JsonValue {
        match self {
            Self::Count(c) => JsonValue::Int(*c as i64),
            Self::Sum(s) => JsonValue::Float(*s),
            Self::Min(Some(v)) | Self::Max(Some(v)) => JsonValue::Float(*v),
            Self::Min(None) | Self::Max(None) => JsonValue::Null,
            Self::Avg { avg, sum, count } => {
                let mut m = BTreeMap::new();
                m.insert("avg".into(), JsonValue::Float(*avg));
                m.insert("sum".into(), JsonValue::Float(*sum));
                m.insert("count".into(), JsonValue::Int(*count as i64));
                JsonValue::Object(m)
            }
            Self::Quantiles { count, values, .. } => {
                let mut m = BTreeMap::new();
                m.insert("count".into(), JsonValue::Int(*count as i64));
                for (k, &v) in values {
                    m.insert(k.clone(), JsonValue::Float(v));
                }
                JsonValue::Object(m)
            }
            Self::UniqHll { estimate } => JsonValue::Int(*estimate as i64),
        }
    }
}

/// One aggregated output row returned by [`IncrementalRollupEngine::query_rollup`].
#[derive(Debug, Clone)]
pub struct RollupRow {
    pub time_bucket_ns: Option<u64>,
    pub dimensions: BTreeMap<String, String>,
    pub metrics: BTreeMap<String, RollupMetricValue>,
}

impl RollupRow {
    pub fn count(&self, alias: &str) -> Option<u64> {
        match self.metrics.get(alias)? {
            RollupMetricValue::Count(c) => Some(*c),
            _ => None,
        }
    }

    pub fn sum(&self, alias: &str) -> Option<f64> {
        match self.metrics.get(alias)? {
            RollupMetricValue::Sum(v) => Some(*v),
            _ => None,
        }
    }

    pub fn min(&self, alias: &str) -> Option<f64> {
        match self.metrics.get(alias)? {
            RollupMetricValue::Min(v) => *v,
            _ => None,
        }
    }

    pub fn max(&self, alias: &str) -> Option<f64> {
        match self.metrics.get(alias)? {
            RollupMetricValue::Max(v) => *v,
            _ => None,
        }
    }

    pub fn avg(&self, alias: &str) -> Option<f64> {
        match self.metrics.get(alias)? {
            RollupMetricValue::Avg { avg, .. } => Some(*avg),
            _ => None,
        }
    }

    pub fn quantile(&self, alias: &str, q: f64) -> Option<f64> {
        match self.metrics.get(alias)? {
            RollupMetricValue::Quantiles { sketch, .. } => Some(sketch.quantile(q)),
            _ => None,
        }
    }

    pub fn uniq(&self, alias: &str) -> Option<u64> {
        match self.metrics.get(alias)? {
            RollupMetricValue::UniqHll { estimate } => Some(*estimate),
            _ => None,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        if let Some(b) = self.time_bucket_ns {
            m.insert("time_bucket_ns".into(), JsonValue::Int(b as i64));
        }
        let dims = self
            .dimensions
            .iter()
            .map(|(k, v)| (k.clone(), JsonValue::String(v.clone())))
            .collect();
        m.insert("dimensions".into(), JsonValue::Object(dims));
        let mets = self
            .metrics
            .iter()
            .map(|(k, v)| (k.clone(), v.to_json()))
            .collect();
        m.insert("metrics".into(), JsonValue::Object(mets));
        JsonValue::Object(m)
    }
}

/// Full query response from an incremental rollup view.
#[derive(Debug, Clone)]
pub struct RollupQueryResult {
    pub view_name: String,
    pub tenant_id: String,
    pub buckets_scanned: usize,
    pub entries_merged: usize,
    pub rows: Vec<RollupRow>,
}

/// Extended query request allowing custom quantiles, re-grouping, and bucket preservation.
#[derive(Debug, Clone)]
pub struct RollupQueryRequest {
    pub view_name: String,
    pub tenant_id: String,
    pub time_range: Option<(u64, u64)>,
    pub filters: Vec<RollupFilter>,
    pub group_by: Option<Vec<String>>,
    pub preserve_time_buckets: bool,
    pub quantiles: Vec<f64>,
}

/// Runtime telemetry & cardinality stats for one incremental rollup view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollupViewStats {
    pub name: String,
    pub tenant_id: String,
    pub bucket_count: usize,
    pub active_groups: usize,
    pub max_groups_per_view: usize,
    pub ingested_spans: u64,
    pub cardinality_overflow_drops: u64,
    /// Lowest bucket timestamp (inclusive) still retained after oldest-bucket eviction, or
    /// `None` while the view has evicted nothing. A read that starts before it is rejected.
    pub retained_from: Option<u64>,
}

/// Metric requirement passed to [`IncrementalRollupEngine::can_accelerate_query`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RollupMetricRequest {
    Count,
    Sum(String),
    Min(String),
    Max(String),
    Avg(String),
    Quantile(String),
    CountDistinct(String),
}

/// Candidate analytical query checked for MV acceleration eligibility.
#[derive(Debug, Clone)]
pub struct QueryAccelerationCandidate {
    pub tenant_id: String,
    pub group_by_fields: Vec<String>,
    pub filter_fields: Vec<String>,
    pub requested_metrics: Vec<RollupMetricRequest>,
    pub requested_bucket_ns: Option<u64>,
}

/// Match returned by [`IncrementalRollupEngine::can_accelerate_query`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccelerationMatch {
    pub view_name: String,
    pub time_bucket_ns: u64,
    pub exact_bucket_match: bool,
}

// ============================================================================
// Internal Runtime State
// ============================================================================

#[derive(Debug, Clone)]
struct RollupGroupEntry {
    dims: Vec<String>,
    metrics: Vec<MetricState>,
}

#[derive(Debug, Clone)]
struct RollupSeenRecord {
    version: u64,
    is_deleted: bool,
    bucket_start_ns: u64,
    group_key: Box<[u8]>,
    contribs: Vec<Option<f64>>,
}

fn encode_rollup_lww_key(span: &Span) -> Vec<u8> {
    let k = span.lww_key();
    let raw_sid = k.raw_span_id.as_deref().unwrap_or("");
    let mut out = Vec::with_capacity(k.tenant_scope.len() + 28 + raw_sid.len());
    out.extend_from_slice(&(k.tenant_scope.len() as u16).to_le_bytes());
    out.extend_from_slice(k.tenant_scope.as_bytes());
    out.extend_from_slice(&k.trace_id.0);
    out.extend_from_slice(&k.span_id.0);
    out.extend_from_slice(&(raw_sid.len() as u16).to_le_bytes());
    out.extend_from_slice(raw_sid.as_bytes());
    out
}

#[derive(Debug, Default)]
struct ViewMutableState {
    /// Ordered by `bucket_start_ns` for O(log B + matching_buckets) time-range pruning.
    buckets: BTreeMap<u64, HashMap<Box<[u8]>, RollupGroupEntry>>,
    active_groups: usize,
    ingested_spans: u64,
    cardinality_overflow_drops: u64,
    /// Durable per-span LWW tracking for exact update/tombstone retraction (`TRA-282`).
    seen_spans: HashMap<Vec<u8>, RollupSeenRecord>,
    /// Set when an LWW update or tombstone retracts a span from a view containing non-retractable
    /// metrics (`MIN`/`MAX`/`DDSKETCH`/`HLL`); queries reject stale results until rebuilt.
    stale_non_retractable: bool,
    /// Lowest bucket timestamp (inclusive) still retained after oldest-bucket eviction.
    retained_from_bucket_ns: Option<u64>,
}

struct CompiledRollupView {
    def: RollupViewDef,
    dim_extractors: Vec<DimField>,
    filters: Vec<CompiledFilter>,
    metrics: Vec<CompiledMetric>,
    state: RwLock<ViewMutableState>,
}

impl CompiledRollupView {
    fn new(def: RollupViewDef) -> Self {
        let dim_extractors = def
            .group_by_fields
            .iter()
            .map(|f| DimField::compile(f))
            .collect();
        let filters = def
            .where_filters
            .iter()
            .map(CompiledFilter::compile)
            .collect();
        let metrics = def.metrics.iter().map(CompiledMetric::compile).collect();
        Self {
            def,
            dim_extractors,
            filters,
            metrics,
            state: RwLock::new(ViewMutableState::default()),
        }
    }

    #[inline(always)]
    fn encode_group_key(&self, span: &Span, scratch: &mut Vec<u8>) {
        scratch.clear();
        for ext in &self.dim_extractors {
            let val = ext.extract(span);
            let bounded = truncate_dim_utf8(val.as_ref(), MAX_DIM_VALUE_BYTES);
            let bytes = bounded.as_bytes();
            scratch.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            scratch.extend_from_slice(bytes);
        }
    }

    /// Whether a group key, filter or metric of this view reads attribute `key` by name.
    /// Scope attributes such as `tenant_id` are checked separately by the caller.
    fn reads_attribute(&self, key: &str) -> bool {
        let dim = |field: &DimField| matches!(field, DimField::Attr(k) if k == key);
        let num = |field: &NumField| matches!(field, NumField::Attr(k) if k == key);
        self.dim_extractors.iter().any(dim)
            || self.filters.iter().any(|filter| match filter {
                CompiledFilter::Eq(d, _) | CompiledFilter::NotEq(d, _) | CompiledFilter::In(d, _) => {
                    dim(d)
                }
                CompiledFilter::Gt(n, _)
                | CompiledFilter::Gte(n, _)
                | CompiledFilter::Lt(n, _)
                | CompiledFilter::Lte(n, _) => num(n),
            })
            || self.metrics.iter().any(|metric| match metric {
                CompiledMetric::Sum(n)
                | CompiledMetric::Min(n)
                | CompiledMetric::Max(n)
                | CompiledMetric::Avg(n)
                | CompiledMetric::QuantileDDSketch { field: n, .. } => num(n),
                CompiledMetric::UniqHll(HllField::Dim(d)) => dim(d),
                _ => false,
            })
    }

    #[inline(always)]
    fn encode_group_key_from_dims(dims: &[String], scratch: &mut Vec<u8>) {
        scratch.clear();
        for d in dims {
            let bytes = d.as_bytes();
            scratch.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            scratch.extend_from_slice(bytes);
        }
    }

    #[inline(always)]
    fn ingest_one_locked(
        &self,
        st: &mut ViewMutableState,
        span: &Span,
        key_scratch: &mut Vec<u8>,
    ) {
        let trackable = span.trace_id != TraceId::ZERO || span.span_id != SpanId::ZERO;
        let lww_key = trackable.then(|| encode_rollup_lww_key(span));
        let in_ver = span.lww_version();
        let in_del = span.is_lww_deleted();

        let mut retracted_prior = false;
        if let Some(ref lk) = lww_key
            && let Some(prev) = st.seen_spans.get(lk).cloned()
        {
            if in_ver == prev.version && in_del == prev.is_deleted {
                return;
            }
            if !lww_winner_replaces(prev.version, prev.is_deleted, 0, in_ver, in_del, 0) {
                return;
            }
            if !prev.is_deleted && (!prev.contribs.is_empty() || !prev.group_key.is_empty()) {
                let mut remove_group = false;
                if let Some(bmap) = st.buckets.get_mut(&prev.bucket_start_ns)
                    && let Some(entry) = bmap.get_mut(prev.group_key.as_ref())
                {
                    for (acc, &c) in entry.metrics.iter_mut().zip(prev.contribs.iter()) {
                        if !acc.retract_contrib(c) {
                            st.stale_non_retractable = true;
                        }
                    }
                    let all_zero = entry.metrics.iter().all(|m| match m {
                        MetricState::Count(c) => *c == 0,
                        MetricState::Sum(s) => s.abs() < 1e-12,
                        MetricState::Avg { count, .. } => *count == 0,
                        _ => false,
                    });
                    if all_zero {
                        remove_group = true;
                    }
                }
                if remove_group {
                    let mut remove_bucket = false;
                    if let Some(bmap) = st.buckets.get_mut(&prev.bucket_start_ns) {
                        if bmap.remove(prev.group_key.as_ref()).is_some() {
                            st.active_groups = st.active_groups.saturating_sub(1);
                        }
                        if bmap.is_empty() {
                            remove_bucket = true;
                        }
                    }
                    if remove_bucket {
                        st.buckets.remove(&prev.bucket_start_ns);
                    }
                }
                retracted_prior = true;
            }
        }

        if in_del {
            if let Some(lk) = lww_key {
                st.seen_spans.insert(
                    lk,
                    RollupSeenRecord {
                        version: in_ver,
                        is_deleted: true,
                        bucket_start_ns: 0,
                        group_key: Box::new([]),
                        contribs: Vec::new(),
                    },
                );
            }
            return;
        }

        for f in &self.filters {
            if !f.matches(span) {
                if retracted_prior && let Some(lk) = lww_key {
                    st.seen_spans.insert(
                        lk,
                        RollupSeenRecord {
                            version: in_ver,
                            is_deleted: false,
                            bucket_start_ns: 0,
                            group_key: Box::new([]),
                            contribs: Vec::new(),
                        },
                    );
                }
                return;
            }
        }
        let bucket_start_ns = (span.start_ns / self.def.time_bucket_ns) * self.def.time_bucket_ns;
        // If retention has already expired buckets before `retained_from_bucket_ns`, drop late
        // keys silently without poisoning `cardinality_overflow_drops`.
        if let Some(rf) = st.retained_from_bucket_ns
            && bucket_start_ns < rf
        {
            return;
        }
        self.encode_group_key(span, key_scratch);

        if let Some(bucket_map) = st.buckets.get_mut(&bucket_start_ns)
            && let Some(entry) = bucket_map.get_mut(key_scratch.as_slice())
        {
            let mut contribs = Vec::with_capacity(self.metrics.len());
            for (acc, cm) in entry.metrics.iter_mut().zip(self.metrics.iter()) {
                contribs.push(acc.update_returning_contrib(cm, span));
            }
            if let Some(lk) = lww_key {
                st.seen_spans.insert(
                    lk,
                    RollupSeenRecord {
                        version: in_ver,
                        is_deleted: false,
                        bucket_start_ns,
                        group_key: key_scratch.as_slice().into(),
                        contribs,
                    },
                );
            }
            st.ingested_spans = st.ingested_spans.saturating_add(1);
            return;
        }

        // New `(time_bucket, group_key)` — enforce bounded rolling retention by evicting
        // oldest time buckets before counting an overflow drop (`TRA-279`).
        while st.active_groups >= self.def.max_groups_per_view && st.buckets.len() > 1 {
            let Some((&oldest_ts, _)) = st.buckets.first_key_value() else {
                break;
            };
            if oldest_ts > bucket_start_ns {
                // Late key older than all retained buckets -> drop without overflow drop.
                return;
            }
            if let Some((_, evicted_map)) = st.buckets.pop_first() {
                st.active_groups = st.active_groups.saturating_sub(evicted_map.len());
                let new_rf = oldest_ts.saturating_add(self.def.time_bucket_ns);
                st.retained_from_bucket_ns = Some(
                    st.retained_from_bucket_ns
                        .map_or(new_rf, |cur| cur.max(new_rf)),
                );
                st.seen_spans
                    .retain(|_, rec| rec.bucket_start_ns > oldest_ts);
            }
            if oldest_ts == bucket_start_ns {
                // Late key targeted the oldest bucket while full with multiple buckets:
                // oldest bucket was expired cleanly; drop the late key without overflow poison.
                return;
            }
        }
        if st.active_groups >= self.def.max_groups_per_view {
            // Single bucket alone exhausted `max_groups_per_view` -> true overflow drop.
            st.cardinality_overflow_drops = st.cardinality_overflow_drops.saturating_add(1);
            return;
        }

        let dims: Vec<String> = self
            .dim_extractors
            .iter()
            .map(|e| {
                let raw_val = e.extract(span);
                truncate_dim_utf8(raw_val.as_ref(), MAX_DIM_VALUE_BYTES).to_string()
            })
            .collect();
        let mut metrics: Vec<MetricState> =
            self.metrics.iter().map(CompiledMetric::init_state).collect();
        let mut contribs = Vec::with_capacity(self.metrics.len());
        for (acc, cm) in metrics.iter_mut().zip(self.metrics.iter()) {
            contribs.push(acc.update_returning_contrib(cm, span));
        }
        let key_box: Box<[u8]> = key_scratch.as_slice().into();
        st.buckets
            .entry(bucket_start_ns)
            .or_default()
            .insert(key_box.clone(), RollupGroupEntry { dims, metrics });
        if let Some(lk) = lww_key {
            const MAX_ROLLUP_SEEN_SPANS: usize = 250_000;
            if st.seen_spans.len() >= MAX_ROLLUP_SEEN_SPANS && !st.seen_spans.contains_key(&lk) {
                let oldest_retained = st.buckets.first_key_value().map(|(&ts, _)| ts);
                if let Some(min_ts) = oldest_retained {
                    st.seen_spans.retain(|_, rec| rec.bucket_start_ns >= min_ts);
                }
                if st.seen_spans.len() >= MAX_ROLLUP_SEEN_SPANS {
                    let drop_n = st.seen_spans.len() / 8 + 1;
                    let drop_keys: Vec<Vec<u8>> =
                        st.seen_spans.keys().take(drop_n).cloned().collect();
                    for dk in drop_keys {
                        st.seen_spans.remove(&dk);
                    }
                }
            }
            st.seen_spans.insert(
                lk,
                RollupSeenRecord {
                    version: in_ver,
                    is_deleted: false,
                    bucket_start_ns,
                    group_key: key_box,
                    contribs,
                },
            );
        }
        st.active_groups = st.active_groups.saturating_add(1);
        st.ingested_spans = st.ingested_spans.saturating_add(1);
    }

    fn ingest_span(&self, span: &Span) -> Result<()> {
        let mut st = self
            .state
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut scratch = Vec::with_capacity(64);
        self.ingest_one_locked(&mut st, span, &mut scratch);
        Ok(())
    }

    fn ingest_slice(&self, spans: &[&Span]) -> Result<()> {
        let mut st = self
            .state
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut scratch = Vec::with_capacity(64);
        for &sp in spans {
            self.ingest_one_locked(&mut st, sp, &mut scratch);
        }
        Ok(())
    }
}

#[derive(Default)]
struct ViewRegistry {
    /// Keyed by `(tenant_id, view_name)` for airtight tenant isolation.
    views: BTreeMap<(String, String), Arc<CompiledRollupView>>,
    /// Tenant -> list of views owned by that tenant for O(1) ingest dispatch.
    by_tenant: HashMap<String, Vec<Arc<CompiledRollupView>>>,
}

/// True O(1) Incremental Rollup Materialized View Engine (`AggregatingMergeTree` / `SummingMergeTree`).
pub struct IncrementalRollupEngine {
    registry: RwLock<ViewRegistry>,
}

impl Default for IncrementalRollupEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl IncrementalRollupEngine {
    pub fn new() -> Self {
        Self {
            registry: RwLock::new(ViewRegistry::default()),
        }
    }

    /// Backfill a single registered rollup view from surviving live spans (used on
    /// `CREATE ROLLUP VIEW` so dropping and recreating a stale non-retractable view
    /// restores exact base-table metrics).
    pub(crate) fn backfill_view_from_spans(
        &self,
        tenant_id: &str,
        view_name: &str,
        scan: impl FnOnce(&mut dyn FnMut(&[Span]) -> Result<()>) -> Result<()>,
    ) -> Result<()> {
        let view = {
            let reg = self
                .registry
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            reg.views
                .get(&(tenant_id.to_string(), view_name.to_string()))
                .cloned()
        };
        let Some(view) = view else {
            return Ok(());
        };
        let mut state = view
            .state
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut scratch = Vec::with_capacity(64);
        scan(&mut |batch| {
            for span in batch {
                if !span.is_lww_deleted()
                    && (tenant_id.is_empty() || tenant_id == span.routing_tenant().as_ref())
                {
                    view.ingest_one_locked(&mut state, span, &mut scratch);
                }
            }
            Ok(())
        })
    }

    /// Recompute even non-invertible sketches from surviving rows. Replace the
    /// registry as a unit, preserving the original filters, tenant scope and caps.
    /// `scan` also receives a predicate reporting whether any view reads an attribute.
    pub(crate) fn rebuild_from_spans(
        &self,
        scan: impl FnOnce(&mut dyn FnMut(&[Span]) -> Result<()>, &dyn Fn(&str) -> bool) -> Result<()>,
    ) -> Result<()> {
        let mut reg = self
            .registry
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut fresh = ViewRegistry::default();
        let mut scratch = Vec::with_capacity(64);
        for (key, old) in &reg.views {
            let view = Arc::new(CompiledRollupView::new(old.def.clone()));
            fresh.views.insert(key.clone(), Arc::clone(&view));
            fresh.by_tenant.entry(key.0.clone()).or_default().push(view);
        }
        scan(&mut |batch| {
            for (key, view) in &fresh.views {
                let mut state = view
                    .state
                    .write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                for span in batch {
                    if !span.is_lww_deleted()
                        && (key.0.is_empty() || key.0.as_str() == span.routing_tenant().as_ref())
                    {
                        view.ingest_one_locked(&mut state, span, &mut scratch);
                    }
                }
            }
            Ok(())
        }, &|key: &str| fresh.views.values().any(|view| view.reads_attribute(key)))?;
        *reg = fresh;
        Ok(())
    }

    /// Register a new incremental rollup materialized view.
    pub fn create_view(&self, def: RollupViewDef) -> Result<()> {
        def.validate()?;
        let key = (def.tenant_id.clone(), def.name.clone());
        let mut reg = self
            .registry
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if reg.views.contains_key(&key) {
            return Err(DbError::InvalidArgument(format!(
                "rollup view '{}' already exists for tenant '{}'",
                def.name, def.tenant_id
            )));
        }
        if reg.views.len() >= MAX_SNAPSHOT_VIEWS {
            return Err(DbError::PayloadTooLarge(format!(
                "cannot register rollup view '{}': total views cap ({MAX_SNAPSHOT_VIEWS}) reached",
                def.name
            )));
        }
        let tenant = def.tenant_id.clone();
        let compiled = Arc::new(CompiledRollupView::new(def));
        reg.views.insert(key, Arc::clone(&compiled));
        reg.by_tenant.entry(tenant).or_default().push(compiled);
        Ok(())
    }

    /// Drop a rollup materialized view belonging to `tenant_id`.
    pub fn drop_view(&self, view_name: &str, tenant_id: &str) -> Result<bool> {
        let mut reg = self
            .registry
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let removed = reg
            .views
            .remove(&(tenant_id.to_string(), view_name.to_string()))
            .is_some();
        if removed && let Some(list) = reg.by_tenant.get_mut(tenant_id) {
            list.retain(|v| v.def.name != view_name);
        }
        Ok(removed)
    }

    /// List view definitions visible to `tenant_id`.
    pub fn list_views(&self, tenant_id: &str) -> Result<Vec<RollupViewDef>> {
        let reg = self
            .registry
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(reg
            .by_tenant
            .get(tenant_id)
            .map(|v| v.iter().map(|c| c.def.clone()).collect())
            .unwrap_or_default())
    }

    /// Inspect runtime stats (bucket count, active groups, overflow drops) for one view.
    pub fn view_stats(&self, view_name: &str, tenant_id: &str) -> Result<RollupViewStats> {
        let view = self.resolve_view_for_tenant(view_name, tenant_id)?;
        let st = view
            .state
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(RollupViewStats {
            name: view.def.name.clone(),
            tenant_id: view.def.tenant_id.clone(),
            bucket_count: st.buckets.len(),
            active_groups: st.active_groups,
            max_groups_per_view: view.def.max_groups_per_view,
            ingested_spans: st.ingested_spans,
            cardinality_overflow_drops: st.cardinality_overflow_drops,
            retained_from: st.retained_from_bucket_ns,
        })
    }

    /// Incrementally update all matching rollup views for one [`Span`] in O(1).
    pub fn ingest_span(&self, span: &Span) -> Result<()> {
        let tenant = span.routing_tenant();
        let views: Vec<Arc<CompiledRollupView>> = {
            let reg = self
                .registry
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            match reg.by_tenant.get(tenant.as_ref()) {
                Some(list) if !list.is_empty() => list.clone(),
                _ => return Ok(()),
            }
        };
        for view in &views {
            view.ingest_span(span)?;
        }
        Ok(())
    }

    /// High-throughput batch ingestion acquiring one write lock per matching view.
    pub fn ingest_batch(&self, spans: &[Span]) -> Result<()> {
        let _ = self.ingest_batch_counted(spans)?;
        Ok(())
    }

    /// Same as [`Self::ingest_batch`], returning the total number of span-view applications
    /// (`0` when no registered rollup view matches any span's tenant).
    pub fn ingest_batch_counted(&self, spans: &[Span]) -> Result<usize> {
        if spans.is_empty() {
            return Ok(0);
        }
        let mut by_tenant_spans: HashMap<String, Vec<&Span>> = HashMap::new();
        for sp in spans {
            by_tenant_spans
                .entry(sp.routing_tenant().into_owned())
                .or_default()
                .push(sp);
        }
        let matched: Vec<(Arc<CompiledRollupView>, Vec<&Span>)> = {
            let reg = self
                .registry
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let mut out = Vec::new();
            for (tenant, sp_list) in by_tenant_spans {
                if let Some(views) = reg.by_tenant.get(&tenant) {
                    for v in views {
                        out.push((Arc::clone(v), sp_list.clone()));
                    }
                }
            }
            out
        };
        let mut applied = 0usize;
        for (view, sp_list) in matched {
            applied += sp_list.len();
            view.ingest_slice(&sp_list)?;
        }
        Ok(applied)
    }

    /// Feed `spans` ONLY into global rollup views registered under `tenant_id == ""` WITHOUT
    /// mutating or stripping `org_id`/`project_id`/`tenant_id`/`workspace_id` attributes on the
    /// spans. Returns the number of spans fed (`0` if `spans` is empty or no global views exist).
    ///
    /// Note: if the caller also invokes [`Self::ingest_batch`] on the same spans, pass only spans
    /// with `!span.routing_tenant().is_empty()` here so unscoped spans are not counted twice.
    pub fn ingest_batch_global(&self, spans: &[Span]) -> Result<usize> {
        if spans.is_empty() {
            return Ok(0);
        }
        let global_views: Vec<Arc<CompiledRollupView>> = {
            let reg = self
                .registry
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            match reg.by_tenant.get("") {
                Some(list) if !list.is_empty() => list.clone(),
                _ => return Ok(0),
            }
        };
        let span_refs: Vec<&Span> = spans.iter().collect();
        for view in &global_views {
            view.ingest_slice(&span_refs)?;
        }
        Ok(spans.len())
    }

    fn resolve_view_for_tenant(
        &self,
        view_name: &str,
        tenant_id: &str,
    ) -> Result<Arc<CompiledRollupView>> {
        let reg = self
            .registry
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if let Some(v) = reg
            .views
            .get(&(tenant_id.to_string(), view_name.to_string()))
        {
            return Ok(Arc::clone(v));
        }
        // Fail closed with explicit PermissionDenied if view exists only under another tenant.
        if reg.views.keys().any(|(_, n)| n == view_name) {
            return Err(DbError::PermissionDenied(format!(
                "tenant '{tenant_id}' is not authorized to query rollup view '{view_name}'"
            )));
        }
        Err(DbError::NotFound(format!(
            "rollup view '{view_name}' not found"
        )))
    }

    /// Query a rollup view over an optional inclusive `(start_ns, end_ns)` time window and
    /// dimension filters, merging matching pre-aggregated buckets in microseconds.
    /// Return the lowest retained bucket timestamp (inclusive) if oldest-bucket retention has
    /// evicted earlier buckets from `view_name`.
    pub fn retained_from_bucket_ns(&self, view_name: &str, tenant_id: &str) -> Result<Option<u64>> {
        let view = self.resolve_view_for_tenant(view_name, tenant_id)?;
        let st = view
            .state
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(st.retained_from_bucket_ns)
    }

    pub fn query_rollup(
        &self,
        view_name: &str,
        tenant_id: &str,
        time_range: Option<(u64, u64)>,
        filters: &[RollupFilter],
    ) -> Result<RollupQueryResult> {
        self.query_rollup_ex(&RollupQueryRequest {
            view_name: view_name.to_string(),
            tenant_id: tenant_id.to_string(),
            time_range,
            filters: filters.to_vec(),
            group_by: None,
            preserve_time_buckets: false,
            quantiles: vec![0.50, 0.95, 0.99],
        })
    }

    /// Extended rollup query supporting bucket preservation, dimension subset re-grouping, and
    /// arbitrary quantile lists.
    pub fn query_rollup_ex(&self, req: &RollupQueryRequest) -> Result<RollupQueryResult> {
        if let Some((s, e)) = req.time_range
            && s > e
        {
            return Err(DbError::InvalidArgument(
                "time_range start_ns must be <= end_ns".into(),
            ));
        }
        let view = self.resolve_view_for_tenant(&req.view_name, &req.tenant_id)?;
        let mut dim_idx_map: HashMap<&str, usize> = HashMap::new();
        for (idx, field) in view.def.group_by_fields.iter().enumerate() {
            dim_idx_map.insert(field.as_str(), idx);
        }

        // Validate every query filter references a dimension stored in this rollup view.
        let mut filter_plan: Vec<(usize, &RollupFilter)> = Vec::with_capacity(req.filters.len());
        for f in &req.filters {
            let idx = *dim_idx_map.get(f.field_name()).ok_or_else(|| {
                DbError::InvalidArgument(format!(
                    "filter field '{}' is not a group_by dimension of rollup view '{}'",
                    f.field_name(),
                    view.def.name
                ))
            })?;
            filter_plan.push((idx, f));
        }

        // Output grouping dimension indices.
        let out_dim_indices: Vec<usize> = match &req.group_by {
            Some(fields) => {
                let mut indices = Vec::with_capacity(fields.len());
                for f in fields {
                    let idx = *dim_idx_map.get(f.as_str()).ok_or_else(|| {
                        DbError::InvalidArgument(format!(
                            "group_by field '{f}' is not in rollup view '{}'",
                            view.def.name
                        ))
                    })?;
                    indices.push(idx);
                }
                indices
            }
            None => (0..view.def.group_by_fields.len()).collect(),
        };

        let st = view
            .state
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

        if st.cardinality_overflow_drops > 0 {
            return Err(DbError::InvalidArgument(format!(
                "rollup view '{}' is incomplete ({} groups dropped after reaching MAX_GROUPS={}); drop and recreate with a higher MAX_GROUPS or query base spans",
                view.def.name, st.cardinality_overflow_drops, view.def.max_groups_per_view
            )));
        }
        if st.stale_non_retractable {
            return Err(DbError::InvalidArgument(format!(
                "rollup view '{}' has non-retractable metric(s) (MIN/MAX/DDSKETCH/HLL) invalidated by an LWW update or tombstone; drop and recreate the rollup view",
                view.def.name
            )));
        }
        if let Some(rf) = st.retained_from_bucket_ns
            && let Some((req_start, _)) = req.time_range
            && req_start < rf
        {
            return Err(DbError::InvalidArgument(format!(
                "requested start_ns ({req_start}) precedes rollup view '{}' retained_from ({rf})",
                view.def.name
            )));
        }

        let (bucket_lo, bucket_hi) = match req.time_range {
            Some((s, e)) => {
                let w = view.def.time_bucket_ns;
                ((s / w) * w, (e / w) * w)
            }
            None => (0u64, u64::MAX),
        };

        let mut merged: BTreeMap<(Option<u64>, Vec<String>), Vec<MetricState>> = BTreeMap::new();
        let mut buckets_scanned = 0usize;
        let mut entries_merged = 0usize;

        if bucket_lo <= bucket_hi {
            for (&bucket_ts, bucket_map) in st.buckets.range(bucket_lo..=bucket_hi) {
                buckets_scanned += 1;
                for entry in bucket_map.values() {
                    let mut ok = true;
                    for &(idx, flt) in &filter_plan {
                        if !flt.matches_dim_str(&entry.dims[idx]) {
                            ok = false;
                            break;
                        }
                    }
                    if !ok {
                        continue;
                    }
                    entries_merged += 1;
                    let out_dims: Vec<String> = out_dim_indices
                        .iter()
                        .map(|&i| entry.dims[i].clone())
                        .collect();
                    let key = (
                        if req.preserve_time_buckets {
                            Some(bucket_ts)
                        } else {
                            None
                        },
                        out_dims,
                    );
                    match merged.get_mut(&key) {
                        Some(existing) => {
                            for (a, b) in existing.iter_mut().zip(entry.metrics.iter()) {
                                a.merge(b)?;
                            }
                        }
                        None => {
                            merged.insert(key, entry.metrics.clone());
                        }
                    }
                }
            }
        }

        let quantiles = if req.quantiles.is_empty() {
            vec![0.50, 0.95, 0.99]
        } else {
            req.quantiles.clone()
        };

        let mut rows = Vec::with_capacity(merged.len());
        for ((bucket_opt, dim_vals), states) in merged {
            let mut dimensions = BTreeMap::new();
            for (&dim_idx, val) in out_dim_indices.iter().zip(dim_vals) {
                dimensions.insert(view.def.group_by_fields[dim_idx].clone(), val);
            }
            let mut metrics = BTreeMap::new();
            for (spec, state) in view.def.metrics.iter().zip(states.iter()) {
                metrics.insert(spec.alias().to_string(), state.materialize(&quantiles));
            }
            rows.push(RollupRow {
                time_bucket_ns: bucket_opt,
                dimensions,
                metrics,
            });
        }

        Ok(RollupQueryResult {
            view_name: view.def.name.clone(),
            tenant_id: view.def.tenant_id.clone(),
            buckets_scanned,
            entries_merged,
            rows,
        })
    }

    /// Planner / MV-rewrite helper: returns the best matching incremental rollup view that can
    /// accelerate `candidate` with exact semantics (or `None` if raw segment scan is required).
    pub fn can_accelerate_query(
        &self,
        candidate: &QueryAccelerationCandidate,
    ) -> Option<AccelerationMatch> {
        let reg = self.registry.read().ok()?;
        let views = reg.by_tenant.get(&candidate.tenant_id)?;
        let mut best: Option<AccelerationMatch> = None;

        for view in views {
            // Conservatively require unconditional views so MV rewrite never misses filtered rows.
            if !view.def.where_filters.is_empty() {
                continue;
            }
            // Skip views that experienced cardinality overflow drops: incomplete rollups must
            // never be used to accelerate exact analytical queries.
            let has_overflow = match view.state.read() {
                Ok(st) => st.cardinality_overflow_drops > 0 || st.stale_non_retractable,
                Err(_) => true,
            };
            if has_overflow {
                continue;
            }
            let exact_bucket_match = match candidate.requested_bucket_ns {
                Some(req_b) if req_b > 0 => {
                    if !req_b.is_multiple_of(view.def.time_bucket_ns) {
                        continue;
                    }
                    req_b == view.def.time_bucket_ns
                }
                _ => false,
            };
            let has_dim = |f: &str| {
                view.def
                    .group_by_fields
                    .iter()
                    .any(|g| g.eq_ignore_ascii_case(f))
            };
            if !candidate.group_by_fields.iter().all(|g| has_dim(g)) {
                continue;
            }
            if !candidate.filter_fields.iter().all(|f| has_dim(f)) {
                continue;
            }
            let metrics_ok = candidate
                .requested_metrics
                .iter()
                .all(|req_m| view_satisfies_metric(&view.def.metrics, req_m));
            if !metrics_ok {
                continue;
            }
            let m = AccelerationMatch {
                view_name: view.def.name.clone(),
                time_bucket_ns: view.def.time_bucket_ns,
                exact_bucket_match,
            };
            // Prefer exact bucket match, then coarsest valid bucket (fewest buckets to merge).
            let replace = match &best {
                None => true,
                Some(cur) => {
                    (m.exact_bucket_match, m.time_bucket_ns)
                        > (cur.exact_bucket_match, cur.time_bucket_ns)
                }
            };
            if replace {
                best = Some(m);
            }
        }
        best
    }

    /// Crash-safe atomic binary snapshot (`TIMV01` + CRC32C + optional KMS `KeyRing` AEAD, `0600`).
    pub fn save_snapshot(&self, path: &Path, keyring: Option<&KeyRing>) -> Result<()> {
        #[cfg(test)]
        save_faults::check(path)?;
        // Keep the registry pinned through rename: a snapshot started before a
        // rebuild must not overwrite the replacement after the rebuild returns.
        let reg = self
            .registry
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut raw = Vec::with_capacity(4096);
        raw.extend_from_slice(&(reg.views.len() as u32).to_le_bytes());

        for view in reg.views.values() {
            let def_bytes = view.def.to_json().to_canonical_string().into_bytes();
            write_len_bytes(&mut raw, &def_bytes)?;
            if raw.len() > MAX_SNAPSHOT_PAYLOAD_BYTES {
                return Err(DbError::PayloadTooLarge(format!(
                    "MV snapshot payload ({} bytes) exceeds MAX_STREAMING_STATE_FILE_BYTES ({MAX_STREAMING_STATE_FILE_BYTES})",
                    raw.len()
                )));
            }
            let st = view
                .state
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            raw.extend_from_slice(&st.ingested_spans.to_le_bytes());
            raw.extend_from_slice(&st.cardinality_overflow_drops.to_le_bytes());
            raw.extend_from_slice(&(st.buckets.len() as u32).to_le_bytes());
            for (&bucket_ts, bucket_map) in &st.buckets {
                raw.extend_from_slice(&bucket_ts.to_le_bytes());
                raw.extend_from_slice(&(bucket_map.len() as u32).to_le_bytes());
                for entry in bucket_map.values() {
                    raw.extend_from_slice(&(entry.dims.len() as u32).to_le_bytes());
                    for d in &entry.dims {
                        write_len_bytes(&mut raw, d.as_bytes())?;
                    }
                    raw.extend_from_slice(&(entry.metrics.len() as u32).to_le_bytes());
                    for m in &entry.metrics {
                        m.encode_bin(&mut raw);
                    }
                    if raw.len() > MAX_SNAPSHOT_PAYLOAD_BYTES {
                        return Err(DbError::PayloadTooLarge(format!(
                            "MV snapshot payload ({} bytes) exceeds MAX_STREAMING_STATE_FILE_BYTES ({MAX_STREAMING_STATE_FILE_BYTES})",
                            raw.len()
                        )));
                    }
                }
            }
        }

        // Append backward-compatible LWW + retention tail (`RLWW02`) so per-span LWW state,
        // `stale_non_retractable`, and `retained_from_bucket_ns` survive restarts.
        // Bound the serialized `seen_spans` tail strictly below `MAX_SNAPSHOT_PAYLOAD_BYTES`
        // so high-volume span streams never cause `FLUSH` or `CREATE ROLLUP VIEW` to fail with
        // `PayloadTooLarge`.
        raw.extend_from_slice(b"RLWW02");
        let n_views = reg.views.len().max(1);
        let remaining_budget = MAX_SNAPSHOT_PAYLOAD_BYTES.saturating_sub(raw.len() + 64 * 1024);
        let per_view_seen_budget = remaining_budget / n_views;
        for view in reg.views.values() {
            let st = view
                .state
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            raw.push(u8::from(st.stale_non_retractable));
            match st.retained_from_bucket_ns {
                Some(rf) => {
                    raw.push(1);
                    raw.extend_from_slice(&rf.to_le_bytes());
                }
                None => raw.push(0),
            }
            let mut entries_to_write: Vec<(&Vec<u8>, &RollupSeenRecord)> = Vec::new();
            let mut est_bytes = 4usize;
            for (lk, rec) in &st.seen_spans {
                let rec_bytes = 4 + lk.len() + 8 + 1 + 8 + 4 + rec.group_key.len() + 4 + rec.contribs.len() * 9;
                if est_bytes + rec_bytes > per_view_seen_budget
                    || raw.len() + est_bytes + rec_bytes > MAX_SNAPSHOT_PAYLOAD_BYTES - 1024
                {
                    break;
                }
                est_bytes += rec_bytes;
                entries_to_write.push((lk, rec));
            }
            raw.extend_from_slice(&(entries_to_write.len() as u32).to_le_bytes());
            for (lk, rec) in entries_to_write {
                write_len_bytes(&mut raw, lk)?;
                raw.extend_from_slice(&rec.version.to_le_bytes());
                raw.push(u8::from(rec.is_deleted));
                raw.extend_from_slice(&rec.bucket_start_ns.to_le_bytes());
                write_len_bytes(&mut raw, &rec.group_key)?;
                raw.extend_from_slice(&(rec.contribs.len() as u32).to_le_bytes());
                for c in &rec.contribs {
                    match c {
                        Some(v) => {
                            raw.push(1);
                            raw.extend_from_slice(&v.to_le_bytes());
                        }
                        None => raw.push(0),
                    }
                }
            }
        }

        if raw.len() > MAX_SNAPSHOT_PAYLOAD_BYTES {
            return Err(DbError::PayloadTooLarge(format!(
                "MV snapshot payload ({} bytes) exceeds MAX_STREAMING_STATE_FILE_BYTES ({MAX_STREAMING_STATE_FILE_BYTES})",
                raw.len()
            )));
        }

        save_sealed_envelope(
            path,
            INCREMENTAL_MV_MAGIC,
            INCREMENTAL_MV_AAD,
            &raw,
            keyring,
            false,
        )
    }

    /// Recover a complete [`IncrementalRollupEngine`] from a `TIMV01` snapshot without re-scanning
    /// any raw segments.
    pub fn load_snapshot(path: &Path, keyring: Option<&KeyRing>) -> Result<Self> {
        let raw = load_sealed_envelope(
            path,
            INCREMENTAL_MV_MAGIC,
            INCREMENTAL_MV_AAD,
            keyring,
            MAX_STREAMING_STATE_FILE_BYTES,
        )?;
        let mut pos = 0usize;
        let view_count = read_u32_le(&raw, &mut pos)? as usize;
        if view_count > MAX_SNAPSHOT_VIEWS {
            return Err(DbError::Corruption(format!(
                "MV snapshot view_count {view_count} exceeds cap {MAX_SNAPSHOT_VIEWS}"
            )));
        }

        let mut registry = ViewRegistry::default();
        let mut loaded_views: Vec<Arc<CompiledRollupView>> = Vec::with_capacity(view_count);
        let mut key_scratch = Vec::with_capacity(64);

        for _ in 0..view_count {
            let def_bytes = read_len_bytes(&raw, &mut pos)?;
            let def_str = std::str::from_utf8(def_bytes)
                .map_err(|e| DbError::Corruption(format!("invalid UTF-8 in MV def: {e}")))?;
            let def = RollupViewDef::from_json(&json::parse(def_str)?)?;
            let ingested_spans = read_u64_le(&raw, &mut pos)?;
            let cardinality_overflow_drops = read_u64_le(&raw, &mut pos)?;
            let bucket_count = read_u32_le(&raw, &mut pos)? as usize;
            if bucket_count > MAX_SNAPSHOT_BUCKETS_PER_VIEW {
                return Err(DbError::Corruption(format!(
                    "MV snapshot bucket_count {bucket_count} exceeds cap"
                )));
            }

            let compiled = Arc::new(CompiledRollupView::new(def));
            let key = (compiled.def.tenant_id.clone(), compiled.def.name.clone());
            if registry.views.contains_key(&key) {
                return Err(DbError::Corruption(format!(
                    "duplicate rollup view '{}' for tenant '{}' in MV snapshot",
                    compiled.def.name, compiled.def.tenant_id
                )));
            }
            let mut buckets: BTreeMap<u64, HashMap<Box<[u8]>, RollupGroupEntry>> = BTreeMap::new();
            let mut active_groups = 0usize;

            for _ in 0..bucket_count {
                let bucket_ts = read_u64_le(&raw, &mut pos)?;
                if buckets.contains_key(&bucket_ts) {
                    return Err(DbError::Corruption(format!(
                        "duplicate time bucket {bucket_ts} for rollup view '{}' in MV snapshot",
                        compiled.def.name
                    )));
                }
                let entry_count = read_u32_le(&raw, &mut pos)? as usize;
                if entry_count > MAX_SNAPSHOT_GROUPS_PER_BUCKET {
                    return Err(DbError::Corruption(format!(
                        "MV snapshot entry_count {entry_count} exceeds cap"
                    )));
                }
                let mut map = HashMap::with_capacity(entry_count.min(4096));
                for _ in 0..entry_count {
                    let dim_count = read_u32_le(&raw, &mut pos)? as usize;
                    if dim_count != compiled.def.group_by_fields.len() {
                        return Err(DbError::Corruption(
                            "MV snapshot dimension count mismatch".into(),
                        ));
                    }
                    let mut dims = Vec::with_capacity(dim_count);
                    for _ in 0..dim_count {
                        let db = read_len_bytes(&raw, &mut pos)?;
                        if db.len() > MAX_DIM_VALUE_BYTES {
                            return Err(DbError::Corruption(format!(
                                "MV snapshot dimension length {} exceeds cap {MAX_DIM_VALUE_BYTES}",
                                db.len()
                            )));
                        }
                        let ds = std::str::from_utf8(db).map_err(|e| {
                            DbError::Corruption(format!("invalid UTF-8 in MV dim: {e}"))
                        })?;
                        dims.push(ds.to_string());
                    }
                    let met_count = read_u32_le(&raw, &mut pos)? as usize;
                    if met_count != compiled.def.metrics.len() {
                        return Err(DbError::Corruption(
                            "MV snapshot metric count mismatch".into(),
                        ));
                    }
                    let mut metrics = Vec::with_capacity(met_count);
                    for (m_idx, spec) in compiled.def.metrics.iter().enumerate() {
                        let ms = MetricState::decode_bin(&raw, &mut pos)?;
                        if !ms.matches_spec(spec) {
                            return Err(DbError::Corruption(format!(
                                "MV snapshot metric[{m_idx}] variant mismatch for view '{}'",
                                compiled.def.name
                            )));
                        }
                        metrics.push(ms);
                    }
                    CompiledRollupView::encode_group_key_from_dims(&dims, &mut key_scratch);
                    if map
                        .insert(
                            key_scratch.as_slice().into(),
                            RollupGroupEntry { dims, metrics },
                        )
                        .is_none()
                    {
                        active_groups = active_groups.saturating_add(1);
                        if active_groups > compiled.def.max_groups_per_view {
                            return Err(DbError::Corruption(format!(
                                "MV snapshot active_groups ({active_groups}) exceeds max_groups_per_view ({}) for view '{}'",
                                compiled.def.max_groups_per_view, compiled.def.name
                            )));
                        }
                    }
                }
                buckets.insert(bucket_ts, map);
            }

            let computed_active_groups: usize = buckets.values().map(HashMap::len).sum();
            {
                let mut st = compiled
                    .state
                    .write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                st.buckets = buckets;
                st.active_groups = computed_active_groups;
                st.ingested_spans = ingested_spans;
                st.cardinality_overflow_drops = cardinality_overflow_drops;
            }

            let tenant = compiled.def.tenant_id.clone();
            loaded_views.push(Arc::clone(&compiled));
            registry.views.insert(key, Arc::clone(&compiled));
            registry.by_tenant.entry(tenant).or_default().push(compiled);
        }

        // Decode optional trailing `RLWW01` / `RLWW02` LWW seen-span & retention state (`TRA-282`).
        if pos + 6 <= raw.len()
            && (&raw[pos..pos + 6] == b"RLWW01" || &raw[pos..pos + 6] == b"RLWW02")
        {
            let has_retained_from = &raw[pos..pos + 6] == b"RLWW02";
            pos += 6;
            for compiled in &loaded_views {
                if pos >= raw.len() {
                    break;
                }
                let stale_non_retractable = raw[pos] != 0;
                pos += 1;
                let retained_from_bucket_ns = if has_retained_from {
                    if pos >= raw.len() {
                        return Err(DbError::Corruption("truncated RLWW02 retained_from tag".into()));
                    }
                    let has_rf = raw[pos] != 0;
                    pos += 1;
                    if has_rf {
                        Some(read_u64_le(&raw, &mut pos)?)
                    } else {
                        None
                    }
                } else {
                    None
                };
                let seen_cnt = read_u32_le(&raw, &mut pos)? as usize;
                let mut seen_spans = HashMap::with_capacity(seen_cnt.min(65_536));
                for _ in 0..seen_cnt {
                    let lk = read_len_bytes(&raw, &mut pos)?.to_vec();
                    let version = read_u64_le(&raw, &mut pos)?;
                    if pos >= raw.len() {
                        return Err(DbError::Corruption("truncated RLWW01 is_deleted".into()));
                    }
                    let is_deleted = raw[pos] != 0;
                    pos += 1;
                    let bucket_start_ns = read_u64_le(&raw, &mut pos)?;
                    let group_key: Box<[u8]> = read_len_bytes(&raw, &mut pos)?.into();
                    let c_cnt = read_u32_le(&raw, &mut pos)? as usize;
                    let mut contribs = Vec::with_capacity(c_cnt);
                    for _ in 0..c_cnt {
                        if pos >= raw.len() {
                            return Err(DbError::Corruption("truncated RLWW01 contrib tag".into()));
                        }
                        let tag = raw[pos];
                        pos += 1;
                        if tag != 0 {
                            if pos + 8 > raw.len() {
                                return Err(DbError::Corruption("truncated RLWW01 contrib f64".into()));
                            }
                            let v = f64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap());
                            pos += 8;
                            contribs.push(Some(v));
                        } else {
                            contribs.push(None);
                        }
                    }
                    seen_spans.insert(
                        lk,
                        RollupSeenRecord {
                            version,
                            is_deleted,
                            bucket_start_ns,
                            group_key,
                            contribs,
                        },
                    );
                }
                let mut st = compiled
                    .state
                    .write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                st.stale_non_retractable = stale_non_retractable;
                st.retained_from_bucket_ns = retained_from_bucket_ns;
                st.seen_spans = seen_spans;
            }
        }

        Ok(Self {
            registry: RwLock::new(registry),
        })
    }
}

fn view_satisfies_metric(specs: &[RollupMetricSpec], req: &RollupMetricRequest) -> bool {
    match req {
        RollupMetricRequest::Count => specs
            .iter()
            .any(|s| matches!(s, RollupMetricSpec::Count { .. })),
        RollupMetricRequest::Sum(f) => specs.iter().any(|s| match s {
            RollupMetricSpec::Sum { field, .. } | RollupMetricSpec::Avg { field, .. } => {
                field.eq_ignore_ascii_case(f)
            }
            _ => false,
        }),
        RollupMetricRequest::Min(f) => specs.iter().any(|s| {
            matches!(s, RollupMetricSpec::Min { field, .. } if field.eq_ignore_ascii_case(f))
        }),
        RollupMetricRequest::Max(f) => specs.iter().any(|s| {
            matches!(s, RollupMetricSpec::Max { field, .. } if field.eq_ignore_ascii_case(f))
        }),
        RollupMetricRequest::Avg(f) => specs.iter().any(|s| {
            matches!(s, RollupMetricSpec::Avg { field, .. } if field.eq_ignore_ascii_case(f))
        }),
        RollupMetricRequest::Quantile(f) => specs.iter().any(|s| {
            matches!(
                s,
                RollupMetricSpec::QuantileDDSketch { field, .. } if field.eq_ignore_ascii_case(f)
            )
        }),
        RollupMetricRequest::CountDistinct(f) => specs.iter().any(|s| {
            matches!(s, RollupMetricSpec::UniqHll { field, .. } if field.eq_ignore_ascii_case(f))
        }),
    }
}

// ============================================================================
// Binary Snapshot Cursor Helpers
// ============================================================================

fn write_len_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| DbError::PayloadTooLarge("snapshot field exceeds u32::MAX".into()))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn read_slice<'a>(data: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8]> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| DbError::Corruption("MV snapshot offset overflow".into()))?;
    if end > data.len() {
        return Err(DbError::Corruption("truncated MV snapshot".into()));
    }
    let s = &data[*pos..end];
    *pos = end;
    Ok(s)
}

fn read_u8(data: &[u8], pos: &mut usize) -> Result<u8> {
    Ok(read_slice(data, pos, 1)?[0])
}

fn read_u32_le(data: &[u8], pos: &mut usize) -> Result<u32> {
    let b = read_slice(data, pos, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64_le(data: &[u8], pos: &mut usize) -> Result<u64> {
    let b = read_slice(data, pos, 8)?;
    Ok(u64::from_le_bytes(b.try_into().unwrap()))
}

fn read_f64_le(data: &[u8], pos: &mut usize) -> Result<f64> {
    let b = read_slice(data, pos, 8)?;
    Ok(f64::from_le_bytes(b.try_into().unwrap()))
}

fn read_len_bytes<'a>(data: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    let len = read_u32_le(data, pos)? as usize;
    read_slice(data, pos, len)
}
