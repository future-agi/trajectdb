//! Incremental ClickHouse `AggregatingMergeTree` Materialized Views (`CREATE MATERIALIZED VIEW ... TO <target>`).
//!
//! Hardened for production scale & multi-tenancy:
//! - **O(batch) Incremental WAL Persistence (P0 #13):** Appends compact CRC32C-verified
//!   delta frames to `<data_dir>/mv_states/<mv_name>.wal` touching ONLY groups modified
//!   by the current batch (never re-serializing all historical groups per batch!), and
//!   checkpoints atomic `<mv_name>.bin` snapshots every `checkpoint_every` (default 64)
//!   batches or on `flush()`.
//! - **Nested ClickHouse Expression Evaluation (`eval_mv_expr`, P0 #13):** Evaluates
//!   `toInt64(...)`, `toFloat64(...)`, `toUInt64(...)`, `toString(...)`, `coalesce(...)`,
//!   `ifNull(...)`, `if(cond, then, else)`, `toStartOfMinute`/`Hour`/`Day`,
//!   `toStartOfInterval(ts, INTERVAL N UNIT)`, literals, and arithmetic so FutureAGI
//!   `008`/`009`/`010`/`016` rollups evaluate accurately.
//! - **Idempotent Span Tracking & LWW Retract-or-Dedup (P0 #13):** Tracks ingested spans
//!   by `Span::lww_key()` + `lww_version()` so duplicate retries never double-count and
//!   higher-version LWW updates / tombstones cleanly retract prior reversible contributions.
//! - **Multi-Tenant Ownership & Reserved Names (P0 #6):** `owner_role`, `tenant_scope`,
//!   `check_owner_access`, `query_mv_rows_scoped`, `drop_mv_checked`, and reserved-name
//!   protection against shadowing built-in tables.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering as AtomicOrdering};
use std::sync::RwLock;

use crate::codec::json::{self, JsonValue};
use crate::crypto::aead::{is_aead_envelope, KeyRing};
use crate::crypto::blake3;
use crate::crypto::crc32c::crc32c;
use crate::error::{DbError, Result};
use crate::model::eval::EvalScore;
use crate::model::ids::{now_unix_nanos, SpanId, TraceId};
use crate::model::span::{lww_winner_replaces, Span};
use crate::storage::custom_tables::{
    atomic_write_bytes, check_owner_access, is_reserved_table_name, quarantine_corrupt_file,
    remove_file_if_exists, validate_identifier, CustomRow,
};

const MV_STATE_MAGIC: &[u8; 4] = b"TMVS";
const MV_STATE_VERSION_V1: u32 = 1;
const MV_STATE_VERSION_V2: u32 = 2;

const MV_WAL_MAGIC: &[u8; 4] = b"TMVW";
const MV_WAL_VERSION: u32 = 1;
const MV_WAL_HEADER_LEN: usize = 8;

/// Default number of incremental WAL batches between full atomic `.bin` checkpoints (P0 #13).
pub const DEFAULT_MV_CHECKPOINT_EVERY: usize = 64;

/// Maximum per-MV seen-span LWW tracking entries retained in RAM/checkpoint.
const MAX_SEEN_SPANS_PER_MV: usize = 200_000;

/// Exact set cardinality cap before `UniqState` spills over to HyperLogLog (1024 registers).
pub const UNIQ_EXACT_CAP: usize = 4096;
const HLL_P: u32 = 10;
const HLL_M: usize = 1 << HLL_P; // 1024 registers (~1 KiB)

/// Default maximum centroids stored in a `QuantileState` sketch (~4 KiB per group).
pub const DEFAULT_QUANTILE_MAX_CENTROIDS: usize = 256;

const NS_PER_SECOND: u64 = 1_000_000_000;
const NS_PER_MINUTE: u64 = 60_000_000_000;
const NS_PER_HOUR: u64 = 3_600_000_000_000;
const NS_PER_DAY: u64 = 86_400_000_000_000;

/// Source table feeding an incremental Materialized View.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MvSourceTable {
    Spans,
    Scores,
    Custom(String),
}

impl MvSourceTable {
    pub fn as_str(&self) -> &str {
        match self {
            MvSourceTable::Spans => "spans",
            MvSourceTable::Scores => "scores",
            MvSourceTable::Custom(name) => name.as_str(),
        }
    }

    pub fn parse(name: &str) -> Self {
        match name.trim().to_ascii_lowercase().as_str() {
            "spans" => MvSourceTable::Spans,
            "scores" | "eval_scores" => MvSourceTable::Scores,
            _ => MvSourceTable::Custom(name.trim().to_string()),
        }
    }
}

/// Time bucketing granularity matching ClickHouse `toStartOfMinute` / `toStartOfHour` /
/// `toStartOfDay` / `toStartOfInterval`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeBucketGranularity {
    Minute,
    Hour,
    Day,
    IntervalSecs(u64),
}

impl TimeBucketGranularity {
    pub fn as_str(&self) -> String {
        match self {
            TimeBucketGranularity::Minute => "minute".to_string(),
            TimeBucketGranularity::Hour => "hour".to_string(),
            TimeBucketGranularity::Day => "day".to_string(),
            TimeBucketGranularity::IntervalSecs(s) => format!("interval:{s}"),
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        let lower = s.trim().to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("interval:") {
            let secs = rest.parse::<u64>().map_err(|_| {
                DbError::InvalidArgument(format!("invalid interval granularity '{s}'"))
            })?;
            return Ok(TimeBucketGranularity::IntervalSecs(secs.max(1)));
        }
        match lower.as_str() {
            "minute" | "tostartofminute" => Ok(TimeBucketGranularity::Minute),
            "hour" | "tostartofhour" => Ok(TimeBucketGranularity::Hour),
            "day" | "tostartofday" => Ok(TimeBucketGranularity::Day),
            other => Err(DbError::InvalidArgument(format!(
                "unsupported time bucket granularity '{other}'"
            ))),
        }
    }

    pub fn floor_ns(&self, ts_ns: u64) -> u64 {
        let step = match self {
            TimeBucketGranularity::Minute => NS_PER_MINUTE,
            TimeBucketGranularity::Hour => NS_PER_HOUR,
            TimeBucketGranularity::Day => NS_PER_DAY,
            TimeBucketGranularity::IntervalSecs(secs) => (*secs).max(1).saturating_mul(NS_PER_SECOND),
        };
        (ts_ns / step) * step
    }
}

/// `GROUP BY` key expression for a Materialized View.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MvGroupKey {
    /// Direct column name (or ClickHouse expression if it contains `(`).
    Column(String),
    /// Time-bucketed timestamp column (`toStartOfMinute`/`toStartOfHour`/`toStartOfDay`/`toStartOfInterval`).
    TimeBucket {
        column: String,
        granularity: TimeBucketGranularity,
        alias: String,
    },
    /// Explicit arbitrary attribute lookup (e.g. `span.attributes[key]`).
    Attribute { key: String, alias: String },
    /// General ClickHouse expression evaluated per-row via `eval_mv_expr`
    /// (e.g. `toStartOfInterval(start_time, INTERVAL 5 MINUTE)` or `coalesce(model, 'unknown')`).
    Expr { expr: String, alias: String },
}

impl MvGroupKey {
    pub fn output_name(&self) -> &str {
        match self {
            MvGroupKey::Column(c) => c.as_str(),
            MvGroupKey::TimeBucket { alias, .. } => alias.as_str(),
            MvGroupKey::Attribute { alias, .. } => alias.as_str(),
            MvGroupKey::Expr { alias, .. } => alias.as_str(),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        match self {
            MvGroupKey::Column(c) => {
                m.insert("kind".into(), JsonValue::String("column".into()));
                m.insert("column".into(), JsonValue::String(c.clone()));
            }
            MvGroupKey::TimeBucket {
                column,
                granularity,
                alias,
            } => {
                m.insert("kind".into(), JsonValue::String("time_bucket".into()));
                m.insert("column".into(), JsonValue::String(column.clone()));
                m.insert("granularity".into(), JsonValue::String(granularity.as_str()));
                m.insert("alias".into(), JsonValue::String(alias.clone()));
            }
            MvGroupKey::Attribute { key, alias } => {
                m.insert("kind".into(), JsonValue::String("attribute".into()));
                m.insert("key".into(), JsonValue::String(key.clone()));
                m.insert("alias".into(), JsonValue::String(alias.clone()));
            }
            MvGroupKey::Expr { expr, alias } => {
                m.insert("kind".into(), JsonValue::String("expr".into()));
                m.insert("expr".into(), JsonValue::String(expr.clone()));
                m.insert("alias".into(), JsonValue::String(alias.clone()));
            }
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let kind = v.get("kind").and_then(|x| x.as_str()).unwrap_or("column");
        match kind {
            "column" => {
                let c = v
                    .get("column")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| DbError::InvalidArgument("group key missing column".into()))?;
                Ok(MvGroupKey::Column(c.to_string()))
            }
            "time_bucket" => {
                let column = v
                    .get("column")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| {
                        DbError::InvalidArgument("time_bucket key missing column".into())
                    })?
                    .to_string();
                let gran_str = v
                    .get("granularity")
                    .and_then(|x| x.as_str())
                    .unwrap_or("hour");
                let granularity = TimeBucketGranularity::parse(gran_str)?;
                let alias = v
                    .get("alias")
                    .and_then(|x| x.as_str())
                    .unwrap_or(&column)
                    .to_string();
                Ok(MvGroupKey::TimeBucket {
                    column,
                    granularity,
                    alias,
                })
            }
            "attribute" => {
                let key = v
                    .get("key")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| DbError::InvalidArgument("attribute key missing key".into()))?
                    .to_string();
                let alias = v
                    .get("alias")
                    .and_then(|x| x.as_str())
                    .unwrap_or(&key)
                    .to_string();
                Ok(MvGroupKey::Attribute { key, alias })
            }
            "expr" => {
                let expr = v
                    .get("expr")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| DbError::InvalidArgument("expr group key missing expr".into()))?
                    .to_string();
                let alias = v
                    .get("alias")
                    .and_then(|x| x.as_str())
                    .unwrap_or(&expr)
                    .to_string();
                Ok(MvGroupKey::Expr { expr, alias })
            }
            other => Err(DbError::InvalidArgument(format!(
                "unknown MV group key kind '{other}'"
            ))),
        }
    }
}

/// Composable row filter used in MV `WHERE` clauses and `*IfState` combinators.
#[derive(Debug, Clone, PartialEq)]
pub enum MvFilter {
    IsNotNull(String),
    IsNotEmpty(String),
    Equals { field: String, value: String },
    NotEquals { field: String, value: String },
    GreaterThan { field: String, value: f64 },
    GreaterOrEqual { field: String, value: f64 },
    LessThan { field: String, value: f64 },
    LessOrEqual { field: String, value: f64 },
    And(Vec<MvFilter>),
    Or(Vec<MvFilter>),
    Not(Box<MvFilter>),
}

impl MvFilter {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        match self {
            MvFilter::IsNotNull(f) => {
                m.insert("op".into(), JsonValue::String("is_not_null".into()));
                m.insert("field".into(), JsonValue::String(f.clone()));
            }
            MvFilter::IsNotEmpty(f) => {
                m.insert("op".into(), JsonValue::String("is_not_empty".into()));
                m.insert("field".into(), JsonValue::String(f.clone()));
            }
            MvFilter::Equals { field, value } => {
                m.insert("op".into(), JsonValue::String("eq".into()));
                m.insert("field".into(), JsonValue::String(field.clone()));
                m.insert("value".into(), JsonValue::String(value.clone()));
            }
            MvFilter::NotEquals { field, value } => {
                m.insert("op".into(), JsonValue::String("ne".into()));
                m.insert("field".into(), JsonValue::String(field.clone()));
                m.insert("value".into(), JsonValue::String(value.clone()));
            }
            MvFilter::GreaterThan { field, value } => {
                m.insert("op".into(), JsonValue::String("gt".into()));
                m.insert("field".into(), JsonValue::String(field.clone()));
                m.insert("value".into(), JsonValue::Float(*value));
            }
            MvFilter::GreaterOrEqual { field, value } => {
                m.insert("op".into(), JsonValue::String("ge".into()));
                m.insert("field".into(), JsonValue::String(field.clone()));
                m.insert("value".into(), JsonValue::Float(*value));
            }
            MvFilter::LessThan { field, value } => {
                m.insert("op".into(), JsonValue::String("lt".into()));
                m.insert("field".into(), JsonValue::String(field.clone()));
                m.insert("value".into(), JsonValue::Float(*value));
            }
            MvFilter::LessOrEqual { field, value } => {
                m.insert("op".into(), JsonValue::String("le".into()));
                m.insert("field".into(), JsonValue::String(field.clone()));
                m.insert("value".into(), JsonValue::Float(*value));
            }
            MvFilter::And(items) => {
                m.insert("op".into(), JsonValue::String("and".into()));
                m.insert(
                    "items".into(),
                    JsonValue::Array(items.iter().map(|i| i.to_json()).collect()),
                );
            }
            MvFilter::Or(items) => {
                m.insert("op".into(), JsonValue::String("or".into()));
                m.insert(
                    "items".into(),
                    JsonValue::Array(items.iter().map(|i| i.to_json()).collect()),
                );
            }
            MvFilter::Not(inner) => {
                m.insert("op".into(), JsonValue::String("not".into()));
                m.insert("inner".into(), inner.to_json());
            }
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let op = v
            .get("op")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("MV filter missing op".into()))?;
        let req_field = || {
            v.get("field")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::InvalidArgument(format!("MV filter '{op}' missing field")))
                .map(|s| s.to_string())
        };
        match op {
            "is_not_null" => Ok(MvFilter::IsNotNull(req_field()?)),
            "is_not_empty" => Ok(MvFilter::IsNotEmpty(req_field()?)),
            "eq" => Ok(MvFilter::Equals {
                field: req_field()?,
                value: v
                    .get("value")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string(),
            }),
            "ne" => Ok(MvFilter::NotEquals {
                field: req_field()?,
                value: v
                    .get("value")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string(),
            }),
            "gt" => Ok(MvFilter::GreaterThan {
                field: req_field()?,
                value: v.get("value").and_then(|x| x.as_f64()).unwrap_or(0.0),
            }),
            "ge" => Ok(MvFilter::GreaterOrEqual {
                field: req_field()?,
                value: v.get("value").and_then(|x| x.as_f64()).unwrap_or(0.0),
            }),
            "lt" => Ok(MvFilter::LessThan {
                field: req_field()?,
                value: v.get("value").and_then(|x| x.as_f64()).unwrap_or(0.0),
            }),
            "le" => Ok(MvFilter::LessOrEqual {
                field: req_field()?,
                value: v.get("value").and_then(|x| x.as_f64()).unwrap_or(0.0),
            }),
            "and" => {
                let mut items = Vec::new();
                if let Some(arr) = v.get("items").and_then(|x| x.as_array()) {
                    for it in arr {
                        items.push(Self::from_json(it)?);
                    }
                }
                Ok(MvFilter::And(items))
            }
            "or" => {
                let mut items = Vec::new();
                if let Some(arr) = v.get("items").and_then(|x| x.as_array()) {
                    for it in arr {
                        items.push(Self::from_json(it)?);
                    }
                }
                Ok(MvFilter::Or(items))
            }
            "not" => {
                let inner = v
                    .get("inner")
                    .ok_or_else(|| DbError::InvalidArgument("MV 'not' filter missing inner".into()))?;
                Ok(MvFilter::Not(Box::new(Self::from_json(inner)?)))
            }
            other => Err(DbError::InvalidArgument(format!(
                "unknown MV filter op '{other}'"
            ))),
        }
    }

    fn eval(&self, row: &dyn RowAccessor) -> bool {
        match self {
            MvFilter::IsNotNull(f) => eval_mv_expr(f, row)
                .is_some_and(|v| !matches!(v, JsonValue::Null)),
            MvFilter::IsNotEmpty(f) => match eval_mv_expr(f, row) {
                None | Some(JsonValue::Null) => false,
                Some(JsonValue::String(s)) => !s.is_empty(),
                Some(_) => true,
            },
            MvFilter::Equals { field, value } => match eval_mv_expr(field, row) {
                Some(v) => json_scalar_equals(&v, value),
                None => false,
            },
            MvFilter::NotEquals { field, value } => match eval_mv_expr(field, row) {
                Some(v) => !json_scalar_equals(&v, value),
                None => true,
            },
            MvFilter::GreaterThan { field, value } => eval_mv_expr(field, row)
                .and_then(|v| v.as_f64())
                .is_some_and(|n| n > *value),
            MvFilter::GreaterOrEqual { field, value } => eval_mv_expr(field, row)
                .and_then(|v| v.as_f64())
                .is_some_and(|n| n >= *value),
            MvFilter::LessThan { field, value } => eval_mv_expr(field, row)
                .and_then(|v| v.as_f64())
                .is_some_and(|n| n < *value),
            MvFilter::LessOrEqual { field, value } => eval_mv_expr(field, row)
                .and_then(|v| v.as_f64())
                .is_some_and(|n| n <= *value),
            MvFilter::And(items) => items.iter().all(|f| f.eval(row)),
            MvFilter::Or(items) => items.iter().any(|f| f.eval(row)),
            MvFilter::Not(inner) => !inner.eval(row),
        }
    }
}

fn json_scalar_equals(v: &JsonValue, target: &str) -> bool {
    match v {
        JsonValue::String(s) => s == target,
        JsonValue::Bool(b) => {
            (*b && (target.eq_ignore_ascii_case("true") || target == "1"))
                || (!*b && (target.eq_ignore_ascii_case("false") || target == "0"))
        }
        JsonValue::Int(i) => {
            if let Ok(t) = target.parse::<i64>() {
                *i == t
            } else if target.eq_ignore_ascii_case("true") {
                *i != 0
            } else if target.eq_ignore_ascii_case("false") {
                *i == 0
            } else {
                false
            }
        }
        JsonValue::Float(f) => target
            .parse::<f64>()
            .is_ok_and(|t| (*f - t).abs() <= f64::EPSILON),
        JsonValue::Null => target.eq_ignore_ascii_case("null"),
        other => other.to_canonical_string() == target,
    }
}

/// Supported ClickHouse `*State` / `*Merge` aggregate combinators.
#[derive(Debug, Clone, PartialEq)]
pub enum MvAggregateFunc {
    Count,
    Sum,
    Avg,
    Min,
    Max,
    Uniq,
    Quantile(f64),
    Quantiles(Vec<f64>),
    ArgMax { arg_expr: String },
    ArgMin { arg_expr: String },
}

impl MvAggregateFunc {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        match self {
            MvAggregateFunc::Count => {
                m.insert("kind".into(), JsonValue::String("count".into()));
            }
            MvAggregateFunc::Sum => {
                m.insert("kind".into(), JsonValue::String("sum".into()));
            }
            MvAggregateFunc::Avg => {
                m.insert("kind".into(), JsonValue::String("avg".into()));
            }
            MvAggregateFunc::Min => {
                m.insert("kind".into(), JsonValue::String("min".into()));
            }
            MvAggregateFunc::Max => {
                m.insert("kind".into(), JsonValue::String("max".into()));
            }
            MvAggregateFunc::Uniq => {
                m.insert("kind".into(), JsonValue::String("uniq".into()));
            }
            MvAggregateFunc::Quantile(p) => {
                m.insert("kind".into(), JsonValue::String("quantile".into()));
                m.insert("quantile".into(), JsonValue::Float(*p));
            }
            MvAggregateFunc::Quantiles(ps) => {
                m.insert("kind".into(), JsonValue::String("quantiles".into()));
                m.insert(
                    "quantiles".into(),
                    JsonValue::Array(ps.iter().map(|p| JsonValue::Float(*p)).collect()),
                );
            }
            MvAggregateFunc::ArgMax { arg_expr } => {
                m.insert("kind".into(), JsonValue::String("arg_max".into()));
                m.insert("arg_expr".into(), JsonValue::String(arg_expr.clone()));
            }
            MvAggregateFunc::ArgMin { arg_expr } => {
                m.insert("kind".into(), JsonValue::String("arg_min".into()));
                m.insert("arg_expr".into(), JsonValue::String(arg_expr.clone()));
            }
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let kind = v
            .get("kind")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("aggregate func missing kind".into()))?;
        match kind {
            "count" => Ok(MvAggregateFunc::Count),
            "sum" => Ok(MvAggregateFunc::Sum),
            "avg" => Ok(MvAggregateFunc::Avg),
            "min" => Ok(MvAggregateFunc::Min),
            "max" => Ok(MvAggregateFunc::Max),
            "uniq" => Ok(MvAggregateFunc::Uniq),
            "quantile" => Ok(MvAggregateFunc::Quantile(
                v.get("quantile")
                    .and_then(|x| x.as_f64())
                    .unwrap_or(0.5)
                    .clamp(0.0, 1.0),
            )),
            "quantiles" => {
                let ps = v
                    .get("quantiles")
                    .and_then(|x| x.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_f64())
                            .map(|p| p.clamp(0.0, 1.0))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_else(|| vec![0.5, 0.95, 0.99]);
                Ok(MvAggregateFunc::Quantiles(ps))
            }
            "arg_max" => {
                let arg_expr = v
                    .get("arg_expr")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| DbError::InvalidArgument("arg_max missing arg_expr".into()))?
                    .to_string();
                Ok(MvAggregateFunc::ArgMax { arg_expr })
            }
            "arg_min" => {
                let arg_expr = v
                    .get("arg_expr")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| DbError::InvalidArgument("arg_min missing arg_expr".into()))?
                    .to_string();
                Ok(MvAggregateFunc::ArgMin { arg_expr })
            }
            other => Err(DbError::InvalidArgument(format!(
                "unknown MV aggregate func '{other}'"
            ))),
        }
    }

    pub fn initial_state(&self) -> AggregateState {
        match self {
            MvAggregateFunc::Count => AggregateState::Count(CountState::default()),
            MvAggregateFunc::Sum => AggregateState::Sum(SumState::default()),
            MvAggregateFunc::Avg => AggregateState::Avg(AvgState::default()),
            MvAggregateFunc::Min => AggregateState::Min(MinState::default()),
            MvAggregateFunc::Max => AggregateState::Max(MaxState::default()),
            MvAggregateFunc::Uniq => AggregateState::Uniq(UniqState::new()),
            MvAggregateFunc::Quantile(p) => {
                AggregateState::Quantile(QuantileState::new(vec![*p]))
            }
            MvAggregateFunc::Quantiles(ps) => {
                AggregateState::Quantile(QuantileState::new(ps.clone()))
            }
            MvAggregateFunc::ArgMax { .. } => AggregateState::ArgMax(ArgMaxState::default()),
            MvAggregateFunc::ArgMin { .. } => AggregateState::ArgMin(ArgMinState::default()),
        }
    }
}

/// Specification of one aggregated column in a [`MaterializedViewDef`].
#[derive(Debug, Clone, PartialEq)]
pub struct MvAggregateSpec {
    pub alias: String,
    pub func: MvAggregateFunc,
    /// Input column OR ClickHouse nested expression (e.g. `toInt64(total_tokens)`,
    /// `coalesce(cost, 0)`, `if(status = 'ERROR', 1, 0)`); empty or `"*"` for `count()`.
    pub expr: String,
    /// Optional predicate for ClickHouse `*IfState` combinators (e.g. `countIfState(status = 'ERROR')`).
    pub condition: Option<MvFilter>,
}

impl MvAggregateSpec {
    pub fn new(
        alias: impl Into<String>,
        func: MvAggregateFunc,
        expr: impl Into<String>,
    ) -> Self {
        Self {
            alias: alias.into(),
            func,
            expr: expr.into(),
            condition: None,
        }
    }

    pub fn with_condition(mut self, condition: MvFilter) -> Self {
        self.condition = Some(condition);
        self
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("alias".into(), JsonValue::String(self.alias.clone()));
        m.insert("func".into(), self.func.to_json());
        m.insert("expr".into(), JsonValue::String(self.expr.clone()));
        if let Some(ref cond) = self.condition {
            m.insert("condition".into(), cond.to_json());
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let alias = v
            .get("alias")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("aggregate spec missing alias".into()))?
            .to_string();
        let func = MvAggregateFunc::from_json(
            v.get("func")
                .ok_or_else(|| DbError::InvalidArgument("aggregate spec missing func".into()))?,
        )?;
        let expr = v
            .get("expr")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let condition = match v.get("condition") {
            Some(c) if !matches!(c, JsonValue::Null) => Some(MvFilter::from_json(c)?),
            _ => None,
        };
        Ok(Self {
            alias,
            func,
            expr,
            condition,
        })
    }
}

/// Complete definition of an incremental `AggregatingMergeTree` Materialized View.
#[derive(Debug, Clone, PartialEq)]
pub struct MaterializedViewDef {
    pub name: String,
    pub source_table: MvSourceTable,
    pub target_table: Option<String>,
    pub group_by_keys: Vec<MvGroupKey>,
    pub where_filter: Option<MvFilter>,
    pub aggregates: Vec<MvAggregateSpec>,
    pub created_ns: u64,
    /// Owning RBAC role (`None` for admin/unscoped MVs).
    pub owner_role: Option<String>,
    /// Optional tenant/project scope bound at creation time.
    pub tenant_scope: Option<String>,
    /// Creator's resolved RLS equality predicates `(column_lower, value)` enforced on live ingest.
    pub rls_filters: Vec<(String, String)>,
}

impl MaterializedViewDef {
    pub fn new(
        name: impl Into<String>,
        source_table: MvSourceTable,
        target_table: Option<String>,
        group_by_keys: Vec<MvGroupKey>,
        where_filter: Option<MvFilter>,
        aggregates: Vec<MvAggregateSpec>,
    ) -> Self {
        Self {
            name: name.into(),
            source_table,
            target_table,
            group_by_keys,
            where_filter,
            aggregates,
            created_ns: now_unix_nanos(),
            owner_role: None,
            tenant_scope: None,
            rls_filters: Vec::new(),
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

    pub fn with_rls_filters(mut self, rls_filters: Vec<(String, String)>) -> Self {
        self.rls_filters = rls_filters;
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

    /// Enforce MV `tenant_scope` and `rls_filters` on an incoming [`Span`] before live
    /// incremental capture (prevents real-time cross-tenant MV exfiltration, P0-1).
    pub fn span_matches_live_scope(&self, span: &Span) -> bool {
        if self.tenant_scope.is_none() && self.rls_filters.is_empty() {
            return true;
        }
        if let Some(ref expected_tenant) = self.tenant_scope {
            let matched_tenant = span_attr_ci_matches_any(
                span,
                &[
                    "project_id",
                    "project.id",
                    "fi.project_id",
                    "tenant_id",
                    "tenant.id",
                    "org_id",
                    "org.id",
                    "workspace_id",
                    "workspace.id",
                ],
                expected_tenant,
            );
            if !matched_tenant {
                return false;
            }
        }
        for (col, expected) in &self.rls_filters {
            if !span_matches_rls_predicate(span, col, expected) {
                return false;
            }
        }
        true
    }

    /// Enforce MV `tenant_scope` and `rls_filters` on an incoming [`EvalScore`] before live
    /// incremental capture (P0-1).
    pub fn score_matches_live_scope(&self, score: &EvalScore) -> bool {
        if self.tenant_scope.is_none() && self.rls_filters.is_empty() {
            return true;
        }
        let meta = score.parse_rationale_metadata();
        if let Some(ref expected_tenant) = self.tenant_scope {
            let matched_tenant = meta.as_ref().is_some_and(|m| {
                json_map_ci_matches_any(
                    m,
                    &[
                        "project_id",
                        "project.id",
                        "fi.project_id",
                        "tenant_id",
                        "tenant.id",
                        "org_id",
                        "org.id",
                        "workspace_id",
                        "workspace.id",
                    ],
                    expected_tenant,
                )
            });
            if !matched_tenant {
                return false;
            }
        }
        for (col, expected) in &self.rls_filters {
            if !score_matches_rls_predicate(score, meta.as_ref(), col, expected) {
                return false;
            }
        }
        true
    }

    /// Enforce MV `tenant_scope` and `rls_filters` on an incoming [`CustomRow`] before live
    /// incremental capture (P0-1).
    pub fn custom_row_matches_live_scope(&self, row: &CustomRow) -> bool {
        if self.tenant_scope.is_none() && self.rls_filters.is_empty() {
            return true;
        }
        const TENANT_COLS: &[&str] = &[
            "project_id",
            "project.id",
            "fi.project_id",
            "tenant_id",
            "tenant.id",
            "org_id",
            "org.id",
            "workspace_id",
            "workspace.id",
        ];
        if let Some(ref expected_tenant) = self.tenant_scope {
            let has_tenant_col = row
                .keys()
                .any(|k| TENANT_COLS.iter().any(|tc| k.eq_ignore_ascii_case(tc)));
            if has_tenant_col || self.rls_filters.is_empty() {
                let matched_tenant = json_map_ci_matches_any(row, TENANT_COLS, expected_tenant);
                if !matched_tenant {
                    return false;
                }
            }
        }
        for (col, expected) in &self.rls_filters {
            if !json_map_ci_matches_any(row, &[col.trim()], expected) {
                return false;
            }
        }
        true
    }

    /// FutureAGI `008_per_session_rollup.sql` preset (`spans_per_session_mv` -> `spans_per_session`).
    pub fn futureagi_per_session_rollup() -> Self {
        Self::new(
            "spans_per_session_mv",
            MvSourceTable::Spans,
            Some("spans_per_session".into()),
            vec![
                MvGroupKey::Column("project_id".into()),
                MvGroupKey::Column("trace_session_id".into()),
                MvGroupKey::TimeBucket {
                    column: "start_time".into(),
                    granularity: TimeBucketGranularity::Hour,
                    alias: "hour_first_seen".into(),
                },
            ],
            Some(MvFilter::IsNotEmpty("trace_session_id".into())),
            vec![
                MvAggregateSpec::new("span_count", MvAggregateFunc::Count, ""),
                MvAggregateSpec::new(
                    "total_tokens_sum",
                    MvAggregateFunc::Sum,
                    "toInt64(total_tokens)",
                ),
                MvAggregateSpec::new(
                    "prompt_tokens_sum",
                    MvAggregateFunc::Sum,
                    "toInt64(prompt_tokens)",
                ),
                MvAggregateSpec::new(
                    "completion_tokens_sum",
                    MvAggregateFunc::Sum,
                    "toInt64(completion_tokens)",
                ),
                MvAggregateSpec::new("cost_sum", MvAggregateFunc::Sum, "cost"),
                MvAggregateSpec::new(
                    "latency_q",
                    MvAggregateFunc::Quantiles(vec![0.5, 0.95, 0.99]),
                    "latency_ms",
                ),
                MvAggregateSpec::new("first_seen", MvAggregateFunc::Min, "start_time"),
                MvAggregateSpec::new("last_seen", MvAggregateFunc::Max, "end_time"),
                MvAggregateSpec::new("error_count", MvAggregateFunc::Count, "").with_condition(
                    MvFilter::Equals {
                        field: "status".into(),
                        value: "ERROR".into(),
                    },
                ),
            ],
        )
    }

    /// FutureAGI `009_per_eval_rollup.sql` preset over native TrajectDB `scores`
    /// (`eval_per_config_mv` -> `eval_per_config`).
    pub fn futureagi_per_eval_rollup() -> Self {
        Self::new(
            "eval_per_config_mv",
            MvSourceTable::Scores,
            Some("eval_per_config".into()),
            vec![
                MvGroupKey::TimeBucket {
                    column: "created_at".into(),
                    granularity: TimeBucketGranularity::Hour,
                    alias: "hour".into(),
                },
                MvGroupKey::Column("custom_eval_config_id".into()),
            ],
            Some(MvFilter::IsNotEmpty("custom_eval_config_id".into())),
            vec![
                MvAggregateSpec::new("n", MvAggregateFunc::Count, ""),
                MvAggregateSpec::new("passes", MvAggregateFunc::Sum, "toUInt64(1)").with_condition(
                    MvFilter::Equals {
                        field: "output_bool".into(),
                        value: "1".into(),
                    },
                ),
                MvAggregateSpec::new("fails", MvAggregateFunc::Sum, "toUInt64(1)").with_condition(
                    MvFilter::Equals {
                        field: "output_bool".into(),
                        value: "0".into(),
                    },
                ),
                MvAggregateSpec::new("errors", MvAggregateFunc::Count, "").with_condition(
                    MvFilter::Equals {
                        field: "error".into(),
                        value: "1".into(),
                    },
                ),
                MvAggregateSpec::new(
                    "score_q",
                    MvAggregateFunc::Quantiles(vec![0.5, 0.95, 0.99]),
                    "output_float",
                ),
            ],
        )
    }

    /// FutureAGI `009_per_eval_rollup.sql` preset over the `tracer_eval_logger`
    /// custom table (`eval_per_config_logger_mv` -> `eval_per_config_logger`).
    pub fn futureagi_per_eval_logger_rollup() -> Self {
        Self::new(
            "eval_per_config_logger_mv",
            MvSourceTable::Custom("tracer_eval_logger".into()),
            Some("eval_per_config_logger".into()),
            vec![
                MvGroupKey::TimeBucket {
                    column: "created_at".into(),
                    granularity: TimeBucketGranularity::Hour,
                    alias: "hour".into(),
                },
                MvGroupKey::Column("custom_eval_config_id".into()),
            ],
            Some(MvFilter::And(vec![
                MvFilter::Equals {
                    field: "is_deleted".into(),
                    value: "0".into(),
                },
                MvFilter::IsNotEmpty("custom_eval_config_id".into()),
            ])),
            vec![
                MvAggregateSpec::new("n", MvAggregateFunc::Count, ""),
                MvAggregateSpec::new("passes", MvAggregateFunc::Sum, "toUInt64(1)").with_condition(
                    MvFilter::Equals {
                        field: "output_bool".into(),
                        value: "1".into(),
                    },
                ),
                MvAggregateSpec::new("fails", MvAggregateFunc::Sum, "toUInt64(1)").with_condition(
                    MvFilter::Equals {
                        field: "output_bool".into(),
                        value: "0".into(),
                    },
                ),
                MvAggregateSpec::new("errors", MvAggregateFunc::Count, "").with_condition(
                    MvFilter::Equals {
                        field: "error".into(),
                        value: "1".into(),
                    },
                ),
                MvAggregateSpec::new(
                    "score_q",
                    MvAggregateFunc::Quantiles(vec![0.5, 0.95, 0.99]),
                    "output_float",
                ),
            ],
        )
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert(
            "source_table".into(),
            JsonValue::String(self.source_table.as_str().to_string()),
        );
        if let Some(ref t) = self.target_table {
            m.insert("target_table".into(), JsonValue::String(t.clone()));
        }
        m.insert(
            "group_by_keys".into(),
            JsonValue::Array(self.group_by_keys.iter().map(|k| k.to_json()).collect()),
        );
        if let Some(ref wf) = self.where_filter {
            m.insert("where_filter".into(), wf.to_json());
        }
        m.insert(
            "aggregates".into(),
            JsonValue::Array(self.aggregates.iter().map(|a| a.to_json()).collect()),
        );
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        if let Some(ref owner) = self.owner_role {
            m.insert("owner_role".into(), JsonValue::String(owner.clone()));
        }
        if let Some(ref tenant) = self.tenant_scope {
            m.insert("tenant_scope".into(), JsonValue::String(tenant.clone()));
        }
        if !self.rls_filters.is_empty() {
            m.insert(
                "rls_filters".into(),
                JsonValue::Array(
                    self.rls_filters
                        .iter()
                        .map(|(col, val)| {
                            JsonValue::Array(vec![
                                JsonValue::String(col.clone()),
                                JsonValue::String(val.clone()),
                            ])
                        })
                        .collect(),
                ),
            );
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let name = v
            .get("name")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("MV def missing name".into()))?
            .to_string();
        let source_table = MvSourceTable::parse(
            v.get("source_table")
                .and_then(|x| x.as_str())
                .unwrap_or("spans"),
        );
        let target_table = v
            .get("target_table")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        let mut group_by_keys = Vec::new();
        if let Some(arr) = v.get("group_by_keys").and_then(|x| x.as_array()) {
            for item in arr {
                group_by_keys.push(MvGroupKey::from_json(item)?);
            }
        }
        let where_filter = match v.get("where_filter") {
            Some(wf) if !matches!(wf, JsonValue::Null) => Some(MvFilter::from_json(wf)?),
            _ => None,
        };
        let mut aggregates = Vec::new();
        if let Some(arr) = v.get("aggregates").and_then(|x| x.as_array()) {
            for item in arr {
                aggregates.push(MvAggregateSpec::from_json(item)?);
            }
        }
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
        let mut rls_filters = Vec::new();
        if let Some(arr) = v.get("rls_filters").and_then(|x| x.as_array()) {
            for pair in arr {
                if let Some(items) = pair.as_array()
                    && items.len() == 2
                    && let (Some(c), Some(val)) = (items[0].as_str(), items[1].as_str())
                {
                    rls_filters.push((c.to_string(), val.to_string()));
                }
            }
        }
        Ok(Self {
            name,
            source_table,
            target_table,
            group_by_keys,
            where_filter,
            aggregates,
            created_ns,
            owner_role,
            tenant_scope,
            rls_filters,
        })
    }
}

/// Ordered scalar used by `MinState`, `MaxState`, `ArgMaxState`, and `ArgMinState`.
#[derive(Debug, Clone, PartialEq)]
pub enum AggregateScalar {
    Int(i64),
    Float(f64),
    String(String),
}

impl AggregateScalar {
    pub fn from_json(v: &JsonValue) -> Option<Self> {
        match v {
            JsonValue::Null => None,
            JsonValue::Int(i) => Some(AggregateScalar::Int(*i)),
            JsonValue::Float(f) if f.is_finite() => Some(AggregateScalar::Float(*f)),
            JsonValue::Bool(b) => Some(AggregateScalar::Int(if *b { 1 } else { 0 })),
            JsonValue::String(s) => Some(AggregateScalar::String(s.clone())),
            other => Some(AggregateScalar::String(other.to_canonical_string())),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        match self {
            AggregateScalar::Int(i) => JsonValue::Int(*i),
            AggregateScalar::Float(f) => JsonValue::Float(*f),
            AggregateScalar::String(s) => JsonValue::String(s.clone()),
        }
    }

    fn to_tagged_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        match self {
            AggregateScalar::Int(i) => {
                m.insert("t".into(), JsonValue::String("i".into()));
                m.insert("v".into(), JsonValue::Int(*i));
            }
            AggregateScalar::Float(f) => {
                m.insert("t".into(), JsonValue::String("f".into()));
                m.insert("v".into(), JsonValue::Float(*f));
            }
            AggregateScalar::String(s) => {
                m.insert("t".into(), JsonValue::String("s".into()));
                m.insert("v".into(), JsonValue::String(s.clone()));
            }
        }
        JsonValue::Object(m)
    }

    fn from_tagged_json(v: &JsonValue) -> Option<Self> {
        let t = v.get("t")?.as_str()?;
        let val = v.get("v")?;
        match t {
            "i" => val.as_i64().map(AggregateScalar::Int),
            "f" => val
                .as_f64()
                .filter(|f| f.is_finite())
                .map(AggregateScalar::Float),
            "s" => val.as_str().map(|s| AggregateScalar::String(s.to_string())),
            _ => None,
        }
    }

    pub fn cmp_scalar(&self, other: &Self) -> Ordering {
        match (self, other) {
            (AggregateScalar::Int(a), AggregateScalar::Int(b)) => a.cmp(b),
            (AggregateScalar::Float(a), AggregateScalar::Float(b)) => {
                a.partial_cmp(b).unwrap_or(Ordering::Equal)
            }
            (AggregateScalar::Int(a), AggregateScalar::Float(b)) => {
                (*a as f64).partial_cmp(b).unwrap_or(Ordering::Equal)
            }
            (AggregateScalar::Float(a), AggregateScalar::Int(b)) => {
                a.partial_cmp(&(*b as f64)).unwrap_or(Ordering::Equal)
            }
            (AggregateScalar::String(a), AggregateScalar::String(b)) => a.cmp(b),
            (a, b) => a
                .to_json()
                .to_canonical_string()
                .cmp(&b.to_json().to_canonical_string()),
        }
    }
}

/// `countState` -> `countMerge`
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CountState {
    pub count: u64,
}

impl CountState {
    pub fn add(&mut self, n: u64) {
        self.count = self.count.saturating_add(n);
    }

    pub fn sub(&mut self, n: u64) {
        self.count = self.count.saturating_sub(n);
    }

    pub fn merge(&mut self, other: &Self) {
        self.count = self.count.saturating_add(other.count);
    }

    pub fn finalize(&self) -> u64 {
        self.count
    }
}

/// `sumState` -> `sumMerge`
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SumState {
    pub sum: f64,
    pub count: u64,
}

impl SumState {
    pub fn add(&mut self, value: f64) {
        if value.is_finite() {
            self.sum += value;
            self.count = self.count.saturating_add(1);
        }
    }

    pub fn retract(&mut self, value: f64) {
        if value.is_finite() && self.count > 0 {
            self.sum -= value;
            self.count = self.count.saturating_sub(1);
            if self.count == 0 {
                self.sum = 0.0;
            }
        }
    }

    pub fn merge(&mut self, other: &Self) {
        self.sum += other.sum;
        self.count = self.count.saturating_add(other.count);
    }

    pub fn finalize(&self) -> f64 {
        self.sum
    }
}

/// `avgState` -> `avgMerge`
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AvgState {
    pub sum: f64,
    pub count: u64,
}

impl AvgState {
    pub fn add(&mut self, value: f64) {
        if value.is_finite() {
            self.sum += value;
            self.count = self.count.saturating_add(1);
        }
    }

    pub fn retract(&mut self, value: f64) {
        if value.is_finite() && self.count > 0 {
            self.sum -= value;
            self.count = self.count.saturating_sub(1);
            if self.count == 0 {
                self.sum = 0.0;
            }
        }
    }

    pub fn merge(&mut self, other: &Self) {
        self.sum += other.sum;
        self.count = self.count.saturating_add(other.count);
    }

    pub fn finalize(&self) -> Option<f64> {
        if self.count == 0 {
            None
        } else {
            Some(self.sum / self.count as f64)
        }
    }
}

/// `minState` -> `minMerge`
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MinState {
    pub min: Option<AggregateScalar>,
}

impl MinState {
    pub fn add(&mut self, val: AggregateScalar) {
        match &self.min {
            None => self.min = Some(val),
            Some(cur) if val.cmp_scalar(cur) == Ordering::Less => self.min = Some(val),
            Some(_) => {}
        }
    }

    pub fn merge(&mut self, other: &Self) {
        if let Some(ref v) = other.min {
            self.add(v.clone());
        }
    }

    pub fn finalize(&self) -> Option<&AggregateScalar> {
        self.min.as_ref()
    }
}

/// `maxState` -> `maxMerge`
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MaxState {
    pub max: Option<AggregateScalar>,
}

impl MaxState {
    pub fn add(&mut self, val: AggregateScalar) {
        match &self.max {
            None => self.max = Some(val),
            Some(cur) if val.cmp_scalar(cur) == Ordering::Greater => self.max = Some(val),
            Some(_) => {}
        }
    }

    pub fn merge(&mut self, other: &Self) {
        if let Some(ref v) = other.max {
            self.add(v.clone());
        }
    }

    pub fn finalize(&self) -> Option<&AggregateScalar> {
        self.max.as_ref()
    }
}

/// `uniqState` / `uniqExactState` -> `uniqMerge`:
/// Exact `BTreeSet<String>` up to `exact_cap` (default 4096), seamlessly spilling
/// over into a 1024-register HyperLogLog++ sketch for strictly bounded memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UniqState {
    exact_cap: usize,
    mode: UniqMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum UniqMode {
    Exact(BTreeSet<String>),
    Hll(Vec<u8>), // length = HLL_M (1024)
}

impl Default for UniqState {
    fn default() -> Self {
        Self::new()
    }
}

impl UniqState {
    pub fn new() -> Self {
        Self::with_exact_cap(UNIQ_EXACT_CAP)
    }

    pub fn with_exact_cap(exact_cap: usize) -> Self {
        Self {
            exact_cap: exact_cap.max(1),
            mode: UniqMode::Exact(BTreeSet::new()),
        }
    }

    pub fn is_hll(&self) -> bool {
        matches!(self.mode, UniqMode::Hll(_))
    }

    pub fn add(&mut self, item: &str) {
        match &mut self.mode {
            UniqMode::Exact(set) => {
                if set.contains(item) {
                    return;
                }
                if set.len() < self.exact_cap {
                    set.insert(item.to_string());
                } else {
                    let mut regs = vec![0u8; HLL_M];
                    for existing in set.iter() {
                        hll_insert(&mut regs, existing);
                    }
                    hll_insert(&mut regs, item);
                    self.mode = UniqMode::Hll(regs);
                }
            }
            UniqMode::Hll(regs) => {
                hll_insert(regs, item);
            }
        }
    }

    pub fn merge(&mut self, other: &Self) {
        let cap = self.exact_cap.min(other.exact_cap);
        self.exact_cap = cap;
        match (&mut self.mode, &other.mode) {
            (UniqMode::Exact(a), UniqMode::Exact(b)) => {
                for item in b {
                    a.insert(item.clone());
                }
                if a.len() > cap {
                    let mut regs = vec![0u8; HLL_M];
                    for item in a.iter() {
                        hll_insert(&mut regs, item);
                    }
                    self.mode = UniqMode::Hll(regs);
                }
            }
            (UniqMode::Hll(a), UniqMode::Hll(b)) => {
                for (ra, rb) in a.iter_mut().zip(b.iter()) {
                    if *rb > *ra {
                        *ra = *rb;
                    }
                }
            }
            (UniqMode::Hll(a), UniqMode::Exact(b)) => {
                for item in b {
                    hll_insert(a, item);
                }
            }
            (UniqMode::Exact(a), UniqMode::Hll(b)) => {
                let mut regs = b.clone();
                for item in a.iter() {
                    hll_insert(&mut regs, item);
                }
                self.mode = UniqMode::Hll(regs);
            }
        }
    }

    pub fn finalize(&self) -> u64 {
        match &self.mode {
            UniqMode::Exact(set) => set.len() as u64,
            UniqMode::Hll(regs) => hll_estimate(regs),
        }
    }
}

fn hll_insert(regs: &mut [u8], item: &str) {
    let digest = blake3::hash(item.as_bytes());
    let h = u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    let idx = (h >> (64 - HLL_P)) as usize;
    let remaining = (h << HLL_P) | (1u64 << (HLL_P - 1));
    let rho = (remaining.leading_zeros() as u8).saturating_add(1);
    if rho > regs[idx] {
        regs[idx] = rho;
    }
}

fn hll_estimate(regs: &[u8]) -> u64 {
    let m = HLL_M as f64;
    let alpha = 0.7213 / (1.0 + 1.079 / m);
    let mut inv_sum = 0.0f64;
    let mut zeros = 0usize;
    for &r in regs {
        if r == 0 {
            zeros += 1;
        }
        inv_sum += 2.0f64.powi(-(r as i32));
    }
    let raw = alpha * m * m / inv_sum;
    let est = if raw <= 2.5 * m && zeros > 0 {
        m * (m / zeros as f64).ln()
    } else {
        raw
    };
    est.round().max(0.0) as u64
}

/// `quantileState(p)` / `quantilesTDigestState(...)` -> `quantileMerge` / `quantilesTDigestMerge`.
#[derive(Debug, Clone, PartialEq)]
pub struct QuantileState {
    pub quantiles: Vec<f64>,
    pub centroids: Vec<(f64, u64)>,
    pub total_count: u64,
    pub min: Option<f64>,
    pub max: Option<f64>,
    pub max_centroids: usize,
}

impl QuantileState {
    pub fn new(quantiles: Vec<f64>) -> Self {
        Self::with_capacity(quantiles, DEFAULT_QUANTILE_MAX_CENTROIDS)
    }

    pub fn with_capacity(quantiles: Vec<f64>, max_centroids: usize) -> Self {
        Self {
            quantiles,
            centroids: Vec::new(),
            total_count: 0,
            min: None,
            max: None,
            max_centroids: max_centroids.max(16),
        }
    }

    pub fn add(&mut self, value: f64) {
        if !value.is_finite() {
            return;
        }
        self.min = Some(match self.min {
            Some(m) => m.min(value),
            None => value,
        });
        self.max = Some(match self.max {
            Some(m) => m.max(value),
            None => value,
        });
        self.total_count = self.total_count.saturating_add(1);
        self.centroids.push((value, 1));
        if self.centroids.len() > self.max_centroids * 2 {
            self.compress();
        }
    }

    pub fn merge(&mut self, other: &Self) {
        if other.total_count == 0 {
            return;
        }
        if let Some(om) = other.min {
            self.min = Some(match self.min {
                Some(m) => m.min(om),
                None => om,
            });
        }
        if let Some(om) = other.max {
            self.max = Some(match self.max {
                Some(m) => m.max(om),
                None => om,
            });
        }
        self.total_count = self.total_count.saturating_add(other.total_count);
        self.centroids.extend_from_slice(&other.centroids);
        if self.centroids.len() > self.max_centroids {
            self.compress();
        }
    }

    pub fn compress(&mut self) {
        if self.centroids.len() <= self.max_centroids {
            self.centroids
                .sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(Ordering::Equal));
            return;
        }
        self.centroids
            .sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(Ordering::Equal));
        let total = self.total_count as f64;
        let compression = self.max_centroids as f64;
        let mut compressed: Vec<(f64, u64)> = Vec::with_capacity(self.max_centroids);
        let mut weight_so_far = 0.0f64;

        for &(mean, weight) in &self.centroids {
            let cur_len = compressed.len();
            if let Some(last) = compressed.last_mut() {
                let q = (weight_so_far + (last.1 as f64) * 0.5) / total;
                let limit = (4.0 * total * q * (1.0 - q) / compression).max(1.0);
                if (last.1 + weight) as f64 <= limit && cur_len < self.max_centroids {
                    let new_w = last.1 + weight;
                    last.0 = (last.0 * last.1 as f64 + mean * weight as f64) / new_w as f64;
                    last.1 = new_w;
                    weight_so_far += weight as f64;
                    continue;
                }
            }
            compressed.push((mean, weight));
            weight_so_far += weight as f64;
        }

        while compressed.len() > self.max_centroids {
            let mut next = Vec::with_capacity(compressed.len().div_ceil(2));
            let mut i = 0;
            while i < compressed.len() {
                if i + 1 < compressed.len() && i > 0 && i + 2 < compressed.len() {
                    let (m1, w1) = compressed[i];
                    let (m2, w2) = compressed[i + 1];
                    let w = w1 + w2;
                    next.push(((m1 * w1 as f64 + m2 * w2 as f64) / w as f64, w));
                    i += 2;
                } else {
                    next.push(compressed[i]);
                    i += 1;
                }
            }
            if next.len() == compressed.len() {
                break;
            }
            compressed = next;
        }
        self.centroids = compressed;
    }

    pub fn quantile(&self, q: f64) -> Option<f64> {
        if self.total_count == 0 || self.centroids.is_empty() {
            return None;
        }
        let q = q.clamp(0.0, 1.0);
        let mut sorted = self.centroids.clone();
        sorted.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(Ordering::Equal));

        if sorted.len() == 1 {
            return Some(sorted[0].0);
        }
        if q == 0.0 {
            return self.min.or(Some(sorted[0].0));
        }
        if q == 1.0 {
            return self.max.or_else(|| sorted.last().map(|c| c.0));
        }

        if sorted.len() as u64 == self.total_count {
            let pos = q * (sorted.len() - 1) as f64;
            let lo = pos.floor() as usize;
            let hi = pos.ceil() as usize;
            let frac = pos - lo as f64;
            return Some(sorted[lo].0 * (1.0 - frac) + sorted[hi].0 * frac);
        }

        let target = q * self.total_count as f64;
        let mut cum = 0.0f64;
        let mut prev_mean = self.min.unwrap_or(sorted[0].0);
        let mut prev_mid = 0.0f64;

        for (mean, weight) in &sorted {
            let w = *weight as f64;
            let mid = cum + w * 0.5;
            if target <= mid {
                if (mid - prev_mid).abs() <= f64::EPSILON {
                    return Some(*mean);
                }
                let t = ((target - prev_mid) / (mid - prev_mid)).clamp(0.0, 1.0);
                return Some(prev_mean + t * (*mean - prev_mean));
            }
            prev_mean = *mean;
            prev_mid = mid;
            cum += w;
        }
        self.max.or_else(|| sorted.last().map(|c| c.0))
    }

    pub fn finalize_json(&self) -> JsonValue {
        if self.quantiles.len() == 1 {
            match self.quantile(self.quantiles[0]) {
                Some(v) => JsonValue::Float(v),
                None => JsonValue::Null,
            }
        } else {
            JsonValue::Array(
                self.quantiles
                    .iter()
                    .map(|&p| match self.quantile(p) {
                        Some(v) => JsonValue::Float(v),
                        None => JsonValue::Null,
                    })
                    .collect(),
            )
        }
    }
}

/// `argMaxState(val, arg)` -> `argMaxMerge`
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ArgMaxState {
    pub best_val: Option<AggregateScalar>,
    pub best_arg: Option<AggregateScalar>,
}

impl ArgMaxState {
    pub fn add(&mut self, val: AggregateScalar, arg: AggregateScalar) {
        let replace = match &self.best_arg {
            None => true,
            Some(cur) => arg.cmp_scalar(cur) == Ordering::Greater,
        };
        if replace {
            self.best_val = Some(val);
            self.best_arg = Some(arg);
        }
    }

    pub fn merge(&mut self, other: &Self) {
        if let (Some(v), Some(a)) = (&other.best_val, &other.best_arg) {
            self.add(v.clone(), a.clone());
        }
    }

    pub fn finalize(&self) -> Option<&AggregateScalar> {
        self.best_val.as_ref()
    }
}

/// `argMinState(val, arg)` -> `argMinMerge`
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ArgMinState {
    pub best_val: Option<AggregateScalar>,
    pub best_arg: Option<AggregateScalar>,
}

impl ArgMinState {
    pub fn add(&mut self, val: AggregateScalar, arg: AggregateScalar) {
        let replace = match &self.best_arg {
            None => true,
            Some(cur) => arg.cmp_scalar(cur) == Ordering::Less,
        };
        if replace {
            self.best_val = Some(val);
            self.best_arg = Some(arg);
        }
    }

    pub fn merge(&mut self, other: &Self) {
        if let (Some(v), Some(a)) = (&other.best_val, &other.best_arg) {
            self.add(v.clone(), a.clone());
        }
    }

    pub fn finalize(&self) -> Option<&AggregateScalar> {
        self.best_val.as_ref()
    }
}

/// Unified mergeable aggregate state stored per `(mv, group_key, aggregate_alias)`.
#[derive(Debug, Clone, PartialEq)]
pub enum AggregateState {
    Count(CountState),
    Sum(SumState),
    Avg(AvgState),
    Min(MinState),
    Max(MaxState),
    Uniq(UniqState),
    Quantile(QuantileState),
    ArgMax(ArgMaxState),
    ArgMin(ArgMinState),
}

impl AggregateState {
    /// Merge another compatible partial state into `self`.
    pub fn merge(&mut self, other: &AggregateState) -> Result<()> {
        match (self, other) {
            (AggregateState::Count(a), AggregateState::Count(b)) => a.merge(b),
            (AggregateState::Sum(a), AggregateState::Sum(b)) => a.merge(b),
            (AggregateState::Avg(a), AggregateState::Avg(b)) => a.merge(b),
            (AggregateState::Min(a), AggregateState::Min(b)) => a.merge(b),
            (AggregateState::Max(a), AggregateState::Max(b)) => a.merge(b),
            (AggregateState::Uniq(a), AggregateState::Uniq(b)) => a.merge(b),
            (AggregateState::Quantile(a), AggregateState::Quantile(b)) => a.merge(b),
            (AggregateState::ArgMax(a), AggregateState::ArgMax(b)) => a.merge(b),
            (AggregateState::ArgMin(a), AggregateState::ArgMin(b)) => a.merge(b),
            (a, b) => {
                return Err(DbError::InvalidArgument(format!(
                    "cannot merge incompatible aggregate states: {} vs {}",
                    a.kind_name(),
                    b.kind_name()
                )));
            }
        }
        Ok(())
    }

    /// Finalize this aggregate state into its `*Merge` output value.
    pub fn finalize(&self) -> JsonValue {
        match self {
            AggregateState::Count(s) => JsonValue::Int(s.finalize() as i64),
            AggregateState::Sum(s) => JsonValue::Float(s.finalize()),
            AggregateState::Avg(s) => match s.finalize() {
                Some(v) => JsonValue::Float(v),
                None => JsonValue::Null,
            },
            AggregateState::Min(s) => match s.finalize() {
                Some(v) => v.to_json(),
                None => JsonValue::Null,
            },
            AggregateState::Max(s) => match s.finalize() {
                Some(v) => v.to_json(),
                None => JsonValue::Null,
            },
            AggregateState::Uniq(s) => JsonValue::Int(s.finalize() as i64),
            AggregateState::Quantile(s) => s.finalize_json(),
            AggregateState::ArgMax(s) => match s.finalize() {
                Some(v) => v.to_json(),
                None => JsonValue::Null,
            },
            AggregateState::ArgMin(s) => match s.finalize() {
                Some(v) => v.to_json(),
                None => JsonValue::Null,
            },
        }
    }

    pub fn kind_name(&self) -> &'static str {
        match self {
            AggregateState::Count(_) => "count",
            AggregateState::Sum(_) => "sum",
            AggregateState::Avg(_) => "avg",
            AggregateState::Min(_) => "min",
            AggregateState::Max(_) => "max",
            AggregateState::Uniq(_) => "uniq",
            AggregateState::Quantile(_) => "quantile",
            AggregateState::ArgMax(_) => "arg_max",
            AggregateState::ArgMin(_) => "arg_min",
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("k".into(), JsonValue::String(self.kind_name().to_string()));
        match self {
            AggregateState::Count(s) => {
                m.insert("count".into(), JsonValue::Int(s.count as i64));
            }
            AggregateState::Sum(s) => {
                m.insert("sum".into(), JsonValue::Float(s.sum));
                m.insert("count".into(), JsonValue::Int(s.count as i64));
            }
            AggregateState::Avg(s) => {
                m.insert("sum".into(), JsonValue::Float(s.sum));
                m.insert("count".into(), JsonValue::Int(s.count as i64));
            }
            AggregateState::Min(s) => {
                if let Some(ref v) = s.min {
                    m.insert("min".into(), v.to_tagged_json());
                }
            }
            AggregateState::Max(s) => {
                if let Some(ref v) = s.max {
                    m.insert("max".into(), v.to_tagged_json());
                }
            }
            AggregateState::Uniq(s) => {
                m.insert("cap".into(), JsonValue::Int(s.exact_cap as i64));
                match &s.mode {
                    UniqMode::Exact(set) => {
                        m.insert("mode".into(), JsonValue::String("exact".into()));
                        m.insert(
                            "items".into(),
                            JsonValue::Array(
                                set.iter().map(|i| JsonValue::String(i.clone())).collect(),
                            ),
                        );
                    }
                    UniqMode::Hll(regs) => {
                        m.insert("mode".into(), JsonValue::String("hll".into()));
                        m.insert(
                            "regs".into(),
                            JsonValue::Array(
                                regs.iter().map(|&r| JsonValue::Int(r as i64)).collect(),
                            ),
                        );
                    }
                }
            }
            AggregateState::Quantile(s) => {
                m.insert(
                    "quantiles".into(),
                    JsonValue::Array(s.quantiles.iter().map(|&p| JsonValue::Float(p)).collect()),
                );
                m.insert("total_count".into(), JsonValue::Int(s.total_count as i64));
                m.insert(
                    "max_centroids".into(),
                    JsonValue::Int(s.max_centroids as i64),
                );
                if let Some(min) = s.min {
                    m.insert("min".into(), JsonValue::Float(min));
                }
                if let Some(max) = s.max {
                    m.insert("max".into(), JsonValue::Float(max));
                }
                m.insert(
                    "centroids".into(),
                    JsonValue::Array(
                        s.centroids
                            .iter()
                            .map(|&(mean, w)| {
                                JsonValue::Array(vec![
                                    JsonValue::Float(mean),
                                    JsonValue::Int(w as i64),
                                ])
                            })
                            .collect(),
                    ),
                );
            }
            AggregateState::ArgMax(s) => {
                if let Some(ref v) = s.best_val {
                    m.insert("val".into(), v.to_tagged_json());
                }
                if let Some(ref a) = s.best_arg {
                    m.insert("arg".into(), a.to_tagged_json());
                }
            }
            AggregateState::ArgMin(s) => {
                if let Some(ref v) = s.best_val {
                    m.insert("val".into(), v.to_tagged_json());
                }
                if let Some(ref a) = s.best_arg {
                    m.insert("arg".into(), a.to_tagged_json());
                }
            }
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let kind = v
            .get("k")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("aggregate state missing kind".into()))?;
        match kind {
            "count" => Ok(AggregateState::Count(CountState {
                count: v.get("count").and_then(|x| x.as_u64()).unwrap_or(0),
            })),
            "sum" => Ok(AggregateState::Sum(SumState {
                sum: v.get("sum").and_then(|x| x.as_f64()).unwrap_or(0.0),
                count: v.get("count").and_then(|x| x.as_u64()).unwrap_or(0),
            })),
            "avg" => Ok(AggregateState::Avg(AvgState {
                sum: v.get("sum").and_then(|x| x.as_f64()).unwrap_or(0.0),
                count: v.get("count").and_then(|x| x.as_u64()).unwrap_or(0),
            })),
            "min" => Ok(AggregateState::Min(MinState {
                min: v.get("min").and_then(AggregateScalar::from_tagged_json),
            })),
            "max" => Ok(AggregateState::Max(MaxState {
                max: v.get("max").and_then(AggregateScalar::from_tagged_json),
            })),
            "uniq" => {
                let cap = v
                    .get("cap")
                    .and_then(|x| x.as_u64())
                    .map(|c| c as usize)
                    .unwrap_or(UNIQ_EXACT_CAP)
                    .max(1);
                let mode_str = v.get("mode").and_then(|x| x.as_str()).unwrap_or("exact");
                let mode = match mode_str {
                    "hll" => {
                        let mut regs = vec![0u8; HLL_M];
                        if let Some(arr) = v.get("regs").and_then(|x| x.as_array()) {
                            for (i, item) in arr.iter().take(HLL_M).enumerate() {
                                regs[i] = item.as_u64().unwrap_or(0).min(255) as u8;
                            }
                        }
                        UniqMode::Hll(regs)
                    }
                    _ => {
                        let mut set = BTreeSet::new();
                        if let Some(arr) = v.get("items").and_then(|x| x.as_array()) {
                            for item in arr {
                                if let Some(s) = item.as_str() {
                                    set.insert(s.to_string());
                                }
                            }
                        }
                        UniqMode::Exact(set)
                    }
                };
                Ok(AggregateState::Uniq(UniqState {
                    exact_cap: cap,
                    mode,
                }))
            }
            "quantile" => {
                let quantiles = v
                    .get("quantiles")
                    .and_then(|x| x.as_array())
                    .map(|arr| arr.iter().filter_map(|p| p.as_f64()).collect())
                    .unwrap_or_else(|| vec![0.5]);
                let total_count = v.get("total_count").and_then(|x| x.as_u64()).unwrap_or(0);
                let max_centroids = v
                    .get("max_centroids")
                    .and_then(|x| x.as_u64())
                    .map(|c| c as usize)
                    .unwrap_or(DEFAULT_QUANTILE_MAX_CENTROIDS)
                    .max(16);
                let min = v.get("min").and_then(|x| x.as_f64());
                let max = v.get("max").and_then(|x| x.as_f64());
                let mut centroids = Vec::new();
                if let Some(arr) = v.get("centroids").and_then(|x| x.as_array()) {
                    for pair in arr {
                        if let Some(p) = pair.as_array()
                            && p.len() == 2
                            && let (Some(mean), Some(w)) = (p[0].as_f64(), p[1].as_u64())
                        {
                            centroids.push((mean, w));
                        }
                    }
                }
                Ok(AggregateState::Quantile(QuantileState {
                    quantiles,
                    centroids,
                    total_count,
                    min,
                    max,
                    max_centroids,
                }))
            }
            "arg_max" => Ok(AggregateState::ArgMax(ArgMaxState {
                best_val: v.get("val").and_then(AggregateScalar::from_tagged_json),
                best_arg: v.get("arg").and_then(AggregateScalar::from_tagged_json),
            })),
            "arg_min" => Ok(AggregateState::ArgMin(ArgMinState {
                best_val: v.get("val").and_then(AggregateScalar::from_tagged_json),
                best_arg: v.get("arg").and_then(AggregateScalar::from_tagged_json),
            })),
            other => Err(DbError::Corruption(format!(
                "unknown aggregate state kind '{other}'"
            ))),
        }
    }
}

/// Merge a non-empty slice of compatible partial [`AggregateState`] values into one combined state.
pub fn merge_states(states: &[AggregateState]) -> Result<AggregateState> {
    let first = states
        .first()
        .ok_or_else(|| DbError::InvalidArgument("merge_states requires at least one state".into()))?;
    let mut acc = first.clone();
    for st in &states[1..] {
        acc.merge(st)?;
    }
    Ok(acc)
}

/// One pre-aggregated row returned by [`MaterializedViewCatalog::query_mv_rows`].
#[derive(Debug, Clone)]
pub struct MvRow {
    pub group_keys: BTreeMap<String, JsonValue>,
    /// Finalized `*Merge` values keyed by aggregate alias.
    pub values: BTreeMap<String, JsonValue>,
    /// Underlying mergeable partial states (for secondary re-aggregation / `merge_states`).
    pub states: BTreeMap<String, AggregateState>,
}

impl MvRow {
    /// Flatten group keys and merged values into a single row map (ClickHouse `SELECT *` view).
    pub fn to_flat_row(&self) -> BTreeMap<String, JsonValue> {
        let mut out = self.group_keys.clone();
        for (k, v) in &self.values {
            out.insert(k.clone(), v.clone());
        }
        out
    }
}

#[derive(Debug, Clone)]
struct MvGroupEntry {
    group_keys: BTreeMap<String, JsonValue>,
    states: Vec<AggregateState>,
}

impl MvGroupEntry {
    fn to_json(&self, canon_key: &str) -> JsonValue {
        let mut g = BTreeMap::new();
        g.insert("key".into(), JsonValue::String(canon_key.to_string()));
        g.insert(
            "group_keys".into(),
            JsonValue::Object(self.group_keys.clone()),
        );
        g.insert(
            "states".into(),
            JsonValue::Array(self.states.iter().map(|s| s.to_json()).collect()),
        );
        JsonValue::Object(g)
    }

    fn from_json(v: &JsonValue, expected_aggs: usize) -> Result<(String, Self)> {
        let key = v
            .get("key")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("MV state group missing key".into()))?
            .to_string();
        let group_keys = match v.get("group_keys") {
            Some(JsonValue::Object(m)) => m.clone(),
            _ => BTreeMap::new(),
        };
        let mut states = Vec::with_capacity(expected_aggs);
        if let Some(sarr) = v.get("states").and_then(|x| x.as_array()) {
            for s in sarr {
                states.push(AggregateState::from_json(s)?);
            }
        }
        Ok((key, Self { group_keys, states }))
    }
}

/// Reversible contribution record stored per tracked span LWW key (P0 #13) so
/// retries never double-count and higher-version LWW updates / tombstones
/// cleanly retract prior Count/Sum/Avg contributions.
#[derive(Debug, Clone)]
struct SeenSpanRecord {
    version: u64,
    is_deleted: bool,
    group_key: String,
    /// Per-aggregate reversible contribution (`Some(val)` for Sum/Avg, `Some(1.0)` for Count).
    contribs: Vec<Option<f64>>,
}

impl SeenSpanRecord {
    fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("ver".into(), JsonValue::Int(self.version as i64));
        m.insert("del".into(), JsonValue::Bool(self.is_deleted));
        m.insert("gk".into(), JsonValue::String(self.group_key.clone()));
        m.insert(
            "c".into(),
            JsonValue::Array(
                self.contribs
                    .iter()
                    .map(|c| match c {
                        Some(v) => JsonValue::Float(*v),
                        None => JsonValue::Null,
                    })
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }

    fn from_json(v: &JsonValue) -> Option<Self> {
        let version = v.get("ver").and_then(|x| x.as_u64()).unwrap_or(0);
        let is_deleted = v.get("del").and_then(|x| x.as_bool()).unwrap_or(false);
        let group_key = v
            .get("gk")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let contribs = v
            .get("c")
            .and_then(|x| x.as_array())
            .map(|arr| arr.iter().map(|x| x.as_f64()).collect())
            .unwrap_or_default();
        Some(Self {
            version,
            is_deleted,
            group_key,
            contribs,
        })
    }
}

struct LoadedMv {
    def: MaterializedViewDef,
    groups: BTreeMap<String, MvGroupEntry>,
    seen_spans: HashMap<String, SeenSpanRecord>,
    wal_seq: u64,
    checkpoint_wal_seq: u64,
    batches_since_checkpoint: usize,
    /// Set to `true` once any prior span contribution was retracted by a higher-version
    /// LWW update or tombstone (so non-retractable aggs like Min/Max/Uniq/Quantile never
    /// serve stale state via transparent MV query rewriting!).
    has_retraction: bool,
    /// True until an untracked bulk span deletion/purge invalidates this MV's full-table coverage
    /// (restored by `populate_mv_from_spans`).
    coverage_valid: bool,
}

impl LoadedMv {
    fn new(def: MaterializedViewDef) -> Self {
        Self {
            def,
            groups: BTreeMap::new(),
            seen_spans: HashMap::new(),
            wal_seq: 1,
            checkpoint_wal_seq: 1,
            batches_since_checkpoint: 0,
            has_retraction: false,
            coverage_valid: true,
        }
    }

    fn unconditional_count_agg_idx(&self) -> Option<usize> {
        self.def.aggregates.iter().position(|a| {
            a.func == MvAggregateFunc::Count
                && a.condition.is_none()
                && matches!(a.expr.trim(), "" | "*" | "1")
        })
    }

    fn retract_seen_record(
        &mut self,
        prev: &SeenSpanRecord,
        touched_groups: &mut HashSet<String>,
    ) {
        if prev.is_deleted || prev.group_key.is_empty() {
            return;
        }
        self.has_retraction = true;
        let mut should_remove = false;
        let cnt_idx = self.unconditional_count_agg_idx();
        if let Some(entry) = self.groups.get_mut(&prev.group_key) {
            for (state, contrib) in entry.states.iter_mut().zip(prev.contribs.iter()) {
                if let Some(v) = contrib {
                    match state {
                        AggregateState::Count(st) => st.sub(1),
                        AggregateState::Sum(st) => st.retract(*v),
                        AggregateState::Avg(st) => st.retract(*v),
                        _ => {}
                    }
                }
            }
            if let Some(ci) = cnt_idx
                && let Some(AggregateState::Count(cs)) = entry.states.get(ci)
                && cs.finalize() == 0
            {
                should_remove = true;
            }
            touched_groups.insert(prev.group_key.clone());
        }
        if should_remove {
            self.groups.remove(&prev.group_key);
        }
    }

    /// Ingest a `Span` with idempotent LWW dedup + retraction on higher-version
    /// updates or `is_deleted = 1` tombstones (P0 #13).
    fn ingest_span_tracked(
        &mut self,
        span: &Span,
        touched_groups: &mut HashSet<String>,
        touched_seen: &mut Vec<(String, SeenSpanRecord)>,
    ) -> bool {
        if !self.def.span_matches_live_scope(span) {
            return false;
        }
        let trackable = span.trace_id != TraceId::ZERO || span.span_id != SpanId::ZERO;
        let lww_key_str = if trackable {
            let lk = span.lww_key();
            Some(format!(
                "{}\x1f{}\x1f{}\x1f{}",
                lk.tenant_scope,
                lk.trace_id.to_hex(),
                lk.span_id.to_hex(),
                lk.raw_span_id.as_deref().unwrap_or("")
            ))
        } else {
            None
        };
        let incoming_ver = span.lww_version();
        let incoming_del = span.is_lww_deleted();

        if let Some(ref key_str) = lww_key_str
            && let Some(prev) = self.seen_spans.get(key_str).cloned()
        {
            // Identical (version, is_deleted) retry -> strictly idempotent skip!
            if incoming_ver == prev.version && incoming_del == prev.is_deleted {
                return false;
            }
            // Lower version or live arriving at equal version after tombstone -> ignore stale!
            if !lww_winner_replaces(prev.version, prev.is_deleted, 0, incoming_ver, incoming_del, 0)
            {
                return false;
            }
            // Winning higher version or tombstone: retract prior reversible contributions first!
            self.retract_seen_record(&prev, touched_groups);
        }

        if incoming_del {
            // Winning tombstone: record so older stale versions cannot resurrect!
            if let Some(key_str) = lww_key_str {
                let rec = SeenSpanRecord {
                    version: incoming_ver,
                    is_deleted: true,
                    group_key: String::new(),
                    contribs: Vec::new(),
                };
                self.insert_seen_span(key_str.clone(), rec.clone());
                touched_seen.push((key_str, rec));
                return true;
            }
            return false;
        }

        let accessor = SpanAccessor(span);
        if let Some((canon_key, contribs)) = self.ingest_row_returning_key(&accessor) {
            touched_groups.insert(canon_key.clone());
            if let Some(key_str) = lww_key_str {
                let rec = SeenSpanRecord {
                    version: incoming_ver,
                    is_deleted: false,
                    group_key: canon_key,
                    contribs,
                };
                self.insert_seen_span(key_str.clone(), rec.clone());
                touched_seen.push((key_str, rec));
            }
            true
        } else {
            false
        }
    }

    fn insert_seen_span(&mut self, key: String, rec: SeenSpanRecord) {
        if self.seen_spans.len() >= MAX_SEEN_SPANS_PER_MV && !self.seen_spans.contains_key(&key) {
            // Evict one arbitrary entry to enforce strict memory bound
            if let Some(evict_key) = self.seen_spans.keys().next().cloned() {
                self.seen_spans.remove(&evict_key);
            }
        }
        self.seen_spans.insert(key, rec);
    }

    fn ingest_row_returning_key(
        &mut self,
        row: &dyn RowAccessor,
    ) -> Option<(String, Vec<Option<f64>>)> {
        if !row.matches_mv_scope(&self.def) {
            return None;
        }
        if let Some(ref filter) = self.def.where_filter
            && !filter.eval(row)
        {
            return None;
        }
        let mut group_keys = BTreeMap::new();
        let mut canon_parts = Vec::with_capacity(self.def.group_by_keys.len());
        for gk in &self.def.group_by_keys {
            let val = extract_group_key(gk, row);
            canon_parts.push(val.to_canonical_string());
            group_keys.insert(gk.output_name().to_string(), val);
        }
        let canon_key = canon_parts.join("\x1f");

        let entry = self.groups.entry(canon_key.clone()).or_insert_with(|| MvGroupEntry {
            group_keys,
            states: self
                .def
                .aggregates
                .iter()
                .map(|a| a.func.initial_state())
                .collect(),
        });

        let mut contribs = Vec::with_capacity(self.def.aggregates.len());
        for (spec, state) in self.def.aggregates.iter().zip(entry.states.iter_mut()) {
            if let Some(ref cond) = spec.condition
                && !cond.eval(row)
            {
                contribs.push(None);
                continue;
            }
            contribs.push(update_aggregate_state(spec, state, row));
        }
        Some((canon_key, contribs))
    }

    fn query_rows(&self) -> Vec<MvRow> {
        self.groups
            .values()
            .map(|entry| {
                let mut values = BTreeMap::new();
                let mut states = BTreeMap::new();
                for (spec, st) in self.def.aggregates.iter().zip(entry.states.iter()) {
                    values.insert(spec.alias.clone(), st.finalize());
                    states.insert(spec.alias.clone(), st.clone());
                }
                MvRow {
                    group_keys: entry.group_keys.clone(),
                    values,
                    states,
                }
            })
            .collect()
    }

    fn encode_wal_delta_payload(
        &self,
        touched_groups: &HashSet<String>,
        touched_seen: &[(String, SeenSpanRecord)],
    ) -> Vec<u8> {
        let mut sorted_keys: Vec<&String> = touched_groups.iter().collect();
        sorted_keys.sort();
        let mut groups_arr: Vec<JsonValue> = Vec::with_capacity(sorted_keys.len());
        let mut removed_groups: Vec<JsonValue> = Vec::new();
        for k in sorted_keys {
            if let Some(e) = self.groups.get(k) {
                groups_arr.push(e.to_json(k));
            } else {
                removed_groups.push(JsonValue::String(k.clone()));
            }
        }
        let mut seen_obj = BTreeMap::new();
        for (k, rec) in touched_seen {
            seen_obj.insert(k.clone(), rec.to_json());
        }
        let mut root = BTreeMap::new();
        root.insert("groups".into(), JsonValue::Array(groups_arr));
        if !removed_groups.is_empty() {
            root.insert("removed_groups".into(), JsonValue::Array(removed_groups));
        }
        if !seen_obj.is_empty() {
            root.insert("seen".into(), JsonValue::Object(seen_obj));
        }
        if self.has_retraction {
            root.insert("has_retraction".into(), JsonValue::Bool(true));
        }
        root.insert("coverage_valid".into(), JsonValue::Bool(self.coverage_valid));
        JsonValue::Object(root).to_canonical_string().into_bytes()
    }

    fn apply_wal_delta_payload(&mut self, payload: &[u8]) -> Result<()> {
        let text = std::str::from_utf8(payload).map_err(|e| DbError::Corruption(e.to_string()))?;
        let parsed = json::parse(text)?;
        if let Some(arr) = parsed.get("groups").and_then(|x| x.as_array()) {
            for item in arr {
                let (key, entry) = MvGroupEntry::from_json(item, self.def.aggregates.len())?;
                self.groups.insert(key, entry);
            }
        }
        if let Some(arr) = parsed.get("removed_groups").and_then(|x| x.as_array()) {
            for item in arr {
                if let Some(k) = item.as_str() {
                    self.groups.remove(k);
                }
            }
        }
        if let Some(obj) = parsed.get("seen").and_then(|x| x.as_object()) {
            for (k, v) in obj {
                if let Some(rec) = SeenSpanRecord::from_json(v) {
                    self.insert_seen_span(k.clone(), rec);
                }
            }
        }
        if let Some(hr) = parsed.get("has_retraction").and_then(|x| x.as_bool()) {
            self.has_retraction |= hr;
        }
        if let Some(cv) = parsed.get("coverage_valid").and_then(|x| x.as_bool()) {
            self.coverage_valid = cv;
        }
        Ok(())
    }

    fn encode_state_bin(&self) -> Vec<u8> {
        let groups_arr: Vec<JsonValue> = self
            .groups
            .iter()
            .map(|(k, e)| e.to_json(k))
            .collect();
        let mut seen_obj = BTreeMap::new();
        for (k, rec) in &self.seen_spans {
            seen_obj.insert(k.clone(), rec.to_json());
        }
        let mut root = BTreeMap::new();
        root.insert("mv".into(), JsonValue::String(self.def.name.clone()));
        root.insert(
            "checkpoint_wal_seq".into(),
            JsonValue::Int(self.wal_seq as i64),
        );
        root.insert("has_retraction".into(), JsonValue::Bool(self.has_retraction));
        root.insert("coverage_valid".into(), JsonValue::Bool(self.coverage_valid));
        root.insert("groups".into(), JsonValue::Array(groups_arr));
        if !seen_obj.is_empty() {
            root.insert("seen".into(), JsonValue::Object(seen_obj));
        }
        let payload = JsonValue::Object(root).to_canonical_string().into_bytes();
        let checksum = crc32c(&payload);

        // v2 header (28 bytes): [MAGIC:4][version:4][checkpoint_wal_seq:8][payload_len:8][crc32c:4]
        let mut buf = Vec::with_capacity(28 + payload.len());
        buf.extend_from_slice(MV_STATE_MAGIC);
        buf.extend_from_slice(&MV_STATE_VERSION_V2.to_le_bytes());
        buf.extend_from_slice(&self.wal_seq.to_le_bytes());
        buf.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        buf.extend_from_slice(&checksum.to_le_bytes());
        buf.extend_from_slice(&payload);
        buf
    }

    fn load_state_bin(&mut self, data: &[u8]) -> Result<()> {
        if data.len() < 20 {
            return Err(DbError::Corruption(format!(
                "MV '{}' state file truncated ({} bytes)",
                self.def.name,
                data.len()
            )));
        }
        if &data[0..4] != MV_STATE_MAGIC {
            return Err(DbError::Corruption(format!(
                "MV '{}' state file invalid magic",
                self.def.name
            )));
        }
        let version = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
        let (hdr_wal_seq, payload_len, expected_crc, hdr_len) = match version {
            MV_STATE_VERSION_V1 => {
                let plen = u64::from_le_bytes([
                    data[8], data[9], data[10], data[11], data[12], data[13], data[14], data[15],
                ]) as usize;
                let crc = u32::from_le_bytes([data[16], data[17], data[18], data[19]]);
                (1u64, plen, crc, 20usize)
            }
            MV_STATE_VERSION_V2 => {
                if data.len() < 28 {
                    return Err(DbError::Corruption(format!(
                        "MV '{}' v2 state file truncated",
                        self.def.name
                    )));
                }
                let wseq = u64::from_le_bytes([
                    data[8], data[9], data[10], data[11], data[12], data[13], data[14], data[15],
                ]);
                let plen = u64::from_le_bytes([
                    data[16], data[17], data[18], data[19], data[20], data[21], data[22], data[23],
                ]) as usize;
                let crc = u32::from_le_bytes([data[24], data[25], data[26], data[27]]);
                (wseq, plen, crc, 28usize)
            }
            other => {
                return Err(DbError::Corruption(format!(
                    "unsupported MV state version {other}"
                )));
            }
        };
        if data.len() != hdr_len + payload_len {
            return Err(DbError::Corruption(format!(
                "MV '{}' state payload length mismatch",
                self.def.name
            )));
        }
        let payload = &data[hdr_len..];
        let actual_crc = crc32c(payload);
        if actual_crc != expected_crc {
            return Err(DbError::Corruption(format!(
                "MV '{}' state CRC32C mismatch (expected {expected_crc:#x}, got {actual_crc:#x})",
                self.def.name
            )));
        }
        let text = std::str::from_utf8(payload).map_err(|e| DbError::Corruption(e.to_string()))?;
        let parsed = json::parse(text)?;
        let mut groups = BTreeMap::new();
        if let Some(arr) = parsed.get("groups").and_then(|x| x.as_array()) {
            for item in arr {
                let (key, entry) = MvGroupEntry::from_json(item, self.def.aggregates.len())?;
                groups.insert(key, entry);
            }
        }
        let mut seen_spans = HashMap::new();
        if let Some(obj) = parsed.get("seen").and_then(|x| x.as_object()) {
            for (k, v) in obj {
                if let Some(rec) = SeenSpanRecord::from_json(v) {
                    seen_spans.insert(k.clone(), rec);
                }
            }
        }
        self.groups = groups;
        self.seen_spans = seen_spans;
        self.has_retraction = parsed
            .get("has_retraction")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        self.coverage_valid = parsed
            .get("coverage_valid")
            .and_then(|x| x.as_bool())
            .unwrap_or(true);
        self.checkpoint_wal_seq = hdr_wal_seq;
        self.wal_seq = hdr_wal_seq;
        self.batches_since_checkpoint = 0;
        Ok(())
    }
}

/// Metadata snapshot of a `spans`-sourced Materialized View eligible for
/// automatic transparent SQL query rewriting (ClickHouse Projections / Snowflake Smart Rewrite).
#[derive(Debug, Clone)]
pub struct MvRewriteCandidate {
    pub def: MaterializedViewDef,
    /// Exact total live span count summed across all groups via the MV's unconditional `COUNT` agg.
    pub total_count_rows: u64,
    /// True if any LWW retraction occurred (disallows non-retractable `min`/`max`/`uniq`/`quantile` rewrite).
    pub has_retraction: bool,
}

/// Catalog and incremental execution engine for `AggregatingMergeTree` Materialized Views.
pub struct MaterializedViewCatalog {
    data_dir: PathBuf,
    states_dir: PathBuf,
    checkpoint_every: AtomicUsize,
    mv_count: AtomicUsize,
    span_coverage_valid: AtomicBool,
    mvs: RwLock<HashMap<String, LoadedMv>>,
    key_ring: RwLock<Option<KeyRing>>,
}

impl MaterializedViewCatalog {
    /// Open or initialize `<data_dir>/mv_catalog.json` + `<data_dir>/mv_states/`.
    ///
    /// Loads each MV's latest atomic `.bin` checkpoint and replays any newer
    /// CRC32C-verified `.wal` delta frames (quarantining corrupt unencrypted files instead of
    /// bricking DB startup).
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self> {
        Self::open_with_keyring(data_dir, None)
    }

    /// Open or initialize `<data_dir>/mv_catalog.json` + `<data_dir>/mv_states/` with optional
    /// KMS `KeyRing` AES-256-GCM (`TAE2`) encryption-at-rest. Encrypted files fail closed on
    /// missing/wrong key or tamper.
    pub fn open_with_keyring(
        data_dir: impl AsRef<Path>,
        key_ring: Option<KeyRing>,
    ) -> Result<Self> {
        let data_dir = data_dir.as_ref().to_path_buf();
        let states_dir = data_dir.join("mv_states");
        fs::create_dir_all(&states_dir)?;

        let active_kr = key_ring.as_ref().filter(|kr| kr.has_master_key());
        let catalog_path = data_dir.join("mv_catalog.json");
        let defs = if catalog_path.exists() {
            match load_mv_catalog_defs(&catalog_path, active_kr) {
                MvLoadOutcome::Loaded(list) => list,
                MvLoadOutcome::FailClosed(err) => return Err(err),
                MvLoadOutcome::LegacyCorrupt(err) => {
                    quarantine_corrupt_file(&catalog_path, &format!("mv_catalog: {err}"));
                    Vec::new()
                }
            }
        } else {
            Vec::new()
        };

        let mut mvs = HashMap::new();
        for def in defs {
            if validate_identifier(&def.name).is_err() {
                continue;
            }
            let mut loaded = LoadedMv::new(def);
            let state_path = states_dir.join(format!("{}.bin", loaded.def.name));
            if state_path.exists() {
                match load_mv_state_file(&state_path, &mut loaded, active_kr) {
                    MvLoadOutcome::Loaded(()) => {}
                    MvLoadOutcome::FailClosed(err) => return Err(err),
                    MvLoadOutcome::LegacyCorrupt(err) => {
                        quarantine_corrupt_file(
                            &state_path,
                            &format!("MV '{}' snapshot: {err}", loaded.def.name),
                        );
                    }
                }
            }
            let wal_path = states_dir.join(format!("{}.wal", loaded.def.name));
            if wal_path.exists() {
                match replay_mv_wal_file(&wal_path, loaded.checkpoint_wal_seq, &mut loaded, active_kr)
                {
                    MvLoadOutcome::Loaded(()) => {}
                    MvLoadOutcome::FailClosed(err) => return Err(err),
                    MvLoadOutcome::LegacyCorrupt(err) => {
                        quarantine_corrupt_file(
                            &wal_path,
                            &format!("MV '{}' WAL: {err}", loaded.def.name),
                        );
                    }
                }
            }
            mvs.insert(loaded.def.name.clone(), loaded);
        }

        let init_count = mvs.len();
        let has_any_span_mv = mvs
            .values()
            .any(|mv| mv.def.source_table == MvSourceTable::Spans);
        let init_span_cov = !has_any_span_mv
            || mvs
                .values()
                .any(|mv| mv.def.source_table == MvSourceTable::Spans && mv.coverage_valid);
        Ok(Self {
            data_dir,
            states_dir,
            checkpoint_every: AtomicUsize::new(DEFAULT_MV_CHECKPOINT_EVERY),
            mv_count: AtomicUsize::new(init_count),
            span_coverage_valid: AtomicBool::new(init_span_cov),
            mvs: RwLock::new(mvs),
            key_ring: RwLock::new(key_ring),
        })
    }

    /// Live-rotate or attach the KMS `KeyRing` used to encrypt future MV catalog, state & WAL writes.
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

    /// O(1) lock-free check (~2 ns) returning `true` iff at least one MV is registered.
    #[inline]
    pub fn has_mvs(&self) -> bool {
        self.mv_count.load(AtomicOrdering::Relaxed) > 0
    }

    /// Mark span-table MV coverage invalid on all currently registered span MVs
    /// (called when an untracked bulk delete, TTL purge, or external cold-storage mount
    /// bypasses `on_spans_ingested`) and durably persist the invalidation into each MV's WAL.
    /// Newly created or freshly `POPULATE`d MVs start valid.
    pub fn invalidate_span_coverage(&self) {
        self.span_coverage_valid
            .store(false, AtomicOrdering::Release);
        if !self.has_mvs() {
            return;
        }
        let mut dirty_wal: Vec<(String, u64, Vec<u8>)> = Vec::new();
        if let Ok(mut guard) = self.mvs.write() {
            let empty_groups = HashSet::new();
            for mv in guard.values_mut() {
                if mv.def.source_table == MvSourceTable::Spans && mv.coverage_valid {
                    mv.coverage_valid = false;
                    let frame_seq = mv.wal_seq;
                    mv.wal_seq = mv.wal_seq.saturating_add(1);
                    let payload = mv.encode_wal_delta_payload(&empty_groups, &[]);
                    dirty_wal.push((mv.def.name.clone(), frame_seq, payload));
                }
            }
        }
        for (name, frame_seq, payload) in dirty_wal {
            let _ = self.append_mv_wal_delta(&name, frame_seq, &payload, true);
        }
    }

    /// Returns `true` when at least one span MV may be eligible for transparent query rewriting.
    #[inline]
    pub fn is_span_coverage_valid(&self) -> bool {
        self.span_coverage_valid.load(AtomicOrdering::Acquire)
    }

    /// List unfiltered `spans`-sourced MVs that maintain an unconditional `COUNT(*)` aggregate
    /// (enabling O(1) exact row-count coverage proof before transparent SQL query rewriting!).
    pub fn list_span_rewrite_candidates(&self) -> Result<Vec<MvRewriteCandidate>> {
        if !self.has_mvs() {
            return Ok(Vec::new());
        }
        let guard = self
            .mvs
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut out = Vec::new();
        for mv in guard.values() {
            if !mv.coverage_valid
                || mv.def.source_table != MvSourceTable::Spans
                || mv.def.where_filter.is_some()
            {
                continue;
            }
            let Some(cnt_idx) = mv.unconditional_count_agg_idx() else {
                continue;
            };
            let mut total: u64 = 0;
            for entry in mv.groups.values() {
                if let Some(AggregateState::Count(cs)) = entry.states.get(cnt_idx) {
                    total = total.saturating_add(cs.finalize());
                }
            }
            out.push(MvRewriteCandidate {
                def: mv.def.clone(),
                total_count_rows: total,
                has_retraction: mv.has_retraction,
            });
        }
        out.sort_by(|a, b| a.def.name.cmp(&b.def.name));
        Ok(out)
    }

    /// Atomically verify coverage (`coverage_valid && total_count_rows == expected_live_span_count`)
    /// AND snapshot scoped [`MvRow`]s for a `spans`-sourced MV under a SINGLE `mvs.read()` lock
    /// acquisition — eliminating any TOCTOU window between candidate inspection and row reads!
    pub fn query_span_rewrite_candidate_and_rows(
        &self,
        mv_name: &str,
        expected_live_span_count: u64,
        caller_tenant: Option<&str>,
        is_admin: bool,
    ) -> Result<Option<(MvRewriteCandidate, Vec<MvRow>)>> {
        if !self.has_mvs() {
            return Ok(None);
        }
        let guard = self
            .mvs
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let Some(resolved) = find_mv_key(&guard, mv_name) else {
            return Ok(None);
        };
        let mv = &guard[&resolved];
        if !mv.coverage_valid
            || mv.def.source_table != MvSourceTable::Spans
            || mv.def.where_filter.is_some()
        {
            return Ok(None);
        }
        if !is_admin
            && let Some(ref mt) = mv.def.tenant_scope
            && !caller_tenant.is_some_and(|ct| ct.eq_ignore_ascii_case(mt))
        {
            return Ok(None);
        }
        let Some(cnt_idx) = mv.unconditional_count_agg_idx() else {
            return Ok(None);
        };
        let mut total: u64 = 0;
        for entry in mv.groups.values() {
            if let Some(AggregateState::Count(cs)) = entry.states.get(cnt_idx) {
                total = total.saturating_add(cs.finalize());
            }
        }
        if total != expected_live_span_count {
            return Ok(None);
        }
        let mut rows = mv.query_rows();
        if !is_admin
            && let Some(ct) = caller_tenant
        {
            rows.retain(|row| {
                for col in ["project_id", "tenant_id", "org_id"] {
                    if let Some(val) = row.group_keys.get(col)
                        && let Some(s) = val.as_str()
                        && !s.is_empty()
                    {
                        return s.eq_ignore_ascii_case(ct);
                    }
                }
                mv.def
                    .tenant_scope
                    .as_deref()
                    .is_some_and(|mt| mt.eq_ignore_ascii_case(ct))
            });
        }
        let cand = MvRewriteCandidate {
            def: mv.def.clone(),
            total_count_rows: total,
            has_retraction: mv.has_retraction,
        };
        Ok(Some((cand, rows)))
    }

    /// Configure how many incremental WAL batches accumulate before writing a
    /// compacted `.bin` checkpoint (default `64`).
    pub fn with_checkpoint_every(self, n: usize) -> Self {
        self.set_checkpoint_every(n);
        self
    }

    pub fn set_checkpoint_every(&self, n: usize) {
        self.checkpoint_every
            .store(n.max(1), AtomicOrdering::Relaxed);
    }

    /// Register a new incremental Materialized View. Rejects reserved built-in
    /// table names (`is_reserved_table_name`) for both `def.name` and `def.target_table`.
    pub fn create_mv(&self, def: MaterializedViewDef, if_not_exists: bool) -> Result<()> {
        validate_identifier(&def.name)?;
        if is_reserved_table_name(&def.name) {
            return Err(DbError::InvalidArgument(format!(
                "cannot create materialized view with reserved built-in name '{}'",
                def.name
            )));
        }
        if let Some(ref target) = def.target_table {
            validate_identifier(target)?;
            if is_reserved_table_name(target) {
                return Err(DbError::InvalidArgument(format!(
                    "cannot target reserved built-in table '{}' from materialized view '{}'",
                    target, def.name
                )));
            }
        }
        let mut guard = self
            .mvs
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if guard.contains_key(&def.name) {
            if if_not_exists {
                return Ok(());
            }
            return Err(DbError::InvalidArgument(format!(
                "materialized view '{}' already exists",
                def.name
            )));
        }
        let is_spans_mv = def.source_table == MvSourceTable::Spans;
        let loaded = LoadedMv::new(def);
        let state_bytes = loaded.encode_state_bin();
        self.write_mv_state_file(&loaded.def.name, &state_bytes)?;
        init_mv_wal_file(&self.wal_path(&loaded.def.name))?;
        guard.insert(loaded.def.name.clone(), loaded);
        self.mv_count.store(guard.len(), AtomicOrdering::Release);
        if is_spans_mv {
            self.span_coverage_valid.store(true, AtomicOrdering::Release);
        }
        self.persist_catalog_locked(&guard)?;
        Ok(())
    }

    /// Drop a Materialized View by name (or target table name) and remove BOTH
    /// its `.bin` checkpoint and `.wal` files.
    pub fn drop_mv(&self, name_or_target: &str) -> Result<bool> {
        let mut guard = self
            .mvs
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let key = find_mv_key(&guard, name_or_target);
        let Some(mv_name) = key else {
            return Ok(false);
        };
        guard.remove(&mv_name);
        self.mv_count.store(guard.len(), AtomicOrdering::Release);
        self.persist_catalog_locked(&guard)?;
        remove_file_if_exists(&self.state_path(&mv_name))?;
        remove_file_if_exists(&self.wal_path(&mv_name))?;
        Ok(true)
    }

    /// Drop a Materialized View after verifying `check_owner_access` (P0 #6).
    pub fn drop_mv_checked(
        &self,
        name_or_target: &str,
        caller_role: Option<&str>,
        is_admin: bool,
        caller_tenant: Option<&str>,
    ) -> Result<bool> {
        let mut guard = self
            .mvs
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let Some(mv_name) = find_mv_key(&guard, name_or_target) else {
            return Ok(false);
        };
        if let Some(mv) = guard.get(&mv_name) {
            mv.def
                .check_owner_access(caller_role, is_admin, caller_tenant)?;
        }
        guard.remove(&mv_name);
        self.mv_count.store(guard.len(), AtomicOrdering::Release);
        self.persist_catalog_locked(&guard)?;
        remove_file_if_exists(&self.state_path(&mv_name))?;
        remove_file_if_exists(&self.wal_path(&mv_name))?;
        Ok(true)
    }

    /// List all registered Materialized View definitions sorted by name.
    pub fn list_mvs(&self) -> Result<Vec<MaterializedViewDef>> {
        let guard = self
            .mvs
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut out: Vec<MaterializedViewDef> = guard.values().map(|m| m.def.clone()).collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Look up a Materialized View definition by MV name or `TO <target_table>` name.
    pub fn get_mv(&self, name_or_target: &str) -> Result<Option<MaterializedViewDef>> {
        let guard = self
            .mvs
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(find_mv_key(&guard, name_or_target)
            .and_then(|k| guard.get(&k))
            .map(|m| m.def.clone()))
    }

    /// O(1) check whether at least one `spans`-sourced incremental MV is registered.
    pub fn has_spans_mvs(&self) -> bool {
        self.mvs
            .read()
            .map(|g| g.values().any(|mv| mv.def.source_table == MvSourceTable::Spans))
            .unwrap_or(false)
    }

    /// Returns `true` if any registered `spans`-sourced MV references heavy payload columns
    /// (`input`, `output`, `output_text`, `tool_args`, `tool_result`, `attributes_extra`)
    /// that get offloaded to Merkle-DAG before commit.
    pub fn spans_mvs_need_payloads(&self) -> bool {
        const HEAVY_PAYLOAD_KEYS: &[&str] = &[
            "input",
            "output",
            "output_text",
            "tool_args",
            "tool_result",
            "attributes_extra",
        ];
        self.spans_mvs_reference_any_key(HEAVY_PAYLOAD_KEYS)
    }

    /// Returns `true` if any registered `spans`-sourced MV references small attribute map columns
    /// (`attrs_string`, `metadata`, `resource_attrs`) which are only offloaded when >= 4 KiB.
    pub fn spans_mvs_need_attr_maps(&self) -> bool {
        const ATTR_MAP_KEYS: &[&str] = &["attrs_string", "metadata", "resource_attrs"];
        self.spans_mvs_reference_any_key(ATTR_MAP_KEYS)
    }

    fn spans_mvs_reference_any_key(&self, keys: &[&str]) -> bool {
        fn expr_mentions_key(s: &str, keys: &[&str]) -> bool {
            let low = s.to_ascii_lowercase();
            for k in keys {
                let mut start = 0usize;
                while let Some(pos) = low[start..].find(k) {
                    let abs = start + pos;
                    let before_ok = abs == 0
                        || !(low.as_bytes()[abs - 1].is_ascii_alphanumeric()
                            || low.as_bytes()[abs - 1] == b'_');
                    let after = abs + k.len();
                    let after_ok = after >= low.len()
                        || !(low.as_bytes()[after].is_ascii_alphanumeric()
                            || low.as_bytes()[after] == b'_');
                    if before_ok && after_ok {
                        return true;
                    }
                    start = abs + 1;
                }
            }
            false
        }
        fn filter_mentions_key(f: &MvFilter, keys: &[&str]) -> bool {
            match f {
                MvFilter::IsNotNull(c)
                | MvFilter::IsNotEmpty(c)
                | MvFilter::Equals { field: c, .. }
                | MvFilter::NotEquals { field: c, .. }
                | MvFilter::GreaterThan { field: c, .. }
                | MvFilter::GreaterOrEqual { field: c, .. }
                | MvFilter::LessThan { field: c, .. }
                | MvFilter::LessOrEqual { field: c, .. } => expr_mentions_key(c, keys),
                MvFilter::And(items) | MvFilter::Or(items) => {
                    items.iter().any(|it| filter_mentions_key(it, keys))
                }
                MvFilter::Not(inner) => filter_mentions_key(inner, keys),
            }
        }
        let Ok(guard) = self.mvs.read() else {
            return true;
        };
        for mv in guard.values() {
            if mv.def.source_table != MvSourceTable::Spans {
                continue;
            }
            for gk in &mv.def.group_by_keys {
                let needs = match gk {
                    MvGroupKey::Column(c) => expr_mentions_key(c, keys),
                    MvGroupKey::TimeBucket { column, .. } => expr_mentions_key(column, keys),
                    MvGroupKey::Attribute { key, .. } => expr_mentions_key(key, keys),
                    MvGroupKey::Expr { expr, .. } => expr_mentions_key(expr, keys),
                };
                if needs {
                    return true;
                }
            }
            for agg in &mv.def.aggregates {
                if expr_mentions_key(&agg.expr, keys) {
                    return true;
                }
                if let MvAggregateFunc::ArgMax { arg_expr } | MvAggregateFunc::ArgMin { arg_expr } =
                    &agg.func
                    && expr_mentions_key(arg_expr, keys)
                {
                    return true;
                }
                if let Some(ref cond) = agg.condition
                    && filter_mentions_key(cond, keys)
                {
                    return true;
                }
            }
            if let Some(ref wf) = mv.def.where_filter
                && filter_mentions_key(wf, keys)
            {
                return true;
            }
        }
        false
    }

    /// Fsync all existing MV `.wal` files on disk (called on `TrajectDb::flush` / checkpoint / backup).
    pub fn sync_all_wals(&self) -> Result<()> {
        let names: Vec<String> = {
            let guard = self
                .mvs
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            guard.keys().cloned().collect()
        };
        for name in names {
            let wp = self.wal_path(&name);
            if wp.exists()
                && let Ok(f) = OpenOptions::new().write(true).open(&wp)
            {
                let _ = f.sync_data();
            }
        }
        Ok(())
    }

    /// O(batch) real-time incremental update of all `spans`-sourced MVs with
    /// idempotent LWW dedup/retraction and O(batch) `.wal` delta persistence
    /// (checkpointing `.bin` every `checkpoint_every` batches, P0 #13).
    pub fn on_spans_ingested(&self, spans: &[Span]) -> Result<usize> {
        self.on_spans_ingested_with_sync(spans, true)
    }

    /// Same as [`Self::on_spans_ingested`], allowing callers backed by an already-fsynced
    /// main `WriteAheadLog` + `mv_watermark.lsn` to buffer MV `.wal` frames without paying
    /// N serial `fsync()` calls per ingest batch (synced on flush/checkpoint!).
    pub fn on_spans_ingested_with_sync(&self, spans: &[Span], sync_wal: bool) -> Result<usize> {
        if spans.is_empty() {
            return Ok(0);
        }
        let checkpoint_every = self.checkpoint_every.load(AtomicOrdering::Relaxed).max(1);
        let mut guard = self
            .mvs
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut total_updates = 0usize;
        let mut dirty_deltas: Vec<(String, u64, Vec<u8>, bool)> = Vec::new();

        for mv in guard.values_mut() {
            if mv.def.source_table != MvSourceTable::Spans {
                continue;
            }
            let mut matched = 0usize;
            let mut touched_groups = HashSet::new();
            let mut touched_seen = Vec::new();
            for span in spans {
                if !mv.def.span_matches_live_scope(span) {
                    continue;
                }
                if mv.ingest_span_tracked(span, &mut touched_groups, &mut touched_seen) {
                    matched += 1;
                }
            }
            if matched > 0 {
                total_updates += matched;
                let frame_seq = mv.wal_seq;
                mv.wal_seq = mv.wal_seq.saturating_add(1);
                mv.batches_since_checkpoint += 1;
                let needs_checkpoint = mv.batches_since_checkpoint >= checkpoint_every;
                let payload = if needs_checkpoint {
                    mv.checkpoint_wal_seq = mv.wal_seq;
                    mv.batches_since_checkpoint = 0;
                    mv.encode_state_bin()
                } else {
                    mv.encode_wal_delta_payload(&touched_groups, &touched_seen)
                };
                dirty_deltas.push((mv.def.name.clone(), frame_seq, payload, needs_checkpoint));
            }
        }
        drop(guard);

        for (name, frame_seq, payload, is_checkpoint) in dirty_deltas {
            if is_checkpoint {
                self.write_mv_state_file(&name, &payload)?;
                init_mv_wal_file(&self.wal_path(&name))?;
            } else {
                self.append_mv_wal_delta(&name, frame_seq, &payload, sync_wal)?;
            }
        }
        Ok(total_updates)
    }

    /// O(batch) real-time incremental update of all `scores`-sourced MVs with
    /// O(batch) `.wal` delta persistence (P0 #13).
    pub fn on_scores_ingested(&self, scores: &[EvalScore]) -> Result<usize> {
        if scores.is_empty() {
            return Ok(0);
        }
        let checkpoint_every = self.checkpoint_every.load(AtomicOrdering::Relaxed).max(1);
        let mut guard = self
            .mvs
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut total_updates = 0usize;
        let mut dirty_deltas: Vec<(String, u64, Vec<u8>, bool)> = Vec::new();

        for mv in guard.values_mut() {
            if mv.def.source_table != MvSourceTable::Scores {
                continue;
            }
            let mut matched = 0usize;
            let mut touched_groups = HashSet::new();
            for score in scores {
                if !mv.def.score_matches_live_scope(score) {
                    continue;
                }
                if let Some((gk, _)) = mv.ingest_row_returning_key(&ScoreAccessor(score)) {
                    touched_groups.insert(gk);
                    matched += 1;
                }
            }
            if matched > 0 {
                total_updates += matched;
                let frame_seq = mv.wal_seq;
                mv.wal_seq = mv.wal_seq.saturating_add(1);
                mv.batches_since_checkpoint += 1;
                let needs_checkpoint = mv.batches_since_checkpoint >= checkpoint_every;
                let payload = if needs_checkpoint {
                    mv.checkpoint_wal_seq = mv.wal_seq;
                    mv.batches_since_checkpoint = 0;
                    mv.encode_state_bin()
                } else {
                    mv.encode_wal_delta_payload(&touched_groups, &[])
                };
                dirty_deltas.push((mv.def.name.clone(), frame_seq, payload, needs_checkpoint));
            }
        }
        drop(guard);

        for (name, frame_seq, payload, is_checkpoint) in dirty_deltas {
            if is_checkpoint {
                self.write_mv_state_file(&name, &payload)?;
                init_mv_wal_file(&self.wal_path(&name))?;
            } else {
                self.append_mv_wal_delta(&name, frame_seq, &payload, true)?;
            }
        }
        Ok(total_updates)
    }

    /// O(batch) real-time incremental update of all MVs sourced from a generic
    /// custom table (e.g. `tracer_eval_logger`) with O(batch) `.wal` persistence.
    pub fn on_custom_rows_ingested(&self, table_name: &str, rows: &[CustomRow]) -> Result<usize> {
        if rows.is_empty() {
            return Ok(0);
        }
        let checkpoint_every = self.checkpoint_every.load(AtomicOrdering::Relaxed).max(1);
        let mut guard = self
            .mvs
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut total_updates = 0usize;
        let mut dirty_deltas: Vec<(String, u64, Vec<u8>, bool)> = Vec::new();

        for mv in guard.values_mut() {
            let matches_source = match &mv.def.source_table {
                MvSourceTable::Custom(src) => src == table_name,
                _ => false,
            };
            if !matches_source {
                continue;
            }
            let mut matched = 0usize;
            let mut touched_groups = HashSet::new();
            for row in rows {
                if !mv.def.custom_row_matches_live_scope(row) {
                    continue;
                }
                if let Some((gk, _)) = mv.ingest_row_returning_key(&CustomRowAccessor(row)) {
                    touched_groups.insert(gk);
                    matched += 1;
                }
            }
            if matched > 0 {
                total_updates += matched;
                let frame_seq = mv.wal_seq;
                mv.wal_seq = mv.wal_seq.saturating_add(1);
                mv.batches_since_checkpoint += 1;
                let needs_checkpoint = mv.batches_since_checkpoint >= checkpoint_every;
                let payload = if needs_checkpoint {
                    mv.checkpoint_wal_seq = mv.wal_seq;
                    mv.batches_since_checkpoint = 0;
                    mv.encode_state_bin()
                } else {
                    mv.encode_wal_delta_payload(&touched_groups, &[])
                };
                dirty_deltas.push((mv.def.name.clone(), frame_seq, payload, needs_checkpoint));
            }
        }
        drop(guard);

        for (name, frame_seq, payload, is_checkpoint) in dirty_deltas {
            if is_checkpoint {
                self.write_mv_state_file(&name, &payload)?;
                init_mv_wal_file(&self.wal_path(&name))?;
            } else {
                self.append_mv_wal_delta(&name, frame_seq, &payload, true)?;
            }
        }
        Ok(total_updates)
    }

    /// Targeted backfill for `CREATE MATERIALIZED VIEW ... POPULATE` over `spans`
    /// affecting ONLY `mv_name` (never double-counting sibling MVs).
    pub fn populate_mv_from_spans(&self, mv_name: &str, spans: &[Span]) -> Result<usize> {
        if spans.is_empty() {
            return Ok(0);
        }
        let (matched, snap_bytes, resolved_name) = {
            let mut guard = self
                .mvs
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let resolved = find_mv_key(&guard, mv_name).ok_or_else(|| {
                DbError::NotFound(format!("materialized view '{mv_name}' not found"))
            })?;
            let mv = guard.get_mut(&resolved).expect("resolved key exists");
            let was_invalid = !mv.coverage_valid;
            mv.coverage_valid = true;
            let mut matched = 0usize;
            let mut touched_groups = HashSet::new();
            let mut touched_seen = Vec::new();
            for span in spans {
                if !mv.def.span_matches_live_scope(span) {
                    continue;
                }
                if mv.ingest_span_tracked(span, &mut touched_groups, &mut touched_seen) {
                    matched += 1;
                }
            }
            let snap = if matched > 0 || was_invalid {
                mv.wal_seq = mv.wal_seq.saturating_add(1);
                mv.checkpoint_wal_seq = mv.wal_seq;
                mv.batches_since_checkpoint = 0;
                Some(mv.encode_state_bin())
            } else {
                None
            };
            (matched, snap, resolved)
        };
        self.span_coverage_valid.store(true, AtomicOrdering::Release);
        if let Some(bytes) = snap_bytes {
            self.write_mv_state_file(&resolved_name, &bytes)?;
            init_mv_wal_file(&self.wal_path(&resolved_name))?;
        }
        Ok(matched)
    }

    /// Targeted backfill for `CREATE MATERIALIZED VIEW ... POPULATE` over `scores`
    /// affecting ONLY `mv_name`.
    pub fn populate_mv_from_scores(&self, mv_name: &str, scores: &[EvalScore]) -> Result<usize> {
        if scores.is_empty() {
            return Ok(0);
        }
        let (matched, snap_bytes, resolved_name) = {
            let mut guard = self
                .mvs
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let resolved = find_mv_key(&guard, mv_name).ok_or_else(|| {
                DbError::NotFound(format!("materialized view '{mv_name}' not found"))
            })?;
            let mv = guard.get_mut(&resolved).expect("resolved key exists");
            mv.coverage_valid = true;
            let mut matched = 0usize;
            for score in scores {
                if mv.ingest_row_returning_key(&ScoreAccessor(score)).is_some() {
                    matched += 1;
                }
            }
            let snap = if matched > 0 {
                mv.wal_seq = mv.wal_seq.saturating_add(1);
                mv.checkpoint_wal_seq = mv.wal_seq;
                mv.batches_since_checkpoint = 0;
                Some(mv.encode_state_bin())
            } else {
                None
            };
            (matched, snap, resolved)
        };
        if let Some(bytes) = snap_bytes {
            self.write_mv_state_file(&resolved_name, &bytes)?;
            init_mv_wal_file(&self.wal_path(&resolved_name))?;
        }
        Ok(matched)
    }

    /// Targeted backfill for `CREATE MATERIALIZED VIEW ... POPULATE` over custom-table
    /// rows affecting ONLY `mv_name`.
    pub fn populate_mv_from_custom_rows(&self, mv_name: &str, rows: &[CustomRow]) -> Result<usize> {
        if rows.is_empty() {
            return Ok(0);
        }
        let (matched, snap_bytes, resolved_name) = {
            let mut guard = self
                .mvs
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let resolved = find_mv_key(&guard, mv_name).ok_or_else(|| {
                DbError::NotFound(format!("materialized view '{mv_name}' not found"))
            })?;
            let mv = guard.get_mut(&resolved).expect("resolved key exists");
            mv.coverage_valid = true;
            let mut matched = 0usize;
            for row in rows {
                if mv.ingest_row_returning_key(&CustomRowAccessor(row)).is_some() {
                    matched += 1;
                }
            }
            let snap = if matched > 0 {
                mv.wal_seq = mv.wal_seq.saturating_add(1);
                mv.checkpoint_wal_seq = mv.wal_seq;
                mv.batches_since_checkpoint = 0;
                Some(mv.encode_state_bin())
            } else {
                None
            };
            (matched, snap, resolved)
        };
        if let Some(bytes) = snap_bytes {
            self.write_mv_state_file(&resolved_name, &bytes)?;
            init_mv_wal_file(&self.wal_path(&resolved_name))?;
        }
        Ok(matched)
    }

    /// Explicitly checkpoint all MVs with pending WAL deltas into atomic `.bin`
    /// snapshots and reset their `.wal` files (P0 #13).
    pub fn flush(&self) -> Result<()> {
        let snapshots: Vec<(String, Vec<u8>)> = {
            let mut guard = self
                .mvs
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let mut out = Vec::new();
            for mv in guard.values_mut() {
                if mv.batches_since_checkpoint > 0 || mv.wal_seq > mv.checkpoint_wal_seq {
                    mv.checkpoint_wal_seq = mv.wal_seq;
                    mv.batches_since_checkpoint = 0;
                    out.push((mv.def.name.clone(), mv.encode_state_bin()));
                }
            }
            out
        };
        for (name, bytes) in snapshots {
            self.write_mv_state_file(&name, &bytes)?;
            init_mv_wal_file(&self.wal_path(&name))?;
        }
        Ok(())
    }

    /// Sub-millisecond pre-aggregated read of an MV by its MV name or `TO <target_table>` name.
    pub fn query_mv_rows(&self, mv_or_target_name: &str) -> Result<Vec<MvRow>> {
        self.query_mv_rows_scoped(mv_or_target_name, None, true)
    }

    /// Tenant-RLS-aware pre-aggregated read of an MV (P0 #6 / P0 #7):
    /// - Denies cross-tenant reads if `def.tenant_scope` is set to another tenant.
    /// - Filters output rows whose `project_id`/`tenant_id`/`org_id` group key
    ///   does not match `caller_tenant` when `!is_admin`.
    pub fn query_mv_rows_scoped(
        &self,
        mv_or_target_name: &str,
        caller_tenant: Option<&str>,
        is_admin: bool,
    ) -> Result<Vec<MvRow>> {
        let guard = self
            .mvs
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let Some(mv_name) = find_mv_key(&guard, mv_or_target_name) else {
            return Err(DbError::NotFound(format!(
                "materialized view or target table '{mv_or_target_name}' not found"
            )));
        };
        let mv = &guard[&mv_name];
        if !is_admin
            && let Some(ref mt) = mv.def.tenant_scope
            && !caller_tenant.is_some_and(|ct| ct.eq_ignore_ascii_case(mt))
        {
            return Err(DbError::PermissionDenied(format!(
                "materialized view '{}' belongs to tenant '{mt}'; cross-tenant read denied",
                mv.def.name
            )));
        }
        let mut rows = mv.query_rows();
        if !is_admin
            && let Some(ct) = caller_tenant
        {
            rows.retain(|row| {
                for (k, val) in &row.group_keys {
                    if matches!(
                        k.to_ascii_lowercase().as_str(),
                        "project_id" | "tenant_id" | "org_id" | "workspace_id"
                    ) && let Some(s) = val.as_str()
                        && !s.is_empty()
                    {
                        return s.eq_ignore_ascii_case(ct);
                    }
                }
                // If the MV has no tenant column in GROUP BY and isn't scoped to this tenant,
                // only expose if MV itself is explicitly owned/scoped to `ct`.
                mv.def
                    .tenant_scope
                    .as_deref()
                    .is_some_and(|mt| mt.eq_ignore_ascii_case(ct))
            });
        }
        Ok(rows)
    }

    /// Combine multiple partial [`AggregateState`] values into one merged state.
    pub fn merge_states(&self, states: &[AggregateState]) -> Result<AggregateState> {
        merge_states(states)
    }

    /// Export all MV definitions and group states as JSON bytes for stateless S3 persistence.
    pub fn export_state_bytes(&self) -> Result<Vec<u8>> {
        let guard = self
            .mvs
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut names: Vec<&String> = guard.keys().collect();
        names.sort();
        let mut arr = Vec::with_capacity(names.len());
        for name in names {
            let mv = &guard[name];
            let mut obj = BTreeMap::new();
            obj.insert("def".into(), mv.def.to_json());
            obj.insert("has_retraction".into(), JsonValue::Bool(mv.has_retraction));
            obj.insert("coverage_valid".into(), JsonValue::Bool(mv.coverage_valid));
            obj.insert(
                "groups".into(),
                JsonValue::Array(mv.groups.iter().map(|(k, e)| e.to_json(k)).collect()),
            );
            arr.push(JsonValue::Object(obj));
        }
        let mut root = BTreeMap::new();
        root.insert("version".into(), JsonValue::Int(1));
        root.insert("views".into(), JsonValue::Array(arr));
        Ok(JsonValue::Object(root).to_canonical_string().into_bytes())
    }

    /// Hydrate MVs from bytes produced by [`Self::export_state_bytes`].
    pub fn import_state_bytes(&self, bytes: &[u8]) -> Result<()> {
        let text = std::str::from_utf8(bytes).map_err(|e| DbError::Corruption(e.to_string()))?;
        let parsed = json::parse(text)?;
        let mut fresh = HashMap::new();
        if let Some(arr) = parsed.get("views").and_then(|x| x.as_array()) {
            for item in arr {
                let def_val = item
                    .get("def")
                    .ok_or_else(|| DbError::Corruption("exported MV missing def".into()))?;
                let def = MaterializedViewDef::from_json(def_val)?;
                validate_identifier(&def.name)?;
                let mut loaded = LoadedMv::new(def);
                if let Some(hr) = item.get("has_retraction").and_then(|x| x.as_bool()) {
                    loaded.has_retraction = hr;
                }
                if let Some(cv) = item.get("coverage_valid").and_then(|x| x.as_bool()) {
                    loaded.coverage_valid = cv;
                }
                if let Some(garr) = item.get("groups").and_then(|x| x.as_array()) {
                    for g in garr {
                        let (k, e) = MvGroupEntry::from_json(g, loaded.def.aggregates.len())?;
                        loaded.groups.insert(k, e);
                    }
                }
                fresh.insert(loaded.def.name.clone(), loaded);
            }
        }
        let mut guard = self
            .mvs
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        *guard = fresh;
        self.mv_count.store(guard.len(), AtomicOrdering::Release);
        self.persist_catalog_locked(&guard)?;
        for (name, mv) in guard.iter() {
            self.write_mv_state_file(name, &mv.encode_state_bin())?;
            init_mv_wal_file(&self.wal_path(name))?;
        }
        Ok(())
    }

    fn state_path(&self, mv_name: &str) -> PathBuf {
        self.states_dir.join(format!("{mv_name}.bin"))
    }

    fn wal_path(&self, mv_name: &str) -> PathBuf {
        self.states_dir.join(format!("{mv_name}.wal"))
    }

    fn write_mv_state_file(&self, mv_name: &str, plain_state_bin: &[u8]) -> Result<()> {
        let disk_bytes = if let Some(ref kr) = self.active_master_key_ring() {
            kr.encrypt(&mv_state_aad(mv_name), plain_state_bin)?
        } else {
            plain_state_bin.to_vec()
        };
        atomic_write_bytes(&self.state_path(mv_name), &disk_bytes)
    }

    fn append_mv_wal_delta(
        &self,
        mv_name: &str,
        wal_seq: u64,
        plain_payload: &[u8],
        sync_wal: bool,
    ) -> Result<()> {
        let disk_payload = if let Some(ref kr) = self.active_master_key_ring() {
            kr.encrypt(&mv_wal_aad(mv_name, wal_seq), plain_payload)?
        } else {
            plain_payload.to_vec()
        };
        append_mv_wal_frame_opts(&self.wal_path(mv_name), wal_seq, &disk_payload, sync_wal)
    }

    fn persist_catalog_locked(&self, mvs: &HashMap<String, LoadedMv>) -> Result<()> {
        let mut sorted: Vec<&MaterializedViewDef> = mvs.values().map(|m| &m.def).collect();
        sorted.sort_by(|a, b| a.name.cmp(&b.name));
        let mut root = BTreeMap::new();
        root.insert("version".into(), JsonValue::Int(1));
        root.insert(
            "views".into(),
            JsonValue::Array(sorted.into_iter().map(|d| d.to_json()).collect()),
        );
        let payload = JsonValue::Object(root).to_canonical_string().into_bytes();
        let disk_bytes = if let Some(ref kr) = self.active_master_key_ring() {
            kr.encrypt(MV_CATALOG_AAD, &payload)?
        } else {
            payload
        };
        atomic_write_bytes(&self.data_dir.join("mv_catalog.json"), &disk_bytes)
    }
}

const MV_CATALOG_AAD: &[u8] = b"trajectdb:mv:catalog";

#[inline]
fn mv_state_aad(mv_name: &str) -> Vec<u8> {
    format!("trajectdb:mv:state:{mv_name}").into_bytes()
}

#[inline]
fn mv_wal_aad(mv_name: &str, wal_seq: u64) -> Vec<u8> {
    format!("trajectdb:mv:wal:{mv_name}:{wal_seq}").into_bytes()
}

enum MvLoadOutcome<T> {
    Loaded(T),
    FailClosed(DbError),
    LegacyCorrupt(DbError),
}

fn find_mv_key(mvs: &HashMap<String, LoadedMv>, name_or_target: &str) -> Option<String> {
    if mvs.contains_key(name_or_target) {
        return Some(name_or_target.to_string());
    }
    mvs.values()
        .find(|m| m.def.target_table.as_deref() == Some(name_or_target))
        .map(|m| m.def.name.clone())
}

fn load_mv_catalog_defs(
    catalog_path: &Path,
    active_kr: Option<&KeyRing>,
) -> MvLoadOutcome<Vec<MaterializedViewDef>> {
    let raw = match fs::read(catalog_path) {
        Ok(b) => b,
        Err(e) => return MvLoadOutcome::FailClosed(DbError::Io(e)),
    };
    let is_env = is_aead_envelope(&raw);
    let plain = if is_env {
        let Some(kr) = active_kr else {
            return MvLoadOutcome::FailClosed(DbError::Corruption(
                "mv_catalog.json is AEAD-encrypted but no KMS KeyRing was provided".into(),
            ));
        };
        match kr.decrypt(MV_CATALOG_AAD, &raw) {
            Ok(p) => p,
            Err(e) => return MvLoadOutcome::FailClosed(e),
        }
    } else if active_kr.is_some() {
        return MvLoadOutcome::FailClosed(DbError::Corruption(
            "plaintext or tampered mv_catalog.json rejected while KMS KeyRing is configured".into(),
        ));
    } else {
        raw
    };
    let text = match String::from_utf8(plain) {
        Ok(s) => s,
        Err(e) => {
            let err = DbError::Corruption(format!("mv_catalog.json invalid UTF-8: {e}"));
            return if is_env {
                MvLoadOutcome::FailClosed(err)
            } else {
                MvLoadOutcome::LegacyCorrupt(err)
            };
        }
    };
    let parsed = match json::parse(&text) {
        Ok(v) => v,
        Err(e) => {
            return if is_env {
                MvLoadOutcome::FailClosed(e)
            } else {
                MvLoadOutcome::LegacyCorrupt(e)
            };
        }
    };
    let mut list = Vec::new();
    if let Some(arr) = parsed.get("views").and_then(|x| x.as_array()) {
        for item in arr {
            match MaterializedViewDef::from_json(item) {
                Ok(def) => list.push(def),
                Err(e) => {
                    return if is_env {
                        MvLoadOutcome::FailClosed(e)
                    } else {
                        MvLoadOutcome::LegacyCorrupt(e)
                    };
                }
            }
        }
    }
    MvLoadOutcome::Loaded(list)
}

fn load_mv_state_file(
    state_path: &Path,
    loaded: &mut LoadedMv,
    active_kr: Option<&KeyRing>,
) -> MvLoadOutcome<()> {
    let raw = match fs::read(state_path) {
        Ok(b) => b,
        Err(e) => return MvLoadOutcome::FailClosed(DbError::Io(e)),
    };
    let is_env = is_aead_envelope(&raw);
    let plain = if is_env {
        let Some(kr) = active_kr else {
            return MvLoadOutcome::FailClosed(DbError::Corruption(format!(
                "MV '{}' state file is AEAD-encrypted but no KMS KeyRing was provided",
                loaded.def.name
            )));
        };
        match kr.decrypt(&mv_state_aad(&loaded.def.name), &raw) {
            Ok(p) => p,
            Err(e) => return MvLoadOutcome::FailClosed(e),
        }
    } else if active_kr.is_some() {
        return MvLoadOutcome::FailClosed(DbError::Corruption(format!(
            "plaintext or tampered MV '{}' state file rejected while KMS KeyRing is configured",
            loaded.def.name
        )));
    } else {
        raw
    };
    match loaded.load_state_bin(&plain) {
        Ok(()) => MvLoadOutcome::Loaded(()),
        Err(e) => {
            if is_env {
                MvLoadOutcome::FailClosed(e)
            } else {
                MvLoadOutcome::LegacyCorrupt(e)
            }
        }
    }
}

fn init_mv_wal_file(path: &Path) -> Result<()> {
    let mut buf = [0u8; MV_WAL_HEADER_LEN];
    buf[0..4].copy_from_slice(MV_WAL_MAGIC);
    buf[4..8].copy_from_slice(&MV_WAL_VERSION.to_le_bytes());
    atomic_write_bytes(path, &buf)
}

fn append_mv_wal_frame_opts(
    path: &Path,
    wal_seq: u64,
    payload: &[u8],
    sync_wal: bool,
) -> Result<()> {
    if !path.exists() {
        init_mv_wal_file(path)?;
    }
    let payload_len: u32 = payload
        .len()
        .try_into()
        .map_err(|_| DbError::PayloadTooLarge("MV WAL delta exceeds u32 length".into()))?;
    let checksum = crc32c(payload);
    let mut frame = Vec::with_capacity(16 + payload.len());
    frame.extend_from_slice(&wal_seq.to_le_bytes());
    frame.extend_from_slice(&payload_len.to_le_bytes());
    frame.extend_from_slice(&checksum.to_le_bytes());
    frame.extend_from_slice(payload);

    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    f.write_all(&frame)?;
    if sync_wal {
        f.sync_data()?;
    }
    Ok(())
}

fn replay_mv_wal_file(
    path: &Path,
    checkpoint_wal_seq: u64,
    mv: &mut LoadedMv,
    active_kr: Option<&KeyRing>,
) -> MvLoadOutcome<()> {
    let mut f = match OpenOptions::new().read(true).write(true).open(path) {
        Ok(f) => f,
        Err(e) => return MvLoadOutcome::FailClosed(DbError::Io(e)),
    };
    let file_len = match f.metadata() {
        Ok(m) => m.len(),
        Err(e) => return MvLoadOutcome::FailClosed(DbError::Io(e)),
    };
    if file_len < MV_WAL_HEADER_LEN as u64 {
        if active_kr.is_some() {
            return MvLoadOutcome::FailClosed(DbError::Corruption(format!(
                "MV WAL '{}' truncated header while KMS KeyRing is configured",
                path.display()
            )));
        }
        return match init_mv_wal_file(path) {
            Ok(()) => MvLoadOutcome::Loaded(()),
            Err(e) => MvLoadOutcome::LegacyCorrupt(e),
        };
    }
    let mut hdr = [0u8; MV_WAL_HEADER_LEN];
    if let Err(e) = f.read_exact(&mut hdr) {
        return MvLoadOutcome::FailClosed(DbError::Io(e));
    }
    if &hdr[0..4] != MV_WAL_MAGIC {
        let err = DbError::Corruption(format!("MV WAL '{}' invalid magic", path.display()));
        return if active_kr.is_some() {
            MvLoadOutcome::FailClosed(err)
        } else {
            MvLoadOutcome::LegacyCorrupt(err)
        };
    }
    let ver = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    if ver != MV_WAL_VERSION {
        let err = DbError::Corruption(format!("unsupported MV WAL version {ver}"));
        return if active_kr.is_some() {
            MvLoadOutcome::FailClosed(err)
        } else {
            MvLoadOutcome::LegacyCorrupt(err)
        };
    }

    let mut valid_offset = MV_WAL_HEADER_LEN as u64;
    loop {
        let mut fhdr = [0u8; 16];
        match f.read_exact(&mut fhdr) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                if valid_offset < file_len
                    && let Err(ioe) = f.set_len(valid_offset).and_then(|_| f.sync_data())
                {
                    return MvLoadOutcome::FailClosed(DbError::Io(ioe));
                }
                break;
            }
            Err(e) => return MvLoadOutcome::FailClosed(DbError::Io(e)),
        }
        let frame_seq = u64::from_le_bytes([
            fhdr[0], fhdr[1], fhdr[2], fhdr[3], fhdr[4], fhdr[5], fhdr[6], fhdr[7],
        ]);
        let payload_len = u32::from_le_bytes([fhdr[8], fhdr[9], fhdr[10], fhdr[11]]) as usize;
        let expected_crc = u32::from_le_bytes([fhdr[12], fhdr[13], fhdr[14], fhdr[15]]);
        if valid_offset + 16 + payload_len as u64 > file_len {
            if let Err(ioe) = f.set_len(valid_offset).and_then(|_| f.sync_data()) {
                return MvLoadOutcome::FailClosed(DbError::Io(ioe));
            }
            break;
        }
        let mut payload = vec![0u8; payload_len];
        if let Err(e) = f.read_exact(&mut payload) {
            return MvLoadOutcome::FailClosed(DbError::Io(e));
        }
        if crc32c(&payload) != expected_crc {
            if active_kr.is_some() || is_aead_envelope(&payload) {
                return MvLoadOutcome::FailClosed(DbError::Corruption(format!(
                    "MV '{}' WAL frame {frame_seq} CRC32C mismatch (possible tamper)",
                    mv.def.name
                )));
            }
            if let Err(ioe) = f.set_len(valid_offset).and_then(|_| f.sync_data()) {
                return MvLoadOutcome::FailClosed(DbError::Io(ioe));
            }
            break;
        }
        let is_env = is_aead_envelope(&payload);
        let plain = if is_env {
            let Some(kr) = active_kr else {
                return MvLoadOutcome::FailClosed(DbError::Corruption(format!(
                    "MV '{}' WAL frame {frame_seq} is AEAD-encrypted but no KMS KeyRing was provided",
                    mv.def.name
                )));
            };
            match kr.decrypt(&mv_wal_aad(&mv.def.name, frame_seq), &payload) {
                Ok(p) => p,
                Err(e) => return MvLoadOutcome::FailClosed(e),
            }
        } else if active_kr.is_some() {
            return MvLoadOutcome::FailClosed(DbError::Corruption(format!(
                "plaintext MV '{}' WAL frame {frame_seq} rejected while KMS KeyRing is configured",
                mv.def.name
            )));
        } else {
            payload
        };
        if frame_seq >= checkpoint_wal_seq {
            if let Err(e) = mv.apply_wal_delta_payload(&plain) {
                return if is_env || active_kr.is_some() {
                    MvLoadOutcome::FailClosed(e)
                } else {
                    MvLoadOutcome::LegacyCorrupt(e)
                };
            }
            if frame_seq >= mv.wal_seq {
                mv.wal_seq = frame_seq.saturating_add(1);
            }
            mv.batches_since_checkpoint += 1;
        }
        valid_offset += 16 + payload_len as u64;
        if let Err(e) = f.seek(SeekFrom::Start(valid_offset)) {
            return MvLoadOutcome::FailClosed(DbError::Io(e));
        }
    }
    MvLoadOutcome::Loaded(())
}

fn json_value_matches_scope(val: &JsonValue, expected: &str) -> bool {
    match val {
        JsonValue::String(s) => !s.trim().is_empty() && s.trim().eq_ignore_ascii_case(expected),
        JsonValue::Int(i) => i.to_string() == expected,
        JsonValue::Bool(b) => b.to_string().eq_ignore_ascii_case(expected),
        JsonValue::Float(f) if f.is_finite() => f.to_string() == expected,
        _ => false,
    }
}

fn json_map_ci_matches_any(
    map: &BTreeMap<String, JsonValue>,
    keys: &[&str],
    expected: &str,
) -> bool {
    let exp = expected.trim();
    if exp.is_empty() {
        return false;
    }
    for &key in keys {
        if let Some(v) = map.get(key)
            && json_value_matches_scope(v, exp)
        {
            return true;
        }
    }
    map.iter().any(|(k, v)| {
        keys.iter().any(|&key| k.eq_ignore_ascii_case(key)) && json_value_matches_scope(v, exp)
    })
}

fn span_attr_ci_matches_any(span: &Span, keys: &[&str], expected: &str) -> bool {
    json_map_ci_matches_any(&span.attributes, keys, expected)
}

fn span_matches_rls_predicate(span: &Span, col: &str, expected: &str) -> bool {
    let exp = expected.trim();
    if exp.is_empty() {
        return false;
    }
    let trimmed_col = col.trim();
    let stripped_attr = trimmed_col
        .strip_prefix("attributes.")
        .or_else(|| trimmed_col.strip_prefix("attr:"));
    if let Some(ak) = stripped_attr {
        return span_attr_ci_matches_any(span, &[ak], exp);
    }
    match trimmed_col.to_ascii_lowercase().as_str() {
        "project_id" => {
            span_attr_ci_matches_any(span, &["project_id", "project.id", "fi.project_id"], exp)
        }
        "tenant_id" => span_attr_ci_matches_any(span, &["tenant_id", "tenant.id"], exp),
        "org_id" => span_attr_ci_matches_any(span, &["org_id", "org.id"], exp),
        "workspace_id" => span_attr_ci_matches_any(span, &["workspace_id", "workspace.id"], exp),
        "user_id" => {
            (!span.user_id.is_empty() && span.user_id.eq_ignore_ascii_case(exp))
                || span_attr_ci_matches_any(span, &["user_id"], exp)
        }
        "agent_name" => {
            (!span.agent_name.is_empty() && span.agent_name.eq_ignore_ascii_case(exp))
                || span_attr_ci_matches_any(span, &["agent_name"], exp)
        }
        "session_id" | "trace_session_id" => {
            (!span.session_id.is_empty() && span.session_id.eq_ignore_ascii_case(exp))
                || span_attr_ci_matches_any(span, &["trace_session_id", "session_id"], exp)
        }
        "conversation_id" => {
            (!span.conversation_id.is_empty() && span.conversation_id.eq_ignore_ascii_case(exp))
                || span_attr_ci_matches_any(span, &["conversation_id"], exp)
        }
        "environment" => {
            span_attr_ci_matches_any(span, &["environment", "env", "deployment.environment"], exp)
        }
        "name" => {
            (!span.name.is_empty() && span.name.eq_ignore_ascii_case(exp))
                || span_attr_ci_matches_any(span, &["name"], exp)
        }
        "model" => {
            (!span.model.is_empty() && span.model.eq_ignore_ascii_case(exp))
                || span_attr_ci_matches_any(span, &["model"], exp)
        }
        "provider" => {
            (!span.provider.is_empty() && span.provider.eq_ignore_ascii_case(exp))
                || span_attr_ci_matches_any(span, &["provider"], exp)
        }
        "experiment_id" => {
            (!span.experiment_id.is_empty() && span.experiment_id.eq_ignore_ascii_case(exp))
                || span_attr_ci_matches_any(span, &["experiment_id"], exp)
        }
        "dataset_item_id" => {
            (!span.dataset_item_id.is_empty() && span.dataset_item_id.eq_ignore_ascii_case(exp))
                || span_attr_ci_matches_any(span, &["dataset_item_id"], exp)
        }
        "tool_name" => {
            (!span.tool_name.is_empty() && span.tool_name.eq_ignore_ascii_case(exp))
                || span_attr_ci_matches_any(span, &["tool_name"], exp)
        }
        "generation_id" => {
            (!span.generation_id.is_empty() && span.generation_id.eq_ignore_ascii_case(exp))
                || span_attr_ci_matches_any(span, &["generation_id"], exp)
        }
        "rollout_group_id" => {
            (!span.rollout_group_id.is_empty() && span.rollout_group_id.eq_ignore_ascii_case(exp))
                || span_attr_ci_matches_any(span, &["rollout_group_id"], exp)
        }
        "embodiment_id" => {
            (!span.embodiment_id.is_empty() && span.embodiment_id.eq_ignore_ascii_case(exp))
                || span_attr_ci_matches_any(span, &["embodiment_id"], exp)
        }
        "trace_id" => {
            span.trace_id.to_hex().eq_ignore_ascii_case(exp)
                || span.display_trace_id().eq_ignore_ascii_case(exp)
        }
        "kind" | "observation_type" => span.kind.as_str().eq_ignore_ascii_case(exp),
        "status" | "status_code" => span.status.as_str().eq_ignore_ascii_case(exp),
        _ => span_attr_ci_matches_any(span, &[trimmed_col], exp),
    }
}

fn score_matches_rls_predicate(
    score: &EvalScore,
    meta: Option<&BTreeMap<String, JsonValue>>,
    col: &str,
    expected: &str,
) -> bool {
    let exp = expected.trim();
    if exp.is_empty() {
        return false;
    }
    let trimmed_col = col.trim();
    let meta_hit = |keys: &[&str]| meta.is_some_and(|m| json_map_ci_matches_any(m, keys, exp));
    match trimmed_col.to_ascii_lowercase().as_str() {
        "project_id" => meta_hit(&["project_id", "project.id", "fi.project_id"]),
        "tenant_id" => meta_hit(&["tenant_id", "tenant.id"]),
        "org_id" => meta_hit(&["org_id", "org.id"]),
        "workspace_id" => meta_hit(&["workspace_id", "workspace.id"]),
        "user_id" => meta_hit(&["user_id"]),
        "evaluator_name" | "name" | "eval_name" | "custom_eval_config_id" => {
            score.name.eq_ignore_ascii_case(exp) || meta_hit(&["evaluator_name", "name"])
        }
        "evaluator_version" => {
            score.evaluator_version.eq_ignore_ascii_case(exp) || meta_hit(&["evaluator_version"])
        }
        "trace_id" => score.trace_id.to_hex().eq_ignore_ascii_case(exp) || meta_hit(&["trace_id"]),
        "span_id" | "observation_span_id" => {
            score
                .span_id
                .is_some_and(|id| id.to_hex().eq_ignore_ascii_case(exp))
                || meta_hit(&["span_id"])
        }
        "score_id" | "id" => score.score_id.eq_ignore_ascii_case(exp),
        "experiment_id" => {
            score.experiment_id.eq_ignore_ascii_case(exp) || meta_hit(&["experiment_id"])
        }
        "dataset_item_id" => {
            score.dataset_item_id.eq_ignore_ascii_case(exp) || meta_hit(&["dataset_item_id"])
        }
        "source" => score.source.as_str().eq_ignore_ascii_case(exp),
        "value_cat" | "output_str" => score
            .value_cat
            .as_deref()
            .is_some_and(|c| c.eq_ignore_ascii_case(exp)),
        _ => meta_hit(&[trimmed_col]),
    }
}

trait RowAccessor {
    fn get_value(&self, field: &str) -> Option<JsonValue>;
    fn get_attribute(&self, key: &str) -> Option<JsonValue> {
        self.get_value(key)
    }
    fn matches_mv_scope(&self, def: &MaterializedViewDef) -> bool;
}

struct SpanAccessor<'a>(&'a Span);

impl RowAccessor for SpanAccessor<'_> {
    fn matches_mv_scope(&self, def: &MaterializedViewDef) -> bool {
        def.span_matches_live_scope(self.0)
    }
    fn get_value(&self, field: &str) -> Option<JsonValue> {
        let s = self.0;
        if field == "1" {
            return Some(JsonValue::Int(1));
        }
        if let Some(attr_key) = field
            .strip_prefix("attr:")
            .or_else(|| field.strip_prefix("attributes."))
        {
            return s.attributes.get(attr_key).cloned();
        }
        match field {
            "trace_id" => Some(JsonValue::String(s.display_trace_id().into_owned())),
            "span_id" => Some(JsonValue::String(s.display_span_id().into_owned())),
            "parent_span_id" => s
                .display_parent_span_id()
                .map(|p| JsonValue::String(p.into_owned())),
            "project_id" => s
                .attributes
                .get("project_id")
                .or_else(|| s.attributes.get("project.id"))
                .or_else(|| s.attributes.get("fi.project_id"))
                .cloned()
                .or_else(|| Some(JsonValue::String(String::new()))),
            "session_id" | "trace_session_id" => {
                if !s.session_id.is_empty() {
                    Some(JsonValue::String(s.session_id.clone()))
                } else {
                    s.attributes
                        .get("trace_session_id")
                        .or_else(|| s.attributes.get("session_id"))
                        .cloned()
                }
            }
            "conversation_id" => Some(JsonValue::String(s.conversation_id.clone())),
            "user_id" => Some(JsonValue::String(s.user_id.clone())),
            "agent_name" => Some(JsonValue::String(s.agent_name.clone())),
            "agent_version" => Some(JsonValue::String(s.agent_version.clone())),
            "generation_id" => Some(JsonValue::String(s.generation_id.clone())),
            "rollout_group_id" => Some(JsonValue::String(s.rollout_group_id.clone())),
            "embodiment_id" => Some(JsonValue::String(s.embodiment_id.clone())),
            "name" => Some(JsonValue::String(s.name.clone())),
            "operation_name" => Some(JsonValue::String(s.operation_name.clone())),
            "kind" | "observation_type" => Some(JsonValue::String(s.kind.as_str().to_string())),
            "provider" => Some(JsonValue::String(s.provider.clone())),
            "model" => Some(JsonValue::String(s.model.clone())),
            "status" | "status_code" => Some(JsonValue::String(s.status.as_str().to_string())),
            "status_message" => Some(JsonValue::String(s.status_message.clone())),
            "finish_reason" => Some(JsonValue::String(s.finish_reason.clone())),
            "start_time" | "start_ns" => Some(JsonValue::Int(s.start_ns as i64)),
            "end_time" | "end_ns" => Some(JsonValue::Int(s.end_ns as i64)),
            "duration_ns" => Some(JsonValue::Int(s.duration_ns() as i64)),
            "duration_ms" | "latency_ms" => Some(JsonValue::Float(s.duration_ms())),
            "input_tokens" | "prompt_tokens" => Some(JsonValue::Int(s.input_tokens as i64)),
            "output_tokens" | "completion_tokens" => Some(JsonValue::Int(s.output_tokens as i64)),
            "total_tokens" => Some(JsonValue::Int(s.total_tokens() as i64)),
            "cache_read_tokens" => Some(JsonValue::Int(s.cache_read_tokens as i64)),
            "cache_write_tokens" => Some(JsonValue::Int(s.cache_write_tokens as i64)),
            "reasoning_tokens" => Some(JsonValue::Int(s.reasoning_tokens as i64)),
            "cost" | "cost_usd" => Some(JsonValue::Float(s.cost_usd)),
            "step_index" => Some(JsonValue::Int(s.step_index as i64)),
            "tool_name" => Some(JsonValue::String(s.tool_name.clone())),
            "mcp_method" => Some(JsonValue::String(s.mcp_method.clone())),
            "experiment_id" => Some(JsonValue::String(s.experiment_id.clone())),
            "dataset_item_id" => Some(JsonValue::String(s.dataset_item_id.clone())),
            "is_deleted" => Some(
                s.attributes
                    .get("is_deleted")
                    .cloned()
                    .unwrap_or(JsonValue::Int(0)),
            ),
            other => s.attributes.get(other).cloned(),
        }
    }

    fn get_attribute(&self, key: &str) -> Option<JsonValue> {
        self.0.attributes.get(key).cloned()
    }
}

struct ScoreAccessor<'a>(&'a EvalScore);

impl RowAccessor for ScoreAccessor<'_> {
    fn matches_mv_scope(&self, def: &MaterializedViewDef) -> bool {
        def.score_matches_live_scope(self.0)
    }
    fn get_value(&self, field: &str) -> Option<JsonValue> {
        let sc = self.0;
        if field == "1" {
            return Some(JsonValue::Int(1));
        }
        match field {
            "score_id" | "id" => Some(JsonValue::String(sc.score_id.clone())),
            "trace_id" => Some(JsonValue::String(sc.trace_id.to_hex())),
            "span_id" | "observation_span_id" => {
                sc.span_id.map(|id| JsonValue::String(id.to_hex()))
            }
            "name" | "eval_name" | "custom_eval_config_id" => {
                Some(JsonValue::String(sc.name.clone()))
            }
            "value_num" | "output_float" | "score" => {
                sc.effective_numeric().map(JsonValue::Float)
            }
            "value_bool" | "output_bool" | "passed" => sc
                .effective_pass()
                .map(|b| JsonValue::Int(if b { 1 } else { 0 })),
            "value_cat" | "output_str" => sc.value_cat.clone().map(JsonValue::String),
            "source" => Some(JsonValue::String(sc.source.as_str().to_string())),
            "evaluator_version" => Some(JsonValue::String(sc.evaluator_version.clone())),
            "rationale" => Some(JsonValue::String(sc.rationale.clone())),
            "experiment_id" => Some(JsonValue::String(sc.experiment_id.clone())),
            "dataset_item_id" => Some(JsonValue::String(sc.dataset_item_id.clone())),
            "created_at" | "created_ns" | "start_time" => {
                Some(JsonValue::Int(sc.created_ns as i64))
            }
            "version_ns" => Some(JsonValue::Int(sc.version_ns as i64)),
            "error" => {
                let is_err = sc
                    .value_cat
                    .as_deref()
                    .is_some_and(|c| c.eq_ignore_ascii_case("error"));
                Some(JsonValue::Int(if is_err { 1 } else { 0 }))
            }
            "is_deleted" => Some(JsonValue::Int(0)),
            _ => None,
        }
    }
}

struct CustomRowAccessor<'a>(&'a CustomRow);

impl RowAccessor for CustomRowAccessor<'_> {
    fn matches_mv_scope(&self, def: &MaterializedViewDef) -> bool {
        def.custom_row_matches_live_scope(self.0)
    }
    fn get_value(&self, field: &str) -> Option<JsonValue> {
        if field == "1" {
            return Some(JsonValue::Int(1));
        }
        self.0.get(field).cloned()
    }
}

/// Evaluate a nested ClickHouse MV expression against a [`Span`] (P0 #13).
pub fn eval_mv_expr_on_span(expr: &str, span: &Span) -> Option<JsonValue> {
    eval_mv_expr(expr, &SpanAccessor(span))
}

/// Evaluate a nested ClickHouse MV expression against a [`CustomRow`] (P0 #13).
pub fn eval_mv_expr_on_row(expr: &str, row: &CustomRow) -> Option<JsonValue> {
    eval_mv_expr(expr, &CustomRowAccessor(row))
}

/// Recursive evaluator for ClickHouse MV expressions (`toInt64(...)`,
/// `toFloat64(...)`, `toUInt64(...)`, `toString(...)`, `coalesce(...)`,
/// `ifNull(...)`, `if(cond, a, b)`, `toStartOfMinute`/`Hour`/`Day`,
/// `toStartOfInterval(ts, INTERVAL N UNIT)`, literals, and `+`/`-`/`*`/`/`).
fn eval_mv_expr(expr: &str, row: &dyn RowAccessor) -> Option<JsonValue> {
    eval_mv_expr_depth(expr, row, 0)
}

fn eval_mv_expr_depth(raw: &str, row: &dyn RowAccessor, depth: usize) -> Option<JsonValue> {
    if depth > 16 {
        return None;
    }
    let s = strip_outer_parens(raw.trim());
    if s.is_empty() {
        return None;
    }

    // String literal
    if s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2 {
        return Some(JsonValue::String(s[1..s.len() - 1].replace("''", "'")));
    }
    // Null / bool / numeric literals
    if s.eq_ignore_ascii_case("null") {
        return Some(JsonValue::Null);
    }
    if s.eq_ignore_ascii_case("true") {
        return Some(JsonValue::Bool(true));
    }
    if s.eq_ignore_ascii_case("false") {
        return Some(JsonValue::Bool(false));
    }
    if let Ok(i) = s.parse::<i64>() {
        return Some(JsonValue::Int(i));
    }
    if let Ok(f) = s.parse::<f64>()
        && f.is_finite()
    {
        return Some(JsonValue::Float(f));
    }

    // Function call `func(arg1, arg2, ...)`
    if let Some((func_name, inner)) = split_func_call(s) {
        let args = split_expr_args(inner);
        let lower = func_name.to_ascii_lowercase();
        match lower.as_str() {
            "toint64" | "toint32" | "toint16" | "toint8" | "toint64orzero" => {
                let v = args
                    .first()
                    .and_then(|a| eval_mv_expr_depth(a, row, depth + 1))?;
                return v
                    .as_i64()
                    .or_else(|| v.as_f64().map(|f| f as i64))
                    .or_else(|| v.as_bool().map(|b| if b { 1 } else { 0 }))
                    .map(JsonValue::Int);
            }
            "touint64" | "touint32" | "touint16" | "touint8" | "touint64orzero" => {
                let v = args
                    .first()
                    .and_then(|a| eval_mv_expr_depth(a, row, depth + 1))?;
                let u = v
                    .as_u64()
                    .or_else(|| v.as_i64().map(|i| i.max(0) as u64))
                    .or_else(|| v.as_f64().map(|f| f.max(0.0) as u64))
                    .or_else(|| v.as_bool().map(|b| if b { 1 } else { 0 }))?;
                return Some(JsonValue::Int(u as i64));
            }
            "tofloat64" | "tofloat32" | "tofloat64orzero" => {
                let v = args
                    .first()
                    .and_then(|a| eval_mv_expr_depth(a, row, depth + 1))?;
                return v
                    .as_f64()
                    .or_else(|| v.as_bool().map(|b| if b { 1.0 } else { 0.0 }))
                    .map(JsonValue::Float);
            }
            "tostring" => {
                let v = args
                    .first()
                    .and_then(|a| eval_mv_expr_depth(a, row, depth + 1))?;
                return Some(match v {
                    JsonValue::String(st) => JsonValue::String(st),
                    JsonValue::Null => JsonValue::String(String::new()),
                    other => JsonValue::String(other.to_canonical_string()),
                });
            }
            "coalesce" | "ifnull" => {
                for a in &args {
                    if let Some(v) = eval_mv_expr_depth(a, row, depth + 1)
                        && !matches!(v, JsonValue::Null)
                    {
                        return Some(v);
                    }
                }
                return Some(JsonValue::Null);
            }
            "if" if args.len() == 3 => {
                let cond = eval_mv_condition(args[0], row, depth + 1);
                return if cond {
                    eval_mv_expr_depth(args[1], row, depth + 1)
                } else {
                    eval_mv_expr_depth(args[2], row, depth + 1)
                };
            }
            "tostartofminute" => {
                let v = args
                    .first()
                    .and_then(|a| eval_mv_expr_depth(a, row, depth + 1))?;
                let ns = normalize_timestamp_ns(&v)?;
                return Some(JsonValue::Int(
                    TimeBucketGranularity::Minute.floor_ns(ns) as i64
                ));
            }
            "tostartofhour" => {
                let v = args
                    .first()
                    .and_then(|a| eval_mv_expr_depth(a, row, depth + 1))?;
                let ns = normalize_timestamp_ns(&v)?;
                return Some(JsonValue::Int(
                    TimeBucketGranularity::Hour.floor_ns(ns) as i64
                ));
            }
            "tostartofday" => {
                let v = args
                    .first()
                    .and_then(|a| eval_mv_expr_depth(a, row, depth + 1))?;
                let ns = normalize_timestamp_ns(&v)?;
                return Some(JsonValue::Int(
                    TimeBucketGranularity::Day.floor_ns(ns) as i64
                ));
            }
            "tostartofinterval" if args.len() == 2 => {
                let v = eval_mv_expr_depth(args[0], row, depth + 1)?;
                let ns = normalize_timestamp_ns(&v)?;
                let secs = parse_interval_secs(args[1])?;
                return Some(JsonValue::Int(
                    TimeBucketGranularity::IntervalSecs(secs).floor_ns(ns) as i64,
                ));
            }
            "empty" => {
                let v = args
                    .first()
                    .and_then(|a| eval_mv_expr_depth(a, row, depth + 1));
                let is_empty = match v {
                    None | Some(JsonValue::Null) => true,
                    Some(JsonValue::String(s)) => s.is_empty(),
                    Some(JsonValue::Array(a)) => a.is_empty(),
                    _ => false,
                };
                return Some(JsonValue::Int(if is_empty { 1 } else { 0 }));
            }
            "notempty" => {
                let v = args
                    .first()
                    .and_then(|a| eval_mv_expr_depth(a, row, depth + 1));
                let is_non_empty = match v {
                    None | Some(JsonValue::Null) => false,
                    Some(JsonValue::String(s)) => !s.is_empty(),
                    Some(JsonValue::Array(a)) => !a.is_empty(),
                    _ => true,
                };
                return Some(JsonValue::Int(if is_non_empty { 1 } else { 0 }));
            }
            _ => {}
        }
    }

    // Binary arithmetic (+, -, *, /) outside quotes & parens
    if let Some((lhs, op, rhs)) = split_top_level_arith(s) {
        let lv = eval_mv_expr_depth(lhs, row, depth + 1)?.as_f64()?;
        let rv = eval_mv_expr_depth(rhs, row, depth + 1)?.as_f64()?;
        let res = match op {
            '+' => lv + rv,
            '-' => lv - rv,
            '*' => lv * rv,
            '/' => {
                if rv.abs() <= f64::EPSILON {
                    return Some(JsonValue::Null);
                }
                lv / rv
            }
            _ => return None,
        };
        if res.is_finite() {
            return Some(JsonValue::Float(res));
        }
        return Some(JsonValue::Null);
    }

    // Fallback: direct column / attribute lookup (strip optional backticks)
    let col = s.trim_matches('`');
    row.get_value(col)
}

fn eval_mv_condition(raw: &str, row: &dyn RowAccessor, depth: usize) -> bool {
    let s = strip_outer_parens(raw.trim());
    let upper = s.to_ascii_uppercase();
    if let Some(pos) = upper.rfind(" IS NOT NULL") {
        let lhs = &s[..pos];
        return eval_mv_expr_depth(lhs, row, depth + 1)
            .is_some_and(|v| !matches!(v, JsonValue::Null));
    }
    if let Some(pos) = upper.rfind(" IS NULL") {
        let lhs = &s[..pos];
        return eval_mv_expr_depth(lhs, row, depth + 1)
            .is_none_or(|v| matches!(v, JsonValue::Null));
    }
    for op in [">=", "<=", "!=", "<>", "=", ">", "<"] {
        if let Some((lhs, rhs)) = split_top_level_op(s, op) {
            let lv = eval_mv_expr_depth(lhs, row, depth + 1);
            let rv = eval_mv_expr_depth(rhs, row, depth + 1);
            return match op {
                "=" => match (lv, rv) {
                    (Some(l), Some(r)) => json_values_equal(&l, &r),
                    _ => false,
                },
                "!=" | "<>" => match (lv, rv) {
                    (Some(l), Some(r)) => !json_values_equal(&l, &r),
                    _ => true,
                },
                ">" => lv
                    .and_then(|v| v.as_f64())
                    .zip(rv.and_then(|v| v.as_f64()))
                    .is_some_and(|(a, b)| a > b),
                ">=" => lv
                    .and_then(|v| v.as_f64())
                    .zip(rv.and_then(|v| v.as_f64()))
                    .is_some_and(|(a, b)| a >= b),
                "<" => lv
                    .and_then(|v| v.as_f64())
                    .zip(rv.and_then(|v| v.as_f64()))
                    .is_some_and(|(a, b)| a < b),
                "<=" => lv
                    .and_then(|v| v.as_f64())
                    .zip(rv.and_then(|v| v.as_f64()))
                    .is_some_and(|(a, b)| a <= b),
                _ => false,
            };
        }
    }
    match eval_mv_expr_depth(s, row, depth + 1) {
        Some(JsonValue::Bool(b)) => b,
        Some(JsonValue::Int(i)) => i != 0,
        Some(JsonValue::Float(f)) => f != 0.0 && f.is_finite(),
        Some(JsonValue::String(st)) => !st.is_empty() && st != "0" && !st.eq_ignore_ascii_case("false"),
        _ => false,
    }
}

fn json_values_equal(a: &JsonValue, b: &JsonValue) -> bool {
    match (a, b) {
        (JsonValue::String(x), JsonValue::String(y)) => x == y,
        (JsonValue::Int(x), JsonValue::Int(y)) => x == y,
        (JsonValue::Bool(x), JsonValue::Bool(y)) => x == y,
        (JsonValue::Null, JsonValue::Null) => true,
        _ => {
            if let (Some(fa), Some(fb)) = (a.as_f64(), b.as_f64()) {
                (fa - fb).abs() <= f64::EPSILON
            } else {
                a.to_canonical_string() == b.to_canonical_string()
            }
        }
    }
}

/// Parse ClickHouse `INTERVAL N SECOND|MINUTE|HOUR|DAY` into seconds.
pub fn parse_interval_secs(raw: &str) -> Option<u64> {
    let tokens: Vec<&str> = raw.split_whitespace().collect();
    let (num_str, unit_str) = if tokens.len() >= 3 && tokens[0].eq_ignore_ascii_case("INTERVAL") {
        (tokens[1], tokens[2])
    } else if tokens.len() == 2 {
        (tokens[0], tokens[1])
    } else {
        return None;
    };
    let n = num_str.parse::<u64>().ok()?.max(1);
    let mult = match unit_str.to_ascii_uppercase().as_str() {
        "SECOND" | "SECONDS" | "S" => 1u64,
        "MINUTE" | "MINUTES" | "M" => 60u64,
        "HOUR" | "HOURS" | "H" => 3_600u64,
        "DAY" | "DAYS" | "D" => 86_400u64,
        "WEEK" | "WEEKS" => 7 * 86_400u64,
        _ => return None,
    };
    Some(n.saturating_mul(mult))
}

fn strip_outer_parens(mut s: &str) -> &str {
    loop {
        let trimmed = s.trim();
        if !(trimmed.starts_with('(') && trimmed.ends_with(')')) {
            return trimmed;
        }
        let mut depth = 0usize;
        let mut in_quote = false;
        let mut encloses_all = true;
        let last_idx = trimmed.len() - 1;
        for (i, ch) in trimmed.char_indices() {
            match ch {
                '\'' => in_quote = !in_quote,
                '(' if !in_quote => depth += 1,
                ')' if !in_quote => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 && i < last_idx {
                        encloses_all = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if encloses_all {
            s = &trimmed[1..last_idx];
        } else {
            return trimmed;
        }
    }
}

fn split_func_call(s: &str) -> Option<(&str, &str)> {
    let open = s.find('(')?;
    if !s.ends_with(')') {
        return None;
    }
    let name = s[..open].trim();
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return None;
    }
    // Verify the `(` at `open` matches the final `)`
    let mut depth = 0usize;
    let mut in_quote = false;
    let last_idx = s.len() - 1;
    for (i, ch) in s[open..].char_indices() {
        let abs = open + i;
        match ch {
            '\'' => in_quote = !in_quote,
            '(' if !in_quote => depth += 1,
            ')' if !in_quote => {
                depth = depth.saturating_sub(1);
                if depth == 0 && abs < last_idx {
                    return None;
                }
            }
            _ => {}
        }
    }
    if depth != 0 {
        return None;
    }
    Some((name, &s[open + 1..last_idx]))
}

fn split_expr_args(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut in_quote = false;
    let mut start = 0usize;
    for (i, ch) in s.char_indices() {
        match ch {
            '\'' => in_quote = !in_quote,
            '(' | '[' if !in_quote => depth += 1,
            ')' | ']' if !in_quote => depth = depth.saturating_sub(1),
            ',' if !in_quote && depth == 0 => {
                out.push(s[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    let tail = s[start..].trim();
    if !tail.is_empty() || !out.is_empty() {
        out.push(tail);
    }
    out
}

fn split_top_level_op<'a>(s: &'a str, op: &str) -> Option<(&'a str, &'a str)> {
    let mut depth = 0usize;
    let mut in_quote = false;
    let bytes = s.as_bytes();
    let op_bytes = op.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' => in_quote = !in_quote,
            b'(' if !in_quote => depth += 1,
            b')' if !in_quote => depth = depth.saturating_sub(1),
            _ if !in_quote && depth == 0 && bytes[i..].starts_with(op_bytes) => {
                // Avoid matching `=` inside `>=`, `<=`, `!=`
                if op == "=" && i > 0 && matches!(bytes[i - 1], b'!' | b'<' | b'>') {
                    i += 1;
                    continue;
                }
                if (op == "<" || op == ">")
                    && i + 1 < bytes.len()
                    && matches!(bytes[i + 1], b'=' | b'>')
                {
                    i += 1;
                    continue;
                }
                let lhs = s[..i].trim();
                let rhs = s[i + op.len()..].trim();
                if !lhs.is_empty() && !rhs.is_empty() {
                    return Some((lhs, rhs));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn split_top_level_arith(s: &str) -> Option<(&str, char, &str)> {
    // Low precedence first (+ / -), then high precedence (* / /)
    for ops in [&['+', '-'][..], &['*', '/'][..]] {
        let mut depth = 0usize;
        let mut in_quote = false;
        let chars: Vec<(usize, char)> = s.char_indices().collect();
        for &(i, ch) in chars.iter().rev() {
            match ch {
                '\'' => in_quote = !in_quote,
                ')' if !in_quote => depth += 1,
                '(' if !in_quote => depth = depth.saturating_sub(1),
                c if !in_quote && depth == 0 && ops.contains(&c) && i > 0 => {
                    let lhs = s[..i].trim();
                    let rhs = s[i + 1..].trim();
                    if !lhs.is_empty() && !rhs.is_empty() {
                        return Some((lhs, c, rhs));
                    }
                }
                _ => {}
            }
        }
    }
    None
}

fn normalize_timestamp_ns(val: &JsonValue) -> Option<u64> {
    let raw = val.as_u64()?;
    if raw == 0 {
        return Some(0);
    }
    if raw >= 100_000_000_000_000_000 {
        Some(raw)
    } else if raw >= 100_000_000_000_000 {
        Some(raw.saturating_mul(1_000))
    } else if raw >= 100_000_000_000 {
        Some(raw.saturating_mul(1_000_000))
    } else {
        Some(raw.saturating_mul(1_000_000_000))
    }
}

fn extract_group_key(gk: &MvGroupKey, row: &dyn RowAccessor) -> JsonValue {
    match gk {
        MvGroupKey::Column(col) => eval_mv_expr(col, row).unwrap_or(JsonValue::Null),
        MvGroupKey::Attribute { key, .. } => row.get_attribute(key).unwrap_or(JsonValue::Null),
        MvGroupKey::Expr { expr, .. } => eval_mv_expr(expr, row).unwrap_or(JsonValue::Null),
        MvGroupKey::TimeBucket {
            column,
            granularity,
            ..
        } => eval_mv_expr(column, row)
            .and_then(|v| normalize_timestamp_ns(&v))
            .map(|ns| JsonValue::Int(granularity.floor_ns(ns) as i64))
            .unwrap_or(JsonValue::Int(0)),
    }
}

/// Update one aggregate state and return its reversible numeric contribution
/// (`Some(1.0)` for Count, `Some(n)` for Sum/Avg) for LWW retraction tracking.
fn update_aggregate_state(
    spec: &MvAggregateSpec,
    state: &mut AggregateState,
    row: &dyn RowAccessor,
) -> Option<f64> {
    match state {
        AggregateState::Count(st) => {
            if matches!(spec.expr.trim(), "" | "*" | "1")
                || eval_mv_expr(&spec.expr, row)
                    .is_some_and(|v| !matches!(v, JsonValue::Null))
            {
                st.add(1);
                return Some(1.0);
            }
            None
        }
        AggregateState::Sum(st) => {
            if let Some(n) = eval_mv_expr(&spec.expr, row).and_then(|v| v.as_f64()) {
                st.add(n);
                return Some(n);
            }
            None
        }
        AggregateState::Avg(st) => {
            if let Some(n) = eval_mv_expr(&spec.expr, row).and_then(|v| v.as_f64()) {
                st.add(n);
                return Some(n);
            }
            None
        }
        AggregateState::Min(st) => {
            if let Some(scalar) = eval_mv_expr(&spec.expr, row)
                .and_then(|v| AggregateScalar::from_json(&v))
            {
                st.add(scalar);
            }
            None
        }
        AggregateState::Max(st) => {
            if let Some(scalar) = eval_mv_expr(&spec.expr, row)
                .and_then(|v| AggregateScalar::from_json(&v))
            {
                st.add(scalar);
            }
            None
        }
        AggregateState::Uniq(st) => {
            if let Some(v) = eval_mv_expr(&spec.expr, row)
                && !matches!(v, JsonValue::Null)
            {
                let key_str = match v {
                    JsonValue::String(s) => s,
                    other => other.to_canonical_string(),
                };
                st.add(&key_str);
            }
            None
        }
        AggregateState::Quantile(st) => {
            if let Some(n) = eval_mv_expr(&spec.expr, row).and_then(|v| v.as_f64()) {
                st.add(n);
            }
            None
        }
        AggregateState::ArgMax(st) => {
            if let MvAggregateFunc::ArgMax { ref arg_expr } = spec.func {
                let val = eval_mv_expr(&spec.expr, row)
                    .and_then(|v| AggregateScalar::from_json(&v));
                let arg = eval_mv_expr(arg_expr, row)
                    .and_then(|v| AggregateScalar::from_json(&v));
                if let (Some(v), Some(a)) = (val, arg) {
                    st.add(v, a);
                }
            }
            None
        }
        AggregateState::ArgMin(st) => {
            if let MvAggregateFunc::ArgMin { ref arg_expr } = spec.func {
                let val = eval_mv_expr(&spec.expr, row)
                    .and_then(|v| AggregateScalar::from_json(&v));
                let arg = eval_mv_expr(arg_expr, row)
                    .and_then(|v| AggregateScalar::from_json(&v));
                if let (Some(v), Some(a)) = (val, arg) {
                    st.add(v, a);
                }
            }
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::span::{SpanKind, SpanStatus};

    fn mk_lww_span(
        tid: TraceId,
        sid: SpanId,
        proj: &str,
        cost: f64,
        version: u64,
        deleted: bool,
    ) -> Span {
        let mut s = Span {
            trace_id: tid,
            span_id: sid,
            name: "op".into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: 1_700_000_000_000_000_000,
            end_ns: 1_700_000_010_000_000_000,
            cost_usd: cost,
            ..Span::default()
        };
        s.attributes
            .insert("project_id".into(), JsonValue::String(proj.into()));
        s.attributes
            .insert("_version".into(), JsonValue::Int(version as i64));
        if deleted {
            s.attributes.insert("is_deleted".into(), JsonValue::Int(1));
        }
        s
    }

    #[test]
    fn test_mv_retraction_and_coverage_persist_across_wal_and_bin_restart_and_prune_empty_groups() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_mv_persist_hardening_{}",
            SpanId::new_random().to_hex()
        ));
        let tid = TraceId::new_random();
        let s1 = SpanId::new_random();
        let s2 = SpanId::new_random();

        {
            let cat = MaterializedViewCatalog::open(&dir)
                .unwrap()
                .with_checkpoint_every(100);
            let def = MaterializedViewDef::new(
                "mv_proj_kpis",
                MvSourceTable::Spans,
                None,
                vec![MvGroupKey::Column("project_id".into())],
                None,
                vec![
                    MvAggregateSpec::new("cnt", MvAggregateFunc::Count, "*"),
                    MvAggregateSpec::new("sum_cost", MvAggregateFunc::Sum, "cost"),
                    MvAggregateSpec::new("max_cost", MvAggregateFunc::Max, "cost"),
                ],
            );
            cat.create_mv(def, false).unwrap();

            // Ingest 2 spans in two separate projects
            cat.on_spans_ingested(&[
                mk_lww_span(tid, s1, "proj_a", 1.5, 1, false),
                mk_lww_span(tid, s2, "proj_b", 2.5, 1, false),
            ])
            .unwrap();
            let cands = cat.list_span_rewrite_candidates().unwrap();
            assert_eq!(cands.len(), 1);
            assert!(!cands[0].has_retraction);
            assert_eq!(cands[0].total_count_rows, 2);

            // Tombstone proj_b's ONLY span -> must retract, mark has_retraction=true, AND prune empty group!
            cat.on_spans_ingested(&[mk_lww_span(tid, s2, "proj_b", 0.0, 2, true)])
                .unwrap();
            let rows = cat.query_mv_rows("mv_proj_kpis").unwrap();
            assert_eq!(
                rows.len(),
                1,
                "empty group after tombstone retraction must be pruned!"
            );
            assert_eq!(rows[0].group_keys["project_id"], JsonValue::String("proj_a".into()));
        }

        // Reopen from `.bin` + `.wal` BEFORE flush -> both `has_retraction=true` and group removal MUST persist!
        {
            let cat = MaterializedViewCatalog::open(&dir).unwrap();
            let cands = cat.list_span_rewrite_candidates().unwrap();
            assert_eq!(cands.len(), 1);
            assert!(
                cands[0].has_retraction,
                "has_retraction must persist across WAL replay!"
            );
            assert_eq!(cands[0].total_count_rows, 1);
            let rows = cat.query_mv_rows("mv_proj_kpis").unwrap();
            assert_eq!(rows.len(), 1, "pruned empty group must stay pruned after WAL replay!");

            // Atomic candidate+rows check: matches exact live count, rejects stale count!
            let hit = cat
                .query_span_rewrite_candidate_and_rows("mv_proj_kpis", 1, None, true)
                .unwrap();
            assert!(hit.is_some());
            assert!(hit.unwrap().0.has_retraction);
            assert!(
                cat.query_span_rewrite_candidate_and_rows("mv_proj_kpis", 99, None, true)
                    .unwrap()
                    .is_none(),
                "mismatched expected_live_span_count must return None!"
            );
            // Non-admin tenant isolation in atomic helper:
            let non_admin_b = cat
                .query_span_rewrite_candidate_and_rows("mv_proj_kpis", 1, Some("proj_b"), false)
                .unwrap()
                .unwrap();
            assert!(non_admin_b.1.is_empty());

            // Flush to `.bin` checkpoint and verify `has_retraction` survives `.bin` reload!
            cat.flush().unwrap();
        }
        {
            let cat = MaterializedViewCatalog::open(&dir).unwrap();
            let cands = cat.list_span_rewrite_candidates().unwrap();
            assert_eq!(cands.len(), 1);
            assert!(
                cands[0].has_retraction,
                "has_retraction must persist across .bin checkpoint reload!"
            );

            // Invalidate span coverage -> persists across restart via WAL!
            cat.invalidate_span_coverage();
            assert!(cat.list_span_rewrite_candidates().unwrap().is_empty());
            assert!(
                cat.query_span_rewrite_candidate_and_rows("mv_proj_kpis", 1, None, true)
                    .unwrap()
                    .is_none()
            );
        }
        {
            let cat = MaterializedViewCatalog::open(&dir).unwrap();
            assert!(
                cat.list_span_rewrite_candidates().unwrap().is_empty(),
                "coverage_valid=false must persist across DB restart!"
            );
            assert!(!cat.is_span_coverage_valid());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_mv_rewrite_rejects_nullable_count_allows_count_one() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_mv_count_nullable_{}",
            SpanId::new_random().to_hex()
        ));
        let cat = MaterializedViewCatalog::open(&dir).unwrap();

        let nullable_def = MaterializedViewDef::new(
            "mv_nullable_cnt",
            MvSourceTable::Spans,
            None,
            vec![MvGroupKey::Column("project_id".into())],
            None,
            vec![MvAggregateSpec::new(
                "opt_cnt",
                MvAggregateFunc::Count,
                "attributes->'opt_field'",
            )],
        );
        cat.create_mv(nullable_def, false).unwrap();

        let count_one_def = MaterializedViewDef::new(
            "mv_count_one",
            MvSourceTable::Spans,
            None,
            vec![MvGroupKey::Column("project_id".into())],
            None,
            vec![MvAggregateSpec::new("cnt", MvAggregateFunc::Count, "1")],
        );
        cat.create_mv(count_one_def, false).unwrap();

        let cands = cat.list_span_rewrite_candidates().unwrap();
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].def.name, "mv_count_one");
        assert!(
            cat.query_span_rewrite_candidate_and_rows("mv_nullable_cnt", 0, None, true)
                .unwrap()
                .is_none()
        );
        assert!(
            cat.query_span_rewrite_candidate_and_rows("mv_count_one", 0, None, true)
                .unwrap()
                .is_some()
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
