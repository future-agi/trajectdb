//! Incremental ClickHouse `AggregatingMergeTree` Materialized Views (`CREATE MATERIALIZED VIEW ... TO <target>`).
//!
//! Hardened for production scale & multi-tenancy:
//! - **Incremental WAL Persistence (P0 #13):** Appends compact CRC32C-verified delta
//!   frames to `<data_dir>/mv_states/<mv_name>.wal` touching only the groups modified by
//!   the current batch, and checkpoints atomic `<mv_name>.bin` snapshots of every group
//!   every `checkpoint_every` (default 64) batches, when 65,536 seen-span identities are
//!   buffered, or on `flush()`. Each checkpoint writes the buffered identities as a new
//!   immutable seen run; runs merge in powers of eight, so each identity is rewritten
//!   `O(log N)` times, and a few checkpoints merge most of the history.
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

mod populate;
pub(crate) use populate::Population;

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{Arc, RwLock};

use crate::codec::base64::{base64_decode, base64_encode};
use crate::codec::json::{self, JsonValue};
use crate::crypto::aead::{is_aead_envelope, KeyRing};
use crate::crypto::blake3;
use crate::crypto::crc32c::crc32c;
use crate::error::{DbError, Result};
use crate::model::eval::EvalScore;
use crate::model::ids::{now_unix_nanos, SpanId, TraceId};
use crate::model::span::{lww_winner_replaces, Span};
use crate::storage::custom_tables::{
    atomic_write_bytes, check_create_owner, check_owner_access, is_reserved_table_name,
    quarantine_corrupt_file, remove_file_if_exists, validate_identifier, CustomRow,
};

#[cfg(test)]
pub(crate) type CustomMvCursorState = (Option<u64>, Vec<(u64, u64)>);

const MV_STATE_MAGIC: &[u8; 4] = b"TMVS";
const MV_STATE_VERSION_V1: u32 = 1;
const MV_STATE_VERSION_V2: u32 = 2;
const MV_STATE_VERSION_V3: u32 = 3;

const MV_WAL_MAGIC: &[u8; 4] = b"TMVW";
const MV_WAL_VERSION: u32 = 1;
const MV_WAL_HEADER_LEN: usize = 8;
const MV_WAL_DELTA_V2_MAGIC: &[u8; 4] = b"MWD2";

/// Default number of incremental WAL batches between full atomic `.bin` checkpoints (P0 #13).
pub const DEFAULT_MV_CHECKPOINT_EVERY: usize = 64;

/// Value of `batches_since_checkpoint` when the groups in memory hold a change that no file
/// holds, so that the next batch writes a whole checkpoint.
const CHECKPOINT_OWED: usize = usize::MAX / 2;

/// Hot in-memory LWW seen-span buffer threshold per MV before spilling/merging into a sorted,
/// CRC32C-verified on-disk SST (`<mv_name>.seen.<seq>.sst`). Entries are NEVER silently evicted:
/// complete LWW tracking state is preserved unboundedly across RAM and disk.
pub const SEEN_MEM_SPILL_THRESHOLD: usize = 65_536;

#[cfg(test)]
thread_local! {
    static REBUILD_SEEN_SPILL_THRESHOLD_OVERRIDE: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) struct RebuildSeenSpillThresholdGuard {
    prev: Option<usize>,
}

#[cfg(test)]
impl Drop for RebuildSeenSpillThresholdGuard {
    fn drop(&mut self) {
        REBUILD_SEEN_SPILL_THRESHOLD_OVERRIDE.with(|c| c.set(self.prev));
    }
}

#[cfg(test)]
pub(crate) fn with_rebuild_seen_spill_threshold(limit: usize) -> RebuildSeenSpillThresholdGuard {
    let prev = REBUILD_SEEN_SPILL_THRESHOLD_OVERRIDE.with(|c| c.replace(Some(limit)));
    RebuildSeenSpillThresholdGuard { prev }
}

#[inline]
fn rebuild_seen_spill_threshold() -> usize {
    #[cfg(test)]
    if let Some(limit) = REBUILD_SEEN_SPILL_THRESHOLD_OVERRIDE.with(|c| c.get()) {
        return limit;
    }
    SEEN_MEM_SPILL_THRESHOLD
}
const SEEN_SST_MAGIC: &[u8; 4] = b"TSST";
const SEEN_SST_FOOTER_MAGIC: &[u8; 4] = b"TEND";
const SEEN_SST_VERSION: u32 = 1;
const SEEN_SST_BLOCK_ENTRIES: usize = 256;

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
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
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
    /// Monday-aligned `n`-week interval (`INTERVAL n WEEK`, anchored on Monday 1970-01-05).
    IntervalWeeks(u64),
}

impl TimeBucketGranularity {
    pub fn as_str(&self) -> String {
        match self {
            TimeBucketGranularity::Minute => "minute".to_string(),
            TimeBucketGranularity::Hour => "hour".to_string(),
            TimeBucketGranularity::Day => "day".to_string(),
            TimeBucketGranularity::IntervalSecs(s) => format!("interval:{s}"),
            TimeBucketGranularity::IntervalWeeks(w) => format!("interval_weeks:{w}"),
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        let lower = s.trim().to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("interval_weeks:") {
            let weeks = rest.parse::<u64>().map_err(|_| {
                DbError::InvalidArgument(format!("invalid week interval granularity '{s}'"))
            })?;
            return Ok(TimeBucketGranularity::IntervalWeeks(weeks.max(1)));
        }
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
        if let TimeBucketGranularity::IntervalWeeks(weeks) = self {
            let n = (*weeks).max(1) as i64;
            let days = (ts_ns / NS_PER_DAY) as i64;
            // 1970-01-01 was Thursday; Monday 1970-01-05 is epoch day 4.
            let step_days = 7i64.saturating_mul(n);
            let floored_days = (days - 4).div_euclid(step_days).saturating_mul(step_days) + 4;
            return floored_days.max(0) as u64 * NS_PER_DAY;
        }
        let step = match self {
            TimeBucketGranularity::Minute => NS_PER_MINUTE,
            TimeBucketGranularity::Hour => NS_PER_HOUR,
            TimeBucketGranularity::Day => NS_PER_DAY,
            TimeBucketGranularity::IntervalSecs(secs) => (*secs).max(1).saturating_mul(NS_PER_SECOND),
            TimeBucketGranularity::IntervalWeeks(_) => unreachable!(),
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

    /// Return the underlying source column name when this group key directly projects a single
    /// source column or span attribute (without arbitrary expression aliasing).
    pub fn direct_source_column(&self) -> Option<&str> {
        match self {
            MvGroupKey::Column(c) => {
                let t = c.trim().trim_matches('`');
                if t.is_empty() || t.contains('(') || t.contains(char::is_whitespace) {
                    return None;
                }
                Some(t.rsplit('.').next().unwrap_or(t).trim_matches('`'))
            }
            MvGroupKey::Attribute { key, .. } => {
                let k = key.trim();
                (!k.is_empty()).then_some(k)
            }
            MvGroupKey::TimeBucket { .. } | MvGroupKey::Expr { .. } => None,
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

    /// True static recursive AST check of whether any predicate or nested expression in this
    /// filter references `cost_usd` (or `cost`). Inspects every branch of `if(...)`, `CASE`,
    /// `coalesce(...)`/`ifNull(...)`, `CAST(...)`, `IN`, `BETWEEN`, binary/unary operators, and
    /// function arguments without short-circuiting or evaluating against a dummy span.
    pub(crate) fn reads_cost_usd(&self) -> bool {
        match self {
            MvFilter::IsNotNull(f)
            | MvFilter::IsNotEmpty(f)
            | MvFilter::Equals { field: f, .. }
            | MvFilter::NotEquals { field: f, .. }
            | MvFilter::GreaterThan { field: f, .. }
            | MvFilter::GreaterOrEqual { field: f, .. }
            | MvFilter::LessThan { field: f, .. }
            | MvFilter::LessOrEqual { field: f, .. } => mv_expr_reads_cost_usd(f),
            MvFilter::And(items) | MvFilter::Or(items) => {
                items.iter().any(MvFilter::reads_cost_usd)
            }
            MvFilter::Not(inner) => inner.reads_cost_usd(),
        }
    }
}

fn is_single_quoted_literal(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'\'' || bytes[bytes.len() - 1] != b'\'' {
        return false;
    }
    let mut i = 1usize;
    while i + 1 < bytes.len() {
        if bytes[i] == b'\'' {
            if i + 2 < bytes.len() && bytes[i + 1] == b'\'' {
                i += 2;
                continue;
            }
            return false;
        }
        i += 1;
    }
    true
}

#[inline]
fn is_mv_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_cost_column_ident(raw: &str) -> bool {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix('`')
        .and_then(|s| s.strip_suffix('`'))
        .unwrap_or(trimmed)
        .trim();
    let col = if let Some((prefix, rest)) = stripped.split_once('.') {
        let p = prefix.trim().trim_matches('`');
        if p.eq_ignore_ascii_case("spans") {
            rest.trim().trim_matches('`')
        } else {
            return false;
        }
    } else {
        stripped
    };
    col.eq_ignore_ascii_case("cost_usd") || col.eq_ignore_ascii_case("cost")
}

fn split_top_level_keyword_ci<'a>(s: &'a str, kw: &str) -> Option<(&'a str, &'a str)> {
    let bytes = s.as_bytes();
    let kw_bytes = kw.as_bytes();
    if bytes.len() < kw_bytes.len() {
        return None;
    }
    let mut depth = 0usize;
    let mut in_quote = false;
    let mut in_backtick = false;
    let mut i = 0usize;
    while i + kw_bytes.len() <= bytes.len() {
        let b = bytes[i];
        if in_quote {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_quote = false;
            }
            i += 1;
            continue;
        }
        if in_backtick {
            if b == b'`' {
                in_backtick = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => {
                in_quote = true;
                i += 1;
                continue;
            }
            b'`' => {
                in_backtick = true;
                i += 1;
                continue;
            }
            b'(' | b'[' => {
                depth += 1;
                i += 1;
                continue;
            }
            b')' | b']' => {
                depth = depth.saturating_sub(1);
                i += 1;
                continue;
            }
            _ => {}
        }
        if depth == 0 && bytes[i..i + kw_bytes.len()].eq_ignore_ascii_case(kw_bytes) {
            let left_ok = i == 0 || !is_mv_ident_byte(bytes[i - 1]);
            let right_ok =
                i + kw_bytes.len() == bytes.len() || !is_mv_ident_byte(bytes[i + kw_bytes.len()]);
            if left_ok && right_ok {
                return Some((s[..i].trim(), s[i + kw_bytes.len()..].trim()));
            }
        }
        i += 1;
    }
    None
}

fn strip_leading_keyword_ci<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
    let bytes = s.as_bytes();
    let kw_bytes = kw.as_bytes();
    if bytes.len() <= kw_bytes.len() || !bytes[..kw_bytes.len()].eq_ignore_ascii_case(kw_bytes) {
        return None;
    }
    if is_mv_ident_byte(bytes[kw_bytes.len()]) {
        return None;
    }
    Some(s[kw_bytes.len()..].trim())
}

fn strip_trailing_keyword_ci<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
    let bytes = s.as_bytes();
    let kw_bytes = kw.as_bytes();
    if bytes.len() <= kw_bytes.len()
        || !bytes[bytes.len() - kw_bytes.len()..].eq_ignore_ascii_case(kw_bytes)
    {
        return None;
    }
    if is_mv_ident_byte(bytes[bytes.len() - kw_bytes.len() - 1]) {
        return None;
    }
    Some(s[..bytes.len() - kw_bytes.len()].trim())
}

/// Extract subexpressions of a top-level `CASE [x] WHEN ... THEN ... [ELSE ...] END` expression.
fn split_case_subexprs(s: &str) -> Option<Vec<&str>> {
    let after_case = strip_leading_keyword_ci(s, "CASE")?;
    let body = strip_trailing_keyword_ci(after_case, "END")?;
    let bytes = body.as_bytes();
    let mut parts = Vec::new();
    let mut seg_start = 0usize;
    let mut depth = 0usize;
    let mut case_depth = 0usize;
    let mut in_quote = false;
    let mut in_backtick = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_quote {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_quote = false;
            }
            i += 1;
            continue;
        }
        if in_backtick {
            if b == b'`' {
                in_backtick = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => {
                in_quote = true;
                i += 1;
                continue;
            }
            b'`' => {
                in_backtick = true;
                i += 1;
                continue;
            }
            b'(' | b'[' => {
                depth += 1;
                i += 1;
                continue;
            }
            b')' | b']' => {
                depth = depth.saturating_sub(1);
                i += 1;
                continue;
            }
            _ => {}
        }
        if depth == 0 {
            let match_kw = |pos: usize, kw: &[u8]| -> bool {
                pos + kw.len() <= bytes.len()
                    && bytes[pos..pos + kw.len()].eq_ignore_ascii_case(kw)
                    && (pos == 0 || !is_mv_ident_byte(bytes[pos - 1]))
                    && (pos + kw.len() == bytes.len() || !is_mv_ident_byte(bytes[pos + kw.len()]))
            };
            if match_kw(i, b"CASE") {
                case_depth += 1;
                i += 4;
                continue;
            }
            if match_kw(i, b"END") {
                case_depth = case_depth.saturating_sub(1);
                i += 3;
                continue;
            }
            if case_depth == 0 {
                let matched_len = if match_kw(i, b"WHEN") || match_kw(i, b"THEN") || match_kw(i, b"ELSE") {
                    4
                } else {
                    0
                };
                if matched_len > 0 {
                    let seg = body[seg_start..i].trim();
                    if !seg.is_empty() {
                        parts.push(seg);
                    }
                    i += matched_len;
                    seg_start = i;
                    continue;
                }
            }
        }
        i += 1;
    }
    let tail = body[seg_start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    Some(parts)
}

pub(crate) fn mv_expr_reads_cost_usd(raw: &str) -> bool {
    mv_expr_reads_cost_usd_depth(raw, 0)
}

fn mv_expr_reads_cost_usd_depth(raw: &str, depth: usize) -> bool {
    if depth > 32 {
        return false;
    }
    let s = strip_outer_parens(raw.trim());
    if s.is_empty()
        || is_single_quoted_literal(s)
        || s.eq_ignore_ascii_case("null")
        || s.eq_ignore_ascii_case("true")
        || s.eq_ignore_ascii_case("false")
        || s.parse::<i64>().is_ok()
        || s.parse::<f64>().is_ok_and(f64::is_finite)
    {
        return false;
    }

    // `CASE [expr] WHEN cond THEN val [ELSE val] END`
    if let Some(parts) = split_case_subexprs(s) {
        return parts
            .into_iter()
            .any(|p| mv_condition_reads_cost_usd(p, depth + 1));
    }

    // Function calls `func(arg1, arg2, ...)` including `if(...)`, `coalesce(...)`,
    // `ifNull(...)`, `multiIf(...)`, `CAST(expr AS type)`, `arrayElement(...)`, etc.
    if let Some((func_name, inner)) = split_func_call(s) {
        if func_name.eq_ignore_ascii_case("cast")
            && let Some((expr_part, _type_part)) = split_top_level_keyword_ci(inner, "AS")
        {
            return mv_expr_reads_cost_usd_depth(expr_part, depth + 1);
        }
        let args = split_expr_args(inner);
        return args
            .into_iter()
            .any(|a| mv_condition_reads_cost_usd(a, depth + 1));
    }

    // Binary arithmetic (+, -, *, /) outside quotes & parens — inspect BOTH operands.
    if let Some((lhs, _op, rhs)) = split_top_level_arith(s) {
        return mv_expr_reads_cost_usd_depth(lhs, depth + 1)
            || mv_expr_reads_cost_usd_depth(rhs, depth + 1);
    }

    // Unary `+` / `-`
    if let Some(rest) = s.strip_prefix('-').or_else(|| s.strip_prefix('+')) {
        return mv_expr_reads_cost_usd_depth(rest, depth + 1);
    }

    is_cost_column_ident(s)
}

fn mv_condition_reads_cost_usd(raw: &str, depth: usize) -> bool {
    if depth > 32 {
        return false;
    }
    let s = strip_outer_parens(raw.trim());
    if s.is_empty() {
        return false;
    }
    // Check `CASE` before top-level boolean/comparison keywords so `WHEN`/`AND` inside CASE
    // stay scoped to the CASE expression.
    if let Some(parts) = split_case_subexprs(s) {
        return parts
            .into_iter()
            .any(|p| mv_condition_reads_cost_usd(p, depth + 1));
    }
    if let Some((lhs, rhs)) = split_top_level_keyword_ci(s, "OR") {
        return mv_condition_reads_cost_usd(lhs, depth + 1)
            || mv_condition_reads_cost_usd(rhs, depth + 1);
    }
    if let Some((lhs, rhs)) = split_top_level_keyword_ci(s, "BETWEEN") {
        let lhs_clean = strip_trailing_keyword_ci(lhs, "NOT").unwrap_or(lhs);
        if mv_expr_reads_cost_usd_depth(lhs_clean, depth + 1) {
            return true;
        }
        if let Some((low, high)) = split_top_level_keyword_ci(rhs, "AND") {
            return mv_expr_reads_cost_usd_depth(low, depth + 1)
                || mv_condition_reads_cost_usd(high, depth + 1);
        }
        return mv_condition_reads_cost_usd(rhs, depth + 1);
    }
    if let Some((lhs, rhs)) = split_top_level_keyword_ci(s, "AND") {
        return mv_condition_reads_cost_usd(lhs, depth + 1)
            || mv_condition_reads_cost_usd(rhs, depth + 1);
    }
    if let Some(rest) = strip_leading_keyword_ci(s, "NOT") {
        return mv_condition_reads_cost_usd(rest, depth + 1);
    }
    if let Some((lhs, rhs)) = split_top_level_keyword_ci(s, "IN") {
        let lhs_clean = strip_trailing_keyword_ci(lhs, "NOT").unwrap_or(lhs);
        if mv_expr_reads_cost_usd_depth(lhs_clean, depth + 1) {
            return true;
        }
        let rhs_inner = strip_outer_parens(rhs);
        return split_expr_args(rhs_inner)
            .into_iter()
            .any(|item| mv_expr_reads_cost_usd_depth(item, depth + 1));
    }
    if let Some(lhs) = strip_trailing_keyword_ci(s, "NULL") {
        if let Some(before_not) = strip_trailing_keyword_ci(lhs, "NOT")
            && let Some(expr_lhs) = strip_trailing_keyword_ci(before_not, "IS")
        {
            return mv_expr_reads_cost_usd_depth(expr_lhs, depth + 1);
        }
        if let Some(expr_lhs) = strip_trailing_keyword_ci(lhs, "IS") {
            return mv_expr_reads_cost_usd_depth(expr_lhs, depth + 1);
        }
    }
    for op in [">=", "<=", "!=", "<>", "=", ">", "<"] {
        if let Some((lhs, rhs)) = split_top_level_op(s, op) {
            return mv_expr_reads_cost_usd_depth(lhs, depth + 1)
                || mv_expr_reads_cost_usd_depth(rhs, depth + 1);
        }
    }
    mv_expr_reads_cost_usd_depth(s, depth + 1)
}

/// Statically collected, sorted, deduplicated non-cost column and attribute references read by
/// a materialized view across its `WHERE`, `GROUP BY`, aggregate conditions, and aggregate
/// argument expressions. Used by `LoadedMv::omitted_view_input_hash` so equal-`_version`
/// rewrites of any statically referenced non-cost field (including fields inside `if()`/
/// `multiIf()`/`CASE` cost bands) produce identical hash transitions across `auto_on` and
/// `auto_off` replicas without probing sample cost values.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct MvStaticInputRefs {
    pub(crate) columns: std::collections::BTreeSet<String>,
    pub(crate) attributes: std::collections::BTreeSet<String>,
    /// Set when an expression performs a dynamic attribute lookup (e.g.
    /// `arrayElement(attributes, expr)` with a non-literal key) or exceeds recursion depth;
    /// triggers a conservative fallback hashing all `span.attributes` entries.
    pub(crate) has_dynamic_attribute_read: bool,
}

fn collect_mv_filter_input_refs(filter: &MvFilter, refs: &mut MvStaticInputRefs) {
    match filter {
        MvFilter::IsNotNull(f)
        | MvFilter::IsNotEmpty(f)
        | MvFilter::Equals { field: f, .. }
        | MvFilter::NotEquals { field: f, .. }
        | MvFilter::GreaterThan { field: f, .. }
        | MvFilter::GreaterOrEqual { field: f, .. }
        | MvFilter::LessThan { field: f, .. }
        | MvFilter::LessOrEqual { field: f, .. } => collect_mv_expr_input_refs_depth(f, 0, refs),
        MvFilter::And(items) | MvFilter::Or(items) => {
            for item in items {
                collect_mv_filter_input_refs(item, refs);
            }
        }
        MvFilter::Not(inner) => collect_mv_filter_input_refs(inner, refs),
    }
}

fn collect_mv_expr_input_refs_depth(raw: &str, depth: usize, refs: &mut MvStaticInputRefs) {
    if depth > 32 {
        refs.has_dynamic_attribute_read = true;
        return;
    }
    let s = strip_outer_parens(raw.trim());
    if s.is_empty()
        || is_single_quoted_literal(s)
        || s.eq_ignore_ascii_case("null")
        || s.eq_ignore_ascii_case("true")
        || s.eq_ignore_ascii_case("false")
        || s.parse::<i64>().is_ok()
        || s.parse::<f64>().is_ok_and(f64::is_finite)
    {
        return;
    }

    if let Some(parts) = split_case_subexprs(s) {
        for p in parts {
            collect_mv_condition_input_refs(p, depth + 1, refs);
        }
        return;
    }

    if let Some((func_name, inner)) = split_func_call(s) {
        if func_name.eq_ignore_ascii_case("cast")
            && let Some((expr_part, _type_part)) = split_top_level_keyword_ci(inner, "AS")
        {
            collect_mv_expr_input_refs_depth(expr_part, depth + 1, refs);
            return;
        }
        let args = split_expr_args(inner);
        if func_name.eq_ignore_ascii_case("tostartofinterval") && args.len() == 2 {
            collect_mv_expr_input_refs_depth(args[0], depth + 1, refs);
            if parse_interval_granularity(args[1]).is_none() {
                collect_mv_condition_input_refs(args[1], depth + 1, refs);
            }
            return;
        }
        if func_name.eq_ignore_ascii_case("arrayelement") && args.len() == 2 {
            let col = strip_outer_parens(args[0].trim()).trim_matches('`');
            let bare = col.rsplit('.').next().unwrap_or(col);
            if !matches!(
                bare.to_ascii_lowercase().as_str(),
                "attributes"
                    | "attrs_string"
                    | "attrs_num"
                    | "attrs_bool"
                    | "metadata"
                    | "resource_attrs"
                    | "attr"
            ) {
                collect_mv_expr_input_refs_depth(args[0], depth + 1, refs);
            }
            let key_expr = strip_outer_parens(args[1].trim());
            if is_single_quoted_literal(key_expr) {
                let unescaped = key_expr[1..key_expr.len() - 1].replace("''", "'");
                refs.attributes.insert(unescaped);
            } else {
                collect_mv_condition_input_refs(args[1], depth + 1, refs);
                refs.has_dynamic_attribute_read = true;
            }
            return;
        }
        for a in args {
            collect_mv_condition_input_refs(a, depth + 1, refs);
        }
        return;
    }

    if let Some((lhs, _op, rhs)) = split_top_level_arith(s) {
        collect_mv_expr_input_refs_depth(lhs, depth + 1, refs);
        collect_mv_expr_input_refs_depth(rhs, depth + 1, refs);
        return;
    }

    if let Some(rest) = s.strip_prefix('-').or_else(|| s.strip_prefix('+')) {
        collect_mv_expr_input_refs_depth(rest, depth + 1, refs);
        return;
    }

    let col = s.trim_matches('`').trim();
    if !col.is_empty() && !is_cost_column_ident(col) {
        refs.columns.insert(col.to_string());
    }
}

fn collect_mv_condition_input_refs(raw: &str, depth: usize, refs: &mut MvStaticInputRefs) {
    if depth > 32 {
        refs.has_dynamic_attribute_read = true;
        return;
    }
    let s = strip_outer_parens(raw.trim());
    if s.is_empty() {
        return;
    }
    if let Some(parts) = split_case_subexprs(s) {
        for p in parts {
            collect_mv_condition_input_refs(p, depth + 1, refs);
        }
        return;
    }
    if let Some((lhs, rhs)) = split_top_level_keyword_ci(s, "OR") {
        collect_mv_condition_input_refs(lhs, depth + 1, refs);
        collect_mv_condition_input_refs(rhs, depth + 1, refs);
        return;
    }
    if let Some((lhs, rhs)) = split_top_level_keyword_ci(s, "BETWEEN") {
        let lhs_clean = strip_trailing_keyword_ci(lhs, "NOT").unwrap_or(lhs);
        collect_mv_expr_input_refs_depth(lhs_clean, depth + 1, refs);
        if let Some((low, high)) = split_top_level_keyword_ci(rhs, "AND") {
            collect_mv_expr_input_refs_depth(low, depth + 1, refs);
            collect_mv_condition_input_refs(high, depth + 1, refs);
        } else {
            collect_mv_condition_input_refs(rhs, depth + 1, refs);
        }
        return;
    }
    if let Some((lhs, rhs)) = split_top_level_keyword_ci(s, "AND") {
        collect_mv_condition_input_refs(lhs, depth + 1, refs);
        collect_mv_condition_input_refs(rhs, depth + 1, refs);
        return;
    }
    if let Some(rest) = strip_leading_keyword_ci(s, "NOT") {
        collect_mv_condition_input_refs(rest, depth + 1, refs);
        return;
    }
    if let Some((lhs, rhs)) = split_top_level_keyword_ci(s, "IN") {
        let lhs_clean = strip_trailing_keyword_ci(lhs, "NOT").unwrap_or(lhs);
        collect_mv_expr_input_refs_depth(lhs_clean, depth + 1, refs);
        let rhs_inner = strip_outer_parens(rhs);
        for item in split_expr_args(rhs_inner) {
            collect_mv_expr_input_refs_depth(item, depth + 1, refs);
        }
        return;
    }
    if let Some(lhs) = strip_trailing_keyword_ci(s, "NULL") {
        if let Some(before_not) = strip_trailing_keyword_ci(lhs, "NOT")
            && let Some(expr_lhs) = strip_trailing_keyword_ci(before_not, "IS")
        {
            collect_mv_expr_input_refs_depth(expr_lhs, depth + 1, refs);
            return;
        }
        if let Some(expr_lhs) = strip_trailing_keyword_ci(lhs, "IS") {
            collect_mv_expr_input_refs_depth(expr_lhs, depth + 1, refs);
            return;
        }
    }
    for op in [">=", "<=", "!=", "<>", "=", ">", "<"] {
        if let Some((lhs, rhs)) = split_top_level_op(s, op) {
            collect_mv_expr_input_refs_depth(lhs, depth + 1, refs);
            collect_mv_expr_input_refs_depth(rhs, depth + 1, refs);
            return;
        }
    }
    collect_mv_expr_input_refs_depth(s, depth + 1, refs);
}

fn hash_json_value_typed(val: Option<&JsonValue>, buf: &mut Vec<u8>) {
    match val {
        None => buf.push(0),
        Some(JsonValue::Null) => buf.push(1),
        Some(JsonValue::Bool(b)) => {
            buf.push(2);
            buf.push(u8::from(*b));
        }
        Some(JsonValue::Int(i)) => {
            buf.push(3);
            buf.extend_from_slice(&i.to_le_bytes());
        }
        Some(JsonValue::UInt(u)) => {
            buf.push(8);
            buf.extend_from_slice(&u.to_le_bytes());
        }
        Some(JsonValue::Float(f)) => {
            buf.push(4);
            let bits = if *f == 0.0 {
                0.0_f64.to_bits()
            } else {
                f.to_bits()
            };
            buf.extend_from_slice(&bits.to_le_bytes());
        }
        Some(JsonValue::String(s)) => {
            buf.push(5);
            buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
            buf.extend_from_slice(s.as_bytes());
        }
        Some(JsonValue::Array(arr)) => {
            buf.push(6);
            buf.extend_from_slice(&(arr.len() as u32).to_le_bytes());
            for item in arr {
                hash_json_value_typed(Some(item), buf);
            }
        }
        Some(JsonValue::Object(map)) => {
            buf.push(7);
            buf.extend_from_slice(&(map.len() as u32).to_le_bytes());
            for (k, v) in map {
                buf.extend_from_slice(&(k.len() as u32).to_le_bytes());
                buf.extend_from_slice(k.as_bytes());
                hash_json_value_typed(Some(v), buf);
            }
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
    /// Optional constant-literal `ARRAY JOIN ['k1', 'k2', ...] AS alias` expansions (`021_dashboard_attr_rollup`).
    pub const_array_joins: Vec<(String, Vec<String>)>,
    /// Declared missing-key value defaults for `Map(K, V)` columns on custom source tables
    /// (keyed by lowercase column name, e.g. `""` for `Map(String, String)`, `0` for `Map(String, Int64)`).
    /// `None` marks a view created by v1.13.2 or at apply level 1 or 2 so it keeps v1.13.2
    /// map-key grouping rules until rebuilt.
    pub map_col_defaults: Option<BTreeMap<String, JsonValue>>,
}

const CUSTOM_MV_TENANT_COLS: &[&str] = &[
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

impl MaterializedViewDef {
    /// Return `true` if any group key, `WHERE` filter, aggregate expression/condition, or
    /// RLS filter of this view reads source column `col_name` (exact case, matching custom-table
    /// column lookup and `ALTER TABLE ... RENAME COLUMN`).
    pub fn references_column(&self, col_name: &str) -> bool {
        let target = col_name.trim().trim_matches('`');
        if target.is_empty() {
            return false;
        }
        let ignored: Vec<&str> = self
            .const_array_joins
            .iter()
            .map(|(alias, _)| alias.as_str())
            .collect();
        for gk in &self.group_by_keys {
            match gk {
                MvGroupKey::Column(c) => {
                    let clean = c.trim().trim_matches('`');
                    let col = clean.rsplit('.').next().unwrap_or(clean).trim_matches('`');
                    if !ignored.contains(&col) && col == target {
                        return true;
                    }
                }
                MvGroupKey::TimeBucket { column, .. } => {
                    let clean = column.trim().trim_matches('`');
                    let col = clean.rsplit('.').next().unwrap_or(clean).trim_matches('`');
                    if (!ignored.contains(&col) && col == target)
                        || mv_expr_references_column(column, target, &ignored)
                    {
                        return true;
                    }
                }
                MvGroupKey::Attribute { key, .. } => {
                    if key == target {
                        return true;
                    }
                }
                MvGroupKey::Expr { expr, .. } => {
                    if mv_expr_references_column(expr, target, &ignored) {
                        return true;
                    }
                }
            }
        }
        if let Some(ref flt) = self.where_filter
            && mv_filter_references_column(flt, target, &ignored)
        {
            return true;
        }
        for agg in &self.aggregates {
            if mv_expr_references_column(&agg.expr, target, &ignored) {
                return true;
            }
            if let Some(ref cond) = agg.condition
                && mv_filter_references_column(cond, target, &ignored)
            {
                return true;
            }
            match &agg.func {
                MvAggregateFunc::ArgMax { arg_expr } | MvAggregateFunc::ArgMin { arg_expr }
                    if mv_expr_references_column(arg_expr, target, &ignored) =>
                {
                    return true;
                }
                _ => {}
            }
        }
        self.rls_filters.iter().any(|(col, _)| col == target)
    }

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
            const_array_joins: Vec::new(),
            map_col_defaults: None,
        }
    }

    pub fn with_const_array_joins(mut self, joins: Vec<(String, Vec<String>)>) -> Self {
        self.const_array_joins = joins;
        self
    }

    pub fn with_map_col_defaults(mut self, defaults: BTreeMap<String, JsonValue>) -> Self {
        self.map_col_defaults = Some(defaults);
        self
    }

    pub(crate) fn const_array_join_expansion_count(&self) -> usize {
        if self.const_array_joins.is_empty() {
            return 1;
        }
        self.const_array_joins
            .iter()
            .fold(1usize, |acc, (_, vals)| acc.saturating_mul(vals.len()))
    }

    pub(crate) fn seen_lookup_combinations(&self) -> Option<usize> {
        if self.const_array_joins.is_empty() {
            return None;
        }
        let count = self.const_array_join_expansion_count();
        if count == 1
            && !crate::cluster::apply_level::apply_semantics_at_least(
                crate::cluster::apply_level::LEVEL_MV_ONE_VALUE_ARRAY_JOIN,
            )
        {
            return None;
        }
        Some(count)
    }

    pub(crate) fn const_array_join_combinations(&self) -> Vec<Vec<(String, String)>> {
        if self.const_array_joins.is_empty() {
            return Vec::new();
        }
        let mut combos: Vec<Vec<(String, String)>> =
            vec![Vec::with_capacity(self.const_array_joins.len())];
        for (alias, vals) in &self.const_array_joins {
            let mut next = Vec::with_capacity(combos.len().saturating_mul(vals.len()));
            for combo in &combos {
                for val in vals {
                    let mut cloned = combo.clone();
                    cloned.push((alias.clone(), val.clone()));
                    next.push(cloned);
                }
            }
            combos = next;
        }
        combos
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

    /// True static recursive AST check of whether any clause of this materialized view
    /// (`WHERE`, `GROUP BY`, aggregate expressions, `argMax`/`argMin` arguments, or `*IfState`
    /// combinator conditions) references `cost_usd` (or `cost`).
    pub(crate) fn reads_cost_usd(&self) -> bool {
        if self.where_filter.as_ref().is_some_and(MvFilter::reads_cost_usd) {
            return true;
        }
        if self.group_by_keys.iter().any(|k| match k {
            MvGroupKey::Column(c)
            | MvGroupKey::TimeBucket { column: c, .. }
            | MvGroupKey::Expr { expr: c, .. } => mv_expr_reads_cost_usd(c),
            MvGroupKey::Attribute { .. } => false,
        }) {
            return true;
        }
        self.aggregates.iter().any(|a| {
            mv_expr_reads_cost_usd(&a.expr)
                || a.condition.as_ref().is_some_and(MvFilter::reads_cost_usd)
                || match &a.func {
                    MvAggregateFunc::Count
                    | MvAggregateFunc::Sum
                    | MvAggregateFunc::Avg
                    | MvAggregateFunc::Min
                    | MvAggregateFunc::Max
                    | MvAggregateFunc::Uniq
                    | MvAggregateFunc::Quantile(_)
                    | MvAggregateFunc::Quantiles(_) => false,
                    MvAggregateFunc::ArgMax { arg_expr }
                    | MvAggregateFunc::ArgMin { arg_expr } => mv_expr_reads_cost_usd(arg_expr),
                }
        })
    }

    /// Exhaustively collect every non-`cost_usd` column and attribute statically referenced by
    /// this view's `WHERE`, `GROUP BY`, aggregate conditions, and aggregate argument expressions
    /// (including every branch of `if(...)`, `multiIf(...)`, `CASE`, `coalesce(...)`, etc.).
    pub(crate) fn static_non_cost_input_refs(&self) -> MvStaticInputRefs {
        let mut refs = MvStaticInputRefs::default();
        if let Some(ref wf) = self.where_filter {
            collect_mv_filter_input_refs(wf, &mut refs);
        }
        for gk in &self.group_by_keys {
            match gk {
                MvGroupKey::Column(c)
                | MvGroupKey::TimeBucket { column: c, .. }
                | MvGroupKey::Expr { expr: c, .. } => {
                    collect_mv_expr_input_refs_depth(c, 0, &mut refs);
                }
                MvGroupKey::Attribute { key, .. } => {
                    refs.attributes.insert(key.clone());
                }
            }
        }
        for agg in &self.aggregates {
            let trimmed = agg.expr.trim();
            if !matches!(trimmed, "" | "*" | "1") {
                collect_mv_expr_input_refs_depth(trimmed, 0, &mut refs);
            }
            if let Some(ref cond) = agg.condition {
                collect_mv_filter_input_refs(cond, &mut refs);
            }
            match &agg.func {
                MvAggregateFunc::Count
                | MvAggregateFunc::Sum
                | MvAggregateFunc::Avg
                | MvAggregateFunc::Min
                | MvAggregateFunc::Max
                | MvAggregateFunc::Uniq
                | MvAggregateFunc::Quantile(_)
                | MvAggregateFunc::Quantiles(_) => {}
                MvAggregateFunc::ArgMax { arg_expr } | MvAggregateFunc::ArgMin { arg_expr } => {
                    collect_mv_expr_input_refs_depth(arg_expr, 0, &mut refs);
                }
            }
        }
        refs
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
        if let Some(ref expected_tenant) = self.tenant_scope {
            let has_tenant_col = row
                .keys()
                .any(|k| CUSTOM_MV_TENANT_COLS.iter().any(|tc| k.eq_ignore_ascii_case(tc)));
            if has_tenant_col || self.rls_filters.is_empty() {
                let matched_tenant =
                    json_map_ci_matches_any(row, CUSTOM_MV_TENANT_COLS, expected_tenant);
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

    /// Statically inspect every filter, group-key, and aggregate expression in this stored view
    /// definition and return a diagnostic message if any expression cannot be computed by the
    /// per-row MV evaluator (for example, a view persisted by an earlier release with
    /// `WHERE input_tokens % 2 != 0` or an unsupported function in `GROUP BY` / `if(...)`).
    pub fn unsupported_eval_reason(&self) -> Option<String> {
        if let Some(ref wf) = self.where_filter
            && let Some(reason) = validate_mv_filter_static(wf)
        {
            return Some(format!("WHERE filter: {reason}"));
        }
        for gk in &self.group_by_keys {
            match gk {
                MvGroupKey::Column(c) => {
                    if let Some(reason) = validate_mv_operand_static(c) {
                        return Some(format!("GROUP BY column '{}': {reason}", c));
                    }
                }
                MvGroupKey::TimeBucket { column, .. } => {
                    if let Some(reason) = validate_mv_operand_static(column) {
                        return Some(format!("time bucket '{}': {reason}", column));
                    }
                }
                MvGroupKey::Expr { expr, alias } => {
                    if let Some(reason) = validate_mv_operand_static(expr) {
                        return Some(format!("GROUP BY expression '{}': {reason}", alias));
                    }
                }
                MvGroupKey::Attribute { .. } => {}
            }
        }
        for agg in &self.aggregates {
            let trimmed = agg.expr.trim();
            if !matches!(trimmed, "" | "*" | "1")
                && let Some(reason) = validate_mv_operand_static(trimmed)
            {
                return Some(format!("aggregate '{}': {reason}", agg.alias));
            }
            if let Some(ref cond) = agg.condition
                && let Some(reason) = validate_mv_filter_static(cond)
            {
                return Some(format!("aggregate '{}' condition: {reason}", agg.alias));
            }
            match &agg.func {
                MvAggregateFunc::ArgMax { arg_expr } | MvAggregateFunc::ArgMin { arg_expr } => {
                    if let Some(reason) = validate_mv_operand_static(arg_expr) {
                        return Some(format!("aggregate '{}' arg: {reason}", agg.alias));
                    }
                }
                _ => {}
            }
        }
        None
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
        if !self.const_array_joins.is_empty() {
            m.insert(
                "const_array_joins".into(),
                JsonValue::Array(
                    self.const_array_joins
                        .iter()
                        .map(|(alias, vals)| {
                            JsonValue::Array(vec![
                                JsonValue::String(alias.clone()),
                                JsonValue::Array(
                                    vals.iter().cloned().map(JsonValue::String).collect(),
                                ),
                            ])
                        })
                        .collect(),
                ),
            );
        }
        if let Some(ref map_col_defaults) = self.map_col_defaults {
            m.insert(
                "map_col_defaults".into(),
                JsonValue::Object(map_col_defaults.clone()),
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
        let mut const_array_joins = Vec::new();
        if let Some(arr) = v.get("const_array_joins").and_then(|x| x.as_array()) {
            for pair in arr {
                if let Some(items) = pair.as_array()
                    && items.len() == 2
                    && let (Some(alias), Some(vals_arr)) = (items[0].as_str(), items[1].as_array())
                {
                    let vals: Vec<String> = vals_arr
                        .iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect();
                    if !vals.is_empty() {
                        const_array_joins.push((alias.to_string(), vals));
                    }
                }
            }
        }
        let map_col_defaults = v
            .get("map_col_defaults")
            .and_then(|x| x.as_object())
            .map(|obj| {
                obj.iter()
                    .map(|(k, val)| (k.to_ascii_lowercase(), val.clone()))
                    .collect::<BTreeMap<String, JsonValue>>()
            });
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
            const_array_joins,
            map_col_defaults,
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

    /// Verify that a `*Merge` aggregate combinator name matches this stored state kind.
    pub fn validate_merge_combinator(&self, merge_fn_upper: &str) -> Result<()> {
        let matches = match merge_fn_upper {
            "COUNTMERGE" | "COUNTIFMERGE" | "COUNTMERGEIF" => {
                matches!(self, AggregateState::Count(_))
            }
            "SUMMERGE" | "SUMIFMERGE" | "SUMMERGEIF" => matches!(self, AggregateState::Sum(_)),
            "AVGMERGE" | "AVGIFMERGE" | "AVGMERGEIF" => matches!(self, AggregateState::Avg(_)),
            "MINMERGE" | "MINIFMERGE" | "MINMERGEIF" => matches!(self, AggregateState::Min(_)),
            "MAXMERGE" | "MAXIFMERGE" | "MAXMERGEIF" => matches!(self, AggregateState::Max(_)),
            "UNIQMERGE" | "UNIQIFMERGE" | "UNIQMERGEIF" | "UNIQEXACTMERGE"
            | "UNIQEXACTIFMERGE" | "UNIQEXACTMERGEIF" => matches!(self, AggregateState::Uniq(_)),
            "QUANTILEMERGE"
            | "QUANTILESMERGE"
            | "QUANTILETDIGESTMERGE"
            | "QUANTILESTDIGESTMERGE"
            | "QUANTILEEXACTMERGE"
            | "QUANTILESEXACTMERGE"
            | "QUANTILEIFMERGE"
            | "QUANTILEEXACTIFMERGE"
            | "QUANTILEMERGEIF" => matches!(self, AggregateState::Quantile(_)),
            "ARGMAXMERGE" | "ARG_MAX_MERGE" | "ARGMAXIFMERGE" | "ARGMAXMERGEIF" => {
                matches!(self, AggregateState::ArgMax(_))
            }
            "ARGMINMERGE" | "ARG_MIN_MERGE" | "ARGMINIFMERGE" | "ARGMINMERGEIF" => {
                matches!(self, AggregateState::ArgMin(_))
            }
            _ => false,
        };
        if !matches {
            return Err(DbError::InvalidArgument(format!(
                "aggregate function '{}' is incompatible with '{}' materialized view state",
                merge_fn_upper,
                self.kind_name()
            )));
        }
        Ok(())
    }

    pub fn write_json_compact(&self, out: &mut String) {
        use std::fmt::Write as _;
        match self {
            AggregateState::Count(s) => {
                let _ = write!(out, "{{\"count\":{},\"k\":\"count\"}}", s.count as i64);
            }
            AggregateState::Sum(s) => {
                let _ = write!(out, "{{\"count\":{},\"k\":\"sum\",\"sum\":", s.count as i64);
                JsonValue::Float(s.sum).write_compact(out);
                out.push('}');
            }
            AggregateState::Avg(s) => {
                let _ = write!(out, "{{\"count\":{},\"k\":\"avg\",\"sum\":", s.count as i64);
                JsonValue::Float(s.sum).write_compact(out);
                out.push('}');
            }
            _ => self.to_json().write_compact(out),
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
    fn write_json_compact(&self, canon_key: &str, out: &mut String) {
        out.push_str("{\"group_keys\":{");
        for (i, (k, v)) in self.group_keys.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            crate::codec::json::write_escaped_str(k, out);
            out.push(':');
            v.write_compact(out);
        }
        out.push_str("},\"key\":");
        crate::codec::json::write_escaped_str(canon_key, out);
        out.push_str(",\"states\":[");
        for (i, st) in self.states.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            st.write_json_compact(out);
        }
        out.push_str("]}");
    }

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
    /// `true` when `contribs` carries exact contributions / deterministic fingerprints for ALL
    /// aggregate variants (encoded in `flags` bit 1; pre-upgrade `dev` builds wrote bit 1 = 0 and
    /// left non-retractable `Min`/`Max`/`Uniq`/`Quantile`/`ArgMin`/`ArgMax` slots as `None`).
    has_full_contribs: bool,
    /// Provenance of the span's `cost_usd` (encoded in `flags` bits 2..=3; 0 extra bytes, ignored
    /// by older builds).
    cost_provenance: crate::model::span::CostProvenance,
    /// Optional 64-bit pricing-inputs hash for level-2 omitted auto-priceable spans (`AutoEstimated`
    /// / `OmittedLevel2`, encoded after `contribs` when `flags` bit 4 is set; `None` at level 1).
    pricing_hash: Option<u64>,
    group_key: String,
    /// Per-aggregate contribution (`Some(val)` for Sum/Avg/Quantile, `Some(1.0)` for Count, or
    /// deterministic 52-bit fingerprint for Min/Max/Uniq/ArgMin/ArgMax).
    contribs: Vec<Option<f64>>,
}

impl SeenSpanRecord {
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
            has_full_contribs: false,
            cost_provenance: crate::model::span::CostProvenance::Legacy,
            pricing_hash: None,
            group_key,
            contribs,
        })
    }

    fn encode_bin(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.version.to_le_bytes());
        let flags = u8::from(self.is_deleted)
            | if self.has_full_contribs { 2 } else { 0 }
            | self.cost_provenance.to_mv_flags_bits()
            | if self.pricing_hash.is_some() { 16 } else { 0 };
        out.push(flags);
        let gk = self.group_key.as_bytes();
        out.extend_from_slice(&(gk.len() as u32).to_le_bytes());
        out.extend_from_slice(gk);
        let clen = self.contribs.len().min(u16::MAX as usize) as u16;
        out.extend_from_slice(&clen.to_le_bytes());
        for c in self.contribs.iter().take(clen as usize) {
            match c {
                Some(v) => {
                    out.push(1);
                    out.extend_from_slice(&v.to_le_bytes());
                }
                None => out.push(0),
            }
        }
        if let Some(ph) = self.pricing_hash {
            out.extend_from_slice(&ph.to_le_bytes());
        }
    }

    fn decode_bin(buf: &[u8], pos: &mut usize) -> Result<Self> {
        let take = |n: usize, pos: &mut usize| -> Result<&[u8]> {
            let end = pos
                .checked_add(n)
                .ok_or_else(|| DbError::Corruption("seen record offset overflow".into()))?;
            if end > buf.len() {
                return Err(DbError::Corruption("truncated seen span record".into()));
            }
            let slice = &buf[*pos..end];
            *pos = end;
            Ok(slice)
        };
        let ver_b = take(8, pos)?;
        let version = u64::from_le_bytes(ver_b.try_into().unwrap());
        let flags = take(1, pos)?[0];
        let is_deleted = (flags & 1) != 0;
        let has_full_contribs = (flags & 2) != 0;
        let cost_provenance = crate::model::span::CostProvenance::from_mv_flags(flags);
        let has_pricing_hash = (flags & 16) != 0;
        let gk_len = u32::from_le_bytes(take(4, pos)?.try_into().unwrap()) as usize;
        let gk_bytes = take(gk_len, pos)?;
        let group_key = std::str::from_utf8(gk_bytes)
            .map_err(|e| DbError::Corruption(format!("invalid UTF-8 in seen group_key: {e}")))?
            .to_string();
        let clen = u16::from_le_bytes(take(2, pos)?.try_into().unwrap()) as usize;
        let mut contribs = Vec::with_capacity(clen);
        for _ in 0..clen {
            let tag = take(1, pos)?[0];
            if tag == 0 {
                contribs.push(None);
            } else {
                let v = f64::from_le_bytes(take(8, pos)?.try_into().unwrap());
                contribs.push(Some(v));
            }
        }
        let pricing_hash = if has_pricing_hash {
            Some(u64::from_le_bytes(take(8, pos)?.try_into().unwrap()))
        } else {
            None
        };
        Ok(Self {
            version,
            is_deleted,
            has_full_contribs,
            cost_provenance,
            pricing_hash,
            group_key,
            contribs,
        })
    }
}

pub(crate) fn encode_span_lww_key_parts(lk: &crate::model::span::SpanLwwKey) -> Vec<u8> {
    let t = lk.tenant_scope.as_bytes();
    let r = lk.raw_span_id.as_deref().unwrap_or("").as_bytes();
    let mut out = Vec::with_capacity(4 + t.len() + 16 + 8 + 4 + r.len());
    out.extend_from_slice(&(t.len() as u32).to_le_bytes());
    out.extend_from_slice(t);
    out.extend_from_slice(&lk.trace_id.0);
    out.extend_from_slice(&lk.span_id.0);
    out.extend_from_slice(&(r.len() as u32).to_le_bytes());
    out.extend_from_slice(r);
    out
}

pub(crate) fn encode_span_lww_key(span: &Span) -> Vec<u8> {
    encode_span_lww_key_parts(&span.lww_key())
}

fn decode_legacy_seen_key_str(key_str: &str) -> Vec<u8> {
    let mut parts = key_str.splitn(4, '\x1f');
    if let (Some(t), Some(tid_hex), Some(sid_hex), Some(raw)) =
        (parts.next(), parts.next(), parts.next(), parts.next())
        && let (Ok(tid), Ok(sid)) = (TraceId::from_hex(tid_hex), SpanId::from_hex(sid_hex))
    {
        let tb = t.as_bytes();
        let rb = raw.as_bytes();
        let mut out = Vec::with_capacity(4 + tb.len() + 16 + 8 + 4 + rb.len());
        out.extend_from_slice(&(tb.len() as u32).to_le_bytes());
        out.extend_from_slice(tb);
        out.extend_from_slice(&tid.0);
        out.extend_from_slice(&sid.0);
        out.extend_from_slice(&(rb.len() as u32).to_le_bytes());
        out.extend_from_slice(rb);
        return out;
    }
    key_str.as_bytes().to_vec()
}

#[inline]
fn seen_key_hash_pair(key: &[u8]) -> (u64, u64) {
    #[inline]
    fn mix64(mut z: u64) -> u64 {
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0x8422_2325_cbf2_9ce4;
    for &b in key {
        h1 ^= b as u64;
        h1 = h1.wrapping_mul(0x0000_0100_0000_01b3);
        h2 = h2
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            .wrapping_add((b as u64) + 1);
    }
    (mix64(h1), mix64(h2) | 1)
}

#[inline]
fn seen_bloom_insert(bits: &mut [u8], num_bits: usize, key: &[u8]) {
    if num_bits == 0 || bits.is_empty() {
        return;
    }
    let (h1, h2) = seen_key_hash_pair(key);
    let m = num_bits as u64;
    for i in 0..7u64 {
        let bit = (h1.wrapping_add(i.wrapping_mul(h2)) % m) as usize;
        bits[bit >> 3] |= 1u8 << (bit & 7);
    }
}

#[inline]
fn seen_bloom_may_contain(bits: &[u8], num_bits: usize, key: &[u8]) -> bool {
    if num_bits == 0 || bits.is_empty() {
        return false;
    }
    let (h1, h2) = seen_key_hash_pair(key);
    let m = num_bits as u64;
    for i in 0..7u64 {
        let bit = (h1.wrapping_add(i.wrapping_mul(h2)) % m) as usize;
        if (bits[bit >> 3] & (1u8 << (bit & 7))) == 0 {
            return false;
        }
    }
    true
}

#[inline]
fn mv_seen_block_aad(mv_name: &str, sst_seq: u64, blk_idx: u32) -> Vec<u8> {
    format!("trajectdb:mv:seen:{mv_name}:{sst_seq}:b{blk_idx}").into_bytes()
}

#[inline]
fn mv_seen_index_aad(mv_name: &str, sst_seq: u64) -> Vec<u8> {
    format!("trajectdb:mv:seen:{mv_name}:{sst_seq}:idx").into_bytes()
}

fn mv_seen_sst_path(states_dir: &Path, mv_name: &str, sst_seq: u64) -> PathBuf {
    states_dir.join(format!("{mv_name}.seen.{sst_seq}.sst"))
}

fn cleanup_mv_seen_sst_files(states_dir: &Path, mv_name: &str, keep: &[Arc<SeenSstHandle>]) -> Result<()> {
    let prefix = format!("{mv_name}.seen.");
    let paths: HashSet<_> = keep.iter().map(|s| &s.path).collect();
    for entry in fs::read_dir(states_dir)? {
        let entry = entry?;
        let fname = entry.file_name();
        let Some(name_str) = fname.to_str() else {
            continue;
        };
        if name_str.starts_with(&prefix)
            && (name_str.ends_with(".sst") || name_str.ends_with(".sst.tmp"))
            && !paths.contains(&entry.path())
        {
            remove_file_if_exists(&entry.path())?;
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct SeenSstBlockMeta {
    first_key: Vec<u8>,
    last_key: Vec<u8>,
    offset: u64,
    len: u32,
    crc32c: u32,
}

#[derive(Debug, Clone)]
struct SeenSstHandle {
    mv_name: String,
    path: PathBuf,
    seq: u64,
    encrypted: bool,
    total_entries: u64,
    level: u32,
    bloom_bits: Vec<u8>,
    bloom_num_bits: usize,
    blocks: Vec<SeenSstBlockMeta>,
}

#[cfg(test)]
thread_local! {
    static SEEN_WRITE_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}

impl SeenSstHandle {
    fn open(
        mv_name: &str,
        path: PathBuf,
        expected_seq: u64,
        active_kr: Option<&KeyRing>,
    ) -> Result<Self> {
        let mut f = fs::File::open(&path)?;
        let file_len = f.metadata()?.len();
        if file_len < 40 {
            return Err(DbError::Corruption(format!(
                "MV '{mv_name}' seen SST '{}' truncated ({file_len} bytes)",
                path.display()
            )));
        }
        let mut hdr = [0u8; 16];
        f.read_exact(&mut hdr)?;
        if &hdr[0..4] != SEEN_SST_MAGIC {
            return Err(DbError::Corruption(format!(
                "MV '{mv_name}' seen SST invalid magic"
            )));
        }
        let ver = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
        if ver != SEEN_SST_VERSION {
            return Err(DbError::Corruption(format!(
                "MV '{mv_name}' unsupported seen SST version {ver}"
            )));
        }
        let hdr_seq = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
        if hdr_seq != expected_seq {
            return Err(DbError::Corruption(format!(
                "MV '{mv_name}' seen SST seq mismatch (expected {expected_seq}, got {hdr_seq})"
            )));
        }
        f.seek(SeekFrom::End(-24))?;
        let mut ftr = [0u8; 24];
        f.read_exact(&mut ftr)?;
        if &ftr[20..24] != SEEN_SST_FOOTER_MAGIC {
            return Err(DbError::Corruption(format!(
                "MV '{mv_name}' seen SST invalid footer magic"
            )));
        }
        let index_offset = u64::from_le_bytes(ftr[0..8].try_into().unwrap());
        let index_len = u64::from_le_bytes(ftr[8..16].try_into().unwrap());
        let expected_crc = u32::from_le_bytes(ftr[16..20].try_into().unwrap());
        let index_end = index_offset
            .checked_add(index_len)
            .ok_or_else(|| DbError::Corruption("seen SST index offset overflow".into()))?;
        if index_offset < 16 || index_end + 24 != file_len {
            return Err(DbError::Corruption(format!(
                "MV '{mv_name}' seen SST index bounds invalid"
            )));
        }
        f.seek(SeekFrom::Start(index_offset))?;
        let mut raw_index = vec![0u8; index_len as usize];
        f.read_exact(&mut raw_index)?;
        let actual_crc = crc32c(&raw_index);
        if actual_crc != expected_crc {
            return Err(DbError::Corruption(format!(
                "MV '{mv_name}' seen SST index CRC32C mismatch"
            )));
        }
        let encrypted = is_aead_envelope(&raw_index);
        let plain_index = if encrypted {
            let Some(kr) = active_kr else {
                return Err(DbError::Corruption(format!(
                    "MV '{mv_name}' seen SST is AEAD-encrypted but no KMS KeyRing was provided"
                )));
            };
            kr.decrypt(&mv_seen_index_aad(mv_name, hdr_seq), &raw_index)?
        } else if active_kr.is_some() {
            return Err(DbError::Corruption(format!(
                "plaintext MV '{mv_name}' seen SST rejected while KMS KeyRing is configured"
            )));
        } else {
            raw_index
        };

        let mut pos = 0usize;
        fn take<'a>(buf: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8]> {
            let end = pos
                .checked_add(n)
                .ok_or_else(|| DbError::Corruption("seen SST index overflow".into()))?;
            if end > buf.len() {
                return Err(DbError::Corruption("truncated seen SST index".into()));
            }
            let s = &buf[*pos..end];
            *pos = end;
            Ok(s)
        }
        let total_entries =
            u64::from_le_bytes(take(&plain_index, &mut pos, 8)?.try_into().unwrap());
        let bloom_num_bits =
            u64::from_le_bytes(take(&plain_index, &mut pos, 8)?.try_into().unwrap()) as usize;
        let bloom_len =
            u32::from_le_bytes(take(&plain_index, &mut pos, 4)?.try_into().unwrap()) as usize;
        let bloom_bits = take(&plain_index, &mut pos, bloom_len)?.to_vec();
        let num_blocks =
            u32::from_le_bytes(take(&plain_index, &mut pos, 4)?.try_into().unwrap()) as usize;
        let mut blocks = Vec::with_capacity(num_blocks);
        for _ in 0..num_blocks {
            let fk_len =
                u32::from_le_bytes(take(&plain_index, &mut pos, 4)?.try_into().unwrap()) as usize;
            let first_key = take(&plain_index, &mut pos, fk_len)?.to_vec();
            let lk_len =
                u32::from_le_bytes(take(&plain_index, &mut pos, 4)?.try_into().unwrap()) as usize;
            let last_key = take(&plain_index, &mut pos, lk_len)?.to_vec();
            let offset = u64::from_le_bytes(take(&plain_index, &mut pos, 8)?.try_into().unwrap());
            let len = u32::from_le_bytes(take(&plain_index, &mut pos, 4)?.try_into().unwrap());
            let crc = u32::from_le_bytes(take(&plain_index, &mut pos, 4)?.try_into().unwrap());
            if offset < 16 || offset.saturating_add(len as u64) > index_offset {
                return Err(DbError::Corruption(format!(
                    "MV '{mv_name}' seen SST block range out of bounds"
                )));
            }
            blocks.push(SeenSstBlockMeta {
                first_key,
                last_key,
                offset,
                len,
                crc32c: crc,
            });
        }
        Ok(Self {
            mv_name: mv_name.to_string(),
            path,
            seq: hdr_seq,
            encrypted,
            total_entries,
            level: 0,
            bloom_bits,
            bloom_num_bits,
            blocks,
        })
    }

    #[inline]
    fn may_contain(&self, key: &[u8]) -> bool {
        !self.blocks.is_empty() && seen_bloom_may_contain(&self.bloom_bits, self.bloom_num_bits, key)
    }

    fn read_block_entries(
        &self,
        file: &mut fs::File,
        blk_idx: usize,
        active_kr: Option<&KeyRing>,
    ) -> Result<Vec<(Vec<u8>, SeenSpanRecord)>> {
        let blk = &self.blocks[blk_idx];
        file.seek(SeekFrom::Start(blk.offset))?;
        let mut raw = vec![0u8; blk.len as usize];
        file.read_exact(&mut raw)?;
        let actual_crc = crc32c(&raw);
        if actual_crc != blk.crc32c {
            return Err(DbError::Corruption(format!(
                "MV '{}' seen SST block {blk_idx} CRC32C mismatch",
                self.mv_name
            )));
        }
        let plain = if self.encrypted || is_aead_envelope(&raw) {
            let Some(kr) = active_kr else {
                return Err(DbError::Corruption(format!(
                    "MV '{}' seen SST block {blk_idx} is AEAD-encrypted without KMS KeyRing",
                    self.mv_name
                )));
            };
            kr.decrypt(&mv_seen_block_aad(&self.mv_name, self.seq, blk_idx as u32), &raw)?
        } else {
            raw
        };
        if plain.len() < 4 {
            return Err(DbError::Corruption("truncated seen SST block header".into()));
        }
        let mut pos = 4usize;
        let count = u32::from_le_bytes(plain[0..4].try_into().unwrap()) as usize;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            if pos + 4 > plain.len() {
                return Err(DbError::Corruption("truncated seen SST entry key length".into()));
            }
            let klen = u32::from_le_bytes(plain[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if pos + klen > plain.len() {
                return Err(DbError::Corruption("truncated seen SST entry key".into()));
            }
            let key = plain[pos..pos + klen].to_vec();
            pos += klen;
            let rec = SeenSpanRecord::decode_bin(&plain, &mut pos)?;
            out.push((key, rec));
        }
        Ok(out)
    }

    fn prefetch_keys(
        &self,
        keys: &[Vec<u8>],
        active_kr: Option<&KeyRing>,
    ) -> Result<HashMap<Vec<u8>, SeenSpanRecord>> {
        if self.blocks.is_empty() || keys.is_empty() {
            return Ok(HashMap::new());
        }
        let mut by_block: BTreeMap<usize, Vec<&[u8]>> = BTreeMap::new();
        for key in keys {
            if !self.may_contain(key) {
                continue;
            }
            let idx = self
                .blocks
                .partition_point(|b| b.last_key.as_slice() < key.as_slice());
            if idx < self.blocks.len() && key.as_slice() >= self.blocks[idx].first_key.as_slice() {
                by_block.entry(idx).or_default().push(key.as_slice());
            }
        }
        if by_block.is_empty() {
            return Ok(HashMap::new());
        }
        let mut f = fs::File::open(&self.path)?;
        let mut out = HashMap::with_capacity(keys.len().min(4096));
        for (blk_idx, req_keys) in by_block {
            let entries = self.read_block_entries(&mut f, blk_idx, active_kr)?;
            for rk in req_keys {
                if let Ok(pos) = entries.binary_search_by(|(k, _)| k.as_slice().cmp(rk)) {
                    let (ref k, ref rec) = entries[pos];
                    out.insert(k.clone(), rec.clone());
                }
            }
        }
        Ok(out)
    }

    fn merge_and_write(
        states_dir: &Path,
        mv_name: &str,
        new_seq: u64,
        old: &[Arc<SeenSstHandle>],
        mem: &HashMap<Vec<u8>, SeenSpanRecord>,
        active_kr: Option<&KeyRing>,
    ) -> Result<Self> {
        let mut mem_sorted: Vec<(&[u8], &SeenSpanRecord)> =
            mem.iter().map(|(k, v)| (k.as_slice(), v)).collect();
        mem_sorted.sort_unstable_by(|a, b| a.0.cmp(b.0));

        let est_entries = old.iter().map(|s| s.total_entries as usize).sum::<usize>() + mem_sorted.len();
        let bloom_num_bits = (est_entries.max(64).saturating_mul(10)).next_multiple_of(8);
        let mut bloom_bits = vec![0u8; bloom_num_bits / 8];

        #[cfg(test)]
        if let Some(pause) = SEEN_WRITE_HOOK.with(|hook| hook.borrow_mut().take()) {
            pause();
        }
        let final_path = mv_seen_sst_path(states_dir, mv_name, new_seq);
        let tmp_path = final_path.with_extension("sst.tmp");
        let mut out_file = fs::File::create(&tmp_path)?;
        let mut hdr = [0u8; 16];
        hdr[0..4].copy_from_slice(SEEN_SST_MAGIC);
        hdr[4..8].copy_from_slice(&SEEN_SST_VERSION.to_le_bytes());
        hdr[8..16].copy_from_slice(&new_seq.to_le_bytes());
        out_file.write_all(&hdr)?;
        let mut cur_offset: u64 = 16;

        let mut blocks: Vec<SeenSstBlockMeta> = Vec::new();
        let mut block_buf: Vec<(Vec<u8>, SeenSpanRecord)> =
            Vec::with_capacity(SEEN_SST_BLOCK_ENTRIES);
        let mut total_entries: u64 = 0;

        let flush_block = |buf: &mut Vec<(Vec<u8>, SeenSpanRecord)>,
                           out_file: &mut fs::File,
                           cur_offset: &mut u64,
                           blocks: &mut Vec<SeenSstBlockMeta>|
         -> Result<()> {
            if buf.is_empty() {
                return Ok(());
            }
            let first_key = buf.first().unwrap().0.clone();
            let last_key = buf.last().unwrap().0.clone();
            let mut plain = Vec::with_capacity(buf.len() * 64);
            plain.extend_from_slice(&(buf.len() as u32).to_le_bytes());
            for (k, r) in buf.iter() {
                plain.extend_from_slice(&(k.len() as u32).to_le_bytes());
                plain.extend_from_slice(k);
                r.encode_bin(&mut plain);
            }
            let blk_idx = blocks.len() as u32;
            let disk = if let Some(kr) = active_kr {
                kr.encrypt(&mv_seen_block_aad(mv_name, new_seq, blk_idx), &plain)?
            } else {
                plain
            };
            let crc = crc32c(&disk);
            let len: u32 = disk
                .len()
                .try_into()
                .map_err(|_| DbError::PayloadTooLarge("MV seen SST block exceeds u32".into()))?;
            out_file.write_all(&disk)?;
            blocks.push(SeenSstBlockMeta {
                first_key,
                last_key,
                offset: *cur_offset,
                len,
                crc32c: crc,
            });
            *cur_offset += len as u64;
            buf.clear();
            Ok(())
        };

        // One sorted block per input. On a tie consume all matching heads
        // in chronological order, so the last (newest) mutation survives.
        let mut readers = old.iter()
            .map(|s| SeenSstIter::new(s, active_kr)).collect::<Result<Vec<_>>>()?;
        let mut heads = readers.iter_mut()
            .map(SeenSstIter::next_entry).collect::<Result<Vec<_>>>()?;
        let mut mem = mem_sorted.into_iter().peekable();
        while let Some(key) = heads
            .iter()
            .flatten()
            .map(|(k, _)| k.as_slice())
            .chain(mem.peek().map(|(k, _)| *k))
            .min()
            .map(|k: &[u8]| k.to_vec())
        {
            let mut winner = None;
            for (head, reader) in heads.iter_mut().zip(&mut readers) {
                if head.as_ref().is_some_and(|(k, _)| *k == key) {
                    winner = head.take().map(|(_, r)| r);
                    *head = reader.next_entry()?;
                }
            }
            if mem.peek().is_some_and(|(k, _)| *k == key) {
                winner = mem.next().map(|(_, r)| r.clone());
            }
            let (k, r) = (key, winner.expect("minimum came from a nonempty input"));
            seen_bloom_insert(&mut bloom_bits, bloom_num_bits, &k);
            total_entries += 1;
            block_buf.push((k, r));
            if block_buf.len() >= SEEN_SST_BLOCK_ENTRIES {
                flush_block(&mut block_buf, &mut out_file, &mut cur_offset, &mut blocks)?;
            }
        }
        flush_block(&mut block_buf, &mut out_file, &mut cur_offset, &mut blocks)?;

        let index_offset = cur_offset;
        let mut plain_index = Vec::with_capacity(24 + bloom_bits.len() + blocks.len() * 96);
        plain_index.extend_from_slice(&total_entries.to_le_bytes());
        plain_index.extend_from_slice(&(bloom_num_bits as u64).to_le_bytes());
        plain_index.extend_from_slice(&(bloom_bits.len() as u32).to_le_bytes());
        plain_index.extend_from_slice(&bloom_bits);
        plain_index.extend_from_slice(&(blocks.len() as u32).to_le_bytes());
        for b in &blocks {
            plain_index.extend_from_slice(&(b.first_key.len() as u32).to_le_bytes());
            plain_index.extend_from_slice(&b.first_key);
            plain_index.extend_from_slice(&(b.last_key.len() as u32).to_le_bytes());
            plain_index.extend_from_slice(&b.last_key);
            plain_index.extend_from_slice(&b.offset.to_le_bytes());
            plain_index.extend_from_slice(&b.len.to_le_bytes());
            plain_index.extend_from_slice(&b.crc32c.to_le_bytes());
        }
        let disk_index = if let Some(kr) = active_kr {
            kr.encrypt(&mv_seen_index_aad(mv_name, new_seq), &plain_index)?
        } else {
            plain_index
        };
        let index_crc = crc32c(&disk_index);
        let index_len = disk_index.len() as u64;
        out_file.write_all(&disk_index)?;
        let mut ftr = [0u8; 24];
        ftr[0..8].copy_from_slice(&index_offset.to_le_bytes());
        ftr[8..16].copy_from_slice(&index_len.to_le_bytes());
        ftr[16..20].copy_from_slice(&index_crc.to_le_bytes());
        ftr[20..24].copy_from_slice(SEEN_SST_FOOTER_MAGIC);
        out_file.write_all(&ftr)?;
        out_file.sync_all()?;
        drop(out_file);
        fs::rename(&tmp_path, &final_path)?;
        let _ = crate::storage::kernel_io::sync_dir(states_dir);
        Ok(Self {
            mv_name: mv_name.to_string(),
            path: final_path,
            seq: new_seq,
            encrypted: active_kr.is_some(),
            total_entries,
            level: 0,
            bloom_bits,
            bloom_num_bits,
            blocks,
        })
    }
}

struct SeenSstIter<'a> {
    sst: &'a SeenSstHandle,
    active_kr: Option<&'a KeyRing>,
    file: fs::File,
    next_block: usize,
    cur_entries: std::vec::IntoIter<(Vec<u8>, SeenSpanRecord)>,
}

impl<'a> SeenSstIter<'a> {
    fn new(sst: &'a SeenSstHandle, active_kr: Option<&'a KeyRing>) -> Result<Self> {
        let file = fs::File::open(&sst.path)?;
        Ok(Self {
            sst,
            active_kr,
            file,
            next_block: 0,
            cur_entries: Vec::new().into_iter(),
        })
    }

    fn next_entry(&mut self) -> Result<Option<(Vec<u8>, SeenSpanRecord)>> {
        loop {
            if let Some(item) = self.cur_entries.next() {
                return Ok(Some(item));
            }
            if self.next_block >= self.sst.blocks.len() {
                return Ok(None);
            }
            let blk = self
                .sst
                .read_block_entries(&mut self.file, self.next_block, self.active_kr)?;
            self.next_block += 1;
            self.cur_entries = blk.into_iter();
        }
    }
}

#[derive(Default)]
struct SeenSpanStore {
    mem: HashMap<Vec<u8>, SeenSpanRecord>,
    // Chronological, immutable. Sharing handles keeps checkpoint planning independent of index bytes.
    runs: Vec<Arc<SeenSstHandle>>,
}

/// Encode identity records in the base64 `[count][key len][key][record]...` layout that
/// `LoadedMv::apply_seen_records` reads (WAL deltas and exported `seen_chunks`).
fn encode_seen_chunk(records: &[(Vec<u8>, SeenSpanRecord)]) -> JsonValue {
    let mut seen = Vec::with_capacity(4 + records.len() * 64);
    seen.extend_from_slice(&(records.len() as u32).to_le_bytes());
    for (key, record) in records {
        seen.extend_from_slice(&(key.len() as u32).to_le_bytes());
        seen.extend_from_slice(key);
        record.encode_bin(&mut seen);
    }
    JsonValue::String(base64_encode(&seen))
}

/// One view as [`MaterializedViewCatalog::export_state_bytes`] writes it.
struct ExportedMvView {
    name: String,
    /// `def`, `has_retraction`, `coverage_valid`, and `state_corrupt` and `file_damage` when set.
    /// Unlike in a state file, the two marks are the ones that entries go by.
    header: BTreeMap<String, JsonValue>,
    groups: Vec<JsonValue>,
    /// Identity history of a `spans` or `scores` view; `None` for every other source.
    seen_chunks: Option<Vec<JsonValue>>,
}

/// One piece of [`MaterializedViewCatalog::export_state_parts`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MvStateExportPart {
    /// The export document with every view's `groups` (and, for a `spans` or `scores` view,
    /// `seen_chunks`) left empty.
    Defs(String),
    /// `{"groups":[...],"mv":<name>}` or `{"seen_chunks":[...],"mv":<name>}` for one view.
    Part(String),
}

/// Emit `items` as `{"<field>":[...],"<owner_key>":<owner>}` objects of at most
/// `target_bytes` of JSON each. An item larger than the target travels alone. `owner` must
/// already be JSON-encoded; `field` and `owner_key` are plain ASCII names.
pub(crate) fn emit_json_array_parts<F>(
    owner_key: &str,
    owner: &str,
    field: &str,
    items: impl IntoIterator<Item = JsonValue>,
    target_bytes: usize,
    sink: F,
) -> Result<()>
where
    F: FnMut(String) -> Result<()>,
{
    emit_json_array_parts_with_internal_floats(
        owner_key,
        owner,
        field,
        items,
        target_bytes,
        false,
        sink,
    )
}

/// [`emit_json_array_parts`], optionally preserving IEEE-754 non-finite floats using the tagged
/// internal JSON encoding when `internal_floats` is `true`.
pub(crate) fn emit_json_array_parts_with_internal_floats<F>(
    owner_key: &str,
    owner: &str,
    field: &str,
    items: impl IntoIterator<Item = JsonValue>,
    target_bytes: usize,
    internal_floats: bool,
    mut sink: F,
) -> Result<()>
where
    F: FnMut(String) -> Result<()>,
{
    let overhead = field.len() + owner_key.len() + owner.len() + 12;
    let budget = target_bytes.max(1024);
    let wrap = |body: &str, tagged: bool| {
        if tagged {
            format!(
                "{}{{\"{field}\":[{body}],\"{owner_key}\":{owner}}}",
                json::INTERNAL_STORAGE_PREFIX
            )
        } else {
            format!("{{\"{field}\":[{body}],\"{owner_key}\":{owner}}}")
        }
    };
    let mut body = String::new();
    let mut count = 0usize;
    let mut batch_tagged = false;
    for item in items {
        let item_needs_internal = internal_floats && item.needs_internal_encoding();
        let encoded = if internal_floats {
            item.to_internal_string()
        } else {
            item.to_canonical_string()
        };
        if count > 0 && overhead + body.len() + 1 + encoded.len() > budget {
            sink(wrap(&body, batch_tagged))?;
            body.clear();
            count = 0;
            batch_tagged = false;
        }
        if count > 0 {
            body.push(',');
        }
        body.push_str(&encoded);
        batch_tagged |= item_needs_internal;
        count += 1;
    }
    if count > 0 {
        sink(wrap(&body, batch_tagged))?;
    }
    Ok(())
}

/// Decode one view of an export document. Shared by [`MaterializedViewCatalog::import_state_bytes`]
/// and [`MvStateImport::begin`], so both read a view the same way.
fn decode_exported_view(item: &JsonValue) -> Result<LoadedMv> {
    let def_val = item
        .get("def")
        .ok_or_else(|| DbError::Corruption("exported MV missing def".into()))?;
    let def = MaterializedViewDef::from_json(def_val)?;
    validate_identifier(&def.name)?;
    let mut loaded = LoadedMv::new(def);
    if let Some(hr) = item.get("has_retraction").and_then(|x| x.as_bool()) {
        loaded.has_retraction = hr;
    }
    // The two marks decide what entries, ingest and rewrites inside entries do, so the receiver
    // takes them exactly as the sender has them. `file_damage` alone refuses direct statements
    // here as well. The document does not say which custom-table rows the groups cover, so only a
    // rebuild repairs the copy.
    if let Some(cv) = item.get("coverage_valid").and_then(|x| x.as_bool()) {
        loaded.coverage_valid = cv;
    }
    if let Some(sc) = item.get("state_corrupt").and_then(|x| x.as_bool()) {
        loaded.state_corrupt = sc;
    }
    loaded.file_damage = item.get("file_damage").map(|_| FileDamage::Rebuild);
    if let Some(garr) = item.get("groups").and_then(|x| x.as_array()) {
        for g in garr {
            let (k, e) = MvGroupEntry::from_json(g, loaded.def.aggregates.len())?;
            loaded.groups.insert(k, e);
        }
    }
    loaded.recompute_total_count_rows();
    let is_spans = loaded.def.source_table == MvSourceTable::Spans;
    if is_spans || loaded.def.source_table == MvSourceTable::Scores {
        let kind = if is_spans { "span" } else { "score" };
        match item.get("seen_chunks") {
            Some(JsonValue::Array(chunks)) => {
                for chunk in chunks {
                    let encoded = chunk.as_str().ok_or_else(|| {
                        DbError::Corruption(format!(
                            "MV '{}' has an invalid {kind} identity chunk",
                            loaded.def.name
                        ))
                    })?;
                    loaded.apply_seen_records(&base64_decode(encoded)?)?;
                }
            }
            Some(_) => {
                return Err(DbError::Corruption(format!(
                    "MV '{}' has invalid {kind} version history",
                    loaded.def.name
                )));
            }
            // Older exporters sent score views without their per-score history.
            // Such a view imports its groups as before.
            None if loaded.groups.is_empty() || !is_spans => {}
            None => {
                // An older exporter sent the groups without their identity
                // history. Keep the bundle importable, but never let a later
                // update count a span twice.
                loaded.coverage_valid = false;
                loaded.state_corrupt = true;
            }
        }
    }
    Ok(loaded)
}

/// Rebuilds the views of [`MaterializedViewCatalog::export_state_parts`] one part at a time.
/// Nothing reaches the catalog, its files or its registry until
/// [`MaterializedViewCatalog::finish_state_import`].
pub struct MvStateImport {
    views: HashMap<String, LoadedMv>,
    internal_floats: bool,
}

impl MvStateImport {
    /// Start from the definitions document ([`MvStateExportPart::Defs`]).
    pub fn begin(defs: &[u8]) -> Result<Self> {
        Self::begin_with_internal_floats(defs, false)
    }

    /// [`Self::begin`], optionally decoding tagged internal non-finite float encodings when
    /// `internal_floats` is `true`.
    pub fn begin_with_internal_floats(defs: &[u8], internal_floats: bool) -> Result<Self> {
        let text = std::str::from_utf8(defs).map_err(|e| DbError::Corruption(e.to_string()))?;
        let parsed = if internal_floats {
            json::parse_tagged_internal(text)?
        } else {
            json::parse(text)?
        };
        let mut views = HashMap::new();
        if let Some(arr) = parsed.get("views").and_then(|x| x.as_array()) {
            for item in arr {
                let loaded = decode_exported_view(item)?;
                views.insert(loaded.def.name.clone(), loaded);
            }
        }
        Ok(Self {
            views,
            internal_floats,
        })
    }

    /// Add one [`MvStateExportPart::Part`]: group states or identity history of a view that
    /// the definitions document lists. Identity history of a view that keeps none is
    /// ignored, as in a whole document.
    pub fn add_part(&mut self, part: &[u8]) -> Result<()> {
        self.add_part_with_internal_floats(part, false)
    }

    /// [`Self::add_part`], optionally decoding tagged internal non-finite float encodings when
    /// `internal_floats` is `true`.
    pub fn add_part_with_internal_floats(
        &mut self,
        part: &[u8],
        internal_floats: bool,
    ) -> Result<()> {
        let text = std::str::from_utf8(part).map_err(|e| DbError::Corruption(e.to_string()))?;
        let parsed = if internal_floats {
            json::parse_tagged_internal(text)?
        } else {
            json::parse(text)?
        };
        let name = parsed
            .get("mv")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("MV state part names no view".into()))?;
        let loaded = self.views.get_mut(name).ok_or_else(|| {
            DbError::Corruption(format!(
                "MV state part for view '{name}', which the definitions do not list"
            ))
        })?;
        if let Some(groups) = parsed.get("groups") {
            let groups = groups.as_array().ok_or_else(|| {
                DbError::Corruption(format!("MV '{name}' has an invalid group part"))
            })?;
            let aggregates = loaded.def.aggregates.len();
            for g in groups {
                let (k, e) = MvGroupEntry::from_json(g, aggregates)?;
                loaded.groups.insert(k, e);
            }
        }
        let is_spans = loaded.def.source_table == MvSourceTable::Spans;
        if let Some(chunks) = parsed.get("seen_chunks")
            && (is_spans || loaded.def.source_table == MvSourceTable::Scores)
        {
            let kind = if is_spans { "span" } else { "score" };
            let chunks = chunks.as_array().ok_or_else(|| {
                DbError::Corruption(format!("MV '{name}' has invalid {kind} version history"))
            })?;
            for chunk in chunks {
                let encoded = chunk.as_str().ok_or_else(|| {
                    DbError::Corruption(format!(
                        "MV '{name}' has an invalid {kind} identity chunk"
                    ))
                })?;
                loaded.apply_seen_records(&base64_decode(encoded)?)?;
            }
        }
        Ok(())
    }

    /// Join a definitions document and its parts into the single document that
    /// [`MaterializedViewCatalog::import_state_bytes`] reads, for a receiver that does not
    /// accept parts. The result has no size bound; the caller checks it.
    pub fn assemble_document(defs: &str, parts: &[String]) -> Result<String> {
        Self::assemble_document_with_internal_floats(defs, parts, false)
    }

    /// [`Self::assemble_document`], preserving tagged internal non-finite float encodings when
    /// `internal_floats` is `true`.
    pub fn assemble_document_with_internal_floats(
        defs: &str,
        parts: &[String],
        internal_floats: bool,
    ) -> Result<String> {
        let mut root = if internal_floats {
            json::parse_tagged_internal(defs)?
        } else {
            json::parse(defs)?
        };
        let JsonValue::Object(root_map) = &mut root else {
            return Err(DbError::Corruption("MV definitions document is not an object".into()));
        };
        let Some(JsonValue::Array(views)) = root_map.get_mut("views") else {
            return Err(DbError::Corruption("MV definitions document lists no views".into()));
        };
        let mut index: HashMap<String, usize> = HashMap::with_capacity(views.len());
        for (i, view) in views.iter().enumerate() {
            let name = view
                .get("def")
                .and_then(|d| d.get("name"))
                .and_then(|n| n.as_str())
                .ok_or_else(|| DbError::Corruption("exported MV missing def".into()))?;
            index.insert(name.to_string(), i);
        }
        for part in parts {
            let parsed_part = if internal_floats {
                json::parse_tagged_internal(part)?
            } else {
                json::parse(part)?
            };
            let JsonValue::Object(mut fields) = parsed_part else {
                return Err(DbError::Corruption("MV state part is not an object".into()));
            };
            let Some(JsonValue::String(name)) = fields.remove("mv") else {
                return Err(DbError::Corruption("MV state part names no view".into()));
            };
            let i = *index.get(&name).ok_or_else(|| {
                DbError::Corruption(format!(
                    "MV state part for view '{name}', which the definitions do not list"
                ))
            })?;
            let JsonValue::Object(view) = &mut views[i] else {
                return Err(DbError::Corruption(format!("exported MV '{name}' is not an object")));
            };
            for field in ["groups", "seen_chunks"] {
                let Some(value) = fields.remove(field) else {
                    continue;
                };
                let JsonValue::Array(items) = value else {
                    return Err(DbError::Corruption(format!(
                        "MV '{name}' has an invalid {field} part"
                    )));
                };
                match view
                    .entry(field.to_string())
                    .or_insert_with(|| JsonValue::Array(Vec::new()))
                {
                    JsonValue::Array(existing) => existing.extend(items),
                    _ => {
                        return Err(DbError::Corruption(format!(
                            "exported MV '{name}' has an invalid {field} field"
                        )));
                    }
                }
            }
        }
        if internal_floats {
            Ok(root.to_tagged_internal_string())
        } else {
            Ok(root.to_canonical_string())
        }
    }
}

impl SeenSpanStore {
    /// Every identity record as base64 chunks of at most one SST block: immutable runs
    /// oldest first, then the in-memory map. Applying the chunks in order keeps the newest
    /// record of each key, including tombstones and filtered-out watermarks.
    fn export_chunks(&self, kr: Option<&KeyRing>) -> Result<Vec<JsonValue>> {
        let mut chunks = Vec::new();
        let mut batch = Vec::with_capacity(SEEN_SST_BLOCK_ENTRIES);
        let mut push = |key: Vec<u8>, record: SeenSpanRecord| {
            batch.push((key, record));
            if batch.len() >= SEEN_SST_BLOCK_ENTRIES {
                chunks.push(encode_seen_chunk(&batch));
                batch.clear();
            }
        };
        for run in &self.runs {
            let mut iter = SeenSstIter::new(run, kr)?;
            while let Some((key, record)) = iter.next_entry()? {
                push(key, record);
            }
        }
        // Sorted, so the same store always exports the same bytes.
        let mut mem: Vec<_> = self.mem.iter().collect();
        mem.sort_unstable_by(|a, b| a.0.cmp(b.0));
        for (key, record) in mem {
            push(key.clone(), record.clone());
        }
        if !batch.is_empty() {
            chunks.push(encode_seen_chunk(&batch));
        }
        Ok(chunks)
    }

    #[inline]
    fn mem_len(&self) -> usize {
        self.mem.len()
    }

    #[inline]
    fn sst_seq(&self) -> u64 {
        self.runs.last().map_or(0, |s| s.seq)
    }

    #[inline]
    fn needs_reencrypt(&self, active_kr: Option<&KeyRing>) -> bool {
        active_kr.is_some() && self.runs.iter().any(|s| !s.encrypted)
    }

    #[inline]
    fn insert_mem(&mut self, key: Vec<u8>, rec: SeenSpanRecord) {
        self.mem.insert(key, rec);
    }

    fn lookup_for_mv(
        &self,
        spans: &[Span],
        seen_lookup_combinations: Option<usize>,
    ) -> SeenLookup {
        let mut keys = HashSet::new();
        if !self.runs.is_empty() {
            for span in spans {
                if span.trace_id == TraceId::ZERO && span.span_id == SpanId::ZERO {
                    continue;
                }
                let base_key = encode_span_lww_key(span);
                match seen_lookup_combinations {
                    None => {
                        if !self.mem.contains_key(&base_key) {
                            keys.insert(base_key);
                        }
                    }
                    Some(count) => {
                        for idx in 0..count {
                            let mut k = Vec::with_capacity(base_key.len() + 5);
                            k.extend_from_slice(&base_key);
                            k.push(0xFE);
                            k.extend_from_slice(&(idx as u32).to_le_bytes());
                            if !self.mem.contains_key(&k) {
                                keys.insert(k);
                            }
                        }
                    }
                }
            }
        }
        SeenLookup { runs: self.runs.clone(), keys: keys.into_iter().collect() }
    }

    fn lookup_keys(&self, raw_keys: &[Vec<u8>]) -> SeenLookup {
        let mut keys = HashSet::new();
        if !self.runs.is_empty() {
            for key in raw_keys {
                if !self.mem.contains_key(key) {
                    keys.insert(key.clone());
                }
            }
        }
        SeenLookup { runs: self.runs.clone(), keys: keys.into_iter().collect() }
    }

    fn spill(&mut self, dir: &Path, name: &str, seq: u64, kr: Option<&KeyRing>) -> Result<Vec<PathBuf>> {
        if self.mem.is_empty() && !self.needs_reencrypt(kr) {
            return Ok(Vec::new());
        }
        // Keep the oldest immutable run as a base. Subsequent deltas
        // compact in powers of eight. One spill participates in at most
        // one merge per level, including when several levels carry.
        let mut keep = self.runs.len();
        let mut level = 0;
        if self.needs_reencrypt(kr) {
            // Enabling TDE is an explicit whole-store migration.
            keep = 0;
        } else {
            while keep > 7 && self.runs[keep - 7..keep].iter().all(|r| r.level == level) {
                keep -= 7;
                level += 1;
            }
        }
        let mut next = SeenSstHandle::merge_and_write(dir, name, seq, &self.runs[keep..], &self.mem, kr)?;
        next.level = level;
        let obsolete = self.runs.drain(keep..).map(|r| r.path.clone()).collect();
        self.runs.push(Arc::new(next));
        self.mem = HashMap::new();
        Ok(obsolete)
    }
}

struct SeenLookup {
    runs: Vec<Arc<SeenSstHandle>>,
    keys: Vec<Vec<u8>>,
}

impl SeenLookup {
    fn read(mut self, kr: Option<&KeyRing>) -> std::result::Result<HashMap<Vec<u8>, SeenSpanRecord>, (Arc<SeenSstHandle>, DbError)> {
        let mut found = HashMap::new();
        for run in self.runs.iter().rev() {
            if self.keys.is_empty() {
                break;
            }
            let entries = run.prefetch_keys(&self.keys, kr).map_err(|e| (run.clone(), e))?;
            if !entries.is_empty() {
                self.keys.retain(|k| !entries.contains_key(k));
                found.extend(entries);
            }
        }
        Ok(found)
    }
}

static NEXT_MV_GENERATION: AtomicU64 = AtomicU64::new(1);

#[cfg(test)]
thread_local! {
    /// Stands in for a full disk when an open writes the checkpoint of a view with a damaged log.
    static REFUSE_DAMAGE_CHECKPOINT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

struct LoadedMv {
    generation: u64,
    def: MaterializedViewDef,
    groups: BTreeMap<String, MvGroupEntry>,
    seen_store: SeenSpanStore,
    pending_runs: Vec<(u64, u32)>,
    wal_seq: u64,
    checkpoint_wal_seq: u64,
    batches_since_checkpoint: usize,
    /// Cumulative number of touched group entries written to `.wal` deltas since the last
    /// full `.bin` checkpoint, used to bound full-snapshot write amplification on high-cardinality views.
    wal_groups_since_checkpoint: usize,
    /// Set to `true` once any prior span contribution was retracted by a higher-version
    /// LWW update or tombstone (so non-retractable aggs like Min/Max/Uniq/Quantile never
    /// serve stale state via transparent MV query rewriting!).
    has_retraction: bool,
    /// True until an untracked bulk span deletion/purge invalidates this MV's full-table coverage
    /// (restored by `populate_mv_from_spans`).
    coverage_valid: bool,
    /// Set when this MV's own persisted state is corrupted, quarantined, or incomplete
    /// (e.g. corrupt plaintext seen SST, legacy 200k cap, or missed ingest update), refusing
    /// direct reads until rebuilt via `CREATE OR REPLACE MATERIALIZED VIEW ... POPULATE`.
    /// Distinct from `coverage_valid` so raw-span retention can disable transparent rewrites
    /// while preserving historical aggregate direct reads.
    state_corrupt: bool,
    /// Set when a state or log file of this view was damaged and earlier releases went on with
    /// what was left. Direct statements then refuse to read the view. Replicas must agree on
    /// what a committed Multi-Raft entry reads, so entries and ingest never look at this field:
    /// they go by `coverage_valid` and `state_corrupt` alone, as before. A snapshot carries it
    /// next to those two marks, which stay as they are, so the receiver refuses direct statements
    /// and still answers entries like the sender. Only the state file also sets the two marks for
    /// such a view, so that an earlier release refuses it.
    file_damage: Option<FileDamage>,
    /// Highest `write_seq` of the source table at this open, set for [`FileDamage::CatchUp`].
    /// Never persisted.
    catch_up_target: Option<u64>,
    /// Diagnostic reason when this view definition contains an expression or filter that the
    /// per-row MV evaluator cannot compute (e.g. a view created on an earlier release before
    /// creation-time validation). Reported at open, in `SHOW` / `system.tables`, and on read.
    unsupported_eval_reason: Option<String>,
    /// Highest Multi-Raft log index durably applied per `shard_id` to this MV.
    applied_raft_indices: BTreeMap<u32, u64>,
    /// Highest `(raft_index, step_ordinal)` durably applied per `shard_id` to this MV.
    applied_raft_steps: BTreeMap<u32, (u64, u32)>,
    /// Contiguous `write_seq` watermark durably applied from a custom source table (`None` for
    /// non-custom views or pre-tracking checkpoints).
    applied_custom_seq: Option<u64>,
    /// Sorted, disjoint, non-adjacent `(start_seq, end_seq)` custom-table write ranges applied
    /// ahead of `applied_custom_seq` during concurrent out-of-order inserts.
    applied_custom_ranges: Vec<(u64, u64)>,
    /// Persistent per-instance UUID of the custom source table that `applied_custom_seq` tracks
    /// (`None` for non-custom views, pre-tracking checkpoints, or before a table instance is bound).
    applied_custom_table_uuid: Option<String>,
    /// Last `applied_custom_seq` value durably written to this MV's `.wal` or `.bin` snapshot.
    /// Used so `flush()` and amortized zero-match cursor persistence keep selective views from
    /// lagging indefinitely behind non-matching custom-table batches.
    persisted_custom_seq: Option<u64>,
    /// Number of consecutive non-matching custom-table batches since the last durable cursor write.
    unmatched_batches_since_cursor_persist: usize,
    // Older checkpoints could persist invalidated groups without erasing them.
    legacy_span_checkpoint: bool,
    /// Cached index of this MV's unconditional `COUNT(*)`/`COUNT(1)` aggregate (if any).
    uncond_count_idx: Option<usize>,
    /// Exact O(1) running sum of the unconditional `COUNT` state across all groups.
    total_count_rows: u64,
    /// Output name of this MV's `Column("project_id")` group key, if it has one.
    project_key: Option<String>,
    /// Exact count of live groups (unconditional `COUNT` state not 0) whose `project_key` value
    /// is `""`. Derived from the groups at every change and never persisted, so the transparent
    /// rewrite can refuse such an MV before copying any group.
    empty_project_live_groups: u64,
    upgrade_snapshot: bool,
    /// Precomputed static check of whether `def.where_filter` references `cost_usd` (or `cost`).
    where_reads_cost: bool,
    /// Precomputed static check of whether any clause of `def` references `cost_usd` (or `cost`).
    mv_reads_cost: bool,
    /// Precomputed sorted, deduplicated non-cost columns/attributes referenced anywhere in `def`.
    static_non_cost_refs: MvStaticInputRefs,
    /// Set when created during level-1 pre-activation Multi-Raft apply. While set, catalog
    /// persistence and snapshot export canonicalize non-finite floats in `def.to_json()` to
    /// `Null` so neither `.ddl` records, later `flush()` checkpoints, nor post-upgrade level-2
    /// snapshots emit `\0__tdb_v1:` or diverge from restarted replicas.
    legacy_canonical_def: bool,
    /// Group keys whose aggregate state became non-finite while canonical level-1 mode was active.
    /// Kept canonical in checkpoints, WAL deltas, and snapshots, and deterministically reconciled
    /// to `0.0` (matching restarted replicas) when the shard transitions out of canonical mode.
    legacy_canonical_groups: HashSet<String>,
}

fn canonicalize_mv_filter_non_finite_in_place(filter: &mut MvFilter) {
    match filter {
        MvFilter::GreaterThan { value, .. }
        | MvFilter::GreaterOrEqual { value, .. }
        | MvFilter::LessThan { value, .. }
        | MvFilter::LessOrEqual { value, .. } => {
            if !value.is_finite() {
                *value = 0.0;
            }
        }
        MvFilter::And(items) | MvFilter::Or(items) => {
            for item in items {
                canonicalize_mv_filter_non_finite_in_place(item);
            }
        }
        MvFilter::Not(inner) => canonicalize_mv_filter_non_finite_in_place(inner),
        MvFilter::IsNotNull(_)
        | MvFilter::IsNotEmpty(_)
        | MvFilter::Equals { .. }
        | MvFilter::NotEquals { .. } => {}
    }
}

fn canonicalize_aggregate_state_non_finite_in_place(st: &mut AggregateState) {
    match st {
        AggregateState::Sum(s) => {
            if !s.sum.is_finite() {
                s.sum = 0.0;
            }
        }
        AggregateState::Avg(s) => {
            if !s.sum.is_finite() {
                s.sum = 0.0;
            }
        }
        AggregateState::Quantile(q) => {
            if q.min.is_some_and(|v| !v.is_finite()) {
                q.min = None;
            }
            if q.max.is_some_and(|v| !v.is_finite()) {
                q.max = None;
            }
            q.centroids.retain(|&(m, _)| m.is_finite());
        }
        _ => {}
    }
}

fn state_has_non_finite(st: &AggregateState) -> bool {
    match st {
        AggregateState::Sum(s) => !s.sum.is_finite(),
        AggregateState::Avg(s) => !s.sum.is_finite(),
        AggregateState::Quantile(q) => {
            q.min.is_some_and(|v| !v.is_finite())
                || q.max.is_some_and(|v| !v.is_finite())
                || q.centroids.iter().any(|&(m, _)| !m.is_finite())
        }
        _ => false,
    }
}

fn canonicalize_json_non_finite_in_place(val: &mut JsonValue) {
    match val {
        JsonValue::Float(f) if !f.is_finite() => *val = JsonValue::Null,
        JsonValue::Array(items) => {
            for item in items {
                canonicalize_json_non_finite_in_place(item);
            }
        }
        JsonValue::Object(map) => {
            for v in map.values_mut() {
                canonicalize_json_non_finite_in_place(v);
            }
        }
        _ => {}
    }
}

/// Whether `entry` is a live group (unconditional `COUNT` state not 0) whose `key` group value
/// is `""`. Mirrors the `project_id` guard in `mv_rewrite`, which treats such a group as an
/// absent/NULL `project_id` conflated with the empty string.
fn is_live_empty_key_group(
    entry: &MvGroupEntry,
    cnt_idx: Option<usize>,
    key: Option<&str>,
) -> bool {
    let (Some(ci), Some(key)) = (cnt_idx, key) else {
        return false;
    };
    let live = entry
        .states
        .get(ci)
        .is_none_or(|st| !matches!(st, AggregateState::Count(c) if c.finalize() == 0));
    live && matches!(entry.group_keys.get(key), Some(JsonValue::String(s)) if s.is_empty())
}

fn adjust_live_group_count(counter: &mut u64, was: bool, now: bool) {
    if now && !was {
        *counter = counter.saturating_add(1);
    } else if was && !now {
        *counter = counter.saturating_sub(1);
    }
}

/// How a view whose state or log file was damaged can become exact again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileDamage {
    /// Only `CREATE OR REPLACE MATERIALIZED VIEW ... POPULATE` repairs the view.
    Rebuild,
    /// The view reads a custom table, and its groups are exact up to its cursor. It is exact
    /// again when this open finds every later row in the table.
    CatchUp,
}

impl FileDamage {
    fn as_str(self) -> &'static str {
        match self {
            FileDamage::Rebuild => "rebuild",
            FileDamage::CatchUp => "catch_up",
        }
    }

    fn from_json(value: &JsonValue) -> Self {
        if value.get("repair").and_then(JsonValue::as_str) == Some(Self::CatchUp.as_str()) {
            Self::CatchUp
        } else {
            Self::Rebuild
        }
    }

    /// The `file_damage` value of a state file, which also keeps the two marks that the file
    /// overrides.
    fn to_json(self, mv: &LoadedMv) -> JsonValue {
        JsonValue::Object(BTreeMap::from([
            ("coverage_valid".into(), JsonValue::Bool(mv.coverage_valid)),
            ("repair".into(), JsonValue::String(self.as_str().into())),
            ("state_corrupt".into(), JsonValue::Bool(mv.state_corrupt)),
        ]))
    }
}

impl LoadedMv {
    fn new(def: MaterializedViewDef) -> Self {
        let uncond_count_idx = def.aggregates.iter().position(|a| {
            a.func == MvAggregateFunc::Count
                && a.condition.is_none()
                && matches!(a.expr.trim(), "" | "*" | "1")
        });
        let project_key = def
            .group_by_keys
            .iter()
            .find(|gk| {
                matches!(gk, MvGroupKey::Column(c) if c.trim().eq_ignore_ascii_case("project_id"))
            })
            .map(|gk| gk.output_name().to_string());
        let where_reads_cost = def
            .where_filter
            .as_ref()
            .is_some_and(MvFilter::reads_cost_usd);
        let mv_reads_cost = where_reads_cost || def.reads_cost_usd();
        let static_non_cost_refs = if mv_reads_cost {
            def.static_non_cost_input_refs()
        } else {
            MvStaticInputRefs::default()
        };
        let unsupported_eval_reason = def.unsupported_eval_reason();
        Self {
            generation: NEXT_MV_GENERATION.fetch_add(1, AtomicOrdering::Relaxed),
            def,
            groups: BTreeMap::new(),
            seen_store: SeenSpanStore::default(),
            pending_runs: Vec::new(),
            wal_seq: 1,
            checkpoint_wal_seq: 1,
            batches_since_checkpoint: 0,
            wal_groups_since_checkpoint: 0,
            has_retraction: false,
            coverage_valid: true,
            state_corrupt: false,
            file_damage: None,
            catch_up_target: None,
            unsupported_eval_reason,
            applied_raft_indices: BTreeMap::new(),
            applied_raft_steps: BTreeMap::new(),
            applied_custom_seq: None,
            applied_custom_ranges: Vec::new(),
            applied_custom_table_uuid: None,
            persisted_custom_seq: None,
            unmatched_batches_since_cursor_persist: 0,
            legacy_span_checkpoint: false,
            uncond_count_idx,
            total_count_rows: 0,
            project_key,
            empty_project_live_groups: 0,
            upgrade_snapshot: false,
            where_reads_cost,
            mv_reads_cost,
            static_non_cost_refs,
            legacy_canonical_def: false,
            legacy_canonical_groups: HashSet::new(),
        }
    }

    fn def_to_catalog_json(&self) -> JsonValue {
        let mut val = self.def.to_json();
        if self.legacy_canonical_def {
            canonicalize_json_non_finite_in_place(&mut val);
        }
        val
    }

    fn group_to_persisted_json(
        &self,
        key: &str,
        entry: &MvGroupEntry,
        canonical_mode: bool,
    ) -> JsonValue {
        let mut val = entry.to_json(key);
        if canonical_mode || self.legacy_canonical_groups.contains(key) {
            canonicalize_json_non_finite_in_place(&mut val);
        }
        val
    }

    fn unconditional_count_agg_idx(&self) -> Option<usize> {
        self.uncond_count_idx
    }

    /// This span view lost part of its persisted groups or identity history on open, so a
    /// later update could no longer retract an earlier value. Refuse direct reads and
    /// ingest until a rebuild, and let a writable open checkpoint that durably.
    fn mark_state_incomplete(&mut self) {
        self.coverage_valid = false;
        self.state_corrupt = true;
        self.upgrade_snapshot = true;
    }

    /// Record damage that earlier releases did not act on, and let a writable open checkpoint
    /// that durably. A view that needs a rebuild keeps needing it.
    fn mark_files_damaged(&mut self, damage: FileDamage) {
        if self.file_damage != Some(FileDamage::Rebuild) {
            self.file_damage = Some(damage);
        }
        self.upgrade_snapshot = true;
    }

    /// `true` when the statement on this thread must not read the view because part of its
    /// state is lost.
    fn refuses_reads(&self) -> bool {
        self.state_corrupt
            || (self.file_damage.is_some()
                && crate::cluster::apply_level::forwarded_apply_level().is_none())
    }

    /// The cursor is about to move past rows this view never read, so finding every row after
    /// it no longer proves that the groups are exact.
    fn give_up_catch_up(&mut self) -> bool {
        let pending = self.file_damage == Some(FileDamage::CatchUp);
        if pending {
            self.file_damage = Some(FileDamage::Rebuild);
        }
        pending
    }

    /// Settle [`FileDamage::CatchUp`]. When the cursor stands exactly at the highest
    /// `write_seq` of the table without a gap, every row was counted once and the view is
    /// exact. An updated, deleted or merged row leaves a gap. Returns `false` when there was
    /// nothing to settle.
    fn settle_catch_up(&mut self) -> bool {
        if self.file_damage != Some(FileDamage::CatchUp) {
            return false;
        }
        if self.catch_up_target.is_some()
            && self.applied_custom_seq == self.catch_up_target
            && self.applied_custom_ranges.is_empty()
        {
            self.file_damage = None;
        } else {
            self.file_damage = Some(FileDamage::Rebuild);
        }
        true
    }

    fn is_raft_step_applied(&self, shard_id: u32, raft_index: u64, step: u32) -> bool {
        if let Some(&(applied_idx, applied_step)) = self.applied_raft_steps.get(&shard_id)
            && (applied_idx, applied_step) >= (raft_index, step)
        {
            return true;
        }
        self.applied_raft_indices.get(&shard_id).copied().unwrap_or(0) > raft_index
    }

    pub(super) fn record_raft_step(&mut self, shard_id: u32, raft_index: u64, step: u32) {
        self.applied_raft_steps
            .entry(shard_id)
            .and_modify(|v| {
                if (raft_index, step) > *v {
                    *v = (raft_index, step);
                }
            })
            .or_insert((raft_index, step));
        self.applied_raft_indices
            .entry(shard_id)
            .and_modify(|v| *v = (*v).max(raft_index))
            .or_insert(raft_index);
    }

    pub(super) fn init_custom_seq(&mut self, seq: u64) {
        self.give_up_catch_up();
        self.applied_custom_seq = Some(seq);
        self.applied_custom_ranges.clear();
    }

    pub(super) fn init_custom_cursor(&mut self, seq: u64, table_uuid: Option<String>) {
        self.give_up_catch_up();
        self.applied_custom_seq = Some(seq);
        self.applied_custom_ranges.clear();
        self.applied_custom_table_uuid = table_uuid.filter(|s| !s.is_empty());
    }

    /// Advance this MV's custom-table cursor for a live batch `(start_seq, end_seq)` belonging to
    /// `table_uuid`. If `table_uuid` differs from `self.applied_custom_table_uuid` (meaning the
    /// source table was dropped/renamed and replaced by a new table instance via any SQL or Rust
    /// API path), resets the cursor to `0` for the new table UUID before recording the batch.
    pub(super) fn advance_custom_cursor_for_batch(
        &mut self,
        start_seq: u64,
        end_seq: u64,
        table_uuid: Option<&str>,
    ) {
        let cur_uid = table_uuid.filter(|s| !s.is_empty());
        let table_replaced = match (self.applied_custom_table_uuid.as_deref(), cur_uid) {
            (Some(prev_uid), Some(new_uid)) => prev_uid != new_uid,
            _ => false,
        };
        if table_replaced {
            self.init_custom_cursor(0, cur_uid.map(str::to_string));
        } else {
            if self.applied_custom_seq.is_none() {
                // Pre-upgrade checkpoint loaded without `applied_custom_seq`: all rows before
                // `start_seq` already existed prior to this batch, so seed the watermark at
                // `start_seq - 1` instead of 0 to prevent replaying pre-upgrade rows on reopen.
                self.init_custom_seq(start_seq.saturating_sub(1));
            }
            if self.applied_custom_table_uuid.is_none()
                && let Some(new_uid) = cur_uid
            {
                self.applied_custom_table_uuid = Some(new_uid.to_string());
            }
        }
        self.record_custom_seq_range(start_seq, end_seq);
    }

    pub(super) fn is_custom_seq_applied(&self, seq: u64) -> bool {
        let Some(watermark) = self.applied_custom_seq else {
            return false;
        };
        if seq <= watermark {
            return true;
        }
        self.applied_custom_ranges
            .iter()
            .any(|&(s, e)| seq >= s && seq <= e)
    }

    pub(super) fn record_custom_seq_range(&mut self, start: u64, end: u64) {
        if start == 0 || end < start {
            return;
        }
        let mut watermark = self.applied_custom_seq.unwrap_or(0);
        if end <= watermark {
            return;
        }
        let eff_start = start.max(watermark.saturating_add(1));
        self.applied_custom_ranges.push((eff_start, end));
        self.applied_custom_ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(self.applied_custom_ranges.len());
        for (s, e) in self.applied_custom_ranges.drain(..) {
            if let Some(last) = merged.last_mut()
                && s <= last.1.saturating_add(1)
            {
                last.1 = last.1.max(e);
            } else {
                merged.push((s, e));
            }
        }
        let mut remaining = Vec::with_capacity(merged.len());
        for (s, e) in merged {
            if s <= watermark.saturating_add(1) {
                watermark = watermark.max(e);
            } else {
                remaining.push((s, e));
            }
        }
        self.applied_custom_seq = Some(watermark);
        self.applied_custom_ranges = remaining;
    }

    /// Recompute both O(1) group summaries from the groups: `total_count_rows` and
    /// `empty_project_live_groups`.
    fn recompute_total_count_rows(&mut self) {
        let cnt_idx_opt = self.uncond_count_idx;
        let project_key = self.project_key.as_deref();
        let empty_live = self
            .groups
            .values()
            .filter(|entry| is_live_empty_key_group(entry, cnt_idx_opt, project_key))
            .count();
        self.empty_project_live_groups = empty_live as u64;
        let Some(cnt_idx) = self.uncond_count_idx else {
            self.total_count_rows = 0;
            return;
        };
        let mut total: u64 = 0;
        for entry in self.groups.values() {
            if let Some(AggregateState::Count(cs)) = entry.states.get(cnt_idx) {
                total = total.saturating_add(cs.finalize());
            }
        }
        self.total_count_rows = total;
    }

    fn retract_seen_record(
        &mut self,
        prev: &SeenSpanRecord,
        touched_groups: &mut HashSet<String>,
    ) {
        let allow_global_retraction =
            crate::cluster::apply_level::global_mv_retraction_active();
        let no_group_to_retract = if allow_global_retraction {
            prev.group_key.is_empty() && prev.contribs.is_empty()
        } else {
            prev.group_key.is_empty()
        };
        if prev.is_deleted || no_group_to_retract {
            return;
        }
        self.has_retraction = true;
        let mut should_remove = false;
        let cnt_idx = self.unconditional_count_agg_idx();
        let project_key = self.project_key.as_deref();
        if let Some(entry) = self.groups.get_mut(&prev.group_key) {
            let was_empty_live = is_live_empty_key_group(entry, cnt_idx, project_key);
            for (idx, (state, contrib)) in entry
                .states
                .iter_mut()
                .zip(prev.contribs.iter())
                .enumerate()
            {
                if let Some(v) = contrib {
                    match state {
                        AggregateState::Count(st) => {
                            let before = st.finalize();
                            st.sub(1);
                            if Some(idx) == cnt_idx && before > 0 {
                                self.total_count_rows = self.total_count_rows.saturating_sub(1);
                            }
                        }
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
            // A group whose COUNT reached 0 is not live (and is removed below).
            let now_empty_live = is_live_empty_key_group(entry, cnt_idx, project_key);
            adjust_live_group_count(
                &mut self.empty_project_live_groups,
                was_empty_live,
                now_empty_live,
            );
            touched_groups.insert(prev.group_key.clone());
        }
        if should_remove {
            self.groups.remove(&prev.group_key);
            self.legacy_canonical_groups.remove(&prev.group_key);
        }
    }

    /// Ingest a `Span` with idempotent LWW dedup + retraction on higher-version
    /// updates or `is_deleted = 1` tombstones ( backed by unbounded disk-spilling
    /// `SeenSpanStore` with zero silent eviction!).
    fn ingest_span_tracked(
        &mut self,
        span: &Span,
        prefetched_seen: &HashMap<Vec<u8>, SeenSpanRecord>,
        touched_groups: &mut HashSet<String>,
        touched_seen: &mut Vec<(Vec<u8>, SeenSpanRecord)>,
        canonical_mode: bool,
    ) -> bool {
        if !self.def.const_array_joins.is_empty() {
            let combos = self.def.const_array_join_combinations();
            let mut any_changed = false;
            for (idx, combo) in combos.iter().enumerate() {
                let refs: Vec<(&str, &str)> = combo
                    .iter()
                    .map(|(a, v)| (a.as_str(), v.as_str()))
                    .collect();
                let base_accessor = SpanAccessor(span);
                let bound = BoundRowAccessor {
                    inner: &base_accessor,
                    bindings: &refs,
                };
                if self.ingest_span_tracked_one(
                    span,
                    &bound,
                    Some(idx as u32),
                    prefetched_seen,
                    touched_groups,
                    touched_seen,
                    canonical_mode,
                ) {
                    any_changed = true;
                }
            }
            return any_changed;
        }
        let accessor = SpanAccessor(span);
        self.ingest_span_tracked_one(
            span,
            &accessor,
            None,
            prefetched_seen,
            touched_groups,
            touched_seen,
            canonical_mode,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn ingest_span_tracked_one(
        &mut self,
        span: &Span,
        accessor: &dyn RowAccessor,
        expansion_idx: Option<u32>,
        prefetched_seen: &HashMap<Vec<u8>, SeenSpanRecord>,
        touched_groups: &mut HashSet<String>,
        touched_seen: &mut Vec<(Vec<u8>, SeenSpanRecord)>,
        canonical_mode: bool,
    ) -> bool {
        let incoming_ver = span.lww_version();
        let incoming_del = span.is_lww_deleted();
        if !incoming_del && !self.def.span_matches_live_scope(span) {
            return false;
        }
        let trackable = span.trace_id != TraceId::ZERO || span.span_id != SpanId::ZERO;
        let lww_key_bytes = trackable.then(|| {
            let mut k = encode_span_lww_key(span);
            if let Some(idx) = expansion_idx {
                k.push(0xFE);
                k.extend_from_slice(&idx.to_le_bytes());
            }
            k
        });

        let mut retracted_prior = false;
        let allow_equal_ver_replace =
            crate::cluster::apply_level::equal_version_span_replace_active();
        let where_reads_cost = self.where_reads_cost;
        let mv_reads_cost = self.mv_reads_cost;
        let incoming_input_hash = if lww_key_bytes.is_some()
            && matches!(
                span.cost_provenance,
                crate::model::span::CostProvenance::AutoEstimated
                    | crate::model::span::CostProvenance::OmittedLevel2
            ) {
            Some(self.omitted_view_input_hash(span, accessor))
        } else {
            None
        };
        if let Some(ref key_bytes) = lww_key_bytes
            && let Some(prev) = self
                .seen_store
                .mem
                .get(key_bytes)
                .or_else(|| prefetched_seen.get(key_bytes))
                .cloned()
        {
            // Lower version, live arriving at equal version after tombstone, or a Multi-Raft
            // entry below `LEVEL_EQUAL_VERSION_SPAN_REPLACE` at equal version -> ignore stale!
            let incoming_rank = usize::from(allow_equal_ver_replace || incoming_del);
            if !lww_winner_replaces(
                prev.version,
                prev.is_deleted,
                0,
                incoming_ver,
                incoming_del,
                incoming_rank,
            ) {
                return false;
            }
            if incoming_ver == prev.version && incoming_del && prev.is_deleted {
                // Identical duplicate tombstone -> strictly idempotent no-op.
                return false;
            }
            let probe = CostReadProbeRowAccessor::new(accessor);
            if incoming_ver == prev.version
                && !incoming_del
                && !prev.is_deleted
                && self.preview_matches_seen(&probe, &prev)
                && (!(probe.read_cost() || mv_reads_cost)
                    || !crate::model::span::view_cost_provenance_needs_independence_check(
                        prev.cost_provenance,
                        prev.pricing_hash,
                        span.cost_provenance,
                        incoming_input_hash.unwrap_or(0),
                    ))
            {
                // Identical live retry at equal version with identical group & aggregate inputs
                // -> strictly idempotent no-op (avoids redundant WAL deltas, never double-counts
                // non-retractable aggregates, and preserves `has_retraction == false`).
                // When the stored and incoming cost provenances (or omitted-cost pricing /
                // cost-filtered view inputs) can correspond to a transition on a peer with a
                // different `auto_cost_estimation` setting, require that evaluating the MV never
                // read `cost_usd` (including threshold aggregates, conditional combinators, and
                // `WHERE cost_usd` filters) so all replicas agree identically on retraction and
                // `has_retraction`.
                return false;
            }
            // Winning higher version, equal-version rewrite, or tombstone: retract prior
            // reversible contributions first!
            self.retract_seen_record(&prev, touched_groups);
            if allow_equal_ver_replace
                && incoming_ver == prev.version
                && !prev.is_deleted
                && where_reads_cost
                && (matches!(
                    prev.cost_provenance,
                    crate::model::span::CostProvenance::AutoEstimated
                        | crate::model::span::CostProvenance::OmittedLevel2
                        | crate::model::span::CostProvenance::Legacy
                ) || span.replaced_eqver_ambiguous_cost)
            {
                // On a peer with the opposite `auto_cost_estimation` setting, `prev` may have
                // matched the `cost_usd` WHERE filter and been retracted here; keep
                // `has_retraction` identical across replicas. Gated on `allow_equal_ver_replace`
                // so level-1 apply and level-1 open-time replay preserve exact v1.12.0/dev
                // behavior on global (no GROUP BY) cost-filtered MVs.
                self.has_retraction = true;
            }
            retracted_prior = true;
        }
        if !retracted_prior
            && allow_equal_ver_replace
            && span.replaced_eqver_ambiguous_cost
            && where_reads_cost
        {
            // Pre-level-2 omitted row that failed this replica's `cost_usd` WHERE filter (leaving
            // no prior seen record here) while passing on a peer with the opposite
            // `auto_cost_estimation` setting: keep `has_retraction` and empty seen-record
            // promotion identical across replicas. Tombstones omit a scope gate here to match
            // `retract_seen_record` above (which never scope-checks tombstones because
            // `compact_tombstone_copy` does not retain all RLS/tenant columns).
            self.has_retraction = true;
            retracted_prior = true;
        }

        if incoming_del {
            // If we never saw this span and it does not match this MV's tenant/RLS scope,
            // do not record an unrelated tenant's tombstone in this MV.
            if !retracted_prior && !self.def.span_matches_live_scope(span) {
                return false;
            }
            // Winning tombstone: record so older stale versions cannot resurrect!
            if let Some(key_bytes) = lww_key_bytes {
                let rec = SeenSpanRecord {
                    version: incoming_ver,
                    is_deleted: true,
                    has_full_contribs: true,
                    cost_provenance: crate::model::span::CostProvenance::Legacy,
                    pricing_hash: None,
                    group_key: String::new(),
                    contribs: Vec::new(),
                };
                self.seen_store.insert_mem(key_bytes.clone(), rec.clone());
                touched_seen.push((key_bytes, rec));
                return true;
            }
            return false;
        }

        let pricing_hash = incoming_input_hash;
        if let Some((canon_key, contribs)) = self.ingest_row_returning_key(accessor, canonical_mode) {
            touched_groups.insert(canon_key.clone());
            if let Some(key_bytes) = lww_key_bytes {
                let rec = SeenSpanRecord {
                    version: incoming_ver,
                    is_deleted: false,
                    has_full_contribs: true,
                    cost_provenance: span.cost_provenance,
                    pricing_hash,
                    group_key: canon_key,
                    contribs,
                };
                self.seen_store.insert_mem(key_bytes.clone(), rec.clone());
                touched_seen.push((key_bytes, rec));
            }
            true
        } else if retracted_prior
            || (where_reads_cost
                && matches!(
                    span.cost_provenance,
                    crate::model::span::CostProvenance::AutoEstimated
                        | crate::model::span::CostProvenance::OmittedLevel2
                ))
        {
            // Either a prior live span was retracted because the newer version no longer matches
            // `where_filter`, or this is a post-level-2 omitted auto-priceable span filtered out
            // by a `cost_usd` WHERE predicate (recorded with empty group/contribs + pricing_hash
            // so equal-version rewrites match peers whose `auto_cost_estimation` passed the
            // filter, while identical WAL replays stay no-ops).
            if let Some(key_bytes) = lww_key_bytes {
                let rec = SeenSpanRecord {
                    version: incoming_ver,
                    is_deleted: false,
                    has_full_contribs: true,
                    cost_provenance: span.cost_provenance,
                    pricing_hash,
                    group_key: String::new(),
                    contribs: Vec::new(),
                };
                self.seen_store.insert_mem(key_bytes.clone(), rec.clone());
                touched_seen.push((key_bytes, rec));
            }
            true
        } else {
            false
        }
    }

    /// Ingest an `EvalScore` with idempotent LWW dedup + retraction on re-grades.
    fn ingest_score_tracked(
        &mut self,
        score: &EvalScore,
        prefetched_seen: &HashMap<Vec<u8>, SeenSpanRecord>,
        touched_groups: &mut HashSet<String>,
        touched_seen: &mut Vec<(Vec<u8>, SeenSpanRecord)>,
        canonical_mode: bool,
    ) -> bool {
        if !self.def.score_matches_live_scope(score) {
            return false;
        }
        let key_bytes = score.lsm_key().into_bytes();
        let incoming_ver = if score.version_ns > 0 {
            score.version_ns
        } else {
            score.created_ns
        };
        let mut retracted_prior = false;
        if let Some(prev) = self
            .seen_store
            .mem
            .get(&key_bytes)
            .or_else(|| prefetched_seen.get(&key_bytes))
            .cloned()
        {
            // Stale lower version, or live arriving at equal version after tombstone -> ignore.
            if incoming_ver < prev.version || (incoming_ver == prev.version && prev.is_deleted) {
                return false;
            }
            // Equal or higher live version: retract prior contribution before applying new grade.
            self.retract_seen_record(&prev, touched_groups);
            retracted_prior = true;
        }
        let accessor = ScoreAccessor(score);
        if let Some((canon_key, contribs)) = self.ingest_row_returning_key(&accessor, canonical_mode) {
            touched_groups.insert(canon_key.clone());
            let rec = SeenSpanRecord {
                version: incoming_ver,
                is_deleted: false,
                has_full_contribs: true,
                cost_provenance: crate::model::span::CostProvenance::Legacy,
                pricing_hash: None,
                group_key: canon_key,
                contribs,
            };
            self.seen_store.insert_mem(key_bytes.clone(), rec.clone());
            touched_seen.push((key_bytes, rec));
            true
        } else if retracted_prior {
            let rec = SeenSpanRecord {
                version: incoming_ver,
                is_deleted: false,
                has_full_contribs: true,
                cost_provenance: crate::model::span::CostProvenance::Legacy,
                pricing_hash: None,
                group_key: String::new(),
                contribs: Vec::new(),
            };
            self.seen_store.insert_mem(key_bytes.clone(), rec.clone());
            touched_seen.push((key_bytes, rec));
            true
        } else {
            false
        }
    }

    /// Apply a score LWW tombstone `(lsm_key, version_ns)` to a `scores`-sourced MV.
    fn retract_score_tombstone(
        &mut self,
        lsm_key: &str,
        version_ns: u64,
        prefetched_seen: &HashMap<Vec<u8>, SeenSpanRecord>,
        touched_groups: &mut HashSet<String>,
        touched_seen: &mut Vec<(Vec<u8>, SeenSpanRecord)>,
    ) -> bool {
        let key_bytes = lsm_key.as_bytes().to_vec();
        if let Some(prev) = self
            .seen_store
            .mem
            .get(&key_bytes)
            .or_else(|| prefetched_seen.get(&key_bytes))
            .cloned()
        {
            if version_ns < prev.version || (version_ns == prev.version && prev.is_deleted) {
                return false;
            }
            self.retract_seen_record(&prev, touched_groups);
        }
        let rec = SeenSpanRecord {
            version: version_ns,
            is_deleted: true,
            has_full_contribs: true,
            cost_provenance: crate::model::span::CostProvenance::Legacy,
            pricing_hash: None,
            group_key: String::new(),
            contribs: Vec::new(),
        };
        self.seen_store.insert_mem(key_bytes.clone(), rec.clone());
        touched_seen.push((key_bytes, rec));
        true
    }

    /// Compute a deterministic 64-bit fingerprint for post-level-2 omitted-cost spans that is
    /// strictly independent of node-local `auto_cost_estimation`. Always covers pricing inputs
    /// (`model` and all token counters); for any `cost_usd`-reading MV (`self.mv_reads_cost` —
    /// whether `cost_usd` appears in `WHERE`, `GROUP BY`, aggregate conditions, or aggregate
    /// expressions), hashes the raw typed span values of every non-cost column and attribute
    /// statically referenced anywhere in the view definition (including every branch of `if(...)`,
    /// `multiIf(...)`, `CASE`, `coalesce(...)`, etc., with a conservative all-attributes fallback
    /// for dynamic attribute lookups), so an equal-`_version` rewrite of any referenced field
    /// retracts identically on `auto_on` and `auto_off` while rewrites of unreferenced fields and
    /// restart WAL replays stay strict no-ops.
    fn omitted_view_input_hash(&self, span: &Span, accessor: &dyn RowAccessor) -> u64 {
        let base_hash = crate::model::span::span_pricing_inputs_hash(span);
        if !self.mv_reads_cost {
            return base_hash;
        }
        let mut buf = Vec::with_capacity(96);
        buf.extend_from_slice(b"mv_cf_static_v1");
        buf.extend_from_slice(&base_hash.to_le_bytes());
        for col in &self.static_non_cost_refs.columns {
            buf.push(b'C');
            buf.extend_from_slice(&(col.len() as u32).to_le_bytes());
            buf.extend_from_slice(col.as_bytes());
            let val = accessor.get_value(col);
            hash_json_value_typed(val.as_ref(), &mut buf);
        }
        for attr in &self.static_non_cost_refs.attributes {
            buf.push(b'A');
            buf.extend_from_slice(&(attr.len() as u32).to_le_bytes());
            buf.extend_from_slice(attr.as_bytes());
            let val = accessor.get_attribute(attr);
            hash_json_value_typed(val.as_ref(), &mut buf);
        }
        if self.static_non_cost_refs.has_dynamic_attribute_read {
            buf.push(b'D');
            buf.extend_from_slice(&(span.attributes.len() as u32).to_le_bytes());
            for (k, v) in &span.attributes {
                buf.extend_from_slice(&(k.len() as u32).to_le_bytes());
                buf.extend_from_slice(k.as_bytes());
                hash_json_value_typed(Some(v), &mut buf);
            }
        }
        let out = crate::crypto::blake3::hash(&buf);
        u64::from_le_bytes(out[..8].try_into().unwrap())
    }

    /// Pure read-only check of whether `row` produces the exact same group key and aggregate
    /// inputs/contributions already recorded in `prev` (without mutating `self.groups`).
    fn preview_matches_seen(&self, row: &dyn RowAccessor, prev: &SeenSpanRecord) -> bool {
        if !row.matches_mv_scope(&self.def) {
            return prev.group_key.is_empty() && prev.contribs.is_empty();
        }
        if let Some(ref filter) = self.def.where_filter
            && !filter.eval(row)
        {
            return prev.group_key.is_empty() && prev.contribs.is_empty();
        }
        let mut canon_parts = Vec::with_capacity(self.def.group_by_keys.len());
        for gk in &self.def.group_by_keys {
            canon_parts.push(extract_group_key(gk, row).to_canonical_string());
        }
        let canon_key = canon_parts.join("\x1f");
        if canon_key != prev.group_key || self.def.aggregates.len() != prev.contribs.len() {
            return false;
        }
        for (spec, prev_c) in self.def.aggregates.iter().zip(prev.contribs.iter()) {
            let cur_c = if let Some(ref cond) = spec.condition
                && !cond.eval(row)
            {
                None
            } else {
                preview_aggregate_contrib(spec, row)
            };
            let is_non_retractable = !matches!(
                spec.func,
                MvAggregateFunc::Count | MvAggregateFunc::Sum | MvAggregateFunc::Avg
            );
            // Pre-upgrade records (`!prev.has_full_contribs`) did not store fingerprints for
            // non-retractable aggregates (`Min`/`Max`/`Uniq`/`Quantile`/`ArgMin`/`ArgMax`), so
            // `preview_matches_seen` cannot prove those inputs are unchanged on its own: fail
            // closed here (identical retries of stored pre-upgrade spans are already filtered by
            // `spans_logically_equal` in `TrajectDb` before feeding MVs).
            if !prev.has_full_contribs && is_non_retractable {
                return false;
            }
            let same = match (cur_c, *prev_c) {
                (Some(a), Some(b)) => (a == 0.0 && b == 0.0) || a.to_bits() == b.to_bits(),
                (None, None) => true,
                _ => false,
            };
            if !same {
                return false;
            }
        }
        true
    }

    fn ingest_row_returning_key(
        &mut self,
        row: &dyn RowAccessor,
        canonical_mode: bool,
    ) -> Option<(String, Vec<Option<f64>>)> {
        self.ingest_row_with_undo(row, None, canonical_mode)
    }

    fn ingest_row_with_undo(
        &mut self,
        row: &dyn RowAccessor,
        undo: Option<&mut HashMap<String, Option<MvGroupEntry>>>,
        canonical_mode: bool,
    ) -> Option<(String, Vec<Option<f64>>)> {
        let def_row = MvDefRowAccessor {
            inner: row,
            def: &self.def,
        };
        let row: &dyn RowAccessor = &def_row;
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

        // Keep the pre-batch state only for touched keys so rollback work is
        // independent of the number of groups already in the view.
        if let Some(undo) = undo {
            undo.entry(canon_key.clone()).or_insert_with(|| self.groups.get(&canon_key).cloned());
        }
        let project_key = self.project_key.as_deref();
        let entry = self.groups.entry(canon_key.clone()).or_insert_with(|| MvGroupEntry {
            group_keys,
            states: self
                .def
                .aggregates
                .iter()
                .map(|a| a.func.initial_state())
                .collect(),
        });
        let was_empty_live = is_live_empty_key_group(entry, self.uncond_count_idx, project_key);

        let mut contribs = Vec::with_capacity(self.def.aggregates.len());
        for (idx, (spec, state)) in self
            .def
            .aggregates
            .iter()
            .zip(entry.states.iter_mut())
            .enumerate()
        {
            if let Some(ref cond) = spec.condition
                && !cond.eval(row)
            {
                contribs.push(None);
                continue;
            }
            let c = update_aggregate_state(spec, state, row);
            if Some(idx) == self.uncond_count_idx && c.is_some() {
                self.total_count_rows = self.total_count_rows.saturating_add(1);
            }
            contribs.push(c);
        }
        let now_empty_live = is_live_empty_key_group(entry, self.uncond_count_idx, project_key);
        let group_has_non_finite = entry.states.iter().any(state_has_non_finite);
        adjust_live_group_count(
            &mut self.empty_project_live_groups,
            was_empty_live,
            now_empty_live,
        );
        if canonical_mode && group_has_non_finite {
            self.legacy_canonical_groups.insert(canon_key.clone());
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
        touched_seen: &[(Vec<u8>, SeenSpanRecord)],
        canonical_mode: bool,
    ) -> Vec<u8> {
        let mut sorted_keys: Vec<&String> = touched_groups.iter().collect();
        sorted_keys.sort();
        let mut groups_arr: Vec<JsonValue> = Vec::with_capacity(sorted_keys.len());
        let mut removed_groups: Vec<JsonValue> = Vec::new();
        for k in sorted_keys {
            if let Some(e) = self.groups.get(k) {
                groups_arr.push(self.group_to_persisted_json(k, e, canonical_mode));
            } else {
                removed_groups.push(JsonValue::String(k.clone()));
            }
        }
        let mut root = BTreeMap::new();
        root.insert("groups".into(), JsonValue::Array(groups_arr));
        if !removed_groups.is_empty() {
            root.insert("removed_groups".into(), JsonValue::Array(removed_groups));
        }
        if self.has_retraction {
            root.insert("has_retraction".into(), JsonValue::Bool(true));
        }
        root.insert("coverage_valid".into(), JsonValue::Bool(self.coverage_valid));
        if self.state_corrupt {
            root.insert("state_corrupt".into(), JsonValue::Bool(true));
        }
        if !self.applied_raft_indices.is_empty() {
            let mut rm = BTreeMap::new();
            for (&sid, &idx) in &self.applied_raft_indices {
                rm.insert(sid.to_string(), JsonValue::Int(idx as i64));
            }
            root.insert("applied_raft_indices".into(), JsonValue::Object(rm));
        }
        if !self.applied_raft_steps.is_empty() {
            let mut sm = BTreeMap::new();
            for (&sid, &(idx, step)) in &self.applied_raft_steps {
                sm.insert(
                    sid.to_string(),
                    JsonValue::Array(vec![
                        JsonValue::Int(idx as i64),
                        JsonValue::Int(i64::from(step)),
                    ]),
                );
            }
            root.insert("applied_raft_steps".into(), JsonValue::Object(sm));
        }
        if let Some(seq) = self.applied_custom_seq {
            root.insert("applied_custom_seq".into(), JsonValue::Int(seq as i64));
            if !self.applied_custom_ranges.is_empty() {
                let ranges = self
                    .applied_custom_ranges
                    .iter()
                    .map(|&(s, e)| {
                        JsonValue::Array(vec![
                            JsonValue::Int(s as i64),
                            JsonValue::Int(e as i64),
                        ])
                    })
                    .collect();
                root.insert("applied_custom_ranges".into(), JsonValue::Array(ranges));
            }
        }
        if let Some(ref uid) = self.applied_custom_table_uuid {
            root.insert(
                "applied_custom_table_uuid".into(),
                JsonValue::String(uid.clone()),
            );
        }
        if !touched_seen.is_empty() {
            // TMVW v1 promises a JSON object. Older readers consume the exact
            // same group and removal records and skip this optional LWW index.
            root.insert("seen_records".into(), encode_seen_chunk(touched_seen));
        }
        if canonical_mode {
            JsonValue::Object(root).to_canonical_string().into_bytes()
        } else {
            JsonValue::Object(root)
                .to_tagged_internal_string()
                .into_bytes()
        }
    }

    fn apply_seen_records(&mut self, bytes: &[u8]) -> Result<()> {
        let mut pos = 0;
        let read_len = |at: &mut usize| -> Result<usize> {
            let n = bytes.get(*at..*at + 4)
                .ok_or_else(|| DbError::Corruption("truncated MV seen length".into()))?;
            *at += 4;
            Ok(u32::from_le_bytes(n.try_into().unwrap()) as usize)
        };
        for _ in 0..read_len(&mut pos)? {
            let len = read_len(&mut pos)?;
            let key = bytes.get(pos..pos + len)
                .ok_or_else(|| DbError::Corruption("truncated MV seen key".into()))?;
            pos += len;
            let rec = SeenSpanRecord::decode_bin(bytes, &mut pos)?;
            self.seen_store.insert_mem(key.to_vec(), rec);
        }
        if pos != bytes.len() {
            return Err(DbError::Corruption("trailing MV seen records".into()));
        }
        Ok(())
    }

    fn apply_wal_delta_payload(&mut self, payload: &[u8]) -> Result<()> {
        if payload.starts_with(MV_WAL_DELTA_V2_MAGIC) {
            if payload.len() < 12 {
                return Err(DbError::Corruption("truncated MWD2 WAL delta payload".into()));
            }
            let glen = u32::from_le_bytes(payload[4..8].try_into().unwrap()) as usize;
            let pos = 8usize;
            let gend = pos
                .checked_add(glen)
                .ok_or_else(|| DbError::Corruption("MWD2 groups length overflow".into()))?;
            if gend + 4 > payload.len() {
                return Err(DbError::Corruption("truncated MWD2 groups JSON".into()));
            }
            let text = std::str::from_utf8(&payload[pos..gend])
                .map_err(|e| DbError::Corruption(e.to_string()))?;
            let parsed = json::parse_tagged_internal(text)?;
            self.apply_wal_groups_json(&parsed)?;
            return self.apply_seen_records(&payload[gend..]);
        }
        let text = std::str::from_utf8(payload).map_err(|e| DbError::Corruption(e.to_string()))?;
        let parsed = json::parse_tagged_internal(text)?;
        self.apply_wal_groups_json(&parsed)?;
        if let Some(value) = parsed.get("seen_records") {
            let encoded = value.as_str()
                .ok_or_else(|| DbError::Corruption("invalid MV seen records".into()))?;
            self.apply_seen_records(&base64_decode(encoded)?)?;
        }
        if let Some(obj) = parsed.get("seen").and_then(|x| x.as_object()) {
            for (k, v) in obj {
                if let Some(rec) = SeenSpanRecord::from_json(v) {
                    self.seen_store
                        .insert_mem(decode_legacy_seen_key_str(k), rec);
                }
            }
        }
        // Legacy JSON WAL frames came from pre-SST builds that silently evicted seen keys at 200k.
        if self.seen_store.runs.is_empty() && self.seen_store.mem_len() >= 200_000 {
            self.coverage_valid = false;
            self.state_corrupt = true;
        }
        Ok(())
    }

    fn apply_wal_groups_json(&mut self, parsed: &JsonValue) -> Result<()> {
        let cnt_idx = self.uncond_count_idx;
        let project_key = self.project_key.clone();
        if let Some(arr) = parsed.get("groups").and_then(|x| x.as_array()) {
            for item in arr {
                let (key, entry) = MvGroupEntry::from_json(item, self.def.aggregates.len())?;
                let new_cnt = cnt_idx
                    .and_then(|ci| match entry.states.get(ci) {
                        Some(AggregateState::Count(cs)) => Some(cs.finalize()),
                        _ => None,
                    })
                    .unwrap_or(0);
                let now_empty_live =
                    is_live_empty_key_group(&entry, cnt_idx, project_key.as_deref());
                let prev = self.groups.insert(key, entry);
                let was_empty_live = prev
                    .as_ref()
                    .is_some_and(|p| is_live_empty_key_group(p, cnt_idx, project_key.as_deref()));
                adjust_live_group_count(
                    &mut self.empty_project_live_groups,
                    was_empty_live,
                    now_empty_live,
                );
                let old_cnt = prev
                    .and_then(|prev| {
                        cnt_idx.and_then(|ci| match prev.states.get(ci) {
                            Some(AggregateState::Count(cs)) => Some(cs.finalize()),
                            _ => None,
                        })
                    })
                    .unwrap_or(0);
                self.total_count_rows = self
                    .total_count_rows
                    .saturating_sub(old_cnt)
                    .saturating_add(new_cnt);
            }
        }
        if let Some(arr) = parsed.get("removed_groups").and_then(|x| x.as_array()) {
            for item in arr {
                let Some(prev) = item.as_str().and_then(|k| self.groups.remove(k)) else {
                    continue;
                };
                if is_live_empty_key_group(&prev, cnt_idx, project_key.as_deref()) {
                    self.empty_project_live_groups =
                        self.empty_project_live_groups.saturating_sub(1);
                }
                if let Some(ci) = cnt_idx
                    && let Some(AggregateState::Count(cs)) = prev.states.get(ci)
                {
                    self.total_count_rows = self.total_count_rows.saturating_sub(cs.finalize());
                }
            }
        }
        if let Some(hr) = parsed.get("has_retraction").and_then(|x| x.as_bool()) {
            self.has_retraction |= hr;
        }
        if let Some(cv) = parsed.get("coverage_valid").and_then(|x| x.as_bool()) {
            self.coverage_valid &= cv;
        }
        if let Some(sc) = parsed.get("state_corrupt").and_then(|x| x.as_bool()) {
            self.state_corrupt |= sc;
        }
        if let Some(obj) = parsed
            .get("applied_raft_steps")
            .and_then(|x| x.as_object())
        {
            for (k, val) in obj {
                if let (Ok(sid), Some(arr)) = (k.parse::<u32>(), val.as_array())
                    && let (Some(idx), Some(step_u64)) = (
                        arr.first().and_then(JsonValue::as_u64),
                        arr.get(1).and_then(JsonValue::as_u64),
                    )
                {
                    let raw_step = u32::try_from(step_u64).unwrap_or(u32::MAX);
                    let step = if raw_step > 0 && raw_step < 1024 {
                        u32::MAX
                    } else {
                        raw_step
                    };
                    self.record_raft_step(sid, idx, step);
                }
            }
        }
        if let Some(obj) = parsed
            .get("applied_raft_indices")
            .and_then(|x| x.as_object())
        {
            for (k, val) in obj {
                if let (Ok(sid), Some(idx)) = (k.parse::<u32>(), val.as_u64()) {
                    self.applied_raft_indices
                        .entry(sid)
                        .and_modify(|v| *v = (*v).max(idx))
                        .or_insert(idx);
                    if self.applied_raft_steps.get(&sid).is_none_or(|&(si, _)| idx > si) {
                        self.applied_raft_steps.insert(sid, (idx, u32::MAX));
                    }
                }
            }
        }
        if let Some(seq) = parsed.get("applied_custom_seq").and_then(JsonValue::as_u64) {
            self.applied_custom_seq = Some(seq);
            self.persisted_custom_seq = Some(seq);
            self.unmatched_batches_since_cursor_persist = 0;
            self.applied_custom_ranges.clear();
            if let Some(arr) = parsed
                .get("applied_custom_ranges")
                .and_then(|x| x.as_array())
            {
                for item in arr {
                    if let Some(pair) = item.as_array()
                        && let (Some(s), Some(e)) = (
                            pair.first().and_then(JsonValue::as_u64),
                            pair.get(1).and_then(JsonValue::as_u64),
                        )
                        && s > 0
                        && e >= s
                    {
                        self.applied_custom_ranges.push((s, e));
                    }
                }
                self.applied_custom_ranges.sort_unstable();
            }
        } else if matches!(self.def.source_table, MvSourceTable::Custom(_)) {
            // A custom-table MV delta without `applied_custom_seq` was written by an older build
            // (e.g. after a rollback/downgrade). Clear any stale checkpoint cursor so open-time
            // `adopt_legacy_custom_seq` adopts the table's current sequence instead of re-feeding
            // those older-build batches a second time.
            self.applied_custom_seq = None;
            self.persisted_custom_seq = None;
            self.unmatched_batches_since_cursor_persist = 0;
            self.applied_custom_ranges.clear();
        }
        if let Some(uid) = parsed
            .get("applied_custom_table_uuid")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        {
            self.applied_custom_table_uuid = Some(uid.to_string());
        }
        Ok(())
    }

    fn should_auto_checkpoint(&self, checkpoint_every: usize, explicit: bool) -> bool {
        if self.seen_store.mem_len() >= SEEN_MEM_SPILL_THRESHOLD {
            return true;
        }
        if self.batches_since_checkpoint < checkpoint_every {
            return false;
        }
        if explicit {
            return true;
        }
        // Bound write amplification for high-cardinality views: avoid synchronously rewriting
        // all groups into a full `.bin` snapshot after only a tiny fraction of groups have been
        // appended to the incremental `.wal`.
        self.wal_groups_since_checkpoint >= self.groups.len() / 2
    }

    fn encode_state_bin(&self, canonical_mode: bool) -> Vec<u8> {
        self.encode_state_with_runs(&self.seen_store.runs, canonical_mode)
    }

    fn needs_tagged_non_finite_state_encoding(&self) -> bool {
        fn json_needs_tag(v: &JsonValue) -> bool {
            match v {
                JsonValue::Float(f) => !f.is_finite(),
                JsonValue::String(s) => s.starts_with("\0__tdb_"),
                JsonValue::Array(arr) => arr.iter().any(json_needs_tag),
                JsonValue::Object(m) => m
                    .iter()
                    .any(|(k, val)| k.starts_with("\0__tdb_") || json_needs_tag(val)),
                _ => false,
            }
        }
        if self.def.name.starts_with("\0__tdb_") {
            return true;
        }
        for (k, e) in &self.groups {
            if self.legacy_canonical_groups.contains(k) {
                continue;
            }
            if k.starts_with("\0__tdb_")
                || e.group_keys
                    .iter()
                    .any(|(gk, gv)| gk.starts_with("\0__tdb_") || json_needs_tag(gv))
            {
                return true;
            }
            for st in &e.states {
                match st {
                    AggregateState::Sum(s) if !s.sum.is_finite() => return true,
                    AggregateState::Avg(s) if !s.sum.is_finite() => return true,
                    AggregateState::Count(_) | AggregateState::Sum(_) | AggregateState::Avg(_) => {}
                    other => {
                        if json_needs_tag(&other.to_json()) {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    fn encode_state_with_runs(
        &self,
        runs: &[Arc<SeenSstHandle>],
        canonical_mode: bool,
    ) -> Vec<u8> {
        use std::fmt::Write as _;

        let coverage_valid = self.coverage_valid && self.file_damage.is_none();
        let state_corrupt = self.state_corrupt || self.file_damage.is_some();
        let payload = if !canonical_mode && self.needs_tagged_non_finite_state_encoding() {
            let groups_arr: Vec<JsonValue> = self
                .groups
                .iter()
                .map(|(k, e)| self.group_to_persisted_json(k, e, false))
                .collect();
            let mut root = BTreeMap::new();
            root.insert("mv".into(), JsonValue::String(self.def.name.clone()));
            root.insert(
                "checkpoint_wal_seq".into(),
                JsonValue::Int(self.wal_seq as i64),
            );
            root.insert("has_retraction".into(), JsonValue::Bool(self.has_retraction));
            root.insert("coverage_valid".into(), JsonValue::Bool(coverage_valid));
            if state_corrupt {
                root.insert("state_corrupt".into(), JsonValue::Bool(true));
            }
            if let Some(damage) = self.file_damage {
                root.insert("file_damage".into(), damage.to_json(self));
            }
            if self.def.source_table == MvSourceTable::Spans {
                root.insert("erasure_aware".into(), JsonValue::Bool(true));
            }
            root.insert("groups".into(), JsonValue::Array(groups_arr));
            if !runs.is_empty() {
                let seen_runs: Vec<JsonValue> = runs
                    .iter()
                    .map(|r| {
                        JsonValue::Array(vec![
                            JsonValue::Int(r.seq as i64),
                            JsonValue::Int(r.level as i64),
                        ])
                    })
                    .collect();
                root.insert("seen_runs".into(), JsonValue::Array(seen_runs));
            }
            root.insert(
                "seen_sst_seq".into(),
                JsonValue::Int(runs.last().map_or(0i64, |r| r.seq as i64)),
            );
            if let Some(seq) = self.applied_custom_seq {
                root.insert("applied_custom_seq".into(), JsonValue::Int(seq as i64));
                if !self.applied_custom_ranges.is_empty() {
                    let ranges = self
                        .applied_custom_ranges
                        .iter()
                        .map(|&(s, e)| {
                            JsonValue::Array(vec![
                                JsonValue::Int(s as i64),
                                JsonValue::Int(e as i64),
                            ])
                        })
                        .collect();
                    root.insert("applied_custom_ranges".into(), JsonValue::Array(ranges));
                }
            }
            if let Some(ref uid) = self.applied_custom_table_uuid {
                root.insert(
                    "applied_custom_table_uuid".into(),
                    JsonValue::String(uid.clone()),
                );
            }
            if !self.applied_raft_indices.is_empty() {
                let mut rm = BTreeMap::new();
                for (&sid, &idx) in &self.applied_raft_indices {
                    rm.insert(sid.to_string(), JsonValue::Int(idx as i64));
                }
                root.insert("applied_raft_indices".into(), JsonValue::Object(rm));
            }
            if !self.applied_raft_steps.is_empty() {
                let mut sm = BTreeMap::new();
                for (&sid, &(idx, step)) in &self.applied_raft_steps {
                    sm.insert(
                        sid.to_string(),
                        JsonValue::Array(vec![
                            JsonValue::Int(idx as i64),
                            JsonValue::Int(i64::from(step)),
                        ]),
                    );
                }
                root.insert("applied_raft_steps".into(), JsonValue::Object(sm));
            }
            JsonValue::Object(root)
                .to_tagged_internal_string()
                .into_bytes()
        } else {
            // Stream canonical JSON directly into a single pre-sized buffer rather than building
            // per-group `JsonValue`/`BTreeMap` DOM trees, avoiding millions of allocations on
            // high-cardinality views.
            let est_cap = 256usize.saturating_add(self.groups.len().saturating_mul(96));
            let mut payload_str = String::with_capacity(est_cap);
            payload_str.push('{');
            let mut first = true;
            let mut push_key = |out: &mut String, key: &str| {
                if !first {
                    out.push(',');
                }
                first = false;
                crate::codec::json::write_escaped_str(key, out);
                out.push(':');
            };

            if let Some(seq) = self.applied_custom_seq {
                if !self.applied_custom_ranges.is_empty() {
                    push_key(&mut payload_str, "applied_custom_ranges");
                    let ranges = self
                        .applied_custom_ranges
                        .iter()
                        .map(|&(s, e)| {
                            JsonValue::Array(vec![
                                JsonValue::Int(s as i64),
                                JsonValue::Int(e as i64),
                            ])
                        })
                        .collect();
                    JsonValue::Array(ranges).write_compact(&mut payload_str);
                }
                push_key(&mut payload_str, "applied_custom_seq");
                let _ = write!(payload_str, "{}", seq as i64);
            }
            if let Some(ref uid) = self.applied_custom_table_uuid {
                push_key(&mut payload_str, "applied_custom_table_uuid");
                crate::codec::json::write_escaped_str(uid, &mut payload_str);
            }
            if !self.applied_raft_indices.is_empty() {
                push_key(&mut payload_str, "applied_raft_indices");
                let mut rm = BTreeMap::new();
                for (&sid, &idx) in &self.applied_raft_indices {
                    rm.insert(sid.to_string(), JsonValue::Int(idx as i64));
                }
                JsonValue::Object(rm).write_compact(&mut payload_str);
            }
            if !self.applied_raft_steps.is_empty() {
                push_key(&mut payload_str, "applied_raft_steps");
                let mut sm = BTreeMap::new();
                for (&sid, &(idx, step)) in &self.applied_raft_steps {
                    sm.insert(
                        sid.to_string(),
                        JsonValue::Array(vec![
                            JsonValue::Int(idx as i64),
                            JsonValue::Int(i64::from(step)),
                        ]),
                    );
                }
                JsonValue::Object(sm).write_compact(&mut payload_str);
            }
            push_key(&mut payload_str, "checkpoint_wal_seq");
            let _ = write!(payload_str, "{}", self.wal_seq as i64);
            push_key(&mut payload_str, "coverage_valid");
            payload_str.push_str(if coverage_valid { "true" } else { "false" });
            if self.def.source_table == MvSourceTable::Spans {
                push_key(&mut payload_str, "erasure_aware");
                payload_str.push_str("true");
            }
            if let Some(damage) = self.file_damage {
                push_key(&mut payload_str, "file_damage");
                damage.to_json(self).write_compact(&mut payload_str);
            }
            push_key(&mut payload_str, "groups");
            payload_str.push('[');
            for (i, (k, e)) in self.groups.iter().enumerate() {
                if i > 0 {
                    payload_str.push(',');
                }
                e.write_json_compact(k, &mut payload_str);
            }
            payload_str.push(']');
            push_key(&mut payload_str, "has_retraction");
            payload_str.push_str(if self.has_retraction { "true" } else { "false" });
            push_key(&mut payload_str, "mv");
            crate::codec::json::write_escaped_str(&self.def.name, &mut payload_str);
            if !runs.is_empty() {
                push_key(&mut payload_str, "seen_runs");
                payload_str.push('[');
                for (i, r) in runs.iter().enumerate() {
                    if i > 0 {
                        payload_str.push(',');
                    }
                    let _ = write!(payload_str, "[{},{}]", r.seq as i64, r.level as i64);
                }
                payload_str.push(']');
            }
            push_key(&mut payload_str, "seen_sst_seq");
            let _ = write!(
                payload_str,
                "{}",
                runs.last().map_or(0i64, |r| r.seq as i64)
            );
            if state_corrupt {
                push_key(&mut payload_str, "state_corrupt");
                payload_str.push_str("true");
            }
            payload_str.push('}');
            payload_str.into_bytes()
        };
        let checksum = crc32c(&payload);

        // v2 header (28 bytes): [MAGIC:4][version=2:4][checkpoint_wal_seq:8][payload_len:8][crc32c:4]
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
        if version > MV_STATE_VERSION_V3 {
            return Err(DbError::Storage(format!(
                "MV '{}' state version {version} was written by a newer TrajectDB", self.def.name
            )));
        }
        self.upgrade_snapshot = version == MV_STATE_VERSION_V3;
        let (hdr_wal_seq, payload_len, expected_crc, hdr_len) = match version {
            MV_STATE_VERSION_V1 => {
                let plen = u64::from_le_bytes([
                    data[8], data[9], data[10], data[11], data[12], data[13], data[14], data[15],
                ]) as usize;
                let crc = u32::from_le_bytes([data[16], data[17], data[18], data[19]]);
                (1u64, plen, crc, 20usize)
            }
            MV_STATE_VERSION_V2 | MV_STATE_VERSION_V3 => {
                if data.len() < 28 {
                    return Err(DbError::Corruption(format!(
                        "MV '{}' v{version} state file truncated",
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
        // A damaged length can be any number, so do not add to it.
        if data.len() - hdr_len != payload_len {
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
        let parsed = json::parse_tagged_internal(text)?;
        let mut groups = BTreeMap::new();
        if let Some(arr) = parsed.get("groups").and_then(|x| x.as_array()) {
            for item in arr {
                let (key, entry) = MvGroupEntry::from_json(item, self.def.aggregates.len())?;
                groups.insert(key, entry);
            }
        }
        let mut mem_seen = HashMap::new();
        if let Some(obj) = parsed.get("seen").and_then(|x| x.as_object()) {
            for (k, v) in obj {
                if let Some(rec) = SeenSpanRecord::from_json(v) {
                    mem_seen.insert(decode_legacy_seen_key_str(k), rec);
                }
            }
        }
        let seen_sst_seq = parsed
            .get("seen_sst_seq")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        // Legacy pre MVs evicted `seen` entries once the map reached 200,000 keys.
        // An upgraded MV whose inline legacy `seen` map is at/above the old 200k cap may have
        // already evicted keys and double-counted LWW updates, so mark its coverage invalid.
        let legacy_capped_seen = seen_sst_seq == 0 && mem_seen.len() >= 200_000;
        self.groups = groups;
        self.seen_store = SeenSpanStore {
            mem: mem_seen,
            runs: Vec::new(),
        };
        self.pending_runs.clear();
        if let Some(entries) = parsed.get("seen_runs") {
            let invalid = || DbError::Corruption("invalid MV seen run manifest".into());
            for entry in entries.as_array().ok_or_else(invalid)? {
                let pair = entry.as_array().ok_or_else(invalid)?;
                let seq = pair.first().and_then(JsonValue::as_u64).ok_or_else(invalid)?;
                let level = pair.get(1).and_then(JsonValue::as_u64).ok_or_else(invalid)?;
                if seq == 0 || self.pending_runs.last().is_some_and(|(prev,_)| *prev >= seq) || level > 22 {
                    return Err(invalid());
                }
                self.pending_runs.push((seq, level as u32));
            }
            if self.pending_runs.last().map(|e| e.0) != Some(seen_sst_seq) {
                return Err(invalid());
            }
        } else if seen_sst_seq > 0 {
            self.pending_runs.push((seen_sst_seq, 0));
        }
        self.has_retraction = parsed
            .get("has_retraction")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        self.legacy_span_checkpoint = self.def.source_table == MvSourceTable::Spans
            && parsed.get("erasure_aware").and_then(JsonValue::as_bool) != Some(true);
        let damage = parsed.get("file_damage");
        self.file_damage = damage.map(FileDamage::from_json);
        // For a view with damaged files the outer marks are for earlier releases.
        let marks = damage.unwrap_or(&parsed);
        self.coverage_valid = if legacy_capped_seen {
            false
        } else {
            marks
                .get("coverage_valid")
                .and_then(|x| x.as_bool())
                .unwrap_or(true)
        };
        self.state_corrupt = legacy_capped_seen
            || marks
                .get("state_corrupt")
                .and_then(|x| x.as_bool())
                .unwrap_or(false);
        self.applied_raft_indices.clear();
        self.applied_raft_steps.clear();
        self.applied_custom_seq = parsed
            .get("applied_custom_seq")
            .and_then(JsonValue::as_u64);
        self.persisted_custom_seq = self.applied_custom_seq;
        self.unmatched_batches_since_cursor_persist = 0;
        self.applied_custom_table_uuid = parsed
            .get("applied_custom_table_uuid")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        self.applied_custom_ranges.clear();
        if let Some(arr) = parsed
            .get("applied_custom_ranges")
            .and_then(|x| x.as_array())
        {
            for item in arr {
                if let Some(pair) = item.as_array()
                    && let (Some(s), Some(e)) = (
                        pair.first().and_then(JsonValue::as_u64),
                        pair.get(1).and_then(JsonValue::as_u64),
                    )
                    && s > 0
                    && e >= s
                {
                    self.applied_custom_ranges.push((s, e));
                }
            }
            self.applied_custom_ranges.sort_unstable();
        }
        if let Some(obj) = parsed
            .get("applied_raft_steps")
            .and_then(|x| x.as_object())
        {
            for (k, val) in obj {
                if let (Ok(sid), Some(arr)) = (k.parse::<u32>(), val.as_array())
                    && let (Some(idx), Some(step_u64)) = (
                        arr.first().and_then(JsonValue::as_u64),
                        arr.get(1).and_then(JsonValue::as_u64),
                    )
                {
                    let raw_step = u32::try_from(step_u64).unwrap_or(u32::MAX);
                    let step = if raw_step > 0 && raw_step < 1024 {
                        u32::MAX
                    } else {
                        raw_step
                    };
                    self.record_raft_step(sid, idx, step);
                }
            }
        }
        if let Some(obj) = parsed
            .get("applied_raft_indices")
            .and_then(|x| x.as_object())
        {
            for (k, val) in obj {
                if let (Ok(sid), Some(idx)) = (k.parse::<u32>(), val.as_u64()) {
                    self.applied_raft_indices
                        .entry(sid)
                        .and_modify(|v| *v = (*v).max(idx))
                        .or_insert(idx);
                    if self.applied_raft_steps.get(&sid).is_none_or(|&(si, _)| idx > si) {
                        self.applied_raft_steps.insert(sid, (idx, u32::MAX));
                    }
                }
            }
        }
        self.checkpoint_wal_seq = hdr_wal_seq;
        self.wal_seq = hdr_wal_seq;
        self.batches_since_checkpoint = 0;
        self.wal_groups_since_checkpoint = 0;
        self.recompute_total_count_rows();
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

/// Names and indexes are updated together under the catalog lock.
#[derive(Default)]
struct MvRegistry {
    views: HashMap<String, LoadedMv>,
    by_source: HashMap<MvSourceTable, BTreeSet<String>>,
    by_target: HashMap<String, BTreeSet<String>>,
}

impl MvRegistry {
    fn from_views(views: HashMap<String, LoadedMv>) -> Self {
        let mut registry = Self::default();
        for (_, mv) in views {
            registry.insert(mv);
        }
        registry
    }

    fn insert(&mut self, mv: LoadedMv) {
        let name = &mv.def.name;
        let source = mv.def.source_table.clone();
        self.by_source.entry(source).or_default().insert(name.clone());
        if let Some(target) = &mv.def.target_table {
            self.by_target.entry(target.clone()).or_default().insert(name.clone());
        }
        self.views.insert(name.clone(), mv);
    }

    fn remove(&mut self, name: &str) {
        let Some(mv) = self.views.remove(name) else { return };
        let key = mv.def.source_table.clone();
        if let Some(names) = self.by_source.get_mut(&key) {
            names.remove(name);
            if names.is_empty() {
                self.by_source.remove(&key);
            }
        }
        if let Some(target) = &mv.def.target_table
            && let Some(names) = self.by_target.get_mut(target)
        {
            names.remove(name);
            if names.is_empty() {
                self.by_target.remove(target);
            }
        }
    }

    fn count(&self, source: &MvSourceTable) -> usize {
        self.by_source.get(source).map_or(0, BTreeSet::len)
    }
}

/// Cumulative work counters. Take two samples to measure one batch or flush.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MvWorkStats {
    pub definitions_cloned: usize,
    pub views_visited: usize,
    pub custom_rows_shared: usize,
    pub flush_wal_syncs: usize,
    /// MV groups copied into [`MvRow`]s by transparent-rewrite probes.
    pub span_rewrite_rows_copied: usize,
}


/// Immutable definition lookup snapshot rebuilt only on MV DDL, open, or import.
/// Decouples query-time MV name/target resolution and attribute-dependency checks from `mvs`
/// write locks held during span/score/custom-table ingestion.
#[derive(Default)]
struct MvDefIndex {
    by_name: HashMap<String, Arc<MaterializedViewDef>>,
    by_target: HashMap<String, Arc<MaterializedViewDef>>,
    span_defs: Vec<Arc<MaterializedViewDef>>,
    custom_sources: HashSet<String>,
    all_sorted: Vec<Arc<MaterializedViewDef>>,
}

impl MvDefIndex {
    fn from_registry(registry: &MvRegistry) -> Self {
        let mut by_name = HashMap::with_capacity(registry.views.len());
        let mut span_defs = Vec::new();
        let mut custom_sources = HashSet::new();
        let mut all_sorted = Vec::with_capacity(registry.views.len());
        for (name, mv) in &registry.views {
            let def = Arc::new(mv.def.clone());
            if def.source_table == MvSourceTable::Spans {
                span_defs.push(Arc::clone(&def));
            } else if let MvSourceTable::Custom(ref t) = def.source_table {
                custom_sources.insert(t.clone());
            }
            all_sorted.push(Arc::clone(&def));
            by_name.insert(name.clone(), def);
        }
        all_sorted.sort_by(|a, b| a.name.cmp(&b.name));
        let mut by_target = HashMap::with_capacity(registry.by_target.len());
        for (target, names) in &registry.by_target {
            if let Some(first_name) = names.first()
                && let Some(def) = by_name.get(first_name)
            {
                by_target.insert(target.clone(), Arc::clone(def));
            }
        }
        Self {
            by_name,
            by_target,
            span_defs,
            custom_sources,
            all_sorted,
        }
    }

    fn get(&self, name_or_target: &str) -> Option<&Arc<MaterializedViewDef>> {
        self.by_name
            .get(name_or_target)
            .or_else(|| self.by_target.get(name_or_target))
    }
}

struct SpanRewriteDefsCache {
    all: Arc<Vec<Arc<MaterializedViewDef>>>,
    supported: Arc<Vec<Arc<MaterializedViewDef>>>,
}

/// Catalog and incremental execution engine for `AggregatingMergeTree` Materialized Views.
pub struct MaterializedViewCatalog {
    catalog_log: super::catalog_log::CatalogLog,
    populations: populate::Populations,
    data_dir: PathBuf,
    states_dir: PathBuf,
    checkpoint_every: AtomicUsize,
    checkpoint_every_explicit: AtomicBool,
    mv_count: AtomicUsize,
    span_mv_count: AtomicUsize,
    span_coverage_valid: AtomicBool,
    // Separate from rewrite eligibility: direct reads can serve partial views, but
    // never a pre-erasure snapshot while a rebuild is outstanding.
    span_rebuild_pending: AtomicBool,
    /// Error code of the last failed span view rebuild in this process, for `doctor`.
    span_rebuild_error: std::sync::Mutex<Option<&'static str>>,
    /// A rebuild in this process completed an erasure it could not prove was applied
    /// to the base rows, and no later settled rebuild has recorded a newer position.
    span_erasure_unsettled: AtomicBool,
    /// Cached sorted lists of `Arc<MaterializedViewDef>` for unfiltered `spans`-sourced MVs with
    /// an unconditional `COUNT(*)`, rebuilt only on MV DDL/open/import. Apply levels `< 3` read
    /// `all` for `v1.13.2` rolling-upgrade parity; apply level `>= 3` and standalone reads use
    /// `supported`.
    span_rewrite_defs_cache: RwLock<SpanRewriteDefsCache>,
    /// Immutable definition lookup index rebuilt only on MV DDL/open/import so `get_mv`,
    /// `has_mv`, `list_mvs`, and attribute checks never contend with `mvs` ingest locks.
    defs_index_cache: RwLock<Arc<MvDefIndex>>,
    /// Serializes MV disk persistence (`.seen.*.sst`, `.bin`, `.wal`) and hot backup snapshots
    /// before taking `mvs`. Normal ingest and flush release the catalog write lock
    /// during SST I/O. An erasure rebuild also releases it while it scans and writes:
    /// the erasure marker fences span-view reads, and io_lock excludes DDL and
    /// competing span writers until every replacement is swapped in.
    io_lock: std::sync::Mutex<()>,
    // Score writers use disjoint files. DDL, flush, and backup lock both in this order.
    score_io: std::sync::Mutex<()>,
    mvs: RwLock<MvRegistry>,
    span_count: AtomicUsize,
    score_count: AtomicUsize,
    dirty_wals: std::sync::Mutex<BTreeSet<String>>,
    definitions_cloned: AtomicUsize,
    views_visited: AtomicUsize,
    custom_rows_shared: AtomicUsize,
    flush_wal_syncs: AtomicUsize,
    span_rewrite_rows_copied: AtomicUsize,
    /// When `true`, MV group-state `.bin` checkpoints and `.wal` deltas stay plain canonical
    /// RFC-8259 JSON (no `\0__tdb_v1:` prefix) even when called outside a Multi-Raft
    /// `CanonicalizeNonFiniteFloatsScope` (backup, stateless sync, local `FLUSH`, or open-time
    /// WAL replay on a level-1 Multi-Raft shard).
    canonical_non_finite_state: AtomicBool,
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
        Self::open_with_keyring_opts(data_dir, key_ring, false)
    }

    pub fn open_with_keyring_opts(
        data_dir: impl AsRef<Path>,
        key_ring: Option<KeyRing>,
        read_only: bool,
    ) -> Result<Self> {
        let data_dir = data_dir.as_ref().to_path_buf();
        let states_dir = data_dir.join("mv_states");
        if !read_only {
            fs::create_dir_all(&states_dir)?;
        }

        let active_kr = key_ring.as_ref().filter(|kr| kr.has_master_key());
        let catalog_path = data_dir.join("mv_catalog.json");
        let catalog_log = super::catalog_log::CatalogLog::new(&states_dir, "views");
        let defs = if catalog_path.exists() {
            match load_mv_catalog_defs(&catalog_path, active_kr, &catalog_log) {
                MvLoadOutcome::Loaded(list) => list,
                MvLoadOutcome::FailClosed(err) => return Err(err),
                MvLoadOutcome::LegacyCorrupt(err) if read_only => return Err(err),
                MvLoadOutcome::LegacyCorrupt(err) => {
                    quarantine_corrupt_file(&catalog_path, &format!("mv_catalog: {err}"));
                    Vec::new()
                }
            }
        } else {
            Vec::new()
        };
        let read_only_unsettled = if read_only {
            populate::find_interrupted_populate_views(&states_dir, &defs)?
        } else {
            HashSet::new()
        };
        let unsettled = if read_only {
            Vec::new()
        } else {
            populate::recover_interrupted_populate_dirs(&data_dir, &states_dir, &defs, active_kr)?
        };

        let mut mvs = HashMap::new();
        for def in defs {
            if validate_identifier(&def.name).is_err() {
                continue;
            }
            let mut loaded = LoadedMv::new(def);
            if let Some(ref reason) = loaded.unsupported_eval_reason {
                eprintln!(
                    "[trajectdb] WARNING: materialized view '{}' contains an unsupported expression ({reason}) and cannot be evaluated accurately; rebuild with CREATE OR REPLACE MATERIALIZED VIEW ... POPULATE",
                    loaded.def.name
                );
            }
            let mut quarantined_on_open = false;
            let mut checkpoint_deferred = false;
            let state_path = states_dir.join(format!("{}.bin", loaded.def.name));
            let wal_path = states_dir.join(format!("{}.wal", loaded.def.name));
            let is_span_view = loaded.def.source_table == MvSourceTable::Spans;
            if !state_path.try_exists()? && wal_path.try_exists()? {
                // Every writer creates the checkpoint before the log, so a log without one
                // (for example after an interrupted quarantine) lacks earlier groups and
                // identity history. A view with neither file is simply empty.
                if is_span_view {
                    loaded.mark_state_incomplete();
                } else {
                    loaded.mark_files_damaged(FileDamage::Rebuild);
                }
            }
            if state_path.exists() {
                match load_mv_state_file(&state_path, &mut loaded, active_kr) {
                    MvLoadOutcome::Loaded(()) => {
                        for (seq, level) in std::mem::take(&mut loaded.pending_runs) {
                            let sst_path = mv_seen_sst_path(
                                &states_dir,
                                &loaded.def.name,
                                seq,
                            );
                            match SeenSstHandle::open(
                                &loaded.def.name,
                                sst_path.clone(),
                                seq,
                                active_kr,
                            ) {
                                Ok(mut handle) => {
                                    handle.level = level;
                                    loaded.seen_store.runs.push(Arc::new(handle));
                                }
                                Err(err) => {
                                    let msg = err.to_string();
                                    let is_kms_fail_closed = active_kr.is_some()
                                        || msg.contains("AEAD")
                                        || msg.contains("KMS");
                                    if is_kms_fail_closed || read_only {
                                        return Err(err);
                                    }
                                    // Plaintext missing/corrupt SST: quarantine `.sst`, `.bin`,
                                    // and `.wal`, then persist `coverage_valid = false` cleanly
                                    // so WAL replay or a second reopen cannot revive it.
                                    if sst_path.exists() {
                                        quarantine_corrupt_file(
                                            &sst_path,
                                            &format!("MV '{}' seen SST: {err}", loaded.def.name),
                                        );
                                    }
                                    quarantine_corrupt_file(
                                        &state_path,
                                        &format!(
                                            "MV '{}' snapshot invalidated by missing/corrupt seen SST: {err}",
                                            loaded.def.name
                                        ),
                                    );
                                    if wal_path.exists() {
                                        quarantine_corrupt_file(
                                            &wal_path,
                                            &format!(
                                                "MV '{}' WAL invalidated by missing/corrupt seen SST: {err}",
                                                loaded.def.name
                                            ),
                                        );
                                    }
                                    let def_keep = loaded.def.clone();
                                    loaded = LoadedMv::new(def_keep);
                                    loaded.coverage_valid = false;
                                    loaded.state_corrupt = true;
                                    quarantined_on_open = true;
                                    break;
                                }
                            }
                        }
                    }
                    MvLoadOutcome::FailClosed(err) => return Err(err),
                    MvLoadOutcome::LegacyCorrupt(err) if read_only => return Err(err),
                    MvLoadOutcome::LegacyCorrupt(err) => {
                        // Until the marked checkpoint is written below, a log without a
                        // checkpoint is what tells the next open about the loss.
                        if !wal_path.try_exists()? {
                            init_mv_wal_file(&wal_path)?;
                        }
                        quarantine_corrupt_file(
                            &state_path,
                            &format!("MV '{}' snapshot: {err}", loaded.def.name),
                        );
                        if is_span_view {
                            loaded.mark_state_incomplete();
                        } else {
                            loaded.mark_files_damaged(FileDamage::Rebuild);
                        }
                    }
                }
            }
            if quarantined_on_open && !read_only {
                let bytes = loaded.encode_state_with_runs(&[], true);
                let disk_bytes = if let Some(kr) = active_kr {
                    kr.encrypt(&mv_state_aad(&loaded.def.name), &bytes)?
                } else {
                    bytes
                };
                atomic_write_bytes(&state_path, &disk_bytes)?;
                init_mv_wal_file(&wal_path)?;
            } else if wal_path.exists() {
                match replay_mv_wal_file(
                    &wal_path,
                    loaded.checkpoint_wal_seq,
                    &mut loaded,
                    active_kr,
                    read_only,
                ) {
                    MvWalReplay::Complete => {}
                    MvWalReplay::FailClosed(err) => return Err(err),
                    MvWalReplay::Damaged { err, part } => {
                        let whole_log = matches!(part, MvWalPart::Header | MvWalPart::Content);
                        if read_only && whole_log {
                            return Err(err);
                        }
                        if is_span_view && whole_log {
                            loaded.mark_state_incomplete();
                        } else if matches!(loaded.def.source_table, MvSourceTable::Custom(_))
                            && matches!(part, MvWalPart::Header | MvWalPart::Frame)
                        {
                            loaded.mark_files_damaged(FileDamage::CatchUp);
                        } else {
                            loaded.mark_files_damaged(FileDamage::Rebuild);
                        }
                        if read_only {
                            eprintln!(
                                "[trajectdb] WARN: MV '{}' refuses reads in this read-only open: {err}",
                                loaded.def.name
                            );
                        } else {
                            // The mark, the groups and the identity history from the log must
                            // be durable before the log goes: this open can still fail.
                            loaded.wal_seq = loaded
                                .wal_seq
                                .max(loaded.seen_store.sst_seq().saturating_add(1));
                            let name = loaded.def.name.clone();
                            let durable = (|| -> Result<()> {
                                // Until the state file is replaced, the old one needs the old
                                // identity runs, so spill a copy.
                                let mut store = SeenSpanStore {
                                    mem: loaded.seen_store.mem.clone(),
                                    runs: loaded.seen_store.runs.clone(),
                                };
                                let obsolete =
                                    store.spill(&states_dir, &name, loaded.wal_seq, active_kr)?;
                                let bytes = loaded.encode_state_with_runs(
                                    &store.runs,
                                    crate::cluster::apply_level::canonicalize_non_finite_floats_active(),
                                );
                                let disk_bytes = if let Some(kr) = active_kr {
                                    kr.encrypt(&mv_state_aad(&loaded.def.name), &bytes)?
                                } else {
                                    bytes
                                };
                                #[cfg(test)]
                                if REFUSE_DAMAGE_CHECKPOINT.with(std::cell::Cell::get) {
                                    return Err(std::io::Error::other("injected write failure").into());
                                }
                                atomic_write_bytes(&state_path, &disk_bytes)?;
                                loaded.seen_store = store;
                                loaded.checkpoint_wal_seq = loaded.wal_seq;
                                quarantine_corrupt_file(
                                    &wal_path,
                                    &format!("MV '{}' WAL: {err}", loaded.def.name),
                                );
                                if wal_path.exists() {
                                    return Err(DbError::Io(std::io::Error::other(
                                        "could not quarantine damaged MV WAL",
                                    )));
                                }
                                init_mv_wal_file(&wal_path)?;
                                for path in obsolete {
                                    remove_file_if_exists(&path)?;
                                }
                                Ok(())
                            })();
                            loaded.upgrade_snapshot = false;
                            if let Err(persist_err) = durable {
                                checkpoint_deferred = true;
                                eprintln!(
                                    "[trajectdb] WARN: MV '{}' durable refusal checkpoint deferred, will retry on next writable open: {persist_err}",
                                    loaded.def.name
                                );
                            }
                        }
                    }
                }
            }
            if unsettled.iter().any(|(view, _)| *view == loaded.def.name)
                || read_only_unsettled.iter().any(|view| view == &loaded.def.name)
            {
                loaded.mark_files_damaged(FileDamage::Rebuild);
                eprintln!(
                    "[trajectdb] WARN: materialized view '{}' was in use after an interrupted CREATE ... POPULATE, so its groups may not fit its definition; rebuild it with CREATE OR REPLACE MATERIALIZED VIEW ... POPULATE",
                    loaded.def.name
                );
            }
            if !read_only && !checkpoint_deferred {
                let _ = cleanup_mv_seen_sst_files(
                    &states_dir,
                    &loaded.def.name,
                    &loaded.seen_store.runs,
                );
            }
            mvs.insert(loaded.def.name.clone(), loaded);
        }

        let migrate = !read_only && mvs.values().any(|mv| mv.upgrade_snapshot);
        let init_count = mvs.len();
        let init_span_count = mvs
            .values()
            .filter(|mv| mv.def.source_table == MvSourceTable::Spans)
            .count();
        let has_any_span_mv = init_span_count > 0;
        let init_span_cov = !has_any_span_mv
            || mvs
                .values()
                .any(|mv| mv.def.source_table == MvSourceTable::Spans && mv.coverage_valid);
        let init_rewrite_defs = Self::build_span_rewrite_defs_cache(&mvs);
        let mvs = MvRegistry::from_views(mvs);
        let init_defs_index = MvDefIndex::from_registry(&mvs);
        let catalog = Self {
            data_dir,
            states_dir,
            catalog_log,
            populations: Default::default(),
            dirty_wals: Default::default(),
            definitions_cloned: AtomicUsize::new(0),
            views_visited: AtomicUsize::new(0),
            custom_rows_shared: AtomicUsize::new(0),
            flush_wal_syncs: AtomicUsize::new(0),
            span_rewrite_rows_copied: AtomicUsize::new(0),
            canonical_non_finite_state: AtomicBool::new(false),
            span_count: AtomicUsize::new(mvs.count(&MvSourceTable::Spans)),
            score_count: AtomicUsize::new(mvs.count(&MvSourceTable::Scores)),
            checkpoint_every: AtomicUsize::new(DEFAULT_MV_CHECKPOINT_EVERY),
            checkpoint_every_explicit: AtomicBool::new(false),
            mv_count: AtomicUsize::new(init_count),
            span_mv_count: AtomicUsize::new(init_span_count),
            span_coverage_valid: AtomicBool::new(init_span_cov),
            span_rebuild_pending: AtomicBool::new(false),
            span_rebuild_error: std::sync::Mutex::new(None),
            span_erasure_unsettled: AtomicBool::new(false),
            span_rewrite_defs_cache: RwLock::new(init_rewrite_defs),
            defs_index_cache: RwLock::new(Arc::new(init_defs_index)),
            io_lock: std::sync::Mutex::new(()),
            score_io: std::sync::Mutex::new(()),
            mvs: RwLock::new(mvs),
            key_ring: RwLock::new(key_ring),
        };
        // First writable open normalizes interim v3 and MWD2 data only
        // after all version checks and WAL replay have succeeded.
        if migrate {
            catalog.flush()?;
        }
        for (_, folder) in &unsettled {
            populate::remove_staging(folder);
        }
        Ok(catalog)
    }

    fn build_span_rewrite_defs_cache(mvs: &HashMap<String, LoadedMv>) -> SpanRewriteDefsCache {
        let mut all_defs: Vec<Arc<MaterializedViewDef>> = Vec::new();
        let mut supported_defs: Vec<Arc<MaterializedViewDef>> = Vec::new();
        for mv in mvs.values() {
            if mv.def.source_table == MvSourceTable::Spans
                && mv.def.where_filter.is_none()
                && mv.uncond_count_idx.is_some()
            {
                let arc_def = Arc::new(mv.def.clone());
                if mv.unsupported_eval_reason.is_none() {
                    supported_defs.push(Arc::clone(&arc_def));
                }
                all_defs.push(arc_def);
            }
        }
        all_defs.sort_by(|a, b| a.name.cmp(&b.name));
        supported_defs.sort_by(|a, b| a.name.cmp(&b.name));
        SpanRewriteDefsCache {
            all: Arc::new(all_defs),
            supported: Arc::new(supported_defs),
        }
    }

    fn refresh_span_rewrite_cache_locked(&self, mvs: &HashMap<String, LoadedMv>) {
        let span_cnt = mvs
            .values()
            .filter(|mv| mv.def.source_table == MvSourceTable::Spans)
            .count();
        self.span_mv_count.store(span_cnt, AtomicOrdering::Release);
        let defs = Self::build_span_rewrite_defs_cache(mvs);
        if let Ok(mut cache) = self.span_rewrite_defs_cache.write() {
            *cache = defs;
        }
    }

    /// O(1) snapshot of candidate `spans`-sourced MV definitions eligible for transparent SQL
    /// query rewriting, without taking `mvs.read()`, cloning definitions, or walking groups.
    pub fn list_span_rewrite_defs(&self) -> Arc<Vec<Arc<MaterializedViewDef>>> {
        if self.span_mv_count.load(AtomicOrdering::Acquire) == 0 {
            return Arc::new(Vec::new());
        }
        let legacy_mv = crate::cluster::apply_level::legacy_mv_map_custom_row_access_active();
        self.span_rewrite_defs_cache
            .read()
            .map(|g| {
                if legacy_mv {
                    Arc::clone(&g.all)
                } else {
                    Arc::clone(&g.supported)
                }
            })
            .unwrap_or_else(|_| Arc::new(Vec::new()))
    }

    /// Execute `f` while holding `io_lock` + `mvs.read()` so hot backups never observe a split
    /// `.bin` / `.seen.<seq>.sst` pair mid-spill.
    pub fn with_consistent_snapshot_lock<T, F: FnOnce() -> Result<T>>(&self, f: F) -> Result<T> {
        self.with_view_snapshot(|_| f())
    }

    /// Like [`Self::with_consistent_snapshot_lock`], also passing a predicate that reports
    /// whether a view name is a registered `spans` view, classified under the same lock as
    /// the files being snapshotted.
    pub(crate) fn with_view_snapshot<T>(
        &self,
        f: impl FnOnce(&dyn Fn(&str) -> bool) -> Result<T>,
    ) -> Result<T> {
        let _io_guard = self
            .io_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let _scores = self.score_io.lock().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let guard = self
            .mvs
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        f(&|name: &str| {
            guard
                .views
                .get(name)
                .is_some_and(|mv| mv.def.source_table == MvSourceTable::Spans)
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
        self.mv_count.load(AtomicOrdering::Acquire) > 0 || self.populations.any()
    }

    pub(crate) fn has_legacy_invalidated_spans(&self) -> Result<bool> {
        let guard = self
            .mvs
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(guard.views.values().any(|mv| mv.legacy_span_checkpoint && !mv.coverage_valid))
    }

    pub(crate) fn set_span_rebuild_pending(&self, pending: bool) {
        if !pending {
            self.set_span_rebuild_error(None);
        }
        self.span_rebuild_pending.store(pending, AtomicOrdering::Release);
    }

    pub(crate) fn set_span_rebuild_error(&self, code: Option<&'static str>) {
        if let Ok(mut current) = self.span_rebuild_error.lock() {
            *current = code;
        }
    }

    /// Error code of the last failed span view rebuild in this process, cleared on success.
    pub(crate) fn span_rebuild_error(&self) -> Option<&'static str> {
        *self.span_rebuild_error.lock().ok()?
    }

    /// Record whether the last successful local span view rebuild could claim that every
    /// erasure so far is reflected in the base rows.
    pub(crate) fn note_span_rebuild_settled(&self, settled: bool) {
        self.span_erasure_unsettled.store(!settled, AtomicOrdering::Release);
    }

    /// Whether an erasure completed by an unsettled rebuild may still be missing from the
    /// base rows in this process. A no-op erasure must not acknowledge it.
    pub(crate) fn span_erasure_unsettled(&self) -> bool {
        self.span_erasure_unsettled.load(AtomicOrdering::Acquire)
    }

    pub(crate) fn span_rebuild_pending(&self) -> bool {
        self.span_rebuild_pending.load(AtomicOrdering::Acquire)
    }

    pub(crate) fn ensure_span_views_ready(&self) -> Result<()> {
        if self.span_rebuild_pending() {
            return Err(DbError::QueryExec("span views awaiting erasure rebuild".into()));
        }
        Ok(())
    }

    /// Replace, rather than merge, both the groups and the LWW history. The engine
    /// fences ingestion and records durable rebuild intent before erasing spans.
    /// `scan` also receives a predicate reporting whether any span view, including
    /// its RLS scope, reads a given attribute key.
    /// Only io_lock spans the scan and the checkpoint writes. The registry is read
    /// once to snapshot definitions and is write-locked per view only to swap in its
    /// durable replacement, so other views stay readable meanwhile.
    pub(crate) fn rebuild_span_views(
        &self,
        kr: Option<&KeyRing>,
        scan: impl FnOnce(
            &mut dyn FnMut(crate::engine::lww_tombstones::SpanRebuildInput<'_>) -> Result<()>,
            &dyn Fn(&str) -> bool,
        ) -> Result<()>,
    ) -> Result<()> {
        let _io_guard = self
            .io_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let guard = self
            .mvs
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut replacements = Vec::new();
        for mv in guard.views.values() {
            if mv.def.source_table == MvSourceTable::Spans {
                let mut fresh = LoadedMv::new(mv.def.clone());
                fresh.legacy_canonical_def = mv.legacy_canonical_def;
                fresh.legacy_canonical_groups = mv.legacy_canonical_groups.clone();
                fresh.wal_seq = mv.wal_seq.max(mv.seen_store.sst_seq()).saturating_add(1);
                fresh.coverage_valid = false;
                replacements.push(fresh);
            }
        }
        drop(guard);
        // Classify attribute keys against a copy of the replaced definitions, taken
        // under the same registry read as the replacements, so the predicate never
        // consults the registry during the scan.
        let defs: Vec<MaterializedViewDef> =
            replacements.iter().map(|fresh| fresh.def.clone()).collect();
        let needs_attr = |key: &str| {
            let key = key.to_ascii_lowercase();
            Self::span_defs_reference_any_key(defs.iter(), &[key.as_str()], true)
        };
        let spill = |fresh: &mut LoadedMv| -> Result<()> {
            if fresh.seen_store.mem_len() > 0 {
                let seq = fresh.wal_seq.max(fresh.seen_store.sst_seq().saturating_add(1));
                let obsolete = fresh.seen_store.spill(&self.states_dir, &fresh.def.name, seq, kr)?;
                for old_path in obsolete {
                    remove_file_if_exists(&old_path)?;
                }
                fresh.wal_seq = seq;
            }
            Ok(())
        };
        let spill_threshold = rebuild_seen_spill_threshold().max(1);
        let array_join_counts: Vec<Option<usize>> = replacements
            .iter()
            .map(|fresh| {
                (!fresh.def.const_array_joins.is_empty())
                    .then(|| fresh.def.const_array_join_combinations().len())
            })
            .collect();
        let any_plain = array_join_counts.iter().any(Option::is_none);
        let max_aj_combos = array_join_counts.iter().flatten().copied().max().unwrap_or(0);
        let empty = HashMap::new();
        let mut prior_seen: HashMap<Vec<u8>, SeenSpanRecord> = HashMap::new();
        let mut groups = HashSet::new();
        let mut seen = Vec::new();
        let canonical_mode = self.canonical_non_finite_mode();
        scan(&mut |input| {
            if replacements.is_empty() {
                return Ok(());
            }
            match input {
                crate::engine::lww_tombstones::SpanRebuildInput::Spans {
                    spans: batch,
                    prior_marks,
                } => {
                    let prefetched = if let Some(marks) = prior_marks
                        && !marks.is_empty()
                    {
                        prior_seen.clear();
                        for (key, &version) in marks {
                            if !crate::engine::lww_tombstones::view_uses_mark(key)
                                || (key.trace_id == TraceId::ZERO && key.span_id == SpanId::ZERO)
                            {
                                continue;
                            }
                            let base_key = encode_span_lww_key_parts(key);
                            let rec = SeenSpanRecord {
                                version,
                                is_deleted: true,
                                has_full_contribs: true,
                                cost_provenance: crate::model::span::CostProvenance::Legacy,
                                pricing_hash: None,
                                group_key: String::new(),
                                contribs: Vec::new(),
                            };
                            if any_plain {
                                prior_seen.insert(base_key.clone(), rec.clone());
                            }
                            for idx in 0..max_aj_combos {
                                let mut k = Vec::with_capacity(base_key.len() + 5);
                                k.extend_from_slice(&base_key);
                                k.push(0xFE);
                                k.extend_from_slice(&(idx as u32).to_le_bytes());
                                prior_seen.insert(k, rec.clone());
                            }
                        }
                        if prior_seen.is_empty() {
                            &empty
                        } else {
                            &prior_seen
                        }
                    } else {
                        &empty
                    };
                    for fresh in &mut replacements {
                        // Delete marks arrive before the scan, and the scan emits each surviving
                        // LWW winner once. Any active eligible delete mark for a span in this
                        // batch is supplied in `prior_marks` (with any constant `ARRAY JOIN`
                        // expansion suffix) so `ingest_span_tracked` sees the prior delete record
                        // even when earlier marks already spilled out of `seen_store.mem`.
                        for span in batch {
                            fresh.ingest_span_tracked(
                                span,
                                prefetched,
                                &mut groups,
                                &mut seen,
                                canonical_mode,
                            );
                            groups.clear();
                            seen.clear();
                            if fresh.seen_store.mem_len() >= spill_threshold {
                                spill(fresh)?;
                            }
                        }
                    }
                }
                crate::engine::lww_tombstones::SpanRebuildInput::DeleteMarks(marks) => {
                    let encoded_marks: Vec<(Vec<u8>, u64)> = marks
                        .iter()
                        .filter(|(key, _)| {
                            crate::engine::lww_tombstones::view_uses_mark(key)
                                && (key.trace_id != TraceId::ZERO || key.span_id != SpanId::ZERO)
                        })
                        .map(|(key, version)| (encode_span_lww_key_parts(key), *version))
                        .collect();
                    if encoded_marks.is_empty() {
                        return Ok(());
                    }
                    for (fresh, &aj_count) in
                        replacements.iter_mut().zip(array_join_counts.iter())
                    {
                        for (base_key, version) in &encoded_marks {
                            let rec = SeenSpanRecord {
                                version: *version,
                                is_deleted: true,
                                has_full_contribs: true,
                                cost_provenance: crate::model::span::CostProvenance::Legacy,
                                pricing_hash: None,
                                group_key: String::new(),
                                contribs: Vec::new(),
                            };
                            match aj_count {
                                None => {
                                    fresh.seen_store.insert_mem(base_key.clone(), rec);
                                    if fresh.seen_store.mem_len() >= spill_threshold {
                                        spill(fresh)?;
                                    }
                                }
                                Some(combos) => {
                                    for idx in 0..combos {
                                        let mut k = Vec::with_capacity(base_key.len() + 5);
                                        k.extend_from_slice(base_key);
                                        k.push(0xFE);
                                        k.extend_from_slice(&(idx as u32).to_le_bytes());
                                        fresh.seen_store.insert_mem(k, rec.clone());
                                        if fresh.seen_store.mem_len() >= spill_threshold {
                                            spill(fresh)?;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Ok(())
        }, &needs_attr)?;
        for mut fresh in replacements {
            spill(&mut fresh)?;
            fresh.seen_store.mem = HashMap::new();
            fresh.checkpoint_wal_seq = fresh.wal_seq;
            let bytes = fresh.encode_state_with_runs(&fresh.seen_store.runs, canonical_mode);
            let name = fresh.def.name.clone();
            self.write_mv_state_file_with_kr(&name, &bytes, kr)?;
            self.reset_wal(&name)?;
            let keep = fresh.seen_store.runs.clone();
            // DDL and span writers wait on io_lock, so the entry is still registered.
            // Swap before cleanup so the registry never names a removed run.
            {
                let mut guard = self.mvs.write().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                *guard.views.get_mut(&name).expect("registered span MV") = fresh;
            }
            cleanup_mv_seen_sst_files(&self.states_dir, &name, &keep)?;
        }
        self.span_coverage_valid.store(false, AtomicOrdering::Release);
        Ok(())
    }

    /// Mark span-table MV coverage invalid on all currently registered span MVs
    /// (called when an untracked bulk delete, TTL purge, or external cold-storage mount
    /// bypasses `on_spans_ingested`) and durably persist the invalidation into each MV's WAL.
    /// Newly created or freshly `POPULATE`d MVs start valid.
    pub fn invalidate_span_coverage(&self) {
        let Ok(_io) = self.io_lock.lock() else { return };
        self.span_coverage_valid
            .store(false, AtomicOrdering::Release);
        if !self.has_mvs() {
            return;
        }
        let canonical_mode = self.canonical_non_finite_mode();
        let mut dirty_wal: Vec<(String, u64, Vec<u8>)> = Vec::new();
        if let Ok(mut guard) = self.mvs.write() {
            let empty_groups = HashSet::new();
            for mv in guard.views.values_mut() {
                if mv.def.source_table == MvSourceTable::Spans && mv.coverage_valid {
                    mv.coverage_valid = false;
                    let frame_seq = mv.wal_seq;
                    mv.wal_seq = mv.wal_seq.saturating_add(1);
                    let payload = mv.encode_wal_delta_payload(&empty_groups, &[], canonical_mode);
                    dirty_wal.push((mv.def.name.clone(), frame_seq, payload));
                }
            }
        }
        for (name, frame_seq, payload) in dirty_wal {
            let _ = self.append_mv_wal_delta(&name, frame_seq, &payload, true);
        }
    }

    /// Mark all span-table MVs as corrupted/incomplete (e.g. after a post-commit MV ingest
    /// or tombstone retraction error), durably refusing both transparent rewrites and direct
    /// reads until rebuilt via `CREATE OR REPLACE MATERIALIZED VIEW ... POPULATE`.
    pub fn invalidate_span_state_corrupt(&self) {
        self.span_coverage_valid
            .store(false, AtomicOrdering::Release);
        if !self.has_mvs() {
            return;
        }
        let Ok(_io_guard) = self.io_lock.lock() else {
            return;
        };
        let canonical_mode = self.canonical_non_finite_mode();
        let mut dirty_wal: Vec<(String, u64, Vec<u8>)> = Vec::new();
        if let Ok(mut guard) = self.mvs.write() {
            let empty_groups = HashSet::new();
            for mv in guard.views.values_mut() {
                if mv.def.source_table == MvSourceTable::Spans
                    && (mv.coverage_valid || !mv.state_corrupt)
                {
                    mv.coverage_valid = false;
                    mv.state_corrupt = true;
                    let frame_seq = mv.wal_seq;
                    mv.wal_seq = mv.wal_seq.saturating_add(1);
                    let payload = mv.encode_wal_delta_payload(&empty_groups, &[], canonical_mode);
                    dirty_wal.push((mv.def.name.clone(), frame_seq, payload));
                }
            }
        }
        for (name, frame_seq, payload) in dirty_wal {
            let _ = self.append_mv_wal_delta(&name, frame_seq, &payload, true);
        }
    }

    /// Configure whether MV state persistence (`.bin` / `.wal`) must stay plain canonical
    /// RFC-8259 JSON (used by Multi-Raft shards at apply level 1 before `non_finite_float_v1`
    /// activates, so backups, flushes, stateless syncs, and engine-open WAL replay never emit
    /// `\0__tdb_v1:` markers).
    ///
    /// Whenever `canonical` is `false` (including the deterministic transition at apply-level-2
    /// adoption or `non_finite_float_v1` activation on every replica, and any recovery re-sync),
    /// reconciles any in-memory `legacy_canonical_def` definitions (both `where_filter` and every
    /// aggregate `*If` condition via canonical JSON round-trip) and `legacy_canonical_groups`
    /// states to their canonical on-disk (`0.0`) values and clears both markers so un-restarted
    /// replicas, restarted replicas, and snapshot installers converge identically on all
    /// subsequent level-2 writes.
    pub fn set_canonical_non_finite_encoding(&self, canonical: bool) {
        self.canonical_non_finite_state
            .store(canonical, AtomicOrdering::Release);
        if !canonical {
            self.reconcile_legacy_canonical_views_for_upgrade();
        }
    }

    fn reconcile_legacy_canonical_views_for_upgrade(&self) {
        let needs_reconcile = self
            .mvs
            .read()
            .map(|guard| {
                guard
                    .views
                    .values()
                    .any(|mv| mv.legacy_canonical_def || !mv.legacy_canonical_groups.is_empty())
            })
            .unwrap_or(false);
        if !needs_reconcile {
            return;
        }
        let Ok(mut guard) = self.mvs.write() else {
            return;
        };
        let mut changed_def = false;
        for mv in guard.views.values_mut() {
            if mv.legacy_canonical_def {
                if let Ok(canonical_def) =
                    MaterializedViewDef::from_json(&mv.def_to_catalog_json())
                {
                    mv.def = canonical_def;
                } else {
                    if let Some(ref mut filter) = mv.def.where_filter {
                        canonicalize_mv_filter_non_finite_in_place(filter);
                    }
                    for agg in &mut mv.def.aggregates {
                        if let Some(ref mut cond) = agg.condition {
                            canonicalize_mv_filter_non_finite_in_place(cond);
                        }
                    }
                }
                mv.legacy_canonical_def = false;
                changed_def = true;
            }
            for key in std::mem::take(&mut mv.legacy_canonical_groups) {
                if let Some(entry) = mv.groups.get_mut(&key) {
                    for st in &mut entry.states {
                        canonicalize_aggregate_state_non_finite_in_place(st);
                    }
                }
            }
        }
        if changed_def {
            self.update_source_counts(&guard);
        }
    }

    #[inline]
    pub(crate) fn canonical_non_finite_mode(&self) -> bool {
        crate::cluster::apply_level::canonicalize_non_finite_floats_active()
            || self.canonical_non_finite_state.load(AtomicOrdering::Acquire)
    }

    /// Returns `true` when at least one span MV may be eligible for transparent query rewriting.
    #[inline]
    pub fn is_span_coverage_valid(&self) -> bool {
        self.span_coverage_valid.load(AtomicOrdering::Acquire)
    }

    /// List unfiltered `spans`-sourced MVs that maintain an unconditional `COUNT(*)` aggregate
    /// (enabling O(1) exact row-count coverage proof before transparent SQL query rewriting!).
    pub fn list_span_rewrite_candidates(&self) -> Result<Vec<MvRewriteCandidate>> {
        if !self.has_spans_mvs() {
            return Ok(Vec::new());
        }
        let guard = self
            .mvs
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut out = Vec::new();
        if self.span_rebuild_pending() {
            return Ok(out);
        }
        let exclude_unsupported =
            !crate::cluster::apply_level::legacy_mv_map_custom_row_access_active();
        for mv in guard.views.values() {
            if !mv.coverage_valid
                || mv.refuses_reads()
                || (exclude_unsupported && mv.unsupported_eval_reason.is_some())
                || mv.def.source_table != MvSourceTable::Spans
                || mv.def.where_filter.is_some()
                || mv.uncond_count_idx.is_none()
            {
                continue;
            }
            out.push(MvRewriteCandidate {
                def: mv.def.clone(),
                total_count_rows: mv.total_count_rows,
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
        self.query_span_rewrite_candidate_and_rows_checked(
            mv_name,
            expected_live_span_count,
            caller_tenant,
            is_admin,
            false,
        )
    }

    /// Same as [`Self::query_span_rewrite_candidate_and_rows`], but when
    /// `requires_no_retraction` is set (the query reads a non-retractable `min`/`max`/`uniq`/
    /// `quantile` state) an MV with `has_retraction` is rejected under the same lock BEFORE any
    /// group is copied, so an MV that cannot answer costs O(1), not O(groups).
    pub fn query_span_rewrite_candidate_and_rows_checked(
        &self,
        mv_name: &str,
        expected_live_span_count: u64,
        caller_tenant: Option<&str>,
        is_admin: bool,
        requires_no_retraction: bool,
    ) -> Result<Option<(MvRewriteCandidate, Vec<MvRow>)>> {
        self.query_span_rewrite_candidate_and_rows_gated(
            mv_name,
            expected_live_span_count,
            caller_tenant,
            is_admin,
            requires_no_retraction,
            false,
        )
    }

    /// Same as [`Self::query_span_rewrite_candidate_and_rows_checked`], but when
    /// `query_refs_project_key` is set (the query groups or filters on this MV's
    /// `Column("project_id")` key) an MV with a live group whose `project_id` is `""` is also
    /// rejected under the same lock BEFORE any group is copied, whenever that group would survive
    /// the caller's tenant filter below. The transparent rewrite refuses such an MV anyway, since
    /// `""` conflates an absent/NULL `project_id` with the empty string.
    pub fn query_span_rewrite_candidate_and_rows_gated(
        &self,
        mv_name: &str,
        expected_live_span_count: u64,
        caller_tenant: Option<&str>,
        is_admin: bool,
        requires_no_retraction: bool,
        query_refs_project_key: bool,
    ) -> Result<Option<(MvRewriteCandidate, Vec<MvRow>)>> {
        if !self.has_spans_mvs() {
            return Ok(None);
        }
        let guard = self
            .mvs
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let Some(resolved) = find_mv_key(&guard, mv_name) else {
            return Ok(None);
        };
        let mv = &guard.views[&resolved];
        let exclude_unsupported =
            !crate::cluster::apply_level::legacy_mv_map_custom_row_access_active();
        if self.span_rebuild_pending()
            || !mv.coverage_valid
            || mv.refuses_reads()
            || (exclude_unsupported && mv.unsupported_eval_reason.is_some())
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
        if mv.uncond_count_idx.is_none() {
            return Ok(None);
        }
        let total = mv.total_count_rows;
        if total != expected_live_span_count {
            return Ok(None);
        }
        if requires_no_retraction && mv.has_retraction {
            return Ok(None);
        }
        // An empty-`project_id` group survives the tenant filter below when no filter runs
        // (admin or no caller tenant), or when the MV is tenant-scoped (the check above already
        // matched the scope to the caller) and has no `tenant_id`/`org_id` group key, so the
        // filter falls through to that scope. Other callers keep the exact check on the copied
        // rows in `mv_rewrite`.
        if query_refs_project_key
            && mv.empty_project_live_groups > 0
            && (is_admin
                || caller_tenant.is_none()
                || (mv.def.tenant_scope.is_some()
                    && !mv
                        .def
                        .group_by_keys
                        .iter()
                        .any(|gk| matches!(gk.output_name(), "tenant_id" | "org_id"))))
        {
            return Ok(None);
        }
        let mut rows = mv.query_rows();
        self.span_rewrite_rows_copied
            .fetch_add(rows.len(), AtomicOrdering::Relaxed);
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
        self.checkpoint_every_explicit
            .store(true, AtomicOrdering::Release);
    }

    fn validate_definition(def: &MaterializedViewDef) -> Result<()> {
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
        Ok(())
    }

    fn persist_definition(&self, loaded: &LoadedMv) -> Result<()> {
        let path = self.data_dir.join("mv_catalog.json");
        let kr = self.active_master_key_ring();
        if path.try_exists()? {
            self.catalog_log.append(
                &loaded.def.name,
                None,
                Some(loaded.def_to_catalog_json()),
                kr.as_ref(),
            )?;
        } else {
            let mut root = BTreeMap::new();
            root.insert("version".into(), JsonValue::Int(1));
            root.insert(
                "views".into(),
                JsonValue::Array(vec![loaded.def_to_catalog_json()]),
            );
            self.catalog_log
                .checkpoint(&path, root, MV_CATALOG_AAD, kr.as_ref())?;
        }
        Ok(())
    }

    /// Register a new incremental Materialized View. Rejects reserved built-in
    /// table names (`is_reserved_table_name`) for both `def.name` and `def.target_table`.
    pub fn create_mv(&self, def: MaterializedViewDef, if_not_exists: bool) -> Result<()> {
        self.create_mv_with_status(def, if_not_exists).map(|_| ())
    }

    /// Return whether an existing MV has already durably applied `(shard_id, raft_index, step)`
    /// (or was created at/after it). Used by DDL replay guards.
    pub(crate) fn is_mv_raft_step_applied(
        &self,
        name: &str,
        shard_id: u32,
        raft_index: u64,
        step: u32,
    ) -> bool {
        let Ok(guard) = self.mvs.read() else {
            return false;
        };
        guard
            .views
            .get(name)
            .is_some_and(|mv| mv.is_raft_step_applied(shard_id, raft_index, step))
    }

    /// Return true only to the creator, so a concurrent no-op never runs POPULATE.
    pub(crate) fn create_mv_with_status(
        &self,
        def: MaterializedViewDef,
        if_not_exists: bool,
    ) -> Result<bool> {
        let raft_step = crate::cluster::multi_raft::next_raft_apply_step();
        self.create_mv_with_status_at_step(def, if_not_exists, raft_step)
    }

    pub(crate) fn create_mv_with_status_at_step(
        &self,
        def: MaterializedViewDef,
        if_not_exists: bool,
        raft_step: Option<(u32, u64, u32)>,
    ) -> Result<bool> {
        self.create_mv_with_status_at_step_options(def, if_not_exists, raft_step, None, None, true)
    }

    pub(crate) fn create_mv_with_status_at_step_options(
        &self,
        def: MaterializedViewDef,
        if_not_exists: bool,
        raft_step: Option<(u32, u64, u32)>,
        initial_custom_seq: Option<u64>,
        initial_table_uuid: Option<String>,
        initial_coverage_valid: bool,
    ) -> Result<bool> {
        Self::validate_definition(&def)?;
        let _io = self.io_lock.lock().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let _scores = self.score_io.lock().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let guard = self
            .mvs
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if let Some(existing) = guard.views.get(&def.name) {
            if let Some((sid, ridx, step)) = raft_step
                && existing.is_raft_step_applied(sid, ridx, step)
            {
                return Ok(false);
            }
            check_create_owner(
                &def.name,
                existing.def.owner_role.as_deref(),
                existing.def.tenant_scope.as_deref(),
                def.owner_role.as_deref(),
                def.tenant_scope.as_deref(),
            )?;
            if if_not_exists {
                return Ok(false);
            }
            return Err(DbError::InvalidArgument(format!(
                "materialized view '{}' already exists",
                def.name
            )));
        }
        drop(guard);
        let is_spans_mv = def.source_table == MvSourceTable::Spans;
        let is_custom_mv = matches!(def.source_table, MvSourceTable::Custom(_));
        let canonical_mode = self.canonical_non_finite_mode();
        let mut loaded = LoadedMv::new(def);
        if is_spans_mv {
            loaded.coverage_valid = initial_coverage_valid;
        }
        if is_custom_mv {
            loaded.init_custom_cursor(initial_custom_seq.unwrap_or(0), initial_table_uuid);
        }
        loaded.legacy_canonical_def = canonical_mode;
        if let Some((sid, ridx, step)) = raft_step {
            loaded.record_raft_step(sid, ridx, step);
        }
        let state_bytes = loaded.encode_state_bin(canonical_mode);
        self.write_mv_state_file(&loaded.def.name, &state_bytes)?;
        self.reset_wal(&loaded.def.name)?;
        self.persist_definition(&loaded)?;
        let mut guard = self.mvs.write().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        guard.insert(loaded);
        self.update_source_counts(&guard);
        if is_spans_mv {
            let span_cov = guard
                .views
                .values()
                .any(|mv| mv.def.source_table == MvSourceTable::Spans && mv.coverage_valid);
            self.span_coverage_valid
                .store(span_cov, AtomicOrdering::Release);
        }
        Ok(true)
    }

    /// Drop a Materialized View by name (or target table name) and remove BOTH
    /// its `.bin` checkpoint and `.wal` files.
    pub fn drop_mv(&self, name_or_target: &str) -> Result<bool> {
        let _io = self.io_lock.lock().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let _scores = self.score_io.lock().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let guard = self
            .mvs
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let key = find_mv_key(&guard, name_or_target);
        let Some(mv_name) = key else {
            return Ok(false);
        };
        drop(guard);
        self.catalog_log.append(&mv_name, None, None, self.active_master_key_ring().as_ref())?;
        let mut guard = self.mvs.write().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        guard.remove(&mv_name);
        self.mark_wal_clean(&mv_name)?;
        self.update_source_counts(&guard);
        let has_any_span = guard
            .views
            .values()
            .any(|mv| mv.def.source_table == MvSourceTable::Spans);
        let span_cov = !has_any_span
            || guard
                .views
                .values()
                .any(|mv| mv.def.source_table == MvSourceTable::Spans && mv.coverage_valid);
        self.span_coverage_valid
            .store(span_cov, AtomicOrdering::Release);
        drop(guard);
        remove_file_if_exists(&self.state_path(&mv_name))?;
        remove_file_if_exists(&self.wal_path(&mv_name))?;
        let _ = cleanup_mv_seen_sst_files(&self.states_dir, &mv_name, &[]);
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
        let _io = self.io_lock.lock().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let _scores = self.score_io.lock().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let guard = self
            .mvs
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let Some(mv_name) = find_mv_key(&guard, name_or_target) else {
            return Ok(false);
        };
        if let Some(mv) = guard.views.get(&mv_name) {
            mv.def
                .check_owner_access(caller_role, is_admin, caller_tenant)?;
        }
        drop(guard);
        self.catalog_log.append(&mv_name, None, None, self.active_master_key_ring().as_ref())?;
        let mut guard = self.mvs.write().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        guard.remove(&mv_name);
        self.mark_wal_clean(&mv_name)?;
        self.update_source_counts(&guard);
        let has_any_span = guard
            .views
            .values()
            .any(|mv| mv.def.source_table == MvSourceTable::Spans);
        let span_cov = !has_any_span
            || guard
                .views
                .values()
                .any(|mv| mv.def.source_table == MvSourceTable::Spans && mv.coverage_valid);
        self.span_coverage_valid
            .store(span_cov, AtomicOrdering::Release);
        drop(guard);
        remove_file_if_exists(&self.state_path(&mv_name))?;
        remove_file_if_exists(&self.wal_path(&mv_name))?;
        let _ = cleanup_mv_seen_sst_files(&self.states_dir, &mv_name, &[]);
        Ok(true)
    }

    /// Names of the views that refuse direct statements because part of their state is lost,
    /// sorted. Each needs `CREATE OR REPLACE MATERIALIZED VIEW ... POPULATE` before a return to
    /// an earlier release. That release reads both marks from the state file, so it skips the
    /// updates of such a view on spans, and refuses inside entries what this release answers.
    pub fn damaged_views(&self) -> Result<Vec<String>> {
        let guard = self
            .mvs
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut names: Vec<String> = guard
            .views
            .values()
            .filter(|mv| mv.state_corrupt || mv.file_damage.is_some())
            .map(|mv| mv.def.name.clone())
            .collect();
        names.sort();
        Ok(names)
    }

    /// Whether a direct statement is refused because part of the state of
    /// `mv_or_target_name` is lost.
    pub(crate) fn is_view_damaged(&self, mv_or_target_name: &str) -> bool {
        self.mvs.read().is_ok_and(|guard| {
            find_mv_key(&guard, mv_or_target_name)
                .and_then(|name| guard.views.get(&name))
                .is_some_and(|mv| mv.state_corrupt || mv.file_damage.is_some())
        })
    }

    /// List all registered Materialized View definitions sorted by name.
    pub fn list_mvs(&self) -> Result<Vec<MaterializedViewDef>> {
        if self.mv_count.load(AtomicOrdering::Acquire) == 0 {
            return Ok(Vec::new());
        }
        let idx = self
            .defs_index_cache
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        self.definitions_cloned
            .fetch_add(idx.all_sorted.len(), AtomicOrdering::Relaxed);
        Ok(idx.all_sorted.iter().map(|d| (**d).clone()).collect())
    }

    /// O(1) contention-free check whether an MV or `TO <target_table>` exists by exact name,
    /// without acquiring `mvs` locks or cloning definitions.
    #[inline]
    pub fn has_mv(&self, name_or_target: &str) -> bool {
        if self.mv_count.load(AtomicOrdering::Acquire) == 0
            || is_reserved_table_name(name_or_target)
        {
            return false;
        }
        self.defs_index_cache
            .read()
            .map(|idx| idx.get(name_or_target).is_some())
            .unwrap_or(false)
    }

    /// Look up a Materialized View definition by MV name or `TO <target_table>` name without
    /// acquiring `mvs` ingest/checkpoint locks.
    pub fn get_mv(&self, name_or_target: &str) -> Result<Option<MaterializedViewDef>> {
        if self.mv_count.load(AtomicOrdering::Acquire) == 0
            || is_reserved_table_name(name_or_target)
        {
            return Ok(None);
        }
        let idx = self
            .defs_index_cache
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(idx.get(name_or_target).map(|def| {
            self.definitions_cloned.fetch_add(1, AtomicOrdering::Relaxed);
            (**def).clone()
        }))
    }

    /// Check whether `name` matches a registered incremental materialized view's own name
    /// (`by_name`, never a `TO <target_table>` target), looking up the exact name first and then
    /// its ASCII lowercase form to match read resolution.
    pub fn has_mv_by_name(&self, name: &str) -> Result<bool> {
        if self.mv_count.load(AtomicOrdering::Acquire) == 0 || is_reserved_table_name(name) {
            return Ok(false);
        }
        let idx = self
            .defs_index_cache
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if idx.by_name.contains_key(name) {
            return Ok(true);
        }
        let low = name.to_ascii_lowercase();
        Ok(low != name && idx.by_name.contains_key(&low))
    }

    /// Check whether an incremental materialized view with this exact name is registered
    /// (`by_name`, never a `TO <target_table>` target and without case folding).
    pub(crate) fn has_mv_by_exact_name(&self, name: &str) -> Result<bool> {
        if self.mv_count.load(AtomicOrdering::Acquire) == 0 || is_reserved_table_name(name) {
            return Ok(false);
        }
        let idx = self
            .defs_index_cache
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(idx.by_name.contains_key(name))
    }

    /// Look up an incremental materialized view definition by exact MV name (`by_name`,
    /// never a `TO <target_table>` target and without case folding).
    pub(crate) fn get_mv_by_exact_name(&self, name: &str) -> Result<Option<MaterializedViewDef>> {
        if self.mv_count.load(AtomicOrdering::Acquire) == 0 || is_reserved_table_name(name) {
            return Ok(None);
        }
        let idx = self
            .defs_index_cache
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(idx.by_name.get(name).map(|def| (**def).clone()))
    }

    /// O(1) lock-free check whether at least one `spans`-sourced incremental MV is registered.
    #[inline]
    pub fn has_spans_mvs(&self) -> bool {
        self.span_count.load(AtomicOrdering::Acquire) != 0 || self.populations.active(&MvSourceTable::Spans)
    }

    pub fn has_scores_mvs(&self) -> bool {
        self.score_count.load(AtomicOrdering::Acquire) != 0 || self.populations.active(&MvSourceTable::Scores)
    }

    pub fn has_custom_mvs(&self, table: &str) -> bool {
        if !self.has_mvs() {
            return false;
        }
        let source = MvSourceTable::Custom(table.to_owned());
        self.populations.active(&source)
            || self
                .defs_index_cache
                .read()
                .map_or(true, |idx| idx.custom_sources.contains(table))
    }

    /// Return sorted names of all registered incremental materialized views sourcing custom table
    /// `table_name` that reference `col_name`.
    pub fn views_referencing_custom_column(
        &self,
        table_name: &str,
        col_name: &str,
    ) -> Result<Vec<String>> {
        if !self.has_mvs() {
            return Ok(Vec::new());
        }
        let guard = self
            .mvs
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut out: Vec<String> = guard
            .views
            .values()
            .filter(|m| {
                matches!(&m.def.source_table, MvSourceTable::Custom(src) if src == table_name)
                    && m.def.references_column(col_name)
            })
            .map(|m| m.def.name.clone())
            .collect();
        out.sort();
        Ok(out)
    }

    fn update_source_counts(&self, registry: &MvRegistry) {
        self.span_count.store(registry.count(&MvSourceTable::Spans), AtomicOrdering::Release);
        self.score_count.store(registry.count(&MvSourceTable::Scores), AtomicOrdering::Release);
        self.mv_count.store(registry.views.len(), AtomicOrdering::Release);
        self.refresh_span_rewrite_cache_locked(&registry.views);
        let index = MvDefIndex::from_registry(registry);
        if let Ok(mut cache) = self.defs_index_cache.write() {
            *cache = Arc::new(index);
        }
    }

    pub fn work_stats(&self) -> MvWorkStats {
        MvWorkStats {
            definitions_cloned: self.definitions_cloned.load(AtomicOrdering::Relaxed),
            views_visited: self.views_visited.load(AtomicOrdering::Relaxed),
            custom_rows_shared: self.custom_rows_shared.load(AtomicOrdering::Relaxed),
            flush_wal_syncs: self.flush_wal_syncs.load(AtomicOrdering::Relaxed),
            span_rewrite_rows_copied: self.span_rewrite_rows_copied.load(AtomicOrdering::Relaxed),
        }
    }

    /// Returns `true` if any registered `spans`-sourced MV references heavy payload columns
    /// (`input`, `output`, `output_text`, `tool_args`, `tool_result`, `attributes_extra`)
    /// that get offloaded to Merkle-DAG before commit.
    pub fn spans_mvs_need_payloads(&self) -> bool {
        if self.populations.active(&MvSourceTable::Spans) {return true;}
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
        if self.span_mv_count.load(AtomicOrdering::Acquire) == 0 {
            return false;
        }
        let Ok(idx) = self.defs_index_cache.read() else {
            return true;
        };
        Self::span_defs_reference_any_key(idx.span_defs.iter().map(|d| d.as_ref()), keys, false)
    }

    /// Whether any span view, including its RLS scope, reads attribute `key`. Callers use this
    /// to hydrate or keep raw values that Merkle offload would replace with a pointer.
    pub(crate) fn spans_mvs_read_attribute(&self, key: &str) -> bool {
        if self.span_mv_count.load(AtomicOrdering::Acquire) == 0 {
            return false;
        }
        let Ok(idx) = self.defs_index_cache.read() else {
            return true;
        };
        let key = key.to_ascii_lowercase();
        Self::span_defs_reference_any_key(
            idx.span_defs.iter().map(|d| d.as_ref()),
            &[key.as_str()],
            true,
        )
    }

    /// `keys` must be lowercase. With `include_scope`, RLS filter columns count too.
    fn span_defs_reference_any_key<'a>(
        defs: impl Iterator<Item = &'a MaterializedViewDef>,
        keys: &[&str],
        include_scope: bool,
    ) -> bool {
        fn expr_mentions_key(s: &str, keys: &[&str]) -> bool {
            let low = s.to_ascii_lowercase();
            for k in keys {
                if k.is_empty() {
                    continue;
                }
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
                    // `k` starts at `abs`, so stepping by its first char stays on a char
                    // boundary and stops at `len`.
                    start = abs + k.chars().next().map_or(1, char::len_utf8);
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
        for def in defs {
            if def.source_table != MvSourceTable::Spans {
                continue;
            }
            if include_scope && def.rls_filters.iter().any(|(col, _)| expr_mentions_key(col, keys)) {
                return true;
            }
            for gk in &def.group_by_keys {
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
            for agg in &def.aggregates {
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
            if let Some(ref wf) = def.where_filter
                && filter_mentions_key(wf, keys)
            {
                return true;
            }
        }
        false
    }

    fn mark_wal_clean(&self, name: &str) -> Result<()> {
        self.dirty_wals.lock().map_err(|e| DbError::LockPoisoned(e.to_string()))?.remove(name);
        Ok(())
    }

    fn reset_wal(&self, name: &str) -> Result<()> {
        init_mv_wal_file(&self.wal_path(name))?;
        self.mark_wal_clean(name)
    }

    /// A buffered frame stays dirty until a successful sync or checkpoint.
    /// Serialize with the span writer so a concurrent append cannot be lost.
    pub fn sync_all_wals(&self) -> Result<()> {
        let _io = self.io_lock.lock().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut names = self.dirty_wals.lock().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        while let Some(name) = names.first() {
            let file = OpenOptions::new().write(true).open(self.wal_path(name))?;
            self.flush_wal_syncs.fetch_add(1, AtomicOrdering::Relaxed);
            file.sync_data()?;
            names.pop_first();
        }
        Ok(())
    }

    /// Update spans MVs with LWW dedup/retraction. WAL deltas carry touched
    /// groups. Checkpoints serialize all groups and spill pending identities
    /// into immutable runs, with amortized logarithmic merge work per key.
    pub fn on_spans_ingested(&self, spans: &[Span]) -> Result<usize> {
        self.on_spans_ingested_with_sync(spans, true)
    }

    /// Same as [`Self::on_spans_ingested`], allowing callers backed by an already-fsynced
    /// main `WriteAheadLog` + `mv_watermark.lsn` to buffer MV `.wal` frames without paying
    /// N serial `fsync()` calls per ingest batch (synced on flush/checkpoint!).
    pub fn on_spans_ingested_with_sync(&self, spans: &[Span], sync_wal: bool) -> Result<usize> {
        if spans.is_empty() || !self.has_spans_mvs() {
            return Ok(0);
        }
        let active_kr = self.active_master_key_ring();
        let checkpoint_every = self.checkpoint_every.load(AtomicOrdering::Relaxed).max(1);
        let _io_guard = self
            .io_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

        self.populations.capture_spans(spans);
        let names: Vec<_> = {
            let guard = self.mvs.read().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            guard.by_source.get(&MvSourceTable::Spans).into_iter().flatten().cloned().collect()
        };
        self.views_visited.fetch_add(names.len(), AtomicOrdering::Relaxed);
        let mut total_updates = 0;
        for name in names {
            total_updates += self.apply_spans(&name, spans, active_kr.as_ref(), checkpoint_every, sync_wal, false)?;
        }
        Ok(total_updates)
    }

    // The caller owns io_lock, serializing this source against DDL, backup,
    // flush and competing feeds. No registry guard crosses disk I/O.
    fn apply_spans(
        &self,
        name: &str,
        spans: &[Span],
        kr: Option<&KeyRing>,
        checkpoint_every: usize,
        sync: bool,
        populate: bool,
    ) -> Result<usize> {
        let lookup = {
            let guard = self.mvs.read().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let mv = &guard.views[name];
            if mv.state_corrupt {
                if populate {
                    // Groups that lost identity history would count a backfilled span
                    // twice. CREATE OR REPLACE ... POPULATE builds a fresh view instead.
                    return Err(backfill_refused(name));
                }
                return Ok(0);
            }
            if populate && mv.refuses_reads() {
                return Err(backfill_refused(name));
            }
            mv.seen_store
                .lookup_for_mv(spans, mv.def.seen_lookup_combinations())
        };
        let prefetched = match lookup.read(kr) {
            Ok(entries) => entries,
            Err((run, err)) => {
                if populate || kr.is_some() || run.encrypted {
                    return Err(err);
                }
                // Invalidate coverage before detaching a damaged plaintext
                // run. Preserve all other runs, and do not count an update
                // whose previous contribution cannot be established.
                self.span_coverage_valid.store(false, AtomicOrdering::Release);
                {
                    let mut guard = self.mvs.write().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                    let mv = guard.views.get_mut(name).expect("registered span MV");
                    mv.coverage_valid = false;
                    mv.state_corrupt = true;
                    mv.seen_store.runs.retain(|r| r.seq != run.seq);
                    mv.wal_seq = mv.wal_seq.saturating_add(1);
                }
                quarantine_corrupt_file(&run.path, &format!("MV '{name}' corrupt seen SST block: {err}"));
                self.checkpoint_one(name, kr)?;
                return Ok(0);
            }
        };
        let mut guard = self.mvs.write().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mv = guard.views.get_mut(name).expect("registered span MV");
        let restore_coverage = populate && (!mv.coverage_valid || mv.state_corrupt);
        if populate {
            mv.coverage_valid = true;
            mv.state_corrupt = false;
        }
        let mut groups = HashSet::new();
        let mut seen = Vec::new();
        let canonical_mode = self.canonical_non_finite_mode();
        let matched = spans
            .iter()
            .filter(|sp| {
                (sp.is_lww_deleted() || mv.def.span_matches_live_scope(sp))
                    && mv.ingest_span_tracked(
                        sp,
                        &prefetched,
                        &mut groups,
                        &mut seen,
                        canonical_mode,
                    )
            })
            .count();
        if matched == 0 && !restore_coverage {
            return Ok(0);
        }
        let seq = mv.wal_seq;
        mv.wal_seq = mv.wal_seq.saturating_add(1);
        mv.batches_since_checkpoint += 1;
        mv.wal_groups_since_checkpoint = mv.wal_groups_since_checkpoint.saturating_add(groups.len());
        let explicit_cadence = self.checkpoint_every_explicit.load(AtomicOrdering::Acquire);
        if populate || mv.should_auto_checkpoint(checkpoint_every, explicit_cadence) {
            drop(guard);
            self.checkpoint_one(name, kr)?;
        } else {
            let payload = mv.encode_wal_delta_payload(&groups, &seen, canonical_mode);
            drop(guard);
            self.append_mv_wal_delta_with_kr(name, seq, &payload, sync, kr)?;
        }
        Ok(matched)
    }

    fn checkpoint_one(&self, name: &str, kr: Option<&KeyRing>) -> Result<()> {
        let (seq, mut store) = {
            let mut guard = self.mvs.write().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let mv = guard.views.get_mut(name).expect("registered MV");
            mv.wal_seq = mv.wal_seq.max(mv.seen_store.sst_seq().saturating_add(1));
            (
                mv.wal_seq,
                SeenSpanStore {
                    mem: mv.seen_store.mem.clone(),
                    runs: mv.seen_store.runs.clone(),
                },
            )
        };
        let obsolete = store.spill(&self.states_dir, name, seq, kr)?;
        let canonical_mode = self.canonical_non_finite_mode();
        let bytes = {
            let guard = self.mvs.read().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            guard.views[name].encode_state_with_runs(&store.runs, canonical_mode)
        };
        self.write_mv_state_file_with_kr(name, &bytes, kr)?;
        // The atomic checkpoint now references all replacement runs.
        // A failure before this point leaves the old generation intact.
        {
            let mut guard = self.mvs.write().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let mv = guard.views.get_mut(name).expect("registered MV");
            mv.seen_store = store;
            mv.checkpoint_wal_seq = seq;
            mv.batches_since_checkpoint = 0;
            mv.persisted_custom_seq = mv.applied_custom_seq;
            mv.unmatched_batches_since_cursor_persist = 0;
            mv.wal_groups_since_checkpoint = 0;
            mv.upgrade_snapshot = false;
        }
        self.reset_wal(name)?;
        for path in obsolete {
            remove_file_if_exists(&path)?;
        }
        Ok(())
    }

    /// Apply a batch of score upserts to one registered `scores`-sourced MV with
    /// LWW dedup/retraction and multi-run SST persistence.
    fn apply_scores(
        &self,
        name: &str,
        scores: &[EvalScore],
        keys: &[Vec<u8>],
        kr: Option<&KeyRing>,
        checkpoint_every: usize,
        populate: bool,
    ) -> Result<usize> {
        let lookup = {
            let guard = self.mvs.read().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let mv = &guard.views[name];
            if populate
                && (mv.state_corrupt || mv.file_damage.is_some())
                && crate::cluster::apply_level::forwarded_apply_level().is_none()
            {
                return Err(backfill_refused(name));
            }
            mv.seen_store.lookup_keys(keys)
        };
        let prefetched_seen = lookup.read(kr).map_err(|(_, err)| err)?;
        let mut guard = self.mvs.write().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mv = guard.views.get_mut(name).expect("registered score MV");
        if populate {
            mv.coverage_valid = true;
            mv.state_corrupt = false;
        }
        let mut matched = 0usize;
        let mut touched_groups = HashSet::new();
        let mut touched_seen = Vec::new();
        let canonical_mode = self.canonical_non_finite_mode();
        for score in scores {
            if mv.ingest_score_tracked(
                score,
                &prefetched_seen,
                &mut touched_groups,
                &mut touched_seen,
                canonical_mode,
            ) {
                matched += 1;
            }
        }
        if matched == 0 && mv.batches_since_checkpoint < CHECKPOINT_OWED {
            return Ok(0);
        }
        let frame_seq = mv.wal_seq;
        mv.wal_seq = mv.wal_seq.saturating_add(1);
        mv.batches_since_checkpoint += 1;
        mv.wal_groups_since_checkpoint = mv
            .wal_groups_since_checkpoint
            .saturating_add(touched_groups.len());
        let explicit_cadence = self.checkpoint_every_explicit.load(AtomicOrdering::Acquire);
        if populate || mv.should_auto_checkpoint(checkpoint_every, explicit_cadence) {
            drop(guard);
            self.checkpoint_one(name, kr)?;
        } else {
            let payload =
                mv.encode_wal_delta_payload(&touched_groups, &touched_seen, canonical_mode);
            drop(guard);
            self.append_mv_wal_delta_with_kr(name, frame_seq, &payload, true, kr)?;
        }
        Ok(matched)
    }

    /// Real-time incremental update of all `scores`-sourced MVs with idempotent LWW
    /// dedup/retraction. WAL deltas carry touched groups; periodic checkpoints
    /// serialize all groups and spill pending identities into immutable runs, as for spans.
    pub fn on_scores_ingested(&self, scores: &[EvalScore]) -> Result<usize> {
        if scores.is_empty() || !self.has_scores_mvs() {
            return Ok(0);
        }
        let active_kr = self.active_master_key_ring();
        let checkpoint_every = self.checkpoint_every.load(AtomicOrdering::Relaxed).max(1);
        let _scores = self
            .score_io
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        self.populations.capture_scores(scores);
        let names: Vec<_> = {
            let guard = self.mvs.read().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            guard
                .by_source
                .get(&MvSourceTable::Scores)
                .into_iter()
                .flatten()
                .cloned()
                .collect()
        };
        if names.is_empty() {
            return Ok(0);
        }
        self.views_visited.fetch_add(names.len(), AtomicOrdering::Relaxed);
        let keys: Vec<Vec<u8>> = scores.iter().map(|s| s.lsm_key().into_bytes()).collect();
        let mut total_updates = 0usize;
        for name in names {
            total_updates += self.apply_scores(&name, scores, &keys, active_kr.as_ref(), checkpoint_every, false)?;
        }
        Ok(total_updates)
    }

    /// Retract deleted scores `(lsm_key, version_ns)` from all `scores`-sourced MVs.
    pub fn on_score_deletes(&self, deletes: &[(String, u64)]) -> Result<usize> {
        if deletes.is_empty() {
            return Ok(0);
        }
        let active_kr = self.active_master_key_ring();
        let checkpoint_every = self.checkpoint_every.load(AtomicOrdering::Relaxed).max(1);
        let _scores = self
            .score_io
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        self.populations.capture_score_deletes(deletes);
        if !self.has_scores_mvs() {
            return Ok(0);
        }
        let names: Vec<_> = {
            let guard = self.mvs.read().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            guard
                .by_source
                .get(&MvSourceTable::Scores)
                .into_iter()
                .flatten()
                .cloned()
                .collect()
        };
        if names.is_empty() {
            return Ok(0);
        }
        let keys: Vec<Vec<u8>> = deletes.iter().map(|(k, _)| k.as_bytes().to_vec()).collect();
        let mut total_updates = 0usize;
        for name in names {
            let lookup = {
                let guard = self.mvs.read().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                guard.views[&name].seen_store.lookup_keys(&keys)
            };
            let prefetched_seen = lookup.read(active_kr.as_ref()).map_err(|(_, err)| err)?;
            let mut guard = self.mvs.write().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let mv = guard.views.get_mut(&name).expect("registered score MV");
            let mut matched = 0usize;
            let mut touched_groups = HashSet::new();
            let mut touched_seen = Vec::new();
            for (lsm_key, ver) in deletes {
                if mv.retract_score_tombstone(
                    lsm_key,
                    *ver,
                    &prefetched_seen,
                    &mut touched_groups,
                    &mut touched_seen,
                ) {
                    matched += 1;
                }
            }
            if matched > 0 || mv.batches_since_checkpoint >= CHECKPOINT_OWED {
                total_updates += matched;
                let frame_seq = mv.wal_seq;
                mv.wal_seq = mv.wal_seq.saturating_add(1);
                mv.batches_since_checkpoint += 1;
                mv.wal_groups_since_checkpoint = mv
                    .wal_groups_since_checkpoint
                    .saturating_add(touched_groups.len());
                let explicit_cadence = self.checkpoint_every_explicit.load(AtomicOrdering::Acquire);
                if mv.should_auto_checkpoint(checkpoint_every, explicit_cadence) {
                    drop(guard);
                    self.checkpoint_one(&name, active_kr.as_ref())?;
                } else {
                    let payload = mv.encode_wal_delta_payload(
                        &touched_groups,
                        &touched_seen,
                        self.canonical_non_finite_mode(),
                    );
                    drop(guard);
                    self.append_mv_wal_delta_with_kr(&name, frame_seq, &payload, true, active_kr.as_ref())?;
                }
            }
        }
        Ok(total_updates)
    }

    /// O(batch) real-time incremental update of all MVs sourced from a generic
    /// custom table (e.g. `tracer_eval_logger`) with O(batch) `.wal` persistence.
    pub fn on_custom_rows_ingested(&self, table_name: &str, rows: &[CustomRow]) -> Result<usize> {
        self.on_custom_rows_ingested_with_seq(table_name, rows, None, None)
    }

    /// O(batch) real-time incremental update of all MVs sourced from a custom table,
    /// recording the table's durable `(start_seq, end_seq)` write range and `table_uuid` in the MV
    /// WAL/checkpoint so startup recovery can replay any batch committed to the base table before
    /// a crash and detect table recreation across every SQL and Rust API path.
    pub(crate) fn on_custom_rows_ingested_with_seq(
        &self,
        table_name: &str,
        rows: &[CustomRow],
        seq_range: Option<(u64, u64)>,
        table_uuid: Option<&str>,
    ) -> Result<usize> {
        if rows.is_empty() {
            return Ok(0);
        }
        // An I/O failure must undo only this batch. Serialize through
        // persistence with concurrent feeds, DDL, and checkpoint replacement.
        let _io = self.io_lock.lock().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        self.populations
            .capture_rows_with_seq(table_name, rows, seq_range, table_uuid);
        let raft_step = crate::cluster::multi_raft::current_raft_apply_step();
        let checkpoint_every = self.checkpoint_every.load(AtomicOrdering::Relaxed).max(1);
        let mut guard = self
            .mvs
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut total_updates = 0usize;
        struct PendingMvDelta {
            name: String,
            frame_seq: u64,
            payload: Vec<u8>,
            is_checkpoint: bool,
            prev_groups: HashMap<String, Option<MvGroupEntry>>,
            prev_wal_seq: u64,
            prev_checkpoint_wal_seq: u64,
            prev_batches: usize,
            prev_wal_groups: usize,
            prev_raft_indices: BTreeMap<u32, u64>,
            prev_raft_steps: BTreeMap<u32, (u64, u32)>,
            prev_custom_seq: Option<u64>,
            prev_custom_ranges: Vec<(u64, u64)>,
            prev_custom_table_uuid: Option<String>,
            prev_persisted_custom_seq: Option<u64>,
            prev_unmatched_batches: usize,
        }
        struct CursorRollback {
            name: String,
            prev_seq: Option<u64>,
            prev_ranges: Vec<(u64, u64)>,
            prev_table_uuid: Option<String>,
            prev_persisted_seq: Option<u64>,
            prev_unmatched_batches: usize,
        }
        let mut dirty_deltas: Vec<PendingMvDelta> = Vec::new();
        let mut unmatched_cursor_rollbacks: Vec<CursorRollback> = Vec::new();
        let explicit_cadence = self.checkpoint_every_explicit.load(AtomicOrdering::Acquire);

        let MvRegistry { views, by_source, .. } = &mut *guard;
        let Some(names) = by_source.get(&MvSourceTable::Custom(table_name.to_owned())) else {
            return Ok(0);
        };
        self.custom_rows_shared.fetch_add(rows.len(), AtomicOrdering::Relaxed);
        self.views_visited.fetch_add(names.len(), AtomicOrdering::Relaxed);
        let canonical_mode = self.canonical_non_finite_mode();
        for name in names {
            let mv = views.get_mut(name).expect("indexed MV exists");
            if let Some((sid, ridx, step)) = raft_step
                && mv.is_raft_step_applied(sid, ridx, step)
            {
                continue;
            }
            let prev_wal_seq = mv.wal_seq;
            let prev_checkpoint_wal_seq = mv.checkpoint_wal_seq;
            let prev_batches = mv.batches_since_checkpoint;
            let prev_wal_groups = mv.wal_groups_since_checkpoint;
            let prev_raft_indices = mv.applied_raft_indices.clone();
            let prev_raft_steps = mv.applied_raft_steps.clone();
            let prev_custom_seq = mv.applied_custom_seq;
            let prev_custom_ranges = mv.applied_custom_ranges.clone();
            let prev_custom_table_uuid = mv.applied_custom_table_uuid.clone();
            let prev_persisted_custom_seq = mv.persisted_custom_seq;
            let prev_unmatched_batches = mv.unmatched_batches_since_cursor_persist;
            let mut prev_groups = HashMap::new();
            let mut matched = 0usize;
            let mut touched_groups = HashSet::new();
            for row in rows {
                if !mv.def.custom_row_matches_live_scope(row) {
                    continue;
                }
                let accessor = CustomRowAccessor(row);
                if let Some((gk, _)) =
                    mv.ingest_row_with_undo(&accessor, Some(&mut prev_groups), canonical_mode)
                {
                    touched_groups.insert(gk);
                    matched += 1;
                }
            }
            if let Some((start_seq, end_seq)) = seq_range {
                mv.advance_custom_cursor_for_batch(start_seq, end_seq, table_uuid);
            }
            let persist_unmatched_cursor = if matched == 0
                && mv.applied_custom_seq != mv.persisted_custom_seq
            {
                mv.unmatched_batches_since_cursor_persist =
                    mv.unmatched_batches_since_cursor_persist.saturating_add(1);
                mv.unmatched_batches_since_cursor_persist >= checkpoint_every
            } else {
                false
            };
            if matched > 0 || persist_unmatched_cursor {
                if matched > 0
                    && let Some((sid, ridx, step)) = raft_step
                {
                    mv.record_raft_step(sid, ridx, step);
                }
                total_updates += matched;
                let frame_seq = mv.wal_seq;
                mv.wal_seq = mv.wal_seq.saturating_add(1);
                mv.batches_since_checkpoint += 1;
                mv.persisted_custom_seq = mv.applied_custom_seq;
                mv.unmatched_batches_since_cursor_persist = 0;
                mv.wal_groups_since_checkpoint = mv
                    .wal_groups_since_checkpoint
                    .saturating_add(touched_groups.len());
                let needs_checkpoint = mv.should_auto_checkpoint(checkpoint_every, explicit_cadence);
                let payload = if needs_checkpoint {
                    mv.checkpoint_wal_seq = mv.wal_seq;
                    mv.batches_since_checkpoint = 0;
                    mv.wal_groups_since_checkpoint = 0;
                    mv.encode_state_bin(canonical_mode)
                } else {
                    mv.encode_wal_delta_payload(&touched_groups, &[], canonical_mode)
                };
                dirty_deltas.push(PendingMvDelta {
                    name: mv.def.name.clone(),
                    frame_seq,
                    payload,
                    is_checkpoint: needs_checkpoint,
                    prev_groups,
                    prev_wal_seq,
                    prev_checkpoint_wal_seq,
                    prev_batches,
                    prev_wal_groups,
                    prev_raft_indices,
                    prev_raft_steps,
                    prev_custom_seq,
                    prev_custom_ranges,
                    prev_custom_table_uuid,
                    prev_persisted_custom_seq,
                    prev_unmatched_batches,
                });
            } else if mv.applied_custom_seq != prev_custom_seq
                || mv.applied_custom_ranges != prev_custom_ranges
                || mv.applied_custom_table_uuid != prev_custom_table_uuid
                || mv.unmatched_batches_since_cursor_persist != prev_unmatched_batches
            {
                unmatched_cursor_rollbacks.push(CursorRollback {
                    name: mv.def.name.clone(),
                    prev_seq: prev_custom_seq,
                    prev_ranges: prev_custom_ranges,
                    prev_table_uuid: prev_custom_table_uuid,
                    prev_persisted_seq: prev_persisted_custom_seq,
                    prev_unmatched_batches,
                });
            }
        }
        drop(guard);

        for idx in 0..dirty_deltas.len() {
            let d = &dirty_deltas[idx];
            let write_res = if d.is_checkpoint {
                self.write_mv_state_file(&d.name, &d.payload)
                    .and_then(|()| self.reset_wal(&d.name))
            } else {
                self.append_mv_wal_delta(&d.name, d.frame_seq, &d.payload, true)
            };
            if let Err(err) = write_res {
                // Roll back in-memory state of this, all subsequent unpersisted MVs, and any
                // zero-match sibling MVs whose cursor advanced in memory so an in-process retry
                // applies and persists every MV cleanly without cursor skew.
                if let Ok(mut guard) = self.mvs.write() {
                    for pending in dirty_deltas.drain(idx..) {
                        if let Some(mv) = guard.views.get_mut(&pending.name) {
                            for (key, prev) in pending.prev_groups {
                                if let Some(group) = prev {
                                    mv.groups.insert(key, group);
                                } else {
                                    mv.groups.remove(&key);
                                }
                            }
                            mv.recompute_total_count_rows();
                            mv.wal_seq = pending.prev_wal_seq;
                            mv.checkpoint_wal_seq = pending.prev_checkpoint_wal_seq;
                            mv.batches_since_checkpoint = pending.prev_batches;
                            mv.wal_groups_since_checkpoint = pending.prev_wal_groups;
                            mv.applied_raft_indices = pending.prev_raft_indices;
                            mv.applied_raft_steps = pending.prev_raft_steps;
                            mv.applied_custom_seq = pending.prev_custom_seq;
                            mv.applied_custom_ranges = pending.prev_custom_ranges;
                            mv.applied_custom_table_uuid = pending.prev_custom_table_uuid;
                            mv.persisted_custom_seq = pending.prev_persisted_custom_seq;
                            mv.unmatched_batches_since_cursor_persist =
                                pending.prev_unmatched_batches;
                        }
                    }
                    for rb in unmatched_cursor_rollbacks.drain(..) {
                        if let Some(mv) = guard.views.get_mut(&rb.name) {
                            mv.applied_custom_seq = rb.prev_seq;
                            mv.applied_custom_ranges = rb.prev_ranges;
                            mv.applied_custom_table_uuid = rb.prev_table_uuid;
                            mv.persisted_custom_seq = rb.prev_persisted_seq;
                            mv.unmatched_batches_since_cursor_persist = rb.prev_unmatched_batches;
                        }
                    }
                }
                return Err(err);
            }
        }
        Ok(total_updates)
    }

    /// Return the distinct custom source table names that have at least one registered MV.
    pub(crate) fn custom_table_names(&self) -> Vec<String> {
        let Ok(guard) = self.mvs.read() else {
            return Vec::new();
        };
        let mut names = Vec::new();
        for source in guard.by_source.keys() {
            if let MvSourceTable::Custom(table_name) = source {
                names.push(table_name.clone());
            }
        }
        names
    }

    /// For pre-upgrade custom-table MVs loaded with `applied_custom_seq == None`, adopt the base
    /// table's current `max_seq` so post-upgrade inserts track from `max_seq` forward without
    /// replaying pre-upgrade rows on reopen. When `persist` is true, durably records the adopted
    /// cursor so even a crash on the very first post-upgrade insert recovers cleanly.
    ///
    /// Also starts [`FileDamage::CatchUp`] at an open: remembers `max_seq` as the number the
    /// cursor must reach, and settles a view that has nothing left to read.
    pub(crate) fn adopt_legacy_custom_seq(
        &self,
        table_name: &str,
        max_seq: u64,
        table_uuid: Option<&str>,
        persist: bool,
    ) -> Result<()> {
        let _io = self
            .io_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut dirty: Vec<(String, u64, Vec<u8>)> = Vec::new();
        let mut settled: Vec<(String, Vec<u8>)> = Vec::new();
        {
            let mut guard = self
                .mvs
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let MvRegistry { views, by_source, .. } = &mut *guard;
            let Some(names) = by_source.get(&MvSourceTable::Custom(table_name.to_owned())) else {
                return Ok(());
            };
            let canonical_mode = self.canonical_non_finite_mode();
            let empty_groups = HashSet::new();
            for name in names {
                if let Some(mv) = views.get_mut(name)
                    && mv.file_damage == Some(FileDamage::CatchUp)
                {
                    mv.catch_up_target = Some(max_seq);
                    // The cursor only says something about the table instance it was taken from.
                    let same_table = mv.applied_custom_table_uuid.is_some()
                        && mv.applied_custom_table_uuid.as_deref()
                            == table_uuid.filter(|s| !s.is_empty());
                    let changed = if !same_table {
                        mv.give_up_catch_up()
                    } else {
                        mv.applied_custom_seq >= Some(max_seq) && mv.settle_catch_up()
                    };
                    if changed && persist {
                        mv.wal_seq = mv.wal_seq.saturating_add(1);
                        mv.checkpoint_wal_seq = mv.wal_seq;
                        mv.batches_since_checkpoint = 0;
                        settled.push((mv.def.name.clone(), mv.encode_state_bin(canonical_mode)));
                    }
                }
                if let Some(mv) = views.get_mut(name)
                    && mv.applied_custom_seq.is_none()
                {
                    mv.init_custom_cursor(max_seq, table_uuid.map(str::to_string));
                    if persist {
                        let frame_seq = mv.wal_seq;
                        mv.wal_seq = mv.wal_seq.saturating_add(1);
                        mv.batches_since_checkpoint += 1;
                        mv.persisted_custom_seq = mv.applied_custom_seq;
                        mv.unmatched_batches_since_cursor_persist = 0;
                        let payload =
                            mv.encode_wal_delta_payload(&empty_groups, &[], canonical_mode);
                        dirty.push((mv.def.name.clone(), frame_seq, payload));
                    }
                }
            }
        }
        for (name, payload) in settled {
            self.write_mv_state_file(&name, &payload)?;
            self.reset_wal(&name)?;
        }
        for (name, frame_seq, payload) in dirty {
            self.append_mv_wal_delta(&name, frame_seq, &payload, true)?;
        }
        Ok(())
    }

    /// Return the union of column names referenced by all MVs on `table_name` (including tenant
    /// and RLS scope columns matched case-insensitively against `schema`), or `None` if any MV
    /// uses a general expression or unprojected extra-column scope that could reference arbitrary
    /// columns.
    pub(crate) fn needed_columns_for_custom_table(
        &self,
        table_name: &str,
        schema: Option<&super::custom_tables::CustomTableSchema>,
    ) -> Option<HashSet<String>> {
        fn add_col_ci(
            out: &mut HashSet<String>,
            target: &str,
            schema_cols: Option<&[super::custom_tables::CustomColDef]>,
        ) {
            let trimmed = target.trim();
            if trimmed.is_empty() {
                return;
            }
            out.insert(trimmed.to_string());
            if let Some(scols) = schema_cols {
                for sc in scols {
                    if sc.name.eq_ignore_ascii_case(trimmed) {
                        out.insert(sc.name.clone());
                    }
                }
            }
        }
        fn is_simple_ident(s: &str) -> bool {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        }
        fn collect_filter_cols(
            f: &MvFilter,
            out: &mut HashSet<String>,
            schema_cols: Option<&[super::custom_tables::CustomColDef]>,
        ) -> bool {
            match f {
                MvFilter::IsNotNull(c)
                | MvFilter::IsNotEmpty(c)
                | MvFilter::Equals { field: c, .. }
                | MvFilter::NotEquals { field: c, .. }
                | MvFilter::GreaterThan { field: c, .. }
                | MvFilter::GreaterOrEqual { field: c, .. }
                | MvFilter::LessThan { field: c, .. }
                | MvFilter::LessOrEqual { field: c, .. } => {
                    let trimmed = c.trim();
                    if !is_simple_ident(trimmed) {
                        return false;
                    }
                    add_col_ci(out, trimmed, schema_cols);
                    true
                }
                MvFilter::And(items) | MvFilter::Or(items) => {
                    for item in items {
                        if !collect_filter_cols(item, out, schema_cols) {
                            return false;
                        }
                    }
                    true
                }
                MvFilter::Not(inner) => collect_filter_cols(inner, out, schema_cols),
            }
        }
        let guard = self.mvs.read().ok()?;
        let names = guard
            .by_source
            .get(&MvSourceTable::Custom(table_name.to_owned()))?;
        let schema_cols = schema.map(|s| s.columns.as_slice());
        let allow_extra = schema.is_some_and(|s| s.allow_extra_columns);
        let has_encrypted_cols =
            schema.is_some_and(|s| s.columns.iter().any(|c| c.encryption.is_some()));
        let mut cols = HashSet::new();
        for name in names {
            let mv = guard.views.get(name)?;
            if !mv.def.const_array_joins.is_empty() {
                return None;
            }
            if mv.def.tenant_scope.is_some() || !mv.def.rls_filters.is_empty() {
                schema_cols?;
                if allow_extra && !has_encrypted_cols {
                    return None;
                }
            }
            if mv.def.tenant_scope.is_some() {
                for &tc in CUSTOM_MV_TENANT_COLS {
                    add_col_ci(&mut cols, tc, schema_cols);
                }
            }
            for gk in &mv.def.group_by_keys {
                match gk {
                    MvGroupKey::Column(c) => {
                        if !is_simple_ident(c.trim()) {
                            return None;
                        }
                        add_col_ci(&mut cols, c, schema_cols);
                    }
                    MvGroupKey::TimeBucket { column, .. } => {
                        if !is_simple_ident(column.trim()) {
                            return None;
                        }
                        add_col_ci(&mut cols, column, schema_cols);
                    }
                    MvGroupKey::Attribute { .. } | MvGroupKey::Expr { .. } => return None,
                }
            }
            if let Some(ref wf) = mv.def.where_filter
                && !collect_filter_cols(wf, &mut cols, schema_cols)
            {
                return None;
            }
            for (rls_col, _) in &mv.def.rls_filters {
                if !is_simple_ident(rls_col.trim()) {
                    return None;
                }
                add_col_ci(&mut cols, rls_col, schema_cols);
            }
            for agg in &mv.def.aggregates {
                if let Some(ref cond) = agg.condition
                    && !collect_filter_cols(cond, &mut cols, schema_cols)
                {
                    return None;
                }
                match &agg.func {
                    MvAggregateFunc::ArgMax { arg_expr }
                    | MvAggregateFunc::ArgMin { arg_expr } => {
                        let arg = arg_expr.trim();
                        if !is_simple_ident(arg) {
                            return None;
                        }
                        add_col_ci(&mut cols, arg, schema_cols);
                    }
                    _ => {}
                }
                let expr = agg.expr.trim();
                if expr.is_empty() || expr == "*" || expr == "1" {
                    continue;
                }
                if !is_simple_ident(expr) {
                    return None;
                }
                add_col_ci(&mut cols, expr, schema_cols);
            }
        }
        Some(cols)
    }

    /// Self-heal any custom-table MV whose persisted `applied_custom_table_uuid` differs from the
    /// base table's current `table_uuid` (or, for legacy UUID-less checkpoints, whose cursor
    /// exceeds the base table's monotonic `max_write_seq`). Resets those stale MVs to cursor `0`
    /// bound to `table_uuid` so startup reconciliation recovers unapplied rows of the recreated
    /// table, and binds `applied_custom_table_uuid` on legacy cursors that match.
    pub(crate) fn heal_stale_custom_cursors(
        &self,
        table_name: &str,
        table_max_write_seq: u64,
        table_uuid: Option<&str>,
        persist: bool,
    ) -> Result<()> {
        let _io = self
            .io_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let cur_uid = table_uuid.filter(|s| !s.is_empty());
        let mut snapshots: Vec<(String, Vec<u8>)> = Vec::new();
        {
            let mut guard = self
                .mvs
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let MvRegistry { views, by_source, .. } = &mut *guard;
            let Some(names) = by_source.get(&MvSourceTable::Custom(table_name.to_owned())) else {
                return Ok(());
            };
            for name in names {
                let Some(mv) = views.get_mut(name) else {
                    continue;
                };
                let Some(w) = mv.applied_custom_seq else {
                    continue;
                };
                let mv_max = mv
                    .applied_custom_ranges
                    .iter()
                    .map(|&(_, e)| e)
                    .fold(w, u64::max);
                let uuid_mismatch = match (mv.applied_custom_table_uuid.as_deref(), cur_uid) {
                    (Some(prev_uid), Some(new_uid)) => prev_uid != new_uid,
                    _ => false,
                };
                let legacy_seq_exceeds =
                    mv.applied_custom_table_uuid.is_none() && mv_max > table_max_write_seq;
                let canonical_mode = self.canonical_non_finite_mode();
                if uuid_mismatch || legacy_seq_exceeds {
                    mv.init_custom_cursor(0, cur_uid.map(str::to_string));
                    if persist {
                        mv.wal_seq = mv.wal_seq.saturating_add(1);
                        mv.checkpoint_wal_seq = mv.wal_seq;
                        mv.batches_since_checkpoint = 0;
                        mv.persisted_custom_seq = mv.applied_custom_seq;
                        mv.unmatched_batches_since_cursor_persist = 0;
                        snapshots.push((
                            mv.def.name.clone(),
                            mv.encode_state_bin(canonical_mode),
                        ));
                    }
                } else if mv.applied_custom_table_uuid.is_none()
                    && let Some(new_uid) = cur_uid
                {
                    mv.applied_custom_table_uuid = Some(new_uid.to_string());
                    if persist {
                        mv.wal_seq = mv.wal_seq.saturating_add(1);
                        mv.checkpoint_wal_seq = mv.wal_seq;
                        mv.batches_since_checkpoint = 0;
                        mv.persisted_custom_seq = mv.applied_custom_seq;
                        mv.unmatched_batches_since_cursor_persist = 0;
                        snapshots.push((
                            mv.def.name.clone(),
                            mv.encode_state_bin(canonical_mode),
                        ));
                    }
                }
            }
        }
        for (name, payload) in snapshots {
            self.write_mv_state_file(&name, &payload)?;
            self.reset_wal(&name)?;
        }
        Ok(())
    }

    /// Advance lagging custom-table MV cursors up to `flushed_max_seq` when the base table's
    /// manifest was rewritten by an older build without `update_seq_ranges` tracking (for
    /// example an `ALTER TABLE ... UPDATE` performed after rolling back), preventing those
    /// untracked flushed rewrite sequences from being replayed as new inserts on re-upgrade.
    pub(crate) fn advance_custom_seq_for_untracked_manifest(
        &self,
        table_name: &str,
        flushed_max_seq: u64,
        persist: bool,
    ) -> Result<()> {
        if flushed_max_seq == 0 {
            return Ok(());
        }
        let _io = self
            .io_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut snapshots: Vec<(String, Vec<u8>)> = Vec::new();
        {
            let mut guard = self
                .mvs
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let MvRegistry { views, by_source, .. } = &mut *guard;
            let Some(names) = by_source.get(&MvSourceTable::Custom(table_name.to_owned())) else {
                return Ok(());
            };
            for name in names {
                let Some(mv) = views.get_mut(name) else {
                    continue;
                };
                if let Some(cur) = mv.applied_custom_seq
                    && cur < flushed_max_seq
                {
                    mv.give_up_catch_up();
                    mv.record_custom_seq_range(1, flushed_max_seq);
                    if persist {
                        mv.wal_seq = mv.wal_seq.saturating_add(1);
                        mv.checkpoint_wal_seq = mv.wal_seq;
                        mv.batches_since_checkpoint = 0;
                        mv.persisted_custom_seq = mv.applied_custom_seq;
                        mv.unmatched_batches_since_cursor_persist = 0;
                        snapshots.push((
                            mv.def.name.clone(),
                            mv.encode_state_bin(self.canonical_non_finite_mode()),
                        ));
                    }
                }
            }
        }
        for (name, payload) in snapshots {
            self.write_mv_state_file(&name, &payload)?;
            self.reset_wal(&name)?;
        }
        Ok(())
    }

    /// Return `(table_name, min_applied_custom_seq)` for each custom source table that has
    /// at least one incremental MV tracking `applied_custom_seq`.
    pub fn custom_table_watermarks(&self) -> Vec<(String, u64)> {
        let Ok(guard) = self.mvs.read() else {
            return Vec::new();
        };
        let mut by_table: BTreeMap<String, u64> = BTreeMap::new();
        for (source, names) in &guard.by_source {
            let MvSourceTable::Custom(table_name) = source else {
                continue;
            };
            for name in names {
                if let Some(mv) = guard.views.get(name)
                    && let Some(seq) = mv.applied_custom_seq
                {
                    by_table
                        .entry(table_name.clone())
                        .and_modify(|min_seq| *min_seq = (*min_seq).min(seq))
                        .or_insert(seq);
                }
            }
        }
        by_table.into_iter().collect()
    }

    /// Inspect `(applied_custom_seq, applied_custom_ranges)` for a named MV (test & diagnostics helper).
    #[cfg(test)]
    pub(crate) fn custom_mv_cursor_state(&self, mv_name: &str) -> Option<CustomMvCursorState> {
        let guard = self.mvs.read().ok()?;
        let key = find_mv_key(&guard, mv_name)?;
        let mv = guard.views.get(&key)?;
        Some((mv.applied_custom_seq, mv.applied_custom_ranges.clone()))
    }

    /// Reset custom-table sequence tracking on all MVs referencing `table_name` to `(0, None)`
    /// (used when a custom table is dropped or renamed away from an MV's source name).
    pub(crate) fn reset_custom_source_seq(&self, table_name: &str) -> Result<()> {
        self.set_custom_source_cursor(table_name, 0, None)
    }

    /// Set and durably persist custom-table sequence tracking and `table_uuid` on all MVs
    /// referencing `table_name` (case-insensitively), clearing any stale out-of-order ranges
    /// (used when a table is dropped or renamed into an MV's source name).
    pub(crate) fn set_custom_source_cursor(
        &self,
        table_name: &str,
        seq: u64,
        table_uuid: Option<String>,
    ) -> Result<()> {
        let _io = self.io_lock.lock().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut guard = self
            .mvs
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut matching_names: Vec<String> = Vec::new();
        for (source, names) in &guard.by_source {
            if let MvSourceTable::Custom(src_tbl) = source
                && src_tbl.eq_ignore_ascii_case(table_name)
            {
                matching_names.extend(names.iter().cloned());
            }
        }
        if matching_names.is_empty() {
            return Ok(());
        }
        let canonical_mode = self.canonical_non_finite_mode();
        let mut snapshots: Vec<(String, Vec<u8>)> = Vec::new();
        for name in matching_names {
            if let Some(mv) = guard.views.get_mut(&name) {
                mv.init_custom_cursor(seq, table_uuid.clone());
                mv.wal_seq = mv.wal_seq.saturating_add(1);
                mv.checkpoint_wal_seq = mv.wal_seq;
                mv.batches_since_checkpoint = 0;
                snapshots.push((mv.def.name.clone(), mv.encode_state_bin(canonical_mode)));
            }
        }
        drop(guard);
        for (name, payload) in snapshots {
            self.write_mv_state_file(&name, &payload)?;
            self.reset_wal(&name)?;
        }
        Ok(())
    }

    /// Advance custom-table MV cursors past non-insert `write_seq` ranges (such as `ALTER TABLE
    /// ... UPDATE` rewrites) and durably persist any cursor advancement so `applied_custom_seq`
    /// never stays pinned behind an update range across restarts.
    pub(crate) fn record_custom_skipped_seq_ranges(
        &self,
        table_name: &str,
        ranges: &[(u64, u64)],
    ) -> Result<()> {
        if ranges.is_empty() {
            return Ok(());
        }
        let _io = self.io_lock.lock().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let checkpoint_every = self.checkpoint_every.load(AtomicOrdering::Relaxed).max(1);
        let mut dirty: Vec<(String, u64, Vec<u8>, bool)> = Vec::new();
        {
            let mut guard = self
                .mvs
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let MvRegistry { views, by_source, .. } = &mut *guard;
            let mut matching_names: Vec<String> = Vec::new();
            for (source, names) in by_source.iter() {
                if let MvSourceTable::Custom(src_tbl) = source
                    && src_tbl.eq_ignore_ascii_case(table_name)
                {
                    matching_names.extend(names.iter().cloned());
                }
            }
            let empty_groups = HashSet::new();
            for name in matching_names {
                let Some(mv) = views.get_mut(&name) else {
                    continue;
                };
                if mv.applied_custom_seq.is_none() {
                    continue;
                }
                let prev_seq = mv.applied_custom_seq;
                let prev_ranges = mv.applied_custom_ranges.clone();
                for &(s, e) in ranges {
                    mv.record_custom_seq_range(s, e);
                }
                if mv.applied_custom_seq != prev_seq || mv.applied_custom_ranges != prev_ranges {
                    let frame_seq = mv.wal_seq;
                    mv.wal_seq = mv.wal_seq.saturating_add(1);
                    mv.batches_since_checkpoint += 1;
                    let needs_checkpoint = mv.batches_since_checkpoint >= checkpoint_every;
                    let canonical_mode = self.canonical_non_finite_mode();
                    let payload = if needs_checkpoint {
                        mv.checkpoint_wal_seq = mv.wal_seq;
                        mv.batches_since_checkpoint = 0;
                        mv.encode_state_bin(canonical_mode)
                    } else {
                        mv.encode_wal_delta_payload(&empty_groups, &[], canonical_mode)
                    };
                    dirty.push((mv.def.name.clone(), frame_seq, payload, needs_checkpoint));
                }
            }
        }
        for (name, frame_seq, payload, is_checkpoint) in dirty {
            if is_checkpoint {
                self.write_mv_state_file(&name, &payload)?;
                self.reset_wal(&name)?;
            } else {
                self.append_mv_wal_delta(&name, frame_seq, &payload, true)?;
            }
        }
        Ok(())
    }

    /// Replay custom-table rows with `write_seq` not yet applied to each custom-table MV,
    /// bridging any `ALTER TABLE ... UPDATE` sequence ranges, syncing the base table's durably
    /// applied Multi-Raft steps so subsequent Raft replay does not double-count reconciled
    /// batches, and persisting reconciled MV deltas when `persist` is true.
    ///
    /// A call without `rows` ends the reconciliation of an open: every row of the table was
    /// passed before. It settles [`FileDamage::CatchUp`], before the update ranges can hide a
    /// gap in the cursor.
    pub(crate) fn reconcile_custom_table_rows(
        &self,
        table_name: &str,
        rows: &[(u64, CustomRow)],
        update_seq_ranges: &[(u64, u64)],
        table_raft_steps: &BTreeMap<u32, (u64, u32)>,
        persist: bool,
    ) -> Result<usize> {
        if rows.is_empty()
            && update_seq_ranges.is_empty()
            && table_raft_steps.is_empty()
            && !self
                .mvs
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?
                .views
                .values()
                .any(|mv| mv.file_damage == Some(FileDamage::CatchUp))
        {
            return Ok(0);
        }
        let _io = self.io_lock.lock().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let checkpoint_every = self.checkpoint_every.load(AtomicOrdering::Relaxed).max(1);
        let mut guard = self
            .mvs
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let MvRegistry { views, by_source, .. } = &mut *guard;
        let Some(names) = by_source.get(&MvSourceTable::Custom(table_name.to_owned())) else {
            return Ok(0);
        };
        struct PendingReconcile {
            name: String,
            frame_seq: u64,
            payload: Vec<u8>,
            is_checkpoint: bool,
            prev_groups: HashMap<String, Option<MvGroupEntry>>,
            prev_wal_seq: u64,
            prev_checkpoint_wal_seq: u64,
            prev_batches: usize,
            prev_raft_indices: BTreeMap<u32, u64>,
            prev_raft_steps: BTreeMap<u32, (u64, u32)>,
            prev_custom_seq: Option<u64>,
            prev_custom_ranges: Vec<(u64, u64)>,
            catch_up_settled: bool,
        }
        let mut dirty: Vec<PendingReconcile> = Vec::new();
        let mut total_reconciled = 0usize;
        for name in names {
            let mv = views.get_mut(name).expect("indexed MV exists");
            if mv.applied_custom_seq.is_none() {
                continue;
            }
            let prev_wal_seq = mv.wal_seq;
            let prev_checkpoint_wal_seq = mv.checkpoint_wal_seq;
            let prev_batches = mv.batches_since_checkpoint;
            let prev_raft_indices = mv.applied_raft_indices.clone();
            let prev_raft_steps = mv.applied_raft_steps.clone();
            let prev_custom_seq = mv.applied_custom_seq;
            let prev_custom_ranges = mv.applied_custom_ranges.clone();
            let mut prev_groups = HashMap::new();
            let mut touched_groups = HashSet::new();
            let mut matched = 0usize;
            let mut applied_seqs: Vec<u64> = Vec::with_capacity(rows.len());
            let canonical_mode = self.canonical_non_finite_mode();
            for (seq, row) in rows {
                if mv.is_custom_seq_applied(*seq) {
                    continue;
                }
                if mv.def.custom_row_matches_live_scope(row) {
                    let accessor = CustomRowAccessor(row);
                    if let Some((gk, _)) = mv.ingest_row_with_undo(
                        &accessor,
                        Some(&mut prev_groups),
                        canonical_mode,
                    ) {
                        touched_groups.insert(gk);
                        matched += 1;
                    }
                }
                applied_seqs.push(*seq);
            }
            if !applied_seqs.is_empty() {
                applied_seqs.sort_unstable();
                applied_seqs.dedup();
                let mut run_start = applied_seqs[0];
                let mut run_end = run_start;
                for &seq in &applied_seqs[1..] {
                    if seq <= run_end.saturating_add(1) {
                        run_end = run_end.max(seq);
                    } else {
                        mv.record_custom_seq_range(run_start, run_end);
                        run_start = seq;
                        run_end = seq;
                    }
                }
                mv.record_custom_seq_range(run_start, run_end);
            }
            let catch_up_settled = rows.is_empty() && mv.settle_catch_up();
            for &(s, e) in update_seq_ranges {
                mv.record_custom_seq_range(s, e);
            }
            let mut raft_steps_advanced = false;
            for (&sid, &(ridx, step)) in table_raft_steps {
                if !mv.is_raft_step_applied(sid, ridx, step) {
                    mv.record_raft_step(sid, ridx, step);
                    raft_steps_advanced = true;
                }
            }
            let cursor_changed = mv.applied_custom_seq != prev_custom_seq
                || mv.applied_custom_ranges != prev_custom_ranges;
            if matched > 0 || raft_steps_advanced || cursor_changed || catch_up_settled {
                total_reconciled += matched;
                if persist {
                    let frame_seq = mv.wal_seq;
                    mv.wal_seq = mv.wal_seq.saturating_add(1);
                    mv.batches_since_checkpoint += 1;
                    mv.persisted_custom_seq = mv.applied_custom_seq;
                    mv.unmatched_batches_since_cursor_persist = 0;
                    // A log frame does not carry the outcome of a catch-up. With the update
                    // ranges in the log and the old checkpoint, the next open would take the
                    // bridged cursor for a complete one.
                    let needs_checkpoint =
                        catch_up_settled || mv.batches_since_checkpoint >= checkpoint_every;
                    let payload = if needs_checkpoint {
                        mv.checkpoint_wal_seq = mv.wal_seq;
                        mv.batches_since_checkpoint = 0;
                        mv.encode_state_bin(canonical_mode)
                    } else {
                        mv.encode_wal_delta_payload(&touched_groups, &[], canonical_mode)
                    };
                    dirty.push(PendingReconcile {
                        name: mv.def.name.clone(),
                        frame_seq,
                        payload,
                        is_checkpoint: needs_checkpoint,
                        prev_groups,
                        prev_wal_seq,
                        prev_checkpoint_wal_seq,
                        prev_batches,
                        prev_raft_indices,
                        prev_raft_steps,
                        prev_custom_seq,
                        prev_custom_ranges,
                        catch_up_settled,
                    });
                }
            }
        }
        drop(guard);

        for idx in 0..dirty.len() {
            let d = &dirty[idx];
            let write_res = if d.is_checkpoint {
                self.write_mv_state_file(&d.name, &d.payload)
                    .and_then(|()| self.reset_wal(&d.name))
            } else {
                self.append_mv_wal_delta(&d.name, d.frame_seq, &d.payload, true)
            };
            if let Err(err) = write_res {
                if let Ok(mut guard) = self.mvs.write() {
                    for pending in dirty.drain(idx..) {
                        if let Some(mv) = guard.views.get_mut(&pending.name) {
                            for (key, prev) in pending.prev_groups {
                                if let Some(group) = prev {
                                    mv.groups.insert(key, group);
                                } else {
                                    mv.groups.remove(&key);
                                }
                            }
                            mv.recompute_total_count_rows();
                            mv.wal_seq = pending.prev_wal_seq;
                            mv.checkpoint_wal_seq = pending.prev_checkpoint_wal_seq;
                            mv.batches_since_checkpoint = pending.prev_batches;
                            mv.applied_raft_indices = pending.prev_raft_indices;
                            mv.applied_raft_steps = pending.prev_raft_steps;
                            mv.applied_custom_seq = pending.prev_custom_seq;
                            mv.applied_custom_ranges = pending.prev_custom_ranges;
                            if pending.catch_up_settled {
                                mv.file_damage = Some(FileDamage::CatchUp);
                            }
                        }
                    }
                }
                return Err(err);
            }
        }
        Ok(total_reconciled)
    }

    /// Targeted backfill for `CREATE MATERIALIZED VIEW ... POPULATE` over `spans`
    /// affecting ONLY `mv_name` (never double-counting sibling MVs).
    pub fn populate_mv_from_spans(&self, mv_name: &str, spans: &[Span]) -> Result<usize> {
        if spans.is_empty() {
            return Ok(0);
        }
        let active_kr = self.active_master_key_ring();
        let _io_guard = self
            .io_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

        let name = {
            let guard = self.mvs.read().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            find_mv_key(&guard, mv_name).ok_or_else(|| {
                DbError::NotFound(format!("materialized view '{mv_name}' not found"))
            })?
        };
        let mut matched = 0;
        for chunk in spans.chunks(SEEN_MEM_SPILL_THRESHOLD) {
            matched += self.apply_spans(&name, chunk, active_kr.as_ref(), 1, true, true)?;
        }
        self.span_coverage_valid.store(true, AtomicOrdering::Release);
        Ok(matched)
    }

    /// Targeted backfill for `CREATE MATERIALIZED VIEW ... POPULATE` over `scores`
    /// affecting ONLY `mv_name`, recording per-score LWW state for future re-grades/deletes.
    pub fn populate_mv_from_scores(&self, mv_name: &str, scores: &[EvalScore]) -> Result<usize> {
        if scores.is_empty() {
            return Ok(0);
        }
        let active_kr = self.active_master_key_ring();
        let _io = self
            .io_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let _scores = self
            .score_io
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let resolved = {
            let guard = self
                .mvs
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            find_mv_key(&guard, mv_name).ok_or_else(|| {
                DbError::NotFound(format!("materialized view '{mv_name}' not found"))
            })?
        };
        let keys: Vec<Vec<u8>> = scores.iter().map(|s| s.lsm_key().into_bytes()).collect();
        self.apply_scores(&resolved, scores, &keys, active_kr.as_ref(), 1, true)
    }

    /// Targeted backfill for `CREATE MATERIALIZED VIEW ... POPULATE` over custom-table
    /// rows affecting ONLY `mv_name`.
    pub fn populate_mv_from_custom_rows(&self, mv_name: &str, rows: &[CustomRow]) -> Result<usize> {
        if rows.is_empty() {
            return Ok(0);
        }
        let _io = self.io_lock.lock().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let canonical_mode = self.canonical_non_finite_mode();
        let (matched, snap_bytes, resolved_name) = {
            let mut guard = self
                .mvs
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let resolved = find_mv_key(&guard, mv_name).ok_or_else(|| {
                DbError::NotFound(format!("materialized view '{mv_name}' not found"))
            })?;
            let mv = guard.views.get_mut(&resolved).expect("resolved key exists");
            if (mv.state_corrupt || mv.file_damage.is_some())
                && crate::cluster::apply_level::forwarded_apply_level().is_none()
            {
                return Err(backfill_refused(&resolved));
            }
            mv.coverage_valid = true;
            let mut matched = 0usize;
            for row in rows {
                if mv
                    .ingest_row_returning_key(&CustomRowAccessor(row), canonical_mode)
                    .is_some()
                {
                    matched += 1;
                }
            }
            let snap = if matched > 0 {
                mv.wal_seq = mv.wal_seq.saturating_add(1);
                mv.checkpoint_wal_seq = mv.wal_seq;
                mv.batches_since_checkpoint = 0;
                Some(mv.encode_state_bin(canonical_mode))
            } else {
                None
            };
            (matched, snap, resolved)
        };
        if let Some(bytes) = snap_bytes {
            self.write_mv_state_file(&resolved_name, &bytes)?;
            self.reset_wal(&resolved_name)?;
        }
        Ok(matched)
    }

    /// Explicitly checkpoint all MVs with pending WAL deltas into atomic `.bin`
    /// snapshots (spilling any in-memory LWW seen-span records to `.seen.<seq>.sst`)
    /// and reset their `.wal` files.
    pub fn flush(&self) -> Result<()> {
        let active_kr = self.active_master_key_ring();
        let _io_guard = self
            .io_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let _scores = self.score_io.lock().map_err(|e| DbError::LockPoisoned(e.to_string()))?;

        let pending: Vec<_> = {
            let guard = self.mvs.read().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            guard.views.values().filter(|mv| {
                mv.upgrade_snapshot || mv.batches_since_checkpoint > 0
                    || mv.wal_seq > mv.checkpoint_wal_seq
                    || mv.applied_custom_seq != mv.persisted_custom_seq
                    || mv.seen_store.mem_len() > 0
                    || mv.seen_store.needs_reencrypt(active_kr.as_ref())
            }).map(|mv| mv.def.name.clone()).collect()
        };
        for name in pending {
            self.checkpoint_one(&name, active_kr.as_ref())?;
        }
        // A pre-DDL-log reader sees only the catalog checkpoint. Include newly created/dropped
        // views when explicitly flushing, without rewriting mv_catalog.json if nothing changed.
        // While span recovery is pending, a stateless bundle publishes this checkpoint next to
        // the previously published span view state, so keep new definitions in the durable
        // DDL log until recovery completes.
        let guard = self.mvs.read().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let catalog_path = self.data_dir.join("mv_catalog.json");
        if !self.span_rebuild_pending()
            && (self.catalog_log.has_pending()
                || (!guard.views.is_empty() && !catalog_path.try_exists()?))
        {
            self.persist_catalog_locked(&guard.views)?;
        }
        Ok(())
    }

    /// Return indices in `spans` for which every matching loaded `Spans` MV already holds a live
    /// `SeenSpanRecord` at the exact same `span.lww_version()`. Conservative: returns false for a
    /// span if any matching MV uses `ARRAY JOIN` expansion, has a corrupt state, or encounters a
    /// seen-SST read error.
    pub(crate) fn spans_with_live_seen_in_all_mvs(
        &self,
        spans: &[Span],
        kr: Option<&KeyRing>,
    ) -> HashSet<usize> {
        let mut eligible: HashSet<usize> = spans
            .iter()
            .enumerate()
            .filter_map(|(i, sp)| {
                ((sp.trace_id != TraceId::ZERO || sp.span_id != SpanId::ZERO)
                    && !sp.is_lww_deleted())
                    .then_some(i)
            })
            .collect();
        if eligible.is_empty() {
            return eligible;
        }
        let span_mv_names: Vec<String> = {
            let Ok(guard) = self.mvs.read() else {
                return HashSet::new();
            };
            guard
                .views
                .iter()
                .filter(|(_, mv)| mv.def.source_table == MvSourceTable::Spans)
                .map(|(name, _)| name.clone())
                .collect()
        };
        if span_mv_names.is_empty() {
            return HashSet::new();
        }
        let raw_keys: Vec<Option<Vec<u8>>> = spans
            .iter()
            .map(|sp| {
                (sp.trace_id != TraceId::ZERO || sp.span_id != SpanId::ZERO)
                    .then(|| encode_span_lww_key(sp))
            })
            .collect();
        for name in &span_mv_names {
            let (to_check, lookup, has_array_join, corrupt) = {
                let Ok(guard) = self.mvs.read() else {
                    return HashSet::new();
                };
                let Some(mv) = guard.views.get(name) else {
                    continue;
                };
                let mut keys_for_mv = Vec::new();
                let mut matching_indices = Vec::new();
                for &idx in &eligible {
                    if mv.def.span_matches_live_scope(&spans[idx]) {
                        matching_indices.push(idx);
                        if let Some(ref k) = raw_keys[idx] {
                            keys_for_mv.push(k.clone());
                        }
                    }
                }
                if matching_indices.is_empty() {
                    continue;
                }
                let has_aj = !mv.def.const_array_joins.is_empty();
                let corrupt = mv.state_corrupt;
                let lookup = if has_aj || corrupt {
                    None
                } else {
                    Some(mv.seen_store.lookup_keys(&keys_for_mv))
                };
                (matching_indices, lookup, has_aj, corrupt)
            };
            if has_array_join || corrupt {
                for idx in to_check {
                    eligible.remove(&idx);
                }
                if eligible.is_empty() {
                    return eligible;
                }
                continue;
            }
            let Ok(prefetched) = lookup.expect("lookup constructed").read(kr) else {
                for idx in to_check {
                    eligible.remove(&idx);
                }
                if eligible.is_empty() {
                    return eligible;
                }
                continue;
            };
            let Ok(guard) = self.mvs.read() else {
                return HashSet::new();
            };
            let Some(mv) = guard.views.get(name) else {
                continue;
            };
            for idx in to_check {
                let Some(ref k) = raw_keys[idx] else {
                    eligible.remove(&idx);
                    continue;
                };
                let in_ver = spans[idx].lww_version();
                let seen_ok = mv
                    .seen_store
                    .mem
                    .get(k)
                    .or_else(|| prefetched.get(k))
                    .is_some_and(|rec| !rec.is_deleted && rec.version == in_ver);
                if !seen_ok {
                    eligible.remove(&idx);
                }
            }
            if eligible.is_empty() {
                return eligible;
            }
        }
        eligible
    }

    /// Sub-millisecond pre-aggregated read of an MV by its MV name or `TO <target_table>` name.
    pub fn query_mv_rows(&self, mv_or_target_name: &str) -> Result<Vec<MvRow>> {
        self.query_mv_rows_scoped(mv_or_target_name, None, true)
    }

    /// Test helper: downgrade in-memory `SeenSpanRecord`s for `mv_name` to pre-upgrade format
    /// (`has_full_contribs = false` and `None` in every non-retractable aggregate slot) and
    /// checkpoint the downgraded SST to disk so restart/upgrade paths can be exercised end-to-end.
    #[cfg(test)]
    pub(crate) fn downgrade_seen_records_to_pre_upgrade(&self, mv_name: &str) -> Result<usize> {
        let count = {
            let mut guard = self
                .mvs
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let mv = guard
                .views
                .get_mut(mv_name)
                .ok_or_else(|| DbError::NotFound(format!("materialized view '{mv_name}' not found")))?;
            let non_retractable: Vec<bool> = mv
                .def
                .aggregates
                .iter()
                .map(|a| {
                    !matches!(
                        a.func,
                        MvAggregateFunc::Count | MvAggregateFunc::Sum | MvAggregateFunc::Avg
                    )
                })
                .collect();
            let mut n = 0usize;
            for rec in mv.seen_store.mem.values_mut() {
                rec.has_full_contribs = false;
                rec.cost_provenance = crate::model::span::CostProvenance::Legacy;
                rec.pricing_hash = None;
                for (slot, &is_nr) in rec.contribs.iter_mut().zip(non_retractable.iter()) {
                    if is_nr {
                        *slot = None;
                    }
                }
                n += 1;
            }
            n
        };
        self.checkpoint_one(mv_name, None)?;
        Ok(count)
    }

    /// Test helper: inspect whether `mv_name` currently has `has_retraction` set.
    #[cfg(test)]
    pub(crate) fn mv_has_retraction(&self, mv_name: &str) -> bool {
        self.mvs
            .read()
            .ok()
            .and_then(|g| g.views.get(mv_name).map(|v| v.has_retraction))
            .unwrap_or(false)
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
        let mv = self.readable_mv(&guard, mv_or_target_name, caller_tenant, is_admin)?;
        let mut rows = mv.query_rows();
        if !is_admin
            && let Some(ct) = caller_tenant
        {
            rows.retain(|row| group_visible_to_tenant(&mv.def, &row.group_keys, ct));
        }
        Ok(rows)
    }

    /// Number of rows [`Self::query_mv_rows_scoped`] returns, without building them.
    pub(crate) fn count_mv_rows_scoped(
        &self,
        mv_or_target_name: &str,
        caller_tenant: Option<&str>,
        is_admin: bool,
    ) -> Result<usize> {
        let guard = self
            .mvs
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mv = self.readable_mv(&guard, mv_or_target_name, caller_tenant, is_admin)?;
        Ok(match caller_tenant {
            Some(ct) if !is_admin => mv
                .groups
                .values()
                .filter(|entry| group_visible_to_tenant(&mv.def, &entry.group_keys, ct))
                .count(),
            _ => mv.groups.len(),
        })
    }

    /// The view behind `mv_or_target_name`, or the error a scoped read of it returns.
    fn readable_mv<'g>(
        &self,
        guard: &'g MvRegistry,
        mv_or_target_name: &str,
        caller_tenant: Option<&str>,
        is_admin: bool,
    ) -> Result<&'g LoadedMv> {
        let Some(mv_name) = find_mv_key(guard, mv_or_target_name) else {
            return Err(DbError::NotFound(format!(
                "materialized view or target table '{mv_or_target_name}' not found"
            )));
        };
        let mv = &guard.views[&mv_name];
        if mv.def.source_table == MvSourceTable::Spans {
            self.ensure_span_views_ready()?;
        }
        if !is_admin
            && let Some(ref mt) = mv.def.tenant_scope
            && !caller_tenant.is_some_and(|ct| ct.eq_ignore_ascii_case(mt))
        {
            return Err(DbError::PermissionDenied(format!(
                "cross-tenant read denied for materialized view '{mv_or_target_name}'"
            )));
        }
        if mv.refuses_reads() {
            return Err(DbError::InvalidArgument(format!(
                "materialized view '{}' has corrupted or incomplete state and cannot be queried directly; rebuild with CREATE OR REPLACE MATERIALIZED VIEW ... POPULATE",
                mv.def.name
            )));
        }
        if !crate::cluster::apply_level::legacy_mv_map_custom_row_access_active()
            && let Some(ref reason) = mv.unsupported_eval_reason
        {
            return Err(DbError::InvalidArgument(format!(
                "materialized view '{}' contains an unsupported expression that cannot be evaluated per row ({reason}); drop or rebuild it with CREATE OR REPLACE MATERIALIZED VIEW ... POPULATE",
                mv.def.name
            )));
        }
        Ok(mv)
    }

    /// Return the static unsupported-expression diagnostic for `mv_or_target_name`, if any
    /// (set for pre-upgrade views whose filter, group key, or aggregate expression cannot be
    /// evaluated per row).
    pub fn mv_unsupported_eval_reason(&self, mv_or_target_name: &str) -> Option<String> {
        let guard = self.mvs.read().ok()?;
        let mv_name = find_mv_key(&guard, mv_or_target_name)?;
        guard.views.get(&mv_name)?.unsupported_eval_reason.clone()
    }

    /// Combine multiple partial [`AggregateState`] values into one merged state.
    pub fn merge_states(&self, states: &[AggregateState]) -> Result<AggregateState> {
        merge_states(states)
    }

    /// Export all MV definitions and group states as JSON bytes (Multi-Raft snapshots).
    ///
    /// Each `spans` view also carries its span identity history (`seen_chunks`) from its
    /// immutable runs and memory, and each `scores` view its per-score LWW history in the
    /// same form, so an imported view can still retract a value counted before the
    /// transfer. Export and import memory grows with that history.
    pub fn export_state_bytes(&self) -> Result<Vec<u8>> {
        self.export_state_bytes_with_internal_floats(false)
    }

    /// [`Self::export_state_bytes`], choosing whether non-finite floats use tagged internal
    /// JSON encoding (`internal_floats == true`, used at Multi-Raft apply level >= 2 or once
    /// `non_finite_float_v1` activates) or canonical RFC-8259 JSON (`false`).
    pub fn export_state_bytes_with_internal_floats(
        &self,
        internal_floats: bool,
    ) -> Result<Vec<u8>> {
        let views = self.export_view_entries()?;
        let mut arr = Vec::with_capacity(views.len());
        for view in views {
            let mut obj = view.header;
            obj.insert("groups".into(), JsonValue::Array(view.groups));
            if let Some(chunks) = view.seen_chunks {
                obj.insert("seen_chunks".into(), JsonValue::Array(chunks));
            }
            arr.push(JsonValue::Object(obj));
        }
        let mut root = BTreeMap::new();
        root.insert("version".into(), JsonValue::Int(1));
        root.insert("views".into(), JsonValue::Array(arr));
        let encoded = if internal_floats {
            JsonValue::Object(root).to_tagged_internal_string()
        } else {
            JsonValue::Object(root).to_canonical_string()
        };
        Ok(encoded.into_bytes())
    }

    /// Export the state of [`Self::export_state_bytes`] as a definitions document followed by
    /// bounded parts, so a Multi-Raft snapshot never needs one chunk for the whole catalog.
    ///
    /// `emit` receives [`MvStateExportPart::Defs`] first, also when there are no views, then
    /// the parts of each view in view order: its group states, then its identity history. A
    /// part holds at most `target_part_bytes` of JSON unless one group or one identity chunk
    /// is larger, which then travels alone. [`MvStateImport`] followed by
    /// [`Self::finish_state_import`] installs exactly what [`Self::import_state_bytes`] would.
    pub fn export_state_parts<F>(&self, target_part_bytes: usize, emit: F) -> Result<()>
    where
        F: FnMut(MvStateExportPart) -> Result<()>,
    {
        self.export_state_parts_with_internal_floats(target_part_bytes, false, emit)
    }

    /// [`Self::export_state_parts`], optionally preserving IEEE-754 non-finite floats using
    /// tagged internal JSON encoding when `internal_floats` is `true`.
    pub fn export_state_parts_with_internal_floats<F>(
        &self,
        target_part_bytes: usize,
        internal_floats: bool,
        mut emit: F,
    ) -> Result<()>
    where
        F: FnMut(MvStateExportPart) -> Result<()>,
    {
        let views = self.export_view_entries()?;
        let mut headers = Vec::with_capacity(views.len());
        for view in &views {
            let mut obj = view.header.clone();
            obj.insert("groups".into(), JsonValue::Array(Vec::new()));
            if view.seen_chunks.is_some() {
                obj.insert("seen_chunks".into(), JsonValue::Array(Vec::new()));
            }
            headers.push(JsonValue::Object(obj));
        }
        let mut root = BTreeMap::new();
        root.insert("version".into(), JsonValue::Int(1));
        root.insert("views".into(), JsonValue::Array(headers));
        let defs_str = if internal_floats {
            JsonValue::Object(root).to_tagged_internal_string()
        } else {
            JsonValue::Object(root).to_canonical_string()
        };
        emit(MvStateExportPart::Defs(defs_str))?;
        for view in views {
            let owner = JsonValue::String(view.name).to_canonical_string();
            emit_json_array_parts_with_internal_floats(
                "mv",
                &owner,
                "groups",
                view.groups,
                target_part_bytes,
                internal_floats,
                |s| emit(MvStateExportPart::Part(s)),
            )?;
            if let Some(chunks) = view.seen_chunks {
                emit_json_array_parts_with_internal_floats(
                    "mv",
                    &owner,
                    "seen_chunks",
                    chunks,
                    target_part_bytes,
                    false,
                    |s| emit(MvStateExportPart::Part(s)),
                )?;
            }
        }
        Ok(())
    }

    /// Every view as the export writes it, sorted by name. The immutable identity runs stay
    /// pinned while they are read, and the registry is released before any run is read.
    fn export_view_entries(&self) -> Result<Vec<ExportedMvView>> {
        let kr = self.active_master_key_ring();
        // Pin the immutable runs for the whole export without holding the registry across
        // file reads. Same lock order as flush and backup.
        let _io = self.io_lock.lock().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let _scores = self.score_io.lock().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        self.ensure_span_views_ready()?;
        let mut entries = Vec::new();
        {
            let guard = self
                .mvs
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let mut names: Vec<&String> = guard.views.keys().collect();
            names.sort();
            for name in names {
                let mv = &guard.views[name];
                let mut header: BTreeMap<String, JsonValue> = BTreeMap::new();
                header.insert("def".into(), mv.def_to_catalog_json());
                header.insert("has_retraction".into(), JsonValue::Bool(mv.has_retraction));
                // The marks that entries go by, not the ones a state file shows to an earlier
                // release: with those, the receiver would refuse reads inside entries that this
                // replica answers.
                header.insert("coverage_valid".into(), JsonValue::Bool(mv.coverage_valid));
                if mv.state_corrupt {
                    header.insert("state_corrupt".into(), JsonValue::Bool(true));
                }
                if let Some(damage) = mv.file_damage {
                    header.insert("file_damage".into(), damage.to_json(mv));
                }
                let groups: Vec<JsonValue> = mv
                    .groups
                    .iter()
                    .map(|(k, e)| mv.group_to_persisted_json(k, e, false))
                    .collect();
                let has_history = matches!(
                    mv.def.source_table,
                    MvSourceTable::Spans | MvSourceTable::Scores
                );
                let store = has_history.then(|| SeenSpanStore {
                    mem: mv.seen_store.mem.clone(),
                    runs: mv.seen_store.runs.clone(),
                });
                entries.push((name.clone(), header, groups, store));
            }
        }
        let mut views = Vec::with_capacity(entries.len());
        for (name, header, groups, store) in entries {
            let seen_chunks = match store {
                Some(store) => Some(store.export_chunks(kr.as_ref())?),
                None => None,
            };
            views.push(ExportedMvView {
                name,
                header,
                groups,
                seen_chunks,
            });
        }
        Ok(views)
    }

    /// Hydrate MVs from bytes produced by [`Self::export_state_bytes`].
    ///
    /// A `spans` or `scores` view restores its identity history from `seen_chunks` as a new
    /// seen run. A bundle from an older exporter has none. A score view from such a bundle
    /// imports its groups as before, without per-score history. A span view with groups
    /// from such a bundle still imports, but refuses direct reads and ingest until
    /// `CREATE OR REPLACE MATERIALIZED VIEW ... POPULATE` rebuilds it, because a later
    /// update could not retract the value it replaces.
    pub fn import_state_bytes(&self, bytes: &[u8]) -> Result<()> {
        self.import_state_bytes_with_internal_floats(bytes, false)
    }

    /// [`Self::import_state_bytes`], optionally decoding tagged internal non-finite float
    /// encodings when `internal_floats` is `true`.
    pub fn import_state_bytes_with_internal_floats(
        &self,
        bytes: &[u8],
        internal_floats: bool,
    ) -> Result<()> {
        let text = std::str::from_utf8(bytes).map_err(|e| DbError::Corruption(e.to_string()))?;
        let parsed = if internal_floats {
            json::parse_tagged_internal(text)?
        } else {
            json::parse(text)?
        };
        let mut fresh = HashMap::new();
        if let Some(arr) = parsed.get("views").and_then(|x| x.as_array()) {
            for item in arr {
                let loaded = decode_exported_view(item)?;
                fresh.insert(loaded.def.name.clone(), loaded);
            }
        }
        self.install_imported_views(fresh, internal_floats)
    }

    /// Install the views that `import` rebuilt from [`Self::export_state_parts`], replacing
    /// every registered view exactly as [`Self::import_state_bytes`] does. An import with no
    /// views leaves the catalog empty.
    pub fn finish_state_import(&self, import: MvStateImport) -> Result<()> {
        let internal_floats = import.internal_floats;
        let mut fresh = import.views;
        for mv in fresh.values_mut() {
            mv.recompute_total_count_rows();
        }
        self.install_imported_views(fresh, internal_floats)
    }

    /// Write every imported checkpoint, then replace the registry with `fresh`.
    fn install_imported_views(
        &self,
        mut fresh: HashMap<String, LoadedMv>,
        internal_floats: bool,
    ) -> Result<()> {
        let _io = self.io_lock.lock().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let _scores = self.score_io.lock().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let kr = self.active_master_key_ring();
        let canonical_mode = !internal_floats;
        let old: HashMap<String, u64> = {
            let guard = self
                .mvs
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            guard
                .views
                .iter()
                .map(|(name, mv)| (name.clone(), mv.wal_seq.max(mv.seen_store.sst_seq())))
                .collect()
        };
        // Write every imported checkpoint, its seen run included, before replacing the
        // registry. Old runs stay on disk until no registered view references them.
        for (name, mv) in &mut fresh {
            // Never reuse a sequence referenced by an existing checkpoint.
            mv.wal_seq = old.get(name).copied().unwrap_or(0).saturating_add(1);
            mv.checkpoint_wal_seq = mv.wal_seq;
            mv.seen_store
                .spill(&self.states_dir, name, mv.wal_seq, kr.as_ref())?;
            self.write_mv_state_file_with_kr(
                name,
                &mv.encode_state_bin(canonical_mode),
                kr.as_ref(),
            )?;
            self.reset_wal(name)?;
        }
        self.persist_catalog_locked(&fresh)?;
        let mut guard = self
            .mvs
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        *guard = MvRegistry::from_views(fresh);
        self.dirty_wals.lock().map_err(|e| DbError::LockPoisoned(e.to_string()))?.clear();
        let has_any_span = guard
            .views
            .values()
            .any(|mv| mv.def.source_table == MvSourceTable::Spans);
        let span_cov = !has_any_span
            || guard
                .views
                .values()
                .any(|mv| mv.def.source_table == MvSourceTable::Spans && mv.coverage_valid);
        self.span_coverage_valid
            .store(span_cov, AtomicOrdering::Release);
        self.update_source_counts(&guard);
        // Best effort, as on open: keep exactly the runs the new checkpoints reference.
        for name in old.keys().filter(|name| !guard.views.contains_key(*name)) {
            let _ = cleanup_mv_seen_sst_files(&self.states_dir, name, &[]);
        }
        for (name, mv) in guard.views.iter() {
            let _ = cleanup_mv_seen_sst_files(&self.states_dir, name, &mv.seen_store.runs);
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
        let kr = self.active_master_key_ring();
        self.write_mv_state_file_with_kr(mv_name, plain_state_bin, kr.as_ref())
    }

    fn write_mv_state_file_with_kr(
        &self,
        mv_name: &str,
        plain_state_bin: &[u8],
        active_kr: Option<&KeyRing>,
    ) -> Result<()> {
        let disk_bytes = if let Some(kr) = active_kr {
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
        let kr = self.active_master_key_ring();
        self.append_mv_wal_delta_with_kr(mv_name, wal_seq, plain_payload, sync_wal, kr.as_ref())
    }

    fn append_mv_wal_delta_with_kr(
        &self,
        mv_name: &str,
        wal_seq: u64,
        plain_payload: &[u8],
        sync_wal: bool,
        active_kr: Option<&KeyRing>,
    ) -> Result<()> {
        let disk_payload = if let Some(kr) = active_kr {
            kr.encrypt(&mv_wal_aad(mv_name, wal_seq), plain_payload)?
        } else {
            plain_payload.to_vec()
        };
        if let Err(e) =
            append_mv_wal_frame_opts(&self.wal_path(mv_name), wal_seq, &disk_payload, sync_wal)
        {
            // The groups in memory may hold a change that no frame holds now. A later frame
            // must not hide that, so the next change writes a whole checkpoint.
            if let Ok(mut guard) = self.mvs.write()
                && let Some(mv) = guard.views.get_mut(mv_name)
            {
                mv.batches_since_checkpoint = CHECKPOINT_OWED;
                mv.wal_groups_since_checkpoint =
                    mv.wal_groups_since_checkpoint.max(mv.groups.len());
            }
            return Err(e);
        }
        if sync_wal {
            self.mark_wal_clean(mv_name)?;
        } else {
            self.dirty_wals.lock().map_err(|e| DbError::LockPoisoned(e.to_string()))?
                .insert(mv_name.to_owned());
        }
        Ok(())
    }

    fn persist_catalog_locked(&self, mvs: &HashMap<String, LoadedMv>) -> Result<()> {
        let mut sorted: Vec<&LoadedMv> = mvs.values().collect();
        sorted.sort_by(|a, b| a.def.name.cmp(&b.def.name));
        let mut root = BTreeMap::new();
        root.insert("version".into(), JsonValue::Int(1));
        root.insert(
            "views".into(),
            JsonValue::Array(sorted.into_iter().map(|m| m.def_to_catalog_json()).collect()),
        );
        self.catalog_log.checkpoint(
            &self.data_dir.join("mv_catalog.json"),
            root,
            MV_CATALOG_AAD,
            self.active_master_key_ring().as_ref(),
        )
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

/// What an operator has to do about [`MaterializedViewCatalog::damaged_views`].
pub fn damaged_views_message(names: &[String]) -> String {
    let rebuilds: Vec<String> = names
        .iter()
        .map(|name| format!("CREATE OR REPLACE MATERIALIZED VIEW {name} ... POPULATE"))
        .collect();
    format!(
        "{} materialized view(s) lost part of their state and refuse direct reads. Rebuild them before any return to an earlier release: {}",
        names.len(),
        rebuilds.join("; ")
    )
}

fn backfill_refused(mv_name: &str) -> DbError {
    DbError::InvalidArgument(format!(
        "materialized view '{mv_name}' has corrupted or incomplete state and cannot be backfilled in place; rebuild with CREATE OR REPLACE MATERIALIZED VIEW ... POPULATE"
    ))
}

enum MvLoadOutcome<T> {
    Loaded(T),
    FailClosed(DbError),
    LegacyCorrupt(DbError),
}

/// Whether non-admin tenant `ct` may see the group with these key values.
fn group_visible_to_tenant(
    def: &MaterializedViewDef,
    group_keys: &BTreeMap<String, JsonValue>,
    ct: &str,
) -> bool {
    for (k, val) in group_keys {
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
    def.tenant_scope
        .as_deref()
        .is_some_and(|mt| mt.eq_ignore_ascii_case(ct))
}

/// Part of a view log that [`replay_mv_wal_file`] found damaged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MvWalPart {
    /// The file header. No frame was applied.
    Header,
    /// A frame. Every frame before it was applied and none after it.
    Frame,
    /// The content of an intact frame, which may have been applied in part.
    Content,
    /// Zeros in place of a frame. Frames behind them were applied, so the cursor may stand
    /// past rows that are missing.
    Gap,
}

enum MvWalReplay {
    Complete,
    FailClosed(DbError),
    Damaged { err: DbError, part: MvWalPart },
}

fn find_mv_key(mvs: &MvRegistry, name_or_target: &str) -> Option<String> {
    if mvs.views.contains_key(name_or_target) {
        return Some(name_or_target.to_string());
    }
    mvs.by_target.get(name_or_target)?.first().cloned()
}

fn load_mv_catalog_defs(
    catalog_path: &Path,
    active_kr: Option<&KeyRing>,
    log: &super::catalog_log::CatalogLog,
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
    let parsed = match json::parse_tagged_internal(&text) {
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
        let entries = match log.replay(&parsed, arr, active_kr) {
            Ok(entries) => entries,
            Err(e) => return MvLoadOutcome::FailClosed(e),
        };
        for item in &entries {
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
        Err(e @ DbError::Storage(_)) => MvLoadOutcome::FailClosed(e),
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

/// Longest payload that a frame running past the end of the log may claim and still count as
/// a torn append. A frame that is complete may be longer.
const MAX_MV_WAL_FRAME_PAYLOAD_BYTES: usize = 256 * 1024 * 1024;

#[cfg(test)]
thread_local! {
    /// Make the next append write this many bytes of its frame and then fail.
    static FAIL_MV_WAL_APPEND_AFTER: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
}

/// Append one frame. After an error the file has its old length again, so that a later frame
/// never follows a partial one.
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

    // Windows cannot shorten a file through a handle that may only append.
    let mut f = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path)?;
    let old_len = f.seek(SeekFrom::End(0))?;
    #[cfg(test)]
    let cut = FAIL_MV_WAL_APPEND_AFTER.with(std::cell::Cell::take);
    #[cfg(not(test))]
    let cut: Option<usize> = None;
    let written = match cut {
        Some(n) => f
            .write_all(&frame[..n.min(frame.len())])
            .and_then(|()| Err(std::io::ErrorKind::StorageFull.into())),
        None => f.write_all(&frame),
    };
    if let Err(e) = written.and_then(|()| if sync_wal { f.sync_data() } else { Ok(()) }) {
        if let Err(cut_err) = f.set_len(old_len).and_then(|()| f.sync_data()) {
            eprintln!(
                "[trajectdb] WARN: could not remove a failed append from MV WAL '{}': {cut_err}",
                path.display()
            );
        }
        return Err(e.into());
    }
    Ok(())
}

/// Whether a complete frame with a sequence above `prev_seq` starts somewhere after the first
/// byte of `tail`. Then the bytes at its start are damage inside the log and not a torn append.
fn has_later_valid_mv_wal_frame(tail: &[u8], prev_seq: Option<u64>) -> bool {
    let word = |at: usize| u32::from_le_bytes(tail[at..at + 4].try_into().unwrap());
    // Checksums of candidates may overlap. The limit keeps the scan linear.
    let mut crc_budget = tail.len().saturating_mul(4);
    for off in 1..tail.len().saturating_sub(16) {
        let seq = u64::from_le_bytes(tail[off..off + 8].try_into().unwrap());
        let len = word(off + 8) as usize;
        let start = off + 16;
        if prev_seq.is_some_and(|prev| seq <= prev) || len == 0 || len > tail.len() - start {
            continue;
        }
        let payload = &tail[start..start + len];
        let plausible = payload.starts_with(b"{")
            || payload.starts_with(json::INTERNAL_STORAGE_PREFIX.as_bytes())
            || payload.starts_with(MV_WAL_DELTA_V2_MAGIC)
            || is_aead_envelope(payload);
        if !plausible {
            continue;
        }
        // Out of budget: take it for damage, which never drops a frame without a word.
        if len > crc_budget || crc32c(payload) == word(off + 12) {
            return true;
        }
        crc_budget -= len;
    }
    false
}

/// The log from `offset` up to `file_len`, the length it had when the replay started. A writer
/// may append while a read-only open reads.
fn read_mv_wal(f: &mut fs::File, offset: u64, file_len: u64) -> std::io::Result<Vec<u8>> {
    f.seek(SeekFrom::Start(offset))?;
    let mut bytes = Vec::new();
    f.take(file_len.saturating_sub(offset)).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Length of `bytes` without the zeros at its end.
fn used_len(bytes: &[u8]) -> usize {
    bytes.iter().rposition(|&b| b != 0).map_or(0, |last| last + 1)
}

/// What the bytes of a view log are, from an offset where a valid frame should start.
enum MvWalTail {
    /// An append that a crash cut short.
    Torn,
    Damaged(String),
}

/// Classify the log from `offset` on, where no valid frame starts. `payload_len` is the length
/// its frame header claims, or `None` when not even the header is complete.
fn classify_mv_wal_tail(
    f: &mut fs::File,
    offset: u64,
    file_len: u64,
    payload_len: Option<usize>,
    prev_seq: Option<u64>,
) -> std::io::Result<MvWalTail> {
    let Some(payload_len) = payload_len else {
        return Ok(MvWalTail::Torn);
    };
    let frame_end = offset + 16 + payload_len as u64;
    let tail = read_mv_wal(f, offset, file_len)?;
    let used = used_len(&tail) as u64;
    let cut_header = payload_len == 0 && used <= 16;
    let cut_payload = payload_len > 0 && frame_end <= file_len && offset + used < frame_end;
    if used == 0 || cut_header || cut_payload {
        // The file grew before the data reached the disk: from inside this frame on, there
        // are only zeros.
        return Ok(MvWalTail::Torn);
    }
    if payload_len > 0 && frame_end < file_len {
        return Ok(MvWalTail::Damaged("a wrong checksum before the end of the log".into()));
    }
    if payload_len == 0 || (frame_end > file_len && payload_len > MAX_MV_WAL_FRAME_PAYLOAD_BYTES) {
        return Ok(MvWalTail::Damaged(format!("an impossible payload length {payload_len}")));
    }
    if has_later_valid_mv_wal_frame(&tail, prev_seq) {
        return Ok(MvWalTail::Damaged("a valid frame follows".into()));
    }
    Ok(MvWalTail::Torn)
}

fn replay_mv_wal_file(
    path: &Path,
    checkpoint_wal_seq: u64,
    mv: &mut LoadedMv,
    active_kr: Option<&KeyRing>,
    read_only: bool,
) -> MvWalReplay {
    // With a master key any damage stops the open.
    let damaged = |err: DbError, part: MvWalPart| {
        if active_kr.is_some() {
            MvWalReplay::FailClosed(err)
        } else {
            MvWalReplay::Damaged { err, part }
        }
    };
    let mut f = match OpenOptions::new().read(true).write(!read_only).open(path) {
        Ok(f) => f,
        Err(e) => return MvWalReplay::FailClosed(DbError::Io(e)),
    };
    let file_len = match f.metadata() {
        Ok(m) => m.len(),
        Err(e) => return MvWalReplay::FailClosed(DbError::Io(e)),
    };
    if file_len < MV_WAL_HEADER_LEN as u64 {
        if active_kr.is_some() {
            return MvWalReplay::FailClosed(DbError::Corruption(format!(
                "MV WAL '{}' truncated header while KMS KeyRing is configured",
                path.display()
            )));
        }
        if read_only {
            return MvWalReplay::Complete;
        }
        return match init_mv_wal_file(path) {
            Ok(()) => MvWalReplay::Complete,
            Err(e) => damaged(e, MvWalPart::Header),
        };
    }
    let mut hdr = [0u8; MV_WAL_HEADER_LEN];
    if let Err(e) = f.read_exact(&mut hdr) {
        return MvWalReplay::FailClosed(DbError::Io(e));
    }
    if &hdr[0..4] != MV_WAL_MAGIC {
        let err = DbError::Corruption(format!("MV WAL '{}' invalid magic", path.display()));
        return damaged(err, MvWalPart::Header);
    }
    let ver = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    if ver > MV_WAL_VERSION {
        return MvWalReplay::FailClosed(DbError::Storage(format!(
            "MV WAL '{}' version {ver} was written by a newer TrajectDB", path.display()
        )));
    }
    if ver != MV_WAL_VERSION {
        let err = DbError::Corruption(format!("unsupported MV WAL version {ver}"));
        return damaged(err, MvWalPart::Header);
    }

    let mut valid_offset = MV_WAL_HEADER_LEN as u64;
    let mut last_seq: Option<u64> = None;
    // Zeros since the last frame, and the first zeros that stand for a missing frame.
    let mut zeros_at: Option<u64> = None;
    let mut gap_at: Option<u64> = None;
    let mut data_end: Option<u64> = None;
    while valid_offset < file_len {
        let mut fhdr = [0u8; 16];
        let header_complete = valid_offset + 16 <= file_len;
        if header_complete && let Err(e) = f.read_exact(&mut fhdr) {
            return MvWalReplay::FailClosed(DbError::Io(e));
        }
        let frame_seq = u64::from_le_bytes([
            fhdr[0], fhdr[1], fhdr[2], fhdr[3], fhdr[4], fhdr[5], fhdr[6], fhdr[7],
        ]);
        let payload_len = u32::from_le_bytes([fhdr[8], fhdr[9], fhdr[10], fhdr[11]]) as usize;
        let expected_crc = u32::from_le_bytes([fhdr[12], fhdr[13], fhdr[14], fhdr[15]]);
        let mut payload = None;
        if header_complete && valid_offset + 16 + payload_len as u64 <= file_len {
            let mut bytes = vec![0u8; payload_len];
            if let Err(e) = f.read_exact(&mut bytes) {
                return MvWalReplay::FailClosed(DbError::Io(e));
            }
            if crc32c(&bytes) != expected_crc {
                if active_kr.is_some() || is_aead_envelope(&bytes) {
                    return MvWalReplay::FailClosed(DbError::Corruption(format!(
                        "MV '{}' WAL frame {frame_seq} CRC32C mismatch (possible tamper)",
                        mv.def.name
                    )));
                }
            } else if payload_len > 0 || active_kr.is_some() {
                payload = Some(bytes);
            }
        }
        let Some(payload) = payload else {
            // An empty payload passes the checksum 0. Without a master key such a frame was
            // always taken as it is.
            let empty_frame = header_complete && payload_len == 0 && expected_crc == 0;
            if empty_frame
                && frame_seq >= checkpoint_wal_seq
                && mv.def.source_table == MvSourceTable::Spans
            {
                let err = DbError::Corruption(format!(
                    "MV '{}' WAL frame at offset {valid_offset} has no content",
                    mv.def.name
                ));
                return damaged(err, MvWalPart::Content);
            }
            if empty_frame && frame_seq < checkpoint_wal_seq {
                let end = match data_end {
                    Some(end) => end,
                    None => match read_mv_wal(&mut f, valid_offset, file_len) {
                        Ok(rest) => *data_end.insert(valid_offset + used_len(&rest) as u64),
                        Err(e) => return MvWalReplay::FailClosed(DbError::Io(e)),
                    },
                };
                if valid_offset < end {
                    // Its number is in the checkpoint, so it was skipped, and whatever
                    // follows was read.
                    zeros_at.get_or_insert(valid_offset);
                    valid_offset += 16;
                    if let Err(e) = f.seek(SeekFrom::Start(valid_offset)) {
                        return MvWalReplay::FailClosed(DbError::Io(e));
                    }
                    continue;
                }
            }
            let claimed = header_complete.then_some(payload_len);
            match classify_mv_wal_tail(&mut f, valid_offset, file_len, claimed, last_seq) {
                Ok(MvWalTail::Torn) => {}
                Ok(MvWalTail::Damaged(what)) => {
                    let err = DbError::Corruption(format!(
                        "MV '{}' WAL frame at offset {valid_offset} of {file_len} is damaged: {what}",
                        mv.def.name
                    ));
                    let part = if gap_at.is_some() { MvWalPart::Gap } else { MvWalPart::Frame };
                    return damaged(err, part);
                }
                Err(e) => return MvWalReplay::FailClosed(DbError::Io(e)),
            }
            if !read_only {
                eprintln!(
                    "[trajectdb] MV '{}' WAL: cut {} bytes of an unfinished append at offset {valid_offset}",
                    mv.def.name,
                    file_len - valid_offset
                );
                if let Err(e) = f.set_len(valid_offset).and_then(|()| f.sync_data()) {
                    return MvWalReplay::FailClosed(DbError::Io(e));
                }
            }
            break;
        };
        let is_env = is_aead_envelope(&payload);
        let plain = if is_env {
            let Some(kr) = active_kr else {
                return MvWalReplay::FailClosed(DbError::Corruption(format!(
                    "MV '{}' WAL frame {frame_seq} is AEAD-encrypted but no KMS KeyRing was provided",
                    mv.def.name
                )));
            };
            match kr.decrypt(&mv_wal_aad(&mv.def.name, frame_seq), &payload) {
                Ok(p) => p,
                Err(e) => return MvWalReplay::FailClosed(e),
            }
        } else if active_kr.is_some() {
            return MvWalReplay::FailClosed(DbError::Corruption(format!(
                "plaintext MV '{}' WAL frame {frame_seq} rejected while KMS KeyRing is configured",
                mv.def.name
            )));
        } else {
            payload
        };
        mv.upgrade_snapshot |= plain.starts_with(MV_WAL_DELTA_V2_MAGIC);
        if frame_seq >= checkpoint_wal_seq {
            if let Err(e) = mv.apply_wal_delta_payload(&plain) {
                return damaged(e, MvWalPart::Content);
            }
            if frame_seq >= mv.wal_seq {
                mv.wal_seq = frame_seq.saturating_add(1);
            }
            mv.batches_since_checkpoint += 1;
        }
        if let Some(offset) = zeros_at.take()
            && frame_seq
                > last_seq.map_or(0, |seq| seq.saturating_add(1)).max(checkpoint_wal_seq)
        {
            // A frame number is missing. Without a missing one, the zeros are the rest of an
            // unfinished append that an earlier release left in place.
            gap_at.get_or_insert(offset);
        }
        last_seq = Some(frame_seq);
        valid_offset += 16 + payload_len as u64;
        if let Err(e) = f.seek(SeekFrom::Start(valid_offset)) {
            return MvWalReplay::FailClosed(DbError::Io(e));
        }
    }
    if let Some(offset) = gap_at {
        let err = DbError::Corruption(format!(
            "MV '{}' WAL holds zeros in place of a frame at offset {offset} of {file_len}",
            mv.def.name
        ));
        return damaged(err, MvWalPart::Gap);
    }
    MvWalReplay::Complete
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
    fn get_value_exact(&self, field: &str) -> Option<JsonValue> {
        self.get_value(field)
    }
    fn get_attribute(&self, key: &str) -> Option<JsonValue> {
        self.get_value(key)
    }
    fn matches_mv_scope(&self, def: &MaterializedViewDef) -> bool;
    fn is_span_row(&self) -> bool {
        false
    }
    fn map_missing_default(&self, _col: &str) -> Option<JsonValue> {
        None
    }
    fn keeps_v1132_map_rules(&self) -> bool {
        false
    }
}

struct MvDefRowAccessor<'a> {
    inner: &'a dyn RowAccessor,
    def: &'a MaterializedViewDef,
}

impl RowAccessor for MvDefRowAccessor<'_> {
    fn matches_mv_scope(&self, def: &MaterializedViewDef) -> bool {
        self.inner.matches_mv_scope(def)
    }

    fn is_span_row(&self) -> bool {
        self.inner.is_span_row()
    }

    fn get_value(&self, field: &str) -> Option<JsonValue> {
        if !self.inner.is_span_row() && self.keeps_v1132_map_rules() {
            return self.inner.get_value_exact(field);
        }
        self.inner.get_value(field)
    }

    fn get_attribute(&self, key: &str) -> Option<JsonValue> {
        if !self.inner.is_span_row() && self.keeps_v1132_map_rules() {
            return self.inner.get_value_exact(key);
        }
        self.inner.get_attribute(key)
    }

    fn map_missing_default(&self, col: &str) -> Option<JsonValue> {
        let clean = col.trim().trim_matches('`');
        let low = clean.to_ascii_lowercase();
        let bare = low.rsplit('.').next().unwrap_or(&low);
        self.def
            .map_col_defaults
            .as_ref()
            .and_then(|defaults| defaults.get(&low).or_else(|| defaults.get(bare)))
            .cloned()
            .or_else(|| self.inner.map_missing_default(col))
    }

    fn keeps_v1132_map_rules(&self) -> bool {
        self.def.map_col_defaults.is_none()
    }
}

struct BoundRowAccessor<'a> {
    inner: &'a dyn RowAccessor,
    bindings: &'a [(&'a str, &'a str)],
}

impl RowAccessor for BoundRowAccessor<'_> {
    fn matches_mv_scope(&self, def: &MaterializedViewDef) -> bool {
        self.inner.matches_mv_scope(def)
    }

    fn is_span_row(&self) -> bool {
        self.inner.is_span_row()
    }

    fn get_value(&self, field: &str) -> Option<JsonValue> {
        let clean = field.trim().trim_matches('`');
        for &(alias, val) in self.bindings {
            if clean.eq_ignore_ascii_case(alias) {
                return Some(JsonValue::String(val.to_string()));
            }
        }
        self.inner.get_value(field)
    }

    fn get_attribute(&self, key: &str) -> Option<JsonValue> {
        self.inner.get_attribute(key)
    }

    fn map_missing_default(&self, col: &str) -> Option<JsonValue> {
        self.inner.map_missing_default(col)
    }
}

struct CostReadProbeRowAccessor<'a> {
    inner: &'a dyn RowAccessor,
    read_cost: std::cell::Cell<bool>,
}

impl<'a> CostReadProbeRowAccessor<'a> {
    fn new(inner: &'a dyn RowAccessor) -> Self {
        Self {
            inner,
            read_cost: std::cell::Cell::new(false),
        }
    }

    fn read_cost(&self) -> bool {
        self.read_cost.get()
    }
}

impl RowAccessor for CostReadProbeRowAccessor<'_> {
    fn matches_mv_scope(&self, def: &MaterializedViewDef) -> bool {
        self.inner.matches_mv_scope(def)
    }

    fn is_span_row(&self) -> bool {
        self.inner.is_span_row()
    }

    fn get_value(&self, field: &str) -> Option<JsonValue> {
        if matches!(field, "cost" | "cost_usd") {
            self.read_cost.set(true);
        }
        self.inner.get_value(field)
    }

    fn get_attribute(&self, key: &str) -> Option<JsonValue> {
        self.inner.get_attribute(key)
    }

    fn map_missing_default(&self, col: &str) -> Option<JsonValue> {
        self.inner.map_missing_default(col)
    }
}

struct SpanAccessor<'a>(&'a Span);

impl RowAccessor for SpanAccessor<'_> {
    fn matches_mv_scope(&self, def: &MaterializedViewDef) -> bool {
        def.span_matches_live_scope(self.0)
    }
    fn is_span_row(&self) -> bool {
        true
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
            "rationale" => Some(JsonValue::String(sc.display_rationale())),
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
        if crate::cluster::apply_level::legacy_mv_map_custom_row_access_active() {
            return self.0.get(field).cloned();
        }
        self.0.get(field).cloned().or_else(|| {
            self.0
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(field))
                .map(|(_, v)| v.clone())
        })
    }
    fn get_value_exact(&self, field: &str) -> Option<JsonValue> {
        if field == "1" {
            return Some(JsonValue::Int(1));
        }
        self.0.get(field).cloned()
    }
}

fn mv_filter_references_column(flt: &MvFilter, target: &str, ignored: &[&str]) -> bool {
    match flt {
        MvFilter::IsNotNull(field)
        | MvFilter::IsNotEmpty(field)
        | MvFilter::Equals { field, .. }
        | MvFilter::NotEquals { field, .. }
        | MvFilter::GreaterThan { field, .. }
        | MvFilter::GreaterOrEqual { field, .. }
        | MvFilter::LessThan { field, .. }
        | MvFilter::LessOrEqual { field, .. } => mv_expr_references_column(field, target, ignored),
        MvFilter::And(items) | MvFilter::Or(items) => items
            .iter()
            .any(|item| mv_filter_references_column(item, target, ignored)),
        MvFilter::Not(inner) => mv_filter_references_column(inner, target, ignored),
    }
}

fn mv_bare_column(raw: &str) -> &str {
    let clean = raw.trim().trim_matches('`');
    clean.rsplit('.').next().unwrap_or(clean).trim_matches('`')
}

/// Return `true` if MV expression `expr` reads source column `target` (exact case),
/// mirroring [`eval_mv_expr_depth`] and [`eval_mv_condition`] so SQL keywords/operators
/// (`AND`, `OR`, `NOT`, `IS`, `INTERVAL N UNIT`) never shadow real columns of the same name
/// and never false-positive when used purely as SQL syntax.
fn mv_expr_references_column(expr: &str, target: &str, ignored: &[&str]) -> bool {
    mv_expr_references_column_depth(expr, target, ignored, 0)
}

fn mv_expr_references_column_depth(
    raw: &str,
    target: &str,
    ignored: &[&str],
    depth: usize,
) -> bool {
    if depth > 16 {
        return false;
    }
    let s = strip_outer_parens(raw.trim());
    if s.is_empty() {
        return false;
    }

    // String literal
    if s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2 {
        return false;
    }
    // Single backtick-quoted identifier (e.g. `` `or` `` or `` `a+b` ``; compound
    // expressions like `` `or` + `not` `` contain inner backticks and fall through to
    // arithmetic splitting).
    let is_backticked =
        s.starts_with('`') && s.ends_with('`') && s.len() >= 2 && !s[1..s.len() - 1].contains('`');
    if !is_backticked {
        // Null / bool / numeric literals (matching `eval_mv_expr_depth`)
        if s.eq_ignore_ascii_case("null")
            || s.eq_ignore_ascii_case("true")
            || s.eq_ignore_ascii_case("false")
        {
            return false;
        }
        if s.parse::<i64>().is_ok() || s.parse::<f64>().is_ok_and(f64::is_finite) {
            return false;
        }
    }

    // Function call `func(arg1, arg2, ...)`
    if let Some((func_name, inner)) = split_func_call(s) {
        let args = split_expr_args(inner);
        let lower = func_name.to_ascii_lowercase();
        return match lower.as_str() {
            "if" if args.len() == 3 => {
                mv_condition_references_column(args[0], target, ignored, depth + 1)
                    || mv_expr_references_column_depth(args[1], target, ignored, depth + 1)
                    || mv_expr_references_column_depth(args[2], target, ignored, depth + 1)
            }
            "tostartofinterval" if args.len() == 2 => {
                // `args[1]` is `INTERVAL N UNIT`, never a column reference.
                mv_expr_references_column_depth(args[0], target, ignored, depth + 1)
            }
            "arrayelement" if args.len() == 2 => {
                let bare = mv_bare_column(strip_outer_parens(args[0].trim()));
                (!bare.is_empty() && !ignored.contains(&bare) && bare == target)
                    || mv_expr_references_column_depth(args[1], target, ignored, depth + 1)
            }
            _ => args
                .iter()
                .any(|a| mv_expr_references_column_depth(a, target, ignored, depth + 1)),
        };
    }

    // Bracket subscript `col['key']` (active from apply level 3 so level 1/2 `RENAME COLUMN`
    // retains pre-upgrade behaviour).
    if !crate::cluster::apply_level::legacy_mv_map_custom_row_access_active()
        && let Some((col_part, key_part)) = split_mv_bracket_subscript(s)
    {
        let bare = mv_bare_column(strip_outer_parens(col_part));
        return (!bare.is_empty() && !ignored.contains(&bare) && bare == target)
            || mv_expr_references_column_depth(key_part, target, ignored, depth + 1);
    }

    // Exact bare / table-qualified column match before arithmetic splitting (handles
    // backticked or hyphenated column names directly).
    if is_backticked || (!s.contains(' ') && !s.contains('(')) {
        let bare = mv_bare_column(s);
        if !bare.is_empty() && !ignored.contains(&bare) && bare == target {
            return true;
        }
    }

    // Binary arithmetic (+, -, *, /) outside quotes & parens
    if !is_backticked
        && let Some((lhs, _op, rhs)) = split_top_level_arith(s)
    {
        return mv_expr_references_column_depth(lhs, target, ignored, depth + 1)
            || mv_expr_references_column_depth(rhs, target, ignored, depth + 1);
    }

    // Fallback: direct column lookup (matching `eval_mv_expr_depth`)
    let bare = mv_bare_column(s);
    !bare.is_empty() && !ignored.contains(&bare) && bare == target
}

fn mv_condition_references_column(
    raw: &str,
    target: &str,
    ignored: &[&str],
    depth: usize,
) -> bool {
    if depth > 16 {
        return false;
    }
    let s = strip_outer_parens(raw.trim());
    let upper = s.to_ascii_uppercase();
    if let Some(pos) = upper.rfind(" IS NOT NULL") {
        return mv_expr_references_column_depth(&s[..pos], target, ignored, depth + 1);
    }
    if let Some(pos) = upper.rfind(" IS NULL") {
        return mv_expr_references_column_depth(&s[..pos], target, ignored, depth + 1);
    }
    for op in [">=", "<=", "!=", "<>", "=", ">", "<"] {
        if let Some((lhs, rhs)) = split_top_level_op(s, op) {
            return mv_expr_references_column_depth(lhs, target, ignored, depth + 1)
                || mv_expr_references_column_depth(rhs, target, ignored, depth + 1);
        }
    }
    mv_expr_references_column_depth(s, target, ignored, depth + 1)
}

/// Outcome of evaluating a per-row materialized view expression.
/// Distinguishes an absent/missing column or attribute (`Missing`) from an expression the
/// per-row MV evaluator cannot compute (`Unsupported`), so callers never conflate unsupported
/// SQL syntax or functions with `NULL`.
#[derive(Debug, Clone, PartialEq)]
pub enum MvEvalOutcome {
    Value(JsonValue),
    Missing,
    Unsupported(String),
}

impl MvEvalOutcome {
    #[inline]
    pub fn into_option(self) -> Option<JsonValue> {
        match self {
            MvEvalOutcome::Value(v) => Some(v),
            MvEvalOutcome::Missing | MvEvalOutcome::Unsupported(_) => None,
        }
    }
}

/// Evaluate a nested ClickHouse MV expression against a [`Span`] (P0 #13).
pub fn eval_mv_expr_on_span(expr: &str, span: &Span) -> Option<JsonValue> {
    eval_mv_expr(expr, &SpanAccessor(span))
}

/// Evaluate a nested ClickHouse MV expression against a [`Span`], distinguishing missing values
/// from expressions the per-row evaluator does not support.
pub fn eval_mv_expr_outcome_on_span(expr: &str, span: &Span) -> MvEvalOutcome {
    eval_mv_expr_outcome_depth(expr, &SpanAccessor(span), 0)
}

/// Evaluate a nested ClickHouse MV expression against a [`CustomRow`] (P0 #13).
pub fn eval_mv_expr_on_row(expr: &str, row: &CustomRow) -> Option<JsonValue> {
    eval_mv_expr(expr, &CustomRowAccessor(row))
}

/// Evaluate a nested ClickHouse MV expression against a [`CustomRow`], distinguishing missing
/// values from expressions the per-row evaluator does not support.
pub fn eval_mv_expr_outcome_on_row(expr: &str, row: &CustomRow) -> MvEvalOutcome {
    eval_mv_expr_outcome_depth(expr, &CustomRowAccessor(row), 0)
}

/// Recursive evaluator for ClickHouse MV expressions (`toInt64(...)`,
/// `toFloat64(...)`, `toUInt64(...)`, `toString(...)`, `coalesce(...)`,
/// `ifNull(...)`, `if(cond, a, b)`, `toStartOfMinute`/`Hour`/`Day`,
/// `toStartOfInterval(ts, INTERVAL N UNIT)`, literals, and `+`/`-`/`*`/`/`).
fn eval_mv_expr(expr: &str, row: &dyn RowAccessor) -> Option<JsonValue> {
    eval_mv_expr_outcome_depth(expr, row, 0).into_option()
}

fn eval_mv_expr_outcome_depth(raw: &str, row: &dyn RowAccessor, depth: usize) -> MvEvalOutcome {
    if depth > 16 {
        return MvEvalOutcome::Unsupported("MV expression exceeds maximum nesting depth".into());
    }
    let s = strip_outer_parens(raw.trim());
    if s.is_empty() {
        return MvEvalOutcome::Missing;
    }

    // String literal
    if s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2 {
        return MvEvalOutcome::Value(JsonValue::String(s[1..s.len() - 1].replace("''", "'")));
    }
    // Null / bool / numeric literals
    if s.eq_ignore_ascii_case("null") {
        return MvEvalOutcome::Value(JsonValue::Null);
    }
    if s.eq_ignore_ascii_case("true") {
        return MvEvalOutcome::Value(JsonValue::Bool(true));
    }
    if s.eq_ignore_ascii_case("false") {
        return MvEvalOutcome::Value(JsonValue::Bool(false));
    }
    if let Ok(i) = s.parse::<i64>() {
        return MvEvalOutcome::Value(JsonValue::Int(i));
    }
    if let Ok(f) = s.parse::<f64>()
        && f.is_finite()
    {
        return MvEvalOutcome::Value(JsonValue::Float(f));
    }

    // Function call `func(arg1, arg2, ...)`
    if let Some((func_name, inner)) = split_func_call(s) {
        let args = split_expr_args(inner);
        let lower = func_name.to_ascii_lowercase();
        match lower.as_str() {
            "toint64" | "toint32" | "toint16" | "toint8" | "toint64orzero" => {
                let Some(arg0) = args.first() else {
                    return MvEvalOutcome::Unsupported(format!(
                        "function '{func_name}' requires an argument"
                    ));
                };
                let v = match eval_mv_expr_outcome_depth(arg0, row, depth + 1) {
                    MvEvalOutcome::Value(v) => v,
                    other => return other,
                };
                return match v
                    .as_i64()
                    .or_else(|| v.as_f64().map(|f| f as i64))
                    .or_else(|| v.as_bool().map(|b| if b { 1 } else { 0 }))
                {
                    Some(i) => MvEvalOutcome::Value(JsonValue::Int(i)),
                    None => MvEvalOutcome::Missing,
                };
            }
            "touint64" | "touint32" | "touint16" | "touint8" | "touint64orzero" => {
                let Some(arg0) = args.first() else {
                    return MvEvalOutcome::Unsupported(format!(
                        "function '{func_name}' requires an argument"
                    ));
                };
                let v = match eval_mv_expr_outcome_depth(arg0, row, depth + 1) {
                    MvEvalOutcome::Value(v) => v,
                    other => return other,
                };
                return match v
                    .as_u64()
                    .or_else(|| v.as_i64().map(|i| i.max(0) as u64))
                    .or_else(|| v.as_f64().map(|f| f.max(0.0) as u64))
                    .or_else(|| v.as_bool().map(|b| if b { 1 } else { 0 }))
                {
                    Some(u) => MvEvalOutcome::Value(JsonValue::Int(u as i64)),
                    None => MvEvalOutcome::Missing,
                };
            }
            "tofloat64" | "tofloat32" | "tofloat64orzero" => {
                let Some(arg0) = args.first() else {
                    return MvEvalOutcome::Unsupported(format!(
                        "function '{func_name}' requires an argument"
                    ));
                };
                let v = match eval_mv_expr_outcome_depth(arg0, row, depth + 1) {
                    MvEvalOutcome::Value(v) => v,
                    other => return other,
                };
                return match v
                    .as_f64()
                    .or_else(|| v.as_bool().map(|b| if b { 1.0 } else { 0.0 }))
                {
                    Some(f) => MvEvalOutcome::Value(JsonValue::Float(f)),
                    None => MvEvalOutcome::Missing,
                };
            }
            "tostring" => {
                let Some(arg0) = args.first() else {
                    return MvEvalOutcome::Unsupported(format!(
                        "function '{func_name}' requires an argument"
                    ));
                };
                let v = match eval_mv_expr_outcome_depth(arg0, row, depth + 1) {
                    MvEvalOutcome::Value(v) => v,
                    other => return other,
                };
                return MvEvalOutcome::Value(match v {
                    JsonValue::String(st) => JsonValue::String(st),
                    JsonValue::Null => JsonValue::String(String::new()),
                    other => JsonValue::String(other.to_canonical_string()),
                });
            }
            "coalesce" | "ifnull" => {
                let legacy_mv =
                    crate::cluster::apply_level::legacy_mv_map_custom_row_access_active();
                for a in &args {
                    match eval_mv_expr_outcome_depth(a, row, depth + 1) {
                        MvEvalOutcome::Value(v) if !matches!(v, JsonValue::Null) => {
                            return MvEvalOutcome::Value(v);
                        }
                        MvEvalOutcome::Value(_) | MvEvalOutcome::Missing => {}
                        MvEvalOutcome::Unsupported(_) if legacy_mv => {}
                        u @ MvEvalOutcome::Unsupported(_) => return u,
                    }
                }
                return MvEvalOutcome::Value(JsonValue::Null);
            }
            "if" if args.len() == 3 => {
                let legacy_mv =
                    crate::cluster::apply_level::legacy_mv_map_custom_row_access_active();
                let cond = match eval_mv_condition_outcome(args[0], row, depth + 1) {
                    Ok(b) => b,
                    Err(_) if legacy_mv => false,
                    Err(msg) => return MvEvalOutcome::Unsupported(msg),
                };
                return if cond {
                    eval_mv_expr_outcome_depth(args[1], row, depth + 1)
                } else {
                    eval_mv_expr_outcome_depth(args[2], row, depth + 1)
                };
            }
            "tostartofminute" => {
                let Some(arg0) = args.first() else {
                    return MvEvalOutcome::Unsupported(format!(
                        "function '{func_name}' requires an argument"
                    ));
                };
                let v = match eval_mv_expr_outcome_depth(arg0, row, depth + 1) {
                    MvEvalOutcome::Value(v) => v,
                    other => return other,
                };
                return match normalize_timestamp_ns(&v) {
                    Some(ns) => MvEvalOutcome::Value(JsonValue::Int(
                        TimeBucketGranularity::Minute.floor_ns(ns) as i64,
                    )),
                    None => MvEvalOutcome::Missing,
                };
            }
            "tostartofhour" => {
                let Some(arg0) = args.first() else {
                    return MvEvalOutcome::Unsupported(format!(
                        "function '{func_name}' requires an argument"
                    ));
                };
                let v = match eval_mv_expr_outcome_depth(arg0, row, depth + 1) {
                    MvEvalOutcome::Value(v) => v,
                    other => return other,
                };
                return match normalize_timestamp_ns(&v) {
                    Some(ns) => MvEvalOutcome::Value(JsonValue::Int(
                        TimeBucketGranularity::Hour.floor_ns(ns) as i64,
                    )),
                    None => MvEvalOutcome::Missing,
                };
            }
            "tostartofday" => {
                let Some(arg0) = args.first() else {
                    return MvEvalOutcome::Unsupported(format!(
                        "function '{func_name}' requires an argument"
                    ));
                };
                let v = match eval_mv_expr_outcome_depth(arg0, row, depth + 1) {
                    MvEvalOutcome::Value(v) => v,
                    other => return other,
                };
                return match normalize_timestamp_ns(&v) {
                    Some(ns) => MvEvalOutcome::Value(JsonValue::Int(
                        TimeBucketGranularity::Day.floor_ns(ns) as i64,
                    )),
                    None => MvEvalOutcome::Missing,
                };
            }
            "tostartofinterval" if args.len() == 2 => {
                let Some(gran) = parse_interval_granularity(args[1]) else {
                    return MvEvalOutcome::Unsupported(format!(
                        "unsupported interval '{}' in toStartOfInterval",
                        args[1]
                    ));
                };
                let v = match eval_mv_expr_outcome_depth(args[0], row, depth + 1) {
                    MvEvalOutcome::Value(v) => v,
                    other => return other,
                };
                return match normalize_timestamp_ns(&v) {
                    Some(ns) => MvEvalOutcome::Value(JsonValue::Int(gran.floor_ns(ns) as i64)),
                    None => MvEvalOutcome::Missing,
                };
            }
            "empty" => {
                let Some(arg0) = args.first() else {
                    return MvEvalOutcome::Unsupported(format!(
                        "function '{func_name}' requires an argument"
                    ));
                };
                let legacy_mv =
                    crate::cluster::apply_level::legacy_mv_map_custom_row_access_active();
                let is_empty = match eval_mv_expr_outcome_depth(arg0, row, depth + 1) {
                    MvEvalOutcome::Unsupported(_) if legacy_mv => true,
                    MvEvalOutcome::Unsupported(msg) => return MvEvalOutcome::Unsupported(msg),
                    MvEvalOutcome::Missing | MvEvalOutcome::Value(JsonValue::Null) => true,
                    MvEvalOutcome::Value(JsonValue::String(st)) => st.is_empty(),
                    MvEvalOutcome::Value(JsonValue::Array(a)) => a.is_empty(),
                    MvEvalOutcome::Value(JsonValue::Object(m)) => {
                        m.is_empty() && !crate::query::executor::log_entry_keeps_earlier_sql()
                    }
                    MvEvalOutcome::Value(_) => false,
                };
                return MvEvalOutcome::Value(JsonValue::Int(if is_empty { 1 } else { 0 }));
            }
            "notempty" => {
                let Some(arg0) = args.first() else {
                    return MvEvalOutcome::Unsupported(format!(
                        "function '{func_name}' requires an argument"
                    ));
                };
                let legacy_mv =
                    crate::cluster::apply_level::legacy_mv_map_custom_row_access_active();
                let is_non_empty = match eval_mv_expr_outcome_depth(arg0, row, depth + 1) {
                    MvEvalOutcome::Unsupported(_) if legacy_mv => false,
                    MvEvalOutcome::Unsupported(msg) => return MvEvalOutcome::Unsupported(msg),
                    MvEvalOutcome::Missing | MvEvalOutcome::Value(JsonValue::Null) => false,
                    MvEvalOutcome::Value(JsonValue::String(st)) => !st.is_empty(),
                    MvEvalOutcome::Value(JsonValue::Array(a)) => !a.is_empty(),
                    MvEvalOutcome::Value(JsonValue::Object(m)) => {
                        !m.is_empty() || crate::query::executor::log_entry_keeps_earlier_sql()
                    }
                    MvEvalOutcome::Value(_) => true,
                };
                return MvEvalOutcome::Value(JsonValue::Int(if is_non_empty { 1 } else { 0 }));
            }
            "arrayelement" if args.len() == 2 => {
                let key_val = match eval_mv_expr_outcome_depth(args[1], row, depth + 1) {
                    MvEvalOutcome::Value(v) => v,
                    other => return other,
                };
                let key_str = match &key_val {
                    JsonValue::String(s) => s.as_str(),
                    JsonValue::Null => return MvEvalOutcome::Value(JsonValue::Null),
                    _ => {
                        return MvEvalOutcome::Unsupported(
                            "arrayElement key must be a string in MV expressions".into(),
                        );
                    }
                };
                let col = strip_outer_parens(args[0].trim()).trim_matches('`');
                if crate::cluster::apply_level::legacy_mv_map_custom_row_access_active()
                    || (!row.is_span_row() && row.keeps_v1132_map_rules())
                {
                    let bare = col.rsplit('.').next().unwrap_or(col);
                    if matches!(
                        bare.to_ascii_lowercase().as_str(),
                        "attributes"
                            | "attrs_string"
                            | "attrs_num"
                            | "attrs_bool"
                            | "metadata"
                            | "resource_attrs"
                            | "attr"
                    ) {
                        return MvEvalOutcome::Value(
                            row.get_attribute(key_str)
                                .unwrap_or_else(|| JsonValue::String(String::new())),
                        );
                    }
                    if let Some(JsonValue::Object(map)) = row.get_value(col) {
                        return MvEvalOutcome::Value(
                            map.get(key_str).cloned().unwrap_or(JsonValue::Null),
                        );
                    }
                    return MvEvalOutcome::Value(
                        row.get_attribute(key_str).unwrap_or(JsonValue::Null),
                    );
                }
                let bare = col.rsplit('.').next().unwrap_or(col).trim_matches('`');
                if row.is_span_row() {
                    if matches!(
                        bare.to_ascii_lowercase().as_str(),
                        "attributes"
                            | "attrs_string"
                            | "attrs_num"
                            | "attrs_bool"
                            | "metadata"
                            | "resource_attrs"
                            | "attr"
                    ) {
                        return MvEvalOutcome::Value(
                            row.get_attribute(key_str)
                                .unwrap_or_else(|| JsonValue::String(String::new())),
                        );
                    }
                    if let Some(JsonValue::Object(map)) = row
                        .get_value(col)
                        .or_else(|| (bare != col).then(|| row.get_value(bare)).flatten())
                    {
                        return MvEvalOutcome::Value(
                            map.get(key_str).cloned().unwrap_or(JsonValue::Null),
                        );
                    }
                    return MvEvalOutcome::Value(
                        row.get_attribute(key_str).unwrap_or(JsonValue::Null),
                    );
                }
                if let Some(JsonValue::Object(map)) = row
                    .get_value(col)
                    .or_else(|| (bare != col).then(|| row.get_value(bare)).flatten())
                {
                    return match map.get(key_str) {
                        Some(v) => MvEvalOutcome::Value(v.clone()),
                        None => match row
                            .map_missing_default(col)
                            .or_else(|| row.map_missing_default(bare))
                        {
                            Some(def) if !matches!(def, JsonValue::Null) => {
                                MvEvalOutcome::Value(def)
                            }
                            _ => MvEvalOutcome::Missing,
                        },
                    };
                }
                if let Some(JsonValue::Null) = row
                    .get_value(col)
                    .or_else(|| (bare != col).then(|| row.get_value(bare)).flatten())
                {
                    return MvEvalOutcome::Missing;
                }
                return match row
                    .map_missing_default(col)
                    .or_else(|| row.map_missing_default(bare))
                {
                    Some(def) if !matches!(def, JsonValue::Null) => MvEvalOutcome::Value(def),
                    _ => MvEvalOutcome::Missing,
                };
            }
            _ => {
                return MvEvalOutcome::Unsupported(format!(
                    "unsupported function '{func_name}' in MV expression"
                ));
            }
        }
    }

    // Bracket map/attribute subscript `col['key']` (e.g. `attributes['region']`, `metadata['k']`).
    if !crate::cluster::apply_level::legacy_mv_map_custom_row_access_active()
        && let Some((col_part, key_part)) = split_mv_bracket_subscript(s)
    {
        let key_val = match eval_mv_expr_outcome_depth(key_part, row, depth + 1) {
            MvEvalOutcome::Value(v) => v,
            other => return other,
        };
        let key_str = match &key_val {
            JsonValue::String(ks) => ks.as_str(),
            JsonValue::Null => return MvEvalOutcome::Missing,
            _ => {
                return MvEvalOutcome::Unsupported(
                    "map subscript key must be a string in MV expressions".into(),
                );
            }
        };
        let col = strip_outer_parens(col_part.trim()).trim_matches('`');
        let bare = col.rsplit('.').next().unwrap_or(col).trim_matches('`');
        if row.is_span_row() {
            if matches!(
                bare.to_ascii_lowercase().as_str(),
                "attributes"
                    | "attrs_string"
                    | "attrs_number"
                    | "attrs_num"
                    | "attrs_bool"
                    | "attributes_extra"
                    | "metadata"
                    | "resource_attrs"
                    | "attr"
            ) {
                return match row.get_attribute(key_str) {
                    Some(v) => MvEvalOutcome::Value(v),
                    None => MvEvalOutcome::Missing,
                };
            }
            if let Some(JsonValue::Object(map)) = row
                .get_value(col)
                .or_else(|| (bare != col).then(|| row.get_value(bare)).flatten())
            {
                return match map.get(key_str) {
                    Some(v) => MvEvalOutcome::Value(v.clone()),
                    None => MvEvalOutcome::Missing,
                };
            }
            return match row.get_attribute(key_str) {
                Some(v) => MvEvalOutcome::Value(v),
                None => MvEvalOutcome::Missing,
            };
        }
        let cell = row
            .get_value(col)
            .or_else(|| (bare != col).then(|| row.get_value(bare)).flatten());
        return match cell {
            Some(JsonValue::Object(map)) => match map.get(key_str) {
                Some(v) => MvEvalOutcome::Value(v.clone()),
                None => match row
                    .map_missing_default(col)
                    .or_else(|| row.map_missing_default(bare))
                {
                    Some(def) if !matches!(def, JsonValue::Null) => MvEvalOutcome::Value(def),
                    _ => MvEvalOutcome::Missing,
                },
            },
            Some(JsonValue::Null) => MvEvalOutcome::Missing,
            None => match row
                .map_missing_default(col)
                .or_else(|| row.map_missing_default(bare))
            {
                Some(def) if !matches!(def, JsonValue::Null) => MvEvalOutcome::Value(def),
                _ => MvEvalOutcome::Missing,
            },
            Some(_) => MvEvalOutcome::Missing,
        };
    }

    // Binary arithmetic (+, -, *, /) outside quotes & parens
    if let Some((lhs, op, rhs)) = split_top_level_arith(s) {
        let lv = match eval_mv_expr_outcome_depth(lhs, row, depth + 1) {
            MvEvalOutcome::Value(v) => match v.as_f64() {
                Some(n) => n,
                None => return MvEvalOutcome::Missing,
            },
            other => return other,
        };
        let rv = match eval_mv_expr_outcome_depth(rhs, row, depth + 1) {
            MvEvalOutcome::Value(v) => match v.as_f64() {
                Some(n) => n,
                None => return MvEvalOutcome::Missing,
            },
            other => return other,
        };
        let res = match op {
            '+' => lv + rv,
            '-' => lv - rv,
            '*' => lv * rv,
            '/' => {
                if rv.abs() <= f64::EPSILON {
                    return MvEvalOutcome::Value(JsonValue::Null);
                }
                lv / rv
            }
            _ => {
                return MvEvalOutcome::Unsupported(format!(
                    "unsupported arithmetic operator '{op}' in MV expression"
                ));
            }
        };
        if res.is_finite() {
            return MvEvalOutcome::Value(JsonValue::Float(res));
        }
        return MvEvalOutcome::Value(JsonValue::Null);
    }

    // Fallback: direct column / attribute lookup (strip optional backticks).
    // Probe `row.get_value(col)` first so legitimate span attributes or backtick-quoted
    // custom-table columns whose names contain spaces or brackets (e.g. `gen_ai.prompt[0]`)
    // continue to resolve cleanly; otherwise classify unquoted expression syntax as `Unsupported`
    // rather than silently treating it as `Missing`.
    let is_backticked =
        s.starts_with('`') && s.ends_with('`') && s.len() >= 2 && !s[1..s.len() - 1].contains('`');
    let col = s.trim_matches('`');
    if let Some(v) = row.get_value(col) {
        return MvEvalOutcome::Value(v);
    }
    if !is_backticked
        && (col.chars().any(char::is_whitespace)
            || col.contains('[')
            || col.contains(']')
            || col.contains('\'')
            || col.contains('(')
            || col.contains(')')
            || col.contains('%')
            || col.contains("||"))
    {
        return MvEvalOutcome::Unsupported(format!("unsupported MV expression '{s}'"));
    }
    MvEvalOutcome::Missing
}

fn validate_mv_filter_static(flt: &MvFilter) -> Option<String> {
    match flt {
        MvFilter::IsNotNull(f)
        | MvFilter::IsNotEmpty(f)
        | MvFilter::Equals { field: f, .. }
        | MvFilter::NotEquals { field: f, .. }
        | MvFilter::GreaterThan { field: f, .. }
        | MvFilter::GreaterOrEqual { field: f, .. }
        | MvFilter::LessThan { field: f, .. }
        | MvFilter::LessOrEqual { field: f, .. } => validate_mv_operand_static(f),
        MvFilter::And(items) | MvFilter::Or(items) => {
            items.iter().find_map(validate_mv_filter_static)
        }
        MvFilter::Not(inner) => validate_mv_filter_static(inner),
    }
}

fn validate_mv_condition_str_static(raw: &str, depth: usize) -> Option<String> {
    if depth > 16 {
        return Some("MV condition exceeds maximum nesting depth".into());
    }
    let s = strip_outer_parens(raw.trim());
    let upper = s.to_ascii_uppercase();
    if let Some(pos) = upper.rfind(" IS NOT NULL") {
        return validate_mv_expr_str_static(&s[..pos], depth + 1);
    }
    if let Some(pos) = upper.rfind(" IS NULL") {
        return validate_mv_expr_str_static(&s[..pos], depth + 1);
    }
    for op in [">=", "<=", "!=", "<>", "=", ">", "<"] {
        if let Some((lhs, rhs)) = split_top_level_op(s, op) {
            return validate_mv_expr_str_static(lhs, depth + 1)
                .or_else(|| validate_mv_expr_str_static(rhs, depth + 1));
        }
    }
    validate_mv_expr_str_static(s, depth + 1)
}

/// Returns `true` when `raw` matches a stored SQL expression form emitted without outer
/// parentheses that would otherwise pass [`mv_expr_is_column_lookup`]. Keywords are matched in
/// uppercase only, as stored.
fn is_stored_unsupported_mv_operand_form(raw: &str) -> bool {
    if raw.starts_with("-(") && raw.ends_with(')') {
        return true;
    }
    if raw
        .strip_prefix("NOT ")
        .is_some_and(|rest| !rest.trim().is_empty())
    {
        return true;
    }
    if raw
        .strip_suffix(" IS NULL")
        .is_some_and(|lhs| !lhs.trim().is_empty())
        || raw
            .strip_suffix(" IS NOT NULL")
            .is_some_and(|lhs| !lhs.trim().is_empty())
    {
        return true;
    }
    if [" NOT BETWEEN ", " BETWEEN "].iter().any(|kw| {
        raw.split_once(kw).is_some_and(|(lhs, rest)| {
            !lhs.trim().is_empty()
                && rest
                    .split_once(" AND ")
                    .is_some_and(|(low, high)| !low.trim().is_empty() && !high.trim().is_empty())
        })
    }) {
        return true;
    }
    if raw
        .strip_prefix("CASE ")
        .and_then(|rest| rest.strip_suffix(" END"))
        .is_some_and(|body| !body.trim().is_empty())
    {
        return true;
    }
    if raw
        .strip_prefix("DATE ")
        .or_else(|| raw.strip_prefix("TIMESTAMP "))
        .is_some_and(|lit| lit.len() >= 2 && lit.starts_with('\'') && lit.ends_with('\''))
    {
        return true;
    }
    if raw.ends_with(')')
        && raw.contains('\'')
        && raw.find('(').is_some_and(|open| {
            let name = &raw[..open];
            !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
    {
        return true;
    }
    false
}

/// Statically validate a whole stored MV operand (group key, time bucket column, aggregate
/// argument, argMin/argMax argument, or filter field). Bare attribute keys that resolve via
/// column/attribute lookup are accepted unless they match an unsupported stored SQL form;
/// all other inputs fall through to [`validate_mv_expr_str_static`].
fn validate_mv_operand_static(raw: &str) -> Option<String> {
    if mv_expr_is_column_lookup(raw) && !is_stored_unsupported_mv_operand_form(raw) {
        return None;
    }
    validate_mv_expr_str_static(raw, 0)
}

fn validate_mv_expr_str_static(raw: &str, depth: usize) -> Option<String> {
    if depth > 16 {
        return Some("MV expression exceeds maximum nesting depth".into());
    }
    let s = strip_outer_parens(raw.trim());
    if s.is_empty() {
        return None;
    }
    if s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2 {
        return None;
    }
    if s.eq_ignore_ascii_case("null")
        || s.eq_ignore_ascii_case("true")
        || s.eq_ignore_ascii_case("false")
        || s.parse::<i64>().is_ok()
        || s.parse::<f64>().is_ok_and(f64::is_finite)
    {
        return None;
    }
    if let Some((func_name, inner)) = split_func_call(s) {
        let args = split_expr_args(inner);
        let lower = func_name.to_ascii_lowercase();
        return match lower.as_str() {
            "toint64" | "toint32" | "toint16" | "toint8" | "toint64orzero" | "touint64"
            | "touint32" | "touint16" | "touint8" | "touint64orzero" | "tofloat64"
            | "tofloat32" | "tofloat64orzero" | "tostring" | "tostartofminute"
            | "tostartofhour" | "tostartofday" | "empty" | "notempty" => match args.first() {
                Some(a) => validate_mv_expr_str_static(a, depth + 1),
                None => Some(format!("function '{func_name}' requires an argument")),
            },
            "coalesce" | "ifnull" if !args.is_empty() => args
                .iter()
                .find_map(|a| validate_mv_expr_str_static(a, depth + 1)),
            "if" if args.len() == 3 => validate_mv_condition_str_static(args[0], depth + 1)
                .or_else(|| validate_mv_expr_str_static(args[1], depth + 1))
                .or_else(|| validate_mv_expr_str_static(args[2], depth + 1)),
            "tostartofinterval" if args.len() == 2 => {
                if parse_interval_granularity(args[1]).is_none() {
                    Some(format!(
                        "unsupported interval '{}' in toStartOfInterval",
                        args[1]
                    ))
                } else {
                    validate_mv_expr_str_static(args[0], depth + 1)
                }
            }
            "arrayelement" if args.len() == 2 => validate_mv_expr_str_static(args[1], depth + 1),
            _ => Some(format!("unsupported function '{func_name}' in MV expression")),
        };
    }
    if let Some((_col_part, key_part)) = split_mv_bracket_subscript(s) {
        return validate_mv_expr_str_static(key_part, depth + 1);
    }
    if let Some((lhs, _op, rhs)) = split_top_level_arith(s) {
        return validate_mv_expr_str_static(lhs, depth + 1)
            .or_else(|| validate_mv_expr_str_static(rhs, depth + 1));
    }
    let is_backticked =
        s.starts_with('`') && s.ends_with('`') && s.len() >= 2 && !s[1..s.len() - 1].contains('`');
    if !is_backticked && looks_like_unsupported_mv_expr_syntax(s) {
        return Some(format!("unsupported MV expression '{s}'"));
    }
    None
}

/// Returns `true` when an unquoted leaf expression string contains SQL expression syntax
/// (operators, quotes, parentheses, casts, or SQL clause keywords) rather than a plain column or
/// span attribute key (including legitimate OTel attribute keys with spaces or `[0]` indices such
/// as `user name` or `gen_ai.prompt[0]`).
fn looks_like_unsupported_mv_expr_syntax(s: &str) -> bool {
    if s.contains('\'')
        || s.contains('(')
        || s.contains(')')
        || s.contains('%')
        || s.contains("||")
        || s.contains('=')
        || s.contains('!')
        || s.contains('<')
        || s.contains('>')
        || s.contains('~')
        || s.contains(',')
        || s.contains(';')
        || s.contains("::")
    {
        return true;
    }
    if s.chars().any(char::is_whitespace) {
        for tok in s.split_whitespace() {
            if matches!(
                tok.to_ascii_uppercase().as_str(),
                "AND"
                    | "OR"
                    | "NOT"
                    | "LIKE"
                    | "ILIKE"
                    | "IN"
                    | "IS"
                    | "BETWEEN"
                    | "CASE"
                    | "WHEN"
                    | "THEN"
                    | "ELSE"
                    | "END"
                    | "CAST"
                    | "AS"
                    | "MOD"
                    | "DIV"
                    | "SIMILAR"
                    | "REGEXP"
                    | "RLIKE"
                    | "MATCHES"
            ) {
                return true;
            }
        }
    }
    false
}

fn eval_mv_condition_outcome(
    raw: &str,
    row: &dyn RowAccessor,
    depth: usize,
) -> std::result::Result<bool, String> {
    let legacy_mv = crate::cluster::apply_level::legacy_mv_map_custom_row_access_active();
    let s = strip_outer_parens(raw.trim());
    let upper = s.to_ascii_uppercase();
    if let Some(pos) = upper.rfind(" IS NOT NULL") {
        let lhs = &s[..pos];
        return match eval_mv_expr_outcome_depth(lhs, row, depth + 1) {
            MvEvalOutcome::Unsupported(_) if legacy_mv => Ok(false),
            MvEvalOutcome::Unsupported(msg) => Err(msg),
            MvEvalOutcome::Value(v) => Ok(!matches!(v, JsonValue::Null)),
            MvEvalOutcome::Missing => Ok(false),
        };
    }
    if let Some(pos) = upper.rfind(" IS NULL") {
        let lhs = &s[..pos];
        return match eval_mv_expr_outcome_depth(lhs, row, depth + 1) {
            MvEvalOutcome::Unsupported(_) if legacy_mv => Ok(true),
            MvEvalOutcome::Unsupported(msg) => Err(msg),
            MvEvalOutcome::Value(v) => Ok(matches!(v, JsonValue::Null)),
            MvEvalOutcome::Missing => Ok(true),
        };
    }
    for op in [">=", "<=", "!=", "<>", "=", ">", "<"] {
        if let Some((lhs, rhs)) = split_top_level_op(s, op) {
            let lv = match eval_mv_expr_outcome_depth(lhs, row, depth + 1) {
                MvEvalOutcome::Unsupported(_) if legacy_mv => None,
                MvEvalOutcome::Unsupported(msg) => return Err(msg),
                other => other.into_option(),
            };
            let rv = match eval_mv_expr_outcome_depth(rhs, row, depth + 1) {
                MvEvalOutcome::Unsupported(_) if legacy_mv => None,
                MvEvalOutcome::Unsupported(msg) => return Err(msg),
                other => other.into_option(),
            };
            return Ok(match op {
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
            });
        }
    }
    match eval_mv_expr_outcome_depth(s, row, depth + 1) {
        MvEvalOutcome::Unsupported(_) if legacy_mv => Ok(false),
        MvEvalOutcome::Unsupported(msg) => Err(msg),
        MvEvalOutcome::Value(JsonValue::Bool(b)) => Ok(b),
        MvEvalOutcome::Value(JsonValue::Int(i)) => Ok(i != 0),
        MvEvalOutcome::Value(JsonValue::Float(f)) => Ok(f != 0.0 && f.is_finite()),
        MvEvalOutcome::Value(JsonValue::String(st)) => {
            Ok(!st.is_empty() && st != "0" && !st.eq_ignore_ascii_case("false"))
        }
        MvEvalOutcome::Value(_) | MvEvalOutcome::Missing => Ok(false),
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

/// Parse ClickHouse `INTERVAL N SECOND|MINUTE|HOUR|DAY|WEEK` into a [`TimeBucketGranularity`].
/// `WEEK`/`WEEKS`/`WK` produce Monday-aligned [`TimeBucketGranularity::IntervalWeeks`].
pub fn parse_interval_granularity(raw: &str) -> Option<TimeBucketGranularity> {
    let tokens: Vec<&str> = raw.split_whitespace().collect();
    let (num_str, unit_str) = if tokens.len() >= 3 && tokens[0].eq_ignore_ascii_case("INTERVAL") {
        (tokens[1], tokens[2])
    } else if tokens.len() == 2 {
        (tokens[0], tokens[1])
    } else {
        return None;
    };
    let n = num_str.parse::<u64>().ok()?.max(1);
    match unit_str.to_ascii_uppercase().as_str() {
        "SECOND" | "SECONDS" | "S" => Some(TimeBucketGranularity::IntervalSecs(n)),
        "MINUTE" | "MINUTES" | "M" => {
            Some(TimeBucketGranularity::IntervalSecs(n.saturating_mul(60)))
        }
        "HOUR" | "HOURS" | "H" => {
            Some(TimeBucketGranularity::IntervalSecs(n.saturating_mul(3_600)))
        }
        "DAY" | "DAYS" | "D" => {
            Some(TimeBucketGranularity::IntervalSecs(n.saturating_mul(86_400)))
        }
        "WEEK" | "WEEKS" | "WK" => Some(TimeBucketGranularity::IntervalWeeks(n)),
        _ => None,
    }
}

/// Parse ClickHouse `INTERVAL N SECOND|MINUTE|HOUR|DAY` into seconds.
pub fn parse_interval_secs(raw: &str) -> Option<u64> {
    match parse_interval_granularity(raw)? {
        TimeBucketGranularity::IntervalSecs(s) => Some(s),
        _ => None,
    }
}

/// Verify that a `*Merge` aggregate combinator name matches an inline `__ch_state__` kind.
pub fn validate_ch_state_merge_combinator(state_kind: &str, merge_fn_upper: &str) -> Result<()> {
    let matches = matches!(
        (state_kind, merge_fn_upper),
        (
            "argMax",
            "ARGMAXMERGE" | "ARG_MAX_MERGE" | "ARGMAXIFMERGE" | "ARGMAXMERGEIF",
        ) | (
            "argMin",
            "ARGMINMERGE" | "ARG_MIN_MERGE" | "ARGMINIFMERGE" | "ARGMINMERGEIF",
        ) | (
            "uniqSet",
            "UNIQMERGE"
                | "UNIQIFMERGE"
                | "UNIQMERGEIF"
                | "UNIQEXACTMERGE"
                | "UNIQEXACTIFMERGE"
                | "UNIQEXACTMERGEIF",
        ) | ("avg", "AVGMERGE" | "AVGIFMERGE" | "AVGMERGEIF")
            | (
                "quantileVals",
                "QUANTILEMERGE"
                    | "QUANTILESMERGE"
                    | "QUANTILETDIGESTMERGE"
                    | "QUANTILESTDIGESTMERGE"
                    | "QUANTILEEXACTMERGE"
                    | "QUANTILESEXACTMERGE"
                    | "QUANTILEIFMERGE"
                    | "QUANTILEEXACTIFMERGE"
                    | "QUANTILEMERGEIF",
            )
    );
    if !matches {
        return Err(DbError::InvalidArgument(format!(
            "aggregate function '{merge_fn_upper}' is incompatible with '{state_kind}' inline aggregate state"
        )));
    }
    Ok(())
}

/// `true` when `eval_mv_expr` reads `name` as a lookup of the column or span attribute named
/// exactly `name`, not as a literal, a function call or `+`/`-`/`*`/`/` arithmetic. CREATE
/// MATERIALIZED VIEW refuses other names in group keys and aggregate arguments.
pub fn mv_expr_is_column_lookup(name: &str) -> bool {
    !name.is_empty()
        && strip_outer_parens(name) == name
        && !name.starts_with('\'')
        && !name.contains('`')
        && !["null", "true", "false"]
            .iter()
            .any(|kw| name.eq_ignore_ascii_case(kw))
        && name.parse::<i64>().is_err()
        && !name.parse::<f64>().is_ok_and(f64::is_finite)
        && split_func_call(name).is_none()
        && split_top_level_arith(name).is_none()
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

/// Split a bracket subscript expression `col['key']` (for example `attributes['region']` or
/// `metadata['key']`) into `(col_expr, key_expr)` when the opening `[` matches the final `]`.
fn split_mv_bracket_subscript(s: &str) -> Option<(&str, &str)> {
    let s = s.trim();
    if !s.ends_with(']') {
        return None;
    }
    let last_idx = s.len() - 1;
    let mut in_quote = false;
    let mut in_backtick = false;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut open_idx = None;
    for (i, ch) in s.char_indices() {
        match ch {
            '\'' if !in_backtick => in_quote = !in_quote,
            '`' if !in_quote => in_backtick = !in_backtick,
            '(' if !in_quote && !in_backtick => paren_depth += 1,
            ')' if !in_quote && !in_backtick => paren_depth = paren_depth.saturating_sub(1),
            '[' if !in_quote && !in_backtick && paren_depth == 0 => {
                if bracket_depth == 0 {
                    open_idx = Some(i);
                }
                bracket_depth += 1;
            }
            ']' if !in_quote && !in_backtick && paren_depth == 0 => {
                bracket_depth = bracket_depth.saturating_sub(1);
                if bracket_depth == 0 && i < last_idx {
                    return None;
                }
            }
            _ => {}
        }
    }
    if in_quote || in_backtick || paren_depth != 0 || bracket_depth != 0 {
        return None;
    }
    let open = open_idx?;
    let lhs = s[..open].trim();
    let rhs = s[open + 1..last_idx].trim();
    if lhs.is_empty() || rhs.len() < 2 || !rhs.starts_with('\'') || !rhs.ends_with('\'') {
        return None;
    }
    let clean_lhs = lhs.trim_matches('`');
    if clean_lhs.is_empty()
        || !clean_lhs
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
    {
        return None;
    }
    Some((lhs, rhs))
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

fn parse_iso_datetime_ns(s: &str) -> Option<u64> {
    let t = s.trim();
    if t.len() < 10 || !t.is_ascii() {
        return None;
    }
    let bytes = t.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let y: i64 = t[0..4].parse().ok()?;
    let mo: u32 = t[5..7].parse().ok()?;
    let d: u32 = t[8..10].parse().ok()?;
    let max_day = match mo {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0) {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if d < 1 || d > max_day {
        return None;
    }
    let mut h: i64 = 0;
    let mut mi: i64 = 0;
    let mut sec: i64 = 0;
    let mut frac_ns: i64 = 0;
    let mut tz_offset_sec: i64 = 0;
    if t.len() > 10 {
        if bytes[10] != b'T' && bytes[10] != b't' && bytes[10] != b' ' {
            return None;
        }
        let rest = &t[11..];
        if rest.len() < 8 || rest.as_bytes()[2] != b':' || rest.as_bytes()[5] != b':' {
            return None;
        }
        h = rest[0..2].parse().ok()?;
        mi = rest[3..5].parse().ok()?;
        sec = rest[6..8].parse().ok()?;
        if !(0..=23).contains(&h) || !(0..=59).contains(&mi) || !(0..=59).contains(&sec) {
            return None;
        }
        let mut tail = &rest[8..];
        if let Some(after_dot) = tail.strip_prefix('.') {
            let frac_len = after_dot
                .bytes()
                .take_while(|b| b.is_ascii_digit())
                .count();
            if frac_len == 0 {
                return None;
            }
            let frac_str = &after_dot[..frac_len];
            let mut scale = 100_000_000i64;
            for b in frac_str.bytes().take(9) {
                frac_ns += ((b - b'0') as i64) * scale;
                scale /= 10;
            }
            tail = &after_dot[frac_len..];
        }
        if !tail.is_empty() && !tail.eq_ignore_ascii_case("Z") {
            let sign = if let Some(s) = tail.strip_prefix('+') {
                tail = s;
                1i64
            } else {
                tail = tail.strip_prefix('-')?;
                -1i64
            };
            let (tz_h, tz_m) = if tail.len() == 5 && tail.as_bytes()[2] == b':' {
                (tail[0..2].parse::<i64>().ok()?, tail[3..5].parse::<i64>().ok()?)
            } else if tail.len() == 4 {
                (tail[0..2].parse::<i64>().ok()?, tail[2..4].parse::<i64>().ok()?)
            } else if tail.len() == 2 {
                (tail[0..2].parse::<i64>().ok()?, 0i64)
            } else {
                return None;
            };
            if !(0..=23).contains(&tz_h) || !(0..=59).contains(&tz_m) {
                return None;
            }
            tz_offset_sec = sign * (tz_h * 3600 + tz_m * 60);
        }
    }
    // Howard Hinnant's civil-to-days since 1970-01-01.
    let y_adj = y - if mo <= 2 { 1 } else { 0 };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = (y_adj - era * 400) as u64;
    let m_adj = if mo > 2 { mo - 3 } else { mo + 9 } as u64;
    let doy = (153 * m_adj + 2) / 5 + (d as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    let total_sec = days
        .checked_mul(86_400)?
        .checked_add(h * 3600 + mi * 60 + sec)?
        .checked_sub(tz_offset_sec)?;
    let total_ns = total_sec
        .checked_mul(1_000_000_000)?
        .checked_add(frac_ns)?;
    u64::try_from(total_ns).ok()
}

fn normalize_timestamp_ns(val: &JsonValue) -> Option<u64> {
    if let Some(raw) = val.as_u64() {
        if raw == 0 {
            return Some(0);
        }
        return if raw >= 100_000_000_000_000_000 {
            Some(raw)
        } else if raw >= 100_000_000_000_000 {
            Some(raw.saturating_mul(1_000))
        } else if raw >= 100_000_000_000 {
            Some(raw.saturating_mul(1_000_000))
        } else {
            Some(raw.saturating_mul(1_000_000_000))
        };
    }
    if let JsonValue::String(s) = val {
        return parse_iso_datetime_ns(s);
    }
    None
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
            .unwrap_or(JsonValue::Null),
    }
}

/// Deterministic 52-bit exact finite `f64` fingerprint (`>= 2.0`) stored in `SeenSpanRecord.contribs`
/// for non-retractable aggregates (`Min`/`Max`/`Uniq`/`ArgMin`/`ArgMax`) so identical equal-version
/// retries are detected as strict no-ops without changing the `SeenSpanRecord` wire layout.
fn blake3_fingerprint_f64(bytes: &[u8]) -> f64 {
    let digest = crate::crypto::blake3::hash(bytes);
    let raw = u64::from_le_bytes(digest[..8].try_into().unwrap());
    ((raw >> 12) + 2) as f64
}

fn encode_scalar_for_fingerprint(scalar: &AggregateScalar, out: &mut Vec<u8>) {
    match scalar {
        AggregateScalar::Int(i) => {
            out.push(1);
            out.extend_from_slice(&i.to_le_bytes());
        }
        AggregateScalar::Float(f) => {
            out.push(2);
            let bits = if *f == 0.0 {
                0.0f64.to_bits()
            } else {
                f.to_bits()
            };
            out.extend_from_slice(&bits.to_le_bytes());
        }
        AggregateScalar::String(s) => {
            out.push(3);
            out.extend_from_slice(&(s.len() as u32).to_le_bytes());
            out.extend_from_slice(s.as_bytes());
        }
    }
}

fn scalar_fingerprint_f64(scalar: &AggregateScalar) -> f64 {
    let mut buf = Vec::with_capacity(24);
    encode_scalar_for_fingerprint(scalar, &mut buf);
    blake3_fingerprint_f64(&buf)
}

fn arg_pair_fingerprint_f64(val: &AggregateScalar, arg: &AggregateScalar) -> f64 {
    let mut buf = Vec::with_capacity(48);
    encode_scalar_for_fingerprint(val, &mut buf);
    encode_scalar_for_fingerprint(arg, &mut buf);
    blake3_fingerprint_f64(&buf)
}

/// Pure read-only preview matching [`update_aggregate_state`]'s exact contribution / fingerprint.
fn preview_aggregate_contrib(spec: &MvAggregateSpec, row: &dyn RowAccessor) -> Option<f64> {
    match &spec.func {
        MvAggregateFunc::Count => {
            if matches!(spec.expr.trim(), "" | "*" | "1")
                || eval_mv_expr(&spec.expr, row)
                    .is_some_and(|v| !matches!(v, JsonValue::Null))
            {
                Some(1.0)
            } else {
                None
            }
        }
        MvAggregateFunc::Sum
        | MvAggregateFunc::Avg
        | MvAggregateFunc::Quantile(_)
        | MvAggregateFunc::Quantiles(_) => eval_mv_expr(&spec.expr, row).and_then(|v| v.as_f64()),
        MvAggregateFunc::Min | MvAggregateFunc::Max => eval_mv_expr(&spec.expr, row)
            .and_then(|v| AggregateScalar::from_json(&v))
            .map(|s| scalar_fingerprint_f64(&s)),
        MvAggregateFunc::Uniq => eval_mv_expr(&spec.expr, row).and_then(|v| {
            if matches!(v, JsonValue::Null) {
                return None;
            }
            let key_str = match v {
                JsonValue::String(s) => s,
                other => other.to_canonical_string(),
            };
            Some(blake3_fingerprint_f64(key_str.as_bytes()))
        }),
        MvAggregateFunc::ArgMax { arg_expr } | MvAggregateFunc::ArgMin { arg_expr } => {
            let val = eval_mv_expr(&spec.expr, row).and_then(|v| AggregateScalar::from_json(&v))?;
            let arg = eval_mv_expr(arg_expr, row).and_then(|v| AggregateScalar::from_json(&v))?;
            Some(arg_pair_fingerprint_f64(&val, &arg))
        }
    }
}

/// Update one aggregate state and return its contribution (`Some(1.0)` for Count, `Some(n)` for
/// Sum/Avg/Quantile, or a deterministic input fingerprint for Min/Max/Uniq/ArgMin/ArgMax) for
/// LWW retraction and identical-retry detection.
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
                let fp = scalar_fingerprint_f64(&scalar);
                st.add(scalar);
                return Some(fp);
            }
            None
        }
        AggregateState::Max(st) => {
            if let Some(scalar) = eval_mv_expr(&spec.expr, row)
                .and_then(|v| AggregateScalar::from_json(&v))
            {
                let fp = scalar_fingerprint_f64(&scalar);
                st.add(scalar);
                return Some(fp);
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
                let fp = blake3_fingerprint_f64(key_str.as_bytes());
                st.add(&key_str);
                return Some(fp);
            }
            None
        }
        AggregateState::Quantile(st) => {
            if let Some(n) = eval_mv_expr(&spec.expr, row).and_then(|v| v.as_f64()) {
                st.add(n);
                return Some(n);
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
                    let fp = arg_pair_fingerprint_f64(&v, &a);
                    st.add(v, a);
                    return Some(fp);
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
                    let fp = arg_pair_fingerprint_f64(&v, &a);
                    st.add(v, a);
                    return Some(fp);
                }
            }
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::apply_level::{with_forwarded_apply_level, ApplyLevelScope};
    use crate::model::span::{SpanKind, SpanStatus};

    struct DamageDir(PathBuf);

    impl DamageDir {
        fn new(tag: &str) -> Self {
            Self(std::env::temp_dir().join(format!(
                "tdb_mv_damage_{tag}_{}",
                SpanId::new_random().to_hex()
            )))
        }

        fn open(&self) -> MaterializedViewCatalog {
            MaterializedViewCatalog::open(&self.0).unwrap()
        }

        fn file(&self, view: &str, ext: &str) -> PathBuf {
            self.0.join("mv_states").join(format!("{view}.{ext}"))
        }

        fn flip_last_byte(&self, view: &str, ext: &str) {
            let mut raw = fs::read(self.file(view, ext)).unwrap();
            *raw.last_mut().unwrap() ^= 0xFF;
            fs::write(self.file(view, ext), raw).unwrap();
        }
    }

    impl Drop for DamageDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn count_by(name: &str, source: MvSourceTable, key: &str) -> MaterializedViewDef {
        MaterializedViewDef::new(
            name,
            source,
            None,
            vec![MvGroupKey::Column(key.into())],
            None,
            vec![
                MvAggregateSpec::new("c", MvAggregateFunc::Count, ""),
                MvAggregateSpec::new("s", MvAggregateFunc::Sum, "v"),
            ],
        )
    }

    const SPAN_VIEW: &str = "mv_corrupt_spans";
    const SCORE_VIEW: &str = "mv_corrupt_scores";
    const EVENT_VIEW: &str = "mv_corrupt_custom";
    const ALL_VIEWS: [&str; 3] = [SPAN_VIEW, SCORE_VIEW, EVENT_VIEW];

    fn create_all_views(cat: &MaterializedViewCatalog) {
        for def in [
            count_by(SPAN_VIEW, MvSourceTable::Spans, "model"),
            count_by(SCORE_VIEW, MvSourceTable::Scores, "name"),
            count_by(EVENT_VIEW, MvSourceTable::Custom("events".into()), "kind"),
        ] {
            cat.create_mv(def, false).unwrap();
        }
    }

    /// Feed one row with group `group` to each view. `seq` is the write number of the row in
    /// the custom table.
    fn feed_all_views(cat: &MaterializedViewCatalog, seq: u64, group: &str) {
        cat.on_spans_ingested(&[Span {
            trace_id: TraceId([seq as u8; 16]),
            span_id: SpanId([seq as u8; 8]),
            model: group.into(),
            ..Default::default()
        }])
        .unwrap();
        cat.on_scores_ingested(&[EvalScore {
            score_id: format!("s{seq}"),
            trace_id: TraceId([seq as u8; 16]),
            span_id: None,
            name: group.into(),
            value_num: Some(1.0),
            value_bool: None,
            value_cat: None,
            source: crate::model::eval::ScoreSource::Heuristic,
            evaluator_version: String::new(),
            rationale: String::new(),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            created_ns: 1_000,
            version_ns: 1_000,
        }])
        .unwrap();
        feed_events(cat, seq, group);
    }

    const EVENTS_UUID: &str = "events-uuid";

    fn event(group: &str) -> CustomRow {
        CustomRow::from([
            ("kind".to_string(), JsonValue::String(group.into())),
            ("v".to_string(), JsonValue::Int(1)),
        ])
    }

    fn feed_events(cat: &MaterializedViewCatalog, seq: u64, group: &str) {
        cat.on_custom_rows_ingested_with_seq(
            "events",
            &[event(group)],
            Some((seq, seq)),
            Some(EVENTS_UUID),
        )
        .unwrap();
    }

    /// The groups of a view with their counts, as a statement on this thread reads them.
    fn read_counts(cat: &MaterializedViewCatalog, view: &str) -> Result<Vec<(String, u64)>> {
        let mut rows: Vec<(String, u64)> = cat
            .query_mv_rows(view)?
            .iter()
            .map(|row| {
                let group = row.group_keys.values().next().and_then(JsonValue::as_str).unwrap();
                let AggregateState::Count(count) = &row.states["c"] else {
                    panic!("c is a count");
                };
                (group.to_string(), count.finalize())
            })
            .collect();
        rows.sort();
        Ok(rows)
    }

    fn assert_refused(cat: &MaterializedViewCatalog, view: &str, phase: &str) {
        match read_counts(cat, view) {
            Err(DbError::InvalidArgument(msg)) if msg.contains("corrupted or incomplete state") => {}
            other => panic!("{phase}, {view}: {other:?}"),
        }
    }

    fn damage_of(cat: &MaterializedViewCatalog, view: &str) -> (bool, Option<FileDamage>) {
        let guard = cat.mvs.read().unwrap();
        let mv = &guard.views[view];
        (mv.refuses_reads(), mv.file_damage)
    }

    fn quarantined(dir: &DamageDir, view: &str, ext: &str) -> usize {
        let prefix = format!("{view}.{ext}.corrupt.");
        fs::read_dir(dir.0.join("mv_states"))
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().starts_with(&prefix))
            .count()
    }

    #[test]
    fn legacy_corrupt_snapshot_quarantines_wal_and_marks_state_corrupt_for_all_sources_across_restarts()
    {
        // With "no log" the state file was damaged after a checkpoint and the log is missing.
        for log in ["log", "no log"] {
            let dir = DamageDir::new("state");
            {
                let cat = dir.open();
                create_all_views(&cat);
                feed_all_views(&cat, 1, "one");
                cat.flush().unwrap();
                feed_all_views(&cat, 2, "two");
            }
            for view in ALL_VIEWS {
                dir.flip_last_byte(view, "bin");
                if log == "no log" {
                    fs::remove_file(dir.file(view, "wal")).unwrap();
                }
            }
            for open in 1..=3 {
                let cat = dir.open();
                for view in ALL_VIEWS {
                    let phase = format!("{log}, open {open}");
                    assert_refused(&cat, view, &phase);
                    let expected = (view != SPAN_VIEW).then_some(FileDamage::Rebuild);
                    assert_eq!(damage_of(&cat, view), (true, expected), "{phase}, {view}");
                    assert_eq!(quarantined(&dir, view, "bin"), 1, "{phase}, {view}");
                }
                if open == 2 {
                    feed_all_views(&cat, 3, "three");
                }
            }
        }
    }

    #[test]
    fn any_damaged_length_in_a_state_file_is_refused() {
        let mv = LoadedMv::new(count_by("m", MvSourceTable::Scores, "name"));
        let bytes = mv.encode_state_with_runs(&[], false);
        for len in [0, 1, u64::from(u32::MAX), u64::MAX - 28, u64::MAX] {
            let mut damaged = bytes.clone();
            damaged[16..24].copy_from_slice(&len.to_le_bytes());
            let err = LoadedMv::new(mv.def.clone()).load_state_bin(&damaged).unwrap_err();
            assert!(matches!(err, DbError::Corruption(_)), "{len}: {err:?}");
        }
    }

    #[test]
    fn log_without_a_checkpoint_marks_every_kind_of_view() {
        let dir = DamageDir::new("no_state");
        {
            let cat = dir.open();
            create_all_views(&cat);
            feed_all_views(&cat, 1, "one");
        }
        for view in ALL_VIEWS {
            fs::remove_file(dir.file(view, "bin")).unwrap();
        }
        for open in 1..=2 {
            let cat = dir.open();
            for view in ALL_VIEWS {
                assert_refused(&cat, view, &format!("open {open}"));
            }
        }
    }

    #[test]
    fn mv_wal_failed_append_removes_the_partial_frame() {
        let dir = DamageDir::new("append");
        let cat = dir.open();
        create_all_views(&cat);
        feed_events(&cat, 1, "one");
        let path = dir.file(EVENT_VIEW, "wal");
        let intact = fs::read(&path).unwrap();
        for written in [0, 1, 16, 40, usize::MAX] {
            FAIL_MV_WAL_APPEND_AFTER.with(|c| c.set(Some(written)));
            cat.on_custom_rows_ingested_with_seq(
                "events",
                &[event("lost")],
                Some((2, 2)),
                Some(EVENTS_UUID),
            )
            .unwrap_err();
            assert_eq!(fs::read(&path).unwrap(), intact, "{written} bytes written");
        }
        feed_events(&cat, 2, "two");
        drop(cat);
        let cat = dir.open();
        assert_eq!(
            read_counts(&cat, EVENT_VIEW).unwrap(),
            [("one".to_string(), 1), ("two".to_string(), 1)]
        );
    }

    /// The groups in memory keep a score whose frame could not be written. The next change must
    /// store it, because its own frame would only hold its own group.
    #[test]
    fn a_change_after_a_failed_append_stores_the_whole_view() {
        let dir = DamageDir::new("append_score");
        let cat = dir.open();
        create_all_views(&cat);
        feed_all_views(&cat, 1, "one");
        FAIL_MV_WAL_APPEND_AFTER.with(|c| c.set(Some(10)));
        let score = |id: &str, name: &str| {
            let raw = format!(
                r#"{{"score_id":"{id}","trace_id":"{}","name":"{name}","value":1,"version_ns":1000}}"#,
                TraceId([9; 16]).to_hex()
            );
            EvalScore::from_json(&json::parse(&raw).unwrap()).unwrap()
        };
        cat.on_scores_ingested(&[score("s2", "two")]).unwrap_err();
        // A score that changes nothing in the view stores the lost one already.
        cat.on_scores_ingested(&[score("s2", "two")]).unwrap();
        let count = |cat: &MaterializedViewCatalog| read_counts(cat, SCORE_VIEW).unwrap().len();
        let copy = DamageDir::new("append_copy");
        fs::create_dir_all(copy.0.join("mv_states")).unwrap();
        fs::copy(dir.0.join("mv_catalog.json"), copy.0.join("mv_catalog.json")).unwrap();
        for file in fs::read_dir(dir.0.join("mv_states")).unwrap() {
            let file = file.unwrap();
            fs::copy(file.path(), copy.0.join("mv_states").join(file.file_name())).unwrap();
        }
        assert_eq!((count(&cat), count(&copy.open())), (2, 2));
        cat.on_scores_ingested(&[score("s3", "three")]).unwrap();
        cat.on_scores_ingested(&[score("s4", "three")]).unwrap();
        let expected =
            [("one".to_string(), 1), ("three".to_string(), 2), ("two".to_string(), 1)];
        assert_eq!(read_counts(&cat, SCORE_VIEW).unwrap(), expected);
        assert_eq!(cat.mvs.read().unwrap().views[SCORE_VIEW].batches_since_checkpoint, 2);
        drop(cat);
        assert_eq!(read_counts(&dir.open(), SCORE_VIEW).unwrap(), expected);
    }

    /// The last append was cut inside its header, behind the frame number. Earlier releases
    /// refused a view on spans then, inside entries as well.
    #[test]
    fn a_header_cut_behind_its_number_is_read_as_before() {
        for kept in [1, 8] {
            let dir = DamageDir::new("cut_header");
            {
                let cat = dir.open();
                create_all_views(&cat);
                for seq in 1..=3 {
                    feed_all_views(&cat, seq, &format!("g{seq}"));
                }
            }
            for view in ALL_VIEWS {
                let mut raw = fs::read(dir.file(view, "wal")).unwrap();
                let last = frame_offsets(&raw)[2];
                raw[last + kept..].fill(0);
                fs::write(dir.file(view, "wal"), raw).unwrap();
            }
            for open in 1..=2 {
                let cat = dir.open();
                let phase = format!("{kept} bytes, open {open}");
                for view in [SCORE_VIEW, EVENT_VIEW] {
                    assert_eq!(damage_of(&cat, view), (false, None), "{phase}, {view}");
                    let expected = [("g1".to_string(), 1), ("g2".to_string(), 1)];
                    assert_eq!(read_counts(&cat, view).unwrap(), expected, "{phase}, {view}");
                }
                assert_eq!(damage_of(&cat, SPAN_VIEW), (true, None), "{phase}");
                let _level = ApplyLevelScope::enter(3);
                assert_refused(&cat, SPAN_VIEW, &phase);
            }
        }
    }

    /// A crash between a checkpoint and the new log leaves frames that the checkpoint holds.
    #[test]
    fn zeros_among_frames_of_the_checkpoint_are_no_damage() {
        let dir = DamageDir::new("old_frames");
        let log = {
            let cat = dir.open();
            create_all_views(&cat);
            for seq in 1..=3 {
                feed_events(&cat, seq, "one");
            }
            let log = fs::read(dir.file(EVENT_VIEW, "wal")).unwrap();
            cat.flush().unwrap();
            log
        };
        let at = frame_offsets(&log);
        let raw = [&log[..at[0]], &[0; 32], &log[at[1]..]].concat();
        fs::write(dir.file(EVENT_VIEW, "wal"), raw).unwrap();
        let cat = dir.open();
        assert_eq!(damage_of(&cat, EVENT_VIEW), (false, None));
        assert_eq!(read_counts(&cat, EVENT_VIEW).unwrap(), [("one".to_string(), 3)]);
    }

    /// A read-only open takes no lock, so the log can grow while it reads. What came after the
    /// start does not count.
    #[test]
    fn a_growing_log_is_read_up_to_its_first_length() {
        let dir = DamageDir::new("growing");
        let cat = dir.open();
        create_all_views(&cat);
        for seq in 1..=3 {
            feed_events(&cat, seq, "one");
        }
        let path = dir.file(EVENT_VIEW, "wal");
        let raw = fs::read(&path).unwrap();
        let at = frame_offsets(&raw);
        let len = u32::from_le_bytes(raw[at[1] + 8..at[1] + 12].try_into().unwrap()) as usize;
        let mut file = fs::File::open(&path).unwrap();
        let mut classify = |seen: usize| {
            classify_mv_wal_tail(&mut file, at[1] as u64, seen as u64, Some(len), Some(1)).unwrap()
        };
        assert!(matches!(classify(at[1] + 40), MvWalTail::Torn));
        assert!(matches!(classify(raw.len()), MvWalTail::Damaged(_)));
    }

    fn frame_offsets(raw: &[u8]) -> Vec<usize> {
        let mut offsets = Vec::new();
        let mut at = MV_WAL_HEADER_LEN;
        while at + 16 <= raw.len() {
            offsets.push(at);
            at += 16 + u32::from_le_bytes(raw[at + 8..at + 12].try_into().unwrap()) as usize;
        }
        offsets
    }

    /// Which changes to a log are damage and which are an append that a crash cut short.
    #[test]
    fn mv_wal_damaged_first_frame_with_torn_last_frame_is_damage() {
        type Edit = fn(&mut Vec<u8>, &[usize]);
        fn set_len(raw: &mut [u8], frame: usize, len: u32) {
            raw[frame + 8..frame + 12].copy_from_slice(&len.to_le_bytes());
        }
        // Name, change, and the number of frames that stay usable. `true` marks damage.
        let cases: [(&str, Edit, usize, bool); 16] = [
            ("zeros from inside the middle frame on", |raw, at| {
                let middle = at[1] + 30;
                raw[middle..].fill(0);
            }, 1, false),
            ("zeros between frames without a missing number", |raw, at| {
                raw.splice(at[1]..at[1], [0; 32]);
            }, 3, false),
            ("zeros in place of the first header", |raw, at| raw[at[0]..at[0] + 16].fill(0), 0, true),
            ("unchanged", |_, _| {}, 3, false),
            ("first payload, last frame torn", |raw, at| {
                raw[at[0] + 16] ^= 0xFF;
                raw.truncate(raw.len() - 3);
            }, 0, true),
            ("middle payload", |raw, at| raw[at[1] + 20] ^= 1, 1, true),
            ("middle checksum", |raw, at| raw[at[1] + 12] ^= 1, 1, true),
            ("middle length 0", |raw, at| set_len(raw, at[1], 0), 1, true),
            ("middle length past the end", |raw, at| set_len(raw, at[1], 1 << 20), 1, true),
            ("last length impossible", |raw, at| set_len(raw, at[2], u32::MAX), 2, true),
            ("last length 0", |raw, at| set_len(raw, at[2], 0), 2, true),
            ("last length past the end", |raw, at| set_len(raw, at[2], 1 << 20), 2, false),
            ("last payload", |raw, at| raw[at[2] + 20] ^= 1, 2, false),
            ("last frame cut", |raw, _| raw.truncate(raw.len() - 1), 2, false),
            ("last header cut", |raw, at| raw.truncate(at[2] + 15), 2, false),
            ("zeros behind the last frame", |raw, _| raw.extend([0; 5_000]), 3, false),
        ];
        let key_ring = KeyRing::new(1, [7; 32]);
        for (name, edit, usable, is_damage) in cases {
            for encrypted in [false, true] {
                let kr = encrypted.then(|| key_ring.clone());
                let open = |dir: &DamageDir, read_only: bool| {
                    MaterializedViewCatalog::open_with_keyring_opts(&dir.0, kr.clone(), read_only)
                };
                let dir = DamageDir::new("frames");
                {
                    let cat = open(&dir, false).unwrap();
                    create_all_views(&cat);
                    for seq in 1..=3 {
                        feed_all_views(&cat, seq, &format!("g{seq}"));
                    }
                }
                let groups = |n: usize| -> Vec<(String, u64)> {
                    (1..=n).map(|i| (format!("g{i}"), 1)).collect()
                };
                for view in ALL_VIEWS {
                    let path = dir.file(view, "wal");
                    let mut raw = fs::read(&path).unwrap();
                    let offsets = frame_offsets(&raw);
                    assert_eq!(offsets.len(), 3);
                    edit(&mut raw, &offsets);
                    fs::write(&path, raw).unwrap();
                }
                let tag = format!("{name}, encrypted={encrypted}");
                // With a master key every wrong checksum and every plaintext frame stops the
                // open, as before.
                if encrypted && (is_damage || name == "last payload" || name.starts_with("zeros")) {
                    // Zeros count as a plaintext frame or as a wrong checksum.
                    assert!(open(&dir, false).is_err(), "{tag}");
                    continue;
                }
                let before = fs::read(dir.file(SCORE_VIEW, "wal")).unwrap();
                let cat = open(&dir, true).unwrap_or_else(|e| panic!("{tag}, read-only: {e}"));
                for view in ALL_VIEWS {
                    if is_damage {
                        assert_refused(&cat, view, &format!("{tag}, read-only"));
                    } else {
                        assert_eq!(read_counts(&cat, view).unwrap(), groups(usable), "{tag}");
                    }
                }
                assert_eq!(fs::read(dir.file(SCORE_VIEW, "wal")).unwrap(), before, "{tag}");
                drop(cat);
                for round in 1..=2 {
                    let cat = open(&dir, false).unwrap_or_else(|e| panic!("{tag}: {e}"));
                    for view in ALL_VIEWS {
                        let phase = format!("{tag}, open {round}, {view}");
                        if is_damage {
                            assert_refused(&cat, view, &phase);
                            let expected = if view == EVENT_VIEW {
                                FileDamage::CatchUp
                            } else {
                                FileDamage::Rebuild
                            };
                            assert_eq!(damage_of(&cat, view), (true, Some(expected)), "{phase}");
                            assert_eq!(quarantined(&dir, view, "wal"), 1, "{phase}");
                        } else {
                            assert_eq!(damage_of(&cat, view), (false, None), "{phase}");
                            assert_eq!(quarantined(&dir, view, "wal"), 0, "{phase}");
                        }
                        // An entry reads the frames before the damage, as earlier releases did.
                        let _level = ApplyLevelScope::enter(3);
                        assert_eq!(read_counts(&cat, view).unwrap(), groups(usable), "{phase}");
                    }
                }
            }
        }
    }

    /// Frames behind a zeroed one were always applied, and entries must go on seeing them. The
    /// cursor of a later frame then stands past the lost one, so reading on is no repair.
    #[test]
    fn zeros_in_place_of_a_whole_frame_need_a_rebuild() {
        let dir = DamageDir::new("zeros");
        let empty: Vec<u8> = {
            let cat = dir.open();
            create_all_views(&cat);
            feed_events(&cat, 1, "one");
            feed_events(&cat, 2, "two");
            fs::read(dir.file(EVENT_VIEW, "wal")).unwrap()
        };
        let at = frame_offsets(&empty);
        // Replace the first frame by zeros that end on a frame boundary.
        let len = (at[1] - at[0]).next_multiple_of(16);
        let raw = [&empty[..at[0]], &vec![0; len], &empty[at[1]..]].concat();
        fs::write(dir.file(EVENT_VIEW, "wal"), raw).unwrap();
        for open in 1..=2 {
            let cat = dir.open();
            cat.adopt_legacy_custom_seq("events", 2, Some(EVENTS_UUID), true).unwrap();
            assert_refused(&cat, EVENT_VIEW, &format!("open {open}"));
            assert_eq!(damage_of(&cat, EVENT_VIEW), (true, Some(FileDamage::Rebuild)));
            let _level = ApplyLevelScope::enter(3);
            assert_eq!(read_counts(&cat, EVENT_VIEW).unwrap(), [("two".to_string(), 1)]);
        }
    }

    /// Another view can still stop the open after the damaged log was set aside. The next open
    /// must have the identity history of the frames that were read, or a new version of a row
    /// would be counted next to the old one.
    #[test]
    fn history_of_a_damaged_log_survives_an_open_that_fails_later() {
        for damaged in [SPAN_VIEW, SCORE_VIEW] {
            let dir = DamageDir::new("history");
            {
                let cat = dir.open();
                create_all_views(&cat);
                for seq in 1..=3 {
                    feed_all_views(&cat, seq, "one");
                }
            }
            let path = dir.file(damaged, "wal");
            let mut raw = fs::read(&path).unwrap();
            let last = frame_offsets(&raw)[1];
            raw[last + 16] ^= 0xFF;
            fs::write(path, raw).unwrap();
            // A state file of a later version stops the open. Views open in any order, so
            // stop it in every other view.
            let others = ALL_VIEWS.map(|view| (view, dir.file(view, "bin")));
            let healthy = others.clone().map(|(_, path)| fs::read(path).unwrap());
            for ((view, path), bytes) in others.iter().zip(&healthy) {
                if *view != damaged {
                    let mut newer = bytes.clone();
                    newer[4] = 99;
                    fs::write(path, newer).unwrap();
                }
            }
            for _ in 0..12 {
                assert!(MaterializedViewCatalog::open(&dir.0).is_err());
            }
            for ((view, path), bytes) in others.iter().zip(&healthy) {
                if *view != damaged {
                    fs::write(path, bytes).unwrap();
                }
            }
            let cat = dir.open();
            assert_refused(&cat, damaged, "direct");
            let _level = ApplyLevelScope::enter(3);
            assert_eq!(read_counts(&cat, damaged).unwrap(), [("one".to_string(), 1)]);
            // The same row and score again: already counted.
            feed_all_views(&cat, 1, "one");
            assert_eq!(read_counts(&cat, damaged).unwrap(), [("one".to_string(), 1)], "{damaged}");
        }
    }

    #[test]
    fn damaged_header_or_content_of_a_view_log_marks_every_kind_of_view() {
        for part in [MvWalPart::Header, MvWalPart::Content] {
            let dir = DamageDir::new("log_part");
            {
                let cat = dir.open();
                create_all_views(&cat);
                feed_all_views(&cat, 1, "one");
                cat.flush().unwrap();
            }
            for view in ALL_VIEWS {
                let path = dir.file(view, "wal");
                if part == MvWalPart::Header {
                    fs::write(path, b"not a log of a view").unwrap();
                } else {
                    append_mv_wal_frame_opts(&path, u64::MAX / 2, b"{\"groups\":[{}]}", true)
                        .unwrap();
                }
            }
            assert!(
                MaterializedViewCatalog::open_with_keyring_opts(&dir.0, None, true).is_err(),
                "{part:?}: a read-only open still fails"
            );
            for open in 1..=2 {
                let cat = dir.open();
                for (view, expected) in ALL_VIEWS.into_iter().zip([
                    None,
                    Some(FileDamage::Rebuild),
                    Some(if part == MvWalPart::Header {
                        FileDamage::CatchUp
                    } else {
                        FileDamage::Rebuild
                    }),
                ]) {
                    assert_refused(&cat, view, &format!("{part:?}, open {open}"));
                    assert_eq!(damage_of(&cat, view), (true, expected), "{part:?}, open {open}");
                }
            }
        }
    }

    /// Replicas must agree on what an entry reads. A replica of an earlier build with the same
    /// files answers from what is left, so this one does as well.
    #[test]
    fn entries_keep_the_old_path_for_a_marked_view() {
        let dir = DamageDir::new("entries");
        {
            let cat = dir.open();
            create_all_views(&cat);
            feed_all_views(&cat, 1, "one");
            cat.flush().unwrap();
            feed_all_views(&cat, 2, "two");
        }
        for view in ALL_VIEWS {
            dir.flip_last_byte(view, "bin");
        }
        for open in 1..=2 {
            let cat = dir.open();
            for level in 1..=3 {
                let phase = format!("open {open}, level {level}");
                // The view on spans was refused everywhere before.
                for (view, left) in [(SCORE_VIEW, true), (EVENT_VIEW, true), (SPAN_VIEW, false)] {
                    let check = |phase: &str| {
                        if left {
                            let expected = [("two".to_string(), 1)];
                            assert_eq!(read_counts(&cat, view).unwrap(), expected, "{phase}");
                        } else {
                            assert_refused(&cat, view, phase);
                        }
                    };
                    {
                        let _level = ApplyLevelScope::enter(level);
                        check(&phase);
                    }
                    with_forwarded_apply_level(Some(level), || check(&format!("{phase}, worker")));
                    assert_refused(&cat, view, &phase);
                }
            }
            let exported = String::from_utf8(cat.export_state_bytes().unwrap()).unwrap();
            let exported = json::parse(&exported).unwrap();
            for view in exported.get("views").and_then(JsonValue::as_array).unwrap() {
                let name = view.get("def").unwrap().get("name").and_then(JsonValue::as_str).unwrap();
                let marked = view.get("state_corrupt").is_some();
                let valid = view.get("coverage_valid").and_then(JsonValue::as_bool).unwrap();
                assert_eq!((marked, valid), (name == SPAN_VIEW, name != SPAN_VIEW), "{name}");
                if name == SPAN_VIEW {
                    assert!(view.get("file_damage").is_none(), "span state loss has no repair kind");
                } else {
                    assert_eq!(view.get("file_damage").and_then(|d| d.get("repair")).and_then(JsonValue::as_str), Some("rebuild"), "{name}");
                }
            }
        }

        // In-place backfill of a marked view fails for a direct statement and runs in an entry.
        let cat = dir.open();
        cat.populate_mv_from_custom_rows(EVENT_VIEW, &[event("three")]).unwrap_err();
        let _level = ApplyLevelScope::enter(3);
        cat.populate_mv_from_custom_rows(EVENT_VIEW, &[event("three")]).unwrap();
    }

    /// A view that was refused for another reason stays refused inside entries when one of its
    /// files is damaged later.
    #[test]
    fn earlier_marks_keep_refusing_inside_entries() {
        let dir = DamageDir::new("earlier");
        {
            let cat = dir.open();
            create_all_views(&cat);
            feed_all_views(&cat, 1, "one");
            for mv in cat.mvs.write().unwrap().views.values_mut() {
                mv.mark_state_incomplete();
            }
            cat.flush().unwrap();
            for seq in 2..=4 {
                feed_all_views(&cat, seq, "two");
            }
        }
        for view in [SCORE_VIEW, EVENT_VIEW] {
            let path = dir.file(view, "wal");
            let mut raw = fs::read(&path).unwrap();
            raw[MV_WAL_HEADER_LEN + 16] ^= 0xFF;
            fs::write(path, raw).unwrap();
        }
        for _ in 0..2 {
            let cat = dir.open();
            for view in ALL_VIEWS {
                assert_refused(&cat, view, "direct");
                let _level = ApplyLevelScope::enter(2);
                assert_refused(&cat, view, "entry");
            }
        }
    }

    /// The checkpoint that records a damaged log merges identity runs. When it cannot be written,
    /// the state file on disk still names the unmerged ones, so the next open must find them.
    #[test]
    fn a_failed_checkpoint_of_a_damaged_log_keeps_the_identity_runs() {
        let dir = DamageDir::new("deferred");
        let runs = || {
            let mut names: Vec<String> = fs::read_dir(dir.0.join("mv_states"))
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .filter(|n| n.starts_with(&format!("{SPAN_VIEW}.seen.")))
                .collect();
            names.sort();
            names
        };
        {
            let cat = dir.open();
            cat.create_mv(count_by(SPAN_VIEW, MvSourceTable::Spans, "model"), false).unwrap();
            for seq in 1..=8 {
                feed_all_views(&cat, seq, "one");
                cat.checkpoint_one(SPAN_VIEW, None).unwrap();
            }
            for seq in 9..=11 {
                feed_all_views(&cat, seq, "one");
            }
        }
        let before = runs();
        assert_eq!(before.len(), 8, "the next checkpoint merges seven of them");
        let path = dir.file(SPAN_VIEW, "wal");
        let mut raw = fs::read(&path).unwrap();
        let second = frame_offsets(&raw)[1];
        raw[second + 16] ^= 0xFF;
        fs::write(&path, raw).unwrap();
        let state = fs::read(dir.file(SPAN_VIEW, "bin")).unwrap();

        REFUSE_DAMAGE_CHECKPOINT.with(|c| c.set(true));
        let cat = dir.open();
        REFUSE_DAMAGE_CHECKPOINT.with(|c| c.set(false));
        assert_refused(&cat, SPAN_VIEW, "deferred");
        drop(cat);
        assert_eq!(fs::read(dir.file(SPAN_VIEW, "bin")).unwrap(), state);
        assert!(before.iter().all(|run| runs().contains(run)), "{before:?} {:?}", runs());

        for open in 1..=2 {
            let cat = dir.open();
            assert_refused(&cat, SPAN_VIEW, &format!("open {open}"));
            assert_eq!(quarantined(&dir, SPAN_VIEW, "bin"), 0, "open {open}");
            assert_eq!(quarantined(&dir, SPAN_VIEW, "wal"), 1, "open {open}");
            assert_eq!(runs().len(), 2, "open {open}: the base run and the merged one");
            let _level = ApplyLevelScope::enter(3);
            assert_eq!(read_counts(&cat, SPAN_VIEW).unwrap(), [("one".to_string(), 9)]);
        }
    }

    /// Marks that entries and snapshots go by keep working on a view with damaged files, and a
    /// direct statement is never answered from it through the automatic use of views.
    #[test]
    fn file_damage_leaves_the_marks_for_entries_alone() {
        let dir = DamageDir::new("marks");
        {
            let cat = dir.open();
            cat.create_mv(count_by(SPAN_VIEW, MvSourceTable::Spans, "model"), false).unwrap();
            for seq in 1..=3 {
                feed_all_views(&cat, seq, "one");
            }
        }
        let path = dir.file(SPAN_VIEW, "wal");
        let mut raw = fs::read(&path).unwrap();
        let second = frame_offsets(&raw)[1];
        raw[second + 16] ^= 0xFF;
        fs::write(&path, raw).unwrap();

        let rewrite = |cat: &MaterializedViewCatalog| {
            let candidate =
                cat.query_span_rewrite_candidate_and_rows(SPAN_VIEW, 1, None, true).unwrap();
            assert_eq!(cat.list_span_rewrite_candidates().unwrap().len(), candidate.iter().len());
            candidate.is_some()
        };
        let exported_marks = |cat: &MaterializedViewCatalog| {
            let text = String::from_utf8(cat.export_state_bytes().unwrap()).unwrap();
            let doc = json::parse(&text).unwrap();
            let view = &doc.get("views").and_then(JsonValue::as_array).unwrap()[0];
            let mark = |key: &str| view.get(key).and_then(JsonValue::as_bool).unwrap_or(false);
            (mark("coverage_valid"), mark("state_corrupt"))
        };
        for open in 1..=2 {
            let cat = dir.open();
            assert!(!rewrite(&cat), "open {open}: direct");
            assert_eq!(exported_marks(&cat), (true, false), "open {open}");
            let _level = ApplyLevelScope::enter(3);
            assert!(rewrite(&cat), "open {open}: entry");
        }
        dir.open().invalidate_span_coverage();
        for open in 1..=2 {
            let cat = dir.open();
            assert_eq!(exported_marks(&cat), (false, false), "open {open}");
            assert_refused(&cat, SPAN_VIEW, "direct");
            let _level = ApplyLevelScope::enter(3);
            assert!(!rewrite(&cat), "open {open}");
            assert_eq!(read_counts(&cat, SPAN_VIEW).unwrap(), [("one".to_string(), 1)]);
        }
        dir.open().invalidate_span_state_corrupt();
        for _ in 0..2 {
            let cat = dir.open();
            assert_eq!(exported_marks(&cat), (false, true));
            let _level = ApplyLevelScope::enter(3);
            assert_refused(&cat, SPAN_VIEW, "entry");
        }
    }

    #[test]
    fn file_damage_is_stored_only_when_set() {
        for sum in [1.0, f64::INFINITY] {
            for damage in [None, Some(FileDamage::Rebuild), Some(FileDamage::CatchUp)] {
                let mut mv = LoadedMv::new(count_by("m", MvSourceTable::Scores, "name"));
                mv.groups.insert(
                    "k".into(),
                    MvGroupEntry::from_json(
                        &{
                            let mut other =
                                LoadedMv::new(count_by("m", MvSourceTable::Scores, "name"));
                            other
                                .ingest_row_returning_key(
                                    &CustomRowAccessor(&CustomRow::from([
                                        ("name".to_string(), JsonValue::String("k".into())),
                                        ("v".to_string(), JsonValue::Float(1.0)),
                                    ])),
                                    false,
                                )
                                .unwrap();
                            let (key, entry) = other.groups.iter().next().unwrap();
                            entry.to_json(key)
                        },
                        2,
                    )
                    .unwrap()
                    .1,
                );
                let group = mv.groups.values_mut().next().unwrap();
                let AggregateState::Sum(state) = &mut group.states[1] else {
                    panic!("s is a sum");
                };
                state.sum = sum;
                if let Some(damage) = damage {
                    mv.mark_files_damaged(damage);
                }
                for (coverage_valid, state_corrupt) in [(true, false), (false, false), (false, true)] {
                    let tag = format!("{sum} {damage:?} {coverage_valid} {state_corrupt}");
                    mv.coverage_valid = coverage_valid;
                    mv.state_corrupt = state_corrupt;
                    let bytes = mv.encode_state_with_runs(&[], false);
                    let text = std::str::from_utf8(&bytes[28..]).unwrap();
                    assert_eq!(text.contains("file_damage"), damage.is_some(), "{tag}");
                    assert_eq!(text.contains(json::INTERNAL_STORAGE_PREFIX), sum.is_infinite());
                    // An earlier release goes by the outer marks alone.
                    let doc = json::parse_tagged_internal(text).unwrap();
                    let mark = |key: &str| doc.get(key).and_then(JsonValue::as_bool);
                    let damaged = damage.is_some();
                    assert_eq!(mark("coverage_valid"), Some(coverage_valid && !damaged), "{tag}");
                    let corrupt = (state_corrupt || damaged).then_some(true);
                    assert_eq!(mark("state_corrupt"), corrupt, "{tag}");
                    let mut back = LoadedMv::new(mv.def.clone());
                    back.load_state_bin(&bytes).unwrap();
                    assert_eq!(back.file_damage, damage, "{tag}");
                    assert_eq!(back.coverage_valid, coverage_valid, "{tag}");
                    assert_eq!(back.state_corrupt, state_corrupt, "{tag}");
                }
            }
        }
    }

    /// The steps an open takes for a custom-table view with a damaged log, with the table
    /// itself replaced by the rows it returns.
    #[test]
    fn catch_up_is_settled_once_and_never_by_update_ranges() {
        // Rows of the table after the checkpoint, its update ranges, its highest number, its
        // identity, and whether the view must be exact afterwards.
        let row = |seq: u64| (seq, event("late"));
        type Case = (&'static str, Vec<(u64, CustomRow)>, Vec<(u64, u64)>, u64, &'static str, bool);
        let cases: [Case; 7] = [
            ("all rows", vec![row(3), row(4)], vec![], 4, EVENTS_UUID, true),
            ("out of order", vec![row(4), row(3)], vec![], 4, EVENTS_UUID, true),
            ("a row is gone", vec![row(4)], vec![], 4, EVENTS_UUID, false),
            ("a row was updated", vec![row(4)], vec![(5, 5)], 5, EVENTS_UUID, false),
            ("every row was updated", vec![], vec![(3, 6)], 6, EVENTS_UUID, false),
            ("another table", vec![row(3), row(4)], vec![], 4, "other-uuid", false),
            ("more numbers than rows", vec![row(3), row(4)], vec![], 5, EVENTS_UUID, false),
        ];
        for (name, rows, updates, max_seq, uuid, exact) in cases {
            for failed_write in [false, true] {
                let tag = format!("{name}, failed_write={failed_write}");
                let dir = DamageDir::new("catch_up");
                {
                    let cat = dir.open();
                    cat.create_mv(
                        count_by(EVENT_VIEW, MvSourceTable::Custom("events".into()), "kind"),
                        false,
                    )
                    .unwrap();
                    feed_events(&cat, 1, "early");
                    cat.flush().unwrap();
                    for seq in 2..=4 {
                        feed_events(&cat, seq, if seq == 2 { "early" } else { "late" });
                    }
                }
                let path = dir.file(EVENT_VIEW, "wal");
                let mut raw = fs::read(&path).unwrap();
                let second = frame_offsets(&raw)[1];
                raw[second + 16] ^= 0xFF;
                fs::write(&path, raw).unwrap();

                let run_open = |fail: bool| {
                    let cat = dir.open();
                    cat.adopt_legacy_custom_seq("events", max_seq, Some(uuid), true).unwrap();
                    cat.heal_stale_custom_cursors("events", max_seq, Some(uuid), true).unwrap();
                    if damage_of(&cat, EVENT_VIEW).1 == Some(FileDamage::CatchUp) || uuid != EVENTS_UUID
                    {
                        let steps = BTreeMap::new();
                        if !rows.is_empty() {
                            cat.reconcile_custom_table_rows("events", &rows, &[], &steps, true)
                                .unwrap();
                            if fail {
                                // The open ends before the reconciliation does.
                                return cat;
                            }
                        }
                        cat.reconcile_custom_table_rows("events", &[], &updates, &steps, true)
                            .unwrap();
                    }
                    cat
                };
                if failed_write {
                    let cat = run_open(true);
                    if !rows.is_empty() {
                        assert_refused(&cat, EVENT_VIEW, &format!("{tag}, unfinished open"));
                    }
                }
                for open in 1..=3 {
                    let cat = run_open(false);
                    let phase = format!("{tag}, open {open}");
                    if exact {
                        assert_eq!(damage_of(&cat, EVENT_VIEW), (false, None), "{phase}");
                        assert_eq!(
                            read_counts(&cat, EVENT_VIEW).unwrap(),
                            [("early".to_string(), 2), ("late".to_string(), 2)],
                            "{phase}"
                        );
                    } else {
                        assert_refused(&cat, EVENT_VIEW, &phase);
                        assert_eq!(
                            damage_of(&cat, EVENT_VIEW),
                            (true, Some(FileDamage::Rebuild)),
                            "{phase}"
                        );
                    }
                }
            }
        }
    }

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
    fn span_view_attribute_matches_can_overlap_and_include_scope() {
        let def = MaterializedViewDef::new(
            "overlap",
            MvSourceTable::Spans,
            None,
            vec![MvGroupKey::Column("xa.a.a".into())],
            None,
            vec![MvAggregateSpec::new("cnt", MvAggregateFunc::Count, "*")],
        );
        let mentions = |key: &str, scope: bool| {
            MaterializedViewCatalog::span_defs_reference_any_key(std::iter::once(&def), &[key], scope)
        };
        // A rejected match at a non-boundary must not hide an overlapping one.
        assert!(mentions("a.a", false));
        assert!(!mentions("a.a.a", false));
        let mut scoped = def.clone();
        scoped.rls_filters = vec![("project_id".into(), "acme".into())];
        let scope = |include: bool| {
            MaterializedViewCatalog::span_defs_reference_any_key(
                std::iter::once(&scoped),
                &["project_id"],
                include,
            )
        };
        assert!(scope(true));
        assert!(!scope(false));
    }

    #[test]
    fn equal_version_span_rewrite_retracts_and_replaces_while_identical_retry_is_noop() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_mv_eqver_unit_{}",
            SpanId::new_random().to_hex()
        ));
        let cat = MaterializedViewCatalog::open(&dir).unwrap();
        let def = MaterializedViewDef::new(
            "mv_eqver",
            MvSourceTable::Spans,
            None,
            vec![MvGroupKey::Column("name".into())],
            None,
            vec![
                MvAggregateSpec::new("cnt", MvAggregateFunc::Count, "*"),
                MvAggregateSpec::new("sum_cost", MvAggregateFunc::Sum, "cost_usd"),
            ],
        );
        cat.create_mv(def, false).unwrap();

        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let make = |name: &str, cost: f64, ver: i64, del: bool| {
            let mut sp = Span {
                trace_id: tid,
                span_id: sid,
                name: name.to_string(),
                cost_usd: cost,
                kind: SpanKind::Llm,
                status: SpanStatus::Ok,
                start_ns: 1_770_000_000_000_000_000,
                end_ns: 1_770_000_000_001_000_000,
                ..Span::default()
            };
            sp.attributes.insert("_version".into(), JsonValue::Int(ver));
            if del {
                sp.attributes.insert("is_deleted".into(), JsonValue::Int(1));
            }
            sp
        };

        assert_eq!(cat.on_spans_ingested(&[make("c_first", 10.0, 7, false)]).unwrap(), 1);
        // Exact identical retry at equal version -> 0 updates, no retraction flag.
        assert_eq!(cat.on_spans_ingested(&[make("c_first", 10.0, 7, false)]).unwrap(), 0);
        // Equal-version rewrite changing group and sum -> retracts c_first, applies c_second.
        assert_eq!(cat.on_spans_ingested(&[make("c_second", 25.0, 7, false)]).unwrap(), 1);
        let rows = cat.query_mv_rows("mv_eqver").unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].group_keys["name"].as_str(), Some("c_second"));
        assert_eq!(rows[0].values["cnt"].as_u64(), Some(1));
        assert!((rows[0].values["sum_cost"].as_f64().unwrap() - 25.0).abs() < 1e-9);

        // Equal-version tombstone beats live row; equal-version live after tombstone is ignored.
        assert_eq!(cat.on_spans_ingested(&[make("c_tomb", 0.0, 7, true)]).unwrap(), 1);
        assert!(cat.query_mv_rows("mv_eqver").unwrap().is_empty());
        assert_eq!(cat.on_spans_ingested(&[make("c_ghost", 99.0, 7, false)]).unwrap(), 0);
        assert!(cat.query_mv_rows("mv_eqver").unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn identical_retry_preserves_non_retractable_mvs_and_global_mv_retraction_follows_apply_level() {
        use crate::cluster::apply_level::{
            ApplyLevelScope, LEVEL_EQUAL_VERSION_SPAN_REPLACE, LEVEL_GLOBAL_MV_RETRACTION,
        };

        let dir = std::env::temp_dir().join(format!(
            "tdb_mv_nonretract_global_{}",
            SpanId::new_random().to_hex()
        ));
        let cat = MaterializedViewCatalog::open(&dir).unwrap();

        // 1. Non-retractable MV (quantile / min / max / uniq / argMax / argMin):
        //    identical retries at equal version MUST be strict no-ops (zero double-counting,
        //    `has_retraction == false`).
        cat.create_mv(
            MaterializedViewDef::new(
                "mv_nonretract",
                MvSourceTable::Spans,
                None,
                vec![MvGroupKey::Column("model".into())],
                None,
                vec![
                    MvAggregateSpec::new("cnt", MvAggregateFunc::Count, "*"),
                    MvAggregateSpec::new("sum_cost", MvAggregateFunc::Sum, "cost_usd"),
                    MvAggregateSpec::new("min_cost", MvAggregateFunc::Min, "cost_usd"),
                    MvAggregateSpec::new("max_cost", MvAggregateFunc::Max, "cost_usd"),
                    MvAggregateSpec::new("uniq_u", MvAggregateFunc::Uniq, "user_id"),
                    MvAggregateSpec::new("p50_cost", MvAggregateFunc::Quantile(0.5), "cost_usd"),
                    MvAggregateSpec::new(
                        "top_name",
                        MvAggregateFunc::ArgMax {
                            arg_expr: "cost_usd".into(),
                        },
                        "name",
                    ),
                ],
            ),
            false,
        )
        .unwrap();

        let tid = TraceId::new_random();
        let s1_id = SpanId::new_random();
        let s2_id = SpanId::new_random();
        let s3_id = SpanId::new_random();
        let make = |sid: SpanId, name: &str, user: &str, cost: f64, ver: i64| {
            let mut sp = Span {
                trace_id: tid,
                span_id: sid,
                model: "gpt-4o".into(),
                name: name.into(),
                user_id: user.into(),
                cost_usd: cost,
                kind: SpanKind::Llm,
                status: SpanStatus::Ok,
                start_ns: 1_770_000_000_000_000_000,
                end_ns: 1_770_000_000_001_000_000,
                ..Span::default()
            };
            sp.attributes.insert("_version".into(), JsonValue::Int(ver));
            sp
        };

        let sp1 = make(s1_id, "low", "u1", 10.0, 7);
        let sp2 = make(s2_id, "mid", "u2", 100.0, 7);
        let sp3 = make(s3_id, "high", "u3", 200.0, 7);
        assert_eq!(cat.on_spans_ingested(&[sp1.clone(), sp2, sp3]).unwrap(), 3);

        // Retry `sp1` five times identically: if DDSketch double-counted it, p50 would collapse
        // from ~100.0 down to ~10.0 and `has_retraction` would flip true.
        for _ in 0..5 {
            assert_eq!(cat.on_spans_ingested(std::slice::from_ref(&sp1)).unwrap(), 0);
        }
        {
            let guard = cat.mvs.read().unwrap();
            assert!(
                !guard.views["mv_nonretract"].has_retraction,
                "identical retry on non-retractable MV must not set has_retraction"
            );
        }
        let rows = cat.query_mv_rows("mv_nonretract").unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].values["cnt"].as_u64(), Some(3));
        assert!((rows[0].values["sum_cost"].as_f64().unwrap() - 310.0).abs() < 1e-9);
        assert!((rows[0].values["min_cost"].as_f64().unwrap() - 10.0).abs() < 1e-9);
        assert!((rows[0].values["max_cost"].as_f64().unwrap() - 200.0).abs() < 1e-9);
        assert_eq!(rows[0].values["uniq_u"].as_u64(), Some(3));
        let p50 = rows[0].values["p50_cost"].as_f64().unwrap();
        assert!(
            p50 > 80.0 && p50 < 120.0,
            "identical retries must not double-count quantile sketch (got p50={p50})"
        );
        assert_eq!(rows[0].values["top_name"].as_str(), Some("high"));

        // A genuinely changed equal-version write DOES update and retract.
        assert_eq!(
            cat.on_spans_ingested(&[make(s1_id, "low_upd", "u4", 50.0, 7)])
                .unwrap(),
            1
        );
        let rows = cat.query_mv_rows("mv_nonretract").unwrap();
        assert_eq!(rows[0].values["cnt"].as_u64(), Some(3));
        assert!((rows[0].values["sum_cost"].as_f64().unwrap() - 350.0).abs() < 1e-9);

        // 2. Global (no GROUP BY) MV retraction follows `LEVEL_GLOBAL_MV_RETRACTION`:
        cat.create_mv(
            MaterializedViewDef::new(
                "mv_global",
                MvSourceTable::Spans,
                None,
                Vec::new(),
                None,
                vec![
                    MvAggregateSpec::new("cnt", MvAggregateFunc::Count, "*"),
                    MvAggregateSpec::new("sum_cost", MvAggregateFunc::Sum, "cost_usd"),
                ],
            ),
            false,
        )
        .unwrap();
        let g_sid = SpanId::new_random();
        assert_eq!(
            cat.on_spans_ingested(&[make(g_sid, "g1", "u1", 10.0, 1)])
                .unwrap(),
            2
        );
        // Below `LEVEL_GLOBAL_MV_RETRACTION`: preserves level-1 early return on empty group_key.
        {
            let _lvl = ApplyLevelScope::enter(LEVEL_GLOBAL_MV_RETRACTION - 1);
            assert_eq!(
                cat.on_spans_ingested(&[make(g_sid, "g2", "u1", 20.0, 2)])
                    .unwrap(),
                2
            );
        }
        let g_rows = cat.query_mv_rows("mv_global").unwrap();
        assert_eq!(g_rows[0].values["cnt"].as_u64(), Some(2));
        assert!((g_rows[0].values["sum_cost"].as_f64().unwrap() - 30.0).abs() < 1e-9);

        // At `LEVEL_GLOBAL_MV_RETRACTION` / `LEVEL_EQUAL_VERSION_SPAN_REPLACE`: retracts cleanly.
        {
            let _lvl =
                ApplyLevelScope::enter(LEVEL_GLOBAL_MV_RETRACTION.max(LEVEL_EQUAL_VERSION_SPAN_REPLACE));
            assert_eq!(
                cat.on_spans_ingested(&[make(g_sid, "g2_eq", "u1", 40.0, 2)])
                    .unwrap(),
                2
            );
        }
        let g_rows = cat.query_mv_rows("mv_global").unwrap();
        assert_eq!(g_rows[0].values["cnt"].as_u64(), Some(2));
        assert!((g_rows[0].values["sum_cost"].as_f64().unwrap() - 50.0).abs() < 1e-9);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pre_upgrade_dev_mv_nonretractable_change_fails_closed_after_restart() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_mv_preupgrade_change_{}",
            SpanId::new_random().to_hex()
        ));
        let tid = TraceId::new_random();
        let s1_id = SpanId::new_random();
        let make = |sid: SpanId, user: &str, cost: f64| {
            let mut sp = Span {
                trace_id: tid,
                span_id: sid,
                model: "gpt-4o".into(),
                user_id: user.into(),
                cost_usd: cost,
                kind: SpanKind::Llm,
                status: SpanStatus::Ok,
                start_ns: 1_770_000_000_000_000_000,
                end_ns: 1_770_000_000_001_000_000,
                ..Span::default()
            };
            sp.attributes.insert("_version".into(), JsonValue::Int(7));
            sp
        };
        let sp1 = make(s1_id, "u1", 10.0);

        {
            let cat = MaterializedViewCatalog::open(&dir).unwrap();
            // MV with ONLY non-retractable aggregates (no Sum/Avg): if a legacy record's `None`
            // slot were treated as unconditionally equal, a real equal-version change to `cost_usd`
            // or `user_id` would be silently hidden!
            cat.create_mv(
                MaterializedViewDef::new(
                    "mv_preupgrade",
                    MvSourceTable::Spans,
                    None,
                    vec![MvGroupKey::Column("model".into())],
                    None,
                    vec![
                        MvAggregateSpec::new("cnt", MvAggregateFunc::Count, "*"),
                        MvAggregateSpec::new("min_cost", MvAggregateFunc::Min, "cost_usd"),
                        MvAggregateSpec::new("max_cost", MvAggregateFunc::Max, "cost_usd"),
                        MvAggregateSpec::new("uniq_u", MvAggregateFunc::Uniq, "user_id"),
                    ],
                ),
                false,
            )
            .unwrap();
            assert_eq!(cat.on_spans_ingested(&[sp1]).unwrap(), 1);

            // Simulate pre-upgrade on-disk `SeenSpanRecord` format: flags bit 1 = 0
            // (`has_full_contribs = false`) and `None` in every non-retractable contrib slot,
            // then checkpoint to SST on disk.
            {
                let mut guard = cat.mvs.write().unwrap();
                let mv = guard.views.get_mut("mv_preupgrade").unwrap();
                for rec in mv.seen_store.mem.values_mut() {
                    rec.has_full_contribs = false;
                    for slot in rec.contribs.iter_mut().skip(1) {
                        *slot = None;
                    }
                }
            }
            cat.checkpoint_one("mv_preupgrade", None).unwrap();
        }

        // Reopen after upgrade and apply a genuinely CHANGED equal-version write (cost_usd: 10 ->
        // 50, user_id: u1 -> u2): must NOT be hidden as a no-op; must set `has_retraction = true`
        // (disqualifying stale min/max/uniq from transparent rewrite) and update max_cost.
        let reopened = MaterializedViewCatalog::open(&dir).unwrap();
        assert_eq!(
            reopened
                .on_spans_ingested(&[make(s1_id, "u2", 50.0)])
                .unwrap(),
            1,
            "changed equal-version write on pre-upgrade non-retractable MV must not be skipped"
        );
        {
            let guard = reopened.mvs.read().unwrap();
            assert!(
                guard.views["mv_preupgrade"].has_retraction,
                "changed equal-version write on pre-upgrade non-retractable MV must set has_retraction"
            );
        }
        let rows = reopened.query_mv_rows("mv_preupgrade").unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].values["cnt"].as_u64(), Some(1));
        assert!((rows[0].values["max_cost"].as_f64().unwrap() - 50.0).abs() < 1e-9);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tra278_reads_and_score_writes_continue_during_checkpoint() {
        use std::{sync::mpsc, thread, time::Duration};
        let dir = std::env::temp_dir().join(format!("tra278_lock_{}", SpanId::new_random().to_hex()));
        let cat = MaterializedViewCatalog::open(&dir).unwrap().with_checkpoint_every(1);
        for (name, source, field) in [
            ("span_mv", MvSourceTable::Spans, "model"),
            ("score_mv", MvSourceTable::Scores, "name"),
        ] {
            cat.create_mv(MaterializedViewDef::new(
                name, source, None, vec![MvGroupKey::Column(field.into())], None,
                vec![MvAggregateSpec::new("cnt", MvAggregateFunc::Count, "*")],
            ), false).unwrap();
        }
        let score = EvalScore::from_json(&json::parse(
            r#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","score_id":"s","name":"ok","value":1}"#
        ).unwrap()).unwrap();
        let (blocked, wait) = mpsc::channel();
        let (release, resume) = mpsc::channel();
        let (done, result) = mpsc::channel();
        thread::scope(|scope| {
            let cat = &cat;
            scope.spawn(move || {
                SEEN_WRITE_HOOK.with(|hook| hook.replace(Some(Box::new(move || {
                    blocked.send(()).unwrap();
                    let _ = resume.recv_timeout(Duration::from_secs(10));
                }))));
                let row = mk_lww_span(TraceId([1;16]), SpanId([1;8]), "p", 1., 1, false);
                assert_eq!(cat.on_spans_ingested(&[row]).unwrap(), 1);
            });
            wait.recv_timeout(Duration::from_secs(5)).unwrap();
            scope.spawn(move || {
                assert_eq!(cat.query_mv_rows("span_mv").unwrap().len(), 1);
                assert_eq!(cat.on_scores_ingested(&[score]).unwrap(), 1);
                done.send(()).unwrap();
            });
            let complete = result.recv_timeout(Duration::from_secs(5));
            release.send(()).unwrap();
            complete.unwrap();
        });
        drop(cat);
        let cat = MaterializedViewCatalog::open(&dir).unwrap();
        for name in ["span_mv", "score_mv"] {
            assert_eq!(cat.query_mv_rows(name).unwrap()[0].values["cnt"].as_u64(), Some(1));
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn tra278_erasure_rebuild_releases_registry_during_scan() {
        use std::{sync::mpsc, thread, time::Duration};
        let dir = std::env::temp_dir().join(format!("tra278_rebuild_{}", SpanId::new_random().to_hex()));
        let cat = MaterializedViewCatalog::open(&dir).unwrap().with_checkpoint_every(1);
        for (name, source, field) in [
            ("span_mv", MvSourceTable::Spans, "project_id"),
            ("score_mv", MvSourceTable::Scores, "name"),
        ] {
            cat.create_mv(MaterializedViewDef::new(
                name, source, None, vec![MvGroupKey::Column(field.into())], None,
                vec![MvAggregateSpec::new("cnt", MvAggregateFunc::Count, "*")],
            ), false).unwrap();
        }
        let erased = mk_lww_span(TraceId([1; 16]), SpanId([1; 8]), "gone", 1., 1, false);
        let kept = mk_lww_span(TraceId([2; 16]), SpanId([2; 8]), "kept", 1., 1, false);
        assert_eq!(cat.on_spans_ingested(&[erased, kept.clone()]).unwrap(), 2);
        let score = EvalScore::from_json(&json::parse(
            r#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","score_id":"s","name":"ok","value":1}"#
        ).unwrap()).unwrap();
        // The engine sets the marker before erasing, which fences span-view reads.
        cat.set_span_rebuild_pending(true);
        let (done, result) = mpsc::channel();
        thread::scope(|scope| {
            let cat = &cat;
            let mut during = None;
            cat.rebuild_span_views(None, |update, _| {
                // Score views stay readable and writable while the span scan runs.
                scope.spawn(move || {
                    let fenced = cat.query_mv_rows("span_mv").is_err();
                    let rows = cat.query_mv_rows("score_mv").unwrap().len();
                    let scored = cat.on_scores_ingested(&[score]).unwrap();
                    done.send((fenced, rows, scored)).unwrap();
                });
                during = Some(result.recv_timeout(Duration::from_secs(5)));
                update(crate::engine::lww_tombstones::SpanRebuildInput::Spans {
                    spans: &[kept],
                    prior_marks: None,
                })
            }).unwrap();
            assert_eq!(during.unwrap().unwrap(), (true, 0, 1));
        });
        cat.set_span_rebuild_pending(false);
        drop(cat);
        let cat = MaterializedViewCatalog::open(&dir).unwrap();
        let rows = cat.query_mv_rows("span_mv").unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].group_keys["project_id"], JsonValue::String("kept".into()));
        assert_eq!(rows[0].values["cnt"].as_u64(), Some(1));
        assert_eq!(cat.query_mv_rows("score_mv").unwrap()[0].values["cnt"].as_u64(), Some(1));
        fs::remove_dir_all(dir).unwrap();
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

    #[test]
    fn test_tra53_unbounded_lww_seen_spans_250k_exact_retraction_and_reopen() {
        // N = 250,000 exceeds both the historical 200,000 cap (+50,000) and the 65,536
        // in-memory spill threshold (nearly 4x), forcing multiple disk SST spills & merges.
        let n: usize = 250_000;
        let chunk_size: usize = 50_000;
        let tid = TraceId([0x53; 16]);

        let make_batch = |start: usize, end: usize, version: u64, deleted: bool| -> Vec<Span> {
            let mut batch = Vec::with_capacity(end - start);
            for i in start..end {
                let sid = SpanId((i as u64 + 1).to_be_bytes());
                batch.push(mk_lww_span(tid, sid, "p", 1.0, version, deleted));
            }
            batch
        };

        let make_def = || {
            MaterializedViewDef::new(
                "mv_tra53_lww",
                MvSourceTable::Spans,
                None,
                vec![MvGroupKey::Column("project_id".into())],
                None,
                vec![
                    MvAggregateSpec::new("cnt", MvAggregateFunc::Count, "*"),
                    MvAggregateSpec::new("sum_cost", MvAggregateFunc::Sum, "cost"),
                ],
            )
        };

        let assert_exact_counts = |cat: &MaterializedViewCatalog, label: &str| {
            let rows = cat.query_mv_rows("mv_tra53_lww").unwrap();
            assert_eq!(rows.len(), 1, "{label}: expected 1 group");
            assert_eq!(
                rows[0].group_keys["project_id"],
                JsonValue::String("p".into())
            );
            let cnt = rows[0].values["cnt"].as_u64().unwrap();
            let sum = rows[0].values["sum_cost"].as_f64().unwrap();
            assert_eq!(cnt, n as u64, "{label}: expected exact cnt == {n}, got {cnt}");
            assert!(
                (sum - n as f64).abs() < 1e-6,
                "{label}: expected exact sum == {n}, got {sum}"
            );
        };

        // Catalog A: Steps 1 -> 2 -> 3 -> 4 -> 5 (reopen after full tombstone).
        let dir_a = std::env::temp_dir().join(format!(
            "tdb_tra53_a_{}",
            SpanId::new_random().to_hex()
        ));
        {
            let cat = MaterializedViewCatalog::open(&dir_a).unwrap();
            cat.create_mv(make_def(), false).unwrap();

            // Step 1: Ingest N distinct keys at v1 into one group -> cnt == N, sum == N.
            for start in (0..n).step_by(chunk_size) {
                let batch = make_batch(start, (start + chunk_size).min(n), 1, false);
                cat.on_spans_ingested(&batch).unwrap();
            }
            assert_exact_counts(&cat, "step1_v1");

            // Step 2: Re-send all N at v2 -> cnt == N, sum == N (no double counting!).
            for start in (0..n).step_by(chunk_size) {
                let batch = make_batch(start, (start + chunk_size).min(n), 2, false);
                cat.on_spans_ingested(&batch).unwrap();
            }
            assert_exact_counts(&cat, "step2_v2_update");

            // Step 3: Re-send all N at v2 again (identical retry) -> 0 updates, no change.
            let mut retry_updates = 0usize;
            for start in (0..n).step_by(chunk_size) {
                let batch = make_batch(start, (start + chunk_size).min(n), 2, false);
                retry_updates += cat.on_spans_ingested(&batch).unwrap();
            }
            assert_eq!(retry_updates, 0, "step3_v2_retry must be strictly idempotent");
            assert_exact_counts(&cat, "step3_v2_retry");

            // Step 4: Tombstone all N at v3 -> the group is completely gone.
            for start in (0..n).step_by(chunk_size) {
                let batch = make_batch(start, (start + chunk_size).min(n), 3, true);
                cat.on_spans_ingested(&batch).unwrap();
            }
            let rows = cat.query_mv_rows("mv_tra53_lww").unwrap();
            assert!(
                rows.is_empty(),
                "step4_v3_tombstone: group must be gone, got {} rows",
                rows.len()
            );
        }

        // Step 5a: Reopen Catalog A from disk and re-assert step 4 (+ stale v2 cannot resurrect).
        {
            let cat = MaterializedViewCatalog::open(&dir_a).unwrap();
            let rows = cat.query_mv_rows("mv_tra53_lww").unwrap();
            assert!(
                rows.is_empty(),
                "step5a_reopen_after_tombstone: group must remain gone"
            );
            // A stale v2 retry of the very first key (evicted in old code) must be ignored!
            let stale = make_batch(0, 10, 2, false);
            assert_eq!(cat.on_spans_ingested(&stale).unwrap(), 0);
            assert!(cat.query_mv_rows("mv_tra53_lww").unwrap().is_empty());
        }
        let _ = fs::remove_dir_all(&dir_a);

        // Step 5b: Fresh Catalog B: run steps 1-3, reopen from disk, re-assert cnt == N & sum == N.
        let dir_b = std::env::temp_dir().join(format!(
            "tdb_tra53_b_{}",
            SpanId::new_random().to_hex()
        ));
        {
            let cat = MaterializedViewCatalog::open(&dir_b).unwrap();
            cat.create_mv(make_def(), false).unwrap();

            for start in (0..n).step_by(chunk_size) {
                cat.on_spans_ingested(&make_batch(start, (start + chunk_size).min(n), 1, false))
                    .unwrap();
            }
            for start in (0..n).step_by(chunk_size) {
                cat.on_spans_ingested(&make_batch(start, (start + chunk_size).min(n), 2, false))
                    .unwrap();
            }
            for start in (0..n).step_by(chunk_size) {
                assert_eq!(
                    cat.on_spans_ingested(&make_batch(
                        start,
                        (start + chunk_size).min(n),
                        2,
                        false
                    ))
                    .unwrap(),
                    0
                );
            }
            assert_exact_counts(&cat, "catalog_b_before_reopen");
        }
        {
            let cat = MaterializedViewCatalog::open(&dir_b).unwrap();
            assert_exact_counts(&cat, "catalog_b_after_reopen");
            // Post-reopen v2 retry and v3 update on earliest keys must remain exact!
            assert_eq!(cat.on_spans_ingested(&make_batch(0, 100, 2, false)).unwrap(), 0);
            assert_exact_counts(&cat, "catalog_b_after_reopen_retry");
            cat.on_spans_ingested(&make_batch(0, 100, 3, true)).unwrap();
            let rows = cat.query_mv_rows("mv_tra53_lww").unwrap();
            assert_eq!(
                rows[0].values["cnt"].as_u64().unwrap(),
                (n - 100) as u64
            );
        }
        let _ = fs::remove_dir_all(&dir_b);
    }

    #[test]
    fn test_tra53_seen_sst_kms_aead_and_tamper_fail_closed() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_tra53_kms_{}",
            SpanId::new_random().to_hex()
        ));
        let kr = KeyRing::new(1, [0x42u8; 32]);
        let tid = TraceId([0x99; 16]);
        let def = MaterializedViewDef::new(
            "mv_kms_seen",
            MvSourceTable::Spans,
            None,
            vec![MvGroupKey::Column("project_id".into())],
            None,
            vec![
                MvAggregateSpec::new("cnt", MvAggregateFunc::Count, "*"),
                MvAggregateSpec::new("sum_cost", MvAggregateFunc::Sum, "cost"),
            ],
        );

        {
            let cat = MaterializedViewCatalog::open_with_keyring(&dir, Some(kr.clone())).unwrap();
            cat.create_mv(def, false).unwrap();
            let batch: Vec<Span> = (0..1_000u64)
                .map(|i| mk_lww_span(tid, SpanId((i + 1).to_be_bytes()), "p", 1.0, 1, false))
                .collect();
            cat.on_spans_ingested(&batch).unwrap();
            cat.flush().unwrap();
        }

        // Reopen with valid KeyRing -> updates & retries must remain exact.
        {
            let cat = MaterializedViewCatalog::open_with_keyring(&dir, Some(kr.clone())).unwrap();
            let batch_v2: Vec<Span> = (0..1_000u64)
                .map(|i| mk_lww_span(tid, SpanId((i + 1).to_be_bytes()), "p", 2.0, 2, false))
                .collect();
            cat.on_spans_ingested(&batch_v2).unwrap();
            let rows = cat.query_mv_rows("mv_kms_seen").unwrap();
            assert_eq!(rows[0].values["cnt"].as_u64(), Some(1_000));
            assert!(
                (rows[0].values["sum_cost"].as_f64().unwrap() - 2_000.0).abs() < 1e-6
            );
            cat.flush().unwrap();
        }

        // Verify SST bytes are genuinely AEAD-encrypted (BOTH first data block AND index)!
        // With tiered seen-span runs, pick the newest run deterministically so
        // directory entry order cannot pick a shadowed older run.
        let sst_path = fs::read_dir(dir.join("mv_states"))
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("mv_kms_seen.seen.") && n.ends_with(".sst"))
            })
            .max_by_key(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .and_then(|n| n.strip_prefix("mv_kms_seen.seen."))
                    .and_then(|n| n.strip_suffix(".sst"))
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0)
            })
            .expect("encrypted seen SST file must exist");
        let orig_bytes = fs::read(&sst_path).unwrap();
        let sst_seq = u64::from_le_bytes(orig_bytes[8..16].try_into().unwrap());
        let ftr = &orig_bytes[orig_bytes.len() - 24..];
        let idx_off = u64::from_le_bytes(ftr[0..8].try_into().unwrap()) as usize;
        let idx_len = u64::from_le_bytes(ftr[8..16].try_into().unwrap()) as usize;
        assert!(
            is_aead_envelope(&orig_bytes[16..idx_off]),
            "seen SST data block 0 MUST be an AEAD envelope"
        );
        assert!(
            is_aead_envelope(&orig_bytes[idx_off..idx_off + idx_len]),
            "seen SST index MUST be an AEAD envelope"
        );

        // Directly exercise the SST no-key branch (`SeenSstHandle::open(..., None)`) without
        // failing on encrypted `mv_catalog.json` first!
        let no_key_err = SeenSstHandle::open("mv_kms_seen", sst_path.clone(), sst_seq, None)
            .expect_err("encrypted SeenSstHandle::open without KeyRing MUST fail closed");
        assert!(
            no_key_err.to_string().contains("no KMS KeyRing"),
            "unexpected no-key SST error: {no_key_err}"
        );
        assert!(MaterializedViewCatalog::open_with_keyring(&dir, None).is_err());

        // Flip a byte strictly inside data block 0 (offset 16 + 10) and assert lookup/ingest
        // fails closed with `Err` (NOT discarded with `let _`)!
        let mut blk_tamper = orig_bytes.clone();
        blk_tamper[16 + 10] ^= 0xFF;
        fs::write(&sst_path, &blk_tamper).unwrap();
        let cat_blk = MaterializedViewCatalog::open_with_keyring(&dir, Some(kr.clone()))
            .expect("open with intact index + tampered block 0");
        let probe = vec![mk_lww_span(
            tid,
            SpanId(1u64.to_be_bytes()),
            "p",
            3.0,
            3,
            false,
        )];
        let blk_err = cat_blk
            .on_spans_ingested(&probe)
            .expect_err("mid-file SST data block byte flip MUST fail closed with Err");
        let blk_msg = blk_err.to_string().to_ascii_lowercase();
        assert!(
            blk_msg.contains("crc") || blk_msg.contains("aead") || blk_msg.contains("decrypt") || blk_msg.contains("corrupt"),
            "unexpected tampered SST block error: {blk_err}"
        );

        // Flip a byte inside the index and verify open fails closed!
        let mut idx_tamper = orig_bytes;
        idx_tamper[idx_off + 10] ^= 0xAA;
        fs::write(&sst_path, &idx_tamper).unwrap();
        assert!(MaterializedViewCatalog::open_with_keyring(&dir, Some(kr)).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_tra53_legacy_200k_seen_map_invalidates_coverage_and_corrupt_plaintext_sst_quarantines() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_tra53_legacy_and_quarantine_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        let def = MaterializedViewDef::new(
            "mv_up",
            MvSourceTable::Spans,
            None,
            vec![MvGroupKey::Column("project_id".into())],
            None,
            vec![MvAggregateSpec::new("cnt", MvAggregateFunc::Count, "1")],
        );

        // 1. Legacy `.bin` with `seen_sst_seq = 0` and 200,000 entries in `seen` -> MUST mark
        //    `coverage_valid = false` on upgrade!
        {
            let mut loaded = LoadedMv::new(def.clone());
            let mut seen_obj = BTreeMap::new();
            for i in 0..200_000u32 {
                let mut rec_m = BTreeMap::new();
                rec_m.insert("g".into(), JsonValue::String("p".into()));
                rec_m.insert("v".into(), JsonValue::Int(1));
                rec_m.insert("d".into(), JsonValue::Bool(false));
                rec_m.insert("n".into(), JsonValue::Array(Vec::new()));
                seen_obj.insert(format!("k{i}"), JsonValue::Object(rec_m));
            }
            let mut root = BTreeMap::new();
            root.insert("mv".into(), JsonValue::String("mv_up".into()));
            root.insert("checkpoint_wal_seq".into(), JsonValue::Int(1));
            root.insert("coverage_valid".into(), JsonValue::Bool(true));
            root.insert("groups".into(), JsonValue::Array(Vec::new()));
            root.insert("seen".into(), JsonValue::Object(seen_obj));
            let payload = JsonValue::Object(root).to_canonical_string().into_bytes();
            let crc = crc32c(&payload);
            let mut bin = Vec::with_capacity(28 + payload.len());
            bin.extend_from_slice(MV_STATE_MAGIC);
            bin.extend_from_slice(&MV_STATE_VERSION_V3.to_le_bytes());
            bin.extend_from_slice(&1u64.to_le_bytes());
            bin.extend_from_slice(&(payload.len() as u64).to_le_bytes());
            bin.extend_from_slice(&crc.to_le_bytes());
            bin.extend_from_slice(&payload);

            loaded.load_state_bin(&bin).expect("load legacy 200k state");
            assert!(
                !loaded.coverage_valid,
                "legacy MV with >=200,000 inline seen entries MUST invalidate coverage_valid!"
            );
            assert!(
                loaded.state_corrupt,
                "legacy MV with >=200,000 inline seen entries MUST refuse direct reads"
            );
        }

        // 2. Missing or corrupt plaintext `.seen.*.sst` MUST quarantine & invalidate on open
        //    without aborting `MaterializedViewCatalog::open`!
        let tid = TraceId::new_random();
        {
            let cat = MaterializedViewCatalog::open(&dir).unwrap();
            cat.create_mv(def, false).unwrap();
            let batch: Vec<Span> = (0..100u64)
                .map(|i| mk_lww_span(tid, SpanId((i + 1).to_be_bytes()), "p", 1.0, 1, false))
                .collect();
            cat.on_spans_ingested(&batch).unwrap();
            cat.flush().unwrap();
        }
        let sst_path = fs::read_dir(dir.join("mv_states"))
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("mv_up.seen.") && n.ends_with(".sst"))
            })
            .expect("plaintext seen SST must exist");
        fs::remove_file(&sst_path).unwrap();

        let cat2 = MaterializedViewCatalog::open(&dir)
            .expect("missing plaintext seen SST must quarantine/invalidate instead of aborting open");
        assert!(
            !cat2.is_span_coverage_valid(),
            "quarantined MV must have span_coverage_valid = false"
        );
        assert!(
            cat2.query_mv_rows("mv_up")
                .is_err_and(|e| e.to_string().contains("corrupted or incomplete state")),
            "MV quarantined on open must refuse direct reads"
        );

        // 3. Corrupt plaintext SST block during ingest MUST quarantine & invalidate coverage
        //    instead of breaking future ingests!
        let dir2 = std::env::temp_dir().join(format!(
            "tdb_tra53_corrupt_ingest_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir2);
        {
            let def2 = MaterializedViewDef::new(
                "mv_up2",
                MvSourceTable::Spans,
                None,
                vec![MvGroupKey::Column("project_id".into())],
                None,
                vec![MvAggregateSpec::new("cnt", MvAggregateFunc::Count, "1")],
            );
            let cat = MaterializedViewCatalog::open(&dir2).unwrap();
            cat.create_mv(def2, false).unwrap();
            let batch: Vec<Span> = (0..100u64)
                .map(|i| mk_lww_span(tid, SpanId((i + 1).to_be_bytes()), "p", 1.0, 1, false))
                .collect();
            cat.on_spans_ingested(&batch).unwrap();
            cat.flush().unwrap();

            let sst2 = fs::read_dir(dir2.join("mv_states"))
                .unwrap()
                .flatten()
                .map(|e| e.path())
                .find(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("mv_up2.seen.") && n.ends_with(".sst"))
                })
                .expect("plaintext seen SST must exist for mv_up2");
            let mut raw = fs::read(&sst2).unwrap();
            raw[16 + 10] ^= 0xFF; // corrupt block 0 payload/CRC
            fs::write(&sst2, &raw).unwrap();

            // Reopen (index intact) and ingest an update touching block 0 -> must quarantine
            // without returning Err, and mark coverage invalid!
            drop(cat);
            let cat_re = MaterializedViewCatalog::open(&dir2).unwrap();
            let upd = vec![mk_lww_span(
                tid,
                SpanId(1u64.to_be_bytes()),
                "p",
                2.0,
                2,
                false,
            )];
            cat_re
                .on_spans_ingested(&upd)
                .expect("corrupt plaintext SST block during ingest must quarantine instead of failing ingest");
            assert!(
                !cat_re.is_span_coverage_valid(),
                "corrupt plaintext SST quarantine during ingest must invalidate coverage_valid"
            );
            assert!(
                cat_re
                    .query_mv_rows("mv_up2")
                    .is_err_and(|e| e.to_string().contains("corrupted or incomplete state")),
                "MV quarantined during ingest must refuse direct reads"
            );
        }
        let _ = fs::remove_dir_all(&dir2);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Inline `seen` records as pre-SST builds wrote them, keyed `k{first}..k{first + n - 1}`.
    fn legacy_seen_obj(first: u32, n: u32) -> BTreeMap<String, JsonValue> {
        (first..first + n)
            .map(|i| {
                let mut rec = BTreeMap::new();
                rec.insert("g".into(), JsonValue::String("p".into()));
                rec.insert("v".into(), JsonValue::Int(1));
                rec.insert("d".into(), JsonValue::Bool(false));
                rec.insert("n".into(), JsonValue::Array(Vec::new()));
                (format!("k{i}"), JsonValue::Object(rec))
            })
            .collect()
    }

    /// A pre-SST v3 `.bin` checkpoint (no `seen_sst_seq`) whose inline `seen` map holds `n_seen`.
    fn legacy_seen_state_bin(mv: &str, wal_seq: u64, n_seen: u32) -> Vec<u8> {
        let mut root = BTreeMap::new();
        root.insert("mv".into(), JsonValue::String(mv.into()));
        root.insert("checkpoint_wal_seq".into(), JsonValue::Int(wal_seq as i64));
        root.insert("coverage_valid".into(), JsonValue::Bool(true));
        root.insert("groups".into(), JsonValue::Array(Vec::new()));
        root.insert("seen".into(), JsonValue::Object(legacy_seen_obj(0, n_seen)));
        let payload = JsonValue::Object(root).to_canonical_string().into_bytes();
        let mut bin = Vec::with_capacity(28 + payload.len());
        bin.extend_from_slice(MV_STATE_MAGIC);
        bin.extend_from_slice(&MV_STATE_VERSION_V3.to_le_bytes());
        bin.extend_from_slice(&wal_seq.to_le_bytes());
        bin.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        bin.extend_from_slice(&crc32c(&payload).to_le_bytes());
        bin.extend_from_slice(&payload);
        bin
    }

    /// a pre-SST MV could pass the old 200,000-key cap in its WAL tail rather than in
    /// its `.bin` checkpoint. Opening the catalog replays the tail, so the MV must come up
    /// invalid and refuse direct reads, and stay refused after the next open. The same
    /// checkpoint with an empty WAL stays readable.
    #[test]
    fn test_tra53_legacy_wal_tail_reaching_200k_refuses_direct_reads_on_open() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_tra53_legacy_wal_tail_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        {
            let cat = MaterializedViewCatalog::open(&dir).unwrap();
            cat.create_mv(
                MaterializedViewDef::new(
                    "mv_tail",
                    MvSourceTable::Spans,
                    None,
                    vec![MvGroupKey::Column("project_id".into())],
                    None,
                    vec![MvAggregateSpec::new("cnt", MvAggregateFunc::Count, "1")],
                ),
                false,
            )
            .unwrap();
            cat.flush().unwrap();
        }
        let states = dir.join("mv_states");
        let bin_path = states.join("mv_tail.bin");
        let wal_path = states.join("mv_tail.wal");
        let refused = |cat: &MaterializedViewCatalog| {
            cat.query_mv_rows("mv_tail")
                .is_err_and(|e| e.to_string().contains("corrupted or incomplete state"))
        };

        // Control: a legacy checkpoint below the cap with an empty WAL stays readable.
        fs::write(&bin_path, legacy_seen_state_bin("mv_tail", 1, 150_000)).unwrap();
        init_mv_wal_file(&wal_path).unwrap();
        {
            let cat = MaterializedViewCatalog::open(&dir).unwrap();
            assert!(cat.is_span_coverage_valid());
            assert!(
                cat.query_mv_rows("mv_tail").is_ok(),
                "a legacy MV below the 200k cap must stay readable"
            );
        }

        // The same checkpoint plus one legacy JSON WAL frame that brings the inline seen map to
        // 200,000 keys. Like every pre-SST frame, it carries coverage_valid = true.
        fs::write(&bin_path, legacy_seen_state_bin("mv_tail", 1, 150_000)).unwrap();
        init_mv_wal_file(&wal_path).unwrap();
        let mut frame = BTreeMap::new();
        frame.insert("groups".into(), JsonValue::Array(Vec::new()));
        frame.insert("coverage_valid".into(), JsonValue::Bool(true));
        frame.insert("seen".into(), JsonValue::Object(legacy_seen_obj(150_000, 50_000)));
        let payload = JsonValue::Object(frame).to_canonical_string().into_bytes();
        append_mv_wal_frame_opts(&wal_path, 1, &payload, true).unwrap();
        let cat = MaterializedViewCatalog::open(&dir).unwrap();
        assert!(
            !cat.is_span_coverage_valid(),
            "a legacy WAL tail reaching 200,000 seen keys must invalidate coverage"
        );
        assert!(
            refused(&cat),
            "a legacy WAL tail reaching 200,000 seen keys must refuse direct reads"
        );
        drop(cat);
        let cat = MaterializedViewCatalog::open(&dir).unwrap();
        assert!(refused(&cat), "the refusal must survive the next open");
        drop(cat);
        let _ = fs::remove_dir_all(&dir);
    }

    fn state_parts_catalog(dir: &Path, projects: usize) -> MaterializedViewCatalog {
        let cat = MaterializedViewCatalog::open(dir).unwrap();
        for (name, source, field) in [
            ("span_mv", MvSourceTable::Spans, "project_id"),
            ("score_mv", MvSourceTable::Scores, "name"),
        ] {
            cat.create_mv(MaterializedViewDef::new(
                name, source, None, vec![MvGroupKey::Column(field.into())], None,
                vec![MvAggregateSpec::new("cnt", MvAggregateFunc::Count, "*")],
            ), false).unwrap();
        }
        let spans: Vec<Span> = (0..projects)
            .map(|i| {
                let b = i as u8 + 1;
                mk_lww_span(TraceId([b; 16]), SpanId([b; 8]), &format!("project-{i:03}"), 1.0, 1, false)
            })
            .collect();
        cat.on_spans_ingested(&spans).unwrap();
        let score = EvalScore::from_json(&json::parse(
            r#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","score_id":"s","name":"ok","value":1}"#
        ).unwrap()).unwrap();
        cat.on_scores_ingested(&[score]).unwrap();
        cat
    }

    fn collect_state_parts(cat: &MaterializedViewCatalog, target: usize) -> (String, Vec<String>) {
        let mut defs = None;
        let mut parts = Vec::new();
        cat.export_state_parts(target, |part| {
            match part {
                MvStateExportPart::Defs(d) => {
                    assert!(defs.is_none() && parts.is_empty(), "the definitions come first, once");
                    defs = Some(d);
                }
                MvStateExportPart::Part(p) => parts.push(p),
            }
            Ok(())
        })
        .unwrap();
        (defs.expect("the definitions document is always emitted"), parts)
    }

    /// Bounded parts carry the groups and the identity history, and installing them gives the
    /// same catalog as installing the one-document export.
    #[test]
    fn state_parts_install_the_same_views_as_one_document() {
        let base = std::env::temp_dir().join(format!("mv_state_parts_{}", SpanId::new_random().to_hex()));
        let src = state_parts_catalog(&base.join("src"), 60);
        let whole = src.export_state_bytes().unwrap();
        let (defs, parts) = collect_state_parts(&src, 1024);
        assert!(parts.len() > 2, "60 groups need several 1 KiB parts");
        assert!(parts.iter().any(|p| p.contains("\"seen_chunks\"")), "identity history must travel");
        for part in &parts {
            if part.len() > 1024 {
                let parsed = json::parse(part).unwrap();
                let items = parsed
                    .get("groups")
                    .or_else(|| parsed.get("seen_chunks"))
                    .and_then(|x| x.as_array())
                    .unwrap();
                assert_eq!(items.len(), 1, "only a single oversized item may exceed the target");
            }
        }
        // The rebuilt document is the one-document export, byte for byte.
        let assembled = MvStateImport::assemble_document(&defs, &parts).unwrap();
        assert_eq!(assembled.as_bytes(), whole.as_slice());

        // Both installs replace a stale local view.
        let stale = |dir: &Path| {
            let cat = MaterializedViewCatalog::open(dir).unwrap();
            cat.create_mv(MaterializedViewDef::new(
                "stale_mv", MvSourceTable::Spans, None, vec![MvGroupKey::Column("model".into())], None,
                vec![MvAggregateSpec::new("cnt", MvAggregateFunc::Count, "*")],
            ), false).unwrap();
            cat
        };
        let by_parts = stale(&base.join("parts"));
        let mut import = MvStateImport::begin(defs.as_bytes()).unwrap();
        for part in &parts {
            import.add_part(part.as_bytes()).unwrap();
        }
        by_parts.finish_state_import(import).unwrap();
        let by_document = stale(&base.join("document"));
        by_document.import_state_bytes(&whole).unwrap();
        let exported = by_parts.export_state_bytes().unwrap();
        assert_eq!(exported, by_document.export_state_bytes().unwrap());
        assert!(!String::from_utf8(exported).unwrap().contains("stale_mv"));
        // The span view imported its history, so it stays readable, and a later version of a
        // counted span updates both copies the same way.
        assert_eq!(by_parts.query_mv_rows("span_mv").unwrap().len(), 60);
        assert_eq!(by_parts.query_mv_rows("score_mv").unwrap().len(), 1);
        let moved = mk_lww_span(TraceId([1; 16]), SpanId([1; 8]), "moved", 1.0, 2, false);
        let updated_parts = by_parts.on_spans_ingested(std::slice::from_ref(&moved)).unwrap();
        let updated_document = by_document.on_spans_ingested(&[moved]).unwrap();
        assert_eq!(updated_parts, updated_document);
        assert_eq!(
            by_parts.query_mv_rows("span_mv").unwrap().len(),
            by_document.query_mv_rows("span_mv").unwrap().len()
        );
        assert_eq!(by_parts.export_state_bytes().unwrap(), by_document.export_state_bytes().unwrap());
        drop((src, by_parts, by_document));
        let _ = fs::remove_dir_all(&base);
    }

    /// A receiver of a snapshot refuses the direct statements that the sender refuses, and does
    /// the same as the sender inside entries: reads, the choice of a view for a query, and
    /// updates from new rows.
    #[test]
    fn a_snapshot_of_damaged_views_answers_entries_like_its_sender() {
        for level in 1..=3 {
            let source = DamageDir::new("snapshot_source");
            {
                let cat = source.open();
                create_all_views(&cat);
                for seq in 1..=3 {
                    feed_all_views(&cat, seq, "one");
                }
            }
            for view in ALL_VIEWS {
                let path = source.file(view, "wal");
                let mut raw = fs::read(&path).unwrap();
                let second = frame_offsets(&raw)[1];
                raw[second + 16] ^= 0xFF;
                fs::write(path, raw).unwrap();
            }
            let sender = source.open();
            assert_eq!(damage_of(&sender, SPAN_VIEW), (true, Some(FileDamage::Rebuild)));
            assert_eq!(damage_of(&sender, EVENT_VIEW), (true, Some(FileDamage::CatchUp)));

            let whole = sender.export_state_bytes().unwrap();
            let (defs, parts) = collect_state_parts(&sender, 512);
            let (by_document, by_parts) =
                (DamageDir::new("snapshot_document"), DamageDir::new("snapshot_parts"));
            by_document.open().import_state_bytes(&whole).unwrap();
            let mut import = MvStateImport::begin(defs.as_bytes()).unwrap();
            for part in &parts {
                import.add_part(part.as_bytes()).unwrap();
            }
            by_parts.open().finish_state_import(import).unwrap();

            // The receivers were closed after the install, so this is what they stored.
            let receivers = [("document", by_document.open()), ("parts", by_parts.open())];
            for (kind, cat) in &receivers {
                for view in ALL_VIEWS {
                    let tag = format!("level {level}, {kind}, {view}");
                    let marks = |cat: &MaterializedViewCatalog| {
                        let guard = cat.mvs.read().unwrap();
                        let mv = &guard.views[view];
                        (mv.coverage_valid, mv.state_corrupt)
                    };
                    assert_eq!(marks(&sender), (true, false), "{tag}");
                    assert_eq!(marks(cat), marks(&sender), "{tag}");
                    // The receiver cannot catch up from the table, so only a rebuild repairs the copy.
                    assert_eq!(damage_of(cat, view), (true, Some(FileDamage::Rebuild)), "{tag}");
                }
            }

            let rewrite = |cat: &MaterializedViewCatalog, live_spans: u64| {
                (
                    cat.list_span_rewrite_candidates().unwrap().len(),
                    cat.query_span_rewrite_candidate_and_rows(SPAN_VIEW, live_spans, None, true)
                        .unwrap()
                        .is_some(),
                )
            };
            let all = || std::iter::once(("sender", &sender)).chain(receivers.iter().map(|(k, c)| (*k, c)));
            for expected in [1, 2] {
                for (kind, cat) in all() {
                    let tag = format!("level {level}, {kind}, {expected} rows");
                    for view in ALL_VIEWS {
                        assert_refused(cat, view, &tag);
                    }
                    assert_eq!(rewrite(cat, expected), (0, false), "{tag}: direct");
                    let _level = ApplyLevelScope::enter(level);
                    for view in ALL_VIEWS {
                        let counts = [("one".to_string(), expected)];
                        assert_eq!(read_counts(cat, view).unwrap(), counts, "{tag}, {view}");
                    }
                    assert_eq!(rewrite(cat, expected), (1, true), "{tag}: entry");
                    if expected == 1 {
                        // A new row counts once, and a span that was counted before does not.
                        feed_all_views(cat, 9, "one");
                        cat.on_spans_ingested(&[Span {
                            trace_id: TraceId([1; 16]),
                            span_id: SpanId([1; 8]),
                            model: "one".into(),
                            ..Default::default()
                        }])
                        .unwrap();
                    }
                }
            }
        }
    }

    #[test]
    fn empty_state_parts_still_clear_the_receiver() {
        let base = std::env::temp_dir().join(format!("mv_state_parts_empty_{}", SpanId::new_random().to_hex()));
        let src = MaterializedViewCatalog::open(base.join("src")).unwrap();
        let (defs, parts) = collect_state_parts(&src, 1024);
        assert!(parts.is_empty());
        let dst = state_parts_catalog(&base.join("dst"), 3);
        dst.finish_state_import(MvStateImport::begin(defs.as_bytes()).unwrap()).unwrap();
        assert_eq!(dst.export_state_bytes().unwrap(), src.export_state_bytes().unwrap());
        drop((src, dst));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn state_part_for_an_unlisted_view_is_refused() {
        let base = std::env::temp_dir().join(format!("mv_state_parts_unlisted_{}", SpanId::new_random().to_hex()));
        let src = state_parts_catalog(&base, 2);
        let (defs, _) = collect_state_parts(&src, 1024);
        let mut import = MvStateImport::begin(defs.as_bytes()).unwrap();
        let err = import.add_part(br#"{"groups":[],"mv":"ghost"}"#).unwrap_err();
        assert!(matches!(err, DbError::Corruption(_)), "{err}");
        assert!(MvStateImport::assemble_document(&defs, &[r#"{"groups":[],"mv":"ghost"}"#.to_string()]).is_err());
        drop(src);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn mv_eval_outcome_distinguishes_unsupported_expressions_from_missing_values() {
        let mut span = Span {
            model: "gpt-4".into(),
            input_tokens: 12,
            step_index: 10,
            ..Default::default()
        };
        span.attributes
            .insert("http_status".into(), JsonValue::String("503".into()));
        span.attributes
            .insert("score".into(), JsonValue::String("0.9".into()));
        span.attributes
            .insert("user name".into(), JsonValue::String("ann".into()));
        span.attributes
            .insert("gen_ai.prompt[0]".into(), JsonValue::String("hi".into()));

        // Positive controls: supported expressions and real attribute keys with spaces/brackets
        // return Value, while absent plain attributes return Missing.
        assert_eq!(
            eval_mv_expr_outcome_on_span("input_tokens + 1", &span),
            MvEvalOutcome::Value(JsonValue::Float(13.0))
        );
        assert_eq!(
            eval_mv_expr_outcome_on_span("toFloat64OrZero(score)", &span),
            MvEvalOutcome::Value(JsonValue::Float(0.9))
        );
        assert_eq!(
            eval_mv_expr_outcome_on_span("user name", &span),
            MvEvalOutcome::Value(JsonValue::String("ann".into()))
        );
        assert_eq!(
            eval_mv_expr_outcome_on_span("gen_ai.prompt[0]", &span),
            MvEvalOutcome::Value(JsonValue::String("hi".into()))
        );
        assert_eq!(
            eval_mv_expr_outcome_on_span("nonexistent_attr", &span),
            MvEvalOutcome::Missing
        );
        assert_eq!(
            eval_mv_expr_outcome_on_span("toFloat64OrZero(attributes['score'])", &span),
            MvEvalOutcome::Value(JsonValue::Float(0.9))
        );
        assert_eq!(
            eval_mv_expr_outcome_on_span("coalesce(attributes['missing_key'], 'none')", &span),
            MvEvalOutcome::Value(JsonValue::String("none".into()))
        );

        // Unsupported functions, operators, and nested raw bracket lookups return Unsupported.
        for bad in [
            "toInt64OrNull(http_status)",
            "CAST(http_status AS Int64)",
            "step_index % 10",
            "toFloat64OrZero(attributes['a']['b'])",
            "model || provider",
            "if((model LIKE 'gpt%'), 1, 0)",
        ] {
            let out = eval_mv_expr_outcome_on_span(bad, &span);
            assert!(
                matches!(out, MvEvalOutcome::Unsupported(_)),
                "expected Unsupported for `{bad}`, got {out:?}"
            );
        }
    }

    #[test]
    fn seen_lookup_combinations_respects_array_join_and_apply_level() {
        use crate::cluster::apply_level::{ApplyLevelScope, LEVEL_MV_ONE_VALUE_ARRAY_JOIN};

        let make_def = |joins: Vec<(String, Vec<String>)>| {
            MaterializedViewDef::new(
                "mv_aj",
                MvSourceTable::Spans,
                Some("mv_aj_t".into()),
                vec![MvGroupKey::Column("k".into())],
                None,
                vec![MvAggregateSpec::new("c", MvAggregateFunc::Count, "*")],
            )
            .with_const_array_joins(joins)
        };
        let plain = make_def(Vec::new());
        let one_list = make_def(vec![("k".into(), vec!["x".into()])]);
        let two_single_lists = make_def(vec![
            ("k1".into(), vec!["x".into()]),
            ("k2".into(), vec!["y".into()]),
        ]);
        let two_values = make_def(vec![("k".into(), vec!["x".into(), "y".into()])]);

        // Outside a shard: level-3 semantics apply immediately.
        assert_eq!(plain.seen_lookup_combinations(), None);
        assert_eq!(one_list.seen_lookup_combinations(), Some(1));
        assert_eq!(two_single_lists.seen_lookup_combinations(), Some(1));
        assert_eq!(two_values.seen_lookup_combinations(), Some(2));

        // Levels 1 and 2 keep plain-key lookup for 1 combination; level 3 switches to Some(1).
        for lvl in [1u32, 2u32] {
            let _scope = ApplyLevelScope::enter(lvl);
            assert_eq!(plain.seen_lookup_combinations(), None);
            assert_eq!(one_list.seen_lookup_combinations(), None);
            assert_eq!(two_single_lists.seen_lookup_combinations(), None);
            assert_eq!(two_values.seen_lookup_combinations(), Some(2));
        }
        {
            let _scope = ApplyLevelScope::enter(LEVEL_MV_ONE_VALUE_ARRAY_JOIN);
            assert_eq!(plain.seen_lookup_combinations(), None);
            assert_eq!(one_list.seen_lookup_combinations(), Some(1));
            assert_eq!(two_single_lists.seen_lookup_combinations(), Some(1));
            assert_eq!(two_values.seen_lookup_combinations(), Some(2));
        }
    }

    #[test]
    fn rebuild_span_views_partial_where_miss_matches_before_and_after_mark_spill() {
        use crate::engine::{DbConfig, TrajectDb};

        let make_span = |tid: TraceId, sid: SpanId, model: &str, ver: i64, del: bool| {
            let mut sp = Span {
                trace_id: tid,
                span_id: sid,
                name: "req".into(),
                model: model.into(),
                cost_usd: 1.0,
                start_ns: 1_760_000_040_000_000_000,
                end_ns: 1_760_000_040_001_000_000,
                ..Span::default()
            };
            sp.attributes
                .insert("_version".into(), JsonValue::Int(ver));
            sp.attributes
                .insert("is_deleted".into(), JsonValue::Bool(del));
            sp
        };

        let count_seen_ssts = |states_dir: &Path, view_name: &str| -> usize {
            let prefix = format!("{view_name}.seen.");
            fs::read_dir(states_dir)
                .unwrap()
                .filter_map(|e| e.ok())
                .filter(|e| {
                    e.file_name().to_str().is_some_and(|n| {
                        n.starts_with(&prefix) && n.ends_with(".sst")
                    })
                })
                .count()
        };

        for (label, spill_limit, extra_marks, expect_multi_runs) in [
            ("before_first_spill", 64usize, 0usize, false),
            ("after_first_spill", 2usize, 5usize, true),
        ] {
            let root = std::env::temp_dir().join(format!(
                "trajectdb_mv_rebuild_mark_spill_{}_{}_{}",
                label,
                std::process::id(),
                TraceId::new_random().to_hex()
            ));
            let _ = fs::remove_dir_all(&root);
            let mut cfg = DbConfig::new(&root);
            cfg.auto_cost_estimation = false;
            cfg.auto_sketch_embeddings = false;
            cfg.async_secondary_indexing = false;
            cfg.enable_query_cache = false;

            let db = TrajectDb::open(cfg.clone()).unwrap();
            db.query(
                "CREATE MATERIALIZED VIEW v ENGINE = AggregatingMergeTree ORDER BY model                  AS SELECT model, count() AS n FROM spans WHERE model = 'a' GROUP BY model",
            )
            .unwrap();
            db.query(
                "CREATE MATERIALIZED VIEW v_aj ENGINE = AggregatingMergeTree ORDER BY (model, k)                  AS SELECT model, k, count() AS n FROM spans ARRAY JOIN ['x', 'y'] AS k                  WHERE model = 'a' GROUP BY model, k",
            )
            .unwrap();
            db.query(
                "CREATE ROLLUP VIEW r BUCKET 60s GROUP BY model WHERE model = 'a' METRICS COUNT",
            )
            .unwrap();

            let t1 = TraceId::new_random();
            let t2 = TraceId::new_random();
            let s_id = SpanId::new_random();
            let b_id = SpanId::new_random();

            let mut seed = vec![
                make_span(t1, s_id, "a", 1, false),
                make_span(t2, b_id, "b", 1, false),
            ];
            let mut extra_ids = Vec::with_capacity(extra_marks);
            for _ in 0..extra_marks {
                let ft = TraceId::new_random();
                let fs_id = SpanId::new_random();
                extra_ids.push((ft, fs_id));
                seed.push(make_span(ft, fs_id, "a", 1, false));
            }
            db.ingest_spans(seed).unwrap();
            db.query("FLUSH").unwrap();

            // Delete S (and filler spans in the spilled case) at version 2 via LWW dedup path so
            // active delete marks live in lww_tombstones.
            let mut dels = vec![make_span(t1, s_id, "a", 2, true)];
            for &(ft, fs_id) in &extra_ids {
                dels.push(make_span(ft, fs_id, "a", 2, true));
            }
            db.ingest_spans_lww(dels).unwrap();

            // Send S at version 4 as a partial row (omitted fields, model = 'b') so the version 2
            // delete mark remains active while S v4 fails the view's `WHERE model = 'a'`.
            let s_v4_json = crate::codec::json::parse(&format!(
                r#"{{"trace_id":"{}","span_id":"{}","name":"req","model":"b","start_ns":1760000040000000000,"_version":4,"is_deleted":false}}"#,
                t1.to_hex(),
                s_id.to_hex()
            ))
            .unwrap();
            let s_v4_partial = Span::from_json(&s_v4_json).unwrap();
            assert!(
                s_v4_partial.has_incomplete_partial_mask(),
                "{label}: partial v4 span must keep an incomplete PartialSpanMask"
            );
            db.ingest_spans(vec![s_v4_partial]).unwrap();

            {
                let _spill_guard = with_rebuild_seen_spill_threshold(spill_limit);
                db.query(&format!("PURGE TRACE '{}'", t2.to_hex())).unwrap();
            }

            let v_ssts = count_seen_ssts(&root.join("mv_states"), "v");
            let aj_ssts = count_seen_ssts(&root.join("mv_states"), "v_aj");
            if expect_multi_runs {
                assert!(
                    v_ssts >= 2,
                    "{label}: expected delete marks to spill before scan (found {v_ssts} .sst runs for v)"
                );
                assert!(
                    aj_ssts >= 2,
                    "{label}: expected delete marks to spill before scan (found {aj_ssts} .sst runs for v_aj)"
                );
            } else {
                assert_eq!(
                    v_ssts, 1,
                    "{label}: expected delete mark to stay in memory before final spill for v"
                );
                assert_eq!(
                    aj_ssts, 1,
                    "{label}: expected delete mark to stay in memory before final spill for v_aj"
                );
            }

            // Late S at version 3 with model = 'a' must be ignored because version 4 replaced the
            // version 2 delete mark regardless of whether the mark stayed in memory or spilled.
            let late_s_v3 = make_span(t1, s_id, "a", 3, false);
            db.ingest_spans(vec![late_s_v3.clone()]).unwrap();

            assert!(
                db.query("SELECT model, n FROM v ORDER BY model")
                    .unwrap()
                    .rows
                    .is_empty(),
                "{label}: v must have total 0 for model 'a' after late v3"
            );
            assert!(
                db.query("SELECT model, k, n FROM v_aj ORDER BY model, k")
                    .unwrap()
                    .rows
                    .is_empty(),
                "{label}: v_aj must have total 0 for model 'a' after late v3"
            );
            assert!(
                db.query_rollup_view("r", "", None, None)
                    .unwrap()
                    .rows
                    .is_empty(),
                "{label}: rollup r must have total 0 for model 'a' after late v3"
            );

            drop(db);

            let reopened = TrajectDb::open(cfg).unwrap();
            reopened.ingest_spans(vec![late_s_v3]).unwrap();
            assert!(
                reopened
                    .query("SELECT model, n FROM v ORDER BY model")
                    .unwrap()
                    .rows
                    .is_empty(),
                "{label}: reopened v must stay 0 for model 'a'"
            );
            assert!(
                reopened
                    .query("SELECT model, k, n FROM v_aj ORDER BY model, k")
                    .unwrap()
                    .rows
                    .is_empty(),
                "{label}: reopened v_aj must stay 0 for model 'a'"
            );
            assert!(
                reopened
                    .query_rollup_view("r", "", None, None)
                    .unwrap()
                    .rows
                    .is_empty(),
                "{label}: reopened rollup r must stay 0 for model 'a'"
            );
            drop(reopened);
            let _ = fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn validate_mv_operand_static_accepts_attribute_keys_and_refuses_stored_sql_forms() {
        for key in [
            "time in queue",
            "end user",
            "cpu %",
            "p95 latency (ms)",
            "user,role",
            "a::b",
            "user's score",
            "not ready",
            "status is null",
            "time between calls and retries",
            "case study end",
            "date '2026-01-01'",
            "timestamp '2026-01-01 00:00:00'",
            "score (user's)",
        ] {
            assert_eq!(
                validate_mv_operand_static(key),
                None,
                "plain attribute key `{key}` must be accepted as a whole operand"
            );
        }

        for bad in [
            "(input_tokens % 2)",
            "-(input_tokens)",
            "NOT is_error",
            "model IS NULL",
            "model IS NOT NULL",
            "input_tokens BETWEEN 1 AND 10",
            "input_tokens NOT BETWEEN 1 AND 10",
            "CASE model WHEN 'gpt-4' THEN 1 ELSE 0 END",
            "DATE '2026-01-01'",
            "TIMESTAMP '2026-01-01 00:00:00'",
            "tofloat64(attributes['user's score'])",
            "toFloat64(cpu %)",
            "if(input_tokens % 2 != 0, 'odd', 'even')",
        ] {
            assert!(
                validate_mv_operand_static(bad).is_some(),
                "stored unsupported expression `{bad}` must remain refused"
            );
        }

        // Verify all six whole-operand positions in MaterializedViewDef::unsupported_eval_reason
        // accept a bare key such as `time in queue` and refuse stored unsupported forms.
        let ok_def = MaterializedViewDef::new(
            "mv_ok_all_six",
            MvSourceTable::Spans,
            None,
            vec![
                MvGroupKey::Column("time in queue".into()),
                MvGroupKey::TimeBucket {
                    column: "end time".into(),
                    granularity: TimeBucketGranularity::Hour,
                    alias: "end_hr".into(),
                },
                MvGroupKey::Expr {
                    expr: "p95 latency (ms)".into(),
                    alias: "p95_lat".into(),
                },
            ],
            Some(MvFilter::GreaterThan {
                field: "cpu %".into(),
                value: 5.0,
            }),
            vec![
                MvAggregateSpec {
                    alias: "s".into(),
                    func: MvAggregateFunc::Sum,
                    expr: "user's score".into(),
                    condition: None,
                },
                MvAggregateSpec {
                    alias: "latest_role".into(),
                    func: MvAggregateFunc::ArgMax {
                        arg_expr: "a::b".into(),
                    },
                    expr: "user,role".into(),
                    condition: None,
                },
            ],
        );
        assert_eq!(ok_def.unsupported_eval_reason(), None);

        let bad_argmax_def = MaterializedViewDef::new(
            "mv_bad_argmax",
            MvSourceTable::Spans,
            None,
            vec![MvGroupKey::Column("model".into())],
            None,
            vec![MvAggregateSpec {
                alias: "latest_role".into(),
                func: MvAggregateFunc::ArgMax {
                    arg_expr: "DATE '2026-01-01'".into(),
                },
                expr: "model".into(),
                condition: None,
            }],
        );
        assert!(bad_argmax_def.unsupported_eval_reason().is_some());
    }
}
