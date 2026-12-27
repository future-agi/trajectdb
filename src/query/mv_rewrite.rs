//! Automatic Transparent Materialized View Query Rewriting (`v1.3.0`).
//!
//! Comparable to ClickHouse Projections, Snowflake Automatic Query Rewrite, and BigQuery Smart Tuning:
//! when an ordinary SQL `SELECT ... FROM spans` aggregation query is strictly covered by an
//! up-to-date incremental `MaterializedView` in [`MaterializedViewCatalog`], TrajectDB transparently
//! rewrites the query onto the pre-aggregated MV states (including **coarser `GROUP BY` and
//! time-bucket roll-ups** via `AggregateState::merge`!) in `< 0.5 ms` — without modifying a single
//! line of application SQL.
//!
//! # Mathematical Freshness & Soundness Guarantees
//! 1. **O(1) Zero-Overhead Bypass:** When no MVs are registered (`!catalog.has_mvs()`), returns
//!    `Ok(None)` in a single relaxed atomic load (~2 ns) with zero impact on raw-table queries.
//! 2. **Sound Full-Table Coverage Proof:** Only considers unfiltered `spans`-sourced MVs whose
//!    `coverage_valid == true` AND whose exact unconditional `COUNT` sum across all groups
//!    strictly equals the engine's current live span count (`segments_live + memtable_live`).
//!    `coverage_valid` is initialized `false` when an unpopulated MV is created over existing
//!    spans and invalidated whenever bulk `DELETE`, TTL retention, cold-store mount, replicated
//!    WAL apply, or compaction of unreconciled LWW rows means row counts alone cannot prove
//!    value equality against the base table.
//! 3. **Retraction Safety:** If an MV has experienced an LWW retraction (`has_retraction == true`),
//!    non-retractable aggregates (`MIN`, `MAX`, `UNIQ`, `QUANTILE`) are disqualified so stale
//!    extrema/sketches can never leak.
//! 4. **Aligned Time-Boundary Pushdown:** Time-range `WHERE` filters (`start_time >= ...`, `< ...`)
//!    are pushed onto MV `TimeBucket` keys ONLY when the filter bound falls exactly on a bucket
//!    boundary (preventing partial-bucket over/under-counting).
//! 5. **Tenant RLS / RBAC Isolation:** Reads exclusively via `query_mv_rows_scoped` and fails
//!    closed whenever non-admin row-level security policies are active.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::time::Instant;

use crate::codec::json::JsonValue;
use crate::engine::TrajectDb;
use crate::error::Result;
use crate::query::ast::{BinOp, Expr, Literal, OrderByItem, SelectItem, SelectStmt, TableRef};
use crate::query::executor::QueryResult;
use crate::storage::materialized_views::{
    AggregateScalar, AggregateState, MaterializedViewDef, MvAggregateFunc, MvGroupKey,
    TimeBucketGranularity,
};

const NS_PER_SECOND: u64 = 1_000_000_000;
const NS_PER_MINUTE: u64 = 60_000_000_000;
const NS_PER_HOUR: u64 = 3_600_000_000_000;
const NS_PER_DAY: u64 = 86_400_000_000_000;

/// Canonical logical column or attribute identity for matching SQL queries against MV definitions.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum CanonKey {
    Col(String),
    Attr(String),
}

fn canonical_col_name(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    let stripped = lower
        .rsplit_once('.')
        .map_or(lower.as_str(), |(_, col)| col);
    match stripped {
        "cost" | "cost_usd" | "total_cost" => "cost_usd".to_string(),
        "latency_ms" | "duration_ms" => "duration_ms".to_string(),
        "duration_ns" => "duration_ns".to_string(),
        "start_time" | "start_ns" | "timestamp" => "start_ns".to_string(),
        "end_time" | "end_ns" => "end_ns".to_string(),
        "user_id" | "end_user_id" => "user_id".to_string(),
        "kind" | "observation_type" | "span_kind" => "kind".to_string(),
        "status" | "status_code" => "status".to_string(),
        "model" | "model_name" => "model".to_string(),
        "provider" | "gen_ai_system" => "provider".to_string(),
        "agent_name" | "agent" => "agent_name".to_string(),
        "tool_name" | "tool" => "tool_name".to_string(),
        "session_id" => "session_id".to_string(),
        "conversation_id" => "conversation_id".to_string(),
        "experiment_id" => "experiment_id".to_string(),
        "trace_id" => "trace_id".to_string(),
        "span_id" => "span_id".to_string(),
        "input_tokens" => "input_tokens".to_string(),
        "output_tokens" => "output_tokens".to_string(),
        "total_tokens" => "total_tokens".to_string(),
        "name" | "span_name" => "name".to_string(),
        other => other.to_string(),
    }
}

fn is_promoted_tenant_key(k: &str) -> bool {
    // Keep `project_id` distinct between `CanonKey::Col("project_id")` (which `SpanAccessor`
    // coerces to `""` when absent) and `CanonKey::Attr("project_id")` (which preserves `NULL`),
    // so `attributes->'project_id'` only matches `MvGroupKey::Attribute { key: "project_id" }`.
    matches!(
        k,
        "org_id" | "workspace_id" | "customer_id" | "tenant_id"
    )
}

fn canonical_expr_key(expr: &Expr) -> Option<CanonKey> {
    match expr {
        Expr::Column(c) => {
            if let Some(rest) = c
                .strip_prefix("attributes.")
                .or_else(|| c.strip_prefix("attrs."))
            {
                let trimmed = rest.trim();
                if !crate::cluster::apply_level::legacy_derived_json_no_merge_active()
                    && trimmed.contains('.')
                {
                    return None;
                }
                let clean = trimmed.to_ascii_lowercase();
                if is_promoted_tenant_key(&clean) {
                    Some(CanonKey::Col(clean))
                } else {
                    Some(CanonKey::Attr(trimmed.to_string()))
                }
            } else if !crate::cluster::apply_level::legacy_dotted_attr_row_path_active()
                && crate::query::executor::extract_dotted_attr_col(c).is_some()
            {
                None
            } else {
                Some(CanonKey::Col(canonical_col_name(c)))
            }
        }
        Expr::JsonExtract { column, path, .. } => {
            let cl = column.trim().to_ascii_lowercase();
            if matches!(
                cl.as_str(),
                "attributes" | "attrs" | "attrs_string" | "attrs_number" | "attrs_bool"
            ) {
                let clean = path.trim().trim_start_matches("$.").to_string();
                let low = clean.to_ascii_lowercase();
                if is_promoted_tenant_key(&low) {
                    Some(CanonKey::Col(low))
                } else {
                    Some(CanonKey::Attr(clean))
                }
            } else {
                None
            }
        }
        _ => None,
    }
}

fn canonical_mv_group_key(k: &MvGroupKey) -> Option<(CanonKey, Option<TimeBucketGranularity>)> {
    match k {
        MvGroupKey::Column(c) => {
            let low = c.trim().to_ascii_lowercase();
            if low.contains('(') {
                return None;
            }
            if let Some(rest) = c
                .strip_prefix("attributes.")
                .or_else(|| c.strip_prefix("attrs."))
            {
                let rl = rest.trim().to_ascii_lowercase();
                if is_promoted_tenant_key(&rl) {
                    Some((CanonKey::Col(rl), None))
                } else {
                    Some((CanonKey::Attr(rest.trim().to_string()), None))
                }
            } else {
                Some((CanonKey::Col(canonical_col_name(c)), None))
            }
        }
        MvGroupKey::Attribute { key, .. } => {
            let low = key.trim().to_ascii_lowercase();
            if is_promoted_tenant_key(&low) {
                Some((CanonKey::Col(low), None))
            } else {
                Some((CanonKey::Attr(key.trim().to_string()), None))
            }
        }
        MvGroupKey::TimeBucket {
            column,
            granularity,
            ..
        } => Some((CanonKey::Col(canonical_col_name(column)), Some(*granularity))),
        MvGroupKey::Expr { .. } => None,
    }
}

fn granularity_step_ns(g: TimeBucketGranularity) -> u64 {
    match g {
        TimeBucketGranularity::Minute => NS_PER_MINUTE,
        TimeBucketGranularity::Hour => NS_PER_HOUR,
        TimeBucketGranularity::Day => NS_PER_DAY,
        TimeBucketGranularity::IntervalSecs(s) => s.max(1).saturating_mul(NS_PER_SECOND),
        TimeBucketGranularity::IntervalWeeks(w) => w.max(1).saturating_mul(7 * NS_PER_DAY),
    }
}

/// Returns `true` iff `coarser` is an exact integer multiple of `finer` (so rolling up
/// `finer` buckets into `coarser` buckets via `coarser.floor_ns(bucket_ns)` is exact).
fn can_rollup_granularity(finer: TimeBucketGranularity, coarser: TimeBucketGranularity) -> bool {
    let f = granularity_step_ns(finer);
    let c = granularity_step_ns(coarser);
    match (finer, coarser) {
        (TimeBucketGranularity::IntervalWeeks(fw), TimeBucketGranularity::IntervalWeeks(cw)) => {
            fw > 0 && cw >= fw && cw.is_multiple_of(fw)
        }
        (_, TimeBucketGranularity::IntervalWeeks(_)) => {
            // Sub-day or day buckets align with Monday 00:00:00 UTC boundaries.
            f > 0 && f <= NS_PER_DAY && NS_PER_DAY.is_multiple_of(f)
        }
        (TimeBucketGranularity::IntervalWeeks(_), _) => false,
        _ => f > 0 && c >= f && c.is_multiple_of(f),
    }
}

fn parse_time_bucket_expr(expr: &Expr) -> Option<(CanonKey, TimeBucketGranularity)> {
    let Expr::Function { name, args } = expr else {
        return None;
    };
    let upper = name.to_ascii_uppercase();
    match upper.as_str() {
        "TOSTARTOFMINUTE" if args.len() == 1 => {
            Some((canonical_expr_key(&args[0])?, TimeBucketGranularity::Minute))
        }
        "TOSTARTOFHOUR" if args.len() == 1 => {
            Some((canonical_expr_key(&args[0])?, TimeBucketGranularity::Hour))
        }
        "TOSTARTOFDAY" if args.len() == 1 => {
            Some((canonical_expr_key(&args[0])?, TimeBucketGranularity::Day))
        }
        "DATE_TRUNC" if args.len() == 2 => {
            let Expr::Literal(Literal::Str(unit)) = &args[0] else {
                return None;
            };
            let gran = match unit.trim().to_ascii_lowercase().as_str() {
                "minute" => TimeBucketGranularity::Minute,
                "hour" => TimeBucketGranularity::Hour,
                "day" => TimeBucketGranularity::Day,
                _ => return None,
            };
            Some((canonical_expr_key(&args[1])?, gran))
        }
        _ => None,
    }
}

#[derive(Debug, Clone)]
enum QueryGroupSpec {
    Direct {
        mv_key_name: String,
    },
    TimeRollup {
        mv_key_name: String,
        target_gran: TimeBucketGranularity,
    },
}

#[derive(Debug, Clone)]
enum QueryAggSpec {
    DirectState {
        mv_alias: String,
        kind: QueryAggOutKind,
    },
    /// Exact `AVG(col)` computed from MV's `Sum(col)` + `Count(*)` on guaranteed non-null core numeric columns.
    AvgFromSumCount {
        sum_alias: String,
        count_alias: String,
    },
}

#[derive(Debug, Clone)]
enum QueryAggOutKind {
    Count,
    Sum,
    Avg,
    Min,
    Max,
    Uniq,
    Quantile(f64),
}

#[derive(Debug, Clone)]
enum QueryProjPlan {
    GroupKey(usize),
    Agg(usize),
}

#[derive(Debug, Clone)]
enum MvWherePred {
    Eq {
        mv_key_name: String,
        val: JsonValue,
    },
    In {
        mv_key_name: String,
        vals: Vec<JsonValue>,
    },
    /// Aligned time-bucket range predicate on a `TimeBucket` MV key (stored as Unix ns i64).
    TimeRange {
        mv_key_name: String,
        op: BinOp,
        bound_ns: u64,
    },
}

fn literal_to_json(lit: &Literal) -> JsonValue {
    match lit {
        Literal::Null => JsonValue::Null,
        Literal::Bool(b) => JsonValue::Bool(*b),
        Literal::Int(i) => JsonValue::Int(*i),
        Literal::UInt(u) => JsonValue::from_u64(*u),
        Literal::Float(f) => JsonValue::Float(*f),
        Literal::Str(s) => JsonValue::String(s.clone()),
    }
}

fn literal_to_timestamp_ns(lit: &Literal) -> Option<u64> {
    match lit {
        Literal::Int(i) if *i >= 0 => Some(*i as u64),
        Literal::Str(s) => parse_iso_timestamp_ns(s),
        _ => None,
    }
}

fn parse_iso_timestamp_ns(s: &str) -> Option<u64> {
    let trimmed = s.trim().trim_end_matches('Z');
    let (date_part, time_part) = trimmed
        .split_once('T')
        .or_else(|| trimmed.split_once(' '))
        .unwrap_or((trimmed, "00:00:00"));
    let mut dp = date_part.split('-');
    let year: i64 = dp.next()?.parse().ok()?;
    let month: i64 = dp.next()?.parse().ok()?;
    let day: i64 = dp.next()?.parse().ok()?;
    if dp.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let (hms, frac) = time_part.split_once('.').unwrap_or((time_part, ""));
    let mut tp = hms.split(':');
    let hour: u64 = tp.next()?.parse().ok()?;
    let min: u64 = tp.next().unwrap_or("0").parse().ok()?;
    let sec: u64 = tp.next().unwrap_or("0").parse().ok()?;
    if tp.next().is_some() || hour > 23 || min > 59 || sec > 59 {
        return None;
    }
    let sub_ns: u64 = if frac.is_empty() {
        0
    } else {
        let digits: String = frac.chars().take(9).collect();
        if !digits.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let v: u64 = digits.parse().ok()?;
        v.saturating_mul(10u64.pow((9 - digits.len()) as u32))
    };
    let days = days_from_civil(year, month, day);
    if days < 0 {
        return None;
    }
    let secs = (days as u64)
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + min * 60 + sec)?;
    secs.checked_mul(NS_PER_SECOND)?.checked_add(sub_ns)
}

/// Howard Hinnant's exact civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn flatten_and<'a>(expr: &'a Expr, out: &mut Vec<&'a Expr>) {
    if let Expr::Binary {
        left,
        op: BinOp::And,
        right,
    } = expr
    {
        flatten_and(left, out);
        flatten_and(right, out);
    } else {
        out.push(expr);
    }
}

fn match_where_for_mv(
    where_clause: Option<&Expr>,
    def: &MaterializedViewDef,
) -> Option<Vec<MvWherePred>> {
    let Some(w) = where_clause else {
        return Some(Vec::new());
    };
    let mut conjuncts = Vec::new();
    flatten_and(w, &mut conjuncts);

    let mut direct_keys: BTreeMap<CanonKey, String> = BTreeMap::new();
    let mut time_keys: Vec<(CanonKey, TimeBucketGranularity, String)> = Vec::new();
    for gk in &def.group_by_keys {
        if let Some((ck, gran_opt)) = canonical_mv_group_key(gk) {
            if let Some(gran) = gran_opt {
                time_keys.push((ck, gran, gk.output_name().to_string()));
            } else {
                direct_keys.insert(ck, gk.output_name().to_string());
            }
        }
    }

    let mut preds = Vec::with_capacity(conjuncts.len());
    for cj in conjuncts {
        match cj {
            Expr::Binary {
                left,
                op: BinOp::Eq,
                right,
            } => {
                let (col_expr, lit) = match (left.as_ref(), right.as_ref()) {
                    (e, Expr::Literal(l)) => (e, l),
                    (Expr::Literal(l), e) => (e, l),
                    _ => return None,
                };
                // SQL 3-valued logic: `col = NULL` is always UNKNOWN (never matches NULL groups).
                if matches!(lit, Literal::Null) {
                    return None;
                }
                if let Some(ck) = canonical_expr_key(col_expr)
                    && let Some(mv_k) = direct_keys.get(&ck)
                {
                    preds.push(MvWherePred::Eq {
                        mv_key_name: mv_k.clone(),
                        val: literal_to_json(lit),
                    });
                    continue;
                }
                return None;
            }
            Expr::InList { expr, list } => {
                let ck = canonical_expr_key(expr)?;
                let mv_k = direct_keys.get(&ck)?;
                // SQL 3-valued logic: drop `NULL` entries from `IN (...)` so NULL never matches NULL.
                preds.push(MvWherePred::In {
                    mv_key_name: mv_k.clone(),
                    vals: list
                        .iter()
                        .filter(|l| !matches!(l, Literal::Null))
                        .map(literal_to_json)
                        .collect(),
                });
            }
            Expr::Binary { left, op, right }
                if matches!(op, BinOp::Ge | BinOp::Lt | BinOp::Gt | BinOp::Le) =>
            {
                let (col_expr, eff_op, lit) = match (
                    crate::query::planner::without_mark(left),
                    crate::query::planner::without_mark(right),
                ) {
                    (e, Expr::Literal(l)) => (e, *op, l),
                    (Expr::Literal(l), e) => {
                        let flipped = match *op {
                            BinOp::Ge => BinOp::Le,
                            BinOp::Le => BinOp::Ge,
                            BinOp::Gt => BinOp::Lt,
                            BinOp::Lt => BinOp::Gt,
                            other => other,
                        };
                        (e, flipped, l)
                    }
                    _ => return None,
                };
                let ck = canonical_expr_key(col_expr)?;
                let bound_ns = literal_to_timestamp_ns(lit)?;
                // Only safe for `>=` and `<` when `bound_ns` lies strictly on a bucket boundary!
                if !matches!(eff_op, BinOp::Ge | BinOp::Lt) {
                    return None;
                }
                let (_, _, mv_k) = time_keys.iter().find(|(tk, gran, _)| {
                    *tk == ck && bound_ns.is_multiple_of(granularity_step_ns(*gran))
                })?;
                preds.push(MvWherePred::TimeRange {
                    mv_key_name: mv_k.clone(),
                    op: eff_op,
                    bound_ns,
                });
            }
            _ => return None,
        }
    }
    Some(preds)
}

fn is_non_null_core_numeric(canon: &str) -> bool {
    matches!(
        canon,
        "cost_usd" | "duration_ms" | "duration_ns" | "input_tokens" | "output_tokens" | "total_tokens"
    )
}

fn match_agg_for_mv(
    expr: &Expr,
    def: &MaterializedViewDef,
) -> Option<QueryAggSpec> {
    let find_mv_agg = |func_match: &dyn Fn(&MvAggregateFunc) -> bool,
                       target_col: Option<&CanonKey>|
     -> Option<String> {
        for a in &def.aggregates {
            if a.condition.is_some() {
                continue;
            }
            if !func_match(&a.func) {
                continue;
            }
            if let Some(tc) = target_col {
                let mv_col_canon = if let Some(rest) = a
                    .expr
                    .trim()
                    .strip_prefix("attributes.")
                    .or_else(|| a.expr.trim().strip_prefix("attrs."))
                {
                    let rl = rest.trim().to_ascii_lowercase();
                    if is_promoted_tenant_key(&rl) {
                        CanonKey::Col(rl)
                    } else {
                        CanonKey::Attr(rest.trim().to_string())
                    }
                } else {
                    CanonKey::Col(canonical_col_name(&a.expr))
                };
                if &mv_col_canon != tc {
                    continue;
                }
            } else if matches!(a.func, MvAggregateFunc::Count)
                && !matches!(a.expr.trim(), "" | "*" | "1")
            {
                // Never treat `COUNT(nullable_col)` as unconditional `COUNT(*)`.
                continue;
            }
            return Some(a.alias.clone());
        }
        None
    };

    match expr {
        // Never answer exact `COUNT(DISTINCT x)` from an MV `Uniq` state, which switches
        // to an approximate 1024-register HLL above 4,096 distinct values (`uniq`/`uniqHLL12`
        // below still use the MV rewrite).
        Expr::CountDistinct(_) => None,
        Expr::Function { name, args } => {
            let up = name.to_ascii_uppercase();
            match up.as_str() {
                "COUNT" => {
                    let is_star = args.is_empty()
                        || matches!(args.first(), Some(Expr::Column(c)) if c == "*")
                        || matches!(args.first(), Some(Expr::Literal(Literal::Int(1))));
                    if !is_star {
                        return None;
                    }
                    let mv_alias = find_mv_agg(&|f| matches!(f, MvAggregateFunc::Count), None)?;
                    Some(QueryAggSpec::DirectState {
                        mv_alias,
                        kind: QueryAggOutKind::Count,
                    })
                }
                "SUM" if args.len() == 1 => {
                    let ck = canonical_expr_key(&args[0])?;
                    let mv_alias = find_mv_agg(&|f| matches!(f, MvAggregateFunc::Sum), Some(&ck))?;
                    Some(QueryAggSpec::DirectState {
                        mv_alias,
                        kind: QueryAggOutKind::Sum,
                    })
                }
                "AVG" if args.len() == 1 => {
                    let ck = canonical_expr_key(&args[0])?;
                    if let Some(mv_alias) =
                        find_mv_agg(&|f| matches!(f, MvAggregateFunc::Avg), Some(&ck))
                    {
                        return Some(QueryAggSpec::DirectState {
                            mv_alias,
                            kind: QueryAggOutKind::Avg,
                        });
                    }
                    // Exact `AVG` derivation from `SUM(col) / COUNT(*)` for guaranteed non-null core numeric columns!
                    if let CanonKey::Col(ref col_name) = ck
                        && is_non_null_core_numeric(col_name)
                        && let Some(sum_alias) =
                            find_mv_agg(&|f| matches!(f, MvAggregateFunc::Sum), Some(&ck))
                        && let Some(count_alias) =
                            find_mv_agg(&|f| matches!(f, MvAggregateFunc::Count), None)
                    {
                        return Some(QueryAggSpec::AvgFromSumCount {
                            sum_alias,
                            count_alias,
                        });
                    }
                    None
                }
                "MIN" if args.len() == 1 => {
                    let ck = canonical_expr_key(&args[0])?;
                    let mv_alias = find_mv_agg(&|f| matches!(f, MvAggregateFunc::Min), Some(&ck))?;
                    Some(QueryAggSpec::DirectState {
                        mv_alias,
                        kind: QueryAggOutKind::Min,
                    })
                }
                "MAX" if args.len() == 1 => {
                    let ck = canonical_expr_key(&args[0])?;
                    let mv_alias = find_mv_agg(&|f| matches!(f, MvAggregateFunc::Max), Some(&ck))?;
                    Some(QueryAggSpec::DirectState {
                        mv_alias,
                        kind: QueryAggOutKind::Max,
                    })
                }
                "UNIQ" | "UNIQCOMBINED" | "UNIQHLL12" if args.len() == 1 => {
                    let ck = canonical_expr_key(&args[0])?;
                    let mv_alias = find_mv_agg(&|f| matches!(f, MvAggregateFunc::Uniq), Some(&ck))?;
                    Some(QueryAggSpec::DirectState {
                        mv_alias,
                        kind: QueryAggOutKind::Uniq,
                    })
                }
                // Note: `PERCENTILE_DISC_ASC` / `PERCENTILE_DISC_DESC` are intentionally
                // excluded here so discrete percentiles are NEVER served from interpolating/DDSketch MV states.
                "QUANTILE" | "PERCENTILE" | "PERCENTILE_CONT" if args.len() == 2 => {
                    let (p, col_expr) = match (&args[0], &args[1]) {
                        (Expr::Literal(Literal::Float(f)), e) => (*f, e),
                        (e, Expr::Literal(Literal::Float(f))) => (*f, e),
                        _ => return None,
                    };
                    let ck = canonical_expr_key(col_expr)?;
                    let mv_alias = find_mv_agg(
                        &|f| matches!(f, MvAggregateFunc::Quantile(_) | MvAggregateFunc::Quantiles(_)),
                        Some(&ck),
                    )?;
                    Some(QueryAggSpec::DirectState {
                        mv_alias,
                        kind: QueryAggOutKind::Quantile(p.clamp(0.0, 1.0)),
                    })
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn json_eq_loose(actual: &JsonValue, lit: &JsonValue) -> bool {
    if matches!(actual, JsonValue::Null) || matches!(lit, JsonValue::Null) {
        return false;
    }
    if crate::cluster::apply_level::bool_number_compare_active()
        && matches!(actual, JsonValue::Bool(_))
        && let Some((a, b)) = crate::codec::json::bool_as_number(actual, lit)
    {
        return crate::query::spill::cmp_json_total(&a, &b) == Ordering::Equal;
    }
    match (actual, lit) {
        (JsonValue::Int(x), JsonValue::Float(y)) => (*x as f64 - *y).abs() <= f64::EPSILON,
        (JsonValue::Float(x), JsonValue::Int(y)) => (*x - *y as f64).abs() <= f64::EPSILON,
        (JsonValue::String(x), JsonValue::String(y)) => x == y,
        _ => actual == lit,
    }
}

fn json_cmp_sort(a: &JsonValue, b: &JsonValue) -> Ordering {
    // Match `executor.rs::compare_json_total`: `Null < NonNull` (ASC = NULLS FIRST, DESC = NULLS LAST).
    match (a, b) {
        (JsonValue::Null, JsonValue::Null) => Ordering::Equal,
        (JsonValue::Null, _) => Ordering::Less,
        (_, JsonValue::Null) => Ordering::Greater,
        (JsonValue::Int(x), JsonValue::Int(y)) => x.cmp(y),
        (JsonValue::Float(x), JsonValue::Float(y)) => x.total_cmp(y),
        (JsonValue::Int(x), JsonValue::Float(y)) => (*x as f64).total_cmp(y),
        (JsonValue::Float(x), JsonValue::Int(y)) => x.total_cmp(&(*y as f64)),
        (JsonValue::String(x), JsonValue::String(y)) => x.cmp(y),
        (JsonValue::Bool(x), JsonValue::Bool(y)) => x.cmp(y),
        _ => a.to_canonical_string().cmp(&b.to_canonical_string()),
    }
}

fn default_col_name_for_expr(expr: &Expr, idx: usize) -> String {
    match expr {
        Expr::Column(c) => c.clone(),
        Expr::Function { name, .. } => format!("{name}_{idx}"),
        _ => format!("col_{idx}"),
    }
}

fn finalize_agg_state(st: &AggregateState, kind: &QueryAggOutKind) -> JsonValue {
    match (st, kind) {
        (AggregateState::Count(c), QueryAggOutKind::Count) => JsonValue::Int(c.finalize() as i64),
        (AggregateState::Sum(s), QueryAggOutKind::Sum) => {
            if s.count == 0 {
                JsonValue::Null
            } else {
                JsonValue::Float(s.finalize())
            }
        }
        (AggregateState::Avg(a), QueryAggOutKind::Avg) => {
            a.finalize().map(JsonValue::Float).unwrap_or(JsonValue::Null)
        }
        (AggregateState::Min(m), QueryAggOutKind::Min) => m
            .finalize()
            .map(AggregateScalar::to_json)
            .unwrap_or(JsonValue::Null),
        (AggregateState::Max(m), QueryAggOutKind::Max) => m
            .finalize()
            .map(AggregateScalar::to_json)
            .unwrap_or(JsonValue::Null),
        (AggregateState::Uniq(u), QueryAggOutKind::Uniq) => JsonValue::Int(u.finalize() as i64),
        (AggregateState::Quantile(q), QueryAggOutKind::Quantile(p)) => q
            .quantile(*p)
            .map(JsonValue::Float)
            .unwrap_or(JsonValue::Null),
        _ => JsonValue::Null,
    }
}

fn resolve_gb_expr<'a>(
    gb_raw: &'a Expr,
    projections: &'a [SelectItem],
) -> &'a Expr {
    let ord_idx = match gb_raw {
        Expr::Ordinal(ord) if *ord >= 1 => Some(*ord - 1),
        Expr::Literal(Literal::Int(ord))
            if *ord >= 1
                && crate::cluster::apply_level::legacy_sql_ordinal_and_alias_rules_active() =>
        {
            usize::try_from(*ord - 1).ok()
        }
        _ => None,
    };
    if let Some(idx) = ord_idx
        && let Some(SelectItem::Expr { expr, .. }) = projections.get(idx)
    {
        return expr;
    }
    if let Expr::Column(col) = gb_raw {
        for item in projections {
            if let SelectItem::Expr {
                expr,
                alias: Some(al),
            } = item
                && al.eq_ignore_ascii_case(col)
            {
                return expr;
            }
        }
    }
    gb_raw
}

/// Attempt to transparently rewrite a `SELECT ... FROM spans` aggregation query onto a
/// covered, fresh, tenant-isolated `MaterializedView` in `< 0.5 ms`.
///
/// Returns `Ok(None)` immediately (zero overhead) if no MV covers the query safely.
#[allow(clippy::too_many_arguments)]
pub fn try_transparent_mv_rewrite(
    db: &TrajectDb,
    stmt: &SelectStmt,
    live_span_count: u64,
    total_segments: usize,
    caller_tenant: Option<&str>,
    is_admin: bool,
    has_non_admin_rls: bool,
    start: Instant,
) -> Result<Option<QueryResult>> {
    // 1. O(1) lock-free ~2 ns fast-reject when no valid spans MVs exist!
    if !db.mv_catalog().has_spans_mvs() || !db.mv_catalog().is_span_coverage_valid() {
        return Ok(None);
    }
    if stmt.from != TableRef::Spans
        || stmt.distinct
        || stmt.with_rollup
        || stmt.having.is_some()
        || stmt.limit_by.is_some()
        || stmt.sample.is_some()
        || !stmt.joins.is_empty()
        || !stmt.array_joins.is_empty()
        || !stmt.set_ops.is_empty()
        || stmt.projections.is_empty()
        || (has_non_admin_rls && !is_admin)
    {
        return Ok(None);
    }
    if stmt.projections.iter().any(|p| matches!(p, SelectItem::Wildcard)) {
        return Ok(None);
    }

    // O(1) Arc snapshot of candidate spans-MV definitions without taking `mvs.read()`,
    // cloning definitions, or walking MV groups.
    let cand_defs = db.mv_catalog().list_span_rewrite_defs();
    if cand_defs.is_empty() {
        return Ok(None);
    }

    // Build effective GROUP BY expression list
    let gb_exprs: Vec<Expr> = if !stmt.group_by_exprs.is_empty() {
        stmt.group_by_exprs
            .iter()
            .map(|e| resolve_gb_expr(e, &stmt.projections).clone())
            .collect()
    } else {
        stmt.group_by
            .iter()
            .map(|s| {
                let col_e = Expr::Column(s.clone());
                resolve_gb_expr(&col_e, &stmt.projections).clone()
            })
            .collect()
    };

    'cand: for def in cand_defs.iter() {
        // Require a true unconditional `COUNT(*)`/`COUNT(1)` aggregate on the MV (never `COUNT(nullable_col)`).
        let Some(uncond_count_alias) = def
            .aggregates
            .iter()
            .find(|a| {
                a.condition.is_none()
                    && matches!(a.func, MvAggregateFunc::Count)
                    && matches!(a.expr.trim(), "" | "*" | "1")
            })
            .map(|a| a.alias.as_str())
        else {
            continue;
        };
        // Check RBAC/tenant access
        if !is_admin
            && let Some(mt) = def.tenant_scope.as_deref()
            && !caller_tenant.is_some_and(|ct| ct.eq_ignore_ascii_case(mt))
        {
            continue;
        }

        // Match WHERE predicates against MV group keys
        let Some(where_preds) = match_where_for_mv(stmt.where_clause.as_ref(), def) else {
            continue;
        };

        // Match GROUP BY expressions (exact OR coarser time-bucket roll-up!)
        let mut group_specs: Vec<(Expr, QueryGroupSpec)> = Vec::with_capacity(gb_exprs.len());
        for gbe in &gb_exprs {
            if let Some((ck, q_gran)) = parse_time_bucket_expr(gbe) {
                let mut found = None;
                for gk in &def.group_by_keys {
                    if let Some((mck, Some(m_gran))) = canonical_mv_group_key(gk)
                        && mck == ck
                        && can_rollup_granularity(m_gran, q_gran)
                    {
                        found = Some(QueryGroupSpec::TimeRollup {
                            mv_key_name: gk.output_name().to_string(),
                            target_gran: q_gran,
                        });
                        break;
                    }
                }
                let Some(spec) = found else {
                    continue 'cand;
                };
                group_specs.push((gbe.clone(), spec));
            } else if let Some(ck) = canonical_expr_key(gbe) {
                let mut found = None;
                for gk in &def.group_by_keys {
                    if let Some((mck, None)) = canonical_mv_group_key(gk)
                        && mck == ck
                    {
                        found = Some(QueryGroupSpec::Direct {
                            mv_key_name: gk.output_name().to_string(),
                        });
                        break;
                    }
                }
                let Some(spec) = found else {
                    continue 'cand;
                };
                group_specs.push((gbe.clone(), spec));
            } else {
                continue 'cand;
            }
        }

        // Match every projection to either a GROUP BY key or a covered MV aggregate
        let mut agg_specs: Vec<QueryAggSpec> = Vec::new();
        let mut proj_plans: Vec<(String, QueryProjPlan)> =
            Vec::with_capacity(stmt.projections.len());
        let mut has_any_agg = false;

        for (pidx, item) in stmt.projections.iter().enumerate() {
            let SelectItem::Expr { expr, alias } = item else {
                continue 'cand;
            };
            let out_name = alias
                .clone()
                .unwrap_or_else(|| default_col_name_for_expr(expr, pidx));
            if let Some(gidx) = group_specs.iter().position(|(ge, _)| ge == expr) {
                proj_plans.push((out_name, QueryProjPlan::GroupKey(gidx)));
            } else if let Some(aspec) = match_agg_for_mv(expr, def) {
                let aidx = agg_specs.len();
                agg_specs.push(aspec);
                has_any_agg = true;
                proj_plans.push((out_name, QueryProjPlan::Agg(aidx)));
            } else {
                continue 'cand;
            }
        }

        // Must be an aggregate or GROUP BY query (never hijack raw span scans)
        if !has_any_agg && group_specs.is_empty() {
            continue;
        }

        // Verify every ORDER BY item resolves cleanly against projected columns or GROUP BY keys
        let mut order_cols: Vec<(usize, bool)> = Vec::with_capacity(stmt.order_by.len());
        for OrderByItem {
            column,
            desc,
            expr,
            nulls_first,
        } in &stmt.order_by
        {
            if nulls_first.is_some() {
                continue 'cand;
            }
            let ord_idx = match expr {
                Some(Expr::Ordinal(ord)) if *ord >= 1 => Some(*ord - 1),
                Some(Expr::Literal(Literal::Int(ord)))
                    if *ord >= 1
                        && crate::cluster::apply_level::legacy_sql_ordinal_and_alias_rules_active() =>
                {
                    usize::try_from(*ord - 1).ok()
                }
                _ => None,
            };
            if let Some(idx) = ord_idx
                && idx < proj_plans.len()
            {
                order_cols.push((idx, *desc));
                continue;
            }
            if let Some(pos) = proj_plans
                .iter()
                .position(|(name, _)| name.eq_ignore_ascii_case(column))
            {
                order_cols.push((pos, *desc));
                continue;
            }
            if let Some(oe) = expr
                && let Some(gidx) = group_specs.iter().position(|(ge, _)| ge == oe)
                && let Some(pos) = proj_plans
                    .iter()
                    .position(|(_, pp)| matches!(pp, QueryProjPlan::GroupKey(g) if *g == gidx))
            {
                order_cols.push((pos, *desc));
                continue;
            }
            continue 'cand;
        }

        // Non-retractable states (`min`/`max`/`uniq`/`quantile`) are wrong after any LWW
        // retraction. Pass this into the atomic check so a retracted MV is rejected BEFORE
        // its groups are copied under the MV read lock.
        let needs_retraction_free = agg_specs.iter().any(|a| {
            matches!(
                a,
                QueryAggSpec::DirectState {
                    kind: QueryAggOutKind::Min
                        | QueryAggOutKind::Max
                        | QueryAggOutKind::Uniq
                        | QueryAggOutKind::Quantile(_),
                    ..
                }
            )
        });

        // Guard against `MvGroupKey::Column("project_id")` NULL -> `""` coercion ambiguity:
        // if this query groups/filters on a `Column("project_id")` key and any live MV row has
        // `""` (which conflates absent/NULL `project_id` with empty string), fall back safely!
        // `refs_pk` goes into the atomic check, which refuses such an MV BEFORE its groups are
        // copied whenever the empty group would survive the caller's tenant filter.
        let coerced_project_key: Option<&str> = def
            .group_by_keys
            .iter()
            .find(|gk| {
                matches!(gk, MvGroupKey::Column(c) if c.trim().eq_ignore_ascii_case("project_id"))
            })
            .map(|gk| gk.output_name());
        let refs_pk = coerced_project_key.is_some_and(|pk_name| {
            group_specs.iter().any(|(_, gs)| match gs {
                QueryGroupSpec::Direct { mv_key_name } => mv_key_name == pk_name,
                QueryGroupSpec::TimeRollup { .. } => false,
            }) || where_preds.iter().any(|wp| match wp {
                MvWherePred::Eq { mv_key_name, .. } | MvWherePred::In { mv_key_name, .. } => {
                    mv_key_name == pk_name
                }
                MvWherePred::TimeRange { .. } => false,
            })
        });

        // === MATCHED! Atomically re-verify O(1) coverage + snapshot scoped MV rows under ONE lock ===
        let Some((atomic_cand, mv_rows)) = db
            .mv_catalog()
            .query_span_rewrite_candidate_and_rows_gated(
                &def.name,
                live_span_count,
                caller_tenant,
                is_admin,
                needs_retraction_free,
                refs_pk,
            )?
        else {
            continue 'cand;
        };
        if atomic_cand.has_retraction && needs_retraction_free {
            continue 'cand;
        }

        // Exact check on the copied rows (after the tenant filter) for the callers the atomic
        // check cannot decide in O(1).
        if refs_pk
            && let Some(pk_name) = coerced_project_key
            && mv_rows.iter().any(|mrow| {
                let is_live = mrow
                    .states
                    .get(uncond_count_alias)
                    .is_none_or(|st| !matches!(st, AggregateState::Count(c) if c.finalize() == 0));
                is_live
                    && matches!(
                        mrow.group_keys.get(pk_name),
                        Some(JsonValue::String(s)) if s.is_empty()
                    )
            })
        {
            continue 'cand;
        }

        enum AccSlot {
            Single(Option<AggregateState>),
            AvgSumCount { sum: f64, cnt: u64 },
        }

        let make_slots = || -> Vec<AccSlot> {
            agg_specs
                .iter()
                .map(|sp| match sp {
                    QueryAggSpec::DirectState { .. } => AccSlot::Single(None),
                    QueryAggSpec::AvgFromSumCount { .. } => AccSlot::AvgSumCount { sum: 0.0, cnt: 0 },
                })
                .collect()
        };

        let mut grouped: BTreeMap<Vec<String>, (Vec<JsonValue>, Vec<AccSlot>)> = BTreeMap::new();
        for mrow in &mv_rows {
            // Skip 0-count ghost groups left behind by LWW retractions!
            if let Some(AggregateState::Count(c)) = mrow.states.get(uncond_count_alias)
                && c.finalize() == 0
            {
                continue;
            }
            // Apply WHERE predicates on MV group keys
            let mut keep = true;
            for wp in &where_preds {
                match wp {
                    MvWherePred::Eq { mv_key_name, val } => {
                        let actual = mrow.group_keys.get(mv_key_name).unwrap_or(&JsonValue::Null);
                        if !json_eq_loose(actual, val) {
                            keep = false;
                            break;
                        }
                    }
                    MvWherePred::In { mv_key_name, vals } => {
                        let actual = mrow.group_keys.get(mv_key_name).unwrap_or(&JsonValue::Null);
                        if !vals.iter().any(|v| json_eq_loose(actual, v)) {
                            keep = false;
                            break;
                        }
                    }
                    MvWherePred::TimeRange {
                        mv_key_name,
                        op,
                        bound_ns,
                    } => {
                        let Some(b_ns) = mrow.group_keys.get(mv_key_name).and_then(|v| v.as_u64())
                        else {
                            keep = false;
                            break;
                        };
                        let ok = match op {
                            BinOp::Ge => b_ns >= *bound_ns,
                            BinOp::Lt => b_ns < *bound_ns,
                            _ => false,
                        };
                        if !ok {
                            keep = false;
                            break;
                        }
                    }
                }
            }
            if !keep {
                continue;
            }

            let mut gvals: Vec<JsonValue> = Vec::with_capacity(group_specs.len());
            let mut gkey_str: Vec<String> = Vec::with_capacity(group_specs.len());
            for (_, gspec) in &group_specs {
                let gv = match gspec {
                    QueryGroupSpec::Direct { mv_key_name } => mrow
                        .group_keys
                        .get(mv_key_name)
                        .cloned()
                        .unwrap_or(JsonValue::Null),
                    QueryGroupSpec::TimeRollup {
                        mv_key_name,
                        target_gran,
                    } => match mrow.group_keys.get(mv_key_name).and_then(|v| v.as_u64()) {
                        Some(ts) => JsonValue::Int(target_gran.floor_ns(ts) as i64),
                        None => JsonValue::Null,
                    },
                };
                gkey_str.push(gv.to_canonical_string());
                gvals.push(gv);
            }

            let entry = grouped
                .entry(gkey_str)
                .or_insert_with(|| (gvals, make_slots()));
            for (slot, spec) in entry.1.iter_mut().zip(&agg_specs) {
                match (slot, spec) {
                    (AccSlot::Single(opt_st), QueryAggSpec::DirectState { mv_alias, .. }) => {
                        if let Some(src_st) = mrow.states.get(mv_alias) {
                            match opt_st {
                                None => *opt_st = Some(src_st.clone()),
                                Some(acc) => acc.merge(src_st)?,
                            }
                        }
                    }
                    (
                        AccSlot::AvgSumCount { sum, cnt },
                        QueryAggSpec::AvgFromSumCount {
                            sum_alias,
                            count_alias,
                        },
                    ) => {
                        if let Some(AggregateState::Sum(s)) = mrow.states.get(sum_alias) {
                            *sum += s.finalize();
                        }
                        if let Some(AggregateState::Count(c)) = mrow.states.get(count_alias) {
                            *cnt = cnt.saturating_add(c.finalize());
                        }
                    }
                    _ => {}
                }
            }
        }

        // Standard SQL semantics: ungrouped aggregate over 0 matching rows still emits 1 row!
        if grouped.is_empty() && group_specs.is_empty() {
            grouped.insert(Vec::new(), (Vec::new(), make_slots()));
        }

        let mut out_rows: Vec<Vec<JsonValue>> = Vec::with_capacity(grouped.len());
        for (_, (gvals, slots)) in grouped {
            let mut row = Vec::with_capacity(proj_plans.len());
            for (_, pplan) in &proj_plans {
                let cell = match pplan {
                    QueryProjPlan::GroupKey(gi) => gvals[*gi].clone(),
                    QueryProjPlan::Agg(ai) => match (&slots[*ai], &agg_specs[*ai]) {
                        (AccSlot::Single(Some(st)), QueryAggSpec::DirectState { kind, .. }) => {
                            finalize_agg_state(st, kind)
                        }
                        (
                            AccSlot::Single(None),
                            QueryAggSpec::DirectState {
                                kind: QueryAggOutKind::Count | QueryAggOutKind::Uniq,
                                ..
                            },
                        ) => JsonValue::Int(0),
                        (AccSlot::Single(None), QueryAggSpec::DirectState { .. }) => {
                            JsonValue::Null
                        }
                        (AccSlot::AvgSumCount { sum, cnt }, _) => {
                            if *cnt == 0 {
                                JsonValue::Null
                            } else {
                                JsonValue::Float(*sum / *cnt as f64)
                            }
                        }
                        _ => JsonValue::Null,
                    },
                };
                row.push(cell);
            }
            out_rows.push(row);
        }

        if !order_cols.is_empty() {
            out_rows.sort_by(|a, b| {
                for &(cidx, desc) in &order_cols {
                    let ord = json_cmp_sort(&a[cidx], &b[cidx]);
                    if ord != Ordering::Equal {
                        return if desc { ord.reverse() } else { ord };
                    }
                }
                Ordering::Equal
            });
        }
        if stmt.offset > 0 {
            if stmt.offset >= out_rows.len() {
                out_rows.clear();
            } else {
                out_rows.drain(0..stmt.offset);
            }
        }
        if let Some(lim) = stmt.limit
            && out_rows.len() > lim
        {
            out_rows.truncate(lim);
        }

        let columns: Vec<String> = proj_plans.into_iter().map(|(c, _)| c).collect();
        let mut extra = BTreeMap::new();
        extra.insert(
            "mv_rewrite".to_string(),
            JsonValue::String(def.name.clone()),
        );
        return Ok(Some(QueryResult {
            columns,
            rows: out_rows,
            elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
            segments_scanned: 0,
            segments_pruned: total_segments,
            text_output: None,
            extra_json: Some(JsonValue::Object(extra)),
        }));
    }

    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::DbConfig;
    use crate::model::ids::{SpanId, TraceId};
    use crate::model::span::{Span, SpanKind, SpanStatus};
    use crate::storage::materialized_views::{MvAggregateSpec, MvSourceTable};

    fn make_test_span(
        tid: TraceId,
        sid: SpanId,
        name: &str,
        kind: SpanKind,
        start_ns: u64,
        end_ns: u64,
    ) -> Span {
        let raw = format!(
            r#"{{"trace_id":"{}","span_id":"{}","name":"{name}","kind":"LLM","status":"OK","start_ns":{start_ns},"end_ns":{end_ns}}}"#,
            tid.to_hex(),
            sid.to_hex(),
        );
        let mut sp = Span::from_json(&crate::codec::json::parse(&raw).unwrap()).unwrap();
        sp.kind = kind;
        sp.status = SpanStatus::Ok;
        sp
    }

    fn test_temp_dir(tag: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!(
            "trajectdb_mv_rewrite_{}_{}_{}",
            tag,
            std::process::id(),
            crate::model::ids::now_unix_nanos()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn test_mv_rewrite_p0_null_3vl_and_ordering() {
        assert!(!json_eq_loose(&JsonValue::Null, &JsonValue::Null));
        assert!(!json_eq_loose(&JsonValue::Null, &JsonValue::String("a".into())));
        assert!(!json_eq_loose(&JsonValue::String("a".into()), &JsonValue::Null));
        assert!(json_eq_loose(&JsonValue::Int(5), &JsonValue::Float(5.0)));

        // Match executor.rs::compare_json_total: Null < NonNull (ASC = NULLS FIRST).
        assert_eq!(
            json_cmp_sort(&JsonValue::Null, &JsonValue::Int(0)),
            Ordering::Less
        );
        assert_eq!(
            json_cmp_sort(&JsonValue::Int(0), &JsonValue::Null),
            Ordering::Greater
        );
        assert_eq!(
            json_cmp_sort(&JsonValue::Null, &JsonValue::Null),
            Ordering::Equal
        );
    }

    #[test]
    fn test_mv_rewrite_p0_nullable_sum_count_3vl_ghost_and_project_id() {
        let dir = test_temp_dir("p0_all");
        let mut cfg = DbConfig::new(&dir);
        cfg.enable_query_cache = false;
        let db = TrajectDb::open(cfg).unwrap();

        // MV 1: Only has `COUNT(attributes.opt)` (nullable!) — MUST NOT hijack `COUNT(*)`!
        let mv_nullable_cnt = MaterializedViewDef::new(
            "mv_bad_cnt",
            MvSourceTable::Spans,
            None,
            vec![MvGroupKey::Column("model".into())],
            None,
            vec![MvAggregateSpec::new(
                "opt_cnt",
                MvAggregateFunc::Count,
                "attributes.opt",
            )],
        );
        db.mv_catalog().create_mv(mv_nullable_cnt, false).unwrap();

        // MV 2: Proper unconditional `COUNT(*)` + `SUM(attributes.bonus)` + `Column("project_id")`
        let mv_good = MaterializedViewDef::new(
            "mv_good_kpis",
            MvSourceTable::Spans,
            None,
            vec![
                MvGroupKey::Column("model".into()),
                MvGroupKey::Column("project_id".into()),
            ],
            None,
            vec![
                MvAggregateSpec::new("cnt", MvAggregateFunc::Count, "*"),
                MvAggregateSpec::new("sum_bonus", MvAggregateFunc::Sum, "attributes.bonus"),
                MvAggregateSpec::new("avg_bonus", MvAggregateFunc::Avg, "attributes.bonus"),
            ],
        );
        db.mv_catalog().create_mv(mv_good, false).unwrap();

        let tid = TraceId::new_random();
        let mut s1 = make_test_span(tid, SpanId::new_random(), "s1", SpanKind::Llm, 1_000_000, 2_000_000);
        s1.status = SpanStatus::Ok;
        s1.model = "m_with_bonus".into();
        s1.attributes.insert("project_id".into(), JsonValue::String("p1".into()));
        s1.attributes.insert("bonus".into(), JsonValue::Float(10.0));

        let mut s2 = make_test_span(tid, SpanId::new_random(), "s2", SpanKind::Llm, 2_000_000, 3_000_000);
        s2.status = SpanStatus::Ok;
        s2.model = "m_no_bonus".into();
        s2.attributes.insert("project_id".into(), JsonValue::String("p1".into()));
        // `bonus` intentionally absent (NULL)!

        db.ingest_spans(vec![s1, s2]).unwrap();
        db.flush().unwrap();

        // 1. `SUM(attributes->'bonus')` for all-NULL group `m_no_bonus` MUST emit `Null`, NOT `0.0`!
        let r_sum = db
            .query("SELECT model, sum(attributes->'bonus') AS sb FROM spans GROUP BY model ORDER BY sb ASC")
            .unwrap();
        assert_eq!(r_sum.segments_scanned, 0, "mv_good_kpis should serve query");
        assert_eq!(r_sum.rows.len(), 2);
        // ASC NULLS FIRST: `m_no_bonus` (Null) MUST come BEFORE `m_with_bonus` (10.0)!
        assert_eq!(r_sum.rows[0][0], JsonValue::String("m_no_bonus".into()));
        assert_eq!(r_sum.rows[0][1], JsonValue::Null);
        assert_eq!(r_sum.rows[1][0], JsonValue::String("m_with_bonus".into()));
        assert_eq!(r_sum.rows[1][1], JsonValue::Float(10.0));

        // 2. SQL 3-valued NULL in WHERE (`= NULL` returns 0 rows; `IN ('m_with_bonus', NULL)` returns 1 row).
        let r_eq_null = db
            .query("SELECT model, count() FROM spans WHERE model = NULL GROUP BY model")
            .unwrap();
        assert!(r_eq_null.rows.is_empty());
        let r_in_null = db
            .query("SELECT model, count() FROM spans WHERE model IN ('m_with_bonus', NULL) GROUP BY model")
            .unwrap();
        assert_eq!(r_in_null.rows.len(), 1);
        assert_eq!(r_in_null.rows[0][0], JsonValue::String("m_with_bonus".into()));

        // 3. `attributes->'project_id'` MUST NOT match `MvGroupKey::Column("project_id")`!
        let r_attr_pid = db
            .query("SELECT attributes->'project_id' AS pid, count() FROM spans GROUP BY attributes->'project_id'")
            .unwrap();
        assert!(
            r_attr_pid.segments_scanned > 0,
            "attributes->'project_id' must stay distinct from MvGroupKey::Column(\"project_id\")"
        );

        // 4. Drop `mv_good_kpis` -> `mv_bad_cnt` (only COUNT(attributes.opt)) MUST NOT hijack COUNT(*)!
        db.mv_catalog().drop_mv("mv_good_kpis").unwrap();
        let r_bad = db
            .query("SELECT model, count() FROM spans GROUP BY model")
            .unwrap();
        assert!(
            r_bad.segments_scanned > 0,
            "COUNT(nullable_col) MV must never hijack COUNT(*)"
        );

        // 5. Missing `project_id` span + `MvGroupKey::Column("project_id")` falls back to raw scan (preserves NULL!).
        let mv_pid_col = MaterializedViewDef::new(
            "mv_pid_col",
            MvSourceTable::Spans,
            None,
            vec![MvGroupKey::Column("project_id".into())],
            None,
            vec![MvAggregateSpec::new("cnt", MvAggregateFunc::Count, "*")],
        );
        db.mv_catalog().create_mv(mv_pid_col, false).unwrap();
        db.query("CREATE MATERIALIZED VIEW mv_pid_pop POPULATE AS SELECT project_id, count() AS cnt FROM spans GROUP BY project_id")
            .unwrap();
        let s3 = make_test_span(tid, SpanId::new_random(), "s3", SpanKind::Llm, 3_000_000, 4_000_000);
        // No `project_id` attribute -> NULL in raw executor, coerced to `""` in Column("project_id") MV
        db.ingest_spans(vec![s3]).unwrap();
        db.flush().unwrap();
        let r_pid_null = db
            .query("SELECT project_id, count() FROM spans GROUP BY project_id ORDER BY project_id ASC")
            .unwrap();
        assert_eq!(r_pid_null.rows.len(), 2);
        assert_eq!(
            r_pid_null.rows[0][0],
            JsonValue::Null,
            "absent project_id must return NULL, not empty string"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bool_number_mv_rewrite_loose_eq() {
        assert!(json_eq_loose(&JsonValue::Bool(true), &JsonValue::Int(1)));
        assert!(json_eq_loose(&JsonValue::Bool(false), &JsonValue::Int(0)));
        assert!(json_eq_loose(&JsonValue::Bool(true), &JsonValue::Float(1.0)));
        assert!(!json_eq_loose(&JsonValue::Bool(true), &JsonValue::Int(0)));
        assert!(!json_eq_loose(&JsonValue::Bool(true), &JsonValue::Float(f64::NAN)));
        // One-way only: stored number against Bool literal stays non-coercing.
        assert!(!json_eq_loose(&JsonValue::Int(1), &JsonValue::Bool(true)));
        assert!(!json_eq_loose(&JsonValue::Float(1.0), &JsonValue::Bool(true)));
        // Level 2 keeps pre-level-3 behavior.
        let _l2 = crate::cluster::apply_level::ApplyLevelScope::enter(2);
        assert!(!json_eq_loose(&JsonValue::Bool(true), &JsonValue::Int(1)));
    }

    #[test]
    fn test_canonical_expr_key_dotted_attr_apply_level_gate() {
        use crate::cluster::apply_level::{ApplyLevelScope, LEVEL_DOTTED_ATTR_ROW_PATH};

        let dotted_skip_cases = [
            ("attrs_string.status", "status"),
            ("spans.attrs_string.status", "status"),
            ("attrs_number.cost", "cost_usd"),
            ("spans.attrs_number.cost", "cost_usd"),
            ("attrs_bool.ok", "ok"),
            ("spans.attributes.status", "status"),
            ("ATTRIBUTES.status", "status"),
        ];

        let assert_controls = |ctx: &str| {
            assert_eq!(
                canonical_expr_key(&Expr::Column("attributes.status".into())),
                Some(CanonKey::Attr("status".into())),
                "{ctx}: attributes.status"
            );
            assert_eq!(
                canonical_expr_key(&Expr::Column("attrs.status".into())),
                Some(CanonKey::Attr("status".into())),
                "{ctx}: attrs.status"
            );
            assert_eq!(
                canonical_expr_key(&Expr::Column("attributes.org_id".into())),
                Some(CanonKey::Col("org_id".into())),
                "{ctx}: attributes.org_id"
            );
            assert_eq!(
                canonical_expr_key(&Expr::Column("status".into())),
                Some(CanonKey::Col("status".into())),
                "{ctx}: status"
            );
            assert_eq!(
                canonical_expr_key(&Expr::Column("spans.status".into())),
                Some(CanonKey::Col("status".into())),
                "{ctx}: spans.status"
            );
            assert_eq!(
                canonical_expr_key(&Expr::Column("cost".into())),
                Some(CanonKey::Col("cost_usd".into())),
                "{ctx}: cost"
            );
            assert_eq!(
                canonical_expr_key(&Expr::JsonExtract {
                    column: "attrs_string".into(),
                    path: "status".into(),
                    source_column: crate::query::ast::SubscriptSource::default(),
                }),
                Some(CanonKey::Attr("status".into())),
                "{ctx}: attrs_string['status']"
            );
        };

        let assert_level3 = |ctx: &str| {
            assert_controls(ctx);
            for (col, _) in dotted_skip_cases {
                assert_eq!(
                    canonical_expr_key(&Expr::Column(col.into())),
                    None,
                    "{ctx}: {col} must skip MV rewrite at level 3"
                );
            }
        };

        let assert_legacy = |ctx: &str| {
            assert_controls(ctx);
            for (col, legacy_col) in dotted_skip_cases {
                assert_eq!(
                    canonical_expr_key(&Expr::Column(col.into())),
                    Some(CanonKey::Col(legacy_col.into())),
                    "{ctx}: {col} must keep legacy canonical_col_name below level 3"
                );
            }
        };

        assert_level3("direct");
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 930, || {
            assert_legacy("unstamped");
            {
                let _lvl1 = ApplyLevelScope::enter(1);
                assert_legacy("level_1");
            }
            {
                let _lvl2 = ApplyLevelScope::enter(LEVEL_DOTTED_ATTR_ROW_PATH - 1);
                assert_legacy("level_2");
            }
            {
                let _lvl3 = ApplyLevelScope::enter(LEVEL_DOTTED_ATTR_ROW_PATH);
                assert_level3("level_3");
            }
        });
        {
            let _mig = crate::engine::ReplicatedApplyGuard::enter(0);
            assert_level3("standalone_migration");
        }
    }

    #[test]
    fn dotted_nested_attr_key_does_not_match_flat_mv_at_level_3() {
        let nested = Expr::Column("attributes.user.name".into());
        let flat = Expr::Column("attributes.region".into());
        // At level 3 (standalone default): nested dotted attribute key returns None, flat matches.
        assert_eq!(canonical_expr_key(&nested), None);
        assert_eq!(
            canonical_expr_key(&flat),
            Some(CanonKey::Attr("region".into()))
        );
        // At levels 1 and 2 (replicated apply below level 3): keeps legacy matching.
        for lvl in [1u32, 2u32] {
            let _apply = crate::engine::ReplicatedApplyGuard::enter(0);
            let _scope = crate::cluster::apply_level::ApplyLevelScope::enter(lvl);
            assert_eq!(
                canonical_expr_key(&nested),
                Some(CanonKey::Attr("user.name".into()))
            );
        }
    }
}
