//! Cross-shard source classification and usage validation for multi-shard coordinator queries.
//!
//! The coordinator inspects how a user query consumes each source (keys, additive sums,
//! extrema, `*Merge` combinators, or raw rows) before any Dremel rewrite, and carries that
//! summary to shards in `_tdb_cross_shard`. Each shard classifies its catalog sources
//! (incremental materialized views, custom tables, stored views, rollups, and table functions)
//! and refuses mismatched cross-shard reads with HTTP 400 while preserving exact re-aggregations,
//! complete views, and existing permission errors.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::codec::json::JsonValue;
use crate::engine::TrajectDb;
use crate::query::ast::{
    BinOp, Expr, JoinKind, Literal, SelectItem, SelectStmt, SetOpKind, Statement, TableRef,
};
use crate::query::executor::{LIVE_VIEW_PREFIX, parse_view_sql_with_dialect};
use crate::storage::materialized_views::{MvAggregateFunc, MvSourceTable};
use crate::streaming::incremental_mv::RollupMetricSpec;

pub(crate) const CROSS_SHARD_BODY_KEY: &str = "_tdb_cross_shard";
const MAX_CLASSIFY_DEPTH: usize = 8;

/// How a query consumes rows from one source.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SourceUse {
    /// True if raw rows, `COUNT(*)`, `AVG`, window functions, or any non-reaggregatable
    /// expression consumes this source.
    pub raw: bool,
    /// Lowercased column names used as grouping, distinct, filter, join, or distinct-count keys.
    pub keys: BTreeSet<String>,
    /// Lowercased column names consumed only inside additive `SUM(...)` expressions.
    pub sum_cols: BTreeSet<String>,
    /// Lowercased column names consumed inside `MIN(...)`.
    pub min_cols: BTreeSet<String>,
    /// Lowercased column names consumed inside `MAX(...)`.
    pub max_cols: BTreeSet<String>,
    /// Lowercased column names consumed inside `*Merge` / `*MergeIf` combinators.
    pub merge_cols: BTreeSet<String>,
}

impl SourceUse {
    pub(crate) fn raw_only() -> Self {
        Self {
            raw: true,
            ..Self::default()
        }
    }

    pub(crate) fn merge_from(&mut self, other: &Self) {
        self.raw |= other.raw;
        self.keys.extend(other.keys.iter().cloned());
        self.sum_cols.extend(other.sum_cols.iter().cloned());
        self.min_cols.extend(other.min_cols.iter().cloned());
        self.max_cols.extend(other.max_cols.iter().cloned());
        self.merge_cols.extend(other.merge_cols.iter().cloned());
    }

    pub(crate) fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        if self.raw {
            m.insert("raw".into(), JsonValue::Bool(true));
        }
        if !self.keys.is_empty() {
            m.insert("keys".into(), str_set_to_json(&self.keys));
        }
        if !self.sum_cols.is_empty() {
            m.insert("sum".into(), str_set_to_json(&self.sum_cols));
        }
        if !self.min_cols.is_empty() {
            m.insert("min".into(), str_set_to_json(&self.min_cols));
        }
        if !self.max_cols.is_empty() {
            m.insert("max".into(), str_set_to_json(&self.max_cols));
        }
        if !self.merge_cols.is_empty() {
            m.insert("merge".into(), str_set_to_json(&self.merge_cols));
        }
        JsonValue::Object(m)
    }

    pub(crate) fn from_json(v: &JsonValue) -> Option<Self> {
        let obj = v.as_object()?;
        Some(Self {
            raw: obj.get("raw").and_then(JsonValue::as_bool).unwrap_or(false),
            keys: json_to_str_set(obj.get("keys")),
            sum_cols: json_to_str_set(obj.get("sum")),
            min_cols: json_to_str_set(obj.get("min")),
            max_cols: json_to_str_set(obj.get("max")),
            merge_cols: json_to_str_set(obj.get("merge")),
        })
    }
}

/// Wire payload carried in JSON body field `_tdb_cross_shard` when a coordinator fans a read out
/// to more than one shard.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct CrossShardCarrier {
    pub broadcast: BTreeSet<String>,
    /// Single-source usage (used by `table_scan` shuffle RPCs and plain-projection derived reads).
    pub single_use: Option<SourceUse>,
    /// Per-source usages keyed by lowercased source name (bare name or canonical key).
    pub source_uses: BTreeMap<String, SourceUse>,
}

impl CrossShardCarrier {
    pub(crate) fn for_table_scan(broadcast: &HashSet<String>, table_use: SourceUse) -> Self {
        Self {
            broadcast: broadcast.iter().map(|s| s.to_ascii_lowercase()).collect(),
            single_use: Some(table_use),
            source_uses: BTreeMap::new(),
        }
    }

    pub(crate) fn for_select(
        sel: &SelectStmt,
        broadcast: &HashSet<String>,
        inherited_use: Option<&SourceUse>,
    ) -> Self {
        let source_uses = source_uses_for_select(sel, inherited_use);
        Self {
            broadcast: broadcast.iter().map(|s| s.to_ascii_lowercase()).collect(),
            single_use: None,
            source_uses,
        }
    }

    pub(crate) fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        if !self.broadcast.is_empty() {
            m.insert("broadcast".into(), str_set_to_json(&self.broadcast));
        }
        if let Some(ref single) = self.single_use {
            m.insert("use".into(), single.to_json());
        }
        if !self.source_uses.is_empty() {
            let mut um = BTreeMap::new();
            for (k, u) in &self.source_uses {
                um.insert(k.clone(), u.to_json());
            }
            m.insert("uses".into(), JsonValue::Object(um));
        }
        JsonValue::Object(m)
    }

    pub(crate) fn from_json(v: &JsonValue) -> Option<Self> {
        let obj = v.as_object()?;
        let broadcast = json_to_str_set(obj.get("broadcast"));
        let single_use = obj.get("use").and_then(SourceUse::from_json);
        let mut source_uses = BTreeMap::new();
        if let Some(uses_obj) = obj.get("uses").and_then(JsonValue::as_object) {
            for (k, uv) in uses_obj {
                if let Some(u) = SourceUse::from_json(uv) {
                    source_uses.insert(k.to_ascii_lowercase(), u);
                }
            }
        }
        Some(Self {
            broadcast,
            single_use,
            source_uses,
        })
    }

    pub(crate) fn use_for_source(&self, source_key: &str) -> Option<&SourceUse> {
        let low = source_key.to_ascii_lowercase();
        let bare = low.rsplit('.').next().unwrap_or(low.as_str());
        self.source_uses
            .get(&low)
            .or_else(|| self.source_uses.get(bare))
            .or(self.single_use.as_ref())
    }
}

pub(crate) fn strip_client_carrier(val: &mut JsonValue) {
    if let JsonValue::Object(map) = val {
        map.remove(CROSS_SHARD_BODY_KEY);
    }
}

pub(crate) fn extract_carrier(val: &JsonValue) -> Option<CrossShardCarrier> {
    val.as_object()?
        .get(CROSS_SHARD_BODY_KEY)
        .and_then(CrossShardCarrier::from_json)
}

fn str_set_to_json(set: &BTreeSet<String>) -> JsonValue {
    JsonValue::Array(set.iter().cloned().map(JsonValue::String).collect())
}

fn json_to_str_set(v: Option<&JsonValue>) -> BTreeSet<String> {
    v.and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_ascii_lowercase()))
                .collect()
        })
        .unwrap_or_default()
}

/// Returns true when a `TableRef::RolloutForest` carries any explicit argument.
/// A bare `rollout_forest` without arguments may refer to a user custom table of that name.
pub(crate) fn rollout_forest_has_args(tref: &TableRef) -> bool {
    matches!(
        tref,
        TableRef::RolloutForest {
            prompt_group: Some(_),
            ..
        } | TableRef::RolloutForest {
            project_id: Some(_),
            ..
        } | TableRef::RolloutForest { gamma: Some(_), .. }
            | TableRef::RolloutForest {
                gae_lambda: Some(_),
                ..
            }
            | TableRef::RolloutForest {
                method: Some(_),
                ..
            }
            | TableRef::RolloutForest {
                hydrate_top_k: Some(_),
                ..
            }
    )
}

/// Syntax-level multi-shard refusal for `ROLLOUT_FOREST(...)` with arguments and raw `rollup(...)`.
pub(crate) fn syntax_refusal_for_select(
    sel: &SelectStmt,
    inherited_use: Option<&SourceUse>,
) -> Option<String> {
    // 1. Refuse ROLLOUT_FOREST with arguments anywhere in the statement (including CTEs/subqueries).
    if select_contains_rollout_forest_with_args(sel) {
        return Some(crate::cluster::route_classes::ROLLOUT_FOREST_REASON.to_string());
    }
    // 2. Check RollupView usage across this SELECT and nested SELECTs.
    let uses = source_uses_for_select(sel, inherited_use);
    if select_has_raw_rollup(sel, &uses, inherited_use) {
        return Some(crate::cluster::route_classes::ROLLUP_QUERY_REASON.to_string());
    }
    None
}

fn select_contains_rollout_forest_with_args(sel: &SelectStmt) -> bool {
    if rollout_forest_has_args(&sel.from) {
        return true;
    }
    if let TableRef::Subquery(sub) = &sel.from
        && select_contains_rollout_forest_with_args(sub)
    {
        return true;
    }
    for cte in &sel.ctes {
        if select_contains_rollout_forest_with_args(&cte.query) {
            return true;
        }
    }
    for j in &sel.joins {
        if rollout_forest_has_args(&j.table) {
            return true;
        }
        if let TableRef::Subquery(sub) = &j.table
            && select_contains_rollout_forest_with_args(sub)
        {
            return true;
        }
        if j.on
            .as_ref()
            .is_some_and(expr_contains_rollout_forest_with_args)
        {
            return true;
        }
    }
    for p in &sel.projections {
        if let SelectItem::Expr { expr, .. } = p
            && expr_contains_rollout_forest_with_args(expr)
        {
            return true;
        }
    }
    if sel
        .where_clause
        .as_ref()
        .is_some_and(expr_contains_rollout_forest_with_args)
    {
        return true;
    }
    if sel
        .having
        .as_ref()
        .is_some_and(expr_contains_rollout_forest_with_args)
    {
        return true;
    }
    for (_, rhs) in &sel.set_ops {
        if select_contains_rollout_forest_with_args(rhs) {
            return true;
        }
    }
    false
}

fn expr_contains_rollout_forest_with_args(expr: &Expr) -> bool {
    match expr {
        Expr::ScalarSubquery(s) | Expr::Exists(s) => select_contains_rollout_forest_with_args(s),
        Expr::InSubquery {
            expr: inner,
            subquery,
        }
        | Expr::NotInSubquery {
            expr: inner,
            subquery,
        } => {
            expr_contains_rollout_forest_with_args(inner)
                || select_contains_rollout_forest_with_args(subquery)
        }
        Expr::Function { args, .. } => args.iter().any(expr_contains_rollout_forest_with_args),
        Expr::CountDistinct(e)
        | Expr::UnaryNeg(e)
        | Expr::Not(e)
        | Expr::Cast { expr: e, .. }
        | Expr::IsNull { expr: e, .. }
        | Expr::InList { expr: e, .. }
        | Expr::NotInList { expr: e, .. } => expr_contains_rollout_forest_with_args(e),
        Expr::Lambda { body, .. } => expr_contains_rollout_forest_with_args(body),
        Expr::Binary { left, right, .. } => {
            expr_contains_rollout_forest_with_args(left)
                || expr_contains_rollout_forest_with_args(right)
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            expr_contains_rollout_forest_with_args(expr)
                || expr_contains_rollout_forest_with_args(low)
                || expr_contains_rollout_forest_with_args(high)
        }
        Expr::Case {
            operand,
            branches,
            else_expr,
        } => {
            operand
                .as_deref()
                .is_some_and(expr_contains_rollout_forest_with_args)
                || branches.iter().any(|(c, t)| {
                    expr_contains_rollout_forest_with_args(c)
                        || expr_contains_rollout_forest_with_args(t)
                })
                || else_expr
                    .as_deref()
                    .is_some_and(expr_contains_rollout_forest_with_args)
        }
        Expr::Window {
            args,
            partition_by_exprs,
            order_by,
            ..
        } => {
            args.iter().any(expr_contains_rollout_forest_with_args)
                || partition_by_exprs
                    .iter()
                    .any(expr_contains_rollout_forest_with_args)
                || order_by.iter().any(|o| {
                    o.expr
                        .as_ref()
                        .is_some_and(expr_contains_rollout_forest_with_args)
                })
        }
        _ => false,
    }
}

fn rollup_source_key(name: &str) -> String {
    format!("rollup:{}", name.to_ascii_lowercase())
}

fn select_has_raw_rollup(
    sel: &SelectStmt,
    uses: &BTreeMap<String, SourceUse>,
    inherited_use: Option<&SourceUse>,
) -> bool {
    if let TableRef::RollupView { name } = &sel.from {
        let key = rollup_source_key(name);
        if uses.get(&key).is_some_and(|u| u.raw) {
            return true;
        }
    }
    if let TableRef::Subquery(sub) = &sel.from {
        // When `sel` is an outer derived query over `sub`, compute the renamed outer use
        // so `SELECT model, SUM(count) FROM (SELECT * FROM rollup('v')) t GROUP BY model` stays allowed.
        let passed = derived_outer_use_for_subquery(sel, sub, inherited_use);
        let sub_uses = source_uses_for_select(sub, passed.as_ref());
        if select_has_raw_rollup(sub, &sub_uses, passed.as_ref()) {
            return true;
        }
    }
    for j in &sel.joins {
        if matches!(j.table, TableRef::RollupView { .. }) {
            return true;
        }
        if let TableRef::Subquery(sub) = &j.table {
            let sub_uses = source_uses_for_select(sub, None);
            if select_has_raw_rollup(sub, &sub_uses, None) {
                return true;
            }
        }
    }
    for cte in &sel.ctes {
        let cte_uses = source_uses_for_select(&cte.query, None);
        if select_has_raw_rollup(&cte.query, &cte_uses, None) {
            return true;
        }
    }
    for (_, rhs) in &sel.set_ops {
        let rhs_uses = source_uses_for_select(rhs, inherited_use);
        if select_has_raw_rollup(rhs, &rhs_uses, inherited_use) {
            return true;
        }
    }
    false
}

/// Returns true when `sel` is a plain projection (with optional `WHERE` filter) over a single
/// source, with no grouping, distinct, aggregates, windows, joins, CTEs, or limits.
pub(crate) fn is_plain_projection_select(sel: &SelectStmt) -> bool {
    if !sel.joins.is_empty()
        || !sel.ctes.is_empty()
        || !sel.array_joins.is_empty()
        || sel.sample.is_some()
        || sel.distinct
        || !sel.group_by.is_empty()
        || !sel.group_by_exprs.is_empty()
        || sel.having.is_some()
        || sel.with_rollup
        || sel.limit.is_some()
        || sel.offset > 0
        || sel.limit_by.is_some()
        || !sel.set_ops.is_empty()
    {
        return false;
    }
    for p in &sel.projections {
        if let SelectItem::Expr { expr, .. } = p
            && (expr_has_agg(expr) || expr_has_window(expr))
        {
            return false;
        }
    }
    true
}

/// Given an outer derived-table `SelectStmt` (`SELECT ... FROM (<inner>) [AS alias]`), compute
/// the `SourceUse` in terms of `<inner>`'s output column names so it can be forwarded when
/// `<inner>` is a plain projection or a `UNION ALL` without outer `LIMIT`/`OFFSET`.
pub(crate) fn derived_outer_use_for_inner_stmt(
    outer_sel: &SelectStmt,
    outer_inherited: Option<&SourceUse>,
    inner_stmt: &Statement,
) -> Option<SourceUse> {
    if !outer_sel.joins.is_empty() {
        return None;
    }
    let mut outer_use = single_source_use_of_derived_outer(outer_sel, outer_inherited);
    match inner_stmt {
        Statement::Select(inner_sel) => {
            if inner_sel.set_ops.is_empty() {
                if is_plain_projection_select(inner_sel) {
                    if !outer_sel.from_column_aliases.is_empty() {
                        outer_use = unalias_from_column_aliases(
                            &outer_use,
                            &outer_sel.from_column_aliases,
                            inner_sel,
                        );
                    }
                    Some(outer_use)
                } else {
                    None
                }
            } else if inner_sel
                .set_ops
                .iter()
                .all(|(op, _)| *op == SetOpKind::UnionAll)
                && inner_sel.limit.is_none()
                && inner_sel.offset == 0
            {
                if !outer_sel.from_column_aliases.is_empty() {
                    outer_use = unalias_from_column_aliases(
                        &outer_use,
                        &outer_sel.from_column_aliases,
                        inner_sel,
                    );
                }
                Some(outer_use)
            } else {
                None
            }
        }
        Statement::SetOp {
            op: SetOpKind::UnionAll,
            limit: None,
            offset: 0,
            ..
        } => {
            if !outer_sel.from_column_aliases.is_empty()
                && let Some(first_sel) = leftmost_select_in_stmt(inner_stmt)
            {
                outer_use = unalias_from_column_aliases(
                    &outer_use,
                    &outer_sel.from_column_aliases,
                    first_sel,
                );
            }
            Some(outer_use)
        }
        _ => None,
    }
}

fn leftmost_select_in_stmt(stmt: &Statement) -> Option<&SelectStmt> {
    match stmt {
        Statement::Select(s) => Some(s),
        Statement::SetOp { left, .. } => leftmost_select_in_stmt(left),
        _ => None,
    }
}

fn select_output_col_names(sel: &SelectStmt) -> Vec<String> {
    sel.projections
        .iter()
        .map(|p| match p {
            SelectItem::Wildcard => String::new(),
            SelectItem::Expr { expr, alias } => alias
                .clone()
                .unwrap_or_else(|| default_expr_output_name(expr))
                .to_ascii_lowercase(),
        })
        .collect()
}

fn rename_use_by_col_map(use_spec: &SourceUse, map: &HashMap<String, String>) -> SourceUse {
    if use_spec.raw || map.is_empty() {
        return use_spec.clone();
    }
    let map_set = |set: &BTreeSet<String>| -> BTreeSet<String> {
        set.iter()
            .map(|c| map.get(c).cloned().unwrap_or_else(|| c.clone()))
            .collect()
    };
    SourceUse {
        raw: false,
        keys: map_set(&use_spec.keys),
        sum_cols: map_set(&use_spec.sum_cols),
        min_cols: map_set(&use_spec.min_cols),
        max_cols: map_set(&use_spec.max_cols),
        merge_cols: map_set(&use_spec.merge_cols),
    }
}

fn unalias_from_column_aliases(
    outer_use: &SourceUse,
    from_aliases: &[String],
    inner_sel: &SelectStmt,
) -> SourceUse {
    let inner_names = select_output_col_names(inner_sel);
    let mut map = HashMap::new();
    for (al, orig) in from_aliases.iter().zip(inner_names.iter()) {
        if !orig.is_empty() {
            map.insert(al.to_ascii_lowercase(), orig.clone());
        }
    }
    rename_use_by_col_map(outer_use, &map)
}

/// Remap an inherited `SourceUse` (named by the first branch's output columns) to a later
/// `UNION ALL` branch's output column names when both branches have matching explicit projections.
pub(crate) fn remap_use_for_union_all_branch(
    use_spec: &SourceUse,
    first_branch: &SelectStmt,
    this_branch: &SelectStmt,
) -> SourceUse {
    let first_cols = select_output_col_names(first_branch);
    let branch_cols = select_output_col_names(this_branch);
    if first_cols.len() != branch_cols.len()
        || first_cols.iter().any(String::is_empty)
        || branch_cols.iter().any(String::is_empty)
    {
        return use_spec.clone();
    }
    let mut map = HashMap::new();
    for (f, b) in first_cols.into_iter().zip(branch_cols) {
        map.insert(f, b);
    }
    rename_use_by_col_map(use_spec, &map)
}

/// Syntax-level multi-shard refusal for any parsed `Statement` (SELECT or SetOp).
pub(crate) fn syntax_refusal_for_statement(
    stmt: &Statement,
    inherited_use: Option<&SourceUse>,
) -> Option<String> {
    match stmt {
        Statement::Select(sel) => syntax_refusal_for_select(sel, inherited_use),
        Statement::SetOp {
            op,
            left,
            right,
            limit,
            offset,
            ..
        } => {
            let branch_inh = if *op == SetOpKind::UnionAll && limit.is_none() && *offset == 0 {
                inherited_use
            } else {
                None
            };
            syntax_refusal_for_statement(left, branch_inh)
                .or_else(|| syntax_refusal_for_statement(right, branch_inh))
        }
        _ => None,
    }
}

fn derived_outer_use_for_subquery(
    outer_sel: &SelectStmt,
    sub: &SelectStmt,
    outer_inherited: Option<&SourceUse>,
) -> Option<SourceUse> {
    if !outer_sel.joins.is_empty() {
        return None;
    }
    let mut outer_use = single_source_use_of_derived_outer(outer_sel, outer_inherited);
    if !outer_sel.from_column_aliases.is_empty() {
        outer_use = unalias_from_column_aliases(&outer_use, &outer_sel.from_column_aliases, sub);
    }
    if is_plain_projection_select(sub)
        || (!sub.set_ops.is_empty()
            && sub.set_ops.iter().all(|(op, _)| *op == SetOpKind::UnionAll)
            && sub.limit.is_none()
            && sub.offset == 0)
    {
        Some(outer_use)
    } else {
        None
    }
}

fn single_source_use_of_derived_outer(
    outer_sel: &SelectStmt,
    outer_inherited: Option<&SourceUse>,
) -> SourceUse {
    if let Some(inh) = outer_inherited
        && is_plain_projection_select(outer_sel)
    {
        return remap_use_through_plain_select(inh, outer_sel);
    }
    let mut u = SourceUse::default();
    analyze_single_source_select(outer_sel, &mut u, None);
    u
}

/// Rename an outer `SourceUse` through a plain projection `inner_sel` (including its `WHERE`).
pub(crate) fn remap_use_through_plain_select(outer: &SourceUse, inner: &SelectStmt) -> SourceUse {
    if outer.raw {
        return SourceUse::raw_only();
    }
    let mut out = SourceUse::default();
    if let Some(ref w) = inner.where_clause {
        collect_expr_cols(w, &mut out.keys);
    }
    let has_wildcard = inner.projections.iter().any(|p| match p {
        SelectItem::Wildcard => true,
        SelectItem::Expr { expr, .. } => match expr {
            Expr::Column(c) => c.trim().ends_with(".*"),
            Expr::Function { name, .. } => name == "__WILDCARD_EXCEPT__",
            _ => false,
        },
    });
    // Build map from lowercased output column name -> projection expression.
    let mut proj_map: HashMap<String, &Expr> = HashMap::new();
    for p in &inner.projections {
        if let SelectItem::Expr { expr, alias } = p {
            let col_alias = alias
                .clone()
                .unwrap_or_else(|| default_expr_output_name(expr));
            if !col_alias.is_empty() {
                proj_map.insert(col_alias.to_ascii_lowercase(), expr);
            }
        }
    }

    let map_col =
        |name: &str| -> Option<&Expr> { proj_map.get(&name.to_ascii_lowercase()).copied() };

    for k in &outer.keys {
        if let Some(expr) = map_col(k) {
            collect_expr_cols(expr, &mut out.keys);
        } else {
            out.keys.insert(k.clone());
        }
    }
    for s in &outer.sum_cols {
        if let Some(expr) = map_col(s) {
            if !analyze_sum_arg(expr, &mut out.keys, &mut out.sum_cols) {
                out.raw = true;
            }
        } else if has_wildcard {
            out.sum_cols.insert(s.clone());
        } else {
            out.raw = true;
        }
    }
    for mn in &outer.min_cols {
        if let Some(expr) = map_col(mn) {
            if let Some(c) = unwrap_col_or_cast(expr) {
                out.min_cols.insert(c);
            } else {
                collect_expr_cols(expr, &mut out.keys);
            }
        } else if has_wildcard {
            out.min_cols.insert(mn.clone());
        } else {
            out.raw = true;
        }
    }
    for mx in &outer.max_cols {
        if let Some(expr) = map_col(mx) {
            if let Some(c) = unwrap_col_or_cast(expr) {
                out.max_cols.insert(c);
            } else {
                collect_expr_cols(expr, &mut out.keys);
            }
        } else if has_wildcard {
            out.max_cols.insert(mx.clone());
        } else {
            out.raw = true;
        }
    }
    for mg in &outer.merge_cols {
        if let Some(expr) = map_col(mg) {
            if let Some(c) = unwrap_col_or_cast(expr) {
                out.merge_cols.insert(c);
            } else {
                out.raw = true;
            }
        } else if has_wildcard {
            out.merge_cols.insert(mg.clone());
        } else {
            out.raw = true;
        }
    }
    out
}

/// Analyze how `sel` (and every nested SELECT inside it) consumes each referenced source.
pub(crate) fn source_uses_for_select(
    sel: &SelectStmt,
    inherited_use: Option<&SourceUse>,
) -> BTreeMap<String, SourceUse> {
    let mut out = BTreeMap::new();
    let mut cte_names = HashSet::new();
    collect_source_uses_inner(sel, inherited_use, &mut cte_names, &mut out);
    out
}

fn record_source_use(out: &mut BTreeMap<String, SourceUse>, key: &str, u: &SourceUse) {
    let low = key.to_ascii_lowercase();
    out.entry(low).or_default().merge_from(u);
}

fn source_key_for_ref(tref: &TableRef, raw: Option<&str>) -> Option<String> {
    match tref {
        TableRef::Subquery(_) => None,
        TableRef::RollupView { name } => Some(rollup_source_key(name)),
        TableRef::RolloutForest { .. } => Some("rollout_forest".into()),
        TableRef::MaterializedView(n) => {
            if n == "__dual__" || n.starts_with("system.") {
                return None;
            }
            let bare = raw
                .unwrap_or(n.as_str())
                .rsplit('.')
                .next()
                .unwrap_or(n.as_str());
            Some(bare.to_ascii_lowercase())
        }
        other => {
            let name = raw
                .map(|r| r.rsplit('.').next().unwrap_or(r))
                .unwrap_or_else(|| builtin_table_ref_name(other));
            if name.is_empty() || name == "__dual__" {
                None
            } else {
                Some(name.to_ascii_lowercase())
            }
        }
    }
}

fn builtin_table_ref_name(tref: &TableRef) -> &str {
    match tref {
        TableRef::Spans => "spans",
        TableRef::Traces => "traces",
        TableRef::Conversations => "conversations",
        TableRef::Users => "users",
        TableRef::Scores => "scores",
        TableRef::Datasets => "datasets",
        TableRef::DatasetNamed { name, .. } => name.as_str(),
        TableRef::Experiments => "experiments",
        TableRef::ExperimentNamed { id } => id.as_str(),
        TableRef::Checkpoints => "checkpoints",
        TableRef::PromptCacheStats => "prompt_cache_stats",
        TableRef::Memories => "memories",
        TableRef::Generations => "generations",
        TableRef::RlSignals => "rl_signals",
        TableRef::SensorFrames => "sensor_frames",
        TableRef::Plans => "plans",
        TableRef::MediaAssets => "media_assets",
        TableRef::ComputerActions => "computer_actions",
        TableRef::VoiceSessions => "voice_sessions",
        TableRef::VoiceTurns => "voice_turns",
        TableRef::MediaTracks => "media_tracks",
        TableRef::StorageTiers => "storage_tiers",
        TableRef::QueryLog => "query_log",
        TableRef::TableStats => "table_stats",
        TableRef::AttributeCatalog => "attribute_catalog",
        TableRef::RolloutForest { .. } => "rollout_forest",
        TableRef::RollupView { name } => name.as_str(),
        TableRef::MaterializedView(n) => n.as_str(),
        TableRef::Subquery(_)
        | TableRef::ExternalParquet { .. }
        | TableRef::ExternalIceberg { .. } => "",
    }
}

fn collect_source_uses_inner(
    sel: &SelectStmt,
    inherited_use: Option<&SourceUse>,
    parent_ctes: &mut HashSet<String>,
    out: &mut BTreeMap<String, SourceUse>,
) {
    let mut local_ctes = parent_ctes.clone();
    for cte in &sel.ctes {
        collect_source_uses_inner(&cte.query, None, &mut local_ctes, out);
        local_ctes.insert(cte.name.to_ascii_lowercase());
    }

    // Recurse into any expression subqueries in WHERE, HAVING, projections, JOIN ON.
    collect_expr_subquery_uses(sel, &mut local_ctes, out);

    // Handle trailing set_ops inside subqueries / CTEs.
    if !sel.set_ops.is_empty() {
        let all_union_all = sel.set_ops.iter().all(|(op, _)| *op == SetOpKind::UnionAll);
        let branch_inh = if all_union_all { inherited_use } else { None };
        for (_, rhs) in &sel.set_ops {
            collect_source_uses_inner(rhs, branch_inh, &mut local_ctes, out);
        }
    }

    if sel.joins.is_empty() {
        let effective_use = if let Some(inh) = inherited_use
            && is_plain_projection_select(sel)
        {
            remap_use_through_plain_select(inh, sel)
        } else {
            let mut u = SourceUse::default();
            analyze_single_source_select(sel, &mut u, None);
            u
        };

        if let TableRef::Subquery(sub) = &sel.from {
            let sub_inh = if is_plain_projection_select(sub)
                || (!sub.set_ops.is_empty()
                    && sub.set_ops.iter().all(|(op, _)| *op == SetOpKind::UnionAll))
            {
                Some(&effective_use)
            } else {
                None
            };
            collect_source_uses_inner(sub, sub_inh, &mut local_ctes, out);
        } else if !crate::query::namespace::references_cte(
            sel.from_raw_name.as_deref(),
            &local_ctes,
        ) && let Some(key) = source_key_for_ref(&sel.from, sel.from_raw_name.as_deref())
        {
            record_source_use(out, &key, &effective_use);
        }
        return;
    }

    // Multi-source JOIN: compute per-source uses (including cross-source non-idempotent fanout).
    let per_source = analyze_joined_select(sel);
    let sources: Vec<(&TableRef, Option<&str>)> =
        std::iter::once((&sel.from, sel.from_raw_name.as_deref()))
            .chain(
                sel.joins
                    .iter()
                    .map(|j| (&j.table, j.table_raw_name.as_deref())),
            )
            .collect();
    for ((tref, raw), src_use) in sources.into_iter().zip(per_source) {
        if let TableRef::Subquery(sub) = tref {
            let sub_inh = if is_plain_projection_select(sub) {
                Some(&src_use)
            } else {
                None
            };
            collect_source_uses_inner(sub, sub_inh, &mut local_ctes, out);
        } else if !crate::query::namespace::references_cte(raw, &local_ctes)
            && let Some(key) = source_key_for_ref(tref, raw)
        {
            record_source_use(out, &key, &src_use);
        }
    }
}

fn collect_expr_subquery_uses(
    sel: &SelectStmt,
    ctes: &mut HashSet<String>,
    out: &mut BTreeMap<String, SourceUse>,
) {
    let mut visit_expr = |e: &Expr| walk_expr_subqueries(e, ctes, out);
    for p in &sel.projections {
        if let SelectItem::Expr { expr, .. } = p {
            visit_expr(expr);
        }
    }
    if let Some(ref w) = sel.where_clause {
        visit_expr(w);
    }
    if let Some(ref h) = sel.having {
        visit_expr(h);
    }
    for j in &sel.joins {
        if let Some(ref on) = j.on {
            visit_expr(on);
        }
    }
}

fn walk_expr_subqueries(
    expr: &Expr,
    ctes: &mut HashSet<String>,
    out: &mut BTreeMap<String, SourceUse>,
) {
    match expr {
        Expr::ScalarSubquery(sub) => {
            collect_source_uses_inner(sub, None, ctes, out);
        }
        Expr::Exists(sub) => {
            // `EXISTS (SELECT ...)` only tests whether at least one matching row exists;
            // if the subquery is a plain projection with WHERE filters on keys, duplicate rows
            // do not change EXISTS, while any unmergeable aggregate/HAVING/etc. is judged normally.
            let mut exists_use = SourceUse::default();
            if is_plain_projection_select(sub) {
                if let Some(ref w) = sub.where_clause {
                    collect_expr_cols(w, &mut exists_use.keys);
                }
                collect_source_uses_inner(sub, Some(&exists_use), ctes, out);
            } else {
                collect_source_uses_inner(sub, None, ctes, out);
            }
        }
        Expr::InSubquery {
            expr: lhs,
            subquery,
        }
        | Expr::NotInSubquery {
            expr: lhs,
            subquery,
        } => {
            walk_expr_subqueries(lhs, ctes, out);
            // `x [NOT] IN (SELECT k FROM view)` is set membership over the projected column(s).
            if is_plain_projection_select(subquery) {
                let mut in_use = SourceUse::default();
                for p in &subquery.projections {
                    match p {
                        SelectItem::Wildcard => in_use.raw = true,
                        SelectItem::Expr { expr, .. } => collect_expr_cols(expr, &mut in_use.keys),
                    }
                }
                if let Some(ref w) = subquery.where_clause {
                    collect_expr_cols(w, &mut in_use.keys);
                }
                collect_source_uses_inner(subquery, Some(&in_use), ctes, out);
            } else {
                collect_source_uses_inner(subquery, None, ctes, out);
            }
        }
        Expr::Function { args, .. } => {
            for a in args {
                walk_expr_subqueries(a, ctes, out);
            }
        }
        Expr::CountDistinct(e)
        | Expr::UnaryNeg(e)
        | Expr::Not(e)
        | Expr::Cast { expr: e, .. }
        | Expr::IsNull { expr: e, .. }
        | Expr::InList { expr: e, .. }
        | Expr::NotInList { expr: e, .. } => walk_expr_subqueries(e, ctes, out),
        Expr::Lambda { body, .. } => walk_expr_subqueries(body, ctes, out),
        Expr::Binary { left, right, .. } => {
            walk_expr_subqueries(left, ctes, out);
            walk_expr_subqueries(right, ctes, out);
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            walk_expr_subqueries(expr, ctes, out);
            walk_expr_subqueries(low, ctes, out);
            walk_expr_subqueries(high, ctes, out);
        }
        Expr::Case {
            operand,
            branches,
            else_expr,
        } => {
            if let Some(op) = operand {
                walk_expr_subqueries(op, ctes, out);
            }
            for (c, t) in branches {
                walk_expr_subqueries(c, ctes, out);
                walk_expr_subqueries(t, ctes, out);
            }
            if let Some(el) = else_expr {
                walk_expr_subqueries(el, ctes, out);
            }
        }
        Expr::Window {
            args,
            partition_by_exprs,
            order_by,
            ..
        } => {
            for a in args {
                walk_expr_subqueries(a, ctes, out);
            }
            for pe in partition_by_exprs {
                walk_expr_subqueries(pe, ctes, out);
            }
            for ob in order_by {
                if let Some(ref e) = ob.expr {
                    walk_expr_subqueries(e, ctes, out);
                }
            }
        }
        _ => {}
    }
}

fn analyze_single_source_select(
    sel: &SelectStmt,
    out: &mut SourceUse,
    target_qualifiers: Option<&[String]>,
) {
    if !sel.array_joins.is_empty() || sel.sample.is_some() || sel.with_rollup {
        out.raw = true;
        return;
    }

    let has_agg = sel.projections.iter().any(|p| match p {
        SelectItem::Expr { expr, .. } => expr_has_agg(expr),
        SelectItem::Wildcard => false,
    }) || sel.having.as_ref().is_some_and(expr_has_agg);

    let has_gb = !sel.group_by.is_empty() || !sel.group_by_exprs.is_empty();
    let is_reaggregating = sel.distinct || has_gb || has_agg;
    if !is_reaggregating {
        out.raw = true;
        return;
    }

    // Build projection alias map so GROUP BY / ORDER BY aliases resolve to their source expressions.
    let mut alias_map: HashMap<String, &Expr> = HashMap::new();
    for p in &sel.projections {
        if let SelectItem::Expr { expr, alias } = p
            && let Some(al) = alias
        {
            alias_map.insert(al.to_ascii_lowercase(), expr);
        }
    }

    if let Some(ref w) = sel.where_clause {
        collect_expr_cols_filtered(w, target_qualifiers, &mut out.keys);
    }

    for g in &sel.group_by {
        let g_low = g.to_ascii_lowercase();
        if let Some(expr) = alias_map.get(&g_low) {
            collect_expr_cols_filtered(expr, target_qualifiers, &mut out.keys);
        } else if let Ok(ord) = g.parse::<usize>()
            && ord >= 1
            && let Some(SelectItem::Expr { expr, .. }) = sel.projections.get(ord - 1)
        {
            collect_expr_cols_filtered(expr, target_qualifiers, &mut out.keys);
        } else if let Some(col) = filter_col_qualifier(g, target_qualifiers) {
            out.keys.insert(col);
        }
    }
    for ge in &sel.group_by_exprs {
        match ge {
            Expr::Ordinal(ord) if *ord >= 1 => {
                if let Some(SelectItem::Expr { expr, .. }) = sel.projections.get(*ord - 1) {
                    collect_expr_cols_filtered(expr, target_qualifiers, &mut out.keys);
                }
            }
            Expr::Column(c) => {
                if let Some(expr) = alias_map.get(&c.to_ascii_lowercase()) {
                    collect_expr_cols_filtered(expr, target_qualifiers, &mut out.keys);
                } else if let Some(col) = filter_col_qualifier(c, target_qualifiers) {
                    out.keys.insert(col);
                }
            }
            other => collect_expr_cols_filtered(other, target_qualifiers, &mut out.keys),
        }
    }

    for p in &sel.projections {
        match p {
            SelectItem::Wildcard => {
                out.raw = true;
            }
            SelectItem::Expr { expr, .. } => {
                if is_wildcard_expr(expr) || expr_has_window(expr) {
                    out.raw = true;
                } else if !has_gb && !has_agg && sel.distinct {
                    collect_expr_cols_filtered(expr, target_qualifiers, &mut out.keys);
                } else {
                    analyze_agg_or_key_expr(expr, target_qualifiers, out);
                }
            }
        }
    }

    if let Some(ref hav) = sel.having {
        analyze_agg_or_key_expr(hav, target_qualifiers, out);
    }

    for ob in &sel.order_by {
        if let Some(ref oe) = ob.expr {
            match oe {
                Expr::Ordinal(_) => {}
                Expr::Column(c) if alias_map.contains_key(&c.to_ascii_lowercase()) => {}
                other => analyze_agg_or_key_expr(other, target_qualifiers, out),
            }
        } else if !alias_map.contains_key(&ob.column.to_ascii_lowercase())
            && let Some(col) = filter_col_qualifier(&ob.column, target_qualifiers)
        {
            out.keys.insert(col);
        }
    }
}

/// Analyze a joined SELECT (returning one `SourceUse` per source: `[from, join_0, join_1, ...]`).
fn analyze_joined_select(sel: &SelectStmt) -> Vec<SourceUse> {
    let source_count = 1 + sel.joins.len();
    let mut source_quals: Vec<Vec<String>> = Vec::with_capacity(source_count);
    {
        let mut q = Vec::new();
        if let Some(ref al) = sel.from_alias {
            q.push(al.to_ascii_lowercase());
        }
        if let Some(ref rn) = sel.from_raw_name {
            q.push(rn.to_ascii_lowercase());
            if let Some(bare) = rn.rsplit('.').next() {
                q.push(bare.to_ascii_lowercase());
            }
        }
        if let Some(key) = source_key_for_ref(&sel.from, sel.from_raw_name.as_deref()) {
            q.push(key);
        }
        source_quals.push(q);
    }
    for j in &sel.joins {
        let mut q = Vec::new();
        if let Some(ref al) = j.alias {
            q.push(al.to_ascii_lowercase());
        }
        if let Some(ref rn) = j.table_raw_name {
            q.push(rn.to_ascii_lowercase());
            if let Some(bare) = rn.rsplit('.').next() {
                q.push(bare.to_ascii_lowercase());
            }
        }
        if let Some(key) = source_key_for_ref(&j.table, j.table_raw_name.as_deref()) {
            q.push(key);
        }
        source_quals.push(q);
    }

    let mut uses = vec![SourceUse::default(); source_count];
    for (idx, u) in uses.iter_mut().enumerate() {
        analyze_single_source_select(sel, u, Some(&source_quals[idx]));
        // Add JOIN ON / USING columns as keys.
        for j in &sel.joins {
            if let Some(ref on) = j.on {
                collect_expr_cols_filtered(on, Some(&source_quals[idx]), &mut u.keys);
            }
            for uc in &j.using_cols {
                u.keys.insert(uc.to_ascii_lowercase());
            }
        }
    }

    // Join fanout check: any non-idempotent aggregate over source A (or COUNT(*)) sets `raw = true`
    // on every OTHER source B, because partial rows from B multiply A's rows.
    let mut non_idemp_targets: Vec<Option<usize>> = Vec::new();
    let collect_targets = |expr: &Expr, out: &mut Vec<Option<usize>>| {
        collect_non_idempotent_agg_sources(expr, &source_quals, out);
    };
    for p in &sel.projections {
        if let SelectItem::Expr { expr, .. } = p {
            collect_targets(expr, &mut non_idemp_targets);
        }
    }
    if let Some(ref hav) = sel.having {
        collect_targets(hav, &mut non_idemp_targets);
    }
    for target in non_idemp_targets {
        match target {
            Some(agg_src_idx) => {
                for (idx, u) in uses.iter_mut().enumerate() {
                    if idx != agg_src_idx {
                        u.raw = true;
                    }
                }
            }
            None => {
                // Unqualified or multi-source non-idempotent aggregate (including COUNT(*)):
                // partial rows from any source multiply the result.
                for u in &mut uses {
                    u.raw = true;
                }
            }
        }
    }

    uses
}

/// Public helper for `shuffle.rs`: compute the `SourceUse` for a specific physical table in `sel`.
pub(crate) fn table_use_in_select(sel: &SelectStmt, table_key: &str) -> SourceUse {
    let uses = source_uses_for_select(sel, None);
    let low = table_key.to_ascii_lowercase();
    let bare = low.rsplit('.').next().unwrap_or(low.as_str());
    uses.get(&low)
        .or_else(|| uses.get(bare))
        .cloned()
        .unwrap_or_else(SourceUse::raw_only)
}

fn collect_non_idempotent_agg_sources(
    expr: &Expr,
    source_quals: &[Vec<String>],
    out: &mut Vec<Option<usize>>,
) {
    match expr {
        Expr::CountDistinct(_) => {}
        Expr::Function { name, args } => {
            let up = name.to_ascii_uppercase();
            if is_aggregate_func_name(&up) {
                if !is_idempotent_agg_name(&up) {
                    let mut referenced = HashSet::new();
                    let mut saw_unqualified = false;
                    for a in args {
                        collect_referenced_source_indices(
                            a,
                            source_quals,
                            &mut referenced,
                            &mut saw_unqualified,
                        );
                    }
                    if !saw_unqualified && referenced.len() == 1 {
                        out.push(referenced.into_iter().next());
                    } else {
                        out.push(None);
                    }
                }
            } else {
                for a in args {
                    collect_non_idempotent_agg_sources(a, source_quals, out);
                }
            }
        }
        Expr::UnaryNeg(e)
        | Expr::Not(e)
        | Expr::Cast { expr: e, .. }
        | Expr::IsNull { expr: e, .. } => {
            collect_non_idempotent_agg_sources(e, source_quals, out);
        }
        Expr::Binary { left, right, .. } => {
            collect_non_idempotent_agg_sources(left, source_quals, out);
            collect_non_idempotent_agg_sources(right, source_quals, out);
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            collect_non_idempotent_agg_sources(expr, source_quals, out);
            collect_non_idempotent_agg_sources(low, source_quals, out);
            collect_non_idempotent_agg_sources(high, source_quals, out);
        }
        Expr::Case {
            operand,
            branches,
            else_expr,
        } => {
            if let Some(op) = operand {
                collect_non_idempotent_agg_sources(op, source_quals, out);
            }
            for (c, t) in branches {
                collect_non_idempotent_agg_sources(c, source_quals, out);
                collect_non_idempotent_agg_sources(t, source_quals, out);
            }
            if let Some(el) = else_expr {
                collect_non_idempotent_agg_sources(el, source_quals, out);
            }
        }
        _ => {}
    }
}

fn collect_referenced_source_indices(
    expr: &Expr,
    source_quals: &[Vec<String>],
    referenced: &mut HashSet<usize>,
    saw_unqualified: &mut bool,
) {
    match expr {
        Expr::Column(c) => {
            if c == "*" {
                *saw_unqualified = true;
            } else if let Some((qual, _)) = c.rsplit_once('.') {
                let q_low = qual.to_ascii_lowercase();
                let mut matched = false;
                for (idx, qs) in source_quals.iter().enumerate() {
                    if qs.iter().any(|x| x == &q_low) {
                        referenced.insert(idx);
                        matched = true;
                    }
                }
                if !matched {
                    *saw_unqualified = true;
                }
            } else {
                *saw_unqualified = true;
            }
        }
        Expr::JsonExtract { column, .. } => {
            if let Some((qual, _)) = column.rsplit_once('.') {
                let q_low = qual.to_ascii_lowercase();
                for (idx, qs) in source_quals.iter().enumerate() {
                    if qs.iter().any(|x| x == &q_low) {
                        referenced.insert(idx);
                    }
                }
            } else {
                *saw_unqualified = true;
            }
        }
        Expr::Function { args, .. } => {
            for a in args {
                collect_referenced_source_indices(a, source_quals, referenced, saw_unqualified);
            }
        }
        Expr::CountDistinct(e)
        | Expr::UnaryNeg(e)
        | Expr::Not(e)
        | Expr::Cast { expr: e, .. }
        | Expr::IsNull { expr: e, .. }
        | Expr::InList { expr: e, .. }
        | Expr::NotInList { expr: e, .. } => {
            collect_referenced_source_indices(e, source_quals, referenced, saw_unqualified);
        }
        Expr::Binary { left, right, .. } => {
            collect_referenced_source_indices(left, source_quals, referenced, saw_unqualified);
            collect_referenced_source_indices(right, source_quals, referenced, saw_unqualified);
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            collect_referenced_source_indices(expr, source_quals, referenced, saw_unqualified);
            collect_referenced_source_indices(low, source_quals, referenced, saw_unqualified);
            collect_referenced_source_indices(high, source_quals, referenced, saw_unqualified);
        }
        Expr::Case {
            operand,
            branches,
            else_expr,
        } => {
            if let Some(op) = operand {
                collect_referenced_source_indices(op, source_quals, referenced, saw_unqualified);
            }
            for (c, t) in branches {
                collect_referenced_source_indices(c, source_quals, referenced, saw_unqualified);
                collect_referenced_source_indices(t, source_quals, referenced, saw_unqualified);
            }
            if let Some(el) = else_expr {
                collect_referenced_source_indices(el, source_quals, referenced, saw_unqualified);
            }
        }
        _ => {}
    }
}

fn analyze_agg_or_key_expr(expr: &Expr, target_qualifiers: Option<&[String]>, out: &mut SourceUse) {
    match expr {
        Expr::Literal(_) | Expr::Ordinal(_) => {}
        Expr::Column(c) => {
            if let Some(col) = filter_col_qualifier(c, target_qualifiers) {
                out.keys.insert(col);
            }
        }
        Expr::JsonExtract { column, .. } => {
            if let Some(col) = filter_col_qualifier(column, target_qualifiers) {
                out.keys.insert(col);
            }
        }
        Expr::CountDistinct(inner) => {
            collect_expr_cols_filtered(inner, target_qualifiers, &mut out.keys);
        }
        Expr::Window { .. } => {
            out.raw = true;
        }
        Expr::Function { name, args } => {
            let up = name.to_ascii_uppercase();
            if is_merge_combinator_name(&up) {
                let is_merge_if = up.ends_with("MERGEIF") || up.ends_with("MERGE_IF");
                let (eff_args, cond_opt) = if is_merge_if && args.len() >= 2 {
                    (&args[..args.len() - 1], args.last())
                } else {
                    (args.as_slice(), None)
                };
                if let Some(cond) = cond_opt {
                    collect_expr_cols_filtered(cond, target_qualifiers, &mut out.keys);
                }
                if let Some(col_expr) = eff_args.last() {
                    if let Some(c) = unwrap_col_or_cast_filtered(col_expr, target_qualifiers) {
                        out.merge_cols.insert(c);
                    } else if expr_targets_this_source(col_expr, target_qualifiers) {
                        out.raw = true;
                    }
                } else {
                    out.raw = true;
                }
            } else if matches!(
                up.as_str(),
                "UNIQ"
                    | "UNIQEXACT"
                    | "UNIQCOMBINED"
                    | "UNIQHLL12"
                    | "UNIQIF"
                    | "UNIQEXACTIF"
                    | "COUNTDISTINCT"
                    | "COUNT_DISTINCT"
                    | "COUNTDISTINCTIF"
            ) {
                for a in args {
                    collect_expr_cols_filtered(a, target_qualifiers, &mut out.keys);
                }
            } else if matches!(up.as_str(), "SUM" | "SUMIF") {
                if args.is_empty() {
                    out.raw = true;
                    return;
                }
                if up == "SUMIF" {
                    if args.len() != 2 {
                        out.raw = true;
                        return;
                    }
                    collect_expr_cols_filtered(&args[1], target_qualifiers, &mut out.keys);
                }
                let arg = &args[0];
                if expr_targets_this_source(arg, target_qualifiers) {
                    if !analyze_sum_arg_filtered(
                        arg,
                        target_qualifiers,
                        &mut out.keys,
                        &mut out.sum_cols,
                    ) {
                        out.raw = true;
                    }
                } else if target_qualifiers.is_none()
                    && !analyze_sum_arg_filtered(arg, None, &mut out.keys, &mut out.sum_cols)
                {
                    out.raw = true;
                }
            } else if matches!(up.as_str(), "MIN" | "MINIF" | "MAX" | "MAXIF") {
                if args.is_empty() {
                    out.raw = true;
                    return;
                }
                let is_if = up == "MINIF" || up == "MAXIF";
                if is_if {
                    if args.len() != 2 {
                        out.raw = true;
                        return;
                    }
                    collect_expr_cols_filtered(&args[1], target_qualifiers, &mut out.keys);
                }
                let arg = &args[0];
                if let Some(c) = unwrap_col_or_cast_filtered(arg, target_qualifiers) {
                    if up.starts_with("MIN") {
                        out.min_cols.insert(c);
                    } else {
                        out.max_cols.insert(c);
                    }
                } else {
                    collect_expr_cols_filtered(arg, target_qualifiers, &mut out.keys);
                }
            } else if is_aggregate_func_name(&up) {
                // COUNT(*), COUNT(x), AVG(x), STDDEV, QUANTILE, STRING_AGG, etc.
                if target_qualifiers.is_none()
                    || args.is_empty()
                    || args
                        .iter()
                        .any(|a| expr_targets_this_source(a, target_qualifiers))
                {
                    out.raw = true;
                }
            } else {
                for a in args {
                    analyze_agg_or_key_expr(a, target_qualifiers, out);
                }
            }
        }
        Expr::UnaryNeg(e)
        | Expr::Not(e)
        | Expr::Cast { expr: e, .. }
        | Expr::IsNull { expr: e, .. } => {
            analyze_agg_or_key_expr(e, target_qualifiers, out);
        }
        Expr::Binary { left, right, .. } => {
            analyze_agg_or_key_expr(left, target_qualifiers, out);
            analyze_agg_or_key_expr(right, target_qualifiers, out);
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            analyze_agg_or_key_expr(expr, target_qualifiers, out);
            analyze_agg_or_key_expr(low, target_qualifiers, out);
            analyze_agg_or_key_expr(high, target_qualifiers, out);
        }
        Expr::Case {
            operand,
            branches,
            else_expr,
        } => {
            if let Some(op) = operand {
                analyze_agg_or_key_expr(op, target_qualifiers, out);
            }
            for (c, t) in branches {
                analyze_agg_or_key_expr(c, target_qualifiers, out);
                analyze_agg_or_key_expr(t, target_qualifiers, out);
            }
            if let Some(el) = else_expr {
                analyze_agg_or_key_expr(el, target_qualifiers, out);
            }
        }
        Expr::InList { expr, .. } | Expr::NotInList { expr, .. } => {
            analyze_agg_or_key_expr(expr, target_qualifiers, out);
        }
        Expr::InSubquery { expr, .. } | Expr::NotInSubquery { expr, .. } => {
            analyze_agg_or_key_expr(expr, target_qualifiers, out);
        }
        Expr::ScalarSubquery(_) | Expr::Exists(_) => {}
        Expr::Matches(_)
        | Expr::SimilarTo { .. }
        | Expr::Trajectory(_)
        | Expr::QualifiedTrajectory(_) => {
            out.raw = true;
        }
        Expr::Lambda { body, .. } => {
            analyze_agg_or_key_expr(body, target_qualifiers, out);
        }
    }
}

fn analyze_sum_arg(
    expr: &Expr,
    keys: &mut BTreeSet<String>,
    sum_cols: &mut BTreeSet<String>,
) -> bool {
    analyze_sum_arg_filtered(expr, None, keys, sum_cols)
}

fn analyze_sum_arg_filtered(
    expr: &Expr,
    target_qualifiers: Option<&[String]>,
    keys: &mut BTreeSet<String>,
    sum_cols: &mut BTreeSet<String>,
) -> bool {
    match expr {
        Expr::Column(c) => {
            if c == "*" {
                return false;
            }
            if let Some(col) = filter_col_qualifier(c, target_qualifiers) {
                sum_cols.insert(col);
            }
            true
        }
        Expr::Literal(Literal::Int(0) | Literal::UInt(0) | Literal::Null) => true,
        Expr::Literal(Literal::Float(f)) if *f == 0.0 => true,
        Expr::UnaryNeg(inner) => analyze_sum_arg_filtered(inner, target_qualifiers, keys, sum_cols),
        Expr::Cast { expr: inner, .. } => {
            analyze_sum_arg_filtered(inner, target_qualifiers, keys, sum_cols)
        }
        Expr::Binary {
            left,
            op: BinOp::Add | BinOp::Sub,
            right,
        } => {
            analyze_sum_arg_filtered(left, target_qualifiers, keys, sum_cols)
                && analyze_sum_arg_filtered(right, target_qualifiers, keys, sum_cols)
        }
        Expr::Binary {
            left,
            op: BinOp::Mul,
            right,
        } => {
            if is_finite_numeric_literal(right) {
                analyze_sum_arg_filtered(left, target_qualifiers, keys, sum_cols)
            } else if is_finite_numeric_literal(left) {
                analyze_sum_arg_filtered(right, target_qualifiers, keys, sum_cols)
            } else {
                false
            }
        }
        Expr::Binary {
            left,
            op: BinOp::Div,
            right,
        } => {
            if is_nonzero_finite_numeric_literal(right) {
                analyze_sum_arg_filtered(left, target_qualifiers, keys, sum_cols)
            } else {
                false
            }
        }
        Expr::Function { name, args } if name.eq_ignore_ascii_case("COALESCE") => {
            if args.len() == 2 && is_zero_literal(&args[1]) {
                analyze_sum_arg_filtered(&args[0], target_qualifiers, keys, sum_cols)
            } else {
                false
            }
        }
        Expr::Case {
            operand,
            branches,
            else_expr,
        } => {
            if let Some(op) = operand {
                if expr_has_agg(op) {
                    return false;
                }
                collect_expr_cols_filtered(op, target_qualifiers, keys);
            }
            for (cond, then_expr) in branches {
                if expr_has_agg(cond) {
                    return false;
                }
                collect_expr_cols_filtered(cond, target_qualifiers, keys);
                if !analyze_sum_arg_filtered(then_expr, target_qualifiers, keys, sum_cols) {
                    return false;
                }
            }
            if let Some(el) = else_expr
                && !analyze_sum_arg_filtered(el, target_qualifiers, keys, sum_cols)
            {
                return false;
            }
            true
        }
        _ => false,
    }
}

fn is_zero_literal(expr: &Expr) -> bool {
    match expr {
        Expr::Literal(Literal::Int(0) | Literal::UInt(0)) => true,
        Expr::Literal(Literal::Float(f)) => *f == 0.0,
        Expr::UnaryNeg(inner) => is_zero_literal(inner),
        _ => false,
    }
}

fn is_finite_numeric_literal(expr: &Expr) -> bool {
    match expr {
        Expr::Literal(Literal::Int(_) | Literal::UInt(_)) => true,
        Expr::Literal(Literal::Float(f)) => f.is_finite(),
        Expr::UnaryNeg(inner) => is_finite_numeric_literal(inner),
        _ => false,
    }
}

fn is_nonzero_finite_numeric_literal(expr: &Expr) -> bool {
    is_finite_numeric_literal(expr) && !is_zero_literal(expr)
}

fn is_wildcard_expr(expr: &Expr) -> bool {
    match expr {
        Expr::Column(c) => c.trim() == "*" || c.trim().ends_with(".*"),
        Expr::Function { name, .. } => name == "__WILDCARD_EXCEPT__",
        _ => false,
    }
}

fn unwrap_col_or_cast(expr: &Expr) -> Option<String> {
    unwrap_col_or_cast_filtered(expr, None)
}

fn unwrap_col_or_cast_filtered(
    expr: &Expr,
    target_qualifiers: Option<&[String]>,
) -> Option<String> {
    match expr {
        Expr::Column(c) if c != "*" => filter_col_qualifier(c, target_qualifiers),
        Expr::Cast { expr: inner, .. } => unwrap_col_or_cast_filtered(inner, target_qualifiers),
        _ => None,
    }
}

fn filter_col_qualifier(raw: &str, target_qualifiers: Option<&[String]>) -> Option<String> {
    let trimmed = raw.trim().trim_matches('`');
    if trimmed.is_empty() || trimmed == "*" || trimmed.ends_with(".*") {
        return None;
    }
    if let Some((qual, col)) = trimmed.rsplit_once('.') {
        let q_low = qual.trim_matches('`').to_ascii_lowercase();
        if let Some(allowed) = target_qualifiers
            && !allowed.iter().any(|a| a == &q_low)
        {
            return None;
        }
        return Some(col.trim_matches('`').to_ascii_lowercase());
    }
    Some(trimmed.to_ascii_lowercase())
}

fn expr_targets_this_source(expr: &Expr, target_qualifiers: Option<&[String]>) -> bool {
    let Some(quals) = target_qualifiers else {
        return true;
    };
    let mut cols = BTreeSet::new();
    collect_expr_cols_filtered(expr, Some(quals), &mut cols);
    !cols.is_empty()
}

fn collect_expr_cols(expr: &Expr, out: &mut BTreeSet<String>) {
    collect_expr_cols_filtered(expr, None, out);
}

fn collect_expr_cols_filtered(
    expr: &Expr,
    target_qualifiers: Option<&[String]>,
    out: &mut BTreeSet<String>,
) {
    match expr {
        Expr::Column(c) => {
            if let Some(col) = filter_col_qualifier(c, target_qualifiers) {
                out.insert(col);
            }
        }
        Expr::JsonExtract { column, .. } => {
            if let Some(col) = filter_col_qualifier(column, target_qualifiers) {
                out.insert(col);
            }
        }
        Expr::Function { args, .. } => {
            for a in args {
                collect_expr_cols_filtered(a, target_qualifiers, out);
            }
        }
        Expr::CountDistinct(e)
        | Expr::UnaryNeg(e)
        | Expr::Not(e)
        | Expr::Cast { expr: e, .. }
        | Expr::IsNull { expr: e, .. }
        | Expr::InList { expr: e, .. }
        | Expr::NotInList { expr: e, .. }
        | Expr::InSubquery { expr: e, .. }
        | Expr::NotInSubquery { expr: e, .. } => {
            collect_expr_cols_filtered(e, target_qualifiers, out);
        }
        Expr::Lambda { body, .. } => collect_expr_cols_filtered(body, target_qualifiers, out),
        Expr::Binary { left, right, .. } => {
            collect_expr_cols_filtered(left, target_qualifiers, out);
            collect_expr_cols_filtered(right, target_qualifiers, out);
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            collect_expr_cols_filtered(expr, target_qualifiers, out);
            collect_expr_cols_filtered(low, target_qualifiers, out);
            collect_expr_cols_filtered(high, target_qualifiers, out);
        }
        Expr::Case {
            operand,
            branches,
            else_expr,
        } => {
            if let Some(op) = operand {
                collect_expr_cols_filtered(op, target_qualifiers, out);
            }
            for (c, t) in branches {
                collect_expr_cols_filtered(c, target_qualifiers, out);
                collect_expr_cols_filtered(t, target_qualifiers, out);
            }
            if let Some(el) = else_expr {
                collect_expr_cols_filtered(el, target_qualifiers, out);
            }
        }
        _ => {}
    }
}

fn is_merge_combinator_name(up: &str) -> bool {
    let norm: String = up.chars().filter(|c| *c != '_').collect();
    matches!(
        norm.as_str(),
        "COUNTMERGE"
            | "COUNTIFMERGE"
            | "COUNTMERGEIF"
            | "SUMMERGE"
            | "SUMIFMERGE"
            | "SUMMERGEIF"
            | "AVGMERGE"
            | "AVGIFMERGE"
            | "AVGMERGEIF"
            | "MINMERGE"
            | "MINIFMERGE"
            | "MINMERGEIF"
            | "MAXMERGE"
            | "MAXIFMERGE"
            | "MAXMERGEIF"
            | "UNIQMERGE"
            | "UNIQIFMERGE"
            | "UNIQMERGEIF"
            | "UNIQEXACTMERGE"
            | "UNIQEXACTIFMERGE"
            | "UNIQEXACTMERGEIF"
            | "QUANTILEMERGE"
            | "QUANTILESMERGE"
            | "QUANTILETDIGESTMERGE"
            | "QUANTILESTDIGESTMERGE"
            | "QUANTILEEXACTMERGE"
            | "QUANTILESEXACTMERGE"
            | "QUANTILEIFMERGE"
            | "QUANTILEEXACTIFMERGE"
            | "QUANTILEMERGEIF"
            | "QUANTILESMERGEIF"
            | "QUANTILETDIGESTMERGEIF"
            | "QUANTILESTDIGESTMERGEIF"
            | "ARGMAXMERGE"
            | "ARGMAXIFMERGE"
            | "ARGMAXMERGEIF"
            | "ARGMINMERGE"
            | "ARGMINIFMERGE"
            | "ARGMINMERGEIF"
    )
}

fn is_idempotent_agg_name(up: &str) -> bool {
    matches!(
        up,
        "MIN"
            | "MINIF"
            | "MAX"
            | "MAXIF"
            | "UNIQ"
            | "UNIQEXACT"
            | "UNIQCOMBINED"
            | "UNIQHLL12"
            | "UNIQIF"
            | "UNIQEXACTIF"
            | "COUNTDISTINCT"
            | "COUNT_DISTINCT"
            | "COUNTDISTINCTIF"
    )
}

fn is_aggregate_func_name(up: &str) -> bool {
    if is_merge_combinator_name(up) || crate::query::executor::is_mv_state_function(up) {
        return true;
    }
    matches!(
        up,
        "COUNT"
            | "COUNTIF"
            | "COUNTDISTINCT"
            | "COUNT_DISTINCT"
            | "COUNTDISTINCTIF"
            | "SUM"
            | "SUMIF"
            | "AVG"
            | "AVGIF"
            | "MIN"
            | "MINIF"
            | "MAX"
            | "MAXIF"
            | "UNIQ"
            | "UNIQEXACT"
            | "UNIQCOMBINED"
            | "UNIQHLL12"
            | "UNIQIF"
            | "UNIQEXACTIF"
            | "STDDEV"
            | "STDDEV_POP"
            | "STDDEV_SAMP"
            | "STDDEVPOP"
            | "STDDEVSAMP"
            | "VAR_POP"
            | "VAR_SAMP"
            | "VARPOP"
            | "VARSAMP"
            | "VARIANCE"
            | "MEDIAN"
            | "QUANTILE"
            | "QUANTILES"
            | "QUANTILEEXACT"
            | "QUANTILESEXACT"
            | "QUANTILETDIGEST"
            | "QUANTILESTDIGEST"
            | "QUANTILEIF"
            | "PERCENTILE_CONT"
            | "PERCENTILE_DISC"
            | "ARGMAX"
            | "ARG_MAX"
            | "ARGMAXIF"
            | "ARGMIN"
            | "ARG_MIN"
            | "ARGMINIF"
            | "ANY"
            | "ANYLAST"
            | "ANY_VALUE"
            | "GROUP_ARRAY"
            | "GROUPARRAY"
            | "GROUP_UNIQ_ARRAY"
            | "GROUPUNIQARRAY"
            | "ARRAY_AGG"
            | "STRING_AGG"
            | "GROUP_CONCAT"
            | "CORR"
            | "COVAR_POP"
            | "COVAR_SAMP"
            | "COVARPOP"
            | "COVARSAMP"
            | "TOP_K"
            | "TOPK"
            | "PASS_COUNT"
            | "PASS_TOTAL"
            | "PASS_RATE"
            | "ERROR_RATE"
            | "P50"
            | "P90"
            | "P95"
            | "P99"
            | "BOOL_AND"
            | "BOOL_OR"
            | "EVERY"
            | "BIT_AND"
            | "BIT_OR"
            | "BIT_XOR"
    )
}

fn expr_has_agg(expr: &Expr) -> bool {
    match expr {
        Expr::CountDistinct(_) => true,
        Expr::Function { name, args } => {
            is_aggregate_func_name(&name.to_ascii_uppercase()) || args.iter().any(expr_has_agg)
        }
        Expr::UnaryNeg(e)
        | Expr::Not(e)
        | Expr::Cast { expr: e, .. }
        | Expr::IsNull { expr: e, .. } => expr_has_agg(e),
        Expr::Binary { left, right, .. } => expr_has_agg(left) || expr_has_agg(right),
        Expr::Between {
            expr, low, high, ..
        } => expr_has_agg(expr) || expr_has_agg(low) || expr_has_agg(high),
        Expr::Case {
            operand,
            branches,
            else_expr,
        } => {
            operand.as_deref().is_some_and(expr_has_agg)
                || branches
                    .iter()
                    .any(|(c, t)| expr_has_agg(c) || expr_has_agg(t))
                || else_expr.as_deref().is_some_and(expr_has_agg)
        }
        Expr::InList { expr, .. } | Expr::NotInList { expr, .. } => expr_has_agg(expr),
        _ => false,
    }
}

fn expr_has_window(expr: &Expr) -> bool {
    match expr {
        Expr::Window { .. } => true,
        Expr::Function { args, .. } => args.iter().any(expr_has_window),
        Expr::CountDistinct(e)
        | Expr::UnaryNeg(e)
        | Expr::Not(e)
        | Expr::Cast { expr: e, .. }
        | Expr::IsNull { expr: e, .. } => expr_has_window(e),
        Expr::Binary { left, right, .. } => expr_has_window(left) || expr_has_window(right),
        Expr::Between {
            expr, low, high, ..
        } => expr_has_window(expr) || expr_has_window(low) || expr_has_window(high),
        Expr::Case {
            operand,
            branches,
            else_expr,
        } => {
            operand.as_deref().is_some_and(expr_has_window)
                || branches
                    .iter()
                    .any(|(c, t)| expr_has_window(c) || expr_has_window(t))
                || else_expr.as_deref().is_some_and(expr_has_window)
        }
        _ => false,
    }
}

fn default_expr_output_name(expr: &Expr) -> String {
    match expr {
        Expr::Column(c) => c
            .rsplit('.')
            .next()
            .unwrap_or(c)
            .trim_matches('`')
            .to_string(),
        Expr::Function { name, .. } => name.to_ascii_lowercase(),
        Expr::CountDistinct(_) => "count_distinct".into(),
        _ => String::new(),
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// Step 2 & 3: Shard-Side Source Classification & Compatibility Check (`fits`)
// ═══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, PartialEq, Eq)]
enum Placement {
    /// Rows are partitioned across shards by one of the named lowercased shard key columns.
    Sharded(BTreeSet<String>),
    /// All rows live on shard 0 only (custom/user tables without any shard key or extra cols).
    Shard0Only,
    /// Full copy exists on every shard (constants and broadcast dimension tables).
    Copies,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MeasureKind {
    Count,
    Sum,
    Min,
    Max,
    /// Unmergeable measure (e.g., `AVG`, `STDDEV`, `QUANTILE`) or state-only incremental MV column.
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SourceShape {
    /// Complete disjoint rows across shards; any cross-shard read is valid.
    Rows,
    /// Each shard holds partial aggregate groups or duplicated copies.
    Partial {
        keys: BTreeSet<String>,
        /// True for `Copies` views with wildcard projection whose column list wasn't statically known.
        all_cols_are_keys: bool,
        measures: BTreeMap<String, MeasureKind>,
        is_incremental_mv: bool,
    },
    /// Per-shard computation whose outputs cannot be combined across shards.
    Opaque { custom_reason: Option<&'static str> },
}

/// Compatibility check between a classified source shape and how a query consumes it.
pub(crate) fn fits(shape: &SourceShape, use_spec: &SourceUse) -> bool {
    match shape {
        SourceShape::Rows => true,
        SourceShape::Opaque { .. } => false,
        SourceShape::Partial {
            keys,
            all_cols_are_keys,
            measures,
            is_incremental_mv,
        } => {
            if use_spec.raw {
                return false;
            }
            for k in &use_spec.keys {
                if !*all_cols_are_keys && !keys.contains(k) {
                    return false;
                }
            }
            for s in &use_spec.sum_cols {
                if !matches!(measures.get(s), Some(MeasureKind::Count | MeasureKind::Sum)) {
                    return false;
                }
            }
            for mn in &use_spec.min_cols {
                let is_key = *all_cols_are_keys || keys.contains(mn);
                let is_min = matches!(measures.get(mn), Some(MeasureKind::Min));
                if !is_key && !is_min {
                    return false;
                }
            }
            for mx in &use_spec.max_cols {
                let is_key = *all_cols_are_keys || keys.contains(mx);
                let is_max = matches!(measures.get(mx), Some(MeasureKind::Max));
                if !is_key && !is_max {
                    return false;
                }
            }
            for mg in &use_spec.merge_cols {
                if !*is_incremental_mv || !measures.contains_key(mg) {
                    return false;
                }
            }
            true
        }
    }
}

fn custom_table_shard_keys(
    table_lower: &str,
    col_names: &[String],
    allow_extra: bool,
) -> Placement {
    let mut keys = BTreeSet::new();
    let has_col = |target: &str| col_names.iter().any(|c| c.eq_ignore_ascii_case(target));
    if has_col("trace_id") {
        keys.insert("trace_id".into());
    }
    match table_lower {
        "traces" => {
            if has_col("id") {
                keys.insert("id".into());
            }
        }
        "trace_sessions" => {
            if has_col("trace_session_id") {
                keys.insert("trace_session_id".into());
            }
            if has_col("id") {
                keys.insert("id".into());
            }
        }
        "end_users" => {
            if has_col("end_user_id") {
                keys.insert("end_user_id".into());
            }
            if has_col("id") {
                keys.insert("id".into());
            }
        }
        "trajectory_items" => {
            if has_col("item_hash") {
                keys.insert("item_hash".into());
            }
            if has_col("scope_id") {
                keys.insert("scope_id".into());
            }
        }
        "model_hub_cell" | "usage_apicalllog" => {
            if has_col("id") {
                keys.insert("id".into());
            }
            if has_col("project_id") {
                keys.insert("project_id".into());
            }
        }
        _ => {}
    }
    if !keys.is_empty() || allow_extra {
        Placement::Sharded(keys)
    } else {
        Placement::Shard0Only
    }
}

/// Classify a named source on a shard in exact executor resolution order:
/// 1. Incremental MV (`mv_catalog().get_mv`, which also resolves `TO` target tables)
/// 2. Custom table / relational user table
/// 3. Stored view (live view or snapshot materialized view in `eval_lsm`)
fn classify_named_source(
    db: &TrajectDb,
    raw_name: &str,
    active_db: &str,
    broadcast: &BTreeSet<String>,
    depth: usize,
) -> Option<(Placement, SourceShape)> {
    if depth > MAX_CLASSIFY_DEPTH {
        return Some((
            Placement::Sharded(BTreeSet::new()),
            SourceShape::Opaque {
                custom_reason: None,
            },
        ));
    }
    let (db_qual, bare) = crate::query::namespace::split_name(raw_name, active_db);
    let bare_low = bare.to_ascii_lowercase();
    let is_default_db = db_qual.eq_ignore_ascii_case("default");

    // 1. Incremental materialized view (or its `TO` target table).
    if is_default_db
        && let Ok(Some(mv_def)) = db
            .mv_catalog()
            .get_mv(bare)
            .or_else(|_| db.mv_catalog().get_mv(&bare_low))
    {
        let keys: BTreeSet<String> = mv_def
            .group_by_keys
            .iter()
            .map(|gk| gk.output_name().to_ascii_lowercase())
            .collect();
        let mut measures = BTreeMap::new();
        for agg in &mv_def.aggregates {
            let kind = match agg.func {
                MvAggregateFunc::Count => MeasureKind::Count,
                MvAggregateFunc::Sum => MeasureKind::Sum,
                MvAggregateFunc::Min => MeasureKind::Min,
                MvAggregateFunc::Max => MeasureKind::Max,
                MvAggregateFunc::Avg
                | MvAggregateFunc::Uniq
                | MvAggregateFunc::Quantile(_)
                | MvAggregateFunc::Quantiles(_)
                | MvAggregateFunc::ArgMax { .. }
                | MvAggregateFunc::ArgMin { .. } => MeasureKind::Other,
            };
            measures.insert(agg.alias.to_ascii_lowercase(), kind);
        }
        let placement = match &mv_def.source_table {
            MvSourceTable::Spans | MvSourceTable::Scores => {
                Placement::Sharded(BTreeSet::from(["trace_id".into()]))
            }
            MvSourceTable::Custom(src_tbl) => {
                if broadcast.contains(&src_tbl.to_ascii_lowercase()) {
                    Placement::Copies
                } else if let Ok(schema) = db.custom_tables().describe_table(src_tbl) {
                    let cols: Vec<String> = schema.columns.iter().map(|c| c.name.clone()).collect();
                    custom_table_shard_keys(
                        &src_tbl.to_ascii_lowercase(),
                        &cols,
                        schema.allow_extra_columns,
                    )
                } else {
                    Placement::Sharded(BTreeSet::new())
                }
            }
        };
        return Some((
            placement,
            SourceShape::Partial {
                keys,
                all_cols_are_keys: false,
                measures,
                is_incremental_mv: true,
            },
        ));
    }

    // 2a. Custom `.ctseg` table.
    if let Ok(actual) = db
        .custom_tables()
        .ensure_table_exists_in_database(bare, db_qual)
        && let Ok(schema) = db.custom_tables().describe_table(&actual)
    {
        let placement =
            if broadcast.contains(&bare_low) || broadcast.contains(&actual.to_ascii_lowercase()) {
                Placement::Copies
            } else {
                let cols: Vec<String> = schema.columns.iter().map(|c| c.name.clone()).collect();
                custom_table_shard_keys(&bare_low, &cols, schema.allow_extra_columns)
            };
        return Some((placement, SourceShape::Rows));
    }

    // 2b. Stored live view or snapshot materialized view (`eval_lsm`).
    if is_default_db && let Ok(Some(mv)) = db.get_stored_materialized_view(&bare_low) {
        let raw_sql = mv
            .query_sql
            .strip_prefix(LIVE_VIEW_PREFIX)
            .unwrap_or(&mv.query_sql);
        let Ok((mut parsed, _)) = parse_view_sql_with_dialect(raw_sql) else {
            return Some((
                Placement::Sharded(BTreeSet::new()),
                SourceShape::Opaque {
                    custom_reason: None,
                },
            ));
        };
        let _ = crate::query::namespace::bind_statement(db, &mut parsed, "default", false);
        let (placement, mut shape) =
            classify_statement(db, &parsed, broadcast, &HashMap::new(), depth + 1);
        if !mv.columns.is_empty() {
            shape = rename_shape_with_mv_columns(&parsed, shape, &mv.columns);
        }
        return Some((placement, shape));
    }

    // 2c. Relational UserTable (`CREATE TABLE t (...)` without ENGINE).
    if is_default_db
        && let Ok(tables) = db.list_user_tables()
        && let Some(ut) = tables
            .into_iter()
            .find(|t| t.name.eq_ignore_ascii_case(&bare_low))
    {
        let placement = if broadcast.contains(&bare_low) {
            Placement::Copies
        } else {
            let cols: Vec<String> = ut.columns.iter().map(|c| c.name.clone()).collect();
            custom_table_shard_keys(&bare_low, &cols, false)
        };
        return Some((placement, SourceShape::Rows));
    }

    None
}

fn classify_rollup_source(db: &TrajectDb, name: &str) -> Option<(Placement, SourceShape)> {
    let eng = db.rollup_engine();
    // Look across all tenants/global definitions internally (classification does not depend on
    // caller catalog permissions; caller access is checked separately).
    let def = eng
        .list_views("")
        .ok()
        .and_then(|vs| vs.into_iter().find(|v| v.name == name))
        .or_else(|| {
            db.resolve_rollup_tenant_for_admin(name)
                .ok()
                .and_then(|tenant| eng.list_views(&tenant).ok())
                .and_then(|vs| vs.into_iter().find(|v| v.name == name))
        });
    let def = def?;
    let mut keys = BTreeSet::new();
    keys.insert("time_bucket_ns".into());
    for g in &def.group_by_fields {
        keys.insert(g.to_ascii_lowercase());
    }
    let mut measures = BTreeMap::new();
    for spec in &def.metrics {
        let alias = spec.alias().to_ascii_lowercase();
        match spec {
            RollupMetricSpec::Count { .. } => {
                measures.insert(alias, MeasureKind::Count);
            }
            RollupMetricSpec::Sum { .. } => {
                measures.insert(alias, MeasureKind::Sum);
            }
            RollupMetricSpec::Min { .. } => {
                measures.insert(alias, MeasureKind::Min);
            }
            RollupMetricSpec::Max { .. } => {
                measures.insert(alias, MeasureKind::Max);
            }
            RollupMetricSpec::Avg { .. } | RollupMetricSpec::UniqHll { .. } => {
                measures.insert(alias, MeasureKind::Other);
            }
            RollupMetricSpec::QuantileDDSketch { .. } => {
                measures.insert(alias.clone(), MeasureKind::Other);
                measures.insert(format!("{alias}_p50"), MeasureKind::Other);
                measures.insert(format!("{alias}_p95"), MeasureKind::Other);
                measures.insert(format!("{alias}_p99"), MeasureKind::Other);
            }
        }
    }
    Some((
        Placement::Sharded(BTreeSet::from(["trace_id".into()])),
        SourceShape::Partial {
            keys,
            all_cols_are_keys: false,
            measures,
            is_incremental_mv: false,
        },
    ))
}

fn classify_table_ref(
    db: &TrajectDb,
    tref: &TableRef,
    raw_name: Option<&str>,
    active_db: &str,
    broadcast: &BTreeSet<String>,
    cte_shapes: &HashMap<String, (Placement, SourceShape)>,
    depth: usize,
) -> (Placement, SourceShape) {
    if depth > MAX_CLASSIFY_DEPTH {
        return (
            Placement::Sharded(BTreeSet::new()),
            SourceShape::Opaque {
                custom_reason: None,
            },
        );
    }
    match tref {
        TableRef::Subquery(sub) => classify_select(db, sub, broadcast, cte_shapes, depth + 1),
        TableRef::RollupView { name } => classify_rollup_source(db, name).unwrap_or((
            Placement::Sharded(BTreeSet::from(["trace_id".into()])),
            SourceShape::Opaque {
                custom_reason: Some(crate::cluster::route_classes::ROLLUP_QUERY_REASON),
            },
        )),
        TableRef::RolloutForest { .. } => {
            if !rollout_forest_has_args(tref)
                && let Some(found) =
                    classify_named_source(db, "rollout_forest", active_db, broadcast, depth)
            {
                return found;
            }
            (
                Placement::Sharded(BTreeSet::from(["trace_id".into()])),
                SourceShape::Opaque {
                    custom_reason: Some(crate::cluster::route_classes::ROLLOUT_FOREST_REASON),
                },
            )
        }
        TableRef::MaterializedView(name) => {
            if name == "__dual__" {
                return (Placement::Copies, SourceShape::Rows);
            }
            let lookup = raw_name.unwrap_or(name.as_str());
            let low = name.to_ascii_lowercase();
            if !lookup.contains('.')
                && let Some(cte_entry) = cte_shapes.get(&low)
            {
                return cte_entry.clone();
            }
            if let Some(found) = classify_named_source(db, lookup, active_db, broadcast, depth) {
                return found;
            }
            // Unknown table: let executor return its normal table-not-found error.
            (Placement::Sharded(BTreeSet::new()), SourceShape::Rows)
        }
        TableRef::Spans
        | TableRef::Traces
        | TableRef::Scores
        | TableRef::Checkpoints
        | TableRef::RlSignals
        | TableRef::SensorFrames
        | TableRef::Plans
        | TableRef::MediaAssets
        | TableRef::ComputerActions
        | TableRef::VoiceSessions
        | TableRef::VoiceTurns
        | TableRef::MediaTracks
        | TableRef::DatasetNamed { .. }
        | TableRef::ExperimentNamed { .. } => (
            Placement::Sharded(BTreeSet::from(["trace_id".into()])),
            SourceShape::Rows,
        ),
        TableRef::Memories => (
            Placement::Sharded(BTreeSet::from(["user_id".into()])),
            SourceShape::Rows,
        ),
        TableRef::Experiments | TableRef::Datasets | TableRef::Generations => {
            (Placement::Copies, SourceShape::Rows)
        }
        TableRef::Users
        | TableRef::Conversations
        | TableRef::PromptCacheStats
        | TableRef::StorageTiers
        | TableRef::QueryLog
        | TableRef::TableStats
        | TableRef::AttributeCatalog => (
            Placement::Sharded(BTreeSet::new()),
            SourceShape::Opaque {
                custom_reason: None,
            },
        ),
        TableRef::ExternalParquet { .. } | TableRef::ExternalIceberg { .. } => {
            (Placement::Copies, SourceShape::Rows)
        }
    }
}

fn classify_statement(
    db: &TrajectDb,
    stmt: &Statement,
    broadcast: &BTreeSet<String>,
    cte_shapes: &HashMap<String, (Placement, SourceShape)>,
    depth: usize,
) -> (Placement, SourceShape) {
    match stmt {
        Statement::Select(sel) => classify_select(db, sel, broadcast, cte_shapes, depth),
        Statement::SetOp {
            op,
            left,
            right,
            limit,
            offset,
            ..
        } => {
            if limit.is_some() || *offset > 0 {
                return (
                    Placement::Sharded(BTreeSet::new()),
                    SourceShape::Opaque {
                        custom_reason: None,
                    },
                );
            }
            let (lp, ls) = classify_statement(db, left, broadcast, cte_shapes, depth + 1);
            let (rp, rs) = classify_statement(db, right, broadcast, cte_shapes, depth + 1);
            combine_set_op_shapes(*op, lp, ls, rp, rs)
        }
        _ => (
            Placement::Sharded(BTreeSet::new()),
            SourceShape::Opaque {
                custom_reason: None,
            },
        ),
    }
}

fn combine_set_op_shapes(
    op: SetOpKind,
    lp: Placement,
    ls: SourceShape,
    rp: Placement,
    rs: SourceShape,
) -> (Placement, SourceShape) {
    match op {
        SetOpKind::UnionAll => {
            if !matches!(ls, SourceShape::Rows) || !matches!(rs, SourceShape::Rows) {
                return (
                    Placement::Sharded(BTreeSet::new()),
                    SourceShape::Opaque {
                        custom_reason: None,
                    },
                );
            }
            match (lp, rp) {
                (Placement::Shard0Only, Placement::Shard0Only) => {
                    (Placement::Shard0Only, SourceShape::Rows)
                }
                (Placement::Copies, Placement::Copies) => (
                    Placement::Copies,
                    SourceShape::Partial {
                        keys: BTreeSet::new(),
                        all_cols_are_keys: true,
                        measures: BTreeMap::new(),
                        is_incremental_mv: false,
                    },
                ),
                (Placement::Sharded(lks), Placement::Sharded(rks)) => {
                    let common: BTreeSet<String> = lks.intersection(&rks).cloned().collect();
                    (Placement::Sharded(common), SourceShape::Rows)
                }
                (Placement::Sharded(ks), Placement::Shard0Only)
                | (Placement::Shard0Only, Placement::Sharded(ks)) => {
                    (Placement::Sharded(ks), SourceShape::Rows)
                }
                _ => (
                    Placement::Sharded(BTreeSet::new()),
                    SourceShape::Opaque {
                        custom_reason: None,
                    },
                ),
            }
        }
        SetOpKind::Union | SetOpKind::Intersect | SetOpKind::Except => {
            if matches!(lp, Placement::Shard0Only)
                && matches!(rp, Placement::Shard0Only)
                && matches!(ls, SourceShape::Rows)
                && matches!(rs, SourceShape::Rows)
            {
                (Placement::Shard0Only, SourceShape::Rows)
            } else {
                (
                    Placement::Sharded(BTreeSet::new()),
                    SourceShape::Opaque {
                        custom_reason: None,
                    },
                )
            }
        }
    }
}

fn classify_select(
    db: &TrajectDb,
    sel: &SelectStmt,
    broadcast: &BTreeSet<String>,
    parent_ctes: &HashMap<String, (Placement, SourceShape)>,
    depth: usize,
) -> (Placement, SourceShape) {
    if depth > MAX_CLASSIFY_DEPTH {
        return (
            Placement::Sharded(BTreeSet::new()),
            SourceShape::Opaque {
                custom_reason: None,
            },
        );
    }
    let mut ctes = parent_ctes.clone();
    for cte in &sel.ctes {
        let entry = classify_select(db, &cte.query, broadcast, &ctes, depth + 1);
        ctes.insert(cte.name.to_ascii_lowercase(), entry);
    }

    let (mut placement, mut shape) = classify_select_branch(db, sel, broadcast, &ctes, depth);

    for (op, rhs) in &sel.set_ops {
        let (rp, rs) = classify_select_branch(db, rhs, broadcast, &ctes, depth);
        let (cp, cs) = combine_set_op_shapes(*op, placement, shape, rp, rs);
        placement = cp;
        shape = cs;
    }

    (placement, shape)
}

fn classify_select_branch(
    db: &TrajectDb,
    sel: &SelectStmt,
    broadcast: &BTreeSet<String>,
    ctes: &HashMap<String, (Placement, SourceShape)>,
    depth: usize,
) -> (Placement, SourceShape) {
    let (base_placement, base_shape) = classify_table_ref(
        db,
        &sel.from,
        sel.from_raw_name.as_deref(),
        "default",
        broadcast,
        ctes,
        depth,
    );

    // Determine effective placement & base shape across FROM + JOINs.
    let (eff_placement, eff_base_shape) = if sel.joins.is_empty() {
        (base_placement, base_shape)
    } else {
        if !matches!(base_shape, SourceShape::Rows) {
            return (
                Placement::Sharded(BTreeSet::new()),
                SourceShape::Opaque {
                    custom_reason: None,
                },
            );
        }
        let mut combined_p = base_placement;
        for j in &sel.joins {
            let (jp, js) = classify_table_ref(
                db,
                &j.table,
                j.table_raw_name.as_deref(),
                "default",
                broadcast,
                ctes,
                depth,
            );
            if !matches!(js, SourceShape::Rows) {
                return (
                    Placement::Sharded(BTreeSet::new()),
                    SourceShape::Opaque {
                        custom_reason: None,
                    },
                );
            }
            combined_p = match (&combined_p, &jp) {
                (Placement::Shard0Only, Placement::Shard0Only | Placement::Copies)
                | (Placement::Copies, Placement::Shard0Only) => Placement::Shard0Only,
                (Placement::Copies, Placement::Copies) => Placement::Copies,
                (Placement::Sharded(lks), Placement::Copies)
                    if matches!(j.kind, JoinKind::Inner | JoinKind::Left) =>
                {
                    Placement::Sharded(lks.clone())
                }
                (Placement::Sharded(lks), Placement::Sharded(rks))
                    if join_matches_shard_key(j, lks, rks) =>
                {
                    Placement::Sharded(lks.clone())
                }
                _ => {
                    return (
                        Placement::Sharded(BTreeSet::new()),
                        SourceShape::Opaque {
                            custom_reason: None,
                        },
                    );
                }
            };
        }
        (combined_p, SourceShape::Rows)
    };

    // If reading from an already-Opaque or already-Partial source inside a view body:
    match eff_base_shape {
        SourceShape::Opaque { custom_reason } => {
            return (eff_placement, SourceShape::Opaque { custom_reason });
        }
        SourceShape::Partial {
            ref keys,
            all_cols_are_keys,
            ref measures,
            is_incremental_mv,
        } => {
            // Plain projection/key-filter over a Partial view preserves Partial with renamed cols.
            if is_plain_projection_select(sel) {
                let mut out_keys = BTreeSet::new();
                let mut out_measures = BTreeMap::new();
                let mut out_all_keys = false;
                if let Some(ref w) = sel.where_clause {
                    let mut wcols = BTreeSet::new();
                    collect_expr_cols(w, &mut wcols);
                    if !all_cols_are_keys && wcols.iter().any(|c| !keys.contains(c)) {
                        return (
                            eff_placement,
                            SourceShape::Opaque {
                                custom_reason: None,
                            },
                        );
                    }
                }
                for p in &sel.projections {
                    match p {
                        SelectItem::Wildcard => {
                            out_keys.extend(keys.iter().cloned());
                            out_measures.extend(measures.iter().map(|(k, v)| (k.clone(), *v)));
                            out_all_keys |= all_cols_are_keys;
                        }
                        SelectItem::Expr { expr, alias } => {
                            let out_name = alias
                                .clone()
                                .unwrap_or_else(|| default_expr_output_name(expr))
                                .to_ascii_lowercase();
                            if let Some(src_col) = unwrap_col_or_cast(expr) {
                                if all_cols_are_keys || keys.contains(&src_col) {
                                    out_keys.insert(out_name);
                                } else if let Some(&mk) = measures.get(&src_col) {
                                    out_measures.insert(out_name, mk);
                                } else {
                                    out_measures.insert(out_name, MeasureKind::Other);
                                }
                            } else {
                                out_measures.insert(out_name, MeasureKind::Other);
                            }
                        }
                    }
                }
                return (
                    eff_placement,
                    SourceShape::Partial {
                        keys: out_keys,
                        all_cols_are_keys: out_all_keys,
                        measures: out_measures,
                        is_incremental_mv,
                    },
                );
            }
            return (
                eff_placement,
                SourceShape::Opaque {
                    custom_reason: None,
                },
            );
        }
        SourceShape::Rows => {}
    }

    let has_agg = sel.projections.iter().any(|p| match p {
        SelectItem::Expr { expr, .. } => expr_has_agg(expr),
        SelectItem::Wildcard => false,
    }) || sel.having.as_ref().is_some_and(expr_has_agg);
    let has_gb = !sel.group_by.is_empty() || !sel.group_by_exprs.is_empty();
    let has_window = sel.projections.iter().any(|p| match p {
        SelectItem::Expr { expr, .. } => expr_has_window(expr),
        SelectItem::Wildcard => false,
    });

    match eff_placement {
        Placement::Copies => {
            // Constants & broadcast tables live in full on every shard, so reading the view
            // across shards duplicates rows: expose output columns as keys only (no measures).
            let mut keys = BTreeSet::new();
            let mut all_cols_are_keys = false;
            for p in &sel.projections {
                match p {
                    SelectItem::Wildcard => all_cols_are_keys = true,
                    SelectItem::Expr { expr, alias } => {
                        if is_wildcard_expr(expr) {
                            all_cols_are_keys = true;
                        } else {
                            let out_name = alias
                                .clone()
                                .unwrap_or_else(|| default_expr_output_name(expr))
                                .to_ascii_lowercase();
                            if !out_name.is_empty() {
                                keys.insert(out_name);
                            }
                        }
                    }
                }
            }
            (
                Placement::Copies,
                SourceShape::Partial {
                    keys,
                    all_cols_are_keys,
                    measures: BTreeMap::new(),
                    is_incremental_mv: false,
                },
            )
        }
        Placement::Shard0Only => {
            // On shard-0-only sources, shards 1..N hold 0 rows. Any body except an ungrouped
            // aggregate returns 0 rows on shards 1..N and the exact answer on shard 0.
            if has_agg && !has_gb {
                classify_partial_aggregate_body(Placement::Shard0Only, sel, has_window)
            } else {
                (Placement::Shard0Only, SourceShape::Rows)
            }
        }
        Placement::Sharded(shard_keys) => {
            if sel.limit.is_some()
                || sel.offset > 0
                || sel.limit_by.is_some()
                || sel.sample.is_some()
                || sel.with_rollup
            {
                return (
                    Placement::Sharded(shard_keys),
                    SourceShape::Opaque {
                        custom_reason: None,
                    },
                );
            }
            if has_window && !all_windows_partition_by_shard_key(sel, &shard_keys) {
                return (
                    Placement::Sharded(shard_keys),
                    SourceShape::Opaque {
                        custom_reason: None,
                    },
                );
            }
            if has_agg || has_gb || sel.having.is_some() {
                if has_gb && group_by_includes_shard_key(sel, &shard_keys) {
                    let out_keys = projected_shard_keys(sel, &shard_keys);
                    (Placement::Sharded(out_keys), SourceShape::Rows)
                } else {
                    classify_partial_aggregate_body(
                        Placement::Sharded(BTreeSet::new()),
                        sel,
                        has_window,
                    )
                }
            } else if sel.distinct {
                if projections_include_shard_key(sel, &shard_keys) {
                    let out_keys = projected_shard_keys(sel, &shard_keys);
                    (Placement::Sharded(out_keys), SourceShape::Rows)
                } else {
                    let mut keys = BTreeSet::new();
                    let mut all_cols_are_keys = false;
                    for p in &sel.projections {
                        match p {
                            SelectItem::Wildcard => all_cols_are_keys = true,
                            SelectItem::Expr { expr, alias } => {
                                if is_wildcard_expr(expr) {
                                    all_cols_are_keys = true;
                                } else {
                                    let name = alias
                                        .clone()
                                        .unwrap_or_else(|| default_expr_output_name(expr))
                                        .to_ascii_lowercase();
                                    if !name.is_empty() {
                                        keys.insert(name);
                                    }
                                }
                            }
                        }
                    }
                    (
                        Placement::Sharded(BTreeSet::new()),
                        SourceShape::Partial {
                            keys,
                            all_cols_are_keys,
                            measures: BTreeMap::new(),
                            is_incremental_mv: false,
                        },
                    )
                }
            } else {
                let out_keys = projected_shard_keys(sel, &shard_keys);
                (Placement::Sharded(out_keys), SourceShape::Rows)
            }
        }
    }
}

fn classify_partial_aggregate_body(
    placement: Placement,
    sel: &SelectStmt,
    has_window: bool,
) -> (Placement, SourceShape) {
    if sel.having.is_some() || sel.distinct || has_window {
        return (
            placement,
            SourceShape::Opaque {
                custom_reason: None,
            },
        );
    }
    let mut keys = BTreeSet::new();
    let mut measures = BTreeMap::new();
    for p in &sel.projections {
        match p {
            SelectItem::Wildcard => {
                return (
                    placement,
                    SourceShape::Opaque {
                        custom_reason: None,
                    },
                );
            }
            SelectItem::Expr { expr, alias } => {
                let out_name = alias
                    .clone()
                    .unwrap_or_else(|| default_expr_output_name(expr))
                    .to_ascii_lowercase();
                if out_name.is_empty() {
                    continue;
                }
                if !expr_has_agg(expr) {
                    keys.insert(out_name);
                } else {
                    let kind = classify_projected_agg_measure(expr);
                    measures.insert(out_name, kind);
                }
            }
        }
    }
    (
        placement,
        SourceShape::Partial {
            keys,
            all_cols_are_keys: false,
            measures,
            is_incremental_mv: false,
        },
    )
}

fn classify_projected_agg_measure(expr: &Expr) -> MeasureKind {
    match expr {
        Expr::Function { name, .. } => match name.to_ascii_uppercase().as_str() {
            "COUNT" | "COUNTIF" => MeasureKind::Count,
            "SUM" | "SUMIF" => MeasureKind::Sum,
            "MIN" | "MINIF" => MeasureKind::Min,
            "MAX" | "MAXIF" => MeasureKind::Max,
            _ => MeasureKind::Other,
        },
        Expr::Cast { expr: inner, .. } => classify_projected_agg_measure(inner),
        _ => MeasureKind::Other,
    }
}

fn rename_shape_with_mv_columns(
    parsed_body: &Statement,
    shape: SourceShape,
    mv_cols: &[String],
) -> SourceShape {
    let SourceShape::Partial {
        keys,
        all_cols_are_keys,
        measures,
        is_incremental_mv,
    } = shape
    else {
        return shape;
    };
    let Statement::Select(sel) = parsed_body else {
        return SourceShape::Partial {
            keys,
            all_cols_are_keys,
            measures,
            is_incremental_mv,
        };
    };
    if sel.projections.len() != mv_cols.len() {
        return SourceShape::Partial {
            keys,
            all_cols_are_keys,
            measures,
            is_incremental_mv,
        };
    }
    let mut new_keys = BTreeSet::new();
    let mut new_measures = BTreeMap::new();
    for (proj, renamed) in sel.projections.iter().zip(mv_cols.iter()) {
        let new_low = renamed.to_ascii_lowercase();
        let SelectItem::Expr { expr, alias } = proj else {
            continue;
        };
        let old_low = alias
            .clone()
            .unwrap_or_else(|| default_expr_output_name(expr))
            .to_ascii_lowercase();
        if all_cols_are_keys || keys.contains(&old_low) {
            new_keys.insert(new_low);
        } else if let Some(&mk) = measures.get(&old_low) {
            new_measures.insert(new_low, mk);
        } else if expr_has_agg(expr) {
            new_measures.insert(new_low, classify_projected_agg_measure(expr));
        } else {
            new_keys.insert(new_low);
        }
    }
    SourceShape::Partial {
        keys: new_keys,
        all_cols_are_keys: false,
        measures: new_measures,
        is_incremental_mv,
    }
}

fn join_matches_shard_key(
    j: &crate::query::ast::JoinClause,
    lks: &BTreeSet<String>,
    rks: &BTreeSet<String>,
) -> bool {
    if lks.is_empty() || rks.is_empty() {
        return false;
    }
    if j.using_cols.iter().any(|u| {
        let low = u.to_ascii_lowercase();
        lks.contains(&low) && rks.contains(&low)
    }) {
        return true;
    }
    j.on.as_ref()
        .is_some_and(|on| on_equijoin_matches_keys(on, lks, rks))
}

fn on_equijoin_matches_keys(expr: &Expr, lks: &BTreeSet<String>, rks: &BTreeSet<String>) -> bool {
    match expr {
        Expr::Binary {
            left,
            op: BinOp::And,
            right,
        } => on_equijoin_matches_keys(left, lks, rks) || on_equijoin_matches_keys(right, lks, rks),
        Expr::Binary {
            left,
            op: BinOp::Eq,
            right,
        } => {
            if let (Expr::Column(lc), Expr::Column(rc)) = (left.as_ref(), right.as_ref()) {
                let lb = lc
                    .rsplit('.')
                    .next()
                    .unwrap_or(lc)
                    .trim_matches('`')
                    .to_ascii_lowercase();
                let rb = rc
                    .rsplit('.')
                    .next()
                    .unwrap_or(rc)
                    .trim_matches('`')
                    .to_ascii_lowercase();
                (lks.contains(&lb) && rks.contains(&rb)) || (lks.contains(&rb) && rks.contains(&lb))
            } else {
                false
            }
        }
        _ => false,
    }
}

fn group_by_includes_shard_key(sel: &SelectStmt, shard_keys: &BTreeSet<String>) -> bool {
    if shard_keys.is_empty() {
        return false;
    }
    let mut alias_to_col: HashMap<String, String> = HashMap::new();
    for p in &sel.projections {
        if let SelectItem::Expr {
            expr: Expr::Column(c),
            alias: Some(al),
        } = p
        {
            let bare = c
                .rsplit('.')
                .next()
                .unwrap_or(c)
                .trim_matches('`')
                .to_ascii_lowercase();
            alias_to_col.insert(al.to_ascii_lowercase(), bare);
        }
    }
    for g in &sel.group_by {
        let g_bare = g
            .rsplit('.')
            .next()
            .unwrap_or(g)
            .trim_matches('`')
            .to_ascii_lowercase();
        if shard_keys.contains(&g_bare)
            || alias_to_col
                .get(&g_bare)
                .is_some_and(|c| shard_keys.contains(c))
        {
            return true;
        }
        if let Ok(ord) = g.parse::<usize>()
            && ord >= 1
            && let Some(SelectItem::Expr {
                expr: Expr::Column(c),
                ..
            }) = sel.projections.get(ord - 1)
        {
            let bare = c
                .rsplit('.')
                .next()
                .unwrap_or(c)
                .trim_matches('`')
                .to_ascii_lowercase();
            if shard_keys.contains(&bare) {
                return true;
            }
        }
    }
    for ge in &sel.group_by_exprs {
        match ge {
            Expr::Column(c) => {
                let bare = c
                    .rsplit('.')
                    .next()
                    .unwrap_or(c)
                    .trim_matches('`')
                    .to_ascii_lowercase();
                if shard_keys.contains(&bare)
                    || alias_to_col
                        .get(&bare)
                        .is_some_and(|src| shard_keys.contains(src))
                {
                    return true;
                }
            }
            Expr::Ordinal(ord) if *ord >= 1 => {
                if let Some(SelectItem::Expr {
                    expr: Expr::Column(c),
                    ..
                }) = sel.projections.get(*ord - 1)
                {
                    let bare = c
                        .rsplit('.')
                        .next()
                        .unwrap_or(c)
                        .trim_matches('`')
                        .to_ascii_lowercase();
                    if shard_keys.contains(&bare) {
                        return true;
                    }
                }
            }
            _ => {}
        }
    }
    false
}

fn projections_include_shard_key(sel: &SelectStmt, shard_keys: &BTreeSet<String>) -> bool {
    if shard_keys.is_empty() {
        return false;
    }
    for p in &sel.projections {
        match p {
            SelectItem::Wildcard => return true,
            SelectItem::Expr {
                expr: Expr::Column(c),
                ..
            } => {
                if c.trim().ends_with(".*") {
                    return true;
                }
                let bare = c
                    .rsplit('.')
                    .next()
                    .unwrap_or(c)
                    .trim_matches('`')
                    .to_ascii_lowercase();
                if shard_keys.contains(&bare) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn projected_shard_keys(sel: &SelectStmt, shard_keys: &BTreeSet<String>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for p in &sel.projections {
        match p {
            SelectItem::Wildcard => return shard_keys.clone(),
            SelectItem::Expr { expr, alias } => {
                if let Expr::Column(c) = expr {
                    if c.trim().ends_with(".*") {
                        return shard_keys.clone();
                    }
                    let bare = c
                        .rsplit('.')
                        .next()
                        .unwrap_or(c)
                        .trim_matches('`')
                        .to_ascii_lowercase();
                    if shard_keys.contains(&bare) {
                        out.insert(
                            alias
                                .as_deref()
                                .unwrap_or(bare.as_str())
                                .to_ascii_lowercase(),
                        );
                    }
                }
            }
        }
    }
    out
}

fn all_windows_partition_by_shard_key(sel: &SelectStmt, shard_keys: &BTreeSet<String>) -> bool {
    if shard_keys.is_empty() {
        return false;
    }
    sel.projections.iter().all(|p| match p {
        SelectItem::Wildcard => true,
        SelectItem::Expr { expr, .. } => expr_windows_partitioned_by(expr, shard_keys),
    })
}

fn expr_windows_partitioned_by(expr: &Expr, shard_keys: &BTreeSet<String>) -> bool {
    match expr {
        Expr::Window {
            partition_by,
            partition_by_exprs,
            args,
            ..
        } => {
            let has_key = partition_by.iter().any(|c| {
                let bare = c
                    .rsplit('.')
                    .next()
                    .unwrap_or(c)
                    .trim_matches('`')
                    .to_ascii_lowercase();
                shard_keys.contains(&bare)
            }) || partition_by_exprs.iter().any(|pe| match pe {
                Expr::Column(c) => {
                    let bare = c
                        .rsplit('.')
                        .next()
                        .unwrap_or(c)
                        .trim_matches('`')
                        .to_ascii_lowercase();
                    shard_keys.contains(&bare)
                }
                _ => false,
            });
            has_key
                && args
                    .iter()
                    .all(|a| expr_windows_partitioned_by(a, shard_keys))
        }
        Expr::Function { args, .. } => args
            .iter()
            .all(|a| expr_windows_partitioned_by(a, shard_keys)),
        Expr::CountDistinct(e)
        | Expr::UnaryNeg(e)
        | Expr::Not(e)
        | Expr::Cast { expr: e, .. }
        | Expr::IsNull { expr: e, .. } => expr_windows_partitioned_by(e, shard_keys),
        Expr::Binary { left, right, .. } => {
            expr_windows_partitioned_by(left, shard_keys)
                && expr_windows_partitioned_by(right, shard_keys)
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            expr_windows_partitioned_by(expr, shard_keys)
                && expr_windows_partitioned_by(low, shard_keys)
                && expr_windows_partitioned_by(high, shard_keys)
        }
        Expr::Case {
            operand,
            branches,
            else_expr,
        } => {
            operand
                .as_deref()
                .is_none_or(|e| expr_windows_partitioned_by(e, shard_keys))
                && branches.iter().all(|(c, t)| {
                    expr_windows_partitioned_by(c, shard_keys)
                        && expr_windows_partitioned_by(t, shard_keys)
                })
                && else_expr
                    .as_deref()
                    .is_none_or(|e| expr_windows_partitioned_by(e, shard_keys))
        }
        _ => true,
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// Step 5: Shard-Side Entry Points & Permission-Preserving Refusal Formatting
// ═══════════════════════════════════════════════════════════════════════════════

/// Verify a shard SQL query against `_tdb_cross_shard` (if present).
/// Skips when `_tdb_cross_shard` is absent, during replicated apply, for non-SELECT statements,
/// or when the caller lacks permission to read the referenced view/table (so today's permission
/// error returns unchanged).
pub(crate) fn check_shard_sql_cross_shard(
    db: &TrajectDb,
    sql: &str,
    dialect: crate::query::lexer::SqlDialect,
    active_db: &str,
    active_role: Option<&str>,
    carrier: &CrossShardCarrier,
) -> std::result::Result<(), String> {
    if crate::engine::in_replicated_apply()
        || crate::cluster::multi_raft::current_raft_apply_entry().is_some()
    {
        return Ok(());
    }
    let Ok(stmt) = crate::query::parser::parse_query_with_dialect(sql, dialect) else {
        return Ok(());
    };
    check_statement_sources_on_shard(db, &stmt, active_db, active_role, carrier)
}

fn check_statement_sources_on_shard(
    db: &TrajectDb,
    stmt: &Statement,
    active_db: &str,
    active_role: Option<&str>,
    carrier: &CrossShardCarrier,
) -> std::result::Result<(), String> {
    match stmt {
        Statement::Select(sel) => {
            // Unwrap coordinator's internal `SELECT * FROM (<inner>) AS __tdb_mv_sub` wrapper.
            let effective_sel = unwrap_mv_sub_wrapper(sel);
            check_select_sources_on_shard(
                db,
                effective_sel,
                active_db,
                active_role,
                carrier,
                &HashSet::new(),
            )
        }
        Statement::SetOp { left, right, .. } => {
            check_statement_sources_on_shard(db, left, active_db, active_role, carrier)?;
            check_statement_sources_on_shard(db, right, active_db, active_role, carrier)
        }
        _ => Ok(()),
    }
}

/// Verify a shard `POST /api/v1/internal/shuffle` `mode == "table_scan"` request against
/// `_tdb_cross_shard`.
pub(crate) fn check_shard_table_scan_cross_shard(
    db: &TrajectDb,
    table_name: &str,
    active_db: &str,
    active_role: Option<&str>,
    carrier: &CrossShardCarrier,
) -> std::result::Result<(), String> {
    if crate::engine::in_replicated_apply()
        || crate::cluster::multi_raft::current_raft_apply_entry().is_some()
    {
        return Ok(());
    }
    let Some(use_spec) = carrier.use_for_source(table_name) else {
        return Ok(());
    };
    let (db_qual, bare) = crate::query::namespace::split_name(table_name, active_db);
    if !caller_may_read_named_source(db, active_role, bare, db_qual) {
        return Ok(());
    }
    let Some((_, shape)) = classify_named_source(db, table_name, active_db, &carrier.broadcast, 0)
    else {
        return Ok(());
    };
    if !fits(&shape, use_spec) {
        return Err(format_refusal_message(bare, &shape));
    }
    Ok(())
}

fn unwrap_mv_sub_wrapper(sel: &SelectStmt) -> &SelectStmt {
    if sel
        .from_alias
        .as_deref()
        .is_some_and(|a| a.eq_ignore_ascii_case("__tdb_mv_sub"))
        && let TableRef::Subquery(inner) = &sel.from
    {
        return inner;
    }
    sel
}

fn check_select_sources_on_shard(
    db: &TrajectDb,
    sel: &SelectStmt,
    active_db: &str,
    active_role: Option<&str>,
    carrier: &CrossShardCarrier,
    parent_ctes: &HashSet<String>,
) -> std::result::Result<(), String> {
    let mut local_ctes = parent_ctes.clone();
    for cte in &sel.ctes {
        check_select_sources_on_shard(
            db,
            &cte.query,
            active_db,
            active_role,
            carrier,
            &local_ctes,
        )?;
        local_ctes.insert(cte.name.to_ascii_lowercase());
    }
    let sources = std::iter::once((&sel.from, sel.from_raw_name.as_deref())).chain(
        sel.joins
            .iter()
            .map(|j| (&j.table, j.table_raw_name.as_deref())),
    );
    for (tref, raw) in sources {
        match tref {
            TableRef::Subquery(sub) => {
                check_select_sources_on_shard(
                    db,
                    sub,
                    active_db,
                    active_role,
                    carrier,
                    &local_ctes,
                )?;
            }
            TableRef::RollupView { name } => {
                let key = rollup_source_key(name);
                if let Some(use_spec) = carrier.use_for_source(&key)
                    && let Some((_, shape)) = classify_rollup_source(db, name)
                    && !fits(&shape, use_spec)
                {
                    return Err(crate::cluster::route_classes::ROLLUP_QUERY_REASON.to_string());
                }
            }
            TableRef::RolloutForest { .. } => {
                if let Some(use_spec) = carrier.use_for_source("rollout_forest") {
                    if !rollout_forest_has_args(tref)
                        && let Some((_, shape)) = classify_named_source(
                            db,
                            "rollout_forest",
                            active_db,
                            &carrier.broadcast,
                            0,
                        )
                    {
                        if caller_may_read_named_source(
                            db,
                            active_role,
                            "rollout_forest",
                            active_db,
                        ) && !fits(&shape, use_spec)
                        {
                            return Err(format_refusal_message("rollout_forest", &shape));
                        }
                    } else if caller_may_read_named_source(db, active_role, "spans", "default") {
                        return Err(
                            crate::cluster::route_classes::ROLLOUT_FOREST_REASON.to_string()
                        );
                    }
                }
            }
            TableRef::MaterializedView(name) => {
                if name == "__dual__" || name.starts_with("system.") {
                    continue;
                }
                if crate::query::namespace::references_cte(raw, &local_ctes) {
                    continue;
                }
                let lookup = raw.unwrap_or(name.as_str());
                let (db_qual, bare) = crate::query::namespace::split_name(lookup, active_db);
                let Some(use_spec) = carrier.use_for_source(bare) else {
                    continue;
                };
                if !caller_may_read_named_source(db, active_role, bare, db_qual) {
                    continue;
                }
                if let Some((_, shape)) =
                    classify_named_source(db, lookup, active_db, &carrier.broadcast, 0)
                    && !fits(&shape, use_spec)
                {
                    return Err(format_refusal_message(bare, &shape));
                }
            }
            _ => {}
        }
    }
    for (_, rhs) in &sel.set_ops {
        check_select_sources_on_shard(db, rhs, active_db, active_role, carrier, &local_ctes)?;
    }
    // Also validate any expression subqueries in projections, WHERE, HAVING, and JOIN ON.
    for p in &sel.projections {
        if let SelectItem::Expr { expr, .. } = p {
            check_expr_subqueries_on_shard(db, expr, active_db, active_role, carrier, &local_ctes)?;
        }
    }
    if let Some(ref w) = sel.where_clause {
        check_expr_subqueries_on_shard(db, w, active_db, active_role, carrier, &local_ctes)?;
    }
    if let Some(ref h) = sel.having {
        check_expr_subqueries_on_shard(db, h, active_db, active_role, carrier, &local_ctes)?;
    }
    for j in &sel.joins {
        if let Some(ref on) = j.on {
            check_expr_subqueries_on_shard(db, on, active_db, active_role, carrier, &local_ctes)?;
        }
    }
    Ok(())
}

fn check_expr_subqueries_on_shard(
    db: &TrajectDb,
    expr: &Expr,
    active_db: &str,
    active_role: Option<&str>,
    carrier: &CrossShardCarrier,
    ctes: &HashSet<String>,
) -> std::result::Result<(), String> {
    match expr {
        Expr::ScalarSubquery(sub) | Expr::Exists(sub) => {
            check_select_sources_on_shard(db, sub, active_db, active_role, carrier, ctes)
        }
        Expr::InSubquery {
            expr: lhs,
            subquery,
        }
        | Expr::NotInSubquery {
            expr: lhs,
            subquery,
        } => {
            check_expr_subqueries_on_shard(db, lhs, active_db, active_role, carrier, ctes)?;
            check_select_sources_on_shard(db, subquery, active_db, active_role, carrier, ctes)
        }
        Expr::Function { args, .. } => {
            for a in args {
                check_expr_subqueries_on_shard(db, a, active_db, active_role, carrier, ctes)?;
            }
            Ok(())
        }
        Expr::CountDistinct(e)
        | Expr::UnaryNeg(e)
        | Expr::Not(e)
        | Expr::Cast { expr: e, .. }
        | Expr::IsNull { expr: e, .. }
        | Expr::InList { expr: e, .. }
        | Expr::NotInList { expr: e, .. } => {
            check_expr_subqueries_on_shard(db, e, active_db, active_role, carrier, ctes)
        }
        Expr::Lambda { body, .. } => {
            check_expr_subqueries_on_shard(db, body, active_db, active_role, carrier, ctes)
        }
        Expr::Binary { left, right, .. } => {
            check_expr_subqueries_on_shard(db, left, active_db, active_role, carrier, ctes)?;
            check_expr_subqueries_on_shard(db, right, active_db, active_role, carrier, ctes)
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            check_expr_subqueries_on_shard(db, expr, active_db, active_role, carrier, ctes)?;
            check_expr_subqueries_on_shard(db, low, active_db, active_role, carrier, ctes)?;
            check_expr_subqueries_on_shard(db, high, active_db, active_role, carrier, ctes)
        }
        Expr::Case {
            operand,
            branches,
            else_expr,
        } => {
            if let Some(op) = operand {
                check_expr_subqueries_on_shard(db, op, active_db, active_role, carrier, ctes)?;
            }
            for (c, t) in branches {
                check_expr_subqueries_on_shard(db, c, active_db, active_role, carrier, ctes)?;
                check_expr_subqueries_on_shard(db, t, active_db, active_role, carrier, ctes)?;
            }
            if let Some(el) = else_expr {
                check_expr_subqueries_on_shard(db, el, active_db, active_role, carrier, ctes)?;
            }
            Ok(())
        }
        Expr::Window {
            args,
            partition_by_exprs,
            order_by,
            ..
        } => {
            for a in args {
                check_expr_subqueries_on_shard(db, a, active_db, active_role, carrier, ctes)?;
            }
            for pe in partition_by_exprs {
                check_expr_subqueries_on_shard(db, pe, active_db, active_role, carrier, ctes)?;
            }
            for ob in order_by {
                if let Some(ref e) = ob.expr {
                    check_expr_subqueries_on_shard(db, e, active_db, active_role, carrier, ctes)?;
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Returns `true` when `active_role` is authorized to read `bare` (or when no RBAC role is set).
/// If the role is unknown or lacks SELECT permission on the view/table, returns `false` so the
/// normal executor permission error surfaces untouched.
fn caller_may_read_named_source(
    db: &TrajectDb,
    active_role: Option<&str>,
    bare: &str,
    db_qual: &str,
) -> bool {
    let Some(role_name) = active_role else {
        return true;
    };
    let low = bare.to_ascii_lowercase();
    let Ok(guard) = db.inner.read() else {
        return false;
    };
    let Ok(Some(role)) = guard.get_role_effective(role_name) else {
        return false;
    };
    if role.is_superuser || role.can_admin {
        return true;
    }
    let role_allows_tbl = role.allows_table(&low);
    let mut caller_tenant: Option<String> = None;
    if let Ok(policies) = guard.policies_for_role_effective(role_name) {
        for p in policies {
            if p.table_name == "*" || p.table_name.eq_ignore_ascii_case(&low) {
                caller_tenant = Some(p.filter_value);
                break;
            }
        }
    }
    let role_name_owned = role.role_name.clone();
    let stored_mv = if db_qual.eq_ignore_ascii_case("default") {
        guard.eval_lsm.get_materialized_view(&low).ok().flatten()
    } else {
        None
    };
    let has_explicit_grant = role.allowed_tables.contains(&low);
    drop(guard);

    if db_qual.eq_ignore_ascii_case("default") {
        if let Ok(Some(mv_def)) = db
            .mv_catalog()
            .get_mv(bare)
            .or_else(|_| db.mv_catalog().get_mv(&low))
        {
            return role_allows_tbl
                && mv_def
                    .check_owner_access(
                        Some(role_name_owned.as_str()),
                        false,
                        caller_tenant.as_deref(),
                    )
                    .is_ok();
        }
        if let Some(mv) = stored_mv {
            let is_owner = mv
                .owner_role
                .as_deref()
                .is_some_and(|o| o.eq_ignore_ascii_case(&role_name_owned));
            return role_allows_tbl && (is_owner || has_explicit_grant);
        }
    }
    role_allows_tbl
}

fn format_refusal_message(name: &str, shape: &SourceShape) -> String {
    match shape {
        SourceShape::Opaque {
            custom_reason: Some(reason),
        } => (*reason).to_string(),
        SourceShape::Opaque {
            custom_reason: None,
        } => format!(
            "view '{name}' computes per-shard results that cannot be combined across shards; \
             query its base table directly or run on a single shard"
        ),
        SourceShape::Partial {
            keys,
            measures,
            is_incremental_mv,
            ..
        } => {
            if *is_incremental_mv {
                let sample_k = keys.iter().next().map(String::as_str);
                let sample_m = measures.keys().next().map(String::as_str).unwrap_or("col");
                match sample_k {
                    Some(k) => format!(
                        "view '{name}' holds partial aggregate states on each shard; \
                         re-aggregate it with *Merge combinators, for example SELECT {k}, countMerge({sample_m}) FROM {name} GROUP BY {k}"
                    ),
                    None => format!(
                        "view '{name}' holds partial aggregate states on each shard; \
                         re-aggregate it with *Merge combinators, for example SELECT countMerge({sample_m}) FROM {name}"
                    ),
                }
            } else if measures.is_empty() {
                format!(
                    "view '{name}' holds duplicated rows on each shard; \
                     use DISTINCT over its keys or query a single-shard source"
                )
            } else {
                let sample_k = keys.iter().next().map(String::as_str);
                let sample_sum = measures
                    .iter()
                    .find(|(_, kind)| matches!(kind, MeasureKind::Count | MeasureKind::Sum))
                    .map(|(c, _)| c.as_str());
                match (sample_k, sample_sum) {
                    (Some(k), Some(m)) => format!(
                        "view '{name}' holds partial groups on each shard; \
                         re-aggregate it, for example SELECT {k}, SUM({m}) FROM {name} GROUP BY {k}"
                    ),
                    (None, Some(m)) => format!(
                        "view '{name}' holds partial groups on each shard; \
                         re-aggregate it, for example SELECT SUM({m}) FROM {name}"
                    ),
                    _ => format!(
                        "view '{name}' holds partial groups on each shard; \
                         query its base table directly or re-aggregate additive measures across shards"
                    ),
                }
            }
        }
        SourceShape::Rows => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::query::parser::parse_query;

    fn parse_sel(sql: &str) -> SelectStmt {
        match parse_query(sql).expect("parse sql") {
            Statement::Select(s) => s,
            other => panic!("expected Select, got {other:?}"),
        }
    }

    #[test]
    fn source_use_classifies_raw_vs_additive_reagg() {
        let model_calls_shape = SourceShape::Partial {
            keys: BTreeSet::from(["model".into()]),
            all_cols_are_keys: false,
            measures: BTreeMap::from([
                ("c".into(), MeasureKind::Count),
                ("l".into(), MeasureKind::Other),
            ]),
            is_incremental_mv: false,
        };

        for bad in [
            "SELECT * FROM model_calls",
            "SELECT count() FROM model_calls",
            "SELECT AVG(c) FROM model_calls",
            "SELECT model, SUM(l) FROM model_calls GROUP BY model",
            "SELECT model, SUM(c + 1) FROM model_calls GROUP BY model",
            "SELECT model, SUM(c) FROM model_calls WHERE c > 5 GROUP BY model",
        ] {
            let sel = parse_sel(bad);
            let uses = source_uses_for_select(&sel, None);
            let u = uses.get("model_calls").expect("model_calls use");
            assert!(
                !fits(&model_calls_shape, u),
                "expected refusal for `{bad}`, use={u:?}"
            );
        }

        for good in [
            "SELECT model, SUM(c) FROM model_calls GROUP BY model",
            "SELECT model, SUM(c * 2) FROM model_calls GROUP BY model",
            "SELECT model, SUM(COALESCE(c, 0) / 2.0) FROM model_calls GROUP BY model",
            "SELECT model, SUM(CASE WHEN model = 'm1' THEN c ELSE 0 END) FROM model_calls GROUP BY model",
            "SELECT DISTINCT model FROM model_calls",
            "SELECT COUNT(DISTINCT model) FROM model_calls",
            "SELECT model, SUM(c) FROM model_calls WHERE model = 'm1' GROUP BY model",
        ] {
            let sel = parse_sel(good);
            let uses = source_uses_for_select(&sel, None);
            let u = uses.get("model_calls").expect("model_calls use");
            assert!(
                fits(&model_calls_shape, u),
                "expected pass for `{good}`, use={u:?}"
            );
        }
    }

    #[test]
    fn join_non_idempotent_agg_marks_other_source_raw() {
        let sel = parse_sel("SELECT SUM(v.id) FROM vt v JOIN model_calls m ON v.model = m.model");
        let uses = source_uses_for_select(&sel, None);
        assert!(
            uses.get("model_calls").is_some_and(|u| u.raw),
            "uses={uses:?}"
        );
    }

    #[test]
    fn derived_plain_projection_renames_outer_use() {
        let outer = parse_sel(
            "SELECT m, SUM(n) FROM (SELECT model AS m, c AS n FROM model_calls) t GROUP BY m",
        );
        let TableRef::Subquery(ref inner) = outer.from else {
            panic!("expected subquery");
        };
        let outer_u = single_source_use_of_derived_outer(&outer, None);
        let remapped = remap_use_through_plain_select(&outer_u, inner);
        assert!(!remapped.raw);
        assert!(remapped.keys.contains("model"));
        assert!(remapped.sum_cols.contains("c"));
    }

    #[test]
    fn carrier_roundtrip_json() {
        let sel = parse_sel("SELECT model, SUM(c * 2) FROM model_calls GROUP BY model");
        let bcast = HashSet::from(["dim_a".to_string()]);
        let carrier = CrossShardCarrier::for_select(&sel, &bcast, None);
        let round = CrossShardCarrier::from_json(&carrier.to_json()).expect("roundtrip");
        assert_eq!(round, carrier);
    }
}
