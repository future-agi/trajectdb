//! Predicate-pushdown query planner leveraging Segment Zonemaps, Bloom Filters,
//! Shredded Attribute Subcolumns, BM25 Inverted Index, HNSW Vector Index, and Trajectory Index.

use crate::model::ids::TraceId;
use crate::query::ast::*;
use crate::storage::columnar_seg::{RowGroupMeta, SegmentZoneMap};

#[derive(Debug, Default, Clone)]
pub struct PushdownHints {
    pub trace_id: Option<TraceId>,
    /// Non-negated `trace_id IN (...)` literal list (`<= 128` entries) for Bloom & row-group pruning.
    pub trace_ids_in: Vec<TraceId>,
    pub user_id: Option<String>,
    pub conversation_id: Option<String>,
    pub project_id: Option<String>,
    /// All non-empty `project_id`/`org_id`/`workspace_id` equality values so multi-tenant
    /// `project_id = P AND org_id = O AND workspace_id = W` checks EVERY value instead of overwriting.
    pub project_ids: Vec<String>,
    pub model: Option<String>,
    pub tool_name: Option<String>,
    pub experiment_id: Option<String>,
    pub min_start_ns: Option<u64>,
    pub max_start_ns: Option<u64>,
    pub min_duration_ns: Option<u64>,
    pub max_duration_ns: Option<u64>,
    pub min_cost_usd: Option<f64>,
    pub max_cost_usd: Option<f64>,
    /// Literal >=3-byte substring needles extracted from `LIKE`/`ILIKE` on indexed core columns.
    pub core_trigram_needles: Vec<String>,
    /// Exact `(key, value)` equality hints on `attributes->'key' = 'val'` for `attr_val_bloom`.
    pub attr_eq_filters: Vec<(String, String)>,
    /// Literal >=3-byte substring needles extracted from `attributes->'key' LIKE/ILIKE '%q%'`.
    pub attr_trigram_needles: Vec<String>,
    /// Literal >=3-byte substring needles on unparsed payload columns (`output_text`, `input_text`, `status_message`).
    pub payload_trigram_needles: Vec<String>,
    /// Reserved for sound multi-bloom text predicates (NOT populated by `SEARCH_TEXT`, which also
    /// searches unindexed fields such as `trace_id`, `span_id`, `experiment_id`, `kind`, `status`,
    /// and numeric columns where trigram-bloom pruning would cause false negatives).
    pub any_text_trigram_needles: Vec<String>,
    /// Sound disjunctive `OR`-branch groups: each group is a flattened `OR` (up to 16 branches)
    /// where EVERY branch carries at least one segment-pruning hint; a segment may match iff at
    /// least one branch in EVERY group may match.
    pub or_groups: Vec<Vec<PushdownHints>>,
    pub fulltext_queries: Vec<String>,
    pub vector_queries: Vec<(String, usize)>,
    pub trajectory_patterns: Vec<String>,
}

impl PushdownHints {
    /// Returns `true` when this hint set carries ZERO segment-level zonemap/bloom pruning hints.
    #[inline]
    pub fn has_no_pruning_hints(&self) -> bool {
        self.trace_id.is_none()
            && self.trace_ids_in.is_empty()
            && self.user_id.is_none()
            && self.conversation_id.is_none()
            && self.project_id.is_none()
            && self.project_ids.is_empty()
            && self.model.is_none()
            && self.tool_name.is_none()
            && self.experiment_id.is_none()
            && self.min_start_ns.is_none()
            && self.max_start_ns.is_none()
            && self.min_duration_ns.is_none()
            && self.max_duration_ns.is_none()
            && self.min_cost_usd.is_none()
            && self.max_cost_usd.is_none()
            && self.core_trigram_needles.is_empty()
            && self.attr_eq_filters.is_empty()
            && self.attr_trigram_needles.is_empty()
            && self.payload_trigram_needles.is_empty()
            && self.any_text_trigram_needles.is_empty()
            && self.or_groups.is_empty()
    }
}

#[derive(Debug, Clone)]
pub struct QueryPlan {
    pub table: String,
    pub hints: PushdownHints,
    pub segments_total: usize,
    pub segments_pruned: usize,
    pub segments_scanned: usize,
    pub uses_columnar_fast_path: bool,
    pub uses_shredded_attr_subcolumns: bool,
    pub uses_bloom_filter: bool,
    pub uses_zonemap: bool,
    pub uses_bm25_index: bool,
    pub uses_hnsw_index: bool,
    pub uses_trajectory_matcher: bool,
    pub uses_eval_lsm_overlay: bool,
}

impl QueryPlan {
    pub fn render_explain(&self) -> String {
        let mut lines = vec![
            format!("QueryPlan(table={})", self.table),
            format!(
                "  Segments: total={}, pruned_by_zonemap_or_bloom={}, scanned={}",
                self.segments_total, self.segments_pruned, self.segments_scanned
            ),
            format!(
                "  FastPath: columnar_projection={}, shredded_attr_subcolumns={}",
                self.uses_columnar_fast_path, self.uses_shredded_attr_subcolumns
            ),
            format!(
                "  Pushdown: bloom={}, zonemap={}, bm25={}, hnsw={}, trajectory={}, eval_lsm_overlay={}",
                self.uses_bloom_filter,
                self.uses_zonemap,
                self.uses_bm25_index,
                self.uses_hnsw_index,
                self.uses_trajectory_matcher,
                self.uses_eval_lsm_overlay
            ),
        ];
        if let Some(tid) = self.hints.trace_id {
            lines.push(format!("  Filter.trace_id = {}", tid.to_hex()));
        }
        if let Some(u) = &self.hints.user_id {
            lines.push(format!("  Filter.user_id = '{u}'"));
        }
        if let Some(m) = &self.hints.model {
            lines.push(format!("  Filter.model = '{m}'"));
        }
        if let Some(t) = &self.hints.tool_name {
            lines.push(format!("  Filter.tool_name = '{t}'"));
        }
        if let Some(e) = &self.hints.experiment_id {
            lines.push(format!("  Filter.experiment_id = '{e}'"));
        }
        for q in &self.hints.fulltext_queries {
            lines.push(format!("  IndexScan.BM25('{q}')"));
        }
        for (q, k) in &self.hints.vector_queries {
            lines.push(format!("  IndexScan.HNSW('{q}', top_k={k})"));
        }
        for pat in &self.hints.trajectory_patterns {
            lines.push(format!("  StructuralScan.Trajectory('{pat}')"));
        }
        lines.join("\n")
    }
}

/// Extract sound literal >=3-byte substring pieces from a SQL `LIKE`/`ILIKE` pattern
/// (splits on `%` and `_` wildcards; matches `sql_like` where `\` is an ordinary literal character).
fn extract_like_literal_needles(pattern: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for c in pattern.chars() {
        match c {
            '%' | '_' => {
                if cur.len() >= 3 {
                    out.push(std::mem::take(&mut cur));
                } else {
                    cur.clear();
                }
            }
            other => cur.push(other),
        }
    }
    if cur.len() >= 3 {
        out.push(cur);
    }
    out
}

/// Unwrap sound case-folding / empty-fallback string wrappers for trigram/bloom pushdown.
/// Only unwraps `COALESCE(x, '')` / `IFNULL(x, '')` when the fallback is `""` (which can never
/// match any >=3-byte literal needle), preserving 100% zero false negatives.
fn unwrap_trigram_target(expr: &Expr) -> &Expr {
    match expr {
        Expr::Function { name, args } if args.len() == 1 => match name.as_str() {
            "LOWER" | "LOWERUTF8" | "UPPER" | "UPPERUTF8" | "TOSTRING" => {
                unwrap_trigram_target(&args[0])
            }
            _ => expr,
        },
        Expr::Function { name, args }
            if args.len() == 2
                && matches!(name.as_str(), "COALESCE" | "IFNULL")
                && matches!(&args[1], Expr::Literal(Literal::Str(s)) if s.is_empty()) =>
        {
            unwrap_trigram_target(&args[0])
        }
        _ => expr,
    }
}

/// Push a sound >=3-byte ASCII trigram needle for a column or `attributes->'key'` target.
/// Returns `true` if the target is covered by segment trigram blooms (core / attr / payload).
fn push_target_trigram_needle(target: &Expr, needle: &str, hints: &mut PushdownHints) -> bool {
    if needle.len() < 3 {
        return false;
    }
    match unwrap_trigram_target(target) {
        Expr::Column(c) => {
            let cl = c.rsplit('.').next().unwrap_or(c).to_ascii_lowercase();
            if matches!(
                cl.as_str(),
                "user_id"
                    | "end_user_id"
                    | "name"
                    | "model"
                    | "provider"
                    | "agent_name"
                    | "tool_name"
                    | "conversation_id"
                    | "session_id"
                    | "trace_session_id"
            ) {
                hints.core_trigram_needles.push(needle.to_string());
                true
            } else if matches!(
                cl.as_str(),
                "status_message" | "tool_args" | "tool_result"
            ) {
                hints.payload_trigram_needles.push(needle.to_string());
                true
            } else if matches!(
                cl.as_str(),
                "output_text" | "output" | "input_text" | "input" | "input_messages"
            ) {
                // `input`/`output` may live either in `Span` payload columns OR in `attributes["input"/"output"]`.
                // Split on `\n` so multi-message `input_text()` joins never cause false negatives.
                let mut pushed = false;
                for piece in needle.split('\n') {
                    if piece.len() >= 3 {
                        hints.any_text_trigram_needles.push(piece.to_string());
                        pushed = true;
                    }
                }
                pushed
            } else {
                false
            }
        }
        Expr::JsonExtract { column, path }
            if column
                .rsplit('.')
                .next()
                .unwrap_or(column)
                .eq_ignore_ascii_case("attributes")
                && !path.contains('[') =>
        {
            hints.attr_trigram_needles.push(needle.to_string());
            true
        }
        _ => false,
    }
}

/// Extract a sound `(haystack_expr, needle_str)` from ClickHouse `positionCaseInsensitive(col, 'x') > 0`
/// (and `>= 1`, `!= 0`, or flipped `0 < pos(...)`), plus `CONTAINS` / `LIKE` / `ILIKE` on a single branch.
fn extract_single_text_branch_needles(expr: &Expr) -> Option<Vec<(String, bool)>> {
    // Returns Vec<(lowercase_needle, is_bloom_covered)> if this branch guarantees every match
    // contains all returned needles in core/attr/payload trigram blooms.
    let mut tmp = PushdownHints::default();
    match expr {
        Expr::Binary {
            left,
            op: BinOp::Or,
            right,
        } => {
            let l = extract_single_text_branch_needles(left)?;
            let r = extract_single_text_branch_needles(right)?;
            let shared: Vec<(String, bool)> = l
                .into_iter()
                .filter(|(ln, _)| r.iter().any(|(rn, _)| rn == ln))
                .collect();
            if shared.is_empty() {
                None
            } else {
                Some(shared)
            }
        }
        _ => {
            extract_pushdown_hints(expr, &mut tmp);
            let mut all: Vec<String> = Vec::new();
            all.extend(tmp.core_trigram_needles);
            all.extend(tmp.attr_trigram_needles);
            all.extend(tmp.payload_trigram_needles);
            all.extend(tmp.any_text_trigram_needles);
            if all.is_empty() {
                None
            } else {
                Some(
                    all.into_iter()
                        .map(|n| (n.to_ascii_lowercase(), true))
                        .collect(),
                )
            }
        }
    }
}

/// Extract `(haystack, needle)` from `positionCaseInsensitive(h, 'n') > 0`, `>= 1`, `!= 0`,
/// `0 < positionCaseInsensitive(h, 'n')`, `1 <= ...`, `0 != ...`.
fn extract_position_positive<'a>(left: &'a Expr, op: BinOp, right: &'a Expr) -> Option<(&'a Expr, &'a str)> {
    let check_fn = |f: &'a Expr| -> Option<(&'a Expr, &'a str)> {
        if let Expr::Function { name, args } = f
            && matches!(
                name.as_str(),
                "POSITIONCASEINSENSITIVE"
                    | "POSITIONCASEINSENSITIVEUTF8"
                    | "POSITIONUTF8"
                    | "POSITION"
            )
            && args.len() == 2
            && let Expr::Literal(Literal::Str(needle)) = &args[1]
            && needle.len() >= 3
        {
            Some((&args[0], needle.as_str()))
        } else {
            None
        }
    };
    match (op, left, right) {
        (BinOp::Gt | BinOp::Neq, f, Expr::Literal(Literal::Int(0)))
        | (BinOp::Ge, f, Expr::Literal(Literal::Int(1)))
        | (BinOp::Lt | BinOp::Neq, Expr::Literal(Literal::Int(0)), f)
        | (BinOp::Le, Expr::Literal(Literal::Int(1)), f) => check_fn(f),
        _ => None,
    }
}

#[inline]
fn push_project_id(hints: &mut PushdownHints, s: &str) {
    if s.is_empty() {
        return;
    }
    if hints.project_id.is_none() {
        hints.project_id = Some(s.to_string());
    }
    if !hints.project_ids.iter().any(|p| p == s) {
        hints.project_ids.push(s.to_string());
    }
}

fn flatten_or_branches<'a>(expr: &'a Expr, out: &mut Vec<&'a Expr>, max_branches: usize) -> bool {
    match expr {
        Expr::Binary {
            left,
            op: BinOp::Or,
            right,
        } => {
            flatten_or_branches(left, out, max_branches)
                && flatten_or_branches(right, out, max_branches)
        }
        other => {
            if out.len() >= max_branches {
                return false;
            }
            out.push(other);
            true
        }
    }
}

fn is_trace_id_expr(expr: &Expr) -> bool {
    match expr {
        Expr::Column(c) => c
            .rsplit('.')
            .next()
            .unwrap_or(c)
            .eq_ignore_ascii_case("trace_id"),
        Expr::Cast { expr: inner, .. } => is_trace_id_expr(inner),
        Expr::Function { name, args }
            if args.len() == 1 && matches!(name.as_str(), "TOUUID" | "TOSTRING") =>
        {
            is_trace_id_expr(&args[0])
        }
        _ => false,
    }
}

pub fn extract_pushdown_hints(expr: &Expr, hints: &mut PushdownHints) {
    extract_pushdown_hints_depth(expr, hints, 0);
}

fn extract_pushdown_hints_depth(expr: &Expr, hints: &mut PushdownHints, or_depth: usize) {
    match expr {
        Expr::Binary {
            left,
            op: BinOp::And,
            right,
        } => {
            extract_pushdown_hints_depth(left, hints, or_depth);
            extract_pushdown_hints_depth(right, hints, or_depth);
        }
        Expr::Binary {
            left,
            op: BinOp::Or,
            right,
        } => {
            // Sound OR-chain segment bloom pushdown when every branch requires the same >=3-byte
            // trigram needle on bloom-indexed columns (e.g. `positionCaseInsensitive(input, 'x') > 0
            // OR positionCaseInsensitive(output, 'x') > 0 OR positionCaseInsensitive(name, 'x') > 0`).
            if let (Some(l), Some(r)) = (
                extract_single_text_branch_needles(left),
                extract_single_text_branch_needles(right),
            ) {
                for (ln, _) in l {
                    if r.iter().any(|(rn, _)| rn == &ln)
                        && !hints.any_text_trigram_needles.contains(&ln)
                    {
                        hints.any_text_trigram_needles.push(ln);
                    }
                }
            }
            // Sound disjunctive OR-branch pruning (up to 16 branches, depth <= 4):
            // if EVERY flattened OR branch has at least one prunable zonemap/bloom hint, record the
            // group so segments where NO branch can match are pruned with 0% false negatives!
            if or_depth < 4 && hints.or_groups.len() < 16 {
                let mut branches = Vec::new();
                if flatten_or_branches(expr, &mut branches, 16) && branches.len() >= 2 {
                    let mut branch_hints = Vec::with_capacity(branches.len());
                    let mut all_prunable = true;
                    for b in branches {
                        let mut bh = PushdownHints::default();
                        extract_pushdown_hints_depth(b, &mut bh, or_depth + 1);
                        if bh.has_no_pruning_hints() {
                            all_prunable = false;
                            break;
                        }
                        branch_hints.push(bh);
                    }
                    if all_prunable {
                        hints.or_groups.push(branch_hints);
                    }
                }
            }
        }
        Expr::Binary { left, op, right } => {
            if let Some((haystack, needle)) = extract_position_positive(left, *op, right) {
                push_target_trigram_needle(haystack, needle, hints);
                return;
            }
            if matches!(op, BinOp::Like | BinOp::ILike)
                && let Expr::Literal(Literal::Str(pat)) = right.as_ref()
            {
                let unwrapped = unwrap_trigram_target(left);
                if !matches!(unwrapped, Expr::Column(_) | Expr::JsonExtract { .. }) {
                    // Nothing to push for arbitrary expressions.
                } else if !std::ptr::eq(unwrapped, left.as_ref()) {
                    for needle in extract_like_literal_needles(pat) {
                        push_target_trigram_needle(unwrapped, &needle, hints);
                    }
                    return;
                }
            }
            if let (Expr::Column(col), Some(lit)) = (left.as_ref(), extract_hint_lit(right)) {
                apply_col_hint(col, *op, lit, hints);
            } else if let (Expr::JsonExtract { column, path }, Some(lit)) =
                (left.as_ref(), extract_hint_lit(right))
                && matches!(
                    column.to_ascii_lowercase().as_str(),
                    "attributes" | "attrs_string" | "attrs_number" | "attrs_bool"
                )
            {
                let clean = path.trim().trim_start_matches("$.").to_string();
                let is_array_path = clean.contains('[');
                match (op, lit) {
                    (BinOp::Eq, Literal::Str(s)) if !s.is_empty() => {
                        if matches!(clean.as_str(), "project_id" | "org_id" | "workspace_id") {
                            push_project_id(hints, s);
                        }
                        let trimmed = s.trim_start();
                        let is_json_composite =
                            trimmed.starts_with('{') || trimmed.starts_with('[');
                        if !is_array_path && !is_json_composite {
                            hints.attr_eq_filters.push((clean, s.clone()));
                        }
                    }
                    (BinOp::Eq, Literal::Int(i)) if !is_array_path => {
                        hints.attr_eq_filters.push((clean, i.to_string()));
                    }
                    (BinOp::Eq, Literal::Bool(b)) if !is_array_path => {
                        hints.attr_eq_filters.push((
                            clean,
                            if *b { "true".into() } else { "false".into() },
                        ));
                    }
                    (BinOp::Like | BinOp::ILike, Literal::Str(pat)) if !is_array_path => {
                        hints
                            .attr_trigram_needles
                            .extend(extract_like_literal_needles(pat));
                    }
                    (BinOp::Regex | BinOp::IRegex, Literal::Str(pat)) if !is_array_path => {
                        hints
                            .attr_trigram_needles
                            .extend(crate::query::regex::extract_regex_literal_needles(pat));
                    }
                    _ => {}
                }
            } else if let (Some(lit), Expr::Column(col)) = (extract_hint_lit(left), right.as_ref())
            {
                let flipped = match op {
                    BinOp::Lt => BinOp::Gt,
                    BinOp::Le => BinOp::Ge,
                    BinOp::Gt => BinOp::Lt,
                    BinOp::Ge => BinOp::Le,
                    other => *other,
                };
                apply_col_hint(col, flipped, lit, hints);
            }
        }
        Expr::InList { expr: target, list } => {
            if is_trace_id_expr(target) && !list.is_empty() && list.len() <= 128 {
                let mut parsed: Vec<TraceId> = Vec::with_capacity(list.len());
                let mut all_valid = true;
                for lit in list {
                    match lit {
                        Literal::Null => {}
                        Literal::Str(s) if !s.is_empty() => {
                            if let Ok(tid) = TraceId::parse_flexible(s) {
                                if !parsed.contains(&tid) {
                                    parsed.push(tid);
                                }
                            } else {
                                all_valid = false;
                                break;
                            }
                        }
                        _ => {
                            all_valid = false;
                            break;
                        }
                    }
                }
                if all_valid && !parsed.is_empty() {
                    if hints.trace_ids_in.is_empty() {
                        hints.trace_ids_in = parsed;
                    } else {
                        let inter: Vec<TraceId> = hints
                            .trace_ids_in
                            .iter()
                            .copied()
                            .filter(|t| parsed.contains(t))
                            .collect();
                        if !inter.is_empty() {
                            hints.trace_ids_in = inter;
                        } else if parsed.len() < hints.trace_ids_in.len() {
                            hints.trace_ids_in = parsed;
                        }
                    }
                }
            }
        }
        Expr::Function { name, args } => {
            match name.as_str() {
                "CONTAINS" | "STARTS_WITH" | "STARTSWITH" | "ENDS_WITH" | "ENDSWITH"
                | "POSITIONCASEINSENSITIVE" | "POSITIONCASEINSENSITIVEUTF8" | "POSITIONUTF8"
                    if args.len() == 2 =>
                {
                    if let Expr::Literal(Literal::Str(needle)) = &args[1]
                        && needle.len() >= 3
                    {
                        push_target_trigram_needle(&args[0], needle, hints);
                    }
                }
                "REGEXP_LIKE" if args.len() >= 2 => {
                    if let Expr::Literal(Literal::Str(pat)) = &args[1] {
                        for needle in crate::query::regex::extract_regex_literal_needles(pat) {
                            push_target_trigram_needle(&args[0], &needle, hints);
                        }
                    }
                }
                "ANY_ATTR_CONTAINS" | "SEARCH_ALL_ATTRS" if args.len() == 1 => {
                    if let Expr::Literal(Literal::Str(needle)) = &args[0]
                        && needle.len() >= 3
                    {
                        hints.attr_trigram_needles.push(needle.clone());
                    }
                }
                // Intentionally do NOT push `SEARCH_TEXT(...)` into `any_text_trigram_needles`:
                // `SEARCH_TEXT` scans unindexed columns (`trace_id`, `span_id`, `experiment_id`,
                // `generation_id`, `dataset_item_id`, `kind`, `status`, numeric columns), so
                // pruning via core/attr/payload trigram blooms causes false negatives!
                "SEARCH_TEXT" => {}
                _ => {}
            }
        }
        Expr::Between {
            expr,
            low,
            high,
            negated: false,
        } => {
            if let Expr::Column(col) = expr.as_ref() {
                if let Some(l) = extract_hint_lit(low) {
                    apply_col_hint(col, BinOp::Ge, l, hints);
                }
                if let Some(h) = extract_hint_lit(high) {
                    apply_col_hint(col, BinOp::Le, h, hints);
                }
            }
        }
        Expr::Matches(q) => hints.fulltext_queries.push(q.clone()),
        Expr::SimilarTo { text, top_k } => hints.vector_queries.push((text.clone(), *top_k)),
        Expr::Trajectory(pat) => hints.trajectory_patterns.push(pat.clone()),
        _ => {}
    }
}

/// Unwrap literal wrappers (`parseDateTime64BestEffort('...')`, `toDateTime64('...', 6)`,
/// `toDateTime('...')`, `toUUID('...')`, `CAST('...' AS ...)`) for zonemap/bloom pushdown hints.
fn extract_hint_lit(expr: &Expr) -> Option<&Literal> {
    match expr {
        Expr::Literal(l) => Some(l),
        Expr::Cast { expr: inner, .. } => extract_hint_lit(inner),
        Expr::Function { name, args }
            if matches!(
                name.as_str(),
                "PARSEDATETIME64BESTEFFORT"
                    | "PARSEDATETIMEBESTEFFORT"
                    | "TODATETIME64"
                    | "TODATETIME"
                    | "TOUUID"
                    | "TOSTRING"
            ) =>
        {
            args.first().and_then(extract_hint_lit)
        }
        _ => None,
    }
}

fn lit_to_timestamp_ns(lit: &Literal) -> Option<u64> {
    match lit {
        Literal::Int(v) if *v >= 0 => Some(*v as u64),
        Literal::Str(s) => crate::model::span::parse_timestamp_str_to_ns(s),
        _ => None,
    }
}

fn apply_col_hint(col: &str, op: BinOp, lit: &Literal, hints: &mut PushdownHints) {
    let bare = col.rsplit('.').next().unwrap_or(col);
    match (bare.to_ascii_lowercase().as_str(), op, lit) {
        ("trace_id", BinOp::Eq, Literal::Str(s)) if !s.is_empty() => {
            if let Ok(tid) = TraceId::parse_flexible(s) {
                hints.trace_id = Some(tid);
            }
        }
        // Only push down non-empty strings since empty strings are omitted from zonemap/bloom sets
        ("user_id" | "end_user_id", BinOp::Eq, Literal::Str(s)) if !s.is_empty() => {
            hints.user_id = Some(s.clone())
        }
        ("conversation_id" | "session_id" | "trace_session_id", BinOp::Eq, Literal::Str(s))
            if !s.is_empty() =>
        {
            hints.conversation_id = Some(s.clone())
        }
        ("project_id" | "org_id" | "workspace_id", BinOp::Eq, Literal::Str(s)) if !s.is_empty() => {
            push_project_id(hints, s)
        }
        ("model", BinOp::Eq, Literal::Str(s)) if !s.is_empty() => hints.model = Some(s.clone()),
        ("tool_name", BinOp::Eq, Literal::Str(s)) if !s.is_empty() => {
            hints.tool_name = Some(s.clone())
        }
        ("experiment_id", BinOp::Eq, Literal::Str(s)) if !s.is_empty() => {
            hints.experiment_id = Some(s.clone())
        }
        ("start_ns" | "start_time", BinOp::Ge, l) => {
            if let Some(ns) = lit_to_timestamp_ns(l) {
                hints.min_start_ns = Some(ns.max(hints.min_start_ns.unwrap_or(0)));
            }
        }
        ("start_ns" | "start_time", BinOp::Gt, l) => {
            if let Some(ns) = lit_to_timestamp_ns(l) {
                let lb = ns.saturating_add(1);
                hints.min_start_ns = Some(lb.max(hints.min_start_ns.unwrap_or(0)));
            }
        }
        ("start_ns" | "start_time", BinOp::Le, l) => {
            if let Some(ns) = lit_to_timestamp_ns(l) {
                hints.max_start_ns = Some(ns.min(hints.max_start_ns.unwrap_or(u64::MAX)));
            }
        }
        ("start_ns" | "start_time", BinOp::Lt, l) => {
            if let Some(ns) = lit_to_timestamp_ns(l) {
                let ub = ns.saturating_sub(1);
                hints.max_start_ns = Some(ub.min(hints.max_start_ns.unwrap_or(u64::MAX)));
            }
        }
        ("start_ns" | "start_time", BinOp::Eq, l) => {
            if let Some(ns) = lit_to_timestamp_ns(l) {
                hints.min_start_ns = Some(ns.max(hints.min_start_ns.unwrap_or(0)));
                hints.max_start_ns = Some(ns.min(hints.max_start_ns.unwrap_or(u64::MAX)));
            }
        }
        ("duration_ns", BinOp::Ge | BinOp::Gt, Literal::Int(v)) if *v >= 0 => {
            hints.min_duration_ns = Some((*v as u64).max(hints.min_duration_ns.unwrap_or(0)));
        }
        ("duration_ns", BinOp::Le | BinOp::Lt, Literal::Int(v)) if *v >= 0 => {
            hints.max_duration_ns = Some((*v as u64).min(hints.max_duration_ns.unwrap_or(u64::MAX)));
        }
        ("duration_ms" | "latency_ms", BinOp::Ge | BinOp::Gt, Literal::Int(v)) if *v >= 0 => {
            let ns = (*v as u64).saturating_mul(1_000_000);
            hints.min_duration_ns = Some(ns.max(hints.min_duration_ns.unwrap_or(0)));
        }
        ("duration_ms" | "latency_ms", BinOp::Ge | BinOp::Gt, Literal::Float(v))
            if *v >= 0.0 && v.is_finite() =>
        {
            let ns = (*v * 1_000_000.0) as u64;
            hints.min_duration_ns = Some(ns.max(hints.min_duration_ns.unwrap_or(0)));
        }
        ("duration_ms" | "latency_ms", BinOp::Le | BinOp::Lt, Literal::Int(v)) if *v >= 0 => {
            let ns = (*v as u64).saturating_mul(1_000_000);
            hints.max_duration_ns = Some(ns.min(hints.max_duration_ns.unwrap_or(u64::MAX)));
        }
        ("duration_ms" | "latency_ms", BinOp::Le | BinOp::Lt, Literal::Float(v))
            if *v >= 0.0 && v.is_finite() =>
        {
            let ns = (*v * 1_000_000.0).ceil() as u64;
            hints.max_duration_ns = Some(ns.min(hints.max_duration_ns.unwrap_or(u64::MAX)));
        }
        ("cost_usd" | "cost", BinOp::Ge | BinOp::Gt, Literal::Float(v)) if v.is_finite() => {
            hints.min_cost_usd = Some(hints.min_cost_usd.map_or(*v, |cur| cur.max(*v)));
        }
        ("cost_usd" | "cost", BinOp::Ge | BinOp::Gt, Literal::Int(v)) => {
            let vf = *v as f64;
            hints.min_cost_usd = Some(hints.min_cost_usd.map_or(vf, |cur| cur.max(vf)));
        }
        ("cost_usd" | "cost", BinOp::Le | BinOp::Lt, Literal::Float(v)) if v.is_finite() => {
            hints.max_cost_usd = Some(hints.max_cost_usd.map_or(*v, |cur| cur.min(*v)));
        }
        ("cost_usd" | "cost", BinOp::Le | BinOp::Lt, Literal::Int(v)) => {
            let vf = *v as f64;
            hints.max_cost_usd = Some(hints.max_cost_usd.map_or(vf, |cur| cur.min(vf)));
        }
        (
            "user_id" | "end_user_id" | "name" | "model" | "provider" | "agent_name" | "tool_name"
            | "conversation_id" | "session_id" | "trace_session_id",
            BinOp::Like | BinOp::ILike,
            Literal::Str(pat),
        ) => {
            hints
                .core_trigram_needles
                .extend(extract_like_literal_needles(pat));
        }
        (
            "user_id" | "end_user_id" | "name" | "model" | "provider" | "agent_name" | "tool_name"
            | "conversation_id" | "session_id" | "trace_session_id",
            BinOp::Regex | BinOp::IRegex,
            Literal::Str(pat),
        ) => {
            hints
                .core_trigram_needles
                .extend(crate::query::regex::extract_regex_literal_needles(pat));
        }
        (
            "status_message" | "tool_args" | "tool_result",
            BinOp::Like | BinOp::ILike,
            Literal::Str(pat),
        ) => {
            hints
                .payload_trigram_needles
                .extend(extract_like_literal_needles(pat));
        }
        (
            "status_message" | "tool_args" | "tool_result",
            BinOp::Regex | BinOp::IRegex,
            Literal::Str(pat),
        ) => {
            hints
                .payload_trigram_needles
                .extend(crate::query::regex::extract_regex_literal_needles(pat));
        }
        (
            "output_text" | "output" | "input_text" | "input" | "input_messages",
            BinOp::Like | BinOp::ILike,
            Literal::Str(pat),
        ) => {
            for needle in extract_like_literal_needles(pat) {
                for piece in needle.split('\n') {
                    if piece.len() >= 3 {
                        hints.any_text_trigram_needles.push(piece.to_string());
                    }
                }
            }
        }
        (
            "output_text" | "output" | "input_text" | "input" | "input_messages",
            BinOp::Regex | BinOp::IRegex,
            Literal::Str(pat),
        ) => {
            for needle in crate::query::regex::extract_regex_literal_needles(pat) {
                for piece in needle.split('\n') {
                    if piece.len() >= 3 {
                        hints.any_text_trigram_needles.push(piece.to_string());
                    }
                }
            }
        }
        _ => {}
    }
}

/// Sound segment pruning:
/// For span-level scans, all span-level zonemap/Bloom hints apply.
/// For trace/conversation/user aggregations, `trace_id`/`user_id`/`conversation_id`/`project_id`
/// always prune segments soundly!
pub fn segment_may_match(zm: &SegmentZoneMap, hints: &PushdownHints, is_span_table: bool) -> bool {
    if let Some(tid) = &hints.trace_id
        && !zm.may_match_trace(tid) {
            return false;
        }
    if !hints.trace_ids_in.is_empty()
        && !hints.trace_ids_in.iter().any(|t| zm.may_match_trace(t))
    {
        return false;
    }
    if let Some(u) = &hints.user_id
        && !zm.may_match_user(u) {
            return false;
        }
    if let Some(c) = &hints.conversation_id
        && !zm.may_match_conversation(c) {
            return false;
        }
    if let Some(p) = &hints.project_id
        && !zm.may_match_project(p)
    {
        return false;
    }
    for p in &hints.project_ids {
        if !zm.may_match_project(p) {
            return false;
        }
    }
    if is_span_table {
        if let Some(m) = &hints.model
            && !zm.may_match_model(m) {
                return false;
            }
        if let Some(t) = &hints.tool_name
            && !zm.may_match_tool(t) {
                return false;
            }
        if let Some(e) = &hints.experiment_id
            && !zm.may_match_experiment(e) {
                return false;
            }
        if !zm.may_match_time_range(hints.min_start_ns, hints.max_start_ns) {
            return false;
        }
        if let Some(lo) = hints.min_duration_ns
            && zm.max_duration_ns < lo
        {
            return false;
        }
        if let Some(hi) = hints.max_duration_ns
            && zm.min_duration_ns > hi
        {
            return false;
        }
        if let Some(lo) = hints.min_cost_usd
            && zm.max_cost_usd < lo
        {
            return false;
        }
        if let Some(hi) = hints.max_cost_usd
            && zm.min_cost_usd > hi
        {
            return false;
        }
        for needle in &hints.core_trigram_needles {
            if !zm.may_match_core_trigrams(needle) {
                return false;
            }
        }
        for (ak, av) in &hints.attr_eq_filters {
            if !zm.may_match_attr_value(ak, av) {
                return false;
            }
        }
        for needle in &hints.attr_trigram_needles {
            if !zm.may_match_attr_trigrams(needle) {
                return false;
            }
        }
        for needle in &hints.payload_trigram_needles {
            if !zm.may_match_payload_trigrams(needle) {
                return false;
            }
        }
        for needle in &hints.any_text_trigram_needles {
            if !zm.may_match_core_trigrams(needle)
                && !zm.may_match_attr_trigrams(needle)
                && !zm.may_match_payload_trigrams(needle)
            {
                return false;
            }
        }
    }
    for group in &hints.or_groups {
        if !group
            .iter()
            .any(|bh| segment_may_match(zm, bh, is_span_table))
        {
            return false;
        }
    }
    true
}

/// Fine-grained per-row-group pruning using `RowGroupMeta` min/max statistics
/// (`trace_id`, `start_ns`, `duration_ns`, `cost_usd`) — skips irrelevant row groups BEFORE range-GET!
pub fn row_group_may_match(
    rg: &RowGroupMeta,
    hints: &PushdownHints,
    is_span_table: bool,
) -> bool {
    if let Some(tid) = &hints.trace_id
        && (*tid < rg.min_trace_id || *tid > rg.max_trace_id)
    {
        return false;
    }
    if !hints.trace_ids_in.is_empty()
        && !hints
            .trace_ids_in
            .iter()
            .any(|t| *t >= rg.min_trace_id && *t <= rg.max_trace_id)
    {
        return false;
    }
    if is_span_table {
        if !rg.overlaps_time_range(hints.min_start_ns, hints.max_start_ns) {
            return false;
        }
        if let Some(lo) = hints.min_duration_ns
            && rg.max_duration_ns < lo
        {
            return false;
        }
        if let Some(hi) = hints.max_duration_ns
            && rg.min_duration_ns > hi
        {
            return false;
        }
        if let Some(lo) = hints.min_cost_usd
            && rg.max_cost_usd < lo
        {
            return false;
        }
        if let Some(hi) = hints.max_cost_usd
            && rg.min_cost_usd > hi
        {
            return false;
        }
    }
    for group in &hints.or_groups {
        if !group
            .iter()
            .any(|bh| row_group_may_match(rg, bh, is_span_table))
        {
            return false;
        }
    }
    true
}

/// Fold constant literal sub-expressions and boolean identities BEFORE planner & executor fast-path
/// checks (e.g. `1000074 = 1000074` -> `true`, `x AND true` -> `x`, `x AND false` -> `false`,
/// `x OR true` -> `true`, `x OR false` -> `x`, `NOT true` -> `false`, `NULL IS NULL` -> `true`).
///
/// Preserves strict SQL 3-valued logic for `NULL` comparisons and leaves division/modulo by zero
/// unfolded so normal evaluation semantics remain 100% intact.
pub fn fold_constant_expr(expr: Expr) -> Expr {
    match expr {
        Expr::Binary { left, op, right } => {
            let l = fold_constant_expr(*left);
            let r = fold_constant_expr(*right);

            // Boolean algebra identities (exact under SQL 3VL: `NULL AND false = false`,
            // `NULL OR true = true`, `x AND true = x`, `x OR false = x`).
            if op == BinOp::And {
                if matches!(l, Expr::Literal(Literal::Bool(false)))
                    || matches!(r, Expr::Literal(Literal::Bool(false)))
                {
                    return Expr::Literal(Literal::Bool(false));
                }
                if matches!(l, Expr::Literal(Literal::Bool(true))) {
                    return r;
                }
                if matches!(r, Expr::Literal(Literal::Bool(true))) {
                    return l;
                }
            } else if op == BinOp::Or {
                if matches!(l, Expr::Literal(Literal::Bool(true)))
                    || matches!(r, Expr::Literal(Literal::Bool(true)))
                {
                    return Expr::Literal(Literal::Bool(true));
                }
                if matches!(l, Expr::Literal(Literal::Bool(false))) {
                    return r;
                }
                if matches!(r, Expr::Literal(Literal::Bool(false))) {
                    return l;
                }
            }

            if let (Expr::Literal(lv), Expr::Literal(rv)) = (&l, &r)
                && let Some(folded) = fold_literal_binary(lv, op, rv)
            {
                return Expr::Literal(folded);
            }

            Expr::Binary {
                left: Box::new(l),
                op,
                right: Box::new(r),
            }
        }
        Expr::Not(inner) => {
            let f = fold_constant_expr(*inner);
            match f {
                Expr::Literal(Literal::Bool(b)) => Expr::Literal(Literal::Bool(!b)),
                Expr::Literal(Literal::Null) => Expr::Literal(Literal::Null),
                other => Expr::Not(Box::new(other)),
            }
        }
        Expr::UnaryNeg(inner) => {
            let f = fold_constant_expr(*inner);
            match f {
                Expr::Literal(Literal::Int(i)) => {
                    if let Some(neg) = i.checked_neg() {
                        Expr::Literal(Literal::Int(neg))
                    } else {
                        Expr::UnaryNeg(Box::new(Expr::Literal(Literal::Int(i))))
                    }
                }
                Expr::Literal(Literal::Float(v)) => Expr::Literal(Literal::Float(-v)),
                other => Expr::UnaryNeg(Box::new(other)),
            }
        }
        Expr::IsNull { expr: inner, negated } => {
            let f = fold_constant_expr(*inner);
            match f {
                Expr::Literal(Literal::Null) => Expr::Literal(Literal::Bool(!negated)),
                Expr::Literal(_) => Expr::Literal(Literal::Bool(negated)),
                other => Expr::IsNull {
                    expr: Box::new(other),
                    negated,
                },
            }
        }
        Expr::Between {
            expr: inner,
            low,
            high,
            negated,
        } => {
            let f = fold_constant_expr(*inner);
            let fl = fold_constant_expr(*low);
            let fh = fold_constant_expr(*high);
            if let (Expr::Literal(v), Expr::Literal(lo), Expr::Literal(hi)) = (&f, &fl, &fh)
                && let (Some(Literal::Bool(ge)), Some(Literal::Bool(le))) = (
                    fold_literal_binary(v, BinOp::Ge, lo),
                    fold_literal_binary(v, BinOp::Le, hi),
                )
            {
                let in_range = ge && le;
                return Expr::Literal(Literal::Bool(if negated { !in_range } else { in_range }));
            }
            Expr::Between {
                expr: Box::new(f),
                low: Box::new(fl),
                high: Box::new(fh),
                negated,
            }
        }
        Expr::Case {
            branches,
            else_expr,
        } => {
            let mut folded_branches = Vec::with_capacity(branches.len());
            let mut short_else: Option<Expr> = None;
            for (cond, val) in branches {
                let fc = fold_constant_expr(cond);
                let fv = fold_constant_expr(val);
                if matches!(fc, Expr::Literal(Literal::Bool(false))) {
                    continue;
                }
                if matches!(fc, Expr::Literal(Literal::Bool(true))) {
                    if folded_branches.is_empty() {
                        return fv;
                    }
                    short_else = Some(fv);
                    break;
                }
                folded_branches.push((fc, fv));
            }
            let folded_else = match short_else {
                Some(e) => Some(Box::new(e)),
                None => else_expr.map(|e| Box::new(fold_constant_expr(*e))),
            };
            if folded_branches.is_empty() {
                return folded_else
                    .map(|b| *b)
                    .unwrap_or(Expr::Literal(Literal::Null));
            }
            Expr::Case {
                branches: folded_branches,
                else_expr: folded_else,
            }
        }
        Expr::Function { name, args } => Expr::Function {
            name,
            args: args.into_iter().map(fold_constant_expr).collect(),
        },
        Expr::Cast { expr: inner, target_type } => Expr::Cast {
            expr: Box::new(fold_constant_expr(*inner)),
            target_type,
        },
        Expr::CountDistinct(inner) => Expr::CountDistinct(Box::new(fold_constant_expr(*inner))),
        Expr::InList { expr: inner, list } => Expr::InList {
            expr: Box::new(fold_constant_expr(*inner)),
            list,
        },
        Expr::NotInList { expr: inner, list } => Expr::NotInList {
            expr: Box::new(fold_constant_expr(*inner)),
            list,
        },
        Expr::InSubquery { expr: inner, subquery } => Expr::InSubquery {
            expr: Box::new(fold_constant_expr(*inner)),
            subquery,
        },
        Expr::NotInSubquery { expr: inner, subquery } => Expr::NotInSubquery {
            expr: Box::new(fold_constant_expr(*inner)),
            subquery,
        },
        other => other,
    }
}

fn fold_literal_binary(lv: &Literal, op: BinOp, rv: &Literal) -> Option<Literal> {
    if matches!(lv, Literal::Null) || matches!(rv, Literal::Null) {
        return None;
    }
    match op {
        BinOp::Eq | BinOp::Neq | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
            let ord = match (lv, rv) {
                (Literal::Int(a), Literal::Int(b)) => Some(a.cmp(b)),
                (Literal::Float(a), Literal::Float(b)) => a.partial_cmp(b),
                (Literal::Int(a), Literal::Float(b)) => (*a as f64).partial_cmp(b),
                (Literal::Float(a), Literal::Int(b)) => a.partial_cmp(&(*b as f64)),
                (Literal::Str(a), Literal::Str(b)) => Some(a.cmp(b)),
                (Literal::Bool(a), Literal::Bool(b)) => Some(a.cmp(b)),
                _ => None,
            }?;
            let res = match op {
                BinOp::Eq => ord == std::cmp::Ordering::Equal,
                BinOp::Neq => ord != std::cmp::Ordering::Equal,
                BinOp::Lt => ord == std::cmp::Ordering::Less,
                BinOp::Le => ord != std::cmp::Ordering::Greater,
                BinOp::Gt => ord == std::cmp::Ordering::Greater,
                BinOp::Ge => ord != std::cmp::Ordering::Less,
                _ => unreachable!(),
            };
            Some(Literal::Bool(res))
        }
        BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod => match (lv, rv) {
            (Literal::Int(a), Literal::Int(b)) => match op {
                BinOp::Add => a.checked_add(*b).map(Literal::Int),
                BinOp::Sub => a.checked_sub(*b).map(Literal::Int),
                BinOp::Mul => a.checked_mul(*b).map(Literal::Int),
                BinOp::Div if *b != 0 => Some(Literal::Float(*a as f64 / *b as f64)),
                BinOp::Mod if *b != 0 => a.checked_rem(*b).map(Literal::Int),
                _ => None,
            },
            (Literal::Float(a), Literal::Float(b)) => fold_float_arith(*a, op, *b),
            (Literal::Int(a), Literal::Float(b)) => fold_float_arith(*a as f64, op, *b),
            (Literal::Float(a), Literal::Int(b)) => fold_float_arith(*a, op, *b as f64),
            _ => None,
        },
        BinOp::Concat => match (lv, rv) {
            (Literal::Str(a), Literal::Str(b)) => Some(Literal::Str(format!("{a}{b}"))),
            _ => None,
        },
        _ => None,
    }
}

fn fold_float_arith(a: f64, op: BinOp, b: f64) -> Option<Literal> {
    let v = match op {
        BinOp::Add => a + b,
        BinOp::Sub => a - b,
        BinOp::Mul => a * b,
        BinOp::Div if b != 0.0 => a / b,
        BinOp::Mod if b != 0.0 => a % b,
        _ => return None,
    };
    if v.is_finite() {
        Some(Literal::Float(v))
    } else {
        None
    }
}

pub fn build_select_plan(
    stmt: &SelectStmt,
    zonemaps: &[&SegmentZoneMap],
    uses_columnar_fast_path: bool,
    uses_shredded_attr_subcolumns: bool,
) -> QueryPlan {
    let mut hints = PushdownHints::default();
    if let Some(w) = &stmt.where_clause {
        let folded = fold_constant_expr(w.clone());
        extract_pushdown_hints(&folded, &mut hints);
    }
    let is_span_table = matches!(stmt.from, TableRef::Spans);

    let total = zonemaps.len();
    let scanned = zonemaps
        .iter()
        .filter(|zm| segment_may_match(zm, &hints, is_span_table))
        .count();

    let table = match &stmt.from {
        TableRef::Spans => "spans".into(),
        TableRef::Traces => "traces".into(),
        TableRef::Conversations => "conversations".into(),
        TableRef::Users => "users".into(),
        TableRef::Scores => "scores".into(),
        TableRef::Datasets => "datasets".into(),
        TableRef::DatasetNamed { name, .. } => format!("dataset('{name}')"),
        TableRef::Experiments => "experiments".into(),
        TableRef::ExperimentNamed { id } => format!("experiment('{id}')"),
        TableRef::Checkpoints => "checkpoints".into(),
        TableRef::PromptCacheStats => "prompt_cache_stats".into(),
        TableRef::RolloutForest { .. } => "rollout_forest".into(),
        TableRef::Memories => "memories".into(),
        TableRef::Generations => "generations".into(),
        TableRef::RlSignals => "rl_signals".into(),
        TableRef::SensorFrames => "sensor_frames".into(),
        TableRef::Plans => "plans".into(),
        TableRef::MediaAssets => "media_assets".into(),
        TableRef::ComputerActions => "computer_actions".into(),
        TableRef::VoiceSessions => "voice_sessions".into(),
        TableRef::VoiceTurns => "voice_turns".into(),
        TableRef::MediaTracks => "media_tracks".into(),
        TableRef::StorageTiers => "storage_tiers".into(),
        TableRef::QueryLog => "query_log".into(),
        TableRef::TableStats => "table_stats".into(),
        TableRef::AttributeCatalog => "attribute_catalog".into(),
        TableRef::Subquery(_) => "(subquery)".into(),
        TableRef::MaterializedView(n) => format!("table_or_view({n})"),
        TableRef::ExternalParquet { uri } => format!("parquet('{uri}')"),
        TableRef::ExternalIceberg { uri } => format!("iceberg('{uri}')"),
        TableRef::RollupView { name } => format!("rollup('{name}')"),
    };

    QueryPlan {
        table,
        uses_columnar_fast_path,
        uses_shredded_attr_subcolumns,
        uses_bloom_filter: hints.trace_id.is_some()
            || !hints.trace_ids_in.is_empty()
            || hints.user_id.is_some()
            || hints.conversation_id.is_some()
            || hints.project_id.is_some()
            || !hints.project_ids.is_empty()
            || !hints.or_groups.is_empty()
            || (is_span_table
                && (hints.tool_name.is_some()
                    || hints.experiment_id.is_some()
                    || !hints.core_trigram_needles.is_empty()
                    || !hints.attr_eq_filters.is_empty()
                    || !hints.attr_trigram_needles.is_empty()
                    || !hints.payload_trigram_needles.is_empty()
                    || !hints.any_text_trigram_needles.is_empty())),
        uses_zonemap: is_span_table
            && (hints.model.is_some() || hints.min_start_ns.is_some() || hints.max_start_ns.is_some()),
        uses_bm25_index: !hints.fulltext_queries.is_empty(),
        uses_hnsw_index: !hints.vector_queries.is_empty(),
        uses_trajectory_matcher: !hints.trajectory_patterns.is_empty(),
        uses_eval_lsm_overlay: !matches!(stmt.from, TableRef::Spans | TableRef::PromptCacheStats),
        hints,
        segments_total: total,
        segments_pruned: total.saturating_sub(scanned),
        segments_scanned: scanned,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_search_text_does_not_prune_via_trigram_blooms() {
        let expr = Expr::Function {
            name: "SEARCH_TEXT".into(),
            args: vec![Expr::Literal(Literal::Str("exp-sentinel-99".into()))],
        };
        let mut hints = PushdownHints::default();
        extract_pushdown_hints(&expr, &mut hints);
        assert!(
            hints.any_text_trigram_needles.is_empty(),
            "SEARCH_TEXT must NOT push into any_text_trigram_needles (would falsely prune unindexed fields)"
        );
        assert!(hints.core_trigram_needles.is_empty());
        assert!(hints.attr_trigram_needles.is_empty());
        assert!(hints.payload_trigram_needles.is_empty());
    }

    #[test]
    fn test_any_attr_contains_and_column_trigram_hints_remain_intact() {
        let mut hints = PushdownHints::default();
        extract_pushdown_hints(
            &Expr::Function {
                name: "ANY_ATTR_CONTAINS".into(),
                args: vec![Expr::Literal(Literal::Str("quantum-77".into()))],
            },
            &mut hints,
        );
        extract_pushdown_hints(
            &Expr::Function {
                name: "CONTAINS".into(),
                args: vec![
                    Expr::Column("output_text".into()),
                    Expr::Literal(Literal::Str("traceback-99".into())),
                ],
            },
            &mut hints,
        );
        extract_pushdown_hints(
            &Expr::Binary {
                left: Box::new(Expr::Column("name".into())),
                op: BinOp::Like,
                right: Box::new(Expr::Literal(Literal::Str("%checkout%".into()))),
            },
            &mut hints,
        );
        extract_pushdown_hints(
            &Expr::Binary {
                left: Box::new(Expr::JsonExtract {
                    column: "attributes".into(),
                    path: "msg".into(),
                }),
                op: BinOp::Regex,
                right: Box::new(Expr::Literal(Literal::Str("(foo)?bar".into()))),
            },
            &mut hints,
        );
        assert_eq!(
            hints.attr_trigram_needles,
            vec!["quantum-77".to_string(), "bar".to_string()]
        );
        assert_eq!(
            hints.any_text_trigram_needles,
            vec!["traceback-99".to_string()]
        );
        assert_eq!(hints.core_trigram_needles, vec!["checkout".to_string()]);
    }

    #[test]
    fn test_position_case_insensitive_and_or_chain_pushdown() {
        // `positionCaseInsensitive(input, 'needle') > 0 OR positionCaseInsensitive(output, 'needle') > 0 OR positionCaseInsensitive(name, 'needle') > 0`
        let make_pos = |col: &str, needle: &str| Expr::Binary {
            left: Box::new(Expr::Function {
                name: "POSITIONCASEINSENSITIVE".into(),
                args: vec![
                    Expr::Column(col.into()),
                    Expr::Literal(Literal::Str(needle.into())),
                ],
            }),
            op: BinOp::Gt,
            right: Box::new(Expr::Literal(Literal::Int(0))),
        };
        let or_chain = Expr::Binary {
            left: Box::new(Expr::Binary {
                left: Box::new(make_pos("input", "SentinelToken")),
                op: BinOp::Or,
                right: Box::new(make_pos("output", "SentinelToken")),
            }),
            op: BinOp::Or,
            right: Box::new(make_pos("name", "SentinelToken")),
        };
        let mut hints = PushdownHints::default();
        extract_pushdown_hints(&or_chain, &mut hints);
        assert_eq!(
            hints.any_text_trigram_needles,
            vec!["sentineltoken".to_string()],
            "shared needle across OR chain must push into any_text_trigram_needles"
        );

        // OR with an unindexed non-text predicate must NOT push down (0 false negatives!)
        let unsafe_or = Expr::Binary {
            left: Box::new(make_pos("input", "SentinelToken")),
            op: BinOp::Or,
            right: Box::new(Expr::Binary {
                left: Box::new(Expr::Column("cost_usd".into())),
                op: BinOp::Gt,
                right: Box::new(Expr::Literal(Literal::Float(1.0))),
            }),
        };
        let mut hints2 = PushdownHints::default();
        extract_pushdown_hints(&unsafe_or, &mut hints2);
        assert!(hints2.any_text_trigram_needles.is_empty());
        assert!(hints2.core_trigram_needles.is_empty());
        assert!(hints2.payload_trigram_needles.is_empty());
    }

    #[test]
    fn test_timestamp_string_zonemap_pushdown() {
        let cond = Expr::Binary {
            left: Box::new(Expr::Binary {
                left: Box::new(Expr::Column("start_time".into())),
                op: BinOp::Ge,
                right: Box::new(Expr::Literal(Literal::Str(
                    "2026-11-01 00:01:30.758582".into(),
                ))),
            }),
            op: BinOp::And,
            right: Box::new(Expr::Binary {
                left: Box::new(Expr::Column("start_time".into())),
                op: BinOp::Lt,
                right: Box::new(Expr::Literal(Literal::Str(
                    "2026-11-02T00:00:00Z".into(),
                ))),
            }),
        };
        let mut hints = PushdownHints::default();
        extract_pushdown_hints(&cond, &mut hints);
        let exp_min = crate::model::span::parse_timestamp_str_to_ns("2026-11-01 00:01:30.758582");
        let exp_max =
            crate::model::span::parse_timestamp_str_to_ns("2026-11-02T00:00:00Z").map(|v| v.saturating_sub(1));
        assert_eq!(hints.min_start_ns, exp_min);
        assert_eq!(hints.max_start_ns, exp_max);
        assert!(hints.min_start_ns.unwrap() < hints.max_start_ns.unwrap());
    }

    #[test]
    fn test_fold_constant_expr_identities() {
        // `project_id = 'p1' AND 1000074 = 1000074` -> `project_id = 'p1'`
        let pid_eq = Expr::Binary {
            left: Box::new(Expr::Column("project_id".into())),
            op: BinOp::Eq,
            right: Box::new(Expr::Literal(Literal::Str("p1".into()))),
        };
        let taut = Expr::Binary {
            left: Box::new(Expr::Literal(Literal::Int(1000074))),
            op: BinOp::Eq,
            right: Box::new(Expr::Literal(Literal::Int(1000074))),
        };
        let combined = Expr::Binary {
            left: Box::new(pid_eq.clone()),
            op: BinOp::And,
            right: Box::new(taut),
        };
        assert_eq!(fold_constant_expr(combined), pid_eq);

        // `x AND 1 = 2` -> `false`
        let contra = Expr::Binary {
            left: Box::new(pid_eq.clone()),
            op: BinOp::And,
            right: Box::new(Expr::Binary {
                left: Box::new(Expr::Literal(Literal::Int(1))),
                op: BinOp::Eq,
                right: Box::new(Expr::Literal(Literal::Int(2))),
            }),
        };
        assert_eq!(fold_constant_expr(contra), Expr::Literal(Literal::Bool(false)));

        // `x OR 1 = 1` -> `true`
        let or_true = Expr::Binary {
            left: Box::new(pid_eq.clone()),
            op: BinOp::Or,
            right: Box::new(Expr::Binary {
                left: Box::new(Expr::Literal(Literal::Int(1))),
                op: BinOp::Eq,
                right: Box::new(Expr::Literal(Literal::Int(1))),
            }),
        };
        assert_eq!(fold_constant_expr(or_true), Expr::Literal(Literal::Bool(true)));

        // `NOT (1 = 2)` -> `true`, `NULL IS NULL` -> `true`
        let not_false = Expr::Not(Box::new(Expr::Binary {
            left: Box::new(Expr::Literal(Literal::Int(1))),
            op: BinOp::Eq,
            right: Box::new(Expr::Literal(Literal::Int(2))),
        }));
        assert_eq!(fold_constant_expr(not_false), Expr::Literal(Literal::Bool(true)));
        assert_eq!(
            fold_constant_expr(Expr::IsNull {
                expr: Box::new(Expr::Literal(Literal::Null)),
                negated: false,
            }),
            Expr::Literal(Literal::Bool(true))
        );
    }

    fn make_test_zonemap(
        projects: &[&str],
        models: &[&str],
        trace_ids: &[TraceId],
        min_cost: f64,
        max_cost: f64,
    ) -> SegmentZoneMap {
        use crate::codec::json::{self, JsonValue};
        use crate::model::ids::SpanId;
        use crate::model::span::Span;
        use crate::storage::columnar_seg::ColumnarStore;

        let dir = std::env::temp_dir().join(format!(
            "trajectdb_planner_test_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut store = ColumnarStore::open(&dir).unwrap();
        let n = projects.len().max(models.len()).max(trace_ids.len()).max(2);
        let mut spans = Vec::with_capacity(n);
        for i in 0..n {
            let tid = trace_ids
                .get(i)
                .copied()
                .unwrap_or_else(|| trace_ids[0]);
            let model = models[i % models.len()];
            let cost = if i == 0 { min_cost } else { max_cost };
            let raw = format!(
                r#"{{"trace_id":"{}","span_id":"{}","name":"llm.call","kind":"LLM","status":"OK","start_ns":{},"end_ns":{},"cost_usd":{cost},"model":"{model}"}}"#,
                tid.to_hex(),
                SpanId::new_random().to_hex(),
                1_700_000_000_000_000_000u64 + (i as u64) * 1_000_000,
                1_700_000_000_001_000_000u64 + (i as u64) * 1_000_000,
            );
            let mut sp = Span::from_json(&json::parse(&raw).unwrap()).unwrap();
            if let Some(&p) = projects.get(i % projects.len()) {
                sp.attributes
                    .insert("project_id".into(), JsonValue::String(p.to_string()));
            }
            if i == 0 && projects.len() >= 2 {
                sp.attributes
                    .insert("org_id".into(), JsonValue::String(projects[1].to_string()));
            }
            spans.push(sp);
        }
        let seg = store.flush_spans(&spans, 1, n as u64).unwrap();
        let zm = seg.zonemap.clone();
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
        zm
    }

    #[test]
    fn test_multi_project_ids_checked_without_overwrite() {
        let tid = TraceId::from_hex("11111111111111111111111111111111").unwrap();
        let zm_has_both = make_test_zonemap(&["proj_a", "org_1"], &["gpt-4o"], &[tid], 0.01, 0.05);
        let zm_only_proj = make_test_zonemap(&["proj_a"], &["gpt-4o"], &[tid], 0.01, 0.05);

        // `project_id = 'proj_a' AND attributes->'org_id' = 'org_1' AND workspace_id = 'ws_missing'`
        let eq_col = |c: &str, v: &str| Expr::Binary {
            left: Box::new(Expr::Column(c.into())),
            op: BinOp::Eq,
            right: Box::new(Expr::Literal(Literal::Str(v.into()))),
        };
        let eq_attr = |k: &str, v: &str| Expr::Binary {
            left: Box::new(Expr::JsonExtract {
                column: "attributes".into(),
                path: k.into(),
            }),
            op: BinOp::Eq,
            right: Box::new(Expr::Literal(Literal::Str(v.into()))),
        };
        let expr_two = Expr::Binary {
            left: Box::new(eq_col("project_id", "proj_a")),
            op: BinOp::And,
            right: Box::new(eq_attr("org_id", "org_1")),
        };
        let mut hints = PushdownHints::default();
        extract_pushdown_hints(&expr_two, &mut hints);
        assert_eq!(hints.project_id.as_deref(), Some("proj_a"));
        assert_eq!(
            hints.project_ids,
            vec!["proj_a".to_string(), "org_1".to_string()]
        );
        assert!(segment_may_match(&zm_has_both, &hints, true));
        assert!(!segment_may_match(&zm_only_proj, &hints, true));

        // Adding a 3rd workspace_id that isn't present prunes `zm_has_both` too!
        let expr_three = Expr::Binary {
            left: Box::new(expr_two),
            op: BinOp::And,
            right: Box::new(eq_col("workspace_id", "ws_missing")),
        };
        let mut hints3 = PushdownHints::default();
        extract_pushdown_hints(&expr_three, &mut hints3);
        assert_eq!(hints3.project_id.as_deref(), Some("proj_a"));
        assert_eq!(hints3.project_ids.len(), 3);
        assert!(!segment_may_match(&zm_has_both, &hints3, true));
    }

    #[test]
    fn test_or_branch_pruning_soundness_all_prunable_and_unprunable() {
        let tid = TraceId::from_hex("22222222222222222222222222222222").unwrap();
        let zm_a_gpt = make_test_zonemap(&["proj_a"], &["gpt-4o"], &[tid], 0.01, 0.05);
        let zm_a_claude = make_test_zonemap(&["proj_a"], &["claude-3"], &[tid], 0.01, 0.05);
        let zm_b_expensive = make_test_zonemap(&["proj_b"], &["claude-3"], &[tid], 5.0, 20.0);
        let zm_c_cheap = make_test_zonemap(&["proj_c"], &["gemini-2.5"], &[tid], 0.01, 0.02);

        let eq_col = |c: &str, v: &str| Expr::Binary {
            left: Box::new(Expr::Column(c.into())),
            op: BinOp::Eq,
            right: Box::new(Expr::Literal(Literal::Str(v.into()))),
        };
        // 1. All-prunable OR: `(project_id = 'proj_a' AND model = 'gpt-4o') OR (project_id = 'proj_b' AND cost_usd > 10.0)`
        let branch1 = Expr::Binary {
            left: Box::new(eq_col("project_id", "proj_a")),
            op: BinOp::And,
            right: Box::new(eq_col("model", "gpt-4o")),
        };
        let branch2 = Expr::Binary {
            left: Box::new(eq_col("project_id", "proj_b")),
            op: BinOp::And,
            right: Box::new(Expr::Binary {
                left: Box::new(Expr::Column("cost_usd".into())),
                op: BinOp::Gt,
                right: Box::new(Expr::Literal(Literal::Float(10.0))),
            }),
        };
        let prunable_or = Expr::Binary {
            left: Box::new(branch1),
            op: BinOp::Or,
            right: Box::new(branch2),
        };
        let mut hints = PushdownHints::default();
        extract_pushdown_hints(&prunable_or, &mut hints);
        assert_eq!(hints.or_groups.len(), 1);
        assert_eq!(hints.or_groups[0].len(), 2);
        assert!(segment_may_match(&zm_a_gpt, &hints, true));
        assert!(segment_may_match(&zm_b_expensive, &hints, true));
        assert!(
            !segment_may_match(&zm_a_claude, &hints, true),
            "proj_a + claude-3 fails branch 1 (model) and branch 2 (project_id) -> must prune"
        );
        assert!(
            !segment_may_match(&zm_c_cheap, &hints, true),
            "proj_c fails both branches -> must prune"
        );
        // Non-span table: project_id still applies on both branches, so `proj_c` is pruned
        // while `proj_a` (ignoring span-only `model`) is safely retained!
        assert!(segment_may_match(&zm_a_claude, &hints, false));
        assert!(!segment_may_match(&zm_c_cheap, &hints, false));

        // 2. Unprunable-branch OR: `project_id = 'proj_a' OR status = 'ERROR'`
        //    Branch 2 has NO zonemap/bloom hint -> MUST NOT prune ANY segment (0% false negatives!).
        let unprunable_or = Expr::Binary {
            left: Box::new(eq_col("project_id", "proj_a")),
            op: BinOp::Or,
            right: Box::new(eq_col("status", "ERROR")),
        };
        let mut hints_unp = PushdownHints::default();
        extract_pushdown_hints(&unprunable_or, &mut hints_unp);
        assert!(
            hints_unp.or_groups.is_empty(),
            "OR with an unprunable branch must not push into or_groups"
        );
        assert!(segment_may_match(&zm_c_cheap, &hints_unp, true));
    }

    #[test]
    fn test_trace_ids_in_segment_and_row_group_pruning() {
        let t1 = TraceId::from_hex("00000000000000000000000000000010").unwrap();
        let t2 = TraceId::from_hex("00000000000000000000000000000020").unwrap();
        let t3 = TraceId::from_hex("00000000000000000000000000000030").unwrap();
        let t_other = TraceId::from_hex("000000000000000000000000000000ff").unwrap();

        let zm_hit = make_test_zonemap(&["proj_a"], &["gpt-4o"], &[t2], 0.01, 0.02);
        let zm_miss = make_test_zonemap(&["proj_a"], &["gpt-4o"], &[t_other], 0.01, 0.02);

        let in_expr = Expr::InList {
            expr: Box::new(Expr::Column("s.trace_id".into())),
            list: vec![
                Literal::Str(t1.to_hex()),
                Literal::Str(t2.to_hex()),
                Literal::Null,
            ],
        };
        let mut hints = PushdownHints::default();
        extract_pushdown_hints(&in_expr, &mut hints);
        assert_eq!(hints.trace_ids_in, vec![t1, t2]);
        assert!(segment_may_match(&zm_hit, &hints, true));
        assert!(!segment_may_match(&zm_miss, &hints, true));

        // Row-group range check: [t3..t_other] has NO overlap with {t1, t2} -> pruned!
        let rg_miss = RowGroupMeta {
            rg_idx: 0,
            start_row: 0,
            row_count: 100,
            min_start_ns: 0,
            max_start_ns: 100,
            min_duration_ns: 0,
            max_duration_ns: 100,
            min_cost_usd: 0.0,
            max_cost_usd: 1.0,
            min_trace_id: t3,
            max_trace_id: t_other,
        };
        let rg_hit = RowGroupMeta {
            min_trace_id: t1,
            max_trace_id: t3,
            ..rg_miss
        };
        assert!(!row_group_may_match(&rg_miss, &hints, true));
        assert!(row_group_may_match(&rg_hit, &hints, true));

        // Negated `NOT IN` must NOT populate `trace_ids_in`
        let not_in = Expr::NotInList {
            expr: Box::new(Expr::Column("trace_id".into())),
            list: vec![Literal::Str(t1.to_hex())],
        };
        let mut hints_neg = PushdownHints::default();
        extract_pushdown_hints(&not_in, &mut hints_neg);
        assert!(hints_neg.trace_ids_in.is_empty());
    }
}
