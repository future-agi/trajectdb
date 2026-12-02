//! Predicate-pushdown query planner leveraging Segment Zonemaps, Bloom Filters,
//! Shredded Attribute Subcolumns, BM25 Inverted Index, HNSW Vector Index, and Trajectory Index.

use crate::model::ids::TraceId;
use crate::query::ast::*;
use crate::storage::columnar_seg::{RowGroupMeta, SegmentZoneMap};

#[derive(Debug, Default, Clone)]
pub struct PushdownHints {
    pub trace_id: Option<TraceId>,
    pub user_id: Option<String>,
    pub conversation_id: Option<String>,
    pub project_id: Option<String>,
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
    pub fulltext_queries: Vec<String>,
    pub vector_queries: Vec<(String, usize)>,
    pub trajectory_patterns: Vec<String>,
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

pub fn extract_pushdown_hints(expr: &Expr, hints: &mut PushdownHints) {
    match expr {
        Expr::Binary {
            left,
            op: BinOp::And,
            right,
        } => {
            extract_pushdown_hints(left, hints);
            extract_pushdown_hints(right, hints);
        }
        Expr::Binary { left, op, right } => {
            if let (Expr::Column(col), Expr::Literal(lit)) = (left.as_ref(), right.as_ref()) {
                apply_col_hint(col, *op, lit, hints);
            } else if let (Expr::JsonExtract { column, path }, Expr::Literal(lit)) =
                (left.as_ref(), right.as_ref())
                && column.eq_ignore_ascii_case("attributes")
            {
                let clean = path.trim().trim_start_matches("$.").to_string();
                let is_array_path = clean.contains('[');
                match (op, lit) {
                    (BinOp::Eq, Literal::Str(s)) if !s.is_empty() => {
                        if matches!(clean.as_str(), "project_id" | "org_id" | "workspace_id") {
                            hints.project_id = Some(s.clone());
                        }
                        if !is_array_path {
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
            } else if let (Expr::Literal(lit), Expr::Column(col)) = (left.as_ref(), right.as_ref())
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
        Expr::Function { name, args } => {
            match name.as_str() {
                "CONTAINS" | "STARTS_WITH" | "STARTSWITH" | "ENDS_WITH" | "ENDSWITH"
                | "POSITIONCASEINSENSITIVE" | "POSITIONUTF8"
                    if args.len() == 2 =>
                {
                    if let Expr::Literal(Literal::Str(needle)) = &args[1]
                        && needle.len() >= 3
                    {
                        match &args[0] {
                            Expr::Column(c) => {
                                let cl = c.to_ascii_lowercase();
                                if matches!(
                                    cl.as_str(),
                                    "user_id"
                                        | "name"
                                        | "model"
                                        | "provider"
                                        | "agent_name"
                                        | "tool_name"
                                        | "conversation_id"
                                        | "session_id"
                                ) {
                                    hints.core_trigram_needles.push(needle.clone());
                                } else if matches!(
                                    cl.as_str(),
                                    "output_text"
                                        | "input_text"
                                        | "status_message"
                                        | "tool_args"
                                        | "tool_result"
                                ) {
                                    hints.payload_trigram_needles.push(needle.clone());
                                }
                            }
                            Expr::JsonExtract { column, path }
                                if column.eq_ignore_ascii_case("attributes")
                                    && !path.contains('[') =>
                            {
                                hints.attr_trigram_needles.push(needle.clone());
                            }
                            _ => {}
                        }
                    }
                }
                "REGEXP_LIKE" if args.len() >= 2 => {
                    if let Expr::Literal(Literal::Str(pat)) = &args[1] {
                        let needles = crate::query::regex::extract_regex_literal_needles(pat);
                        match &args[0] {
                            Expr::Column(c) => {
                                let cl = c.to_ascii_lowercase();
                                if matches!(
                                    cl.as_str(),
                                    "user_id"
                                        | "name"
                                        | "model"
                                        | "provider"
                                        | "agent_name"
                                        | "tool_name"
                                        | "conversation_id"
                                        | "session_id"
                                ) {
                                    hints.core_trigram_needles.extend(needles);
                                } else if matches!(
                                    cl.as_str(),
                                    "output_text"
                                        | "input_text"
                                        | "status_message"
                                        | "tool_args"
                                        | "tool_result"
                                ) {
                                    hints.payload_trigram_needles.extend(needles);
                                }
                            }
                            Expr::JsonExtract { column, path }
                                if column.eq_ignore_ascii_case("attributes")
                                    && !path.contains('[') =>
                            {
                                hints.attr_trigram_needles.extend(needles);
                            }
                            _ => {}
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
                if let Expr::Literal(l) = low.as_ref() {
                    apply_col_hint(col, BinOp::Ge, l, hints);
                }
                if let Expr::Literal(h) = high.as_ref() {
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

fn apply_col_hint(col: &str, op: BinOp, lit: &Literal, hints: &mut PushdownHints) {
    match (col.to_ascii_lowercase().as_str(), op, lit) {
        ("trace_id", BinOp::Eq, Literal::Str(s)) if !s.is_empty() => {
            if let Ok(tid) = TraceId::parse_flexible(s) {
                hints.trace_id = Some(tid);
            }
        }
        // Only push down non-empty strings since empty strings are omitted from zonemap/bloom sets
        ("user_id", BinOp::Eq, Literal::Str(s)) if !s.is_empty() => hints.user_id = Some(s.clone()),
        ("conversation_id", BinOp::Eq, Literal::Str(s)) if !s.is_empty() => {
            hints.conversation_id = Some(s.clone())
        }
        ("project_id" | "org_id" | "workspace_id", BinOp::Eq, Literal::Str(s)) if !s.is_empty() => {
            hints.project_id = Some(s.clone())
        }
        ("model", BinOp::Eq, Literal::Str(s)) if !s.is_empty() => hints.model = Some(s.clone()),
        ("tool_name", BinOp::Eq, Literal::Str(s)) if !s.is_empty() => {
            hints.tool_name = Some(s.clone())
        }
        ("experiment_id", BinOp::Eq, Literal::Str(s)) if !s.is_empty() => {
            hints.experiment_id = Some(s.clone())
        }
        ("start_ns", BinOp::Ge | BinOp::Gt, Literal::Int(v)) if *v >= 0 => {
            hints.min_start_ns = Some((*v as u64).max(hints.min_start_ns.unwrap_or(0)));
        }
        ("start_ns", BinOp::Le | BinOp::Lt, Literal::Int(v)) if *v >= 0 => {
            hints.max_start_ns = Some((*v as u64).min(hints.max_start_ns.unwrap_or(u64::MAX)));
        }
        ("duration_ns", BinOp::Ge | BinOp::Gt, Literal::Int(v)) if *v >= 0 => {
            hints.min_duration_ns = Some((*v as u64).max(hints.min_duration_ns.unwrap_or(0)));
        }
        ("duration_ns", BinOp::Le | BinOp::Lt, Literal::Int(v)) if *v >= 0 => {
            hints.max_duration_ns = Some((*v as u64).min(hints.max_duration_ns.unwrap_or(u64::MAX)));
        }
        ("duration_ms", BinOp::Ge | BinOp::Gt, Literal::Int(v)) if *v >= 0 => {
            let ns = (*v as u64).saturating_mul(1_000_000);
            hints.min_duration_ns = Some(ns.max(hints.min_duration_ns.unwrap_or(0)));
        }
        ("duration_ms", BinOp::Ge | BinOp::Gt, Literal::Float(v)) if *v >= 0.0 && v.is_finite() => {
            let ns = (*v * 1_000_000.0) as u64;
            hints.min_duration_ns = Some(ns.max(hints.min_duration_ns.unwrap_or(0)));
        }
        ("duration_ms", BinOp::Le | BinOp::Lt, Literal::Int(v)) if *v >= 0 => {
            let ns = (*v as u64).saturating_mul(1_000_000);
            hints.max_duration_ns = Some(ns.min(hints.max_duration_ns.unwrap_or(u64::MAX)));
        }
        ("duration_ms", BinOp::Le | BinOp::Lt, Literal::Float(v)) if *v >= 0.0 && v.is_finite() => {
            let ns = (*v * 1_000_000.0).ceil() as u64;
            hints.max_duration_ns = Some(ns.min(hints.max_duration_ns.unwrap_or(u64::MAX)));
        }
        ("cost_usd", BinOp::Ge | BinOp::Gt, Literal::Float(v)) if v.is_finite() => {
            hints.min_cost_usd = Some(hints.min_cost_usd.map_or(*v, |cur| cur.max(*v)));
        }
        ("cost_usd", BinOp::Ge | BinOp::Gt, Literal::Int(v)) => {
            let vf = *v as f64;
            hints.min_cost_usd = Some(hints.min_cost_usd.map_or(vf, |cur| cur.max(vf)));
        }
        ("cost_usd", BinOp::Le | BinOp::Lt, Literal::Float(v)) if v.is_finite() => {
            hints.max_cost_usd = Some(hints.max_cost_usd.map_or(*v, |cur| cur.min(*v)));
        }
        ("cost_usd", BinOp::Le | BinOp::Lt, Literal::Int(v)) => {
            let vf = *v as f64;
            hints.max_cost_usd = Some(hints.max_cost_usd.map_or(vf, |cur| cur.min(vf)));
        }
        (
            "user_id" | "name" | "model" | "provider" | "agent_name" | "tool_name"
            | "conversation_id" | "session_id",
            BinOp::Like | BinOp::ILike,
            Literal::Str(pat),
        ) => {
            hints
                .core_trigram_needles
                .extend(extract_like_literal_needles(pat));
        }
        (
            "user_id" | "name" | "model" | "provider" | "agent_name" | "tool_name"
            | "conversation_id" | "session_id",
            BinOp::Regex | BinOp::IRegex,
            Literal::Str(pat),
        ) => {
            hints
                .core_trigram_needles
                .extend(crate::query::regex::extract_regex_literal_needles(pat));
        }
        (
            "output_text" | "input_text" | "status_message" | "tool_args" | "tool_result",
            BinOp::Like | BinOp::ILike,
            Literal::Str(pat),
        ) => {
            hints
                .payload_trigram_needles
                .extend(extract_like_literal_needles(pat));
        }
        (
            "output_text" | "input_text" | "status_message" | "tool_args" | "tool_result",
            BinOp::Regex | BinOp::IRegex,
            Literal::Str(pat),
        ) => {
            hints
                .payload_trigram_needles
                .extend(crate::query::regex::extract_regex_literal_needles(pat));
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
    true
}

pub fn build_select_plan(
    stmt: &SelectStmt,
    zonemaps: &[&SegmentZoneMap],
    uses_columnar_fast_path: bool,
    uses_shredded_attr_subcolumns: bool,
) -> QueryPlan {
    let mut hints = PushdownHints::default();
    if let Some(w) = &stmt.where_clause {
        extract_pushdown_hints(w, &mut hints);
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
    };

    QueryPlan {
        table,
        uses_columnar_fast_path,
        uses_shredded_attr_subcolumns,
        uses_bloom_filter: hints.trace_id.is_some()
            || hints.user_id.is_some()
            || hints.conversation_id.is_some()
            || hints.project_id.is_some()
            || (is_span_table
                && (hints.tool_name.is_some()
                    || hints.experiment_id.is_some()
                    || !hints.core_trigram_needles.is_empty()
                    || !hints.attr_eq_filters.is_empty()
                    || !hints.attr_trigram_needles.is_empty())),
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
            hints.payload_trigram_needles,
            vec!["traceback-99".to_string()]
        );
        assert_eq!(hints.core_trigram_needles, vec!["checkout".to_string()]);
    }
}
