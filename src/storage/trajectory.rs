//! Tree/DAG Execution Reconstruction, Critical Path Analysis, Automatic Agent Anomaly Detection,
//! and Native Structural Trajectory Pattern Matching.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::codec::json::JsonValue;
use crate::model::ids::{SpanId, TraceId};
use crate::model::span::{Span, SpanKind, SpanStatus};

#[derive(Debug, Clone)]
pub struct TreeNode {
    pub span: Span,
    pub depth: u32,
    pub materialized_path: String,
    pub on_critical_path: bool,
    pub children: Vec<TreeNode>,
}

#[derive(Debug, Clone)]
pub struct AgentAnomaly {
    pub kind: String,
    pub severity: String,
    pub span_id: Option<SpanId>,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct TraceTree {
    pub trace_id: TraceId,
    pub roots: Vec<TreeNode>,
    pub span_count: usize,
    pub max_depth: u32,
    pub total_duration_ns: u64,
    pub critical_path_ns: u64,
    pub total_cost_usd: f64,
    pub total_input_tokens: u64,
    pub total_output_tokens: u64,
    pub total_cache_read_tokens: u64,
    pub error_count: usize,
    pub anomalies: Vec<AgentAnomaly>,
}

impl TraceTree {
    /// Build a complete execution tree/DAG with critical path & anomaly diagnostics from raw spans.
    pub fn build(trace_id: TraceId, mut spans: Vec<Span>) -> Self {
        spans.sort_by(|a, b| a.start_ns.cmp(&b.start_ns).then_with(|| a.step_index.cmp(&b.step_index)));
        let span_count = spans.len();
        let mut by_id: HashMap<SpanId, Span> = HashMap::with_capacity(span_count);
        let mut children_map: HashMap<SpanId, Vec<SpanId>> = HashMap::new();
        let mut ordered_ids = Vec::with_capacity(span_count);

        let mut min_start = u64::MAX;
        let mut max_end = 0u64;
        let mut total_cost_usd = 0.0;
        let mut total_input_tokens = 0u64;
        let mut total_output_tokens = 0u64;
        let mut total_cache_read_tokens = 0u64;
        let mut error_count = 0usize;

        for s in spans {
            if by_id.contains_key(&s.span_id) {
                continue;
            }
            min_start = min_start.min(s.start_ns);
            max_end = max_end.max(s.end_ns);
            total_cost_usd += s.cost_usd;
            total_input_tokens += s.input_tokens;
            total_output_tokens += s.output_tokens;
            total_cache_read_tokens += s.cache_read_tokens;
            if s.status == SpanStatus::Error {
                error_count += 1;
            }
            ordered_ids.push(s.span_id);
            by_id.insert(s.span_id, s);
        }
        let span_count = by_id.len();

        let mut root_ids = Vec::new();
        for &sid in &ordered_ids {
            let parent = by_id[&sid].parent_span_id;
            match parent {
                Some(pid) if pid != sid && by_id.contains_key(&pid) => {
                    children_map.entry(pid).or_default().push(sid);
                }
                _ => root_ids.push(sid),
            }
        }

        let anomalies = detect_anomalies(&ordered_ids, &by_id);

        let mut visited = HashSet::new();
        let mut max_depth = 0u32;
        let mut roots = Vec::new();
        for rid in root_ids {
            if let Some(node) = build_node(rid, 0, "", &by_id, &children_map, &mut visited, &mut max_depth) {
                roots.push(node);
            }
        }
        // Attach any unreachable cyclic spans as synthetic roots so nothing is ever lost
        for &sid in &ordered_ids {
            if !visited.contains(&sid)
                && let Some(node) = build_node(sid, 0, "", &by_id, &children_map, &mut visited, &mut max_depth) {
                    roots.push(node);
                }
        }

        // Compute critical path (maximum cumulative self/subtree duration)
        let mut best_cp = 0u64;
        let mut best_root = None;
        for (i, r) in roots.iter().enumerate() {
            let cp = subtree_critical_duration(r);
            if cp >= best_cp {
                best_cp = cp;
                best_root = Some(i);
            }
        }
        if let Some(idx) = best_root {
            mark_critical_path(&mut roots[idx]);
        }

        let total_duration_ns = max_end.saturating_sub(min_start);

        Self {
            trace_id,
            roots,
            span_count,
            max_depth,
            total_duration_ns,
            critical_path_ns: best_cp,
            total_cost_usd,
            total_input_tokens,
            total_output_tokens,
            total_cache_read_tokens,
            error_count,
            anomalies,
        }
    }

    /// Render a terminal-friendly waterfall tree view.
    pub fn render_ascii(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "Trace {} | spans={} depth={} dur={:.1}ms cost=${:.4} tokens={}in/{}out (cache_read={}) errors={}\n",
            self.trace_id.to_hex(),
            self.span_count,
            self.max_depth,
            self.total_duration_ns as f64 / 1e6,
            self.total_cost_usd,
            self.total_input_tokens,
            self.total_output_tokens,
            self.total_cache_read_tokens,
            self.error_count
        ));
        for (i, root) in self.roots.iter().enumerate() {
            render_node(root, "", i + 1 == self.roots.len(), &mut out);
        }
        if !self.anomalies.is_empty() {
            out.push_str("\nDetected Anomalies:\n");
            for a in &self.anomalies {
                out.push_str(&format!("  [{}] {}: {}\n", a.severity, a.kind, a.message));
            }
        }
        out
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("trace_id".into(), JsonValue::String(self.trace_id.to_hex()));
        m.insert("span_count".into(), JsonValue::Int(self.span_count as i64));
        m.insert("max_depth".into(), JsonValue::Int(self.max_depth as i64));
        m.insert("total_duration_ms".into(), JsonValue::Float(self.total_duration_ns as f64 / 1e6));
        m.insert("critical_path_ms".into(), JsonValue::Float(self.critical_path_ns as f64 / 1e6));
        m.insert("total_cost_usd".into(), JsonValue::Float(self.total_cost_usd));
        m.insert("total_input_tokens".into(), JsonValue::Int(self.total_input_tokens as i64));
        m.insert("total_output_tokens".into(), JsonValue::Int(self.total_output_tokens as i64));
        m.insert("total_cache_read_tokens".into(), JsonValue::Int(self.total_cache_read_tokens as i64));
        m.insert("error_count".into(), JsonValue::Int(self.error_count as i64));
        m.insert(
            "roots".into(),
            JsonValue::Array(self.roots.iter().map(node_to_json).collect()),
        );
        m.insert(
            "anomalies".into(),
            JsonValue::Array(
                self.anomalies
                    .iter()
                    .map(|a| {
                        let mut am = BTreeMap::new();
                        am.insert("kind".into(), JsonValue::String(a.kind.clone()));
                        am.insert("severity".into(), JsonValue::String(a.severity.clone()));
                        if let Some(sid) = a.span_id {
                            am.insert("span_id".into(), JsonValue::String(sid.to_hex()));
                        }
                        am.insert("message".into(), JsonValue::String(a.message.clone()));
                        JsonValue::Object(am)
                    })
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }
}

fn build_node(
    sid: SpanId,
    depth: u32,
    parent_path: &str,
    by_id: &HashMap<SpanId, Span>,
    children_map: &HashMap<SpanId, Vec<SpanId>>,
    visited: &mut HashSet<SpanId>,
    max_depth: &mut u32,
) -> Option<TreeNode> {
    if !visited.insert(sid) {
        return None;
    }
    let span = by_id.get(&sid)?.clone();
    *max_depth = (*max_depth).max(depth);
    let label = if !span.tool_name.is_empty() {
        format!("{}:{}", span.kind.as_str().to_ascii_lowercase(), span.tool_name)
    } else if !span.model.is_empty() {
        format!("{}:{}", span.kind.as_str().to_ascii_lowercase(), span.model)
    } else {
        span.kind.as_str().to_ascii_lowercase()
    };
    let path = format!("{parent_path}/{label}#{}", span.step_index);

    let mut children = Vec::new();
    if let Some(cids) = children_map.get(&sid) {
        for &cid in cids {
            if let Some(child) = build_node(cid, depth + 1, &path, by_id, children_map, visited, max_depth) {
                children.push(child);
            }
        }
    }
    Some(TreeNode {
        span,
        depth,
        materialized_path: path,
        on_critical_path: false,
        children,
    })
}

fn subtree_critical_duration(node: &TreeNode) -> u64 {
    if node.children.is_empty() {
        return node.span.duration_ns();
    }
    let best_child = node
        .children
        .iter()
        .map(subtree_critical_duration)
        .max()
        .unwrap_or(0);
    node.span.duration_ns().max(best_child)
}

fn mark_critical_path(node: &mut TreeNode) {
    node.on_critical_path = true;
    if let Some((idx, _)) = node
        .children
        .iter()
        .enumerate()
        .max_by_key(|(_, c)| subtree_critical_duration(c))
    {
        mark_critical_path(&mut node.children[idx]);
    }
}

fn render_node(node: &TreeNode, prefix: &str, is_last: bool, out: &mut String) {
    let branch = if is_last { "└── " } else { "├── " };
    let cp = if node.on_critical_path { "*" } else { " " };
    let detail = if !node.span.tool_name.is_empty() {
        format!("tool={}", node.span.tool_name)
    } else if !node.span.model.is_empty() {
        format!("model={} {}in/{}out", node.span.model, node.span.input_tokens, node.span.output_tokens)
    } else {
        node.span.name.clone()
    };
    out.push_str(&format!(
        "{prefix}{branch}[{cp}{}] {} ({:.1}ms, ${:.4}, {}){}\n",
        node.span.kind.as_str(),
        detail,
        node.span.duration_ms(),
        node.span.cost_usd,
        node.span.status.as_str(),
        if node.span.status == SpanStatus::Error && !node.span.status_message.is_empty() {
            format!(" ERR: {}", node.span.status_message)
        } else {
            String::new()
        }
    ));
    let child_prefix = format!("{prefix}{}", if is_last { "    " } else { "│   " });
    for (i, child) in node.children.iter().enumerate() {
        render_node(child, &child_prefix, i + 1 == node.children.len(), out);
    }
}

fn node_to_json(node: &TreeNode) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert("span".into(), node.span.to_json());
    m.insert("depth".into(), JsonValue::Int(node.depth as i64));
    m.insert("materialized_path".into(), JsonValue::String(node.materialized_path.clone()));
    m.insert("on_critical_path".into(), JsonValue::Bool(node.on_critical_path));
    m.insert(
        "children".into(),
        JsonValue::Array(node.children.iter().map(node_to_json).collect()),
    );
    JsonValue::Object(m)
}

/// Detect agent-specific behavioral pathologies automatically.
fn detect_anomalies(ordered_ids: &[SpanId], by_id: &HashMap<SpanId, Span>) -> Vec<AgentAnomaly> {
    let mut anomalies = Vec::new();
    let mut tool_error_streak: HashMap<String, usize> = HashMap::new();
    let mut identical_tool_calls: HashMap<(String, Option<crate::model::ids::Hash256>), usize> =
        HashMap::new();
    let mut total_errors = 0usize;
    let mut prev_input_tokens: Option<u64> = None;
    let mut peak_input_tokens = 0u64;
    let mut escalating_turns = 0usize;

    for &sid in ordered_ids {
        let s = &by_id[&sid];
        if s.status == SpanStatus::Error {
            total_errors += 1;
        }
        if matches!(s.kind, SpanKind::Tool | SpanKind::Mcp) && !s.tool_name.is_empty() {
            if s.status == SpanStatus::Error {
                let cnt = tool_error_streak.entry(s.tool_name.clone()).or_insert(0);
                *cnt += 1;
                if *cnt == 3 {
                    anomalies.push(AgentAnomaly {
                        kind: "TOOL_RETRY_LOOP".into(),
                        severity: "HIGH".into(),
                        span_id: Some(sid),
                        message: format!(
                            "Tool '{}' failed {} consecutive times",
                            s.tool_name, *cnt
                        ),
                    });
                }
            } else {
                tool_error_streak.insert(s.tool_name.clone(), 0);
            }

            if s.tool_args_ref.is_some() {
                let c = identical_tool_calls
                    .entry((s.tool_name.clone(), s.tool_args_ref))
                    .or_insert(0);
                *c += 1;
                if *c == 3 {
                    anomalies.push(AgentAnomaly {
                        kind: "IDENTICAL_CALL_THRASHING".into(),
                        severity: "HIGH".into(),
                        span_id: Some(sid),
                        message: format!(
                            "Tool '{}' invoked 3+ times with identical arguments hash",
                            s.tool_name
                        ),
                    });
                }
            }
        }

        if s.kind == SpanKind::Llm && s.input_tokens > 0 {
            peak_input_tokens = peak_input_tokens.max(s.input_tokens);
            if let Some(prev) = prev_input_tokens
                && s.input_tokens > prev + 2000 {
                    escalating_turns += 1;
                }
            prev_input_tokens = Some(s.input_tokens);
        }
    }

    if escalating_turns >= 10 {
        anomalies.push(AgentAnomaly {
            kind: "CONTEXT_WINDOW_RUNAWAY".into(),
            severity: "MEDIUM".into(),
            span_id: None,
            message: format!(
                "Prompt context escalated rapidly across {escalating_turns} turns (peak {peak_input_tokens} input tokens)"
            ),
        });
    }

    if total_errors >= 3
        && let Some(last_id) = ordered_ids.last()
            && by_id[last_id].status == SpanStatus::Ok {
                anomalies.push(AgentAnomaly {
                    kind: "SCRAPPY_RECOVERY".into(),
                    severity: "LOW".into(),
                    span_id: Some(*last_id),
                    message: format!(
                        "Trace finished OK despite {total_errors} intermediate span errors"
                    ),
                });
            }

    anomalies
}

/// Native Structural Trajectory Pattern Matcher!
/// Syntax example:
/// - `TOOL(bash, ERROR) >> TOOL(bash){>=3}`
/// - `LLM -> TOOL(sql) >> GUARDRAIL(ERROR)`
///
/// Operators:
/// - `->` : immediately followed by in chronological span order
/// - `>>` : eventually followed by
/// - `{>=k}` / `{==k}` : repeat count quantifier on a step atom
#[derive(Debug, Clone)]
pub struct TrajectoryPattern {
    pub steps: Vec<PatternStep>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepeatSpec {
    AtLeast(usize),
    Exact(usize),
}

#[derive(Debug, Clone)]
pub struct PatternStep {
    pub kind: Option<SpanKind>,
    pub name_filter: Option<String>,
    pub status_filter: Option<SpanStatus>,
    pub repeat: RepeatSpec,
    /// Link from the PREVIOUS step to this step (`Direct` = `->`, `Eventually` = `>>`)
    pub link: PatternLink,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatternLink {
    Start,
    Direct,
    Eventually,
}

impl TrajectoryPattern {
    /// Parse a structural trajectory pattern string.
    pub fn parse(input: &str) -> crate::error::Result<Self> {
        let mut steps = Vec::new();
        let mut rest = input.trim();
        let mut next_link = PatternLink::Start;

        while !rest.is_empty() {
            // Find earliest operator `->` or `>>`
            let direct_pos = rest.find("->");
            let event_pos = rest.find(">>");
            let (atom_str, op_found) = match (direct_pos, event_pos) {
                (Some(a), Some(b)) if a < b => (&rest[..a], Some((a + 2, PatternLink::Direct))),
                (Some(_), Some(b)) => (&rest[..b], Some((b + 2, PatternLink::Eventually))),
                (Some(a), None) => (&rest[..a], Some((a + 2, PatternLink::Direct))),
                (None, Some(b)) => (&rest[..b], Some((b + 2, PatternLink::Eventually))),
                (None, None) => (rest, None),
            };

            let atom_trimmed = atom_str.trim();
            if atom_trimmed.is_empty() {
                return Err(crate::error::DbError::QueryParse(
                    "empty step atom in trajectory pattern".into(),
                ));
            }
            let step = parse_atom(atom_trimmed, next_link)?;
            steps.push(step);

            if let Some((advance, link)) = op_found {
                rest = rest[advance..].trim();
                if rest.is_empty() {
                    return Err(crate::error::DbError::QueryParse(
                        "trailing trajectory operator without following step".into(),
                    ));
                }
                next_link = link;
            } else {
                break;
            }
        }

        if steps.is_empty() {
            return Err(crate::error::DbError::QueryParse(
                "empty trajectory pattern".into(),
            ));
        }
        Ok(Self { steps })
    }

    /// Match this structural pattern against a chronological slice of spans belonging to one trace.
    pub fn matches(&self, spans: &[Span]) -> bool {
        let mut ordered: Vec<&Span> = spans.iter().collect();
        ordered.sort_by(|a, b| a.start_ns.cmp(&b.start_ns).then_with(|| a.step_index.cmp(&b.step_index)));
        self.match_from(&ordered, 0, 0)
    }

    fn match_from(&self, spans: &[&Span], step_idx: usize, span_start: usize) -> bool {
        if step_idx >= self.steps.len() {
            return true;
        }
        let step = &self.steps[step_idx];
        let (min_rep, exact) = match step.repeat {
            RepeatSpec::AtLeast(k) => (k.max(1), false),
            RepeatSpec::Exact(k) => (k.max(1), true),
        };

        match step.link {
            PatternLink::Start | PatternLink::Eventually => {
                if exact {
                    // Exact count of matching spans in the remaining sequence (or before next step)
                    let mut matched_positions = Vec::new();
                    for (i, sp) in spans.iter().enumerate().skip(span_start) {
                        if step.matches_span(sp) {
                            matched_positions.push(i);
                        }
                    }
                    if matched_positions.len() == min_rep {
                        let last_pos = matched_positions[min_rep - 1];
                        return self.match_from(spans, step_idx + 1, last_pos + 1);
                    }
                    false
                } else if min_rep == 1 {
                    for i in span_start..spans.len() {
                        if step.matches_span(spans[i]) && self.match_from(spans, step_idx + 1, i + 1)
                        {
                            return true;
                        }
                    }
                    false
                } else {
                    // Find `min_rep` matching occurrences (non-contiguous allowed for Eventually)
                    let mut matched_positions = Vec::new();
                    for i in span_start..spans.len() {
                        if step.matches_span(spans[i]) {
                            matched_positions.push(i);
                            if matched_positions.len() >= min_rep
                                && self.match_from(spans, step_idx + 1, i + 1)
                            {
                                return true;
                            }
                        }
                    }
                    false
                }
            }
            PatternLink::Direct => {
                let mut run = 0usize;
                while span_start + run < spans.len() && step.matches_span(spans[span_start + run]) {
                    run += 1;
                }
                if exact {
                    run == min_rep && self.match_from(spans, step_idx + 1, span_start + run)
                } else {
                    if run < min_rep {
                        return false;
                    }
                    for consumed in min_rep..=run {
                        if self.match_from(spans, step_idx + 1, span_start + consumed) {
                            return true;
                        }
                    }
                    false
                }
            }
        }
    }
}

impl PatternStep {
    fn matches_span(&self, s: &Span) -> bool {
        if let Some(k) = self.kind
            && s.kind != k {
                return false;
            }
        if let Some(st) = self.status_filter
            && s.status != st {
                return false;
            }
        if let Some(nf) = &self.name_filter {
            let nf_l = nf.to_ascii_lowercase();
            let matches_name = s.tool_name.to_ascii_lowercase().contains(&nf_l)
                || s.model.to_ascii_lowercase().contains(&nf_l)
                || s.name.to_ascii_lowercase().contains(&nf_l)
                || s.agent_name.to_ascii_lowercase().contains(&nf_l);
            if !matches_name {
                return false;
            }
        }
        true
    }
}

fn parse_atom(atom: &str, link: PatternLink) -> crate::error::Result<PatternStep> {
    let mut main_part = atom;
    let mut repeat = RepeatSpec::AtLeast(1);

    if let Some(b_start) = atom.find('{') {
        let rel_end = atom[b_start + 1..].find('}').ok_or_else(|| {
            crate::error::DbError::QueryParse(format!("unclosed quantifier in '{atom}'"))
        })?;
        let b_end = b_start + 1 + rel_end;
        let q = atom[b_start + 1..b_end].trim();
        let (is_exact, num_str) = if let Some(rest) = q.strip_prefix("==") {
            (true, rest.trim())
        } else if let Some(rest) = q.strip_prefix(">=") {
            (false, rest.trim())
        } else {
            (false, q)
        };
        let n = num_str.parse::<usize>().map_err(|_| {
            crate::error::DbError::QueryParse(format!("invalid quantifier '{q}'"))
        })?;
        repeat = if is_exact {
            RepeatSpec::Exact(n)
        } else {
            RepeatSpec::AtLeast(n)
        };
        main_part = atom[..b_start].trim();
    }

    let (kind_str, args_str) = if let Some(p_start) = main_part.find('(') {
        let p_end = main_part.rfind(')').ok_or_else(|| {
            crate::error::DbError::QueryParse(format!("unclosed '(' in '{atom}'"))
        })?;
        if p_end <= p_start {
            return Err(crate::error::DbError::QueryParse(format!(
                "misordered parentheses in '{atom}'"
            )));
        }
        (main_part[..p_start].trim(), Some(main_part[p_start + 1..p_end].trim()))
    } else {
        (main_part.trim(), None)
    };

    let kind = if kind_str == "*" || kind_str.eq_ignore_ascii_case("ANY") {
        None
    } else {
        Some(SpanKind::from_str_loose(kind_str))
    };

    let mut name_filter = None;
    let mut status_filter = None;

    if let Some(args) = args_str {
        for part in args.split(',') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            if let Some((k, v)) = p.split_once('=') {
                let k_l = k.trim().to_ascii_lowercase();
                let v_clean = v.trim().trim_matches('\'').trim_matches('"');
                if k_l == "status" {
                    status_filter = Some(SpanStatus::from_str_loose(v_clean));
                } else {
                    name_filter = Some(v_clean.to_string());
                }
            } else {
                let upper = p.to_ascii_uppercase();
                if matches!(upper.as_str(), "OK" | "ERROR" | "UNSET") {
                    status_filter = Some(SpanStatus::from_str_loose(&upper));
                } else {
                    name_filter = Some(p.trim_matches('\'').trim_matches('"').to_string());
                }
            }
        }
    }

    Ok(PatternStep {
        kind,
        name_filter,
        status_filter,
        repeat,
        link,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_trajectory_pattern_matching() {
        let tid = TraceId::new_random();
        let mk = |step: u32, kind: SpanKind, tool: &str, status: SpanStatus| {
            let mut s = Span::default();
            s.trace_id = tid;
            s.span_id = SpanId::new_random();
            s.step_index = step;
            s.start_ns = (step as u64) * 1000;
            s.end_ns = s.start_ns + 500;
            s.kind = kind;
            s.tool_name = tool.into();
            s.status = status;
            s
        };
        let spans = vec![
            mk(0, SpanKind::Agent, "", SpanStatus::Ok),
            mk(1, SpanKind::Llm, "", SpanStatus::Ok),
            mk(2, SpanKind::Tool, "bash", SpanStatus::Error),
            mk(3, SpanKind::Llm, "", SpanStatus::Ok),
            mk(4, SpanKind::Tool, "bash", SpanStatus::Error),
            mk(5, SpanKind::Tool, "bash", SpanStatus::Ok),
            mk(6, SpanKind::Tool, "bash", SpanStatus::Ok),
        ];

        let p1 = TrajectoryPattern::parse("TOOL(bash, ERROR) >> TOOL(bash){>=3}").unwrap();
        assert!(p1.matches(&spans));

        let p2 = TrajectoryPattern::parse("LLM -> TOOL(bash, ERROR)").unwrap();
        assert!(p2.matches(&spans));

        let p3 = TrajectoryPattern::parse("TOOL(sql) >> GUARDRAIL(ERROR)").unwrap();
        assert!(!p3.matches(&spans));
    }
}
