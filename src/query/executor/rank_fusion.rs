//! Rank hybrid expressions after visibility and WHERE filtering, before
//! grouping, projection, ORDER BY and LIMIT. The bounded top-k plan keeps
//! its own cache for the one expression it can answer.
use super::*;
use crate::storage::fulltext::{DEFAULT_RRF_K, compute_rrf_score};

const ROW_INDEX: &str = "\0trajectdb_rrf_row";

#[derive(Clone, Copy)]
enum Leg {
    Lexical,
    Distance,
    Dot,
}

fn leg(expr: &Expr) -> Option<Leg> {
    match expr {
        Expr::Cast { expr, .. } => leg(expr),
        Expr::Function { name, .. } => match name.as_str() {
            "BM25" | "BM25_SCORE" => Some(Leg::Lexical),
            "COSINE_DISTANCE"
            | "COSINEDISTANCE"
            | "L2_DISTANCE"
            | "L2DISTANCE"
            | "EUCLIDEAN_DISTANCE"
            | "NEGATIVE_INNER_PRODUCT" => Some(Leg::Distance),
            "DOT_PRODUCT" | "DOTPRODUCT" | "INNER_PRODUCT" => Some(Leg::Dot),
            _ => None,
        },
        _ => None,
    }
}

pub(super) fn uses_scores(args: &[Expr]) -> bool {
    args.iter().take(2).any(|e| leg(e).is_some())
}

fn resolve<'a>(stmt: &'a SelectStmt, mut e: &'a Expr) -> &'a Expr {
    for _ in 0..stmt.projections.len() {
        let Expr::Column(name) = e else { break };
        let Some(next) = stmt.projections.iter().find_map(|p| match p {
            SelectItem::Expr {
                expr,
                alias: Some(alias),
            } if alias.eq_ignore_ascii_case(name) => Some(expr),
            _ => None,
        }) else {
            break;
        };
        e = next;
    }
    e
}

pub(super) fn calls(stmt: &SelectStmt) -> HashMap<String, Vec<Expr>> {
    let mut calls = HashMap::new();
    let mut collect = |expr: &Expr| {
        visit_search_functions(expr, &mut |name, args| {
            if !matches!(name, "RRF" | "RECIPROCAL_RANK_FUSION") {
                return;
            }
            if !args.iter().take(2).any(|e| leg(resolve(stmt, e)).is_some()) {
                return;
            }
            calls
                .entry(format!("{args:?}"))
                .or_insert_with(|| args.iter().map(|e| resolve(stmt, e).clone()).collect());
        });
    };
    for p in &stmt.projections {
        if let SelectItem::Expr { expr, .. } = p {
            collect(expr);
        }
    }
    for ob in &stmt.order_by {
        if let Some(e) = &ob.expr {
            collect(e);
        }
    }
    if let Some(h) = &stmt.having {
        collect(h);
    }
    for e in &stmt.group_by_exprs {
        collect(e);
    }
    if let Some((_, keys)) = &stmt.limit_by {
        for e in keys {
            collect(e);
        }
    }
    calls
}

pub(super) fn value(ctx: &EvalContext, args: &[Expr], row: &RowMap) -> Option<f64> {
    value_of(ctx, &format!("{args:?}"), row)
}

/// Fused score of `row` for a call by its key in [`calls`].
pub(super) fn value_of(ctx: &EvalContext, call: &str, row: &RowMap) -> Option<f64> {
    let cache = ctx.extras.as_deref()?.ranked_rrf.as_deref()?;
    let values = cache.get(call)?;
    let i = row.get(ROW_INDEX)?.as_u64()? as usize;
    values.get(i).copied()
}

#[inline(never)]
pub(super) fn prepare(
    stmt: &SelectStmt,
    rows: &mut [RowMap],
    ctx: &EvalContext,
    qctx: Option<&QueryExecutionContext>,
) -> Result<Option<EvalContext>> {
    let calls = calls(stmt);
    if calls.is_empty() || rows.is_empty() {
        return Ok(None);
    }
    if let Some(q) = qctx {
        q.check()?;
        // Row index, both sort buffers and rank vectors, and retained scores.
        q.reserve_memory(rows.len().saturating_mul(320 + 8 * calls.len()))?;
    }
    let mut scores = HashMap::new();
    for (key, args) in calls {
        let (Some(first), Some(second)) = (args.first().and_then(leg), args.get(1).and_then(leg))
        else {
            return Err(DbError::InvalidArgument(
                "RRF needs one BM25 score and one vector distance or dot product".into(),
            ));
        };
        if !matches!(
            (first, second),
            (Leg::Lexical, Leg::Distance | Leg::Dot) | (Leg::Distance | Leg::Dot, Leg::Lexical)
        ) || args.len() > 5
        {
            return Err(DbError::InvalidArgument(
                "RRF needs one BM25 score and one vector leg, optionally k and two weights".into(),
            ));
        }
        let mut queries = Vec::new();
        for e in &args[..2] {
            collect_span_bm25_calls_in_expr(e, &mut queries);
        }
        if queries.len() != 1
            || !ctx
                .extras
                .as_deref()
                .and_then(|e| e.span_bm25_stats.as_deref())
                .is_some_and(|m| m.contains_key(&(queries[0].0.clone(), queries[0].2.clone())))
        {
            return Err(DbError::InvalidArgument(
                "RRF requires a literal BM25 query and a rankable corpus".into(),
            ));
        }
        let mut ranks = vec![[None; 2]; rows.len()];
        for (index, kind) in [first, second].into_iter().enumerate() {
            let mut hits = Vec::new();
            for (i, row) in rows.iter().enumerate() {
                if let Some(q) = qctx {
                    q.check()?;
                }
                let Some(value) = eval_expr(&args[index], row, ctx)
                    .as_f64()
                    .filter(|v| v.is_finite())
                else {
                    continue;
                };
                // Match the f32 distance and (trace_id,span_id) tie-break of fuse_hybrid_rrf.
                let sort = match kind {
                    Leg::Lexical if value <= 0.0 => continue,
                    Leg::Lexical => -value,
                    Leg::Distance => (value as f32) as f64,
                    Leg::Dot => -(value as f32) as f64,
                };
                if !sort.is_finite() {
                    continue;
                }
                let tid = row
                    .get("trace_id")
                    .and_then(JsonValue::as_str)
                    .map_or(TraceId::ZERO, |s| TraceId::parse_lossless(s).0);
                let sid = row
                    .get("span_id")
                    .and_then(JsonValue::as_str)
                    .map_or(SpanId::ZERO, |s| SpanId::parse_lossless(s).0);
                hits.push((sort, tid.0, sid.0, i));
            }
            hits.sort_unstable_by(|a, b| {
                a.0.total_cmp(&b.0)
                    .then_with(|| (a.1, a.2, a.3).cmp(&(b.1, b.2, b.3)))
            });
            for (rank, (_, _, _, i)) in hits.into_iter().enumerate() {
                ranks[i][index] = Some(rank + 1);
            }
        }
        let mut values = Vec::with_capacity(rows.len());
        for (row, [a, b]) in rows.iter().zip(ranks) {
            let param = |i: usize, default: f64| {
                args.get(i)
                    .and_then(|e| eval_expr(e, row, ctx).as_f64())
                    .filter(|v| v.is_finite() && *v >= 0.0)
                    .unwrap_or(default)
            };
            values.push(compute_rrf_score(
                a,
                b,
                param(2, DEFAULT_RRF_K),
                param(3, 1.),
                param(4, 1.),
            ));
        }
        scores.insert(key, values);
    }
    if let Some(err) = ctx.take_eval_error() {
        return Err(err);
    }
    for (i, row) in rows.iter_mut().enumerate() {
        row.insert(ROW_INDEX.into(), JsonValue::Int(i as i64));
    }
    let mut ranked = ctx.clone();
    ranked
        .extras
        .get_or_insert_with(Default::default)
        .ranked_rrf = Some(Arc::new(scores));
    Ok(Some(ranked))
}
