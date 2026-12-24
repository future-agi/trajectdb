//! TRA-8 route proof for `spans` hybrid search with correlated subqueries and runtime errors.
//!
//! `execute_select_leaf_inner` tries the SQL vector top-k snapshot route (`vector_topk::plan`)
//! before the cost-based hybrid route (`try_execute_cbo_hybrid_search`). The snapshot route takes
//! `COSINE_DISTANCE(embedding, ..)` and `RRF(BM25_SCORE(..), COSINE_DISTANCE(embedding, ..)) DESC`
//! orders. A `BM25_SCORE(..) DESC`-only order has no vector column, so the snapshot route declines
//! it. The cost-based route declines a BM25-only or RRF order when RLS is active (a non-superuser
//! role, or any RLS policy) and the query has a WHERE clause, because its BM25 statistics must
//! come from the whole RLS-visible corpus; the generic path then answers. For an admin caller with
//! no RLS policy, the cost-based route answers the BM25-only query with a WHERE clause used below.
//! `QueryExecutionContext::exec_stats` counts, per query, which route answered. The role-side
//! tests below cover the vector top-k route and the generic path; the admin test covers the
//! cost-based route. Each assertion names the route that ran and shows that the path fails closed
//! (no rows, an error) instead of swallowing the error.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::query::executor::{execute_statement_with_ctx, QueryExecutionContext, QueryResult};
use trajectdb::query::parser::parse_query;

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(prefix: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("trajectdb_tra08_route_{prefix}_{pid}_{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn vec128_json(v0: f32, v1: f32) -> String {
    let mut parts = Vec::with_capacity(128);
    parts.push(format!("{v0:.6}"));
    parts.push(format!("{v1:.6}"));
    for _ in 2..128 {
        parts.push("0.0".to_string());
    }
    format!("[{}]", parts.join(","))
}

/// Ingest one span with a 128-dim embedding and return its span id (hex).
fn ingest_span(db: &TrajectDb, name: &str, step: u32, input: &str, v1: f32) -> String {
    let span_id = SpanId::new_random().to_hex();
    let emb = vec128_json(1.0, v1);
    let raw = format!(
        r#"{{"trace_id":"{}","span_id":"{span_id}","name":"{name}","kind":"LLM","status":"OK","step_index":{step},"input":"{input}","start_ns":{},"end_ns":{},"embedding":{emb}}}"#,
        TraceId::new_random().to_hex(),
        1_700_000_000_000_000_000u64 + step as u64 * 1_000_000,
        1_700_000_000_001_000_000u64 + step as u64 * 1_000_000,
    );
    let sp = Span::from_json(&trajectdb::codec::json::parse(&raw).unwrap()).unwrap();
    db.ingest_span(sp).unwrap();
    span_id
}

/// Run `sql` as `role` with a fresh context and return the result (errors as text) plus the
/// per-query route counters `(vector_topk_routes, cbo_hybrid_routes)`.
fn run_routed(db: &TrajectDb, sql: &str, role: Option<&str>) -> (Result<QueryResult, String>, (u64, u64)) {
    let qctx = QueryExecutionContext::default();
    let res = execute_statement_with_ctx(db, parse_query(sql).unwrap(), role, "__default__", &qctx)
        .map_err(|e| e.to_string());
    let routes = (
        qctx.exec_stats.vector_topk_routes(),
        qctx.exec_stats.cbo_hybrid_routes(),
    );
    (res, routes)
}

const VECTOR_TOPK: (u64, u64) = (1, 0);
/// The cost-based hybrid route answers (admin BM25-only query with a WHERE, no RLS policy).
const CBO_HYBRID: (u64, u64) = (0, 1);
/// Neither hybrid route: the generic executor answers (non-admin BM25-only query with a WHERE).
const GENERIC: (u64, u64) = (0, 0);

#[test]
fn tra08_route_proof_correlated_subquery_denial_fails_closed_on_vector_topk_and_generic_routes() {
    let g = DirGuard(temp_dir("rbac"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    db.query("CREATE TABLE secret (id Int64) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db.custom_tables()
        .insert_json_each_row_columnar("secret", b"{\"id\":1}\n{\"id\":2}\n")
        .unwrap();
    db.custom_tables().flush_table("secret").unwrap();

    let mut span_ids = Vec::new();
    for step in 1u32..=3 {
        span_ids.push(ingest_span(
            &db,
            &format!("sp-{step}"),
            step,
            "alpha query token",
            step as f32 * 0.1,
        ));
    }
    db.flush().unwrap();
    db.query("CREATE ROLE span_reader").unwrap();
    db.query("GRANT SELECT ON spans TO span_reader").unwrap();

    let qvec = vec128_json(1.0, 0.0);
    let not_exists = "NOT EXISTS (SELECT 1 FROM secret s WHERE s.id = spans.step_index)";
    let cases = [
        (
            "COSINE_DISTANCE",
            format!(
                "SELECT span_id FROM spans WHERE {not_exists} ORDER BY COSINE_DISTANCE(embedding, {qvec}) LIMIT 10"
            ),
            VECTOR_TOPK,
        ),
        (
            "RRF",
            format!(
                "SELECT span_id, RRF(BM25_SCORE('alpha'), COSINE_DISTANCE(embedding, {qvec})) AS sc FROM spans WHERE {not_exists} ORDER BY RRF(BM25_SCORE('alpha'), COSINE_DISTANCE(embedding, {qvec})) DESC LIMIT 10"
            ),
            VECTOR_TOPK,
        ),
        (
            "BM25_SCORE",
            format!(
                "SELECT span_id FROM spans WHERE {not_exists} ORDER BY BM25_SCORE('alpha') DESC LIMIT 10"
            ),
            GENERIC,
        ),
    ];

    // Denied: every route must surface the inner permission error, never an empty-set answer.
    for (label, sql, want_route) in &cases {
        let (res, route) = run_routed(&db, sql, Some("span_reader"));
        assert_eq!(
            route, *want_route,
            "{label}: (vector_topk, cbo_hybrid) route counters while denied"
        );
        let err = res.expect_err(&format!(
            "{label}: correlated subquery on a denied table must fail closed"
        ));
        assert!(
            err.to_ascii_lowercase().contains("permission denied"),
            "{label}: unexpected error: {err}"
        );
    }

    // Granted: the same routes answer, and NOT EXISTS keeps only step_index = 3 (secret has 1, 2).
    db.query("GRANT SELECT ON secret TO span_reader").unwrap();
    for (label, sql, want_route) in &cases {
        let (res, route) = run_routed(&db, sql, Some("span_reader"));
        assert_eq!(
            route, *want_route,
            "{label}: (vector_topk, cbo_hybrid) route counters after GRANT"
        );
        let res = res.unwrap_or_else(|e| panic!("{label}: query must succeed after GRANT: {e}"));
        assert_eq!(res.rows.len(), 1, "{label}: only step_index = 3 survives NOT EXISTS");
        assert_eq!(
            res.rows[0][0].as_str(),
            Some(span_ids[2].as_str()),
            "{label}: surviving row must be the step_index = 3 span"
        );
    }
}

#[test]
fn tra08_route_proof_runtime_regex_error_fails_closed_on_vector_topk_and_generic_routes() {
    let g = DirGuard(temp_dir("regex"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    for i in 0u32..6 {
        let name = if i == 2 {
            "[unclosed".to_string()
        } else {
            format!("ok-span-{i}")
        };
        ingest_span(&db, &name, i, "alpha beta gamma", i as f32 * 0.05);
    }
    db.flush().unwrap();
    db.query("CREATE ROLE span_reader").unwrap();
    db.query("GRANT SELECT ON spans TO span_reader").unwrap();

    let qvec = vec128_json(1.0, 0.0);
    let orders = [
        (
            "COSINE_DISTANCE",
            format!("ORDER BY COSINE_DISTANCE(embedding, {qvec}) LIMIT 10"),
            VECTOR_TOPK,
        ),
        (
            "RRF",
            format!(
                "ORDER BY RRF(BM25_SCORE('alpha'), COSINE_DISTANCE(embedding, {qvec})) DESC LIMIT 10"
            ),
            VECTOR_TOPK,
        ),
        (
            "BM25_SCORE",
            "ORDER BY BM25_SCORE('alpha') DESC LIMIT 10".to_string(),
            GENERIC,
        ),
    ];

    for (label, order, want_route) in &orders {
        // `name` is the regex pattern, so the invalid `[unclosed` row fails at run time.
        let sql = format!("SELECT span_id FROM spans WHERE match('abc', name) {order}");
        let (res, route) = run_routed(&db, &sql, Some("span_reader"));
        assert_eq!(route, *want_route, "{label}: (vector_topk, cbo_hybrid) route counters");
        let err = res.expect_err(&format!(
            "{label}: invalid per-row regex must fail closed on its hybrid route"
        ));
        let msg = err.to_ascii_lowercase();
        assert!(
            msg.contains("regex") || msg.contains("unclosed") || msg.contains("invalid"),
            "{label}: unexpected error: {err}"
        );

        // Control: excluding the malformed pattern succeeds on the same route.
        let ok_sql = format!(
            "SELECT span_id FROM spans WHERE name != '[unclosed' AND match('ok-span-1', name) {order}"
        );
        let (ok, ok_route) = run_routed(&db, &ok_sql, Some("span_reader"));
        assert_eq!(ok_route, *want_route, "{label}: control route counters");
        let ok = ok.unwrap_or_else(|e| panic!("{label}: control query must succeed: {e}"));
        assert_eq!(ok.rows.len(), 1, "{label}: control must match only ok-span-1");
    }
}

#[test]
fn tra08_route_proof_admin_bm25_regex_error_fails_closed_on_cbo_hybrid_route() {
    let g = DirGuard(temp_dir("cbo_regex"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    for i in 0u32..6 {
        let name = if i == 2 {
            "[unclosed".to_string()
        } else {
            format!("ok-span-{i}")
        };
        ingest_span(&db, &name, i, "alpha beta gamma", i as f32 * 0.05);
    }
    db.flush().unwrap();

    // Admin caller (no role) and no RLS policy: RLS is not active, so the cost-based route keeps
    // this BM25-only order with a WHERE clause instead of declining it to the generic path.
    let order = "ORDER BY BM25_SCORE('alpha') DESC LIMIT 10";
    // `name` is the regex pattern, so the invalid `[unclosed` row fails at run time while the
    // cost-based route evaluates the WHERE clause.
    let sql = format!("SELECT span_id FROM spans WHERE match('abc', name) {order}");
    let (res, route) = run_routed(&db, &sql, None);
    assert_eq!(
        route, CBO_HYBRID,
        "admin BM25_SCORE: (vector_topk, cbo_hybrid) route counters"
    );
    let err = res.expect_err(
        "admin BM25_SCORE: invalid per-row regex must fail closed on the cost-based hybrid route",
    );
    let msg = err.to_ascii_lowercase();
    assert!(
        msg.contains("regex") || msg.contains("unclosed") || msg.contains("invalid"),
        "admin BM25_SCORE: unexpected error: {err}"
    );

    // Control: excluding the malformed pattern succeeds on the same route.
    let ok_sql = format!(
        "SELECT span_id FROM spans WHERE name != '[unclosed' AND match('ok-span-1', name) {order}"
    );
    let (ok, ok_route) = run_routed(&db, &ok_sql, None);
    assert_eq!(ok_route, CBO_HYBRID, "admin BM25_SCORE: control route counters");
    let ok = ok.unwrap_or_else(|e| panic!("admin BM25_SCORE: control query must succeed: {e}"));
    assert_eq!(ok.rows.len(), 1, "admin BM25_SCORE: control must match only ok-span-1");
}

#[test]
fn index_answers_with_other_widths() {
    use trajectdb::model::span::SpanKind;
    use trajectdb::storage::ivf_vector::{IvfBuildConfig, IvfVectorItem};

    let run_case = |prefix: &str, include_1024: bool| {
        let dir = temp_dir(prefix);
        let _guard = DirGuard(dir.clone());
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

        let mut ivf_items = Vec::with_capacity(100);
        for i in 0..100usize {
            let mut emb = vec![0.0f32; 768];
            emb[0] = 1.0;
            emb[1] = (i as f32) * 0.01;
            let sp = Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: format!("sp768_{i:03}"),
                kind: SpanKind::Llm,
                start_ns: 1_700_000_000_000_000_000 + (i as u64) * 1_000,
                end_ns: 1_700_000_000_000_000_500 + (i as u64) * 1_000,
                embedding: Some(emb.clone()),
                ..Span::default()
            };
            ivf_items.push(IvfVectorItem {
                trace_id: sp.trace_id,
                span_id: sp.span_id,
                vector: emb,
                tenant_id: String::new(),
            });
            db.ingest_span(sp).unwrap();
        }
        if include_1024 {
            for i in 0..20usize {
                let mut emb = vec![0.0f32; 1024];
                emb[0] = 1.0;
                emb[2] = (i as f32) * 0.02;
                let sp = Span {
                    trace_id: TraceId::new_random(),
                    span_id: SpanId::new_random(),
                    name: format!("sp1024_{i:02}"),
                    kind: SpanKind::Llm,
                    start_ns: 1_700_000_001_000_000_000 + (i as u64) * 1_000,
                    end_ns: 1_700_000_001_000_000_500 + (i as u64) * 1_000,
                    embedding: Some(emb),
                    ..Span::default()
                };
                db.ingest_span(sp).unwrap();
            }
        }
        // One LLM span with text only (gets an automatic 128-wide sketch under default config).
        let text_only = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "llm_text_only".into(),
            kind: SpanKind::Llm,
            output_text: "telemetry summary complete".into(),
            start_ns: 1_700_000_002_000_000_000,
            end_ns: 1_700_000_002_000_000_500,
            embedding: None,
            ..Span::default()
        };
        db.ingest_span(text_only).unwrap();
        db.flush().unwrap();

        db.build_ivf_vector_index(
            &ivf_items,
            &IvfBuildConfig {
                dim: 768,
                nlist: 4,
                ..IvfBuildConfig::default()
            },
        )
        .unwrap();

        let mut qparts = vec!["0.0"; 768];
        qparts[0] = "1.0";
        let sql = format!(
            "SELECT name FROM spans ORDER BY cosineDistance(embedding, [{}]) ASC LIMIT 10",
            qparts.join(",")
        );
        let qctx = QueryExecutionContext::default();
        let res = execute_statement_with_ctx(&db, parse_query(&sql).unwrap(), None, "__default__", &qctx)
            .unwrap();
        assert_eq!(res.rows.len(), 10, "{prefix}: expected 10 rows");
        assert_eq!(
            qctx.exec_stats.vector_topk_routes(),
            1,
            "{prefix}: expected vector_topk route"
        );
        assert_eq!(
            qctx.exec_stats.vector_index_answers(),
            1,
            "{prefix}: IVF index must answer even when sketches/other widths exist"
        );
        assert!(
            res.extra_json.is_none(),
            "{prefix}: index-answered query should not build partial coverage metadata, got {:?}",
            res.extra_json
        );
        let names: Vec<&str> = res
            .rows
            .iter()
            .filter_map(|r| r.first().and_then(|v| v.as_str()))
            .collect();
        let expected: Vec<String> = (0..10).map(|i| format!("sp768_{i:03}")).collect();
        let expected_refs: Vec<&str> = expected.iter().map(String::as_str).collect();
        assert_eq!(names, expected_refs, "{prefix}: top-10 nearest 768-wide spans must be exact");
    };

    run_case("with_1024_and_sketch", true);
    run_case("sketch_only_other_width", false);
}
