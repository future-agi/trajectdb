//! Route proof for `spans` hybrid search with correlated subqueries and runtime errors.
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

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::query::executor::{execute_statement_with_ctx, QueryExecutionContext, QueryResult};
use trajectdb::query::parser::parse_query;
use trajectdb::storage::columnar_seg::thread_decoded_span_rows;
use trajectdb::storage::ivf_vector::{IvfBuildConfig, IvfVectorItem};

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
    let dir = std::env::temp_dir().join(format!("trajectdb_route_{prefix}_{pid}_{n}"));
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
fn route_proof_correlated_subquery_denial_fails_closed_on_vector_topk_and_generic_routes() {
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
fn route_proof_runtime_regex_error_fails_closed_on_vector_topk_and_generic_routes() {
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
fn route_proof_admin_bm25_regex_error_fails_closed_on_cbo_hybrid_route() {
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

/// Rows of `sql` (first column as text) and how often the attached IVF index answered it. Every
/// statement here takes the SQL vector top-k route.
fn top_ids(db: &TrajectDb, sql: &str, role: Option<&str>) -> (Vec<String>, u64) {
    let qctx = QueryExecutionContext::default();
    let res = execute_statement_with_ctx(db, parse_query(sql).unwrap(), role, "__default__", &qctx)
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
    assert_eq!(qctx.exec_stats.vector_topk_routes(), 1, "{sql}");
    let ids = res
        .rows
        .iter()
        .map(|r| r[0].as_str().unwrap().to_string())
        .collect();
    (ids, qctx.exec_stats.vector_index_answers())
}

fn open_plain(dir: &std::path::Path) -> TrajectDb {
    let mut cfg = DbConfig::new(dir);
    cfg.enable_query_cache = false;
    cfg.auto_sketch_embeddings = false;
    TrajectDb::open(cfg).unwrap()
}

/// A span `rank` steps away from the query vector `[1, 0, 0, 0]`: a higher rank is farther.
fn ranked_span(rank: usize, name: &str, attrs: &[(&str, JsonValue)]) -> Span {
    let angle = rank as f32 * 0.001;
    let start_ns = 1_700_000_000_000_000_000 + rank as u64 * 1_000;
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: name.into(),
        embedding: Some(vec![angle.cos(), angle.sin(), 0.0, 0.0]),
        attributes: attrs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
        start_ns,
        end_ns: start_ns + 500,
        ..Span::default()
    }
}

/// Write `spans`, flush them and build an index of all their vectors.
fn ingest_and_index(db: &TrajectDb, spans: Vec<Span>, nlist: usize) {
    let items: Vec<IvfVectorItem> = spans
        .iter()
        .map(|sp| IvfVectorItem {
            trace_id: sp.trace_id,
            span_id: sp.span_id,
            vector: sp.embedding.clone().unwrap(),
            tenant_id: String::new(),
        })
        .collect();
    db.ingest_spans(spans).unwrap();
    db.flush().unwrap();
    let cfg = IvfBuildConfig {
        dim: 4,
        nlist,
        ..IvfBuildConfig::default()
    };
    db.build_ivf_vector_index(&items, &cfg).unwrap();
}

fn text(v: &str) -> JsonValue {
    JsonValue::String(v.into())
}

const NEAREST: &str = "ORDER BY COSINE_DISTANCE(embedding, [1, 0, 0, 0]) LIMIT";

#[test]
fn filtered_and_rls_sql_vector_search_avoids_decoding_filtered_out_rows() {
    let g = DirGuard(temp_dir("prefilter"));
    let db = open_plain(&g.0);

    // 40 spans of one tenant with 256 KiB of output and 6 small ones of another, in one file.
    let heavy_payload = "H".repeat(256 * 1024);
    let mut spans = Vec::new();
    for i in 0..40usize {
        let mut sp = ranked_span(i * 50, &format!("heavy_{i}"), &[("org_id", text("heavy"))]);
        sp.user_id = "user_heavy".into();
        sp.output_text = format!("{heavy_payload}_{i}");
        spans.push(sp);
    }
    for i in 0..6usize {
        let mut sp = ranked_span(i * 120 + 20, &format!("light_{i}"), &[("org_id", text("light"))]);
        sp.user_id = "user_light".into();
        sp.output_text = format!("small_{i}");
        spans.push(sp);
    }
    ingest_and_index(&db, spans, 4);
    db.query("CREATE ROLE role_light").unwrap();
    db.query("GRANT SELECT ON spans TO role_light").unwrap();
    db.query("CREATE POLICY p_light ON spans FOR role_light USING (org_id = 'light')")
        .unwrap();

    let run = |sql: &str, role: Option<&str>, budget: usize| {
        let qctx = QueryExecutionContext::new(None, budget, None);
        let decoded = thread_decoded_span_rows();
        execute_statement_with_ctx(&db, parse_query(sql).unwrap(), role, "", &qctx).map(|res| {
            let names: Vec<String> =
                res.rows.iter().map(|r| r[0].as_str().unwrap().to_string()).collect();
            (names, thread_decoded_span_rows() - decoded)
        })
    };
    let want: Vec<String> = (0..5).map(|i| format!("light_{i}")).collect();
    let tight = 192 * 1024;
    let by_where = format!("SELECT name FROM spans WHERE user_id = 'user_light' {NEAREST} 5");
    let by_policy = format!("SELECT name FROM spans {NEAREST} 5");
    for (sql, role) in [(&by_where, None), (&by_policy, Some("role_light"))] {
        let (names, decoded) = run(sql, role, tight).expect("other tenants' rows are not loaded");
        assert_eq!(names, want, "{sql}");
        // The 6 matching rows for the ranking, then the 5 winners.
        assert_eq!(decoded, 11, "{sql}: no other row is decoded");
    }

    // Rows that match are loaded and still count against the budget.
    let heavy = format!("SELECT name FROM spans WHERE user_id = 'user_heavy' {NEAREST} 5");
    assert!(run(&heavy, None, tight).is_err());
    assert_eq!(run(&heavy, None, 4 * 1024 * 1024).unwrap().0.len(), 5);
}

#[test]
fn filtered_and_rls_sql_vector_search_uses_ivf_index_on_broad_filters() {
    let g = DirGuard(temp_dir("broad"));
    let mut cfg = DbConfig::new(&g.0);
    cfg.enable_query_cache = false;
    cfg.auto_sketch_embeddings = false;
    cfg.encryption_key = Some([0x42; 32]);
    let db = TrajectDb::open(cfg).unwrap();

    // Two tenants with 350 spans each, ranks taken in turn.
    let spans: Vec<Span> = (0..700usize)
        .map(|i| {
            let org = if i % 2 == 0 { "alpha" } else { "beta" };
            ranked_span(i, &format!("row_{i}"), &[("org_id", text(org))])
        })
        .collect();
    let first = spans[0].span_id.to_hex();
    ingest_and_index(&db, spans, 8);
    db.query("CREATE ROLE role_alpha").unwrap();
    db.query("GRANT SELECT ON spans TO role_alpha").unwrap();
    db.query("CREATE POLICY p_alpha ON spans FOR role_alpha USING (org_id = 'alpha')")
        .unwrap();

    let by_where = format!("SELECT name FROM spans WHERE org_id = 'alpha' {NEAREST} 5");
    let by_policy = format!("SELECT name FROM spans {NEAREST} 5");
    let names = |ranks: [usize; 5]| ranks.map(|i| format!("row_{i}")).to_vec();
    for (sql, role) in [(&by_where, None), (&by_policy, Some("role_alpha"))] {
        assert_eq!(top_ids(&db, sql, role), (names([0, 2, 4, 6, 8]), 1), "{sql}");
        let plan = db.query_as_role(&format!("EXPLAIN {sql}"), role).unwrap();
        let plan = plan.text_output.unwrap_or_default();
        assert!(plan.contains("tiv2=true"), "EXPLAIN names the index: {plan}");
    }

    // An erased span is gone, and the index still answers.
    db.query(&format!("DELETE FROM spans WHERE span_id = '{first}'"))
        .unwrap();
    db.vacuum().unwrap();
    for (sql, role) in [(&by_where, None), (&by_policy, Some("role_alpha"))] {
        assert_eq!(top_ids(&db, sql, role).0, names([2, 4, 6, 8, 10]), "{sql}");
    }
}

#[test]
fn filtered_ivf_multi_attr_tenant_mixed_case_rls_and_zero_surviving_telemetry() {
    let g = DirGuard(temp_dir("multi_attr"));
    let db = open_plain(&g.0);

    // Every span has the same project and one of two organisations. The attributes `TenantCode`
    // (mixed case), `attributes.tier_num` (a dot in the name) and `prompt_version` (a number)
    // tell the organisations apart as well, for policies that a stored column cannot answer.
    let attrs = |target: bool| {
        let number = if target { 7 } else { 9 };
        [
            ("project_id", text("shared")),
            ("org_id", text(if target { "target" } else { "other" })),
            ("TenantCode", text(if target { "alpha" } else { "beta" })),
            ("attributes.tier_num", JsonValue::Int(number)),
            ("prompt_version", JsonValue::Int(number)),
        ]
    };
    let spans = (0..700usize)
        .map(|i| ranked_span(i, &format!("row_{i}"), &attrs(i % 2 == 0)))
        .collect();
    ingest_and_index(&db, spans, 8);
    // Newer rows of the target, farther away than all others: more than the LIMIT.
    for i in 0..6usize {
        db.ingest_span(ranked_span(1_500 + i, "mem_far", &attrs(true))).unwrap();
    }

    let want: Vec<String> = (0..5).map(|i| format!("row_{}", 2 * i)).collect();
    let by_org = format!("SELECT name FROM spans WHERE org_id = 'target' {NEAREST} 5");
    assert_eq!(top_ids(&db, &by_org, None), (want.clone(), 1));
    let by_missing = format!("SELECT name FROM spans WHERE org_id = 'missing' {NEAREST} 5");
    assert_eq!(top_ids(&db, &by_missing, None), (vec![], 0), "no row passes, no index search");

    for (role, column, value) in [
        ("role_mixed_case", "TenantCode", "alpha"),
        ("role_dotted", "'attributes.tier_num'", "7"),
        ("role_number", "prompt_version", "7"),
    ] {
        db.query(&format!("CREATE ROLE {role}")).unwrap();
        db.query(&format!("GRANT SELECT ON spans TO {role}")).unwrap();
        db.query(&format!("CREATE POLICY p_{role} ON spans FOR {role} USING ({column} = '{value}')"))
            .unwrap();
        let sql = format!("SELECT name FROM spans {NEAREST} 5");
        assert_eq!(top_ids(&db, &sql, Some(role)), (want.clone(), 1), "{role}");
    }
}

#[test]
fn sql_vector_topk_keeps_ivf_active_during_live_ingest() {
    let g = DirGuard(temp_dir("live_ingest"));
    let db = open_plain(&g.0);
    let spans = (0..64usize)
        .map(|i| ranked_span(i * 10 + 5, &format!("old_{i}"), &[]))
        .collect();
    ingest_and_index(&db, spans, 4);

    let sql = format!("SELECT name FROM spans {NEAREST} 3");
    let names = |n: [&str; 3]| n.map(String::from).to_vec();
    assert_eq!(top_ids(&db, &sql, None), (names(["old_0", "old_1", "old_2"]), 1));
    // New spans are found in the memtable and in a file the index does not cover, each time next
    // to the covered rows that the index names.
    db.ingest_span(ranked_span(0, "new_0", &[])).unwrap();
    db.ingest_span(ranked_span(20, "new_20", &[])).unwrap();
    let want = names(["new_0", "old_0", "old_1"]);
    assert_eq!(top_ids(&db, &sql, None), (want.clone(), 1), "in the memtable");
    db.flush().unwrap();
    assert_eq!(top_ids(&db, &sql, None), (want.clone(), 1), "in a file of its own");
    db.ingest_span(ranked_span(3, "new_3", &[])).unwrap();
    assert_eq!(top_ids(&db, &sql, None), (names(["new_0", "new_3", "old_0"]), 1), "in both");

    // Several sort keys and NULLS FIRST read every row.
    for order in [
        "COSINE_DISTANCE(embedding, [1, 0, 0, 0]), span_id",
        "COSINE_DISTANCE(embedding, [1, 0, 0, 0]) NULLS FIRST",
    ] {
        let sql = format!("SELECT name FROM spans ORDER BY {order} LIMIT 3");
        assert_eq!(top_ids(&db, &sql, None), (names(["new_0", "new_3", "old_0"]), 0), "{order}");
    }
    // One span sent again: every row is read, and only the newer version counts.
    let mut again = ranked_span(1, "again", &[]);
    db.ingest_span(again.clone()).unwrap();
    db.flush().unwrap();
    again.embedding = Some(vec![0.0, 0.0, 1.0, 0.0]);
    db.ingest_span(again).unwrap();
    assert_eq!(top_ids(&db, &sql, None), (names(["new_0", "new_3", "old_0"]), 0), "two versions");
}

#[test]
fn filtered_topk_equals_brute_force_when_nearest_100_fail_row_check() {
    // The condition is checked row by row: no stored column answers it. `failing` is how many of
    // the nearest rows fail it. The first index search names 80 rows and the second 320.
    for (failing, index_answers) in [(0usize, 1u64), (100, 1), (400, 0)] {
        for policy in [false, true] {
            let g = DirGuard(temp_dir("row_check"));
            let db = open_plain(&g.0);
            let tag = |i: usize| text(if i < failing { "no" } else { "yes" });
            let spans = (0..600usize)
                .map(|i| ranked_span(i, &format!("row_{i}"), &[("Verdict", tag(i))]))
                .collect();
            ingest_and_index(&db, spans, 8);
            // Ten newer rows that pass, all of them farther away: enough for the LIMIT.
            for i in 0..10usize {
                db.ingest_span(ranked_span(1_000 + i, "mem_far", &[("Verdict", text("yes"))]))
                    .unwrap();
            }
            let want: Vec<String> = (0..10).map(|i| format!("row_{}", failing + i)).collect();
            let (sql, role) = if policy {
                db.query("CREATE ROLE reader").unwrap();
                db.query("GRANT SELECT ON spans TO reader").unwrap();
                db.query("CREATE POLICY p ON spans FOR reader USING (Verdict = 'yes')").unwrap();
                (format!("SELECT name FROM spans {NEAREST} 10"), Some("reader"))
            } else {
                let filter = "WHERE concat(attributes->'Verdict', '!') = 'yes!'";
                (format!("SELECT name FROM spans {filter} {NEAREST} 10"), None)
            };
            assert_eq!(
                top_ids(&db, &sql, role),
                (want, index_answers),
                "{failing} nearest rows fail, policy: {policy}"
            );
        }
    }
}

#[test]
fn policy_on_tenant_id_30_indexed_10_new() {
    let g = DirGuard(temp_dir("tenant_policy"));
    let db = open_plain(&g.0);
    let acme = [("tenant_id", text("acme"))];
    let spans = (0..30usize)
        .map(|i| ranked_span(i, &format!("old_{i}"), &acme))
        .collect();
    ingest_and_index(&db, spans, 4);
    for i in 0..10usize {
        db.ingest_span(ranked_span(500 + i, &format!("new_{i}"), &acme)).unwrap();
    }
    db.ingest_span(ranked_span(0, "foreign", &[("tenant_id", text("globex"))])).unwrap();
    db.query("CREATE ROLE acme_reader").unwrap();
    db.query("GRANT SELECT ON spans TO acme_reader").unwrap();
    db.query("CREATE POLICY p ON spans FOR acme_reader USING (tenant_id = 'acme')")
        .unwrap();

    let want: Vec<String> = (0..10).map(|i| format!("old_{i}")).collect();
    let sql = format!("SELECT name FROM spans {NEAREST} 10");
    assert_eq!(top_ids(&db, &sql, Some("acme_reader")), (want, 0));
}

/// `tool_result.name` is the field `name` of the payload, not the name of the span. A check on
/// the stored `name` column would drop the matching rows once they are in a file.
#[test]
fn payload_field_filter_keeps_flushed_rows_on_vector_topk() {
    let g = DirGuard(temp_dir("payload_field"));
    let db = open_plain(&g.0);
    let span = |rank: usize, name: &str, tool: &str| {
        let mut sp = ranked_span(rank, name, &[("org_id", text("acme"))]);
        sp.tool_result = format!(r#"{{"name":"{tool}"}}"#);
        sp
    };
    // The span named `calc` keeps the file from being skipped as a whole.
    let spans = vec![
        span(1, "calc", "search"),
        span(2, "run_a", "calc"),
        span(3, "run_b", "search"),
        span(4, "run_c", "calc"),
    ];
    let queries: Vec<String> = [
        "FROM spans WHERE tool_result.name = 'calc'",
        "FROM spans AS s WHERE s.tool_result.name = 'calc'",
        "FROM spans AS s WHERE s.org_id = 'acme' AND tool_result.name = 'calc'",
        "FROM spans WHERE tool_result.name IN ('calc') AND org_id = 'acme'",
    ]
    .iter()
    .map(|from| format!("SELECT name {from} {NEAREST} 5"))
    .collect();
    let want: Vec<String> = vec!["run_a".into(), "run_c".into()];
    ingest_and_index(&db, spans.clone(), 2);
    for sql in &queries {
        assert_eq!(top_ids(&db, sql, None).0, want, "{sql}");
    }
    // The alias has the name of an attribute map: `attributes.name` is then the span's name.
    let sql = format!("SELECT name FROM spans AS attributes WHERE attributes.name = 'run_b' {NEAREST} 5");
    let flushed = top_ids(&db, &sql, None).0;
    let g_mem = DirGuard(temp_dir("payload_field_mem"));
    let mem = open_plain(&g_mem.0);
    mem.ingest_spans(spans).unwrap();
    assert_eq!(flushed, top_ids(&mem, &sql, None).0, "same rows as before the flush");
}

/// A read that was exact before stays possible when the index search does not fit the memory
/// budget. A read without a filter over covered files only asked the index before, and still
/// fails.
#[test]
fn index_search_over_the_memory_budget_falls_back_to_the_exact_read() {
    let g = DirGuard(temp_dir("index_budget"));
    let db = open_plain(&g.0);
    let spans = (0..5_000usize)
        .map(|i| {
            let org = if i % 2 == 0 { "alpha" } else { "beta" };
            ranked_span(i / 4, &format!("row_{i}"), &[("org_id", text(org))])
        })
        .collect();
    ingest_and_index(&db, spans, 16);
    let run = |filter: &str, budget: usize| {
        let sql = format!("SELECT name FROM spans {filter} {NEAREST} 2");
        let qctx = QueryExecutionContext::new(None, budget, None);
        execute_statement_with_ctx(&db, parse_query(&sql).unwrap(), None, "", &qctx)
            .map(|res| (res.rows, qctx.exec_stats.vector_index_answers()))
    };
    let (ample, tight) = (16 * 1024 * 1024, 64 * 1024);
    let check = |filter: &str, nearest: [&str; 4]| {
        for (budget, index_answers) in [(ample, 1), (tight, 0)] {
            let (rows, answers) = run(filter, budget).unwrap_or_else(|e| panic!("{filter}: {e}"));
            assert_eq!((rows.len(), answers), (2, index_answers), "{filter}: {budget} bytes");
            for row in &rows {
                let name = row[0].as_str().unwrap();
                assert!(nearest.contains(&name), "{filter}: {budget} bytes: {name}");
            }
        }
    };
    check("WHERE org_id = 'alpha'", ["row_0", "row_2", "row_4", "row_6"]);
    assert_eq!(run("", ample).unwrap().1, 1);
    let err = run("", tight).expect_err("the index search is over the budget");
    assert!(err.to_string().contains("budget"), "{err}");
    db.ingest_span(ranked_span(2_000, "newer", &[])).unwrap();
    check("", ["row_0", "row_1", "row_2", "row_3"]);
}

/// No span has the searched value as its own name, model or user, so the file's zone map and
/// Bloom filters would rule the file out if they took the payload field for the span's column.
#[test]
fn payload_field_filter_finds_flushed_rows_when_no_span_column_has_the_value() {
    let g = DirGuard(temp_dir("payload_field_only"));
    let db = open_plain(&g.0);
    // Two of three spans match. Enough of them for the index to be asked.
    let spans: Vec<Span> = (0..900usize)
        .map(|i| {
            let mut sp = ranked_span(i, &format!("run_{i}"), &[("org_id", text("acme"))]);
            let tool = if i % 3 == 0 { "search" } else { "calc" };
            sp.tool_result = format!(r#"{{"name":"{tool}","model":"{tool}"}}"#);
            sp.tool_args = format!(r#"{{"user_id":"{tool}"}}"#);
            sp.output_text = "shared words".into();
            sp
        })
        .collect();
    assert!(spans.iter().all(|sp| sp.name != "calc"));
    let nearest: Vec<String> = [1, 2, 4, 5, 7].map(|i| format!("run_{i}")).to_vec();
    let all: std::collections::BTreeSet<String> = (0..900usize)
        .filter(|i| i % 3 != 0)
        .map(|i| format!("run_{i}"))
        .collect();
    let filters = [
        "FROM spans WHERE tool_result.name = 'calc'",
        "FROM spans WHERE 'calc' = tool_result.name",
        "FROM spans AS s WHERE s.tool_result.name = 'calc'",
        "FROM spans WHERE tool_result.name LIKE 'calc%'",
        "FROM spans WHERE tool_result.name IN ('calc') AND org_id = 'acme'",
        "FROM spans WHERE tool_result.name = 'calc' OR tool_result.model = 'calc'",
        "FROM spans WHERE tool_result.model = 'calc'",
        "FROM spans WHERE tool_args.user_id = 'calc'",
    ];
    let check = |place: &str, index_answers: u64| {
        for filter in filters {
            let sql = format!("SELECT name {filter} {NEAREST} 5");
            assert_eq!(top_ids(&db, &sql, None), (nearest.clone(), index_answers), "{place}: {sql}");
            let sql = format!("SELECT name {filter} {NEAREST} 1000");
            let (rows, _) = top_ids(&db, &sql, None);
            assert_eq!(rows.len(), all.len(), "{place}: {sql}");
            assert_eq!(rows.into_iter().collect::<std::collections::BTreeSet<_>>(), all, "{place}: {sql}");
            let sql = format!(
                "SELECT name {filter} ORDER BY RRF(BM25('shared'), COSINE_DISTANCE(embedding, [1, 0, 0, 0])) DESC LIMIT 1000"
            );
            assert_eq!(top_ids(&db, &sql, None).0.len(), all.len(), "{place}: {sql}");
        }
        // The span's own column still rules the file out.
        for filter in ["name = 'calc'", "spans.model = 'calc'"] {
            let sql = format!("SELECT name FROM spans WHERE {filter} {NEAREST} 5");
            assert_eq!(top_ids(&db, &sql, None), (Vec::new(), 0), "{place}: {sql}");
        }
    };
    db.ingest_spans(spans.clone()).unwrap();
    check("memtable", 0);
    db.flush().unwrap();
    check("file", 0);
    let items: Vec<IvfVectorItem> = spans
        .iter()
        .map(|sp| IvfVectorItem {
            trace_id: sp.trace_id,
            span_id: sp.span_id,
            vector: sp.embedding.clone().unwrap(),
            tenant_id: String::new(),
        })
        .collect();
    let cfg = IvfBuildConfig {
        dim: 4,
        nlist: 8,
        ..IvfBuildConfig::default()
    };
    db.build_ivf_vector_index(&items, &cfg).unwrap();
    check("indexed file", 1);
}
