//! Standalone E2E verification for TRA-8:
//! Correlated subquery errors (RBAC denials and runtime non-RBAC errors such as
//! multi-row scalar subqueries) and runtime eval errors must fail closed across:
//! - Standard SELECT (`NOT EXISTS`, `NOT IN`, `EXISTS`, `IN`, scalar subquery),
//! - `spans` hybrid search (`COSINE_DISTANCE`, `BM25_SCORE`, `RRF`) without regressing
//!   admin RRF rank fusion on correlated `EXISTS`. `COSINE_DISTANCE` and `RRF` orders are
//!   answered by the vector top-k snapshot route. A `BM25_SCORE`-only order with a WHERE clause
//!   is answered by the cost-based hybrid route for an admin caller with no RLS policy, and by
//!   the generic path when RLS is active (a non-superuser role, or any RLS policy). This file
//!   does not check routes;
//!   `e2e_tra08_hybrid_route_proof.rs` asserts the route of the role-side denial and regex
//!   queries and of the admin `BM25_SCORE` regex query,
//! - Custom-table BM25 top-k projection evaluation (`>1-row` scalar subquery), and
//! - Legacy `ALTER TABLE DELETE/UPDATE`.
//!
//! Uses only public APIs that predate the fix so the file compiles unchanged on
//! the pre-fix baseline to demonstrate the pre-fix failures (Queries A/B/C/IN,
//! non-RBAC `more than one row`, hybrid search error drops, and legacy ALTER).

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;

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
    let dir = std::env::temp_dir().join(format!("trajectdb_tra08_{prefix}_{pid}_{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Ticket setup: MergeTree tables `t` and `secret` populated via
/// `insert_json_each_row_columnar` + `flush_table`, with role `analyst`
/// granted `SELECT ON t` only.
fn setup_t_and_secret_flushed(db: &TrajectDb) {
    db.query("CREATE TABLE t (id Int64) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE secret (id Int64) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    let payload = b"{\"id\":1}\n{\"id\":2}\n{\"id\":3}\n";
    db.custom_tables()
        .insert_json_each_row_columnar("t", payload)
        .unwrap();
    db.custom_tables().flush_table("t").unwrap();
    db.custom_tables()
        .insert_json_each_row_columnar("secret", payload)
        .unwrap();
    db.custom_tables().flush_table("secret").unwrap();
    db.query("CREATE ROLE analyst").unwrap();
    db.query("GRANT SELECT ON t TO analyst").unwrap();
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

#[test]
fn tra08_query_a_not_exists_rbac_and_post_grant() {
    let g = DirGuard(temp_dir("q_a"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    setup_t_and_secret_flushed(&db);

    let q_a =
        "SELECT id FROM t WHERE NOT EXISTS (SELECT 1 FROM secret s WHERE s.id = t.id) ORDER BY id";
    let err_a = db
        .query_as_role(q_a, Some("analyst"))
        .expect_err("TRA-8 Query A (NOT EXISTS) must fail with permission denied");
    assert!(
        err_a
            .to_string()
            .to_ascii_lowercase()
            .contains("permission denied"),
        "Query A unexpected error: {err_a}"
    );

    db.query("GRANT SELECT ON secret TO analyst").unwrap();
    let res_a = db.query_as_role(q_a, Some("analyst")).unwrap();
    assert_eq!(
        res_a.rows.len(),
        0,
        "after GRANT, Query A (NOT EXISTS) should return 0 rows"
    );
}

#[test]
fn tra08_query_b_not_in_rbac_and_post_grant() {
    let g = DirGuard(temp_dir("q_b"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    setup_t_and_secret_flushed(&db);

    let q_b =
        "SELECT id FROM t WHERE id NOT IN (SELECT s.id FROM secret s WHERE s.id = t.id) ORDER BY id";
    let err_b = db
        .query_as_role(q_b, Some("analyst"))
        .expect_err("TRA-8 Query B (NOT IN) must fail with permission denied");
    assert!(
        err_b
            .to_string()
            .to_ascii_lowercase()
            .contains("permission denied"),
        "Query B unexpected error: {err_b}"
    );

    db.query("GRANT SELECT ON secret TO analyst").unwrap();
    let res_b = db.query_as_role(q_b, Some("analyst")).unwrap();
    assert_eq!(
        res_b.rows.len(),
        0,
        "after GRANT, Query B (NOT IN) should return 0 rows"
    );
}

#[test]
fn tra08_query_c_exists_verbatim_rbac_and_post_grant() {
    let g = DirGuard(temp_dir("q_c"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    setup_t_and_secret_flushed(&db);

    // Verbatim ticket Query C (without ORDER BY)
    let q_c = "SELECT id FROM t WHERE EXISTS (SELECT 1 FROM secret s WHERE s.id = t.id)";
    let err_c = db
        .query_as_role(q_c, Some("analyst"))
        .expect_err("TRA-8 Query C (EXISTS) must fail with permission denied");
    assert!(
        err_c
            .to_string()
            .to_ascii_lowercase()
            .contains("permission denied"),
        "Query C unexpected error: {err_c}"
    );

    db.query("GRANT SELECT ON secret TO analyst").unwrap();
    let res_c = db.query_as_role(q_c, Some("analyst")).unwrap();
    let mut c_ids: Vec<i64> = res_c.rows.iter().map(|r| r[0].as_i64().unwrap()).collect();
    c_ids.sort_unstable();
    assert_eq!(
        c_ids,
        vec![1, 2, 3],
        "after GRANT, Query C (EXISTS) should return [1,2,3]"
    );
}

#[test]
fn tra08_correlated_in_rbac() {
    let g = DirGuard(temp_dir("corr_in"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    setup_t_and_secret_flushed(&db);

    let err_in = db
        .query_as_role(
            "SELECT id FROM t WHERE id IN (SELECT s.id FROM secret s WHERE s.id = t.id) ORDER BY id",
            Some("analyst"),
        )
        .expect_err("TRA-8 correlated IN must fail with permission denied");
    assert!(
        err_in
            .to_string()
            .to_ascii_lowercase()
            .contains("permission denied"),
        "correlated IN unexpected error: {err_in}"
    );
}

#[test]
fn tra08_correlated_scalar_rbac() {
    let g = DirGuard(temp_dir("corr_scalar"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    setup_t_and_secret_flushed(&db);

    let err_scalar = db
        .query_as_role(
            "SELECT id, (SELECT MAX(s.id) FROM secret s WHERE s.id = t.id) AS sid FROM t ORDER BY id",
            Some("analyst"),
        )
        .expect_err("TRA-8 correlated scalar subquery must fail with permission denied");
    assert!(
        err_scalar
            .to_string()
            .to_ascii_lowercase()
            .contains("permission denied"),
        "correlated scalar unexpected error: {err_scalar}"
    );
}

#[test]
fn tra08_uncorrelated_control_rbac() {
    let g = DirGuard(temp_dir("uncorr_ctrl"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    setup_t_and_secret_flushed(&db);

    // Verbatim uncorrelated control (in its own test so it runs independently at OLD and NEW)
    let err_ctrl = db
        .query_as_role(
            "SELECT id FROM t WHERE NOT EXISTS (SELECT 1 FROM secret)",
            Some("analyst"),
        )
        .expect_err("TRA-8 uncorrelated control must fail with permission denied");
    assert!(
        err_ctrl
            .to_string()
            .to_ascii_lowercase()
            .contains("permission denied"),
        "control unexpected error: {err_ctrl}"
    );
}

#[test]
fn tra08_correlated_subquery_runtime_non_rbac_error_more_than_one_row() {
    // Reaches the per-row correlated subquery evaluator with a genuine runtime non-RBAC error
    // (cannot be rejected by pre-validation): inner scalar subquery returns >1 row.
    let g = DirGuard(temp_dir("non_rbac"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    setup_t_and_secret_flushed(&db);
    db.query("GRANT SELECT ON secret TO analyst").unwrap();

    let err = db
        .query_as_role(
            "SELECT id FROM t WHERE NOT EXISTS (SELECT 1 FROM secret s WHERE s.id = t.id AND s.id = (SELECT id FROM secret)) ORDER BY id",
            Some("analyst"),
        )
        .expect_err("TRA-8 runtime multi-row scalar subquery inside NOT EXISTS must fail closed");
    assert!(
        err.to_string()
            .to_ascii_lowercase()
            .contains("more than one row"),
        "expected 'more than one row' error, got: {err}"
    );
}

#[test]
fn tra08_hybrid_search_correlated_subquery_fails_closed_then_succeeds_after_grant() {
    let g = DirGuard(temp_dir("hybrid_subq"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    db.query("CREATE TABLE secret (id Int64) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db.custom_tables()
        .insert_json_each_row_columnar("secret", b"{\"id\":1}\n{\"id\":2}\n")
        .unwrap();
    db.custom_tables().flush_table("secret").unwrap();

    for step in 1u32..=3 {
        let emb = vec128_json(1.0, step as f32 * 0.1);
        let raw = format!(
            r#"{{"trace_id":"{}","span_id":"{}","name":"sp-{step}","kind":"LLM","status":"OK","step_index":{step},"input":"alpha query token","start_ns":{},"end_ns":{},"embedding":{emb}}}"#,
            TraceId::new_random().to_hex(),
            SpanId::new_random().to_hex(),
            1_700_000_000_000_000_000u64 + step as u64 * 1_000_000,
            1_700_000_000_001_000_000u64 + step as u64 * 1_000_000,
        );
        let sp = Span::from_json(&trajectdb::codec::json::parse(&raw).unwrap()).unwrap();
        db.ingest_span(sp).unwrap();
    }
    db.flush().unwrap();

    db.query("CREATE ROLE span_reader").unwrap();
    db.query("GRANT SELECT ON spans TO span_reader").unwrap();

    let qvec = vec128_json(1.0, 0.0);
    let q_vec = format!(
        "SELECT span_id FROM spans WHERE NOT EXISTS (SELECT 1 FROM secret s WHERE s.id = spans.step_index) ORDER BY COSINE_DISTANCE(embedding, {qvec}) LIMIT 10"
    );
    let q_rrf = format!(
        "SELECT span_id, RRF(BM25_SCORE('alpha'), COSINE_DISTANCE(embedding, {qvec})) AS sc FROM spans WHERE NOT EXISTS (SELECT 1 FROM secret s WHERE s.id = spans.step_index) ORDER BY RRF(BM25_SCORE('alpha'), COSINE_DISTANCE(embedding, {qvec})) DESC LIMIT 10"
    );

    for (label, q) in [("COSINE_DISTANCE", &q_vec), ("RRF", &q_rrf)] {
        let err = db
            .query_as_role(q, Some("span_reader"))
            .expect_err(&format!(
                "TRA-8 hybrid search ({label}) must NOT swallow correlated subquery permission error"
            ));
        assert!(
            err.to_string()
                .to_ascii_lowercase()
                .contains("permission denied"),
            "hybrid search ({label}) unexpected error: {err}"
        );
    }

    // Positive control: after GRANT SELECT ON secret, only step_index=3 survives NOT EXISTS.
    // EXPLAIN as `span_reader` shows the planner's `HybridSearchPlan` with redacted stats; it does
    // not say which executor route answers (`e2e_tra08_hybrid_route_proof.rs` asserts that). The
    // correlated RRF query must return a fused RRF score in (0, 2/61].
    db.query("GRANT SELECT ON secret TO span_reader").unwrap();
    let q_rrf_explain = format!(
        "EXPLAIN SELECT span_id FROM spans WHERE step_index > 0 ORDER BY RRF(BM25_SCORE('alpha'), COSINE_DISTANCE(embedding, {qvec})) DESC LIMIT 10"
    );
    let exp_role = db
        .query_as_role(&q_rrf_explain, Some("span_reader"))
        .unwrap();
    let exp_role_txt = format!("{:?}", exp_role.rows);
    assert!(
        exp_role_txt.contains("HybridSearchPlan(strategy=")
            && exp_role_txt.contains("corpus_rows=redacted"),
        "expected role-side HybridSearchPlan in EXPLAIN as span_reader, got: {exp_role_txt}"
    );
    for (label, q) in [("COSINE_DISTANCE", &q_vec), ("RRF", &q_rrf)] {
        let res = db.query_as_role(q, Some("span_reader")).unwrap();
        assert_eq!(
            res.rows.len(),
            1,
            "after GRANT, hybrid search ({label}) with NOT EXISTS should return only step_index=3"
        );
        if label == "RRF" {
            let sc = res.rows[0][1].as_f64().unwrap();
            assert!(
                sc > 0.0 && sc <= 2.0 / 61.0 + 1e-6,
                "role-side correlated RRF must return a fused RRF score in (0, 2/61], got {sc}"
            );
        }
    }
}

#[test]
fn tra08_hybrid_search_runtime_regex_error_reaches_take_eval_error() {
    // A row-dependent invalid regex pattern (`name = '[unclosed'`) across COSINE_DISTANCE,
    // BM25_SCORE, and RRF orderings (no subquery in WHERE), run as admin — every variant must
    // fail closed via `take_eval_error()` on its hybrid route (vector top-k snapshot for
    // COSINE_DISTANCE/RRF, cost-based hybrid for BM25_SCORE). This test does not read the route
    // counters; `tra08_route_proof_admin_bm25_regex_error_fails_closed_on_cbo_hybrid_route` in
    // `e2e_tra08_hybrid_route_proof.rs` asserts the cost-based route for the same BM25_SCORE
    // query, and the role-side tests there assert the vector top-k route for the other orders.
    let g = DirGuard(temp_dir("hybrid_regex_err"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    for i in 0u32..6 {
        let name = if i == 2 {
            "[unclosed".to_string()
        } else {
            format!("ok-span-{i}")
        };
        let emb = vec128_json(1.0, i as f32 * 0.05);
        let raw = format!(
            r#"{{"trace_id":"{}","span_id":"{}","name":"{name}","kind":"LLM","status":"OK","step_index":{i},"input":"alpha beta gamma","start_ns":{},"end_ns":{},"embedding":{emb}}}"#,
            TraceId::new_random().to_hex(),
            SpanId::new_random().to_hex(),
            1_700_000_000_000_000_000u64 + i as u64 * 1_000_000,
            1_700_000_000_001_000_000u64 + i as u64 * 1_000_000,
        );
        let sp = Span::from_json(&trajectdb::codec::json::parse(&raw).unwrap()).unwrap();
        db.ingest_span(sp).unwrap();
    }
    db.flush().unwrap();

    let qvec = vec128_json(1.0, 0.0);
    let variants = [
        (
            "COSINE_DISTANCE",
            format!(
                "SELECT span_id FROM spans WHERE match('abc', name) ORDER BY COSINE_DISTANCE(embedding, {qvec}) LIMIT 10"
            ),
        ),
        (
            "BM25_SCORE",
            "SELECT span_id FROM spans WHERE match('abc', name) ORDER BY BM25_SCORE('alpha') DESC LIMIT 10"
                .to_string(),
        ),
        (
            "RRF",
            format!(
                "SELECT span_id FROM spans WHERE match('abc', name) ORDER BY RRF(BM25_SCORE('alpha'), COSINE_DISTANCE(embedding, {qvec})) DESC LIMIT 10"
            ),
        ),
    ];

    for (label, sql) in &variants {
        let err = db.query(sql).expect_err(&format!(
            "TRA-8 hybrid {label} with invalid per-row regex must fail closed"
        ));
        let msg = err.to_string().to_ascii_lowercase();
        assert!(
            msg.contains("regex") || msg.contains("unclosed") || msg.contains("invalid"),
            "hybrid {label} unexpected error: {err}"
        );
    }

    // Positive control: excluding the malformed pattern succeeds and returns the 1 matching span (`ok-span-1`)
    let ok_res = db
        .query(&format!(
            "SELECT span_id FROM spans WHERE name != '[unclosed' AND match('ok-span-1', name) ORDER BY RRF(BM25_SCORE('alpha'), COSINE_DISTANCE(embedding, {qvec})) DESC LIMIT 10"
        ))
        .unwrap();
    assert_eq!(ok_res.rows.len(), 1, "positive control must match ok-span-1");
}

#[test]
fn tra08_admin_rrf_hybrid_with_correlated_exists_preserves_rank_fusion() {
    // Verifies that an admin RRF hybrid query with a correlated EXISTS over >= 20 spans
    // keeps true `fuse_hybrid_rrf` rank fusion and matches the exact uncorrelated
    // `WHERE step_index <= 25` RRF ranking instead of regressing to the scalar RRF fallback.
    let g = DirGuard(temp_dir("admin_rrf_corr"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    db.query("CREATE TABLE allowed (id Int64) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    let mut allowed_json = String::new();
    for id in 1..=25 {
        allowed_json.push_str(&format!("{{\"id\":{id}}}\n"));
    }
    db.custom_tables()
        .insert_json_each_row_columnar("allowed", allowed_json.as_bytes())
        .unwrap();
    db.custom_tables().flush_table("allowed").unwrap();

    // Create 30 spans where:
    // - step 1..=25 are in `allowed`; step 26..=30 are NOT in `allowed`.
    // - step 1 has high BM25 (many "alpha") but orthogonal vector (0.0, 1.0)
    // - step 2 has low BM25 (1 "alpha") but identical vector (1.0, 0.0)
    // - step 3 has strong BM25 AND very close vector (0.999, 0.04) -> true RRF winner!
    // - steps 4..=30 vary both BM25 term density and cosine angle.
    for step in 1u32..=30 {
        let (input, v0, v1) = match step {
            1 => ("alpha alpha alpha alpha alpha alpha alpha alpha".to_string(), 0.05f32, 1.0f32),
            2 => ("alpha filler filler filler filler filler filler filler".to_string(), 1.0f32, 0.0f32),
            3 => ("alpha alpha alpha alpha alpha alpha alpha beta".to_string(), 0.999f32, 0.04f32),
            _ => {
                let reps = ((31 - step) % 5) + 1;
                let mut words: Vec<&str> = (0..reps).map(|_| "alpha").collect();
                words.push("context");
                words.push("span");
                let angle = (step as f32) * 0.05;
                (words.join(" "), angle.cos(), angle.sin())
            }
        };
        let emb = vec128_json(v0, v1);
        let raw = format!(
            r#"{{"trace_id":"{}","span_id":"{}","name":"sp-{step:02}","kind":"LLM","status":"OK","step_index":{step},"input":"{input}","start_ns":{},"end_ns":{},"embedding":{emb}}}"#,
            TraceId::new_random().to_hex(),
            SpanId::new_random().to_hex(),
            1_700_000_000_000_000_000u64 + step as u64 * 1_000_000,
            1_700_000_000_001_000_000u64 + step as u64 * 1_000_000,
        );
        let sp = Span::from_json(&trajectdb::codec::json::parse(&raw).unwrap()).unwrap();
        db.ingest_span(sp).unwrap();
    }
    db.flush().unwrap();

    let qvec = vec128_json(1.0, 0.0);
    let q_corr = format!(
        "SELECT name, RRF(BM25_SCORE('alpha'), COSINE_DISTANCE(embedding, {qvec})) AS sc \
         FROM spans \
         WHERE EXISTS (SELECT 1 FROM allowed a WHERE a.id = spans.step_index) \
         ORDER BY RRF(BM25_SCORE('alpha'), COSINE_DISTANCE(embedding, {qvec})) DESC LIMIT 10"
    );
    let q_base = format!(
        "SELECT name, RRF(BM25_SCORE('alpha'), COSINE_DISTANCE(embedding, {qvec})) AS sc \
         FROM spans \
         WHERE step_index <= 25 \
         ORDER BY RRF(BM25_SCORE('alpha'), COSINE_DISTANCE(embedding, {qvec})) DESC LIMIT 10"
    );

    let res_corr = db.query(&q_corr).unwrap();
    let res_base = db.query(&q_base).unwrap();

    let names_corr: Vec<String> = res_corr
        .rows
        .iter()
        .map(|r| r[0].as_str().unwrap().to_string())
        .collect();
    let names_base: Vec<String> = res_base
        .rows
        .iter()
        .map(|r| r[0].as_str().unwrap().to_string())
        .collect();

    assert_eq!(names_corr.len(), 10, "expected 10 fused rows");
    assert_eq!(
        names_corr, names_base,
        "admin RRF hybrid query with correlated EXISTS must preserve exact RRF rank fusion order (no scalar fallback regression!)"
    );
    // True RRF rank fusion gives sp-03 (strong in BOTH BM25 and cosine) #1 and strictly bounded RRF score <= 2/61
    assert_eq!(names_corr[0], "sp-03", "true RRF must rank balanced sp-03 #1");
    let top_sc = res_corr.rows[0][1].as_f64().unwrap();
    assert!(
        top_sc > 0.0 && top_sc <= 2.0 / 61.0 + 1e-6,
        "expected genuine RRF score in (0, 2/61], got {top_sc}"
    );
}

#[test]
fn tra08_custom_table_bm25_topk_multi_row_scalar_subquery_fails_closed() {
    // Exercises `try_custom_table_bm25_topk` with a correlated scalar subquery in the
    // projection that returns >1 row — must propagate `scalar_subquery_error` / eval_error.
    let g = DirGuard(temp_dir("ct_bm25_scalar"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    db.query("CREATE TABLE docs (id Int64, k Int64, body String) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE dup (k Int64, val Int64) ENGINE = MergeTree() ORDER BY (k, val)")
        .unwrap();

    db.custom_tables()
        .insert_json_each_row_columnar(
            "docs",
            b"{\"id\":1,\"k\":1,\"body\":\"alpha beta gamma\"}\n{\"id\":2,\"k\":2,\"body\":\"alpha delta\"}\n",
        )
        .unwrap();
    db.custom_tables().flush_table("docs").unwrap();

    db.custom_tables()
        .insert_json_each_row_columnar(
            "dup",
            b"{\"k\":1,\"val\":10}\n{\"k\":1,\"val\":20}\n{\"k\":2,\"val\":99}\n",
        )
        .unwrap();
    db.custom_tables().flush_table("dup").unwrap();

    let err = db
        .query(
            "SELECT id, (SELECT d.val FROM dup d WHERE d.k = docs.k) AS v \
             FROM docs \
             ORDER BY BM25_SCORE(body, 'alpha') DESC LIMIT 5",
        )
        .expect_err("custom-table BM25 top-k with >1-row scalar subquery must fail closed");
    assert!(
        err.to_string()
            .to_ascii_lowercase()
            .contains("more than one row"),
        "expected 'more than one row' error, got: {err}"
    );

    // Positive control: filtering to k = 2 (single row in `dup`) succeeds with v = 99
    let ok = db
        .query(
            "SELECT id, (SELECT d.val FROM dup d WHERE d.k = docs.k) AS v \
             FROM docs WHERE k = 2 \
             ORDER BY BM25_SCORE(body, 'alpha') DESC LIMIT 5",
        )
        .unwrap();
    assert_eq!(ok.rows.len(), 1);
    assert_eq!(ok.rows[0][0].as_i64(), Some(2));
    assert_eq!(ok.rows[0][1].as_i64(), Some(99));
}

#[test]
fn tra08_legacy_alter_delete_and_update_propagate_eval_errors() {
    let g = DirGuard(temp_dir("legacy_alter"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    db.query("CREATE TABLE leg (id INTEGER, pat TEXT)").unwrap();
    db.query("INSERT INTO leg VALUES (1, 'ok'), (2, '[unclosed')")
        .unwrap();

    let err_del = db
        .query("ALTER TABLE leg DELETE WHERE match('abc', pat)")
        .expect_err("legacy ALTER DELETE must propagate runtime regex eval error");
    assert!(
        err_del.to_string().to_ascii_lowercase().contains("regex")
            || err_del.to_string().to_ascii_lowercase().contains("unclosed")
            || err_del.to_string().to_ascii_lowercase().contains("invalid"),
        "unexpected legacy ALTER DELETE error: {err_del}"
    );
    let cnt_after_del = db.query("SELECT COUNT(*) FROM leg").unwrap().rows[0][0].as_i64();
    assert_eq!(
        cnt_after_del,
        Some(2),
        "failed legacy ALTER DELETE must leave all rows intact"
    );

    let err_upd = db
        .query("ALTER TABLE leg UPDATE pat = 'z' WHERE match('abc', pat)")
        .expect_err("legacy ALTER UPDATE must propagate runtime regex eval error");
    assert!(
        err_upd.to_string().to_ascii_lowercase().contains("regex")
            || err_upd.to_string().to_ascii_lowercase().contains("unclosed")
            || err_upd.to_string().to_ascii_lowercase().contains("invalid"),
        "unexpected legacy ALTER UPDATE error: {err_upd}"
    );
    let vals: Vec<String> = db
        .query("SELECT pat FROM leg ORDER BY id")
        .unwrap()
        .rows
        .into_iter()
        .map(|r| r[0].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        vals,
        vec!["ok", "[unclosed"],
        "failed legacy ALTER UPDATE must leave all rows intact"
    );
}


#[test]
fn tra08_admin_rrf_hybrid_with_non_decorrelatable_string_exists_preserves_rank_fusion() {
    // Uses a String inner key (`allowed_str.tag = spans.name`) which the integer-only admin
    // decorrelator cannot rewrite to an IN-list, so the correlated EXISTS is evaluated per row
    // on the hybrid route and must preserve exact RRF rank fusion.
    let g = DirGuard(temp_dir("admin_rrf_str_corr"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    db.query("CREATE TABLE allowed_str (tag String) ENGINE = MergeTree() ORDER BY tag")
        .unwrap();
    let mut allowed_json = String::new();
    for step in 1u32..=25 {
        allowed_json.push_str(&format!("{{\"tag\":\"sp-{step:02}\"}}\n"));
    }
    db.custom_tables()
        .insert_json_each_row_columnar("allowed_str", allowed_json.as_bytes())
        .unwrap();
    db.custom_tables().flush_table("allowed_str").unwrap();

    for step in 1u32..=30 {
        let (input, v0, v1) = match step {
            1 => ("alpha alpha alpha alpha alpha alpha alpha alpha".to_string(), 0.05f32, 1.0f32),
            2 => ("alpha filler filler filler filler filler filler filler".to_string(), 1.0f32, 0.0f32),
            3 => ("alpha alpha alpha alpha alpha alpha alpha beta".to_string(), 0.999f32, 0.04f32),
            _ => {
                let reps = ((31 - step) % 5) + 1;
                let mut words: Vec<&str> = (0..reps).map(|_| "alpha").collect();
                words.push("context");
                words.push("span");
                let angle = (step as f32) * 0.05;
                (words.join(" "), angle.cos(), angle.sin())
            }
        };
        let emb = vec128_json(v0, v1);
        let raw = format!(
            r#"{{"trace_id":"{}","span_id":"{}","name":"sp-{step:02}","kind":"LLM","status":"OK","step_index":{step},"input":"{input}","start_ns":{},"end_ns":{},"embedding":{emb}}}"#,
            TraceId::new_random().to_hex(),
            SpanId::new_random().to_hex(),
            1_700_000_000_000_000_000u64 + step as u64 * 1_000_000,
            1_700_000_000_001_000_000u64 + step as u64 * 1_000_000,
        );
        let sp = Span::from_json(&trajectdb::codec::json::parse(&raw).unwrap()).unwrap();
        db.ingest_span(sp).unwrap();
    }
    db.flush().unwrap();

    let qvec = vec128_json(1.0, 0.0);
    let q_corr = format!(
        "SELECT name, RRF(BM25_SCORE('alpha'), COSINE_DISTANCE(embedding, {qvec})) AS sc \
         FROM spans \
         WHERE EXISTS (SELECT 1 FROM allowed_str a WHERE a.tag = spans.name) \
         ORDER BY RRF(BM25_SCORE('alpha'), COSINE_DISTANCE(embedding, {qvec})) DESC LIMIT 10"
    );
    let q_base = format!(
        "SELECT name, RRF(BM25_SCORE('alpha'), COSINE_DISTANCE(embedding, {qvec})) AS sc \
         FROM spans \
         WHERE step_index <= 25 \
         ORDER BY RRF(BM25_SCORE('alpha'), COSINE_DISTANCE(embedding, {qvec})) DESC LIMIT 10"
    );

    let res_corr = db.query(&q_corr).unwrap();
    let res_base = db.query(&q_base).unwrap();
    let names_corr: Vec<String> = res_corr
        .rows
        .iter()
        .map(|r| r[0].as_str().unwrap().to_string())
        .collect();
    let names_base: Vec<String> = res_base
        .rows
        .iter()
        .map(|r| r[0].as_str().unwrap().to_string())
        .collect();
    assert_eq!(names_corr.len(), 10);
    assert_eq!(
        names_corr, names_base,
        "non-decorrelatable String-key correlated EXISTS in admin RRF must match exact RRF order"
    );
    assert_eq!(names_corr[0], "sp-03");
    let top_sc = res_corr.rows[0][1].as_f64().unwrap();
    assert!(
        top_sc > 0.0 && top_sc <= 2.0 / 61.0 + 1e-6,
        "expected genuine RRF score in (0, 2/61], got {top_sc}"
    );
}

#[test]
fn tra08_analyst_variants_count_groupby_join_spans_non_hybrid() {
    let g = DirGuard(temp_dir("variants"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    setup_t_and_secret_flushed(&db);
    db.query("GRANT SELECT ON spans TO analyst").unwrap();

    for step in 1u32..=3 {
        let raw = format!(
            r#"{{"trace_id":"{}","span_id":"{}","name":"sp-{step}","kind":"LLM","status":"OK","step_index":{step},"start_ns":{},"end_ns":{}}}"#,
            TraceId::new_random().to_hex(),
            SpanId::new_random().to_hex(),
            1_700_000_000_000_000_000u64 + step as u64 * 1_000_000,
            1_700_000_000_001_000_000u64 + step as u64 * 1_000_000,
        );
        let sp = Span::from_json(&trajectdb::codec::json::parse(&raw).unwrap()).unwrap();
        db.ingest_span(sp).unwrap();
    }
    db.flush().unwrap();

    let queries = [
        (
            "count(*)",
            "SELECT count(*) FROM t WHERE NOT EXISTS (SELECT 1 FROM secret s WHERE s.id = t.id)",
        ),
        (
            "GROUP BY",
            "SELECT id, count(*) FROM t WHERE NOT EXISTS (SELECT 1 FROM secret s WHERE s.id = t.id) GROUP BY id ORDER BY id",
        ),
        (
            "JOIN",
            "SELECT t.id FROM t JOIN t t2 ON t.id = t2.id WHERE NOT EXISTS (SELECT 1 FROM secret s WHERE s.id = t.id) ORDER BY t.id",
        ),
        (
            "spans non-hybrid",
            "SELECT span_id FROM spans WHERE NOT EXISTS (SELECT 1 FROM secret s WHERE s.id = spans.step_index)",
        ),
    ];

    for (label, sql) in queries {
        let err = db
            .query_as_role(sql, Some("analyst"))
            .expect_err(&format!("TRA-8 variant ({label}) must fail with permission denied"));
        assert!(
            err.to_string()
                .to_ascii_lowercase()
                .contains("permission denied"),
            "variant ({label}) unexpected error: {err}"
        );
    }
}

#[test]
fn tra08_query_a_over_http_pgwire_and_ch_tcp() {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;
    use trajectdb::server::clickhouse_tcp::spawn_clickhouse_tcp_server;
    use trajectdb::server::http::{HttpServerConfig, spawn_server_with_config};
    use trajectdb::server::pgwire::{PgAuthMode, PgWireConfig, spawn_pgwire_server_with_config};

    let g = DirGuard(temp_dir("wire_q_a"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    db.query("CREATE TABLE t (id Int64) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE secret (id Int64) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    let payload = b"{\"id\":1}\n{\"id\":2}\n{\"id\":3}\n";
    db.custom_tables()
        .insert_json_each_row_columnar("t", payload)
        .unwrap();
    db.custom_tables().flush_table("t").unwrap();
    db.custom_tables()
        .insert_json_each_row_columnar("secret", payload)
        .unwrap();
    db.custom_tables().flush_table("secret").unwrap();
    db.query("CREATE ROLE analyst API_KEY 'k_tra08_analyst'")
        .unwrap();
    db.query("GRANT SELECT ON t TO analyst").unwrap();

    let q_a =
        "SELECT id FROM t WHERE NOT EXISTS (SELECT 1 FROM secret s WHERE s.id = t.id) ORDER BY id";

    // 1. HTTP /api/v1/query with Bearer API key
    let http_srv =
        spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    {
        let body = format!(r#"{{"query":"{q_a}"}}"#);
        let req = format!(
            "POST /api/v1/query HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer k_tra08_analyst\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            http_srv.addr,
            body.len()
        );
        let mut s = TcpStream::connect(&http_srv.addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        let status: u16 = resp
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        assert!(
            status >= 400 && resp.to_ascii_lowercase().contains("permission denied"),
            "HTTP /api/v1/query Query A must return permission denied error, got {status}: {resp}"
        );
    }

    // 2. PG-wire simple query authenticated as analyst API key
    let mut pg_cfg = PgWireConfig::new("127.0.0.1:0");
    pg_cfg.auth_mode = PgAuthMode::Cleartext;
    let pg_srv = spawn_pgwire_server_with_config(db.clone(), pg_cfg).unwrap();
    {
        let mut s = TcpStream::connect(&pg_srv.addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut params = Vec::new();
        params.extend_from_slice(b"user\0analyst\0database\0trajectdb\0\0");
        let total = (8 + params.len()) as u32;
        let mut startup = Vec::new();
        startup.extend_from_slice(&total.to_be_bytes());
        startup.extend_from_slice(&196608u32.to_be_bytes());
        startup.extend_from_slice(&params);
        s.write_all(&startup).unwrap();

        let read_pg_msg = |st: &mut TcpStream| -> (u8, Vec<u8>) {
            let mut hdr = [0u8; 5];
            st.read_exact(&mut hdr).unwrap();
            let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
            let mut payload = vec![0u8; len.saturating_sub(4)];
            st.read_exact(&mut payload).unwrap();
            (hdr[0], payload)
        };
        loop {
            let (tag, payload) = read_pg_msg(&mut s);
            if tag == b'R' && payload.len() >= 4 {
                let auth_code =
                    u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                if auth_code == 3 {
                    let pw = b"k_tra08_analyst\0";
                    let mut msg = vec![b'p'];
                    msg.extend_from_slice(&((4 + pw.len()) as u32).to_be_bytes());
                    msg.extend_from_slice(pw);
                    s.write_all(&msg).unwrap();
                }
            } else if tag == b'Z' {
                break;
            } else if tag == b'E' {
                panic!("PG-wire auth failed: {}", String::from_utf8_lossy(&payload));
            }
        }
        let mut qmsg = vec![b'Q'];
        let qbytes = format!("{q_a}\0");
        qmsg.extend_from_slice(&((4 + qbytes.len()) as u32).to_be_bytes());
        qmsg.extend_from_slice(qbytes.as_bytes());
        s.write_all(&qmsg).unwrap();

        let mut pg_err: Option<String> = None;
        let mut saw_row = false;
        loop {
            let (tag, payload) = read_pg_msg(&mut s);
            match tag {
                b'D' => saw_row = true,
                b'E' => pg_err = Some(String::from_utf8_lossy(&payload).to_string()),
                b'Z' => break,
                _ => {}
            }
        }
        assert!(!saw_row, "PG-wire Query A must return 0 rows");
        let err_txt = pg_err.expect("PG-wire Query A must return an ErrorResponse");
        assert!(
            err_txt.to_ascii_lowercase().contains("permission denied"),
            "PG-wire Query A unexpected error: {err_txt}"
        );
    }

    // 3. ClickHouse Native TCP authenticated with analyst API key
    let ch_srv = spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).unwrap();
    {
        fn write_varuint(buf: &mut Vec<u8>, mut v: u64) {
            loop {
                let b = (v & 0x7f) as u8;
                v >>= 7;
                if v == 0 {
                    buf.push(b);
                    break;
                } else {
                    buf.push(b | 0x80);
                }
            }
        }
        fn write_str(buf: &mut Vec<u8>, s: &str) {
            write_varuint(buf, s.len() as u64);
            buf.extend_from_slice(s.as_bytes());
        }
        fn read_varuint(s: &mut TcpStream) -> u64 {
            let mut out = 0u64;
            let mut shift = 0u32;
            loop {
                let mut b = [0u8; 1];
                s.read_exact(&mut b).unwrap();
                out |= ((b[0] & 0x7f) as u64) << shift;
                if (b[0] & 0x80) == 0 {
                    return out;
                }
                shift += 7;
            }
        }
        fn read_str(s: &mut TcpStream) -> String {
            let n = read_varuint(s) as usize;
            let mut buf = vec![0u8; n];
            s.read_exact(&mut buf).unwrap();
            String::from_utf8_lossy(&buf).into_owned()
        }

        let mut s = TcpStream::connect(&ch_srv.addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let rev = 54405u64;
        let mut hello = Vec::new();
        write_varuint(&mut hello, 0); // ClientHello
        write_str(&mut hello, "tra08-test");
        write_varuint(&mut hello, 24);
        write_varuint(&mut hello, 8);
        write_varuint(&mut hello, rev);
        write_str(&mut hello, "default");
        write_str(&mut hello, "analyst");
        write_str(&mut hello, "k_tra08_analyst");
        s.write_all(&hello).unwrap();
        let pkt = read_varuint(&mut s);
        assert_eq!(pkt, 0, "CH TCP expected ServerHello, got {pkt}");
        let _name = read_str(&mut s);
        let _maj = read_varuint(&mut s);
        let _min = read_varuint(&mut s);
        let srev = read_varuint(&mut s);
        let used_rev = rev.min(srev);
        if used_rev >= 54058 {
            let _tz = read_str(&mut s);
        }
        if used_rev >= 54372 {
            let _disp = read_str(&mut s);
        }
        if used_rev >= 54401 {
            let _patch = read_varuint(&mut s);
        }

        let mut qpkt = Vec::new();
        write_varuint(&mut qpkt, 1); // ClientQuery
        write_str(&mut qpkt, "tra08-q1");
        qpkt.push(1); // initial query
        write_str(&mut qpkt, "analyst");
        write_str(&mut qpkt, "tra08-q1");
        write_str(&mut qpkt, "127.0.0.1:0");
        qpkt.push(1);
        write_str(&mut qpkt, "tra08");
        write_str(&mut qpkt, "localhost");
        write_str(&mut qpkt, "tra08-test");
        write_varuint(&mut qpkt, 24);
        write_varuint(&mut qpkt, 8);
        write_varuint(&mut qpkt, used_rev);
        write_str(&mut qpkt, "quota-1");
        if used_rev >= 54401 {
            write_varuint(&mut qpkt, 0);
        }
        write_str(&mut qpkt, "");
        write_varuint(&mut qpkt, 2); // Complete
        write_varuint(&mut qpkt, 0); // compression=none
        write_str(&mut qpkt, q_a);
        // Empty trailing data block
        write_varuint(&mut qpkt, 2);
        write_str(&mut qpkt, "");
        write_varuint(&mut qpkt, 0);
        write_varuint(&mut qpkt, 0);
        write_varuint(&mut qpkt, 0);
        s.write_all(&qpkt).unwrap();

        let mut ch_err: Option<String> = None;
        loop {
            let p = read_varuint(&mut s);
            match p {
                2 => {
                    // ServerException
                    let mut code_b = [0u8; 4];
                    s.read_exact(&mut code_b).unwrap();
                    let _ename = read_str(&mut s);
                    let msg = read_str(&mut s);
                    ch_err = Some(msg);
                    break;
                }
                5 => break, // EndOfStream
                1 => {
                    // Data block: skip temp_table, block_info, cols, rows
                    let _tmp = read_str(&mut s);
                    loop {
                        let fid = read_varuint(&mut s);
                        if fid == 0 {
                            break;
                        } else if fid == 1 {
                            let mut b = [0u8; 1];
                            s.read_exact(&mut b).unwrap();
                        } else if fid == 2 {
                            let mut b = [0u8; 4];
                            s.read_exact(&mut b).unwrap();
                        }
                    }
                    let cols = read_varuint(&mut s);
                    let rows = read_varuint(&mut s);
                    assert_eq!(rows, 0, "CH TCP Query A must not emit data rows");
                    for _ in 0..cols {
                        let _cn = read_str(&mut s);
                        let _ct = read_str(&mut s);
                    }
                }
                3 => {
                    // Progress
                    let _ = read_varuint(&mut s);
                    let _ = read_varuint(&mut s);
                    let _ = read_varuint(&mut s);
                }
                _ => break,
            }
        }
        let err_txt = ch_err.expect("CH TCP Query A must return ServerException");
        assert!(
            err_txt.to_ascii_lowercase().contains("permission denied"),
            "CH TCP Query A unexpected error: {err_txt}"
        );
    }
}

#[test]
fn tra08_hybrid_correlated_subquery_concurrent_flush_no_deadlock() {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::time::{Duration, Instant};

    let g = DirGuard(temp_dir("hybrid_concurrent_flush"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    db.query("CREATE TABLE allowed_c (tag String) ENGINE = MergeTree() ORDER BY tag")
        .unwrap();
    db.custom_tables()
        .insert_json_each_row_columnar("allowed_c", b"{\"tag\":\"sp-1\"}\n{\"tag\":\"sp-2\"}\n")
        .unwrap();
    db.custom_tables().flush_table("allowed_c").unwrap();

    for step in 1u32..=4 {
        let emb = vec128_json(1.0, step as f32 * 0.1);
        let raw = format!(
            r#"{{"trace_id":"{}","span_id":"{}","name":"sp-{step}","kind":"LLM","status":"OK","step_index":{step},"input":"alpha concurrent probe","start_ns":{},"end_ns":{},"embedding":{emb}}}"#,
            TraceId::new_random().to_hex(),
            SpanId::new_random().to_hex(),
            1_700_000_000_000_000_000u64 + step as u64 * 1_000_000,
            1_700_000_000_001_000_000u64 + step as u64 * 1_000_000,
        );
        let sp = Span::from_json(&trajectdb::codec::json::parse(&raw).unwrap()).unwrap();
        db.ingest_span(sp).unwrap();
    }
    db.flush().unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let db_w = db.clone();
    let stop_w = Arc::clone(&stop);
    let writer = std::thread::spawn(move || {
        let mut i = 10u32;
        while !stop_w.load(Ordering::Relaxed) {
            let emb = vec128_json(1.0, 0.2);
            let raw = format!(
                r#"{{"trace_id":"{}","span_id":"{}","name":"sp-bg-{i}","kind":"LLM","status":"OK","step_index":{i},"input":"alpha bg","start_ns":{},"end_ns":{},"embedding":{emb}}}"#,
                TraceId::new_random().to_hex(),
                SpanId::new_random().to_hex(),
                1_700_000_000_000_000_000u64 + i as u64 * 1_000_000,
                1_700_000_000_001_000_000u64 + i as u64 * 1_000_000,
            );
            let sp = Span::from_json(&trajectdb::codec::json::parse(&raw).unwrap()).unwrap();
            let _ = db_w.ingest_span(sp);
            let _ = db_w.flush();
            std::thread::sleep(Duration::from_millis(50));
            i = i.wrapping_add(1);
        }
    });

    let qvec = vec128_json(1.0, 0.0);
    let q_rrf = format!(
        "SELECT name FROM spans \
         WHERE EXISTS (SELECT 1 FROM allowed_c a WHERE a.tag = spans.name) \
         ORDER BY RRF(BM25_SCORE('alpha'), COSINE_DISTANCE(embedding, {qvec})) DESC LIMIT 5"
    );

    let deadline = Instant::now() + Duration::from_secs(20);
    for iter in 0..15 {
        assert!(
            Instant::now() < deadline,
            "hybrid correlated subquery deadlocked/timed out at iter {iter}"
        );
        let res = db.query(&q_rrf).unwrap();
        assert_eq!(res.rows.len(), 2, "expected sp-1 and sp-2 at iter {iter}");
    }

    stop.store(true, Ordering::Relaxed);
    writer.join().unwrap();
}
