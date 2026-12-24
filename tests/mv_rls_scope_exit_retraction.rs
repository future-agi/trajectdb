//! Regression tests verifying that LWW span and score updates that move an entity out of a
//! materialized view's live RLS scope retract the prior in-scope contribution from the view,
//! matching a `WHERE` filter leaving scope.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::codec::json::{self, JsonValue};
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
    let dir = std::env::temp_dir().join(format!("trajectdb_mv_rls_exit_{prefix}_{pid}_{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn mk_lww_span(trace_hex: &str, span_hex: &str, env: &str, model: &str, cost: f64, ver: u64) -> Span {
    let mut sp = Span {
        trace_id: TraceId::from_hex(trace_hex).unwrap(),
        span_id: SpanId::from_hex(span_hex).unwrap(),
        name: "op".into(),
        model: model.into(),
        cost_usd: cost,
        ..Span::default()
    };
    let mut attrs = BTreeMap::new();
    attrs.insert("environment".into(), JsonValue::String(env.into()));
    attrs.insert("_version".into(), JsonValue::Int(ver as i64));
    sp.attributes = attrs;
    sp
}

/// Positive control: an explicit `WHERE environment = 'prod'` clause in a materialized view
/// retracts v1 when v2 moves to `environment = 'staging'`.
#[test]
fn span_mv_where_filter_exit_retraction_positive_control() {
    let g = DirGuard(temp_dir("where_pos"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    db.query(
        "CREATE MATERIALIZED VIEW prod_where_mv ENGINE = AggregatingMergeTree() ORDER BY model AS \
         SELECT model, countState() AS c, sumState(cost_usd) AS s \
         FROM spans WHERE environment = 'prod' GROUP BY model",
    )
    .unwrap();

    let tid = "0102030405060708090a0b0c0d0e0f10";
    let sid = "0000000000000001";
    db.ingest_spans_lww(vec![mk_lww_span(tid, sid, "prod", "gpt-4o", 5.0, 1)])
        .unwrap();
    let r1 = db
        .query("SELECT model, countMerge(c), sumMerge(s) FROM prod_where_mv GROUP BY model")
        .unwrap();
    assert_eq!(r1.rows.len(), 1);
    assert_eq!(r1.rows[0][1].as_i64(), Some(1));

    db.ingest_spans_lww(vec![mk_lww_span(tid, sid, "staging", "gpt-4o", 5.0, 2)])
        .unwrap();
    let r2 = db
        .query("SELECT model, countMerge(c), sumMerge(s) FROM prod_where_mv GROUP BY model")
        .unwrap();
    assert!(
        r2.rows.is_empty() || r2.rows[0][1].as_i64() == Some(0),
        "WHERE-filtered MV must retract v1 when v2 leaves scope, got {:?}",
        r2.rows
    );
}

/// A span update (higher `_version`) that changes an RLS-filtered column (`environment`: `'prod'` ->
/// `'staging'`) must retract the prior contribution from a role's RLS-scoped materialized view so
/// the view matches `SELECT count() FROM spans` for that role.
#[test]
fn span_update_leaving_mv_rls_scope_retracts_prior_contribution() {
    let g = DirGuard(temp_dir("span_rls_exit"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    db.query("CREATE ROLE prod_role WRITE API_KEY 'k_prod'").unwrap();
    db.query("GRANT WRITE ON * TO prod_role").unwrap();
    db.query("CREATE POLICY pol_prod ON spans FOR prod_role USING environment = 'prod'")
        .unwrap();

    db.query_as_role(
        "CREATE MATERIALIZED VIEW prod_rls_mv ENGINE = AggregatingMergeTree() ORDER BY model AS \
         SELECT model, countState() AS c, sumState(cost_usd) AS s FROM spans GROUP BY model",
        Some("prod_role"),
    )
    .unwrap();

    let tid = "1102030405060708090a0b0c0d0e0f10";
    let sid = "0000000000000011";
    // Admin (unscoped ingester) writes v1 in prod, then v2 in staging.
    db.ingest_spans_lww(vec![mk_lww_span(tid, sid, "prod", "gpt-4o", 5.0, 1)])
        .unwrap();
    let before = db
        .query_as_role(
            "SELECT model, countMerge(c), sumMerge(s) FROM prod_rls_mv GROUP BY model",
            Some("prod_role"),
        )
        .unwrap();
    assert_eq!(before.rows.len(), 1);
    assert_eq!(before.rows[0][1].as_i64(), Some(1));
    assert!((before.rows[0][2].as_f64().unwrap() - 5.0).abs() < 1e-6);

    // v2 leaves prod_role's RLS scope.
    db.ingest_spans_lww(vec![mk_lww_span(tid, sid, "staging", "gpt-4o", 5.0, 2)])
        .unwrap();

    // Base table as prod_role no longer sees the span.
    let base_cnt = db
        .query_as_role("SELECT count() FROM spans", Some("prod_role"))
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(base_cnt, 0);

    // The MV must also drop the retracted count and cost to 0.
    let after = db
        .query_as_role(
            "SELECT model, countMerge(c), sumMerge(s) FROM prod_rls_mv GROUP BY model",
            Some("prod_role"),
        )
        .unwrap();
    assert!(
        after.rows.is_empty() || after.rows[0][1].as_i64() == Some(0),
        "RLS-scoped MV kept stale contribution after v2 left scope: {:?}",
        after.rows
    );

    // Stale replay of v1 must NOT resurrect the retracted span.
    db.ingest_spans_lww(vec![mk_lww_span(tid, sid, "prod", "gpt-4o", 5.0, 1)])
        .unwrap();
    let after_stale = db
        .query_as_role(
            "SELECT model, countMerge(c), sumMerge(s) FROM prod_rls_mv GROUP BY model",
            Some("prod_role"),
        )
        .unwrap();
    assert!(
        after_stale.rows.is_empty() || after_stale.rows[0][1].as_i64() == Some(0),
        "stale v1 replay must not resurrect span that moved out of RLS scope: {:?}",
        after_stale.rows
    );
}

/// Sibling path: a score re-grade (higher `version_ns`) that leaves a score MV's RLS scope must
/// also retract its prior contribution.
#[test]
fn score_update_leaving_mv_rls_scope_retracts_prior_contribution() {
    let g = DirGuard(temp_dir("score_rls_exit"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    db.query("CREATE ROLE human_eval WRITE API_KEY 'k_he'").unwrap();
    db.query("GRANT WRITE ON * TO human_eval").unwrap();
    db.query("CREATE POLICY pol_human_sc ON scores FOR human_eval USING source = 'HUMAN'")
        .unwrap();

    db.query_as_role(
        "CREATE MATERIALIZED VIEW human_scores_mv ENGINE = AggregatingMergeTree() ORDER BY name AS \
         SELECT name, countState() AS c, sumState(value_num) AS s FROM scores GROUP BY name",
        Some("human_eval"),
    )
    .unwrap();

    let v1 = json::parse(
        r#"{"score_id":"sc-1","trace_id":"2102030405060708090a0b0c0d0e0f10","span_id":"0000000000000021","name":"accuracy","value":0.9,"source":"HUMAN","version_ns":100}"#,
    )
    .unwrap();
    db.ingest_score_json_as_role(&[v1], None).unwrap();

    let before = db
        .query_as_role(
            "SELECT name, countMerge(c), sumMerge(s) FROM human_scores_mv GROUP BY name",
            Some("human_eval"),
        )
        .unwrap();
    assert_eq!(before.rows.len(), 1);
    assert_eq!(before.rows[0][1].as_i64(), Some(1));

    // Re-grade same score_id with higher version_ns and different `source` leaving HUMAN scope.
    let v2 = json::parse(
        r#"{"score_id":"sc-1","trace_id":"2102030405060708090a0b0c0d0e0f10","span_id":"0000000000000021","name":"accuracy","value":0.2,"source":"LLM_JUDGE","version_ns":200}"#,
    )
    .unwrap();
    db.ingest_score_json_as_role(&[v2], None).unwrap();

    let after = db
        .query_as_role(
            "SELECT name, countMerge(c), sumMerge(s) FROM human_scores_mv GROUP BY name",
            Some("human_eval"),
        )
        .unwrap();
    assert!(
        after.rows.is_empty() || after.rows[0][1].as_i64() == Some(0),
        "RLS-scoped score MV kept stale contribution after re-grade left scope: {:?}",
        after.rows
    );
}
