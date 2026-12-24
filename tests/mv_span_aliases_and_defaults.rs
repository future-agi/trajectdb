//! Regression tests for span materialized view resolution of ALTER-added column DEFAULTs and
//! documented SQL column aliases (`end_user_id`, `id`, `output_text`, `output`, `input_text`,
//! `input`, `tool_args`, `tool_result`).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::server::http::HttpRequest;
use trajectdb::server::routes::handle_request;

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
    let dir = std::env::temp_dir().join(format!("trajectdb_mv_span_alias_{prefix}_{pid}_{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn post_spans_http(db: &TrajectDb, body: &str) {
    let req = HttpRequest {
        method: "POST".into(),
        path: "/api/v1/spans".into(),
        query: String::new(),
        headers: HashMap::new(),
        body: body.as_bytes().to_vec(),
    };
    let resp = handle_request(db, &req);
    assert!(
        resp.status == 200 || resp.status == 201,
        "POST /api/v1/spans failed (status {}): {}",
        resp.status,
        String::from_utf8_lossy(&resp.body)
    );
}

/// Positive control: core built-in span columns (`user_id`, `span_id`, `cost_usd`) match between
/// incremental materialized view and direct SELECT on `spans`.
#[test]
fn span_mv_core_columns_positive_control() {
    let g = DirGuard(temp_dir("pos"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    post_spans_http(
        &db,
        r#"{"trace_id":"0102030405060708090a0b0c0d0e0f10","span_id":"0000000000000001","name":"s1","user_id":"alice","cost_usd":1.5}"#,
    );
    db.query(
        "CREATE MATERIALIZED VIEW core_mv ENGINE = AggregatingMergeTree() ORDER BY user_id POPULATE AS \
         SELECT user_id, countState() AS c, sumState(cost_usd) AS s FROM spans GROUP BY user_id",
    )
    .unwrap();
    post_spans_http(
        &db,
        r#"{"trace_id":"0102030405060708090a0b0c0d0e0f10","span_id":"0000000000000002","name":"s2","user_id":"alice","cost_usd":2.5}"#,
    );

    let mv = db
        .query("SELECT user_id, countMerge(c), sumMerge(s) FROM core_mv GROUP BY user_id ORDER BY user_id")
        .unwrap();
    let direct = db
        .query("SELECT user_id, count(), sum(cost_usd) FROM spans GROUP BY user_id ORDER BY user_id")
        .unwrap();
    assert_eq!(mv.rows, direct.rows);
    assert_eq!(mv.rows.len(), 1);
    assert_eq!(mv.rows[0][0], JsonValue::String("alice".into()));
    assert_eq!(mv.rows[0][1].as_i64(), Some(2));
}

/// Span MVs must apply `ALTER TABLE spans ADD COLUMN ... DEFAULT ...` during both `POPULATE` and
/// live incremental ingest so MV groups match direct `SELECT` on `spans`.
#[test]
fn span_mv_resolves_alter_added_column_defaults() {
    let g = DirGuard(temp_dir("alter_default"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    db.query("ALTER TABLE spans ADD COLUMN tier String DEFAULT 'free'")
        .unwrap();

    // Span ingested without explicit `tier` before MV creation (exercises POPULATE).
    post_spans_http(
        &db,
        r#"{"trace_id":"1102030405060708090a0b0c0d0e0f10","span_id":"0000000000000011","name":"s1","user_id":"u1"}"#,
    );
    db.query(
        "CREATE MATERIALIZED VIEW tier_mv ENGINE = AggregatingMergeTree() ORDER BY tier POPULATE AS \
         SELECT tier, countState() AS c FROM spans GROUP BY tier",
    )
    .unwrap();

    // Live ingest: one span omitting `tier` (should inherit DEFAULT 'free') and one explicit 'pro'.
    post_spans_http(
        &db,
        r#"{"trace_id":"1102030405060708090a0b0c0d0e0f10","span_id":"0000000000000012","name":"s2","user_id":"u2"}"#,
    );
    post_spans_http(
        &db,
        r#"{"trace_id":"1102030405060708090a0b0c0d0e0f10","span_id":"0000000000000013","name":"s3","user_id":"u3","attributes":{"tier":"pro"}}"#,
    );

    let mv = db
        .query("SELECT tier, countMerge(c) AS cnt FROM tier_mv GROUP BY tier ORDER BY tier")
        .unwrap();
    let direct = db
        .query("SELECT tier, count() AS cnt FROM spans GROUP BY tier ORDER BY tier")
        .unwrap();
    assert_eq!(
        mv.rows, direct.rows,
        "tier_mv rows {:?} diverged from direct spans query {:?}",
        mv.rows, direct.rows
    );
    assert_eq!(mv.rows.len(), 2);
    assert_eq!(mv.rows[0][0], JsonValue::String("free".into()));
    assert_eq!(mv.rows[0][1].as_i64(), Some(2));
    assert_eq!(mv.rows[1][0], JsonValue::String("pro".into()));
    assert_eq!(mv.rows[1][1].as_i64(), Some(1));
}

/// Span MVs must resolve documented SQL aliases (`end_user_id`, `id`, `output_text`, `output`,
/// `input_text`, `input`, `tool_args`, `tool_result`) consistently with direct `SELECT` on `spans`
/// across both `POPULATE` and live ingest.
#[test]
fn span_mv_resolves_documented_sql_aliases_and_text_columns() {
    let g = DirGuard(temp_dir("aliases"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    // Span 1 ingested via JSON using `end_user_id`, `id`, `output`, `input`, `tool_args`, `tool_result`.
    post_spans_http(
        &db,
        r#"{"trace_id":"2102030405060708090a0b0c0d0e0f10","id":"00000000000000a1","name":"call1","end_user_id":"u1","input":"hello","output":"world","tool_args":"{\"a\":1}","tool_result":"ok"}"#,
    );

    db.query(
        "CREATE MATERIALIZED VIEW alias_mv ENGINE = AggregatingMergeTree() ORDER BY end_user_id POPULATE AS \
         SELECT end_user_id, \
                uniqState(id) AS uids, \
                countIfState(notEmpty(output_text)) AS out_txt_cnt, \
                countIfState(notEmpty(output)) AS out_alias_cnt, \
                countIfState(notEmpty(input_text)) AS in_txt_cnt, \
                countIfState(notEmpty(tool_args)) AS args_cnt, \
                countIfState(notEmpty(tool_result)) AS res_cnt \
         FROM spans \
         WHERE end_user_id IS NOT NULL \
         GROUP BY end_user_id",
    )
    .unwrap();

    // Span 2 ingested live after MV creation.
    post_spans_http(
        &db,
        r#"{"trace_id":"2102030405060708090a0b0c0d0e0f10","id":"00000000000000a2","name":"call2","end_user_id":"u1","input":"hi2","output":"bye2","tool_args":"{\"b\":2}","tool_result":"done"}"#,
    );
    post_spans_http(
        &db,
        r#"{"trace_id":"2102030405060708090a0b0c0d0e0f10","id":"00000000000000a3","name":"call3","end_user_id":"u2","output_text":"only_out"}"#,
    );

    let mv = db
        .query(
            "SELECT end_user_id, uniqMerge(uids), countIfMerge(out_txt_cnt), countIfMerge(out_alias_cnt), \
                    countIfMerge(in_txt_cnt), countIfMerge(args_cnt), countIfMerge(res_cnt) \
             FROM alias_mv GROUP BY end_user_id ORDER BY end_user_id",
        )
        .unwrap();
    let direct = db
        .query(
            "SELECT end_user_id, uniq(id), countIf(notEmpty(output_text)), countIf(notEmpty(output)), \
                    countIf(notEmpty(input_text)), countIf(notEmpty(tool_args)), countIf(notEmpty(tool_result)) \
             FROM spans WHERE end_user_id IS NOT NULL GROUP BY end_user_id ORDER BY end_user_id",
        )
        .unwrap();

    assert_eq!(
        mv.rows, direct.rows,
        "alias_mv rows {:?} diverged from direct spans query {:?}",
        mv.rows, direct.rows
    );
    assert_eq!(mv.rows.len(), 2);
    assert_eq!(mv.rows[0][0], JsonValue::String("u1".into()));
    assert_eq!(mv.rows[0][1].as_i64(), Some(2));
    assert_eq!(mv.rows[0][2].as_i64(), Some(2));
    assert_eq!(mv.rows[0][3].as_i64(), Some(2));
    assert_eq!(mv.rows[0][4].as_i64(), Some(2));
    assert_eq!(mv.rows[0][5].as_i64(), Some(2));
    assert_eq!(mv.rows[0][6].as_i64(), Some(2));
    assert_eq!(mv.rows[1][0], JsonValue::String("u2".into()));
    assert_eq!(mv.rows[1][1].as_i64(), Some(1));
    assert_eq!(mv.rows[1][2].as_i64(), Some(1));
}

/// Rolling-upgrade compatibility: at apply level 2, replicated span MV evaluation keeps the
/// pre-level-3 column lookup behavior so mixed-version clusters never diverge before level 3
/// adoption.
#[test]
fn span_mv_apply_level_2_preserves_legacy_lookup() {
    use trajectdb::cluster::apply_level::ApplyLevelScope;
    let g = DirGuard(temp_dir("lvl2_compat"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    db.query("ALTER TABLE spans ADD COLUMN tier String DEFAULT 'free'")
        .unwrap();
    db.query(
        "CREATE MATERIALIZED VIEW tier_l2_mv ENGINE = AggregatingMergeTree() ORDER BY tier AS \
         SELECT tier, countState() AS c FROM spans GROUP BY tier",
    )
    .unwrap();
    {
        let _lvl = ApplyLevelScope::enter(2);
        post_spans_http(
            &db,
            r#"{"trace_id":"3102030405060708090a0b0c0d0e0f10","span_id":"0000000000000031","name":"s1"}"#,
        );
    }
    let res = db
        .query("SELECT tier, countMerge(c) FROM tier_l2_mv GROUP BY tier")
        .unwrap();
    assert_eq!(res.rows.len(), 1);
    assert_eq!(res.rows[0][0], JsonValue::Null);

    // At apply level 2, an MV created over alias `id` stores NULL for `id`; transparent MV rewrite
    // must NOT alias `span_id` <-> `id` at level 2 and serve NULL rows from that MV.
    db.query(
        "CREATE MATERIALIZED VIEW id_l2_mv ENGINE = AggregatingMergeTree() ORDER BY id AS \
         SELECT id, countState() AS c FROM spans GROUP BY id",
    )
    .unwrap();
    {
        let _lvl = ApplyLevelScope::enter(2);
        post_spans_http(
            &db,
            r#"{"trace_id":"3102030405060708090a0b0c0d0e0f10","span_id":"0000000000000032","name":"s2"}"#,
        );
        let mv_raw = db
            .query("SELECT id, countMerge(c) FROM id_l2_mv GROUP BY id")
            .unwrap();
        assert_eq!(mv_raw.rows.len(), 1);
        assert_eq!(mv_raw.rows[0][0], JsonValue::Null);

        let direct = db
            .query("SELECT span_id, count() FROM spans WHERE name = 's2' GROUP BY span_id")
            .unwrap();
        assert_eq!(direct.rows.len(), 1);
        assert_eq!(
            direct.rows[0][0],
            JsonValue::String("0000000000000032".into()),
            "level-2 query on span_id must not rewrite onto NULL level-2 id_l2_mv"
        );
    }
}
