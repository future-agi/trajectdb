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
    // must NOT alias `span_id` <-> `id` either at level 2 OR after upgrading to level 3 on that
    // pre-upgrade MV.
    {
        let _lvl = ApplyLevelScope::enter(2);
        db.query(
            "CREATE MATERIALIZED VIEW id_l2_mv ENGINE = AggregatingMergeTree() ORDER BY id AS \
             SELECT id, countState() AS c FROM spans GROUP BY id",
        )
        .unwrap();
        post_spans_http(
            &db,
            r#"{"trace_id":"3102030405060708090a0b0c0d0e0f10","span_id":"0000000000000032","name":"s2"}"#,
        );
        let mv_raw = db
            .query("SELECT id, countMerge(c) FROM id_l2_mv GROUP BY id")
            .unwrap();
        assert_eq!(mv_raw.rows.len(), 1);
        assert_eq!(mv_raw.rows[0][0], JsonValue::Null);

        let direct_l2 = db
            .query("SELECT span_id, count() FROM spans WHERE name = 's2' GROUP BY span_id")
            .unwrap();
        assert_eq!(direct_l2.rows.len(), 1);
        assert_eq!(
            direct_l2.rows[0][0],
            JsonValue::String("0000000000000032".into()),
            "level-2 query on span_id must not rewrite onto NULL level-2 id_l2_mv"
        );
    }

    // Now at level 3 (post-upgrade): querying `SELECT span_id, count() FROM spans GROUP BY span_id`
    // must STILL not rewrite onto the pre-upgrade `id_l2_mv` that stored NULL!
    let direct_l3 = db
        .query("SELECT span_id, count() FROM spans GROUP BY span_id ORDER BY span_id")
        .unwrap();
    assert!(
        direct_l3
            .rows
            .iter()
            .any(|r| r[0] == JsonValue::String("0000000000000032".into())),
        "post-upgrade level-3 query must not rewrite onto legacy level-2 MV storing NULL alias columns: {:?}",
        direct_l3.rows
    );

    // `parent_span_id` on a root span must remain NULL (never fall through to `attributes.parent_span_id`)
    // at both level 2 and level 3.
    db.query(
        "CREATE MATERIALIZED VIEW parent_mv ENGINE = AggregatingMergeTree() ORDER BY parent_span_id AS \
         SELECT parent_span_id, countState() AS c FROM spans GROUP BY parent_span_id",
    )
    .unwrap();
    {
        let _lvl = ApplyLevelScope::enter(2);
        post_spans_http(
            &db,
            r#"{"trace_id":"3102030405060708090a0b0c0d0e0f10","span_id":"0000000000000033","name":"root_l2","attributes":{"parent_span_id":"attr_parent_l2"}}"#,
        );
    }
    post_spans_http(
        &db,
        r#"{"trace_id":"3102030405060708090a0b0c0d0e0f10","span_id":"0000000000000034","name":"root_l3","attributes":{"parent_span_id":"attr_parent_l3"}}"#,
    );
    let parent_rows = db
        .query("SELECT parent_span_id, countMerge(c) FROM parent_mv GROUP BY parent_span_id")
        .unwrap();
    assert_eq!(parent_rows.rows.len(), 1, "got {:?}", parent_rows.rows);
    assert_eq!(parent_rows.rows[0][0], JsonValue::Null);
    assert_eq!(parent_rows.rows[0][1].as_i64(), Some(2));
}

/// Non-deterministic column defaults (`now64(3)`, `generateUUIDv4()`) must never be evaluated
/// independently per replica inside materialized view ingestion.
#[test]
fn span_mv_skips_nondeterministic_default_expr_on_ingest() {
    let g = DirGuard(temp_dir("nondet_def"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    db.query("ALTER TABLE spans ADD COLUMN gen_ts Int64 DEFAULT now64(3)")
        .unwrap();
    db.query("ALTER TABLE spans ADD COLUMN gen_id String DEFAULT generateUUIDv4()")
        .unwrap();
    db.query(
        "CREATE MATERIALIZED VIEW nondet_mv ENGINE = AggregatingMergeTree() ORDER BY (gen_ts, gen_id) AS \
         SELECT gen_ts, gen_id, countState() AS c FROM spans GROUP BY gen_ts, gen_id",
    )
    .unwrap();

    post_spans_http(
        &db,
        r#"{"trace_id":"4102030405060708090a0b0c0d0e0f10","span_id":"0000000000000041","name":"s1"}"#,
    );
    post_spans_http(
        &db,
        r#"{"trace_id":"4102030405060708090a0b0c0d0e0f10","span_id":"0000000000000042","name":"s2"}"#,
    );

    let res = db
        .query("SELECT gen_ts, gen_id, countMerge(c) FROM nondet_mv GROUP BY gen_ts, gen_id")
        .unwrap();
    assert_eq!(
        res.rows.len(),
        1,
        "non-deterministic defaults must collapse deterministically to NULL rather than producing per-call values: {:?}",
        res.rows
    );
    assert_eq!(res.rows[0][0], JsonValue::Null);
    assert_eq!(res.rows[0][1], JsonValue::Null);
    assert_eq!(res.rows[0][2].as_i64(), Some(2));
}

/// After a `DELETE` or `PURGE TRACE` rebuilds span MVs (and after database reopen replays WAL
/// payloads in bounded chunks), views referencing `output_text`, `input_text`, `tool_args`, and
/// `tool_result` must preserve all surviving text payloads.
#[test]
fn span_mv_preserves_text_payloads_after_delete_rebuild_and_reopen() {
    let g = DirGuard(temp_dir("delete_rebuild_text"));
    let long_out = "O".repeat(8_192);
    let long_in = "I".repeat(8_192);
    let long_args = format!(r#"{{"payload":"{}"}}"#, "A".repeat(8_192));
    let long_res = "R".repeat(8_192);
    {
        let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
        db.query(
            "CREATE MATERIALIZED VIEW text_mv ENGINE = AggregatingMergeTree() ORDER BY user_id AS \
             SELECT user_id, \
                    countIfState(notEmpty(output_text)) AS out_cnt, \
                    countIfState(notEmpty(input_text)) AS in_cnt, \
                    countIfState(notEmpty(tool_args)) AS args_cnt, \
                    countIfState(notEmpty(tool_result)) AS res_cnt \
             FROM spans GROUP BY user_id",
        )
        .unwrap();
        let body_keep = format!(
            r#"{{"trace_id":"5102030405060708090a0b0c0d0e0f10","span_id":"0000000000000051","name":"keep","user_id":"keep_u","input":"{long_in}","output":"{long_out}","tool_args":{},"tool_result":"{long_res}"}}"#,
            JsonValue::String(long_args.clone()).to_canonical_string()
        );
        let body_del = format!(
            r#"{{"trace_id":"5202030405060708090a0b0c0d0e0f10","span_id":"0000000000000052","name":"drop","user_id":"drop_u","input":"{long_in}","output":"{long_out}","tool_args":{},"tool_result":"{long_res}"}}"#,
            JsonValue::String(long_args).to_canonical_string()
        );
        post_spans_http(&db, &body_keep);
        post_spans_http(&db, &body_del);
        db.flush().unwrap();

        // Purge one trace to trigger `try_finish_span_view_rebuild` over stored Merkle-backed spans.
        db.query("PURGE TRACE '5202030405060708090a0b0c0d0e0f10'")
            .unwrap();

        let after_purge = db
            .query(
                "SELECT user_id, countIfMerge(out_cnt), countIfMerge(in_cnt), countIfMerge(args_cnt), countIfMerge(res_cnt) \
                 FROM text_mv GROUP BY user_id",
            )
            .unwrap();
        assert_eq!(after_purge.rows.len(), 1, "got {:?}", after_purge.rows);
        assert_eq!(after_purge.rows[0][0], JsonValue::String("keep_u".into()));
        assert_eq!(after_purge.rows[0][1].as_i64(), Some(1));
        assert_eq!(after_purge.rows[0][2].as_i64(), Some(1));
        assert_eq!(after_purge.rows[0][3].as_i64(), Some(1));
        assert_eq!(after_purge.rows[0][4].as_i64(), Some(1));

        // Add another unflushed span before reopen to exercise chunked startup WAL replay hydration.
        let body_wal = format!(
            r#"{{"trace_id":"5302030405060708090a0b0c0d0e0f10","span_id":"0000000000000053","name":"wal_u","user_id":"keep_u","input":"{long_in}","output":"{long_out}","tool_result":"{long_res}"}}"#
        );
        post_spans_http(&db, &body_wal);
    }

    let reopened = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    let after_reopen = reopened
        .query(
            "SELECT user_id, countIfMerge(out_cnt), countIfMerge(in_cnt), countIfMerge(args_cnt), countIfMerge(res_cnt) \
             FROM text_mv GROUP BY user_id",
        )
        .unwrap();
    assert_eq!(after_reopen.rows.len(), 1, "got {:?}", after_reopen.rows);
    assert_eq!(after_reopen.rows[0][1].as_i64(), Some(2));
    assert_eq!(after_reopen.rows[0][2].as_i64(), Some(2));
    assert_eq!(after_reopen.rows[0][3].as_i64(), Some(1));
    assert_eq!(after_reopen.rows[0][4].as_i64(), Some(2));
}

/// Startup WAL replay into views must run under the shard's persisted apply level
/// (`multi_raft/shard_*/apply_level.state`) rather than activating level-3 rules on a level-2 shard.
#[test]
fn span_mv_startup_wal_replay_respects_persisted_level2_shard_state() {
    use trajectdb::cluster::apply_level::ApplyLevelScope;

    let g = DirGuard(temp_dir("replay_l2_state"));
    {
        let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
        db.query("ALTER TABLE spans ADD COLUMN tier String DEFAULT 'free'")
            .unwrap();
        {
            let _lvl = ApplyLevelScope::enter(2);
            db.query(
                "CREATE MATERIALIZED VIEW replay_tier_mv ENGINE = AggregatingMergeTree() ORDER BY tier AS \
                 SELECT tier, countState() AS c FROM spans GROUP BY tier",
            )
            .unwrap();
            post_spans_http(
                &db,
                r#"{"trace_id":"6102030405060708090a0b0c0d0e0f10","span_id":"0000000000000061","name":"s1"}"#,
            );
        }
        // Reset MV checkpoint and watermark to force open-time WAL replay of the level-2 span.
        drop(db);
    }
    let shard_dir = g.0.join("multi_raft").join("shard_0");
    std::fs::create_dir_all(&shard_dir).unwrap();
    std::fs::write(shard_dir.join("apply_level.state"), "active_level=2\n").unwrap();
    // Simulate a crash before MV WAL/watermark commit so open-time WAL replay feeds the span.
    let wm_path = g.0.join("mv_watermark.lsn");
    let _ = std::fs::remove_file(&wm_path);
    let _ = std::fs::remove_file(g.0.join("mv_states").join("replay_tier_mv.wal"));
    let _ = std::fs::remove_file(g.0.join("mv_states").join("replay_tier_mv.bin"));

    {
        let reopened = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
        let res = reopened
            .query("SELECT tier, countMerge(c) FROM replay_tier_mv GROUP BY tier")
            .unwrap();
        assert_eq!(res.rows.len(), 1, "got {:?}", res.rows);
        assert_eq!(
            res.rows[0][0],
            JsonValue::Null,
            "level-2 shard startup WAL replay must not apply level-3 column defaults"
        );
        assert_eq!(res.rows[0][1].as_i64(), Some(1));
    }

    // Positive control: once the shard adopts level 3, startup WAL replay resolves DEFAULT 'free'.
    std::fs::write(shard_dir.join("apply_level.state"), "active_level=3\n").unwrap();
    assert!(wm_path.exists(), "expected mv_watermark.lsn after l2 reopen");
    std::fs::remove_file(&wm_path).unwrap();
    let _ = std::fs::remove_file(g.0.join("mv_states").join("replay_tier_mv.wal"));
    let _ = std::fs::remove_file(g.0.join("mv_states").join("replay_tier_mv.bin"));

    let reopened_l3 = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    let res_l3 = reopened_l3
        .query("SELECT tier, countMerge(c) FROM replay_tier_mv GROUP BY tier")
        .unwrap();
    assert_eq!(res_l3.rows.len(), 1, "got {:?}", res_l3.rows);
    assert_eq!(res_l3.rows[0][0], JsonValue::String("free".into()));
    assert_eq!(res_l3.rows[0][1].as_i64(), Some(1));
}

/// Pre-upgrade (`span_alias_v3 == false`) MVs referencing `end_user_id` or defaulted `ALTER`
/// extension columns must never match transparent MV rewrites at level 2 or after upgrading to
/// level 3; and renamed large extension attributes must hydrate during `PURGE`/`DELETE` rebuilds.
#[test]
fn span_mv_end_user_id_defaulted_ext_rewrite_gating_and_renamed_attr_rebuild() {
    use trajectdb::cluster::apply_level::ApplyLevelScope;

    let g = DirGuard(temp_dir("end_user_ext_gate"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    db.query("ALTER TABLE spans ADD COLUMN plan String DEFAULT 'starter'")
        .unwrap();

    // Create two pre-upgrade level-2 MVs (`span_alias_v3 == false`): one grouped by `end_user_id`
    // and one grouped by the defaulted extension column `plan`.
    {
        let _lvl = ApplyLevelScope::enter(2);
        db.query(
            "CREATE MATERIALIZED VIEW legacy_end_user_mv ENGINE = AggregatingMergeTree() ORDER BY end_user_id AS \
             SELECT end_user_id, countState() AS c FROM spans GROUP BY end_user_id",
        )
        .unwrap();
        db.query(
            "CREATE MATERIALIZED VIEW legacy_plan_mv ENGINE = AggregatingMergeTree() ORDER BY plan AS \
             SELECT plan, countState() AS c FROM spans GROUP BY plan",
        )
        .unwrap();
        post_spans_http(
            &db,
            r#"{"trace_id":"7102030405060708090a0b0c0d0e0f10","span_id":"0000000000000071","name":"s1","user_id":"u_42"}"#,
        );

        // Confirm the legacy MVs themselves stored NULL under level-2 rules.
        let raw_eu = db
            .query("SELECT end_user_id, countMerge(c) FROM legacy_end_user_mv GROUP BY end_user_id")
            .unwrap();
        assert_eq!(raw_eu.rows[0][0], JsonValue::Null);
        let raw_plan = db
            .query("SELECT plan, countMerge(c) FROM legacy_plan_mv GROUP BY plan")
            .unwrap();
        assert_eq!(raw_plan.rows[0][0], JsonValue::Null);

        // At level 2, SELECTs against `spans` must return exact base values, not legacy NULLs.
        let q_uid_l2 = db
            .query("SELECT user_id, count() FROM spans GROUP BY user_id")
            .unwrap();
        assert_eq!(q_uid_l2.rows[0][0], JsonValue::String("u_42".into()));
        let q_eu_l2 = db
            .query("SELECT end_user_id, count() FROM spans GROUP BY end_user_id")
            .unwrap();
        assert_eq!(q_eu_l2.rows[0][0], JsonValue::String("u_42".into()));
        let q_plan_l2 = db
            .query("SELECT plan, count() FROM spans GROUP BY plan")
            .unwrap();
        assert_eq!(q_plan_l2.rows[0][0], JsonValue::String("starter".into()));
    }

    // After upgrading to level 3, the pre-upgrade legacy MVs (`span_alias_v3 == false`) must STILL
    // never match `SELECT user_id`, `SELECT end_user_id`, or `SELECT plan`.
    let q_uid_l3 = db
        .query("SELECT user_id, count() FROM spans GROUP BY user_id")
        .unwrap();
    assert_eq!(q_uid_l3.rows.len(), 1);
    assert_eq!(q_uid_l3.rows[0][0], JsonValue::String("u_42".into()));
    assert_eq!(q_uid_l3.rows[0][1].as_i64(), Some(1));

    let q_eu_l3 = db
        .query("SELECT end_user_id, count() FROM spans GROUP BY end_user_id")
        .unwrap();
    assert_eq!(q_eu_l3.rows.len(), 1);
    assert_eq!(q_eu_l3.rows[0][0], JsonValue::String("u_42".into()));
    assert_eq!(q_eu_l3.rows[0][1].as_i64(), Some(1));

    let q_plan_l3 = db
        .query("SELECT plan, count() FROM spans GROUP BY plan")
        .unwrap();
    assert_eq!(q_plan_l3.rows.len(), 1);
    assert_eq!(q_plan_l3.rows[0][0], JsonValue::String("starter".into()));
    assert_eq!(q_plan_l3.rows[0][1].as_i64(), Some(1));

    // A fresh level-3 MV (`span_alias_v3 == true`) over `end_user_id` DOES populate `'u_42'`.
    db.query(
        "CREATE MATERIALIZED VIEW l3_end_user_mv ENGINE = AggregatingMergeTree() ORDER BY end_user_id POPULATE AS \
         SELECT end_user_id, countState() AS c FROM spans GROUP BY end_user_id",
    )
    .unwrap();
    let l3_mv_rows = db
        .query("SELECT end_user_id, countMerge(c) FROM l3_end_user_mv GROUP BY end_user_id")
        .unwrap();
    assert_eq!(l3_mv_rows.rows[0][0], JsonValue::String("u_42".into()));
    assert_eq!(l3_mv_rows.rows[0][1].as_i64(), Some(1));

    // Renamed large extension attribute must hydrate during `PURGE TRACE` rebuild.
    db.query("ALTER TABLE spans ADD COLUMN orig_big String")
        .unwrap();
    db.query("ALTER TABLE spans RENAME COLUMN orig_big TO renamed_big")
        .unwrap();
    db.query(
        "CREATE MATERIALIZED VIEW renamed_big_mv ENGINE = AggregatingMergeTree() ORDER BY user_id AS \
         SELECT user_id, countIfState(notEmpty(renamed_big)) AS c FROM spans GROUP BY user_id",
    )
    .unwrap();
    let big_val = "B".repeat(8_192);
    post_spans_http(
        &db,
        &format!(
            r#"{{"trace_id":"7202030405060708090a0b0c0d0e0f10","span_id":"0000000000000072","name":"keep_big","user_id":"keep_b","attributes":{{"orig_big":"{big_val}"}}}}"#
        ),
    );
    post_spans_http(
        &db,
        &format!(
            r#"{{"trace_id":"7302030405060708090a0b0c0d0e0f10","span_id":"0000000000000073","name":"drop_big","user_id":"drop_b","attributes":{{"orig_big":"{big_val}"}}}}"#
        ),
    );
    db.flush().unwrap();
    db.query("PURGE TRACE '7302030405060708090a0b0c0d0e0f10'")
        .unwrap();

    let rb = db
        .query("SELECT user_id, countIfMerge(c) FROM renamed_big_mv WHERE user_id = 'keep_b' GROUP BY user_id")
        .unwrap();
    assert_eq!(rb.rows.len(), 1, "got {:?}", rb.rows);
    assert_eq!(rb.rows[0][1].as_i64(), Some(1));
}
