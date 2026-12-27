//! End-to-end verification for v0.9 ClickHouse SQL DDL/DML, Materialized Views (`*State`/`*Merge`),
//! In-Memory Dictionaries (`dictGet*`/`dictHas`/`SYSTEM RELOAD DICTIONARY`), Custom
//! `ReplacingMergeTree` Tables (`FINAL`, `JOIN`, `ALTER TABLE ... DELETE WHERE`, `SHOW TABLES`,
//! `DESCRIBE`), Lossless IDs + Cross-Tenant LWW Isolation, Typed ClickHouse Schema on 0-Row
//! Results, and True Stateless S3 SQL Execution (`SEARCH_TEXT` + zone-map pruned reads with ZERO
//! local `.tseg` files).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{
    SpanId, TraceId, ATTR_RAW_PARENT_SPAN_ID, ATTR_RAW_SPAN_ID, ATTR_RAW_TRACE_ID,
};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::query::executor::clickhouse_column_type;
use trajectdb::storage::dictionaries::DictValue;
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::storage::stateless_ingest::{StatelessDurability, StatelessS3Config};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "tdb_v09_sql_{}_{}",
            tag,
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn open_db(&self) -> TrajectDb {
        TrajectDb::open(DbConfig::new(&self.path)).unwrap()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn count_tseg_files(dir: &Path) -> usize {
    let mut count = 0usize;
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                count += count_tseg_files(&p);
            } else if p.extension().and_then(|e| e.to_str()) == Some("tseg") {
                count += 1;
            }
        }
    }
    count
}

#[allow(clippy::too_many_arguments)]
fn make_span(
    trace_id: TraceId,
    name: &str,
    model: &str,
    user_id: &str,
    start_ns: u64,
    duration_ms: u64,
    cost_usd: f64,
    status: SpanStatus,
) -> Span {
    Span {
        trace_id,
        span_id: SpanId::new_random(),
        name: name.into(),
        kind: SpanKind::Llm,
        provider: "openai".into(),
        model: model.into(),
        user_id: user_id.into(),
        start_ns,
        end_ns: start_ns + duration_ms * 1_000_000,
        status,
        input_tokens: 100,
        output_tokens: 50,
        cost_usd,
        ..Span::default()
    }
}

#[test]
fn test_01_materialized_views_ddl_merge_combinators_and_rbac() {
    let dir = TempDir::new("mv_ddl");
    let db = dir.open_db();

    // Create an incremental ClickHouse AggregatingMergeTree MV with TO <target>, time bucketing,
    // *State, *IfState, uniqState, quantileState, quantilesTDigestState, argMaxState, argMinState!
    db.query(
        "CREATE MATERIALIZED VIEW IF NOT EXISTS mv_model_hourly \
         TO model_hourly_agg \
         ENGINE = AggregatingMergeTree \
         ORDER BY (model, hour) \
         AS SELECT \
            model, \
            toStartOfHour(start_time) AS hour, \
            countState() AS cnt, \
            sumState(cost_usd) AS total_cost, \
            avgState(duration_ms) AS avg_lat, \
            minState(duration_ms) AS min_lat, \
            maxState(duration_ms) AS max_lat, \
            uniqState(user_id) AS uniq_users, \
            quantileState(0.95)(duration_ms) AS p95_lat, \
            quantilesTDigestState(0.5, 0.95)(duration_ms) AS lat_qs, \
            argMaxState(name, duration_ms) AS slowest_span, \
            argMinState(name, duration_ms) AS fastest_span, \
            countIfState(status = 'ERROR') AS err_cnt \
         FROM spans \
         GROUP BY model, hour",
    )
    .expect("CREATE MATERIALIZED VIEW");

    // IF NOT EXISTS is idempotent
    db.query(
        "CREATE MATERIALIZED VIEW IF NOT EXISTS mv_model_hourly \
         ENGINE = AggregatingMergeTree AS SELECT model, countState() AS cnt FROM spans GROUP BY model",
    )
    .expect("IF NOT EXISTS should succeed");

    // Ingest spans across TWO distinct hours for `gpt-4o` (hour 1: 3 spans with lat 10, 20, 30ms,
    // users u1, u2; hour 2: 1 span with lat 100ms, user u1 [overlaps u1!], ERROR) and 2 spans for `audit-4`.
    let hour1_ns: u64 = 1_700_000_000_000_000_000;
    let hour2_ns: u64 = hour1_ns + 3_600_000_000_000;
    let tid = TraceId::new_random();
    db.ingest_spans(vec![
        make_span(tid, "fast_step", "gpt-4o", "u1", hour1_ns + 1_000, 10, 0.01, SpanStatus::Ok),
        make_span(tid, "mid_step", "gpt-4o", "u2", hour1_ns + 2_000, 20, 0.02, SpanStatus::Ok),
        make_span(tid, "warm_step", "gpt-4o", "u1", hour1_ns + 3_000, 30, 0.03, SpanStatus::Ok),
        make_span(tid, "slow_err", "gpt-4o", "u1", hour2_ns + 1_000, 100, 0.10, SpanStatus::Error),
        make_span(tid, "c_step_1", "claude-4", "u3", hour1_ns + 5_000, 50, 0.05, SpanStatus::Ok),
        make_span(tid, "c_step_2", "claude-4", "u4", hour2_ns + 5_000, 150, 0.15, SpanStatus::Ok),
    ])
    .expect("ingest spans");

    // 1. Direct query on MV target table returns finalized rows (3 groups: gpt-4o h1, gpt-4o h2, audit-4 h1, audit-4 h2 = 4 rows)
    let direct = db
        .query("SELECT model, hour, cnt, total_cost, err_cnt FROM model_hourly_agg ORDER BY model, hour")
        .expect("direct MV query");
    assert_eq!(direct.rows.len(), 4);

    // 2. Rollup across hours with TRUE partial-state `*Merge` combinators!
    //    For gpt-4o:
    //    - countMerge(cnt) = 4
    //    - sumMerge(total_cost) = 0.16
    //    - avgMerge(avg_lat) = (10 + 20 + 30 + 100) / 4 = 40.0 (NOT naive unweighted (20 + 100)/2 = 60.0!)
    //    - minMerge(min_lat) = 10.0, maxMerge(max_lat) = 100.0
    //    - uniqMerge(uniq_users) = 2 (u1, u2 — NOT double-counted across hours!)
    //    - argMaxMerge(slowest_span) = "slow_err", argMinMerge(fastest_span) = "fast_step"
    //    - countMerge(err_cnt) = 1
    let merged = db
        .query(
            "SELECT \
                model, \
                countMerge(cnt) AS total_cnt, \
                sumMerge(total_cost) AS spend, \
                avgMerge(avg_lat) AS weighted_avg_lat, \
                minMerge(min_lat) AS min_l, \
                maxMerge(max_lat) AS max_l, \
                uniqMerge(uniq_users) AS distinct_users, \
                quantileMerge(0.95)(p95_lat) AS p95, \
                quantilesTDigestMerge(0.5, 0.95)(lat_qs) AS q_arr, \
                argMaxMerge(slowest_span) AS slowest, \
                argMinMerge(fastest_span) AS fastest, \
                countMerge(err_cnt) AS errs \
             FROM mv_model_hourly \
             GROUP BY model \
             ORDER BY model",
        )
        .expect("MV *Merge query");
    assert_eq!(merged.rows.len(), 2);

    // Row 0: audit-4
    assert_eq!(merged.rows[0][0].as_str(), Some("claude-4"));
    assert_eq!(merged.rows[0][1].as_i64(), Some(2));
    assert!((merged.rows[0][2].as_f64().unwrap() - 0.20).abs() < 1e-6);
    assert!((merged.rows[0][3].as_f64().unwrap() - 100.0).abs() < 1e-6);
    assert_eq!(merged.rows[0][6].as_i64(), Some(2));

    // Row 1: gpt-4o
    assert_eq!(merged.rows[1][0].as_str(), Some("gpt-4o"));
    assert_eq!(merged.rows[1][1].as_i64(), Some(4));
    assert!((merged.rows[1][2].as_f64().unwrap() - 0.16).abs() < 1e-6);
    assert!(
        (merged.rows[1][3].as_f64().unwrap() - 40.0).abs() < 1e-6,
        "avgMerge must compute true weighted average (40.0), got {:?}",
        merged.rows[1][3]
    );
    assert!((merged.rows[1][4].as_f64().unwrap() - 10.0).abs() < 1e-6);
    assert!((merged.rows[1][5].as_f64().unwrap() - 100.0).abs() < 1e-6);
    assert_eq!(
        merged.rows[1][6].as_i64(),
        Some(2),
        "uniqMerge must merge sets across hours without double-counting u1"
    );
    assert!(merged.rows[1][7].as_f64().unwrap() >= 80.0);
    assert_eq!(merged.rows[1][8].as_array().map(|a| a.len()), Some(2));
    assert_eq!(merged.rows[1][9].as_str(), Some("slow_err"));
    assert_eq!(merged.rows[1][10].as_str(), Some("fast_step"));
    assert_eq!(merged.rows[1][11].as_i64(), Some(1));

    // 3. SHOW TABLES & DESCRIBE expose MV and target table with accurate ClickHouse types
    let tables = db.query("SHOW TABLES").expect("SHOW TABLES");
    let tnames: Vec<&str> = tables
        .rows
        .iter()
        .filter_map(|r| r[0].as_str())
        .collect();
    assert!(tnames.contains(&"mv_model_hourly"));
    assert!(tnames.contains(&"model_hourly_agg"));

    let desc_mv = db.query("DESCRIBE mv_model_hourly").expect("DESCRIBE MV");
    assert_eq!(desc_mv.columns, vec!["name", "type"]);
    assert!(desc_mv
        .rows
        .iter()
        .any(|r| r[0].as_str() == Some("hour") && r[1].as_str() == Some("DateTime64(9)")));
    assert!(desc_mv
        .rows
        .iter()
        .any(|r| r[0].as_str() == Some("cnt") && r[1].as_str() == Some("UInt64")));

    // 4. RBAC: read-only role cannot CREATE or DROP an incremental MV!
    db.query("CREATE ROLE readonly_analyst").expect("CREATE ROLE");
    let denied = db.query_as_role(
        "CREATE MATERIALIZED VIEW mv_denied ENGINE = AggregatingMergeTree AS SELECT model, countState() AS c FROM spans GROUP BY model",
        Some("readonly_analyst"),
    );
    assert!(denied.is_err(), "read-only role must not CREATE MATERIALIZED VIEW");
    let drop_denied = db.query_as_role("DROP VIEW mv_model_hourly", Some("readonly_analyst"));
    assert!(drop_denied.is_err(), "read-only role must not DROP VIEW");

    // 5. DROP VIEW + DROP VIEW IF EXISTS
    db.query("DROP VIEW mv_model_hourly").expect("DROP VIEW");
    db.query("DROP MATERIALIZED VIEW IF EXISTS mv_model_hourly")
        .expect("DROP IF EXISTS should succeed");
    assert!(db.query("SELECT * FROM mv_model_hourly").is_err());
}

#[test]
fn test_02_dictionaries_ddl_dictget_complex_keys_reload_and_drop() {
    let dir = TempDir::new("dicts");
    let db = dir.open_db();

    // 1. Single-key HASHED dictionary
    db.query(
        "CREATE DICTIONARY IF NOT EXISTS model_catalog ( \
            model String, \
            tier String DEFAULT 'standard', \
            max_ctx UInt64 DEFAULT 8192, \
            price_per_1k Float64 DEFAULT 0.001, \
            priority Int64 DEFAULT 1 \
         ) PRIMARY KEY model \
         LAYOUT(HASHED()) \
         LIFETIME(60)",
    )
    .expect("CREATE DICTIONARY model_catalog");

    let mut row1 = BTreeMap::new();
    row1.insert("model".into(), DictValue::String("gpt-4o".into()));
    row1.insert("tier".into(), DictValue::String("flagship".into()));
    row1.insert("max_ctx".into(), DictValue::UInt64(128_000));
    row1.insert("price_per_1k".into(), DictValue::Float64(0.005));
    row1.insert("priority".into(), DictValue::Int64(10));
    db.dictionaries()
        .upsert_rows("model_catalog", vec![row1])
        .expect("upsert model_catalog");

    // 2. Composite-key COMPLEX_KEY_HASHED dictionary backed by a custom table!
    db.query(
        "CREATE TABLE quota_src ( \
            tenant_id String, \
            model String, \
            monthly_limit UInt64 \
         ) ENGINE = MergeTree ORDER BY (tenant_id, model)",
    )
    .expect("CREATE TABLE quota_src");
    db.query("INSERT INTO quota_src (tenant_id, model, monthly_limit) VALUES ('acme', 'gpt-4o', 50000)")
        .expect("INSERT quota_src");

    db.query(
        "CREATE OR REPLACE DICTIONARY tenant_quotas ( \
            tenant_id String, \
            model String, \
            monthly_limit UInt64 DEFAULT 1000 \
         ) PRIMARY KEY tenant_id, model \
         SOURCE(CLICKHOUSE(TABLE 'quota_src')) \
         LAYOUT(COMPLEX_KEY_HASHED()) \
         LIFETIME(MIN 10 MAX 60)",
    )
    .expect("CREATE DICTIONARY tenant_quotas");

    // Ingest spans to join with dictionaries in SELECT, WHERE, and GROUP BY!
    let tid = TraceId::new_random();
    let mut s1 = make_span(tid, "a", "gpt-4o", "u1", 1000, 10, 0.01, SpanStatus::Ok);
    s1.attributes.insert("project_id".into(), JsonValue::String("acme".into()));
    let mut s2 = make_span(tid, "b", "llama-3", "u2", 2000, 20, 0.02, SpanStatus::Ok);
    s2.attributes.insert("project_id".into(), JsonValue::String("beta".into()));
    db.ingest_spans(vec![s1, s2]).expect("ingest");

    let q = db
        .query(
            "SELECT \
                model, \
                dictGet('model_catalog', 'tier', model) AS tier, \
                dictGetOrDefault('model_catalog', 'tier', model, 'fallback_tier') AS tier_or_def, \
                dictHas('model_catalog', model) AS has_model, \
                dictGetString('model_catalog', 'tier', model) AS tier_s, \
                dictGetInt64('model_catalog', 'priority', model) AS prio_i, \
                dictGetUInt64('model_catalog', 'max_ctx', model) AS ctx_u, \
                dictGetFloat64('model_catalog', 'price_per_1k', model) AS price_f, \
                dictGetUInt64('tenant_quotas', 'monthly_limit', (project_id, model)) AS quota \
             FROM spans \
             ORDER BY model",
        )
        .expect("SELECT with dictGet*");
    assert_eq!(q.rows.len(), 2);

    // Row 0: gpt-4o (present in both dictionaries)
    assert_eq!(q.rows[0][0].as_str(), Some("gpt-4o"));
    assert_eq!(q.rows[0][1].as_str(), Some("flagship"));
    assert_eq!(q.rows[0][2].as_str(), Some("flagship"));
    assert_eq!(q.rows[0][3].as_i64(), Some(1));
    assert_eq!(q.rows[0][4].as_str(), Some("flagship"));
    assert_eq!(q.rows[0][5].as_i64(), Some(10));
    assert_eq!(q.rows[0][6].as_i64(), Some(128_000));
    assert!((q.rows[0][7].as_f64().unwrap() - 0.005).abs() < 1e-9);
    assert_eq!(q.rows[0][8].as_i64(), Some(50_000));

    // Row 1: llama-3 (missing -> schema default for dictGet, explicit default for dictGetOrDefault, 0 for dictHas)
    assert_eq!(q.rows[1][0].as_str(), Some("llama-3"));
    assert_eq!(q.rows[1][1].as_str(), Some("standard"));
    assert_eq!(q.rows[1][2].as_str(), Some("fallback_tier"));
    assert_eq!(q.rows[1][3].as_i64(), Some(0));
    assert_eq!(q.rows[1][8].as_i64(), Some(1000));

    // Filter with dictHas & dictGet in WHERE and aggregate by dictGet in GROUP BY!
    let filtered = db
        .query("SELECT model FROM spans WHERE dictHas('model_catalog', model) = 1")
        .expect("WHERE dictHas");
    assert_eq!(filtered.rows.len(), 1);
    assert_eq!(filtered.rows[0][0].as_str(), Some("gpt-4o"));

    let grouped = db
        .query(
            "SELECT dictGet('model_catalog', 'tier', model) AS t, COUNT(*) AS cnt \
             FROM spans GROUP BY dictGet('model_catalog', 'tier', model) ORDER BY t",
        )
        .expect("GROUP BY dictGet");
    assert_eq!(grouped.rows.len(), 2);
    assert_eq!(grouped.rows[0][0].as_str(), Some("flagship"));
    assert_eq!(grouped.rows[1][0].as_str(), Some("standard"));

    // Insert a new row into backing table `quota_src`, run `SYSTEM RELOAD DICTIONARY tenant_quotas`, and verify!
    db.query("INSERT INTO quota_src (tenant_id, model, monthly_limit) VALUES ('beta', 'llama-3', 9999)")
        .expect("insert quota_src");
    db.query("SYSTEM RELOAD DICTIONARY tenant_quotas")
        .expect("SYSTEM RELOAD DICTIONARY");
    let reloaded = db
        .query("SELECT dictGetUInt64('tenant_quotas', 'monthly_limit', ('beta', 'llama-3'))")
        .expect("dictGet after reload");
    assert_eq!(reloaded.rows[0][0].as_i64(), Some(9999));

    // DROP DICTIONARY + IF EXISTS
    db.query("DROP DICTIONARY tenant_quotas").expect("DROP DICTIONARY");
    db.query("DROP DICTIONARY IF EXISTS tenant_quotas")
        .expect("DROP DICTIONARY IF EXISTS");
    assert!(db.query("DROP DICTIONARY tenant_quotas").is_err());
}

#[test]
fn test_03_custom_replacing_mergetree_final_join_delete_show_and_describe() {
    let dir = TempDir::new("custom_tables");
    let db = dir.open_db();

    // Create FutureAGI-style `tracer_trace` custom table with ReplacingMergeTree(_peerdb_version)!
    db.query(
        "CREATE TABLE IF NOT EXISTS tracer_trace ( \
            id UUID, \
            project_id UUID, \
            name Nullable(String), \
            tags String DEFAULT '[]', \
            _peerdb_version Int64 DEFAULT 0, \
            _peerdb_is_deleted UInt64 DEFAULT 0 \
         ) ENGINE = ReplacingMergeTree(_peerdb_version) \
         ORDER BY (project_id, id)",
    )
    .expect("CREATE TABLE tracer_trace");

    // Insert v1, v2 update, stale v1 (must NOT overwrite v2!), plus a tombstoned row (v10 _peerdb_is_deleted=1)
    let trace_keep = "550e8400-e29b-41d4-a716-446655440001";
    let trace_del = "550e8400-e29b-41d4-a716-446655440002";
    let trace_alt = "550e8400-e29b-41d4-a716-446655440003";
    let proj = "11111111-1111-1111-1111-111111111111";

    db.query(&format!(
        "INSERT INTO tracer_trace (id, project_id, name, _peerdb_version, _peerdb_is_deleted) VALUES \
         ('{trace_keep}', '{proj}', 'old_title', 1, 0), \
         ('{trace_keep}', '{proj}', 'updated_title', 5, 0), \
         ('{trace_keep}', '{proj}', 'stale_late_title', 2, 0), \
         ('{trace_del}', '{proj}', 'to_be_deleted', 1, 0), \
         ('{trace_del}', '{proj}', 'to_be_deleted', 10, 1), \
         ('{trace_alt}', '{proj}', 'alt_trace', 3, 0)"
    ))
    .expect("INSERT INTO tracer_trace");

    // SELECT ... FINAL resolves LWW & filters tombstones!
    let res = db
        .query("SELECT id, name, _peerdb_version FROM tracer_trace FINAL ORDER BY id")
        .expect("SELECT FINAL");
    assert_eq!(res.rows.len(), 2);
    assert_eq!(res.rows[0][0].as_str(), Some(trace_keep));
    assert_eq!(res.rows[0][1].as_str(), Some("updated_title"));
    assert_eq!(res.rows[0][2].as_i64(), Some(5));
    assert_eq!(res.rows[1][0].as_str(), Some(trace_alt));

    // Ingest a span with the lossless dashed UUID trace_id and JOIN `spans` with `tracer_trace`!
    let mut sp = Span {
        name: "llm_call".into(),
        model: "gpt-4o".into(),
        start_ns: 1000,
        end_ns: 2000,
        cost_usd: 0.042,
        ..Span::default()
    };
    sp.set_raw_ids(Some(trace_keep), Some("obs_join_span_1"), None);
    db.ingest_spans(vec![sp]).expect("ingest span");

    let joined = db
        .query(
            "SELECT s.span_id, t.name, s.cost_usd \
             FROM spans s \
             INNER JOIN tracer_trace t FINAL ON s.trace_id = t.id",
        )
        .expect("JOIN spans + tracer_trace");
    assert_eq!(joined.rows.len(), 1);
    assert_eq!(joined.rows[0][0].as_str(), Some("obs_join_span_1"));
    assert_eq!(joined.rows[0][1].as_str(), Some("updated_title"));

    // ALTER TABLE ... DELETE WHERE removes matching rows durably
    db.query(&format!(
        "ALTER TABLE tracer_trace DELETE WHERE id = '{trace_alt}'"
    ))
    .expect("ALTER TABLE DELETE WHERE");
    let after_del = db
        .query("SELECT id FROM tracer_trace FINAL")
        .expect("SELECT after DELETE");
    assert_eq!(after_del.rows.len(), 1);
    assert_eq!(after_del.rows[0][0].as_str(), Some(trace_keep));

    // SHOW TABLES includes built-ins (`spans`, `traces`, `scores`, `annotations`, `users`,
    // `conversations`, `experiments`, `attribute_catalog`) AND custom table `tracer_trace`!
    let show = db.query("SHOW TABLES").expect("SHOW TABLES");
    let names: Vec<&str> = show.rows.iter().filter_map(|r| r[0].as_str()).collect();
    for expected in [
        "spans",
        "traces",
        "scores",
        "annotations",
        "users",
        "conversations",
        "experiments",
        "attribute_catalog",
        "tracer_trace",
    ] {
        assert!(names.contains(&expected), "SHOW TABLES missing '{expected}'");
    }

    // DESCRIBE returns accurate ClickHouse types for custom table AND built-in `spans`!
    let desc_ct = db.query("DESCRIBE TABLE tracer_trace").expect("DESCRIBE tracer_trace");
    assert_eq!(desc_ct.columns, vec!["name", "type"]);
    assert!(desc_ct
        .rows
        .iter()
        .any(|r| r[0].as_str() == Some("id") && r[1].as_str() == Some("UUID")));
    assert!(desc_ct
        .rows
        .iter()
        .any(|r| r[0].as_str() == Some("name") && r[1].as_str() == Some("Nullable(String)")));
    assert!(desc_ct
        .rows
        .iter()
        .any(|r| r[0].as_str() == Some("_peerdb_version") && r[1].as_str() == Some("Int64")));

    // DROP TABLE + IF EXISTS
    db.query("DROP TABLE tracer_trace").expect("DROP TABLE");
    db.query("DROP TABLE IF EXISTS tracer_trace")
        .expect("DROP TABLE IF EXISTS");
}

#[test]
fn test_04_lossless_ids_collision_guard_no_raw_attr_leak_and_cross_tenant_lww() {
    let dir = TempDir::new("lossless_lww");
    let db = dir.open_db();

    let dashed_tid = "550e8400-e29b-41d4-a716-446655440000";
    let custom_sid = "obs_futureagi_span_alpha_99";
    let custom_pid = "obs_futureagi_parent_root_01";

    // 1. Lossless dashed UUID trace_id + arbitrary ObservationSpan.id (flush to disk segment!)
    let mut sp = Span {
        name: "lossless_span".into(),
        model: "gpt-4o".into(),
        start_ns: 10_000,
        end_ns: 20_000,
        cost_usd: 0.01,
        ..Span::default()
    };
    sp.set_raw_ids(Some(dashed_tid), Some(custom_sid), Some(custom_pid));
    sp.attributes
        .insert("env".into(), JsonValue::String("prod".into()));

    // 2. Hash-collision guard: TWO distinct arbitrary span_ids forced onto the EXACT SAME 8-byte SpanId!
    let shared_sid = SpanId([0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22, 0x33, 0x44]);
    let shared_tid = TraceId::parse_flexible(dashed_tid).unwrap();
    let mut sp_col_a = Span {
        trace_id: shared_tid,
        span_id: shared_sid,
        name: "collision_a".into(),
        model: "gpt-4o".into(),
        start_ns: 30_000,
        end_ns: 35_000,
        ..Span::default()
    };
    sp_col_a
        .attributes
        .insert(ATTR_RAW_TRACE_ID.into(), JsonValue::String(dashed_tid.into()));
    sp_col_a
        .attributes
        .insert(ATTR_RAW_SPAN_ID.into(), JsonValue::String("obs_collision_alpha".into()));

    let mut sp_col_b = Span {
        trace_id: shared_tid,
        span_id: shared_sid,
        name: "collision_b".into(),
        model: "gpt-4o".into(),
        start_ns: 40_000,
        end_ns: 45_000,
        ..Span::default()
    };
    sp_col_b
        .attributes
        .insert(ATTR_RAW_TRACE_ID.into(), JsonValue::String(dashed_tid.into()));
    sp_col_b
        .attributes
        .insert(ATTR_RAW_SPAN_ID.into(), JsonValue::String("obs_collision_beta".into()));

    // 3. Cross-tenant read-time LWW isolation: Tenant A & Tenant B share the exact same (trace_id, span_id)!
    //    Tenant A writes version=10 AND a version=999 tombstone; Tenant B writes version=1 live!
    let lww_tid = TraceId::new_random();
    let lww_sid = SpanId::new_random();
    let mut tenant_a_v1 = Span {
        trace_id: lww_tid,
        span_id: lww_sid,
        name: "tenant_a_v1".into(),
        start_ns: 50_000,
        end_ns: 55_000,
        ..Span::default()
    };
    tenant_a_v1
        .attributes
        .insert("project_id".into(), JsonValue::String("tenant_a".into()));
    tenant_a_v1
        .attributes
        .insert("_version".into(), JsonValue::Int(10));

    let mut tenant_a_del = Span {
        trace_id: lww_tid,
        span_id: lww_sid,
        name: "tenant_a_tombstone".into(),
        start_ns: 50_000,
        end_ns: 55_000,
        ..Span::default()
    };
    tenant_a_del
        .attributes
        .insert("project_id".into(), JsonValue::String("tenant_a".into()));
    tenant_a_del
        .attributes
        .insert("_version".into(), JsonValue::Int(999));
    tenant_a_del
        .attributes
        .insert("is_deleted".into(), JsonValue::Int(1));

    let mut tenant_b_live = Span {
        trace_id: lww_tid,
        span_id: lww_sid,
        name: "tenant_b_survives".into(),
        start_ns: 50_000,
        end_ns: 55_000,
        ..Span::default()
    };
    tenant_b_live
        .attributes
        .insert("project_id".into(), JsonValue::String("tenant_b".into()));
    tenant_b_live
        .attributes
        .insert("_version".into(), JsonValue::Int(1));

    db.ingest_spans(vec![sp, sp_col_a, sp_col_b, tenant_a_v1, tenant_b_live])
        .expect("ingest batch 1");
    db.flush().expect("flush to segment");
    // Ingest Tenant A's tombstone into memtable after flush!
    db.ingest_spans(vec![tenant_a_del])
        .expect("ingest tenant A tombstone");

    // Ingest a score with lossless dashed UUID trace_id + arbitrary span_id
    let mut sc = EvalScore {
        score_id: "sc_lossless_1".into(),
        trace_id: TraceId::ZERO,
        span_id: None,
        name: "accuracy".into(),
        value_num: Some(0.95),
        value_bool: Some(true),
        value_cat: None,
        source: ScoreSource::LlmJudge,
        evaluator_version: "v1".into(),
        rationale: "great answer".into(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: 10_000,
        version_ns: 10_000,
    };
    sc.set_raw_ids(Some(dashed_tid), Some(custom_sid));
    db.put_scores(vec![sc]).expect("put score");

    // Assert exact lossless trace_id, span_id, parent_span_id AND zero `__trajectdb_raw_*` leak in attributes!
    let q_span = db
        .query(&format!(
            "SELECT trace_id, span_id, parent_span_id, attributes FROM spans WHERE span_id = '{custom_sid}'"
        ))
        .expect("SELECT lossless span");
    assert_eq!(q_span.rows.len(), 1);
    assert_eq!(q_span.rows[0][0].as_str(), Some(dashed_tid));
    assert_eq!(q_span.rows[0][1].as_str(), Some(custom_sid));
    assert_eq!(q_span.rows[0][2].as_str(), Some(custom_pid));
    let attrs_obj = q_span.rows[0][3].as_object().expect("attributes object");
    assert!(!attrs_obj.contains_key(ATTR_RAW_SPAN_ID));
    assert!(!attrs_obj.contains_key(ATTR_RAW_TRACE_ID));
    assert!(!attrs_obj.contains_key(ATTR_RAW_PARENT_SPAN_ID));
    assert_eq!(attrs_obj.get("env").and_then(|v| v.as_str()), Some("prod"));

    // Assert `attribute_catalog` does NOT leak internal `__trajectdb_raw_*` keys!
    let cat = db.query("SELECT attr_key FROM attribute_catalog").expect("attribute_catalog");
    let cat_keys: Vec<&str> = cat.rows.iter().filter_map(|r| r[0].as_str()).collect();
    assert!(!cat_keys.contains(&ATTR_RAW_SPAN_ID));
    assert!(!cat_keys.contains(&ATTR_RAW_TRACE_ID));
    assert!(!cat_keys.contains(&ATTR_RAW_PARENT_SPAN_ID));

    // Assert `traces` & `scores` emit lossless IDs and never leak raw keys in rationale!
    let q_tr = db
        .query(&format!("SELECT trace_id FROM traces WHERE trace_id = '{dashed_tid}'"))
        .expect("SELECT traces");
    assert_eq!(q_tr.rows.len(), 1);
    assert_eq!(q_tr.rows[0][0].as_str(), Some(dashed_tid));

    let q_sc = db
        .query("SELECT trace_id, span_id, rationale FROM scores WHERE score_id = 'sc_lossless_1'")
        .expect("SELECT scores");
    assert_eq!(q_sc.rows.len(), 1);
    assert_eq!(q_sc.rows[0][0].as_str(), Some(dashed_tid));
    assert_eq!(q_sc.rows[0][1].as_str(), Some(custom_sid));
    assert!(
        !q_sc.rows[0][2].as_str().unwrap_or("").contains("__trajectdb_raw"),
        "score rationale must not leak internal raw keys"
    );

    // Assert hash-collision guard: WHERE span_id = 'obs_collision_alpha' NEVER false-matches 'obs_collision_beta'!
    let q_a = db
        .query("SELECT span_id, name FROM spans WHERE span_id = 'obs_collision_alpha'")
        .expect("collision_alpha");
    assert_eq!(q_a.rows.len(), 1);
    assert_eq!(q_a.rows[0][0].as_str(), Some("obs_collision_alpha"));
    assert_eq!(q_a.rows[0][1].as_str(), Some("collision_a"));

    let q_b = db
        .query("SELECT span_id, name FROM spans WHERE span_id IN ('obs_collision_beta')")
        .expect("collision_beta");
    assert_eq!(q_b.rows.len(), 1);
    assert_eq!(q_b.rows[0][0].as_str(), Some("obs_collision_beta"));
    assert_eq!(q_b.rows[0][1].as_str(), Some("collision_b"));

    // Assert cross-tenant read-time LWW isolation: Tenant A is tombstoned, Tenant B SURVIVES untouched!
    let q_lww = db
        .query(&format!(
            "SELECT name, project_id FROM spans WHERE trace_id = '{}'",
            lww_tid.to_hex()
        ))
        .expect("cross-tenant LWW query");
    assert_eq!(q_lww.rows.len(), 1, "only tenant_b should survive; tenant_a was tombstoned");
    assert_eq!(q_lww.rows[0][0].as_str(), Some("tenant_b_survives"));
    assert_eq!(q_lww.rows[0][1].as_str(), Some("tenant_b"));
}

#[test]
fn test_05_typed_clickhouse_schema_on_empty_0_row_results() {
    let dir = TempDir::new("typed_schema");
    let db = dir.open_db();

    let sql = "SELECT start_time, total_tokens, cost_usd, span_id, attributes, status FROM spans WHERE 1 = 0";
    let res = db.query(sql).expect("0-row query");
    assert!(res.rows.is_empty());

    let types = res.clickhouse_column_types(Some(sql));
    assert_eq!(
        types,
        vec![
            "DateTime64(9)".to_string(),
            "UInt64".to_string(),
            "Float64".to_string(),
            "String".to_string(),
            "Map(String, Nullable(String))".to_string(),
            "LowCardinality(String)".to_string(),
        ]
    );

    assert_eq!(
        clickhouse_column_type(Some("spans"), "start_time", None),
        "DateTime64(9)"
    );
    assert_eq!(
        clickhouse_column_type(Some("spans"), "total_tokens", None),
        "UInt64"
    );
    assert_eq!(
        clickhouse_column_type(Some("spans"), "cost_usd", None),
        "Float64"
    );
    assert_eq!(
        clickhouse_column_type(Some("spans"), "attributes", None),
        "Map(String, Nullable(String))"
    );

    // Also verify custom table 0-row schema via `clickhouse_column_types_with_db`
    db.query(
        "CREATE TABLE empty_ct (id UUID, created_at DateTime64(3), flag Bool) ENGINE = MergeTree ORDER BY id",
    )
    .expect("create empty_ct");
    let ct_sql = "SELECT id, created_at, flag FROM empty_ct";
    let ct_res = db.query(ct_sql).expect("0-row custom table query");
    assert!(ct_res.rows.is_empty());
    assert_eq!(
        ct_res.clickhouse_column_types_with_db(&db, Some(ct_sql)),
        vec![
            "UUID".to_string(),
            "DateTime64(3)".to_string(),
            "Bool".to_string(),
        ]
    );
}

#[test]
fn test_06_stateless_s3_sql_queries_and_search_text_zero_local_tseg() {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let writer_dir = TempDir::new("s3_writer");
    let reader_dir = TempDir::new("s3_reader");

    let cfg_writer = StatelessS3Config::new("v09-sql-test", writer_dir.path.join("cache"))
        .with_durability(StatelessDurability::Sync)
        .with_manifest_poll_ttl_ms(0);
    let writer_db = TrajectDb::open_stateless_s3(Arc::clone(&store), cfg_writer, None)
        .expect("open stateless writer");

    let tid1 = TraceId::new_random();
    let tid2 = TraceId::new_random();
    let mut s1 = make_span(tid1, "checkout_payment", "gpt-4o", "alice", 10_000_000_000, 120, 0.05, SpanStatus::Ok);
    s1.output_text = "invoice_xyz_approved cleanly".into();
    let mut s2 = make_span(tid2, "search_docs", "claude-4", "bob", 20_000_000_000, 80, 0.02, SpanStatus::Ok);
    s2.output_text = "generic documentation summary".into();
    let mut s3_v1 = make_span(tid2, "deleted_candidate", "claude-4", "bob", 25_000_000_000, 50, 0.01, SpanStatus::Ok);
    s3_v1.attributes.insert("_version".into(), JsonValue::Int(1));
    let mut s3_tombstone = s3_v1.clone();
    s3_tombstone.attributes.insert("_version".into(), JsonValue::Int(2));
    s3_tombstone.attributes.insert("is_deleted".into(), JsonValue::Int(1));

    writer_db.ingest_spans(vec![s1, s2, s3_v1]).expect("sync S3 ingest 1");
    writer_db.ingest_spans(vec![s3_tombstone]).expect("sync S3 ingest tombstone");

    // Open a brand-new stateless S3 query pod against the SAME object store with ZERO local segment files!
    let cfg_reader = StatelessS3Config::new("v09-sql-test", reader_dir.path.join("cache"))
        .with_durability(StatelessDurability::Sync)
        .with_manifest_poll_ttl_ms(0);
    let reader_db = TrajectDb::open_stateless_s3(Arc::clone(&store), cfg_reader, None)
        .expect("open stateless reader");
    assert!(reader_db.is_stateless_s3());

    // 1. SEARCH_TEXT query hitting remote `.tidx` FST range GETs + stateless inline `output_text` hydration!
    let st_res = reader_db
        .query("SELECT name, model, output_text FROM spans WHERE SEARCH_TEXT('invoice_xyz_approved')")
        .expect("stateless S3 SEARCH_TEXT");
    assert_eq!(st_res.rows.len(), 1);
    assert_eq!(st_res.rows[0][0].as_str(), Some("checkout_payment"));
    assert_eq!(st_res.rows[0][1].as_str(), Some("gpt-4o"));
    assert_eq!(
        st_res.rows[0][2].as_str(),
        Some("invoice_xyz_approved cleanly")
    );

    // 2. Time-bounded aggregation query (zone-map pruned S3 range GETs + LWW tombstone filtering!)
    let agg_res = reader_db
        .query(
            "SELECT model, COUNT(*) AS cnt, SUM(cost_usd) AS spend \
             FROM spans \
             WHERE start_ns >= 10000000000 AND start_ns <= 30000000000 \
             GROUP BY model \
             ORDER BY model",
        )
        .expect("stateless S3 GROUP BY");
    assert_eq!(agg_res.rows.len(), 2);
    assert_eq!(agg_res.rows[0][0].as_str(), Some("claude-4"));
    assert_eq!(
        agg_res.rows[0][1].as_i64(),
        Some(1),
        "tombstoned s3 must be excluded by LWW dedup in stateless S3 mode"
    );
    assert_eq!(agg_res.rows[1][0].as_str(), Some("gpt-4o"));
    assert_eq!(agg_res.rows[1][1].as_i64(), Some(1));

    // 3. Derived rollups (`traces`, `users`, `attribute_catalog`) work seamlessly in stateless S3 mode!
    let tr_res = reader_db
        .query("SELECT trace_id, span_count FROM traces ORDER BY trace_id")
        .expect("stateless S3 traces");
    assert_eq!(tr_res.rows.len(), 2);

    let usr_res = reader_db
        .query("SELECT user_id, span_count FROM users ORDER BY user_id")
        .expect("stateless S3 users");
    assert_eq!(usr_res.rows.len(), 2);
    assert_eq!(usr_res.rows[0][0].as_str(), Some("alice"));
    assert_eq!(usr_res.rows[1][0].as_str(), Some("bob"));

    // 4. Verify ZERO local `.tseg` files exist anywhere under `reader_dir`!
    assert_eq!(
        count_tseg_files(&reader_dir.path),
        0,
        "stateless S3 query pod must execute ALL SQL queries with ZERO local .tseg files!"
    );
}

#[test]
fn test_07_futureagi_replicated_replacing_mergetree_aggregate_function_and_dynamic_defaults() {
    let dir = TempDir::new("v09_w3_replicated_aggfn_defaults");
    let db = TrajectDb::open(DbConfig::new(&dir.path)).expect("open db");

    // 1. FutureAGI ReplicatedReplacingMergeTree skips ZK path + replica args so arg #3 is version & arg #4 is is_deleted!
    db.query(
        "CREATE TABLE IF NOT EXISTS fg_traces ON CLUSTER default ( \
            project_id String, \
            id String, \
            status String, \
            created_at DateTime64(6) DEFAULT now64(6), \
            row_uuid UUID DEFAULT generateUUIDv4(), \
            _peerdb_version UInt64, \
            _peerdb_is_deleted UInt8 \
         ) ENGINE = ReplicatedReplacingMergeTree('/clickhouse/tables/{shard}/fg_traces', '{replica}', _peerdb_version, _peerdb_is_deleted) \
         ORDER BY (project_id, id)",
    )
    .expect("create ReplicatedReplacingMergeTree");

    let schema = db
        .custom_tables()
        .describe_table("fg_traces")
        .expect("describe fg_traces");
    assert_eq!(
        schema.engine,
        trajectdb::storage::custom_tables::CustomTableEngine::ReplacingMergeTree {
            version_col: Some("_peerdb_version".into()),
            is_deleted_col: Some("_peerdb_is_deleted".into()),
        },
        "ReplicatedReplacingMergeTree must skip first 2 ZK args!"
    );

    // Insert v1, v2 update, and a row that gets deleted at v2; omit created_at & row_uuid to test per-row dynamic defaults!
    db.query(
        "INSERT INTO fg_traces (project_id, id, status, _peerdb_version, _peerdb_is_deleted) \
         VALUES ('p1', 't1', 'pending', 1, 0)",
    )
    .expect("insert row 1");
    std::thread::sleep(std::time::Duration::from_millis(3));
    db.query(
        "INSERT INTO fg_traces (project_id, id, status, _peerdb_version, _peerdb_is_deleted) \
         VALUES ('p1', 't1', 'done', 2, 0), ('p1', 't2', 'active', 1, 0), ('p1', 't2', 'deleted', 2, 1)",
    )
    .expect("insert row 2+tombstone");

    let res = db
        .query("SELECT id, status, created_at, row_uuid FROM fg_traces FINAL ORDER BY id")
        .expect("select FINAL");
    assert_eq!(res.rows.len(), 1, "tombstoned t2 must be filtered by _peerdb_is_deleted");
    assert_eq!(res.rows[0][0].as_str(), Some("t1"));
    assert_eq!(res.rows[0][1].as_str(), Some("done"));
    let ts1 = res.rows[0][2].as_i64().unwrap_or(0);
    let uuid1 = res.rows[0][3].as_str().unwrap_or("").to_string();
    assert!(ts1 > 0, "dynamic DEFAULT now64(6) must evaluate live");
    assert_eq!(uuid1.len(), 36, "dynamic DEFAULT generateUUIDv4() must produce UUID");

    std::thread::sleep(std::time::Duration::from_millis(3));
    db.query(
        "INSERT INTO fg_traces (project_id, id, status, _peerdb_version, _peerdb_is_deleted) \
         VALUES ('p1', 't3', 'fresh', 1, 0)",
    )
    .expect("insert t3");
    let res2 = db
        .query("SELECT id, created_at, row_uuid FROM fg_traces FINAL WHERE id = 't3'")
        .expect("select t3");
    let ts3 = res2.rows[0][1].as_i64().unwrap_or(0);
    let uuid3 = res2.rows[0][2].as_str().unwrap_or("").to_string();
    assert!(
        ts3 > ts1,
        "DEFAULT now64(6) must evaluate per-row on INSERT (ts3={ts3} > ts1={ts1}), not frozen at CREATE TABLE!"
    );
    assert_ne!(uuid3, uuid1, "DEFAULT generateUUIDv4() must generate distinct UUID per row");

    // 2. FutureAGI MV target tables with AggregateFunction(...) and SimpleAggregateFunction(...) column types!
    db.query(
        "CREATE TABLE IF NOT EXISTS fg_008_target ( \
            project_id String, \
            bucket_5m DateTime64(9), \
            sess String, \
            sum_in AggregateFunction(sum, Int64), \
            sum_out AggregateFunction(sum, Int64), \
            err_cnt AggregateFunction(count, UInt64), \
            lat_q AggregateFunction(quantilesTDigest(0.5, 0.95, 0.99), Float64), \
            last_seen SimpleAggregateFunction(max, DateTime64(6)) \
         ) ENGINE = ReplicatedAggregatingMergeTree('/clickhouse/tables/{shard}/fg_008_target', '{replica}') \
         ORDER BY (project_id, bucket_5m, sess)",
    )
    .expect("create AggregateFunction target table");

    let desc = db.query("DESCRIBE TABLE fg_008_target").expect("describe target");
    assert_eq!(desc.rows.len(), 8);
    assert!(
        desc.rows[3][1]
            .as_str()
            .unwrap_or("")
            .starts_with("AggregateFunction("),
        "AggregateFunction type must round-trip in DESCRIBE: {:?}",
        desc.rows[3]
    );
}

#[test]
fn test_08_futureagi_mvs_nested_state_exprs_non_col_groupby_and_populate() {
    let dir = TempDir::new("v09_w3_mv_populate_nested_exprs");
    let db = TrajectDb::open(DbConfig::new(&dir.path)).expect("open db");

    // Pre-ingest spans BEFORE creating MVs to verify POPULATE backfill!
    let base_ns: u64 = 1_700_000_000_000_000_000;
    let mut s1 = make_span(TraceId::new_random(), "llm1", "gpt-4o", "u1", base_ns, 100, 0.10, SpanStatus::Ok);
    s1.input_tokens = 200;
    s1.output_tokens = 50;
    s1.conversation_id = "sess_1".into();
    s1.attributes.insert("project_id".into(), JsonValue::String("proj_alpha".into()));

    let mut s2 = make_span(TraceId::new_random(), "llm2", "gpt-4o", "u1", base_ns + 60_000_000_000, 300, 0.25, SpanStatus::Error);
    s2.input_tokens = 400;
    s2.output_tokens = 150;
    s2.conversation_id = "sess_1".into();
    s2.attributes.insert("project_id".into(), JsonValue::String("proj_alpha".into()));

    db.ingest_spans(vec![s1, s2]).expect("pre-ingest spans");

    // Create MV #1 with POPULATE + nested `sumState(toInt64(...))` + `toStartOfInterval` + `coalesce(...)`!
    let create_res = db
        .query(
            "CREATE MATERIALIZED VIEW mv_008_pop ENGINE = AggregatingMergeTree \
             ORDER BY (project_id, bucket_5m, sess) POPULATE AS \
             SELECT project_id, \
                    toStartOfInterval(start_time, INTERVAL 5 MINUTE) AS bucket_5m, \
                    coalesce(conversation_id, 'none') AS sess, \
                    sumState(toInt64(input_tokens)) AS sum_in, \
                    sumState(toInt64(output_tokens)) AS sum_out, \
                    countIfState(status = 'ERROR') AS err_cnt \
             FROM spans \
             GROUP BY project_id, bucket_5m, sess",
        )
        .expect("CREATE MV POPULATE");
    assert_eq!(create_res.rows[0][2].as_i64(), Some(2), "POPULATE must backfill both pre-existing spans");

    // Create MV #2 with POPULATE too and verify MV #1 is NOT double-counted!
    db.query(
        "CREATE MATERIALIZED VIEW mv_008_sibling ENGINE = AggregatingMergeTree \
         ORDER BY (project_id) POPULATE AS \
         SELECT project_id, countState() AS cnt FROM spans GROUP BY project_id",
    )
    .expect("CREATE sibling MV POPULATE");

    let q1 = db
        .query(
            "SELECT project_id, sess, sumMerge(sum_in) AS in_tok, sumMerge(sum_out) AS out_tok, countMerge(err_cnt) AS errs \
             FROM mv_008_pop GROUP BY project_id, sess",
        )
        .expect("query mv_008_pop");
    assert_eq!(q1.rows.len(), 1);
    assert_eq!(q1.rows[0][0].as_str(), Some("proj_alpha"));
    assert_eq!(q1.rows[0][1].as_str(), Some("sess_1"));
    assert!((q1.rows[0][2].as_f64().unwrap_or(0.0) - 600.0).abs() < 1e-6, "sumState(toInt64(input_tokens)) must sum to 600, got {:?}", q1.rows[0][2]);
    assert!((q1.rows[0][3].as_f64().unwrap_or(0.0) - 200.0).abs() < 1e-6, "sumState(toInt64(output_tokens)) must sum to 200, got {:?}", q1.rows[0][3]);
    assert_eq!(q1.rows[0][4].as_i64(), Some(1));

    // Ingest one more span incrementally and verify live delta applies on top of POPULATE state!
    let mut s3 = make_span(TraceId::new_random(), "llm3", "gpt-4o", "u1", base_ns + 120_000_000_000, 50, 0.05, SpanStatus::Ok);
    s3.input_tokens = 100;
    s3.output_tokens = 25;
    s3.conversation_id = "sess_1".into();
    s3.attributes.insert("project_id".into(), JsonValue::String("proj_alpha".into()));
    db.ingest_spans(vec![s3]).expect("ingest incremental span");

    let q2 = db
        .query("SELECT sumMerge(sum_in) AS in_tok, sumMerge(sum_out) AS out_tok FROM mv_008_pop")
        .expect("query mv_008_pop after incremental ingest");
    assert!((q2.rows[0][0].as_f64().unwrap_or(0.0) - 700.0).abs() < 1e-6);
    assert!((q2.rows[0][1].as_f64().unwrap_or(0.0) - 225.0).abs() < 1e-6);
}

#[test]
fn test_09_p0_security_owner_drop_reserved_names_dict_rls_file_admin_and_mv_rls() {
    let dir = TempDir::new("v09_w3_p0_security");
    let db = TrajectDb::open(DbConfig::new(&dir.path)).expect("open db");

    // Setup admin + 2 tenant writer roles with strict spans project_id RLS
    db.query("CREATE ROLE admin_role SUPERUSER WRITE API_KEY 'k_admin'").expect("admin role");
    db.query("CREATE ROLE tenant_a WRITE API_KEY 'k_ta'").expect("tenant_a role");
    db.query("GRANT WRITE ON * TO tenant_a").expect("grant tenant_a");
    db.query("CREATE ROLE tenant_b WRITE API_KEY 'k_tb'").expect("tenant_b role");
    db.query("GRANT WRITE ON * TO tenant_b").expect("grant tenant_b");
    db.query("CREATE POLICY pol_ta ON spans FOR tenant_a USING project_id = 'proj_a'").expect("pol_ta");
    db.query("CREATE POLICY pol_tb ON spans FOR tenant_b USING project_id = 'proj_b'").expect("pol_tb");

    // 1. Reserved built-in table names cannot be shadowed by CREATE TABLE or CREATE MATERIALIZED VIEW!
    assert!(
        db.query_as_role("CREATE TABLE spans (id String) ENGINE = MergeTree ORDER BY id", Some("admin_role")).is_err(),
        "shadowing reserved table 'spans' must fail"
    );
    assert!(
        db.query_as_role(
            "CREATE MATERIALIZED VIEW spans ENGINE = AggregatingMergeTree ORDER BY model AS SELECT model, countState() AS c FROM spans GROUP BY model",
            Some("admin_role")
        )
        .is_err(),
        "MV shadowing reserved table 'spans' must fail"
    );

    // 2. Admin creates shared table, global MV, tenant-grouped MV, and admin dictionary
    db.query_as_role(
        "CREATE TABLE shared_traces (id String, project_id String, label String) ENGINE = MergeTree ORDER BY id",
        Some("admin_role"),
    )
    .expect("admin create shared_traces");
    db.query_as_role(
        "INSERT INTO shared_traces VALUES ('id_a', 'proj_a', 'secret_a'), ('id_b', 'proj_b', 'secret_b')",
        Some("admin_role"),
    )
    .expect("admin insert shared_traces");
    db.query_as_role(
        "CREATE DICTIONARY shared_dict (id String, project_id String DEFAULT '', label String DEFAULT 'MISSING') \
         PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'shared_traces')) LAYOUT(HASHED()) LIFETIME(60)",
        Some("admin_role"),
    )
    .expect("admin create shared_dict");

    // 3. Owner protection: tenant_a CANNOT drop or mutate admin's table / dictionary
    assert!(
        db.query_as_role("DROP TABLE shared_traces", Some("tenant_a")).is_err(),
        "non-admin must not DROP admin table"
    );
    assert!(
        db.query_as_role("ALTER TABLE shared_traces DELETE WHERE id = 'id_b'", Some("tenant_a")).is_err(),
        "non-admin must not ALTER DELETE admin table"
    );
    assert!(
        db.query_as_role("DROP DICTIONARY shared_dict", Some("tenant_a")).is_err(),
        "non-admin must not DROP admin dictionary"
    );
    assert!(
        db.query_as_role(
            "CREATE OR REPLACE DICTIONARY shared_dict (id String, label String DEFAULT '') PRIMARY KEY id LAYOUT(HASHED())",
            Some("tenant_a")
        )
        .is_err(),
        "non-admin must not CREATE OR REPLACE admin dictionary"
    );

    // 4. Tenant-owned objects: tenant_a creates own table + dict + MV; tenant_b cannot read/drop/replace them!
    db.query_as_role(
        "CREATE TABLE ta_private (id String, project_id String) ENGINE = MergeTree ORDER BY id",
        Some("tenant_a"),
    )
    .expect("tenant_a create ta_private");
    assert!(
        db.query_as_role("DROP TABLE ta_private", Some("tenant_b")).is_err(),
        "tenant_b must not drop tenant_a's table"
    );
    assert!(
        db.query_as_role("SELECT * FROM ta_private", Some("tenant_b")).is_err(),
        "tenant_b must not read tenant_a's private table"
    );
    db.query_as_role("DROP TABLE ta_private", Some("tenant_a"))
        .expect("owner tenant_a can drop own table");

    // 5. FILE dictionary source requires admin privileges!
    assert!(
        db.query_as_role(
            "CREATE DICTIONARY evil_file (id String, v String DEFAULT '') PRIMARY KEY id \
             SOURCE(FILE(path '/etc/passwd' format 'JSONEachRow')) LAYOUT(HASHED())",
            Some("tenant_a")
        )
        .is_err(),
        "non-admin FILE dictionary must be rejected"
    );

    // 6. dictGet / dictGetOrDefault / dictHas enforce tenant RLS!
    let da = db
        .query_as_role(
            "SELECT dictGet('shared_dict', 'label', 'id_a') AS a_lbl, \
                    dictGetOrDefault('shared_dict', 'label', 'id_b', 'BLOCKED') AS b_lbl, \
                    dictHas('shared_dict', 'id_a') AS has_a, \
                    dictHas('shared_dict', 'id_b') AS has_b",
            Some("tenant_a"),
        )
        .expect("tenant_a dictGet scoped");
    assert_eq!(da.rows[0][0].as_str(), Some("secret_a"));
    assert_eq!(da.rows[0][1].as_str(), Some("BLOCKED"), "tenant_a must NOT see proj_b row via dictGet");
    assert_eq!(da.rows[0][2].as_i64(), Some(1));
    assert_eq!(da.rows[0][3].as_i64(), Some(0), "tenant_a dictHas must return 0 for proj_b key");

    // Tenant A creating a CLICKHOUSE(TABLE 'shared_traces') dict loads ONLY proj_a rows!
    db.query_as_role(
        "CREATE DICTIONARY ta_dict (id String, project_id String DEFAULT '', label String DEFAULT 'NONE') \
         PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'shared_traces')) LAYOUT(HASHED()) LIFETIME(60)",
        Some("tenant_a"),
    )
    .expect("tenant_a create scoped table dict");
    assert_eq!(
        db.dictionaries().entry_count("ta_dict").expect("count"),
        1,
        "CLICKHOUSE(TABLE) dictionary loaded by tenant_a must ONLY load proj_a rows!"
    );
    // Tenant B trying to dictGet from tenant_a's private dictionary fails closed!
    assert!(
        db.query_as_role(
            "SELECT dictGet('ta_dict', 'label', 'id_a')",
            Some("tenant_b")
        )
        .is_err(),
        "tenant_b must be denied reading tenant_a's dictionary"
    );

    // 7. Spans-sourced MV RLS: global MV (no project_id) denied to tenant_a; project-grouped MV filtered to proj_a!
    db.query_as_role(
        "CREATE MATERIALIZED VIEW mv_global ENGINE = AggregatingMergeTree ORDER BY model AS \
         SELECT model, countState() AS cnt FROM spans GROUP BY model",
        Some("admin_role"),
    )
    .expect("create global MV");
    db.query_as_role(
        "CREATE MATERIALIZED VIEW mv_by_proj ENGINE = AggregatingMergeTree ORDER BY (project_id, model) AS \
         SELECT project_id, model, countState() AS cnt FROM spans GROUP BY project_id, model",
        Some("admin_role"),
    )
    .expect("create proj-grouped MV");

    let mut sa = make_span(TraceId::new_random(), "a", "gpt-4o", "u1", 10_000, 10, 0.01, SpanStatus::Ok);
    sa.attributes.insert("project_id".into(), JsonValue::String("proj_a".into()));
    let mut sb = make_span(TraceId::new_random(), "b", "gpt-4o", "u2", 20_000, 10, 0.01, SpanStatus::Ok);
    sb.attributes.insert("project_id".into(), JsonValue::String("proj_b".into()));
    db.ingest_spans(vec![sa, sb]).expect("ingest cross-tenant spans");

    assert!(
        db.query_as_role("SELECT model, countMerge(cnt) FROM mv_global GROUP BY model", Some("tenant_a")).is_err(),
        "spans MV without tenant RLS column must fail closed for tenant_a"
    );
    let mv_a = db
        .query_as_role(
            "SELECT project_id, countMerge(cnt) FROM mv_by_proj GROUP BY project_id",
            Some("tenant_a"),
        )
        .expect("tenant_a query mv_by_proj");
    assert_eq!(mv_a.rows.len(), 1);
    assert_eq!(mv_a.rows[0][0].as_str(), Some("proj_a"));
    assert_eq!(mv_a.rows[0][1].as_i64(), Some(1));

    // 8. SQL custom-table INSERT enforces tenant write-scope RLS!
    assert!(
        db.query_as_role(
            "INSERT INTO shared_traces VALUES ('bad_cross', 'proj_b', 'forged')",
            Some("tenant_a"),
        )
        .is_err(),
        "tenant_a must not INSERT proj_b row into shared_traces"
    );
    db.query_as_role(
        "INSERT INTO shared_traces VALUES ('ok_a2', 'proj_a', 'legit')",
        Some("tenant_a"),
    )
    .expect("tenant_a can INSERT own proj_a row");
}

#[test]
fn test_10_clickhouse_functions_array_join_and_unknown_function_hard_error() {
    let dir = TempDir::new("v09_w3_ch_functions");
    let db = TrajectDb::open(DbConfig::new(&dir.path)).expect("open db");

    // 1. Unknown SQL functions (and raw *State outside CREATE MV) MUST hard error, NEVER silent NULL!
    assert!(db.query("SELECT completelyUnknownFn(123)").is_err());
    assert!(db.query("SELECT sumState(cost_usd) FROM spans").is_err());
    assert!(
        db.query("CREATE TABLE bad_def (x Int64 DEFAULT notARealFunc(1)) ENGINE = MergeTree ORDER BY x")
            .is_err()
    );

    // 2. Scalar ClickHouse functions
    let f = db
        .query(
            "SELECT cityHash64('hello', 42) AS h1, \
                    cityHash64('hello', 42) AS h2, \
                    cityHash64('world', 42) AS h3, \
                    JSONExtractRaw('{\"a\": 123, \"b\": \"hi\", \"ok\": true}', 'b') AS jraw, \
                    JSONExtractString('{\"a\": 123, \"b\": \"hi\", \"ok\": true}', 'b') AS jstr, \
                    JSONExtractInt('{\"a\": 123, \"b\": \"hi\", \"ok\": true}', 'a') AS jint, \
                    JSONExtractFloat('{\"pi\": 3.25}', 'pi') AS jflt, \
                    JSONExtractBool('{\"ok\": true}', 'ok') AS jbool, \
                    JSONHas('{\"ok\": true}', 'ok') AS jhas, \
                    toStartOfInterval(1700000123000000000, INTERVAL 5 MINUTE) AS b5m, \
                    now64(3) AS n64, \
                    toInt64('99') AS i64, \
                    toUInt64('77') AS u64, \
                    toFloat64('2.5') AS f64, \
                    toString(42) AS s42, \
                    toDateTime64('2025-05-01 12:30:00', 3) AS dt64, \
                    parseDateTime64BestEffort('2025-05-01T12:30:00Z', 3) AS pdt64, \
                    coalesce(NULL, 'fallback') AS coal, \
                    ifNull(NULL, 7) AS ifn, \
                    multiIf(1 = 2, 'no', 2 = 2, 'yes', 'else') AS mif, \
                    empty('') AS emp_t, \
                    notEmpty('abc') AS nemp_t, \
                    has(['a', 'b', 'c'], 'b') AS has_b, \
                    arrayExists(x -> x = 'err', ['ok', 'err']) AS aex, \
                    arrayMap(x -> upper(x), splitByChar(',', 'red,green,blue')) AS amap",
        )
        .expect("evaluate ClickHouse scalar functions");
    assert_eq!(f.rows.len(), 1);
    let r = &f.rows[0];
    assert_eq!(r[0], r[1], "cityHash64 must be deterministic");
    assert_ne!(r[0], r[2], "cityHash64 must distinguish different inputs");
    assert_eq!(r[3].as_str(), Some("\"hi\""));
    assert_eq!(r[4].as_str(), Some("hi"));
    assert_eq!(r[5].as_i64(), Some(123));
    assert!((r[6].as_f64().unwrap_or(0.0) - 3.25).abs() < 1e-6);
    assert_eq!(r[7].as_bool(), Some(true));
    assert_eq!(r[8].as_bool(), Some(true));
    // 1700000123s floored to 300s = 1700000100s
    assert_eq!(r[9].as_i64(), Some(1_700_000_100_000_000_000));
    assert!(r[10].as_i64().unwrap_or(0) > 1_700_000_000_000_000_000);
    assert_eq!(r[11].as_i64(), Some(99));
    assert_eq!(r[12].as_i64(), Some(77));
    assert!((r[13].as_f64().unwrap_or(0.0) - 2.5).abs() < 1e-6);
    assert_eq!(r[14].as_str(), Some("42"));
    assert_eq!(r[15], r[16], "toDateTime64 and parseDateTime64BestEffort must match");
    assert_eq!(r[17].as_str(), Some("fallback"));
    assert_eq!(r[18].as_i64(), Some(7));
    assert_eq!(r[19].as_str(), Some("yes"));
    assert_eq!(r[20].as_bool(), Some(true));
    assert_eq!(r[21].as_bool(), Some(true));
    assert_eq!(r[22].as_bool(), Some(true));
    assert_eq!(r[23].as_bool(), Some(true));
    assert_eq!(
        r[24],
        JsonValue::Array(vec![
            JsonValue::String("RED".into()),
            JsonValue::String("GREEN".into()),
            JsonValue::String("BLUE".into()),
        ])
    );

    // 3. ARRAY JOIN clause, LEFT ARRAY JOIN, scalar arrayJoin(...), groupArray, groupUniqArray
    db.query("CREATE TABLE items (id String, grp String, tags Array(String)) ENGINE = MergeTree ORDER BY id")
        .expect("create items");
    db.query(
        "INSERT INTO items VALUES \
         ('i1', 'g1', ['alpha', 'beta']), \
         ('i2', 'g1', ['beta', 'gamma']), \
         ('i3', 'g2', [])",
    )
    .expect("insert items");

    let aj = db
        .query("SELECT id, tag FROM items ARRAY JOIN tags AS tag ORDER BY id, tag")
        .expect("ARRAY JOIN");
    assert_eq!(aj.rows.len(), 4);
    assert_eq!(aj.rows[0][1].as_str(), Some("alpha"));

    let laj = db
        .query("SELECT id, tag FROM items LEFT ARRAY JOIN tags AS tag ORDER BY id, tag")
        .expect("LEFT ARRAY JOIN");
    assert_eq!(laj.rows.len(), 5, "LEFT ARRAY JOIN must preserve empty-array row i3");

    let saj = db
        .query("SELECT arrayJoin(tags) AS t, count() AS c FROM items GROUP BY t ORDER BY t")
        .expect("scalar arrayJoin + GROUP BY");
    assert_eq!(saj.rows.len(), 3);
    assert_eq!(saj.rows[1][0].as_str(), Some("beta"));
    assert_eq!(saj.rows[1][1].as_i64(), Some(2));

    let guniq = db
        .query(
            "SELECT grp, groupArray(tag) AS all_tags, groupUniqArray(tag) AS uniq_tags \
             FROM items ARRAY JOIN tags AS tag WHERE grp = 'g1' GROUP BY grp",
        )
        .expect("groupArray + groupUniqArray");
    assert_eq!(guniq.rows.len(), 1);
    assert_eq!(guniq.rows[0][1].as_array().map(|a| a.len()), Some(4));
    assert_eq!(guniq.rows[0][2].as_array().map(|a| a.len()), Some(3));
}

#[test]
fn test_11_stateless_s3_search_text_lww_tombstone_and_update_consistency() {
    let writer_dir = TempDir::new("v09_w3_s3_lww_writer");
    let reader_dir = TempDir::new("v09_w3_s3_lww_reader");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());

    let cfg_w = StatelessS3Config::new("w3_lww_prefix", &writer_dir.path)
        .with_durability(StatelessDurability::Sync)
        .with_manifest_poll_ttl_ms(0);
    let writer = TrajectDb::open_stateless_s3(Arc::clone(&store), cfg_w, None)
        .expect("open stateless writer");

    let t1 = TraceId::new_random();
    let s_del_id = SpanId::new_random();
    let mut s_del_v1 = make_span(t1, "ephemeral", "gpt-4o", "u1", 10_000_000_000, 20, 0.01, SpanStatus::Ok);
    s_del_v1.span_id = s_del_id;
    s_del_v1.output_text = "secret_needle_v1_should_vanish".into();
    s_del_v1.attributes.insert("_peerdb_version".into(), JsonValue::Int(1));

    let t2 = TraceId::new_random();
    let s_upd_id = SpanId::new_random();
    let mut s_upd_v1 = make_span(t2, "updatable", "gpt-4o", "u1", 10_000_000_000, 20, 0.01, SpanStatus::Ok);
    s_upd_v1.span_id = s_upd_id;
    s_upd_v1.output_text = "stale_old_token_v1".into();
    s_upd_v1.attributes.insert("_peerdb_version".into(), JsonValue::Int(1));

    // Commit Segment 1
    writer.ingest_spans(vec![s_del_v1, s_upd_v1]).expect("commit seg 1");

    // Commit Segment 2 (later timestamp!) with tombstone for s_del and updated text for s_upd
    let mut s_del_v2 = make_span(t1, "ephemeral", "gpt-4o", "u1", 50_000_000_000, 20, 0.01, SpanStatus::Ok);
    s_del_v2.span_id = s_del_id;
    s_del_v2.output_text = "deleted_body".into();
    s_del_v2.attributes.insert("_peerdb_version".into(), JsonValue::Int(2));
    s_del_v2.attributes.insert("_peerdb_is_deleted".into(), JsonValue::Int(1));

    let mut s_upd_v2 = make_span(t2, "updatable", "gpt-4o", "u1", 50_000_000_000, 20, 0.01, SpanStatus::Ok);
    s_upd_v2.span_id = s_upd_id;
    s_upd_v2.output_text = "fresh_new_token_v2".into();
    s_upd_v2.attributes.insert("_peerdb_version".into(), JsonValue::Int(2));

    writer.ingest_spans(vec![s_del_v2, s_upd_v2]).expect("commit seg 2");

    let cfg_r = StatelessS3Config::new("w3_lww_prefix", &reader_dir.path)
        .with_durability(StatelessDurability::Sync)
        .with_manifest_poll_ttl_ms(0);
    let reader = TrajectDb::open_stateless_s3(Arc::clone(&store), cfg_r, None)
        .expect("open stateless reader");

    let r_del = reader
        .query("SELECT span_id FROM spans WHERE SEARCH_TEXT('secret_needle_v1_should_vanish')")
        .expect("search deleted needle");
    assert_eq!(
        r_del.rows.len(),
        0,
        "stateless S3 SEARCH_TEXT must NEVER resurrect tombstoned spans from older segments!"
    );

    let r_old = reader
        .query("SELECT span_id FROM spans WHERE SEARCH_TEXT('stale_old_token_v1')")
        .expect("search stale overwritten needle");
    assert_eq!(
        r_old.rows.len(),
        0,
        "stateless S3 SEARCH_TEXT must NEVER match overwritten v1 text when v2 superseded it!"
    );

    let r_new = reader
        .query("SELECT span_id, output_text FROM spans WHERE SEARCH_TEXT('fresh_new_token_v2')")
        .expect("search new v2 needle");
    assert_eq!(r_new.rows.len(), 1);
    assert_eq!(r_new.rows[0][1].as_str(), Some("fresh_new_token_v2"));
}
