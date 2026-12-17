//! End-to-End Test Suite (v1.0.4):
//! 1. 40/40 Real FutureAGI ClickHouse Migrations (`002_spans_v2.sql` .. `040_trajectory_items.sql`)
//!    + CI-embedded `028..040` DDL + Physical `traces` Table vs Built-in Virtual `traces` Rollup.
//! 2. Auto-FST `.tidx` Pushdown for `positionCaseInsensitive(...) > 0`, `ILIKE`, and `OR` chains
//!    (segment pruning + streaming early-stop `LIMIT` + zero false positives / zero false negatives).
//! 3. Live 4-Shard Distributed TrajectDB Cluster + Coordinator:
//!    - Skew-proof trace-keyed consistent hashing (50% mega-elephant customer spreads ~25%/shard)
//!    - 100% single-shard trace co-location & single-shard targeted routing (canonical hex + dashed UUID)
//!    - Full distributed query parity vs single-node ground truth across Q1..Q14 (Top-K with projected &
//!      unprojected `ORDER BY`, `GROUP BY`, `countIf`, `uniq`/`COUNT(DISTINCT)` HLL++, `P50`/`P95`/`P99`/
//!      `quantilesExact` DDSketch, `STDDEV`/`VAR`, `PASS_AT_K`, `SEARCH_TEXT`, `positionCaseInsensitive`
//!      OR-chains, `TRAJECTORY`, all 7 companion custom tables, and DDL broadcast across all 4 shards).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use trajectdb::cluster::coordinator::spawn_coordinator;
use trajectdb::cluster::sharding::{ConsistentHashRing, DEFAULT_VNODES_PER_SHARD};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::eval::EvalScore;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::server::http::spawn_server;
use trajectdb::storage::migrations::discover_migrations;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_dir(prefix: &str) -> PathBuf {
    let n = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v104_{}_{}_{}",
        prefix,
        std::process::id(),
        n
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn open_db(dir: &PathBuf) -> TrajectDb {
    TrajectDb::open(DbConfig::new(dir)).expect("open TrajectDb")
}

fn http_req(addr: &str, method: &str, path: &str, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).expect("write req");
    stream.flush().expect("flush req");
    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp);
    let raw = String::from_utf8_lossy(&resp).to_string();
    let (head, body_part) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let is_chunked = head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    let decoded = if is_chunked {
        decode_chunked(body_part)
    } else {
        body_part.to_string()
    };
    (status, decoded)
}

fn decode_chunked(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some((sz_line, tail)) = rest.split_once("\r\n") {
        let sz = usize::from_str_radix(sz_line.trim(), 16).unwrap_or(0);
        if sz == 0 {
            break;
        }
        if tail.len() < sz {
            out.push_str(tail);
            break;
        }
        out.push_str(&tail[..sz]);
        rest = tail[sz..].strip_prefix("\r\n").unwrap_or(&tail[sz..]);
    }
    out
}

fn coord_query_json(addr: &str, sql: &str) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert("query".into(), JsonValue::String(sql.to_string()));
    let body = JsonValue::Object(obj).to_canonical_string();
    let (status, resp) = http_req(addr, "POST", "/api/v1/query", &body);
    assert_eq!(
        status, 200,
        "Coordinator SQL failed (HTTP {status}): {resp}\nSQL: {sql}"
    );
    json::parse(&resp).expect("parse coordinator JSON response")
}

fn coord_rows(v: &JsonValue) -> Vec<Vec<JsonValue>> {
    let cols: Vec<String> = v
        .get("columns")
        .and_then(|c| c.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    v.get("rows")
        .and_then(|r| r.as_array())
        .map(|arr| {
            arr.iter()
                .map(|row| match row {
                    JsonValue::Array(a) => a.clone(),
                    JsonValue::Object(m) => cols
                        .iter()
                        .map(|c| m.get(c).cloned().unwrap_or(JsonValue::Null))
                        .collect(),
                    other => vec![other.clone()],
                })
                .collect()
        })
        .unwrap_or_default()
}

fn approx_eq(a: f64, b: f64, rel_tol: f64, abs_tol: f64) -> bool {
    let diff = (a - b).abs();
    diff <= abs_tol || diff <= rel_tol * a.abs().max(b.abs())
}

// =================================================================================================
// Gate 1: All 40 Real FutureAGI ClickHouse Migrations (002..040) End-to-End
// =================================================================================================

#[test]
fn test_01_all_40_real_futureagi_clickhouse_migrations_e2e() {
    let migrations_dir = std::env::var_os("TRAJECTDB_FUTUREAGI_SCHEMA_40_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/clickhouse_v2_schema_40")
        });
    assert!(
        migrations_dir.exists(),
        "40-migration fixture directory missing: {}",
        migrations_dir.display()
    );

    let discovered = discover_migrations(&migrations_dir).expect("discover 40 migrations");
    assert_eq!(
        discovered.len(),
        40,
        "expected exactly 40 real FutureAGI ClickHouse migrations (002..040), found {}",
        discovered.len()
    );

    let data_dir = temp_dir("real_40_migrations");
    {
        let db = open_db(&data_dir);

        // 1. Apply ALL 40 real ClickHouse migrations -> 0 errors!
        let applied = db
            .apply_migrations_dir(&migrations_dir, None)
            .expect("all 40 real FutureAGI migrations must execute cleanly with 0 errors");
        assert_eq!(applied.len(), 40, "expected all 40 migrations applied");

        // 2. Idempotent re-run -> 0 pending, 0 drift!
        let rerun = db
            .apply_migrations_dir(&migrations_dir, None)
            .expect("idempotent re-run must succeed");
        assert!(rerun.is_empty(), "second apply must be a 0-op no-op");
        let drift = db
            .migrations()
            .validate(&migrations_dir)
            .expect("validate migrations");
        assert!(drift.is_empty(), "expected 0 drifted migrations");

        let mig_res = db
            .query("SELECT version, status FROM system.migrations ORDER BY version")
            .expect("SELECT system.migrations");
        assert_eq!(mig_res.rows.len(), 40);
        for row in &mig_res.rows {
            assert_eq!(row[1], JsonValue::String("applied".into()));
        }

        // 3. Verify all 028..040 tables + views + traces exist cleanly in system.tables (no dupes!)
        let tables_res = db
            .query("SELECT name, engine FROM system.tables WHERE database = 'default' ORDER BY name")
            .expect("SELECT system.tables");
        let table_names: Vec<String> = tables_res
            .rows
            .iter()
            .filter_map(|r| r[0].as_str().map(|s| s.to_string()))
            .collect();
        let traces_count = table_names.iter().filter(|n| n.as_str() == "traces").count();
        assert_eq!(
            traces_count, 1,
            "traces must appear exactly once in system.tables (no duplicate virtual+physical entry)"
        );

        for expected in [
            "spans",
            "traces",
            "derived_metric_inputs",
            "derived_metric_results",
            "derived_metric_commits",
            "derived_metrics",
            "metric_field_values",
            "metric_field_values_checkpoint",
            "metric_bucket_totals",
            "metric_bucket_totals_checkpoint",
            "metric_unit_state",
            "metric_source_dependencies",
            "metric_bucket_retired_parts",
            "list_current_root_facts",
            "list_current_members",
            "list_current_user_activity",
            "derived_metric_snapshot_units",
            "derived_metric_snapshot_buckets",
            "trajectory_items",
        ] {
            assert!(
                table_names.iter().any(|t| t == expected),
                "expected '{expected}' in system.tables"
            );
        }

        // 4. Verify `SHOW CREATE VIEW derived_metrics` renders live SQL view DDL cleanly
        let show_v = db
            .query("SHOW CREATE VIEW derived_metrics")
            .expect("SHOW CREATE VIEW derived_metrics");
        let v_ddl = show_v.rows[0][0].as_str().unwrap_or("");
        assert!(
            v_ddl.starts_with("CREATE VIEW derived_metrics AS"),
            "unexpected view DDL: {v_ddl}"
        );

        // 5. Verify live `derived_metrics` SQL VIEW joins `derived_metric_results` with committed
        //    `derived_metric_commits FINAL` AND exposes `029` uncertainty columns (`std_error`, `ci_low`, `ci_high`)!
        db.query(
            "INSERT INTO derived_metric_results \
             (org_id, workspace_id, project_id, metric_id, metric_version, run_id, result_id, rollup, group_key, value, status, unit_count, valid_count, missing_count, invalid_probability_count, window_start, window_end, as_of, source_run_id, definition_hash, sampling_scope, std_error, ci_low, ci_high) \
             VALUES \
             ('11111111-1111-1111-1111-111111111111', '22222222-2222-2222-2222-222222222222', '33333333-3333-3333-3333-333333333333', '44444444-4444-4444-4444-444444444444', 1, '55555555-5555-5555-5555-555555555555', '66666666-6666-6666-6666-666666666666', 'overall', 'all', 0.94, 'ok', 100, 98, 2, 0, '2026-11-01 00:00:00', '2026-11-02 00:00:00', '2026-11-02 00:00:00', 'run1', 'hash1', 'all', 0.02, 0.90, 0.98), \
             ('11111111-1111-1111-1111-111111111111', '22222222-2222-2222-2222-222222222222', '33333333-3333-3333-3333-333333333333', '44444444-4444-4444-4444-444444444444', 1, '55555555-5555-5555-5555-555555555555', '77777777-7777-7777-7777-777777777777', 'overall', 'uncommitted', 0.11, 'ok', 10, 10, 0, 0, '2026-11-01 00:00:00', '2026-11-02 00:00:00', '2026-11-02 00:00:00', 'run1', 'hash1', 'all', 0.05, 0.01, 0.21)",
        )
        .expect("insert derived_metric_results");
        db.query(
            "INSERT INTO derived_metric_commits \
             (org_id, workspace_id, project_id, metric_id, run_id, result_id, committed_at, version) \
             VALUES \
             ('11111111-1111-1111-1111-111111111111', '22222222-2222-2222-2222-222222222222', '33333333-3333-3333-3333-333333333333', '44444444-4444-4444-4444-444444444444', '55555555-5555-5555-5555-555555555555', '66666666-6666-6666-6666-666666666666', '2026-11-02 00:01:00', 1)",
        )
        .expect("insert derived_metric_commits");
        let dm = db
            .query("SELECT group_key, value, std_error, ci_low, ci_high FROM derived_metrics")
            .expect("SELECT from live derived_metrics view");
        assert_eq!(dm.rows.len(), 1, "view must expose only committed metric row");
        assert_eq!(dm.rows[0][0], JsonValue::String("all".into()));
        assert!(approx_eq(dm.rows[0][1].as_f64().unwrap(), 0.94, 1e-6, 1e-6));
        assert!(approx_eq(dm.rows[0][2].as_f64().unwrap(), 0.02, 1e-6, 1e-6));

        // 6. Verify physical `traces` table from `015` supports INSERT + SELECT + `trace_dict` reload!
        db.query(
            "INSERT INTO traces (id, project_id, name, tags, error_analysis_status, created_at, is_deleted, _version) \
             VALUES ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', '33333333-3333-3333-3333-333333333333', 'CheckoutAgentRun', '[\"prod\"]', 'COMPLETED', '2026-11-02 00:00:00', 0, 1)",
        )
        .expect("INSERT INTO physical traces table");
        let tr = db
            .query("SELECT id, name, error_analysis_status FROM traces WHERE id = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'")
            .expect("SELECT FROM physical traces");
        assert_eq!(tr.rows.len(), 1);
        assert_eq!(tr.rows[0][1], JsonValue::String("CheckoutAgentRun".into()));
        assert_eq!(tr.rows[0][2], JsonValue::String("COMPLETED".into()));

        db.query("SYSTEM RELOAD DICTIONARIES")
            .expect("SYSTEM RELOAD DICTIONARIES");
        let dict_res = db
            .query("SELECT dictGet('trace_dict', 'name', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa')")
            .expect("dictGet trace_dict from physical traces");
        assert_eq!(
            dict_res.rows[0][0],
            JsonValue::String("CheckoutAgentRun".into())
        );

        // 7. Verify `spans` remains fully operational with `040` additive pointer columns!
        let mut sp = Span {
            trace_id: TraceId::parse_flexible("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa").unwrap(),
            span_id: SpanId::new_random(),
            name: "chat_llm".into(),
            kind: SpanKind::Llm,
            start_ns: 1_760_000_000_000_000_000,
            end_ns: 1_760_000_000_120_000_000,
            model: "gpt-4o".into(),
            status: SpanStatus::Ok,
            cost_usd: 0.015,
            ..Span::default()
        };
        sp.attributes.insert(
            "project_id".into(),
            JsonValue::String("33333333-3333-3333-3333-333333333333".into()),
        );
        db.ingest_span(sp).expect("ingest span");
        db.flush().expect("flush");
        let sp_res = db
            .query("SELECT model, payload_encoding FROM spans WHERE model = 'gpt-4o'")
            .expect("SELECT spans with 040 default column");
        assert_eq!(sp_res.rows.len(), 1);
        assert_eq!(sp_res.rows[0][0], JsonValue::String("gpt-4o".into()));
        assert_eq!(sp_res.rows[0][1], JsonValue::String("inline".into()));
    }

    // 8. Reopen from disk -> all 40 migrations, physical traces, and live view persist cleanly!
    {
        let db2 = open_db(&data_dir);
        let cnt = db2
            .query("SELECT COUNT(*) FROM system.migrations")
            .expect("count migrations after reopen");
        assert_eq!(cnt.rows[0][0], JsonValue::Int(40));
        let dm2 = db2
            .query("SELECT group_key, value FROM derived_metrics")
            .expect("live derived_metrics view after reopen");
        assert_eq!(dm2.rows.len(), 1);
        assert_eq!(dm2.rows[0][0], JsonValue::String("all".into()));
        let tr2 = db2
            .query("SELECT name FROM traces WHERE id = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'")
            .expect("physical traces after reopen");
        assert_eq!(tr2.rows.len(), 1);
        assert_eq!(tr2.rows[0][0], JsonValue::String("CheckoutAgentRun".into()));
    }

    let _ = fs::remove_dir_all(&data_dir);
}

// =================================================================================================
// Gate 2: CI-Embedded 028..040 DDL & Physical vs Virtual `traces` Coexistence (Always Runs in CI!)
// =================================================================================================

#[test]
fn test_02_ci_embedded_028_through_040_ddl_and_physical_vs_virtual_traces() {
    // Part A: Pure built-in virtual `traces` rollup when NO custom `traces` table was created.
    let dir_virt = temp_dir("virtual_traces");
    {
        let db = open_db(&dir_virt);
        let tid = TraceId::parse_flexible("10000000-0000-0000-0000-000000000001").unwrap();
        for idx in 0..3u64 {
            let mut sp = Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                name: format!("step_{idx}"),
                kind: SpanKind::Llm,
                start_ns: 1_760_000_000_000_000_000 + idx * 10_000_000,
                end_ns: 1_760_000_000_005_000_000 + idx * 10_000_000,
                model: "claude-3-7-sonnet".into(),
                cost_usd: 0.01,
                ..Span::default()
            };
            sp.attributes
                .insert("project_id".into(), JsonValue::String("proj_virt".into()));
            db.ingest_span(sp).unwrap();
        }
        db.flush().unwrap();
        let vr = db
            .query("SELECT trace_id, span_count, cost_usd FROM traces")
            .expect("virtual traces rollup");
        assert_eq!(vr.rows.len(), 1);
        assert_eq!(vr.rows[0][1], JsonValue::Int(3));
        assert!(approx_eq(vr.rows[0][2].as_f64().unwrap(), 0.03, 1e-6, 1e-6));
    }
    let _ = fs::remove_dir_all(&dir_virt);

    // Part B: Embedded key DDL from 015 + 028..040 + explicit `CREATE TABLE traces` coexistence!
    let dir_ci = temp_dir("ci_embedded_028_040");
    {
        let db = open_db(&dir_ci);

        // `CREATE TABLE spans` WITHOUT `IF NOT EXISTS` must still reject!
        assert!(
            db.query("CREATE TABLE spans (id String) ENGINE = MergeTree ORDER BY id")
                .is_err()
        );

        let embedded_ddls = [
            // 015 physical `traces` table (explicit CREATE TABLE without IF NOT EXISTS too!)
            "CREATE TABLE traces (
                id UUID,
                project_id UUID,
                name Nullable(String),
                tags String DEFAULT '[]' CODEC(ZSTD(1)),
                error_analysis_status LowCardinality(String) DEFAULT 'PENDING',
                created_at DateTime64(6, 'UTC'),
                is_deleted UInt8 DEFAULT 0,
                _version UInt64 DEFAULT 1,
                INDEX idx_created created_at TYPE minmax() GRANULARITY 1
            ) ENGINE = ReplacingMergeTree(_version, is_deleted)
            PARTITION BY toYYYYMM(created_at)
            ORDER BY (project_id, id)",
            // 028 derived metrics + CREATE VIEW IF NOT EXISTS
            "CREATE TABLE IF NOT EXISTS derived_metric_inputs (
                org_id UUID, workspace_id UUID, project_id UUID, snapshot_id UUID,
                unit_id String, day Date,
                input_values Map(String, Nullable(Float64)),
                probability Nullable(Float64), invalid_probability UInt8,
                source_rows UInt64, sampling_scope String, sampling_stratum String
            ) ENGINE = MergeTree
            PARTITION BY cityHash64(toString(project_id)) % 32
            ORDER BY (org_id, workspace_id, project_id, snapshot_id, unit_id)",
            "CREATE TABLE IF NOT EXISTS derived_metric_results (
                org_id UUID, workspace_id UUID, project_id UUID, metric_id UUID,
                metric_version UInt32, run_id UUID, result_id UUID,
                rollup LowCardinality(String), group_key String,
                value Nullable(Float64), status LowCardinality(String)
            ) ENGINE = MergeTree
            ORDER BY (org_id, workspace_id, project_id, metric_id, run_id, result_id, rollup, group_key)",
            "CREATE TABLE IF NOT EXISTS derived_metric_commits (
                org_id UUID, workspace_id UUID, project_id UUID, metric_id UUID,
                run_id UUID, result_id UUID, committed_at DateTime64(6, 'UTC'), version UInt64
            ) ENGINE = ReplacingMergeTree(version)
            ORDER BY (org_id, workspace_id, project_id, metric_id, run_id)",
            "CREATE VIEW IF NOT EXISTS derived_metrics AS
            SELECT r.*
            FROM derived_metric_results AS r
            INNER JOIN (SELECT * FROM derived_metric_commits FINAL) AS c
                ON r.org_id = c.org_id AND r.workspace_id = c.workspace_id
                AND r.project_id = c.project_id AND r.metric_id = c.metric_id
                AND r.run_id = c.run_id AND r.result_id = c.result_id",
            // 028_reconcile_metadata_dictionaries
            "CREATE OR REPLACE DICTIONARY trace_dict (
                id UUID, project_id UUID, name Nullable(String), is_deleted UInt8 DEFAULT 0
            ) PRIMARY KEY id
            SOURCE(CLICKHOUSE(TABLE 'traces'))
            LIFETIME(MIN 30 MAX 60)
            LAYOUT(COMPLEX_KEY_HASHED(SHARDS 4))",
            // 029 & 030 ALTER + CREATE OR REPLACE VIEW
            "ALTER TABLE derived_metric_results ADD COLUMN IF NOT EXISTS std_error Nullable(Float64)",
            "ALTER TABLE derived_metric_results ADD COLUMN IF NOT EXISTS ci_method LowCardinality(String) DEFAULT ''",
            "CREATE OR REPLACE VIEW derived_metrics AS
            SELECT r.*
            FROM derived_metric_results AS r
            INNER JOIN (SELECT * FROM derived_metric_commits FINAL) AS c
                ON r.org_id = c.org_id AND r.workspace_id = c.workspace_id
                AND r.project_id = c.project_id AND r.metric_id = c.metric_id
                AND r.run_id = c.run_id AND r.result_id = c.result_id",
            // 031 Map(LowCardinality(String), Nullable(Float64)) + tuple PARTITION BY + bare `TYPE minmax`
            "CREATE TABLE IF NOT EXISTS metric_field_values_checkpoint (
                org_id UUID, project_id UUID, field_id UUID, field_version UInt32,
                level LowCardinality(String), unit_id String, user_id String,
                unit_start DateTime64(6, 'UTC'),
                inputs Map(LowCardinality(String), Nullable(Float64)),
                is_deleted UInt8, _version UInt64, generation UInt64, attempt_id UUID,
                INDEX ix_start unit_start TYPE minmax GRANULARITY 1,
                INDEX ix_user user_id TYPE bloom_filter GRANULARITY 1
            ) ENGINE = ReplacingMergeTree(_version)
            PARTITION BY (cityHash64(project_id) % 32, cityHash64(unit_id) % 8)
            ORDER BY (org_id, project_id, field_id, field_version, level, unit_id, generation, attempt_id)",
            // 032 & 035 AggregateFunction(uniqCombined64, String) + AggregateFunction(quantileTDigest, Float64)
            "CREATE TABLE IF NOT EXISTS metric_bucket_totals (
                org_id UUID, project_id UUID, metric_id UUID, metric_version UInt32,
                bucket_start DateTime('UTC'), group_key String, scope_key String, stratum_key String,
                unit_count UInt64,
                uniq_state AggregateFunction(uniqCombined64, String),
                quantile_state AggregateFunction(quantileTDigest, Float64),
                is_deleted UInt8, version UInt64, generation UInt64, attempt_id UUID
            ) ENGINE = ReplacingMergeTree(version)
            PARTITION BY toYYYYMM(bucket_start)
            ORDER BY (org_id, project_id, metric_id, metric_version, bucket_start, group_key, scope_key, stratum_key, generation, attempt_id)",
            // 036/037 list_current_root_facts & list_current_user_activity
            "CREATE TABLE IF NOT EXISTS list_current_root_facts (
                org_id UUID, project_id UUID, observation_type LowCardinality(String),
                service_name LowCardinality(String), start_hour DateTime('UTC'),
                trace_id String, span_id String, cost Float64,
                attrs_string Map(String, String), attrs_number Map(String, Float64),
                is_deleted UInt8, generation UInt64, attempt_id UUID, _version UInt64
            ) ENGINE = ReplacingMergeTree(_version)
            PARTITION BY cityHash64(project_id) % 32
            ORDER BY (org_id, project_id, observation_type, service_name, start_hour, trace_id, span_id, generation, attempt_id)",
            // 038 multi-column ALTER with dynamic DEFAULT expression + snapshot buckets
            "ALTER TABLE derived_metric_inputs
                ADD COLUMN IF NOT EXISTS unit_start DateTime64(6, 'UTC') DEFAULT toDateTime(day, 'UTC'),
                ADD COLUMN IF NOT EXISTS bucket_start DateTime('UTC') DEFAULT toStartOfFifteenMinutes(toDateTime(unit_start, 'UTC')),
                ADD COLUMN IF NOT EXISTS status LowCardinality(String) DEFAULT 'ok',
                ADD COLUMN IF NOT EXISTS value_number Nullable(Float64)",
            "CREATE TABLE IF NOT EXISTS derived_metric_snapshot_buckets (
                org_id UUID, project_id UUID, snapshot_id UUID, bucket_start DateTime('UTC'),
                group_key String, scope_key String, stratum_key String, unit_count UInt64,
                uniq_state AggregateFunction(uniqCombined64, String),
                quantile_state AggregateFunction(quantileTDigest, Float64)
            ) ENGINE = MergeTree
            PARTITION BY cityHash64(project_id) % 32
            ORDER BY (org_id, project_id, snapshot_id, bucket_start, group_key, scope_key, stratum_key)",
            // 040 trajectory_items + spans pointer columns
            "CREATE TABLE IF NOT EXISTS trajectory_items (
                project_id UUID, scope_id String, item_hash FixedString(32),
                item_type LowCardinality(String) DEFAULT 'raw',
                role LowCardinality(String) DEFAULT '',
                content String CODEC(ZSTD(3)),
                persisted_at DateTime64(6, 'UTC') DEFAULT now64(6, 'UTC')
            ) ENGINE = ReplacingMergeTree(persisted_at)
            PARTITION BY cityHash64(project_id) % 32
            PRIMARY KEY (project_id, scope_id, item_hash)
            ORDER BY (project_id, scope_id, item_hash)",
            "ALTER TABLE spans
                ADD COLUMN IF NOT EXISTS input_item_hashes Array(String) DEFAULT [] CODEC(ZSTD(1)),
                ADD COLUMN IF NOT EXISTS output_item_hashes Array(String) DEFAULT [] CODEC(ZSTD(1)),
                ADD COLUMN IF NOT EXISTS payload_encoding LowCardinality(String) DEFAULT 'inline' CODEC(ZSTD(1))",
        ];

        for (idx, ddl) in embedded_ddls.iter().enumerate() {
            db.query(ddl)
                .unwrap_or_else(|e| panic!("embedded DDL #{} failed: {e}\nSQL: {ddl}", idx + 1));
        }

        // Ingest a span BEFORE inserting any row into physical `traces`:
        // Virtual-rollup query (`SELECT trace_id, span_count FROM traces`) MUST gracefully fall back!
        let tid = TraceId::parse_flexible("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb").unwrap();
        let mut sp = Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            name: "root_llm".into(),
            kind: SpanKind::Llm,
            start_ns: 1_760_000_000_000_000_000,
            end_ns: 1_760_000_000_050_000_000,
            model: "gpt-4o".into(),
            ..Span::default()
        };
        sp.attributes
            .insert("project_id".into(), JsonValue::String("proj_ci".into()));
        db.ingest_span(sp).unwrap();
        db.flush().unwrap();

        let fallback_v = db
            .query("SELECT trace_id, span_count FROM traces")
            .expect("empty physical traces must fall back cleanly to virtual rollup");
        assert_eq!(fallback_v.rows.len(), 1);
        assert_eq!(fallback_v.rows[0][1], JsonValue::Int(1));

        // Now INSERT into physical `traces` -> `SELECT` targets physical `traces` table cleanly!
        db.query(
            "INSERT INTO traces (id, project_id, name, error_analysis_status, created_at, is_deleted, _version) \
             VALUES ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', '11111111-1111-1111-1111-111111111111', 'PhysicalTraceA', 'DONE', '2026-11-02 00:00:00', 0, 1)",
        )
        .expect("INSERT INTO physical traces");
        let phys = db
            .query("SELECT id, name, error_analysis_status FROM traces")
            .expect("SELECT FROM physical traces");
        assert_eq!(phys.rows.len(), 1);
        assert_eq!(phys.rows[0][1], JsonValue::String("PhysicalTraceA".into()));
        assert_eq!(phys.rows[0][2], JsonValue::String("DONE".into()));

        // `spans` remains 100% accessible!
        let spans_ok = db.query("SELECT count() FROM spans").expect("count spans");
        assert_eq!(spans_ok.rows[0][0], JsonValue::Int(1));

        // Dropping physical `traces` restores built-in virtual `traces` rollup cleanly!
        db.query("DROP TABLE traces").expect("DROP TABLE traces");
        let restored_v = db
            .query("SELECT trace_id, span_count FROM traces")
            .expect("virtual traces restored after DROP TABLE traces");
        assert_eq!(restored_v.rows.len(), 1);
        assert_eq!(restored_v.rows[0][1], JsonValue::Int(1));
    }
    let _ = fs::remove_dir_all(&dir_ci);
}

// =================================================================================================
// Gate 3: Auto-FST Pushdown for `positionCaseInsensitive(...) > 0`, `ILIKE`, and `OR` Chains
// =================================================================================================

#[test]
fn test_03_auto_fst_pushdown_position_case_insensitive_ilike_and_or_chains() {
    let dir = temp_dir("auto_fst_pushdown");
    let db = open_db(&dir);

    let mut expected_quantum_input: BTreeSet<String> = BTreeSet::new();
    let mut expected_quantum_output: BTreeSet<String> = BTreeSet::new();
    let mut expected_quantum_name: BTreeSet<String> = BTreeSet::new();
    let mut expected_nebula_output: BTreeSet<String> = BTreeSet::new();
    let mut expected_high_cost: BTreeSet<String> = BTreeSet::new();

    // Build 8 separate flushed `.tseg` + `.tidx` segments (120 spans each = 960 spans).
    // Plant `QuantumBeacon` ONLY in segments 2 and 6, `NebulaPulse` ONLY in segment 4,
    // and a high-cost non-matching span in segment 7 (for unsafe-OR zero-false-negative check!).
    let base_ns: u64 = 1_760_000_000_000_000_000;
    for seg_idx in 0..8u64 {
        let mut batch = Vec::with_capacity(120);
        for row_idx in 0..120u64 {
            let global_i = seg_idx * 120 + row_idx;
            let tid = TraceId::from_hex(&format!("{:032x}", global_i + 1)).unwrap();
            let sid = SpanId::from_hex(&format!("{:016x}", global_i + 1)).unwrap();
            let sid_hex = sid.to_hex();

            let mut name = format!("agent_step_{global_i}");
            let mut input_msg = format!("standard user request payload number {global_i}");
            let mut output_text = format!("standard assistant response text {global_i}");
            let mut cost = 0.01;
            let mut attr_input: Option<String> = None;

            if (seg_idx == 2 || seg_idx == 6) && row_idx < 4 {
                match row_idx {
                    0 => {
                        // In `input_messages` (Merkle-sized > 4 KiB to test hydration + FST!)
                        input_msg = format!(
                            "{} trigger=QuantumBeacon_Alpha {}",
                            "padding_context ".repeat(300),
                            global_i
                        );
                        expected_quantum_input.insert(sid_hex.clone());
                    }
                    1 => {
                        // In `attributes["input"]` (tests zero false negatives on attr-stored input!)
                        attr_input = Some(format!("json prompt containing QUANTUMBEACON_Attr {global_i}"));
                        expected_quantum_input.insert(sid_hex.clone());
                    }
                    2 => {
                        // In `output_text` (mixed case)
                        output_text = format!("resolved via quantumBeacon_Output handler {global_i}");
                        expected_quantum_output.insert(sid_hex.clone());
                    }
                    3 => {
                        // In `name`
                        name = format!("tool_QuantumBeacon_Exec_{global_i}");
                        expected_quantum_name.insert(sid_hex.clone());
                    }
                    _ => {}
                }
            } else if seg_idx == 2 && row_idx == 10 {
                // Near-miss distractor sharing trigrams ("Quantum" and "Beacon" separated -> MUST NOT false-positive!)
                output_text = "Quantum physics near the lighthouse Beacon".into();
            } else if seg_idx == 4 && row_idx < 3 {
                output_text = format!("telemetry event NebulaPulse_Signal_{global_i}");
                expected_nebula_output.insert(sid_hex.clone());
            } else if seg_idx == 7 && row_idx == 5 {
                cost = 150.0;
                expected_high_cost.insert(sid_hex.clone());
            }

            let mut sp = Span {
                trace_id: tid,
                span_id: sid,
                name,
                kind: SpanKind::Llm,
                start_ns: base_ns + global_i * 1_000_000,
                end_ns: base_ns + global_i * 1_000_000 + 500_000,
                model: "gpt-4o".into(),
                status: SpanStatus::Ok,
                input_messages: vec![ChatMessage {
                    role: "user".into(),
                    content: input_msg,
                    name: None,
                    tool_call_id: None,
                    parts: None,
                    tool_calls: Vec::new(),
                }],
                output_text,
                cost_usd: cost,
                ..Span::default()
            };
            sp.attributes
                .insert("project_id".into(), JsonValue::String("proj_fst".into()));
            if let Some(ai) = attr_input {
                sp.attributes
                    .insert("input".into(), JsonValue::String(ai));
            }
            batch.push(sp);
        }
        db.ingest_spans(batch).expect("ingest segment batch");
        db.flush().expect("flush segment");
    }

    let collect_sids = |sql: &str| -> (BTreeSet<String>, usize, usize) {
        let res = db.query(sql).unwrap_or_else(|e| panic!("SQL failed: {e}\n{sql}"));
        let sids = res
            .rows
            .iter()
            .map(|r| r[0].as_str().unwrap().to_string())
            .collect();
        (sids, res.segments_pruned, res.segments_scanned)
    };

    let expected_quantum_any: BTreeSet<String> = expected_quantum_input
        .union(&expected_quantum_output)
        .cloned()
        .collect::<BTreeSet<_>>()
        .union(&expected_quantum_name)
        .cloned()
        .collect();

    // 1. `positionCaseInsensitive(input, 'QuantumBeacon') > 0`
    let (got_in, pruned_in, scanned_in) = collect_sids(
        "SELECT span_id FROM spans WHERE project_id = 'proj_fst' AND positionCaseInsensitive(input, 'QuantumBeacon') > 0",
    );
    assert_eq!(got_in, expected_quantum_input, "positionCaseInsensitive(input) exact match");
    assert!(pruned_in >= 6, "expected >=6/8 segments FST-pruned for input, got pruned={pruned_in}, scanned={scanned_in}");

    // 2. `positionCaseInsensitive(output, 'QuantumBeacon') > 0`
    let (got_out, pruned_out, _) = collect_sids(
        "SELECT span_id FROM spans WHERE project_id = 'proj_fst' AND positionCaseInsensitive(output, 'QuantumBeacon') > 0",
    );
    assert_eq!(got_out, expected_quantum_output, "positionCaseInsensitive(output) exact match (zero false positives on distractor!)");
    assert!(pruned_out >= 6, "expected >=6/8 segments FST-pruned for output, got {pruned_out}");

    // 3. `positionCaseInsensitive(name, 'QuantumBeacon') > 0`
    let (got_name, pruned_name, _) = collect_sids(
        "SELECT span_id FROM spans WHERE project_id = 'proj_fst' AND positionCaseInsensitive(name, 'QuantumBeacon') > 0",
    );
    assert_eq!(got_name, expected_quantum_name, "positionCaseInsensitive(name) exact match");
    assert!(pruned_name >= 6, "expected >=6/8 segments FST-pruned for name, got {pruned_name}");

    // 4. `ILIKE '%quantumbeacon%'` on `input` & `output` + flipped `0 < positionCaseInsensitive(...)` + `COALESCE(..., '')`
    let (got_ilike_in, pruned_ilike_in, _) = collect_sids(
        "SELECT span_id FROM spans WHERE project_id = 'proj_fst' AND input ILIKE '%quantumbeacon%'",
    );
    assert_eq!(got_ilike_in, expected_quantum_input);
    assert!(pruned_ilike_in >= 6);

    let (got_flipped, pruned_flipped, _) = collect_sids(
        "SELECT span_id FROM spans WHERE project_id = 'proj_fst' AND 0 < positionCaseInsensitive(COALESCE(output, ''), 'quantumbeacon')",
    );
    assert_eq!(got_flipped, expected_quantum_output);
    assert!(pruned_flipped >= 6);

    // 5. Same-needle `OR` chain (`input` OR `output` OR `name`) — collapses to ONE `.tidx` lookup!
    let (got_or_same, pruned_or_same, _) = collect_sids(
        "SELECT span_id FROM spans WHERE project_id = 'proj_fst' AND (positionCaseInsensitive(input, 'QuantumBeacon') > 0 OR positionCaseInsensitive(output, 'QuantumBeacon') > 0 OR positionCaseInsensitive(name, 'QuantumBeacon') > 0)",
    );
    assert_eq!(got_or_same, expected_quantum_any, "same-needle OR chain exact match");
    assert!(pruned_or_same >= 6, "expected >=6/8 segments pruned on OR chain, got {pruned_or_same}");

    // 6. Distinct-needle `OR` chain (`QuantumBeacon` in input OR `NebulaPulse` in output) — unions 2 branches!
    let expected_distinct_or: BTreeSet<String> = expected_quantum_input
        .union(&expected_nebula_output)
        .cloned()
        .collect();
    let (got_or_diff, pruned_or_diff, _) = collect_sids(
        "SELECT span_id FROM spans WHERE project_id = 'proj_fst' AND (positionCaseInsensitive(input, 'QuantumBeacon') > 0 OR positionCaseInsensitive(output, 'NebulaPulse') > 0)",
    );
    assert_eq!(got_or_diff, expected_distinct_or, "distinct-needle OR chain exact match");
    assert!(pruned_or_diff >= 5, "expected >=5/8 segments pruned on 2-needle OR chain, got {pruned_or_diff}");

    // 7. Streaming early-stop `LIMIT` (unordered & ordered `ORDER BY start_time DESC LIMIT 3`)
    let lim_unord = db
        .query("SELECT span_id FROM spans WHERE project_id = 'proj_fst' AND (positionCaseInsensitive(input, 'QuantumBeacon') > 0 OR positionCaseInsensitive(output, 'QuantumBeacon') > 0 OR positionCaseInsensitive(name, 'QuantumBeacon') > 0) LIMIT 3")
        .expect("unordered streaming LIMIT");
    assert_eq!(lim_unord.rows.len(), 3);
    assert!(lim_unord.segments_pruned >= 6);
    for row in &lim_unord.rows {
        assert!(expected_quantum_any.contains(row[0].as_str().unwrap()));
    }

    let lim_ord = db
        .query("SELECT span_id, start_ns FROM spans WHERE project_id = 'proj_fst' AND (positionCaseInsensitive(input, 'QuantumBeacon') > 0 OR positionCaseInsensitive(output, 'QuantumBeacon') > 0 OR positionCaseInsensitive(name, 'QuantumBeacon') > 0) ORDER BY start_time DESC LIMIT 4")
        .expect("ordered streaming LIMIT");
    assert_eq!(lim_ord.rows.len(), 4);
    assert!(lim_ord.segments_pruned >= 6);
    for w in lim_ord.rows.windows(2) {
        assert!(w[0][1].as_i64().unwrap() >= w[1][1].as_i64().unwrap());
    }

    // 8. Soundness guard: `OR` with a non-FST numeric predicate MUST NOT cause false negatives!
    let expected_unsafe_or: BTreeSet<String> = expected_quantum_input
        .union(&expected_high_cost)
        .cloned()
        .collect();
    let (got_unsafe_or, _, _) = collect_sids(
        "SELECT span_id FROM spans WHERE project_id = 'proj_fst' AND (positionCaseInsensitive(input, 'QuantumBeacon') > 0 OR cost_usd > 100.0)",
    );
    assert_eq!(
        got_unsafe_or, expected_unsafe_or,
        "OR with non-text predicate must have ZERO false negatives"
    );

    // 9. Parity with native `SEARCH_TEXT('QuantumBeacon')`
    let (got_st, pruned_st, _) = collect_sids(
        "SELECT span_id FROM spans WHERE project_id = 'proj_fst' AND SEARCH_TEXT('QuantumBeacon')",
    );
    assert_eq!(got_st, expected_quantum_any);
    assert!(pruned_st >= 6);

    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// Gate 4: Live 4-Shard Skew-Proof Distributed Cluster + Coordinator Exact Query Parity (Q1..Q14)
// =================================================================================================

#[test]
fn test_04_four_shard_skew_proof_cluster_and_full_query_parity() {
    // 1. Spin up 4 independent shard nodes + 1 Coordinator + 1 single-node ground truth DB
    let gt_dir = temp_dir("dist4_ground_truth");
    let gt_db = open_db(&gt_dir);

    let mut shard_dirs = Vec::new();
    let mut shard_dbs = Vec::new();
    let mut shard_servers = Vec::new();
    let mut ring = ConsistentHashRing::new(DEFAULT_VNODES_PER_SHARD);

    for sid in 0..4u32 {
        let sdir = temp_dir(&format!("dist4_shard_{sid}"));
        let sdb = open_db(&sdir);
        let srv = spawn_server(sdb.clone(), "127.0.0.1:0", 4).expect("spawn shard server");
        ring.add_shard(sid, vec![format!("http://{}", srv.addr)]);
        shard_dirs.push(sdir);
        shard_dbs.push(sdb);
        shard_servers.push(srv);
    }

    let coord = spawn_coordinator(ring, "127.0.0.1:0").expect("spawn 4-shard coordinator");
    let coord_addr = coord.addr.clone();

    // 2. Broadcast DDL for all 7 FutureAGI companion tables across all 4 shards via Coordinator
    //    AND apply identical DDL to single-node ground truth!
    let companion_ddls = [
        "CREATE TABLE IF NOT EXISTS traces (
            id UUID, project_id UUID, name String DEFAULT '',
            error_analysis_status LowCardinality(String) DEFAULT 'PENDING',
            is_deleted UInt8 DEFAULT 0, _version UInt64 DEFAULT 1
        ) ENGINE = ReplacingMergeTree(_version, is_deleted) ORDER BY (project_id, id)",
        "CREATE TABLE IF NOT EXISTS trace_sessions (
            project_id UUID, trace_session_id UUID, external_session_id String DEFAULT '',
            is_deleted UInt8 DEFAULT 0, _version UInt64 DEFAULT 1
        ) ENGINE = ReplacingMergeTree(_version) ORDER BY (project_id, trace_session_id)",
        "CREATE TABLE IF NOT EXISTS end_users (
            project_id UUID, end_user_id UUID, user_id String DEFAULT '',
            is_deleted UInt8 DEFAULT 0, _version UInt64 DEFAULT 1
        ) ENGINE = ReplacingMergeTree(_version) ORDER BY (project_id, end_user_id)",
        "CREATE TABLE IF NOT EXISTS tracer_eval_logger (
            id UUID, trace_id UUID, project_id UUID, eval_name String, score Float64
        ) ENGINE = MergeTree ORDER BY (project_id, trace_id, id)",
        "CREATE TABLE IF NOT EXISTS model_hub_cell (
            id UUID, project_id UUID, model String, cost_usd Float64, tokens Int64
        ) ENGINE = MergeTree ORDER BY (project_id, id)",
        "CREATE TABLE IF NOT EXISTS usage_apicalllog (
            id UUID, project_id UUID, endpoint String, status_code Int32, latency_ms Float64
        ) ENGINE = MergeTree ORDER BY (project_id, id)",
        "CREATE TABLE IF NOT EXISTS trajectory_items (
            project_id UUID, scope_id String, item_hash FixedString(32),
            item_type LowCardinality(String) DEFAULT 'raw', role String DEFAULT '', content String
        ) ENGINE = ReplacingMergeTree() ORDER BY (project_id, scope_id, item_hash)",
        // Verify ALTER TABLE DDL broadcast across all 4 shards too!
        "ALTER TABLE trajectory_items ADD COLUMN IF NOT EXISTS token_estimate Int64 DEFAULT 0",
    ];
    for ddl in companion_ddls {
        let r = coord_query_json(&coord_addr, ddl);
        assert_eq!(
            r.get("shards_queried").and_then(|x| x.as_i64()),
            Some(4),
            "DDL must broadcast to all 4 shards: {ddl}"
        );
        gt_db.query(ddl).expect("ground truth DDL");
    }

    // 3. Build skewed multi-customer dataset:
    //    - 200 traces (600 spans, 50% of all spans) in 1 mega-elephant customer `proj_elephant`
    //    - 140 traces (420 spans, 35% of all spans) across 2 large customers
    //    -  60 traces (180 spans, 15% of all spans) across 6 small customers
    //    Total: 400 traces, 1,200 spans!
    let proj_elephant = "10000000-0000-4000-8000-000000000001";
    let proj_large_1 = "20000000-0000-4000-8000-000000000001";
    let proj_large_2 = "20000000-0000-4000-8000-000000000002";
    let small_projects = [
        "30000000-0000-4000-8000-000000000001",
        "30000000-0000-4000-8000-000000000002",
        "30000000-0000-4000-8000-000000000003",
        "30000000-0000-4000-8000-000000000004",
        "30000000-0000-4000-8000-000000000005",
        "30000000-0000-4000-8000-000000000006",
    ];
    let models = ["gpt-4o", "claude-3-7-sonnet", "gemini-2.5-pro"];
    let base_ns: u64 = 1_760_100_000_000_000_000;

    let mut all_spans: Vec<Span> = Vec::with_capacity(1200);
    let mut sample_elephant_tid_dashed = String::new();
    let mut sample_elephant_tid_hex = String::new();
    let mut sample_traj_tid_dashed = String::new();

    for t_idx in 0..400usize {
        let project_id = if t_idx < 200 {
            proj_elephant
        } else if t_idx < 270 {
            proj_large_1
        } else if t_idx < 340 {
            proj_large_2
        } else {
            small_projects[(t_idx - 340) % small_projects.len()]
        };
        let dashed_uuid = format!(
            "a1b2c3d4-{:04x}-4000-8000-{:012x}",
            (t_idx >> 16) + 1,
            t_idx + 1
        );
        let tid = TraceId::parse_flexible(&dashed_uuid).unwrap();
        if t_idx == 7 {
            sample_elephant_tid_dashed = dashed_uuid.clone();
            sample_elephant_tid_hex = tid.to_hex();
        }
        if t_idx == 10 {
            sample_traj_tid_dashed = dashed_uuid.clone();
        }

        let user_id = format!("usr_{:03}", t_idx % 40);
        let session_id = format!("sess_{:03}", t_idx % 80);
        let model = models[t_idx % models.len()];

        // 3 spans per trace:
        // - Even traces: Llm -> Tool -> Llm (matches `TRAJECTORY 'llm -> tool -> llm'`)
        // - Odd traces:  Llm -> Retriever -> Llm
        let root_sid = SpanId::from_hex(&format!("{:016x}", t_idx * 10 + 1)).unwrap();
        let mid_sid = SpanId::from_hex(&format!("{:016x}", t_idx * 10 + 2)).unwrap();
        let leaf_sid = SpanId::from_hex(&format!("{:016x}", t_idx * 10 + 3)).unwrap();

        let trace_base = base_ns + (t_idx as u64) * 10_000_000;
        let has_needle = project_id == proj_elephant && t_idx % 10 == 0;

        for (step, (sid, parent, kind, name, dur_ms, cost)) in [
            (
                root_sid,
                None,
                SpanKind::Llm,
                if has_needle && t_idx % 30 == 0 {
                    format!("planner_ElephantNeedle_{t_idx}")
                } else {
                    "planner_llm".into()
                },
                50.0 + ((t_idx * 17) % 200) as f64,
                0.012 + ((t_idx % 5) as f64) * 0.002,
            ),
            (
                mid_sid,
                Some(root_sid),
                if t_idx % 2 == 0 {
                    SpanKind::Tool
                } else {
                    SpanKind::Retriever
                },
                if t_idx % 2 == 0 {
                    "search_tool".into()
                } else {
                    "vector_fetch".into()
                },
                20.0 + ((t_idx * 13) % 80) as f64,
                0.002,
            ),
            (
                leaf_sid,
                Some(mid_sid),
                SpanKind::Llm,
                "synthesizer_llm".into(),
                80.0 + ((t_idx * 29) % 400) as f64,
                0.018 + ((t_idx % 7) as f64) * 0.003,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let start_ns = trace_base + (step as u64) * 1_000_000;
            let end_ns = start_ns + (dur_ms * 1_000_000.0) as u64;
            let status = if t_idx % 11 == 0 && step == 2 {
                SpanStatus::Error
            } else {
                SpanStatus::Ok
            };
            let input_text = if has_needle && step == 0 && t_idx % 30 == 10 {
                format!("user query featuring ElephantNeedle marker for trace {t_idx}")
            } else {
                format!("prompt input for trace {t_idx} step {step}")
            };
            let output_text = if has_needle && step == 2 && t_idx % 30 == 20 {
                format!("assistant output confirming ElephantNeedle result {t_idx}")
            } else {
                format!("assistant output for trace {t_idx} step {step}")
            };
            let mut sp = Span {
                trace_id: tid,
                span_id: sid,
                parent_span_id: parent,
                user_id: user_id.clone(),
                session_id: session_id.clone(),
                conversation_id: session_id.clone(),
                name,
                kind,
                start_ns,
                end_ns,
                provider: "openai".into(),
                model: model.into(),
                status,
                input_tokens: 100 + (t_idx % 50) as u64,
                output_tokens: 40 + (step as u64) * 15,
                cost_usd: cost,
                step_index: step as u32,
                input_messages: vec![ChatMessage {
                    role: "user".into(),
                    content: input_text,
                    name: None,
                    tool_call_id: None,
                    parts: None,
                    tool_calls: Vec::new(),
                }],
                output_text,
                ..Span::default()
            };
            sp.attributes
                .insert("project_id".into(), JsonValue::String(project_id.into()));
            all_spans.push(sp);
        }
    }

    // Ingest spans into BOTH Coordinator (in batches) AND single-node ground truth!
    gt_db
        .ingest_spans(all_spans.clone())
        .expect("gt ingest spans");
    for chunk in all_spans.chunks(100) {
        let ingested = coord
            .ingest_spans(chunk.to_vec())
            .expect("coord ingest_spans");
        assert_eq!(ingested, chunk.len());
    }

    // Also test span write WITHOUT `trace_id` falling back cleanly to `project_id` via HTTP `/api/v1/spans`!
    let fallback_payload = format!(
        r#"{{"span_id":"ffffffffffffff01","name":"no_trace_id_fallback","model":"gpt-4o","start_ns":{},"end_ns":{},"attributes":{{"project_id":"{}"}}}}"#,
        base_ns + 999_000_000,
        base_ns + 1_010_000_000,
        small_projects[0]
    );
    let (fb_st, fb_body) = http_req(&coord_addr, "POST", "/api/v1/spans", &fallback_payload);
    assert!(
        (200..300).contains(&fb_st),
        "fallback span write failed: {fb_st} {fb_body}"
    );
    // Keep gt_db identical for project-filtered queries (elephant & large are unaffected by small_projects[0] fallback span).

    // Ingest scores (for `PASS_AT_K` distributed parity!) into Coordinator + ground truth
    for i in 0..40usize {
        let dashed_uuid = format!("a1b2c3d4-0001-4000-8000-{:012x}", i + 1);
        let pass = i % 4 != 0;
        let score_name = if i % 2 == 0 { "correctness" } else { "groundedness" };
        let sc_body = format!(
            r#"{{"score_id":"sc_{i:03}","trace_id":"{dashed_uuid}","name":"{score_name}","value_bool":{pass}}}"#
        );
        let sc = EvalScore::from_json(&json::parse(&sc_body).unwrap()).expect("parse EvalScore");
        gt_db
            .ingest_scores_as_role(vec![sc], None)
            .expect("gt ingest score");
        let (st, resp) = http_req(&coord_addr, "POST", "/api/v1/scores", &sc_body);
        assert!((200..300).contains(&st), "score write failed: {st} {resp}");
    }

    // Ingest companion rows across ALL 7 custom tables via ClickHouse HTTP JSONEachRow + SQL INSERT!
    let mut traces_ndjson = String::new();
    let mut sessions_ndjson = String::new();
    let mut users_ndjson = String::new();
    let mut eval_ndjson = String::new();
    let mut hub_ndjson = String::new();
    let mut usage_ndjson = String::new();
    let mut traj_ndjson = String::new();
    for i in 0..24usize {
        let tid = format!("a1b2c3d4-0001-4000-8000-{:012x}", i + 1);
        let pid = if i < 12 { proj_elephant } else { proj_large_1 };
        let row_tr = format!(
            r#"{{"id":"{tid}","project_id":"{pid}","name":"TraceTitle_{i:02}","error_analysis_status":"DONE","is_deleted":0,"_version":1}}"#
        );
        traces_ndjson.push_str(&row_tr);
        traces_ndjson.push('\n');

        let sid = format!("b1b2c3d4-0001-4000-8000-{:012x}", i + 1);
        sessions_ndjson.push_str(&format!(
            r#"{{"project_id":"{pid}","trace_session_id":"{sid}","external_session_id":"ext_sess_{i:02}","is_deleted":0,"_version":1}}"#
        ));
        sessions_ndjson.push('\n');

        let uid = format!("c1b2c3d4-0001-4000-8000-{:012x}", i + 1);
        users_ndjson.push_str(&format!(
            r#"{{"project_id":"{pid}","end_user_id":"{uid}","user_id":"user_handle_{i:02}","is_deleted":0,"_version":1}}"#
        ));
        users_ndjson.push('\n');

        let eid = format!("d1b2c3d4-0001-4000-8000-{:012x}", i + 1);
        eval_ndjson.push_str(&format!(
            r#"{{"id":"{eid}","trace_id":"{tid}","project_id":"{pid}","eval_name":"toxicity","score":{:.2}}}"#,
            0.5 + (i % 5) as f64 * 0.1
        ));
        eval_ndjson.push('\n');

        let hid = format!("e1b2c3d4-0001-4000-8000-{:012x}", i + 1);
        hub_ndjson.push_str(&format!(
            r#"{{"id":"{hid}","project_id":"{pid}","model":"{}","cost_usd":{:.4},"tokens":{}}}"#,
            models[i % models.len()],
            0.01 * (i as f64 + 1.0),
            100 + i * 10
        ));
        hub_ndjson.push('\n');

        let aid = format!("f1b2c3d4-0001-4000-8000-{:012x}", i + 1);
        usage_ndjson.push_str(&format!(
            r#"{{"id":"{aid}","project_id":"{pid}","endpoint":"/v1/chat","status_code":{},"latency_ms":{:.1}}}"#,
            if i % 6 == 0 { 500 } else { 200 },
            25.0 + (i as f64) * 5.0
        ));
        usage_ndjson.push('\n');

        let ihash = format!("{:032x}", i + 1000);
        traj_ndjson.push_str(&format!(
            r#"{{"project_id":"{pid}","scope_id":"__project__","item_hash":"{ihash}","item_type":"system_prompt","role":"system","content":"SysPrompt_{i:02}","token_estimate":{}}}"#,
            50 + i * 5
        ));
        traj_ndjson.push('\n');
    }

    for (tbl, ndjson) in [
        ("traces", &traces_ndjson),
        ("trace_sessions", &sessions_ndjson),
        ("end_users", &users_ndjson),
        ("tracer_eval_logger", &eval_ndjson),
        ("model_hub_cell", &hub_ndjson),
        ("usage_apicalllog", &usage_ndjson),
        ("trajectory_items", &traj_ndjson),
    ] {
        let ch_body = format!("INSERT INTO {tbl} FORMAT JSONEachRow\n{ndjson}");
        let (st, body) = http_req(&coord_addr, "POST", "/", &ch_body);
        assert_eq!(st, 200, "coord JSONEachRow insert into {tbl} failed: {body}");
        // Mirror identical rows into ground truth DB
        let mut rows = Vec::new();
        for line in ndjson.lines().filter(|l| !l.trim().is_empty()) {
            if let JsonValue::Object(map) = json::parse(line).unwrap() {
                rows.push(map);
            }
        }
        gt_db
            .insert_custom_rows_as_role(tbl, rows, None)
            .expect("gt insert custom rows");
    }

    // Flush + OPTIMIZE TABLE broadcast across all 4 shards!
    let (fl_st, _) = http_req(&coord_addr, "POST", "/api/v1/admin/flush", "{}");
    assert_eq!(fl_st, 200);
    let opt_r = coord_query_json(&coord_addr, "OPTIMIZE TABLE spans");
    assert_eq!(opt_r.get("shards_queried").and_then(|x| x.as_i64()), Some(4));
    // The operator full LWW reconcile (`FINAL` on a span table) is refused by the coordinator: it
    // must be issued directly on each node, one node at a time.
    let mut final_obj = BTreeMap::new();
    final_obj.insert(
        "query".into(),
        JsonValue::String("OPTIMIZE TABLE spans FINAL".to_string()),
    );
    let (final_st, final_body) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/query",
        &JsonValue::Object(final_obj).to_canonical_string(),
    );
    assert_eq!(
        final_st, 400,
        "the coordinator must refuse OPTIMIZE TABLE spans FINAL: {final_body}"
    );
    assert!(
        final_body.contains("one node at a time"),
        "the refusal must tell the operator to run it per node: {final_body}"
    );
    gt_db.flush().unwrap();

    // 4. Verify skew-proof shard balance (~25% per shard for the 50% mega-elephant customer!)
    //    AND 100% single-shard trace co-location!
    let mut elephant_per_shard = [0usize; 4];
    let mut trace_shard_map: HashMap<String, usize> = HashMap::new();
    for (sid, sdb) in shard_dbs.iter().enumerate() {
        let ele_cnt = sdb
            .query(&format!(
                "SELECT count() FROM spans WHERE project_id = '{proj_elephant}'"
            ))
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap() as usize;
        elephant_per_shard[sid] = ele_cnt;

        let tids = sdb
            .query("SELECT trace_id, count() FROM spans GROUP BY trace_id")
            .unwrap();
        for row in tids.rows {
            let tid = row[0].as_str().unwrap().to_string();
            if let Some(prev_sid) = trace_shard_map.insert(tid.clone(), sid) {
                panic!("trace {tid} split across shard {prev_sid} and shard {sid}!");
            }
        }
    }
    assert_eq!(
        elephant_per_shard.iter().sum::<usize>(),
        600,
        "all 600 elephant spans must be accounted for across 4 shards"
    );
    for (sid, &cnt) in elephant_per_shard.iter().enumerate() {
        let pct = (cnt as f64) * 100.0 / 600.0;
        assert!(
            (15.0..=35.0).contains(&pct),
            "mega-elephant customer skewed on shard {sid}: {cnt}/600 ({pct:.1}%), dist={elephant_per_shard:?}"
        );
    }

    // 5. Verify SINGLE-SHARD targeted routing (`shards_queried == 1`) for canonical hex, dashed UUID,
    //    `TRAJECTORY` with `trace_id`, AND physical `traces WHERE id = '...'`!
    for (label, sql) in [
        (
            "point trace (canonical hex)",
            format!("SELECT span_id, name FROM spans WHERE trace_id = '{sample_elephant_tid_hex}' ORDER BY span_id ASC"),
        ),
        (
            "point trace (dashed UUID)",
            format!("SELECT span_id, name FROM spans WHERE trace_id = '{sample_elephant_tid_dashed}' ORDER BY span_id ASC"),
        ),
        (
            "point trace + TRAJECTORY",
            format!("SELECT span_id, name FROM spans WHERE trace_id = '{sample_traj_tid_dashed}' AND TRAJECTORY 'llm -> tool -> llm' ORDER BY span_id ASC"),
        ),
        (
            "point physical traces by id",
            format!("SELECT id, name FROM traces WHERE id = '{sample_elephant_tid_dashed}'"),
        ),
    ] {
        let dist = coord_query_json(&coord_addr, &sql);
        assert_eq!(
            dist.get("shards_queried").and_then(|x| x.as_i64()),
            Some(1),
            "{label} MUST route to exactly 1 shard!"
        );
        let gt = gt_db.query(&sql).expect("gt single-shard query");
        assert_eq!(
            coord_rows(&dist),
            gt.rows,
            "{label} distributed rows must match ground truth 100%"
        );
        assert!(!gt.rows.is_empty(), "{label} must return non-empty rows");
    }

    // 6. Exact distributed query parity vs single-node ground truth across Q1..Q14!

    // Q1: Top-K span list with projected ORDER BY
    let q1 = format!(
        "SELECT span_id, trace_id, start_ns, model, cost_usd FROM spans WHERE project_id = '{proj_elephant}' ORDER BY start_ns DESC LIMIT 20"
    );
    assert_eq!(coord_rows(&coord_query_json(&coord_addr, &q1)), gt_db.query(&q1).unwrap().rows);

    // Q2: Top-K span list with UNPROJECTED `ORDER BY start_time DESC LIMIT 15`!
    let q2 = format!(
        "SELECT span_id, trace_id, name, model FROM spans WHERE project_id = '{proj_elephant}' ORDER BY start_time DESC LIMIT 15"
    );
    let q2_dist = coord_query_json(&coord_addr, &q2);
    let q2_gt = gt_db.query(&q2).unwrap();
    assert_eq!(
        q2_dist.get("columns").and_then(|c| c.as_array()).map(|a| a.len()),
        Some(4),
        "Q2 must strip hidden __tdb_ord_* columns"
    );
    assert_eq!(coord_rows(&q2_dist), q2_gt.rows, "Q2 unprojected Top-K exact parity");

    // Q3: GROUP BY core rollups (`count`, `sum`, `avg`, `min`, `max`, `countIf`)
    let q3 = format!(
        "SELECT model, count() AS cnt, sum(cost_usd) AS tot_cost, avg(duration_ms) AS avg_ms, min(start_ns) AS min_ts, max(start_ns) AS max_ts, countIf(status = 'ERROR') AS err_cnt \
         FROM spans WHERE project_id = '{proj_elephant}' GROUP BY model ORDER BY model ASC"
    );
    let q3_d = coord_rows(&coord_query_json(&coord_addr, &q3));
    let q3_g = gt_db.query(&q3).unwrap().rows;
    assert_eq!(q3_d.len(), q3_g.len());
    for (dr, gr) in q3_d.iter().zip(q3_g.iter()) {
        assert_eq!(dr[0], gr[0]); // model
        assert_eq!(dr[1], gr[1]); // count
        assert!(approx_eq(dr[2].as_f64().unwrap(), gr[2].as_f64().unwrap(), 1e-6, 1e-6)); // sum
        assert!(approx_eq(dr[3].as_f64().unwrap(), gr[3].as_f64().unwrap(), 1e-6, 1e-6)); // avg
        assert_eq!(dr[4], gr[4]); // min
        assert_eq!(dr[5], gr[5]); // max
        assert_eq!(dr[6], gr[6]); // countIf
    }

    // Q4: `uniq()` via HLL++ merge + `COUNT(DISTINCT ...)` via exact distinct-set merge across
    // 4 shards (`TRA-151`)
    let q4 = format!(
        "SELECT project_id, count() AS spans, uniq(trace_id) AS approx_traces, COUNT(DISTINCT user_id) AS approx_users \
         FROM spans WHERE project_id IN ('{proj_elephant}', '{proj_large_1}') GROUP BY project_id ORDER BY spans DESC"
    );
    let q4_d = coord_rows(&coord_query_json(&coord_addr, &q4));
    let q4_g = gt_db.query(&q4).unwrap().rows;
    assert_eq!(q4_d.len(), 2);
    for (dr, gr) in q4_d.iter().zip(q4_g.iter()) {
        assert_eq!(dr[0], gr[0]);
        assert_eq!(dr[1], gr[1]);
        // HLL++ estimate within 5% of exact ground truth
        assert!(
            approx_eq(dr[2].as_f64().unwrap(), gr[2].as_f64().unwrap(), 0.05, 5.0),
            "HLL trace_id mismatch: dist={dr:?}, gt={gr:?}"
        );
        // COUNT(DISTINCT) merges exact distinct sets, so it must equal the ground truth exactly.
        assert_eq!(
            dr[3].as_i64(),
            gr[3].as_i64(),
            "COUNT(DISTINCT user_id) must be exact: dist={dr:?}, gt={gr:?}"
        );
        assert!(dr[3].as_i64().is_some(), "COUNT(DISTINCT user_id) must be an integer: {dr:?}");
    }

    // Q5: `P50`/`P95`/`P99` + `quantilesExact(0.5, 0.95)` via DDSketch merge across 4 shards!
    let q5 = format!(
        "SELECT model, P50(duration_ms) AS p50, P95(duration_ms) AS p95, P99(duration_ms) AS p99, quantilesExact(0.5, 0.95)(duration_ms) AS qs \
         FROM spans WHERE project_id = '{proj_elephant}' GROUP BY model ORDER BY model ASC"
    );
    let q5_d = coord_rows(&coord_query_json(&coord_addr, &q5));
    let q5_g = gt_db.query(&q5).unwrap().rows;
    assert_eq!(q5_d.len(), q5_g.len());
    for (dr, gr) in q5_d.iter().zip(q5_g.iter()) {
        assert_eq!(dr[0], gr[0]);
        for col_i in 1..=3 {
            assert!(
                approx_eq(dr[col_i].as_f64().unwrap(), gr[col_i].as_f64().unwrap(), 0.05, 5.0),
                "DDSketch quantile col {col_i} mismatch: dist={dr:?}, gt={gr:?}"
            );
        }
        let d_arr = dr[4].as_array().expect("quantilesExact array");
        let g_arr = gr[4].as_array().expect("gt quantilesExact array");
        assert_eq!(d_arr.len(), 2);
        for qi in 0..2 {
            assert!(
                approx_eq(d_arr[qi].as_f64().unwrap(), g_arr[qi].as_f64().unwrap(), 0.05, 5.0),
                "quantilesExact[{qi}] mismatch: dist={d_arr:?}, gt={g_arr:?}"
            );
        }
    }

    // Q6: Distributed `STDDEV` / `VAR` + `PASS_AT_K` Dremel merge!
    let q6 = format!(
        "SELECT model, STDDEV(duration_ms) AS sd_ms, VAR(duration_ms) AS var_ms \
         FROM spans WHERE project_id = '{proj_elephant}' GROUP BY model ORDER BY model ASC"
    );
    let q6_d = coord_rows(&coord_query_json(&coord_addr, &q6));
    let q6_g = gt_db.query(&q6).unwrap().rows;
    assert_eq!(q6_d.len(), q6_g.len());
    for (dr, gr) in q6_d.iter().zip(q6_g.iter()) {
        assert_eq!(dr[0], gr[0]);
        assert!(approx_eq(dr[1].as_f64().unwrap(), gr[1].as_f64().unwrap(), 1e-4, 1e-4));
        assert!(approx_eq(dr[2].as_f64().unwrap(), gr[2].as_f64().unwrap(), 1e-4, 1e-3));
    }
    let q6_pk = "SELECT name, count() AS n, PASS_AT_K(pass, 1) AS p1, PASS_AT_K(pass, 2) AS p2 FROM scores GROUP BY name ORDER BY name ASC";
    let q6_pk_raw = coord_query_json(&coord_addr, q6_pk);
    let q6_pk_d = coord_rows(&q6_pk_raw);
    let q6_pk_g = gt_db.query(q6_pk).unwrap().rows;
    assert_eq!(
        q6_pk_d.len(),
        q6_pk_g.len(),
        "PASS_AT_K len mismatch: raw={q6_pk_raw:?}, dist={q6_pk_d:?}, gt={q6_pk_g:?}"
    );
    for (dr, gr) in q6_pk_d.iter().zip(q6_pk_g.iter()) {
        assert_eq!(dr[0], gr[0]);
        assert_eq!(dr[1], gr[1]);
        assert!(approx_eq(dr[2].as_f64().unwrap(), gr[2].as_f64().unwrap(), 1e-6, 1e-6));
        assert!(approx_eq(dr[3].as_f64().unwrap(), gr[3].as_f64().unwrap(), 1e-6, 1e-6));
    }

    // Q7: `SEARCH_TEXT(...)` distributed fan-out + `LIMIT K` merge!
    let q7 = format!(
        "SELECT span_id, trace_id, name, start_ns FROM spans WHERE project_id = '{proj_elephant}' AND SEARCH_TEXT('ElephantNeedle') ORDER BY start_ns DESC LIMIT 10"
    );
    let q7_d = coord_rows(&coord_query_json(&coord_addr, &q7));
    let q7_g = gt_db.query(&q7).unwrap().rows;
    assert_eq!(q7_d.len(), 10);
    assert_eq!(q7_d, q7_g, "SEARCH_TEXT distributed Top-K exact parity");

    // Q8: `positionCaseInsensitive` OR-chain distributed fan-out + `LIMIT K` merge!
    let q8 = format!(
        "SELECT span_id, trace_id, name, start_ns FROM spans WHERE project_id = '{proj_elephant}' \
         AND (positionCaseInsensitive(input, 'ElephantNeedle') > 0 OR positionCaseInsensitive(output, 'ElephantNeedle') > 0 OR positionCaseInsensitive(name, 'ElephantNeedle') > 0) \
         ORDER BY start_ns DESC LIMIT 10"
    );
    let q8_d = coord_rows(&coord_query_json(&coord_addr, &q8));
    let q8_g = gt_db.query(&q8).unwrap().rows;
    assert_eq!(q8_d, q8_g, "positionCaseInsensitive OR-chain distributed exact parity");
    assert_eq!(q8_d, q7_d, "positionCaseInsensitive OR-chain matches SEARCH_TEXT 100%");

    // Q9: `TRAJECTORY` pattern match across all 4 shards (trace-co-located!)
    let q9 = format!(
        "SELECT trace_id, span_id FROM spans WHERE project_id = '{proj_elephant}' AND TRAJECTORY 'llm -> tool -> llm' ORDER BY trace_id ASC, span_id ASC LIMIT 30"
    );
    let q9_d = coord_rows(&coord_query_json(&coord_addr, &q9));
    let q9_g = gt_db.query(&q9).unwrap().rows;
    assert_eq!(q9_d.len(), 30);
    assert_eq!(q9_d, q9_g, "TRAJECTORY distributed exact parity");

    // Q10: Post-aggregate arithmetic + `HAVING`
    let q10 = format!(
        "SELECT model, count() AS n, countIf(status = 'ERROR') * 100.0 / count() AS err_pct \
         FROM spans WHERE project_id = '{proj_elephant}' GROUP BY model HAVING count() >= 100 ORDER BY model ASC"
    );
    let q10_d = coord_rows(&coord_query_json(&coord_addr, &q10));
    let q10_g = gt_db.query(&q10).unwrap().rows;
    assert_eq!(q10_d.len(), q10_g.len());
    for (dr, gr) in q10_d.iter().zip(q10_g.iter()) {
        assert_eq!(dr[0], gr[0]);
        assert_eq!(dr[1], gr[1]);
        assert!(approx_eq(dr[2].as_f64().unwrap(), gr[2].as_f64().unwrap(), 1e-6, 1e-6));
    }

    // Q11..Q14: Distributed queries across ALL 7 custom tables (`traces`, `trace_sessions`,
    // `end_users`, `tracer_eval_logger`, `model_hub_cell`, `usage_apicalllog`, `trajectory_items`)!
    for (tbl, sql) in [
        ("traces", "SELECT count() FROM traces"),
        ("traces_ordered", "SELECT id, name FROM traces ORDER BY id ASC LIMIT 12"),
        ("trace_sessions", "SELECT count() FROM trace_sessions"),
        ("end_users", "SELECT count() FROM end_users"),
        (
            "tracer_eval_logger",
            "SELECT eval_name, count() AS n, avg(score) AS avg_s FROM tracer_eval_logger GROUP BY eval_name",
        ),
        (
            "model_hub_cell",
            "SELECT model, count() AS n, sum(tokens) AS tot_tok, sum(cost_usd) AS tot_cost FROM model_hub_cell GROUP BY model ORDER BY model ASC",
        ),
        (
            "usage_apicalllog",
            "SELECT status_code, count() AS n, avg(latency_ms) AS avg_lat FROM usage_apicalllog GROUP BY status_code ORDER BY status_code ASC",
        ),
        (
            "trajectory_items",
            "SELECT item_type, count() AS n, sum(token_estimate) AS tot_est FROM trajectory_items GROUP BY item_type",
        ),
    ] {
        let d_rows = coord_rows(&coord_query_json(&coord_addr, sql));
        let g_rows = gt_db.query(sql).unwrap().rows;
        assert_eq!(
            d_rows.len(),
            g_rows.len(),
            "custom table {tbl} row count mismatch: dist={d_rows:?}, gt={g_rows:?}"
        );
        for (dr, gr) in d_rows.iter().zip(g_rows.iter()) {
            for (dc, gc) in dr.iter().zip(gr.iter()) {
                match (dc.as_f64(), gc.as_f64()) {
                    (Some(a), Some(b)) => assert!(
                        approx_eq(a, b, 1e-6, 1e-6),
                        "custom table {tbl} float mismatch: {a} vs {b}"
                    ),
                    _ => assert_eq!(dc, gc, "custom table {tbl} cell mismatch"),
                }
            }
        }
    }

    // Also test SQL `INSERT INTO trajectory_items (...) VALUES (...)` routed via Coordinator!
    let sql_ins = coord_query_json(
        &coord_addr,
        &format!(
            "INSERT INTO trajectory_items (project_id, scope_id, item_hash, item_type, role, content, token_estimate) \
             VALUES ('{proj_elephant}', '__project__', 'ffffffffffffffffffffffffffffffff', 'tool_def', 'system', 'ToolSchemaSQL', 77)"
        ),
    );
    assert_eq!(coord_rows(&sql_ins)[0][0], JsonValue::String("INSERT".into()));
    let after_ins = coord_rows(&coord_query_json(
        &coord_addr,
        "SELECT count() FROM trajectory_items",
    ));
    assert_eq!(after_ins[0][0], JsonValue::Int(25));

    // Clean shutdown & cleanup
    coord.stop();
    for srv in shard_servers {
        srv.stop();
    }
    let _ = fs::remove_dir_all(&gt_dir);
    for d in shard_dirs {
        let _ = fs::remove_dir_all(&d);
    }
}

/// Comprehensive end-to-end regression test for ALL 6 P0 production engine fixes (`#347`/`#349`):
/// - **P0-1**: ISO-8601 & ClickHouse `DateTime64` string coercion on `start_time`/`end_time` across
///   segment zonemap pruning, SIMD bitmasks, streaming Top-K, and RowMap `eval_expr`/`BETWEEN`.
/// - **P0-2**: Trace-prefiltered zero-`Span::decode_bin` columnar `LightTrajSpan` `TRAJECTORY` queries
///   (single-node & 4-shard distributed parity).
/// - **P0-3**: Ordered FST + `ORDER BY start_time DESC/ASC LIMIT K` early-stop streaming across
///   multi-segment `.tseg` + `.tidx` storage (`SEARCH_TEXT` and `positionCaseInsensitive` `OR` chains).
/// - **P0-4**: Vectorized `.tseg` aggregations with real dashed-UUID `raw_id_active == true`:
///   `GROUP BY trace_id` + `any(...)` + `max(coalesce(end_time, start_time))`, `toStartOfHour(start_time)`,
///   `avgIf`, `stddevPop`, `STDDEV`, `quantilesExact`, `uniqCombined`, and Dremel MapReduce parity.
/// - **P0-5**: Zero-shuffle trace-co-located shard-local JOINs (`spans c INNER JOIN spans p` and
///   `scores sc INNER JOIN spans s`), multi-key Hash Join, projection & semi-join pushdown.
/// - **P0-6**: Zero-`RowMap` `.ctseg` columnar filter/projection/limit pushdown (`read_rows_filtered_with_final`)
///   and filtered columnar aggregation (`aggregate_columnar_fast_filtered`) on custom tables.
#[test]
fn test_05_p0_1_through_p0_6_distributed_and_columnar_regressions() {
    use trajectdb::model::ids::ATTR_RAW_TRACE_ID;

    let gt_dir = temp_dir("p0_1_to_6_gt");
    let gt_db = open_db(&gt_dir);

    let mut shard_dirs = Vec::new();
    let mut shard_dbs = Vec::new();
    let mut shard_servers = Vec::new();
    let mut ring = ConsistentHashRing::new(DEFAULT_VNODES_PER_SHARD);
    for i in 0..4u32 {
        let sdir = temp_dir(&format!("p0_1_to_6_shard_{i}"));
        let sdb = open_db(&sdir);
        let srv = spawn_server(sdb.clone(), "127.0.0.1:0", 4).expect("spawn shard server");
        ring.add_shard(i, vec![format!("http://{}", srv.addr)]);
        shard_dirs.push(sdir);
        shard_dbs.push(sdb);
        shard_servers.push(srv);
    }

    let coord = spawn_coordinator(ring, "127.0.0.1:0").expect("spawn coordinator");
    let coord_addr = coord.addr.clone();

    // Create custom tables on gt + all 4 shards via DDL broadcast!
    for ddl in [
        "CREATE TABLE IF NOT EXISTS trajectory_items (\
            project_id String, \
            trace_id String, \
            item_hash String, \
            item_type LowCardinality(String), \
            token_estimate UInt32, \
            payload String, \
            created_at DateTime64(6) \
        ) ENGINE = ReplacingMergeTree(created_at) ORDER BY (project_id, item_hash)",
        "CREATE TABLE IF NOT EXISTS usage_apicalllog (\
            project_id String, \
            endpoint String, \
            status_code UInt16, \
            latency_ms Float64, \
            created_at DateTime64(6) \
        ) ENGINE = MergeTree() ORDER BY (project_id, created_at)",
    ] {
        gt_db.query(ddl).expect("gt ddl");
        let _ = coord_query_json(&coord_addr, ddl);
    }

    let proj_a = "proj_p0_alpha";
    let proj_b = "proj_p0_beta";
    let models = ["gpt-4o", "claude-3-5-sonnet", "gemini-2.5-pro"];

    // 4 days: 2026-11-01, 2026-11-02, 2026-11-03, 2026-11-04 (UTC unix nanos).
    // 2026-11-01 00:00:00 UTC = 1793491200 seconds.
    let day0_ns: u64 = 1_793_491_200_u64 * 1_000_000_000_u64;
    let day_ns: u64 = 86_400_u64 * 1_000_000_000_u64;
    let hour_ns: u64 = 3_600_u64 * 1_000_000_000_u64;

    // Ingest 4 distinct daily batches (30 traces/day = 120 traces, 480 spans), flushing AFTER EACH DAY
    // so every shard + gt_db has 4 separate `.tseg` + `.tidx` + `.ctseg` segments!
    for day in 0..4usize {
        let mut day_spans: Vec<Span> = Vec::new();
        let mut day_score_bodies: Vec<String> = Vec::new();
        let mut ti_lines: Vec<String> = Vec::new();
        let mut api_lines: Vec<String> = Vec::new();

        for local_t in 0..30usize {
            let t_idx = day * 30 + local_t;
            let project_id = if t_idx % 3 == 0 { proj_b } else { proj_a };
            // Real 36-char dashed UUID `trace_id` with `ATTR_RAW_TRACE_ID` populated (`raw_id_active == true`)!
            let dashed_uuid = format!(
                "550e8400-e29b-41d4-a716-{:012x}",
                0x2000_0000_u64 + t_idx as u64
            );
            let (tid, raw_tid_opt) = TraceId::parse_lossless(&dashed_uuid);
            assert!(
                raw_tid_opt.is_some(),
                "dashed UUID must activate lossless raw trace_id path"
            );

            let root_sid = SpanId::from_hex(&format!("{:016x}", (t_idx + 1) * 100 + 1)).unwrap();
            let llm1_sid = SpanId::from_hex(&format!("{:016x}", (t_idx + 1) * 100 + 2)).unwrap();
            let tool_sid = SpanId::from_hex(&format!("{:016x}", (t_idx + 1) * 100 + 3)).unwrap();
            let llm2_sid = SpanId::from_hex(&format!("{:016x}", (t_idx + 1) * 100 + 4)).unwrap();

            let model = models[(t_idx + t_idx / 3) % models.len()];
            let trace_start = day0_ns
                + (day as u64) * day_ns
                + ((local_t % 6) as u64) * hour_ns
                + (local_t as u64) * 15_000_000_000;
            let is_traj_match = local_t % 2 == 0; // Llm -> Tool -> Llm vs Llm -> Retriever -> Llm
            let has_sentinel = project_id == proj_a && local_t % 4 == 0;

            let steps = [
                (
                    root_sid,
                    None,
                    SpanKind::Agent,
                    "root_agent",
                    40.0 + (t_idx % 30) as f64,
                    0.001,
                    SpanStatus::Ok,
                    format!("agent prompt trace {t_idx}"),
                    format!("agent plan trace {t_idx}"),
                ),
                (
                    llm1_sid,
                    Some(root_sid),
                    SpanKind::Llm,
                    "planner_llm",
                    110.0 + ((t_idx * 17) % 190) as f64,
                    0.015 + (t_idx % 5) as f64 * 0.004,
                    SpanStatus::Ok,
                    if has_sentinel && local_t % 8 == 0 {
                        format!("input diagnosing Latency_Spike_Sentinel event {t_idx}")
                    } else {
                        format!("planner input {t_idx}")
                    },
                    format!("planner thought {t_idx}"),
                ),
                (
                    tool_sid,
                    Some(llm1_sid),
                    if is_traj_match {
                        SpanKind::Tool
                    } else {
                        SpanKind::Retriever
                    },
                    if is_traj_match {
                        "search_tool"
                    } else {
                        "kb_retriever"
                    },
                    25.0 + ((t_idx * 13) % 75) as f64,
                    0.002,
                    SpanStatus::Ok,
                    format!("tool query {t_idx}"),
                    if has_sentinel && local_t % 8 == 4 {
                        format!("tool returned LATENCY_SPIKE_SENTINEL payload {t_idx}")
                    } else {
                        format!("tool output {t_idx}")
                    },
                ),
                (
                    llm2_sid,
                    Some(tool_sid),
                    SpanKind::Llm,
                    "synth_llm",
                    95.0 + ((t_idx * 23) % 250) as f64,
                    0.022 + (t_idx % 7) as f64 * 0.003,
                    if local_t % 5 == 0 {
                        SpanStatus::Error
                    } else {
                        SpanStatus::Ok
                    },
                    format!("synth context {t_idx}"),
                    format!("final answer {t_idx}"),
                ),
            ];

            for (s_idx, (sid, parent, kind, name, dur_ms, cost, status, in_txt, out_txt)) in
                steps.into_iter().enumerate()
            {
                let start_ns = trace_start + (s_idx as u64) * 5_000_000;
                let end_ns = start_ns + (dur_ms * 1_000_000.0) as u64;
                let mut sp = Span {
                    trace_id: tid,
                    span_id: sid,
                    parent_span_id: parent,
                    user_id: format!("usr_{:02}", t_idx % 12),
                    session_id: format!("sess_{:02}", t_idx % 20),
                    conversation_id: format!("sess_{:02}", t_idx % 20),
                    name: name.into(),
                    kind,
                    start_ns,
                    end_ns,
                    provider: "openai".into(),
                    model: model.into(),
                    status,
                    input_tokens: 120 + (t_idx % 40) as u64,
                    output_tokens: 60 + (s_idx as u64) * 20,
                    cost_usd: cost,
                    step_index: s_idx as u32,
                    input_messages: vec![ChatMessage {
                        role: "user".into(),
                        content: in_txt,
                        name: None,
                        tool_call_id: None,
                        parts: None,
                        tool_calls: Vec::new(),
                    }],
                    output_text: out_txt,
                    ..Span::default()
                };
                sp.attributes
                    .insert("project_id".into(), JsonValue::String(project_id.into()));
                sp.attributes.insert(
                    "service_name".into(),
                    JsonValue::String(
                        if t_idx % 4 == 0 {
                            "batch-worker"
                        } else {
                            "agent-runtime"
                        }
                        .into(),
                    ),
                );
                if let Some(raw_tid) = &raw_tid_opt {
                    sp.attributes.insert(
                        ATTR_RAW_TRACE_ID.into(),
                        JsonValue::String(raw_tid.clone()),
                    );
                }
                day_spans.push(sp);
            }

            // 1 score per trace co-located on the exact same dashed UUID `trace_id`!
            let score_val = if t_idx % 3 == 0 { 0.25 } else { 0.90 };
            let sc_body = format!(
                r#"{{"score_id":"sc_{t_idx:04}","trace_id":"{dashed_uuid}","span_id":"{}","name":"quality","value_num":{score_val}}}"#,
                llm2_sid.to_hex()
            );
            day_score_bodies.push(sc_body);

            // Custom table rows for P0-6 (`.ctseg` DateTime64 string zone-maps + multi-segment flush).
            let ts_str = format!("2026-11-{:02} {:02}:15:00.000000", day + 1, local_t % 24);
            let item_type = if local_t % 2 == 0 {
                "tool_def"
            } else {
                "message"
            };
            let tok_est = 40 + (local_t as u32) * 10;
            ti_lines.push(format!(
                r#"{{"project_id":"{project_id}","trace_id":"{dashed_uuid}","item_hash":"h_{day:02}_{local_t:03}","item_type":"{item_type}","token_estimate":{tok_est},"payload":"large_blob_{t_idx}_padding_0123456789","created_at":"{ts_str}"}}"#
            ));
            let status_code = match (local_t + local_t / 3) % 3 {
                0 => 200,
                1 => 201,
                _ => 500,
            };
            let ep = format!("/v1/op_{}", local_t % 5);
            let lat = 15.0 + (t_idx as f64) * 1.5;
            api_lines.push(format!(
                r#"{{"project_id":"{project_id}","endpoint":"{ep}","status_code":{status_code},"latency_ms":{lat:.2},"created_at":"{ts_str}"}}"#
            ));
        }

        // Ingest day batch into gt_db + 4-shard Coordinator
        gt_db.ingest_spans(day_spans.clone()).expect("gt ingest day spans");
        coord
            .ingest_spans(day_spans)
            .expect("coord ingest day spans");
        for sc_body in day_score_bodies {
            let sc = EvalScore::from_json(&json::parse(&sc_body).unwrap()).expect("parse score");
            gt_db
                .ingest_scores_as_role(vec![sc], None)
                .expect("gt ingest score");
            let (st, resp) = http_req(&coord_addr, "POST", "/api/v1/scores", &sc_body);
            assert!((200..300).contains(&st), "coord score insert failed: {st} {resp}");
        }

        let ti_payload = ti_lines.join("\n");
        let api_payload = api_lines.join("\n");
        let (st1, b1) = http_req(
            &coord_addr,
            "POST",
            "/?query=INSERT%20INTO%20trajectory_items%20FORMAT%20JSONEachRow",
            &ti_payload,
        );
        assert!((200..300).contains(&st1), "ti insert failed: {st1} {b1}");
        let (st2, b2) = http_req(
            &coord_addr,
            "POST",
            "/?query=INSERT%20INTO%20usage_apicalllog%20FORMAT%20JSONEachRow",
            &api_payload,
        );
        assert!((200..300).contains(&st2), "api insert failed: {st2} {b2}");

        // Mirror custom-table inserts directly into gt_db
        for (tbl, lines) in [("trajectory_items", &ti_lines), ("usage_apicalllog", &api_lines)] {
            let mut rows_in = Vec::with_capacity(lines.len());
            for l in lines {
                if let JsonValue::Object(m) = json::parse(l).expect("parse custom row json") {
                    rows_in.push(m);
                }
            }
            gt_db
                .custom_tables()
                .insert_rows(tbl, rows_in)
                .expect("gt custom insert");
        }

        // Flush EVERY DB after each day to create 4 distinct daily `.tseg`/`.tidx`/`.ctseg` segments!
        gt_db.flush().expect("gt flush day");
        for sdb in &shard_dbs {
            sdb.flush().expect("shard flush day");
        }
    }
    // Compact `trajectory_items` (ReplacingMergeTree) on gt_db + all 4 shards so clean zero-LWW `.ctseg` fast path engages!
    gt_db
        .query("OPTIMIZE TABLE trajectory_items FINAL")
        .expect("gt optimize ti");
    let _ = coord_query_json(&coord_addr, "OPTIMIZE TABLE trajectory_items FINAL");

    // Helper: assert distributed 4-shard Coordinator rows match single-node ground-truth rows!
    let assert_parity = |label: &str, sql: &str, rel_tol: f64| {
        let gt_res = gt_db.query(sql).unwrap_or_else(|e| panic!("[{label}] gt failed: {e}"));
        let d_json = coord_query_json(&coord_addr, sql);
        let d_rows = coord_rows(&d_json);
        let g_rows = &gt_res.rows;
        assert_eq!(
            d_rows.len(),
            g_rows.len(),
            "[{label}] row count mismatch: dist={} gt={}\ndist={d_rows:?}\ngt={g_rows:?}",
            d_rows.len(),
            g_rows.len()
        );
        for (ri, (dr, gr)) in d_rows.iter().zip(g_rows.iter()).enumerate() {
            assert_eq!(
                dr.len(),
                gr.len(),
                "[{label}] row {ri} col count mismatch: {dr:?} vs {gr:?}"
            );
            for (ci, (dc, gc)) in dr.iter().zip(gr.iter()).enumerate() {
                match (dc, gc) {
                    (JsonValue::Array(da), JsonValue::Array(ga)) => {
                        assert_eq!(da.len(), ga.len(), "[{label}] row {ri} col {ci} array len");
                        for (x, y) in da.iter().zip(ga.iter()) {
                            let xf = x.as_f64().unwrap();
                            let yf = y.as_f64().unwrap();
                            assert!(
                                approx_eq(xf, yf, rel_tol, 1e-3),
                                "[{label}] row {ri} col {ci} array elem mismatch: {xf} vs {yf}"
                            );
                        }
                    }
                    _ => match (dc.as_f64(), gc.as_f64()) {
                        (Some(a), Some(b)) => assert!(
                            approx_eq(a, b, rel_tol, 1e-4),
                            "[{label}] row {ri} col {ci} float mismatch: {a} vs {b} (row dist={dr:?} gt={gr:?})"
                        ),
                        _ => assert_eq!(
                            dc, gc,
                            "[{label}] row {ri} col {ci} cell mismatch (dist={dr:?} gt={gr:?})"
                        ),
                    },
                }
            }
        }
        gt_res
    };

    // ── P0-1: ISO-8601 & ClickHouse DateTime64 coercion + zonemap segment pruning ──
    let p01_range = format!(
        "SELECT count() FROM spans WHERE project_id = '{proj_a}' \
         AND start_time >= '2026-11-02 00:00:00.000000' AND start_time < '2026-11-04T00:00:00Z'"
    );
    let r_p01 = assert_parity("P0-1_iso_range", &p01_range, 1e-9);
    // Days 1 and 2 have 20 proj_a traces each = 40 traces * 4 spans = 160 spans!
    assert_eq!(r_p01.rows[0][0], JsonValue::Int(160), "exact 2-day span count");
    assert!(
        r_p01.segments_pruned >= 2,
        "expected >= 2 daily segments pruned via ISO timestamp zonemap, got {}",
        r_p01.segments_pruned
    );

    let p01_between = format!(
        "SELECT count() FROM spans WHERE project_id = '{proj_a}' \
         AND start_time BETWEEN '2026-11-02 00:00:00' AND '2026-11-03 23:59:59'"
    );
    let r_p01_b = assert_parity("P0-1_between", &p01_between, 1e-9);
    assert_eq!(r_p01_b.rows[0][0], JsonValue::Int(160));

    let p01_topk = format!(
        "SELECT id, trace_id, start_time FROM spans WHERE project_id = '{proj_a}' \
         AND start_time >= '2026-11-03 00:00:00' ORDER BY start_time DESC, id ASC LIMIT 10"
    );
    let r_p01_topk = assert_parity("P0-1_topk", &p01_topk, 1e-9);
    assert_eq!(r_p01_topk.rows.len(), 10);

    // ── P0-2: Streaming trace-prefiltered columnar TRAJECTORY ──
    let p02_gb = format!(
        "SELECT trace_id, count() AS spans, sum(cost) AS total_cost FROM spans \
         WHERE project_id = '{proj_a}' AND TRAJECTORY 'llm -> tool -> llm' \
         AND start_time >= '2026-11-02 00:00:00' \
         GROUP BY trace_id ORDER BY total_cost DESC, trace_id ASC LIMIT 10"
    );
    let r_p02 = assert_parity("P0-2_trajectory_gb", &p02_gb, 1e-6);
    assert_eq!(r_p02.rows.len(), 10);
    assert!(
        r_p02.rows[0][0].as_str().unwrap().contains('-'),
        "TRAJECTORY GROUP BY trace_id must preserve lossless dashed UUID"
    );

    let p02_scan = format!(
        "SELECT trace_id, name, start_time FROM spans \
         WHERE project_id = '{proj_a}' AND TRAJECTORY 'agent -> llm -> tool' \
         ORDER BY start_time DESC, name ASC LIMIT 12"
    );
    let r_p02_scan = assert_parity("P0-2_trajectory_scan", &p02_scan, 1e-9);
    assert_eq!(r_p02_scan.rows.len(), 12);

    // ── P0-3: Ordered FST streaming (`ORDER BY start_time DESC/ASC LIMIT K`) ──
    let p03_desc = format!(
        "SELECT id, trace_id, name, start_time FROM spans \
         WHERE project_id = '{proj_a}' AND SEARCH_TEXT('latency_spike_sentinel') \
         ORDER BY start_time DESC LIMIT 5"
    );
    let r_p03_desc = assert_parity("P0-3_fst_desc_limit", &p03_desc, 1e-9);
    assert_eq!(r_p03_desc.rows.len(), 5);
    for w in r_p03_desc.rows.windows(2) {
        assert!(
            w[0][3].as_i64().unwrap() >= w[1][3].as_i64().unwrap(),
            "P0-3 DESC order violated"
        );
    }

    let p03_asc_pci = format!(
        "SELECT id, trace_id, name, start_time FROM spans \
         WHERE project_id = '{proj_a}' \
         AND (positionCaseInsensitive(output, 'latency_spike_sentinel') > 0 \
              OR positionCaseInsensitive(input, 'latency_spike_sentinel') > 0) \
         ORDER BY start_time ASC LIMIT 5"
    );
    let r_p03_asc = assert_parity("P0-3_pci_or_asc_limit", &p03_asc_pci, 1e-9);
    assert_eq!(r_p03_asc.rows.len(), 5);
    for w in r_p03_asc.rows.windows(2) {
        assert!(
            w[0][3].as_i64().unwrap() <= w[1][3].as_i64().unwrap(),
            "P0-3 ASC order violated"
        );
    }

    // ── P0-4: Vectorized `.tseg` aggregations with dashed UUIDs (`raw_id_active == true`) ──
    let p04_trace_rollup = format!(
        "SELECT trace_id, count() AS spans, sum(cost) AS total_cost, \
         sum(prompt_tokens) AS in_tok, sum(completion_tokens) AS out_tok, \
         min(start_time) AS t0, max(coalesce(end_time, start_time)) AS t1, \
         any(project_id) AS pid \
         FROM spans WHERE project_id = '{proj_a}' AND start_time >= '2026-11-01 00:00:00' \
         GROUP BY trace_id ORDER BY t0 DESC, trace_id ASC LIMIT 15"
    );
    let r_p04_tr = assert_parity("P0-4_groupby_trace_id_any_coalesce", &p04_trace_rollup, 1e-6);
    assert_eq!(r_p04_tr.rows.len(), 15);
    for row in &r_p04_tr.rows {
        assert_eq!(row[0].as_str().unwrap().len(), 36, "dashed UUID preserved");
        assert_eq!(row[1], JsonValue::Int(4), "4 spans per trace");
        assert!(
            row[6].as_i64().unwrap() >= row[5].as_i64().unwrap(),
            "max(coalesce(end_time, start_time)) >= min(start_time)"
        );
        assert_eq!(row[7], JsonValue::String(proj_a.into()));
    }

    let p04_hourly = format!(
        "SELECT toStartOfHour(start_time) AS hr, count() AS n, \
         avg(latency_ms) AS avg_lat, avgIf(latency_ms, status = 'OK') AS ok_lat, \
         stddevPop(latency_ms) AS sd_pop, STDDEV(latency_ms) AS sd_samp, \
         uniqCombined(trace_id) AS traces, quantilesExact(0.5, 0.95)(latency_ms) AS qs \
         FROM spans WHERE project_id = '{proj_a}' AND start_time >= '2026-11-01 00:00:00' \
         GROUP BY hr ORDER BY hr ASC"
    );
    let gt_hr = gt_db.query(&p04_hourly).expect("P0-4 hourly gt");
    let dist_hr = coord_rows(&coord_query_json(&coord_addr, &p04_hourly));
    assert_eq!(dist_hr.len(), gt_hr.rows.len(), "P0-4 hourly bucket count");
    assert!(
        gt_hr.rows.len() >= 12,
        "expected >= 12 hourly buckets, got {}",
        gt_hr.rows.len()
    );
    for (ri, (dr, gr)) in dist_hr.iter().zip(gt_hr.rows.iter()).enumerate() {
        assert_eq!(dr[0], gr[0], "P0-4 hr row {ri}");
        assert_eq!(dr[1], gr[1], "P0-4 count row {ri}");
        for ci in 2..=5 {
            assert!(
                approx_eq(dr[ci].as_f64().unwrap(), gr[ci].as_f64().unwrap(), 1e-4, 1e-4),
                "P0-4 hourly col {ci} mismatch row {ri}: {:?} vs {:?}",
                dr[ci],
                gr[ci]
            );
        }
        assert!(
            approx_eq(dr[6].as_f64().unwrap(), gr[6].as_f64().unwrap(), 0.05, 1.0),
            "P0-4 uniqCombined mismatch row {ri}: {:?} vs {:?}",
            dr[6],
            gr[6]
        );
        let da = dr[7].as_array().expect("dist quantiles array");
        let ga = gr[7].as_array().expect("gt quantiles array");
        assert_eq!(da.len(), 2);
        assert_eq!(ga.len(), 2);
        assert!(da[0].as_f64().unwrap() <= da[1].as_f64().unwrap() + 1e-6);
    }

    // Global `quantilesExact(0.5, 0.95)(latency_ms)` across all 320 proj_a spans: tight DDSketch accuracy!
    let p04_global_q = format!(
        "SELECT quantilesExact(0.5, 0.95)(latency_ms) AS qs FROM spans WHERE project_id = '{proj_a}'"
    );
    let _ = assert_parity("P0-4_global_quantiles_exact", &p04_global_q, 0.05);

    // ── P0-5: Zero-shuffle trace-co-located shard-local JOINs + Multi-Key Hash Join ──
    let p05_agent_edges = format!(
        "SELECT p.name AS parent_name, c.name AS child_name, c.observation_type, \
         count() AS transitions, avg(c.latency_ms) AS avg_lat \
         FROM spans c INNER JOIN spans p \
         ON c.trace_id = p.trace_id AND c.parent_span_id = p.id \
         WHERE c.project_id = '{proj_a}' AND c.service_name = 'agent-runtime' \
         AND c.start_time >= '2026-11-02 00:00:00' \
         GROUP BY p.name, c.name, c.observation_type \
         ORDER BY transitions DESC, parent_name ASC, child_name ASC LIMIT 20"
    );
    let r_p05_edges = assert_parity("P0-5_agent_edges_self_join", &p05_agent_edges, 1e-6);
    assert!(
        r_p05_edges.rows.len() >= 4,
        "expected >= 4 parent->child edge types, got {}",
        r_p05_edges.rows.len()
    );

    let p05_scores_join = format!(
        "SELECT s.model, count() AS evals, avg(sc.value_num) AS avg_score, \
         PASS_AT_K(sc.value_num >= 0.5, 1) AS pass_at_1 \
         FROM scores sc INNER JOIN spans s ON sc.trace_id = s.trace_id \
         WHERE s.project_id = '{proj_a}' AND sc.name = 'quality' \
         GROUP BY s.model ORDER BY s.model ASC"
    );
    let r_p05_scores = assert_parity("P0-5_scores_spans_join", &p05_scores_join, 1e-6);
    assert_eq!(r_p05_scores.rows.len(), 3, "3 models in scores JOIN spans");

    // ── P0-6: `.ctseg` columnar filter/projection/limit pushdown & filtered fast agg ──
    let p06_ti_filtered = format!(
        "SELECT item_hash, item_type, token_estimate FROM trajectory_items \
         WHERE project_id = '{proj_a}' AND created_at >= '2026-11-02 00:00:00' \
         AND token_estimate >= 100 ORDER BY item_hash ASC LIMIT 10"
    );
    let r_p06_ti = assert_parity("P0-6_ctseg_filtered_proj", &p06_ti_filtered, 1e-9);
    assert_eq!(r_p06_ti.rows.len(), 10);

    let p06_api_ungrouped = format!(
        "SELECT count() AS n, sum(latency_ms) AS tot_lat, avg(latency_ms) AS avg_lat, \
         min(latency_ms) AS mn, max(latency_ms) AS mx \
         FROM usage_apicalllog \
         WHERE project_id = '{proj_a}' AND created_at >= '2026-11-02 00:00:00' \
         AND status_code IN (200, 201)"
    );
    let r_p06_api_u = assert_parity("P0-6_ctseg_fast_agg_ungrouped", &p06_api_ungrouped, 1e-6);
    assert!(r_p06_api_u.rows[0][0].as_i64().unwrap() > 0);

    let p06_api_grouped = format!(
        "SELECT status_code, count() AS n, avg(latency_ms) AS avg_lat, uniq(endpoint) AS eps \
         FROM usage_apicalllog \
         WHERE project_id = '{proj_a}' AND created_at >= '2026-11-02 00:00:00' \
         GROUP BY status_code ORDER BY status_code ASC"
    );
    let r_p06_api_g = assert_parity("P0-6_ctseg_fast_agg_grouped", &p06_api_grouped, 0.05);
    assert_eq!(r_p06_api_g.rows.len(), 3);

    // Unordered LIMIT pushdown on `trajectory_items` (verifies exact row satisfaction & limit cap)
    let p06_ti_lim = format!(
        "SELECT item_hash, token_estimate FROM trajectory_items \
         WHERE project_id = '{proj_a}' AND item_type = 'tool_def' AND token_estimate >= 50 LIMIT 5"
    );
    let d_lim_rows = coord_rows(&coord_query_json(&coord_addr, &p06_ti_lim));
    assert_eq!(d_lim_rows.len(), 5, "P0-6 unordered LIMIT pushdown must return 5 rows");
    for row in &d_lim_rows {
        assert!(row[1].as_i64().unwrap() >= 50);
    }

    // Clean shutdown & cleanup
    coord.stop();
    for srv in shard_servers {
        srv.stop();
    }
    let _ = fs::remove_dir_all(&gt_dir);
    for d in shard_dirs {
        let _ = fs::remove_dir_all(&d);
    }
}

/// Comprehensive regression test for Gaps A, B, and C (`#358`/`#359`):
/// - **Gap A**: Low-selectivity `LIMIT` scans (`parent_span_id IS NULL`, dotted `attributes.<k>`
///   filters `=`, `IN`, `IS NOT NULL`, numeric range) + `[131]` `id IN (<36-char-uuids>)` without
///   `LIMIT` — all SIMD-prefiltered before `Span::decode_bin`.
/// - **Gap B**: `[86]` `fagi_native_agent_edges` exact SQL with `c.parent_span_id IS NOT NULL AND
///   c.parent_span_id != ''` on 4-shard zero-shuffle co-located self-JOIN.
/// - **Gap C**:
///   - `[18]`/`[110]` late-hydrated `any(input)` / `anyLast(input)` / `any(output)` inside vectorized `GROUP BY`
///   - `[89]`/`[117]` multi-dotted `attributes.fi.skill.id` / `attributes.call.v2v_latency_ms` `GROUP BY` & `WHERE`
///   - `[90]` FST-enabled vectorized `GROUP BY project_id` with `SEARCH_TEXT('tok_9042')`
///   - `[26]` `positionCaseInsensitive(output, 'tok_9042') > 0 OR positionCaseInsensitive(input, 'tok_9042') > 0`
///     with digits/underscores + `< LIMIT 50` matches + `ORDER BY start_time DESC LIMIT 50`.
#[test]
fn test_06_gaps_a_b_c_simd_prefilter_agent_edges_and_late_payload() {
    use trajectdb::model::ids::{ATTR_RAW_PARENT_SPAN_ID, ATTR_RAW_SPAN_ID, ATTR_RAW_TRACE_ID};

    let gt_dir = temp_dir("gaps_abc_gt");
    let gt_db = open_db(&gt_dir);

    let mut shard_dirs = Vec::new();
    let mut shard_dbs = Vec::new();
    let mut shard_servers = Vec::new();
    let mut ring = ConsistentHashRing::new(DEFAULT_VNODES_PER_SHARD);
    for i in 0..4u32 {
        let sdir = temp_dir(&format!("gaps_abc_shard_{i}"));
        let sdb = open_db(&sdir);
        let srv = spawn_server(sdb.clone(), "127.0.0.1:0", 4).expect("spawn shard server");
        ring.add_shard(i, vec![format!("http://{}", srv.addr)]);
        shard_dirs.push(sdir);
        shard_dbs.push(sdb);
        shard_servers.push(srv);
    }

    let coord = spawn_coordinator(ring, "127.0.0.1:0").expect("spawn coordinator");
    let coord_addr = coord.addr.clone();

    let proj_a = "5a000030-0000-4000-8000-000000000001";
    let proj_b = "5a000030-0000-4000-8000-000000000002";
    let skills = ["skill_search", "skill_code", "skill_math"];
    let day0_ns: u64 = 1_793_491_200_u64 * 1_000_000_000_u64; // 2026-11-01 00:00:00 UTC
    let day_ns: u64 = 86_400_u64 * 1_000_000_000_u64;

    let mut sample_uuid_span_ids: Vec<String> = Vec::new();

    for day in 0..4usize {
        let mut day_spans: Vec<Span> = Vec::new();
        for local_t in 0..20usize {
            let t_idx = day * 20 + local_t;
            let project_id = if t_idx % 3 == 0 { proj_b } else { proj_a };
            let dashed_tid = format!(
                "660e8400-e29b-41d4-a716-{:012x}",
                0x3000_0000_u64 + t_idx as u64
            );
            let (tid, raw_tid_opt) = TraceId::parse_lossless(&dashed_tid);

            // Real 36-char dashed UUID `span_id`s (activating `ATTR_RAW_SPAN_ID` & `ATTR_RAW_PARENT_SPAN_ID`!)
            let root_uuid = format!("770e8400-e29b-41d4-a716-{:012x}", t_idx * 10 + 1);
            let child_uuid = format!("770e8400-e29b-41d4-a716-{:012x}", t_idx * 10 + 2);
            let leaf_uuid = format!("770e8400-e29b-41d4-a716-{:012x}", t_idx * 10 + 3);
            let (root_sid, raw_root_sid) = SpanId::parse_lossless(&root_uuid);
            let (child_sid, raw_child_sid) = SpanId::parse_lossless(&child_uuid);
            let (leaf_sid, raw_leaf_sid) = SpanId::parse_lossless(&leaf_uuid);

            if project_id == proj_a && sample_uuid_span_ids.len() < 3 {
                sample_uuid_span_ids.push(child_uuid.clone());
            }

            let trace_start =
                day0_ns + (day as u64) * day_ns + (local_t as u64) * 600_000_000_000;
            let has_tok = local_t % 4 == 0; // < LIMIT 50 total hits across entire dataset!
            let sess_id = format!("sess_{:02}", t_idx % 8);
            let skill = skills[(t_idx + t_idx / 3) % skills.len()];
            let v2v_ms = 25.0 + ((t_idx % 6) as f64) * 20.0;

            for (step, (sid, raw_sid, parent, raw_parent, kind, name, in_txt, out_txt)) in [
                (
                    root_sid,
                    raw_root_sid,
                    None,
                    None,
                    SpanKind::Agent,
                    "root_orchestrator",
                    format!("root input sess {sess_id} trace {t_idx}"),
                    format!("root output trace {t_idx}"),
                ),
                (
                    child_sid,
                    raw_child_sid,
                    Some(root_sid),
                    raw_root_sid_clone(&root_uuid),
                    SpanKind::Llm,
                    "reasoning_llm",
                    if has_tok && t_idx % 8 == 0 {
                        format!("prompt referencing TOK_9042 diagnostic marker {t_idx}")
                    } else {
                        format!("reasoning input trace {t_idx}")
                    },
                    format!("reasoning output trace {t_idx}"),
                ),
                (
                    leaf_sid,
                    raw_leaf_sid,
                    Some(child_sid),
                    raw_root_sid_clone(&child_uuid),
                    SpanKind::Tool,
                    "skill_executor",
                    format!("tool call trace {t_idx}"),
                    if has_tok && t_idx % 8 == 4 {
                        format!("tool returned tok_9042 payload for trace {t_idx}")
                    } else {
                        format!("tool output trace {t_idx}")
                    },
                ),
            ]
            .into_iter()
            .enumerate()
            {
                let start_ns = trace_start + (step as u64) * 10_000_000;
                let end_ns = start_ns + ((40 + step * 30 + (t_idx % 20)) as u64) * 1_000_000;
                let mut sp = Span {
                    trace_id: tid,
                    span_id: sid,
                    parent_span_id: parent,
                    user_id: format!("u_{:02}", t_idx % 5),
                    session_id: sess_id.clone(),
                    conversation_id: sess_id.clone(),
                    name: name.into(),
                    kind,
                    start_ns,
                    end_ns,
                    provider: "openai".into(),
                    model: "gpt-4o".into(),
                    status: SpanStatus::Ok,
                    input_tokens: 100,
                    output_tokens: 50,
                    cost_usd: 0.01 + (step as f64) * 0.005,
                    step_index: step as u32,
                    input_messages: vec![ChatMessage {
                        role: "user".into(),
                        content: in_txt,
                        name: None,
                        tool_call_id: None,
                        parts: None,
                        tool_calls: Vec::new(),
                    }],
                    output_text: out_txt,
                    ..Span::default()
                };
                sp.attributes
                    .insert("project_id".into(), JsonValue::String(project_id.into()));
                if step == 2 {
                    sp.attributes
                        .insert("fi.skill.id".into(), JsonValue::String(skill.into()));
                    sp.attributes
                        .insert("call.v2v_latency_ms".into(), JsonValue::Float(v2v_ms));
                }
                if let Some(ref rt) = raw_tid_opt {
                    sp.attributes
                        .insert(ATTR_RAW_TRACE_ID.into(), JsonValue::String(rt.clone()));
                }
                if let Some(rs) = raw_sid {
                    sp.attributes
                        .insert(ATTR_RAW_SPAN_ID.into(), JsonValue::String(rs));
                }
                if let Some(rp) = raw_parent {
                    sp.attributes
                        .insert(ATTR_RAW_PARENT_SPAN_ID.into(), JsonValue::String(rp));
                }
                day_spans.push(sp);
            }
        }
        gt_db
            .ingest_spans(day_spans.clone())
            .expect("gt ingest day");
        coord
            .ingest_spans(day_spans)
            .expect("coord ingest day");
        gt_db.flush().expect("gt flush");
        for sdb in &shard_dbs {
            sdb.flush().expect("shard flush");
        }
    }

    fn raw_root_sid_clone(u: &str) -> Option<String> {
        SpanId::parse_lossless(u).1
    }

    let assert_exact = |label: &str, sql: &str| {
        let gt_res = gt_db
            .query(sql)
            .unwrap_or_else(|e| panic!("[{label}] gt failed: {e}"));
        let d_rows = coord_rows(&coord_query_json(&coord_addr, sql));
        assert_eq!(
            d_rows.len(),
            gt_res.rows.len(),
            "[{label}] row count mismatch: dist={} gt={}\ndist={d_rows:?}\ngt={:?}",
            d_rows.len(),
            gt_res.rows.len(),
            gt_res.rows
        );
        for (ri, (dr, gr)) in d_rows.iter().zip(gt_res.rows.iter()).enumerate() {
            for (ci, (dc, gc)) in dr.iter().zip(gr.iter()).enumerate() {
                match (dc.as_f64(), gc.as_f64()) {
                    (Some(a), Some(b)) => assert!(
                        approx_eq(a, b, 1e-4, 1e-4),
                        "[{label}] row {ri} col {ci} float mismatch: {a} vs {b}"
                    ),
                    _ => assert_eq!(
                        dc, gc,
                        "[{label}] row {ri} col {ci} mismatch (dist={dr:?} gt={gr:?})"
                    ),
                }
            }
        }
        gt_res
    };

    // ── Gap A1 (`[131]`): `id IN (<36-char-uuids>)` without LIMIT ──
    let in_clause = sample_uuid_span_ids
        .iter()
        .map(|s| format!("'{s}'"))
        .collect::<Vec<_>>()
        .join(", ");
    let q_131 = format!(
        "SELECT id, trace_id, name, input, output FROM spans \
         WHERE project_id = '{proj_a}' AND id IN ({in_clause}) ORDER BY id ASC"
    );
    let r_131 = assert_exact("GapA_131_uuid_id_in", &q_131);
    assert_eq!(r_131.rows.len(), 3);

    // ── Gap A2: Low-selectivity `parent_span_id IS NULL` + `< LIMIT 50` matches ──
    let q_roots = format!(
        "SELECT id, trace_id, name, start_time FROM spans \
         WHERE project_id = '{proj_a}' AND start_time >= '2026-11-02T00:00:00Z' \
         AND start_time < '2026-11-03T00:00:00Z' AND parent_span_id IS NULL \
         ORDER BY start_time DESC, id ASC LIMIT 50"
    );
    let r_roots = assert_exact("GapA_trace_list_roots", &q_roots);
    assert!(!r_roots.rows.is_empty() && r_roots.rows.len() < 50);

    // ── Gap A3: Dotted attributes (`=`, `IN`, `IS NOT NULL`, numeric range) ──
    let q_attr_eq = format!(
        "SELECT id, trace_id, attributes.fi.skill.id, start_time FROM spans \
         WHERE project_id = '{proj_a}' AND attributes.fi.skill.id = 'skill_search' \
         ORDER BY start_time DESC, id ASC LIMIT 10"
    );
    let r_aeq = assert_exact("GapA_attr_equals", &q_attr_eq);
    assert!(!r_aeq.rows.is_empty());

    let q_attr_in_num = format!(
        "SELECT id, attributes.fi.skill.id, attributes.call.v2v_latency_ms FROM spans \
         WHERE project_id = '{proj_a}' AND attributes.fi.skill.id IN ('skill_search', 'skill_code') \
         AND attributes.call.v2v_latency_ms >= 65.0 ORDER BY start_time DESC, id ASC LIMIT 10"
    );
    let r_ain = assert_exact("GapA_attr_in_and_num_range", &q_attr_in_num);
    assert!(!r_ain.rows.is_empty());

    // ── Gap B (`[86]`): Exact `fagi_native_agent_edges` SQL with `parent_span_id IS NOT NULL AND != ''` ──
    let q_86 = format!(
        "SELECT p.name AS parent_name, p.observation_type AS parent_type, \
         c.name AS child_name, c.observation_type AS child_type, \
         count() AS transitions, avg(c.latency_ms) AS avg_lat \
         FROM spans AS c INNER JOIN spans AS p \
         ON c.trace_id = p.trace_id AND c.parent_span_id = p.id \
         WHERE c.project_id = '{proj_a}' \
         AND c.start_time >= '2026-11-02T00:00:00Z' \
         AND c.start_time < '2026-11-04T00:00:00Z' \
         AND c.parent_span_id IS NOT NULL AND c.parent_span_id != '' \
         GROUP BY p.name, p.observation_type, c.name, c.observation_type \
         ORDER BY transitions DESC, parent_name ASC, child_name ASC LIMIT 30"
    );
    let r_86 = assert_exact("GapB_86_agent_edges_exact", &q_86);
    assert_eq!(r_86.rows.len(), 2, "root->llm and llm->tool edges");

    // ── Gap C1 (`[18]` & `[110]`): Late-hydrated `any(input)` / `anyLast(input)` / `any(output)` ──
    let q_18 = format!(
        "SELECT session_id, count() AS spans, sum(cost) AS total_cost, max(start_time) AS last_ts, \
         any(input) AS first_in, anyLast(output) AS last_out \
         FROM spans WHERE project_id = '{proj_a}' AND start_time >= '2026-11-01 00:00:00' \
         GROUP BY session_id ORDER BY last_ts DESC, session_id ASC LIMIT 5"
    );
    let r_18_gt = gt_db.query(&q_18).expect("GapC1_18 gt");
    let r_18_dist = coord_rows(&coord_query_json(&coord_addr, &q_18));
    assert_eq!(r_18_gt.rows.len(), 5);
    assert_eq!(r_18_dist.len(), 5);
    for (dr, gr) in r_18_dist.iter().zip(r_18_gt.rows.iter()) {
        assert_eq!(dr[0], gr[0]);
        assert_eq!(dr[1], gr[1]);
        assert!(approx_eq(dr[2].as_f64().unwrap(), gr[2].as_f64().unwrap(), 1e-4, 1e-4));
        assert_eq!(dr[3], gr[3]);
        assert!(!dr[4].as_str().unwrap().is_empty(), "hydrated any(input) non-empty");
        assert!(!dr[5].as_str().unwrap().is_empty(), "hydrated anyLast(output) non-empty");
    }

    let q_110 = format!(
        "SELECT trace_id, count() AS spans, min(start_time) AS t0, \
         any(input) AS first_in, anyLast(input) AS last_in, any(output) AS first_out \
         FROM spans WHERE project_id = '{proj_a}' AND session_id = 'sess_01' \
         GROUP BY trace_id ORDER BY t0 DESC, trace_id ASC LIMIT 10"
    );
    let r_110 = assert_exact("GapC1_110_session_detail_traces", &q_110);
    assert!(!r_110.rows.is_empty());
    for row in &r_110.rows {
        assert_eq!(row[0].as_str().unwrap().len(), 36);
        assert!(row[3].as_str().unwrap().contains("input"));
        assert!(row[4].as_str().unwrap().contains("trace"));
        assert!(row[5].as_str().unwrap().contains("output"));
    }

    // ── Gap C2 (`[89]` & `[117]`): Multi-dotted attribute `GROUP BY` + `IS NOT NULL` ──
    let q_89 = format!(
        "SELECT attributes.fi.skill.id AS skill_id, count() AS calls, \
         avg(attributes.call.v2v_latency_ms) AS avg_v2v \
         FROM spans WHERE project_id = '{proj_a}' AND start_time >= '2026-11-01 00:00:00' \
         AND attributes.fi.skill.id IS NOT NULL \
         GROUP BY attributes.fi.skill.id ORDER BY calls DESC, skill_id ASC LIMIT 20"
    );
    let r_89 = assert_exact("GapC2_89_trace_skills_library", &q_89);
    assert_eq!(r_89.rows.len(), 3);

    let q_117 = format!(
        "SELECT attributes.call.v2v_latency_ms AS v2v, count() AS n \
         FROM spans WHERE project_id = '{proj_a}' AND attributes.call.v2v_latency_ms IS NOT NULL \
         GROUP BY attributes.call.v2v_latency_ms ORDER BY v2v ASC LIMIT 20"
    );
    let r_117 = assert_exact("GapC2_117_property_catalog_values", &q_117);
    assert!(!r_117.rows.is_empty());

    // ── Gap C3 (`[90]`): FST-enabled vectorized `GROUP BY project_id` with `SEARCH_TEXT` ──
    let q_90 = "SELECT project_id, count() AS hits, uniq(trace_id) AS traces \
         FROM spans WHERE SEARCH_TEXT('tok_9042') AND start_time >= '2026-11-02 00:00:00' \
         GROUP BY project_id ORDER BY project_id ASC";
    let r_90 = assert_exact("GapC3_90_global_admin_cross_shard_search", q_90);
    assert_eq!(r_90.rows.len(), 2, "both proj_a and proj_b hit tok_9042");

    // ── Gap C4 (`[26]`): `positionCaseInsensitive` OR-chain with digits/underscore + `< LIMIT 50` ──
    let q_26 = format!(
        "SELECT id, trace_id, name, start_time FROM spans \
         WHERE project_id = '{proj_a}' \
         AND (positionCaseInsensitive(output, 'tok_9042') > 0 \
              OR positionCaseInsensitive(input, 'tok_9042') > 0) \
         AND start_time >= '2026-11-01 00:00:00' \
         ORDER BY start_time DESC, id ASC LIMIT 50"
    );
    let r_26 = assert_exact("GapC4_26_pci_or_digits_limit50", &q_26);
    assert!(!r_26.rows.is_empty() && r_26.rows.len() < 50);
    for w in r_26.rows.windows(2) {
        assert!(w[0][3].as_i64().unwrap() >= w[1][3].as_i64().unwrap());
    }

    coord.stop();
    for srv in shard_servers {
        srv.stop();
    }
    let _ = fs::remove_dir_all(&gt_dir);
    for d in shard_dirs {
        let _ = fs::remove_dir_all(&d);
    }
}
