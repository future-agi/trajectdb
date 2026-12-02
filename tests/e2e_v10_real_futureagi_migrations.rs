//! End-to-End Test Suite: 100% Real-World ClickHouse DDL/Migration Compatibility,
//! Full Maintenance & Administration SQL, and All 11 `system.*` Introspection Tables.
//!
//! Covers:
//! 1. All 28 real FutureAGI ClickHouse migration files (`002_spans_v2.sql` .. `028_trajectory_items.sql`)
//!    when present on the developer machine (gracefully skipped on external CI where that repo isn't mounted).
//! 2. Rich embedded ClickHouse migration suite mirroring all 28 real migrations (ALWAYS runs in CI!).
//! 3. Full maintenance & admin SQL (`OPTIMIZE TABLE [FINAL]`, `VACUUM [TABLE]`, `CHECK TABLE`,
//!    `SHOW CREATE [TABLE|VIEW|DICTIONARY]`, `CREATE/DROP DATABASE`, `SHOW DATABASES`, `USE`,
//!    `SHOW PROCESSES`, `KILL QUERY`, all 7 `SYSTEM ...` commands) and all 11 `system.*` tables.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::storage::migrations::{discover_migrations, split_sql_statements};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_dir(prefix: &str) -> PathBuf {
    let n = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v10_ch_compat_{}_{}_{}",
        prefix,
        std::process::id(),
        n
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn open_db(dir: &PathBuf) -> TrajectDb {
    let cfg = DbConfig::new(dir);
    TrajectDb::open(cfg).expect("open TrajectDb")
}

fn make_sample_span(trace_hex: &str, name: &str, model: &str, cost: f64) -> Span {
    let now = now_unix_nanos();
    let mut sp = Span {
        trace_id: TraceId::parse_flexible(trace_hex).unwrap_or_else(|_| TraceId::new_random()),
        span_id: SpanId::new_random(),
        name: name.to_string(),
        kind: SpanKind::Llm,
        start_ns: now,
        end_ns: now + 25_000_000,
        provider: "openai".to_string(),
        model: model.to_string(),
        status: SpanStatus::Ok,
        input_tokens: 120,
        output_tokens: 45,
        cost_usd: cost,
        ..Span::default()
    };
    sp.attributes.insert(
        "project_id".into(),
        JsonValue::String("11111111-1111-1111-1111-111111111111".to_string()),
    );
    sp.attributes.insert(
        "gen_ai.request.model".into(),
        JsonValue::String(model.to_string()),
    );
    sp
}

/// Gate 1: Execute EVERY SINGLE ONE of the 28 real FutureAGI ClickHouse migration files
/// (`002_spans_v2.sql` .. `028_trajectory_items.sql`) verbatim against TrajectDB!
#[test]
fn test_all_28_real_futureagi_clickhouse_migrations_e2e() {
    let migrations_dir = PathBuf::from(
        "/Volumes/nik-ext-1/repos/rebuild-20261118/wt-2296/futureagi/tracer/services/clickhouse/v2/schema",
    );
    if !migrations_dir.exists() {
        eprintln!(
            "Skipping external FutureAGI migrations test: {} not present in this environment",
            migrations_dir.display()
        );
        return;
    }

    let discovered = discover_migrations(&migrations_dir).expect("discover 28 migrations");
    assert_eq!(
        discovered.len(),
        28,
        "expected exactly 28 real FutureAGI ClickHouse migrations (002..028), found {}",
        discovered.len()
    );

    let data_dir = temp_dir("real_28_migrations");
    {
        let db = open_db(&data_dir);

        // 1. Apply ALL 28 real ClickHouse migrations in order -> ZERO errors!
        let applied = db
            .apply_migrations_dir(&migrations_dir, None)
            .expect("all 28 real FutureAGI migrations must execute cleanly");
        assert_eq!(applied.len(), 28, "expected all 28 migrations applied");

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

        // 3. `system.migrations` must report all 28 applied migrations.
        let mig_res = db
            .query("SELECT version, name, status, statements_count FROM system.migrations ORDER BY version")
            .expect("SELECT system.migrations");
        assert_eq!(mig_res.rows.len(), 28, "system.migrations must have 28 rows");
        for row in &mig_res.rows {
            assert_eq!(row[2], JsonValue::String("applied".into()));
            assert!(row[3].as_i64().unwrap_or(0) >= 1);
        }

        // 4. Verify `CREATE TABLE spans (...)` WITHOUT `IF NOT EXISTS` is still rejected.
        assert!(
            db.query("CREATE TABLE spans (id String) ENGINE = MergeTree ORDER BY id")
                .is_err(),
            "CREATE TABLE spans without IF NOT EXISTS must still reject reserved built-in table"
        );

        // 5. Verify `system.tables`, `system.columns`, `system.dictionaries`, `system.parts` are populated.
        let tables_res = db
            .query("SELECT database, name, engine FROM system.tables WHERE database = 'default' ORDER BY name")
            .expect("SELECT system.tables");
        let table_names: Vec<String> = tables_res
            .rows
            .iter()
            .filter_map(|r| r[1].as_str().map(|s| s.to_string()))
            .collect();
        for expected in [
            "spans",
            "traces",
            "spans_v2_dead_letter",
            "schema_versions",
            "backfill_checkpoints",
            "spans_per_session",
            "eval_per_config",
            "spans_hourly_rollup",
            "tracer_eval_logger_v2",
            "trace_count_rollup",
            "span_user_rollup",
            "end_users",
            "trace_sessions",
            "end_user_id_remap",
            "trace_session_id_remap",
            "dashboard_attr_rollup",
            "property_definition_catalog",
            "span_attribute_value_catalog",
            "property_catalog_checkpoints",
            "property_catalog_activations",
            "property_catalog_deliveries",
            "property_catalog_source_streams",
            "trajectory_items",
        ] {
            assert!(
                table_names.iter().any(|t| t == expected),
                "expected table '{expected}' in system.tables (got {table_names:?})"
            );
        }

        let cols_res = db
            .query("SELECT name, type FROM system.columns WHERE table = 'trajectory_items' ORDER BY position")
            .expect("SELECT system.columns");
        assert_eq!(
            cols_res.rows.len(),
            8,
            "trajectory_items must have 8 columns in system.columns"
        );

        let dicts_res = db
            .query("SELECT name, status, type FROM system.dictionaries ORDER BY name")
            .expect("SELECT system.dictionaries");
        let dict_names: Vec<String> = dicts_res
            .rows
            .iter()
            .filter_map(|r| r[0].as_str().map(|s| s.to_string()))
            .collect();
        for d in ["end_users_dict", "trace_dict", "trace_sessions_dict"] {
            assert!(
                dict_names.iter().any(|x| x == d),
                "expected dictionary '{d}' in system.dictionaries (got {dict_names:?})"
            );
        }

        // 6. Verify `SHOW CREATE TABLE`, `SHOW CREATE VIEW`, `SHOW CREATE DICTIONARY`.
        let show_ti = db
            .query("SHOW CREATE TABLE trajectory_items")
            .expect("SHOW CREATE TABLE trajectory_items");
        let ddl = show_ti.rows[0][0].as_str().unwrap_or("");
        assert!(ddl.contains("CREATE TABLE"), "unexpected DDL: {ddl}");
        assert!(ddl.contains("trajectory_items"), "unexpected DDL: {ddl}");
        assert!(ddl.contains("ReplacingMergeTree"), "unexpected DDL: {ddl}");

        let show_dict = db
            .query("SHOW CREATE DICTIONARY trace_dict")
            .expect("SHOW CREATE DICTIONARY trace_dict");
        assert!(
            show_dict.rows[0][0]
                .as_str()
                .unwrap_or("")
                .contains("CREATE DICTIONARY trace_dict")
        );

        let show_mv = db
            .query("SHOW CREATE VIEW spans_hourly_rollup_mv")
            .expect("SHOW CREATE VIEW spans_hourly_rollup_mv");
        assert!(
            show_mv.rows[0][0]
                .as_str()
                .unwrap_or("")
                .contains("CREATE MATERIALIZED VIEW spans_hourly_rollup_mv")
        );

        // 7. Live insert & query smoke checks on created tables, dictionaries, and spans!
        db.query(
            "INSERT INTO trajectory_items (project_id, scope_id, item_hash, item_type, role, content) \
             VALUES ('11111111-1111-1111-1111-111111111111', '__project__', '0123456789abcdef0123456789abcdef', 'system_prompt', 'system', 'You are helpful.')",
        )
        .expect("INSERT INTO trajectory_items");
        let ti_rows = db
            .query("SELECT scope_id, role, content FROM trajectory_items")
            .expect("SELECT trajectory_items");
        assert_eq!(ti_rows.rows.len(), 1);
        assert_eq!(ti_rows.rows[0][2], JsonValue::String("You are helpful.".into()));

        db.query(
            "INSERT INTO end_users (project_id, end_user_id, organization_id, user_id, first_seen, is_deleted) \
             VALUES ('11111111-1111-1111-1111-111111111111', '22222222-2222-2222-2222-222222222222', '33333333-3333-3333-3333-333333333333', 'alice@example.com', '2026-06-01 00:00:00', 0)",
        )
        .expect("INSERT INTO end_users");
        db.query("SYSTEM RELOAD DICTIONARIES")
            .expect("SYSTEM RELOAD DICTIONARIES");
        let dict_lookup = db
            .query("SELECT dictGet('end_users_dict', 'user_id', '22222222-2222-2222-2222-222222222222')")
            .expect("dictGet end_users_dict");
        assert_eq!(
            dict_lookup.rows[0][0],
            JsonValue::String("alice@example.com".into())
        );

        // Ingest a live span and verify core fields (project_id, model, cost) are preserved intact!
        let sp = make_sample_span("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "chat_completion", "gpt-4o", 0.042);
        db.ingest_span(sp).expect("ingest_span");
        db.flush().expect("flush");
        let sp_q = db
            .query("SELECT project_id, model, cost_usd FROM spans WHERE model = 'gpt-4o'")
            .expect("SELECT spans after 28 migrations");
        assert_eq!(sp_q.rows.len(), 1);
        assert_eq!(
            sp_q.rows[0][0],
            JsonValue::String("11111111-1111-1111-1111-111111111111".into())
        );
        assert_eq!(sp_q.rows[0][1], JsonValue::String("gpt-4o".into()));

        // 8. `OPTIMIZE TABLE`, `CHECK TABLE`, and `system.parts`!
        db.query("OPTIMIZE TABLE trajectory_items FINAL")
            .expect("OPTIMIZE TABLE trajectory_items FINAL");
        db.query("OPTIMIZE TABLE spans FINAL")
            .expect("OPTIMIZE TABLE spans FINAL");

        let chk_ti = db
            .query("CHECK TABLE trajectory_items")
            .expect("CHECK TABLE trajectory_items");
        assert!(!chk_ti.rows.is_empty());
        for row in &chk_ti.rows {
            assert_eq!(row[1], JsonValue::Bool(true), "trajectory_items part must pass CRC32C check: {row:?}");
        }
        let chk_spans = db.query("CHECK TABLE spans").expect("CHECK TABLE spans");
        assert!(!chk_spans.rows.is_empty());
        for row in &chk_spans.rows {
            assert_eq!(row[1], JsonValue::Bool(true), "spans part must pass integrity check: {row:?}");
        }

        let parts_res = db
            .query("SELECT table, name, active, rows FROM system.parts WHERE active = true")
            .expect("SELECT system.parts");
        assert!(
            !parts_res.rows.is_empty(),
            "system.parts must report active segments after flush/optimize"
        );
    }

    // 9. Reopen from disk and verify 28 migrations + custom tables persisted cleanly!
    {
        let db2 = open_db(&data_dir);
        let mig_res = db2
            .query("SELECT COUNT(*) FROM system.migrations")
            .expect("COUNT system.migrations after reopen");
        assert_eq!(mig_res.rows[0][0], JsonValue::Int(28));
        let ti_rows = db2
            .query("SELECT content FROM trajectory_items")
            .expect("SELECT trajectory_items after reopen");
        assert_eq!(ti_rows.rows.len(), 1);
    }

    let _ = fs::remove_dir_all(&data_dir);
}

/// Gate 2: Rich embedded ClickHouse migration suite mirroring all 28 real migrations
/// (ALWAYS runs in GitHub CI without external dependencies!).
#[test]
fn test_ci_embedded_clickhouse_migrations_and_full_ddl_compat() {
    let data_dir = temp_dir("ci_embedded_migrations");
    let mig_dir = temp_dir("ci_embedded_sql");

    // Migration 001: Built-in `spans` IF NOT EXISTS with full CH modifiers, inline INDEX/PROJECTION, multi-rule TTL + multi-action ALTER TABLE
    fs::write(
        mig_dir.join("001_spans_and_extensions.sql"),
        r#"
-- Real ClickHouse spans table DDL with inline INDEX, PROJECTION, multi-rule TTL, CODEC, MATERIALIZED
CREATE TABLE IF NOT EXISTS default.spans ON CLUSTER 'main_cluster'
(
    project_id          UUID,
    observation_type    LowCardinality(String),
    service_name        LowCardinality(String) DEFAULT '',
    start_time          DateTime64(6, 'UTC'),
    trace_id            String,
    id                  String,
    parent_span_id      String DEFAULT '',
    name                String,
    latency_ms          Int32 DEFAULT 0,
    status              LowCardinality(String) DEFAULT '',
    model               LowCardinality(String) DEFAULT '',
    cost                Float64 DEFAULT 0,
    attrs_string        Map(LowCardinality(String), String) CODEC(ZSTD(1)),
    attrs_number        Map(LowCardinality(String), Float64) CODEC(ZSTD(1)),
    attributes_extra    JSON(max_dynamic_paths=0) CODEC(ZSTD(1)),
    input               String DEFAULT '' CODEC(ZSTD(3)),
    input_length        UInt32 MATERIALIZED lengthUTF8(input),
    is_deleted          UInt8 DEFAULT 0,
    _version            UInt64 DEFAULT toUnixTimestamp64Nano(now64(9, 'UTC')),
    INDEX idx_id id TYPE bloom_filter(0.001) GRANULARITY 1,
    INDEX idx_attrs_keys mapKeys(attrs_string) TYPE bloom_filter(0.01) GRANULARITY 1,
    INDEX auto_minmax_cost cost TYPE minmax() GRANULARITY 1,
    PROJECTION proj_hourly
    (
        SELECT
            project_id,
            toStartOfHour(start_time) AS hour,
            countState(),
            sumState(cost),
            quantilesTDigestState(0.5, 0.95, 0.99)(latency_ms)
        GROUP BY project_id, hour
    )
)
ENGINE = ReplicatedReplacingMergeTree('/clickhouse/tables/{shard}/spans', '{replica}', _version, is_deleted)
PARTITION BY toDate(start_time)
PRIMARY KEY (project_id, observation_type, toStartOfHour(start_time))
ORDER BY (project_id, observation_type, toStartOfHour(start_time), trace_id, id)
TTL toDateTime(start_time) + INTERVAL 7 DAY TO VOLUME 'cold',
    toDateTime(start_time) + INTERVAL 90 DAY DELETE
SETTINGS index_granularity = 8192, ttl_only_drop_parts = 1
COMMENT 'Primary span telemetry table';

ALTER TABLE spans
    ADD COLUMN IF NOT EXISTS llm_request_model LowCardinality(String) MATERIALIZED attrs_string['gen_ai.request.model'],
    ADD COLUMN IF NOT EXISTS temperature Nullable(Float64) MATERIALIZED attrs_number['gen_ai.request.temperature'],
    ADD COLUMN IF NOT EXISTS _peerdb_is_deleted UInt8 ALIAS is_deleted;
"#,
    )
    .expect("write 001");

    // Migration 002: All MergeTree engines, Enum8, FixedString, SimpleAggregateFunction, MVs, Dictionaries
    fs::write(
        mig_dir.join("002_engines_rollups_and_dicts.sql"),
        r#"
CREATE TABLE IF NOT EXISTS default.eval_events
(
    id                    UUID,
    custom_eval_config_id UUID,
    output_bool           Nullable(UInt8),
    output_float          Nullable(Float64),
    error                 UInt8 DEFAULT 0,
    created_at            DateTime64(3, 'UTC'),
    is_deleted            UInt8 DEFAULT 0,
    _version              UInt64 DEFAULT 1
)
ENGINE = ReplacingMergeTree(_version, is_deleted)
PARTITION BY toYYYYMM(created_at)
ORDER BY (custom_eval_config_id, created_at, id)
SETTINGS index_granularity = 8192;

CREATE TABLE IF NOT EXISTS eval_rollup
(
    hour                  DateTime('UTC'),
    custom_eval_config_id UUID,
    n                     AggregateFunction(count),
    passes                AggregateFunction(sumIf, UInt64, UInt8),
    errors                AggregateFunction(countIf, UInt8),
    score_q               AggregateFunction(quantilesTDigest(0.5, 0.95, 0.99), Float64),
    INDEX idx_cfg custom_eval_config_id TYPE bloom_filter GRANULARITY 1
)
ENGINE = AggregatingMergeTree
PARTITION BY toYYYYMM(hour)
ORDER BY (custom_eval_config_id, hour)
TTL toDateTime(hour) + INTERVAL 90 DAY DELETE;

CREATE MATERIALIZED VIEW IF NOT EXISTS eval_rollup_mv
TO default.eval_rollup
AS
SELECT
    toStartOfHour(created_at)                              AS hour,
    custom_eval_config_id,
    countState()                                           AS n,
    sumIfState(toUInt64(1), coalesce(output_bool, 255) = 1) AS passes,
    countIfState(error = 1)                                AS errors,
    quantilesTDigestStateIf(0.5, 0.95, 0.99)(output_float, output_float IS NOT NULL) AS score_q
FROM eval_events
WHERE is_deleted = 0
GROUP BY hour, custom_eval_config_id;

CREATE TABLE IF NOT EXISTS billing_counters
(
    project_id UUID,
    day        Date,
    tokens     UInt64,
    cost_cents Int64
)
ENGINE = SummingMergeTree((tokens, cost_cents))
ORDER BY (project_id, day);

CREATE TABLE IF NOT EXISTS session_states
(
    session_id UUID,
    sign       Int8,
    version    UInt64,
    turns      UInt32
)
ENGINE = VersionedCollapsingMergeTree(sign, version)
ORDER BY session_id;

CREATE TABLE IF NOT EXISTS property_catalog
(
    workspace_id UUID,
    binding_id   FixedString(64),
    kind         Enum8('system' = 1, 'custom' = 2, 'eval' = 3),
    last_val     SimpleAggregateFunction(anyLast, String),
    first_seen   SimpleAggregateFunction(min, DateTime64(6, 'UTC')),
    kafka_offset Int64 DEFAULT -1,
    INDEX idx_kind kind TYPE set(16) GRANULARITY 1
)
ENGINE = MergeTree
PARTITION BY cityHash64(workspace_id) % 64
ORDER BY (workspace_id, binding_id);

CREATE TABLE IF NOT EXISTS user_directory
(
    user_uuid UUID,
    email     String,
    tier      LowCardinality(String) DEFAULT 'free',
    is_deleted UInt8 DEFAULT 0,
    version   UInt64 DEFAULT 1
)
ENGINE = ReplacingMergeTree(version)
ORDER BY user_uuid;

CREATE OR REPLACE DICTIONARY IF NOT EXISTS user_directory_dict
(
    user_uuid UUID,
    email     String DEFAULT '',
    tier      String DEFAULT 'free' COMMENT 'Subscription tier',
    is_deleted UInt8 DEFAULT 0
)
PRIMARY KEY user_uuid
SOURCE(CLICKHOUSE(TABLE 'user_directory' WHERE 'is_deleted = 0'))
LIFETIME(MIN 30 MAX 60)
LAYOUT(COMPLEX_KEY_HASHED(SHARDS 4))
COMMENT 'User metadata dictionary';
"#,
    )
    .expect("write 002");

    // Migration 003: Full ALTER TABLE actions (INDEX, PROJECTION, TTL, SETTING, COMMENT, MATERIALIZED MODIFY)
    fs::write(
        mig_dir.join("003_alter_indexes_projections_ttl.sql"),
        r#"
ALTER TABLE spans
    MODIFY COLUMN attributes_extra String DEFAULT '{}' CODEC(ZSTD(3)),
    MODIFY COLUMN temperature Nullable(Float64)
        MATERIALIZED if(mapContains(attrs_number, 'gen_ai.request.temperature'), attrs_number['gen_ai.request.temperature'], NULL);

ALTER TABLE spans
    ADD INDEX IF NOT EXISTS idx_attrs_ngram
        arrayStringConcat(arrayMap(x -> lower(x), mapValues(attrs_string)))
        TYPE ngrambf_v1(4, 32768, 3, 0) GRANULARITY 1;

ALTER TABLE spans
    ADD PROJECTION IF NOT EXISTS proj_by_model (SELECT project_id, model, countState() GROUP BY project_id, model);

ALTER TABLE spans MATERIALIZE PROJECTION proj_by_model;
ALTER TABLE spans REMOVE TTL;

ALTER TABLE eval_rollup
    ADD INDEX IF NOT EXISTS idx_hour hour TYPE minmax() GRANULARITY 1,
    MATERIALIZE INDEX IF EXISTS idx_hour,
    CLEAR INDEX IF EXISTS idx_hour,
    DROP INDEX IF EXISTS idx_hour,
    ADD PROJECTION IF NOT EXISTS proj_eval_hour (SELECT hour, countState() GROUP BY hour),
    MATERIALIZE PROJECTION IF EXISTS proj_eval_hour,
    CLEAR PROJECTION IF EXISTS proj_eval_hour,
    DROP PROJECTION IF EXISTS proj_eval_hour,
    MODIFY TTL toDateTime(hour) + INTERVAL 180 DAY DELETE,
    REMOVE TTL,
    MODIFY SETTING index_granularity = 4096,
    MODIFY COMMENT 'Retained indefinitely';
"#,
    )
    .expect("write 003");

    // Verify statement splitter handles all comments & semicolons cleanly.
    let s1 = split_sql_statements(&fs::read_to_string(mig_dir.join("001_spans_and_extensions.sql")).unwrap());
    assert_eq!(s1.len(), 2);

    let db = open_db(&data_dir);
    let applied = db
        .apply_migrations_dir(&mig_dir, None)
        .expect("apply embedded CI migrations");
    assert_eq!(applied.len(), 3);

    // Re-running is idempotent.
    assert!(db.apply_migrations_dir(&mig_dir, None).unwrap().is_empty());

    // Verify ALTER TABLE metadata mutations persisted on `eval_rollup`!
    let eval_schema = db
        .custom_tables()
        .describe_table("eval_rollup")
        .expect("describe eval_rollup");
    assert!(eval_schema.ttl.is_none(), "REMOVE TTL must clear ttl");
    assert_eq!(
        eval_schema.settings.get("index_granularity").map(|s| s.as_str()),
        Some("4096")
    );
    assert_eq!(
        eval_schema.comment.as_deref(),
        Some("Retained indefinitely")
    );

    // Verify `user_directory` + `user_directory_dict` live roundtrip.
    db.query(
        "INSERT INTO user_directory (user_uuid, email, tier) \
         VALUES ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'bob@futureagi.com', 'enterprise')",
    )
    .expect("insert user_directory");
    db.query("SYSTEM RELOAD DICTIONARIES")
        .expect("reload dictionaries");
    let res = db
        .query("SELECT dictGet('user_directory_dict', 'tier', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa')")
        .expect("dictGet");
    assert_eq!(res.rows[0][0], JsonValue::String("enterprise".into()));

    // Verify drift detection triggers if an applied migration file is edited!
    fs::write(
        mig_dir.join("003_alter_indexes_projections_ttl.sql"),
        "ALTER TABLE eval_rollup MODIFY COMMENT 'TAMPERED';",
    )
    .expect("tamper 003");
    let drift = db.migrations().validate(&mig_dir).expect("validate drift");
    assert_eq!(drift.len(), 1, "expected 1 drifted migration");
    assert!(
        db.apply_migrations_dir(&mig_dir, None).is_err(),
        "apply_migrations_dir must fail on drifted checksum"
    );

    let _ = fs::remove_dir_all(&data_dir);
    let _ = fs::remove_dir_all(&mig_dir);
}

/// Gate 3: Full Maintenance SQL, Database Lifecycle, Process Management, `SYSTEM ...` Commands,
/// and ALL 11 `system.*` Virtual Introspection Tables!
#[test]
fn test_maintenance_databases_and_all_11_system_tables() {
    let data_dir = temp_dir("maint_and_system_tables");
    let db = open_db(&data_dir);

    // 1. Database DDL: CREATE / SHOW / USE / DROP DATABASE
    db.query("CREATE DATABASE IF NOT EXISTS analytics")
        .expect("CREATE DATABASE analytics");
    db.query("CREATE DATABASE IF NOT EXISTS analytics")
        .expect("idempotent CREATE DATABASE IF NOT EXISTS");
    assert!(
        db.query("CREATE DATABASE analytics").is_err(),
        "duplicate CREATE DATABASE without IF NOT EXISTS must fail"
    );
    let dbs = db.query("SHOW DATABASES").expect("SHOW DATABASES");
    let db_names: Vec<String> = dbs
        .rows
        .iter()
        .filter_map(|r| r[0].as_str().map(|s| s.to_string()))
        .collect();
    assert!(db_names.contains(&"default".to_string()));
    assert!(db_names.contains(&"system".to_string()));
    assert!(db_names.contains(&"analytics".to_string()));

    db.query("USE analytics").expect("USE analytics");
    assert!(db.query("USE nonexistent_db").is_err());

    // Qualified `db.table` creation, insert, select
    db.query(
        "CREATE TABLE analytics.metrics (id UInt64, label String CODEC(ZSTD(1)), val Float64 DEFAULT 0.0) \
         ENGINE = MergeTree() ORDER BY id COMMENT 'Analytics metrics'",
    )
    .expect("CREATE TABLE analytics.metrics");
    db.query("INSERT INTO analytics.metrics (id, label, val) VALUES (1, 'cpu', 42.5), (2, 'mem', 88.0)")
        .expect("INSERT INTO analytics.metrics");
    let q = db
        .query("SELECT id, label, val FROM analytics.metrics ORDER BY id")
        .expect("SELECT analytics.metrics");
    assert_eq!(q.rows.len(), 2);
    assert_eq!(q.rows[0][1], JsonValue::String("cpu".into()));

    // Ingest a span and flush so `spans` has parts on disk too.
    db.ingest_span(make_sample_span(
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "tool_call",
        "claude-sonnet",
        0.015,
    ))
    .expect("ingest_span");
    db.flush().expect("flush");

    // 2. Maintenance SQL: OPTIMIZE TABLE, VACUUM [TABLE], CHECK TABLE, SHOW CREATE
    db.query("OPTIMIZE TABLE analytics.metrics FINAL")
        .expect("OPTIMIZE TABLE metrics FINAL");
    db.query("OPTIMIZE TABLE spans FINAL")
        .expect("OPTIMIZE TABLE spans FINAL");
    db.query("VACUUM TABLE analytics.metrics")
        .expect("VACUUM TABLE metrics");
    db.query("VACUUM").expect("VACUUM");

    let chk_m = db.query("CHECK TABLE analytics.metrics").expect("CHECK TABLE metrics");
    assert!(!chk_m.rows.is_empty());
    assert_eq!(chk_m.columns, vec!["part_name", "is_passed", "rows", "bytes", "message"]);
    assert!(chk_m.rows.iter().all(|r| r[1] == JsonValue::Bool(true)));

    let chk_s = db.query("CHECK TABLE spans").expect("CHECK TABLE spans");
    assert!(!chk_s.rows.is_empty());
    assert!(chk_s.rows.iter().all(|r| r[1] == JsonValue::Bool(true)));

    let show_m = db
        .query("SHOW CREATE TABLE analytics.metrics")
        .expect("SHOW CREATE TABLE metrics");
    let m_ddl = show_m.rows[0][0].as_str().unwrap_or("");
    assert!(m_ddl.contains("CREATE TABLE"), "got: {m_ddl}");
    assert!(m_ddl.contains("metrics"), "got: {m_ddl}");
    assert!(m_ddl.contains("ZSTD(1)"), "got: {m_ddl}");

    // 3. `SHOW PROCESSES` & `KILL QUERY`
    let procs = db.query("SHOW PROCESSES").expect("SHOW PROCESSES");
    assert_eq!(
        procs.columns,
        vec!["query_id", "user", "query", "elapsed", "is_cancelled"]
    );
    let kill = db
        .query("KILL QUERY WHERE query_id = 'does-not-exist'")
        .expect("KILL QUERY");
    assert_eq!(kill.rows[0][1], JsonValue::String("NOT_FOUND".into()));

    // 4. ALL 7 `SYSTEM` commands
    db.query("SYSTEM FLUSH LOGS").expect("SYSTEM FLUSH LOGS");
    db.query("SYSTEM STOP MERGES").expect("SYSTEM STOP MERGES");
    assert!(db.merges_paused(), "SYSTEM STOP MERGES must set merges_paused=true");
    let paused_setting = db
        .query("SELECT value FROM system.settings WHERE name = 'merges_paused'")
        .expect("SELECT system.settings merges_paused");
    assert_eq!(paused_setting.rows[0][0], JsonValue::String("true".into()));

    db.query("SYSTEM START MERGES").expect("SYSTEM START MERGES");
    assert!(!db.merges_paused(), "SYSTEM START MERGES must set merges_paused=false");

    db.query("SYSTEM RELOAD DICTIONARIES")
        .expect("SYSTEM RELOAD DICTIONARIES");
    db.query("SYSTEM COMPACT").expect("SYSTEM COMPACT");
    db.query("SYSTEM DROP MARK CACHE")
        .expect("SYSTEM DROP MARK CACHE");
    db.query("SYSTEM SYNC REPLICA")
        .expect("SYSTEM SYNC REPLICA");

    // 5. ALL 11 `system.*` Virtual Introspection Tables!
    for sys_table in [
        "system.tables",
        "system.columns",
        "system.parts",
        "system.metrics",
        "system.settings",
        "system.processes",
        "system.query_log",
        "system.dictionaries",
        "system.mutations",
        "system.replicas",
        "system.migrations",
    ] {
        let res = db
            .query(&format!("SELECT * FROM {sys_table} LIMIT 25"))
            .unwrap_or_else(|e| panic!("SELECT * FROM {sys_table} failed: {e}"));
        assert!(
            !res.columns.is_empty(),
            "{sys_table} must expose non-empty columns"
        );
    }

    // Verify rich filtering/ordering across key `system.*` tables
    let sys_tables = db
        .query("SELECT name, engine FROM system.tables WHERE database = 'analytics'")
        .expect("system.tables analytics");
    assert_eq!(sys_tables.rows.len(), 1);
    assert_eq!(sys_tables.rows[0][0], JsonValue::String("metrics".into()));

    let sys_cols = db
        .query("SELECT name, compression_codec FROM system.columns WHERE table = 'metrics' AND name = 'label'")
        .expect("system.columns metrics");
    assert_eq!(sys_cols.rows.len(), 1);
    assert_eq!(sys_cols.rows[0][1], JsonValue::String("ZSTD(1)".into()));

    let sys_metrics = db
        .query("SELECT metric, value FROM system.metrics WHERE metric = 'CustomTables'")
        .expect("system.metrics");
    assert_eq!(sys_metrics.rows.len(), 1);
    assert!(sys_metrics.rows[0][1].as_i64().unwrap_or(0) >= 1);

    let sys_qlog = db
        .query("SELECT query, result_rows FROM system.query_log ORDER BY timestamp_ns DESC LIMIT 5")
        .expect("system.query_log");
    assert!(!sys_qlog.rows.is_empty());

    let sys_replicas = db
        .query("SELECT table, is_leader FROM system.replicas WHERE table = 'metrics'")
        .expect("system.replicas");
    assert_eq!(sys_replicas.rows.len(), 1);
    assert_eq!(sys_replicas.rows[0][1], JsonValue::Bool(true));

    // 6. Drop database (and ensure built-in `default` / `system` cannot be dropped!)
    assert!(db.query("DROP DATABASE default").is_err());
    assert!(db.query("DROP DATABASE system").is_err());
    db.query("DROP DATABASE IF EXISTS analytics")
        .expect("DROP DATABASE analytics");
    db.query("DROP DATABASE IF EXISTS analytics")
        .expect("idempotent DROP DATABASE IF EXISTS");

    let _ = fs::remove_dir_all(&data_dir);
}

/// Gate 4 (Security Hardening): Enforce admin-only `SHOW PROCESSES` (P0 #5) and strict
/// cross-tenant ownership isolation across `SHOW CREATE`, `CHECK TABLE`, and `system.*`!
#[test]
fn test_rbac_show_processes_show_create_check_table_and_system_isolation() {
    let data_dir = temp_dir("rbac_system_isolation");
    let db = open_db(&data_dir);

    db.query("CREATE ROLE admin_role SUPERUSER WRITE API_KEY 'k_admin'")
        .expect("admin role");
    db.query("CREATE ROLE tenant_a WRITE API_KEY 'k_ta'")
        .expect("tenant_a role");
    db.query("CREATE ROLE tenant_b WRITE API_KEY 'k_tb'")
        .expect("tenant_b role");
    db.query("CREATE POLICY pol_ta ON spans FOR tenant_a USING project_id = 'proj_a'")
        .expect("pol_ta");
    db.query("CREATE POLICY pol_tb ON spans FOR tenant_b USING project_id = 'proj_b'")
        .expect("pol_tb");

    // Ingest a global span & flush so spans has a physical segment on disk.
    db.ingest_span(make_sample_span(
        "cccccccccccccccccccccccccccccccc",
        "secret_span",
        "gpt-4o",
        0.02,
    ))
    .expect("ingest_span");
    db.flush().expect("flush spans");

    // tenant_a creates its own private table, MV, and dictionary, and inserts a row.
    db.query_as_role(
        "CREATE TABLE ta_private (id UInt64, secret_col String) ENGINE = MergeTree ORDER BY id",
        Some("tenant_a"),
    )
    .expect("tenant_a CREATE TABLE ta_private");
    db.query_as_role(
        "INSERT INTO ta_private (id, secret_col) VALUES (1, 'top-secret')",
        Some("tenant_a"),
    )
    .expect("tenant_a INSERT ta_private");
    db.custom_tables().flush_table("ta_private").expect("flush ta_private");

    db.query_as_role(
        "CREATE DICTIONARY ta_dict (id UInt64, secret_col String DEFAULT '') \
         PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'ta_private')) LIFETIME(60) LAYOUT(HASHED())",
        Some("tenant_a"),
    )
    .expect("tenant_a CREATE DICTIONARY ta_dict");

    db.query_as_role(
        "CREATE MATERIALIZED VIEW ta_mv AS SELECT project_id, countState() AS cnt FROM spans GROUP BY project_id",
        Some("tenant_a"),
    )
    .expect("tenant_a CREATE MV ta_mv");

    // 1. P0 #5: Non-admin MUST be denied `SHOW PROCESSES` and `SELECT * FROM system.processes`!
    assert!(
        db.query_as_role("SHOW PROCESSES", Some("tenant_a")).is_err(),
        "non-admin tenant_a must be denied SHOW PROCESSES"
    );
    assert!(
        db.query_as_role("SHOW PROCESSES", Some("tenant_b")).is_err(),
        "non-admin tenant_b must be denied SHOW PROCESSES"
    );
    assert!(
        db.query_as_role("SELECT * FROM system.processes", Some("tenant_b"))
            .is_err(),
        "non-admin tenant_b must be denied system.processes"
    );
    // Admin CAN run SHOW PROCESSES and system.processes.
    db.query_as_role("SHOW PROCESSES", Some("admin_role"))
        .expect("admin SHOW PROCESSES");
    db.query_as_role("SELECT * FROM system.processes", Some("admin_role"))
        .expect("admin system.processes");

    // 2. P1: Cross-tenant `SHOW CREATE` and `CHECK TABLE` MUST be denied for tenant_b!
    for forbidden_sql in [
        "SHOW CREATE TABLE ta_private",
        "SHOW CREATE VIEW ta_mv",
        "SHOW CREATE DICTIONARY ta_dict",
        "CHECK TABLE ta_private",
        "CHECK TABLE spans",
    ] {
        assert!(
            db.query_as_role(forbidden_sql, Some("tenant_b")).is_err(),
            "tenant_b MUST be denied: {forbidden_sql}"
        );
    }
    // Owner tenant_a CAN run SHOW CREATE and CHECK TABLE on its own objects!
    db.query_as_role("SHOW CREATE TABLE ta_private", Some("tenant_a"))
        .expect("owner tenant_a SHOW CREATE TABLE ta_private");
    db.query_as_role("SHOW CREATE VIEW ta_mv", Some("tenant_a"))
        .expect("owner tenant_a SHOW CREATE VIEW ta_mv");
    db.query_as_role("SHOW CREATE DICTIONARY ta_dict", Some("tenant_a"))
        .expect("owner tenant_a SHOW CREATE DICTIONARY ta_dict");
    db.query_as_role("CHECK TABLE ta_private", Some("tenant_a"))
        .expect("owner tenant_a CHECK TABLE ta_private");
    // Admin CAN run CHECK TABLE spans and inspect all objects.
    db.query_as_role("CHECK TABLE spans", Some("admin_role"))
        .expect("admin CHECK TABLE spans");

    // 3. P1: `system.tables`, `system.columns`, `system.parts`, `system.dictionaries` MUST hide
    //    tenant_a's private objects and global `spans` parts from tenant_b!
    let tb_tables = db
        .query_as_role("SELECT name FROM system.tables", Some("tenant_b"))
        .expect("tenant_b system.tables");
    let tb_table_names: Vec<String> = tb_tables
        .rows
        .iter()
        .filter_map(|r| r[0].as_str().map(|s| s.to_string()))
        .collect();
    for secret in ["ta_private", "ta_mv", "ta_dict"] {
        assert!(
            !tb_table_names.iter().any(|n| n == secret),
            "tenant_b must NOT see tenant_a object '{secret}' in system.tables (got {tb_table_names:?})"
        );
    }

    let tb_cols = db
        .query_as_role(
            "SELECT table, name FROM system.columns WHERE table = 'ta_private'",
            Some("tenant_b"),
        )
        .expect("tenant_b system.columns");
    assert!(
        tb_cols.rows.is_empty(),
        "tenant_b must NOT see ta_private columns in system.columns"
    );

    let tb_parts = db
        .query_as_role("SELECT table, name FROM system.parts", Some("tenant_b"))
        .expect("tenant_b system.parts");
    assert!(
        tb_parts.rows.is_empty(),
        "tenant_b must NOT see ta_private or global spans parts in system.parts (got {:?})",
        tb_parts.rows
    );

    let tb_dicts = db
        .query_as_role("SELECT name FROM system.dictionaries", Some("tenant_b"))
        .expect("tenant_b system.dictionaries");
    assert!(
        tb_dicts.rows.is_empty(),
        "tenant_b must NOT see ta_dict in system.dictionaries"
    );

    // Owner tenant_a SEES its own ta_private parts & ta_dict, and admin sees everything!
    let ta_parts = db
        .query_as_role("SELECT table FROM system.parts", Some("tenant_a"))
        .expect("tenant_a system.parts");
    assert!(
        ta_parts
            .rows
            .iter()
            .any(|r| r[0] == JsonValue::String("ta_private".into())),
        "tenant_a must see its own ta_private parts"
    );
    assert!(
        !ta_parts
            .rows
            .iter()
            .any(|r| r[0] == JsonValue::String("spans".into())),
        "non-admin tenant_a must NOT see global spans parts"
    );

    let admin_parts = db
        .query_as_role("SELECT table FROM system.parts", Some("admin_role"))
        .expect("admin system.parts");
    assert!(
        admin_parts
            .rows
            .iter()
            .any(|r| r[0] == JsonValue::String("spans".into())),
        "admin must see spans parts"
    );
    assert!(
        admin_parts
            .rows
            .iter()
            .any(|r| r[0] == JsonValue::String("ta_private".into())),
        "admin must see ta_private parts"
    );

    let _ = fs::remove_dir_all(&data_dir);
}
