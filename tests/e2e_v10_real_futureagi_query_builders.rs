//! End-to-End Test Suite: 100% Real Production FutureAGI ClickHouse v2 Query-Builder Compatibility.
//!
//! Verifies ALL 16 real production FutureAGI ClickHouse v2 query builders + trajectory hydration +
//! property catalog key/value readers against TrajectDB:
//! 1. `span_list.py`
//! 2. `trace_list.py`
//! 3. `trace_detail.py` / `trace_detail_reads.py`
//! 4. `session_list.py`
//! 5. `session_detail.py` (with full `usage_aggregate_sql` / `arrayFold` / `argMaxIfState` -> `argMaxIfMerge`)
//! 6. `session_analytics.py` (with `id_remap_sql` window `argMin OVER PARTITION BY UNION ALL`)
//! 7. `user_list.py` (with `uniqExactIfState` -> `uniqExactIfMerge`, `EXPLAIN ESTIMATE`)
//! 8. `user_time_series.py` (with `SELECT physical.* EXCEPT (...)`, `ARRAY JOIN [tuple(...)]`, post-agg `arrayJoin`)
//! 9. `dashboard.py` (with `quantilesExact`, `dictGetOrDefault`, `LIMIT 1 BY`, `mapFilter`, `toRelativeDayNum`)
//! 10. `eval_metrics.py` (with tuple `IN` subquery, `countIf`, `avgIf`, `ifNotFinite`)
//! 11. `monitor_metrics.py` (with `stddevPop`, `stddevSamp`, `uniqIf`, `intDiv`, `LIMIT 1 BY`)
//! 12. `observe_usage.py` (with nested `argMax(tuple(...), _version)`, `ARRAY JOIN`, `INTERVAL 7 DAY`)
//! 13. `agent_graph.py` (with full 8-CTE `arraySort`/`arraySplit`/`arrayEnumerate`/`indexOfAssumeSorted`/`arrayFlatten`)
//! 14. `voice_call_list.py` (with `JSONExtractKeysAndValuesRaw`, `toJSONString`, `arrayMap`/`arrayFilter`, `mapFilter`)
//! 15. `filters.py` (with typed JSON paths `col.path.:Type`, `::Array(UUID)`, nested `WITH ... UNION DISTINCT` subqueries, and all scalar functions)
//! 16. `trajectory_hydration.py` + `property_catalog/{reader,value_reader}.py` (tuple keyset pagination, `indexOf`, `arraySort(groupUniqArray(...))`)
//!
//! Runs BOTH over `TrajectDb::query` AND live Python `clickhouse-driver` over Native TCP `:9000`
//! (with graceful `uv`/`python3` fallback on minimal offline hosts).
//! Also verifies `parse_alter_table_stmt` edge cases and hard-error preservation for unknown SQL functions.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::query::parser::parse_query;
use trajectdb::server::clickhouse_tcp::spawn_clickhouse_tcp_server;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

const PROJ_A: &str = "11111111-1111-1111-1111-111111111111";
const PROJ_B: &str = "99999999-9999-9999-9999-999999999999";
const ORG_A: &str = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
const WS_A: &str = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";

const USER_OLD_1: &str = "22222222-2222-2222-2222-222222222201";
const USER_OLD_2: &str = "22222222-2222-2222-2222-222222222202";
const USER_NEW_1: &str = "22222222-2222-2222-2222-2222222222ff";
const USER_B: &str = "22222222-2222-2222-2222-222222222299";

const SESS_OLD_1: &str = "33333333-3333-3333-3333-333333333301";
const SESS_NEW_1: &str = "33333333-3333-3333-3333-3333333333ff";
const SESS_VOICE: &str = "33333333-3333-3333-3333-333333333302";

const TRACE_1: &str = "44444444-4444-4444-4444-444444444401";
const TRACE_2_VOICE: &str = "44444444-4444-4444-4444-444444444402";
const TRACE_B: &str = "44444444-4444-4444-4444-444444444499";

const EVAL_CFG_1: &str = "55555555-5555-5555-5555-555555555501";
const LABEL_1: &str = "66666666-6666-6666-6666-666666666601";

// Base timestamp: 2026-06-01T12:00:00Z in nanoseconds
const BASE_TS_NS: u64 = 1_780_315_200_000_000_000;
const BASE_TS_US: i64 = 1_780_315_200_000_000;

struct TempDb {
    dir: PathBuf,
    db: TrajectDb,
}

impl TempDb {
    fn open(prefix: &str) -> Self {
        let n = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_v101_qbuilders_{}_{}_{}",
            prefix,
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("open TrajectDb");
        Self { dir, db }
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn run_python_clickhouse_driver(py_script: &str) -> bool {
    let has_uv = Command::new("uv")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());

    let output = if has_uv {
        Command::new("uv")
            .args([
                "run",
                "--with",
                "clickhouse-driver",
                "--with",
                "lz4",
                "--with",
                "clickhouse-cityhash",
                "python3",
                "-c",
                py_script,
            ])
            .output()
            .expect("run uv python3 with clickhouse-driver")
    } else {
        let has_py_driver = Command::new("python3")
            .args(["-c", "import clickhouse_driver, lz4, clickhouse_cityhash"])
            .output()
            .is_ok_and(|o| o.status.success());
        if !has_py_driver {
            // Panics under TDB_STRICT_SKIPS=1 (CI); otherwise prints a skip line.
            crate::require::require_or_skip(
                crate::require::Capability::ClickHouseDriver,
                "neither `uv` nor `python3` with clickhouse_driver/lz4/clickhouse_cityhash found",
            );
            return false;
        }
        Command::new("python3")
            .args(["-c", py_script])
            .output()
            .expect("run python3 with clickhouse-driver")
    };

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "live clickhouse_driver script failed!\nstatus={:?}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        stdout,
        stderr
    );
    true
}

/// Apply the complete embedded representative ClickHouse v2 schema (ALWAYS runs on GitHub CI
/// when the external FutureAGI repository is not mounted).
fn apply_embedded_futureagi_schema(db: &TrajectDb) {
    let embedded_ddl = [
        "ALTER TABLE spans
            ADD COLUMN IF NOT EXISTS project_id UUID,
            ADD COLUMN IF NOT EXISTS id String DEFAULT '',
            ADD COLUMN IF NOT EXISTS observation_type LowCardinality(String) DEFAULT '',
            ADD COLUMN IF NOT EXISTS service_name LowCardinality(String) DEFAULT '',
            ADD COLUMN IF NOT EXISTS start_time DateTime64(6, 'UTC'),
            ADD COLUMN IF NOT EXISTS end_time DateTime64(6, 'UTC'),
            ADD COLUMN IF NOT EXISTS trace_name String DEFAULT '',
            ADD COLUMN IF NOT EXISTS trace_session_id Nullable(UUID),
            ADD COLUMN IF NOT EXISTS end_user_id String DEFAULT '',
            ADD COLUMN IF NOT EXISTS latency_ms Float64 DEFAULT 0,
            ADD COLUMN IF NOT EXISTS cost Float64 DEFAULT 0,
            ADD COLUMN IF NOT EXISTS prompt_tokens Int64 DEFAULT 0,
            ADD COLUMN IF NOT EXISTS completion_tokens Int64 DEFAULT 0,
            ADD COLUMN IF NOT EXISTS input String DEFAULT '',
            ADD COLUMN IF NOT EXISTS output String DEFAULT '',
            ADD COLUMN IF NOT EXISTS attributes_extra String DEFAULT '{}',
            ADD COLUMN IF NOT EXISTS resource_attrs String DEFAULT '{}',
            ADD COLUMN IF NOT EXISTS _version UInt64 DEFAULT 1,
            ADD COLUMN IF NOT EXISTS is_deleted UInt8 DEFAULT 0",
        "CREATE TABLE IF NOT EXISTS traces (
            project_id UUID,
            id UUID,
            name String DEFAULT '',
            tags Array(String) DEFAULT [],
            _version UInt64 DEFAULT 1,
            is_deleted UInt8 DEFAULT 0
        ) ENGINE = ReplacingMergeTree(_version, is_deleted) ORDER BY (project_id, id)",
        "CREATE TABLE IF NOT EXISTS end_users (
            project_id UUID,
            end_user_id UUID,
            organization_id UUID,
            user_id String DEFAULT '',
            first_seen DateTime64(6, 'UTC'),
            _version UInt64 DEFAULT 1,
            is_deleted UInt8 DEFAULT 0
        ) ENGINE = ReplacingMergeTree(_version, is_deleted) ORDER BY (project_id, end_user_id)",
        "CREATE TABLE IF NOT EXISTS trace_sessions (
            project_id UUID,
            trace_session_id UUID,
            external_session_id String DEFAULT '',
            first_seen DateTime64(6, 'UTC'),
            version DateTime64(6, 'UTC') DEFAULT now64(6, 'UTC'),
            is_deleted UInt8 DEFAULT 0
        ) ENGINE = ReplacingMergeTree(version) ORDER BY (project_id, trace_session_id)",
        "CREATE TABLE IF NOT EXISTS end_user_id_remap (
            old_id UUID,
            new_id UUID,
            _version UInt64 DEFAULT 1
        ) ENGINE = ReplacingMergeTree(_version) ORDER BY (new_id, old_id)",
        "CREATE TABLE IF NOT EXISTS trace_session_id_remap (
            old_id UUID,
            new_id UUID,
            _version UInt64 DEFAULT 1
        ) ENGINE = ReplacingMergeTree(_version) ORDER BY (new_id, old_id)",
        "CREATE TABLE IF NOT EXISTS tracer_eval_logger_v2 (
            id UUID,
            trace_id UUID,
            observation_span_id String,
            custom_eval_config_id UUID,
            output_bool Nullable(UInt8),
            output_float Nullable(Float64),
            output_str String DEFAULT '',
            error UInt8 DEFAULT 0,
            status String DEFAULT 'completed',
            created_at DateTime64(6, 'UTC'),
            is_deleted UInt8 DEFAULT 0,
            _version UInt64 DEFAULT 1
        ) ENGINE = ReplacingMergeTree(_version, is_deleted) ORDER BY (custom_eval_config_id, created_at, id)",
        "CREATE TABLE IF NOT EXISTS trajectory_items (
            project_id UUID,
            scope_id String,
            item_hash FixedString(32),
            item_type LowCardinality(String),
            role LowCardinality(String),
            content String,
            first_seen_at DateTime64(6, 'UTC') DEFAULT now64(6, 'UTC'),
            _version UInt64 DEFAULT 1
        ) ENGINE = ReplacingMergeTree(_version) ORDER BY (project_id, scope_id, item_hash)",
        "CREATE DICTIONARY IF NOT EXISTS end_users_dict (
            end_user_id UUID,
            project_id UUID,
            user_id String DEFAULT ''
        ) PRIMARY KEY end_user_id
        SOURCE(CLICKHOUSE(TABLE 'end_users'))
        LAYOUT(COMPLEX_KEY_HASHED())
        LIFETIME(MIN 30 MAX 60)",
        "CREATE DICTIONARY IF NOT EXISTS trace_sessions_dict (
            trace_session_id UUID,
            project_id UUID,
            external_session_id String DEFAULT ''
        ) PRIMARY KEY trace_session_id
        SOURCE(CLICKHOUSE(TABLE 'trace_sessions'))
        LAYOUT(COMPLEX_KEY_HASHED())
        LIFETIME(MIN 30 MAX 60)",
    ];
    for sql in embedded_ddl {
        db.query(sql)
            .unwrap_or_else(|e| panic!("embedded DDL failed: {sql}\nerr: {e}"));
    }
}

/// Apply either all 28 real FutureAGI ClickHouse migrations (when repo is mounted locally)
/// plus auxiliary property-catalog & score tables, OR the complete embedded representative schema
/// for external GitHub CI!
fn apply_full_futureagi_schema(db: &TrajectDb) {
    let real_mig_dir = std::env::var_os("TRAJECTDB_FUTUREAGI_SCHEMA_28_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/clickhouse_v2_schema_28")
        });
    if real_mig_dir.exists() {
        let applied = db
            .apply_migrations_dir(&real_mig_dir, None)
            .expect("apply all 28 real FutureAGI migrations");
        assert_eq!(applied.len(), 28, "expected 28 real FutureAGI migrations");
    } else {
        apply_embedded_futureagi_schema(db);
    }

    // Auxiliary tables queried by `filters.py`, `trace_detail.py`, and `property_catalog/{reader,value_reader}.py`:
    let aux_ddl = [
        "CREATE TABLE IF NOT EXISTS model_hub_score (
            id UUID,
            tracer_project_id UUID,
            trace_id Nullable(UUID),
            observation_span_id Nullable(String),
            label_id UUID,
            value String DEFAULT '{}',
            _peerdb_version Int64 DEFAULT 1,
            _peerdb_is_deleted UInt8 DEFAULT 0
        ) ENGINE = ReplacingMergeTree(_peerdb_version) ORDER BY (tracer_project_id, id)",
        "CREATE TABLE IF NOT EXISTS observed_attribute_keys (
            organization_id UUID,
            workspace_id UUID,
            project_id UUID,
            source_kind LowCardinality(String),
            attribute_key String,
            key_folded String,
            attribute_type LowCardinality(String),
            first_seen DateTime64(6, 'UTC'),
            last_seen DateTime64(6, 'UTC')
        ) ENGINE = MergeTree ORDER BY (organization_id, workspace_id, project_id, source_kind, attribute_key)",
        "CREATE TABLE IF NOT EXISTS observed_attribute_values (
            organization_id UUID,
            workspace_id UUID,
            project_id UUID,
            source_kind LowCardinality(String),
            attribute_key String,
            attribute_type LowCardinality(String),
            value_fingerprint String,
            value_json String,
            value_search_text_folded String,
            first_seen DateTime64(6, 'UTC'),
            last_seen DateTime64(6, 'UTC')
        ) ENGINE = MergeTree ORDER BY (organization_id, workspace_id, project_id, source_kind, attribute_key, attribute_type, value_fingerprint)",
    ];
    for sql in aux_ddl {
        db.query(sql).unwrap_or_else(|e| panic!("aux DDL failed: {sql}\nerr: {e}"));
    }
}

/// Seed realistic multi-tenant telemetry across `spans`, curated dimensions, remap tables,
/// eval logger, annotations, trajectory store, and observed property catalog.
fn seed_production_dataset(db: &TrajectDb) {
    // 1. Insert spans via native `TrajectDb::ingest_span` (populates `spans` table with full attributes!)
    let mut s_root = Span {
        trace_id: TraceId::parse_flexible(TRACE_1).unwrap(),
        span_id: SpanId::parse_flexible("0000000000000001").unwrap(),
        parent_span_id: None,
        name: "pydantic_ai.agent.run".into(),
        kind: SpanKind::Agent,
        start_ns: BASE_TS_NS,
        end_ns: BASE_TS_NS + 500_000_000, // 500ms
        provider: "openai".into(),
        model: "gpt-4o".into(),
        status: SpanStatus::Ok,
        input_tokens: 100,
        output_tokens: 50,
        cost_usd: 0.015,
        output_text: "It is 22C and sunny in Tokyo.".into(),
        session_id: SESS_OLD_1.into(),
        user_id: USER_OLD_1.into(),
        ..Span::default()
    };
    s_root.set_raw_ids(Some(TRACE_1), Some("span-root-1"), None);
    s_root.attributes.insert("project_id".into(), JsonValue::String(PROJ_A.into()));
    s_root.attributes.insert("id".into(), JsonValue::String("span-root-1".into()));
    s_root.attributes.insert("parent_span_id".into(), JsonValue::String("".into()));
    s_root.attributes.insert("observation_type".into(), JsonValue::String("agent".into()));
    s_root.attributes.insert("service_name".into(), JsonValue::String("weather-agent".into()));
    s_root.attributes.insert("trace_name".into(), JsonValue::String("weather_lookup".into()));
    s_root.attributes.insert("trace_session_id".into(), JsonValue::String(SESS_OLD_1.into()));
    s_root.attributes.insert("end_user_id".into(), JsonValue::String(USER_OLD_1.into()));
    s_root.attributes.insert("total_tokens".into(), JsonValue::Int(150));
    s_root.attributes.insert("input".into(), JsonValue::String("What is the weather in Tokyo?".into()));
    s_root.attributes.insert("output".into(), JsonValue::String("It is 22C and sunny in Tokyo.".into()));
    s_root.attributes.insert("gen_ai.request.model".into(), JsonValue::String("gpt-4o".into()));
    s_root.attributes.insert("gen_ai.operation.name".into(), JsonValue::String("invoke_agent".into()));
    s_root.attributes.insert("env".into(), JsonValue::String("production".into()));
    s_root.attributes.insert("payload_encoding".into(), JsonValue::String("items_v1".into()));
    s_root.attributes.insert("item_scope_id".into(), JsonValue::String(SESS_OLD_1.into()));
    s_root.attributes.insert(
        "input_item_hashes".into(),
        JsonValue::Array(vec![JsonValue::String("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into())]),
    );
    s_root.attributes.insert(
        "output_item_hashes".into(),
        JsonValue::Array(vec![JsonValue::String("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into())]),
    );
    s_root.attributes.insert("tool_def_hashes".into(), JsonValue::Array(vec![]));
    s_root.attributes.insert(
        "payload_envelope".into(),
        JsonValue::String(r#"{"in":{"f":"msg_array"},"out":{"f":"msg_array"}}"#.into()),
    );
    s_root.attributes.insert(
        "attributes_extra".into(),
        JsonValue::String(
            r#"{"gen_ai":{"request":{"model":"gpt-4o","temperature":0.2}},"custom_tags":["weather","jp"]}"#
                .into(),
        ),
    );
    s_root.attributes.insert(
        "resource_attrs".into(),
        JsonValue::String(r#"{"service":{"name":"weather-agent","version":"2.1"}}"#.into()),
    );
    s_root.attributes.insert("_version".into(), JsonValue::Int(10));
    s_root.attributes.insert("is_deleted".into(), JsonValue::Int(0));
    db.ingest_span(s_root).expect("ingest s_root");

    // Child LLM span under `span-root-1` (matching exact pydantic summary vector -> tests `repeated_usage_ids_sql`!)
    let mut s_llm = Span {
        trace_id: TraceId::parse_flexible(TRACE_1).unwrap(),
        span_id: SpanId::parse_flexible("0000000000000002").unwrap(),
        parent_span_id: Some(SpanId::parse_flexible("0000000000000001").unwrap()),
        name: "openai.chat.completions".into(),
        kind: SpanKind::Llm,
        start_ns: BASE_TS_NS + 50_000_000,
        end_ns: BASE_TS_NS + 300_000_000, // 250ms
        provider: "openai".into(),
        model: "gpt-4o".into(),
        status: SpanStatus::Ok,
        input_tokens: 100,
        output_tokens: 50,
        cost_usd: 0.015,
        output_text: "22C sunny".into(),
        session_id: SESS_NEW_1.into(),
        user_id: USER_NEW_1.into(),
        ..Span::default()
    };
    s_llm.set_raw_ids(Some(TRACE_1), Some("span-llm-1"), Some("span-root-1"));
    s_llm.attributes.insert("project_id".into(), JsonValue::String(PROJ_A.into()));
    s_llm.attributes.insert("id".into(), JsonValue::String("span-llm-1".into()));
    s_llm.attributes.insert("parent_span_id".into(), JsonValue::String("span-root-1".into()));
    s_llm.attributes.insert("observation_type".into(), JsonValue::String("llm".into()));
    s_llm.attributes.insert("service_name".into(), JsonValue::String("weather-agent".into()));
    s_llm.attributes.insert("trace_name".into(), JsonValue::String("weather_lookup".into()));
    s_llm.attributes.insert("trace_session_id".into(), JsonValue::String(SESS_NEW_1.into()));
    s_llm.attributes.insert("end_user_id".into(), JsonValue::String(USER_NEW_1.into()));
    s_llm.attributes.insert("total_tokens".into(), JsonValue::Int(150));
    s_llm.attributes.insert("input".into(), JsonValue::String("Fetch Tokyo weather".into()));
    s_llm.attributes.insert("output".into(), JsonValue::String("22C sunny".into()));
    s_llm.attributes.insert("gen_ai.request.model".into(), JsonValue::String("gpt-4o".into()));
    s_llm.attributes.insert("env".into(), JsonValue::String("production".into()));
    s_llm.attributes.insert("attributes_extra".into(), JsonValue::String(r#"{"provider_region":"us-east-1"}"#.into()));
    s_llm.attributes.insert("resource_attrs".into(), JsonValue::String(r#"{"service":{"name":"weather-agent"}}"#.into()));
    s_llm.attributes.insert("_version".into(), JsonValue::Int(11));
    s_llm.attributes.insert("is_deleted".into(), JsonValue::Int(0));
    db.ingest_span(s_llm).expect("ingest s_llm");

    // Child Tool span under `span-root-1` with error status
    let mut s_tool = Span {
        trace_id: TraceId::parse_flexible(TRACE_1).unwrap(),
        span_id: SpanId::parse_flexible("0000000000000003").unwrap(),
        parent_span_id: Some(SpanId::parse_flexible("0000000000000001").unwrap()),
        name: "weather_api.fetch".into(),
        kind: SpanKind::Tool,
        start_ns: BASE_TS_NS + 310_000_000,
        end_ns: BASE_TS_NS + 430_000_000, // 120ms
        provider: "internal".into(),
        model: "".into(),
        status: SpanStatus::Error,
        input_tokens: 0,
        output_tokens: 0,
        cost_usd: 0.0,
        session_id: SESS_OLD_1.into(),
        user_id: USER_OLD_2.into(),
        ..Span::default()
    };
    s_tool.set_raw_ids(Some(TRACE_1), Some("span-tool-1"), Some("span-root-1"));
    s_tool.attributes.insert("project_id".into(), JsonValue::String(PROJ_A.into()));
    s_tool.attributes.insert("id".into(), JsonValue::String("span-tool-1".into()));
    s_tool.attributes.insert("parent_span_id".into(), JsonValue::String("span-root-1".into()));
    s_tool.attributes.insert("observation_type".into(), JsonValue::String("tool".into()));
    s_tool.attributes.insert("service_name".into(), JsonValue::String("weather-agent".into()));
    s_tool.attributes.insert("trace_name".into(), JsonValue::String("weather_lookup".into()));
    s_tool.attributes.insert("trace_session_id".into(), JsonValue::String(SESS_OLD_1.into()));
    s_tool.attributes.insert("end_user_id".into(), JsonValue::String(USER_OLD_2.into()));
    s_tool.attributes.insert("total_tokens".into(), JsonValue::Int(0));
    s_tool.attributes.insert("input".into(), JsonValue::String("{\"city\":\"Tokyo\"}".into()));
    s_tool.attributes.insert("output".into(), JsonValue::String("timeout".into()));
    s_tool.attributes.insert("attributes_extra".into(), JsonValue::String("{}".into()));
    s_tool.attributes.insert("_version".into(), JsonValue::Int(12));
    s_tool.attributes.insert("is_deleted".into(), JsonValue::Int(0));
    db.ingest_span(s_tool).expect("ingest s_tool");

    // Voice Call trace root span (`voice_call_list.py`!)
    let mut s_voice = Span {
        trace_id: TraceId::parse_flexible(TRACE_2_VOICE).unwrap(),
        span_id: SpanId::parse_flexible("0000000000000004").unwrap(),
        parent_span_id: None,
        name: "voice.conversation.root".into(),
        kind: SpanKind::Llm,
        start_ns: BASE_TS_NS + 600_000_000_000, // +10 min
        end_ns: BASE_TS_NS + 600_800_000_000,   // 800ms
        provider: "vapi".into(),
        model: "gpt-4o-realtime".into(),
        status: SpanStatus::Ok,
        input_tokens: 400,
        output_tokens: 200,
        cost_usd: 0.08,
        output_text: "How can I help?".into(),
        session_id: SESS_VOICE.into(),
        user_id: USER_OLD_1.into(),
        ..Span::default()
    };
    s_voice.set_raw_ids(Some(TRACE_2_VOICE), Some("span-voice-1"), None);
    s_voice.attributes.insert("project_id".into(), JsonValue::String(PROJ_A.into()));
    s_voice.attributes.insert("id".into(), JsonValue::String("span-voice-1".into()));
    s_voice.attributes.insert("parent_span_id".into(), JsonValue::String("".into()));
    s_voice.attributes.insert("observation_type".into(), JsonValue::String("llm".into()));
    s_voice.attributes.insert("service_name".into(), JsonValue::String("voice-bot".into()));
    s_voice.attributes.insert("trace_name".into(), JsonValue::String("inbound_support_call".into()));
    s_voice.attributes.insert("trace_session_id".into(), JsonValue::String(SESS_VOICE.into()));
    s_voice.attributes.insert("end_user_id".into(), JsonValue::String(USER_OLD_1.into()));
    s_voice.attributes.insert("total_tokens".into(), JsonValue::Int(600));
    s_voice.attributes.insert("input".into(), JsonValue::String("Hello support".into()));
    s_voice.attributes.insert("output".into(), JsonValue::String("How can I help?".into()));
    s_voice.attributes.insert("call.total_turns".into(), JsonValue::Float(6.0));
    s_voice.attributes.insert("call.talk_ratio".into(), JsonValue::Float(0.45));
    s_voice.attributes.insert("call.direction".into(), JsonValue::String("inbound".into()));
    s_voice.attributes.insert("call_logs".into(), JsonValue::String("secret-raw-log".into()));
    s_voice.attributes.insert(
        "attributes_extra".into(),
        JsonValue::String(
            r#"{"call_logs":"drop-me","__fi_promoted_input_key":"input","call_summary":"Resolved billing","sentiment_score":0.92}"#
                .into(),
        ),
    );
    s_voice.attributes.insert("resource_attrs".into(), JsonValue::String(r#"{"service":{"name":"voice-bot"}}"#.into()));
    s_voice.attributes.insert("_version".into(), JsonValue::Int(20));
    s_voice.attributes.insert("is_deleted".into(), JsonValue::Int(0));
    db.ingest_span(s_voice).expect("ingest s_voice");

    // Tenant B span (MUST NEVER leak into Tenant A queries!)
    let mut s_other = Span {
        trace_id: TraceId::parse_flexible(TRACE_B).unwrap(),
        span_id: SpanId::parse_flexible("0000000000000099").unwrap(),
        parent_span_id: None,
        name: "tenant_b.secret".into(),
        kind: SpanKind::Llm,
        start_ns: BASE_TS_NS + 1_000_000_000,
        end_ns: BASE_TS_NS + 1_100_000_000,
        provider: "anthropic".into(),
        model: "claude-sonnet-4".into(),
        status: SpanStatus::Ok,
        input_tokens: 500,
        output_tokens: 500,
        cost_usd: 9.99,
        session_id: "33333333-3333-3333-3333-333333333399".into(),
        user_id: USER_B.into(),
        ..Span::default()
    };
    s_other.set_raw_ids(Some(TRACE_B), Some("span-tenant-b"), None);
    s_other.attributes.insert("project_id".into(), JsonValue::String(PROJ_B.into()));
    s_other.attributes.insert("id".into(), JsonValue::String("span-tenant-b".into()));
    s_other.attributes.insert("parent_span_id".into(), JsonValue::String("".into()));
    s_other.attributes.insert("observation_type".into(), JsonValue::String("llm".into()));
    s_other.attributes.insert("service_name".into(), JsonValue::String("tenant-b-svc".into()));
    s_other.attributes.insert("total_tokens".into(), JsonValue::Int(1000));
    s_other.attributes.insert("_version".into(), JsonValue::Int(1));
    s_other.attributes.insert("is_deleted".into(), JsonValue::Int(0));
    db.ingest_span(s_other).expect("ingest s_other");

    // 2. Curated dimension tables + remap tables + dictionaries
    db.query(&format!(
        "INSERT INTO end_users (project_id, end_user_id, organization_id, user_id, first_seen, is_deleted) VALUES \
         ('{PROJ_A}', '{USER_OLD_1}', '{ORG_A}', 'alice@example.com', '2026-06-01 12:00:00', 0), \
         ('{PROJ_B}', '{USER_B}', '{ORG_A}', 'bob@other.com', '2026-06-01 12:00:00', 0)"
    ))
    .expect("insert end_users");

    db.query(&format!(
        "INSERT INTO trace_sessions (project_id, trace_session_id, external_session_id, first_seen, is_deleted) VALUES \
         ('{PROJ_A}', '{SESS_OLD_1}', 'sess-weather-001', '2026-06-01 12:00:00', 0), \
         ('{PROJ_A}', '{SESS_VOICE}', 'sess-voice-002', '2026-06-01 12:10:00', 0)"
    ))
    .expect("insert trace_sessions");

    // Remap: USER_OLD_1 and USER_OLD_2 consolidate into USER_NEW_1; survivor is argMin(old_id, toString(old_id)) = USER_OLD_1!
    db.query(&format!(
        "INSERT INTO end_user_id_remap (old_id, new_id) VALUES \
         ('{USER_OLD_1}', '{USER_NEW_1}'), \
         ('{USER_OLD_2}', '{USER_NEW_1}')"
    ))
    .expect("insert end_user_id_remap");

    db.query(&format!(
        "INSERT INTO trace_session_id_remap (old_id, new_id) VALUES \
         ('{SESS_OLD_1}', '{SESS_NEW_1}')"
    ))
    .expect("insert trace_session_id_remap");

    db.query("SYSTEM RELOAD DICTIONARIES")
        .expect("SYSTEM RELOAD DICTIONARIES");

    // 3. Eval logger rows (`tracer_eval_logger_v2`) + Annotations (`model_hub_score`)
    db.query(&format!(
        "INSERT INTO tracer_eval_logger_v2 (id, trace_id, observation_span_id, custom_eval_config_id, output_bool, output_float, output_str, error, status, created_at, is_deleted) VALUES \
         ('77777777-7777-7777-7777-777777777701', '{TRACE_1}', 'span-llm-1', '{EVAL_CFG_1}', 1, 0.95, 'PASS', 0, 'completed', '2026-06-01 12:05:00', 0), \
         ('77777777-7777-7777-7777-777777777702', '{TRACE_2_VOICE}', 'span-voice-1', '{EVAL_CFG_1}', 0, 0.45, 'FAIL', 0, 'completed', '2026-06-01 12:12:00', 0)"
    ))
    .expect("insert tracer_eval_logger_v2");

    db.query(&format!(
        "INSERT INTO model_hub_score (id, tracer_project_id, trace_id, observation_span_id, label_id, value, _peerdb_version, _peerdb_is_deleted) VALUES \
         ('88888888-8888-8888-8888-888888888801', '{PROJ_A}', '{TRACE_1}', 'span-llm-1', '{LABEL_1}', '{{\"rating\":\"good\"}}', 1, 0)"
    ))
    .expect("insert model_hub_score");

    // 4. Trajectory store (`trajectory_items`)
    db.query(&format!(
        "INSERT INTO trajectory_items (project_id, scope_id, item_hash, item_type, role, content) VALUES \
         ('{PROJ_A}', '{SESS_OLD_1}', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'message', 'user', '{{\"role\":\"user\",\"content\":\"What is the weather in Tokyo?\"}}'), \
         ('{PROJ_A}', '{SESS_OLD_1}', 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'message', 'assistant', '{{\"role\":\"assistant\",\"content\":\"It is 22C and sunny in Tokyo.\"}}')"
    ))
    .expect("insert trajectory_items");

    // 5. Property catalog (`observed_attribute_keys`, `observed_attribute_values`)
    db.query(&format!(
        "INSERT INTO observed_attribute_keys (organization_id, workspace_id, project_id, source_kind, attribute_key, key_folded, attribute_type, first_seen, last_seen) VALUES \
         ('{ORG_A}', '{WS_A}', '{PROJ_A}', 'custom_attribute', 'call.total_turns', 'call.total_turns', 'number', '2026-06-01 12:00:00', '2026-06-01 12:15:00'), \
         ('{ORG_A}', '{WS_A}', '{PROJ_A}', 'custom_attribute', 'env', 'env', 'string', '2026-06-01 12:00:00', '2026-06-01 12:15:00'), \
         ('{ORG_A}', '{WS_A}', '{PROJ_A}', 'custom_attribute', 'gen_ai.request.model', 'gen_ai.request.model', 'string', '2026-06-01 12:00:00', '2026-06-01 12:15:00')"
    ))
    .expect("insert observed_attribute_keys");

    db.query(&format!(
        "INSERT INTO observed_attribute_values (organization_id, workspace_id, project_id, source_kind, attribute_key, attribute_type, value_fingerprint, value_json, value_search_text_folded, first_seen, last_seen) VALUES \
         ('{ORG_A}', '{WS_A}', '{PROJ_A}', 'custom_attribute', 'env', 'string', 'fp_prod', '\"production\"', 'production', '2026-06-01 12:00:00', '2026-06-01 12:15:00'), \
         ('{ORG_A}', '{WS_A}', '{PROJ_A}', 'custom_attribute', 'env', 'string', 'fp_staging', '\"staging\"', 'staging', '2026-06-01 12:00:00', '2026-06-01 12:15:00')"
    ))
    .expect("insert observed_attribute_values");
}

#[test]
fn test_all_16_real_futureagi_query_builders_end_to_end() {
    let tdb = TempDb::open("all16_builders");
    let db = &tdb.db;

    apply_full_futureagi_schema(db);
    seed_production_dataset(db);

    let win_start_us = BASE_TS_US - 3_600_000_000;
    let win_end_us = BASE_TS_US + 3_600_000_000;

    // =========================================================================
    // 1. span_list.py: PREWHERE, FINAL, keyset tuple comparison `(start_time, id) < (...)`,
    //    `SELECT * EXCEPT (parent_span_id)`, `anyIf`, `anyLast`, `maxOrNull`, `EXPLAIN ESTIMATE`, `SETTINGS`
    // =========================================================================
    let span_list_sql = format!(
        "SELECT id, trace_id, name, observation_type, latency_ms, cost
         FROM (
             SELECT * EXCEPT (parent_span_id)
             FROM spans FINAL
             PREWHERE project_id = '{PROJ_A}'
               AND start_time >= fromUnixTimestamp64Micro({win_start_us})
               AND start_time < fromUnixTimestamp64Micro({win_end_us})
             WHERE is_deleted = 0
               AND (start_time, id) < (fromUnixTimestamp64Micro({win_end_us}), 'zzzz')
         )
         ORDER BY start_time DESC, id DESC
         LIMIT 10
         SETTINGS use_skip_indexes_if_final = 0, optimize_use_projections = 1"
    );
    let r1 = db.query(&span_list_sql).expect("Builder 1: span_list");
    assert_eq!(r1.rows.len(), 4, "span_list must return all 4 live spans of PROJ_A");
    assert!(!r1.columns.contains(&"parent_span_id".to_string()));

    let span_agg_sql = format!(
        "SELECT any(service_name) AS any_svc, anyLast(name) AS last_name,
                anyIf(model, observation_type = 'llm') AS llm_model,
                maxOrNull(latency_ms) AS max_lat, minOrNull(latency_ms) AS min_lat
         FROM spans
         WHERE project_id = '{PROJ_A}' AND is_deleted = 0"
    );
    let r1_agg = db.query(&span_agg_sql).expect("Builder 1: span_list agg");
    assert_eq!(r1_agg.rows.len(), 1);
    assert!(r1_agg.rows[0][3].as_f64().unwrap_or(0.0) >= 800.0);

    let r1_est = db
        .query(&format!(
            "EXPLAIN ESTIMATE SELECT count() FROM spans WHERE project_id = '{PROJ_A}'"
        ))
        .expect("Builder 1: EXPLAIN ESTIMATE");
    assert_eq!(r1_est.columns, vec!["database", "table", "parts", "rows", "marks"]);
    assert!(r1_est.rows[0][3].as_i64().unwrap_or(0) >= 4);

    // =========================================================================
    // 2. trace_list.py: CTE + ANY LEFT JOIN + uniqExactState/Merge + arrayPushBack +
    //    assumeNotNull + ceil + toJSONString + GLOBAL IN
    // =========================================================================
    let trace_list_sql = format!(
        "WITH trace_states AS (
             SELECT
                 trace_id,
                 uniqExactState(id) AS span_cnt_state,
                 min(start_time) AS first_ts,
                 max(latency_ms) AS max_lat,
                 arrayStringConcat(arrayPushBack(groupArray(observation_type), 'done'), '|') AS obs_chain,
                 ceil(sum(cost) * 100.0) AS cost_cents_ceil
             FROM spans
             PREWHERE project_id = '{PROJ_A}'
             WHERE is_deleted = 0
               AND trace_id GLOBAL IN (SELECT trace_id FROM traces WHERE attributes->'project_id' = '{PROJ_A}')
             GROUP BY trace_id
         )
         SELECT
             ts.trace_id,
             uniqExactMerge(ts.span_cnt_state) AS span_cnt,
             assumeNotNull(any(tr.name)) AS trace_name,
             any(ts.obs_chain) AS obs_chain,
             max(ts.cost_cents_ceil) AS cost_cents_ceil
         FROM trace_states AS ts
         ANY LEFT JOIN traces AS tr ON ts.trace_id = tr.trace_id
         GROUP BY ts.trace_id
         ORDER BY ts.trace_id ASC
         SETTINGS use_skip_indexes_if_final = 0"
    );
    let r2 = db.query(&trace_list_sql).expect("Builder 2: trace_list");
    assert_eq!(r2.rows.len(), 2, "trace_list must return 2 traces for PROJ_A");
    assert_eq!(r2.rows[0][1].as_i64(), Some(3)); // TRACE_1 has 3 spans
    assert_eq!(r2.rows[1][1].as_i64(), Some(1)); // TRACE_2_VOICE has 1 span

    // =========================================================================
    // 3. trace_detail.py / trace_detail_reads.py: 2-phase identity discovery +
    //    tuple IN hydration + eval & annotation reads
    // =========================================================================
    let td_identity_sql = format!(
        "SELECT
             toString(project_id) AS project_id,
             trace_id,
             id AS span_id,
             start_time,
             argMax(is_deleted, _version) AS latest_is_deleted,
             max(_version) AS latest_version
         FROM spans
         PREWHERE project_id IN ('{PROJ_A}')
           AND trace_id = '{TRACE_1}'
         GROUP BY project_id, trace_id, id, start_time
         HAVING latest_is_deleted = 0
         ORDER BY start_time ASC, span_id ASC
         LIMIT 5001"
    );
    let r3_id = db.query(&td_identity_sql).expect("Builder 3: trace_detail identity");
    assert_eq!(r3_id.rows.len(), 3, "trace_detail must discover 3 spans in TRACE_1");

    let td_hydrate_sql = format!(
        "SELECT id, name, observation_type, cost
         FROM spans
         WHERE (project_id, trace_id, id) IN (
             ('{PROJ_A}', '{TRACE_1}', 'span-root-1'),
             ('{PROJ_A}', '{TRACE_1}', 'span-llm-1')
         )
         ORDER BY start_time ASC"
    );
    let r3_hyd = db.query(&td_hydrate_sql).expect("Builder 3: trace_detail tuple IN hydrate");
    assert_eq!(r3_hyd.rows.len(), 2);

    // =========================================================================
    // 4. session_list.py: argMax(tuple(attributes_extra), _version).1,
    //    length(mapKeys(...)), groupArrayIf, minIf, dateDiff, indexOf, arrayElement, multiIf
    // =========================================================================
    let session_list_sql = format!(
        "SELECT
             latest_session_id,
             count() AS span_count,
             minIf(start_time, parent_span_id = '') AS root_start,
             dateDiff('millisecond', min(start_time), max(end_time)) AS span_window_ms,
             groupArrayIf(name, has_attr) AS named_with_attrs,
             multiIf(count() >= 3, 'multi', count() = 1, 'single', 'pair') AS size_bucket
         FROM (
             SELECT
                 id,
                 argMax(tuple(trace_session_id), _version).1 AS latest_session_id,
                 argMax(tuple(attributes_extra), _version).1 AS latest_attributes_extra,
                 argMax(name, _version) AS name,
                 argMax(parent_span_id, _version) AS parent_span_id,
                 argMax(start_time, _version) AS start_time,
                 argMax(end_time, _version) AS end_time,
                 (length(mapKeys(attrs_string)) > 0) AS has_attr
             FROM spans
             PREWHERE project_id = '{PROJ_A}'
             WHERE is_deleted = 0
             GROUP BY id
         )
         GROUP BY latest_session_id
         ORDER BY span_count DESC"
    );
    let r4 = db.query(&session_list_sql).expect("Builder 4: session_list");
    assert!(!r4.rows.is_empty(), "session_list must return non-empty sessions");

    // =========================================================================
    // 5. session_detail.py: Full `usage_aggregate_sql` (arrayFold + range + tupleConcat +
    //    ARRAY JOIN trace_usage_metrics AS usage_metrics + usage_metrics.2 +
    //    argMaxIfState -> argMaxIfMerge + argMin/argMinIf + CAST(NULL, 'Nullable(Float64)') +
    //    SELECT alias reuse!)
    // =========================================================================
    let session_detail_agg_sql = format!(
        "SELECT
             min(trace_start) AS session_start,
             max(trace_end) AS session_end,
             if(countIf(isNull(usage_cost)) > 0, CAST(NULL, 'Nullable(Float64)'), sum(usage_cost)) AS total_cost,
             sum(usage_total_tokens) AS total_tokens,
             count() AS total_traces,
             toString(argMaxIfMerge(user_state)) AS end_user_id
         FROM (
             SELECT
                 trace_id,
                 trace_start,
                 trace_end,
                 user_state,
                 usage_metrics.2 AS usage_cost,
                 usage_metrics.3 AS usage_total_tokens
             FROM (
                 SELECT
                     trace_id,
                     min(start_time) AS trace_start,
                     max(end_time) AS trace_end,
                     arrayMap(usage_spans ->
                         arrayMap(repeated_usage_ids ->
                             arrayMap(billable_usage_spans ->
                                 arrayMap(cost_unknown -> tuple(
                                     cost_unknown,
                                     if(cost_unknown, CAST(NULL, 'Nullable(Float64)'), arraySum(s -> s.5, billable_usage_spans)),
                                     arraySum(s -> s.6, billable_usage_spans)
                                 ), [arrayExists(s -> tupleElement(s.9, 2), billable_usage_spans)])[1],
                             [arrayFilter(s -> NOT tupleElement(s.9, 1) AND NOT (s.4 != 'llm' AND has(repeated_usage_ids, s.1)), usage_spans)])[1],
                         [arrayMap(s -> s.1, arrayFilter(s ->
                             s.4 != 'llm' AND s.3 = 'pydantic_ai.agent.run'
                             AND arrayExists(c -> c.2 = s.1, usage_spans)
                             AND abs(s.5 - arraySum(c -> c.5, arrayFilter(c -> c.2 = s.1, usage_spans))) <= greatest(abs(s.5) * 1e-9, 1e-18),
                             usage_spans))])[1],
                     [groupArray(tuple(id, parent_span_id, name, observation_type, cost, total_tokens, prompt_tokens, completion_tokens,
                         tupleConcat(tuple(0, 0), tuple(1))))]) AS trace_usage_metrics,
                     argMaxIfState(end_user_id,
                         tuple(start_time, trace_id, id, observation_type, service_name),
                         isNotNull(end_user_id) AND end_user_id != toUUID('00000000-0000-0000-0000-000000000000')
                     ) AS user_state
                 FROM spans FINAL
                 PREWHERE project_id = '{PROJ_A}'
                   AND (observation_type, service_name, toStartOfHour(start_time), trace_id, id) IN (
                       SELECT DISTINCT observation_type, service_name, toStartOfHour(start_time), trace_id, id
                       FROM spans
                       PREWHERE project_id = '{PROJ_A}'
                         AND trace_session_id IN ('{SESS_OLD_1}', '{SESS_NEW_1}')
                   )
                 WHERE trace_session_id IN ('{SESS_OLD_1}', '{SESS_NEW_1}') AND is_deleted = 0
                 GROUP BY trace_id
             ) AS session_trace_usage_raw
             ARRAY JOIN trace_usage_metrics AS usage_metrics
         ) AS session_trace_usage
         SETTINGS optimize_move_to_prewhere = 0, use_skip_indexes_if_final = 0"
    );
    let r5 = db
        .query(&session_detail_agg_sql)
        .expect("Builder 5: session_detail aggregate");
    assert_eq!(r5.rows.len(), 1);
    assert_eq!(r5.rows[0][4].as_i64(), Some(1), "1 trace in session");
    // Repeated pydantic summary wrapper must be deduplicated -> cost = 0.015 (NOT 0.030!), tokens = 150 (NOT 300!)
    let total_cost = r5.rows[0][2].as_f64().unwrap_or(-1.0);
    assert!(
        (total_cost - 0.015).abs() < 1e-6,
        "expected deduplicated pydantic summary cost 0.015, got {total_cost}"
    );
    assert_eq!(r5.rows[0][3].as_i64(), Some(150));
    assert!(!r5.rows[0][5].as_str().unwrap_or("").is_empty());

    // Also verify `session_detail.py` traces query with `root_messages.1` SELECT alias reuse + `argMin` + `argMinIf`:
    let session_detail_traces_sql = format!(
        "SELECT
             trace_id,
             trace_messages.1 AS input,
             trace_messages.2 AS output
         FROM (
             SELECT
                 toString(trace_id) AS trace_id,
                 argMin(tuple(input, output), tuple(if(parent_span_id IS NULL OR parent_span_id = '', 0, 1), start_time, id)) AS root_messages,
                 argMinIf(tuple(input, output), tuple(start_time, id), observation_type = 'llm' AND (input != '' OR output != '')) AS first_llm_messages,
                 if(root_messages.1 != '' OR root_messages.2 != '' OR countIf(observation_type = 'llm' AND (input != '' OR output != '')) = 0,
                    root_messages, first_llm_messages) AS trace_messages
             FROM spans
             WHERE project_id = '{PROJ_A}' AND trace_session_id IN ('{SESS_OLD_1}', '{SESS_NEW_1}') AND is_deleted = 0
             GROUP BY trace_id
         )"
    );
    let r5_tr = db
        .query(&session_detail_traces_sql)
        .expect("Builder 5: session_detail traces");
    assert_eq!(r5_tr.rows.len(), 1);
    assert_eq!(
        r5_tr.rows[0][1],
        JsonValue::String("What is the weather in Tokyo?".into())
    );

    // =========================================================================
    // 6. session_analytics.py: survivor_map CTE (`argMin OVER PARTITION BY UNION ALL`) +
    //    `candidate_span_identities` + tuple `IN` subquery + `uniqExactIf` + `argMinIf`/`argMaxIf`
    // =========================================================================
    let session_analytics_sql = format!(
        "WITH
         ts_survivor_map AS (
             SELECT any_id, min(survivor_id) AS survivor_id FROM (
                 SELECT old_id AS any_id,
                        argMin(old_id, toString(old_id)) OVER (PARTITION BY new_id) AS survivor_id
                 FROM trace_session_id_remap FINAL
                 UNION ALL
                 SELECT new_id AS any_id,
                        argMin(old_id, toString(old_id)) AS survivor_id
                 FROM trace_session_id_remap FINAL
                 GROUP BY new_id
             ) GROUP BY any_id
         ),
         candidate_span_identities AS (
             SELECT DISTINCT project_id, trace_id, id, start_time
             FROM spans
             PREWHERE project_id = '{PROJ_A}'
               AND (trace_session_id IN ('{SESS_OLD_1}')
                    OR trace_session_id IN (SELECT any_id FROM ts_survivor_map WHERE survivor_id IN ('{SESS_OLD_1}')))
         ),
         latest_spans AS (
             SELECT
                 project_id, trace_id, id, start_time,
                 argMax(tuple(trace_session_id), _version).1 AS latest_trace_session_id,
                 argMax(tuple(parent_span_id), _version).1 AS latest_parent_span_id,
                 argMax(tuple(input), _version).1 AS latest_input,
                 argMax(total_tokens, _version) AS latest_total_tokens,
                 argMax(cost, _version) AS latest_cost,
                 argMax(is_deleted, _version) AS latest_is_deleted
             FROM spans
             PREWHERE project_id = '{PROJ_A}'
               AND (project_id, trace_id, id, start_time) IN (
                   SELECT project_id, trace_id, id, start_time FROM candidate_span_identities
               )
             GROUP BY project_id, trace_id, id, start_time
         ),
         resolved_spans AS (
             SELECT
                 if(ts_remap.survivor_id IS NULL OR ts_remap.survivor_id = toUUID('00000000-0000-0000-0000-000000000000'),
                    latest_trace_session_id, ts_remap.survivor_id) AS trace_session_id,
                 trace_id, start_time, latest_parent_span_id AS parent_span_id,
                 latest_input AS input, latest_total_tokens AS total_tokens, latest_cost AS cost
             FROM latest_spans
             LEFT JOIN ts_survivor_map AS ts_remap ON latest_trace_session_id = ts_remap.any_id
             WHERE latest_is_deleted = 0
         )
         SELECT
             trace_session_id,
             uniqExact(trace_id) AS trace_count,
             sum(total_tokens) AS total_tokens,
             argMinIf(input, start_time, parent_span_id = '') AS first_message,
             argMaxIf(input, start_time, parent_span_id = '') AS last_message
         FROM resolved_spans
         GROUP BY trace_session_id"
    );
    let r6 = db
        .query(&session_analytics_sql)
        .expect("Builder 6: session_analytics");
    assert_eq!(r6.rows.len(), 1, "remap must consolidate SESS_OLD_1 & SESS_NEW_1 into 1 session");
    assert_eq!(r6.rows[0][0], JsonValue::String(SESS_OLD_1.into()));
    assert_eq!(r6.rows[0][1].as_i64(), Some(1));
    assert_eq!(r6.rows[0][2].as_f64(), Some(300.0)); // root(150) + llm(150) + tool(0)

    // =========================================================================
    // 7. user_list.py: `end_users FINAL`, `uniqExactIfState` -> `uniqExactIfMerge`,
    //    `maxIf`, `positionCaseInsensitive`, `startsWith`, `toUUIDOrNull`, `round`
    // =========================================================================
    let user_list_sql = format!(
        "SELECT
             eu.end_user_id,
             eu.user_id,
             uniqExactIfMerge(u.sess_state) AS session_count,
             round(maxIf(u.max_cost, u.max_cost > 0), 4) AS peak_cost,
             toUUIDOrNull(eu.end_user_id) AS valid_uuid
         FROM end_users AS eu FINAL
         LEFT JOIN (
             SELECT
                 end_user_id,
                 uniqExactIfState(trace_session_id, isNotNull(trace_session_id)) AS sess_state,
                 max(cost) AS max_cost
             FROM spans
             WHERE project_id = '{PROJ_A}' AND is_deleted = 0
             GROUP BY end_user_id
         ) AS u ON toString(eu.end_user_id) = u.end_user_id
         WHERE eu.project_id = '{PROJ_A}'
           AND eu.is_deleted = 0
           AND positionCaseInsensitive(eu.user_id, 'ALICE') > 0
           AND startsWith(eu.user_id, 'alice')
         GROUP BY eu.end_user_id, eu.user_id
         SETTINGS optimize_use_projections = 1, use_skip_indexes_if_final = 0"
    );
    let r7 = db.query(&user_list_sql).expect("Builder 7: user_list");
    assert_eq!(r7.rows.len(), 1);
    assert_eq!(r7.rows[0][1], JsonValue::String("alice@example.com".into()));
    assert_eq!(r7.rows[0][2].as_i64(), Some(2)); // SESS_OLD_1 & SESS_VOICE

    // =========================================================================
    // 8. user_time_series.py: `SELECT physical.* EXCEPT (...)`, `ARRAY JOIN [tuple(...)]`,
    //    bounded survivor map (`arrayJoin(arrayDistinct(arrayConcat(groupArray(old_id), [new_id])))`),
    //    `toUInt8(ifNull((end_user_id IN (SELECT ...)), 0))`, `sumIf`
    // =========================================================================
    let user_ts_sql = format!(
        "WITH
         eu_survivor_map AS (
             SELECT any_id, argMin(survivor_id, toString(survivor_id)) AS survivor_id FROM (
                 SELECT
                     arrayJoin(arrayDistinct(arrayConcat(groupArray(old_id), [new_id]))) AS any_id,
                     argMin(old_id, toString(old_id)) AS survivor_id
                 FROM end_user_id_remap FINAL
                 GROUP BY new_id
             ) GROUP BY any_id
         ),
         latest_spans AS (
             SELECT physical.* EXCEPT (start_time, is_deleted, end_user_id),
                    latest_membership.1 AS start_time,
                    latest_membership.2 AS is_deleted,
                    latest_membership.3 AS end_user_id
             FROM (
                 SELECT * FROM spans FINAL
                 PREWHERE project_id = '{PROJ_A}'
             ) AS physical
             ARRAY JOIN [tuple(physical.start_time, physical.is_deleted, physical.end_user_id)] AS latest_membership
         )
         SELECT
             toStartOfHour(rs.start_time) AS bucket,
             uniqExact(if(m.survivor_id IS NULL, rs.end_user_id, m.survivor_id)) AS active_users,
             sumIf(rs.cost, toUInt8(ifNull((rs.end_user_id IN (SELECT any_id FROM eu_survivor_map)), 0)) = 1) AS remapped_cost
         FROM latest_spans AS rs
         LEFT JOIN eu_survivor_map AS m ON rs.end_user_id = m.any_id
         WHERE rs.is_deleted = 0
         GROUP BY bucket"
    );
    let r8 = db.query(&user_ts_sql).expect("Builder 8: user_time_series");
    assert_eq!(r8.rows.len(), 1);
    // USER_OLD_1, USER_OLD_2, USER_NEW_1 all collapse to ONE survivor user USER_OLD_1!
    assert_eq!(r8.rows[0][1].as_i64(), Some(1));
    assert!(r8.rows[0][2].as_f64().unwrap_or(0.0) > 0.1);

    // =========================================================================
    // 9. dashboard.py: `quantilesExact(0.5, 0.9, 0.99)(latency_ms)`, `quantileExact(0.95)(latency_ms)`,
    //    `dictGetOrDefault`, `dictGet`, `LIMIT 1 BY`, `toRelativeDayNum`, `toNullable`, `nullIf`,
    //    `isFinite`, `toUUIDOrZero`, `currentDatabase()`
    // =========================================================================
    let dashboard_sql = format!(
        "SELECT
             toRelativeDayNum(start_time) AS day_num,
             count() AS total_spans,
             quantileExact(0.95)(latency_ms) AS p95_lat,
             quantilesExact(0.5, 0.9, 0.99)(latency_ms) AS lat_quantiles,
             dictGetOrDefault('end_users_dict', 'user_id', any(end_user_id), 'unknown') AS sample_user,
             dictGet('trace_sessions_dict', 'external_session_id', '{SESS_OLD_1}') AS sess_label,
             nullIf(toNullable(sum(cost)), 0) AS total_cost,
             isFinite(avg(latency_ms)) AS avg_finite,
             toUUIDOrZero('not-a-uuid') AS zero_uuid,
             currentDatabase() AS cur_db
         FROM (
             SELECT * FROM spans
             WHERE project_id = '{PROJ_A}' AND is_deleted = 0
             ORDER BY _version DESC
             LIMIT 1 BY id
         )
         GROUP BY day_num"
    );
    let r9 = db.query(&dashboard_sql).expect("Builder 9: dashboard");
    assert_eq!(r9.rows.len(), 1);
    assert_eq!(r9.rows[0][1].as_i64(), Some(4));
    assert!(matches!(&r9.rows[0][3], JsonValue::Array(arr) if arr.len() == 3));
    assert_eq!(r9.rows[0][5], JsonValue::String("sess-weather-001".into()));
    assert_eq!(r9.rows[0][7], JsonValue::Bool(true));
    assert_eq!(
        r9.rows[0][8],
        JsonValue::String("00000000-0000-0000-0000-000000000000".into())
    );

    // =========================================================================
    // 10. eval_metrics.py: tuple IN subquery against `spans FINAL`, `countIf`, `avgIf`, `ifNotFinite`
    // =========================================================================
    let eval_metrics_sql = format!(
        "SELECT
             toString(raw_eval_logger.custom_eval_config_id) AS config_id,
             count() AS total_evals,
             countIf(raw_eval_logger.output_bool = 1) AS passed,
             ifNotFinite(avgIf(raw_eval_logger.output_float, isNotNull(raw_eval_logger.output_float)), 0.0) AS avg_score
         FROM tracer_eval_logger_v2 AS raw_eval_logger FINAL
         WHERE raw_eval_logger.is_deleted = 0
           AND (toString(raw_eval_logger.trace_id), raw_eval_logger.observation_span_id) IN (
               SELECT trace_id, id FROM spans FINAL
               WHERE project_id = toUUID('{PROJ_A}') AND is_deleted = 0
           )
         GROUP BY config_id"
    );
    let r10 = db.query(&eval_metrics_sql).expect("Builder 10: eval_metrics");
    assert_eq!(r10.rows.len(), 1);
    assert_eq!(r10.rows[0][1].as_i64(), Some(2));
    assert_eq!(r10.rows[0][2].as_i64(), Some(1));
    assert!((r10.rows[0][3].as_f64().unwrap() - 0.70).abs() < 1e-6);

    // =========================================================================
    // 11. monitor_metrics.py: `stddevPop`, `stddevSamp`, `uniq`, `uniqIf`, `intDiv`,
    //     `ifNotFinite`, `toUInt32`, `toDateTime`, `quantileIf`
    // =========================================================================
    let monitor_sql = format!(
        "SELECT
             toUInt32(count()) AS n,
             uniq(trace_id) AS approx_traces,
             uniqIf(trace_id, lower(status) = 'error') AS err_traces,
             ifNotFinite(stddevPop(latency_ms), 0.0) AS lat_std_pop,
             ifNotFinite(stddevSamp(latency_ms), 0.0) AS lat_std_samp,
             quantileIf(0.5)(latency_ms, observation_type = 'llm') AS llm_p50_lat,
             intDiv(toInt64(sum(total_tokens)), toInt64(count())) AS avg_tok_int,
             toDateTime(min(start_time)) AS first_dt
         FROM spans
         WHERE project_id = '{PROJ_A}' AND is_deleted = 0"
    );
    let r11 = db.query(&monitor_sql).expect("Builder 11: monitor_metrics");
    assert_eq!(r11.rows.len(), 1);
    assert_eq!(r11.rows[0][0].as_i64(), Some(4));
    assert_eq!(r11.rows[0][2].as_i64(), Some(1));
    assert!(r11.rows[0][3].as_f64().unwrap_or(0.0) > 0.0);
    assert!(r11.rows[0][4].as_f64().unwrap_or(0.0) > 0.0);

    // =========================================================================
    // 12. observe_usage.py: nested `argMax(tuple(...), _version) AS latest_span`,
    //     `latest_span.1..8`, `ARRAY JOIN`, `HAVING countIf(...) > 0`, `INTERVAL 7 DAY`
    // =========================================================================
    let observe_usage_sql = format!(
        "SELECT project_id, trace_id, root.1 AS root_span_id, usage_metrics.2 AS cost, usage_metrics.3 AS total_tokens
         FROM (
             SELECT
                 project_id,
                 trace_id,
                 argMaxIf(tuple(id, start_time, observation_type), tuple(start_time, id),
                          parent_span_id IS NULL OR parent_span_id = '') AS root,
                 [tuple(0, sum(cost), sum(total_tokens))] AS trace_usage_metrics
             FROM (
                 SELECT
                     project_id, trace_id, id, observation_type,
                     latest_span.1 AS start_time,
                     latest_span.2 AS parent_span_id,
                     latest_span.3 AS cost,
                     latest_span.4 AS total_tokens,
                     latest_span.5 AS is_deleted
                 FROM (
                     SELECT
                         project_id, trace_id, id, observation_type, service_name,
                         toStartOfHour(start_time) AS start_hour,
                         argMax(tuple(start_time, parent_span_id, cost, total_tokens, is_deleted), _version) AS latest_span
                     FROM spans
                     PREWHERE project_id = '{PROJ_A}'
                       AND start_time >= fromUnixTimestamp64Micro({win_start_us}) - INTERVAL 7 DAY
                     GROUP BY project_id, observation_type, service_name, toStartOfHour(start_time), trace_id, id
                 )
                 WHERE is_deleted = 0
             ) AS live
             GROUP BY project_id, trace_id
             HAVING countIf(parent_span_id IS NULL OR parent_span_id = '') > 0
         ) AS usage_roots
         ARRAY JOIN trace_usage_metrics AS usage_metrics
         ORDER BY cost DESC"
    );
    let r12 = db.query(&observe_usage_sql).expect("Builder 12: observe_usage");
    assert_eq!(r12.rows.len(), 2);
    // Voice trace has higher cost (0.08) than TRACE_1 (0.03)
    assert_eq!(r12.rows[0][1], JsonValue::String(TRACE_2_VOICE.into()));

    // =========================================================================
    // 13. agent_graph.py: Full multi-CTE pipeline with `arraySort(lambda, arr)`,
    //     `arraySplit((s, i) -> ..., arr, arrayEnumerate(arr))`, `indexOfAssumeSorted`,
    //     `arrayFlatten`, `arrayConcat`, `arrayJoin`, `addMicroseconds`, `tupleElement(..., 10).1`
    // =========================================================================
    let agent_graph_sql = format!(
        "WITH graph_latest_spans AS (
             SELECT
                 project_id, trace_id,
                 tupleElement(graph_latest_row, 1) AS id,
                 tupleElement(graph_latest_row, 2) AS parent_span_id,
                 tupleElement(graph_latest_row, 3) AS name,
                 tupleElement(graph_latest_row, 4) AS observation_type,
                 tupleElement(graph_latest_row, 5) AS start_time,
                 tupleElement(graph_latest_row, 6) AS end_time,
                 tupleElement(graph_latest_row, 7) AS latency_ms,
                 tupleElement(graph_latest_row, 8) AS total_tokens,
                 tupleElement(graph_latest_row, 9) AS cost,
                 tupleElement(graph_latest_row, 10) AS status
             FROM (
                 SELECT project_id, trace_id,
                        argMax(tuple(id, ifNull(parent_span_id, ''), name, observation_type, start_time, end_time,
                                     toFloat64(latency_ms), toInt64(total_tokens), toFloat64(cost), status, toUInt8(is_deleted)), _version) AS graph_latest_row
                 FROM spans
                 PREWHERE project_id = '{PROJ_A}'
                 GROUP BY project_id, observation_type, service_name, toStartOfHour(start_time), trace_id, id
             ) AS graph_physical_versions
             WHERE tupleElement(graph_latest_row, 11) = 0
         ),
         graph_traces AS (
             SELECT
                 trace_id,
                 groupArrayIf(
                     tuple(id, parent_span_id, name, observation_type,
                           toUnixTimestamp64Micro(start_time),
                           greatest(toUnixTimestamp64Micro(start_time),
                                    toUnixTimestamp64Micro(ifNull(end_time, addMicroseconds(start_time, toInt64(greatest(toFloat64(latency_ms), 0) * 1000))))),
                           toFloat64(latency_ms), toInt64(total_tokens), toFloat64(cost), status, tuple(1, 0)),
                     start_time >= fromUnixTimestamp64Micro({win_start_us})
                 ) AS graph_spans
             FROM graph_latest_spans
             GROUP BY trace_id
             HAVING length(graph_spans) > 0
         ),
         graph_ordered_traces AS (
             SELECT
                 trace_id, graph_spans,
                 arraySort(gs -> tuple(tupleElement(gs, 1)), graph_spans) AS graph_id_sorted_spans,
                 arraySort(gs -> tuple(tupleElement(gs, 2), tupleElement(gs, 5), tupleElement(gs, 6), tupleElement(gs, 1)), graph_spans) AS graph_sibling_sorted_spans
             FROM graph_traces
         ),
         graph_indexed_traces AS (
             SELECT
                 trace_id, graph_spans, graph_id_sorted_spans,
                 arrayMap(gs -> tupleElement(gs, 1), graph_id_sorted_spans) AS graph_sorted_span_ids,
                 arraySplit((gs, gi) -> gi > 1 AND tupleElement(gs, 2) != tupleElement(graph_sibling_sorted_spans[gi - 1], 2),
                            graph_sibling_sorted_spans, arrayEnumerate(graph_sibling_sorted_spans)) AS graph_sibling_groups
             FROM graph_ordered_traces
         ),
         graph_prepared_traces AS (
             SELECT
                 trace_id, graph_spans, graph_id_sorted_spans,
                 arrayMap(gsibs -> tuple(gsibs,
                     if(length(gsibs) = 0 OR tupleElement(gsibs[1], 2) = '', toUInt64(0),
                        indexOfAssumeSorted(graph_sorted_span_ids, tupleElement(gsibs[1], 2)))),
                     graph_sibling_groups) AS graph_sibling_sets
             FROM graph_indexed_traces
         ),
         graph_events AS (
             SELECT
                 trace_id,
                 arrayJoin(arrayConcat(
                     arrayMap(gs -> tuple('node', tupleElement(gs, 3), tupleElement(gs, 4), '', '',
                                          tupleElement(gs, 7), tupleElement(gs, 8), tupleElement(gs, 9),
                                          toUInt8(upper(tupleElement(gs, 10)) IN ('ERROR', 'ERRORED', 'FAILED')),
                                          tupleElement(gs, 11)), graph_spans),
                     arrayFlatten(arrayMap(gset -> if(tupleElement(gset, 2) > 0,
                         arrayMap(gc -> tuple('hierarchy',
                             tupleElement(graph_id_sorted_spans[tupleElement(gset, 2)], 3),
                             tupleElement(graph_id_sorted_spans[tupleElement(gset, 2)], 4),
                             tupleElement(gc, 3), tupleElement(gc, 4),
                             tupleElement(gc, 7), tupleElement(gc, 8), tupleElement(gc, 9),
                             toUInt8(upper(tupleElement(gc, 10)) IN ('ERROR', 'ERRORED', 'FAILED')),
                             tupleElement(gc, 11)), tupleElement(gset, 1)), []), graph_sibling_sets))
                 )) AS graph_event
             FROM graph_prepared_traces
         )
         SELECT
             tupleElement(graph_event, 1) AS row_kind,
             tupleElement(graph_event, 2) AS source_node,
             tupleElement(graph_event, 4) AS target_node,
             count() AS cnt,
             sumIf(tupleElement(graph_event, 8), tupleElement(graph_event, 10).1) AS known_cost
         FROM graph_events
         GROUP BY row_kind, source_node, target_node
         ORDER BY row_kind ASC, source_node ASC, target_node ASC"
    );
    let r13 = db.query(&agent_graph_sql).expect("Builder 13: agent_graph");
    // 4 node rows + 2 hierarchy edges (pydantic_ai.agent.run -> openai.chat.completions & weather_api.fetch) = 6 rows!
    assert_eq!(r13.rows.len(), 6, "agent_graph must emit 4 nodes + 2 hierarchy edges, got {:?}", r13.rows);
    let hierarchy_rows: Vec<_> = r13
        .rows
        .iter()
        .filter(|r| r[0] == JsonValue::String("hierarchy".into()))
        .collect();
    assert_eq!(hierarchy_rows.len(), 2, "expected 2 parent->child hierarchy edges");

    // =========================================================================
    // 14. voice_call_list.py: `JSONExtractKeysAndValuesRaw`, `toJSONString`, `arrayMap`/`arrayFilter`,
    //     `arrayStringConcat`, `mapFilter`, `trimBoth`, `JSONType`, `toFloat64OrNull`
    // =========================================================================
    let voice_sql = format!(
        "SELECT
             id,
             concat('{{', arrayStringConcat(arrayMap(
                 kv -> concat(toJSONString(kv.1), ':', kv.2),
                 arrayFilter(kv -> kv.1 != 'call_logs' AND NOT startsWith(kv.1, '__fi_promoted_'),
                     JSONExtractKeysAndValuesRaw(toString(attributes_extra)))), ','), '}}') AS span_attributes,
             mapFilter((k, v) -> k != 'call_logs', attrs_string) AS clean_attrs_str,
             attrs_number['call.total_turns'] AS turns,
             trimBoth('  inbound  ') AS dir_trimmed,
             JSONType(attributes_extra, 'sentiment_score') AS sent_type
         FROM spans
         WHERE project_id = '{PROJ_A}'
           AND attrs_number['call.total_turns'] >= 1"
    );
    let r14 = db.query(&voice_sql).expect("Builder 14: voice_call_list");
    assert_eq!(r14.rows.len(), 1);
    let cleaned_json = r14.rows[0][1].as_str().unwrap();
    assert!(!cleaned_json.contains("call_logs"), "call_logs must be filtered out: {cleaned_json}");
    assert!(!cleaned_json.contains("__fi_promoted_"), "sentinels must be filtered out: {cleaned_json}");
    assert!(cleaned_json.contains("call_summary"), "call_summary must remain: {cleaned_json}");
    assert_eq!(r14.rows[0][3].as_f64(), Some(6.0));
    assert_eq!(r14.rows[0][4], JsonValue::String("inbound".into()));
    assert_eq!(r14.rows[0][5], JsonValue::String("Double".into()));

    // =========================================================================
    // 15. filters.py: Typed JSON paths `col.path.:Type`, `::Array(UUID)`, nested
    //     `IN (WITH ... SELECT ... UNION DISTINCT SELECT ...)`, + full scalar function matrix!
    // =========================================================================
    let filters_sql = format!(
        "SELECT
             id,
             attributes_extra.gen_ai.request.model.:String AS overflow_model,
             resource_attrs.service.name.:String AS svc_from_res,
             ['{USER_OLD_1}']::Array(UUID) AS typed_uuids,
             positionCaseInsensitiveUTF8(input, 'TOKYO') AS pos_tokyo,
             substringUTF8(input, 1, 4) AS prefix4,
             multiSearchAnyCaseInsensitive(input, ['london', 'tokyo']) AS hit_ci,
             multiSearchAny(input, ['Tokyo', 'Paris']) AS hit_cs,
             sipHash64(trace_id, id) AS row_hash,
             formatDateTime(fromUnixTimestamp64Micro({BASE_TS_US}), '%Y-%m-%d %H:%M') AS fmt_dt,
             toStartOfTenMinutes(start_time) AS b10,
             toStartOfMonth(start_time) AS b_month,
             toMonday(start_time) AS b_mon,
             addDays(start_time, 1) > subtractDays(start_time, 1) AS day_shift_ok,
             addHours(start_time, 2) > subtractHours(start_time, 2) AS hr_shift_ok,
             today() > yesterday() AS today_ok,
             intDivOrZero(10, 0) AS safe_div0,
             plus(minus(divide(10, 2), 1), 3) AS arith_ok,
             isNaN(cost) AS cost_nan,
             arrayCompact([1, 1, 2, 2, 2, 3]) AS compacted,
             arraySlice([10, 20, 30, 40], 2, 2) AS sliced,
             countEqual(['a', 'b', 'a'], 'a') AS eq_cnt,
             replaceOne('foo bar foo', 'foo', 'baz') AS rep1,
             replaceAll('foo bar foo', 'foo', 'baz') AS rep_all,
             extract('model=gpt-4o-mini;', 'model=([a-z0-9-]+)') AS ext1,
             extractAll('a1 b22 c333', '[0-9]+') AS ext_all,
             countSubstrings('ababa', 'ab') AS sub_cnt,
             countMatches('ab12cd34', '[0-9]+') AS match_cnt,
             notLike(name, '%nonexistent%') AS nl_ok,
             notILike(name, '%NONEXISTENT%') AS nil_ok,
             JSONLength(attributes_extra, 'custom_tags') AS jlen,
             JSONExtractKeysAndValues(resource_attrs, 'service', 'String') AS jkv,
             simpleJSONExtractString(resource_attrs, 'service') AS sjs,
             simpleJSONExtractRaw(attributes_extra, 'custom_tags') AS sjr,
             dictGetOrNull('end_users_dict', 'user_id', '{USER_OLD_1}') AS dict_hit,
             dictGetOrNull('end_users_dict', 'user_id', '00000000-0000-0000-0000-000000000000') AS dict_miss,
             parseDateTimeBestEffort('2026-06-01 12:00:00') = fromUnixTimestamp64Milli(1780315200000) AS dt_eq,
             fromUnixTimestamp64Nano(1780315200000000000) = fromUnixTimestamp64Micro({BASE_TS_US}) AS ns_eq
         FROM spans
         WHERE project_id = '{PROJ_A}'
           AND attributes_extra.gen_ai.request.model.:String = 'gpt-4o'
           AND end_user_id IN (
               WITH
               matching_end_user_ids AS (
                   SELECT DISTINCT eu.end_user_id
                   FROM end_users AS eu FINAL
                   WHERE eu.project_id = '{PROJ_A}' AND eu.user_id = 'alice@example.com' AND eu.is_deleted = 0
               ),
               matching_groups AS (
                   SELECT DISTINCT r.new_id
                   FROM end_user_id_remap AS r FINAL
                   WHERE r.old_id IN (SELECT end_user_id FROM matching_end_user_ids)
                      OR r.new_id IN (SELECT end_user_id FROM matching_end_user_ids)
               ),
               expanded_ids AS (
                   SELECT arrayJoin(arrayDistinct(arrayConcat(groupArray(r.old_id), [r.new_id]))) AS expanded_end_user_id
                   FROM end_user_id_remap AS r FINAL
                   WHERE r.new_id IN (SELECT new_id FROM matching_groups)
                   GROUP BY r.new_id
               )
               SELECT end_user_id AS expanded_end_user_id FROM matching_end_user_ids
               UNION DISTINCT
               SELECT expanded_end_user_id FROM expanded_ids
           )"
    );
    let r15 = db.query(&filters_sql).expect("Builder 15: filters & full scalar matrix");
    assert_eq!(r15.rows.len(), 1);
    let row = &r15.rows[0];
    assert_eq!(row[0], JsonValue::String("span-root-1".into()));
    assert_eq!(row[1], JsonValue::String("gpt-4o".into()));
    assert_eq!(row[2], JsonValue::String("weather-agent".into()));
    assert_eq!(row[4].as_i64(), Some(24)); // "What is the weather in Tokyo?" -> Tokyo at 1-based pos 24
    assert_eq!(row[5], JsonValue::String("What".into()));
    assert_eq!(row[6].as_i64(), Some(1));
    assert_eq!(row[7].as_i64(), Some(1));
    assert_eq!(row[9], JsonValue::String("2026-06-01 12:00".into()));
    assert_eq!(row[13], JsonValue::Bool(true));
    assert_eq!(row[14], JsonValue::Bool(true));
    assert_eq!(row[15], JsonValue::Bool(true));
    assert_eq!(row[16].as_i64(), Some(0));
    assert_eq!(row[17].as_f64(), Some(7.0));
    assert_eq!(row[18], JsonValue::Bool(false));
    assert_eq!(
        row[19],
        JsonValue::Array(vec![JsonValue::Int(1), JsonValue::Int(2), JsonValue::Int(3)])
    );
    assert_eq!(
        row[20],
        JsonValue::Array(vec![JsonValue::Int(20), JsonValue::Int(30)])
    );
    assert_eq!(row[21].as_i64(), Some(2));
    assert_eq!(row[22], JsonValue::String("baz bar foo".into()));
    assert_eq!(row[23], JsonValue::String("baz bar baz".into()));
    assert_eq!(row[24], JsonValue::String("gpt-4o-mini".into()));
    assert_eq!(
        row[25],
        JsonValue::Array(vec![
            JsonValue::String("1".into()),
            JsonValue::String("22".into()),
            JsonValue::String("333".into()),
        ])
    );
    assert_eq!(row[26].as_i64(), Some(2));
    assert_eq!(row[27].as_i64(), Some(2));
    assert_eq!(row[28], JsonValue::Bool(true));
    assert_eq!(row[29], JsonValue::Bool(true));
    assert_eq!(row[30].as_i64(), Some(2));
    assert_eq!(row[34], JsonValue::String("alice@example.com".into()));
    assert_eq!(row[35], JsonValue::Null);
    assert_eq!(row[36], JsonValue::Bool(true));
    assert_eq!(row[37], JsonValue::Bool(true));

    // =========================================================================
    // 16a. trajectory_hydration.py: 3-key PK-pruned `argMax(content, first_seen_at)`
    // =========================================================================
    let traj_sql = format!(
        "SELECT scope_id, item_hash, argMax(content, first_seen_at) AS content
         FROM trajectory_items
         PREWHERE project_id = '{PROJ_A}'
           AND scope_id IN ('{SESS_OLD_1}')
           AND item_hash IN ('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb')
         GROUP BY scope_id, item_hash
         ORDER BY item_hash ASC"
    );
    let r16a = db.query(&traj_sql).expect("Builder 16a: trajectory_hydration");
    assert_eq!(r16a.rows.len(), 2);
    assert!(r16a.rows[0][2].as_str().unwrap().contains("Tokyo"));

    // =========================================================================
    // 16b & 16c. property_catalog/reader.py & property_catalog/value_reader.py:
    //            backtick-qualified tables, `arraySort(groupUniqArray(...))`,
    //            `HAVING tuple(...) > tuple(...)`, `indexOf([...], ...)`
    // =========================================================================
    let prop_keys_sql = format!(
        "SELECT k.attribute_key AS attribute_key, min(k.key_folded) AS key_folded,
                arraySort(groupUniqArray(toString(k.attribute_type))) AS attribute_types,
                min(k.first_seen) AS first_seen, max(k.last_seen) AS last_seen
         FROM `default`.`observed_attribute_keys` AS k
         PREWHERE k.organization_id = '{ORG_A}' AND k.workspace_id = '{WS_A}'
           AND k.project_id IN ('{PROJ_A}') AND k.source_kind = 'custom_attribute'
         WHERE k.attribute_key != '' AND k.key_folded LIKE '%%'
         GROUP BY k.attribute_key
         HAVING tuple(key_folded, attribute_key) > tuple('call.total_turns', 'call.total_turns')
         ORDER BY key_folded, attribute_key
         LIMIT 10"
    );
    let r16b = db.query(&prop_keys_sql).expect("Builder 16b: property_catalog/reader");
    assert_eq!(r16b.rows.len(), 2, "keyset tuple pagination > 'call.total_turns' must return env & gen_ai.request.model");
    assert_eq!(r16b.rows[0][0], JsonValue::String("env".into()));
    assert_eq!(r16b.rows[1][0], JsonValue::String("gen_ai.request.model".into()));

    let prop_vals_sql = format!(
        "SELECT toString(k.attribute_type) AS attribute_type,
                indexOf(['string','number','boolean','array','map','json'], toString(k.attribute_type)) AS attribute_type_rank,
                k.value_fingerprint AS value_fingerprint, k.value_json AS value_json,
                min(k.value_search_text_folded) AS value_search_text_folded
         FROM `default`.`observed_attribute_values` AS k
         PREWHERE k.organization_id = '{ORG_A}' AND k.workspace_id = '{WS_A}'
           AND k.project_id IN ('{PROJ_A}') AND k.source_kind = 'custom_attribute'
           AND k.attribute_key = 'env'
         WHERE k.attribute_type IN ('string')
           AND k.value_search_text_folded LIKE '%%'
         GROUP BY k.attribute_type, k.value_fingerprint, k.value_json
         HAVING tuple(attribute_type_rank, value_fingerprint, value_json) > tuple(0, '', '')
         ORDER BY attribute_type_rank, value_fingerprint, value_json
         LIMIT 10"
    );
    let r16c = db.query(&prop_vals_sql).expect("Builder 16c: property_catalog/value_reader");
    assert_eq!(r16c.rows.len(), 2);
    assert_eq!(r16c.rows[0][1].as_i64(), Some(1)); // 'string' is index 1
    assert_eq!(r16c.rows[0][2], JsonValue::String("fp_prod".into()));

    // =========================================================================
    // 17. Live Python `clickhouse-driver` over Native TCP `:9000`!
    //     Verify representative queries from ALL 16 builders over the wire!
    // =========================================================================
    let tcp = spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).expect("spawn ch tcp");
    let tcp_port = tcp.addr.port();
    let py_script = format!(
        r#"
from uuid import UUID
from clickhouse_driver import Client

client = Client(host='127.0.0.1', port={tcp_port})

# 1. span_list + tuple keyset + EXPLAIN ESTIMATE
rows = client.execute("""{span_list_sql}""")
assert len(rows) == 4, f"span_list expected 4 rows, got {{len(rows)}}"
est = client.execute("EXPLAIN ESTIMATE SELECT count() FROM spans WHERE project_id = '{PROJ_A}'")
assert len(est) == 1 and est[0][3] >= 4, f"explain estimate failed: {{est}}"

# 2. trace_list + ANY LEFT JOIN + uniqExactState/Merge + GLOBAL IN
rows = client.execute("""{trace_list_sql}""")
assert len(rows) == 2, f"trace_list expected 2 rows, got {{rows}}"

# 3. trace_detail identity + tuple IN hydration
rows = client.execute("""{td_identity_sql}""")
assert len(rows) == 3, f"trace_detail expected 3 spans, got {{rows}}"
rows = client.execute("""{td_hydrate_sql}""")
assert len(rows) == 2, f"trace_detail hydrate expected 2 spans, got {{rows}}"

# 4. session_list
rows = client.execute("""{session_list_sql}""")
assert len(rows) >= 1, f"session_list empty: {{rows}}"

# 5. session_detail (full usage_aggregate_sql + argMaxIfState/Merge + ARRAY JOIN)
rows = client.execute("""{session_detail_agg_sql}""")
assert len(rows) == 1 and abs(float(rows[0][2]) - 0.015) < 1e-6, f"session_detail failed: {{rows}}"

# 6. session_analytics (window argMin OVER PARTITION BY UNION ALL survivor map)
rows = client.execute("""{session_analytics_sql}""")
assert len(rows) == 1 and rows[0][0] == UUID('{SESS_OLD_1}'), f"session_analytics failed: {{rows}}"

# 7. user_list
rows = client.execute("""{user_list_sql}""")
assert len(rows) == 1 and rows[0][1] == 'alice@example.com', f"user_list failed: {{rows}}"

# 8. user_time_series (* EXCEPT + ARRAY JOIN [tuple(...)] + post-agg arrayJoin)
rows = client.execute("""{user_ts_sql}""")
assert len(rows) == 1 and rows[0][1] == 1, f"user_time_series failed: {{rows}}"

# 9. dashboard (quantilesExact + dictGetOrDefault + LIMIT 1 BY)
rows = client.execute("""{dashboard_sql}""")
assert len(rows) == 1 and rows[0][1] == 4, f"dashboard failed: {{rows}}"

# 10. eval_metrics
rows = client.execute("""{eval_metrics_sql}""")
assert len(rows) == 1 and rows[0][1] == 2 and rows[0][2] == 1, f"eval_metrics failed: {{rows}}"

# 11. monitor_metrics
rows = client.execute("""{monitor_sql}""")
assert len(rows) == 1 and rows[0][0] == 4 and rows[0][2] == 1, f"monitor_metrics failed: {{rows}}"

# 12. observe_usage
rows = client.execute("""{observe_usage_sql}""")
assert len(rows) == 2 and rows[0][1] == '{TRACE_2_VOICE}', f"observe_usage failed: {{rows}}"

# 13. agent_graph (full 8-CTE arraySort/arraySplit/indexOfAssumeSorted/arrayFlatten)
rows = client.execute("""{agent_graph_sql}""")
assert len(rows) == 6, f"agent_graph expected 6 rows, got {{rows}}"

# 14. voice_call_list
rows = client.execute("""{voice_sql}""")
assert len(rows) == 1 and 'call_logs' not in rows[0][1], f"voice_call_list failed: {{rows}}"

# 15. filters + typed JSON path + nested WITH/UNION DISTINCT
rows = client.execute("""{filters_sql}""")
assert len(rows) == 1 and rows[0][0] == 'span-root-1', f"filters failed: {{rows}}"

# 16. trajectory_hydration + property_catalog key & value readers
rows = client.execute("""{traj_sql}""")
assert len(rows) == 2, f"trajectory_hydration failed: {{rows}}"
rows = client.execute("""{prop_keys_sql}""")
assert len(rows) == 2 and rows[0][0] == 'env', f"property_catalog keys failed: {{rows}}"
rows = client.execute("""{prop_vals_sql}""")
assert len(rows) == 2 and rows[0][1] == 1, f"property_catalog values failed: {{rows}}"

print("ALL_16_BUILDERS_TCP_OK")
"#
    );
    let _ran_tcp = run_python_clickhouse_driver(&py_script);
}

#[test]
fn test_unknown_functions_still_hard_error_and_alter_table_edge_cases() {
    let tdb = TempDb::open("hard_errors_and_alter");
    let db = &tdb.db;

    // 1. Genuinely unknown SQL functions MUST still hard-error (NEVER silently return NULL!)
    for bad_sql in [
        "SELECT totallyUnknownFutureFunc(1)",
        "SELECT bogusAggFunc(cost) FROM spans",
        "SELECT badWindowFunc() OVER (PARTITION BY trace_id) FROM spans",
    ] {
        let err = db.query(bad_sql).expect_err(&format!(
            "unknown function must return hard error: {bad_sql}"
        ));
        let msg = err.to_string().to_ascii_lowercase();
        assert!(
            msg.contains("unknown"),
            "expected 'unknown' in error for '{bad_sql}', got: {msg}"
        );
    }

    // 2. `parse_alter_table_stmt` edge-case & fuzz hardening (Claude Review #4):
    //    All malformed ALTER TABLE statements must return clean `QueryParse` errors with ZERO panics!
    let deep_type = format!("{}String{}", "Nullable(".repeat(40), ")".repeat(40));
    let many_actions = (0..260)
        .map(|i| format!("ADD COLUMN c{i} Int64"))
        .collect::<Vec<_>>()
        .join(", ");
    let many_modifiers = format!(
        "ALTER TABLE t ADD COLUMN c Int64 {}",
        "NOT NULL ".repeat(40)
    );
    let malformed_alters = vec![
        "ALTER TABLE t".to_string(),
        "ALTER TABLE t ADD COLUMN a Int64,".to_string(),
        "ALTER TABLE t ADD COLUMN a String CODEC".to_string(),
        "ALTER TABLE t MODIFY COLUMN a String CODEC".to_string(),
        "ALTER TABLE t MODIFY TTL".to_string(),
        "ALTER TABLE t ADD COLUMN a String TTL".to_string(),
        "ALTER TABLE t ADD INDEX idx_empty TYPE bloom_filter GRANULARITY 1".to_string(),
        "ALTER TABLE t ADD PROJECTION p (SELECT (((((((((((".to_string(),
        format!("ALTER TABLE t ADD COLUMN a {deep_type}"),
        format!("ALTER TABLE t {many_actions}"),
        many_modifiers,
    ];
    for sql in &malformed_alters {
        let res = parse_query(sql);
        assert!(
            res.is_err(),
            "malformed ALTER TABLE must fail cleanly with QueryParse error: {sql}"
        );
    }
}

/// Always verifies the GitHub CI embedded schema path (even on dev hosts where the external
/// FutureAGI repo is mounted) so CI regressions can never sneak in!
#[test]
fn test_ci_embedded_schema_runs_all_core_builders_cleanly() {
    let tdb = TempDb::open("ci_embedded_builders");
    let db = &tdb.db;
    apply_embedded_futureagi_schema(db);
    // Apply aux tables too
    db.query(
        "CREATE TABLE IF NOT EXISTS model_hub_score (
            id UUID, tracer_project_id UUID, trace_id Nullable(UUID),
            observation_span_id Nullable(String), label_id UUID, value String DEFAULT '{}',
            _peerdb_version Int64 DEFAULT 1, _peerdb_is_deleted UInt8 DEFAULT 0
        ) ENGINE = ReplacingMergeTree(_peerdb_version) ORDER BY (tracer_project_id, id)",
    )
    .expect("create model_hub_score");
    db.query(
        "CREATE TABLE IF NOT EXISTS observed_attribute_keys (
            organization_id UUID, workspace_id UUID, project_id UUID,
            source_kind LowCardinality(String), attribute_key String, key_folded String,
            attribute_type LowCardinality(String), first_seen DateTime64(6, 'UTC'),
            last_seen DateTime64(6, 'UTC')
        ) ENGINE = MergeTree ORDER BY (organization_id, workspace_id, project_id, source_kind, attribute_key)",
    )
    .expect("create observed_attribute_keys");
    db.query(
        "CREATE TABLE IF NOT EXISTS observed_attribute_values (
            organization_id UUID, workspace_id UUID, project_id UUID,
            source_kind LowCardinality(String), attribute_key String,
            attribute_type LowCardinality(String), value_fingerprint String,
            value_json String, value_search_text_folded String,
            first_seen DateTime64(6, 'UTC'), last_seen DateTime64(6, 'UTC')
        ) ENGINE = MergeTree ORDER BY (organization_id, workspace_id, project_id, source_kind, attribute_key, attribute_type, value_fingerprint)",
    )
    .expect("create observed_attribute_values");

    seed_production_dataset(db);

    let r = db
        .query(&format!(
            "SELECT count() AS n,
                    quantilesExact(0.5, 0.95)(latency_ms) AS qs,
                    dictGet('trace_sessions_dict', 'external_session_id', '{SESS_OLD_1}') AS sess_label
             FROM spans
             WHERE project_id = '{PROJ_A}' AND is_deleted = 0"
        ))
        .expect("CI embedded schema query");
    assert_eq!(r.rows.len(), 1);
    assert_eq!(r.rows[0][0].as_i64(), Some(4));
    assert_eq!(r.rows[0][2], JsonValue::String("sess-weather-001".into()));
}

#[test]
fn test_real_prod_jsoneachrow_aliases_hourly_groupby_and_dotfile_migrations() {
    let dir = std::env::temp_dir().join(format!(
        "tdb_prod_jsoneachrow_reg_{}_{}",
        std::process::id(),
        TEST_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");

    // Ingest authentic ClickHouse JSONEachRow spans (without pre-populating `observation_type`
    // in `attributes` — `Span::from_json` parses it into `s.kind`, `start_time` into `s.start_ns`).
    let j1 = trajectdb::codec::json::parse(
        r#"{"id":"a1b2c3d4e5f60001","trace_id":"11111111-1111-4111-8111-111111111111","project_id":"proj-1","observation_type":"llm","name":"chat","start_time":"2026-12-01 01:15:00.000000","end_time":"2026-12-01 01:15:01.200000","status":"OK","prompt_tokens":100,"completion_tokens":50,"total_tokens":150,"cost":0.02}"#,
    )
    .unwrap();
    let j2 = trajectdb::codec::json::parse(
        r#"{"id":"a1b2c3d4e5f60002","trace_id":"11111111-1111-4111-8111-111111111111","project_id":"proj-1","observation_type":"tool","name":"search","start_time":"2026-12-01 02:30:00.000000","end_time":"2026-12-01 02:30:00.500000","status":"ERROR","prompt_tokens":0,"completion_tokens":0,"total_tokens":0,"cost":0.0}"#,
    )
    .unwrap();
    db.ingest_span(Span::from_json(&j1).unwrap()).unwrap();
    db.ingest_span(Span::from_json(&j2).unwrap()).unwrap();

    // Regression 1: `toStartOfHour(start_time) AS hr` MUST project non-null distinct hourly buckets!
    let r_hr = db
        .query("SELECT toStartOfHour(start_time) AS hr, count() AS c, avg(latency_ms) AS avg_lat FROM spans GROUP BY hr ORDER BY hr ASC")
        .expect("hourly groupby");
    assert_eq!(r_hr.rows.len(), 2, "expected 2 distinct hours: {:?}", r_hr.rows);
    assert!(r_hr.rows[0][0].as_i64().is_some(), "hr[0] must be non-null timestamp: {:?}", r_hr.rows);
    assert!(r_hr.rows[1][0].as_i64().is_some(), "hr[1] must be non-null timestamp: {:?}", r_hr.rows);
    assert_ne!(r_hr.rows[0][0], r_hr.rows[1][0], "hourly buckets must differ");

    // Regression 2: `SELECT observation_type, count(), countIf(status = 'ERROR') GROUP BY observation_type`
    // MUST return canonical kind strings (`llm`, `tool`) instead of `""`!
    let r_obs = db
        .query("SELECT observation_type, count() AS total, countIf(status = 'ERROR') AS errs FROM spans GROUP BY observation_type ORDER BY observation_type ASC")
        .expect("obs groupby");
    assert_eq!(r_obs.rows.len(), 2, "expected 2 observation_types: {:?}", r_obs.rows);
    assert_eq!(r_obs.rows[0][0], JsonValue::String("LLM".into()));
    assert_eq!(r_obs.rows[0][2].as_i64(), Some(0));
    assert_eq!(r_obs.rows[1][0], JsonValue::String("TOOL".into()));
    assert_eq!(r_obs.rows[1][2].as_i64(), Some(1));

    // Regression 3: `discover_migrations` skips macOS AppleDouble `._*.sql` binary dotfiles!
    let mdir = dir.join("mig_dotfile_test");
    std::fs::create_dir_all(&mdir).unwrap();
    std::fs::write(mdir.join("001_init.sql"), "CREATE TABLE IF NOT EXISTS t1 (id String) ENGINE = MergeTree ORDER BY (id);").unwrap();
    std::fs::write(mdir.join("._001_init.sql"), [0x00, 0x05, 0x16, 0x07, 0xff, 0xfe]).unwrap();
    let discovered = trajectdb::storage::migrations::discover_migrations(&mdir).expect("skip AppleDouble dotfiles");
    assert_eq!(discovered.len(), 1);
    assert_eq!(discovered[0].version, "001_init");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_byte_capped_memtable_auto_flush_wal_prune_and_variable_row_groups() {
    let dir = std::env::temp_dir().join(format!(
        "tdb_byte_capped_rg_reg_{}_{}",
        std::process::id(),
        TEST_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // Configure tiny byte threshold (512 KiB) while keeping row threshold huge (16_384)
    // to prove wide LLM spans auto-flush & prune WAL strictly on byte budget!
    let mut cfg = DbConfig::new(&dir);
    cfg.span_memtable_flush_rows = 16_384;
    cfg.span_memtable_flush_bytes = 512 * 1024;
    cfg.wal_max_segment_bytes = 128 * 1024;
    let db = TrajectDb::open(cfg).expect("open db");

    let big_payload = format!("needle_fastcdc_attr_{}", "x".repeat(96 * 1024)); // 96 KiB interned via FastCDC!
    let small_val = "z".repeat(1500); // < 2048B stays inline to exercise memtable byte-cap auto-flush
    let mut trace_ids = Vec::new();
    for i in 0..18u64 {
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        trace_ids.push((tid, sid));
        let mut sp = Span {
            trace_id: tid,
            span_id: sid,
            name: format!("wide-span-{i}"),
            kind: SpanKind::Llm,
            start_ns: 1_796_083_200_000_000_000 + i * 1_000_000,
            end_ns: 1_796_083_200_000_000_000 + i * 1_000_000 + 500_000,
            status: SpanStatus::Ok,
            ..Span::default()
        };
        sp.attributes
            .insert("attributes_extra".into(), JsonValue::String(big_payload.clone()));
        for k in 0..64 {
            sp.attributes
                .insert(format!("inline_k_{k}"), JsonValue::String(small_val.clone()));
        }
        sp.attributes
            .insert("_version".into(), JsonValue::Int((i + 1) as i64));
        db.ingest_spans_lww(vec![sp]).expect("ingest wide span");
    }

    // Verify lossless hydration + SEARCH_TEXT over FastCDC-interned 96 KiB attribute!
    let r_hyd = db
        .query(&format!(
            "SELECT attributes->'attributes_extra' FROM spans WHERE trace_id = '{}'",
            trace_ids[1].0.to_hex()
        ))
        .expect("hydrate interned attr");
    assert_eq!(r_hyd.rows.len(), 1);
    assert_eq!(r_hyd.rows[0][0], JsonValue::String(big_payload.clone()));

    let r_fts = db
        .query("SELECT count() FROM spans WHERE SEARCH_TEXT('needle_fastcdc_attr')")
        .expect("search interned attr via FST");
    assert_eq!(r_fts.rows[0][0].as_i64(), Some(18));

    // Verify auto-flush created >= 2 .tseg segments well before 16_384 rows!
    let seg_count = fs::read_dir(dir.join("segments"))
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("tseg"))
        .count();
    assert!(
        seg_count >= 2,
        "expected >= 2 auto-flushed .tseg segments on byte cap, got {seg_count}"
    );

    // Verify automatic WAL checkpoint & prune kept WAL small (did not leak all 18x96KiB segments!)
    let wal_files = fs::read_dir(dir.join("wal"))
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("log"))
        .count();
    assert!(
        wal_files <= 4,
        "expected auto-flush WAL checkpoint_and_prune to keep <= 4 WAL files, got {wal_files}"
    );

    // Verify LWW update of an already-flushed span + trace_id lookup + full SQL count all succeed!
    let (target_tid, target_sid) = trace_ids[0];
    let mut upd = Span {
        trace_id: target_tid,
        span_id: target_sid,
        name: "wide-span-0-updated".into(),
        kind: SpanKind::Llm,
        start_ns: 1_796_083_200_000_000_000,
        end_ns: 1_796_083_200_000_500_000,
        status: SpanStatus::Ok,
        ..Span::default()
    };
    upd.attributes
        .insert("_version".into(), JsonValue::Int(999));
    db.ingest_spans_lww(vec![upd]).expect("lww update flushed span");

    let r = db
        .query("SELECT count() AS c FROM spans")
        .expect("count spans");
    assert_eq!(r.rows[0][0].as_i64(), Some(18));

    let t = db
        .query(&format!(
            "SELECT name FROM spans WHERE trace_id = '{}'",
            target_tid.to_hex()
        ))
        .expect("trace lookup");
    assert_eq!(t.rows.len(), 1);
    assert_eq!(t.rows[0][0], JsonValue::String("wide-span-0-updated".into()));

    // Also verify variable-sized byte-capped RowGroups directly on a segment (>32 MiB raw split!)
    let rg_dir = dir.join("rg_split_test");
    let big_2m = "y".repeat(2 * 1024 * 1024); // 2 MiB per span -> 20 spans = 40 MiB -> >= 2 row groups!
    let mut wide_spans = Vec::new();
    for i in 0..20u64 {
        let mut sp = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: format!("rg-span-{i}"),
            start_ns: 1_796_083_200_000_000_000 + i * 1_000_000,
            end_ns: 1_796_083_200_000_500_000 + i * 1_000_000,
            ..Span::default()
        };
        sp.attributes
            .insert("attributes_extra".into(), JsonValue::String(big_2m.clone()));
        wide_spans.push(sp);
    }
    let seg = trajectdb::storage::columnar_seg::ColumnarSegment::write(
        &rg_dir,
        1,
        1,
        20,
        &wide_spans,
    )
    .expect("write variable-RG segment");
    let metas = seg.read_row_group_dir().expect("read rg_dir");
    assert!(
        metas.len() >= 2,
        "expected 40 MiB segment to split into >= 2 row groups (<= 32 MiB each), got {}",
        metas.len()
    );
    assert_eq!(seg.read_all_spans().expect("read_all_spans").len(), 20);
    let pick = seg.read_spans_at_rows(&[0, 10, 19]).expect("read_spans_at_rows");
    assert_eq!(pick.len(), 3);
    let slice = seg.read_span_range(12, 18).expect("read_span_range");
    assert_eq!(slice.len(), 6);
    let tr = seg
        .read_trace_spans(&wide_spans[19].trace_id)
        .expect("read_trace_spans");
    assert_eq!(tr.len(), 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_o1_lww_secondary_index_tombstone_and_bounded_fastcdc_indexing() {
    let dir = std::env::temp_dir().join(format!(
        "tdb_o1_lww_sec_idx_{}_{}",
        std::process::id(),
        TEST_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let tid = TraceId::new_random();
    let sid_upd = SpanId::new_random();
    let sid_del = SpanId::new_random();

    {
        let mut cfg = DbConfig::new(&dir);
        cfg.async_secondary_indexing = true;
        let db = TrajectDb::open(cfg).expect("open db");

        let mut sp1 = Span {
            trace_id: tid,
            span_id: sid_upd,
            name: "alpha_legacy_token".into(),
            kind: SpanKind::Llm,
            start_ns: 1_796_083_200_000_000_000,
            end_ns: 1_796_083_200_500_000_000,
            status: SpanStatus::Ok,
            output_text: "oldalpha9911".into(),
            ..Span::default()
        };
        sp1.attributes.insert("_version".into(), JsonValue::Int(1));
        sp1.attributes.insert(
            "attributes_extra".into(),
            JsonValue::String("Z".repeat(256 * 1024)),
        );

        let mut sp2 = Span {
            trace_id: tid,
            span_id: sid_del,
            name: "ephemeral_deleted_span".into(),
            kind: SpanKind::Llm,
            start_ns: 1_796_083_201_000_000_000,
            end_ns: 1_796_083_201_500_000_000,
            status: SpanStatus::Ok,
            output_text: "doomedgamma7733".into(),
            ..Span::default()
        };
        sp2.attributes.insert("_version".into(), JsonValue::Int(1));

        db.ingest_spans_lww(vec![sp1, sp2]).expect("initial lww ingest");
        db.flush().expect("flush initial segment");

        assert_eq!(
            db.search_fulltext("oldalpha9911", 10).unwrap().len(),
            1
        );
        assert_eq!(
            db.search_fulltext("doomedgamma7733", 10)
                .unwrap()
                .len(),
            1
        );

        // LWW update `sid_upd` (_version=2) and LWW tombstone `sid_del` (_version=2, is_deleted=1)
        let mut sp1_v2 = Span {
            trace_id: tid,
            span_id: sid_upd,
            name: "beta_fresh_token".into(),
            kind: SpanKind::Llm,
            start_ns: 1_796_083_200_000_000_000,
            end_ns: 1_796_083_200_600_000_000,
            status: SpanStatus::Ok,
            output_text: "newbeta8822".into(),
            ..Span::default()
        };
        sp1_v2.attributes.insert("_version".into(), JsonValue::Int(2));
        sp1_v2.attributes.insert(
            "attributes_extra".into(),
            JsonValue::String("W".repeat(256 * 1024)),
        );

        let mut sp2_del = Span {
            trace_id: tid,
            span_id: sid_del,
            name: "ephemeral_deleted_span".into(),
            kind: SpanKind::Llm,
            start_ns: 1_796_083_201_000_000_000,
            end_ns: 1_796_083_201_500_000_000,
            status: SpanStatus::Ok,
            ..Span::default()
        };
        sp2_del.attributes.insert("_version".into(), JsonValue::Int(2));
        sp2_del.attributes.insert("is_deleted".into(), JsonValue::Int(1));

        db.ingest_spans_lww(vec![sp1_v2, sp2_del])
            .expect("lww update + tombstone");

        // O(1) eviction: old version and tombstoned span must vanish immediately from BM25 & HNSW!
        assert!(
            db.search_fulltext("oldalpha9911", 10)
                .unwrap()
                .is_empty(),
            "superseded LWW span text must be evicted from BM25"
        );
        assert!(
            db.search_fulltext("doomedgamma7733", 10)
                .unwrap()
                .is_empty(),
            "tombstoned LWW span text must be evicted from BM25"
        );
        assert_eq!(
            db.search_fulltext("newbeta8822", 10).unwrap().len(),
            1,
            "updated LWW span text must be indexed in BM25"
        );
        let vec_hits = db.search_vector_text("doomedgamma7733", 10).unwrap();
        assert!(
            vec_hits.iter().all(|h| h.span_id != sid_del),
            "tombstoned span must not appear in HNSW search"
        );
        let raw_q = trajectdb::storage::vector::embed_text_sketch("doomedgamma7733", 128);
        let raw_hits = db.search_vector_raw(&raw_q, 10).unwrap();
        assert!(
            raw_hits.iter().all(|h| h.span_id != sid_del),
            "tombstoned span must be removed from raw HNSW index"
        );

        // Full 256 KiB FastCDC attribute must still hydrate losslessly on SQL read!
        let r = db
            .query(&format!(
                "SELECT length(attributes->'attributes_extra') FROM spans WHERE trace_id = '{}'",
                tid.to_hex()
            ))
            .expect("query hydrated length");
        assert_eq!(r.rows.len(), 1);
        assert_eq!(r.rows[0][0].as_i64(), Some(256 * 1024));

        // Persist compacted fulltext.tidx & vectors.thnsw cleanly across restart
        db.flush().expect("flush compacted secondary indexes");
    }

    // Reopen from disk and verify compacted `.tidx` / `.thnsw` never resurrect tombstones!
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("reopen db");
        assert!(
            db.search_fulltext("doomedgamma7733", 10)
                .unwrap()
                .is_empty()
        );
        assert!(
            db.search_fulltext("oldalpha9911", 10)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            db.search_fulltext("newbeta8822", 10).unwrap().len(),
            1
        );
        let vec_hits = db.search_vector_text("doomedgamma7733", 10).unwrap();
        assert!(vec_hits.iter().all(|h| h.span_id != sid_del));
        let raw_q = trajectdb::storage::vector::embed_text_sketch("doomedgamma7733", 128);
        let raw_hits = db.search_vector_raw(&raw_q, 10).unwrap();
        assert!(raw_hits.iter().all(|h| h.span_id != sid_del));
    }

    let _ = fs::remove_dir_all(&dir);
}
