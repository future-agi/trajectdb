#[path = "linked_span_rls/fixtures.rs"]
mod fixtures;

use std::sync::Arc;

use fixtures::{CountingStore, Dir, autocomplete, roles, score, span};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::error::Result;
use trajectdb::model::eval::{DatasetSnapshot, Experiment};
use trajectdb::model::ids::TraceId;
use trajectdb::model::rl::RlSignal;
use trajectdb::multimodal::stream::MediaTrack;
use trajectdb::multimodal::voice::{VoiceSession, VoiceTurn};
use trajectdb::multimodal::{ComputerAction, MediaAsset};
use trajectdb::robotics::{PlanGraph, SensorFrame};
use trajectdb::server::http::HttpRequest;
use trajectdb::server::routes::handle_request;
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::storage::stateless_ingest::{StatelessS3Config, StatelessS3ServerEngine};
use trajectdb::{DbConfig, TrajectDb};

#[test]
fn linked_visibility_and_catalog_pruning() -> Result<()> {
    for (remote, versioned) in [(false, false), (false, true), (true, false), (true, true)] {
        let dir = Dir::default();
        let mut db = TrajectDb::open(DbConfig::new(dir.0.join("db")))?;
        let a = TraceId([0xab; 16]);
        let g = TraceId([2; 16]);
        let m = TraceId([3; 16]);
        let populate = |db: &TrajectDb| -> Result<()> {
            let mut first = span(a, 1, "acme");
            if versioned {
                first.attributes.insert("_version".into(), JsonValue::Int(1));
            }
            db.ingest_spans(vec![first, span(m, 2, "acme")])?;
            db.flush()?;
            db.ingest_spans(vec![span(g, 1, "globex"), span(m, 3, "globex")])?;
            db.flush()
        };
        // The replay-plan writer loads local spans. Create the checkpoints before
        // switching to committed remote segments for the stateless read cases.
        populate(&db)?;
        for trace_id in [a, g, m] {
            db.create_replay_plan(&trace_id, 0)?;
        }
        if remote {
            let cfg = StatelessS3Config::new("linked", dir.0.join("cache"));
            db.attach_stateless_s3(Arc::new(StatelessS3ServerEngine::new(
                Arc::new(InMemoryObjectStore::new()), cfg, None,
            )?));
            populate(&db)?;
        }
        let scores = vec![
            score(a, None, "a_trace"), score(a, Some(1), "a_span"),
            score(g, None, "g_trace"), score(g, Some(1), "g_span"),
            score(m, None, "m_trace"), score(m, Some(2), "m_acme"), score(m, Some(3), "m_globex"),
        ];
        for s in &scores {
            let sid = s.span_id.map(|id| id.to_hex()).unwrap_or_default();
            let row = json::parse(&format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","asset_id":"{name}","action_id":"{name}","turn_id":"{name}"}}"#,
                tid = s.trace_id.to_hex(), name = s.name,
            ))?;
            db.put_media_blob(s.name.as_bytes(), MediaAsset::from_json(&row)?)?;
            db.put_computer_action(ComputerAction::from_json(&row)?)?;
            db.put_voice_turn(VoiceTurn::from_json(&row)?)?;
        }
        db.put_scores(scores)?;
        for trace_id in [a, g, m] {
            db.put_rl_signal(RlSignal {
                trace_id,
                signal_id: trace_id.to_hex(),
                ..RlSignal::default()
            })?;
            let row = json::parse(&format!(r#"{{"trace_id":"{}"}}"#, trace_id.to_hex()))?;
            db.put_sensor_frame(SensorFrame::from_json(&row)?)?;
            db.put_plan(PlanGraph::from_json(&row)?)?;
            db.put_voice_session(VoiceSession::from_json(&row)?)?;
            db.create_media_track(MediaTrack::from_json(&row)?)?;
        }
        let data = json::parse(&format!(
            r#"{{"name":"sample","items":[{{"source_trace_id":"{}"}},{{"source_trace_id":"{}"}},{{"source_trace_id":"{}"}}]}}"#,
            a.to_hex(), g.to_hex(), m.to_hex(),
        ))?;
        db.put_dataset(DatasetSnapshot::from_json(&data)?)?;
        for tenant in ["acme", "globex"] {
            let data = json::parse(&format!(r#"{{"name":"{tenant}"}}"#))?;
            db.put_experiment(Experiment::from_json(&data)?)?;
        }
        roles(&db)?;
        let reader = |sql: &str| db.query_as_role(sql, Some("tenant_reader"));
        for sql in [
            "SELECT name FROM scores ORDER BY name",
            "SELECT asset_id FROM media_assets ORDER BY asset_id",
            "SELECT action_id FROM computer_actions ORDER BY action_id",
            "SELECT turn_id FROM voice_turns ORDER BY turn_id",
        ] {
            assert_eq!(db.query_as_role(sql, Some("owner_su"))?.rows.len(), 7, "{sql}");
            assert_eq!(reader(sql)?.rows, ["a_span", "a_trace", "m_acme"].map(|s| {
                vec![JsonValue::String(s.into())]
            }), "{sql}");
        }
        let point = format!("SELECT name FROM scores WHERE trace_id = '{}'", a.to_hex());
        assert_eq!(reader(&point)?.rows.len(), 2);
        for sql in [
            "SELECT trace_id FROM rl_signals",
            "SELECT trace_id FROM checkpoints",
            "SELECT trace_id FROM sensor_frames",
            "SELECT trace_id FROM plans",
            "SELECT trace_id FROM voice_sessions",
            "SELECT trace_id FROM media_tracks",
            "SELECT source_trace_id FROM dataset('sample')",
        ] {
            assert_eq!(db.query_as_role(sql, Some("owner_su"))?.rows.len(), 3, "{sql}");
            assert_eq!(reader(sql)?.rows, vec![vec![JsonValue::String(a.to_hex())]], "{sql}");
        }
        assert_eq!(
            reader("SELECT experiment_id FROM experiments")?.rows,
            vec![vec![JsonValue::String("acme".into())]]
        );
        let cat = reader("SELECT attr_key FROM attribute_catalog")?;
        if !remote && !versioned {
            // A trace spans both projects, but only the tenant's segment
            // is needed for a non-versioned catalog.
            assert_eq!(cat.segments_scanned, 1);
            assert_eq!(cat.segments_pruned, 1);
        }
        let own = autocomplete(&db, "ll");
        assert_eq!(own.status, 200);
        assert!(String::from_utf8_lossy(&own.body).contains("llm.model_name"));
        let other = autocomplete(&db, "globex");
        assert_eq!(other.status, 200);
        assert!(!String::from_utf8_lossy(&other.body).contains("globex_internal_key"));
        let partial = autocomplete(&db, "&table=scores&column=unfinished_col");
        assert_eq!(partial.status, 200);
        let body = json::parse(&String::from_utf8_lossy(&partial.body))?;
        for key in ["tables", "columns", "attributes"] {
            assert!(body.get(key).and_then(JsonValue::as_array).is_some_and(|v| !v.is_empty()), "{key}");
        }
        assert_eq!(body.get("values"), Some(&JsonValue::Array(Vec::new())));
        if let Some(engine) = db.stateless_s3() {
            // The winning versions carry neither the requested experiment nor
            // the old attribute. They still have to supersede the earlier rows.
            let mut removed = span(a, 1, "acme");
            removed.attributes.insert("is_deleted".into(), JsonValue::Bool(true));
            let mut moved = span(m, 2, "acme");
            for sp in [&mut removed, &mut moved] {
                sp.experiment_id = "new_run".into();
                sp.attributes.remove("llm.model_name");
                sp.attributes.insert("_version".into(), JsonValue::Int(2));
            }
            engine.ingest_sync(vec![removed, moved])?;
            assert!(reader(&point)?.rows.is_empty());
            assert!(reader("SELECT experiment_id FROM experiments")?.rows.is_empty());
            let result = reader("SELECT attr_key FROM attribute_catalog WHERE attr_key = 'llm.model_name'")?;
            assert!(result.rows.is_empty());
        }
    }
    Ok(())
}

#[test]
fn link_prefilter_matches_sql_id_semantics() -> Result<()> {
    let dir = Dir::default();
    let db = TrajectDb::open(DbConfig::new(&dir.0))?;
    let id = TraceId([0xab; 16]);
    let mut raw = span(id, 2, "acme");
    raw.set_raw_ids(Some("run-A"), Some("step-A"), None);
    let mut raw_score = score(id, None, "raw");
    raw_score.set_raw_ids(Some("run-A"), Some("step-A"));
    db.ingest_spans(vec![span(id, 1, "acme"), raw])?;
    db.put_score(raw_score)?;
    db.put_rl_signal(RlSignal { trace_id: id, signal_id: "signal".into(), ..RlSignal::default() })?;
    roles(&db)?;
    for (sql, expected) in [
        ("SELECT trace_id FROM rl_signals WHERE trace_id = 'ABABABABABABABABABABABABABABABAB'", 1),
        ("SELECT trace_id FROM rl_signals WHERE 'abababab-abab-abab-abab-abababababab' = trace_id", 1),
        ("SELECT trace_id FROM rl_signals WHERE trace_id = 'run-A'", 0),
        ("SELECT signal_id AS span_id FROM rl_signals WHERE span_id = 'signal'", 1),
        ("SELECT name FROM scores WHERE trace_id = 'run-A' AND span_id = 'step-A'", 1),
        ("SELECT name FROM scores WHERE span_id = 'step-a'", 0),
    ] {
        let control = db.query_as_role(sql, Some("owner_su"))?.rows;
        assert_eq!(control.len(), expected, "{sql}");
        assert_eq!(db.query_as_role(sql, Some("tenant_reader"))?.rows, control, "{sql}");
        assert_eq!(db.query_as_role_clickhouse_dialect(sql, Some("tenant_reader"))?.rows, control, "{sql}");
    }
    Ok(())
}

#[test]
fn single_scope_catalog_fits_a_compact_key_budget() -> Result<()> {
    for (remote, versioned) in [(false, false), (false, true), (true, false)] {
        let dir = Dir::default();
        let mut cfg = DbConfig::new(dir.0.join("db"));
        // Full keys alone would exceed either budget. All sources here are
        // complete, so resolving versions shouldn't need a second trace set.
        cfg.max_query_memory_bytes = if remote || versioned { 150 * 1024 } else { 80 * 1024 };
        let mut db = TrajectDb::open(cfg)?;
        if remote {
            let cfg = StatelessS3Config::new("compact", dir.0.join("cache"));
            db.attach_stateless_s3(Arc::new(StatelessS3ServerEngine::new(
                Arc::new(InMemoryObjectStore::new()), cfg, None,
            )?));
        }
        let mut batch: Vec<_> = (1..=1024u128)
            .map(|n| span(TraceId(n.to_be_bytes()), 1, "acme"))
            .collect();
        if versioned {
            batch[0].attributes.insert("_version".into(), JsonValue::Int(1));
        }
        // Bound each encoded frame independently of the retained key budget.
        // Both local and stateless scans charge compressed and decoded bytes.
        for chunk in batch.chunks(32) {
            db.ingest_spans(chunk.to_vec())?;
            db.flush()?;
        }
        roles(&db)?;
        let cat = db.query_as_role(
            "SELECT non_null_rows FROM attribute_catalog WHERE attr_key = 'llm.model_name'",
            Some("tenant_reader"),
        )?;
        assert_eq!(cat.rows, vec![vec![JsonValue::Int(1024)]]);
        let response = autocomplete(&db, "ll");
        assert_eq!(response.status, 200);
        assert!(String::from_utf8_lossy(&response.body).contains("llm.model_name"));
    }
    Ok(())
}

#[test]
fn broad_catalog_checks_updates_outside_the_policy_segment() -> Result<()> {
    // More IDs than the legacy row-group range filter supports. A different
    // project field can change without changing the span's LWW tenant scope.
    for remote in [false, true] {
        let dir = Dir::default();
        let mut db = TrajectDb::open(DbConfig::new(dir.0.join("db")))?;
        if remote {
            let cfg = StatelessS3Config::new("catalog", dir.0.join("cache"));
            db.attach_stateless_s3(Arc::new(StatelessS3ServerEngine::new(
                Arc::new(InMemoryObjectStore::new()), cfg, None,
            )?));
        }
        let batch: Vec<_> = (1..=4097u128)
            .map(|n| span(TraceId(n.to_be_bytes()), 1, "acme"))
            .collect();
        let mut updated = batch[0].clone();
        updated.attributes.remove("project_id");
        updated.attributes.insert("tenant_id".into(), JsonValue::String("acme".into()));
        updated.attributes.insert("org_id".into(), JsonValue::String("other".into()));
        updated.attributes.insert("_version".into(), JsonValue::Int(2));
        db.ingest_spans(batch)?;
        db.flush()?;
        db.ingest_spans(vec![updated])?;
        db.flush()?;
        db.ingest_spans(vec![span(TraceId([0xff; 16]), 1, "globex")])?;
        db.flush()?;
        roles(&db)?;
        let cat = db.query_as_role(
            "SELECT non_null_rows FROM attribute_catalog WHERE attr_key = 'llm.model_name'",
            Some("tenant_reader"),
        )?;
        assert_eq!(cat.rows, vec![vec![JsonValue::Int(4096)]]);
        assert_eq!(cat.segments_scanned, 2);
        assert_eq!(cat.segments_pruned, 1);
    }
    Ok(())
}

#[test]
fn only_candidate_winners_consume_the_query_budget() -> Result<()> {
    let dir = Dir::default();
    let mut cfg = DbConfig::new(&dir.0);
    cfg.max_query_memory_bytes = 8192;
    let db = TrajectDb::open(cfg)?;
    let small = TraceId([1; 16]);
    let large = TraceId([2; 16]);
    let mut batch: Vec<_> = (1..=128).map(|id| span(large, id, "acme")).collect();
    batch[0].attributes.insert("_version".into(), JsonValue::Int(1));
    batch.push(span(small, 1, "acme"));
    db.ingest_spans(batch)?;
    db.put_scores(vec![score(small, None, "small"), score(large, None, "large")])?;
    for trace_id in [small, large] {
        db.put_rl_signal(RlSignal {
            trace_id,
            signal_id: trace_id.to_hex(),
            ..RlSignal::default()
        })?;
    }
    roles(&db)?;
    let lookup = |id: TraceId| db.query_as_role(
        &format!("SELECT name FROM scores WHERE trace_id = '{}'", id.to_hex()),
        Some("tenant_reader"),
    );
    assert_eq!(lookup(small)?.rows.len(), 1);
    let sql = format!("SELECT trace_id FROM rl_signals WHERE trace_id = '{}'", small.to_hex());
    assert_eq!(db.query_as_role(&sql, Some("tenant_reader"))?.rows.len(), 1);
    assert!(lookup(TraceId([3; 16]))?.rows.is_empty());
    let err = lookup(large).expect_err("LWW key map must be budgeted");
    assert!(err.to_string().contains("max_query_memory_bytes"));
    let response = autocomplete(&db, "ll");
    assert_eq!(response.status, 429);
    assert!(String::from_utf8_lossy(&response.body).contains("max_query_memory_bytes"));

    let rpc = handle_request(&db, &HttpRequest {
        method: "POST".into(),
        path: "/mcp".into(),
        query: String::new(),
        headers: [("x-api-key".into(), "test_reader".into())].into(),
        body: br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"trajectdb_autocomplete","arguments":{"prefix":"ll"}}}"#.to_vec(),
    });
    assert_eq!(rpc.status, 200);
    let body = json::parse(&String::from_utf8_lossy(&rpc.body))?;
    let result = body.get("result").expect("MCP tool result");
    assert_eq!(result.get("isError"), Some(&JsonValue::Bool(true)));
    assert!(result.get("content").and_then(JsonValue::as_array)
        .and_then(|items| items.first()).and_then(|item| item.get("text"))
        .and_then(JsonValue::as_str).is_some_and(|s| s.contains("max_query_memory_bytes")));
    Ok(())
}

#[test]
fn broad_reads_charge_distinct_links_even_without_versions() -> Result<()> {
    let dir = Dir::default();
    let mut cfg = DbConfig::new(&dir.0);
    cfg.max_query_memory_bytes = 8192;
    let db = TrajectDb::open(cfg)?;
    let ids: Vec<_> = (1..=100).map(|b| TraceId([b; 16])).collect();
    db.ingest_spans(ids.iter().map(|&id| {
        span(id, 1, if id == ids[0] { "acme" } else { "globex" })
    }).collect())?;
    db.put_scores(ids.iter().map(|&id| score(id, None, &id.to_hex())).collect())?;
    roles(&db)?;
    let sql = "SELECT name FROM scores";
    assert_eq!(db.query_as_role(sql, Some("owner_su"))?.rows.len(), ids.len());
    let err = db.query_as_role(sql, Some("tenant_reader")).expect_err("links exceed budget");
    assert!(err.to_string().contains("max_query_memory_bytes"));
    let err = db.query_as_role("SELECT name FROM scores LIMIT 1", Some("tenant_reader"))
        .expect_err("LIMIT applies after checking all candidate links");
    assert!(err.to_string().contains("max_query_memory_bytes"));
    let sql = format!("SELECT name FROM scores WHERE trace_id = '{}'", ids[0].to_hex());
    assert_eq!(db.query_as_role(&sql, Some("tenant_reader"))?.rows.len(), 1);

    // Only one span contributes to the catalog, but the optional values query
    // exceeds the link budget. Keep the successful catalog and omit values.
    let values = "SELECT DISTINCT name AS v FROM scores LIMIT 250";
    let err = db.query_as_role(values, Some("tenant_reader")).expect_err("values exceed budget");
    assert!(err.to_string().contains("max_query_memory_bytes"));
    let response = autocomplete(&db, "&table=scores&column=name");
    assert_eq!(response.status, 200);
    let body = String::from_utf8_lossy(&response.body);
    assert!(body.contains("llm.model_name"));
    assert_eq!(json::parse(&body)?.get("values"), Some(&JsonValue::Array(Vec::new())));
    Ok(())
}

#[test]
fn stateless_lookup_does_not_open_unrelated_objects() -> Result<()> {
    let dir = Dir::default();
    let mut db = TrajectDb::open(DbConfig::new(dir.0.join("db")))?;
    let store = Arc::new(CountingStore::default());
    let cfg = StatelessS3Config::new("linked", dir.0.join("cache"));
    let engine = Arc::new(StatelessS3ServerEngine::new(store.clone(), cfg, None)?);
    engine.ingest_sync(vec![span(TraceId([1; 16]), 1, "globex")])?;
    let other = engine.list_active_segments()?.remove(0);
    let target = (2..=255).map(|b| TraceId([b; 16]))
        .find(|id| !other.may_contain_trace(id)).expect("negative Bloom probe");
    engine.ingest_sync(vec![span(target, 1, "acme")])?;
    let expected = engine.list_active_segments()?.into_iter()
        .find(|s| s.may_contain_trace(&target)).expect("target in manifest");
    db.attach_stateless_s3(engine);
    db.put_score(score(target, None, "target"))?;
    roles(&db)?;
    // The unrelated manifest entry remains live. A full pull now fails deterministically.
    store.delete(&other.object_key)?;
    let sql = format!("SELECT name FROM scores WHERE trace_id = '{}'", target.to_hex());
    assert_eq!(db.query_as_role(&sql, Some("owner_su"))?.rows.len(), 1);
    store.attach_cold_reader(&mut db, &dir)?;
    store.take_reads();
    assert_eq!(db.query_as_role(&sql, Some("tenant_reader"))?.rows.len(), 1);
    let reads = store.take_reads();
    assert_eq!(reads.len(), 1, "expected one cold segment, got {reads:?}");
    assert!(
        reads.get(&expected.object_key).is_some_and(|&n| n > 0),
        "expected a read of {}, got {reads:?}", expected.object_key
    );
    let miss = "SELECT name FROM scores WHERE trace_id = '01010101010101010101010101010101'";
    assert!(db.query_as_role(miss, Some("tenant_reader"))?.rows.is_empty());
    for table in [
        "checkpoints", "rl_signals", "sensor_frames", "plans", "media_assets",
        "computer_actions", "voice_sessions", "voice_turns", "media_tracks", "experiments",
    ] {
        let result = db.query_as_role(&format!("SELECT * FROM {table}"), Some("tenant_reader"))?;
        assert!(result.rows.is_empty(), "{table}");
        assert_eq!(result.segments_scanned, 0, "{table}");
    }
    assert!(store.take_reads().is_empty());
    Ok(())
}

#[test]
fn linked_reads_charge_decoding_and_release_query_scratch() -> Result<()> {
    use trajectdb::query::executor::{QueryExecutionContext, execute_statement_with_ctx};
    use trajectdb::query::parser::parse_query;

    for remote in [false, true] {
        let dir = Dir::default();
        let mut db = TrajectDb::open(DbConfig::new(dir.0.join("db")))?;
        if remote {
            let cfg = StatelessS3Config::new("frames", dir.0.join("cache"));
            db.attach_stateless_s3(Arc::new(StatelessS3ServerEngine::new(
                Arc::new(InMemoryObjectStore::new()), cfg, None,
            )?));
        }
        let id = TraceId([42; 16]);
        // A single large attribute may be stored out of line. A group of
        // small ordinary spans consistently exceeds the decoded-frame budget.
        let spans = (1..=64)
            .map(|i| {
                let mut sp = span(id, i, "acme");
                sp.name = "unit".repeat(64);
                sp
            })
            .collect();
        db.ingest_spans(spans)?;
        db.flush()?;
        db.put_score(score(id, None, "one"))?;
        roles(&db)?;
        let sql = format!("SELECT name FROM scores WHERE trace_id = '{}'", id.to_hex());
        let ctx = QueryExecutionContext::new(None, 8192, None);
        let err = execute_statement_with_ctx(&db, parse_query(&sql)?, Some("tenant_reader"), "test", &ctx)
            .expect_err("a decoded frame larger than the budget should fail");
        assert!(err.to_string().contains("max_query_memory_bytes"), "remote={remote}: {err}");
        // Every reservation made by the linked check is released on the error path.
        assert_eq!(ctx.used_bytes.load(std::sync::atomic::Ordering::Relaxed), 0, "remote={remote}");
        assert_eq!(db.query_as_role(&sql, Some("tenant_reader"))?.rows.len(), 1, "remote={remote}");
    }
    Ok(())
}

#[test]
fn cancellation_interrupts_linked_reads_between_remote_objects() -> Result<()> {
    let dir = Dir::default();
    let mut db = TrajectDb::open(DbConfig::new(dir.0.join("db")))?;
    let store = Arc::new(CountingStore::default());
    let cfg = StatelessS3Config::new("cancel", dir.0.join("cache"));
    let engine = Arc::new(StatelessS3ServerEngine::new(store.clone(), cfg, None)?);
    let tid = TraceId([7; 16]);
    for sid in 1..=4 {
        engine.ingest_sync(vec![span(tid, sid, "acme")])?;
    }
    db.attach_stateless_s3(engine);
    db.put_score(score(tid, None, "example"))?;
    roles(&db)?;
    store.attach_cold_reader(&mut db, &dir)?;
    store.take_reads();
    let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
    *store.cancel_on_read.lock().expect("cancel hook") = Some(cancel.clone());
    let sql = "SELECT name FROM scores";
    let err = db
        .query_with_cancel(sql, Some("tenant_reader"), "linked", Some(cancel))
        .expect_err("the first segment read should cancel the query");
    assert!(err.to_string().contains("cancel"), "{err}");
    assert_eq!(store.take_reads().len(), 1);
    assert_eq!(db.query_as_role(sql, Some("tenant_reader"))?.rows.len(), 1);
    Ok(())
}

#[test]
fn null_literal_policy_never_matches_missing_or_null_project() -> Result<()> {
    let dir = Dir::default();
    let db = TrajectDb::open(DbConfig::new(&dir.0))?;
    let missing_tid = TraceId([0x11; 16]);
    let null_tid = TraceId([0x22; 16]);
    let literal_upper_tid = TraceId([0x33; 16]);
    let literal_lower_tid = TraceId([0x44; 16]);

    let mut sp_missing = span(missing_tid, 1, "acme");
    sp_missing.attributes.remove("project_id");
    sp_missing.attributes.insert("missing_only_key".into(), JsonValue::Bool(true));
    sp_missing.experiment_id = "exp_missing".into();

    let mut sp_null = span(null_tid, 1, "acme");
    sp_null.attributes.insert("project_id".into(), JsonValue::Null);
    sp_null.attributes.insert("null_only_key".into(), JsonValue::Bool(true));
    sp_null.experiment_id = "exp_null".into();

    let mut sp_upper = span(literal_upper_tid, 1, "NULL");
    sp_upper.attributes.insert("upper_only_key".into(), JsonValue::Bool(true));
    sp_upper.experiment_id = "exp_upper".into();

    let mut sp_lower = span(literal_lower_tid, 1, "null");
    sp_lower.attributes.insert("lower_only_key".into(), JsonValue::Bool(true));
    sp_lower.experiment_id = "exp_lower".into();

    db.ingest_spans(vec![sp_missing, sp_null, sp_upper, sp_lower])?;
    db.put_scores(vec![
        score(missing_tid, None, "missing_sc"),
        score(null_tid, None, "null_sc"),
        score(literal_upper_tid, None, "upper_sc"),
        score(literal_lower_tid, None, "lower_sc"),
    ])?;
    let ds = json::parse(&format!(
        r#"{{"name":"null_ds","items":[{{"source_trace_id":"{}"}},{{"source_trace_id":"{}"}},{{"source_trace_id":"{}"}},{{"source_trace_id":"{}"}}]}}"#,
        missing_tid.to_hex(),
        null_tid.to_hex(),
        literal_upper_tid.to_hex(),
        literal_lower_tid.to_hex(),
    ))?;
    db.put_dataset(DatasetSnapshot::from_json(&ds)?)?;
    for exp in ["exp_missing", "exp_null", "exp_upper", "exp_lower"] {
        let data = json::parse(&format!(r#"{{"name":"{exp}"}}"#))?;
        db.put_experiment(Experiment::from_json(&data)?)?;
    }

    db.query("CREATE ROLE owner_su SUPERUSER API_KEY 'su_key'")?;
    for sql in [
        "CREATE ROLE null_upper_reader API_KEY 'null_upper_key'",
        "GRANT SELECT ON * TO null_upper_reader",
        "CREATE POLICY p_null_upper ON spans FOR null_upper_reader USING (project_id = 'NULL')",
        "CREATE ROLE null_lower_reader API_KEY 'null_lower_key'",
        "GRANT SELECT ON * TO null_lower_reader",
        "CREATE POLICY p_null_lower ON spans FOR null_lower_reader USING (project_id = 'null')",
    ] {
        db.query_as_role(sql, Some("owner_su"))?;
    }

    for pass in ["memtable", "flushed"] {
        // Under fail-closed NULL RLS semantics (`TRA-226`), a policy value of 'NULL' or 'null'
        // denies all rows (missing, JSON null, and literal strings) identically across spans and
        // every trace-linked table, while superuser positive control sees all 4 rows.
        for role in ["null_upper_reader", "null_lower_reader"] {
            let rows = db.query_as_role("SELECT name FROM scores ORDER BY name", Some(role))?.rows;
            assert!(rows.is_empty(), "{pass} {role} scores leaked: {rows:?}");

            let ds_rows = db.query_as_role("SELECT source_trace_id FROM dataset('null_ds')", Some(role))?.rows;
            assert!(ds_rows.is_empty(), "{pass} {role} dataset leaked: {ds_rows:?}");

            let exp_rows = db.query_as_role("SELECT experiment_id FROM experiments", Some(role))?.rows;
            assert!(exp_rows.is_empty(), "{pass} {role} experiments leaked: {exp_rows:?}");

            let cat_rows = db.query_as_role("SELECT attr_key FROM attribute_catalog", Some(role))?.rows;
            assert!(cat_rows.is_empty(), "{pass} {role} attribute_catalog leaked: {cat_rows:?}");
        }
        let su_scores = db.query_as_role("SELECT count() FROM scores", Some("owner_su"))?.rows;
        assert_eq!(su_scores, vec![vec![JsonValue::Int(4)]], "{pass} owner_su positive control");
        if pass == "memtable" {
            db.flush()?;
        }
    }
    Ok(())
}

#[test]
fn snapshot_materialized_view_enforces_spans_rls() -> Result<()> {
    use std::collections::HashSet;
    use trajectdb::cluster::apply_level::{
        ApplyLevelScope, LEVEL_MV_SNAPSHOT_RLS, replicated_apply_below,
    };
    use trajectdb::error::DbError;
    use trajectdb::model::ids::now_unix_nanos;
    use trajectdb::security::RoleDef;

    let dir = Dir::default();
    let db_path = dir.0.join("db");
    {
        let db = TrajectDb::open(DbConfig::new(&db_path))?;
        let tid_a = TraceId([0x11; 16]);
        let tid_b = TraceId([0x22; 16]);

        let mut sp_a = span(tid_a, 1, "tenantA");
        sp_a.name = "span_a".into();
        sp_a.model = "gpt-4o".into();

        let mut sp_b = span(tid_b, 2, "tenantB");
        sp_b.name = "span_b".into();
        // Set `model` to match tenantA so an aliased `model AS project_id` projection would
        // evaluate to `'tenantA'` if column provenance were not verified.
        sp_b.model = "tenantA".into();

        db.ingest_spans(vec![sp_a, sp_b])?;
        db.flush()?;

        db.query("CREATE ROLE owner_su SUPERUSER API_KEY 'su_mv_key'")?;
        for sql in [
            "CREATE ROLE tenant_a API_KEY 'tenant_a_key'",
            "GRANT SELECT ON spans TO tenant_a",
            "CREATE POLICY tenant_a_mv_policy ON spans FOR tenant_a USING (project_id = 'tenantA')",
            "CREATE MATERIALIZED VIEW tenant_mv AS SELECT project_id, name FROM spans",
            "GRANT SELECT ON tenant_mv TO tenant_a",
            "CREATE MATERIALIZED VIEW hidden_mv AS SELECT name FROM spans",
            "GRANT SELECT ON hidden_mv TO tenant_a",
            "CREATE MATERIALIZED VIEW aliased_mv AS SELECT model AS project_id, name FROM spans",
            "GRANT SELECT ON aliased_mv TO tenant_a",
            "CREATE MATERIALIZED VIEW wild_mv AS SELECT * FROM spans",
            "GRANT SELECT ON wild_mv TO tenant_a",
            "CREATE MATERIALIZED VIEW grouped_mv AS SELECT project_id, count(*) AS cnt FROM spans GROUP BY project_id",
            "GRANT SELECT ON grouped_mv TO tenant_a",
            "CREATE MATERIALIZED VIEW ungrouped_mv AS SELECT count(*) AS cnt FROM spans",
            "GRANT SELECT ON ungrouped_mv TO tenant_a",
        ] {
            db.query_as_role(sql, Some("owner_su"))?;
        }

        // Also register a non-superuser role with `can_admin = true` and a `spans` policy.
        db.create_role(RoleDef {
            role_name: "tenant_a_ops".into(),
            is_superuser: false,
            can_write: false,
            can_admin: true,
            allowed_tables: HashSet::from(["*".to_string()]),
            api_key: Some("tenant_a_ops_key".into()),
            created_ns: now_unix_nanos(),
        })?;
        db.query_as_role(
            "CREATE POLICY tenant_a_ops_policy ON spans FOR tenant_a_ops USING (project_id = 'tenantA')",
            Some("owner_su"),
        )?;

        let expected_row = vec![vec![
            JsonValue::String("tenantA".into()),
            JsonValue::String("span_a".into()),
        ]];

        // Direct `spans` read returns only tenantA.
        let direct = db
            .query_as_role(
                "SELECT project_id, name FROM spans ORDER BY name",
                Some("tenant_a"),
            )?
            .rows;
        assert_eq!(direct, expected_row);

        // Snapshot MV before and after REFRESH returns only tenantA.
        for phase in ["before_refresh", "after_refresh"] {
            if phase == "after_refresh" {
                db.query_as_role("REFRESH MATERIALIZED VIEW tenant_mv", Some("owner_su"))?;
                db.query_as_role("REFRESH MATERIALIZED VIEW wild_mv", Some("owner_su"))?;
                db.query_as_role("REFRESH MATERIALIZED VIEW grouped_mv", Some("owner_su"))?;
            }
            for role in ["tenant_a", "tenant_a_ops"] {
                let mv_rows = db
                    .query_as_role(
                        "SELECT project_id, name FROM tenant_mv ORDER BY name",
                        Some(role),
                    )?
                    .rows;
                assert_eq!(mv_rows, expected_row, "{phase} {role} tenant_mv");

                let wild_rows = db
                    .query_as_role(
                        "SELECT project_id, name FROM wild_mv ORDER BY name",
                        Some(role),
                    )?
                    .rows;
                assert_eq!(wild_rows, expected_row, "{phase} {role} wild_mv");

                let grouped_rows = db
                    .query_as_role(
                        "SELECT project_id, cnt FROM grouped_mv ORDER BY project_id",
                        Some(role),
                    )?
                    .rows;
                assert_eq!(
                    grouped_rows,
                    vec![vec![JsonValue::String("tenantA".into()), JsonValue::Int(1)]],
                    "{phase} {role} grouped_mv"
                );

                for denied_view in ["hidden_mv", "aliased_mv", "ungrouped_mv"] {
                    let err = db
                        .query_as_role(&format!("SELECT * FROM {denied_view}"), Some(role))
                        .expect_err("view without direct RLS column must be denied");
                    assert!(
                        matches!(err, DbError::PermissionDenied(_)),
                        "{phase} {role} {denied_view}: expected PermissionDenied, got {err:?}"
                    );
                }
            }
        }

        // Superuser sees both tenants.
        let su_rows = db
            .query_as_role(
                "SELECT project_id, name FROM tenant_mv ORDER BY name",
                Some("owner_su"),
            )?
            .rows;
        assert_eq!(su_rows.len(), 2);

        // Verify level-1 replicated apply parity vs level-2 enforcement with real MV reads:
        // level 1 preserves the earlier permissive behavior, while level 2 fails closed.
        {
            let _lvl1 = ApplyLevelScope::enter(1);
            assert!(replicated_apply_below(LEVEL_MV_SNAPSHOT_RLS));
            let lvl1_rows = db
                .query_as_role("SELECT * FROM hidden_mv", Some("tenant_a"))?
                .rows;
            assert_eq!(
                lvl1_rows.len(),
                2,
                "level 1 replicated apply must preserve legacy un-filtered snapshot MV reads"
            );
        }
        {
            let _lvl2 = ApplyLevelScope::enter(2);
            assert!(!replicated_apply_below(LEVEL_MV_SNAPSHOT_RLS));
            let err = db
                .query_as_role("SELECT * FROM hidden_mv", Some("tenant_a"))
                .expect_err("level 2 must enforce snapshot MV RLS");
            assert!(matches!(err, DbError::PermissionDenied(_)));
        }
    }

    // Reopen database and confirm policy enforcement persists across restart.
    let db = TrajectDb::open(DbConfig::new(&db_path))?;
    let reopened = db
        .query_as_role(
            "SELECT project_id, name FROM tenant_mv ORDER BY name",
            Some("tenant_a"),
        )?
        .rows;
    assert_eq!(
        reopened,
        vec![vec![
            JsonValue::String("tenantA".into()),
            JsonValue::String("span_a".into()),
        ]]
    );
    let err_reopen = db
        .query_as_role("SELECT * FROM hidden_mv", Some("tenant_a"))
        .expect_err("hidden_mv must remain denied after reopen");
    assert!(matches!(err_reopen, DbError::PermissionDenied(_)));
    let err_alias_reopen = db
        .query_as_role("SELECT * FROM aliased_mv", Some("tenant_a"))
        .expect_err("aliased_mv must remain denied after reopen");
    assert!(matches!(err_alias_reopen, DbError::PermissionDenied(_)));

    Ok(())
}

#[test]
fn incremental_materialized_view_enforces_spans_and_scores_rls() -> Result<()> {
    use std::collections::HashSet;
    use trajectdb::error::DbError;
    use trajectdb::model::ids::now_unix_nanos;
    use trajectdb::security::RoleDef;

    let dir = Dir::default();
    let db_path = dir.0.join("db");
    {
        let db = TrajectDb::open(DbConfig::new(&db_path))?;
        let tid_a = TraceId([0x31; 16]);
        let tid_b = TraceId([0x32; 16]);

        let mut sp_a = span(tid_a, 1, "tenantA");
        sp_a.name = "span_a".into();
        sp_a.model = "gpt-4o".into();

        let mut sp_b = span(tid_b, 2, "tenantB");
        sp_b.name = "span_b".into();
        sp_b.model = "tenantA".into();

        db.ingest_spans(vec![sp_a, sp_b])?;
        db.put_scores(vec![
            score(tid_a, Some(1), "score_a"),
            score(tid_b, Some(2), "score_b"),
        ])?;
        db.flush()?;

        db.query("CREATE ROLE owner_su SUPERUSER API_KEY 'su_inc_key'")?;
        for sql in [
            "CREATE ROLE tenant_a API_KEY 'tenant_a_inc_key'",
            "GRANT SELECT ON spans TO tenant_a",
            "GRANT SELECT ON scores TO tenant_a",
            "CREATE POLICY tenant_a_inc_policy ON spans FOR tenant_a USING (project_id = 'tenantA')",
            "CREATE MATERIALIZED VIEW span_agg TO span_agg_target POPULATE AS SELECT project_id, countState() AS cnt FROM spans GROUP BY project_id",
            "GRANT SELECT ON span_agg TO tenant_a",
            "GRANT SELECT ON span_agg_target TO tenant_a",
            "CREATE MATERIALIZED VIEW span_no_rls TO span_no_rls_target POPULATE AS SELECT name, countState() AS cnt FROM spans GROUP BY name",
            "GRANT SELECT ON span_no_rls TO tenant_a",
            "GRANT SELECT ON span_no_rls_target TO tenant_a",
            "CREATE MATERIALIZED VIEW span_alias_mv TO span_alias_target POPULATE AS SELECT model AS project_id, countState() AS cnt FROM spans GROUP BY project_id",
            "GRANT SELECT ON span_alias_mv TO tenant_a",
            "GRANT SELECT ON span_alias_target TO tenant_a",
            "CREATE MATERIALIZED VIEW score_agg TO score_agg_target POPULATE AS SELECT name, countState() AS cnt FROM scores GROUP BY name",
            "GRANT SELECT ON score_agg TO tenant_a",
            "GRANT SELECT ON score_agg_target TO tenant_a",
        ] {
            db.query_as_role(sql, Some("owner_su"))?;
        }

        // Non-superuser role with `can_admin = true` and a `spans` policy must still have RLS
        // enforced on incremental MVs.
        db.create_role(RoleDef {
            role_name: "tenant_a_admin".into(),
            is_superuser: false,
            can_write: false,
            can_admin: true,
            allowed_tables: HashSet::from(["*".to_string()]),
            api_key: Some("tenant_a_admin_key".into()),
            created_ns: now_unix_nanos(),
        })?;
        db.query_as_role(
            "CREATE POLICY tenant_a_admin_policy ON spans FOR tenant_a_admin USING (project_id = 'tenantA')",
            Some("owner_su"),
        )?;

        let expected = vec![vec![JsonValue::String("tenantA".into()), JsonValue::Int(1)]];
        for role in ["tenant_a", "tenant_a_admin"] {
            for relation in ["span_agg", "span_agg_target"] {
                let rows = db
                    .query_as_role(
                        &format!(
                            "SELECT project_id, countMerge(cnt) AS total FROM {relation} GROUP BY project_id ORDER BY project_id"
                        ),
                        Some(role),
                    )?
                    .rows;
                assert_eq!(rows, expected, "{role} querying {relation}");
            }

            for denied in [
                "span_no_rls",
                "span_no_rls_target",
                "span_alias_mv",
                "span_alias_target",
                "score_agg",
                "score_agg_target",
            ] {
                let err = db
                    .query_as_role(&format!("SELECT * FROM {denied}"), Some(role))
                    .expect_err("incremental MV without direct RLS key must be denied");
                assert!(
                    matches!(err, DbError::PermissionDenied(_)),
                    "{role} querying {denied}: expected PermissionDenied, got {err:?}"
                );
            }
        }

        // Superuser sees both tenants.
        let su_rows = db
            .query_as_role(
                "SELECT project_id, countMerge(cnt) AS total FROM span_agg_target GROUP BY project_id ORDER BY project_id",
                Some("owner_su"),
            )?
            .rows;
        assert_eq!(
            su_rows,
            vec![
                vec![JsonValue::String("tenantA".into()), JsonValue::Int(1)],
                vec![JsonValue::String("tenantB".into()), JsonValue::Int(1)],
            ]
        );
        db.flush()?;
    }

    // Reopen database and verify both MV name and TO target table preserve identical isolation.
    let db = TrajectDb::open(DbConfig::new(&db_path))?;
    let expected = vec![vec![JsonValue::String("tenantA".into()), JsonValue::Int(1)]];
    for relation in ["span_agg", "span_agg_target"] {
        let rows = db
            .query_as_role(
                &format!(
                    "SELECT project_id, countMerge(cnt) AS total FROM {relation} GROUP BY project_id ORDER BY project_id"
                ),
                Some("tenant_a"),
            )?
            .rows;
        assert_eq!(rows, expected, "after reopen querying {relation}");
    }
    for denied in ["span_no_rls", "span_no_rls_target", "span_alias_mv", "score_agg"] {
        let err = db
            .query_as_role(&format!("SELECT * FROM {denied}"), Some("tenant_a"))
            .expect_err("denied incremental MV must stay denied after reopen");
        assert!(matches!(err, DbError::PermissionDenied(_)));
    }

    Ok(())
}

#[test]
fn tenant_owner_can_read_own_aggregated_snapshot_mv_while_other_tenants_fail_closed() -> Result<()>
{
    use trajectdb::error::DbError;
    use trajectdb::model::ids::SpanId;
    use trajectdb::model::span::Span;

    let tmp = Dir::default();
    let db = TrajectDb::open(DbConfig::new(tmp.0.join("db")))?;
    db.query("CREATE ROLE tenant_a API_KEY 'ta_own_snap_key'")?;
    db.query("CREATE ROLE tenant_b API_KEY 'tb_own_snap_key'")?;
    db.query("GRANT WRITE ON * TO tenant_a")?;
    db.query("GRANT SELECT ON spans TO tenant_a")?;
    db.query("GRANT SELECT ON spans TO tenant_b")?;
    db.query("CREATE POLICY pol_a ON spans FOR tenant_a USING (project_id = 'tenantA')")?;
    db.query("CREATE POLICY pol_b ON spans FOR tenant_b USING (project_id = 'tenantB')")?;

    let mut sp_a = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "a1".into(),
        model: "gpt-4o".into(),
        ..Span::default()
    };
    sp_a.attributes
        .insert("project_id".into(), JsonValue::String("tenantA".into()));
    let mut sp_b = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "b1".into(),
        model: "gpt-4o".into(),
        ..Span::default()
    };
    sp_b.attributes
        .insert("project_id".into(), JsonValue::String("tenantB".into()));
    db.ingest_spans(vec![sp_a, sp_b])?;

    // Non-admin tenant creates an aggregated snapshot MV omitting `project_id`.
    // Its stored rows are already filtered by tenant_a's RLS at CREATE/REFRESH time,
    // so tenant_a (the owner) must continue to read it back cleanly.
    db.query_as_role(
        "CREATE MATERIALIZED VIEW my_models AS SELECT model, count(*) AS cnt FROM spans GROUP BY model",
        Some("tenant_a"),
    )?;
    let own_rows = db
        .query_as_role("SELECT model, cnt FROM my_models", Some("tenant_a"))?
        .rows;
    assert_eq!(
        own_rows,
        vec![vec![JsonValue::String("gpt-4o".into()), JsonValue::Int(1)]]
    );

    // Refresh by admin preserves owner DEFINER RLS and owner readability.
    db.query("REFRESH MATERIALIZED VIEW my_models")?;
    let after_refresh = db
        .query_as_role("SELECT model, cnt FROM my_models", Some("tenant_a"))?
        .rows;
    assert_eq!(
        after_refresh,
        vec![vec![JsonValue::String("gpt-4o".into()), JsonValue::Int(1)]]
    );

    // Another tenant granted access still always enforces RLS on an aggregated snapshot MV.
    db.query("GRANT SELECT ON my_models TO tenant_b")?;
    let err_b = db
        .query_as_role("SELECT model, cnt FROM my_models", Some("tenant_b"))
        .expect_err("non-owner tenant_b must be denied reading aggregated snapshot MV");
    assert!(matches!(err_b, DbError::PermissionDenied(_)), "got {err_b:?}");

    // A non-superuser role with `can_admin = true` and a `spans` policy also retains ownership
    // and readability of its own already-RLS-filtered aggregated snapshot MV, while another
    // tenant granted SELECT still fails closed.
    db.create_role(trajectdb::security::RoleDef {
        role_name: "tenant_a_admin".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: std::collections::HashSet::from(["*".to_string()]),
        api_key: Some("ta_admin_own_snap_key".into()),
        created_ns: trajectdb::model::ids::now_unix_nanos(),
    })?;
    db.query("CREATE POLICY pol_a_admin ON spans FOR tenant_a_admin USING (project_id = 'tenantA')")?;
    db.query_as_role(
        "CREATE MATERIALIZED VIEW my_admin_models AS SELECT model, count(*) AS cnt FROM spans GROUP BY model",
        Some("tenant_a_admin"),
    )?;
    let admin_own_rows = db
        .query_as_role("SELECT model, cnt FROM my_admin_models", Some("tenant_a_admin"))?
        .rows;
    assert_eq!(
        admin_own_rows,
        vec![vec![JsonValue::String("gpt-4o".into()), JsonValue::Int(1)]]
    );
    db.query("GRANT SELECT ON my_admin_models TO tenant_b")?;
    let err_b_admin = db
        .query_as_role("SELECT model, cnt FROM my_admin_models", Some("tenant_b"))
        .expect_err("non-owner tenant_b must be denied reading tenant_a_admin aggregated snapshot MV");
    assert!(matches!(err_b_admin, DbError::PermissionDenied(_)), "got {err_b_admin:?}");

    Ok(())
}

#[test]
fn promote_refuses_foreign_dataset() -> Result<()> {
    use std::collections::HashMap;
    for remote in [false, true] {
        let dir = Dir::default();
        let mut db = TrajectDb::open(DbConfig::new(dir.0.join("db")))?;
        let tid_a = TraceId([0xaa; 16]);
        let sp_a = span(tid_a, 1, "proj_a");
        if remote {
            let cfg = StatelessS3Config::new("promote-foreign", dir.0.join("cache"));
            let engine = Arc::new(StatelessS3ServerEngine::new(
                Arc::new(InMemoryObjectStore::new()),
                cfg,
                None,
            )?);
            engine.ingest_sync(vec![sp_a])?;
            db.attach_stateless_s3(engine);
        } else {
            db.ingest_spans(vec![sp_a])?;
            db.flush()?;
        }
        let ds_json = json::parse(&format!(
            r#"{{"name":"golden","items":[{{"item_id":"item-a","input":"alpha_prompt_payload","expected":"alpha_expected","source_trace_id":"{}"}}]}}"#,
            tid_a.to_hex()
        ))?;
        db.put_dataset(DatasetSnapshot::from_json(&ds_json)?)?;

        db.query("CREATE ROLE owner_su SUPERUSER API_KEY 'su_key'")?;
        for sql in [
            "CREATE ROLE tenant_b WRITE API_KEY 'tb_key'",
            "GRANT SELECT ON traces TO tenant_b",
            "GRANT SELECT ON spans TO tenant_b",
            "CREATE POLICY p_tb ON spans FOR tenant_b USING (project_id = 'proj_b')",
        ] {
            db.query_as_role(sql, Some("owner_su"))?;
        }

        let post_query = |sql: &str| {
            handle_request(
                &db,
                &HttpRequest {
                    method: "POST".into(),
                    path: "/api/v1/query".into(),
                    query: String::new(),
                    headers: HashMap::from([("x-api-key".into(), "tb_key".into())]),
                    body: format!(r#"{{"query":"{sql}"}}"#).into_bytes(),
                },
            )
        };

        let resp = post_query("PROMOTE TO DATASET 'golden' FROM TRACES WHERE trace_id = 'none'");
        let body = String::from_utf8_lossy(&resp.body);
        assert_eq!(resp.status, 403, "remote={remote}: expected 403, got {} {body}", resp.status);
        assert!(!body.contains("alpha_prompt_payload"), "remote={remote}: {body}");
        assert!(!body.contains("golden"), "remote={remote}: error must omit dataset name: {body}");
        assert_eq!(db.get_dataset("golden", None)?.unwrap().version, 1, "remote={remote}");

        // EXECUTE prepared statement
        let prep_resp = post_query("PREPARE p_prom AS PROMOTE TO DATASET 'golden' FROM TRACES WHERE trace_id = 'none'");
        assert_eq!(prep_resp.status, 200, "remote={remote}: {}", String::from_utf8_lossy(&prep_resp.body));
        let exec_resp = post_query("EXECUTE p_prom");
        let exec_body = String::from_utf8_lossy(&exec_resp.body);
        assert_eq!(exec_resp.status, 403, "remote={remote}: EXECUTE expected 403, got {} {exec_body}", exec_resp.status);
        assert!(!exec_body.contains("alpha_prompt_payload"), "remote={remote}: {exec_body}");
        assert_eq!(db.get_dataset("golden", None)?.unwrap().version, 1, "remote={remote}");

        // MCP trajectdb_query_sql
        let mcp_body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"trajectdb_query_sql","arguments":{"query":"PROMOTE TO DATASET 'golden' FROM TRACES WHERE trace_id = 'none'"}}}"#;
        let mcp_resp = handle_request(
            &db,
            &HttpRequest {
                method: "POST".into(),
                path: "/mcp".into(),
                query: String::new(),
                headers: HashMap::from([("x-api-key".into(), "tb_key".into())]),
                body: mcp_body.as_bytes().to_vec(),
            },
        );
        let mcp_txt = String::from_utf8_lossy(&mcp_resp.body);
        let mcp_doc = json::parse(&mcp_txt)?;
        assert_eq!(
            mcp_doc.get("result").and_then(|r| r.get("isError")).and_then(|v| v.as_bool()),
            Some(true),
            "remote={remote}: MCP must return tool error, got {mcp_txt}"
        );
        assert!(!mcp_txt.contains("alpha_prompt_payload"), "remote={remote}: {mcp_txt}");
        assert_eq!(db.get_dataset("golden", None)?.unwrap().version, 1, "remote={remote}");

        // EXPLAIN ANALYZE
        let ea_resp = post_query("EXPLAIN ANALYZE PROMOTE TO DATASET 'golden' FROM TRACES WHERE trace_id = 'none'");
        let ea_body = String::from_utf8_lossy(&ea_resp.body);
        assert_eq!(ea_resp.status, 403, "remote={remote}: EXPLAIN ANALYZE expected 403, got {} {ea_body}", ea_resp.status);
        assert!(!ea_body.contains("alpha_prompt_payload"), "remote={remote}: {ea_body}");
        assert_eq!(db.get_dataset("golden", None)?.unwrap().version, 1, "remote={remote}");
    }
    Ok(())
}

#[test]
fn promote_own_dataset_keeps_working() -> Result<()> {
    use std::collections::HashMap;
    for remote in [false, true] {
        let dir = Dir::default();
        let mut db = TrajectDb::open(DbConfig::new(dir.0.join("db")))?;
        let tid_own1 = TraceId([0xb1; 16]);
        let tid_own2 = TraceId([0xb2; 16]);
        let tid_shared = TraceId([0xb3; 16]);

        let sp_own1 = span(tid_own1, 1, "proj_b");
        let sp_own2 = span(tid_own2, 2, "proj_b");
        let mut sp_shared_a = span(tid_shared, 3, "proj_a");
        sp_shared_a.agent_name = "alpha_internal_agent".into();
        sp_shared_a.model = "alpha_private_model".into();
        let mut sp_shared_b = span(tid_shared, 4, "proj_b");
        sp_shared_b.agent_name = "beta_agent".into();

        if remote {
            let cfg = StatelessS3Config::new("promote-own", dir.0.join("cache"));
            let engine = Arc::new(StatelessS3ServerEngine::new(
                Arc::new(InMemoryObjectStore::new()),
                cfg,
                None,
            )?);
            engine.ingest_sync(vec![sp_own1, sp_own2, sp_shared_a, sp_shared_b])?;
            db.attach_stateless_s3(engine);
        } else {
            db.ingest_spans(vec![sp_own1, sp_own2, sp_shared_a, sp_shared_b])?;
            db.flush()?;
        }

        db.query("CREATE ROLE owner_su SUPERUSER API_KEY 'su_key'")?;
        for sql in [
            "CREATE ROLE tenant_b WRITE API_KEY 'tb_key'",
            "GRANT SELECT ON traces TO tenant_b",
            "GRANT SELECT ON spans TO tenant_b",
            "CREATE POLICY p_tb ON spans FOR tenant_b USING (project_id = 'proj_b')",
        ] {
            db.query_as_role(sql, Some("owner_su"))?;
        }

        let post_query = |sql: &str| {
            handle_request(
                &db,
                &HttpRequest {
                    method: "POST".into(),
                    path: "/api/v1/query".into(),
                    query: String::new(),
                    headers: HashMap::from([("x-api-key".into(), "tb_key".into())]),
                    body: format!(r#"{{"query":"{sql}"}}"#).into_bytes(),
                },
            )
        };

        // Create own dataset with own traces + shared trace.
        let r1 = post_query("PROMOTE TO DATASET 'beta_ds' FROM TRACES");
        let b1 = String::from_utf8_lossy(&r1.body);
        assert_eq!(r1.status, 200, "remote={remote}: {b1}");
        assert!(!b1.contains("alpha_internal_agent"), "remote={remote}: {b1}");
        assert!(!b1.contains("alpha_private_model"), "remote={remote}: {b1}");
        let d1 = json::parse(&b1)?;
        let items1 = d1
            .get("detail")
            .and_then(|d| d.get("items"))
            .and_then(|v| v.as_array())
            .expect("detail.items array");
        assert_eq!(items1.len(), 2, "remote={remote}: only the two Visible items in reply: {b1}");
        assert_eq!(db.get_dataset("beta_ds", None)?.unwrap().items.len(), 3, "remote={remote}");

        // Promote again onto existing dataset with own + shared traces: still allowed, only Visible items returned.
        let r2 = post_query("PROMOTE TO DATASET 'beta_ds' FROM TRACES WHERE trace_id = 'none'");
        let b2 = String::from_utf8_lossy(&r2.body);
        assert_eq!(r2.status, 200, "remote={remote}: {b2}");
        assert!(!b2.contains("alpha_internal_agent"), "remote={remote}: {b2}");
        let d2 = json::parse(&b2)?;
        assert_eq!(
            d2.get("detail").and_then(|d| d.get("version")).and_then(|v| v.as_u64()),
            Some(2),
            "remote={remote}: {b2}"
        );
        let items2 = d2
            .get("detail")
            .and_then(|d| d.get("items"))
            .and_then(|v| v.as_array())
            .expect("detail.items array");
        assert_eq!(items2.len(), 2, "remote={remote}: {b2}");

        // Delete one of tenant_b's own traces so its dataset item becomes Unknown while another Visible item remains.
        if let Some(engine) = db.stateless_s3() {
            let mut del_sp = span(tid_own2, 2, "proj_b");
            del_sp.attributes.insert("is_deleted".into(), JsonValue::Bool(true));
            del_sp.attributes.insert("_version".into(), JsonValue::Int(2));
            engine.ingest_sync(vec![del_sp])?;
        } else {
            let del_sql = format!("DELETE FROM spans WHERE trace_id = '{}'", tid_own2.to_hex());
            db.query_as_role(&del_sql, Some("owner_su"))?;
        }

        let r3 = post_query("PROMOTE TO DATASET 'beta_ds' FROM TRACES WHERE trace_id = 'none'");
        let b3 = String::from_utf8_lossy(&r3.body);
        assert_eq!(r3.status, 200, "remote={remote}: {b3}");
        assert!(!b3.contains("alpha_internal_agent"), "remote={remote}: {b3}");
        let d3 = json::parse(&b3)?;
        assert_eq!(
            d3.get("detail").and_then(|d| d.get("version")).and_then(|v| v.as_u64()),
            Some(3),
            "remote={remote}: {b3}"
        );
        let items3 = d3
            .get("detail")
            .and_then(|d| d.get("items"))
            .and_then(|v| v.as_array())
            .expect("detail.items array");
        assert_eq!(items3.len(), 1, "remote={remote}: only the remaining live Visible item: {b3}");
        assert_eq!(
            items3[0].get("source_trace_id").and_then(|v| v.as_str()),
            Some(tid_own1.to_hex().as_str()),
            "remote={remote}: {b3}"
        );
    }
    Ok(())
}

#[test]
fn promote_with_datasets_grant() -> Result<()> {
    use std::collections::HashMap;
    for remote in [false, true] {
        let dir = Dir::default();
        let mut db = TrajectDb::open(DbConfig::new(dir.0.join("db")))?;
        let tid_a = TraceId([0xc1; 16]);
        let tid_b = TraceId([0xc2; 16]);
        let sp_a = span(tid_a, 1, "proj_a");
        let sp_b = span(tid_b, 2, "proj_b");
        if remote {
            let cfg = StatelessS3Config::new("promote-grant", dir.0.join("cache"));
            let engine = Arc::new(StatelessS3ServerEngine::new(
                Arc::new(InMemoryObjectStore::new()),
                cfg,
                None,
            )?);
            engine.ingest_sync(vec![sp_a, sp_b])?;
            db.attach_stateless_s3(engine);
        } else {
            db.ingest_spans(vec![sp_a, sp_b])?;
            db.flush()?;
        }
        let ds_json = json::parse(&format!(
            r#"{{"name":"golden","items":[{{"item_id":"item-a","input":"alpha_prompt_payload","source_trace_id":"{}"}}]}}"#,
            tid_a.to_hex()
        ))?;
        db.put_dataset(DatasetSnapshot::from_json(&ds_json)?)?;

        db.query("CREATE ROLE owner_su SUPERUSER API_KEY 'su_key'")?;
        for sql in [
            "CREATE ROLE tenant_b WRITE API_KEY 'tb_key'",
            "GRANT SELECT ON traces TO tenant_b",
            "GRANT SELECT ON spans TO tenant_b",
            "GRANT WRITE ON datasets TO tenant_b",
            "CREATE POLICY p_tb ON spans FOR tenant_b USING (project_id = 'proj_b')",
        ] {
            db.query_as_role(sql, Some("owner_su"))?;
        }

        let resp = handle_request(
            &db,
            &HttpRequest {
                method: "POST".into(),
                path: "/api/v1/query".into(),
                query: String::new(),
                headers: HashMap::from([("x-api-key".into(), "tb_key".into())]),
                body: br#"{"query":"PROMOTE TO DATASET 'golden' FROM TRACES"}"#.to_vec(),
            },
        );
        let body = String::from_utf8_lossy(&resp.body);
        assert_eq!(resp.status, 200, "remote={remote}: {body}");
        assert!(!body.contains("alpha_prompt_payload"), "remote={remote}: {body}");
        let doc = json::parse(&body)?;
        assert_eq!(
            doc.get("detail").and_then(|d| d.get("version")).and_then(|v| v.as_u64()),
            Some(2),
            "remote={remote}: {body}"
        );
        let items = doc
            .get("detail")
            .and_then(|d| d.get("items"))
            .and_then(|v| v.as_array())
            .expect("detail.items");
        assert_eq!(items.len(), 1, "remote={remote}: only tenant_b Visible item in reply: {body}");
        assert_eq!(
            items[0].get("source_trace_id").and_then(|v| v.as_str()),
            Some(tid_b.to_hex().as_str()),
            "remote={remote}: {body}"
        );
        let stored = db.get_dataset("golden", None)?.unwrap();
        assert_eq!(stored.version, 2, "remote={remote}");
        assert_eq!(stored.items.len(), 2, "remote={remote}");
    }
    Ok(())
}

#[test]
fn promote_unrestricted_roles_unchanged() -> Result<()> {
    use std::collections::HashMap;
    for remote in [false, true] {
        let dir = Dir::default();
        let mut db = TrajectDb::open(DbConfig::new(dir.0.join("db")))?;
        let tid_a = TraceId([0xd1; 16]);
        let sp_a = span(tid_a, 1, "proj_a");
        if remote {
            let cfg = StatelessS3Config::new("promote-guard", dir.0.join("cache"));
            let engine = Arc::new(StatelessS3ServerEngine::new(
                Arc::new(InMemoryObjectStore::new()),
                cfg,
                None,
            )?);
            engine.ingest_sync(vec![sp_a])?;
            db.attach_stateless_s3(engine);
        } else {
            db.ingest_spans(vec![sp_a])?;
            db.flush()?;
        }
        let ds_json = json::parse(&format!(
            r#"{{"name":"golden","items":[{{"item_id":"item-a","input":"alpha_prompt_payload","source_trace_id":"{}"}}]}}"#,
            tid_a.to_hex()
        ))?;
        db.put_dataset(DatasetSnapshot::from_json(&ds_json)?)?;

        db.query("CREATE ROLE owner_su SUPERUSER API_KEY 'su_key'")?;
        for sql in [
            "CREATE ROLE plain_writer WRITE API_KEY 'plain_key'",
            "GRANT SELECT ON traces TO plain_writer",
            "CREATE ROLE traces_only_policy WRITE API_KEY 'traces_pol_key'",
            "GRANT SELECT ON traces TO traces_only_policy",
            "CREATE POLICY p_traces_only ON traces FOR traces_only_policy USING (project_id = 'proj_b')",
        ] {
            db.query_as_role(sql, Some("owner_su"))?;
        }

        for (expected_ver, key) in [(2u64, "su_key"), (3u64, "plain_key"), (4u64, "traces_pol_key")] {
            let resp = handle_request(
                &db,
                &HttpRequest {
                    method: "POST".into(),
                    path: "/api/v1/query".into(),
                    query: String::new(),
                    headers: HashMap::from([("x-api-key".into(), key.into())]),
                    body: br#"{"query":"PROMOTE TO DATASET 'golden' FROM TRACES WHERE trace_id = 'none'"}"#.to_vec(),
                },
            );
            let body = String::from_utf8_lossy(&resp.body);
            assert_eq!(resp.status, 200, "remote={remote} key={key}: {body}");
            assert!(body.contains("alpha_prompt_payload"), "remote={remote} key={key}: {body}");
            let doc = json::parse(&body)?;
            assert_eq!(
                doc.get("detail").and_then(|d| d.get("version")).and_then(|v| v.as_u64()),
                Some(expected_ver),
                "remote={remote} key={key}: {body}"
            );
        }
    }
    Ok(())
}
