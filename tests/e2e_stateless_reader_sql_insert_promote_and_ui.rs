//! End-to-end tests for stateless-S3 readers, built-in SQL INSERTs, REST dataset promotion
//! selectors with role/RLS enforcement, DLPack export directory defaults, and the trace waterfall UI.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::security::{hash_api_key, RoleDef};
use trajectdb::server::http::HttpRequest;
use trajectdb::server::routes::handle_request;
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::storage::stateless_ingest::StatelessS3Config;

fn make_temp_dir(label: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_{label}_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn req_with_key(method: &str, path: &str, body: &str, api_key: Option<&str>) -> HttpRequest {
    let mut headers = HashMap::new();
    headers.insert("content-type".into(), "application/json".into());
    if let Some(k) = api_key {
        headers.insert("x-api-key".into(), k.into());
    }
    HttpRequest {
        method: method.into(),
        path: path.into(),
        query: String::new(),
        headers,
        body: body.as_bytes().to_vec(),
    }
}

fn make_span(tid: TraceId, name: &str, status: &str, project_id: Option<&str>) -> Span {
    let mut m = BTreeMap::new();
    m.insert("trace_id".into(), JsonValue::String(tid.to_hex()));
    m.insert(
        "span_id".into(),
        JsonValue::String(SpanId::new_random().to_hex()),
    );
    m.insert("name".into(), JsonValue::String(name.into()));
    m.insert("kind".into(), JsonValue::String("LLM".into()));
    m.insert("status".into(), JsonValue::String(status.into()));
    m.insert("model".into(), JsonValue::String("test-model".into()));
    if let Some(proj) = project_id {
        m.insert("project_id".into(), JsonValue::String(proj.into()));
    }
    Span::from_json(&JsonValue::Object(m)).unwrap()
}

fn role_def(
    name: &str,
    raw_key: &str,
    is_superuser: bool,
    can_admin: bool,
    can_write: bool,
) -> RoleDef {
    let mut allowed = HashSet::new();
    allowed.insert("*".into());
    RoleDef {
        role_name: name.into(),
        is_superuser,
        can_write,
        can_admin,
        allowed_tables: allowed,
        api_key: Some(hash_api_key(raw_key)),
        created_ns: 1,
    }
}

#[test]
fn stateless_s3_reader_serves_rows_and_tails_updates() {
    let dir = make_temp_dir("stateless_reader");
    let writer_dir = dir.join("writer");
    let reader_dir = dir.join("reader");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let prefix = "cluster-v3/shard-0";

    let mut w_cfg = DbConfig::new(&writer_dir);
    w_cfg.cold_store = Some(Arc::clone(&store));
    w_cfg.object_store_prefix = prefix.into();
    w_cfg.object_store_primary = false;
    w_cfg = w_cfg.with_stateless_s3(
        Arc::clone(&store),
        StatelessS3Config::new(prefix.to_string(), writer_dir.join("stateless_cache"))
            .with_manifest_poll_ttl_ms(10),
    );
    let writer = TrajectDb::open(w_cfg).unwrap();

    let first_tid = TraceId::new_random();
    let initial_spans: Vec<Span> = (0..50)
        .map(|i| {
            let tid = if i == 0 {
                first_tid
            } else {
                TraceId::new_random()
            };
            make_span(tid, &format!("step-{i}"), "OK", None)
        })
        .collect();
    writer.ingest_spans(initial_spans).unwrap();

    let mut r_cfg = DbConfig::new(&reader_dir)
        .with_read_only(true)
        .with_manifest_poll_interval_ms(10);
    r_cfg.cold_store = Some(Arc::clone(&store));
    r_cfg.object_store_prefix = prefix.into();
    r_cfg.object_store_primary = false;
    r_cfg = r_cfg.with_stateless_s3(
        Arc::clone(&store),
        StatelessS3Config::new(prefix.to_string(), reader_dir.join("stateless_cache"))
            .with_manifest_poll_ttl_ms(10),
    );
    let reader = TrajectDb::open(r_cfg).unwrap();

    let initial_epoch = reader.reader_manifest_epoch();
    assert!(
        initial_epoch >= 1,
        "stateless reader must report manifest_epoch >= 1 on open, got {initial_epoch}"
    );
    let count_res = reader.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(count_res.rows[0][0].as_i64(), Some(50));

    let trace_resp = handle_request(
        &reader,
        &req_with_key(
            "GET",
            &format!("/api/v1/traces/{}", first_tid.to_hex()),
            "",
            None,
        ),
    );
    assert_eq!(trace_resp.status, 200, "reader must serve ingested trace");

    let extra_spans: Vec<Span> = (0..10)
        .map(|i| make_span(TraceId::new_random(), &format!("extra-{i}"), "OK", None))
        .collect();
    writer.ingest_spans(extra_spans).unwrap();

    let refreshed = reader.refresh_object_store_manifest_nonblocking().unwrap();
    assert!(refreshed, "stateless reader refresh must observe newer manifest");
    assert!(
        reader.reader_manifest_epoch() > initial_epoch,
        "manifest epoch must advance after refresh"
    );
    let count_after = reader.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(count_after.rows[0][0].as_i64(), Some(60));

    drop(reader);
    drop(writer);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sql_insert_builtin_spans_and_scores_enforces_tenant_isolation() {
    let dir = make_temp_dir("sql_insert_builtin");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    let t1 = "0102030405060708090a0b0c0d0e0f10";
    let t2 = "1112131415161718191a1b1c1d1e1f20";
    db.query(&format!(
        "INSERT INTO spans (trace_id, span_id, name, kind, status) \
         VALUES ('{t1}', '0000000000000001', 'root_a', 'AGENT', 'OK')"
    ))
    .unwrap();
    db.query(&format!(
        "INSERT INTO public.spans (trace_id, span_id, name, kind, status) \
         VALUES ('{t1}', '0000000000000002', 'child_b', 'LLM', 'OK')"
    ))
    .unwrap();
    db.query(&format!(
        "INSERT INTO observations (trace_id, span_id, name, kind, status) \
         VALUES ('{t2}', '0000000000000003', 'obs_c', 'TOOL', 'ERROR')"
    ))
    .unwrap();
    db.query(&format!(
        "INSERT INTO tracer_observation_span_v2 (trace_id, span_id, name, kind, status) \
         VALUES ('{t2}', '0000000000000004', 'obs_v2', 'LLM', 'OK')"
    ))
    .unwrap();

    let cnt = db.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(cnt.rows[0][0].as_i64(), Some(4));

    // LWW update via SQL INSERT replaces the older span version.
    db.query(&format!(
        "INSERT INTO spans (trace_id, span_id, name, kind, status, _version) \
         VALUES ('{t1}', '0000000000000001', 'root_a_v2', 'AGENT', 'OK', 5)"
    ))
    .unwrap();
    let name_res = db
        .query("SELECT name FROM spans WHERE span_id = '0000000000000001'")
        .unwrap();
    assert_eq!(name_res.rows[0][0].as_str(), Some("root_a_v2"));

    // Built-in scores and public.scores SQL inserts land in Eval LSM.
    db.query(&format!(
        "INSERT INTO scores (trace_id, name, value, label) \
         VALUES ('{t1}', 'correctness', 0.95, 'pass')"
    ))
    .unwrap();
    db.query(&format!(
        "INSERT INTO public.scores (trace_id, name, value, label) \
         VALUES ('{t2}', 'helpfulness', 0.80, 'good')"
    ))
    .unwrap();
    let sc_cnt = db.query("SELECT COUNT(*) FROM scores").unwrap();
    assert_eq!(sc_cnt.rows[0][0].as_i64(), Some(2));

    // Tenant-scoped roles must be denied SQL INSERT into built-in span/score tables.
    db.create_role(role_def("tenant_writer", "k_tenant_writer", false, false, true))
        .unwrap();
    db.query("CREATE POLICY p_tw ON spans FOR tenant_writer USING project_id = 'tenant_a'")
        .unwrap();

    for sql in [
        format!(
            "INSERT INTO spans (trace_id, span_id, name) VALUES ('{t1}', '0000000000000009', 'x')"
        ),
        format!(
            "INSERT INTO public.spans (trace_id, span_id, name) VALUES ('{t1}', '000000000000000a', 'x')"
        ),
        format!(
            "INSERT INTO scores (trace_id, name, value) VALUES ('{t1}', 'acc', 1.0)"
        ),
    ] {
        let err = db
            .query_as_role(&sql, Some("tenant_writer"))
            .expect_err("tenant-scoped role must be refused SQL INSERT into built-in tables");
        assert!(
            matches!(err, trajectdb::error::DbError::PermissionDenied(_)),
            "expected PermissionDenied, got {err:?}"
        );
    }

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rest_dataset_promote_selectors_respect_validation_and_rls_scope() {
    let dir = make_temp_dir("rest_promote_rls");
    let mut cfg = DbConfig::new(&dir);
    cfg.auth_required = true;
    let db = TrajectDb::open(cfg).unwrap();

    db.create_role(role_def("super_admin", "k_super_admin", true, true, true))
        .unwrap();
    db.create_role(role_def(
        "tenant_a_admin",
        "k_tenant_a_admin",
        false,
        true,
        true,
    ))
    .unwrap();
    db.query("CREATE POLICY p_ta ON spans FOR tenant_a_admin USING project_id = 'tenant_a'")
        .unwrap();

    let tid_a_err = TraceId::new_random();
    let tid_a_ok = TraceId::new_random();
    let tid_b_err = TraceId::new_random();
    db.ingest_spans(vec![
        make_span(tid_a_err, "a_err", "ERROR", Some("tenant_a")),
        make_span(tid_a_ok, "a_ok", "OK", Some("tenant_a")),
        make_span(tid_b_err, "b_err", "ERROR", Some("tenant_b")),
    ])
    .unwrap();

    // Empty body returns 400.
    let resp = handle_request(
        &db,
        &req_with_key("POST", "/api/v1/datasets/promote", "{}", Some("k_super_admin")),
    );
    assert_eq!(resp.status, 400);

    // Non-read-only selector is rejected with 400.
    let resp = handle_request(
        &db,
        &req_with_key(
            "POST",
            "/api/v1/datasets/promote",
            r#"{"name":"bad_sel","query":"CREATE TABLE rogue (id INT)"}"#,
            Some("k_super_admin"),
        ),
    );
    assert_eq!(resp.status, 400);

    // Unmatched selector returns 404 and writes no empty dataset.
    let resp = handle_request(
        &db,
        &req_with_key(
            "POST",
            "/api/v1/datasets/promote",
            r#"{"name":"empty_set","filter":"status = 'NONEXISTENT'"}"#,
            Some("k_super_admin"),
        ),
    );
    assert_eq!(resp.status, 404);
    assert!(db.get_dataset("empty_set", None).unwrap().is_none());

    // Superuser promotes both ERROR traces via `filter`, `where`, and `query`.
    for (ds_name, field, expr) in [
        ("ds_filter", "filter", "status = 'ERROR'"),
        ("ds_where", "where", "status = 'ERROR'"),
        (
            "ds_query",
            "query",
            "SELECT DISTINCT trace_id FROM spans WHERE status = 'ERROR'",
        ),
    ] {
        let body = format!(r#"{{"name":"{ds_name}","{field}":"{expr}"}}"#);
        let resp = handle_request(
            &db,
            &req_with_key("POST", "/api/v1/datasets/promote", &body, Some("k_super_admin")),
        );
        assert_eq!(
            resp.status,
            201,
            "{ds_name}: {}",
            String::from_utf8_lossy(&resp.body)
        );
        let doc = json::parse(std::str::from_utf8(&resp.body).unwrap()).unwrap();
        assert_eq!(doc.get("item_count").and_then(|v| v.as_u64()), Some(2));
    }

    // Tenant-scoped admin sees ONLY its own tenant's ERROR trace when promoting via selector.
    let resp = handle_request(
        &db,
        &req_with_key(
            "POST",
            "/api/v1/datasets/promote",
            r#"{"name":"tenant_a_errors","filter":"status = 'ERROR'"}"#,
            Some("k_tenant_a_admin"),
        ),
    );
    assert_eq!(resp.status, 201, "{}", String::from_utf8_lossy(&resp.body));
    let doc = json::parse(std::str::from_utf8(&resp.body).unwrap()).unwrap();
    assert_eq!(doc.get("item_count").and_then(|v| v.as_u64()), Some(1));
    let items = doc.get("items").and_then(|v| v.as_array()).unwrap();
    assert_eq!(
        items[0].get("source_trace_id").and_then(|v| v.as_str()),
        Some(tid_a_err.to_hex().as_str())
    );

    // Web UI root serves the interactive trace waterfall view.
    let ui_resp = handle_request(&db, &req_with_key("GET", "/", "", None));
    assert_eq!(ui_resp.status, 200);
    let html = std::str::from_utf8(&ui_resp.body).unwrap();
    assert!(html.contains("renderTraceView"));
    assert!(html.contains("wf-bar-track"));
    assert!(html.contains("data-wf-mode=\"json\""));
    assert!(!html.contains("<h3>Execution Tree &amp; Critical Path</h3><pre>"));

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
