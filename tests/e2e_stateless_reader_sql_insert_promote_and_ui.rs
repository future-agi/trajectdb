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

    assert_eq!(
        writer.reader_manifest_epoch(),
        0,
        "stateless writer must not seed reader_manifest_epoch"
    );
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

    // Seed tenant_a and tenant_b traces to test role-aware SQL INSERT scope enforcement.
    let tid_a = "3132333435363738393a3b3c3d3e3f40";
    let tid_b = "4142434445464748494a4b4c4d4e4f50";
    db.query(&format!(
        "INSERT INTO spans (trace_id, span_id, name, project_id) \
         VALUES ('{tid_a}', '00000000000000a1', 'a_root', 'tenant_a')"
    ))
    .unwrap();
    db.query(&format!(
        "INSERT INTO spans (trace_id, span_id, name, project_id) \
         VALUES ('{tid_b}', '00000000000000b1', 'b_root', 'tenant_b')"
    ))
    .unwrap();

    // Role with `spans` RLS (`project_id = 'tenant_a'`): in-scope spans and scores succeed
    // (both direct and inside explicit transactions), while cross-tenant writes are rejected.
    db.create_role(role_def("tenant_writer", "k_tenant_writer", false, false, true))
        .unwrap();
    db.query("CREATE POLICY p_tw ON spans FOR tenant_writer USING project_id = 'tenant_a'")
        .unwrap();

    // In-scope SQL INSERT into spans (explicit and auto-stamped) and scores succeeds.
    db.query_as_role(
        &format!(
            "INSERT INTO spans (trace_id, span_id, name, project_id) \
             VALUES ('{tid_a}', '00000000000000a2', 'a_in_scope', 'tenant_a')"
        ),
        Some("tenant_writer"),
    )
    .expect("in-scope SQL INSERT INTO spans must succeed for policy-restricted role");
    db.query_as_role(
        &format!(
            "INSERT INTO public.spans (trace_id, span_id, name) \
             VALUES ('{tid_a}', '00000000000000a3', 'a_autostamp')"
        ),
        Some("tenant_writer"),
    )
    .expect("auto-stamped SQL INSERT INTO public.spans must succeed for policy-restricted role");
    db.query_as_role(
        &format!(
            "INSERT INTO scores (trace_id, name, value) \
             VALUES ('{tid_a}', 'in_scope_acc', 0.95)"
        ),
        Some("tenant_writer"),
    )
    .expect("in-scope SQL INSERT INTO scores must succeed for policy-restricted role");

    // Cross-tenant spans and scores (across all score aliases) MUST be rejected.
    for sql in [
        format!(
            "INSERT INTO spans (trace_id, span_id, name, project_id) \
             VALUES ('{tid_b}', '00000000000000b9', 'cross_span', 'tenant_b')"
        ),
        format!(
            "INSERT INTO scores (trace_id, name, value) VALUES ('{tid_b}', 'cross_sc', 1.0)"
        ),
        format!(
            "INSERT INTO public.scores (trace_id, name, value) VALUES ('{tid_b}', 'cross_pub', 1.0)"
        ),
        format!(
            "INSERT INTO annotations (trace_id, name, value) VALUES ('{tid_b}', 'cross_ann', 1.0)"
        ),
        format!(
            "INSERT INTO tracer_eval_logger (trace_id, name, value) VALUES ('{tid_b}', 'cross_tel', 1.0)"
        ),
        format!(
            "INSERT INTO scores (trace_id, name, value, project_id) \
             VALUES ('{tid_a}', 'cross_meta', 1.0, 'tenant_b')"
        ),
    ] {
        let err = db
            .query_as_role(&sql, Some("tenant_writer"))
            .expect_err("cross-tenant SQL INSERT must be refused");
        assert!(
            matches!(&err, trajectdb::error::DbError::PermissionDenied(m) if m.contains("cross-tenant")),
            "expected cross-tenant PermissionDenied for `{sql}`, got {err:?}"
        );
    }

    // Explicit transaction: cross-tenant score insert fails immediately BEFORE staging (no partial
    // commit), while in-scope spans + scores commit cleanly once.
    let tx_sess = "tenant_writer_tx_sess";
    db.begin_tx_in(tx_sess).unwrap();
    let tx_err = db
        .query_in_session(
            &format!(
                "INSERT INTO scores (trace_id, name, value) VALUES ('{tid_b}', 'tx_cross', 1.0)"
            ),
            Some("tenant_writer"),
            tx_sess,
        )
        .expect_err("cross-tenant score insert inside BEGIN must fail before staging");
    assert!(matches!(
        &tx_err,
        trajectdb::error::DbError::PermissionDenied(m) if m.contains("cross-tenant")
    ));
    db.rollback_tx_in(tx_sess).unwrap();

    db.begin_tx_in(tx_sess).unwrap();
    db.query_in_session(
        &format!(
            "INSERT INTO spans (trace_id, span_id, name, project_id) \
             VALUES ('{tid_a}', '00000000000000a4', 'tx_ok_span', 'tenant_a')"
        ),
        Some("tenant_writer"),
        tx_sess,
    )
    .unwrap();
    db.query_in_session(
        &format!(
            "INSERT INTO scores (trace_id, name, value) VALUES ('{tid_a}', 'tx_ok_score', 0.88)"
        ),
        Some("tenant_writer"),
        tx_sess,
    )
    .unwrap();
    db.commit_tx_in(tx_sess).unwrap();

    // Roles with a custom-column `spans` policy (`team='alpha'`) or an `observations` policy
    // MUST also be blocked from writing scores onto another tenant's trace.
    db.create_role(role_def("team_writer", "k_team_writer", false, false, true))
        .unwrap();
    db.query("CREATE POLICY p_team ON spans FOR team_writer USING team = 'alpha'")
        .unwrap();
    let team_err = db
        .query_as_role(
            &format!(
                "INSERT INTO scores (trace_id, name, value) VALUES ('{tid_b}', 'team_cross', 1.0)"
            ),
            Some("team_writer"),
        )
        .expect_err("custom-column spans policy must block cross-tenant SQL score insert");
    assert!(matches!(
        &team_err,
        trajectdb::error::DbError::PermissionDenied(m) if m.contains("cross-tenant")
    ));

    db.create_role(role_def("obs_writer", "k_obs_writer", false, false, true))
        .unwrap();
    db.query("CREATE POLICY p_obs ON observations FOR obs_writer USING project_id = 'tenant_a'")
        .unwrap();
    let obs_err = db
        .query_as_role(
            &format!(
                "INSERT INTO scores (trace_id, name, value) VALUES ('{tid_b}', 'obs_cross', 1.0)"
            ),
            Some("obs_writer"),
        )
        .expect_err("observations policy must block cross-tenant SQL score insert");
    assert!(matches!(
        &obs_err,
        trajectdb::error::DbError::PermissionDenied(m) if m.contains("cross-tenant")
    ));

    // Confirm final counts: 4 initial + 2 seeded + 3 in-scope tenant_writer spans = 9 spans;
    // 2 initial + 2 in-scope tenant_writer scores = 4 scores (0 cross-tenant rows landed).
    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(),
        Some(9)
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM scores").unwrap().rows[0][0].as_i64(),
        Some(4)
    );

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn stateless_s3_reader_reloads_rbac_and_rls_on_refresh() {
    let dir = make_temp_dir("stateless_rbac_reload");
    let writer_dir = dir.join("writer");
    let reader_dir = dir.join("reader");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let prefix = "cluster-v3/rbac-shard";

    let mut w_cfg = DbConfig::new(&writer_dir);
    w_cfg.auth_required = true;
    w_cfg.cold_store = Some(Arc::clone(&store));
    w_cfg.object_store_prefix = prefix.into();
    w_cfg.object_store_primary = false;
    w_cfg = w_cfg.with_stateless_s3(
        Arc::clone(&store),
        StatelessS3Config::new(prefix.to_string(), writer_dir.join("stateless_cache"))
            .with_manifest_poll_ttl_ms(10),
    );
    let writer = TrajectDb::open(w_cfg).unwrap();

    writer
        .create_role(role_def("temp_reader", "k_temp_reader", false, false, false))
        .unwrap();
    writer
        .create_role(role_def(
            "scoped_reader",
            "k_scoped_reader",
            false,
            false,
            false,
        ))
        .unwrap();
    writer
        .query("CREATE POLICY p_init ON spans FOR scoped_reader USING project_id = 'tenant_a'")
        .unwrap();
    writer
        .ingest_spans(vec![
            make_span(TraceId::new_random(), "a1", "OK", Some("tenant_a")),
            make_span(TraceId::new_random(), "b1", "OK", Some("tenant_b")),
            make_span(TraceId::new_random(), "b2", "OK", Some("tenant_b")),
        ])
        .unwrap();

    let mut r_cfg = DbConfig::new(&reader_dir)
        .with_read_only(true)
        .with_manifest_poll_interval_ms(10);
    r_cfg.auth_required = true;
    r_cfg.cold_store = Some(Arc::clone(&store));
    r_cfg.object_store_prefix = prefix.into();
    r_cfg.object_store_primary = false;
    r_cfg = r_cfg.with_stateless_s3(
        Arc::clone(&store),
        StatelessS3Config::new(prefix.to_string(), reader_dir.join("stateless_cache"))
            .with_manifest_poll_ttl_ms(10),
    );
    let reader = TrajectDb::open(r_cfg).unwrap();

    let first_cell_i64 = |resp_body: &[u8]| -> Option<i64> {
        let doc = json::parse(std::str::from_utf8(resp_body).unwrap()).unwrap();
        let row0 = doc.get("rows")?.as_array()?.first()?;
        match row0 {
            JsonValue::Array(a) => a.first()?.as_i64(),
            JsonValue::Object(m) => m.values().next()?.as_i64(),
            _ => None,
        }
    };

    // Initially `temp_reader` has access and `scoped_reader` sees only tenant_a (1 row).
    let q_body = r#"{"query":"SELECT COUNT(*) AS c FROM spans"}"#;
    let resp = handle_request(
        &reader,
        &req_with_key("POST", "/api/v1/query", q_body, Some("k_temp_reader")),
    );
    assert_eq!(resp.status, 200);
    let resp_a = handle_request(
        &reader,
        &req_with_key("POST", "/api/v1/query", q_body, Some("k_scoped_reader")),
    );
    assert_eq!(resp_a.status, 200);
    assert_eq!(first_cell_i64(&resp_a.body), Some(1));

    // Drop `temp_reader` and switch `scoped_reader` RLS policy to `tenant_b` WITHOUT writing new spans.
    writer.query("DROP ROLE temp_reader").unwrap();
    writer.query("DROP POLICY p_init").unwrap();
    writer
        .query("CREATE POLICY p_b ON spans FOR scoped_reader USING project_id = 'tenant_b'")
        .unwrap();

    assert!(
        reader.refresh_object_store_manifest_nonblocking().unwrap(),
        "refresh must detect updated rbac_state.json even when span manifest epoch is unchanged"
    );

    // Dropped role is immediately denied without restarting the reader.
    let resp_dropped = handle_request(
        &reader,
        &req_with_key("POST", "/api/v1/query", q_body, Some("k_temp_reader")),
    );
    assert!(
        resp_dropped.status == 401 || resp_dropped.status == 403,
        "dropped role must lose access after refresh, got {}",
        resp_dropped.status
    );

    // Updated RLS policy now shows tenant_b (2 rows) instead of tenant_a (1 row).
    let resp_b = handle_request(
        &reader,
        &req_with_key("POST", "/api/v1/query", q_body, Some("k_scoped_reader")),
    );
    assert_eq!(resp_b.status, 200);
    assert_eq!(first_cell_i64(&resp_b.body), Some(2));

    drop(reader);
    drop(writer);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn stateless_s3_readonly_reader_with_kms_makes_zero_object_store_puts() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use trajectdb::error::Result;
    use trajectdb::security::enterprise::LocalKmsProvider;

    struct CountingStore {
        inner: InMemoryObjectStore,
        puts: AtomicUsize,
    }
    impl ObjectStore for CountingStore {
        fn put(&self, key: &str, data: &[u8]) -> Result<()> {
            self.puts.fetch_add(1, Ordering::SeqCst);
            self.inner.put(key, data)
        }
        fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
            self.puts.fetch_add(1, Ordering::SeqCst);
            self.inner.put_if_none_match(key, data)
        }
        fn get(&self, key: &str) -> Result<Vec<u8>> {
            self.inner.get(key)
        }
        fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
            self.inner.get_range(key, start, end_inclusive)
        }
        fn exists(&self, key: &str) -> Result<bool> {
            self.inner.exists(key)
        }
        fn delete(&self, key: &str) -> Result<()> {
            self.inner.delete(key)
        }
        fn list(&self, prefix: &str) -> Result<Vec<String>> {
            self.inner.list(prefix)
        }
    }

    let dir = make_temp_dir("stateless_kms_ro");
    let writer_dir = dir.join("writer");
    let reader_dir = dir.join("reader");
    let counting = Arc::new(CountingStore {
        inner: InMemoryObjectStore::new(),
        puts: AtomicUsize::new(0),
    });
    let store: Arc<dyn ObjectStore> = counting.clone();
    let prefix = "cluster-v3/kms-shard";
    let kms = Arc::new(LocalKmsProvider::from_secret("stateless-reader-test-kek"));

    let mut w_cfg = DbConfig::new(&writer_dir);
    w_cfg.kms_provider = Some(kms.clone());
    w_cfg.cold_store = Some(Arc::clone(&store));
    w_cfg.object_store_prefix = prefix.into();
    w_cfg.object_store_primary = false;
    w_cfg = w_cfg.with_stateless_s3(
        Arc::clone(&store),
        StatelessS3Config::new(prefix.to_string(), writer_dir.join("stateless_cache"))
            .with_manifest_poll_ttl_ms(10),
    );
    let writer = TrajectDb::open(w_cfg).unwrap();
    writer
        .ingest_spans(vec![make_span(TraceId::new_random(), "kms_span", "OK", None)])
        .unwrap();

    let env_key = format!("{prefix}/stateless_state/kms_envelopes.json");
    let env_before = store.get(&env_key).unwrap();
    counting.puts.store(0, Ordering::SeqCst);

    let mut r_cfg = DbConfig::new(&reader_dir)
        .with_read_only(true)
        .with_manifest_poll_interval_ms(10);
    r_cfg.kms_provider = Some(kms);
    r_cfg.cold_store = Some(Arc::clone(&store));
    r_cfg.object_store_prefix = prefix.into();
    r_cfg.object_store_primary = false;
    r_cfg = r_cfg.with_stateless_s3(
        Arc::clone(&store),
        StatelessS3Config::new(prefix.to_string(), reader_dir.join("stateless_cache"))
            .with_manifest_poll_ttl_ms(10),
    );
    let reader = TrajectDb::open(r_cfg).unwrap();
    assert_eq!(
        counting.puts.load(Ordering::SeqCst),
        0,
        "read-only stateless reader with KMS must make zero object-store PUTs on open"
    );
    assert_eq!(store.get(&env_key).unwrap(), env_before);
    assert_eq!(
        reader.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(),
        Some(1)
    );

    drop(reader);
    drop(writer);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reader_started_before_stateless_writer_first_commit_activates_on_refresh() {
    let dir = make_temp_dir("stateless_reader_early");
    let writer_dir = dir.join("writer");
    let reader_dir = dir.join("reader");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let prefix = "cluster-v3/early-shard";

    // Start reader FIRST on an empty prefix in classic object-store-primary mode (no --stateless-s3).
    let mut r_cfg = DbConfig::new(&reader_dir)
        .with_read_only(true)
        .with_manifest_poll_interval_ms(10);
    r_cfg.cold_store = Some(Arc::clone(&store));
    r_cfg.object_store_primary = true;
    r_cfg.object_store_prefix = prefix.into();
    let reader = TrajectDb::open(r_cfg).unwrap();
    assert!(!reader.is_stateless_s3());
    assert_eq!(reader.reader_manifest_epoch(), 0);
    assert_eq!(
        reader.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(),
        Some(0)
    );

    // Now start the stateless-S3 writer on the same prefix and commit 25 spans.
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
    let batch: Vec<Span> = (0..25)
        .map(|i| make_span(TraceId::new_random(), &format!("early-{i}"), "OK", None))
        .collect();
    writer.ingest_spans(batch).unwrap();

    // Refreshing the already-running reader automatically switches to stateless-S3 and serves all rows.
    assert!(
        reader.refresh_object_store_manifest_nonblocking().unwrap(),
        "refresh must activate stateless-S3 layout when it appears on a previously empty prefix"
    );
    assert!(reader.is_stateless_s3());
    assert!(reader.reader_manifest_epoch() >= 1);
    assert_eq!(
        reader.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(),
        Some(25)
    );

    drop(reader);
    drop(writer);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn coordinator_dataset_promote_selectors_and_validation() {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;
    use trajectdb::cluster::coordinator::{
        parse_shard_spec, spawn_coordinator_with_config, CoordinatorConfig,
    };
    use trajectdb::server::http::spawn_server;

    fn http_req(addr: &str, method: &str, path: &str, body: &str) -> (u16, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let raw = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        s.write_all(raw.as_bytes()).unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).unwrap();
        let text = String::from_utf8_lossy(&buf).into_owned();
        let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        (status, resp_body.to_string())
    }

    let dir = make_temp_dir("coord_promote_sel");
    let db0 = TrajectDb::open(DbConfig::new(dir.join("s0"))).unwrap();
    let db1 = TrajectDb::open(DbConfig::new(dir.join("s1"))).unwrap();
    let s0 = spawn_server(db0, "127.0.0.1:0", 2).unwrap();
    let s1 = spawn_server(db1, "127.0.0.1:0", 2).unwrap();
    let ring = parse_shard_spec(&format!("0=http://{},1=http://{}", s0.addr, s1.addr)).unwrap();
    let mut ccfg = CoordinatorConfig::new("127.0.0.1:0");
    ccfg.workers = 2;
    let coord = spawn_coordinator_with_config(ring, ccfg).unwrap();
    let caddr = coord.addr.to_string();

    // Seed 3 ERROR traces + 2 OK traces across the 2 shards via the coordinator.
    for i in 1..=5u128 {
        let tid = format!("{:032x}", i * 0x1111_2222_3333_4444_5555_6666_7777_8888u128);
        let sid = format!("{:016x}", 0x9000 + i);
        let status = if i <= 3 { "ERROR" } else { "OK" };
        let body = format!(
            r#"{{"spans":[{{"trace_id":"{tid}","span_id":"{sid}","name":"step","kind":"LLM","status":"{status}"}}]}}"#
        );
        let (st, resp) = http_req(&caddr, "POST", "/api/v1/spans/batch", &body);
        assert_eq!(st, 201, "ingest {i}: {resp}");
    }

    // Empty body and blank trace_ids return 400 on coordinator.
    let (st, _) = http_req(&caddr, "POST", "/api/v1/datasets/promote", "{}");
    assert_eq!(st, 400);
    let (st, _) = http_req(
        &caddr,
        "POST",
        "/api/v1/datasets/promote",
        r#"{"name":"bad_blank","trace_ids":[""]}"#,
    );
    assert_eq!(st, 400);

    // Unmatched filter returns 404 without writing an empty version.
    let (st, _) = http_req(
        &caddr,
        "POST",
        "/api/v1/datasets/promote",
        r#"{"name":"coord_none","filter":"status = 'NONEXISTENT'"}"#,
    );
    assert_eq!(st, 404);
    let (st, _) = http_req(&caddr, "GET", "/api/v1/datasets/coord_none", "");
    assert_eq!(st, 404);

    // Matching filter gathers all 3 ERROR traces across both shards and writes version 1.
    let (st, resp) = http_req(
        &caddr,
        "POST",
        "/api/v1/datasets/promote",
        r#"{"name":"coord_err_ds","filter":"status = 'ERROR'"}"#,
    );
    assert_eq!(st, 201, "coord selector promote: {resp}");
    let doc = json::parse(&resp).unwrap();
    assert_eq!(doc.get("item_count").and_then(|v| v.as_u64()), Some(3));

    drop(coord);
    drop(s0);
    drop(s1);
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

    // Web UI root serves the interactive trace waterfall view with bounded DOM paging.
    let ui_resp = handle_request(&db, &req_with_key("GET", "/", "", None));
    assert_eq!(ui_resp.status, 200);
    let html = std::str::from_utf8(&ui_resp.body).unwrap();
    assert!(html.contains("renderTraceView"));
    assert!(html.contains("wf-bar-track"));
    assert!(html.contains("data-wf-mode=\"json\""));
    assert!(html.contains("cacheRenderLimit"));
    assert!(html.contains("steps.slice(0, effectiveLimit)"));
    assert!(html.contains("WF_MAX_ANOMALY_CHIPS"));
    assert!(html.contains("anomalies.slice(0, WF_MAX_ANOMALY_CHIPS)"));
    assert!(html.contains("attrs.slice(0, WF_MAX_RENDER_LIMIT)"));
    assert!(!html.contains("<h3>Execution Tree &amp; Critical Path</h3><pre>"));

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn stateless_s3_reader_drops_roles_policies_and_scores_after_sst_flush_and_restart() {
    let dir = make_temp_dir("stateless_rbac_flush_restart");
    let writer_dir = dir.join("writer");
    let reader_dir = dir.join("reader");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let prefix = "cluster-v3/rbac-flush-shard";

    let mut w_cfg = DbConfig::new(&writer_dir);
    w_cfg.auth_required = true;
    w_cfg.eval_lsm_flush_bytes = 32 * 1024;
    w_cfg.cold_store = Some(Arc::clone(&store));
    w_cfg.object_store_prefix = prefix.into();
    w_cfg.object_store_primary = false;
    w_cfg = w_cfg.with_stateless_s3(
        Arc::clone(&store),
        StatelessS3Config::new(prefix.to_string(), writer_dir.join("stateless_cache"))
            .with_manifest_poll_ttl_ms(10),
    );
    let writer = TrajectDb::open(w_cfg).unwrap();

    writer
        .create_role(role_def("role_drop", "k_role_drop", false, false, false))
        .unwrap();
    writer
        .create_role(role_def("role_keep", "k_role_keep", false, false, false))
        .unwrap();
    writer
        .query("CREATE POLICY pol_drop ON spans FOR role_keep USING project_id = 'tenant_a'")
        .unwrap();
    let tid = TraceId::new_random();
    writer
        .ingest_spans(vec![
            make_span(tid, "a1", "OK", Some("tenant_a")),
            make_span(TraceId::new_random(), "b1", "OK", Some("tenant_b")),
            make_span(TraceId::new_random(), "b2", "OK", Some("tenant_b")),
        ])
        .unwrap();

    // Seed > 64 KiB of scores so a reader with `eval_lsm_flush_bytes = 32 KiB` flushes
    // roles/policies/scores out of its memtable into local `.tsst` files on disk.
    let pad = "p".repeat(1600);
    let mut scores = Vec::new();
    for i in 0..48 {
        let sc = trajectdb::model::eval::EvalScore::from_json(
            &json::parse(&format!(
                r#"{{"score_id":"sc_flush_{i:02}","trace_id":"{}","name":"metric_{i}","value":0.9,"comment":"{pad}_{i:04}"}}"#,
                tid.to_hex()
            ))
            .unwrap(),
        )
        .unwrap();
        scores.push(sc);
    }
    let dropped_score_key = scores[0].lsm_key();
    writer.put_scores(scores).unwrap();

    let open_reader = || {
        let mut r_cfg = DbConfig::new(&reader_dir)
            .with_read_only(true)
            .with_manifest_poll_interval_ms(10);
        r_cfg.auth_required = true;
        r_cfg.eval_lsm_flush_bytes = 32 * 1024;
        r_cfg.cold_store = Some(Arc::clone(&store));
        r_cfg.object_store_prefix = prefix.into();
        r_cfg.object_store_primary = false;
        r_cfg = r_cfg.with_stateless_s3(
            Arc::clone(&store),
            StatelessS3Config::new(prefix.to_string(), reader_dir.join("stateless_cache"))
                .with_manifest_poll_ttl_ms(10),
        );
        TrajectDb::open(r_cfg).unwrap()
    };

    let first_cell_i64 = |resp_body: &[u8]| -> Option<i64> {
        let doc = json::parse(std::str::from_utf8(resp_body).unwrap()).unwrap();
        let row0 = doc.get("rows")?.as_array()?.first()?;
        match row0 {
            JsonValue::Array(a) => a.first()?.as_i64(),
            JsonValue::Object(m) => m.values().next()?.as_i64(),
            _ => None,
        }
    };

    let reader = open_reader();
    // Confirm the reader's isolated eval store actually flushed at least one `.tsst` to disk.
    let sst_count = reader.stats().unwrap().eval_lsm_ssts;
    assert!(
        sst_count >= 1,
        "test setup must flush reader eval_lsm to local .tsst files (found {sst_count})"
    );

    let q_spans = r#"{"query":"SELECT COUNT(*) AS c FROM spans"}"#;
    let q_scores = r#"{"query":"SELECT COUNT(*) AS c FROM scores"}"#;
    assert_eq!(
        handle_request(
            &reader,
            &req_with_key("POST", "/api/v1/query", q_spans, Some("k_role_drop")),
        )
        .status,
        200
    );
    let keep_before = handle_request(
        &reader,
        &req_with_key("POST", "/api/v1/query", q_spans, Some("k_role_keep")),
    );
    assert_eq!(keep_before.status, 200);
    assert_eq!(first_cell_i64(&keep_before.body), Some(1));
    let scores_before = handle_request(
        &reader,
        &req_with_key("POST", "/api/v1/query", q_scores, Some("k_role_keep")),
    );
    assert_eq!(first_cell_i64(&scores_before.body), Some(48));

    // Drop the role, drop the RLS policy, and delete one score on the writer.
    writer.query("DROP ROLE role_drop").unwrap();
    writer.query("DROP POLICY pol_drop").unwrap();
    writer.delete_score(&dropped_score_key).unwrap();

    assert!(reader.refresh_object_store_manifest_nonblocking().unwrap());

    // After refresh: dropped role is denied, dropped policy no longer filters tenant_b, and deleted score is gone.
    let drop_after_refresh = handle_request(
        &reader,
        &req_with_key("POST", "/api/v1/query", q_spans, Some("k_role_drop")),
    );
    assert!(
        drop_after_refresh.status == 401 || drop_after_refresh.status == 403,
        "dropped role must be denied after refresh even when eval_lsm flushed SSTs, got {}",
        drop_after_refresh.status
    );
    let keep_after_refresh = handle_request(
        &reader,
        &req_with_key("POST", "/api/v1/query", q_spans, Some("k_role_keep")),
    );
    assert_eq!(keep_after_refresh.status, 200);
    assert_eq!(
        first_cell_i64(&keep_after_refresh.body),
        Some(3),
        "dropped RLS policy must stop restricting role_keep after refresh"
    );
    let scores_after_refresh = handle_request(
        &reader,
        &req_with_key("POST", "/api/v1/query", q_scores, Some("k_role_keep")),
    );
    assert_eq!(
        first_cell_i64(&scores_after_refresh.body),
        Some(47),
        "deleted score must disappear after refresh"
    );

    // Restart the reader on the exact same `reader_dir` and confirm nothing resurrects from disk.
    drop(reader);
    let restarted = open_reader();
    let drop_after_restart = handle_request(
        &restarted,
        &req_with_key("POST", "/api/v1/query", q_spans, Some("k_role_drop")),
    );
    assert!(
        drop_after_restart.status == 401 || drop_after_restart.status == 403,
        "dropped role must remain denied after reader restart, got {}",
        drop_after_restart.status
    );
    let keep_after_restart = handle_request(
        &restarted,
        &req_with_key("POST", "/api/v1/query", q_spans, Some("k_role_keep")),
    );
    assert_eq!(first_cell_i64(&keep_after_restart.body), Some(3));
    let scores_after_restart = handle_request(
        &restarted,
        &req_with_key("POST", "/api/v1/query", q_scores, Some("k_role_keep")),
    );
    assert_eq!(first_cell_i64(&scores_after_restart.body), Some(47));

    drop(restarted);
    drop(writer);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sql_insert_builtin_spans_and_scores_transaction_commit_rollback_and_savepoint() {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;
    use trajectdb::server::pgwire::spawn_pgwire_server;

    fn pg_connect(addr: &str) -> TcpStream {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut body = Vec::new();
        body.extend_from_slice(&196608u32.to_be_bytes());
        body.extend_from_slice(b"user\0postgres\0database\0default\0\0");
        let len = (body.len() + 4) as u32;
        s.write_all(&len.to_be_bytes()).unwrap();
        s.write_all(&body).unwrap();
        s.flush().unwrap();
        loop {
            let mut hdr = [0u8; 5];
            s.read_exact(&mut hdr).unwrap();
            let mlen = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize - 4;
            let mut payload = vec![0u8; mlen];
            if mlen > 0 {
                s.read_exact(&mut payload).unwrap();
            }
            if hdr[0] == b'Z' {
                break;
            }
            assert_ne!(hdr[0], b'E');
        }
        s
    }

    fn pg_exec(s: &mut TcpStream, sql: &str) -> (Option<String>, String) {
        let mut msg = Vec::with_capacity(sql.len() + 6);
        msg.push(b'Q');
        msg.extend_from_slice(&((sql.len() + 5) as u32).to_be_bytes());
        msg.extend_from_slice(sql.as_bytes());
        msg.push(0);
        s.write_all(&msg).unwrap();
        s.flush().unwrap();
        let mut err_code = None;
        let mut err_msg = String::new();
        loop {
            let mut hdr = [0u8; 5];
            s.read_exact(&mut hdr).unwrap();
            let mlen = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize - 4;
            let mut body = vec![0u8; mlen];
            if mlen > 0 {
                s.read_exact(&mut body).unwrap();
            }
            if hdr[0] == b'E' {
                let mut pos = 0usize;
                while pos < body.len() && body[pos] != 0 {
                    let f = body[pos];
                    pos += 1;
                    let z = body[pos..]
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(body.len() - pos);
                    let v = String::from_utf8_lossy(&body[pos..pos + z]).to_string();
                    pos += z + 1;
                    if f == b'C' {
                        err_code = Some(v);
                    } else if f == b'M' {
                        err_msg = v;
                    }
                }
            } else if hdr[0] == b'Z' {
                break;
            }
        }
        (err_code, err_msg)
    }

    let dir = make_temp_dir("sql_tx_builtin_insert");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let pg = spawn_pgwire_server(db.clone(), "127.0.0.1:0").unwrap();
    let mut conn = pg_connect(&pg.addr);

    let tid = "0a0b0c0d0e0f10111213141516171819";

    // 1. ROLLBACK discards inserts into spans, public.spans, observations,
    //    tracer_observation_span_v2, scores, annotations, and tracer_eval_logger.
    assert_eq!(pg_exec(&mut conn, "BEGIN").0, None);
    for sql in [
        format!("INSERT INTO spans (trace_id, span_id, name) VALUES ('{tid}', '0000000000000101', 'rb_sp')"),
        format!("INSERT INTO public.spans (trace_id, span_id, name) VALUES ('{tid}', '0000000000000102', 'rb_pub')"),
        format!("INSERT INTO observations (trace_id, span_id, name) VALUES ('{tid}', '0000000000000103', 'rb_obs')"),
        format!("INSERT INTO tracer_observation_span_v2 (trace_id, span_id, name) VALUES ('{tid}', '0000000000000104', 'rb_v2')"),
        format!("INSERT INTO scores (trace_id, name, value) VALUES ('{tid}', 'rb_sc', 0.5)"),
        format!("INSERT INTO annotations (trace_id, name, value) VALUES ('{tid}', 'rb_ann', 0.6)"),
        format!("INSERT INTO tracer_eval_logger (trace_id, name, value) VALUES ('{tid}', 'rb_tel', 0.7)"),
    ] {
        let (code, msg) = pg_exec(&mut conn, &sql);
        assert_eq!(code, None, "staging `{sql}` failed: {msg}");
    }
    // Before COMMIT, nothing is visible to external readers.
    assert_eq!(db.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(), Some(0));
    assert_eq!(db.query("SELECT COUNT(*) FROM scores").unwrap().rows[0][0].as_i64(), Some(0));
    assert_eq!(pg_exec(&mut conn, "ROLLBACK").0, None);
    assert_eq!(db.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(), Some(0));
    assert_eq!(db.query("SELECT COUNT(*) FROM scores").unwrap().rows[0][0].as_i64(), Some(0));

    // 2. BEGIN / SAVEPOINT / ROLLBACK TO SAVEPOINT / COMMIT commits only pre-savepoint writes once.
    assert_eq!(pg_exec(&mut conn, "BEGIN").0, None);
    for sql in [
        format!("INSERT INTO spans (trace_id, span_id, name) VALUES ('{tid}', '0000000000000201', 'ok_sp')"),
        format!("INSERT INTO public.spans (trace_id, span_id, name) VALUES ('{tid}', '0000000000000202', 'ok_pub')"),
        format!("INSERT INTO observations (trace_id, span_id, name) VALUES ('{tid}', '0000000000000203', 'ok_obs')"),
        format!("INSERT INTO scores (trace_id, name, value) VALUES ('{tid}', 'ok_sc', 0.9)"),
    ] {
        let (code, msg) = pg_exec(&mut conn, &sql);
        assert_eq!(code, None, "pre-savepoint `{sql}` failed: {msg}");
    }
    assert_eq!(pg_exec(&mut conn, "SAVEPOINT sp_builtin").0, None);
    for sql in [
        format!("INSERT INTO tracer_observation_span_v2 (trace_id, span_id, name) VALUES ('{tid}', '0000000000000299', 'sp_rb_v2')"),
        format!("INSERT INTO tracer_eval_logger (trace_id, name, value) VALUES ('{tid}', 'sp_rb_tel', 0.1)"),
    ] {
        let (code, msg) = pg_exec(&mut conn, &sql);
        assert_eq!(code, None, "post-savepoint `{sql}` failed: {msg}");
    }
    assert_eq!(pg_exec(&mut conn, "ROLLBACK TO SAVEPOINT sp_builtin").0, None);
    assert_eq!(pg_exec(&mut conn, "COMMIT").0, None);

    assert_eq!(db.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(), Some(3));
    assert_eq!(db.query("SELECT COUNT(*) FROM scores").unwrap().rows[0][0].as_i64(), Some(1));

    // 3. BEGIN READ ONLY refuses built-in span/score inserts without writing.
    assert_eq!(pg_exec(&mut conn, "BEGIN READ ONLY").0, None);
    let (ro_code, _) = pg_exec(
        &mut conn,
        &format!("INSERT INTO spans (trace_id, span_id, name) VALUES ('{tid}', '0000000000000301', 'ro')"),
    );
    assert!(ro_code.is_some(), "BEGIN READ ONLY must refuse INSERT INTO spans");
    let _ = pg_exec(&mut conn, "ROLLBACK");
    assert_eq!(db.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(), Some(3));

    drop(conn);
    drop(pg);
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
#[test]
fn tx_savepoint_rollback_mixed_user_table_and_builtin_writes() {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use trajectdb::server::pgwire::spawn_pgwire_server;

    fn pg_connect(addr: &str) -> TcpStream {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(10))).unwrap();
        let params = b"user\0postgres\0database\0default\0\0";
        let mut startup = Vec::new();
        startup.extend_from_slice(&((8 + params.len()) as i32).to_be_bytes());
        startup.extend_from_slice(&196608i32.to_be_bytes());
        startup.extend_from_slice(params);
        s.write_all(&startup).unwrap();
        loop {
            let mut hdr = [0u8; 5];
            s.read_exact(&mut hdr).unwrap();
            let len = i32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize - 4;
            let mut body = vec![0u8; len];
            s.read_exact(&mut body).unwrap();
            if hdr[0] == b'Z' {
                break;
            }
        }
        s
    }

    fn pg_exec(s: &mut TcpStream, sql: &str) -> (Option<String>, String) {
        let mut msg = Vec::new();
        msg.push(b'Q');
        msg.extend_from_slice(&((4 + sql.len() + 1) as i32).to_be_bytes());
        msg.extend_from_slice(sql.as_bytes());
        msg.push(0);
        s.write_all(&msg).unwrap();
        let mut err_code = None;
        let mut err_msg = String::new();
        loop {
            let mut hdr = [0u8; 5];
            s.read_exact(&mut hdr).unwrap();
            let len = i32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize - 4;
            let mut body = vec![0u8; len];
            s.read_exact(&mut body).unwrap();
            if hdr[0] == b'E' {
                let mut i = 0;
                while i < body.len() && body[i] != 0 {
                    let field = body[i];
                    i += 1;
                    let end = body[i..].iter().position(|&b| b == 0).unwrap() + i;
                    let val = String::from_utf8_lossy(&body[i..end]).to_string();
                    if field == b'C' {
                        err_code = Some(val);
                    } else if field == b'M' {
                        err_msg = val;
                    }
                    i = end + 1;
                }
            } else if hdr[0] == b'Z' {
                break;
            }
        }
        (err_code, err_msg)
    }

    let dir = make_temp_dir("tx_mixed_sp");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let pg = spawn_pgwire_server(db.clone(), "127.0.0.1:0").unwrap();
    let mut conn = pg_connect(&pg.addr);

    // Seed a relational user table with one committed row before BEGIN.
    assert_eq!(
        pg_exec(&mut conn, "CREATE TABLE mix_items (id INT PRIMARY KEY, label TEXT NOT NULL)").0,
        None
    );
    assert_eq!(
        pg_exec(&mut conn, "INSERT INTO mix_items (id, label) VALUES (1, 'committed')").0,
        None
    );

    let tid_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let tid_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let tid_c = "cccccccccccccccccccccccccccccccc";

    // 1. Mixed user-table + built-in spans/scores writes across SAVEPOINT / ROLLBACK TO SAVEPOINT / COMMIT.
    assert_eq!(pg_exec(&mut conn, "BEGIN").0, None);
    for sql in [
        "INSERT INTO mix_items (id, label) VALUES (2, 'kept_user')".to_string(),
        "UPDATE mix_items SET label = 'updated_before_sp1' WHERE id = 1".to_string(),
        format!("INSERT INTO spans (trace_id, span_id, name) VALUES ('{tid_a}', '00000000000000a1', 'kept_span')"),
        format!("INSERT INTO scores (trace_id, name, value) VALUES ('{tid_a}', 'kept_score', 0.9)"),
    ] {
        let (code, msg) = pg_exec(&mut conn, &sql);
        assert_eq!(code, None, "pre-savepoint `{sql}` failed: {msg}");
    }

    // SET TRANSACTION READ ONLY must fail once writes exist.
    let (ro_after_mix, _) = pg_exec(&mut conn, "SET TRANSACTION READ ONLY");
    assert!(ro_after_mix.is_some(), "SET TRANSACTION READ ONLY must reject after mixed writes");
    // PGwire puts the tx into aborted state on error; start a fresh tx for the main savepoint test.
    assert_eq!(pg_exec(&mut conn, "ROLLBACK").0, None);
    assert_eq!(
        db.query("SELECT id, label FROM mix_items ORDER BY id").unwrap().rows,
        vec![vec![JsonValue::Int(1), JsonValue::String("committed".into())]],
        "ROLLBACK must discard user-table overlay writes"
    );
    assert_eq!(db.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(), Some(0));
    assert_eq!(db.query("SELECT COUNT(*) FROM scores").unwrap().rows[0][0].as_i64(), Some(0));

    // Fresh transaction: pre-savepoint mixed writes -> SAVEPOINT sp1 -> post-savepoint mixed writes
    // -> ROLLBACK TO SAVEPOINT sp1 -> post-rollback mixed writes -> COMMIT.
    assert_eq!(pg_exec(&mut conn, "BEGIN").0, None);
    for sql in [
        "INSERT INTO mix_items (id, label) VALUES (2, 'kept_user')".to_string(),
        "UPDATE mix_items SET label = 'updated_before_sp1' WHERE id = 1".to_string(),
        format!("INSERT INTO spans (trace_id, span_id, name) VALUES ('{tid_a}', '00000000000000a1', 'kept_span')"),
        format!("INSERT INTO scores (trace_id, name, value) VALUES ('{tid_a}', 'kept_score', 0.9)"),
    ] {
        let (code, msg) = pg_exec(&mut conn, &sql);
        assert_eq!(code, None, "pre-sp1 `{sql}` failed: {msg}");
    }
    assert_eq!(pg_exec(&mut conn, "SAVEPOINT sp1").0, None);
    for sql in [
        "INSERT INTO mix_items (id, label) VALUES (3, 'rolled_back_user')".to_string(),
        "UPDATE mix_items SET label = 'rolled_back_update' WHERE id = 1".to_string(),
        "DELETE FROM mix_items WHERE id = 2".to_string(),
        format!("INSERT INTO spans (trace_id, span_id, name) VALUES ('{tid_b}', '00000000000000b1', 'rolled_back_span')"),
        format!("INSERT INTO scores (trace_id, name, value) VALUES ('{tid_b}', 'rolled_back_score', 0.1)"),
    ] {
        let (code, msg) = pg_exec(&mut conn, &sql);
        assert_eq!(code, None, "post-sp1 `{sql}` failed: {msg}");
    }
    assert_eq!(pg_exec(&mut conn, "ROLLBACK TO SAVEPOINT sp1").0, None);
    for sql in [
        "INSERT INTO mix_items (id, label) VALUES (4, 'after_rollback_user')".to_string(),
        format!("INSERT INTO spans (trace_id, span_id, name) VALUES ('{tid_c}', '00000000000000c1', 'after_rollback_span')"),
    ] {
        let (code, msg) = pg_exec(&mut conn, &sql);
        assert_eq!(code, None, "post-rollback `{sql}` failed: {msg}");
    }
    assert_eq!(pg_exec(&mut conn, "COMMIT").0, None);

    assert_eq!(
        db.query("SELECT id, label FROM mix_items ORDER BY id").unwrap().rows,
        vec![
            vec![JsonValue::Int(1), JsonValue::String("updated_before_sp1".into())],
            vec![JsonValue::Int(2), JsonValue::String("kept_user".into())],
            vec![JsonValue::Int(4), JsonValue::String("after_rollback_user".into())],
        ],
        "user-table overlay must preserve pre-sp1 + post-rollback writes and undo post-sp1 writes"
    );
    assert_eq!(
        db.query("SELECT name FROM spans ORDER BY name").unwrap().rows,
        vec![
            vec![JsonValue::String("after_rollback_span".into())],
            vec![JsonValue::String("kept_span".into())],
        ],
        "spans must preserve pre-sp1 + post-rollback writes and undo post-sp1 writes"
    );
    assert_eq!(
        db.query("SELECT name FROM scores ORDER BY name").unwrap().rows,
        vec![vec![JsonValue::String("kept_score".into())]],
        "scores must preserve pre-sp1 write and undo post-sp1 write"
    );

    // 2. SET TRANSACTION READ ONLY must also reject after a built-in-only write (has_writes() covers staged_builtin_writes).
    assert_eq!(pg_exec(&mut conn, "BEGIN").0, None);
    assert_eq!(
        pg_exec(
            &mut conn,
            &format!("INSERT INTO spans (trace_id, span_id, name) VALUES ('{tid_b}', '00000000000000b2', 'only_builtin')"),
        )
        .0,
        None
    );
    let (ro_builtin_code, _) = pg_exec(&mut conn, "SET TRANSACTION READ ONLY");
    assert!(
        ro_builtin_code.is_some(),
        "SET TRANSACTION READ ONLY must reject after a built-in span write"
    );
    assert_eq!(pg_exec(&mut conn, "ROLLBACK").0, None);
    assert_eq!(db.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(), Some(2));

    // 3. Rolling back to a savepoint taken before any writes clears has_writes() for both overlays and built-ins,
    //    allowing SET TRANSACTION READ ONLY to succeed and COMMIT cleanly with zero writes.
    assert_eq!(pg_exec(&mut conn, "BEGIN").0, None);
    assert_eq!(pg_exec(&mut conn, "SAVEPOINT s0").0, None);
    assert_eq!(
        pg_exec(&mut conn, "INSERT INTO mix_items (id, label) VALUES (99, 'ephemeral')").0,
        None
    );
    assert_eq!(
        pg_exec(
            &mut conn,
            &format!("INSERT INTO spans (trace_id, span_id, name) VALUES ('{tid_b}', '00000000000000b3', 'ephemeral_span')"),
        )
        .0,
        None
    );
    assert_eq!(pg_exec(&mut conn, "ROLLBACK TO SAVEPOINT s0").0, None);
    let (ro_after_rb, ro_msg) = pg_exec(&mut conn, "SET TRANSACTION READ ONLY");
    assert_eq!(
        ro_after_rb, None,
        "SET TRANSACTION READ ONLY must succeed after rolling back all user-table and built-in writes: {ro_msg}"
    );
    assert_eq!(pg_exec(&mut conn, "COMMIT").0, None);
    assert_eq!(db.query("SELECT COUNT(*) FROM mix_items").unwrap().rows[0][0].as_i64(), Some(3));
    assert_eq!(db.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(), Some(2));

    drop(conn);
    drop(pg);
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn scoped_admin_foreign_dataset() {
    let dir = make_temp_dir("scoped_admin_foreign_ds");
    let mut cfg = DbConfig::new(&dir);
    cfg.auth_required = true;
    let db = TrajectDb::open(cfg).unwrap();

    db.create_role(role_def("super_admin", "k_super", true, true, true))
        .unwrap();
    db.create_role(role_def("tenant_b_admin", "k_tb_admin", false, true, true))
        .unwrap();
    db.query("CREATE POLICY p_tb_admin ON spans FOR tenant_b_admin USING project_id = 'tenant_b'")
        .unwrap();

    let tid_a = TraceId::new_random();
    let tid_b = TraceId::new_random();
    db.ingest_spans(vec![
        make_span(tid_a, "a_span", "OK", Some("tenant_a")),
        make_span(tid_b, "b_span", "OK", Some("tenant_b")),
    ])
    .unwrap();

    let ds_json = json::parse(&format!(
        r#"{{"name":"golden","items":[{{"item_id":"item-a","input":"alpha_prompt_payload","source_trace_id":"{}"}}]}}"#,
        tid_a.to_hex()
    ))
    .unwrap();
    db.put_dataset(trajectdb::model::eval::DatasetSnapshot::from_json(&ds_json).unwrap())
        .unwrap();

    let resp = handle_request(
        &db,
        &req_with_key(
            "POST",
            "/api/v1/datasets/promote",
            &format!(r#"{{"name":"golden","trace_ids":["{}"]}}"#, tid_b.to_hex()),
            Some("k_tb_admin"),
        ),
    );
    let body = String::from_utf8_lossy(&resp.body);
    assert_eq!(resp.status, 403, "expected 403, got {} {body}", resp.status);
    assert!(!body.contains("alpha_prompt_payload"), "{body}");
    assert!(!body.contains("golden"), "error must omit dataset name: {body}");
    assert_eq!(db.get_dataset("golden", None).unwrap().unwrap().version, 1);

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
