//! Regression tests ensuring `SHOW PROCESSLIST` / `SHOW PROCESSES` and `KILL QUERY`
//! never wait on the store write lock held by long `DELETE FROM spans` or `OPTIMIZE TABLE spans FINAL`
//! statements, while preserving RBAC / RLS privilege checks and bounded fallback behavior.

use super::*;
use std::time::Duration;

fn make_span(id: u64, version: i64, name: &str, project_id: &str) -> Span {
    Span {
        trace_id: TraceId((id as u128).to_be_bytes()),
        span_id: SpanId(id.to_be_bytes()),
        start_ns: id + 1,
        end_ns: id + 2,
        attributes: [
            ("_version".into(), JsonValue::Int(version)),
            ("project_id".into(), JsonValue::String(project_id.into())),
            ("tenant_id".into(), JsonValue::String(project_id.into())),
        ]
        .into(),
        name: name.into(),
        user_id: "alice".into(),
        ..Span::default()
    }
}

fn open_test_db(tag: &str) -> (PathBuf, Arc<TrajectDb>) {
    let dir = std::env::temp_dir().join(format!(
        "tdb_proc_ctrl_{tag}_{}_{}",
        std::process::id(),
        SpanId::new_random().to_hex()
    ));
    let mut cfg = DbConfig::new(&dir);
    cfg.auto_sketch_embeddings = false;
    cfg.span_memtable_flush_rows = 8;
    let db = Arc::new(TrajectDb::open(cfg).expect("open db"));
    (dir, db)
}

fn seed_delete_spans(db: &TrajectDb) -> usize {
    let spans = vec![
        make_span(1, 1, "x", "p1"),
        make_span(2, 1, "x", "p1"),
        make_span(3, 1, "keep", "p1"),
        make_span(4, 1, "x", "p2"),
        make_span(5, 1, "keep", "p2"),
    ];
    let n = spans.len();
    db.ingest_spans(spans).expect("ingest spans");
    db.flush().expect("flush spans");
    n
}

fn seed_lww_optimize_spans(db: &TrajectDb, dir: &Path) {
    let mut tombstone = make_span(2, 2, "deleted", "lab");
    tombstone
        .attributes
        .insert("is_deleted".into(), JsonValue::Bool(true));
    for batch in [
        vec![
            make_span(1, 1, "older", "lab"),
            make_span(2, 1, "hidden", "lab"),
            make_span(3, 1, "victim", "lab"),
        ],
        vec![
            make_span(1, 2, "winner", "lab"),
            make_span(4, 1, "four", "lab"),
        ],
        vec![
            tombstone,
            make_span(5, 1, "five", "lab"),
            make_span(6, 1, "six", "lab"),
        ],
    ] {
        db.ingest_spans(batch).expect("ingest optimize batch");
        db.flush().expect("flush optimize batch");
    }
    assert!(
        dir.join("lww_unreconciled").exists(),
        "expected lww_unreconciled marker so OPTIMIZE TABLE spans FINAL takes full reconcile"
    );
}

fn span_count(db: &TrajectDb, sql: &str) -> i64 {
    db.query(sql).expect("count query").rows[0][0]
        .as_i64()
        .expect("integer count")
}

fn find_active_query_id(res: &QueryResult, needle: &str) -> Option<String> {
    let upper = needle.to_ascii_uppercase();
    res.rows.iter().find_map(|row| {
        let qid = row.first()?.as_str()?;
        let sql = row.get(2)?.as_str()?;
        sql.to_ascii_uppercase()
            .contains(&upper)
            .then(|| qid.to_owned())
    })
}

fn setup_roles(db: &TrajectDb) {
    db.create_role(RoleDef {
        role_name: "ops_admin".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".to_string()]),
        api_key: Some("ops-admin-secret-key".into()),
        created_ns: 1,
    })
    .expect("create ops_admin");
    db.create_role(RoleDef {
        role_name: "reader_role".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["spans".to_string()]),
        api_key: Some("reader-secret-key".into()),
        created_ns: 1,
    })
    .expect("create reader_role");
    db.create_role(RoleDef {
        role_name: "rls_admin".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["spans".to_string()]),
        api_key: Some("rls-admin-secret-key".into()),
        created_ns: 1,
    })
    .expect("create rls_admin");
    db.create_policy(RlsPolicy {
        policy_name: "p_rls_admin".into(),
        table_name: "spans".into(),
        role_name: "rls_admin".into(),
        filter_column: "project_id".into(),
        filter_value: "p1".into(),
        created_ns: 1,
    })
    .expect("create rls policy for rls_admin");
}

#[test]
fn kill_query_stops_held_span_delete_without_role_and_preserves_spans() {
    let (dir, db) = open_test_db("delete_no_role");
    db.query("CREATE MATERIALIZED VIEW per_user ENGINE = AggregatingMergeTree ORDER BY user_id AS SELECT user_id, count() AS n FROM spans GROUP BY user_id").unwrap();
    db.query("CREATE ROLLUP VIEW usage_buckets BUCKET 60s GROUP BY user_id METRICS COUNT")
        .unwrap();
    let total = seed_delete_spans(&db) as i64;
    let x_before = span_count(&db, "SELECT count() FROM spans WHERE name = 'x'");
    assert_eq!(x_before, 3);
    let before_view = db.query("SELECT * FROM per_user").unwrap().rows;
    let before_rollup = db
        .query_rollup_view("usage_buckets", "", None, None)
        .unwrap()
        .rows;
    assert!(!before_view.is_empty() && !before_rollup.is_empty());

    let (entered, release) = db.maintenance_hook("span_delete_first_pass");
    let db_del = db.clone();
    let del_thread = std::thread::spawn(move || db_del.query("DELETE FROM spans WHERE name = 'x'"));

    entered
        .recv_timeout(Duration::from_secs(5))
        .expect("DELETE should reach first-pass hook");

    let t0 = Instant::now();
    let procs = db
        .query("SHOW PROCESSLIST")
        .expect("SHOW PROCESSLIST must not block on DELETE write lock");
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "SHOW PROCESSLIST took {:?}, expected < 1s",
        t0.elapsed()
    );
    let qid = find_active_query_id(&procs, "DELETE")
        .expect("SHOW PROCESSLIST should include running DELETE");

    let t1 = Instant::now();
    let kill_res = db
        .query(&format!("KILL QUERY WHERE query_id = '{qid}'"))
        .expect("KILL QUERY must not block on DELETE write lock");
    assert!(
        t1.elapsed() < Duration::from_secs(1),
        "KILL QUERY took {:?}, expected < 1s",
        t1.elapsed()
    );
    assert_eq!(kill_res.rows[0][1].as_str(), Some("CANCELLED"));

    release.send(()).expect("release DELETE hook");
    let del_err = del_thread
        .join()
        .expect("join DELETE thread")
        .expect_err("DELETE should stop after KILL QUERY");
    assert!(
        matches!(del_err, DbError::QueryCancelled(_)),
        "expected QueryCancelled, got {del_err:?}"
    );
    assert!(
        del_err
            .to_string()
            .to_ascii_lowercase()
            .contains("query cancelled"),
        "expected 'query cancelled' message, got: {del_err}"
    );

    assert_eq!(span_count(&db, "SELECT count() FROM spans"), total);
    assert_eq!(
        span_count(&db, "SELECT count() FROM spans WHERE name = 'x'"),
        x_before
    );
    assert!(!db.mv_catalog.span_rebuild_pending());
    assert!(!dir.join(SPAN_VIEW_REBUILD_MARKER).exists());
    assert_eq!(
        db.query("SELECT * FROM per_user").unwrap().rows,
        before_view
    );
    assert_eq!(
        db.query_rollup_view("usage_buckets", "", None, None)
            .unwrap()
            .rows,
        before_rollup
    );
    drop(db);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn kill_query_stops_held_span_delete_as_admin_and_refuses_non_admin_and_rls_admin() {
    let (dir, db) = open_test_db("delete_roles");
    setup_roles(&db);
    let total = seed_delete_spans(&db) as i64;

    let (entered, release) = db.maintenance_hook("span_delete_first_pass");
    let db_del = db.clone();
    let del_thread = std::thread::spawn(move || db_del.query("DELETE FROM spans WHERE name = 'x'"));

    entered
        .recv_timeout(Duration::from_secs(5))
        .expect("DELETE should reach first-pass hook");

    // Non-admin role must be refused immediately without waiting on DELETE.
    for role in ["reader_role", "rls_admin"] {
        let t_show = Instant::now();
        let show_err = db
            .query_as_role("SHOW PROCESSLIST", Some(role))
            .expect_err("unauthorized role must be refused for SHOW PROCESSLIST");
        assert!(
            t_show.elapsed() < Duration::from_secs(1),
            "SHOW PROCESSLIST denial for {role} took {:?}",
            t_show.elapsed()
        );
        assert!(
            show_err
                .to_string()
                .to_ascii_lowercase()
                .contains("permission denied"),
            "expected permission denied for {role} SHOW PROCESSLIST, got {show_err}"
        );

        let t_kill = Instant::now();
        let kill_err = db
            .query_as_role("KILL QUERY WHERE query_id = 'q-none'", Some(role))
            .expect_err("unauthorized role must be refused for KILL QUERY");
        assert!(
            t_kill.elapsed() < Duration::from_secs(1),
            "KILL QUERY denial for {role} took {:?}",
            t_kill.elapsed()
        );
        assert!(
            kill_err
                .to_string()
                .to_ascii_lowercase()
                .contains("permission denied"),
            "expected permission denied for {role} KILL QUERY, got {kill_err}"
        );
    }

    // Unscoped admin role inspects and kills the held DELETE within 1 second.
    let t_admin_show = Instant::now();
    let procs = db
        .query_as_role("SHOW PROCESSLIST", Some("ops_admin"))
        .expect("unscoped admin SHOW PROCESSLIST should succeed");
    assert!(
        t_admin_show.elapsed() < Duration::from_secs(1),
        "admin SHOW PROCESSLIST took {:?}",
        t_admin_show.elapsed()
    );
    let qid = find_active_query_id(&procs, "DELETE")
        .expect("admin SHOW PROCESSLIST should include running DELETE");

    let t_admin_kill = Instant::now();
    let kill_res = db
        .query_as_role(
            &format!("KILL QUERY WHERE query_id = '{qid}'"),
            Some("ops_admin"),
        )
        .expect("unscoped admin KILL QUERY should succeed");
    assert!(
        t_admin_kill.elapsed() < Duration::from_secs(1),
        "admin KILL QUERY took {:?}",
        t_admin_kill.elapsed()
    );
    assert_eq!(kill_res.rows[0][1].as_str(), Some("CANCELLED"));

    release.send(()).expect("release DELETE hook");
    let del_err = del_thread
        .join()
        .expect("join DELETE thread")
        .expect_err("DELETE should end with cancellation");
    assert!(
        del_err
            .to_string()
            .to_ascii_lowercase()
            .contains("query cancelled"),
        "expected 'query cancelled', got {del_err}"
    );
    assert_eq!(span_count(&db, "SELECT count() FROM spans"), total);
    drop(db);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn show_processlist_answers_during_optimize_table_spans_final() {
    let (dir, db) = open_test_db("optimize_final");
    setup_roles(&db);
    seed_lww_optimize_spans(&db, &dir);

    let (entered, release) = db.maintenance_hook("optimize_spans_final");
    let db_opt = db.clone();
    let opt_thread = std::thread::spawn(move || db_opt.query("OPTIMIZE TABLE spans FINAL"));

    entered
        .recv_timeout(Duration::from_secs(5))
        .expect("OPTIMIZE TABLE spans FINAL should reach write-lock hook");

    // Direct (no role) and unscoped admin both answer within 1s while OPTIMIZE holds inner.write().
    let t0 = Instant::now();
    let procs_direct = db
        .query("SHOW PROCESSLIST")
        .expect("direct SHOW PROCESSLIST during OPTIMIZE TABLE spans FINAL");
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "direct SHOW PROCESSLIST took {:?}",
        t0.elapsed()
    );
    assert!(
        find_active_query_id(&procs_direct, "OPTIMIZE").is_some(),
        "expected active OPTIMIZE query in SHOW PROCESSLIST: {:?}",
        procs_direct.rows
    );

    let t1 = Instant::now();
    let procs_admin = db
        .query_as_role("SHOW PROCESSLIST", Some("ops_admin"))
        .expect("admin SHOW PROCESSLIST during OPTIMIZE TABLE spans FINAL");
    assert!(
        t1.elapsed() < Duration::from_secs(1),
        "admin SHOW PROCESSLIST took {:?}",
        t1.elapsed()
    );
    assert!(
        find_active_query_id(&procs_admin, "OPTIMIZE").is_some(),
        "expected active OPTIMIZE query for admin: {:?}",
        procs_admin.rows
    );

    // Non-admin and RLS-bound admin still get permission denied immediately.
    for role in ["reader_role", "rls_admin"] {
        let t_deny = Instant::now();
        let err = db
            .query_as_role("SHOW PROCESSLIST", Some(role))
            .expect_err("non-admin / rls-bound admin must be denied");
        assert!(t_deny.elapsed() < Duration::from_secs(1));
        assert!(
            err.to_string()
                .to_ascii_lowercase()
                .contains("permission denied"),
            "expected permission denied for {role}, got {err}"
        );
    }

    release.send(()).expect("release OPTIMIZE hook");
    opt_thread
        .join()
        .expect("join OPTIMIZE thread")
        .expect("OPTIMIZE TABLE spans FINAL should complete cleanly");
    drop(db);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn keyed_login_waits_for_the_store_when_the_cache_is_invalid() {
    let (dir, db) = open_test_db("ordinary_login");
    setup_roles(&db);
    let writer = db.inner.write().unwrap();
    db.auth_cache.write().unwrap().valid = false;
    let (send, recv) = std::sync::mpsc::channel();
    let client = db.clone();
    let login = std::thread::spawn(move || {
        let result = client.authenticate_http_bearer(Some("ops-admin-secret-key"));
        send.send(result.is_ok()).unwrap();
    });
    assert!(matches!(
        recv.recv_timeout(Duration::from_millis(300)),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout)
    ));
    drop(writer);
    assert!(recv.recv_timeout(Duration::from_secs(2)).unwrap());
    login.join().unwrap();
    drop(db);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn kill_query_over_http_stops_held_span_delete_as_admin_and_refuses_non_admin() {
    let (dir, db) = open_test_db("http_delete");
    setup_roles(&db);
    let total = seed_delete_spans(&db) as i64;

    let post_sql = |api_key: &str, sql: &str| {
        let principal = db
            .authenticate_http_bearer(Some(api_key))
            .expect("authenticate bearer");
        let req = crate::server::http::HttpRequest {
            method: "POST".into(),
            path: "/api/v1/query".into(),
            query: String::new(),
            headers: HashMap::from([("content-type".into(), "application/json".into())]),
            body: format!(
                r#"{{"sql":{}}}"#,
                JsonValue::String(sql.into()).to_canonical_string()
            )
            .into_bytes(),
        };
        crate::server::routes::handle_request_with_principal(&db, &req, principal)
    };

    let (entered, release) = db.maintenance_hook("span_delete_first_pass");
    let db_del = db.clone();
    let del_thread = std::thread::spawn(move || db_del.query("DELETE FROM spans WHERE name = 'x'"));

    entered
        .recv_timeout(Duration::from_secs(5))
        .expect("DELETE should reach first-pass hook");

    for key in ["reader-secret-key", "rls-admin-secret-key"] {
        for sql in ["SHOW PROCESSLIST", "KILL QUERY WHERE query_id = 'q-none'"] {
            let t0 = Instant::now();
            let resp = post_sql(key, sql);
            assert!(t0.elapsed() < Duration::from_secs(1));
            assert!(
                resp.status == 400 || resp.status == 403,
                "expected 400/403 for unauthorized HTTP {sql}, got {} {}",
                resp.status,
                String::from_utf8_lossy(&resp.body)
            );
            assert!(
                String::from_utf8_lossy(&resp.body)
                    .to_ascii_lowercase()
                    .contains("permission denied")
            );
        }
    }

    let t0 = Instant::now();
    let resp = post_sql("ops-admin-secret-key", "SHOW PROCESSLIST");
    assert!(t0.elapsed() < Duration::from_secs(1));
    assert_eq!(
        resp.status,
        200,
        "HTTP admin SHOW PROCESSLIST failed: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let body_str = String::from_utf8(resp.body).expect("utf8 body");
    let body_json = crate::codec::json::parse(&body_str).expect("parse json");
    let rows = body_json
        .as_object()
        .and_then(|o| o.get("rows"))
        .and_then(|v| v.as_array())
        .expect("rows array");
    let qid = rows
        .iter()
        .find_map(|row| {
            let obj = row.as_object()?;
            let qid = obj.get("query_id")?.as_str()?;
            let sql = obj.get("query")?.as_str()?;
            sql.to_ascii_uppercase()
                .contains("DELETE")
                .then(|| qid.to_owned())
        })
        .expect("expected active DELETE in HTTP SHOW PROCESSLIST");

    let t1 = Instant::now();
    let kill_resp = post_sql(
        "ops-admin-secret-key",
        &format!("KILL QUERY WHERE query_id = '{qid}'"),
    );
    assert!(t1.elapsed() < Duration::from_secs(1));
    assert_eq!(
        kill_resp.status,
        200,
        "HTTP admin KILL QUERY failed: {}",
        String::from_utf8_lossy(&kill_resp.body)
    );
    assert!(String::from_utf8_lossy(&kill_resp.body).contains("CANCELLED"));

    release.send(()).expect("release DELETE hook");
    let del_err = del_thread
        .join()
        .expect("join DELETE thread")
        .expect_err("DELETE should end with query cancelled");
    assert!(
        del_err
            .to_string()
            .to_ascii_lowercase()
            .contains("query cancelled"),
        "expected query cancelled, got {del_err}"
    );
    assert_eq!(span_count(&db, "SELECT count() FROM spans"), total);
    drop(db);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn stale_login_scope_rejected_after_drop_role_and_new_rls_policy() {
    let (dir, db) = open_test_db("stale_login_scope");
    setup_roles(&db);
    db.create_role(RoleDef {
        role_name: "temp_admin".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".to_string()]),
        api_key: Some("temp-admin-key".into()),
        created_ns: 1,
    })
    .expect("create temp_admin");

    let dropped = db.authenticate_http_bearer(Some("temp-admin-key")).unwrap();
    let scoped = db
        .authenticate_http_bearer(Some("ops-admin-secret-key"))
        .unwrap();
    let names = [
        dropped.resolved_role.unwrap(),
        scoped.resolved_role.unwrap(),
    ];

    db.drop_role("temp_admin").expect("drop temp_admin");
    db.create_policy(RlsPolicy {
        policy_name: "p_ops_admin_scoped".into(),
        table_name: "spans".into(),
        role_name: "ops_admin".into(),
        filter_column: "project_id".into(),
        filter_value: "p1".into(),
        created_ns: 2,
    })
    .expect("bind rls policy onto ops_admin");

    for role in &names {
        db.auth_cache.write().unwrap().valid = false;
        for sql in ["SHOW PROCESSLIST", "KILL QUERY WHERE query_id = 'q-1'"] {
            let err = db
                .query_as_role(sql, Some(role))
                .expect_err("stale login snapshot must be rejected when unlocked");
            assert!(
                err.to_string()
                    .to_ascii_lowercase()
                    .contains("permission denied"),
                "expected permission denied for {role} ({sql}), got {err}"
            );
        }
    }

    let write_guard = db.inner.write().unwrap();
    db.auth_cache.write().unwrap().valid = false;
    for role in &names {
        for sql in ["SHOW PROCESSLIST", "KILL QUERY WHERE query_id = 'q-1'"] {
            let t0 = Instant::now();
            let err = db
                .query_as_role(sql, Some(role))
                .expect_err("stale login snapshot must fail closed under write lock");
            assert!(
                t0.elapsed() < Duration::from_secs(1),
                "{role} {sql} waited {:?}",
                t0.elapsed()
            );
            assert!(
                err.to_string()
                    .to_ascii_lowercase()
                    .contains("busy, try again"),
                "expected busy fallback for stale {role} ({sql}), got {err}"
            );
        }
    }
    drop(write_guard);
    drop(db);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn explain_process_control_enforces_privileges_lock_free_under_write_lock() {
    let (dir, db) = open_test_db("explain_proc_ctrl");
    setup_roles(&db);

    let write_guard = db.inner.write().expect("acquire inner write lock");
    for role in ["reader_role", "rls_admin"] {
        for sql in [
            "EXPLAIN SHOW PROCESSLIST",
            "EXPLAIN KILL QUERY WHERE query_id = 'q-1'",
            "EXPLAIN ANALYZE KILL QUERY WHERE query_id = 'q-1'",
        ] {
            let t0 = Instant::now();
            let err = db
                .query_as_role(sql, Some(role))
                .expect_err("EXPLAIN of process control must enforce privileges");
            assert!(
                t0.elapsed() < Duration::from_secs(1),
                "{role} {sql} took {:?}",
                t0.elapsed()
            );
            assert!(
                err.to_string()
                    .to_ascii_lowercase()
                    .contains("permission denied"),
                "expected permission denied for {role} ({sql}), got {err}"
            );
        }
    }
    drop(write_guard);
    drop(db);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn scan_finishes_after_its_deadline_and_entries_ignore_local_cancel() {
    use crate::cluster::apply_level::ApplyLevelScope;
    use crate::cluster::multi_raft::with_raft_apply_entry_for_test;

    for level in 0..=3 {
        let (dir, db) = open_test_db(&format!("deadline_{level}"));
        seed_delete_spans(&db);
        let (entered, release) = db.maintenance_hook("span_delete_first_pass");
        let cancel = Arc::new(AtomicBool::new(false));
        let client = cancel.clone();
        let worker = db.clone();
        let scan = std::thread::spawn(move || {
            use crate::query::executor::{EvalContext, QueryExecutionContext};
            let stmt =
                crate::query::parser::parse_query("DELETE FROM spans WHERE name = 'x'").unwrap();
            let crate::query::ast::Statement::DeleteFrom { where_clause, .. } = stmt else {
                panic!("expected a span delete");
            };
            let run = || {
                let ctx = QueryExecutionContext::new(Some(100), 64 * 1024 * 1024, Some(client));
                worker.delete_spans_where_with_ctx_and_qctx(
                    where_clause.as_ref(),
                    &[],
                    &EvalContext::default(),
                    Some(&ctx),
                )
            };
            if level == 0 {
                run()
            } else {
                let _level = ApplyLevelScope::enter(level);
                with_raft_apply_entry_for_test(1, 7, run)
            }
        });
        entered.recv_timeout(Duration::from_secs(5)).unwrap();
        std::thread::sleep(Duration::from_millis(140));
        if level != 0 {
            cancel.store(true, Ordering::Release);
        }
        release.send(()).unwrap();
        assert_eq!(scan.join().unwrap().unwrap(), 3, "apply level {level}");
        assert_eq!(span_count(&db, "SELECT count() FROM spans"), 2);
        drop(db);
        let _ = fs::remove_dir_all(dir);
    }
}

#[test]
fn level_three_visible_delete_ignores_local_cancel_with_duplicates_and_tombstones() {
    use crate::cluster::apply_level::ApplyLevelScope;
    use crate::cluster::multi_raft::with_raft_apply_entry_for_test;
    use crate::query::executor::{EvalContext, QueryExecutionContext};

    let (dir, db) = open_test_db("level3_visible_cancel");
    seed_lww_optimize_spans(&db, &dir);
    let (entered, release) = db.maintenance_hook("span_delete_visible_selection");
    let cancel = Arc::new(AtomicBool::new(false));
    let client = cancel.clone();
    let worker = db.clone();
    let delete = std::thread::spawn(move || {
        let stmt =
            crate::query::parser::parse_query("DELETE FROM spans WHERE name <> 'never'").unwrap();
        let crate::query::ast::Statement::DeleteFrom { where_clause, .. } = stmt else {
            panic!("expected a span delete");
        };
        let ctx = QueryExecutionContext::new(Some(100), 64 * 1024 * 1024, Some(client));
        let _level = ApplyLevelScope::enter(3);
        with_raft_apply_entry_for_test(1, 7, || {
            worker.delete_spans_where_with_ctx_and_qctx(
                where_clause.as_ref(),
                &[],
                &EvalContext::default(),
                Some(&ctx),
            )
        })
    });
    entered
        .recv_timeout(Duration::from_secs(5))
        .expect("level-3 delete should enter visible selection");
    cancel.store(true, Ordering::Release);
    release.send(()).expect("release visible selection");
    let removed = delete
        .join()
        .expect("join level-3 delete")
        .expect("replicated visible delete must ignore local cancellation");
    assert_eq!(removed, 5);
    assert_eq!(db.visible_delete_pass2_runs.load(Ordering::Relaxed), 1);
    assert!(db.visible_delete_buffered_rows.load(Ordering::Relaxed) >= 2);
    assert_eq!(span_count(&db, "SELECT count() FROM spans"), 0);
    drop(db);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn explain_analyze_kill_runs_in_read_only_transaction() {
    let (dir, db) = open_test_db("control_tx");
    db.query("BEGIN READ ONLY").unwrap();
    let guard = db.inner.write().unwrap();
    let plan = db
        .query("EXPLAIN ANALYZE KILL QUERY WHERE query_id = 'q-none'")
        .unwrap();
    assert_eq!(plan.columns, ["plan_analyze"]);
    assert!(
        plan.rows[0][0]
            .as_str()
            .unwrap()
            .contains("ActualExecution")
    );
    let killed = db.query("KILL QUERY WHERE query_id = 'q-none'").unwrap();
    assert_eq!(killed.rows[0][1].as_str(), Some("NOT_FOUND"));
    drop(guard);
    db.query("ROLLBACK").unwrap();
    drop(db);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn pgwire_process_control_completes_before_held_delete_is_released() {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    fn exchange(client: &mut TcpStream, query: Option<&str>) -> Vec<Vec<String>> {
        let payload = match query {
            Some(sql) => {
                client.write_all(b"Q").unwrap();
                format!("{sql}\0").into_bytes()
            }
            None => b"\x00\x03\x00\x00user\x00trajectdb\x00\x00".to_vec(),
        };
        client
            .write_all(&((4 + payload.len()) as u32).to_be_bytes())
            .unwrap();
        client.write_all(&payload).unwrap();
        let mut rows = Vec::new();
        loop {
            let mut header = [0; 5];
            client.read_exact(&mut header).unwrap();
            let len = u32::from_be_bytes(header[1..].try_into().unwrap()) as usize;
            let mut body = vec![0; len - 4];
            client.read_exact(&mut body).unwrap();
            match header[0] {
                b'Z' => return rows,
                b'E' => panic!("PostgreSQL error: {}", String::from_utf8_lossy(&body)),
                b'D' => {
                    let mut cells = &body[2..];
                    let mut row = Vec::new();
                    while !cells.is_empty() {
                        let len = u32::from_be_bytes(cells[..4].try_into().unwrap()) as usize;
                        row.push(String::from_utf8(cells[4..4 + len].to_vec()).unwrap());
                        cells = &cells[4 + len..];
                    }
                    rows.push(row);
                }
                _ => {}
            }
        }
    }
    let (dir, db) = open_test_db("pg_delete");
    let total = seed_delete_spans(&db);
    let pg = crate::server::pgwire::spawn_pgwire_server((*db).clone(), "127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(&pg.addr).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    exchange(&mut client, None);
    let (entered, release) = db.maintenance_hook("span_delete_first_pass");
    let worker = db.clone();
    let delete = std::thread::spawn(move || worker.query("DELETE FROM spans WHERE name = 'x'"));
    entered.recv_timeout(Duration::from_secs(5)).unwrap();
    let mut id = String::new();
    for sql in ["SHOW PROCESSLIST", "SHOW PROCESSES"] {
        let rows = exchange(&mut client, Some(sql));
        let row = rows
            .iter()
            .find(|row| row[2].starts_with("DELETE"))
            .unwrap();
        assert_eq!(row.len(), 5);
        id.clone_from(&row[0]);
    }
    let killed = exchange(
        &mut client,
        Some(&format!("KILL QUERY WHERE query_id = '{id}'")),
    );
    assert_eq!(killed[0][1], "CANCELLED");
    release.send(()).unwrap();
    assert!(matches!(
        delete.join().unwrap(),
        Err(DbError::QueryCancelled(_))
    ));
    assert_eq!(span_count(&db, "SELECT count() FROM spans"), total as i64);
    drop(client);
    pg.stop();
    drop(db);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn pgwire_named_admin_describes_kill_before_executing_it_during_delete() {
    use crate::server::pgwire::{PgAuthMode, PgWireConfig, spawn_pgwire_server_with_config};
    use std::io::{Read, Write};
    use std::net::TcpStream;

    fn send(client: &mut TcpStream, tag: u8, body: &[u8]) {
        if tag != 0 {
            client.write_all(&[tag]).unwrap();
        }
        client
            .write_all(&((4 + body.len()) as u32).to_be_bytes())
            .unwrap();
        client.write_all(body).unwrap();
    }
    fn receive(client: &mut TcpStream) -> (u8, Vec<u8>) {
        let mut head = [0; 5];
        client.read_exact(&mut head).unwrap();
        let len = u32::from_be_bytes(head[1..].try_into().unwrap()) as usize;
        let mut body = vec![0; len - 4];
        client.read_exact(&mut body).unwrap();
        assert_ne!(head[0], b'E', "{}", String::from_utf8_lossy(&body));
        (head[0], body)
    }
    let (dir, db) = open_test_db("pg_extended");
    setup_roles(&db);
    let total = seed_delete_spans(&db);
    let mut cfg = PgWireConfig::new("127.0.0.1:0");
    cfg.auth_mode = PgAuthMode::Cleartext;
    let pg = spawn_pgwire_server_with_config((*db).clone(), cfg).unwrap();
    let mut client = TcpStream::connect(&pg.addr).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    send(&mut client, 0, b"\0\x03\0\0user\0ops_admin\0\0");
    assert_eq!(receive(&mut client), (b'R', 3u32.to_be_bytes().to_vec()));
    send(&mut client, b'p', b"ops-admin-secret-key\0");
    while receive(&mut client).0 != b'Z' {}

    let (entered, release) = db.maintenance_hook("span_delete_first_pass");
    let worker = db.clone();
    let delete = std::thread::spawn(move || worker.query("DELETE FROM spans WHERE name = 'x'"));
    entered.recv_timeout(Duration::from_secs(5)).unwrap();
    let id = db
        .list_active_queries()
        .into_iter()
        .find(|q| q.query.starts_with("DELETE"))
        .unwrap()
        .query_id;
    let cancelled = || {
        db.list_active_queries()
            .into_iter()
            .find(|q| q.query_id == id)
            .unwrap()
            .is_cancelled
    };

    // Unknown OID forces inference during Parse. Flush lets us observe the portal
    // metadata before sending Execute, while DELETE still holds the write lock.
    send(
        &mut client,
        b'P',
        b"stop\0KILL QUERY WHERE query_id = $1\0\0\x01\0\0\0\0",
    );
    let mut bind = b"p\0stop\0\0\0\0\x01".to_vec();
    bind.extend_from_slice(&(id.len() as u32).to_be_bytes());
    bind.extend_from_slice(id.as_bytes());
    bind.extend_from_slice(&0u16.to_be_bytes());
    send(&mut client, b'B', &bind);
    send(&mut client, b'D', b"Pp\0");
    send(&mut client, b'H', &[]);
    assert_eq!(receive(&mut client).0, b'1');
    assert_eq!(receive(&mut client).0, b'2');
    let (tag, description) = receive(&mut client);
    assert_eq!(tag, b'T');
    let mut columns = description.strip_prefix(b"\0\x02").unwrap();
    for name in ["query_id", "status"] {
        let rest = columns
            .strip_prefix(name.as_bytes())
            .unwrap()
            .strip_prefix(&[0])
            .unwrap();
        assert_eq!(&rest[6..10], &25u32.to_be_bytes());
        columns = &rest[18..];
    }
    assert!(columns.is_empty());
    assert!(!cancelled(), "Describe may only return metadata");

    send(&mut client, b'E', b"p\0\0\0\0\0");
    send(&mut client, b'S', &[]);
    let (tag, data) = receive(&mut client);
    assert_eq!(tag, b'D');
    let mut row = data.strip_prefix(b"\0\x02").unwrap();
    for expected in [id.as_str(), "CANCELLED"] {
        row = row
            .strip_prefix(&(expected.len() as u32).to_be_bytes())
            .unwrap()
            .strip_prefix(expected.as_bytes())
            .unwrap();
    }
    assert!(row.is_empty());
    assert_eq!(receive(&mut client).0, b'C');
    assert_eq!(receive(&mut client), (b'Z', vec![b'I']));
    assert!(cancelled());
    release.send(()).unwrap();
    assert!(matches!(
        delete.join().unwrap(),
        Err(DbError::QueryCancelled(_))
    ));
    assert_eq!(span_count(&db, "SELECT count() FROM spans"), total as i64);
    drop(client);
    pg.stop();
    drop(db);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn process_http_auth_uses_a_bounded_wait_only_for_control_sql() {
    use crate::server::http::HttpRequest;
    use crate::server::routes::authenticate_http_request;

    let (dir, db) = open_test_db("control_http_auth");
    setup_roles(&db);
    let req = |sql: &str| HttpRequest {
        path: "/api/v1/query".into(),
        method: "POST".into(),
        headers: HashMap::from([
            ("content-type".into(), "application/json".into()),
            ("authorization".into(), "Bearer ops-admin-secret-key".into()),
        ]),
        body: format!(r#"{{"sql":"{sql}"}}"#).into_bytes(),
        query: String::new(),
    };
    let guard = db.inner.write().unwrap();
    db.auth_cache.write().unwrap().valid = false;
    let normal = req("SELECT 1");
    let client = db.clone();
    let ordinary = std::thread::spawn(move || authenticate_http_request(&client, &normal).is_ok());
    for sql in ["SHOW PROCESSES", "KILL QUERY WHERE query_id = 'absent'"] {
        let started = Instant::now();
        let err = authenticate_http_request(&db, &req(sql)).expect_err("busy");
        assert_eq!(err.status, 503);
        assert!(String::from_utf8_lossy(&err.body).contains("busy, try again"));
        assert!(started.elapsed() < Duration::from_secs(1));
    }
    for method in ["GET", "POST"] {
        let mut ch = req("SHOW PROCESSLIST");
        ch.path = "/".into();
        ch.method = method.into();
        ch.query = "query_id=q-test&default_format=JSONEachRow".into();
        if method == "GET" {
            ch.query.push_str("&query=SHOW%20PROCESSLIST");
            ch.body.clear();
        } else {
            ch.body = b"SHOW PROCESSLIST".to_vec();
        }
        let response = authenticate_http_request(&db, &ch).expect_err("busy");
        assert_eq!(response.status, 503);
        assert!(response.body.starts_with(b"Code: 1002. DB::Exception: "));
        for (key, value) in [
            ("X-ClickHouse-Query-Id", "q-test"),
            ("X-ClickHouse-Format", "JSONEachRow"),
            ("X-ClickHouse-Exception-Code", "1002"),
            ("Retry-After", "1"),
        ] {
            assert!(
                response
                    .extra_headers
                    .iter()
                    .any(|(k, v)| k == key && v == value),
                "{key}"
            );
        }
    }
    assert!(!ordinary.is_finished());
    drop(guard);
    assert!(ordinary.join().unwrap());
    drop(db);
    let _ = fs::remove_dir_all(dir);
}
