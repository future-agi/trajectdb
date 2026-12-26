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
        vec![make_span(1, 2, "winner", "lab"), make_span(4, 1, "four", "lab")],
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
    db.query(sql)
        .expect("count query")
        .rows[0][0]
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
    let total = seed_delete_spans(&db) as i64;
    let x_before = span_count(&db, "SELECT count() FROM spans WHERE name = 'x'");
    assert_eq!(x_before, 3);

    let (entered, release) = db.maintenance_hook("span_delete_first_pass");
    let db_del = db.clone();
    let del_thread = std::thread::spawn(move || {
        db_del.query("DELETE FROM spans WHERE name = 'x'")
    });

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
        del_err.to_string().to_ascii_lowercase().contains("query cancelled"),
        "expected 'query cancelled' message, got: {del_err}"
    );

    assert_eq!(span_count(&db, "SELECT count() FROM spans"), total);
    assert_eq!(
        span_count(&db, "SELECT count() FROM spans WHERE name = 'x'"),
        x_before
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
    let del_thread = std::thread::spawn(move || {
        db_del.query("DELETE FROM spans WHERE name = 'x'")
    });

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
            show_err.to_string().to_ascii_lowercase().contains("permission denied"),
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
            kill_err.to_string().to_ascii_lowercase().contains("permission denied"),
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
        del_err.to_string().to_ascii_lowercase().contains("query cancelled"),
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
            err.to_string().to_ascii_lowercase().contains("permission denied"),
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
fn control_rights_use_login_scope_and_bounded_busy_fallback_when_cache_invalid() {
    let (dir, db) = open_test_db("busy_fallback");
    setup_roles(&db);

    let admin_login = db.resolve_login_control_rights(Some("ops_admin"));
    let reader_login = db.resolve_login_control_rights(Some("reader_role"));
    let rls_admin_login = db.resolve_login_control_rights(Some("rls_admin"));

    // Hold inner.write() AND invalidate auth_cache to simulate rights unavailable from the store.
    let write_guard = db.inner.write().expect("acquire inner write lock");
    db.auth_cache.write().expect("lock auth_cache").valid = false;

    // Without connection login rights, control statements wait at most ~200 ms and return "busy, try again".
    for sql in ["SHOW PROCESSLIST", "KILL QUERY WHERE query_id = 'q-1'"] {
        let t0 = Instant::now();
        let err = db
            .query_as_role(sql, Some("ops_admin"))
            .expect_err("invalidated cache under write lock without login scope must return busy");
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_secs(1),
            "{sql} waited too long ({elapsed:?})"
        );
        assert!(
            err.to_string().to_ascii_lowercase().contains("busy, try again"),
            "expected 'busy, try again' for {sql}, got {err}"
        );
    }

    // With connection login rights from the frontend, checks still succeed or deny lock-free.
    {
        let _guard = audit::CallerControlRightsGuard::enter(admin_login);
        let t0 = Instant::now();
        db.query_as_role("SHOW PROCESSLIST", Some("ops_admin"))
            .expect("admin login scope should answer SHOW PROCESSLIST without store lock");
        db.query_as_role("KILL QUERY WHERE query_id = 'q-none'", Some("ops_admin"))
            .expect("admin login scope should answer KILL QUERY without store lock");
        assert!(t0.elapsed() < Duration::from_millis(150));
    }
    {
        let _guard = audit::CallerControlRightsGuard::enter(reader_login);
        let err = db
            .query_as_role("SHOW PROCESSLIST", Some("reader_role"))
            .expect_err("reader login scope must deny SHOW PROCESSLIST");
        assert!(err.to_string().to_ascii_lowercase().contains("permission denied"));
    }
    {
        let _guard = audit::CallerControlRightsGuard::enter(rls_admin_login);
        let err = db
            .query_as_role("KILL QUERY WHERE query_id = 'q-none'", Some("rls_admin"))
            .expect_err("rls_admin login scope must deny KILL QUERY");
        assert!(err.to_string().to_ascii_lowercase().contains("permission denied"));
    }

    drop(write_guard);
    // Once the writer releases the lock, cache rebuild succeeds normally.
    db.query_as_role("SHOW PROCESSLIST", Some("ops_admin"))
        .expect("SHOW PROCESSLIST should succeed after write lock release");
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
    let del_thread = std::thread::spawn(move || {
        db_del.query("DELETE FROM spans WHERE name = 'x'")
    });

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
        del_err.to_string().to_ascii_lowercase().contains("query cancelled"),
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

    // Capture login snapshots BEFORE role drop and BEFORE new RLS policy binding.
    let dropped_admin_login = db.resolve_login_control_rights(Some("temp_admin"));
    let scoped_admin_login = db.resolve_login_control_rights(Some("ops_admin"));
    assert!(dropped_admin_login.is_some());
    assert!(scoped_admin_login.is_some());

    // 1. Drop `temp_admin` and bind an RLS policy onto `ops_admin`.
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

    // 2. When the store is unlocked AND auth_cache is invalidated, live store rebuild via try_read
    //    rejects both stale login snapshots with "permission denied".
    for (role, login_snap) in [
        ("temp_admin", dropped_admin_login.clone()),
        ("ops_admin", scoped_admin_login.clone()),
    ] {
        db.auth_cache.write().expect("lock auth_cache").valid = false;
        let _guard = audit::CallerControlRightsGuard::enter(login_snap);
        for sql in ["SHOW PROCESSLIST", "KILL QUERY WHERE query_id = 'q-1'"] {
            let err = db
                .query_as_role(sql, Some(role))
                .expect_err("stale login snapshot must be rejected when unlocked");
            assert!(
                err.to_string().to_ascii_lowercase().contains("permission denied"),
                "expected permission denied for {role} ({sql}), got {err}"
            );
        }
    }

    // 3. When inner.write() IS held AND auth_cache is invalid, the epoch mismatch rejects stale
    //    login snapshots and fails closed with "busy, try again" within 1s instead of granting access.
    let write_guard = db.inner.write().expect("acquire inner write lock");
    db.auth_cache.write().expect("lock auth_cache").valid = false;
    for (role, login_snap) in [
        ("temp_admin", dropped_admin_login),
        ("ops_admin", scoped_admin_login),
    ] {
        let _guard = audit::CallerControlRightsGuard::enter(login_snap);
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
                err.to_string().to_ascii_lowercase().contains("busy, try again"),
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
                err.to_string().to_ascii_lowercase().contains("permission denied"),
                "expected permission denied for {role} ({sql}), got {err}"
            );
        }
    }
    drop(write_guard);
    drop(db);
    let _ = fs::remove_dir_all(dir);
}
