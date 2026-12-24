use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::server::clickhouse_tcp::{ClickHouseTcpHandler, LocalDbClickHouseHandler};
use trajectdb::server::http::{HttpRequest, HttpResponse};
use trajectdb::server::pgwire::{spawn_pgwire_server_with_config, PgAuthMode, PgWireConfig};
use trajectdb::server::routes::handle_request;
use trajectdb::{DbConfig, TrajectDb};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "tdb_tra206_{tag}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn req_http(
    db: &TrajectDb,
    method: &str,
    path: &str,
    query: &str,
    api_key: Option<&str>,
    body: &[u8],
) -> HttpResponse {
    let mut headers = HashMap::new();
    if let Some(k) = api_key {
        headers.insert("authorization".into(), format!("Bearer {k}"));
    }
    headers.insert("content-type".into(), "application/json".into());
    let req = HttpRequest {
        method: method.into(),
        path: path.into(),
        query: query.into(),
        headers,
        body: body.to_vec(),
    };
    handle_request(db, &req)
}

fn write_pg_startup(stream: &mut TcpStream, user: &str, database: &str) {
    let mut body = Vec::new();
    body.extend_from_slice(&196608u32.to_be_bytes());
    body.extend_from_slice(b"user\0");
    body.extend_from_slice(user.as_bytes());
    body.push(0);
    body.extend_from_slice(b"database\0");
    body.extend_from_slice(database.as_bytes());
    body.push(0);
    body.push(0);
    let mut msg = Vec::new();
    msg.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
    msg.extend_from_slice(&body);
    stream.write_all(&msg).unwrap();
    stream.flush().unwrap();
}

fn write_pg_msg(stream: &mut TcpStream, tag: u8, payload: &[u8]) {
    let mut msg = Vec::with_capacity(5 + payload.len());
    msg.push(tag);
    msg.extend_from_slice(&((payload.len() + 4) as u32).to_be_bytes());
    msg.extend_from_slice(payload);
    stream.write_all(&msg).unwrap();
    stream.flush().unwrap();
}

fn read_pg_msg(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).unwrap();
    let tag = hdr[0];
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    let mut payload = vec![0u8; len - 4];
    stream.read_exact(&mut payload).unwrap();
    (tag, payload)
}

fn read_until_ready(stream: &mut TcpStream) -> Vec<(u8, Vec<u8>)> {
    let mut msgs = Vec::new();
    loop {
        let (tag, payload) = read_pg_msg(stream);
        msgs.push((tag, payload));
        if tag == b'Z' {
            return msgs;
        }
    }
}

#[test]
fn http_sql_cached_errors_clickhouse_insert_and_operations_record_outcomes() {
    let dir = temp_dir("http_ops");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["k-boot-206".into()];
    let db = TrajectDb::open(cfg).unwrap();
    db.query("CREATE ROLE sec_admin SUPERUSER WRITE API_KEY 'k-admin-206'")
        .unwrap();
    db.query("CREATE ROLE ro_viewer API_KEY 'k-ro-206'").unwrap();
    db.query("CREATE ROLE partial_writer WRITE API_KEY 'k-pw-206'")
        .unwrap();
    let baseline_sql = db.audit_logger().query_logs(100, Some("sql.query")).unwrap().len();

    // 1. HTTP SQL: allow (miss), allow (cache hit), execution error, parse error, permission denied
    let r1 = req_http(
        &db,
        "POST",
        "/api/v1/query",
        "",
        Some("k-admin-206"),
        br#"{"query":"SELECT 17 AS n"}"#,
    );
    assert_eq!(r1.status, 200);

    let r2 = req_http(
        &db,
        "POST",
        "/api/v1/query",
        "",
        Some("k-admin-206"),
        br#"{"query":"SELECT 17 AS n"}"#,
    );
    assert_eq!(r2.status, 200);

    let r3 = req_http(
        &db,
        "POST",
        "/api/v1/query",
        "",
        Some("k-admin-206"),
        br#"{"query":"SELECT * FROM audit_missing_206"}"#,
    );
    assert_eq!(r3.status, 400);

    let r4 = req_http(
        &db,
        "POST",
        "/api/v1/query",
        "",
        Some("k-admin-206"),
        br#"{"query":"SELECT ("}"#,
    );
    assert_eq!(r4.status, 400);

    let r5 = req_http(
        &db,
        "POST",
        "/api/v1/query",
        "",
        Some("k-ro-206"),
        br#"{"query":"CREATE TABLE blocked_206 (id Int64) ENGINE = MergeTree ORDER BY id"}"#,
    );
    assert_eq!(r5.status, 403);

    let sql_logs = db.audit_logger().query_logs(100, Some("sql.query")).unwrap();
    let summary: Vec<(&str, &str, &str)> = sql_logs[baseline_sql..]
        .iter()
        .map(|e| (e.actor.as_str(), e.resource.as_str(), e.outcome.as_str()))
        .collect();
    assert_eq!(
        summary,
        vec![
            ("sec_admin", "SELECT 17 AS n", "allow"),
            ("sec_admin", "SELECT 17 AS n", "allow"),
            ("sec_admin", "SELECT * FROM audit_missing_206", "error"),
            ("sec_admin", "[UNPARSEABLE SQL REDACTED]", "error"),
            (
                "ro_viewer",
                "CREATE TABLE blocked_206 (id Int64) ENGINE = MergeTree ORDER BY id",
                "deny",
            ),
        ],
        "expected exactly 5 sql.query events with no double-logging and exact outcomes"
    );

    // 2. ClickHouse HTTP INSERT outcomes: allow, deny (read-only), error (malformed JSON)
    let r_ct = req_http(
        &db,
        "POST",
        "/api/v1/query",
        "",
        Some("k-admin-206"),
        br#"{"query":"CREATE TABLE ch_audit_206 (id Int64) ENGINE = MergeTree ORDER BY id"}"#,
    );
    assert_eq!(r_ct.status, 200);

    let before_ch = db.audit_logger().query_logs(100, Some("sql.query")).unwrap().len();
    let ch_ok = req_http(
        &db,
        "POST",
        "/",
        "query=INSERT%20INTO%20ch_audit_206%20FORMAT%20JSONEachRow",
        Some("k-admin-206"),
        br#"{"id":42}"#,
    );
    assert_eq!(ch_ok.status, 200);

    let ch_deny = req_http(
        &db,
        "POST",
        "/",
        "query=INSERT%20INTO%20ch_audit_206%20FORMAT%20JSONEachRow",
        Some("k-ro-206"),
        br#"{"id":43}"#,
    );
    assert_eq!(ch_deny.status, 403);

    let ch_err = req_http(
        &db,
        "POST",
        "/",
        "query=INSERT%20INTO%20ch_audit_206%20FORMAT%20JSONEachRow",
        Some("k-admin-206"),
        b"not-valid-json",
    );
    assert_eq!(ch_err.status, 400);

    let ch_logs = db.audit_logger().query_logs(100, Some("sql.query")).unwrap();
    let ch_events: Vec<(&str, &str, &str)> = ch_logs[before_ch..]
        .iter()
        .map(|e| (e.actor.as_str(), e.resource.as_str(), e.outcome.as_str()))
        .collect();
    assert_eq!(
        ch_events,
        vec![
            ("sec_admin", "INSERT INTO ch_audit_206 FORMAT JSONEachRow", "allow"),
            ("ro_viewer", "INSERT INTO ch_audit_206 FORMAT JSONEachRow", "deny"),
            ("sec_admin", "INSERT INTO ch_audit_206 FORMAT JSONEachRow", "error"),
        ]
    );

    // 3. ClickHouse Native TCP handler: query + insert outcomes carry principal attribution
    let before_tcp = db.audit_logger().query_logs(100, Some("sql.query")).unwrap().len();
    let ch_handler = LocalDbClickHouseHandler::new(db.clone());
    let admin_principal = db.authenticate_http_bearer(Some("k-admin-206")).unwrap();
    let ro_principal = db.authenticate_http_bearer(Some("k-ro-206")).unwrap();
    ch_handler
        .execute_query("SELECT count() FROM ch_audit_206", &admin_principal)
        .unwrap();
    let mut row = BTreeMap::new();
    row.insert("id".into(), JsonValue::Int(99));
    ch_handler
        .execute_insert("ch_audit_206", vec![JsonValue::Object(row.clone())], &admin_principal)
        .unwrap();
    assert!(ch_handler
        .execute_insert("ch_audit_206", vec![JsonValue::Object(row)], &ro_principal)
        .is_err());

    let tcp_logs = db.audit_logger().query_logs(100, Some("sql.query")).unwrap();
    let tcp_events: Vec<(&str, &str, &str)> = tcp_logs[before_tcp..]
        .iter()
        .map(|e| (e.actor.as_str(), e.resource.as_str(), e.outcome.as_str()))
        .collect();
    assert_eq!(
        tcp_events,
        vec![
            ("sec_admin", "SELECT count() FROM ch_audit_206", "allow"),
            ("sec_admin", "INSERT INTO ch_audit_206 FORMAT Native", "allow"),
            ("ro_viewer", "INSERT INTO ch_audit_206 FORMAT Native", "deny"),
        ]
    );

    // 4. Trace purge outcomes: deny (non-admin writer without full purge privileges), error (zero trace_id), allow (admin)
    let tid = "00000000000000000000000000000001";
    let put_span = req_http(
        &db,
        "POST",
        "/api/v1/spans",
        "",
        Some("k-admin-206"),
        format!(r#"{{"trace_id":"{tid}","name":"audit-event"}}"#).as_bytes(),
    );
    assert_eq!(put_span.status, 201);

    let purge_ro = req_http(&db, "DELETE", &format!("/api/v1/traces/{tid}"), "", Some("k-ro-206"), b"");
    assert_eq!(purge_ro.status, 403);
    let purge_deny = req_http(&db, "DELETE", &format!("/api/v1/traces/{tid}"), "", Some("k-pw-206"), b"");
    assert_eq!(purge_deny.status, 403);
    let purge_bad = req_http(
        &db,
        "DELETE",
        "/api/v1/traces/00000000000000000000000000000000",
        "",
        Some("k-admin-206"),
        b"",
    );
    assert_eq!(purge_bad.status, 400);
    let purge_ok = req_http(&db, "DELETE", &format!("/api/v1/traces/{tid}"), "", Some("k-admin-206"), b"");
    assert_eq!(purge_ok.status, 200);

    let purge_logs = db.audit_logger().query_logs(100, Some("trace.purge")).unwrap();
    let purge_events: Vec<(&str, &str, &str)> = purge_logs
        .iter()
        .map(|e| (e.actor.as_str(), e.resource.as_str(), e.outcome.as_str()))
        .collect();
    assert_eq!(
        purge_events,
        vec![
            ("ro_viewer", tid, "deny"),
            ("partial_writer", tid, "deny"),
            ("sec_admin", "00000000000000000000000000000000", "error"),
            ("sec_admin", tid, "allow"),
        ]
    );

    // 5. GDPR delete attributes real actor instead of hardcoded "admin"
    let gdpr = req_http(
        &db,
        "POST",
        "/api/v1/query",
        "",
        Some("k-admin-206"),
        br#"{"query":"DELETE USER 'user-206'"}"#,
    );
    assert_eq!(gdpr.status, 200);
    let gdpr_logs = db.audit_logger().query_logs(20, Some("gdpr.delete")).unwrap();
    assert_eq!(gdpr_logs.len(), 1);
    assert_eq!(gdpr_logs[0].actor, "sec_admin");

    // 6. Geo residency set & delete (allow + not_found) with real actor
    let geo_set = req_http(
        &db,
        "POST",
        "/api/v1/query",
        "",
        Some("k-admin-206"),
        br#"{"query":"SET GEO RESIDENCY POLICY 'sample' REGION 'eu-west-1'"}"#,
    );
    assert_eq!(geo_set.status, 200);
    let geo_set_logs = db.audit_logger().query_logs(20, Some("geo.residency.set")).unwrap();
    assert_eq!(geo_set_logs.len(), 1);
    assert_eq!(geo_set_logs[0].actor, "sec_admin");

    let geo_del_1 = req_http(
        &db,
        "DELETE",
        "/api/v1/cluster/geo/policies/sample",
        "",
        Some("k-admin-206"),
        b"",
    );
    assert_eq!(geo_del_1.status, 200);
    let geo_del_2 = req_http(
        &db,
        "DELETE",
        "/api/v1/cluster/geo/policies/sample",
        "",
        Some("k-admin-206"),
        b"",
    );
    assert_eq!(geo_del_2.status, 404);
    let geo_del_logs = db
        .audit_logger()
        .query_logs(20, Some("geo.residency.delete"))
        .unwrap();
    let geo_events: Vec<(&str, &str, &str)> = geo_del_logs
        .iter()
        .map(|e| (e.actor.as_str(), e.resource.as_str(), e.outcome.as_str()))
        .collect();
    assert_eq!(
        geo_events,
        vec![
            ("sec_admin", "sample", "allow"),
            ("sec_admin", "sample", "not_found"),
        ]
    );

    // 7. Chain verification must succeed end-to-end
    let verify = req_http(&db, "GET", "/api/v1/audit/verify", "", Some("k-admin-206"), b"");
    assert_eq!(verify.status, 200);
    let verify_doc = json::parse(std::str::from_utf8(&verify.body).unwrap()).unwrap();
    assert_eq!(verify_doc.get("valid").and_then(JsonValue::as_bool), Some(true));

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pgwire_records_login_outcomes_and_sql_queries_without_secret_leaks() {
    let dir = temp_dir("pgwire");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["admin:k-pg-boot-206".into()];
    let db = TrajectDb::open(cfg).unwrap();
    db.query("CREATE ROLE pg_admin SUPERUSER WRITE API_KEY 'pg-secret-206'")
        .unwrap();

    let mut pg_cfg = PgWireConfig::new("127.0.0.1:0");
    pg_cfg.auth_mode = PgAuthMode::Cleartext;
    let pg = spawn_pgwire_server_with_config(db.clone(), pg_cfg).unwrap();
    let addr = &pg.addr;

    // 1. Failed cleartext login -> auth.pgwire.denied without leaking submitted secret
    let leaked_probe = "wrong-pw-never-log-206";
    {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        write_pg_startup(&mut s, "pg_admin", "default");
        let (tag, payload) = read_pg_msg(&mut s);
        assert_eq!(tag, b'R');
        assert_eq!(payload, 3u32.to_be_bytes());
        write_pg_msg(&mut s, b'p', format!("{leaked_probe}\0").as_bytes());
        let (err_tag, _) = read_pg_msg(&mut s);
        assert_eq!(err_tag, b'E');
    }

    // 2. Successful cleartext login + SQL statements -> auth.pgwire.success + sql.query outcomes
    let before_sql = db.audit_logger().query_logs(100, Some("sql.query")).unwrap().len();
    {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        write_pg_startup(&mut s, "pg_admin", "default");
        let (tag, payload) = read_pg_msg(&mut s);
        assert_eq!(tag, b'R');
        assert_eq!(payload, 3u32.to_be_bytes());
        write_pg_msg(&mut s, b'p', b"pg-secret-206\0");
        let startup_msgs = read_until_ready(&mut s);
        assert!(startup_msgs.iter().any(|(t, p)| *t == b'R' && p == &0u32.to_be_bytes()));

        for stmt in [
            "CREATE TABLE pg_audit_206 (id Int64) ENGINE = MergeTree ORDER BY id",
            "INSERT INTO pg_audit_206 VALUES (11)",
            "SELECT count() FROM pg_audit_206",
            "DROP TABLE pg_audit_206",
        ] {
            write_pg_msg(&mut s, b'Q', format!("{stmt}\0").as_bytes());
            let msgs = read_until_ready(&mut s);
            assert!(
                !msgs.iter().any(|(t, _)| *t == b'E'),
                "unexpected PG error for `{stmt}`"
            );
        }
        write_pg_msg(&mut s, b'X', &[]);
    }

    // Allow the server connection thread to finish flushing events before inspecting
    std::thread::sleep(Duration::from_millis(50));

    let denied = db
        .audit_logger()
        .query_logs(20, Some("auth.pgwire.denied"))
        .unwrap();
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0].actor, "unverified");
    assert_eq!(denied[0].resource, "28P01");
    assert_eq!(denied[0].outcome, "deny");

    let ok_logins = db
        .audit_logger()
        .query_logs(20, Some("auth.pgwire.success"))
        .unwrap();
    assert_eq!(ok_logins.len(), 1);
    assert_eq!(ok_logins[0].actor, "pg_admin");
    assert_eq!(ok_logins[0].resource, "PGwire");
    assert_eq!(ok_logins[0].outcome, "allow");

    let sql_logs = db.audit_logger().query_logs(100, Some("sql.query")).unwrap();
    let pg_sql: Vec<(&str, &str, &str)> = sql_logs[before_sql..]
        .iter()
        .map(|e| (e.actor.as_str(), e.resource.as_str(), e.outcome.as_str()))
        .collect();
    assert_eq!(
        pg_sql,
        vec![
            (
                "pg_admin",
                "CREATE TABLE pg_audit_206 (id Int64) ENGINE = MergeTree ORDER BY id",
                "allow",
            ),
            ("pg_admin", "INSERT INTO pg_audit_206 VALUES (11)", "allow"),
            ("pg_admin", "SELECT count() FROM pg_audit_206", "allow"),
            ("pg_admin", "DROP TABLE pg_audit_206", "allow"),
        ]
    );

    let audit_raw = std::fs::read_to_string(dir.join("audit").join("siem_audit.jsonl")).unwrap();
    assert!(
        !audit_raw.contains(leaked_probe) && !audit_raw.contains("pg-secret-206"),
        "PGwire credentials must never appear in audit ledger"
    );
    assert!(db.audit_logger().verify_chain().unwrap().valid);

    drop(pg);
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A PGwire login that presented a password is refused with SQLSTATE 58030, before
/// AuthenticationOk, while its `auth.pgwire.success` record cannot be written
/// (`--audit-on-failure fail-operation`, the default). Logins are accepted again once the
/// ledger recovers.
#[test]
fn pgwire_login_is_refused_while_its_audit_record_cannot_be_written() {
    let dir = temp_dir("pgwire_audit_gate");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["admin:k-pg-gate-206".into()];
    let db = TrajectDb::open(cfg).unwrap();
    db.query("CREATE ROLE pg_gate SUPERUSER WRITE API_KEY 'pg-gate-secret-206'")
        .unwrap();
    let mut pg_cfg = PgWireConfig::new("127.0.0.1:0");
    pg_cfg.auth_mode = PgAuthMode::Cleartext;
    let pg = spawn_pgwire_server_with_config(db.clone(), pg_cfg).unwrap();
    let addr = &pg.addr;
    let first_reply_after_password = || {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        write_pg_startup(&mut s, "pg_gate", "default");
        let (tag, payload) = read_pg_msg(&mut s);
        assert_eq!(tag, b'R');
        assert_eq!(payload, 3u32.to_be_bytes());
        write_pg_msg(&mut s, b'p', b"pg-gate-secret-206\0");
        read_pg_msg(&mut s)
    };

    // A directory at the checkpoint's temporary path makes every synced append fail.
    let audit_path = db.audit_logger().path();
    let parent = audit_path.parent().unwrap().to_path_buf();
    let anchor_dir = if parent.file_name().and_then(|n| n.to_str()) == Some("audit") {
        parent.parent().unwrap().to_path_buf()
    } else {
        parent
    };
    let stem = audit_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("siem_audit")
        .to_string();
    let fault = anchor_dir.join(format!(".{stem}_anchor.json.tmp"));
    std::fs::create_dir_all(&fault).unwrap();

    let (tag, payload) = first_reply_after_password();
    assert_eq!(tag, b'E', "the login must be refused before AuthenticationOk");
    assert!(
        String::from_utf8_lossy(&payload).contains("58030"),
        "{}",
        String::from_utf8_lossy(&payload)
    );

    std::fs::remove_dir(&fault).unwrap();
    assert!(db.audit_logger().try_recover_transient().unwrap());
    let (tag, payload) = first_reply_after_password();
    assert_eq!((tag, payload), (b'R', 0u32.to_be_bytes().to_vec()));

    drop(pg);
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
