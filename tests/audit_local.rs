//! Synthetic local ledger checks using only fresh temporary directories.
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use trajectdb::crypto::aead::{derive_key_from_secret, KeyRing};
use trajectdb::query::{executor::execute_statement, parser::parse_query};
use trajectdb::security::LocalKmsProvider;
use trajectdb::{DbConfig, Span, SpanId, TraceId, TrajectDb};

struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("audit-local-{}", SpanId::new_random().to_hex())))
    }

    fn db(&self, name: &str) -> TrajectDb {
        let mut config = DbConfig::new(self.0.join(name));
        config.audit_log_path = Some(self.0.join("logs").join("events.jsonl"));
        TrajectDb::open(config).unwrap()
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn library_handles_share_one_ledger() {
    let root = Temp::new();
    let a = root.db("first");
    let b = root.db("second");
    let first = a
        .audit_logger()
        .log_event("alice", "reader", "*", "query", "one", "allow")
        .unwrap();
    let second = b
        .audit_logger()
        .log_event("bob", "reader", "*", "query", "two", "allow")
        .unwrap();
    assert_eq!(second.seq, first.seq + 1);
    assert_eq!(second.prev_hash, first.entry_hash);
    assert!(a.audit_logger().verify_chain().unwrap().valid);
    assert!(b.audit_logger().verify_chain().unwrap().valid);
}

#[test]
fn direct_operations_wait_for_the_ledger() {
    let root = Temp::new();
    let db = root.db("db");
    let trace_id = TraceId::new_random();
    db.ingest_span(Span {
        trace_id,
        span_id: SpanId::new_random(),
        user_id: "local".into(),
        name: "step".into(),
        start_ns: 1,
        end_ns: 2,
        ..Span::default()
    })
    .unwrap();
    let path = db.audit_logger().path();
    fs::create_dir(&path).unwrap();
    let sql = "CREATE TABLE ledger_check (n Int64) ENGINE = MergeTree ORDER BY n";
    let error = execute_statement(&db, parse_query(sql).unwrap(), None).unwrap_err();
    assert!(error.to_string().contains("audit"), "{error}");
    assert!(
        db.delete_user_data("local")
            .unwrap_err()
            .to_string()
            .contains("audit")
    );
    assert!(
        db.purge_trace(&trace_id)
            .unwrap_err()
            .to_string()
            .contains("audit")
    );
    assert_eq!(db.get_trace_spans(&trace_id).unwrap().len(), 1);
    fs::remove_dir(path).unwrap();
    execute_statement(&db, parse_query(sql).unwrap(), None).unwrap();
    db.delete_user_data("local").unwrap();
    assert!(db.get_trace_spans(&trace_id).unwrap().is_empty());
    let rows = db
        .audit_logger()
        .query_logs(50, Some("gdpr.delete"))
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].outcome, "success");
    assert!(db.audit_logger().verify_chain().unwrap().valid);
}

#[test]
fn named_role_change_and_actor_are_recorded() {
    let root = Temp::new();
    let db = root.db("db");
    db.query("CREATE ROLE reviewer").unwrap();
    let path = db.audit_logger().path();
    let backup = root.0.join("initial.jsonl");
    fs::rename(&path, &backup).unwrap();
    fs::create_dir(&path).unwrap();
    let err = db
        .grant_role_table_as_actor("reviewer", "spans", false, "operator")
        .unwrap_err();
    assert!(err.to_string().contains("audit"));
    assert!(
        !db.role_table_scope("reviewer")
            .unwrap()
            .unwrap()
            .1
            .contains("spans")
    );
    fs::remove_dir(&path).unwrap();
    fs::rename(backup, path).unwrap();
    db.grant_role_table_as_actor("reviewer", "spans", false, "operator")
        .unwrap();
    assert!(
        db.role_table_scope("reviewer")
            .unwrap()
            .unwrap()
            .1
            .contains("spans")
    );
    let rows = db
        .audit_logger()
        .query_logs(50, Some("rbac.change"))
        .unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].actor, "operator");
    db.query_as_role("SELECT count() FROM spans", Some("reviewer"))
        .unwrap();
    let events = db.audit_logger().query_logs(50, Some("sql.query")).unwrap();
    assert_eq!(events.last().unwrap().actor, "reviewer");
    assert!(db.audit_logger().verify_chain().unwrap().valid);
}

#[test]
fn local_native_insert_and_ddl() {
    use trajectdb::codec::json;
    use trajectdb::server::clickhouse_tcp::{ClickHouseTcpHandler, LocalDbClickHouseHandler};
    let root = Temp::new();
    let db = root.db("db");
    let handler = LocalDbClickHouseHandler::new(db.clone());
    let principal = db.authenticate_http_bearer(None).unwrap();
    let path = db.audit_logger().path();
    let sql = "CREATE TABLE native_probe (n Int64) ENGINE = MergeTree ORDER BY n";
    let rows = || vec![json::parse(r#"{"n":1}"#).unwrap()];
    fs::create_dir(&path).unwrap();
    assert!(
        handler
            .execute_query(sql, &principal)
            .unwrap_err()
            .to_string()
            .contains("audit")
    );
    fs::remove_dir(&path).unwrap();
    handler.execute_query(sql, &principal).unwrap();
    let backup = root.0.join("initial.jsonl");
    fs::rename(&path, &backup).unwrap();
    fs::create_dir(&path).unwrap();
    let err = handler
        .execute_insert("native_probe", rows(), &principal)
        .unwrap_err();
    assert!(err.to_string().contains("audit"), "{err}");
    fs::remove_dir(&path).unwrap();
    fs::rename(backup, &path).unwrap();
    assert_eq!(
        handler
            .execute_insert("native_probe", rows(), &principal)
            .unwrap(),
        1
    );
    let result = db.query("SELECT count() FROM native_probe").unwrap();
    assert_eq!(result.rows[0][0].as_i64(), Some(1));
    let rows = db.audit_logger().query_logs(20, Some("sql.query")).unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[1].actor, principal.actor);
    assert_eq!(rows[1].resource, "INSERT INTO native_probe FORMAT Native");
    assert!(db.audit_logger().verify_chain().unwrap().valid);
}

const SINK_ADMIN_KEY: &str = "audit-local-sink-admin";

/// Send one request through the HTTP router as the configured superuser key.
fn admin_request(db: &TrajectDb, method: &str, path: &str, body: &str) -> (u16, String) {
    use std::collections::HashMap;
    use trajectdb::server::http::HttpRequest;
    use trajectdb::server::routes::handle_request;
    let mut headers = HashMap::new();
    headers.insert("authorization".to_string(), format!("Bearer {SINK_ADMIN_KEY}"));
    headers.insert("content-type".to_string(), "application/json".to_string());
    let response = handle_request(
        db,
        &HttpRequest {
            method: method.into(),
            path: path.into(),
            query: String::new(),
            headers,
            body: body.as_bytes().to_vec(),
        },
    );
    (
        response.status,
        String::from_utf8_lossy(&response.body).into_owned(),
    )
}

/// Move the ledger aside and leave a directory at its path, so every append fails with an
/// I/O error for any uid, including root.
fn break_sink(db: &TrajectDb, saved: &Path) -> PathBuf {
    db.audit_logger()
        .log_event("setup", "admin", "*", "test.setup", "ledger", "allow")
        .unwrap();
    let path = db.audit_logger().path();
    fs::rename(&path, saved).unwrap();
    fs::create_dir(&path).unwrap();
    path
}

fn restore_sink(path: &Path, saved: &Path) {
    fs::remove_dir(path).unwrap();
    fs::rename(saved, path).unwrap();
}

fn assert_refused_by_sink(status: u16, reply: &str, request: &str) {
    assert!(
        !(200..300).contains(&status),
        "{request} succeeded without an audit sink: HTTP {status} {reply}"
    );
    assert!(
        reply.to_ascii_lowercase().contains("audit"),
        "{request} must be refused for the audit sink: HTTP {status} {reply}"
    );
}

fn assert_verify_endpoint_valid(db: &TrajectDb) {
    let (status, body) = admin_request(db, "GET", "/api/v1/audit/verify", "");
    assert_eq!(status, 200, "{body}");
    let report = trajectdb::codec::json::parse(&body).unwrap();
    assert_eq!(
        report.get("valid").and_then(|v| v.as_bool()),
        Some(true),
        "{body}"
    );
    assert!(report.get("checkpoint_problem").is_none(), "{body}");
}

/// HTTP CREATE TABLE, RBAC grant, KMS rotation and GDPR delete with the audit sink broken:
/// each is refused, none is visible once the sink returns, and the same requests then succeed
/// with their audit records and a valid chain.
#[test]
fn http_mutations_wait_for_the_ledger() {
    let root = Temp::new();
    let mut config = DbConfig::new(root.0.join("db"));
    config.api_keys = vec![SINK_ADMIN_KEY.into()];
    config.kms_provider = Some(Arc::new(LocalKmsProvider::from_secret(
        "audit-local-kms-master",
    )));
    config.kms_key_id = Some("audit-local-key".into());
    let db = TrajectDb::open(config).unwrap();
    db.query("CREATE ROLE sink_reviewer").unwrap();
    let trace_id = TraceId::new_random();
    db.ingest_span(Span {
        trace_id,
        span_id: SpanId::new_random(),
        user_id: "sink_subject".into(),
        name: "step".into(),
        start_ns: 1,
        end_ns: 2,
        ..Span::default()
    })
    .unwrap();
    let active_kid = || {
        db.kms_envelope_manager()
            .expect("KMS provider configured")
            .active_dek()
            .unwrap()
            .0
    };
    let has_table = || {
        db.custom_tables()
            .list_tables()
            .unwrap()
            .iter()
            .any(|t| t.name.ends_with("sink_probe"))
    };
    let granted = || {
        db.role_table_scope("sink_reviewer")
            .unwrap()
            .unwrap()
            .1
            .contains("spans")
    };
    let kid_before = active_kid();
    let requests = [
        (
            "/api/v1/query",
            r#"{"query":"CREATE TABLE sink_probe (id Int64) ENGINE = MergeTree ORDER BY id"}"#,
        ),
        (
            "/api/v1/query",
            r#"{"query":"GRANT SELECT ON spans TO sink_reviewer"}"#,
        ),
        ("/api/v1/security/kms/rotate", "{}"),
        ("/api/v1/query", r#"{"query":"DELETE USER 'sink_subject'"}"#),
    ];

    let saved = root.0.join("ledger.keep");
    let path = break_sink(&db, &saved);
    for (route, body) in requests {
        let (status, reply) = admin_request(&db, "POST", route, body);
        assert_refused_by_sink(status, &reply, &format!("POST {route} {body}"));
    }
    restore_sink(&path, &saved);

    assert!(!has_table(), "refused CREATE TABLE must not create the table");
    assert!(!granted(), "refused GRANT must not change the role");
    assert_eq!(active_kid(), kid_before, "refused rotation must keep the active kid");
    assert_eq!(
        db.get_trace_spans(&trace_id).unwrap().len(),
        1,
        "refused DELETE USER must not erase spans"
    );

    for (route, body) in requests {
        let (status, reply) = admin_request(&db, "POST", route, body);
        assert!(
            (200..300).contains(&status),
            "POST {route} {body} with a healthy sink: HTTP {status} {reply}"
        );
    }
    assert!(has_table());
    assert!(granted());
    assert_ne!(active_kid(), kid_before);
    assert!(db.get_trace_spans(&trace_id).unwrap().is_empty());

    let events = db.audit_logger().query_logs(10_000, None).unwrap();
    for (action, outcome, needle) in [
        ("sql.query", "allow", "sink_probe"),
        ("rbac.change", "success", "grant:sink_reviewer:"),
        ("kms.rotate", "success", "->"),
        ("gdpr.delete", "success", "user_id=sink_subject"),
    ] {
        assert!(
            events
                .iter()
                .any(|e| e.action == action && e.outcome == outcome && e.resource.contains(needle)),
            "missing {action}/{outcome} audit record containing '{needle}'"
        );
    }
    assert_verify_endpoint_valid(&db);
}

/// HTTP CREATE ENCRYPTION KEY with the audit sink broken: refused, no key registered once the
/// sink returns, then the same request succeeds with its audit record and a valid chain.
#[test]
fn http_named_key_creation_waits_for_the_ledger() {
    let root = Temp::new();
    let mut config = DbConfig::new(root.0.join("db"));
    config.api_keys = vec![SINK_ADMIN_KEY.into()];
    config.key_ring = Some(KeyRing::new(
        1,
        derive_key_from_secret("audit-local-named-key-master"),
    ));
    let db = TrajectDb::open(config).unwrap();
    let request = r#"{"query":"CREATE ENCRYPTION KEY 'sink_key'"}"#;
    let keys_before = db.list_named_encryption_keys().unwrap().len();

    let saved = root.0.join("ledger.keep");
    let path = break_sink(&db, &saved);
    let (status, reply) = admin_request(&db, "POST", "/api/v1/query", request);
    assert_refused_by_sink(status, &reply, request);
    restore_sink(&path, &saved);
    assert_eq!(
        db.list_named_encryption_keys().unwrap().len(),
        keys_before,
        "refused CREATE ENCRYPTION KEY must not register a key"
    );

    let (status, reply) = admin_request(&db, "POST", "/api/v1/query", request);
    assert!(
        (200..300).contains(&status),
        "{request} with a healthy sink: HTTP {status} {reply}"
    );
    assert_eq!(db.list_named_encryption_keys().unwrap().len(), keys_before + 1);
    let events = db
        .audit_logger()
        .query_logs(10_000, Some("kms.create_key"))
        .unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.outcome == "success" && e.resource.contains("key=sink_key")),
        "missing kms.create_key audit record: {events:?}"
    );
    assert_verify_endpoint_valid(&db);
}

/// `POST /api/v1/admin/migrations/record` and `/rollback` with the audit sink broken: each is
/// refused before any statement runs, so the refused record creates no table and records nothing,
/// and the refused rollback keeps the table and the record. With a healthy sink the same requests
/// succeed, each after one `mutation.intent` record, and the chain verifies.
#[test]
fn http_migration_record_and_rollback_wait_for_the_ledger() {
    const RECORD: &str = "/api/v1/admin/migrations/record";
    const ROLLBACK: &str = "/api/v1/admin/migrations/rollback";
    let root = Temp::new();
    let mut config = DbConfig::new(root.0.join("db"));
    config.api_keys = vec![SINK_ADMIN_KEY.into()];
    let db = TrajectDb::open(config).unwrap();
    let has_table = || {
        db.custom_tables()
            .list_tables()
            .unwrap()
            .iter()
            .any(|t| t.name.ends_with("mig_probe"))
    };
    let recorded = || db.migrations().get_applied("0001").unwrap().is_some();
    let record = r#"{"version":"0001","name":"probe","statements":["CREATE TABLE mig_probe (id Int64) ENGINE = MergeTree ORDER BY id"]}"#;
    let rollback = r#"{"version":"0001","inverse_sqls":["DROP TABLE mig_probe"]}"#;
    let saved = root.0.join("ledger.keep");

    let path = break_sink(&db, &saved);
    let (status, reply) = admin_request(&db, "POST", RECORD, record);
    assert_refused_by_sink(status, &reply, &format!("POST {RECORD} {record}"));
    restore_sink(&path, &saved);
    assert!(!has_table(), "refused migration must not create the table");
    assert!(!recorded(), "refused migration must not be recorded");

    let (status, reply) = admin_request(&db, "POST", RECORD, record);
    assert!(
        (200..300).contains(&status),
        "POST {RECORD} with a healthy sink: HTTP {status} {reply}"
    );
    assert!(has_table());
    assert!(recorded());

    let path = break_sink(&db, &saved);
    let (status, reply) = admin_request(&db, "POST", ROLLBACK, rollback);
    assert_refused_by_sink(status, &reply, &format!("POST {ROLLBACK} {rollback}"));
    restore_sink(&path, &saved);
    assert!(has_table(), "refused rollback must not run its inverse statements");
    assert!(recorded(), "refused rollback must keep the migration record");

    let (status, reply) = admin_request(&db, "POST", ROLLBACK, rollback);
    assert!(
        (200..300).contains(&status),
        "POST {ROLLBACK} with a healthy sink: HTTP {status} {reply}"
    );
    assert!(!has_table());
    assert!(!recorded());

    let intents = db
        .audit_logger()
        .query_logs(10_000, Some("mutation.intent"))
        .unwrap();
    for resource in ["migration.record", "migration.rollback"] {
        assert!(
            intents
                .iter()
                .any(|e| e.resource == resource && e.outcome == "requested"),
            "missing mutation.intent for {resource}: {intents:?}"
        );
    }
    assert_verify_endpoint_valid(&db);
}

/// The version of a migration is text of the caller. However long it is, and whatever it looks
/// like, no `mutation.intent` record holds any of it, with PII redaction on or off: a migration
/// that is recorded, rolled back or cleared over HTTP, or applied from a local directory, is
/// recorded under a fixed name.
#[test]
fn migration_intents_never_hold_the_version() {
    const RECORD: &str = "/api/v1/admin/migrations/record";
    const ROLLBACK: &str = "/api/v1/admin/migrations/rollback";
    // The shape of an access key, a password setting, an email address and an identity number,
    // put together here so that the source holds none of them.
    let shaped = [
        format!("{}{}", ["AK", "IA"].concat(), "Z".repeat(16)),
        [["pass", "word"].concat(), "placeholder".into()].join("="),
        ["first.last", "mail.invalid"].join("@"),
        ["123", "45", "6789"].join("-"),
    ];
    let root = Temp::new();
    for enable_pii_redaction in [false, true] {
        let name = if enable_pii_redaction { "filtered" } else { "plain" };
        let mut config = DbConfig::new(root.0.join(name));
        config.api_keys = vec![SINK_ADMIN_KEY.into()];
        config.enable_pii_redaction = enable_pii_redaction;
        let db = TrajectDb::open(config).unwrap();
        let intents = || {
            db.audit_logger().query_logs(10_000, Some("mutation.intent")).unwrap()
        };

        let long = "9".repeat(100_000);
        for version in shaped.iter().chain([&long]) {
            let shown = &version[..version.len().min(30)];
            for (path, extra, operation) in [
                (RECORD, r#","name":"probe","statements":["SELECT 1"]"#, "migration.record"),
                (ROLLBACK, r#","clear_progress":true"#, "migration.clear_progress"),
                (ROLLBACK, "", "migration.rollback"),
            ] {
                let before = intents().len();
                let body = format!(r#"{{"version":"{version}"{extra}}}"#);
                let (status, reply) = admin_request(&db, "POST", path, &body);
                let reply = &reply[..reply.len().min(200)];
                assert!((200..300).contains(&status), "{operation} {shown}: {status} {reply}");
                let recorded = intents();
                assert_eq!(recorded.len(), before + 1, "{operation} {shown}");
                let intent = recorded.last().unwrap();
                assert_eq!((intent.resource.as_str(), intent.outcome.as_str()), (operation, "requested"));
            }
        }

        // The version of a local migration is its file name, so the file system limits it.
        let files = root.0.join(format!("{name}-migrations"));
        fs::create_dir_all(&files).unwrap();
        let longest = "9".repeat(250);
        for version in shaped.iter().chain([&longest]) {
            fs::write(files.join(format!("{version}.sql")), "SELECT 1;").unwrap();
        }
        let before = intents().len();
        let applied = db.apply_migrations_dir(&files, None).unwrap();
        assert_eq!(applied.len(), shaped.len() + 1);
        assert!(applied.iter().any(|m| m.version == longest));
        let recorded = intents();
        assert_eq!(recorded.len(), before + applied.len());
        assert!(recorded[before..].iter().all(|e| e.resource == "migration.apply"));

        for intent in intents() {
            assert!(intent.resource.len() <= 256, "{} bytes", intent.resource.len());
            for part in shaped.iter().map(String::as_str).chain(["99999999"]) {
                assert!(!intent.resource.contains(part), "{}", intent.resource);
            }
        }
        assert_verify_endpoint_valid(&db);
    }
}

/// With PII redaction on, the SQL previews in the audit ledger, `query_log` and `SHOW PROCESSES`
/// are filtered before the 256-character cut, including addresses inside `LIKE` and `ILIKE`
/// wildcards and Luhn-valid timestamps. Execution, cache hits and returned values keep the
/// original statement. The same statements with redaction off are the positive control.
#[test]
fn sql_audit_redacts_literals_before_truncation_without_changing_queries() {
    let root = Temp::new();
    for enabled in [false, true] {
        let mut cfg = DbConfig::new(root.0.join(if enabled { "filtered" } else { "plain" }));
        cfg.enable_pii_redaction = enabled;
        cfg.enable_query_cache = true;
        let db = TrajectDb::open(cfg).unwrap();
        let sql = "SELECT 'alice.smith@example.com' AS address, '123-45-6789' AS marker";
        for _ in 0..2 {
            let result = db.query(sql).unwrap();
            assert_eq!(result.rows[0][0].as_str(), Some("alice.smith@example.com"));
            assert_eq!(result.rows[0][1].as_str(), Some("123-45-6789"));
        }
        // The second run is served from the cache, keyed by the original statement.
        let cache = db.query("SELECT sql, cache_hit FROM query_log").unwrap();
        let cached: Vec<_> = cache
            .rows
            .iter()
            .filter(|row| row[0].as_str().unwrap().contains(" AS address"))
            .map(|row| row[1].as_bool().unwrap())
            .collect();
        assert_eq!(cached, [false, true]);
        db.query("CREATE TABLE events (msg String) ENGINE=MergeTree ORDER BY msg")
            .unwrap();
        db.query("INSERT INTO events VALUES ('alice.smith@example.com')")
            .unwrap();
        assert!(
            db.query("SELECT '123-45-6789' FROM missing_audit_fixture")
                .is_err()
        );
        for op in ["LIKE", "ILIKE"] {
            let query =
                format!("SELECT count() FROM events WHERE msg {op} '%alice.smith@example.com%'");
            let result = db.query(&query).unwrap();
            assert_eq!(result.rows[0][0].as_u64(), Some(1), "{query}");
        }
        // SHOW PROCESSES includes its own live statement, without a timing race.
        let processes = db
            .query("SHOW PROCESSES -- LIKE '%alice.smith@example.com%'")
            .unwrap();
        let current = processes
            .rows
            .iter()
            .find_map(|row| row[2].as_str().filter(|v| v.starts_with("SHOW PROCESSES")))
            .expect("active query");
        assert_eq!(current.contains("alice.smith"), !enabled, "{current}");
        // A Luhn-valid nanosecond timestamp is returned as written.
        let stamp = db.query("SELECT 1765555200000000002 AS stamp").unwrap();
        assert_eq!(stamp.rows[0][0].as_u64(), Some(1765555200000000002));
        // The email crosses the audit preview boundary.
        db.query(&format!(
            "SELECT '{} alice.smith@example.com' AS txt",
            "x".repeat(235)
        ))
        .unwrap();
        let events = db.audit_logger().query_logs(50, Some("sql.query")).unwrap();
        let selects: Vec<_> = events
            .iter()
            .filter(|e| e.resource.contains(" AS address"))
            .collect();
        assert_eq!(selects.len(), 2);
        for op in ["LIKE", "ILIKE"] {
            let row = events
                .iter()
                .find(|e| e.resource.contains(&format!("WHERE msg {op} ")))
                .unwrap_or_else(|| panic!("missing {op} audit record: {events:?}"));
            assert_eq!(row.resource.contains("%[REDACTED_EMAIL]%"), enabled, "{}", row.resource);
        }
        let stamp = events
            .iter()
            .find(|e| e.resource.ends_with(" AS stamp"))
            .expect("audit timestamp SELECT");
        assert_eq!(stamp.resource.contains("[REDACTED_CARD]"), enabled, "{}", stamp.resource);
        let failed = events
            .iter()
            .find(|e| e.outcome == "error")
            .expect("audit failed SQL");
        let intents = db
            .audit_logger()
            .query_logs(50, Some("mutation.intent"))
            .unwrap();
        let insert = intents
            .iter()
            .find(|e| e.resource.contains("INSERT INTO events"))
            .expect("audit INSERT intent");
        for read in selects {
            assert_eq!(read.outcome, "allow");
            assert_eq!(read.resource.contains("[REDACTED_SSN]"), enabled);
            assert_eq!(read.resource.contains("[REDACTED_EMAIL]"), enabled);
        }
        assert_eq!(failed.resource.contains("[REDACTED_SSN]"), enabled);
        assert_eq!(insert.resource.contains("[REDACTED_EMAIL]"), enabled);
        let on_disk = fs::read_to_string(db.audit_logger().path()).unwrap();
        let log = db
            .query("SELECT sql FROM query_log")
            .unwrap()
            .to_json()
            .to_canonical_string();
        for raw in ["alice.smith", "123-45-6789"] {
            assert_eq!(on_disk.contains(raw), !enabled, "audit ledger, {raw}");
            assert_eq!(log.contains(raw), !enabled, "query_log, {raw}");
        }
        assert!(db.audit_logger().verify_chain().unwrap().valid);
    }
}

/// ClickHouse HTTP and native inserts in PII mode: the audit records name the table and format,
/// leave out the row data, and the rows are stored as sent.
#[test]
fn clickhouse_insert_previews_include_the_table_and_exclude_row_data_in_pii_mode() {
    use trajectdb::codec::json;
    use trajectdb::server::clickhouse_tcp::{ClickHouseTcpHandler, LocalDbClickHouseHandler};
    use trajectdb::server::http::HttpRequest;
    use trajectdb::server::routes::handle_request;
    let root = Temp::new();
    let mut cfg = DbConfig::new(root.0.join("pii"));
    cfg.enable_pii_redaction = true;
    let db = TrajectDb::open(cfg).unwrap();
    db.query("CREATE TABLE events (msg String) ENGINE=MergeTree ORDER BY msg")
        .unwrap();
    let data = r#"{"msg":"user@example.com"}"#;
    let response = handle_request(
        &db,
        &HttpRequest {
            method: "POST".into(),
            path: "/".into(),
            query: String::new(),
            headers: Default::default(),
            body: format!("INSERT INTO events FORMAT JSONEachRow\n{data}\n").into_bytes(),
        },
    );
    assert_eq!(response.status, 200, "{response:?}");
    let handler = LocalDbClickHouseHandler::new(db.clone());
    let principal = db.authenticate_http_bearer(None).unwrap();
    assert_eq!(
        handler
            .execute_insert("events", vec![json::parse(data).unwrap()], &principal)
            .unwrap(),
        1
    );
    let rows = db.query("SELECT msg FROM events").unwrap().rows;
    assert_eq!(rows.len(), 2);
    assert!(
        rows.iter()
            .all(|r| r[0].as_str() == Some("user@example.com"))
    );
    for action in ["sql.query", "mutation.intent"] {
        let events = db.audit_logger().query_logs(20, Some(action)).unwrap();
        for format in ["Native", "JSONEachRow"] {
            assert!(
                events.iter().any(|e| e
                    .resource
                    .eq_ignore_ascii_case(&format!("INSERT INTO events FORMAT {format}"))),
                "{action} {format}: {events:?}"
            );
        }
        assert!(
            events
                .iter()
                .all(|e| !e.resource.contains("user@example.com")),
            "{action}: {events:?}"
        );
    }
}

/// Concurrent audited custom-table SQL inserts coalesce onto shared ledger fsyncs while
/// preserving strict HMAC-SHA256 hash-chain continuity and full durability across reopen.
#[test]
fn concurrent_audited_custom_table_mutations_coalesce_ledger_fsyncs() {
    use std::sync::Barrier;

    let root = Temp::new();
    let db_dir = root.0.join("gc_custom_tables");
    let audit_path = root.0.join("logs").join("gc_events.jsonl");
    let make_cfg = || {
        let mut cfg = DbConfig::new(&db_dir);
        cfg.audit_log_path = Some(audit_path.clone());
        cfg.audit_fsync = true;
        cfg
    };

    let db = Arc::new(TrajectDb::open(make_cfg()).unwrap());
    let num_tables = 8usize;
    let threads_per_table = 2usize;
    let num_threads = num_tables * threads_per_table;
    let inserts_per_thread = 25usize;
    let total_mutations = num_threads * inserts_per_thread;

    for t in 0..num_tables {
        db.query(&format!(
            "CREATE TABLE ct_gc_{t} (id Int64, worker Int64, payload String) ENGINE = MergeTree ORDER BY id"
        ))
        .unwrap();
    }

    let before_report = db.audit_logger().verify_chain().unwrap();
    assert!(before_report.valid);
    let syncs_before = db.audit_logger().sync_count();
    let (batches_before, events_before) = db.audit_logger().group_commit_stats();

    let barrier = Arc::new(Barrier::new(num_threads));
    let mut handles = Vec::with_capacity(num_threads);
    for worker in 0..num_threads {
        let db = Arc::clone(&db);
        let barrier = Arc::clone(&barrier);
        let table_idx = worker % num_tables;
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            for step in 0..inserts_per_thread {
                let id = (worker * inserts_per_thread + step) as i64;
                db.query(&format!(
                    "INSERT INTO ct_gc_{table_idx} (id, worker, payload) VALUES ({id}, {worker}, 'row-{id}')"
                ))
                .unwrap();
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let syncs_delta = db.audit_logger().sync_count() - syncs_before;
    let (batches_after, events_after) = db.audit_logger().group_commit_stats();
    let batches_delta = batches_after - batches_before;
    let events_delta = events_after - events_before;

    // Each audited SQL INSERT emits 2 synced audit events: `mutation.intent` + `sql.query`.
    let expected_events = (total_mutations * 2) as u64;
    assert_eq!(events_delta, expected_events);
    assert!(
        batches_delta < events_delta,
        "expected concurrent writers to coalesce into fewer batches than events: batches={batches_delta}, events={events_delta}"
    );
    assert!(
        syncs_delta < events_delta / 2,
        "expected group commit to reduce ledger fsyncs well below 1 per event: syncs={syncs_delta}, events={events_delta}, batches={batches_delta}"
    );

    let after_mutations = db.audit_logger().verify_chain().unwrap();
    assert!(after_mutations.valid);
    assert_eq!(
        after_mutations.total_entries,
        before_report.total_entries + expected_events
    );

    // Every inserted row must be durably visible in its custom table.
    let expected_rows_per_table = (threads_per_table * inserts_per_thread) as i64;
    for t in 0..num_tables {
        let res = db.query(&format!("SELECT count() FROM ct_gc_{t}")).unwrap();
        assert_eq!(res.rows[0][0].as_i64(), Some(expected_rows_per_table));
    }

    let after_report = db.audit_logger().verify_chain().unwrap();
    assert!(after_report.valid);
    assert_eq!(
        after_report.total_entries,
        after_mutations.total_entries + num_tables as u64
    );

    // Reopen the database and verify the audit hash chain and table rows survive restart intact.
    drop(db);
    let reopened = TrajectDb::open(make_cfg()).unwrap();
    let reopen_report = reopened.audit_logger().verify_chain().unwrap();
    assert!(reopen_report.valid);
    assert_eq!(reopen_report.total_entries, after_report.total_entries);
    assert_eq!(reopen_report.head_hash, after_report.head_hash);

    let persisted_events = reopened
        .audit_logger()
        .query_logs(10_000, None)
        .unwrap();
    assert_eq!(persisted_events.len() as u64, reopen_report.total_entries);
    for pair in persisted_events.windows(2) {
        assert_eq!(pair[1].seq, pair[0].seq + 1);
        assert_eq!(pair[1].prev_hash, pair[0].entry_hash);
    }

    for t in 0..num_tables {
        let res = reopened
            .query(&format!("SELECT count() FROM ct_gc_{t}"))
            .unwrap();
        assert_eq!(res.rows[0][0].as_i64(), Some(expected_rows_per_table));
    }
}
