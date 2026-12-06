//! End-to-End Integration Tests for TrajectDB v1.0 Maintenance Engine,
//! Operations & Migrations CLI (`trajectdb migrate/backup/restore/verify-backup/doctor/query/shell/compact/check-table`),
//! HTTP Admin Endpoints (RBAC-gated), ClickHouse TCP `USE`/types, and Coordinator DDL Broadcast.

use std::fs;
use std::io::Write;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use trajectdb::cluster::coordinator::is_cluster_broadcast_ddl;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::security::RoleDef;
use trajectdb::server::http::{spawn_server_with_config, HttpServerConfig};
use trajectdb::{DbConfig, TrajectDb};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(prefix: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v10_cli_{prefix}_{}_{}_{}",
        std::process::id(),
        seq,
        now_unix_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn free_addr() -> String {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    l.local_addr().expect("local_addr").to_string()
}

fn trajectdb_bin() -> &'static str {
    env!("CARGO_BIN_EXE_trajectdb")
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(trajectdb_bin())
        .args(args)
        .env_remove("TRAJECTDB_URL")
        .env_remove("TRAJECTDB_API_KEY")
        .env_remove("TRAJECTDB_API_KEYS_FILE")
        .env_remove("TRAJECTDB_DATA_DIR")
        .output()
        .expect("spawn trajectdb binary")
}

fn write_sample_migrations(dir: &Path) {
    fs::create_dir_all(dir).expect("create migrations dir");
    fs::write(
        dir.join("001_create_events.sql"),
        r#"
-- Initial events custom table
CREATE TABLE IF NOT EXISTS cli_events (
    event_id String,
    tenant_id LowCardinality(String),
    score Float64,
    tags Array(String)
) ENGINE = MergeTree()
ORDER BY (tenant_id, event_id);
"#,
    )
    .expect("write 001");

    fs::write(
        dir.join("002_alter_and_metrics.sql"),
        r#"
/* Add priority column and second table */
ALTER TABLE cli_events ADD COLUMN IF NOT EXISTS priority Int32 DEFAULT 1;

CREATE TABLE IF NOT EXISTS cli_rollups (
    bucket String,
    hits UInt64
) ENGINE = ReplacingMergeTree()
ORDER BY (bucket);
"#,
    )
    .expect("write 002");
}

fn sample_span(name: &str, model: &str) -> Span {
    let now = now_unix_nanos();
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        parent_span_id: None,
        user_id: "cli_ops_user".into(),
        session_id: "cli_ops_sess".into(),
        agent_name: "OpsAgent".into(),
        name: name.into(),
        operation_name: "chat".into(),
        kind: SpanKind::Llm,
        provider: "openai".into(),
        model: model.into(),
        start_ns: now,
        end_ns: now + 25_000_000,
        status: SpanStatus::Ok,
        input_tokens: 100,
        output_tokens: 50,
        output_text: format!("ok from {name}"),
        ..Span::default()
    }
}

fn wait_for_health(url: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        let out = run_cli(&["healthcheck", "--url", &format!("{url}/healthz")]);
        if out.status.success() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("server at {url} did not become healthy within 10s");
}

#[test]
fn test_cli_migrate_offline_lifecycle_and_drift_detection() {
    let root = temp_dir("mig_offline");
    let data_dir = root.join("data");
    let mig_dir = root.join("migrations");
    write_sample_migrations(&mig_dir);

    let data_s = data_dir.to_str().unwrap();
    let mig_s = mig_dir.to_str().unwrap();

    // 1. migrate plan (offline)
    let out = run_cli(&["migrate", "plan", "--dir", mig_s, "--data-dir", data_s]);
    assert!(
        out.status.success(),
        "migrate plan failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("pending=2"), "plan stdout: {stdout}");
    assert!(stdout.contains("001_create_events"), "plan stdout: {stdout}");

    // 2. migrate up (offline)
    let out = run_cli(&["migrate", "up", "--dir", mig_s, "--data-dir", data_s]);
    assert!(
        out.status.success(),
        "migrate up failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Applied 2 migration(s)"), "up stdout: {stdout}");

    // 3. migrate status (offline)
    let out = run_cli(&[
        "migrate",
        "status",
        "--dir",
        mig_s,
        "--data-dir",
        data_s,
        "--json",
    ]);
    assert!(
        out.status.success(),
        "migrate status failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let status_json = json::parse(String::from_utf8_lossy(&out.stdout).trim()).expect("status json");
    assert_eq!(status_json.get("applied_count").and_then(|v| v.as_u64()), Some(2));
    assert_eq!(status_json.get("pending_count").and_then(|v| v.as_u64()), Some(0));
    assert_eq!(status_json.get("drifted_count").and_then(|v| v.as_u64()), Some(0));

    // 4. idempotent migrate up (0 pending)
    let out = run_cli(&["migrate", "up", "--dir", mig_s, "--data-dir", data_s]);
    assert!(
        out.status.success(),
        "idempotent migrate up failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("0 pending"),
        "expected 0 pending: {}",
        String::from_utf8_lossy(&out.stdout)
    );

    // 5. migrate validate passes before edit
    let out = run_cli(&["migrate", "validate", "--dir", mig_s, "--data-dir", data_s]);
    assert!(
        out.status.success(),
        "migrate validate failed unexpectedly: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 6. Edit an already-applied migration file -> validate & up MUST fail non-zero!
    let mig1 = mig_dir.join("001_create_events.sql");
    let mut content = fs::read_to_string(&mig1).unwrap();
    content.push_str("\n-- unauthorized edit after apply\n");
    fs::write(&mig1, content).unwrap();

    let out = run_cli(&["migrate", "validate", "--dir", mig_s, "--data-dir", data_s]);
    assert!(
        !out.status.success(),
        "migrate validate MUST fail non-zero on checksum drift!"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("drifted") || stderr.contains("FAILED"),
        "expected drift error in stderr: {stderr}"
    );

    let out_up = run_cli(&["migrate", "up", "--dir", mig_s, "--data-dir", data_s]);
    assert!(
        !out_up.status.success(),
        "migrate up MUST reject drifted migrations!"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_cli_live_http_migrate_query_shell_compact_check_doctor_and_rbac() {
    let root = temp_dir("live_http");
    let data_dir = root.join("data");
    let mig_dir = root.join("migrations");
    write_sample_migrations(&mig_dir);

    let mut cfg = DbConfig::new(&data_dir);
    cfg.auth_required = true;
    let db = TrajectDb::open(cfg).expect("open db");

    // Configure an admin key and a non-admin reader key to verify RBAC enforcement on admin endpoints!
    let admin_key = "adm-secret-v10-key";
    let reader_key = "rdr-secret-v10-key";
    let admin_role = RoleDef {
        role_name: "ops_admin".into(),
        is_superuser: true,
        can_write: true,
        can_admin: true,
        allowed_tables: std::collections::HashSet::from(["*".into()]),
        api_key: Some(admin_key.into()),
        created_ns: now_unix_nanos(),
    };
    db.create_role(admin_role).expect("create admin role");

    let reader_role = RoleDef {
        role_name: "readonly_analyst".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: std::collections::HashSet::from(["spans".into()]),
        api_key: Some(reader_key.into()),
        created_ns: now_unix_nanos(),
    };
    db.create_role(reader_role).expect("create reader role");

    db.ingest_spans(vec![
        sample_span("span_a", "gpt-4o"),
        sample_span("span_b", "claude-3-7-sonnet"),
    ])
    .expect("ingest spans");
    db.flush().expect("flush");

    let bind = free_addr();
    let url = format!("http://{bind}");
    let mut http_cfg = HttpServerConfig::new(&bind);
    http_cfg.workers = 4;
    let _server = spawn_server_with_config(db.clone(), http_cfg).expect("spawn http server");
    wait_for_health(&url);

    let mig_s = mig_dir.to_str().unwrap();

    // 0. RBAC check: non-admin reader MUST be rejected on /api/v1/admin/doctor & /api/v1/admin/migrations!
    let denied_doc = run_cli(&["doctor", "--url", &url, "--api-key", reader_key]);
    assert!(
        !denied_doc.status.success(),
        "non-admin reader MUST be denied on doctor endpoint"
    );
    let denied_mig = run_cli(&[
        "migrate",
        "plan",
        "--dir",
        mig_s,
        "--url",
        &url,
        "--api-key",
        reader_key,
    ]);
    assert!(
        !denied_mig.status.success(),
        "non-admin reader MUST be denied on admin migrations endpoint"
    );

    // 1. migrate plan -> up -> status -> idempotent up -> validate against live HTTP server!
    let out = run_cli(&[
        "migrate",
        "plan",
        "--dir",
        mig_s,
        "--url",
        &url,
        "--api-key",
        admin_key,
    ]);
    assert!(
        out.status.success(),
        "http migrate plan failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("pending=2"));

    let out = run_cli(&[
        "migrate",
        "up",
        "--dir",
        mig_s,
        "--url",
        &url,
        "--api-key",
        admin_key,
    ]);
    assert!(
        out.status.success(),
        "http migrate up failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("Applied 2 migration(s)"));

    let out = run_cli(&[
        "migrate",
        "status",
        "--dir",
        mig_s,
        "--url",
        &url,
        "--api-key",
        admin_key,
    ]);
    assert!(
        out.status.success(),
        "http migrate status failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let status_out = String::from_utf8_lossy(&out.stdout);
    assert!(status_out.contains("001_create_events") && status_out.contains("APPLIED"));

    // Idempotent re-run
    let out = run_cli(&[
        "migrate",
        "up",
        "--dir",
        mig_s,
        "--url",
        &url,
        "--api-key",
        admin_key,
    ]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("0 pending"));

    // Validate OK
    let out = run_cli(&[
        "migrate",
        "validate",
        "--dir",
        mig_s,
        "--url",
        &url,
        "--api-key",
        admin_key,
    ]);
    assert!(out.status.success());

    // 2. Insert a row into migrated custom table via `trajectdb query --url ...` and query in json/tsv/csv/table + `-f`
    let out = run_cli(&[
        "query",
        "--url",
        &url,
        "--api-key",
        admin_key,
        "INSERT INTO cli_events (event_id, tenant_id, score, priority) VALUES ('ev1', 'acme', 9.5, 7)",
    ]);
    assert!(
        out.status.success(),
        "cli query insert failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let q_json = run_cli(&[
        "query",
        "--url",
        &url,
        "--api-key",
        admin_key,
        "--format",
        "json",
        "SELECT event_id, tenant_id, priority FROM cli_events",
    ]);
    assert!(
        q_json.status.success(),
        "cli query json failed: {}",
        String::from_utf8_lossy(&q_json.stderr)
    );
    let parsed_q = json::parse(String::from_utf8_lossy(&q_json.stdout).trim()).expect("query json");
    assert_eq!(parsed_q.get("row_count").and_then(|v| v.as_u64()), Some(1));

    let q_csv = run_cli(&[
        "query",
        "--url",
        &url,
        "--api-key",
        admin_key,
        "--format",
        "csv",
        "SELECT event_id, tenant_id FROM cli_events",
    ]);
    assert!(q_csv.status.success());
    let csv_s = String::from_utf8_lossy(&q_csv.stdout);
    assert!(csv_s.contains("event_id,tenant_id") && csv_s.contains("ev1,acme"));

    let q_tsv = run_cli(&[
        "query",
        "--url",
        &url,
        "--api-key",
        admin_key,
        "--format",
        "tsv",
        "SELECT event_id, tenant_id FROM cli_events",
    ]);
    assert!(q_tsv.status.success());
    let tsv_s = String::from_utf8_lossy(&q_tsv.stdout);
    assert!(tsv_s.contains("event_id\ttenant_id") && tsv_s.contains("ev1\tacme"));

    // `-f <script.sql>`
    let script_path = root.join("script.sql");
    fs::write(&script_path, "SELECT COUNT(*) FROM spans;\nSELECT event_id FROM cli_events;\n")
        .unwrap();
    let q_file = run_cli(&[
        "query",
        "--url",
        &url,
        "--api-key",
        admin_key,
        "-f",
        script_path.to_str().unwrap(),
    ]);
    assert!(
        q_file.status.success(),
        "cli query -f failed: {}",
        String::from_utf8_lossy(&q_file.stderr)
    );
    assert!(String::from_utf8_lossy(&q_file.stdout).contains("ev1"));

    // 3. `trajectdb shell --url ...` piped stdin with \dt, \d, multi-line SQL, and \q
    let mut child = Command::new(trajectdb_bin())
        .args(["shell", "--url", &url, "--api-key", admin_key])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn shell");
    {
        let mut stdin = child.stdin.take().unwrap();
        writeln!(stdin, "\\dt").unwrap();
        writeln!(stdin, "\\d cli_events").unwrap();
        writeln!(stdin, "SELECT event_id").unwrap();
        writeln!(stdin, "FROM cli_events;").unwrap();
        writeln!(stdin, "\\q").unwrap();
    }
    let sh_out = child.wait_with_output().expect("shell output");
    assert!(
        sh_out.status.success(),
        "shell failed: {}",
        String::from_utf8_lossy(&sh_out.stderr)
    );
    let sh_stdout = String::from_utf8_lossy(&sh_out.stdout);
    assert!(sh_stdout.contains("cli_events"), "shell stdout: {sh_stdout}");
    assert!(sh_stdout.contains("ev1"), "shell stdout: {sh_stdout}");

    // 4. `trajectdb compact --url ...` (spans AND `--table cli_events`)
    let c_spans = run_cli(&["compact", "--url", &url, "--api-key", admin_key]);
    assert!(
        c_spans.status.success(),
        "compact spans failed: {}",
        String::from_utf8_lossy(&c_spans.stderr)
    );
    let c_custom = run_cli(&[
        "compact",
        "--url",
        &url,
        "--table",
        "cli_events",
        "--api-key",
        admin_key,
    ]);
    assert!(
        c_custom.status.success(),
        "compact custom table failed: {}",
        String::from_utf8_lossy(&c_custom.stderr)
    );

    // 5. `trajectdb check-table --url ... --table spans` & `--table cli_events`
    let chk_spans = run_cli(&[
        "check-table",
        "--url",
        &url,
        "--table",
        "spans",
        "--api-key",
        admin_key,
    ]);
    assert!(
        chk_spans.status.success(),
        "check-table spans failed: {}",
        String::from_utf8_lossy(&chk_spans.stderr)
    );
    let chk_custom = run_cli(&[
        "check-table",
        "--url",
        &url,
        "--table",
        "cli_events",
        "--api-key",
        admin_key,
    ]);
    assert!(
        chk_custom.status.success(),
        "check-table cli_events failed: {}",
        String::from_utf8_lossy(&chk_custom.stderr)
    );

    // 6. `trajectdb doctor --url ... --json`
    let doc = run_cli(&["doctor", "--url", &url, "--api-key", admin_key, "--json"]);
    assert!(
        doc.status.success(),
        "doctor failed: {}",
        String::from_utf8_lossy(&doc.stderr)
    );
    let doc_json = json::parse(String::from_utf8_lossy(&doc.stdout).trim()).expect("doctor json");
    assert_eq!(doc_json.get("healthy").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(
        doc_json
            .get("migrations")
            .and_then(|m| m.get("applied_count"))
            .and_then(|v| v.as_u64()),
        Some(2)
    );
    assert_eq!(
        doc_json
            .get("security")
            .and_then(|s| s.get("auth_required"))
            .and_then(|v| v.as_bool()),
        Some(true)
    );

    // 7. Drift detection against live HTTP server!
    let mig2 = mig_dir.join("002_alter_and_metrics.sql");
    let mut c2 = fs::read_to_string(&mig2).unwrap();
    c2.push_str("\n-- drifted after live apply\n");
    fs::write(&mig2, c2).unwrap();

    let val_fail = run_cli(&[
        "migrate",
        "validate",
        "--dir",
        mig_s,
        "--url",
        &url,
        "--api-key",
        admin_key,
    ]);
    assert!(
        !val_fail.status.success(),
        "live HTTP migrate validate MUST fail non-zero on edited migration file!"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_cli_backup_verify_restore_roundtrip_and_engine_maintenance_apis() {
    let root = temp_dir("backup_rt");
    let src_dir = root.join("src_data");
    let backup_dir = root.join("backup_snap");
    let restored_dir = root.join("restored_data");
    let mig_dir = root.join("migrations");
    write_sample_migrations(&mig_dir);

    // Populate source database with spans, databases, migrations, and custom table rows
    {
        let db = TrajectDb::open_path(&src_dir).expect("open src db");
        assert!(db.list_databases().contains(&"default".to_string()));
        assert!(db.list_databases().contains(&"system".to_string()));
        db.create_database("analytics", false, None)
            .expect("create analytics db");
        assert!(db.list_databases().contains(&"analytics".to_string()));

        assert!(!db.merges_paused());
        db.set_merges_paused(true);
        assert!(db.merges_paused());
        db.set_merges_paused(false);

        db.ingest_spans(vec![
            sample_span("bkp_span_1", "gpt-4o"),
            sample_span("bkp_span_2", "claude-4-sonnet"),
        ])
        .expect("ingest spans");
        let applied = db
            .apply_migrations_dir(&mig_dir, None)
            .expect("apply migrations");
        assert_eq!(applied.len(), 2);

        db.query("INSERT INTO cli_events (event_id, tenant_id, score, priority) VALUES ('bkp_ev_1', 't1', 42.0, 3)")
            .expect("insert custom row");
        db.flush().expect("flush");
        db.custom_tables().flush_all().expect("flush custom tables");

        // Verify list_span_parts & check_spans_integrity
        let parts = db.list_span_parts();
        assert!(!parts.is_empty(), "expected non-empty span parts after flush");
        let checks = db.check_spans_integrity().expect("check spans integrity");
        assert!(checks.iter().all(|c| c.passed), "all span checks should pass: {checks:?}");

        let report = db.doctor_report();
        assert_eq!(report.get("healthy").and_then(JsonValue::as_bool), Some(true));
    }

    // 1. `trajectdb backup --data-dir <src> --out <dst>`
    let out = run_cli(&[
        "backup",
        "--data-dir",
        src_dir.to_str().unwrap(),
        "--out",
        backup_dir.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "cli backup failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. `trajectdb verify-backup --backup <dir>`
    let out = run_cli(&["verify-backup", "--backup", backup_dir.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "cli verify-backup failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 3. `trajectdb restore --backup <src> --data-dir <dst>`
    let out = run_cli(&[
        "restore",
        "--backup",
        backup_dir.to_str().unwrap(),
        "--data-dir",
        restored_dir.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "cli restore failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 4. Boot restored directory and assert spans + custom tables + databases + migrations intact!
    let restored = TrajectDb::open_path(&restored_dir).expect("open restored db");
    assert!(
        restored.list_databases().contains(&"analytics".to_string()),
        "restored databases should include 'analytics'"
    );
    let restored_migs = restored
        .migrations()
        .list_applied()
        .expect("list restored migrations");
    assert_eq!(restored_migs.len(), 2, "restored migrations count must be 2");

    let span_res = restored.query("SELECT COUNT(*) FROM spans").expect("count spans");
    assert_eq!(
        span_res.rows[0][0].as_u64(),
        Some(2),
        "restored spans must equal 2"
    );
    let custom_res = restored
        .query("SELECT event_id, priority FROM cli_events")
        .expect("query restored custom table");
    assert_eq!(custom_res.rows.len(), 1);
    assert_eq!(custom_res.rows[0][0].as_str(), Some("bkp_ev_1"));

    // Release exclusive `.trajectdb.lock` before invoking offline CLI `doctor --data-dir`
    drop(restored);

    // 5. Offline `trajectdb doctor --data-dir <restored>` passes cleanly
    let doc_out = run_cli(&["doctor", "--data-dir", restored_dir.to_str().unwrap()]);
    assert!(
        doc_out.status.success(),
        "offline doctor failed: {}",
        String::from_utf8_lossy(&doc_out.stderr)
    );

    // 6. Verify coordinator DDL broadcast classifier covers all new maintenance/database statements
    assert!(is_cluster_broadcast_ddl("CREATE DATABASE IF NOT EXISTS analytics"));
    assert!(is_cluster_broadcast_ddl("DROP DATABASE IF EXISTS analytics"));
    assert!(is_cluster_broadcast_ddl("OPTIMIZE TABLE spans FINAL"));
    assert!(is_cluster_broadcast_ddl("VACUUM"));
    assert!(is_cluster_broadcast_ddl("SYSTEM RELOAD DICTIONARIES"));
    assert!(is_cluster_broadcast_ddl("SYSTEM COMPACT"));
    assert!(is_cluster_broadcast_ddl("SYSTEM STOP MERGES"));
    assert!(is_cluster_broadcast_ddl("SYSTEM START MERGES"));
    assert!(!is_cluster_broadcast_ddl("SELECT * FROM spans LIMIT 10"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_audit_r4_safe_backup_restore_exclusive_lock_spans_rename_and_non_ascii_checksum() {
    use std::io::Read;
    use std::net::TcpStream;

    let root = temp_dir("audit_r4");
    let src_dir = root.join("live_data");
    let bkp_dir = root.join("verified_backup");
    let mig_dir = root.join("migrations");
    write_sample_migrations(&mig_dir);

    // 1. Live TrajectDb acquires exclusive `.trajectdb.lock`
    let db = TrajectDb::open_path(&src_dir).expect("open live db");
    db.ingest_spans(vec![sample_span("lock_s1", "gpt-4o")])
        .expect("ingest span 1");
    db.flush().expect("flush 1");
    db.ingest_spans(vec![sample_span("lock_s2", "gpt-4o")])
        .expect("ingest span 2");
    db.flush().expect("flush 2");

    // Second open in same process MUST fail!
    assert!(
        TrajectDb::open_path(&src_dir).is_err(),
        "concurrent second TrajectDb::open on locked data_dir MUST fail"
    );

    // Offline CLI commands against the locked live data_dir MUST fail non-zero!
    let mig_s = mig_dir.to_str().unwrap();
    let src_s = src_dir.to_str().unwrap();
    let locked_plan = run_cli(&["migrate", "plan", "--dir", mig_s, "--data-dir", src_s]);
    assert!(
        !locked_plan.status.success(),
        "offline migrate plan MUST fail when live server holds .trajectdb.lock"
    );
    let locked_up = run_cli(&["migrate", "up", "--dir", mig_s, "--data-dir", src_s]);
    assert!(
        !locked_up.status.success(),
        "offline migrate up MUST fail when live server holds .trajectdb.lock"
    );
    let locked_bkp = run_cli(&[
        "backup",
        "--data-dir",
        src_s,
        "--out",
        bkp_dir.to_str().unwrap(),
    ]);
    assert!(
        !locked_bkp.status.success(),
        "offline backup --data-dir MUST fail when live server holds .trajectdb.lock"
    );

    // 2. P1: SYSTEM STOP MERGES pauses compact() without error; START MERGES resumes!
    db.set_merges_paused(true);
    let (segs_paused, ssts_paused) = db.compact().expect("compact while paused");
    assert_eq!((segs_paused, ssts_paused), (0, 0), "compact must skip merges while paused");
    db.set_merges_paused(false);

    // 3. P1: spans RENAME COLUMN + re-ADD COLUMN must NOT collide on attr_key!
    db.query("ALTER TABLE spans ADD COLUMN env String DEFAULT 'd_old'")
        .expect("add env");
    db.query("ALTER TABLE spans RENAME COLUMN env TO legacy_env")
        .expect("rename env -> legacy_env");
    db.query("ALTER TABLE spans ADD COLUMN env String DEFAULT 'd_new'")
        .expect("re-add env");
    let exts = db.builtin_table_extensions("spans");
    let legacy = exts.iter().find(|e| e.name == "legacy_env").expect("legacy_env ext");
    let current = exts.iter().find(|e| e.name == "env").expect("new env ext");
    assert_ne!(
        legacy.attr_key, current.attr_key,
        "RENAME+re-ADD on spans MUST allocate distinct attr_keys (got both '{}')",
        legacy.attr_key
    );

    // 4. P1: DROP DATABASE requires admin role & cleans tables in that database!
    let writer_role = RoleDef {
        role_name: "non_admin_writer".into(),
        is_superuser: false,
        can_write: true,
        can_admin: false,
        allowed_tables: std::collections::HashSet::from(["*".into()]),
        api_key: Some("writer-r4-key".into()),
        created_ns: now_unix_nanos(),
    };
    db.create_role(writer_role).expect("create writer role");
    db.create_database("ephemeral_db", false, None)
        .expect("create ephemeral_db");
    assert!(
        db.drop_database("ephemeral_db", false, Some("non_admin_writer"))
            .is_err(),
        "non-admin writer MUST NOT be allowed to DROP DATABASE"
    );
    db.drop_database("ephemeral_db", false, None)
        .expect("admin DROP DATABASE succeeds");
    assert!(!db.list_databases().contains(&"ephemeral_db".to_string()));

    // 5. P0 #3: create_backup safety refusals (ancestor dir & non-empty unrelated dir)
    // Refuses backup destination that is an ancestor/parent of src_dir!
    assert!(
        db.backup_to(&root).is_err(),
        "create_backup MUST refuse destination that is an ancestor of src_dir"
    );
    // Refuses non-empty unrelated directory without BACKUP_MANIFEST.json (and preserves user file!)
    let unrelated = root.join("user_docs");
    fs::create_dir_all(&unrelated).unwrap();
    let precious = unrelated.join("important_notes.txt");
    fs::write(&precious, b"DO NOT DELETE ME").unwrap();
    assert!(
        db.backup_to(&unrelated).is_err(),
        "create_backup MUST refuse non-empty directory without BACKUP_MANIFEST.json"
    );
    assert_eq!(
        fs::read(&precious).unwrap(),
        b"DO NOT DELETE ME",
        "unrelated user file MUST remain untouched after refused backup"
    );

    // Valid hot backup succeeds (holding custom_tables consistent snapshot lock!)
    db.backup_to(&bkp_dir).expect("hot backup to clean dir");

    // 6. P0 #4: restore_backup safety refusals (ancestor of backup, non-empty unrelated target, locked live target)
    // Refuses restoring into ancestor of backup_dir (never deletes backup!)
    assert!(
        TrajectDb::restore_from_backup(&bkp_dir, &root).is_err(),
        "restore_backup MUST refuse target_dir that is an ancestor of backup_dir"
    );
    assert!(
        bkp_dir.join("BACKUP_MANIFEST.json").is_file(),
        "backup dir MUST remain intact after refused ancestor restore"
    );

    // Refuses restoring into non-empty unrelated directory!
    assert!(
        TrajectDb::restore_from_backup(&bkp_dir, &unrelated).is_err(),
        "restore_backup MUST refuse non-empty unrelated directory"
    );
    assert_eq!(
        fs::read(&precious).unwrap(),
        b"DO NOT DELETE ME",
        "unrelated user file MUST remain untouched after refused restore"
    );

    // Refuses restoring over live locked data_dir!
    assert!(
        TrajectDb::restore_from_backup(&bkp_dir, &src_dir).is_err(),
        "restore_backup MUST refuse restoring over actively locked data_dir"
    );

    // 7. P1: Non-ASCII checksum rejected cleanly via HTTP 400 + UTF-8-safe CLI rendering!
    let admin_role = RoleDef {
        role_name: "r4_admin".into(),
        is_superuser: true,
        can_write: true,
        can_admin: true,
        allowed_tables: std::collections::HashSet::from(["*".into()]),
        api_key: Some("admin-r4-key".into()),
        created_ns: now_unix_nanos(),
    };
    db.create_role(admin_role).expect("create admin role");

    let bind = free_addr();
    let url = format!("http://{bind}");
    let mut http_cfg = HttpServerConfig::new(&bind);
    http_cfg.workers = 2;
    let _srv = spawn_server_with_config(db.clone(), http_cfg).expect("spawn server");
    wait_for_health(&url);

    let bad_body = r#"{"version":"999_utf8","name":"utf8","checksum":"日本語チェックサム1234567890"}"#;
    let mut sock = TcpStream::connect(&bind).expect("connect http");
    let req = format!(
        "POST /api/v1/admin/migrations/record HTTP/1.1\r\nHost: {bind}\r\nAuthorization: Bearer admin-r4-key\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_body}",
        bad_body.len()
    );
    sock.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    sock.read_to_string(&mut resp).unwrap();
    assert!(
        resp.starts_with("HTTP/1.1 400"),
        "non-ASCII checksum MUST return HTTP 400 without panic, got: {resp}"
    );

    // Stop live HTTP server cleanly and drop db, verifying lock is released & restore succeeds!
    _srv.stop();
    drop(db);

    // Inject a non-ASCII checksum directly into a standalone migration store and assert CLI never panics!
    let utf8_dir = root.join("utf8_mig_data");
    fs::create_dir_all(&utf8_dir).unwrap();
    fs::write(
        utf8_dir.join("schema_migrations.json"),
        r#"{"migrations":[{"applied_at_ns":1,"checksum":"日本語チェックサムテスト","execution_ms":1,"name":"create_events","statements_count":1,"status":"applied","version":"001_create_events"}],"version":1}"#,
    )
    .unwrap();
    let utf8_status = run_cli(&[
        "migrate",
        "status",
        "--dir",
        mig_s,
        "--data-dir",
        utf8_dir.to_str().unwrap(),
    ]);
    assert!(
        utf8_status.status.success(),
        "migrate status with non-ASCII checksum MUST NOT panic: {}",
        String::from_utf8_lossy(&utf8_status.stderr)
    );
    let utf8_val = run_cli(&[
        "migrate",
        "validate",
        "--dir",
        mig_s,
        "--data-dir",
        utf8_dir.to_str().unwrap(),
    ]);
    assert!(
        !utf8_val.status.success(),
        "migrate validate with mismatched non-ASCII checksum must fail cleanly (not panic)"
    );
    assert!(
        !String::from_utf8_lossy(&utf8_val.stderr).contains("panicked"),
        "stderr must not indicate a panic"
    );

    // Restore into existing unlocked TrajectDB data dir succeeds via atomic staging swap!
    TrajectDb::restore_from_backup(&bkp_dir, &src_dir)
        .expect("restore into unlocked existing TrajectDB data dir must succeed");

    let _ = fs::remove_dir_all(&root);
}
