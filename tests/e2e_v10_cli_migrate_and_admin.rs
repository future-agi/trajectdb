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
use trajectdb::storage::migrations::{MigrationRecord, blake3_hex};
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

    let out_plan = run_cli(&["migrate", "plan", "--dir", mig_s, "--data-dir", data_s]);
    assert!(
        !out_plan.status.success(),
        "migrate plan MUST exit non-zero on checksum drift!"
    );
    assert!(
        String::from_utf8_lossy(&out_plan.stdout).contains("DRIFTED"),
        "migrate plan text output must still report DRIFTED"
    );

    let out_plan_json = run_cli(&[
        "migrate",
        "plan",
        "--dir",
        mig_s,
        "--data-dir",
        data_s,
        "--json",
    ]);
    assert!(
        !out_plan_json.status.success(),
        "migrate plan --json MUST exit non-zero on checksum drift!"
    );
    let plan_j = json::parse(&String::from_utf8_lossy(&out_plan_json.stdout)).unwrap();
    assert!(
        !plan_j
            .get("drifted")
            .and_then(|v| v.as_array())
            .unwrap()
            .is_empty(),
        "migrate plan --json must still print drifted array: {plan_j:?}"
    );

    let out_status = run_cli(&["migrate", "status", "--dir", mig_s, "--data-dir", data_s]);
    assert!(
        out_status.status.success(),
        "migrate status MUST still exit 0 on drift"
    );
    assert!(String::from_utf8_lossy(&out_status.stdout).contains("DRIFTED"));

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

    let plan_fail = run_cli(&[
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
        !plan_fail.status.success(),
        "live HTTP migrate plan MUST exit non-zero on checksum drift!"
    );
    assert!(String::from_utf8_lossy(&plan_fail.stdout).contains("DRIFTED"));

    let plan_json_fail = run_cli(&[
        "migrate",
        "plan",
        "--dir",
        mig_s,
        "--url",
        &url,
        "--api-key",
        admin_key,
        "--json",
    ]);
    assert!(
        !plan_json_fail.status.success(),
        "live HTTP migrate plan --json MUST exit non-zero on checksum drift!"
    );
    let live_plan_j = json::parse(&String::from_utf8_lossy(&plan_json_fail.stdout)).unwrap();
    assert!(
        !live_plan_j
            .get("drifted")
            .and_then(|v| v.as_array())
            .unwrap()
            .is_empty(),
        "live HTTP migrate plan --json must still print drifted array: {live_plan_j:?}"
    );

    let live_status = run_cli(&[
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
        live_status.status.success(),
        "live HTTP migrate status MUST still exit 0 on drift"
    );
    assert!(String::from_utf8_lossy(&live_status.stdout).contains("DRIFTED"));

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
    // A restore without an erasure ledger re-applies no later erasure and warns that it does not.
    let restore_stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        restore_stderr.contains("are not re-applied")
            && restore_stderr.contains("restore_from_backup_with_erasure_ledger"),
        "cli restore must warn that later erasures are not re-applied: {restore_stderr}"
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

    // Comments are skipped as the SQL parser skips them, so both read the same statement.
    for (sql, expected) in [
        ("/* note */ CREATE TABLE t (id Int64) ENGINE = MergeTree ORDER BY id", true),
        ("-- note\nCREATE /* note */ TABLE t (id Int64) ENGINE = MergeTree ORDER BY id", true),
        ("/* a /* b */ CREATE TABLE t (id Int64) ENGINE = MergeTree ORDER BY id", true),
        ("/* CREATE TABLE */ INSERT INTO t VALUES (1)", false),
        ("-- CREATE TABLE\nINSERT INTO t VALUES (1)", false),
        ("/* a /* b */ INSERT INTO t VALUES (1)", false),
    ] {
        assert_eq!(is_cluster_broadcast_ddl(sql), expected, "{sql}");
        let stmt = trajectdb::query::parser::parse_query(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
        let creates = matches!(stmt, trajectdb::query::ast::Statement::CreateCustomTable { .. });
        assert_eq!(creates, expected, "{sql}");
    }

    // Quoted text is one word, whatever it contains, and a `;` in it does not end the statement.
    use trajectdb::query::lexer::SqlDialect;
    use trajectdb::query::parser::parse_query_with_dialect;
    for (dialect, sql) in [
        (SqlDialect::Standard, r#"UPDATE "foo--bar" SET x = 1"#),
        (SqlDialect::Standard, r#"UPDATE "foo/*bar" SET x = 1"#),
        (SqlDialect::Standard, r#"UPDATE "foo bar" SET x = 1"#),
        (SqlDialect::ClickHouse, "UPDATE `foo--bar` SET x = 1"),
        (SqlDialect::ClickHouse, "UPDATE `foo/*bar` SET x = 1"),
        (SqlDialect::Standard, "DELETE USER 'a--b'"),
        (SqlDialect::Standard, "DELETE USER 'a/*b'"),
        (SqlDialect::Standard, "ALTER TABLE t UPDATE s = 'a; b -- c' WHERE id = 1"),
        (SqlDialect::ClickHouse, r"ALTER TABLE t UPDATE s = 'it\'s; b' WHERE id = 1"),
        (SqlDialect::Standard, "DROP TABLE t;"),
        (SqlDialect::Standard, "DROP TABLE t; -- done"),
    ] {
        assert!(is_cluster_broadcast_ddl(sql), "{sql}");
        parse_query_with_dialect(sql, dialect).unwrap_or_else(|e| panic!("{sql}: {e}"));
    }

    // Several statements in one text, and a comment or quote that does not end, are not broadcast.
    // The parser refuses them too.
    for sql in [
        "CREATE TABLE t /* note",
        "DROP TABLE t; /* note",
        "DROP TABLE t /*/",
        "/* note",
        "ALTER TABLE t UPDATE s = 'a WHERE id = 1",
        r#"DROP TABLE "t"#,
        "CREATE TABLE t (id Int64) ENGINE = MergeTree ORDER BY id; INSERT INTO t VALUES (1)",
        "INSERT INTO t VALUES (1); CREATE TABLE t (id Int64) ENGINE = MergeTree ORDER BY id",
        "DROP TABLE t; /* note */ DROP TABLE u",
    ] {
        assert!(!is_cluster_broadcast_ddl(sql), "{sql}");
        assert!(trajectdb::query::parser::parse_query(sql).is_err(), "{sql}");
    }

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

    // Refuses restoring into the backup directory itself. Only `is_err` is asserted: the refusal
    // text differs between releases.
    assert!(
        TrajectDb::restore_from_backup(&bkp_dir, &bkp_dir).is_err(),
        "restore_backup MUST refuse target_dir equal to backup_dir"
    );
    assert!(
        bkp_dir.join("BACKUP_MANIFEST.json").is_file(),
        "backup dir MUST remain intact after refused equal-target restore"
    );
    TrajectDb::verify_backup(&bkp_dir)
        .expect("backup still verifies after refused equal-target restore");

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

struct ChildGuard(std::process::Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn_serve_proc(data_dir: &Path, bind: &str) -> ChildGuard {
    let child = Command::new(trajectdb_bin())
        .args(["serve", "--data", data_dir.to_str().unwrap(), "--bind", bind])
        .env_remove("TRAJECTDB_API_KEY")
        .env_remove("TRAJECTDB_API_KEYS_FILE")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn trajectdb serve");
    let guard = ChildGuard(child);
    wait_for_health(&format!("http://{bind}"));
    guard
}

fn spawn_coord_proc(bind: &str, shards_spec: &str) -> ChildGuard {
    let child = Command::new(trajectdb_bin())
        .args(["coordinator", "--bind", bind, "--shards", shards_spec])
        .env_remove("TRAJECTDB_API_KEY")
        .env_remove("TRAJECTDB_API_KEYS_FILE")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn trajectdb coordinator");
    let guard = ChildGuard(child);
    wait_for_health(&format!("http://{bind}"));
    guard
}

fn http_get_json(addr: &str, path: &str) -> JsonValue {
    let mut stream = std::net::TcpStream::connect(addr).expect("connect");
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).expect("write");
    use std::io::Read;
    let mut raw = String::new();
    stream.read_to_string(&mut raw).expect("read");
    let body = raw.split("\r\n\r\n").nth(1).unwrap_or("");
    json::parse(body).expect("parse json response")
}

#[test]
fn test_cli_migrate_coordinator_per_shard_and_replica_drift() {
    let root = temp_dir("mig_coord_drift");
    let mig_dir = root.join("migrations");
    fs::create_dir_all(&mig_dir).unwrap();
    fs::write(
        mig_dir.join("001_events.sql"),
        "CREATE TABLE IF NOT EXISTS app_events (id Int64) ENGINE = MergeTree() ORDER BY id;\n",
    )
    .unwrap();
    let mig_s = mig_dir.to_str().unwrap();

    // 1. Shard 0 has 001 applied directly, shard 1 does not.
    let s0_addr = free_addr();
    let s1_addr = free_addr();
    let c1_addr = free_addr();
    let _s0 = spawn_serve_proc(&root.join("s0"), &s0_addr);
    let _s1 = spawn_serve_proc(&root.join("s1"), &s1_addr);
    let s0_url = format!("http://{s0_addr}");
    let s1_url = format!("http://{s1_addr}");
    let c1_url = format!("http://{c1_addr}");

    let up_s0 = run_cli(&["migrate", "up", "--dir", mig_s, "--url", &s0_url]);
    assert!(up_s0.status.success(), "up on s0 failed: {}", String::from_utf8_lossy(&up_s0.stderr));

    let _c1 = spawn_coord_proc(&c1_addr, &format!("0={s0_url},1={s1_url}"));

    let st = run_cli(&["migrate", "status", "--dir", mig_s, "--url", &c1_url]);
    assert!(st.status.success(), "status should exit 0: {}", String::from_utf8_lossy(&st.stderr));
    let st_out = String::from_utf8_lossy(&st.stdout);
    assert!(
        st_out.contains("PARTIAL") && st_out.contains("shard 1"),
        "status must flag shard 1 as missing 001, got:\n{st_out}"
    );

    let val = run_cli(&["migrate", "validate", "--dir", mig_s, "--url", &c1_url]);
    assert!(!val.status.success(), "validate must fail when shard 1 lacks 001");
    let pln = run_cli(&["migrate", "plan", "--dir", mig_s, "--url", &c1_url]);
    assert!(!pln.status.success(), "plan must fail when shard 1 lacks 001");

    // 2. migrate up via coordinator repairs shard 1 and creates app_events there.
    let up_c1 = run_cli(&["migrate", "up", "--dir", mig_s, "--url", &c1_url]);
    assert!(
        up_c1.status.success(),
        "migrate up via coordinator must repair shard 1: stdout={} stderr={}",
        String::from_utf8_lossy(&up_c1.stdout),
        String::from_utf8_lossy(&up_c1.stderr)
    );
    let s1_migs = http_get_json(&s1_addr, "/api/v1/admin/migrations");
    assert_eq!(s1_migs.get("count").and_then(|v| v.as_i64()), Some(1), "shard 1 must have count 1: {s1_migs:?}");
    let q_s1 = run_cli(&["query", "--url", &s1_url, "SELECT count() FROM app_events"]);
    assert!(q_s1.status.success(), "app_events must exist on shard 1: {}", String::from_utf8_lossy(&q_s1.stderr));

    // 3. Reverse case: 001 applied on shard 1 only; up via coordinator brings both to count 1.
    let r0_addr = free_addr();
    let r1_addr = free_addr();
    let c2_addr = free_addr();
    let _r0 = spawn_serve_proc(&root.join("r0"), &r0_addr);
    let _r1 = spawn_serve_proc(&root.join("r1"), &r1_addr);
    let r0_url = format!("http://{r0_addr}");
    let r1_url = format!("http://{r1_addr}");
    let c2_url = format!("http://{c2_addr}");
    assert!(run_cli(&["migrate", "up", "--dir", mig_s, "--url", &r1_url]).status.success());
    let _c2 = spawn_coord_proc(&c2_addr, &format!("0={r0_url},1={r1_url}"));
    let up_c2 = run_cli(&["migrate", "up", "--dir", mig_s, "--url", &c2_url]);
    assert!(up_c2.status.success(), "reverse up failed: {}", String::from_utf8_lossy(&up_c2.stderr));
    assert_eq!(http_get_json(&r0_addr, "/api/v1/admin/migrations").get("count").and_then(|v| v.as_i64()), Some(1));
    assert_eq!(http_get_json(&r1_addr, "/api/v1/admin/migrations").get("count").and_then(|v| v.as_i64()), Some(1));

    // 4. Replica case: shard 0 has two endpoints (a|b) and only a holds 001.
    let a_addr = free_addr();
    let b_addr = free_addr();
    let c3_addr = free_addr();
    let _ra = spawn_serve_proc(&root.join("ra"), &a_addr);
    let _rb = spawn_serve_proc(&root.join("rb"), &b_addr);
    let a_url = format!("http://{a_addr}");
    let b_url = format!("http://{b_addr}");
    let c3_url = format!("http://{c3_addr}");
    assert!(run_cli(&["migrate", "up", "--dir", mig_s, "--url", &a_url]).status.success());
    let _c3 = spawn_coord_proc(&c3_addr, &format!("0={a_url}|{b_url}"));
    let c3_migs = http_get_json(&c3_addr, "/api/v1/admin/migrations");
    assert_eq!(
        c3_migs.get("drift_detected").and_then(|v| v.as_bool()),
        Some(true),
        "coordinator GET must report replica drift: {c3_migs:?}"
    );
    assert!(!run_cli(&["migrate", "validate", "--dir", mig_s, "--url", &c3_url]).status.success());
    assert!(run_cli(&["migrate", "up", "--dir", mig_s, "--url", &c3_url]).status.success());
    assert_eq!(http_get_json(&b_addr, "/api/v1/admin/migrations").get("count").and_then(|v| v.as_i64()), Some(1));

    // 5. Positive control: fresh uniform two-shard cluster.
    let p0_addr = free_addr();
    let p1_addr = free_addr();
    let c4_addr = free_addr();
    let _p0 = spawn_serve_proc(&root.join("p0"), &p0_addr);
    let _p1 = spawn_serve_proc(&root.join("p1"), &p1_addr);
    let c4_url = format!("http://{c4_addr}");
    let _c4 = spawn_coord_proc(&c4_addr, &format!("0=http://{p0_addr},1=http://{p1_addr}"));
    let up1 = run_cli(&["migrate", "up", "--dir", mig_s, "--url", &c4_url]);
    assert!(up1.status.success(), "fresh cluster up failed: {}", String::from_utf8_lossy(&up1.stderr));
    assert_eq!(http_get_json(&p0_addr, "/api/v1/admin/migrations").get("count").and_then(|v| v.as_i64()), Some(1));
    assert_eq!(http_get_json(&p1_addr, "/api/v1/admin/migrations").get("count").and_then(|v| v.as_i64()), Some(1));
    let up2 = run_cli(&["migrate", "up", "--dir", mig_s, "--url", &c4_url]);
    assert!(up2.status.success());
    assert!(String::from_utf8_lossy(&up2.stdout).contains("Up to date"));
    let val_ok = run_cli(&["migrate", "validate", "--dir", mig_s, "--url", &c4_url]);
    assert!(val_ok.status.success());
    assert!(String::from_utf8_lossy(&val_ok.stdout).contains("VALID:"));

    drop(_c4);
    drop(_p1);
    drop(_p0);
    drop(_c3);
    drop(_rb);
    drop(_ra);
    drop(_c2);
    drop(_r1);
    drop(_r0);
    drop(_c1);
    drop(_s1);
    drop(_s0);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_cli_migrate_validate_missing_and_renamed_files_offline() {
    let root = temp_dir("mig_missing_offline");
    let data_dir = root.join("data");
    let mig_dir = root.join("migrations");
    let empty_dir = root.join("empty_migrations");
    fs::create_dir_all(&empty_dir).unwrap();
    write_sample_migrations(&mig_dir);

    let data_s = data_dir.to_str().unwrap();
    let mig_s = mig_dir.to_str().unwrap();
    let empty_s = empty_dir.to_str().unwrap();

    let up = run_cli(&["migrate", "up", "--dir", mig_s, "--data-dir", data_s]);
    assert!(up.status.success(), "initial up failed: {}", String::from_utf8_lossy(&up.stderr));

    // Positive controls: intact -> VALID: 2 ...; extra pending -> exits 0 with 1 pending.
    let val_ok = run_cli(&["migrate", "validate", "--dir", mig_s, "--data-dir", data_s]);
    assert!(val_ok.status.success());
    assert!(String::from_utf8_lossy(&val_ok.stdout).contains("VALID: 2"));

    fs::write(mig_dir.join("003_extra.sql"), "SELECT 1;\n").unwrap();
    let val_pend = run_cli(&["migrate", "validate", "--dir", mig_s, "--data-dir", data_s]);
    assert!(val_pend.status.success());
    assert!(String::from_utf8_lossy(&val_pend.stdout).contains("1 pending"));
    fs::remove_file(mig_dir.join("003_extra.sql")).unwrap();

    // Check 1: Delete 001_create_events.sql -> validate fails naming 001_create_events; status --json lists it in missing.
    fs::remove_file(mig_dir.join("001_create_events.sql")).unwrap();
    let val_del = run_cli(&["migrate", "validate", "--dir", mig_s, "--data-dir", data_s]);
    assert!(!val_del.status.success(), "validate must fail when 001 is deleted");
    let del_err = String::from_utf8_lossy(&val_del.stderr);
    assert!(del_err.contains("001_create_events"), "stderr must name 001_create_events: {del_err}");

    let up_del = run_cli(&["migrate", "up", "--dir", mig_s, "--data-dir", data_s]);
    assert!(!up_del.status.success(), "up must refuse when applied file is missing");

    let st_del = run_cli(&["migrate", "status", "--dir", mig_s, "--data-dir", data_s, "--json"]);
    assert!(st_del.status.success(), "status must exit 0");
    let st_json = json::parse(&String::from_utf8_lossy(&st_del.stdout)).unwrap();
    let missing_arr = st_json.get("missing").and_then(|v| v.as_array()).unwrap();
    assert!(
        missing_arr.iter().any(|r| r.get("version").and_then(|v| v.as_str()) == Some("001_create_events")),
        "status --json must report 001_create_events as missing: {st_json:?}"
    );

    // Check 2: Empty dir -> validate fails naming both versions.
    let val_empty = run_cli(&["migrate", "validate", "--dir", empty_s, "--data-dir", data_s]);
    assert!(!val_empty.status.success(), "validate against empty dir must fail");
    let empty_err = String::from_utf8_lossy(&val_empty.stderr);
    assert!(
        empty_err.contains("001_create_events") && empty_err.contains("002_alter_and_metrics"),
        "stderr must name both missing versions: {empty_err}"
    );

    // Check 3: Intact dir, rename 002 -> 003 -> validate fails naming 002_alter_and_metrics; up refuses.
    write_sample_migrations(&mig_dir);
    fs::rename(
        mig_dir.join("002_alter_and_metrics.sql"),
        mig_dir.join("003_alter_and_metrics.sql"),
    )
    .unwrap();
    let val_ren = run_cli(&["migrate", "validate", "--dir", mig_s, "--data-dir", data_s]);
    assert!(!val_ren.status.success(), "validate must fail when 002 is renamed");
    assert!(
        String::from_utf8_lossy(&val_ren.stderr).contains("002_alter_and_metrics"),
        "stderr must name 002_alter_and_metrics"
    );
    let up_ren = run_cli(&["migrate", "up", "--dir", mig_s, "--data-dir", data_s]);
    assert!(!up_ren.status.success(), "up must refuse when 002 is renamed");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_cli_migrate_validate_missing_and_renamed_files_live_http() {
    let root = temp_dir("mig_missing_http");
    let mig_dir = root.join("migrations");
    let empty_dir = root.join("empty_migrations");
    fs::create_dir_all(&empty_dir).unwrap();
    write_sample_migrations(&mig_dir);

    let addr = free_addr();
    let url = format!("http://{addr}");
    let _srv = spawn_serve_proc(&root.join("data"), &addr);

    let mig_s = mig_dir.to_str().unwrap();
    let empty_s = empty_dir.to_str().unwrap();

    let up = run_cli(&["migrate", "up", "--dir", mig_s, "--url", &url]);
    assert!(up.status.success(), "initial live up failed: {}", String::from_utf8_lossy(&up.stderr));

    // Delete 001 -> validate fails naming 001_create_events; up refuses; status --json lists missing.
    fs::remove_file(mig_dir.join("001_create_events.sql")).unwrap();
    let val_del = run_cli(&["migrate", "validate", "--dir", mig_s, "--url", &url]);
    assert!(!val_del.status.success());
    assert!(String::from_utf8_lossy(&val_del.stderr).contains("001_create_events"));
    assert!(!run_cli(&["migrate", "up", "--dir", mig_s, "--url", &url]).status.success());

    let st_del = run_cli(&["migrate", "status", "--dir", mig_s, "--url", &url, "--json"]);
    assert!(st_del.status.success());
    let st_json = json::parse(&String::from_utf8_lossy(&st_del.stdout)).unwrap();
    let missing_arr = st_json.get("missing").and_then(|v| v.as_array()).unwrap();
    assert!(
        missing_arr.iter().any(|r| r.get("version").and_then(|v| v.as_str()) == Some("001_create_events")),
        "live status --json must report 001_create_events as missing: {st_json:?}"
    );

    // Empty dir -> validate fails naming both.
    let val_empty = run_cli(&["migrate", "validate", "--dir", empty_s, "--url", &url]);
    assert!(!val_empty.status.success());
    let empty_err = String::from_utf8_lossy(&val_empty.stderr);
    assert!(empty_err.contains("001_create_events") && empty_err.contains("002_alter_and_metrics"));

    // Rename 002 -> 003 -> validate fails naming 002_alter_and_metrics; up refuses.
    write_sample_migrations(&mig_dir);
    fs::rename(
        mig_dir.join("002_alter_and_metrics.sql"),
        mig_dir.join("003_alter_and_metrics.sql"),
    )
    .unwrap();
    let val_ren = run_cli(&["migrate", "validate", "--dir", mig_s, "--url", &url]);
    assert!(!val_ren.status.success());
    assert!(String::from_utf8_lossy(&val_ren.stderr).contains("002_alter_and_metrics"));
    assert!(!run_cli(&["migrate", "up", "--dir", mig_s, "--url", &url]).status.success());

    drop(_srv);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_cli_migrate_skips_down_sql_preserves_populated_table_offline_and_online() {
    let root = temp_dir("mig_skip_down");
    let mig_dir = root.join("migrations");
    fs::create_dir_all(&mig_dir).unwrap();
    fs::write(
        mig_dir.join("000001_events.up.sql"),
        "CREATE TABLE IF NOT EXISTS events (id Int64, label String) ENGINE = MergeTree() ORDER BY id;\n",
    )
    .unwrap();
    fs::write(
        mig_dir.join("000001_events.down.sql"),
        "DROP TABLE IF EXISTS events;\n",
    )
    .unwrap();
    fs::write(
        mig_dir.join("000002_events_extra.DOWN.SQL"),
        "DROP TABLE IF EXISTS events;\n",
    )
    .unwrap();
    let mig_s = mig_dir.to_str().unwrap();

    let seed_sql = "INSERT INTO events (id, label) VALUES (1, 'a'), (2, 'b'), (3, 'c'), (4, 'd'), (5, 'e')";

    // 1. Offline mode (--data-dir): populated table survives migrate up, zero .down entries.
    let offline_dir = root.join("offline_data");
    {
        let db = TrajectDb::open(DbConfig::new(&offline_dir)).expect("open offline db");
        db.query("CREATE TABLE IF NOT EXISTS events (id Int64, label String) ENGINE = MergeTree() ORDER BY id")
            .expect("create events");
        db.query(seed_sql).expect("seed 5 events");
        db.flush().expect("flush");
        db.custom_tables().flush_all().expect("flush custom tables");
    }
    let offline_s = offline_dir.to_str().unwrap();

    let plan_off = run_cli(&["migrate", "plan", "--dir", mig_s, "--data-dir", offline_s, "--json"]);
    assert!(
        plan_off.status.success(),
        "offline migrate plan failed: {}",
        String::from_utf8_lossy(&plan_off.stderr)
    );
    let plan_off_raw = String::from_utf8_lossy(&plan_off.stdout);
    assert!(!plan_off_raw.to_ascii_lowercase().contains(".down"), "plan must skip .down.sql: {plan_off_raw}");
    let plan_off_json = json::parse(plan_off_raw.trim()).expect("plan json");
    let pending_off = plan_off_json.get("pending").and_then(|v| v.as_array()).unwrap();
    assert_eq!(pending_off.len(), 1, "expected only 000001_events.up pending: {plan_off_json:?}");
    assert_eq!(
        pending_off[0].get("version").and_then(|v| v.as_str()),
        Some("000001_events.up")
    );

    let up_off = run_cli(&["migrate", "up", "--dir", mig_s, "--data-dir", offline_s]);
    assert!(
        up_off.status.success(),
        "offline migrate up failed: {}",
        String::from_utf8_lossy(&up_off.stderr)
    );

    let st_off = run_cli(&["migrate", "status", "--dir", mig_s, "--data-dir", offline_s, "--json"]);
    assert!(
        st_off.status.success(),
        "offline migrate status failed: {}",
        String::from_utf8_lossy(&st_off.stderr)
    );
    let st_off_raw = String::from_utf8_lossy(&st_off.stdout);
    assert!(!st_off_raw.to_ascii_lowercase().contains(".down"), "status must have zero .down entries: {st_off_raw}");
    let st_off_json = json::parse(st_off_raw.trim()).expect("status json");
    assert_eq!(st_off_json.get("applied_count").and_then(|v| v.as_u64()), Some(1));
    assert_eq!(st_off_json.get("pending_count").and_then(|v| v.as_u64()), Some(0));
    assert_eq!(st_off_json.get("drifted_count").and_then(|v| v.as_u64()), Some(0));
    assert_eq!(st_off_json.get("missing_count").and_then(|v| v.as_u64()), Some(0));
    let applied_off = st_off_json.get("applied").and_then(|v| v.as_array()).unwrap();
    assert_eq!(
        applied_off[0].get("version").and_then(|v| v.as_str()),
        Some("000001_events.up")
    );

    let val_off = run_cli(&["migrate", "validate", "--dir", mig_s, "--data-dir", offline_s]);
    assert!(
        val_off.status.success(),
        "offline migrate validate failed: {}",
        String::from_utf8_lossy(&val_off.stderr)
    );

    {
        let db = TrajectDb::open(DbConfig::new(&offline_dir)).expect("reopen offline db");
        let res = db
            .query("SELECT id, label FROM events ORDER BY id")
            .expect("query events after offline migrate up");
        assert_eq!(res.rows.len(), 5, "all 5 rows must remain intact: {:?}", res.rows);
        let ids: Vec<Option<i64>> = res.rows.iter().map(|r| r[0].as_i64()).collect();
        assert_eq!(ids, vec![Some(1), Some(2), Some(3), Some(4), Some(5)]);
    }

    // 2. Online mode (--url): populated table survives migrate up, zero .down entries.
    let online_dir = root.join("online_data");
    {
        let db = TrajectDb::open(DbConfig::new(&online_dir)).expect("open online db");
        db.query("CREATE TABLE IF NOT EXISTS events (id Int64, label String) ENGINE = MergeTree() ORDER BY id")
            .expect("create events");
        db.query(seed_sql).expect("seed 5 events");
        db.flush().expect("flush");
        db.custom_tables().flush_all().expect("flush custom tables");
    }
    let addr = free_addr();
    let url = format!("http://{addr}");
    let _srv = spawn_serve_proc(&online_dir, &addr);

    let up_on = run_cli(&["migrate", "up", "--dir", mig_s, "--url", &url]);
    assert!(
        up_on.status.success(),
        "online migrate up failed: {}",
        String::from_utf8_lossy(&up_on.stderr)
    );

    let st_on = run_cli(&["migrate", "status", "--dir", mig_s, "--url", &url, "--json"]);
    assert!(
        st_on.status.success(),
        "online migrate status failed: {}",
        String::from_utf8_lossy(&st_on.stderr)
    );
    let st_on_raw = String::from_utf8_lossy(&st_on.stdout);
    assert!(!st_on_raw.to_ascii_lowercase().contains(".down"), "online status must have zero .down entries: {st_on_raw}");
    let st_on_json = json::parse(st_on_raw.trim()).expect("online status json");
    assert_eq!(st_on_json.get("applied_count").and_then(|v| v.as_u64()), Some(1));
    assert_eq!(st_on_json.get("pending_count").and_then(|v| v.as_u64()), Some(0));
    assert_eq!(st_on_json.get("drifted_count").and_then(|v| v.as_u64()), Some(0));
    assert_eq!(st_on_json.get("missing_count").and_then(|v| v.as_u64()), Some(0));
    let applied_on = st_on_json.get("applied").and_then(|v| v.as_array()).unwrap();
    assert_eq!(
        applied_on[0].get("version").and_then(|v| v.as_str()),
        Some("000001_events.up")
    );

    let q_on = run_cli(&[
        "query",
        "--url",
        &url,
        "--format",
        "json",
        "SELECT id, label FROM events ORDER BY id",
    ]);
    assert!(
        q_on.status.success(),
        "online query failed: {}",
        String::from_utf8_lossy(&q_on.stderr)
    );
    let q_on_json = json::parse(String::from_utf8_lossy(&q_on.stdout).trim()).expect("query json");
    assert_eq!(
        q_on_json.get("row_count").and_then(|v| v.as_u64()),
        Some(5),
        "all 5 rows must remain intact online: {q_on_json:?}"
    );

    drop(_srv);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_cli_migrate_golang_migrate_dir_applies_cleanly() {
    let root = temp_dir("mig_golang_migrate");
    let data_dir = root.join("data");
    let mig_dir = root.join("migrations");
    fs::create_dir_all(&mig_dir).unwrap();

    // Phase 1: canonical golang-migrate layout with up/down pairs.
    fs::write(
        mig_dir.join("000001_init.up.sql"),
        "CREATE TABLE IF NOT EXISTS gm_t (id Int64) ENGINE = MergeTree() ORDER BY id;\n",
    )
    .unwrap();
    fs::write(
        mig_dir.join("000001_init.down.sql"),
        "DROP TABLE IF EXISTS gm_t;\n",
    )
    .unwrap();
    fs::write(
        mig_dir.join("000002_note.up.sql"),
        "ALTER TABLE gm_t ADD COLUMN IF NOT EXISTS note String DEFAULT '';\n",
    )
    .unwrap();
    fs::write(
        mig_dir.join("000002_note.down.sql"),
        "ALTER TABLE gm_t DROP COLUMN IF EXISTS note;\n",
    )
    .unwrap();
    fs::write(
        mig_dir.join("000003_u.up.sql"),
        "CREATE TABLE IF NOT EXISTS gm_u (id Int64, label String) ENGINE = MergeTree() ORDER BY id;\n",
    )
    .unwrap();
    fs::write(
        mig_dir.join("000003_u.down.sql"),
        "DROP TABLE IF EXISTS gm_u;\n",
    )
    .unwrap();

    let data_s = data_dir.to_str().unwrap();
    let mig_s = mig_dir.to_str().unwrap();

    let up1 = run_cli(&["migrate", "up", "--dir", mig_s, "--data-dir", data_s]);
    assert!(
        up1.status.success(),
        "initial migrate up failed: {}",
        String::from_utf8_lossy(&up1.stderr)
    );
    assert!(
        String::from_utf8_lossy(&up1.stdout).contains("Applied 3 migration(s)"),
        "expected 3 forward migrations applied: {}",
        String::from_utf8_lossy(&up1.stdout)
    );

    let st1 = run_cli(&["migrate", "status", "--dir", mig_s, "--data-dir", data_s, "--json"]);
    assert!(
        st1.status.success(),
        "initial migrate status failed: {}",
        String::from_utf8_lossy(&st1.stderr)
    );
    let st1_raw = String::from_utf8_lossy(&st1.stdout);
    assert!(!st1_raw.to_ascii_lowercase().contains(".down"), "status must exclude .down.sql: {st1_raw}");
    let st1_json = json::parse(st1_raw.trim()).expect("status json");
    assert_eq!(st1_json.get("applied_count").and_then(|v| v.as_u64()), Some(3));
    assert_eq!(st1_json.get("pending_count").and_then(|v| v.as_u64()), Some(0));
    assert_eq!(st1_json.get("drifted_count").and_then(|v| v.as_u64()), Some(0));
    assert_eq!(st1_json.get("missing_count").and_then(|v| v.as_u64()), Some(0));
    let versions1: Vec<&str> = st1_json
        .get("applied")
        .and_then(|v| v.as_array())
        .unwrap()
        .iter()
        .map(|r| r.get("version").and_then(|v| v.as_str()).unwrap())
        .collect();
    assert_eq!(
        versions1,
        vec!["000001_init.up", "000002_note.up", "000003_u.up"]
    );

    let val1 = run_cli(&["migrate", "validate", "--dir", mig_s, "--data-dir", data_s]);
    assert!(
        val1.status.success(),
        "initial migrate validate failed: {}",
        String::from_utf8_lossy(&val1.stderr)
    );

    let rerun1 = run_cli(&["migrate", "up", "--dir", mig_s, "--data-dir", data_s]);
    assert!(rerun1.status.success());
    assert!(
        String::from_utf8_lossy(&rerun1.stdout).contains("0 pending"),
        "expected idempotent no-op: {}",
        String::from_utf8_lossy(&rerun1.stdout)
    );

    {
        let db = TrajectDb::open(DbConfig::new(&data_dir)).expect("reopen db after phase 1");
        db.query("INSERT INTO gm_t (id, note) VALUES (1, 'hello')")
            .expect("gm_t with note column must exist");
        db.query("INSERT INTO gm_u (id, label) VALUES (10, 'u1')")
            .expect("gm_u must exist");
        db.flush().expect("flush");
        db.custom_tables().flush_all().expect("flush custom tables");
    }

    // Phase 2: add a later 000004 up/down pair and apply incrementally on top.
    fs::write(
        mig_dir.join("000004_score.up.sql"),
        "CREATE TABLE IF NOT EXISTS gm_score (id Int64, val Float64) ENGINE = MergeTree() ORDER BY id;\n",
    )
    .unwrap();
    fs::write(
        mig_dir.join("000004_score.down.sql"),
        "DROP TABLE IF EXISTS gm_score;\n",
    )
    .unwrap();

    let plan2 = run_cli(&["migrate", "plan", "--dir", mig_s, "--data-dir", data_s, "--json"]);
    assert!(
        plan2.status.success(),
        "incremental migrate plan failed: {}",
        String::from_utf8_lossy(&plan2.stderr)
    );
    let plan2_raw = String::from_utf8_lossy(&plan2.stdout);
    assert!(!plan2_raw.to_ascii_lowercase().contains(".down"), "plan must exclude .down.sql: {plan2_raw}");
    let plan2_json = json::parse(plan2_raw.trim()).expect("plan json");
    let pending2 = plan2_json.get("pending").and_then(|v| v.as_array()).unwrap();
    assert_eq!(pending2.len(), 1);
    assert_eq!(
        pending2[0].get("version").and_then(|v| v.as_str()),
        Some("000004_score.up")
    );
    assert_eq!(plan2_json.get("missing").and_then(|v| v.as_array()).unwrap().len(), 0);
    assert_eq!(plan2_json.get("drifted").and_then(|v| v.as_array()).unwrap().len(), 0);

    let up2 = run_cli(&["migrate", "up", "--dir", mig_s, "--data-dir", data_s]);
    assert!(
        up2.status.success(),
        "incremental migrate up failed: {}",
        String::from_utf8_lossy(&up2.stderr)
    );
    assert!(
        String::from_utf8_lossy(&up2.stdout).contains("Applied 1 migration(s)"),
        "expected 1 incremental forward migration applied: {}",
        String::from_utf8_lossy(&up2.stdout)
    );

    let st2 = run_cli(&["migrate", "status", "--dir", mig_s, "--data-dir", data_s, "--json"]);
    assert!(
        st2.status.success(),
        "incremental migrate status failed: {}",
        String::from_utf8_lossy(&st2.stderr)
    );
    let st2_raw = String::from_utf8_lossy(&st2.stdout);
    assert!(!st2_raw.to_ascii_lowercase().contains(".down"), "status must exclude .down.sql: {st2_raw}");
    let st2_json = json::parse(st2_raw.trim()).expect("status json");
    assert_eq!(st2_json.get("applied_count").and_then(|v| v.as_u64()), Some(4));
    assert_eq!(st2_json.get("pending_count").and_then(|v| v.as_u64()), Some(0));
    assert_eq!(st2_json.get("drifted_count").and_then(|v| v.as_u64()), Some(0));
    assert_eq!(st2_json.get("missing_count").and_then(|v| v.as_u64()), Some(0));
    let versions2: Vec<&str> = st2_json
        .get("applied")
        .and_then(|v| v.as_array())
        .unwrap()
        .iter()
        .map(|r| r.get("version").and_then(|v| v.as_str()).unwrap())
        .collect();
    assert_eq!(
        versions2,
        vec![
            "000001_init.up",
            "000002_note.up",
            "000003_u.up",
            "000004_score.up",
        ]
    );

    let val2 = run_cli(&["migrate", "validate", "--dir", mig_s, "--data-dir", data_s]);
    assert!(
        val2.status.success(),
        "incremental migrate validate failed: {}",
        String::from_utf8_lossy(&val2.stderr)
    );

    let rerun2 = run_cli(&["migrate", "up", "--dir", mig_s, "--data-dir", data_s]);
    assert!(rerun2.status.success());
    assert!(
        String::from_utf8_lossy(&rerun2.stdout).contains("0 pending"),
        "expected idempotent no-op after phase 2: {}",
        String::from_utf8_lossy(&rerun2.stdout)
    );

    let db = TrajectDb::open(DbConfig::new(&data_dir)).expect("reopen db after phase 2");
    let t_rows = db.query("SELECT id, note FROM gm_t ORDER BY id").expect("query gm_t").rows;
    assert_eq!(t_rows.len(), 1);
    assert_eq!(t_rows[0][0].as_i64(), Some(1));
    assert_eq!(t_rows[0][1].as_str(), Some("hello"));
    let u_rows = db.query("SELECT id, label FROM gm_u ORDER BY id").expect("query gm_u").rows;
    assert_eq!(u_rows.len(), 1);
    assert_eq!(u_rows[0][0].as_i64(), Some(10));
    db.query("INSERT INTO gm_score (id, val) VALUES (1, 9.5)")
        .expect("gm_score must exist after incremental migrate up");
    let score_rows = db.query("SELECT id, val FROM gm_score").expect("query gm_score").rows;
    assert_eq!(score_rows.len(), 1);
    assert_eq!(score_rows[0][0].as_i64(), Some(1));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_cli_migrate_preserves_existing_up_stem_history_offline_and_online() {
    let root = temp_dir("mig_existing_up_stem");
    let mig_dir = root.join("migrations");
    fs::create_dir_all(&mig_dir).unwrap();

    let up1_sql = "CREATE TABLE IF NOT EXISTS events (id Int64, label String) ENGINE = MergeTree() ORDER BY id;\n";
    fs::write(mig_dir.join("000001_events.up.sql"), up1_sql).unwrap();
    let mig_s = mig_dir.to_str().unwrap();

    let seed_db = |dir: &Path| {
        let db = TrajectDb::open(DbConfig::new(dir)).expect("open seeded db");
        db.query(up1_sql.trim().trim_end_matches(';'))
            .expect("create events");
        db.query("INSERT INTO events (id, label) VALUES (1, 'a'), (2, 'b')")
            .expect("seed events");
        db.migrations()
            .record_applied(MigrationRecord {
                version: "000001_events.up".into(),
                name: "events.up".into(),
                checksum: blake3_hex(up1_sql.as_bytes()),
                applied_at_ns: 1,
                execution_ms: 1,
                statements_count: 1,
                status: "applied".into(),
            })
            .expect("record pre-existing full-stem .up history");
        db.flush().expect("flush");
        db.custom_tables().flush_all().expect("flush custom tables");
    };

    let offline_dir = root.join("offline_data");
    let online_dir = root.join("online_data");
    seed_db(&offline_dir);
    seed_db(&online_dir);
    let offline_s = offline_dir.to_str().unwrap();

    let addr = free_addr();
    let url = format!("http://{addr}");
    let _srv = spawn_serve_proc(&online_dir, &addr);

    // 1. Existing full-stem `*.up` history against up-only directory succeeds cleanly
    //    (plan, validate, and no-op up) both offline and online.
    for target in [vec!["--data-dir", offline_s], vec!["--url", url.as_str()]] {
        let mut plan_args = vec!["migrate", "plan", "--dir", mig_s, "--json"];
        plan_args.extend_from_slice(&target);
        let plan = run_cli(&plan_args);
        assert!(
            plan.status.success(),
            "migrate plan failed for {target:?}: {}",
            String::from_utf8_lossy(&plan.stderr)
        );
        let plan_json = json::parse(String::from_utf8_lossy(&plan.stdout).trim()).expect("plan json");
        assert_eq!(plan_json.get("applied").and_then(|v| v.as_array()).unwrap().len(), 1);
        assert_eq!(plan_json.get("pending").and_then(|v| v.as_array()).unwrap().len(), 0);
        assert_eq!(plan_json.get("missing").and_then(|v| v.as_array()).unwrap().len(), 0);
        assert_eq!(plan_json.get("drifted").and_then(|v| v.as_array()).unwrap().len(), 0);

        let mut val_args = vec!["migrate", "validate", "--dir", mig_s];
        val_args.extend_from_slice(&target);
        let val = run_cli(&val_args);
        assert!(
            val.status.success(),
            "migrate validate failed for {target:?}: {}",
            String::from_utf8_lossy(&val.stderr)
        );

        let mut up_args = vec!["migrate", "up", "--dir", mig_s];
        up_args.extend_from_slice(&target);
        let up = run_cli(&up_args);
        assert!(
            up.status.success(),
            "migrate up failed for {target:?}: {}",
            String::from_utf8_lossy(&up.stderr)
        );
        assert!(
            String::from_utf8_lossy(&up.stdout).contains("0 pending"),
            "expected no-op up for {target:?}: {}",
            String::from_utf8_lossy(&up.stdout)
        );
    }

    // 2. Adding a rollback `.down.sql` for the existing migration plus a new `.up.sql`/`.down.sql`
    //    pair applies only the new forward migration while preserving existing rows.
    fs::write(
        mig_dir.join("000001_events.down.sql"),
        "DROP TABLE IF EXISTS events;\n",
    )
    .unwrap();
    fs::write(
        mig_dir.join("000002_events_extra.up.sql"),
        "ALTER TABLE events ADD COLUMN IF NOT EXISTS note String DEFAULT '';\n",
    )
    .unwrap();
    fs::write(
        mig_dir.join("000002_events_extra.down.sql"),
        "ALTER TABLE events DROP COLUMN IF EXISTS note;\n",
    )
    .unwrap();

    for target in [vec!["--data-dir", offline_s], vec!["--url", url.as_str()]] {
        let mut up_args = vec!["migrate", "up", "--dir", mig_s];
        up_args.extend_from_slice(&target);
        let up = run_cli(&up_args);
        assert!(
            up.status.success(),
            "incremental migrate up failed for {target:?}: {}",
            String::from_utf8_lossy(&up.stderr)
        );
        assert!(
            String::from_utf8_lossy(&up.stdout).contains("Applied 1 migration(s)"),
            "expected 1 new migration applied for {target:?}: {}",
            String::from_utf8_lossy(&up.stdout)
        );

        let mut st_args = vec!["migrate", "status", "--dir", mig_s, "--json"];
        st_args.extend_from_slice(&target);
        let st = run_cli(&st_args);
        assert!(st.status.success());
        let st_raw = String::from_utf8_lossy(&st.stdout);
        assert!(!st_raw.to_ascii_lowercase().contains(".down"), "status must exclude .down.sql: {st_raw}");
        let st_json = json::parse(st_raw.trim()).expect("status json");
        assert_eq!(st_json.get("applied_count").and_then(|v| v.as_u64()), Some(2));
        assert_eq!(st_json.get("pending_count").and_then(|v| v.as_u64()), Some(0));
        assert_eq!(st_json.get("missing_count").and_then(|v| v.as_u64()), Some(0));
        assert_eq!(st_json.get("drifted_count").and_then(|v| v.as_u64()), Some(0));
    }

    let q_on = run_cli(&[
        "query",
        "--url",
        &url,
        "--format",
        "json",
        "SELECT id, label, note FROM events ORDER BY id",
    ]);
    assert!(
        q_on.status.success(),
        "online query failed: {}",
        String::from_utf8_lossy(&q_on.stderr)
    );
    let q_on_json = json::parse(String::from_utf8_lossy(&q_on.stdout).trim()).expect("query json");
    assert_eq!(q_on_json.get("row_count").and_then(|v| v.as_u64()), Some(2));

    drop(_srv);

    {
        let db = TrajectDb::open(DbConfig::new(&offline_dir)).expect("reopen offline db");
        let rows = db
            .query("SELECT id, label, note FROM events ORDER BY id")
            .expect("query offline events with new column")
            .rows;
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0][0].as_i64(), Some(1));
        assert_eq!(rows[1][0].as_i64(), Some(2));
    }

    let _ = fs::remove_dir_all(&root);
}
