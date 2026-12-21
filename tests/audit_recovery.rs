//! Ordinary crash windows using a synthetic child that exits before Drop.
use std::fs;
use std::path::PathBuf;
use trajectdb::security::AuditLogger;
use trajectdb::SpanId;

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let path =
            std::env::temp_dir().join(format!("audit-window-{}", SpanId::new_random().to_hex()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
    fn ledger(&self) -> PathBuf {
        self.0.join("events.jsonl")
    }
    fn anchor(&self) -> PathBuf {
        self.0.join(".events_anchor.json")
    }
    fn open(&self) -> AuditLogger {
        AuditLogger::open(self.ledger(), true).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn buffered_records_roll_forward_instead_of_advancing_ahead_of_data() {
    const CHILD: &str = "AUDIT_FIXTURE_CHILD_PATH";
    if let Some(path) = std::env::var_os(CHILD) {
        let live = AuditLogger::open(path, true).unwrap();
        if std::env::var_os("AUDIT_HAS_PREFIX").is_some() {
            live.log_event("fixture", "reader", "demo", "setup", "fixture", "ok")
                .unwrap();
        }
        live.log_event_buffered(
            "fixture",
            "reader",
            "demo",
            "sql.query",
            "SELECT 1",
            "allow",
        )
        .unwrap();
        assert!(live.verify_chain().unwrap().valid);
        std::process::exit(0);
    }
    for count in [0, 1] {
        let root = Fixture::new();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        let exact = match module_path!().split_once("::") {
            Some((_, mod_path)) => {
                format!("{mod_path}::buffered_records_roll_forward_instead_of_advancing_ahead_of_data")
            }
            None => "buffered_records_roll_forward_instead_of_advancing_ahead_of_data".to_string(),
        };
        child
            .args(["--exact", &exact])
            .env_clear()
            .env(CHILD, root.ledger());
        if count == 1 {
            child.env("AUDIT_HAS_PREFIX", "1");
        }
        assert!(child.status().unwrap().success());
        let checkpoint = fs::read_to_string(root.anchor()).unwrap();
        let saved = trajectdb::codec::json::parse(&checkpoint).unwrap();
        assert_eq!(saved.get("total_entries").unwrap().as_u64(), Some(count));
        let resumed = root.open();
        let report = resumed.verify_chain().unwrap();
        assert!(report.valid);
        assert_eq!(report.total_entries, count + 1);
        let next = resumed
            .log_event(
                "fixture",
                "reader",
                "demo",
                "sql.query",
                "SELECT 2",
                "allow",
            )
            .unwrap();
        assert_eq!(next.seq, count + 2);
        assert_eq!(next.prev_hash, report.head_hash);
        drop(resumed);
        assert!(root.open().verify_chain().unwrap().valid);
    }
}

#[test]
fn interrupted_line_is_archived_after_the_complete_prefix() {
    use std::io::Write;
    let root = Fixture::new();
    let live = root.open();
    let entry = live
        .log_event("fixture", "reader", "demo", "setup", "fixture", "ok")
        .unwrap();
    drop(live);
    let mut file = fs::OpenOptions::new()
        .append(true)
        .open(root.ledger())
        .unwrap();
    let partial = b"{\"action\":\"sql.";
    file.write_all(partial).unwrap();
    file.sync_data().unwrap();
    drop(file);
    let restored = root.open();
    let report = restored.verify_chain().unwrap();
    assert!(report.valid);
    assert_eq!(report.total_entries, 1);
    assert_eq!(report.head_hash, entry.entry_hash);
    let archived = fs::read_dir(&root.0)
        .unwrap()
        .flatten()
        .find(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("events.jsonl.partial.")
        })
        .unwrap();
    assert_eq!(fs::read(archived.path()).unwrap(), partial);
    assert_eq!(
        restored
            .log_event("fixture", "reader", "demo", "setup", "fixture", "ok")
            .unwrap()
            .seq,
        2
    );
}

#[test]
fn concurrent_custom_table_inserts_share_audit_checkpoints() {
    use std::collections::HashSet;
    use std::sync::{Arc, Barrier};
    use std::time::Instant;
    use trajectdb::security::AUDIT_GENESIS_HASH;
    use trajectdb::{DbConfig, TrajectDb};

    const TABLES: usize = 8;
    const SINGLE_INSERTS: usize = 30;
    const CONCURRENT_INSERTS_PER_THREAD: usize = 35;

    let root = Fixture::new();
    let mut config = DbConfig::new(root.0.join("db"));
    config.audit_fsync = true;
    let db = TrajectDb::open(config.clone()).unwrap();

    for t in 0..TABLES {
        db.query(&format!(
            "CREATE TABLE gc_tbl_{t} (id Int64, tag String) ENGINE = MergeTree ORDER BY id"
        ))
        .unwrap();
    }

    // Warm up query parser and table memtables before timing.
    for i in 0..2 {
        db.query(&format!("INSERT INTO gc_tbl_0 VALUES ({i}, 'warmup_{i}')"))
            .unwrap();
    }

    let single_ckpt_before = db.audit_logger().checkpoints_written();
    let single_start = Instant::now();
    for i in 0..SINGLE_INSERTS {
        let id = 100 + i as i64;
        db.query(&format!(
            "INSERT INTO gc_tbl_0 VALUES ({id}, 'single_{i}')"
        ))
        .unwrap();
    }
    let single_elapsed = single_start.elapsed();
    let single_checkpoints = db.audit_logger().checkpoints_written() - single_ckpt_before;
    // Each audited single-row INSERT logs one `mutation.intent` and one `sql.query` record.
    assert_eq!(
        single_checkpoints,
        (SINGLE_INSERTS * 2) as u64,
        "single-writer phase should write one checkpoint per durable audit event"
    );
    let single_ops_per_sec = SINGLE_INSERTS as f64 / single_elapsed.as_secs_f64().max(1e-9);

    let barrier = Arc::new(Barrier::new(TABLES));
    let concurrent_ckpt_before = db.audit_logger().checkpoints_written();
    let concurrent_start = Instant::now();
    let mut handles = Vec::with_capacity(TABLES);
    for t in 0..TABLES {
        let db_clone = db.clone();
        let start_barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            start_barrier.wait();
            for i in 0..CONCURRENT_INSERTS_PER_THREAD {
                let id = 10_000 + (t * 1_000 + i) as i64;
                let tag = format!("gc_t{t}_r{i}");
                db_clone
                    .query(&format!("INSERT INTO gc_tbl_{t} VALUES ({id}, '{tag}')"))
                    .unwrap();
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let concurrent_elapsed = concurrent_start.elapsed();
    let concurrent_checkpoints = db.audit_logger().checkpoints_written() - concurrent_ckpt_before;
    let total_concurrent_mutations = TABLES * CONCURRENT_INSERTS_PER_THREAD;
    let total_concurrent_events = (total_concurrent_mutations * 2) as u64;
    let concurrent_ops_per_sec =
        total_concurrent_mutations as f64 / concurrent_elapsed.as_secs_f64().max(1e-9);

    assert!(
        concurrent_checkpoints < total_concurrent_mutations as u64,
        "expected group commit to batch checkpoints well below 1-per-mutation \
         ({concurrent_checkpoints} checkpoints for {total_concurrent_mutations} mutations / \
         {total_concurrent_events} durable audit events)"
    );
    assert!(
        concurrent_ops_per_sec > single_ops_per_sec,
        "expected concurrent audited throughput ({concurrent_ops_per_sec:.1} ops/s) \
         to exceed single-writer throughput ({single_ops_per_sec:.1} ops/s)"
    );

    // Verify every table holds all inserted rows.
    for t in 0..TABLES {
        let expected_rows = if t == 0 {
            2 + SINGLE_INSERTS + CONCURRENT_INSERTS_PER_THREAD
        } else {
            CONCURRENT_INSERTS_PER_THREAD
        } as u64;
        let res = db.query(&format!("SELECT count() FROM gc_tbl_{t}")).unwrap();
        assert_eq!(res.rows[0][0].as_u64(), Some(expected_rows));
    }

    let live_report = db.audit_logger().verify_chain().unwrap();
    assert!(live_report.valid);
    assert_eq!(live_report.first_corrupt_seq, None);
    drop(db);

    // Reopen from disk and verify strict sequential seq, unbroken HMAC chain, and durability of
    // every acknowledged concurrent mutation.
    let reopened = TrajectDb::open(config).unwrap();
    let reopened_report = reopened.audit_logger().verify_chain().unwrap();
    assert!(reopened_report.valid);
    assert_eq!(reopened_report.first_corrupt_seq, None);
    assert_eq!(reopened_report.total_entries, live_report.total_entries);

    let all_events = reopened
        .audit_logger()
        .query_logs(10_000, None)
        .unwrap();
    assert_eq!(all_events.len() as u64, reopened_report.total_entries);
    let mut expected_prev = AUDIT_GENESIS_HASH.to_string();
    for (idx, ev) in all_events.iter().enumerate() {
        assert_eq!(ev.seq, (idx + 1) as u64);
        assert_eq!(ev.prev_hash, expected_prev);
        expected_prev = ev.entry_hash.clone();
    }

    let intent_resources: HashSet<&str> = all_events
        .iter()
        .filter(|e| e.action == "mutation.intent" && e.outcome == "requested")
        .map(|e| e.resource.as_str())
        .collect();
    let outcome_resources: HashSet<&str> = all_events
        .iter()
        .filter(|e| e.action == "sql.query" && e.outcome == "allow")
        .map(|e| e.resource.as_str())
        .collect();
    for t in 0..TABLES {
        for i in 0..CONCURRENT_INSERTS_PER_THREAD {
            let tag = format!("gc_t{t}_r{i}");
            assert!(
                intent_resources.iter().any(|r| r.contains(&tag)),
                "missing durable mutation.intent record for {tag}"
            );
            assert!(
                outcome_resources.iter().any(|r| r.contains(&tag)),
                "missing durable sql.query outcome record for {tag}"
            );
        }
    }
}

#[test]
fn sigkill_during_concurrent_custom_table_mutations_preserves_verified_audit_ledger() {
    use std::collections::HashMap;
    use std::io::{BufRead, BufReader, Write};
    use std::process::Stdio;
    use std::sync::{Arc, Barrier, Mutex};
    use trajectdb::server::http::HttpRequest;
    use trajectdb::server::routes::handle_request;
    use trajectdb::{DbConfig, TrajectDb};

    const CHILD_DIR_ENV: &str = "AUDIT_SIGKILL_CHILD_DIR";
    const VERIFY_ADMIN_KEY: &str = "audit-recovery-verify-key";
    const WORKERS: usize = 4;

    if let Some(dir) = std::env::var_os(CHILD_DIR_ENV) {
        let mut config = DbConfig::new(PathBuf::from(dir));
        config.audit_fsync = true;
        let db = TrajectDb::open(config).unwrap();
        for t in 0..WORKERS {
            db.query(&format!(
                "CREATE TABLE kill_tbl_{t} (id Int64, tok String) ENGINE = MergeTree ORDER BY id"
            ))
            .unwrap();
        }
        let out = Arc::new(Mutex::new(std::io::stdout()));
        {
            let mut w = out.lock().unwrap();
            writeln!(w, "READY").unwrap();
            w.flush().unwrap();
        }
        let barrier = Arc::new(Barrier::new(WORKERS));
        let mut handles = Vec::with_capacity(WORKERS);
        for t in 0..WORKERS {
            let db_clone = db.clone();
            let out_clone = Arc::clone(&out);
            let start = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                start.wait();
                for seq in 0..5_000i64 {
                    let tok = format!("ack_t{t}_r{seq}");
                    db_clone
                        .query(&format!(
                            "INSERT INTO kill_tbl_{t} VALUES ({seq}, '{tok}')"
                        ))
                        .unwrap();
                    let mut w = out_clone.lock().unwrap();
                    writeln!(w, "ACK:{tok}").unwrap();
                    w.flush().unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        return;
    }

    let root = Fixture::new();
    let db_dir = root.0.join("db");
    let exact = match module_path!().split_once("::") {
        Some((_, mod_path)) => format!(
            "{mod_path}::sigkill_during_concurrent_custom_table_mutations_preserves_verified_audit_ledger"
        ),
        None => {
            "sigkill_during_concurrent_custom_table_mutations_preserves_verified_audit_ledger"
                .to_string()
        }
    };
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &exact, "--nocapture"])
        .env_clear()
        .env(CHILD_DIR_ENV, &db_dir)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();

    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    let mut ready = false;
    let mut acked_tokens = Vec::new();
    while reader.read_line(&mut line).unwrap() > 0 {
        if let Some(trimmed) = line.strip_suffix('\n').map(|s| s.trim_end_matches('\r')) {
            if trimmed == "READY" {
                ready = true;
            } else if let Some(tok) = trimmed.strip_prefix("ACK:") {
                acked_tokens.push(tok.to_string());
                if acked_tokens.len() >= 32 {
                    break;
                }
            }
        }
        line.clear();
    }
    assert!(ready, "child process did not signal READY");
    assert!(
        acked_tokens.len() >= 32,
        "expected at least 32 acknowledged mutations before SIGKILL, got {}",
        acked_tokens.len()
    );

    // Hard-kill the child mid-load (SIGKILL on Unix) without running Drop or flush_checkpoint.
    child.kill().unwrap();
    let status = child.wait().unwrap();
    assert!(
        !status.success(),
        "child should have terminated abruptly on hard kill"
    );

    // Drain any complete ACK lines already flushed to the pipe before SIGKILL arrived.
    line.clear();
    while reader.read_line(&mut line).unwrap() > 0 {
        if let Some(tok) = line
            .strip_suffix('\n')
            .map(|s| s.trim_end_matches('\r'))
            .and_then(|s| s.strip_prefix("ACK:"))
        {
            acked_tokens.push(tok.to_string());
        }
        line.clear();
    }

    // Reopen database and verify both local chain verification and GET /api/v1/audit/verify.
    let mut config = DbConfig::new(&db_dir);
    config.audit_fsync = true;
    config.api_keys = vec![VERIFY_ADMIN_KEY.into()];
    let reopened = TrajectDb::open(config).unwrap();

    assert!(
        reopened.audit_logger().checkpoint_problem().is_none(),
        "reopened ledger should have no checkpoint problem: {:?}",
        reopened.audit_logger().checkpoint_problem()
    );
    let report = reopened.audit_logger().verify_chain().unwrap();
    assert!(report.valid, "reopened audit chain must verify valid: {report:?}");
    assert_eq!(report.first_corrupt_seq, None);

    // Every mutation acknowledged before SIGKILL must have durable intent and outcome records.
    let events = reopened.audit_logger().query_logs(10_000, None).unwrap();
    assert_eq!(events.len() as u64, report.total_entries);
    for tok in &acked_tokens {
        assert!(
            events
                .iter()
                .any(|e| e.action == "mutation.intent" && e.resource.contains(tok)),
            "missing durable mutation.intent record for acknowledged mutation {tok}"
        );
        assert!(
            events
                .iter()
                .any(|e| e.action == "sql.query" && e.outcome == "allow" && e.resource.contains(tok)),
            "missing durable sql.query outcome record for acknowledged mutation {tok}"
        );
    }

    let mut headers = HashMap::new();
    headers.insert(
        "authorization".to_string(),
        format!("Bearer {VERIFY_ADMIN_KEY}"),
    );
    headers.insert("content-type".to_string(), "application/json".to_string());
    let verify_resp = handle_request(
        &reopened,
        &HttpRequest {
            method: "GET".into(),
            path: "/api/v1/audit/verify".into(),
            query: String::new(),
            headers: headers.clone(),
            body: Vec::new(),
        },
    );
    assert_eq!(
        verify_resp.status,
        200,
        "{}",
        String::from_utf8_lossy(&verify_resp.body)
    );
    let verify_json =
        trajectdb::codec::json::parse(&String::from_utf8_lossy(&verify_resp.body)).unwrap();
    assert_eq!(
        verify_json.get("valid").and_then(|v| v.as_bool()),
        Some(true),
        "{verify_json:?}"
    );
    assert!(verify_json.get("checkpoint_problem").is_none());

    // Subsequent mutations after recovery continue chaining cleanly.
    reopened
        .query("INSERT INTO kill_tbl_0 VALUES (999999, 'post_recovery')")
        .unwrap();
    assert!(reopened.audit_logger().verify_chain().unwrap().valid);
    let post_resp = handle_request(
        &reopened,
        &HttpRequest {
            method: "GET".into(),
            path: "/api/v1/audit/verify".into(),
            query: String::new(),
            headers,
            body: Vec::new(),
        },
    );
    assert_eq!(post_resp.status, 200);
    let post_json =
        trajectdb::codec::json::parse(&String::from_utf8_lossy(&post_resp.body)).unwrap();
    assert_eq!(post_json.get("valid").and_then(|v| v.as_bool()), Some(true));
}

#[test]
fn transient_io_error_during_concurrent_batch_rolls_back_and_recovers() {
    use std::sync::{Arc, Barrier};
    use trajectdb::DbError;

    const WRITERS: usize = 12;

    let root = Fixture::new();
    let logger = Arc::new(root.open());
    let first = logger
        .log_event("admin", "admin", "*", "mutation.intent", "CREATE TABLE t0", "requested")
        .unwrap();
    assert_eq!(first.seq, 1);
    let len_before = fs::metadata(root.ledger()).unwrap().len();

    // Block checkpoint temp file creation so concurrent batches hit a transient I/O fault.
    let anchor_tmp = root.anchor().with_extension("json.tmp");
    fs::create_dir_all(&anchor_tmp).unwrap();

    let fail_barrier = Arc::new(Barrier::new(WRITERS));
    let mut fail_handles = Vec::with_capacity(WRITERS);
    for i in 0..WRITERS {
        let log = Arc::clone(&logger);
        let b = Arc::clone(&fail_barrier);
        fail_handles.push(std::thread::spawn(move || {
            b.wait();
            log.log_event(
                format!("w{i}"),
                "admin",
                "*",
                "mutation.intent",
                format!("INSERT fail_{i}"),
                "requested",
            )
        }));
    }
    for h in fail_handles {
        let err = h
            .join()
            .unwrap()
            .expect_err("transient checkpoint I/O error must fail every concurrent caller");
        assert!(matches!(err, DbError::Io(_)), "expected DbError::Io, got {err:?}");
    }
    assert_eq!(logger.append_failures(), WRITERS as u64);
    assert!(logger.is_transient_degraded());
    assert!(logger.checkpoint_problem().is_some());
    assert!(!logger.verify_chain().unwrap().valid);
    assert_eq!(
        fs::metadata(root.ledger()).unwrap().len(),
        len_before,
        "failed batch must truncate ledger back to committed offset"
    );

    // Clear the transient I/O condition and verify concurrent recovery without restart.
    fs::remove_dir(&anchor_tmp).unwrap();

    let recover_barrier = Arc::new(Barrier::new(WRITERS));
    let mut recover_handles = Vec::with_capacity(WRITERS);
    for i in 0..WRITERS {
        let log = Arc::clone(&logger);
        let b = Arc::clone(&recover_barrier);
        recover_handles.push(std::thread::spawn(move || {
            b.wait();
            log.log_event(
                format!("r{i}"),
                "admin",
                "*",
                "mutation.intent",
                format!("INSERT ok_{i}"),
                "requested",
            )
        }));
    }
    let mut events = Vec::with_capacity(WRITERS);
    for h in recover_handles {
        events.push(h.join().unwrap().expect("recovery batch must succeed"));
    }
    events.sort_by_key(|ev| ev.seq);
    assert_eq!(
        events.iter().map(|e| e.seq).collect::<Vec<_>>(),
        (2..=(WRITERS as u64 + 1)).collect::<Vec<_>>()
    );
    assert_eq!(events[0].prev_hash, first.entry_hash);
    for pair in events.windows(2) {
        assert_eq!(pair[1].prev_hash, pair[0].entry_hash);
    }
    assert!(!logger.is_transient_degraded());
    assert!(logger.checkpoint_problem().is_none());
    let rep = logger.verify_chain().unwrap();
    assert!(rep.valid);
    assert_eq!(rep.total_entries, (WRITERS + 1) as u64);

    drop(logger);
    let reopened = root.open();
    let reopened_rep = reopened.verify_chain().unwrap();
    assert!(reopened_rep.valid);
    assert_eq!(reopened_rep.total_entries, (WRITERS + 1) as u64);
}
