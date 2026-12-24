//! Restart after maintenance must preserve the shard's local LSN domain.
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::Child;
use std::sync::Arc;
use std::time::{Duration, Instant};
use trajectdb::codec::json;
use trajectdb::storage::compactor::{ManifestCatalog, StatelessCompactor};
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::{DbConfig, Span, SpanId, TraceId, TrajectDb};

struct Fixture(PathBuf, Arc<dyn ObjectStore>);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("tra343-{}", SpanId::new_random().to_hex()));
        let store = Arc::new(LocalFsObjectStore::new(root.join("remote")).unwrap());
        Self(root, store)
    }
    fn config(&self, id: &str) -> DbConfig {
        let mut cfg = DbConfig::new(self.0.join("db"));
        cfg.cold_store = Some(self.1.clone());
        cfg.object_store_primary = true;
        cfg.object_store_prefix = "test".into();
        cfg.node_id = id.into();
        cfg
    }
    fn compact(&self, name: &str) -> StatelessCompactor {
        let worker =
            StatelessCompactor::new(name, self.1.clone(), "test", self.0.join("scratch"), None)
                .unwrap();
        assert!(worker.compact_once(16, 10000).unwrap().committed);
        worker
    }
    fn identity(&self) -> (String, String) {
        let m = ManifestCatalog::new(self.1.clone(), "test")
            .load_latest()
            .unwrap()
            .unwrap();
        let json = json::parse(std::str::from_utf8(&m.to_json_bytes()).unwrap()).unwrap();
        (
            m.writer_id,
            json.get("owner_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .into(),
        )
    }
}
fn add(db: &TrajectDb, n: usize) {
    db.ingest_spans(
        (0..n)
            .map(|_| Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: "real".into(),
                ..Span::default()
            })
            .collect(),
    )
    .unwrap();
}
fn seed(f: &Fixture) -> TrajectDb {
    let db = TrajectDb::open(f.config("shard-a")).unwrap();
    for _ in 0..2 {
        add(&db, 3);
        db.flush().unwrap();
    }
    db
}
fn count(db: &TrajectDb) -> u64 {
    db.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0]
        .as_u64()
        .unwrap()
}

/// Raw HTTP/1.1 request that reports errors instead of panicking, so a failed call never
/// leaks the child server process.
fn http(addr: &str, method: &str, path: &str, body: Option<&str>) -> std::io::Result<(u16, String)> {
    let mut stream = TcpStream::connect_timeout(
        &addr
            .parse()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?,
        Duration::from_secs(3),
    )?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let payload = body.unwrap_or("");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream.write_all(req.as_bytes())?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw)?;
    let status = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let resp_body = raw.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    Ok((status, resp_body))
}

/// Poll `/healthz` until it answers 200; `false` if the process exits or 20 s pass.
fn wait_ready(proc: &mut Child, addr: &str) -> bool {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if proc.try_wait().unwrap().is_some() || Instant::now() > deadline {
            return false;
        }
        if let Ok(mut conn) = TcpStream::connect(addr) {
            conn.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            conn.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .unwrap();
            let mut response = String::new();
            if conn.read_to_string(&mut response).is_ok() && response.contains(" 200 ") {
                return true;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn span_body(n: u32) -> String {
    // 32-hex trace id and 16-hex span id, e.g. n=1 -> 3430...01 / 3430...01.
    let trace_id = format!("343{n:029x}");
    let span_id = format!("343{n:013x}");
    format!(
        r#"{{"spans":[{{"trace_id":"{trace_id}","span_id":"{span_id}","name":"op","start_ns":1700000000000000000,"end_ns":1700000001000000000}}]}}"#
    )
}

fn count_from_query_body(body: &str) -> Option<u64> {
    json::parse(body)
        .ok()?
        .get("rows")?
        .as_array()?
        .first()?
        .get("c")?
        .as_u64()
}
#[test]
fn idle_shard_reopens_after_compaction() {
    let f = Fixture::new();
    drop(seed(&f));
    f.compact("worker");
    let db = TrajectDb::open(f.config("shard-a")).expect("reopen after compaction");
    assert_eq!(count(&db), 6);
    assert_eq!(f.identity(), ("worker".into(), "shard-a".into()));
    add(&db, 1);
    db.flush().unwrap();
    assert_eq!(f.identity(), ("shard-a".into(), "shard-a".into()));
    drop(db);
    assert_eq!(count(&TrajectDb::open(f.config("shard-a")).unwrap()), 7);
}

#[test]
fn active_wal_survives_maintenance_but_conflicting_owner_is_refused() {
    let f = Fixture::new();
    let db = seed(&f);
    let worker = f.compact("worker");
    assert!(!worker.gc_retired_segments(0).unwrap().is_empty());
    add(&db, 100);
    drop(db);
    let db = TrajectDb::open(f.config("shard-a")).expect("replay unflushed tail after GC");
    assert_eq!(count(&db), 106);
    drop(db);
    // Naming the new shard after the last maintenance writer must not confer ownership.
    let error = TrajectDb::open(f.config("worker"))
        .err()
        .expect("wrong owner accepted");
    assert!(error.to_string().contains("shard-a"), "{error}");
}
#[test]
fn marker_only_wal_does_not_claim_active_unflushed_data() {
    let f = Fixture::new();
    drop(seed(&f));
    let db = TrajectDb::open(f.config("new-name")).expect("marker-only WAL");
    assert_eq!(count(&db), 6);
}

#[test]
fn generated_storage_identity_survives_a_hostname_change() {
    use std::net::TcpListener;
    use std::process::{Command, Stdio};
    let f = Fixture::new();
    for host in ["box-1", "box-2"] {
        let addr = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .to_string();
        let mut proc = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
            .env_remove("TRAJECTDB_NODE_ID")
            .env_remove("POD_NAME")
            .env("HOSTNAME", host)
            .args(["serve", "--bind", &addr, "--data"])
            .arg(f.0.join("db"))
            .arg("--object-store-dir")
            .arg(f.0.join("remote"))
            .args(["--object-store-primary", "--object-store-prefix", "test"])
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let ready = wait_ready(&mut proc, &addr);
        // box-1 ingests and flushes one span (commits a manifest, leaves a marker-only WAL);
        // box-2 must then start on the persisted id and count that span.
        // (expected status, result): span ingest answers 201, flush and query answer 200.
        let mut calls = Vec::new();
        if ready {
            if host == "box-1" {
                calls.push((201, http(&addr, "POST", "/api/v1/spans", Some(&span_body(1)))));
                calls.push((200, http(&addr, "POST", "/api/v1/admin/flush", None)));
            } else {
                calls.push((
                    200,
                    http(
                        &addr,
                        "POST",
                        "/api/v1/query",
                        Some(r#"{"query":"SELECT count() AS c FROM spans"}"#),
                    ),
                ));
            }
        }
        let _ = proc.kill();
        proc.wait().unwrap();
        assert!(ready, "{host} did not start");
        assert_eq!(
            fs::read_to_string(f.0.join("db/object_store_node_id")).unwrap(),
            "box-1"
        );
        for (expected, call) in &calls {
            let (status, body) = call
                .as_ref()
                .unwrap_or_else(|e| panic!("{host}: request failed: {e}"));
            assert_eq!(status, expected, "{host}: {body}");
        }
        if host == "box-2" {
            let (_, body) = calls[0].1.as_ref().unwrap();
            assert_eq!(count_from_query_body(body), Some(1), "box-2 count: {body}");
        }
    }
}

#[test]
fn binary_restart_after_compactor_once_keeps_all_spans() {
    use std::net::TcpListener;
    use std::process::{Command, Stdio};
    let f = Fixture::new();
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let serve = |addr: &str| -> Child {
        Command::new(bin)
            .args(["serve", "--node-id", "shard-a", "--bind", addr, "--data"])
            .arg(f.0.join("db"))
            .arg("--object-store-dir")
            .arg(f.0.join("remote"))
            .args(["--object-store-primary", "--object-store-prefix", "test"])
            .stdout(Stdio::null())
            .spawn()
            .unwrap()
    };
    let free_addr = || {
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .to_string()
    };

    // Two small segments written by the shard.
    let addr = free_addr();
    let mut proc = serve(&addr);
    let ready = wait_ready(&mut proc, &addr);
    // (expected status, result): span ingest answers 201, flush answers 200.
    let mut calls = Vec::new();
    if ready {
        for n in 1..=2 {
            calls.push((201, http(&addr, "POST", "/api/v1/spans", Some(&span_body(n)))));
            calls.push((200, http(&addr, "POST", "/api/v1/admin/flush", None)));
        }
    }
    let _ = proc.kill();
    proc.wait().unwrap();
    assert!(ready, "first serve did not start");
    for (expected, call) in &calls {
        let (status, body) = call
            .as_ref()
            .unwrap_or_else(|e| panic!("seed request failed: {e}"));
        assert_eq!(status, expected, "{body}");
    }

    // The compactor commits as the last writer.
    let scratch = f.0.join("scratch");
    let out = Command::new(bin)
        .arg("compactor")
        .arg("--object-store-dir")
        .arg(f.0.join("remote"))
        .args(["--object-store-prefix", "test", "--worker-id", "cmp", "--scratch-dir"])
        .arg(&scratch)
        .arg("--once")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "compactor --once failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(f.identity(), ("cmp-0".into(), "shard-a".into()));

    // The shard restarts and still serves both spans.
    let addr = free_addr();
    let mut proc = serve(&addr);
    let ready = wait_ready(&mut proc, &addr);
    let query = if ready {
        Some(http(
            &addr,
            "POST",
            "/api/v1/query",
            Some(r#"{"query":"SELECT count() AS c FROM spans"}"#),
        ))
    } else {
        None
    };
    let _ = proc.kill();
    proc.wait().unwrap();
    assert!(ready, "serve did not restart after compactor --once");
    let (status, body) = query
        .unwrap()
        .unwrap_or_else(|e| panic!("count request failed: {e}"));
    assert_eq!(status, 200, "{body}");
    assert_eq!(count_from_query_body(&body), Some(2), "count after restart: {body}");
}
