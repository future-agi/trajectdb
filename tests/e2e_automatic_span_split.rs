//! Opt-in automatic span split onto one empty spare shard (`--auto-split-target`).
//!
//! Real HTTP shards run in process behind a coordinator configured through
//! `CoordinatorConfig::configure_automatic_split`:
//! 1. Startup refuses unsafe configurations before any listener binds.
//! 2. Without any rebalance request the coordinator copies the moving spans to the spare,
//!    verifies them, switches the ring and prunes the sources. Every count query during the
//!    split either sees all spans or gets the retryable 503 of the traffic pause.
//! 3. A restart recovers the ring from the `shard-split.trbl` journal, and the journal refuses
//!    a restart without the spare or with a different one.
//!
//! `tests/support/automatic_split.py` drives the shipped binary, including a kill mid-backfill;
//! the last test in this file runs it.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::cluster::coordinator::{
    parse_shard_spec, spawn_coordinator_with_config, CoordinatorConfig,
};
use trajectdb::cluster::rebalancer::TRBL_JOURNAL_MAGIC;
use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::server::http::spawn_server;
use trajectdb::{DbConfig, TrajectDb};

const SPANS: u64 = 600;

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(tag: &str) -> TempDir {
    let dir = std::env::temp_dir().join(format!(
        "tdb_e2e_{tag}_{}_{}",
        std::process::id(),
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    TempDir(dir)
}

fn http(addr: &str, method: &str, path: &str, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("set read timeout");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).expect("write request");
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let resp = String::from_utf8_lossy(&raw).to_string();
    let status = resp
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = resp
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}

fn get_json(addr: &str, path: &str) -> JsonValue {
    let (status, body) = http(addr, "GET", path, "");
    assert_eq!(status, 200, "GET {path}: {body}");
    json::parse(&body).unwrap_or_else(|e| panic!("GET {path} returned invalid JSON ({e}): {body}"))
}

fn topology_shards(addr: &str) -> u64 {
    get_json(addr, "/api/v1/cluster/topology")
        .get("shard_count")
        .and_then(JsonValue::as_u64)
        .expect("topology shard_count")
}

/// Span count through the coordinator, or `None` for the retryable 503 of a running split.
fn coordinator_count(addr: &str) -> Option<u64> {
    let (status, body) = http(
        addr,
        "POST",
        "/api/v1/query",
        r#"{"query":"SELECT count() AS c FROM spans"}"#,
    );
    if status == 503 {
        assert!(body.contains("shard split in progress"), "unexpected 503: {body}");
        return None;
    }
    assert_eq!(status, 200, "count query: {body}");
    let v = json::parse(&body).unwrap_or_else(|e| panic!("invalid JSON ({e}): {body}"));
    let row = v
        .get("rows")
        .and_then(|r| r.as_array())
        .and_then(|rows| rows.first())
        .unwrap_or_else(|| panic!("missing first row: {body}"))
        .clone();
    let count = row
        .get("c")
        .cloned()
        .or_else(|| row.as_array().and_then(|a| a.first()).cloned())
        .and_then(|c| c.as_u64())
        .unwrap_or_else(|| panic!("missing integer count: {body}"));
    Some(count)
}

fn shard_count(db: &TrajectDb) -> u64 {
    let res = db
        .query("SELECT count() AS c FROM spans")
        .expect("shard count query");
    res.rows
        .first()
        .and_then(|row| row.first())
        .and_then(JsonValue::as_u64)
        .expect("shard count value")
}

fn span(i: u64) -> Span {
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: format!("split-{i}"),
        start_ns: 1_780_000_000_000_000_000 + i,
        end_ns: 1_780_000_000_000_000_100 + i,
        ..Span::default()
    }
}

/// Run `configure_automatic_split` and return the refusal message.
fn refusal(
    cfg: CoordinatorConfig,
    seed: &ConsistentHashRing,
    target: Option<&str>,
    max_spans: Option<u64>,
) -> String {
    match cfg.configure_automatic_split(seed.clone(), target, max_spans, None) {
        Ok(_) => panic!("unsafe automatic split configuration was accepted"),
        Err(e) => e.to_string(),
    }
}

fn configured(
    state: &Path,
    seed: &ConsistentHashRing,
    target: &str,
    max_spans: Option<u64>,
) -> (CoordinatorConfig, ConsistentHashRing) {
    let mut cfg = CoordinatorConfig::new("127.0.0.1:0").with_state_dir(state);
    cfg.health_probe_interval_ms = 200;
    match cfg.configure_automatic_split(seed.clone(), Some(target), max_spans, None) {
        Ok(pair) => pair,
        Err(e) => panic!("automatic split configuration refused: {e}"),
    }
}

#[test]
fn test_startup_refuses_unsafe_automatic_split_configurations() {
    let tmp = temp_dir("validate");
    let state = tmp.0.join("state");
    let seed = parse_shard_spec("0=http://127.0.0.1:1,1=http://127.0.0.1:2").expect("seed ring");
    let spare = "http://127.0.0.1:3";

    let msg = refusal(CoordinatorConfig::new("127.0.0.1:0"), &seed, Some(spare), None);
    assert!(msg.contains("explicit --state-dir"), "{msg}");

    let mut temp_fallback = CoordinatorConfig::new("127.0.0.1:0").with_state_dir(&state);
    temp_fallback.state_dir_is_temp_fallback = true;
    let msg = refusal(temp_fallback, &seed, Some(spare), None);
    assert!(msg.contains("explicit --state-dir"), "{msg}");

    let explicit = || CoordinatorConfig::new("127.0.0.1:0").with_state_dir(&state);
    let msg = refusal(explicit(), &seed, None, Some(10));
    assert!(msg.contains("require --auto-split-target"), "{msg}");

    let readers = explicit().with_reader_pool(vec!["http://127.0.0.1:9".into()]);
    let msg = refusal(readers, &seed, Some(spare), None);
    assert!(msg.contains("one standalone coordinator"), "{msg}");

    let mut replicas = explicit();
    replicas.coordinator_replicas = 2;
    let msg = refusal(replicas, &seed, Some(spare), None);
    assert!(msg.contains("one standalone coordinator"), "{msg}");

    let replicated = parse_shard_spec("0=http://127.0.0.1:1|http://127.0.0.1:4").expect("ring");
    let msg = refusal(explicit(), &replicated, Some(spare), None);
    assert!(msg.contains("one writer per shard"), "{msg}");

    let msg = refusal(explicit(), &seed, Some("http://127.0.0.1:2"), None);
    assert!(msg.contains("separate empty shard"), "{msg}");

    let keyed = explicit().with_api_keys(&["reader-key".to_string()]);
    let msg = refusal(keyed, &seed, Some(spare), None);
    assert!(msg.contains("admin API key"), "{msg}");

    // Without a target nothing changes and no journal is created.
    let Ok((_, ring)) = explicit().configure_automatic_split(seed.clone(), None, None, None) else {
        panic!("a coordinator without --auto-split-target must start");
    };
    assert_eq!(ring.shard_count(), 2);
    assert!(!state.join("shard-split.trbl").exists());
}

#[test]
fn test_automatic_split_moves_spans_to_spare_and_recovers_from_journal() {
    let tmp = temp_dir("split");
    let dbs: Vec<TrajectDb> = (0..4)
        .map(|i| TrajectDb::open(DbConfig::new(tmp.0.join(format!("shard_{i}")))).expect("open shard"))
        .collect();
    let ids: Vec<u64> = (0..SPANS).collect();
    for chunk in ids.chunks(100) {
        dbs[0]
            .ingest_spans(chunk.iter().map(|&i| span(i)).collect())
            .expect("seed spans");
    }
    let servers: Vec<_> = dbs
        .iter()
        .map(|db| spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn shard"))
        .collect();
    let endpoints: Vec<String> = servers.iter().map(|s| format!("http://{}", s.addr)).collect();
    let seed = parse_shard_spec(&format!(
        "0={},1={},2={}",
        endpoints[0], endpoints[1], endpoints[2]
    ))
    .expect("seed ring");
    let spare = endpoints[3].clone();
    let state = tmp.0.join("coord_state");

    let (cfg, ring) = configured(&state, &seed, &spare, Some(SPANS / 2));
    assert_eq!(ring.shard_count(), 3, "a fresh journal starts from the seed ring");
    let coord = spawn_coordinator_with_config(ring, cfg).expect("spawn coordinator");

    // No rebalance request: the worker splits on its own once shard 0 passes the span limit.
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut paused_reads = 0usize;
    loop {
        match coordinator_count(&coord.addr) {
            Some(count) => assert_eq!(count, SPANS, "a read admitted during the split saw a partial ring"),
            None => paused_reads += 1,
        }
        if topology_shards(&coord.addr) == 4 {
            break;
        }
        assert!(Instant::now() < deadline, "automatic split did not complete");
        thread::sleep(Duration::from_millis(20));
    }
    eprintln!("automatic split completed; {paused_reads} reads saw the traffic pause");

    let status = get_json(&coord.addr, "/api/v1/cluster/rebalance/status");
    assert_eq!(status.get("phase").and_then(|p| p.as_str()), Some("COMMITTED"), "{status:?}");
    assert_eq!(status.get("prune_completed").and_then(|p| p.as_bool()), Some(true), "{status:?}");
    assert!(
        status
            .get("verification_span_count")
            .and_then(JsonValue::as_u64)
            .is_some_and(|n| n > 0),
        "{status:?}"
    );
    let totals: Vec<u64> = dbs.iter().map(shard_count).collect();
    assert!(totals[3] > 0, "the spare received no spans: {totals:?}");
    assert_eq!(totals.iter().sum::<u64>(), SPANS, "spans lost or duplicated: {totals:?}");
    assert_eq!(coordinator_count(&coord.addr), Some(SPANS));
    assert_eq!(http(&coord.addr, "GET", "/readyz", "").0, 200);

    // The manual endpoint shares the migration lock and accepts only the configured spare.
    let other = format!(r#"{{"shard_id":7,"endpoints":["{spare}"]}}"#);
    assert_eq!(http(&coord.addr, "POST", "/api/v1/cluster/rebalance", &other).0, 409);
    let again = format!(r#"{{"shard_id":3,"endpoints":["{spare}"]}}"#);
    assert_eq!(http(&coord.addr, "POST", "/api/v1/cluster/rebalance", &again).0, 409);

    let journal = state.join("shard-split.trbl");
    let bytes = fs::read(&journal).expect("read split journal");
    assert!(bytes.starts_with(TRBL_JOURNAL_MAGIC), "journal must use the TRBL01 format");
    coord.stop();

    // The journal owns the ring now: dropping the spare or naming another one is refused.
    let explicit = || CoordinatorConfig::new("127.0.0.1:0").with_state_dir(&state);
    let msg = refusal(explicit(), &seed, None, None);
    assert!(msg.contains("--auto-split-target"), "{msg}");
    let msg = refusal(explicit(), &seed, Some("http://127.0.0.1:9"), None);
    assert!(msg.contains("persisted split journal"), "{msg}");

    let (cfg, ring) = configured(&state, &seed, &spare, Some(SPANS / 2));
    assert_eq!(ring.shard_count(), 4, "restart must serve the ring recovered from the journal");
    let coord = spawn_coordinator_with_config(ring, cfg).expect("respawn coordinator");
    assert_eq!(topology_shards(&coord.addr), 4);
    let status = get_json(&coord.addr, "/api/v1/cluster/rebalance/status");
    assert_eq!(status.get("phase").and_then(|p| p.as_str()), Some("COMMITTED"), "{status:?}");

    let batch: Vec<String> = (0..10)
        .map(|i| {
            format!(
                r#"{{"trace_id":"{}","span_id":"{}","name":"after-{i}","start_ns":{},"end_ns":{}}}"#,
                TraceId::new_random().to_hex(),
                SpanId::new_random().to_hex(),
                1_790_000_000_000_000_000u64 + i,
                1_790_000_000_000_000_100u64 + i
            )
        })
        .collect();
    let body = format!(r#"{{"spans":[{}]}}"#, batch.join(","));
    let (status_code, resp) = http(&coord.addr, "POST", "/api/v1/spans/batch", &body);
    assert!((200..300).contains(&status_code), "write after recovery: {resp}");
    assert_eq!(coordinator_count(&coord.addr), Some(SPANS + 10));

    coord.stop();
    for server in servers {
        server.stop();
    }
}

/// Shipped binary: `tests/support/automatic_split.py` starts four `trajectdb serve` shards and a
/// `trajectdb coordinator`, lets it split without a rebalance request, then throttles a second
/// split, kills the coordinator mid-backfill and checks that a restart from the journal commits
/// with every span counted once. A non-zero exit fails the test.
#[test]
fn test_shipped_binary_split_recovers_after_coordinator_kill() {
    let support = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support");
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/automatic_split.py");
    let out = std::process::Command::new("python3")
        .arg(script)
        .env("TRAJECTDB_BIN", env!("CARGO_BIN_EXE_trajectdb"))
        .env("PYTHONPATH", support)
        .env_remove("PYTHONOPTIMIZE")
        .output()
        .expect("spawn python3 for tests/support/automatic_split.py");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    print!("{stdout}");
    eprint!("{stderr}");
    assert!(
        out.status.success(),
        "tests/support/automatic_split.py failed (status={:?}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        out.status.code()
    );
}

#[test]
fn test_tra27_automatic_split_refuses_missing_policy_on_spare() {
    use std::collections::HashSet;
    use trajectdb::security::{RlsPolicy, RoleDef};

    let tmp = temp_dir("missing_policy");
    let dbs: Vec<TrajectDb> = (0..4)
        .map(|i| {
            TrajectDb::open(DbConfig::new(tmp.0.join(format!("shard_{i}")))).expect("open shard")
        })
        .collect();
    // Create the reader role WITHOUT an API key so shards stay unauthenticated and the
    // automatic-split coordinator reaches /api/v1/internal/shard/rebalance_inventory (HTTP 200)
    // instead of failing on HTTP 401. Create policy `p` only on the three source shards first.
    for db in &dbs {
        db.create_role_cli_managed_or_replace(RoleDef {
            role_name: "acme_reader".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["*".to_string()]),
            api_key: None,
            created_ns: 1,
        })
        .expect("create role");
    }
    let policy = RlsPolicy {
        policy_name: "p".into(),
        table_name: "spans".into(),
        role_name: "acme_reader".into(),
        filter_column: "project_id".into(),
        filter_value: "acme".into(),
        created_ns: 2,
    };
    for db in &dbs[..3] {
        db.create_policy(policy.clone())
            .expect("create policy on source");
    }

    let ids: Vec<u64> = (0..SPANS).collect();
    for chunk in ids.chunks(100) {
        dbs[0]
            .ingest_spans(chunk.iter().map(|&i| span(i)).collect())
            .expect("seed spans");
    }
    let servers: Vec<_> = dbs
        .iter()
        .map(|db| spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn shard"))
        .collect();
    let endpoints: Vec<String> = servers.iter().map(|s| format!("http://{}", s.addr)).collect();
    let seed = parse_shard_spec(&format!(
        "0={},1={},2={}",
        endpoints[0], endpoints[1], endpoints[2]
    ))
    .expect("seed ring");
    let spare = endpoints[3].clone();
    let state = tmp.0.join("coord_state");

    let (cfg, ring) = configured(&state, &seed, &spare, Some(SPANS / 2));
    let coord = spawn_coordinator_with_config(ring, cfg).expect("spawn coordinator");

    // Let initial automatic-split ticks run; missing policy `p` on spare must block the split.
    thread::sleep(Duration::from_millis(700));
    assert_eq!(
        topology_shards(&coord.addr),
        3,
        "automatic split must not cut over while the spare is missing policy `p`"
    );
    assert_eq!(
        shard_count(&dbs[3]),
        0,
        "spare shard must remain empty when inventory parity fails"
    );

    // Now provision the matching policy on the spare and verify the automatic split runs to completion.
    dbs[3]
        .create_policy(policy)
        .expect("create policy on spare");
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline && topology_shards(&coord.addr) < 4 {
        thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(
        topology_shards(&coord.addr),
        4,
        "automatic split must complete once the spare has matching policy `p`"
    );
    let moved = shard_count(&dbs[3]);
    assert!(moved > 0, "spare shard must receive moved spans after split");
    let total: u64 = dbs.iter().map(shard_count).sum();
    assert_eq!(total, SPANS, "total spans across all 4 shards must stay conserved");

    coord.stop();
    for server in servers {
        server.stop();
    }
}

#[test]
fn test_tra27_automatic_split_in_flight_prune_retry_ignores_prior_backoff() {
    use std::collections::HashSet;
    use std::io::BufRead;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use trajectdb::security::{RlsPolicy, RoleDef};

    let tmp = temp_dir("in_flight_no_backoff");
    let dbs: Vec<TrajectDb> = (0..4)
        .map(|i| {
            TrajectDb::open(DbConfig::new(tmp.0.join(format!("shard_{i}")))).expect("open shard")
        })
        .collect();
    for db in &dbs {
        db.create_role_cli_managed_or_replace(RoleDef {
            role_name: "acme_reader".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["*".to_string()]),
            api_key: None,
            created_ns: 1,
        })
        .expect("create role");
    }
    let policy = RlsPolicy {
        policy_name: "p".into(),
        table_name: "spans".into(),
        role_name: "acme_reader".into(),
        filter_column: "project_id".into(),
        filter_value: "acme".into(),
        created_ns: 2,
    };
    for db in &dbs[..3] {
        db.create_policy(policy.clone())
            .expect("create policy on source");
    }
    let ids: Vec<u64> = (0..SPANS).collect();
    for chunk in ids.chunks(100) {
        dbs[0]
            .ingest_spans(chunk.iter().map(|&i| span(i)).collect())
            .expect("seed spans");
    }
    let servers: Vec<_> = dbs
        .iter()
        .map(|db| spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn shard"))
        .collect();

    // Front shard 0 with a minimal HTTP proxy that fails the FIRST prune_traces request with 500
    // and forwards every other request verbatim.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind proxy");
    let proxy_addr = listener.local_addr().expect("proxy addr").to_string();
    listener.set_nonblocking(true).expect("nonblocking");
    let backend0 = servers[0].addr.to_string();
    let prune_injected = Arc::new(AtomicUsize::new(0));
    let stop_proxy = Arc::new(AtomicBool::new(false));
    let pi_bg = Arc::clone(&prune_injected);
    let stop_bg = Arc::clone(&stop_proxy);
    let proxy_thread = thread::spawn(move || {
        while !stop_bg.load(Ordering::Acquire) {
            let Ok((mut client, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(5));
                continue;
            };
            let backend = backend0.clone();
            let pi = Arc::clone(&pi_bg);
            thread::spawn(move || {
                let _ = client.set_nonblocking(false);
                let _ = client.set_read_timeout(Some(Duration::from_secs(10)));
                let mut reader = std::io::BufReader::new(match client.try_clone() {
                    Ok(c) => c,
                    Err(_) => return,
                });
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    return;
                }
                let mut headers = Vec::new();
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                    headers.push(line);
                }
                let mut body = vec![0u8; content_len];
                if content_len > 0 && std::io::Read::read_exact(&mut reader, &mut body).is_err() {
                    return;
                }
                let is_prune = req_line.contains("/api/v1/internal/shard/prune_traces");
                if is_prune && pi.fetch_add(1, Ordering::AcqRel) < 3 {
                    let err_b = br#"{"error":"injected one-shot prune failure"}"#;
                    let resp = format!(
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        err_b.len()
                    );
                    let _ = client.write_all(resp.as_bytes());
                    let _ = client.write_all(err_b);
                    return;
                }
                let Ok(mut up) = TcpStream::connect(&backend) else {
                    return;
                };
                let _ = up.set_read_timeout(Some(Duration::from_secs(15)));
                let _ = up.write_all(req_line.as_bytes());
                for h in &headers {
                    if h.to_ascii_lowercase().starts_with("connection:") {
                        continue;
                    }
                    let _ = up.write_all(h.as_bytes());
                }
                let _ = up.write_all(b"Connection: close\r\n\r\n");
                if !body.is_empty() {
                    let _ = up.write_all(&body);
                }
                let mut resp = Vec::new();
                let _ = up.read_to_end(&mut resp);
                let _ = client.write_all(&resp);
            });
        }
    });

    let endpoints: Vec<String> = vec![
        format!("http://{proxy_addr}"),
        format!("http://{}", servers[1].addr),
        format!("http://{}", servers[2].addr),
        format!("http://{}", servers[3].addr),
    ];
    let seed = parse_shard_spec(&format!(
        "0={},1={},2={}",
        endpoints[0], endpoints[1], endpoints[2]
    ))
    .expect("seed ring");
    let spare = endpoints[3].clone();
    let state = tmp.0.join("coord_state");

    // Use a 150ms base interval; after 3 refusals backoff is 1.2s (would be 2.4s+ if applied
    // to an in-flight prune failure!).
    let mut cfg = CoordinatorConfig::new("127.0.0.1:0").with_state_dir(&state);
    cfg.health_probe_interval_ms = 150;
    let (cfg, ring) = cfg
        .configure_automatic_split(seed, Some(&spare), Some(SPANS / 2), None)
        .expect("configure split");
    let coord = spawn_coordinator_with_config(ring, cfg).expect("spawn coordinator");

    // Wait long enough for several consecutive refusals to push new-split backoff well beyond
    // 1.5s (at 150ms base interval, 4 refusals => 2.4s backoff).
    thread::sleep(Duration::from_millis(1800));
    assert_eq!(topology_shards(&coord.addr), 3);

    // Confirm manual POST before repairing the spare refuses with 409 without pausing traffic.
    let manual_body = format!(r#"{{"shard_id":3,"endpoints":["{spare}"],"prune_source":true}}"#);
    let (pre_st, pre_body) = http(&coord.addr, "POST", "/api/v1/cluster/rebalance", &manual_body);
    assert_eq!(
        pre_st, 409,
        "manual POST before spare parity must refuse with 409, got {pre_st}: {pre_body}"
    );
    assert_eq!(
        coordinator_count(&coord.addr),
        Some(SPANS),
        "failed manual preflight must not leave traffic paused"
    );

    // Repair the spare and start the split manually via POST while the background worker's
    // new-split backoff is still active. Shard 0 fails prune 3 times, exhausting the manual call's
    // internal retries and leaving the split IN FLIGHT with traffic paused.
    dbs[3]
        .create_policy(policy)
        .expect("create policy on spare");
    let (m_st, m_body) = http(&coord.addr, "POST", "/api/v1/cluster/rebalance", &manual_body);
    assert_ne!(
        m_st, 200,
        "manual split with 3 injected prune failures should return error while leaving split in flight: {m_body}"
    );
    assert!(
        prune_injected.load(Ordering::Acquire) >= 3,
        "expected prune on shard 0 to fail 3 times, got {}",
        prune_injected.load(Ordering::Acquire)
    );

    // Because the worker never sleeps longer than `interval` (150ms) and ignores new-split backoff
    // whenever `in_flight_record().is_some()`, traffic must resume within a few plain intervals!
    let after_prune_fail = Instant::now();
    let resume_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < resume_deadline {
        if coordinator_count(&coord.addr) == Some(SPANS) && topology_shards(&coord.addr) == 4 {
            break;
        }
        thread::sleep(Duration::from_millis(40));
    }
    let recovery = after_prune_fail.elapsed();
    assert_eq!(
        coordinator_count(&coord.addr),
        Some(SPANS),
        "traffic must resume after 3-shot prune failure"
    );
    assert_eq!(topology_shards(&coord.addr), 4);
    assert!(
        recovery < Duration::from_millis(1200),
        "in-flight prune retry took {recovery:?}; prior refusal backoff must not stall a manually started split"
    );

    stop_proxy.store(true, Ordering::Release);
    coord.stop();
    let _ = proxy_thread.join();
    for server in servers {
        server.stop();
    }
}

#[test]
fn automatic_split_refuses_stateless_shards() {
    use std::sync::Arc;
    use trajectdb::storage::object_store::InMemoryObjectStore;
    use trajectdb::storage::stateless_ingest::{StatelessS3Config, StatelessS3ServerEngine};

    let open_stateless = |dir: &Path, label: &str| -> TrajectDb {
        let mut db = TrajectDb::open(DbConfig::new(dir.join(label))).expect("open db");
        let store = Arc::new(InMemoryObjectStore::new());
        let cfg = StatelessS3Config::new(label, dir.join(format!("{label}_cache")));
        let eng = Arc::new(StatelessS3ServerEngine::new(store, cfg, None).expect("s3 engine"));
        db.attach_stateless_s3(eng);
        db
    };

    let run_scenario =
        |tag: &str, stateless_source: bool, stateless_spare: bool, expected_shard: u32| {
            let tmp = temp_dir(tag);
            let db0 = if stateless_source {
                open_stateless(&tmp.0, "src0_stateless")
            } else {
                TrajectDb::open(DbConfig::new(tmp.0.join("src0_local"))).expect("open src0")
            };
            let db1 = TrajectDb::open(DbConfig::new(tmp.0.join("src1_local"))).expect("open src1");
            let db2 = if stateless_spare {
                open_stateless(&tmp.0, "spare_stateless")
            } else {
                TrajectDb::open(DbConfig::new(tmp.0.join("spare_local"))).expect("open spare")
            };

            let srv0 = spawn_server(db0, "127.0.0.1:0", 2).expect("spawn src0");
            let srv1 = spawn_server(db1, "127.0.0.1:0", 2).expect("spawn src1");
            let srv2 = spawn_server(db2, "127.0.0.1:0", 2).expect("spawn spare");

            let seed = parse_shard_spec(&format!("0=http://{},1=http://{}", srv0.addr, srv1.addr))
                .expect("seed ring");
            let spare = format!("http://{}", srv2.addr);
            let state = tmp.0.join("coord_state");
            // Set a low max_spans limit so background skew evaluation runs immediately and would
            // pause/split if the stateless check did not refuse before pausing traffic.
            let (cfg, ring) = configured(&state, &seed, &spare, Some(5));
            let coord = spawn_coordinator_with_config(ring, cfg).expect("spawn coordinator");

            let mut trace_ids = Vec::with_capacity(40);
            let mut items = Vec::with_capacity(40);
            for i in 0u64..40 {
                let tid = TraceId::new_random().to_hex();
                let sid = SpanId::new_random().to_hex();
                items.push(format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"as-stateless-{i}","start_ns":{},"end_ns":{}}}"#,
                    1_785_000_000_000_000_000u64 + i,
                    1_785_000_000_000_000_100u64 + i,
                ));
                trace_ids.push(tid);
            }
            let batch_body = format!(r#"{{"spans":[{}]}}"#, items.join(","));
            let (ingest_st, ingest_resp) =
                http(&coord.addr, "POST", "/api/v1/spans/batch", &batch_body);
            assert!(
                (200..300).contains(&ingest_st),
                "{tag}: batch ingest failed {ingest_st}: {ingest_resp}"
            );

            // Wait across multiple background probe intervals (200 ms each) and confirm the worker
            // neither pauses traffic nor executes a split.
            for _ in 0..4 {
                thread::sleep(Duration::from_millis(150));
                assert_eq!(
                    coordinator_count(&coord.addr),
                    Some(40),
                    "{tag}: reads must stay served without pausing for a refused split"
                );
                assert_eq!(
                    topology_shards(&coord.addr),
                    2,
                    "{tag}: topology must not expand"
                );
            }

            let manual_body = format!(
                r#"{{"shard_id":2,"endpoints":["{spare}"],"prune_source":true}}"#
            );
            let (st, body) = http(&coord.addr, "POST", "/api/v1/cluster/rebalance", &manual_body);
            assert_eq!(
                st, 400,
                "{tag}: manual split must be refused with HTTP 400, got {st}: {body}"
            );
            assert!(
                body.contains("--stateless-s3")
                    && body.contains(&format!("shard {expected_shard}")),
                "{tag}: refusal must mention --stateless-s3 and shard {expected_shard}: {body}"
            );

            let status = get_json(&coord.addr, "/api/v1/cluster/rebalance/status");
            assert_eq!(
                status.get("phase").and_then(|p| p.as_str()),
                Some("IDLE"),
                "{tag}: split status must remain IDLE: {status:?}"
            );
            assert_eq!(
                topology_shards(&coord.addr),
                2,
                "{tag}: ring must stay at 2 shards"
            );
            assert_eq!(
                coordinator_count(&coord.addr),
                Some(40),
                "{tag}: span count intact"
            );
            for tid in &trace_ids {
                let (t_st, t_body) =
                    http(&coord.addr, "GET", &format!("/api/v1/traces/{tid}"), "");
                assert_eq!(
                    t_st, 200,
                    "{tag}: trace {tid} must remain readable: {t_body}"
                );
            }

            coord.stop();
            srv0.stop();
            srv1.stop();
            srv2.stop();
        };

    run_scenario("stateless_source", true, false, 0);
    run_scenario("stateless_spare", false, true, 2);
}

#[test]
fn automatic_split_idle_cluster_sends_no_stateless_queries_across_ten_ticks() {
    use std::io::BufRead;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;

    let tmp = temp_dir("idle_no_sql_queries");
    let dbs: Vec<TrajectDb> = (0..3)
        .map(|i| {
            TrajectDb::open(DbConfig::new(tmp.0.join(format!("shard_{i}")))).expect("open shard")
        })
        .collect();
    // Seed a handful of spans directly on shard 0, well below max_spans so no split is needed.
    dbs[0]
        .ingest_spans((0..10).map(span).collect())
        .expect("seed spans");
    let servers: Vec<_> = dbs
        .iter()
        .map(|db| spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn shard"))
        .collect();

    let stop = Arc::new(AtomicBool::new(false));
    let stats_hits = Arc::new(AtomicUsize::new(0));
    let query_hits = Arc::new(AtomicUsize::new(0));
    let mut proxy_addrs = Vec::with_capacity(3);
    let mut proxy_threads = Vec::with_capacity(3);

    for (idx, srv) in servers.iter().enumerate() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind proxy");
        let addr = listener.local_addr().expect("proxy addr").to_string();
        listener.set_nonblocking(true).expect("nonblocking");
        proxy_addrs.push(addr);
        let backend = srv.addr.to_string();
        let stop_bg = Arc::clone(&stop);
        let stats_bg = Arc::clone(&stats_hits);
        let query_bg = Arc::clone(&query_hits);
        proxy_threads.push(thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                let Ok((mut client, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                let backend = backend.clone();
                let stats_c = Arc::clone(&stats_bg);
                let query_c = Arc::clone(&query_bg);
                thread::spawn(move || {
                    let _ = client.set_nonblocking(false);
                    let _ = client.set_read_timeout(Some(Duration::from_secs(10)));
                    let mut reader = std::io::BufReader::new(match client.try_clone() {
                        Ok(c) => c,
                        Err(_) => return,
                    });
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                        return;
                    }
                    let mut headers = Vec::new();
                    let mut content_len = 0usize;
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0
                            || line == "\r\n"
                            || line == "\n"
                        {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                        headers.push(line);
                    }
                    let mut body = vec![0u8; content_len];
                    if content_len > 0 && std::io::Read::read_exact(&mut reader, &mut body).is_err() {
                        return;
                    }
                    if idx == 0 && req_line.contains("/api/v1/stats") {
                        stats_c.fetch_add(1, Ordering::AcqRel);
                    }
                    if req_line.contains("/api/v1/query") {
                        query_c.fetch_add(1, Ordering::AcqRel);
                    }
                    let Ok(mut up) = TcpStream::connect(&backend) else {
                        return;
                    };
                    let _ = up.set_read_timeout(Some(Duration::from_secs(10)));
                    let _ = up.write_all(req_line.as_bytes());
                    for h in &headers {
                        if h.to_ascii_lowercase().starts_with("connection:") {
                            continue;
                        }
                        let _ = up.write_all(h.as_bytes());
                    }
                    let _ = up.write_all(b"Connection: close\r\n\r\n");
                    if !body.is_empty() {
                        let _ = up.write_all(&body);
                    }
                    let mut resp = Vec::new();
                    let _ = up.read_to_end(&mut resp);
                    let _ = client.write_all(&resp);
                });
            }
        }));
    }

    let seed = parse_shard_spec(&format!(
        "0=http://{},1=http://{}",
        proxy_addrs[0], proxy_addrs[1]
    ))
    .expect("seed ring");
    let spare = format!("http://{}", proxy_addrs[2]);
    let state = tmp.0.join("coord_state");
    let mut cfg = CoordinatorConfig::new("127.0.0.1:0").with_state_dir(&state);
    cfg.health_probe_interval_ms = 50;
    let (cfg, ring) = cfg
        .configure_automatic_split(seed, Some(&spare), Some(10_000), None)
        .expect("configure automatic split");
    let coord = spawn_coordinator_with_config(ring, cfg).expect("spawn coordinator");

    let deadline = Instant::now() + Duration::from_secs(10);
    while stats_hits.load(Ordering::Acquire) < 10 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(25));
    }
    let observed_ticks = stats_hits.load(Ordering::Acquire);
    let observed_queries = query_hits.load(Ordering::Acquire);
    assert!(
        observed_ticks >= 10,
        "expected at least 10 automatic-split stats ticks, saw {observed_ticks}"
    );
    assert_eq!(
        observed_queries, 0,
        "healthy cluster without a split must send zero /api/v1/query requests across {observed_ticks} ticks"
    );
    assert_eq!(topology_shards(&coord.addr), 2);

    stop.store(true, Ordering::Release);
    coord.stop();
    for t in proxy_threads {
        let _ = t.join();
    }
    for s in servers {
        s.stop();
    }
}

#[test]
fn automatic_split_manual_refusal_for_stateless_spare_does_not_pause_traffic() {
    use std::io::BufRead;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use trajectdb::storage::object_store::InMemoryObjectStore;
    use trajectdb::storage::stateless_ingest::{StatelessS3Config, StatelessS3ServerEngine};

    let tmp = temp_dir("manual_stateless_no_pause");
    let db0 = TrajectDb::open(DbConfig::new(tmp.0.join("src0_local"))).expect("open src0");
    let db1 = TrajectDb::open(DbConfig::new(tmp.0.join("src1_local"))).expect("open src1");
    let mut db2 = TrajectDb::open(DbConfig::new(tmp.0.join("spare_stateless"))).expect("open spare");
    let store2 = Arc::new(InMemoryObjectStore::new());
    let cfg2 = StatelessS3Config::new("spare_stateless", tmp.0.join("spare_stateless_cache"));
    let eng2 = Arc::new(StatelessS3ServerEngine::new(store2, cfg2, None).expect("s3 engine"));
    db2.attach_stateless_s3(eng2);

    let srv0 = spawn_server(db0, "127.0.0.1:0", 4).expect("spawn src0");
    let srv1 = spawn_server(db1, "127.0.0.1:0", 4).expect("spawn src1");
    let srv2 = spawn_server(db2, "127.0.0.1:0", 4).expect("spawn spare");

    // Front shard 0 with a proxy that holds the tagged long query until released, while letting
    // every other request (stats, stateless_s3 check, reads, writes) pass through immediately.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind proxy");
    let proxy_addr = listener.local_addr().expect("proxy addr").to_string();
    listener.set_nonblocking(true).expect("nonblocking");
    let backend0 = srv0.addr.to_string();
    let stop_proxy = Arc::new(AtomicBool::new(false));
    let long_query_entered = Arc::new(AtomicBool::new(false));
    let release_long_query = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop_proxy);
    let entered_bg = Arc::clone(&long_query_entered);
    let release_bg = Arc::clone(&release_long_query);

    let proxy_thread = thread::spawn(move || {
        while !stop_bg.load(Ordering::Acquire) {
            let Ok((mut client, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(5));
                continue;
            };
            let backend = backend0.clone();
            let entered = Arc::clone(&entered_bg);
            let release = Arc::clone(&release_bg);
            let stop_c = Arc::clone(&stop_bg);
            thread::spawn(move || {
                let _ = client.set_nonblocking(false);
                let _ = client.set_read_timeout(Some(Duration::from_secs(15)));
                let mut reader = std::io::BufReader::new(match client.try_clone() {
                    Ok(c) => c,
                    Err(_) => return,
                });
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    return;
                }
                let mut headers = Vec::new();
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0
                        || line == "\r\n"
                        || line == "\n"
                    {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                    headers.push(line);
                }
                let mut body = vec![0u8; content_len];
                if content_len > 0 && std::io::Read::read_exact(&mut reader, &mut body).is_err() {
                    return;
                }
                if req_line.contains("/api/v1/query")
                    && String::from_utf8_lossy(&body).contains("long_query_hold_marker")
                {
                    entered.store(true, Ordering::Release);
                    let hold_deadline = Instant::now() + Duration::from_secs(15);
                    while !release.load(Ordering::Acquire)
                        && !stop_c.load(Ordering::Acquire)
                        && Instant::now() < hold_deadline
                    {
                        thread::sleep(Duration::from_millis(10));
                    }
                }
                let Ok(mut up) = TcpStream::connect(&backend) else {
                    return;
                };
                let _ = up.set_read_timeout(Some(Duration::from_secs(15)));
                let _ = up.write_all(req_line.as_bytes());
                for h in &headers {
                    if h.to_ascii_lowercase().starts_with("connection:") {
                        continue;
                    }
                    let _ = up.write_all(h.as_bytes());
                }
                let _ = up.write_all(b"Connection: close\r\n\r\n");
                if !body.is_empty() {
                    let _ = up.write_all(&body);
                }
                let mut resp = Vec::new();
                let _ = up.read_to_end(&mut resp);
                let _ = client.write_all(&resp);
            });
        }
    });

    let seed = parse_shard_spec(&format!("0=http://{proxy_addr},1=http://{}", srv1.addr))
        .expect("seed ring");
    let spare = format!("http://{}", srv2.addr);
    let state = tmp.0.join("coord_state");
    let (cfg, ring) = configured(&state, &seed, &spare, Some(10_000));
    let coord = spawn_coordinator_with_config(ring, cfg).expect("spawn coordinator");

    // Seed 20 spans through the coordinator.
    let items: Vec<String> = (0u64..20)
        .map(|i| {
            format!(
                r#"{{"trace_id":"{}","span_id":"{}","name":"live-op-{i}","start_ns":{},"end_ns":{}}}"#,
                TraceId::new_random().to_hex(),
                SpanId::new_random().to_hex(),
                1_786_000_000_000_000_000u64 + i,
                1_786_000_000_000_000_100u64 + i,
            )
        })
        .collect();
    let (st_ing, resp_ing) = http(
        &coord.addr,
        "POST",
        "/api/v1/spans/batch",
        &format!(r#"{{"spans":[{}]}}"#, items.join(",")),
    );
    assert!((200..300).contains(&st_ing), "seed batch failed {st_ing}: {resp_ing}");

    // Launch a long-running query that holds the coordinator traffic read guard.
    let coord_addr = coord.addr.to_string();
    let long_query_handle = thread::spawn(move || {
        http(
            &coord_addr,
            "POST",
            "/api/v1/query",
            r#"{"query":"SELECT count() AS c FROM spans WHERE name = 'long_query_hold_marker'"}"#,
        )
    });

    let wait_deadline = Instant::now() + Duration::from_secs(5);
    while !long_query_entered.load(Ordering::Acquire) && Instant::now() < wait_deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        long_query_entered.load(Ordering::Acquire),
        "long query must reach shard 0 proxy before manual split request"
    );

    // While the long query is still in flight, send a manual split request for the stateless spare.
    // It must refuse immediately with HTTP 400 without pausing coordinator traffic or waiting for
    // the long query to drain.
    let manual_body = format!(r#"{{"shard_id":2,"endpoints":["{spare}"],"prune_source":true}}"#);
    let manual_start = Instant::now();
    let (m_st, m_body) = http(&coord.addr, "POST", "/api/v1/cluster/rebalance", &manual_body);
    assert_eq!(
        m_st, 400,
        "manual split for stateless spare must refuse with HTTP 400 while long query runs, got {m_st}: {m_body}"
    );
    assert!(
        m_body.contains("--stateless-s3") && m_body.contains("shard 2"),
        "refusal must mention --stateless-s3 and shard 2: {m_body}"
    );
    assert!(
        manual_start.elapsed() < Duration::from_secs(5),
        "manual refusal must not block on the in-flight long query (took {:?})",
        manual_start.elapsed()
    );

    // Other reads and writes must continue without receiving 503 while the long query is still held.
    assert_eq!(
        coordinator_count(&coord.addr),
        Some(20),
        "reads must continue without pausing during manual stateless refusal"
    );
    let extra_span = format!(
        r#"{{"spans":[{{"trace_id":"{}","span_id":"{}","name":"concurrent-write","start_ns":1786000000000001000,"end_ns":1786000000000001100}}]}}"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex(),
    );
    let (w_st, w_body) = http(&coord.addr, "POST", "/api/v1/spans/batch", &extra_span);
    assert!(
        (200..300).contains(&w_st),
        "writes must continue without pausing while long query runs: {w_st}: {w_body}"
    );
    assert_eq!(
        coordinator_count(&coord.addr),
        Some(21),
        "count must reflect concurrent write without pausing"
    );

    // Release the long query and verify it completes cleanly with HTTP 200.
    release_long_query.store(true, Ordering::Release);
    let (lq_st, lq_body) = long_query_handle.join().expect("join long query");
    assert_eq!(
        lq_st, 200,
        "in-flight long query must complete cleanly with HTTP 200: {lq_body}"
    );
    assert_eq!(topology_shards(&coord.addr), 2);
    let status = get_json(&coord.addr, "/api/v1/cluster/rebalance/status");
    assert_eq!(
        status.get("phase").and_then(|p| p.as_str()),
        Some("IDLE"),
        "status must remain IDLE: {status:?}"
    );

    stop_proxy.store(true, Ordering::Release);
    coord.stop();
    let _ = proxy_thread.join();
    srv0.stop();
    srv1.stop();
    srv2.stop();
}
