//! E2E regression tests verifying that routine `OPTIMIZE TABLE spans` and background
//! tenant compaction make steady progress, keep segment count bounded, and preserve
//! 100% of winning LWW versions and tombstones under continuous LWW update traffic.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::server::http::spawn_server;
use trajectdb::storage::compactor::AutoTenantCompactorConfig;
use trajectdb::{DbConfig, TraceId, TrajectDb};

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}-{}", TraceId::new_random().to_hex()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct HttpResp {
    status: u16,
    body: String,
}

fn decode_chunked_body(mut data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    while let Some(pos) = data.windows(2).position(|w| w == b"\r\n") {
        let sz_str = std::str::from_utf8(&data[..pos])
            .map_err(|e| e.to_string())?
            .trim();
        let sz_hex = sz_str.split(';').next().unwrap_or(sz_str).trim();
        let sz = usize::from_str_radix(sz_hex, 16).map_err(|e| e.to_string())?;
        data = &data[pos + 2..];
        if sz == 0 {
            break;
        }
        if data.len() < sz {
            return Err("truncated chunked body".into());
        }
        out.extend_from_slice(&data[..sz]);
        data = &data[sz..];
        if data.starts_with(b"\r\n") {
            data = &data[2..];
        }
    }
    Ok(out)
}

fn http_req(addr: &str, method: &str, path: &str, body: &[u8]) -> HttpResp {
    let mut stream = TcpStream::connect(addr)
        .unwrap_or_else(|e| panic!("TCP connect {addr} failed: {e}"));
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(30)))
        .expect("set write timeout");
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).expect("write HTTP head");
    if !body.is_empty() {
        stream.write_all(body).expect("write HTTP body");
    }
    stream.flush().expect("flush HTTP request");

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read HTTP response");
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("malformed HTTP response ({} bytes)", raw.len()));
    let hdr_str = String::from_utf8_lossy(&raw[..sep]);
    let mut lines = hdr_str.lines();
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or_else(|| panic!("missing HTTP status line: {hdr_str}"));
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("transfer-encoding")
            && v.to_ascii_lowercase().contains("chunked")
        {
            is_chunked = true;
        }
    }
    let body_bytes = &raw[sep + 4..];
    let decoded = if is_chunked {
        decode_chunked_body(body_bytes).expect("decode chunked body")
    } else {
        body_bytes.to_vec()
    };
    HttpResp {
        status,
        body: String::from_utf8_lossy(&decoded).to_string(),
    }
}

fn parse_prom_gauge(metrics_text: &str, metric_name: &str) -> Option<u64> {
    for line in metrics_text.lines() {
        let t = line.trim();
        if t.starts_with('#') || t.is_empty() {
            continue;
        }
        if let Some(rest) = t.strip_prefix(metric_name)
            && rest.starts_with(' ')
            && let Ok(v) = rest.trim().parse::<f64>()
        {
            return Some(v as u64);
        }
    }
    None
}

fn read_columnar_segments_metric(addr: &str) -> u64 {
    let resp = http_req(addr, "GET", "/metrics", b"");
    assert_eq!(resp.status, 200, "GET /metrics failed: {}", resp.body);
    parse_prom_gauge(&resp.body, "trajectdb_columnar_segments")
        .expect("trajectdb_columnar_segments missing from /metrics")
}

fn span_json_row(key: usize, version: i64, deleted: bool) -> String {
    let id = (key + 1) as u64;
    let tid = format!("{id:032x}");
    let sid = format!("{id:016x}");
    let start_ns = 1_740_000_000_000_000_000u64 + id * 1_000_000 + (version as u64) * 10;
    let end_ns = start_ns + 50_000;
    let proj = format!("proj_{}", key % 4);
    let org = format!("org_{}", key % 3);
    if deleted {
        format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"k{key}_del_v{version}","kind":"Llm","provider":"openai","model":"gpt-4o","user_id":"user_{}","start_ns":{start_ns},"end_ns":{end_ns},"attributes":{{"_version":{version},"is_deleted":true,"project_id":"{proj}","org_id":"{org}"}}}}"#,
            key % 16
        )
    } else {
        format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"k{key}_v{version}","kind":"Llm","provider":"openai","model":"gpt-4o","user_id":"user_{}","start_ns":{start_ns},"end_ns":{end_ns},"attributes":{{"_version":{version},"project_id":"{proj}","org_id":"{org}"}}}}"#,
            key % 16
        )
    }
}

fn next_rand(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

fn verify_all_lww_winners(db: &TrajectDb, expected_versions: &[i64], deleted_keys: &HashSet<usize>) {
    let expected_live = expected_versions.len() - deleted_keys.len();
    let res = db
        .query("SELECT span_id, name, attributes FROM spans LIMIT 10000")
        .expect("query all spans");
    assert_eq!(
        res.rows.len(),
        expected_live,
        "expected {expected_live} live spans after LWW updates, got {}",
        res.rows.len()
    );
    let mut seen: HashMap<String, (String, i64)> = HashMap::with_capacity(res.rows.len());
    for row in res.rows {
        let sid = row[0].as_str().expect("span_id string").to_owned();
        let name = row[1].as_str().expect("name string").to_owned();
        let attrs = row[2].as_object().expect("attributes object");
        let ver = attrs
            .get("_version")
            .and_then(|v| v.as_i64())
            .expect("_version int");
        let prev = seen.insert(sid.clone(), (name, ver));
        assert!(prev.is_none(), "duplicate span_id {sid} returned by query");
    }
    for (key, &expected_ver) in expected_versions.iter().enumerate() {
        let sid = format!("{:016x}", (key + 1) as u64);
        if deleted_keys.contains(&key) {
            assert!(
                !seen.contains_key(&sid),
                "tombstoned key {key} ({sid}) resurrected"
            );
            continue;
        }
        let (name, got_ver) = seen
            .get(&sid)
            .unwrap_or_else(|| panic!("missing key {key} ({sid}) after compaction"));
        let expected_name = format!("k{key}_v{expected_ver}");
        assert_eq!(
            *got_ver, expected_ver,
            "key {key} ({sid}) lost LWW winner: expected v{expected_ver}, got v{got_ver}"
        );
        assert_eq!(
            name, &expected_name,
            "key {key} ({sid}) name mismatch: expected {expected_name}, got {name}"
        );
    }
}

fn run_steady_lww_update_optimize_workload(
    total_keys: usize,
    duration: Duration,
    optimize_interval: Duration,
    min_optimize_attempts: usize,
) {
    let tmp = TempDir::new("optimize-lww-updates");
    let mut cfg = DbConfig::new(&tmp.0);
    cfg.auto_sketch_embeddings = false;
    cfg.auto_tenant_compaction.enabled = false;
    let db = TrajectDb::open(cfg.clone()).expect("open db");
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn HTTP server");
    let addr = srv.addr.clone();

    // 1. Seed `total_keys` spans via ClickHouse HTTP JSONEachRow and flush into 1 segment.
    let expected_versions = vec![1i64; total_keys];
    for chunk_start in (0..total_keys).step_by(500) {
        let chunk_end = (chunk_start + 500).min(total_keys);
        let mut body = String::from("INSERT INTO spans FORMAT JSONEachRow\n");
        for key in chunk_start..chunk_end {
            body.push_str(&span_json_row(key, 1, false));
            body.push('\n');
        }
        let resp = http_req(&addr, "POST", "/", body.as_bytes());
        assert_eq!(resp.status, 200, "seed insert failed: {}", resp.body);
    }
    db.flush().expect("initial flush");
    assert_eq!(read_columnar_segments_metric(&addr), 1);

    // 2. Start steady LWW updater: 4 random existing span keys per request at up to 80 req/s (~320 rows/s).
    let stop = Arc::new(AtomicBool::new(false));
    let writer_stop = Arc::clone(&stop);
    let writer_addr = addr.clone();
    let writer = thread::spawn(move || {
        let mut versions = expected_versions;
        let mut rng = 0x5EED_CAFE_1234_5678u64;
        let mut requests = 0usize;
        let mut errors = Vec::new();
        let target_interval = Duration::from_micros(12_500);
        while !writer_stop.load(Ordering::Relaxed) {
            let tick_start = Instant::now();
            let mut chosen = [0usize; 4];
            let mut count = 0usize;
            while count < 4 {
                let candidate = (next_rand(&mut rng) as usize) % total_keys;
                if !chosen[..count].contains(&candidate) {
                    chosen[count] = candidate;
                    count += 1;
                }
            }
            let mut body = String::from("INSERT INTO spans FORMAT JSONEachRow\n");
            for &key in &chosen {
                let next_ver = versions[key] + 1;
                body.push_str(&span_json_row(key, next_ver, false));
                body.push('\n');
            }
            let resp = http_req(&writer_addr, "POST", "/", body.as_bytes());
            if resp.status == 200 {
                for &key in &chosen {
                    versions[key] += 1;
                }
                requests += 1;
            } else {
                errors.push(format!("status {}: {}", resp.status, resp.body));
            }
            if let Some(rem) = target_interval.checked_sub(tick_start.elapsed()) {
                thread::sleep(rem);
            }
        }
        (versions, requests, errors)
    });

    // 3. Periodically send `OPTIMIZE TABLE spans` over ClickHouse HTTP and sample segment count.
    let deadline = Instant::now() + duration;
    let mut optimize_attempts = 0usize;
    let mut optimize_successes = 0usize;
    let mut optimize_errors: Vec<String> = Vec::new();
    let mut max_segments_after_optimize = 0u64;
    let mut last_segments = 1u64;

    while Instant::now() < deadline || optimize_attempts < min_optimize_attempts {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let wait = if remaining.is_zero() {
            Duration::from_millis(250)
        } else {
            optimize_interval.min(remaining)
        };
        thread::sleep(wait);
        let resp = http_req(&addr, "POST", "/", b"OPTIMIZE TABLE spans");
        optimize_attempts += 1;
        if resp.status == 200 {
            optimize_successes += 1;
        } else {
            optimize_errors.push(format!("attempt {optimize_attempts}: {} {}", resp.status, resp.body));
        }
        last_segments = read_columnar_segments_metric(&addr);
        max_segments_after_optimize = max_segments_after_optimize.max(last_segments);
        if Instant::now() >= deadline && optimize_attempts >= min_optimize_attempts {
            break;
        }
    }

    stop.store(true, Ordering::Relaxed);
    let (final_versions, writer_requests, writer_errors) = writer.join().expect("join writer");

    assert!(
        writer_errors.is_empty(),
        "writer encountered errors: {:?}",
        &writer_errors[..writer_errors.len().min(5)]
    );
    assert!(
        writer_requests >= 20,
        "expected steady writer traffic, got only {writer_requests} requests"
    );
    assert!(
        optimize_attempts >= min_optimize_attempts,
        "expected at least {min_optimize_attempts} OPTIMIZE attempts, got {optimize_attempts}"
    );
    assert!(
        optimize_successes * 4 >= optimize_attempts * 3,
        "routine OPTIMIZE TABLE spans starved under LWW updates: {optimize_successes}/{optimize_attempts} succeeded (last_segments={last_segments}, max_segments={max_segments_after_optimize}, errors={optimize_errors:?})"
    );
    assert!(
        last_segments <= 4,
        "segment count grew unbounded under steady LWW updates: last_segments={last_segments}, max_segments={max_segments_after_optimize} ({optimize_successes}/{optimize_attempts} OPTIMIZE succeeded)"
    );

    // 4. Verify 100% of latest LWW winners are read back intact before and after reopen.
    let no_deletes = HashSet::new();
    verify_all_lww_winners(&db, &final_versions, &no_deletes);

    srv.stop();
    drop(db);

    let reopened = TrajectDb::open(cfg).expect("reopen db");
    verify_all_lww_winners(&reopened, &final_versions, &no_deletes);
}

#[test]
fn optimize_spans_succeeds_and_bounds_segments_under_steady_lww_updates() {
    run_steady_lww_update_optimize_workload(
        2_000,
        Duration::from_secs(9),
        Duration::from_millis(1_200),
        6,
    );
}

#[test]
fn optimize_spans_preserves_lww_tombstones_and_background_compaction_under_updates() {
    let tmp = TempDir::new("optimize-lww-tombstones-bg");
    let mut cfg = DbConfig::new(&tmp.0);
    cfg.auto_sketch_embeddings = false;
    cfg.auto_tenant_compaction = AutoTenantCompactorConfig::default()
        .with_check_interval(Duration::from_secs(120))
        .with_min_mixed_segments(2)
        .with_tenant_split_threshold_rows(128);
    let db = TrajectDb::open(cfg.clone()).expect("open db");
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn HTTP server");
    let addr = srv.addr.clone();

    let total_keys = 400usize;
    let expected_versions = vec![1i64; total_keys];
    // Seed 2 mixed-tenant segments so AutoTenantCompactor has work to repack.
    for half in [0..200, 200..400] {
        let mut body = String::from("INSERT INTO spans FORMAT JSONEachRow\n");
        for key in half {
            body.push_str(&span_json_row(key, 1, false));
            body.push('\n');
        }
        let resp = http_req(&addr, "POST", "/", body.as_bytes());
        assert_eq!(resp.status, 200, "seed insert failed: {}", resp.body);
        db.flush().expect("flush seed half");
    }
    assert_eq!(read_columnar_segments_metric(&addr), 2);

    let stop = Arc::new(AtomicBool::new(false));
    let writer_stop = Arc::clone(&stop);
    let writer_addr = addr.clone();
    let writer = thread::spawn(move || {
        let mut versions = expected_versions;
        let mut deleted = HashSet::new();
        let mut rng = 0x1337_BEEF_9988_7766u64;
        let mut requests = 0usize;
        while !writer_stop.load(Ordering::Relaxed) {
            let mut chosen = [0usize; 4];
            let mut count = 0usize;
            while count < 4 {
                let candidate = (next_rand(&mut rng) as usize) % total_keys;
                if !deleted.contains(&candidate) && !chosen[..count].contains(&candidate) {
                    chosen[count] = candidate;
                    count += 1;
                }
            }
            let mut body = String::from("INSERT INTO spans FORMAT JSONEachRow\n");
            let mut tomb_keys = Vec::new();
            for (idx, &key) in chosen.iter().enumerate() {
                let next_ver = versions[key] + 1;
                // Delete a bounded subset of keys via LWW tombstones while updating live keys.
                let is_tomb = idx == 0 && deleted.len() < 40 && requests.is_multiple_of(4);
                body.push_str(&span_json_row(key, next_ver, is_tomb));
                body.push('\n');
                if is_tomb {
                    tomb_keys.push(key);
                }
            }
            let resp = http_req(&writer_addr, "POST", "/", body.as_bytes());
            assert_eq!(resp.status, 200, "update failed: {}", resp.body);
            for &key in &chosen {
                versions[key] += 1;
            }
            for tk in tomb_keys {
                deleted.insert(tk);
            }
            requests += 1;
            thread::sleep(Duration::from_millis(8));
        }
        (versions, deleted, requests)
    });

    // Trigger background tenant-partitioned compaction while steady LWW updates run.
    thread::sleep(Duration::from_millis(120));
    assert!(
        db.trigger_auto_tenant_compaction_and_wait(Duration::from_secs(15)),
        "auto-tenant compactor did not finish"
    );
    let stats = db
        .auto_tenant_compactor_stats()
        .expect("auto-tenant compactor stats");
    assert!(
        stats.segments_repacked >= 2,
        "background tenant compaction failed to commit under steady LWW updates: {stats:?}"
    );

    // Also run routine OPTIMIZE TABLE spans while updates and tombstones keep arriving.
    let mut opt_ok = 0usize;
    for _ in 0..4 {
        thread::sleep(Duration::from_millis(250));
        let resp = http_req(&addr, "POST", "/", b"OPTIMIZE TABLE spans");
        if resp.status == 200 {
            opt_ok += 1;
        }
    }
    let segs_after = read_columnar_segments_metric(&addr);

    stop.store(true, Ordering::Relaxed);
    let (final_versions, deleted_keys, writer_requests) = writer.join().expect("join writer");
    assert!(writer_requests >= 10);
    assert!(
        opt_ok >= 3,
        "expected >= 3/4 OPTIMIZE calls to succeed under mixed LWW updates + tombstones, got {opt_ok}/4"
    );
    assert!(
        segs_after <= 4,
        "expected <= 4 segments after OPTIMIZE under mixed updates + tombstones, got {segs_after}"
    );

    verify_all_lww_winners(&db, &final_versions, &deleted_keys);
    srv.stop();
    drop(db);

    let reopened = TrajectDb::open(cfg).expect("reopen db");
    verify_all_lww_winners(&reopened, &final_versions, &deleted_keys);
}

#[test]
#[ignore = "60s steady-load soak repro; run explicitly with --ignored"]
fn optimize_spans_60s_repro_under_steady_lww_updates() {
    run_steady_lww_update_optimize_workload(
        2_000,
        Duration::from_secs(60),
        Duration::from_secs(3),
        18,
    );
}
