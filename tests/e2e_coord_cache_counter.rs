//! E2E test: `trajectdb_coordinator_query_cache_hits_total` accurately tracks
//! `CoordQueryCache` hits (0 when disabled by default, +1 on repeated cacheable SELECT when
//! `--coord-query-cache` is enabled, and 0 when queries include a per-query nonce).

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tdb_coord_{tag}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn http_req(addr: &str, method: &str, path: &str, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).unwrap();
    let status = resp
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let out = resp.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
    (status, out)
}

fn wait_ready(addr: &str) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if let Ok(mut s) = TcpStream::connect(addr) {
            let _ = s.write_all(
                format!("GET /health HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            );
            let mut buf = String::new();
            if s.read_to_string(&mut buf).is_ok() && buf.contains(" 200 ") {
                return;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for {addr}");
}

fn parse_metric(metrics: &str, key: &str) -> u64 {
    for line in metrics.lines() {
        if let Some(rest) = line.strip_prefix(&format!("{key} ")) {
            return rest.trim().parse::<u64>().unwrap();
        }
    }
    panic!("missing metric {key} in:\n{metrics}");
}

#[test]
fn coordinator_query_cache_hits_counter() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let shard_dir = make_temp_dir("shard0");
    let shard_port = free_port();
    let shard_addr = format!("127.0.0.1:{shard_port}");

    let _shard = ChildGuard(
        Command::new(bin)
            .args([
                "serve",
                "--data",
                shard_dir.to_str().unwrap(),
                "--bind",
                &shard_addr,
                "--wal-fsync-every",
                "0",
                "--disable-query-cache",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_ready(&shard_addr);

    // Seed one span via coordinator
    let c_off_addr = format!("127.0.0.1:{}", free_port());
    let shards_spec = format!("0=http://{shard_addr}");
    let _coord_off = ChildGuard(
        Command::new(bin)
            .args(["coordinator", "--bind", &c_off_addr, "--shards", &shards_spec])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_ready(&c_off_addr);

    let (st, body) = http_req(
        &c_off_addr,
        "POST",
        "/api/v1/spans",
        r#"[{"trace_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","span_id":"bbbbbbbbbbbbbbbb","tenant_id":"t1","operation_name":"op","start_time_ns":1000,"duration_ns":100}]"#,
    );
    assert!(
        matches!(st, 200..=202),
        "ingest failed: {st} {body}"
    );

    // 1. Default coordinator (cache disabled): repeated SELECT leaves cache hits at 0.
    let (st, m0) = http_req(&c_off_addr, "GET", "/metrics", "");
    assert_eq!(st, 200);
    let hits_off_0 = parse_metric(&m0, "trajectdb_coordinator_query_cache_hits_total");
    let (s1, b1) = http_req(
        &c_off_addr,
        "POST",
        "/api/v1/query",
        r#"{"sql":"SELECT COUNT(*) AS c FROM spans"}"#,
    );
    assert_eq!(s1, 200, "query 1 failed: {b1}");
    let (s2, b2) = http_req(
        &c_off_addr,
        "POST",
        "/api/v1/query",
        r#"{"sql":"SELECT COUNT(*) AS c FROM spans"}"#,
    );
    assert_eq!(s2, 200, "query 2 failed: {b2}");
    let (st, m1) = http_req(&c_off_addr, "GET", "/metrics", "");
    assert_eq!(st, 200);
    let hits_off_1 = parse_metric(&m1, "trajectdb_coordinator_query_cache_hits_total");
    assert_eq!(
        hits_off_1 - hits_off_0,
        0,
        "default coordinator must report 0 CoordQueryCache hits"
    );
    drop(_coord_off);

    // 2. Coordinator with --coord-query-cache: repeated SELECT increments hits by 1,
    //    while unique nonce queries circumvention the cache and keep hits unchanged.
    let c_on_addr = format!("127.0.0.1:{}", free_port());
    let _coord_on = ChildGuard(
        Command::new(bin)
            .args([
                "coordinator",
                "--bind",
                &c_on_addr,
                "--shards",
                &shards_spec,
                "--coord-query-cache",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_ready(&c_on_addr);

    let (s1, b1) = http_req(
        &c_on_addr,
        "POST",
        "/api/v1/query",
        r#"{"sql":"SELECT COUNT(*) AS c FROM spans"}"#,
    );
    assert_eq!(s1, 200, "cached-on query 1 failed: {b1}");
    let (s2, b2) = http_req(
        &c_on_addr,
        "POST",
        "/api/v1/query",
        r#"{"sql":"SELECT COUNT(*) AS c FROM spans"}"#,
    );
    assert_eq!(s2, 200, "cached-on query 2 failed: {b2}");
    let (st, m2) = http_req(&c_on_addr, "GET", "/metrics", "");
    assert_eq!(st, 200);
    let hits_on_after_dup = parse_metric(&m2, "trajectdb_coordinator_query_cache_hits_total");
    assert_eq!(
        hits_on_after_dup, 1,
        "repeated cacheable SELECT with --coord-query-cache must increment hit counter to 1"
    );

    // Nonce-tagged queries circumvention the result cache even when --coord-query-cache is enabled.
    let (s3, _) = http_req(
        &c_on_addr,
        "POST",
        "/api/v1/query",
        r#"{"sql":"SELECT COUNT(*) AS c FROM spans /* nonce_1 */"}"#,
    );
    assert_eq!(s3, 200);
    let (s4, _) = http_req(
        &c_on_addr,
        "POST",
        "/api/v1/query",
        r#"{"sql":"SELECT COUNT(*) AS c FROM spans /* nonce_2 */"}"#,
    );
    assert_eq!(s4, 200);
    let (st, m3) = http_req(&c_on_addr, "GET", "/metrics", "");
    assert_eq!(st, 200);
    let hits_on_after_nonce = parse_metric(&m3, "trajectdb_coordinator_query_cache_hits_total");
    assert_eq!(
        hits_on_after_nonce, hits_on_after_dup,
        "unique-nonce queries must bypass CoordQueryCache (0 additional hits)"
    );

    drop(_coord_on);
    drop(_shard);
    let _ = fs::remove_dir_all(&shard_dir);
}

/// The 200x harness's fail-closed cache-hit collector and its abort on a non-zero hit delta are
/// covered by `benchmarks/prod_200x_suite/test_bench_200x_cache_hits.py` (stdlib only, loopback
/// HTTP stubs, no TrajectDB or ClickHouse). The CI Python unittest steps do not discover tests
/// under `benchmarks/`, so this test runs that file as part of the Rust suite. A missing
/// `python3` fails the test; it is never treated as a skip.
#[test]
fn bench_200x_cache_hit_python_suite_passes() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let script = manifest_dir.join("benchmarks/prod_200x_suite/test_bench_200x_cache_hits.py");
    assert!(script.is_file(), "missing {}", script.display());
    // `-I` keeps the environment and the working directory off `sys.path`; the test file adds
    // its own directory, which is where the harness module lives.
    let output = Command::new("python3")
        .arg("-I")
        .arg(&script)
        .arg("-v")
        .current_dir(&manifest_dir)
        .output()
        .expect("run python3 benchmarks/prod_200x_suite/test_bench_200x_cache_hits.py -v");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "200x cache-hit Python suite failed ({}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
    assert!(
        !stderr.contains("skipped="),
        "200x cache-hit Python suite skipped tests:\nstderr:\n{stderr}"
    );
    // `unittest -v` names every test it ran on stderr. Require the fail-closed collector and
    // delta-abort cases by name, so a run that collects none of them cannot pass.
    for name in [
        "test_reads_coordinator_and_every_shard_replica",
        "test_shard_metrics_401_fails_closed",
        "test_coordinator_metrics_non_200_fails_closed",
        "test_missing_shard_counter_fails_closed",
        "test_missing_coordinator_counter_fails_closed",
        "test_non_numeric_counter_fails_closed",
        "test_topology_error_fails_closed",
        "test_unreachable_shard_fails_closed",
        "test_unlisted_reader_pods_require_extra_urls",
        "test_cached_phase_records_error_instead_of_zero",
        "test_coordinator_hit_aborts",
        "test_shard_hit_aborts",
        "test_offsetting_reset_aborts",
        "test_node_set_change_aborts",
        "test_reads_query_cache_hits_with_zero_values_shown",
        "test_absent_event_is_zero_but_failed_read_is_not",
        "test_clickhouse_delta_is_none_when_unread_or_reset",
        "test_per_query_windows_sum_and_fail_closed",
    ] {
        assert!(
            stderr.lines().any(|l| l.starts_with(&format!("{name} ("))),
            "200x cache-hit Python suite did not run {name}:\nstderr:\n{stderr}"
        );
    }
}
