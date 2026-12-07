//! Wave-2 E2E Tests for TrajectDB v0.9:
//! 1. Live 2-Pod Stateless S3 CLI E2E (zero local `.wal` / `.tseg` files, cross-pod SQL + SEARCH_TEXT)
//! 2. Live CLI `--clickhouse-tcp-port` E2E (native ClickHouse TCP `SELECT 1` + `INSERT` + `SELECT`)
//! 3. Cross-Tenant LWW Isolation E2E (`SpanLwwKey` prevents cross-tenant overwrite/tombstone)
//! 4. Coordinator Deterministic Score Retry (`Idempotency-Key`, 0 duplicates) & Partial-Commit Reporting

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufReader, BufWriter, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use trajectdb::cluster::coordinator::{
    parse_shard_spec, spawn_coordinator_with_config, CoordinatorApiKeyPolicy, CoordinatorConfig,
};
use trajectdb::cluster::multi_raft::{MultiRaftClusterNode, MultiRaftNodeConfig};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::engine::HttpAuthFailure;
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::security::{KmsProvider, LocalKmsProvider, RlsPolicy, RoleDef};
use trajectdb::server::clickhouse_tcp::{
    read_ch_string, read_varint, write_ch_string, write_varint, SERVER_TCP_PROTOCOL_VERSION,
};
use trajectdb::server::http::spawn_server;
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::storage::stateless_ingest::{StatelessDurability, StatelessS3Config};
use trajectdb::{DbConfig, Span, SpanId, SpanKind, SpanStatus, TraceId, TrajectDb};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v09_cli_{label}_{}_{}_{}",
        std::process::id(),
        seq,
        nanos
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Option<Child>);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn pick_free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

fn http_request(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    let mut has_ct = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-type") {
            has_ct = true;
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_ct && !body.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    stream.flush().unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, body_part) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, body_part.to_string())
}

fn wait_for_health(addr: &str, timeout: Duration) {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if let Ok(mut stream) = TcpStream::connect(addr) {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = stream.write_all(
                format!("GET /health HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            );
            let mut buf = Vec::new();
            let _ = stream.read_to_end(&mut buf);
            let s = String::from_utf8_lossy(&buf);
            if s.starts_with("HTTP/1.1 200") {
                return;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("server at {addr} did not become healthy within {timeout:?}");
}

fn collect_files_recursive(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                out.extend(collect_files_recursive(&p));
            } else {
                out.push(p);
            }
        }
    }
    out
}

fn assert_zero_local_wal_and_tseg(dir: &Path, label: &str) {
    let files = collect_files_recursive(dir);
    for p in &files {
        let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
        assert!(
            ext != "wal" && ext != "tseg" && !(fname.starts_with("wal_") && ext == "log"),
            "{label} must have ZERO local .wal / wal_*.log / .tseg files, found: {}",
            p.display()
        );
    }
}

// ============================================================================
// Test 1: Live 2-Pod Stateless S3 CLI E2E (Pod A Writer -> Shared S3 -> Pod B Reader)
// ============================================================================

#[test]
fn test_live_2_pod_stateless_s3_cli_zero_local_wal_tseg_and_search_text() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");

    // 1. Fail-fast check: `--stateless-s3` WITHOUT an object store must exit non-zero cleanly!
    let fail_dir = TempDirGuard(temp_dir("stateless_failfast"));
    let fail_out = Command::new(bin)
        .args([
            "serve",
            "--data-dir",
            fail_dir.0.to_str().unwrap(),
            "--bind",
            "127.0.0.1:0",
            "--stateless-s3",
        ])
        .output()
        .expect("spawn failfast cli");
    assert!(
        !fail_out.status.success(),
        "expected --stateless-s3 without object store to fail fast"
    );
    let stderr = String::from_utf8_lossy(&fail_out.stderr);
    assert!(
        stderr.contains("object store"),
        "expected clear object store error, got: {stderr}"
    );

    // 2. Spawn Pod A (writer) and Pod B (reader) with completely separate empty --data-dir dirs
    //    sharing ONLY --object-store-dir!
    let pod_a_dir = TempDirGuard(temp_dir("pod_a_data"));
    let pod_b_dir = TempDirGuard(temp_dir("pod_b_data"));
    let shared_s3_dir = TempDirGuard(temp_dir("shared_s3_bucket"));

    let port_a = pick_free_port();
    let port_b = pick_free_port();
    let addr_a = format!("127.0.0.1:{port_a}");
    let addr_b = format!("127.0.0.1:{port_b}");

    let _pod_a = ChildGuard(Some(
        Command::new(bin)
            .args([
                "serve",
                "--node-id",
                "pod-a-writer",
                "--data-dir",
                pod_a_dir.0.to_str().unwrap(),
                "--object-store-dir",
                shared_s3_dir.0.to_str().unwrap(),
                "--object-store-prefix",
                "e2e-stateless-v09",
                "--stateless-s3",
                "--stateless-s3-durability",
                "sync",
                "--stateless-s3-snapshot-every",
                "4",
                "--bind",
                &addr_a,
                "--scrub-interval-secs",
                "0",
            ])
            .env("TRAJECTDB_STATELESS_MANIFEST_POLL_TTL_MS", "0")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn pod A"),
    ));

    let _pod_b = ChildGuard(Some(
        Command::new(bin)
            .args([
                "serve",
                "--node-id",
                "pod-b-reader",
                "--data-dir",
                pod_b_dir.0.to_str().unwrap(),
                "--object-store-dir",
                shared_s3_dir.0.to_str().unwrap(),
                "--object-store-prefix",
                "e2e-stateless-v09",
                "--stateless-s3",
                "--stateless-s3-durability",
                "sync",
                "--stateless-s3-snapshot-every",
                "4",
                "--bind",
                &addr_b,
                "--scrub-interval-secs",
                "0",
            ])
            .env("TRAJECTDB_STATELESS_MANIFEST_POLL_TTL_MS", "0")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn pod B"),
    ));

    wait_for_health(&addr_a, Duration::from_secs(15));
    wait_for_health(&addr_b, Duration::from_secs(15));

    // 3. Ingest spans via HTTP on Pod A (sync durability -> immediately committed to shared S3!).
    let trace_uuid = "550e8400-e29b-41d4-a716-446655440999";
    let batch_json = format!(
        r#"[
            {{
                "trace_id": "{trace_uuid}",
                "span_id": "1111111111111111",
                "name": "planner_step",
                "agent_name": "stateless-agent",
                "model": "gpt-4o",
                "input_tokens": 120,
                "output_tokens": 45,
                "output_text": "Activated quantum_flux_capacitor_9000 successfully",
                "start_ns": 1700000000000000000,
                "end_ns": 1700000000100000000
            }},
            {{
                "trace_id": "{trace_uuid}",
                "span_id": "2222222222222222",
                "name": "summarizer_step",
                "agent_name": "stateless-agent",
                "model": "claude-3-5-sonnet",
                "input_tokens": 80,
                "output_tokens": 30,
                "output_text": "Routine status report complete",
                "start_ns": 1700000000200000000,
                "end_ns": 1700000000300000000
            }}
        ]"#
    );
    let (st, resp) = http_request(&addr_a, "POST", "/api/v1/spans/batch", &[], batch_json.as_bytes());
    assert!(
        (200..=299).contains(&st),
        "Pod A ingest failed ({st}): {resp}"
    );

    // 4. Verify ZERO `.wal` and ZERO `.tseg` files exist in EITHER Pod A's or Pod B's `--data-dir`!
    assert_zero_local_wal_and_tseg(&pod_a_dir.0, "Pod A --data-dir");
    assert_zero_local_wal_and_tseg(&pod_b_dir.0, "Pod B --data-dir");

    // Verify shared S3 directory actually received stateless_segments & stateless_manifests!
    let s3_files = collect_files_recursive(&shared_s3_dir.0);
    assert!(
        s3_files.iter().any(|p| p.to_string_lossy().contains("stateless_segments") && p.extension().and_then(|e| e.to_str()) == Some("tseg")),
        "expected .tseg in shared S3 stateless_segments/, got: {s3_files:?}"
    );
    assert!(
        s3_files.iter().any(|p| p.to_string_lossy().contains("stateless_manifests")),
        "expected manifest in shared S3 stateless_manifests/, got: {s3_files:?}"
    );

    // 5. Query Pod B (completely separate pod!) via SQL and verify exact spans come back!
    let (q_st, q_body) = http_request(
        &addr_b,
        "POST",
        "/api/v1/query",
        &[],
        br#"{"query":"SELECT name, model, input_tokens FROM spans ORDER BY name ASC"}"#,
    );
    assert_eq!(q_st, 200, "Pod B SQL query failed ({q_st}): {q_body}");
    let q_val = json::parse(&q_body).expect("parse Pod B SQL JSON");
    let rows = q_val
        .get("rows")
        .and_then(|v| v.as_array())
        .expect("rows array");
    assert_eq!(rows.len(), 2, "expected 2 spans from Pod B, got: {q_body}");
    assert!(q_body.contains("planner_step") && q_body.contains("summarizer_step"));

    // 6. Query Pod B via `SEARCH_TEXT` (backed by `.tidx` FST range GETs in shared S3)!
    let (s_st, s_body) = http_request(
        &addr_b,
        "POST",
        "/api/v1/query",
        &[],
        br#"{"query":"SELECT name, output_text FROM spans WHERE SEARCH_TEXT('quantum_flux_capacitor_9000')"}"#,
    );
    assert_eq!(s_st, 200, "Pod B SEARCH_TEXT query failed ({s_st}): {s_body}");
    let s_val = json::parse(&s_body).expect("parse Pod B SEARCH_TEXT JSON");
    let s_rows = s_val
        .get("rows")
        .and_then(|v| v.as_array())
        .expect("search rows");
    assert_eq!(s_rows.len(), 1, "expected 1 matching span on Pod B, got: {s_body}");
    assert!(
        s_body.contains("planner_step") && s_body.contains("quantum_flux_capacitor_9000"),
        "expected matching span payload, got: {s_body}"
    );

    // 7. Re-verify ZERO `.wal` and ZERO `.tseg` files exist after queries on both pods!
    assert_zero_local_wal_and_tseg(&pod_a_dir.0, "Pod A --data-dir post-query");
    assert_zero_local_wal_and_tseg(&pod_b_dir.0, "Pod B --data-dir post-query");
}

// ============================================================================
// Lightweight ClickHouse Native TCP Client for Test 2
// ============================================================================

struct MiniChTcpClient {
    reader: BufReader<TcpStream>,
    writer: BufWriter<TcpStream>,
    used_rev: u64,
}

impl MiniChTcpClient {
    fn connect(addr: SocketAddr) -> Self {
        let stream = TcpStream::connect(addr).expect("connect clickhouse tcp");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let reader_stream = stream.try_clone().unwrap();
        let mut reader = BufReader::new(reader_stream);
        let mut writer = BufWriter::new(stream);

        let client_rev = SERVER_TCP_PROTOCOL_VERSION;
        write_varint(&mut writer, 0).unwrap(); // Client::Hello
        write_ch_string(&mut writer, "trajectdb-cli-e2e").unwrap();
        write_varint(&mut writer, 24).unwrap();
        write_varint(&mut writer, 8).unwrap();
        write_varint(&mut writer, client_rev).unwrap();
        write_ch_string(&mut writer, "default").unwrap();
        write_ch_string(&mut writer, "default").unwrap();
        write_ch_string(&mut writer, "").unwrap();
        writer.flush().unwrap();

        let pkt = read_varint(&mut reader).expect("read Server::Hello");
        assert_eq!(pkt, 0, "expected Server::Hello (0), got {pkt}");
        let _server_name = read_ch_string(&mut reader, 4096).unwrap();
        let _major = read_varint(&mut reader).unwrap();
        let _minor = read_varint(&mut reader).unwrap();
        let server_rev = read_varint(&mut reader).unwrap();
        let used_rev = client_rev.min(server_rev);
        if used_rev >= 54058 {
            let _tz = read_ch_string(&mut reader, 4096).unwrap();
        }
        if used_rev >= 54372 {
            let _disp = read_ch_string(&mut reader, 4096).unwrap();
        }
        if used_rev >= 54401 {
            let _patch = read_varint(&mut reader).unwrap();
        }
        if used_rev >= 54458 {
            write_ch_string(&mut writer, "").unwrap();
            writer.flush().unwrap();
        }
        Self {
            reader,
            writer,
            used_rev,
        }
    }

    fn send_query(&mut self, sql: &str) {
        let rev = self.used_rev;
        write_varint(&mut self.writer, 1).unwrap(); // Client::Query
        write_ch_string(&mut self.writer, "q-cli-1").unwrap();
        if rev >= 54032 {
            self.writer.write_all(&[1u8]).unwrap(); // INITIAL_QUERY
            write_ch_string(&mut self.writer, "default").unwrap();
            write_ch_string(&mut self.writer, "q-cli-1").unwrap();
            write_ch_string(&mut self.writer, "127.0.0.1:0").unwrap();
            if rev >= 54449 {
                self.writer
                    .write_all(&1_700_000_000_000_000u64.to_le_bytes())
                    .unwrap();
            }
            self.writer.write_all(&[1u8]).unwrap(); // TCP
            write_ch_string(&mut self.writer, "tester").unwrap();
            write_ch_string(&mut self.writer, "localhost").unwrap();
            write_ch_string(&mut self.writer, "cli-e2e").unwrap();
            write_varint(&mut self.writer, 24).unwrap();
            write_varint(&mut self.writer, 8).unwrap();
            write_varint(&mut self.writer, rev).unwrap();
            if rev >= 54060 {
                write_ch_string(&mut self.writer, "").unwrap();
            }
            if rev >= 54448 {
                write_varint(&mut self.writer, 0).unwrap();
            }
            if rev >= 54401 {
                write_varint(&mut self.writer, 0).unwrap();
            }
            if rev >= 54442 {
                self.writer.write_all(&[0u8]).unwrap();
            }
            if rev >= 54453 {
                write_varint(&mut self.writer, 0).unwrap();
                write_varint(&mut self.writer, 0).unwrap();
                write_varint(&mut self.writer, 0).unwrap();
            }
        }
        write_ch_string(&mut self.writer, "").unwrap(); // settings end
        if rev >= 54441 {
            write_ch_string(&mut self.writer, "").unwrap();
        }
        write_varint(&mut self.writer, 2).unwrap(); // COMPLETE
        write_varint(&mut self.writer, 0).unwrap(); // uncompressed
        write_ch_string(&mut self.writer, sql).unwrap();
        if rev >= 54459 {
            write_ch_string(&mut self.writer, "").unwrap(); // params end
        }
        self.send_block(&[]);
    }

    fn send_block(&mut self, body: &[u8]) {
        write_varint(&mut self.writer, 2).unwrap(); // Client::Data
        if self.used_rev >= 50264 {
            write_ch_string(&mut self.writer, "").unwrap();
        }
        if body.is_empty() {
            let mut empty = Vec::new();
            if self.used_rev >= 51903 {
                write_varint(&mut empty, 1).unwrap();
                empty.push(0);
                write_varint(&mut empty, 2).unwrap();
                empty.extend_from_slice(&(-1i32).to_le_bytes());
                write_varint(&mut empty, 0).unwrap();
            }
            write_varint(&mut empty, 0).unwrap();
            write_varint(&mut empty, 0).unwrap();
            self.writer.write_all(&empty).unwrap();
        } else {
            self.writer.write_all(body).unwrap();
        }
        self.writer.flush().unwrap();
    }

    fn read_block(&mut self) -> (Vec<(String, String)>, Vec<Vec<String>>) {
        if self.used_rev >= 50264 {
            let _tbl = read_ch_string(&mut self.reader, 4096).unwrap();
        }
        if self.used_rev >= 51903 {
            loop {
                let f = read_varint(&mut self.reader).unwrap();
                match f {
                    0 => break,
                    1 => {
                        let mut b = [0u8; 1];
                        self.reader.read_exact(&mut b).unwrap();
                    }
                    2 => {
                        let mut b = [0u8; 4];
                        self.reader.read_exact(&mut b).unwrap();
                    }
                    other => panic!("unexpected block info {other}"),
                }
            }
        }
        let n_cols = read_varint(&mut self.reader).unwrap() as usize;
        let n_rows = read_varint(&mut self.reader).unwrap() as usize;
        let mut cols = Vec::with_capacity(n_cols);
        let mut data: Vec<Vec<String>> = Vec::with_capacity(n_cols);
        for _ in 0..n_cols {
            let name = read_ch_string(&mut self.reader, 4096).unwrap();
            let ty = read_ch_string(&mut self.reader, 4096).unwrap();
            if self.used_rev >= 54454 {
                let mut cs = [0u8; 1];
                self.reader.read_exact(&mut cs).unwrap();
            }
            let vals = if n_rows > 0 {
                decode_simple_col(&mut self.reader, &ty, n_rows)
            } else {
                Vec::new()
            };
            cols.push((name, ty));
            data.push(vals);
        }
        let mut rows = Vec::with_capacity(n_rows);
        for r in 0..n_rows {
            rows.push(data.iter().map(|c| c[r].clone()).collect());
        }
        (cols, rows)
    }

    fn skip_progress(&mut self) {
        let _ = read_varint(&mut self.reader).unwrap();
        let _ = read_varint(&mut self.reader).unwrap();
        if self.used_rev >= 51554 {
            let _ = read_varint(&mut self.reader).unwrap();
        }
        if self.used_rev >= 54420 {
            let _ = read_varint(&mut self.reader).unwrap();
            let _ = read_varint(&mut self.reader).unwrap();
        }
        if self.used_rev >= 54460 {
            let _ = read_varint(&mut self.reader).unwrap();
        }
    }

    fn skip_profile_info(&mut self) {
        let _ = read_varint(&mut self.reader).unwrap();
        let _ = read_varint(&mut self.reader).unwrap();
        let _ = read_varint(&mut self.reader).unwrap();
        let mut b = [0u8; 1];
        self.reader.read_exact(&mut b).unwrap();
        let _ = read_varint(&mut self.reader).unwrap();
        self.reader.read_exact(&mut b).unwrap();
    }

    fn select(&mut self, sql: &str) -> Vec<Vec<String>> {
        self.send_query(sql);
        let mut all_rows = Vec::new();
        loop {
            let pkt = read_varint(&mut self.reader).expect("read server pkt");
            match pkt {
                1 => {
                    let (_, rows) = self.read_block();
                    all_rows.extend(rows);
                }
                2 => {
                    let mut c = [0u8; 4];
                    self.reader.read_exact(&mut c).unwrap();
                    let code = i32::from_le_bytes(c);
                    let name = read_ch_string(&mut self.reader, 64 * 1024).unwrap();
                    let msg = read_ch_string(&mut self.reader, 64 * 1024).unwrap();
                    panic!("ClickHouse TCP exception {code} ({name}): {msg}");
                }
                3 => self.skip_progress(),
                5 => break,
                6 => self.skip_profile_info(),
                14 => {
                    let _ = self.read_block();
                }
                other => panic!("unexpected packet {other}"),
            }
        }
        all_rows
    }

    fn insert_spans_row(&mut self, trace_id: &str, span_id: &str, name: &str, model: &str, tokens: u64) {
        self.send_query(
            "INSERT INTO spans (trace_id, span_id, name, model, input_tokens) VALUES",
        );
        let pkt = read_varint(&mut self.reader).expect("read sample block pkt");
        assert_eq!(pkt, 1, "expected sample Data block (1), got {pkt}");
        let (cols, _) = self.read_block();
        assert_eq!(cols.len(), 5, "expected 5 columns in sample block: {cols:?}");

        let mut blk = Vec::new();
        if self.used_rev >= 51903 {
            write_varint(&mut blk, 1).unwrap();
            blk.push(0);
            write_varint(&mut blk, 2).unwrap();
            blk.extend_from_slice(&(-1i32).to_le_bytes());
            write_varint(&mut blk, 0).unwrap();
        }
        write_varint(&mut blk, 5).unwrap(); // 5 cols
        write_varint(&mut blk, 1).unwrap(); // 1 row
        for (cname, ctype) in &cols {
            write_ch_string(&mut blk, cname).unwrap();
            write_ch_string(&mut blk, ctype).unwrap();
            if self.used_rev >= 54454 {
                blk.push(0);
            }
            match cname.as_str() {
                "trace_id" => write_ch_string(&mut blk, trace_id).unwrap(),
                "span_id" => write_ch_string(&mut blk, span_id).unwrap(),
                "name" => write_ch_string(&mut blk, name).unwrap(),
                "model" => write_ch_string(&mut blk, model).unwrap(),
                "input_tokens" => blk.extend_from_slice(&tokens.to_le_bytes()),
                other => panic!("unexpected col {other}"),
            }
        }
        self.send_block(&blk);
        if self.used_rev >= 54456 {
            let pe = read_varint(&mut self.reader).unwrap();
            assert_eq!(pe, 14);
            let _ = self.read_block();
        }
        // Empty terminal block
        self.send_block(&[]);
        if self.used_rev >= 54456 {
            let pe = read_varint(&mut self.reader).unwrap();
            assert_eq!(pe, 14);
            let _ = self.read_block();
        }
        loop {
            let p = read_varint(&mut self.reader).unwrap();
            match p {
                3 => self.skip_progress(),
                5 => break,
                14 => {
                    let _ = self.read_block();
                }
                other => panic!("unexpected packet {other} at end of insert"),
            }
        }
    }
}

fn decode_simple_col<R: Read>(r: &mut R, ty: &str, n_rows: usize) -> Vec<String> {
    if let Some(inner) = ty.strip_prefix("Nullable(").and_then(|s| s.strip_suffix(')')) {
        let mut nulls = vec![0u8; n_rows];
        r.read_exact(&mut nulls).unwrap();
        let mut vals = decode_simple_col(r, inner, n_rows);
        for (v, &n) in vals.iter_mut().zip(nulls.iter()) {
            if n != 0 {
                *v = "NULL".into();
            }
        }
        return vals;
    }
    let mut out = Vec::with_capacity(n_rows);
    match ty {
        "String" => {
            for _ in 0..n_rows {
                out.push(read_ch_string(r, 1024 * 1024).unwrap());
            }
        }
        "Int64" => {
            for _ in 0..n_rows {
                let mut b = [0u8; 8];
                r.read_exact(&mut b).unwrap();
                out.push(i64::from_le_bytes(b).to_string());
            }
        }
        "UInt64" => {
            for _ in 0..n_rows {
                let mut b = [0u8; 8];
                r.read_exact(&mut b).unwrap();
                out.push(u64::from_le_bytes(b).to_string());
            }
        }
        "Float64" => {
            for _ in 0..n_rows {
                let mut b = [0u8; 8];
                r.read_exact(&mut b).unwrap();
                out.push(f64::from_le_bytes(b).to_string());
            }
        }
        "UInt8" | "Bool" => {
            for _ in 0..n_rows {
                let mut b = [0u8; 1];
                r.read_exact(&mut b).unwrap();
                out.push(b[0].to_string());
            }
        }
        other => panic!("unsupported column type in test decoder: {other}"),
    }
    out
}

// ============================================================================
// Test 2: Live CLI `--clickhouse-tcp-port` E2E (`SELECT 1` + `INSERT` + `SELECT`)
// ============================================================================

#[test]
fn test_live_cli_clickhouse_tcp_port_select_insert_select() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let data_dir = TempDirGuard(temp_dir("ch_tcp_cli"));
    let http_port = pick_free_port();
    let tcp_port = pick_free_port();
    let http_addr = format!("127.0.0.1:{http_port}");
    let tcp_addr: SocketAddr = format!("127.0.0.1:{tcp_port}").parse().unwrap();

    let _child = ChildGuard(Some(
        Command::new(bin)
            .args([
                "serve",
                "--data-dir",
                data_dir.0.to_str().unwrap(),
                "--bind",
                &http_addr,
                "--clickhouse-tcp-port",
                &tcp_port.to_string(),
                "--scrub-interval-secs",
                "0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn trajectdb serve with --clickhouse-tcp-port"),
    ));

    wait_for_health(&http_addr, Duration::from_secs(15));

    // Wait briefly for TCP listener to accept
    let start = Instant::now();
    while TcpStream::connect(tcp_addr).is_err() {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "ClickHouse TCP port {tcp_addr} did not open"
        );
        std::thread::sleep(Duration::from_millis(30));
    }

    let mut ch = MiniChTcpClient::connect(tcp_addr);

    // 1. SELECT 1
    let r1 = ch.select("SELECT 1");
    assert_eq!(r1, vec![vec!["1".to_string()]]);

    // 2. Native streaming INSERT INTO spans
    ch.insert_spans_row(
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "bbbbbbbbbbbbbbbb",
        "cli_tcp_span",
        "gpt-4o-mini",
        321,
    );

    // 3. Native SELECT read-back
    let r2 = ch.select("SELECT name, model, input_tokens FROM spans");
    assert_eq!(
        r2,
        vec![vec![
            "cli_tcp_span".to_string(),
            "gpt-4o-mini".to_string(),
            "321".to_string()
        ]]
    );
}

// ============================================================================
// Test 3: Cross-Tenant LWW Isolation E2E (`SpanLwwKey`)
// ============================================================================

#[test]
fn test_cross_tenant_lww_isolation_prevents_overwrite_and_tombstone() {
    let dir = TempDirGuard(temp_dir("cross_tenant_lww"));
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");

    let shared_tid = TraceId::parse_lossless("550e8400-e29b-41d4-a716-446655440123").0;
    let shared_sid = SpanId::parse_lossless("abcdef0123456789").0;

    let make_tenant_span = |tenant: &str, name: &str, ver: i64, deleted: bool| {
        let mut attrs = BTreeMap::new();
        attrs.insert("project_id".into(), JsonValue::String(tenant.into()));
        attrs.insert("_version".into(), JsonValue::Int(ver));
        if deleted {
            attrs.insert("is_deleted".into(), JsonValue::Int(1));
        }
        Span {
            trace_id: shared_tid,
            span_id: shared_sid,
            name: name.into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            model: "gpt-4o".into(),
            start_ns: 1_700_000_000_000_000_000,
            end_ns: 1_700_000_000_100_000_000,
            attributes: attrs,
            ..Default::default()
        }
    };

    // 1. Both Tenant A and Tenant B ingest a span with IDENTICAL `(trace_id, span_id)` at v1.
    let n = db
        .ingest_spans_lww(vec![
            make_tenant_span("tenant-alpha", "alpha_v1", 1, false),
            make_tenant_span("tenant-beta", "beta_v1", 1, false),
        ])
        .unwrap();
    assert_eq!(n, 2);

    // Flush into columnar `.tseg` so segment-level LWW + `.tdv` pruning is also exercised!
    db.flush().unwrap();

    // Verify dashed-UUID lossless trace lookup returns BOTH tenants' distinct spans!
    let spans_v1 = db
        .get_trace_spans_by_str("550e8400-e29b-41d4-a716-446655440123")
        .unwrap();
    assert_eq!(spans_v1.len(), 2, "both tenants must coexist cleanly");

    // 2. Tenant A updates its span to v2 -> Tenant B MUST stay `beta_v1`!
    let n2 = db
        .ingest_spans_lww(vec![make_tenant_span("tenant-alpha", "alpha_v2", 2, false)])
        .unwrap();
    assert_eq!(n2, 1);

    let spans_v2 = db
        .get_trace_spans_by_str("550e8400-e29b-41d4-a716-446655440123")
        .unwrap();
    assert_eq!(spans_v2.len(), 2);
    assert!(spans_v2.iter().any(|s| s.tenant_scope() == "tenant-alpha" && s.name == "alpha_v2"));
    assert!(spans_v2.iter().any(|s| s.tenant_scope() == "tenant-beta" && s.name == "beta_v1"));

    // 3. Tenant A sends a v3 tombstone (`is_deleted = 1`) -> Tenant A is deleted, Tenant B SURVIVES!
    let n3 = db
        .ingest_spans_lww(vec![make_tenant_span("tenant-alpha", "alpha_del", 3, true)])
        .unwrap();
    assert_eq!(n3, 1);

    let spans_v3 = db
        .get_trace_spans_by_str("550e8400-e29b-41d4-a716-446655440123")
        .unwrap();
    assert_eq!(
        spans_v3.len(),
        1,
        "Tenant A tombstone must NOT delete Tenant B's span! got: {spans_v3:?}"
    );
    assert_eq!(spans_v3[0].tenant_scope(), "tenant-beta");
    assert_eq!(spans_v3[0].name, "beta_v1");

    // 4. Tenant A stale v2 replay after tombstone is rejected, while Tenant B v2 update succeeds!
    let n4 = db
        .ingest_spans_lww(vec![
            make_tenant_span("tenant-alpha", "alpha_stale", 2, false),
            make_tenant_span("tenant-beta", "beta_v2", 2, false),
        ])
        .unwrap();
    assert_eq!(n4, 1, "only Tenant B v2 should apply; Tenant A v2 must be rejected");
    let spans_v4 = db
        .get_trace_spans_by_str("550e8400-e29b-41d4-a716-446655440123")
        .unwrap();
    assert_eq!(spans_v4.len(), 1);
    assert_eq!(spans_v4[0].tenant_scope(), "tenant-beta");
    assert_eq!(spans_v4[0].name, "beta_v2");
}

// ============================================================================
// Test 4: Coordinator Deterministic Score Retry (0 Duplicates) & Partial-Commit Reporting
// ============================================================================

#[test]
fn test_coordinator_deterministic_score_retry_and_partial_commit_reporting() {
    let dir0 = TempDirGuard(temp_dir("coord_shard0"));
    let dir1 = TempDirGuard(temp_dir("coord_shard1"));
    let db0 = TrajectDb::open(DbConfig::new(&dir0.0)).expect("open shard 0");
    let db1 = TrajectDb::open(DbConfig::new(&dir1.0)).expect("open shard 1");

    let srv0 = spawn_server(db0, "127.0.0.1:0", 4).expect("spawn shard 0");
    let srv1 = spawn_server(db1, "127.0.0.1:0", 4).expect("spawn shard 1");
    let ep0 = format!("http://{}", srv0.addr);
    let ep1 = format!("http://{}", srv1.addr);

    let spec = format!("0={ep0},1={ep1}");
    let ring = parse_shard_spec(&spec).expect("parse ring");

    // Find two trace IDs that deterministically route to shard 0 and shard 1 respectively!
    let mut tid_for_shard0 = String::new();
    let mut tid_for_shard1 = String::new();
    for i in 0u64..1000 {
        let hex = format!("{:032x}", i + 1);
        if let Some(sg) = ring.route(&hex) {
            if sg.shard_id == 0 && tid_for_shard0.is_empty() {
                tid_for_shard0 = hex;
            } else if sg.shard_id == 1 && tid_for_shard1.is_empty() {
                tid_for_shard1 = hex;
            }
            if !tid_for_shard0.is_empty() && !tid_for_shard1.is_empty() {
                break;
            }
        }
    }
    assert!(!tid_for_shard0.is_empty() && !tid_for_shard1.is_empty());

    let coord_cfg = CoordinatorConfig::new("127.0.0.1:0");
    let coord = spawn_coordinator_with_config(ring, coord_cfg).expect("spawn coordinator");
    let coord_addr = coord.addr.to_string();

    // 1. Send score batch WITHOUT explicit `score_id` using `Idempotency-Key` header, then RETRY twice!
    let score_batch = format!(
        r#"[
            {{"trace_id":"{tid_for_shard0}","name":"groundedness","value_num":0.95}},
            {{"trace_id":"{tid_for_shard1}","name":"hallucination","value_num":0.02}}
        ]"#
    );
    for attempt in 0..3 {
        let (st, body) = http_request(
            &coord_addr,
            "POST",
            "/api/v1/scores",
            &[("Idempotency-Key", "coord-score-retry-key-001")],
            score_batch.as_bytes(),
        );
        assert!(
            (200..=299).contains(&st),
            "attempt {attempt} /api/v1/scores failed ({st}): {body}"
        );
    }

    // 2. Also send ClickHouse `INSERT INTO scores FORMAT JSONEachRow` with `Idempotency-Key`, then RETRY twice!
    let ch_score_payload = format!(
        "INSERT INTO scores FORMAT JSONEachRow\n\
         {{\"trace_id\":\"{tid_for_shard0}\",\"name\":\"relevance\",\"value_num\":0.88}}\n\
         {{\"trace_id\":\"{tid_for_shard1}\",\"name\":\"toxicity\",\"value_num\":0.01}}\n"
    );
    for attempt in 0..3 {
        let (st, body) = http_request(
            &coord_addr,
            "POST",
            "/",
            &[
                ("Content-Type", "text/plain"),
                ("Idempotency-Key", "ch-score-retry-key-002"),
            ],
            ch_score_payload.as_bytes(),
        );
        assert_eq!(
            st, 200,
            "attempt {attempt} ClickHouse INSERT INTO scores failed ({st}): {body}"
        );
    }

    // Verify EXACTLY 4 scores total across the cluster (0 duplicates after 3x retries of both batches!).
    let (q_st, q_body) = http_request(
        &coord_addr,
        "POST",
        "/api/v1/query",
        &[],
        br#"{"query":"SELECT score_id, name FROM scores"}"#,
    );
    assert_eq!(q_st, 200, "coordinator scores query failed ({q_st}): {q_body}");
    let q_val = json::parse(&q_body).expect("parse scores query JSON");
    let rows = q_val
        .get("rows")
        .and_then(|v| v.as_array())
        .expect("rows array");
    assert_eq!(
        rows.len(),
        4,
        "expected exactly 4 unique scores (0 duplicates after retries), got {}: {q_body}",
        rows.len()
    );

    // 3. Partial-Commit Reporting: stop Shard 1, then send a multi-shard ClickHouse INSERT hitting BOTH shards!
    srv1.stop();
    let ch_span_partial = format!(
        "INSERT INTO spans FORMAT JSONEachRow\n\
         {{\"trace_id\":\"{tid_for_shard0}\",\"span_id\":\"1010101010101010\",\"name\":\"ok_shard0\"}}\n\
         {{\"trace_id\":\"{tid_for_shard1}\",\"span_id\":\"2020202020202020\",\"name\":\"fail_shard1\"}}\n"
    );
    let (p_st, p_body) = http_request(
        &coord_addr,
        "POST",
        "/",
        &[("Content-Type", "text/plain")],
        ch_span_partial.as_bytes(),
    );
    assert!(
        p_st >= 500,
        "expected 5xx partial-commit error when shard 1 is down, got {p_st}: {p_body}"
    );
    let p_val = json::parse(&p_body).expect("partial-commit error must be structured JSON");
    assert_eq!(
        p_val.get("partial_commit").and_then(|v| v.as_bool()),
        Some(true),
        "expected partial_commit=true, got: {p_body}"
    );
    let committed: Vec<i64> = p_val
        .get("committed_shards")
        .and_then(|v| v.as_array())
        .expect("committed_shards array")
        .iter()
        .filter_map(|v| v.as_i64())
        .collect();
    assert_eq!(
        committed,
        vec![0],
        "expected shard 0 reported in committed_shards, got: {p_body}"
    );
    let failed = p_val
        .get("failed_shards")
        .and_then(|v| v.as_array())
        .expect("failed_shards array");
    assert_eq!(failed.len(), 1, "expected 1 failed shard, got: {p_body}");
    assert_eq!(
        failed[0].get("shard_id").and_then(|v| v.as_i64()),
        Some(1),
        "expected shard 1 in failed_shards, got: {p_body}"
    );

    coord.stop();
    srv0.stop();
}

// ============================================================================
// Test 5 (Round 3 P0 #1/#2/#3/#4): Stateless S3 Full State Persistence +
// Tombstones + KMS + Roles/RLS + Fail-Closed Auth + Duplicate Key Rejection + WAL MV Catch-up
// ============================================================================

#[test]
fn test_round3_stateless_s3_full_state_persistence_tombstones_and_fail_closed_auth() {
    let s3_dir = TempDirGuard(temp_dir("r3_stateless_s3"));
    let pod_a_dir = TempDirGuard(temp_dir("r3_pod_a"));
    let pod_b_dir = TempDirGuard(temp_dir("r3_pod_b"));

    let store: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(&s3_dir.0).expect("local fs store"));
    let kms: Arc<dyn KmsProvider> = Arc::new(LocalKmsProvider::from_master_key([0x5Au8; 32]));
    let s3_cfg = StatelessS3Config {
        prefix: "r3-full-state".into(),
        durability: StatelessDurability::Sync,
        manifest_poll_ttl_ms: 0,
        ..StatelessS3Config::default()
    };

    // 1. Open Pod A with `auth_required = true` + KMS + Stateless S3.
    {
        let mut cfg_a = DbConfig::new(&pod_a_dir.0)
            .with_stateless_s3(Arc::clone(&store), s3_cfg.clone())
            .with_auth_required(true);
        cfg_a.kms_provider = Some(Arc::clone(&kms));
        let pod_a = TrajectDb::open(cfg_a).expect("open stateless pod A");

        // Fail-closed auth: empty role store MUST reject anonymous requests!
        assert!(
            matches!(
                pod_a.authenticate_http_bearer(None),
                Err(HttpAuthFailure::Unauthorized(_))
            ),
            "auth_required=true must fail closed even before any role is created"
        );

        // Create admin + tenant_a roles + RLS policy.
        pod_a
            .create_role(RoleDef {
                role_name: "admin".into(),
                is_superuser: true,
                can_write: true,
                can_admin: true,
                allowed_tables: HashSet::new(),
                api_key: Some("sk-r3-admin".into()),
                created_ns: now_unix_nanos(),
            })
            .expect("create admin");
        pod_a
            .create_role(RoleDef {
                role_name: "tenant_a".into(),
                is_superuser: false,
                can_write: true,
                can_admin: false,
                allowed_tables: HashSet::new(),
                api_key: Some("sk-r3-tenant-a".into()),
                created_ns: now_unix_nanos(),
            })
            .expect("create tenant_a");

        // Duplicate API key across distinct roles MUST be rejected by both create_role & create_role_or_replace!
        let dup_role = RoleDef {
            role_name: "evil_dup".into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::new(),
            api_key: Some("sk-r3-tenant-a".into()),
            created_ns: now_unix_nanos(),
        };
        assert!(
            pod_a.create_role(dup_role.clone()).is_err(),
            "duplicate API key on distinct role must be rejected by create_role"
        );
        assert!(
            pod_a.create_role_or_replace(dup_role).is_err(),
            "duplicate API key on distinct role must be rejected by create_role_or_replace"
        );

        pod_a
            .create_policy(RlsPolicy {
                policy_name: "rls_tenant_a".into(),
                table_name: "spans".into(),
                role_name: "tenant_a".into(),
                filter_column: "project_id".into(),
                filter_value: "tenant-a".into(),
                created_ns: now_unix_nanos(),
            })
            .expect("create RLS policy");

        // Create custom table + incremental ClickHouse MV.
        pod_a
            .query_as_role(
                "CREATE TABLE r3_custom (id String, note String, _version UInt64) ENGINE = ReplacingMergeTree(_version) ORDER BY id",
                Some("admin"),
            )
            .expect("create custom table");
        pod_a
            .query_as_role(
                "CREATE MATERIALIZED VIEW r3_mv_models ENGINE = AggregatingMergeTree() ORDER BY model AS SELECT model, countState() AS cnt FROM spans GROUP BY model",
                Some("admin"),
            )
            .expect("create MV");

        // Ingest 2 spans for tenant-a (one will be tombstoned) + 1 span for tenant-b.
        let tid = TraceId::parse_lossless("550e8400-e29b-41d4-a716-446655440777").0;
        let sid_live = SpanId::parse_lossless("1111111111111111").0;
        let sid_del = SpanId::parse_lossless("2222222222222222").0;
        let sid_other = SpanId::parse_lossless("3333333333333333").0;

        let make_span = |sid: SpanId, name: &str, tenant: &str, ver: i64, deleted: bool| {
            let mut attrs = BTreeMap::new();
            attrs.insert("project_id".into(), JsonValue::String(tenant.into()));
            attrs.insert("_version".into(), JsonValue::Int(ver));
            if deleted {
                attrs.insert("is_deleted".into(), JsonValue::Int(1));
            }
            Span {
                trace_id: tid,
                span_id: sid,
                name: name.into(),
                kind: SpanKind::Llm,
                status: SpanStatus::Ok,
                model: "gpt-4o".into(),
                start_ns: 1_700_000_000_000_000_000,
                end_ns: 1_700_000_000_050_000_000,
                attributes: attrs,
                ..Default::default()
            }
        };

        pod_a
            .ingest_spans_lww(vec![
                make_span(sid_live, "live_span", "tenant-a", 1, false),
                make_span(sid_del, "doomed_span", "tenant-a", 1, false),
                make_span(sid_other, "other_tenant_span", "tenant-b", 1, false),
            ])
            .expect("ingest spans");
        // Commit tombstone for `sid_del` at v2 -> MUST persist to S3!
        pod_a
            .ingest_spans_lww(vec![make_span(sid_del, "doomed_span", "tenant-a", 2, true)])
            .expect("ingest tombstone");

        // Ingest score + custom table row + rotate KMS key.
        let mut score = EvalScore {
            score_id: "r3-score-001".into(),
            trace_id: tid,
            span_id: Some(sid_live),
            name: "accuracy".into(),
            value_num: Some(0.99),
            value_bool: None,
            value_cat: None,
            source: ScoreSource::Heuristic,
            evaluator_version: "v1".into(),
            rationale: "exact match".into(),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            created_ns: now_unix_nanos(),
            version_ns: 1,
        };
        score.set_tenant_scope("tenant-a");
        pod_a.put_scores_lww(vec![(score, false)]).expect("put score");

        let mut crow = BTreeMap::new();
        crow.insert("id".into(), JsonValue::String("row-1".into()));
        crow.insert("note".into(), JsonValue::String("survives-s3".into()));
        crow.insert("_version".into(), JsonValue::Int(1));
        pod_a
            .insert_custom_rows_as_role("r3_custom", vec![crow], Some("admin"))
            .expect("insert custom row");

        pod_a.rotate_kms_key("admin").expect("rotate KMS key");
        pod_a.flush().expect("flush pod A");
        assert_zero_local_wal_and_tseg(&pod_a_dir.0, "Round3 Pod A");
    }

    // 2. Boot brand-new Pod B with completely empty local dir sharing ONLY S3 + KMS!
    let mut cfg_b = DbConfig::new(&pod_b_dir.0)
        .with_stateless_s3(Arc::clone(&store), s3_cfg)
        .with_auth_required(true);
    cfg_b.kms_provider = Some(Arc::clone(&kms));
    let pod_b = TrajectDb::open(cfg_b).expect("open fresh stateless pod B");

    // Auth & RLS restored from S3!
    assert!(pod_b.authenticate_http_bearer(None).is_err());
    let p_ta = pod_b
        .authenticate_http_bearer(Some("sk-r3-tenant-a"))
        .expect("tenant_a auth survives restart");
    assert_eq!(p_ta.resolved_role.as_deref(), Some("tenant_a"));

    // Tombstone persisted in S3 + RLS enforced on Pod B: tenant_a sees ONLY `live_span`!
    let qr_ta = pod_b
        .query_as_role("SELECT name FROM spans ORDER BY name ASC", Some("tenant_a"))
        .expect("query tenant_a spans");
    assert_eq!(
        qr_ta.rows.len(),
        1,
        "tenant_a must see only live_span (tombstone suppressed + tenant-b isolated): {:?}",
        qr_ta.rows
    );
    assert_eq!(qr_ta.rows[0][0], JsonValue::String("live_span".into()));

    // Bloom-pruned `get_trace_spans` on Pod B returns live_span + other_tenant_span (NOT doomed_span)!
    let tid = TraceId::parse_lossless("550e8400-e29b-41d4-a716-446655440777").0;
    let trace_spans = pod_b.get_trace_spans(&tid).expect("get_trace_spans");
    let names: Vec<String> = trace_spans.iter().map(|s| s.name.clone()).collect();
    assert!(names.contains(&"live_span".to_string()));
    assert!(names.contains(&"other_tenant_span".to_string()));
    assert!(
        !names.contains(&"doomed_span".to_string()),
        "tombstoned span must NOT resurrect on Pod B: {names:?}"
    );

    // Scores restored from S3!
    let qr_scores = pod_b
        .query_as_role("SELECT score_id, name FROM scores", Some("admin"))
        .expect("query scores on Pod B");
    assert_eq!(qr_scores.rows.len(), 1);
    assert_eq!(
        qr_scores.rows[0][0],
        JsonValue::String("r3-score-001".into())
    );

    // Custom table rows restored from S3!
    let qr_custom = pod_b
        .query_as_role("SELECT id, note FROM r3_custom", Some("admin"))
        .expect("query custom table on Pod B");
    assert_eq!(qr_custom.rows.len(), 1);
    assert_eq!(
        qr_custom.rows[0][1],
        JsonValue::String("survives-s3".into())
    );

    // Incremental MV restored from S3!
    let qr_mv = pod_b
        .query_as_role(
            "SELECT model, countMerge(cnt) FROM r3_mv_models GROUP BY model",
            Some("admin"),
        )
        .expect("query MV on Pod B");
    assert!(!qr_mv.rows.is_empty(), "MV rows must survive S3 restart");
    assert_zero_local_wal_and_tseg(&pod_b_dir.0, "Round3 Pod B");

    // 3. Persistent WAL replay MV watermark: no double-counting on clean restart!
    let wal_mv_dir = TempDirGuard(temp_dir("r3_wal_mv"));
    {
        let db = TrajectDb::open(DbConfig::new(&wal_mv_dir.0)).expect("open wal mv db");
        db.query("CREATE MATERIALIZED VIEW mv_cnt ENGINE = AggregatingMergeTree() ORDER BY model AS SELECT model, countState() AS cnt FROM spans GROUP BY model")
            .expect("create mv_cnt");
        db.ingest_spans(vec![
            Span {
                trace_id: TraceId::parse_lossless("10000000000000000000000000000001").0,
                span_id: SpanId::parse_lossless("1000000000000001").0,
                name: "s1".into(),
                model: "gpt-4o".into(),
                ..Default::default()
            },
            Span {
                trace_id: TraceId::parse_lossless("10000000000000000000000000000001").0,
                span_id: SpanId::parse_lossless("1000000000000002").0,
                name: "s2".into(),
                model: "gpt-4o".into(),
                ..Default::default()
            },
        ])
        .expect("ingest 2 spans");
        let qr1 = db
            .query("SELECT countMerge(cnt) FROM mv_cnt GROUP BY model")
            .expect("mv before restart");
        assert_eq!(qr1.rows[0][0], JsonValue::Int(2));
    }
    {
        let db = TrajectDb::open(DbConfig::new(&wal_mv_dir.0)).expect("reopen wal mv db");
        let qr2 = db
            .query("SELECT countMerge(cnt) FROM mv_cnt GROUP BY model")
            .expect("mv after restart");
        assert_eq!(
            qr2.rows[0][0],
            JsonValue::Int(2),
            "WAL replay must not double-count already-materialized spans"
        );
    }
}

// ============================================================================
// Test 6 (Round 3 P0 #5): Cluster Cross-Tenant Score Write Gate
// ============================================================================

#[test]
fn test_round3_cluster_cross_tenant_score_write_gate() {
    let dir0 = TempDirGuard(temp_dir("r3_score_gate_s0"));
    let dir1 = TempDirGuard(temp_dir("r3_score_gate_s1"));
    let db0 = TrajectDb::open(DbConfig::new(&dir0.0)).expect("open s0");
    let db1 = TrajectDb::open(DbConfig::new(&dir1.0)).expect("open s1");

    let srv0 = spawn_server(db0, "127.0.0.1:0", 4).expect("spawn s0");
    let srv1 = spawn_server(db1, "127.0.0.1:0", 4).expect("spawn s1");
    let spec = format!("0=http://{},1=http://{}", srv0.addr, srv1.addr);
    let ring = parse_shard_spec(&spec).expect("parse ring");

    let mut multi_scopes = BTreeMap::new();
    multi_scopes.insert(
        "project_id".into(),
        vec!["tenant-a".into(), "tenant-b".into()],
    );
    let policies = vec![
        CoordinatorApiKeyPolicy::new("admin", "sk-coord-admin", true, true, BTreeMap::new()),
        CoordinatorApiKeyPolicy::new("multi_writer", "sk-coord-multi", false, true, multi_scopes),
        CoordinatorApiKeyPolicy::new("tenant_a", "sk-coord-ta", false, true, BTreeMap::new())
            .with_scope("project_id", "tenant-a"),
    ];
    let coord_cfg = CoordinatorConfig::new("127.0.0.1:0").with_api_key_policies(policies);
    let coord = spawn_coordinator_with_config(ring, coord_cfg).expect("spawn coord");
    let coord_addr = coord.addr.to_string();

    // Admin ingests Trace A (tenant-a) and Trace B (tenant-b).
    let tid_a = "aaaa0000000000000000000000000001";
    let tid_b = "bbbb0000000000000000000000000002";
    let spans_body = format!(
        r#"[
            {{"trace_id":"{tid_a}","span_id":"1111111111111111","name":"a_span","attributes":{{"project_id":"tenant-a"}}}},
            {{"trace_id":"{tid_b}","span_id":"2222222222222222","name":"b_span","attributes":{{"project_id":"tenant-b"}}}}
        ]"#
    );
    let (st, body) = http_request(
        &coord_addr,
        "POST",
        "/api/v1/spans/batch",
        &[("X-Api-Key", "sk-coord-admin")],
        spans_body.as_bytes(),
    );
    assert!((200..=299).contains(&st), "seed spans failed ({st}): {body}");

    // 1. Multi-tenant role omitting `project_id` MUST fail closed with HTTP 403!
    let missing_scope_score =
        format!(r#"{{"trace_id":"{tid_a}","name":"groundedness","value_num":0.8}}"#);
    let (st1, body1) = http_request(
        &coord_addr,
        "POST",
        "/api/v1/scores",
        &[("X-Api-Key", "sk-coord-multi")],
        missing_scope_score.as_bytes(),
    );
    assert_eq!(
        st1, 403,
        "multi-tenant role omitting project_id must fail closed 403, got {st1}: {body1}"
    );

    // 2. Single-tenant `tenant_a` targeting `tenant-b`'s trace MUST fail closed with HTTP 403!
    let cross_tenant_score =
        format!(r#"{{"trace_id":"{tid_b}","name":"poisoned","value_num":0.0}}"#);
    let (st2, body2) = http_request(
        &coord_addr,
        "POST",
        "/api/v1/scores",
        &[("X-Api-Key", "sk-coord-ta")],
        cross_tenant_score.as_bytes(),
    );
    assert_eq!(
        st2, 403,
        "tenant_a writing score to tenant-b trace must fail closed 403, got {st2}: {body2}"
    );

    // 3. Single-tenant `tenant_a` targeting its own trace `tid_a` (auto-stamped) MUST succeed!
    let own_score = format!(r#"{{"trace_id":"{tid_a}","name":"faithfulness","value_num":0.95}}"#);
    let (st3, body3) = http_request(
        &coord_addr,
        "POST",
        "/api/v1/scores",
        &[("X-Api-Key", "sk-coord-ta")],
        own_score.as_bytes(),
    );
    assert!(
        (200..=299).contains(&st3),
        "tenant_a writing score to own trace must succeed, got {st3}: {body3}"
    );

    coord.stop();
    srv0.stop();
    srv1.stop();
}

// ============================================================================
// Test 7 (Round 3 P0 #12): Non-Loopback TLS Guard & Coordinator `--clickhouse-tcp-port`
// ============================================================================

#[test]
fn test_round3_clickhouse_tcp_tls_guard_and_coordinator_tcp_port() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");

    // 1. Non-loopback `serve --clickhouse-tcp-port` without TLS must fail fast!
    let fail_dir = TempDirGuard(temp_dir("r3_ch_tls_guard"));
    let out_serve = Command::new(bin)
        .args([
            "serve",
            "--data-dir",
            fail_dir.0.to_str().unwrap(),
            "--bind",
            "0.0.0.0:0",
            "--clickhouse-tcp-port",
            "19440",
        ])
        .output()
        .expect("spawn non-loopback serve");
    assert!(
        !out_serve.status.success(),
        "non-loopback serve --clickhouse-tcp-port without TLS must fail closed"
    );

    // 2. Non-loopback `coordinator --clickhouse-tcp-port` without TLS must fail fast!
    let out_coord = Command::new(bin)
        .args([
            "coordinator",
            "--bind",
            "0.0.0.0:0",
            "--shards",
            "0=http://127.0.0.1:19999",
            "--clickhouse-tcp-port",
            "19441",
        ])
        .output()
        .expect("spawn non-loopback coordinator");
    assert!(
        !out_coord.status.success(),
        "non-loopback coordinator --clickhouse-tcp-port without TLS must fail closed"
    );

    // 3. Live `trajectdb coordinator --clickhouse-tcp-port <port>` across 2 shards!
    let dir0 = TempDirGuard(temp_dir("r3_coord_tcp_s0"));
    let dir1 = TempDirGuard(temp_dir("r3_coord_tcp_s1"));
    let db0 = TrajectDb::open(DbConfig::new(&dir0.0)).expect("open s0");
    let db1 = TrajectDb::open(DbConfig::new(&dir1.0)).expect("open s1");
    let srv0 = spawn_server(db0, "127.0.0.1:0", 4).expect("spawn s0");
    let srv1 = spawn_server(db1, "127.0.0.1:0", 4).expect("spawn s1");
    let shard_spec = format!("0=http://{},1=http://{}", srv0.addr, srv1.addr);

    let coord_http_port = pick_free_port();
    let coord_tcp_port = pick_free_port();
    let coord_http_addr = format!("127.0.0.1:{coord_http_port}");
    let coord_tcp_addr: SocketAddr = format!("127.0.0.1:{coord_tcp_port}").parse().unwrap();

    let _coord_child = ChildGuard(Some(
        Command::new(bin)
            .args([
                "coordinator",
                "--bind",
                &coord_http_addr,
                "--clickhouse-tcp-port",
                &coord_tcp_port.to_string(),
                "--shards",
                &shard_spec,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn coordinator with --clickhouse-tcp-port"),
    ));

    wait_for_health(&coord_http_addr, Duration::from_secs(15));
    let start = Instant::now();
    while TcpStream::connect(coord_tcp_addr).is_err() {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "Coordinator ClickHouse TCP port {coord_tcp_addr} did not open"
        );
        std::thread::sleep(Duration::from_millis(30));
    }

    let mut ch = MiniChTcpClient::connect(coord_tcp_addr);
    // Scalar SELECT 1 routes to 1 shard (returns 1 row, not 2!)
    assert_eq!(ch.select("SELECT 1"), vec![vec!["1".to_string()]]);

    // Streaming INSERT INTO spans over Coordinator TCP -> distributed SELECT read-back!
    ch.insert_spans_row(
        "cccccccccccccccccccccccccccccccc",
        "dddddddddddddddd",
        "coord_tcp_span",
        "claude-3-5-sonnet",
        512,
    );
    let rows = ch.select("SELECT name, model, input_tokens FROM spans");
    assert_eq!(
        rows,
        vec![vec![
            "coord_tcp_span".to_string(),
            "claude-3-5-sonnet".to_string(),
            "512".to_string()
        ]]
    );

    // Cluster DDL over Coordinator TCP!
    let ddl_rows = ch.select(
        "CREATE TABLE coord_tcp_tbl (id String, note String, _version UInt64) ENGINE = ReplacingMergeTree(_version) ORDER BY id",
    );
    assert!(
        !ddl_rows.is_empty() && ddl_rows[0][0].contains("2/2 shards"),
        "expected DDL broadcast across 2/2 shards, got: {ddl_rows:?}"
    );

    srv0.stop();
    srv1.stop();
}

// ============================================================================
// Test 8 (Round 3): Cluster DDL Broadcast & Custom-Table DML Routing
// ============================================================================

#[test]
fn test_round3_cluster_ddl_broadcast_and_custom_table_dml() {
    let dir0 = TempDirGuard(temp_dir("r3_ddl_s0"));
    let dir1 = TempDirGuard(temp_dir("r3_ddl_s1"));
    let db0 = TrajectDb::open(DbConfig::new(&dir0.0)).expect("open s0");
    let db1 = TrajectDb::open(DbConfig::new(&dir1.0)).expect("open s1");
    let srv0 = spawn_server(db0.clone(), "127.0.0.1:0", 4).expect("spawn s0");
    let srv1 = spawn_server(db1.clone(), "127.0.0.1:0", 4).expect("spawn s1");
    let spec = format!("0=http://{},1=http://{}", srv0.addr, srv1.addr);
    let ring = parse_shard_spec(&spec).expect("parse ring");
    let coord = spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0"))
        .expect("spawn coord");
    let coord_addr = coord.addr.to_string();

    // 1. Broadcast CREATE TABLE via Coordinator `/api/v1/query` -> created on BOTH shards!
    let (st, body) = http_request(
        &coord_addr,
        "POST",
        "/api/v1/query",
        &[],
        br#"{"query":"CREATE TABLE cluster_events (trace_id String, note String, _version UInt64) ENGINE = ReplacingMergeTree(_version) ORDER BY trace_id"}"#,
    );
    assert_eq!(st, 200, "cluster DDL failed ({st}): {body}");
    assert!(
        db0.custom_tables().describe_table("cluster_events").is_ok(),
        "shard 0 must have cluster_events"
    );
    assert!(
        db1.custom_tables().describe_table("cluster_events").is_ok(),
        "shard 1 must have cluster_events"
    );

    // 2. Route custom-table INSERT through Coordinator ClickHouse HTTP!
    let insert_body = "INSERT INTO cluster_events FORMAT JSONEachRow\n\
        {\"trace_id\":\"00000000000000000000000000000001\",\"note\":\"ev_one\",\"_version\":1}\n\
        {\"trace_id\":\"00000000000000000000000000000002\",\"note\":\"ev_two\",\"_version\":1}\n";
    let (ist, ibody) = http_request(
        &coord_addr,
        "POST",
        "/",
        &[("Content-Type", "text/plain")],
        insert_body.as_bytes(),
    );
    assert_eq!(ist, 200, "custom-table INSERT failed ({ist}): {ibody}");

    // 3. Read back across all shards via Coordinator!
    let (qst, qbody) = http_request(
        &coord_addr,
        "POST",
        "/api/v1/query",
        &[],
        br#"{"query":"SELECT note FROM cluster_events ORDER BY note ASC"}"#,
    );
    assert_eq!(qst, 200, "custom-table SELECT failed ({qst}): {qbody}");
    assert!(
        qbody.contains("ev_one") && qbody.contains("ev_two"),
        "expected both custom rows across shards, got: {qbody}"
    );

    // 4. Unknown custom table returns ClickHouse Code: 60 error!
    let (ust, ubody) = http_request(
        &coord_addr,
        "POST",
        "/",
        &[("Content-Type", "text/plain")],
        b"INSERT INTO no_such_table_xyz FORMAT JSONEachRow\n{\"id\":\"1\"}\n",
    );
    assert!(
        ust >= 400 && ubody.contains("Code: 60"),
        "expected Code: 60 for unknown table, got ({ust}): {ubody}"
    );

    coord.stop();
    srv0.stop();
    srv1.stop();
}

// ============================================================================
// Test 9 (Round 3 P0 #14): Streaming Multi-Raft Snapshot v2 & SpanLwwKey Dedup
// ============================================================================

#[test]
fn test_round3_streaming_multiraft_snapshot_v2_and_lww_key() {
    let dir1 = TempDirGuard(temp_dir("r3_mr_n1"));
    let dir2 = TempDirGuard(temp_dir("r3_mr_n2"));
    let dir3 = TempDirGuard(temp_dir("r3_mr_n3"));

    let p1 = pick_free_port();
    let p2 = pick_free_port();
    let p3 = pick_free_port();
    let a1 = format!("127.0.0.1:{p1}");
    let a2 = format!("127.0.0.1:{p2}");
    let a3 = format!("127.0.0.1:{p3}");

    let db1 = Arc::new(TrajectDb::open(DbConfig::new(dir1.0.join("db"))).expect("db1"));
    let db2 = Arc::new(TrajectDb::open(DbConfig::new(dir2.0.join("db"))).expect("db2"));
    let db3 = Arc::new(TrajectDb::open(DbConfig::new(dir3.0.join("db"))).expect("db3"));

    let mut c1 = MultiRaftNodeConfig::new(1, &a1, dir1.0.join("raft"));
    c1.heartbeat_ms = 40;
    c1.election_timeout_ms = 200;
    let mut c2 = MultiRaftNodeConfig::new(2, &a2, dir2.0.join("raft"));
    c2.heartbeat_ms = 40;
    c2.election_timeout_ms = 200;

    let n1 = MultiRaftClusterNode::spawn(c1).expect("spawn n1");
    let n2 = MultiRaftClusterNode::spawn(c2).expect("spawn n2");

    // Start only nodes 1 & 2 first (quorum 2/3) while node 3 is offline!
    n1.add_shard(
        0,
        HashMap::from([(2, a2.clone()), (3, a3.clone())]),
        Arc::clone(&db1),
        None,
    )
    .expect("add shard n1");
    n2.add_shard(
        0,
        HashMap::from([(1, a1.clone()), (3, a3.clone())]),
        Arc::clone(&db2),
        None,
    )
    .expect("add shard n2");

    // Wait for leader election between n1 & n2.
    let is_node_leader = |node: &Arc<MultiRaftClusterNode>| -> bool {
        node.shard_status(0)
            .map(|s| s.leader_id == Some(s.node_id))
            .unwrap_or(false)
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    let (leader, leader_is_n1) = loop {
        if is_node_leader(&n1) {
            break (Arc::clone(&n1), true);
        }
        if is_node_leader(&n2) {
            break (Arc::clone(&n2), false);
        }
        assert!(Instant::now() < deadline, "no Multi-Raft leader elected");
        std::thread::sleep(Duration::from_millis(25));
    };

    // Propose spans from TWO distinct tenants sharing the EXACT SAME `(trace_id, span_id)`
    // + a score batch, then force streaming snapshot v2 compaction!
    let shared_tid = TraceId::parse_lossless("550e8400-e29b-41d4-a716-446655440888").0;
    let shared_sid = SpanId::parse_lossless("fedcba9876543210").0;
    let mut spans = Vec::new();
    for (tenant, name) in [("tenant-x", "x_span"), ("tenant-y", "y_span")] {
        let mut attrs = BTreeMap::new();
        attrs.insert("project_id".into(), JsonValue::String(tenant.into()));
        attrs.insert("_version".into(), JsonValue::Int(1));
        spans.push(Span {
            trace_id: shared_tid,
            span_id: shared_sid,
            name: name.into(),
            model: "gpt-4o".into(),
            attributes: attrs,
            ..Default::default()
        });
    }
    leader
        .propose_span_batch_quorum(0, spans, Duration::from_secs(5))
        .expect("propose cross-tenant spans");

    let mut sc = EvalScore {
        score_id: "mr-snap-score-1".into(),
        trace_id: shared_tid,
        span_id: Some(shared_sid),
        name: "quality".into(),
        value_num: Some(0.97),
        value_bool: None,
        value_cat: None,
        source: ScoreSource::Heuristic,
        evaluator_version: "v1".into(),
        rationale: "streamed".into(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: now_unix_nanos(),
        version_ns: 1,
    };
    sc.set_tenant_scope("tenant-x");
    leader
        .propose_score_batch_quorum(0, vec![sc], Duration::from_secs(5))
        .expect("propose score");

    let snap_idx = leader
        .force_compact_snapshot(0)
        .expect("force streaming snapshot v2 compaction");
    assert!(snap_idx >= 2);

    // Verify `snapshot_stream_v2` chunk files were written on disk by the leader!
    let leader_dir = if leader_is_n1 { &dir1.0 } else { &dir2.0 };
    let raft_files = collect_files_recursive(&leader_dir.join("raft"));
    assert!(
        raft_files
            .iter()
            .any(|p| p.to_string_lossy().contains("snapshot_stream_v2")),
        "expected streaming snapshot v2 chunk files under leader raft dir, got: {raft_files:?}"
    );

    // Now bring lagging node 3 online so leader streams v2 snapshot chunks to node 3!
    let mut c3 = MultiRaftNodeConfig::new(3, &a3, dir3.0.join("raft"));
    c3.heartbeat_ms = 40;
    c3.election_timeout_ms = 200;
    let n3 = MultiRaftClusterNode::spawn(c3).expect("spawn n3");
    n3.add_shard(
        0,
        HashMap::from([(1, a1.clone()), (2, a2.clone())]),
        Arc::clone(&db3),
        None,
    )
    .expect("add shard n3");

    let catchup_deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let sp = db3.get_trace_spans(&shared_tid).unwrap_or_default();
        let qr = db3.query("SELECT score_id FROM scores").ok();
        let sc_len = qr.as_ref().map(|r| r.rows.len()).unwrap_or(0);
        if sp.len() == 2 && sc_len == 1 {
            assert!(sp.iter().any(|s| s.tenant_scope() == "tenant-x" && s.name == "x_span"));
            assert!(sp.iter().any(|s| s.tenant_scope() == "tenant-y" && s.name == "y_span"));
            break;
        }
        assert!(
            Instant::now() < catchup_deadline,
            "lagging node 3 did not finish streaming snapshot v2 install (spans={}, scores={})",
            sp.len(),
            sc_len
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    n3.stop();
    n2.stop();
    n1.stop();
}
