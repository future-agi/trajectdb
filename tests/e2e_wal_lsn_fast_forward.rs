//! Standalone split E2E verification:
//! - Scenario A: 100,000 spans flushed to object-store primary, local data-dir wiped,
//!   reopened with same `node_id`, 100 unflushed spans ingested, dropped (crash), reopened -> 100,100.
//! - Scenario B: 2,000 spans across 2 segments, local data-dir wiped, foreign compactor commits
//!   new manifest, reopened, 50 flushed + 100 unflushed ingested, dropped -> 2,150 total and
//!   `WHERE name LIKE 'b_post_%'` == 150.
//! - Shipped binary (`trajectdb serve`): OTLP `/v1/traces` ingest, `/metrics` `trajectdb_wal_last_lsn`
//!   asserted after every restart, `SIGKILL`, recovered count + post-loss name check.
//! - Carry-over LSN-reuse detection: simulates a pre-fix binary leaving low-LSN WAL records above
//!   local MANIFEST `flushed_lsn=0` while remote manifest has `flushed_lsn >= 100` -> fails closed
//!   with `Corruption` instead of silently dropping records.
//!
//! Uses only public APIs that predate the fix + `CARGO_BIN_EXE_trajectdb` (no new engine
//! getters) so Scenarios A, B, and the binary test compile and fail cleanly on the pre-fix baseline.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use trajectdb::codec::json;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::storage::compactor::{ManifestCatalog, StatelessCompactor};
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::storage::wal::{SyncMode, WalEntry, WalRecordType, WriteAheadLog};

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn temp_dir(prefix: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("trajectdb_tra17_{prefix}_{pid}_{n}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn send_http(addr: &str, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(30))).unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    let mut raw_req = req.into_bytes();
    raw_req.extend_from_slice(body);
    s.write_all(&raw_req).unwrap();
    s.flush().unwrap();
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, resp_body.to_string())
}

fn parse_metric_u64_from_text(body: &str, metric_name: &str) -> u64 {
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(metric_name) {
            let val_str = rest.trim();
            if let Ok(v) = val_str.parse::<u64>() {
                return v;
            }
            if let Ok(f) = val_str.parse::<f64>() {
                return f as u64;
            }
        }
    }
    panic!("metric `{metric_name}` not found in metrics output");
}

fn scrape_metric_u64(addr: &str, metric_name: &str) -> u64 {
    let (st, body) = send_http(addr, "GET", "/metrics", &[], b"");
    assert_eq!(st, 200, "GET /metrics failed ({st}): {body}");
    parse_metric_u64_from_text(&body, metric_name)
}

#[test]
fn scenario_a_100k_spans_data_dir_loss_crash_recovery() {
    let g = DirGuard(temp_dir("scen_a"));
    let data_a = g.0.join("data_a");
    let obj_a = g.0.join("obj_a");
    fs::create_dir_all(&obj_a).unwrap();
    let store_a: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_a).unwrap());
    let mk_cfg = || {
        let mut cfg = DbConfig::new(&data_a);
        cfg.node_id = "n1".into();
        cfg.object_store_primary = true;
        cfg.object_store_prefix = "shard-a".into();
        cfg.cold_store = Some(Arc::clone(&store_a));
        cfg.auto_sketch_embeddings = false;
        cfg
    };

    {
        let db = TrajectDb::open(mk_cfg()).unwrap();
        let tid = TraceId::new_random();
        for chunk in 0..10u64 {
            let mut batch = Vec::with_capacity(10_000);
            for i in 0..10_000u64 {
                batch.push(Span {
                    trace_id: tid,
                    span_id: SpanId::new_random(),
                    name: format!("s_{chunk}_{i}"),
                    start_ns: 1_700_000_000_000_000_000 + chunk * 10_000 + i,
                    end_ns: 1_700_000_000_000_000_001 + chunk * 10_000 + i,
                    ..Span::default()
                });
            }
            db.ingest_spans(batch).unwrap();
        }
        db.flush().unwrap();
    }

    fs::remove_dir_all(&data_a).unwrap();

    // Reopen, ingest 100 spans WITHOUT flush, drop (simulating crash)
    {
        let db = TrajectDb::open(mk_cfg()).unwrap();
        let tid = TraceId::new_random();
        let batch: Vec<Span> = (0..100u64)
            .map(|i| Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                name: format!("a_post_{i}"),
                start_ns: 1_700_000_100_000_000_000 + i,
                end_ns: 1_700_000_100_000_000_001 + i,
                ..Span::default()
            })
            .collect();
        db.ingest_spans(batch).unwrap();
    }

    // Reopen after crash: ALL 100,100 spans and all 100 a_post_* spans must survive
    {
        let db = TrajectDb::open(mk_cfg()).unwrap();
        let cnt = db.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0]
            .as_i64()
            .unwrap();
        assert_eq!(cnt, 100_100, "Scenario A expected 100,100 spans, got {cnt}");
        let post_cnt = db
            .query("SELECT COUNT(*) FROM spans WHERE name LIKE 'a_post_%'")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap();
        assert_eq!(post_cnt, 100, "Scenario A expected 100 a_post_* spans, got {post_cnt}");
    }
}

#[test]
fn scenario_b_foreign_compactor_manifest_and_post_loss_by_name() {
    let g = DirGuard(temp_dir("scen_b"));
    let data_b = g.0.join("data_b");
    let obj_b = g.0.join("obj_b");
    fs::create_dir_all(&obj_b).unwrap();
    let store_b: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_b).unwrap());
    let mk_cfg = || {
        let mut cfg = DbConfig::new(&data_b);
        cfg.node_id = "n1".into();
        cfg.object_store_primary = true;
        cfg.object_store_prefix = "shard-b".into();
        cfg.cold_store = Some(Arc::clone(&store_b));
        cfg.auto_sketch_embeddings = false;
        cfg
    };

    {
        let db = TrajectDb::open(mk_cfg()).unwrap();
        for seg_idx in 0..2u64 {
            let tid = TraceId::new_random();
            let batch: Vec<Span> = (0..1000u64)
                .map(|i| Span {
                    trace_id: tid,
                    span_id: SpanId::new_random(),
                    name: format!("b_{seg_idx}_{i}"),
                    start_ns: 1_700_000_000_000_000_000 + seg_idx * 1000 + i,
                    end_ns: 1_700_000_000_000_000_001 + seg_idx * 1000 + i,
                    ..Span::default()
                })
                .collect();
            db.ingest_spans(batch).unwrap();
            db.flush().unwrap();
        }
    }
    fs::remove_dir_all(&data_b).unwrap();

    let comp_scratch = g.0.join("comp_b");
    fs::create_dir_all(&comp_scratch).unwrap();
    let compactor = StatelessCompactor::new(
        "compactor-foreign",
        Arc::clone(&store_b),
        "shard-b",
        &comp_scratch,
        None,
    )
    .unwrap();
    let comp_res = compactor.compact_once(16, 100_000).unwrap();
    assert!(comp_res.committed && comp_res.input_segments >= 2);
    let cat_b = ManifestCatalog::new(Arc::clone(&store_b), "shard-b");
    assert_eq!(cat_b.load_latest().unwrap().unwrap().writer_id, "compactor-foreign");

    {
        let db = TrajectDb::open(mk_cfg()).unwrap();
        let tid1 = TraceId::new_random();
        let b50: Vec<Span> = (0..50u64)
            .map(|i| Span {
                trace_id: tid1,
                span_id: SpanId::new_random(),
                name: format!("b_post_flush_{i}"),
                start_ns: 1_700_000_200_000_000_000 + i,
                end_ns: 1_700_000_200_000_000_001 + i,
                ..Span::default()
            })
            .collect();
        db.ingest_spans(b50).unwrap();
        db.flush().unwrap();

        let tid2 = TraceId::new_random();
        let b100: Vec<Span> = (0..100u64)
            .map(|i| Span {
                trace_id: tid2,
                span_id: SpanId::new_random(),
                name: format!("b_post_unflushed_{i}"),
                start_ns: 1_700_000_300_000_000_000 + i,
                end_ns: 1_700_000_300_000_000_001 + i,
                ..Span::default()
            })
            .collect();
        db.ingest_spans(b100).unwrap();
    }

    {
        let db = TrajectDb::open(mk_cfg()).unwrap();
        let cnt = db.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0]
            .as_i64()
            .unwrap();
        assert_eq!(cnt, 2_150, "Scenario B expected 2,150 total spans, got {cnt}");
        let post_cnt = db
            .query("SELECT COUNT(*) FROM spans WHERE name LIKE 'b_post_%'")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap();
        assert_eq!(
            post_cnt, 150,
            "Scenario B expected 150 b_post_* spans, got {post_cnt}"
        );
    }
}

#[test]
fn shipped_binary_otlp_v1_traces_and_wal_lsn_metric_across_sigkill() {
    let g = DirGuard(temp_dir("bin_otlp"));
    let data_bin = g.0.join("data_bin");
    let obj_bin = g.0.join("obj_bin");
    fs::create_dir_all(&obj_bin).unwrap();
    let bin = env!("CARGO_BIN_EXE_trajectdb");

    let spawn_srv = |port: u16| -> (ChildGuard, String) {
        let addr = format!("127.0.0.1:{port}");
        let child = Command::new(bin)
            .args([
                "serve",
                "--data",
                data_bin.to_str().unwrap(),
                "--node-id",
                "n1",
                "--object-store-dir",
                obj_bin.to_str().unwrap(),
                "--object-store-primary",
                "--bind",
                &addr,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn trajectdb serve");
        let guard = ChildGuard(child);
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if let Ok(mut s) = TcpStream::connect(&addr) {
                let _ = s.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf)
                    && n > 0
                    && String::from_utf8_lossy(&buf[..n]).contains("200")
                {
                    return (guard, addr);
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("trajectdb serve did not become ready at {addr}");
    };

    let post_otlp_spans = |addr: &str, count: usize, prefix: &str| {
        let tid = TraceId::new_random().to_hex();
        let mut spans_json = Vec::with_capacity(count);
        for i in 0..count {
            spans_json.push(format!(
                r#"{{"traceId":"{tid}","spanId":"{}","name":"{prefix}_{i}","startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000000001000000"}}"#,
                SpanId::new_random().to_hex()
            ));
        }
        let body = format!(
            r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{}]}}]}}]}}"#,
            spans_json.join(",")
        );
        let (st, resp) = send_http(
            addr,
            "POST",
            "/v1/traces",
            &[("Content-Type", "application/json")],
            body.as_bytes(),
        );
        assert!(st == 200 || st == 201, "OTLP /v1/traces failed ({st}): {resp}");
    };

    // 1. Start serve, ingest 100,000 OTLP spans via /v1/traces (20 x 5,000), flush, kill, wipe data_dir
    {
        let (_srv, addr) = spawn_srv(free_port());
        let lsn0 = scrape_metric_u64(&addr, "trajectdb_wal_last_lsn");
        println!("TRA17 bin start #1 trajectdb_wal_last_lsn={lsn0}");
        for batch_i in 0..20 {
            post_otlp_spans(&addr, 5_000, &format!("otlp_init_{batch_i}"));
        }
        let (st_f, rf) = send_http(&addr, "POST", "/api/v1/admin/flush", &[], b"");
        assert_eq!(st_f, 200, "flush failed: {rf}");
        let lsn1 = scrape_metric_u64(&addr, "trajectdb_wal_last_lsn");
        println!("TRA17 bin post-flush trajectdb_wal_last_lsn={lsn1}");
        assert!(lsn1 >= 100_000);
    }
    fs::remove_dir_all(&data_bin).unwrap();

    // 2. Restart on wiped dir: WAL LSN metric MUST already be >= 100,000 before ingest!
    //    Ingest 100 more OTLP spans WITHOUT flush, then SIGKILL (ChildGuard::drop calls kill()).
    {
        let (_srv, addr) = spawn_srv(free_port());
        let lsn_after_wipe = scrape_metric_u64(&addr, "trajectdb_wal_last_lsn");
        println!("TRA17 bin start #2 (after wipe) trajectdb_wal_last_lsn={lsn_after_wipe}");
        assert!(
            lsn_after_wipe >= 100_000,
            "WAL LSN must fast-forward past remote flushed_lsn after wipe, got {lsn_after_wipe}"
        );
        post_otlp_spans(&addr, 100, "otlp_post");
        let lsn_after_post = scrape_metric_u64(&addr, "trajectdb_wal_last_lsn");
        println!("TRA17 bin pre-SIGKILL trajectdb_wal_last_lsn={lsn_after_post}");
        assert!(lsn_after_post >= lsn_after_wipe + 100);
    }

    // 3. Restart after SIGKILL: assert COUNT(*) == 100,100 and otlp_post_* == 100!
    {
        let (_srv, addr) = spawn_srv(free_port());
        let lsn_after_kill = scrape_metric_u64(&addr, "trajectdb_wal_last_lsn");
        println!("TRA17 bin start #3 (after SIGKILL) trajectdb_wal_last_lsn={lsn_after_kill}");
        assert!(lsn_after_kill >= 100_100);

        let query_i64 = |sql: &str| -> i64 {
            let body = format!(r#"{{"sql":"{sql}"}}"#);
            let (st, rq) = send_http(
                &addr,
                "POST",
                "/api/v1/query",
                &[("Content-Type", "application/json")],
                body.as_bytes(),
            );
            assert_eq!(st, 200, "query `{sql}` failed: {rq}");
            let jv = json::parse(&rq).unwrap();
            jv.get("rows")
                .and_then(|v| v.as_array())
                .and_then(|r| r.first())
                .and_then(|r| {
                    r.as_object()
                        .and_then(|m| m.values().next())
                        .or_else(|| r.as_array().and_then(|a| a.first()))
                })
                .and_then(|v| v.as_i64())
                .unwrap_or_else(|| panic!("unexpected query response for `{sql}`: {rq}"))
        };

        assert_eq!(query_i64("SELECT COUNT(*) AS cnt FROM spans"), 100_100);
        assert_eq!(
            query_i64("SELECT COUNT(*) AS cnt FROM spans WHERE name LIKE 'otlp_post_%'"),
            100
        );
    }
}

#[test]
fn carry_over_low_lsn_wal_fails_closed_instead_of_silent_skip() {
    let g = DirGuard(temp_dir("carryover"));
    let data_c = g.0.join("data_c");
    let obj_c = g.0.join("obj_c");
    fs::create_dir_all(&obj_c).unwrap();
    let store_c: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_c).unwrap());
    let mk_cfg = || {
        let mut cfg = DbConfig::new(&data_c);
        cfg.node_id = "n1".into();
        cfg.object_store_primary = true;
        cfg.object_store_prefix = "shard-c".into();
        cfg.cold_store = Some(Arc::clone(&store_c));
        cfg.auto_sketch_embeddings = false;
        cfg
    };

    // 1. Flush 200 spans so remote manifest has flushed_lsn >= 200
    {
        let db = TrajectDb::open(mk_cfg()).unwrap();
        let tid = TraceId::new_random();
        let batch: Vec<Span> = (0..200u64)
            .map(|i| Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                name: format!("c_init_{i}"),
                start_ns: 1_700_000_000_000_000_000 + i,
                end_ns: 1_700_000_000_000_000_001 + i,
                ..Span::default()
            })
            .collect();
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();
    }

    // 2. Wipe local data dir, then simulate an OLD pre-fix binary that wrote a Span to a fresh
    //    WAL starting at LSN 1 (while local MANIFEST flushed_lsn is 0) and crashed before flush!
    fs::remove_dir_all(&data_c).unwrap();
    let wal_dir = data_c.join("wal");
    fs::create_dir_all(&wal_dir).unwrap();
    {
        let (mut wal, _, _) =
            WriteAheadLog::open(&wal_dir, 64 * 1024 * 1024, SyncMode::Always).unwrap();
        let sp = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "old_binary_reused_lsn_1".into(),
            start_ns: 1_700_000_500_000_000_000,
            end_ns: 1_700_000_500_000_000_001,
            ..Span::default()
        };
        let lsn = wal.append(WalRecordType::Span, &sp.encode_bin()).unwrap();
        assert_eq!(lsn, 1);
    }

    // 3. Opening on NEW MUST detect the LSN reuse and fail closed with Corruption (never silently skip!)
    let err = match TrajectDb::open(mk_cfg()) {
        Ok(_) => panic!("carry-over low-LSN WAL records MUST fail closed, not silently skip!"),
        Err(e) => e,
    };
    let msg = err.to_string();
    println!("TRA17 carry-over detection error: {msg}");
    assert!(
        msg.contains("WAL LSN reuse detected"),
        "expected 'WAL LSN reuse detected' error, got: {msg}"
    );
}

#[test]
fn post_flush_carry_over_and_gdpr_gated_record_fail_closed() {
    let g = DirGuard(temp_dir("post_flush_carryover"));
    let data_d = g.0.join("data_d");
    let obj_d = g.0.join("obj_d");
    fs::create_dir_all(&obj_d).unwrap();
    let store_d: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_d).unwrap());
    let mk_cfg = || {
        let mut cfg = DbConfig::new(&data_d);
        cfg.node_id = "n1".into();
        cfg.object_store_primary = true;
        cfg.object_store_prefix = "shard-d".into();
        cfg.cold_store = Some(Arc::clone(&store_d));
        cfg.auto_sketch_embeddings = false;
        cfg
    };

    // 1. Flush 500 spans so remote manifest has flushed_lsn >= 500
    {
        let db = TrajectDb::open(mk_cfg()).unwrap();
        let tid = TraceId::new_random();
        let batch: Vec<Span> = (0..500u64)
            .map(|i| Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                name: format!("d_init_{i}"),
                start_ns: 1_700_000_000_000_000_000 + i,
                end_ns: 1_700_000_000_000_000_001 + i,
                ..Span::default()
            })
            .collect();
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();
    }

    // 2. Simulate pre-fix post-flush carry-over (50 + flush + 100):
    //    Local segments/MANIFEST ALREADY persisted the inflated flushed_lsn=500, and the fresh
    //    WAL segment holds FlushMarker(51) + 100 Span records at LSNs 52..=151!
    fs::remove_dir_all(&data_d).unwrap();
    let seg_dir = data_d.join("segments");
    let wal_dir = data_d.join("wal");
    fs::create_dir_all(&seg_dir).unwrap();
    fs::create_dir_all(&wal_dir).unwrap();
    fs::write(seg_dir.join("MANIFEST"), "flushed_lsn=500\nnext_seg=3\n").unwrap();
    {
        let (mut wal, _, _) =
            WriteAheadLog::open(&wal_dir, 64 * 1024 * 1024, SyncMode::Always).unwrap();
        // Write 50 spans -> checkpoint_and_prune(500) -> write 100 spans (LSNs 52..=151)
        let tid = TraceId::new_random();
        for i in 0..50u64 {
            let sp = Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                name: format!("old_50_{i}"),
                start_ns: 1_700_000_400_000_000_000 + i,
                end_ns: 1_700_000_400_000_000_001 + i,
                ..Span::default()
            };
            wal.append(WalRecordType::Span, &sp.encode_bin()).unwrap();
        }
        wal.checkpoint_and_prune(500).unwrap();
        for i in 0..100u64 {
            let sp = Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                name: format!("old_100_{i}"),
                start_ns: 1_700_000_500_000_000_000 + i,
                end_ns: 1_700_000_500_000_000_001 + i,
                ..Span::default()
            };
            wal.append(WalRecordType::Span, &sp.encode_bin()).unwrap();
        }
        assert_eq!(wal.last_lsn(), 151);
    }

    // Open MUST fail closed even though local MANIFEST == mounted flushed_lsn == 500!
    let err = match TrajectDb::open(mk_cfg()) {
        Ok(_) => panic!("post-flush carry-over (50 + flush + 100) MUST fail closed, not silently drop 100 spans!"),
        Err(e) => e,
    };
    let msg = err.to_string();
    println!("TRA17 post-flush carry-over error: {msg}");
    assert!(
        msg.contains("WAL LSN reuse detected"),
        "expected 'WAL LSN reuse detected' error, got: {msg}"
    );

    // 3. Also verify non-Span gated record (`GdprPurgeUser`) triggers the same fail-closed check!
    fs::remove_dir_all(&wal_dir).unwrap();
    fs::create_dir_all(&wal_dir).unwrap();
    {
        let (mut wal, _, _) =
            WriteAheadLog::open(&wal_dir, 64 * 1024 * 1024, SyncMode::Always).unwrap();
        let mut payload = Vec::new();
        payload.extend_from_slice(&1u64.to_le_bytes());
        payload.extend_from_slice(b"user-erased");
        let lsn = wal.append(WalRecordType::GdprPurgeUser, &payload).unwrap();
        assert_eq!(lsn, 1);
    }
    let err_gdpr = match TrajectDb::open(mk_cfg()) {
        Ok(_) => panic!("carry-over low-LSN GdprPurgeUser record MUST fail closed!"),
        Err(e) => e,
    };
    let gmsg = err_gdpr.to_string();
    println!("TRA17 GdprPurgeUser carry-over error: {gmsg}");
    assert!(
        gmsg.contains("WAL LSN reuse detected") && gmsg.contains("GdprPurgeUser"),
        "expected 'WAL LSN reuse detected' naming GdprPurgeUser, got: {gmsg}"
    );
}

#[test]
fn remote_manifest_max_lsn_fast_forwards_above_segments_and_local_flushed() {
    let g = DirGuard(temp_dir("remote_manifest_max_lsn"));
    let data_r = g.0.join("data_r");
    let obj_r = g.0.join("obj_r");
    fs::create_dir_all(&obj_r).unwrap();
    let store_r: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_r).unwrap());
    let mk_cfg = || {
        let mut cfg = DbConfig::new(&data_r);
        cfg.node_id = "n1".into();
        cfg.object_store_primary = true;
        cfg.object_store_prefix = "shard-r".into();
        cfg.cold_store = Some(Arc::clone(&store_r));
        cfg.auto_sketch_embeddings = false;
        cfg
    };

    // 1. Flush 50 spans from n1 -> remote manifest v1 has seg max_lsn ~= 50.
    {
        let db = TrajectDb::open(mk_cfg()).unwrap();
        let tid = TraceId::new_random();
        let batch: Vec<Span> = (0..50u64)
            .map(|i| Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                name: format!("r_init_{i}"),
                start_ns: 1_700_000_000_000_000_000 + i,
                end_ns: 1_700_000_000_000_000_001 + i,
                ..Span::default()
            })
            .collect();
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();
    }

    // 2. Foreign writer commits manifest v2 with `flushed_lsn = 50_000` while mounted segment
    //    only has `max_lsn <= 50`. Because `writer_id != "n1"`, `columnar.flushed_lsn` stays 0
    //    and `seg_max_lsn <= 50`: ONLY `remote_manifest_max_lsn` carries 50_000!
    let cat = ManifestCatalog::new(Arc::clone(&store_r), "shard-r");
    let mut m = cat.load_latest().unwrap().expect("remote manifest must exist");
    m.epoch += 1;
    m.writer_id = "compactor-foreign".into();
    m.flushed_lsn = 50_000;
    assert!(cat.try_commit(&m).unwrap(), "foreign manifest commit must succeed");

    // 3. Wipe local data dir and reopen n1: `trajectdb_wal_last_lsn` MUST fast-forward >= 50_000!
    fs::remove_dir_all(&data_r).unwrap();
    let db = TrajectDb::open(mk_cfg()).unwrap();
    let metrics = db.prometheus_metrics().unwrap();
    let wal_lsn = parse_metric_u64_from_text(&metrics, "trajectdb_wal_last_lsn");
    println!("TRA17 remote_manifest_max_lsn wal_last_lsn={wal_lsn}");
    assert!(
        wal_lsn >= 50_000,
        "WAL must fast-forward past foreign remote_manifest_max_lsn=50000 (not just seg_max_lsn=50), got {wal_lsn}"
    );
}

#[test]
fn restore_from_tape_never_strands_unflushed_wal_entries() {
    let g = DirGuard(temp_dir("restore_tape_lsn"));
    let src_dir = g.0.join("src");
    let dst_dir = g.0.join("dst");
    let tape_path = g.0.join("archive.ttape");

    // 1. Source DB: flush 500 spans (so archived segment has max_lsn >= 500) and archive to tape
    {
        let mut cfg = DbConfig::new(&src_dir);
        cfg.auto_sketch_embeddings = false;
        cfg.copy_allowed_dir = Some(g.0.clone());
        let db = TrajectDb::open(cfg).unwrap();
        let tid = TraceId::new_random();
        let batch: Vec<Span> = (0..500u64)
            .map(|i| Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                name: format!("tape_span_{i}"),
                start_ns: 1_700_000_000_000_000_000 + i,
                end_ns: 1_700_000_000_000_000_001 + i,
                ..Span::default()
            })
            .collect();
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();
        db.query(&format!("ARCHIVE TO TAPE '{}'", tape_path.display()))
            .unwrap();
    }

    // 2. Fresh target DB: ingest 10 unflushed spans (LSNs 1..=10), restore the high-LSN tape,
    //    ingest 10 more unflushed spans, then drop without flush (crash)!
    let mk_dst_cfg = || {
        let mut cfg = DbConfig::new(&dst_dir);
        cfg.auto_sketch_embeddings = false;
        cfg.copy_allowed_dir = Some(g.0.clone());
        cfg
    };
    {
        let db = TrajectDb::open(mk_dst_cfg()).unwrap();
        let tid_pre = TraceId::new_random();
        let pre: Vec<Span> = (0..10u64)
            .map(|i| Span {
                trace_id: tid_pre,
                span_id: SpanId::new_random(),
                name: format!("pre_restore_{i}"),
                start_ns: 1_700_000_100_000_000_000 + i,
                end_ns: 1_700_000_100_000_000_001 + i,
                ..Span::default()
            })
            .collect();
        db.ingest_spans(pre).unwrap();

        db.query(&format!("RESTORE FROM TAPE '{}'", tape_path.display()))
            .unwrap();

        let tid_post = TraceId::new_random();
        let post: Vec<Span> = (0..10u64)
            .map(|i| Span {
                trace_id: tid_post,
                span_id: SpanId::new_random(),
                name: format!("post_restore_{i}"),
                start_ns: 1_700_000_200_000_000_000 + i,
                end_ns: 1_700_000_200_000_000_001 + i,
                ..Span::default()
            })
            .collect();
        db.ingest_spans(post).unwrap();
    }

    // 3. Reopen after crash: MUST boot cleanly with all 520 spans (500 archived + 10 pre + 10 post)!
    {
        let db = TrajectDb::open(mk_dst_cfg()).unwrap();
        let total = db.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0]
            .as_i64()
            .unwrap();
        assert_eq!(total, 520, "expected 520 spans after tape restore + crash, got {total}");
        let pre_cnt = db
            .query("SELECT COUNT(*) FROM spans WHERE name LIKE 'pre_restore_%'")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap();
        assert_eq!(pre_cnt, 10, "pre-restore unflushed spans must not be stranded below restored flushed_lsn");
        let post_cnt = db
            .query("SELECT COUNT(*) FROM spans WHERE name LIKE 'post_restore_%'")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap();
        assert_eq!(post_cnt, 10, "post-restore unflushed spans must survive crash");
    }
}

#[test]
fn normal_ingest_flush_ingest_crash_recovers_cleanly() {
    let g = DirGuard(temp_dir("normal_control"));
    let data = g.0.join("data");
    let mk_cfg = || {
        let mut cfg = DbConfig::new(&data);
        cfg.auto_sketch_embeddings = false;
        cfg
    };
    {
        let db = TrajectDb::open(mk_cfg()).unwrap();
        let tid = TraceId::new_random();
        let b1: Vec<Span> = (0..100u64)
            .map(|i| Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                name: format!("ctl_flushed_{i}"),
                start_ns: 1_700_000_000_000_000_000 + i,
                end_ns: 1_700_000_000_000_000_001 + i,
                ..Span::default()
            })
            .collect();
        db.ingest_spans(b1).unwrap();
        db.flush().unwrap();
        let b2: Vec<Span> = (0..50u64)
            .map(|i| Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                name: format!("ctl_unflushed_{i}"),
                start_ns: 1_700_000_100_000_000_000 + i,
                end_ns: 1_700_000_100_000_000_001 + i,
                ..Span::default()
            })
            .collect();
        db.ingest_spans(b2).unwrap();
    }
    let db = TrajectDb::open(mk_cfg()).unwrap();
    let total = db.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(total, 150, "positive control: normal flush + ingest + crash must recover all 150 spans");
}

#[test]
fn carry_over_crossing_the_old_watermark_is_refused() {
    let g = DirGuard(temp_dir("crossing"));
    let data = g.0.join("db");
    let mut cfg = DbConfig::new(&data);
    cfg.object_store_primary = true;
    cfg.node_id = "same-writer".into();
    cfg.cold_store = Some(Arc::new(LocalFsObjectStore::new(g.0.join("objects")).unwrap()));
    let db = TrajectDb::open(cfg.clone()).unwrap();
    db.ingest_spans(vec![Span::default(); 100]).unwrap();
    db.flush().unwrap();
    drop(db);
    fs::rename(data.join("wal"), g.0.join("initial-wal")).unwrap();
    let (mut wal, _, _) = WriteAheadLog::open(data.join("wal"), 65536, SyncMode::Always).unwrap();
    let mut span = Span { trace_id: TraceId::new_random(), ..Span::default() };
    for i in 1..=150 {
        if i == 51 { wal.checkpoint_and_prune(50).unwrap(); }
        span.span_id = SpanId::new_random();
        span.name = format!("legacy_{i}");
        wal.append(WalRecordType::Span, &span.encode_bin()).unwrap();
    }
    assert_eq!(wal.last_lsn(), 151);
    drop(wal);
    let path = data.join("wal/wal_00000002.log");
    let prior = fs::read(&path).unwrap();
    match TrajectDb::open(cfg) {
        Ok(_) => panic!("legacy tail crossed the watermark without warning"),
        Err(err) => assert!(err.to_string().contains("WAL LSN reuse detected"), "{err}"),
    }
    assert_eq!(fs::read(path).unwrap(), prior);
}

#[test]
fn trace_erasure_and_rebalance_cannot_be_skipped() {
    for kind in [WalRecordType::GdprPurgeTrace, WalRecordType::RebalancePruneSpans] {
        let g = DirGuard(temp_dir("gated"));
        let seg_dir = g.0.join("segments");
        fs::create_dir_all(&seg_dir).unwrap();
        fs::write(seg_dir.join("MANIFEST"), "flushed_lsn=500\nnext_seg=3\n").unwrap();
        let (mut wal, _, _) = WriteAheadLog::open(g.0.join("wal"), 65536, SyncMode::Always).unwrap();
        wal.append(kind, &[1; 16]).unwrap();
        drop(wal);
        match TrajectDb::open_path(&g.0) {
            Ok(_) => panic!("{kind:?} below watermark was silently skipped"),
            Err(e) => {
                let text = e.to_string();
                assert!(text.contains("WAL LSN reuse detected") && text.contains(&format!("{kind:?}")), "{text}");
            }
        }
    }
}

#[test]
fn tape_restore_propagates_checkpoint_failure() {
    let g = DirGuard(temp_dir("prune"));
    let tape = g.0.join("source.ttape");
    let src = TrajectDb::open_path(g.0.join("source")).unwrap();
    src.ingest_spans(vec![Span::default(); 10]).unwrap();
    src.archive_to_tape(&tape, None, false).unwrap();
    let dest = g.0.join("dest");
    let db = TrajectDb::open_path(&dest).unwrap();
    db.ingest_span(Span::default()).unwrap();
    let blocked = dest.join("wal/wal_00000002.log");
    fs::create_dir(&blocked).unwrap();
    let err = db.restore_from_tape(&tape).expect_err("checkpoint error must propagate");
    let msg = err.to_string().to_ascii_lowercase();
    assert!(
        msg.contains("already exists") || msg.contains("is a directory"),
        "{err}"
    );
    fs::remove_dir(&blocked).unwrap();
    db.restore_from_tape(&tape).unwrap();
    drop(db);
    let reopened = TrajectDb::open_path(&dest).unwrap();
    assert_eq!(reopened.query("SELECT count(*) FROM spans").unwrap().rows[0][0].as_i64(), Some(11));
}

#[test]
fn new_segment_above_a_real_checkpoint_is_replay_safe() {
    let g = DirGuard(temp_dir("post_publish_crash"));
    let data = g.0.join("db");
    let mut cfg = DbConfig::new(&data);
    cfg.object_store_primary = true;
    cfg.node_id = "writer".into();
    cfg.cold_store = Some(Arc::new(LocalFsObjectStore::new(g.0.join("objects")).unwrap()));
    {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        db.ingest_spans(vec![Span::default(); 10]).unwrap();
        db.flush().unwrap();
        db.ingest_spans(vec![Span::default(); 20]).unwrap();
        // Leave the previous marker plus a complete, newly published range in
        // the active WAL, as after an interruption before the second prune.
        let blocked = data.join("wal/wal_00000003.log");
        fs::create_dir(&blocked).unwrap();
        let err = db.flush().expect_err("the checkpoint must reach the failed rotation");
        let msg = err.to_string().to_ascii_lowercase();
        assert!(
            msg.contains("already exists") || msg.contains("is a directory"),
            "{err}"
        );
        fs::remove_dir(&blocked).unwrap();
    }
    let db = TrajectDb::open(cfg).unwrap();
    assert_eq!(db.query("SELECT count(*) FROM spans").unwrap().rows[0][0].as_i64(), Some(30));
    assert!(db.stats().unwrap().last_lsn >= db.stats().unwrap().flushed_lsn);
}

#[test]
fn carry_over_crossing_watermark_with_multiple_pre_loss_segments_is_refused() {
    let g = DirGuard(temp_dir("crossing_multi_preloss"));
    let data = g.0.join("db");
    let mut cfg = DbConfig::new(&data);
    cfg.object_store_primary = true;
    cfg.node_id = "same-writer".into();
    cfg.cold_store = Some(Arc::new(LocalFsObjectStore::new(g.0.join("objects")).unwrap()));
    {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        let tid = TraceId::new_random();
        let batch1: Vec<Span> = (0..50)
            .map(|i| Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                name: format!("pre_loss_a_{i}"),
                ..Span::default()
            })
            .collect();
        db.ingest_spans(batch1).unwrap();
        db.flush().unwrap();
        let batch2: Vec<Span> = (0..50)
            .map(|i| Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                name: format!("pre_loss_b_{i}"),
                ..Span::default()
            })
            .collect();
        db.ingest_spans(batch2).unwrap();
        db.flush().unwrap();
    }
    fs::rename(data.join("wal"), g.0.join("initial-wal")).unwrap();
    let (mut wal, _, _) = WriteAheadLog::open(data.join("wal"), 65536, SyncMode::Always).unwrap();
    let tid_post = TraceId::new_random();
    for i in 1..=150u64 {
        if i == 51 {
            wal.checkpoint_and_prune(50).unwrap();
        }
        let sp = Span {
            trace_id: tid_post,
            span_id: SpanId::new_random(),
            name: format!("post_loss_{i}"),
            ..Span::default()
        };
        wal.append(WalRecordType::Span, &sp.encode_bin()).unwrap();
    }
    assert_eq!(wal.last_lsn(), 151);
    drop(wal);
    match TrajectDb::open(cfg) {
        Ok(_) => panic!("post-loss tail crossing watermark with 2+ pre-loss segments must be refused"),
        Err(err) => assert!(err.to_string().contains("WAL LSN reuse detected"), "{err}"),
    }
}

/// Reverse case of the multi-segment refusal. A publish lands but its WAL checkpoint is
/// interrupted, so the old marker stays in the WAL. While the shard is down, a compactor merges
/// the published segments, so the segment that holds the tail now starts at or below the
/// checkpoint cutoff. Coverage is proved by span identity, so the shard boots with every span.
/// The old LSN-range rule (a covering segment must start above the cutoff) refused this store.
/// (`db.compact()` cannot stand in for the compactor: it flushes first, and that flush writes a
/// fresh marker, so reopen would never reach the coverage check.)
#[test]
fn compacted_covering_segment_after_interrupted_publish_is_allowed() {
    let g = DirGuard(temp_dir("post_publish_compacted"));
    let data = g.0.join("db");
    let store: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(g.0.join("objects")).unwrap());
    let mut cfg = DbConfig::new(&data);
    cfg.object_store_primary = true;
    cfg.node_id = "writer".into();
    cfg.object_store_prefix = "shard-c".into();
    cfg.cold_store = Some(Arc::clone(&store));
    {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        db.ingest_spans(named_spans("cmp_a", 10)).unwrap();
        db.flush().unwrap();
        db.ingest_spans(named_spans("cmp_b", 20)).unwrap();
        let blocked = data.join("wal/wal_00000003.log");
        fs::create_dir(&blocked).unwrap();
        let _ = db
            .flush()
            .expect_err("checkpoint rotation should fail while dir blocks wal_00000003.log");
        fs::remove_dir(&blocked).unwrap();
        // The shard stops here: any later flush would write a fresh marker.
    }
    let (marker_lsn, cutoff, entries) = assert_stale_checkpoint(&data, &g.0.join("wal_probe"));
    let tail_max = entries
        .iter()
        .filter(|e| e.record_type == WalRecordType::Span && e.lsn > marker_lsn)
        .map(|e| e.lsn)
        .max()
        .expect("spans above the stale marker");

    // While the shard is down, a compactor merges both published segments.
    let scratch = g.0.join("compactor");
    fs::create_dir_all(&scratch).unwrap();
    let compactor = StatelessCompactor::new(
        "compactor-foreign",
        Arc::clone(&store),
        "shard-c",
        &scratch,
        None,
    )
    .unwrap();
    let report = compactor.compact_once(16, 100_000).unwrap();
    assert!(report.committed && report.input_segments >= 2, "{report:?}");
    let manifest = ManifestCatalog::new(Arc::clone(&store), "shard-c")
        .load_latest()
        .unwrap()
        .unwrap();
    let segments = manifest.all_segments(store.as_ref()).unwrap();
    assert!(
        segments
            .iter()
            .any(|s| s.min_lsn <= cutoff && s.max_lsn >= tail_max),
        "the merged segment must start at or below cutoff {cutoff} and hold the tail up to {tail_max}: {segments:?}"
    );
    assert!(
        !segments.iter().any(|s| s.min_lsn > cutoff),
        "no segment may start above the cutoff, or the LSN-range rule would pass as well: {segments:?}"
    );

    let db = TrajectDb::open(cfg).expect("a merged covering segment must not block boot");
    assert_eq!(
        db.query("SELECT count(*) FROM spans").unwrap().rows[0][0].as_i64(),
        Some(30)
    );
    assert_eq!(
        db.query("SELECT count(*) FROM spans WHERE name LIKE 'cmp_b_%'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(20)
    );
}

/// A span erased after it was written and before an interrupted publish is absent from the
/// published segment on purpose. The later prune record in the same WAL accounts for it, so the
/// shard boots instead of refusing a consistent store, and the erased trace stays erased.
#[test]
fn span_erased_before_interrupted_publish_boots() {
    let g = DirGuard(temp_dir("erased_before_publish"));
    let data = g.0.join("db");
    let mut cfg = DbConfig::new(&data);
    cfg.object_store_primary = true;
    cfg.node_id = "writer".into();
    cfg.cold_store = Some(Arc::new(LocalFsObjectStore::new(g.0.join("objects")).unwrap()));
    {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        db.ingest_spans(named_spans("first", 10)).unwrap();
        db.flush().unwrap();
        // Erased spans first and kept spans after them, so the published segment (and the local
        // flushed watermark) reaches past every erased span.
        let erased = named_spans("erased", 5);
        let erased_trace = erased[0].trace_id;
        db.ingest_spans(erased).unwrap();
        db.ingest_spans(named_spans("kept", 20)).unwrap();
        db.purge_trace_spans_only(&erased_trace).unwrap();
        let blocked = data.join("wal/wal_00000003.log");
        fs::create_dir(&blocked).unwrap();
        let err = db.flush().expect_err("the checkpoint must reach the failed rotation");
        let msg = err.to_string().to_ascii_lowercase();
        assert!(
            msg.contains("already exists") || msg.contains("is a directory"),
            "{err}"
        );
        fs::remove_dir(&blocked).unwrap();
    }
    // Precondition: the erased spans sit inside the range the coverage check reads, and the
    // prune record follows them.
    let (marker_lsn, _, entries) = assert_stale_checkpoint(&data, &g.0.join("wal_probe"));
    let flushed = local_manifest_flushed_lsn(&data);
    let erased_lsns: Vec<u64> = entries
        .iter()
        .filter(|e| {
            e.record_type == WalRecordType::Span
                && e.lsn > marker_lsn
                && e.lsn <= flushed
                && Span::decode_bin(&e.payload).is_ok_and(|s| s.name.starts_with("erased_"))
        })
        .map(|e| e.lsn)
        .collect();
    assert_eq!(
        erased_lsns.len(),
        5,
        "all erased spans must lie between marker {marker_lsn} and flushed_lsn {flushed}"
    );
    assert!(
        entries.iter().any(|e| e.record_type == WalRecordType::RebalancePruneSpans
            && erased_lsns.iter().all(|&lsn| e.lsn > lsn)),
        "the prune record must follow the erased spans"
    );

    let db = TrajectDb::open(cfg)
        .expect("a span erased before the interrupted publish must not block boot");
    let count = |sql: &str| db.query(sql).unwrap().rows[0][0].as_i64();
    assert_eq!(count("SELECT count(*) FROM spans"), Some(30));
    assert_eq!(count("SELECT count(*) FROM spans WHERE name LIKE 'kept_%'"), Some(20));
    assert_eq!(count("SELECT count(*) FROM spans WHERE name LIKE 'erased_%'"), Some(0));
}

/// an LWW tombstone frame goes to the WAL only, so no segment ever holds it. A delete
/// of a key that was never written and a delete of a key in the segment published before the
/// checkpoint, followed by more rows and an interrupted publish, leave both frames between the
/// stale marker and the local flushed watermark. The rows after them are covered by the
/// published segment, so the shard boots and both keys stay deleted.
#[test]
fn lww_tombstones_before_interrupted_publish_boot() {
    let g = DirGuard(temp_dir("lww_tombstones_before_publish"));
    let data = g.0.join("db");
    let mut cfg = DbConfig::new(&data);
    cfg.object_store_primary = true;
    cfg.node_id = "writer".into();
    cfg.cold_store = Some(Arc::new(LocalFsObjectStore::new(g.0.join("objects")).unwrap()));
    let first = named_spans("first", 10);
    // K is `first_3`; D is never written, so its delete takes the Phase 4 `None` branch.
    let (k_tid, k_sid) = (first[3].trace_id, first[3].span_id);
    let (d_tid, d_sid) = (TraceId::new_random(), SpanId::new_random());
    let tombstone = |trace_id: TraceId, span_id: SpanId| {
        let mut sp = Span {
            trace_id,
            span_id,
            start_ns: 1_700_000_000_000_000_500,
            end_ns: 1_700_000_000_000_000_501,
            ..Span::default()
        };
        sp.attributes.insert("_version".into(), json::JsonValue::Int(1));
        sp.attributes.insert("is_deleted".into(), json::JsonValue::Bool(true));
        sp
    };
    {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        db.ingest_spans(first).unwrap();
        db.flush().unwrap();
        assert_eq!(db.ingest_spans_lww(vec![tombstone(d_tid, d_sid)]).unwrap(), 1);
        assert_eq!(db.ingest_spans_lww(vec![tombstone(k_tid, k_sid)]).unwrap(), 1);
        db.ingest_spans(named_spans("kept", 20)).unwrap();
        let blocked = data.join("wal/wal_00000003.log");
        fs::create_dir(&blocked).unwrap();
        let err = db.flush().expect_err("the checkpoint must reach the failed rotation");
        let msg = err.to_string().to_ascii_lowercase();
        assert!(
            msg.contains("already exists") || msg.contains("is a directory"),
            "{err}"
        );
        fs::remove_dir(&blocked).unwrap();
    }
    // Precondition: both tombstone frames sit inside the range the coverage check reads.
    let (marker_lsn, _, entries) = assert_stale_checkpoint(&data, &g.0.join("wal_probe"));
    let flushed = local_manifest_flushed_lsn(&data);
    let mut tombstoned: Vec<(TraceId, SpanId)> = entries
        .iter()
        .filter(|e| {
            e.record_type == WalRecordType::Span && e.lsn > marker_lsn && e.lsn <= flushed
        })
        .filter_map(|e| Span::decode_bin(&e.payload).ok())
        .filter(Span::is_lww_deleted)
        .map(|sp| (sp.trace_id, sp.span_id))
        .collect();
    tombstoned.sort();
    let mut want = vec![(d_tid, d_sid), (k_tid, k_sid)];
    want.sort();
    assert_eq!(
        tombstoned,
        want,
        "both tombstone frames must lie between marker {marker_lsn} and flushed_lsn {flushed}"
    );

    let db = TrajectDb::open(cfg)
        .expect("LWW tombstones before an interrupted publish must not block boot");
    let count = |sql: &str| db.query(sql).unwrap().rows[0][0].as_i64();
    assert_eq!(count("SELECT count(*) FROM spans"), Some(29));
    assert_eq!(count("SELECT count(*) FROM spans WHERE name LIKE 'kept_%'"), Some(20));
    assert_eq!(count("SELECT count(*) FROM spans WHERE name LIKE 'first_%'"), Some(9));
    assert_eq!(count("SELECT count(*) FROM spans WHERE name = 'first_3'"), Some(0));
    let d_sql = format!("SELECT count(*) FROM spans WHERE trace_id = '{}'", d_tid.to_hex());
    assert_eq!(count(d_sql.as_str()), Some(0));
}

/// The erase rule exempts a span only on an exact match. A later prune of an unrelated trace
/// leaves a legacy LSN-reuse tail refused, and a tail whose spans were all erased is refused as
/// well, because no surviving span proves coverage.
#[test]
fn erase_records_do_not_hide_lsn_reuse() {
    for erase_own_trace in [false, true] {
        let g = DirGuard(temp_dir("erase_reuse"));
        let data = g.0.join("db");
        let mut cfg = DbConfig::new(&data);
        cfg.object_store_primary = true;
        cfg.node_id = "same-writer".into();
        cfg.cold_store = Some(Arc::new(LocalFsObjectStore::new(g.0.join("objects")).unwrap()));
        {
            let db = TrajectDb::open(cfg.clone()).unwrap();
            db.ingest_spans(named_spans("pre_loss_a", 50)).unwrap();
            db.flush().unwrap();
            db.ingest_spans(named_spans("pre_loss_b", 50)).unwrap();
            db.flush().unwrap();
        }
        fs::rename(data.join("wal"), g.0.join("initial-wal")).unwrap();
        let (mut wal, _, _) =
            WriteAheadLog::open(data.join("wal"), 65536, SyncMode::Always).unwrap();
        let tid_post = TraceId::new_random();
        for i in 1..=150u64 {
            if i == 51 {
                wal.checkpoint_and_prune(50).unwrap();
            }
            let sp = Span {
                trace_id: tid_post,
                span_id: SpanId::new_random(),
                name: format!("post_loss_{i}"),
                ..Span::default()
            };
            wal.append(WalRecordType::Span, &sp.encode_bin()).unwrap();
        }
        let pruned = if erase_own_trace {
            tid_post
        } else {
            TraceId::new_random()
        };
        wal.append(WalRecordType::RebalancePruneSpans, &pruned.0)
            .unwrap();
        drop(wal);
        match TrajectDb::open(cfg) {
            Ok(_) => panic!(
                "a reused tail must stay refused when the later prune erases {}",
                if erase_own_trace { "every reused span" } else { "an unrelated trace" }
            ),
            Err(err) => assert!(err.to_string().contains("WAL LSN reuse detected"), "{err}"),
        }
    }
}

/// Entries of the shard's WAL, read from a copy of `wal/` so the inspection cannot rewrite the
/// files the next open replays.
fn read_wal_copy(data: &Path, scratch: &Path) -> Vec<WalEntry> {
    fs::create_dir_all(scratch).unwrap();
    for entry in fs::read_dir(data.join("wal")).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            fs::copy(&path, scratch.join(path.file_name().unwrap())).unwrap();
        }
    }
    let (wal, entries, _) = WriteAheadLog::open(scratch, 65536, SyncMode::Always).unwrap();
    drop(wal);
    entries
}

/// `flushed_lsn` from the shard's local segment `MANIFEST`.
fn local_manifest_flushed_lsn(data: &Path) -> u64 {
    fs::read_to_string(data.join("segments/MANIFEST"))
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix("flushed_lsn="))
        .and_then(|value| value.trim().parse().ok())
        .expect("flushed_lsn in the local segment MANIFEST")
}

/// Assert that an interrupted checkpoint left its marker below the local flushed watermark with
/// spans in between, so the next open must prove coverage of that range by span identity.
/// Returns the marker LSN, its checkpoint cutoff and the WAL entries.
fn assert_stale_checkpoint(data: &Path, scratch: &Path) -> (u64, u64, Vec<WalEntry>) {
    let entries = read_wal_copy(data, scratch);
    let flushed = local_manifest_flushed_lsn(data);
    let marker = entries
        .iter()
        .rev()
        .find(|e| e.record_type == WalRecordType::FlushMarker)
        .expect("checkpoint marker in the WAL");
    let marker_lsn = marker.lsn;
    let cutoff = u64::from_le_bytes(
        marker
            .payload
            .as_slice()
            .try_into()
            .expect("8-byte checkpoint cutoff"),
    );
    assert!(
        marker_lsn < flushed,
        "checkpoint marker {marker_lsn} must be stale (local flushed_lsn {flushed})"
    );
    assert!(
        entries.iter().any(|e| e.record_type == WalRecordType::Span
            && e.lsn > marker_lsn
            && e.lsn <= flushed),
        "spans must sit between marker {marker_lsn} and local flushed_lsn {flushed}"
    );
    (marker_lsn, cutoff, entries)
}

fn named_spans(prefix: &str, n: u64) -> Vec<Span> {
    let tid = TraceId::new_random();
    (0..n)
        .map(|i| Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            name: format!("{prefix}_{i}"),
            start_ns: 1_700_000_000_000_000_000 + i,
            end_ns: 1_700_000_000_000_000_001 + i,
            ..Span::default()
        })
        .collect()
}

/// Positive control for the reuse check: after an interruption between publish and WAL
/// prune, the published segment really holds the tail above the checkpoint, so the shard
/// boots and keeps every span (random ids, so the span-identity check is exercised).
#[test]
fn published_segment_holding_the_tail_boots_with_every_span() {
    let g = DirGuard(temp_dir("post_publish_named"));
    let data = g.0.join("db");
    let mut cfg = DbConfig::new(&data);
    cfg.object_store_primary = true;
    cfg.node_id = "writer".into();
    cfg.cold_store = Some(Arc::new(LocalFsObjectStore::new(g.0.join("objects")).unwrap()));
    {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        db.ingest_spans(named_spans("ctl_first", 10)).unwrap();
        db.flush().unwrap();
        db.ingest_spans(named_spans("ctl_second", 20)).unwrap();
        let blocked = data.join("wal/wal_00000003.log");
        fs::create_dir(&blocked).unwrap();
        let err = db.flush().expect_err("the checkpoint must reach the failed rotation");
        let msg = err.to_string().to_ascii_lowercase();
        assert!(
            msg.contains("already exists") || msg.contains("is a directory"),
            "{err}"
        );
        fs::remove_dir(&blocked).unwrap();
    }
    let db = TrajectDb::open(cfg).unwrap();
    assert_eq!(db.query("SELECT count(*) FROM spans").unwrap().rows[0][0].as_i64(), Some(30));
    assert_eq!(
        db.query("SELECT count(*) FROM spans WHERE name LIKE 'ctl_second_%'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(20)
    );
}
