use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json;
use trajectdb::crypto::blake3::hmac_sha256;
use trajectdb::security::enterprise::{AuditEvent, AuditLogger};
use trajectdb::server::http::spawn_server;
use trajectdb::{DbConfig, TrajectDb};

struct DirGuard(PathBuf);
impl DirGuard {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("tra375_{tag}_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn seed_ledger_fast(path: &std::path::Path, count: usize, first_action: &str) -> Arc<AuditLogger> {
    let logger = Arc::new(AuditLogger::open(path, false).unwrap());
    // Write 1st event with `first_action`, then bulk valid events with buffered writes
    logger
        .log_event_buffered("admin", "admin", "default", first_action, "/api/v1/kms", "ok")
        .unwrap();
    for i in 1..count {
        let action = if i % 10 == 0 {
            "auth.success"
        } else {
            "sql.query"
        };
        logger
            .log_event_buffered("user", "reader", "default", action, "SELECT 1", "ok")
            .unwrap();
    }
    logger
}

fn http_get(addr: &str, path: &str) -> (u16, String) {
    let mut stream = TcpStream::connect_timeout(
        &addr.parse().unwrap(),
        Duration::from_secs(3),
    )
    .unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    let _ = stream.read_to_string(&mut raw);
    let status = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body = raw.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body)
}

/// File oracle: the last `limit` events in the ledger file whose action matches
/// `filter` with the same case-insensitive prefix rule as `query_logs`.
fn oracle_last_matching(
    path: &std::path::Path,
    limit: usize,
    filter: Option<&str>,
) -> Vec<AuditEvent> {
    let text = fs::read_to_string(path).unwrap();
    let mut matching: Vec<AuditEvent> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .filter_map(|line| json::parse(line).ok())
        .filter_map(|value| AuditEvent::from_json(&value).ok())
        .filter(|ev| {
            filter.is_none_or(|p| {
                ev.action
                    .get(..p.len())
                    .is_some_and(|s| s.eq_ignore_ascii_case(p))
            })
        })
        .collect();
    let keep = limit.clamp(1, 10_000);
    let skip = matching.len().saturating_sub(keep);
    matching.split_off(skip)
}

fn seq_and_hash(evs: &[AuditEvent]) -> Vec<(u64, String)> {
    evs.iter().map(|e| (e.seq, e.entry_hash.clone())).collect()
}

/// Recompute the keyed v2 entry MAC of `ev` (HMAC-SHA256 over the length-prefixed fields).
fn keyed_v2_hash(mac_key: &[u8; 32], ev: &AuditEvent) -> String {
    let mut payload = Vec::with_capacity(256);
    payload.extend_from_slice(b"trajectdb-siem-audit-v2:");
    payload.extend_from_slice(&ev.seq.to_le_bytes());
    payload.extend_from_slice(&ev.ts_ns.to_le_bytes());
    for field in [
        ev.prev_hash.as_str(),
        ev.actor.as_str(),
        ev.role.as_str(),
        ev.tenant.as_str(),
        ev.action.as_str(),
        ev.resource.as_str(),
        ev.outcome.as_str(),
    ] {
        payload.extend_from_slice(&(field.len() as u64).to_le_bytes());
        payload.extend_from_slice(field.as_bytes());
    }
    let bytes = hmac_sha256(mac_key, &payload);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn audit_query_logs_matches_file_tail_for_filters_limits_and_routes() {
    let tmp_small = DirGuard::new("oracle_small");
    let small_path = tmp_small.0.join("audit").join("siem_audit.jsonl");
    let small_logger = seed_ledger_fast(&small_path, 4_000, "kms_rotate");

    // 12k events: above the 10_000 cap, so limit=10000 stops mid-file, and spans many 64 KiB blocks.
    let tmp_large = DirGuard::new("oracle_large");
    let large_path = tmp_large.0.join("audit").join("siem_audit.jsonl");
    let large_logger = seed_ledger_fast(&large_path, 12_000, "kms_rotate");

    for (label, logger, path) in [
        ("4k", &small_logger, &small_path),
        ("12k", &large_logger, &large_path),
    ] {
        for limit in [1usize, 200, 10_000] {
            for filter in [None, Some("sql.query"), Some("kms_rotate"), Some("auth.")] {
                let got = logger.query_logs(limit, filter).unwrap();
                let want = oracle_last_matching(path, limit, filter);
                assert!(
                    !want.is_empty(),
                    "{label} limit={limit} filter={filter:?}: oracle found no events"
                );
                assert_eq!(
                    seq_and_hash(&got),
                    seq_and_hash(&want),
                    "{label} limit={limit} filter={filter:?}: query_logs differs from the file's last matching lines"
                );
            }
        }
    }

    drop(small_logger);
    drop(large_logger);
    let mut cfg = DbConfig::new(&tmp_large.0);
    cfg.audit_fsync = false;
    let db = TrajectDb::open(cfg).unwrap();
    let srv = spawn_server(db, "127.0.0.1:0", 2).unwrap();

    // JSON route, exact prefix filter at the 10_000 cap.
    let (code, body) = http_get(&srv.addr, "/api/v1/audit/logs?limit=10000&action=sql.query");
    assert_eq!(code, 200, "body: {body}");
    let want = oracle_last_matching(&large_path, 10_000, Some("sql.query"));
    let parsed = json::parse(&body).expect("audit logs JSON body");
    let got_seqs: Vec<u64> = parsed
        .get("entries")
        .and_then(|v| v.as_array())
        .expect("entries array")
        .iter()
        .map(|e| e.get("seq").and_then(|s| s.as_u64()).expect("entry seq"))
        .collect();
    assert_eq!(got_seqs.len(), 10_000);
    assert_eq!(got_seqs, want.iter().map(|e| e.seq).collect::<Vec<u64>>());

    // CEF route, prefix filter.
    let (code, body) = http_get(&srv.addr, "/api/v1/audit/logs?limit=200&action=auth.&format=cef");
    assert_eq!(code, 200, "body: {body}");
    let want = oracle_last_matching(&large_path, 200, Some("auth."));
    let got_lines: Vec<&str> = body.lines().filter(|l| !l.is_empty()).collect();
    let want_lines: Vec<String> = want.iter().map(|e| e.to_cef()).collect();
    assert_eq!(got_lines.len(), 200);
    assert_eq!(got_lines, want_lines);

    srv.stop();
}

#[test]
fn audit_query_logs_and_verify_chain_do_not_hold_append_mutex() {
    let tmp = DirGuard::new("lock_free");
    let path = tmp.0.join("audit").join("siem_audit.jsonl");
    let logger = seed_ledger_fast(&path, 80_000, "kms_rotate");

    // 1a. Full-file query_logs scan must NOT block log_event_buffered
    let lg1 = Arc::clone(&logger);
    let scan_thread = std::thread::spawn(move || {
        let res = lg1.query_logs(10, Some("no.such.action")).unwrap();
        assert!(res.is_empty());
        Instant::now()
    });
    std::thread::sleep(Duration::from_millis(15));
    let t_append_start = Instant::now();
    logger
        .log_event_buffered("u", "reader", "default", "sql.query", "SELECT 1", "ok")
        .unwrap();
    let append_done = Instant::now();
    let scan_done = scan_thread.join().unwrap();
    assert!(
        append_done < scan_done || append_done.duration_since(t_append_start) < Duration::from_millis(25),
        "append was stalled by query_logs scan (append took {:?}, scan finished {:?} later)",
        append_done.duration_since(t_append_start),
        scan_done.saturating_duration_since(append_done)
    );

    // 1b. Full-file verify_chain must NOT block log_event_buffered
    let lg2 = Arc::clone(&logger);
    let verify_thread = std::thread::spawn(move || {
        let rep = lg2.verify_chain().unwrap();
        assert!(rep.valid, "verify_chain failed: {rep:?}");
        Instant::now()
    });
    std::thread::sleep(Duration::from_millis(15));
    let t_append2 = Instant::now();
    logger
        .log_event_buffered("u", "reader", "default", "sql.query", "SELECT 2", "ok")
        .unwrap();
    let append2_done = Instant::now();
    let verify_done = verify_thread.join().unwrap();
    assert!(
        append2_done < verify_done || append2_done.duration_since(t_append2) < Duration::from_millis(25),
        "append was stalled by verify_chain (append took {:?})",
        append2_done.duration_since(t_append2)
    );
}

#[test]
fn audit_query_logs_is_bounded_for_small_limits_and_passes_positive_controls() {
    let tmp_small = DirGuard::new("small");
    let small_path = tmp_small.0.join("audit").join("siem_audit.jsonl");
    let small_logger = seed_ledger_fast(&small_path, 4_000, "kms_rotate");

    let tmp_large = DirGuard::new("large");
    let large_path = tmp_large.0.join("audit").join("siem_audit.jsonl");
    let large_logger = seed_ledger_fast(&large_path, 100_000, "kms_rotate");

    // Warm up
    let _ = small_logger.query_logs(1, None).unwrap();
    let _ = large_logger.query_logs(1, None).unwrap();

    // 2. Compare 100k vs 4k for limit=1 and limit=200 (must stay < 5x, not 25x)
    for lim in [1usize, 200usize] {
        let t_s = Instant::now();
        for _ in 0..10 {
            let evs = small_logger.query_logs(lim, None).unwrap();
            assert_eq!(evs.len(), lim);
            assert_eq!(evs.last().unwrap().seq, 4_000);
        }
        let d_small = t_s.elapsed().max(Duration::from_micros(500));

        let t_l = Instant::now();
        for _ in 0..10 {
            let evs = large_logger.query_logs(lim, None).unwrap();
            assert_eq!(evs.len(), lim);
            assert_eq!(evs.last().unwrap().seq, 100_000);
            for w in evs.windows(2) {
                assert!(w[0].seq < w[1].seq, "events must be in ascending seq order");
            }
        }
        let d_large = t_l.elapsed();
        assert!(
            d_large.as_secs_f64() < d_small.as_secs_f64() * 5.0 + 0.05,
            "limit={lim} scaled with file size: small={d_small:?}, large={d_large:?}"
        );
    }

    // Positive controls:
    // - First event (`kms_rotate`) is still found even after 100k events
    let kms_evs = large_logger.query_logs(50, Some("kms_rotate")).unwrap();
    assert_eq!(kms_evs.len(), 1);
    assert_eq!(kms_evs[0].seq, 1);
    assert_eq!(kms_evs[0].action, "kms_rotate");

    // - Prefix filter (`auth.`) returns last matching lines in ascending seq order
    let auth_evs = small_logger.query_logs(25, Some("auth.")).unwrap();
    assert_eq!(auth_evs.len(), 25);
    assert!(auth_evs.iter().all(|e| e.action == "auth.success"));
    for w in auth_evs.windows(2) {
        assert!(w[0].seq < w[1].seq);
    }

    // 3. HTTP CEF export on large ledger
    let large_dir = tmp_large.0.clone();
    drop(large_logger);
    let mut cfg = DbConfig::new(&large_dir);
    cfg.audit_fsync = false;
    let db = TrajectDb::open(cfg).unwrap();
    let srv = spawn_server(db, "127.0.0.1:0", 2).unwrap();
    let t_http = Instant::now();
    let (code, body) = http_get(&srv.addr, "/api/v1/audit/logs?limit=1&format=cef");
    let http_dur = t_http.elapsed();
    assert_eq!(code, 200);
    assert!(body.contains("CEF:0|"), "body: {body}");
    assert!(
        http_dur < Duration::from_millis(250),
        "HTTP limit=1 CEF export on 100k ledger took {http_dur:?}"
    );
    srv.stop();
}

#[test]
fn audit_concurrent_export_and_append_stays_valid_and_untorn() {
    let tmp = DirGuard::new("conc");
    let path = tmp.0.join("audit").join("siem_audit.jsonl");
    const MAC_KEY: [u8; 32] = [0x5a; 32];
    let logger = Arc::new(AuditLogger::open_with_key(&path, false, Some(MAC_KEY)).unwrap());
    let stop = Arc::new(AtomicBool::new(false));
    // Appends started (counted before the call) and finished (counted after it returns).
    let started = Arc::new(AtomicU64::new(0));
    let finished = Arc::new(AtomicU64::new(0));

    let mut handles = Vec::new();
    for tid in 0..4 {
        let lg = Arc::clone(&logger);
        let st = Arc::clone(&stop);
        let (started, finished) = (Arc::clone(&started), Arc::clone(&finished));
        handles.push(std::thread::spawn(move || {
            let mut n = 0u64;
            while !st.load(Ordering::Acquire) {
                started.fetch_add(1, Ordering::AcqRel);
                lg.log_event_buffered(
                    format!("u{tid}"),
                    "reader",
                    "default",
                    "sql.query",
                    format!("SELECT {n}"),
                    "ok",
                )
                .unwrap();
                finished.fetch_add(1, Ordering::AcqRel);
                n += 1;
            }
        }));
    }

    let lg_exp = Arc::clone(&logger);
    let st_exp = Arc::clone(&stop);
    let (started_exp, finished_exp) = (Arc::clone(&started), Arc::clone(&finished));
    let exporter = std::thread::spawn(move || {
        let mut checked = 0u64;
        while !st_exp.load(Ordering::Acquire) {
            // The call's snapshot `next_seq` is internal. On this fresh ledger it is
            // at least `finished_before + 1` and at most `started_after + 1`. The upper
            // bound below is a sanity check only: query_logs reads the file up to the
            // committed length taken under the same lock as `next_seq`, so it holds by
            // construction. The lower bound checks that the scan does not miss the tail.
            let finished_before = finished_exp.load(Ordering::Acquire);
            let evs = lg_exp.query_logs(20, None).unwrap();
            let started_after = started_exp.load(Ordering::Acquire);
            for w in evs.windows(2) {
                assert_eq!(w[1].seq, w[0].seq + 1, "export must return contiguous seqs");
                assert_eq!(
                    w[1].prev_hash, w[0].entry_hash,
                    "export must return hash-linked, untorn lines"
                );
            }
            for ev in &evs {
                assert!(!ev.entry_hash.is_empty());
                assert_eq!(
                    ev.entry_hash,
                    keyed_v2_hash(&MAC_KEY, ev),
                    "seq {}: returned entry_hash must equal the recomputed MAC (no rewritten line)",
                    ev.seq
                );
                assert!(
                    ev.seq <= started_after,
                    "seq {} returned, but only {started_after} appends had started when the call returned",
                    ev.seq
                );
            }
            if finished_before > 0 {
                let last = evs.last().expect("appends finished before the call are visible").seq;
                assert!(
                    last >= finished_before,
                    "last seq {last} misses appends finished before the call ({finished_before})"
                );
            }
            checked += evs.len() as u64;
        }
        checked
    });

    std::thread::sleep(Duration::from_secs(5));
    stop.store(true, Ordering::Release);
    for h in handles {
        h.join().unwrap();
    }
    let checked = exporter.join().unwrap();
    assert!(checked > 0, "the exporter must have checked at least one returned event");

    let rep = logger.verify_chain().unwrap();
    assert!(rep.valid, "chain must be valid after concurrent export+append: {rep:?}");
    assert!(rep.total_entries > 0);
}
