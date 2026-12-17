//! TRA-365: `/api/v1/stream` and `EventBus` must report ring-overflow gaps and stale-cursor
//! resets instead of silently skipping CDC events, and preserve monotonic sequence IDs across
//! clean restarts.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

use trajectdb::codec::json;
use trajectdb::server::http::{HttpServerConfig, spawn_server_with_config};
use trajectdb::streaming::{EventBus, StreamCursorError};
use trajectdb::{DbConfig, TrajectDb};

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_temp_dir(tag: &str) -> TempDirGuard {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra365_{}_{}",
        tag,
        trajectdb::model::ids::SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    TempDirGuard(dir)
}

fn http_call(
    addr: &str,
    method: &str,
    path: &str,
    body: &[u8],
) -> (u16, BTreeMap<String, String>, String) {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    if !body.is_empty() {
        stream.write_all(body).unwrap();
    }
    stream.flush().unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head_str = String::from_utf8_lossy(&raw[..split]);
    let mut lines = head_str.lines();
    let status: u16 = lines
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    (
        status,
        headers,
        String::from_utf8_lossy(&raw[split + 4..]).to_string(),
    )
}

#[test]
fn test_event_bus_overflow_boundary_and_shared_channel_ids() {
    // 1. Overflow & exact boundary
    let bus = EventBus::new(64);
    for i in 0..5 {
        let e = bus.publish("a", format!("p{i}"));
        assert_eq!(e.seq_id, i + 1);
    }
    let ok = bus.poll_checked(Some("a"), 0, 1000).expect("no gap");
    assert_eq!(ok.iter().map(|e| e.seq_id).collect::<Vec<_>>(), vec![1, 2, 3, 4, 5]);

    for i in 6..=75 {
        bus.publish("a", format!("p{i}"));
    }
    let err = bus
        .poll_checked(Some("a"), 5, 1000)
        .expect_err("expected gap");
    assert_eq!(
        err,
        StreamCursorError::Gap {
            since_seq: 5,
            oldest_seq: 12,
            head_seq: 75,
            dropped_count: 6,
        }
    );

    let boundary = bus.poll_checked(Some("a"), 11, 1000).expect("boundary ok");
    assert_eq!(boundary.first().unwrap().seq_id, 12);
    assert_eq!(boundary.last().unwrap().seq_id, 75);

    // 2. Shared IDs across channels without overflow -> no gap; with overflow -> gap
    let bus2 = EventBus::new(64);
    let mut a_cursor = 0u64;
    for i in 0..10 {
        bus2.publish("a", format!("a{i}"));
        bus2.publish("b", format!("b{i}"));
        let evs = bus2.poll_checked(Some("a"), a_cursor, 100).expect("no gap");
        assert_eq!(evs.len(), 1);
        a_cursor = evs[0].seq_id;
    }
    for i in 0..80 {
        bus2.publish(if i % 2 == 0 { "a" } else { "b" }, format!("x{i}"));
    }
    assert!(matches!(
        bus2.poll_checked(Some("a"), a_cursor, 100),
        Err(StreamCursorError::Gap { .. })
    ));
}

/// Value of the on-disk CDC high-water mark (`open:<ceiling>`, `clean:<n>` or legacy `<n>`).
fn read_hwm(path: &std::path::Path) -> u64 {
    let raw = fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    EventBus::parse_persisted_hwm(&raw)
}

/// TRA-365 follow-up: a malformed on-disk mark fails closed. Ids restart far above any earlier
/// id, so a cursor saved before the restart gets a gap signal instead of matching reused ids.
#[test]
fn test_engine_malformed_cdc_hwm_fails_closed() {
    let dir = make_temp_dir("malformed_hwm");
    let hwm = dir.0.join(".cdc_seq_hwm");
    let head = {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        for i in 0..3 {
            db.notify("alerts", &format!("m{i}")).unwrap();
        }
        let evs = db.poll_events(Some("alerts"), 0, 100).unwrap();
        let head = evs.last().unwrap().seq_id;
        drop(db);
        head
    };
    std::thread::sleep(Duration::from_millis(100));
    fs::write(&hwm, "not-a-number").unwrap();

    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let after = db.notify("alerts", "after-malformed").unwrap();
    assert!(
        after.seq_id > head + 1_000_000,
        "ids must restart far above {head}, got {}",
        after.seq_id
    );
    match db.poll_events_checked(Some("alerts"), head, 100).unwrap() {
        Err(StreamCursorError::Gap { since_seq, .. }) => assert_eq!(since_seq, head),
        other => panic!("pre-restart cursor must get a gap signal, got {other:?}"),
    }
}

/// TRA-365 follow-up at the engine and HTTP layers: a cursor saved before an unclean restart
/// is never served silently, in either response format.
#[test]
fn test_engine_and_http_stream_cursor_after_unclean_restart() {
    let dir = make_temp_dir("engine_crash");
    let hwm = dir.0.join(".cdc_seq_hwm");

    let (cursor, crash_image) = {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        for i in 0..3 {
            db.notify("error_alerts", &format!("pre{i}")).unwrap();
        }
        let evs = db.poll_events(Some("error_alerts"), 0, 100).unwrap();
        assert_eq!(evs.len(), 3);
        let cursor = evs.last().unwrap().seq_id;
        // While the node runs, the on-disk mark already covers every issued id.
        assert!(read_hwm(&hwm) >= cursor);
        let crash_image = fs::read(&hwm).unwrap();
        drop(db);
        std::thread::sleep(Duration::from_millis(100));
        // The clean shutdown replaced the reservation with the exact head.
        assert_eq!(read_hwm(&hwm), cursor);
        (cursor, crash_image)
    };
    // Simulate kill -9: put back the file as it was while the node ran, as if the clean
    // shutdown write never happened.
    fs::write(&hwm, &crash_image).unwrap();

    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let http = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    // More new events than the old cursor value, so a counter restarted from a stale value
    // would have passed the cursor and served it silently.
    let fresh = cursor + 5;
    for i in 0..fresh {
        db.notify("error_alerts", &format!("post{i}")).unwrap();
    }

    let oldest = match db
        .poll_events_checked(Some("error_alerts"), cursor, 100)
        .unwrap()
    {
        Err(StreamCursorError::Gap {
            since_seq,
            oldest_seq,
            head_seq,
            ..
        }) => {
            assert_eq!(since_seq, cursor);
            assert!(oldest_seq > cursor, "post-restart ids must not reuse pre-crash ids");
            assert_eq!(head_seq, oldest_seq + fresh - 1);
            oldest_seq
        }
        other => panic!("pre-crash cursor must get a gap signal, got {other:?}"),
    };
    // Resuming from the reported oldest id returns every post-restart event with no signal.
    let resumed = db
        .poll_events_checked(Some("error_alerts"), oldest - 1, 100)
        .unwrap()
        .expect("resume from oldest_seq - 1");
    assert_eq!(resumed.len() as u64, fresh);
    assert!(resumed.iter().all(|e| e.seq_id > cursor));

    for format_q in ["&format=json", ""] {
        let (st, hdrs, body) = http_call(
            &http.addr,
            "GET",
            &format!("/api/v1/stream?channel=error_alerts&since_seq={cursor}{format_q}"),
            b"",
        );
        assert_eq!(st, 410, "format '{format_q}': {body}");
        assert_eq!(
            hdrs.get("x-trajectdb-stream-gap").map(String::as_str),
            Some("true"),
            "format '{format_q}'"
        );
        assert!(body.contains("ERR_STREAM_CURSOR_GAP"), "format '{format_q}': {body}");
        if format_q.is_empty() {
            assert!(body.contains("event: error"), "{body}");
        }
    }
}

#[test]
fn test_engine_and_http_stream_cursor_restart_overflow_and_positive_control() {
    let dir = make_temp_dir("engine_http");

    // Open DB, create trigger, ingest 3 ERROR spans, save cursor C
    let cursor_c = {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        db.query("CREATE TRIGGER err_alert ON spans WHEN status = 'ERROR' NOTIFY error_alerts")
            .unwrap();
        let http = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
        let (st, _, _) = http_call(
            &http.addr,
            "POST",
            "/api/v1/spans/batch",
            br#"{"spans":[{"trace_id":"00000000000000000000000000000001","span_id":"0000000000000001","name":"c","status":"ERROR"},{"trace_id":"00000000000000000000000000000001","span_id":"0000000000000002","name":"c","status":"ERROR"},{"trace_id":"00000000000000000000000000000001","span_id":"0000000000000003","name":"c","status":"ERROR"}]}"#,
        );
        assert_eq!(st, 201);
        let evs = db.poll_events(Some("error_alerts"), 0, 100).unwrap();
        assert_eq!(evs.len(), 3);
        let last_seq = evs.last().unwrap().seq_id;
        drop(http);
        drop(db);
        std::thread::sleep(Duration::from_millis(100));
        last_seq
    };

    // Reopen DB (simulating restart), ingest 1 ERROR span, verify cursor C sees it
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        let http = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
        let (st, _, _) = http_call(
            &http.addr,
            "POST",
            "/api/v1/spans/batch",
            br#"{"spans":[{"trace_id":"00000000000000000000000000000002","span_id":"0000000000000004","name":"c","status":"ERROR"}]}"#,
        );
        assert_eq!(st, 201);

        // Engine poll_events returns the post-restart event (never a silent empty result)
        let evs = db.poll_events(Some("error_alerts"), cursor_c, 100).unwrap();
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].seq_id, cursor_c + 1);

        // HTTP JSON & SSE both return the event with cursor_c
        let (st, _, body) = http_call(
            &http.addr,
            "GET",
            &format!("/api/v1/stream?channel=error_alerts&since_seq={cursor_c}&format=json"),
            b"",
        );
        assert_eq!(st, 200);
        assert_eq!(json::parse(&body).unwrap().as_array().unwrap().len(), 1);

        let (st, _, sse_body) = http_call(
            &http.addr,
            "GET",
            &format!("/api/v1/stream?channel=error_alerts&since_seq={cursor_c}"),
            b"",
        );
        assert_eq!(st, 200);
        assert!(sse_body.contains(&format!("id: {}", cursor_c + 1)));

        // Stale cursor ahead of head -> 410 + X-TrajectDB-Stream-Reset in both JSON & SSE
        let (st, hdrs, body) = http_call(
            &http.addr,
            "GET",
            "/api/v1/stream?channel=error_alerts&since_seq=999999&format=json",
            b"",
        );
        assert_eq!(st, 410);
        assert_eq!(hdrs.get("x-trajectdb-stream-reset").map(String::as_str), Some("true"));
        assert!(body.contains("ERR_STREAM_CURSOR_RESET"));

        let (st, hdrs, sse_body) = http_call(
            &http.addr,
            "GET",
            "/api/v1/stream?channel=error_alerts&since_seq=999999",
            b"",
        );
        assert_eq!(st, 410);
        assert_eq!(hdrs.get("x-trajectdb-stream-reset").map(String::as_str), Some("true"));
        assert!(sse_body.contains("event: error"));

        // Positive control: keep up across batches without overflow
        let mut cur = cursor_c + 1;
        for batch_idx in 0..3 {
            let mut spans_json = String::from(r#"{"spans":["#);
            for j in 0..500 {
                if j > 0 {
                    spans_json.push(',');
                }
                let id_num = 100 + batch_idx * 500 + j;
                spans_json.push_str(&format!(
                    r#"{{"trace_id":"00000000000000000000000000000003","span_id":"{id_num:016x}","name":"c","status":"ERROR"}}"#
                ));
            }
            spans_json.push_str("]}");
            let (st, _, _) = http_call(&http.addr, "POST", "/api/v1/spans/batch", spans_json.as_bytes());
            assert_eq!(st, 201);
            let (st, _, b) = http_call(
                &http.addr,
                "GET",
                &format!("/api/v1/stream?channel=error_alerts&since_seq={cur}&limit=1000&format=json"),
                b"",
            );
            assert_eq!(st, 200);
            let arr = json::parse(&b).unwrap();
            let list = arr.as_array().unwrap();
            assert_eq!(list.len(), 500);
            cur = list.last().unwrap().get("seq_id").unwrap().as_u64().unwrap();
        }

        // HTTP overflow (>2,048 events since `cur`) -> 410 + X-TrajectDB-Stream-Gap in JSON & SSE
        let mut overflow_json = String::from(r#"{"spans":["#);
        for j in 0..2500 {
            if j > 0 {
                overflow_json.push(',');
            }
            let id_num = 10000 + j;
            overflow_json.push_str(&format!(
                r#"{{"trace_id":"00000000000000000000000000000004","span_id":"{id_num:016x}","name":"c","status":"ERROR"}}"#
            ));
        }
        overflow_json.push_str("]}");
        let (st, _, _) = http_call(
            &http.addr,
            "POST",
            "/api/v1/spans/batch",
            overflow_json.as_bytes(),
        );
        assert_eq!(st, 201);

        let (st, hdrs, body) = http_call(
            &http.addr,
            "GET",
            &format!("/api/v1/stream?channel=error_alerts&since_seq={cur}&format=json"),
            b"",
        );
        assert_eq!(st, 410);
        assert_eq!(hdrs.get("x-trajectdb-stream-gap").map(String::as_str), Some("true"));
        assert!(body.contains("ERR_STREAM_CURSOR_GAP"));

        let (st, hdrs, sse_body) = http_call(
            &http.addr,
            "GET",
            &format!("/api/v1/stream?channel=error_alerts&since_seq={cur}"),
            b"",
        );
        assert_eq!(st, 410);
        assert_eq!(hdrs.get("x-trajectdb-stream-gap").map(String::as_str), Some("true"));
        assert!(sse_body.contains("event: error"));

        // SQL LISTEN must continue to work cleanly after clean restart AND after ring overflow!
        let listen_res = db
            .query("LISTEN error_alerts")
            .expect("SQL LISTEN must not fail with stream cursor gap after restart or overflow");
        assert!(!listen_res.rows.is_empty());
    }
}

#[test]
fn test_tra365_unclean_crash_hwm_stride_prevents_silent_cursor_overlap() {
    let dir = make_temp_dir("unclean_crash");
    let hwm_path = dir.0.join(".cdc_seq_hwm");

    // 1. Publish 3 events (pre-allocating durable `open:1024` ceiling on disk), then snapshot
    //    that file BEFORE clean Drop so we can replay the exact post-SIGKILL disk state.
    let pre_crash_hwm = {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        let e1 = db.notify("alerts", "m1").unwrap();
        let e2 = db.notify("alerts", "m2").unwrap();
        let e3 = db.notify("alerts", "m3").unwrap();
        assert_eq!((e1.seq_id, e2.seq_id, e3.seq_id), (1, 2, 3));
        let raw = fs::read_to_string(&hwm_path).expect(".cdc_seq_hwm must be written on publish");
        assert!(
            raw.starts_with("open:"),
            "expected durable open:<ceiling> stride before Drop, got {raw:?}"
        );
        raw
    };
    // Restore the pre-Drop `open:<ceiling>` file to simulate SIGKILL / OOM crash!
    fs::write(&hwm_path, pre_crash_hwm).unwrap();

    // 2. Reopen after simulated SIGKILL: new events start strictly above the ceiling (>= 1025),
    //    so polling with old cursor `since_seq=3` MUST return 410 Gap even after new events!
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let post_e1 = db.notify("alerts", "after-crash").unwrap();
    assert!(
        post_e1.seq_id > 3,
        "post-crash seq_id must advance past pre-crash ceiling, got {}",
        post_e1.seq_id
    );
    let http = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let (st, hdrs, body) = http_call(
        &http.addr,
        "GET",
        "/api/v1/stream?channel=alerts&since_seq=3&format=json",
        b"",
    );
    assert_eq!(st, 410, "stale pre-crash cursor must return 410 Gap: {body}");
    assert_eq!(
        hdrs.get("x-trajectdb-stream-gap").map(String::as_str),
        Some("true")
    );
    assert!(body.contains("ERR_STREAM_CURSOR_GAP"));

    // 3. 200 responses carry X-TrajectDB-Stream-Head-Seq so quiet-channel consumers can advance.
    let (st200, hdrs200, _) = http_call(
        &http.addr,
        "GET",
        &format!(
            "/api/v1/stream?channel=quiet&since_seq={}&format=json",
            post_e1.seq_id
        ),
        b"",
    );
    assert_eq!(st200, 200);
    assert_eq!(
        hdrs200.get("x-trajectdb-stream-head-seq").map(String::as_str),
        Some(post_e1.seq_id.to_string().as_str())
    );
}

/// TRA-365 follow-up: the head returned with a page is read under the same lock as the page.
/// After a page shorter than the limit, a consumer that moves its cursor to that head never
/// skips an event, even while another thread keeps publishing.
#[test]
fn test_tra365_poll_head_is_read_with_the_page() {
    let bus = EventBus::new(64);
    for i in 0..3 {
        bus.publish("busy", format!("b{i}"));
    }
    let (page, head) = bus
        .poll_checked_with_head(Some("quiet"), 0, 100)
        .expect("no gap");
    assert!(page.is_empty());
    assert_eq!(head, 3);
    for i in 0..5 {
        bus.publish("busy", format!("c{i}"));
    }
    let (page, head) = bus
        .poll_checked_with_head(Some("busy"), 3, 2)
        .expect("no gap");
    assert_eq!(page.iter().map(|e| e.seq_id).collect::<Vec<_>>(), vec![4, 5]);
    assert_eq!(head, 8, "a full page still reports the bus head");
    assert!(matches!(
        bus.poll_checked_with_head(Some("busy"), 9, 2),
        Err(StreamCursorError::StaleReset { .. })
    ));

    // A concurrent publisher. The total stays below the ring capacity, so nothing is evicted.
    const TOTAL: u64 = 1_500;
    const PAGE: usize = 100;
    let bus = EventBus::new(4096);
    std::thread::scope(|s| {
        let publisher = s.spawn(|| {
            let mut ids = Vec::new();
            for i in 0..TOTAL {
                let ch = if i % 2 == 0 { "a" } else { "b" };
                let e = bus.publish(ch, format!("e{i}"));
                if ch == "a" {
                    ids.push(e.seq_id);
                }
            }
            ids
        });
        let mut seen = Vec::new();
        let mut cursor = 0u64;
        loop {
            let finished = publisher.is_finished();
            let (page, head) = bus
                .poll_checked_with_head(Some("a"), cursor, PAGE)
                .expect("no gap or reset while keeping up");
            let full = page.len() == PAGE;
            for e in &page {
                assert!(e.seq_id > cursor, "event {} at or below cursor {cursor}", e.seq_id);
                seen.push(e.seq_id);
            }
            cursor = if full {
                page.last().map(|e| e.seq_id).unwrap_or(cursor)
            } else {
                head
            };
            if finished && !full {
                break;
            }
        }
        let published = publisher.join().unwrap();
        assert_eq!(published.len() as u64, TOTAL / 2);
        assert_eq!(seen, published, "every channel 'a' event exactly once, in order");
    });
}

/// TRA-365 follow-up: a failed `open:<ceiling>` write is reported instead of being ignored, the
/// event is still published, and the next successful write clears the state.
#[test]
fn test_tra365_ceiling_write_failure_is_reported_and_recovers() {
    let dir = make_temp_dir("ceiling_fail");
    let hwm = dir.0.join(".cdc_seq_hwm");
    // A directory at the mark's path makes every write fail.
    fs::create_dir_all(&hwm).unwrap();
    let bus = EventBus::with_persistence(64, 0, Some(hwm.clone()));
    assert!(!bus.hwm_persist_failing());
    assert_eq!(bus.publish("a", "p1".into()).seq_id, 1);
    assert!(bus.hwm_persist_failing(), "a failed ceiling write must be reported");
    assert_eq!(bus.publish("a", "p2".into()).seq_id, 2);
    assert!(bus.hwm_persist_failing());

    fs::remove_dir_all(&hwm).unwrap();
    assert_eq!(bus.publish("a", "p3".into()).seq_id, 3);
    assert!(
        !bus.hwm_persist_failing(),
        "the next successful ceiling write clears the failing state"
    );
    let raw = fs::read_to_string(&hwm).unwrap();
    assert!(raw.starts_with("open:"), "{raw:?}");
    assert!(read_hwm(&hwm) >= 3, "{raw:?}");
}
