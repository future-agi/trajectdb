//! Trace sub-routes and media chunk/slice endpoints must map engine errors
//! canonically (500 + ERR_*) and `/traces/<id>/spans` must return 404 for absent traces.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

use trajectdb::codec::json;
use trajectdb::server::http::{HttpServerConfig, spawn_server_with_config};
use trajectdb::{DbConfig, TrajectDb};

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_temp_dir(tag: &str) -> TempDirGuard {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra366_{}_{}",
        tag,
        trajectdb::model::ids::SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    TempDirGuard(dir)
}

fn http_call(addr: &str, method: &str, path: &str, body: &[u8]) -> (u16, String) {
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
    let head = String::from_utf8_lossy(&raw[..split]);
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, String::from_utf8_lossy(&raw[split + 4..]).to_string())
}

#[test]
fn test_trace_and_media_error_codes_and_parity() {
    let dir = make_temp_dir("main");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let http = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let addr = http.addr.clone();

    let absent_tid = "4bf92f3577b34da6a3ce929d0e0e4799";
    let existing_tid = "4bf92f3577b34da6a3ce929d0e0e4736";
    let zero_tid = "00000000000000000000000000000000";

    // 1. Absent non-zero trace ID returns 404 on /traces/<id>, /tree, and /spans
    for p in [
        format!("/api/v1/traces/{absent_tid}"),
        format!("/api/v1/traces/{absent_tid}/tree"),
        format!("/api/v1/traces/{absent_tid}/spans"),
    ] {
        let (st, _) = http_call(&addr, "GET", &p, b"");
        assert_eq!(st, 404, "{p}");
    }

    // 1b. The same absent trace is 404 on /cache (unknown trace) and /timeline (no events),
    //     as docs/interfaces/http-rest-api.md promises, not 200 with an empty report or `[]`.
    for p in [
        format!("/api/v1/traces/{absent_tid}/cache"),
        format!("/api/v1/traces/{absent_tid}/timeline"),
    ] {
        let (st, body) = http_call(&addr, "GET", &p, b"");
        assert_eq!(st, 404, "{p}: {body}");
    }

    // Seed an existing trace and media track
    let (st, _) = http_call(
        &addr,
        "POST",
        "/api/v1/spans",
        format!(
            r#"{{"trace_id":"{existing_tid}","span_id":"0000000000000001","name":"s1","kind":"llm","status":"ok","start_time_ns":1000,"end_time_ns":2000}}"#
        )
        .as_bytes(),
    );
    assert_eq!(st, 201);

    let (st, track_resp) = http_call(
        &addr,
        "POST",
        "/api/v1/media/tracks",
        format!(r#"{{"trace_id":"{existing_tid}","modality":"audio","codec":"pcm16","sample_rate_hz":16000,"channels":1}}"#).as_bytes(),
    );
    assert_eq!(st, 201, "create track: {track_resp}");
    let track_id = json::parse(&track_resp)
        .unwrap()
        .get("track_id")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();

    // 5. Positive controls before fault injection
    let (st, b_get) = http_call(&addr, "GET", &format!("/api/v1/traces/{existing_tid}"), b"");
    assert_eq!(st, 200);
    assert_eq!(json::parse(&b_get).unwrap().get("span_count").and_then(|v| v.as_i64()), Some(1));

    let (st, b_spans) = http_call(&addr, "GET", &format!("/api/v1/traces/{existing_tid}/spans"), b"");
    assert_eq!(st, 200);
    assert_eq!(json::parse(&b_spans).unwrap().as_array().unwrap().len(), 1);

    let (st, b_tree) = http_call(&addr, "GET", &format!("/api/v1/traces/{existing_tid}/tree"), b"");
    assert_eq!(st, 200);
    assert_eq!(
        json::parse(&b_tree)
            .unwrap()
            .get("roots")
            .and_then(|v| v.as_array())
            .map(|a| a.len()),
        Some(1)
    );

    // A known trace without prompts is 200 with zero turns on /cache; its timeline is 200 and
    // non-empty.
    let (st, b_cache) = http_call(&addr, "GET", &format!("/api/v1/traces/{existing_tid}/cache"), b"");
    assert_eq!(st, 200, "{b_cache}");
    assert_eq!(
        json::parse(&b_cache)
            .unwrap()
            .get("turns_analyzed")
            .and_then(|v| v.as_i64()),
        Some(0),
        "{b_cache}"
    );
    let (st, b_timeline) =
        http_call(&addr, "GET", &format!("/api/v1/traces/{existing_tid}/timeline"), b"");
    assert_eq!(st, 200, "{b_timeline}");
    assert!(
        !json::parse(&b_timeline).unwrap().as_array().unwrap().is_empty(),
        "{b_timeline}"
    );

    let (st, _) = http_call(
        &addr,
        "POST",
        &format!("/api/v1/media/tracks/{track_id}/chunks"),
        br#"{"start_ms":0,"end_ms":20,"data_b64":"AAAA"}"#,
    );
    assert_eq!(st, 201);

    // Unknown track -> 404 on append & slice (json/wav)
    let (st, _) = http_call(
        &addr,
        "POST",
        "/api/v1/media/tracks/no-such-track/chunks",
        br#"{"start_ms":0,"end_ms":20,"data_b64":"AAAA"}"#,
    );
    assert_eq!(st, 404);
    for fmt in ["json", "wav"] {
        let (st, _) = http_call(
            &addr,
            "GET",
            &format!("/api/v1/media/tracks/no-such-track/slice?format={fmt}"),
            b"",
        );
        assert_eq!(st, 404);
    }

    // Zero trace ID -> 400 on all 3 trace GETs
    for p in [
        format!("/api/v1/traces/{zero_tid}"),
        format!("/api/v1/traces/{zero_tid}/spans"),
        format!("/api/v1/traces/{zero_tid}/tree"),
    ] {
        let (st, _) = http_call(&addr, "GET", &p, b"");
        assert_eq!(st, 400, "{p}");
    }

    // 2 & 3. Error-class & same-failure parity across Io, Storage, Corruption, LockPoisoned
    for (mode, expected_code) in [
        (1u8, "ERR_IO"),
        (2u8, "ERR_STORAGE"),
        (3u8, "ERR_CORRUPTION"),
        (4u8, "ERR_INTERNAL_LOCK"),
    ] {
        db.set_test_fault_mode(mode);
        let calls: Vec<(&str, String, &[u8])> = vec![
            (
                "POST",
                format!("/api/v1/media/tracks/{track_id}/chunks"),
                br#"{"start_ms":20,"end_ms":40,"data_b64":"AAAA"}"#,
            ),
            (
                "GET",
                format!("/api/v1/media/tracks/{track_id}/slice?format=json"),
                b"",
            ),
            (
                "GET",
                format!("/api/v1/media/tracks/{track_id}/slice?format=wav"),
                b"",
            ),
            ("GET", format!("/api/v1/traces/{existing_tid}"), b""),
            ("GET", format!("/api/v1/traces/{existing_tid}/spans"), b""),
            ("GET", format!("/api/v1/traces/{existing_tid}/tree"), b""),
            ("GET", format!("/api/v1/traces/{existing_tid}/cache"), b""),
            ("GET", format!("/api/v1/traces/{existing_tid}/timeline"), b""),
        ];
        for (method, path, body) in calls {
            let (st, resp) = http_call(&addr, method, &path, body);
            assert_eq!(st, 500, "{expected_code} {method} {path}: {resp}");
            let parsed = json::parse(&resp).unwrap();
            assert_eq!(
                parsed.get("code").and_then(|v| v.as_str()),
                Some(expected_code),
                "{method} {path}: {resp}"
            );
        }
    }
    db.set_test_fault_mode(0);

    // Read-only replica returns 403 on POST .../chunks
    let ro_dir = make_temp_dir("ro");
    let mut ro_cfg = DbConfig::new(&ro_dir.0);
    ro_cfg.read_only = true;
    let ro_db = TrajectDb::open(ro_cfg).unwrap();
    let ro_http = spawn_server_with_config(ro_db, HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let (st, _) = http_call(
        &ro_http.addr,
        "POST",
        &format!("/api/v1/media/tracks/{track_id}/chunks"),
        br#"{"start_ms":0,"end_ms":20,"data_b64":"AAAA"}"#,
    );
    assert_eq!(st, 403);
}
