//! End-to-end tests for Idempotency-Key deduplication on mutating SQL writes
//! via `POST /api/v1/query` and ClickHouse HTTP `POST /` (TRA-302).

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;

use trajectdb::codec::json;
use trajectdb::server::http::spawn_server;
use trajectdb::{SpanId, TrajectDb};

fn http_post(
    addr: &str,
    path: &str,
    content_type: &str,
    idemp_key: Option<&str>,
    body: &str,
) -> (u16, String, String) {
    let mut s = TcpStream::connect(addr).expect("connect");
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(k) = idemp_key {
        req.push_str(&format!("Idempotency-Key: {k}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    s.write_all(req.as_bytes()).unwrap();
    s.flush().unwrap();
    let mut raw = String::new();
    s.read_to_string(&mut raw).unwrap();
    let (hdrs, resp_body) = raw.split_once("\r\n\r\n").expect("HTTP response");
    let status = hdrs
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .expect("HTTP status");
    (status, hdrs.to_string(), resp_body.to_string())
}

fn query_count(db: &TrajectDb, batch_id: i64) -> i64 {
    db.query(&format!(
        "SELECT count(*) AS n FROM delivery_log WHERE batch_id = {batch_id}"
    ))
    .unwrap()
    .rows[0][0]
        .as_i64()
        .unwrap()
}

#[test]
fn tra302_query_and_clickhouse_sql_write_idempotency() {
    let dir = std::env::temp_dir().join(format!("tra302_{}", SpanId::new_random().to_hex()));
    let _ = fs::remove_dir_all(&dir);
    let db = TrajectDb::open_path(&dir).unwrap();
    let server = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();

    // Check 4: keyed INSERT into nonexistent table fails (4xx), releases key,
    // and after CREATE TABLE the retry with the SAME key writes exactly once.
    let (st, hdrs, _) = http_post(
        &server.addr,
        "/api/v1/query",
        "application/json",
        Some("before-create-1"),
        r#"{"query":"INSERT INTO delivery_log VALUES (10)"}"#,
    );
    assert!((400..500).contains(&st), "expected 4xx before CREATE TABLE, got {st}");
    assert!(!hdrs.to_ascii_lowercase().contains("x-idempotency-replayed"));

    let (st, _, _) = http_post(
        &server.addr,
        "/api/v1/query",
        "application/json",
        None,
        r#"{"query":"CREATE TABLE delivery_log (batch_id UInt64) ENGINE = MergeTree() ORDER BY batch_id"}"#,
    );
    assert_eq!(st, 200);

    let (st1, h1, b1) = http_post(
        &server.addr,
        "/api/v1/query",
        "application/json",
        Some("before-create-1"),
        r#"{"query":"INSERT INTO delivery_log VALUES (10)"}"#,
    );
    assert_eq!(st1, 200);
    assert!(!h1.to_ascii_lowercase().contains("x-idempotency-replayed"));
    let (st2, h2, b2) = http_post(
        &server.addr,
        "/api/v1/query",
        "application/json",
        Some("before-create-1"),
        r#"{"query":"INSERT INTO delivery_log VALUES (10)"}"#,
    );
    assert_eq!(st2, 200);
    assert!(h2.to_ascii_lowercase().contains("x-idempotency-replayed: true"));
    assert_eq!(b1, b2);
    assert_eq!(query_count(&db, 10), 1);

    // Check 1: two POST /api/v1/query INSERTs with the same Idempotency-Key -> replay + count 1
    let (st1, h1, b1) = http_post(
        &server.addr,
        "/api/v1/query",
        "application/json",
        Some("delivery-42"),
        r#"{"query":"INSERT INTO delivery_log VALUES (42)"}"#,
    );
    assert_eq!(st1, 200);
    assert!(!h1.to_ascii_lowercase().contains("x-idempotency-replayed"));
    let (st2, h2, b2) = http_post(
        &server.addr,
        "/api/v1/query",
        "application/json",
        Some("delivery-42"),
        r#"{"query":"INSERT INTO delivery_log VALUES (42)"}"#,
    );
    assert_eq!(st2, 200);
    assert!(h2.to_ascii_lowercase().contains("x-idempotency-replayed: true"));
    assert_eq!(b1, b2);
    assert_eq!(query_count(&db, 42), 1);

    // ClickHouse POST / SQL body INSERT (outside FORMAT JSONEachRow fast path) also deduplicates!
    let (st1, h1, _) = http_post(
        &server.addr,
        "/",
        "text/plain",
        Some("ch-sql-44"),
        "INSERT INTO delivery_log VALUES (44)",
    );
    assert_eq!(st1, 200);
    assert!(!h1.to_ascii_lowercase().contains("x-idempotency-replayed"));
    let (st2, h2, _) = http_post(
        &server.addr,
        "/",
        "text/plain",
        Some("ch-sql-44"),
        "INSERT INTO delivery_log VALUES (44)",
    );
    assert_eq!(st2, 200);
    assert!(h2.to_ascii_lowercase().contains("x-idempotency-replayed: true"));
    assert_eq!(query_count(&db, 44), 1);

    // The same keyed SQL write with a streamed output format (`?default_format=`) is
    // buffered, cached and replayed instead of running again.
    for (batch_id, fmt) in [(45, "JSONEachRow"), (46, "JSONStringsEachRow")] {
        let path = format!("/?default_format={fmt}");
        let key = format!("ch-sql-{batch_id}");
        let sql = format!("INSERT INTO delivery_log VALUES ({batch_id})");
        let (st1, h1, b1) = http_post(&server.addr, &path, "text/plain", Some(key.as_str()), &sql);
        assert_eq!(st1, 200, "{fmt}: {b1}");
        let h1 = h1.to_ascii_lowercase();
        assert!(!h1.contains("x-idempotency-replayed"), "{fmt}");
        assert!(!h1.contains("transfer-encoding: chunked"), "{fmt}: keyed write reply must be buffered");
        let (st2, h2, b2) = http_post(&server.addr, &path, "text/plain", Some(key.as_str()), &sql);
        assert_eq!(st2, 200, "{fmt}: {b2}");
        assert!(h2.to_ascii_lowercase().contains("x-idempotency-replayed: true"), "{fmt}");
        assert_eq!(b1, b2, "{fmt}");
        assert_eq!(query_count(&db, batch_id), 1, "{fmt}");
    }
    // Control: a keyed read-only SELECT in a streamed format is never cached and keeps streaming.
    for _ in 0..2 {
        let (st, h, b) = http_post(
            &server.addr,
            "/?default_format=JSONEachRow",
            "text/plain",
            Some("ch-read-45"),
            "SELECT count(*) AS n FROM delivery_log WHERE batch_id = 45",
        );
        assert_eq!(st, 200, "{b}");
        let h = h.to_ascii_lowercase();
        assert!(!h.contains("x-idempotency-replayed"));
        assert!(h.contains("transfer-encoding: chunked"));
    }

    // Check 2: in-flight reservation returns 409 + Retry-After: 1 and writes nothing;
    // once finished, subsequent retry replays without re-inserting.
    let inflight_composite = "_|POST|/api/v1/query|default|inflight-77";
    assert!(matches!(
        db.begin_idempotency(inflight_composite),
        trajectdb::engine::IdempCheck::Proceed
    ));
    let (st_busy, h_busy, _) = http_post(
        &server.addr,
        "/api/v1/query",
        "application/json",
        Some("inflight-77"),
        r#"{"query":"INSERT INTO delivery_log VALUES (77)"}"#,
    );
    assert_eq!(st_busy, 409);
    assert!(h_busy.to_ascii_lowercase().contains("retry-after: 1"));
    assert_eq!(query_count(&db, 77), 0);
    // Release reservation, run real write, then verify replay
    db.finish_idempotency(inflight_composite, None);
    let (st_ok, _, _) = http_post(
        &server.addr,
        "/api/v1/query",
        "application/json",
        Some("inflight-77"),
        r#"{"query":"INSERT INTO delivery_log VALUES (77)"}"#,
    );
    assert_eq!(st_ok, 200);
    let (st_rep, h_rep, _) = http_post(
        &server.addr,
        "/api/v1/query",
        "application/json",
        Some("inflight-77"),
        r#"{"query":"INSERT INTO delivery_log VALUES (77)"}"#,
    );
    assert_eq!(st_rep, 200);
    assert!(h_rep.to_ascii_lowercase().contains("x-idempotency-replayed: true"));
    assert_eq!(query_count(&db, 77), 1);

    // Check 5 (positive controls):
    // (a) Different keys both write
    for k in ["diff-1", "diff-2"] {
        let (st, h, _) = http_post(
            &server.addr,
            "/api/v1/query",
            "application/json",
            Some(k),
            r#"{"query":"INSERT INTO delivery_log VALUES (99)"}"#,
        );
        assert_eq!(st, 200);
        assert!(!h.to_ascii_lowercase().contains("x-idempotency-replayed"));
    }
    assert_eq!(query_count(&db, 99), 2);

    // (b) ClickHouse FORMAT JSONEachRow replay still works
    let (st1, h1, _) = http_post(
        &server.addr,
        "/?query=INSERT%20INTO%20delivery_log%20FORMAT%20JSONEachRow",
        "application/x-ndjson",
        Some("delivery-43"),
        r#"{"batch_id":43}"#,
    );
    assert_eq!(st1, 200);
    assert!(!h1.to_ascii_lowercase().contains("x-idempotency-replayed"));
    let (st2, h2, _) = http_post(
        &server.addr,
        "/?query=INSERT%20INTO%20delivery_log%20FORMAT%20JSONEachRow",
        "application/x-ndjson",
        Some("delivery-43"),
        r#"{"batch_id":43}"#,
    );
    assert_eq!(st2, 200);
    assert!(h2.to_ascii_lowercase().contains("x-idempotency-replayed: true"));
    assert_eq!(query_count(&db, 43), 1);

    // (c) Read-only SELECT sent twice with same Idempotency-Key returns fresh count, never replayed
    let (st_r1, h_r1, b_r1) = http_post(
        &server.addr,
        "/api/v1/query",
        "application/json",
        Some("readonly-key"),
        r#"{"query":"SELECT count(*) AS n FROM delivery_log WHERE batch_id = 500"}"#,
    );
    assert_eq!(st_r1, 200);
    assert!(!h_r1.to_ascii_lowercase().contains("x-idempotency-replayed"));
    let n1 = json::parse(&b_r1)
        .unwrap()
        .get("rows")
        .and_then(|v| v.as_array())
        .unwrap()[0]
        .get("n")
        .and_then(|v| v.as_i64())
        .unwrap();
    assert_eq!(n1, 0);

    let (st_w, _, _) = http_post(
        &server.addr,
        "/api/v1/query",
        "application/json",
        Some("write-500"),
        r#"{"query":"INSERT INTO delivery_log VALUES (500)"}"#,
    );
    assert_eq!(st_w, 200);

    let (st_r2, h_r2, b_r2) = http_post(
        &server.addr,
        "/api/v1/query",
        "application/json",
        Some("readonly-key"),
        r#"{"query":"SELECT count(*) AS n FROM delivery_log WHERE batch_id = 500"}"#,
    );
    assert_eq!(st_r2, 200);
    assert!(!h_r2.to_ascii_lowercase().contains("x-idempotency-replayed"));
    let n2 = json::parse(&b_r2)
        .unwrap()
        .get("rows")
        .and_then(|v| v.as_array())
        .unwrap()[0]
        .get("n")
        .and_then(|v| v.as_i64())
        .unwrap();
    assert_eq!(n2, 1);

    server.stop();
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}
