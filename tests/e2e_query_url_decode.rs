//! Query-string filter parameters must be URL-decoded once in `parse_query_param`
//! on both single-node and coordinator HTTP servers without double-decoding.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

use trajectdb::cluster::coordinator::spawn_coordinator;
use trajectdb::cluster::sharding::ConsistentHashRing;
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
        "trajectdb_tra364_{}_{}",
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

/// The only cell of a one-row, one-column `/api/v1/query` JSON result.
fn single_query_value(body: &str) -> json::JsonValue {
    let v = json::parse(body).unwrap_or_else(|e| panic!("query body is not JSON ({e}): {body}"));
    let rows = v
        .get("rows")
        .and_then(|r| r.as_array())
        .unwrap_or_else(|| panic!("query body has no rows array: {body}"));
    assert_eq!(rows.len(), 1, "expected exactly one row: {body}");
    let cells: Vec<&json::JsonValue> = match &rows[0] {
        json::JsonValue::Object(m) => m.values().collect(),
        json::JsonValue::Array(a) => a.iter().collect(),
        other => panic!("unexpected row shape {other:?}: {body}"),
    };
    assert_eq!(cells.len(), 1, "expected exactly one column: {body}");
    cells[0].clone()
}

/// The `annotator` of every annotation in a `GET /api/v1/annotations` body.
fn annotators(body: &str) -> Vec<String> {
    json::parse(body)
        .unwrap_or_else(|e| panic!("annotations body is not JSON ({e}): {body}"))
        .as_array()
        .unwrap_or_else(|| panic!("annotations body is not an array: {body}"))
        .iter()
        .map(|a| {
            a.get("annotator")
                .and_then(|v| v.as_str())
                .unwrap_or_else(|| panic!("annotation without annotator: {body}"))
                .to_string()
        })
        .collect()
}

fn seed_repro_data(addr: &str) {
    let (st, _) = http_call(
        addr,
        "POST",
        "/api/v1/annotations",
        br#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","name":"quality","label":"bad","annotator":"alice@acme.com"}"#,
    );
    assert_eq!(st, 201);
    let (st, _) = http_call(
        addr,
        "POST",
        "/api/v1/annotations",
        br#"{"trace_id":"run:42","name":"quality","label":"good","annotator":"bob@acme.com"}"#,
    );
    assert_eq!(st, 201);
    let (st, _) = http_call(
        addr,
        "POST",
        "/api/v1/spans",
        br#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"0000000000000001","name":"s1","kind":"llm","model":"claude 3","user_id":"bob@acme.com","status":"ok","start_time_ns":1000,"end_time_ns":2000,"attributes":{"user_id":"bob@acme.com","model":"claude 3"}}"#,
    );
    assert_eq!(st, 201);
}

fn assert_checks_1_to_4(addr: &str) {
    // 1. Annotations by annotator
    let (st, b) = http_call(addr, "GET", "/api/v1/annotations?annotator=alice%40acme.com", b"");
    assert_eq!(st, 200);
    let arr = json::parse(&b).unwrap();
    assert_eq!(arr.as_array().unwrap().len(), 1, "encoded annotator: {b}");
    assert_eq!(
        arr.as_array().unwrap()[0].get("annotator").and_then(|v| v.as_str()),
        Some("alice@acme.com")
    );

    let (st, b) = http_call(addr, "GET", "/api/v1/annotations?annotator=alice@acme.com", b"");
    assert_eq!(st, 200);
    assert_eq!(json::parse(&b).unwrap().as_array().unwrap().len(), 1);

    let (st, b) = http_call(addr, "GET", "/api/v1/annotations?annotator=alice%2540acme.com", b"");
    assert_eq!(st, 200);
    assert_eq!(json::parse(&b).unwrap().as_array().unwrap().len(), 0, "double-decode: {b}");

    // 2. Non-hex & hex trace_id: each returns exactly its own annotation (bob's run:42 row,
    // alice's hex-trace row), not just some row.
    let (st, b) = http_call(addr, "GET", "/api/v1/annotations?trace_id=run%3A42", b"");
    assert_eq!(st, 200);
    assert_eq!(annotators(&b), vec!["bob@acme.com".to_string()], "run%3A42: {b}");

    let (st, b) = http_call(
        addr,
        "GET",
        "/api/v1/annotations?trace_id=4bf92f3577b34da6a3ce929d0e0e4736",
        b"",
    );
    assert_eq!(st, 200);
    assert_eq!(annotators(&b), vec!["alice@acme.com".to_string()], "hex trace_id: {b}");

    // 3. attributes/values
    let (st, b) = http_call(addr, "GET", "/api/v1/attributes/values?key=user_id&prefix=bob%40", b"");
    assert_eq!(st, 200);
    let v = json::parse(&b).unwrap();
    assert_eq!(v.get("prefix").and_then(|x| x.as_str()), Some("bob@"), "{b}");
    let vals: Vec<&str> = v
        .get("values")
        .and_then(|x| x.as_array())
        .unwrap()
        .iter()
        .filter_map(|x| x.as_str())
        .collect();
    assert!(vals.contains(&"bob@acme.com"), "vals={vals:?}");

    for p in ["claude+3", "claude%203"] {
        let (st, b) = http_call(
            addr,
            "GET",
            &format!("/api/v1/attributes/values?key=model&prefix={p}"),
            b"",
        );
        assert_eq!(st, 200);
        let v = json::parse(&b).unwrap();
        let vals: Vec<&str> = v
            .get("values")
            .and_then(|x| x.as_array())
            .unwrap()
            .iter()
            .filter_map(|x| x.as_str())
            .collect();
        assert!(vals.contains(&"claude 3"), "{p}: vals={vals:?}");
    }

    // 4. autocomplete
    let (st, b) = http_call(
        addr,
        "GET",
        "/api/v1/autocomplete?table=spans&column=user_id&prefix=bob%40",
        b"",
    );
    assert_eq!(st, 200);
    let v = json::parse(&b).unwrap();
    let vals: Vec<&str> = v
        .get("values")
        .and_then(|x| x.as_array())
        .unwrap()
        .iter()
        .filter_map(|x| x.as_str())
        .collect();
    assert!(vals.contains(&"bob@acme.com"), "autocomplete vals={vals:?}");
}

/// Check 7, regression controls: each value is decoded exactly once. The result is parsed and
/// its single value checked, not a substring.
fn assert_check_7(addr: &str) {
    let (st, b) = http_call(addr, "GET", "/api/v1/query?query=SELECT%201", b"");
    assert_eq!(st, 200, "b={b}");
    assert_eq!(single_query_value(&b), json::JsonValue::Int(1), "SELECT%201: {b}");

    for (encoded, decoded) in [("%2541", "%41"), ("%2527", "%27")] {
        let (st, b) = http_call(
            addr,
            "GET",
            &format!("/api/v1/query?query=SELECT%20%27{encoded}%27"),
            b"",
        );
        assert_eq!(st, 200, "b={b}");
        assert_eq!(
            single_query_value(&b),
            json::JsonValue::String(decoded.into()),
            "single-decode {decoded}: {b}"
        );
    }

    let (st, b) = http_call(addr, "POST", "/?param_x=a%2540b", b"SELECT {x:String} AS v");
    assert_eq!(st, 200);
    assert_eq!(b.trim(), "a%40b");
}

#[test]
fn test_single_node_and_coordinator_query_url_decoding() {
    let dir = make_temp_dir("single");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let http = spawn_server_with_config(db, HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let addr = http.addr.clone();

    seed_repro_data(&addr);
    assert_checks_1_to_4(&addr);

    // 5. Admin endpoints: stream & voice/turns
    let (st, _) = http_call(
        &addr,
        "POST",
        "/api/v1/query",
        br#"{"query":"NOTIFY 'team:ops', 'hello'"}"#,
    );
    assert_eq!(st, 200);
    let (st, b) = http_call(&addr, "GET", "/api/v1/stream?channel=team%3Aops&format=json", b"");
    assert_eq!(st, 200);
    assert_eq!(json::parse(&b).unwrap().as_array().unwrap().len(), 1, "stream: {b}");

    let (st, _) = http_call(
        &addr,
        "POST",
        "/api/v1/voice/turns",
        br#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","session_id":"sess:1","speaker":"user","transcript":"hi","start_time_ns":1000,"end_time_ns":2000}"#,
    );
    assert!(st == 200 || st == 201, "voice POST st={st}");
    let (st, b) = http_call(&addr, "GET", "/api/v1/voice/turns?session_id=sess%3A1", b"");
    assert_eq!(st, 200);
    let turns = json::parse(&b).unwrap();
    let turns = turns.as_array().unwrap();
    assert_eq!(turns.len(), 1, "voice: {b}");
    assert_eq!(
        turns[0].get("session_id").and_then(|v| v.as_str()),
        Some("sess:1"),
        "voice: {b}"
    );

    assert_check_7(&addr);

    // 6. Coordinator with 2 shards
    let cdir = make_temp_dir("coord");
    let mut s_handles = Vec::new();
    let mut s_addrs = Vec::new();
    for sid in 0..2usize {
        let sdb = TrajectDb::open(DbConfig::new(cdir.0.join(format!("shard_{sid}")))).unwrap();
        let h = spawn_server_with_config(sdb, HttpServerConfig::new("127.0.0.1:0")).unwrap();
        s_addrs.push(h.addr.clone());
        s_handles.push(h);
    }
    let mut ring = ConsistentHashRing::new(64);
    ring.add_shard(0, vec![format!("http://{}", s_addrs[0])]);
    ring.add_shard(1, vec![format!("http://{}", s_addrs[1])]);
    let coord = spawn_coordinator(ring, "127.0.0.1:0").unwrap();

    seed_repro_data(&coord.addr);
    assert_checks_1_to_4(&coord.addr);
    assert_check_7(&coord.addr);
}
