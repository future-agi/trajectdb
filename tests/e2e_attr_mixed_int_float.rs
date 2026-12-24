//! Regression test:
//! Mixed `Int64` (> 2^53) and `Float64` values under the same attribute key in a flushed segment
//! must never be lossily promoted to a `Float64` shredded subcolumn. Every reader (`uniqExact`,
//! `uniqExactIf`, `GROUP BY`, `COUNT(DISTINCT)`, `WHERE`, plain `SELECT`) must see the exact
//! original integer values before and after `FLUSH`.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;
use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::server::http::spawn_server;

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "trajectdb_tra188_{tag}_{}_{}",
            std::process::id(),
            trajectdb::model::ids::now_unix_nanos()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn http_post(addr: &str, path: &str, body: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).expect("connect server");
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    s.flush().unwrap();
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, resp) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let code = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (code, resp.to_string())
}

#[test]
fn test_mixed_int_above_2_53_and_float_attr_survives_flush() {
    // 1. Main repro: OTLP /v1/traces with 9007199254740992 (int), 9007199254740993 (int), 42.0 (double)
    let dir = TempDir::new("mixed");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
    let addr = srv.addr.to_string();

    let otlp_body = r#"{"resourceSpans":[{"scopeSpans":[{"spans":[
{"traceId":"11111111111111111111111111111111","spanId":"1111111111111111","name":"a","startTimeUnixNano":"1760000000000000000","endTimeUnixNano":"1760000000001000000","attributes":[{"key":"sample_seed","value":{"intValue":"9007199254740992"}}]},
{"traceId":"11111111111111111111111111111111","spanId":"2222222222222222","name":"b","startTimeUnixNano":"1760000000000000000","endTimeUnixNano":"1760000000001000000","attributes":[{"key":"sample_seed","value":{"intValue":"9007199254740993"}}]},
{"traceId":"11111111111111111111111111111111","spanId":"3333333333333333","name":"c","startTimeUnixNano":"1760000000000000000","endTimeUnixNano":"1760000000001000000","attributes":[{"key":"sample_seed","value":{"doubleValue":42.0}}]}
]}]}]}"#;
    let (code, resp) = http_post(&addr, "/v1/traces", otlp_body);
    assert_eq!(code, 200, "OTLP ingest failed: {code} {resp}");

    // Before flush: uniqExact = 3
    let before = db
        .query("SELECT uniqExact(attributes->'sample_seed') AS before_n FROM spans")
        .unwrap();
    assert_eq!(before.rows, vec![vec![JsonValue::Int(3)]], "before flush uniqExact must be 3");

    // Flush via admin endpoint
    let (fcode, fresp) = http_post(&addr, "/api/v1/admin/flush", "{}");
    assert_eq!(fcode, 200, "flush failed: {fcode} {fresp}");

    // After flush: uniqExact = 3, uniqExactIf = 3, COUNT(DISTINCT) = 3, GROUP BY = 3 exact groups!
    let after = db
        .query("SELECT uniqExact(attributes->'sample_seed') AS after_n FROM spans")
        .unwrap();
    assert_eq!(after.rows, vec![vec![JsonValue::Int(3)]], "after flush uniqExact must be 3");

    let after_if = db
        .query("SELECT uniqExactIf(attributes->'sample_seed', name != '') FROM spans")
        .unwrap();
    assert_eq!(after_if.rows, vec![vec![JsonValue::Int(3)]], "after flush uniqExactIf must be 3");

    let after_cd = db
        .query("SELECT count(DISTINCT attributes->'sample_seed') FROM spans")
        .unwrap();
    assert_eq!(after_cd.rows, vec![vec![JsonValue::Int(3)]], "after flush count(DISTINCT) must be 3");

    let (gcode, gbody) = http_post(
        &addr,
        "/api/v1/query",
        r#"{"query":"SELECT attributes->'sample_seed' AS s, count() AS c FROM spans GROUP BY s ORDER BY s"}"#,
    );
    assert_eq!(gcode, 200, "GROUP BY query failed: {gcode} {gbody}");
    assert!(
        gbody.contains("9007199254740992") && gbody.contains("9007199254740993"),
        "GROUP BY response must preserve exact >2^53 digits, got: {gbody}"
    );
    let g_parsed = trajectdb::codec::json::parse(&gbody).unwrap();
    assert_eq!(g_parsed.get("rows").and_then(|v| v.as_array()).unwrap().len(), 3);

    // WHERE filter on exact 9007199254740993 after flush
    let wh = db
        .query("SELECT name FROM spans WHERE attributes->'sample_seed' = 9007199254740993")
        .unwrap();
    assert_eq!(wh.rows, vec![vec![JsonValue::String("b".into())]]);

    drop(srv);
    drop(db);

    // 2. Positive control: all-Int (9007199254740992, 9007199254740993, 42) -> 3 before and after flush
    let dir2 = TempDir::new("all_int");
    let mut cfg2 = DbConfig::new(&dir2.0);
    cfg2.enable_query_cache = false;
    let db2 = TrajectDb::open(cfg2).unwrap();
    let srv2 = spawn_server(db2.clone(), "127.0.0.1:0", 4).unwrap();
    let otlp_int = otlp_body.replace(r#"{"doubleValue":42.0}"#, r#"{"intValue":"42"}"#);
    assert_eq!(http_post(&srv2.addr.to_string(), "/v1/traces", &otlp_int).0, 200);
    assert_eq!(
        db2.query("SELECT uniqExact(attributes->'sample_seed') FROM spans").unwrap().rows,
        vec![vec![JsonValue::Int(3)]]
    );
    db2.flush().unwrap();
    assert_eq!(
        db2.query("SELECT uniqExact(attributes->'sample_seed') FROM spans").unwrap().rows,
        vec![vec![JsonValue::Int(3)]]
    );
    drop(srv2);
    drop(db2);

    // 3. Positive control: intValue "42" and doubleValue 42.0 -> uniqExact = 1 before and after flush
    let dir3 = TempDir::new("eq_42");
    let mut cfg3 = DbConfig::new(&dir3.0);
    cfg3.enable_query_cache = false;
    let db3 = TrajectDb::open(cfg3).unwrap();
    let srv3 = spawn_server(db3.clone(), "127.0.0.1:0", 4).unwrap();
    let otlp_42 = r#"{"resourceSpans":[{"scopeSpans":[{"spans":[
{"traceId":"22222222222222222222222222222222","spanId":"1111111111111111","name":"a","startTimeUnixNano":"1760000000000000000","endTimeUnixNano":"1760000000001000000","attributes":[{"key":"sample_seed","value":{"intValue":"42"}}]},
{"traceId":"22222222222222222222222222222222","spanId":"2222222222222222","name":"b","startTimeUnixNano":"1760000000000000000","endTimeUnixNano":"1760000000001000000","attributes":[{"key":"sample_seed","value":{"doubleValue":42.0}}]}
]}]}]}"#;
    assert_eq!(http_post(&srv3.addr.to_string(), "/v1/traces", otlp_42).0, 200);
    assert_eq!(
        db3.query("SELECT uniqExact(attributes->'sample_seed') FROM spans").unwrap().rows,
        vec![vec![JsonValue::Int(1)]]
    );
    db3.flush().unwrap();
    assert_eq!(
        db3.query("SELECT uniqExact(attributes->'sample_seed') FROM spans").unwrap().rows,
        vec![vec![JsonValue::Int(1)]]
    );
    drop(srv3);
    drop(db3);
}
