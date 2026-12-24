//! E2E regression tests:
//! `/api/v1/query` (POST + GET) and `trajectdb query --url` / `--data` must preserve
//! all positional values when result columns share the same name (duplicate aliases,
//! qualified JOIN columns `tbl_q.id, tbl_r.id`, and self-joins `a.id, b.id`).

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::thread;

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::server::http::{spawn_server_with_config, HttpRequest, HttpServerConfig};
use trajectdb::server::routes::handle_request;
use trajectdb::{DbConfig, SpanId, TrajectDb};

fn temp_dir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "trajectdb_tra212_{tag}_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = std::fs::remove_dir_all(&p);
    p
}

fn trajectdb_bin() -> &'static str {
    env!("CARGO_BIN_EXE_trajectdb")
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(trajectdb_bin())
        .args(args)
        .env_remove("TRAJECTDB_API_KEY")
        .env_remove("TRAJECTDB_API_KEYS_FILE")
        .output()
        .expect("run trajectdb cli")
}

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            b' ' => out.push_str("%20"),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn seed_repro_tables(db: &TrajectDb) {
    let stmts = [
        "CREATE TABLE p01 (id Int64, a Int64, x Int64, y Int64, v Int64, ClientIP Int64) ENGINE = MergeTree ORDER BY id",
        "INSERT INTO p01 VALUES (1,10,100,200,5,500),(2,20,300,400,7,500),(3,30,500,600,8,600)",
        "CREATE TABLE tbl_q (id Int64, k Int64, a String, v Int64) ENGINE = MergeTree ORDER BY id",
        "CREATE TABLE tbl_r (id Int64, k Int64, label String) ENGINE = MergeTree ORDER BY id",
        "INSERT INTO tbl_q VALUES (1,10,'alpha',5),(2,10,'beta',-3),(3,20,'gamma',8)",
        "INSERT INTO tbl_r VALUES (100,10,'match10'),(200,30,'match30')",
    ];
    for sql in stmts {
        db.query(sql).unwrap_or_else(|e| panic!("seed `{sql}`: {e}"));
    }
}

fn post_query(db: &TrajectDb, sql: &str) -> JsonValue {
    let mut body_obj = std::collections::BTreeMap::new();
    body_obj.insert("query".into(), JsonValue::String(sql.to_string()));
    let mut headers = HashMap::new();
    headers.insert("content-type".into(), "application/json".into());
    let req = HttpRequest {
        method: "POST".into(),
        path: "/api/v1/query".into(),
        query: String::new(),
        headers,
        body: JsonValue::Object(body_obj).to_canonical_string().into_bytes(),
    };
    let resp = handle_request(db, &req);
    assert_eq!(
        resp.status,
        200,
        "POST /api/v1/query `{sql}` failed: {}",
        String::from_utf8_lossy(&resp.body)
    );
    json::parse(&String::from_utf8_lossy(&resp.body)).expect("parse json response")
}

fn get_query(db: &TrajectDb, sql: &str) -> JsonValue {
    let req = HttpRequest {
        method: "GET".into(),
        path: "/api/v1/query".into(),
        query: format!("query={}", percent_encode(sql)),
        headers: HashMap::new(),
        body: Vec::new(),
    };
    let resp = handle_request(db, &req);
    assert_eq!(
        resp.status,
        200,
        "GET /api/v1/query `{sql}` failed: {}",
        String::from_utf8_lossy(&resp.body)
    );
    json::parse(&String::from_utf8_lossy(&resp.body)).expect("parse json response")
}

#[test]
fn test_http_post_and_get_preserve_duplicate_columns_and_tdbr() {
    let dir = temp_dir("http");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");
    seed_repro_tables(&db);

    let q_alias = "SELECT x AS dup, y AS dup FROM p01 ORDER BY id";
    let q_join = "SELECT tbl_q.id, tbl_r.id, tbl_r.label FROM tbl_q INNER JOIN tbl_r ON tbl_q.k = tbl_r.k ORDER BY tbl_q.id";
    let q_self = "SELECT a.id, b.id FROM tbl_q AS a INNER JOIN tbl_q AS b ON a.k = b.k WHERE a.id < b.id ORDER BY a.id, b.id";

    for (label, resp) in [
        ("POST alias", post_query(&db, q_alias)),
        ("GET alias", get_query(&db, q_alias)),
    ] {
        let cols: Vec<&str> = resp
            .get("columns")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(cols, vec!["dup", "dup"], "{label} columns");
        let rows: Vec<Vec<i64>> = resp
            .get("rows")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                r.as_array()
                    .unwrap_or_else(|| panic!("{label}: expected positional array row, got {r:?}"))
                    .iter()
                    .map(|c| c.as_i64().unwrap())
                    .collect()
            })
            .collect();
        assert_eq!(rows, vec![vec![100, 200], vec![300, 400], vec![500, 600]], "{label} rows");
    }

    for (label, resp) in [
        ("POST join", post_query(&db, q_join)),
        ("GET join", get_query(&db, q_join)),
    ] {
        let cols: Vec<&str> = resp
            .get("columns")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(cols, vec!["id", "id", "label"], "{label} columns");
        let rows = resp.get("rows").unwrap().as_array().unwrap();
        assert_eq!(rows.len(), 2, "{label} row count");
        assert_eq!(
            rows[0].as_array().unwrap(),
            &[JsonValue::Int(1), JsonValue::Int(100), JsonValue::String("match10".into())]
        );
        assert_eq!(
            rows[1].as_array().unwrap(),
            &[JsonValue::Int(2), JsonValue::Int(100), JsonValue::String("match10".into())]
        );
    }

    for (label, resp) in [
        ("POST self-join", post_query(&db, q_self)),
        ("GET self-join", get_query(&db, q_self)),
    ] {
        let cols: Vec<&str> = resp
            .get("columns")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(cols, vec!["id", "id"], "{label} columns");
        let rows: Vec<Vec<i64>> = resp
            .get("rows")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r.as_array().unwrap().iter().map(|c| c.as_i64().unwrap()).collect())
            .collect();
        assert_eq!(rows, vec![vec![1, 2]], "{label} rows");
    }

    // Positive control: distinct column names still return expected values
    let q_distinct = "SELECT x, y FROM p01 ORDER BY id";
    let dist = post_query(&db, q_distinct);
    let dist_rows = dist.get("rows").unwrap().as_array().unwrap();
    assert_eq!(dist_rows.len(), 3);
    assert_eq!(dist_rows[0].get("x").and_then(|v| v.as_i64()), Some(100));
    assert_eq!(dist_rows[0].get("y").and_then(|v| v.as_i64()), Some(200));
    assert_eq!(dist_rows[2].get("x").and_then(|v| v.as_i64()), Some(500));
    assert_eq!(dist_rows[2].get("y").and_then(|v| v.as_i64()), Some(600));

    // Positive control: Accept TDBR media type still returns binary TDBR frame
    let mut body_obj = std::collections::BTreeMap::new();
    body_obj.insert("query".into(), JsonValue::String(q_alias.to_string()));
    let mut headers = HashMap::new();
    headers.insert("content-type".into(), "application/json".into());
    headers.insert("accept".into(), "application/x-trajectdb-bin".into());
    let tdbr_req = HttpRequest {
        method: "POST".into(),
        path: "/api/v1/query".into(),
        query: String::new(),
        headers,
        body: JsonValue::Object(body_obj).to_canonical_string().into_bytes(),
    };
    let tdbr_resp = handle_request(&db, &tdbr_req);
    assert_eq!(tdbr_resp.status, 200);
    assert_eq!(tdbr_resp.content_type, "application/x-trajectdb-bin");
    assert!(tdbr_resp.body.starts_with(b"TDBR"));

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_cli_url_matches_data_across_all_formats() {
    let dir = temp_dir("cli");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");
    seed_repro_tables(&db);

    let mut cfg = HttpServerConfig::new("127.0.0.1:0");
    cfg.workers = 2;
    let srv = spawn_server_with_config(db.clone(), cfg).expect("spawn server");
    let url = format!("http://{}", srv.addr);

    let queries = [
        "SELECT x AS dup, y AS dup FROM p01 ORDER BY id",
        "SELECT tbl_q.id, tbl_r.id, tbl_r.label FROM tbl_q INNER JOIN tbl_r ON tbl_q.k = tbl_r.k ORDER BY tbl_q.id",
        "SELECT a.id, b.id FROM tbl_q AS a INNER JOIN tbl_q AS b ON a.k = b.k WHERE a.id < b.id ORDER BY a.id, b.id",
        "SELECT x, y FROM p01 ORDER BY id",
    ];
    let formats = ["table", "json", "tsv", "csv"];

    let mut url_outputs: Vec<Vec<String>> = Vec::new();
    for sql in queries {
        let mut per_fmt = Vec::new();
        for fmt in formats {
            let out = run_cli(&["query", "--url", &url, "--format", fmt, sql]);
            assert!(
                out.status.success(),
                "query --url --format {fmt} `{sql}` failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            per_fmt.push(String::from_utf8(out.stdout).expect("utf8 stdout"));
        }
        url_outputs.push(per_fmt);
    }

    // Stop server & close db so `--data` can acquire the exclusive directory lock
    srv.stop();
    drop(db);

    for (qi, sql) in queries.iter().enumerate() {
        for (fi, fmt) in formats.iter().enumerate() {
            let out = run_cli(&[
                "query",
                "--data",
                dir.to_str().unwrap(),
                "--format",
                fmt,
                sql,
            ]);
            assert!(
                out.status.success(),
                "query --data --format {fmt} `{sql}` failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let data_stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
            assert_eq!(
                url_outputs[qi][fi], data_stdout,
                "mismatch between --url and --data for format={fmt}, query=`{sql}`"
            );
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_cli_rejects_object_rows_with_duplicate_columns() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock listener");
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut buf = [0u8; 4096];
        let _ = stream.read(&mut buf);
        let body = r#"{"columns":["dup","dup"],"row_count":1,"rows":[{"dup":200}]}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(resp.as_bytes());
    });

    let url = format!("http://{addr}");
    let out = run_cli(&["query", "--url", &url, "SELECT 1 AS dup, 2 AS dup"]);
    handle.join().unwrap();

    assert!(
        !out.status.success(),
        "CLI must fail loudly when server returns object rows for duplicate column names"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("duplicate column") || stderr.contains("positional"),
        "expected duplicate column error in stderr, got: {stderr}"
    );
}
