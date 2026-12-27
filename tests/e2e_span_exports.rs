//! SQL, REST, and file exports must preserve stored telemetry and trace relationships.
use bytes::Bytes;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use std::{
    fs,
    io::{Read, Write},
    net::TcpStream,
    process::Command,
    time::Duration,
};
use trajectdb::codec::json::{
    self, JsonValue,
    JsonValue::{Int, Null, String as Str},
};
use trajectdb::server::http::spawn_server;
use trajectdb::{DbConfig, SpanId, TrajectDb};

fn run(test: impl FnOnce(&TrajectDb, &str)) {
    let dir = std::env::temp_dir().join(format!("exports_{}", SpanId::new_random().to_hex()));
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
    test(&db, &srv.addr);
    srv.stop();
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

fn request(addr: &str, path: &str, body: &str) -> Vec<u8> {
    let method = if body.is_empty() { "GET" } else { "POST" };
    let mut sock = TcpStream::connect(addr).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(
        sock,
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut bytes = Vec::new();
    sock.read_to_end(&mut bytes).unwrap();
    let pos = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let headers = std::str::from_utf8(&bytes[..pos]).unwrap();
    let mut content = &bytes[pos + 4..];
    assert!(
        headers.starts_with("HTTP/1.1 2"),
        "{path}: {headers}: {}",
        String::from_utf8_lossy(content)
    );
    if !headers
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        return content.to_vec();
    }
    let mut result = Vec::new();
    loop {
        let p = content.windows(2).position(|w| w == b"\r\n").unwrap();
        let n = usize::from_str_radix(std::str::from_utf8(&content[..p]).unwrap(), 16).unwrap();
        if n == 0 {
            return result;
        }
        result.extend_from_slice(&content[p + 2..p + 2 + n]);
        content = &content[p + 4 + n..];
    }
}

fn field(cols: &[String], name: &str) -> usize {
    cols.iter()
        .position(|v| v == name)
        .unwrap_or_else(|| panic!("{name} missing from {cols:?}"))
}

#[test]
fn stored_fields_visible_from_otlp_and_native() {
    run(|db, addr| {
        let payload = r#"{"resourceSpans":[{"scopeSpans":[{"spans":[
 {"traceId":"4bf92f3577b34da6a3ce929d0e0e4737","spanId":"00f067aa0ba902b7","name":"chat claude-sonnet-4","startTimeUnixNano":"1733900000000000000","endTimeUnixNano":"1733900001000000000","attributes":[{"key":"gen_ai.request.model","value":{"stringValue":"claude-sonnet-4"}},{"key":"gen_ai.usage.input_tokens","value":{"intValue":"10000"}},{"key":"gen_ai.usage.cache_read.input_tokens","value":{"intValue":"500"}},{"key":"gen_ai.usage.cache_creation.input_tokens","value":{"intValue":"8000"}},{"key":"retrieval_ids","value":{"arrayValue":{"values":[{"stringValue":"doc-17"}]}}}]},
 {"traceId":"4bf92f3577b34da6a3ce929d0e0e4737","spanId":"00f067aa0ba902b8","name":"resources/read","startTimeUnixNano":"1733900001500000000","endTimeUnixNano":"1733900002000000000","attributes":[{"key":"mcp.method.name","value":{"stringValue":"resources/read"}},{"key":"mcp.resource.uri","value":{"stringValue":"file:///docs/a.md"}}],"events":[{"name":"exception","timeUnixNano":"1733900001900000000"}]}
 ]}]}]}"#;
        request(addr, "/v1/traces", payload);
        let sql = "SELECT name, cache_read_tokens, mcp_method, cache_write_tokens, mcp_resource_uri, events FROM spans ORDER BY name";
        for phase in ["hot", "flushed"] {
            if phase == "flushed" {
                db.flush().unwrap();
            }
            let trace = request(addr, "/api/v1/traces/4bf92f3577b34da6a3ce929d0e0e4737", "");
            let parsed = json::parse(std::str::from_utf8(&trace).unwrap()).unwrap();
            assert_eq!(
                parsed
                    .json_path("spans[0].attributes.retrieval_ids[0]")
                    .and_then(JsonValue::as_str),
                Some("doc-17")
            );
            let rows = db.query(sql).unwrap().rows;
            assert_eq!(rows.len(), 2);
            assert_eq!(rows[0][1], Int(500));
            assert_eq!(rows[1][2], Str("resources/read".into()));
            assert_eq!(rows[0][3], Int(8000), "{phase}");
            assert_eq!(rows[1][4].as_str(), Some("file:///docs/a.md"));
            assert_eq!(
                rows[1][5].json_path("[0].name").and_then(JsonValue::as_str),
                Some("exception")
            );
            assert_eq!(
                db.query("SELECT sum(cache_write_tokens) FROM spans")
                    .unwrap()
                    .rows[0][0]
                    .as_i64(),
                Some(8000)
            );
            assert_eq!(
                db.query("SELECT name FROM spans WHERE mcp_resource_uri = 'file:///docs/a.md'")
                    .unwrap()
                    .rows,
                vec![vec![Str("resources/read".into())]]
            );
        }
        request(
            addr,
            "/api/v1/spans",
            r#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4737","span_id":"00f067aa0ba902b9","name":"native","cache_write_tokens":100,"mcp_resource_uri":"file:///docs/b.md","tags":["native"],"start_ns":1733900003000000000,"end_ns":1733900003100000000}"#,
        );
        for phase in ["mixed", "cold"] {
            if phase == "cold" {
                db.flush().unwrap();
            }
            let r = db
                .query("SELECT cache_write_tokens, mcp_resource_uri, tags, context_depth FROM spans WHERE name='native'")
                .unwrap();
            assert_eq!(
                r.rows[0],
                vec![
                    Int(100),
                    Str("file:///docs/b.md".into()),
                    JsonValue::Array(vec![Str("native".into())]),
                    Int(0)
                ]
            );
            assert_eq!(
                db.query("SELECT sum(cache_write_tokens) FROM spans")
                    .unwrap()
                    .rows[0][0]
                    .as_i64(),
                Some(8100)
            );
        }
    });
}

#[test]
fn self_join_left_alias_reads_stored_fields() {
    run(|db, addr| {
        let payload = r#"{"resourceSpans":[{"scopeSpans":[{"spans":[
 {"traceId":"4bf92f3577b34da6a3ce929d0e0e4738","spanId":"00f067aa0ba902c1","name":"chat","startTimeUnixNano":"1733900000000000000","endTimeUnixNano":"1733900003000000000"},
 {"traceId":"4bf92f3577b34da6a3ce929d0e0e4738","spanId":"00f067aa0ba902c2","parentSpanId":"00f067aa0ba902c1","name":"resources/read","startTimeUnixNano":"1733900001500000000","endTimeUnixNano":"1733900002000000000","attributes":[{"key":"gen_ai.usage.cache_creation.input_tokens","value":{"intValue":"8000"}},{"key":"mcp.resource.uri","value":{"stringValue":"file:///docs/a.md"}}],"events":[{"name":"exception","timeUnixNano":"1733900001900000000"}]}
 ]}]}]}"#;
        request(addr, "/v1/traces", payload);
        let join = "SELECT c.cache_write_tokens, c.mcp_resource_uri, c.events, c.tags, c.context_depth FROM spans c JOIN spans p ON c.parent_span_id = p.span_id WHERE c.name = 'resources/read'";
        let direct = "SELECT cache_write_tokens, mcp_resource_uri, events, tags, context_depth FROM spans WHERE name = 'resources/read'";
        for phase in ["hot", "flushed"] {
            if phase == "flushed" {
                db.flush().unwrap();
            }
            let rows = db.query(join).unwrap().rows;
            assert_eq!(rows.len(), 1, "{phase}");
            assert_eq!(rows[0][0], Int(8000), "{phase}");
            assert_eq!(rows[0][1].as_str(), Some("file:///docs/a.md"), "{phase}");
            assert_eq!(
                rows[0][2].json_path("[0].name").and_then(JsonValue::as_str),
                Some("exception"),
                "{phase}"
            );
            assert_eq!(rows, db.query(direct).unwrap().rows, "{phase}");
        }
    });
}

fn tree(addr: &str) {
    request(
        addr,
        "/api/v1/spans/batch",
        r#"[{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","name":"plan","start_ns":1733900000000000000,"end_ns":1733900002000000000,"embedding":[1.0,0.0]},{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"b7ad6b7169203331","parent_span_id":"00f067aa0ba902b7","name":"tool","start_ns":1733900000500000000,"end_ns":1733900001500000000,"embedding":[0.0,1.0]}]"#,
    );
    request(
        addr,
        "/api/v1/scores",
        r#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"b7ad6b7169203331","name":"helpfulness","value":0.9,"created_ns":1733900002000000001}"#,
    );
}

#[test]
fn wildcards_preserve_ids_and_timestamps() {
    run(|db, addr| {
        tree(addr);
        for phase in ["hot", "cold"] {
            if phase == "cold" {
                db.flush().unwrap();
            }
            let explicit = db
                .query("SELECT span_id,parent_span_id,start_ns,end_ns FROM spans ORDER BY start_ns")
                .unwrap()
                .rows;
            assert_eq!(
                explicit[0],
                vec![
                    Str("00f067aa0ba902b7".into()),
                    Null,
                    Int(1733900000000000000),
                    Int(1733900002000000000)
                ]
            );
            assert_eq!(
                explicit[1],
                vec![
                    Str("b7ad6b7169203331".into()),
                    Str("00f067aa0ba902b7".into()),
                    Int(1733900000500000000),
                    Int(1733900001500000000)
                ]
            );
            for sql in [
                "SELECT * FROM spans",
                "SELECT * FROM spans ORDER BY start_ns LIMIT 10",
                "SELECT * FROM spans WHERE name='tool'",
                "SELECT * EXCEPT (name) FROM spans",
                "SELECT s.* FROM spans s",
                "SELECT * FROM spans ORDER BY cosineDistance(embedding,[1,0]) LIMIT 2",
            ] {
                let r = db.query(sql).unwrap();
                let id = field(&r.columns, "span_id");
                assert_eq!(
                    r.rows.len(),
                    if sql.contains("WHERE") { 1 } else { 2 },
                    "{sql}"
                );
                for row in &r.rows {
                    let stored = explicit.iter().find(|other| other[0] == row[id]).unwrap();
                    for (i, k) in ["span_id", "parent_span_id", "start_ns", "end_ns"]
                        .iter()
                        .enumerate()
                    {
                        assert_eq!(row[field(&r.columns, k)], stored[i], "{sql}");
                    }
                }
                for col in [
                    "trace_id",
                    "kind",
                    "user_id",
                    "model",
                    "tool_name",
                    "status",
                    "duration_ms",
                    "input_tokens",
                    "output_tokens",
                    "cost_usd",
                    "agent_name",
                    "attributes",
                ] {
                    field(&r.columns, col);
                }
                assert_eq!(
                    r.columns.iter().any(|c| c == "name"),
                    !sql.contains("EXCEPT")
                );
            }
            let scores = db.query("SELECT * FROM scores").unwrap();
            let explicit_score = db
                .query("SELECT score_id, span_id, created_ns FROM scores")
                .unwrap();
            for sql in [
                "SELECT * FROM scores",
                "SELECT s.* FROM scores s",
                "SELECT * EXCEPT (name) FROM scores",
            ] {
                let projected = db.query(sql).unwrap();
                for (i, c) in explicit_score.columns.iter().enumerate() {
                    assert_eq!(
                        projected.rows[0][field(&projected.columns, c)],
                        explicit_score.rows[0][i],
                        "{sql}"
                    );
                }
                assert_eq!(
                    projected.columns.len(),
                    if sql.contains("EXCEPT") { 11 } else { 12 }
                );
            }
            for col in [
                "score_id",
                "trace_id",
                "name",
                "value_num",
                "value_bool",
                "value_cat",
                "source",
                "experiment_id",
                "dataset_item_id",
                "rationale",
            ] {
                field(&scores.columns, col);
            }
            assert_eq!(
                scores.rows[0][field(&scores.columns, "span_id")].as_str(),
                Some("b7ad6b7169203331")
            );
            assert_eq!(
                scores.rows[0][field(&scores.columns, "created_ns")],
                Int(1733900002000000001)
            );
        }
        db.query("ALTER TABLE spans ADD COLUMN IF NOT EXISTS release_sha String DEFAULT 'main'")
            .unwrap();
        let r = db.query("SELECT * FROM spans").unwrap();
        assert_eq!(
            r.rows[0][field(&r.columns, "release_sha")],
            Str("main".into())
        );
    });
}

#[test]
fn parquet_json_and_cli_csv_preserve_columns() {
    run(|db, addr| {
        tree(addr);
        db.flush().unwrap();
        let body = r#"{"query":"SELECT * FROM spans"}"#;
        for suffix in ["", "?format=v1"] {
            let file = request(addr, &format!("/api/v1/export/parquet{suffix}"), body);
            let builder = ParquetRecordBatchReaderBuilder::try_new(Bytes::from(file)).unwrap();
            for name in ["parent_span_id", "start_ns", "end_ns"] {
                assert!(
                    builder.schema().field_with_name(name).is_ok(),
                    "{suffix} {name}"
                );
            }
            assert_eq!(
                builder
                    .build()
                    .unwrap()
                    .map(|b| b.unwrap().num_rows())
                    .sum::<usize>(),
                2
            );
        }
        let raw = request(addr, "/api/v1/query", body);
        let response = json::parse(std::str::from_utf8(&raw).unwrap()).unwrap();
        let cols = response.get("columns").unwrap().as_array().unwrap();
        for name in ["parent_span_id", "start_ns", "end_ns"] {
            assert!(cols.iter().any(|v| v.as_str() == Some(name)));
        }
        let output = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
            .args([
                "query",
                "--url",
                &format!("http://{addr}"),
                "--format",
                "csv",
                "SELECT * FROM scores",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let csv = String::from_utf8(output.stdout).unwrap();
        for name in ["span_id", "created_ns"] {
            assert!(
                csv.lines()
                    .next()
                    .unwrap()
                    .split(',')
                    .any(|v| v.trim_matches('"') == name),
                "{csv}"
            );
        }
    });
}
