use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use arrow_array::{Array, BooleanArray, Float64Array, RecordBatch};
use arrow_ipc::reader::StreamReader as ArrowIpcStreamReader;
use arrow_schema::DataType;
use trajectdb::codec::arrow_parquet::{
    merge_arrow_ipc_streams, stream_arrow_ipc_chunks, stream_merged_arrow_ipc,
};
use trajectdb::codec::json::{self, JsonValue};

fn encode_shard_stream(cols: &[&str], rows: Vec<Vec<JsonValue>>) -> Vec<u8> {
    let col_names: Vec<String> = cols.iter().map(|s| (*s).to_string()).collect();
    let iter = stream_arrow_ipc_chunks(col_names, rows, 1024).expect("stream_arrow_ipc_chunks");
    let mut out = Vec::new();
    for chunk in iter {
        out.extend_from_slice(&chunk.expect("chunk ok"));
    }
    out
}

fn decode_ipc_batches(bytes: &[u8]) -> (arrow_schema::SchemaRef, Vec<RecordBatch>) {
    let reader = ArrowIpcStreamReader::try_new(std::io::Cursor::new(bytes), None)
        .expect("valid Arrow IPC stream");
    let schema = reader.schema();
    let batches: Vec<RecordBatch> = reader
        .map(|b| b.expect("valid RecordBatch"))
        .collect();
    (schema, batches)
}

fn collect_merged_stream(streams: Vec<Vec<u8>>) -> Vec<u8> {
    let iter = stream_merged_arrow_ipc(streams).expect("stream_merged_arrow_ipc ok");
    let mut out = Vec::new();
    for item in iter {
        let bytes = item.expect("every streamed chunk must be Ok");
        out.extend_from_slice(&bytes);
    }
    out
}

#[test]
fn test_unit_all_null_and_float64_both_orders() {
    let s_null = encode_shard_stream(
        &["trace_id", "value_num"],
        vec![vec![JsonValue::String("t1".into()), JsonValue::Null]],
    );
    let s_num = encode_shard_stream(
        &["trace_id", "value_num"],
        vec![vec![JsonValue::String("t2".into()), JsonValue::Float(0.9)]],
    );

    for (order_label, streams, expected_vals) in [
        ("null_first", vec![s_null.clone(), s_num.clone()], vec![None, Some(0.9)]),
        ("num_first", vec![s_num.clone(), s_null.clone()], vec![Some(0.9), None]),
    ] {
        let merged_stream_bytes = collect_merged_stream(streams.clone());
        let (schema, batches) = decode_ipc_batches(&merged_stream_bytes);
        assert_eq!(
            schema.field(1).data_type(),
            &DataType::Float64,
            "{order_label}: value_num must be Float64"
        );
        assert!(schema.field(1).is_nullable());
        let mut vals = Vec::new();
        for b in &batches {
            let fa = b
                .column(1)
                .as_any()
                .downcast_ref::<Float64Array>()
                .expect("Float64Array");
            for i in 0..fa.len() {
                vals.push(if fa.is_null(i) { None } else { Some(fa.value(i)) });
            }
        }
        assert_eq!(vals, expected_vals, "{order_label}: values mismatch");

        // Also verify merge_arrow_ipc_streams produces the exact same unified Float64 schema
        let merged_vec = merge_arrow_ipc_streams(&streams).expect("merge_arrow_ipc_streams ok");
        let (schema2, _) = decode_ipc_batches(&merged_vec);
        assert_eq!(schema2.field(1).data_type(), &DataType::Float64);
    }
}

#[test]
fn test_unit_type_widening_bool_empty_and_incompatible() {
    // Int64 + Float64 -> Float64 (both orders)
    let s_i64 = encode_shard_stream(
        &["id", "v"],
        vec![vec![JsonValue::String("a".into()), JsonValue::Int(7)]],
    );
    let s_f64 = encode_shard_stream(
        &["id", "v"],
        vec![vec![JsonValue::String("b".into()), JsonValue::Float(2.5)]],
    );
    for streams in [
        vec![s_i64.clone(), s_f64.clone()],
        vec![s_f64.clone(), s_i64.clone()],
    ] {
        let bytes = collect_merged_stream(streams);
        let (schema, batches) = decode_ipc_batches(&bytes);
        assert_eq!(schema.field(1).data_type(), &DataType::Float64);
        let total_rows: usize = batches.iter().map(|b| b.num_rows()).sum();
        assert_eq!(total_rows, 2);
    }

    // Float64 + Float64 -> Float64 (positive control, values kept in stream order)
    let s_f64_b = encode_shard_stream(
        &["id", "v"],
        vec![vec![JsonValue::String("c".into()), JsonValue::Float(0.75)]],
    );
    let bytes = collect_merged_stream(vec![s_f64.clone(), s_f64_b]);
    let (schema, batches) = decode_ipc_batches(&bytes);
    assert_eq!(schema.field(1).data_type(), &DataType::Float64);
    let mut vals = Vec::new();
    for b in &batches {
        let fa = b
            .column(1)
            .as_any()
            .downcast_ref::<Float64Array>()
            .expect("Float64Array");
        for i in 0..fa.len() {
            vals.push(fa.value(i));
        }
    }
    assert_eq!(vals, vec![2.5, 0.75]);

    // All-NULL + Boolean -> Boolean (both orders)
    let s_null = encode_shard_stream(
        &["id", "flag"],
        vec![vec![JsonValue::String("a".into()), JsonValue::Null]],
    );
    let s_bool = encode_shard_stream(
        &["id", "flag"],
        vec![vec![JsonValue::String("b".into()), JsonValue::Bool(true)]],
    );
    for (streams, expected) in [
        (vec![s_null.clone(), s_bool.clone()], vec![None, Some(true)]),
        (vec![s_bool.clone(), s_null.clone()], vec![Some(true), None]),
    ] {
        let bytes = collect_merged_stream(streams);
        let (schema, batches) = decode_ipc_batches(&bytes);
        assert_eq!(schema.field(1).data_type(), &DataType::Boolean);
        let mut got = Vec::new();
        for b in &batches {
            let ba = b
                .column(1)
                .as_any()
                .downcast_ref::<BooleanArray>()
                .expect("BooleanArray");
            for i in 0..ba.len() {
                got.push(if ba.is_null(i) { None } else { Some(ba.value(i)) });
            }
        }
        assert_eq!(got, expected);
    }

    // Empty shard + non-empty shard -> returns non-empty shard's rows
    let s_empty = encode_shard_stream(&["id", "v"], Vec::new());
    let bytes = collect_merged_stream(vec![s_empty, s_f64.clone()]);
    let (schema, batches) = decode_ipc_batches(&bytes);
    assert_eq!(schema.field(1).data_type(), &DataType::Float64);
    assert_eq!(batches.iter().map(|b| b.num_rows()).sum::<usize>(), 1);

    // Incompatible non-NULL pair (Boolean + Float64) -> returns Err BEFORE streaming any bytes
    assert!(
        stream_merged_arrow_ipc(vec![s_bool.clone(), s_f64.clone()]).is_err(),
        "incompatible Bool + Float64 must return Err before streaming"
    );
    assert!(
        stream_merged_arrow_ipc(vec![s_f64, s_bool]).is_err(),
        "incompatible Float64 + Bool must return Err before streaming"
    );
}

fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra352_{label}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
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

fn http_req_raw(
    addr: &str,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> std::io::Result<(u16, String, Vec<u8>)> {
    let mut s = TcpStream::connect(addr)?;
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    s.set_write_timeout(Some(Duration::from_secs(10)))?;
    let payload = body.unwrap_or(&[]);
    let mut raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        payload.len()
    );
    if !payload.is_empty() {
        raw.push_str("Content-Type: application/json\r\n");
    }
    raw.push_str("\r\n");
    s.write_all(raw.as_bytes())?;
    if !payload.is_empty() {
        s.write_all(payload)?;
    }
    s.flush()?;
    let mut buf = Vec::new();
    s.read_to_end(&mut buf)?;
    let hdr_end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad http"))?;
    let hdr = String::from_utf8_lossy(&buf[..hdr_end]).into_owned();
    let status = hdr
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((status, hdr, buf[hdr_end + 4..].to_vec()))
}

fn decode_chunked_body_strict(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let crlf = raw[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| "missing chunk size CRLF (truncated chunked stream)".to_string())?;
        let size_str = std::str::from_utf8(&raw[pos..pos + crlf])
            .map_err(|e| e.to_string())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|e| format!("bad chunk size '{size_str}': {e}"))?;
        pos += crlf + 2;
        if size == 0 {
            if raw.len() < pos + 2 || &raw[pos..pos + 2] != b"\r\n" {
                return Err("missing terminating CRLF after 0 chunk".into());
            }
            return Ok(out);
        }
        if raw.len() < pos + size + 2 {
            return Err("truncated chunk payload".into());
        }
        out.extend_from_slice(&raw[pos..pos + size]);
        pos += size + 2;
    }
}

fn wait_until(timeout: Duration, desc: &str, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if f() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for: {desc}");
}

fn run_coordinator_arrow_repro(cat_on_shard_idx: usize) {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_trajectdb"));
    let dir = make_temp_dir(&format!("coord_arrow_cat{cat_on_shard_idx}"));
    let s0_addr = format!("127.0.0.1:{}", free_port());
    let s1_addr = format!("127.0.0.1:{}", free_port());
    let coord_addr = format!("127.0.0.1:{}", free_port());

    let d0 = dir.join("s0");
    let d1 = dir.join("s1");
    fs::create_dir_all(&d0).unwrap();
    fs::create_dir_all(&d1).unwrap();

    let mut _children = Vec::new();
    for (d, a) in [(&d0, &s0_addr), (&d1, &s1_addr)] {
        let c = Command::new(&bin)
            .args([
                "serve",
                "--data",
                d.to_str().unwrap(),
                "--bind",
                a,
                "--workers",
                "4",
                "--drain-secs",
                "0",
                "--scrub-interval-secs",
                "0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn shard");
        _children.push(ChildGuard(Some(c)));
    }
    let shards_arg = format!("http://{s0_addr},http://{s1_addr}");
    let coord = Command::new(&bin)
        .args([
            "coordinator",
            "--bind",
            &coord_addr,
            "--workers",
            "4",
            "--drain-secs",
            "0",
            "--shards",
            &shards_arg,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn coordinator");
    _children.push(ChildGuard(Some(coord)));

    wait_until(Duration::from_secs(12), "shards and coordinator ready", || {
        http_req_raw(&s0_addr, "GET", "/readyz", None).is_ok_and(|(c, _, _)| c == 200)
            && http_req_raw(&s1_addr, "GET", "/readyz", None).is_ok_and(|(c, _, _)| c == 200)
            && http_req_raw(&coord_addr, "GET", "/readyz", None).is_ok_and(|(c, _, _)| c == 200)
    });

    // Write categorical score (value_num = NULL) to one shard and numeric score (value_num = 0.9) to the other
    let cat_score = br#"{"trace_id":"35200000000000000000000000000001","name":"tone","value":"good"}"#;
    let num_score = br#"{"trace_id":"35200000000000000000000000000002","name":"accuracy","value":0.9}"#;
    let (cat_addr, num_addr) = if cat_on_shard_idx == 0 {
        (&s0_addr, &s1_addr)
    } else {
        (&s1_addr, &s0_addr)
    };
    let (c1, _, b1) = http_req_raw(cat_addr, "POST", "/api/v1/scores", Some(cat_score)).unwrap();
    assert!(c1 == 200 || c1 == 201, "cat score failed ({c1}): {}", String::from_utf8_lossy(&b1));
    let (c2, _, b2) = http_req_raw(num_addr, "POST", "/api/v1/scores", Some(num_score)).unwrap();
    assert!(c2 == 200 || c2 == 201, "num score failed ({c2}): {}", String::from_utf8_lossy(&b2));

    // Plain Arrow scan (no ORDER BY) through coordinator -> must return 200, complete chunked stream, Float64 [null, 0.9]
    let q_plain = br#"{"query":"SELECT trace_id, value_num FROM scores"}"#;
    let (st, hdr, raw_body) =
        http_req_raw(&coord_addr, "POST", "/api/v1/flight/query", Some(q_plain)).unwrap();
    assert_eq!(st, 200, "plain arrow scan failed: {hdr}");
    let ipc_bytes = if hdr.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        decode_chunked_body_strict(&raw_body)
            .expect("chunked Arrow response must end cleanly with 0\\r\\n\\r\\n")
    } else {
        raw_body
    };
    let (schema, batches) = decode_ipc_batches(&ipc_bytes);
    assert_eq!(schema.field(1).data_type(), &DataType::Float64);
    assert!(schema.field(1).is_nullable());
    let mut vals: Vec<Option<f64>> = Vec::new();
    for b in &batches {
        let fa = b
            .column(1)
            .as_any()
            .downcast_ref::<Float64Array>()
            .expect("Float64Array");
        for i in 0..fa.len() {
            vals.push(if fa.is_null(i) { None } else { Some(fa.value(i)) });
        }
    }
    assert_eq!(vals.len(), 2, "expected 2 rows, got {vals:?}");
    assert!(vals.contains(&None), "expected NULL value_num in {vals:?}");
    assert!(
        vals.iter().any(|v| v.is_some_and(|f| (f - 0.9).abs() < 1e-6)),
        "expected 0.9 value_num in {vals:?}"
    );

    // Positive controls: ORDER BY trace_id via Arrow and JSON /api/v1/query both return 2 rows
    let q_ord = br#"{"query":"SELECT trace_id, value_num FROM scores ORDER BY trace_id"}"#;
    let (st_ord, hdr_ord, raw_ord) =
        http_req_raw(&coord_addr, "POST", "/api/v1/flight/query", Some(q_ord)).unwrap();
    assert_eq!(st_ord, 200);
    let ord_bytes = if hdr_ord.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        decode_chunked_body_strict(&raw_ord).unwrap()
    } else {
        raw_ord
    };
    let (_, ord_batches) = decode_ipc_batches(&ord_bytes);
    assert_eq!(ord_batches.iter().map(|b| b.num_rows()).sum::<usize>(), 2);

    let (st_json, _, raw_json) =
        http_req_raw(&coord_addr, "POST", "/api/v1/query", Some(q_plain)).unwrap();
    assert_eq!(st_json, 200);
    let jv = json::parse(&String::from_utf8_lossy(&raw_json)).unwrap();
    assert_eq!(jv.get("rows").and_then(|r| r.as_array()).map(|a| a.len()), Some(2));

    drop(_children);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_coordinator_arrow_scan_mixed_null_and_numeric_both_orders() {
    run_coordinator_arrow_repro(0);
    run_coordinator_arrow_repro(1);
}
