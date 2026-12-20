//! End-to-end IEEE-754 non-finite float (`inf`, `-inf`, `NaN` including payloads) preservation
//! regression suite covering SQL literals/casts/functions, non-Nullable Float64/Float32 fail-closed
//! NULL rejection, custom tables (`Float64`, `Float32`, `Array(Float64)`, `Map(String, Float64)`),
//! and OTLP span attributes across live, crash/WAL replay, FLUSH, graceful restart, and OPTIMIZE.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::codec::protobuf::ProtoWriter;
use trajectdb::server::http::spawn_server;
use trajectdb::storage::custom_tables::CustomRow;
use trajectdb::{DbConfig, SpanId, SyncMode, TraceId, TrajectDb};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "trajectdb_non_finite_{tag}_{}_{}",
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn open_db(path: &Path) -> TrajectDb {
    let mut cfg = DbConfig::new(path);
    cfg.wal_sync_mode = SyncMode::Always;
    cfg.span_memtable_flush_rows = 10_000;
    cfg.enable_query_cache = false;
    TrajectDb::open(cfg).expect("open TrajectDb")
}

/// Recursively snapshot a live database directory (skipping `.lock` / `.tmp`) WITHOUT closing or
/// flushing the live instance — simulating a sudden `kill -9` so reopening the snapshot exercises
/// pure WAL replay with zero `Drop` destructors having executed.
fn copy_crash_snapshot(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("create crash snapshot dir");
    for entry in fs::read_dir(src).expect("read src dir") {
        let entry = entry.expect("dir entry");
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.ends_with(".lock") || name_str.ends_with(".tmp") {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst.join(&name);
        if src_path.is_dir() {
            copy_crash_snapshot(&src_path, &dst_path);
        } else {
            fs::copy(&src_path, &dst_path).expect("copy file into crash snapshot");
        }
    }
}

fn as_f64_strict(v: &JsonValue, label: &str) -> f64 {
    match v {
        JsonValue::Float(f) => *f,
        other => panic!("{label}: expected JsonValue::Float, got {other:?}"),
    }
}

fn http_get(addr: &str, path_and_query: &str) -> (u16, String) {
    let mut sock = TcpStream::connect(addr).expect("connect http");
    sock.set_read_timeout(Some(Duration::from_secs(10)))
        .expect("set read timeout");
    let req = format!(
        "GET {path_and_query} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    );
    sock.write_all(req.as_bytes()).expect("write http req");
    let mut raw = String::new();
    sock.read_to_string(&mut raw).expect("read http resp");
    let (head, body) = raw
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("malformed HTTP response: {raw}"));
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("bad status line: {head}"));
    let body = if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        decode_chunked_body(body)
    } else {
        body.to_string()
    };
    (status, body)
}

fn decode_chunked_body(mut s: &str) -> String {
    let mut out = String::new();
    while let Some((len_line, rest)) = s.split_once("\r\n") {
        let sz = usize::from_str_radix(len_line.split(';').next().unwrap_or("").trim(), 16)
            .unwrap_or_else(|e| panic!("bad chunk length {len_line:?}: {e}"));
        if sz == 0 {
            break;
        }
        out.push_str(&rest[..sz]);
        s = rest.get(sz + 2..).unwrap_or("");
    }
    out
}

fn http_post_body(addr: &str, path_and_query: &str, body: &str) -> (u16, String) {
    let mut sock = TcpStream::connect(addr).expect("connect http");
    sock.set_read_timeout(Some(Duration::from_secs(10)))
        .expect("set read timeout");
    let req = format!(
        "POST {path_and_query} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    sock.write_all(req.as_bytes()).expect("write http post");
    let mut raw = String::new();
    sock.read_to_string(&mut raw).expect("read http resp");
    let (head, resp_body) = raw
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("malformed HTTP response: {raw}"));
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("bad status line: {head}"));
    let resp_body = if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        decode_chunked_body(resp_body)
    } else {
        resp_body.to_string()
    };
    (status, resp_body)
}

fn kv_double(key: &str, val: f64) -> Vec<u8> {
    let mut av = ProtoWriter::new();
    av.write_double(4, val);
    let mut kv = ProtoWriter::new();
    kv.write_string(1, key);
    kv.write_message(2, &av.buf);
    kv.buf
}

fn kv_string(key: &str, val: &str) -> Vec<u8> {
    let mut av = ProtoWriter::new();
    av.write_string(1, val);
    let mut kv = ProtoWriter::new();
    kv.write_string(1, key);
    kv.write_message(2, &av.buf);
    kv.buf
}

fn kv_double_array(key: &str, vals: &[f64]) -> Vec<u8> {
    let mut arr = ProtoWriter::new();
    for &v in vals {
        let mut elem = ProtoWriter::new();
        elem.write_double(4, v);
        arr.write_message(1, &elem.buf);
    }
    let mut av = ProtoWriter::new();
    av.write_message(5, &arr.buf);
    let mut kv = ProtoWriter::new();
    kv.write_string(1, key);
    kv.write_message(2, &av.buf);
    kv.buf
}

fn kv_nested_double(outer_key: &str, inner_key: &str, val: f64) -> Vec<u8> {
    let mut kvlist = ProtoWriter::new();
    kvlist.write_message(1, &kv_double(inner_key, val));
    let mut av = ProtoWriter::new();
    av.write_message(6, &kvlist.buf);
    let mut kv = ProtoWriter::new();
    kv.write_string(1, outer_key);
    kv.write_message(2, &av.buf);
    kv.buf
}

fn wrap_otlp_spans(spans: &[Vec<u8>]) -> Vec<u8> {
    let mut scope = ProtoWriter::new();
    for sp in spans {
        scope.write_message(2, sp);
    }
    let mut resource = ProtoWriter::new();
    resource.write_message(2, &scope.buf);
    let mut req = ProtoWriter::new();
    req.write_message(1, &resource.buf);
    req.buf
}

#[test]
fn sql_non_finite_literals_casts_functions_and_column_scoping() {
    let dir = TempDirGuard::new("sql_lits");
    let db = open_db(dir.path());

    // 1. Bare SQL literals (case-insensitive, with unary +/-).
    let res = db
        .query("SELECT inf, -inf, nan, +inf, -nan, Infinity, -Infinity, NaN")
        .expect("select non-finite literals");
    assert_eq!(res.rows.len(), 1);
    let r = &res.rows[0];
    assert_eq!(as_f64_strict(&r[0], "inf").to_bits(), f64::INFINITY.to_bits());
    assert_eq!(as_f64_strict(&r[1], "-inf").to_bits(), f64::NEG_INFINITY.to_bits());
    assert!(as_f64_strict(&r[2], "nan").is_nan());
    assert_eq!(as_f64_strict(&r[3], "+inf").to_bits(), f64::INFINITY.to_bits());
    let neg_nan = as_f64_strict(&r[4], "-nan");
    assert!(neg_nan.is_nan() && neg_nan.is_sign_negative());
    assert_eq!(as_f64_strict(&r[5], "Infinity").to_bits(), f64::INFINITY.to_bits());
    assert_eq!(as_f64_strict(&r[6], "-Infinity").to_bits(), f64::NEG_INFINITY.to_bits());
    assert!(as_f64_strict(&r[7], "NaN").is_nan());

    // 2. toFloat64 / toFloat32 / CAST / toFloat64OrNull / toFloat64OrZero + predicates.
    let res2 = db
        .query(
            "SELECT \
                toFloat64('inf'), toFloat64('-inf'), toFloat64('nan'), toFloat64('-nan'), \
                toFloat64('Infinity'), toFloat64('-Infinity'), toFloat64('NaN'), \
                toFloat64(inf), toFloat64(-inf), toFloat64(nan), \
                toFloat32('inf'), toFloat32('-inf'), toFloat32('nan'), \
                CAST('inf' AS Float64), CAST('-inf' AS Float64), CAST('nan' AS Float64), \
                toFloat64OrNull('inf'), toFloat64OrNull('nan'), toFloat64OrZero('-inf'), \
                isNaN(nan), isNaN(-nan), isNaN(inf), isNaN(1.5), \
                isInfinite(inf), isInfinite(-inf), isInfinite(nan), isInfinite(1.5), \
                isFinite(inf), isFinite(nan), isFinite(1.5)",
        )
        .expect("select float casts & predicates");
    assert_eq!(res2.rows.len(), 1);
    let r2 = &res2.rows[0];
    assert_eq!(as_f64_strict(&r2[0], "toFloat64('inf')").to_bits(), f64::INFINITY.to_bits());
    assert_eq!(as_f64_strict(&r2[1], "toFloat64('-inf')").to_bits(), f64::NEG_INFINITY.to_bits());
    assert!(as_f64_strict(&r2[2], "toFloat64('nan')").is_nan());
    let s_neg_nan = as_f64_strict(&r2[3], "toFloat64('-nan')");
    assert!(s_neg_nan.is_nan() && s_neg_nan.is_sign_negative());
    assert_eq!(as_f64_strict(&r2[4], "toFloat64('Infinity')").to_bits(), f64::INFINITY.to_bits());
    assert_eq!(as_f64_strict(&r2[5], "toFloat64('-Infinity')").to_bits(), f64::NEG_INFINITY.to_bits());
    assert!(as_f64_strict(&r2[6], "toFloat64('NaN')").is_nan());
    assert_eq!(as_f64_strict(&r2[7], "toFloat64(inf)").to_bits(), f64::INFINITY.to_bits());
    assert_eq!(as_f64_strict(&r2[8], "toFloat64(-inf)").to_bits(), f64::NEG_INFINITY.to_bits());
    assert!(as_f64_strict(&r2[9], "toFloat64(nan)").is_nan());
    assert_eq!(as_f64_strict(&r2[10], "toFloat32('inf')").to_bits(), f64::INFINITY.to_bits());
    assert_eq!(as_f64_strict(&r2[11], "toFloat32('-inf')").to_bits(), f64::NEG_INFINITY.to_bits());
    assert!(as_f64_strict(&r2[12], "toFloat32('nan')").is_nan());
    assert_eq!(as_f64_strict(&r2[13], "CAST('inf')").to_bits(), f64::INFINITY.to_bits());
    assert_eq!(as_f64_strict(&r2[14], "CAST('-inf')").to_bits(), f64::NEG_INFINITY.to_bits());
    assert!(as_f64_strict(&r2[15], "CAST('nan')").is_nan());
    assert_eq!(as_f64_strict(&r2[16], "toFloat64OrNull('inf')").to_bits(), f64::INFINITY.to_bits());
    assert!(as_f64_strict(&r2[17], "toFloat64OrNull('nan')").is_nan());
    assert_eq!(as_f64_strict(&r2[18], "toFloat64OrZero('-inf')").to_bits(), f64::NEG_INFINITY.to_bits());

    assert_eq!(r2[19], JsonValue::Bool(true), "isNaN(nan)");
    assert_eq!(r2[20], JsonValue::Bool(true), "isNaN(-nan)");
    assert_eq!(r2[21], JsonValue::Bool(false), "isNaN(inf)");
    assert_eq!(r2[22], JsonValue::Bool(false), "isNaN(1.5)");
    assert_eq!(r2[23], JsonValue::Bool(true), "isInfinite(inf)");
    assert_eq!(r2[24], JsonValue::Bool(true), "isInfinite(-inf)");
    assert_eq!(r2[25], JsonValue::Bool(false), "isInfinite(nan)");
    assert_eq!(r2[26], JsonValue::Bool(false), "isInfinite(1.5)");
    assert_eq!(r2[27], JsonValue::Bool(false), "isFinite(inf)");
    assert_eq!(r2[28], JsonValue::Bool(false), "isFinite(nan)");
    assert_eq!(r2[29], JsonValue::Bool(true), "isFinite(1.5)");

    // 3. Column scoping: a table with real columns named `inf` and `nan` MUST resolve columns first.
    db.query("CREATE TABLE scoped_cols (id Int64, inf Int64, nan String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO scoped_cols VALUES (1, 42, 'col_nan')")
        .unwrap();
    let scoped = db.query("SELECT inf, nan FROM scoped_cols").unwrap();
    assert_eq!(
        scoped.rows,
        vec![vec![JsonValue::Int(42), JsonValue::String("col_nan".into())]]
    );

    // Table WITHOUT columns named `inf`/`nan` resolves them to non-finite float literals
    // in both row projection and aggregate projection.
    db.query("CREATE TABLE plain_t (id Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO plain_t VALUES (1)").unwrap();
    let plain = db.query("SELECT id, inf, -inf, nan FROM plain_t").unwrap();
    assert_eq!(plain.rows[0][0], JsonValue::Int(1));
    assert_eq!(as_f64_strict(&plain.rows[0][1], "plain inf").to_bits(), f64::INFINITY.to_bits());
    assert_eq!(as_f64_strict(&plain.rows[0][2], "plain -inf").to_bits(), f64::NEG_INFINITY.to_bits());
    assert!(as_f64_strict(&plain.rows[0][3], "plain nan").is_nan());

    let agg = db.query("SELECT count(), inf, -inf, nan FROM plain_t").unwrap();
    assert_eq!(agg.rows[0][0], JsonValue::Int(1));
    assert_eq!(as_f64_strict(&agg.rows[0][1], "agg inf").to_bits(), f64::INFINITY.to_bits());
    assert_eq!(as_f64_strict(&agg.rows[0][2], "agg -inf").to_bits(), f64::NEG_INFINITY.to_bits());
    assert!(as_f64_strict(&agg.rows[0][3], "agg nan").is_nan());

    // 4. ClickHouse HTTP formats: TSV renders inf/-inf/nan; JSON formats remain strict RFC-8259.
    let srv = spawn_server(db, "127.0.0.1:0", 2).expect("spawn http server");
    let (st_tsv, body_tsv) = http_post_body(
        &srv.addr,
        "/",
        "SELECT inf, -inf, nan, toFloat64(inf), isNaN(nan), isInfinite(inf) FORMAT TabSeparated",
    );
    assert_eq!(st_tsv, 200, "tsv body={body_tsv}");
    assert!(
        body_tsv == "inf\t-inf\tnan\tinf\ttrue\ttrue\n"
            || body_tsv == "inf\t-inf\tnan\tinf\t1\t1\n",
        "unexpected TabSeparated output: {body_tsv:?}"
    );

    let (st_json, body_json) = http_post_body(
        &srv.addr,
        "/",
        "SELECT inf AS a, -inf AS b, nan AS c FORMAT JSONEachRow",
    );
    assert_eq!(st_json, 200, "json body={body_json}");
    let parsed = json::parse(body_json.trim()).expect("JSONEachRow must remain valid RFC-8259 JSON");
    assert_eq!(parsed.get("a"), Some(&JsonValue::Null));
    assert_eq!(parsed.get("b"), Some(&JsonValue::Null));
    assert_eq!(parsed.get("c"), Some(&JsonValue::Null));

    let (st_str, body_str) = http_get(
        &srv.addr,
        "/?query=SELECT%20inf%20AS%20a%2C%20-inf%20AS%20b%2C%20nan%20AS%20c%20FORMAT%20JSONStringsEachRow",
    );
    assert_eq!(st_str, 200, "JSONStringsEachRow body={body_str}");
    let parsed_str = json::parse(body_str.trim()).expect("JSONStringsEachRow valid RFC-8259 JSON");
    assert_eq!(parsed_str.get("a").and_then(|v| v.as_str()), Some("inf"));
    assert_eq!(parsed_str.get("b").and_then(|v| v.as_str()), Some("-inf"));
    assert_eq!(parsed_str.get("c").and_then(|v| v.as_str()), Some("nan"));

    srv.stop();
}

#[test]
fn non_nullable_float_rejects_null_and_preserves_non_finite() {
    let dir = TempDirGuard::new("non_null_float");
    let db = open_db(dir.path());

    db.query(
        "CREATE TABLE f_strict (id Int64, f64 Float64, f32 Float32, nf Nullable(Float64)) \
         ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();

    // NULL into non-Nullable Float64 / Float32 MUST fail closed across every write path.
    assert!(
        db.query("INSERT INTO f_strict VALUES (1, NULL, 1.0, NULL)").is_err(),
        "NULL into non-Nullable Float64 must fail"
    );
    assert!(
        db.query("INSERT INTO f_strict VALUES (2, 1.0, NULL, NULL)").is_err(),
        "NULL into non-Nullable Float32 must fail"
    );
    assert!(
        db.query("INSERT INTO f_strict VALUES (3, toFloat64('not_a_number'), 1.0, NULL)")
            .is_err(),
        "coerced NULL into non-Nullable Float64 must fail"
    );
    drop(db);
    let srv = spawn_server(open_db(dir.path()), "127.0.0.1:0", 2).expect("spawn http server");
    let (st_bad, body_bad) = http_post_body(
        &srv.addr,
        "/?query=INSERT%20INTO%20f_strict%20FORMAT%20JSONEachRow",
        "{\"id\":4,\"f64\":null,\"f32\":1.0,\"nf\":null}\n",
    );
    assert_ne!(st_bad, 200, "HTTP JSONEachRow null into non-Nullable Float64 must fail: {body_bad}");
    srv.stop();
    let db = open_db(dir.path());

    assert_eq!(
        db.query("SELECT count() FROM f_strict").unwrap().rows,
        vec![vec![JsonValue::Int(0)]],
        "rejected NULL inserts must not store any row"
    );

    // Non-finite literals into non-Nullable Float64 / Float32 MUST succeed and store exact floats.
    db.query(
        "INSERT INTO f_strict VALUES \
            (10, inf, inf, NULL), \
            (11, -inf, -inf, inf), \
            (12, nan, nan, -inf), \
            (13, -nan, -nan, nan)",
    )
    .expect("non-finite literals into non-Nullable Float64/Float32 must succeed");

    // UPDATE setting non-Nullable Float64 to NULL MUST fail closed.
    assert!(
        db.query("UPDATE f_strict SET f64 = NULL WHERE id = 10").is_err(),
        "UPDATE non-Nullable Float64 to NULL must fail"
    );

    let rows = db
        .query("SELECT id, f64, f32, nf, isInfinite(f64), isNaN(f64) FROM f_strict ORDER BY id")
        .unwrap()
        .rows;
    assert_eq!(rows.len(), 4);

    assert_eq!(as_f64_strict(&rows[0][1], "id=10 f64").to_bits(), f64::INFINITY.to_bits());
    assert_eq!(as_f64_strict(&rows[0][2], "id=10 f32").to_bits(), f64::INFINITY.to_bits());
    assert_eq!(rows[0][3], JsonValue::Null);
    assert_eq!(rows[0][4], JsonValue::Bool(true));
    assert_eq!(rows[0][5], JsonValue::Bool(false));

    assert_eq!(as_f64_strict(&rows[1][1], "id=11 f64").to_bits(), f64::NEG_INFINITY.to_bits());
    assert_eq!(as_f64_strict(&rows[1][2], "id=11 f32").to_bits(), f64::NEG_INFINITY.to_bits());
    assert_eq!(as_f64_strict(&rows[1][3], "id=11 nf").to_bits(), f64::INFINITY.to_bits());
    assert_eq!(rows[1][4], JsonValue::Bool(true));
    assert_eq!(rows[1][5], JsonValue::Bool(false));

    assert!(as_f64_strict(&rows[2][1], "id=12 f64").is_nan());
    assert!(as_f64_strict(&rows[2][2], "id=12 f32").is_nan());
    assert_eq!(as_f64_strict(&rows[2][3], "id=12 nf").to_bits(), f64::NEG_INFINITY.to_bits());
    assert_eq!(rows[2][4], JsonValue::Bool(false));
    assert_eq!(rows[2][5], JsonValue::Bool(true));

    let neg_nan = as_f64_strict(&rows[3][1], "id=13 f64");
    assert!(neg_nan.is_nan() && neg_nan.is_sign_negative());
    assert!(as_f64_strict(&rows[3][2], "id=13 f32").is_nan());
    assert!(as_f64_strict(&rows[3][3], "id=13 nf").is_nan());
    assert_eq!(rows[3][4], JsonValue::Bool(false));
    assert_eq!(rows[3][5], JsonValue::Bool(true));
}

#[test]
fn custom_table_scalar_array_map_non_finite_survives_all_lifecycle_phases() {
    let dir = TempDirGuard::new("ct_lifecycle");
    let crash_dir = TempDirGuard::new("ct_crash_replay");

    let nan_payload_pos = f64::from_bits(0x7ff8_0000_0000_1234);
    let nan_payload_neg = f64::from_bits(0xfff8_0000_0000_5678);

    let verify_rows = |db: &TrajectDb, expected_count: usize, phase: &str| {
        let res = db
            .query(
                "SELECT id, f, arr, mp, isNaN(f), isInfinite(f) \
                 FROM metrics_nf ORDER BY id",
            )
            .unwrap_or_else(|e| panic!("{phase}: query failed: {e}"));
        assert_eq!(res.rows.len(), expected_count, "{phase}: row count mismatch");

        // Row 1: SQL literals (+inf, array, map)
        assert_eq!(
            as_f64_strict(&res.rows[0][1], &format!("{phase} r1.f")).to_bits(),
            f64::INFINITY.to_bits()
        );
        assert_eq!(res.rows[0][4], JsonValue::Bool(false), "{phase} r1 isNaN");
        assert_eq!(res.rows[0][5], JsonValue::Bool(true), "{phase} r1 isInfinite");
        let a1 = res.rows[0][2].as_array().unwrap_or_else(|| panic!("{phase} r1.arr not array"));
        assert_eq!(as_f64_strict(&a1[0], "a1[0]").to_bits(), f64::INFINITY.to_bits());
        assert_eq!(as_f64_strict(&a1[1], "a1[1]").to_bits(), f64::NEG_INFINITY.to_bits());
        assert!(as_f64_strict(&a1[2], "a1[2]").is_nan());
        let m1 = res.rows[0][3].as_object().unwrap_or_else(|| panic!("{phase} r1.mp not object"));
        assert_eq!(as_f64_strict(&m1["pos"], "m1.pos").to_bits(), f64::INFINITY.to_bits());
        assert_eq!(as_f64_strict(&m1["neg"], "m1.neg").to_bits(), f64::NEG_INFINITY.to_bits());
        assert!(as_f64_strict(&m1["nan"], "m1.nan").is_nan());

        // Row 2: Custom positive NaN payload bit-exact across scalar, Array, Map
        assert_eq!(
            as_f64_strict(&res.rows[1][1], &format!("{phase} r2.f")).to_bits(),
            nan_payload_pos.to_bits(),
            "{phase}: r2 scalar NaN payload must be bit-exact"
        );
        assert_eq!(res.rows[1][4], JsonValue::Bool(true), "{phase} r2 isNaN");
        assert_eq!(res.rows[1][5], JsonValue::Bool(false), "{phase} r2 isInfinite");
        let a2 = res.rows[1][2].as_array().unwrap();
        assert_eq!(
            as_f64_strict(&a2[0], &format!("{phase} a2[0]")).to_bits(),
            nan_payload_pos.to_bits(),
            "{phase}: r2 Array NaN payload must be bit-exact"
        );
        assert_eq!(
            as_f64_strict(&a2[1], &format!("{phase} a2[1]")).to_bits(),
            nan_payload_neg.to_bits(),
            "{phase}: r2 Array -NaN payload must be bit-exact"
        );
        let m2 = res.rows[1][3].as_object().unwrap();
        assert_eq!(
            as_f64_strict(&m2["p"], &format!("{phase} m2.p")).to_bits(),
            nan_payload_pos.to_bits(),
            "{phase}: r2 Map NaN payload must be bit-exact"
        );
        assert_eq!(
            as_f64_strict(&m2["n"], &format!("{phase} m2.n")).to_bits(),
            nan_payload_neg.to_bits(),
            "{phase}: r2 Map -NaN payload must be bit-exact"
        );

        // Row 3: -inf + -0.0
        assert_eq!(
            as_f64_strict(&res.rows[2][1], &format!("{phase} r3.f")).to_bits(),
            f64::NEG_INFINITY.to_bits()
        );
        assert_eq!(res.rows[2][4], JsonValue::Bool(false), "{phase} r3 isNaN");
        assert_eq!(res.rows[2][5], JsonValue::Bool(true), "{phase} r3 isInfinite");
        let a3 = res.rows[2][2].as_array().unwrap();
        assert_eq!(as_f64_strict(&a3[0], "a3[0]").to_bits(), (-0.0f64).to_bits());
        assert_eq!(as_f64_strict(&a3[1], "a3[1]").to_bits(), 42.5f64.to_bits());

        if expected_count >= 4 {
            assert_eq!(
                as_f64_strict(&res.rows[3][1], &format!("{phase} r4.f")).to_bits(),
                nan_payload_neg.to_bits(),
                "{phase}: r4 scalar -NaN payload must survive OPTIMIZE"
            );
            let a4 = res.rows[3][2].as_array().unwrap();
            assert_eq!(as_f64_strict(&a4[0], "a4[0]").to_bits(), f64::NEG_INFINITY.to_bits());
            assert_eq!(as_f64_strict(&a4[1], "a4[1]").to_bits(), nan_payload_neg.to_bits());
            let m4 = res.rows[3][3].as_object().unwrap();
            assert_eq!(as_f64_strict(&m4["k"], "m4.k").to_bits(), nan_payload_neg.to_bits());
        }
    };

    // Phase 1 (Live) + Phase 2 (Kill -9 / crash WAL replay without flush or Drop)
    {
        let db = open_db(dir.path());
        db.query(
            "CREATE TABLE metrics_nf (\
                id Int64, \
                f Float64, \
                arr Array(Float64), \
                mp Map(String, Float64)\
             ) ENGINE = MergeTree ORDER BY id",
        )
        .unwrap();

        db.query(
            "INSERT INTO metrics_nf VALUES \
                (1, inf, [inf, -inf, nan], map('pos', inf, 'neg', -inf, 'nan', nan))",
        )
        .unwrap();

        let mut row2: CustomRow = BTreeMap::new();
        row2.insert("id".into(), JsonValue::Int(2));
        row2.insert("f".into(), JsonValue::Float(nan_payload_pos));
        row2.insert(
            "arr".into(),
            JsonValue::Array(vec![
                JsonValue::Float(nan_payload_pos),
                JsonValue::Float(nan_payload_neg),
            ]),
        );
        let mut m2 = BTreeMap::new();
        m2.insert("p".into(), JsonValue::Float(nan_payload_pos));
        m2.insert("n".into(), JsonValue::Float(nan_payload_neg));
        row2.insert("mp".into(), JsonValue::Object(m2));

        let mut row3: CustomRow = BTreeMap::new();
        row3.insert("id".into(), JsonValue::Int(3));
        row3.insert("f".into(), JsonValue::Float(f64::NEG_INFINITY));
        row3.insert(
            "arr".into(),
            JsonValue::Array(vec![JsonValue::Float(-0.0), JsonValue::Float(42.5)]),
        );
        let mut m3 = BTreeMap::new();
        m3.insert("z".into(), JsonValue::Float(-0.0));
        row3.insert("mp".into(), JsonValue::Object(m3));

        db.custom_tables()
            .insert_rows("metrics_nf", vec![row2, row3])
            .unwrap();

        verify_rows(&db, 3, "live");

        // Crash snapshot BEFORE flush and BEFORE drop -> pure WAL replay!
        copy_crash_snapshot(dir.path(), crash_dir.path());
        {
            let crashed_db = open_db(crash_dir.path());
            verify_rows(&crashed_db, 3, "crash_wal_replay");
        }

        // Phase 3: FLUSH to `.ctseg`
        db.custom_tables().flush_table("metrics_nf").unwrap();
        verify_rows(&db, 3, "after_flush");
    }

    // Phase 4: Graceful restart after FLUSH
    {
        let db = open_db(dir.path());
        verify_rows(&db, 3, "after_graceful_restart");

        // Phase 5: Insert second segment, FLUSH, then OPTIMIZE TABLE ... FINAL
        let mut row4: CustomRow = BTreeMap::new();
        row4.insert("id".into(), JsonValue::Int(4));
        row4.insert("f".into(), JsonValue::Float(nan_payload_neg));
        row4.insert(
            "arr".into(),
            JsonValue::Array(vec![
                JsonValue::Float(f64::NEG_INFINITY),
                JsonValue::Float(nan_payload_neg),
            ]),
        );
        let mut m4 = BTreeMap::new();
        m4.insert("k".into(), JsonValue::Float(nan_payload_neg));
        row4.insert("mp".into(), JsonValue::Object(m4));
        db.custom_tables()
            .insert_rows("metrics_nf", vec![row4])
            .unwrap();
        db.custom_tables().flush_table("metrics_nf").unwrap();

        db.query("OPTIMIZE TABLE metrics_nf FINAL").unwrap();
        verify_rows(&db, 4, "after_optimize");
    }

    // Final restart after OPTIMIZE
    {
        let db = open_db(dir.path());
        verify_rows(&db, 4, "after_optimize_restart");
    }
}

#[test]
fn otlp_attributes_non_finite_survives_all_lifecycle_phases() {
    let dir = TempDirGuard::new("otlp_lifecycle");
    let crash_dir = TempDirGuard::new("otlp_crash_replay");

    let tid1 = TraceId::new_random();
    let sid1 = SpanId::new_random();
    let sid2 = SpanId::new_random();
    let sid3 = SpanId::new_random();
    let tid1_hex = tid1.to_hex();

    let nan_payload_a = f64::from_bits(0x7ff8_0000_0000_cafe);
    let nan_payload_b = f64::from_bits(0xfff8_0000_0000_beef);
    let nan_payload_mixed = f64::from_bits(0x7ff8_0000_0000_4242);

    let build_span = |tid: TraceId, sid: SpanId, name: &str, start_ns: u64, kvs: &[Vec<u8>]| {
        let mut sp = ProtoWriter::new();
        sp.write_bytes(1, &tid.0);
        sp.write_bytes(2, &sid.0);
        sp.write_string(5, name);
        sp.write_fixed64(7, start_ns);
        sp.write_fixed64(8, start_ns + 1_000_000);
        for kv in kvs {
            sp.write_message(9, kv);
        }
        sp.buf
    };

    let verify_otlp = |db: &TrajectDb, expect_third: bool, phase: &str| {
        // 1. Hydrated span attributes bit-exact check
        let spans = db
            .get_trace_spans_hydrated_by_str(&tid1_hex)
            .unwrap_or_else(|e| panic!("{phase}: get_trace_spans failed: {e}"));
        let s1 = spans
            .iter()
            .find(|s| s.name == "span_nf_1")
            .unwrap_or_else(|| panic!("{phase}: missing span_nf_1"));
        assert_eq!(
            as_f64_strict(&s1.attributes["pos_inf"], &format!("{phase} s1.pos_inf")).to_bits(),
            f64::INFINITY.to_bits()
        );
        assert_eq!(
            as_f64_strict(&s1.attributes["neg_inf"], &format!("{phase} s1.neg_inf")).to_bits(),
            f64::NEG_INFINITY.to_bits()
        );
        assert_eq!(
            as_f64_strict(&s1.attributes["nan_a"], &format!("{phase} s1.nan_a")).to_bits(),
            nan_payload_a.to_bits()
        );
        assert_eq!(
            as_f64_strict(&s1.attributes["nan_b"], &format!("{phase} s1.nan_b")).to_bits(),
            nan_payload_b.to_bits()
        );
        assert_eq!(
            as_f64_strict(&s1.attributes["mixed_k"], &format!("{phase} s1.mixed_k")).to_bits(),
            nan_payload_mixed.to_bits()
        );
        let arr = s1.attributes["arr_f"]
            .as_array()
            .unwrap_or_else(|| panic!("{phase}: s1.arr_f not array"));
        assert_eq!(as_f64_strict(&arr[0], "arr_f[0]").to_bits(), f64::INFINITY.to_bits());
        assert_eq!(as_f64_strict(&arr[1], "arr_f[1]").to_bits(), f64::NEG_INFINITY.to_bits());
        assert_eq!(as_f64_strict(&arr[2], "arr_f[2]").to_bits(), nan_payload_a.to_bits());
        assert_eq!(
            as_f64_strict(
                s1.attributes["nested"].get("val").unwrap(),
                &format!("{phase} s1.nested.val")
            )
            .to_bits(),
            nan_payload_b.to_bits()
        );

        // 2. SQL attribute extraction & predicates (`isNaN` / `isInfinite`)
        let sql_res = db
            .query(
                "SELECT \
                    attributes->'pos_inf', attributes->'neg_inf', \
                    attributes->'nan_a', attributes->'mixed_k', \
                    attributes->'arr_f', \
                    isInfinite(attributes->'pos_inf'), \
                    isInfinite(attributes->'neg_inf'), \
                    isNaN(attributes->'nan_a') \
                 FROM spans WHERE name = 'span_nf_1'",
            )
            .unwrap_or_else(|e| panic!("{phase}: sql query failed: {e}"));
        assert_eq!(sql_res.rows.len(), 1, "{phase}: expected 1 row for span_nf_1");
        let row = &sql_res.rows[0];
        assert_eq!(as_f64_strict(&row[0], &format!("{phase} sql pos_inf")).to_bits(), f64::INFINITY.to_bits());
        assert_eq!(as_f64_strict(&row[1], &format!("{phase} sql neg_inf")).to_bits(), f64::NEG_INFINITY.to_bits());
        assert_eq!(as_f64_strict(&row[2], &format!("{phase} sql nan_a")).to_bits(), nan_payload_a.to_bits());
        assert_eq!(as_f64_strict(&row[3], &format!("{phase} sql mixed_k")).to_bits(), nan_payload_mixed.to_bits());
        let sql_arr = row[4]
            .as_array()
            .unwrap_or_else(|| panic!("{phase}: sql arr_f not array, got {:?}", row[4]));
        assert_eq!(as_f64_strict(&sql_arr[0], "sql arr[0]").to_bits(), f64::INFINITY.to_bits());
        assert_eq!(as_f64_strict(&sql_arr[1], "sql arr[1]").to_bits(), f64::NEG_INFINITY.to_bits());
        assert_eq!(as_f64_strict(&sql_arr[2], "sql arr[2]").to_bits(), nan_payload_a.to_bits());
        assert_eq!(row[5], JsonValue::Bool(true), "{phase} sql isInfinite(pos_inf)");
        assert_eq!(row[6], JsonValue::Bool(true), "{phase} sql isInfinite(neg_inf)");
        assert_eq!(row[7], JsonValue::Bool(true), "{phase} sql isNaN(nan_a)");

        // 3. OTLP JSON ingested span
        let j_res = db
            .query(
                "SELECT attributes->'j_inf', attributes->'j_ninf', attributes->'j_nan', \
                        isInfinite(attributes->'j_inf'), isNaN(attributes->'j_nan') \
                 FROM spans WHERE name = 'span_nf_json'",
            )
            .unwrap();
        assert_eq!(j_res.rows.len(), 1, "{phase}: missing span_nf_json");
        assert_eq!(as_f64_strict(&j_res.rows[0][0], "j_inf").to_bits(), f64::INFINITY.to_bits());
        assert_eq!(as_f64_strict(&j_res.rows[0][1], "j_ninf").to_bits(), f64::NEG_INFINITY.to_bits());
        assert!(as_f64_strict(&j_res.rows[0][2], "j_nan").is_nan());
        assert_eq!(j_res.rows[0][3], JsonValue::Bool(true));
        assert_eq!(j_res.rows[0][4], JsonValue::Bool(true));

        if expect_third {
            let s3 = spans
                .iter()
                .find(|s| s.name == "span_nf_3")
                .unwrap_or_else(|| panic!("{phase}: missing span_nf_3"));
            assert_eq!(
                as_f64_strict(&s3.attributes["nan_b"], &format!("{phase} s3.nan_b")).to_bits(),
                nan_payload_b.to_bits()
            );
        }
    };

    // Phase 1 (Live) + Phase 2 (Kill -9 crash WAL replay) + Phase 3 (FLUSH)
    {
        let db = open_db(dir.path());
        let sp1 = build_span(
            tid1,
            sid1,
            "span_nf_1",
            1_760_000_000_000_000_000,
            &[
                kv_double("pos_inf", f64::INFINITY),
                kv_double("neg_inf", f64::NEG_INFINITY),
                kv_double("nan_a", nan_payload_a),
                kv_double("nan_b", nan_payload_b),
                kv_double("mixed_k", nan_payload_mixed),
                kv_double_array("arr_f", &[f64::INFINITY, f64::NEG_INFINITY, nan_payload_a]),
                kv_nested_double("nested", "val", nan_payload_b),
            ],
        );
        // Second span gives `mixed_k` a String value so `mixed_k` lands in ShreddedAttrBlock's tail.
        let sp2 = build_span(
            tid1,
            sid2,
            "span_nf_2",
            1_760_000_000_002_000_000,
            &[kv_string("mixed_k", "string_sibling")],
        );
        let pb = wrap_otlp_spans(&[sp1, sp2]);
        assert_eq!(db.ingest_otlp_protobuf(&pb).unwrap(), 2);

        // Also ingest OTLP JSON with Proto3 string-encoded non-finite doubles.
        let json_sid = SpanId::new_random().to_hex();
        let otlp_json = format!(
            r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{
                "traceId":"{tid1_hex}","spanId":"{json_sid}","name":"span_nf_json",
                "startTimeUnixNano":"1760000000003000000","endTimeUnixNano":"1760000000004000000",
                "attributes":[
                    {{"key":"j_inf","value":{{"doubleValue":"Infinity"}}}},
                    {{"key":"j_ninf","value":{{"doubleValue":"-Infinity"}}}},
                    {{"key":"j_nan","value":{{"doubleValue":"NaN"}}}}
                ]
            }}]}}]}}]}}"#
        );
        assert_eq!(db.ingest_otlp_json(&otlp_json).unwrap(), 1);

        verify_otlp(&db, false, "live");

        // Crash snapshot BEFORE flush and BEFORE drop -> pure WAL replay!
        copy_crash_snapshot(dir.path(), crash_dir.path());
        {
            let crashed_db = open_db(crash_dir.path());
            verify_otlp(&crashed_db, false, "crash_wal_replay");
        }

        // Phase 3: FLUSH to `.tseg`
        db.flush().unwrap();
        verify_otlp(&db, false, "after_flush");
    }

    // Phase 4: Graceful restart after FLUSH
    {
        let db = open_db(dir.path());
        verify_otlp(&db, false, "after_graceful_restart");

        // Phase 5: Second segment + FLUSH + OPTIMIZE (compaction merge of `.tseg` segments)
        let sp3 = build_span(
            tid1,
            sid3,
            "span_nf_3",
            1_760_000_000_010_000_000,
            &[
                kv_double("pos_inf", f64::INFINITY),
                kv_double("nan_b", nan_payload_b),
            ],
        );
        assert_eq!(db.ingest_otlp_protobuf(&wrap_otlp_spans(&[sp3])).unwrap(), 1);
        db.flush().unwrap();

        db.compact().unwrap();
        verify_otlp(&db, true, "after_optimize");
    }

    // Final restart after OPTIMIZE
    {
        let db = open_db(dir.path());
        verify_otlp(&db, true, "after_optimize_restart");
    }
}
