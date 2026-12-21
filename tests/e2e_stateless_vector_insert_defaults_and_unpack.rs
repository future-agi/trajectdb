//! Regression tests covering:
//! 1. Stateless S3 `POST /api/v1/vectors/search` (sync & async, buffered before flush,
//!    after `FLUSH`, after writer restart, tenant/RLS filtering, SQL `COSINE_DISTANCE` parity,
//!    and `require_index: "ivf"` returning 503 when IVF is detached).
//! 2. Omitted non-`Nullable` custom-table columns on `INSERT` (SQL `VALUES`, HTTP `JSONEachRow`
//!    both fast columnar & general paths, HTTP `FORMAT Native`) receiving ClickHouse type defaults
//!    instead of `NULL`, preserving `Nullable(T)` and explicit `DEFAULT`, preserving `DESCRIBE`
//!    and Native wire metadata before/after `FLUSH` + restart, and preserving `pg-mirror` explicit
//!    `NULL` DELETE tombstones.
//! 3. `trajectdb unpack` / `unpack_tdb_to_dir` refusing live locked data directories, stopped
//!    non-empty directories, and non-directory files without modifying a byte while still
//!    unpacking cleanly into new or empty directories.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::JsonValue;
use trajectdb::server::clickhouse_tcp::{
    decode_http_native_blocks, encode_http_native_block, write_ch_string,
};
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::storage::stateless_ingest::{StatelessDurability, StatelessS3Config};
use trajectdb::{
    DbConfig, RlsPolicy, Span, SpanId, SpanKind, SpanStatus, TraceId, TrajectDb, pack_dir_to_tdb,
    unpack_tdb_to_dir,
};

type TestResult<T> = std::result::Result<T, Box<dyn std::error::Error>>;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "tdb_r5_storage_{label}_{}_{}_{nanos}",
            std::process::id(),
            SpanId::new_random().to_hex(),
        ));
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn http_call(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> TestResult<(u16, Vec<u8>)> {
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;

    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("malformed HTTP response: missing header terminator")?;
    let header_text = String::from_utf8_lossy(&raw[..header_end]);
    let status: u16 = header_text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let resp_body = raw[header_end + 4..].to_vec();
    Ok((status, resp_body))
}

fn make_embedded_span(
    name: &str,
    tenant: &str,
    embedding: Option<Vec<f32>>,
    start_ns: u64,
    version: Option<i64>,
    is_deleted: Option<i64>,
) -> Span {
    let mut attributes = BTreeMap::new();
    attributes.insert("project_id".into(), JsonValue::String(tenant.to_string()));
    if let Some(v) = version {
        attributes.insert("_version".into(), JsonValue::Int(v));
    }
    if let Some(d) = is_deleted {
        attributes.insert("is_deleted".into(), JsonValue::Int(d));
    }
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: name.to_string(),
        kind: SpanKind::Llm,
        start_ns,
        end_ns: start_ns + 1_000,
        status: SpanStatus::Ok,
        embedding,
        attributes,
        ..Default::default()
    }
}

fn open_stateless(
    store: &Arc<dyn ObjectStore>,
    prefix: &str,
    dir: &Path,
    durability: StatelessDurability,
) -> TestResult<TrajectDb> {
    let mut cfg = StatelessS3Config::new(prefix, dir)
        .with_durability(durability)
        .with_manifest_poll_ttl_ms(0);
    if durability == StatelessDurability::Async {
        cfg.flush_interval_ms = 60_000;
    }
    Ok(TrajectDb::open_stateless_s3(Arc::clone(store), cfg, None)?)
}

fn ch_wire_name_type_pair(name: &str, ty: &str) -> Vec<u8> {
    let mut out = Vec::new();
    write_ch_string(&mut out, name).expect("encode column name");
    write_ch_string(&mut out, ty).expect("encode column type");
    out
}

fn collect_tree_snapshot(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        let Ok(entries) = fs::read_dir(cur) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let rel = path.strip_prefix(base).unwrap_or(&path).to_path_buf();
            if rel.file_name().and_then(|s| s.to_str()) == Some(".trajectdb.lock") {
                continue;
            }
            if let Ok(meta) = fs::symlink_metadata(&path) {
                if meta.is_dir() {
                    walk(base, &path, out);
                } else if meta.is_file()
                    && let Ok(bytes) = fs::read(&path)
                {
                    out.insert(rel, bytes);
                }
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

#[test]
fn stateless_s3_vector_search_sync_flush_restart_and_rls() -> TestResult<()> {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let prefix = "vec-sync-repro";
    let dir1 = TempDir::new("vec_sync_1");

    let target_a = make_embedded_span(
        "target_a",
        "tenant_a",
        Some(vec![1.0, 0.0, 0.0, 0.0]),
        1_745_000_000_000_000_000,
        None,
        None,
    );
    let near_a = make_embedded_span(
        "near_a",
        "tenant_a",
        Some(vec![0.6, 0.8, 0.0, 0.0]),
        1_745_000_000_001_000_000,
        None,
        None,
    );
    let target_b = make_embedded_span(
        "target_b",
        "tenant_b",
        Some(vec![1.0, 0.0, 0.0, 0.0]),
        1_745_000_000_002_000_000,
        None,
        None,
    );
    let no_emb = make_embedded_span(
        "no_emb",
        "tenant_a",
        None,
        1_745_000_000_003_000_000,
        None,
        None,
    );
    let deleted_a = make_embedded_span(
        "deleted_a",
        "tenant_a",
        Some(vec![1.0, 0.0, 0.0, 0.0]),
        1_745_000_000_004_000_000,
        Some(1),
        Some(1),
    );
    let target_a_id = target_a.span_id.to_hex();
    let near_a_id = near_a.span_id.to_hex();
    let target_b_id = target_b.span_id.to_hex();
    let deleted_a_id = deleted_a.span_id.to_hex();

    {
        let db = open_stateless(&store, prefix, dir1.path(), StatelessDurability::Sync)?;
        db.ingest_spans(vec![target_a, near_a, target_b, no_emb, deleted_a])?;

        // SQL COSINE_DISTANCE control matches the exact vector.
        let sql_res = db.query(
            "SELECT span_id, COSINE_DISTANCE(embedding, [1.0, 0.0, 0.0, 0.0]) AS dist \
             FROM spans WHERE name = 'target_a'",
        )?;
        assert_eq!(sql_res.rows.len(), 1);
        let sql_dist = sql_res.rows[0][1].as_f64().unwrap();
        assert!(sql_dist.abs() < 1e-6, "SQL distance expected 0.0, got {sql_dist}");

        let srv = trajectdb::server::http::spawn_server(db.clone(), "127.0.0.1:0", 2)?;

        let check_search = |addr: &str, label: &str| -> TestResult<()> {
            // Without an attached IVF index, stateless S3 refuses the REST vector search with 503
            // instead of returning a silent 200 empty list or running an unbounded full-store S3 scan.
            let (st, raw) = http_call(
                addr,
                "POST",
                "/api/v1/vectors/search",
                &[],
                br#"{"vector":[1.0,0.0,0.0,0.0],"k":10}"#,
            )?;
            let text = String::from_utf8_lossy(&raw);
            assert_eq!(st, 503, "{label}: expected 503 when no IVF index is attached, got {text}");
            assert!(
                text.contains("vector index unavailable"),
                "{label}: expected vector index unavailable message, got {text}"
            );

            // Tenant-filtered search also fails closed with 503 (never 200 empty).
            let (st_t, raw_t) = http_call(
                addr,
                "POST",
                "/api/v1/vectors/search",
                &[],
                br#"{"vector":[1.0,0.0,0.0,0.0],"k":5,"tenant_id":"tenant_a"}"#,
            )?;
            let text_t = String::from_utf8_lossy(&raw_t);
            assert_eq!(st_t, 503, "{label} tenant_a: {text_t}");
            assert!(text_t.contains("vector index unavailable"), "{label} tenant_a: {text_t}");

            // require_index: "ivf" must also return 503 when no IVF index is attached.
            let (st_req, raw_req) = http_call(
                addr,
                "POST",
                "/api/v1/vectors/search",
                &[],
                br#"{"vector":[1.0,0.0,0.0,0.0],"k":5,"require_index":"ivf"}"#,
            )?;
            assert_eq!(
                st_req,
                503,
                "{label} require_index=ivf must return 503: {}",
                String::from_utf8_lossy(&raw_req)
            );
            Ok(())
        };

        check_search(&srv.addr, "sync-before-flush")?;
        db.query("FLUSH")?;
        check_search(&srv.addr, "sync-after-flush")?;

        // RBAC + RLS tenant isolation check on stateless vector search still enforces 403 before 503.
        let (st_su, _) = http_call(
            &srv.addr,
            "POST",
            "/api/v1/query",
            &[],
            br#"{"query":"CREATE ROLE ops SUPERUSER API_KEY 'adm-key'"}"#,
        )?;
        assert_eq!(st_su, 200);
        let adm = [("X-API-Key", "adm-key")];
        let (st_r, _) = http_call(
            &srv.addr,
            "POST",
            "/api/v1/query",
            &adm,
            br#"{"query":"CREATE ROLE reader_a API_KEY 'reader-a-key'"}"#,
        )?;
        assert_eq!(st_r, 200);
        let (st_g, _) = http_call(
            &srv.addr,
            "POST",
            "/api/v1/query",
            &adm,
            br#"{"query":"GRANT SELECT ON spans TO reader_a"}"#,
        )?;
        assert_eq!(st_g, 200);
        db.create_policy(RlsPolicy {
            policy_name: "p_tenant_a".into(),
            table_name: "spans".into(),
            role_name: "reader_a".into(),
            filter_column: "project_id".into(),
            filter_value: "tenant_a".into(),
            created_ns: 0,
        })?;
        let reader_hdr = [("X-API-Key", "reader-a-key")];
        let (st_ok, raw_ok) = http_call(
            &srv.addr,
            "POST",
            "/api/v1/vectors/search",
            &reader_hdr,
            br#"{"vector":[1.0,0.0,0.0,0.0],"k":5}"#,
        )?;
        let text_ok = String::from_utf8_lossy(&raw_ok);
        assert_eq!(st_ok, 503, "RLS reader_a search without index: {text_ok}");
        assert!(text_ok.contains("vector index unavailable"), "{text_ok}");
        let (st_deny, _) = http_call(
            &srv.addr,
            "POST",
            "/api/v1/vectors/search",
            &reader_hdr,
            br#"{"vector":[1.0,0.0,0.0,0.0],"k":5,"tenant_id":"tenant_b"}"#,
        )?;
        assert_eq!(st_deny, 403, "RLS reader_a must be denied tenant_b");
        db.query("FLUSH")?;
        drop(srv);
    }

    // Writer restart on a brand-new scratch directory against the same object store.
    let dir2 = TempDir::new("vec_sync_2");
    let db2 = open_stateless(&store, prefix, dir2.path(), StatelessDurability::Sync)?;
    let srv2 = trajectdb::server::http::spawn_server(db2.clone(), "127.0.0.1:0", 2)?;
    let adm = [("X-API-Key", "adm-key")];
    let (st_post, raw_post) = http_call(
        &srv2.addr,
        "POST",
        "/api/v1/vectors/search",
        &adm,
        br#"{"vector":[1.0,0.0,0.0,0.0],"k":5,"tenant_id":"tenant_a"}"#,
    )?;
    let text_post = String::from_utf8_lossy(&raw_post);
    assert_eq!(st_post, 503, "after restart without index: {text_post}");
    assert!(text_post.contains("vector index unavailable"), "{text_post}");
    drop(srv2);
    let _ = (target_a_id, near_a_id, target_b_id, deleted_a_id);
    Ok(())
}

#[test]
fn stateless_s3_vector_search_async_buffered_before_and_after_flush() -> TestResult<()> {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let prefix = "vec-async-repro";
    let dir1 = TempDir::new("vec_async_1");

    let live_sp = make_embedded_span(
        "async_live",
        "tenant_a",
        Some(vec![0.0, 1.0, 0.0, 0.0]),
        1_745_100_000_000_000_000,
        Some(1),
        Some(0),
    );
    let victim_sp = make_embedded_span(
        "async_victim",
        "tenant_a",
        Some(vec![0.0, 1.0, 0.0, 0.0]),
        1_745_100_000_001_000_000,
        Some(1),
        Some(0),
    );
    let live_id = live_sp.span_id.to_hex();
    let victim_tid = victim_sp.trace_id;
    let victim_sid = victim_sp.span_id;
    let victim_id = victim_sid.to_hex();

    {
        let db = open_stateless(&store, prefix, dir1.path(), StatelessDurability::Async)?;
        db.ingest_spans(vec![live_sp, victim_sp])?;
        let srv = trajectdb::server::http::spawn_server(db.clone(), "127.0.0.1:0", 2)?;

        // Before FLUSH: without an attached IVF index, stateless search fails closed with 503.
        let (st1, raw1) = http_call(
            &srv.addr,
            "POST",
            "/api/v1/vectors/search",
            &[],
            br#"{"vector":[0.0,1.0,0.0,0.0],"k":5,"tenant_id":"tenant_a"}"#,
        )?;
        let text1 = String::from_utf8_lossy(&raw1);
        assert_eq!(st1, 503, "async before flush: {text1}");
        assert!(text1.contains("vector index unavailable"), "{text1}");

        // Ingest a higher-version tombstone and flush to S3; endpoint still returns 503 cleanly.
        let mut tomb = make_embedded_span(
            "async_victim",
            "tenant_a",
            Some(vec![0.0, 1.0, 0.0, 0.0]),
            1_745_100_000_002_000_000,
            Some(2),
            Some(1),
        );
        tomb.trace_id = victim_tid;
        tomb.span_id = victim_sid;
        db.ingest_spans(vec![tomb])?;
        db.query("FLUSH")?;
        let (st3, raw3) = http_call(
            &srv.addr,
            "POST",
            "/api/v1/vectors/search",
            &[],
            br#"{"vector":[0.0,1.0,0.0,0.0],"k":5,"tenant_id":"tenant_a"}"#,
        )?;
        let text3 = String::from_utf8_lossy(&raw3);
        assert_eq!(st3, 503, "async after flush: {text3}");
        assert!(text3.contains("vector index unavailable"), "{text3}");
        drop(srv);
    }

    // Writer restart on fresh scratch dir also returns 503 without an attached index, while SQL works.
    let dir2 = TempDir::new("vec_async_2");
    let db2 = open_stateless(&store, prefix, dir2.path(), StatelessDurability::Async)?;
    let sql_res = db2.query(
        "SELECT span_id, COSINE_DISTANCE(embedding, [0.0, 1.0, 0.0, 0.0]) AS dist \
         FROM spans WHERE name = 'async_live'",
    )?;
    assert_eq!(sql_res.rows.len(), 1);
    assert_eq!(sql_res.rows[0][0].as_str(), Some(live_id.as_str()));
    assert!(sql_res.rows[0][1].as_f64().unwrap().abs() < 1e-6);
    let srv2 = trajectdb::server::http::spawn_server(db2.clone(), "127.0.0.1:0", 2)?;
    let (st4, raw4) = http_call(
        &srv2.addr,
        "POST",
        "/api/v1/vectors/search",
        &[],
        br#"{"vector":[0.0,1.0,0.0,0.0],"k":5,"tenant_id":"tenant_a"}"#,
    )?;
    let text4 = String::from_utf8_lossy(&raw4);
    assert_eq!(st4, 503, "async after restart: {text4}");
    assert!(text4.contains("vector index unavailable"), "{text4}");
    let _ = victim_id;
    drop(srv2);
    Ok(())
}

#[test]
fn custom_table_omitted_non_nullable_defaults_sql_http_native_and_restart() -> TestResult<()> {
    let dir = TempDir::new("omitted_defaults");

    let verify_state = |db: &TrajectDb, addr: &str, phase: &str| -> TestResult<()> {
        // 1. Rich table `t_defaults` (SQL VALUES, HTTP JSONEachRow, HTTP FORMAT Native)
        let rows = db.query(
            "SELECT id, s, n, u, f, b, ts, d, arr, mp, opt, def_s, def_n \
             FROM t_defaults ORDER BY id ASC",
        )?;
        assert_eq!(rows.rows.len(), 4, "{phase}: expected 4 rows");
        for &row_idx in &[0usize, 2, 3] {
            let r = &rows.rows[row_idx];
            assert_eq!(r[1], JsonValue::String(String::new()), "{phase} row {row_idx} s");
            assert_eq!(r[2], JsonValue::Int(0), "{phase} row {row_idx} n");
            assert_eq!(r[3], JsonValue::Int(0), "{phase} row {row_idx} u");
            assert_eq!(r[4], JsonValue::Float(0.0), "{phase} row {row_idx} f");
            assert_eq!(r[5], JsonValue::Bool(false), "{phase} row {row_idx} b");
            assert_eq!(
                r[6],
                JsonValue::String("1970-01-01 00:00:00.000".into()),
                "{phase} row {row_idx} ts"
            );
            assert_eq!(r[7], JsonValue::String("1970-01-01".into()), "{phase} row {row_idx} d");
            assert_eq!(r[8], JsonValue::Array(Vec::new()), "{phase} row {row_idx} arr");
            assert_eq!(r[9], JsonValue::Object(BTreeMap::new()), "{phase} row {row_idx} mp");
            assert_eq!(r[10], JsonValue::Null, "{phase} row {row_idx} Nullable opt");
            assert_eq!(r[11], JsonValue::String("custom".into()), "{phase} row {row_idx} def_s");
            assert_eq!(r[12], JsonValue::Int(42), "{phase} row {row_idx} def_n");
        }

        // Aggregates match ClickHouse non-Nullable zero-default semantics:
        // rows have n = [0, 10, 0, 0] -> countIf(s='') = 3, countIf(n=0) = 3, count(n) = 4, avg(n) = 2.5.
        let agg = db.query(
            "SELECT countIf(s = ''), countIf(n = 0), count(n), avg(n) FROM t_defaults",
        )?;
        assert_eq!(agg.rows[0][0].as_i64(), Some(3), "{phase} countIf(s='')");
        assert_eq!(agg.rows[0][1].as_i64(), Some(3), "{phase} countIf(n=0)");
        assert_eq!(agg.rows[0][2].as_i64(), Some(4), "{phase} count(n)");
        let avg_n = agg.rows[0][3].as_f64().unwrap();
        assert!((avg_n - 2.5).abs() < 1e-9, "{phase} avg(n)={avg_n}");

        // DESCRIBE preserves declared non-Nullable types.
        let desc = db.query("DESCRIBE TABLE t_defaults")?;
        let desc_map: BTreeMap<String, String> = desc
            .rows
            .iter()
            .filter_map(|r| {
                Some((r.first()?.as_str()?.to_string(), r.get(1)?.as_str()?.to_string()))
            })
            .collect();
        assert_eq!(desc_map.get("s").map(String::as_str), Some("String"));
        assert_eq!(desc_map.get("n").map(String::as_str), Some("Int64"));
        assert_eq!(desc_map.get("u").map(String::as_str), Some("UInt64"));
        assert_eq!(desc_map.get("f").map(String::as_str), Some("Float64"));
        assert_eq!(desc_map.get("b").map(String::as_str), Some("Bool"));
        assert_eq!(desc_map.get("ts").map(String::as_str), Some("DateTime64(3)"));
        assert_eq!(desc_map.get("d").map(String::as_str), Some("Date"));
        assert_eq!(desc_map.get("arr").map(String::as_str), Some("Array(Int64)"));
        assert_eq!(desc_map.get("mp").map(String::as_str), Some("Map(String, Int64)"));
        assert_eq!(desc_map.get("opt").map(String::as_str), Some("Nullable(String)"));

        // ClickHouse FORMAT Native advertises non-Nullable wire types for every plain column
        // and Nullable(String) ONLY for `opt`.
        let (st_nat, nat_bytes) = http_call(
            addr,
            "POST",
            "/",
            &[],
            b"SELECT id, s, n, u, f, b, ts, d, arr, mp, opt FROM t_defaults ORDER BY id FORMAT Native",
        )?;
        assert_eq!(st_nat, 200, "{phase} FORMAT Native select");
        let (nat_cols, nat_rows) = decode_http_native_blocks(&nat_bytes)?;
        assert_eq!(nat_cols.len(), 11, "{phase} Native column count");
        assert_eq!(nat_rows.len(), 4, "{phase} Native row count");
        for (col, ty) in [
            ("id", "Int64"),
            ("s", "String"),
            ("n", "Int64"),
            ("u", "UInt64"),
            ("f", "Float64"),
            ("b", "Bool"),
            ("ts", "DateTime64(3)"),
            ("d", "Date"),
            ("arr", "Array(Int64)"),
            ("mp", "Map(String, Int64)"),
            ("opt", "Nullable(String)"),
        ] {
            let expected = ch_wire_name_type_pair(col, ty);
            assert!(
                nat_bytes.windows(expected.len()).any(|w| w == expected.as_slice()),
                "{phase}: FORMAT Native wire block must advertise ({col}, {ty})"
            );
        }

        // 2. Scalar fast-path table `t_fast` (exercising columnar JSONEachRow fast path).
        let fast_agg = db.query(
            "SELECT countIf(s = ''), countIf(n = 0), count(n), avg(n) FROM t_fast",
        )?;
        assert_eq!(fast_agg.rows[0][0].as_i64(), Some(1), "{phase} fast countIf(s='')");
        assert_eq!(fast_agg.rows[0][1].as_i64(), Some(1), "{phase} fast countIf(n=0)");
        assert_eq!(fast_agg.rows[0][2].as_i64(), Some(2), "{phase} fast count(n)");
        let fast_avg = fast_agg.rows[0][3].as_f64().unwrap();
        assert!((fast_avg - 5.0).abs() < 1e-9, "{phase} fast avg(n)={fast_avg}");
        let fast_opt = db.query("SELECT opt FROM t_fast WHERE id = 1")?;
        assert_eq!(fast_opt.rows[0][0], JsonValue::Null, "{phase} fast Nullable opt");

        let (st_fn, fn_bytes) = http_call(
            addr,
            "POST",
            "/",
            &[],
            b"SELECT id, s, n, u, f, b, opt FROM t_fast ORDER BY id FORMAT Native",
        )?;
        assert_eq!(st_fn, 200, "{phase} t_fast FORMAT Native");
        for (col, ty) in [
            ("s", "String"),
            ("n", "Int64"),
            ("u", "UInt64"),
            ("f", "Float64"),
            ("b", "Bool"),
            ("opt", "Nullable(String)"),
        ] {
            let expected = ch_wire_name_type_pair(col, ty);
            assert!(
                fn_bytes.windows(expected.len()).any(|w| w == expected.as_slice()),
                "{phase}: t_fast Native wire block must advertise ({col}, {ty})"
            );
        }

        // 3. pg-mirror explicit-NULL DELETE tombstone still suppresses deleted live rows cleanly.
        let live_mirror = db.query(
            "SELECT count(*) FROM t_mirror FINAL WHERE _peerdb_is_deleted = 0",
        )?;
        assert_eq!(
            live_mirror.rows[0][0].as_i64(),
            Some(0),
            "{phase}: pg-mirror DELETE tombstone must hide deleted row"
        );
        Ok(())
    };

    {
        let db = TrajectDb::open(DbConfig::new(dir.path()))?;
        db.query(
            "CREATE TABLE t_defaults ( \
                id Int64, \
                s String, \
                n Int64, \
                u UInt64, \
                f Float64, \
                b Bool, \
                ts DateTime64(3), \
                d Date, \
                arr Array(Int64), \
                mp Map(String, Int64), \
                opt Nullable(String), \
                def_s String DEFAULT 'custom', \
                def_n Int64 DEFAULT 42 \
            ) ENGINE = MergeTree ORDER BY id",
        )?;
        db.query(
            "CREATE TABLE t_fast ( \
                id Int64, \
                s String, \
                n Int64, \
                u UInt64, \
                f Float64, \
                b Bool, \
                opt Nullable(String) \
            ) ENGINE = MergeTree ORDER BY id",
        )?;
        db.query(
            "CREATE TABLE t_mirror ( \
                id Int64, \
                amount Int64, \
                label String, \
                _peerdb_version Int64 DEFAULT 0, \
                _peerdb_is_deleted Int64 DEFAULT 0 \
            ) ENGINE = ReplacingMergeTree(_peerdb_version, _peerdb_is_deleted) ORDER BY id",
        )?;

        // (a) SQL VALUES omitting all non-PK columns + one explicit row.
        db.query("INSERT INTO t_defaults (id) VALUES (1)")?;
        db.query(
            "INSERT INTO t_defaults (id, s, n, u, f, b, ts, d, arr, mp, opt) \
             VALUES (2, 'explicit', 10, 20, 3.5, true, '2026-01-02 03:04:05.000', '2026-01-02', [1, 2], map('k', 9), 'present')",
        )?;

        let srv = trajectdb::server::http::spawn_server(db.clone(), "127.0.0.1:0", 2)?;

        // (b) ClickHouse HTTP JSONEachRow omitting columns (general path on `t_defaults`).
        let (st_j1, b_j1) = http_call(
            &srv.addr,
            "POST",
            "/?query=INSERT%20INTO%20t_defaults%20FORMAT%20JSONEachRow",
            &[],
            b"{\"id\":3}\n",
        )?;
        assert_eq!(st_j1, 200, "JSONEachRow t_defaults: {}", String::from_utf8_lossy(&b_j1));

        // (c) ClickHouse HTTP FORMAT Native omitting columns (only `id` column in block!).
        let mut native_row = BTreeMap::new();
        native_row.insert("id".to_string(), JsonValue::Int(4));
        let native_block = encode_http_native_block(&["id".to_string()], &[native_row]);
        let (st_n1, b_n1) = http_call(
            &srv.addr,
            "POST",
            "/?query=INSERT%20INTO%20t_defaults%20(id)%20FORMAT%20Native",
            &[],
            &native_block,
        )?;
        assert_eq!(st_n1, 200, "FORMAT Native t_defaults: {}", String::from_utf8_lossy(&b_n1));

        // (d) ClickHouse HTTP JSONEachRow on scalar fast-path table `t_fast`.
        let (st_f1, b_f1) = http_call(
            &srv.addr,
            "POST",
            "/?query=INSERT%20INTO%20t_fast%20FORMAT%20JSONEachRow",
            &[],
            b"{\"id\":1}\n{\"id\":2,\"s\":\"hi\",\"n\":10,\"u\":5,\"f\":1.5,\"b\":true,\"opt\":\"ok\"}\n",
        )?;
        assert_eq!(st_f1, 200, "JSONEachRow t_fast: {}", String::from_utf8_lossy(&b_f1));

        // (e) pg-mirror live row + explicit-NULL DELETE tombstone over JSONEachRow.
        let (st_m1, b_m1) = http_call(
            &srv.addr,
            "POST",
            "/?query=INSERT%20INTO%20t_mirror%20FORMAT%20JSONEachRow",
            &[],
            b"{\"id\":1,\"amount\":500,\"label\":\"active\",\"_peerdb_version\":1,\"_peerdb_is_deleted\":0}\n\
              {\"id\":1,\"amount\":null,\"label\":null,\"_peerdb_version\":2,\"_peerdb_is_deleted\":1}\n",
        )?;
        assert_eq!(st_m1, 200, "pg-mirror tombstone: {}", String::from_utf8_lossy(&b_m1));

        verify_state(&db, &srv.addr, "before-flush")?;
        db.query("FLUSH")?;
        verify_state(&db, &srv.addr, "after-flush")?;
        srv.stop();
        drop(db);
    }

    // Reopen from disk (full restart) and re-verify every value, aggregate, DESCRIBE, and Native metadata.
    let db_reopened = TrajectDb::open(DbConfig::new(dir.path()))?;
    let srv_reopened = trajectdb::server::http::spawn_server(db_reopened.clone(), "127.0.0.1:0", 2)?;
    verify_state(&db_reopened, &srv_reopened.addr, "after-restart")?;
    srv_reopened.stop();
    Ok(())
}

#[test]
fn unpack_refuses_live_locked_and_non_empty_dirs_and_allows_new_or_empty() -> TestResult<()> {
    let root = TempDir::new("unpack_safety");
    fs::create_dir_all(root.path())?;

    // Build an old .tdb archive with "old-span".
    let src_dir = root.path().join("src_old");
    let old_tdb = root.path().join("old.tdb");
    {
        let db = TrajectDb::open(DbConfig::new(&src_dir))?;
        let sp = make_embedded_span("old-span", "t", None, 1_745_200_000_000_000_000, None, None);
        db.ingest_spans(vec![sp])?;
        db.query("FLUSH")?;
    }
    pack_dir_to_tdb(&src_dir, &old_tdb)?;

    let bin = env!("CARGO_BIN_EXE_trajectdb");

    // 1. Live locked data directory holding acknowledged "live-span": BOTH CLI and library refuse
    //    without modifying a single byte!
    let live_dir = root.path().join("live_data");
    {
        let live_db = TrajectDb::open(DbConfig::new(&live_dir))?;
        let sp = make_embedded_span("live-span", "t", None, 1_745_200_000_001_000_000, None, None);
        live_db.ingest_spans(vec![sp])?;
        live_db.query("FLUSH")?;

        let before = collect_tree_snapshot(&live_dir);

        let cli = Command::new(bin)
            .args(["unpack", old_tdb.to_str().unwrap(), live_dir.to_str().unwrap()])
            .output()?;
        assert!(
            !cli.status.success(),
            "CLI unpack into live locked data dir must exit nonzero (stdout={}, stderr={})",
            String::from_utf8_lossy(&cli.stdout),
            String::from_utf8_lossy(&cli.stderr),
        );
        assert!(
            unpack_tdb_to_dir(&old_tdb, &live_dir).is_err(),
            "library unpack into live locked data dir must return Err"
        );

        let after = collect_tree_snapshot(&live_dir);
        assert_eq!(before, after, "live data dir files must not be modified by refused unpack");

        let names = live_db.query("SELECT name FROM spans")?;
        assert_eq!(names.rows.len(), 1);
        assert_eq!(names.rows[0][0], JsonValue::String("live-span".into()));
    }

    // 2. Stopped non-empty data directory: BOTH CLI and library refuse without modifying a byte!
    let before_stopped = collect_tree_snapshot(&live_dir);
    let cli_stopped = Command::new(bin)
        .args(["unpack", old_tdb.to_str().unwrap(), live_dir.to_str().unwrap()])
        .output()?;
    assert!(
        !cli_stopped.status.success(),
        "CLI unpack into stopped non-empty data dir must exit nonzero"
    );
    assert!(
        unpack_tdb_to_dir(&old_tdb, &live_dir).is_err(),
        "library unpack into stopped non-empty data dir must return Err"
    );
    assert_eq!(
        before_stopped,
        collect_tree_snapshot(&live_dir),
        "stopped data dir files must not be modified by refused unpack"
    );
    {
        let reopened = TrajectDb::open(DbConfig::new(&live_dir))?;
        let names = reopened.query("SELECT name FROM spans")?;
        assert_eq!(names.rows.len(), 1);
        assert_eq!(names.rows[0][0], JsonValue::String("live-span".into()));
    }

    // 3. Arbitrary non-empty directory (no .trajectdb.lock) and existing regular file: refused untouched!
    let nonempty_dir = root.path().join("nonempty_plain");
    fs::create_dir_all(&nonempty_dir)?;
    fs::write(nonempty_dir.join("sentinel.txt"), b"keep-me")?;
    let cli_plain = Command::new(bin)
        .args(["unpack", old_tdb.to_str().unwrap(), nonempty_dir.to_str().unwrap()])
        .output()?;
    assert!(!cli_plain.status.success(), "CLI unpack into non-empty plain dir must fail");
    assert!(unpack_tdb_to_dir(&old_tdb, &nonempty_dir).is_err());
    assert_eq!(fs::read(nonempty_dir.join("sentinel.txt"))?, b"keep-me");
    assert_eq!(fs::read_dir(&nonempty_dir)?.count(), 1);

    let regular_file = root.path().join("not_a_dir");
    fs::write(&regular_file, b"regular-bytes")?;
    assert!(unpack_tdb_to_dir(&old_tdb, &regular_file).is_err());
    assert_eq!(fs::read(&regular_file)?, b"regular-bytes");

    // 4. Positive controls: brand-new directory (via CLI) and pre-created empty directory (via library).
    let dst_new = root.path().join("dst_new");
    let cli_new = Command::new(bin)
        .args(["unpack", old_tdb.to_str().unwrap(), dst_new.to_str().unwrap()])
        .output()?;
    assert!(
        cli_new.status.success(),
        "CLI unpack into new dir must succeed: {}",
        String::from_utf8_lossy(&cli_new.stderr)
    );
    {
        let db = TrajectDb::open(DbConfig::new(&dst_new))?;
        let names = db.query("SELECT name FROM spans")?;
        assert_eq!(names.rows.len(), 1);
        assert_eq!(names.rows[0][0], JsonValue::String("old-span".into()));
    }

    let dst_empty = root.path().join("dst_empty");
    fs::create_dir_all(&dst_empty)?;
    let stats = unpack_tdb_to_dir(&old_tdb, &dst_empty)?;
    assert!(stats.file_count > 0);
    {
        let db = TrajectDb::open(DbConfig::new(&dst_empty))?;
        let names = db.query("SELECT name FROM spans")?;
        assert_eq!(names.rows.len(), 1);
        assert_eq!(names.rows[0][0], JsonValue::String("old-span".into()));
    }

    Ok(())
}
