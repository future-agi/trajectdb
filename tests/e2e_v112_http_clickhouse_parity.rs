//! End-to-End Integration Tests for TrajectDB v1.12.0 Wave 2B:
//! ClickHouse HTTP Wire Parity (`clickhouse-connect`, `@clickhouse/client`, Grafana ClickHouse,
//! `dbt-clickhouse`) & OTLP/HTTP Gzip Decompression Safety.
//!
//! Verifies over real live `HttpServer` TCP + direct `handle_request` calls:
//! 1. ClickHouse HTTP `FORMAT Native` (`INSERT INTO ... [(cols)] FORMAT Native` uncompressed & gzip,
//!    built-in `spans`/`scores` & custom `.ctseg` tables, RBAC/RLS/anti-spoofing/`Idempotency-Key`,
//!    and `SELECT ... FORMAT Native` / `default_format=Native` / `X-ClickHouse-Format: Native`).
//! 2. All 5 new text/JSON formats (`JSONCompactEachRowWithNamesAndTypes`, `JSONCompactEachRow`,
//!    `JSONEachRowWithNamesAndTypes`, `TabSeparatedWithNames`, `TabSeparatedWithNamesAndTypes`),
//!    leading dbt/SQL comments on `INSERT`, and trailing `FORMAT ... SETTINGS ... /* comments */`.
//! 3. Standard `X-ClickHouse-*` response headers (`X-ClickHouse-Query-Id`, `X-ClickHouse-Summary`,
//!    `X-ClickHouse-Timezone`, `X-ClickHouse-Format`, `X-ClickHouse-Server-Display-Name`, and
//!    `X-ClickHouse-Exception-Code` across `400`/`401`/`403`/`404`/`500`).
//! 4. `?user=...&password=...` auth (valid, invalid 401, read-only 403, header precedence, zero
//!    password leak in SIEM audit ledger), `?database=` / `X-ClickHouse-Database`, and hardened
//!    parameter substitution (`['a, b', 'it\'s', 'c''d']`, `[]`, `\'` string escapes, `{ name : Type }`).
//! 5. Live `Content-Encoding: gzip` OTLP/HTTP `POST /v1/traces` ingest + `413` oversized compressed payload cap (both
//!    over live TCP AND via direct `handle_request` invocation).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::server::clickhouse_tcp::{
    decode_http_native_blocks, encode_http_native_block, RowMap,
};
use trajectdb::server::http::{
    spawn_server_with_config, HttpRequest, HttpServerConfig, MAX_DECOMPRESSED_HTTP_BODY_BYTES,
};
use trajectdb::server::routes::handle_request;
use trajectdb::{DbConfig, RlsPolicy, RoleDef, SpanId, TraceId, TrajectDb};

fn temp_dir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "trajectdb_v112_wave2b_{tag}_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = std::fs::remove_dir_all(&p);
    p
}

struct RawHttpResp {
    status: u16,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

fn decode_chunked_bytes(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < raw.len() {
        let Some(crlf_rel) = raw[i..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let sz_str = std::str::from_utf8(&raw[i..i + crlf_rel]).unwrap_or("0");
        let sz = usize::from_str_radix(sz_str.split(';').next().unwrap_or("0").trim(), 16)
            .unwrap_or(0);
        i += crlf_rel + 2;
        if sz == 0 {
            break;
        }
        let end = (i + sz).min(raw.len());
        out.extend_from_slice(&raw[i..end]);
        i = end;
        if raw.get(i..i + 2) == Some(b"\r\n") {
            i += 2;
        }
    }
    out
}

fn send_raw_http(
    addr: &str,
    method: &str,
    target: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> RawHttpResp {
    let mut s = TcpStream::connect(addr).expect("connect http");
    let _ = s.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(15)));
    let mut req = format!("{method} {target} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() || method == "POST" {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).unwrap();
    if !body.is_empty() {
        s.write_all(body).unwrap();
    }
    s.flush().unwrap();

    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("missing HTTP header terminator");
    let head = String::from_utf8_lossy(&raw[..split]);
    let mut lines = head.lines();
    let status: u16 = lines
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut headers = BTreeMap::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let raw_body = &raw[split + 4..];
    let body = if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        decode_chunked_bytes(raw_body)
    } else {
        raw_body.to_vec()
    };
    RawHttpResp {
        status,
        headers,
        body,
    }
}

fn gzip_compress(data: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn url_encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn assert_standard_ch_headers(resp: &RawHttpResp, expected_format: &str) {
    assert!(
        resp.headers
            .get("x-clickhouse-query-id")
            .is_some_and(|v| !v.is_empty()),
        "missing X-ClickHouse-Query-Id: {:?}",
        resp.headers
    );
    assert_eq!(
        resp.headers
            .get("x-clickhouse-timezone")
            .map(String::as_str),
        Some("UTC"),
        "expected X-ClickHouse-Timezone: UTC"
    );
    assert_eq!(
        resp.headers.get("x-clickhouse-format").map(String::as_str),
        Some(expected_format),
        "expected X-ClickHouse-Format: {expected_format}, got {:?}",
        resp.headers.get("x-clickhouse-format")
    );
    assert_eq!(
        resp.headers
            .get("x-clickhouse-server-display-name")
            .map(String::as_str),
        Some("trajectdb"),
        "expected X-ClickHouse-Server-Display-Name: trajectdb"
    );
    let summary_raw = resp
        .headers
        .get("x-clickhouse-summary")
        .expect("missing X-ClickHouse-Summary");
    let summary = json::parse(summary_raw).expect("X-ClickHouse-Summary must be valid JSON");
    for field in [
        "read_rows",
        "read_bytes",
        "written_rows",
        "written_bytes",
        "total_rows_to_read",
        "result_rows",
        "result_bytes",
    ] {
        assert!(
            summary.get(field).and_then(|v| v.as_str()).is_some(),
            "X-ClickHouse-Summary missing string field '{field}': {summary_raw}"
        );
    }
}

fn make_role(name: &str, api_key: &str, is_superuser: bool, can_write: bool) -> RoleDef {
    RoleDef {
        role_name: name.to_string(),
        is_superuser,
        can_write,
        can_admin: is_superuser,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some(api_key.to_string()),
        created_ns: 1,
    }
}

// ============================================================================
// TEST 1: ClickHouse HTTP `FORMAT Native` INSERT (uncompressed + gzip + dbt comment
//         + built-ins + custom .ctseg + RBAC/RLS/Idempotency-Key) & SELECT Parity
// ============================================================================

#[test]
fn test_01_clickhouse_http_format_native_insert_and_select_parity() {
    let dir = temp_dir("native_http_parity");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["sk-admin-native".into()];
    let db = TrajectDb::open(cfg).unwrap();

    db.create_role(make_role("ro_user", "sk-ro-native", false, false))
        .unwrap();
    db.create_role(make_role("tenant_a", "sk-ta-native", false, true))
        .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_ta".into(),
        table_name: "*".into(),
        role_name: "tenant_a".into(),
        filter_column: "project_id".into(),
        filter_value: "proj_a".into(),
        created_ns: 1,
    })
    .unwrap();

    let mut hcfg = HttpServerConfig::new("127.0.0.1:0");
    hcfg.workers = 4;
    let srv = spawn_server_with_config(db.clone(), hcfg).unwrap();

    // Create custom `.ctseg` table with rich ClickHouse types
    let ddl = "CREATE TABLE native_events (id String, project_id String, tokens Int64, cost Float64, ok Bool, tags Array(String), note Nullable(String)) ENGINE = MergeTree ORDER BY (project_id, id)";
    let r_ddl = send_raw_http(
        &srv.addr,
        "POST",
        "/",
        &[("X-ClickHouse-Key", "sk-admin-native")],
        ddl.as_bytes(),
    );
    assert_eq!(
        r_ddl.status,
        200,
        "CREATE TABLE failed: {}",
        String::from_utf8_lossy(&r_ddl.body)
    );
    assert_standard_ch_headers(&r_ddl, "TabSeparated");

    let cols: Vec<String> = vec![
        "id".into(),
        "project_id".into(),
        "tokens".into(),
        "cost".into(),
        "ok".into(),
        "tags".into(),
        "note".into(),
    ];
    let make_row = |id: &str,
                    proj: &str,
                    tokens: i64,
                    cost: f64,
                    ok: bool,
                    tags: &[&str],
                    note: Option<&str>|
     -> RowMap {
        let mut rm = RowMap::new();
        rm.insert("id".into(), JsonValue::String(id.into()));
        rm.insert("project_id".into(), JsonValue::String(proj.into()));
        rm.insert("tokens".into(), JsonValue::Int(tokens));
        rm.insert("cost".into(), JsonValue::Float(cost));
        rm.insert("ok".into(), JsonValue::Bool(ok));
        rm.insert(
            "tags".into(),
            JsonValue::Array(
                tags.iter()
                    .map(|s| JsonValue::String((*s).into()))
                    .collect(),
            ),
        );
        rm.insert(
            "note".into(),
            match note {
                Some(s) => JsonValue::String(s.into()),
                None => JsonValue::Null,
            },
        );
        rm
    };

    let row1 = make_row(
        "ev-01",
        "proj_a",
        -42, // negative Int64 ensures 0xFF non-UTF8 bytes in raw binary body!
        0.125,
        true,
        &["prod", "v112"],
        Some("first-note"),
    );
    let row2 = make_row("ev-02", "proj_a", 1024, 3.5, false, &[], None);
    let native_blk_1 = encode_http_native_block(&cols, &[row1.clone(), row2.clone()]);
    assert!(
        std::str::from_utf8(&native_blk_1).is_err(),
        "binary Native payload should contain non-UTF8 bytes to verify binary-safe path"
    );

    // 1. Uncompressed binary `INSERT INTO native_events FORMAT Native` with Idempotency-Key!
    let ins_target = "/?query=INSERT+INTO+native_events+FORMAT+Native";
    let r_ins1 = send_raw_http(
        &srv.addr,
        "POST",
        ins_target,
        &[
            ("X-ClickHouse-Key", "sk-ta-native"),
            ("Idempotency-Key", "native-batch-001"),
        ],
        &native_blk_1,
    );
    assert_eq!(
        r_ins1.status,
        200,
        "uncompressed Native INSERT failed: {}",
        String::from_utf8_lossy(&r_ins1.body)
    );
    assert_eq!(String::from_utf8_lossy(&r_ins1.body), "OK 2\n");
    assert_standard_ch_headers(&r_ins1, "Native");
    let sum1 = json::parse(r_ins1.headers.get("x-clickhouse-summary").unwrap()).unwrap();
    assert_eq!(sum1.get("written_rows").and_then(|v| v.as_str()), Some("2"));

    // Replay same Idempotency-Key -> X-Idempotency-Replayed: true, NO duplicate rows!
    let r_replay = send_raw_http(
        &srv.addr,
        "POST",
        ins_target,
        &[
            ("X-ClickHouse-Key", "sk-ta-native"),
            ("Idempotency-Key", "native-batch-001"),
        ],
        &native_blk_1,
    );
    assert_eq!(r_replay.status, 200);
    assert_eq!(
        r_replay
            .headers
            .get("x-idempotency-replayed")
            .map(String::as_str),
        Some("true")
    );
    assert_standard_ch_headers(&r_replay, "Native");

    // 2. Gzip-compressed binary `INSERT INTO native_events (cols...) FORMAT Native` over HTTP TCP!
    let row3 = make_row(
        "ev-03",
        "proj_a",
        9999,
        12.75,
        true,
        &["gzip", "native"],
        Some("compressed-row"),
    );
    let native_blk_gz =
        gzip_compress(&encode_http_native_block(&cols, std::slice::from_ref(&row3)));
    let ins_cols_q = url_encode_component(
        "/* {\"app\":\"dbt\"} */ INSERT INTO native_events (id, project_id, tokens, cost, ok, tags, note) FORMAT Native",
    );
    let r_ins_gz = send_raw_http(
        &srv.addr,
        "POST",
        &format!("/?query={ins_cols_q}"),
        &[
            ("X-ClickHouse-Key", "sk-ta-native"),
            ("Content-Encoding", "gzip"),
        ],
        &native_blk_gz,
    );
    assert_eq!(
        r_ins_gz.status,
        200,
        "gzip Native INSERT failed: {}",
        String::from_utf8_lossy(&r_ins_gz.body)
    );
    assert_eq!(String::from_utf8_lossy(&r_ins_gz.body), "OK 1\n");
    assert_standard_ch_headers(&r_ins_gz, "Native");

    // 3. Combined POST body (`/* dbt */\nINSERT INTO native_events FORMAT Native\n<binary>`)
    let row4 = make_row("ev-04", "proj_a", 7, 0.5, false, &["combined"], None);
    let mut combined_native =
        b"/* {\"app\":\"dbt\"} */\nINSERT INTO native_events FORMAT Native\n".to_vec();
    combined_native
        .extend_from_slice(&encode_http_native_block(&cols, std::slice::from_ref(&row4)));
    let r_ins_comb = send_raw_http(
        &srv.addr,
        "POST",
        "/",
        &[("X-ClickHouse-Key", "sk-ta-native")],
        &combined_native,
    );
    assert_eq!(
        r_ins_comb.status,
        200,
        "combined body Native INSERT failed: {}",
        String::from_utf8_lossy(&r_ins_comb.body)
    );
    assert_eq!(String::from_utf8_lossy(&r_ins_comb.body), "OK 1\n");

    // 4. RBAC read-only role MUST get 403 + X-ClickHouse-Exception-Code: 497 on FORMAT Native!
    let r_ro = send_raw_http(
        &srv.addr,
        "POST",
        ins_target,
        &[("X-ClickHouse-Key", "sk-ro-native")],
        &native_blk_1,
    );
    assert_eq!(r_ro.status, 403);
    assert_eq!(
        r_ro.headers
            .get("x-clickhouse-exception-code")
            .map(String::as_str),
        Some("497")
    );
    assert_standard_ch_headers(&r_ro, "Native");

    // 5. Cross-tenant RLS violation (`project_id = proj_b`) on FORMAT Native -> 403 / Code: 497!
    let foreign_row = make_row("ev-bad", "proj_b", 1, 0.0, false, &[], None);
    let foreign_blk = encode_http_native_block(&cols, &[foreign_row]);
    let r_rls = send_raw_http(
        &srv.addr,
        "POST",
        ins_target,
        &[("X-ClickHouse-Key", "sk-ta-native")],
        &foreign_blk,
    );
    assert_eq!(r_rls.status, 403);
    assert_eq!(
        r_rls
            .headers
            .get("x-clickhouse-exception-code")
            .map(String::as_str),
        Some("497")
    );

    // 6. Corrupt binary Native payload -> 400 + X-ClickHouse-Exception-Code: 271
    let r_bad_native = send_raw_http(
        &srv.addr,
        "POST",
        ins_target,
        &[("X-ClickHouse-Key", "sk-admin-native")],
        &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
    );
    assert_eq!(r_bad_native.status, 400);
    assert_eq!(
        r_bad_native
            .headers
            .get("x-clickhouse-exception-code")
            .map(String::as_str),
        Some("271")
    );

    // 7. `SELECT ... FROM native_events ORDER BY id ASC FORMAT Native` -> decode_http_native_blocks -> 100% exact parity!
    let sel_sql = "SELECT id, project_id, tokens, cost, ok, tags, note FROM native_events ORDER BY id ASC FORMAT Native";
    let r_sel = send_raw_http(
        &srv.addr,
        "POST",
        "/",
        &[("X-ClickHouse-Key", "sk-ta-native")],
        sel_sql.as_bytes(),
    );
    assert_eq!(r_sel.status, 200);
    assert_eq!(
        r_sel.headers.get("content-type").map(String::as_str),
        Some("application/octet-stream")
    );
    assert_standard_ch_headers(&r_sel, "Native");
    let (dec_cols, dec_rows) = decode_http_native_blocks(&r_sel.body).expect("decode Native SELECT");
    assert_eq!(dec_cols, cols);
    assert_eq!(dec_rows.len(), 4, "idempotency must prevent duplicate ev-01/ev-02");
    assert_eq!(dec_rows[0], row1);
    assert_eq!(dec_rows[1], row2);
    assert_eq!(dec_rows[2], row3);
    assert_eq!(dec_rows[3], row4);

    // Also verify `?default_format=Native` AND `X-ClickHouse-Format: Native`
    let r_def = send_raw_http(
        &srv.addr,
        "POST",
        "/?default_format=Native",
        &[("X-ClickHouse-Key", "sk-ta-native")],
        b"SELECT id, tokens FROM native_events WHERE id = 'ev-03'",
    );
    assert_eq!(r_def.status, 200);
    assert_standard_ch_headers(&r_def, "Native");
    let (_, def_rows) = decode_http_native_blocks(&r_def.body).unwrap();
    assert_eq!(def_rows.len(), 1);
    assert_eq!(def_rows[0].get("tokens"), Some(&JsonValue::Int(9999)));

    let r_hdr_fmt = send_raw_http(
        &srv.addr,
        "POST",
        "/",
        &[
            ("X-ClickHouse-Key", "sk-ta-native"),
            ("X-ClickHouse-Format", "Native"),
        ],
        b"SELECT id, ok FROM native_events WHERE id = 'ev-01'",
    );
    assert_eq!(r_hdr_fmt.status, 200);
    assert_standard_ch_headers(&r_hdr_fmt, "Native");
    let (_, hdr_rows) = decode_http_native_blocks(&r_hdr_fmt.body).unwrap();
    assert_eq!(hdr_rows.len(), 1);
    assert_eq!(hdr_rows[0].get("ok"), Some(&JsonValue::Bool(true)));

    // 8. Built-in `spans` and `scores` `INSERT INTO ... FORMAT Native`!
    let tid = TraceId::new_random().to_hex();
    let sid = SpanId::new_random().to_hex();
    let span_cols = vec![
        "trace_id".to_string(),
        "span_id".to_string(),
        "name".to_string(),
        "model".to_string(),
        "input_tokens".to_string(),
        "project_id".to_string(),
    ];
    let mut sp_row = RowMap::new();
    sp_row.insert("trace_id".into(), JsonValue::String(tid.clone()));
    sp_row.insert("span_id".into(), JsonValue::String(sid.clone()));
    sp_row.insert("name".into(), JsonValue::String("native_span_op".into()));
    sp_row.insert("model".into(), JsonValue::String("gpt-5".into()));
    sp_row.insert("input_tokens".into(), JsonValue::Int(512));
    sp_row.insert("project_id".into(), JsonValue::String("proj_a".into()));
    let sp_blk = encode_http_native_block(&span_cols, &[sp_row]);
    let r_sp = send_raw_http(
        &srv.addr,
        "POST",
        "/?query=INSERT+INTO+spans+FORMAT+Native",
        &[("X-ClickHouse-Key", "sk-ta-native")],
        &sp_blk,
    );
    assert_eq!(
        r_sp.status,
        200,
        "spans Native INSERT failed: {}",
        String::from_utf8_lossy(&r_sp.body)
    );
    assert_eq!(String::from_utf8_lossy(&r_sp.body), "OK 1\n");

    let score_cols = vec![
        "id".to_string(),
        "trace_id".to_string(),
        "name".to_string(),
        "score".to_string(),
        "project_id".to_string(),
    ];
    let mut sc_row = RowMap::new();
    sc_row.insert("id".into(), JsonValue::String("sc-native-1".into()));
    sc_row.insert("trace_id".into(), JsonValue::String(tid.clone()));
    sc_row.insert("name".into(), JsonValue::String("accuracy".into()));
    sc_row.insert("score".into(), JsonValue::Float(0.95));
    sc_row.insert("project_id".into(), JsonValue::String("proj_a".into()));
    let sc_blk = encode_http_native_block(&score_cols, &[sc_row]);
    let r_sc = send_raw_http(
        &srv.addr,
        "POST",
        "/?query=INSERT+INTO+scores+FORMAT+Native",
        &[("X-ClickHouse-Key", "sk-ta-native")],
        &sc_blk,
    );
    assert_eq!(
        r_sc.status,
        200,
        "scores Native INSERT failed: {}",
        String::from_utf8_lossy(&r_sc.body)
    );

    let r_sp_sel = send_raw_http(
        &srv.addr,
        "POST",
        "/",
        &[("X-ClickHouse-Key", "sk-ta-native")],
        b"SELECT name, model, input_tokens FROM spans WHERE name = 'native_span_op' FORMAT Native",
    );
    assert_eq!(r_sp_sel.status, 200);
    let (_, sp_out) = decode_http_native_blocks(&r_sp_sel.body).unwrap();
    assert_eq!(sp_out.len(), 1);
    assert_eq!(
        sp_out[0].get("model"),
        Some(&JsonValue::String("gpt-5".into()))
    );
    assert_eq!(sp_out[0].get("input_tokens"), Some(&JsonValue::Int(512)));

    let r_sc_sel = send_raw_http(
        &srv.addr,
        "POST",
        "/",
        &[("X-ClickHouse-Key", "sk-ta-native")],
        b"SELECT name, value_num FROM scores WHERE name = 'accuracy' FORMAT Native",
    );
    assert_eq!(r_sc_sel.status, 200);
    let (_, sc_out) = decode_http_native_blocks(&r_sc_sel.body).unwrap();
    assert_eq!(sc_out.len(), 1);
    assert_eq!(sc_out[0].get("value_num"), Some(&JsonValue::Float(0.95)));

    srv.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// TEST 2: All 5 New Text/JSON Formats + Leading dbt Comments + FORMAT ... SETTINGS ... /* c */
// ============================================================================

#[test]
fn test_02_clickhouse_http_all_new_formats_and_dbt_comments_settings() {
    let dir = temp_dir("formats_dbt");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let mut hcfg = HttpServerConfig::new("127.0.0.1:0");
    hcfg.workers = 4;
    let srv = spawn_server_with_config(db.clone(), hcfg).unwrap();

    // Verify DDL with `SETTINGS index_granularity = 8192` is preserved intact!
    let ddl = "CREATE TABLE fmt_tbl (id Int64, label String, score Float64, note Nullable(String)) ENGINE = MergeTree ORDER BY id SETTINGS index_granularity = 8192";
    let r_ddl = send_raw_http(&srv.addr, "POST", "/", &[], ddl.as_bytes());
    assert_eq!(
        r_ddl.status,
        200,
        "DDL with SETTINGS failed: {}",
        String::from_utf8_lossy(&r_ddl.body)
    );

    // Leading dbt JSON comment on `INSERT INTO ... FORMAT JSONEachRow`!
    let dbt_ins_1 = concat!(
        "/* {\"app\":\"dbt\",\"node\":\"model.x\"} */ INSERT INTO fmt_tbl FORMAT JSONEachRow\n",
        "{\"id\":1,\"label\":\"alpha\\tbeta\",\"score\":1.5,\"note\":\"ok\"}\n",
    );
    let r_ins1 = send_raw_http(&srv.addr, "POST", "/", &[], dbt_ins_1.as_bytes());
    assert_eq!(
        r_ins1.status,
        200,
        "dbt block-comment INSERT failed: {}",
        String::from_utf8_lossy(&r_ins1.body)
    );
    assert_eq!(String::from_utf8_lossy(&r_ins1.body), "OK 1\n");
    assert_standard_ch_headers(&r_ins1, "JSONEachRow");

    // Leading `-- line comment` on `INSERT INTO ... FORMAT JSONEachRow`!
    let dbt_ins_2 = concat!(
        "-- generated by dbt-clickhouse\n",
        "INSERT INTO fmt_tbl FORMAT JSONEachRow\n",
        "{\"id\":2,\"label\":\"gamma\\\\delta\",\"score\":2.25,\"note\":null}\n",
    );
    let r_ins2 = send_raw_http(&srv.addr, "POST", "/", &[], dbt_ins_2.as_bytes());
    assert_eq!(
        r_ins2.status,
        200,
        "line-comment INSERT failed: {}",
        String::from_utf8_lossy(&r_ins2.body)
    );

    // 1. `FORMAT JSONCompactEachRowWithNamesAndTypes SETTINGS max_execution_time=30 /* dbt */`
    let q1 = "/* {\"app\":\"dbt\"} */ SELECT id, label, score, note FROM fmt_tbl ORDER BY id ASC FORMAT JSONCompactEachRowWithNamesAndTypes SETTINGS max_execution_time=30 /* dbt */ ;";
    let r1 = send_raw_http(&srv.addr, "POST", "/", &[], q1.as_bytes());
    assert_eq!(r1.status, 200, "q1 failed: {}", String::from_utf8_lossy(&r1.body));
    assert_standard_ch_headers(&r1, "JSONCompactEachRowWithNamesAndTypes");
    let lines1: Vec<&str> = std::str::from_utf8(&r1.body).unwrap().lines().collect();
    assert_eq!(lines1.len(), 4, "expected names + types + 2 rows: {lines1:?}");
    let names1 = json::parse(lines1[0]).unwrap();
    let types1 = json::parse(lines1[1]).unwrap();
    let row1_0 = json::parse(lines1[2]).unwrap();
    let row1_1 = json::parse(lines1[3]).unwrap();
    assert_eq!(
        names1.as_array().unwrap(),
        &vec![
            JsonValue::String("id".into()),
            JsonValue::String("label".into()),
            JsonValue::String("score".into()),
            JsonValue::String("note".into()),
        ]
    );
    assert_eq!(types1.as_array().unwrap().len(), 4);
    assert_eq!(types1.as_array().unwrap()[0].as_str(), Some("Int64"));
    assert_eq!(types1.as_array().unwrap()[1].as_str(), Some("String"));
    assert_eq!(types1.as_array().unwrap()[2].as_str(), Some("Float64"));
    assert_eq!(row1_0.as_array().unwrap()[0], JsonValue::String("1".into()));
    assert_eq!(row1_0.as_array().unwrap()[1], JsonValue::String("alpha\tbeta".into()));
    assert_eq!(row1_1.as_array().unwrap()[0], JsonValue::String("2".into()));
    assert_eq!(row1_1.as_array().unwrap()[3], JsonValue::Null);

    // 2. `SETTINGS max_threads = 4 FORMAT JSONCompactEachRow`
    let q2 = "SELECT id, score FROM fmt_tbl ORDER BY id ASC SETTINGS max_threads = 4 FORMAT JSONCompactEachRow";
    let r2 = send_raw_http(&srv.addr, "POST", "/", &[], q2.as_bytes());
    assert_eq!(r2.status, 200, "q2 failed: {}", String::from_utf8_lossy(&r2.body));
    assert_standard_ch_headers(&r2, "JSONCompactEachRow");
    let lines2: Vec<&str> = std::str::from_utf8(&r2.body).unwrap().lines().collect();
    assert_eq!(lines2.len(), 2);
    assert_eq!(
        json::parse(lines2[0]).unwrap().as_array().unwrap(),
        &vec![JsonValue::String("1".into()), JsonValue::Float(1.5)]
    );
    assert_eq!(
        json::parse(lines2[1]).unwrap().as_array().unwrap(),
        &vec![JsonValue::String("2".into()), JsonValue::Float(2.25)]
    );

    // 3. `FORMAT JSONEachRowWithNamesAndTypes`
    let q3 = "SELECT id, label, score FROM fmt_tbl ORDER BY id ASC FORMAT JSONEachRowWithNamesAndTypes";
    let r3 = send_raw_http(&srv.addr, "POST", "/", &[], q3.as_bytes());
    assert_eq!(r3.status, 200);
    assert_standard_ch_headers(&r3, "JSONEachRowWithNamesAndTypes");
    let lines3: Vec<&str> = std::str::from_utf8(&r3.body).unwrap().lines().collect();
    assert_eq!(lines3.len(), 4);
    assert_eq!(
        json::parse(lines3[0]).unwrap().as_array().unwrap(),
        &vec![
            JsonValue::String("id".into()),
            JsonValue::String("label".into()),
            JsonValue::String("score".into()),
        ]
    );
    assert_eq!(
        json::parse(lines3[1]).unwrap().as_array().unwrap()[0].as_str(),
        Some("Int64")
    );
    let obj3_0 = json::parse(lines3[2]).unwrap();
    assert_eq!(obj3_0.get("id"), Some(&JsonValue::String("1".into())));
    assert_eq!(obj3_0.get("label"), Some(&JsonValue::String("alpha\tbeta".into())));

    // 4. `FORMAT TabSeparatedWithNames`
    let q4 = "SELECT id, label, note FROM fmt_tbl ORDER BY id ASC FORMAT TabSeparatedWithNames";
    let r4 = send_raw_http(&srv.addr, "POST", "/", &[], q4.as_bytes());
    assert_eq!(r4.status, 200);
    assert_standard_ch_headers(&r4, "TabSeparatedWithNames");
    let lines4: Vec<&str> = std::str::from_utf8(&r4.body).unwrap().lines().collect();
    assert_eq!(lines4.len(), 3);
    assert_eq!(lines4[0], "id\tlabel\tnote");
    assert_eq!(lines4[1], "1\talpha\\tbeta\tok");
    assert_eq!(lines4[2], "2\tgamma\\\\delta\t\\N");

    // 5. `FORMAT TabSeparatedWithNamesAndTypes`
    let q5 = "SELECT id, label, score FROM fmt_tbl ORDER BY id ASC FORMAT TabSeparatedWithNamesAndTypes";
    let r5 = send_raw_http(&srv.addr, "POST", "/", &[], q5.as_bytes());
    assert_eq!(r5.status, 200);
    assert_standard_ch_headers(&r5, "TabSeparatedWithNamesAndTypes");
    let lines5: Vec<&str> = std::str::from_utf8(&r5.body).unwrap().lines().collect();
    assert_eq!(lines5.len(), 4);
    assert_eq!(lines5[0], "id\tlabel\tscore");
    assert_eq!(lines5[1], "Int64\tString\tFloat64");
    assert_eq!(lines5[2], "1\talpha\\tbeta\t1.5");
    assert_eq!(lines5[3], "2\tgamma\\\\delta\t2.25");

    // 6. 0-row schema headers preserved for `*WithNames*` formats!
    let r_empty = send_raw_http(
        &srv.addr,
        "POST",
        "/",
        &[],
        b"SELECT id, score FROM fmt_tbl WHERE 1 = 0 FORMAT TabSeparatedWithNamesAndTypes",
    );
    assert_eq!(r_empty.status, 200);
    let empty_lines: Vec<&str> = std::str::from_utf8(&r_empty.body).unwrap().lines().collect();
    assert_eq!(empty_lines, vec!["id\tscore", "Int64\tFloat64"]);

    // 7. Parenthesized expression immediately preceding `FORMAT` is preserved intact!
    let r_paren = send_raw_http(
        &srv.addr,
        "POST",
        "/",
        &[],
        b"SELECT id FROM fmt_tbl WHERE (id = 1) FORMAT JSONCompactEachRow",
    );
    assert_eq!(
        r_paren.status,
        200,
        "parenthesized WHERE before FORMAT failed: {}",
        String::from_utf8_lossy(&r_paren.body)
    );
    assert_eq!(String::from_utf8_lossy(&r_paren.body).trim(), "[\"1\"]");

    srv.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// TEST 3: Standard `X-ClickHouse-*` Headers & `X-ClickHouse-Exception-Code` Coverage
// ============================================================================

#[test]
fn test_03_clickhouse_http_headers_and_exception_codes() {
    let dir = temp_dir("ch_headers_exceptions");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["sk-hdr-admin".into()];
    let db = TrajectDb::open(cfg).unwrap();
    db.create_role(make_role("ro_hdr", "sk-hdr-ro", false, false))
        .unwrap();

    let mut hcfg = HttpServerConfig::new("127.0.0.1:0");
    hcfg.workers = 4;
    let srv = spawn_server_with_config(db.clone(), hcfg).unwrap();

    // 1. Caller-supplied `?query_id=` echoed verbatim
    let r_qid_param = send_raw_http(
        &srv.addr,
        "GET",
        "/?query=SELECT+1&query_id=my-client_qid:001&default_format=JSON",
        &[("X-ClickHouse-Key", "sk-hdr-admin")],
        &[],
    );
    assert_eq!(r_qid_param.status, 200);
    assert_standard_ch_headers(&r_qid_param, "JSON");
    assert_eq!(
        r_qid_param
            .headers
            .get("x-clickhouse-query-id")
            .map(String::as_str),
        Some("my-client_qid:001")
    );
    let sum_sel = json::parse(r_qid_param.headers.get("x-clickhouse-summary").unwrap()).unwrap();
    assert_eq!(sum_sel.get("result_rows").and_then(|v| v.as_str()), Some("1"));
    assert_eq!(
        sum_sel.get("result_bytes").and_then(|v| v.as_str()),
        Some(r_qid_param.body.len().to_string().as_str())
    );

    // 2. Caller-supplied `X-ClickHouse-Query-Id` header echoed verbatim
    let r_qid_hdr = send_raw_http(
        &srv.addr,
        "POST",
        "/",
        &[
            ("X-ClickHouse-Key", "sk-hdr-admin"),
            ("X-ClickHouse-Query-Id", "hdr-qid-99"),
        ],
        b"SELECT 1 FORMAT JSONEachRow",
    );
    assert_eq!(r_qid_hdr.status, 200);
    assert_standard_ch_headers(&r_qid_hdr, "JSONEachRow");
    assert_eq!(
        r_qid_hdr
            .headers
            .get("x-clickhouse-query-id")
            .map(String::as_str),
        Some("hdr-qid-99")
    );

    // 3. Auto-generated unique `X-ClickHouse-Query-Id` when omitted
    let r_auto1 = send_raw_http(
        &srv.addr,
        "POST",
        "/",
        &[("X-ClickHouse-Key", "sk-hdr-admin")],
        b"SELECT 1",
    );
    let r_auto2 = send_raw_http(
        &srv.addr,
        "POST",
        "/",
        &[("X-ClickHouse-Key", "sk-hdr-admin")],
        b"SELECT 1",
    );
    assert_eq!(r_auto1.status, 200);
    assert_eq!(r_auto2.status, 200);
    assert_ne!(
        r_auto1.headers.get("x-clickhouse-query-id"),
        r_auto2.headers.get("x-clickhouse-query-id"),
        "generated X-ClickHouse-Query-Id must be unique per request"
    );

    // 4. CRLF header-input validation attempt in `?query_id=` MUST be neutralized!
    let r_crlf = send_raw_http(
        &srv.addr,
        "GET",
        "/?query=SELECT+1&query_id=ok%0D%0AX-Injected:%20pwn",
        &[("X-ClickHouse-Key", "sk-hdr-admin")],
        &[],
    );
    assert_eq!(r_crlf.status, 200);
    assert!(
        !r_crlf.headers.contains_key("x-injected"),
        "CRLF injection in query_id MUST NOT inject HTTP headers!"
    );

    // 5. Exception codes across 401 (516), 403 (497), 400 param (456), 400 syntax (62), 400/404 missing table (60)
    let r_401 = send_raw_http(
        &srv.addr,
        "POST",
        "/",
        &[("X-ClickHouse-Key", "wrong-key")],
        b"SELECT 1",
    );
    assert_eq!(r_401.status, 401);
    assert_standard_ch_headers(&r_401, "TabSeparated");
    assert_eq!(
        r_401
            .headers
            .get("x-clickhouse-exception-code")
            .map(String::as_str),
        Some("516")
    );

    let r_403 = send_raw_http(
        &srv.addr,
        "POST",
        "/",
        &[("X-ClickHouse-Key", "sk-hdr-ro")],
        b"INSERT INTO spans FORMAT JSONEachRow {\"name\":\"denied\"}",
    );
    assert_eq!(r_403.status, 403);
    assert_standard_ch_headers(&r_403, "JSONEachRow");
    assert_eq!(
        r_403
            .headers
            .get("x-clickhouse-exception-code")
            .map(String::as_str),
        Some("497")
    );

    let r_456 = send_raw_http(
        &srv.addr,
        "POST",
        "/",
        &[("X-ClickHouse-Key", "sk-hdr-admin")],
        b"SELECT {missing_param:String}",
    );
    assert_eq!(r_456.status, 400);
    assert_standard_ch_headers(&r_456, "TabSeparated");
    assert_eq!(
        r_456
            .headers
            .get("x-clickhouse-exception-code")
            .map(String::as_str),
        Some("456")
    );

    let r_62 = send_raw_http(
        &srv.addr,
        "POST",
        "/",
        &[("X-ClickHouse-Key", "sk-hdr-admin")],
        b"SELEC BROKEN SYNTAX !!!",
    );
    assert_eq!(r_62.status, 400);
    assert_standard_ch_headers(&r_62, "TabSeparated");
    assert_eq!(
        r_62.headers
            .get("x-clickhouse-exception-code")
            .map(String::as_str),
        Some("62")
    );

    let r_60_ins = send_raw_http(
        &srv.addr,
        "POST",
        "/",
        &[("X-ClickHouse-Key", "sk-hdr-admin")],
        b"INSERT INTO ghost_table_xyz FORMAT JSONEachRow {\"id\":1}",
    );
    assert_eq!(r_60_ins.status, 400);
    assert_standard_ch_headers(&r_60_ins, "JSONEachRow");
    assert_eq!(
        r_60_ins
            .headers
            .get("x-clickhouse-exception-code")
            .map(String::as_str),
        Some("60")
    );

    let r_60_sel = send_raw_http(
        &srv.addr,
        "POST",
        "/",
        &[("X-ClickHouse-Key", "sk-hdr-admin")],
        b"SELECT * FROM ghost_table_xyz",
    );
    assert_eq!(r_60_sel.status, 404);
    assert_standard_ch_headers(&r_60_sel, "TabSeparated");
    assert_eq!(
        r_60_sel
            .headers
            .get("x-clickhouse-exception-code")
            .map(String::as_str),
        Some("60")
    );

    srv.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// TEST 4: `?user=&password=` Auth (Zero Audit Leak!), `?database=` / `X-ClickHouse-Database`,
//         & Hardened Parameter Substitution (`['a, b', 'it\'s']`, `[]`, `\'`, `{ name : Type }`)
// ============================================================================

#[test]
fn test_04_clickhouse_http_query_auth_database_context_and_param_hardening() {
    let dir = temp_dir("auth_db_params");
    let admin_secret = "sk-super-secret-admin-pass-98765";
    let ro_secret = "sk-super-secret-ro-pass-54321";
    let bad_secret = "sk-wrong-secret-pass-00000";

    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec![admin_secret.into()];
    let db = TrajectDb::open(cfg).unwrap();
    db.create_role(make_role("ro_query", ro_secret, false, false))
        .unwrap();

    let mut hcfg = HttpServerConfig::new("127.0.0.1:0");
    hcfg.workers = 4;
    let srv = spawn_server_with_config(db.clone(), hcfg).unwrap();

    // 1. Valid `?user=default&password=<admin_secret>` (both GET and POST)
    let r_ok_get = send_raw_http(
        &srv.addr,
        "GET",
        &format!("/?query=SELECT+1&user=default&password={admin_secret}"),
        &[],
        &[],
    );
    assert_eq!(
        r_ok_get.status,
        200,
        "?user=&password= GET failed: {}",
        String::from_utf8_lossy(&r_ok_get.body)
    );
    assert_eq!(String::from_utf8_lossy(&r_ok_get.body), "1\n");

    // Valid `?user=<admin_secret>` (user-only key when password omitted/empty)
    let r_ok_user = send_raw_http(
        &srv.addr,
        "POST",
        &format!("/?user={admin_secret}"),
        &[],
        b"SELECT 1",
    );
    assert_eq!(r_ok_user.status, 200);

    // Invalid `?user=default&password=<bad_secret>` -> 401 + Exception-Code: 516
    let r_bad = send_raw_http(
        &srv.addr,
        "POST",
        &format!("/?user=default&password={bad_secret}"),
        &[],
        b"SELECT 1",
    );
    assert_eq!(r_bad.status, 401);
    assert_eq!(
        r_bad
            .headers
            .get("x-clickhouse-exception-code")
            .map(String::as_str),
        Some("516")
    );

    // Read-only `?user=ro_query&password=<ro_secret>` can SELECT (200) but CANNOT INSERT (403 / 497)
    let r_ro_sel = send_raw_http(
        &srv.addr,
        "POST",
        &format!("/?user=ro_query&password={ro_secret}"),
        &[],
        b"SELECT 1",
    );
    assert_eq!(r_ro_sel.status, 200);
    let r_ro_ins = send_raw_http(
        &srv.addr,
        "POST",
        &format!("/?user=ro_query&password={ro_secret}"),
        &[],
        b"INSERT INTO spans FORMAT JSONEachRow {\"name\":\"blocked\"}",
    );
    assert_eq!(r_ro_ins.status, 403);
    assert_eq!(
        r_ro_ins
            .headers
            .get("x-clickhouse-exception-code")
            .map(String::as_str),
        Some("497")
    );

    // Header credential MUST take precedence over `?password=`!
    let r_hdr_wins = send_raw_http(
        &srv.addr,
        "POST",
        &format!("/?user=default&password={bad_secret}"),
        &[("X-ClickHouse-Key", admin_secret)],
        b"SELECT 1",
    );
    assert_eq!(
        r_hdr_wins.status, 200,
        "header credential must take precedence over query ?password="
    );

    // Verify ZERO raw passwords ever leaked into SIEM audit logs!
    let audit_entries = db.audit_logger().query_logs(1000, None).unwrap();
    assert!(!audit_entries.is_empty(), "expected SIEM auth audit events");
    for entry in &audit_entries {
        let serialized = format!(
            "{}|{}|{}|{}|{}|{}",
            entry.actor, entry.role, entry.tenant, entry.action, entry.resource, entry.outcome
        );
        for secret in [admin_secret, ro_secret, bad_secret, "password="] {
            assert!(
                !serialized.contains(secret),
                "SIEM audit log leaked secret '{secret}': {serialized}"
            );
        }
    }
    let verify_rep = db.audit_logger().verify_chain().unwrap();
    assert!(verify_rep.valid, "SIEM audit chain must remain valid");

    // 2. `?database=` and `X-ClickHouse-Database` context!
    let r_mkdb = send_raw_http(
        &srv.addr,
        "POST",
        "/",
        &[("X-ClickHouse-Key", admin_secret)],
        b"CREATE DATABASE analytics",
    );
    assert_eq!(
        r_mkdb.status,
        200,
        "CREATE DATABASE analytics failed: {}",
        String::from_utf8_lossy(&r_mkdb.body)
    );

    // `SELECT currentDatabase()` with `?database=analytics`
    let r_cur_db = send_raw_http(
        &srv.addr,
        "POST",
        "/?database=analytics",
        &[("X-ClickHouse-Key", admin_secret)],
        b"SELECT currentDatabase()",
    );
    assert_eq!(r_cur_db.status, 200);
    assert_eq!(String::from_utf8_lossy(&r_cur_db.body), "analytics\n");

    // `SELECT database()` with `X-ClickHouse-Database: analytics`
    let r_hdr_db = send_raw_http(
        &srv.addr,
        "POST",
        "/",
        &[
            ("X-ClickHouse-Key", admin_secret),
            ("X-ClickHouse-Database", "analytics"),
        ],
        b"SELECT database()",
    );
    assert_eq!(r_hdr_db.status, 200);
    assert_eq!(String::from_utf8_lossy(&r_hdr_db.body), "analytics\n");

    // `CREATE TABLE` under `X-ClickHouse-Database: analytics` registers table in `analytics` DB!
    let r_ct_db = send_raw_http(
        &srv.addr,
        "POST",
        "/",
        &[
            ("X-ClickHouse-Key", admin_secret),
            ("X-ClickHouse-Database", "analytics"),
        ],
        b"CREATE TABLE db_scoped_tbl (id Int64, tag String, note String, price Float64) ENGINE = MergeTree ORDER BY id",
    );
    assert_eq!(
        r_ct_db.status,
        200,
        "CREATE TABLE under X-ClickHouse-Database failed: {}",
        String::from_utf8_lossy(&r_ct_db.body)
    );

    // `SELECT name FROM system.tables WHERE database = currentDatabase()` under `X-ClickHouse-Database: analytics`!
    let r_sys_db = send_raw_http(
        &srv.addr,
        "POST",
        "/",
        &[
            ("X-ClickHouse-Key", admin_secret),
            ("X-ClickHouse-Database", "analytics"),
        ],
        b"SELECT name FROM system.tables WHERE database = currentDatabase()",
    );
    assert_eq!(r_sys_db.status, 200);
    assert_eq!(String::from_utf8_lossy(&r_sys_db.body), "db_scoped_tbl\n");

    // `SHOW TABLES` under `?database=analytics` lists ONLY `analytics` tables!
    let r_show_db = send_raw_http(
        &srv.addr,
        "POST",
        "/?database=analytics",
        &[("X-ClickHouse-Key", admin_secret)],
        b"SHOW TABLES",
    );
    assert_eq!(r_show_db.status, 200);
    assert_eq!(String::from_utf8_lossy(&r_show_db.body), "db_scoped_tbl\n");

    // Invalid database name -> 400 / Code 81; non-existent database -> 404 / Code 81!
    let r_bad_db = send_raw_http(
        &srv.addr,
        "POST",
        "/?database=bad%3BDROP",
        &[("X-ClickHouse-Key", admin_secret)],
        b"SELECT 1",
    );
    assert_eq!(r_bad_db.status, 400);
    assert_eq!(
        r_bad_db
            .headers
            .get("x-clickhouse-exception-code")
            .map(String::as_str),
        Some("81")
    );
    let r_miss_db = send_raw_http(
        &srv.addr,
        "POST",
        "/?database=does_not_exist_db",
        &[("X-ClickHouse-Key", admin_secret)],
        b"SELECT 1",
    );
    assert_eq!(r_miss_db.status, 404);
    assert_eq!(
        r_miss_db
            .headers
            .get("x-clickhouse-exception-code")
            .map(String::as_str),
        Some("81")
    );

    // 3. Hardened Parameter Substitution: single-quoted `Array(String)` (`['a, b', 'it\'s', 'c''d']`),
    //    empty `[]`, `\'` escapes inside SQL string literals, and whitespace inside `{ name : Type }`!
    let seed = concat!(
        "INSERT INTO db_scoped_tbl FORMAT JSONEachRow\n",
        "{\"id\":1,\"tag\":\"a, b\",\"note\":\"match1\",\"price\":10.25}\n",
        "{\"id\":2,\"tag\":\"it's\",\"note\":\"match2\",\"price\":20.50}\n",
        "{\"id\":3,\"tag\":\"c'd\",\"note\":\"match3\",\"price\":30.75}\n",
        "{\"id\":4,\"tag\":\"other\",\"note\":\"skip\",\"price\":99.99}\n",
        "{\"id\":5,\"tag\":\"a, b\",\"note\":\"it's { name : String }\",\"price\":15.00}\n",
    );
    let r_seed = send_raw_http(
        &srv.addr,
        "POST",
        "/?database=analytics",
        &[("X-ClickHouse-Key", admin_secret)],
        seed.as_bytes(),
    );
    assert_eq!(r_seed.status, 200);

    let tags_param = url_encode_component("['a, b', 'it\\'s', 'c''d']");
    let name_param = url_encode_component("match2");
    let price_param = url_encode_component("30.75");
    let q_params = "SELECT id, tag FROM db_scoped_tbl \
                    WHERE tag IN { tags : Array(String) } \
                    AND price <= { max_price : Decimal(10, 2) } \
                    AND note != 'it\\'s { name : String }' \
                    AND note != { name : String } \
                    ORDER BY id ASC FORMAT JSONCompactEachRow";
    let r_sub = send_raw_http(
        &srv.addr,
        "POST",
        &format!(
            "/?database=analytics&param_tags={tags_param}&param_name={name_param}&param_max_price={price_param}"
        ),
        &[("X-ClickHouse-Key", admin_secret)],
        q_params.as_bytes(),
    );
    assert_eq!(
        r_sub.status,
        200,
        "parameterized query failed: {}",
        String::from_utf8_lossy(&r_sub.body)
    );
    let sub_lines: Vec<&str> = std::str::from_utf8(&r_sub.body).unwrap().lines().collect();
    assert_eq!(
        sub_lines.len(),
        2,
        "expected id 1 ('a, b') and id 3 ('c'd'), excluding id 2 ('match2') and id 4: {sub_lines:?}"
    );
    assert_eq!(
        json::parse(sub_lines[0]).unwrap().as_array().unwrap(),
        &vec![JsonValue::String("1".into()), JsonValue::String("a, b".into())]
    );
    assert_eq!(
        json::parse(sub_lines[1]).unwrap().as_array().unwrap(),
        &vec![JsonValue::String("3".into()), JsonValue::String("c'd".into())]
    );

    // Empty `[]` array parameter
    let empty_param = url_encode_component("[]");
    let r_empty_arr = send_raw_http(
        &srv.addr,
        "POST",
        &format!("/?database=analytics&param_empty={empty_param}"),
        &[("X-ClickHouse-Key", admin_secret)],
        b"SELECT id FROM db_scoped_tbl WHERE tag IN { empty : Array(String) } FORMAT JSONCompactEachRow",
    );
    assert_eq!(
        r_empty_arr.status,
        200,
        "empty Array(String) param failed: {}",
        String::from_utf8_lossy(&r_empty_arr.body)
    );
    assert!(r_empty_arr.body.is_empty(), "IN () must match 0 rows");

    // Decimal SQLi attempt MUST fail with 400 + Exception-Code: 456!
    let bad_dec = url_encode_component("1.0 OR 1=1");
    let r_bad_dec = send_raw_http(
        &srv.addr,
        "POST",
        &format!("/?param_p={bad_dec}"),
        &[("X-ClickHouse-Key", admin_secret)],
        b"SELECT { p : Decimal(10, 2) }",
    );
    assert_eq!(r_bad_dec.status, 400);
    assert_eq!(
        r_bad_dec
            .headers
            .get("x-clickhouse-exception-code")
            .map(String::as_str),
        Some("456")
    );

    srv.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// TEST 5: Live `Content-Encoding: gzip` OTLP/HTTP `/v1/traces` Ingest, Zip-Bomb 413,
//         & Direct In-Process `handle_request` Decompression Parity
// ============================================================================

#[test]
fn test_05_otlp_http_gzip_ingest_zip_bomb_413_and_direct_handler() {
    let dir = temp_dir("otlp_gzip_413");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let mut hcfg = HttpServerConfig::new("127.0.0.1:0");
    hcfg.workers = 4;
    let srv = spawn_server_with_config(db.clone(), hcfg).unwrap();

    // 1. Live HTTP TCP `Content-Encoding: gzip` OTLP/HTTP `POST /v1/traces`
    let otlp_live = r#"{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"wave2b-otlp"}}]},"scopeSpans":[{"spans":[{"traceId":"aa02030405060708090a0b0c0d0e0f10","spanId":"bb12131415161718","name":"live_gzip_otlp_span","startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000000050000000","attributes":[{"key":"gen_ai.request.model","value":{"stringValue":"claude-sonnet-4"}}]}]}]}]}"#;
    let gz_live = gzip_compress(otlp_live.as_bytes());
    let r_live = send_raw_http(
        &srv.addr,
        "POST",
        "/v1/traces",
        &[
            ("Content-Type", "application/json"),
            ("Content-Encoding", "gzip"),
        ],
        &gz_live,
    );
    assert_eq!(
        r_live.status,
        200,
        "live gzip OTLP/HTTP failed: {}",
        String::from_utf8_lossy(&r_live.body)
    );
    assert!(String::from_utf8_lossy(&r_live.body).contains("\"acceptedSpans\":1"));

    // 2. Live HTTP TCP gzip oversized compressed payload (> 64 MiB uncompressed from ~65 KiB gzip!) -> 413 Payload Too Large!
    let bomb_raw = vec![0u8; MAX_DECOMPRESSED_HTTP_BODY_BYTES + 1024 * 1024];
    let mut bomb_enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    bomb_enc.write_all(&bomb_raw).unwrap();
    let bomb_gz = bomb_enc.finish().unwrap();
    drop(bomb_raw);
    assert!(
        bomb_gz.len() < 256 * 1024,
        "gzip zip-bomb should be compact on the wire (got {} bytes)",
        bomb_gz.len()
    );
    let r_bomb_live = send_raw_http(
        &srv.addr,
        "POST",
        "/v1/traces",
        &[
            ("Content-Type", "application/json"),
            ("Content-Encoding", "gzip"),
        ],
        &bomb_gz,
    );
    assert_eq!(
        r_bomb_live.status,
        413,
        "live gzip OTLP zip-bomb MUST return 413, got {} ({})",
        r_bomb_live.status,
        String::from_utf8_lossy(&r_bomb_live.body)
    );

    // 3. Direct in-process `handle_request(&db, &req)` with `Content-Encoding: gzip` on `/v1/traces`!
    let otlp_direct = r#"{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"wave2b-direct"}}]},"scopeSpans":[{"spans":[{"traceId":"cc02030405060708090a0b0c0d0e0f10","spanId":"dd12131415161718","name":"direct_gzip_otlp_span","startTimeUnixNano":"1700000001000000000","endTimeUnixNano":"1700000001050000000","attributes":[{"key":"gen_ai.request.model","value":{"stringValue":"gpt-5-mini"}}]}]}]}]}"#;
    let gz_direct = gzip_compress(otlp_direct.as_bytes());
    let mut direct_hdrs = HashMap::new();
    direct_hdrs.insert("content-type".into(), "application/json".into());
    direct_hdrs.insert("content-encoding".into(), "gzip".into());
    let r_direct = handle_request(
        &db,
        &HttpRequest {
            method: "POST".into(),
            path: "/v1/traces".into(),
            query: String::new(),
            headers: direct_hdrs,
            body: gz_direct,
        },
    );
    assert_eq!(
        r_direct.status,
        200,
        "direct handle_request gzip OTLP failed: {}",
        String::from_utf8_lossy(&r_direct.body)
    );

    // 4. Direct in-process `handle_request(&db, &req)` oversized compressed payload -> 413 & unknown encoding -> 415!
    let mut bomb_hdrs = HashMap::new();
    bomb_hdrs.insert("content-type".into(), "application/json".into());
    bomb_hdrs.insert("content-encoding".into(), "gzip".into());
    let r_bomb_direct = handle_request(
        &db,
        &HttpRequest {
            method: "POST".into(),
            path: "/v1/traces".into(),
            query: String::new(),
            headers: bomb_hdrs,
            body: bomb_gz,
        },
    );
    assert_eq!(r_bomb_direct.status, 413);

    let mut bad_enc_hdrs = HashMap::new();
    bad_enc_hdrs.insert("content-type".into(), "application/json".into());
    bad_enc_hdrs.insert("content-encoding".into(), "br".into());
    let r_br_direct = handle_request(
        &db,
        &HttpRequest {
            method: "POST".into(),
            path: "/v1/traces".into(),
            query: String::new(),
            headers: bad_enc_hdrs,
            body: b"{}".to_vec(),
        },
    );
    assert_eq!(r_br_direct.status, 415);

    // Verify both spans are queryable via ClickHouse HTTP!
    let r_q = send_raw_http(
        &srv.addr,
        "POST",
        "/",
        &[],
        b"SELECT name, model FROM spans ORDER BY name ASC FORMAT JSONCompactEachRow",
    );
    assert_eq!(r_q.status, 200);
    let q_text = String::from_utf8_lossy(&r_q.body);
    assert!(q_text.contains("live_gzip_otlp_span") && q_text.contains("claude-sonnet-4"));
    assert!(q_text.contains("direct_gzip_otlp_span") && q_text.contains("gpt-5-mini"));

    srv.stop();
    let _ = std::fs::remove_dir_all(&dir);
}
