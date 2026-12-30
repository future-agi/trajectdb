//! Regression tests for ClickHouse `readonly=1` and `readonly=2` enforcement across
//! single-node HTTP, distributed coordinator HTTP, session settings, inline `SETTINGS`,
//! default HTTP `GET` read-only enforcement, and ClickHouse Native TCP.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::time::Duration;

use trajectdb::cluster::coordinator::spawn_coordinator;
use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::model::ids::SpanId;
use trajectdb::server::clickhouse_tcp::{
    read_ch_string, read_varint, spawn_clickhouse_tcp_server, write_ch_string, write_varint,
    SERVER_TCP_PROTOCOL_VERSION,
};
use trajectdb::server::http::spawn_server;
use trajectdb::{DbConfig, TrajectDb};

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_temp_dir(tag: &str) -> TempDirGuard {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_ch_ro_{}_{}",
        tag,
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    TempDirGuard(dir)
}

struct HttpResp {
    status: u16,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

impl HttpResp {
    fn body_str(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

fn decode_chunked_body(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_end]).unwrap_or("");
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        pos += rel_end + 2;
        if chunk_len == 0 {
            break;
        }
        let end = (pos + chunk_len).min(raw.len());
        out.extend_from_slice(&raw[pos..end]);
        pos = end;
        if raw[pos..].starts_with(b"\r\n") {
            pos += 2;
        }
    }
    out
}

fn http_call(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> HttpResp {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    if !body.is_empty() {
        stream.write_all(body).unwrap();
    }
    stream.flush().unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http header split");
    let head_str = String::from_utf8_lossy(&raw[..split]);
    let mut lines = head_str.lines();
    let status: u16 = lines
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut resp_headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            resp_headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let raw_body = &raw[split + 4..];
    let decoded_body = if resp_headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        decode_chunked_body(raw_body)
    } else {
        raw_body.to_vec()
    };
    HttpResp {
        status,
        headers: resp_headers,
        body: decoded_body,
    }
}

fn assert_ch_readonly_164(resp: &HttpResp, label: &str) {
    let body = resp.body_str();
    assert_eq!(
        resp.status, 403,
        "{label}: expected HTTP 403, got {} with headers {:?} and body: {body}",
        resp.status, resp.headers
    );
    assert_eq!(
        resp.headers
            .get("x-clickhouse-exception-code")
            .map(String::as_str),
        Some("164"),
        "{label}: expected X-ClickHouse-Exception-Code: 164, got {:?}, body: {body}",
        resp.headers
    );
    assert!(
        body.contains("Code: 164") && body.contains("READONLY"),
        "{label}: expected body with Code: 164 and READONLY, got: {body}"
    );
}

#[test]
fn clickhouse_http_readonly_1_blocks_all_mutations_and_allows_reads() {
    let dir = make_temp_dir("single_ro1");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
    let srv = spawn_server(db, "127.0.0.1:0", 4).expect("spawn http");
    let addr = srv.addr.clone();

    let r_create = http_call(
        &addr,
        "POST",
        "/",
        &[],
        b"CREATE TABLE ro_items (id Int64, label String) ENGINE = MergeTree() ORDER BY id",
    );
    assert_eq!(r_create.status, 200, "seed create: {}", r_create.body_str());

    let r_seed = http_call(
        &addr,
        "POST",
        "/",
        &[],
        b"INSERT INTO ro_items VALUES (1, 'keep'), (2, 'stay')",
    );
    assert_eq!(r_seed.status, 200, "seed insert: {}", r_seed.body_str());

    // All mutations, DDL, admin statements, SET statements, and multi-statement/SETTINGS circumvention
    // MUST be rejected under readonly=1 with HTTP 403 + ClickHouse error code 164 (READONLY).
    type BlockedCase<'a> = (&'a str, &'a str, &'a str, &'a [(&'a str, &'a str)], &'a [u8]);
    let blocked_cases: &[BlockedCase<'_>] = &[
        (
            "insert_values",
            "POST",
            "/?readonly=1",
            &[],
            b"INSERT INTO ro_items VALUES (3, 'bad')",
        ),
        (
            "insert_jsoneachrow",
            "POST",
            "/?readonly=1",
            &[],
            b"INSERT INTO ro_items FORMAT JSONEachRow\n{\"id\":4,\"label\":\"ndjson\"}\n",
        ),
        (
            "insert_jsoneachrow_query_param",
            "POST",
            "/?readonly=1&query=INSERT%20INTO%20ro_items%20FORMAT%20JSONEachRow",
            &[],
            b"{\"id\":4,\"label\":\"ndjson\"}\n",
        ),
        (
            "insert_native_query_param",
            "POST",
            "/?readonly=1&query=INSERT%20INTO%20ro_items%20FORMAT%20Native",
            &[],
            b"\x01\x01\x00\x00",
        ),
        (
            "insert_native_body",
            "POST",
            "/?readonly=1",
            &[],
            b"INSERT INTO ro_items FORMAT Native\n\x01\x01\x00\x00",
        ),
        (
            "alter_delete",
            "POST",
            "/?readonly=1",
            &[],
            b"ALTER TABLE ro_items DELETE WHERE id = 1",
        ),
        (
            "alter_update",
            "POST",
            "/?readonly=1",
            &[],
            b"ALTER TABLE ro_items UPDATE label = 'hacked' WHERE id = 1",
        ),
        (
            "alter_add_column",
            "POST",
            "/?readonly=1",
            &[],
            b"ALTER TABLE ro_items ADD COLUMN extra String",
        ),
        (
            "create_table",
            "POST",
            "/?readonly=1",
            &[],
            b"CREATE TABLE ro_evil (id Int64) ENGINE = MergeTree() ORDER BY id",
        ),
        (
            "drop_table",
            "POST",
            "/?readonly=1",
            &[],
            b"DROP TABLE ro_items",
        ),
        (
            "truncate_table",
            "POST",
            "/?readonly=1",
            &[],
            b"TRUNCATE TABLE ro_items",
        ),
        (
            "rename_table",
            "POST",
            "/?readonly=1",
            &[],
            b"RENAME TABLE ro_items TO ro_renamed",
        ),
        (
            "delete_from",
            "POST",
            "/?readonly=1",
            &[],
            b"DELETE FROM ro_items WHERE id = 1",
        ),
        (
            "update_table",
            "POST",
            "/?readonly=1",
            &[],
            b"UPDATE ro_items SET label = 'hacked' WHERE id = 1",
        ),
        (
            "optimize_table",
            "POST",
            "/?readonly=1",
            &[],
            b"OPTIMIZE TABLE ro_items",
        ),
        (
            "detach_table",
            "POST",
            "/?readonly=1",
            &[],
            b"DETACH TABLE ro_items",
        ),
        (
            "attach_table",
            "POST",
            "/?readonly=1",
            &[],
            b"ATTACH TABLE ro_items",
        ),
        (
            "system_stmt",
            "POST",
            "/?readonly=1",
            &[],
            b"SYSTEM FLUSH LOGS",
        ),
        (
            "grant_stmt",
            "POST",
            "/?readonly=1",
            &[],
            b"GRANT SELECT ON ro_items TO analyst",
        ),
        (
            "revoke_stmt",
            "POST",
            "/?readonly=1",
            &[],
            b"REVOKE SELECT ON ro_items FROM analyst",
        ),
        (
            "set_readonly_zero",
            "POST",
            "/?readonly=1",
            &[],
            b"SET readonly = 0",
        ),
        (
            "set_max_threads",
            "POST",
            "/?readonly=1",
            &[],
            b"SET max_threads = 2",
        ),
        (
            "set_role_none",
            "POST",
            "/?readonly=1",
            &[],
            b"SET ROLE NONE",
        ),
        (
            "multi_stmt_select_drop",
            "POST",
            "/?readonly=1",
            &[],
            b"SELECT 1; DROP TABLE ro_items",
        ),
        (
            "multi_stmt_set_insert",
            "POST",
            "/?readonly=1",
            &[],
            b"SET readonly = 0; INSERT INTO ro_items VALUES (5, 'multi')",
        ),
        (
            "inline_settings_downgrade",
            "POST",
            "/?readonly=1",
            &[],
            b"SELECT 1 SETTINGS readonly = 0",
        ),
        (
            "inline_settings_modify_under_ro1",
            "POST",
            "/?readonly=1",
            &[],
            b"SELECT 1 SETTINGS max_threads = 2",
        ),
        (
            "inline_settings_readonly_on_insert",
            "POST",
            "/",
            &[],
            b"INSERT INTO ro_items VALUES (6, 'inline') SETTINGS readonly = 1",
        ),
        (
            "inline_settings_readonly_on_ndjson_insert",
            "POST",
            "/",
            &[],
            b"INSERT INTO ro_items SETTINGS readonly = 1 FORMAT JSONEachRow\n{\"id\":7,\"label\":\"inline_ndjson\"}\n",
        ),
        (
            "explain_insert",
            "POST",
            "/?readonly=1",
            &[],
            b"EXPLAIN INSERT INTO ro_items VALUES (8, 'exp')",
        ),
        (
            "commented_insert",
            "POST",
            "/?readonly=1",
            &[],
            b"/* comment */ INSERT INTO ro_items VALUES (9, 'cmt')",
        ),
        (
            "get_drop_with_readonly_1",
            "GET",
            "/?readonly=1&query=DROP%20TABLE%20ro_items",
            &[],
            b"",
        ),
        (
            "uppercase_readonly_param",
            "POST",
            "/?READONLY=1",
            &[],
            b"INSERT INTO ro_items VALUES (10, 'upper')",
        ),
        (
            "param_pollution_downgrade",
            "POST",
            "/?readonly=1&readonly=0",
            &[],
            b"INSERT INTO ro_items VALUES (11, 'hpp')",
        ),
        (
            "header_x_clickhouse_readonly",
            "POST",
            "/",
            &[("X-ClickHouse-Readonly", "1")],
            b"INSERT INTO ro_items VALUES (12, 'hdr')",
        ),
    ];

    for (label, method, path, hdrs, body) in blocked_cases {
        let resp = http_call(&addr, method, path, hdrs, body);
        assert_ch_readonly_164(&resp, label);
    }

    // Control header `X-TrajectDB-Read-Only: 1` (without ClickHouse `readonly=1|2`) still refuses
    // writes with HTTP 403 and preserves ACCESS_DENIED (497) control semantics.
    let ctrl_hdr = http_call(
        &addr,
        "POST",
        "/",
        &[("X-TrajectDB-Read-Only", "1")],
        b"INSERT INTO ro_items VALUES (13, 'tdb_hdr')",
    );
    assert_eq!(ctrl_hdr.status, 403, "X-TrajectDB-Read-Only control: {}", ctrl_hdr.body_str());
    assert_eq!(
        ctrl_hdr
            .headers
            .get("x-clickhouse-exception-code")
            .map(String::as_str),
        Some("497"),
        "X-TrajectDB-Read-Only control must keep code 497: {:?}",
        ctrl_hdr.headers
    );

    // Default HTTP GET without readonly must also never execute mutations (405).
    let get_mut = http_call(&addr, "GET", "/?query=DROP%20TABLE%20ro_items", &[], b"");
    assert_eq!(
        get_mut.status, 405,
        "default GET mutation must return 405: {}",
        get_mut.body_str()
    );

    // Allowed read queries MUST succeed under readonly=1.
    let r_sel = http_call(
        &addr,
        "POST",
        "/?readonly=1",
        &[],
        b"SELECT id, label FROM ro_items ORDER BY id",
    );
    assert_eq!(r_sel.status, 200, "SELECT under readonly=1: {}", r_sel.body_str());
    assert_eq!(r_sel.body_str(), "1\tkeep\n2\tstay\n");

    let r_cte = http_call(
        &addr,
        "POST",
        "/?readonly=1",
        &[],
        b"WITH cte AS (SELECT id FROM ro_items) SELECT count() FROM cte",
    );
    assert_eq!(r_cte.status, 200, "WITH SELECT under readonly=1: {}", r_cte.body_str());
    assert_eq!(r_cte.body_str(), "2\n");

    for (label, method, path, body) in [
        ("show_tables", "POST", "/?readonly=1", b"SHOW TABLES".as_slice()),
        ("describe_table", "POST", "/?readonly=1", b"DESCRIBE TABLE ro_items".as_slice()),
        ("explain_select", "POST", "/?readonly=1", b"EXPLAIN SELECT * FROM ro_items".as_slice()),
        ("get_select_1", "GET", "/?readonly=1&query=SELECT%201", b"".as_slice()),
        ("select_semicolon_lit", "POST", "/?readonly=1", b"SELECT ';'".as_slice()),
        ("select_trailing_semi", "POST", "/?readonly=1", b"SELECT 1;".as_slice()),
    ] {
        let resp = http_call(&addr, method, path, &[], body);
        assert_eq!(
            resp.status, 200,
            "{label} must succeed under readonly=1: {}",
            resp.body_str()
        );
    }

    // Confirm ro_evil was never created.
    let r_evil = http_call(&addr, "POST", "/", &[], b"SELECT count() FROM ro_evil");
    assert_ne!(r_evil.status, 200, "ro_evil must not exist");
}

#[test]
fn clickhouse_http_readonly_2_allows_non_readonly_set_but_blocks_writes_and_downgrades() {
    let dir = make_temp_dir("single_ro2");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
    let srv = spawn_server(db, "127.0.0.1:0", 4).expect("spawn http");
    let addr = srv.addr.clone();

    let r_create = http_call(
        &addr,
        "POST",
        "/",
        &[],
        b"CREATE TABLE ro2_items (id Int64, label String) ENGINE = MergeTree() ORDER BY id",
    );
    assert_eq!(r_create.status, 200, "seed create: {}", r_create.body_str());
    let r_seed = http_call(
        &addr,
        "POST",
        "/",
        &[],
        b"INSERT INTO ro2_items VALUES (1, 'orig')",
    );
    assert_eq!(r_seed.status, 200, "seed insert: {}", r_seed.body_str());

    // Under readonly=2: read queries and non-readonly SET / SETTINGS MUST succeed.
    for (label, body) in [
        ("select", b"SELECT id, label FROM ro2_items".as_slice()),
        ("show_tables", b"SHOW TABLES".as_slice()),
        ("describe", b"DESCRIBE TABLE ro2_items".as_slice()),
        ("explain_select", b"EXPLAIN SELECT * FROM ro2_items".as_slice()),
        ("set_max_threads", b"SET max_threads = 4".as_slice()),
        ("set_multiple_non_ro", b"SET max_threads = 4, max_execution_time = 30".as_slice()),
        ("select_with_inline_settings", b"SELECT 1 SETTINGS max_threads = 4".as_slice()),
    ] {
        let resp = http_call(&addr, "POST", "/?readonly=2", &[], body);
        assert_eq!(
            resp.status, 200,
            "{label} must succeed under readonly=2: {}",
            resp.body_str()
        );
    }

    // Under readonly=2: SET readonly=0 (or any readonly modification), SET ROLE, multi-statement,
    // and ALL data/DDL mutations MUST fail with HTTP 403 + ClickHouse code 164 (READONLY).
    let blocked_ro2: &[(&str, &str, &[u8])] = &[
        ("set_readonly_0", "/?readonly=2", b"SET readonly = 0"),
        ("set_readonly_1", "/?readonly=2", b"SET readonly = 1"),
        ("set_mixed_readonly_0", "/?readonly=2", b"SET max_threads = 4, readonly = 0"),
        ("inline_settings_readonly_0", "/?readonly=2", b"SELECT 1 SETTINGS readonly = 0"),
        ("multi_stmt_set_drop", "/?readonly=2", b"SET max_threads = 4; DROP TABLE ro2_items"),
        ("set_role", "/?readonly=2", b"SET ROLE NONE"),
        ("insert_values", "/?readonly=2", b"INSERT INTO ro2_items VALUES (2, 'bad')"),
        (
            "insert_ndjson",
            "/?readonly=2",
            b"INSERT INTO ro2_items FORMAT JSONEachRow\n{\"id\":3,\"label\":\"bad\"}\n",
        ),
        (
            "insert_native",
            "/?readonly=2&query=INSERT%20INTO%20ro2_items%20FORMAT%20Native",
            b"\x01\x01\x00\x00",
        ),
        ("alter_delete", "/?readonly=2", b"ALTER TABLE ro2_items DELETE WHERE id = 1"),
        ("alter_update", "/?readonly=2", b"ALTER TABLE ro2_items UPDATE label = 'bad' WHERE id = 1"),
        ("create_table", "/?readonly=2", b"CREATE TABLE ro2_evil (id Int64) ENGINE = MergeTree() ORDER BY id"),
        ("drop_table", "/?readonly=2", b"DROP TABLE ro2_items"),
        ("truncate_table", "/?readonly=2", b"TRUNCATE TABLE ro2_items"),
    ];

    for (label, path, body) in blocked_ro2 {
        let resp = http_call(&addr, "POST", path, &[], body);
        assert_ch_readonly_164(&resp, label);
    }

    let check = http_call(&addr, "POST", "/?readonly=2", &[], b"SELECT id, label FROM ro2_items");
    assert_eq!(check.status, 200);
    assert_eq!(check.body_str(), "1\torig\n");
}

#[test]
fn clickhouse_http_session_readonly_persists_and_blocks_downgrade() {
    let dir = make_temp_dir("session_ro");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
    let srv = spawn_server(db, "127.0.0.1:0", 4).expect("spawn http");
    let addr = srv.addr.clone();

    assert_eq!(
        http_call(
            &addr,
            "POST",
            "/",
            &[],
            b"CREATE TABLE ro_sess (id Int64) ENGINE = MergeTree() ORDER BY id",
        )
        .status,
        200
    );
    assert_eq!(
        http_call(&addr, "POST", "/", &[], b"INSERT INTO ro_sess VALUES (1)").status,
        200
    );

    // Latch session s_strict into readonly=1 via SET readonly = 1.
    let set_ro1 = http_call(&addr, "POST", "/?session_id=s_strict", &[], b"SET readonly = 1");
    assert_eq!(set_ro1.status, 200, "SET readonly=1: {}", set_ro1.body_str());

    // Subsequent writes, SET, and URL downgrade attempts on s_strict must fail with code 164.
    assert_ch_readonly_164(
        &http_call(
            &addr,
            "POST",
            "/?session_id=s_strict",
            &[],
            b"INSERT INTO ro_sess VALUES (2)",
        ),
        "session_strict_insert",
    );
    assert_ch_readonly_164(
        &http_call(&addr, "POST", "/?session_id=s_strict", &[], b"SET readonly = 0"),
        "session_strict_set_ro0",
    );
    assert_ch_readonly_164(
        &http_call(&addr, "POST", "/?session_id=s_strict&readonly=0", &[], b"SELECT 1"),
        "session_strict_url_ro0",
    );
    assert_ch_readonly_164(
        &http_call(&addr, "POST", "/?session_id=s_strict", &[], b"SET max_threads = 2"),
        "session_strict_set_other",
    );
    let r_read = http_call(
        &addr,
        "POST",
        "/?session_id=s_strict",
        &[],
        b"SELECT count() FROM ro_sess",
    );
    assert_eq!(r_read.status, 200);
    assert_eq!(r_read.body_str(), "1\n");

    // Separate session latched into readonly=2 allows non-readonly SET but rejects writes & downgrade.
    let set_ro2 = http_call(&addr, "POST", "/?session_id=s_two", &[], b"SET readonly = 2");
    assert_eq!(set_ro2.status, 200);
    let set_ok = http_call(&addr, "POST", "/?session_id=s_two", &[], b"SET max_threads = 4");
    assert_eq!(set_ok.status, 200);
    assert_ch_readonly_164(
        &http_call(&addr, "POST", "/?session_id=s_two", &[], b"SET readonly = 0"),
        "session_ro2_set_ro0",
    );
    assert_ch_readonly_164(
        &http_call(
            &addr,
            "POST",
            "/?session_id=s_two",
            &[],
            b"INSERT INTO ro_sess VALUES (3)",
        ),
        "session_ro2_insert",
    );
    let r_read2 = http_call(
        &addr,
        "POST",
        "/?session_id=s_two",
        &[],
        b"SELECT count() FROM ro_sess",
    );
    assert_eq!(r_read2.status, 200);
    assert_eq!(r_read2.body_str(), "1\n");
}

#[test]
fn clickhouse_http_per_request_readonly_does_not_latch_onto_session() {
    let dir = make_temp_dir("per_req_no_latch");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
    let srv = spawn_server(db, "127.0.0.1:0", 4).expect("spawn http");
    let addr = srv.addr.clone();

    assert_eq!(
        http_call(
            &addr,
            "POST",
            "/",
            &[],
            b"CREATE TABLE ro_ephemeral (id Int64) ENGINE = MergeTree() ORDER BY id",
        )
        .status,
        200
    );

    // Per-request `?readonly=1`, inline `SETTINGS readonly = 1`, `X-ClickHouse-Readonly: 1`,
    // and `?readonly=2` on a `session_id` apply ONLY to that single request and MUST NOT latch
    // the session into read-only mode.
    assert_eq!(
        http_call(&addr, "POST", "/?session_id=s_eph&readonly=1", &[], b"SELECT 1").status,
        200
    );
    assert_eq!(
        http_call(
            &addr,
            "POST",
            "/?session_id=s_eph",
            &[],
            b"SELECT 1 SETTINGS readonly = 1",
        )
        .status,
        200
    );
    assert_eq!(
        http_call(
            &addr,
            "POST",
            "/?session_id=s_eph",
            &[("X-ClickHouse-Readonly", "1")],
            b"SELECT 1",
        )
        .status,
        200
    );
    assert_eq!(
        http_call(
            &addr,
            "POST",
            "/?session_id=s_eph&readonly=2",
            &[],
            b"SET max_threads = 4",
        )
        .status,
        200
    );

    // Subsequent ordinary write on the same session_id MUST succeed!
    let r_ins = http_call(
        &addr,
        "POST",
        "/?session_id=s_eph",
        &[],
        b"INSERT INTO ro_ephemeral VALUES (42)",
    );
    assert_eq!(
        r_ins.status, 200,
        "ordinary INSERT after per-request readonly on same session_id must succeed: {}",
        r_ins.body_str()
    );
    let r_cnt = http_call(&addr, "POST", "/", &[], b"SELECT count() FROM ro_ephemeral");
    assert_eq!(r_cnt.status, 200);
    assert_eq!(r_cnt.body_str(), "1\n");

    // Verify the exact same non-latching guarantee on the distributed coordinator.
    let cdir = make_temp_dir("per_req_no_latch_coord");
    let cdb = TrajectDb::open(DbConfig::new(&cdir.0)).expect("open coord shard");
    let csrv = spawn_server(cdb, "127.0.0.1:0", 2).expect("spawn coord shard");
    let mut ring = ConsistentHashRing::new(64);
    ring.add_shard(0, vec![format!("http://{}", csrv.addr)]);
    let coord = spawn_coordinator(ring, "127.0.0.1:0").expect("spawn coordinator");
    let caddr = coord.addr.clone();

    assert_eq!(
        http_call(
            &caddr,
            "POST",
            "/",
            &[],
            b"CREATE TABLE ro_eph_coord (id Int64) ENGINE = MergeTree() ORDER BY id",
        )
        .status,
        200
    );
    assert_eq!(
        http_call(&caddr, "POST", "/?session_id=c_eph&readonly=1", &[], b"SELECT 1").status,
        200
    );
    assert_eq!(
        http_call(
            &caddr,
            "POST",
            "/?session_id=c_eph",
            &[],
            b"SELECT 1 SETTINGS readonly = 1",
        )
        .status,
        200
    );
    let rc_ins = http_call(
        &caddr,
        "POST",
        "/?session_id=c_eph",
        &[],
        b"INSERT INTO ro_eph_coord VALUES (7)",
    );
    assert_eq!(
        rc_ins.status, 200,
        "coordinator ordinary INSERT after per-request readonly on same session_id must succeed: {}",
        rc_ins.body_str()
    );
    let rc_cnt = http_call(&caddr, "POST", "/", &[], b"SELECT count() FROM ro_eph_coord");
    assert_eq!(rc_cnt.status, 200);
    assert_eq!(rc_cnt.body_str(), "1\n");

    drop(coord);
    drop(csrv);
}

#[test]
fn clickhouse_http_coordinator_readonly_1_and_2_and_get_enforcement() {
    let dir = make_temp_dir("coord_ro");
    let mut shard_handles = Vec::new();
    let mut shard_addrs = Vec::new();
    for sid in 0..2usize {
        let sdir = dir.0.join(format!("shard_{sid}"));
        let db = TrajectDb::open(DbConfig::new(&sdir)).expect("open shard");
        let h = spawn_server(db, "127.0.0.1:0", 2).expect("spawn shard");
        shard_addrs.push(h.addr.clone());
        shard_handles.push(h);
    }

    let mut ring = ConsistentHashRing::new(64);
    ring.add_shard(0, vec![format!("http://{}", shard_addrs[0])]);
    ring.add_shard(1, vec![format!("http://{}", shard_addrs[1])]);
    let coord = spawn_coordinator(ring, "127.0.0.1:0").expect("spawn coordinator");
    let caddr = coord.addr.clone();

    let r_create = http_call(
        &caddr,
        "POST",
        "/",
        &[],
        b"CREATE TABLE ro_cluster (id Int64, label String) ENGINE = MergeTree() ORDER BY id",
    );
    assert_eq!(r_create.status, 200, "coord create: {}", r_create.body_str());
    let r_seed = http_call(
        &caddr,
        "POST",
        "/",
        &[],
        b"INSERT INTO ro_cluster VALUES (1, 'init')",
    );
    assert_eq!(r_seed.status, 200, "coord seed: {}", r_seed.body_str());

    // Coordinator readonly=1 must reject all writes, DDL, SET, and downgrades with 403 + code 164.
    let coord_blocked_ro1: &[(&str, &str, &str, &[u8])] = &[
        ("coord_ro1_insert", "POST", "/?readonly=1", b"INSERT INTO ro_cluster VALUES (2, 'bad')"),
        (
            "coord_ro1_ndjson",
            "POST",
            "/?readonly=1",
            b"INSERT INTO ro_cluster FORMAT JSONEachRow\n{\"id\":3,\"label\":\"ndjson\"}\n",
        ),
        (
            "coord_ro1_native",
            "POST",
            "/?readonly=1&query=INSERT%20INTO%20ro_cluster%20FORMAT%20Native",
            b"\x01\x01\x00\x00",
        ),
        ("coord_ro1_alter_del", "POST", "/?readonly=1", b"ALTER TABLE ro_cluster DELETE WHERE id = 1"),
        ("coord_ro1_alter_upd", "POST", "/?readonly=1", b"ALTER TABLE ro_cluster UPDATE label = 'x' WHERE id = 1"),
        ("coord_ro1_create", "POST", "/?readonly=1", b"CREATE TABLE ro_bad_c (id Int64) ENGINE = MergeTree() ORDER BY id"),
        ("coord_ro1_drop", "POST", "/?readonly=1", b"DROP TABLE ro_cluster"),
        ("coord_ro1_truncate", "POST", "/?readonly=1", b"TRUNCATE TABLE ro_cluster"),
        ("coord_ro1_set_ro0", "POST", "/?readonly=1", b"SET readonly = 0"),
        ("coord_ro1_set_threads", "POST", "/?readonly=1", b"SET max_threads = 2"),
        ("coord_ro1_multi", "POST", "/?readonly=1", b"SELECT 1; DROP TABLE ro_cluster"),
        ("coord_ro1_get_drop", "GET", "/?readonly=1&query=DROP%20TABLE%20ro_cluster", b""),
    ];
    for (label, method, path, body) in coord_blocked_ro1 {
        let resp = http_call(&caddr, method, path, &[], body);
        assert_ch_readonly_164(&resp, label);
    }

    // Coordinator readonly=2: allows non-readonly SET, rejects SET readonly=0 and mutations with 164.
    let r_set2 = http_call(&caddr, "POST", "/?readonly=2", &[], b"SET max_threads = 2");
    assert_eq!(r_set2.status, 200, "coord ro2 SET max_threads: {}", r_set2.body_str());
    assert_ch_readonly_164(
        &http_call(&caddr, "POST", "/?readonly=2", &[], b"SET readonly = 0"),
        "coord_ro2_set_ro0",
    );
    assert_ch_readonly_164(
        &http_call(&caddr, "POST", "/?readonly=2", &[], b"INSERT INTO ro_cluster VALUES (4, 'bad')"),
        "coord_ro2_insert",
    );
    assert_ch_readonly_164(
        &http_call(
            &caddr,
            "POST",
            "/?readonly=2&query=INSERT%20INTO%20ro_cluster%20FORMAT%20Native",
            &[],
            b"\x01\x01\x00\x00",
        ),
        "coord_ro2_native_insert",
    );
    assert_ch_readonly_164(
        &http_call(&caddr, "POST", "/?readonly=2", &[], b"DROP TABLE ro_cluster"),
        "coord_ro2_drop",
    );

    // Default HTTP GET without readonly on coordinator must NEVER execute mutations (405).
    for (label, path) in [
        ("coord_get_drop", "/?query=DROP%20TABLE%20ro_cluster"),
        ("coord_get_insert", "/?query=INSERT%20INTO%20ro_cluster%20VALUES%20(9,'get')"),
    ] {
        let r_get = http_call(&caddr, "GET", path, &[], b"");
        assert_eq!(
            r_get.status, 405,
            "{label} must return 405, got {}: {}",
            r_get.status,
            r_get.body_str()
        );
    }

    // Coordinator session readonly persistence.
    assert_eq!(
        http_call(&caddr, "POST", "/?session_id=coord_s1", &[], b"SET readonly = 1").status,
        200
    );
    assert_ch_readonly_164(
        &http_call(&caddr, "POST", "/?session_id=coord_s1", &[], b"SET readonly = 0"),
        "coord_session_downgrade",
    );
    assert_ch_readonly_164(
        &http_call(
            &caddr,
            "POST",
            "/?session_id=coord_s1",
            &[],
            b"INSERT INTO ro_cluster VALUES (5, 'sess')",
        ),
        "coord_session_insert",
    );

    // Coordinator reads under readonly=1 succeed and confirm data & schema are untouched
    // (neither ALTER UPDATE nor CREATE TABLE ro_bad_c took effect).
    let r_rows = http_call(
        &caddr,
        "POST",
        "/?readonly=1",
        &[],
        b"SELECT id, label FROM ro_cluster ORDER BY id",
    );
    assert_eq!(r_rows.status, 200, "coord ro1 select: {}", r_rows.body_str());
    assert_eq!(r_rows.body_str(), "1\tinit\n");

    let r_bad_tbl = http_call(&caddr, "POST", "/", &[], b"SELECT count() FROM ro_bad_c");
    assert_ne!(
        r_bad_tbl.status, 200,
        "ro_bad_c must not have been created under readonly=1: {}",
        r_bad_tbl.body_str()
    );

    let r_get_ok = http_call(&caddr, "GET", "/?readonly=1&query=SELECT%201", &[], b"");
    assert_eq!(r_get_ok.status, 200, "coord ro1 GET SELECT 1: {}", r_get_ok.body_str());
    assert_eq!(r_get_ok.body_str(), "1\n");

    drop(coord);
    drop(shard_handles);
}

#[test]
fn clickhouse_http_invalid_readonly_value_fails_closed() {
    let dir = make_temp_dir("invalid_ro");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
    let srv = spawn_server(db, "127.0.0.1:0", 2).expect("spawn http");
    let addr = srv.addr.clone();

    assert_eq!(
        http_call(
            &addr,
            "POST",
            "/",
            &[],
            b"CREATE TABLE ro_inv (id Int64) ENGINE = MergeTree() ORDER BY id",
        )
        .status,
        200
    );

    for bad_q in ["/?readonly=invalid", "/?readonly=-1", "/?readonly="] {
        let r = http_call(&addr, "POST", bad_q, &[], b"INSERT INTO ro_inv VALUES (1)");
        assert_eq!(
            r.status, 400,
            "{bad_q}: invalid readonly must fail closed with 400, got {}: {}",
            r.status,
            r.body_str()
        );
    }

    let cnt = http_call(&addr, "POST", "/", &[], b"SELECT count() FROM ro_inv");
    assert_eq!(cnt.status, 200);
    assert_eq!(cnt.body_str(), "0\n");
}

fn ch_tcp_connect(addr: SocketAddr) -> (TcpStream, u64) {
    let mut s = TcpStream::connect(addr).expect("connect ch tcp");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();

    let mut hello = Vec::new();
    write_varint(&mut hello, 0).unwrap(); // CLIENT_HELLO
    write_ch_string(&mut hello, "ro-tcp-test").unwrap();
    write_varint(&mut hello, 24).unwrap();
    write_varint(&mut hello, 8).unwrap();
    write_varint(&mut hello, SERVER_TCP_PROTOCOL_VERSION).unwrap();
    write_ch_string(&mut hello, "default").unwrap();
    write_ch_string(&mut hello, "default").unwrap();
    write_ch_string(&mut hello, "").unwrap();
    s.write_all(&hello).unwrap();
    s.flush().unwrap();

    let ptype = read_varint(&mut s).unwrap();
    assert_eq!(ptype, 0, "expected SERVER_HELLO");
    let _srv_name = read_ch_string(&mut s, 256).unwrap();
    let _maj = read_varint(&mut s).unwrap();
    let _min = read_varint(&mut s).unwrap();
    let rev = read_varint(&mut s).unwrap();
    if rev >= 54058 {
        let _tz = read_ch_string(&mut s, 256).unwrap();
    }
    if rev >= 54372 {
        let _disp = read_ch_string(&mut s, 256).unwrap();
    }
    if rev >= 54401 {
        let _patch = read_varint(&mut s).unwrap();
    }
    if rev >= 54458 {
        let mut add = Vec::new();
        write_ch_string(&mut add, "").unwrap();
        s.write_all(&add).unwrap();
        s.flush().unwrap();
    }
    (s, rev)
}

fn ch_tcp_send_query(s: &mut TcpStream, rev: u64, settings: &[(&str, &str)], sql: &str) {
    let mut q = Vec::new();
    write_varint(&mut q, 1).unwrap(); // CLIENT_QUERY
    write_ch_string(&mut q, "ro-tcp-q").unwrap();
    q.push(0); // client_info query_kind = 0
    for (k, v) in settings {
        write_ch_string(&mut q, k).unwrap();
        write_varint(&mut q, 0).unwrap(); // flags = 0 (rev >= 54429 string settings)
        write_ch_string(&mut q, v).unwrap();
    }
    write_ch_string(&mut q, "").unwrap(); // end settings
    if rev >= 54441 {
        write_ch_string(&mut q, "").unwrap(); // interserver secret
    }
    write_varint(&mut q, 2).unwrap(); // stage = Complete
    write_varint(&mut q, 0).unwrap(); // compression = off
    write_ch_string(&mut q, sql).unwrap();
    if rev >= 54459 {
        write_ch_string(&mut q, "").unwrap(); // end parameters
    }
    // Empty external tables Client::Data block
    write_varint(&mut q, 2).unwrap(); // CLIENT_DATA
    write_ch_string(&mut q, "").unwrap();
    write_varint(&mut q, 1).unwrap();
    q.push(0);
    write_varint(&mut q, 2).unwrap();
    q.extend_from_slice(&(-1i32).to_le_bytes());
    write_varint(&mut q, 0).unwrap();
    write_varint(&mut q, 0).unwrap();
    write_varint(&mut q, 0).unwrap();
    s.write_all(&q).unwrap();
    s.flush().unwrap();
}

fn ch_tcp_read_exception(s: &mut TcpStream) -> (i32, String) {
    let ptype = read_varint(s).unwrap();
    assert_eq!(ptype, 2, "expected SERVER_EXCEPTION (2), got {ptype}");
    let mut cbuf = [0u8; 4];
    s.read_exact(&mut cbuf).unwrap();
    let code = i32::from_le_bytes(cbuf);
    let _name = read_ch_string(s, 4096).unwrap();
    let msg = read_ch_string(s, 65536).unwrap();
    let _trace = read_ch_string(s, 65536).unwrap();
    let mut nested = [0u8; 1];
    s.read_exact(&mut nested).unwrap();
    (code, msg)
}

#[test]
fn clickhouse_native_tcp_readonly_1_and_2_enforced_with_code_164() {
    let dir = make_temp_dir("tcp_ro");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
    db.query("CREATE TABLE ro_tcp (id Int64) ENGINE = MergeTree() ORDER BY id")
        .expect("create table");
    db.query("INSERT INTO ro_tcp VALUES (1)").expect("seed row");

    let tcp = spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).expect("spawn ch tcp");
    let (mut s, rev) = ch_tcp_connect(tcp.addr());

    // Query packet with readonly=1 must reject INSERT and SET with ClickHouse code 164.
    ch_tcp_send_query(&mut s, rev, &[("readonly", "1")], "INSERT INTO ro_tcp VALUES (2)");
    let (code, msg) = ch_tcp_read_exception(&mut s);
    assert_eq!(code, 164, "TCP readonly=1 INSERT must return code 164: {msg}");

    ch_tcp_send_query(&mut s, rev, &[("readonly", "1")], "DROP TABLE ro_tcp");
    let (code, msg) = ch_tcp_read_exception(&mut s);
    assert_eq!(code, 164, "TCP readonly=1 DROP must return code 164: {msg}");

    ch_tcp_send_query(&mut s, rev, &[("readonly", "1")], "SET readonly = 0");
    let (code, msg) = ch_tcp_read_exception(&mut s);
    assert_eq!(code, 164, "TCP readonly=1 SET readonly=0 must return code 164: {msg}");

    // Latch connection into readonly=2 via SET readonly = 2, verify SET max_threads=2 succeeds,
    // then verify SET readonly=0 and INSERT fail with code 164.
    ch_tcp_send_query(&mut s, rev, &[], "SET readonly = 2");
    assert_eq!(read_varint(&mut s).unwrap(), 5, "SET readonly=2 should return EndOfStream");

    ch_tcp_send_query(&mut s, rev, &[], "SET max_threads = 2");
    assert_eq!(read_varint(&mut s).unwrap(), 5, "readonly=2 SET max_threads should succeed");

    ch_tcp_send_query(&mut s, rev, &[], "SET readonly = 0");
    let (code, msg) = ch_tcp_read_exception(&mut s);
    assert_eq!(code, 164, "TCP session readonly=2 SET readonly=0 must return code 164: {msg}");

    ch_tcp_send_query(&mut s, rev, &[], "INSERT INTO ro_tcp VALUES (3)");
    let (code, msg) = ch_tcp_read_exception(&mut s);
    assert_eq!(code, 164, "TCP session readonly=2 INSERT must return code 164: {msg}");

    drop(s);
    tcp.stop();

    let res = db.query("SELECT count() FROM ro_tcp").expect("count");
    assert_eq!(res.rows[0][0].as_i64(), Some(1), "ro_tcp must still have 1 row");
}

/// A statement refused under `readonly` is audited as a safe preview: filtered for personal data,
/// at most 256 characters, and without the text of a statement that does not parse.
#[test]
fn clickhouse_readonly_refusal_audit_is_filtered_and_cut() {
    let dir = make_temp_dir("audit_preview");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_pii_redaction = true;
    let db = TrajectDb::open(cfg).unwrap();
    db.query("CREATE TABLE events (msg String) ENGINE = MergeTree ORDER BY msg").unwrap();
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    let denials = || {
        let mut rows = db.audit_logger().query_logs(1_000, Some("sql.query")).unwrap();
        rows.retain(|e| e.outcome == "deny");
        rows.sort_by_key(|e| e.seq);
        rows
    };
    let long = format!("DROP TABLE x /* {} */", "a".repeat(1 << 20));
    let mut previews = Vec::new();
    for sql in [
        "INSERT INTO events VALUES ('alice.smith@example.com')",
        "CREATE USER bob IDENTIFIED BY 'hunter2'",
        long.as_str(),
        "SET readonly = 0",
    ] {
        let before = denials().len();
        let mut s = TcpStream::connect(&srv.addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        write!(
            s,
            "POST /?readonly=1 HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            srv.addr,
            sql.len()
        )
        .unwrap();
        s.write_all(sql.as_bytes()).unwrap();
        let mut reply = String::new();
        s.read_to_string(&mut reply).unwrap();
        assert!(reply.starts_with("HTTP/1.1 403"), "{:.200}", reply);
        let after = denials();
        assert_eq!(after.len(), before + 1, "{sql:.60}");
        let preview = after.last().unwrap().resource.clone();
        assert!(preview.chars().count() <= 256, "{}", preview.chars().count());
        previews.push(preview);
    }
    assert!(previews[0].starts_with("INSERT INTO events"), "{}", previews[0]);
    assert_eq!(previews[1], "[UNPARSEABLE SQL REDACTED]");
    let ledger = fs::read_to_string(db.audit_logger().path()).unwrap();
    for secret in ["alice.smith", "hunter2"] {
        assert!(!ledger.contains(secret), "{secret} must not reach the ledger");
    }
    srv.stop();
}
