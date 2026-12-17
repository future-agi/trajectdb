//! TRA-206 audit outcomes on the named wires:
//! - PGwire SCRAM-SHA-256: one deny line per wrong password, one success line per login, and
//!   exactly one `sql.query` line (real role, allow/deny) per statement, including
//!   `DELETE FROM spans`, `PURGE TRACE`, `DROP GEO RESIDENCY POLICY`, `DELETE USER` and a
//!   statement the role may not run. `DELETE USER` names the role in `gdpr.delete`, and
//!   `CREATE ROLE` writes exactly one `rbac.change` line.
//! - ClickHouse native TCP over a real socket: the same per-statement outcome lines, and exactly
//!   one `auth.denied` line for a wrong key.
//! - HTTP `POST /api/v1/query`: exactly one `sql.query` line per repro step-2 statement.
//! - REST `DELETE /api/v1/traces/<id>` with OIDC JWTs: a `trace.purge` line naming the subject
//!   for both the denied and the allowed purge.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufReader, BufWriter, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use trajectdb::codec::base64::{base64_decode, base64_encode};
use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::blake3::{hmac_sha256, sha256};
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::security::{pbkdf2_hmac_sha256, sign_jwt_hs256, OidcConfig};
use trajectdb::server::clickhouse_tcp::{
    read_ch_string, read_varint, spawn_clickhouse_tcp_server, write_ch_string, write_varint,
};
use trajectdb::server::http::{HttpRequest, HttpResponse};
use trajectdb::server::pgwire::{spawn_pgwire_server_with_config, PgAuthMode, PgWireConfig};
use trajectdb::server::routes::handle_request;
use trajectdb::{DbConfig, RoleDef, Span, SpanId, TraceId, TrajectDb};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

const ADMIN_KEY: &str = "k-boot-206w";
const SEC_KEY: &str = "k-sec-206w";
const VIEWER_KEY: &str = "k-viewer-206w";

type AuditRow = (String, String, String);

fn temp_dir(tag: &str) -> PathBuf {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "tdb_tra206w_{tag}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A database with a bootstrap admin key, a named superuser `sec206` and a read-only
/// `viewer206`, both with API keys usable as PGwire SCRAM passwords and ClickHouse passwords.
fn open_db(tag: &str) -> (PathBuf, TrajectDb) {
    let dir = temp_dir(tag);
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec![format!("admin:{ADMIN_KEY}")];
    let db = TrajectDb::open(cfg).unwrap();
    for (name, privileged, key) in [("sec206", true, SEC_KEY), ("viewer206", false, VIEWER_KEY)] {
        db.create_role(RoleDef {
            role_name: name.into(),
            is_superuser: privileged,
            can_write: privileged,
            can_admin: privileged,
            allowed_tables: HashSet::from(["*".to_string()]),
            api_key: Some(key.into()),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
    }
    (dir, db)
}

fn ingest_probe_span(db: &TrajectDb, trace_id: TraceId) {
    db.ingest_span(Span {
        trace_id,
        span_id: SpanId::new_random(),
        name: "tra206-audit-probe".into(),
        start_ns: 1_797_019_200_000_000_000,
        end_ns: 1_797_019_200_001_000_000,
        ..Span::default()
    })
    .unwrap();
}

/// `(actor, resource, outcome)` for every ledger event whose action is exactly `action`.
fn audit_rows(db: &TrajectDb, action: &str) -> Vec<AuditRow> {
    db.audit_logger()
        .query_logs(10_000, Some(action))
        .unwrap()
        .iter()
        .filter(|e| e.action == action)
        .map(|e| (e.actor.clone(), e.resource.clone(), e.outcome.clone()))
        .collect()
}

/// Login denials are recorded after the error reaches the client, so poll with a bound.
fn wait_for_rows(db: &TrajectDb, action: &str, want: usize) -> Vec<AuditRow> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let rows = audit_rows(db, action);
        if rows.len() >= want || Instant::now() >= deadline {
            return rows;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn row(actor: &str, resource: &str, outcome: &str) -> AuditRow {
    (actor.to_string(), resource.to_string(), outcome.to_string())
}

/// Run `exec` and assert it added exactly one `sql.query` line for `actor` with `outcome`
/// whose resource starts with `prefix`.
fn assert_one_sql_line<T>(
    db: &TrajectDb,
    sql: &str,
    prefix: &str,
    actor: &str,
    outcome: &str,
    exec: impl FnOnce() -> T,
) -> T {
    let before = audit_rows(db, "sql.query").len();
    let out = exec();
    let rows = audit_rows(db, "sql.query");
    assert_eq!(
        rows.len(),
        before + 1,
        "`{sql}` must write exactly one sql.query line, got {:?}",
        &rows[before..]
    );
    let (got_actor, resource, got_outcome) = &rows[before];
    assert_eq!(
        (got_actor.as_str(), got_outcome.as_str()),
        (actor, outcome),
        "`{sql}` audit line"
    );
    assert!(
        resource.starts_with(prefix),
        "`{sql}` audit resource must name the statement, got {resource:?}"
    );
    out
}

// ---------------------------------------------------------------------------------------------
// Minimal PGwire v3 + SCRAM-SHA-256 client
// ---------------------------------------------------------------------------------------------

fn pg_read_msg(s: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 5];
    s.read_exact(&mut hdr).expect("read pg hdr");
    let len = u32::from_be_bytes(hdr[1..5].try_into().unwrap()) as usize;
    let mut body = vec![0u8; len.saturating_sub(4)];
    if !body.is_empty() {
        s.read_exact(&mut body).expect("read pg body");
    }
    (hdr[0], body)
}

fn pg_write_msg(s: &mut TcpStream, tag: u8, payload: &[u8]) {
    let len = (payload.len() + 4) as u32;
    s.write_all(&[tag]).unwrap();
    s.write_all(&len.to_be_bytes()).unwrap();
    if !payload.is_empty() {
        s.write_all(payload).unwrap();
    }
    s.flush().unwrap();
}

fn parse_pg_error_code(body: &[u8]) -> (String, String) {
    let mut code = String::new();
    let mut msg = String::new();
    let mut i = 0;
    while i < body.len() && body[i] != 0 {
        let field = body[i];
        i += 1;
        let end = body[i..].iter().position(|&b| b == 0).unwrap_or(body.len() - i);
        let val = String::from_utf8_lossy(&body[i..i + end]).to_string();
        if field == b'C' {
            code = val;
        } else if field == b'M' {
            msg = val;
        }
        i += end + 1;
    }
    (code, msg)
}

fn pg_scram_connect(addr: &str, user: &str, password: &str) -> Result<TcpStream, (String, String)> {
    let mut s = TcpStream::connect(addr).expect("connect pgwire");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut startup = Vec::new();
    startup.extend_from_slice(&196608u32.to_be_bytes());
    startup.extend_from_slice(format!("user\0{user}\0database\0default\0\0").as_bytes());
    s.write_all(&((startup.len() + 4) as u32).to_be_bytes()).unwrap();
    s.write_all(&startup).unwrap();
    s.flush().unwrap();

    let (tag, body) = pg_read_msg(&mut s);
    assert_eq!(tag, b'R', "expected AuthenticationSASL");
    assert_eq!(u32::from_be_bytes(body[0..4].try_into().unwrap()), 10);

    let c_nonce = "tra206wscramnonce12345";
    let c_first_bare = format!("n={user},r={c_nonce}");
    let c_first = format!("n,,{c_first_bare}");
    let mut sasl_init = Vec::new();
    sasl_init.extend_from_slice(b"SCRAM-SHA-256\0");
    sasl_init.extend_from_slice(&(c_first.len() as u32).to_be_bytes());
    sasl_init.extend_from_slice(c_first.as_bytes());
    pg_write_msg(&mut s, b'p', &sasl_init);

    let (tag, body) = pg_read_msg(&mut s);
    if tag == b'E' {
        return Err(parse_pg_error_code(&body));
    }
    assert_eq!(tag, b'R');
    assert_eq!(u32::from_be_bytes(body[0..4].try_into().unwrap()), 11);
    let server_first = std::str::from_utf8(&body[4..]).unwrap().to_string();
    let mut s_nonce = "";
    let mut s_salt_b64 = "";
    let mut s_iter = 4096u32;
    for part in server_first.split(',') {
        if let Some(v) = part.strip_prefix("r=") {
            s_nonce = v;
        } else if let Some(v) = part.strip_prefix("s=") {
            s_salt_b64 = v;
        } else if let Some(v) = part.strip_prefix("i=") {
            s_iter = v.parse().unwrap();
        }
    }
    let salt = base64_decode(s_salt_b64).unwrap();
    let salted_pw = pbkdf2_hmac_sha256(password.as_bytes(), &salt, s_iter);
    let client_key = hmac_sha256(&salted_pw, b"Client Key");
    let stored_key = sha256(&client_key);
    let c_final_no_proof = format!("c=biws,r={s_nonce}");
    let auth_msg = format!("{c_first_bare},{server_first},{c_final_no_proof}");
    let client_sig = hmac_sha256(&stored_key, auth_msg.as_bytes());
    let proof: Vec<u8> = client_key
        .iter()
        .zip(client_sig.iter())
        .map(|(a, b)| a ^ b)
        .collect();
    let c_final = format!("{c_final_no_proof},p={}", base64_encode(&proof));
    pg_write_msg(&mut s, b'p', c_final.as_bytes());

    loop {
        let (t, b) = pg_read_msg(&mut s);
        match t {
            b'Z' => return Ok(s),
            b'E' => return Err(parse_pg_error_code(&b)),
            _ => {}
        }
    }
}

fn pg_query(s: &mut TcpStream, sql: &str) -> Result<usize, (String, String)> {
    let mut buf = sql.as_bytes().to_vec();
    buf.push(0);
    pg_write_msg(s, b'Q', &buf);
    let mut rows = 0usize;
    let mut err: Option<(String, String)> = None;
    loop {
        let (tag, body) = pg_read_msg(s);
        match tag {
            b'D' => rows += 1,
            b'E' => err = Some(parse_pg_error_code(&body)),
            b'Z' => break,
            _ => {}
        }
    }
    match err {
        Some(e) => Err(e),
        None => Ok(rows),
    }
}

// ---------------------------------------------------------------------------------------------
// Minimal ClickHouse native TCP client (protocol revision 54405, uncompressed)
// ---------------------------------------------------------------------------------------------

fn read_exact_n(reader: &mut BufReader<TcpStream>, n: usize) {
    let mut buf = vec![0u8; n];
    reader.read_exact(&mut buf).unwrap();
}

fn drain_ch_column(reader: &mut BufReader<TcpStream>, ctype: &str, nrows: usize) {
    if nrows == 0 {
        return;
    }
    if let Some(inner) = ctype
        .strip_prefix("LowCardinality(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let mut hdr = [0u8; 8];
        reader.read_exact(&mut hdr).unwrap(); // KeysSerializationVersion
        reader.read_exact(&mut hdr).unwrap(); // serialization type
        let key_width = match u64::from_le_bytes(hdr) & 0xff {
            0 => 1usize,
            1 => 2,
            2 => 4,
            3 => 8,
            other => panic!("unexpected LowCardinality key type {other}"),
        };
        reader.read_exact(&mut hdr).unwrap();
        let dict_len = u64::from_le_bytes(hdr) as usize;
        let dict_inner = inner
            .strip_prefix("Nullable(")
            .and_then(|s| s.strip_suffix(')'))
            .unwrap_or(inner);
        drain_ch_column(reader, dict_inner, dict_len);
        reader.read_exact(&mut hdr).unwrap();
        let keys_len = u64::from_le_bytes(hdr) as usize;
        read_exact_n(reader, keys_len * key_width);
        return;
    }
    if let Some(inner) = ctype
        .strip_prefix("Nullable(")
        .and_then(|s| s.strip_suffix(')'))
    {
        read_exact_n(reader, nrows);
        drain_ch_column(reader, inner, nrows);
        return;
    }
    if let Some(inner) = ctype
        .strip_prefix("Array(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let mut off = [0u8; 8];
        let mut total = 0usize;
        for _ in 0..nrows {
            reader.read_exact(&mut off).unwrap();
            total = u64::from_le_bytes(off) as usize;
        }
        drain_ch_column(reader, inner, total);
        return;
    }
    if let Some(width) = ctype
        .strip_prefix("FixedString(")
        .and_then(|s| s.strip_suffix(')'))
        .and_then(|w| w.parse::<usize>().ok())
    {
        read_exact_n(reader, width * nrows);
        return;
    }
    let width = match ctype {
        "Bool" | "UInt8" | "Int8" => Some(1usize),
        "Int16" | "UInt16" | "Date" => Some(2),
        "Int32" | "UInt32" | "Float32" | "Date32" | "DateTime" => Some(4),
        "Int64" | "UInt64" | "Float64" => Some(8),
        "Int128" | "UInt128" | "UUID" => Some(16),
        "Int256" | "UInt256" => Some(32),
        t if t.starts_with("DateTime64") || t.starts_with("Decimal64") => Some(8),
        t if t.starts_with("DateTime(") || t.starts_with("Decimal32") => Some(4),
        t if t.starts_with("Decimal128") => Some(16),
        _ => None,
    };
    match width {
        Some(w) => read_exact_n(reader, w * nrows),
        None => {
            for _ in 0..nrows {
                let _ = read_ch_string(reader, 1 << 20).unwrap();
            }
        }
    }
}

/// Send one query as the ClickHouse `default` user with `password` and read until
/// EndOfStream (`Ok`) or an Exception (`Err((code, message))`).
fn ch_tcp_query(port: u16, password: &str, sql: &str) -> Result<(), (i32, String)> {
    let stream = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect ch tcp");
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut writer = BufWriter::new(stream);

    let rev = 54405u64;
    write_varint(&mut writer, 0).unwrap(); // Client::Hello
    write_ch_string(&mut writer, "tra206-ch-client").unwrap();
    write_varint(&mut writer, 24).unwrap();
    write_varint(&mut writer, 8).unwrap();
    write_varint(&mut writer, rev).unwrap();
    write_ch_string(&mut writer, "default").unwrap();
    write_ch_string(&mut writer, "default").unwrap();
    write_ch_string(&mut writer, password).unwrap();
    writer.flush().unwrap();

    let read_exc = |r: &mut BufReader<TcpStream>| -> (i32, String) {
        let mut cbuf = [0u8; 4];
        r.read_exact(&mut cbuf).unwrap();
        let code = i32::from_le_bytes(cbuf);
        let _name = read_ch_string(r, 4096).unwrap();
        let msg = read_ch_string(r, 8192).unwrap();
        let _stack = read_ch_string(r, 16384).unwrap();
        let mut has_nested = [0u8; 1];
        let _ = r.read_exact(&mut has_nested);
        (code, msg)
    };

    let pkt = read_varint(&mut reader).unwrap();
    if pkt == 2 {
        return Err(read_exc(&mut reader));
    }
    assert_eq!(pkt, 0, "expected Server::Hello");
    let _sname = read_ch_string(&mut reader, 4096).unwrap();
    let _maj = read_varint(&mut reader).unwrap();
    let _min = read_varint(&mut reader).unwrap();
    let srev = read_varint(&mut reader).unwrap();
    let used_rev = rev.min(srev);
    if used_rev >= 54058 {
        let _ = read_ch_string(&mut reader, 4096).unwrap();
    }
    if used_rev >= 54372 {
        let _ = read_ch_string(&mut reader, 4096).unwrap();
    }
    if used_rev >= 54401 {
        let _ = read_varint(&mut reader).unwrap();
    }

    write_varint(&mut writer, 1).unwrap(); // Client::Query
    write_ch_string(&mut writer, "tra206-q").unwrap();
    writer.write_all(&[1u8]).unwrap(); // INITIAL_QUERY
    write_ch_string(&mut writer, "tester").unwrap();
    write_ch_string(&mut writer, "tra206-q").unwrap();
    write_ch_string(&mut writer, "127.0.0.1:0").unwrap();
    writer.write_all(&[1u8]).unwrap(); // TCP
    write_ch_string(&mut writer, "os_user").unwrap();
    write_ch_string(&mut writer, "localhost").unwrap();
    write_ch_string(&mut writer, "tra206-ch-client").unwrap();
    write_varint(&mut writer, 24).unwrap();
    write_varint(&mut writer, 8).unwrap();
    write_varint(&mut writer, used_rev).unwrap();
    write_ch_string(&mut writer, "quota-1").unwrap();
    if used_rev >= 54401 {
        write_varint(&mut writer, 0).unwrap();
    }
    write_ch_string(&mut writer, "").unwrap(); // end of settings
    write_varint(&mut writer, 2).unwrap(); // stage COMPLETE
    write_varint(&mut writer, 0).unwrap(); // uncompressed
    write_ch_string(&mut writer, sql).unwrap();
    write_varint(&mut writer, 2).unwrap(); // empty Client::Data block
    write_ch_string(&mut writer, "").unwrap();
    write_varint(&mut writer, 0).unwrap();
    write_varint(&mut writer, 0).unwrap();
    write_varint(&mut writer, 0).unwrap();
    writer.flush().unwrap();

    loop {
        match read_varint(&mut reader).unwrap() {
            2 => return Err(read_exc(&mut reader)),
            5 => return Ok(()), // EndOfStream
            1 => {
                let _tname = read_ch_string(&mut reader, 4096).unwrap();
                loop {
                    match read_varint(&mut reader).unwrap() {
                        0 => break,
                        1 => read_exact_n(&mut reader, 1),
                        2 => read_exact_n(&mut reader, 4),
                        _ => break,
                    }
                }
                let ncols = read_varint(&mut reader).unwrap() as usize;
                let nrows = read_varint(&mut reader).unwrap() as usize;
                for _ in 0..ncols {
                    let _cname = read_ch_string(&mut reader, 4096).unwrap();
                    let ctype = read_ch_string(&mut reader, 4096).unwrap();
                    drain_ch_column(&mut reader, &ctype, nrows);
                }
            }
            3 => {
                for _ in 0..3 {
                    let _ = read_varint(&mut reader).unwrap();
                }
                if used_rev >= 54420 {
                    for _ in 0..2 {
                        let _ = read_varint(&mut reader).unwrap();
                    }
                }
            }
            6 => {
                for _ in 0..3 {
                    let _ = read_varint(&mut reader).unwrap();
                }
                read_exact_n(&mut reader, 1);
                let _ = read_varint(&mut reader).unwrap();
                read_exact_n(&mut reader, 1);
            }
            other => {
                return Err((-1, format!("unexpected ClickHouse TCP server packet {other}")));
            }
        }
    }
}

fn req_http(
    db: &TrajectDb,
    method: &str,
    path: &str,
    bearer: Option<&str>,
) -> HttpResponse {
    let mut headers = HashMap::new();
    if let Some(tok) = bearer {
        headers.insert("authorization".into(), format!("Bearer {tok}"));
    }
    headers.insert("content-type".into(), "application/json".into());
    let req = HttpRequest {
        method: method.into(),
        path: path.into(),
        query: String::new(),
        headers,
        body: Vec::new(),
    };
    handle_request(db, &req)
}

/// `POST /api/v1/query` with `{"query": sql}` as `bearer`.
fn http_query(db: &TrajectDb, bearer: &str, sql: &str) -> HttpResponse {
    let mut headers = HashMap::new();
    headers.insert("authorization".into(), format!("Bearer {bearer}"));
    headers.insert("content-type".into(), "application/json".into());
    let mut body = BTreeMap::new();
    body.insert("query".to_string(), JsonValue::String(sql.to_string()));
    let req = HttpRequest {
        method: "POST".into(),
        path: "/api/v1/query".into(),
        query: String::new(),
        headers,
        body: JsonValue::Object(body).to_canonical_string().into_bytes(),
    };
    handle_request(db, &req)
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[test]
fn pgwire_scram_logins_and_named_role_statements_write_one_outcome_line_each() {
    let (dir, db) = open_db("pg_scram");
    let tid = TraceId::new_random();
    let tid_hex = tid.to_hex();
    ingest_probe_span(&db, tid);
    // PGwire answers `SET ...` locally, so seed the policy in-process; the drop goes over psql.
    db.query("SET GEO RESIDENCY POLICY 'acme206' REGION 'eu-west-1'")
        .unwrap();

    let mut pg_cfg = PgWireConfig::new("127.0.0.1:0");
    pg_cfg.auth_mode = PgAuthMode::ScramSha256;
    let pg = spawn_pgwire_server_with_config(db.clone(), pg_cfg).unwrap();

    // Acceptance 2: one deny line per wrong SCRAM password, one success line per login.
    let denied_before = audit_rows(&db, "auth.pgwire.denied").len();
    for _ in 0..3 {
        let (code, msg) = pg_scram_connect(&pg.addr, "sec206", "wrong-pw-206w")
            .expect_err("a wrong SCRAM password must fail");
        assert_eq!(code, "28P01", "{msg}");
    }
    let denied = wait_for_rows(&db, "auth.pgwire.denied", denied_before + 3);
    assert_eq!(denied.len(), denied_before + 3, "{denied:?}");
    assert!(
        denied[denied_before..]
            .iter()
            .all(|r| *r == row("unverified", "28P01", "deny")),
        "{denied:?}"
    );

    let ok_before = audit_rows(&db, "auth.pgwire.success").len();
    let mut sec = pg_scram_connect(&pg.addr, "sec206", SEC_KEY).expect("SCRAM login as sec206");
    let ok_rows = audit_rows(&db, "auth.pgwire.success");
    assert_eq!(ok_rows.len(), ok_before + 1, "{ok_rows:?}");
    assert_eq!(ok_rows[ok_before], row("sec206", "PGwire", "allow"));

    // Acceptance 1 and 4 over psql: one sql.query line per statement, naming the role.
    let purge_sql = format!("PURGE TRACE '{tid_hex}'");
    for (sql, prefix) in [
        ("CREATE TABLE pg206w (id Int64) ENGINE = MergeTree ORDER BY id", "CREATE TABLE pg206w"),
        ("INSERT INTO pg206w VALUES (7)", "INSERT INTO pg206w"),
        ("DELETE FROM spans WHERE user_id = 'u206w'", "DELETE FROM spans"),
        (purge_sql.as_str(), "PURGE TRACE"),
        ("DROP GEO RESIDENCY POLICY 'acme206'", "DROP GEO RESIDENCY POLICY"),
        ("DELETE USER 'user-206w'", "DELETE USER"),
        ("DROP TABLE pg206w", "DROP TABLE pg206w"),
    ] {
        assert_one_sql_line(&db, sql, prefix, "sec206", "allow", || {
            pg_query(&mut sec, sql).unwrap_or_else(|e| panic!("`{sql}` over psql failed: {e:?}"))
        });
    }
    assert_eq!(audit_rows(&db, "trace.purge"), vec![row("sec206", &tid_hex, "allow")]);
    assert_eq!(
        audit_rows(&db, "geo.residency.delete"),
        vec![row("sec206", "acme206", "allow")]
    );
    let gdpr = audit_rows(&db, "gdpr.delete");
    assert_eq!(gdpr.len(), 1, "{gdpr:?}");
    assert_eq!(gdpr[0].0, "sec206", "DELETE USER over psql must name the role, not \"admin\"");

    // Acceptance 5 control: CREATE ROLE over psql still writes exactly one rbac.change line
    // (next to its one sql.query line). `open_db` already wrote rbac.change lines, so count
    // the delta.
    let rbac_before = audit_rows(&db, "rbac.change").len();
    let create_role = "CREATE ROLE probe206w";
    assert_one_sql_line(&db, create_role, create_role, "sec206", "allow", || {
        pg_query(&mut sec, create_role)
            .unwrap_or_else(|e| panic!("`{create_role}` over psql failed: {e:?}"))
    });
    let rbac = audit_rows(&db, "rbac.change");
    assert_eq!(
        rbac[rbac_before..].to_vec(),
        vec![row("sec206", "create_role:probe206w", "success")],
        "CREATE ROLE over psql must write exactly one rbac.change line: {rbac:?}"
    );

    // A statement the role may not run writes one deny line naming that role.
    let mut viewer =
        pg_scram_connect(&pg.addr, "viewer206", VIEWER_KEY).expect("SCRAM login as viewer206");
    let denied_sql = "CREATE TABLE denied206w (id Int64) ENGINE = MergeTree ORDER BY id";
    let (code, msg) = assert_one_sql_line(
        &db,
        denied_sql,
        "CREATE TABLE denied206w",
        "viewer206",
        "deny",
        || pg_query(&mut viewer, denied_sql).expect_err("viewer206 cannot create tables"),
    );
    assert_eq!(code, "42501", "{msg}");

    assert!(db.audit_logger().verify_chain().unwrap().valid);
    drop(sec);
    drop(viewer);
    pg.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn clickhouse_native_socket_statements_write_one_outcome_line_each() {
    let (dir, db) = open_db("ch_socket");
    let tid = TraceId::new_random();
    let tid_hex = tid.to_hex();
    ingest_probe_span(&db, tid);
    db.query("SET GEO RESIDENCY POLICY 'beta206' REGION 'eu-west-1'")
        .unwrap();
    let ch = spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).unwrap();
    let port = ch.addr.port();

    let purge_sql = format!("PURGE TRACE '{tid_hex}'");
    for (sql, prefix) in [
        ("CREATE TABLE ch206w (id Int64) ENGINE = MergeTree ORDER BY id", "CREATE TABLE ch206w"),
        ("INSERT INTO ch206w VALUES (5)", "INSERT INTO ch206w"),
        ("DELETE FROM spans WHERE user_id = 'u206w'", "DELETE FROM spans"),
        (purge_sql.as_str(), "PURGE TRACE"),
        ("DROP GEO RESIDENCY POLICY 'beta206'", "DROP GEO RESIDENCY POLICY"),
        ("DROP TABLE ch206w", "DROP TABLE ch206w"),
    ] {
        assert_one_sql_line(&db, sql, prefix, "sec206", "allow", || {
            ch_tcp_query(port, SEC_KEY, sql)
                .unwrap_or_else(|e| panic!("`{sql}` over ClickHouse TCP failed: {e:?}"))
        });
    }
    assert_eq!(audit_rows(&db, "trace.purge"), vec![row("sec206", &tid_hex, "allow")]);
    assert_eq!(
        audit_rows(&db, "geo.residency.delete"),
        vec![row("sec206", "beta206", "allow")]
    );

    let denied_sql = "CREATE TABLE ch_denied206w (id Int64) ENGINE = MergeTree ORDER BY id";
    let (code, msg) = assert_one_sql_line(
        &db,
        denied_sql,
        "CREATE TABLE ch_denied206w",
        "viewer206",
        "deny",
        || ch_tcp_query(port, VIEWER_KEY, denied_sql).expect_err("viewer206 cannot create tables"),
    );
    assert_eq!(code, 497, "{msg}");

    assert!(db.audit_logger().verify_chain().unwrap().valid);
    ch.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Acceptance 5 control: a wrong key over a real ClickHouse native socket is refused at Hello
/// with code 516 and writes exactly one `auth.denied` line; the right key still logs in.
#[test]
fn clickhouse_native_socket_wrong_key_writes_one_auth_denied_line() {
    let (dir, db) = open_db("ch_denied");
    let ch = spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).unwrap();
    let port = ch.addr.port();

    let before = audit_rows(&db, "auth.denied").len();
    let (code, msg) = ch_tcp_query(port, "wrong-key-206w", "SELECT 1")
        .expect_err("a wrong ClickHouse password must be refused");
    assert_eq!(code, 516, "{msg}");
    let denied = wait_for_rows(&db, "auth.denied", before + 1);
    assert_eq!(
        denied[before..].to_vec(),
        vec![row("unknown", "invalid_credentials", "deny")],
        "one wrong key over ClickHouse TCP must write exactly one auth.denied line"
    );

    // Positive control: the right key logs in and runs a query without another deny line.
    ch_tcp_query(port, SEC_KEY, "SELECT 1")
        .unwrap_or_else(|e| panic!("SELECT 1 over ClickHouse TCP with the right key failed: {e:?}"));
    assert_eq!(audit_rows(&db, "auth.denied").len(), before + 1);

    assert!(db.audit_logger().verify_chain().unwrap().valid);
    ch.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Acceptance 5 control on HTTP: the repro step-2 statement set sent to `POST /api/v1/query`
/// writes exactly one `sql.query` line per statement, naming the role, with no duplicate from
/// the HTTP handler. Purge and geo-policy changes keep their own action lines.
#[test]
fn http_query_step2_statements_write_one_sql_query_line_each() {
    let (dir, db) = open_db("http_step2");
    let tid = TraceId::new_random();
    let tid_hex = tid.to_hex();
    ingest_probe_span(&db, tid);

    let purge_sql = format!("PURGE TRACE '{tid_hex}'");
    for (sql, prefix) in [
        ("CREATE TABLE http206w (id Int64) ENGINE = MergeTree ORDER BY id", "CREATE TABLE http206w"),
        ("INSERT INTO http206w VALUES (3)", "INSERT INTO http206w"),
        ("DELETE FROM spans WHERE user_id = 'u206w'", "DELETE FROM spans"),
        (purge_sql.as_str(), "PURGE TRACE"),
        ("SET GEO RESIDENCY POLICY 'gamma206' REGION 'eu-west-1'", "SET GEO RESIDENCY POLICY"),
        ("DROP GEO RESIDENCY POLICY 'gamma206'", "DROP GEO RESIDENCY POLICY"),
        ("DROP TABLE http206w", "DROP TABLE http206w"),
    ] {
        let resp = assert_one_sql_line(&db, sql, prefix, "sec206", "allow", || {
            http_query(&db, SEC_KEY, sql)
        });
        assert_eq!(
            resp.status,
            200,
            "`{sql}` over HTTP: {}",
            String::from_utf8_lossy(&resp.body)
        );
    }
    assert_eq!(audit_rows(&db, "trace.purge"), vec![row("sec206", &tid_hex, "allow")]);
    assert_eq!(
        audit_rows(&db, "geo.residency.delete"),
        vec![row("sec206", "gamma206", "allow")]
    );
    let geo_set = audit_rows(&db, "geo.residency.set");
    assert_eq!(geo_set.len(), 1, "{geo_set:?}");
    assert_eq!(geo_set[0].0, "sec206", "{geo_set:?}");

    assert!(db.audit_logger().verify_chain().unwrap().valid);
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn oidc_rest_trace_purge_records_subject_and_outcome() {
    let dir = temp_dir("oidc_purge");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let secret = "tra206w-oidc-hs256-secret-32-bytes!";
    let mut oidc = OidcConfig::new("https://idp.tra206w.example", "trajectdb-api");
    oidc.hs256_secret = Some(secret.into());
    oidc.admin_roles = vec!["platform_admin".into()];
    db.configure_oidc(oidc).expect("configure OIDC");

    let tid = TraceId::new_random();
    let tid_hex = tid.to_hex();
    ingest_probe_span(&db, tid);

    let exp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    let mint = |sub: &str, role: &str, tenant: Option<&str>| -> String {
        let mut claims = BTreeMap::new();
        claims.insert("iss".into(), JsonValue::String("https://idp.tra206w.example".into()));
        claims.insert("aud".into(), JsonValue::String("trajectdb-api".into()));
        claims.insert("sub".into(), JsonValue::String(sub.into()));
        claims.insert("exp".into(), JsonValue::Int(exp as i64));
        claims.insert("role".into(), JsonValue::String(role.into()));
        if let Some(t) = tenant {
            claims.insert("tenant_id".into(), JsonValue::String(t.into()));
        }
        sign_jwt_hs256(None, &claims, secret.as_bytes())
    };
    let path = format!("/api/v1/traces/{tid_hex}");

    // A read-only tenant JWT is refused with 403 and a deny line naming its subject.
    let viewer = mint("viewer@tra206w", "viewer", Some("acme"));
    let denied = req_http(&db, "DELETE", &path, Some(&viewer));
    assert_eq!(denied.status, 403, "{}", String::from_utf8_lossy(&denied.body));

    // An admin JWT purges the trace and the line names its subject and the outcome.
    let admin = mint("admin@tra206w", "platform_admin", None);
    let purged = req_http(&db, "DELETE", &path, Some(&admin));
    assert_eq!(purged.status, 200, "{}", String::from_utf8_lossy(&purged.body));

    assert_eq!(
        audit_rows(&db, "trace.purge"),
        vec![
            row("viewer@tra206w", &tid_hex, "deny"),
            row("admin@tra206w", &tid_hex, "allow"),
        ]
    );
    assert!(db.audit_logger().verify_chain().unwrap().valid);
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
