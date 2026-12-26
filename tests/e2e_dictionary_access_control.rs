//! End-to-end security tests for dictionary lookup access control (`dictGet*`,
//! `dictGetOrDefault`, `dictGetOrNull`, `dictHas`) across all five query protocols:
//! - REST HTTP (`POST /api/v1/query`)
//! - ClickHouse HTTP (`POST /`)
//! - ClickHouse Native TCP
//! - PGwire v3 (SCRAM-SHA-256)
//! - Arrow Flight SQL (HTTP/2 gRPC `GetFlightInfo` + `DoGet`)

use std::collections::{HashMap, HashSet};
use std::io::{BufReader, BufWriter, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use trajectdb::codec::base64::{base64_decode, base64_encode};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::codec::protobuf::{ProtoReader, ProtoWriter, WireType};
use trajectdb::crypto::blake3::{hmac_sha256, sha256};
use trajectdb::security::pbkdf2_hmac_sha256;
use trajectdb::server::clickhouse_tcp::{
    read_ch_string, read_varint, spawn_clickhouse_tcp_server, write_ch_string, write_varint,
};
use trajectdb::server::grpc::{
    spawn_grpc_server, GrpcServerConfig, FLIGHT_SQL_CMD_STATEMENT_QUERY,
};
use trajectdb::server::http::spawn_server;
use trajectdb::server::pgwire::{spawn_pgwire_server_with_config, PgAuthMode, PgWireConfig};
use trajectdb::{DbConfig, DbError, RoleDef, TrajectDb};

static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(1);

const ADMIN_KEY: &str = "k-dict-acl-admin-9001";
const ANALYST_KEY: &str = "k-dict-acl-analyst-9002";
const TENANT_A_KEY: &str = "k-dict-acl-tenant-a-9003";
const CREATOR_KEY: &str = "k-dict-acl-creator-9004";
const PEER_HR_KEY: &str = "k-dict-acl-peer-hr-9005";

const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const FRAME_DATA: u8 = 0x0;
const FRAME_HEADERS: u8 = 0x1;
const FRAME_SETTINGS: u8 = 0x4;
const FLAG_END_STREAM: u8 = 0x1;
const FLAG_ACK: u8 = 0x1;
const FLAG_END_HEADERS: u8 = 0x4;

struct TempDb {
    dir: PathBuf,
    db: TrajectDb,
}

impl TempDb {
    fn open(tag: &str) -> Self {
        let id = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "tdb_dict_acl_e2e_{tag}_{}_{}",
            std::process::id(),
            id
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");
        Self { dir, db }
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn seed_core_fixture(db: &TrajectDb) {
    db.query(&format!(
        "CREATE ROLE admin_ctrl SUPERUSER WRITE API_KEY '{ADMIN_KEY}'"
    ))
    .unwrap();
    db.query("CREATE TABLE payroll (emp_id UInt64, salary String) ENGINE = MergeTree() ORDER BY emp_id")
        .unwrap();
    db.query("CREATE TABLE public_info (id UInt64, v String) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db.query(
        "CREATE TABLE orders (id UInt64, customer String, note String) ENGINE = MergeTree() ORDER BY id",
    )
    .unwrap();

    db.query("INSERT INTO payroll VALUES (1, 'salary_emp_1_120k'), (2, 'salary_emp_2_250k')")
        .unwrap();
    db.query("INSERT INTO public_info VALUES (1, 'pub_1'), (2, 'pub_2')")
        .unwrap();
    db.query(
        "INSERT INTO orders VALUES (1, 'A', 'order_note_a_ok'), (2, 'B', 'order_note_b_secret')",
    )
    .unwrap();

    db.query(
        "CREATE DICTIONARY payroll_dict (emp_id UInt64, salary String DEFAULT '') \
         PRIMARY KEY emp_id SOURCE(CLICKHOUSE(TABLE 'payroll')) LIFETIME(0) LAYOUT(HASHED())",
    )
    .unwrap();
    db.query(
        "CREATE DICTIONARY orders_dict (id UInt64, customer String DEFAULT '', note String DEFAULT '') \
         PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'orders')) LIFETIME(0) LAYOUT(HASHED())",
    )
    .unwrap();
    db.query(
        "CREATE DICTIONARY orders_notes_only (id UInt64, note String DEFAULT '') \
         PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'orders')) LIFETIME(0) LAYOUT(HASHED())",
    )
    .unwrap();

    db.query(&format!("CREATE ROLE analyst API_KEY '{ANALYST_KEY}'"))
        .unwrap();
    db.query("GRANT SELECT ON public_info TO analyst").unwrap();

    db.query(&format!("CREATE ROLE tenant_a API_KEY '{TENANT_A_KEY}'"))
        .unwrap();
    db.query("GRANT SELECT ON orders TO tenant_a").unwrap();
    db.query("CREATE POLICY orders_a ON orders FOR tenant_a USING (customer = 'A')")
        .unwrap();
}

// ---------------------------------------------------------------------------------------------
// Minimal HTTP/1.1 client (REST /api/v1/query + ClickHouse HTTP /)
// ---------------------------------------------------------------------------------------------

fn http_req(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("http connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body_part) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let is_chunked = head
        .lines()
        .any(|l| l.to_ascii_lowercase().contains("transfer-encoding: chunked"));
    let decoded = if is_chunked {
        decode_chunked(body_part)
    } else {
        body_part.to_string()
    };
    (status, decoded)
}

fn decode_chunked(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some((len_hex, after)) = rest.split_once("\r\n") {
        let len = usize::from_str_radix(len_hex.trim(), 16).unwrap_or(0);
        if len == 0 {
            break;
        }
        if after.len() >= len {
            out.push_str(&after[..len]);
            rest = after[len..].strip_prefix("\r\n").unwrap_or(&after[len..]);
        } else {
            out.push_str(after);
            break;
        }
    }
    out
}

fn rest_query(addr: &str, api_key: &str, sql: &str) -> (u16, String) {
    let body = format!(r#"{{"sql":{}}}"#, JsonValue::String(sql.to_string()).to_canonical_string());
    let auth = format!("Bearer {api_key}");
    http_req(
        addr,
        "POST",
        "/api/v1/query",
        &[
            ("Authorization", auth.as_str()),
            ("Content-Type", "application/json"),
        ],
        &body,
    )
}

fn ch_http_query(addr: &str, api_key: &str, sql: &str) -> (u16, String) {
    http_req(addr, "POST", "/", &[("X-API-Key", api_key)], sql)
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

fn parse_pg_error(body: &[u8]) -> (String, String) {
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

fn parse_pg_data_row(body: &[u8]) -> Vec<Option<String>> {
    let ncols = u16::from_be_bytes(body[0..2].try_into().unwrap()) as usize;
    let mut pos = 2usize;
    let mut row = Vec::with_capacity(ncols);
    for _ in 0..ncols {
        let len = i32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
        pos += 4;
        if len < 0 {
            row.push(None);
        } else {
            let n = len as usize;
            row.push(Some(
                String::from_utf8_lossy(&body[pos..pos + n]).to_string(),
            ));
            pos += n;
        }
    }
    row
}

fn pg_scram_connect(addr: &str, user: &str, password: &str) -> TcpStream {
    let mut s = TcpStream::connect(addr).expect("connect pgwire");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut startup = Vec::new();
    startup.extend_from_slice(&196608u32.to_be_bytes());
    startup.extend_from_slice(format!("user\0{user}\0database\0default\0\0").as_bytes());
    s.write_all(&((startup.len() + 4) as u32).to_be_bytes())
        .unwrap();
    s.write_all(&startup).unwrap();
    s.flush().unwrap();

    let (tag, body) = pg_read_msg(&mut s);
    assert_eq!(tag, b'R', "expected AuthenticationSASL");
    assert_eq!(u32::from_be_bytes(body[0..4].try_into().unwrap()), 10);

    let c_nonce = "dictaclscramnonce99887";
    let c_first_bare = format!("n={user},r={c_nonce}");
    let c_first = format!("n,,{c_first_bare}");
    let mut sasl_init = Vec::new();
    sasl_init.extend_from_slice(b"SCRAM-SHA-256\0");
    sasl_init.extend_from_slice(&(c_first.len() as u32).to_be_bytes());
    sasl_init.extend_from_slice(c_first.as_bytes());
    pg_write_msg(&mut s, b'p', &sasl_init);

    let (tag, body) = pg_read_msg(&mut s);
    assert_eq!(tag, b'R', "SCRAM server-first failed for {user}");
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
            b'Z' => return s,
            b'E' => panic!("PGwire login error for {user}: {:?}", parse_pg_error(&b)),
            _ => {}
        }
    }
}

type PgRows = Vec<Vec<Option<String>>>;

fn pg_query_rows(
    s: &mut TcpStream,
    sql: &str,
) -> Result<PgRows, (String, String)> {
    let mut buf = sql.as_bytes().to_vec();
    buf.push(0);
    pg_write_msg(s, b'Q', &buf);
    let mut rows = Vec::new();
    let mut err: Option<(String, String)> = None;
    loop {
        let (tag, body) = pg_read_msg(s);
        match tag {
            b'D' => rows.push(parse_pg_data_row(&body)),
            b'E' => err = Some(parse_pg_error(&body)),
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
// Minimal ClickHouse Native TCP client
// ---------------------------------------------------------------------------------------------

fn read_exact_n(reader: &mut BufReader<TcpStream>, n: usize) {
    let mut buf = vec![0u8; n];
    reader.read_exact(&mut buf).unwrap();
}

fn read_ch_column(reader: &mut BufReader<TcpStream>, ctype: &str, nrows: usize) -> Vec<String> {
    if nrows == 0 {
        return Vec::new();
    }
    if let Some(inner) = ctype
        .strip_prefix("LowCardinality(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let mut hdr = [0u8; 8];
        reader.read_exact(&mut hdr).unwrap();
        reader.read_exact(&mut hdr).unwrap();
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
        let dict = read_ch_column(reader, dict_inner, dict_len);
        reader.read_exact(&mut hdr).unwrap();
        let keys_len = u64::from_le_bytes(hdr) as usize;
        let mut out = Vec::with_capacity(keys_len);
        for _ in 0..keys_len {
            let mut kb = [0u8; 8];
            reader.read_exact(&mut kb[..key_width]).unwrap();
            let idx = u64::from_le_bytes(kb) as usize;
            out.push(dict.get(idx).cloned().unwrap_or_default());
        }
        return out;
    }
    if let Some(inner) = ctype
        .strip_prefix("Nullable(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let mut nulls = vec![0u8; nrows];
        reader.read_exact(&mut nulls).unwrap();
        let vals = read_ch_column(reader, inner, nrows);
        return nulls
            .into_iter()
            .zip(vals)
            .map(|(n, v)| if n != 0 { "NULL".to_string() } else { v })
            .collect();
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
        Some(w) => {
            read_exact_n(reader, w * nrows);
            vec!["<num>".to_string(); nrows]
        }
        None => (0..nrows)
            .map(|_| read_ch_string(reader, 1 << 20).unwrap())
            .collect(),
    }
}

fn ch_tcp_query_values(port: u16, password: &str, sql: &str) -> Result<Vec<String>, (i32, String)> {
    let stream = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect ch tcp");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut writer = BufWriter::new(stream);

    let rev = 54405u64;
    write_varint(&mut writer, 0).unwrap();
    write_ch_string(&mut writer, "dict-acl-ch").unwrap();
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

    write_varint(&mut writer, 1).unwrap();
    write_ch_string(&mut writer, "dict-acl-q").unwrap();
    writer.write_all(&[1u8]).unwrap();
    write_ch_string(&mut writer, "tester").unwrap();
    write_ch_string(&mut writer, "dict-acl-q").unwrap();
    write_ch_string(&mut writer, "127.0.0.1:0").unwrap();
    writer.write_all(&[1u8]).unwrap();
    write_ch_string(&mut writer, "os_user").unwrap();
    write_ch_string(&mut writer, "localhost").unwrap();
    write_ch_string(&mut writer, "dict-acl-ch").unwrap();
    write_varint(&mut writer, 24).unwrap();
    write_varint(&mut writer, 8).unwrap();
    write_varint(&mut writer, used_rev).unwrap();
    write_ch_string(&mut writer, "quota-1").unwrap();
    if used_rev >= 54401 {
        write_varint(&mut writer, 0).unwrap();
    }
    write_ch_string(&mut writer, "").unwrap();
    write_varint(&mut writer, 2).unwrap();
    write_varint(&mut writer, 0).unwrap();
    write_ch_string(&mut writer, sql).unwrap();
    write_varint(&mut writer, 2).unwrap();
    write_ch_string(&mut writer, "").unwrap();
    write_varint(&mut writer, 0).unwrap();
    write_varint(&mut writer, 0).unwrap();
    write_varint(&mut writer, 0).unwrap();
    writer.flush().unwrap();

    let mut all_cells = Vec::new();
    loop {
        match read_varint(&mut reader).unwrap() {
            2 => return Err(read_exc(&mut reader)),
            5 => return Ok(all_cells),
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
                    all_cells.extend(read_ch_column(&mut reader, &ctype, nrows));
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
                return Err((-1, format!("unexpected ClickHouse TCP packet {other}")));
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Minimal HTTP/2 + gRPC Arrow Flight SQL client
// ---------------------------------------------------------------------------------------------

fn write_h2_frame(
    s: &mut TcpStream,
    ftype: u8,
    flags: u8,
    stream_id: u32,
    payload: &[u8],
) -> std::io::Result<()> {
    let len = payload.len();
    let hdr = [
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
        ftype,
        flags,
        ((stream_id >> 24) & 0x7f) as u8,
        ((stream_id >> 16) & 0xff) as u8,
        ((stream_id >> 8) & 0xff) as u8,
        (stream_id & 0xff) as u8,
    ];
    s.write_all(&hdr)?;
    if !payload.is_empty() {
        s.write_all(payload)?;
    }
    Ok(())
}

type H2Frame = (u8, u8, u32, Vec<u8>);

fn read_h2_frame(s: &mut TcpStream) -> std::io::Result<Option<H2Frame>> {
    let mut hdr = [0u8; 9];
    if s.read_exact(&mut hdr).is_err() {
        return Ok(None);
    }
    let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
    let ftype = hdr[3];
    let flags = hdr[4];
    let sid = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
    let mut payload = vec![0u8; len];
    if len > 0 {
        s.read_exact(&mut payload)?;
    }
    Ok(Some((ftype, flags, sid, payload)))
}

fn hpack_encode_int(out: &mut Vec<u8>, prefix_bits: u8, prefix_mask: u8, mut val: usize) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if val < max_prefix {
        out.push(prefix_mask | (val as u8));
    } else {
        out.push(prefix_mask | (max_prefix as u8));
        val -= max_prefix;
        while val >= 128 {
            out.push(((val & 0x7f) as u8) | 0x80);
            val >>= 7;
        }
        out.push(val as u8);
    }
}

fn hpack_encode_literal(out: &mut Vec<u8>, name: &str, value: &str) {
    out.push(0x00);
    hpack_encode_int(out, 7, 0x00, name.len());
    out.extend_from_slice(name.as_bytes());
    hpack_encode_int(out, 7, 0x00, value.len());
    out.extend_from_slice(value.as_bytes());
}

fn hpack_decode_int(data: &[u8], pos: &mut usize, prefix_bits: u8) -> Option<usize> {
    if *pos >= data.len() {
        return None;
    }
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let mut val = (data[*pos] & mask) as usize;
    *pos += 1;
    if val < mask as usize {
        return Some(val);
    }
    let mut shift = 0u32;
    loop {
        if *pos >= data.len() || shift > 28 {
            return None;
        }
        let b = data[*pos];
        *pos += 1;
        val += ((b & 0x7f) as usize) << shift;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
}

fn hpack_decode_string(data: &[u8], pos: &mut usize) -> Option<String> {
    if *pos >= data.len() {
        return None;
    }
    let len = hpack_decode_int(data, pos, 7)?;
    if *pos + len > data.len() {
        return None;
    }
    let s = String::from_utf8(data[*pos..*pos + len].to_vec()).ok()?;
    *pos += len;
    Some(s)
}

fn decode_response_headers(data: &[u8], out: &mut HashMap<String, String>) {
    let mut pos = 0usize;
    while pos < data.len() {
        let b = data[pos];
        if (b & 0x80) != 0 {
            let idx = hpack_decode_int(data, &mut pos, 7).unwrap_or(0);
            if idx == 8 {
                out.insert(":status".into(), "200".into());
            }
        } else if (b & 0x40) != 0 {
            let idx = hpack_decode_int(data, &mut pos, 6).unwrap_or(0);
            let name = if idx == 0 {
                hpack_decode_string(data, &mut pos).unwrap_or_default()
            } else {
                String::new()
            };
            let val = hpack_decode_string(data, &mut pos).unwrap_or_default();
            if !name.is_empty() {
                out.insert(name.to_ascii_lowercase(), val);
            }
        } else if (b & 0x20) != 0 {
            let _ = hpack_decode_int(data, &mut pos, 5);
        } else {
            let idx = hpack_decode_int(data, &mut pos, 4).unwrap_or(0);
            let name = if idx == 0 {
                hpack_decode_string(data, &mut pos).unwrap_or_default()
            } else {
                String::new()
            };
            let val = hpack_decode_string(data, &mut pos).unwrap_or_default();
            if !name.is_empty() {
                out.insert(name.to_ascii_lowercase(), val);
            }
        }
    }
}

fn pack_grpc_msg(proto: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + proto.len());
    out.push(0);
    out.extend_from_slice(&(proto.len() as u32).to_be_bytes());
    out.extend_from_slice(proto);
    out
}

fn grpc_call(addr: &str, path: &str, proto: &[u8], api_key: &str) -> (u32, String, Vec<Vec<u8>>) {
    let mut s = TcpStream::connect(addr).expect("connect grpc");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(H2_PREFACE).unwrap();
    write_h2_frame(&mut s, FRAME_SETTINGS, 0, 0, &[]).unwrap();

    let mut hdrs = Vec::new();
    hpack_encode_literal(&mut hdrs, ":method", "POST");
    hpack_encode_literal(&mut hdrs, ":scheme", "http");
    hpack_encode_literal(&mut hdrs, ":path", path);
    hpack_encode_literal(&mut hdrs, "content-type", "application/grpc");
    hpack_encode_literal(&mut hdrs, "authorization", &format!("Bearer {api_key}"));

    write_h2_frame(&mut s, FRAME_HEADERS, FLAG_END_HEADERS, 1, &hdrs).unwrap();
    let body = pack_grpc_msg(proto);
    write_h2_frame(&mut s, FRAME_DATA, FLAG_END_STREAM, 1, &body).unwrap();
    s.flush().unwrap();

    let mut resp_hdrs = HashMap::new();
    let mut resp_data = Vec::new();
    while let Ok(Some((ftype, flags, sid, payload))) = read_h2_frame(&mut s) {
        if ftype == FRAME_SETTINGS && (flags & FLAG_ACK) == 0 {
            let _ = write_h2_frame(&mut s, FRAME_SETTINGS, FLAG_ACK, 0, &[]);
            let _ = s.flush();
        } else if sid == 1 && ftype == FRAME_HEADERS {
            decode_response_headers(&payload, &mut resp_hdrs);
            if (flags & FLAG_END_STREAM) != 0 {
                break;
            }
        } else if sid == 1 && ftype == FRAME_DATA {
            resp_data.extend_from_slice(&payload);
            if (flags & FLAG_END_STREAM) != 0 {
                break;
            }
        }
    }
    let status = resp_hdrs
        .get("grpc-status")
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(99);
    let message = resp_hdrs.get("grpc-message").cloned().unwrap_or_default();
    let mut msgs = Vec::new();
    let mut pos = 0usize;
    while pos + 5 <= resp_data.len() {
        let mlen = u32::from_be_bytes(resp_data[pos + 1..pos + 5].try_into().unwrap()) as usize;
        if pos + 5 + mlen > resp_data.len() {
            break;
        }
        msgs.push(resp_data[pos + 5..pos + 5 + mlen].to_vec());
        pos += 5 + mlen;
    }
    (status, message, msgs)
}

fn pb_any(type_url: &str, value: &[u8]) -> Vec<u8> {
    let mut pw = ProtoWriter::new();
    pw.write_string(1, type_url);
    if !value.is_empty() {
        pw.write_bytes(2, value);
    }
    pw.into_bytes()
}

fn pb_cmd_descriptor(cmd: &[u8]) -> Vec<u8> {
    let mut pw = ProtoWriter::new();
    pw.write_varint(1, 2);
    pw.write_bytes(2, cmd);
    pw.into_bytes()
}

fn pb_ticket(ticket_bytes: &[u8]) -> Vec<u8> {
    let mut pw = ProtoWriter::new();
    pw.write_bytes(1, ticket_bytes);
    pw.into_bytes()
}

fn parse_flight_info_tickets(flight_info_proto: &[u8]) -> Vec<Vec<u8>> {
    let mut r = ProtoReader::new(flight_info_proto);
    let mut tickets = Vec::new();
    while let Some((f, wt)) = r.read_tag().unwrap() {
        if f == 3 && wt == WireType::LengthDelimited {
            let ep = r.read_bytes().unwrap();
            let mut er = ProtoReader::new(ep);
            while let Some((ef, ewt)) = er.read_tag().unwrap() {
                if ef == 1 && ewt == WireType::LengthDelimited {
                    let tmsg = er.read_bytes().unwrap();
                    let mut tr = ProtoReader::new(tmsg);
                    while let Some((tf, twt)) = tr.read_tag().unwrap() {
                        if tf == 1 && twt == WireType::LengthDelimited {
                            tickets.push(tr.read_bytes().unwrap().to_vec());
                        } else {
                            tr.skip(twt).unwrap();
                        }
                    }
                } else {
                    er.skip(ewt).unwrap();
                }
            }
        } else {
            r.skip(wt).unwrap();
        }
    }
    tickets
}

fn flight_sql_query(addr: &str, api_key: &str, sql: &str) -> Result<Vec<u8>, (u32, String)> {
    let mut cmd = ProtoWriter::new();
    cmd.write_string(1, sql);
    let desc = pb_cmd_descriptor(&pb_any(FLIGHT_SQL_CMD_STATEMENT_QUERY, &cmd.into_bytes()));
    let (st, msg, info_msgs) = grpc_call(
        addr,
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
        &desc,
        api_key,
    );
    if st != 0 {
        return Err((st, msg));
    }
    let tickets = parse_flight_info_tickets(&info_msgs[0]);
    assert!(!tickets.is_empty(), "expected FlightInfo ticket for `{sql}`");
    let (gst, gmsg, data_msgs) = grpc_call(
        addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &pb_ticket(&tickets[0]),
        api_key,
    );
    if gst != 0 {
        return Err((gst, gmsg));
    }
    let mut payload = Vec::new();
    for m in data_msgs {
        payload.extend_from_slice(&m);
    }
    Ok(payload)
}

fn bytes_contain(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

// ---------------------------------------------------------------------------------------------
// Test 1: All 5 protocols enforce table SELECT grants and row policies on dictionary reads
// ---------------------------------------------------------------------------------------------

#[test]
fn dictionary_reads_enforce_select_grants_and_row_policies_on_all_five_protocols() {
    let tdb = TempDb::open("five_protocols");
    seed_core_fixture(&tdb.db);

    let http = spawn_server(tdb.db.clone(), "127.0.0.1:0", 4).expect("spawn http");
    let ch_tcp = spawn_clickhouse_tcp_server("127.0.0.1:0", tdb.db.clone()).expect("spawn ch tcp");
    let ch_port = ch_tcp.addr.port();
    let mut pg_cfg = PgWireConfig::new("127.0.0.1:0");
    pg_cfg.auth_mode = PgAuthMode::ScramSha256;
    let pg = spawn_pgwire_server_with_config(tdb.db.clone(), pg_cfg).expect("spawn pgwire");
    let grpc =
        spawn_grpc_server(tdb.db.clone(), GrpcServerConfig::new("127.0.0.1:0")).expect("spawn grpc");

    let table_control_denied = [
        "SELECT salary FROM payroll WHERE emp_id = 2",
        "SELECT * FROM payroll_dict",
    ];
    let dict_denied_queries = [
        "SELECT dictGet('payroll_dict','salary',toUInt64(2))",
        "SELECT dictGetString('payroll_dict','salary',toUInt64(1))",
        "SELECT id, dictGet('payroll_dict','salary',id) FROM public_info",
        "SELECT dictHas('payroll_dict',toUInt64(2))",
        "SELECT dictGetOrDefault('payroll_dict','salary',toUInt64(2),'fallback')",
        "SELECT dictGetOrNull('payroll_dict','salary',toUInt64(2))",
    ];
    let rls_table_ctrl = "SELECT note FROM orders WHERE id = 2";
    let rls_dict_b = "SELECT dictGet('orders_dict','note',toUInt64(2)), dictGet('orders_dict','customer',toUInt64(2))";
    let rls_dict_a = "SELECT dictGet('orders_dict','note',toUInt64(1)), dictGet('orders_dict','customer',toUInt64(1))";
    let rls_missing_col = "SELECT dictGet('orders_notes_only','note',toUInt64(2))";
    let admin_payroll_q = "SELECT dictGet('payroll_dict','salary',toUInt64(2))";

    // 1. REST /api/v1/query
    for sql in table_control_denied {
        let (st, body) = rest_query(&http.addr, ANALYST_KEY, sql);
        assert!(
            st == 400 || st == 403,
            "REST analyst control `{sql}` must be denied, got {st}: {body}"
        );
        assert!(
            body.to_ascii_lowercase().contains("permission denied"),
            "REST analyst control `{sql}` expected permission denied, got: {body}"
        );
    }
    for sql in dict_denied_queries {
        let (st, body) = rest_query(&http.addr, ANALYST_KEY, sql);
        assert_eq!(
            st, 403,
            "REST analyst `{sql}` must return exact 403 PermissionDenied, got {st}: {body}"
        );
        assert!(
            !body.contains("salary_emp_"),
            "REST analyst `{sql}` leaked salary: {body}"
        );
    }
    let (st_ctl, body_ctl) = rest_query(&http.addr, TENANT_A_KEY, rls_table_ctrl);
    assert_eq!(st_ctl, 200, "REST tenant_a table control: {body_ctl}");
    assert!(!body_ctl.contains("order_note_b_secret"));
    let (st_b, body_b) = rest_query(&http.addr, TENANT_A_KEY, rls_dict_b);
    assert_eq!(st_b, 200, "REST tenant_a orders_dict customer B: {body_b}");
    let parsed_b = json::parse(&body_b).unwrap();
    let row0 = &parsed_b.get("rows").unwrap().as_array().unwrap()[0];
    let vals_b: Vec<Option<&str>> = if let Some(arr) = row0.as_array() {
        arr.iter().map(|v| v.as_str()).collect()
    } else if let Some(obj) = row0.as_object() {
        obj.values().map(|v| v.as_str()).collect()
    } else {
        panic!("unexpected row shape: {body_b}");
    };
    assert_eq!(vals_b.len(), 2, "expected 2 columns: {body_b}");
    assert_eq!(vals_b[0], Some(""), "filtered note must be empty: {body_b}");
    assert_eq!(vals_b[1], Some(""), "filtered customer must be empty: {body_b}");
    assert!(!body_b.contains("order_note_b_secret"), "RLS leak: {body_b}");
    let (st_a, body_a) = rest_query(&http.addr, TENANT_A_KEY, rls_dict_a);
    assert_eq!(st_a, 200, "REST tenant_a orders_dict customer A: {body_a}");
    assert!(body_a.contains("order_note_a_ok"), "REST customer A missing: {body_a}");
    let (st_mc, body_mc) = rest_query(&http.addr, TENANT_A_KEY, rls_missing_col);
    assert_eq!(st_mc, 403, "REST missing RLS column must fail closed 403, got {st_mc}: {body_mc}");
    let (st_adm_p, body_adm_p) = rest_query(&http.addr, ADMIN_KEY, admin_payroll_q);
    assert_eq!(st_adm_p, 200, "REST admin payroll_dict: {body_adm_p}");
    assert!(body_adm_p.contains("salary_emp_2_250k"));
    let (st_adm_o, body_adm_o) = rest_query(&http.addr, ADMIN_KEY, rls_dict_b);
    assert_eq!(st_adm_o, 200, "REST admin orders_dict B: {body_adm_o}");
    assert!(body_adm_o.contains("order_note_b_secret"));

    // 2. ClickHouse HTTP /
    for sql in table_control_denied {
        let (st, body) = ch_http_query(&http.addr, ANALYST_KEY, sql);
        assert!(
            st == 400 || st == 403,
            "CH HTTP analyst control `{sql}` must be denied, got {st}: {body}"
        );
        assert!(body.to_ascii_lowercase().contains("permission denied"));
    }
    for sql in dict_denied_queries {
        let (st, body) = ch_http_query(&http.addr, ANALYST_KEY, sql);
        assert_eq!(
            st, 403,
            "CH HTTP analyst `{sql}` must return exact 403, got {st}: {body}"
        );
        assert!(body.contains("Code: 497"), "expected Code: 497, got: {body}");
        assert!(!body.contains("salary_emp_"), "CH HTTP leaked salary: {body}");
    }
    let (st_ctl, body_ctl) = ch_http_query(&http.addr, TENANT_A_KEY, rls_table_ctrl);
    assert_eq!(st_ctl, 200, "CH HTTP tenant_a control: {body_ctl}");
    assert!(!body_ctl.contains("order_note_b_secret"));
    let (st_b, body_b) = ch_http_query(&http.addr, TENANT_A_KEY, rls_dict_b);
    assert_eq!(st_b, 200, "CH HTTP tenant_a orders_dict B: {body_b}");
    assert!(!body_b.contains("order_note_b_secret"), "CH HTTP leaked customer B note: {body_b}");
    assert_eq!(body_b.trim(), "", "CH HTTP filtered customer B must be empty: {body_b:?}");
    let (st_a, body_a) = ch_http_query(&http.addr, TENANT_A_KEY, rls_dict_a);
    assert_eq!(st_a, 200, "CH HTTP tenant_a orders_dict A: {body_a}");
    assert!(body_a.contains("order_note_a_ok"), "CH HTTP customer A missing: {body_a}");
    let (st_mc, body_mc) = ch_http_query(&http.addr, TENANT_A_KEY, rls_missing_col);
    assert_eq!(st_mc, 403, "CH HTTP missing RLS col must be 403, got {st_mc}: {body_mc}");
    let (st_adm_p, body_adm_p) = ch_http_query(&http.addr, ADMIN_KEY, admin_payroll_q);
    assert_eq!(st_adm_p, 200, "CH HTTP admin payroll_dict: {body_adm_p}");
    assert!(body_adm_p.contains("salary_emp_2_250k"));
    let (st_adm_o, body_adm_o) = ch_http_query(&http.addr, ADMIN_KEY, rls_dict_b);
    assert_eq!(st_adm_o, 200, "CH HTTP admin orders_dict B: {body_adm_o}");
    assert!(body_adm_o.contains("order_note_b_secret"));

    // 3. ClickHouse Native TCP
    for sql in table_control_denied {
        let Err(err) = ch_tcp_query_values(ch_port, ANALYST_KEY, sql) else {
            panic!("CH TCP analyst control `{sql}` must be denied");
        };
        assert!(
            err.1.to_ascii_lowercase().contains("permission denied"),
            "CH TCP analyst control `{sql}` expected permission denied, got {err:?}"
        );
    }
    for sql in dict_denied_queries {
        let Err(err) = ch_tcp_query_values(ch_port, ANALYST_KEY, sql) else {
            panic!("CH TCP analyst `{sql}` must be denied");
        };
        assert_eq!(err.0, 497, "CH TCP analyst `{sql}` expected Code 497, got {err:?}");
    }
    let ctl_vals = ch_tcp_query_values(ch_port, TENANT_A_KEY, rls_table_ctrl).unwrap();
    assert!(ctl_vals.is_empty(), "CH TCP tenant_a control must be empty: {ctl_vals:?}");
    let b_vals = ch_tcp_query_values(ch_port, TENANT_A_KEY, rls_dict_b).unwrap();
    assert_eq!(b_vals, vec!["".to_string(), "".to_string()], "CH TCP filtered B: {b_vals:?}");
    let a_vals = ch_tcp_query_values(ch_port, TENANT_A_KEY, rls_dict_a).unwrap();
    assert_eq!(
        a_vals,
        vec!["order_note_a_ok".to_string(), "A".to_string()],
        "CH TCP customer A: {a_vals:?}"
    );
    let mc_err = ch_tcp_query_values(ch_port, TENANT_A_KEY, rls_missing_col)
        .expect_err("CH TCP missing RLS column must fail closed");
    assert_eq!(mc_err.0, 497, "expected ClickHouse ACCESS_DENIED (497), got {mc_err:?}");
    let adm_p = ch_tcp_query_values(ch_port, ADMIN_KEY, admin_payroll_q).unwrap();
    assert_eq!(adm_p, vec!["salary_emp_2_250k".to_string()]);
    let adm_o = ch_tcp_query_values(ch_port, ADMIN_KEY, rls_dict_b).unwrap();
    assert_eq!(adm_o, vec!["order_note_b_secret".to_string(), "B".to_string()]);

    // 4. PGwire v3 (SCRAM-SHA-256)
    let mut pg_analyst = pg_scram_connect(&pg.addr, "analyst", ANALYST_KEY);
    let mut pg_tenant_a = pg_scram_connect(&pg.addr, "tenant_a", TENANT_A_KEY);
    let mut pg_admin = pg_scram_connect(&pg.addr, "admin_ctrl", ADMIN_KEY);
    for sql in table_control_denied {
        let Err(err) = pg_query_rows(&mut pg_analyst, sql) else {
            panic!("PGwire analyst control `{sql}` must be denied");
        };
        assert!(
            err.1.to_ascii_lowercase().contains("permission denied"),
            "PGwire analyst control `{sql}` expected permission denied, got {err:?}"
        );
    }
    for sql in dict_denied_queries {
        let Err(err) = pg_query_rows(&mut pg_analyst, sql) else {
            panic!("PGwire analyst `{sql}` must be denied");
        };
        assert_eq!(err.0, "42501", "PGwire analyst `{sql}` expected 42501, got {err:?}");
    }
    let pg_ctl = pg_query_rows(&mut pg_tenant_a, rls_table_ctrl).unwrap();
    assert!(pg_ctl.is_empty(), "PGwire tenant_a control must be empty: {pg_ctl:?}");
    let pg_b = pg_query_rows(&mut pg_tenant_a, rls_dict_b).unwrap();
    assert_eq!(
        pg_b,
        vec![vec![Some(String::new()), Some(String::new())]],
        "PGwire filtered B: {pg_b:?}"
    );
    let pg_a = pg_query_rows(&mut pg_tenant_a, rls_dict_a).unwrap();
    assert_eq!(
        pg_a,
        vec![vec![Some("order_note_a_ok".to_string()), Some("A".to_string())]],
        "PGwire customer A: {pg_a:?}"
    );
    let pg_mc = pg_query_rows(&mut pg_tenant_a, rls_missing_col)
        .expect_err("PGwire missing RLS col must fail closed");
    assert_eq!(pg_mc.0, "42501", "expected SQLSTATE 42501, got {pg_mc:?}");
    let pg_adm_p = pg_query_rows(&mut pg_admin, admin_payroll_q).unwrap();
    assert_eq!(pg_adm_p, vec![vec![Some("salary_emp_2_250k".to_string())]]);
    let pg_adm_o = pg_query_rows(&mut pg_admin, rls_dict_b).unwrap();
    assert_eq!(
        pg_adm_o,
        vec![vec![Some("order_note_b_secret".to_string()), Some("B".to_string())]]
    );

    // 5. Arrow Flight SQL (gRPC GetFlightInfo + DoGet)
    for sql in table_control_denied {
        let Err(err) = flight_sql_query(&grpc.addr, ANALYST_KEY, sql) else {
            panic!("Flight SQL analyst control `{sql}` must be denied");
        };
        assert!(
            err.0 == 7 || err.0 == 3,
            "Flight SQL analyst control `{sql}` expected 7/3, got {err:?}"
        );
    }
    for sql in dict_denied_queries {
        let Err(err) = flight_sql_query(&grpc.addr, ANALYST_KEY, sql) else {
            panic!("Flight SQL analyst `{sql}` must be denied");
        };
        assert_eq!(
            err.0, 7,
            "Flight SQL analyst `{sql}` expected exact PERMISSION_DENIED(7), got {err:?}"
        );
    }
    let fl_ctl = flight_sql_query(&grpc.addr, TENANT_A_KEY, rls_table_ctrl).unwrap();
    assert!(!bytes_contain(&fl_ctl, b"order_note_b_secret"));
    let fl_b = flight_sql_query(&grpc.addr, TENANT_A_KEY, rls_dict_b).unwrap();
    assert!(
        !bytes_contain(&fl_b, b"order_note_b_secret"),
        "Flight SQL leaked customer B note"
    );
    let fl_a = flight_sql_query(&grpc.addr, TENANT_A_KEY, rls_dict_a).unwrap();
    assert!(
        bytes_contain(&fl_a, b"order_note_a_ok"),
        "Flight SQL customer A missing"
    );
    let fl_mc = flight_sql_query(&grpc.addr, TENANT_A_KEY, rls_missing_col)
        .expect_err("Flight SQL missing RLS col must fail closed");
    assert_eq!(fl_mc.0, 7, "expected gRPC PERMISSION_DENIED(7), got {fl_mc:?}");
    let fl_adm_p = flight_sql_query(&grpc.addr, ADMIN_KEY, admin_payroll_q).unwrap();
    assert!(bytes_contain(&fl_adm_p, b"salary_emp_2_250k"));
    let fl_adm_o = flight_sql_query(&grpc.addr, ADMIN_KEY, rls_dict_b).unwrap();
    assert!(bytes_contain(&fl_adm_o, b"order_note_b_secret"));
}

// ---------------------------------------------------------------------------------------------
// Test 2: Dictionary created by one non-admin role and queried by another across all 5 protocols
// ---------------------------------------------------------------------------------------------

#[test]
fn cross_role_created_dictionary_blocks_other_roles_on_all_five_protocols() {
    let tdb = TempDb::open("cross_role");
    seed_core_fixture(&tdb.db);

    tdb.db
        .query(&format!(
            "CREATE ROLE creator_role WRITE API_KEY '{CREATOR_KEY}'"
        ))
        .unwrap();
    tdb.db.query("GRANT SELECT ON payroll TO creator_role").unwrap();
    tdb.db.query("GRANT SELECT ON orders TO creator_role").unwrap();

    tdb.db
        .query(&format!("CREATE ROLE peer_hr API_KEY '{PEER_HR_KEY}'"))
        .unwrap();
    tdb.db.query("GRANT SELECT ON payroll TO peer_hr").unwrap();

    // Non-admin creator creates dictionaries over payroll and orders.
    tdb.db
        .query_as_role(
            "CREATE DICTIONARY creator_payroll_dict (emp_id UInt64, salary String DEFAULT '') \
             PRIMARY KEY emp_id SOURCE(CLICKHOUSE(TABLE 'payroll')) LIFETIME(0) LAYOUT(HASHED())",
            Some("creator_role"),
        )
        .unwrap();
    tdb.db
        .query_as_role(
            "CREATE DICTIONARY creator_orders_dict (id UInt64, customer String DEFAULT '', note String DEFAULT '') \
             PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'orders')) LIFETIME(0) LAYOUT(HASHED())",
            Some("creator_role"),
        )
        .unwrap();

    let http = spawn_server(tdb.db.clone(), "127.0.0.1:0", 4).expect("spawn http");
    let ch_tcp = spawn_clickhouse_tcp_server("127.0.0.1:0", tdb.db.clone()).expect("spawn ch tcp");
    let ch_port = ch_tcp.addr.port();
    let mut pg_cfg = PgWireConfig::new("127.0.0.1:0");
    pg_cfg.auth_mode = PgAuthMode::ScramSha256;
    let pg = spawn_pgwire_server_with_config(tdb.db.clone(), pg_cfg).expect("spawn pgwire");
    let grpc =
        spawn_grpc_server(tdb.db.clone(), GrpcServerConfig::new("127.0.0.1:0")).expect("spawn grpc");

    let q_pay = "SELECT dictGet('creator_payroll_dict','salary',toUInt64(2))";
    let q_pay_join = "SELECT id, dictGet('creator_payroll_dict','salary',id) FROM public_info";
    let q_ord = "SELECT dictGet('creator_orders_dict','note',toUInt64(2))";

    // Owner creator_role & admin_ctrl CAN read; analyst, peer_hr (even with SELECT ON payroll!),
    // and tenant_a MUST be denied on every protocol.
    for (role_label, key, sql) in [
        ("analyst", ANALYST_KEY, q_pay),
        ("analyst", ANALYST_KEY, q_pay_join),
        ("peer_hr", PEER_HR_KEY, q_pay),
        ("tenant_a", TENANT_A_KEY, q_ord),
    ] {
        let (st_r, body_r) = rest_query(&http.addr, key, sql);
        assert_eq!(st_r, 403, "REST {role_label} `{sql}`: {body_r}");
        let (st_c, body_c) = ch_http_query(&http.addr, key, sql);
        assert_eq!(st_c, 403, "CH HTTP {role_label} `{sql}`: {body_c}");
        let Err(ch_err) = ch_tcp_query_values(ch_port, key, sql) else {
            panic!("CH TCP {role_label} `{sql}` must fail");
        };
        assert_eq!(ch_err.0, 497, "CH TCP {role_label} `{sql}`: {ch_err:?}");
        let mut pg_conn = pg_scram_connect(&pg.addr, role_label, key);
        let Err(pg_err) = pg_query_rows(&mut pg_conn, sql) else {
            panic!("PGwire {role_label} `{sql}` must fail");
        };
        assert_eq!(pg_err.0, "42501", "PGwire {role_label} `{sql}`: {pg_err:?}");
        let Err(fl_err) = flight_sql_query(&grpc.addr, key, sql) else {
            panic!("Flight SQL {role_label} `{sql}` must fail");
        };
        assert_eq!(fl_err.0, 7, "Flight SQL {role_label} `{sql}`: {fl_err:?}");
    }

    // Positive controls for creator_role and admin_ctrl on all 5 protocols.
    for (user, key) in [("creator_role", CREATOR_KEY), ("admin_ctrl", ADMIN_KEY)] {
        let (st_r, body_r) = rest_query(&http.addr, key, q_pay);
        assert_eq!(st_r, 200, "REST {user}: {body_r}");
        assert!(body_r.contains("salary_emp_2_250k"));
        let (st_c, body_c) = ch_http_query(&http.addr, key, q_pay);
        assert_eq!(st_c, 200, "CH HTTP {user}: {body_c}");
        assert!(body_c.contains("salary_emp_2_250k"));
        assert_eq!(
            ch_tcp_query_values(ch_port, key, q_pay).unwrap(),
            vec!["salary_emp_2_250k".to_string()]
        );
        let mut pg_conn = pg_scram_connect(&pg.addr, user, key);
        assert_eq!(
            pg_query_rows(&mut pg_conn, q_pay).unwrap(),
            vec![vec![Some("salary_emp_2_250k".to_string())]]
        );
        let fl = flight_sql_query(&grpc.addr, key, q_pay).unwrap();
        assert!(bytes_contain(&fl, b"salary_emp_2_250k"));
    }
}

// ---------------------------------------------------------------------------------------------
// Test 3: Every dictionary function, SQL clause, dynamic name, inline dict & enumeration safety
// ---------------------------------------------------------------------------------------------

#[test]
fn all_dictionary_functions_clauses_and_enumeration_guards_fail_closed() {
    let tdb = TempDb::open("all_funcs_and_clauses");
    seed_core_fixture(&tdb.db);

    tdb.db
        .query("CREATE TABLE empty_pub (id UInt64, v String) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    tdb.db.query("GRANT SELECT ON empty_pub TO analyst").unwrap();
    tdb.db
        .query("INSERT INTO public_info VALUES (99, 'payroll_dict')")
        .unwrap();

    // Numeric / typed dictionary over payroll-like restricted table.
    tdb.db
        .query(
            "CREATE TABLE comp_metrics (emp_id UInt64, level Int64, band UInt64, bonus Float64, \
             badge UUID, updated DateTime64(6)) ENGINE = MergeTree() ORDER BY emp_id",
        )
        .unwrap();
    tdb.db
        .query(
            "INSERT INTO comp_metrics VALUES \
             (1, 7, 42, 12500.5, '11111111-2222-3333-4444-555555555555', 1700000000000000)",
        )
        .unwrap();
    tdb.db
        .query(
            "CREATE DICTIONARY comp_dict (\
             emp_id UInt64, level Int64 DEFAULT 0, band UInt64 DEFAULT 0, \
             bonus Float64 DEFAULT 0.0, badge UUID DEFAULT '', updated DateTime64(6) DEFAULT 0\
             ) PRIMARY KEY emp_id SOURCE(CLICKHOUSE(TABLE 'comp_metrics')) LIFETIME(0) LAYOUT(HASHED())",
        )
        .unwrap();

    // Inline admin dictionary without any source table.
    tdb.db
        .query(
            "CREATE DICTIONARY inline_secrets (k UInt64, secret String DEFAULT '') \
             PRIMARY KEY k SOURCE(INLINE()) LIFETIME(0) LAYOUT(HASHED())",
        )
        .unwrap();
    tdb.db
        .query("INSERT INTO inline_secrets VALUES (1, 'inline_top_secret')")
        .unwrap();

    // Every typed & sibling dictionary function + mixed-case spelling MUST fail closed for analyst.
    let analyst_denied = [
        "SELECT dictGet('payroll_dict', 'salary', toUInt64(2))",
        "SELECT DiCtGeT('payroll_dict', 'salary', toUInt64(2))",
        "SELECT dictGetString('payroll_dict', 'salary', toUInt64(1))",
        "SELECT dictGetStringOrDefault('payroll_dict', 'salary', toUInt64(1), 'x')",
        "SELECT dictGetOrDefault('payroll_dict', 'salary', toUInt64(1), 'x')",
        "SELECT dictGetOrNull('payroll_dict', 'salary', toUInt64(1))",
        "SELECT dictHas('payroll_dict', toUInt64(1))",
        "SELECT DiCtHaS('payroll_dict', toUInt64(1))",
        "SELECT dictGetInt64('comp_dict', 'level', toUInt64(1))",
        "SELECT dictGetInt64OrDefault('comp_dict', 'level', toUInt64(1), -1)",
        "SELECT dictGetInt32('comp_dict', 'level', toUInt64(1))",
        "SELECT dictGetUInt64('comp_dict', 'band', toUInt64(1))",
        "SELECT dictGetUInt64OrDefault('comp_dict', 'band', toUInt64(1), 0)",
        "SELECT dictGetUInt32('comp_dict', 'band', toUInt64(1))",
        "SELECT dictGetUInt8('comp_dict', 'band', toUInt64(1))",
        "SELECT dictGetFloat64('comp_dict', 'bonus', toUInt64(1))",
        "SELECT dictGetFloat64OrDefault('comp_dict', 'bonus', toUInt64(1), 0.0)",
        "SELECT dictGetFloat32('comp_dict', 'bonus', toUInt64(1))",
        "SELECT dictGetUUID('comp_dict', 'badge', toUInt64(1))",
        "SELECT dictGetDateTime('comp_dict', 'updated', toUInt64(1))",
        // Inline dictionary requires SELECT grant or ownership.
        "SELECT dictGet('inline_secrets', 'secret', toUInt64(1))",
        "SELECT dictHas('inline_secrets', toUInt64(1))",
        // SQL clause coverage: WHERE, GROUP BY, HAVING, ORDER BY, UNION ORDER BY, subquery,
        // empty table, WHERE 1=0, dynamic dictionary name, and EXPLAIN.
        "SELECT id FROM public_info WHERE dictHas('payroll_dict', id) = 1",
        "SELECT id, count() FROM public_info GROUP BY id HAVING dictHas('payroll_dict', id) = 1",
        "SELECT id, dictGet('payroll_dict', 'salary', id), count() FROM public_info GROUP BY id",
        "SELECT id FROM public_info ORDER BY dictGet('payroll_dict', 'salary', id)",
        "SELECT id FROM public_info UNION ALL SELECT id FROM public_info ORDER BY dictGet('payroll_dict', 'salary', id)",
        "SELECT id, dictGet('payroll_dict', 'salary', id) FROM empty_pub",
        "SELECT id, dictGet('payroll_dict', 'salary', id) FROM public_info WHERE 1 = 0",
        "SELECT id, dictGet(v, 'salary', toUInt64(2)) FROM public_info WHERE id = 99",
        "EXPLAIN SELECT id, dictGet('payroll_dict', 'salary', id) FROM public_info",
    ];
    for sql in analyst_denied {
        let Err(err) = tdb.db.query_as_role(sql, Some("analyst")) else {
            panic!("analyst `{sql}` must be denied");
        };
        assert!(
            err.to_string().to_ascii_lowercase().contains("permission denied"),
            "analyst `{sql}` expected permission denied, got: {err}"
        );
    }

    // Enumeration safety: existing denied dictionary and non-existent dictionary produce the same
    // PermissionDenied error shape.
    let err_real = tdb
        .db
        .query_as_role(
            "SELECT dictGet('payroll_dict', 'salary', toUInt64(2))",
            Some("analyst"),
        )
        .unwrap_err();
    let err_fake = tdb
        .db
        .query_as_role(
            "SELECT dictGet('nonexistent_secret_dict', 'salary', toUInt64(2))",
            Some("analyst"),
        )
        .unwrap_err();
    assert!(matches!(err_real, trajectdb::DbError::PermissionDenied(_)));
    assert!(matches!(err_fake, trajectdb::DbError::PermissionDenied(_)));

    // Zero existence oracle under RLS: filtered customer B row (id = 2) is completely
    // indistinguishable from absent key (id = 999) across dictHas, dictGetOrNull,
    // dictGetOrDefault, dictGet, and dictGetString.
    let rls_oracle = tdb
        .db
        .query_as_role(
            "SELECT \
                dictHas('orders_dict', toUInt64(1)), \
                dictHas('orders_dict', toUInt64(2)), \
                dictHas('orders_dict', toUInt64(999)), \
                dictGetOrNull('orders_dict', 'note', toUInt64(1)), \
                dictGetOrNull('orders_dict', 'note', toUInt64(2)), \
                dictGetOrNull('orders_dict', 'note', toUInt64(999)), \
                dictGetOrDefault('orders_dict', 'note', toUInt64(2), 'MISS'), \
                dictGetOrDefault('orders_dict', 'note', toUInt64(999), 'MISS'), \
                dictGetString('orders_dict', 'note', toUInt64(2)), \
                dictGetString('orders_dict', 'note', toUInt64(999))",
            Some("tenant_a"),
        )
        .unwrap();
    let r = &rls_oracle.rows[0];
    assert_eq!(r[0], JsonValue::Int(1));
    assert_eq!(r[1], JsonValue::Int(0));
    assert_eq!(r[2], JsonValue::Int(0));
    assert_eq!(r[3], JsonValue::String("order_note_a_ok".into()));
    assert_eq!(r[4], JsonValue::Null);
    assert_eq!(r[5], JsonValue::Null);
    assert_eq!(r[6], JsonValue::String("MISS".into()));
    assert_eq!(r[7], JsonValue::String("MISS".into()));
    assert_eq!(r[8], JsonValue::String(String::new()));
    assert_eq!(r[9], JsonValue::String(String::new()));

    // Granting SELECT on inline_secrets allows analyst to read it.
    tdb.db.query("GRANT SELECT ON inline_secrets TO analyst").unwrap();
    let ok_inline = tdb
        .db
        .query_as_role(
            "SELECT dictGet('inline_secrets', 'secret', toUInt64(1))",
            Some("analyst"),
        )
        .unwrap();
    assert_eq!(
        ok_inline.rows[0][0],
        JsonValue::String("inline_top_secret".into())
    );

    // DML & DDL default expressions also enforce dictionary access control without deadlocking.
    tdb.db
        .query("CREATE ROLE pub_writer WRITE API_KEY 'k-dict-acl-pub-writer'")
        .unwrap();
    tdb.db.query("GRANT WRITE ON public_info TO pub_writer").unwrap();
    for dml in [
        "INSERT INTO public_info VALUES (100, dictGet('payroll_dict', 'salary', toUInt64(2)))",
        "UPDATE public_info SET v = dictGet('payroll_dict', 'salary', toUInt64(2)) WHERE id = 1",
        "DELETE FROM public_info WHERE dictHas('payroll_dict', id) = 1",
        "CREATE TABLE leak_tbl (id UInt64, s String DEFAULT dictGet('payroll_dict', 'salary', toUInt64(2))) ENGINE = MergeTree() ORDER BY id",
    ] {
        let Err(err) = tdb.db.query_as_role(dml, Some("pub_writer")) else {
            panic!("pub_writer `{dml}` must be denied");
        };
        assert!(
            err.to_string().to_ascii_lowercase().contains("permission denied"),
            "pub_writer `{dml}` expected permission denied, got: {err}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Test 4: ON spans / ON * row policies + raw source values vs DEFAULT/NULL/case across 5 wires
// ---------------------------------------------------------------------------------------------

#[test]
fn spans_and_wildcard_rls_and_raw_source_values_enforced_on_all_five_protocols() {
    let tdb = TempDb::open("r2_spans_and_raw_rls");
    seed_core_fixture(&tdb.db);

    const SPANS_RLS_KEY: &str = "k-dict-acl-spans-rls-9010";
    const STAR_RLS_KEY: &str = "k-dict-acl-star-rls-9011";
    const EMPTY_POL_KEY: &str = "k-dict-acl-empty-pol-9012";

    tdb.db
        .query(&format!("CREATE ROLE spans_rls API_KEY '{SPANS_RLS_KEY}'"))
        .unwrap();
    tdb.db.query("GRANT SELECT ON orders TO spans_rls").unwrap();
    tdb.db
        .query("CREATE POLICY p_spans_cust ON spans FOR spans_rls USING (customer = 'A')")
        .unwrap();

    tdb.db
        .query(&format!("CREATE ROLE star_rls API_KEY '{STAR_RLS_KEY}'"))
        .unwrap();
    tdb.db.query("GRANT SELECT ON orders TO star_rls").unwrap();
    tdb.db
        .query("CREATE POLICY p_star_cust ON '*' FOR star_rls USING (customer = 'A')")
        .unwrap();

    // Source table with uppercase `Customer` and a NULL customer row, paired with dictionaries
    // declaring lowercase `customer` with DEFAULT 'A' and DEFAULT ''.
    tdb.db
        .query(
            "CREATE TABLE orders_rls_edge (id UInt64, Customer Nullable(String), note String) \
             ENGINE = MergeTree() ORDER BY id",
        )
        .unwrap();
    tdb.db
        .query(
            "INSERT INTO orders_rls_edge VALUES \
             (1, 'A', 'edge_a_ok'), (2, 'B', 'edge_b_secret'), (3, NULL, 'edge_null_secret')",
        )
        .unwrap();
    tdb.db
        .query(
            "CREATE DICTIONARY orders_default_a_dict \
             (id UInt64, customer String DEFAULT 'A', note String DEFAULT '') \
             PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'orders_rls_edge')) LIFETIME(0) LAYOUT(HASHED())",
        )
        .unwrap();
    tdb.db
        .query(
            "CREATE DICTIONARY orders_default_empty_dict \
             (id UInt64, customer String DEFAULT '', note String DEFAULT '') \
             PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'orders_rls_edge')) LIFETIME(0) LAYOUT(HASHED())",
        )
        .unwrap();

    tdb.db
        .query("GRANT SELECT ON orders_rls_edge TO tenant_a")
        .unwrap();
    tdb.db
        .query("CREATE POLICY p_edge_a ON orders_rls_edge FOR tenant_a USING (customer = 'A')")
        .unwrap();

    tdb.db
        .query(&format!("CREATE ROLE empty_pol API_KEY '{EMPTY_POL_KEY}'"))
        .unwrap();
    tdb.db
        .query("GRANT SELECT ON orders_rls_edge TO empty_pol")
        .unwrap();
    tdb.db
        .query("CREATE POLICY p_edge_empty ON orders_rls_edge FOR empty_pol USING (customer = '')")
        .unwrap();

    let http = spawn_server(tdb.db.clone(), "127.0.0.1:0", 4).expect("spawn http");
    let ch_tcp = spawn_clickhouse_tcp_server("127.0.0.1:0", tdb.db.clone()).expect("spawn ch tcp");
    let ch_port = ch_tcp.addr.port();
    let mut pg_cfg = PgWireConfig::new("127.0.0.1:0");
    pg_cfg.auth_mode = PgAuthMode::ScramSha256;
    let pg = spawn_pgwire_server_with_config(tdb.db.clone(), pg_cfg).expect("spawn pgwire");
    let grpc =
        spawn_grpc_server(tdb.db.clone(), GrpcServerConfig::new("127.0.0.1:0")).expect("spawn grpc");

    let q_ord_a = "SELECT dictGet('orders_dict','note',toUInt64(1))";
    let q_ord_b = "SELECT dictGet('orders_dict','note',toUInt64(2))";
    let q_ord_missing_col = "SELECT dictGet('orders_notes_only','note',toUInt64(2))";

    // Blocker 1: ON spans and ON * policies filter orders_dict and fail closed on orders_notes_only
    // across all 5 protocols. For `star_rls`, `ON '*'` also applies to the outer FROM table so
    // querying `FROM orders WHERE id = 1` passes the outer row while probing keys 1, 2, and the
    // column-omitting dictionary via `dictGet`.
    let block1_cases = [
        (
            "spans_rls",
            SPANS_RLS_KEY,
            q_ord_a,
            q_ord_b,
            q_ord_missing_col,
        ),
        (
            "star_rls",
            STAR_RLS_KEY,
            "SELECT dictGet('orders_dict','note',toUInt64(1)) FROM orders WHERE id = 1",
            "SELECT dictGet('orders_dict','note',toUInt64(2)) FROM orders WHERE id = 1",
            "SELECT dictGet('orders_notes_only','note',toUInt64(2)) FROM orders WHERE id = 1",
        ),
    ];
    for (user, key, q_a, q_b, q_mc) in block1_cases {
        let (st_a, body_a) = rest_query(&http.addr, key, q_a);
        assert_eq!(st_a, 200, "REST {user} A: {body_a}");
        assert!(body_a.contains("order_note_a_ok"), "REST {user} A: {body_a}");
        let (st_b, body_b) = rest_query(&http.addr, key, q_b);
        assert_eq!(st_b, 200, "REST {user} B: {body_b}");
        assert!(!body_b.contains("order_note_b_secret"), "REST {user} leaked B: {body_b}");
        let (st_mc, body_mc) = rest_query(&http.addr, key, q_mc);
        assert_eq!(st_mc, 403, "REST {user} missing col must be 403: {body_mc}");

        let (st_c_a, body_c_a) = ch_http_query(&http.addr, key, q_a);
        assert_eq!(st_c_a, 200, "CH HTTP {user} A: {body_c_a}");
        assert!(body_c_a.contains("order_note_a_ok"), "CH HTTP {user} A: {body_c_a}");
        let (st_c_b, body_c_b) = ch_http_query(&http.addr, key, q_b);
        assert_eq!(st_c_b, 200);
        assert_eq!(body_c_b.trim(), "", "CH HTTP {user} leaked B: {body_c_b}");
        let (st_c_mc, body_c_mc) = ch_http_query(&http.addr, key, q_mc);
        assert_eq!(st_c_mc, 403, "CH HTTP {user} missing col: {body_c_mc}");

        assert_eq!(
            ch_tcp_query_values(ch_port, key, q_a).unwrap(),
            vec!["order_note_a_ok".to_string()]
        );
        assert_eq!(
            ch_tcp_query_values(ch_port, key, q_b).unwrap(),
            vec![String::new()]
        );
        let Err(ch_mc) = ch_tcp_query_values(ch_port, key, q_mc) else {
            panic!("CH TCP {user} missing col must fail closed");
        };
        assert_eq!(ch_mc.0, 497);

        let mut pg_conn = pg_scram_connect(&pg.addr, user, key);
        assert_eq!(
            pg_query_rows(&mut pg_conn, q_a).unwrap(),
            vec![vec![Some("order_note_a_ok".to_string())]]
        );
        assert_eq!(
            pg_query_rows(&mut pg_conn, q_b).unwrap(),
            vec![vec![Some(String::new())]]
        );
        let Err(pg_mc) = pg_query_rows(&mut pg_conn, q_mc) else {
            panic!("PGwire {user} missing col must fail closed");
        };
        assert_eq!(pg_mc.0, "42501");

        let fl_a = flight_sql_query(&grpc.addr, key, q_a).unwrap();
        assert!(bytes_contain(&fl_a, b"order_note_a_ok"));
        let fl_b = flight_sql_query(&grpc.addr, key, q_b).unwrap();
        assert!(!bytes_contain(&fl_b, b"order_note_b_secret"));
        let Err(fl_mc) = flight_sql_query(&grpc.addr, key, q_mc) else {
            panic!("Flight SQL {user} missing col must fail closed");
        };
        assert_eq!(fl_mc.0, 7);
    }

    // Blocker 2: Actual source values (case-mismatched `Customer` + NULL) must NOT match DEFAULT
    // values across all 5 protocols.
    let q_edge_a = "SELECT dictGet('orders_default_a_dict','note',toUInt64(1))";
    let q_edge_b = "SELECT dictGet('orders_default_a_dict','note',toUInt64(2))";
    let q_edge_null = "SELECT dictGet('orders_default_a_dict','note',toUInt64(3))";
    let q_edge_empty_null = "SELECT dictGet('orders_default_empty_dict','note',toUInt64(3))";

    let mut pg_ta = pg_scram_connect(&pg.addr, "tenant_a", TENANT_A_KEY);
    let mut pg_emp = pg_scram_connect(&pg.addr, "empty_pol", EMPTY_POL_KEY);

    // tenant_a sees id=1 ('A'), must NOT see id=2 ('B') or id=3 (NULL) despite DEFAULT 'A'.
    let (st, body) = rest_query(&http.addr, TENANT_A_KEY, q_edge_a);
    assert_eq!(st, 200);
    assert!(body.contains("edge_a_ok"), "REST edge A: {body}");
    for (q, secret) in [(q_edge_b, "edge_b_secret"), (q_edge_null, "edge_null_secret")] {
        let (st_r, body_r) = rest_query(&http.addr, TENANT_A_KEY, q);
        assert_eq!(st_r, 200);
        assert!(!body_r.contains(secret), "REST leaked {secret}: {body_r}");
        let (st_c, body_c) = ch_http_query(&http.addr, TENANT_A_KEY, q);
        assert_eq!(st_c, 200);
        assert_eq!(body_c.trim(), "", "CH HTTP leaked {secret}: {body_c}");
        assert_eq!(
            ch_tcp_query_values(ch_port, TENANT_A_KEY, q).unwrap(),
            vec![String::new()]
        );
        assert_eq!(
            pg_query_rows(&mut pg_ta, q).unwrap(),
            vec![vec![Some(String::new())]]
        );
        let fl = flight_sql_query(&grpc.addr, TENANT_A_KEY, q).unwrap();
        assert!(!bytes_contain(&fl, secret.as_bytes()), "Flight SQL leaked {secret}");
    }

    // empty_pol (`USING customer = ''`) must NOT see NULL row (id=3) despite DEFAULT ''.
    let (st_r, body_r) = rest_query(&http.addr, EMPTY_POL_KEY, q_edge_empty_null);
    assert_eq!(st_r, 200);
    assert!(!body_r.contains("edge_null_secret"), "REST empty_pol leaked NULL row: {body_r}");
    let (st_c, body_c) = ch_http_query(&http.addr, EMPTY_POL_KEY, q_edge_empty_null);
    assert_eq!(st_c, 200);
    assert_eq!(body_c.trim(), "", "CH HTTP empty_pol leaked NULL row: {body_c}");
    assert_eq!(
        ch_tcp_query_values(ch_port, EMPTY_POL_KEY, q_edge_empty_null).unwrap(),
        vec![String::new()]
    );
    assert_eq!(
        pg_query_rows(&mut pg_emp, q_edge_empty_null).unwrap(),
        vec![vec![Some(String::new())]]
    );
    let fl_emp = flight_sql_query(&grpc.addr, EMPTY_POL_KEY, q_edge_empty_null).unwrap();
    assert!(!bytes_contain(&fl_emp, b"edge_null_secret"));

    // Admin positive control still reads both B and NULL rows.
    assert_eq!(
        ch_tcp_query_values(ch_port, ADMIN_KEY, q_edge_b).unwrap(),
        vec!["edge_b_secret".to_string()]
    );
    assert_eq!(
        ch_tcp_query_values(ch_port, ADMIN_KEY, q_edge_null).unwrap(),
        vec!["edge_null_secret".to_string()]
    );
}

// ---------------------------------------------------------------------------------------------
// Test 5: Wildcard SELECT ON * no-enumeration + can_admin (non-superuser) exemption
// ---------------------------------------------------------------------------------------------

#[test]
fn wildcard_role_no_enumeration_and_can_admin_exemption_across_protocols() {
    let tdb = TempDb::open("r2_enum_and_can_admin");
    seed_core_fixture(&tdb.db);

    const WILD_KEY: &str = "k-dict-acl-wild-9020";
    const OPS_ADMIN_KEY: &str = "k-dict-acl-ops-admin-9021";
    const OPS_NO_GRANT_KEY: &str = "k-dict-acl-ops-nogrant-9022";

    tdb.db
        .query(&format!("CREATE ROLE creator_role WRITE API_KEY '{CREATOR_KEY}'"))
        .unwrap();
    tdb.db.query("GRANT SELECT ON payroll TO creator_role").unwrap();
    tdb.db
        .query_as_role(
            "CREATE DICTIONARY creator_payroll_dict (emp_id UInt64, salary String DEFAULT '') \
             PRIMARY KEY emp_id SOURCE(CLICKHOUSE(TABLE 'payroll')) LIFETIME(0) LAYOUT(HASHED())",
            Some("creator_role"),
        )
        .unwrap();

    // Non-superuser, non-admin with wildcard SELECT ON *.
    tdb.db
        .query(&format!("CREATE ROLE wildcard_reader API_KEY '{WILD_KEY}'"))
        .unwrap();
    tdb.db.query("GRANT SELECT ON * TO wildcard_reader").unwrap();

    // Shared multi-tenant table + dictionary with project_id.
    tdb.db
        .query(
            "CREATE TABLE shared_proj (id String, project_id String, label String) \
             ENGINE = MergeTree() ORDER BY id",
        )
        .unwrap();
    tdb.db
        .query(
            "INSERT INTO shared_proj VALUES \
             ('id_a', 'proj_a', 'val_proj_a'), ('id_b', 'proj_b', 'val_proj_b')",
        )
        .unwrap();
    tdb.db
        .query(
            "CREATE DICTIONARY shared_proj_dict \
             (id String, project_id String DEFAULT '', label String DEFAULT '') \
             PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'shared_proj')) LIFETIME(0) LAYOUT(HASHED())",
        )
        .unwrap();

    // `can_admin` non-superuser WITH `SELECT ON *` and an `ON spans` policy -> must NOT be
    // tenant-filtered and MUST circumvention ownership (matching table SELECT and dev's dictGet).
    tdb.db
        .create_role(RoleDef {
            role_name: "ops_admin".into(),
            is_superuser: false,
            can_write: false,
            can_admin: true,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some(OPS_ADMIN_KEY.into()),
            created_ns: 0,
        })
        .unwrap();
    tdb.db
        .query("CREATE POLICY ops_spans ON spans FOR ops_admin USING (project_id = 'proj_a')")
        .unwrap();

    // `can_admin` non-superuser WITHOUT `SELECT ON payroll` -> still bound by allowed_tables.
    tdb.db
        .create_role(RoleDef {
            role_name: "ops_no_grant".into(),
            is_superuser: false,
            can_write: false,
            can_admin: true,
            allowed_tables: HashSet::from(["public_info".into()]),
            api_key: Some(OPS_NO_GRANT_KEY.into()),
            created_ns: 0,
        })
        .unwrap();

    let http = spawn_server(tdb.db.clone(), "127.0.0.1:0", 4).expect("spawn http");
    let ch_tcp = spawn_clickhouse_tcp_server("127.0.0.1:0", tdb.db.clone()).expect("spawn ch tcp");
    let ch_port = ch_tcp.addr.port();
    let mut pg_cfg = PgWireConfig::new("127.0.0.1:0");
    pg_cfg.auth_mode = PgAuthMode::ScramSha256;
    let pg = spawn_pgwire_server_with_config(tdb.db.clone(), pg_cfg).expect("spawn pgwire");
    let grpc =
        spawn_grpc_server(tdb.db.clone(), GrpcServerConfig::new("127.0.0.1:0")).expect("spawn grpc");

    // Blocker 3: wildcard SELECT ON * gets identical PermissionDenied for existing denied dict
    // and non-existent dict across all 5 protocols (zero existence oracle).
    let q_existing_denied = "SELECT dictGet('creator_payroll_dict','salary',toUInt64(2))";
    let q_nonexistent = "SELECT dictGet('totally_nonexistent_dict','salary',toUInt64(2))";
    let mut pg_wild = pg_scram_connect(&pg.addr, "wildcard_reader", WILD_KEY);
    for sql in [q_existing_denied, q_nonexistent] {
        let (st_r, body_r) = rest_query(&http.addr, WILD_KEY, sql);
        assert_eq!(st_r, 403, "REST wildcard `{sql}` must be 403: {body_r}");
        let (st_c, body_c) = ch_http_query(&http.addr, WILD_KEY, sql);
        assert_eq!(st_c, 403, "CH HTTP wildcard `{sql}` must be 403: {body_c}");
        let Err(ch_err) = ch_tcp_query_values(ch_port, WILD_KEY, sql) else {
            panic!("CH TCP wildcard `{sql}` must fail");
        };
        assert_eq!(ch_err.0, 497);
        let Err(pg_err) = pg_query_rows(&mut pg_wild, sql) else {
            panic!("PGwire wildcard `{sql}` must fail");
        };
        assert_eq!(pg_err.0, "42501");
        let Err(fl_err) = flight_sql_query(&grpc.addr, WILD_KEY, sql) else {
            panic!("Flight SQL wildcard `{sql}` must fail");
        };
        assert_eq!(fl_err.0, 7);
    }

    // Blocker 4: `can_admin` non-superuser sees proj_b row (no tenant filtering) AND creator's
    // dictionary, while `ops_no_grant` is still denied payroll_dict.
    let q_proj_b = "SELECT dictGet('shared_proj_dict','label','id_b'), dictHas('shared_proj_dict','id_b')";
    let (st_r, body_r) = rest_query(&http.addr, OPS_ADMIN_KEY, q_proj_b);
    assert_eq!(st_r, 200, "REST ops_admin proj_b: {body_r}");
    assert!(body_r.contains("val_proj_b"), "ops_admin must not be tenant-filtered: {body_r}");
    let (st_own, body_own) = rest_query(&http.addr, OPS_ADMIN_KEY, q_existing_denied);
    assert_eq!(st_own, 200, "REST ops_admin creator_payroll_dict: {body_own}");
    assert!(body_own.contains("salary_emp_2_250k"));

    let (st_ng, body_ng) = rest_query(
        &http.addr,
        OPS_NO_GRANT_KEY,
        "SELECT dictGet('payroll_dict','salary',toUInt64(2))",
    );
    assert_eq!(
        st_ng, 403,
        "can_admin without SELECT on payroll must still be denied: {body_ng}"
    );
}

// ---------------------------------------------------------------------------------------------
// Test 6: Dual tenant columns and default allow_extra_columns=true parity with table SELECT
// ---------------------------------------------------------------------------------------------

#[test]
fn dual_tenant_columns_and_default_extra_columns_match_table_select() {
    let tdb = TempDb::open("r3_dual_and_extra_cols");
    seed_core_fixture(&tdb.db);

    const PROJ_A_KEY: &str = "k-dict-acl-proj-a-9030";

    // Role with an `ON spans USING project_id = 'proj_a'` policy.
    tdb.db
        .query(&format!("CREATE ROLE proj_a_role API_KEY '{PROJ_A_KEY}'"))
        .unwrap();
    tdb.db
        .query("CREATE POLICY spans_proj_a ON spans FOR proj_a_role USING (project_id = 'proj_a')")
        .unwrap();

    // Case A: Dual tenant columns (`project_id` + `org_id`). The dictionary only declares
    // `project_id`; table SELECT only enforces the role's policy column (`project_id`), so
    // an `org_id` with a different value must NOT hide row 1.
    tdb.db
        .query(
            "CREATE TABLE dual_orders \
             (id UInt64, project_id String, org_id String, note String) \
             ENGINE = MergeTree() ORDER BY id",
        )
        .unwrap();
    tdb.db
        .query(
            "INSERT INTO dual_orders VALUES \
             (1, 'proj_a', 'org_shared', 'dual_a_ok'), \
             (2, 'proj_b', 'org_shared', 'dual_b_secret')",
        )
        .unwrap();
    tdb.db
        .query(
            "CREATE DICTIONARY dual_orders_dict \
             (id UInt64, project_id String DEFAULT '', note String DEFAULT '') \
             PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'dual_orders')) LIFETIME(0) LAYOUT(HASHED())",
        )
        .unwrap();
    tdb.db
        .query("GRANT SELECT ON dual_orders TO proj_a_role")
        .unwrap();

    // Case B: Default `allow_extra_columns = true` table with NO `project_id` column at all.
    // Table SELECT returns all rows; dictionary lookup MUST match instead of over-denying.
    tdb.db
        .query(
            "CREATE TABLE plain_catalog (id UInt64, label String) \
             ENGINE = MergeTree() ORDER BY id",
        )
        .unwrap();
    tdb.db
        .query("INSERT INTO plain_catalog VALUES (1, 'public_item_1')")
        .unwrap();
    tdb.db
        .query(
            "CREATE DICTIONARY plain_catalog_dict (id UInt64, label String DEFAULT '') \
             PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'plain_catalog')) LIFETIME(0) LAYOUT(HASHED())",
        )
        .unwrap();
    tdb.db
        .query("GRANT SELECT ON plain_catalog TO proj_a_role")
        .unwrap();

    // Case C: Default `allow_extra_columns = true` table whose rows actually carry an extra
    // undeclared `project_id` column. Omitting `project_id` from the dictionary MUST fail closed,
    // while declaring it MUST filter row 2 out cleanly.
    tdb.db
        .query(
            "CREATE TABLE extra_col_tbl (id UInt64, secret String) \
             ENGINE = MergeTree() ORDER BY id",
        )
        .unwrap();
    tdb.db
        .query(
            "INSERT INTO extra_col_tbl (id, secret, project_id) VALUES \
             (1, 'extra_a_ok', 'proj_a'), \
             (2, 'extra_b_secret', 'proj_b')",
        )
        .unwrap();
    tdb.db
        .query(
            "CREATE DICTIONARY extra_col_omitting_dict (id UInt64, secret String DEFAULT '') \
             PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'extra_col_tbl')) LIFETIME(0) LAYOUT(HASHED())",
        )
        .unwrap();
    tdb.db
        .query(
            "CREATE DICTIONARY extra_col_including_dict \
             (id UInt64, project_id String DEFAULT '', secret String DEFAULT '') \
             PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'extra_col_tbl')) LIFETIME(0) LAYOUT(HASHED())",
        )
        .unwrap();
    tdb.db
        .query("GRANT SELECT ON extra_col_tbl TO proj_a_role")
        .unwrap();

    // Verify table SELECT baseline matches dictionary visibility for Case A.
    let sel_dual_1 = tdb
        .db
        .query_as_role("SELECT note FROM dual_orders WHERE id = 1", Some("proj_a_role"))
        .expect("proj_a_role SELECT dual_orders id=1");
    assert_eq!(sel_dual_1.rows.len(), 1);
    assert_eq!(sel_dual_1.rows[0][0], JsonValue::String("dual_a_ok".into()));
    let sel_dual_2 = tdb
        .db
        .query_as_role("SELECT note FROM dual_orders WHERE id = 2", Some("proj_a_role"))
        .expect("proj_a_role SELECT dual_orders id=2");
    assert!(sel_dual_2.rows.is_empty());

    let dict_dual_1 = tdb
        .db
        .query_as_role(
            "SELECT dictGet('dual_orders_dict','note',toUInt64(1)), dictHas('dual_orders_dict',toUInt64(1))",
            Some("proj_a_role"),
        )
        .expect("proj_a_role dictGet dual_orders_dict id=1");
    assert_eq!(dict_dual_1.rows[0][0], JsonValue::String("dual_a_ok".into()));
    assert_eq!(dict_dual_1.rows[0][1], JsonValue::Int(1));

    let dict_dual_2 = tdb
        .db
        .query_as_role(
            "SELECT dictGet('dual_orders_dict','note',toUInt64(2)), dictHas('dual_orders_dict',toUInt64(2))",
            Some("proj_a_role"),
        )
        .expect("proj_a_role dictGet dual_orders_dict id=2");
    assert_eq!(dict_dual_2.rows[0][0], JsonValue::String(String::new()));
    assert_eq!(dict_dual_2.rows[0][1], JsonValue::Int(0));

    // Verify Case B: default allow_extra_columns=true without policy column matches SELECT,
    // including when the dictionary itself declares an unused `project_id` attribute.
    tdb.db
        .query(
            "CREATE DICTIONARY plain_catalog_with_unused_proj \
             (id UInt64, project_id String DEFAULT '', label String DEFAULT '') \
             PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'plain_catalog')) LIFETIME(0) LAYOUT(HASHED())",
        )
        .unwrap();
    let sel_plain = tdb
        .db
        .query_as_role("SELECT label FROM plain_catalog WHERE id = 1", Some("proj_a_role"))
        .expect("proj_a_role SELECT plain_catalog");
    assert_eq!(sel_plain.rows[0][0], JsonValue::String("public_item_1".into()));
    let dict_plain = tdb
        .db
        .query_as_role(
            "SELECT dictGet('plain_catalog_dict','label',toUInt64(1)), dictHas('plain_catalog_dict',toUInt64(1))",
            Some("proj_a_role"),
        )
        .expect("proj_a_role dictGet plain_catalog_dict must not over-deny");
    assert_eq!(dict_plain.rows[0][0], JsonValue::String("public_item_1".into()));
    assert_eq!(dict_plain.rows[0][1], JsonValue::Int(1));
    let dict_plain_unused = tdb
        .db
        .query_as_role(
            "SELECT dictGet('plain_catalog_with_unused_proj','label',toUInt64(1)), dictHas('plain_catalog_with_unused_proj',toUInt64(1))",
            Some("proj_a_role"),
        )
        .expect("dictionary declaring unused ON spans column absent from source must not over-deny");
    assert_eq!(dict_plain_unused.rows[0][0], JsonValue::String("public_item_1".into()));
    assert_eq!(dict_plain_unused.rows[0][1], JsonValue::Int(1));

    // Verify Case C: extra `project_id` column on rows triggers fail-closed on omitting dict and
    // filters row 2 on including dict.
    let Err(err_omit) = tdb.db.query_as_role(
        "SELECT dictGet('extra_col_omitting_dict','secret',toUInt64(2))",
        Some("proj_a_role"),
    ) else {
        panic!("omitting observed extra policy column must fail closed");
    };
    assert!(
        matches!(err_omit, DbError::PermissionDenied(_)),
        "expected PermissionDenied, got {err_omit:?}"
    );

    let dict_extra_1 = tdb
        .db
        .query_as_role(
            "SELECT dictGet('extra_col_including_dict','secret',toUInt64(1)), dictHas('extra_col_including_dict',toUInt64(1))",
            Some("proj_a_role"),
        )
        .expect("proj_a_role extra_col_including_dict id=1");
    assert_eq!(dict_extra_1.rows[0][0], JsonValue::String("extra_a_ok".into()));
    assert_eq!(dict_extra_1.rows[0][1], JsonValue::Int(1));
    let dict_extra_2 = tdb
        .db
        .query_as_role(
            "SELECT dictGet('extra_col_including_dict','secret',toUInt64(2)), dictHas('extra_col_including_dict',toUInt64(2))",
            Some("proj_a_role"),
        )
        .expect("proj_a_role extra_col_including_dict id=2");
    assert_eq!(dict_extra_2.rows[0][0], JsonValue::String(String::new()));
    assert_eq!(dict_extra_2.rows[0][1], JsonValue::Int(0));
}

// ---------------------------------------------------------------------------------------------
// Test 7: Restart / reopen and reload preserve dictionary RLS and extra-column policy parity
// ---------------------------------------------------------------------------------------------

#[test]
fn dictionary_rls_and_extra_column_policy_survive_restart_and_reload() {
    let id = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "tdb_dict_acl_restart_{}_{}",
        std::process::id(),
        id
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let verify_visibility = |db: &TrajectDb, phase: &str| {
        // Dual-column row 1 visible, row 2 hidden.
        let r1 = db
            .query_as_role(
                "SELECT dictGet('dual_orders_dict','note',toUInt64(1)), dictHas('dual_orders_dict',toUInt64(1))",
                Some("proj_a_role"),
            )
            .unwrap_or_else(|e| panic!("{phase}: dual_orders_dict id=1 failed: {e}"));
        assert_eq!(r1.rows[0][0], JsonValue::String("dual_a_ok".into()), "{phase}");
        assert_eq!(r1.rows[0][1], JsonValue::Int(1), "{phase}");

        let r2 = db
            .query_as_role(
                "SELECT dictGet('dual_orders_dict','note',toUInt64(2)), dictHas('dual_orders_dict',toUInt64(2))",
                Some("proj_a_role"),
            )
            .unwrap_or_else(|e| panic!("{phase}: dual_orders_dict id=2 failed: {e}"));
        assert_eq!(r2.rows[0][0], JsonValue::String(String::new()), "{phase}");
        assert_eq!(r2.rows[0][1], JsonValue::Int(0), "{phase}");

        // NULL customer row must NOT match DEFAULT 'A' before or after restart/reload.
        let n1 = db
            .query_as_role(
                "SELECT dictGet('orders_null_dict','note',toUInt64(1)), dictGet('orders_null_dict','note',toUInt64(3))",
                Some("tenant_a"),
            )
            .unwrap_or_else(|e| panic!("{phase}: orders_null_dict failed: {e}"));
        assert_eq!(n1.rows[0][0], JsonValue::String("edge_a_ok".into()), "{phase}");
        assert_eq!(n1.rows[0][1], JsonValue::String(String::new()), "{phase}");

        // Plain default custom table stays allowed; table with extra `project_id` stays fail-closed.
        let plain = db
            .query_as_role(
                "SELECT dictGet('plain_catalog_dict','label',toUInt64(1))",
                Some("proj_a_role"),
            )
            .unwrap_or_else(|e| panic!("{phase}: plain_catalog_dict failed: {e}"));
        assert_eq!(plain.rows[0][0], JsonValue::String("public_item_1".into()), "{phase}");

        let Err(omit_err) = db.query_as_role(
            "SELECT dictGet('extra_col_omitting_dict','secret',toUInt64(2))",
            Some("proj_a_role"),
        ) else {
            panic!("{phase}: extra_col_omitting_dict must remain fail-closed");
        };
        assert!(matches!(omit_err, DbError::PermissionDenied(_)), "{phase}: {omit_err:?}");
    };

    {
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db initial");
        db.query("CREATE ROLE proj_a_role API_KEY 'k-dict-acl-restart-pa-9040'")
            .unwrap();
        db.query("CREATE ROLE tenant_a API_KEY 'k-dict-acl-restart-ta-9041'")
            .unwrap();
        db.query("CREATE POLICY p_spans ON spans FOR proj_a_role USING (project_id = 'proj_a')")
            .unwrap();

        db.query(
            "CREATE TABLE dual_orders (id UInt64, project_id String, org_id String, note String) \
             ENGINE = MergeTree() ORDER BY id",
        )
        .unwrap();
        db.query(
            "INSERT INTO dual_orders VALUES \
             (1, 'proj_a', 'org_other', 'dual_a_ok'), \
             (2, 'proj_b', 'org_other', 'dual_b_secret')",
        )
        .unwrap();
        db.query(
            "CREATE DICTIONARY dual_orders_dict \
             (id UInt64, project_id String DEFAULT '', note String DEFAULT '') \
             PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'dual_orders')) LIFETIME(0) LAYOUT(HASHED())",
        )
        .unwrap();
        db.query("GRANT SELECT ON dual_orders TO proj_a_role").unwrap();

        db.query(
            "CREATE TABLE orders_null (id UInt64, Customer Nullable(String), note String) \
             ENGINE = MergeTree() ORDER BY id",
        )
        .unwrap();
        db.query(
            "INSERT INTO orders_null VALUES \
             (1, 'A', 'edge_a_ok'), (2, 'B', 'edge_b_secret'), (3, NULL, 'edge_null_secret')",
        )
        .unwrap();
        db.query(
            "CREATE DICTIONARY orders_null_dict \
             (id UInt64, customer String DEFAULT 'A', note String DEFAULT '') \
             PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'orders_null')) LIFETIME(0) LAYOUT(HASHED())",
        )
        .unwrap();
        db.query("GRANT SELECT ON orders_null TO tenant_a").unwrap();
        db.query("CREATE POLICY p_null ON orders_null FOR tenant_a USING (customer = 'A')")
            .unwrap();

        db.query("CREATE TABLE plain_catalog (id UInt64, label String) ENGINE = MergeTree() ORDER BY id")
            .unwrap();
        db.query("INSERT INTO plain_catalog VALUES (1, 'public_item_1')")
            .unwrap();
        db.query(
            "CREATE DICTIONARY plain_catalog_dict (id UInt64, label String DEFAULT '') \
             PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'plain_catalog')) LIFETIME(0) LAYOUT(HASHED())",
        )
        .unwrap();
        db.query("GRANT SELECT ON plain_catalog TO proj_a_role").unwrap();

        db.query("CREATE TABLE extra_col_tbl (id UInt64, secret String) ENGINE = MergeTree() ORDER BY id")
            .unwrap();
        db.query(
            "INSERT INTO extra_col_tbl (id, secret, project_id) VALUES \
             (1, 'extra_a_ok', 'proj_a'), (2, 'extra_b_secret', 'proj_b')",
        )
        .unwrap();
        db.query(
            "CREATE DICTIONARY extra_col_omitting_dict (id UInt64, secret String DEFAULT '') \
             PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'extra_col_tbl')) LIFETIME(0) LAYOUT(HASHED())",
        )
        .unwrap();
        db.query("GRANT SELECT ON extra_col_tbl TO proj_a_role").unwrap();

        verify_visibility(&db, "before_restart");
    }

    // Reopen from disk and verify identical visibility before and after RELOAD DICTIONARY.
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("reopen db");
        verify_visibility(&db, "after_restart");
        for dict in [
            "dual_orders_dict",
            "orders_null_dict",
            "plain_catalog_dict",
            "extra_col_omitting_dict",
        ] {
            db.query(&format!("RELOAD DICTIONARY {dict}"))
                .unwrap_or_else(|e| panic!("admin RELOAD DICTIONARY {dict} failed: {e}"));
        }
        verify_visibility(&db, "after_reload");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------------------------
// Test 8: SHOW CREATE / RELOAD / DROP DICTIONARY hide dictionary existence from non-admins
// ---------------------------------------------------------------------------------------------

#[test]
fn dictionary_ddl_hides_existence_from_non_admins() {
    let tdb = TempDb::open("r3_ddl_no_enum");
    seed_core_fixture(&tdb.db);

    const WILD_KEY: &str = "k-dict-acl-ddl-wild-9050";

    tdb.db
        .query(&format!("CREATE ROLE creator_role WRITE API_KEY '{CREATOR_KEY}'"))
        .unwrap();
    tdb.db.query("GRANT SELECT ON payroll TO creator_role").unwrap();
    tdb.db
        .query_as_role(
            "CREATE DICTIONARY creator_dict (emp_id UInt64, salary String DEFAULT '') \
             PRIMARY KEY emp_id SOURCE(CLICKHOUSE(TABLE 'payroll')) LIFETIME(0) LAYOUT(HASHED())",
            Some("creator_role"),
        )
        .unwrap();

    tdb.db
        .query(&format!("CREATE ROLE wildcard_reader API_KEY '{WILD_KEY}'"))
        .unwrap();
    tdb.db.query("GRANT SELECT ON * TO wildcard_reader").unwrap();

    let targets = ["payroll_dict", "creator_dict", "does_not_exist_999"];
    let ddl_templates = [
        "SHOW CREATE DICTIONARY {name}",
        "RELOAD DICTIONARY {name}",
        "DROP DICTIONARY {name}",
    ];

    for role in ["analyst", "wildcard_reader"] {
        for tmpl in ddl_templates {
            let mut normalized_msgs = Vec::new();
            for target in targets {
                let sql = tmpl.replace("{name}", target);
                let Err(err) = tdb.db.query_as_role(&sql, Some(role)) else {
                    panic!("role '{role}' MUST be denied `{sql}`");
                };
                let (tag, msg) = match err {
                    DbError::PermissionDenied(m) => ("PermissionDenied", m),
                    DbError::InvalidArgument(m) if m.to_ascii_lowercase().contains("permission denied") => {
                        ("WriteDenied", m)
                    }
                    other => panic!(
                        "role '{role}' `{sql}` must return permission denial (no existence oracle), got {other:?}"
                    ),
                };
                normalized_msgs.push(format!("{tag}:{}", msg.replace(target, "<DICT>")));
            }
            assert_eq!(
                normalized_msgs[0], normalized_msgs[1],
                "role '{role}' `{tmpl}` message differed between admin-owned and peer-owned dict"
            );
            assert_eq!(
                normalized_msgs[0], normalized_msgs[2],
                "role '{role}' `{tmpl}` message differed between existing and missing dict"
            );
        }

        // `SHOW CREATE TABLE <dict>` fallback must also NOT split PermissionDenied vs NotFound.
        for target in targets {
            let sql = format!("SHOW CREATE TABLE {target}");
            let Err(err) = tdb.db.query_as_role(&sql, Some(role)) else {
                panic!("role '{role}' MUST not resolve `{sql}`");
            };
            assert!(
                matches!(err, DbError::NotFound(_)),
                "role '{role}' `{sql}` must return uniform NotFound (no dict oracle), got {err:?}"
            );
        }
    }

    // Write-capable non-admin (`creator_role`) probing admin-owned vs missing dict must get uniform PermissionDenied.
    for tmpl in ddl_templates {
        let mut normalized_msgs = Vec::new();
        for target in ["payroll_dict", "does_not_exist_999"] {
            let sql = tmpl.replace("{name}", target);
            let Err(err) = tdb.db.query_as_role(&sql, Some("creator_role")) else {
                panic!("creator_role MUST be denied `{sql}`");
            };
            let DbError::PermissionDenied(msg) = err else {
                panic!(
                    "creator_role `{sql}` must return PermissionDenied (no existence oracle), got {err:?}"
                );
            };
            normalized_msgs.push(msg.replace(target, "<DICT>"));
        }
        assert_eq!(
            normalized_msgs[0], normalized_msgs[1],
            "creator_role `{tmpl}` message differed between admin-owned and missing dict"
        );
    }

    // Read-only roles lack write privileges, so `DROP DICTIONARY IF EXISTS` returns the same
    // refusal for both missing and admin-owned dictionaries (zero existence oracle). Writers
    // (`creator_role`) preserve v1.12.0 `OK` on a missing dictionary while still denying drops of
    // existing dictionaries owned by others.
    for role in ["analyst", "wildcard_reader"] {
        let err_missing = tdb
            .db
            .query_as_role("DROP DICTIONARY IF EXISTS does_not_exist_999", Some(role))
            .expect_err("read-only role must be refused DROP DICTIONARY IF EXISTS on missing dict");
        let err_admin = tdb
            .db
            .query_as_role("DROP DICTIONARY IF EXISTS payroll_dict", Some(role))
            .expect_err("read-only role must be refused DROP DICTIONARY IF EXISTS on existing dict");
        assert_eq!(err_missing.to_string(), err_admin.to_string());
    }
    tdb.db
        .query_as_role("DROP DICTIONARY IF EXISTS does_not_exist_999", Some("creator_role"))
        .unwrap_or_else(|e| {
            panic!("role 'creator_role' DROP DICTIONARY IF EXISTS missing must return Ok, got {e:?}")
        });
    let Err(err_admin) = tdb
        .db
        .query_as_role("DROP DICTIONARY IF EXISTS payroll_dict", Some("creator_role"))
    else {
        panic!("role 'creator_role' must be denied dropping existing admin-owned dict");
    };
    assert!(matches!(err_admin, DbError::PermissionDenied(_)));

    // Verify HTTP REST & ClickHouse HTTP also return uniform 403 for missing vs unauthorized DDL.
    let http = spawn_server(tdb.db.clone(), "127.0.0.1:0", 4).expect("spawn http");
    for key in [ANALYST_KEY, WILD_KEY] {
        for tmpl in ddl_templates {
            for target in ["payroll_dict", "does_not_exist_999"] {
                let sql = tmpl.replace("{name}", target);
                let (st_r, body_r) = rest_query(&http.addr, key, &sql);
                assert_eq!(st_r, 403, "REST `{sql}` must be 403: {body_r}");
                let (st_c, body_c) = ch_http_query(&http.addr, key, &sql);
                assert_eq!(st_c, 403, "CH HTTP `{sql}` must be 403: {body_c}");
            }
        }
    }

    // Also verify SQL `INSERT INTO` (outside AND inside `BEGIN`) hides unauthorized dictionary
    // existence from a non-admin writer with `GRANT SELECT ON *` (uniform `NotFound`).
    tdb.db
        .query("CREATE ROLE wildcard_writer WRITE API_KEY 'k-dict-acl-ddl-wild-wr-9051'")
        .unwrap();
    tdb.db.query("GRANT SELECT ON * TO wildcard_writer").unwrap();
    for target in targets {
        let sql = format!("INSERT INTO {target} VALUES (99, 'probe')");
        let Err(err) = tdb.db.query_as_role(&sql, Some("wildcard_writer")) else {
            panic!("wildcard_writer MUST not insert into `{target}`");
        };
        assert!(
            matches!(err, DbError::NotFound(_)),
            "wildcard_writer `{sql}` must return uniform NotFound (no dict oracle), got {err:?}"
        );
    }
    tdb.db
        .query_in_session("BEGIN", Some("wildcard_writer"), "sess_wild_wr")
        .unwrap();
    for target in targets {
        let sql = format!("INSERT INTO {target} VALUES (99, 'probe')");
        let Err(err) = tdb
            .db
            .query_in_session(&sql, Some("wildcard_writer"), "sess_wild_wr")
        else {
            panic!("wildcard_writer inside BEGIN MUST not insert into `{target}`");
        };
        assert!(
            matches!(err, DbError::NotFound(_)),
            "wildcard_writer inside BEGIN `{sql}` must return uniform NotFound (not 0A000 oracle), got {err:?}"
        );
    }
    let _ = tdb
        .db
        .query_in_session("ROLLBACK", Some("wildcard_writer"), "sess_wild_wr");

    // Owner inserting into its OWN dictionary inside `BEGIN` still hits SQLSTATE 0A000.
    tdb.db
        .query("GRANT SELECT ON creator_dict TO creator_role")
        .unwrap();
    tdb.db
        .query_in_session("BEGIN", Some("creator_role"), "sess_owner_tx")
        .unwrap();
    let Err(owner_tx_err) = tdb.db.query_in_session(
        "INSERT INTO creator_dict VALUES (99, 'v')",
        Some("creator_role"),
        "sess_owner_tx",
    ) else {
        panic!("owner INSERT INTO own dictionary inside BEGIN must be refused with 0A000");
    };
    assert!(
        owner_tx_err.to_string().contains("0A000"),
        "expected SQLSTATE 0A000 for owner dictionary insert in tx, got {owner_tx_err:?}"
    );
    let _ = tdb
        .db
        .query_in_session("ROLLBACK", Some("creator_role"), "sess_owner_tx");

    // Positive controls: owner can inspect, reload, and drop its own dictionary; admin sees
    // NotFound on missing dictionaries and succeeds on existing ones and `IF EXISTS`.
    let owner_ddl = tdb
        .db
        .query_as_role("SHOW CREATE DICTIONARY creator_dict", Some("creator_role"))
        .expect("owner SHOW CREATE DICTIONARY");
    assert!(
        owner_ddl.rows[0][0]
            .as_str()
            .unwrap_or("")
            .contains("CREATE DICTIONARY creator_dict")
    );
    tdb.db
        .query_as_role("RELOAD DICTIONARY creator_dict", Some("creator_role"))
        .expect("owner RELOAD DICTIONARY");
    tdb.db
        .query_as_role("DROP DICTIONARY creator_dict", Some("creator_role"))
        .expect("owner DROP DICTIONARY");

    tdb.db
        .query_as_role("SHOW CREATE DICTIONARY payroll_dict", Some("admin_ctrl"))
        .expect("admin SHOW CREATE DICTIONARY");
    tdb.db
        .query_as_role("RELOAD DICTIONARY payroll_dict", Some("admin_ctrl"))
        .expect("admin RELOAD DICTIONARY");
    let Err(admin_missing) = tdb
        .db
        .query_as_role("SHOW CREATE DICTIONARY does_not_exist_999", Some("admin_ctrl"))
    else {
        panic!("admin SHOW CREATE missing dict must fail with NotFound");
    };
    assert!(matches!(admin_missing, DbError::NotFound(_)));
    let Err(admin_drop_missing) = tdb
        .db
        .query_as_role("DROP DICTIONARY does_not_exist_999", Some("admin_ctrl"))
    else {
        panic!("admin DROP missing dict must fail with NotFound");
    };
    assert!(matches!(admin_drop_missing, DbError::NotFound(_)));
    tdb.db
        .query_as_role("DROP DICTIONARY IF EXISTS does_not_exist_999", Some("admin_ctrl"))
        .expect("admin DROP DICTIONARY IF EXISTS missing succeeds");
}

// ---------------------------------------------------------------------------------------------
// Test 9: Legacy persisted dictionaries (v1 / pre-v3) enforce ON spans extra columns on open
// ---------------------------------------------------------------------------------------------

#[test]
fn legacy_persisted_dictionary_enforces_on_spans_extra_columns_on_open() {
    let id = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "tdb_dict_acl_legacy_{}_{}",
        std::process::id(),
        id
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    {
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db initial");
        db.query("CREATE ROLE admin_ctrl SUPERUSER WRITE API_KEY 'k-dict-acl-leg-adm-9060'")
            .unwrap();
        db.query("CREATE ROLE proj_a_role API_KEY 'k-dict-acl-leg-pa-9061'")
            .unwrap();
        db.query("CREATE POLICY p_spans ON spans FOR proj_a_role USING (project_id = 'proj_a')")
            .unwrap();

        // Source table carrying undeclared extra `project_id` column on rows.
        db.query(
            "CREATE TABLE extra_col_tbl (id UInt64, secret String) \
             ENGINE = MergeTree() ORDER BY id",
        )
        .unwrap();
        db.query(
            "INSERT INTO extra_col_tbl (id, secret, project_id) VALUES \
             (1, 'extra_a_ok', 'proj_a'), (2, 'extra_b_secret', 'proj_b')",
        )
        .unwrap();
        db.query("GRANT SELECT ON extra_col_tbl TO proj_a_role")
            .unwrap();

        // Plain source table with default allow_extra_columns=true and NO `project_id`.
        db.query(
            "CREATE TABLE plain_tbl (id UInt64, label String) \
             ENGINE = MergeTree() ORDER BY id",
        )
        .unwrap();
        db.query("INSERT INTO plain_tbl VALUES (1, 'plain_ok')")
            .unwrap();
        db.query("GRANT SELECT ON plain_tbl TO proj_a_role").unwrap();

        db.query(
            "CREATE DICTIONARY legacy_v1_extra_dict (id UInt64, secret String DEFAULT '') \
             PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'extra_col_tbl')) LIFETIME(0) LAYOUT(HASHED())",
        )
        .unwrap();
        db.query(
            "CREATE DICTIONARY legacy_v2_extra_dict (id UInt64, secret String DEFAULT '') \
             PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'extra_col_tbl')) LIFETIME(0) LAYOUT(HASHED())",
        )
        .unwrap();
        db.query(
            "CREATE DICTIONARY legacy_v1_plain_dict (id UInt64, label String DEFAULT '') \
             PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'plain_tbl')) LIFETIME(0) LAYOUT(HASHED())",
        )
        .unwrap();
    }

    // Rewrite persisted files on disk to simulate pre-upgrade v1 (dev) and v2 (pre-v3) files
    // lacking `observed_extra_cols`.
    let rewrite_dict = |name: &str, new_raw_rls_v: Option<i64>| {
        let p = dir.join("dictionaries").join(format!("{name}.json"));
        let text = std::fs::read_to_string(&p).expect("read dict json");
        let mut val = json::parse(&text).expect("parse dict json");
        if let JsonValue::Object(ref mut map) = val {
            map.remove("observed_extra_cols");
            map.remove("observed_extra_cols_overflowed");
            match new_raw_rls_v {
                Some(v) => {
                    map.insert("raw_rls_v".into(), JsonValue::Int(v));
                }
                None => {
                    map.remove("raw_rls_v");
                }
            }
        }
        std::fs::write(&p, val.to_canonical_string()).expect("write legacy dict json");
    };
    rewrite_dict("legacy_v1_extra_dict", None);
    rewrite_dict("legacy_v2_extra_dict", Some(2));
    rewrite_dict("legacy_v1_plain_dict", None);

    // Reopen and verify legacy files enforce ON spans immediately on open (fail-closed!).
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("reopen legacy db");

        for dict_name in ["legacy_v1_extra_dict", "legacy_v2_extra_dict"] {
            let sql = format!("SELECT dictGet('{dict_name}','secret',toUInt64(2))");
            let Err(err) = db.query_as_role(&sql, Some("proj_a_role")) else {
                panic!("legacy `{dict_name}` MUST fail closed on open before reload");
            };
            assert!(
                matches!(err, DbError::PermissionDenied(_)),
                "legacy `{dict_name}` expected PermissionDenied, got {err:?}"
            );
            // Admin positive control still reads the legacy dictionary on open.
            let adm = db
                .query_as_role(&sql, Some("admin_ctrl"))
                .expect("admin reads legacy dict on open");
            assert_eq!(adm.rows[0][0], JsonValue::String("extra_b_secret".into()));
        }

        // Plain legacy v1 file also fails closed before reload (cannot trust absent extra-col metadata).
        let plain_sql = "SELECT dictGet('legacy_v1_plain_dict','label',toUInt64(1))";
        let Err(plain_pre) = db.query_as_role(plain_sql, Some("proj_a_role")) else {
            panic!("legacy v1 plain dict must fail closed until reloaded");
        };
        assert!(matches!(plain_pre, DbError::PermissionDenied(_)));

        // Reloading upgrades all three dictionaries to raw_rls_v=3 with observed_extra_cols:
        // extra-column dictionaries remain fail-closed while the plain table becomes readable.
        db.query("SYSTEM RELOAD DICTIONARIES").unwrap();
        for dict_name in ["legacy_v1_extra_dict", "legacy_v2_extra_dict"] {
            let sql = format!("SELECT dictGet('{dict_name}','secret',toUInt64(2))");
            let Err(err) = db.query_as_role(&sql, Some("proj_a_role")) else {
                panic!("reloaded `{dict_name}` omitting extra project_id must remain fail closed");
            };
            assert!(matches!(err, DbError::PermissionDenied(_)));
        }
        let plain_post = db
            .query_as_role(plain_sql, Some("proj_a_role"))
            .expect("reloaded plain dict must now match SELECT");
        assert_eq!(plain_post.rows[0][0], JsonValue::String("plain_ok".into()));
    }

    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------------------------
// Test 10: Dropping or renaming a source table fails closed for non-superusers
// ---------------------------------------------------------------------------------------------

#[test]
fn dropped_or_renamed_source_table_fails_closed_for_non_superusers() {
    let tdb = TempDb::open("r4_dropped_renamed_source");
    seed_core_fixture(&tdb.db);

    tdb.db
        .query("CREATE ROLE proj_a_role API_KEY 'k-dict-acl-drop-pa-9070'")
        .unwrap();
    tdb.db
        .query("CREATE POLICY p_spans ON spans FOR proj_a_role USING (project_id = 'proj_a')")
        .unwrap();
    tdb.db
        .query("CREATE ROLE wild_reader API_KEY 'k-dict-acl-drop-wild-9071'")
        .unwrap();
    tdb.db.query("GRANT SELECT ON * TO wild_reader").unwrap();

    tdb.db
        .query(
            "CREATE TABLE drop_src (id UInt64, project_id String, secret String) \
             ENGINE = MergeTree() ORDER BY id",
        )
        .unwrap();
    tdb.db
        .query(
            "INSERT INTO drop_src VALUES \
             (1, 'proj_a', 'drop_a_ok'), (2, 'proj_b', 'drop_b_secret')",
        )
        .unwrap();
    tdb.db
        .query(
            "CREATE DICTIONARY drop_src_dict \
             (id UInt64, project_id String DEFAULT '', secret String DEFAULT '') \
             PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'drop_src')) LIFETIME(0) LAYOUT(HASHED())",
        )
        .unwrap();
    tdb.db.query("GRANT SELECT ON drop_src TO proj_a_role").unwrap();

    tdb.db
        .query(
            "CREATE TABLE rename_src (id UInt64, project_id String, secret String) \
             ENGINE = MergeTree() ORDER BY id",
        )
        .unwrap();
    tdb.db
        .query(
            "INSERT INTO rename_src VALUES \
             (1, 'proj_a', 'ren_a_ok'), (2, 'proj_b', 'ren_b_secret')",
        )
        .unwrap();
    tdb.db
        .query(
            "CREATE DICTIONARY rename_src_dict \
             (id UInt64, project_id String DEFAULT '', secret String DEFAULT '') \
             PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'rename_src')) LIFETIME(0) LAYOUT(HASHED())",
        )
        .unwrap();
    tdb.db
        .query("GRANT SELECT ON rename_src TO proj_a_role")
        .unwrap();

    // Baseline before drop/rename: proj_a_role reads row 1 and hides row 2.
    let pre_drop = tdb
        .db
        .query_as_role(
            "SELECT dictGet('drop_src_dict','secret',toUInt64(1)), dictGet('drop_src_dict','secret',toUInt64(2))",
            Some("proj_a_role"),
        )
        .expect("baseline before DROP TABLE");
    assert_eq!(pre_drop.rows[0][0], JsonValue::String("drop_a_ok".into()));
    assert_eq!(pre_drop.rows[0][1], JsonValue::String(String::new()));

    // Drop `drop_src` and rename `rename_src`.
    tdb.db.query("DROP TABLE drop_src").unwrap();
    tdb.db
        .query("RENAME TABLE rename_src TO rename_src_moved")
        .unwrap();

    // After drop/rename: every non-superuser (including `SELECT ON *`) MUST fail closed!
    for role in ["proj_a_role", "wild_reader"] {
        for dict_name in ["drop_src_dict", "rename_src_dict"] {
            for sql in [
                format!("SELECT dictGet('{dict_name}','secret',toUInt64(2))"),
                format!("SELECT dictGetString('{dict_name}','secret',toUInt64(1))"),
                format!("SELECT dictGetOrDefault('{dict_name}','secret',toUInt64(2),'fb')"),
                format!("SELECT dictGetOrNull('{dict_name}','secret',toUInt64(2))"),
                format!("SELECT dictHas('{dict_name}',toUInt64(2))"),
            ] {
                let Err(err) = tdb.db.query_as_role(&sql, Some(role)) else {
                    panic!("role '{role}' MUST fail closed on orphaned `{dict_name}`: {sql}");
                };
                assert!(
                    matches!(err, DbError::PermissionDenied(_)),
                    "role '{role}' `{sql}` expected PermissionDenied, got {err:?}"
                );
            }
        }
    }

    // Recreate `drop_src` and `rename_src` WITHOUT `project_id` under another owner: stale
    // cached cross-tenant rows MUST remain denied fail-closed until explicit `RELOAD DICTIONARY`!
    tdb.db
        .query("CREATE ROLE new_owner WRITE API_KEY 'k-dict-acl-drop-newown-9072'")
        .unwrap();
    tdb.db
        .query_as_role(
            "CREATE TABLE drop_src (id UInt64, secret String) ENGINE = MergeTree() ORDER BY id",
            Some("new_owner"),
        )
        .unwrap();
    tdb.db
        .query("GRANT SELECT, INSERT ON drop_src TO new_owner")
        .unwrap();
    tdb.db
        .query_as_role(
            "INSERT INTO drop_src VALUES (1, 'recreated_public_1')",
            Some("new_owner"),
        )
        .unwrap();
    tdb.db
        .query(
            "CREATE TABLE rename_src (id UInt64, secret String) ENGINE = MergeTree() ORDER BY id",
        )
        .unwrap();
    tdb.db
        .query("INSERT INTO rename_src VALUES (1, 'recreated_ren_1')")
        .unwrap();

    for role in ["proj_a_role", "wild_reader", "new_owner"] {
        for dict_name in ["drop_src_dict", "rename_src_dict"] {
            for sql in [
                format!("SELECT dictGet('{dict_name}','secret',toUInt64(2))"),
                format!("SELECT dictHas('{dict_name}',toUInt64(2))"),
            ] {
                let Err(err) = tdb.db.query_as_role(&sql, Some(role)) else {
                    panic!(
                        "role '{role}' MUST remain denied on recreated source `{dict_name}` before reload: {sql}"
                    );
                };
                assert!(
                    matches!(err, DbError::PermissionDenied(_)),
                    "role '{role}' `{sql}` expected PermissionDenied after recreate, got {err:?}"
                );
            }
        }
    }

    // After explicit admin `RELOAD DICTIONARY rename_src_dict`, the dictionary binds to the new
    // table's identity and replaces the stale cached rows with the new table's rows.
    tdb.db.query("RELOAD DICTIONARY rename_src_dict").unwrap();
    let post_reload = tdb
        .db
        .query_as_role(
            "SELECT dictGet('rename_src_dict','secret',toUInt64(1)), dictGet('rename_src_dict','secret',toUInt64(2))",
            Some("wild_reader"),
        )
        .expect("wild_reader reads reloaded rename_src_dict");
    assert_eq!(post_reload.rows[0][0], JsonValue::String("recreated_ren_1".into()));
    assert_eq!(post_reload.rows[0][1], JsonValue::String(String::new()));

    // Superuser positive control still reads both dictionaries.
    let adm_drop = tdb
        .db
        .query_as_role(
            "SELECT dictGet('drop_src_dict','secret',toUInt64(2))",
            Some("admin_ctrl"),
        )
        .expect("superuser reads drop_src_dict");
    assert_eq!(adm_drop.rows[0][0], JsonValue::String("drop_b_secret".into()));
    let adm_ren = tdb
        .db
        .query_as_role(
            "SELECT dictGet('rename_src_dict','secret',toUInt64(1))",
            Some("admin_ctrl"),
        )
        .expect("superuser reads rename_src_dict");
    assert_eq!(adm_ren.rows[0][0], JsonValue::String("recreated_ren_1".into()));
}

// ---------------------------------------------------------------------------------------------
// Test 11: Unauthorized SQL INSERT into a dictionary colliding with a legacy relational table
// ---------------------------------------------------------------------------------------------

#[test]
fn insert_into_unauthorized_dictionary_colliding_with_legacy_table_is_refused() {
    let tdb = TempDb::open("r5_dict_legacy_table_collision");
    seed_core_fixture(&tdb.db);

    // Legacy relational UserTable (no MergeTree ENGINE) + admin-owned dictionary with the same name.
    tdb.db
        .query("CREATE TABLE shadow_target (id INT, val TEXT)")
        .unwrap();
    tdb.db
        .query(
            "CREATE DICTIONARY shadow_target (id UInt64, val String DEFAULT '') \
             PRIMARY KEY id SOURCE(INLINE()) LIFETIME(0) LAYOUT(HASHED())",
        )
        .unwrap();

    tdb.db
        .query("CREATE ROLE wildcard_writer WRITE API_KEY 'k-dict-acl-collide-9080'")
        .unwrap();
    tdb.db.query("GRANT SELECT ON * TO wildcard_writer").unwrap();

    // Outside BEGIN: must return uniform NotFound and NEVER fall through into the legacy table.
    let Err(err) = tdb.db.query_as_role(
        "INSERT INTO shadow_target VALUES (42, 'hijacked')",
        Some("wildcard_writer"),
    ) else {
        panic!("non-admin INSERT into colliding dictionary name must be refused");
    };
    assert!(
        matches!(err, DbError::NotFound(_)),
        "expected uniform NotFound, got {err:?}"
    );

    // Inside BEGIN: must also return uniform NotFound and NEVER write into the legacy table.
    tdb.db
        .query_in_session("BEGIN", Some("wildcard_writer"), "sess_collide")
        .unwrap();
    let Err(tx_err) = tdb.db.query_in_session(
        "INSERT INTO shadow_target VALUES (43, 'hijacked_tx')",
        Some("wildcard_writer"),
        "sess_collide",
    ) else {
        panic!("non-admin INSERT inside BEGIN into colliding dictionary name must be refused");
    };
    assert!(
        matches!(tx_err, DbError::NotFound(_)),
        "expected uniform NotFound inside BEGIN, got {tx_err:?}"
    );
    let _ = tdb
        .db
        .query_in_session("COMMIT", Some("wildcard_writer"), "sess_collide");

    // Verify neither the legacy relational table nor the dictionary received any row.
    let legacy_rows = tdb.db.query("SELECT * FROM shadow_target").unwrap();
    assert!(
        legacy_rows.rows.is_empty(),
        "colliding legacy table must have 0 rows, got {:?}",
        legacy_rows.rows
    );
    let dict_has = tdb
        .db
        .query("SELECT dictHas('shadow_target', toUInt64(42)), dictHas('shadow_target', toUInt64(43))")
        .unwrap();
    assert_eq!(dict_has.rows[0][0], JsonValue::Int(0));
    assert_eq!(dict_has.rows[0][1], JsonValue::Int(0));
}

#[test]
fn single_node_migration_allows_authorized_dynamic_dict_and_refuses_denied_prepare() {
    let tdb = TempDb::open("single_node_mig_dynamic_dict");
    seed_core_fixture(&tdb.db);

    tdb.db
        .query(
            "CREATE DICTIONARY pub_dict (id UInt64, v String DEFAULT '') \
             PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'public_info')) LIFETIME(0) LAYOUT(HASHED())",
        )
        .unwrap();
    tdb.db
        .query("CREATE TABLE mig_target (id UInt64, v String) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    tdb.db
        .create_role(RoleDef {
            role_name: "mig_admin_dyn".into(),
            is_superuser: false,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from(["public_info".into(), "mig_target".into()]),
            api_key: Some("k-dict-acl-mig-dyn-9081".into()),
            created_ns: 0,
        })
        .unwrap();

    let http = spawn_server(tdb.db.clone(), "127.0.0.1:0", 4).expect("spawn http");

    // Single-node level-2 migration with an authorized dynamic dictionary name succeeds.
    let ok_body = r#"{"version":"v_dyn_ok","sql":"INSERT INTO mig_target VALUES (1, dictGet(concat('pub_','dict'),'v',toUInt64(1)))"}"#;
    let (st_ok, body_ok) = http_req(
        &http.addr,
        "POST",
        "/api/v1/admin/migrations/record",
        &[
            ("Content-Type", "application/json"),
            ("X-API-Key", "k-dict-acl-mig-dyn-9081"),
        ],
        ok_body,
    );
    assert_eq!(st_ok, 200, "authorized dynamic dict in single-node migration must succeed: {body_ok}");

    // Single-node migration with PREPARE + EXECUTE referencing an unauthorized dictionary is
    // refused upfront before applying any statement.
    let denied_prep = r#"{"version":"v_prep_denied","sql":"INSERT INTO mig_target VALUES (2, 'should_not_land'); PREPARE p_mig_denied AS INSERT INTO mig_target VALUES (3, dictGet('payroll_dict','salary',toUInt64(1))); EXECUTE p_mig_denied"}"#;
    let (st_den, body_den) = http_req(
        &http.addr,
        "POST",
        "/api/v1/admin/migrations/record",
        &[
            ("Content-Type", "application/json"),
            ("X-API-Key", "k-dict-acl-mig-dyn-9081"),
        ],
        denied_prep,
    );
    assert_eq!(
        st_den, 403,
        "unauthorized PREPARE in migration must return 403: {body_den}"
    );

    let rows = tdb
        .db
        .query("SELECT id, v FROM mig_target ORDER BY id")
        .unwrap();
    assert_eq!(rows.rows.len(), 1, "unexpected rows: {:?}", rows.rows);
    assert_eq!(rows.rows[0][0], JsonValue::Int(1));
    assert_eq!(rows.rows[0][1], JsonValue::String("pub_1".into()));
}
