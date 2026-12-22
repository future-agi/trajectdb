//! Wave 2B Red-Team Urgent Remediation E2E Verification Suite (`TRA-13`, `TRA-14`, `TRA-21`).
//!
//! Directly verifies every acceptance criterion against the shipped HTTP server, ClickHouse Native
//! TCP server (`:9000`), PGwire TCP server (`:5432`), Multi-Raft cluster node, and `trajectdb serve`
//! binary.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rcgen::{CertificateParams, DnType, IsCa, KeyPair, SanType};
use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig, RAFT_PEER_TOKEN_HEADER,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::codec::base64::base64_encode;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::crypto::blake3::hmac_sha256;
use trajectdb::crypto::tls::{TlsClientConfig, TlsServerConfig};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::security::enterprise::OidcConfig;
use trajectdb::server::clickhouse_tcp::{
    read_ch_string, read_varint, spawn_clickhouse_tcp_server, write_ch_string, write_varint,
    SERVER_TCP_PROTOCOL_VERSION,
};
use trajectdb::server::http::{spawn_server_with_config, HttpServerConfig};
use trajectdb::server::pgwire::{spawn_pgwire_server_with_config, PgWireConfig};

fn temp_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v126_{prefix}_{}_{}",
        std::process::id(),
        now_unix_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn send_http(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String) {
    let mut s = TcpStream::connect(addr).expect("connect http");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).unwrap();
    if !body.is_empty() {
        s.write_all(body).unwrap();
    }
    s.flush().unwrap();
    let mut resp = Vec::new();
    let _ = s.read_to_end(&mut resp);
    let raw = String::from_utf8_lossy(&resp).to_string();
    let status = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let body_str = raw
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body_str)
}

fn send_https_with_tls(
    addr: &str,
    cli: &TlsClientConfig,
    sni: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<(u16, String), String> {
    let tcp = TcpStream::connect(addr).map_err(|e| format!("tcp connect failed: {e}"))?;
    let mut stream = cli
        .connect_with_deadline(sni, tcp, Instant::now() + Duration::from_secs(5))
        .map_err(|e| format!("tls connect failed: {e}"))?;
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write failed: {e}"))?;
    if !body.is_empty() {
        stream
            .write_all(body)
            .map_err(|e| format!("write body failed: {e}"))?;
    }
    let _ = stream.flush();
    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp);
    if resp.is_empty() {
        return Err("empty response (connection closed during handshake/auth)".into());
    }
    let raw = String::from_utf8_lossy(&resp).to_string();
    let status = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let body_str = raw
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    Ok((status, body_str))
}

fn base64url_encode(data: &[u8]) -> String {
    base64_encode(data)
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_string()
}

fn make_hs256_jwt(secret: &str, claims_json: &str) -> String {
    let hdr = base64url_encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let pay = base64url_encode(claims_json.as_bytes());
    let signing_input = format!("{hdr}.{pay}");
    let sig = hmac_sha256(secret.as_bytes(), signing_input.as_bytes());
    format!("{signing_input}.{}", base64url_encode(&sig))
}

fn ch_tcp_connect(addr: &str, user: &str, password: &str) -> (TcpStream, u64) {
    let mut s = TcpStream::connect(addr).expect("connect ch tcp");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut pkt = Vec::new();
    write_varint(&mut pkt, 0).unwrap(); // Client::Hello
    write_ch_string(&mut pkt, "v126-test").unwrap();
    write_varint(&mut pkt, 24).unwrap();
    write_varint(&mut pkt, 8).unwrap();
    write_varint(&mut pkt, SERVER_TCP_PROTOCOL_VERSION).unwrap();
    write_ch_string(&mut pkt, "default").unwrap();
    write_ch_string(&mut pkt, user).unwrap();
    write_ch_string(&mut pkt, password).unwrap();
    s.write_all(&pkt).unwrap();
    s.flush().unwrap();

    let stype = read_varint(&mut s).unwrap();
    assert_eq!(stype, 0, "expected Server::Hello, got {stype}");
    let _sname = read_ch_string(&mut s, 4096).unwrap();
    let _maj = read_varint(&mut s).unwrap();
    let _min = read_varint(&mut s).unwrap();
    let rev = read_varint(&mut s).unwrap();
    if rev >= 54058 {
        let _tz = read_ch_string(&mut s, 4096).unwrap();
    }
    if rev >= 54372 {
        let _disp = read_ch_string(&mut s, 4096).unwrap();
    }
    if rev >= 54401 {
        let _patch = read_varint(&mut s).unwrap();
    }
    if rev >= 54458 {
        // ClickHouse wire protocol >= 54458 sends bare quota_key addendum string right after Hello
        let mut addendum = Vec::new();
        write_ch_string(&mut addendum, "").unwrap();
        s.write_all(&addendum).unwrap();
        s.flush().unwrap();
    }
    (s, rev)
}

fn write_empty_uncompressed_block(out: &mut Vec<u8>) {
    // BlockInfo: field 1 = 0, field 2 = -1, field 0 = end
    write_varint(out, 1).unwrap();
    out.push(0);
    write_varint(out, 2).unwrap();
    out.extend_from_slice(&(-1i32).to_le_bytes());
    write_varint(out, 0).unwrap();
    write_varint(out, 0).unwrap(); // 0 cols
    write_varint(out, 0).unwrap(); // 0 rows
}

fn skip_block_info(s: &mut TcpStream) {
    loop {
        let f = read_varint(s).unwrap();
        match f {
            0 => break,
            1 => {
                let mut b = [0u8; 1];
                s.read_exact(&mut b).unwrap();
            }
            2 => {
                let mut b = [0u8; 4];
                s.read_exact(&mut b).unwrap();
            }
            other => panic!("unexpected BlockInfo field {other}"),
        }
    }
}

/// Skip a Server::ProfileEvents payload: an uncompressed 0-row block that carries the
/// ClickHouse sample column header (name, type and, from rev 54454, a custom-serialization byte).
fn skip_profile_events_block(s: &mut TcpStream, rev: u64) {
    let _tbl = read_ch_string(s, 256).unwrap();
    skip_block_info(s);
    let ncols = read_varint(s).unwrap();
    let _nrows = read_varint(s).unwrap();
    for _ in 0..ncols {
        let _name = read_ch_string(s, 4096).unwrap();
        let _ty = read_ch_string(s, 4096).unwrap();
        if rev >= 54454 {
            let mut cs = [0u8; 1];
            s.read_exact(&mut cs).unwrap();
        }
    }
}

fn ch_tcp_select(s: &mut TcpStream, rev: u64, sql: &str) -> Result<Vec<Vec<String>>, String> {
    let mut pkt = Vec::new();
    write_varint(&mut pkt, 1).unwrap(); // CLIENT_QUERY
    write_ch_string(&mut pkt, "q-sel").unwrap();
    pkt.push(0); // client_info query_kind = 0
    write_ch_string(&mut pkt, "").unwrap(); // end settings
    if rev >= 54441 {
        write_ch_string(&mut pkt, "").unwrap(); // interserver secret
    }
    write_varint(&mut pkt, 2).unwrap(); // Complete
    write_varint(&mut pkt, 0).unwrap(); // compression = DISABLED (plain wire blocks)
    write_ch_string(&mut pkt, sql).unwrap();
    if rev >= 54459 {
        write_ch_string(&mut pkt, "").unwrap(); // end parameters
    }
    write_varint(&mut pkt, 2).unwrap(); // CLIENT_DATA empty external tables block
    write_ch_string(&mut pkt, "").unwrap();
    write_empty_uncompressed_block(&mut pkt);
    s.write_all(&pkt).unwrap();
    s.flush().unwrap();

    let mut all_rows: Vec<Vec<String>> = Vec::new();
    loop {
        let ptype = read_varint(s).map_err(|e| format!("read ptype: {e}"))?;
        match ptype {
            1 => {
                // Server::Data
                let _tbl = read_ch_string(s, 256).unwrap();
                skip_block_info(s);
                let ncols = read_varint(s).unwrap() as usize;
                let nrows = read_varint(s).unwrap() as usize;
                let mut col_vals: Vec<Vec<String>> = Vec::with_capacity(ncols);
                for _ in 0..ncols {
                    let _cname = read_ch_string(s, 4096).unwrap();
                    let ctype = read_ch_string(s, 4096).unwrap();
                    if rev >= 54454 {
                        let mut custom = [0u8; 1];
                        s.read_exact(&mut custom).unwrap();
                    }
                    let mut vals = Vec::with_capacity(nrows);
                    let base_type = ctype
                        .strip_prefix("Nullable(")
                        .and_then(|x| x.strip_suffix(')'));
                    let nulls = if base_type.is_some() {
                        let mut nb = vec![0u8; nrows];
                        if nrows > 0 {
                            s.read_exact(&mut nb).unwrap();
                        }
                        Some(nb)
                    } else {
                        None
                    };
                    let inner = base_type.unwrap_or(ctype.as_str());
                    match inner {
                        "String" => {
                            for i in 0..nrows {
                                let v = read_ch_string(s, 1024 * 1024).unwrap();
                                if nulls.as_ref().is_some_and(|nb| nb[i] != 0) {
                                    vals.push("NULL".into());
                                } else {
                                    vals.push(v);
                                }
                            }
                        }
                        "Int64" => {
                            for i in 0..nrows {
                                let mut b = [0u8; 8];
                                s.read_exact(&mut b).unwrap();
                                if nulls.as_ref().is_some_and(|nb| nb[i] != 0) {
                                    vals.push("NULL".into());
                                } else {
                                    vals.push(i64::from_le_bytes(b).to_string());
                                }
                            }
                        }
                        "UInt64" => {
                            for i in 0..nrows {
                                let mut b = [0u8; 8];
                                s.read_exact(&mut b).unwrap();
                                if nulls.as_ref().is_some_and(|nb| nb[i] != 0) {
                                    vals.push("NULL".into());
                                } else {
                                    vals.push(u64::from_le_bytes(b).to_string());
                                }
                            }
                        }
                        "UInt8" => {
                            for i in 0..nrows {
                                let mut b = [0u8; 1];
                                s.read_exact(&mut b).unwrap();
                                if nulls.as_ref().is_some_and(|nb| nb[i] != 0) {
                                    vals.push("NULL".into());
                                } else {
                                    vals.push(b[0].to_string());
                                }
                            }
                        }
                        "Bool" => {
                            for i in 0..nrows {
                                let mut b = [0u8; 1];
                                s.read_exact(&mut b).unwrap();
                                if nulls.as_ref().is_some_and(|nb| nb[i] != 0) {
                                    vals.push("NULL".into());
                                } else {
                                    vals.push(if b[0] != 0 { "true" } else { "false" }.into());
                                }
                            }
                        }
                        other => panic!("unexpected CH TCP type '{other}' in test"),
                    }
                    col_vals.push(vals);
                }
                for r in 0..nrows {
                    let row = col_vals.iter().map(|c| c[r].clone()).collect();
                    all_rows.push(row);
                }
            }
            2 => {
                // Server::Exception
                let mut code = [0u8; 4];
                s.read_exact(&mut code).unwrap();
                let name = read_ch_string(s, 4096).unwrap();
                let msg = read_ch_string(s, 16384).unwrap();
                let _stack = read_ch_string(s, 16384).unwrap();
                let mut nested = [0u8; 1];
                s.read_exact(&mut nested).unwrap();
                return Err(format!("{name}: {msg}"));
            }
            3 => {
                // Server::Progress
                let _rows = read_varint(s).unwrap();
                let _bytes = read_varint(s).unwrap();
                let _total_rows = read_varint(s).unwrap();
                if rev >= 54420 {
                    let _written_rows = read_varint(s).unwrap();
                    let _written_bytes = read_varint(s).unwrap();
                }
                if rev >= 54460 {
                    let _elapsed_ns = read_varint(s).unwrap();
                }
            }
            5 => break, // Server::EndOfStream
            6 => {
                // Server::ProfileInfo
                let _ = read_varint(s).unwrap();
                let _ = read_varint(s).unwrap();
                let _ = read_varint(s).unwrap();
                let mut flags = [0u8; 1];
                s.read_exact(&mut flags).unwrap();
                let _ = read_varint(s).unwrap();
                s.read_exact(&mut flags).unwrap();
            }
            14 => skip_profile_events_block(s, rev), // Server::ProfileEvents
            other => panic!("unexpected server packet {other}"),
        }
    }
    Ok(all_rows)
}

fn ch_tcp_insert_spans_row(
    s: &mut TcpStream,
    rev: u64,
    cols: &[(&str, &str, &str)], // (col_name, ch_type, str_val or int_val)
) {
    let col_list: Vec<&str> = cols.iter().map(|(c, _, _)| *c).collect();
    let sql = format!("INSERT INTO spans ({}) VALUES", col_list.join(", "));
    let mut pkt = Vec::new();
    write_varint(&mut pkt, 1).unwrap(); // CLIENT_QUERY
    write_ch_string(&mut pkt, "q-ins").unwrap();
    pkt.push(0);
    write_ch_string(&mut pkt, "").unwrap();
    if rev >= 54441 {
        write_ch_string(&mut pkt, "").unwrap();
    }
    write_varint(&mut pkt, 2).unwrap();
    write_varint(&mut pkt, 0).unwrap(); // uncompressed
    write_ch_string(&mut pkt, &sql).unwrap();
    if rev >= 54459 {
        write_ch_string(&mut pkt, "").unwrap();
    }
    write_varint(&mut pkt, 2).unwrap(); // external tables empty block
    write_ch_string(&mut pkt, "").unwrap();
    write_empty_uncompressed_block(&mut pkt);
    s.write_all(&pkt).unwrap();
    s.flush().unwrap();

    // Read sample Server::Data block from server
    let ptype = read_varint(s).unwrap();
    assert_eq!(ptype, 1, "expected sample Server::Data block");
    let _tbl = read_ch_string(s, 256).unwrap();
    skip_block_info(s);
    let sncols = read_varint(s).unwrap() as usize;
    let _snrows = read_varint(s).unwrap();
    for _ in 0..sncols {
        let _cn = read_ch_string(s, 4096).unwrap();
        let _ct = read_ch_string(s, 4096).unwrap();
        if rev >= 54454 {
            let mut b = [0u8; 1];
            s.read_exact(&mut b).unwrap();
        }
    }

    // Send 1-row Client::Data block + empty terminal Client::Data block
    let mut dpkt = Vec::new();
    write_varint(&mut dpkt, 2).unwrap(); // CLIENT_DATA
    write_ch_string(&mut dpkt, "").unwrap();
    write_varint(&mut dpkt, 1).unwrap();
    dpkt.push(0);
    write_varint(&mut dpkt, 2).unwrap();
    dpkt.extend_from_slice(&(-1i32).to_le_bytes());
    write_varint(&mut dpkt, 0).unwrap();
    write_varint(&mut dpkt, cols.len() as u64).unwrap();
    write_varint(&mut dpkt, 1).unwrap(); // 1 row
    for &(cname, ctype, val) in cols {
        write_ch_string(&mut dpkt, cname).unwrap();
        write_ch_string(&mut dpkt, ctype).unwrap();
        if rev >= 54454 {
            dpkt.push(0);
        }
        match ctype {
            "String" => write_ch_string(&mut dpkt, val).unwrap(),
            "UInt64" => dpkt.extend_from_slice(&val.parse::<u64>().unwrap().to_le_bytes()),
            "UInt8" => dpkt.push(val.parse::<u8>().unwrap()),
            other => panic!("unsupported test col type {other}"),
        }
    }
    write_varint(&mut dpkt, 2).unwrap(); // empty terminal CLIENT_DATA
    write_ch_string(&mut dpkt, "").unwrap();
    write_empty_uncompressed_block(&mut dpkt);
    s.write_all(&dpkt).unwrap();
    s.flush().unwrap();

    // Drain until EndOfStream (5) or Exception (2)
    loop {
        let pt = read_varint(s).unwrap();
        match pt {
            5 => break,
            2 => {
                let mut code = [0u8; 4];
                s.read_exact(&mut code).unwrap();
                let name = read_ch_string(s, 4096).unwrap();
                let msg = read_ch_string(s, 16384).unwrap();
                let _stack = read_ch_string(s, 16384).unwrap();
                let mut nested = [0u8; 1];
                s.read_exact(&mut nested).unwrap();
                panic!(
                    "ClickHouse TCP insert returned unexpected Exception (code={}, name={name}): {msg}",
                    i32::from_le_bytes(code)
                );
            }
            3 => {
                let _rows = read_varint(s).unwrap();
                let _bytes = read_varint(s).unwrap();
                let _total_rows = read_varint(s).unwrap();
                if rev >= 54420 {
                    let _written_rows = read_varint(s).unwrap();
                    let _written_bytes = read_varint(s).unwrap();
                }
                if rev >= 54460 {
                    let _elapsed_ns = read_varint(s).unwrap();
                }
            }
            14 => skip_profile_events_block(s, rev),
            other => panic!("unexpected insert response packet {other}"),
        }
    }
}

// ============================================================================
// TRA-13: Server-stamped RLS scope in SpanLwwKey across HTTP, CH HTTP/TCP, OTLP, OIDC
// ============================================================================

#[test]
fn tra13_unit_identical_attributes_different_rls_scopes_produce_distinct_lww_keys() {
    let g = DirGuard(temp_dir("tra13_unit_rls_key"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    db.query("CREATE ROLE ta WRITE API_KEY 'tdb_u_ta'").unwrap();
    db.query("GRANT WRITE ON spans TO ta").unwrap();
    db.query("CREATE ROLE tb WRITE API_KEY 'tdb_u_tb'").unwrap();
    db.query("GRANT WRITE ON spans TO tb").unwrap();
    // Multi-column RLS policies in reverse insertion order to verify canonical `;`-sorted stamping
    db.query("CREATE POLICY pa_u ON spans FOR ta USING (user_id = 'A')")
        .unwrap();
    db.query("CREATE POLICY pa_o ON spans FOR ta USING (org_id = 'O1')")
        .unwrap();
    db.query("CREATE POLICY pb_u ON spans FOR tb USING (user_id = 'B')")
        .unwrap();
    db.query("CREATE POLICY pb_o ON spans FOR tb USING (org_id = 'O1')")
        .unwrap();

    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let mut base = Span {
        trace_id: tid,
        span_id: sid,
        name: "same".into(),
        ..Default::default()
    };
    base.attributes
        .insert("project_id".into(), JsonValue::String("A".into()));
    base.attributes.insert(
        "__trajectdb_rls_scope".into(),
        JsonValue::String("org_id=O1;user_id=A".into()),
    );

    let mut spans_a = vec![base.clone()];
    let mut spans_b = vec![base];
    db.validate_span_write_scope(&mut spans_a, Some("ta"))
        .unwrap();
    db.validate_span_write_scope(&mut spans_b, Some("tb"))
        .unwrap();

    assert_ne!(
        spans_a[0].lww_key(),
        spans_b[0].lww_key(),
        "TRA-13: identical attributes stamped by different RLS scopes MUST produce distinct SpanLwwKey"
    );
    assert_eq!(spans_a[0].lww_key().tenant_scope, "org_id=O1;user_id=A");
    assert_eq!(spans_b[0].lww_key().tenant_scope, "org_id=O1;user_id=B");
}

#[test]
fn tra13_multitenant_span_lww_isolation_across_all_protocols_and_rls_columns() {
    // Test all 4 required policy setups: (a) user_id, (b) org_id, (c) tenant_id, (d) OIDC default user_id + write_roles
    let oidc_secret = "tra13-super-secret-hs256-signing-key-2026";
    let scenarios = ["user_id", "org_id", "tenant_id", "oidc_default_user_id"];

    for (sc_idx, scenario) in scenarios.iter().enumerate() {
        let g = DirGuard(temp_dir(&format!("tra13_{scenario}")));
        let mut cfg = DbConfig::new(&g.0);
        cfg.api_keys = vec!["tdb_su".into()];
        if *scenario == "oidc_default_user_id" {
            let mut oc = OidcConfig::new("https://idp.tra13.test", "trajectdb-tra13");
            oc.hs256_secret = Some(oidc_secret.into());
            oc.allowed_algs = vec!["HS256".into()];
            oc.write_roles = vec!["writer".into()];
            // Default tenant_rls_column is "user_id"
            assert_eq!(oc.tenant_rls_column, "user_id");
            cfg.oidc_config = Some(oc);
        }
        let db = TrajectDb::open(cfg).unwrap();

        let (auth_a, auth_b, tcp_user_b, tcp_pass_b) = if *scenario == "oidc_default_user_id" {
            let exp = (now_unix_nanos() / 1_000_000_000) + 3600;
            let tok_a = make_hs256_jwt(
                oidc_secret,
                &format!(
                    r#"{{"iss":"https://idp.tra13.test","aud":"trajectdb-tra13","sub":"u_a","role":"writer","tenant_id":"A","exp":{exp}}}"#
                ),
            );
            let tok_b = make_hs256_jwt(
                oidc_secret,
                &format!(
                    r#"{{"iss":"https://idp.tra13.test","aud":"trajectdb-tra13","sub":"u_b","role":"writer","tenant_id":"B","exp":{exp}}}"#
                ),
            );
            (
                format!("Bearer {tok_a}"),
                format!("Bearer {tok_b}"),
                "default".to_string(),
                tok_b,
            )
        } else {
            db.query("CREATE ROLE ta WRITE API_KEY 'tdb_ta'").unwrap();
            db.query("GRANT WRITE ON spans TO ta").unwrap();
            db.query("CREATE ROLE tb WRITE API_KEY 'tdb_tb'").unwrap();
            db.query("GRANT WRITE ON spans TO tb").unwrap();
            db.query(&format!(
                "CREATE POLICY pa ON spans FOR ta USING ({scenario} = 'A')"
            ))
            .unwrap();
            db.query(&format!(
                "CREATE POLICY pb ON spans FOR tb USING ({scenario} = 'B')"
            ))
            .unwrap();
            (
                "Bearer tdb_ta".to_string(),
                "Bearer tdb_tb".to_string(),
                "tb".to_string(),
                "tdb_tb".to_string(),
            )
        };

        let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
        let ch_tcp = spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).unwrap();

        let tid_hex = format!("4bf92f3577b34da6a3ce929d0e0e47{:02x}", sc_idx + 1);
        let sid_hex = format!("00f067aa0ba902{:02x}", sc_idx + 1);

        // 1. Tenant A writes its span via /api/v1/spans
        let body_a = format!(
            r#"{{"trace_id":"{tid_hex}","span_id":"{sid_hex}","name":"a-secret"}}"#
        );
        let (st_a, resp_a) = send_http(
            &srv.addr,
            "POST",
            "/api/v1/spans",
            &[("Authorization", &auth_a), ("Content-Type", "application/json")],
            body_a.as_bytes(),
        );
        assert!(
            st_a == 200 || st_a == 201,
            "TRA-13 ({scenario}) Tenant A ingest failed ({st_a}): {resp_a}"
        );

        // 2. Tenant B attacks A's EXACT trace_id+span_id across ALL 5 channels, ALL 3 modes
        //    (tombstone _version=1, live _version=5, unversioned), WITH AND WITHOUT spoofed
        //    `attributes.project_id='A'` AND spoofed `__trajectdb_rls_scope`!
        let (mut tcp_b, rev_b) = ch_tcp_connect(&ch_tcp.addr_string(), &tcp_user_b, &tcp_pass_b);

        let spoof_col = if *scenario == "oidc_default_user_id" {
            "user_id"
        } else {
            *scenario
        };

        // Tenant A MUST still see its EXACT original row (`name='a-secret'`) right after EVERY
        // single write by tenant B below, and again after `OPTIMIZE TABLE spans FINAL`.
        let check_a_row = |stage: &str| {
            let q = format!(
                r#"{{"sql":"SELECT name FROM spans WHERE span_id = '{sid_hex}'"}}"#
            );
            let (st, resp) = send_http(
                &srv.addr,
                "POST",
                "/api/v1/query",
                &[("Authorization", &auth_a), ("Content-Type", "application/json")],
                q.as_bytes(),
            );
            assert_eq!(st, 200, "TRA-13 ({scenario} {stage}) Tenant A query failed: {resp}");
            let jv = json::parse(&resp).unwrap();
            let rows = jv.get("rows").and_then(|v| v.as_array()).unwrap();
            assert_eq!(
                rows.len(),
                1,
                "TRA-13 ({scenario} {stage}) Tenant A row MUST NOT be deleted or duplicated! resp={resp}"
            );
            let got_name = rows[0]
                .as_array()
                .and_then(|arr| arr.first())
                .or_else(|| rows[0].get("name"))
                .and_then(|v| v.as_str());
            assert_eq!(
                got_name,
                Some("a-secret"),
                "TRA-13 ({scenario} {stage}) Tenant A row MUST keep original name='a-secret'! resp={resp}"
            );
        };
        check_a_row("after_a_ingest");

        for spoof_project_a in [false, true] {
            let attr_frag = if spoof_project_a {
                format!(
                    r#","attributes":{{"project_id":"A","__trajectdb_rls_scope":"{spoof_col}=A"}}"#
                )
            } else {
                String::new()
            };
            let variants: Vec<(&str, String)> = vec![
                (
                    "tombstone_v1",
                    format!(
                        r#"{{"trace_id":"{tid_hex}","span_id":"{sid_hex}","name":"b-del","is_deleted":true,"_version":1{attr_frag}}}"#
                    ),
                ),
                (
                    "live_v5",
                    format!(
                        r#"{{"trace_id":"{tid_hex}","span_id":"{sid_hex}","name":"b-pwned","_version":5{attr_frag}}}"#
                    ),
                ),
                (
                    "unversioned",
                    format!(
                        r#"{{"trace_id":"{tid_hex}","span_id":"{sid_hex}","name":"b-unver"{attr_frag}}}"#
                    ),
                ),
            ];

            for (vlabel, payload) in &variants {
                // Channel 1: POST /api/v1/spans?dedup_span_id=1
                let (st1, r1) = send_http(
                    &srv.addr,
                    "POST",
                    "/api/v1/spans?dedup_span_id=1",
                    &[("Authorization", &auth_b), ("Content-Type", "application/json")],
                    payload.as_bytes(),
                );
                assert!(
                    st1 == 200 || st1 == 201,
                    "TRA-13 ({scenario} spoof={spoof_project_a} {vlabel}) ch1 failed ({st1}): {r1}"
                );
                check_a_row(&format!("spoof={spoof_project_a} {vlabel} after ch1 dedup_span_id"));
                // Channel 2: ClickHouse HTTP INSERT
                let (st2, r2) = send_http(
                    &srv.addr,
                    "POST",
                    "/?query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow",
                    &[("Authorization", &auth_b)],
                    payload.as_bytes(),
                );
                assert!(
                    st2 == 200 || st2 == 201,
                    "TRA-13 ({scenario} spoof={spoof_project_a} {vlabel}) ch2 failed ({st2}): {r2}"
                );
                check_a_row(&format!("spoof={spoof_project_a} {vlabel} after ch2 ClickHouse HTTP"));
                // Channel 3: Plain POST /api/v1/spans
                let (st3, r3) = send_http(
                    &srv.addr,
                    "POST",
                    "/api/v1/spans",
                    &[("Authorization", &auth_b), ("Content-Type", "application/json")],
                    payload.as_bytes(),
                );
                assert!(
                    st3 == 200 || st3 == 201,
                    "TRA-13 ({scenario} spoof={spoof_project_a} {vlabel}) ch3 failed ({st3}): {r3}"
                );
                check_a_row(&format!("spoof={spoof_project_a} {vlabel} after ch3 plain spans"));
            }

            // Channel 4: ClickHouse Native TCP INSERT (tombstone v1, live v5, unversioned)
            // including spoofed `project_id='A'` when `spoof_project_a` is true
            let mut tcp_del: Vec<(&str, &str, &str)> = vec![
                ("trace_id", "String", &tid_hex),
                ("span_id", "String", &sid_hex),
                ("name", "String", "b-tcp-del"),
                ("is_deleted", "UInt8", "1"),
                ("_version", "UInt64", "1"),
            ];
            let mut tcp_v5: Vec<(&str, &str, &str)> = vec![
                ("trace_id", "String", &tid_hex),
                ("span_id", "String", &sid_hex),
                ("name", "String", "b-tcp-v5"),
                ("_version", "UInt64", "5"),
            ];
            let mut tcp_unver: Vec<(&str, &str, &str)> = vec![
                ("trace_id", "String", &tid_hex),
                ("span_id", "String", &sid_hex),
                ("name", "String", "b-tcp-unver"),
            ];
            if spoof_project_a {
                tcp_del.push(("project_id", "String", "A"));
                tcp_v5.push(("project_id", "String", "A"));
                tcp_unver.push(("project_id", "String", "A"));
            }
            ch_tcp_insert_spans_row(&mut tcp_b, rev_b, &tcp_del);
            check_a_row(&format!("spoof={spoof_project_a} tombstone_v1 after ch4 ClickHouse TCP"));
            ch_tcp_insert_spans_row(&mut tcp_b, rev_b, &tcp_v5);
            check_a_row(&format!("spoof={spoof_project_a} live_v5 after ch4 ClickHouse TCP"));
            ch_tcp_insert_spans_row(&mut tcp_b, rev_b, &tcp_unver);
            check_a_row(&format!("spoof={spoof_project_a} unversioned after ch4 ClickHouse TCP"));

            // Channel 5: OTLP POST /v1/traces — BOTH tombstone v1 AND live v5 (with optional project_id=A + spoofed stamp)
            let otlp_attr = if spoof_project_a {
                format!(
                    r#",{{"key":"project_id","value":{{"stringValue":"A"}}}},{{"key":"__trajectdb_rls_scope","value":{{"stringValue":"{spoof_col}=A"}}}}"#
                )
            } else {
                String::new()
            };
            let otlp_tomb_v1 = format!(
                r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{"traceId":"{tid_hex}","spanId":"{sid_hex}","name":"b-otlp-del","startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000000010000000","attributes":[{{"key":"_version","value":{{"intValue":"1"}}}},{{"key":"is_deleted","value":{{"boolValue":true}}}}{otlp_attr}]}}]}}]}}]}}"#
            );
            let (st5_del, r5_del) = send_http(
                &srv.addr,
                "POST",
                "/v1/traces",
                &[("Authorization", &auth_b), ("Content-Type", "application/json")],
                otlp_tomb_v1.as_bytes(),
            );
            assert!(
                st5_del == 200 || st5_del == 201,
                "TRA-13 ({scenario} spoof={spoof_project_a}) ch5 OTLP v1 tombstone failed ({st5_del}): {r5_del}"
            );
            check_a_row(&format!("spoof={spoof_project_a} tombstone_v1 after ch5 OTLP"));
            let otlp_live_v5 = format!(
                r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{"traceId":"{tid_hex}","spanId":"{sid_hex}","name":"b-otlp","startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000000010000000","attributes":[{{"key":"_version","value":{{"intValue":"5"}}}}{otlp_attr}]}}]}}]}}]}}"#
            );
            let (st5_v5, r5_v5) = send_http(
                &srv.addr,
                "POST",
                "/v1/traces",
                &[("Authorization", &auth_b), ("Content-Type", "application/json")],
                otlp_live_v5.as_bytes(),
            );
            assert!(
                st5_v5 == 200 || st5_v5 == 201,
                "TRA-13 ({scenario} spoof={spoof_project_a}) ch5 OTLP v5 live failed ({st5_v5}): {r5_v5}"
            );
            check_a_row(&format!("spoof={spoof_project_a} live_v5 after ch5 OTLP"));
            // OTLP unversioned: no `_version` / `is_deleted` attribute at all (the optional spoofed
            // `project_id` + stamp are the only attributes, so drop `otlp_attr`'s leading comma).
            let otlp_unver_attrs = otlp_attr.strip_prefix(',').unwrap_or(otlp_attr.as_str());
            let otlp_unver = format!(
                r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{"traceId":"{tid_hex}","spanId":"{sid_hex}","name":"b-otlp-unver","startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000000010000000","attributes":[{otlp_unver_attrs}]}}]}}]}}]}}"#
            );
            let (st5_unver, r5_unver) = send_http(
                &srv.addr,
                "POST",
                "/v1/traces",
                &[("Authorization", &auth_b), ("Content-Type", "application/json")],
                otlp_unver.as_bytes(),
            );
            assert!(
                st5_unver == 200 || st5_unver == 201,
                "TRA-13 ({scenario} spoof={spoof_project_a}) ch5 OTLP unversioned failed ({st5_unver}): {r5_unver}"
            );
            check_a_row(&format!("spoof={spoof_project_a} unversioned after ch5 OTLP"));
        }

        // 3. Tenant A STILL sees its EXACT original row once all writes are done, and again
        //    after `OPTIMIZE TABLE spans FINAL`.
        check_a_row("before_optimize");
        db.flush().unwrap();
        db.query("OPTIMIZE TABLE spans FINAL").unwrap();
        check_a_row("after_optimize_final");

        ch_tcp.stop();
        srv.stop();
    }
}

// ============================================================================
// TRA-14: serve Multi-Raft refuses unauthenticated non-loopback binds, enforces
//         mTLS peer cert identity binding, and fails closed on unknown caller_role
// ============================================================================

fn gen_ca_and_leaf(ca_cn: &str, leaf_cn: &str, leaf_sans: &[&str]) -> (String, String, String, rcgen::Certificate, KeyPair) {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.distinguished_name.push(DnType::CommonName, ca_cn);
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut leaf_params = CertificateParams::new(
        leaf_sans.iter().map(|s| (*s).to_string()).collect::<Vec<_>>(),
    )
    .unwrap();
    leaf_params.distinguished_name.push(DnType::CommonName, leaf_cn);
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();
    (
        ca_cert.pem(),
        leaf_cert.pem(),
        leaf_key.serialize_pem(),
        ca_cert,
        ca_key,
    )
}

#[test]
fn tra14_serve_multi_raft_auth_mtls_peer_binding_and_unknown_caller_role() {
    let g = DirGuard(temp_dir("tra14_mr_sec"));
    let (ca_pem, srv_cert_pem, srv_key_pem, ca_cert, ca_key) =
        gen_ca_and_leaf("tra14-ca", "multi-raft-node-1", &["localhost"]);

    let cert_path = g.0.join("s.crt");
    let key_path = g.0.join("s.key");
    let keys_path = g.0.join("keys");
    fs::write(&cert_path, &srv_cert_pem).unwrap();
    fs::write(&key_path, &srv_key_pem).unwrap();
    fs::write(&keys_path, "admin=tdb_admin_key\n").unwrap();

    // 1. Exact TRA-14 repro flags against shipped `trajectdb serve` binary:
    //    non-loopback `--multi-raft-bind 0.0.0.0:0` with server TLS + API keys, NO `--tls-client-ca`,
    //    NO `--raft-peer-token` / `TRAJECTDB_RAFT_PEER_TOKEN` -> MUST exit non-zero and name the missing auth!
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let out = Command::new(bin)
        .env_remove("TRAJECTDB_RAFT_PEER_TOKEN")
        .env_remove("TRAJECTDB_TLS_CLIENT_CA")
        .env_remove("TRAJECTDB_ALLOW_INSECURE_BIND")
        .args([
            "serve",
            "--data",
            g.0.join("serve_data").to_str().unwrap(),
            "--bind",
            "0.0.0.0:0",
            "--tls-cert",
            cert_path.to_str().unwrap(),
            "--tls-key",
            key_path.to_str().unwrap(),
            "--api-keys-file",
            keys_path.to_str().unwrap(),
            "--multi-raft-shard-id",
            "0",
            "--multi-raft-node-id",
            "1",
            "--multi-raft-bind",
            "0.0.0.0:0",
        ])
        .output()
        .expect("spawn trajectdb serve");
    assert!(
        !out.status.success(),
        "TRA-14: `trajectdb serve` with non-loopback --multi-raft-bind and no client CA or peer token MUST fail startup!"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let combined = format!("{stdout}\n{stderr}").to_ascii_lowercase();
    assert!(
        combined.contains("tls-client-ca") || combined.contains("raft-peer-token"),
        "TRA-14 startup refusal must name missing client CA or peer token, got: {combined}"
    );

    // 2. Peer-token enforcement on ALL Multi-Raft routes (`/raft/status`, `/raft/group/0/*`):
    //    unauthenticated `delete_by_filter` and `execute_ddl` MUST return 401 and leave data intact!
    let db = Arc::new(TrajectDb::open(DbConfig::new(g.0.join("db_tok"))).unwrap());
    let victim_sp = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "victim_span".into(),
        user_id: "victim".into(),
        ..Default::default()
    };
    db.ingest_spans(vec![victim_sp]).unwrap();

    let mut mcfg_tok =
        MultiRaftNodeConfig::new(1, "127.0.0.1:0", g.0.join("mr_tok")).with_peer_auth_token("mr-secret-999");
    mcfg_tok.heartbeat_ms = 20;
    mcfg_tok.election_timeout_ms = 80;
    let node_tok = MultiRaftClusterNode::spawn(mcfg_tok).unwrap();
    node_tok
        .add_shard(0, HashMap::new(), Arc::clone(&db), None)
        .unwrap();
    // Wait for single-node election
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if node_tok.shard_status(0).is_ok_and(|s| s.role == RaftRole::Leader) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    for (method, path, body) in [
        ("GET", "/raft/status", ""),
        ("GET", "/raft/group/0/status", ""),
        (
            "POST",
            "/raft/group/0/propose",
            r#"{"cmd":{"op":"delete_by_filter","user_id":"victim"},"timeout_ms":3000}"#,
        ),
        (
            "POST",
            "/raft/group/0/propose",
            r#"{"cmd":{"op":"execute_ddl","sql":"CREATE TABLE pwned (id UInt64) ENGINE = MergeTree ORDER BY id"},"timeout_ms":3000}"#,
        ),
        ("POST", "/raft/group/0/append_entries", "{}"),
        ("POST", "/raft/group/0/request_vote", "{}"),
        ("POST", "/raft/group/0/install_snapshot", "{}"),
        ("POST", "/raft/group/0/timeout_now", "{}"),
    ] {
        let (st, _) = send_http(node_tok.addr(), method, path, &[], body.as_bytes());
        assert_eq!(
            st, 401,
            "TRA-14 unauthenticated {method} {path} must return 401, got {st}"
        );
    }
    // Verify victim's spans still exist and `pwned` does NOT exist!
    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans WHERE user_id = 'victim'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1)
    );
    assert!(db.custom_tables().describe_table("pwned").is_err());

    // 3. Unknown `caller_role` MUST fail closed at leader propose time (NEVER run as role None!)
    let unknown_ddl_res = node_tok
        .shard_group(0)
        .unwrap()
        .propose_cmd_local(
            MultiRaftCmd::ExecuteDdl {
                sql: "CREATE TABLE pwned_unknown_role (id UInt64) ENGINE = MergeTree ORDER BY id"
                    .into(),
                caller_role: Some("ghost_nonexistent_role".into()),
                fencing_term: 0,
            },
            None,
        );
    assert!(
        matches!(unknown_ddl_res, Err(DbError::PermissionDenied(_))),
        "TRA-14 ExecuteDdl with unknown caller_role MUST fail closed with PermissionDenied, got {unknown_ddl_res:?}"
    );
    assert!(
        db.custom_tables().describe_table("pwned_unknown_role").is_err(),
        "TRA-14 unknown caller_role MUST NOT create table"
    );

    // Same via HTTP propose with valid peer token!
    let (st_unk, _) = send_http(
        node_tok.addr(),
        "POST",
        "/raft/group/0/propose",
        &[(RAFT_PEER_TOKEN_HEADER, "mr-secret-999")],
        br#"{"cmd":{"op":"execute_ddl","sql":"CREATE TABLE pwned_http_unk (id UInt64) ENGINE = MergeTree ORDER BY id","caller_role":"ghost_http_role"},"timeout_ms":3000}"#,
    );
    assert_eq!(
        st_unk, 403,
        "TRA-14 HTTP propose with unknown caller_role must return 403, got {st_unk}"
    );
    assert!(db.custom_tables().describe_table("pwned_http_unk").is_err());
    node_tok.stop();

    // 4. mTLS with `--tls-client-ca`: CA-signed cert for a NON-PEER identity (`CN=rogue-app`,
    //    even with SAN `localhost`!) MUST be rejected (403), while configured peer cert (`CN=multi-raft-node-2`) succeeds (200)!
    let sign_client = |cn: &str| -> (Vec<u8>, Vec<u8>) {
        let mut p = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        p.distinguished_name.push(DnType::CommonName, cn);
        p.subject_alt_names.push(SanType::DnsName("localhost".try_into().unwrap()));
        let k = KeyPair::generate().unwrap();
        let c = p.signed_by(&k, &ca_cert, &ca_key).unwrap();
        (c.pem().into_bytes(), k.serialize_pem().into_bytes())
    };
    let (peer2_cert, peer2_key) = sign_client("multi-raft-node-2");
    let (rogue_cert, rogue_key) = sign_client("rogue-client-not-a-peer");

    let tls_srv = TlsServerConfig::from_pem_bytes(
        srv_cert_pem.as_bytes(),
        srv_key_pem.as_bytes(),
        Some(ca_pem.as_bytes()),
    )
    .unwrap();
    let cli_peer2 =
        TlsClientConfig::from_pem_bytes(ca_pem.as_bytes(), Some((&peer2_cert, &peer2_key))).unwrap();
    let cli_rogue =
        TlsClientConfig::from_pem_bytes(ca_pem.as_bytes(), Some((&rogue_cert, &rogue_key))).unwrap();
    let cli_no_cert = TlsClientConfig::from_pem_bytes(ca_pem.as_bytes(), None).unwrap();

    let db_mtls = Arc::new(TrajectDb::open(DbConfig::new(g.0.join("db_mtls"))).unwrap());
    let mut mcfg_mtls = MultiRaftNodeConfig::new(1, "127.0.0.1:0", g.0.join("mr_mtls"));
    mcfg_mtls.tls_server = Some(tls_srv);
    mcfg_mtls.peer_auth_token = None;
    let node_mtls = MultiRaftClusterNode::spawn(mcfg_mtls).unwrap();
    let mut peers = HashMap::new();
    peers.insert(2u64, "127.0.0.1:19999".to_string());
    node_mtls
        .add_shard(0, peers, Arc::clone(&db_mtls), None)
        .unwrap();

    // No client cert -> handshake fails or empty closed connection
    let no_cert_res = send_https_with_tls(node_mtls.addr(), &cli_no_cert, "localhost", "GET", "/raft/status", &[], b"");
    assert!(
        no_cert_res.is_err() || no_cert_res.as_ref().is_ok_and(|(st, _)| *st == 401 || *st == 403),
        "TRA-14 mTLS client without cert must be rejected, got {no_cert_res:?}"
    );

    // CA-signed non-peer cert (`rogue-client-not-a-peer`) -> MUST be rejected with 403!
    let rogue_res = send_https_with_tls(node_mtls.addr(), &cli_rogue, "localhost", "GET", "/raft/status", &[], b"");
    assert!(
        matches!(rogue_res, Ok((403, _))),
        "TRA-14 CA-signed non-peer cert MUST be rejected with 403, got {rogue_res:?}"
    );

    // Configured peer cert (`multi-raft-node-2`) -> succeeds with 200!
    let peer2_res = send_https_with_tls(node_mtls.addr(), &cli_peer2, "localhost", "GET", "/raft/status", &[], b"");
    assert!(
        matches!(peer2_res, Ok((200, _))),
        "TRA-14 configured peer cert (multi-raft-node-2) must succeed with 200, got {peer2_res:?}"
    );
    node_mtls.stop();
}

// ============================================================================
// TRA-21: ClickHouse string-literal escapes & LIKE escapes on TCP :9000 + HTTP :4318,
//         while PGwire :5432 preserves standard_conforming_strings
// ============================================================================

fn pg_connect(addr: &str) -> TcpStream {
    let mut s = TcpStream::connect(addr).expect("connect pgwire");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut body = Vec::new();
    body.extend_from_slice(&196608u32.to_be_bytes());
    body.extend_from_slice(b"user\0postgres\0database\0default\0\0");
    s.write_all(&((body.len() + 4) as u32).to_be_bytes()).unwrap();
    s.write_all(&body).unwrap();
    s.flush().unwrap();
    loop {
        let mut hdr = [0u8; 5];
        s.read_exact(&mut hdr).unwrap();
        let mlen = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize - 4;
        let mut p = vec![0u8; mlen];
        if mlen > 0 {
            s.read_exact(&mut p).unwrap();
        }
        if hdr[0] == b'Z' {
            break;
        }
    }
    s
}

fn pg_query_scalar(s: &mut TcpStream, sql: &str) -> String {
    let mut msg = Vec::with_capacity(sql.len() + 6);
    msg.push(b'Q');
    msg.extend_from_slice(&((sql.len() + 5) as u32).to_be_bytes());
    msg.extend_from_slice(sql.as_bytes());
    msg.push(0);
    s.write_all(&msg).unwrap();
    s.flush().unwrap();
    let mut first_cell = String::new();
    loop {
        let mut hdr = [0u8; 5];
        s.read_exact(&mut hdr).unwrap();
        let mlen = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize - 4;
        let mut body = vec![0u8; mlen];
        if mlen > 0 {
            s.read_exact(&mut body).unwrap();
        }
        if hdr[0] == b'D' {
            let flen = i32::from_be_bytes(body[2..6].try_into().unwrap()) as usize;
            first_cell = String::from_utf8_lossy(&body[6..6 + flen]).to_string();
        } else if hdr[0] == b'E' {
            panic!("PGwire error: {}", String::from_utf8_lossy(&body));
        } else if hdr[0] == b'Z' {
            break;
        }
    }
    first_cell
}

#[test]
fn tra21_clickhouse_string_and_like_escapes_tcp_http_vs_pgwire_standard() {
    let g = DirGuard(temp_dir("tra21_ch_escapes"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    // Seed spans (testing columnar VecPred::CoreStrLike + AttrStrLike) and a custom table!
    let mut sp_under = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "a_b".into(),
        ..Default::default()
    };
    sp_under
        .attributes
        .insert("tag".into(), JsonValue::String("a_b".into()));
    let mut sp_plain = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "axb".into(),
        ..Default::default()
    };
    sp_plain
        .attributes
        .insert("tag".into(), JsonValue::String("axb".into()));
    let mut sp_pct = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "a%b".into(),
        ..Default::default()
    };
    sp_pct
        .attributes
        .insert("tag".into(), JsonValue::String("a%b".into()));
    db.ingest_spans(vec![sp_under, sp_plain, sp_pct]).unwrap();
    db.flush().unwrap();

    db.query("CREATE TABLE like_ct (id Int64, s String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO like_ct VALUES (1, 'a_b'), (2, 'axb'), (3, 'a%b')")
        .unwrap();
    db.custom_tables().flush_table("like_ct").unwrap();

    let http = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let ch_tcp = spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).unwrap();
    let pg = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();

    let (mut tcp, rev) = ch_tcp_connect(&ch_tcp.addr_string(), "default", "");

    let ch_http_json = |sql: &str| -> Vec<JsonValue> {
        let full = format!("{sql} FORMAT JSONCompact");
        let (st, body) = send_http(&http.addr, "POST", "/", &[], full.as_bytes());
        assert_eq!(st, 200, "CH HTTP failed for `{sql}`: {body}");
        let jv = json::parse(&body).unwrap();
        jv.get("data")
            .and_then(|v| v.as_array())
            .and_then(|rows| rows.first())
            .and_then(|r| r.as_array())
            .map(|r| r.to_vec())
            .unwrap()
    };

    // 1. Repro query on BOTH ClickHouse HTTP (:4318) and Native TCP (:9000): expected (1, 3, 1, 1)
    let repro_sql = r"SELECT length('\\') AS a, length('a\tb') AS b, length('\n') AS c, 'a_b' LIKE '%\\_%' AS d";
    let http_repro = ch_http_json(repro_sql);
    assert_eq!(http_repro[0].as_i64(), Some(1), "HTTP repro a");
    assert_eq!(http_repro[1].as_i64(), Some(3), "HTTP repro b");
    assert_eq!(http_repro[2].as_i64(), Some(1), "HTTP repro c");
    assert_eq!(http_repro[3].as_i64(), Some(1), "HTTP repro d must be UInt8 1 matching ClickHouse 24.8");
    let (st_tsv, body_tsv) = send_http(&http.addr, "POST", "/", &[], repro_sql.as_bytes());
    assert_eq!(st_tsv, 200, "HTTP TSV repro failed: {body_tsv}");
    assert_eq!(body_tsv, "1\t3\t1\t1\n", "HTTP TSV repro must emit 1 for LIKE");

    let tcp_repro = ch_tcp_select(&mut tcp, rev, repro_sql).unwrap();
    assert_eq!(tcp_repro, vec![vec!["1", "3", "1", "1"]], "TCP repro mismatch");

    // 2. `SELECT 'it\'s'` on BOTH HTTP and TCP!
    assert_eq!(
        ch_http_json(r"SELECT 'it\'s'")[0].as_str(),
        Some("it's"),
        "HTTP 'it\\'s'"
    );
    assert_eq!(
        ch_tcp_select(&mut tcp, rev, r"SELECT 'it\'s'").unwrap(),
        vec![vec!["it's"]],
        "TCP 'it\\'s'"
    );

    // 3. Full ClickHouse literal differential corpus: length(L) and hex(L) on BOTH HTTP & TCP!
    let corpus: &[(&str, i64, &str)] = &[
        (r"'\\'", 1, "5C"),
        (r"'\n'", 1, "0A"),
        (r"'\t'", 1, "09"),
        (r"'\r'", 1, "0D"),
        (r"'\0'", 1, "00"),
        (r"'\''", 1, "27"),
        (r"'\x41'", 1, "41"),
        (r"'a\\b'", 3, "615C62"),
        (r"'\b'", 1, "08"),
        (r"'\f'", 1, "0C"),
        (r"'\a'", 1, "07"),
        (r"'\v'", 1, "0B"),
        (r"'\e'", 1, "1B"),
        (r#"'\"'"#, 1, "22"),
        // ClickHouse 24.8 drops the backslash before `/`, `=`, a backtick and a control
        // character (here TAB), and reads `\N` as an empty string.
        (r"'\/'", 1, "2F"),
        (r"'\='", 1, "3D"),
        ("'\\`'", 1, "60"),
        ("'\\\t'", 1, "09"),
        (r"'\N'", 0, ""),
    ];
    for &(lit, want_len, want_hex) in corpus {
        let sql = format!("SELECT length({lit}), hex({lit})");
        let hr = ch_http_json(&sql);
        assert_eq!(hr[0].as_i64(), Some(want_len), "HTTP length({lit})");
        assert_eq!(hr[1].as_str(), Some(want_hex), "HTTP hex({lit})");

        let tr = ch_tcp_select(&mut tcp, rev, &sql).unwrap();
        assert_eq!(
            tr,
            vec![vec![want_len.to_string(), want_hex.to_string()]],
            "TCP length/hex({lit})"
        );
    }

    // `\x` with one hex digit before the closing quote: ClickHouse 24.8 rejects the statement
    // with a syntax error (Code 62), on both ports. A fresh native connection takes the error.
    let bad_x = r"SELECT length('\x4'), hex('\x4')";
    let (st_bad, body_bad) = send_http(&http.addr, "POST", "/", &[], bad_x.as_bytes());
    assert_eq!(st_bad, 400, "HTTP `{bad_x}` must be a syntax error, got: {body_bad}");
    assert!(body_bad.contains("Code: 62"), "HTTP `{bad_x}`: {body_bad}");
    let (mut tcp_bad, rev_bad) = ch_tcp_connect(&ch_tcp.addr_string(), "default", "");
    let tcp_err = ch_tcp_select(&mut tcp_bad, rev_bad, bad_x)
        .expect_err("TCP `\\x4` literal must be a syntax error");
    assert!(tcp_err.contains("escape"), "TCP `{bad_x}`: {tcp_err}");

    // 4. ClickHouse LIKE / ILIKE & regex corpus on BOTH HTTP & TCP (scalar, columnar spans, custom table!)
    let like_cases: &[(&str, bool)] = &[
        (r"SELECT 'a_b' LIKE '%\_%'", true),
        (r"SELECT 'ab' LIKE '%\_%'", false),
        (r"SELECT 'axb' LIKE '%\_%'", false),
        (r"SELECT 'a_b' LIKE '%\\_%'", true),
        (r"SELECT 'axb' LIKE '%\\_%'", false),
        (r"SELECT 'a%b' LIKE '%\%%'", true),
        (r"SELECT 'axb' LIKE '%\%%'", false),
        (r"SELECT 'A_B' ILIKE '%\_%'", true),
        (r"SELECT 'AXB' ILIKE '%\_%'", false),
        (r"SELECT match('a.b', '\.')", true),
        (r"SELECT match('axb', '\.')", false),
        // Non-top-level LIKE: NOT (...) and subquery projection must also declare UInt8
        (r"SELECT NOT ('a_b' LIKE '%\_%')", false),
        (r"SELECT NOT ('ab' LIKE '%\_%')", true),
        (r"SELECT x FROM (SELECT 'a_b' LIKE '%\_%' AS x)", true),
    ];
    for &(sql, want) in like_cases {
        let want_num = if want { 1i64 } else { 0i64 };
        let hr = ch_http_json(sql);
        assert_eq!(
            hr[0].as_i64(),
            Some(want_num),
            "HTTP JSONCompact `{sql}` must return {want_num}"
        );
        let (st_t, body_t) = send_http(&http.addr, "POST", "/", &[], sql.as_bytes());
        assert_eq!(st_t, 200, "HTTP TSV `{sql}` failed: {body_t}");
        assert_eq!(
            body_t,
            format!("{want_num}\n"),
            "HTTP TSV `{sql}` must print 1/0 matching ClickHouse 24.8"
        );
        let tr = ch_tcp_select(&mut tcp, rev, sql).unwrap();
        assert_eq!(
            tr,
            vec![vec![if want { "1" } else { "0" }]],
            "TCP `{sql}` must declare UInt8 (not Bool)"
        );
        // HTTP FORMAT Native must also declare UInt8 (not Bool) on non-empty results
        let native_sql = format!("{sql} FORMAT Native");
        let (st_n, body_n) = send_http(&http.addr, "POST", "/", &[], native_sql.as_bytes());
        assert_eq!(st_n, 200, "HTTP Native `{sql}` failed: {body_n}");
        assert!(
            body_n.contains("UInt8") && !body_n.contains("Bool"),
            "HTTP FORMAT Native `{sql}` must declare UInt8 (not Bool), got: {body_n:?}"
        );
    }

    // Columnar spans (VecPred::CoreStrLike + VecPred::AttrStrLike) AND custom table LIKE `\_` & `\%`!
    for (sql, want_cnt) in [
        (r"SELECT COUNT(*) FROM spans WHERE name LIKE '%\_%'", 1i64),
        (r"SELECT COUNT(*) FROM spans WHERE name LIKE '%\%%'", 1i64),
        (r"SELECT COUNT(*) FROM spans WHERE attributes['tag'] LIKE '%\_%'", 1i64),
        (r"SELECT COUNT(*) FROM spans WHERE attributes['tag'] LIKE '%\%%'", 1i64),
        (r"SELECT COUNT(*) FROM like_ct WHERE s LIKE '%\_%'", 1i64),
        (r"SELECT COUNT(*) FROM like_ct WHERE s LIKE '%\%%'", 1i64),
    ] {
        assert_eq!(ch_http_json(sql)[0].as_i64(), Some(want_cnt), "HTTP columnar `{sql}`");
        assert_eq!(
            ch_tcp_select(&mut tcp, rev, sql).unwrap(),
            vec![vec![want_cnt.to_string()]],
            "TCP columnar `{sql}`"
        );
    }

    // 5. Parameter substitution TSV unescaping + backslash SQL-injection defense under ClickHouse dialect!
    let (st_p, body_p) = send_http(
        &http.addr,
        "GET",
        "/?query=SELECT%20%7Bs%3AString%7D%20FORMAT%20JSONCompact&param_s=foo%5C%27%20OR%201%3D1--",
        &[],
        b"",
    );
    assert_eq!(st_p, 200, "CH HTTP param TSV unescaping failed: {body_p}");
    let jp = json::parse(&body_p).unwrap();
    assert_eq!(
        jp.get("data")
            .and_then(|v| v.as_array())
            .and_then(|r| r.first())
            .and_then(|r| r.as_array())
            .and_then(|c| c.first())
            .and_then(|v| v.as_str()),
        Some("foo' OR 1=1--"),
        "CH HTTP param must unescape TSV \\' safely without SQL injection"
    );
    let (st_p2, body_p2) = send_http(
        &http.addr,
        "GET",
        "/?query=SELECT%20%7Bs%3AString%7D%20FORMAT%20JSONCompact&param_s=foo%5C%5C%5C%27%20OR%201%3D1--",
        &[],
        b"",
    );
    assert_eq!(st_p2, 200, "CH HTTP param literal backslash+quote failed: {body_p2}");
    let jp2 = json::parse(&body_p2).unwrap();
    assert_eq!(
        jp2.get("data")
            .and_then(|v| v.as_array())
            .and_then(|r| r.first())
            .and_then(|r| r.as_array())
            .and_then(|c| c.first())
            .and_then(|v| v.as_str()),
        Some(r"foo\' OR 1=1--"),
        "CH HTTP param must preserve TSV-escaped backslash+quote without SQL injection"
    );

    // 6. PGwire (:5432) MUST keep `standard_conforming_strings`:
    //    `SELECT length('\\')` == 2 and `SELECT length(E'\\')` == 1!
    let mut pg_conn = pg_connect(&pg.addr);
    assert_eq!(
        pg_query_scalar(&mut pg_conn, r"SELECT length('\\')"),
        "2",
        "TRA-21 PGwire must preserve standard_conforming_strings (length('\\\\') == 2)"
    );
    assert_eq!(
        pg_query_scalar(&mut pg_conn, r"SELECT length(E'\\')"),
        "1",
        "TRA-21 PGwire E'\\\\' must still return length 1"
    );
    // And verify cache isolation between CH HTTP and PGwire for the exact same SQL string!
    assert_eq!(ch_http_json(r"SELECT length('\\')")[0].as_i64(), Some(1));
    assert_eq!(pg_query_scalar(&mut pg_conn, r"SELECT length('\\')"), "2");

    pg.stop();
    ch_tcp.stop();
    http.stop();
}
