//! Shipped-binary E2E tests for Multi-Raft peer authentication (`--raft-peer-token`,
//! `--multi-raft-allowed-peers`, CR/LF fail-closed, mTLS peer identity & sender-ID binding across
//! ALL 7 routes including `timeout_now`, host-SAN binding, and allowlist binding).
//!
//! Uses only shipped `trajectdb` binary CLI execution and public APIs present on the pre-fix baseline.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::crypto::tls::TlsClientConfig;

struct ChildGuard(Option<Child>);
impl ChildGuard {
    fn new(c: Child) -> Self {
        Self(Some(c))
    }
}
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn make_temp_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tdb_{prefix}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::create_dir_all(&dir);
    dir
}

/// Run a command with an explicit wall-clock timeout so a process that fails to exit (e.g. an
/// unpatched binary that boots instead of refusing startup) is killed and reported cleanly.
fn run_cmd_with_timeout(cmd: &mut Command, timeout: Duration, label: &str) -> Output {
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("{label}: failed to spawn: {e}"));
    let deadline = Instant::now() + timeout;
    loop {
        if child.try_wait().expect("try_wait").is_some() {
            return child.wait_with_output().expect("wait_with_output");
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let out = child.wait_with_output().expect("wait after kill");
            panic!(
                "{label}: command did not exit within {:?} (killed); stdout={} stderr={}",
                timeout,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn make_ca_and_leaf(
    cn: &str,
    extra_sans: &[&str],
    ca: Option<(&rcgen::Certificate, &KeyPair)>,
) -> (rcgen::Certificate, KeyPair) {
    let mut sans = vec!["localhost".to_string(), "127.0.0.1".to_string()];
    for s in extra_sans {
        sans.push((*s).to_string());
    }
    let mut p = CertificateParams::new(sans).unwrap();
    p.distinguished_name.push(DnType::CommonName, cn);
    let k = KeyPair::generate().unwrap();
    let c = match ca {
        Some((ca_cert, ca_key)) => p.signed_by(&k, ca_cert, ca_key).unwrap(),
        None => {
            p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            p.self_signed(&k).unwrap()
        }
    };
    (c, k)
}

fn http_req_plain(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<(u16, String), String> {
    let mut s = TcpStream::connect_timeout(&addr.parse().unwrap(), Duration::from_secs(3))
        .map_err(|e| format!("connect: {e}"))?;
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    raw.push_str("\r\n");
    s.write_all(raw.as_bytes()).map_err(|e| e.to_string())?;
    if !body.is_empty() {
        s.write_all(body).map_err(|e| e.to_string())?;
    }
    s.flush().map_err(|e| e.to_string())?;
    let mut resp = Vec::new();
    let _ = s.read_to_end(&mut resp);
    let text = String::from_utf8_lossy(&resp).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let body_str = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    Ok((status, body_str))
}

fn http_req_tls(
    addr: &str,
    tls: &TlsClientConfig,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<(u16, String), String> {
    let tcp = TcpStream::connect_timeout(&addr.parse().unwrap(), Duration::from_secs(3))
        .map_err(|e| format!("connect: {e}"))?;
    let mut s = tls
        .connect_with_deadline("localhost", tcp, Instant::now() + Duration::from_secs(5))
        .map_err(|e| format!("tls: {e}"))?;
    // One TLS record / one socket write. For an unbound client cert the Multi-Raft listener
    // writes 403 right after the handshake and closes without reading the request
    // (src/cluster/multi_raft.rs:7963-7976). A separate body write can then hit the server's
    // RST and fail with EPIPE before the 403 is read. A single write cannot: nothing that
    // could provoke a reset is sent before it, so the queued 403 is always read below.
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(body);
    s.write_all(&req).map_err(|e| e.to_string())?;
    s.flush().map_err(|e| e.to_string())?;
    let mut resp = Vec::new();
    let _ = s.read_to_end(&mut resp);
    let text = String::from_utf8_lossy(&resp).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let body_str = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    Ok((status, body_str))
}

/// A bodiless TLS request with extra headers, written in one TLS record like `http_req_tls`.
fn http_req_tls_with_headers(
    addr: &str,
    tls: &TlsClientConfig,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> Result<(u16, String), String> {
    let tcp = TcpStream::connect_timeout(&addr.parse().unwrap(), Duration::from_secs(3))
        .map_err(|e| format!("connect: {e}"))?;
    let mut s = tls
        .connect_with_deadline("localhost", tcp, Instant::now() + Duration::from_secs(5))
        .map_err(|e| format!("tls: {e}"))?;
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: 0\r\n"
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    s.flush().map_err(|e| e.to_string())?;
    let mut resp = Vec::new();
    let _ = s.read_to_end(&mut resp);
    let text = String::from_utf8_lossy(&resp).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let body_str = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    Ok((status, body_str))
}

fn wait_until<F: FnMut() -> bool>(timeout: Duration, desc: &str, mut f: F) {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if f() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for {desc}");
}

fn sql_query_json(addr: &str, sql: &str) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert("query".into(), JsonValue::String(sql.into()));
    let body = JsonValue::Object(m).to_canonical_string();
    let (code, resp) = http_req_plain(
        addr,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json")],
        body.as_bytes(),
    )
    .expect("sql query");
    assert_eq!(code, 200, "SQL `{sql}` failed ({code}): {resp}");
    json::parse(&resp).unwrap()
}

#[test]
fn test_cli_refusal_flag_registration_and_crlf_fail_closed() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("tdb_cli");

    // 0. `serve --help` MUST document both `--raft-peer-token` and `--multi-raft-allowed-peers`.
    let mut help_cmd = Command::new(bin);
    help_cmd.args(["serve", "--help"]);
    let help_out = run_cmd_with_timeout(&mut help_cmd, Duration::from_secs(10), "serve --help");
    assert!(help_out.status.success(), "serve --help failed");
    let help_txt = format!(
        "{}\n{}",
        String::from_utf8_lossy(&help_out.stdout),
        String::from_utf8_lossy(&help_out.stderr)
    );
    assert!(
        help_txt.contains("--raft-peer-token") && help_txt.contains("--multi-raft-allowed-peers"),
        "serve --help must list --raft-peer-token and --multi-raft-allowed-peers"
    );

    let (ca_cert, ca_key) = make_ca_and_leaf("tdb Test CA", &[], None);
    let (srv_cert, srv_key) = make_ca_and_leaf("node-1", &[], Some((&ca_cert, &ca_key)));
    let cert_p = dir.join("srv.crt");
    let key_p = dir.join("srv.key");
    let keys_p = dir.join("keys.txt");
    fs::write(&cert_p, srv_cert.pem()).unwrap();
    fs::write(&key_p, srv_key.serialize_pem()).unwrap();
    fs::write(&keys_p, "admin:tdb_admin_key_1\n").unwrap();

    let http_p = free_port();
    let mr_p = free_port();

    // 1. Repro: non-loopback --multi-raft-bind with TLS (no client CA) and API keys ONLY -> MUST exit 1!
    let mut cmd1 = Command::new(bin);
    cmd1.args([
        "serve",
        "--data",
        dir.join("d1").to_str().unwrap(),
        "--bind",
        &format!("0.0.0.0:{http_p}"),
        "--tls-cert",
        cert_p.to_str().unwrap(),
        "--tls-key",
        key_p.to_str().unwrap(),
        "--api-keys-file",
        keys_p.to_str().unwrap(),
        "--multi-raft-shard-id",
        "0",
        "--multi-raft-node-id",
        "1",
        "--multi-raft-bind",
        &format!("0.0.0.0:{mr_p}"),
        "--multi-raft-peers",
        &format!("1=127.0.0.1:{mr_p}"),
    ])
    .env_remove("TRAJECTDB_RAFT_PEER_TOKEN")
    .env_remove("TRAJECTDB_TLS_CLIENT_CA")
    .env_remove("TRAJECTDB_ALLOW_INSECURE_BIND");
    let out1 = run_cmd_with_timeout(&mut cmd1, Duration::from_secs(10), "unauth non-loopback serve");
    assert!(
        !out1.status.success(),
        "non-loopback --multi-raft-bind without client CA or peer token MUST fail"
    );
    let stderr1 = String::from_utf8_lossy(&out1.stderr);
    assert!(
        stderr1.contains("--tls-client-ca") && stderr1.contains("--raft-peer-token"),
        "expected refusal stderr naming both --tls-client-ca and --raft-peer-token, got: {stderr1}"
    );

    // 2. CR/LF token via env MUST fail closed at startup (never silently disable auth)!
    let mut cmd2 = Command::new(bin);
    cmd2.args([
        "serve",
        "--data",
        dir.join("d2").to_str().unwrap(),
        "--bind",
        &format!("0.0.0.0:{http_p}"),
        "--tls-cert",
        cert_p.to_str().unwrap(),
        "--tls-key",
        key_p.to_str().unwrap(),
        "--api-keys-file",
        keys_p.to_str().unwrap(),
        "--multi-raft-shard-id",
        "0",
        "--multi-raft-node-id",
        "1",
        "--multi-raft-bind",
        &format!("0.0.0.0:{mr_p}"),
        "--multi-raft-peers",
        &format!("1=127.0.0.1:{mr_p}"),
    ])
    .env("TRAJECTDB_RAFT_PEER_TOKEN", "bad\ntoken")
    .env_remove("TRAJECTDB_TLS_CLIENT_CA")
    .env_remove("TRAJECTDB_ALLOW_INSECURE_BIND");
    let out2 = run_cmd_with_timeout(&mut cmd2, Duration::from_secs(10), "crlf token serve");
    assert!(
        !out2.status.success(),
        "CR/LF TRAJECTDB_RAFT_PEER_TOKEN MUST fail closed at startup"
    );
    let stderr2 = String::from_utf8_lossy(&out2.stderr);
    assert!(
        stderr2.contains("CR/LF") || stderr2.contains("forbidden"),
        "expected CR/LF rejection stderr, got: {stderr2}"
    );

    // 3. CLI flags `--raft-peer-token` and `--multi-raft-allowed-peers` MUST be registered & accepted!
    let http_p3 = free_port();
    let mr_p3 = free_port();
    let http_addr3 = format!("127.0.0.1:{http_p3}");
    let mr_addr3 = format!("127.0.0.1:{mr_p3}");
    let child3 = Command::new(bin)
        .args([
            "serve",
            "--data",
            dir.join("d3").to_str().unwrap(),
            "--bind",
            &http_addr3,
            "--workers",
            "4",
            "--drain-secs",
            "0",
            "--scrub-interval-secs",
            "0",
            "--multi-raft-shard-id",
            "0",
            "--multi-raft-node-id",
            "1",
            "--multi-raft-bind",
            &mr_addr3,
            "--multi-raft-peers",
            &format!("1={mr_addr3}"),
            "--raft-peer-token",
            "tdb_cli_secret_tok",
            "--multi-raft-allowed-peers",
            "node-1,node-2",
        ])
        .env_remove("TRAJECTDB_RAFT_PEER_TOKEN")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve with CLI flags");
    let _g3 = ChildGuard::new(child3);

    wait_until(Duration::from_secs(10), "serve with --raft-peer-token leader ready", || {
        http_req_plain(
            &mr_addr3,
            "GET",
            "/raft/group/0/status",
            &[("X-TrajectDB-Raft-Peer-Token", "tdb_cli_secret_tok")],
            &[],
        )
        .is_ok_and(|(c, b)| c == 200 && b.contains("LEADER"))
    });

    // Ingest 2 victim spans via authenticated Raft propose BEFORE sending unauthenticated malformed input probes!
    let victim_spans_json = r#"[{"trace_id":"00000000000000000000000000001401","span_id":"0000000000001401","name":"victim_1","user_id":"victim","start_ns":1760000000000000000,"end_ns":1760000000000001000},{"trace_id":"00000000000000000000000000001401","span_id":"0000000000001402","name":"victim_2","user_id":"victim","start_ns":1760000000000002000,"end_ns":1760000000000003000}]"#;
    let mut cmd_m = BTreeMap::new();
    cmd_m.insert("op".into(), JsonValue::String("ingest_span_batch".into()));
    cmd_m.insert("fencing_term".into(), JsonValue::Int(0));
    cmd_m.insert("spans_json".into(), JsonValue::String(victim_spans_json.into()));
    let mut prop_m = BTreeMap::new();
    prop_m.insert("cmd".into(), JsonValue::Object(cmd_m));
    prop_m.insert("timeout_ms".into(), JsonValue::Int(5000));
    let prop_body = JsonValue::Object(prop_m).to_canonical_string();
    let (ing_code, ing_body) = http_req_plain(
        &mr_addr3,
        "POST",
        "/raft/group/0/propose",
        &[
            ("X-TrajectDB-Raft-Peer-Token", "tdb_cli_secret_tok"),
            ("Content-Type", "application/json"),
        ],
        prop_body.as_bytes(),
    )
    .expect("ingest victim spans via authenticated propose");
    assert_eq!(
        ing_code, 200,
        "authenticated victim span propose failed ({ing_code}): {ing_body}"
    );
    wait_until(Duration::from_secs(5), "2 victim spans visible via SQL", || {
        let cnt_v = sql_query_json(&http_addr3, "SELECT count() FROM spans WHERE user_id = 'victim'");
        cnt_v
            .get("rows")
            .and_then(|r| r.as_array())
            .and_then(|rows| rows.first())
            .and_then(|r0| match r0 {
                JsonValue::Array(c) => c.first().and_then(|v| v.as_i64()),
                JsonValue::Object(m) => m.values().next().and_then(|v| v.as_i64()),
                _ => None,
            })
            == Some(2)
    });

    // ALL 7 Multi-Raft routes (including timeout_now + both malformed input proposes) WITHOUT token MUST return 401!
    let routes: &[(&str, &str, &[u8])] = &[
        ("GET", "/raft/status", b""),
        ("GET", "/raft/group/0/status", b""),
        ("POST", "/raft/group/0/request_vote", b"{}"),
        ("POST", "/raft/group/0/append_entries", b"{}"),
        ("POST", "/raft/group/0/install_snapshot", b"{}"),
        (
            "POST",
            "/raft/group/0/timeout_now",
            br#"{"term":1,"from_leader_id":2}"#,
        ),
        (
            "POST",
            "/raft/group/0/propose",
            br#"{"cmd":{"op":"delete_by_filter","fencing_term":1,"user_id":"victim"},"timeout_ms":500}"#,
        ),
        (
            "POST",
            "/raft/group/0/propose",
            br#"{"cmd":{"op":"execute_ddl","fencing_term":1,"sql":"CREATE TABLE pwned (x Int64) ENGINE=MergeTree ORDER BY x"},"timeout_ms":500}"#,
        ),
    ];
    for (m, p, b) in routes {
        let (code, body) = http_req_plain(&mr_addr3, m, p, &[], b).expect("unauth probe");
        assert_eq!(code, 401, "unauthenticated {m} {p} MUST return 401, got {code}: {body}");
    }

    // Positive control: WITH valid token, /raft/group/0/status returns 200!
    let (ok_code, _) = http_req_plain(
        &mr_addr3,
        "GET",
        "/raft/group/0/status",
        &[("X-TrajectDB-Raft-Peer-Token", "tdb_cli_secret_tok")],
        &[],
    )
    .expect("auth probe");
    assert_eq!(ok_code, 200);

    // A plaintext peer-token listener reports `peer_auth=token` in /raft/status and /metrics.
    let (st_status, status_body) = http_req_plain(
        &mr_addr3,
        "GET",
        "/raft/status",
        &[("X-TrajectDB-Raft-Peer-Token", "tdb_cli_secret_tok")],
        &[],
    )
    .expect("token /raft/status");
    assert_eq!(st_status, 200, "{status_body}");
    assert_eq!(
        json::parse(&status_body)
            .unwrap()
            .get("peer_auth")
            .and_then(|v| v.as_str()),
        Some("token"),
        "token mode must report peer_auth=token: {status_body}"
    );
    let (_, group_status) = http_req_plain(
        &mr_addr3,
        "GET",
        "/raft/group/0/status",
        &[("X-TrajectDB-Raft-Peer-Token", "tdb_cli_secret_tok")],
        &[],
    )
    .expect("token group status");
    assert_eq!(
        json::parse(&group_status)
            .unwrap()
            .get("peer_auth")
            .and_then(|v| v.as_str()),
        Some("token"),
        "the group status must also report peer_auth=token: {group_status}"
    );
    let (st_metrics, metrics) =
        http_req_plain(&http_addr3, "GET", "/metrics", &[], &[]).expect("token /metrics");
    assert_eq!(st_metrics, 200, "{metrics}");
    assert!(
        metrics.contains("trajectdb_multi_raft_peer_auth_mode{mode=\"token\"} 1"),
        "token mode must export the peer auth gauge: {metrics}"
    );

    // Verify victim spans were NOT deleted (count == 2) AND `pwned` is absent from SHOW TABLES!
    let cnt_v = sql_query_json(&http_addr3, "SELECT count() FROM spans WHERE user_id = 'victim'");
    let victim_cnt = cnt_v
        .get("rows")
        .and_then(|r| r.as_array())
        .and_then(|rows| rows.first())
        .and_then(|r0| match r0 {
            JsonValue::Array(c) => c.first().and_then(|v| v.as_i64()),
            JsonValue::Object(m) => m.values().next().and_then(|v| v.as_i64()),
            _ => None,
        });
    assert_eq!(
        victim_cnt,
        Some(2),
        "unauthenticated delete_by_filter MUST leave victim span count == 2, got {cnt_v:?}"
    );
    let tables_v = sql_query_json(&http_addr3, "SHOW TABLES");
    let tables_str = tables_v.to_canonical_string();
    assert!(
        !tables_str.contains("\"pwned\""),
        "unauthenticated execute_ddl MUST NOT create table pwned; SHOW TABLES={tables_str}"
    );

    // Authenticated token-mode caller_role contract:
    // - empty / unknown caller_role returns 403 and creates no table;
    // - non-string caller_role returns 400 and creates no table;
    // - omitted caller_role commits on the cluster-admin path and increments
    //   trajectdb_multi_raft_roleless_without_assertion_total when admin_assertion is absent.
    let auth_hdrs = [
        ("X-TrajectDB-Raft-Peer-Token", "tdb_cli_secret_tok"),
        ("Content-Type", "application/json"),
    ];
    for (label, body, expected_status) in [
        (
            "empty caller_role",
            br#"{"cmd":{"op":"execute_ddl","fencing_term":0,"sql":"CREATE TABLE role_empty_t (x Int64) ENGINE=MergeTree ORDER BY x","caller_role":""},"timeout_ms":3000}"#.as_slice(),
            403u16,
        ),
        (
            "unknown caller_role",
            br#"{"cmd":{"op":"execute_ddl","fencing_term":0,"sql":"CREATE TABLE role_unknown_t (x Int64) ENGINE=MergeTree ORDER BY x","caller_role":"ghost_role"},"timeout_ms":3000}"#.as_slice(),
            403u16,
        ),
        (
            "non-string caller_role",
            br#"{"cmd":{"op":"execute_ddl","fencing_term":0,"sql":"CREATE TABLE role_int_t (x Int64) ENGINE=MergeTree ORDER BY x","caller_role":123},"timeout_ms":3000}"#.as_slice(),
            400u16,
        ),
    ] {
        let (st, resp) = http_req_plain(
            &mr_addr3,
            "POST",
            "/raft/group/0/propose",
            &auth_hdrs,
            body,
        )
        .expect(label);
        assert_eq!(st, expected_status, "{label} must return {expected_status}, got {st}: {resp}");
    }
    let tables_after_reject = sql_query_json(&http_addr3, "SHOW TABLES").to_canonical_string();
    for forbidden in ["\"role_empty_t\"", "\"role_unknown_t\"", "\"role_int_t\""] {
        assert!(
            !tables_after_reject.contains(forbidden),
            "rejected caller_role created {forbidden}: {tables_after_reject}"
        );
    }
    let parse_roleless_counter = |metrics_text: &str| -> u64 {
        metrics_text
            .lines()
            .find_map(|l| {
                l.strip_prefix("trajectdb_multi_raft_roleless_without_assertion_total ")
                    .and_then(|v| v.trim().parse::<u64>().ok())
            })
            .unwrap_or(0)
    };
    let (_, metrics_before) =
        http_req_plain(&http_addr3, "GET", "/metrics", &[], &[]).expect("metrics before roleless");
    let before_unasserted = parse_roleless_counter(&metrics_before);
    let (st_asserted, body_asserted) = http_req_plain(
        &mr_addr3,
        "POST",
        "/raft/group/0/propose",
        &auth_hdrs,
        br#"{"cmd":{"op":"execute_ddl","fencing_term":0,"sql":"CREATE TABLE roleless_asserted_t (x Int64) ENGINE=MergeTree ORDER BY x"},"admin_assertion":{"actor":"api_key_role:admin","reason":"roleless test"},"timeout_ms":5000}"#,
    )
    .expect("asserted roleless ddl");
    assert_eq!(st_asserted, 200, "asserted roleless ddl failed: {body_asserted}");
    let (_, metrics_mid) =
        http_req_plain(&http_addr3, "GET", "/metrics", &[], &[]).expect("metrics after asserted");
    assert_eq!(
        parse_roleless_counter(&metrics_mid),
        before_unasserted,
        "asserted roleless ddl must not increment missing-assertion counter"
    );
    let (st_unasserted, body_unasserted) = http_req_plain(
        &mr_addr3,
        "POST",
        "/raft/group/0/propose",
        &auth_hdrs,
        br#"{"cmd":{"op":"execute_ddl","fencing_term":0,"sql":"CREATE TABLE roleless_unasserted_t (x Int64) ENGINE=MergeTree ORDER BY x"},"timeout_ms":5000}"#,
    )
    .expect("unasserted roleless ddl");
    assert_eq!(st_unasserted, 200, "unasserted roleless ddl failed: {body_unasserted}");
    let (_, metrics_after) =
        http_req_plain(&http_addr3, "GET", "/metrics", &[], &[]).expect("metrics after unasserted");
    assert_eq!(
        parse_roleless_counter(&metrics_after),
        before_unasserted + 1,
        "unasserted roleless ddl must increment missing-assertion counter by 1"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// `--allow-insecure-bind` still starts a non-loopback Multi-Raft listener with no peer
/// authentication, but it is never silent: `/raft/status` reports `peer_auth=none`, `/metrics`
/// exports the mode, and stderr carries a warning written before the listener starts.
#[test]
fn test_insecure_bind_reports_peer_auth_none_and_warns() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("tdb_insecure");
    let http_p = free_port();
    let mr_p = free_port();
    let http_addr = format!("127.0.0.1:{http_p}");
    let mr_local = format!("127.0.0.1:{mr_p}");
    let mut child = Command::new(bin)
        .args([
            "serve",
            "--data",
            dir.join("d").to_str().unwrap(),
            "--bind",
            &http_addr,
            "--workers",
            "4",
            "--drain-secs",
            "0",
            "--scrub-interval-secs",
            "0",
            "--multi-raft-shard-id",
            "0",
            "--multi-raft-node-id",
            "1",
            "--multi-raft-bind",
            &format!("0.0.0.0:{mr_p}"),
            "--multi-raft-peers",
            &format!("1={mr_local}"),
            "--allow-insecure-bind",
        ])
        .env_remove("TRAJECTDB_RAFT_PEER_TOKEN")
        .env_remove("TRAJECTDB_TLS_CLIENT_CA")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn insecure serve");

    let mut status_body = String::new();
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        if let Ok((200, body)) = http_req_plain(&mr_local, "GET", "/raft/status", &[], &[]) {
            status_body = body;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let metrics = http_req_plain(&http_addr, "GET", "/metrics", &[], &[]);
    let _ = child.kill();
    let out = child.wait_with_output().expect("collect insecure serve output");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!status_body.is_empty(), "insecure Multi-Raft listener never answered; stderr={stderr}");
    assert_eq!(
        json::parse(&status_body)
            .unwrap()
            .get("peer_auth")
            .and_then(|v| v.as_str()),
        Some("none"),
        "insecure bind must report peer_auth=none: {status_body}"
    );
    let (st_metrics, metrics) = metrics.expect("insecure /metrics");
    assert_eq!(st_metrics, 200, "{metrics}");
    assert!(
        metrics.contains("trajectdb_multi_raft_peer_auth_mode{mode=\"none\"} 1"),
        "insecure bind must export the peer auth gauge: {metrics}"
    );
    assert!(
        stderr.contains("peer_auth=none") && stderr.contains("warning"),
        "insecure bind must warn on stderr: {stderr}"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Spans are not replicated to other regions from a Multi-Raft shard, so `serve` says so on stderr
/// when `--wan-bind` and the Multi-Raft options are both set. The server still starts all its
/// listeners, and each option set alone starts without that warning.
#[test]
fn test_wan_bind_with_multi_raft_warns() {
    const WARNING: &str = "WAN replication does not work on Multi-Raft shards";
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    for (multi_raft, wan) in [(true, true), (true, false), (false, true)] {
        let dir = make_temp_dir("mr_wan_warning");
        let ports = crate::ports::reserve_ports(3);
        let [http_addr, mr_addr, wan_addr] =
            [ports[0], ports[1], ports[2]].map(|port| format!("127.0.0.1:{port}"));
        // The HTTP listener starts before these.
        let mut other_listeners: Vec<&str> = Vec::new();
        let mut args: Vec<String> = [
            "serve",
            "--data",
            dir.join("d").to_str().unwrap(),
            "--bind",
            http_addr.as_str(),
            "--drain-secs",
            "0",
            "--scrub-interval-secs",
            "0",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        if multi_raft {
            other_listeners.push(&mr_addr);
            args.extend([
                "--multi-raft-shard-id".to_string(),
                "0".to_string(),
                "--multi-raft-node-id".to_string(),
                "1".to_string(),
                "--multi-raft-bind".to_string(),
                mr_addr.clone(),
                "--multi-raft-peers".to_string(),
                format!("1={mr_addr}"),
            ]);
        }
        if wan {
            other_listeners.push(&wan_addr);
            args.extend([
                "--region-id".to_string(),
                "eu-west-1".to_string(),
                "--wan-bind".to_string(),
                wan_addr.clone(),
            ]);
        }
        let mut child = Command::new(bin)
            .args(&args)
            .env_remove("TRAJECTDB_WAN_BIND")
            .env_remove("TRAJECTDB_WAN_PEERS")
            .env_remove("TRAJECTDB_REGION_ID")
            .env_remove("TRAJECTDB_MULTI_RAFT_SHARD_ID")
            .env_remove("TRAJECTDB_MULTI_RAFT_NODE_ID")
            .env_remove("TRAJECTDB_MULTI_RAFT_BIND")
            .env_remove("TRAJECTDB_MULTI_RAFT_PEERS")
            .env_remove("TRAJECTDB_MULTI_RAFT_SHARDS")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn serve");
        let start = Instant::now();
        let mut started = false;
        while start.elapsed() < Duration::from_secs(30) {
            if matches!(http_req_plain(&http_addr, "GET", "/metrics", &[], &[]), Ok((200, _)))
                && other_listeners.iter().all(|addr| TcpStream::connect(addr).is_ok())
            {
                started = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = child.kill();
        let out = child.wait_with_output().expect("collect serve output");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(started, "serve must start (multi_raft={multi_raft}, wan={wan}): {stderr}");
        assert_eq!(
            stderr.contains(WARNING),
            multi_raft && wan,
            "multi_raft={multi_raft}, wan={wan}: {stderr}"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

/// Server TLS (`--tls-cert`/`--tls-key`) without `--tls-client-ca`, plus `--raft-peer-token`,
/// runs the Multi-Raft listener in `tls_token` mode: TLS without client certificates, with peers
/// authenticated by the shared token. `/raft/status` and `/metrics` report the mode, a TLS
/// request without the token gets 401, and stderr carries the shared-token warning.
#[test]
fn test_multiraft_tls_token_mode_reports_peer_auth_and_warns() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("mr_tls_token");
    let (ca_cert, ca_key) = make_ca_and_leaf("Multi-Raft TLS token CA", &[], None);
    let (srv_cert, srv_key) = make_ca_and_leaf("node-1", &[], Some((&ca_cert, &ca_key)));
    let ca_pem = ca_cert.pem().into_bytes();
    let cert_p = dir.join("srv.crt");
    let key_p = dir.join("srv.key");
    fs::write(&cert_p, srv_cert.pem()).unwrap();
    fs::write(&key_p, srv_key.serialize_pem()).unwrap();
    // A TLS client with no client certificate: the listener must not require one.
    let tls_no_cert = TlsClientConfig::from_pem_bytes(&ca_pem, None).unwrap();

    let http_p = free_port();
    let mr_p = free_port();
    let http_addr = format!("127.0.0.1:{http_p}");
    let mr_addr = format!("127.0.0.1:{mr_p}");
    let token = "mr_tls_token_secret_tok";
    let mut child = Command::new(bin)
        .args([
            "serve",
            "--data",
            dir.join("d").to_str().unwrap(),
            "--bind",
            &http_addr,
            "--tls-cert",
            cert_p.to_str().unwrap(),
            "--tls-key",
            key_p.to_str().unwrap(),
            "--workers",
            "4",
            "--drain-secs",
            "0",
            "--scrub-interval-secs",
            "0",
            "--multi-raft-shard-id",
            "0",
            "--multi-raft-node-id",
            "1",
            "--multi-raft-bind",
            &mr_addr,
            "--multi-raft-peers",
            &format!("1={mr_addr}"),
            "--raft-peer-token",
            token,
        ])
        .env_remove("TRAJECTDB_RAFT_PEER_TOKEN")
        .env_remove("TRAJECTDB_TLS_CLIENT_CA")
        .env_remove("TRAJECTDB_MULTI_RAFT_CA")
        .env_remove("TRAJECTDB_ALLOW_INSECURE_BIND")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tls_token serve");

    let token_hdr = [("X-TrajectDB-Raft-Peer-Token", token)];
    let mut status_body = String::new();
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        if let Ok((200, body)) =
            http_req_tls_with_headers(&mr_addr, &tls_no_cert, "GET", "/raft/status", &token_hdr)
        {
            status_body = body;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let no_token = http_req_tls_with_headers(&mr_addr, &tls_no_cert, "GET", "/raft/status", &[]);
    let plaintext = http_req_plain(&mr_addr, "GET", "/raft/status", &token_hdr, &[]);
    let metrics = http_req_tls_with_headers(&http_addr, &tls_no_cert, "GET", "/metrics", &[]);
    let _ = child.kill();
    let out = child.wait_with_output().expect("collect tls_token serve output");
    let stderr = String::from_utf8_lossy(&out.stderr);

    assert!(
        !status_body.is_empty(),
        "the tls_token Multi-Raft listener never answered a TLS request carrying the token; stderr={stderr}"
    );
    assert_eq!(
        json::parse(&status_body)
            .unwrap()
            .get("peer_auth")
            .and_then(|v| v.as_str()),
        Some("tls_token"),
        "server TLS without a client CA plus a peer token must report peer_auth=tls_token: {status_body}"
    );
    let (st_no_token, body_no_token) = no_token.expect("TLS /raft/status without the token");
    assert_eq!(
        st_no_token, 401,
        "a TLS request without the peer token must get 401: {body_no_token}"
    );
    assert!(
        !matches!(plaintext, Ok((200, _))),
        "the tls_token listener must not answer plaintext HTTP: {plaintext:?}"
    );
    let (st_metrics, metrics) = metrics.expect("tls_token /metrics over TLS");
    assert_eq!(st_metrics, 200, "{metrics}");
    assert!(
        metrics.contains("trajectdb_multi_raft_peer_auth_mode{mode=\"tls_token\"} 1"),
        "tls_token mode must export the peer auth gauge: {metrics}"
    );
    assert!(
        stderr.contains("peer_auth=tls_token") && stderr.contains("warning"),
        "tls_token mode must print the shared-token warning on stderr: {stderr}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_mtls_peer_identity_and_sender_node_id_binding_on_serve_binary() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("tdb_mtls");

    let (ca_cert, ca_key) = make_ca_and_leaf("tdb mTLS CA", &[], None);
    let (srv_cert, srv_key) = make_ca_and_leaf("node-1", &[], Some((&ca_cert, &ca_key)));
    let (rogue_cert, rogue_key) = make_ca_and_leaf("rogue", &[], Some((&ca_cert, &ca_key)));
    let (suffix_cert, suffix_key) = make_ca_and_leaf("x/node-1", &[], Some((&ca_cert, &ca_key)));
    let (node2_cert, node2_key) = make_ca_and_leaf("node-2", &[], Some((&ca_cert, &ca_key)));
    // Host-DNS-SAN-only peer cert (CN is NOT node-2; only DNS SAN matches configured peer 2 hostname!)
    let (host_n2_cert, host_n2_key) =
        make_ca_and_leaf("peer-host-only", &["n2.tdb.test"], Some((&ca_cert, &ca_key)));
    // Coordinator client cert (unbound identity for --multi-raft-allowed-peers)
    let (coord_cert, coord_key) = make_ca_and_leaf(
        "coord-client",
        &["coord.tdb.test"],
        Some((&ca_cert, &ca_key)),
    );

    let ca_pem = ca_cert.pem().into_bytes();
    let srv_cert_p = dir.join("srv.crt");
    let srv_key_p = dir.join("srv.key");
    let ca_p = dir.join("ca.crt");
    fs::write(&srv_cert_p, srv_cert.pem()).unwrap();
    fs::write(&srv_key_p, srv_key.serialize_pem()).unwrap();
    fs::write(&ca_p, &ca_pem).unwrap();

    let tls_no_cert = TlsClientConfig::from_pem_bytes(&ca_pem, None).unwrap();
    let tls_rogue = TlsClientConfig::from_pem_bytes(
        &ca_pem,
        Some((rogue_cert.pem().as_bytes(), rogue_key.serialize_pem().as_bytes())),
    )
    .unwrap();
    let tls_suffix = TlsClientConfig::from_pem_bytes(
        &ca_pem,
        Some((suffix_cert.pem().as_bytes(), suffix_key.serialize_pem().as_bytes())),
    )
    .unwrap();
    let tls_node1 = TlsClientConfig::from_pem_bytes(
        &ca_pem,
        Some((srv_cert.pem().as_bytes(), srv_key.serialize_pem().as_bytes())),
    )
    .unwrap();
    let tls_node2 = TlsClientConfig::from_pem_bytes(
        &ca_pem,
        Some((node2_cert.pem().as_bytes(), node2_key.serialize_pem().as_bytes())),
    )
    .unwrap();
    let tls_host_n2 = TlsClientConfig::from_pem_bytes(
        &ca_pem,
        Some((host_n2_cert.pem().as_bytes(), host_n2_key.serialize_pem().as_bytes())),
    )
    .unwrap();
    let tls_coord = TlsClientConfig::from_pem_bytes(
        &ca_pem,
        Some((coord_cert.pem().as_bytes(), coord_key.serialize_pem().as_bytes())),
    )
    .unwrap();

    // ── Instance A: hostname-addressed peers (default mTLS binding, no explicit allowlist) ──
    let http_p = free_port();
    let mr_p1 = free_port();
    let mr_p2 = free_port();
    let mr_p3 = free_port();
    let mr_addr1 = format!("127.0.0.1:{mr_p1}");

    let child = Command::new(bin)
        .args([
            "serve",
            "--data",
            dir.join("d_mtls").to_str().unwrap(),
            "--bind",
            &format!("127.0.0.1:{http_p}"),
            "--tls-cert",
            srv_cert_p.to_str().unwrap(),
            "--tls-key",
            srv_key_p.to_str().unwrap(),
            "--tls-client-ca",
            ca_p.to_str().unwrap(),
            "--workers",
            "4",
            "--drain-secs",
            "0",
            "--scrub-interval-secs",
            "0",
            "--multi-raft-shard-id",
            "0",
            "--multi-raft-node-id",
            "1",
            "--multi-raft-bind",
            &mr_addr1,
            "--multi-raft-peers",
            &format!("1=n1.tdb.test:{mr_p1},2=n2.tdb.test:{mr_p2},3=n3.tdb.test:{mr_p3}"),
        ])
        .env_remove("TRAJECTDB_RAFT_PEER_TOKEN")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn mTLS serve");
    let _g = ChildGuard::new(child);

    // Positive control: legitimate peer `node-2` gets 200 on `/raft/status`!
    wait_until(Duration::from_secs(10), "mTLS Multi-Raft listener ready", || {
        http_req_tls(&mr_addr1, &tls_node2, "GET", "/raft/status", &[])
            .is_ok_and(|(c, _)| c == 200)
    });
    let (_, mtls_status) =
        http_req_tls(&mr_addr1, &tls_node2, "GET", "/raft/status", &[]).expect("mTLS status");
    assert_eq!(
        json::parse(&mtls_status)
            .unwrap()
            .get("peer_auth")
            .and_then(|v| v.as_str()),
        Some("mtls"),
        "mTLS mode must report peer_auth=mtls: {mtls_status}"
    );

    // 1. No client cert -> TLS handshake fails or non-200
    let no_cert_res = http_req_tls(&mr_addr1, &tls_no_cert, "GET", "/raft/status", &[]);
    assert!(
        no_cert_res.is_err() || no_cert_res.as_ref().is_ok_and(|(c, _)| *c == 0 || *c >= 400),
        "no client cert MUST be rejected, got: {no_cert_res:?}"
    );

    // 2. CA-signed `CN=rogue` -> 403
    let (st_rogue, body_rogue) =
        http_req_tls(&mr_addr1, &tls_rogue, "GET", "/raft/status", &[]).expect("rogue req");
    assert_eq!(st_rogue, 403, "CN=rogue MUST get 403, got {st_rogue}: {body_rogue}");

    // 3. CA-signed `CN=x/node-1` (non-SPIFFE suffix circumvention) -> 403
    let (st_suf, body_suf) =
        http_req_tls(&mr_addr1, &tls_suffix, "GET", "/raft/status", &[]).expect("suffix req");
    assert_eq!(st_suf, 403, "CN=x/node-1 MUST get 403, got {st_suf}: {body_suf}");

    // 4. `node-2` cert forging `leader_id: 3` in AppendEntries -> 403!
    let forged_ae =
        br#"{"term":1,"leader_id":3,"prev_log_index":0,"prev_log_term":0,"entries":[],"leader_commit":0}"#;
    let (st_forge, body_forge) = http_req_tls(
        &mr_addr1,
        &tls_node2,
        "POST",
        "/raft/group/0/append_entries",
        forged_ae,
    )
    .expect("forged ae");
    assert_eq!(
        st_forge, 403,
        "node-2 cert sending AppendEntries(leader_id=3) MUST get 403, got {st_forge}: {body_forge}"
    );

    // 5. `node-2` cert forging `from_leader_id: 3` in TimeoutNow -> 403!
    let forged_tn = br#"{"term":1,"from_leader_id":3}"#;
    let (st_tn_forge, body_tn_forge) = http_req_tls(
        &mr_addr1,
        &tls_node2,
        "POST",
        "/raft/group/0/timeout_now",
        forged_tn,
    )
    .expect("forged timeout_now");
    assert_eq!(
        st_tn_forge, 403,
        "node-2 cert sending TimeoutNow(from_leader_id=3) MUST get 403, got {st_tn_forge}: {body_tn_forge}"
    );

    // 6. `node-1` own cert replayed as inbound AppendEntries(leader_id=1) -> 403!
    let self_ae =
        br#"{"term":1,"leader_id":1,"prev_log_index":0,"prev_log_term":0,"entries":[],"leader_commit":0}"#;
    let (st_self, body_self) = http_req_tls(
        &mr_addr1,
        &tls_node1,
        "POST",
        "/raft/group/0/append_entries",
        self_ae,
    )
    .expect("self ae");
    assert_eq!(
        st_self, 403,
        "node-1 cert sending AppendEntries(leader_id=1) MUST get 403, got {st_self}: {body_self}"
    );

    // 7. Host-DNS-SAN-only cert (`n2.tdb.test`): MUST bind strictly to node 2!
    let (st_host_forge, body_host_forge) = http_req_tls(
        &mr_addr1,
        &tls_host_n2,
        "POST",
        "/raft/group/0/append_entries",
        forged_ae,
    )
    .expect("host san forged ae");
    assert_eq!(
        st_host_forge, 403,
        "n2.tdb.test host-SAN cert sending AppendEntries(leader_id=3) MUST get 403, got {st_host_forge}: {body_host_forge}"
    );
    let valid_ae =
        br#"{"term":1,"leader_id":2,"prev_log_index":0,"prev_log_term":0,"entries":[],"leader_commit":0}"#;
    let (st_host_ok, body_host_ok) = http_req_tls(
        &mr_addr1,
        &tls_host_n2,
        "POST",
        "/raft/group/0/append_entries",
        valid_ae,
    )
    .expect("host san valid ae");
    assert_eq!(
        st_host_ok, 200,
        "n2.tdb.test host-SAN cert sending valid AppendEntries(leader_id=2) MUST get 200, got {st_host_ok}: {body_host_ok}"
    );

    // 8. Positive control: `node-2` cert sending valid AppendEntries(leader_id=2) & TimeoutNow(from_leader_id=2) -> 200!
    let (st_ok, body_ok) = http_req_tls(
        &mr_addr1,
        &tls_node2,
        "POST",
        "/raft/group/0/append_entries",
        valid_ae,
    )
    .expect("valid ae");
    assert_eq!(
        st_ok, 200,
        "node-2 cert sending valid AppendEntries(leader_id=2) MUST get 200, got {st_ok}: {body_ok}"
    );
    let valid_tn = br#"{"term":1,"from_leader_id":2}"#;
    let (st_tn_ok, body_tn_ok) = http_req_tls(
        &mr_addr1,
        &tls_node2,
        "POST",
        "/raft/group/0/timeout_now",
        valid_tn,
    )
    .expect("valid timeout_now");
    assert_eq!(
        st_tn_ok, 200,
        "node-2 cert sending valid TimeoutNow(from_leader_id=2) MUST get 200, got {st_tn_ok}: {body_tn_ok}"
    );

    // ── Instance B: explicit `--multi-raft-allowed-peers` binding + unbound coordinator cert ──
    let http_p_b = free_port();
    let mr_p_b = free_port();
    let mr_addr_b = format!("127.0.0.1:{mr_p_b}");
    let child_b = Command::new(bin)
        .args([
            "serve",
            "--data",
            dir.join("d_mtls_allow").to_str().unwrap(),
            "--bind",
            &format!("127.0.0.1:{http_p_b}"),
            "--tls-cert",
            srv_cert_p.to_str().unwrap(),
            "--tls-key",
            srv_key_p.to_str().unwrap(),
            "--tls-client-ca",
            ca_p.to_str().unwrap(),
            "--workers",
            "4",
            "--drain-secs",
            "0",
            "--scrub-interval-secs",
            "0",
            "--multi-raft-shard-id",
            "0",
            "--multi-raft-node-id",
            "1",
            "--multi-raft-bind",
            &mr_addr_b,
            "--multi-raft-peers",
            &format!("1=n1.tdb.test:{mr_p_b},2=n2.tdb.test:{mr_p2},3=n3.tdb.test:{mr_p3}"),
            "--multi-raft-allowed-peers",
            "2=n2.tdb.test,3=n3.tdb.test,coord.tdb.test",
        ])
        .env_remove("TRAJECTDB_RAFT_PEER_TOKEN")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn allowlist mTLS serve");
    let _gb = ChildGuard::new(child_b);

    wait_until(Duration::from_secs(10), "allowlist mTLS listener ready", || {
        http_req_tls(&mr_addr_b, &tls_coord, "GET", "/raft/status", &[])
            .is_ok_and(|(c, _)| c == 200)
    });

    // Allowlist `2=n2.tdb.test` rejects leader_id=3 (403) and accepts leader_id=2 (200)
    let (st_al_forge, body_al_forge) = http_req_tls(
        &mr_addr_b,
        &tls_host_n2,
        "POST",
        "/raft/group/0/append_entries",
        forged_ae,
    )
    .expect("allowlist forged ae");
    assert_eq!(
        st_al_forge, 403,
        "allowlist 2=n2.tdb.test MUST reject leader_id=3: {body_al_forge}"
    );
    assert!(
        body_al_forge.contains("node binding {2} does not match RPC leader_id=3"),
        "allowlist 2=n2.tdb.test mismatch must report sender binding error, got: {body_al_forge}"
    );
    let (st_al_ok, _) = http_req_tls(
        &mr_addr_b,
        &tls_host_n2,
        "POST",
        "/raft/group/0/append_entries",
        valid_ae,
    )
    .expect("allowlist valid ae");
    assert_eq!(st_al_ok, 200, "allowlist 2=n2.tdb.test MUST accept leader_id=2");

    // Unbound coordinator identity (`coord.tdb.test`) can read `/raft/status` (200)
    // but CANNOT forge ANY consensus RPC (403)!
    let (st_coord_ae, body_coord_ae) = http_req_tls(
        &mr_addr_b,
        &tls_coord,
        "POST",
        "/raft/group/0/append_entries",
        valid_ae,
    )
    .expect("coord forged ae");
    assert_eq!(
        st_coord_ae, 403,
        "unbound coordinator allowlist cert MUST get 403 on AppendEntries, got {st_coord_ae}: {body_coord_ae}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_cross_group_mtls_and_allowlist_sender_rejected() {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
    use std::collections::HashMap;
    use std::sync::Arc;
    use trajectdb::cluster::multi_raft::{MultiRaftClusterNode, MultiRaftNodeConfig};
    use trajectdb::crypto::tls::{TlsClientConfig, TlsServerConfig};
    use trajectdb::{DbConfig, TrajectDb};

    let dir = make_temp_dir("tdb_cross_group");
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "tdb CrossGroup CA");
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem().into_bytes();

    let sign_leaf = |cn: &str, sans: Vec<&str>| -> (Vec<u8>, Vec<u8>) {
        let mut p =
            CertificateParams::new(sans.into_iter().map(str::to_string).collect::<Vec<_>>())
                .unwrap();
        p.distinguished_name.push(DnType::CommonName, cn);
        let k = KeyPair::generate().unwrap();
        let c = p.signed_by(&k, &ca_cert, &ca_key).unwrap();
        (c.pem().into_bytes(), k.serialize_pem().into_bytes())
    };

    let (srv_c, srv_k) = sign_leaf("n1.tdb.test", vec!["localhost", "n1.tdb.test"]);
    let (n2_c, n2_k) = sign_leaf("n2.tdb.test", vec!["n2.tdb.test"]);
    let (n4_c, n4_k) = sign_leaf("n4.tdb.test", vec!["n4.tdb.test"]);
    let (n99_c, n99_k) = sign_leaf("n99.tdb.test", vec!["n99.tdb.test"]);

    let srv_tls = TlsServerConfig::from_pem_bytes(&srv_c, &srv_k, Some(&ca_pem)).unwrap();
    let tls_n2 = TlsClientConfig::from_pem_bytes(&ca_pem, Some((&n2_c, &n2_k))).unwrap();
    let tls_n4 = TlsClientConfig::from_pem_bytes(&ca_pem, Some((&n4_c, &n4_k))).unwrap();
    let tls_n99 = TlsClientConfig::from_pem_bytes(&ca_pem, Some((&n99_c, &n99_k))).unwrap();

    // Node 1 hosts shard group 0 (peers {2, 3}) AND shard group 1 (peers {4, 5}), with a shared
    // cluster-wide allowlist that includes 2, 3, 4, 5 plus an unconfigured id 99.
    let mut ncfg = MultiRaftNodeConfig::new(1, "127.0.0.1:0", dir.join("node1"));
    ncfg.tls_server = Some(srv_tls);
    ncfg.tls_server_name = "localhost".into();
    ncfg.allowed_peer_identities = vec![
        "2=n2.tdb.test".into(),
        "3=n3.tdb.test".into(),
        "4=n4.tdb.test".into(),
        "5=n5.tdb.test".into(),
        "99=n99.tdb.test".into(),
    ];
    ncfg.heartbeat_ms = 500;
    ncfg.election_timeout_ms = 5000;
    let node = MultiRaftClusterNode::spawn(ncfg).unwrap();
    let addr = node.addr().to_string();

    // Before the first shard group is attached, an mTLS peer must receive retryable 503 rather
    // than 403 (peer tables are still empty until a shard is attached).
    let ae2 = br#"{"term":2,"leader_id":2,"prev_log_index":0,"prev_log_term":0,"entries":[],"leader_commit":0}"#;
    let (st_before_attach, body_before_attach) =
        http_req_tls(&addr, &tls_n2, "POST", "/raft/group/0/append_entries", ae2).unwrap();
    assert_eq!(
        st_before_attach, 503,
        "mTLS append_entries before first add_shard must return 503, got {st_before_attach}: {body_before_attach}"
    );
    assert!(
        body_before_attach.contains("\"processed\":false")
            && body_before_attach.contains("\"reason\":\"unavailable\""),
        "pre-attach 503 body must include processed=false and reason=unavailable, got: {body_before_attach}"
    );

    let db0 = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db0"))).unwrap());
    let db1 = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db1"))).unwrap());
    let mut peers_g0 = HashMap::new();
    peers_g0.insert(2u64, "n2.tdb.test:7200".to_string());
    peers_g0.insert(3u64, "n3.tdb.test:7200".to_string());
    let mut peers_g1 = HashMap::new();
    peers_g1.insert(4u64, "n4.tdb.test:7200".to_string());
    peers_g1.insert(5u64, "n5.tdb.test:7200".to_string());
    node.add_shard(0, peers_g0, db0, None).unwrap();
    node.add_shard(1, peers_g1, db1, None).unwrap();

    // 1. Node 4 (legitimate peer of group 1) MUST be accepted on group 1...
    let ae4 = br#"{"term":2,"leader_id":4,"prev_log_index":0,"prev_log_term":0,"entries":[],"leader_commit":0}"#;
    let (st_g1_ok, body_g1_ok) =
        http_req_tls(&addr, &tls_n4, "POST", "/raft/group/1/append_entries", ae4).unwrap();
    assert_eq!(
        st_g1_ok, 200,
        "node 4 sending AppendEntries to its own group 1 must succeed: {body_g1_ok}"
    );
    assert_eq!(node.shard_status(1).unwrap().leader_id, Some(4));

    // 2. ...but node 4 MUST be rejected with 403 on group 0 across all 4 consensus RPCs,
    //    and group 0's leader_id MUST NOT become 4!
    let (st_g0_ae, body_g0_ae) =
        http_req_tls(&addr, &tls_n4, "POST", "/raft/group/0/append_entries", ae4).unwrap();
    assert_eq!(
        st_g0_ae, 403,
        "cross-group node 4 AppendEntries to group 0 MUST get 403: {body_g0_ae}"
    );
    assert_ne!(
        node.shard_status(0).unwrap().leader_id,
        Some(4),
        "group 0 must never accept node 4 as leader"
    );

    let rv4 = br#"{"term":3,"candidate_id":4,"last_log_index":0,"last_log_term":0}"#;
    let (st_g0_rv, body_g0_rv) =
        http_req_tls(&addr, &tls_n4, "POST", "/raft/group/0/request_vote", rv4).unwrap();
    assert_eq!(
        st_g0_rv, 403,
        "cross-group node 4 RequestVote to group 0 MUST get 403: {body_g0_rv}"
    );

    let tn4 = br#"{"term":2,"from_leader_id":4}"#;
    let (st_g0_tn, body_g0_tn) =
        http_req_tls(&addr, &tls_n4, "POST", "/raft/group/0/timeout_now", tn4).unwrap();
    assert_eq!(
        st_g0_tn, 403,
        "cross-group node 4 TimeoutNow to group 0 MUST get 403: {body_g0_tn}"
    );

    // 3. Unconfigured `<id>=` allowlist node 99 MUST be rejected with 403 on BOTH groups!
    let ae99 = br#"{"term":5,"leader_id":99,"prev_log_index":0,"prev_log_term":0,"entries":[],"leader_commit":0}"#;
    for gid in [0u32, 1u32] {
        let (st_99, body_99) = http_req_tls(
            &addr,
            &tls_n99,
            "POST",
            &format!("/raft/group/{gid}/append_entries"),
            ae99,
        )
        .unwrap();
        assert_eq!(
            st_99, 403,
            "unconfigured allowlist id 99 on group {gid} MUST get 403: {body_99}"
        );
    }

    // 4. Control: node 2 (legitimate peer of group 0) succeeds on group 0 and fails on group 1.
    let ae2 = br#"{"term":2,"leader_id":2,"prev_log_index":0,"prev_log_term":0,"entries":[],"leader_commit":0}"#;
    let (st_g0_ok, body_g0_ok) =
        http_req_tls(&addr, &tls_n2, "POST", "/raft/group/0/append_entries", ae2).unwrap();
    assert_eq!(st_g0_ok, 200, "node 2 on group 0 must succeed: {body_g0_ok}");
    assert_eq!(node.shard_status(0).unwrap().leader_id, Some(2));
    let (st_g1_bad, _) =
        http_req_tls(&addr, &tls_n2, "POST", "/raft/group/1/append_entries", ae2).unwrap();
    assert_eq!(st_g1_bad, 403, "cross-group node 2 on group 1 MUST get 403");

    node.stop();
    let _ = fs::remove_dir_all(&dir);
}
