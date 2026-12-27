use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::ports::{
    ManagedChild, reserve_port, retry_on_addr_in_use, wait_ready_or_addr_in_use,
    wait_until_with_children,
};
use trajectdb::codec::json::{self, JsonValue};

fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_e2e_{label}_{}_{}",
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
    reserve_port()
}

fn trajectdb_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_trajectdb"))
}

fn output_with_deadline(cmd: &mut Command, limit: Duration, what: &str) -> std::process::Output {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("{what}: spawn failed: {e}"));
    let deadline = Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                panic!(
                    "{what}: still running after {limit:?}; serve did not refuse the WAN configuration (the WAN startup gate did not fail closed)"
                );
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => panic!("{what}: try_wait failed: {e}"),
        }
    }
    child
        .wait_with_output()
        .unwrap_or_else(|e| panic!("{what}: wait_with_output failed: {e}"))
}

fn http_req(
    addr: &str,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> std::io::Result<(u16, Vec<u8>)> {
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
    let hdr = std::str::from_utf8(&buf[..hdr_end]).unwrap_or("");
    let status = hdr
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((status, buf[hdr_end + 4..].to_vec()))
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

fn query_count(addr: &str, sql: &str) -> Option<i64> {
    let body = format!(r#"{{"query":"{sql}"}}"#);
    let (code, resp) = http_req(addr, "POST", "/api/v1/query", Some(body.as_bytes())).ok()?;
    if code != 200 {
        return None;
    }
    let v = json::parse(&String::from_utf8_lossy(&resp)).ok()?;
    let first = v.get("rows")?.as_array()?.first()?;
    let cell = match first {
        JsonValue::Array(a) => a.first(),
        JsonValue::Object(m) => m.values().next(),
        _ => None,
    }?;
    cell.as_i64().or_else(|| cell.as_u64().map(|u| u as i64))
}

/// Like `wait_until`, but on timeout the panic message includes the given log files.
fn wait_until_or_dump(
    timeout: Duration,
    desc: &str,
    logs: &[PathBuf],
    mut f: impl FnMut() -> bool,
) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if f() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let dump: String = logs
        .iter()
        .map(|l| {
            format!(
                "\n--- {} ---\n{}",
                l.display(),
                fs::read_to_string(l).unwrap_or_default()
            )
        })
        .collect();
    panic!("timed out waiting for: {desc}{dump}");
}

/// The `peers` entry for `peer_region` in `GET /api/v1/cluster/geo/status` on `addr`.
fn geo_status_peer(addr: &str, peer_region: &str) -> Option<JsonValue> {
    let (code, body) = http_req(addr, "GET", "/api/v1/cluster/geo/status", None).ok()?;
    if code != 200 {
        return None;
    }
    let st = json::parse(&String::from_utf8_lossy(&body)).ok()?;
    st.get("peers")?
        .as_array()?
        .iter()
        .find(|p| p.get("peer_region").and_then(|r| r.as_str()) == Some(peer_region))
        .cloned()
}

/// Run `SHOW REPLICATION STATUS` over HTTP on `addr` and return its `status_json` value: the
/// cell of the first row that holds a JSON object with a `peers` key (sent as a JSON string or
/// as an object), whether rows come back as arrays or as objects.
fn show_replication_status(addr: &str) -> Option<JsonValue> {
    let body = br#"{"query":"SHOW REPLICATION STATUS"}"#;
    let (code, resp) = http_req(addr, "POST", "/api/v1/query", Some(body)).ok()?;
    if code != 200 {
        return None;
    }
    let v = json::parse(&String::from_utf8_lossy(&resp)).ok()?;
    let row = v.get("rows")?.as_array()?.first()?;
    let cells: Vec<&JsonValue> = match row {
        JsonValue::Object(m) => m.get("status_json").into_iter().chain(m.values()).collect(),
        JsonValue::Array(a) => a.iter().collect(),
        _ => return None,
    };
    cells.into_iter().find_map(|c| {
        let parsed = match c {
            JsonValue::String(s) => json::parse(s).ok()?,
            JsonValue::Object(_) => c.clone(),
            _ => return None,
        };
        parsed.get("peers").is_some().then_some(parsed)
    })
}

/// Write a WAN CA (`wan_region_ca.pem`) and, for each region, `<region>.crt` and `<region>.key`
/// signed by it. Each leaf carries `localhost`, the SNI that peers send by default
/// (`--wan-tls-server-name`), and the region id, the SAN that the receiving listener matches
/// against each frame's `source_region`.
fn write_region_wan_certs(dir: &Path, regions: &[&str]) {
    let mut ca_params =
        rcgen::CertificateParams::new(vec!["tdb-wan-region-ca".to_string()]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    fs::write(dir.join("wan_region_ca.pem"), ca_cert.pem()).unwrap();
    for region in regions {
        let params =
            rcgen::CertificateParams::new(vec!["localhost".to_string(), (*region).to_string()])
                .unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &ca_cert, &ca_key).unwrap();
        fs::write(dir.join(format!("{region}.crt")), cert.pem()).unwrap();
        fs::write(dir.join(format!("{region}.key")), key.serialize_pem()).unwrap();
    }
}

/// Like `spawn_region_node`, but the node peers over dedicated WAN mutual TLS set up with the
/// documented flags only (`--wan-tls-cert`, `--wan-tls-key`, `--wan-tls-client-ca`) and no HMAC.
/// Certificates come from `write_region_wan_certs(certs_dir, ..)`; stderr goes to
/// `<certs_dir>/<region_id>.stderr`.
#[allow(clippy::too_many_arguments)]
fn spawn_region_node_wan_mtls(
    bin: &Path,
    data_dir: &Path,
    region_id: &str,
    http_addr: &str,
    wan_bind: &str,
    wan_peers: &str,
    certs_dir: &Path,
    stderr_path: PathBuf,
) -> ManagedChild {
    let mut cmd = Command::new(bin);
    cmd.args([
        "serve",
        "--data",
        data_dir.to_str().unwrap(),
        "--bind",
        http_addr,
        "--workers",
        "4",
        "--drain-secs",
        "0",
        "--scrub-interval-secs",
        "0",
        "--region-id",
        region_id,
        "--wan-bind",
        wan_bind,
        "--wan-peers",
        wan_peers,
        "--wan-poll-ms",
        "40",
        "--wan-tls-cert",
        certs_dir.join(format!("{region_id}.crt")).to_str().unwrap(),
        "--wan-tls-key",
        certs_dir.join(format!("{region_id}.key")).to_str().unwrap(),
        "--wan-tls-client-ca",
        certs_dir.join("wan_region_ca.pem").to_str().unwrap(),
    ]);
    for var in [
        "TRAJECTDB_TLS_CERT",
        "TRAJECTDB_TLS_KEY",
        "TRAJECTDB_TLS_CLIENT_CA",
        "TRAJECTDB_WAN_HMAC_SECRET",
        "TRAJECTDB_WAN_HMAC_SECRET_FILE",
        "TRAJECTDB_WAN_ALLOWED_PEERS",
        "TRAJECTDB_WAN_TLS_SERVER_NAME",
        "TRAJECTDB_ALLOW_INSECURE_BIND",
    ] {
        cmd.env_remove(var);
    }
    ManagedChild::spawn(format!("wan_mtls_{region_id}"), &mut cmd, stderr_path)
        .expect("spawn trajectdb serve with WAN mTLS")
}

#[allow(clippy::too_many_arguments)]
fn spawn_region_node(
    bin: &Path,
    data_dir: &Path,
    region_id: &str,
    http_addr: &str,
    wan_bind: &str,
    wan_peers: &str,
    hmac_secret: &str,
    stderr_path: PathBuf,
) -> ManagedChild {
    let mut cmd = Command::new(bin);
    cmd.args([
        "serve",
        "--data",
        data_dir.to_str().unwrap(),
        "--bind",
        http_addr,
        "--workers",
        "4",
        "--drain-secs",
        "0",
        "--scrub-interval-secs",
        "0",
        "--region-id",
        region_id,
        "--wan-bind",
        wan_bind,
        "--wan-peers",
        wan_peers,
        "--wan-hmac-secret",
        hmac_secret,
        "--wan-poll-ms",
        "40",
    ]);
    ManagedChild::spawn(format!("wan_{region_id}"), &mut cmd, stderr_path)
        .expect("spawn trajectdb serve")
}

#[test]
fn test_two_region_wan_replication_residency_and_rpo_lag() {
    let dir = make_temp_dir("wan_two_regions");
    let bin = trajectdb_bin();
    let hmac = "tdb-shared-wan-hmac-secret-key-32!";

    let (http_a, http_b, wan_a, wan_b, _data_a, data_b, node_a, mut node_b) =
        retry_on_addr_in_use(3, "two-region WAN startup", |attempt| {
            let run_dir = dir.join(format!("try_{attempt}"));
            let http_a = format!("127.0.0.1:{}", free_port());
            let http_b = format!("127.0.0.1:{}", free_port());
            let wan_a = format!("127.0.0.1:{}", free_port());
            let wan_b = format!("127.0.0.1:{}", free_port());
            let data_a = run_dir.join("region_a");
            let data_b = run_dir.join("region_b");
            fs::create_dir_all(&data_a).unwrap();
            fs::create_dir_all(&data_b).unwrap();

            let mut children = vec![
                spawn_region_node(
                    &bin,
                    &data_a,
                    "us-east-1",
                    &http_a,
                    &wan_a,
                    &format!("eu-west-1={wan_b}"),
                    hmac,
                    run_dir.join("region_a.stderr"),
                ),
                spawn_region_node(
                    &bin,
                    &data_b,
                    "eu-west-1",
                    &http_b,
                    &wan_b,
                    &format!("us-east-1={wan_a}"),
                    hmac,
                    run_dir.join("region_b.stderr"),
                ),
            ];

            wait_ready_or_addr_in_use(
                Duration::from_secs(12),
                "region A and B healthy",
                &mut children,
                || {
                    http_req(&http_a, "GET", "/readyz", None).is_ok_and(|(c, _)| c == 200)
                        && http_req(&http_b, "GET", "/readyz", None).is_ok_and(|(c, _)| c == 200)
                },
            )?;
            let node_b = children.pop().unwrap();
            let node_a = children.pop().unwrap();
            Ok((http_a, http_b, wan_a, wan_b, data_a, data_b, node_a, node_b))
        });

    // Configure active-active tenant `global-saas` (allowed in both regions) and strict tenant `us-strict` (us-east-1 only)
    let global_policy = br#"{"tenant_id":"global-saas","home_region":"us-east-1","replica_regions":["eu-west-1"],"mode":"active_active"}"#;
    let strict_policy = br#"{"tenant_id":"us-strict","home_region":"us-east-1","mode":"strict_pinned"}"#;
    for addr in [&http_a, &http_b] {
        let (c1, b1) = http_req(addr, "POST", "/api/v1/cluster/geo/policies", Some(global_policy)).unwrap();
        assert!(c1 == 200 || c1 == 201, "set global policy on {addr} ({c1}): {}", String::from_utf8_lossy(&b1));
        let (c2, b2) = http_req(addr, "POST", "/api/v1/cluster/geo/policies", Some(strict_policy)).unwrap();
        assert!(c2 == 200 || c2 == 201, "set strict policy on {addr} ({c2}): {}", String::from_utf8_lossy(&b2));
    }

    // Write one active-active span and one strict us-east-1-only span on A
    let otlp_global_1 = br#"{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"00000000000000000000000000085001","spanId":"0000000000085001","name":"tdb_global_1","startTimeUnixNano":"1760000000000000000","endTimeUnixNano":"1760000000001000000","attributes":[{"key":"tenant_id","value":{"stringValue":"global-saas"}}]}]}]}]}"#;
    let otlp_strict = br#"{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"00000000000000000000000000085002","spanId":"0000000000085002","name":"tdb_strict_only","startTimeUnixNano":"1760000000000000000","endTimeUnixNano":"1760000000001000000","attributes":[{"key":"tenant_id","value":{"stringValue":"us-strict"}}]}]}]}]}"#;
    let (sg1, bg1) = http_req(&http_a, "POST", "/v1/traces", Some(otlp_global_1)).unwrap();
    assert_eq!(sg1, 200, "ingest global 1 failed: {}", String::from_utf8_lossy(&bg1));
    let (ss, bs) = http_req(&http_a, "POST", "/v1/traces", Some(otlp_strict)).unwrap();
    assert_eq!(ss, 200, "ingest strict failed: {}", String::from_utf8_lossy(&bs));

    // Verify global-saas replicates to B while us-strict is scanned & filtered without reaching B
    wait_until(Duration::from_secs(10), "global-saas span reaches region B", || {
        query_count(&http_b, "SELECT count() FROM spans WHERE name = 'tdb_global_1'") == Some(1)
    });

    // Wait for node A to scan/filter the strict record, receive region B's ACK, and drain
    // pending_batches to 0 before asserting residency counters and zero replication on B.
    wait_until(
        Duration::from_secs(5),
        "node A filters strict tenant record and drains pending_batches to 0 for eu-west-1",
        || {
            let Ok((200, body)) = http_req(&http_a, "GET", "/api/v1/cluster/geo/status", None) else {
                return false;
            };
            let Ok(st) = json::parse(&String::from_utf8_lossy(&body)) else {
                return false;
            };
            st.get("peers")
                .and_then(|v| v.as_array())
                .and_then(|peers| {
                    peers
                        .iter()
                        .find(|p| p.get("peer_region").and_then(|r| r.as_str()) == Some("eu-west-1"))
                })
                .is_some_and(|p| {
                    p.get("pending_batches").and_then(|v| v.as_u64()) == Some(0)
                        && p.get("lag_ms").and_then(|v| v.as_u64()) == Some(0)
                        && p.get("records_filtered_residency")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0)
                            >= 1
                })
        },
    );
    assert_eq!(
        query_count(&http_b, "SELECT count() FROM spans WHERE name = 'tdb_strict_only'"),
        Some(0),
        "STRICT us-east-1 tenant span MUST NEVER replicate to eu-west-1"
    );
    let (st_code, st_body) = http_req(&http_a, "GET", "/api/v1/cluster/geo/status", None).unwrap();
    assert_eq!(st_code, 200);
    let st_json = json::parse(&String::from_utf8_lossy(&st_body)).unwrap();
    assert_eq!(st_json.get("wan_enabled").and_then(|v| v.as_bool()), Some(true));
    let peers = st_json.get("peers").and_then(|v| v.as_array()).expect("peers array");
    let eu_peer = peers
        .iter()
        .find(|p| p.get("peer_region").and_then(|r| r.as_str()) == Some("eu-west-1"))
        .expect("eu-west-1 peer must be listed in /api/v1/cluster/geo/status");
    assert_eq!(eu_peer.get("pending_batches").and_then(|v| v.as_u64()), Some(0));
    assert_eq!(eu_peer.get("lag_ms").and_then(|v| v.as_u64()), Some(0));
    assert!(
        eu_peer.get("records_filtered_residency").and_then(|v| v.as_u64()).unwrap_or(0) >= 1,
        "strict tenant record should be counted in records_filtered_residency"
    );

    // Verify SHOW REPLICATION STATUS also exposes peer eu-west-1 in status_json
    let show_body = br#"{"query":"SHOW REPLICATION STATUS"}"#;
    let (sh_code, sh_resp) = http_req(&http_a, "POST", "/api/v1/query", Some(show_body)).unwrap();
    assert_eq!(sh_code, 200);
    let sh_txt = String::from_utf8_lossy(&sh_resp);
    assert!(
        sh_txt.contains("eu-west-1") && sh_txt.contains("lag_ms"),
        "SHOW REPLICATION STATUS must include peer eu-west-1 and lag_ms: {sh_txt}"
    );
    // Parse the status_json column rather than matching substrings: the peer entry itself must
    // carry the drained queue and zero lag.
    let show = show_replication_status(&http_a)
        .unwrap_or_else(|| panic!("SHOW REPLICATION STATUS must return a parseable status_json: {sh_txt}"));
    assert_eq!(show.get("local_region").and_then(|v| v.as_str()), Some("us-east-1"));
    assert_eq!(show.get("wan_enabled").and_then(|v| v.as_bool()), Some(true));
    let show_eu = show
        .get("peers")
        .and_then(|v| v.as_array())
        .and_then(|ps| {
            ps.iter()
                .find(|p| p.get("peer_region").and_then(|r| r.as_str()) == Some("eu-west-1"))
        })
        .unwrap_or_else(|| panic!("SHOW REPLICATION STATUS status_json must list peer eu-west-1: {show:?}"));
    assert_eq!(show_eu.get("pending_batches").and_then(|v| v.as_u64()), Some(0));
    assert_eq!(show_eu.get("lag_ms").and_then(|v| v.as_u64()), Some(0));

    // Stop region B so it becomes unreachable, write another global-saas span on A, verify lag grows!
    node_b.stop_now();
    let otlp_global_2 = br#"{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"00000000000000000000000000085003","spanId":"0000000000085003","name":"tdb_global_2","startTimeUnixNano":"1760000000000000000","endTimeUnixNano":"1760000000001000000","attributes":[{"key":"tenant_id","value":{"stringValue":"global-saas"}}]}]}]}]}"#;
    let (sg2, bg2) = http_req(&http_a, "POST", "/v1/traces", Some(otlp_global_2)).unwrap();
    assert_eq!(sg2, 200, "ingest global 2 failed: {}", String::from_utf8_lossy(&bg2));

    wait_until(Duration::from_secs(5), "peer lag grows while region B is unreachable", || {
        let Ok((200, b)) = http_req(&http_a, "GET", "/api/v1/cluster/geo/status", None) else {
            return false;
        };
        let Ok(v) = json::parse(&String::from_utf8_lossy(&b)) else {
            return false;
        };
        v.get("peers")
            .and_then(|p| p.as_array())
            .and_then(|arr| {
                arr.iter()
                    .find(|p| p.get("peer_region").and_then(|r| r.as_str()) == Some("eu-west-1"))
            })
            .is_some_and(|p| {
                p.get("pending_batches").and_then(|x| x.as_u64()).unwrap_or(0) >= 1
                    && p.get("lag_ms").and_then(|x| x.as_u64()).unwrap_or(0) > 0
            })
    });
    // lag_ms is the age of the oldest unshipped batch, so it must keep rising, not just be
    // non-zero, for as long as B stays down.
    let eu_lag_ms = || {
        geo_status_peer(&http_a, "eu-west-1").and_then(|p| p.get("lag_ms").and_then(|v| v.as_u64()))
    };
    let lag_before = eu_lag_ms().expect("eu-west-1 lag_ms while region B is down");
    std::thread::sleep(Duration::from_millis(500));
    let lag_after = eu_lag_ms().expect("eu-west-1 lag_ms while region B is down");
    assert!(
        lag_after >= lag_before + 250,
        "eu-west-1 lag_ms must keep growing while region B is unreachable: {lag_before} ms, then {lag_after} ms 500 ms later"
    );

    // Restart region B and verify queued span arrives and lag returns to 0!
    let node_b_restarted = spawn_region_node(
        &bin,
        &data_b,
        "eu-west-1",
        &http_b,
        &wan_b,
        &format!("us-east-1={wan_a}"),
        hmac,
        dir.join("region_b_restarted.stderr"),
    );
    let mut restarted_children = vec![node_a, node_b_restarted];
    wait_until_with_children(
        Duration::from_secs(12),
        "region B recovers and receives global 2",
        &mut restarted_children,
        || query_count(&http_b, "SELECT count() FROM spans WHERE name = 'tdb_global_2'") == Some(1),
    );
    wait_until_with_children(
        Duration::from_secs(10),
        "peer lag returns to 0 after heal",
        &mut restarted_children,
        || {
            let Ok((200, b)) = http_req(&http_a, "GET", "/api/v1/cluster/geo/status", None) else {
                return false;
            };
            let Ok(v) = json::parse(&String::from_utf8_lossy(&b)) else {
                return false;
            };
            v.get("peers")
                .and_then(|p| p.as_array())
                .and_then(|arr| {
                    arr.iter()
                        .find(|p| p.get("peer_region").and_then(|r| r.as_str()) == Some("eu-west-1"))
                })
                .is_some_and(|p| {
                    p.get("pending_batches").and_then(|x| x.as_u64()) == Some(0)
                        && p.get("lag_ms").and_then(|x| x.as_u64()) == Some(0)
                })
        },
    );

    drop(restarted_children);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_wan_bind_non_loopback_fail_closed_secret_file_and_forged_frame_rejection() {
    use trajectdb::cluster::geo_replication::{
        encode_wan_frame, RegionId, WanCompression, WanFrameMeta, WanFrameType,
    };

    let dir = make_temp_dir("wan_fail_closed");
    let bin = trajectdb_bin();

    // 2. Non-loopback `--wan-bind 0.0.0.0:<port>` without HMAC or mTLS MUST fail closed!
    let data_unauth = dir.join("unauth");
    let http_unauth = format!("127.0.0.1:{}", free_port());
    let wan_unauth = format!("0.0.0.0:{}", free_port());
    let out_unauth = output_with_deadline(
        Command::new(&bin)
            .args([
                "serve",
                "--data",
                data_unauth.to_str().unwrap(),
                "--bind",
                &http_unauth,
                "--region-id",
                "eu-west-1",
                "--wan-bind",
                &wan_unauth,
            ])
            .env_remove("TRAJECTDB_WAN_HMAC_SECRET")
            .env_remove("TRAJECTDB_WAN_HMAC_SECRET_FILE")
            .env_remove("TRAJECTDB_ALLOW_INSECURE_BIND"),
        Duration::from_secs(30),
        "run unauthenticated non-loopback wan-bind",
    );
    assert!(
        !out_unauth.status.success(),
        "non-loopback --wan-bind without HMAC or mTLS must fail closed"
    );
    let err_unauth = format!(
        "{}{}",
        String::from_utf8_lossy(&out_unauth.stdout),
        String::from_utf8_lossy(&out_unauth.stderr)
    );
    assert!(
        err_unauth.contains("--wan-bind")
            && (err_unauth.contains("HMAC") || err_unauth.contains("mutual TLS")),
        "expected fail-closed peer-auth error for --wan-bind, got: {err_unauth}"
    );

    // 3. One-way server TLS (NO `--tls-client-ca`) + HTTP API keys MUST STILL fail closed on non-loopback `--wan-bind`!
    let mut ca_params = rcgen::CertificateParams::new(vec!["wan-test-ca".into()]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let srv_params =
        rcgen::CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    let srv_key = rcgen::KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();
    let cert_path = dir.join("srv.crt");
    let key_path = dir.join("srv.key");
    let keys_path = dir.join("api_keys.txt");
    fs::write(&cert_path, srv_cert.pem()).unwrap();
    fs::write(&key_path, srv_key.serialize_pem()).unwrap();
    fs::write(&keys_path, "admin:secret_http_key_only\n").unwrap();

    // Binary-level check of the cmd_serve gate that fails with "serve refusing non-loopback
    // --wan-bind without dedicated WAN peer authentication"; WanAuthConfig::has_peer_auth is not on this path.
    let data_tls_only = dir.join("tls_no_mtls");
    let out_tls_only = output_with_deadline(
        Command::new(&bin)
            .args([
                "serve",
                "--data",
                data_tls_only.to_str().unwrap(),
                "--bind",
                &format!("127.0.0.1:{}", free_port()),
                "--tls-cert",
                cert_path.to_str().unwrap(),
                "--tls-key",
                key_path.to_str().unwrap(),
                "--api-keys-file",
                keys_path.to_str().unwrap(),
                "--region-id",
                "eu-west-1",
                "--wan-bind",
                &format!("0.0.0.0:{}", free_port()),
            ])
            .env_remove("TRAJECTDB_WAN_HMAC_SECRET")
            .env_remove("TRAJECTDB_WAN_HMAC_SECRET_FILE")
            .env_remove("TRAJECTDB_TLS_CLIENT_CA")
            .env_remove("TRAJECTDB_ALLOW_INSECURE_BIND"),
        Duration::from_secs(30),
        "run one-way TLS non-loopback wan-bind",
    );
    assert!(
        !out_tls_only.status.success(),
        "non-loopback --wan-bind with one-way TLS (no --wan-tls-client-ca) and no HMAC must fail closed"
    );

    // 3b. Non-loopback `--wan-bind` with shared HTTP `--tls-client-ca` (no dedicated `--wan-tls-client-ca`
    //     and no HMAC) MUST ALSO fail closed so HTTP client certs cannot impersonate WAN regions!
    let ca_path = dir.join("shared_http_ca.pem");
    fs::write(&ca_path, srv_cert.pem()).unwrap();
    let data_shared_ca = dir.join("shared_http_ca");
    let out_shared_ca = output_with_deadline(
        Command::new(&bin)
            .args([
                "serve",
                "--data",
                data_shared_ca.to_str().unwrap(),
                "--bind",
                &format!("127.0.0.1:{}", free_port()),
                "--tls-cert",
                cert_path.to_str().unwrap(),
                "--tls-key",
                key_path.to_str().unwrap(),
                "--tls-client-ca",
                ca_path.to_str().unwrap(),
                "--api-keys-file",
                keys_path.to_str().unwrap(),
                "--region-id",
                "eu-west-1",
                "--wan-bind",
                &format!("0.0.0.0:{}", free_port()),
            ])
            .env_remove("TRAJECTDB_WAN_HMAC_SECRET")
            .env_remove("TRAJECTDB_WAN_HMAC_SECRET_FILE")
            .env_remove("TRAJECTDB_WAN_TLS_CLIENT_CA")
            .env_remove("TRAJECTDB_ALLOW_INSECURE_BIND"),
        Duration::from_secs(30),
        "run shared HTTP client CA non-loopback wan-bind",
    );
    assert!(
        !out_shared_ca.status.success(),
        "non-loopback --wan-bind with shared --tls-client-ca (without --wan-tls-client-ca or HMAC) must fail closed"
    );
    let shared_ca_stderr = String::from_utf8_lossy(&out_shared_ca.stderr);
    assert!(
        shared_ca_stderr.contains("--wan-tls-client-ca"),
        "expected dedicated WAN CA guidance in stderr, got: {shared_ca_stderr}"
    );
    assert!(
        shared_ca_stderr
            .contains("serve refusing non-loopback --wan-bind without dedicated WAN peer authentication"),
        "expected the --wan-bind peer-auth gate error for the shared HTTP client CA, got: {shared_ca_stderr}"
    );
    let err_tls_only = format!(
        "{}{}",
        String::from_utf8_lossy(&out_tls_only.stdout),
        String::from_utf8_lossy(&out_tls_only.stderr)
    );
    assert!(
        err_tls_only.contains("serve refusing non-loopback --wan-bind without dedicated WAN peer authentication"),
        "expected the --wan-bind peer-auth gate error for one-way TLS, got: {err_tls_only}"
    );

    // 1. `--help` advertises `--wan-hmac-secret-file` and `TRAJECTDB_WAN_HMAC_SECRET_FILE`.
    let help_out = Command::new(&bin)
        .args(["serve", "--help"])
        .output()
        .expect("run serve --help");
    assert!(help_out.status.success());
    let help_text = String::from_utf8_lossy(&help_out.stdout);
    assert!(
        help_text.contains("--wan-hmac-secret-file")
            && help_text.contains("TRAJECTDB_WAN_HMAC_SECRET_FILE"),
        "serve --help must document --wan-hmac-secret-file: {help_text}"
    );

    // 4. Non-loopback `--wan-bind` with `--wan-hmac-secret-file` starts cleanly AND rejects forged unauthenticated TWAN01 frames!
    let secret_file = dir.join("wan_hmac.secret");
    fs::write(&secret_file, "file-based-wan-hmac-secret-key-32b\n").unwrap();
    let (http_file, wan_file_connect, mut guard_file) =
        retry_on_addr_in_use(3, "file-HMAC WAN node ready", |attempt| {
            let data_file = dir.join(format!("file_hmac_{attempt}"));
            let http_file = format!("127.0.0.1:{}", free_port());
            let wan_port = free_port();
            let wan_file_bind = format!("0.0.0.0:{wan_port}");
            let wan_file_connect = format!("127.0.0.1:{wan_port}");
            let mut cmd = Command::new(&bin);
            cmd.args([
                "serve",
                "--data",
                data_file.to_str().unwrap(),
                "--bind",
                &http_file,
                "--workers",
                "2",
                "--drain-secs",
                "0",
                "--scrub-interval-secs",
                "0",
                "--region-id",
                "eu-west-1",
                "--wan-bind",
                &wan_file_bind,
                "--wan-hmac-secret-file",
                secret_file.to_str().unwrap(),
            ])
            .env_remove("TRAJECTDB_WAN_HMAC_SECRET")
            .env_remove("TRAJECTDB_ALLOW_INSECURE_BIND");
            let mut children = vec![ManagedChild::spawn(
                "file_hmac",
                &mut cmd,
                dir.join(format!("file_hmac_{attempt}.stderr")),
            )
            .expect("spawn serve with --wan-hmac-secret-file")];
            wait_ready_or_addr_in_use(
                Duration::from_secs(12),
                "file-HMAC WAN node ready",
                &mut children,
                || http_req(&http_file, "GET", "/readyz", None).is_ok_and(|(c, _)| c == 200),
            )?;
            Ok((http_file, wan_file_connect, children.pop().unwrap()))
        });

    // Configure residency policy allowing us-east-1 -> eu-west-1 so ONLY transport auth blocks forgery.
    let policy = br#"{"tenant_id":"victim-tenant","home_region":"us-east-1","replica_regions":["eu-west-1"],"mode":"active_active"}"#;
    let (cp, bp) = http_req(&http_file, "POST", "/api/v1/cluster/geo/policies", Some(policy)).unwrap();
    assert!(cp == 200 || cp == 201, "set policy failed ({cp}): {}", String::from_utf8_lossy(&bp));

    // Send a forged unauthenticated TWAN01 frame (`hmac_key = None`) claiming source_region = us-east-1.
    let meta = WanFrameMeta {
        msg_type: WanFrameType::WalBatch,
        source_region: RegionId::new("us-east-1").unwrap(),
        target_region: RegionId::new("eu-west-1").unwrap(),
        batch_seq: 1,
        min_lsn: 1,
        max_lsn: 1,
        timestamp_ns: 1_760_000_000_000_000_000,
    };
    let (forged_wire, _, _) =
        encode_wan_frame(&meta, br#"{"records":[]}"#, WanCompression::None, None).unwrap();
    let mut sock = TcpStream::connect(&wan_file_connect).expect("connect WAN listener");
    sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    sock.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
    sock.write_all(&forged_wire).unwrap();
    sock.flush().unwrap();
    let mut nack_buf = Vec::new();
    let _ = sock.read_to_end(&mut nack_buf);
    let nack_text = String::from_utf8_lossy(&nack_buf);
    assert!(
        nack_text.contains("HMAC authentication required") || nack_text.contains("\"accepted\":false"),
        "forged unauthenticated TWAN01 frame must be rejected with NACK, got: {nack_text}"
    );
    guard_file.stop_now();

    // 5. Non-loopback `--wan-bind` with `TRAJECTDB_WAN_HMAC_SECRET` env var also starts cleanly.
    let mut guard_env = retry_on_addr_in_use(3, "env-HMAC WAN node ready", |attempt| {
        let data_env = dir.join(format!("env_hmac_{attempt}"));
        let http_env = format!("127.0.0.1:{}", free_port());
        let wan_env_bind = format!("0.0.0.0:{}", free_port());
        let mut cmd = Command::new(&bin);
        cmd.args([
            "serve",
            "--data",
            data_env.to_str().unwrap(),
            "--bind",
            &http_env,
            "--workers",
            "2",
            "--drain-secs",
            "0",
            "--scrub-interval-secs",
            "0",
            "--region-id",
            "eu-west-1",
            "--wan-bind",
            &wan_env_bind,
        ])
        .env("TRAJECTDB_WAN_HMAC_SECRET", "env-based-wan-hmac-secret-key!!")
        .env_remove("TRAJECTDB_WAN_HMAC_SECRET_FILE")
        .env_remove("TRAJECTDB_ALLOW_INSECURE_BIND");
        let mut children = vec![ManagedChild::spawn(
            "env_hmac",
            &mut cmd,
            dir.join(format!("env_hmac_{attempt}.stderr")),
        )
        .expect("spawn serve with TRAJECTDB_WAN_HMAC_SECRET")];
        wait_ready_or_addr_in_use(
            Duration::from_secs(12),
            "env-HMAC WAN node ready",
            &mut children,
            || http_req(&http_env, "GET", "/readyz", None).is_ok_and(|(c, _)| c == 200),
        )?;
        Ok(children.pop().unwrap())
    });
    guard_env.stop_now();

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_wan_hmac_secret_flag_is_not_overridden_by_env_secret_file() {
    let dir = make_temp_dir("wan_secret_sources");
    let env_secret_file = dir.join("env_wan_hmac.secret");
    fs::write(&env_secret_file, "env-file-wan-hmac-secret-key-value\n").unwrap();

    // An explicit --wan-hmac-secret flag plus TRAJECTDB_WAN_HMAC_SECRET_FILE must refuse to
    // start instead of deriving the WAN HMAC key from the environment file.
    let data = dir.join("flag_and_env_file");
    let out = output_with_deadline(
        Command::new(trajectdb_bin())
            .args([
                "serve",
                "--data",
                data.to_str().unwrap(),
                "--bind",
                &format!("127.0.0.1:{}", free_port()),
                "--workers",
                "2",
                "--drain-secs",
                "0",
                "--scrub-interval-secs",
                "0",
                "--region-id",
                "eu-west-1",
                "--wan-bind",
                &format!("127.0.0.1:{}", free_port()),
                "--wan-hmac-secret",
                "flag-wan-hmac-secret-key-value!!",
            ])
            .env("TRAJECTDB_WAN_HMAC_SECRET_FILE", env_secret_file.as_os_str())
            .env_remove("TRAJECTDB_WAN_HMAC_SECRET")
            .env_remove("TRAJECTDB_ALLOW_INSECURE_BIND"),
        Duration::from_secs(30),
        "run serve with --wan-hmac-secret and TRAJECTDB_WAN_HMAC_SECRET_FILE",
    );
    assert!(
        !out.status.success(),
        "--wan-hmac-secret with TRAJECTDB_WAN_HMAC_SECRET_FILE set must refuse to start"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("specify only one of --wan-hmac-secret or TRAJECTDB_WAN_HMAC_SECRET_FILE"),
        "expected the WAN HMAC secret source conflict error, got: {stderr}"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// Start `serve` with a non-loopback `--wan-bind`, dedicated WAN mutual TLS
/// (`--wan-tls-cert`/`--wan-tls-key`/`--wan-tls-client-ca` from `dir`) and no HMAC.
/// Panics with the captured stderr if the process exits or is not ready within 20 s.
/// Returns the child guard and the loopback address of the WAN listener.
fn spawn_wan_mtls_node(
    bin: &Path,
    dir: &Path,
    label: &str,
    allowed_peers: Option<&str>,
) -> (ManagedChild, String) {
    retry_on_addr_in_use(3, label, |attempt| {
        let data = dir.join(format!("{label}_try{attempt}"));
        let http_addr = format!("127.0.0.1:{}", free_port());
        let wan_port = free_port();
        let stderr_path = dir.join(format!("{label}_try{attempt}.stderr"));
        let mut cmd = Command::new(bin);
        cmd.args([
            "serve",
            "--data",
            data.to_str().unwrap(),
            "--bind",
            &http_addr,
            "--workers",
            "2",
            "--drain-secs",
            "0",
            "--scrub-interval-secs",
            "0",
            "--region-id",
            "eu-west-1",
            "--wan-bind",
            &format!("0.0.0.0:{wan_port}"),
            "--wan-tls-cert",
            dir.join("wan_srv.crt").to_str().unwrap(),
            "--wan-tls-key",
            dir.join("wan_srv.key").to_str().unwrap(),
            "--wan-tls-client-ca",
            dir.join("wan_ca.pem").to_str().unwrap(),
        ]);
        if let Some(spec) = allowed_peers {
            cmd.args(["--wan-allowed-peers", spec]);
        }
        for var in [
            "TRAJECTDB_TLS_CERT",
            "TRAJECTDB_TLS_KEY",
            "TRAJECTDB_TLS_CLIENT_CA",
            "TRAJECTDB_WAN_HMAC_SECRET",
            "TRAJECTDB_WAN_HMAC_SECRET_FILE",
            "TRAJECTDB_WAN_ALLOWED_PEERS",
            "TRAJECTDB_WAN_PEERS",
            "TRAJECTDB_ALLOW_INSECURE_BIND",
        ] {
            cmd.env_remove(var);
        }
        let mut children = vec![
            ManagedChild::spawn(label, &mut cmd, stderr_path)
                .expect("spawn serve with dedicated WAN mTLS"),
        ];
        let wan_addr = format!("127.0.0.1:{wan_port}");
        wait_ready_or_addr_in_use(
            Duration::from_secs(20),
            &format!("{label} ready with dedicated WAN mTLS"),
            &mut children,
            || {
                http_req(&http_addr, "GET", "/readyz", None).is_ok_and(|(c, _)| c == 200)
                    && TcpStream::connect(&wan_addr).is_ok()
            },
        )?;
        Ok((children.pop().unwrap(), wan_addr))
    })
}

/// Open an mTLS connection to `wan_addr` with the given client certificate, send one empty
/// TWAN01 WalBatch claiming `source_region` (target `eu-west-1`), and return the parsed ACK/NACK.
/// Socket timeouts bound every read and write, so a stuck listener fails the test.
fn send_wan_frame_with_client_cert(
    wan_addr: &str,
    ca_pem: &str,
    client_cert_pem: &str,
    client_key_pem: &str,
    source_region: &str,
) -> JsonValue {
    use trajectdb::cluster::geo_replication::{
        encode_wan_frame, read_wan_frame_from_stream_with_deadline, RegionId, WanCompression,
        WanFrameMeta, WanFrameType,
    };
    use trajectdb::crypto::tls::TlsClientConfig;

    let meta = WanFrameMeta {
        msg_type: WanFrameType::WalBatch,
        source_region: RegionId::new(source_region).unwrap(),
        target_region: RegionId::new("eu-west-1").unwrap(),
        batch_seq: 1,
        min_lsn: 1,
        max_lsn: 1,
        timestamp_ns: 1_760_000_000_000_000_000,
    };
    let (wire, _, _) =
        encode_wan_frame(&meta, br#"{"records":[]}"#, WanCompression::None, None).unwrap();
    let cli = TlsClientConfig::from_pem_bytes(
        ca_pem.as_bytes(),
        Some((client_cert_pem.as_bytes(), client_key_pem.as_bytes())),
    )
    .unwrap();
    let tcp = TcpStream::connect(wan_addr).expect("connect WAN mTLS listener");
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut conn = cli
        .connect("localhost", tcp)
        .expect("mTLS handshake with a WAN-CA-signed client certificate");
    conn.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    conn.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    conn.write_all(&wire).unwrap();
    conn.flush().unwrap();
    let (_hdr, payload) = read_wan_frame_from_stream_with_deadline(
        &mut conn,
        None,
        false,
        Some(Instant::now() + Duration::from_secs(10)),
    )
    .expect("WAN listener must answer the frame with an ACK or NACK");
    json::parse(std::str::from_utf8(&payload).unwrap()).unwrap()
}

/// A non-loopback `--wan-bind` starts with dedicated WAN mTLS (`--wan-tls-client-ca`)
/// and no HMAC, and the running listener binds each frame's `source_region` to the peer SAN:
/// `<region>` or `wan.<region>` by default, or exactly the `--wan-allowed-peers` entry.
#[test]
fn test_wan_bind_non_loopback_dedicated_wan_mtls_starts_and_binds_peer_san() {
    let dir = make_temp_dir("wan_dedicated_mtls");
    let bin = trajectdb_bin();

    let mut ca_params = rcgen::CertificateParams::new(vec!["wan-only-ca".into()]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let srv_params =
        rcgen::CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    let srv_key = rcgen::KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();
    let ca_pem = ca_cert.pem();
    fs::write(dir.join("wan_ca.pem"), &ca_pem).unwrap();
    fs::write(dir.join("wan_srv.crt"), srv_cert.pem()).unwrap();
    fs::write(dir.join("wan_srv.key"), srv_key.serialize_pem()).unwrap();

    // Every peer certificate is signed by the WAN CA, so the handshake succeeds and only the
    // SAN-to-source_region binding decides.
    let peer = |sans: &[&str]| -> (String, String) {
        let params = rcgen::CertificateParams::new(
            sans.iter().map(|s| s.to_string()).collect::<Vec<String>>(),
        )
        .unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &ca_cert, &ca_key).unwrap();
        (cert.pem(), key.serialize_pem())
    };
    let accepted = |ack: &JsonValue| ack.get("accepted").and_then(|v| v.as_bool());
    let refused_for_identity = |ack: &JsonValue| {
        accepted(ack) == Some(false)
            && ack
                .get("error")
                .and_then(|v| v.as_str())
                .is_some_and(|e| e.contains("does not match claimed source_region"))
    };

    // A. No --wan-allowed-peers: the default rule accepts SAN `<region>` or `wan.<region>`.
    let (mut node, wan) = spawn_wan_mtls_node(&bin, &dir, "default_san_rule", None);
    let (rogue_cert, rogue_key) = peer(&["analytics-reader.internal"]);
    let ack = send_wan_frame_with_client_cert(&wan, &ca_pem, &rogue_cert, &rogue_key, "us-east-1");
    assert!(
        refused_for_identity(&ack),
        "a WAN-CA cert with an unrelated SAN must not claim us-east-1: {ack:?}"
    );
    let (us_cert, us_key) = peer(&["us-east-1"]);
    let ack = send_wan_frame_with_client_cert(&wan, &ca_pem, &us_cert, &us_key, "us-east-1");
    assert_eq!(
        accepted(&ack),
        Some(true),
        "SAN us-east-1 claiming us-east-1 must be accepted: {ack:?}"
    );
    let ack = send_wan_frame_with_client_cert(&wan, &ca_pem, &us_cert, &us_key, "ap-south-1");
    assert!(
        refused_for_identity(&ack),
        "SAN us-east-1 must not claim ap-south-1: {ack:?}"
    );
    let (wan_ap_cert, wan_ap_key) = peer(&["wan.ap-south-1"]);
    let ack =
        send_wan_frame_with_client_cert(&wan, &ca_pem, &wan_ap_cert, &wan_ap_key, "ap-south-1");
    assert_eq!(
        accepted(&ack),
        Some(true),
        "SAN wan.ap-south-1 claiming ap-south-1 must be accepted: {ack:?}"
    );
    node.stop_now();

    // B. --wan-allowed-peers replaces the default rule: only the listed SAN may claim its region,
    //    and a region missing from the list is refused.
    let (mut node, wan) = spawn_wan_mtls_node(
        &bin,
        &dir,
        "allowlist",
        Some("us-east-1=wan-peer-us.internal"),
    );
    let ack = send_wan_frame_with_client_cert(&wan, &ca_pem, &us_cert, &us_key, "us-east-1");
    assert!(
        refused_for_identity(&ack),
        "with an allowlist, default-rule SAN us-east-1 must be refused: {ack:?}"
    );
    let (listed_cert, listed_key) = peer(&["wan-peer-us.internal"]);
    let ack =
        send_wan_frame_with_client_cert(&wan, &ca_pem, &listed_cert, &listed_key, "us-east-1");
    assert_eq!(
        accepted(&ack),
        Some(true),
        "the allowlisted SAN claiming us-east-1 must be accepted: {ack:?}"
    );
    let (ap_cert, ap_key) = peer(&["ap-south-1", "wan.ap-south-1"]);
    let ack = send_wan_frame_with_client_cert(&wan, &ca_pem, &ap_cert, &ap_key, "ap-south-1");
    assert!(
        refused_for_identity(&ack),
        "a region missing from --wan-allowed-peers must be refused: {ack:?}"
    );
    node.stop_now();

    let _ = fs::remove_dir_all(&dir);
}

/// two `serve` processes replicate over dedicated WAN mutual TLS set up with the
/// documented flags only (`--wan-tls-cert`, `--wan-tls-key`, `--wan-tls-client-ca`; no HMAC).
/// Each node's certificate carries its region id as a SAN, which the receiving listener binds to
/// each frame's `source_region`; a plaintext or wrongly bound sender would be refused, so the span
/// arriving on B shows the mTLS path works end to end. The HMAC run above uses plain TCP.
#[test]
fn test_two_region_wan_replication_over_region_san_mtls() {
    let dir = make_temp_dir("wan_two_regions_mtls");
    let bin = trajectdb_bin();
    write_region_wan_certs(&dir, &["us-east-1", "eu-west-1"]);

    let (http_a, http_b, logs, nodes) =
        retry_on_addr_in_use(3, "two-region WAN mTLS startup", |attempt| {
            let run_dir = dir.join(format!("try_{attempt}"));
            let logs = [
                run_dir.join("us-east-1.stderr"),
                run_dir.join("eu-west-1.stderr"),
            ];
            let http_a = format!("127.0.0.1:{}", free_port());
            let http_b = format!("127.0.0.1:{}", free_port());
            let wan_a = format!("127.0.0.1:{}", free_port());
            let wan_b = format!("127.0.0.1:{}", free_port());
            let data_a = run_dir.join("region_a");
            let data_b = run_dir.join("region_b");
            fs::create_dir_all(&data_a).unwrap();
            fs::create_dir_all(&data_b).unwrap();

            let mut nodes = vec![
                spawn_region_node_wan_mtls(
                    &bin,
                    &data_a,
                    "us-east-1",
                    &http_a,
                    &wan_a,
                    &format!("eu-west-1={wan_b}"),
                    &dir,
                    logs[0].clone(),
                ),
                spawn_region_node_wan_mtls(
                    &bin,
                    &data_b,
                    "eu-west-1",
                    &http_b,
                    &wan_b,
                    &format!("us-east-1={wan_a}"),
                    &dir,
                    logs[1].clone(),
                ),
            ];

            // The HTTP listener comes up before the WAN mesh is attached; a span ingested before that
            // is not queued. Wait until each node's status lists its peer.
            wait_ready_or_addr_in_use(
                Duration::from_secs(20),
                "both regions ready with their WAN peer attached",
                &mut nodes,
                || {
                    geo_status_peer(&http_a, "eu-west-1").is_some()
                        && geo_status_peer(&http_b, "us-east-1").is_some()
                },
            )?;
            Ok((http_a, http_b, logs, nodes))
        });

    let global_policy = br#"{"tenant_id":"global-saas","home_region":"us-east-1","replica_regions":["eu-west-1"],"mode":"active_active"}"#;
    let strict_policy = br#"{"tenant_id":"us-strict","home_region":"us-east-1","mode":"strict_pinned"}"#;
    for addr in [&http_a, &http_b] {
        for policy in [&global_policy[..], &strict_policy[..]] {
            let (c, b) =
                http_req(addr, "POST", "/api/v1/cluster/geo/policies", Some(policy)).unwrap();
            assert!(
                c == 200 || c == 201,
                "set policy on {addr} ({c}): {}",
                String::from_utf8_lossy(&b)
            );
        }
    }

    let otlp_global = br#"{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"00000000000000000000000000085011","spanId":"0000000000085011","name":"tdb_mtls_global","startTimeUnixNano":"1760000000000000000","endTimeUnixNano":"1760000000001000000","attributes":[{"key":"tenant_id","value":{"stringValue":"global-saas"}}]}]}]}]}"#;
    let otlp_strict = br#"{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"00000000000000000000000000085012","spanId":"0000000000085012","name":"tdb_mtls_strict","startTimeUnixNano":"1760000000000000000","endTimeUnixNano":"1760000000001000000","attributes":[{"key":"tenant_id","value":{"stringValue":"us-strict"}}]}]}]}]}"#;
    for body in [&otlp_global[..], &otlp_strict[..]] {
        let (c, b) = http_req(&http_a, "POST", "/v1/traces", Some(body)).unwrap();
        assert_eq!(c, 200, "OTLP ingest on A failed: {}", String::from_utf8_lossy(&b));
    }

    wait_until_or_dump(
        Duration::from_secs(15),
        "global-saas span reaches region B over WAN mTLS",
        &logs,
        || {
            query_count(&http_b, "SELECT count() FROM spans WHERE name = 'tdb_mtls_global'")
                == Some(1)
        },
    );
    wait_until_or_dump(
        Duration::from_secs(10),
        "node A drains its eu-west-1 queue over WAN mTLS",
        &logs,
        || {
            geo_status_peer(&http_a, "eu-west-1").is_some_and(|p| {
                p.get("pending_batches").and_then(|v| v.as_u64()) == Some(0)
                    && p.get("lag_ms").and_then(|v| v.as_u64()) == Some(0)
            })
        },
    );
    assert_eq!(
        query_count(&http_b, "SELECT count() FROM spans WHERE name = 'tdb_mtls_strict'"),
        Some(0),
        "STRICT us-east-1 tenant span must never replicate to eu-west-1 over WAN mTLS"
    );

    drop(nodes);
    let _ = fs::remove_dir_all(&dir);
}

/// `--wan-peers` without `--wan-bind` starts no WAN mesh, so `serve` must refuse to
/// start instead of accepting the peers and replicating nothing.
#[test]
fn test_wan_peers_without_wan_bind_fails_closed() {
    let dir = make_temp_dir("wan_peers_no_bind");
    let bin = trajectdb_bin();
    let out = output_with_deadline(
        Command::new(&bin)
            .args([
                "serve",
                "--data",
                dir.join("node").to_str().unwrap(),
                "--bind",
                &format!("127.0.0.1:{}", free_port()),
                "--region-id",
                "us-east-1",
                "--wan-peers",
                &format!("eu-west-1=127.0.0.1:{}", free_port()),
            ])
            .env_remove("TRAJECTDB_WAN_BIND"),
        Duration::from_secs(30),
        "run --wan-peers without --wan-bind",
    );
    assert!(
        !out.status.success(),
        "--wan-peers without --wan-bind must stop serve at startup"
    );
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        text.contains("--wan-peers requires --wan-bind"),
        "expected the --wan-peers/--wan-bind startup error, got: {text}"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// A span appended on the source with no trace or span ID, and with PII under
/// `enable_pii_redaction` (`--pii-redact`), is stored on the peer under the IDs the source
/// assigned and with the source's redaction applied. `e2e_wan_pii_redaction` stops at the
/// queued frame; this follows the span into the peer's storage.
#[test]
fn test_idless_redacted_span_reaches_peer_with_source_ids() {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use trajectdb::cluster::geo_replication::{
        GeoResidencyPolicy, GeoResidencyRegistry, RegionId, WanAuthConfig, WanReplicationMesh,
        WanStreamConfig,
    };
    use trajectdb::{DbConfig, Span, TrajectDb};

    const EMAIL: &str = "tdb.peer.copy@example.com";
    const NAME: &str = "tdb_idless_redacted";
    let dir = make_temp_dir("wan_idless_pii");
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();
    let reg = Arc::new(GeoResidencyRegistry::new());
    reg.upsert_policy(
        GeoResidencyPolicy::active_active("global-saas", us.clone(), vec![eu.clone()]).unwrap(),
    )
    .unwrap();

    let mut us_cfg = DbConfig::new(dir.join("us_db"));
    us_cfg.enable_pii_redaction = true;
    let us_db = Arc::new(TrajectDb::open(us_cfg).unwrap());
    let eu_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("eu_db"))).unwrap());
    let us_mesh = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&us_db),
            Arc::clone(&reg),
            WanStreamConfig::new(us.clone()),
            WanAuthConfig::default(),
        )
        .unwrap(),
    );
    let eu_mesh = WanReplicationMesh::start(
        "127.0.0.1:0",
        Arc::clone(&eu_db),
        Arc::clone(&reg),
        WanStreamConfig::new(eu.clone()),
        WanAuthConfig::default(),
    )
    .unwrap();
    us_mesh
        .add_peer(
            eu.clone(),
            eu_mesh.local_addr().unwrap().to_string(),
            WanAuthConfig::default(),
        )
        .unwrap();
    us_db.attach_wan_mesh(Arc::clone(&us_mesh)).unwrap();

    let mut attributes = BTreeMap::new();
    attributes.insert("tenant_id".to_string(), JsonValue::String("global-saas".into()));
    attributes.insert("note".to_string(), JsonValue::String(format!("reach {EMAIL}")));
    let span = Span {
        name: NAME.into(),
        start_ns: 1_760_000_000_000_000_000,
        end_ns: 1_760_000_000_001_000_000,
        output_text: format!("mail {EMAIL}"),
        attributes,
        ..Span::default()
    };
    assert!(span.trace_id.is_zero() && span.span_id.is_zero());
    let ids = us_db.ingest_spans(vec![span]).unwrap();
    assert_eq!(ids.len(), 1);
    let (tid, sid) = ids[0];
    assert!(
        !tid.is_zero() && !sid.is_zero(),
        "the source must assign IDs to an ID-less span"
    );

    let report = us_mesh.sync_peer(&eu).expect("sync us-east-1 -> eu-west-1");
    assert_eq!(
        report.records_applied_remote, 1,
        "the peer must apply exactly the one span"
    );

    // Ingest moves `output_text` into the Merkle store, so read the hydrated span.
    let copy = eu_db
        .get_trace_spans_hydrated(&tid)
        .unwrap()
        .into_iter()
        .find(|s| s.span_id == sid)
        .expect("the peer must store the span under the trace and span IDs the source assigned");
    assert_eq!(copy.name, NAME);
    let count = eu_db
        .query(&format!("SELECT count() FROM spans WHERE name = '{NAME}'"))
        .unwrap()
        .rows[0][0]
        .clone();
    assert_eq!(
        count.as_i64().or_else(|| count.as_u64().map(|u| u as i64)),
        Some(1),
        "the peer must hold one copy of the span, not a copy under new IDs"
    );
    assert!(
        !copy.output_text.contains(EMAIL) && copy.output_text.contains("[REDACTED_EMAIL]"),
        "the peer's copy must carry the source's redaction: {}",
        copy.output_text
    );
    let note = copy
        .attributes
        .get("note")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    assert!(
        !note.contains(EMAIL),
        "the peer's copy carries the raw email in an attribute: {note}"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// A versioned (LWW) write and its tombstone, the path ClickHouse `INSERT INTO spans` uses,
/// reach the peer, and the tombstone deletes the peer's row. The peer does not ship the applied
/// records back.
#[test]
fn test_versioned_write_and_tombstone_replicate_to_peer() {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use trajectdb::cluster::geo_replication::{
        GeoResidencyPolicy, GeoResidencyRegistry, RegionId, WanAuthConfig, WanReplicationMesh,
        WanStreamConfig,
    };
    use trajectdb::model::ids::{SpanId, TraceId};
    use trajectdb::{DbConfig, Span, TrajectDb};

    const NAME: &str = "tdb_versioned_span";
    let dir = make_temp_dir("wan_lww_tombstone");
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();
    let reg = Arc::new(GeoResidencyRegistry::new());
    reg.upsert_policy(
        GeoResidencyPolicy::active_active("global-saas", us.clone(), vec![eu.clone()]).unwrap(),
    )
    .unwrap();

    let us_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("us_db"))).unwrap());
    let eu_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("eu_db"))).unwrap());
    let us_mesh = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&us_db),
            Arc::clone(&reg),
            WanStreamConfig::new(us.clone()),
            WanAuthConfig::default(),
        )
        .unwrap(),
    );
    let eu_mesh = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&eu_db),
            Arc::clone(&reg),
            WanStreamConfig::new(eu.clone()),
            WanAuthConfig::default(),
        )
        .unwrap(),
    );
    us_mesh
        .add_peer(
            eu.clone(),
            eu_mesh.local_addr().unwrap().to_string(),
            WanAuthConfig::default(),
        )
        .unwrap();
    eu_mesh
        .add_peer(
            us.clone(),
            us_mesh.local_addr().unwrap().to_string(),
            WanAuthConfig::default(),
        )
        .unwrap();
    us_db.attach_wan_mesh(Arc::clone(&us_mesh)).unwrap();
    eu_db.attach_wan_mesh(Arc::clone(&eu_mesh)).unwrap();

    let mut attributes = BTreeMap::new();
    attributes.insert("tenant_id".to_string(), JsonValue::String("global-saas".into()));
    attributes.insert("_version".to_string(), JsonValue::Int(1));
    let live = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: NAME.into(),
        start_ns: 1_760_000_000_000_000_000,
        end_ns: 1_760_000_000_001_000_000,
        attributes,
        ..Span::default()
    };
    let eu_count = || {
        let v = eu_db
            .query(&format!("SELECT count() FROM spans WHERE name = '{NAME}'"))
            .unwrap()
            .rows[0][0]
            .clone();
        v.as_i64().or_else(|| v.as_u64().map(|u| u as i64))
    };

    us_db.ingest_spans_lww(vec![live.clone()]).unwrap();
    us_mesh.sync_peer(&eu).expect("sync the versioned write");
    assert_eq!(eu_count(), Some(1), "the versioned write must reach the peer");

    let mut tomb = live.clone();
    tomb.attributes.insert("_version".into(), JsonValue::Int(2));
    tomb.attributes.insert("is_deleted".into(), JsonValue::Bool(true));
    us_db.ingest_spans_lww(vec![tomb]).unwrap();
    us_mesh.sync_peer(&eu).expect("sync the tombstone");
    assert_eq!(eu_count(), Some(0), "the tombstone must delete the peer's row");

    let (first, next, _) = eu_mesh.stream().outbound_log_stats().unwrap();
    assert_eq!(next - first, 0, "the peer must not queue applied records back");
    let _ = fs::remove_dir_all(&dir);
}

struct TwoRegions {
    us_db: std::sync::Arc<trajectdb::TrajectDb>,
    us_mesh: std::sync::Arc<trajectdb::cluster::geo_replication::WanReplicationMesh>,
    eu_db: std::sync::Arc<trajectdb::TrajectDb>,
    _eu_mesh: std::sync::Arc<trajectdb::cluster::geo_replication::WanReplicationMesh>,
}

/// Two in-process regions, `us-east-1` (running on `us_db`) sending to `eu-west-1`, with
/// `global-saas` allowed in both and `us-pinned` pinned to `us-east-1`.
fn two_region_meshes(dir: &Path, us_db: std::sync::Arc<trajectdb::TrajectDb>) -> TwoRegions {
    use std::sync::Arc;
    use trajectdb::cluster::geo_replication::{
        GeoResidencyPolicy, GeoResidencyRegistry, RegionId, WanAuthConfig, WanReplicationMesh,
        WanStreamConfig,
    };
    use trajectdb::{DbConfig, TrajectDb};

    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();
    let reg = Arc::new(GeoResidencyRegistry::new());
    reg.upsert_policy(
        GeoResidencyPolicy::active_active("global-saas", us.clone(), vec![eu.clone()]).unwrap(),
    )
    .unwrap();
    reg.upsert_policy(
        GeoResidencyPolicy::strict_pinned("us-pinned", us.clone(), vec![us.clone()]).unwrap(),
    )
    .unwrap();
    let eu_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("eu_db"))).unwrap());
    let start = |db: &Arc<TrajectDb>, region: &RegionId| {
        Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(db),
                Arc::clone(&reg),
                WanStreamConfig::new(region.clone()),
                WanAuthConfig::default(),
            )
            .unwrap(),
        )
    };
    let us_mesh = start(&us_db, &us);
    let eu_mesh = start(&eu_db, &eu);
    us_mesh
        .add_peer(
            eu.clone(),
            eu_mesh.local_addr().unwrap().to_string(),
            WanAuthConfig::default(),
        )
        .unwrap();
    eu_mesh
        .add_peer(us, us_mesh.local_addr().unwrap().to_string(), WanAuthConfig::default())
        .unwrap();
    us_db.attach_wan_mesh(Arc::clone(&us_mesh)).unwrap();
    eu_db.attach_wan_mesh(Arc::clone(&eu_mesh)).unwrap();
    TwoRegions {
        us_db,
        us_mesh,
        eu_db,
        _eu_mesh: eu_mesh,
    }
}

fn tenant_span(tenant: &str, name: &str, version: Option<i64>) -> trajectdb::Span {
    use std::collections::BTreeMap;
    use trajectdb::model::ids::{SpanId, TraceId};

    let mut attributes = BTreeMap::new();
    attributes.insert("tenant_id".to_string(), JsonValue::String(tenant.into()));
    if let Some(v) = version {
        attributes.insert("_version".to_string(), JsonValue::Int(v));
    }
    trajectdb::Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: name.into(),
        start_ns: 1_760_000_000_000_000_000,
        end_ns: 1_760_000_000_001_000_000,
        attributes,
        ..trajectdb::Span::default()
    }
}

fn count_named(db: &trajectdb::TrajectDb, name: &str) -> Option<i64> {
    let v = db
        .query(&format!("SELECT count() FROM spans WHERE name = '{name}'"))
        .unwrap()
        .rows[0][0]
        .clone();
    v.as_i64().or_else(|| v.as_u64().map(|u| u as i64))
}

/// A tenant pinned to its region keeps its versioned writes and tombstones there, while a
/// shared tenant's versioned write in the same stream reaches the peer.
#[test]
fn test_wan_pinned_tenant_versioned_writes_and_tombstones_never_leave_the_region() {
    use std::sync::Arc;
    use trajectdb::cluster::geo_replication::RegionId;
    use trajectdb::{DbConfig, TrajectDb};

    let dir = make_temp_dir("wan_pinned_versioned");
    let us_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("us_db"))).unwrap());
    let TwoRegions {
        us_db,
        us_mesh,
        eu_db,
        _eu_mesh,
    } = two_region_meshes(&dir, us_db);
    let eu = RegionId::new("eu-west-1").unwrap();

    let pinned = tenant_span("us-pinned", "pinned_versioned_span", Some(1));
    us_db.ingest_spans_lww(vec![pinned.clone()]).unwrap();
    let mut pinned_tomb = pinned.clone();
    pinned_tomb
        .attributes
        .insert("_version".into(), JsonValue::Int(2));
    pinned_tomb
        .attributes
        .insert("is_deleted".into(), JsonValue::Bool(true));
    us_db.ingest_spans_lww(vec![pinned_tomb]).unwrap();
    us_db
        .ingest_spans_lww(vec![tenant_span("global-saas", "shared_versioned_span", Some(1))])
        .unwrap();
    us_mesh.sync_peer(&eu).expect("sync the versioned writes");

    assert_eq!(
        count_named(&eu_db, "shared_versioned_span"),
        Some(1),
        "the shared tenant's versioned write must reach the peer"
    );
    assert_eq!(count_named(&eu_db, "pinned_versioned_span"), Some(0));
    let report = us_mesh.stream().lag_report(&eu).unwrap().unwrap();
    assert_eq!(
        report.records_filtered_residency, 2,
        "the pinned live version and its tombstone must both be stripped: {report:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// A stateless S3 node queues its append-only ingest and its versioned writes, tombstones
/// included, for peers.
#[test]
fn test_wan_stateless_node_replicates_append_and_versioned_writes() {
    use std::sync::Arc;
    use trajectdb::cluster::geo_replication::RegionId;
    use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
    use trajectdb::storage::stateless_ingest::StatelessS3Config;
    use trajectdb::TrajectDb;

    let dir = make_temp_dir("wan_stateless_sender");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let us_db = Arc::new(
        TrajectDb::open_stateless_s3(
            store,
            StatelessS3Config::new("wan-sender", dir.join("us_cache")),
            None,
        )
        .unwrap(),
    );
    assert!(us_db.is_stateless_s3());
    let TwoRegions {
        us_db,
        us_mesh,
        eu_db,
        _eu_mesh,
    } = two_region_meshes(&dir, us_db);
    let eu = RegionId::new("eu-west-1").unwrap();

    us_db
        .ingest_spans(vec![tenant_span("global-saas", "stateless_appended_span", None)])
        .unwrap();
    let versioned = tenant_span("global-saas", "stateless_versioned_span", Some(1));
    us_db.ingest_spans_lww(vec![versioned.clone()]).unwrap();
    us_mesh.sync_peer(&eu).expect("sync the stateless writes");
    assert_eq!(
        count_named(&eu_db, "stateless_appended_span"),
        Some(1),
        "a stateless node's append-only ingest must reach the peer"
    );
    assert_eq!(
        count_named(&eu_db, "stateless_versioned_span"),
        Some(1),
        "a stateless node's versioned write must reach the peer"
    );

    let mut tomb = versioned;
    tomb.attributes.insert("_version".into(), JsonValue::Int(2));
    tomb.attributes.insert("is_deleted".into(), JsonValue::Bool(true));
    us_db.ingest_spans_lww(vec![tomb]).unwrap();
    us_mesh.sync_peer(&eu).expect("sync the stateless tombstone");
    assert_eq!(
        count_named(&eu_db, "stateless_versioned_span"),
        Some(0),
        "a stateless node's tombstone must delete the peer's row"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Spans queued while the peer is down survive a kill -9 of the sending node: the durable
/// outbound log and the peer cursor bring them to the peer after both restart.
#[test]
fn test_unshipped_spans_survive_sender_kill() {
    let dir = make_temp_dir("wan_sender_kill");
    let bin = trajectdb_bin();
    let hmac = "tdb-shared-wan-hmac-secret-key-32!";

    let (http_a, http_b, wan_a, wan_b, data_a, data_b, peers_a, peers_b, mut node_a, mut node_b) =
        retry_on_addr_in_use(3, "wan_sender_kill two-region startup", |attempt| {
            let run_dir = dir.join(format!("try_{attempt}"));
            let http_a = format!("127.0.0.1:{}", free_port());
            let http_b = format!("127.0.0.1:{}", free_port());
            let wan_a = format!("127.0.0.1:{}", free_port());
            let wan_b = format!("127.0.0.1:{}", free_port());
            let data_a = run_dir.join("region_a");
            let data_b = run_dir.join("region_b");
            fs::create_dir_all(&data_a).unwrap();
            fs::create_dir_all(&data_b).unwrap();
            let peers_a = format!("eu-west-1={wan_b}");
            let peers_b = format!("us-east-1={wan_a}");

            let mut children = vec![
                spawn_region_node(
                    &bin,
                    &data_a,
                    "us-east-1",
                    &http_a,
                    &wan_a,
                    &peers_a,
                    hmac,
                    run_dir.join("region_a.stderr"),
                ),
                spawn_region_node(
                    &bin,
                    &data_b,
                    "eu-west-1",
                    &http_b,
                    &wan_b,
                    &peers_b,
                    hmac,
                    run_dir.join("region_b.stderr"),
                ),
            ];
            wait_ready_or_addr_in_use(
                Duration::from_secs(12),
                "region A and B healthy",
                &mut children,
                || {
                    http_req(&http_a, "GET", "/readyz", None).is_ok_and(|(c, _)| c == 200)
                        && http_req(&http_b, "GET", "/readyz", None).is_ok_and(|(c, _)| c == 200)
                },
            )?;
            let node_b = children.pop().unwrap();
            let node_a = children.pop().unwrap();
            Ok((
                http_a, http_b, wan_a, wan_b, data_a, data_b, peers_a, peers_b, node_a, node_b,
            ))
        });
    let policy = br#"{"tenant_id":"global-saas","home_region":"us-east-1","replica_regions":["eu-west-1"],"mode":"active_active"}"#;
    for addr in [&http_a, &http_b] {
        let (c, b) = http_req(addr, "POST", "/api/v1/cluster/geo/policies", Some(policy)).unwrap();
        assert!(c == 200 || c == 201, "set policy on {addr} ({c}): {}", String::from_utf8_lossy(&b));
    }
    let otlp = |n: u32| {
        format!(
            r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{"traceId":"000000000000000000000000000{n:05}","spanId":"00000000000{n:05}","name":"tdb_kill_{n}","startTimeUnixNano":"1760000000000000000","endTimeUnixNano":"1760000000001000000","attributes":[{{"key":"tenant_id","value":{{"stringValue":"global-saas"}}}}]}}]}}]}}]}}"#
        )
    };
    let count_on_b = |n: u32| {
        query_count(&http_b, &format!("SELECT count() FROM spans WHERE name = 'tdb_kill_{n}'"))
    };

    let (s1, b1) = http_req(&http_a, "POST", "/v1/traces", Some(otlp(85101).as_bytes())).unwrap();
    assert_eq!(s1, 200, "ingest 1 failed: {}", String::from_utf8_lossy(&b1));
    wait_until(Duration::from_secs(10), "span 1 reaches region B", || {
        count_on_b(85101) == Some(1)
    });

    // Region B goes down; A accepts two more spans it cannot ship.
    node_b.stop_now();
    for n in [85102, 85103] {
        let (s, b) = http_req(&http_a, "POST", "/v1/traces", Some(otlp(n).as_bytes())).unwrap();
        assert_eq!(s, 200, "ingest {n} failed: {}", String::from_utf8_lossy(&b));
    }
    wait_until(Duration::from_secs(5), "A queues a batch for the unreachable peer", || {
        geo_status_peer(&http_a, "eu-west-1")
            .and_then(|p| p.get("pending_batches").and_then(|v| v.as_u64()))
            .is_some_and(|n| n >= 1)
    });

    // kill -9 A while the batch is unshipped, then restart both regions.
    node_a.stop_now();
    let mut restarted = vec![
        spawn_region_node(
            &bin,
            &data_a,
            "us-east-1",
            &http_a,
            &wan_a,
            &peers_a,
            hmac,
            dir.join("region_a_restart.stderr"),
        ),
        spawn_region_node(
            &bin,
            &data_b,
            "eu-west-1",
            &http_b,
            &wan_b,
            &peers_b,
            hmac,
            dir.join("region_b_restart.stderr"),
        ),
    ];
    wait_until_with_children(
        Duration::from_secs(20),
        "spans queued before the kill reach region B",
        &mut restarted,
        || count_on_b(85102) == Some(1) && count_on_b(85103) == Some(1),
    );
    assert_eq!(count_on_b(85101), Some(1), "span 1 must not be applied twice");
    wait_until_with_children(
        Duration::from_secs(10),
        "A reports the peer streaming with nothing pending",
        &mut restarted,
        || {
            geo_status_peer(&http_a, "eu-west-1").is_some_and(|p| {
                p.get("state").and_then(|v| v.as_str()) == Some("streaming")
                    && p.get("pending_batches").and_then(|v| v.as_u64()) == Some(0)
                    && p.get("lag_bytes").and_then(|v| v.as_u64()) == Some(0)
            })
        },
    );
    drop(restarted);
    let _ = fs::remove_dir_all(&dir);
}

/// Two serve processes peered over WAN: DELETE USER, trace purge (SQL PURGE TRACE and HTTP
/// DELETE /api/v1/traces/<id>), and SQL DELETE FROM spans replicate through the durable outbound
/// log to peer B within the lag bound, and queued spans for a user erased while B is stopped
/// are scrubbed before B reconnects so B never shows that user's rows.
#[test]
fn test_wan_erasure_replicates_and_scrubs_offline_queue() {
    let dir = make_temp_dir("wan_erasure_repl");
    let bin = trajectdb_bin();
    let hmac = "wan-erasure-shared-hmac-secret-key!";

    let (http_a, http_b, _wan_a, wan_b, data_a, data_b, _peers_a, peers_b, node_a, mut node_b) =
        retry_on_addr_in_use(3, "wan_erasure_repl two-region startup", |attempt| {
            let run_dir = dir.join(format!("try_{attempt}"));
            let http_a = format!("127.0.0.1:{}", free_port());
            let http_b = format!("127.0.0.1:{}", free_port());
            let wan_a = format!("127.0.0.1:{}", free_port());
            let wan_b = format!("127.0.0.1:{}", free_port());
            let data_a = run_dir.join("region_a");
            let data_b = run_dir.join("region_b");
            fs::create_dir_all(&data_a).unwrap();
            fs::create_dir_all(&data_b).unwrap();
            let peers_a = format!("eu-west-1={wan_b}");
            let peers_b = format!("us-east-1={wan_a}");

            let mut children = vec![
                spawn_region_node(
                    &bin,
                    &data_a,
                    "us-east-1",
                    &http_a,
                    &wan_a,
                    &peers_a,
                    hmac,
                    run_dir.join("region_a.stderr"),
                ),
                spawn_region_node(
                    &bin,
                    &data_b,
                    "eu-west-1",
                    &http_b,
                    &wan_b,
                    &peers_b,
                    hmac,
                    run_dir.join("region_b.stderr"),
                ),
            ];
            wait_ready_or_addr_in_use(
                Duration::from_secs(12),
                "region A and B healthy",
                &mut children,
                || {
                    http_req(&http_a, "GET", "/readyz", None).is_ok_and(|(c, _)| c == 200)
                        && http_req(&http_b, "GET", "/readyz", None).is_ok_and(|(c, _)| c == 200)
                },
            )?;
            let node_b = children.pop().unwrap();
            let node_a = children.pop().unwrap();
            Ok((
                http_a, http_b, wan_a, wan_b, data_a, data_b, peers_a, peers_b, node_a, node_b,
            ))
        });

    let global_policy = br#"{"tenant_id":"global-saas","home_region":"us-east-1","replica_regions":["eu-west-1"],"mode":"active_active"}"#;
    let strict_policy =
        br#"{"tenant_id":"us-strict","home_region":"us-east-1","mode":"strict_pinned"}"#;
    for addr in [&http_a, &http_b] {
        let (c1, b1) =
            http_req(addr, "POST", "/api/v1/cluster/geo/policies", Some(global_policy)).unwrap();
        assert!(
            c1 == 200 || c1 == 201,
            "set global policy on {addr} ({c1}): {}",
            String::from_utf8_lossy(&b1)
        );
        let (c2, b2) =
            http_req(addr, "POST", "/api/v1/cluster/geo/policies", Some(strict_policy)).unwrap();
        assert!(
            c2 == 200 || c2 == 201,
            "set strict policy on {addr} ({c2}): {}",
            String::from_utf8_lossy(&b2)
        );
    }

    let ingest_span = |addr: &str,
                       tid_hex: &str,
                       sid_hex: &str,
                       name: &str,
                       tenant: &str,
                       user: &str,
                       note: &str| {
        let payload = format!(
            r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{"traceId":"{tid_hex}","spanId":"{sid_hex}","name":"{name}","startTimeUnixNano":"1760000000000000000","endTimeUnixNano":"1760000000001000000","attributes":[{{"key":"tenant_id","value":{{"stringValue":"{tenant}"}}}},{{"key":"user.id","value":{{"stringValue":"{user}"}}}},{{"key":"note","value":{{"stringValue":"{note}"}}}}]}}]}}]}}]}}"#
        );
        let (code, body) = http_req(addr, "POST", "/v1/traces", Some(payload.as_bytes())).unwrap();
        assert_eq!(
            code,
            200,
            "ingest {name} on {addr} failed ({code}): {}",
            String::from_utf8_lossy(&body)
        );
    };

    let run_sql = |addr: &str, sql: &str| {
        let body = format!(r#"{{"query":"{sql}"}}"#);
        let (code, resp) =
            http_req(addr, "POST", "/api/v1/query", Some(body.as_bytes())).unwrap();
        assert_eq!(
            code,
            200,
            "SQL '{sql}' on {addr} failed ({code}): {}",
            String::from_utf8_lossy(&resp)
        );
    };

    // Seed spans on A across all erasure paths plus a survivor and a strict-pinned tenant span.
    let tid_user_1 = "00000000000000000000000000900001";
    let tid_user_2 = "00000000000000000000000000900002";
    let tid_purge_sql = "00000000000000000000000000900003";
    let tid_purge_http = "00000000000000000000000000900004";
    let tid_del_user = "00000000000000000000000000900005";
    let tid_del_trace = "00000000000000000000000000900006";
    let tid_del_pred = "00000000000000000000000000900007";
    let tid_keep = "00000000000000000000000000900008";
    let tid_strict = "00000000000000000000000000900009";

    ingest_span(&http_a, tid_user_1, "0000000000900001", "u_erase_1", "global-saas", "u_erase", "n1");
    ingest_span(&http_a, tid_user_2, "0000000000900002", "u_erase_2", "global-saas", "u_erase", "n2");
    ingest_span(&http_a, tid_purge_sql, "0000000000900003", "purge_sql_span", "global-saas", "u_trace_sql", "n3");
    ingest_span(&http_a, tid_purge_http, "0000000000900004", "purge_http_span", "global-saas", "u_trace_http", "n4");
    ingest_span(&http_a, tid_del_user, "0000000000900005", "del_user_span", "global-saas", "u_sql_user", "n5");
    ingest_span(&http_a, tid_del_trace, "0000000000900006", "del_trace_span", "global-saas", "u_sql_trace", "n6");
    ingest_span(&http_a, tid_del_pred, "0000000000900007", "del_pred_target", "global-saas", "u_sql_pred", "n7");
    ingest_span(&http_a, tid_keep, "0000000000900008", "survivor_span", "global-saas", "u_keep", "n8");
    ingest_span(&http_a, tid_strict, "0000000000900009", "strict_span", "us-strict", "u_erase", "n9");

    wait_until(Duration::from_secs(10), "all active-active spans reach region B", || {
        query_count(&http_b, "SELECT count() FROM spans") == Some(8)
    });
    assert_eq!(
        query_count(&http_b, "SELECT count() FROM spans WHERE name = 'strict_span'"),
        Some(0),
        "strict-pinned span must not replicate to region B"
    );

    // 1a. DELETE USER on A removes u_erase rows on B within the lag bound.
    run_sql(&http_a, "DELETE USER 'u_erase'");
    wait_until(Duration::from_secs(10), "DELETE USER reaches region B", || {
        query_count(&http_b, "SELECT count() FROM spans WHERE user_id = 'u_erase'") == Some(0)
    });
    assert_eq!(
        query_count(&http_b, "SELECT count() FROM spans WHERE name = 'survivor_span'"),
        Some(1)
    );

    // 1b. SQL PURGE TRACE and HTTP DELETE /api/v1/traces/<id> on A both remove trace rows on B.
    run_sql(&http_a, &format!("PURGE TRACE '{tid_purge_sql}'"));
    let (dc, db_resp) =
        http_req(&http_a, "DELETE", &format!("/api/v1/traces/{tid_purge_http}"), None).unwrap();
    assert_eq!(
        dc,
        200,
        "DELETE /api/v1/traces failed ({dc}): {}",
        String::from_utf8_lossy(&db_resp)
    );
    wait_until(Duration::from_secs(10), "trace purges reach region B", || {
        query_count(&http_b, "SELECT count() FROM spans WHERE name = 'purge_sql_span'") == Some(0)
            && query_count(&http_b, "SELECT count() FROM spans WHERE name = 'purge_http_span'")
                == Some(0)
    });

    // 1c. SQL DELETE FROM spans (user_id fast path, trace_id fast path, and general WHERE)
    //     all remove matched rows on B.
    run_sql(&http_a, "DELETE FROM spans WHERE user_id = 'u_sql_user'");
    run_sql(&http_a, &format!("DELETE FROM spans WHERE trace_id = '{tid_del_trace}'"));
    run_sql(&http_a, "DELETE FROM spans WHERE name = 'del_pred_target'");
    wait_until(Duration::from_secs(10), "DELETE FROM spans reaches region B", || {
        query_count(&http_b, "SELECT count() FROM spans WHERE name = 'del_user_span'") == Some(0)
            && query_count(&http_b, "SELECT count() FROM spans WHERE name = 'del_trace_span'")
                == Some(0)
            && query_count(&http_b, "SELECT count() FROM spans WHERE name = 'del_pred_target'")
                == Some(0)
    });
    assert_eq!(
        query_count(&http_b, "SELECT count() FROM spans WHERE name = 'survivor_span'"),
        Some(1)
    );

    // 2. Stop B, write spans for u_offline (plus a sentinel) on A, run DELETE USER 'u_offline'
    //    on A, verify the outbound log on disk is scrubbed, restart B, and verify B never shows
    //    u_offline's rows while still receiving the sentinel.
    node_b.stop_now();

    let offline_marker = "WAN_OFFLINE_ERASED_PAYLOAD_MARKER_8831";
    let tid_off_1 = "00000000000000000000000000900010";
    let tid_off_2 = "00000000000000000000000000900011";
    let tid_off_keep = "00000000000000000000000000900012";
    ingest_span(
        &http_a,
        tid_off_1,
        "0000000000900010",
        "offline_erased_1",
        "global-saas",
        "u_offline",
        offline_marker,
    );
    ingest_span(
        &http_a,
        tid_off_2,
        "0000000000900011",
        "offline_erased_2",
        "global-saas",
        "u_offline",
        offline_marker,
    );
    ingest_span(
        &http_a,
        tid_off_keep,
        "0000000000900012",
        "offline_sentinel",
        "global-saas",
        "u_offline_keep",
        "sentinel",
    );

    wait_until(Duration::from_secs(5), "A queues pending batch while B is stopped", || {
        geo_status_peer(&http_a, "eu-west-1")
            .and_then(|p| p.get("pending_batches").and_then(|v| v.as_u64()))
            .is_some_and(|n| n >= 1)
    });

    let outbound_dir = data_a.join("cluster").join("wan_outbound");
    let outbound_contains = |needle: &[u8]| -> bool {
        fs::read_dir(&outbound_dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("twol"))
            .any(|p| {
                fs::read(&p)
                    .unwrap_or_default()
                    .windows(needle.len())
                    .any(|w| w == needle)
            })
    };
    assert!(
        outbound_contains(offline_marker.as_bytes()),
        "positive control: unshipped span payload must exist in outbound log before DELETE USER"
    );

    run_sql(&http_a, "DELETE USER 'u_offline'");
    assert!(
        !outbound_contains(offline_marker.as_bytes()),
        "DELETE USER must scrub unshipped span payload from the durable outbound log on disk"
    );

    let node_b2 = spawn_region_node(
        &bin,
        &data_b,
        "eu-west-1",
        &http_b,
        &wan_b,
        &peers_b,
        hmac,
        dir.join("region_b_restart.stderr"),
    );
    let mut restarted = vec![node_a, node_b2];
    wait_until_with_children(
        Duration::from_secs(12),
        "restarted region B receives offline sentinel",
        &mut restarted,
        || query_count(&http_b, "SELECT count() FROM spans WHERE name = 'offline_sentinel'") == Some(1),
    );
    wait_until_with_children(
        Duration::from_secs(10),
        "A drains all pending batches to region B",
        &mut restarted,
        || {
            geo_status_peer(&http_a, "eu-west-1").is_some_and(|p| {
                p.get("state").and_then(|v| v.as_str()) == Some("streaming")
                    && p.get("pending_batches").and_then(|v| v.as_u64()) == Some(0)
            })
        },
    );
    assert_eq!(
        query_count(&http_b, "SELECT count() FROM spans WHERE user_id = 'u_offline'"),
        Some(0),
        "region B must never show rows for a user erased on A while B was stopped"
    );
    assert_eq!(
        query_count(&http_b, "SELECT count() FROM spans WHERE name = 'survivor_span'"),
        Some(1)
    );

    drop(restarted);
    let _ = fs::remove_dir_all(&dir);
}

fn count_query(db: &trajectdb::TrajectDb, sql: &str) -> i64 {
    let v = db.query(sql).unwrap().rows[0][0].clone();
    v.as_i64()
        .or_else(|| v.as_u64().map(|u| u as i64))
        .expect("count query should return an integer")
}

/// Erasures for a tenant whose spelling has uppercase letters preserve that spelling in the WAN
/// tombstone across DELETE USER, PURGE TRACE, and DELETE FROM spans (including non-hex span IDs).
#[test]
fn test_wan_erasure_preserves_mixed_case_tenant_scope() {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use trajectdb::cluster::geo_replication::RegionId;
    use trajectdb::model::ids::{ATTR_RAW_SPAN_ID, SpanId, TraceId};
    use trajectdb::{DbConfig, Span, TrajectDb};

    let dir = make_temp_dir("wan_erasure_tenant_case");
    let us_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("us_db"))).unwrap());
    let TwoRegions {
        us_db,
        us_mesh,
        eu_db,
        _eu_mesh,
    } = two_region_meshes(&dir, us_db);
    let eu = RegionId::new("eu-west-1").unwrap();

    // 1a. tenant_id = Global-SaaS with DELETE USER.
    let mut attrs_user = BTreeMap::new();
    attrs_user.insert(
        "tenant_id".to_string(),
        JsonValue::String("Global-SaaS".into()),
    );
    let sp_user = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "chat_user".into(),
        user_id: "alice".into(),
        start_ns: 1_760_000_000_000_000_000,
        end_ns: 1_760_000_000_001_000_000,
        attributes: attrs_user,
        ..Span::default()
    };
    us_db.ingest_spans(vec![sp_user]).unwrap();
    us_mesh.sync_peer(&eu).unwrap();
    assert_eq!(
        count_query(&eu_db, "SELECT count() FROM spans WHERE user_id = 'alice'"),
        1
    );
    us_db.query("DELETE USER 'alice'").unwrap();
    assert_eq!(
        count_query(&us_db, "SELECT count() FROM spans WHERE user_id = 'alice'"),
        0
    );
    us_mesh.sync_peer(&eu).unwrap();
    let after_delete_user =
        count_query(&eu_db, "SELECT count() FROM spans WHERE user_id = 'alice'");

    // 1b. org_id = Global-SaaS with PURGE TRACE.
    let tid_org = TraceId::new_random();
    let mut attrs_org = BTreeMap::new();
    attrs_org.insert(
        "org_id".to_string(),
        JsonValue::String("Global-SaaS".into()),
    );
    let sp_org = Span {
        trace_id: tid_org,
        span_id: SpanId::new_random(),
        name: "chat_org".into(),
        start_ns: 1_760_000_000_000_000_000,
        end_ns: 1_760_000_000_001_000_000,
        attributes: attrs_org,
        ..Span::default()
    };
    us_db.ingest_spans(vec![sp_org]).unwrap();
    us_mesh.sync_peer(&eu).unwrap();
    assert_eq!(
        count_query(&eu_db, "SELECT count() FROM spans WHERE name = 'chat_org'"),
        1
    );
    us_db
        .query(&format!("PURGE TRACE '{}'", tid_org.to_hex()))
        .unwrap();
    assert_eq!(
        count_query(&us_db, "SELECT count() FROM spans WHERE name = 'chat_org'"),
        0
    );
    us_mesh.sync_peer(&eu).unwrap();
    let after_purge_trace =
        count_query(&eu_db, "SELECT count() FROM spans WHERE name = 'chat_org'");

    // 1c. project_id = Global-SaaS and non-hex span ID 'call-1' with DELETE FROM spans.
    let (sid_call, raw_sid) = SpanId::parse_lossless("call-1");
    assert_eq!(raw_sid.as_deref(), Some("call-1"));
    let mut attrs_proj = BTreeMap::new();
    attrs_proj.insert(
        "project_id".to_string(),
        JsonValue::String("Global-SaaS".into()),
    );
    attrs_proj.insert(
        ATTR_RAW_SPAN_ID.to_string(),
        JsonValue::String("call-1".into()),
    );
    let sp_proj = Span {
        trace_id: TraceId::new_random(),
        span_id: sid_call,
        name: "chat".into(),
        start_ns: 1_760_000_000_000_000_000,
        end_ns: 1_760_000_000_001_000_000,
        attributes: attrs_proj,
        ..Span::default()
    };
    us_db.ingest_spans(vec![sp_proj]).unwrap();
    us_mesh.sync_peer(&eu).unwrap();
    assert_eq!(
        count_query(&eu_db, "SELECT count() FROM spans WHERE name = 'chat'"),
        1
    );
    us_db
        .query("DELETE FROM spans WHERE name = 'chat'")
        .unwrap();
    assert_eq!(
        count_query(&us_db, "SELECT count() FROM spans WHERE name = 'chat'"),
        0
    );
    us_mesh.sync_peer(&eu).unwrap();
    let after_delete_spans = count_query(&eu_db, "SELECT count() FROM spans WHERE name = 'chat'");

    us_db.detach_wan_mesh();
    eu_db.detach_wan_mesh();
    drop(_eu_mesh);
    drop(us_mesh);
    drop(eu_db);
    drop(us_db);
    let _ = fs::remove_dir_all(&dir);

    assert_eq!(
        (after_delete_user, after_purge_trace, after_delete_spans),
        (0, 0, 0),
        "region B must have 0 rows after erasing Global-SaaS via DELETE USER, PURGE TRACE, and DELETE FROM spans"
    );
}

/// With the same trace_id and span_id stored under Global-SaaS (alice) and global-saas (bob),
/// erasing alice in region A removes only alice in region B and keeps bob intact.
#[test]
fn test_wan_erasure_mixed_case_vs_lowercase_tenant_isolation() {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use trajectdb::cluster::geo_replication::RegionId;
    use trajectdb::model::ids::{SpanId, TraceId};
    use trajectdb::{DbConfig, Span, TrajectDb};

    let dir = make_temp_dir("wan_erasure_case_isolation");
    let us_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("us_db"))).unwrap());
    let TwoRegions {
        us_db,
        us_mesh,
        eu_db,
        _eu_mesh,
    } = two_region_meshes(&dir, us_db);
    let eu = RegionId::new("eu-west-1").unwrap();

    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let make = |tenant: &str, user: &str, name: &str| {
        let mut attrs = BTreeMap::new();
        attrs.insert("tenant_id".to_string(), JsonValue::String(tenant.into()));
        Span {
            trace_id: tid,
            span_id: sid,
            name: name.into(),
            user_id: user.into(),
            start_ns: 1_760_000_000_000_000_000,
            end_ns: 1_760_000_000_001_000_000,
            attributes: attrs,
            ..Span::default()
        }
    };

    us_db
        .ingest_spans(vec![
            make("Global-SaaS", "alice", "chat_alice"),
            make("global-saas", "bob", "chat_bob"),
        ])
        .unwrap();
    us_mesh.sync_peer(&eu).unwrap();
    assert_eq!(
        count_query(&eu_db, "SELECT count() FROM spans WHERE user_id = 'alice'"),
        1
    );
    assert_eq!(
        count_query(&eu_db, "SELECT count() FROM spans WHERE user_id = 'bob'"),
        1
    );

    us_db.query("DELETE USER 'alice'").unwrap();
    us_mesh.sync_peer(&eu).unwrap();
    let alice_in_b = count_query(&eu_db, "SELECT count() FROM spans WHERE user_id = 'alice'");
    let bob_in_b = count_query(&eu_db, "SELECT count() FROM spans WHERE user_id = 'bob'");

    us_db.detach_wan_mesh();
    eu_db.detach_wan_mesh();
    drop(_eu_mesh);
    drop(us_mesh);
    drop(eu_db);
    drop(us_db);
    let _ = fs::remove_dir_all(&dir);

    assert_eq!(
        (alice_in_b, bob_in_b),
        (0, 1),
        "in region B only bob's global-saas row must remain after DELETE USER 'alice'"
    );
}

/// Control: erasing a lowercase global-saas span in region A (before it syncs) must not delete an
/// already-replicated Global-SaaS span sharing the same trace_id and span_id in region B.
#[test]
fn test_wan_erasure_lowercase_span_delete_does_not_match_mixed_case() {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use trajectdb::cluster::geo_replication::RegionId;
    use trajectdb::model::ids::{SpanId, TraceId};
    use trajectdb::{DbConfig, Span, TrajectDb};

    let dir = make_temp_dir("wan_erasure_case_control");
    let us_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("us_db"))).unwrap());
    let TwoRegions {
        us_db,
        us_mesh,
        eu_db,
        _eu_mesh,
    } = two_region_meshes(&dir, us_db);
    let eu = RegionId::new("eu-west-1").unwrap();

    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let make = |tenant: &str, user: &str, name: &str| {
        let mut attrs = BTreeMap::new();
        attrs.insert("tenant_id".to_string(), JsonValue::String(tenant.into()));
        Span {
            trace_id: tid,
            span_id: sid,
            name: name.into(),
            user_id: user.into(),
            start_ns: 1_760_000_000_000_000_000,
            end_ns: 1_760_000_000_001_000_000,
            attributes: attrs,
            ..Span::default()
        }
    };

    us_db
        .ingest_spans(vec![make("Global-SaaS", "alice", "chat_alice")])
        .unwrap();
    us_mesh.sync_peer(&eu).unwrap();
    assert_eq!(
        count_query(&eu_db, "SELECT count() FROM spans WHERE user_id = 'alice'"),
        1
    );

    us_db
        .ingest_spans(vec![make("global-saas", "bob", "chat_bob")])
        .unwrap();
    us_db.query("DELETE USER 'bob'").unwrap();
    us_mesh.sync_peer(&eu).unwrap();
    let alice_in_b = count_query(&eu_db, "SELECT count() FROM spans WHERE user_id = 'alice'");
    let bob_in_b = count_query(&eu_db, "SELECT count() FROM spans WHERE user_id = 'bob'");

    us_db.detach_wan_mesh();
    eu_db.detach_wan_mesh();
    drop(_eu_mesh);
    drop(us_mesh);
    drop(eu_db);
    drop(us_db);
    let _ = fs::remove_dir_all(&dir);

    assert_eq!(
        (alice_in_b, bob_in_b),
        (1, 0),
        "alice's Global-SaaS row must stay in region B when global-saas bob is erased"
    );
}
