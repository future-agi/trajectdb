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
    eu_mesh: std::sync::Arc<trajectdb::cluster::geo_replication::WanReplicationMesh>,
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
        eu_mesh,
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
        eu_mesh: _eu_mesh,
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
        eu_mesh: _eu_mesh,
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

#[test]
fn test_wan_delete_user_and_part_in_one_sync_keeps_deleted_fields_empty() {
    use std::sync::Arc;
    use trajectdb::cluster::geo_replication::RegionId;
    use trajectdb::{DbConfig, Span, TrajectDb};

    let dir = make_temp_dir("wan_del_user_and_part");
    let us_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("us_db"))).unwrap());
    let TwoRegions {
        us_db,
        us_mesh,
        eu_db,
        eu_mesh: _eu_mesh,
    } = two_region_meshes(&dir, us_db);
    let eu = RegionId::new("eu-west-1").unwrap();

    let tid = "4bf92f3577b34da6a3ce929d0e0e4736";
    let sid = "00f067aa0ba902b7";
    let q = format!("SELECT name, user_id, output_text FROM spans WHERE span_id = '{sid}'");

    let v = Span::from_json(
        &trajectdb::codec::json::parse(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"chat","user_id":"alice","attributes":{{"tenant_id":"global-saas"}},"_version":1}}"#
        ))
        .unwrap(),
    )
    .unwrap();
    us_db.ingest_spans_lww(vec![v]).unwrap();
    us_mesh.sync_peer(&eu).expect("sync V to region B");

    let before_b = eu_db.query(&q).unwrap();
    assert_eq!(before_b.rows.len(), 1, "V must be visible in region B");
    assert_eq!(before_b.rows[0][0].as_str(), Some("chat"));
    assert_eq!(before_b.rows[0][1].as_str(), Some("alice"));

    us_db.query("DELETE USER 'alice'").unwrap();
    let p = Span::from_json(
        &trajectdb::codec::json::parse(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"4","attributes":{{"tenant_id":"global-saas"}},"_version":3,"is_deleted":false}}"#
        ))
        .unwrap(),
    )
    .unwrap();
    us_db.ingest_spans_lww(vec![p]).unwrap();

    us_mesh
        .sync_peer(&eu)
        .expect("sync DELETE USER and part in one pass");

    for (region, db) in [("us-east-1", &us_db), ("eu-west-1", &eu_db)] {
        let res = db.query(&q).unwrap();
        assert_eq!(res.rows.len(), 1, "{region}: expected 1 row, got {:?}", res.rows);
        assert_eq!(res.rows[0][0].as_str(), Some(""), "{region}: name");
        assert_eq!(res.rows[0][1].as_str(), Some(""), "{region}: user_id");
        assert_eq!(res.rows[0][2].as_str(), Some("4"), "{region}: output_text");
    }

    drop(_eu_mesh);
    drop(us_mesh);
    drop(eu_db);
    drop(us_db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_wan_partial_span_merge_long_values_complete_in_both_regions() {
    use std::sync::Arc;
    use trajectdb::cluster::geo_replication::RegionId;
    use trajectdb::codec::json;
    use trajectdb::{DbConfig, Span, TrajectDb};

    let dir = make_temp_dir("wan_partial_long_values");
    let us_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("us_db"))).unwrap());
    let TwoRegions {
        us_db,
        us_mesh,
        eu_db,
        eu_mesh: _eu_mesh,
    } = two_region_meshes(&dir, us_db);
    let eu = RegionId::new("eu-west-1").unwrap();

    let tid = "4bf92f3577b34da6a3ce929d0e0e4736";
    let sid = "00f067aa0ba902b7";
    let long_a = "a".repeat(3_000);
    let long_b = "b".repeat(3_000);
    let long_c = "c".repeat(3_000);

    let parse = |raw: &str| Span::from_json(&json::parse(raw).unwrap()).unwrap();
    let part1 = parse(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"chat","start_ns":1760000000000000000,"input":"{long_a}","attributes":{{"tenant_id":"global-saas","p":"{long_b}","doc":{{"body":"{long_c}"}}}}}}"#
    ));
    let part2 = parse(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"4","status":"OK","end_ns":1760000001000000000,"attributes":{{"tenant_id":"global-saas"}}}}"#
    ));
    let part3 = parse(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","cost_usd":0.1,"attributes":{{"tenant_id":"global-saas"}}}}"#
    ));

    for (idx, part) in [part1, part2, part3].into_iter().enumerate() {
        us_db
            .ingest_spans_dedup_as_role(vec![part], None)
            .unwrap_or_else(|e| panic!("ingest part {} failed: {e:?}", idx + 1));
        us_mesh
            .sync_peer(&eu)
            .unwrap_or_else(|e| panic!("sync part {} to eu-west-1 failed: {e:?}", idx + 1));
    }

    for (region, db) in [("us-east-1", &us_db), ("eu-west-1", &eu_db)] {
        let rows = db
            .query(&format!(
                "SELECT name, output_text, status, start_ns, end_ns, cost_usd, \
                 attributes->'input', attributes->'p' \
                 FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
            ))
            .unwrap()
            .rows;
        assert_eq!(rows.len(), 1, "{region}: expected 1 row");
        assert_eq!(rows[0][0].as_str(), Some("chat"), "{region}: name");
        assert_eq!(rows[0][1].as_str(), Some("4"), "{region}: output_text");
        assert_eq!(rows[0][2].as_str(), Some("OK"), "{region}: status");
        assert_eq!(rows[0][3].as_i64(), Some(1_760_000_000_000_000_000), "{region}: start_ns");
        assert_eq!(rows[0][4].as_i64(), Some(1_760_000_001_000_000_000), "{region}: end_ns");
        let cost = rows[0][5].as_f64().unwrap();
        assert!((cost - 0.1).abs() < 1e-9, "{region}: cost_usd={cost}");
        assert_eq!(rows[0][6].as_str(), Some(long_a.as_str()), "{region}: input");
        assert_eq!(rows[0][7].as_str(), Some(long_b.as_str()), "{region}: p");

        let hydrated = db.get_trace_spans_hydrated_by_str(tid).unwrap();
        assert_eq!(hydrated.len(), 1, "{region}: hydrated count");
        let sp = &hydrated[0];
        assert_eq!(
            sp.attributes.get("input").and_then(|v| v.as_str()),
            Some(long_a.as_str()),
            "{region}: hydrated input"
        );
        assert_eq!(
            sp.attributes.get("p").and_then(|v| v.as_str()),
            Some(long_b.as_str()),
            "{region}: hydrated p"
        );
        assert_eq!(
            sp.attributes
                .get("doc")
                .and_then(|v| v.get("body"))
                .and_then(|v| v.as_str()),
            Some(long_c.as_str()),
            "{region}: hydrated doc.body"
        );
        assert!(
            !sp.to_json().to_canonical_string().contains("__tdb_cdc__"),
            "{region}: must contain no __tdb_cdc__ pointers"
        );
    }

    drop(_eu_mesh);
    drop(us_mesh);
    drop(eu_db);
    drop(us_db);
    let _ = fs::remove_dir_all(&dir);
}


fn now_unix_nanos_i64() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as i64
}

fn parse_span_json(raw: &str) -> trajectdb::Span {
    trajectdb::Span::from_json(&json::parse(raw).unwrap()).unwrap()
}

fn strip_wan_replication_attrs(val: &mut JsonValue) {
    if let JsonValue::Object(map) = val
        && let Some(JsonValue::Object(attrs)) = map.get_mut("attributes")
    {
        attrs.retain(|k, _| {
            k != "_version" && k != "_peerdb_version" && !k.starts_with("_geo_")
        });
        if attrs.is_empty() {
            map.remove("attributes");
        }
    }
}

fn assert_hydrated_spans_equal(
    us_db: &trajectdb::TrajectDb,
    eu_db: &trajectdb::TrajectDb,
    tid: &trajectdb::model::ids::TraceId,
    ctx: &str,
) -> (trajectdb::Span, trajectdb::Span) {
    let us_spans = us_db.get_trace_spans_hydrated(tid).unwrap();
    let eu_spans = eu_db.get_trace_spans_hydrated(tid).unwrap();
    assert_eq!(us_spans.len(), 1, "{ctx}: expected 1 span in us-east-1");
    assert_eq!(eu_spans.len(), 1, "{ctx}: expected 1 span in eu-west-1");
    let us = us_spans.into_iter().next().unwrap();
    let eu = eu_spans.into_iter().next().unwrap();

    assert_eq!(us.trace_id, eu.trace_id, "{ctx}: trace_id");
    assert_eq!(us.span_id, eu.span_id, "{ctx}: span_id");
    assert_eq!(us.parent_span_id, eu.parent_span_id, "{ctx}: parent_span_id");
    assert_eq!(us.session_id, eu.session_id, "{ctx}: session_id");
    assert_eq!(us.conversation_id, eu.conversation_id, "{ctx}: conversation_id");
    assert_eq!(us.user_id, eu.user_id, "{ctx}: user_id");
    assert_eq!(us.agent_name, eu.agent_name, "{ctx}: agent_name");
    assert_eq!(us.agent_version, eu.agent_version, "{ctx}: agent_version");
    assert_eq!(us.generation_id, eu.generation_id, "{ctx}: generation_id");
    assert_eq!(us.rollout_group_id, eu.rollout_group_id, "{ctx}: rollout_group_id");
    assert_eq!(us.embodiment_id, eu.embodiment_id, "{ctx}: embodiment_id");
    assert_eq!(us.name, eu.name, "{ctx}: name");
    assert_eq!(us.operation_name, eu.operation_name, "{ctx}: operation_name");
    assert_eq!(us.kind, eu.kind, "{ctx}: kind");
    assert_eq!(us.provider, eu.provider, "{ctx}: provider");
    assert_eq!(us.model, eu.model, "{ctx}: model");
    assert_eq!(us.start_ns, eu.start_ns, "{ctx}: start_ns");
    assert_eq!(us.end_ns, eu.end_ns, "{ctx}: end_ns");
    assert_eq!(us.status, eu.status, "{ctx}: status");
    assert_eq!(us.status_message, eu.status_message, "{ctx}: status_message");
    assert_eq!(us.finish_reason, eu.finish_reason, "{ctx}: finish_reason");
    assert_eq!(us.input_tokens, eu.input_tokens, "{ctx}: input_tokens");
    assert_eq!(us.output_tokens, eu.output_tokens, "{ctx}: output_tokens");
    assert_eq!(us.cache_read_tokens, eu.cache_read_tokens, "{ctx}: cache_read_tokens");
    assert_eq!(us.cache_write_tokens, eu.cache_write_tokens, "{ctx}: cache_write_tokens");
    assert_eq!(us.reasoning_tokens, eu.reasoning_tokens, "{ctx}: reasoning_tokens");
    assert!(
        (us.cost_usd - eu.cost_usd).abs() < 1e-12,
        "{ctx}: cost_usd mismatch us={} eu={}",
        us.cost_usd,
        eu.cost_usd
    );
    assert_eq!(us.step_index, eu.step_index, "{ctx}: step_index");
    assert_eq!(us.tool_name, eu.tool_name, "{ctx}: tool_name");
    assert_eq!(us.mcp_method, eu.mcp_method, "{ctx}: mcp_method");
    assert_eq!(us.mcp_resource_uri, eu.mcp_resource_uri, "{ctx}: mcp_resource_uri");
    assert_eq!(us.context_dag_head, eu.context_dag_head, "{ctx}: context_dag_head");
    assert_eq!(us.context_depth, eu.context_depth, "{ctx}: context_depth");
    assert_eq!(us.output_blob_ref, eu.output_blob_ref, "{ctx}: output_blob_ref");
    assert_eq!(us.tool_args_ref, eu.tool_args_ref, "{ctx}: tool_args_ref");
    assert_eq!(us.tool_result_ref, eu.tool_result_ref, "{ctx}: tool_result_ref");
    let us_msgs: Vec<_> = us.input_messages.iter().map(|m| m.to_json()).collect();
    let eu_msgs: Vec<_> = eu.input_messages.iter().map(|m| m.to_json()).collect();
    assert_eq!(us_msgs, eu_msgs, "{ctx}: input_messages");
    assert_eq!(us.output_text, eu.output_text, "{ctx}: output_text");
    assert_eq!(us.tool_args, eu.tool_args, "{ctx}: tool_args");
    assert_eq!(us.tool_result, eu.tool_result, "{ctx}: tool_result");
    assert_eq!(us.experiment_id, eu.experiment_id, "{ctx}: experiment_id");
    assert_eq!(us.dataset_item_id, eu.dataset_item_id, "{ctx}: dataset_item_id");
    assert_eq!(us.forked_from_trace, eu.forked_from_trace, "{ctx}: forked_from_trace");
    assert_eq!(us.forked_from_step, eu.forked_from_step, "{ctx}: forked_from_step");
    assert_eq!(us.tags, eu.tags, "{ctx}: tags");
    assert_eq!(us.events, eu.events, "{ctx}: events");

    let mut us_json = us.to_json();
    let mut eu_json = eu.to_json();
    assert!(
        !us_json.to_canonical_string().contains("__tdb_cdc__"),
        "{ctx}: us-east-1 must contain no __tdb_cdc__ pointers"
    );
    assert!(
        !eu_json.to_canonical_string().contains("__tdb_cdc__"),
        "{ctx}: eu-west-1 must contain no __tdb_cdc__ pointers"
    );
    strip_wan_replication_attrs(&mut us_json);
    strip_wan_replication_attrs(&mut eu_json);
    assert_eq!(
        us_json.to_canonical_string(),
        eu_json.to_canonical_string(),
        "{ctx}: normalized span JSON must match across regions"
    );
    (us, eu)
}

fn assert_expected_three_part_texts(span: &trajectdb::Span, ctx: &str) {
    assert_eq!(span.name, "chat", "{ctx}: name");
    assert_eq!(span.start_ns, 1_760_000_000_000_000_000, "{ctx}: start_ns");
    assert_eq!(span.end_ns, 1_760_000_001_000_000_000, "{ctx}: end_ns");
    assert_eq!(span.status, trajectdb::SpanStatus::Ok, "{ctx}: status");
    assert!((span.cost_usd - 0.001).abs() < 1e-12, "{ctx}: cost_usd");
    assert_eq!(span.input_messages.len(), 1, "{ctx}: input_messages len");
    assert_eq!(span.input_messages[0].role, "user", "{ctx}: input_messages[0].role");
    assert_eq!(
        span.input_messages[0].content, "What is 2+2?",
        "{ctx}: input_messages[0].content"
    );
    assert_eq!(span.output_text, "4", "{ctx}: output_text");
    assert_eq!(span.tool_args, r#"{"expr":"2+2"}"#, "{ctx}: tool_args");
    assert_eq!(span.tool_result, "4", "{ctx}: tool_result");
}

#[allow(clippy::too_many_arguments)]
fn send_three_parts_to_us(
    us_db: &trajectdb::TrajectDb,
    us_mesh: &trajectdb::cluster::geo_replication::WanReplicationMesh,
    eu_db: &trajectdb::TrajectDb,
    eu: &trajectdb::cluster::geo_replication::RegionId,
    tid_str: &str,
    sid_str: &str,
    extra_part1_attr: Option<(&str, &str)>,
    flush_eu_after_each: bool,
    inspect_third_outbound: bool,
) {
    use trajectdb::cluster::geo_replication::decode_wan_frame;
    use trajectdb::model::span::PartialSpanMask;
    use trajectdb::Span;

    let extra_attr = match extra_part1_attr {
        Some((k, v)) => format!(r#","{k}":"{v}""#),
        None => String::new(),
    };
    let part1 = parse_span_json(&format!(
        r#"{{"trace_id":"{tid_str}","span_id":"{sid_str}","name":"chat","start_ns":1760000000000000000,"input_messages":[{{"role":"user","content":"What is 2+2?"}}],"tool_args":"{{\"expr\":\"2+2\"}}","tool_result":"4","attributes":{{"tenant_id":"global-saas"{extra_attr}}}}}"#
    ));
    let part2 = parse_span_json(&format!(
        r#"{{"trace_id":"{tid_str}","span_id":"{sid_str}","output":"4","status":"OK","end_ns":1760000001000000000,"attributes":{{"tenant_id":"global-saas"}}}}"#
    ));
    let part3 = parse_span_json(&format!(
        r#"{{"trace_id":"{tid_str}","span_id":"{sid_str}","cost_usd":0.001,"attributes":{{"tenant_id":"global-saas"}}}}"#
    ));

    us_db.ingest_spans_dedup_as_role(vec![part1], None).unwrap();
    us_mesh.sync_peer(eu).unwrap();
    if flush_eu_after_each {
        eu_db.flush().unwrap();
    }

    us_db.ingest_spans_dedup_as_role(vec![part2], None).unwrap();
    us_mesh.sync_peer(eu).unwrap();
    if flush_eu_after_each {
        eu_db.flush().unwrap();
    }

    us_db.ingest_spans_dedup_as_role(vec![part3], None).unwrap();
    if inspect_third_outbound {
        us_mesh.stream().enqueue_batches_for_peer(eu, false).unwrap();
        let batch = us_mesh
            .stream()
            .peek_pending_batch(eu)
            .unwrap()
            .expect("expected third outbound batch queued for eu-west-1");
        let (_, payload) = decode_wan_frame(&batch.wire_frame, None, false).unwrap();
        let parsed = json::parse(std::str::from_utf8(&payload).unwrap()).unwrap();
        let records = parsed.get("records").and_then(|v| v.as_array()).unwrap();
        assert_eq!(records.len(), 1, "expected 1 record in third outbound batch");
        let span_json = records[0]
            .get("span")
            .expect("third outbound record must carry span");
        assert!(
            span_json.get("input_messages").is_none(),
            "third outbound record must not carry input_messages"
        );
        assert!(
            span_json.get("output_text").is_none() && span_json.get("output").is_none(),
            "third outbound record must not carry output"
        );
        assert!(
            span_json.get("tool_args").is_none(),
            "third outbound record must not carry tool_args"
        );
        assert!(
            span_json.get("tool_result").is_none(),
            "third outbound record must not carry tool_result"
        );
        let wire_span = Span::from_internal_json(span_json).unwrap();
        assert!(wire_span.input_messages.is_empty());
        assert!(wire_span.output_text.is_empty());
        assert!(wire_span.tool_args.is_empty());
        assert!(wire_span.tool_result.is_empty());
        let mask = wire_span
            .partial_mask()
            .expect("third outbound record must carry a partial mask");
        assert!(!mask.has(PartialSpanMask::BIT_INPUT));
        assert!(!mask.has(PartialSpanMask::BIT_OUTPUT_TEXT));
        assert!(!mask.has(PartialSpanMask::BIT_TOOL_ARGS));
        assert!(!mask.has(PartialSpanMask::BIT_TOOL_RESULT));
    }
    us_mesh.sync_peer(eu).unwrap();
    if flush_eu_after_each {
        eu_db.flush().unwrap();
    }
}

#[test]
fn test_wan_partial_span_merge_preserves_texts_across_regions() {
    use std::sync::Arc;
    use trajectdb::cluster::geo_replication::RegionId;
    use trajectdb::model::ids::TraceId;
    use trajectdb::{DbConfig, TrajectDb};

    let tid_str = "4bf92f3577b34da6a3ce929d0e0e4736";
    let sid_str = "00f067aa0ba902b7";
    let tid = TraceId::parse_flexible(tid_str).unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();

    // Case 1a: three parts with tool_args & tool_result in part 1 -> all fields equal in both regions.
    {
        let dir = make_temp_dir("wan_partial_texts_basic");
        let us_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("us_db"))).unwrap());
        let TwoRegions {
            us_db,
            us_mesh,
            eu_db,
            eu_mesh,
        } = two_region_meshes(&dir, us_db);

        send_three_parts_to_us(
            &us_db, &us_mesh, &eu_db, &eu, tid_str, sid_str, None, false, false,
        );
        let (us_sp, eu_sp) = assert_hydrated_spans_equal(&us_db, &eu_db, &tid, "basic");
        assert_expected_three_part_texts(&us_sp, "basic us-east-1");
        assert_expected_three_part_texts(&eu_sp, "basic eu-west-1");

        eu_mesh.shutdown();
        us_mesh.shutdown();
        let _ = eu_db.detach_wan_mesh();
        let _ = us_db.detach_wan_mesh();
        drop(eu_mesh);
        drop(us_mesh);
        drop(eu_db);
        drop(us_db);
        let _ = fs::remove_dir_all(&dir);
    }

    // Case 1b: repeat with flush in region 2, VACUUM, and reopen.
    {
        let dir = make_temp_dir("wan_partial_texts_vacuum_reopen");
        let us_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("us_db"))).unwrap());
        let TwoRegions {
            us_db,
            us_mesh,
            eu_db,
            eu_mesh,
        } = two_region_meshes(&dir, us_db);

        send_three_parts_to_us(
            &us_db, &us_mesh, &eu_db, &eu, tid_str, sid_str, None, true, false,
        );
        eu_db.flush().unwrap();
        eu_db.vacuum().unwrap();

        eu_mesh.shutdown();
        us_mesh.shutdown();
        let _ = eu_db.detach_wan_mesh();
        let _ = us_db.detach_wan_mesh();
        drop(eu_mesh);
        drop(us_mesh);
        drop(eu_db);
        let eu_reopened = TrajectDb::open(DbConfig::new(dir.join("eu_db"))).unwrap();
        let (us_sp, eu_sp) =
            assert_hydrated_spans_equal(&us_db, &eu_reopened, &tid, "vacuum+reopen");
        assert_expected_three_part_texts(&us_sp, "vacuum+reopen us-east-1");
        assert_expected_three_part_texts(&eu_sp, "vacuum+reopen eu-west-1");

        drop(eu_reopened);
        drop(us_db);
        let _ = fs::remove_dir_all(&dir);
    }

    // Case 1c: repeat with a 3,000-byte attribute in part 1 and inspect the 3rd outbound record.
    {
        let dir = make_temp_dir("wan_partial_texts_long_attr");
        let us_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("us_db"))).unwrap());
        let TwoRegions {
            us_db,
            us_mesh,
            eu_db,
            eu_mesh,
        } = two_region_meshes(&dir, us_db);

        let long_attr = "x".repeat(3_000);
        send_three_parts_to_us(
            &us_db,
            &us_mesh,
            &eu_db,
            &eu,
            tid_str,
            sid_str,
            Some(("note", long_attr.as_str())),
            false,
            true,
        );
        let (us_sp, eu_sp) = assert_hydrated_spans_equal(&us_db, &eu_db, &tid, "long-attr");
        assert_expected_three_part_texts(&us_sp, "long-attr us-east-1");
        assert_expected_three_part_texts(&eu_sp, "long-attr eu-west-1");
        assert_eq!(
            eu_sp.attributes.get("note").and_then(|v| v.as_str()),
            Some(long_attr.as_str()),
            "long-attr eu-west-1 note attribute"
        );

        eu_mesh.shutdown();
        us_mesh.shutdown();
        let _ = eu_db.detach_wan_mesh();
        let _ = us_db.detach_wan_mesh();
        drop(eu_mesh);
        drop(us_mesh);
        drop(eu_db);
        drop(us_db);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn test_wan_maskless_span_followed_by_partial_cost_keeps_texts_in_second_region() {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use trajectdb::cluster::geo_replication::RegionId;
    use trajectdb::model::ids::{SpanId, TraceId};
    use trajectdb::model::span::ChatMessage;
    use trajectdb::{DbConfig, Span, TrajectDb};

    let dir = make_temp_dir("wan_maskless_then_cost");
    let us_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("us_db"))).unwrap());
    let TwoRegions {
        us_db,
        us_mesh,
        eu_db,
        eu_mesh,
    } = two_region_meshes(&dir, us_db);
    let eu = RegionId::new("eu-west-1").unwrap();

    let tid_str = "4bf92f3577b34da6a3ce929d0e0e4736";
    let sid_str = "00f067aa0ba902b7";
    let tid = TraceId::parse_flexible(tid_str).unwrap();
    let sid = SpanId::parse_flexible(sid_str).unwrap();

    let mut attrs = BTreeMap::new();
    attrs.insert("tenant_id".to_string(), JsonValue::String("global-saas".into()));
    let part1 = Span {
        trace_id: tid,
        span_id: sid,
        name: "chat".into(),
        start_ns: 1_760_000_000_000_000_000,
        end_ns: 1_760_000_001_000_000_000,
        status: trajectdb::SpanStatus::Ok,
        input_messages: vec![ChatMessage::new("user", "What is 2+2?")],
        output_text: "4".into(),
        tool_args: r#"{"expr":"2+2"}"#.into(),
        tool_result: "4".into(),
        attributes: attrs,
        ..Span::default()
    };
    assert!(
        part1.partial_mask().is_none(),
        "part 1 must have no partial mask (like OTLP)"
    );

    us_db.ingest_spans_dedup_as_role(vec![part1], None).unwrap();
    us_mesh.sync_peer(&eu).unwrap();

    let part2 = parse_span_json(&format!(
        r#"{{"trace_id":"{tid_str}","span_id":"{sid_str}","cost_usd":0.1,"attributes":{{"tenant_id":"global-saas"}}}}"#
    ));
    us_db.ingest_spans_dedup_as_role(vec![part2], None).unwrap();
    us_mesh.sync_peer(&eu).unwrap();

    let (_, eu_sp) = assert_hydrated_spans_equal(&us_db, &eu_db, &tid, "maskless+cost");
    assert_eq!(eu_sp.input_messages.len(), 1);
    assert_eq!(eu_sp.input_messages[0].content, "What is 2+2?");
    assert_eq!(eu_sp.output_text, "4");
    assert_eq!(eu_sp.tool_args, r#"{"expr":"2+2"}"#);
    assert_eq!(eu_sp.tool_result, "4");
    assert!((eu_sp.cost_usd - 0.1).abs() < 1e-12);

    eu_mesh.shutdown();
    us_mesh.shutdown();
    let _ = eu_db.detach_wan_mesh();
    let _ = us_db.detach_wan_mesh();
    drop(eu_mesh);
    drop(us_mesh);
    drop(eu_db);
    drop(us_db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_wan_partial_update_from_second_region_preserves_texts_in_first_region() {
    use std::sync::Arc;
    use trajectdb::cluster::geo_replication::RegionId;
    use trajectdb::model::ids::TraceId;
    use trajectdb::{DbConfig, TrajectDb};

    let dir = make_temp_dir("wan_second_region_tags_sync_back");
    let us_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("us_db"))).unwrap());
    let TwoRegions {
        us_db,
        us_mesh,
        eu_db,
        eu_mesh,
    } = two_region_meshes(&dir, us_db);
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();

    let tid_str = "4bf92f3577b34da6a3ce929d0e0e4736";
    let sid_str = "00f067aa0ba902b7";
    let tid = TraceId::parse_flexible(tid_str).unwrap();

    send_three_parts_to_us(
        &us_db, &us_mesh, &eu_db, &eu, tid_str, sid_str, None, false, false,
    );

    let eu_stored_ver = eu_db.get_trace_spans_hydrated(&tid).unwrap()[0].lww_version() as i64;
    let ver = now_unix_nanos_i64().max(eu_stored_ver + 1);
    let tag_part = parse_span_json(&format!(
        r#"{{"trace_id":"{tid_str}","span_id":"{sid_str}","tags":["checked"],"attributes":{{"tenant_id":"global-saas","_version":{ver}}}}}"#
    ));
    eu_db
        .ingest_spans_dedup_as_role(vec![tag_part], None)
        .unwrap();
    eu_mesh.sync_peer(&us).unwrap();

    let (us_sp, eu_sp) = assert_hydrated_spans_equal(&us_db, &eu_db, &tid, "tags-sync-back");
    assert_expected_three_part_texts(&us_sp, "tags-sync-back us-east-1");
    assert_expected_three_part_texts(&eu_sp, "tags-sync-back eu-west-1");
    assert_eq!(us_sp.tags, vec!["checked".to_string()]);
    assert_eq!(eu_sp.tags, vec!["checked".to_string()]);

    eu_mesh.shutdown();
    us_mesh.shutdown();
    let _ = eu_db.detach_wan_mesh();
    let _ = us_db.detach_wan_mesh();
    drop(eu_mesh);
    drop(us_mesh);
    drop(eu_db);
    drop(us_db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_wan_explicit_empty_texts_clear_only_targeted_fields_in_both_regions() {
    use std::sync::Arc;
    use trajectdb::cluster::geo_replication::RegionId;
    use trajectdb::model::ids::TraceId;
    use trajectdb::{DbConfig, TrajectDb};

    let dir = make_temp_dir("wan_explicit_empty_texts");
    let us_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("us_db"))).unwrap());
    let TwoRegions {
        us_db,
        us_mesh,
        eu_db,
        eu_mesh,
    } = two_region_meshes(&dir, us_db);
    let eu = RegionId::new("eu-west-1").unwrap();

    let tid_str = "4bf92f3577b34da6a3ce929d0e0e4736";
    let sid_str = "00f067aa0ba902b7";
    let tid = TraceId::parse_flexible(tid_str).unwrap();

    let part1 = parse_span_json(&format!(
        r#"{{"trace_id":"{tid_str}","span_id":"{sid_str}","name":"chat","start_ns":1760000000000000000,"input_messages":[{{"role":"user","content":"What is 2+2?"}}],"output":"4","tool_args":"{{\"expr\":\"2+2\"}}","tool_result":"4","attributes":{{"tenant_id":"global-saas"}}}}"#
    ));
    let part2 = parse_span_json(&format!(
        r#"{{"trace_id":"{tid_str}","span_id":"{sid_str}","output":"","tool_args":"","attributes":{{"tenant_id":"global-saas"}}}}"#
    ));
    let part3 = parse_span_json(&format!(
        r#"{{"trace_id":"{tid_str}","span_id":"{sid_str}","cost_usd":0.001,"attributes":{{"tenant_id":"global-saas"}}}}"#
    ));

    for part in [part1, part2, part3] {
        us_db.ingest_spans_dedup_as_role(vec![part], None).unwrap();
        us_mesh.sync_peer(&eu).unwrap();
    }

    let (us_sp, eu_sp) = assert_hydrated_spans_equal(&us_db, &eu_db, &tid, "explicit-empty");
    for (region, sp) in [("us-east-1", &us_sp), ("eu-west-1", &eu_sp)] {
        assert!(sp.output_text.is_empty(), "{region}: output_text must be empty");
        assert!(sp.tool_args.is_empty(), "{region}: tool_args must be empty");
        assert_eq!(sp.input_messages.len(), 1, "{region}: input_messages len");
        assert_eq!(sp.input_messages[0].content, "What is 2+2?", "{region}: input_messages");
        assert_eq!(sp.tool_result, "4", "{region}: tool_result");
        assert!((sp.cost_usd - 0.001).abs() < 1e-12, "{region}: cost_usd");
    }

    eu_mesh.shutdown();
    us_mesh.shutdown();
    let _ = eu_db.detach_wan_mesh();
    let _ = us_db.detach_wan_mesh();
    drop(eu_mesh);
    drop(us_mesh);
    drop(eu_db);
    drop(us_db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_wan_repair_full_span_needs_higher_version_and_restores_second_region_texts() {
    use std::sync::Arc;
    use trajectdb::cluster::geo_replication::RegionId;
    use trajectdb::model::ids::TraceId;
    use trajectdb::{DbConfig, TrajectDb};

    let dir = make_temp_dir("wan_repair_full_span");
    let us_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("us_db"))).unwrap());
    let TwoRegions {
        us_db,
        us_mesh,
        eu_db,
        eu_mesh,
    } = two_region_meshes(&dir, us_db);
    let eu = RegionId::new("eu-west-1").unwrap();

    let tid_str = "4bf92f3577b34da6a3ce929d0e0e4736";
    let sid_str = "00f067aa0ba902b7";
    let tid = TraceId::parse_flexible(tid_str).unwrap();

    send_three_parts_to_us(
        &us_db, &us_mesh, &eu_db, &eu, tid_str, sid_str, None, false, false,
    );

    // Empty all texts in region 2 only (explicit empty values, current _version, no sync back).
    let eu_stored_ver = eu_db.get_trace_spans_hydrated(&tid).unwrap()[0].lww_version() as i64;
    let empty_ver = now_unix_nanos_i64().max(eu_stored_ver + 1);
    let clear_eu = parse_span_json(&format!(
        r#"{{"trace_id":"{tid_str}","span_id":"{sid_str}","input_messages":[],"output":"","tool_args":"","tool_result":"","attributes":{{"tenant_id":"global-saas","_version":{empty_ver}}}}}"#
    ));
    eu_db
        .ingest_spans_dedup_as_role(vec![clear_eu], None)
        .unwrap();
    let eu_cleared = &eu_db.get_trace_spans_hydrated(&tid).unwrap()[0];
    assert!(eu_cleared.input_messages.is_empty());
    assert!(eu_cleared.output_text.is_empty());
    assert!(eu_cleared.tool_args.is_empty());
    assert!(eu_cleared.tool_result.is_empty());

    // Send the full span to region 1 without _version: identical retry is skipped (no new record).
    let (_, next_before, _) = us_mesh.stream().outbound_log_stats().unwrap();
    let full_no_ver = parse_span_json(&format!(
        r#"{{"trace_id":"{tid_str}","span_id":"{sid_str}","name":"chat","start_ns":1760000000000000000,"end_ns":1760000001000000000,"status":"OK","cost_usd":0.001,"input_messages":[{{"role":"user","content":"What is 2+2?"}}],"output":"4","tool_args":"{{\"expr\":\"2+2\"}}","tool_result":"4","attributes":{{"tenant_id":"global-saas"}}}}"#
    ));
    us_db
        .ingest_spans_dedup_as_role(vec![full_no_ver], None)
        .unwrap();
    let (_, next_after_no_ver, _) = us_mesh.stream().outbound_log_stats().unwrap();
    assert_eq!(
        next_after_no_ver, next_before,
        "identical full span without _version must queue no new outbound record"
    );

    // Send the full span to region 1 with a current _version: region 2 recovers all texts.
    let repair_ver = now_unix_nanos_i64().max(empty_ver + 1);
    let full_with_ver = parse_span_json(&format!(
        r#"{{"trace_id":"{tid_str}","span_id":"{sid_str}","name":"chat","start_ns":1760000000000000000,"end_ns":1760000001000000000,"status":"OK","cost_usd":0.001,"input_messages":[{{"role":"user","content":"What is 2+2?"}}],"output":"4","tool_args":"{{\"expr\":\"2+2\"}}","tool_result":"4","attributes":{{"tenant_id":"global-saas","_version":{repair_ver}}}}}"#
    ));
    us_db
        .ingest_spans_dedup_as_role(vec![full_with_ver], None)
        .unwrap();
    let (_, next_after_ver, _) = us_mesh.stream().outbound_log_stats().unwrap();
    assert_eq!(
        next_after_ver,
        next_before + 1,
        "full span with higher _version must queue a new outbound record"
    );
    us_mesh.sync_peer(&eu).unwrap();

    let (us_sp, eu_sp) = assert_hydrated_spans_equal(&us_db, &eu_db, &tid, "repair");
    assert_expected_three_part_texts(&us_sp, "repair us-east-1");
    assert_expected_three_part_texts(&eu_sp, "repair eu-west-1");

    eu_mesh.shutdown();
    us_mesh.shutdown();
    let _ = eu_db.detach_wan_mesh();
    let _ = us_db.detach_wan_mesh();
    drop(eu_mesh);
    drop(us_mesh);
    drop(eu_db);
    drop(us_db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_wan_hydrated_span_edit_output_replicates_new_output() {
    use std::sync::Arc;
    use trajectdb::cluster::geo_replication::RegionId;
    use trajectdb::model::ids::TraceId;
    use trajectdb::{DbConfig, TrajectDb};

    let dir = make_temp_dir("wan_hydrated_edit_output");
    let us_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("us_db"))).unwrap());
    let TwoRegions {
        us_db,
        us_mesh,
        eu_db,
        eu_mesh,
    } = two_region_meshes(&dir, us_db);
    let eu = RegionId::new("eu-west-1").unwrap();

    let tid_str = "6bf92f3577b34da6a3ce929d0e0e4736";
    let sid_str = "22f067aa0ba902b7";
    let tid = TraceId::parse_flexible(tid_str).unwrap();

    send_three_parts_to_us(
        &us_db, &us_mesh, &eu_db, &eu, tid_str, sid_str, None, false, false,
    );

    // Read the span hydrated (both inline texts and storage pointers are set),
    // update output_text, raise _version, and write it back to region 1.
    let mut hydrated = us_db.get_trace_spans_hydrated(&tid).unwrap().pop().unwrap();
    assert!(hydrated.context_dag_head.is_some(), "hydrated span must carry context_dag_head");
    assert!(hydrated.output_blob_ref.is_some(), "hydrated span must carry output_blob_ref");
    assert!(hydrated.tool_args_ref.is_some(), "hydrated span must carry tool_args_ref");
    assert!(hydrated.tool_result_ref.is_some(), "hydrated span must carry tool_result_ref");
    assert_expected_three_part_texts(&hydrated, "hydrated before edit");

    let eu_ver = eu_db.get_trace_spans_hydrated(&tid).unwrap()[0].lww_version() as i64;
    let next_ver = now_unix_nanos_i64()
        .max(eu_ver + 1)
        .max(hydrated.lww_version() as i64 + 1);
    hydrated.output_text = "updated-output-5".into();
    hydrated
        .attributes
        .insert("_version".into(), JsonValue::Int(next_ver));

    us_db
        .ingest_spans_dedup_as_role(vec![hydrated], None)
        .unwrap();
    us_mesh.sync_peer(&eu).unwrap();

    let (us_sp, eu_sp) = assert_hydrated_spans_equal(&us_db, &eu_db, &tid, "hydrated edit output");
    assert_eq!(us_sp.output_text, "updated-output-5", "us-east-1 output_text");
    assert_eq!(eu_sp.output_text, "updated-output-5", "eu-west-1 output_text");
    assert_eq!(eu_sp.input_messages.len(), 1);
    assert_eq!(eu_sp.input_messages[0].content, "What is 2+2?");
    assert_eq!(eu_sp.tool_args, r#"{"expr":"2+2"}"#);
    assert_eq!(eu_sp.tool_result, "4");

    eu_mesh.shutdown();
    us_mesh.shutdown();
    let _ = eu_db.detach_wan_mesh();
    let _ = us_db.detach_wan_mesh();
    drop(eu_mesh);
    drop(us_mesh);
    drop(eu_db);
    drop(us_db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_wan_hydrated_span_new_span_id_replicates_all_four_texts() {
    use std::sync::Arc;
    use trajectdb::cluster::geo_replication::RegionId;
    use trajectdb::model::ids::{SpanId, TraceId};
    use trajectdb::{DbConfig, TrajectDb};

    let dir = make_temp_dir("wan_hydrated_new_span_id");
    let us_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("us_db"))).unwrap());
    let TwoRegions {
        us_db,
        us_mesh,
        eu_db,
        eu_mesh,
    } = two_region_meshes(&dir, us_db);
    let eu = RegionId::new("eu-west-1").unwrap();

    let tid_str = "7bf92f3577b34da6a3ce929d0e0e4736";
    let sid_str = "33f067aa0ba902b7";
    let tid = TraceId::parse_flexible(tid_str).unwrap();

    send_three_parts_to_us(
        &us_db, &us_mesh, &eu_db, &eu, tid_str, sid_str, None, false, false,
    );

    let hydrated = us_db.get_trace_spans_hydrated(&tid).unwrap().pop().unwrap();
    assert!(hydrated.context_dag_head.is_some());
    assert!(hydrated.output_blob_ref.is_some());
    assert!(hydrated.tool_args_ref.is_some());
    assert!(hydrated.tool_result_ref.is_some());

    // 1. Append path (ingest_spans) with a new trace_id and span_id.
    let tid_append = TraceId::parse_flexible("7bf92f3577b34da6a3ce929d0e0e4737").unwrap();
    let mut sp_append = hydrated.clone();
    sp_append.trace_id = tid_append;
    sp_append.span_id = SpanId::parse_flexible("33f067aa0ba902b8").unwrap();
    us_db.ingest_spans(vec![sp_append]).unwrap();
    us_mesh.sync_peer(&eu).unwrap();
    let (_, eu_append) =
        assert_hydrated_spans_equal(&us_db, &eu_db, &tid_append, "hydrated append new span_id");
    assert_expected_three_part_texts(&eu_append, "eu-west-1 append new span_id");

    // 2. Versioned path (ingest_spans_dedup_as_role) with a new trace_id and span_id.
    let tid_lww = TraceId::parse_flexible("7bf92f3577b34da6a3ce929d0e0e4738").unwrap();
    let mut sp_lww = hydrated.clone();
    sp_lww.trace_id = tid_lww;
    sp_lww.span_id = SpanId::parse_flexible("33f067aa0ba902b9").unwrap();
    us_db.ingest_spans_dedup_as_role(vec![sp_lww], None).unwrap();
    us_mesh.sync_peer(&eu).unwrap();
    let (_, eu_lww) =
        assert_hydrated_spans_equal(&us_db, &eu_db, &tid_lww, "hydrated versioned new span_id");
    assert_expected_three_part_texts(&eu_lww, "eu-west-1 versioned new span_id");

    // 3. Direct public enqueue_local_spans with a new trace_id and span_id.
    let tid_direct = TraceId::parse_flexible("7bf92f3577b34da6a3ce929d0e0e4739").unwrap();
    let mut sp_direct = hydrated;
    sp_direct.trace_id = tid_direct;
    sp_direct.span_id = SpanId::parse_flexible("33f067aa0ba902ba").unwrap();
    assert_eq!(us_mesh.enqueue_local_spans(&[sp_direct]).unwrap(), 1);
    us_mesh.sync_peer(&eu).unwrap();
    let eu_direct_spans = eu_db.get_trace_spans_hydrated(&tid_direct).unwrap();
    assert_eq!(
        eu_direct_spans.len(),
        1,
        "eu-west-1 direct enqueue_local_spans count"
    );
    assert_expected_three_part_texts(&eu_direct_spans[0], "eu-west-1 direct enqueue_local_spans");

    eu_mesh.shutdown();
    us_mesh.shutdown();
    let _ = eu_db.detach_wan_mesh();
    let _ = us_db.detach_wan_mesh();
    drop(eu_mesh);
    drop(us_mesh);
    drop(eu_db);
    drop(us_db);
    let _ = fs::remove_dir_all(&dir);
}


fn http_req_timeout(
    addr: &str,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    timeout: Duration,
) -> std::io::Result<(u16, Vec<u8>)> {
    let mut s = TcpStream::connect(addr)?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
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

fn edge_delta_push_json(delta: &trajectdb::edge::EdgeSyncDelta) -> JsonValue {
    let mut val = delta.to_json();
    if let JsonValue::Object(ref mut m) = val {
        m.insert("mode".into(), JsonValue::String("push".into()));
    }
    val
}

fn build_repeated_chunk_recipe(
    chunk_byte: u8,
    chunk_len: usize,
    repeat_count: usize,
) -> (String, String, String, Vec<JsonValue>) {
    use trajectdb::codec::base64::base64_encode;
    use trajectdb::crypto::blake3::{Blake3Hasher, hash as blake3_hash};
    use trajectdb::model::ids::Hash256;

    let chunk = vec![chunk_byte; chunk_len];
    let chunk_hash = Hash256(blake3_hash(&chunk)).to_hex();
    let chunk_b64 = base64_encode(&chunk);
    let mut hasher = Blake3Hasher::new();
    let mut part_hashes = Vec::with_capacity(repeat_count);
    for _ in 0..repeat_count {
        hasher.update(&chunk);
        part_hashes.push(JsonValue::String(chunk_hash.clone()));
    }
    let blob_hash = Hash256(hasher.finalize()).to_hex();
    (chunk_hash, chunk_b64, blob_hash, part_hashes)
}

fn build_edge_db_with_all_four_texts_and_large_output(
    trace_id: &str,
    span_id_all4: &str,
    span_id_big: &str,
) -> (trajectdb::edge::TrajectEdgeDb, String) {
    use std::collections::BTreeMap;
    use trajectdb::edge::{EdgeSpan, EdgeSpanMeta, TrajectEdgeDb};

    let mut edge = TrajectEdgeDb::new();
    let mut tenant_attrs = BTreeMap::new();
    tenant_attrs.insert("tenant_id".into(), JsonValue::String("global-saas".into()));

    edge.ingest_messages(
        trace_id,
        &[
            ("system".into(), "You are a helpful verifier.".into()),
            ("user".into(), "What is 2+2?".into()),
        ],
        EdgeSpanMeta {
            span_id: Some(span_id_all4.into()),
            name: Some("edge_all_four".into()),
            kind: Some("llm".into()),
            model: Some("gpt-5-mini".into()),
            tool_name: Some("calculator".into()),
            tool_args: Some(r#"{"expr":"2+2"}"#.into()),
            tool_result: Some("4".into()),
            status: Some("ok".into()),
            timestamp_ms: 1_765_000_000_000,
            latency_ms: 25.0,
            input_tokens: 20,
            output_tokens: 5,
            cost_usd: 0.002,
            output_text: Some("The answer is 4.".into()),
            attrs: tenant_attrs.clone(),
            ..Default::default()
        },
    )
    .unwrap();

    let big_output = (0..3_200)
        .map(|i| format!("edge-wan-large-output-line-{i:04}-payload;"))
        .collect::<String>();
    assert!(
        big_output.len() > 100 * 1024,
        "large output must exceed 100 KB"
    );
    edge.ingest_span(EdgeSpan {
        span_id: span_id_big.into(),
        trace_id: trace_id.into(),
        name: "edge_large_output".into(),
        kind: "llm".into(),
        model: Some("gpt-5-mini".into()),
        status: "ok".into(),
        timestamp_ms: 1_765_000_001_000,
        latency_ms: 40.0,
        output_text: Some(big_output.clone()),
        attrs: tenant_attrs,
        ..Default::default()
    })
    .unwrap();

    (edge, big_output)
}

#[test]
fn test_wan_edge_sync_delta_all_four_texts_and_preuploaded_chunks() {
    use std::collections::HashSet;
    use std::sync::Arc;
    use trajectdb::cluster::geo_replication::RegionId;
    use trajectdb::model::ids::TraceId;
    use trajectdb::server::http::spawn_server;
    use trajectdb::{DbConfig, TrajectDb};

    let dir = make_temp_dir("wan_edge_sync_all4");
    let us_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("us_db"))).unwrap());
    let TwoRegions {
        us_db,
        us_mesh,
        eu_db,
        eu_mesh,
    } = two_region_meshes(&dir, us_db);
    let eu = RegionId::new("eu-west-1").unwrap();
    let http = spawn_server(us_db.as_ref().clone(), "127.0.0.1:0", 2).unwrap();

    // Case 1a: Single push page from build_sync_delta with all four texts + >100 KB output.
    let tid1_str = "8bf92f3577b34da6a3ce929d0e0e4701";
    let (edge1, big1) = build_edge_db_with_all_four_texts_and_large_output(
        tid1_str,
        "44f067aa0ba90201",
        "44f067aa0ba90202",
    );
    let delta1 = edge1.build_sync_delta(&HashSet::new(), 0);
    assert!(
        !delta1.blobs.is_empty(),
        "delta must exercise multi-chunk FastCDC blob recipes"
    );
    let body1 = edge_delta_push_json(&delta1).to_canonical_string();
    let (st1, resp1) =
        http_req_timeout(&http.addr, "POST", "/api/v1/edge/sync", Some(body1.as_bytes()), Duration::from_secs(30))
            .unwrap();
    assert_eq!(st1, 200, "edge sync push 1 failed: {}", String::from_utf8_lossy(&resp1));
    us_mesh.sync_peer(&eu).unwrap();

    let tid1 = TraceId::parse_flexible(tid1_str).unwrap();
    let mut us_spans1 = us_db.get_trace_spans_hydrated(&tid1).unwrap();
    let mut eu_spans1 = eu_db.get_trace_spans_hydrated(&tid1).unwrap();
    us_spans1.sort_by_key(|s| s.span_id.to_hex());
    eu_spans1.sort_by_key(|s| s.span_id.to_hex());
    assert_eq!(us_spans1.len(), 2);
    assert_eq!(eu_spans1.len(), 2);
    for (u, e) in us_spans1.iter().zip(eu_spans1.iter()) {
        assert_eq!(u.input_messages, e.input_messages, "case 1a input_messages");
        assert_eq!(u.output_text, e.output_text, "case 1a output_text");
        assert_eq!(u.tool_args, e.tool_args, "case 1a tool_args");
        assert_eq!(u.tool_result, e.tool_result, "case 1a tool_result");
    }
    assert_eq!(eu_spans1[0].input_messages.len(), 2);
    assert_eq!(eu_spans1[0].input_messages[1].content, "What is 2+2?");
    assert_eq!(eu_spans1[0].output_text, "The answer is 4.");
    assert_eq!(eu_spans1[0].tool_args, r#"{"expr":"2+2"}"#);
    assert_eq!(eu_spans1[0].tool_result, "4");
    assert_eq!(eu_spans1[1].output_text, big1);

    // Case 1b: Chunks pushed first in an earlier push, then spans + recipes + merkle_nodes.
    let tid2_str = "8bf92f3577b34da6a3ce929d0e0e4702";
    let (edge2, big2) = build_edge_db_with_all_four_texts_and_large_output(
        tid2_str,
        "44f067aa0ba90211",
        "44f067aa0ba90212",
    );
    let delta2 = edge2.build_sync_delta(&HashSet::new(), 0);
    let full2 = edge_delta_push_json(&delta2);
    let mut chunks_only = std::collections::BTreeMap::new();
    chunks_only.insert("mode".into(), JsonValue::String("push".into()));
    chunks_only.insert("chunks".into(), full2.get("chunks").unwrap().clone());
    let chunks_body = JsonValue::Object(chunks_only).to_canonical_string();
    let (st_c, resp_c) = http_req_timeout(
        &http.addr,
        "POST",
        "/api/v1/edge/sync",
        Some(chunks_body.as_bytes()),
        Duration::from_secs(30),
    )
    .unwrap();
    assert_eq!(st_c, 200, "chunks-only push failed: {}", String::from_utf8_lossy(&resp_c));

    let mut spans_only = full2;
    if let JsonValue::Object(ref mut m) = spans_only {
        m.insert("chunks".into(), JsonValue::Array(Vec::new()));
    }
    let spans_body = spans_only.to_canonical_string();
    let (st_s, resp_s) = http_req_timeout(
        &http.addr,
        "POST",
        "/api/v1/edge/sync",
        Some(spans_body.as_bytes()),
        Duration::from_secs(30),
    )
    .unwrap();
    assert_eq!(st_s, 200, "spans-only push failed: {}", String::from_utf8_lossy(&resp_s));
    us_mesh.sync_peer(&eu).unwrap();

    let tid2 = TraceId::parse_flexible(tid2_str).unwrap();
    let mut us_spans2 = us_db.get_trace_spans_hydrated(&tid2).unwrap();
    let mut eu_spans2 = eu_db.get_trace_spans_hydrated(&tid2).unwrap();
    us_spans2.sort_by_key(|s| s.span_id.to_hex());
    eu_spans2.sort_by_key(|s| s.span_id.to_hex());
    assert_eq!(us_spans2.len(), 2);
    assert_eq!(eu_spans2.len(), 2);
    for (u, e) in us_spans2.iter().zip(eu_spans2.iter()) {
        assert_eq!(u.input_messages, e.input_messages, "case 1b input_messages");
        assert_eq!(u.output_text, e.output_text, "case 1b output_text");
        assert_eq!(u.tool_args, e.tool_args, "case 1b tool_args");
        assert_eq!(u.tool_result, e.tool_result, "case 1b tool_result");
    }
    assert_eq!(eu_spans2[0].input_messages.len(), 2);
    assert_eq!(eu_spans2[0].output_text, "The answer is 4.");
    assert_eq!(eu_spans2[0].tool_args, r#"{"expr":"2+2"}"#);
    assert_eq!(eu_spans2[0].tool_result, "4");
    assert_eq!(eu_spans2[1].output_text, big2);

    http.stop();
    eu_mesh.shutdown();
    us_mesh.shutdown();
    let _ = eu_db.detach_wan_mesh();
    let _ = us_db.detach_wan_mesh();
    drop(eu_mesh);
    drop(us_mesh);
    drop(eu_db);
    drop(us_db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_wan_edge_sync_output_blob_replaces_prior_empty_output() {
    use std::sync::Arc;
    use trajectdb::cluster::geo_replication::RegionId;
    use trajectdb::codec::base64::base64_encode;
    use trajectdb::crypto::blake3::hash as blake3_hash;
    use trajectdb::model::ids::{Hash256, TraceId};
    use trajectdb::server::http::spawn_server;
    use trajectdb::{DbConfig, TrajectDb};

    let dir = make_temp_dir("wan_edge_sync_empty_then_blob");
    let us_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("us_db"))).unwrap());
    let TwoRegions {
        us_db,
        us_mesh,
        eu_db,
        eu_mesh,
    } = two_region_meshes(&dir, us_db);
    let eu = RegionId::new("eu-west-1").unwrap();
    let http = spawn_server(us_db.as_ref().clone(), "127.0.0.1:0", 2).unwrap();

    let tid_str = "8bf92f3577b34da6a3ce929d0e0e4703";
    let sid_str = "44f067aa0ba90221";
    let tid = TraceId::parse_flexible(tid_str).unwrap();

    // First send `"output":""` so Region B holds an explicit empty output with BIT_OUTPUT_TEXT set.
    let p1 = format!(
        r#"{{"spans":[{{"trace_id":"{tid_str}","span_id":"{sid_str}","name":"chat","start_ns":1760000000000000000,"attributes":{{"tenant_id":"global-saas"}},"output":""}}]}}"#
    );
    let (st1, r1) = http_req_timeout(
        &http.addr,
        "POST",
        "/api/v1/spans?dedup_span_id=1",
        Some(p1.as_bytes()),
        Duration::from_secs(30),
    )
    .unwrap();
    assert_eq!(st1, 201, "part 1 failed: {}", String::from_utf8_lossy(&r1));
    us_mesh.sync_peer(&eu).unwrap();
    assert_eq!(eu_db.get_trace_spans_hydrated(&tid).unwrap()[0].output_text, "");

    // Then push with `output_blob`.
    let out_bytes = b"filled-from-edge-output-blob";
    let h_hex = Hash256(blake3_hash(out_bytes)).to_hex();
    let b64 = base64_encode(out_bytes);
    let push = format!(
        r#"{{"mode":"push","chunks":[{{"hash":"{h_hex}","data_b64":"{b64}"}}],"spans":[{{"trace_id":"{tid_str}","span_id":"{sid_str}","name":"chat","start_ns":1760000000000000000,"attributes":{{"tenant_id":"global-saas"}},"output_blob":"{h_hex}"}}]}}"#
    );
    let (st2, r2) = http_req_timeout(
        &http.addr,
        "POST",
        "/api/v1/edge/sync",
        Some(push.as_bytes()),
        Duration::from_secs(30),
    )
    .unwrap();
    assert_eq!(st2, 200, "edge push failed: {}", String::from_utf8_lossy(&r2));
    us_mesh.sync_peer(&eu).unwrap();

    let (us_sp, eu_sp) = assert_hydrated_spans_equal(&us_db, &eu_db, &tid, "empty then output_blob");
    assert_eq!(us_sp.output_text, "filled-from-edge-output-blob");
    assert_eq!(eu_sp.output_text, "filled-from-edge-output-blob");

    http.stop();
    eu_mesh.shutdown();
    us_mesh.shutdown();
    let _ = eu_db.detach_wan_mesh();
    let _ = us_db.detach_wan_mesh();
    drop(eu_mesh);
    drop(us_mesh);
    drop(eu_db);
    drop(us_db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_wan_edge_sync_output_blob_after_long_attribute_and_higher_version() {
    use std::sync::Arc;
    use trajectdb::cluster::geo_replication::RegionId;
    use trajectdb::codec::base64::base64_encode;
    use trajectdb::crypto::blake3::hash as blake3_hash;
    use trajectdb::model::ids::{Hash256, TraceId};
    use trajectdb::server::http::spawn_server;
    use trajectdb::{DbConfig, TrajectDb};

    let dir = make_temp_dir("wan_edge_sync_long_attr_ver");
    let us_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("us_db"))).unwrap());
    let TwoRegions {
        us_db,
        us_mesh,
        eu_db,
        eu_mesh,
    } = two_region_meshes(&dir, us_db);
    let eu = RegionId::new("eu-west-1").unwrap();
    let http = spawn_server(us_db.as_ref().clone(), "127.0.0.1:0", 2).unwrap();

    let tid_str = "8bf92f3577b34da6a3ce929d0e0e4704";
    let sid_str = "44f067aa0ba90231";
    let tid = TraceId::parse_flexible(tid_str).unwrap();
    let long_attr = "L".repeat(3_000);

    // Part 1: 3,000-byte attribute (plus an earlier prompt) with no output field.
    let p1 = format!(
        r#"{{"spans":[{{"trace_id":"{tid_str}","span_id":"{sid_str}","name":"chat","start_ns":1760000000000000000,"input_messages":[{{"role":"user","content":"keep me"}}],"attributes":{{"tenant_id":"global-saas","long_attr":"{long_attr}"}}}}]}}"#
    );
    let (st1, r1) = http_req_timeout(
        &http.addr,
        "POST",
        "/api/v1/spans?dedup_span_id=1",
        Some(p1.as_bytes()),
        Duration::from_secs(30),
    )
    .unwrap();
    assert_eq!(st1, 201, "part 1 failed: {}", String::from_utf8_lossy(&r1));
    us_mesh.sync_peer(&eu).unwrap();

    // Part 2: edge push with `output_blob` and a higher `_version`.
    let out_bytes = b"output-after-long-attr";
    let h_hex = Hash256(blake3_hash(out_bytes)).to_hex();
    let b64 = base64_encode(out_bytes);
    let hi_ver = now_unix_nanos_i64().max(1_000_000);
    let push = format!(
        r#"{{"mode":"push","chunks":[{{"hash":"{h_hex}","data_b64":"{b64}"}}],"spans":[{{"trace_id":"{tid_str}","span_id":"{sid_str}","attributes":{{"tenant_id":"global-saas","_version":{hi_ver}}},"output_blob":"{h_hex}"}}]}}"#
    );
    let (st2, r2) = http_req_timeout(
        &http.addr,
        "POST",
        "/api/v1/edge/sync",
        Some(push.as_bytes()),
        Duration::from_secs(30),
    )
    .unwrap();
    assert_eq!(st2, 200, "edge push failed: {}", String::from_utf8_lossy(&r2));
    // Inspect Part 2's outbound WAN batch before syncing to verify BIT_OUTPUT_TEXT is set with the
    // pushed output and Part 1's earlier prompt is omitted (BIT_INPUT cleared, input_messages empty).
    {
        use trajectdb::cluster::geo_replication::{WanRecordOp, WanWalRecord, decode_wan_frame};
        use trajectdb::model::span::PartialSpanMask;

        us_mesh.stream().enqueue_batches_for_peer(&eu, false).unwrap();
        let pending = us_mesh
            .stream()
            .peek_pending_batch(&eu)
            .unwrap()
            .expect("Part 2 pending WAN batch");
        let (_hdr, raw_payload) = decode_wan_frame(&pending.wire_frame, None, false).unwrap();
        let batch_json = json::parse(&String::from_utf8(raw_payload).unwrap()).unwrap();
        let recs = batch_json
            .get("records")
            .and_then(|v| v.as_array())
            .expect("pending WAN batch records");
        let p2_span = recs
            .iter()
            .filter_map(|item| WanWalRecord::from_json(item).ok())
            .find_map(|rec| match rec.op {
                WanRecordOp::SpanUpsert { span } if span.span_id.to_hex() == sid_str => Some(span),
                _ => None,
            })
            .expect("Part 2 SpanUpsert in pending WAN batch");
        assert_eq!(p2_span.output_text, "output-after-long-attr");
        assert!(
            p2_span.input_messages.is_empty(),
            "Part 1's earlier prompt must not be re-sent when only output_blob was pushed"
        );
        let mask = p2_span
            .partial_mask()
            .expect("Part 2 outbound span must carry partial mask");
        assert!(
            mask.has(PartialSpanMask::BIT_OUTPUT_TEXT),
            "Part 2 outbound span must mark BIT_OUTPUT_TEXT"
        );
        assert!(
            !mask.has(PartialSpanMask::BIT_INPUT),
            "Part 2 outbound span must leave BIT_INPUT cleared"
        );
    }
    us_mesh.sync_peer(&eu).unwrap();

    let (us_sp, eu_sp) = assert_hydrated_spans_equal(&us_db, &eu_db, &tid, "long attr then output_blob");
    assert_eq!(us_sp.output_text, "output-after-long-attr");
    assert_eq!(eu_sp.output_text, "output-after-long-attr");
    assert_eq!(eu_sp.attributes.get("long_attr").and_then(|v| v.as_str()), Some(long_attr.as_str()));
    assert_eq!(eu_sp.input_messages.len(), 1);
    assert_eq!(eu_sp.input_messages[0].content, "keep me");
    // Also verify a subsequent partial update in us-east-1 preserves both output_text and the
    // earlier prompt in eu-west-1.
    let p3_ver = hi_ver + 1;
    let p3 = format!(
        r#"{{"spans":[{{"trace_id":"{tid_str}","span_id":"{sid_str}","attributes":{{"tenant_id":"global-saas","_version":{p3_ver}}},"cost_usd":0.25}}]}}"#
    );
    let (st3, r3) = http_req_timeout(
        &http.addr,
        "POST",
        "/api/v1/spans?dedup_span_id=1",
        Some(p3.as_bytes()),
        Duration::from_secs(30),
    )
    .unwrap();
    assert_eq!(st3, 201, "part 3 failed: {}", String::from_utf8_lossy(&r3));
    us_mesh.sync_peer(&eu).unwrap();
    let eu_after_p3 = eu_db.get_trace_spans_hydrated(&tid).unwrap().pop().unwrap();
    assert!(
        (eu_after_p3.cost_usd - 0.25).abs() < 1e-12,
        "eu-west-1 cost_usd after part 3"
    );
    assert_eq!(
        eu_after_p3.output_text, "output-after-long-attr",
        "eu-west-1 must keep output_text after follow-up partial update (requires BIT_OUTPUT_TEXT set)"
    );
    assert_eq!(eu_after_p3.input_messages.len(), 1);
    assert_eq!(eu_after_p3.input_messages[0].content, "keep me");

    http.stop();
    eu_mesh.shutdown();
    us_mesh.shutdown();
    let _ = eu_db.detach_wan_mesh();
    let _ = us_db.detach_wan_mesh();
    drop(eu_mesh);
    drop(us_mesh);
    drop(eu_db);
    drop(us_db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_wan_edge_sync_subsequent_partial_cost_keeps_all_four_texts_in_second_region() {
    use std::collections::HashSet;
    use std::sync::Arc;
    use trajectdb::cluster::geo_replication::RegionId;
    use trajectdb::model::ids::TraceId;
    use trajectdb::server::http::spawn_server;
    use trajectdb::{DbConfig, TrajectDb};

    let dir = make_temp_dir("wan_edge_sync_cost_followup");
    let us_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("us_db"))).unwrap());
    let TwoRegions {
        us_db,
        us_mesh,
        eu_db,
        eu_mesh,
    } = two_region_meshes(&dir, us_db);
    let eu = RegionId::new("eu-west-1").unwrap();
    let http = spawn_server(us_db.as_ref().clone(), "127.0.0.1:0", 2).unwrap();

    let tid_str = "8bf92f3577b34da6a3ce929d0e0e4705";
    let sid_str = "44f067aa0ba90241";
    let (edge, _) = build_edge_db_with_all_four_texts_and_large_output(
        tid_str,
        sid_str,
        "44f067aa0ba90242",
    );
    let delta = edge.build_sync_delta(&HashSet::new(), 0);
    let body = edge_delta_push_json(&delta).to_canonical_string();
    let (st1, r1) = http_req_timeout(
        &http.addr,
        "POST",
        "/api/v1/edge/sync",
        Some(body.as_bytes()),
        Duration::from_secs(30),
    )
    .unwrap();
    assert_eq!(st1, 200, "edge sync push failed: {}", String::from_utf8_lossy(&r1));
    us_mesh.sync_peer(&eu).unwrap();

    // Send a subsequent partial cost update with `?dedup_span_id=1`.
    let p_cost = format!(
        r#"{{"spans":[{{"trace_id":"{tid_str}","span_id":"{sid_str}","attributes":{{"tenant_id":"global-saas"}},"cost_usd":0.1}}]}}"#
    );
    let (st2, r2) = http_req_timeout(
        &http.addr,
        "POST",
        "/api/v1/spans?dedup_span_id=1",
        Some(p_cost.as_bytes()),
        Duration::from_secs(30),
    )
    .unwrap();
    assert_eq!(st2, 201, "cost update failed: {}", String::from_utf8_lossy(&r2));
    us_mesh.sync_peer(&eu).unwrap();

    let tid = TraceId::parse_flexible(tid_str).unwrap();
    let eu_spans = eu_db.get_trace_spans_hydrated(&tid).unwrap();
    let eu_sp = eu_spans
        .iter()
        .find(|s| s.span_id.to_hex() == sid_str)
        .expect("target span in eu-west-1");
    assert!(
        (eu_sp.cost_usd - 0.1).abs() < 1e-12,
        "eu-west-1 cost_usd expected 0.1, got {}",
        eu_sp.cost_usd
    );
    assert_eq!(eu_sp.input_messages.len(), 2, "eu-west-1 keeps prompt");
    assert_eq!(eu_sp.input_messages[1].content, "What is 2+2?");
    assert_eq!(eu_sp.output_text, "The answer is 4.", "eu-west-1 keeps output");
    assert_eq!(eu_sp.tool_args, r#"{"expr":"2+2"}"#, "eu-west-1 keeps tool_args");
    assert_eq!(eu_sp.tool_result, "4", "eu-west-1 keeps tool_result");

    http.stop();
    eu_mesh.shutdown();
    us_mesh.shutdown();
    let _ = eu_db.detach_wan_mesh();
    let _ = us_db.detach_wan_mesh();
    drop(eu_mesh);
    drop(us_mesh);
    drop(eu_db);
    drop(us_db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_wan_edge_sync_pii_redacted_output_equal_in_both_regions() {
    use std::sync::Arc;
    use trajectdb::cluster::geo_replication::RegionId;
    use trajectdb::codec::base64::base64_encode;
    use trajectdb::crypto::blake3::hash as blake3_hash;
    use trajectdb::model::ids::{Hash256, TraceId};
    use trajectdb::server::http::spawn_server;
    use trajectdb::{DbConfig, TrajectDb};

    let dir = make_temp_dir("wan_edge_sync_pii");
    let mut us_cfg = DbConfig::new(dir.join("us_db"));
    us_cfg.enable_pii_redaction = true;
    let us_db = Arc::new(TrajectDb::open(us_cfg).unwrap());
    let TwoRegions {
        us_db,
        us_mesh,
        eu_db,
        eu_mesh,
    } = two_region_meshes(&dir, us_db);
    let eu = RegionId::new("eu-west-1").unwrap();
    let http = spawn_server(us_db.as_ref().clone(), "127.0.0.1:0", 2).unwrap();

    let tid_str = "8bf92f3577b34da6a3ce929d0e0e4706";
    let sid_str = "44f067aa0ba90251";
    let tid = TraceId::parse_flexible(tid_str).unwrap();
    let raw_output = b"Reply sent to alice.smith@example.com about order 42.";
    let h_hex = Hash256(blake3_hash(raw_output)).to_hex();
    let b64 = base64_encode(raw_output);
    let push = format!(
        r#"{{"mode":"push","chunks":[{{"hash":"{h_hex}","data_b64":"{b64}"}}],"spans":[{{"trace_id":"{tid_str}","span_id":"{sid_str}","name":"chat","start_ns":1760000000000000000,"attributes":{{"tenant_id":"global-saas"}},"output_blob":"{h_hex}"}}]}}"#
    );
    let (st, resp) = http_req_timeout(
        &http.addr,
        "POST",
        "/api/v1/edge/sync",
        Some(push.as_bytes()),
        Duration::from_secs(30),
    )
    .unwrap();
    assert_eq!(st, 200, "edge push failed: {}", String::from_utf8_lossy(&resp));
    us_mesh.sync_peer(&eu).unwrap();

    let (us_sp, eu_sp) = assert_hydrated_spans_equal(&us_db, &eu_db, &tid, "pii redacted output");
    assert!(
        !us_sp.output_text.contains("alice.smith@example.com"),
        "us-east-1 output must redact email: {:?}",
        us_sp.output_text
    );
    assert!(
        !eu_sp.output_text.contains("alice.smith@example.com"),
        "eu-west-1 output must redact email: {:?}",
        eu_sp.output_text
    );
    assert!(
        !eu_sp.output_text.is_empty(),
        "eu-west-1 redacted output must not be empty"
    );
    assert_eq!(us_sp.output_text, eu_sp.output_text);

    http.stop();
    eu_mesh.shutdown();
    us_mesh.shutdown();
    let _ = eu_db.detach_wan_mesh();
    let _ = us_db.detach_wan_mesh();
    drop(eu_mesh);
    drop(us_mesh);
    drop(eu_db);
    drop(us_db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_wan_edge_sync_oversized_16mib_output_skipped_and_small_span_replicates() {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use trajectdb::cluster::geo_replication::{
        GeoResidencyRegistry, RegionId, WanAuthConfig, WanReplicationMesh, WanStreamConfig,
    };
    use trajectdb::codec::base64::base64_encode;
    use trajectdb::crypto::blake3::hash as blake3_hash;
    use trajectdb::model::ids::{Hash256, TraceId};
    use trajectdb::server::http::spawn_server;
    use trajectdb::{DbConfig, TrajectDb};

    let dir = make_temp_dir("wan_edge_sync_16mib");
    let us_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("us_db"))).unwrap());
    let TwoRegions {
        us_db,
        us_mesh,
        eu_db,
        eu_mesh,
    } = two_region_meshes(&dir, us_db);
    let eu = RegionId::new("eu-west-1").unwrap();
    let http = spawn_server(us_db.as_ref().clone(), "127.0.0.1:0", 2).unwrap();

    // 16 MiB blob via 256 x 64 KiB identical chunks + small blob.
    let (chunk_h, chunk_b64, big_blob_h, big_parts) = build_repeated_chunk_recipe(b'A', 64 * 1024, 256);
    let small_bytes = b"small-output-after-16mib";
    let small_h = Hash256(blake3_hash(small_bytes)).to_hex();
    let small_b64 = base64_encode(small_bytes);

    let tid_str = "8bf92f3577b34da6a3ce929d0e0e4707";
    let sid_big = "44f067aa0ba90261";
    let sid_small = "44f067aa0ba90262";
    let tid = TraceId::parse_flexible(tid_str).unwrap();

    let mut req_obj = BTreeMap::new();
    req_obj.insert("mode".into(), JsonValue::String("push".into()));
    req_obj.insert(
        "chunks".into(),
        JsonValue::Array(vec![
            JsonValue::Object(BTreeMap::from([
                ("hash".into(), JsonValue::String(chunk_h)),
                ("data_b64".into(), JsonValue::String(chunk_b64)),
            ])),
            JsonValue::Object(BTreeMap::from([
                ("hash".into(), JsonValue::String(small_h.clone())),
                ("data_b64".into(), JsonValue::String(small_b64)),
            ])),
        ]),
    );
    req_obj.insert(
        "blobs".into(),
        JsonValue::Array(vec![JsonValue::Object(BTreeMap::from([
            ("hash".into(), JsonValue::String(big_blob_h.clone())),
            ("chunk_hashes".into(), JsonValue::Array(big_parts)),
        ]))]),
    );
    req_obj.insert(
        "spans".into(),
        JsonValue::Array(vec![
            JsonValue::Object(BTreeMap::from([
                ("trace_id".into(), JsonValue::String(tid_str.into())),
                ("span_id".into(), JsonValue::String(sid_big.into())),
                ("name".into(), JsonValue::String("big_span".into())),
                ("start_ns".into(), JsonValue::Int(1_760_000_000_000_000_000)),
                (
                    "attributes".into(),
                    JsonValue::Object(BTreeMap::from([(
                        "tenant_id".into(),
                        JsonValue::String("global-saas".into()),
                    )])),
                ),
                ("output_blob".into(), JsonValue::String(big_blob_h)),
            ])),
            JsonValue::Object(BTreeMap::from([
                ("trace_id".into(), JsonValue::String(tid_str.into())),
                ("span_id".into(), JsonValue::String(sid_small.into())),
                ("name".into(), JsonValue::String("small_span".into())),
                ("start_ns".into(), JsonValue::Int(1_760_000_001_000_000_000)),
                (
                    "attributes".into(),
                    JsonValue::Object(BTreeMap::from([(
                        "tenant_id".into(),
                        JsonValue::String("global-saas".into()),
                    )])),
                ),
                ("output_blob".into(), JsonValue::String(small_h)),
            ])),
        ]),
    );
    let body = JsonValue::Object(req_obj).to_canonical_string();
    let (st, resp) = http_req_timeout(
        &http.addr,
        "POST",
        "/api/v1/edge/sync",
        Some(body.as_bytes()),
        Duration::from_secs(30),
    )
    .unwrap();
    assert_eq!(st, 200, "16 MiB push must succeed locally: {}", String::from_utf8_lossy(&resp));
    us_mesh.sync_peer(&eu).unwrap();

    let mut us_spans = us_db.get_trace_spans_hydrated(&tid).unwrap();
    let mut eu_spans = eu_db.get_trace_spans_hydrated(&tid).unwrap();
    us_spans.sort_by_key(|s| s.span_id.to_hex());
    eu_spans.sort_by_key(|s| s.span_id.to_hex());
    assert_eq!(us_spans.len(), 2);
    assert_eq!(eu_spans.len(), 2, "both spans must arrive in eu-west-1");
    assert_eq!(us_spans[0].output_text.len(), 16 * 1024 * 1024);
    assert_eq!(eu_spans[0].output_text, "", "oversized 16 MiB output must stay out of WAN");
    assert_eq!(eu_spans[1].output_text, "small-output-after-16mib", "second small span must arrive complete");

    let (gst, gbody) = http_req_timeout(&http.addr, "GET", "/api/v1/cluster/geo/status", None, Duration::from_secs(10)).unwrap();
    assert_eq!(gst, 200);
    let gjson = json::parse(&String::from_utf8_lossy(&gbody)).unwrap();
    assert_eq!(
        gjson.get("texts_not_sent").and_then(|v| v.as_i64()),
        Some(1),
        "texts_not_sent must be 1 with a peer: {gjson:?}"
    );

    // Without any registered peer (`--wan-bind` alone attaches the mesh): texts_not_sent stays 0.
    let solo_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("solo_db"))).unwrap());
    let solo_reg = Arc::new(GeoResidencyRegistry::new());
    let solo_region = RegionId::new("us-east-1").unwrap();
    let solo_mesh = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&solo_db),
            solo_reg,
            WanStreamConfig::new(solo_region),
            WanAuthConfig::default(),
        )
        .unwrap(),
    );
    solo_db.attach_wan_mesh(Arc::clone(&solo_mesh)).unwrap();
    let solo_http = spawn_server(solo_db.as_ref().clone(), "127.0.0.1:0", 2).unwrap();
    let (sst, sresp) = http_req_timeout(
        &solo_http.addr,
        "POST",
        "/api/v1/edge/sync",
        Some(body.as_bytes()),
        Duration::from_secs(30),
    )
    .unwrap();
    assert_eq!(sst, 200, "solo push failed: {}", String::from_utf8_lossy(&sresp));
    let (sgst, sgbody) = http_req_timeout(
        &solo_http.addr,
        "GET",
        "/api/v1/cluster/geo/status",
        None,
        Duration::from_secs(10),
    )
    .unwrap();
    assert_eq!(sgst, 200);
    let sgjson = json::parse(&String::from_utf8_lossy(&sgbody)).unwrap();
    assert_eq!(
        sgjson.get("texts_not_sent").and_then(|v| v.as_i64()),
        Some(0),
        "texts_not_sent must stay 0 without a registered peer: {sgjson:?}"
    );

    solo_http.stop();
    solo_mesh.shutdown();
    let _ = solo_db.detach_wan_mesh();
    drop(solo_mesh);
    drop(solo_db);

    http.stop();
    eu_mesh.shutdown();
    us_mesh.shutdown();
    let _ = eu_db.detach_wan_mesh();
    let _ = us_db.detach_wan_mesh();
    drop(eu_mesh);
    drop(us_mesh);
    drop(eu_db);
    drop(us_db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_wan_edge_sync_seven_spans_sharing_14mib_output_hits_96mib_budget() {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use trajectdb::cluster::geo_replication::RegionId;
    use trajectdb::model::ids::TraceId;
    use trajectdb::server::http::spawn_server;
    use trajectdb::{DbConfig, TrajectDb};

    let dir = make_temp_dir("wan_edge_sync_7x14mib");
    let us_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("us_db"))).unwrap());
    let TwoRegions {
        us_db,
        us_mesh,
        eu_db,
        eu_mesh,
    } = two_region_meshes(&dir, us_db);
    let eu = RegionId::new("eu-west-1").unwrap();
    let http = spawn_server(us_db.as_ref().clone(), "127.0.0.1:0", 2).unwrap();

    // 14 MiB blob via 224 x 64 KiB identical chunks, shared by 7 spans in one push.
    let (chunk_h, chunk_b64, blob_h, parts) = build_repeated_chunk_recipe(b'B', 64 * 1024, 224);
    let tid_str = "8bf92f3577b34da6a3ce929d0e0e4708";
    let tid = TraceId::parse_flexible(tid_str).unwrap();

    let mut span_vals = Vec::with_capacity(7);
    for i in 0..7u64 {
        span_vals.push(JsonValue::Object(BTreeMap::from([
            ("trace_id".into(), JsonValue::String(tid_str.into())),
            ("span_id".into(), JsonValue::String(format!("44f067aa0ba9027{i}"))),
            ("name".into(), JsonValue::String(format!("shared_14m_{i}"))),
            ("start_ns".into(), JsonValue::Int((1_760_000_000_000_000_000u64 + i) as i64)),
            (
                "attributes".into(),
                JsonValue::Object(BTreeMap::from([(
                    "tenant_id".into(),
                    JsonValue::String("global-saas".into()),
                )])),
            ),
            ("output_blob".into(), JsonValue::String(blob_h.clone())),
        ])));
    }

    let req_obj = BTreeMap::from([
        ("mode".into(), JsonValue::String("push".into())),
        (
            "chunks".into(),
            JsonValue::Array(vec![JsonValue::Object(BTreeMap::from([
                ("hash".into(), JsonValue::String(chunk_h)),
                ("data_b64".into(), JsonValue::String(chunk_b64)),
            ]))]),
        ),
        (
            "blobs".into(),
            JsonValue::Array(vec![JsonValue::Object(BTreeMap::from([
                ("hash".into(), JsonValue::String(blob_h)),
                ("chunk_hashes".into(), JsonValue::Array(parts)),
            ]))]),
        ),
        ("spans".into(), JsonValue::Array(span_vals)),
    ]);
    let body = JsonValue::Object(req_obj).to_canonical_string();
    let (st, resp) = http_req_timeout(
        &http.addr,
        "POST",
        "/api/v1/edge/sync",
        Some(body.as_bytes()),
        Duration::from_secs(60),
    )
    .unwrap();
    assert_eq!(st, 200, "7x14 MiB push failed: {}", String::from_utf8_lossy(&resp));
    us_mesh.sync_peer(&eu).unwrap();

    let eu_spans = eu_db.get_trace_spans_hydrated(&tid).unwrap();
    assert_eq!(eu_spans.len(), 7, "all 7 spans must arrive in eu-west-1");
    let with_output = eu_spans
        .iter()
        .filter(|s| s.output_text.len() == 14 * 1024 * 1024)
        .count();
    let without_output = eu_spans.iter().filter(|s| s.output_text.is_empty()).count();
    assert_eq!(with_output, 6, "6 of 7 spans must arrive with the 14 MiB output");
    assert_eq!(without_output, 1, "1 of 7 spans must omit the 14 MiB output after 96 MiB budget");

    let (gst, gbody) = http_req_timeout(
        &http.addr,
        "GET",
        "/api/v1/cluster/geo/status",
        None,
        Duration::from_secs(10),
    )
    .unwrap();
    assert_eq!(gst, 200);
    let gjson = json::parse(&String::from_utf8_lossy(&gbody)).unwrap();
    assert_eq!(
        gjson.get("texts_not_sent").and_then(|v| v.as_i64()),
        Some(1),
        "texts_not_sent must be 1 for the 7th 14 MiB output: {gjson:?}"
    );

    http.stop();
    eu_mesh.shutdown();
    us_mesh.shutdown();
    let _ = eu_db.detach_wan_mesh();
    let _ = us_db.detach_wan_mesh();
    drop(eu_mesh);
    drop(us_mesh);
    drop(eu_db);
    drop(us_db);
    let _ = fs::remove_dir_all(&dir);
}


#[test]
fn test_wan_edge_sync_seven_tenantless_14mib_spans_first_push_all_arrive() {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use trajectdb::cluster::geo_replication::{
        GeoResidencyRegistry, RegionId, WanAuthConfig, WanReplicationMesh, WanStreamConfig,
    };
    use trajectdb::model::ids::TraceId;
    use trajectdb::server::http::spawn_server;
    use trajectdb::{DbConfig, TrajectDb};

    let dir = make_temp_dir("wan_edge_sync_7x14mib_tenantless_first");
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();
    // Empty residency registry (no region rules) and no prior peer sync after startup.
    let us_reg = Arc::new(GeoResidencyRegistry::new());
    let eu_reg = Arc::new(GeoResidencyRegistry::new());
    let us_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("us_db"))).unwrap());
    let eu_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("eu_db"))).unwrap());
    let us_mesh = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&us_db),
            us_reg,
            WanStreamConfig::new(us.clone()),
            WanAuthConfig::default(),
        )
        .unwrap(),
    );
    let eu_mesh = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&eu_db),
            eu_reg,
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
            us,
            us_mesh.local_addr().unwrap().to_string(),
            WanAuthConfig::default(),
        )
        .unwrap();
    us_db.attach_wan_mesh(Arc::clone(&us_mesh)).unwrap();
    eu_db.attach_wan_mesh(Arc::clone(&eu_mesh)).unwrap();

    let http = spawn_server(us_db.as_ref().clone(), "127.0.0.1:0", 2).unwrap();

    // 14 MiB blob via 224 x 64 KiB identical chunks, shared by 7 tenantless spans in one push.
    let (chunk_h, chunk_b64, blob_h, parts) = build_repeated_chunk_recipe(b'C', 64 * 1024, 224);
    let tid_str = "8bf92f3577b34da6a3ce929d0e0e4709";
    let tid = TraceId::parse_flexible(tid_str).unwrap();

    let mut span_vals = Vec::with_capacity(7);
    for i in 0..7u64 {
        span_vals.push(JsonValue::Object(BTreeMap::from([
            ("trace_id".into(), JsonValue::String(tid_str.into())),
            ("span_id".into(), JsonValue::String(format!("44f067aa0ba9028{i}"))),
            ("name".into(), JsonValue::String(format!("tenantless_14m_{i}"))),
            ("model".into(), JsonValue::String("gpt-5-mini".into())),
            ("input_tokens".into(), JsonValue::Int((100 + i) as i64)),
            ("output_tokens".into(), JsonValue::Int((50 + i) as i64)),
            (
                "start_ns".into(),
                JsonValue::Int((1_760_000_000_000_000_000u64 + i) as i64),
            ),
            ("output_blob".into(), JsonValue::String(blob_h.clone())),
        ])));
    }

    let req_obj = BTreeMap::from([
        ("mode".into(), JsonValue::String("push".into())),
        (
            "chunks".into(),
            JsonValue::Array(vec![JsonValue::Object(BTreeMap::from([
                ("hash".into(), JsonValue::String(chunk_h)),
                ("data_b64".into(), JsonValue::String(chunk_b64)),
            ]))]),
        ),
        (
            "blobs".into(),
            JsonValue::Array(vec![JsonValue::Object(BTreeMap::from([
                ("hash".into(), JsonValue::String(blob_h)),
                ("chunk_hashes".into(), JsonValue::Array(parts)),
            ]))]),
        ),
        ("spans".into(), JsonValue::Array(span_vals)),
    ]);
    let body = JsonValue::Object(req_obj).to_canonical_string();
    let (st, resp) = http_req_timeout(
        &http.addr,
        "POST",
        "/api/v1/edge/sync",
        Some(body.as_bytes()),
        Duration::from_secs(60),
    )
    .unwrap();
    assert_eq!(st, 200, "tenantless 7x14 MiB push failed: {}", String::from_utf8_lossy(&resp));
    us_mesh.sync_peer(&eu).unwrap();

    let mut eu_spans = eu_db.get_trace_spans_hydrated(&tid).unwrap();
    eu_spans.sort_by_key(|s| s.span_id.to_hex());
    assert_eq!(
        eu_spans.len(),
        7,
        "all 7 tenantless spans must arrive in eu-west-1 on the first push after startup"
    );
    for (i, sp) in eu_spans.iter().enumerate() {
        assert_eq!(sp.name, format!("tenantless_14m_{i}"));
        assert_eq!(sp.model, "gpt-5-mini");
        assert_eq!(sp.input_tokens, 100 + i as u64);
        assert_eq!(sp.output_tokens, 50 + i as u64);
    }
    let with_output = eu_spans
        .iter()
        .filter(|s| s.output_text.len() == 14 * 1024 * 1024)
        .count();
    let without_output = eu_spans.iter().filter(|s| s.output_text.is_empty()).count();
    assert_eq!(with_output, 1, "first 14 MiB span fits in the 16 MiB holding store");
    assert_eq!(without_output, 6, "5 held spans lose their texts + 1 hits the 96 MiB budget");

    let (_retained, overflow_dropped, _disk_reads) =
        us_mesh.stream().held_store_stats(&eu).unwrap().unwrap();
    assert_eq!(overflow_dropped, 0, "no span should be dropped by holding store overflow");

    let (gst, gbody) = http_req_timeout(
        &http.addr,
        "GET",
        "/api/v1/cluster/geo/status",
        None,
        Duration::from_secs(10),
    )
    .unwrap();
    assert_eq!(gst, 200);
    let gjson = json::parse(&String::from_utf8_lossy(&gbody)).unwrap();
    assert_eq!(
        gjson.get("texts_not_sent").and_then(|v| v.as_i64()),
        Some(6),
        "texts_not_sent must count 1 push-budget omission + 5 holding-store strips: {gjson:?}"
    );

    http.stop();
    eu_mesh.shutdown();
    us_mesh.shutdown();
    let _ = eu_db.detach_wan_mesh();
    let _ = us_db.detach_wan_mesh();
    drop(eu_mesh);
    drop(us_mesh);
    drop(eu_db);
    drop(us_db);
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
        eu_mesh: _eu_mesh,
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
        eu_mesh: _eu_mesh,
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
        eu_mesh: _eu_mesh,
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

#[test]
fn test_wan_local_part_over_replicated_row_survives_older_peer_delete_and_update_after_restart() {
    use std::sync::Arc;
    use trajectdb::cluster::geo_replication::{
        RegionId, WanAuthConfig, WanReplicationMesh, WanStreamConfig,
    };
    use trajectdb::model::ids::TraceId;
    use trajectdb::{DbConfig, TrajectDb};

    let dir = make_temp_dir("wan_local_part_stamp_restart");
    let us_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("us_db"))).unwrap());
    let TwoRegions {
        us_db,
        us_mesh,
        eu_db,
        eu_mesh,
    } = two_region_meshes(&dir, us_db);
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();

    let tid_del = "4bf92f3577b34da6a3ce929d0e0e4736";
    let tid_upd = "4bf92f3577b34da6a3ce929d0e0e4737";
    let sid = "00f067aa0ba902b7";

    // 1. Region A ingests initial spans ("chat", "draft") and replicates them to Region B.
    let draft_del = parse_span_json(&format!(
        r#"{{"trace_id":"{tid_del}","span_id":"{sid}","name":"chat","output":"draft","attributes":{{"tenant_id":"global-saas"}}}}"#
    ));
    let draft_upd = parse_span_json(&format!(
        r#"{{"trace_id":"{tid_upd}","span_id":"{sid}","name":"chat","output":"draft","attributes":{{"tenant_id":"global-saas"}}}}"#
    ));
    us_db.ingest_spans(vec![draft_del, draft_upd]).unwrap();
    us_mesh.sync_peer(&eu).expect("sync initial rows A -> B");

    for (label, tid) in [("delete-case", tid_del), ("update-case", tid_upd)] {
        let rows = eu_db
            .query(&format!(
                "SELECT name, output_text FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
            ))
            .unwrap()
            .rows;
        assert_eq!(rows.len(), 1, "{label}: B must show initial row");
        assert_eq!(rows[0][0].as_str(), Some("chat"), "{label}: initial name");
        assert_eq!(rows[0][1].as_str(), Some("draft"), "{label}: initial output");
    }

    // 2. Before A syncs again, A queues an older delete (trace 1) and an older update "second" (trace 2).
    let older_del = parse_span_json(&format!(
        r#"{{"trace_id":"{tid_del}","span_id":"{sid}","attributes":{{"tenant_id":"global-saas"}},"_version":2,"is_deleted":true}}"#
    ));
    let older_upd = parse_span_json(&format!(
        r#"{{"trace_id":"{tid_upd}","span_id":"{sid}","output":"second","attributes":{{"tenant_id":"global-saas"}},"_version":2}}"#
    ));
    us_db
        .ingest_spans_dedup_as_role(vec![older_del, older_upd], None)
        .unwrap();

    // Ensure Region B's wall clock is strictly ahead of Region A's step-2 HLC stamps.
    std::thread::sleep(Duration::from_millis(5));

    // 3. Region B applies newer partial updates ("final") with a high version and replicates B -> A.
    let newer_ver: i64 = 1_900_000_000_000_000_000;
    let local_final_del = parse_span_json(&format!(
        r#"{{"trace_id":"{tid_del}","span_id":"{sid}","output":"final","attributes":{{"tenant_id":"global-saas"}},"_version":{newer_ver}}}"#
    ));
    let local_final_upd = parse_span_json(&format!(
        r#"{{"trace_id":"{tid_upd}","span_id":"{sid}","output":"final","attributes":{{"tenant_id":"global-saas"}},"_version":{newer_ver}}}"#
    ));
    eu_db
        .ingest_spans_dedup_as_role(vec![local_final_del, local_final_upd], None)
        .unwrap();
    eu_mesh.sync_peer(&us).expect("sync newer local parts B -> A");

    // 4. Restart Region B: replace its WAN mesh on the same database and point Region A at the new endpoint.
    let eu_reg = Arc::clone(eu_mesh.stream().registry());
    eu_db.detach_wan_mesh();
    drop(eu_mesh);
    let eu_mesh_restarted = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&eu_db),
            eu_reg,
            WanStreamConfig::new(eu.clone()),
            WanAuthConfig::default(),
        )
        .unwrap(),
    );
    eu_db
        .attach_wan_mesh(Arc::clone(&eu_mesh_restarted))
        .unwrap();
    us_mesh
        .add_peer(
            eu.clone(),
            eu_mesh_restarted.local_addr().unwrap().to_string(),
            WanAuthConfig::default(),
        )
        .unwrap();

    // Deliver Region A's queued older delete and older update to restarted Region B.
    us_mesh
        .sync_peer(&eu)
        .expect("sync queued step-2 records A -> restarted B");

    // 5. Both regions must converge identically to ("chat", "final") for both scenarios.
    for (label, tid) in [("delete-case", tid_del), ("update-case", tid_upd)] {
        for (region, db) in [("us-east-1", &us_db), ("eu-west-1", &eu_db)] {
            let rows = db
                .query(&format!(
                    "SELECT name, output_text FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
                ))
                .unwrap()
                .rows;
            assert_eq!(
                rows.len(),
                1,
                "{label} ({region}): expected 1 row, got {rows:?}"
            );
            assert_eq!(rows[0][0].as_str(), Some("chat"), "{label} ({region}): name");
            assert_eq!(
                rows[0][1].as_str(),
                Some("final"),
                "{label} ({region}): output_text"
            );
        }
        assert_hydrated_spans_equal(
            &us_db,
            &eu_db,
            &TraceId::parse_flexible(tid).unwrap(),
            label,
        );
    }

    us_db.detach_wan_mesh();
    eu_db.detach_wan_mesh();
    drop(eu_mesh_restarted);
    drop(us_mesh);
    drop(eu_db);
    drop(us_db);
    let _ = fs::remove_dir_all(&dir);
}

fn wait_for_clock_advance_after(prev_ns: i64) {
    while now_unix_nanos_i64() <= prev_ns {
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn assert_last_inbound_span_lost(
    status: &JsonValue,
    expected_trace_id: &str,
    expected_span_id: &str,
    expected_source_region: &str,
    ctx: &str,
) {
    let last = status
        .get("last_inbound_span_lost")
        .unwrap_or_else(|| panic!("{ctx}: missing last_inbound_span_lost in {status:?}"));
    assert_eq!(
        last.get("trace_id").and_then(|v| v.as_str()),
        Some(expected_trace_id),
        "{ctx}: trace_id mismatch in {last:?}"
    );
    assert_eq!(
        last.get("span_id").and_then(|v| v.as_str()),
        Some(expected_span_id),
        "{ctx}: span_id mismatch in {last:?}"
    );
    assert_eq!(
        last.get("source_region").and_then(|v| v.as_str()),
        Some(expected_source_region),
        "{ctx}: source_region mismatch in {last:?}"
    );
}

#[test]
fn test_wan_split_span_parts_across_regions_reports_inbound_spans_lost() {
    use std::sync::Arc;
    use trajectdb::cluster::geo_replication::RegionId;
    use trajectdb::model::ids::TraceId;
    use trajectdb::{DbConfig, TrajectDb};

    let dir = make_temp_dir("wan_split_span_inbound_lost");
    let us_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("us_db"))).unwrap());
    let TwoRegions {
        us_db,
        us_mesh,
        eu_db,
        eu_mesh,
    } = two_region_meshes(&dir, us_db);
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();

    let tid_str = "4bf92f3577b34da6a3ce929d0e0e4736";
    let sid_str = "00f067aa0ba902b7";
    let tid = TraceId::parse_flexible(tid_str).unwrap();

    // Step 1: Region A receives the first part of the span.
    let part1 = parse_span_json(&format!(
        r#"{{"trace_id":"{tid_str}","span_id":"{sid_str}","name":"chat","start_ns":1760000000000000000,"input_messages":[{{"role":"user","content":"What is 2+2?"}}],"attributes":{{"tenant_id":"global-saas"}}}}"#
    ));
    us_db.ingest_spans(vec![part1]).unwrap();
    let after_step1_ns = now_unix_nanos_i64();
    wait_for_clock_advance_after(after_step1_ns);

    // Step 2: Region B receives the second part before Step 1 is replicated.
    let part2 = parse_span_json(&format!(
        r#"{{"trace_id":"{tid_str}","span_id":"{sid_str}","output":"4","status":"OK","attributes":{{"tenant_id":"global-saas"}}}}"#
    ));
    eu_db.ingest_spans_dedup_as_role(vec![part2], None).unwrap();

    // Sync both ways.
    us_mesh.sync_peer(&eu).unwrap();
    eu_mesh.sync_peer(&us).unwrap();

    // Region B dropped Region A's older live part and reports it in geo_replication_status and
    // SHOW REPLICATION STATUS; Region A applied Region B's newer part cleanly with 0 lost.
    let eu_status = eu_db.geo_replication_status().unwrap();
    assert_eq!(
        eu_status.get("inbound_spans_lost").and_then(|v| v.as_u64()),
        Some(1),
        "region B must report inbound_spans_lost == 1: {eu_status:?}"
    );
    assert_last_inbound_span_lost(&eu_status, tid_str, sid_str, "us-east-1", "eu status");

    let sql_status = eu_db
        .query("SHOW REPLICATION STATUS")
        .unwrap()
        .extra_json
        .expect("SHOW REPLICATION STATUS extra_json");
    assert_eq!(
        sql_status
            .get("inbound_spans_lost")
            .and_then(|v| v.as_u64()),
        Some(1),
        "SHOW REPLICATION STATUS must expose inbound_spans_lost == 1"
    );
    assert_last_inbound_span_lost(&sql_status, tid_str, sid_str, "us-east-1", "eu SQL status");

    let us_status = us_db.geo_replication_status().unwrap();
    assert_eq!(
        us_status.get("inbound_spans_lost").and_then(|v| v.as_u64()),
        Some(0),
        "region A must report inbound_spans_lost == 0: {us_status:?}"
    );
    assert_eq!(
        us_status.get("last_inbound_span_lost"),
        Some(&JsonValue::Null),
        "region A must have null last_inbound_span_lost: {us_status:?}"
    );

    // Confirm Region A holds both parts while Region B only holds the second part.
    let us_sp = &us_db.get_trace_spans_hydrated(&tid).unwrap()[0];
    let eu_sp = &eu_db.get_trace_spans_hydrated(&tid).unwrap()[0];
    assert_eq!(us_sp.input_messages.len(), 1);
    assert_eq!(us_sp.input_messages[0].content, "What is 2+2?");
    assert_eq!(us_sp.output_text, "4");
    assert!(eu_sp.input_messages.is_empty());
    assert_eq!(eu_sp.output_text, "4");

    eu_mesh.shutdown();
    us_mesh.shutdown();
    let _ = eu_db.detach_wan_mesh();
    let _ = us_db.detach_wan_mesh();
    drop(eu_mesh);
    drop(us_mesh);
    drop(eu_db);
    drop(us_db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_wan_replaying_raw_frame_does_not_change_inbound_spans_lost() {
    use std::sync::Arc;
    use trajectdb::cluster::geo_replication::RegionId;
    use trajectdb::{DbConfig, TrajectDb};

    let dir = make_temp_dir("wan_replay_frame_inbound_lost");
    let us_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("us_db"))).unwrap());
    let TwoRegions {
        us_db,
        us_mesh,
        eu_db,
        eu_mesh,
    } = two_region_meshes(&dir, us_db);
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();

    let tid_str = "4bf92f3577b34da6a3ce929d0e0e4736";
    let sid_str = "00f067aa0ba902b7";

    let part1 = parse_span_json(&format!(
        r#"{{"trace_id":"{tid_str}","span_id":"{sid_str}","name":"chat","start_ns":1760000000000000000,"input_messages":[{{"role":"user","content":"What is 2+2?"}}],"attributes":{{"tenant_id":"global-saas"}}}}"#
    ));
    us_db.ingest_spans(vec![part1]).unwrap();
    let after_step1_ns = now_unix_nanos_i64();
    wait_for_clock_advance_after(after_step1_ns);

    let part2 = parse_span_json(&format!(
        r#"{{"trace_id":"{tid_str}","span_id":"{sid_str}","output":"4","status":"OK","attributes":{{"tenant_id":"global-saas"}}}}"#
    ));
    eu_db.ingest_spans_dedup_as_role(vec![part2], None).unwrap();

    // Capture the raw US -> EU frame before syncing so we can replay the exact bytes.
    us_mesh.stream().enqueue_batches_for_peer(&eu, false).unwrap();
    let captured_us_batch = us_mesh
        .stream()
        .peek_pending_batch(&eu)
        .unwrap()
        .expect("pending US->EU batch");

    us_mesh.sync_peer(&eu).unwrap();
    eu_mesh.sync_peer(&us).unwrap();

    let eu_before = eu_db.geo_replication_status().unwrap();
    assert_eq!(
        eu_before.get("inbound_spans_lost").and_then(|v| v.as_u64()),
        Some(1)
    );
    assert_last_inbound_span_lost(&eu_before, tid_str, sid_str, "us-east-1", "before replay");

    // Replaying the exact same frame must be deduplicated without changing the counter.
    let dup_ack = us_mesh
        .send_raw_frame_to_peer(&eu, &captured_us_batch.wire_frame)
        .expect("replay duplicate frame");
    assert!(dup_ack.accepted);
    assert!(dup_ack.duplicate);
    assert_eq!(dup_ack.applied_records, 0);

    let eu_after = eu_db.geo_replication_status().unwrap();
    assert_eq!(
        eu_after.get("inbound_spans_lost").and_then(|v| v.as_u64()),
        Some(1),
        "replaying the same frame must not increment inbound_spans_lost: {eu_after:?}"
    );
    assert_last_inbound_span_lost(&eu_after, tid_str, sid_str, "us-east-1", "after replay");

    let us_after = us_db.geo_replication_status().unwrap();
    assert_eq!(
        us_after.get("inbound_spans_lost").and_then(|v| v.as_u64()),
        Some(0)
    );
    assert_eq!(
        us_after.get("last_inbound_span_lost"),
        Some(&JsonValue::Null)
    );

    eu_mesh.shutdown();
    us_mesh.shutdown();
    let _ = eu_db.detach_wan_mesh();
    let _ = us_db.detach_wan_mesh();
    drop(eu_mesh);
    drop(us_mesh);
    drop(eu_db);
    drop(us_db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_wan_concurrent_update_and_delete_keeps_inbound_spans_lost_zero() {
    use std::sync::Arc;
    use trajectdb::cluster::geo_replication::RegionId;
    use trajectdb::{DbConfig, TrajectDb};

    let dir = make_temp_dir("wan_update_vs_delete_inbound_lost");
    let us_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("us_db"))).unwrap());
    let TwoRegions {
        us_db,
        us_mesh,
        eu_db,
        eu_mesh,
    } = two_region_meshes(&dir, us_db);
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();

    let tid_str = "4bf92f3577b34da6a3ce929d0e0e4736";
    let sid_str = "00f067aa0ba902b7";
    let q = format!("SELECT count() FROM spans WHERE span_id = '{sid_str}'");

    // Put the span in both regions first.
    let initial = parse_span_json(&format!(
        r#"{{"trace_id":"{tid_str}","span_id":"{sid_str}","name":"chat","user_id":"alice","start_ns":1760000000000000000,"input_messages":[{{"role":"user","content":"What is 2+2?"}}],"attributes":{{"tenant_id":"global-saas"}}}}"#
    ));
    us_db.ingest_spans(vec![initial]).unwrap();
    us_mesh.sync_peer(&eu).unwrap();
    eu_mesh.sync_peer(&us).unwrap();
    assert_eq!(count_query(&us_db, &q), 1);
    assert_eq!(count_query(&eu_db, &q), 1);

    // Region A updates the span; Region B deletes it afterward before sync.
    let update_ver = now_unix_nanos_i64();
    let update = parse_span_json(&format!(
        r#"{{"trace_id":"{tid_str}","span_id":"{sid_str}","output":"4","status":"OK","attributes":{{"tenant_id":"global-saas","_version":{update_ver}}}}}"#
    ));
    us_db.ingest_spans_dedup_as_role(vec![update], None).unwrap();
    let after_update_ns = now_unix_nanos_i64();
    wait_for_clock_advance_after(after_update_ns);

    eu_db.query("DELETE USER 'alice'").unwrap();
    assert_eq!(count_query(&eu_db, &q), 0);

    // Sync both ways: US's live update loses to EU's newer delete without bumping
    // inbound_spans_lost, and the span stays deleted in both regions.
    us_mesh.sync_peer(&eu).unwrap();
    eu_mesh.sync_peer(&us).unwrap();

    assert!(
        eu_mesh.stream().conflict_stats().unwrap().conflicts_lost >= 1,
        "region B must have observed the older update losing to its delete"
    );
    let eu_status = eu_db.geo_replication_status().unwrap();
    assert_eq!(
        eu_status.get("inbound_spans_lost").and_then(|v| v.as_u64()),
        Some(0),
        "losing to a delete must keep inbound_spans_lost at 0: {eu_status:?}"
    );
    assert_eq!(
        eu_status.get("last_inbound_span_lost"),
        Some(&JsonValue::Null)
    );
    let us_status = us_db.geo_replication_status().unwrap();
    assert_eq!(
        us_status.get("inbound_spans_lost").and_then(|v| v.as_u64()),
        Some(0),
        "region A must also keep inbound_spans_lost at 0: {us_status:?}"
    );
    assert_eq!(
        us_status.get("last_inbound_span_lost"),
        Some(&JsonValue::Null)
    );

    assert_eq!(
        count_query(&eu_db, &q),
        0,
        "span must stay deleted in region B"
    );
    assert_eq!(
        count_query(&us_db, &q),
        0,
        "span must be deleted in region A after sync"
    );

    eu_mesh.shutdown();
    us_mesh.shutdown();
    let _ = eu_db.detach_wan_mesh();
    let _ = us_db.detach_wan_mesh();
    drop(eu_mesh);
    drop(us_mesh);
    drop(eu_db);
    drop(us_db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_wan_same_whole_span_written_in_both_regions_reports_inbound_spans_lost_one() {
    use std::sync::Arc;
    use trajectdb::cluster::geo_replication::RegionId;
    use trajectdb::{DbConfig, TrajectDb};

    let dir = make_temp_dir("wan_same_whole_span_both_regions");
    let us_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("us_db"))).unwrap());
    let TwoRegions {
        us_db,
        us_mesh,
        eu_db,
        eu_mesh,
    } = two_region_meshes(&dir, us_db);
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();

    let tid_str = "4bf92f3577b34da6a3ce929d0e0e4736";
    let sid_str = "00f067aa0ba902b7";

    let full_json = format!(
        r#"{{"trace_id":"{tid_str}","span_id":"{sid_str}","name":"chat","start_ns":1760000000000000000,"input_messages":[{{"role":"user","content":"What is 2+2?"}}],"output":"4","status":"OK","attributes":{{"tenant_id":"global-saas"}}}}"#
    );
    us_db
        .ingest_spans(vec![parse_span_json(&full_json)])
        .unwrap();
    let after_us_ns = now_unix_nanos_i64();
    wait_for_clock_advance_after(after_us_ns);
    eu_db
        .ingest_spans(vec![parse_span_json(&full_json)])
        .unwrap();

    us_mesh.sync_peer(&eu).unwrap();
    eu_mesh.sync_peer(&us).unwrap();

    let eu_status = eu_db.geo_replication_status().unwrap();
    assert_eq!(
        eu_status.get("inbound_spans_lost").and_then(|v| v.as_u64()),
        Some(1),
        "writing the same whole span in both regions must report inbound_spans_lost == 1 in region B: {eu_status:?}"
    );
    assert_last_inbound_span_lost(&eu_status, tid_str, sid_str, "us-east-1", "same whole span");

    let us_status = us_db.geo_replication_status().unwrap();
    assert_eq!(
        us_status.get("inbound_spans_lost").and_then(|v| v.as_u64()),
        Some(0)
    );
    assert_eq!(
        us_status.get("last_inbound_span_lost"),
        Some(&JsonValue::Null)
    );

    eu_mesh.shutdown();
    us_mesh.shutdown();
    let _ = eu_db.detach_wan_mesh();
    let _ = us_db.detach_wan_mesh();
    drop(eu_mesh);
    drop(us_mesh);
    drop(eu_db);
    drop(us_db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_wan_ingest_spans_and_stateless_s3_local_part_survives_older_peer_records_after_restart() {
    use std::sync::Arc;
    use trajectdb::cluster::geo_replication::{
        GeoResidencyPolicy, GeoResidencyRegistry, RegionId, WanAuthConfig, WanReplicationMesh,
        WanStreamConfig,
    };
    use trajectdb::model::ids::TraceId;
    use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
    use trajectdb::storage::stateless_ingest::StatelessS3Config;
    use trajectdb::{DbConfig, TrajectDb};

    // Part A: Local files using plain `ingest_spans` (no `?dedup_span_id=1`) + flush + VACUUM + restart.
    {
        let dir = make_temp_dir("wan_ingest_spans_part_restart");
        let us_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("us_db"))).unwrap());
        let TwoRegions {
            us_db,
            us_mesh,
            eu_db,
            eu_mesh,
        } = two_region_meshes(&dir, us_db);
        let us = RegionId::new("us-east-1").unwrap();
        let eu = RegionId::new("eu-west-1").unwrap();

        let tid_del = "4bf92f3577b34da6a3ce929d0e0e4746";
        let tid_upd = "4bf92f3577b34da6a3ce929d0e0e4747";
        let sid = "00f067aa0ba902b7";

        let draft_del = parse_span_json(&format!(
            r#"{{"trace_id":"{tid_del}","span_id":"{sid}","name":"chat","output":"draft","attributes":{{"tenant_id":"global-saas"}}}}"#
        ));
        let draft_upd = parse_span_json(&format!(
            r#"{{"trace_id":"{tid_upd}","span_id":"{sid}","name":"chat","output":"draft","attributes":{{"tenant_id":"global-saas"}}}}"#
        ));
        us_db.ingest_spans(vec![draft_del, draft_upd]).unwrap();
        us_mesh.sync_peer(&eu).expect("sync initial rows A -> B");
        eu_db.flush().unwrap();

        // Region A queues an older delete (trace 1) and an older update "second" (trace 2).
        let older_del = parse_span_json(&format!(
            r#"{{"trace_id":"{tid_del}","span_id":"{sid}","attributes":{{"tenant_id":"global-saas"}},"_version":2,"is_deleted":true}}"#
        ));
        let older_upd = parse_span_json(&format!(
            r#"{{"trace_id":"{tid_upd}","span_id":"{sid}","output":"second","attributes":{{"tenant_id":"global-saas"}},"_version":2}}"#
        ));
        us_db
            .ingest_spans_dedup_as_role(vec![older_del, older_upd], None)
            .unwrap();

        std::thread::sleep(Duration::from_millis(5));

        // Region B applies newer partial updates via plain `ingest_spans` (join-on-read path).
        let newer_ver: i64 = 1_900_000_000_000_000_000;
        let local_final_del = parse_span_json(&format!(
            r#"{{"trace_id":"{tid_del}","span_id":"{sid}","output":"final","attributes":{{"tenant_id":"global-saas"}},"_version":{newer_ver}}}"#
        ));
        let local_final_upd = parse_span_json(&format!(
            r#"{{"trace_id":"{tid_upd}","span_id":"{sid}","output":"final","attributes":{{"tenant_id":"global-saas"}},"_version":{newer_ver}}}"#
        ));
        eu_db
            .ingest_spans(vec![local_final_del, local_final_upd])
            .unwrap();
        eu_mesh.sync_peer(&us).expect("sync newer local parts B -> A");

        // Flush and VACUUM Region B so the peer row and local part compact into one row, then restart B.
        eu_db.flush().unwrap();
        eu_db.vacuum().unwrap();

        let eu_reg = Arc::clone(eu_mesh.stream().registry());
        eu_db.detach_wan_mesh();
        drop(eu_mesh);
        let eu_mesh_restarted = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&eu_db),
                eu_reg,
                WanStreamConfig::new(eu.clone()),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        eu_db
            .attach_wan_mesh(Arc::clone(&eu_mesh_restarted))
            .unwrap();
        us_mesh
            .add_peer(
                eu.clone(),
                eu_mesh_restarted.local_addr().unwrap().to_string(),
                WanAuthConfig::default(),
            )
            .unwrap();

        us_mesh
            .sync_peer(&eu)
            .expect("sync queued step-2 records A -> restarted B");

        for (label, tid) in [("delete-case", tid_del), ("update-case", tid_upd)] {
            let rows = eu_db
                .query(&format!(
                    "SELECT name, output_text FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
                ))
                .unwrap()
                .rows;
            assert_eq!(rows.len(), 1, "{label} (eu-west-1): expected 1 row, got {rows:?}");
            assert_eq!(rows[0][0].as_str(), Some("chat"), "{label} (eu-west-1): name");
            assert_eq!(rows[0][1].as_str(), Some("final"), "{label} (eu-west-1): output_text");
        }
        assert_hydrated_spans_equal(
            &us_db,
            &eu_db,
            &TraceId::parse_flexible(tid_upd).unwrap(),
            "ingest_spans update-case",
        );

        us_db.detach_wan_mesh();
        eu_db.detach_wan_mesh();
        drop(eu_mesh_restarted);
        drop(us_mesh);
        drop(eu_db);
        drop(us_db);
        let _ = fs::remove_dir_all(&dir);
    }

    // Part B: Stateless S3 Region B receiving local parts via both `ingest_spans` and `ingest_spans_lww`,
    // reopening on a fresh stateless pod over the same object store, and rejecting older peer deletes/updates.
    {
        let dir = make_temp_dir("wan_stateless_s3_part_restart");
        let us = RegionId::new("us-east-1").unwrap();
        let eu = RegionId::new("eu-west-1").unwrap();
        let make_reg = || {
            let r = Arc::new(GeoResidencyRegistry::new());
            r.upsert_policy(
                GeoResidencyPolicy::active_active("global-saas", us.clone(), vec![eu.clone()])
                    .unwrap(),
            )
            .unwrap();
            r
        };

        let us_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("us_db"))).unwrap());
        let s3_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let eu_prefix = "wan-e2e-stateless-s3";
        let eu_db = Arc::new(
            TrajectDb::open_stateless_s3(
                Arc::clone(&s3_store),
                StatelessS3Config::new(eu_prefix, dir.join("eu_writer_1"))
                    .with_manifest_poll_ttl_ms(0),
                None,
            )
            .unwrap(),
        );

        let us_mesh = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&us_db),
                make_reg(),
                WanStreamConfig::new(us.clone()),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        let eu_mesh = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&eu_db),
                make_reg(),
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

        let tid_ingest = "4bf92f3577b34da6a3ce929d0e0e4756";
        let tid_lww = "4bf92f3577b34da6a3ce929d0e0e4757";
        let sid = "00f067aa0ba902b7";

        let d1 = parse_span_json(&format!(
            r#"{{"trace_id":"{tid_ingest}","span_id":"{sid}","name":"chat","output":"draft","attributes":{{"tenant_id":"global-saas"}}}}"#
        ));
        let d2 = parse_span_json(&format!(
            r#"{{"trace_id":"{tid_lww}","span_id":"{sid}","name":"chat","output":"draft","attributes":{{"tenant_id":"global-saas"}}}}"#
        ));
        us_db.ingest_spans(vec![d1, d2]).unwrap();
        us_mesh.sync_peer(&eu).expect("sync initial rows A -> stateless B");

        let older_del1 = parse_span_json(&format!(
            r#"{{"trace_id":"{tid_ingest}","span_id":"{sid}","attributes":{{"tenant_id":"global-saas"}},"_version":2,"is_deleted":true}}"#
        ));
        let older_del2 = parse_span_json(&format!(
            r#"{{"trace_id":"{tid_lww}","span_id":"{sid}","attributes":{{"tenant_id":"global-saas"}},"_version":2,"is_deleted":true}}"#
        ));
        us_db
            .ingest_spans_dedup_as_role(vec![older_del1, older_del2], None)
            .unwrap();

        std::thread::sleep(Duration::from_millis(5));

        let newer_ver: i64 = 1_900_000_000_000_000_000;
        let final_ingest = parse_span_json(&format!(
            r#"{{"trace_id":"{tid_ingest}","span_id":"{sid}","output":"final","attributes":{{"tenant_id":"global-saas"}},"_version":{newer_ver}}}"#
        ));
        let final_lww = parse_span_json(&format!(
            r#"{{"trace_id":"{tid_lww}","span_id":"{sid}","output":"final","attributes":{{"tenant_id":"global-saas"}},"_version":{newer_ver}}}"#
        ));
        eu_db.ingest_spans(vec![final_ingest]).unwrap();
        eu_db.ingest_spans_lww(vec![final_lww]).unwrap();
        eu_db.flush().unwrap();

        // Simulate full stateless pod replacement over the same S3 store.
        eu_db.detach_wan_mesh();
        drop(eu_mesh);
        drop(eu_db);
        let eu_db_restarted = Arc::new(
            TrajectDb::open_stateless_s3(
                Arc::clone(&s3_store),
                StatelessS3Config::new(eu_prefix, dir.join("eu_writer_2"))
                    .with_manifest_poll_ttl_ms(0),
                None,
            )
            .unwrap(),
        );
        let eu_mesh_restarted = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&eu_db_restarted),
                make_reg(),
                WanStreamConfig::new(eu.clone()),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        eu_db_restarted
            .attach_wan_mesh(Arc::clone(&eu_mesh_restarted))
            .unwrap();
        us_mesh
            .add_peer(
                eu.clone(),
                eu_mesh_restarted.local_addr().unwrap().to_string(),
                WanAuthConfig::default(),
            )
            .unwrap();

        us_mesh
            .sync_peer(&eu)
            .expect("sync older deletes A -> restarted stateless B");

        for (label, tid) in [("stateless-ingest", tid_ingest), ("stateless-lww", tid_lww)] {
            let rows = eu_db_restarted
                .query(&format!(
                    "SELECT name, output_text FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
                ))
                .unwrap()
                .rows;
            assert_eq!(rows.len(), 1, "{label}: expected 1 row, got {rows:?}");
            assert_eq!(rows[0][0].as_str(), Some("chat"), "{label}: name");
            assert_eq!(rows[0][1].as_str(), Some("final"), "{label}: output_text");
        }

        us_db.detach_wan_mesh();
        eu_db_restarted.detach_wan_mesh();
        drop(eu_mesh_restarted);
        drop(us_mesh);
        drop(eu_db_restarted);
        drop(us_db);
        let _ = fs::remove_dir_all(&dir);
    }
}
