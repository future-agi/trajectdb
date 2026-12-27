use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;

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
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn trajectdb_bin() -> PathBuf {
    if let Ok(p) = std::env::var("CARGO_BIN_EXE_trajectdb") {
        return PathBuf::from(p);
    }
    let exe = std::env::current_exe().unwrap();
    let target_dir = exe.parent().unwrap().parent().unwrap();
    let cand = target_dir.join("trajectdb");
    if cand.exists() {
        return cand;
    }
    PathBuf::from(env!("CARGO_BIN_EXE_trajectdb"))
}

fn http_req(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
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
    for (k, v) in headers {
        raw.push_str(&format!("{k}: {v}\r\n"));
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

/// The base term a shard leader names when it refuses a fence whose expected base term differs
/// from its own (`... does not match base_term=N`), anywhere in a coordinator response body.
fn reported_base_term(body: &[u8]) -> Option<u64> {
    const MARKER: &str = "does not match base_term=";
    let text = String::from_utf8_lossy(body);
    let rest = &text[text.find(MARKER)? + MARKER.len()..];
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

#[test]
fn test_shipped_binary_wires_delete_by_filter_and_epoch_fence() {
    let dir = make_temp_dir("shipped_wiring");
    let bin = trajectdb_bin();
    let admin_key = "tdb_admin_secret_key";

    let keys_file = dir.join("api_keys.txt");
    fs::write(&keys_file, format!("admin:{admin_key}\n")).unwrap();
    let (shard_http_addrs, raft_addrs, coord_addr, _children) =
        crate::ports::retry_on_addr_in_use(4, "3 shard replicas + coordinator", |attempt| {
            let attempt_dir = dir.join(format!("try{attempt}"));
            let bound = crate::ports::reserve_bound_ports(7);
            let addr = |i: usize| format!("127.0.0.1:{}", bound[i].0);
            let shard_http_addrs = vec![addr(0), addr(1), addr(2)];
            let raft_addrs = vec![addr(3), addr(4), addr(5)];
            let coord_addr = addr(6);
            let peers_spec = format!("1={},2={},3={}", raft_addrs[0], raft_addrs[1], raft_addrs[2]);
            let multi_raft_spec = format!(
                "0=1@http://{}|{}+2@http://{}|{}+3@http://{}|{}",
                shard_http_addrs[0],
                raft_addrs[0],
                shard_http_addrs[1],
                raft_addrs[1],
                shard_http_addrs[2],
                raft_addrs[2]
            );
            let mut cmds = Vec::new();
            for idx in 0..3 {
                let data_dir = attempt_dir.join(format!("shard_{idx}"));
                fs::create_dir_all(&data_dir).unwrap();
                let mut cmd = Command::new(&bin);
                cmd.args([
                    "serve",
                    "--data",
                    data_dir.to_str().unwrap(),
                    "--bind",
                    &shard_http_addrs[idx],
                    "--workers",
                    "4",
                    "--drain-secs",
                    "0",
                    "--scrub-interval-secs",
                    "0",
                    "--multi-raft-shard-id",
                    "0",
                    "--multi-raft-node-id",
                    &(idx + 1).to_string(),
                    "--multi-raft-bind",
                    &raft_addrs[idx],
                    "--multi-raft-peers",
                    &peers_spec,
                    "--multi-raft-heartbeat-ms",
                    "30",
                    "--multi-raft-election-timeout-ms",
                    "180",
                    "--api-keys-file",
                    keys_file.to_str().unwrap(),
                ]);
                cmds.push((format!("shard_{idx}"), cmd));
            }
            let mut coord = Command::new(&bin);
            coord.args([
                "coordinator",
                "--bind",
                &coord_addr,
                "--workers",
                "4",
                "--drain-secs",
                "0",
                "--multi-raft-shards",
                &multi_raft_spec,
                "--api-keys-file",
                keys_file.to_str().unwrap(),
            ]);
            cmds.push(("coordinator".to_string(), coord));

            drop(bound);
            let mut children = Vec::new();
            for (label, mut cmd) in cmds {
                let stderr_path = attempt_dir.join(format!("{label}.stderr"));
                children.push(
                    crate::ports::ManagedChild::spawn(label, &mut cmd, stderr_path)
                        .expect("spawn trajectdb"),
                );
            }
            let ok = |addr: &str, path: &str| {
                http_req(addr, "GET", path, &[], None).is_ok_and(|(c, _)| c == 200)
            };
            crate::ports::wait_ready_or_addr_in_use(
                Duration::from_secs(60),
                "all shard replicas and the coordinator ready",
                &mut children,
                || {
                    raft_addrs.iter().all(|a| ok(a, "/raft/group/0/status"))
                        && shard_http_addrs.iter().all(|a| ok(a, "/readyz"))
                        && ok(&coord_addr, "/readyz")
                },
            )?;
            Ok((shard_http_addrs, raft_addrs, coord_addr, children))
        });

    let auth_hdr = [("Authorization", "Bearer tdb_admin_secret_key")];
    wait_until(Duration::from_secs(15), "Multi-Raft leader elected", || {
        raft_addrs.iter().any(|ra| {
            http_req(ra, "GET", "/raft/group/0/status", &[], None).is_ok_and(|(c, b)| {
                c == 200
                    && json::parse(&String::from_utf8_lossy(&b))
                        .is_ok_and(|v| v.get("role").and_then(|r| r.as_str()) == Some("LEADER"))
            })
        })
    });

    // Ingest a trace through coordinator
    let trace_hex = "15500000000000000000000000000001";
    let otlp = format!(
        r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{"traceId":"{trace_hex}","spanId":"1550000000000001","name":"tdb_span","startTimeUnixNano":"1760000000000000000","endTimeUnixNano":"1760000000001000000"}}]}}]}}]}}"#
    );
    let (st, body) = http_req(&coord_addr, "POST", "/v1/traces", &auth_hdr, Some(otlp.as_bytes())).unwrap();
    assert_eq!(st, 200, "OTLP ingest failed: {}", String::from_utf8_lossy(&body));

    // Local `SELECT count() FROM spans` on one shard replica's own HTTP listener.
    let q_body = br#"{"query":"SELECT count() FROM spans"}"#;
    let replica_span_count = |sa: &str| -> Option<i64> {
        let (c, b) = http_req(sa, "POST", "/api/v1/query", &auth_hdr, Some(q_body)).ok()?;
        if c != 200 {
            return None;
        }
        let v = json::parse(&String::from_utf8_lossy(&b)).ok()?;
        let rows = v.get("rows")?.as_array()?;
        let cell = match rows.first()? {
            JsonValue::Array(a) => a.first()?,
            JsonValue::Object(m) => m.values().next()?,
            _ => return None,
        };
        cell.as_i64().or_else(|| cell.as_u64().map(|u| u as i64))
    };

    // The span must be on EVERY replica before the delete; otherwise the `count == 0` wait
    // below could pass without the delete ever reaching a replica.
    wait_until(Duration::from_secs(10), "span replicated to every shard replica", || {
        shard_http_addrs
            .iter()
            .all(|sa| replica_span_count(sa.as_str()) == Some(1))
    });

    // 1. DeleteByFilter via shipped coordinator endpoint
    let del_body = format!(r#"{{"trace_id":"{trace_hex}"}}"#);
    let (st_del, b_del) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/admin/delete-by-filter",
        &auth_hdr,
        Some(del_body.as_bytes()),
    )
    .unwrap();
    assert_eq!(
        st_del,
        200,
        "POST /api/v1/admin/delete-by-filter failed: {}",
        String::from_utf8_lossy(&b_del)
    );
    wait_until(Duration::from_secs(10), "trace deleted across shard replicas", || {
        shard_http_addrs
            .iter()
            .all(|sa| replica_span_count(sa.as_str()) == Some(0))
    });

    // The coordinator sent an `admin_assertion` with the role-less delete, and the shard leader
    // that committed it wrote a `multi_raft.roleless_commit` audit event naming the coordinator's
    // verified admin key role as the actor, with the Multi-Raft transport identity.
    let roleless_delete_events = || -> Vec<(String, String)> {
        shard_http_addrs
            .iter()
            .filter_map(|sa| {
                let (c, b) = http_req(
                    sa,
                    "GET",
                    "/api/v1/audit/logs?action=multi_raft.roleless_commit&limit=1000",
                    &auth_hdr,
                    None,
                )
                .ok()?;
                if c != 200 {
                    return None;
                }
                let v = json::parse(&String::from_utf8_lossy(&b)).ok()?;
                Some(
                    v.get("entries")?
                        .as_array()?
                        .iter()
                        .filter_map(|e| {
                            let actor = e.get("actor")?.as_str()?.to_string();
                            let resource = e.get("resource")?.as_str()?.to_string();
                            resource
                                .contains("op=delete_by_filter")
                                .then_some((actor, resource))
                        })
                        .collect::<Vec<_>>(),
                )
            })
            .flatten()
            .collect()
    };
    wait_until(Duration::from_secs(10), "role-less delete audit event on the leader", || {
        !roleless_delete_events().is_empty()
    });
    for (actor, resource) in roleless_delete_events() {
        assert_eq!(
            actor, "api_key_role:admin",
            "the audit actor must be the coordinator's verified admin key role ({resource})"
        );
        assert!(
            resource.contains("shard=0 ") && resource.contains(" transport="),
            "the audit event names the shard and the transport: {resource}"
        );
    }

    // 2. EpochFence via shipped coordinator endpoint. A fence moves each shard exactly one term
    // past its leader's base term (the Raft term or a higher observed term). A request for a
    // larger step (here base + 50, which this test fenced to before that rule) is refused.
    let leader_base = || -> Option<u64> {
        raft_addrs.iter().find_map(|ra| {
            let (c, b) = http_req(ra, "GET", "/raft/group/0/status", &[], None).ok()?;
            if c != 200 {
                return None;
            }
            let v = json::parse(&String::from_utf8_lossy(&b)).ok()?;
            if v.get("role")?.as_str()? != "LEADER" {
                return None;
            }
            let cur = v.get("current_term").and_then(|t| t.as_u64()).unwrap_or(0);
            let obs = v
                .get("highest_observed_term")
                .and_then(|t| t.as_u64())
                .unwrap_or(0);
            Some(cur.max(obs))
        })
    };
    let base = leader_base().expect("shard 0 leader status");
    let jump_body = format!(r#"{{"shard_id":0,"new_term":{}}}"#, base + 50);
    let (st_jump, b_jump) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/admin/epoch-fence",
        &auth_hdr,
        Some(jump_body.as_bytes()),
    )
    .unwrap();
    assert_eq!(
        st_jump,
        409,
        "an epoch fence 50 terms past the base must be refused: {}",
        String::from_utf8_lossy(&b_jump)
    );
    for bad in [
        br#"{"shard_id":"0","advance":1}"#.as_slice(),
        br#"{"shard_id":0,"advance":2}"#.as_slice(),
        br#"{"shard_id":0,"new_term":"60"}"#.as_slice(),
        br#"{"shard_id":0,"new_term":60.0}"#.as_slice(),
        br#"{"shard_id":0}"#.as_slice(),
        // `new_term` outside 1..=MAX_RAFT_TERM (MAX_RAFT_TERM is i64::MAX - 1).
        br#"{"shard_id":0,"new_term":0}"#.as_slice(),
        br#"{"shard_id":0,"new_term":-1}"#.as_slice(),
        br#"{"shard_id":0,"new_term":9223372036854775807}"#.as_slice(),
        br#"{"shard_id":0,"new_term":9223372036854775808}"#.as_slice(),
        br#"{"shard_id":0,"new_term":18446744073709551615}"#.as_slice(),
        // `shard_id` outside 0..=u32::MAX, or not an integer.
        br#"{"shard_id":4294967296,"advance":1}"#.as_slice(),
        br#"{"shard_id":-1,"advance":1}"#.as_slice(),
        br#"{"shard_id":0.0,"advance":1}"#.as_slice(),
        // Both forms at once.
        br#"{"shard_id":0,"advance":1,"new_term":61}"#.as_slice(),
    ] {
        let (st_bad, b_bad) =
            http_req(&coord_addr, "POST", "/api/v1/admin/epoch-fence", &auth_hdr, Some(bad))
                .unwrap();
        assert_eq!(
            st_bad,
            400,
            "malformed epoch-fence body {} must get 400: {}",
            String::from_utf8_lossy(bad),
            String::from_utf8_lossy(&b_bad)
        );
    }
    let fence_body = br#"{"shard_id":0,"advance":1}"#;
    let (st_fence, b_fence) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/admin/epoch-fence",
        &auth_hdr,
        Some(fence_body),
    )
    .unwrap();
    assert_eq!(
        st_fence,
        200,
        "POST /api/v1/admin/epoch-fence failed: {}",
        String::from_utf8_lossy(&b_fence)
    );
    let replica_terms = || -> Vec<Option<u64>> {
        raft_addrs
            .iter()
            .map(|ra| {
                let (c, b) = http_req(ra, "GET", "/raft/group/0/status", &[], None).ok()?;
                if c != 200 {
                    return None;
                }
                json::parse(&String::from_utf8_lossy(&b))
                    .ok()?
                    .get("fencing_term")
                    .and_then(|t| t.as_u64())
            })
            .collect()
    };
    wait_until(Duration::from_secs(10), "epoch fence replicated to term >= base + 1", || {
        replica_terms()
            .iter()
            .all(|t| t.is_some_and(|t| t > base))
    });
    for t in replica_terms().into_iter().flatten() {
        assert!(
            t < base + 50,
            "the refused 50-term jump must not reach any replica (base={base}, term={t})"
        );
    }

    // The absolute form: `new_term` equal to the leader's base term + 1 commits on every replica,
    // like `"advance":1`. An election between reading the base and sending the request moves the
    // base, which the leader answers with 409 naming its base term; the next attempt uses it.
    let mut absolute: Option<(u64, Vec<u8>)> = None;
    let mut next_base: Option<u64> = None;
    for _ in 0..10 {
        wait_until(Duration::from_secs(15), "shard 0 leader before the absolute fence", || {
            leader_base().is_some()
        });
        let b = match next_base.take() {
            Some(b) => b,
            None => match leader_base() {
                Some(b) => b,
                None => continue,
            },
        };
        let body = format!(r#"{{"shard_id":0,"new_term":{}}}"#, b + 1);
        let (st, resp) = http_req(
            &coord_addr,
            "POST",
            "/api/v1/admin/epoch-fence",
            &auth_hdr,
            Some(body.as_bytes()),
        )
        .unwrap();
        match st {
            200 => {
                absolute = Some((b, resp));
                break;
            }
            409 => next_base = reported_base_term(&resp),
            // The attempt lost its leader; it fenced once or not at all. Read the base again.
            504 => {}
            _ => panic!(
                "absolute epoch fence to base + 1 failed (HTTP {st}): {}",
                String::from_utf8_lossy(&resp)
            ),
        }
    }
    let (abs_base, abs_resp) = absolute.expect("an absolute fence to base + 1 commits");
    let v = json::parse(&String::from_utf8_lossy(&abs_resp)).unwrap();
    assert_eq!(v.get("status").and_then(|s| s.as_str()), Some("fenced"));
    assert_eq!(v.get("new_term").and_then(|t| t.as_u64()), Some(abs_base + 1));
    let results = v.get("results").and_then(|r| r.as_array()).unwrap();
    assert_eq!(results.len(), 1, "one shard targeted");
    assert_eq!(
        results[0].get("outcome").and_then(|o| o.as_str()),
        Some("committed"),
        "{}",
        String::from_utf8_lossy(&abs_resp)
    );
    wait_until(Duration::from_secs(10), "absolute fence replicated to base + 1", || {
        replica_terms()
            .iter()
            .all(|t| t.is_some_and(|t| t > abs_base))
    });

    // Repeated fences: every call advances the shard by at most one term. A committed fence also
    // retires the leader, so each fence is followed by an election; the bound allows several
    // election rounds per fence and is still far below the 1e9 a single call could add before.
    let fences = 10u64;
    let max_election_rounds_per_fence = 8u64;
    wait_until(Duration::from_secs(15), "shard 0 leader after the first fence", || {
        leader_base().is_some()
    });
    let start = leader_base().expect("shard 0 leader status");
    // A call whose attempt lost its leader mid-flight reports `"outcome":"unknown"` (HTTP 504)
    // and is not resent; it advanced the term by one or not at all.
    let mut committed = 0u64;
    for i in 0..fences {
        wait_until(Duration::from_secs(15), "shard 0 leader before the next fence", || {
            leader_base().is_some()
        });
        let (st, b) = http_req(
            &coord_addr,
            "POST",
            "/api/v1/admin/epoch-fence",
            &auth_hdr,
            Some(fence_body),
        )
        .unwrap();
        let v = json::parse(&String::from_utf8_lossy(&b)).unwrap();
        let results = v.get("results").and_then(|r| r.as_array()).unwrap();
        assert_eq!(results.len(), 1, "one shard targeted");
        match (st, results[0].get("outcome").and_then(|o| o.as_str())) {
            (200, Some("committed")) => committed += 1,
            (504, Some("unknown")) => {}
            _ => panic!(
                "repeated epoch fence {i} failed (HTTP {st}): {}",
                String::from_utf8_lossy(&b)
            ),
        }
    }
    assert!(committed >= 1, "at least one repeated fence commits");
    wait_until(Duration::from_secs(15), "shard 0 leader after the repeated fences", || {
        leader_base().is_some()
    });
    let end = leader_base().expect("shard 0 leader status");
    assert!(
        end >= start + committed,
        "{committed} committed fences must each raise the term (start={start}, end={end})"
    );
    assert!(
        end - start <= fences * (1 + max_election_rounds_per_fence),
        "{fences} fences raised the term from {start} to {end}"
    );
    for t in replica_terms().into_iter().flatten() {
        assert!(
            t <= start + fences * (1 + max_election_rounds_per_fence),
            "a replica's fencing term {t} is above the bound for {fences} fences from {start}"
        );
    }

    drop(_children);
    let _ = fs::remove_dir_all(&dir);
}

/// An epoch fence with no `shard_id` fences every shard on its own, one term past that shard's
/// own base term, and reports one result per shard. With an `expected_base_term` that matches
/// only shard 0's base, shard 0 is fenced, shard 1 is refused with 409, and the call answers
/// HTTP 409 with `"status":"partial"`. Without it, both shards are fenced from their different
/// base terms and the call answers 200 with `"status":"fenced"`.
#[test]
fn all_shards_epoch_fence_advances_each_shard_from_its_own_base() {
    let dir = make_temp_dir("all_shards_fence");
    let bin = trajectdb_bin();
    let keys_file = dir.join("api_keys.txt");
    fs::write(&keys_file, "admin:all_shards_fence_admin_key\n").unwrap();
    let auth_hdr = [("Authorization", "Bearer all_shards_fence_admin_key")];

    // Two shards with one replica each.
    let (raft, coord_addr, _children) =
        crate::ports::retry_on_addr_in_use(4, "2 shards + coordinator", |attempt| {
            let attempt_dir = dir.join(format!("try{attempt}"));
            let bound = crate::ports::reserve_bound_ports(5);
            let addr = |i: usize| format!("127.0.0.1:{}", bound[i].0);
            let http = [addr(0), addr(1)];
            let raft = [addr(2), addr(3)];
            let coord_addr = addr(4);
            let mut cmds = Vec::new();
            for sid in 0..2usize {
                let data_dir = attempt_dir.join(format!("shard_{sid}"));
                fs::create_dir_all(&data_dir).unwrap();
                let mut cmd = Command::new(&bin);
                cmd.args([
                    "serve",
                    "--data",
                    data_dir.to_str().unwrap(),
                    "--bind",
                    &http[sid],
                    "--workers",
                    "2",
                    "--drain-secs",
                    "0",
                    "--scrub-interval-secs",
                    "0",
                    "--multi-raft-shard-id",
                    &sid.to_string(),
                    "--multi-raft-node-id",
                    "1",
                    "--multi-raft-bind",
                    &raft[sid],
                    "--multi-raft-peers",
                    &format!("1={}", raft[sid]),
                    "--multi-raft-heartbeat-ms",
                    "30",
                    "--multi-raft-election-timeout-ms",
                    "180",
                    "--api-keys-file",
                    keys_file.to_str().unwrap(),
                ]);
                cmds.push((format!("shard_{sid}"), cmd));
            }
            let mut coord = Command::new(&bin);
            coord.args([
                "coordinator",
                "--bind",
                &coord_addr,
                "--workers",
                "4",
                "--drain-secs",
                "0",
                "--multi-raft-shards",
                &format!("0=1@http://{}|{},1=1@http://{}|{}", http[0], raft[0], http[1], raft[1]),
                "--api-keys-file",
                keys_file.to_str().unwrap(),
            ]);
            cmds.push(("coordinator".to_string(), coord));

            drop(bound);
            let mut children = Vec::new();
            for (label, mut cmd) in cmds {
                let stderr_path = attempt_dir.join(format!("{label}.stderr"));
                children.push(
                    crate::ports::ManagedChild::spawn(label, &mut cmd, stderr_path)
                        .expect("spawn trajectdb"),
                );
            }
            let ok = |addr: &str, path: &str| {
                http_req(addr, "GET", path, &[], None).is_ok_and(|(c, _)| c == 200)
            };
            crate::ports::wait_ready_or_addr_in_use(
                Duration::from_secs(60),
                "both shards and the coordinator ready",
                &mut children,
                || {
                    ok(&raft[0], "/raft/group/0/status")
                        && ok(&raft[1], "/raft/group/1/status")
                        && ok(&http[0], "/readyz")
                        && ok(&http[1], "/readyz")
                        && ok(&coord_addr, "/readyz")
                },
            )?;
            Ok((raft, coord_addr, children))
        });

    let status_field = |sid: usize, field: &str| -> Option<(bool, u64)> {
        let path = format!("/raft/group/{sid}/status");
        let (c, b) = http_req(&raft[sid], "GET", &path, &[], None).ok()?;
        if c != 200 {
            return None;
        }
        let v = json::parse(&String::from_utf8_lossy(&b)).ok()?;
        let is_leader = v.get("role").and_then(|r| r.as_str()) == Some("LEADER");
        Some((is_leader, v.get(field)?.as_u64()?))
    };
    // A shard's base term as its leader sees it: its Raft term or a higher observed term.
    let leader_base = |sid: usize| -> Option<u64> {
        let (is_leader, cur) = status_field(sid, "current_term")?;
        let (_, obs) = status_field(sid, "highest_observed_term").unwrap_or((false, 0));
        is_leader.then_some(cur.max(obs))
    };
    let fencing_term = |sid: usize| status_field(sid, "fencing_term").map(|(_, t)| t);
    let fence = |body: &str| -> (u16, JsonValue) {
        let (st, b) = http_req(
            &coord_addr,
            "POST",
            "/api/v1/admin/epoch-fence",
            &auth_hdr,
            Some(body.as_bytes()),
        )
        .unwrap();
        let v = json::parse(&String::from_utf8_lossy(&b)).unwrap_or_else(|_| {
            panic!("epoch-fence response is not JSON (HTTP {st}): {}", String::from_utf8_lossy(&b))
        });
        (st, v)
    };
    let result_for = |v: &JsonValue, sid: u64| -> JsonValue {
        v.get("results")
            .and_then(|r| r.as_array())
            .and_then(|rs| {
                rs.iter()
                    .find(|r| r.get("shard_id").and_then(|s| s.as_u64()) == Some(sid))
            })
            .cloned()
            .unwrap_or_else(|| panic!("no result for shard {sid}: {}", v.to_canonical_string()))
    };
    let text_of = |v: &JsonValue, key: &str| v.get(key).and_then(|s| s.as_str()).map(str::to_string);
    let both_leaders = || leader_base(0).is_some() && leader_base(1).is_some();

    wait_until(Duration::from_secs(15), "a leader on both shards", &both_leaders);

    // `expected_base_term` equal to shard 0's base only: shard 0 commits, shard 1 gets 409. An
    // election between reading the bases and sending the request moves a base, so the call is
    // repeated with fresh bases until it lands on that split.
    let mut partial = None;
    // Shard 0's base term as named by its last 409, used instead of the status read once.
    let mut b0_hint: Option<u64> = None;
    for _ in 0..8 {
        wait_until(Duration::from_secs(15), "a leader on both shards", &both_leaders);
        let (Some(b0), Some(b1)) = (b0_hint.take().or_else(|| leader_base(0)), leader_base(1)) else {
            continue;
        };
        if b0 == b1 {
            // Fence shard 1 alone so the two base terms differ.
            let (st, v) = fence(r#"{"shard_id":1,"advance":1}"#);
            assert!(
                matches!(st, 200 | 504),
                "fencing shard 1 alone failed (HTTP {st}): {}",
                v.to_canonical_string()
            );
            continue;
        }
        let (st, v) = fence(&format!(r#"{{"advance":1,"expected_base_term":{b0}}}"#));
        let split = text_of(&result_for(&v, 0), "outcome").as_deref() == Some("committed")
            && text_of(&result_for(&v, 1), "outcome").as_deref() == Some("not_committed");
        if split {
            partial = Some((b0, st, v));
            break;
        }
        assert!(
            matches!(st, 200 | 409 | 504),
            "all-shards fence failed (HTTP {st}): {}",
            v.to_canonical_string()
        );
        b0_hint = text_of(&result_for(&v, 0), "error")
            .and_then(|e| reported_base_term(e.as_bytes()));
    }
    let (b0, st, v) = partial.expect("an all-shards fence with shard 0's base commits on shard 0 only");
    assert_eq!(st, 409, "a partly refused fence answers 409: {}", v.to_canonical_string());
    assert_eq!(text_of(&v, "status").as_deref(), Some("partial"), "{}", v.to_canonical_string());
    assert_eq!(
        v.get("results").and_then(|r| r.as_array()).map(|a| a.len()),
        Some(2),
        "one result per shard: {}",
        v.to_canonical_string()
    );
    assert_eq!(
        v.get("receipts").and_then(|r| r.as_array()).map(|a| a.len()),
        Some(1),
        "one receipt, for the fenced shard: {}",
        v.to_canonical_string()
    );
    let refused = result_for(&v, 1);
    assert_eq!(refused.get("status").and_then(|s| s.as_u64()), Some(409));
    assert!(
        text_of(&refused, "error").is_some_and(|e| e.contains("does not match base_term=")),
        "the refusal names the shard's own base term: {}",
        refused.to_canonical_string()
    );
    assert_eq!(result_for(&v, 0).get("status").and_then(|s| s.as_u64()), Some(200));
    wait_until(Duration::from_secs(10), "shard 0 fenced past its base", || {
        fencing_term(0).is_some_and(|t| t > b0)
    });

    // No `expected_base_term`: each shard is fenced one term past its own base.
    let mut fenced = None;
    for _ in 0..8 {
        wait_until(Duration::from_secs(15), "a leader on both shards", &both_leaders);
        let (Some(b0), Some(b1)) = (leader_base(0), leader_base(1)) else {
            continue;
        };
        let (st, v) = fence(r#"{"advance":1}"#);
        if st == 200 {
            fenced = Some((b0, b1, v));
            break;
        }
        // A shard whose attempt lost its leader reports an unknown outcome (504); try again.
        assert!(
            matches!(st, 503 | 504),
            "all-shards fence failed (HTTP {st}): {}",
            v.to_canonical_string()
        );
    }
    let (b0, b1, v) = fenced.expect("an all-shards fence commits on every shard");
    assert_eq!(text_of(&v, "status").as_deref(), Some("fenced"), "{}", v.to_canonical_string());
    for sid in 0..2u64 {
        let r = result_for(&v, sid);
        assert_eq!(text_of(&r, "outcome").as_deref(), Some("committed"), "shard {sid}");
        assert_eq!(r.get("status").and_then(|s| s.as_u64()), Some(200), "shard {sid}");
    }
    wait_until(Duration::from_secs(10), "every shard fenced past its own base", || {
        fencing_term(0).is_some_and(|t| t > b0) && fencing_term(1).is_some_and(|t| t > b1)
    });

    drop(_children);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_graceful_transfer_aborts_and_skips_timeout_now_when_followers_lag() {
    let dir = make_temp_dir("lagging_transfer");
    let timeout_now_hits = Arc::new(AtomicUsize::new(0));
    let stop_peer2 = Arc::new(AtomicBool::new(false));
    let stop_mocks = Arc::new(AtomicBool::new(false));

    let mut mock_addrs = Vec::new();
    let mut mock_threads = Vec::new();
    for peer_id in [2u64, 3u64] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let _ = listener.set_nonblocking(true);
        mock_addrs.push(addr);

        let tn_hits = timeout_now_hits.clone();
        let stop_p2 = stop_peer2.clone();
        let stop_flag = stop_mocks.clone();
        let h = std::thread::spawn(move || {
            while !stop_flag.load(Ordering::Acquire) {
                if peer_id == 2 && stop_p2.load(Ordering::Acquire) {
                    break;
                }
                match listener.accept() {
                    Ok((mut s, _)) => {
                        if peer_id == 2 && stop_p2.load(Ordering::Acquire) {
                            break;
                        }
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
                        let mut req_buf = Vec::new();
                        let mut tmp = [0u8; 4096];
                        let mut expected_total: Option<usize> = None;
                        while let Ok(n) = s.read(&mut tmp) {
                            if n == 0 {
                                break;
                            }
                            req_buf.extend_from_slice(&tmp[..n]);
                            if expected_total.is_none()
                                && let Some(hend) = req_buf.windows(4).position(|w| w == b"\r\n\r\n")
                            {
                                let hstr = String::from_utf8_lossy(&req_buf[..hend]);
                                let cl = hstr
                                    .lines()
                                    .find_map(|l| {
                                        let (k, v) = l.split_once(':')?;
                                        if k.eq_ignore_ascii_case("content-length") {
                                            v.trim().parse::<usize>().ok()
                                        } else {
                                            None
                                        }
                                    })
                                    .unwrap_or(0);
                                expected_total = Some(hend + 4 + cl);
                            }
                            if let Some(exp) = expected_total
                                && req_buf.len() >= exp
                            {
                                break;
                            }
                        }
                        let req_str = String::from_utf8_lossy(&req_buf);
                        let first_line = req_str.lines().next().unwrap_or("");
                        let parsed_body = req_str
                            .split("\r\n\r\n")
                            .nth(1)
                            .and_then(|b| json::parse(b).ok());
                        let req_term = parsed_body
                            .as_ref()
                            .and_then(|v| v.get("term"))
                            .and_then(|t| t.as_u64())
                            .unwrap_or(1);
                        let body = if first_line.contains("/timeout_now") {
                            tn_hits.fetch_add(1, Ordering::Relaxed);
                            format!(r#"{{"accepted":true,"term":{req_term},"role":"candidate"}}"#)
                        } else if first_line.contains("/request_vote") {
                            let is_pre_vote = parsed_body
                                .as_ref()
                                .and_then(|v| v.get("pre_vote"))
                                .and_then(|x| x.as_bool())
                                .unwrap_or(false);
                            let resp_term = if is_pre_vote {
                                req_term.saturating_sub(1)
                            } else {
                                req_term
                            };
                            format!(r#"{{"term":{resp_term},"vote_granted":true}}"#)
                        } else if first_line.contains("/append_entries") {
                            if peer_id == 3 {
                                // Peer 3 always lags at match_index = 1 (< commit_index = 2)!
                                format!(r#"{{"term":{req_term},"success":true,"match_index":1}}"#)
                            } else {
                                let prev_idx = parsed_body
                                    .as_ref()
                                    .and_then(|v| v.get("prev_log_index"))
                                    .and_then(|i| i.as_u64())
                                    .unwrap_or(0);
                                let max_idx = parsed_body
                                    .as_ref()
                                    .and_then(|v| v.get("entries"))
                                    .and_then(|e| e.as_array())
                                    .and_then(|arr| arr.last())
                                    .and_then(|last| last.get("index"))
                                    .and_then(|i| i.as_u64())
                                    .unwrap_or(prev_idx);
                                format!(r#"{{"term":{req_term},"success":true,"match_index":{max_idx}}}"#)
                            }
                        } else {
                            "{}".to_string()
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = s.write_all(resp.as_bytes());
                        let _ = s.flush();
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        mock_threads.push(h);
    }

    let addr1 = format!("127.0.0.1:{}", free_port());
    let mut peers1 = HashMap::new();
    peers1.insert(2u64, mock_addrs[0].clone());
    peers1.insert(3u64, mock_addrs[1].clone());

    let db1 = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db1"))).unwrap());
    let mut cfg1 = MultiRaftNodeConfig::new(1, &addr1, dir.join("n1"));
    cfg1.heartbeat_ms = 25;
    cfg1.election_timeout_ms = 120;
    let n1 = MultiRaftClusterNode::spawn(cfg1).unwrap();
    let g1 = n1.add_shard(0, peers1, db1, None).unwrap();

    wait_until(Duration::from_secs(5), "node 1 becomes leader", || {
        g1.status().unwrap().role == RaftRole::Leader
    });

    // Propose and commit an entry at index >= 2 (quorum = {node 1, peer 2}; peer 3 lags at 1)
    let sp = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "tdb_commit".into(),
        ..Default::default()
    };
    let propose_deadline = Instant::now() + Duration::from_secs(10);
    let (idx, term, _) = loop {
        match g1
            .propose_cmd_local(MultiRaftCmd::from_spans(1, std::slice::from_ref(&sp)), None)
            .unwrap()
        {
            Ok(proposed) => break proposed,
            Err(_) if Instant::now() < propose_deadline => {
                let rem = propose_deadline.saturating_duration_since(Instant::now());
                wait_until(rem, "node 1 becomes leader again", || {
                    g1.status().unwrap().role == RaftRole::Leader
                });
            }
            Err(e) => panic!("first propose failed with NotLeader after 10s: {e:?}"),
        }
    };
    g1.wait_for_commit(idx, term, 1, Duration::from_secs(5)).unwrap();
    assert!(g1.status().unwrap().commit_index >= 2);

    // Stop peer 2 and let its ack window expire (> 300ms); peer 3 stays alive (keeping CheckQuorum
    // satisfied!) but lags at match_index = 1 < commit_index = 2.
    stop_peer2.store(true, Ordering::Release);
    std::thread::sleep(Duration::from_millis(380));

    let transferred = n1.transfer_all_leaderships_gracefully(Duration::from_millis(800));
    assert_eq!(
        transferred, 0,
        "transfer must abort when no follower has match_index >= commit_index"
    );
    assert_eq!(
        timeout_now_hits.load(Ordering::Relaxed),
        0,
        "no TimeoutNow may be sent to a target with match_index < commit_index"
    );
    assert_eq!(
        g1.status().unwrap().role,
        RaftRole::Leader,
        "leader must remain Leader when no caught-up transfer target exists"
    );

    stop_mocks.store(true, Ordering::Release);
    n1.stop();
    for h in mock_threads {
        let _ = h.join();
    }
    let _ = fs::remove_dir_all(&dir);
}
