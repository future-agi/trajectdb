//! Multi-process and Multi-Raft tests for TRA-290:
//! Materialize dynamic DEFAULT expressions (`generateUUIDv4()`, `now64(...)`,
//! `now()`, `toUnixTimestamp64*()`) once before Raft replication so all replicas
//! store identical UUIDs and timestamps across direct, SQL, and replayed-HTTP paths.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::ports::{
    ManagedChild, reserve_port, retry_on_addr_in_use, wait_ready_or_addr_in_use,
    wait_until_with_children,
};
use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftNodeConfig, ShardLeaderRouter, ShardReplicaEndpoint,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::ids::SpanId;
use trajectdb::server::http::spawn_server;
use trajectdb::{DbConfig, TrajectDb};

fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra290_{label}_{}",
        SpanId::new_random().to_hex()
    ));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn free_local_port() -> u16 {
    reserve_port()
}

fn http_request(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Result<(u16, Vec<u8>), String> {
    let mut stream = TcpStream::connect_timeout(
        &addr.parse().map_err(|e| format!("bad addr {addr}: {e}"))?,
        Duration::from_secs(2),
    )
    .map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
    let payload = body.unwrap_or(&[]);
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n",
        payload.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write headers: {e}"))?;
    if !payload.is_empty() {
        stream
            .write_all(payload)
            .map_err(|e| format!("write body: {e}"))?;
    }
    stream.flush().map_err(|e| format!("flush: {e}"))?;

    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|e| format!("read response: {e}"))?;
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| format!("missing status code in '{head}'"))?;
    Ok((status, raw[split + 4..].to_vec()))
}

fn wait_until<F>(timeout: Duration, desc: &str, mut cond: F)
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cond() {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for: {desc}");
}

fn query_rows(
    http_addr: &str,
    sql: &str,
    auth_hdr: Option<(&str, &str)>,
) -> Option<Vec<JsonValue>> {
    let mut obj = BTreeMap::new();
    obj.insert("query".into(), JsonValue::String(sql.to_string()));
    let body = JsonValue::Object(obj).to_canonical_string().into_bytes();
    let mut hdrs = vec![("Content-Type", "application/json")];
    if let Some(ah) = auth_hdr {
        hdrs.push(ah);
    }
    let (code, resp) = http_request(http_addr, "POST", "/api/v1/query", &hdrs, Some(&body)).ok()?;
    if code != 200 {
        return None;
    }
    let s = std::str::from_utf8(&resp).ok()?;
    let v = json::parse(s).ok()?;
    v.get("rows")?.as_array().map(|a| a.to_vec())
}

fn row_pair(row: &JsonValue) -> Option<(String, String)> {
    let eid = row
        .get("event_id")
        .or_else(|| row.as_array().and_then(|a| a.first()))
        .map(|v| v.as_str().map(str::to_string).unwrap_or_else(|| v.to_canonical_string()))?;
    let cat = row
        .get("created_at")
        .or_else(|| row.as_array().and_then(|a| a.get(1)))
        .map(|v| v.as_str().map(str::to_string).unwrap_or_else(|| v.to_canonical_string()))?;
    Some((eid, cat))
}

fn run_dynamic_defaults_e2e(auth_mode: &str) {
    let dir = make_temp_dir(auth_mode);
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let keys_file = dir.join("api_keys.txt");
    if auth_mode == "policy" {
        fs::write(&keys_file, "admin:adm_key_290\ningestor:pol_key_290\n")
            .expect("write keys");
    } else if auth_mode == "legacy" {
        fs::write(&keys_file, "legacy_key_290\n").expect("write legacy key");
    }

    let (http_addrs, coord_addr, mut procs) =
        retry_on_addr_in_use(3, "dynamic defaults 3-node cluster startup", |attempt| {
            let run_dir = dir.join(format!("try_{attempt}"));
            let http_addrs: Vec<String> = (0..3)
                .map(|_| format!("127.0.0.1:{}", free_local_port()))
                .collect();
            let raft_addrs: Vec<String> = (0..3)
                .map(|_| format!("127.0.0.1:{}", free_local_port()))
                .collect();
            let coord_addr = format!("127.0.0.1:{}", free_local_port());

            let peers_spec = format!(
                "1={},2={},3={}",
                raft_addrs[0], raft_addrs[1], raft_addrs[2]
            );
            let multi_raft_shards_spec = format!(
                "0=1@http://{}|{}+2@http://{}|{}+3@http://{}|{}",
                http_addrs[0],
                raft_addrs[0],
                http_addrs[1],
                raft_addrs[1],
                http_addrs[2],
                raft_addrs[2]
            );

            let mut procs = Vec::new();
            for idx in 0..3usize {
                let node_id = (idx + 1) as u64;
                let data_dir = run_dir.join(format!("s0_n{node_id}"));
                let mut cmd = Command::new(bin);
                cmd.args([
                    "serve",
                    "--data",
                    data_dir.to_str().unwrap(),
                    "--bind",
                    &http_addrs[idx],
                    "--workers",
                    "4",
                    "--drain-secs",
                    "0",
                    "--scrub-interval-secs",
                    "0",
                    "--multi-raft-shard-id",
                    "0",
                    "--multi-raft-node-id",
                    &node_id.to_string(),
                    "--multi-raft-bind",
                    &raft_addrs[idx],
                    "--multi-raft-peers",
                    &peers_spec,
                    "--multi-raft-heartbeat-ms",
                    "100",
                    "--multi-raft-election-timeout-ms",
                    "1000",
                ]);
                if auth_mode == "policy" || auth_mode == "legacy" {
                    cmd.args(["--api-keys-file", keys_file.to_str().unwrap()]);
                }
                procs.push(
                    ManagedChild::spawn(
                        format!("s0_n{node_id}"),
                        &mut cmd,
                        run_dir.join(format!("s0_n{node_id}.stderr")),
                    )
                    .expect("spawn serve"),
                );
            }

            let mut coord_cmd = Command::new(bin);
            coord_cmd.args([
                "coordinator",
                "--bind",
                &coord_addr,
                "--workers",
                "8",
                "--drain-secs",
                "0",
                "--multi-raft-shards",
                &multi_raft_shards_spec,
            ]);
            if auth_mode == "policy" || auth_mode == "legacy" {
                coord_cmd.args(["--api-keys-file", keys_file.to_str().unwrap()]);
            }
            procs.push(
                ManagedChild::spawn(
                    "coordinator",
                    &mut coord_cmd,
                    run_dir.join("coordinator.stderr"),
                )
                .expect("spawn coordinator"),
            );

            wait_ready_or_addr_in_use(
                Duration::from_secs(12),
                "cluster healthy",
                &mut procs,
                || {
                    http_addrs.iter().all(|a| {
                        http_request(a, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200)
                    }) && http_request(&coord_addr, "GET", "/health", &[], None)
                        .is_ok_and(|(c, _)| c == 200)
                },
            )?;
            wait_ready_or_addr_in_use(
                Duration::from_secs(10),
                "leader elected",
                &mut procs,
                || {
                    raft_addrs.iter().any(|ra| {
                        http_request(ra, "GET", "/raft/group/0/status", &[], None)
                            .ok()
                            .and_then(|(c, b)| {
                                if c != 200 {
                                    return None;
                                }
                                json::parse(std::str::from_utf8(&b).ok()?).ok()
                            })
                            .and_then(|v| {
                                v.get("role")
                                    .and_then(|r| r.as_str())
                                    .map(|s| s.eq_ignore_ascii_case("LEADER"))
                            })
                            .unwrap_or(false)
                    })
                },
            )?;
            Ok((http_addrs, coord_addr, procs))
        });

    let (admin_auth, write_auth) = match auth_mode {
        "policy" => (
            Some(("Authorization", "Bearer adm_key_290")),
            Some(("Authorization", "Bearer pol_key_290")),
        ),
        "legacy" => (
            Some(("Authorization", "Bearer legacy_key_290")),
            Some(("Authorization", "Bearer legacy_key_290")),
        ),
        _ => (None, None),
    };

    let mut admin_json_hdrs = vec![("Content-Type", "application/json")];
    if let Some(ah) = admin_auth {
        admin_json_hdrs.push(ah);
    }
    let mut write_hdrs = Vec::new();
    let mut write_json_hdrs = vec![("Content-Type", "application/json")];
    if let Some(wh) = write_auth {
        write_hdrs.push(wh);
        write_json_hdrs.push(wh);
    }

    // Create audit_events with dynamic DEFAULTs
    let (c, b) = http_request(
        &coord_addr,
        "POST",
        "/api/v1/query",
        &admin_json_hdrs,
        Some(br#"{"query":"CREATE TABLE audit_events (event_id UUID DEFAULT generateUUIDv4(), created_at DateTime64(6, 'UTC') DEFAULT now64(6, 'UTC'), label String) ENGINE = MergeTree() ORDER BY event_id"}"#),
    )
    .expect("create audit_events");
    assert_eq!(c, 200, "create failed: {}", String::from_utf8_lossy(&b));

    wait_until(Duration::from_secs(5), "all replicas see audit_events", || {
        http_addrs.iter().all(|a| {
            query_rows(a, "SELECT event_id, created_at FROM audit_events", admin_auth).is_some()
        })
    });

    // 1. JSONEachRow insert omitting defaults
    let (c, b) = http_request(
        &coord_addr,
        "POST",
        "/?query=INSERT%20INTO%20audit_events%20FORMAT%20JSONEachRow",
        &write_hdrs,
        Some(br#"{"label":"deploy-42"}"#),
    )
    .expect("insert deploy-42");
    assert_eq!(c, 200, "deploy-42 failed: {}", String::from_utf8_lossy(&b));

    // 2. SQL INSERT VALUES omitting defaults, and SQL INSERT VALUES calling generateUUIDv4()/now64()
    let (c, b) = http_request(
        &coord_addr,
        "POST",
        "/api/v1/query",
        &write_json_hdrs,
        Some(br#"{"query":"INSERT INTO audit_events (label) VALUES ('deploy-43')"}"#),
    )
    .expect("insert deploy-43");
    assert_eq!(c, 200, "deploy-43 failed: {}", String::from_utf8_lossy(&b));

    let (c, b) = http_request(
        &coord_addr,
        "POST",
        "/api/v1/query",
        &write_json_hdrs,
        Some(br#"{"query":"INSERT INTO audit_events (event_id, created_at, label) VALUES (generateUUIDv4(), now64(6, 'UTC'), 'deploy-44')"}"#),
    )
    .expect("insert deploy-44");
    assert_eq!(c, 200, "deploy-44 failed: {}", String::from_utf8_lossy(&b));

    // Raw-SQL fallback: `concat(...)` is not a constant the coordinator can fold, so the whole
    // statement is replicated as SQL and replayed on every replica. The volatile calls in it are
    // materialized once before the log, so deploy-45 must still be identical on every replica.
    let (c, b) = http_request(
        &coord_addr,
        "POST",
        "/api/v1/query",
        &admin_json_hdrs,
        Some(br#"{"query":"INSERT INTO audit_events (event_id, created_at, label) VALUES (generateUUIDv4(), now64(6, 'UTC'), concat('deploy-', '45'))"}"#),
    )
    .expect("insert deploy-45");
    assert_eq!(c, 200, "deploy-45 failed: {}", String::from_utf8_lossy(&b));

    // `now('UTC')` is folded on the coordinator like `now()`, so this insert takes the path that
    // fills the omitted event_id once, and deploy-48 must be identical on every replica.
    let (c, b) = http_request(
        &coord_addr,
        "POST",
        "/api/v1/query",
        &write_json_hdrs,
        Some(br#"{"query":"INSERT INTO audit_events (created_at, label) VALUES (now('UTC'), 'deploy-48')"}"#),
    )
    .expect("insert deploy-48");
    assert_eq!(c, 200, "deploy-48 failed: {}", String::from_utf8_lossy(&b));

    // Raw-SQL fallback that omits the dynamic-DEFAULT columns: each replica would fill
    // event_id/created_at itself, so the leader must refuse it before the log, and no replica
    // may store the row.
    let (c, b) = http_request(
        &coord_addr,
        "POST",
        "/api/v1/query",
        &admin_json_hdrs,
        Some(br#"{"query":"INSERT INTO audit_events (label) VALUES (concat('deploy-', '46'))"}"#),
    )
    .expect("insert deploy-46");
    let body46 = String::from_utf8_lossy(&b);
    assert_eq!(c, 400, "deploy-46 must be refused: {body46}");
    assert!(
        body46.contains("event_id") && body46.contains("created_at"),
        "refusal must name the omitted dynamic-DEFAULT columns: {body46}"
    );
    for a in &http_addrs {
        let rows = query_rows(
            a,
            "SELECT event_id, created_at FROM audit_events WHERE label = 'deploy-46'",
            admin_auth,
        )
        .expect("query deploy-46");
        assert!(rows.is_empty(), "refused deploy-46 was stored on {a}: {rows:?}");
    }

    // A constant toUnixTimestamp64Milli(...) argument is kept, not replaced by the current time:
    // the raw-SQL fallback stores 2020-01-01 00:00:00 UTC in milliseconds on every replica.
    let (c, b) = http_request(
        &coord_addr,
        "POST",
        "/api/v1/query",
        &admin_json_hdrs,
        Some(br#"{"query":"CREATE TABLE ts_consts (id Int64, ms Int64) ENGINE = MergeTree() ORDER BY id"}"#),
    )
    .expect("create ts_consts");
    assert_eq!(c, 200, "create ts_consts failed: {}", String::from_utf8_lossy(&b));
    wait_until(Duration::from_secs(5), "all replicas see ts_consts", || {
        http_addrs
            .iter()
            .all(|a| query_rows(a, "SELECT id, ms FROM ts_consts", admin_auth).is_some())
    });
    let (c, b) = http_request(
        &coord_addr,
        "POST",
        "/api/v1/query",
        &admin_json_hdrs,
        Some(br#"{"query":"INSERT INTO ts_consts (id, ms) VALUES (1, toUnixTimestamp64Milli(toDateTime64('2020-01-01 00:00:00', 3)))"}"#),
    )
    .expect("insert ts_consts");
    assert_eq!(c, 200, "ts_consts insert failed: {}", String::from_utf8_lossy(&b));
    wait_until(
        Duration::from_secs(5),
        "constant toUnixTimestamp64Milli stored as 1577836800000 on all replicas",
        || {
            http_addrs.iter().all(|a| {
                query_rows(a, "SELECT ms FROM ts_consts WHERE id = 1", admin_auth).is_some_and(
                    |rows| {
                        rows.len() == 1
                            && rows[0]
                                .get("ms")
                                .or_else(|| rows[0].as_array().and_then(|r| r.first()))
                                .and_then(|v| v.as_i64())
                                == Some(1_577_836_800_000)
                    },
                )
            })
        },
    );

    // Check 3, replayed-HTTP branch: a session in a non-default database (X-ClickHouse-Database)
    // cannot take the direct InsertCustomRows path, so the coordinator proposes the ClickHouse
    // JSONEachRow request itself and every replica replays it. The leader must fill the omitted
    // dynamic DEFAULTs in that body once, before the log. In the legacy run this request carries
    // the plain API key, which the replicas also accept.
    for q in [
        "CREATE DATABASE analytics",
        "CREATE TABLE analytics.audit_replay (event_id UUID DEFAULT generateUUIDv4(), created_at DateTime64(6, 'UTC') DEFAULT now64(6, 'UTC'), label String) ENGINE = MergeTree() ORDER BY event_id",
    ] {
        let body = JsonValue::Object(BTreeMap::from([(
            "query".to_string(),
            JsonValue::String(q.to_string()),
        )]))
        .to_canonical_string();
        let (c, b) = http_request(
            &coord_addr,
            "POST",
            "/api/v1/query",
            &admin_json_hdrs,
            Some(body.as_bytes()),
        )
        .expect(q);
        assert_eq!(c, 200, "{q} failed: {}", String::from_utf8_lossy(&b));
    }
    wait_until(
        Duration::from_secs(5),
        "all replicas see analytics.audit_replay",
        || {
            http_addrs.iter().all(|a| {
                query_rows(a, "SELECT label FROM analytics.audit_replay", admin_auth).is_some()
            })
        },
    );
    let mut replay_hdrs = vec![("X-ClickHouse-Database", "analytics")];
    if let Some(ah) = admin_auth {
        replay_hdrs.push(ah);
    }
    let (c, b) = http_request(
        &coord_addr,
        "POST",
        "/?query=INSERT%20INTO%20audit_replay%20FORMAT%20JSONEachRow",
        &replay_hdrs,
        Some(br#"{"label":"deploy-47"}"#),
    )
    .expect("insert deploy-47");
    assert_eq!(c, 200, "deploy-47 failed: {}", String::from_utf8_lossy(&b));
    let replay_sql =
        "SELECT event_id, created_at FROM analytics.audit_replay WHERE label = 'deploy-47'";
    wait_until(
        Duration::from_secs(5),
        "all 3 replicas agree on deploy-47 (replayed-HTTP branch)",
        || {
            let sets: Vec<Vec<(String, String)>> = http_addrs
                .iter()
                .filter_map(|a| {
                    let rows = query_rows(a, replay_sql, admin_auth)?;
                    Some(rows.iter().filter_map(row_pair).collect())
                })
                .collect();
            sets.len() == 3 && sets[0].len() == 1 && sets[0] == sets[1] && sets[1] == sets[2]
        },
    );

    // 5. Multi-row batch + later insert monotonicity + 7. Positive control explicit row
    let (c, _) = http_request(
        &coord_addr,
        "POST",
        "/?query=INSERT%20INTO%20audit_events%20FORMAT%20JSONEachRow",
        &write_hdrs,
        Some(b"{\"label\":\"a\"}\n{\"label\":\"b\"}\n"),
    )
    .expect("insert batch a/b");
    assert_eq!(c, 200);

    let (c, _) = http_request(
        &coord_addr,
        "POST",
        "/?query=INSERT%20INTO%20audit_events%20FORMAT%20JSONEachRow",
        &write_hdrs,
        Some(br#"{"event_id":"00000000-0000-4000-8000-000000000042","created_at":"2026-12-12 10:00:00.000000","label":"pinned"}"#),
    )
    .expect("insert pinned");
    assert_eq!(c, 200);

    // Assert all 3 replicas agree byte-for-byte on (event_id, created_at) for every label
    let mut created_at_by_label: std::collections::HashMap<&str, String> =
        std::collections::HashMap::new();
    for lbl in [
        "deploy-42",
        "deploy-43",
        "deploy-44",
        "deploy-45",
        "deploy-48",
        "pinned",
    ] {
        let sql = format!("SELECT event_id, created_at FROM audit_events WHERE label = '{lbl}'");
        wait_until(
            Duration::from_secs(5),
            &format!("all 3 replicas agree on {lbl}"),
            || {
                let sets: Vec<Vec<(String, String)>> = http_addrs
                    .iter()
                    .filter_map(|a| {
                        let rows = query_rows(a, &sql, admin_auth)?;
                        Some(rows.iter().filter_map(row_pair).collect())
                    })
                    .collect();
                sets.len() == 3 && sets[0].len() == 1 && sets[0] == sets[1] && sets[1] == sets[2]
            },
        );
        // Check 5b must not be skipped when the read fails: a missing row is a failure.
        let pair = query_rows(&http_addrs[0], &sql, admin_auth)
            .and_then(|r| r.first().and_then(row_pair))
            .unwrap_or_else(|| panic!("read (event_id, created_at) for {lbl} from replica 1"));
        created_at_by_label.insert(lbl, pair.1);
    }
    let t42 = created_at_by_label
        .get("deploy-42")
        .expect("deploy-42 created_at recorded");
    let t43 = created_at_by_label
        .get("deploy-43")
        .expect("deploy-43 created_at recorded");
    assert!(
        t43 >= t42,
        "later insert created_at ({t43}) must be >= earlier insert created_at ({t42})"
    );

    // Batch a and b must have distinct event_ids, identical on every replica
    wait_until(
        Duration::from_secs(5),
        "batch a and b identical across replicas and distinct",
        || {
            let ra = query_rows(
                &http_addrs[0],
                "SELECT event_id, created_at FROM audit_events WHERE label = 'a'",
                admin_auth,
            );
            let rb = query_rows(
                &http_addrs[0],
                "SELECT event_id, created_at FROM audit_events WHERE label = 'b'",
                admin_auth,
            );
            let (Some(ra), Some(rb)) = (ra, rb) else {
                return false;
            };
            let (Some(pa), Some(pb)) = (ra.first().and_then(row_pair), rb.first().and_then(row_pair)) else {
                return false;
            };
            if pa.0 == pb.0 {
                return false;
            }
            http_addrs.iter().all(|a| {
                query_rows(
                    a,
                    "SELECT event_id, created_at FROM audit_events WHERE label = 'a'",
                    admin_auth,
                )
                .and_then(|r| r.first().and_then(row_pair))
                    == Some(pa.clone())
                    && query_rows(
                        a,
                        "SELECT event_id, created_at FROM audit_events WHERE label = 'b'",
                        admin_auth,
                    )
                    .and_then(|r| r.first().and_then(row_pair))
                        == Some(pb.clone())
            })
        },
    );

    // 4. Delete deploy-42 by event_id copied from replica 1; must be 0 everywhere and with replica 1 stopped
    let r0_rows = query_rows(
        &http_addrs[0],
        "SELECT event_id, created_at FROM audit_events WHERE label = 'deploy-42'",
        admin_auth,
    )
    .expect("query deploy-42 on replica 0");
    let (del_id, _) = row_pair(&r0_rows[0]).expect("row_pair");

    let del_sql = format!(r#"{{"query":"DELETE FROM audit_events WHERE event_id = '{del_id}'"}}"#);
    let (c, b) = http_request(
        &coord_addr,
        "POST",
        "/api/v1/query",
        &admin_json_hdrs,
        Some(del_sql.as_bytes()),
    )
    .expect("DELETE by event_id");
    assert_eq!(c, 200, "DELETE failed: {}", String::from_utf8_lossy(&b));

    wait_until(
        Duration::from_secs(5),
        "deploy-42 deleted on all 3 replicas",
        || {
            http_addrs.iter().all(|a| {
                query_rows(
                    a,
                    "SELECT event_id, created_at FROM audit_events WHERE label = 'deploy-42'",
                    admin_auth,
                )
                .is_some_and(|r| r.is_empty())
            })
        },
    );

    // Stop replica 1 (index 0) and confirm replicas 2 and 3 still return 0
    procs[0].stop_now();
    for a in &http_addrs[1..] {
        let rows = query_rows(
            a,
            "SELECT event_id, created_at FROM audit_events WHERE label = 'deploy-42'",
            admin_auth,
        )
        .expect("query surviving replica");
        assert!(rows.is_empty(), "surviving replica still had deploy-42");
    }

    drop(procs);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tra290_dynamic_defaults_no_auth() {
    run_dynamic_defaults_e2e("noauth");
}

#[test]
fn test_tra290_dynamic_defaults_policy_key() {
    run_dynamic_defaults_e2e("policy");
}

#[test]
fn test_tra290_dynamic_defaults_replayed_http_legacy_key() {
    run_dynamic_defaults_e2e("legacy");
}

/// Broadcast dimension tables: on a 2-shard cluster the coordinator copies every row of a
/// broadcast table to each shard, so it must fill omitted dynamic DEFAULTs once before that
/// fan-out. That includes DEFAULT forms its constant folder does not know (`now('UTC')`, and
/// `toUnixTimestamp64Nano(...)` over an expression, which each shard evaluates as the current
/// time in nanoseconds), so both shards store identical rows.
#[test]
fn test_tra290_broadcast_dimension_defaults_identical_across_shards() {
    let dir = make_temp_dir("broadcast_dim");
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let (s0_http, s1_http, coord_addr, mut procs) =
        retry_on_addr_in_use(3, "broadcast dimension 2-shard startup", |attempt| {
            let run_dir = dir.join(format!("try_{attempt}"));
            let s0_http = format!("127.0.0.1:{}", free_local_port());
            let s0_raft = format!("127.0.0.1:{}", free_local_port());
            let s1_http = format!("127.0.0.1:{}", free_local_port());
            let s1_raft = format!("127.0.0.1:{}", free_local_port());
            let coord_addr = format!("127.0.0.1:{}", free_local_port());

            let mut procs = Vec::new();
            for (sid, http, raft) in [(0u32, &s0_http, &s0_raft), (1u32, &s1_http, &s1_raft)] {
                let data_dir = run_dir.join(format!("s{sid}"));
                let sid_arg = sid.to_string();
                let peers_arg = format!("1={raft}");
                let mut cmd = Command::new(bin);
                cmd.args([
                    "serve",
                    "--data",
                    data_dir.to_str().unwrap(),
                    "--bind",
                    http.as_str(),
                    "--workers",
                    "2",
                    "--drain-secs",
                    "0",
                    "--scrub-interval-secs",
                    "0",
                    "--multi-raft-shard-id",
                    sid_arg.as_str(),
                    "--multi-raft-node-id",
                    "1",
                    "--multi-raft-bind",
                    raft.as_str(),
                    "--multi-raft-peers",
                    peers_arg.as_str(),
                ]);
                procs.push(
                    ManagedChild::spawn(
                        format!("shard_{sid}"),
                        &mut cmd,
                        run_dir.join(format!("shard_{sid}.stderr")),
                    )
                    .expect("spawn shard"),
                );
            }
            let shards_spec =
                format!("0=1@http://{s0_http}|{s0_raft},1=1@http://{s1_http}|{s1_raft}");
            let mut coord_cmd = Command::new(bin);
            coord_cmd.args([
                "coordinator",
                "--bind",
                coord_addr.as_str(),
                "--workers",
                "4",
                "--drain-secs",
                "0",
                "--multi-raft-shards",
                shards_spec.as_str(),
                "--broadcast-dimension-tables",
                "end_users",
            ]);
            procs.push(
                ManagedChild::spawn(
                    "coordinator",
                    &mut coord_cmd,
                    run_dir.join("coordinator.stderr"),
                )
                .expect("spawn coordinator"),
            );

            wait_ready_or_addr_in_use(
                Duration::from_secs(12),
                "2 shards + coordinator healthy",
                &mut procs,
                || {
                    [&s0_http, &s1_http, &coord_addr].iter().all(|a| {
                        http_request(a, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200)
                    })
                },
            )?;
            Ok((s0_http, s1_http, coord_addr, procs))
        });

    let json_hdrs = [("Content-Type", "application/json")];
    let (c, b) = http_request(
        &coord_addr,
        "POST",
        "/api/v1/query",
        &json_hdrs,
        Some(br#"{"query":"CREATE TABLE end_users (end_user_id String, event_id UUID DEFAULT generateUUIDv4(), seen_at DateTime DEFAULT now('UTC'), ver_ns UInt64 DEFAULT toUnixTimestamp64Nano(now64(9, 'UTC') + 0)) ENGINE = MergeTree() ORDER BY end_user_id"}"#),
    )
    .expect("create end_users");
    assert_eq!(c, 200, "create end_users failed: {}", String::from_utf8_lossy(&b));
    wait_until_with_children(
        Duration::from_secs(5),
        "both shards see end_users",
        &mut procs,
        || {
            [&s0_http, &s1_http]
                .iter()
                .all(|a| query_rows(a, "SELECT end_user_id FROM end_users", None).is_some())
        },
    );

    let (c, b) = http_request(
        &coord_addr,
        "POST",
        "/?query=INSERT%20INTO%20end_users%20FORMAT%20JSONEachRow",
        &[],
        Some(b"{\"end_user_id\":\"u1\"}\n{\"end_user_id\":\"u2\"}\n"),
    )
    .expect("insert end_users");
    assert_eq!(c, 200, "broadcast insert failed: {}", String::from_utf8_lossy(&b));

    let sql = "SELECT end_user_id, event_id, seen_at, ver_ns FROM end_users ORDER BY end_user_id";
    wait_until(
        Duration::from_secs(5),
        "both shards store identical broadcast rows with filled DEFAULTs",
        || {
            let (Some(r0), Some(r1)) = (
                query_rows(&s0_http, sql, None),
                query_rows(&s1_http, sql, None),
            ) else {
                return false;
            };
            r0.len() == 2 && r0 == r1
        },
    );
    let rows = query_rows(&s0_http, sql, None).expect("read end_users from shard 0");
    let cell = |row: &JsonValue, name: &str, pos: usize| -> JsonValue {
        row.get(name)
            .or_else(|| row.as_array().and_then(|a| a.get(pos)))
            .cloned()
            .unwrap_or(JsonValue::Null)
    };
    for row in &rows {
        for (name, pos) in [("event_id", 1usize), ("seen_at", 2), ("ver_ns", 3)] {
            assert!(
                !matches!(cell(row, name, pos), JsonValue::Null),
                "{name} must be filled: {row:?}"
            );
        }
    }
    assert_ne!(
        cell(&rows[0], "event_id", 1),
        cell(&rows[1], "event_id", 1),
        "each row gets its own UUID"
    );

    // An UPDATE sent to every shard that calls now64() is materialized once on the coordinator,
    // so both shards store the same value instead of each shard leader picking its own.
    let ver_before = cell(&rows[0], "ver_ns", 3);
    let (c, b) = http_request(
        &coord_addr,
        "POST",
        "/api/v1/query",
        &json_hdrs,
        Some(br#"{"query":"UPDATE end_users SET ver_ns = now64(9) WHERE end_user_id = 'u1'"}"#),
    )
    .expect("broadcast update");
    assert_eq!(c, 200, "broadcast update failed: {}", String::from_utf8_lossy(&b));
    let ver_sql = "SELECT ver_ns FROM end_users WHERE end_user_id = 'u1'";
    wait_until(
        Duration::from_secs(5),
        "both shards store the same updated ver_ns",
        || {
            let (Some(r0), Some(r1)) = (
                query_rows(&s0_http, ver_sql, None),
                query_rows(&s1_http, ver_sql, None),
            ) else {
                return false;
            };
            r0.len() == 1 && r0 == r1 && cell(&r0[0], "ver_ns", 0) != ver_before
        },
    );

    drop(procs);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tra290_standalone_serve_dynamic_defaults_positive_control() {
    let dir = make_temp_dir("standalone");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");
    let srv = spawn_server(db, "127.0.0.1:0", 2).expect("spawn server");
    let addr = srv.addr.to_string();

    let (c, _) = http_request(
        &addr,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json")],
        Some(br#"{"query":"CREATE TABLE audit_events (event_id UUID DEFAULT generateUUIDv4(), created_at DateTime64(6, 'UTC') DEFAULT now64(6, 'UTC'), label String) ENGINE = MergeTree() ORDER BY event_id"}"#),
    )
    .expect("create");
    assert_eq!(c, 200);

    let (c, _) = http_request(
        &addr,
        "POST",
        "/?query=INSERT%20INTO%20audit_events%20FORMAT%20JSONEachRow",
        &[],
        Some(b"{\"label\":\"s1\"}\n{\"label\":\"s2\"}\n"),
    )
    .expect("insert");
    assert_eq!(c, 200);

    let r1 = query_rows(
        &addr,
        "SELECT event_id, created_at FROM audit_events WHERE label = 's1'",
        None,
    )
    .unwrap();
    let r2 = query_rows(
        &addr,
        "SELECT event_id, created_at FROM audit_events WHERE label = 's2'",
        None,
    )
    .unwrap();
    let p1 = row_pair(&r1[0]).unwrap();
    let p2 = row_pair(&r2[0]).unwrap();
    assert_ne!(p1.0, p2.0);
    assert!(!p1.0.is_empty() && !p1.1.is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tra290_unit_3node_multiraft_sparse_rows_equal() {
    let dir = make_temp_dir("unit_3node");
    let mut dbs = Vec::new();
    let mut nodes = Vec::new();

    for i in 1..=3u64 {
        let mut cfg = MultiRaftNodeConfig::new(i, "127.0.0.1:0", dir.join(format!("mr_{i}")));
        cfg.heartbeat_ms = 100;
        cfg.election_timeout_ms = 1000;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn raft node"));
    }

    for (idx, node) in nodes.iter().enumerate() {
        let nid = (idx + 1) as u64;
        let db = Arc::new(
            TrajectDb::open(DbConfig::new(dir.join(format!("db_{nid}")))).expect("open db"),
        );
        dbs.push(db.clone());
        let peers: HashMap<u64, String> = nodes
            .iter()
            .filter(|n| n.node_id() != nid)
            .map(|n| (n.node_id(), n.addr().to_string()))
            .collect();
        node.add_shard(0, peers, db, None).expect("add shard 0");
    }

    let mut topology: HashMap<u32, Vec<ShardReplicaEndpoint>> = HashMap::new();
    topology.insert(
        0,
        nodes
            .iter()
            .map(|n| ShardReplicaEndpoint {
                node_id: n.node_id(),
                shard_id: 0,
                raft_addr: n.addr().to_string(),
                http_addr: n.addr().to_string(),
            })
            .collect(),
    );
    let router = ShardLeaderRouter::with_replicas(topology, None, "localhost");

    wait_until(Duration::from_secs(8), "3-node leader elected", || {
        nodes.iter().any(|n| {
            n.shard_status(0)
                .is_ok_and(|s| s.role == RaftRole::Leader && s.commit_index >= 1)
        })
    });

    router
        .propose_ddl_quorum(
            0,
            "CREATE TABLE audit_events (event_id UUID DEFAULT generateUUIDv4(), created_at DateTime64(6, 'UTC') DEFAULT now64(6, 'UTC'), label String) ENGINE = MergeTree() ORDER BY event_id".into(),
            None,
            Duration::from_secs(5),
        )
        .expect("create table");

    router
        .propose_custom_rows_quorum(
            0,
            "audit_events".into(),
            r#"[{"label":"u1"},{"label":"u2"}]"#.into(),
            None,
            Duration::from_secs(5),
        )
        .expect("propose sparse rows");

    wait_until(
        Duration::from_secs(5),
        "all 3 replicas have identical materialized rows",
        || {
            let mut per_node = Vec::new();
            for db in &dbs {
                let Ok(res) = db.query("SELECT event_id, created_at, label FROM audit_events ORDER BY label") else {
                    return false;
                };
                if res.rows.len() != 2 {
                    return false;
                }
                per_node.push(res.rows);
            }
            per_node[0] == per_node[1] && per_node[1] == per_node[2] && per_node[0][0][0] != per_node[0][1][0]
        },
    );

    let _ = fs::remove_dir_all(&dir);
}
