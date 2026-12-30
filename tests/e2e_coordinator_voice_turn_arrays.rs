//! `POST /api/v1/voice/turns` with a JSON array through a coordinator: each turn is stored on the
//! shard that owns its trace, a resend stores nothing twice, and an array for one shard behaves
//! like any other keyed write.

use super::cluster_http_common::*;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::eval::derive_session_trace_id;

const TURNS: &str = "/api/v1/voice/turns";

fn sql(addr: &str, query: &str) -> Vec<Vec<String>> {
    let body = JsonValue::Object(std::collections::BTreeMap::from([(
        "query".to_string(),
        JsonValue::String(query.into()),
    )]));
    let (status, resp) = http_request(addr, "POST", "/api/v1/query", &body.to_canonical_string());
    assert_eq!(status, 200, "{query}: {resp}");
    query_rows(&resp)
}

fn turn_ids(addr: &str) -> Vec<String> {
    let mut ids: Vec<String> = sql(addr, "SELECT turn_id FROM voice_turns")
        .into_iter()
        .map(|row| row[0].clone())
        .collect();
    ids.sort();
    ids
}

fn reply_ids(resp: &str) -> Vec<String> {
    json::parse(resp)
        .unwrap()
        .as_array()
        .unwrap_or_else(|| panic!("not an array: {resp}"))
        .iter()
        .map(|t| t.get("turn_id").and_then(|v| v.as_str()).unwrap().to_string())
        .collect()
}

struct Cluster {
    _dir: std::path::PathBuf,
    _guards: Vec<ChildGuard>,
    shards: Vec<String>,
    coord: String,
    /// `traces[i]` is owned by shard `i`.
    traces: [String; 2],
}

/// Two shards and a coordinator. The owner of each trace is learned by writing one turn for it.
fn two_shards(tag: &str) -> Cluster {
    let dir = make_temp_dir(tag);
    let (g0, s0) = spawn_shard(&dir, "s0");
    let (g1, s1) = spawn_shard(&dir, "s1");
    let shards = vec![s0, s1];
    let (gc, coord) = spawn_coordinator(&shards, &[]);
    let mut traces = [String::new(), String::new()];
    for i in 1..200u32 {
        let trace = format!("{i:032x}");
        let probe = format!("probe_{i}");
        let turn = format!(r#"{{"trace_id":"{trace}","turn_id":"{probe}","turn_index":1}}"#);
        let (status, resp) = http_request(&coord, "POST", TURNS, &turn);
        assert_eq!(status, 201, "{resp}");
        let owner = usize::from(!turn_ids(&shards[0]).contains(&probe));
        if traces[owner].is_empty() {
            traces[owner] = trace;
        }
        if traces.iter().all(|t| !t.is_empty()) {
            break;
        }
    }
    assert!(traces.iter().all(|t| !t.is_empty()));
    Cluster {
        _dir: dir,
        _guards: vec![gc, g0, g1],
        shards,
        coord,
        traces,
    }
}

fn without_probes(ids: Vec<String>) -> Vec<String> {
    ids.into_iter().filter(|id| !id.starts_with("probe_")).collect()
}

#[test]
fn coordinator_routes_each_voice_turn_to_its_trace_shard() {
    let c = two_shards("voice_routes");
    let [a, b] = &c.traces;
    let body = format!(
        r#"[{{"trace_id":"{a}","turn_id":"t1"}},{{"trace_id":"{b}","turn_id":"t2"}},{{"trace_id":"{a}","turn_id":"t3"}}]"#
    );
    let (status, resp) = http_request(&c.coord, "POST", TURNS, &body);
    assert_eq!(status, 201, "{resp}");
    assert_eq!(reply_ids(&resp), ["t1", "t2", "t3"]);
    assert_eq!(without_probes(turn_ids(&c.shards[0])), ["t1", "t3"]);
    assert_eq!(without_probes(turn_ids(&c.shards[1])), ["t2"]);
    let (status, sync) =
        http_request(&c.coord, "GET", &format!("/api/v1/multimodal/sync/{a}"), "");
    assert_eq!(status, 200, "{sync}");
    assert!(sync.contains("t1") && sync.contains("t3") && !sync.contains("t2"), "{sync}");
}

#[test]
fn coordinator_voice_turn_array_resend_stores_each_turn_once() {
    let c = two_shards("voice_resend");
    let a = &c.traces[0];
    let before: usize = c.shards.iter().map(|s| turn_ids(s).len()).sum();
    let body = format!(
        r#"[{{"trace_id":"{a}","turn_id":"r1","turn_index":1}},{{"trace_id":"{a}","turn_id":"r2","turn_index":2}}]"#
    );
    for _ in 0..6 {
        let (status, resp) = http_request(&c.coord, "POST", TURNS, &body);
        assert_eq!(status, 201, "{resp}");
    }
    let count = sql(&c.coord, "SELECT count() FROM voice_turns");
    assert_eq!(count, vec![vec![(before + 2).to_string()]]);
}

#[test]
fn coordinator_voice_turns_with_only_a_session_id_keep_one_trace() {
    let c = two_shards("voice_session");
    let body = r#"[{"session_id":"s1","turn_id":"u1","turn_index":1},{"session_id":"s1","turn_id":"u2","turn_index":2}]"#;
    for _ in 0..2 {
        let (status, resp) = http_request(&c.coord, "POST", TURNS, body);
        assert_eq!(status, 201, "{resp}");
    }
    let mut rows = sql(&c.coord, "SELECT trace_id, turn_id FROM voice_turns");
    rows.retain(|row| !row[1].starts_with("probe_"));
    rows.sort();
    let trace = derive_session_trace_id("s1").to_hex();
    assert_eq!(
        rows,
        vec![vec![trace.clone(), "u1".into()], vec![trace, "u2".into()]]
    );
}

#[test]
fn coordinator_voice_turn_array_bad_item_stores_nothing() {
    let c = two_shards("voice_bad");
    let before: Vec<Vec<String>> = c.shards.iter().map(|s| turn_ids(s)).collect();
    let [a, b] = &c.traces;
    for bad in [r#""bad""#, r#"{"trace_id":"not a trace","turn_id":"x"}"#] {
        let body = format!(
            r#"[{{"trace_id":"{a}","turn_id":"t1"}},{{"trace_id":"{b}","turn_id":"t2"}},{bad}]"#
        );
        let (status, resp) = http_request(&c.coord, "POST", TURNS, &body);
        // Free-form trace IDs are accepted, so only a refused item must store nothing.
        if status == 400 {
            let after: Vec<Vec<String>> = c.shards.iter().map(|s| turn_ids(s)).collect();
            assert_eq!(after, before, "{bad}: {resp}");
        } else {
            assert_ne!(bad, r#""bad""#, "{status} {resp}");
        }
    }
    let (status, resp) = http_request(&c.coord, "POST", TURNS, "[]");
    assert_eq!((status, resp.trim()), (201, "[]"));
}

/// A shard that is down fails its turns only, and the reply names both shards.
#[test]
fn coordinator_voice_turn_array_names_the_shards_that_failed() {
    let mut c = two_shards("voice_partial");
    let [a, b] = c.traces.clone();
    drop(c._guards.pop());
    let body = format!(
        r#"[{{"trace_id":"{a}","turn_id":"p1"}},{{"trace_id":"{b}","turn_id":"p2"}}]"#
    );
    let (status, resp) = http_request(&c.coord, "POST", TURNS, &body);
    assert!(status >= 500, "{status} {resp}");
    let v = json::parse(&resp).unwrap();
    assert_eq!(v.get("partial_commit").and_then(|x| x.as_bool()), Some(true), "{resp}");
    let committed = v.get("committed_shards").unwrap().to_canonical_string();
    assert_eq!(committed, "[0]", "{resp}");
    assert!(resp.contains("failed_shards"), "{resp}");
    assert_eq!(without_probes(turn_ids(&c.shards[0])), ["p1"]);
}

type SeenRequests = Arc<Mutex<Vec<(String, String)>>>;

/// A shard stand-in that records `(lower-case head, body)` and always gives the same answer.
fn fake_shard(status: u16, reply: &'static str) -> (String, SeenRequests) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let seen: SeenRequests = Arc::default();
    let log = Arc::clone(&seen);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let mut raw = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let text = String::from_utf8_lossy(&raw).into_owned();
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let head = head.to_ascii_lowercase();
                    let want = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    if body.len() >= want {
                        log.lock().unwrap().push((head, body.to_string()));
                        break;
                    }
                }
                match s.read(&mut chunk) {
                    Ok(n) if n > 0 => raw.extend_from_slice(&chunk[..n]),
                    _ => break,
                }
            }
            let _ = write!(
                s,
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                reply.len()
            );
        }
    });
    (addr, seen)
}

/// An array for one shard is forwarded byte for byte with the caller's idempotency key, and the
/// shard's refusal reaches the caller unchanged.
#[test]
fn coordinator_voice_turn_array_for_one_shard_passes_through() {
    const REFUSAL: &str = r#"{"error":"role reader may not write","hint":"ask an admin"}"#;
    let (addr, seen) = fake_shard(403, REFUSAL);
    let mut ring = ConsistentHashRing::new(64);
    ring.add_shard(0, vec![format!("http://{addr}")]);
    let coord = trajectdb::cluster::coordinator::spawn_coordinator(ring, "127.0.0.1:0").unwrap();
    let body = r#"[ {"turn_id":"b", "trace_id":"00000000000000000000000000000001"}, {"turn_id":"a", "trace_id":"00000000000000000000000000000002"} ]"#;
    let (status, _, resp) = http_raw(
        &coord.addr,
        "POST",
        TURNS,
        &[("Idempotency-Key", "retry-7")],
        body.as_bytes(),
    );
    assert_eq!(status, 403);
    assert_eq!(String::from_utf8_lossy(&resp), REFUSAL);
    let seen = seen.lock().unwrap();
    let (head, sent) = seen
        .iter()
        .find(|(head, _)| head.starts_with("post /api/v1/voice/turns"))
        .expect("the shard must see the write");
    assert_eq!(sent, body);
    assert!(
        head.lines().any(|l| l.trim() == "idempotency-key: retry-7"),
        "{head}"
    );
}

/// With a query string and no turn IDs, every replica of a Multi-Raft shard stores the same IDs
/// and timestamps.
#[test]
fn voice_turn_array_with_a_query_string_is_identical_on_every_replica() {
    let dir = make_temp_dir("voice_replicas");
    let http: Vec<String> = (0..3).map(|_| format!("127.0.0.1:{}", free_port())).collect();
    let raft: Vec<String> = (0..3).map(|_| format!("127.0.0.1:{}", free_port())).collect();
    let peers = raft
        .iter()
        .enumerate()
        .map(|(i, a)| format!("{}={a}", i + 1))
        .collect::<Vec<_>>()
        .join(",");
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let spawn = |args: &[&str]| {
        ChildGuard(
            Command::new(bin)
                .args(args)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn"),
        )
    };
    let _nodes: Vec<ChildGuard> = (0..3)
        .map(|i| {
            spawn(&[
                "serve",
                "--bind",
                &http[i],
                "--data",
                dir.join(format!("r{i}")).to_str().unwrap(),
                "--multi-raft-shard-id",
                "0",
                "--multi-raft-node-id",
                &(i + 1).to_string(),
                "--multi-raft-bind",
                &raft[i],
                "--multi-raft-peers",
                &peers,
            ])
        })
        .collect();
    for addr in &http {
        wait_ready(addr, Duration::from_secs(30));
    }
    let spec = (0..3)
        .map(|i| format!("{}@http://{}|{}", i + 1, http[i], raft[i]))
        .collect::<Vec<_>>()
        .join("+");
    let coord = format!("127.0.0.1:{}", free_port());
    let spec = format!("0={spec}");
    let _coord = spawn(&["coordinator", "--bind", &coord, "--multi-raft-shards", &spec]);
    wait_ready(&coord, Duration::from_secs(30));

    let body = r#"[{"session_id":"q1","turn_index":1,"spoken_text":"hi"},{"session_id":"q1","turn_index":2,"spoken_text":"there"}]"#;
    let deadline = Instant::now() + Duration::from_secs(30);
    let ids = loop {
        let (status, resp) = http_request(&coord, "POST", "/api/v1/voice/turns?x=1", body);
        if status == 201 {
            break reply_ids(&resp);
        }
        assert!(Instant::now() < deadline, "{status} {resp}");
        std::thread::sleep(Duration::from_millis(150));
    };
    assert_eq!(ids.len(), 2);
    let read = |addr: &str| {
        let mut rows = sql(
            addr,
            "SELECT turn_id, trace_id, speech_start_ns, speech_end_ns FROM voice_turns",
        );
        rows.sort();
        rows
    };
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let replicas: Vec<_> = http.iter().map(|a| read(a)).collect();
        if replicas.iter().all(|rows| rows.len() >= 2) {
            assert_eq!(replicas[0], replicas[1]);
            assert_eq!(replicas[0], replicas[2]);
            assert!(ids.iter().all(|id| replicas[0].iter().any(|row| &row[0] == id)));
            break;
        }
        assert!(Instant::now() < deadline, "{replicas:?}");
        std::thread::sleep(Duration::from_millis(100));
    }
}
