//! Public engine and HTTP route regressions. These tests also run against an earlier revision.
use std::{fs, path::PathBuf, sync::Barrier, thread};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::server::{http::HttpRequest, routes::handle_request};
use trajectdb::{DatasetSnapshot, SpanId, TrajectDb};

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("tdb_eval_{}", SpanId::new_random().to_hex())))
    }

    fn open(&self) -> TrajectDb {
        TrajectDb::open_path(&self.0).unwrap()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn api(db: &TrajectDb, uri: &str, body: &str, expected: u16) -> JsonValue {
    let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
    let resp = handle_request(
        db,
        &HttpRequest {
            method: if body.is_empty() { "GET" } else { "POST" }.into(),
            path: format!("/api/v1/{path}"),
            query: query.into(),
            headers: Default::default(),
            body: body.as_bytes().to_vec(),
        },
    );
    let text = String::from_utf8(resp.body).unwrap();
    assert_eq!(resp.status, expected, "{uri} returned {text}");
    json::parse(&text).unwrap()
}

fn ids(snapshot: &JsonValue) -> Vec<&str> {
    snapshot
        .get("items")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item.get("item_id").unwrap().as_str().unwrap())
        .collect()
}

const FIRST: &str =
    r#"{"name":"golden","items":[{"item_id":"a"},{"item_id":"b"},{"item_id":"c"}]}"#;
const SECOND: &str = r#"{"name":"golden","items":[{"item_id":"d"}]}"#;
const DUP: &str = r#"{"name":"golden","version":1,"items":[{"item_id":"z"}]}"#;

#[test]
fn explicit_and_promote_control() {
    let dir = TempDir::new();
    let db = dir.open();
    let first = api(&db, "datasets", FIRST, 201);
    assert_eq!(first.get("version").unwrap().as_u64(), Some(1));
    assert_eq!(ids(&first), ["a", "b", "c"]);
    let five = api(
        &db,
        "datasets",
        r#"{"name":"golden","version":5,"items":[{"item_id":"five"}]}"#,
        201,
    );
    assert_eq!(api(&db, "datasets/golden?version=5", "", 200), five);
    let six = api(
        &db,
        "datasets/promote",
        r#"{"name":"golden","trace_ids":["run-6"]}"#,
        201,
    );
    assert_eq!(six.get("version").unwrap().as_u64(), Some(6));
    assert_eq!(six.get("parent_version").unwrap().as_u64(), Some(5));
    assert_eq!(api(&db, "datasets/golden", "", 200), six);
}

#[test]
fn snapshot_history_across_flush_and_wal() {
    let dir = TempDir::new();
    let db = dir.open();
    let first = api(&db, "datasets", FIRST, 201);
    api(
        &db,
        "experiments",
        r#"{"name":"exp_a","dataset_name":"golden","dataset_version":1}"#,
        201,
    );
    api(&db, "admin/flush", "{}", 200);
    let second = api(&db, "datasets", SECOND, 201);
    let check = |db: &TrajectDb| {
        assert_eq!(api(db, "datasets/golden?version=1", "", 200), first);
        assert_eq!(second.get("version").unwrap().as_u64(), Some(2));
        assert_eq!(second.get("parent_version").unwrap().as_u64(), Some(1));
        assert_eq!(ids(&second), ["d"]);
        assert_eq!(api(db, "datasets/golden", "", 200), second);
        assert_eq!(api(db, "datasets/golden?version=2", "", 200), second);
        api(db, "datasets", DUP, 409);
        let rows = db
            .query("SELECT item_id FROM dataset('golden', 1) ORDER BY item_id")
            .unwrap()
            .rows;
        assert_eq!(
            rows.iter()
                .map(|r| r[0].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["a", "b", "c"]
        );
    };
    check(&db);
    drop(db);
    let db = dir.open();
    check(&db);
    api(&db, "admin/flush", "{}", 200);
    check(&db);
}

#[test]
fn explicit_duplicate() {
    let dir = TempDir::new();
    let db = dir.open();
    let first = api(&db, "datasets", FIRST, 201);
    api(&db, "datasets", DUP, 409);
    assert_eq!(api(&db, "datasets/golden", "", 200), first);
    api(
        &db,
        "datasets/promote",
        r#"{"name":"golden","trace_ids":["run-2"]}"#,
        201,
    );
    api(&db, "datasets", r#"{"name":"golden","version":2}"#, 409);
}

#[test]
fn older_timestamp_conflicts() {
    let dir = TempDir::new();
    let db = dir.open();
    let first = api(&db, "datasets", FIRST, 201);
    api(
        &db,
        "datasets",
        r#"{"name":"golden","version":1,"created_ns":1}"#,
        409,
    );
    assert_eq!(api(&db, "datasets/golden", "", 200), first);
}

#[test]
fn direct_write() {
    let dir = TempDir::new();
    let db = dir.open();
    let snapshot = |s| DatasetSnapshot::from_json(&json::parse(s).unwrap()).unwrap();
    let first = db.put_dataset(snapshot(FIRST)).unwrap();
    let err = db.put_dataset(snapshot(DUP)).unwrap_err();
    assert!(err.to_string().contains("already exists"), "{err}");
    assert_eq!(db.get_dataset("golden", Some(1)).unwrap(), Some(first));
    assert_eq!(db.put_dataset(snapshot(SECOND)).unwrap().version, 2);
}

#[test]
fn concurrent_posts() {
    let dir = TempDir::new();
    let db = dir.open();
    let barrier = Barrier::new(2);
    let mut saved = thread::scope(|scope| {
        [FIRST, SECOND]
            .map(|body| {
                scope.spawn(|| {
                    barrier.wait();
                    api(&db, "datasets", body, 201)
                })
            })
            .map(|join| join.join().unwrap())
    });
    saved.sort_by_key(|s| s.get("version").unwrap().as_u64());
    for (i, snapshot) in saved.iter().enumerate() {
        assert_eq!(
            snapshot.get("version").unwrap().as_u64(),
            Some(i as u64 + 1)
        );
        assert_eq!(
            api(&db, &format!("datasets/golden?version={}", i + 1), "", 200),
            *snapshot
        );
    }
}

#[test]
fn versions_cannot_wrap_or_cross_names() {
    let dir = TempDir::new();
    let db = dir.open();
    for version in ["4294967296", "-1", "null", "0"] {
        api(
            &db,
            "datasets",
            &format!(r#"{{"name":"golden","version":{version}}}"#),
            400,
        );
    }
    api(
        &db,
        "datasets",
        r#"{"name":"golden:variant","version":8}"#,
        201,
    );
    assert_eq!(
        api(&db, "datasets", FIRST, 201)
            .get("version")
            .unwrap()
            .as_u64(),
        Some(1)
    );
    api(
        &db,
        "datasets",
        r#"{"name":"golden","version":4294967295}"#,
        201,
    );
    api(&db, "datasets", SECOND, 409);
    api(
        &db,
        "datasets/promote",
        r#"{"name":"golden","trace_ids":[]}"#,
        409,
    );
}

#[test]
fn wal_contains_only_decided_versions() {
    let leader_dir = TempDir::new();
    let follower_dir = TempDir::new();
    let leader = leader_dir.open();
    let follower = follower_dir.open();
    let first = api(&leader, "datasets", FIRST, 201);
    let second = api(&leader, "datasets", SECOND, 201);
    let before = leader.wal_entries_since(0, 100).unwrap().len();
    api(&leader, "datasets", DUP, 409);
    let entries = leader.wal_entries_since(0, 100).unwrap();
    assert_eq!(entries.len(), before);
    follower.apply_replicated_wal_entries(entries).unwrap();
    assert_eq!(api(&follower, "datasets/golden?version=1", "", 200), first);
    assert_eq!(api(&follower, "datasets/golden?version=2", "", 200), second);
}

#[test]
fn sibling_ingress_validates_dataset_names() {
    let dir = TempDir::new();
    let db = dir.open();
    for bad in ["", "bad name", "a/b", "a?b", "a#b"] {
        // 1. POST /api/v1/datasets/promote
        api(
            &db,
            "datasets/promote",
            &format!(r#"{{"name":"{bad}","trace_ids":[]}}"#),
            400,
        );
        // 2. Rust API put_dataset
        let snap = DatasetSnapshot {
            name: bad.into(),
            version: 0,
            description: String::new(),
            items: Vec::new(),
            created_ns: 0,
            parent_version: None,
        };
        assert!(
            db.put_dataset(snap).is_err(),
            "put_dataset must reject invalid name {bad:?}"
        );
        // 3. Rust API promote_traces_to_dataset
        assert!(
            db.promote_traces_to_dataset(bad, &[], "").is_err(),
            "promote_traces_to_dataset must reject invalid name {bad:?}"
        );
        // 4. ATQL PROMOTE TRACES ... TO DATASET
        let sql = format!("PROMOTE TRACES WHERE status = 'ok' TO DATASET '{bad}'");
        assert!(
            db.query(&sql).is_err(),
            "ATQL PROMOTE must reject invalid name {bad:?}"
        );
    }
}

#[test]
fn coordinator_get_decodes_percent_encoded_dataset_name() {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;
    use trajectdb::cluster::coordinator::{
        parse_shard_spec, spawn_coordinator_with_config, CoordinatorConfig,
    };
    use trajectdb::server::http::spawn_server;

    let d0 = TempDir::new();
    let d1 = TempDir::new();
    let d2 = TempDir::new();
    let d3 = TempDir::new();
    let s0 = spawn_server(d0.open(), "127.0.0.1:0", 2).unwrap();
    let s1 = spawn_server(d1.open(), "127.0.0.1:0", 2).unwrap();
    let s2 = spawn_server(d2.open(), "127.0.0.1:0", 2).unwrap();
    let s3 = spawn_server(d3.open(), "127.0.0.1:0", 2).unwrap();
    let ring = parse_shard_spec(&format!(
        "0=http://{},1=http://{},2=http://{},3=http://{}",
        s0.addr, s1.addr, s2.addr, s3.addr
    ))
    .unwrap();
    let coord =
        spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();

    let send = |method: &str, path: &str, body: &str| -> (u16, JsonValue) {
        let mut stream = TcpStream::connect(&coord.addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(req.as_bytes()).unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).unwrap();
        let (head, body_str) = raw.split_once("\r\n\r\n").unwrap();
        let status: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        (status, json::parse(body_str).unwrap())
    };

    // Exercise multiple valid names containing percent-encoded characters across 4 shards so
    // raw-vs-decoded shard routing divergence is deterministically tested.
    for (name, encoded) in [
        ("golden:variant", "golden%3Avariant"),
        ("eval:v1:prod", "eval%3Av1%3Aprod"),
        ("team+alpha", "team%2Balpha"),
        ("bench:set:42", "bench%3Aset%3A42"),
    ] {
        let payload = format!(r#"{{"name":"{name}","items":[{{"item_id":"x1"}}]}}"#);
        let (st_post, created) = send("POST", "/api/v1/datasets", &payload);
        assert_eq!(st_post, 201, "POST {name}: {created:?}");
        let (st_get, fetched) = send("GET", &format!("/api/v1/datasets/{encoded}"), "");
        assert_eq!(st_get, 200, "GET /api/v1/datasets/{encoded}: {fetched:?}");
        assert_eq!(fetched.get("name").and_then(|v| v.as_str()), Some(name));
        assert_eq!(fetched.get("version").and_then(|v| v.as_u64()), Some(1));
    }
    // A literal '+' in a path segment is not a space.
    let (st, fetched) = send("GET", "/api/v1/datasets/team+alpha", "");
    assert_eq!(st, 200, "GET /api/v1/datasets/team+alpha: {fetched:?}");
    assert_eq!(fetched.get("name").and_then(|v| v.as_str()), Some("team+alpha"));
    drop(coord);
    drop((s0, s1, s2, s3));
}

const TRACE_IDS: [&str; 3] = [
    "run-42-trace",
    "550e8400-e29b-41d4-a716-446655440000",
    "4bf92f3577b34da6a3ce929d0e0e4736",
];

fn seed_sources(db: &TrajectDb) {
    api(
        db,
        "spans",
        r#"{"spans":[
        {"trace_id":"run-42-trace","span_id":"00f067aa0ba902b7","name":"chat","kind":"LLM","model":"claude-4-sonnet"},
        {"trace_id":"550e8400-e29b-41d4-a716-446655440000","span_id":"00f067aa0ba902b8","name":"chat","kind":"LLM","model":"claude-4-sonnet"},
        {"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b9","name":"chat","kind":"LLM","model":"claude-4-sonnet"}
    ]}"#,
        201,
    );
    api(
        db,
        "scores",
        r#"[
        {"trace_id":"run-42-trace","name":"correctness","value":1},
        {"trace_id":"550e8400-e29b-41d4-a716-446655440000","name":"correctness","value":1},
        {"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","name":"correctness","value":1}
    ]"#,
        201,
    );
}

const SOURCES: &str = r#"{"name":"golden","items":[
    {"item_id":"q1","source_trace_id":"run-42-trace"},
    {"item_id":"q2","source_trace_id":"550e8400-e29b-41d4-a716-446655440000"},
    {"item_id":"q3","source_trace_id":"4bf92f3577b34da6a3ce929d0e0e4736"}
]}"#;

fn trace_ids(snapshot: &JsonValue) -> Vec<&str> {
    snapshot
        .get("items")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item.get("source_trace_id").unwrap().as_str().unwrap())
        .collect()
}

fn score_join(db: &TrajectDb, name: &str) -> Vec<String> {
    let rows = db.query(&format!("SELECT d.item_id, s.value_num FROM dataset('{name}') d JOIN scores s ON s.trace_id = d.source_trace_id ORDER BY d.item_id")).unwrap().rows;
    rows.iter()
        .map(|row| {
            assert_eq!(row[1].as_f64(), Some(1.0));
            row[0].as_str().unwrap().to_string()
        })
        .collect()
}

#[test]
fn controls_and_legacy_snapshot() {
    let dir = TempDir::new();
    let db = dir.open();
    seed_sources(&db);
    for table in ["traces", "scores"] {
        let rows = db
            .query(&format!("SELECT trace_id FROM {table}"))
            .unwrap()
            .rows;
        assert_eq!(rows.len(), 3);
        for id in TRACE_IDS {
            assert!(
                rows.iter().any(|row| row[0].as_str() == Some(id)),
                "{rows:?}"
            );
        }
    }
    api(&db, "datasets", SOURCES, 201);
    let joined = score_join(&db, "golden");
    assert!(
        joined.ends_with(&["q2".to_string(), "q3".to_string()]),
        "{joined:?}"
    );
    let old = DatasetSnapshot::decode_bin(br#"{"name":"legacy","version":1,"items":[{"item_id":"old","source_trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","source_span_id":"00f067aa0ba902b9"}]}"#).unwrap();
    db.put_dataset(old).unwrap();
    let legacy = api(&db, "datasets/legacy", "", 200);
    assert_eq!(trace_ids(&legacy), [TRACE_IDS[2]]);
}

#[test]
fn http_and_sql_round_trip() {
    let dir = TempDir::new();
    let db = dir.open();
    seed_sources(&db);
    let created = api(&db, "datasets", SOURCES, 201);
    assert_eq!(trace_ids(&created), TRACE_IDS);
    let check = |db: &TrajectDb| {
        assert_eq!(api(db, "datasets/golden", "", 200), created);
        let rows = db
            .query("SELECT item_id, source_trace_id FROM dataset('golden') ORDER BY item_id")
            .unwrap()
            .rows;
        assert_eq!(rows.len(), 3);
        for (i, row) in rows.iter().enumerate() {
            assert_eq!(
                row,
                &[
                    JsonValue::String(format!("q{}", i + 1)),
                    JsonValue::String(TRACE_IDS[i].into())
                ]
            );
        }
    };
    check(&db);
    drop(db);
    check(&dir.open());
}

#[test]
fn join_after_reopen() {
    let dir = TempDir::new();
    let db = dir.open();
    seed_sources(&db);
    api(&db, "datasets", SOURCES, 201);
    db.flush().unwrap();
    drop(db);
    let db = dir.open();
    assert_eq!(score_join(&db, "golden"), ["q1", "q2", "q3"]);
    let joined = db.query("SELECT d.item_id FROM dataset('golden') d JOIN traces t ON t.trace_id = d.source_trace_id ORDER BY d.item_id").unwrap();
    assert_eq!(joined.rows.len(), 3);
}

fn check_promotion(sql: bool) {
    let dir = TempDir::new();
    let db = dir.open();
    seed_sources(&db);
    db.flush().unwrap();
    if sql {
        db.query("PROMOTE TO DATASET 'promoted' FROM TRACES WHERE trace_id = 'run-42-trace'")
            .unwrap();
    } else {
        let result = api(
            &db,
            "datasets/promote",
            r#"{"name":"promoted","trace_ids":["run-42-trace","run-42-trace"]}"#,
            201,
        );
        assert_eq!(trace_ids(&result), [TRACE_IDS[0]]);
    }
    let check = |db: &TrajectDb| {
        let rows = db
            .query("SELECT item_id, source_trace_id FROM dataset('promoted')")
            .unwrap()
            .rows;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0][1].as_str(), Some(TRACE_IDS[0]));
        assert_eq!(score_join(db, "promoted"), [rows[0][0].as_str().unwrap()]);
    };
    check(&db);
    drop(db);
    check(&dir.open());
}

#[test]
fn sql_promotion() {
    check_promotion(true);
}

#[test]
fn http_promotion() {
    check_promotion(false);
}

#[test]
fn source_span_spelling() {
    let dir = TempDir::new();
    let db = dir.open();
    api(
        &db,
        "spans",
        r#"{"spans":[{"trace_id":"request","span_id":"step-42","name":"tool"}]}"#,
        201,
    );
    api(
        &db,
        "datasets/promote",
        r#"{"name":"promoted","trace_ids":["request"]}"#,
        201,
    );
    api(
        &db,
        "datasets",
        r#"{"name":"direct","items":[{"item_id":"q","source_trace_id":"request","source_span_id":"step-42","metadata":{"topic":"tools"}}]}"#,
        201,
    );
    drop(db);
    let db = dir.open();
    for name in ["direct", "promoted"] {
        let snap = api(&db, &format!("datasets/{name}"), "", 200);
        let item = &snap.get("items").unwrap().as_array().unwrap()[0];
        assert_eq!(
            item.get("source_span_id").unwrap().as_str(),
            Some("step-42")
        );
        if name == "direct" {
            assert_eq!(
                item.get("metadata").unwrap(),
                &json::parse(r#"{"topic":"tools"}"#).unwrap()
            );
        }
        let rows = db
            .query(&format!("SELECT source_span_id FROM dataset('{name}')"))
            .unwrap()
            .rows;
        assert_eq!(rows[0][0].as_str(), Some("step-42"));
    }
}
