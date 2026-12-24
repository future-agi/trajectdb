use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

use trajectdb::cluster::coordinator::{
    CoordinatorConfig, parse_shard_spec, spawn_coordinator_with_config,
};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::error::Result;
use trajectdb::eval::stats::pass_pow_k;
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{SpanId, TraceId, now_unix_nanos};
use trajectdb::model::span::Span;
use trajectdb::server::http::{HttpRequest, spawn_server};
use trajectdb::server::routes::handle_request;
use trajectdb::{DbConfig, TrajectDb};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "tra357_{tag}_{}",
            TraceId::new_random().to_hex()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Extract the published "Experiment leaderboard" SQL directly from docs/sql/functions-aggregate.md
/// so this test validates the exact query users copy from the documentation.
fn published_leaderboard_sql() -> String {
    let md = std::fs::read_to_string("docs/sql/functions-aggregate.md")
        .expect("read docs/sql/functions-aggregate.md");
    let marker = "-- Experiment leaderboard";
    let start = md.find(marker).expect("leaderboard comment in docs");
    let rest = &md[start..];
    let end = rest.find("```").expect("closing code fence in docs");
    rest[..end].trim().to_string()
}

fn make_score(tid: TraceId, exp: &str, item: &str, passed: bool, idx: u64) -> EvalScore {
    let base = now_unix_nanos();
    EvalScore {
        score_id: format!("sc_{exp}_{item}_{idx}"),
        trace_id: tid,
        span_id: None,
        name: "correctness".into(),
        value_num: Some(if passed { 1.0 } else { 0.0 }),
        value_bool: Some(passed),
        value_cat: None,
        source: ScoreSource::LlmJudge,
        evaluator_version: "judge-v1".into(),
        rationale: String::new(),
        experiment_id: exp.into(),
        dataset_item_id: item.into(),
        created_ns: base + idx,
        version_ns: base + idx,
    }
}

#[test]
fn published_leaderboard_matches_diff_and_scale() -> Result<()> {
    let leaderboard_sql = published_leaderboard_sql();
    let dir = TempDir::new("leaderboard_and_diff");
    let db = TrajectDb::open(DbConfig::new(&dir.0))?;

    // Check 1: 6 scores — q1 (3 true), q2 (3 false).
    let mut scores = Vec::new();
    let mut spans = Vec::new();
    let now = now_unix_nanos();
    for i in 1..=6u8 {
        let tid = TraceId([i; 16]);
        let (item, passed) = if i <= 3 { ("q1", true) } else { ("q2", false) };
        scores.push(make_score(tid, "exp_a", item, passed, i as u64));
        spans.push(Span {
            trace_id: tid,
            span_id: SpanId(u64::from(i).to_be_bytes()),
            start_ns: now,
            end_ns: now + 1000,
            name: "run".into(),
            experiment_id: "exp_a".into(),
            dataset_item_id: item.into(),
            ..Span::default()
        });
    }
    db.put_scores(scores)?;

    let res = db.query(&leaderboard_sql)?;
    assert_eq!(res.rows.len(), 1, "expected 1 experiment row, got {:?}", res.rows);
    let r = &res.rows[0];
    assert_eq!(r[0], JsonValue::String("exp_a".into()));
    assert_eq!(r[1].as_i64(), Some(6));
    assert!((r[2].as_f64().unwrap() - 0.5).abs() < 1e-6, "pass_at_1={:?}", r[2]);
    assert!((r[3].as_f64().unwrap() - 0.5).abs() < 1e-6, "pass_at_5={:?}", r[3]);
    assert!((r[4].as_f64().unwrap() - 0.5).abs() < 1e-6, "pass_pow_3={:?}", r[4]);

    // Check 2: Compare with DIFF EXPERIMENTS and POST /api/v1/experiments/diff.
    let tid_b = TraceId([0x99; 16]);
    spans.push(Span {
        trace_id: tid_b,
        span_id: SpanId(99u64.to_be_bytes()),
        start_ns: now,
        end_ns: now + 1000,
        name: "run".into(),
        experiment_id: "exp_b".into(),
        dataset_item_id: "q1".into(),
        ..Span::default()
    });
    db.ingest_spans(spans)?;
    db.put_score(make_score(tid_b, "exp_b", "q1", true, 99))?;

    let diff_rep = db.diff_experiments("exp_a", "exp_b", "correctness")?;
    assert!((diff_rep.exp_a.pass_at_1 - 0.5).abs() < 1e-6);
    assert!((diff_rep.exp_a.pass_pow_3 - 0.5).abs() < 1e-6);

    let http_diff = handle_request(
        &db,
        &HttpRequest {
            method: "POST".into(),
            path: "/api/v1/experiments/diff".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: br#"{"exp_a":"exp_a","exp_b":"exp_b","metric":"correctness"}"#.to_vec(),
        },
    );
    assert_eq!(http_diff.status, 200);
    let parsed_diff = json::parse(&String::from_utf8_lossy(&http_diff.body))?;
    let http_pp3 = parsed_diff
        .get("exp_a")
        .and_then(|v| v.get("pass_pow_3"))
        .and_then(JsonValue::as_f64)
        .unwrap();
    assert!((http_pp3 - 0.5).abs() < 1e-6);

    // Check 4: Scale data (100 items x 5 trials: 50 always pass, 50 always fail).
    let dir_scale = TempDir::new("scale_100x5");
    let db_scale = TrajectDb::open(DbConfig::new(&dir_scale.0))?;
    let mut scale_scores = Vec::with_capacity(500);
    let mut seq = 1u64;
    for item_idx in 0..100u32 {
        let passed = item_idx < 50;
        let item = format!("item_{item_idx}");
        for _ in 0..5 {
            let tid = TraceId(u128::from(seq).to_be_bytes());
            scale_scores.push(make_score(tid, "exp_scale", &item, passed, seq));
            seq += 1;
        }
    }
    db_scale.put_scores(scale_scores)?;
    let sres = db_scale.query(&leaderboard_sql)?;
    assert_eq!(sres.rows.len(), 1);
    assert!((sres.rows[0][3].as_f64().unwrap() - 0.5).abs() < 1e-6, "scale pass_at_5={:?}", sres.rows[0][3]);
    assert!((sres.rows[0][4].as_f64().unwrap() - 0.5).abs() < 1e-6, "scale pass_pow_3={:?}", sres.rows[0][4]);

    // Check 5 positive controls: single item 5 trials, 3 passing; stats::pass_pow_k(10, 8, 3) == 7/15.
    let dir_ctrl = TempDir::new("single_item_ctrl");
    let db_ctrl = TrajectDb::open(DbConfig::new(&dir_ctrl.0))?;
    let ctrl_scores: Vec<_> = (0..5u64)
        .map(|i| make_score(TraceId(u128::from(i + 1).to_be_bytes()), "exp_c", "q1", i < 3, i + 1))
        .collect();
    db_ctrl.put_scores(ctrl_scores)?;
    let ctrl_res = db_ctrl.query("SELECT pass_at_k(pass, 1), pass_at_k(pass, 5) FROM scores")?;
    assert!((ctrl_res.rows[0][0].as_f64().unwrap() - 0.6).abs() < 1e-9);
    assert!((ctrl_res.rows[0][1].as_f64().unwrap() - 1.0).abs() < 1e-9);
    assert!((pass_pow_k(10, 8, 3) - (7.0 / 15.0)).abs() < 1e-9);
    Ok(())
}

#[test]
fn pass_pow_k_matches_between_single_node_and_2_shard_coordinator() -> Result<()> {
    let dir0 = TempDir::new("coord_s0");
    let dir1 = TempDir::new("coord_s1");
    let db0 = TrajectDb::open(DbConfig::new(&dir0.0))?;
    let db1 = TrajectDb::open(DbConfig::new(&dir1.0))?;

    // Split the 6 scores (n=6, c=3 -> C(3,3)/C(6,3) = 1/20 = 0.05) across 2 shards!
    let mut all_scores = Vec::new();
    let mut s0_scores = Vec::new();
    let mut s1_scores = Vec::new();
    for i in 1..=6u8 {
        let tid = TraceId([i; 16]);
        let (item, passed) = if i <= 3 { ("q1", true) } else { ("q2", false) };
        let sc = make_score(tid, "exp_a", item, passed, i as u64);
        all_scores.push(sc.clone());
        if i % 2 == 0 {
            s0_scores.push(sc);
        } else {
            s1_scores.push(sc);
        }
    }
    db0.put_scores(s0_scores)?;
    db1.put_scores(s1_scores)?;

    let dir_single = TempDir::new("single_cmp");
    let db_single = TrajectDb::open(DbConfig::new(&dir_single.0))?;
    db_single.put_scores(all_scores)?;

    let sql = "SELECT pass_pow_k(pass, 3) AS pp3 FROM scores WHERE name = 'correctness' AND experiment_id = 'exp_a'";
    let single_val = db_single.query(sql)?.rows[0][0].as_f64().unwrap();
    assert!((single_val - 0.05).abs() < 1e-9, "single-node pass_pow_k={single_val}");

    let srv0 = spawn_server(db0, "127.0.0.1:0", 2)?;
    let srv1 = spawn_server(db1, "127.0.0.1:0", 2)?;
    let ring = parse_shard_spec(&format!("0=http://{},1=http://{}", srv0.addr, srv1.addr))?;
    let coord = spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0"))?;

    let mut stream = TcpStream::connect(&coord.addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let body = format!(r#"{{"query":"{sql}"}}"#);
    let req = format!(
        "POST /api/v1/query HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes())?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw)?;
    let jbody = raw.split_once("\r\n\r\n").expect("HTTP response").1;
    let parsed = json::parse(jbody)?;
    let rows = parsed
        .get("rows")
        .and_then(JsonValue::as_array)
        .expect("rows array");
    let coord_val = match &rows[0] {
        JsonValue::Array(a) => a[0].as_f64().unwrap(),
        JsonValue::Object(m) => m["pp3"].as_f64().unwrap(),
        other => panic!("unexpected row shape: {other:?}"),
    };
    assert!(
        (coord_val - 0.05).abs() < 1e-9,
        "2-shard coordinator pass_pow_k={coord_val}, expected 0.05 (single-node={single_val})"
    );
    Ok(())
}
