//! Regression tests for TRA-331: Rollout forest must score each multi-turn trace at its
//! final/leaf context head(s) rather than collapsing every trace onto its first span's head,
//! while leaving `first_dag_head` intact for `full_prompt_text` and DPO same-prompt pairing.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use arrow_array::{Array, BooleanArray, Float64Array, RecordBatch, UInt64Array};
use arrow_ipc::reader::StreamReader;
use trajectdb::codec::json;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::rl::RlSignal;
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::rl::build_rl_views;
use trajectdb::rl::forest_io::{
    compute_rollout_forest_from_spans, compute_rollout_forest_from_views, RolloutForestMethod,
    RolloutForestQuery, RolloutForestRow,
};
use trajectdb::server::http::spawn_server;
use trajectdb::storage::merkle_dag::MerkleDagStore;
use trajectdb::{DbConfig, TrajectDb};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!(
        "tdb_tra331_{tag}_{}_{}",
        std::process::id(),
        nanos
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn raw_http_post(addr: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> (u16, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    stream.flush().unwrap();

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).unwrap();
    let sep = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = std::str::from_utf8(&resp[..sep]).unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, resp[sep + 4..].to_vec())
}

fn make_turn_span(
    tid: TraceId,
    name: &str,
    start_ns: u64,
    step_index: u32,
    msgs: Vec<ChatMessage>,
) -> Span {
    Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        name: name.to_string(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        rollout_group_id: "p".to_string(),
        step_index,
        start_ns,
        end_ns: start_ns + 500,
        input_messages: msgs,
        ..Span::default()
    }
}

fn assert_three_node_fork(rows: &[RolloutForestRow]) {
    assert_eq!(
        rows.len(),
        3,
        "expected 3 forest nodes (Q, left, right), got {}: {rows:?}",
        rows.len()
    );
    let root = rows
        .iter()
        .find(|r| r.parent_hash.is_none())
        .expect("missing root node Q");
    assert_eq!(root.rollout_count, 2);
    assert_eq!(root.terminal_rollout_count, 0);
    assert!(root.is_fork_point, "Q must be a fork point");
    assert!((root.value - 0.5).abs() < 1e-6, "Q value={}", root.value);
    assert!(root.advantage.abs() < 1e-6, "Q adv={}", root.advantage);

    let mut leaves: Vec<&RolloutForestRow> =
        rows.iter().filter(|r| r.parent_hash.is_some()).collect();
    assert_eq!(leaves.len(), 2, "expected 2 leaf nodes, got {leaves:?}");
    leaves.sort_by(|a, b| a.value.total_cmp(&b.value));

    // right: value 0.0, advantage -0.5
    assert!((leaves[0].value - 0.0).abs() < 1e-6);
    assert!((leaves[0].advantage + 0.5).abs() < 1e-6);
    // left: value 1.0, advantage +0.5
    assert!((leaves[1].value - 1.0).abs() < 1e-6);
    assert!((leaves[1].advantage - 0.5).abs() < 1e-6);
}

#[test]
fn test_tra331_positive_controls_single_span_and_first_prompt_preserved() {
    let dir = temp_dir("pos_ctrl");
    let mut merkle = MerkleDagStore::open(&dir).unwrap();
    let q = vec![ChatMessage::new("user", "Q")];
    let q_left = vec![
        ChatMessage::new("user", "Q"),
        ChatMessage::new("assistant", "left"),
    ];
    let q_right = vec![
        ChatMessage::new("user", "Q"),
        ChatMessage::new("assistant", "right"),
    ];
    let (h_q, _) = merkle.intern_messages(&q).unwrap();
    let (h_left, _) = merkle.intern_messages(&q_left).unwrap();
    let (h_right, _) = merkle.intern_messages(&q_right).unwrap();

    // Positive control 1: single span per trace pointing at leaf head.
    let ta = TraceId::new_random();
    let tb = TraceId::new_random();
    let mut sa = make_turn_span(ta, "a_leaf", 1, 0, Vec::new());
    sa.context_dag_head = h_left;
    let mut sb = make_turn_span(tb, "b_leaf", 1, 0, Vec::new());
    sb.context_dag_head = h_right;
    let sigs = vec![
        RlSignal {
            signal_id: "sA".into(),
            trace_id: ta,
            rollout_group_id: "p".into(),
            outcome_reward: Some(1.0),
            ..RlSignal::default()
        },
        RlSignal {
            signal_id: "sB".into(),
            trace_id: tb,
            rollout_group_id: "p".into(),
            outcome_reward: Some(0.0),
            ..RlSignal::default()
        },
    ];
    let query = RolloutForestQuery {
        prompt_group: Some("p".into()),
        method: RolloutForestMethod::Bellman,
        gamma: 1.0,
        ..RolloutForestQuery::default()
    };
    let (forest, rows) =
        compute_rollout_forest_from_spans(&[sa, sb], &[], &sigs, &merkle, &query).unwrap();
    assert_eq!(forest.nodes.len(), 3);
    assert_three_node_fork(&rows);

    // Positive control 2: build_rl_views preserves full_prompt_text == "Q" for multi-turn traces.
    let tc = TraceId::new_random();
    let mut c1 = make_turn_span(tc, "c1", 1, 0, Vec::new());
    c1.context_dag_head = h_q;
    let mut c2 = make_turn_span(tc, "c2", 2, 1, Vec::new());
    c2.context_dag_head = h_left;
    let views = build_rl_views(&[c1, c2], &[], &[], &merkle);
    assert_eq!(views.len(), 1);
    assert_eq!(views[0].full_prompt_text, "Q");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tra331_multiturn_spans_and_views_enter_forest_with_order_independence() {
    let dir = temp_dir("multiturn");
    let mut merkle = MerkleDagStore::open(&dir).unwrap();
    let q = vec![ChatMessage::new("user", "Q")];
    let q_left = vec![
        ChatMessage::new("user", "Q"),
        ChatMessage::new("assistant", "left"),
    ];
    let q_right = vec![
        ChatMessage::new("user", "Q"),
        ChatMessage::new("assistant", "right"),
    ];
    let (h_q, _) = merkle.intern_messages(&q).unwrap();
    let (h_left, _) = merkle.intern_messages(&q_left).unwrap();
    let (h_right, _) = merkle.intern_messages(&q_right).unwrap();

    let ta = TraceId::new_random();
    let tb = TraceId::new_random();

    let mut a1 = make_turn_span(ta, "a1", 1, 0, Vec::new());
    a1.context_dag_head = h_q;
    let mut a2 = make_turn_span(ta, "a2", 2, 1, Vec::new());
    a2.context_dag_head = h_left;

    let mut b1 = make_turn_span(tb, "b1", 1, 0, Vec::new());
    b1.context_dag_head = h_q;
    let mut b2 = make_turn_span(tb, "b2", 2, 1, Vec::new());
    b2.context_dag_head = h_right;

    let sigs = vec![
        RlSignal {
            signal_id: "sA".into(),
            trace_id: ta,
            rollout_group_id: "p".into(),
            outcome_reward: Some(1.0),
            ..RlSignal::default()
        },
        RlSignal {
            signal_id: "sB".into(),
            trace_id: tb,
            rollout_group_id: "p".into(),
            outcome_reward: Some(0.0),
            ..RlSignal::default()
        },
    ];
    let query = RolloutForestQuery {
        prompt_group: Some("p".into()),
        method: RolloutForestMethod::Bellman,
        gamma: 1.0,
        ..RolloutForestQuery::default()
    };

    // Check 1: forward span order.
    let spans_fwd = vec![a1.clone(), a2.clone(), b1.clone(), b2.clone()];
    let (forest, rows) =
        compute_rollout_forest_from_spans(&spans_fwd, &[], &sigs, &merkle, &query).unwrap();
    assert_eq!(forest.nodes.len(), 3);
    assert_three_node_fork(&rows);

    // Check 3: reverse input order (later span first, still larger start_ns).
    let spans_rev = vec![a2, a1, b2, b1];
    let (forest_rev, rows_rev) =
        compute_rollout_forest_from_spans(&spans_rev, &[], &sigs, &merkle, &query).unwrap();
    assert_eq!(forest_rev.nodes.len(), 3);
    assert_three_node_fork(&rows_rev);

    // Check 4: compute_rollout_forest_from_views over build_rl_views returns the same 3 nodes,
    // while keeping full_prompt_text == "Q".
    let views = build_rl_views(&spans_fwd, &[], &sigs, &merkle);
    for v in &views {
        assert_eq!(v.full_prompt_text, "Q");
    }
    let (vforest, vrows) =
        compute_rollout_forest_from_views(&views, &merkle.read_handle(), &query).unwrap();
    assert_eq!(vforest.nodes.len(), 3);
    assert_three_node_fork(&vrows);
    for v in &views {
        assert!(
            v.leaf_dag_heads_error.is_none(),
            "a readable DAG must not record a leaf-head error: {:?}",
            v.leaf_dag_heads_error
        );
        assert_eq!(v.leaf_dag_heads.len(), 1, "one leaf head per linear trace");
    }

    // A view whose DAG walk failed is not silently scored at `first_dag_head`: the views path
    // returns the error, like the spans path does (`TRA-331`).
    let mut broken = views.clone();
    let broken_tid = broken[0].trace_id;
    broken[0].leaf_dag_heads.clear();
    broken[0].leaf_dag_heads_error = Some("cycle detected in Merkle-DAG".to_string());
    assert!(broken[0].first_dag_head.is_some());
    let err = compute_rollout_forest_from_views(&broken, &merkle.read_handle(), &query)
        .expect_err("a failed leaf-head walk must fail the views path");
    let msg = err.to_string();
    assert!(
        msg.contains(&broken_tid.to_hex()) && msg.contains("cycle detected"),
        "error must name the trace and the walk failure: {msg}"
    );
    // Control: the same broken view outside the requested prompt group is not selected, so it
    // cannot fail the query.
    let other_group = RolloutForestQuery {
        prompt_group: Some("another-group".into()),
        ..query.clone()
    };
    let (empty_forest, empty_rows) =
        compute_rollout_forest_from_views(&broken, &merkle.read_handle(), &other_group).unwrap();
    assert!(empty_forest.nodes.is_empty());
    assert!(empty_rows.is_empty());

    let _ = fs::remove_dir_all(&dir);
}

/// (rollout_count, terminal_rollout_count, value, advantage, is_fork_point)
type ForestTuple = (u64, u64, f64, f64, bool);

/// The multi-turn Q / Q+left / Q+right forest with rewards 1.0 (left) and 0.0 (right):
/// one fork at Q (2 rollouts, 0 terminal, value 0.5, advantage 0) and two children
/// at (value 0.0, advantage -0.5) and (value 1.0, advantage +0.5).
fn assert_fork_tuples(label: &str, rows: &[ForestTuple]) {
    assert_eq!(rows.len(), 3, "{label}: {rows:?}");
    let forks: Vec<&ForestTuple> = rows.iter().filter(|r| r.4).collect();
    assert_eq!(forks.len(), 1, "{label}: exactly one fork point: {rows:?}");
    let fork = forks[0];
    assert_eq!((fork.0, fork.1), (2, 0), "{label}: fork counts: {rows:?}");
    assert!(
        (fork.2 - 0.5).abs() < 1e-6 && fork.3.abs() < 1e-6,
        "{label}: fork value/advantage: {rows:?}"
    );
    let mut children: Vec<(f64, f64)> = rows.iter().filter(|r| !r.4).map(|r| (r.2, r.3)).collect();
    children.sort_by(|a, b| a.0.total_cmp(&b.0));
    for ((v, a), (ev, ea)) in children.iter().zip([(0.0, -0.5), (1.0, 0.5)]) {
        assert!(
            (v - ev).abs() < 1e-6 && (a - ea).abs() < 1e-6,
            "{label}: non-fork rows: {rows:?}"
        );
    }
}

/// Read the forest tuple columns out of `rollout_forest_arrow_schema` batches.
fn forest_tuples_from_batches(batches: &[RecordBatch]) -> Vec<ForestTuple> {
    let mut out = Vec::new();
    for b in batches {
        let rollouts = b
            .column(3)
            .as_any()
            .downcast_ref::<UInt64Array>()
            .expect("rollout_count UInt64");
        let terminal = b
            .column(4)
            .as_any()
            .downcast_ref::<UInt64Array>()
            .expect("terminal_rollout_count UInt64");
        let value = b
            .column(5)
            .as_any()
            .downcast_ref::<Float64Array>()
            .expect("value Float64");
        let advantage = b
            .column(7)
            .as_any()
            .downcast_ref::<Float64Array>()
            .expect("advantage Float64");
        let fork = b
            .column(10)
            .as_any()
            .downcast_ref::<BooleanArray>()
            .expect("is_fork_point Boolean");
        for i in 0..b.num_rows() {
            out.push((
                rollouts.value(i),
                terminal.value(i),
                value.value(i),
                advantage.value(i),
                fork.value(i),
            ));
        }
    }
    out
}

#[test]
fn test_tra331_e2e_sql_and_http_rollout_forest_multiturn() {
    let dir = temp_dir("e2e_sql_http");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["admin_tra331".into()];
    let db = TrajectDb::open(cfg).unwrap();

    let ta = TraceId::new_random();
    let tb = TraceId::new_random();
    // Send later span first in batch to also verify order independence end-to-end.
    db.ingest_spans(vec![
        make_turn_span(
            ta,
            "a2",
            2000,
            1,
            vec![
                ChatMessage::new("user", "Q"),
                ChatMessage::new("assistant", "left"),
            ],
        ),
        make_turn_span(ta, "a1", 1000, 0, vec![ChatMessage::new("user", "Q")]),
        make_turn_span(
            tb,
            "b2",
            2000,
            1,
            vec![
                ChatMessage::new("user", "Q"),
                ChatMessage::new("assistant", "right"),
            ],
        ),
        make_turn_span(tb, "b1", 1000, 0, vec![ChatMessage::new("user", "Q")]),
    ])
    .unwrap();
    db.put_rl_signal(RlSignal {
        signal_id: "sA".into(),
        trace_id: ta,
        rollout_group_id: "p".into(),
        outcome_reward: Some(1.0),
        ..RlSignal::default()
    })
    .unwrap();
    db.put_rl_signal(RlSignal {
        signal_id: "sB".into(),
        trace_id: tb,
        rollout_group_id: "p".into(),
        outcome_reward: Some(0.0),
        ..RlSignal::default()
    })
    .unwrap();

    // Check 2a: SQL ROLLOUT_FOREST(...)
    let sql_res = db
        .query("SELECT depth, rollout_count, terminal_rollout_count, value, advantage, is_fork_point FROM ROLLOUT_FOREST(prompt_group = 'p', method = 'bellman', gamma = 1.0)")
        .unwrap();
    assert_eq!(
        sql_res.rows.len(),
        3,
        "SQL ROLLOUT_FOREST must return 3 nodes, got {}",
        sql_res.rows.len()
    );
    assert!(
        sql_res.rows.iter().any(|r| r[5].as_bool() == Some(true)),
        "SQL ROLLOUT_FOREST must identify Q as a fork point"
    );
    let sql_tuples: Vec<ForestTuple> = sql_res
        .rows
        .iter()
        .map(|r| {
            (
                r[1].as_u64().expect("rollout_count"),
                r[2].as_u64().expect("terminal_rollout_count"),
                r[3].as_f64().expect("value"),
                r[4].as_f64().expect("advantage"),
                r[5].as_bool().expect("is_fork_point"),
            )
        })
        .collect();
    assert_fork_tuples("SQL", &sql_tuples);

    // Check 2b: HTTP POST /api/v1/rl/rollout-forest (JSON + Arrow IPC)
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    let req_body = br#"{"prompt_group":"p","method":"bellman","gamma":1.0}"#;

    let (st_json, body_json) = raw_http_post(
        &srv.addr,
        "/api/v1/rl/rollout-forest",
        &[
            ("Content-Type", "application/json"),
            ("X-API-Key", "admin_tra331"),
        ],
        req_body,
    );
    assert_eq!(st_json, 200);
    let parsed = json::parse(std::str::from_utf8(&body_json).unwrap()).unwrap();
    assert_eq!(
        parsed.get("unique_nodes").and_then(|v| v.as_i64()),
        Some(3),
        "HTTP JSON unique_nodes must be 3, got {parsed:?}"
    );
    assert_eq!(
        parsed.get("rollout_count").and_then(|v| v.as_i64()),
        Some(2)
    );
    let json_tuples: Vec<ForestTuple> = parsed
        .get("rows")
        .and_then(|v| v.as_array())
        .expect("HTTP JSON rows")
        .iter()
        .map(|r| {
            (
                r.get("rollout_count").and_then(|v| v.as_u64()).expect("rollout_count"),
                r.get("terminal_rollout_count")
                    .and_then(|v| v.as_u64())
                    .expect("terminal_rollout_count"),
                r.get("value").and_then(|v| v.as_f64()).expect("value"),
                r.get("advantage").and_then(|v| v.as_f64()).expect("advantage"),
                r.get("is_fork_point").and_then(|v| v.as_bool()).expect("is_fork_point"),
            )
        })
        .collect();
    assert_fork_tuples("HTTP JSON", &json_tuples);

    let (st_arrow, body_arrow) = raw_http_post(
        &srv.addr,
        "/api/v1/rl/rollout-forest",
        &[
            ("Content-Type", "application/json"),
            ("Accept", "application/vnd.apache.arrow.stream"),
            ("X-API-Key", "admin_tra331"),
        ],
        req_body,
    );
    assert_eq!(st_arrow, 200);
    let reader = StreamReader::try_new(std::io::Cursor::new(body_arrow), None).unwrap();
    let batches: Vec<RecordBatch> = reader.map(|b| b.unwrap()).collect();
    let arrow_rows: usize = batches.iter().map(|b| b.num_rows()).sum();
    assert_eq!(arrow_rows, 3, "HTTP Arrow IPC stream must contain 3 rows");
    assert_fork_tuples("HTTP Arrow", &forest_tuples_from_batches(&batches));

    drop(srv);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}
