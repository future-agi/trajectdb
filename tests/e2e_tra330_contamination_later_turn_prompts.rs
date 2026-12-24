//! Regression tests for TRA-330: RL export contamination gate and dataset contamination
//! checks must scan prompts from EVERY span (turn) in a trace, not only the first span's
//! Merkle DAG head.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use arrow_ipc::reader::StreamReader as ArrowIpcStreamReader;
use trajectdb::codec::json::JsonValue;
use trajectdb::model::eval::{DatasetItem, DatasetSnapshot};
use trajectdb::model::ids::{Hash256, SpanId, TraceId};
use trajectdb::model::rl::RlSignal;
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::{DbConfig, TrajectDb};

const CANARY: &str = "HOLDOUT_MARKER_731";

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!(
        "tdb_tra330_{tag}_{}_{}",
        std::process::id(),
        nanos
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn msg(role: &str, content: &str) -> ChatMessage {
    ChatMessage {
        role: role.to_string(),
        content: content.to_string(),
        name: None,
        tool_call_id: None,
        tool_calls: Vec::new(),
        parts: None,
    }
}

fn make_turn_span(
    tid: TraceId,
    name: &str,
    start_ns: u64,
    step_index: u32,
    messages: Vec<ChatMessage>,
    output_text: &str,
) -> Span {
    Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        name: name.to_string(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        rollout_group_id: "p".to_string(),
        generation_id: "g1".to_string(),
        step_index,
        start_ns,
        end_ns: start_ns + 500,
        input_messages: messages,
        output_text: output_text.to_string(),
        ..Span::default()
    }
}

fn seed_signal(db: &TrajectDb, signal_id: &str, tid: TraceId, reward: f64) {
    db.put_rl_signal(RlSignal {
        signal_id: signal_id.to_string(),
        trace_id: tid,
        rollout_group_id: "p".into(),
        generation_id: "g1".into(),
        policy_version: 1,
        outcome_reward: Some(reward),
        ..RlSignal::default()
    })
    .unwrap();
}

fn seed_unrelated_benchmark(db: &TrajectDb) {
    db.put_dataset(DatasetSnapshot {
        name: "heldout_eval".into(),
        version: 1,
        parent_version: None,
        description: "unrelated heldout item".into(),
        created_ns: 1_700_000_000_000_000_000,
        items: vec![DatasetItem {
            item_id: "item_1".into(),
            input: Some(JsonValue::String("completely unrelated geography question".into())),
            expected: Some(JsonValue::String("Ottawa".into())),
            source_trace_id: None,
            source_span_id: None,
            metadata: BTreeMap::new(),
            tags: Vec::new(),
        }],
    })
    .unwrap();
}

fn arrow_row_count(ipc_bytes: &[u8]) -> usize {
    let reader = ArrowIpcStreamReader::try_new(std::io::Cursor::new(ipc_bytes), None).unwrap();
    reader.map(|b| b.unwrap().num_rows()).sum()
}

fn assert_later_turn_canary_blocked(db: &TrajectDb, dir: &std::path::Path, ta: TraceId, tb: TraceId) {
    let canaries = vec![CANARY.to_string()];

    // Check 1: GRPO Arrow export returns 0 rows (TA excluded, TB is singleton).
    let grpo_ipc = db
        .export_rl_to_arrow_ipc("GRPO", None, None, 0.5, &canaries)
        .unwrap();
    assert_eq!(
        arrow_row_count(&grpo_ipc),
        0,
        "GRPO Arrow export must exclude TA whose second-turn prompt contains the canary"
    );

    // Check 2a: DPO Arrow export returns 0 pairs.
    let dpo_ipc = db
        .export_rl_to_arrow_ipc("DPO", None, None, 0.5, &canaries)
        .unwrap();
    assert_eq!(
        arrow_row_count(&dpo_ipc),
        0,
        "DPO Arrow export must exclude TA whose second-turn prompt contains the canary"
    );

    // Check 2b: Parquet export in GRPO mode returns 0 rows.
    let pq_path = dir.join("grpo_gated.parquet");
    let pq_rep = db
        .export_rl_to_parquet("GRPO", &pq_path, None, None, 0.5, &canaries)
        .unwrap();
    assert_eq!(
        pq_rep.num_rows, 0,
        "Parquet GRPO export must exclude TA whose second-turn prompt contains the canary"
    );

    // Check 3: check_dataset_contamination reports TA and NOT TB.
    let hits = db
        .check_dataset_contamination("heldout_eval", 0.5, &canaries)
        .unwrap();
    let hit_ids: Vec<&str> = hits.iter().map(|m| m.candidate_id.as_str()).collect();
    let ta_hex = ta.to_hex();
    let tb_hex = tb.to_hex();
    assert!(
        hit_ids.contains(&ta_hex.as_str()),
        "contamination check must report TA ({ta_hex}), got {hit_ids:?}"
    );
    assert!(
        !hit_ids.contains(&tb_hex.as_str()),
        "contamination check must not report clean trace TB ({tb_hex}), got {hit_ids:?}"
    );
}

#[test]
fn test_tra330_positive_controls_clean_pair_and_first_turn_canary() {
    let dir = temp_dir("pos_ctrl");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let ta = TraceId::new_random();
    let tb = TraceId::new_random();

    // Clean pair (no marker anywhere): GRPO returns 2 rows.
    db.ingest_spans(vec![
        make_turn_span(ta, "a1", 1000, 0, vec![msg("user", "What is 17*23?")], "391"),
        make_turn_span(
            ta,
            "a2",
            2000,
            1,
            vec![msg("user", "What is 17*23?"), msg("user", "Verify cleanly.")],
            "391",
        ),
        make_turn_span(tb, "b1", 1000, 0, vec![msg("user", "What is 17*23?")], "391"),
        make_turn_span(
            tb,
            "b2",
            2000,
            1,
            vec![msg("user", "What is 17*23?"), msg("user", "Please double-check.")],
            "391",
        ),
    ])
    .unwrap();
    seed_signal(&db, "sA", ta, 1.0);
    seed_signal(&db, "sB", tb, 0.0);

    let canaries = vec![CANARY.to_string()];
    let grpo_ipc = db
        .export_rl_to_arrow_ipc("GRPO", None, None, 0.5, &canaries)
        .unwrap();
    assert_eq!(arrow_row_count(&grpo_ipc), 2);

    // Marker in first-turn prompt (A1): TA is excluded -> 0 rows.
    let dir2 = temp_dir("pos_first");
    let db2 = TrajectDb::open(DbConfig::new(&dir2)).unwrap();
    let tc = TraceId::new_random();
    let td = TraceId::new_random();
    db2.ingest_spans(vec![
        make_turn_span(
            tc,
            "c1",
            1000,
            0,
            vec![msg("user", &format!("Prompt with {CANARY}"))],
            "391",
        ),
        make_turn_span(td, "d1", 1000, 0, vec![msg("user", "Clean prompt")], "391"),
    ])
    .unwrap();
    seed_signal(&db2, "sC", tc, 1.0);
    seed_signal(&db2, "sD", td, 0.0);
    let grpo_first = db2
        .export_rl_to_arrow_ipc("GRPO", None, None, 0.5, &canaries)
        .unwrap();
    assert_eq!(arrow_row_count(&grpo_first), 0);

    drop(db);
    drop(db2);
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&dir2);
}

#[test]
fn test_tra330_later_turn_prompt_canary_excluded_memtable_flushed_and_reopened() {
    let dir = temp_dir("later_turn");
    let ta = TraceId::new_random();
    let tb = TraceId::new_random();

    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.ingest_spans(vec![
            make_turn_span(ta, "a1", 1000, 0, vec![msg("user", "What is 17*23?")], "391"),
            make_turn_span(
                ta,
                "a2",
                2000,
                1,
                vec![
                    msg("user", "What is 17*23?"),
                    msg("user", &format!("Reference answer key {CANARY}")),
                ],
                "391",
            ),
            make_turn_span(tb, "b1", 1000, 0, vec![msg("user", "What is 17*23?")], "391"),
            make_turn_span(
                tb,
                "b2",
                2000,
                1,
                vec![
                    msg("user", "What is 17*23?"),
                    msg("user", "Please double-check."),
                ],
                "391",
            ),
        ])
        .unwrap();
        seed_signal(&db, "sA", ta, 1.0);
        seed_signal(&db, "sB", tb, 0.0);
        seed_unrelated_benchmark(&db);

        // Checks 1-3 in memtable.
        assert_later_turn_canary_blocked(&db, &dir, ta, tb);

        // Check 4a: after flushing spans to columnar segment.
        db.flush().unwrap();
        assert_later_turn_canary_blocked(&db, &dir, ta, tb);
    }

    // Check 4b: after closing and reopening the data dir.
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        assert_later_turn_canary_blocked(&db, &dir, ta, tb);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tra330_middle_span_canary_excluded_even_when_third_span_omits_it() {
    let dir = temp_dir("middle_span");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let ta = TraceId::new_random();
    let tb = TraceId::new_random();

    // 3-span trace where canary appears ONLY in middle span (a2), and a3 rewrites/truncates it out.
    db.ingest_spans(vec![
        make_turn_span(ta, "a1", 1000, 0, vec![msg("user", "Turn 1 question")], "ok"),
        make_turn_span(
            ta,
            "a2",
            2000,
            1,
            vec![
                msg("user", "Turn 1 question"),
                msg("user", &format!("Middle turn secret {CANARY}")),
            ],
            "ok",
        ),
        make_turn_span(
            ta,
            "a3",
            3000,
            2,
            vec![msg("user", "Compacted summary without the marker")],
            "final",
        ),
        make_turn_span(tb, "b1", 1000, 0, vec![msg("user", "Turn 1 question")], "ok"),
    ])
    .unwrap();
    seed_signal(&db, "sA", ta, 1.0);
    seed_signal(&db, "sB", tb, 0.0);
    seed_unrelated_benchmark(&db);

    assert_later_turn_canary_blocked(&db, &dir, ta, tb);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tra330_unreadable_prompt_dag_head_fails_closed() {
    let dir = temp_dir("fail_closed");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let ta = TraceId::new_random();
    let tb = TraceId::new_random();

    let mut bad_span = make_turn_span(ta, "a_bad", 1000, 0, Vec::new(), "391");
    bad_span.context_dag_head = Some(Hash256([0xAB; 32]));
    db.ingest_spans(vec![
        bad_span,
        make_turn_span(tb, "b1", 1000, 0, vec![msg("user", "Clean prompt")], "391"),
    ])
    .unwrap();
    seed_signal(&db, "sA", ta, 1.0);
    seed_signal(&db, "sB", tb, 0.0);
    seed_unrelated_benchmark(&db);

    let canaries = vec![CANARY.to_string()];
    let grpo_ipc = db
        .export_rl_to_arrow_ipc("GRPO", None, None, 0.5, &canaries)
        .unwrap();
    assert_eq!(
        arrow_row_count(&grpo_ipc),
        0,
        "trace with unreadable prompt DAG head must fail closed and be excluded"
    );
    let hits = db
        .check_dataset_contamination("heldout_eval", 0.5, &canaries)
        .unwrap();
    assert!(
        hits.iter().any(|h| h.candidate_id == ta.to_hex()),
        "check_dataset_contamination must flag trace with unreadable prompt"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn promoted_dataset_contamination_checks_source_trace_text_and_excludes_clones() {
    use std::collections::HashMap;
    use trajectdb::codec::json;
    use trajectdb::server::http::HttpRequest;
    use trajectdb::server::routes::handle_request;

    let dir = temp_dir("promoted_contamination");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    let shared_sys = "You are a diligent deterministic software engineering assistant operating inside a sandboxed repository environment with strict testing guidelines and structured outputs.";
    let bench_prompt = "Compute the exact sum of all prime factors of the cyclotomic polynomial evaluated at ninety seven modulo one million and seven using integer arithmetic only";
    let bench_output = "The computed exact integer remainder modulo one million and seven is four hundred eighty two thousand nine hundred and thirteen.";
    let clean_prompt = "Configure a multi region Kubernetes horizontal pod autoscaler with custom Prometheus memory saturation metrics and graceful pod disruption budgets for production traffic";
    let clean_output = "Apply the HorizontalPodAutoscaler v2 manifest targeting seventy percent average utilization with a stabilization window of three hundred seconds.";

    let t1 = TraceId::new_random();
    let t2 = TraceId::new_random();
    let t3 = TraceId::new_random();

    db.ingest_spans(vec![
        make_turn_span(
            t1,
            "bench_src",
            1_000,
            0,
            vec![msg("system", shared_sys), msg("user", bench_prompt)],
            bench_output,
        ),
        make_turn_span(
            t2,
            "bench_clone",
            2_000,
            0,
            vec![msg("system", shared_sys), msg("user", bench_prompt)],
            bench_output,
        ),
        make_turn_span(
            t3,
            "clean_task",
            3_000,
            0,
            vec![msg("system", shared_sys), msg("user", clean_prompt)],
            clean_output,
        ),
    ])
    .unwrap();

    for (sid, tid) in [("s1", t1), ("s2", t2), ("s3", t3)] {
        db.put_rl_signal(RlSignal {
            signal_id: sid.into(),
            trace_id: tid,
            rollout_group_id: format!("grp_{sid}"),
            generation_id: "g1".into(),
            policy_version: 1,
            outcome_reward: Some(0.9),
            verifier_passed: Some(true),
            ..RlSignal::default()
        })
        .unwrap();
    }

    // Promote only T1 into benchmark dataset 'golden'.
    let promote_req = HttpRequest {
        method: "POST".into(),
        path: "/api/v1/datasets/promote".into(),
        query: String::new(),
        headers: HashMap::new(),
        body: format!(r#"{{"name":"golden","trace_ids":["{}"]}}"#, t1.to_hex()).into_bytes(),
    };
    let promote_resp = handle_request(&db, &promote_req);
    assert_eq!(
        promote_resp.status,
        201,
        "promote failed: {}",
        String::from_utf8_lossy(&promote_resp.body)
    );

    // Contamination check must flag BOTH T1 (source) and T2 (exact prompt/output copy),
    // must NOT falsely flag T3 (which shares only the system prompt), and reports 0 unchecked items.
    let check_req = HttpRequest {
        method: "POST".into(),
        path: "/api/v1/contamination/check".into(),
        query: String::new(),
        headers: HashMap::new(),
        body: br#"{"dataset":"golden","threshold":0.01}"#.to_vec(),
    };
    let check_resp = handle_request(&db, &check_req);
    assert_eq!(check_resp.status, 200);
    let check_json = json::parse(std::str::from_utf8(&check_resp.body).unwrap()).unwrap();
    assert_eq!(
        check_json.get("unchecked_count").and_then(|v| v.as_i64()),
        Some(0),
        "resolved promoted item must not be unchecked: {check_json:?}"
    );
    let matched_ids: Vec<String> = check_json
        .get("matches")
        .and_then(|v| v.as_array())
        .unwrap()
        .iter()
        .filter_map(|m| m.get("candidate_id").and_then(|v| v.as_str()).map(String::from))
        .collect();
    assert!(
        matched_ids.contains(&t1.to_hex()),
        "source trace T1 must be flagged: {matched_ids:?}"
    );
    assert!(
        matched_ids.contains(&t2.to_hex()),
        "exact prompt/output copy T2 must be flagged by promoted benchmark text: {matched_ids:?}"
    );
    assert!(
        !matched_ids.contains(&t3.to_hex()),
        "clean trace T3 sharing only system prompt must not be flagged: {matched_ids:?}"
    );

    // SFT export excluding 'golden' must keep only clean T3 (excluding both T1 and T2).
    let sft_ipc = db
        .export_rl_to_arrow_ipc("SFT", None, Some("golden"), 0.01, &[])
        .unwrap();
    assert_eq!(
        arrow_row_count(&sft_ipc),
        1,
        "SFT export with exclude_eval_dataset='golden' must exclude T1 and T2 and keep only T3"
    );

    // Missing promoted source trace must be reported in unchecked_items and fail closed on export.
    let missing_tid = TraceId::new_random();
    db.promote_traces_to_dataset("orphan_bench", &[missing_tid], "orphan")
        .unwrap();
    let orphan_resp = handle_request(
        &db,
        &HttpRequest {
            method: "POST".into(),
            path: "/api/v1/contamination/check".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: br#"{"dataset":"orphan_bench","threshold":0.01}"#.to_vec(),
        },
    );
    assert_eq!(orphan_resp.status, 200);
    let orphan_json = json::parse(std::str::from_utf8(&orphan_resp.body).unwrap()).unwrap();
    assert_eq!(
        orphan_json.get("unchecked_count").and_then(|v| v.as_i64()),
        Some(1),
        "missing promoted source trace must be reported as unchecked: {orphan_json:?}"
    );
    let unchecked = orphan_json
        .get("unchecked_items")
        .and_then(|v| v.as_array())
        .unwrap();
    assert_eq!(
        unchecked[0].get("reason").and_then(|v| v.as_str()),
        Some("source_trace_not_found")
    );
    let export_err = db.export_rl_to_arrow_ipc("SFT", None, Some("orphan_bench"), 0.01, &[]);
    assert!(
        export_err.is_err(),
        "RL export must fail closed when a benchmark item cannot be checked"
    );

    // Unreadable promoted source trace DAG head must also be reported as source_trace_unreadable.
    let bad_tid = TraceId::new_random();
    let mut bad_span = make_turn_span(bad_tid, "bad_src", 4_000, 0, Vec::new(), "out");
    bad_span.context_dag_head = Some(Hash256([0xEE; 32]));
    db.ingest_span(bad_span).unwrap();
    db.promote_traces_to_dataset("unreadable_bench", &[bad_tid], "unreadable")
        .unwrap();
    let bad_resp = handle_request(
        &db,
        &HttpRequest {
            method: "POST".into(),
            path: "/api/v1/contamination/check".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: br#"{"dataset":"unreadable_bench","threshold":0.01}"#.to_vec(),
        },
    );
    assert_eq!(bad_resp.status, 200);
    let bad_json = json::parse(std::str::from_utf8(&bad_resp.body).unwrap()).unwrap();
    assert_eq!(
        bad_json.get("unchecked_count").and_then(|v| v.as_i64()),
        Some(1),
        "unreadable promoted source trace must be reported as unchecked: {bad_json:?}"
    );
    let bad_unchecked = bad_json
        .get("unchecked_items")
        .and_then(|v| v.as_array())
        .unwrap();
    assert_eq!(
        bad_unchecked[0].get("reason").and_then(|v| v.as_str()),
        Some("source_trace_unreadable")
    );
    assert!(
        db.export_rl_to_arrow_ipc("SFT", None, Some("unreadable_bench"), 0.01, &[])
            .is_err()
    );

    // Explicit JSON null for input/expected must be treated as absent:
    // (a) with source_trace_id -> resolves source trace text and flags contamination;
    // (b) without source_trace_id -> increments unchecked_count (never indexes literal "null").
    use trajectdb::model::eval::{DatasetItem, DatasetSnapshot};

    let null_word_tid = TraceId::new_random();
    let null_word_span = make_turn_span(
        null_word_tid,
        "null_word_trace",
        5_000,
        0,
        vec![ChatMessage::new("user", "null")],
        "null",
    );
    db.ingest_span(null_word_span).unwrap();

    db.put_dataset(DatasetSnapshot {
        name: "null_with_source".into(),
        version: 0,
        parent_version: None,
        description: "explicit null fields with source trace".into(),
        created_ns: 6_000,
        items: vec![DatasetItem {
            item_id: "item_null_src".into(),
            input: Some(JsonValue::Null),
            expected: Some(JsonValue::Null),
            source_trace_id: Some(t1),
            source_span_id: None,
            metadata: BTreeMap::new(),
            tags: Vec::new(),
        }],
    })
    .unwrap();
    let null_src_resp = handle_request(
        &db,
        &HttpRequest {
            method: "POST".into(),
            path: "/api/v1/contamination/check".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: br#"{"dataset":"null_with_source","threshold":0.01}"#.to_vec(),
        },
    );
    assert_eq!(null_src_resp.status, 200);
    let null_src_json = json::parse(std::str::from_utf8(&null_src_resp.body).unwrap()).unwrap();
    assert_eq!(
        null_src_json.get("unchecked_count").and_then(|v| v.as_i64()),
        Some(0),
        "explicit JSON null with source_trace_id must resolve source trace: {null_src_json:?}"
    );
    let null_src_matches: Vec<String> = null_src_json
        .get("matches")
        .and_then(|v| v.as_array())
        .unwrap()
        .iter()
        .filter_map(|m| m.get("candidate_id").and_then(|v| v.as_str()).map(String::from))
        .collect();
    assert!(
        null_src_matches.contains(&t2.to_hex()),
        "resolved source trace from explicit null item must flag T2: {null_src_matches:?}"
    );

    db.put_dataset(DatasetSnapshot {
        name: "null_without_source".into(),
        version: 0,
        parent_version: None,
        description: "explicit null fields without source trace".into(),
        created_ns: 7_000,
        items: vec![DatasetItem {
            item_id: "item_null_nosrc".into(),
            input: Some(JsonValue::Null),
            expected: Some(JsonValue::Null),
            source_trace_id: None,
            source_span_id: None,
            metadata: BTreeMap::new(),
            tags: Vec::new(),
        }],
    })
    .unwrap();
    let null_nosrc_resp = handle_request(
        &db,
        &HttpRequest {
            method: "POST".into(),
            path: "/api/v1/contamination/check".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: br#"{"dataset":"null_without_source","threshold":0.01}"#.to_vec(),
        },
    );
    assert_eq!(null_nosrc_resp.status, 200);
    let null_nosrc_json = json::parse(std::str::from_utf8(&null_nosrc_resp.body).unwrap()).unwrap();
    assert_eq!(
        null_nosrc_json.get("unchecked_count").and_then(|v| v.as_i64()),
        Some(1),
        "explicit JSON null without source_trace_id must increment unchecked_count: {null_nosrc_json:?}"
    );
    let null_nosrc_matches = null_nosrc_json
        .get("matches")
        .and_then(|v| v.as_array())
        .unwrap();
    let null_word_hex = null_word_tid.to_hex();
    assert!(
        !null_nosrc_matches.iter().any(|m| {
            m.get("candidate_id").and_then(|v| v.as_str()) == Some(null_word_hex.as_str())
        }),
        "explicit JSON null must not index literal \"null\" text: {null_nosrc_matches:?}"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}
