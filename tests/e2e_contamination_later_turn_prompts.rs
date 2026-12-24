//! Regression tests: RL export contamination gate and dataset contamination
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
fn test_positive_controls_clean_pair_and_first_turn_canary() {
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
fn test_later_turn_prompt_canary_excluded_memtable_flushed_and_reopened() {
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
fn test_middle_span_canary_excluded_even_when_third_span_omits_it() {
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
fn test_unreadable_prompt_dag_head_fails_closed() {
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
