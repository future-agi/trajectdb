//! Multi-threaded concurrency stress test:
//! Simultaneous span writers + eval LSM mutators + SQL/BM25/HNSW readers + mid-flight flush & compaction.

use std::fs;
use std::thread;

use trajectdb::{
    ChatMessage, DbConfig, EvalScore, ScoreSource, Span, SpanId, SpanKind, SpanStatus, SyncMode,
    TraceId, TrajectDb,
};

#[test]
fn test_concurrent_ingest_evals_queries_and_compaction() {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_stress_test_{}",
        SpanId::new_random().to_hex()
    ));
    let mut cfg = DbConfig::new(&dir);
    cfg.wal_sync_mode = SyncMode::EveryN(32);
    cfg.span_memtable_flush_rows = 40; // force frequent segment flushes!
    cfg.eval_lsm_flush_bytes = 8 * 1024; // force frequent eval LSM flushes!
    let db = TrajectDb::open(cfg).unwrap();

    let mut handles = Vec::new();

    // 6 concurrent writer threads ingesting 25 spans each = 150 spans total
    for w in 0..6usize {
        let db_w = db.clone();
        handles.push(thread::spawn(move || {
            let tid = TraceId::new_random();
            let mut history = vec![ChatMessage::new("system", "Shared concurrent system prompt")];
            for step in 0..25u32 {
                history.push(ChatMessage::new("user", format!("Worker {w} step {step} payload")));
                let sp = Span {
                    trace_id: tid,
                    span_id: SpanId::new_random(),
                    agent_name: format!("WorkerAgent_{w}"),
                    kind: SpanKind::Llm,
                    model: "claude-4-sonnet".into(),
                    input_tokens: 500 + (step as u64) * 50,
                    output_tokens: 100,
                    step_index: step,
                    status: if step % 7 == 0 { SpanStatus::Error } else { SpanStatus::Ok },
                    status_message: if step % 7 == 0 { "transient timeout".into() } else { String::new() },
                    input_messages: history.clone(),
                    output_text: format!("ok worker {w} step {step}"),
                    ..Span::default()
                };
                db_w.ingest_span(sp).unwrap();

                // Attach score concurrently
                if step % 5 == 0 {
                    db_w.put_score(EvalScore {
                        score_id: format!("sc_{w}_{step}"),
                        trace_id: tid,
                        span_id: None,
                        name: "quality".into(),
                        value_num: Some(0.85),
                        value_bool: Some(true),
                        value_cat: None,
                        source: ScoreSource::Heuristic,
                        evaluator_version: "v1".into(),
                        rationale: "ok".into(),
                        experiment_id: "stress_exp".into(),
                        dataset_item_id: format!("it_{w}_{step}"),
                        created_ns: 1000 + step as u64,
                        version_ns: 1000 + step as u64,
                    })
                    .unwrap();
                }
            }
        }));
    }

    // 2 concurrent reader + compactor threads
    for r in 0..2usize {
        let db_r = db.clone();
        handles.push(thread::spawn(move || {
            for iter in 0..10 {
                let _ = db_r.query("SELECT COUNT(*) FROM spans").unwrap();
                let _ = db_r.search_fulltext("timeout", 5).unwrap();
                let _ = db_r.search_hybrid("transient timeout", 5).unwrap();
                if r == 0 && iter == 5 {
                    let _ = db_r.compact().unwrap();
                }
            }
        }));
    }

    for h in handles {
        h.join().expect("thread panicked during stress test");
    }

    db.compact().unwrap();
    let stats = db.stats().unwrap();
    assert_eq!(stats.total_spans, 150);
    assert_eq!(stats.total_traces, 6);
    assert_eq!(stats.eval_scores_count, 30);
    assert_eq!(stats.columnar_segments, 1);

    let _ = fs::remove_dir_all(&dir);
}
