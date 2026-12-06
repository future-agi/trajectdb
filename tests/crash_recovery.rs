//! Crash recovery, torn WAL write repair, and persistence tests.

use std::fs::{self, OpenOptions};
use std::io::Write;

use trajectdb::{
    ChatMessage, DbConfig, EvalScore, ScoreSource, Span, SpanId, SpanKind, SpanStatus, SyncMode,
    TraceId, TrajectDb,
};

#[test]
fn test_crash_recovery_unflushed_wal_and_torn_tail() {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_crash_test_{}",
        SpanId::new_random().to_hex()
    ));
    let tid = TraceId::new_random();
    let sid1 = SpanId::new_random();
    let sid2 = SpanId::new_random();

    // Write spans & scores WITHOUT calling flush() -> simulates sudden kill -9!
    {
        let mut cfg = DbConfig::new(&dir);
        cfg.wal_sync_mode = SyncMode::Always;
        cfg.span_memtable_flush_rows = 10_000; // keep in memtable + WAL only
        let db = TrajectDb::open(cfg).unwrap();

        let s1 = Span {
            trace_id: tid,
            span_id: sid1,
            agent_name: "CrashAgent".into(),
            name: "chat_1".into(),
            kind: SpanKind::Llm,
            model: "claude-4-sonnet".into(),
            input_tokens: 800,
            output_tokens: 120,
            input_messages: vec![
                ChatMessage::new("system", "Stay durable across crashes."),
                ChatMessage::new("user", "Run database recovery check."),
            ],
            output_text: "Checking WAL integrity".into(),
            status: SpanStatus::Ok,
            ..Span::default()
        };
        let s2 = Span {
            trace_id: tid,
            span_id: sid2,
            parent_span_id: Some(sid1),
            agent_name: "CrashAgent".into(),
            name: "execute_tool bash".into(),
            kind: SpanKind::Tool,
            tool_name: "bash".into(),
            tool_args: r#"{"cmd":"fsck"}"#.into(),
            tool_result: "clean".into(),
            status: SpanStatus::Ok,
            ..Span::default()
        };
        db.ingest_spans(vec![s1, s2]).unwrap();
        db.put_score(EvalScore {
            score_id: "crash_sc_1".into(),
            trace_id: tid,
            span_id: None,
            name: "durability".into(),
            value_num: Some(1.0),
            value_bool: Some(true),
            value_cat: None,
            source: ScoreSource::UnitTest,
            evaluator_version: "v1".into(),
            rationale: "survived crash".into(),
            experiment_id: "crash_exp".into(),
            dataset_item_id: "item_1".into(),
            created_ns: 1000,
            version_ns: 1000,
        })
        .unwrap();
        // Drop db WITHOUT flush!
    }

    // Inject torn garbage bytes into the WAL tail to simulate mid-write power loss
    let wal_path = dir.join("wal/wal_00000001.log");
    {
        let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
        f.write_all(&[0x99, 0x00, 0x00, 0x00, 0xBA, 0xAD, 0xF0, 0x0D, 0x11])
            .unwrap();
    }

    // Reopen and verify full WAL replay + torn-tail truncation + Merkle-DAG reconstruction
    let db2 = TrajectDb::open_path(&dir).unwrap();
    let stats = db2.stats().unwrap();
    assert_eq!(stats.recovery.truncated_corrupt_tail_bytes, 9);
    assert_eq!(stats.total_spans, 2);
    assert_eq!(stats.eval_scores_count, 1);

    let spans = db2.get_trace_spans_hydrated(&tid).unwrap();
    assert_eq!(spans.len(), 2);
    let llm = spans.iter().find(|s| s.span_id == sid1).unwrap();
    assert_eq!(llm.input_messages.len(), 2);
    assert_eq!(llm.output_text, "Checking WAL integrity");

    // Flush + compact + reopen again from immutable .tseg & .tsst files!
    db2.compact().unwrap();
    drop(db2);

    let db3 = TrajectDb::open_path(&dir).unwrap();
    assert_eq!(db3.get_trace_spans(&tid).unwrap().len(), 2);
    let q = db3
        .query("SELECT trace_id, scores.durability FROM traces")
        .unwrap();
    assert_eq!(q.rows.len(), 1);
    assert_eq!(q.rows[0][1].as_f64(), Some(1.0));

    let _ = fs::remove_dir_all(&dir);
}
