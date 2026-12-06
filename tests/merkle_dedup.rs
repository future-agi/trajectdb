//! Tests for O(N^2) -> O(N) Merkle-DAG prefix deduplication and prompt-cache bust analysis.

use std::fs;
use trajectdb::{ChatMessage, Span, SpanId, SpanKind, TraceId, TrajectDb};

#[test]
fn test_50_turn_agent_merkle_dedup_and_cache_bust() {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_merkle_int_{}",
        SpanId::new_random().to_hex()
    ));
    let db = TrajectDb::open_path(&dir).unwrap();

    let sys = ChatMessage::new(
        "system",
        "You are an autonomous coding agent with detailed repository instructions and 30 tool schemas. "
            .repeat(30),
    );

    let mut last_trace = TraceId::ZERO;
    for agent_run in 0..5 {
        let tid = TraceId::new_random();
        last_trace = tid;
        let mut history = vec![
            sys.clone(),
            ChatMessage::new("user", format!("Refactor module #{agent_run} cleanly")),
        ];
        for step in 0..40u32 {
            if agent_run == 4 && step == 20 {
                // Inject cache bust at step 20 of the last trace by rewriting history[1]
                history[1] = ChatMessage::new("user", "REWRITTEN CONTEXT CAUSING CACHE INVALIDATION");
            }
            history.push(ChatMessage::new(
                "assistant",
                format!("Step {step} reasoning for run {agent_run}: inspecting AST and running cargo test"),
            ));
            let s = Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                kind: SpanKind::Llm,
                model: "claude-4-sonnet".into(),
                step_index: step,
                start_ns: 1_700_000_000_000_000_000 + (agent_run as u64) * 100_000 + (step as u64) * 1000,
                end_ns: 1_700_000_000_000_000_000 + (agent_run as u64) * 100_000 + (step as u64) * 1000 + 500,
                input_messages: history.clone(),
                output_text: format!("Output {step}"),
                ..Span::default()
            };
            db.ingest_span(s).unwrap();
        }
    }

    let stats = db.stats().unwrap();
    // 5 agents x 40 turns x ~22 msgs average = ~4400 logical message refs, >94% deduplicated!
    let dedup_rate = (stats.merkle.deduplicated_message_refs as f64)
        / (stats.merkle.total_message_refs.max(1) as f64);
    assert!(
        dedup_rate > 0.94,
        "expected >94% message ref deduplication, got {:.1}%",
        dedup_rate * 100.0
    );
    assert!(
        stats.merkle.dedup_savings_ratio() > 15.0,
        "expected >15x Merkle-DAG physical compression ratio, got {:.2}x",
        stats.merkle.dedup_savings_ratio()
    );

    let report = db.analyze_prompt_cache(&last_trace).unwrap();
    assert_eq!(report.turns_analyzed, 40);
    assert_eq!(report.cache_bust_count, 1);
    assert!(report.steps[20].cache_busted);
    assert!(report.steps[20]
        .bust_reason
        .as_ref()
        .unwrap()
        .contains("message[1]"));

    let _ = fs::remove_dir_all(&dir);
}
