//! Regression tests:
//! `SEARCH_TEXT` / `TEXT_SEARCH` (and `ANY_ATTR_CONTAINS` / `SEARCH_ALL_ATTRS`) must enforce
//! their 1-argument signature across SELECT, GROUP BY, and DELETE instead of silently ignoring
//! the 2nd argument and matching rows against their own column value.

use std::fs;
use std::path::PathBuf;

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span, SpanKind};

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "trajectdb_tra335_{label}_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_span(idx: u32, name: &str, model: &str, output: &str, input: Option<&str>) -> Span {
    let mut tb = [0u8; 16];
    tb[0..4].copy_from_slice(&0x7A33_5001u32.to_le_bytes());
    let mut sb = [0u8; 8];
    sb[0..4].copy_from_slice(&idx.to_le_bytes());
    sb[4..8].copy_from_slice(&0x7A33_5002u32.to_le_bytes());
    Span {
        trace_id: TraceId(tb),
        span_id: SpanId(sb),
        name: name.to_string(),
        model: model.to_string(),
        kind: SpanKind::Llm,
        start_ns: 1_750_000_000_000_000_000 + (idx as u64) * 1_000,
        end_ns: 1_750_000_000_000_000_500 + (idx as u64) * 1_000,
        output_text: output.to_string(),
        input_messages: input
            .map(|c| {
                vec![ChatMessage {
                    role: "user".into(),
                    content: c.into(),
                    name: None,
                    tool_call_id: None,
                    tool_calls: Vec::new(),
                    parts: None,
                }]
            })
            .unwrap_or_default(),
        ..Span::default()
    }
}

#[test]
fn test_search_text_arity_rejected_across_select_groupby_and_delete() {
    let tmp = TempDir::new("arity");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

    db.ingest_spans(vec![
        make_span(1, "span_a", "gpt-4o", "rate limit exceeded", None),
        make_span(2, "span_b", "gpt-4o", "all good", None),
        make_span(3, "span_c", "claude-4", "", None),
        make_span(4, "span_d", "claude-4", "ok", Some("rate limit exceeded")),
    ])
    .unwrap();

    for phase in ["pre_flush", "post_flush"] {
        // 1-2: 2-arg SEARCH_TEXT and TEXT_SEARCH must fail with a clear arity error.
        for sql in [
            "SELECT count() FROM spans WHERE SEARCH_TEXT(output_text, 'rate limit exceeded')",
            "SELECT count() FROM spans WHERE SEARCH_TEXT(output_text, 'zzz-not-present')",
            "SELECT count() FROM spans WHERE TEXT_SEARCH(output_text, 'rate limit exceeded')",
            "SELECT model, COUNT(*) FROM spans WHERE start_ns >= 0 AND SEARCH_TEXT(output_text, 'rate limit exceeded') GROUP BY model",
            "SELECT count() FROM spans WHERE SEARCH_TEXT()",
            "SELECT count() FROM spans WHERE ANY_ATTR_CONTAINS(output_text, 'foo')",
        ] {
            let err = db
                .query(sql)
                .expect_err(&format!("[{phase}] expected arity error for: {sql}"));
            let msg = err.to_string();
            assert!(
                msg.contains("1 argument"),
                "[{phase}] expected clear arity message for {sql}, got: {msg}"
            );
        }

        // 5: DELETE with 2-arg SEARCH_TEXT must error and leave all 4 rows intact.
        let del_err = db
            .query("DELETE FROM spans WHERE SEARCH_TEXT(output_text, 'rate limit exceeded')")
            .expect_err(&format!("[{phase}] expected arity error on DELETE"));
        assert!(del_err.to_string().contains("1 argument"));

        let cnt = db.query("SELECT count() FROM spans").unwrap();
        assert_eq!(
            cnt.rows,
            vec![vec![JsonValue::Int(4)]],
            "[{phase}] DELETE error must not remove rows"
        );

        // 6: Positive controls (1-arg SEARCH_TEXT and quoted phrase).
        let pos1 = db
            .query("SELECT count() FROM spans WHERE SEARCH_TEXT('rate limit exceeded')")
            .unwrap();
        assert_eq!(
            pos1.rows,
            vec![vec![JsonValue::Int(2)]],
            "[{phase}] 1-arg SEARCH_TEXT must match spans A and D"
        );
        let pos2 = db
            .query("SELECT count() FROM spans WHERE SEARCH_TEXT('\"rate limit exceeded\"')")
            .unwrap();
        assert_eq!(
            pos2.rows,
            vec![vec![JsonValue::Int(2)]],
            "[{phase}] 1-arg quoted phrase SEARCH_TEXT must match spans A and D"
        );

        if phase == "pre_flush" {
            db.flush().unwrap();
        }
    }
}
