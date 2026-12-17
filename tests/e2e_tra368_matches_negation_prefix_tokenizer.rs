//! Regression tests for TRA-368:
//! Negated operands (`-gpt-4o`, `-api.openai.com`, `-error.code=429`) and prefix operands
//! (`gpt-4*`) must go through the shared tokenizer & JSON-path handler across `MATCHES`,
//! `ORDER BY BM25_SCORE(...) DESC LIMIT k`, and `search_fulltext`, on BOTH the complete
//! in-memory index and the exact fallback path.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::PathBuf;

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind};
use trajectdb::query::executor::{exact_matches_spans_decoded, reset_exact_matches_spans_decoded};

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "trajectdb_tra368_{label}_{}",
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

fn make_span(tid: TraceId, idx: u32, output: &str, err_code: Option<i64>) -> Span {
    let mut sb = [0u8; 8];
    sb[0..4].copy_from_slice(&idx.to_le_bytes());
    sb[4..8].copy_from_slice(&0x7A36_8002u32.to_le_bytes());
    let mut attrs = BTreeMap::new();
    if let Some(c) = err_code {
        attrs.insert("error.code".into(), JsonValue::Int(c));
    }
    Span {
        trace_id: tid,
        span_id: SpanId(sb),
        name: "call_model".into(),
        kind: SpanKind::Llm,
        start_ns: 1_750_000_000_000_000_000 + (idx as u64) * 1_000,
        end_ns: 1_750_000_000_000_000_500 + (idx as u64) * 1_000,
        output_text: output.to_string(),
        attributes: attrs,
        ..Span::default()
    }
}

fn ids_of(rows: &[Vec<JsonValue>]) -> HashSet<String> {
    rows.iter()
        .map(|r| r[0].as_str().unwrap().to_string())
        .collect()
}

/// `exact_matches_spans_decoded()` is process-global; tests in this file that assert on it must
/// not interleave when run as threads of one test binary.
static DECODED_COUNTER_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn test_tra368_negation_and_prefix_tokenized_on_complete_index_and_exact_fallback() {
    let _serial = DECODED_COUNTER_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let tmp = TempDir::new("neg_pfx");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
    let tid = TraceId::new_random();

    let sp_a = make_span(tid, 1, "timeout calling gpt-4o", Some(429));
    let sp_b = make_span(tid, 2, "timeout calling claude", None);
    let sp_c = make_span(tid, 3, "timeout from api.openai.com", None);

    let id_a = sp_a.span_id.to_hex();
    let id_b = sp_b.span_id.to_hex();
    let id_c = sp_c.span_id.to_hex();

    db.ingest_spans(vec![sp_a, sp_b, sp_c]).unwrap();
    db.flush().unwrap();

    let run_suite = |stage: &str, expect_exact_fallback: bool| {
        let check_matches = |q: &str, expected: &[&str]| {
            reset_exact_matches_spans_decoded();
            let res = db
                .query(&format!(
                    "SELECT span_id FROM spans WHERE MATCHES '{q}' ORDER BY span_id -- {stage}"
                ))
                .unwrap();
            let decoded = exact_matches_spans_decoded();
            if expect_exact_fallback {
                assert!(
                    decoded > 0,
                    "[{stage}] expected exact fallback for MATCHES '{q}', decoded={decoded}"
                );
            } else {
                assert_eq!(
                    decoded, 0,
                    "[{stage}] expected complete index path for MATCHES '{q}', decoded={decoded}"
                );
            }
            let got = ids_of(&res.rows);
            let want: HashSet<String> = expected.iter().map(|s| s.to_string()).collect();
            assert_eq!(got, want, "[{stage}] MATCHES '{q}' mismatch");
        };

        // 1-4: Tokenized negation, JSON-path negation, compound prefix
        check_matches("timeout -gpt-4o", &[&id_b, &id_c]);
        check_matches("timeout -api.openai.com", &[&id_a, &id_b]);
        check_matches("gpt-4*", &[&id_a]);
        check_matches("timeout -error.code=429", &[&id_b, &id_c]);

        // 5: ORDER BY BM25_SCORE('timeout -gpt-4o') DESC LIMIT 3 and search_fulltext
        let bm = db
            .query(&format!(
                "SELECT span_id FROM spans ORDER BY BM25_SCORE('timeout -gpt-4o') DESC LIMIT 3 -- {stage}"
            ))
            .unwrap();
        let bm_ids = ids_of(&bm.rows);
        assert!(
            !bm_ids.contains(&id_a) && bm_ids.contains(&id_b) && bm_ids.contains(&id_c),
            "[{stage}] ORDER BY BM25_SCORE('timeout -gpt-4o') must exclude A: {bm_ids:?}"
        );

        let ft = db.search_fulltext("timeout -gpt-4o", 10).unwrap();
        let ft_ids: HashSet<String> = ft.iter().map(|h| h.doc_ref.span_id.to_hex()).collect();
        assert!(
            !ft_ids.contains(&id_a) && ft_ids.contains(&id_b) && ft_ids.contains(&id_c),
            "[{stage}] search_fulltext('timeout -gpt-4o') must exclude A: {ft_ids:?}"
        );

        // 7: Positive controls
        check_matches("gpt-4o", &[&id_a]);
        check_matches("error.code=429", &[&id_a]);
        check_matches("timeout -claude", &[&id_a, &id_c]);
        check_matches("time*", &[&id_a, &id_b, &id_c]);
    };

    // Path 1: Complete in-memory index
    run_suite("complete_index", false);

    // Path 2: Exact fallback (add >2 KiB span D to mark fulltext_complete = false)
    let sp_d = make_span(tid, 4, &"filler ".repeat(400), None);
    db.ingest_span(sp_d).unwrap();
    db.flush().unwrap();
    run_suite("exact_fallback", true);
}

/// Identifier prefixes (`rate_lim*`, `StripeCard*`) match the identifiers the indexer emits,
/// negated prefixes (`-claud*`, `-gpt-4*`) exclude by prefix, and operands that cannot be applied
/// (`-`, `*`, `-*`, `-!!`, `!!*`, `!!!`) are rejected with an error, on BOTH the complete in-memory
/// index and the exact fallback, through `MATCHES`, `ORDER BY BM25_SCORE` and `search_fulltext`.
#[test]
fn test_tra368_identifier_prefixes_negated_prefixes_and_unappliable_operands() {
    let _serial = DECODED_COUNTER_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let tmp = TempDir::new("ident_pfx");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
    let tid = TraceId::new_random();

    let sp_a = make_span(tid, 11, "timeout calling gpt-4o", Some(429));
    let sp_b = make_span(tid, 12, "timeout calling claude", None);
    let sp_e = make_span(tid, 13, "rate_limit exceeded for tenant", None);
    let sp_f = make_span(tid, 14, "StripeCardError raised by billing", None);

    let id_a = sp_a.span_id.to_hex();
    let id_b = sp_b.span_id.to_hex();
    let id_e = sp_e.span_id.to_hex();
    let id_f = sp_f.span_id.to_hex();

    db.ingest_spans(vec![sp_a, sp_b, sp_e, sp_f]).unwrap();
    db.flush().unwrap();

    let run_suite = |stage: &str, expect_exact_fallback: bool| {
        let check_matches = |q: &str, expected: &[&str]| {
            reset_exact_matches_spans_decoded();
            let res = db
                .query(&format!(
                    "SELECT span_id FROM spans WHERE MATCHES '{q}' ORDER BY span_id -- {stage}"
                ))
                .unwrap();
            let decoded = exact_matches_spans_decoded();
            if expect_exact_fallback {
                assert!(
                    decoded > 0,
                    "[{stage}] expected exact fallback for MATCHES '{q}', decoded={decoded}"
                );
            } else {
                assert_eq!(
                    decoded, 0,
                    "[{stage}] expected complete index path for MATCHES '{q}', decoded={decoded}"
                );
            }
            let got = ids_of(&res.rows);
            let want: HashSet<String> = expected.iter().map(|s| s.to_string()).collect();
            assert_eq!(got, want, "[{stage}] MATCHES '{q}' mismatch");
        };

        // snake_case / camelCase identifier prefixes, any case.
        check_matches("rate_lim*", &[&id_e]);
        check_matches("RATE_LIM*", &[&id_e]);
        check_matches("StripeCard*", &[&id_f]);
        check_matches("stripecarderr*", &[&id_f]);
        // Negated prefixes exclude by prefix, never by the exact token.
        check_matches("calling -claud*", &[&id_a]);
        check_matches("timeout -gpt-4*", &[&id_b]);
        // Compound prefix control.
        check_matches("gpt-4*", &[&id_a]);

        for bad in [
            "-",
            "timeout -",
            "timeout *",
            "-*",
            "timeout -!!",
            "timeout !!*",
            "timeout !!!",
            "!!!",
        ] {
            let err = db
                .query(&format!(
                    "SELECT span_id FROM spans WHERE MATCHES '{bad}' -- {stage}"
                ))
                .expect_err("an operand that cannot be applied must be rejected");
            assert!(
                err.to_string().contains("MATCHES query"),
                "[{stage}] MATCHES '{bad}' must fail with a clear operand error, got: {err}"
            );
        }
        let bm_err = db
            .query(&format!(
                "SELECT span_id FROM spans ORDER BY BM25_SCORE('timeout -') DESC LIMIT 3 -- {stage}"
            ))
            .expect_err("BM25_SCORE with an operand that cannot be applied must be rejected");
        assert!(
            bm_err.to_string().contains("BM25_SCORE query"),
            "[{stage}] BM25_SCORE('timeout -') must fail with a clear operand error, got: {bm_err}"
        );
        let ft_err = db
            .search_fulltext("timeout -", 10)
            .expect_err("search_fulltext with an operand that cannot be applied must be rejected");
        assert!(
            ft_err.to_string().contains("search_fulltext query"),
            "[{stage}] search_fulltext('timeout -') must fail with a clear operand error, got: {ft_err}"
        );
        // A positive operand with no letters, digits or `_` is rejected too, never dropped.
        let bm_plain_err = db
            .query(&format!(
                "SELECT span_id FROM spans ORDER BY BM25_SCORE('timeout !!!') DESC LIMIT 3 -- {stage}"
            ))
            .expect_err("BM25_SCORE with a punctuation-only operand must be rejected");
        assert!(
            bm_plain_err.to_string().contains("BM25_SCORE query"),
            "[{stage}] BM25_SCORE('timeout !!!') must fail with a clear operand error, got: {bm_plain_err}"
        );
        let ft_plain_err = db
            .search_fulltext("timeout !!!", 10)
            .expect_err("search_fulltext with a punctuation-only operand must be rejected");
        assert!(
            ft_plain_err.to_string().contains("search_fulltext query"),
            "[{stage}] search_fulltext('timeout !!!') must fail with a clear operand error, got: {ft_plain_err}"
        );
    };

    run_suite("complete_index", false);

    let sp_d = make_span(tid, 15, &"filler ".repeat(400), None);
    db.ingest_span(sp_d).unwrap();
    db.flush().unwrap();
    run_suite("exact_fallback", true);
}
