//! Acceptance check 5a at the specified scale: a fresh store of 10,000 single-message
//! short spans (never reopened, no LWW) answers `WHERE MATCHES` from the index, with the same rows
//! as a brute-force scan. This is its own test binary because the decoded-span counter of the
//! exact fallback is process-global: no other test may add to it, so the check is `== 0`.
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span, SpanKind};
use trajectdb::query::executor::{exact_matches_spans_decoded, reset_exact_matches_spans_decoded};

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "trajectdb_tra337_{label}_{}",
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

fn make_project_span(proj: &str, idx: u64, output: &str) -> Span {
    let mut attrs = BTreeMap::new();
    attrs.insert("project_id".into(), JsonValue::String(proj.into()));
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: format!("op_{idx}"),
        kind: SpanKind::Llm,
        start_ns: 1_750_000_000_000_000_000 + idx * 1_000,
        end_ns: 1_750_000_000_000_000_500 + idx * 1_000,
        output_text: output.to_string(),
        attributes: attrs,
        ..Span::default()
    }
}

/// One span as the brute-force oracle sees it: the input message and output the test put there,
/// plus the filter columns.
struct BruteDoc {
    span_hex: String,
    project: String,
    start_ns: u64,
    text: String,
}

fn brute_force(
    docs: &[BruteDoc],
    term: &str,
    project: Option<&str>,
    min_start: Option<u64>,
) -> BTreeSet<String> {
    docs.iter()
        .filter(|d| project.is_none_or(|p| d.project == p))
        .filter(|d| min_start.is_none_or(|t| d.start_ns >= t))
        .filter(|d| {
            d.text
                .split(|c: char| !c.is_alphanumeric())
                .any(|tok| tok.eq_ignore_ascii_case(term))
        })
        .map(|d| d.span_hex.clone())
        .collect()
}

/// `WHERE MATCHES` row sets, alone and with project and project+time filters, must equal the
/// brute-force oracle for every term.
fn assert_matches_equal_brute_force(db: &TrajectDb, docs: &[BruteDoc], terms: &[&str]) {
    let window_start = 1_750_000_000_000_000_000 + 2_030 * 1_000;
    let filters: [(&str, Option<&str>, Option<u64>); 3] = [
        ("", None, None),
        ("project_id = 'p2' AND ", Some("p2"), None),
        (
            "project_id = 'p2' AND start_ns >= 1750000000002030000 AND ",
            Some("p2"),
            Some(window_start),
        ),
    ];
    for term in terms {
        for (sql_filter, project, min_start) in &filters {
            let sql = format!("SELECT span_id FROM spans WHERE {sql_filter}MATCHES '{term}'");
            let got: BTreeSet<String> = db
                .query(&sql)
                .unwrap_or_else(|e| panic!("{sql}: {e}"))
                .rows
                .iter()
                .map(|r| {
                    r[0].as_str()
                        .unwrap_or_else(|| panic!("non-string span_id {:?}", r[0]))
                        .to_string()
                })
                .collect();
            let want = brute_force(docs, term, *project, *min_start);
            assert!(!want.is_empty(), "fixture: {sql} must match some spans");
            assert_eq!(got, want, "{sql} differs from the brute-force scan");
        }
    }
}

#[test]
fn fresh_10k_single_message_store_answers_matches_from_the_index() {
    let tmp = TempDir::new("index_10k");
    let mut cfg = DbConfig::new(&tmp.0);
    cfg.auto_sketch_embeddings = false;
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    // 10 projects x 1,000 short single-message spans, never flushed or reopened, no LWW.
    let mut docs: Vec<BruteDoc> = Vec::with_capacity(10_000);
    for p in 1..=10u64 {
        let proj = format!("p{p}");
        let mut batch = Vec::with_capacity(1_000);
        for i in 0..1_000u64 {
            let mut out = String::from("plainrow");
            if i % 3 == 0 {
                out.push_str(" alphaterm");
            }
            if i % 4 == 0 {
                out.push_str(" betaterm");
            }
            let mut sp = make_project_span(&proj, p * 1000 + i, &out);
            let question = format!("question number {i}");
            sp.input_messages = vec![ChatMessage::new("user", &question)];
            docs.push(BruteDoc {
                span_hex: sp.span_id.to_hex(),
                project: proj.clone(),
                start_ns: sp.start_ns,
                text: format!("{question} {out}"),
            });
            batch.push(sp);
        }
        db.ingest_spans(batch).unwrap();
    }
    assert_eq!(docs.len(), 10_000);

    reset_exact_matches_spans_decoded();
    assert_matches_equal_brute_force(&db, &docs, &["alphaterm", "betaterm", "plainrow"]);
    let decoded = exact_matches_spans_decoded();
    assert_eq!(
        decoded, 0,
        "a fresh store of 10,000 short single-message spans must answer MATCHES from the index; \
         the exact fallback decoded {decoded} spans"
    );
}
