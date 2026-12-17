//! TRA-136: with `--cutoff-ts`, `--shadow-diff` sends TrajectDB an inclusive UTC upper bound:
//! `start_time <= 'YYYY-MM-DD HH:MM:SS.ffffff'` on spans and `created_at <= '...'` on scores
//! (`tdb_cutoff_predicate_for_table` in deploy/migration/clickhouse_to_trajectdb.py, with the
//! literal rendered by `compute_effective_cutoff_ts`). Section 6 of the cutover test in
//! tests/e2e_v112_stateless_readers_cutover.rs checks only that the predicate is sent, against
//! mock servers that apply it themselves. This runs the shadow-diff statements on the real
//! engine with rows 1 µs before, exactly at and 1 µs after the cutoff, first from flushed
//! segments (one segment per row) and then with a second copy of the rows in the memtable.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};

/// The cutoff literal as `compute_effective_cutoff_ts` renders it: `%Y-%m-%d %H:%M:%S.%f`,
/// UTC, no zone suffix, with a non-zero fraction.
const CUTOFF: &str = "2026-11-15 10:00:00.123456";
/// The same instant in Unix nanoseconds, computed as UTC independently of the engine:
/// 2026-11-15T00:00:00Z is day 20,772 of the epoch (1,794,700,800 s; the pair
/// tests/e2e_v104_fulltext_and_trajectory_fast.rs already relies on), plus 10 h and
/// 123,456 µs.
const CUTOFF_NS: u64 = 1_794_736_800_123_456_000;
/// One microsecond, the precision of the ClickHouse `DateTime64(6)` cutoff.
const MICROS: u64 = 1_000;

fn temp_dir(tag: &str) -> PathBuf {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "tdb_tra136_{tag}_{}_{ts}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn trace_id(seq: u64) -> TraceId {
    let mut tid = [0u8; 16];
    tid[8..].copy_from_slice(&(0x0136_0000 + seq).to_be_bytes());
    TraceId(tid)
}

/// One span per trace, so the distinct-trace count equals the span count.
fn span(seq: u64, label: &str, start_ns: u64, status: SpanStatus) -> Span {
    Span {
        trace_id: trace_id(seq),
        span_id: SpanId((0x0136_0000 + seq).to_be_bytes()),
        name: format!("cutoff_{label}"),
        kind: SpanKind::Llm,
        model: format!("model-{label}"),
        status,
        start_ns,
        end_ns: start_ns + 500 * MICROS,
        input_tokens: 10,
        output_tokens: 5,
        cost_usd: 0.25,
        ..Span::default()
    }
}

fn score(seq: u64, created_ns: u64) -> EvalScore {
    EvalScore {
        score_id: format!("tra136_sc_{seq}"),
        trace_id: trace_id(seq),
        span_id: None,
        name: "groundedness".into(),
        value_num: Some(0.5),
        value_bool: Some(true),
        value_cat: None,
        source: ScoreSource::LlmJudge,
        evaluator_version: "v1".into(),
        rationale: String::new(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns,
        version_ns: created_ns,
    }
}

/// The three instants around the cutoff. `at` and `after` are errors, so the error count
/// shows the boundary row is kept and the later one dropped.
fn rows_around_cutoff() -> [(&'static str, u64, SpanStatus); 3] {
    [
        ("before", CUTOFF_NS - MICROS, SpanStatus::Ok),
        ("at", CUTOFF_NS, SpanStatus::Error),
        ("after", CUTOFF_NS + MICROS, SpanStatus::Error),
    ]
}

fn count(db: &TrajectDb, sql: &str) -> i64 {
    let res = db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
    assert_eq!(res.rows.len(), 1, "{sql}: {:?}", res.rows);
    res.rows[0][0]
        .as_i64()
        .unwrap_or_else(|| panic!("{sql}: count is not an integer: {:?}", res.rows[0]))
}

/// Runs the TrajectDB statements `run_shadow_diff` sends with a cutoff, `copies` times over
/// the three rows.
fn assert_inclusive_utc_cutoff(db: &TrajectDb, copies: i64, phase: &str) {
    let le = format!("start_time <= '{CUTOFF}'");

    // Every row is visible without a cutoff.
    assert_eq!(count(db, "SELECT COUNT(*) AS total_rows FROM spans"), 3 * copies, "{phase}: spans");
    assert_eq!(count(db, "SELECT COUNT(*) AS total_rows FROM scores"), 3 * copies, "{phase}: scores");

    // Total, error and distinct-trace counts: the row at the cutoff is in, the row 1 µs
    // later is out.
    assert_eq!(
        count(db, &format!("SELECT COUNT(*) AS total_rows FROM spans WHERE {le}")),
        2 * copies,
        "{phase}: spans at or before the cutoff"
    );
    assert_eq!(
        count(
            db,
            &format!("SELECT COUNT(*) AS error_count FROM spans WHERE status = 'ERROR' AND {le}")
        ),
        copies,
        "{phase}: error spans at or before the cutoff"
    );
    assert_eq!(
        count(
            db,
            &format!("SELECT COUNT(DISTINCT trace_id) AS distinct_traces FROM spans WHERE {le}")
        ),
        2 * copies,
        "{phase}: distinct traces at or before the cutoff"
    );

    // Per-model aggregates.
    let per_model = format!(
        "SELECT model, COUNT(*) AS cnt, SUM(cost_usd) AS total_cost, \
         SUM(input_tokens) AS total_input_tokens, SUM(output_tokens) AS total_output_tokens \
         FROM spans WHERE {le} GROUP BY model ORDER BY model ASC"
    );
    let res = db.query(&per_model).unwrap_or_else(|e| panic!("{per_model}: {e}"));
    let models: Vec<(String, i64)> = res
        .rows
        .iter()
        .map(|r| {
            (
                r[0].as_str().unwrap_or_else(|| panic!("model: {r:?}")).to_string(),
                r[1].as_i64().unwrap_or_else(|| panic!("cnt: {r:?}")),
            )
        })
        .collect();
    assert_eq!(
        models,
        vec![("model-at".to_string(), copies), ("model-before".to_string(), copies)],
        "{phase}: per-model rows at or before the cutoff"
    );

    // Scores use created_at.
    assert_eq!(
        count(db, &format!("SELECT COUNT(*) AS total_rows FROM scores WHERE created_at <= '{CUTOFF}'")),
        2 * copies,
        "{phase}: scores at or before the cutoff"
    );

    // Strict controls: with `<` the boundary row drops out. Together with the `<=` counts this
    // pins the parsed literal to exactly CUTOFF_NS, so it is read as UTC with its microseconds.
    assert_eq!(
        count(db, &format!("SELECT COUNT(*) AS total_rows FROM spans WHERE start_time < '{CUTOFF}'")),
        copies,
        "{phase}: spans strictly before the cutoff"
    );
    assert_eq!(
        count(db, &format!("SELECT COUNT(*) AS total_rows FROM scores WHERE created_at < '{CUTOFF}'")),
        copies,
        "{phase}: scores strictly before the cutoff"
    );
}

#[test]
fn tra136_engine_applies_shadow_diff_cutoff_as_inclusive_utc_bound() {
    let dir = temp_dir("cutoff");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open TrajectDb");

    // Flushed: one segment per row, so one segment's only start time equals the cutoff and
    // time-range pruning must keep it.
    for (seq, (label, ts, status)) in (0u64..).zip(rows_around_cutoff()) {
        db.ingest_spans(vec![span(seq, label, ts, status)]).expect("ingest span");
        db.put_score(score(seq, ts)).expect("put score");
        db.flush().expect("flush");
    }
    assert_inclusive_utc_cutoff(&db, 1, "flushed segments");

    // A second copy of the same instants, left in the memtable.
    for (seq, (label, ts, status)) in (3u64..).zip(rows_around_cutoff()) {
        db.ingest_spans(vec![span(seq, label, ts, status)]).expect("ingest span");
        db.put_score(score(seq, ts)).expect("put score");
    }
    assert_inclusive_utc_cutoff(&db, 2, "segments and memtable");

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
