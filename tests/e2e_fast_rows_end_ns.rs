//! E2E verification:
//! Lightweight segment-row fallback (`decode_segment_fast_rows_filtered`, single-worker
//! and parallel multi-segment callers) must emit `end_ns` (`start_ns + duration_ns`) so
//! `end_ns`/`end_time` filters and buckets match memtable rows after FLUSH, and
//! `rollout_group_id` must stay readable after FLUSH.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::TraceId;
use trajectdb::model::span::Span;

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(prefix: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("trajectdb_tra322_{prefix}_{pid}_{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_span(idx: u64) -> Span {
    let start_ns = 1_797_069_600_000_000_000u64; // 2026-12-12 10:00:00Z
    let end_ns = 1_797_069_605_000_000_000u64; // 2026-12-12 10:00:05Z
    let raw = format!(
        r#"{{"trace_id":"{}","span_id":"{:016x}","name":"s{idx}","kind":"LLM","status":"OK","start_ns":{start_ns},"end_ns":{end_ns},"rollout_group_id":"rg-{idx}"}}"#,
        TraceId::new_random().to_hex(),
        idx + 1,
    );
    Span::from_json(&trajectdb::codec::json::parse(&raw).unwrap()).unwrap()
}

fn assert_all_queries(db: &TrajectDb, label: &str) {
    let bucket_10m = 1_797_069_600_000_000_000i64;
    let end_ns = 1_797_069_605_000_000_000i64;

    // Query 4: end_time >= subtractHours(...)
    let q4 = db
        .query("SELECT count() FROM spans WHERE end_time >= subtractHours(toDateTime('2026-12-12 12:00:00'), 3)")
        .unwrap();
    assert_eq!(q4.rows[0][0].as_i64(), Some(5), "{label}: query 4 count mismatch");

    // Query 5: GROUP BY toStartOfTenMinutes(start_ns) WHERE end_ns >= ...
    let q5 = db
        .query("SELECT toStartOfTenMinutes(start_ns) AS b, count() AS c FROM spans WHERE end_ns >= 1797069600000000000 GROUP BY b")
        .unwrap();
    assert_eq!(q5.rows.len(), 1, "{label}: query 5 row count");
    assert_eq!(q5.rows[0][0].as_i64(), Some(bucket_10m));
    assert_eq!(q5.rows[0][1].as_i64(), Some(5));

    // Query 6: GROUP BY toStartOfTenMinutes(end_time) — no NULL bucket!
    let q6 = db
        .query("SELECT toStartOfTenMinutes(end_time) AS b, count() AS c FROM spans GROUP BY b ORDER BY b")
        .unwrap();
    assert_eq!(q6.rows.len(), 1, "{label}: query 6 row count (got {:?})", q6.rows);
    assert_eq!(q6.rows[0][0].as_i64(), Some(bucket_10m));
    assert_eq!(q6.rows[0][1].as_i64(), Some(5));

    // Regression guard: SELECT span_id, end_ns ... ORDER BY span_id
    let reg = db
        .query("SELECT span_id, end_ns FROM spans WHERE end_time >= subtractHours(toDateTime('2026-12-12 12:00:00'), 3) ORDER BY span_id")
        .unwrap();
    assert_eq!(reg.rows.len(), 5, "{label}: regression guard row count");
    for row in &reg.rows {
        assert_eq!(row[1].as_i64(), Some(end_ns), "{label}: end_ns mismatch");
    }

    // rollout_group_id parity check on flushed segments
    let rg = db
        .query("SELECT count() FROM spans WHERE rollout_group_id LIKE 'rg-%'")
        .unwrap();
    assert_eq!(rg.rows[0][0].as_i64(), Some(5), "{label}: rollout_group_id count");

    // Positive controls
    let pc1 = db
        .query("SELECT count() FROM spans WHERE end_time >= '2026-12-12 09:00:00'")
        .unwrap();
    assert_eq!(pc1.rows[0][0].as_i64(), Some(5));
    let pc2 = db
        .query("SELECT toStartOfFifteenMinutes(start_ns) AS b, count() AS c FROM spans WHERE end_ns >= 1797069600000000000 GROUP BY b")
        .unwrap();
    assert_eq!(pc2.rows.len(), 1);
    assert_eq!(pc2.rows[0][0].as_i64(), Some(bucket_10m));
    assert_eq!(pc2.rows[0][1].as_i64(), Some(5));
    let pc3 = db
        .query("SELECT toStartOfTenMinutes(end_time) AS b, count() AS c, any(input) FROM spans GROUP BY b ORDER BY b")
        .unwrap();
    assert_eq!(pc3.rows.len(), 1);
    assert_eq!(pc3.rows[0][1].as_i64(), Some(5));
}

#[test]
fn fast_rows_end_ns_single_and_multi_segment() {
    let g = DirGuard(temp_dir("end_ns"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    // Check 1: 3 spans flushed into 1 segment + 2 spans in memtable (single-worker caller)
    for i in 0..3 {
        db.ingest_span(make_span(i)).unwrap();
    }
    db.flush().unwrap();
    for i in 3..5 {
        db.ingest_span(make_span(i)).unwrap();
    }
    assert_all_queries(&db, "1-seg+memtable");

    // Check 2: FLUSH again -> 2 flushed segments, empty memtable (parallel multi-segment caller)
    db.flush().unwrap();
    assert_all_queries(&db, "2-seg-empty-memtable");
}
