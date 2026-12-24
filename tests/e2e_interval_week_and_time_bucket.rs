//! E2E verification:
//! `toStartOfInterval(ts, INTERVAL n WEEK)` Monday-aligned buckets (scalar, GROUP BY,
//! and incremental Materialized Views including POPULATE), calendar `INTERVAL n QUARTER`,
//! fail-closed unknown INTERVAL units, and `time_bucket` non-integer width error.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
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
    let dir = std::env::temp_dir().join(format!("trajectdb_tra362_{prefix}_{pid}_{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_span(name: &str, start_ns: u64) -> Span {
    let raw = format!(
        r#"{{"trace_id":"{}","span_id":"{}","name":"{name}","kind":"LLM","status":"OK","start_ns":{start_ns},"end_ns":{}}}"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex(),
        start_ns + 1_000_000,
    );
    Span::from_json(&trajectdb::codec::json::parse(&raw).unwrap()).unwrap()
}

#[test]
fn to_start_of_interval_week_quarter_mv_and_time_bucket() {
    let g = DirGuard(temp_dir("interval_mv"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    // Check 1: scalar Monday alignment
    let r1 = db
        .query(
            "SELECT \
                formatDateTime(toStartOfInterval(toDateTime('2026-12-12 10:07:30'), INTERVAL 1 WEEK), '%F %T') AS w, \
                formatDateTime(date_trunc('week', toDateTime('2026-12-12 10:07:30')), '%F %T') AS d, \
                formatDateTime(toMonday(toDateTime('2026-12-12 10:07:30')), '%F %T') AS m",
        )
        .unwrap();
    assert_eq!(r1.rows[0][0].as_str(), Some("2026-12-07 00:00:00"));
    assert_eq!(r1.rows[0][1].as_str(), Some("2026-12-07 00:00:00"));
    assert_eq!(r1.rows[0][2].as_str(), Some("2026-12-07 00:00:00"));

    // Check 4: QUARTER calendar bucketing + unknown unit error
    let r4 = db
        .query("SELECT formatDateTime(toStartOfInterval(toDateTime('2026-12-12 10:07:30'), INTERVAL 1 QUARTER), '%F %T')")
        .unwrap();
    assert_eq!(r4.rows[0][0].as_str(), Some("2026-10-01 00:00:00"));

    let e_proj = db
        .query("SELECT toStartOfInterval(toDateTime('2026-12-12 10:07:30'), INTERVAL 1 WEKE)")
        .expect_err("unknown INTERVAL unit in projection must fail closed");
    assert!(
        matches!(e_proj, trajectdb::error::DbError::InvalidArgument(_)),
        "unknown INTERVAL unit must be InvalidArgument, got: {e_proj:?}"
    );
    // 0-row table: up-front validation must still fail closed (re-checked on a non-empty
    // table after ingest below).
    let e_empty = db
        .query("SELECT toStartOfInterval(start_ns, INTERVAL 1 WEKE) AS b, count() FROM spans GROUP BY b")
        .expect_err("unknown INTERVAL unit in GROUP BY over spans must fail closed");
    assert!(
        matches!(e_empty, trajectdb::error::DbError::InvalidArgument(_)),
        "unknown INTERVAL unit must be InvalidArgument, got: {e_empty:?}"
    );

    // Check 5: time_bucket non-integer width error
    db.query("SELECT time_bucket('5 minutes', toDateTime('2026-12-12 10:07:30'))")
        .expect_err("non-integer time_bucket width must fail closed");

    // Check 6: positive controls
    let pc = db
        .query(
            "SELECT \
                formatDateTime(toStartOfInterval(toDateTime('2026-12-12 10:07:30'), INTERVAL 15 MINUTE), '%F %T'), \
                formatDateTime(toStartOfInterval(toDateTime('2026-12-12 10:07:30'), INTERVAL 1 DAY), '%F %T'), \
                formatDateTime(toStartOfInterval(toDateTime('2026-12-12 10:07:30'), INTERVAL 1 MONTH), '%F %T'), \
                formatDateTime(time_bucket(300000, toDateTime('2026-12-12 10:07:30')), '%F %T')",
        )
        .unwrap();
    assert_eq!(pc.rows[0][0].as_str(), Some("2026-12-12 10:00:00"));
    assert_eq!(pc.rows[0][1].as_str(), Some("2026-12-12 00:00:00"));
    assert_eq!(pc.rows[0][2].as_str(), Some("2026-12-01 00:00:00"));
    assert_eq!(pc.rows[0][3].as_str(), Some("2026-12-12 10:05:00"));

    // Check 2 & 3: Spans + Incremental MV (live ingest AND POPULATE)
    // Mon 2026-12-07 12:00Z, Wed 2026-12-09 12:00Z, Fri 2026-12-11 12:00Z
    let mon_2026_12_07 = 1_796_601_600_000_000_000i64;
    let span_times = [
        1_796_644_800_000_000_000u64, // Mon 2026-12-07 12:00Z
        1_796_817_600_000_000_000u64, // Wed 2026-12-09 12:00Z
        1_796_990_400_000_000_000u64, // Fri 2026-12-11 12:00Z
    ];

    db.query("CREATE TABLE weekly_live (week DateTime64(9), span_cnt AggregateFunction(count)) ENGINE = AggregatingMergeTree() ORDER BY week")
        .unwrap();
    db.query("CREATE MATERIALIZED VIEW mv_weekly_live TO weekly_live AS SELECT toStartOfInterval(start_ns, INTERVAL 1 WEEK) AS week, countState() AS span_cnt FROM spans GROUP BY week")
        .unwrap();

    for (i, &ts) in span_times.iter().enumerate() {
        db.ingest_span(make_span(&format!("s{i}"), ts)).unwrap();
    }

    // Check 2: GROUP BY INTERVAL 1 WEEK -> 1 row (2026-12-07, 3)
    let r2 = db
        .query("SELECT toStartOfInterval(start_ns, INTERVAL 1 WEEK) AS wk, count() FROM spans GROUP BY wk ORDER BY wk")
        .unwrap();
    assert_eq!(r2.rows.len(), 1);
    assert_eq!(r2.rows[0][0].as_i64(), Some(mon_2026_12_07));
    assert_eq!(r2.rows[0][1].as_i64(), Some(3));

    // Check 2b: INTERVAL 2 WEEK bucket start equals toMonday of itself
    let r2b = db
        .query("SELECT toStartOfInterval(start_ns, INTERVAL 2 WEEK) AS wk, toMonday(toStartOfInterval(start_ns, INTERVAL 2 WEEK)) AS mon FROM spans")
        .unwrap();
    for row in &r2b.rows {
        assert_eq!(row[0], row[1], "INTERVAL 2 WEEK bucket must start on a Monday");
    }

    // Check 4 (GROUP BY over spans): INTERVAL 1 QUARTER buckets all three spans into the
    // calendar quarter starting 2026-10-01 00:00:00 UTC.
    let q4 = db
        .query("SELECT toStartOfInterval(start_ns, INTERVAL 1 QUARTER) AS q, count() FROM spans GROUP BY q ORDER BY q")
        .unwrap();
    assert_eq!(q4.rows.len(), 1, "QUARTER GROUP BY must give one bucket: {:?}", q4.rows);
    assert_eq!(q4.rows[0][0].as_i64(), Some(1_790_812_800_000_000_000i64));
    assert_eq!(q4.rows[0][1].as_i64(), Some(3));

    // Check 4 (GROUP BY over spans, non-empty table): an unknown INTERVAL unit fails closed
    // with InvalidArgument rather than flooring to minutes.
    let weke_err = db
        .query("SELECT toStartOfInterval(start_ns, INTERVAL 1 WEKE) AS b, count() FROM spans GROUP BY b")
        .expect_err("unknown INTERVAL unit in GROUP BY over a non-empty spans table must fail closed");
    assert!(
        matches!(weke_err, trajectdb::error::DbError::InvalidArgument(_)),
        "unknown INTERVAL unit must be InvalidArgument, got: {weke_err:?}"
    );
    let weke_proj_err = db
        .query("SELECT toStartOfInterval(start_ns, INTERVAL 1 WEKE) FROM spans")
        .expect_err("unknown INTERVAL unit in a projection over a non-empty spans table must fail closed");
    assert!(
        matches!(weke_proj_err, trajectdb::error::DbError::InvalidArgument(_)),
        "unknown INTERVAL unit must be InvalidArgument, got: {weke_proj_err:?}"
    );

    // Check 3a: live incremental MV target holds 1 row for 2026-12-07 with count 3
    let mv_live = db
        .query("SELECT week, countMerge(span_cnt) FROM weekly_live GROUP BY week ORDER BY week")
        .unwrap();
    assert_eq!(mv_live.rows.len(), 1);
    assert_eq!(mv_live.rows[0][0].as_i64(), Some(mon_2026_12_07));
    assert_eq!(mv_live.rows[0][1].as_i64(), Some(3));

    // Check 3b: POPULATE incremental MV target holds the same 1 row
    db.query("CREATE TABLE weekly_pop (week DateTime64(9), span_cnt AggregateFunction(count)) ENGINE = AggregatingMergeTree() ORDER BY week")
        .unwrap();
    db.query("CREATE MATERIALIZED VIEW mv_weekly_pop TO weekly_pop POPULATE AS SELECT toStartOfInterval(start_ns, INTERVAL 1 WEEK) AS week, countState() AS span_cnt FROM spans GROUP BY week")
        .unwrap();
    let mv_pop = db
        .query("SELECT week, countMerge(span_cnt) FROM weekly_pop GROUP BY week ORDER BY week")
        .unwrap();
    assert_eq!(mv_pop.rows.len(), 1);
    assert_eq!(mv_pop.rows[0][0].as_i64(), Some(mon_2026_12_07));
    assert_eq!(mv_pop.rows[0][1].as_i64(), Some(3));
}

/// Check 6 positive control: an incremental MV keyed by
/// `toStartOfInterval(start_ns, INTERVAL 5 MINUTE)` keeps fixed-width epoch-aligned 5-minute
/// buckets (same as before the week fix), for live ingest and for POPULATE, and agrees with the
/// scalar GROUP BY. Spans are deliberately off the 5-minute grid so the floor is not the identity.
#[test]
fn five_minute_interval_mv_buckets_unchanged() {
    let g = DirGuard(temp_dir("interval_5min_mv"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    // Mon 2026-12-07 12:00:00Z = 1_796_644_800 s.
    let base_s = 1_796_644_800u64;
    let span_times = [
        (base_s + 450) * 1_000_000_000, // 12:07:30 -> 12:05:00
        (base_s + 599) * 1_000_000_000, // 12:09:59 -> 12:05:00
        (base_s + 600) * 1_000_000_000, // 12:10:00 -> 12:10:00
    ];
    let b_1205 = ((base_s + 300) * 1_000_000_000) as i64;
    let b_1210 = ((base_s + 600) * 1_000_000_000) as i64;

    db.query("CREATE TABLE fivemin_live (ts5 DateTime64(9), span_cnt AggregateFunction(count)) ENGINE = AggregatingMergeTree() ORDER BY ts5")
        .unwrap();
    db.query("CREATE MATERIALIZED VIEW mv_fivemin_live TO fivemin_live AS SELECT toStartOfInterval(start_ns, INTERVAL 5 MINUTE) AS ts5, countState() AS span_cnt FROM spans GROUP BY ts5")
        .unwrap();

    for (i, &ts) in span_times.iter().enumerate() {
        db.ingest_span(make_span(&format!("f{i}"), ts)).unwrap();
    }

    let expect = |rows: &[Vec<trajectdb::codec::json::JsonValue>], what: &str| {
        assert_eq!(rows.len(), 2, "{what}: expected two 5-minute buckets, got {rows:?}");
        assert_eq!(rows[0][0].as_i64(), Some(b_1205), "{what}: first bucket");
        assert_eq!(rows[0][1].as_i64(), Some(2), "{what}: first bucket count");
        assert_eq!(rows[1][0].as_i64(), Some(b_1210), "{what}: second bucket");
        assert_eq!(rows[1][1].as_i64(), Some(1), "{what}: second bucket count");
    };

    let scalar = db
        .query("SELECT toStartOfInterval(start_ns, INTERVAL 5 MINUTE) AS ts5, count() FROM spans GROUP BY ts5 ORDER BY ts5")
        .unwrap();
    expect(scalar.rows.as_slice(), "scalar GROUP BY");

    let live = db
        .query("SELECT ts5, countMerge(span_cnt) FROM fivemin_live GROUP BY ts5 ORDER BY ts5")
        .unwrap();
    expect(live.rows.as_slice(), "live incremental MV");

    db.query("CREATE TABLE fivemin_pop (ts5 DateTime64(9), span_cnt AggregateFunction(count)) ENGINE = AggregatingMergeTree() ORDER BY ts5")
        .unwrap();
    db.query("CREATE MATERIALIZED VIEW mv_fivemin_pop TO fivemin_pop POPULATE AS SELECT toStartOfInterval(start_ns, INTERVAL 5 MINUTE) AS ts5, countState() AS span_cnt FROM spans GROUP BY ts5")
        .unwrap();
    let pop = db
        .query("SELECT ts5, countMerge(span_cnt) FROM fivemin_pop GROUP BY ts5 ORDER BY ts5")
        .unwrap();
    expect(pop.rows.as_slice(), "POPULATE incremental MV");
}
