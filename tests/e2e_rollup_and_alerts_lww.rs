use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::query::streaming_alerts::{
    AlertCondition, AlertRule, AlertSeverity, AlertSinkConfig, ComparisonOp,
};
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::storage::stateless_ingest::StatelessS3Config;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!("{prefix}_{}", SpanId::new_random().to_hex()));
        let _ = fs::create_dir_all(&p);
        Self(p)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const BUCKET_TS: u64 = 1_760_000_040_000_001_000;

fn make_lww_span(span_hex: &str, cost: f64, ver: i64, deleted: bool) -> Span {
    let tid = TraceId::from_hex("0af7651916cd43dd8448eb211c80319c").unwrap();
    let sid = SpanId::from_hex(span_hex).unwrap();
    let mut attrs = BTreeMap::new();
    attrs.insert("_version".into(), JsonValue::Int(ver));
    if deleted {
        attrs.insert("is_deleted".into(), JsonValue::Int(1));
    }
    Span {
        trace_id: tid,
        span_id: sid,
        name: "llm".into(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        model: "m1".into(),
        start_ns: BUCKET_TS,
        end_ns: BUCKET_TS + 49_000_000,
        cost_usd: cost,
        attributes: attrs,
        ..Default::default()
    }
}

fn query_rollup_count_sum(db: &TrajectDb, view: &str) -> (i64, f64) {
    let qr = db
        .query(&format!("SELECT model, count, sum_cost_usd FROM rollup('{view}')"))
        .expect("query rollup");
    assert_eq!(qr.rows.len(), 1, "expected 1 row in rollup('{view}'), got {:?}", qr.rows);
    (
        qr.rows[0][1].as_i64().unwrap(),
        qr.rows[0][2].as_f64().unwrap(),
    )
}

fn query_base_count_sum(db: &TrajectDb) -> (i64, f64) {
    let qr = db
        .query("SELECT count(), sum(cost_usd) FROM spans WHERE model = 'm1'")
        .expect("query base spans");
    assert_eq!(qr.rows.len(), 1);
    (
        qr.rows[0][0].as_i64().unwrap(),
        qr.rows[0][1].as_f64().unwrap(),
    )
}

#[test]
fn rollup_lww_updates_deletes_tombstones_max_stale_and_restart() {
    let dir = TempDirGuard::new("tdb_local");
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        db.query("CREATE ROLLUP VIEW per_min BUCKET 60s GROUP BY model METRICS COUNT, SUM(cost_usd)")
            .expect("create per_min");
        db.query("CREATE ROLLUP VIEW per_min_max BUCKET 60s GROUP BY model METRICS COUNT, SUM(cost_usd), MAX(cost_usd)")
            .expect("create per_min_max");

        // 1. Positive control: A (v1, 5.0) and B (v1, 1.0).
        db.ingest_spans_dedup(vec![make_lww_span("000000000000000a", 5.0, 1, false)])
            .expect("A v1");
        db.ingest_spans_dedup(vec![make_lww_span("000000000000000b", 1.0, 1, false)])
            .expect("B v1");
        assert_eq!(query_rollup_count_sum(&db, "per_min"), (2, 6.0));
        assert_eq!(query_base_count_sum(&db), (2, 6.0));
        assert!(db.query("SELECT * FROM rollup('per_min_max')").is_ok());

        // 2. Update A (v2, 1.0): COUNT+SUM retracts cleanly; MAX view marks stale and refuses reads!
        db.ingest_spans_dedup(vec![make_lww_span("000000000000000a", 1.0, 2, false)])
            .expect("A v2");
        assert_eq!(query_rollup_count_sum(&db, "per_min"), (2, 2.0));
        assert_eq!(query_base_count_sum(&db), (2, 2.0));
        let err_max = db
            .query("SELECT * FROM rollup('per_min_max')")
            .expect_err("MAX view must refuse stale reads after LWW retraction");
        assert!(
            err_max.to_string().contains("non-retractable"),
            "got: {err_max}"
        );

        // 3. Identical retry of A (v2, 1.0) changes nothing.
        db.ingest_spans_dedup(vec![make_lww_span("000000000000000a", 1.0, 2, false)])
            .expect("A v2 retry");
        assert_eq!(query_rollup_count_sum(&db, "per_min"), (2, 2.0));

        // 4. Tombstone B (v2, is_deleted=1): COUNT+SUM drops to (1, 1.0).
        db.ingest_spans_dedup(vec![make_lww_span("000000000000000b", 0.0, 2, true)])
            .expect("B v2 delete");
        assert_eq!(query_rollup_count_sum(&db, "per_min"), (1, 1.0));
        assert_eq!(query_base_count_sum(&db), (1, 1.0));

        // 5. Plain-ingested tombstone C (v1, is_deleted=1, cost=9.0) must NOT be counted!
        db.ingest_spans(vec![make_lww_span("000000000000000c", 9.0, 1, true)])
            .expect("C plain tombstone");
        assert_eq!(query_rollup_count_sum(&db, "per_min"), (1, 1.0));
        assert_eq!(query_base_count_sum(&db), (1, 1.0));

        db.flush().expect("flush");
    }

    // 6. Close and reopen: rollup still matches (1, 1.0) and MAX view stays refused!
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen");
        assert_eq!(query_rollup_count_sum(&db, "per_min"), (1, 1.0));
        assert_eq!(query_base_count_sum(&db), (1, 1.0));
        assert!(db.query("SELECT * FROM rollup('per_min_max')").is_err());

        // 7. Dropping and recreating the stale MAX rollup view backfills surviving live spans
        //    and restores exact parity with the base table.
        db.query("DROP ROLLUP VIEW per_min_max").expect("drop stale max view");
        db.query("CREATE ROLLUP VIEW per_min_max BUCKET 60s GROUP BY model METRICS COUNT, SUM(cost_usd), MAX(cost_usd)")
            .expect("recreate per_min_max");
        let qr = db.query("SELECT * FROM rollup('per_min_max')").expect("query rebuilt per_min_max");
        assert_eq!(qr.rows.len(), 1);
        assert_eq!(qr.rows[0][2].as_u64(), Some(1));
        assert!((qr.rows[0][3].as_f64().unwrap() - 1.0).abs() < 1e-6);
        assert!((qr.rows[0][4].as_f64().unwrap() - 1.0).abs() < 1e-6);
    }
}

#[test]
fn stateless_s3_lww_rollup_dedup_and_tombstone_retraction() {
    let dir = TempDirGuard::new("tdb_s3");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let s3_cfg = StatelessS3Config::new("tdb-bucket", "tdb-prefix");
    let cfg = DbConfig::new(&dir.0).with_stateless_s3(store, s3_cfg);
    let db = TrajectDb::open(cfg).expect("open stateless s3");

    db.query("CREATE ROLLUP VIEW per_min BUCKET 60s GROUP BY model METRICS COUNT, SUM(cost_usd)")
        .expect("create per_min");

    db.ingest_spans_lww(vec![make_lww_span("000000000000000a", 5.0, 1, false)])
        .expect("A v1");
    db.ingest_spans_lww(vec![make_lww_span("000000000000000b", 1.0, 1, false)])
        .expect("B v1");
    assert_eq!(query_rollup_count_sum(&db, "per_min"), (2, 6.0));

    db.ingest_spans_lww(vec![make_lww_span("000000000000000a", 1.0, 2, false)])
        .expect("A v2");
    assert_eq!(query_rollup_count_sum(&db, "per_min"), (2, 2.0));

    // Identical retry in stateless S3 MUST NOT double-count!
    db.ingest_spans_lww(vec![make_lww_span("000000000000000a", 1.0, 2, false)])
        .expect("A v2 retry");
    assert_eq!(query_rollup_count_sum(&db, "per_min"), (2, 2.0));

    // Tombstone B retracts cleanly.
    db.ingest_spans_lww(vec![make_lww_span("000000000000000b", 0.0, 2, true)])
        .expect("B v2 tombstone");
    assert_eq!(query_rollup_count_sum(&db, "per_min"), (1, 1.0));

    // Plain-ingested tombstone C is ignored.
    db.ingest_spans(vec![make_lww_span("000000000000000c", 9.0, 1, true)])
        .expect("C plain tombstone");
    assert_eq!(query_rollup_count_sum(&db, "per_min"), (1, 1.0));
}

// Step 6 without `FLUSH`: the reopen must rebuild the LWW result from the WAL alone, including
// the local LWW tombstone and the plain-ingested tombstone.
#[test]
fn rollup_lww_state_survives_reopen_without_flush() {
    let dir = TempDirGuard::new("tdb_noflush");
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        db.query("CREATE ROLLUP VIEW per_min BUCKET 60s GROUP BY model METRICS COUNT, SUM(cost_usd)")
            .expect("create per_min");
        db.query("CREATE ROLLUP VIEW per_min_max BUCKET 60s GROUP BY model METRICS COUNT, SUM(cost_usd), MAX(cost_usd)")
            .expect("create per_min_max");
        db.ingest_spans_dedup(vec![make_lww_span("000000000000000a", 5.0, 1, false)])
            .expect("A v1");
        db.ingest_spans_dedup(vec![make_lww_span("000000000000000b", 1.0, 1, false)])
            .expect("B v1");
        db.ingest_spans_dedup(vec![make_lww_span("000000000000000a", 1.0, 2, false)])
            .expect("A v2");
        db.ingest_spans_dedup(vec![make_lww_span("000000000000000b", 0.0, 2, true)])
            .expect("B v2 delete");
        db.ingest_spans(vec![make_lww_span("000000000000000c", 9.0, 1, true)])
            .expect("C plain tombstone");
        assert_eq!(query_rollup_count_sum(&db, "per_min"), (1, 1.0));
        assert_eq!(query_base_count_sum(&db), (1, 1.0));
        // Dropped with no FLUSH, as after a kill.
    }
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen without flush");
    assert_eq!(query_rollup_count_sum(&db, "per_min"), (1, 1.0));
    assert_eq!(query_base_count_sum(&db), (1, 1.0));
    assert!(
        db.query("SELECT * FROM rollup('per_min_max')").is_err(),
        "the replayed update must leave the MAX view refusing reads"
    );
}

const TWO_PART_START_NS: u64 = 1_760_000_000_000_000_000;

fn make_two_part_span(
    span_hex: &str,
    status: SpanStatus,
    end_ns: u64,
    user_id: &str,
    cost_usd: f64,
) -> Span {
    Span {
        trace_id: TraceId::from_hex("4bf92f3577b34da6a3ce929d0e0e4736").unwrap(),
        span_id: SpanId::from_hex(span_hex).unwrap(),
        name: "chat".into(),
        status,
        user_id: user_id.into(),
        start_ns: TWO_PART_START_NS,
        end_ns,
        cost_usd,
        ..Default::default()
    }
}

fn query_rollup_count_uniq(db: &TrajectDb, view: &str) -> (i64, i64) {
    let qr = db
        .query(&format!("SELECT count, uniq_user_id FROM rollup('{view}')"))
        .expect("query rollup");
    assert_eq!(qr.rows.len(), 1, "expected 1 row in rollup('{view}'), got {:?}", qr.rows);
    (
        qr.rows[0][0].as_i64().unwrap(),
        qr.rows[0][1].as_i64().unwrap(),
    )
}

#[test]
fn rollup_two_part_span_hll_survives_reopen_without_flush() {
    let dir = TempDirGuard::new("tdb_rollup_two_part_hll");
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        db.query("CREATE ROLLUP VIEW v BUCKET 60s METRICS COUNT, HLL(user_id)")
            .expect("create v");
        let part1 = make_two_part_span("00f067aa0ba902b7", SpanStatus::Unset, 0, "", 0.0);
        let part2 = make_two_part_span(
            "00f067aa0ba902b7",
            SpanStatus::Unset,
            TWO_PART_START_NS + 2_000_000_000,
            "u1",
            0.0,
        );
        db.ingest_spans(vec![part1]).expect("part1");
        db.ingest_spans(vec![part2]).expect("part2");
        assert_eq!(query_rollup_count_uniq(&db, "v"), (1, 1));
        db.query("CREATE ROLLUP VIEW other BUCKET 60s METRICS COUNT")
            .expect("create other");
        // Drop without flush.
    }
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("first reopen");
        assert_eq!(query_rollup_count_uniq(&db, "v"), (1, 1));
        // Drop without flush a second time.
    }
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("second reopen");
    assert_eq!(query_rollup_count_uniq(&db, "v"), (1, 1));
}

#[test]
fn rollup_two_part_span_hll_survives_periodic_checkpoint_reopen() {
    let dir = TempDirGuard::new("tdb_rollup_two_part_64");
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        db.query("CREATE ROLLUP VIEW v BUCKET 60s METRICS COUNT, HLL(user_id)")
            .expect("create v");
        let part1 = make_two_part_span("00f067aa0ba902b7", SpanStatus::Unset, 0, "", 0.0);
        let part2 = make_two_part_span(
            "00f067aa0ba902b7",
            SpanStatus::Unset,
            TWO_PART_START_NS + 2_000_000_000,
            "u1",
            0.0,
        );
        db.ingest_spans(vec![part1]).expect("part1");
        db.ingest_spans(vec![part2]).expect("part2");
        // 62 more spans without user_id, one per batch, reach the 64-batch snapshot checkpoint.
        for i in 0..62u64 {
            let sid_hex = format!("{:016x}", 0x1000 + i);
            db.ingest_spans(vec![make_two_part_span(
                &sid_hex,
                SpanStatus::Unset,
                0,
                "",
                0.0,
            )])
            .expect("extra span batch");
        }
        assert_eq!(query_rollup_count_uniq(&db, "v"), (63, 1));
    }
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen without flush");
    assert_eq!(query_rollup_count_uniq(&db, "v"), (63, 1));
}

#[test]
fn rollup_two_part_span_error_filter_max_duration_survives_reopen() {
    let dir = TempDirGuard::new("tdb_rollup_two_part_err");
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        db.query("CREATE ROLLUP VIEW v BUCKET 60s WHERE status = 'ERROR' METRICS COUNT, MAX(duration_ms)")
            .expect("create error view");
        let part1 = make_two_part_span(
            "00f067aa0ba902b7",
            SpanStatus::Ok,
            TWO_PART_START_NS,
            "",
            0.0,
        );
        let part2 = make_two_part_span(
            "00f067aa0ba902b7",
            SpanStatus::Error,
            TWO_PART_START_NS + 2_000_000_000,
            "",
            0.0,
        );
        db.ingest_spans(vec![part1]).expect("part1 ok");
        db.ingest_spans(vec![part2]).expect("part2 error");
        let qr = db
            .query("SELECT count, max_duration_ms FROM rollup('v')")
            .expect("read error view before reopen");
        assert_eq!(qr.rows.len(), 1);
        assert_eq!(qr.rows[0][0].as_i64(), Some(1));
        assert!((qr.rows[0][1].as_f64().unwrap() - 2000.0).abs() < 1e-9);
        db.query("CREATE ROLLUP VIEW other BUCKET 60s METRICS COUNT")
            .expect("create other");
    }
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen without flush");
    let qr = db
        .query("SELECT count, max_duration_ms FROM rollup('v')")
        .expect("read error view after reopen");
    assert_eq!(qr.rows.len(), 1);
    assert_eq!(qr.rows[0][0].as_i64(), Some(1));
    assert!((qr.rows[0][1].as_f64().unwrap() - 2000.0).abs() < 1e-9);
}

#[test]
fn rollup_max_cost_created_after_two_part_span_survives_reopen() {
    let dir = TempDirGuard::new("tdb_rollup_two_part_backfill");
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        let part1 = make_two_part_span("00f067aa0ba902b7", SpanStatus::Unset, 0, "", 0.0);
        let part2 = make_two_part_span(
            "00f067aa0ba902b7",
            SpanStatus::Unset,
            TWO_PART_START_NS + 2_000_000_000,
            "",
            0.5,
        );
        db.ingest_spans(vec![part1]).expect("part1 cost 0");
        db.ingest_spans(vec![part2]).expect("part2 cost 0.5");
        db.query("CREATE ROLLUP VIEW v BUCKET 60s METRICS MAX(cost_usd)")
            .expect("create max cost view after ingest");
        let qr = db
            .query("SELECT max_cost_usd FROM rollup('v')")
            .expect("read max cost before reopen");
        assert_eq!(qr.rows.len(), 1);
        assert!((qr.rows[0][0].as_f64().unwrap() - 0.5).abs() < 1e-9);
    }
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen without flush");
    let qr = db
        .query("SELECT max_cost_usd FROM rollup('v')")
        .expect("read max cost after reopen");
    assert_eq!(qr.rows.len(), 1);
    assert!((qr.rows[0][0].as_f64().unwrap() - 0.5).abs() < 1e-9);
}

#[test]
fn rollup_two_part_span_saved_before_second_part_survives_reopen() {
    let dir = TempDirGuard::new("tdb_rollup_two_part_save_before");
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        db.query("CREATE ROLLUP VIEW v BUCKET 60s METRICS COUNT, HLL(user_id)")
            .expect("create v");
        let part1 = make_two_part_span("00f067aa0ba902b7", SpanStatus::Unset, 0, "", 0.0);
        let part2 = make_two_part_span(
            "00f067aa0ba902b7",
            SpanStatus::Unset,
            TWO_PART_START_NS + 2_000_000_000,
            "u1",
            0.0,
        );
        db.ingest_spans(vec![part1]).expect("part1");
        db.query("CREATE ROLLUP VIEW other BUCKET 60s METRICS COUNT")
            .expect("create other before part2");
        db.ingest_spans(vec![part2]).expect("part2");
        assert_eq!(query_rollup_count_uniq(&db, "v"), (1, 1));
    }
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen without flush");
    assert_eq!(query_rollup_count_uniq(&db, "v"), (1, 1));
}

#[test]
fn rollup_max_cost_value_change_still_refuses_before_and_after_reopen() {
    let dir = TempDirGuard::new("tdb_rollup_two_part_refuse");
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        db.query("CREATE ROLLUP VIEW v BUCKET 60s METRICS MAX(cost_usd)")
            .expect("create max cost view");
        let part1 = make_two_part_span("00f067aa0ba902b7", SpanStatus::Unset, 0, "", 5.0);
        let part2 = make_two_part_span(
            "00f067aa0ba902b7",
            SpanStatus::Unset,
            TWO_PART_START_NS + 2_000_000_000,
            "",
            1.0,
        );
        db.ingest_spans(vec![part1]).expect("part1 cost 5");
        db.ingest_spans(vec![part2]).expect("part2 cost 1");
        let err_before = db
            .query("SELECT * FROM rollup('v')")
            .expect_err("value change must refuse reads before reopen");
        assert!(
            err_before.to_string().contains("non-retractable"),
            "unexpected error before reopen: {err_before}"
        );
        db.query("CREATE ROLLUP VIEW other BUCKET 60s METRICS COUNT")
            .expect("create other");
    }
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen without flush");
    let err_after = db
        .query("SELECT * FROM rollup('v')")
        .expect_err("value change must still refuse reads after reopen");
    assert!(
        err_after.to_string().contains("non-retractable"),
        "unexpected error after reopen: {err_after}"
    );
}

#[test]
fn rollup_two_part_span_min_max_ddsketch_attr_survives_reopen() {
    let dir = TempDirGuard::new("tdb_rollup_two_part_min_max_q");
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        db.query(
            "CREATE ROLLUP VIEW v BUCKET 60s METRICS COUNT, MIN(score) AS min_score, MAX(score) AS max_score, DDSKETCH(score) AS q_score",
        )
        .expect("create metric attr view");
        let part1 = make_two_part_span("00f067aa0ba902b7", SpanStatus::Unset, 0, "", 0.0);
        let mut part2 = make_two_part_span(
            "00f067aa0ba902b7",
            SpanStatus::Unset,
            TWO_PART_START_NS + 2_000_000_000,
            "",
            0.0,
        );
        part2
            .attributes
            .insert("score".into(), JsonValue::Float(42.5));
        db.ingest_spans(vec![part1]).expect("part1 without score");
        db.ingest_spans(vec![part2]).expect("part2 with score");
        let qr = db
            .query("SELECT count, min_score, max_score FROM rollup('v')")
            .expect("read before reopen");
        assert_eq!(qr.rows.len(), 1);
        assert_eq!(qr.rows[0][0].as_i64(), Some(1));
        assert!((qr.rows[0][1].as_f64().unwrap() - 42.5).abs() < 1e-9);
        assert!((qr.rows[0][2].as_f64().unwrap() - 42.5).abs() < 1e-9);
        db.query("CREATE ROLLUP VIEW other BUCKET 60s METRICS COUNT")
            .expect("create other");
    }
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen without flush");
    let qr = db
        .query("SELECT count, min_score, max_score FROM rollup('v')")
        .expect("read after reopen");
    assert_eq!(qr.rows.len(), 1);
    assert_eq!(qr.rows[0][0].as_i64(), Some(1));
    assert!((qr.rows[0][1].as_f64().unwrap() - 42.5).abs() < 1e-9);
    assert!((qr.rows[0][2].as_f64().unwrap() - 42.5).abs() < 1e-9);
    assert!(db.query("SELECT * FROM rollup('v')").is_ok());
}

#[test]
fn rollup_hll_and_max_value_change_after_flush_or_restart_then_revert_stays_refused() {
    for (is_hll, use_flush, save_before_crash) in [
        (true, true, false),
        (true, true, true),
        (true, false, false),
        (true, false, true),
        (false, true, false),
        (false, true, true),
        (false, false, false),
        (false, false, true),
    ] {
        let dir = TempDirGuard::new("tdb_rollup_change_revert");
        {
            let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
            if is_hll {
                db.query("CREATE ROLLUP VIEW v BUCKET 60s METRICS COUNT, HLL(user_id)")
                    .expect("create hll view");
                db.ingest_spans(vec![make_two_part_span(
                    "00f067aa0ba902b7",
                    SpanStatus::Unset,
                    TWO_PART_START_NS + 1_000_000,
                    "u1",
                    0.0,
                )])
                .expect("part1 u1");
            } else {
                db.query("CREATE ROLLUP VIEW v BUCKET 60s METRICS MAX(cost_usd)")
                    .expect("create max view");
                db.ingest_spans(vec![make_two_part_span(
                    "00f067aa0ba902b7",
                    SpanStatus::Unset,
                    TWO_PART_START_NS + 1_000_000,
                    "",
                    5.0,
                )])
                .expect("part1 cost 5");
            }
            if use_flush {
                db.flush().expect("flush after part1");
            }
        }
        {
            let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen after phase 1");
            if is_hll {
                db.ingest_spans(vec![make_two_part_span(
                    "00f067aa0ba902b7",
                    SpanStatus::Unset,
                    TWO_PART_START_NS + 2_000_000,
                    "u2",
                    0.0,
                )])
                .expect("part2 u2");
                db.ingest_spans(vec![make_two_part_span(
                    "00f067aa0ba902b7",
                    SpanStatus::Unset,
                    TWO_PART_START_NS + 1_000_000,
                    "u1",
                    0.0,
                )])
                .expect("part1 u1 again");
            } else {
                db.ingest_spans(vec![make_two_part_span(
                    "00f067aa0ba902b7",
                    SpanStatus::Unset,
                    TWO_PART_START_NS + 2_000_000,
                    "",
                    1.0,
                )])
                .expect("part2 cost 1");
                db.ingest_spans(vec![make_two_part_span(
                    "00f067aa0ba902b7",
                    SpanStatus::Unset,
                    TWO_PART_START_NS + 1_000_000,
                    "",
                    5.0,
                )])
                .expect("part1 cost 5 again");
            }
            let err_before = db
                .query("SELECT * FROM rollup('v')")
                .expect_err("value change must refuse reads before crash");
            assert!(
                err_before.to_string().contains("non-retractable"),
                "is_hll={is_hll} use_flush={use_flush} save={save_before_crash}: {err_before}"
            );
            if save_before_crash {
                db.query("CREATE ROLLUP VIEW other BUCKET 60s METRICS COUNT")
                    .expect("save snapshot");
            }
            // Drop without flush (crash).
        }
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen after crash");
        let err_after = db
            .query("SELECT * FROM rollup('v')")
            .expect_err("value change must stay refused after crash");
        assert!(
            err_after.to_string().contains("non-retractable"),
            "is_hll={is_hll} use_flush={use_flush} save={save_before_crash}: {err_after}"
        );
    }
}

#[test]
fn rollup_two_part_span_with_tenant_id_survives_reopen_global_and_tenant_scoped() {
    let make_tagged = |span_hex: &str, tenant: Option<&str>, end_ns: u64, user_id: &str| {
        let mut sp = make_two_part_span(span_hex, SpanStatus::Unset, end_ns, user_id, 0.0);
        if let Some(t) = tenant {
            sp.attributes
                .insert("tenant_id".into(), JsonValue::String(t.into()));
        }
        sp
    };

    // 1. Global view receiving tenant-tagged two-part spans (plus a mixed untagged+tagged batch).
    {
        let dir = TempDirGuard::new("tdb_rollup_tenant_global");
        {
            let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
            db.query("CREATE ROLLUP VIEW v BUCKET 60s METRICS COUNT, HLL(user_id)")
                .expect("create global view");
            db.ingest_spans(vec![make_tagged("00f067aa0ba902b7", Some("tenant_a"), 0, "")])
                .expect("tagged part1");
            db.ingest_spans(vec![make_tagged(
                "00f067aa0ba902b7",
                Some("tenant_a"),
                TWO_PART_START_NS + 2_000_000_000,
                "u1",
            )])
            .expect("tagged part2");
            // Mixed batch: one untagged span + one tenant-tagged span in two parts.
            db.ingest_spans(vec![
                make_tagged("00f067aa0ba902b8", None, 0, ""),
                make_tagged("00f067aa0ba902b9", Some("tenant_a"), 0, ""),
            ])
            .expect("mixed part1");
            db.ingest_spans(vec![
                make_tagged(
                    "00f067aa0ba902b8",
                    None,
                    TWO_PART_START_NS + 2_000_000_000,
                    "u2",
                ),
                make_tagged(
                    "00f067aa0ba902b9",
                    Some("tenant_a"),
                    TWO_PART_START_NS + 2_000_000_000,
                    "u3",
                ),
            ])
            .expect("mixed part2");
            assert_eq!(query_rollup_count_uniq(&db, "v"), (3, 3));
            db.query("CREATE ROLLUP VIEW other BUCKET 60s METRICS COUNT")
                .expect("create other");
        }
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen global");
        assert_eq!(query_rollup_count_uniq(&db, "v"), (3, 3));
    }

    // 2. Only a tenant-scoped view for `tenant_a`.
    {
        let dir = TempDirGuard::new("tdb_rollup_tenant_only");
        {
            let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
            db.query(
                "CREATE ROLLUP VIEW v BUCKET 60s METRICS COUNT, HLL(user_id) TENANT 'tenant_a'",
            )
            .expect("create tenant_a view");
            db.ingest_spans(vec![make_tagged("00f067aa0ba902b7", Some("tenant_a"), 0, "")])
                .expect("part1");
            db.ingest_spans(vec![make_tagged(
                "00f067aa0ba902b7",
                Some("tenant_a"),
                TWO_PART_START_NS + 2_000_000_000,
                "u1",
            )])
            .expect("part2");
            let qr = db
                .query_rollup_view("v", "tenant_a", None, None)
                .expect("query tenant_a before reopen");
            let c_idx = qr.columns.iter().position(|c| c == "count").unwrap();
            let u_idx = qr.columns.iter().position(|c| c == "uniq_user_id").unwrap();
            assert_eq!(qr.rows.len(), 1);
            assert_eq!(qr.rows[0][c_idx].as_i64(), Some(1));
            assert_eq!(qr.rows[0][u_idx].as_i64(), Some(1));
            db.query("CREATE ROLLUP VIEW other BUCKET 60s METRICS COUNT TENANT 'tenant_a'")
                .expect("create other");
        }
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen tenant_a");
        let qr = db
            .query_rollup_view("v", "tenant_a", None, None)
            .expect("query tenant_a after reopen");
        let c_idx = qr.columns.iter().position(|c| c == "count").unwrap();
        let u_idx = qr.columns.iter().position(|c| c == "uniq_user_id").unwrap();
        assert_eq!(qr.rows.len(), 1);
        assert_eq!(qr.rows[0][c_idx].as_i64(), Some(1));
        assert_eq!(qr.rows[0][u_idx].as_i64(), Some(1));
    }
}

#[test]
fn rollup_created_after_restart_over_two_part_span_survives_reopen() {
    let dir = TempDirGuard::new("tdb_rollup_after_restart");
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        let part1 = make_two_part_span("00f067aa0ba902b7", SpanStatus::Unset, 0, "", 0.0);
        let part2 = make_two_part_span(
            "00f067aa0ba902b7",
            SpanStatus::Unset,
            TWO_PART_START_NS + 2_000_000_000,
            "u1",
            0.0,
        );
        db.ingest_spans(vec![part1]).expect("part1");
        db.ingest_spans(vec![part2]).expect("part2");
        // Restart before creating the view.
    }
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen before create");
        db.query("CREATE ROLLUP VIEW v BUCKET 60s METRICS COUNT, HLL(user_id)")
            .expect("create v after restart");
        assert_eq!(query_rollup_count_uniq(&db, "v"), (1, 1));
        // Crash without flush.
    }
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen after crash");
    assert_eq!(query_rollup_count_uniq(&db, "v"), (1, 1));
}

#[test]
fn rollup_two_concurrent_writers_and_crash_count_equals_table() {
    use std::sync::Barrier;

    const PER_WRITER: u64 = 80;
    let dir = TempDirGuard::new("tdb_rollup_two_writers");
    {
        let db = Arc::new(TrajectDb::open(DbConfig::new(&dir.0)).expect("open db"));
        db.query("CREATE ROLLUP VIEW v BUCKET 60s METRICS COUNT")
            .expect("create v");
        let barrier = Arc::new(Barrier::new(2));
        let mut handles = Vec::new();
        for w in 0..2u64 {
            let db = Arc::clone(&db);
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                for i in 0..PER_WRITER {
                    let sid = format!("{:016x}", (w + 1) * 10_000 + i + 1);
                    db.ingest_spans(vec![make_two_part_span(
                        &sid,
                        SpanStatus::Unset,
                        TWO_PART_START_NS + 1_000,
                        "",
                        0.0,
                    )])
                    .expect("concurrent ingest");
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let table_count = db
            .query("SELECT count() FROM spans")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap();
        let rollup_count = db
            .query("SELECT count FROM rollup('v')")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap();
        assert_eq!(table_count, (2 * PER_WRITER) as i64);
        assert_eq!(rollup_count, table_count);
    }
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen after crash");
    let table_count = db
        .query("SELECT count() FROM spans")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    let rollup_count = db
        .query("SELECT count FROM rollup('v')")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(table_count, (2 * PER_WRITER) as i64);
    assert_eq!(rollup_count, table_count);
}

fn make_plain_span(span_hex: &str, cost: f64) -> Span {
    let mut sp = make_lww_span(span_hex, cost, 1, false);
    sp.attributes.clear();
    sp
}

// Stateless S3 mode has no WAL. A replacement node restores the rollup checkpoint from the
// published catalog bundle (here: the one taken after the first batch) and feeds the rollups
// every segment committed after it, so it holds every batch, not only the checkpointed ones.
#[test]
fn stateless_replacement_node_restores_current_rollup_totals() {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let s3_cfg = StatelessS3Config::new("tdb-bucket", "tdb-handoff");
    let first = TempDirGuard::new("tdb_s3_first");
    {
        let cfg = DbConfig::new(&first.0).with_stateless_s3(Arc::clone(&store), s3_cfg.clone());
        let db = TrajectDb::open(cfg).expect("open first node");
        db.query("CREATE ROLLUP VIEW per_min BUCKET 60s GROUP BY model METRICS COUNT, SUM(cost_usd)")
            .expect("create per_min");
        for (span_hex, cost) in [
            ("000000000000001a", 5.0),
            ("000000000000001b", 1.0),
            ("000000000000001c", 2.0),
        ] {
            db.ingest_spans(vec![make_plain_span(span_hex, cost)])
                .expect("plain ingest");
        }
        assert_eq!(query_rollup_count_sum(&db, "per_min"), (3, 8.0));
        // Dropped with no FLUSH, as when a pod is replaced.
    }
    let second = TempDirGuard::new("tdb_s3_second");
    let cfg = DbConfig::new(&second.0).with_stateless_s3(store, s3_cfg);
    let db = TrajectDb::open(cfg).expect("open replacement node");
    assert_eq!(query_rollup_count_sum(&db, "per_min"), (3, 8.0));
}

// Step 8 in stateless S3 mode: CREATE ROLLUP VIEW backfills from the LWW winners already in the
// object store, so tombstones and superseded versions are not counted.
#[test]
fn stateless_create_rollup_view_backfills_lww_winners() {
    let dir = TempDirGuard::new("tdb_s3_backfill");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let s3_cfg = StatelessS3Config::new("tdb-bucket", "tdb-backfill");
    let cfg = DbConfig::new(&dir.0).with_stateless_s3(store, s3_cfg);
    let db = TrajectDb::open(cfg).expect("open stateless s3");
    db.ingest_spans_lww(vec![make_lww_span("000000000000000a", 5.0, 1, false)])
        .expect("A v1");
    db.ingest_spans_lww(vec![make_lww_span("000000000000000b", 1.0, 1, false)])
        .expect("B v1");
    db.ingest_spans_lww(vec![make_lww_span("000000000000000a", 1.0, 2, false)])
        .expect("A v2");
    db.ingest_spans_lww(vec![make_lww_span("000000000000000b", 0.0, 2, true)])
        .expect("B v2 tombstone");
    db.ingest_spans(vec![make_lww_span("000000000000000c", 9.0, 1, true)])
        .expect("C plain tombstone");
    // The backfill reads published segments only.
    db.flush().expect("publish buffered spans");
    db.query("CREATE ROLLUP VIEW per_min BUCKET 60s GROUP BY model METRICS COUNT, SUM(cost_usd)")
        .expect("create per_min after ingest");
    assert_eq!(query_rollup_count_sum(&db, "per_min"), (1, 1.0));
}

fn make_cost_rule(name: &str, consecutive_breaches: u32) -> AlertRule {
    AlertRule {
        name: name.into(),
        tenant_id: "default".into(),
        is_global_superuser: false,
        metric_name: "cost_usd".into(),
        enabled: true,
        severity: AlertSeverity::Warning,
        condition: AlertCondition::MetricThreshold {
            op: ComparisonOp::Gt,
            threshold: 0.5,
            consecutive_breaches,
        },
        cooldown_ms: 0,
        dedup_window_secs: 0,
        sink: AlertSinkConfig::InMemoryRing,
        created_ns: 1,
    }
}

#[test]
fn streaming_alerts_dedup_lww_updates_and_ignore_tombstones() {
    // 9a. consecutive_breaches = 1: D (v1, 1.0) then D (v2, 1.0) -> exactly 1 alert.
    {
        let dir = TempDirGuard::new("tdb_alert_9a");
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        db.create_continuous_alert(make_cost_rule("r9a", 1), true)
            .expect("create rule");
        db.ingest_spans_dedup(vec![make_lww_span("000000000000000d", 1.0, 1, false)])
            .expect("D v1");
        db.ingest_spans_dedup(vec![make_lww_span("000000000000000d", 1.0, 2, false)])
            .expect("D v2");
        let hist = db.alert_history(Some("default"), 100);
        assert_eq!(hist.len(), 1, "9a: expected exactly 1 alert, got {}", hist.len());
    }

    // 9b. consecutive_breaches = 2: D (v1, 1.0) then D (v2, 1.0) -> 0 alerts.
    {
        let dir = TempDirGuard::new("tdb_alert_9b");
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        db.create_continuous_alert(make_cost_rule("r9b", 2), true)
            .expect("create rule");
        db.ingest_spans_dedup(vec![make_lww_span("000000000000000d", 1.0, 1, false)])
            .expect("D v1");
        db.ingest_spans_dedup(vec![make_lww_span("000000000000000d", 1.0, 2, false)])
            .expect("D v2");
        let hist = db.alert_history(Some("default"), 100);
        assert_eq!(hist.len(), 0, "9b: expected 0 alerts, got {}", hist.len());
    }

    // 9c. Plain-ingested tombstone with cost 1.0 -> 0 alerts.
    {
        let dir = TempDirGuard::new("tdb_alert_9c");
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        db.create_continuous_alert(make_cost_rule("r9c", 1), true)
            .expect("create rule");
        db.ingest_spans(vec![make_lww_span("000000000000000c", 1.0, 1, true)])
            .expect("C tombstone");
        let hist = db.alert_history(Some("default"), 100);
        assert_eq!(hist.len(), 0, "9c: expected 0 alerts for tombstone, got {}", hist.len());
    }

    // 9d. Positive control: two distinct spans E and F (cost 1.0 each), consecutive_breaches = 2 -> 1 alert.
    {
        let dir = TempDirGuard::new("tdb_alert_9d");
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        db.create_continuous_alert(make_cost_rule("r9d", 2), true)
            .expect("create rule");
        db.ingest_spans_dedup(vec![make_lww_span("000000000000000e", 1.0, 1, false)])
            .expect("E v1");
        db.ingest_spans_dedup(vec![make_lww_span("000000000000000f", 1.0, 1, false)])
            .expect("F v1");
        let hist = db.alert_history(Some("default"), 100);
        assert_eq!(hist.len(), 1, "9d: expected 1 alert for E+F, got {}", hist.len());
    }
}

// 9a with a v2 that changes a field the rule does not read (`end_ns`): still exactly 1 alert.
// Control: a later version that changes the rule's metric is evaluated and fires again.
#[test]
fn alert_v2_changing_only_end_ns_does_not_refire() {
    let dir = TempDirGuard::new("tdb_alert_end_ns");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
    db.create_continuous_alert(make_cost_rule("r_end_ns", 1), true)
        .expect("create rule");
    db.ingest_spans_dedup(vec![make_lww_span("000000000000000d", 1.0, 1, false)])
        .expect("D v1");
    let mut v2 = make_lww_span("000000000000000d", 1.0, 2, false);
    v2.end_ns += 1_000_000;
    db.ingest_spans_dedup(vec![v2]).expect("D v2, end_ns only");
    assert_eq!(db.alert_history(Some("default"), 100).len(), 1);

    db.ingest_spans_dedup(vec![make_lww_span("000000000000000d", 2.0, 3, false)])
        .expect("D v3, new cost");
    assert_eq!(db.alert_history(Some("default"), 100).len(), 2);
}

fn span_hex(i: u64) -> String {
    format!("{:016x}", i + 1)
}

// Past the in-memory threshold, a save moves per-span records to on-disk runs. After a
// restart, updates and deletes of spans whose records live only in runs retract exactly.
#[test]
fn rollup_records_in_on_disk_runs_stay_exact_across_restart() {
    const N: u64 = 70_000;
    let dir = TempDirGuard::new("tdb_runs");
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        db.query("CREATE ROLLUP VIEW per_min BUCKET 60s GROUP BY model METRICS COUNT, SUM(cost_usd)")
            .expect("create per_min");
        for start in (0..N).step_by(10_000) {
            let batch: Vec<Span> = (start..start + 10_000)
                .map(|i| make_lww_span(&span_hex(i), 1.0, 1, false))
                .collect();
            db.ingest_spans_dedup(batch).expect("v1 batch");
        }
        db.flush().expect("flush");
        let runs_dir = dir.0.join("streaming").join("incremental_mvs.runs");
        let has_runs = fs::read_dir(&runs_dir)
            .map(|rd| {
                rd.flatten()
                    .any(|e| e.path().extension().is_some_and(|x| x == "rrun"))
            })
            .unwrap_or(false);
        assert!(has_runs, "records past the threshold live in runs");
    }
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen");
    assert_eq!(query_rollup_count_sum(&db, "per_min"), (N as i64, N as f64));
    let updates: Vec<Span> = (0..100)
        .map(|i| make_lww_span(&span_hex(i), 3.0, 2, false))
        .collect();
    db.ingest_spans_dedup(updates).expect("v2 updates");
    let deletes: Vec<Span> = (100..200)
        .map(|i| make_lww_span(&span_hex(i), 0.0, 2, true))
        .collect();
    db.ingest_spans_dedup(deletes).expect("v2 deletes");
    let expected = (N as i64 - 100, N as f64 + 100.0);
    assert_eq!(query_rollup_count_sum(&db, "per_min"), expected);
    assert_eq!(query_base_count_sum(&db), expected);
}

// The alert dedup record of a span survives FLUSH and a restart: an unchanged update after
// reopen does not fire again, and a changed metric still does.
#[test]
fn alert_dedup_survives_flush_and_restart() {
    let dir = TempDirGuard::new("tdb_alert_restart");
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        db.create_continuous_alert(make_cost_rule("r_restart", 1), true)
            .expect("create rule");
        db.ingest_spans_dedup(vec![make_lww_span("000000000000000d", 1.0, 1, false)])
            .expect("D v1");
        assert_eq!(db.alert_history(Some("default"), 100).len(), 1);
        db.flush().expect("flush");
    }
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen");
    db.ingest_spans_dedup(vec![make_lww_span("000000000000000d", 1.0, 2, false)])
        .expect("D v2");
    assert_eq!(db.alert_history(Some("default"), 100).len(), 0);
    db.ingest_spans_dedup(vec![make_lww_span("000000000000000d", 2.0, 3, false)])
        .expect("D v3, new cost");
    assert_eq!(db.alert_history(Some("default"), 100).len(), 1);
}

fn rollup_runs_exist(data_dir: &std::path::Path) -> bool {
    fs::read_dir(data_dir.join("streaming").join("incremental_mvs.runs"))
        .map(|rd| {
            rd.flatten()
                .any(|e| e.path().extension().is_some_and(|x| x == "rrun"))
        })
        .unwrap_or(false)
}

// Past the in-memory threshold, ingest saves the rollup snapshot early and moves records to a
// run, with no FLUSH. Updates and deletes follow, and the engine is dropped with no FLUSH, as
// after a kill. Open-time replay of the WAL over that snapshot and its run counts no span
// twice.
#[test]
fn rollup_early_save_then_reopen_without_flush_matches_the_base_table() {
    const N: u64 = 70_000;
    let dir = TempDirGuard::new("tdb_rollup_early_save");
    let expected = (N as i64 - 100, N as f64 + 100.0);
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        db.query("CREATE ROLLUP VIEW per_min BUCKET 60s GROUP BY model METRICS COUNT, SUM(cost_usd)")
            .expect("create per_min");
        for start in (0..N).step_by(10_000) {
            let batch: Vec<Span> = (start..start + 10_000)
                .map(|i| make_lww_span(&span_hex(i), 1.0, 1, false))
                .collect();
            db.ingest_spans_dedup(batch).expect("v1 batch");
        }
        assert!(rollup_runs_exist(&dir.0), "the early save moved records to a run");
        let updates: Vec<Span> = (0..100)
            .map(|i| make_lww_span(&span_hex(i), 3.0, 2, false))
            .collect();
        db.ingest_spans_dedup(updates).expect("v2 updates");
        let deletes: Vec<Span> = (100..200)
            .map(|i| make_lww_span(&span_hex(i), 0.0, 2, true))
            .collect();
        db.ingest_spans_dedup(deletes).expect("v2 deletes");
        assert_eq!(query_rollup_count_sum(&db, "per_min"), expected);
        // Dropped with no FLUSH, as after a kill.
    }
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen without flush");
    assert_eq!(query_rollup_count_sum(&db, "per_min"), expected);
    assert_eq!(query_base_count_sum(&db), expected);
}

// The alert dedup record of a span is not checkpointed before the engine is dropped with no
// FLUSH, as after a kill. Open-time replay of the WAL restores it, so an unchanged update
// after the reopen does not fire again, and a changed metric still does.
#[test]
fn alert_dedup_survives_a_drop_without_flush() {
    let dir = TempDirGuard::new("tdb_alert_dedup_noflush");
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        db.create_continuous_alert(make_cost_rule("r_noflush", 1), true)
            .expect("create rule");
        db.ingest_spans_dedup(vec![make_lww_span("000000000000000d", 1.0, 1, false)])
            .expect("D v1");
        assert_eq!(db.alert_history(Some("default"), 100).len(), 1);
        // Dropped with no FLUSH, as after a kill.
    }
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen without flush");
    db.ingest_spans_dedup(vec![make_lww_span("000000000000000d", 1.0, 2, false)])
        .expect("D v2");
    assert_eq!(db.alert_history(Some("default"), 100).len(), 0);
    db.ingest_spans_dedup(vec![make_lww_span("000000000000000d", 2.0, 3, false)])
        .expect("D v3, new cost");
    assert_eq!(db.alert_history(Some("default"), 100).len(), 1);
}

// A rule's dedup window is measured in span time (the end time): a newer version with an
// unchanged metric and the same times stays silent, one that ends more than the window later
// is evaluated again, and an older version never is.
#[test]
fn alert_dedup_window_counts_span_time() {
    const SEC: u64 = 1_000_000_000;
    let dir = TempDirGuard::new("tdb_alert_dedup_window");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
    let mut rule = make_cost_rule("r_window", 1);
    rule.dedup_window_secs = 60;
    db.create_continuous_alert(rule, true).expect("create rule");
    db.ingest_spans_dedup(vec![make_lww_span("000000000000000d", 1.0, 1, false)])
        .expect("D v1");
    assert_eq!(db.alert_history(Some("default"), 100).len(), 1);
    db.ingest_spans_dedup(vec![make_lww_span("000000000000000d", 1.0, 2, false)])
        .expect("D v2, same times");
    assert_eq!(db.alert_history(Some("default"), 100).len(), 1);
    let mut v3 = make_lww_span("000000000000000d", 1.0, 3, false);
    v3.start_ns += 120 * SEC;
    v3.end_ns += 120 * SEC;
    db.ingest_spans_dedup(vec![v3]).expect("D v3, 120 s later");
    assert_eq!(db.alert_history(Some("default"), 100).len(), 2);
    db.ingest_spans_dedup(vec![make_lww_span("000000000000000d", 1.0, 2, false)])
        .expect("D v2 again");
    assert_eq!(db.alert_history(Some("default"), 100).len(), 2);
}

fn open_stateless_node(
    store: &Arc<dyn ObjectStore>,
    prefix: &str,
    dir: &TempDirGuard,
) -> TrajectDb {
    TrajectDb::open_stateless_s3(
        Arc::clone(store),
        StatelessS3Config::new(prefix, &dir.0).with_manifest_poll_ttl_ms(0),
        None,
    )
    .expect("open stateless node")
}

// Stateless S3 mode with rollup views only, where every batch arrives through LWW ingest. The
// first LWW batch publishes a rollup checkpoint. A replacement node opened without FLUSH feeds
// the rollups every segment committed after it, so v1 inserts, v2 updates, an identical retry,
// a tombstone and a v3 update all count exactly, and so does a second replacement.
#[test]
fn stateless_lww_only_replacement_without_flush_is_exact() {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let prefix = "lww-replace";
    let first = TempDirGuard::new("tdb_lww_only_first");
    {
        let db = open_stateless_node(&store, prefix, &first);
        db.query("CREATE ROLLUP VIEW per_min BUCKET 60s GROUP BY model METRICS COUNT, SUM(cost_usd)")
            .expect("create per_min");
        for (i, cost) in [5.0, 1.0, 2.0, 4.0, 3.0].into_iter().enumerate() {
            db.ingest_spans_lww(vec![make_lww_span(&span_hex(i as u64), cost, 1, false)])
                .expect("v1");
        }
        db.ingest_spans_lww(vec![make_lww_span(&span_hex(0), 1.0, 2, false)])
            .expect("span 0 v2");
        db.ingest_spans_lww(vec![make_lww_span(&span_hex(1), 6.0, 2, false)])
            .expect("span 1 v2");
        db.ingest_spans_lww(vec![make_lww_span(&span_hex(1), 6.0, 2, false)])
            .expect("span 1 v2 identical retry");
        db.ingest_spans_lww(vec![make_lww_span(&span_hex(2), 0.0, 2, true)])
            .expect("span 2 tombstone");
        db.ingest_spans_lww(vec![make_lww_span(&span_hex(3), 7.0, 3, false)])
            .expect("span 3 v3");
        // Spans 0, 1, 3 and 4 remain, at 1.0 + 6.0 + 7.0 + 3.0.
        assert_eq!(query_rollup_count_sum(&db, "per_min"), (4, 17.0));
        // Dropped with no FLUSH, as when a pod is replaced.
    }
    for round in 0..2 {
        let dir = TempDirGuard::new("tdb_lww_only_next");
        let db = open_stateless_node(&store, prefix, &dir);
        assert_eq!(
            query_rollup_count_sum(&db, "per_min"),
            (4, 17.0),
            "replacement {round}"
        );
    }
}

// Replay after a partial compaction counts each span once. 260 single-span LWW batches take
// rollup checkpoints as they go, then three more batches update, delete and add a span. A
// compaction of the oldest 256 segments keeps tombstones and moves spans the last checkpoint
// already counted into a segment it does not list. A replacement node feeds that segment and
// the later ones: a span already counted at the same version changes nothing, so the totals
// stay exact.
#[test]
fn stateless_replay_after_partial_compaction_counts_each_span_once() {
    const BATCHES: u64 = 260;
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let prefix = "partial-compaction";
    // 260 spans at 1.0; span 0 moves to 5.0, span 1 is deleted and a new span adds 2.0.
    let expected = (BATCHES as i64, BATCHES as f64 + 5.0);
    let first = TempDirGuard::new("tdb_partial_compaction_first");
    {
        let db = open_stateless_node(&store, prefix, &first);
        db.query("CREATE ROLLUP VIEW per_min BUCKET 60s GROUP BY model METRICS COUNT, SUM(cost_usd)")
            .expect("create per_min");
        for i in 0..BATCHES {
            db.ingest_spans_lww(vec![make_lww_span(&span_hex(i), 1.0, 1, false)])
                .expect("v1");
        }
        db.ingest_spans_lww(vec![make_lww_span(&span_hex(0), 5.0, 2, false)])
            .expect("span 0 v2");
        db.ingest_spans_lww(vec![make_lww_span(&span_hex(1), 0.0, 2, true)])
            .expect("span 1 tombstone");
        db.ingest_spans_lww(vec![make_lww_span(&span_hex(BATCHES), 2.0, 1, false)])
            .expect("new span");
        let s3 = db.stateless_s3().expect("stateless engine");
        let active = s3.list_active_segments().expect("list segments").len();
        let stats = s3
            .compact_segments(2)
            .expect("compact")
            .expect("a compaction ran");
        assert!(
            stats.input_segments < active,
            "the compaction must leave segments out ({} of {active})",
            stats.input_segments
        );
        assert_eq!(query_rollup_count_sum(&db, "per_min"), expected);
        // Dropped with no FLUSH, as when a pod is replaced.
    }
    for round in 0..2 {
        let dir = TempDirGuard::new("tdb_partial_compaction_next");
        let db = open_stateless_node(&store, prefix, &dir);
        assert_eq!(
            query_rollup_count_sum(&db, "per_min"),
            expected,
            "replacement {round}"
        );
    }
}

// With `async` durability a batch is acknowledged before its segment is written. A rollup
// checkpoint writes buffered spans before it lists the segments, and between checkpoints an
// LWW batch that only updates rollup views publishes no rollup state. So after a drop without
// FLUSH, the replacement node's rollup totals never count a span that the object store lacks.
// Buffered spans may reach the object store later or never, so only that bound is checked.
#[test]
fn stateless_async_lww_rollup_never_exceeds_stored_spans_after_a_drop() {
    use trajectdb::storage::stateless_ingest::StatelessDurability;

    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let open = |dir: &TempDirGuard| {
        TrajectDb::open_stateless_s3(
            Arc::clone(&store),
            StatelessS3Config::new("async-lww", &dir.0)
                .with_manifest_poll_ttl_ms(0)
                .with_durability(StatelessDurability::Async),
            None,
        )
        .expect("open stateless node")
    };
    let first = TempDirGuard::new("tdb_async_lww_first");
    {
        let db = open(&first);
        db.query("CREATE ROLLUP VIEW per_min BUCKET 60s GROUP BY model METRICS COUNT, SUM(cost_usd)")
            .expect("create per_min");
        for i in 0..6u64 {
            db.ingest_spans_lww(vec![make_lww_span(&span_hex(i), (i + 1) as f64, 1, false)])
                .expect("v1");
        }
        assert_eq!(query_rollup_count_sum(&db, "per_min"), (6, 21.0));
        // Dropped with no FLUSH, as when a pod is replaced.
    }
    let second = TempDirGuard::new("tdb_async_lww_next");
    let db = open(&second);
    // The first batch's checkpoint wrote its span, so the restored view has a row.
    let (count, sum) = query_rollup_count_sum(&db, "per_min");
    let (stored_count, stored_sum) = query_base_count_sum(&db);
    assert!(count >= 1, "the first checkpoint holds the first span");
    assert!(
        count <= stored_count && sum <= stored_sum,
        "rollup ({count}, {sum}) counts spans the object store lacks ({stored_count}, {stored_sum})"
    );
}

// Stateless S3 mode with rollup views only: LWW batches add no catalog publish per batch. The
// first LWW batch publishes a rollup checkpoint, then one follows every 64 LWW batches that
// update a rollup view (or after 30 seconds), so 200 single-span LWW batches publish at least
// 3 and at most ceil(200 / 64) + 1 catalog bundles.
#[test]
fn stateless_lww_batches_publish_checkpoints_not_bundles() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct BundleCountingStore {
        inner: InMemoryObjectStore,
        bundle_puts: AtomicUsize,
    }
    impl ObjectStore for BundleCountingStore {
        fn uri_root(&self) -> trajectdb::Result<Option<String>> {
            self.inner.uri_root()
        }
        fn put(&self, k: &str, d: &[u8]) -> trajectdb::Result<()> {
            if k.ends_with("catalog_bundle.json") {
                self.bundle_puts.fetch_add(1, Ordering::SeqCst);
            }
            self.inner.put(k, d)
        }
        fn put_if_none_match(&self, k: &str, d: &[u8]) -> trajectdb::Result<bool> {
            self.inner.put_if_none_match(k, d)
        }
        fn get(&self, k: &str) -> trajectdb::Result<Vec<u8>> {
            self.inner.get(k)
        }
        fn head_size(&self, k: &str) -> trajectdb::Result<Option<u64>> {
            self.inner.head_size(k)
        }
        fn last_modified_secs(&self, k: &str) -> trajectdb::Result<Option<u64>> {
            self.inner.last_modified_secs(k)
        }
        fn get_range(&self, k: &str, a: u64, b: u64) -> trajectdb::Result<Vec<u8>> {
            self.inner.get_range(k, a, b)
        }
        fn exists(&self, k: &str) -> trajectdb::Result<bool> {
            self.inner.exists(k)
        }
        fn delete(&self, k: &str) -> trajectdb::Result<()> {
            self.inner.delete(k)
        }
        fn list(&self, k: &str) -> trajectdb::Result<Vec<String>> {
            self.inner.list(k)
        }
    }

    const BATCHES: u64 = 200;
    let dir = TempDirGuard::new("tdb_lww_checkpoint_puts");
    let store = Arc::new(BundleCountingStore::default());
    let db = TrajectDb::open_stateless_s3(
        store.clone(),
        StatelessS3Config::new("lww-puts", &dir.0),
        None,
    )
    .expect("open stateless");
    db.query("CREATE ROLLUP VIEW per_min BUCKET 60s GROUP BY model METRICS COUNT, SUM(cost_usd)")
        .expect("create per_min");
    let before = store.bundle_puts.load(Ordering::SeqCst);
    for i in 0..BATCHES {
        db.ingest_spans_lww(vec![make_lww_span(&span_hex(i), 1.0, 1, false)])
            .expect("LWW batch");
    }
    let published = (store.bundle_puts.load(Ordering::SeqCst) - before) as u64;
    assert!(
        published >= BATCHES / 64,
        "LWW batches must keep taking rollup checkpoints; {BATCHES} batches published {published}"
    );
    assert!(
        published <= BATCHES.div_ceil(64) + 1,
        "{BATCHES} LWW batches published {published} catalog bundles"
    );
    assert_eq!(
        query_rollup_count_sum(&db, "per_min"),
        (BATCHES as i64, BATCHES as f64)
    );
}

// Two writer pods on one object-store prefix, then a replacement. Each pod's rollup views hold
// only the spans that pod ingested, so a pod's checkpoint must not list the other pod's
// segments as covered. Once it finds one, `FLUSH` publishes the rollup snapshot without a new
// segment list and the pod reports the other writer. The replacement then still feeds the
// other pod's segment, so its totals equal the stored spans instead of silently missing that
// pod's batch.
#[test]
fn stateless_second_writer_pod_is_refused_rollup_coverage_and_a_replacement_counts_every_span() {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let prefix = "two-writers";
    let a_dir = TempDirGuard::new("tdb_two_writers_a");
    let b_dir = TempDirGuard::new("tdb_two_writers_b");
    {
        let a = open_stateless_node(&store, prefix, &a_dir);
        a.query("CREATE ROLLUP VIEW per_min BUCKET 60s GROUP BY model METRICS COUNT, SUM(cost_usd)")
            .expect("create per_min");
        // The first batch publishes the first rollup checkpoint.
        a.ingest_spans(vec![make_plain_span(&span_hex(0), 1.0)])
            .expect("pod A batch 1");
        let b = open_stateless_node(&store, prefix, &b_dir);
        b.ingest_spans(vec![make_plain_span(&span_hex(1), 2.0)])
            .expect("pod B batch");
        a.ingest_spans(vec![make_plain_span(&span_hex(2), 4.0)])
            .expect("pod A batch 2");
        a.flush().expect("pod A FLUSH");
        let metrics = a.prometheus_metrics().expect("metrics");
        assert!(
            metrics.contains("trajectdb_stateless_rollup_other_writer 1"),
            "pod A must report the other writer: {metrics}"
        );
        // Pod A's own view holds only the spans pod A ingested.
        assert_eq!(query_rollup_count_sum(&a, "per_min"), (2, 5.0));
        // Both dropped, pod B with no FLUSH, as when the pods are replaced.
    }
    let replacement = TempDirGuard::new("tdb_two_writers_next");
    let db = open_stateless_node(&store, prefix, &replacement);
    assert_eq!(query_base_count_sum(&db), (3, 7.0));
    assert_eq!(query_rollup_count_sum(&db, "per_min"), (3, 7.0));
}

// End-to-end LWW parity after bucket eviction and WHERE-filtered newer versions:
// 1. When a span's newer version (or tombstone) is counted in an earlier bucket that is later
//    evicted and persisted across restart, an out-of-order older version arriving later in a
//    still-retained bucket is never counted by the rollup view.
// 2. When a span's newer version fails a view's WHERE filter on first arrival, an out-of-order
//    older version that matches the WHERE filter is never counted.
#[test]
fn rollup_evicted_bucket_and_filtered_lww_versions_stay_exact_with_base_table() {
    const MIN: u64 = 60_000_000_000;
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let prefix = "evicted-lww-parity";
    let dir1 = TempDirGuard::new("tdb_evicted_lww_1");
    let span_in_bucket = |span_hex: &str, bucket_idx: u64, model: &str, cost: f64, ver: i64, deleted: bool| {
        let mut sp = make_lww_span(span_hex, cost, ver, deleted);
        sp.model = model.into();
        sp.start_ns = BUCKET_TS + bucket_idx * MIN;
        sp.end_ns = sp.start_ns + 49_000_000;
        sp
    };

    {
        let db = open_stateless_node(&store, prefix, &dir1);
        db.query("CREATE ROLLUP VIEW evicted_v BUCKET 60s GROUP BY model METRICS COUNT, SUM(cost_usd) MAX_GROUPS 2")
            .expect("create evicted_v");
        db.query("CREATE ROLLUP VIEW filtered_v BUCKET 60s GROUP BY model WHERE model = 'm1' METRICS COUNT, SUM(cost_usd)")
            .expect("create filtered_v");

        // Bucket 0: live span A (v2, cost 1.0) and tombstoned span B (v2).
        db.ingest_spans_lww(vec![
            span_in_bucket("00000000000000aa", 0, "m1", 1.0, 2, false),
            span_in_bucket("00000000000000bb", 0, "m1", 0.0, 2, true),
        ])
        .expect("bucket 0 v2");
        // Bucket 1 and Bucket 2 fill and evict bucket 0 in evicted_v (MAX_GROUPS = 2).
        db.ingest_spans_lww(vec![
            span_in_bucket("00000000000000cc", 1, "m1", 4.0, 1, false),
            span_in_bucket("00000000000000dd", 2, "m1", 6.0, 1, false),
        ])
        .expect("buckets 1 and 2");

        // Filtered view: first arrival for span E is v2 with model = 'm2' (outside WHERE model = 'm1').
        db.ingest_spans_lww(vec![span_in_bucket("00000000000000ee", 2, "m2", 50.0, 2, false)])
            .expect("span E v2 m2");
        db.flush().expect("flush");
    }

    // Reopen on a replacement node and deliver out-of-order older v1 versions in retained bucket 2.
    let dir2 = TempDirGuard::new("tdb_evicted_lww_2");
    let db = open_stateless_node(&store, prefix, &dir2);
    db.ingest_spans_lww(vec![
        span_in_bucket("00000000000000aa", 2, "m1", 99.0, 1, false),
        span_in_bucket("00000000000000bb", 2, "m1", 88.0, 1, false),
        span_in_bucket("00000000000000ee", 2, "m1", 77.0, 1, false),
    ])
    .expect("out-of-order v1 arrivals");

    // In evicted_v (MAX_GROUPS 2, no WHERE): bucket 0 (A, B) was evicted by D in bucket 2,
    // and bucket 1 (C) was evicted by E (m2, 50.0) in bucket 2, leaving D (6.0) and E (50.0).
    // None of the out-of-order v1 arrivals (A, B, E) may be counted.
    let qr = db
        .query("SELECT sum(count), sum(sum_cost_usd) FROM rollup('evicted_v')")
        .expect("query evicted_v");
    assert_eq!(qr.rows.len(), 1);
    assert_eq!(qr.rows[0][0].as_i64(), Some(2), "evicted_v rows: {:?}", qr.rows);
    assert!(
        (qr.rows[0][1].as_f64().unwrap() - 56.0).abs() < 1e-6,
        "evicted_v rows: {:?}",
        qr.rows
    );

    // In filtered_v (WHERE model = 'm1', all buckets): A (1.0), C (4.0), D (6.0) = (3, 11.0);
    // neither tombstoned B nor filtered-out E may be counted!
    let qr_f = db
        .query("SELECT sum(count), sum(sum_cost_usd) FROM rollup('filtered_v')")
        .expect("query filtered_v");
    assert_eq!(qr_f.rows.len(), 1);
    assert_eq!(qr_f.rows[0][0].as_i64(), Some(3), "filtered_v rows: {:?}", qr_f.rows);
    assert!((qr_f.rows[0][1].as_f64().unwrap() - 11.0).abs() < 1e-6);
    assert_eq!(query_base_count_sum(&db), (3, 11.0));
}

fn parse_json_span(raw: &str) -> Span {
    let val = trajectdb::codec::json::parse(raw).expect("valid span json");
    Span::from_json(&val).expect("Span::from_json")
}

fn query_model_rollup_tokens(db: &TrajectDb, view: &str) -> Vec<(String, i64, i64)> {
    let qr = db
        .query(&format!(
            "SELECT model, count, sum_input_tokens FROM rollup('{view}') ORDER BY model"
        ))
        .expect("query rollup");
    qr.rows
        .into_iter()
        .map(|r| {
            (
                r[0].as_str().unwrap_or("").to_string(),
                r[1].as_i64().unwrap(),
                r[2].as_i64().unwrap(),
            )
        })
        .collect()
}

fn query_model_mv_tokens(db: &TrajectDb, target: &str) -> Vec<(String, i64, i64)> {
    let qr = db
        .query(&format!(
            "SELECT model, countMerge(c), sumMerge(t) FROM {target} GROUP BY model ORDER BY model"
        ))
        .expect("query mv");
    qr.rows
        .into_iter()
        .map(|r| {
            (
                r[0].as_str().unwrap_or("").to_string(),
                r[1].as_i64().unwrap(),
                r[2].as_i64().unwrap(),
            )
        })
        .collect()
}

#[test]
fn view_live_second_part_two_parts_single_batch_reopen_and_large_attr() {
    let start_json = r#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","name":"chat","model":"gpt-4o","input_tokens":100,"start_ns":1760000000000000000}"#;
    let end_json = r#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","start_ns":1760000000000000000,"end_ns":1760000002000000000,"output":"4","status":"OK"}"#;

    // (a) Separate batches + reopen without flush.
    {
        let dir = TempDirGuard::new("tdb_two_part_sep");
        {
            let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open");
            db.query("CREATE ROLLUP VIEW r BUCKET 60s GROUP BY model METRICS COUNT, SUM(input_tokens)")
                .expect("create rollup r");
            db.query("CREATE MATERIALIZED VIEW m TO m_t AS SELECT model, countState() AS c, sumState(input_tokens) AS t FROM spans GROUP BY model")
                .expect("create mv m");

            db.ingest_spans(vec![parse_json_span(start_json)])
                .expect("ingest start");
            db.ingest_spans(vec![parse_json_span(end_json)])
                .expect("ingest end");

            let base = db
                .query("SELECT model, input_tokens FROM spans WHERE trace_id = '4bf92f3577b34da6a3ce929d0e0e4736' AND span_id = '00f067aa0ba902b7'")
                .expect("base select");
            assert_eq!(base.rows.len(), 1);
            assert_eq!(base.rows[0][0].as_str(), Some("gpt-4o"));
            assert_eq!(base.rows[0][1].as_i64(), Some(100));

            let expected = vec![("gpt-4o".to_string(), 1, 100)];
            assert_eq!(query_model_rollup_tokens(&db, "r"), expected);
            assert_eq!(query_model_mv_tokens(&db, "m_t"), expected);
            // Drop WITHOUT flush so open-time WAL replay runs on reopen.
        }
        let reopened = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen without flush");
        let expected = vec![("gpt-4o".to_string(), 1, 100)];
        assert_eq!(query_model_rollup_tokens(&reopened, "r"), expected);
        assert_eq!(query_model_mv_tokens(&reopened, "m_t"), expected);
    }

    // (b) Both parts in one batch + reopen without flush.
    {
        let dir = TempDirGuard::new("tdb_two_part_one_batch");
        {
            let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open");
            db.query("CREATE ROLLUP VIEW r BUCKET 60s GROUP BY model METRICS COUNT, SUM(input_tokens)")
                .expect("create rollup r");
            db.query("CREATE MATERIALIZED VIEW m TO m_t AS SELECT model, countState() AS c, sumState(input_tokens) AS t FROM spans GROUP BY model")
                .expect("create mv m");

            db.ingest_spans(vec![parse_json_span(start_json), parse_json_span(end_json)])
                .expect("ingest both in one batch");

            let expected = vec![("gpt-4o".to_string(), 1, 100)];
            assert_eq!(query_model_rollup_tokens(&db, "r"), expected);
            assert_eq!(query_model_mv_tokens(&db, "m_t"), expected);
        }
        let reopened = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen one-batch");
        let expected = vec![("gpt-4o".to_string(), 1, 100)];
        assert_eq!(query_model_rollup_tokens(&reopened, "r"), expected);
        assert_eq!(query_model_mv_tokens(&reopened, "m_t"), expected);
    }

    // (c) Large attribute (>= 4 KiB, Merkle-offloaded on part 1) read by rollup & MV stays hydrated
    //     when part 2 joins live and on open-time replay.
    {
        let dir = TempDirGuard::new("tdb_two_part_large_attr");
        let big_topic = "topic_".to_string() + &"x".repeat(5000);
        let start_big = format!(
            r#"{{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","name":"chat","model":"gpt-4o","input_tokens":100,"start_ns":1760000000000000000,"attributes":{{"topic":"{big_topic}"}}}}"#
        );
        {
            let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open");
            db.query(&format!(
                "CREATE ROLLUP VIEW r_attr BUCKET 60s GROUP BY model WHERE attributes.topic = '{big_topic}' METRICS COUNT, SUM(input_tokens)"
            ))
            .expect("create r_attr");
            db.query(&format!(
                "CREATE MATERIALIZED VIEW m_attr TO m_attr_t AS SELECT model, countState() AS c, sumState(input_tokens) AS t FROM spans WHERE attributes['topic'] = '{big_topic}' GROUP BY model"
            ))
            .expect("create m_attr");

            db.ingest_spans(vec![parse_json_span(&start_big)])
                .expect("ingest start_big");
            db.ingest_spans(vec![parse_json_span(end_json)])
                .expect("ingest end");

            let expected = vec![("gpt-4o".to_string(), 1, 100)];
            assert_eq!(query_model_rollup_tokens(&db, "r_attr"), expected);
            assert_eq!(query_model_mv_tokens(&db, "m_attr_t"), expected);
        }
        let reopened = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen large attr");
        let expected = vec![("gpt-4o".to_string(), 1, 100)];
        assert_eq!(query_model_rollup_tokens(&reopened, "r_attr"), expected);
        assert_eq!(query_model_mv_tokens(&reopened, "m_attr_t"), expected);
    }
}

#[test]
fn view_live_second_part_end_first_keeps_output_tokens() {
    let dir = TempDirGuard::new("tdb_two_part_end_first");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open");
    db.query("CREATE ROLLUP VIEW r BUCKET 60s GROUP BY model METRICS COUNT, SUM(output_tokens)")
        .expect("create rollup r");
    db.query("CREATE MATERIALIZED VIEW m TO m_t AS SELECT model, countState() AS c, sumState(output_tokens) AS out_t FROM spans GROUP BY model")
        .expect("create mv m");

    let end_first = r#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","start_ns":1760000000000000000,"end_ns":1760000002000000000,"output":"4","output_tokens":20,"status":"OK"}"#;
    let start_later = r#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","name":"chat","model":"gpt-4o","input_tokens":100,"start_ns":1760000000000000000}"#;

    db.ingest_spans(vec![parse_json_span(end_first)])
        .expect("ingest end first");
    db.ingest_spans(vec![parse_json_span(start_later)])
        .expect("ingest start later");

    let r_qr = db
        .query("SELECT model, sum_output_tokens FROM rollup('r') ORDER BY model")
        .expect("query rollup r");
    assert_eq!(r_qr.rows.len(), 1, "rollup rows: {:?}", r_qr.rows);
    assert_eq!(r_qr.rows[0][0].as_str(), Some("gpt-4o"));
    assert_eq!(r_qr.rows[0][1].as_i64(), Some(20));

    let mv_qr = db
        .query("SELECT model, sumMerge(out_t) FROM m_t GROUP BY model ORDER BY model")
        .expect("query mv m_t");
    assert_eq!(mv_qr.rows.len(), 1, "mv rows: {:?}", mv_qr.rows);
    assert_eq!(mv_qr.rows[0][0].as_str(), Some("gpt-4o"));
    assert_eq!(mv_qr.rows[0][1].as_i64(), Some(20));
}

#[test]
fn view_live_second_part_delete_v2_blocks_v0_end_part() {
    let start_json = r#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","name":"chat","model":"gpt-4o","input_tokens":100,"start_ns":1760000000000000000}"#;
    let delete_v2_json = r#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","start_ns":1760000000000000000,"_version":2,"is_deleted":1}"#;
    let end_json = r#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","start_ns":1760000000000000000,"end_ns":1760000002000000000,"output":"4","status":"OK"}"#;

    for use_lww_delete in [false, true] {
        let dir = TempDirGuard::new(if use_lww_delete {
            "tdb_two_part_del_v2_lww"
        } else {
            "tdb_two_part_del_v2_plain"
        });
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open");
        db.query("CREATE ROLLUP VIEW r BUCKET 60s GROUP BY model METRICS COUNT, SUM(input_tokens)")
            .expect("create rollup r");
        db.query("CREATE MATERIALIZED VIEW m TO m_t AS SELECT model, countState() AS c, sumState(input_tokens) AS t FROM spans GROUP BY model")
            .expect("create mv m");

        db.ingest_spans(vec![parse_json_span(start_json)])
            .expect("ingest start");
        assert_eq!(
            query_model_rollup_tokens(&db, "r"),
            vec![("gpt-4o".to_string(), 1, 100)]
        );
        assert_eq!(
            query_model_mv_tokens(&db, "m_t"),
            vec![("gpt-4o".to_string(), 1, 100)]
        );

        let del_span = parse_json_span(delete_v2_json);
        if use_lww_delete {
            db.ingest_spans_lww(vec![del_span])
                .expect("ingest delete via ingest_spans_lww");
        } else {
            db.ingest_spans(vec![del_span])
                .expect("ingest delete via ingest_spans");
        }
        assert!(
            query_model_rollup_tokens(&db, "r").is_empty(),
            "use_lww_delete={use_lww_delete}: rollup must be empty after delete"
        );
        assert!(
            query_model_mv_tokens(&db, "m_t").is_empty(),
            "use_lww_delete={use_lww_delete}: mv must be empty after delete"
        );

        // Late v0 end part must change neither view.
        db.ingest_spans(vec![parse_json_span(end_json)])
            .expect("ingest late v0 end part");
        assert!(
            query_model_rollup_tokens(&db, "r").is_empty(),
            "use_lww_delete={use_lww_delete}: late v0 end must not change rollup"
        );
        assert!(
            query_model_mv_tokens(&db, "m_t").is_empty(),
            "use_lww_delete={use_lww_delete}: late v0 end must not change mv"
        );
    }
}
