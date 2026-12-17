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
fn tra282_rollup_lww_updates_deletes_tombstones_max_stale_and_restart() {
    let dir = TempDirGuard::new("tdb_tra282_local");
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
fn tra282_stateless_s3_lww_rollup_dedup_and_tombstone_retraction() {
    let dir = TempDirGuard::new("tdb_tra282_s3");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let s3_cfg = StatelessS3Config::new("tra282-bucket", "tra282-prefix");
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
fn tra282_rollup_lww_state_survives_reopen_without_flush() {
    let dir = TempDirGuard::new("tdb_tra282_noflush");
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

fn make_plain_span(span_hex: &str, cost: f64) -> Span {
    let mut sp = make_lww_span(span_hex, cost, 1, false);
    sp.attributes.clear();
    sp
}

// Stateless S3 mode has no WAL. A replacement node restores rollups only from the published
// catalog bundle, so the bundle must carry every batch, not the snapshot of the last 64-batch
// checkpoint (here: the empty view saved by CREATE).
#[test]
fn tra282_stateless_replacement_node_restores_current_rollup_totals() {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let s3_cfg = StatelessS3Config::new("tra282-bucket", "tra282-handoff");
    let first = TempDirGuard::new("tdb_tra282_s3_first");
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
    let second = TempDirGuard::new("tdb_tra282_s3_second");
    let cfg = DbConfig::new(&second.0).with_stateless_s3(store, s3_cfg);
    let db = TrajectDb::open(cfg).expect("open replacement node");
    assert_eq!(query_rollup_count_sum(&db, "per_min"), (3, 8.0));
}

// Step 8 in stateless S3 mode: CREATE ROLLUP VIEW backfills from the LWW winners already in the
// object store, so tombstones and superseded versions are not counted.
#[test]
fn tra282_stateless_create_rollup_view_backfills_lww_winners() {
    let dir = TempDirGuard::new("tdb_tra282_s3_backfill");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let s3_cfg = StatelessS3Config::new("tra282-bucket", "tra282-backfill");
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
        sink: AlertSinkConfig::InMemoryRing,
        created_ns: 1,
    }
}

#[test]
fn tra282_streaming_alerts_dedup_lww_updates_and_ignore_tombstones() {
    // 9a. consecutive_breaches = 1: D (v1, 1.0) then D (v2, 1.0) -> exactly 1 alert.
    {
        let dir = TempDirGuard::new("tdb_tra282_alert_9a");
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
        let dir = TempDirGuard::new("tdb_tra282_alert_9b");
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
        let dir = TempDirGuard::new("tdb_tra282_alert_9c");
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
        let dir = TempDirGuard::new("tdb_tra282_alert_9d");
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
fn tra282_alert_v2_changing_only_end_ns_does_not_refire() {
    let dir = TempDirGuard::new("tdb_tra282_alert_end_ns");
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
