//! Rollup snapshot saves that fail where a test cannot block the file: the save right after
//! open-time replay (the same open loads the file first) and an over-limit save during an
//! object-store primary `FLUSH` or auto-flush. `save_faults` fails every save to one test's
//! snapshot path.
use super::*;
use crate::storage::object_store::LocalFsObjectStore;
use crate::streaming::incremental_mv::save_faults;

const BASE_NS: u64 = 1_760_000_040_000_000_000;
const SPANS: u64 = 40;

struct Directory(PathBuf);

impl Directory {
    fn new(tag: &str) -> Self {
        Self(std::env::temp_dir().join(format!(
            "tdb_rollup_fault_{tag}_{}",
            SpanId::new_random().to_hex()
        )))
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// One span per index, all in one minute bucket and one `model` group, costing 2.0 each.
fn span(i: u64) -> Span {
    let mut trace = [0u8; 16];
    trace[..8].copy_from_slice(&(i + 1).to_be_bytes());
    Span {
        trace_id: TraceId(trace),
        span_id: SpanId((i + 1).to_be_bytes()),
        name: "llm".into(),
        model: "gpt-x".into(),
        start_ns: BASE_NS + 1_000,
        end_ns: BASE_NS + 11_000,
        cost_usd: 2.0,
        ..Default::default()
    }
}

/// Fewer single-span batches than the 64-batch save cadence, so only the WAL holds them.
fn create_view_and_ingest(db: &TrajectDb) {
    db.query("CREATE ROLLUP VIEW per_min BUCKET 60s GROUP BY model METRICS COUNT, SUM(cost_usd)")
        .unwrap();
    for i in 0..SPANS {
        db.ingest_spans(vec![span(i)]).unwrap();
    }
}

fn assert_rollup_holds_every_span(db: &TrajectDb, phase: &str) {
    let res = db.query_rollup_view("per_min", "", None, None).unwrap();
    let count_col = res.columns.iter().position(|c| c == "count").unwrap();
    let sum_col = res.columns.iter().position(|c| c == "sum_cost_usd").unwrap();
    let count: u64 = res.rows.iter().filter_map(|r| r[count_col].as_u64()).sum();
    let sum: f64 = res.rows.iter().filter_map(|r| r[sum_col].as_f64()).sum();
    assert_eq!(count, SPANS, "{phase}: rollup count");
    assert!(
        (sum - 2.0 * SPANS as f64).abs() < 1e-6,
        "{phase}: rollup sum {sum}"
    );
}

fn dirty_batches(db: &TrajectDb) -> usize {
    db.rollup_batches_since_checkpoint.load(Ordering::Acquire)
}

/// when the save after open-time replay fails, the replayed batches live only in
/// memory. The rollups must start dirty, so the next `FLUSH` saves them before it prunes the WAL
/// and moves the replay watermark. A clean start would let that `FLUSH` prune the WAL without a
/// save, and the reopen below would find the rollup empty.
#[test]
fn failed_save_after_open_time_replay_keeps_rollups_dirty() {
    let dir = Directory::new("replay");
    let timv = {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        create_view_and_ingest(&db);
        db.rollup_snapshot_path()
        // Dropped without FLUSH, as after kill -9.
    };

    save_faults::set(&timv, false);
    let reopened = TrajectDb::open(DbConfig::new(&dir.0));
    save_faults::clear(&timv);
    let db = reopened.unwrap();
    assert_rollup_holds_every_span(&db, "after replay with a failed save");
    assert!(
        dirty_batches(&db) > 0,
        "a failed save after replay must leave the rollups dirty"
    );
    db.flush().unwrap();
    assert_eq!(dirty_batches(&db), 0, "FLUSH saves the replayed rollups");
    drop(db);

    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    assert_rollup_holds_every_span(&db, "after FLUSH and reopen");
}

/// Control: a replay whose save succeeds leaves the rollups clean.
#[test]
fn successful_save_after_open_time_replay_starts_clean() {
    let dir = Directory::new("replay_ok");
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        create_view_and_ingest(&db);
    }
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    assert_rollup_holds_every_span(&db, "after replay");
    assert_eq!(dirty_batches(&db), 0);
}

/// an object-store primary `FLUSH` whose rollup save is over the snapshot limit logs
/// it and succeeds, like local mode, and must then keep the WAL. Pruning it would lose every
/// rollup update since the last save when the process stops before the next save.
#[test]
fn object_store_primary_flush_keeps_the_wal_after_a_failed_rollup_save() {
    let dir = Directory::new("osp");
    let store: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(dir.0.join("store")).unwrap());
    let config = || {
        let mut cfg = DbConfig::new(dir.0.join("data"));
        cfg.cold_store = Some(Arc::clone(&store));
        cfg.object_store_primary = true;
        cfg.object_store_prefix = "rollup-fault".into();
        cfg
    };
    {
        let db = TrajectDb::open(config()).unwrap();
        let timv = db.rollup_snapshot_path();
        create_view_and_ingest(&db);
        save_faults::set(&timv, true);
        let flushed = db.flush();
        save_faults::clear(&timv);
        flushed.unwrap();
        assert!(
            dirty_batches(&db) > 0,
            "the over-limit save must leave the rollups dirty"
        );
        // Dropped without another FLUSH, as after kill -9.
    }

    let db = TrajectDb::open(config()).unwrap();
    assert_rollup_holds_every_span(&db, "object-store primary reopen");
}

/// `(COUNT, SUM(cost_usd))` over every row of `per_min`.
fn rollup_totals(db: &TrajectDb) -> (u64, f64) {
    let res = db.query_rollup_view("per_min", "", None, None).unwrap();
    let count_col = res.columns.iter().position(|c| c == "count").unwrap();
    let sum_col = res.columns.iter().position(|c| c == "sum_cost_usd").unwrap();
    let count: u64 = res.rows.iter().filter_map(|r| r[count_col].as_u64()).sum();
    let sum: f64 = res.rows.iter().filter_map(|r| r[sum_col].as_f64()).sum();
    (count, sum)
}

/// In object-store primary mode, the ingest batch that takes the memtable past the default
/// flush threshold runs the flush itself, with the same rollup save and WAL checkpoint as
/// `FLUSH`. When that save is over the snapshot limit, the flush still uploads the segment and
/// must keep the WAL, so a stop before the next save loses no rollup update.
#[test]
fn object_store_primary_auto_flush_keeps_the_wal_after_a_failed_rollup_save() {
    const BATCH: u64 = 1_024;
    let dir = Directory::new("osp_auto");
    let store: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(dir.0.join("store")).unwrap());
    let config = || {
        let mut cfg = DbConfig::new(dir.0.join("data"));
        cfg.cold_store = Some(Arc::clone(&store));
        cfg.object_store_primary = true;
        cfg.object_store_prefix = "rollup-fault-auto".into();
        cfg
    };
    // Whole batches past the default threshold, fewer than the 64-batch save cadence.
    let batches = (config().span_memtable_flush_rows as u64).div_ceil(BATCH) + 1;
    assert!(batches < 64, "{batches} batches would reach the save cadence");
    let total = batches * BATCH;
    let timv = {
        let db = TrajectDb::open(config()).unwrap();
        db.query("CREATE ROLLUP VIEW per_min BUCKET 60s GROUP BY model METRICS COUNT, SUM(cost_usd)")
            .unwrap();
        let timv = db.rollup_snapshot_path();
        let flushed_before = db.inner.read().unwrap().columnar.flushed_lsn;
        save_faults::set(&timv, true);
        for b in 0..batches {
            db.ingest_spans((b * BATCH..(b + 1) * BATCH).map(span).collect())
                .unwrap();
        }
        assert!(
            db.inner.read().unwrap().columnar.flushed_lsn > flushed_before,
            "crossing the flush threshold must run an auto-flush"
        );
        assert!(
            dirty_batches(&db) > 0,
            "the over-limit save must leave the rollups dirty"
        );
        timv
        // Dropped without FLUSH, as after kill -9, while saves still fail.
    };
    save_faults::clear(&timv);

    let db = TrajectDb::open(config()).unwrap();
    let (count, sum) = rollup_totals(&db);
    assert_eq!(count, total, "replay must restore every span the auto-flush uploaded");
    assert!((sum - 2.0 * total as f64).abs() < 1e-6, "rollup sum {sum}");
}
