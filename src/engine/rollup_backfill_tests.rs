//! `CREATE ROLLUP VIEW` fills under live ingest, and the bound on write-ahead log kept for
//! unsaved rollup totals. `pause_after_cut` stops one test's `CREATE` after its snapshot is
//! pinned; `wal_bound_override` lowers the bound for one test's data directory;
//! `observe_fill_batch` records the most in-memory per-span records of one test's fill.
use super::*;
use crate::streaming::incremental_mv::{
    save_faults, RollupMetricSpec, ROLLUP_RECORD_SPILL_THRESHOLD,
};
use std::sync::mpsc;
use std::time::Duration;

const BASE_NS: u64 = 1_760_000_100_000_000_000;

type Pause = (mpsc::Sender<()>, mpsc::Receiver<()>);

/// `(engine instance, (signal "cut released", wait for "resume"))`.
static PAUSES: Mutex<Vec<(u64, Pause)>> = Mutex::new(Vec::new());
/// `(engine instance, (signal "bg flush before rollup save", wait for "resume"))`.
static BG_FLUSH_PAUSES: Mutex<Vec<(u64, Pause)>> = Mutex::new(Vec::new());
/// `(storage root, WAL bound in bytes)`.
static WAL_BOUNDS: Mutex<Vec<(PathBuf, u64)>> = Mutex::new(Vec::new());
/// `(engine instance, most per-span records a filling view held in memory after a batch)`.
static FILL_PEAKS: Mutex<Vec<(u64, usize)>> = Mutex::new(Vec::new());

/// Called by `fill_rollup_views` after each batch it feeds, before any early save.
pub(super) fn observe_fill_batch_id(instance_id: u64, fills: &[RollupBackfill]) {
    let mut peaks = FILL_PEAKS.lock().unwrap_or_else(|p| p.into_inner());
    if let Some((_, peak)) = peaks.iter_mut().find(|(id, _)| *id == instance_id) {
        for fill in fills {
            *peak = (*peak).max(fill.hot_records());
        }
    }
}

/// Start recording the fill peak of `db`.
fn track_fill_peak(db: &TrajectDb) {
    let mut peaks = FILL_PEAKS.lock().unwrap_or_else(|p| p.into_inner());
    peaks.retain(|(id, _)| *id != db.instance_id);
    peaks.push((db.instance_id, 0));
}

/// Stop recording the fill peak of `db` and return it.
fn take_fill_peak(db: &TrajectDb) -> usize {
    let mut peaks = FILL_PEAKS.lock().unwrap_or_else(|p| p.into_inner());
    let peak = peaks
        .iter()
        .find(|(id, _)| *id == db.instance_id)
        .map_or(0, |(_, peak)| *peak);
    peaks.retain(|(id, _)| *id != db.instance_id);
    peak
}

/// Called by `create_rollup_view` after the span writers' cut is released.
pub(super) fn pause_after_cut(db: &TrajectDb) {
    pause_after_cut_id(db.instance_id, None);
}

pub(super) fn pause_after_cut_id(instance_id: u64, cancel: Option<&AtomicBool>) {
    let pause = {
        let mut pauses = PAUSES.lock().unwrap_or_else(|p| p.into_inner());
        pauses
            .iter()
            .position(|(id, _)| *id == instance_id)
            .map(|i| pauses.swap_remove(i).1)
    };
    if let Some((reached, resume)) = pause {
        let _ = reached.send(());
        let deadline = std::time::Instant::now() + Duration::from_secs(120);
        while std::time::Instant::now() < deadline {
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                return;
            }
            match resume.recv_timeout(Duration::from_millis(10)) {
                Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => return,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
        }
    }
}

pub(super) fn wal_bound_override(storage_root: &Path) -> Option<u64> {
    WAL_BOUNDS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .iter()
        .find(|(p, _)| p == storage_root)
        .map(|(_, b)| *b)
}

fn set_wal_bound(storage_root: &Path, bound: Option<u64>) {
    let mut bounds = WAL_BOUNDS.lock().unwrap_or_else(|p| p.into_inner());
    bounds.retain(|(p, _)| p != storage_root);
    if let Some(b) = bound {
        bounds.push((storage_root.to_path_buf(), b));
    }
}

/// Called by the background flush thread after `target_lsn` is captured and before saving rollups.
pub(super) fn pause_bg_flush_before_rollup_save(instance_id: u64) {
    let pause = {
        let mut pauses = BG_FLUSH_PAUSES.lock().unwrap_or_else(|p| p.into_inner());
        pauses
            .iter()
            .position(|(id, _)| *id == instance_id)
            .map(|i| pauses.swap_remove(i).1)
    };
    if let Some((reached, resume)) = pause {
        let _ = reached.send(());
        let _ = resume.recv_timeout(Duration::from_secs(120));
    }
}

/// Returns `(paused, resume)` for the next background auto-flush on `db`.
fn pause_next_bg_flush(db: &TrajectDb) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
    let (reached_tx, reached_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    BG_FLUSH_PAUSES
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .push((db.instance_id, (reached_tx, resume_rx)));
    (reached_rx, resume_tx)
}

/// Returns `(cut released, resume)` for the next `CREATE ROLLUP VIEW` on `db`.
pub(crate) fn pause_next_create(db: &TrajectDb) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
    let (reached_tx, reached_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    PAUSES
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .push((db.instance_id, (reached_tx, resume_rx)));
    (reached_rx, resume_tx)
}

struct Directory(PathBuf);

impl Directory {
    fn new(tag: &str) -> Self {
        Self(std::env::temp_dir().join(format!(
            "tdb_rollup_fill_{tag}_{}",
            SpanId::new_random().to_hex()
        )))
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Span `i` at LWW version `version`, in one minute bucket and one `model` group.
fn span(i: u64, version: i64, cost: f64) -> Span {
    let mut trace = [0u8; 16];
    trace[..8].copy_from_slice(&(i + 1).to_be_bytes());
    let mut attributes = BTreeMap::new();
    attributes.insert("_version".into(), JsonValue::Int(version));
    Span {
        trace_id: TraceId(trace),
        span_id: SpanId((i + 1).to_be_bytes()),
        name: "llm".into(),
        model: "gpt-x".into(),
        start_ns: BASE_NS + 1_000,
        end_ns: BASE_NS + 11_000,
        cost_usd: cost,
        attributes,
        ..Default::default()
    }
}

fn view_def() -> RollupViewDef {
    RollupViewDef {
        name: "per_min".into(),
        tenant_id: String::new(),
        time_bucket_ns: 60_000_000_000,
        group_by_fields: vec!["model".into()],
        where_filters: Vec::new(),
        metrics: vec![
            RollupMetricSpec::count(),
            RollupMetricSpec::sum("cost_usd"),
            RollupMetricSpec::max("cost_usd"),
        ],
        max_groups_per_view: crate::streaming::incremental_mv::DEFAULT_MAX_GROUPS_PER_VIEW,
        created_ns: 0,
    }
}

/// `(COUNT, SUM, MAX)` over every row of the view.
fn totals(db: &TrajectDb) -> (u64, f64, f64) {
    let res = db.query_rollup_view("per_min", "", None, None).unwrap();
    let col = |name: &str| res.columns.iter().position(|c| c == name).unwrap();
    let (c, s, m) = (col("count"), col("sum_cost_usd"), col("max_cost_usd"));
    let count = res.rows.iter().filter_map(|r| r[c].as_u64()).sum();
    let sum = res.rows.iter().filter_map(|r| r[s].as_f64()).sum();
    let max = res
        .rows
        .iter()
        .filter_map(|r| r[m].as_f64())
        .fold(f64::MIN, f64::max);
    (count, sum, max)
}

/// A batch committed after `CREATE ROLLUP VIEW` pinned its snapshot, and before the fill
/// reads it, is fed live and counted once. A newer version of a pinned span replaces the
/// pinned one instead of adding to it. Reads fail until the fill finishes.
#[test]
fn a_batch_committed_while_create_fills_is_counted_once() {
    let dir = Directory::new("race");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    for i in 0..20 {
        db.ingest_spans(vec![span(i, 1, 2.0)]).unwrap();
    }
    let (cut_released, resume) = pause_next_create(&db);
    std::thread::scope(|scope| {
        let creator = scope.spawn(|| db.create_rollup_view(view_def()));
        cut_released
            .recv_timeout(Duration::from_secs(60))
            .expect("CREATE reached its fill");
        let err = db
            .query_rollup_view("per_min", "", None, None)
            .expect_err("a filling view refuses reads");
        assert!(err.to_string().contains("being filled"), "{err}");
        // After the cut: one new span, and version 2 of a pinned span.
        db.ingest_spans(vec![span(100, 1, 2.0)]).unwrap();
        db.ingest_spans(vec![span(0, 2, 3.0)]).unwrap();
        resume.send(()).unwrap();
        creator.join().unwrap().unwrap();
    });
    // Spans 1..20 at 2.0, span 0 at version 2 (3.0), span 100 at 2.0.
    assert_eq!(totals(&db), (21, 19.0 * 2.0 + 3.0 + 2.0, 3.0));
}

/// Local mode: a batch that decided without rollup views, before `CREATE ROLLUP VIEW`
/// registered the view, commits after the view pinned its snapshot. It is fed to the view late
/// and counted once, also after a reopen without FLUSH, which replays the WAL.
#[test]
fn a_local_batch_decided_before_create_is_counted() {
    let dir = Directory::new("decided_before_create");
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        let (decided, resume) = super::stateless_rollup_checkpoint_tests::pause_next_decision(&db);
        std::thread::scope(|scope| {
            let writer = scope.spawn(|| db.ingest_spans(vec![span(0, 1, 2.0)]));
            decided
                .recv_timeout(Duration::from_secs(60))
                .expect("the batch decided without rollup views");
            db.create_rollup_view(view_def()).unwrap();
            resume.send(()).unwrap();
            writer.join().unwrap().unwrap();
        });
        assert_eq!(totals(&db), (1, 2.0, 2.0));
        // Dropped without FLUSH, as after kill -9.
    }
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    assert_eq!(totals(&db), (1, 2.0, 2.0));
}

/// Versions of one span spread over a flushed segment and the memtable: the fill feeds only
/// the winner, so a `MAX` view is exact and never marked stale by a retraction.
#[test]
fn a_max_view_created_over_updated_spans_is_exact_and_not_stale() {
    let dir = Directory::new("max");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    for i in 0..10 {
        db.ingest_spans(vec![span(i, 1, 5.0)]).unwrap();
    }
    db.flush().unwrap();
    for i in 0..10 {
        db.ingest_spans(vec![span(i, 2, 1.0)]).unwrap();
    }
    db.create_rollup_view(view_def()).unwrap();
    assert_eq!(totals(&db), (10, 10.0, 1.0));
}

/// A fill from a store holding three times the spill threshold of spans, with no live
/// ingest, saves early as it goes and moves its per-span records to on-disk runs: the view
/// never holds more than one threshold plus one batch of records in memory. Without the
/// early saves it would hold every span's record until the fill ends. Totals are exact, also
/// after a reopen.
#[test]
fn a_large_fill_moves_its_records_to_runs_as_it_goes() {
    const IN_SEGMENTS: u64 = 3 * ROLLUP_RECORD_SPILL_THRESHOLD as u64;
    const SPANS: u64 = IN_SEGMENTS + 1_000;
    let dir = Directory::new("budget");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    for start in (0..IN_SEGMENTS).step_by(8_192) {
        let end = (start + 8_192).min(IN_SEGMENTS);
        db.ingest_spans((start..end).map(|i| span(i, 1, 2.0)).collect())
            .unwrap();
    }
    db.flush().unwrap();
    // The rest stays in the memtable.
    db.ingest_spans((IN_SEGMENTS..SPANS).map(|i| span(i, 1, 2.0)).collect())
        .unwrap();

    track_fill_peak(&db);
    db.create_rollup_view(view_def()).unwrap();
    let peak = take_fill_peak(&db);
    assert!(peak > 0, "the fill fed no batch");
    // A fill batch is one segment row group or at most 1,024 memtable rows.
    assert!(
        peak < ROLLUP_RECORD_SPILL_THRESHOLD + 1_024,
        "a fill of {SPANS} spans held {peak} per-span records in memory"
    );
    assert_eq!(totals(&db), (SPANS, 2.0 * SPANS as f64, 2.0));
    drop(db);

    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    assert_eq!(totals(&db), (SPANS, 2.0 * SPANS as f64, 2.0));
    // The records were kept: a resend of a filled span changes nothing.
    db.ingest_spans(vec![span(0, 1, 2.0)]).unwrap();
    assert_eq!(totals(&db), (SPANS, 2.0 * SPANS as f64, 2.0));
}

/// The same fill as above, with `CREATE ROLLUP VIEW` applied under replicated apply, where
/// the fill runs inside the apply. It saves early after every threshold of spans it has fed,
/// so it keeps the same bound on in-memory per-span records. Without those saves it would
/// hold every span's record until the fill ends. Totals are exact, also after a reopen.
#[test]
fn a_large_fill_under_replicated_apply_moves_its_records_to_runs_as_it_goes() {
    const IN_SEGMENTS: u64 = 3 * ROLLUP_RECORD_SPILL_THRESHOLD as u64;
    const SPANS: u64 = IN_SEGMENTS + 1_000;
    let dir = Directory::new("budget_apply");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    for start in (0..IN_SEGMENTS).step_by(8_192) {
        let end = (start + 8_192).min(IN_SEGMENTS);
        db.ingest_spans((start..end).map(|i| span(i, 1, 2.0)).collect())
            .unwrap();
    }
    db.flush().unwrap();
    // The rest stays in the memtable.
    db.ingest_spans((IN_SEGMENTS..SPANS).map(|i| span(i, 1, 2.0)).collect())
        .unwrap();

    track_fill_peak(&db);
    {
        let _apply = ReplicatedApplyGuard::enter(0);
        db.create_rollup_view(view_def()).unwrap();
    }
    db.wait_for_pending_rollup_backfills();
    let peak = take_fill_peak(&db);
    assert!(peak > 0, "the fill fed no batch");
    // A fill batch is one segment row group or at most 1,024 memtable rows.
    assert!(
        peak < ROLLUP_RECORD_SPILL_THRESHOLD + 1_024,
        "a fill of {SPANS} spans under replicated apply held {peak} per-span records in memory"
    );
    assert_eq!(totals(&db), (SPANS, 2.0 * SPANS as f64, 2.0));
    drop(db);

    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    assert_eq!(totals(&db), (SPANS, 2.0 * SPANS as f64, 2.0));
    // The records were kept: a resend of a filled span changes nothing.
    db.ingest_spans(vec![span(0, 1, 2.0)]).unwrap();
    assert_eq!(totals(&db), (SPANS, 2.0 * SPANS as f64, 2.0));
}

/// In stateless S3 mode the fill reads one whole segment at a time, and a segment can hold
/// far more spans than a fill batch, for example a compaction output. The fill feeds each
/// segment in slices of at most 1,024 spans, so its early saves keep the view under one
/// threshold plus one slice of in-memory per-span records. Here each segment holds 50,000
/// spans: fed whole, a segment would carry the view past the threshold by tens of thousands
/// of records before the next save.
#[test]
fn a_large_stateless_fill_feeds_each_segment_in_slices() {
    const SPANS: u64 = 3 * ROLLUP_RECORD_SPILL_THRESHOLD as u64;
    const PER_SEGMENT: u64 = 50_000;
    let dir = Directory::new("budget_stateless");
    let store: Arc<dyn ObjectStore> =
        Arc::new(crate::storage::object_store::InMemoryObjectStore::new());
    let db = TrajectDb::open_stateless_s3(
        Arc::clone(&store),
        crate::storage::stateless_ingest::StatelessS3Config::new("rollup-fill-budget", &dir.0)
            .with_manifest_poll_ttl_ms(0),
        None,
    )
    .unwrap();
    for start in (0..SPANS).step_by(PER_SEGMENT as usize) {
        let end = (start + PER_SEGMENT).min(SPANS);
        db.ingest_spans((start..end).map(|i| span(i, 1, 2.0)).collect())
            .unwrap();
    }
    let largest = db
        .stateless_s3()
        .expect("a stateless engine")
        .refresh_manifest()
        .unwrap()
        .and_then(|m| m.segments.iter().map(|s| s.row_count).max())
        .unwrap_or(0);
    assert!(
        largest >= PER_SEGMENT,
        "each ingest call commits one segment; the largest holds {largest} spans"
    );

    track_fill_peak(&db);
    db.create_rollup_view(view_def()).unwrap();
    let peak = take_fill_peak(&db);
    assert!(peak > 0, "the fill fed no batch");
    assert!(
        peak < ROLLUP_RECORD_SPILL_THRESHOLD + 1_024,
        "a stateless fill of {SPANS} spans held {peak} per-span records in memory"
    );
    assert_eq!(totals(&db), (SPANS, 2.0 * SPANS as f64, 2.0));
    // The records were kept: a resend of a filled span changes nothing.
    db.ingest_spans(vec![span(0, 1, 2.0)]).unwrap();
    assert_eq!(totals(&db), (SPANS, 2.0 * SPANS as f64, 2.0));
}

/// Past the bound on WAL kept for unsaved rollup totals, with every save failing, `FLUSH`
/// marks the views for rebuild in the view index and prunes the WAL. Reads stay exact in
/// process. After a stop without a save, the next open rebuilds the views from stored spans
/// and clears the marks.
#[test]
fn past_the_wal_bound_failing_saves_release_the_wal_and_reopen_rebuilds_exactly() {
    const SPANS: u64 = 40;
    let dir = Directory::new("bound");
    let (root, timv, watermark) = {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        db.create_rollup_view(view_def()).unwrap();
        let root = db.storage_root.clone();
        let timv = db.rollup_snapshot_path();
        set_wal_bound(&root, Some(1));
        save_faults::set(&timv, false);
        for i in 0..SPANS {
            db.ingest_spans(vec![span(i, 1, 2.0)]).unwrap();
        }
        // Saves keep failing until the engine is dropped, so no save at shutdown can
        // stand in for the rebuild checked below.
        db.flush()
            .expect("FLUSH prunes once the views are marked for rebuild");
        assert!(db.rollup_engine.wal_prune_released());
        assert_eq!(db.rollup_engine.wal_bound_releases(), 1);
        assert!(
            db.rollup_engine
                .rebuild_marks()
                .contains(&(String::new(), "per_min".to_string()))
        );
        assert_eq!(totals(&db), (SPANS, 2.0 * SPANS as f64, 2.0));
        let metrics = db.prometheus_metrics().unwrap();
        assert!(metrics.contains("trajectdb_rollup_wal_bound_releases_total 1"), "{metrics}");
        (root, timv, db.rollup_watermark_path.clone())
        // Dropped without a successful save, as after kill -9.
    };
    save_faults::clear(&timv);
    let pruned_to: u64 = std::fs::read_to_string(&watermark)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    assert!(pruned_to > 0, "the released FLUSH checkpointed the WAL");
    set_wal_bound(&root, None);
    assert!(timv.exists());

    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    assert_eq!(db.rollup_engine.views_needing_rebuild(), 0);
    assert!(db.rollup_engine.rebuild_marks().is_empty());
    assert_eq!(totals(&db), (SPANS, 2.0 * SPANS as f64, 2.0));
    drop(db);

    // The rebuilt totals were saved and the index no longer marks the view.
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    assert!(db.rollup_engine.rebuild_marks().is_empty());
    assert_eq!(totals(&db), (SPANS, 2.0 * SPANS as f64, 2.0));
}

/// Control: below the bound, a failing save keeps the WAL and fails `FLUSH`, as before.
#[test]
fn below_the_wal_bound_a_failing_save_keeps_the_wal() {
    let dir = Directory::new("below");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.create_rollup_view(view_def()).unwrap();
    let timv = db.rollup_snapshot_path();
    save_faults::set(&timv, false);
    for i in 0..8 {
        db.ingest_spans(vec![span(i, 1, 2.0)]).unwrap();
    }
    let flushed = db.flush();
    save_faults::clear(&timv);
    assert!(flushed.is_err(), "a failed save aborts FLUSH before the prune");
    assert!(!db.rollup_engine.wal_prune_released());
    assert!(db.rollup_engine.rebuild_marks().is_empty());
    assert_eq!(db.rollup_engine.wal_bound_releases(), 0);
}

/// A successful save after a release withdraws it: the marks go, and the WAL is kept again
/// for batches fed later.
#[test]
fn a_successful_save_after_a_release_clears_the_marks() {
    let dir = Directory::new("settle");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.create_rollup_view(view_def()).unwrap();
    let root = db.storage_root.clone();
    let timv = db.rollup_snapshot_path();
    set_wal_bound(&root, Some(1));
    save_faults::set(&timv, false);
    for i in 0..8 {
        db.ingest_spans(vec![span(i, 1, 2.0)]).unwrap();
    }
    let flushed = db.flush();
    save_faults::clear(&timv);
    set_wal_bound(&root, None);
    flushed.unwrap();
    assert!(db.rollup_engine.wal_prune_released());

    db.ingest_spans(vec![span(50, 1, 2.0)]).unwrap();
    db.flush().unwrap();
    assert!(!db.rollup_engine.wal_prune_released());
    assert!(db.rollup_engine.rebuild_marks().is_empty());
    drop(db);
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    assert!(db.rollup_engine.rebuild_marks().is_empty());
    assert_eq!(totals(&db), (9, 18.0, 2.0));
}

/// A stop right after the bound saved the rebuild marks, before any flush pruned the WAL:
/// the next open rebuilds the marked view from stored spans, exactly, and saves it. The
/// failed save is counted in `trajectdb_rollup_save_failures_total`.
#[test]
fn a_stop_between_saving_the_rebuild_marks_and_the_prune_reopens_exactly() {
    const SPANS: u64 = 12;
    let dir = Directory::new("marked");
    let (root, timv) = {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        db.create_rollup_view(view_def()).unwrap();
        let root = db.storage_root.clone();
        let timv = db.rollup_snapshot_path();
        set_wal_bound(&root, Some(1));
        save_faults::set(&timv, false);
        for i in 0..SPANS {
            db.ingest_spans(vec![span(i, 1, 2.0)]).unwrap();
        }
        db.enforce_rollup_wal_bound();
        assert!(db.rollup_engine.wal_prune_released());
        assert!(
            db.rollup_engine
                .rebuild_marks()
                .contains(&(String::new(), "per_min".to_string()))
        );
        let failures = db.rollup_engine.save_failures();
        assert!(failures >= 1, "the bound's save attempt failed");
        let metrics = db.prometheus_metrics().unwrap();
        assert!(
            metrics.contains(&format!("trajectdb_rollup_save_failures_total {failures}")),
            "{metrics}"
        );
        (root, timv)
        // Dropped without a flush, so nothing was pruned, and without a successful save.
    };
    save_faults::clear(&timv);
    set_wal_bound(&root, None);

    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    assert_eq!(db.rollup_engine.views_needing_rebuild(), 0);
    assert!(db.rollup_engine.rebuild_marks().is_empty());
    assert_eq!(totals(&db), (SPANS, 2.0 * SPANS as f64, 2.0));
    drop(db);
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    assert!(db.rollup_engine.rebuild_marks().is_empty());
    assert_eq!(totals(&db), (SPANS, 2.0 * SPANS as f64, 2.0));
}

/// Under replicated apply, `CREATE ROLLUP VIEW` also fills while cold segments are detached,
/// and its totals then miss their spans: this node refuses reads of the view instead of
/// serving them. Attaching the cold object store rebuilds the view exactly. Outside
/// replicated apply the statement fails while cold segments are detached, as before.
#[test]
fn a_view_filled_while_cold_segments_are_detached_refuses_reads_until_the_cold_store_is_attached()
{
    let dir = Directory::new("cold");
    let cold_dir = Directory::new("cold_store");
    let store: std::sync::Arc<dyn ObjectStore> = std::sync::Arc::new(
        crate::storage::object_store::LocalFsObjectStore::new(&cold_dir.0).unwrap(),
    );
    {
        let mut cfg = DbConfig::new(&dir.0);
        cfg.cold_store = Some(store.clone());
        let db = TrajectDb::open(cfg).unwrap();
        for i in 0..10 {
            db.ingest_spans(vec![span(i, 1, 2.0)]).unwrap();
        }
        db.flush().unwrap();
        for i in 10..20 {
            db.ingest_spans(vec![span(i, 1, 2.0)]).unwrap();
        }
        db.flush().unwrap();
        db.set_retention_policy(RetentionPolicy {
            policy_id: "rollup_fill_cold".into(),
            warm_after_secs: Some(60),
            cold_after_secs: Some(3_600),
            tape_after_secs: None,
            expire_after_secs: None,
            keep_eval_scores_forever: true,
            rules: Vec::new(),
            created_ns: BASE_NS,
        })
        .unwrap();
        let moved = db
            .apply_retention(None, None, Some(BASE_NS + 7_200 * 1_000_000_000))
            .unwrap();
        assert!(
            moved.get("moved_cold").and_then(|v| v.as_i64()).unwrap_or(0) >= 1,
            "the flushed segments move to cold storage: {moved:?}"
        );
    }

    // Reopened without the cold store, so both segments are detached.
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let err = db
        .create_rollup_view(view_def())
        .expect_err("a fill outside replicated apply refuses detached cold segments");
    assert!(err.to_string().contains("detached"), "{err}");
    {
        let _apply = ReplicatedApplyGuard::enter(0);
        db.create_rollup_view(view_def()).unwrap();
    }
    db.wait_for_pending_rollup_backfills();
    let err = db
        .query_rollup_view("per_min", "", None, None)
        .expect_err("totals that miss the detached spans are refused");
    assert!(err.to_string().contains("rebuilding"), "{err}");

    db.attach_cold_object_store(store).unwrap();
    assert_eq!(db.rollup_engine.views_needing_rebuild(), 0);
    assert_eq!(totals(&db), (20, 40.0, 2.0));
}

/// Stores spans 0..20 at cost 2.0 in `dir`, in two flushed segments moved to a cold store in
/// `cold_dir`, and returns that store. Opening `dir` without it leaves both segments detached.
fn spans_in_cold_segments(dir: &Directory, cold_dir: &Directory) -> Arc<dyn ObjectStore> {
    let store: Arc<dyn ObjectStore> = Arc::new(
        crate::storage::object_store::LocalFsObjectStore::new(&cold_dir.0).unwrap(),
    );
    let mut cfg = DbConfig::new(&dir.0);
    cfg.cold_store = Some(store.clone());
    let db = TrajectDb::open(cfg).unwrap();
    for batch in [0..10u64, 10..20] {
        for i in batch {
            db.ingest_spans(vec![span(i, 1, 2.0)]).unwrap();
        }
        db.flush().unwrap();
    }
    db.set_retention_policy(RetentionPolicy {
        policy_id: "rollup_fill_cold".into(),
        warm_after_secs: Some(60),
        cold_after_secs: Some(3_600),
        tape_after_secs: None,
        expire_after_secs: None,
        keep_eval_scores_forever: true,
        rules: Vec::new(),
        created_ns: BASE_NS,
    })
    .unwrap();
    let moved = db
        .apply_retention(None, None, Some(BASE_NS + 7_200 * 1_000_000_000))
        .unwrap();
    assert!(
        moved.get("moved_cold").and_then(|v| v.as_i64()).unwrap_or(0) >= 1,
        "the flushed segments move to cold storage: {moved:?}"
    );
    store
}

/// Under replicated apply, a cold object store attached while `CREATE ROLLUP VIEW` fills
/// from a snapshot pinned while its segments were detached: the attach rebuilds the view,
/// and once the statement returns the view reads exact totals. The view is marked for
/// rebuild under the engine lock the snapshot was pinned under, so the attach, which mounts
/// the segments under the write side of that lock, always finds it marked.
#[test]
fn a_cold_store_attached_while_create_fills_under_replicated_apply_rebuilds_the_view() {
    let dir = Directory::new("cold_attach");
    let cold_dir = Directory::new("cold_attach_store");
    let store = spans_in_cold_segments(&dir, &cold_dir);

    // Reopened without the cold store, so both segments are detached.
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let (cut_released, resume) = pause_next_create(&db);
    {
        let _apply = ReplicatedApplyGuard::enter(0);
        db.create_rollup_view(view_def()).unwrap();
    }
    cut_released
        .recv_timeout(Duration::from_secs(60))
        .expect("background CREATE fill reached its fill");
    assert!(
        db.rollup_engine.has_views_needing_rebuild(),
        "the filling view is already marked for rebuild"
    );
    db.attach_cold_object_store(store).unwrap();
    resume.send(()).unwrap();
    db.wait_for_pending_rollup_backfills();
    assert_eq!(db.rollup_engine.views_needing_rebuild(), 0);
    assert_eq!(totals(&db), (20, 40.0, 2.0));
}

/// Under replicated apply, `CREATE ROLLUP VIEW` returns immediately once the view is registered,
/// its snapshot is pinned, and its rebuild mark is persisted — never stalling the applier while
/// the background backfill runs. Subsequent live span batches apply immediately and are counted
/// once alongside the backfilled spans; dropping before the fill finishes still rebuilds exact
/// totals on reopen.
#[test]
fn replicated_create_rollup_view_returns_without_stalling_and_survives_restart_mid_fill() {
    let dir = Directory::new("replicated_nonblocking");
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        for i in 0..20 {
            db.ingest_spans(vec![span(i, 1, 2.0)]).unwrap();
        }
        let (cut_released, resume) = pause_next_create(&db);
        {
            let _apply = ReplicatedApplyGuard::enter(0);
            db.create_rollup_view(view_def()).unwrap();
        }
        // `create_rollup_view` returned BEFORE `resume` was sent: zero applier stall!
        cut_released
            .recv_timeout(Duration::from_secs(60))
            .expect("background fill paused after cut");
        let err = db
            .query_rollup_view("per_min", "", None, None)
            .expect_err("direct read while background fill is running refuses partial totals");
        assert!(err.to_string().contains("being filled"), "{err}");

        // Live writes committed after the cut apply immediately while the background fill is paused.
        db.ingest_spans(vec![span(100, 1, 2.0)]).unwrap();
        db.ingest_spans(vec![span(0, 2, 3.0)]).unwrap();

        resume.send(()).unwrap();
        db.wait_for_pending_rollup_backfills();
        assert_eq!(totals(&db), (21, 19.0 * 2.0 + 3.0 + 2.0, 3.0));
    }

    // Second check: drop the DB while a replicated background fill is still paused mid-fill;
    // the committed view must survive on disk and rebuild exact totals on reopen.
    let dir2 = Directory::new("replicated_crash_mid_fill");
    {
        let db = TrajectDb::open(DbConfig::new(&dir2.0)).unwrap();
        for i in 0..15 {
            db.ingest_spans(vec![span(i, 1, 2.0)]).unwrap();
        }
        let (cut_released, _resume) = pause_next_create(&db);
        {
            let _apply = ReplicatedApplyGuard::enter(0);
            db.create_rollup_view(view_def()).unwrap();
        }
        cut_released
            .recv_timeout(Duration::from_secs(60))
            .expect("background fill paused");
        // Drop without letting the background fill finish.
    }
    let db = TrajectDb::open(DbConfig::new(&dir2.0)).unwrap();
    assert_eq!(db.rollup_engine.views_needing_rebuild(), 0);
    assert_eq!(totals(&db), (15, 30.0, 2.0));
}

fn two_part_hll_span(span_hex: &str, end_ns: u64, user_id: &str, cost_usd: f64) -> Span {
    Span {
        trace_id: TraceId::from_hex("4bf92f3577b34da6a3ce929d0e0e4736").unwrap(),
        span_id: SpanId::from_hex(span_hex).unwrap(),
        name: "chat".into(),
        user_id: user_id.into(),
        start_ns: BASE_NS,
        end_ns,
        cost_usd,
        ..Default::default()
    }
}

#[test]
fn rollup_two_part_span_during_paused_bg_flush_survives_reopen() {
    let dir = Directory::new("two_part_bg_flush");
    {
        let mut cfg = DbConfig::new(&dir.0);
        cfg.span_memtable_flush_rows = 1_024;
        let db = TrajectDb::open(cfg).unwrap();
        db.query("CREATE ROLLUP VIEW v BUCKET 60s METRICS COUNT, HLL(user_id)")
            .unwrap();
        let (paused, resume) = pause_next_bg_flush(&db);
        // Trigger background auto-flush with 1,024 spans without user_id.
        let batch: Vec<Span> = (0..1_024u64)
            .map(|i| two_part_hll_span(&format!("{:016x}", 0x10_000 + i), 0, "", 0.0))
            .collect();
        db.ingest_spans(batch).unwrap();
        paused
            .recv_timeout(Duration::from_secs(60))
            .expect("background flush paused after reading target_lsn");

        // Both parts arrive while the background flush is paused before saving rollups.
        db.ingest_spans(vec![two_part_hll_span("00f067aa0ba902b7", 0, "", 0.0)])
            .unwrap();
        db.ingest_spans(vec![two_part_hll_span(
            "00f067aa0ba902b7",
            BASE_NS + 2_000_000_000,
            "u1",
            0.0,
        )])
        .unwrap();

        resume.send(()).unwrap();
        db.wait_bg_flush_done().unwrap();

        let qr = db.query("SELECT count, uniq_user_id FROM rollup('v')").unwrap();
        assert_eq!(qr.rows.len(), 1);
        assert_eq!(qr.rows[0][0].as_i64(), Some(1_025));
        assert_eq!(qr.rows[0][1].as_i64(), Some(1));
        // Drop without another flush (WAL still holds both parts above target_lsn).
    }
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let qr = db.query("SELECT count, uniq_user_id FROM rollup('v')").unwrap();
    assert_eq!(qr.rows.len(), 1);
    assert_eq!(qr.rows[0][0].as_i64(), Some(1_025));
    assert_eq!(qr.rows[0][1].as_i64(), Some(1));
}

#[test]
fn rollup_two_part_span_while_another_view_is_filling_survives_reopen() {
    let dir = Directory::new("two_part_other_filling");
    {
        let db = Arc::new(TrajectDb::open(DbConfig::new(&dir.0)).unwrap());
        db.query("CREATE ROLLUP VIEW v BUCKET 60s METRICS COUNT, HLL(user_id)")
            .unwrap();
        let (cut_released, resume) = pause_next_create(&db);
        let db_bg = Arc::clone(&db);
        let creator = std::thread::spawn(move || {
            db_bg
                .query("CREATE ROLLUP VIEW other BUCKET 60s METRICS COUNT")
                .unwrap();
        });
        cut_released
            .recv_timeout(Duration::from_secs(60))
            .expect("other view paused mid-fill");

        db.ingest_spans(vec![two_part_hll_span("00f067aa0ba902b7", 0, "", 0.0)])
            .unwrap();
        db.ingest_spans(vec![two_part_hll_span(
            "00f067aa0ba902b7",
            BASE_NS + 2_000_000_000,
            "u1",
            0.0,
        )])
        .unwrap();

        resume.send(()).unwrap();
        creator.join().unwrap();

        let qr = db.query("SELECT count, uniq_user_id FROM rollup('v')").unwrap();
        assert_eq!(qr.rows.len(), 1);
        assert_eq!(qr.rows[0][0].as_i64(), Some(1));
        assert_eq!(qr.rows[0][1].as_i64(), Some(1));
    }
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let qr = db.query("SELECT count, uniq_user_id FROM rollup('v')").unwrap();
    assert_eq!(qr.rows.len(), 1);
    assert_eq!(qr.rows[0][0].as_i64(), Some(1));
    assert_eq!(qr.rows[0][1].as_i64(), Some(1));
}

#[test]
fn rollup_live_part_during_fill_keeps_newer_sum_after_crash() {
    let dir = Directory::new("live_part_during_fill");
    {
        let db = Arc::new(TrajectDb::open(DbConfig::new(&dir.0)).unwrap());
        // Stored part with cost_usd = 1.0 (no `_version`).
        db.ingest_spans(vec![two_part_hll_span("00f067aa0ba902b7", 0, "", 1.0)])
            .unwrap();
        let (cut_released, resume) = pause_next_create(&db);
        let db_bg = Arc::clone(&db);
        let creator = std::thread::spawn(move || {
            db_bg
                .query("CREATE ROLLUP VIEW v BUCKET 60s METRICS COUNT, SUM(cost_usd)")
                .unwrap();
        });
        cut_released
            .recv_timeout(Duration::from_secs(60))
            .expect("v paused mid-fill");

        // Newer live part with cost_usd = 5.0 arrives while `v` is being filled.
        db.ingest_spans(vec![two_part_hll_span(
            "00f067aa0ba902b7",
            BASE_NS + 2_000_000_000,
            "",
            5.0,
        )])
        .unwrap();

        resume.send(()).unwrap();
        creator.join().unwrap();
        // Drop without flush (crash).
    }
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let qr = db.query("SELECT count, sum_cost_usd FROM rollup('v')").unwrap();
    assert_eq!(qr.rows.len(), 1);
    assert_eq!(qr.rows[0][0].as_i64(), Some(1));
    assert!((qr.rows[0][1].as_f64().unwrap() - 5.0).abs() < 1e-9);
}

#[test]
fn rollup_two_part_span_with_records_in_run_files_survives_reopen() {
    let dir = Directory::new("two_part_run_files_db");
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        db.query("CREATE ROLLUP VIEW v BUCKET 60s METRICS COUNT, HLL(user_id)")
            .unwrap();
        db.ingest_spans(vec![two_part_hll_span("00f067aa0ba902b7", 0, "", 0.0)])
            .unwrap();
        db.ingest_spans(vec![two_part_hll_span(
            "00f067aa0ba902b7",
            BASE_NS + 2_000_000_000,
            "u1",
            0.0,
        )])
        .unwrap();
        // Force per-span LWW records into on-disk run files (inline budget = 0).
        db.rollup_engine
            .save_snapshot_with_caps(
                &db.rollup_snapshot_path(),
                None,
                crate::streaming::incremental_mv::MAX_SNAPSHOT_PAYLOAD_BYTES,
                0,
            )
            .unwrap();
        let runs_dir = dir.0.join("streaming").join("incremental_mvs.runs");
        let run_count = std::fs::read_dir(&runs_dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_str().is_some_and(|s| s.ends_with(".rrun")))
            .count();
        assert!(run_count >= 1, "expected per-span records in .rrun run files");
        // Drop without flush.
    }
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let qr = db.query("SELECT count, uniq_user_id FROM rollup('v')").unwrap();
    assert_eq!(qr.rows.len(), 1);
    assert_eq!(qr.rows[0][0].as_i64(), Some(1));
    assert_eq!(qr.rows[0][1].as_i64(), Some(1));
}
