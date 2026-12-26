//! `TRA-370` check 4: with no shutdown signal, a background scrub pass completes and checks as
//! many segments as `trajectdb scrub` on the same directory. The background thread runs
//! `verify_integrity_cancellable(Some(&shutdown))`. `trajectdb scrub` opens the directory with
//! `DbConfig::new(dir)`, plus the object store for `--object-store-primary`, and runs
//! `verify_integrity()`, which passes no cancel flag.
use super::*;
use crate::storage::object_store::LocalFsObjectStore;

const SEGMENTS: u64 = 6;

struct Directory(PathBuf);

impl Directory {
    fn new(tag: &str) -> Self {
        Self(std::env::temp_dir().join(format!(
            "tdb_tra370_parity_{tag}_{}",
            SpanId::new_random().to_hex()
        )))
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// One flushed segment per span.
fn seed(db: &TrajectDb) {
    for i in 0..SEGMENTS {
        let start_ns = 1_745_000_000_000_000_000 + i * 1_000_000;
        db.ingest_spans(vec![Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: format!("span_{i}"),
            start_ns,
            end_ns: start_ns + 500_000,
            ..Default::default()
        }])
        .unwrap();
        db.flush().unwrap();
    }
}

/// The pass the background scrubber runs when its interval elapses and shutdown is not set.
fn background_pass(db: &TrajectDb) -> ScrubReport {
    let shutdown = AtomicBool::new(false);
    db.verify_integrity_cancellable(Some(&shutdown), None)
        .unwrap()
        .expect("a pass with no shutdown signal must complete")
}

fn assert_parity(background: &ScrubReport, cli: &ScrubReport, mode: &str) {
    assert!(
        background.segments_checked > 0,
        "{mode}: the background pass checked no segments: {background:?}"
    );
    assert_eq!(
        background.segments_checked, cli.segments_checked,
        "{mode}: background pass {background:?} vs trajectdb scrub {cli:?}"
    );
    assert!(background.is_healthy(), "{mode}: {background:?}");
    assert!(cli.is_healthy(), "{mode}: {cli:?}");
}

#[test]
fn tra370_uncancelled_background_pass_matches_cli_scrub_on_local_dir() {
    let dir = Directory::new("local");
    let background = {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        seed(&db);
        background_pass(&db)
    };
    // As `trajectdb scrub --data <dir>` does.
    let cli = TrajectDb::open(DbConfig::new(&dir.0))
        .unwrap()
        .verify_integrity()
        .unwrap();
    assert_parity(&background, &cli, "local");
}

#[test]
fn tra370_uncancelled_background_pass_matches_cli_scrub_on_object_store_primary() {
    let dir = Directory::new("osp");
    let store: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(dir.0.join("store")).unwrap());
    // As `trajectdb scrub --data <dir> --object-store-dir <store> --object-store-prefix p0
    // --object-store-primary` builds its configuration.
    let config = || {
        let mut cfg = DbConfig::new(dir.0.join("data"));
        cfg.cold_store = Some(Arc::clone(&store));
        cfg.object_store_primary = true;
        cfg.object_store_prefix = "p0".into();
        cfg
    };
    let background = {
        let db = TrajectDb::open(config()).unwrap();
        seed(&db);
        background_pass(&db)
    };
    let cli = TrajectDb::open(config()).unwrap().verify_integrity().unwrap();
    assert_parity(&background, &cli, "object-store primary");
}
