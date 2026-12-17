//! Run against the public engine API on both sides of the storage changes.
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};
use trajectdb::storage::compactor::AutoTenantCompactorConfig;
use trajectdb::{DbConfig, EvalScore, KeyRing, ScoreSource, Span, SpanId, TraceId, TrajectDb};

struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        let dir =
            std::env::temp_dir().join(format!("tdb-snapshot-{}", SpanId::new_random().to_hex()));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn count(db: &TrajectDb, table: &str) -> u64 {
    db.query(&format!("SELECT count() FROM {table}"))
        .unwrap()
        .rows[0][0]
        .as_u64()
        .unwrap()
}

fn span() -> Span {
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "s".into(),
        ..Default::default()
    }
}

fn score(n: u64) -> EvalScore {
    EvalScore {
        score_id: format!("s{n:08}"),
        trace_id: TraceId((n as u128).to_be_bytes()),
        span_id: None,
        name: "quality".into(),
        value_num: Some(0.9),
        value_bool: None,
        value_cat: None,
        source: ScoreSource::Heuristic,
        evaluator_version: String::new(),
        rationale: String::new(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: n,
        version_ns: n,
    }
}

fn put(db: &TrajectDb, start: u64, n: u64) {
    for first in (start..start + n).step_by(1000) {
        let end = (first + 1000).min(start + n);
        let rows = (first..end).map(|i| (score(i), false)).collect();
        assert_eq!(db.put_scores_lww(rows).unwrap() as u64, end - first);
    }
}

fn l1(path: &Path) -> BTreeSet<String> {
    fs::read_dir(path.join("eval_lsm"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("L1_") && n.ends_with(".tsst"))
        .collect()
}

fn multi_run(encrypted: bool) {
    // Full ticket scale on demand. The short run still exceeds the L1 split limit.
    let full = std::env::var_os("TRA243_FULL").is_some();
    let n = if full { 200_000 } else { 65_537 };
    let root = Temp::new();
    let mut cfg = DbConfig::new(&root.0);
    if encrypted {
        cfg.key_ring = Some(KeyRing::new(1, [0x42; 32]));
    }
    let mut seed = cfg.clone();
    // Split one oversized initial L0 into multiple L1 files. Reopen with
    // the default 512 KiB flush threshold for the ingest compaction check.
    seed.eval_lsm_flush_bytes = 64 * 1024 * 1024;
    let db = TrajectDb::open(seed).unwrap();
    put(&db, 1, n);
    db.compact().unwrap();
    let before = l1(&root.0);
    assert!(before.len() >= 2);
    let start = Instant::now();
    let second = db.compact().unwrap().1;
    let after = l1(&root.0);
    eprintln!(
        "n={n} encrypted={encrypted} second={second} elapsed={:?} before={before:?} after={after:?}",
        start.elapsed()
    );
    db.put_score(score(n + 1)).unwrap();
    db.compact().unwrap();
    assert_eq!(count(&db, "scores"), n + 1);
    let next = db.compact().unwrap().1;
    drop(db);
    let db = TrajectDb::open(cfg.clone()).unwrap();
    assert_eq!(count(&db, "scores"), n + 1);
    // No new key intersects any preexisting file. Enough rows to cause
    // at least four automatic L0 flushes, without a manual flush.
    let low = l1(&root.0);
    put(&db, n + 2, 20_000);
    let high = l1(&root.0);
    eprintln!(
        "after high range: retained {}/{} original L1, {} new",
        low.intersection(&high).count(),
        low.len(),
        high.difference(&low).count()
    );
    assert!(high.difference(&low).next().is_some());
    db.compact().unwrap();
    assert_eq!(count(&db, "scores"), n + 20_001);
    drop(db);
    if !encrypted {
        cfg.auto_tenant_compaction =
            AutoTenantCompactorConfig::default().with_check_interval(Duration::from_millis(100));
        let db = TrajectDb::open(cfg).unwrap();
        assert!(db.trigger_auto_tenant_compaction_and_wait(Duration::from_secs(60)));
        let first = db.auto_tenant_compactor_stats().unwrap();
        let files = l1(&root.0);
        thread::sleep(Duration::from_secs(2));
        assert!(db.trigger_auto_tenant_compaction_and_wait(Duration::from_secs(60)));
        let last = db.auto_tenant_compactor_stats().unwrap();
        eprintln!("idle auto passes: {first:?} -> {last:?}");
        assert!(last.cycles_run > first.cycles_run);
        assert_eq!(last.errors, 0);
        assert_eq!(first.score_ssts_upgraded, last.score_ssts_upgraded);
        assert_eq!(files, l1(&root.0));
    }
    assert_eq!((second, next), (0, 0));
    assert_eq!(before, after);
    assert!(low.is_subset(&high));
}

#[test]
fn tra243_many_l1_plain() {
    multi_run(false);
}

#[test]
fn tra243_many_l1_encrypted() {
    multi_run(true);
}

#[test]
fn tra243_single_l1_and_overlapping_delete() {
    let root = Temp::new();
    let db = TrajectDb::open_path(&root.0).unwrap();
    put(&db, 1, 4);
    db.compact().unwrap();
    assert_eq!(l1(&root.0).len(), 1);
    assert_eq!(db.compact().unwrap().1, 0);
    db.delete_score_at_version(&score(2).lsm_key(), 100)
        .unwrap();
    db.compact().unwrap();
    drop(db);
    let db = TrajectDb::open_path(&root.0).unwrap();
    assert_eq!(count(&db, "scores"), 3);
    assert!(
        db.query("SELECT score_id FROM scores WHERE score_id = 's00000002'")
            .unwrap()
            .rows
            .is_empty()
    );
}

#[test]
fn tra243_automatic_l0_upgrade() {
    let root = Temp::new();
    let cfg = DbConfig::new(&root.0).with_auto_tenant_compaction(
        AutoTenantCompactorConfig::default().with_check_interval(Duration::from_secs(60)),
    );
    let db = TrajectDb::open(cfg).unwrap();
    put(&db, 1, 5);
    db.flush().unwrap();
    assert!(db.trigger_auto_tenant_compaction_and_wait(Duration::from_secs(10)));
    let first = db.auto_tenant_compactor_stats().unwrap();
    assert!(first.score_ssts_upgraded > 0);
    assert!(db.trigger_auto_tenant_compaction_and_wait(Duration::from_secs(10)));
    assert_eq!(
        db.auto_tenant_compactor_stats()
            .unwrap()
            .score_ssts_upgraded,
        first.score_ssts_upgraded
    );
    assert_eq!(count(&db, "scores"), 5);
}

#[test]
fn tra243_disjoint_inputs_preserve_the_middle_run() {
    let root = Temp::new();
    let db = TrajectDb::open_path(&root.0).unwrap();
    for start in [100, 300, 500] {
        put(&db, start, 50);
        db.compact_eval_lsm().unwrap();
    }
    let before = l1(&root.0);
    assert_eq!(before.len(), 3);
    for i in [110, 510] {
        let mut sc = score(i);
        sc.version_ns += 1;
        sc.value_num = Some(0.25);
        db.put_score(sc).unwrap();
        db.flush().unwrap();
    }
    assert_eq!(db.compact_eval_lsm().unwrap(), 4);
    assert_eq!(before.intersection(&l1(&root.0)).count(), 1);
    assert_eq!(db.compact_eval_lsm().unwrap(), 0);
    assert_eq!(count(&db, "scores"), 150);
    assert_eq!(
        db.query("SELECT score_id FROM scores WHERE value_num = 0.25")
            .unwrap()
            .rows
            .len(),
        2
    );
}

#[test]
fn tra243_arbitrary_raw_ids_and_cdc_tombstones_settle() {
    let root = Temp::new();
    let db = TrajectDb::open_path(&root.0).unwrap();
    let mut sc = score(1);
    sc.set_raw_ids(Some("run-42-trace"), None);
    db.put_score(sc.clone()).unwrap();
    db.compact().unwrap();
    assert_eq!(db.compact().unwrap().1, 0);
    db.delete_score_at_version(&sc.lsm_key(), 99).unwrap();
    db.compact().unwrap();
    drop(db);
    let db = TrajectDb::open_path(&root.0).unwrap();
    assert_eq!(db.compact().unwrap().1, 0);
    db.put_score(sc).unwrap();
    assert_eq!(count(&db, "scores"), 0);
}

#[test]
fn tra243_partial_merge_preserves_untouched_experiment_index() {
    let root = Temp::new();
    let db = TrajectDb::open_path(&root.0).unwrap();
    let linked = |i, run: &str| {
        let mut row = score(i);
        row.experiment_id = run.into();
        row.dataset_item_id = "sample".into();
        row
    };
    for row in [linked(10, "before"), linked(90, "untouched")] {
        db.ingest_spans(vec![Span {
            trace_id: row.trace_id,
            ..span()
        }])
        .unwrap();
        db.put_score(row).unwrap();
        db.compact_eval_lsm().unwrap();
    }
    let mut changed = linked(10, "after");
    changed.version_ns += 1;
    db.put_score(changed).unwrap();
    assert_eq!(db.compact_eval_lsm().unwrap(), 2);
    let check = |db: &TrajectDb| {
        let count_exp = |exp: &str| -> u64 {
            db.query(&format!(
                "SELECT count() FROM scores WHERE experiment_id = '{exp}' AND name = 'quality'"
            ))
            .unwrap()
            .rows[0][0]
                .as_u64()
                .unwrap()
        };
        assert_eq!(
            (count_exp("after"), count_exp("untouched"), count_exp("before")),
            (1, 1, 0)
        );
    };
    check(&db);
    drop(db);
    check(&TrajectDb::open_path(&root.0).unwrap());
}

#[test]
fn tra243_partial_merge_preserves_non_score_delete() {
    use trajectdb::storage::{backup::MaterializedView, eval_lsm::EvalLsmStore};
    let root = Temp::new();
    let mut store = EvalLsmStore::open(&root.0, 512 * 1024).unwrap();
    store.put_score(&score(7)).unwrap();
    store.compact_all().unwrap();
    let row = MaterializedView {
        name: "deleted".into(),
        query_sql: "SELECT 1".into(),
        columns: Vec::new(),
        rows: Vec::new(),
        created_ns: 1,
        last_refreshed_ns: 2,
        owner_role: None,
    };
    store.delete_materialized_view(&row.name, 3).unwrap();
    assert_eq!(store.compact_all().unwrap(), 1);
    assert_eq!(store.compact_all().unwrap(), 0);
    drop(store);
    let mut store = EvalLsmStore::open(&root.0, 512 * 1024).unwrap();
    store.put_materialized_view(&row).unwrap();
    assert!(store.get_materialized_view(&row.name).unwrap().is_none());
    store.compact_all().unwrap();
    assert!(store.get_materialized_view(&row.name).unwrap().is_none());
    assert_eq!(store.all_scores().unwrap(), [score(7)]);
}

fn stage_manifest_files(backup: &Path, stage: &Path) {
    let manifest = trajectdb::codec::json::parse(
        &fs::read_to_string(backup.join("BACKUP_MANIFEST.json")).unwrap(),
    )
    .unwrap();
    fs::create_dir_all(stage).unwrap();
    for file in manifest.get("files").unwrap().as_array().unwrap() {
        let name = file.get("path").unwrap().as_str().unwrap();
        let dst = stage.join(name);
        fs::create_dir_all(dst.parent().unwrap()).unwrap();
        fs::copy(backup.join(name), dst).unwrap();
    }
}

fn seed_backup(data: &Path) -> TrajectDb {
    let db = TrajectDb::open_path(data).unwrap();
    db.query("CREATE TABLE t (id Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    for _ in 0..3 {
        db.ingest_spans(vec![span()]).unwrap();
        db.flush().unwrap();
    }
    db.query("INSERT INTO t VALUES (1)").unwrap();
    db.custom_tables().flush_table("t").unwrap();
    db.put_score(score(1)).unwrap();
    db
}

fn counts(db: &TrajectDb) -> [u64; 3] {
    ["spans", "scores", "t"].map(|table| count(db, table))
}

#[test]
fn tra134_legacy_siblings_do_not_open_an_empty_database() {
    for reopen in [true, false] {
        let root = Temp::new();
        let target = root.0.join("db");
        let old = root.0.join(".trajectdb_restore_old_1_1");
        let stage = root.0.join(".trajectdb_restore_staging_1_1");
        let backup = root.0.join("backup");
        let db = seed_backup(&target);
        db.backup_to(&backup).unwrap();
        db.ingest_spans(vec![span(), span()]).unwrap();
        db.flush().unwrap();
        drop(db);
        fs::rename(&target, &old).unwrap();
        stage_manifest_files(&backup, &stage);
        if reopen {
            let err = TrajectDb::open_path(&target)
                .err()
                .expect("must flag legacy siblings before creating an empty database");
            assert!(
                err.to_string().contains(".trajectdb_restore_old_1_1"),
                "{err}"
            );
            assert!(!target.exists());
        } else {
            TrajectDb::restore_from_backup(&backup, &target).unwrap();
            assert_eq!(counts(&TrajectDb::open_path(&target).unwrap()), [3, 1, 1]);
            // No target identity in legacy sibling names. Preserve the five-span
            // predecessor and staging tree for the owner to disambiguate.
            assert_eq!(count(&TrajectDb::open_path(&old).unwrap(), "spans"), 5);
            assert!(stage.is_dir());
        }
    }
}

#[test]
fn tra134_durable_restore_intent_resumes_on_open_and_retry() {
    for retry in [false, true] {
        let root = Temp::new();
        let target = root.0.join("db");
        let backup = root.0.join("backup");
        let db = seed_backup(&target);
        db.backup_to(&backup).unwrap();
        db.ingest_spans(vec![span(), span()]).unwrap();
        db.flush().unwrap();
        drop(db);
        let work = target.join(".trajectdb_restore_move_v1");
        fs::create_dir_all(work.join("old")).unwrap();
        fs::write(work.join("intent"), b"trajectdb_restore_v1\n").unwrap();
        stage_manifest_files(&backup, &work.join("new"));
        fs::rename(target.join("segments"), work.join("old/segments")).unwrap();
        if retry {
            TrajectDb::restore_from_backup(&backup, &target).unwrap();
        }
        let db = TrajectDb::open_path(&target).unwrap();
        assert_eq!(counts(&db), [3, 1, 1]);
        assert!(!fs::read_dir(&target).unwrap().any(|e| {
            e.unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".trajectdb_restore_")
        }));
    }
}

#[test]
fn tra242_catalog_deltas_survive_backup_and_new_ddl_after_restore() {
    for tde in [false, true] {
        for checkpoint in [false, true] {
            eprintln!("checking catalog backup tde={tde} checkpoint={checkpoint}");
            check_catalog_backup(tde, checkpoint);
        }
    }
}

fn check_catalog_backup(tde: bool, checkpoint: bool) {
    use trajectdb::{codec::json, crypto::aead::is_aead_envelope, storage::backup::create_backup};

    let root = Temp::new();
    let data = root.0.join("db");
    let backup = root.0.join("backup");
    let restored = root.0.join("restored");
    let open = |path: &Path| {
        let mut cfg = DbConfig::new(path);
        if tde {
            cfg.key_ring = Some(KeyRing::new(1, [67; 32]));
        }
        TrajectDb::open(cfg).unwrap()
    };
    let db = open(&data);
    let create_view = |db: &TrajectDb, name: &str| {
        db.query(&format!("CREATE MATERIALIZED VIEW {name} ENGINE = AggregatingMergeTree() ORDER BY model AS SELECT model,countState() AS n FROM spans GROUP BY model")).unwrap();
    };
    for name in ["base_t", "old_t", "dropped_t"] {
        db.query(&format!(
            "CREATE TABLE {name} (id UInt64) ENGINE = MergeTree ORDER BY id"
        ))
        .unwrap();
    }
    db.query("INSERT INTO old_t VALUES (7)").unwrap();
    db.query("RENAME TABLE old_t TO kept_t").unwrap();
    db.query("ALTER TABLE kept_t ADD COLUMN note String")
        .unwrap();
    db.query("DROP TABLE dropped_t").unwrap();
    for name in ["base_v", "kept_v", "dropped_v"] {
        create_view(&db, name);
    }
    db.query("DROP MATERIALIZED VIEW dropped_v").unwrap();
    let event = || Span {
        model: "demo".into(),
        ..span()
    };
    db.ingest_spans(vec![event()]).unwrap();
    let tables = db.custom_tables().list_tables().unwrap();
    let views = db.mv_catalog().list_mvs().unwrap();
    // (delta directory, checkpoint file, checkpoint AAD, list key, names in the checkpoint)
    let catalogs = [
        (
            "custom_tables",
            "custom_tables/catalog.json",
            b"ct:catalog:v1".as_slice(),
            "tables",
            ["base_t", "kept_t"],
        ),
        (
            "mv_states",
            "mv_catalog.json",
            b"trajectdb:mv:catalog".as_slice(),
            "views",
            ["base_v", "kept_v"],
        ),
    ];
    let deltas = |path: &Path| {
        let mut files = std::collections::BTreeMap::new();
        for entry in fs::read_dir(path).unwrap() {
            let file = entry.unwrap().path();
            if file.extension().is_some_and(|ext| ext == "ddl") {
                let bytes = fs::read(&file).unwrap();
                assert_eq!(is_aead_envelope(&bytes), tde);
                files.insert(
                    file.file_name().unwrap().to_str().unwrap().to_owned(),
                    bytes,
                );
            }
        }
        files
    };
    // Delta records are named `<kind>-<seq:020>-<digest>.ddl`.
    let latest = |files: &std::collections::BTreeMap<String, Vec<u8>>| {
        files
            .keys()
            .map(|name| name.split('-').nth(1).unwrap().parse::<u64>().unwrap())
            .max()
            .unwrap()
    };
    let source = catalogs.map(|(dir, ..)| deltas(&data.join(dir)));
    assert!(source.iter().all(|files| !files.is_empty()));
    if checkpoint {
        // `backup_to` flushes the view catalog for readers that predate the
        // delta records and checkpoints the table catalog under its snapshot
        // lock. Both logs are reclaimed once their checkpoints cover them.
        db.backup_to(&backup).unwrap();
    } else {
        // Capture the genuine pre-checkpoint representation on a stopped
        // database. Every pending record is required for a correct restore.
        drop(db);
        create_backup(&data, &backup).unwrap();
    }
    TrajectDb::verify_backup(&backup).unwrap();
    for ((dir, catalog, aad, kind, expected), records) in catalogs.iter().zip(&source) {
        let files = deltas(&backup.join(dir));
        let bytes = fs::read(backup.join(catalog)).unwrap();
        assert_eq!(is_aead_envelope(&bytes), tde);
        if checkpoint {
            assert!(
                files.is_empty(),
                "covered {kind} records were not reclaimed"
            );
            let plain = if tde {
                KeyRing::new(1, [67; 32]).decrypt(aad, &bytes).unwrap()
            } else {
                bytes
            };
            let doc = json::parse(std::str::from_utf8(&plain).unwrap()).unwrap();
            assert_eq!(
                doc.get("catalog_seq").unwrap().as_u64(),
                Some(latest(records))
            );
            let names = doc
                .get(kind)
                .unwrap()
                .as_array()
                .unwrap()
                .iter()
                .map(|row| row.get("name").unwrap().as_str().unwrap())
                .collect::<Vec<_>>();
            assert_eq!(names, *expected);
        } else {
            assert!(!files.is_empty());
            assert_eq!(&files, records, "missing or changed {kind} records");
            assert_eq!(bytes, fs::read(data.join(catalog)).unwrap());
        }
    }
    TrajectDb::restore_from_backup(&backup, &restored).unwrap();
    let restored_db = open(&restored);
    assert_eq!(restored_db.custom_tables().list_tables().unwrap(), tables);
    assert_eq!(restored_db.mv_catalog().list_mvs().unwrap(), views);
    assert_eq!(
        restored_db.query("SELECT id FROM kept_t").unwrap().rows[0][0].as_u64(),
        Some(7)
    );
    assert!(
        restored_db
            .custom_tables()
            .describe_table("kept_t")
            .unwrap()
            .columns
            .iter()
            .any(|c| c.name == "note")
    );
    let view_count = |db: &TrajectDb, name: &str| {
        let rows = db.mv_catalog().query_mv_rows(name).unwrap();
        assert_eq!(rows.len(), 1, "{name}");
        rows[0].values["n"].as_u64().unwrap()
    };
    assert_eq!(view_count(&restored_db, "kept_v"), 1);
    restored_db.query("RENAME TABLE kept_t TO final_t").unwrap();
    create_view(&restored_db, "later_v");
    // New DDL after restore continues each sequence past the restored records.
    for ((dir, ..), previous) in catalogs.iter().zip(&source) {
        assert!(latest(&deltas(&restored.join(dir))) > latest(previous));
    }
    restored_db.ingest_spans(vec![event()]).unwrap();
    drop(restored_db);
    let reopened = open(&restored);
    assert_eq!(count(&reopened, "final_t"), 1);
    assert_eq!(view_count(&reopened, "kept_v"), 2);
    assert_eq!(view_count(&reopened, "later_v"), 1);
    assert!(reopened.custom_tables().describe_table("kept_t").is_err());
    assert!(reopened.custom_tables().describe_table("old_t").is_err());
    assert!(
        reopened
            .custom_tables()
            .describe_table("dropped_t")
            .is_err()
    );
    assert_eq!(reopened.mv_catalog().list_mvs().unwrap().len(), 3);
    assert!(reopened.mv_catalog().get_mv("later_v").unwrap().is_some());
    assert!(reopened.mv_catalog().get_mv("dropped_v").unwrap().is_none());
}
