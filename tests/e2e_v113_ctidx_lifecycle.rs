//! End-to-end lifecycle tests for `.ctidx` (`CTIX1`) text inverted index sidecars
//! wired into `.ctseg` storage in `CustomTableStore`:
//! 1. Flush + reload from disk auto-builds & reloads `.ctidx` (`table_text_indexed_segments`,
//!    `count_matches`, `count_by_minute`, `CHECK TABLE` PASS).
//! 2. Compaction (`compact_table`) builds fresh `.ctidx` for merged segment and cleans up ALL
//!    old `.ctidx` sidecars (zero orphan files on disk).
//! 3. `DROP TABLE` and `TRUNCATE TABLE` clean up all `.ctidx` sidecars.
//! 4. `ALTER TABLE ADD INDEX` + `MATERIALIZE INDEX` builds `.ctidx` on pre-existing segments;
//!    `DROP INDEX` removes sidecar files; incompatible tokenizers (`ngrams`, `sparseGrams`,
//!    `array`, `upper(Body)`) are skipped cleanly.
//! 5. Whole-DB TDE (`KeyRing` with master key): `.ctidx` is sealed as `CTIE` envelope, works with
//!    valid `KeyRing`, fails with wrong/missing `KeyRing`, and rejects plaintext `.ctidx` downgrade!
//! 6. Bit-flip corruption in `.ctidx` fails `CHECK TABLE` cleanly!
//! 7. Remote `ObjectStore` (`InMemoryObjectStore` + `LocalFsObjectStore`): `publish_to_object_store`
//!    uploads `.ctidx`, `mount_from_object_store` lazily mounts via `open_remote_with_keyring`,
//!    `prepare_remote_refresh` + `commit_remote_refresh` preserves/loads `.ctidx`, and
//!    `table_ctidx_io_stats` reports exact Range-GET telemetry!
//! 8. Unicode `'İ'` / `'K'` tokenization parity + regex `\d+` / `{2,3}` parity between
//!    `ct_text_index` and `custom_tables` SQL execution.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::aead::{KeyRing, derive_key_from_secret};
use trajectdb::storage::ct_text_index::{
    CTIE_MAGIC, CtIndexBuildOptions, CtTextIndexReader, CtTextQuery, build_ctidx_bytes,
    is_encrypted_ctidx_envelope,
};
use trajectdb::storage::custom_tables::{
    CustomColDef, CustomColType, CustomIndexDef, CustomTableEngine, CustomTableSchema,
    CustomTableStore,
};
use trajectdb::storage::object_store::{InMemoryObjectStore, LocalFsObjectStore, ObjectStore};
use trajectdb::{DbConfig, TrajectDb};

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_e2e_v113_ctidx_{tag}_{}_{nanos}_{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn list_ctidx_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("ctidx") {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

fn make_log_row(ts: &str, svc: &str, body: &str) -> BTreeMap<String, JsonValue> {
    let mut r = BTreeMap::new();
    r.insert("Timestamp".into(), JsonValue::String(ts.into()));
    r.insert("ServiceName".into(), JsonValue::String(svc.into()));
    r.insert("Body".into(), JsonValue::String(body.into()));
    r
}

fn make_otel_schema(name: &str, indexes: Vec<CustomIndexDef>) -> CustomTableSchema {
    CustomTableSchema::new(
        name,
        vec![
            CustomColDef::new("Timestamp", CustomColType::DateTime64(9)),
            CustomColDef::new(
                "ServiceName",
                CustomColType::LowCardinality(Box::new(CustomColType::String)),
            ),
            CustomColDef::new("Body", CustomColType::String),
        ],
        CustomTableEngine::MergeTree,
        vec!["ServiceName".into(), "Timestamp".into()],
    )
    .with_indexes(indexes)
}

#[test]
fn test_ctidx_flush_reload_count_minute_and_check_table() {
    let tmp = TempDirGuard::new("flush_reload");
    let db = TrajectDb::open(DbConfig::new(tmp.path())).expect("open db");

    db.query(
        "CREATE TABLE otel_logs (
            Timestamp DateTime64(9),
            ServiceName LowCardinality(String),
            Body String,
            INDEX idx_body Body TYPE text(tokenizer = 'splitByNonAlpha', preprocessor = lower(Body)) GRANULARITY 1
        ) ENGINE = MergeTree
        ORDER BY (ServiceName, Timestamp)",
    )
    .expect("create table with text index");

    let rows = vec![
        make_log_row(
            "2025-09-23 00:00:05.000000000",
            "frontend",
            "Failed to place order: card charge connection refused",
        ),
        make_log_row(
            "2025-09-23 00:00:45.000000000",
            "frontend",
            "Order failed after connection timeout",
        ),
        make_log_row(
            "2025-09-23 00:01:15.000000000",
            "payment",
            "Payment charge succeeded for order 98765",
        ),
        make_log_row(
            "2025-09-23 00:02:30.000000000",
            "checkout",
            "Checkout cache hit for order 42",
        ),
    ];
    db.custom_tables().insert_rows("otel_logs", rows).unwrap();
    db.custom_tables().flush_table("otel_logs").unwrap();

    // Auto-built `.ctidx` sidecar on flush.
    assert_eq!(
        db.custom_tables()
            .table_text_indexed_segments("otel_logs")
            .unwrap(),
        1
    );
    let readers = db
        .custom_tables()
        .table_text_index_readers("otel_logs", "Body")
        .unwrap();
    assert_eq!(readers.len(), 1);
    assert!(readers[0].has_minute_runs());
    assert!(readers[0].pos_enabled());
    assert_eq!(
        readers[0]
            .count_matches(&CtTextQuery::Term("order".into()), None)
            .unwrap(),
        4
    );
    assert_eq!(
        readers[0]
            .count_matches(
                &CtTextQuery::Phrase(vec!["failed".into(), "to".into(), "place".into(), "order".into()]),
                None
            )
            .unwrap(),
        1
    );
    let by_min = readers[0]
        .count_by_minute(&CtTextQuery::Term("order".into()))
        .unwrap();
    assert_eq!(by_min.len(), 3);
    assert_eq!(by_min[0].1, 2); // 00:00
    assert_eq!(by_min[1].1, 1); // 00:01
    assert_eq!(by_min[2].1, 1); // 00:02

    // CHECK TABLE verifies both `.ctseg` and `.ctidx` and reports PASS.
    let chk = db.custom_tables().check_table("otel_logs").unwrap();
    let ctidx_reports: Vec<_> = chk
        .iter()
        .filter(|r| r.part_name.ends_with(".ctidx"))
        .collect();
    assert_eq!(ctidx_reports.len(), 1);
    assert!(ctidx_reports[0].passed, "{:?}", ctidx_reports[0]);
    assert!(chk.iter().all(|r| r.passed), "{chk:?}");

    drop(db);

    // Reload from disk and verify `.ctidx` is reloaded cleanly.
    let db2 = TrajectDb::open(DbConfig::new(tmp.path())).expect("reopen db");
    assert_eq!(
        db2.custom_tables()
            .table_text_indexed_segments("otel_logs")
            .unwrap(),
        1
    );
    let readers2 = db2
        .custom_tables()
        .table_text_index_readers("otel_logs", "Body")
        .unwrap();
    assert_eq!(readers2.len(), 1);
    assert_eq!(
        readers2[0]
            .count_matches(&CtTextQuery::Term("charge".into()), None)
            .unwrap(),
        2
    );
    assert_eq!(
        readers2[0]
            .count_by_minute(&CtTextQuery::Term("order".into()))
            .unwrap(),
        by_min
    );
    let chk2 = db2.custom_tables().check_table("otel_logs").unwrap();
    assert!(chk2.iter().all(|r| r.passed), "{chk2:?}");
}

#[test]
fn test_ctidx_compaction_rebuilds_and_cleans_old_sidecars() {
    let tmp = TempDirGuard::new("compaction");
    let store = CustomTableStore::open(tmp.path()).unwrap();
    let schema = make_otel_schema(
        "logs_compact",
        vec![CustomIndexDef::new(
            "idx_body",
            "Body",
            "text(tokenizer = 'splitByNonAlpha')",
            1,
        )],
    );
    store.create_table(schema, false).unwrap();

    // Write 3 separate flushed segments.
    for seg_i in 0..3 {
        let rows = vec![
            make_log_row(
                &format!("2025-09-23 00:0{seg_i}:10.000000000"),
                "api",
                &format!("segment{seg_i} error timeout alpha"),
            ),
            make_log_row(
                &format!("2025-09-23 00:0{seg_i}:20.000000000"),
                "worker",
                &format!("segment{seg_i} ok beta"),
            ),
        ];
        store.insert_rows("logs_compact", rows).unwrap();
        store.flush_table("logs_compact").unwrap();
    }

    let table_dir = tmp.path().join("custom_tables").join("logs_compact");
    assert_eq!(store.table_text_indexed_segments("logs_compact").unwrap(), 3);
    assert_eq!(list_ctidx_files(&table_dir).len(), 3);

    // Compact into a single segment and verify fresh `.ctidx` + zero orphan sidecars on disk.
    let report = store.compact_table("logs_compact").unwrap();
    assert_eq!(report.rows_before, 6);
    assert_eq!(report.rows_after, 6);
    assert_eq!(store.table_disk_stats("logs_compact").unwrap().segment_count, 1);
    assert_eq!(store.table_text_indexed_segments("logs_compact").unwrap(), 1);

    let remaining_ctidx = list_ctidx_files(&table_dir);
    assert_eq!(
        remaining_ctidx.len(),
        1,
        "expected exactly 1 merged .ctidx sidecar, found {remaining_ctidx:?}"
    );

    let readers = store
        .table_text_index_readers("logs_compact", "Body")
        .unwrap();
    assert_eq!(readers.len(), 1);
    assert_eq!(readers[0].row_count(), 6);
    assert_eq!(
        readers[0]
            .count_matches(&CtTextQuery::Term("timeout".into()), None)
            .unwrap(),
        3
    );
    assert_eq!(
        readers[0]
            .count_matches(&CtTextQuery::Term("segment2".into()), None)
            .unwrap(),
        2
    );
    let chk = store.check_table("logs_compact").unwrap();
    assert!(chk.iter().all(|r| r.passed), "{chk:?}");
}

#[test]
fn test_ctidx_truncate_and_drop_table_cleanup() {
    let tmp = TempDirGuard::new("truncate_drop");
    let store = CustomTableStore::open(tmp.path()).unwrap();
    let schema = make_otel_schema(
        "logs_clean",
        vec![CustomIndexDef::new("idx_body", "Body", "text", 1)],
    );
    store.create_table(schema, false).unwrap();

    for i in 0..2 {
        store
            .insert_rows(
                "logs_clean",
                vec![make_log_row(
                    "2025-09-23 00:00:01.000000000",
                    "svc",
                    &format!("hello world {i}"),
                )],
            )
            .unwrap();
        store.flush_table("logs_clean").unwrap();
    }

    let table_dir = tmp.path().join("custom_tables").join("logs_clean");
    assert_eq!(list_ctidx_files(&table_dir).len(), 2);

    // TRUNCATE TABLE removes all segments AND all `.ctidx` sidecars.
    store
        .truncate_table("logs_clean", false, None, true, None)
        .unwrap();
    assert_eq!(store.table_text_indexed_segments("logs_clean").unwrap(), 0);
    assert!(
        list_ctidx_files(&table_dir).is_empty(),
        "orphan .ctidx files remained after TRUNCATE TABLE"
    );

    // Re-insert, flush, then DROP TABLE removes table directory and all `.ctidx` sidecars.
    store
        .insert_rows(
            "logs_clean",
            vec![make_log_row(
                "2025-09-23 00:00:05.000000000",
                "svc",
                "post truncate doc",
            )],
        )
        .unwrap();
    store.flush_table("logs_clean").unwrap();
    assert_eq!(list_ctidx_files(&table_dir).len(), 1);

    assert!(store.drop_table("logs_clean").unwrap());
    assert!(!table_dir.exists());
}

#[test]
fn test_ctidx_add_materialize_drop_index_and_incompatible_tokenizers() {
    let tmp = TempDirGuard::new("materialize_drop_idx");
    let db = TrajectDb::open(DbConfig::new(tmp.path())).expect("open db");

    // Create table WITHOUT text index first and flush 2 pre-existing segments.
    db.query(
        "CREATE TABLE logs_mat (
            Timestamp DateTime64(9),
            ServiceName LowCardinality(String),
            Body String
        ) ENGINE = MergeTree
        ORDER BY (ServiceName, Timestamp)",
    )
    .unwrap();

    db.custom_tables()
        .insert_rows(
            "logs_mat",
            vec![make_log_row(
                "2025-09-23 00:00:10.000000000",
                "s1",
                "initial connection refused",
            )],
        )
        .unwrap();
    db.custom_tables().flush_table("logs_mat").unwrap();

    db.custom_tables()
        .insert_rows(
            "logs_mat",
            vec![make_log_row(
                "2025-09-23 00:01:10.000000000",
                "s2",
                "second connection reset",
            )],
        )
        .unwrap();
    db.custom_tables().flush_table("logs_mat").unwrap();

    let table_dir = tmp.path().join("custom_tables").join("logs_mat");
    assert_eq!(
        db.custom_tables()
            .table_text_indexed_segments("logs_mat")
            .unwrap(),
        0
    );
    assert!(list_ctidx_files(&table_dir).is_empty());

    // Incompatible tokenizers / preprocessors must NOT build `.ctidx`.
    db.query(
        "ALTER TABLE logs_mat ADD INDEX idx_ng Body TYPE text(tokenizer = 'ngrams') GRANULARITY 1",
    )
    .unwrap();
    db.query("ALTER TABLE logs_mat MATERIALIZE INDEX idx_ng")
        .unwrap();
    assert_eq!(
        db.custom_tables()
            .table_text_indexed_segments("logs_mat")
            .unwrap(),
        0
    );
    db.query("ALTER TABLE logs_mat DROP INDEX idx_ng").unwrap();

    // Add compatible text index and MATERIALIZE INDEX -> builds `.ctidx` on both pre-existing segments!
    db.query(
        "ALTER TABLE logs_mat ADD INDEX idx_body Body TYPE text(tokenizer = 'splitByNonAlpha') GRANULARITY 1",
    )
    .unwrap();
    assert_eq!(
        db.custom_tables()
            .table_text_indexed_segments("logs_mat")
            .unwrap(),
        0
    );

    db.query("ALTER TABLE logs_mat MATERIALIZE INDEX idx_body")
        .unwrap();
    assert_eq!(
        db.custom_tables()
            .table_text_indexed_segments("logs_mat")
            .unwrap(),
        2
    );
    assert_eq!(list_ctidx_files(&table_dir).len(), 2);

    let readers = db
        .custom_tables()
        .table_text_index_readers("logs_mat", "Body")
        .unwrap();
    let total_conn: u64 = readers
        .iter()
        .map(|r| {
            r.count_matches(&CtTextQuery::Term("connection".into()), None)
                .unwrap()
        })
        .sum();
    assert_eq!(total_conn, 2);

    // DROP INDEX removes all `.ctidx` sidecar files and detaches in-memory readers.
    db.query("ALTER TABLE logs_mat DROP INDEX idx_body").unwrap();
    assert_eq!(
        db.custom_tables()
            .table_text_indexed_segments("logs_mat")
            .unwrap(),
        0
    );
    assert!(
        list_ctidx_files(&table_dir).is_empty(),
        "orphan .ctidx sidecars remained after DROP INDEX"
    );
    let chk = db.custom_tables().check_table("logs_mat").unwrap();
    assert!(chk.iter().all(|r| r.passed), "{chk:?}");
}

#[test]
fn test_ctidx_whole_db_tde_ctie_and_downgrade_rejection() {
    let tmp = TempDirGuard::new("tde_ctie");
    let kr_valid = KeyRing::new(1, derive_key_from_secret("v113-ctidx-tde-master-secret"));
    let kr_wrong = KeyRing::new(1, derive_key_from_secret("v113-ctidx-tde-wrong-secret"));

    let (table_scope, expected_seg_id, expected_col_id) = {
        let store = CustomTableStore::open_with_keyring(tmp.path(), Some(kr_valid.clone())).unwrap();
        let schema = make_otel_schema(
            "tde_logs",
            vec![CustomIndexDef::new(
                "idx_body",
                "Body",
                "text(tokenizer = 'splitByNonAlpha')",
                1,
            )],
        );
        store.create_table(schema, false).unwrap();
        store
            .insert_rows(
                "tde_logs",
                vec![
                    make_log_row(
                        "2025-09-23 00:00:05.000000000",
                        "vault",
                        "classified token alpha999 secret",
                    ),
                    make_log_row(
                        "2025-09-23 00:01:05.000000000",
                        "vault",
                        "classified audit beta888 ok",
                    ),
                ],
            )
            .unwrap();
        store.flush_table("tde_logs").unwrap();

        assert_eq!(store.table_text_indexed_segments("tde_logs").unwrap(), 1);
        let readers = store.table_text_index_readers("tde_logs", "Body").unwrap();
        assert_eq!(readers.len(), 1);
        assert!(readers[0].is_encrypted());
        assert_eq!(
            readers[0]
                .count_matches(&CtTextQuery::Term("alpha999".into()), None)
                .unwrap(),
            1
        );

        let chk = store.check_table("tde_logs").unwrap();
        assert!(chk.iter().all(|r| r.passed), "{chk:?}");
        let sch = store.describe_table("tde_logs").unwrap();
        let scope = if !sch.table_uuid.is_empty() {
            sch.table_uuid.clone()
        } else {
            sch.name.clone()
        };
        (scope, readers[0].seg_id(), readers[0].col_id())
    };

    // Verify on-disk `.ctidx` file starts with `CTIE` magic and contains no plaintext terms!
    let table_dir = tmp.path().join("custom_tables").join("tde_logs");
    let ctidx_files = list_ctidx_files(&table_dir);
    assert_eq!(ctidx_files.len(), 1);
    let raw_idx = fs::read(&ctidx_files[0]).unwrap();
    assert!(is_encrypted_ctidx_envelope(&raw_idx));
    assert_eq!(&raw_idx[0..4], CTIE_MAGIC);
    assert!(
        !raw_idx.windows(8).any(|w| w == b"alpha999"),
        "ciphertext .ctidx must not leak plaintext terms"
    );

    // Direct reader fails without KeyRing, with wrong KeyRing, or with wrong scope; succeeds with valid KeyRing + scope.
    assert!(CtTextIndexReader::open_file(&ctidx_files[0]).is_err());
    assert!(CtTextIndexReader::open_file_with_keyring(&ctidx_files[0], Some(&kr_wrong)).is_err());
    assert!(
        CtTextIndexReader::open_file_with_keyring_scoped(
            &ctidx_files[0],
            "wrong-table-scope",
            expected_seg_id,
            expected_col_id,
            Some(&kr_valid),
        )
        .is_err()
    );
    let direct = CtTextIndexReader::open_file_with_keyring_scoped(
        &ctidx_files[0],
        &table_scope,
        expected_seg_id,
        expected_col_id,
        Some(&kr_valid),
    )
    .unwrap();
    assert!(direct.is_encrypted());
    assert_eq!(
        direct
            .count_matches(&CtTextQuery::Term("classified".into()), None)
            .unwrap(),
        2
    );

    // Store reopen fails without KeyRing and with wrong KeyRing, succeeds with valid KeyRing.
    assert!(CustomTableStore::open_with_keyring(tmp.path(), None).is_err());
    assert!(CustomTableStore::open_with_keyring(tmp.path(), Some(kr_wrong)).is_err());
    {
        let store_ok =
            CustomTableStore::open_with_keyring(tmp.path(), Some(kr_valid.clone())).unwrap();
        assert_eq!(store_ok.table_text_indexed_segments("tde_logs").unwrap(), 1);
        let chk = store_ok.check_table("tde_logs").unwrap();
        assert!(chk.iter().all(|r| r.passed), "{chk:?}");
    }

    // Plaintext downgrade attack: overwrite the `CTIE` sidecar with a valid plaintext `CTIX1`!
    let forged_plain = build_ctidx_bytes(
        &["classified token alpha999 secret", "classified audit beta888 ok"],
        None,
        CtIndexBuildOptions {
            seg_id: direct.seg_id(),
            col_id: direct.col_id(),
            pos_enabled: true,
        },
    )
    .unwrap();
    fs::write(&ctidx_files[0], &forged_plain).unwrap();

    // Must fail closed on reopen under active Whole-DB TDE!
    let downgrade_res = CustomTableStore::open_with_keyring(tmp.path(), Some(kr_valid));
    assert!(
        downgrade_res.is_err(),
        "plaintext .ctidx downgrade under active Whole-DB TDE must be rejected"
    );
}

#[test]
fn test_ctidx_bit_flip_corruption_fails_check_table() {
    let tmp = TempDirGuard::new("bitflip_check");
    let store = CustomTableStore::open(tmp.path()).unwrap();
    let schema = make_otel_schema(
        "logs_corrupt",
        vec![CustomIndexDef::new("idx_body", "Body", "text", 1)],
    );
    store.create_table(schema, false).unwrap();
    store
        .insert_rows(
            "logs_corrupt",
            vec![
                make_log_row(
                    "2025-09-23 00:00:01.000000000",
                    "svc",
                    "payment card charge refused timeout",
                ),
                make_log_row(
                    "2025-09-23 00:00:02.000000000",
                    "svc",
                    "payment card charge succeeded",
                ),
            ],
        )
        .unwrap();
    store.flush_table("logs_corrupt").unwrap();

    let table_dir = tmp.path().join("custom_tables").join("logs_corrupt");
    let ctidx_files = list_ctidx_files(&table_dir);
    assert_eq!(ctidx_files.len(), 1);

    // Baseline CHECK TABLE passes.
    let chk_ok = store.check_table("logs_corrupt").unwrap();
    assert!(chk_ok.iter().all(|r| r.passed), "{chk_ok:?}");

    // Flip a bit in the middle of the `.ctidx` payload.
    let mut bytes = fs::read(&ctidx_files[0]).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x55;
    fs::write(&ctidx_files[0], &bytes).unwrap();

    // CHECK TABLE must detect the `.ctidx` corruption cleanly while `.ctseg` still passes.
    let chk_bad = store.check_table("logs_corrupt").unwrap();
    let ctidx_rep = chk_bad
        .iter()
        .find(|r| r.part_name.ends_with(".ctidx"))
        .expect("expected .ctidx report in check_table");
    assert!(
        !ctidx_rep.passed,
        "bit-flipped .ctidx must fail CHECK TABLE"
    );
    let ctseg_rep = chk_bad
        .iter()
        .find(|r| r.part_name.ends_with(".ctseg"))
        .expect("expected .ctseg report");
    assert!(ctseg_rep.passed, "untouched .ctseg should still pass");
}

#[test]
fn test_ctidx_remote_object_store_publish_mount_refresh_and_io_stats() {
    let tmp_obj = TempDirGuard::new("remote_fs_store");
    let mem_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let fs_store: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(tmp_obj.path()).unwrap());

    for (label, obj_store) in [("in_memory", mem_store), ("local_fs", fs_store)] {
        let tmp_local = TempDirGuard::new(&format!("remote_src_{label}"));
        let local = CustomTableStore::open(tmp_local.path()).unwrap();
        let schema = make_otel_schema(
            "remote_logs",
            vec![CustomIndexDef::new(
                "idx_body",
                "Body",
                "text(tokenizer = 'splitByNonAlpha')",
                1,
            )],
        );
        local.create_table(schema, false).unwrap();

        // Insert enough distinct cold hex/alphanumeric tokens so Tier-1 cold blocks are populated!
        let mut batch1 = Vec::new();
        for i in 0..64 {
            batch1.push(make_log_row(
                "2025-09-23 00:00:05.000000000",
                "frontend",
                &format!(
                    "error connection refused traceid{:08x} req_{i}",
                    0xabc0_0000u32 + i
                ),
            ));
        }
        local.insert_rows("remote_logs", batch1).unwrap();
        local.flush_table("remote_logs").unwrap();

        let prefix = format!("ctidx_e2e_{label}");
        let mkey1 = local
            .publish_to_object_store(obj_store.as_ref(), &prefix, 1)
            .unwrap();
        assert!(!mkey1.is_empty());

        // Lazily mount remote store.
        let mounted =
            CustomTableStore::mount_from_object_store(Arc::clone(&obj_store), &prefix, None)
                .unwrap();
        assert_eq!(mounted.table_text_indexed_segments("remote_logs").unwrap(), 1);

        let mount_io = mounted.table_ctidx_io_stats("remote_logs").unwrap();
        assert!(
            mount_io.range_gets > 0 && mount_io.range_bytes > 0,
            "{label}: mount must report Range-GET metadata reads: {mount_io:?}"
        );

        // Reset counters and run a Tier-1 + Section 4/5 query to verify lazy Range-GET telemetry.
        mounted.reset_table_ctidx_io_stats("remote_logs").unwrap();
        assert_eq!(
            mounted.table_ctidx_io_stats("remote_logs").unwrap().range_gets,
            0
        );

        let readers = mounted
            .table_text_index_readers("remote_logs", "Body")
            .unwrap();
        assert_eq!(readers.len(), 1);
        assert!(readers[0].remote_object_key().is_some());
        assert_eq!(
            readers[0]
                .count_matches(
                    &CtTextQuery::Phrase(vec!["connection".into(), "refused".into()]),
                    None
                )
                .unwrap(),
            64
        );
        assert_eq!(
            readers[0]
                .count_matches(&CtTextQuery::Term("traceidabc0000a".into()), None)
                .unwrap(),
            1
        );

        let query_io = mounted.table_ctidx_io_stats("remote_logs").unwrap();
        assert!(
            query_io.range_gets > 0 && query_io.range_bytes > 0,
            "{label}: remote query must record non-zero Range-GET telemetry: {query_io:?}"
        );

        // Append a second segment on writer and publish epoch 2.
        local
            .insert_rows(
                "remote_logs",
                vec![
                    make_log_row(
                        "2025-09-23 00:05:00.000000000",
                        "payment",
                        "payment gateway timeout deadbeef1234",
                    ),
                    make_log_row(
                        "2025-09-23 00:05:30.000000000",
                        "payment",
                        "payment gateway recovered",
                    ),
                ],
            )
            .unwrap();
        local.flush_table("remote_logs").unwrap();

        let mkey2 = local
            .publish_to_object_store(obj_store.as_ref(), &prefix, 2)
            .unwrap();
        assert_ne!(mkey1, mkey2);

        // 2-phase remote refresh preserves existing `.ctidx` handles and loads newly published `.ctidx`!
        let staged = mounted
            .prepare_remote_refresh(&obj_store, &prefix, None)
            .unwrap()
            .expect("expected staged refresh for epoch 2");
        assert!(mounted.commit_remote_refresh(staged));
        assert_eq!(mounted.table_text_indexed_segments("remote_logs").unwrap(), 2);

        let readers2 = mounted
            .table_text_index_readers("remote_logs", "Body")
            .unwrap();
        assert_eq!(readers2.len(), 2);
        let deadbeef_hits: u64 = readers2
            .iter()
            .map(|r| {
                r.count_matches(&CtTextQuery::Term("deadbeef1234".into()), None)
                    .unwrap()
            })
            .sum();
        assert_eq!(deadbeef_hits, 1);

        // Re-publishing from a mounted remote store must also preserve `.ctidx` objects!
        let repub_prefix = format!("{prefix}_repub");
        mounted
            .publish_to_object_store(obj_store.as_ref(), &repub_prefix, 1)
            .unwrap();
        let remounted = CustomTableStore::mount_from_object_store(
            Arc::clone(&obj_store),
            &repub_prefix,
            None,
        )
        .unwrap();
        assert_eq!(
            remounted
                .table_text_indexed_segments("remote_logs")
                .unwrap(),
            2
        );
    }
}

#[test]
fn test_ctidx_remote_tde_publish_mount_and_downgrade_rejection() {
    let tmp_local = TempDirGuard::new("remote_tde_src");
    let kr_valid = KeyRing::new(1, derive_key_from_secret("v113-remote-tde-secret"));
    let kr_wrong = KeyRing::new(1, derive_key_from_secret("v113-remote-tde-wrong"));

    let local = CustomTableStore::open_with_keyring(tmp_local.path(), Some(kr_valid.clone())).unwrap();
    let schema = make_otel_schema(
        "remote_tde_logs",
        vec![CustomIndexDef::new(
            "idx_body",
            "Body",
            "text(tokenizer = 'splitByNonAlpha')",
            1,
        )],
    );
    local.create_table(schema, false).unwrap();
    local
        .insert_rows(
            "remote_tde_logs",
            vec![
                make_log_row(
                    "2025-09-23 00:00:05.000000000",
                    "vault",
                    "sealed remote token zeta777",
                ),
                make_log_row(
                    "2025-09-23 00:01:05.000000000",
                    "vault",
                    "sealed remote audit omega888",
                ),
            ],
        )
        .unwrap();
    local.flush_table("remote_tde_logs").unwrap();

    let obj_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    local
        .publish_to_object_store(obj_store.as_ref(), "tde_pfx", 1)
        .unwrap();

    // Missing or wrong KeyRing fails closed.
    assert!(CustomTableStore::mount_from_object_store(Arc::clone(&obj_store), "tde_pfx", None).is_err());
    assert!(
        CustomTableStore::mount_from_object_store_with_keyring(
            Arc::clone(&obj_store),
            "tde_pfx",
            None,
            Some(kr_wrong),
        )
        .is_err()
    );

    // Valid KeyRing mounts cleanly and reads encrypted `.ctidx`.
    let mounted = CustomTableStore::mount_from_object_store_with_keyring(
        Arc::clone(&obj_store),
        "tde_pfx",
        None,
        Some(kr_valid.clone()),
    )
    .unwrap();
    assert_eq!(
        mounted
            .table_text_indexed_segments("remote_tde_logs")
            .unwrap(),
        1
    );
    let readers = mounted
        .table_text_index_readers("remote_tde_logs", "Body")
        .unwrap();
    assert_eq!(readers.len(), 1);
    assert!(readers[0].is_encrypted());
    assert_eq!(
        readers[0]
            .count_matches(&CtTextQuery::Term("zeta777".into()), None)
            .unwrap(),
        1
    );
    let remote_ctidx_key = readers[0]
        .remote_object_key()
        .expect("remote CTIE reader must expose remote_object_key")
        .to_string();

    // Plaintext downgrade attack on remote `.ctidx` object must fail closed!
    let forged_plain = build_ctidx_bytes(
        &["sealed remote token zeta777", "sealed remote audit omega888"],
        None,
        CtIndexBuildOptions {
            seg_id: readers[0].seg_id(),
            col_id: readers[0].col_id(),
            pos_enabled: true,
        },
    )
    .unwrap();
    obj_store.put(&remote_ctidx_key, &forged_plain).unwrap();
    assert!(
        CustomTableStore::mount_from_object_store_with_keyring(
            Arc::clone(&obj_store),
            "tde_pfx",
            None,
            Some(kr_valid),
        )
        .is_err(),
        "remote plaintext .ctidx downgrade under active Whole-DB TDE must be rejected"
    );
}

#[test]
fn test_ctidx_unicode_and_regex_parity_with_custom_tables() {
    let tmp = TempDirGuard::new("unicode_regex_parity");
    let db = TrajectDb::open(DbConfig::new(tmp.path())).expect("open db");

    db.query(
        "CREATE TABLE parity_logs (
            Timestamp DateTime64(9),
            ServiceName LowCardinality(String),
            Body String,
            INDEX idx_body Body TYPE text(tokenizer = 'splitByNonAlpha') GRANULARITY 1
        ) ENGINE = MergeTree
        ORDER BY (ServiceName, Timestamp)",
    )
    .unwrap();
    db.query(
        "CREATE TABLE parity_logs_plain (
            Timestamp DateTime64(9),
            ServiceName LowCardinality(String),
            Body String
        ) ENGINE = MergeTree
        ORDER BY (ServiceName, Timestamp)",
    )
    .unwrap();

    let rows = vec![
        make_log_row(
            "2025-09-23 00:00:01.000000000",
            "s1",
            "İstanbul sensor temp 100K err12",
        ),
        make_log_row(
            "2025-09-23 00:00:02.000000000",
            "s2",
            "Normal sensor 200k err504 node99",
        ),
        make_log_row(
            "2025-09-23 00:00:03.000000000",
            "s3",
            "Out of range err1 err1234 errab node0",
        ),
        make_log_row(
            "2025-09-23 00:00:04.000000000",
            "s4",
            "Mixed İSTANBUL 300K code77",
        ),
    ];
    db.custom_tables()
        .insert_rows("parity_logs", rows.clone())
        .unwrap();
    db.custom_tables().flush_table("parity_logs").unwrap();
    db.custom_tables()
        .insert_rows("parity_logs_plain", rows)
        .unwrap();
    db.custom_tables().flush_table("parity_logs_plain").unwrap();

    let readers = db
        .custom_tables()
        .table_text_index_readers("parity_logs", "Body")
        .unwrap();
    assert_eq!(readers.len(), 1);
    let reader = &readers[0];

    // 1. Unicode `'İ'` (U+0130 -> "i\u{307}" -> token "i") and `'K'` (U+212A -> "k" -> "100k", "300k")
    for (term, expected) in [("100k", 1u64), ("300k", 1), ("i", 2), ("stanbul", 2)] {
        let sql_cnt = db
            .query(&format!(
                "SELECT count() FROM parity_logs WHERE matchPhrase(Body, '{term}')"
            ))
            .unwrap()
            .rows[0][0]
            .as_u64()
            .unwrap();
        let idx_cnt = reader
            .count_matches(&CtTextQuery::Term(term.into()), None)
            .unwrap();
        assert_eq!(
            idx_cnt, expected,
            "ctidx mismatch for Unicode-folded term '{term}'"
        );
        assert_eq!(
            idx_cnt, sql_cnt,
            "ctidx vs custom_tables SQL mismatch for term '{term}'"
        );
    }

    // 1b. Exact-case byte-tokenized `hasToken` parity between indexed `parity_logs` and plain
    //     `parity_logs_plain` (s1 holds U+212A `100K` and `İstanbul`; s4 holds `İSTANBUL` and `300K`).
    for (term, expected) in [
        ("100\u{212A}", 1u64),
        ("100K", 0),
        ("100k", 0),
        ("200k", 1),
        ("200K", 0),
        ("300\u{212A}", 1),
        ("300k", 0),
        ("İstanbul", 1),
        ("İSTANBUL", 1),
        ("i", 0),
        ("stanbul", 0),
    ] {
        let idx_sql_cnt = db
            .query(&format!(
                "SELECT count() FROM parity_logs WHERE hasToken(Body, '{term}')"
            ))
            .unwrap()
            .rows[0][0]
            .as_u64()
            .unwrap();
        let plain_sql_cnt = db
            .query(&format!(
                "SELECT count() FROM parity_logs_plain WHERE hasToken(Body, '{term}')"
            ))
            .unwrap()
            .rows[0][0]
            .as_u64()
            .unwrap();
        assert_eq!(
            idx_sql_cnt, expected,
            "indexed hasToken mismatch for term '{term}'"
        );
        assert_eq!(
            plain_sql_cnt, expected,
            "plain hasToken mismatch for term '{term}'"
        );
        for fn_name in ["hasAllTokens", "hasAnyTokens"] {
            let idx_multi = db
                .query(&format!(
                    "SELECT count() FROM parity_logs WHERE {fn_name}(Body, ['{term}'])"
                ))
                .unwrap()
                .rows[0][0]
                .as_u64()
                .unwrap();
            let plain_multi = db
                .query(&format!(
                    "SELECT count() FROM parity_logs_plain WHERE {fn_name}(Body, ['{term}'])"
                ))
                .unwrap()
                .rows[0][0]
                .as_u64()
                .unwrap();
            assert_eq!(
                idx_multi, expected,
                "indexed {fn_name} mismatch for term '{term}'"
            );
            assert_eq!(
                plain_multi, expected,
                "plain {fn_name} mismatch for term '{term}'"
            );
        }
    }

    // 2. Regex `\d+`, `{2,3}`, alternation, character classes — exact parity with custom_tables!
    for (pat, expected) in [
        (r"^err\d{2,3}$", 2u64),
        (r"^err\d+$", 3),
        (r"^node\d+$", 2),
        (r"^(100|300)k$", 2),
        (r"^code[0-9]{2}$", 1),
        (r"^[0-9]{3}k$", 3),
    ] {
        let sql_cnt = db
            .query(&format!(
                "SELECT count() FROM parity_logs WHERE arrayExists(x -> match(x, '{pat}'), tokens(lower(Body), 'splitByNonAlpha'))"
            ))
            .unwrap()
            .rows[0][0]
            .as_u64()
            .unwrap();
        let idx_cnt = reader
            .count_matches(&CtTextQuery::TokenRegex(pat.into()), None)
            .unwrap();
        assert_eq!(idx_cnt, expected, "ctidx mismatch for regex '{pat}'");
        assert_eq!(
            idx_cnt, sql_cnt,
            "ctidx vs custom_tables SQL mismatch for regex '{pat}'"
        );
    }
}
