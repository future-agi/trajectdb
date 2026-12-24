//! Standalone regression suite (public APIs that predate the fix):
//! 1. Exact repro: `insert_rows` (10 memtable/WAL rows) -> `ingest_columnar_segment_no_wal`
//!    (10,000 rows) -> `std::mem::forget(store)` crash -> reopen -> asserts all 10,010 rows and
//!    every pre-inserted key survive.
//! 2. True mid-flight crash snapshots: 4 concurrent writer threads interleave `insert_rows` and
//!    `ingest_columnar_segment_no_wal`; while writers are actively running, the test snapshots
//!    the live data directory at seeded-random moments (logging the seed), opens each snapshot,
//!    and asserts every row acked before the snapshot started is present exactly once!
//! 3. Sibling repro (`ingest_ndjson_json_column_no_wal`): `insert_rows` (10 rows) ->
//!    `ingest_ndjson_json_column_no_wal` (100 JSON lines) -> `std::mem::forget(store)` -> reopen
//!    -> asserts all 110 rows survive.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::JsonValue;
use trajectdb::storage::custom_tables::{
    BulkColumnInput, CustomColDef, CustomColType, CustomTableEngine, CustomTableSchema,
    CustomTableStore,
};

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("{prefix}_{}_{nanos}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_row(k: i64) -> BTreeMap<String, JsonValue> {
    let mut m = BTreeMap::new();
    m.insert("k".into(), JsonValue::Int(k));
    m
}

fn make_schema() -> CustomTableSchema {
    CustomTableSchema::new(
        "t",
        vec![CustomColDef::new("k", CustomColType::Int64)],
        CustomTableEngine::MergeTree,
        vec!["k".into()],
    )
}

/// Take a crash-order-consistent snapshot of a live `CustomTableStore` directory while writers
/// are actively running: copies `.wal` FIRST (preserving every WAL frame not yet flushed before
/// the snapshot), THEN `catalog.json` + `manifest.json`, THEN immutable `.ctseg` segment files
/// (skipping in-flight `.tmp` files). This prevents impossible reverse-order cross-file tears
/// while faithfully capturing real mid-flight crash states.
fn snapshot_live_custom_table_dir(src: &Path, dst: &Path, table: &str) {
    let src_ct = src.join("custom_tables");
    let dst_ct = dst.join("custom_tables");
    let src_tbl = src_ct.join(table);
    let dst_tbl = dst_ct.join(table);
    fs::create_dir_all(&dst_tbl).unwrap();

    // 1. Copy WAL first so any row acked prior to the snapshot is captured either in WAL or in
    //    the already-committed manifest+segment.
    let wal_src = src_ct.join(format!("{table}.wal"));
    if let Ok(bytes) = fs::read(&wal_src) {
        fs::write(dst_ct.join(format!("{table}.wal")), bytes).unwrap();
    }

    // 2. Copy catalog.json and table manifest.json (atomically renamed by writers).
    if let Ok(bytes) = fs::read(src_ct.join("catalog.json")) {
        fs::write(dst_ct.join("catalog.json"), bytes).unwrap();
    }
    if let Ok(bytes) = fs::read(src_tbl.join("manifest.json")) {
        fs::write(dst_tbl.join("manifest.json"), bytes).unwrap();
    }

    // 3. Copy all immutable `.ctseg` (and sidecar) files present after manifest.json was copied.
    if let Ok(rd) = fs::read_dir(&src_tbl) {
        for entry in rd.flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let name = entry.file_name();
            let name_s = name.to_string_lossy();
            if name_s == "manifest.json" || name_s.ends_with(".tmp") || name_s.contains(".tmp.") {
                continue;
            }
            if let Ok(bytes) = fs::read(&p) {
                fs::write(dst_tbl.join(&name), bytes).unwrap();
            }
        }
    }
}

#[test]
fn ingest_columnar_segment_no_wal_preserves_memtable_rows_across_crash() {
    let tmp = TempDirGuard::new("tdb_repro");
    let dir = tmp.0.clone();

    let store = CustomTableStore::open(&dir).unwrap();
    store.create_table(make_schema(), false).unwrap();

    // 1. Insert 10 rows into WAL + memtable (well below auto-flush threshold)
    let mem_rows: Vec<_> = (1_000_000..1_000_010i64).map(make_row).collect();
    assert_eq!(store.insert_rows("t", mem_rows).unwrap(), 10);

    // 2. Bulk ingest 10,000 rows via `ingest_columnar_segment_no_wal`
    let bulk_vals: Vec<i64> = (0..10_000i64).collect();
    store
        .ingest_columnar_segment_no_wal(
            "t",
            bulk_vals.len(),
            vec![(
                "k".into(),
                BulkColumnInput::Int64 {
                    values: bulk_vals,
                    null_bm: None,
                },
            )],
        )
        .unwrap();

    // 3. Simulate sudden crash without running Drop!
    std::mem::forget(store);

    // 4. Reopen and verify ALL 10,010 acked rows survived exactly once!
    let reopened = CustomTableStore::open(&dir).unwrap();
    let rows = reopened.scan_rows("t", false).unwrap();
    assert_eq!(
        rows.len(),
        10_010,
        "crash after ingest_columnar_segment_no_wal must NOT lose pre-existing memtable/WAL rows"
    );

    let keys: HashSet<i64> = rows
        .iter()
        .map(|r| r.get("k").and_then(|v| v.as_i64()).unwrap())
        .collect();
    assert_eq!(keys.len(), 10_010, "duplicate keys detected after recovery");
    for k in 1_000_000..1_000_010i64 {
        assert!(keys.contains(&k), "missing acked memtable key k={k}");
    }
    for k in 0..10_000i64 {
        assert!(keys.contains(&k), "missing bulk key k={k}");
    }
}

#[test]
fn concurrent_randomized_interleaving_and_crash_recovery() {
    let seed: u64 = std::env::var("INGEST_CRASH_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos() as u64
                ^ ((std::process::id() as u64) << 32)
        });
    println!("INGEST_CRASH_SEED={seed}");

    let tmp = TempDirGuard::new("tdb_midflight");
    let dir = tmp.0.join("live");
    fs::create_dir_all(&dir).unwrap();

    let store = Arc::new(CustomTableStore::open(&dir).unwrap());
    store.create_table(make_schema(), false).unwrap();

    let acked_keys: Arc<Mutex<HashSet<i64>>> = Arc::new(Mutex::new(HashSet::new()));
    let completed_ops = Arc::new(AtomicUsize::new(0));
    const TOTAL_WRITER_OPS: usize = 4 * 24;

    // Spawn 4 concurrent writer threads interleaving `insert_rows` and `ingest_columnar_segment_no_wal`
    let mut handles = Vec::new();
    for tid in 0..4u64 {
        let st = Arc::clone(&store);
        let ack = Arc::clone(&acked_keys);
        let ops = Arc::clone(&completed_ops);
        let base = (tid as i64) * 1_000_000;
        handles.push(thread::spawn(move || {
            let mut rng = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add((tid + 1).wrapping_mul(1442695040888963407));
            let mut local_off = 0i64;
            for _step in 0..24 {
                rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
                let do_bulk = (rng >> 33) % 2 == 0;
                if do_bulk {
                    let cnt = 20 + ((rng >> 40) % 40) as usize;
                    let vals: Vec<i64> = (0..cnt as i64).map(|i| base + local_off + i).collect();
                    local_off += cnt as i64;
                    st.ingest_columnar_segment_no_wal(
                        "t",
                        cnt,
                        vec![(
                            "k".into(),
                            BulkColumnInput::Int64 {
                                values: vals.clone(),
                                null_bm: None,
                            },
                        )],
                    )
                    .unwrap();
                    let mut g = ack.lock().unwrap();
                    for v in vals {
                        assert!(g.insert(v), "test bug: duplicate generated key {v}");
                    }
                } else {
                    let cnt = 2 + ((rng >> 40) % 10) as usize;
                    let vals: Vec<i64> = (0..cnt as i64).map(|i| base + local_off + i).collect();
                    local_off += cnt as i64;
                    let rows: Vec<_> = vals.iter().map(|&k| make_row(k)).collect();
                    assert_eq!(st.insert_rows("t", rows).unwrap(), cnt);
                    let mut g = ack.lock().unwrap();
                    for v in vals {
                        assert!(g.insert(v), "test bug: duplicate generated key {v}");
                    }
                }
                ops.fetch_add(1, Ordering::AcqRel);
                // Small jitter so mid-flight snapshots interleave at different points in execution
                if (rng >> 50) % 3 == 0 {
                    thread::sleep(Duration::from_millis(1));
                }
            }
        }));
    }

    // Snapshot the live data dir at 6 seeded-random moments WHILE writers are actively running!
    let mut snap_rng = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(7);
    let mut midflight_snapshots = 0usize;
    for snap_idx in 0..6usize {
        snap_rng = snap_rng.wrapping_mul(6364136223846793005).wrapping_add(1);
        let delay_ms = 1 + ((snap_rng >> 40) % 6);
        thread::sleep(Duration::from_millis(delay_ms));

        // Capture every key already ACKed BEFORE the snapshot copy begins, alongside the real
        // writer progress counter and thread liveness so mid-flight overlap is provable.
        let must_exist: HashSet<i64> = acked_keys.lock().unwrap().clone();
        let ops_before = completed_ops.load(Ordering::Acquire);
        let still_running = !must_exist.is_empty()
            && ops_before < TOTAL_WRITER_OPS
            && handles.iter().any(|h| !h.is_finished());
        let snap_dir = tmp.0.join(format!("snap_{snap_idx}"));
        snapshot_live_custom_table_dir(&dir, &snap_dir, "t");
        println!(
            "seed={seed} snap={snap_idx} completed_ops={ops_before}/{TOTAL_WRITER_OPS} must_exist={} still_running={still_running}",
            must_exist.len()
        );
        if still_running {
            midflight_snapshots += 1;
        }

        let recovered_store = CustomTableStore::open(&snap_dir).unwrap_or_else(|e| {
            panic!("seed={seed} snap={snap_idx}: failed to open mid-flight crash snapshot: {e}")
        });
        let rows = recovered_store.scan_rows("t", false).unwrap();
        let mut counts: BTreeMap<i64, usize> = BTreeMap::new();
        for r in &rows {
            let k = r.get("k").and_then(|v| v.as_i64()).unwrap();
            *counts.entry(k).or_insert(0) += 1;
        }
        // Assert zero duplicates across all recovered rows
        for (&k, &c) in &counts {
            assert_eq!(
                c, 1,
                "seed={seed} snap={snap_idx}: duplicate key k={k} (count={c}) in crash snapshot"
            );
        }
        // Assert EVERY row acked before the snapshot started is present!
        for k in &must_exist {
            assert!(
                counts.contains_key(k),
                "seed={seed} snap={snap_idx}: lost acked row k={k} in mid-flight crash snapshot (recovered={}, must_exist={})",
                counts.len(),
                must_exist.len()
            );
        }
    }

    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(completed_ops.load(Ordering::Acquire), TOTAL_WRITER_OPS);
    assert!(
        midflight_snapshots >= 1,
        "seed={seed}: expected at least 1 snapshot with 0 < completed_ops < {TOTAL_WRITER_OPS} while writers were running"
    );

    // Final crash check via mem::forget + full reopen asserting exact equality with all acked keys
    let all_acked: HashSet<i64> = acked_keys.lock().unwrap().clone();
    std::mem::forget(store);
    let final_store = CustomTableStore::open(&dir).unwrap();
    let final_rows = final_store.scan_rows("t", false).unwrap();
    assert_eq!(
        final_rows.len(),
        all_acked.len(),
        "seed={seed}: final crash recovery row count mismatch (got {}, expected {})",
        final_rows.len(),
        all_acked.len()
    );
    let final_keys: HashSet<i64> = final_rows
        .iter()
        .map(|r| r.get("k").and_then(|v| v.as_i64()).unwrap())
        .collect();
    assert_eq!(final_keys, all_acked, "seed={seed}: final key set mismatch");
}

#[test]
fn ingest_ndjson_json_column_no_wal_preserves_memtable_rows_across_crash() {
    let tmp = TempDirGuard::new("tdb_ndjson_sibling");
    let dir = tmp.0.clone();

    let schema = CustomTableSchema::new(
        "t_json",
        vec![CustomColDef::new("doc", CustomColType::Json)],
        CustomTableEngine::MergeTree,
        vec![], // empty ORDER BY as required by ingest_ndjson_json_column_no_wal
    );
    let store = CustomTableStore::open(&dir).unwrap();
    store.create_table(schema, false).unwrap();

    // 1. Insert 10 rows into WAL + memtable
    let mem_rows: Vec<BTreeMap<String, JsonValue>> = (1_000_000..1_000_010i64)
        .map(|i| {
            let mut m = BTreeMap::new();
            let mut obj = BTreeMap::new();
            obj.insert("id".into(), JsonValue::Int(i));
            m.insert("doc".into(), JsonValue::Object(obj));
            m
        })
        .collect();
    assert_eq!(store.insert_rows("t_json", mem_rows).unwrap(), 10);

    // 2. Bulk ingest 100 NDJSON lines via `ingest_ndjson_json_column_no_wal`
    let line_strings: Vec<String> = (0..100i64).map(|i| format!(r#"{{"id":{i}}}"#)).collect();
    let line_slices: Vec<&[u8]> = line_strings.iter().map(|s| s.as_bytes()).collect();
    store
        .ingest_ndjson_json_column_no_wal("t_json", "doc", &line_slices)
        .unwrap();

    // 3. Simulate sudden crash without Drop!
    std::mem::forget(store);

    // 4. Reopen and verify ALL 110 rows survived (NOT 100!)
    let reopened = CustomTableStore::open(&dir).unwrap();
    let rows = reopened.scan_rows("t_json", false).unwrap();
    assert_eq!(
        rows.len(),
        110,
        "crash after ingest_ndjson_json_column_no_wal must NOT lose pre-existing memtable/WAL rows"
    );
    let ids: HashSet<i64> = rows
        .iter()
        .map(|r| {
            r.get("doc")
                .and_then(|v| v.as_object())
                .and_then(|o| o.get("id"))
                .and_then(|v| v.as_i64())
                .unwrap()
        })
        .collect();
    assert_eq!(ids.len(), 110, "duplicate JSON rows detected after recovery");
    for i in 1_000_000..1_000_010i64 {
        assert!(ids.contains(&i), "missing acked memtable JSON row id={i}");
    }
    for i in 0..100i64 {
        assert!(ids.contains(&i), "missing bulk NDJSON row id={i}");
    }
}

/// 6 consecutive crash/reopen/keep-writing rounds interleaving `insert_rows` and
/// `ingest_columnar_segment_no_wal`, verifying exact row survival and monotonic seq continuity
/// across repeated recoveries.
#[test]
fn six_round_crash_reopen_seq_continuity() {
    let tmp = TempDirGuard::new("six_rounds");
    let dir = tmp.0.join("ct");
    fs::create_dir_all(&dir).unwrap();

    let mut expected: HashSet<i64> = HashSet::new();
    for round in 0..6i64 {
        let store = CustomTableStore::open(&dir).unwrap();
        if round == 0 {
            store.create_table(make_schema(), false).unwrap();
        }
        let base = round * 10_000;
        let wal_rows: Vec<_> = (0..15).map(|i| make_row(base + i)).collect();
        assert_eq!(store.insert_rows("t", wal_rows).unwrap(), 15);
        for i in 0..15 {
            expected.insert(base + i);
        }
        let bulk_vals: Vec<i64> = (100..180).map(|i| base + i).collect();
        store
            .ingest_columnar_segment_no_wal(
                "t",
                bulk_vals.len(),
                vec![(
                    "k".into(),
                    BulkColumnInput::Int64 {
                        values: bulk_vals.clone(),
                        null_bm: None,
                    },
                )],
            )
            .unwrap();
        for v in bulk_vals {
            expected.insert(v);
        }
        // Leave trailing WAL-only rows after the bulk segment too before crashing!
        let tail_rows: Vec<_> = (500..510).map(|i| make_row(base + i)).collect();
        assert_eq!(store.insert_rows("t", tail_rows).unwrap(), 10);
        for i in 500..510 {
            expected.insert(base + i);
        }
        // Simulate SIGKILL (never runs Drop!).
        std::mem::forget(store);

        let check = CustomTableStore::open(&dir).unwrap();
        let rows = check.scan_rows("t", false).unwrap();
        let got: HashSet<i64> = rows
            .iter()
            .map(|r| r.get("k").and_then(|v| v.as_i64()).unwrap())
            .collect();
        assert_eq!(
            rows.len(),
            expected.len(),
            "round {round}: row count mismatch after crash recovery"
        );
        assert_eq!(
            got, expected,
            "round {round}: missing/extra keys after crash recovery"
        );
    }
}
