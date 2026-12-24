//! Regression tests for garbage-collecting unreferenced custom-table `.ctseg`, `.pgm`,
//! and `.ctidx` objects from object storage during manifest pruning / `trajectdb gc`:
//! 1. Pre-compaction segments replaced by `OPTIMIZE TABLE ... FINAL` are deleted once old
//!    manifests expire, while live compacted segments stay intact and readable.
//! 2. `DROP TABLE` leaves zero `.ctseg`, `.pgm`, or `.ctidx` objects after `trajectdb gc
//!    --gc-grace-secs 0 --keep-manifests 1`.
//! 3. Positive control: unreferenced segments younger than `min_age_ns` are protected while
//!    inside the grace window.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::aead::KeyRing;
use trajectdb::error::Result as DbResult;
use trajectdb::storage::compactor::{ManifestCatalog, ObjectStoreManifest};
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::{DbConfig, TrajectDb};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "tdb_gc_ctseg_{tag}_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn ct_segment_artifacts(store: &dyn ObjectStore, prefix: &str, table: &str) -> Vec<String> {
    let mut keys: Vec<String> = store
        .list(&format!("{prefix}/custom_tables/{table}/"))
        .unwrap_or_default()
        .into_iter()
        .filter(|k| k.ends_with(".ctseg") || k.ends_with(".pgm") || k.ends_with(".ctidx"))
        .collect();
    keys.sort();
    keys
}

#[test]
fn gc_prunes_unreferenced_custom_table_ctseg_pgm_and_ctidx_objects() {
    let tmp = TempDir::new("prune_ct");
    let bucket_dir = tmp.0.join("bucket");
    let store = Arc::new(LocalFsObjectStore::new(&bucket_dir).unwrap());
    let prefix = "ct_gc_pfx";

    let mut cfg = DbConfig::new(tmp.0.join("writer"));
    cfg.cold_store = Some(Arc::clone(&store) as Arc<dyn ObjectStore>);
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.to_string();
    let db = TrajectDb::open(cfg).expect("open object-store-primary db");

    db.query(
        "CREATE TABLE events ( \
            id Int64, \
            body String, \
            INDEX body_idx(body) TYPE text(tokenizer = 'splitByNonAlpha', preprocessor = lower(body)) \
         ) ENGINE = MergeTree ORDER BY id",
    )
    .expect("create table with text index");

    // Batch 1 & Batch 2 -> produce two separate .ctseg (+ .pgm + .ctidx) segments in bucket.
    db.query("INSERT INTO events VALUES (1, 'alpha beta'), (2, 'gamma delta')")
        .unwrap();
    db.flush().unwrap();
    db.query("INSERT INTO events VALUES (3, 'epsilon zeta'), (4, 'eta theta')")
        .unwrap();
    db.flush().unwrap();

    let pre_opt_keys = ct_segment_artifacts(store.as_ref(), prefix, "events");
    let pre_opt_ctsegs: Vec<&String> = pre_opt_keys.iter().filter(|k| k.ends_with(".ctseg")).collect();
    let pre_opt_ctidxs: Vec<&String> = pre_opt_keys.iter().filter(|k| k.ends_with(".ctidx")).collect();
    assert!(
        pre_opt_ctsegs.len() >= 2,
        "expected >= 2 .ctseg before OPTIMIZE, got {:?}",
        pre_opt_keys
    );
    assert!(
        pre_opt_ctidxs.len() >= 2,
        "expected >= 2 .ctidx before OPTIMIZE, got {:?}",
        pre_opt_keys
    );

    // Compact into 1 live segment and publish.
    db.query("OPTIMIZE TABLE events FINAL").unwrap();
    db.flush().unwrap();

    let post_opt_keys = ct_segment_artifacts(store.as_ref(), prefix, "events");
    assert!(
        post_opt_keys.len() > pre_opt_keys.len(),
        "OPTIMIZE must publish a new compacted segment alongside pre-compaction segments"
    );

    // Also place a synthetic unreferenced `.ctseg.pgm` sidecar and an orphan `.ctseg` to verify
    // BOTH grace-period protection (3600s keeps fresh orphans) AND deletion of `.ctseg`/`.pgm`/`.ctidx`
    // once the grace window elapses.
    let orphan_pgm = format!("{prefix}/custom_tables/events/legacy/seg_0000000000000099_deadbeef.ctseg.pgm");
    let orphan_seg = format!("{prefix}/custom_tables/events/legacy/seg_0000000000000099_deadbeef.ctseg");
    store.put(&orphan_pgm, b"pgm-placeholder").unwrap();
    store.put(&orphan_seg, b"seg-placeholder").unwrap();

    // Positive control: with a long grace period (3600s), newly orphaned segments are NOT deleted yet.
    let catalog = ManifestCatalog::new(Arc::clone(&store) as Arc<dyn ObjectStore>, prefix);
    let _ = catalog
        .prune_manifests(1, 3_600 * 1_000_000_000)
        .expect("prune with long grace");
    assert!(
        store.exists(&orphan_seg).unwrap() && store.exists(&orphan_pgm).unwrap(),
        "grace period must protect fresh unreferenced custom-table .ctseg and .pgm objects"
    );
    let after_grace_keys = ct_segment_artifacts(store.as_ref(), prefix, "events");
    assert_eq!(
        after_grace_keys.len(),
        post_opt_keys.len() + 2,
        "grace period must protect recently retired custom-table segments"
    );

    // Now prune with grace = 0, keep = 1: old pre-compaction .ctseg/.pgm/.ctidx and orphans MUST be deleted,
    // while the single live compacted segment stays intact!
    catalog.prune_manifests(1, 0).expect("prune with grace=0");
    assert!(
        !store.exists(&orphan_seg).unwrap() && !store.exists(&orphan_pgm).unwrap(),
        "expired unreferenced custom-table .ctseg and .pgm objects must be deleted"
    );
    let after_opt_gc = ct_segment_artifacts(store.as_ref(), prefix, "events");
    let live_ctsegs: Vec<&String> = after_opt_gc.iter().filter(|k| k.ends_with(".ctseg")).collect();
    let live_ctidxs: Vec<&String> = after_opt_gc.iter().filter(|k| k.ends_with(".ctidx")).collect();
    assert_eq!(
        live_ctsegs.len(),
        1,
        "expected only 1 live .ctseg after GC, got {:?}",
        after_opt_gc
    );
    assert_eq!(
        live_ctidxs.len(),
        1,
        "expected only 1 live .ctidx after GC, got {:?}",
        after_opt_gc
    );
    for old_k in &pre_opt_keys {
        assert!(
            !after_opt_gc.contains(old_k),
            "pre-compaction artifact {old_k} must be deleted after GC"
        );
    }

    // Positive control: a fresh read-only reader can still query all 4 rows from the surviving segment!
    {
        let mut rcfg = DbConfig::new(tmp.0.join("reader"));
        rcfg.read_only = true;
        rcfg.cold_store = Some(Arc::clone(&store) as Arc<dyn ObjectStore>);
        rcfg.object_store_prefix = prefix.to_string();
        let reader = TrajectDb::open(rcfg).expect("open reader");
        let qr = reader
            .query("SELECT count() FROM events")
            .expect("query live compacted table from reader");
        assert_eq!(qr.rows, vec![vec![JsonValue::Int(4)]]);
    }

    // Now DROP TABLE events, publish, and run the real `trajectdb gc` CLI binary.
    db.query("DROP TABLE events").unwrap();
    db.flush().unwrap();
    drop(db);

    let bucket_uri = format!("file://{}", bucket_dir.display());
    let out = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .args([
            "gc",
            "--object-store",
            &bucket_uri,
            "--object-store-prefix",
            prefix,
            "--gc-grace-secs",
            "0",
            "--keep-manifests",
            "1",
        ])
        .output()
        .expect("run trajectdb gc");
    assert!(
        out.status.success(),
        "trajectdb gc failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let after_drop_gc = ct_segment_artifacts(store.as_ref(), prefix, "events");
    assert!(
        after_drop_gc.is_empty(),
        "DROP TABLE + trajectdb gc must delete every .ctseg/.pgm/.ctidx, remaining: {:?}",
        after_drop_gc
    );
}

#[test]
fn gc_custom_table_segments_fails_closed_without_kms_keyring_and_prunes_after_delete_with_keyring() {
    let tmp = TempDir::new("prune_ct_kms");
    let bucket_dir = tmp.0.join("bucket");
    let store = Arc::new(LocalFsObjectStore::new(&bucket_dir).unwrap());
    let prefix = "ct_gc_kms_pfx";
    let kr = KeyRing::new(1, [0x5au8; 32]);

    let mut cfg = DbConfig::new(tmp.0.join("writer"));
    cfg.cold_store = Some(Arc::clone(&store) as Arc<dyn ObjectStore>);
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.to_string();
    cfg.key_ring = Some(kr.clone());
    let db = TrajectDb::open(cfg).expect("open KMS object-store-primary db");

    db.query("CREATE TABLE secret_items (id Int64, body String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO secret_items VALUES (1, 'keep'), (2, 'drop')")
        .unwrap();
    db.flush().unwrap();
    let before_delete = ct_segment_artifacts(store.as_ref(), prefix, "secret_items");
    assert!(!before_delete.is_empty());

    // DELETE rewrites the table into a new segment, leaving the prior segment unreferenced.
    db.query("DELETE FROM secret_items WHERE id = 2").unwrap();
    db.flush().unwrap();
    let after_delete = ct_segment_artifacts(store.as_ref(), prefix, "secret_items");
    assert!(
        after_delete.len() > before_delete.len(),
        "DELETE rewrite should publish a replacement segment alongside the old one"
    );

    // Without the KeyRing, GC MUST fail closed and delete ZERO custom-table segment artifacts!
    let catalog_no_kr = ManifestCatalog::new(Arc::clone(&store) as Arc<dyn ObjectStore>, prefix);
    let _ = catalog_no_kr
        .prune_manifests(1, 0)
        .expect("prune_manifests without KeyRing should fail closed without deleting segments");
    assert_eq!(
        ct_segment_artifacts(store.as_ref(), prefix, "secret_items"),
        after_delete,
        "fail-closed GC must not delete any custom-table segment artifacts"
    );

    // With the KeyRing, GC decrypts the surviving manifest, deletes the pre-DELETE segment, and
    // keeps the live segment intact and readable.
    let catalog_with_kr = ManifestCatalog::new(Arc::clone(&store) as Arc<dyn ObjectStore>, prefix)
        .with_key_ring(Some(kr.clone()));
    catalog_with_kr
        .prune_manifests(1, 0)
        .expect("GC with KMS KeyRing must succeed");
    let after_gc = ct_segment_artifacts(store.as_ref(), prefix, "secret_items");
    assert_eq!(
        after_gc.len(),
        1,
        "only the post-DELETE live segment should remain, got {:?}",
        after_gc
    );
    for old_k in &before_delete {
        assert!(!after_gc.contains(old_k), "pre-DELETE artifact {old_k} must be pruned");
    }

    // Positive control: reader with KeyRing still reads the surviving row (id = 1).
    let mut rcfg = DbConfig::new(tmp.0.join("reader"));
    rcfg.read_only = true;
    rcfg.cold_store = Some(Arc::clone(&store) as Arc<dyn ObjectStore>);
    rcfg.object_store_prefix = prefix.to_string();
    rcfg.key_ring = Some(kr);
    let reader = TrajectDb::open(rcfg).expect("open KMS reader");
    let qr = reader
        .query("SELECT id, body FROM secret_items ORDER BY id")
        .unwrap();
    assert_eq!(
        qr.rows,
        vec![vec![JsonValue::Int(1), JsonValue::String("keep".into())]]
    );
}

fn backdate_file(path: &Path, age_secs: u64) {
    let target = SystemTime::now() - Duration::from_secs(age_secs);
    let f = fs::OpenOptions::new().write(true).open(path).unwrap();
    f.set_times(fs::FileTimes::new().set_modified(target)).unwrap();
}

fn backdate_all_under(dir: &Path, age_secs: u64) {
    if !dir.exists() {
        return;
    }
    for entry in fs::read_dir(dir).unwrap() {
        let p = entry.unwrap().path();
        if p.is_dir() {
            backdate_all_under(&p, age_secs);
        } else {
            backdate_file(&p, age_secs);
        }
    }
}

fn ct_manifest_keys(store: &dyn ObjectStore, prefix: &str) -> Vec<String> {
    let mut keys: Vec<String> = store
        .list(&format!("{prefix}/custom_tables/"))
        .unwrap_or_default()
        .into_iter()
        .filter(|k| {
            k.rsplit('/')
                .next()
                .is_some_and(|f| f.starts_with("manifest_e") && f.ends_with(".json"))
        })
        .collect();
    keys.sort();
    keys
}

struct NoMtimeObjectStore {
    inner: Arc<dyn ObjectStore>,
}

impl ObjectStore for NoMtimeObjectStore {
    fn put(&self, key: &str, data: &[u8]) -> DbResult<()> {
        self.inner.put(key, data)
    }
    fn put_if_none_match(&self, key: &str, data: &[u8]) -> DbResult<bool> {
        self.inner.put_if_none_match(key, data)
    }
    fn get(&self, key: &str) -> DbResult<Vec<u8>> {
        self.inner.get(key)
    }
    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> DbResult<Vec<u8>> {
        self.inner.get_range(key, start, end_inclusive)
    }
    fn exists(&self, key: &str) -> DbResult<bool> {
        self.inner.exists(key)
    }
    fn delete(&self, key: &str) -> DbResult<()> {
        self.inner.delete(key)
    }
    fn list(&self, prefix: &str) -> DbResult<Vec<String>> {
        self.inner.list(prefix)
    }
    fn last_modified_secs(&self, _key: &str) -> DbResult<Option<u64>> {
        Ok(None)
    }
}

#[test]
fn gc_custom_table_only_bucket_respects_grace_window_without_span_manifests() {
    let tmp = TempDir::new("prune_ct_only_grace");
    let bucket_dir = tmp.0.join("bucket");
    let store = Arc::new(LocalFsObjectStore::new(&bucket_dir).unwrap());
    let prefix = "ct_only_pfx";

    // Local DB (no span manifests in bucket at all -> `oldest_span_epoch == None`).
    let db = TrajectDb::open(DbConfig::new(tmp.0.join("writer"))).unwrap();
    db.query("CREATE TABLE metrics (id Int64, v Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO metrics VALUES (1, 10), (2, 20)").unwrap();
    db.flush().unwrap();
    let m1 = db
        .custom_tables()
        .publish_to_object_store(store.as_ref(), prefix, 1)
        .unwrap();
    let pre_opt_keys = ct_segment_artifacts(store.as_ref(), prefix, "metrics");
    assert_eq!(pre_opt_keys.len(), 1);

    // Backdate manifest_e1 and its segment to 2 hours ago (> 1h grace window).
    backdate_all_under(&bucket_dir.join(prefix), 7_200);

    // Insert a second batch, compact, and publish manifest_e2 right now (0s before GC).
    db.query("INSERT INTO metrics VALUES (3, 30)").unwrap();
    db.query("OPTIMIZE TABLE metrics FINAL").unwrap();
    let m2 = db
        .custom_tables()
        .publish_to_object_store(store.as_ref(), prefix, 2)
        .unwrap();
    assert_ne!(m1, m2);
    assert!(
        store.list(&format!("{prefix}/manifests/")).unwrap().is_empty(),
        "bucket must have zero span manifests (testing oldest_span_epoch == None branch)"
    );

    // Grace = 3600s: even though pre_opt_keys[0] and manifest_e1 are 2 hours old,
    // manifest_e1 was active until manifest_e2 was published 0s ago, so BOTH manifest_e1
    // and its 2-hour-old segment MUST be protected inside the grace window!
    let catalog = ManifestCatalog::new(Arc::clone(&store) as Arc<dyn ObjectStore>, prefix);
    let _ = catalog
        .prune_manifests(1, 3_600 * 1_000_000_000)
        .expect("prune custom-table-only bucket within grace");
    assert!(
        store.exists(&m1).unwrap(),
        "superseded manifest_e1 must survive while superseding manifest_e2 is within grace"
    );
    assert!(
        store.exists(&pre_opt_keys[0]).unwrap(),
        "aged segment referenced by manifest_e1 must survive while manifest_e2 is within grace"
    );

    // Backdate manifest_e2 to 2 hours ago as well (past the 3600s grace window).
    backdate_file(&bucket_dir.join(&m2), 7_200);

    // Fail-closed check: if last_modified_secs returns Ok(None), GC with min_age_ns > 0
    // MUST keep manifest_e1 and its segment instead of deleting them!
    let no_mtime_store: Arc<dyn ObjectStore> = Arc::new(NoMtimeObjectStore {
        inner: Arc::clone(&store) as Arc<dyn ObjectStore>,
    });
    let no_mtime_catalog = ManifestCatalog::new(no_mtime_store, prefix);
    let _ = no_mtime_catalog
        .prune_manifests(1, 3_600 * 1_000_000_000)
        .expect("prune with missing mtime fails closed");
    assert!(store.exists(&m1).unwrap());
    assert!(store.exists(&pre_opt_keys[0]).unwrap());

    // Now with real mtimes and manifest_e2 aged past 3600s, GC deletes manifest_e1 and
    // its superseded segment while keeping manifest_e2 and the live compacted segment.
    let _ = catalog
        .prune_manifests(1, 3_600 * 1_000_000_000)
        .expect("prune after grace elapsed");
    assert!(!store.exists(&m1).unwrap(), "expired manifest_e1 must be pruned");
    assert!(
        !store.exists(&pre_opt_keys[0]).unwrap(),
        "superseded segment past grace must be pruned"
    );
    assert!(store.exists(&m2).unwrap(), "live manifest_e2 must remain");
    let remaining = ct_segment_artifacts(store.as_ref(), prefix, "metrics");
    assert_eq!(remaining.len(), 1, "live compacted segment must remain");
}

#[test]
fn gc_with_span_manifests_protects_aged_segment_superseded_within_grace_window() {
    let tmp = TempDir::new("prune_span_aged_seg_grace");
    let bucket_dir = tmp.0.join("bucket");
    let store = Arc::new(LocalFsObjectStore::new(&bucket_dir).unwrap());
    let prefix = "ct_span_grace_pfx";

    let mut cfg = DbConfig::new(tmp.0.join("writer"));
    cfg.cold_store = Some(Arc::clone(&store) as Arc<dyn ObjectStore>);
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.to_string();
    let db = TrajectDb::open(cfg).expect("open object-store-primary db");

    db.query("CREATE TABLE items (id Int64, label String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO items VALUES (1, 'a'), (2, 'b')").unwrap();
    db.flush().unwrap();
    db.query("INSERT INTO items VALUES (3, 'c'), (4, 'd')").unwrap();
    db.flush().unwrap();

    let pre_opt_segs = ct_segment_artifacts(store.as_ref(), prefix, "items");
    assert!(pre_opt_segs.len() >= 2);
    let pre_opt_manifests = ct_manifest_keys(store.as_ref(), prefix);
    assert!(!pre_opt_manifests.is_empty());

    // Age every existing span manifest (both created_ns JSON and file mtime) and every
    // existing custom-table manifest & segment to 2 hours ago (> 1h grace window).
    let two_hours_ns = 7_200u64 * 1_000_000_000;
    for mk in store.list(&format!("{prefix}/manifests/")).unwrap() {
        if mk.ends_with(".json") && !mk.contains(".part") {
            let bytes = store.get(&mk).unwrap();
            let mut m = ObjectStoreManifest::from_json_bytes(&bytes).unwrap();
            m.created_ns = m.created_ns.saturating_sub(two_hours_ns);
            store.put(&mk, &m.to_json_bytes()).unwrap();
        }
    }
    backdate_all_under(&bucket_dir.join(prefix), 7_200);

    // Right before GC (0s ago), compact into 1 segment and publish the new epoch.
    db.query("OPTIMIZE TABLE items FINAL").unwrap();
    db.flush().unwrap();

    let all_ct_manifests = ct_manifest_keys(store.as_ref(), prefix);
    let latest_ct_manifest = all_ct_manifests.last().unwrap().clone();
    let superseded_ct_manifest = pre_opt_manifests.last().unwrap().clone();
    assert_ne!(latest_ct_manifest, superseded_ct_manifest);

    // Run GC with keep=1, grace=3600s: the aged span manifests are pruned so
    // `oldest_span_epoch == Some(latest)`, yet `superseded_ct_manifest` was active until
    // `latest_ct_manifest` was published 0s ago, so it AND its 2-hour-old segments MUST
    // remain protected during the grace window!
    let catalog = ManifestCatalog::new(Arc::clone(&store) as Arc<dyn ObjectStore>, prefix);
    let _ = catalog
        .prune_manifests(1, 3_600 * 1_000_000_000)
        .expect("prune with span manifests and fresh superseding ct manifest");
    assert!(
        store.exists(&superseded_ct_manifest).unwrap(),
        "recently superseded custom-table manifest must survive within grace window"
    );
    for old_seg in &pre_opt_segs {
        assert!(
            store.exists(old_seg).unwrap(),
            "aged segment {old_seg} superseded 0s ago must survive within grace window"
        );
    }

    // Once the superseding custom-table manifest ages past the grace window, GC reclaims
    // the superseded manifest and all pre-compaction segments while keeping the live table intact.
    backdate_file(&bucket_dir.join(&latest_ct_manifest), 7_200);
    let _ = catalog
        .prune_manifests(1, 3_600 * 1_000_000_000)
        .expect("prune after superseding manifest ages past grace");
    assert!(
        !store.exists(&superseded_ct_manifest).unwrap(),
        "superseded custom-table manifest past grace must be pruned"
    );
    for old_seg in &pre_opt_segs {
        assert!(
            !store.exists(old_seg).unwrap(),
            "pre-compaction segment {old_seg} past grace must be deleted"
        );
    }

    // Positive control: reader still sees all 4 rows cleanly.
    let mut rcfg = DbConfig::new(tmp.0.join("reader"));
    rcfg.read_only = true;
    rcfg.cold_store = Some(Arc::clone(&store) as Arc<dyn ObjectStore>);
    rcfg.object_store_prefix = prefix.to_string();
    let reader = TrajectDb::open(rcfg).expect("open reader");
    assert_eq!(
        reader.query("SELECT count() FROM items").unwrap().rows,
        vec![vec![JsonValue::Int(4)]]
    );
}
