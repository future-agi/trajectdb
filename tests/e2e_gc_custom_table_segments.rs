//! Regression tests for garbage-collecting unreferenced custom-table `.ctseg`, `.pgm`,
//! and `.ctidx` objects from object storage during manifest pruning / `trajectdb gc`:
//! 1. Pre-compaction segments replaced by `OPTIMIZE TABLE ... FINAL` are deleted once old
//!    manifests expire, while live compacted segments stay intact and readable.
//! 2. `DROP TABLE` leaves zero `.ctseg`, `.pgm`, or `.ctidx` objects after `trajectdb gc
//!    --gc-grace-secs 0 --keep-manifests 1`.
//! 3. Positive control: unreferenced segments younger than `min_age_ns` are protected while
//!    inside the grace window.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use trajectdb::codec::json::JsonValue;
use trajectdb::storage::compactor::ManifestCatalog;
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::crypto::aead::KeyRing;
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
