//! enabling whole-DB TDE on a plaintext database with `rotate_encryption_key` must
//! not leave a purge ledger in a different mode than the appends that follow a failure.
//! the same upgrade must re-encrypt cold-remote segments so they stay readable under
//! the key, and must refuse to start while cold segments are detached.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use trajectdb::crypto::aead::{is_aead_envelope, KeyRing};
use trajectdb::crypto::crc32c::crc32c;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::{DbError, Result};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::storage::tiering::RetentionPolicy;

const BASE_NS: u64 = 1_700_000_000_000_000_000;

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!("tde_upgrade_{tag}_{}", SpanId::new_random().to_hex()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn config(data: &Path) -> DbConfig {
    let mut cfg = DbConfig::new(data);
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;
    cfg
}

fn span(user: &str, i: u64) -> Span {
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: format!("operation_{i}"),
        user_id: user.into(),
        start_ns: BASE_NS + i,
        end_ns: BASE_NS + i + 100,
        ..Span::default()
    }
}

/// `(frames, frames sealed as AEAD envelopes)` of a `tape_purges.ledger` image.
fn ledger_frames(bytes: &[u8]) -> (usize, usize) {
    assert!(bytes.starts_with(b"TPURG001"), "bad tape purge ledger header");
    let mut frames = &bytes[8..];
    let (mut total, mut sealed) = (0, 0);
    while !frames.is_empty() {
        let mut len = [0; 4];
        let mut crc = [0; 4];
        frames.read_exact(&mut len).unwrap();
        frames.read_exact(&mut crc).unwrap();
        let (record, rest) = frames.split_at(u32::from_le_bytes(len) as usize);
        assert_eq!(crc32c(record), u32::from_le_bytes(crc));
        total += 1;
        if is_aead_envelope(record) {
            sealed += 1;
        }
        frames = rest;
    }
    (total, sealed)
}

/// a failed segment rewrite during the upgrade (an `ENOSPC` stand-in) must leave the
/// tape purge ledger in the mode it had, and the node must stop acknowledging writes instead of
/// appending purge frames into a half-switched store.
#[test]
fn failed_upgrade_rewrite_keeps_ledger_mode_and_latches_read_only() -> Result<()> {
    let scratch = Scratch::new("tra415");
    let data = scratch.0.join("data");
    let db = TrajectDb::open(config(&data))?;
    db.ingest_spans(vec![span("alice", 1), span("bob", 2), span("carol", 3)])?;
    db.flush()?;
    db.delete_user_data("alice")?;
    db.flush()?;
    let segments = data.join("segments");
    let ledger_path = segments.join("tape_purges.ledger");
    let before = fs::read(&ledger_path)?;
    assert_eq!(ledger_frames(&before), (1, 0), "precondition: one plaintext purge frame");

    // Every unused segment id gets a directory at its temporary path, so the first staged
    // replacement write fails to create its file.
    let mut planted = Vec::new();
    for id in 1..=512u64 {
        let final_path = segments.join(format!("seg_{id:08}.tseg"));
        let tmp_path = segments.join(format!("seg_{id:08}.tseg.tmp"));
        if !final_path.exists() && !tmp_path.exists() {
            fs::create_dir(&tmp_path)?;
            planted.push(tmp_path);
        }
    }
    let rotated = db.rotate_encryption_key(1, [0x41; 32]);
    for dir in &planted {
        fs::remove_dir(dir)?;
    }
    assert!(rotated.is_err(), "the staged segment rewrite must fail");

    // The ledger was not resealed ahead of the failed rewrite.
    assert_eq!(fs::read(&ledger_path)?, before, "ledger changed although the upgrade failed");

    // No further purge (or any other write) is acknowledged into the half-switched state, and
    // the refusal names the failed upgrade, not a tape restore.
    let refused = db
        .delete_user_data("bob")
        .expect_err("a purge after the failed upgrade must be refused");
    assert!(
        refused
            .to_string()
            .contains("failed encryption key rotation or whole-DB TDE upgrade"),
        "unexpected refusal: {refused}"
    );
    assert!(db.ingest_spans(vec![span("dave", 4)]).is_err());
    assert_eq!(fs::read(&ledger_path)?, before);
    Ok(())
}

const TDE_KEY: [u8; 32] = [0x52; 32];

/// Ingest `spans`, flush them into one segment and tier that segment to the attached cold store.
fn tier_cold(db: &TrajectDb, spans: &[Span]) -> Result<()> {
    db.ingest_spans(spans.to_vec())?;
    db.flush()?;
    db.set_retention_policy(RetentionPolicy {
        policy_id: "tra414".into(),
        warm_after_secs: Some(1),
        cold_after_secs: Some(2),
        tape_after_secs: None,
        expire_after_secs: None,
        ..RetentionPolicy::default()
    })?;
    let report = db.apply_retention(None, None, Some(BASE_NS + 60 * 1_000_000_000))?;
    assert_eq!(
        report.get("moved_cold").and_then(|v| v.as_i64()),
        Some(1),
        "precondition: one segment tiered cold: {report:?}"
    );
    Ok(())
}

/// Object keys of the cold `.tseg` segments in `store`.
fn cold_segment_keys(store: &dyn ObjectStore) -> Result<Vec<String>> {
    Ok(store
        .list("cold/")?
        .into_iter()
        .filter(|k| k.ends_with(".tseg"))
        .collect())
}

fn assert_spans_readable(db: &TrajectDb, spans: &[Span]) -> Result<()> {
    for s in spans {
        let got = db.get_trace_spans(&s.trace_id)?;
        assert_eq!(got.len(), 1, "span {} must be readable", s.name);
        assert!(got[0].span_id == s.span_id, "span {} came back with another id", s.name);
        assert_eq!(got[0].name, s.name);
    }
    Ok(())
}

/// enabling TDE re-encrypts a plaintext cold-remote segment. The sealed copy goes to a
/// new object key, every span stays readable without a restart and after reopening with the key,
/// and the plaintext object is deleted once the whole upgrade has succeeded.
#[test]
fn upgrade_reencrypts_cold_segment_under_new_key_and_reopens() -> Result<()> {
    let scratch = Scratch::new("tra414_cold");
    let data = scratch.0.join("data");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let open = |key_ring: Option<KeyRing>| {
        let mut cfg = config(&data);
        cfg.cold_store = Some(store.clone());
        cfg.key_ring = key_ring;
        TrajectDb::open(cfg)
    };
    let spans: Vec<Span> = (1..=3).map(|i| span("alice", i)).collect();
    let db = open(None)?;
    tier_cold(&db, &spans)?;
    let plain_keys = cold_segment_keys(store.as_ref())?;
    assert_eq!(plain_keys.len(), 1, "{plain_keys:?}");
    assert_spans_readable(&db, &spans)?;

    db.rotate_encryption_key(1, TDE_KEY)?;
    assert_spans_readable(&db, &spans)?;
    let sealed_keys = cold_segment_keys(store.as_ref())?;
    assert_eq!(sealed_keys.len(), 1, "{sealed_keys:?}");
    assert_ne!(
        sealed_keys, plain_keys,
        "the sealed copy must not overwrite the plaintext object in place"
    );
    assert!(
        !store.exists(&plain_keys[0])?,
        "the replaced plaintext object must be deleted after the switch"
    );
    // The upgrade completed, so the node did not latch read-only.
    db.ingest_spans(vec![span("bob", 4)])?;
    drop(db);

    let db = open(Some(KeyRing::new(1, TDE_KEY)))?;
    assert_spans_readable(&db, &spans)?;
    Ok(())
}

/// with a cold segment recorded in `MANIFEST` but no cold store attached, the upgrade
/// is refused before anything changes. The node keeps no key ring, and the cold segment is
/// untouched and readable once the store is attached again.
#[test]
fn upgrade_refused_while_cold_segments_are_detached() -> Result<()> {
    let scratch = Scratch::new("tra414_detached");
    let data = scratch.0.join("data");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let attached = || {
        let mut cfg = config(&data);
        cfg.cold_store = Some(store.clone());
        TrajectDb::open(cfg)
    };
    let spans: Vec<Span> = (1..=3).map(|i| span("alice", i)).collect();
    {
        let db = attached()?;
        tier_cold(&db, &spans)?;
    }
    let plain_keys = cold_segment_keys(store.as_ref())?;
    assert_eq!(plain_keys.len(), 1, "{plain_keys:?}");

    let db = TrajectDb::open(config(&data))?;
    let refused = db
        .rotate_encryption_key(1, TDE_KEY)
        .expect_err("the upgrade must be refused while cold segments are detached");
    assert!(
        refused
            .to_string()
            .contains("cannot enable whole-DB TDE while cold segments"),
        "unexpected error: {refused}"
    );
    assert!(!db.has_key_ring(), "the refused upgrade must not install a key ring");
    drop(db);

    assert_eq!(cold_segment_keys(store.as_ref())?, plain_keys);
    let db = attached()?;
    assert_spans_readable(&db, &spans)?;
    Ok(())
}

/// Every object in `store` with its bytes, in key order.
fn object_snapshot(store: &dyn ObjectStore) -> Result<Vec<(String, Vec<u8>)>> {
    let mut keys = store.list("")?;
    keys.sort();
    keys.into_iter()
        .map(|k| {
            let bytes = store.get(&k)?;
            Ok((k, bytes))
        })
        .collect()
}

/// on an `object_store_primary` node a flush publishes its segment to the shared
/// object-store manifest and keeps it as a plaintext cold-remote segment. The upgrade does not
/// update that manifest, so it is refused before anything changes: no key ring is installed,
/// no object or local `MANIFEST` byte changes, and the node keeps serving reads and writes.
#[test]
fn upgrade_refused_on_object_store_primary_with_plaintext_cold_segment() -> Result<()> {
    let scratch = Scratch::new("tra414_primary");
    let data = scratch.0.join("data");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let mut cfg = config(&data);
    cfg.cold_store = Some(store.clone());
    cfg.object_store_primary = true;
    cfg.object_store_prefix = "tra414-primary/shard-0".to_string();
    let db = TrajectDb::open(cfg)?;
    let spans: Vec<Span> = (1..=3).map(|i| span("alice", i)).collect();
    db.ingest_spans(spans.clone())?;
    db.flush()?;
    let objects_before = object_snapshot(store.as_ref())?;
    assert!(
        objects_before.iter().any(|(k, _)| k.ends_with(".tseg")),
        "precondition: the flush published a segment: {:?}",
        objects_before.iter().map(|(k, _)| k).collect::<Vec<_>>()
    );
    let manifest_path = data.join("segments").join("MANIFEST");
    let manifest_before = fs::read(&manifest_path)?;

    let refused = db
        .rotate_encryption_key(1, TDE_KEY)
        .expect_err("the upgrade must be refused on an object_store_primary node");
    assert!(
        refused.to_string().contains("shared object-store manifest"),
        "unexpected error: {refused}"
    );
    assert!(!db.has_key_ring(), "the refused upgrade must not install a key ring");
    assert_eq!(
        object_snapshot(store.as_ref())?,
        objects_before,
        "no object the shared manifest lists may be replaced or deleted"
    );
    assert_eq!(fs::read(&manifest_path)?, manifest_before, "the local MANIFEST changed");
    assert_spans_readable(&db, &spans)?;
    // The refusal happened before any store changed, so the node did not latch read-only.
    db.ingest_spans(vec![span("bob", 4)])?;
    Ok(())
}

/// On an `object_store_primary` node, a published segment whose local file is still in place
/// next to its remote copy is not a cold-remote segment, but the shared object-store manifest
/// still lists its plaintext object. The upgrade is refused before anything changes, exactly as
/// for a cold segment: no key ring is installed and no object or local `MANIFEST` byte changes.
#[test]
fn upgrade_refused_on_object_store_primary_with_local_segment_and_remote_copy() -> Result<()> {
    let scratch = Scratch::new("primary_local_copy");
    let data = scratch.0.join("data");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let mut cfg = config(&data);
    cfg.cold_store = Some(store.clone());
    cfg.object_store_primary = true;
    cfg.object_store_prefix = "primary-local-copy/shard-0".to_string();
    let db = TrajectDb::open(cfg)?;
    let spans: Vec<Span> = (1..=3).map(|i| span("alice", i)).collect();
    db.ingest_spans(spans.clone())?;
    db.flush()?;
    let segments_dir = data.join("segments");
    let manifest_path = segments_dir.join("MANIFEST");
    let manifest_before = fs::read(&manifest_path)?;
    // Put each published segment's local file back next to its remote copy.
    let mut restored = 0;
    for line in String::from_utf8_lossy(&manifest_before).lines() {
        let Some(rest) = line.trim().strip_prefix("cold_seg=") else {
            continue;
        };
        let parts: Vec<&str> = rest.split('|').collect();
        assert_eq!(parts.len(), 3, "unexpected MANIFEST line: {line}");
        fs::write(segments_dir.join(parts[0]), store.get(parts[1])?)?;
        restored += 1;
    }
    assert!(restored > 0, "precondition: the flush published a segment");
    let objects_before = object_snapshot(store.as_ref())?;

    let refused = db
        .rotate_encryption_key(1, TDE_KEY)
        .expect_err("the upgrade must be refused while the shared manifest lists the segment");
    assert!(
        refused.to_string().contains("shared object-store manifest"),
        "unexpected error: {refused}"
    );
    assert!(!db.has_key_ring(), "the refused upgrade must not install a key ring");
    assert_eq!(
        object_snapshot(store.as_ref())?,
        objects_before,
        "no object the shared manifest lists may be overwritten or deleted"
    );
    assert_eq!(fs::read(&manifest_path)?, manifest_before, "the local MANIFEST changed");
    assert_spans_readable(&db, &spans)?;
    db.ingest_spans(vec![span("bob", 4)])?;
    Ok(())
}

/// A plaintext cold segment whose local file was put back next to its remote copy is sealed
/// under a new object key on a node without a shared object-store manifest. The
/// plaintext object is not overwritten in place; it is deleted once the whole upgrade succeeded,
/// and every span stays readable, also after reopening with the key.
#[test]
fn upgrade_seals_local_segment_with_remote_copy_under_new_key() -> Result<()> {
    let scratch = Scratch::new("local_copy");
    let data = scratch.0.join("data");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let open = |key_ring: Option<KeyRing>| {
        let mut cfg = config(&data);
        cfg.cold_store = Some(store.clone());
        cfg.key_ring = key_ring;
        TrajectDb::open(cfg)
    };
    let spans: Vec<Span> = (1..=3).map(|i| span("alice", i)).collect();
    let db = open(None)?;
    tier_cold(&db, &spans)?;
    let plain_keys = cold_segment_keys(store.as_ref())?;
    assert_eq!(plain_keys.len(), 1, "{plain_keys:?}");
    let plain_bytes = store.get(&plain_keys[0])?;
    let segments_dir = data.join("segments");
    let manifest = fs::read_to_string(segments_dir.join("MANIFEST"))?;
    let local_name = manifest
        .lines()
        .filter_map(|l| l.trim().strip_prefix("cold_seg="))
        .find_map(|rest| {
            let parts: Vec<&str> = rest.split('|').collect();
            (parts.len() == 3 && parts[1] == plain_keys[0]).then(|| parts[0].to_string())
        })
        .expect("MANIFEST names the cold segment");
    fs::write(segments_dir.join(&local_name), &plain_bytes)?;

    db.rotate_encryption_key(1, TDE_KEY)?;
    assert_spans_readable(&db, &spans)?;
    let sealed_keys = cold_segment_keys(store.as_ref())?;
    assert_eq!(sealed_keys.len(), 1, "{sealed_keys:?}");
    assert_ne!(
        sealed_keys, plain_keys,
        "the sealed copy must not overwrite the plaintext object in place"
    );
    assert!(
        !store.exists(&plain_keys[0])?,
        "the replaced plaintext object must be deleted after the switch"
    );
    db.ingest_spans(vec![span("bob", 4)])?;
    drop(db);

    let db = open(Some(KeyRing::new(1, TDE_KEY)))?;
    assert_spans_readable(&db, &spans)?;
    Ok(())
}

/// In-memory object store whose `put` calls fail while `fail_puts` is set.
struct FailingPutStore {
    inner: InMemoryObjectStore,
    fail_puts: AtomicBool,
}

impl FailingPutStore {
    fn refuse(&self, key: &str) -> Result<()> {
        if self.fail_puts.load(Ordering::Acquire) {
            return Err(DbError::Storage(format!("injected put failure for '{key}'")));
        }
        Ok(())
    }
}

impl ObjectStore for FailingPutStore {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        self.refuse(key)?;
        self.inner.put(key, data)
    }
    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        self.refuse(key)?;
        self.inner.put_if_none_match(key, data)
    }
    fn get(&self, key: &str) -> Result<Vec<u8>> {
        self.inner.get(key)
    }
    fn head_size(&self, key: &str) -> Result<Option<u64>> {
        self.inner.head_size(key)
    }
    fn last_modified_secs(&self, key: &str) -> Result<Option<u64>> {
        self.inner.last_modified_secs(key)
    }
    fn get_bounded(&self, key: &str, max_bytes: u64) -> Result<Vec<u8>> {
        self.inner.get_bounded(key, max_bytes)
    }
    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        self.inner.get_range(key, start, end_inclusive)
    }
    fn exists(&self, key: &str) -> Result<bool> {
        self.inner.exists(key)
    }
    fn delete(&self, key: &str) -> Result<()> {
        self.inner.delete(key)
    }
    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.inner.list(prefix)
    }
}

/// Open a plaintext store whose cold tier is a [`FailingPutStore`] and tier `spans` cold.
fn open_with_failing_cold_store(
    data: &Path,
    spans: &[Span],
) -> Result<(TrajectDb, Arc<FailingPutStore>)> {
    let failing = Arc::new(FailingPutStore {
        inner: InMemoryObjectStore::new(),
        fail_puts: AtomicBool::new(false),
    });
    let store: Arc<dyn ObjectStore> = failing.clone();
    let mut cfg = config(data);
    cfg.cold_store = Some(store);
    let db = TrajectDb::open(cfg)?;
    tier_cold(&db, spans)?;
    Ok((db, failing))
}

/// when the sealed copy of a cold segment cannot be uploaded, the upgrade fails before
/// the local `MANIFEST` commit. The plaintext object keeps its key and bytes, no sealed object is
/// left behind, `MANIFEST` is unchanged and every span stays readable.
#[test]
fn failed_cold_upload_keeps_plaintext_object_and_manifest() -> Result<()> {
    let scratch = Scratch::new("tra414_failed_upload");
    let data = scratch.0.join("data");
    let spans: Vec<Span> = (1..=3).map(|i| span("alice", i)).collect();
    let (db, failing) = open_with_failing_cold_store(&data, &spans)?;
    let store: Arc<dyn ObjectStore> = failing.clone();
    let plain_keys = cold_segment_keys(store.as_ref())?;
    assert_eq!(plain_keys.len(), 1, "{plain_keys:?}");
    let plain_bytes = store.get(&plain_keys[0])?;
    let manifest_path = data.join("segments").join("MANIFEST");
    let manifest_before = fs::read(&manifest_path)?;

    failing.fail_puts.store(true, Ordering::Release);
    let rotated = db.rotate_encryption_key(1, TDE_KEY);
    failing.fail_puts.store(false, Ordering::Release);
    let err = rotated.expect_err("the failed upload must fail the upgrade");
    assert!(
        err.to_string().contains("injected put failure for 'cold/"),
        "the upgrade must fail on the sealed cold-segment upload: {err}"
    );

    assert_eq!(
        cold_segment_keys(store.as_ref())?,
        plain_keys,
        "a failed upload must leave no sealed cold-segment object behind"
    );
    assert_eq!(
        store.get(&plain_keys[0])?,
        plain_bytes,
        "the plaintext cold object must keep its bytes"
    );
    assert_eq!(fs::read(&manifest_path)?, manifest_before, "the local MANIFEST changed");
    assert_spans_readable(&db, &spans)?;
    Ok(())
}

/// a failure after the cold segment was re-encrypted and `MANIFEST` names the sealed
/// copy (here an unreadable `ivf_exclusions.bin`, which the upgrade reseals near its end) must
/// keep the plaintext object: a backup taken before the upgrade still names it.
#[test]
fn later_step_failure_keeps_plaintext_cold_object() -> Result<()> {
    let scratch = Scratch::new("tra414_later_step");
    let data = scratch.0.join("data");
    let spans: Vec<Span> = (1..=3).map(|i| span("alice", i)).collect();
    let (db, failing) = open_with_failing_cold_store(&data, &spans)?;
    let store: Arc<dyn ObjectStore> = failing;
    let plain_keys = cold_segment_keys(store.as_ref())?;
    assert_eq!(plain_keys.len(), 1, "{plain_keys:?}");
    let plain_bytes = store.get(&plain_keys[0])?;

    fs::write(data.join("ivf_exclusions.bin"), b"not an exclusion journal")?;
    let rotated = db.rotate_encryption_key(1, TDE_KEY);
    assert!(rotated.is_err(), "the unreadable exclusion journal must fail the upgrade");

    let keys_after = cold_segment_keys(store.as_ref())?;
    assert_eq!(
        keys_after.len(),
        2,
        "precondition: the sealed copy was uploaded before the failing step: {keys_after:?}"
    );
    assert!(
        store.exists(&plain_keys[0])?,
        "a failure after the re-encrypt must keep the plaintext cold object"
    );
    assert_eq!(store.get(&plain_keys[0])?, plain_bytes);
    Ok(())
}

fn eval_score(n: u64) -> trajectdb::EvalScore {
    trajectdb::EvalScore {
        score_id: format!("s{n:08}"),
        trace_id: TraceId::new_random(),
        span_id: None,
        name: "quality".into(),
        value_num: Some(0.9),
        value_bool: None,
        value_cat: None,
        source: trajectdb::ScoreSource::Heuristic,
        evaluator_version: String::new(),
        rationale: String::new(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: BASE_NS + n,
        version_ns: BASE_NS + n,
    }
}

/// On an `object_store_primary` node a flush publishes eval `.tsst` files to the shared
/// object-store manifest. The upgrade would overwrite those objects under their existing keys,
/// which that manifest still lists with the old SST id and size, so it is refused before
/// anything changes: no key ring is installed, no object or `LSM_MANIFEST` byte changes, and the
/// node keeps accepting writes.
#[test]
fn upgrade_refused_on_object_store_primary_with_remote_eval_sst() -> Result<()> {
    let scratch = Scratch::new("remote_eval_sst");
    let data = scratch.0.join("data");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let mut cfg = config(&data);
    cfg.cold_store = Some(store.clone());
    cfg.object_store_primary = true;
    cfg.object_store_prefix = "remote-eval-sst/shard-0".to_string();
    let db = TrajectDb::open(cfg)?;
    for n in 1..=3 {
        db.put_score(eval_score(n))?;
    }
    db.flush()?;
    let objects_before = object_snapshot(store.as_ref())?;
    assert!(
        objects_before.iter().any(|(k, _)| k.ends_with(".tsst")),
        "precondition: the flush published an eval SST: {:?}",
        objects_before.iter().map(|(k, _)| k).collect::<Vec<_>>()
    );
    assert!(
        !objects_before.iter().any(|(k, _)| k.ends_with(".tseg")),
        "precondition: no cold segment, so the cold-segment refusal does not apply"
    );
    let lsm_manifest_path = data.join("eval_lsm").join("LSM_MANIFEST");
    let lsm_manifest_before = fs::read(&lsm_manifest_path)?;

    let refused = db
        .rotate_encryption_key(1, TDE_KEY)
        .expect_err("the upgrade must be refused while a remote eval SST is published");
    assert!(
        refused.to_string().contains("remote eval .tsst files are listed in a shared object-store manifest"),
        "unexpected error: {refused}"
    );
    assert!(matches!(refused, DbError::InvalidArgument(_)), "unexpected error kind: {refused:?}");
    assert!(!db.has_key_ring(), "the refused upgrade must not install a key ring");
    assert_eq!(
        object_snapshot(store.as_ref())?,
        objects_before,
        "no remote eval SST object may be overwritten or deleted"
    );
    assert_eq!(
        fs::read(&lsm_manifest_path)?,
        lsm_manifest_before,
        "LSM_MANIFEST changed"
    );
    // The refusal happened before any store changed, so the node did not latch read-only.
    db.put_score(eval_score(4))?;
    db.ingest_spans(vec![span("bob", 4)])?;
    Ok(())
}
