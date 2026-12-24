//! Standalone repro (public APIs that predate the fix):
//! Uses ONLY APIs that existed on the pre-fix baseline (no `last_modified_secs`, no `with_gc_grace_secs`,
//! no `stateless_leases` assert) so it compiles cleanly on the pre-fix baseline, FAILS there because SQL
//! `VACUUM` called `gc_orphans(0)` and deleted the in-flight uploaded segment, and PASSES at HEAD!

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};
use std::time::{SystemTime, UNIX_EPOCH};

use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::Result;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::storage::stateless_ingest::{
    StatelessDurability, StatelessS3Config, StatelessS3ServerEngine, stateless_manifest_key,
};

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "trajectdb_tra20_old_{prefix}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_span(name: &str, ts_offset: u64) -> Span {
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: name.to_string(),
        start_ns: 1_700_000_000_000_000_000 + ts_offset,
        end_ns: 1_700_000_000_000_000_001 + ts_offset,
        ..Span::default()
    }
}

struct BlockingCasStoreOldCompat {
    inner: Arc<dyn ObjectStore>,
    target_manifest_key: String,
    armed: AtomicBool,
    reached: Arc<Barrier>,
    release: Arc<Barrier>,
}

impl ObjectStore for BlockingCasStoreOldCompat {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        self.inner.put(key, data)
    }
    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        if key == self.target_manifest_key && self.armed.swap(false, Ordering::SeqCst) {
            self.reached.wait();
            self.release.wait();
        }
        self.inner.put_if_none_match(key, data)
    }
    fn get(&self, key: &str) -> Result<Vec<u8>> {
        self.inner.get(key)
    }
    fn head_size(&self, key: &str) -> Result<Option<u64>> {
        self.inner.head_size(key)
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

#[test]
fn old_compat_vacuum_during_cas_must_not_delete_in_flight_segment() {
    let dir = TempDirGuard::new("det_race");
    let prefix = "tra20/old_compat";
    let backing: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let reached = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let target_v3 = stateless_manifest_key(prefix, 3);
    let store = Arc::new(BlockingCasStoreOldCompat {
        inner: Arc::clone(&backing),
        target_manifest_key: target_v3,
        armed: AtomicBool::new(true),
        reached: Arc::clone(&reached),
        release: Arc::clone(&release),
    });

    let writer_cfg = StatelessS3Config::new(prefix, dir.0.join("cache_w"))
        .with_durability(StatelessDurability::Sync)
        .with_snapshot_every(8)
        .with_manifest_poll_ttl_ms(0);
    let writer = Arc::new(
        StatelessS3ServerEngine::new(store.clone() as Arc<dyn ObjectStore>, writer_cfg, None)
            .unwrap(),
    );
    writer.ingest_sync(vec![make_span("seed1", 1)]).unwrap();
    writer.ingest_sync(vec![make_span("seed2", 2)]).unwrap();

    let vac_cfg = StatelessS3Config::new(prefix, dir.0.join("cache_v"))
        .with_durability(StatelessDurability::Sync)
        .with_manifest_poll_ttl_ms(0);
    let vac_db = TrajectDb::open(
        DbConfig::new(dir.0.join("vac_db"))
            .with_stateless_s3(Arc::clone(&backing), vac_cfg),
    )
    .unwrap();

    let target_span = make_span("in_flight_v3", 3);
    let target_sid = target_span.span_id;
    let w_clone = Arc::clone(&writer);
    let writer_thread = std::thread::spawn(move || w_clone.ingest_sync(vec![target_span]));

    reached.wait();
    vac_db.query("VACUUM").expect("SQL VACUUM");
    release.wait();

    let receipt = writer_thread
        .join()
        .unwrap()
        .expect("in-flight ingest must succeed cleanly");
    let seg_key = receipt.segment_key.expect("segment_key");
    assert!(
        backing.exists(&seg_key).unwrap(),
        "TRA-20: SQL VACUUM deleted in-flight uploaded segment '{seg_key}'!"
    );
    if let Some(ref tk) = receipt.tidx_key {
        assert!(
            backing.exists(tk).unwrap(),
            "TRA-20: SQL VACUUM deleted in-flight uploaded tidx '{tk}'!"
        );
    }

    let reader = StatelessS3ServerEngine::new(
        Arc::clone(&backing),
        StatelessS3Config::new(prefix, dir.0.join("cache_r"))
            .with_durability(StatelessDurability::Sync)
            .with_manifest_poll_ttl_ms(0),
        None,
    )
    .unwrap();
    let all = reader.read_all_spans(None, None).unwrap();
    assert!(all.iter().any(|s| s.span_id == target_sid));
    assert_eq!(all.len(), 3);
}
