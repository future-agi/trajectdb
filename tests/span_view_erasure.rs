use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use trajectdb::codec::json::JsonValue;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::storage::stateless_ingest::{
    stateless_state_key, StatelessS3Config, StatelessS3ServerEngine,
};
use trajectdb::{DbConfig, RetentionPolicy, TrajectDb};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("span_views_{}", SpanId::new_random().to_hex())))
    }

    fn open(&self) -> Result<TrajectDb> {
        Ok(TrajectDb::open(DbConfig::new(&self.0))?)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn seed(db: &TrajectDb) -> Result<Vec<TraceId>> {
    db.query("CREATE MATERIALIZED VIEW per_user ENGINE = AggregatingMergeTree ORDER BY user_id \
              AS SELECT user_id, count() AS n, sum(cost_usd) AS cost FROM spans GROUP BY user_id")?;
    db.query("CREATE MATERIALIZED VIEW per_model ENGINE = AggregatingMergeTree ORDER BY model \
              AS SELECT model, count() AS n, sum(cost_usd) AS cost, max(cost_usd) AS peak \
              FROM spans GROUP BY model")?;
    db.query("CREATE ROLLUP VIEW usage_buckets BUCKET 60s GROUP BY user_id METRICS COUNT, SUM(cost_usd)")?;
    let mut traces = Vec::new();
    let mut spans = Vec::new();
    for (user, cost) in [("alice", 1.0), ("alice", 1.0), ("alice", 5.0), ("bob", 2.0), ("bob", 2.0)] {
        let trace_id = TraceId::new_random();
        if user == "alice" {
            traces.push(trace_id);
        }
        spans.push(Span {
            trace_id,
            span_id: SpanId::new_random(),
            name: "request".into(),
            user_id: user.into(),
            model: "m1".into(),
            cost_usd: cost,
            start_ns: 1_760_000_040_000_000_000,
            end_ns: 1_760_000_040_001_000_000,
            ..Span::default()
        });
    }
    db.ingest_spans(spans)?;
    check_views(db, true)?;
    Ok(traces)
}

fn check_views(db: &TrajectDb, alice: bool) -> Result<()> {
    let mut expected = vec![("bob", 2, 4)];
    if alice {
        expected.push(("alice", 3, 7));
    }
    let buckets = db.query_rollup_view("usage_buckets", "", None, None)?;
    for (rows, offset) in [
        (db.query("SELECT * FROM per_user")?.rows, 0),
        (db.query("SELECT user_id, count(), sum(cost_usd) FROM spans GROUP BY user_id")?.rows, 0),
        (buckets.rows, 1),
    ] {
        assert_eq!(rows.len(), expected.len(), "{rows:?}");
        for &(user, n, cost) in &expected {
            assert!(rows.iter().any(|r| {
                r[offset].as_str() == Some(user)
                    && r[offset + 1].as_i64() == Some(n)
                    && r[offset + 2].as_i64() == Some(cost)
            }), "missing {user} {n} {cost} in {rows:?}");
        }
    }
    let model = db.query("SELECT * FROM per_model")?;
    assert_eq!(model.rows.len(), 1);
    assert_eq!(model.rows[0][0].as_str(), Some("m1"));
    let metrics: Vec<_> = model.rows[0][1..].iter().map(JsonValue::as_i64).collect();
    let expected: [i64; 3] = if alice { [5, 11, 5] } else { [2, 4, 2] };
    assert_eq!(metrics, expected.map(Some));
    Ok(())
}

fn check_files(root: &Path, alice: bool) -> Result<()> {
    // This fixture uses plaintext checkpoints and uncompressed seen blocks.
    // Inspect all generations, not just the one referenced by the current .bin.
    let mut bob_in_bin = false;
    let mut bob_in_seen = false;
    for entry in fs::read_dir(root.join("mv_states"))? {
        let path = entry?.path();
        let bytes = fs::read(&path)?;
        let user_state = path.file_name().is_some_and(|n| n.to_string_lossy().starts_with("per_user."))
            && path.extension().is_some_and(|ext| ext == "bin" || ext == "sst");
        assert_eq!(
            bytes.windows(5).any(|w| w == b"alice"),
            alice && user_state,
            "{path:?}"
        );
        if bytes.windows(3).any(|w| w == b"bob") {
            bob_in_bin |= path.extension().is_some_and(|ext| ext == "bin");
            bob_in_seen |= path.extension().is_some_and(|ext| ext == "sst");
        }
    }
    assert!(bob_in_bin && bob_in_seen);
    Ok(())
}

#[test]
fn span_erasure_replaces_groups_and_seen_history_before_vacuum() -> Result<()> {
    for operation in [
        "DELETE USER 'alice'",
        "DELETE FROM spans WHERE user_id = 'alice'",
        "ALTER TABLE spans DELETE WHERE user_id = 'alice'",
        "DELETE FROM spans WHERE cost_usd = 5 OR cost_usd = 1",
        "purge",
        "rebalance",
    ] {
        let dir = TestDir::new();
        let db = dir.open()?;
        let traces = seed(&db)?;
        let wal = fs::read(dir.0.join("mv_states/per_user.wal"))?;
        assert!(wal.windows(5).any(|w| w == b"alice"));
        db.query("FLUSH")?;
        db.mv_catalog().flush()?;
        check_files(&dir.0, true)?;
        match operation {
            "purge" => {
                for tid in traces {
                    db.query(&format!("PURGE TRACE '{}'", tid.to_hex()))?;
                }
            }
            "rebalance" => assert_eq!(db.purge_trace_spans_batch(&traces)?, 3),
            sql => { db.query(sql)?; }
        }
        check_views(&db, false)?;
        check_files(&dir.0, false)?;
        db.query("VACUUM")?;
        check_views(&db, false)?;
        drop(db);
        let reopened = dir.open()?;
        check_views(&reopened, false)?;
        check_files(&dir.0, false)?;
    }
    Ok(())
}

#[test]
fn interrupted_predicate_delete_blocks_reads_then_recovers_without_a_purge_wal_record() -> Result<()> {
    let dir = TestDir::new();
    let db = dir.open()?;
    seed(&db)?;
    db.query("FLUSH")?;
    db.mv_catalog().flush()?;
    // Force checkpoint rename to fail after the deletion vector has landed.
    let path = dir.0.join("mv_states/per_user.bin");
    let saved = dir.0.join("saved.bin");
    fs::rename(&path, &saved)?;
    fs::create_dir(&path)?;
    assert!(db.query("DELETE FROM spans WHERE user_id = 'alice'").is_err());
    assert!(db.query("SELECT * FROM per_user").is_err());
    assert!(db.query_rollup_view("usage_buckets", "", None, None).is_err());
    drop(db);
    fs::remove_dir(&path)?;
    fs::rename(saved, path)?;
    let reopened = dir.open()?;
    check_views(&reopened, false)?;
    check_files(&dir.0, false)?;
    reopened.query("DELETE FROM spans")?;
    assert!(reopened.query("SELECT * FROM per_user")?.rows.is_empty());
    assert!(reopened.query_rollup_view("usage_buckets", "", None, None)?.rows.is_empty());
    Ok(())
}

#[test]
fn retry_after_checkpoint_failure_recovers_even_when_no_more_spans_match() -> Result<()> {
    let dir = TestDir::new();
    let db = dir.open()?;
    seed(&db)?;
    db.flush()?;
    db.mv_catalog().flush()?;
    let path = dir.0.join("mv_states/per_user.bin");
    let saved = dir.0.join("saved.bin");
    fs::rename(&path, &saved)?;
    fs::create_dir(&path)?;
    assert!(db.delete_user_data("alice").is_err());
    assert!(db.query("SELECT * FROM per_user").is_err());
    fs::remove_dir(&path)?;
    fs::rename(saved, path)?;
    let result = db.delete_user_data("alice")?;
    assert_eq!(result.get("spans_purged").and_then(JsonValue::as_i64), Some(0));
    check_views(&db, false)?;
    check_files(&dir.0, false)
}

#[test]
fn replay_and_replica_rebuild_from_surviving_memtable_rows() -> Result<()> {
    let leader_dir = TestDir::new();
    let follower_dir = TestDir::new();
    let leader = leader_dir.open()?;
    let follower = follower_dir.open()?;
    seed(&follower)?;
    leader.delete_user_data("alice")?;
    follower.apply_replicated_wal_entries(leader.wal_entries_since(0, 100)?)?;
    check_views(&follower, false)?;
    drop(follower);
    check_views(&follower_dir.open()?, false)
}

#[test]
fn local_rebuild_resolves_versions_without_reading_unused_payloads() -> Result<()> {
    let dir = TestDir::new();
    let db = dir.open()?;
    db.query(CREATE_USAGE)?;
    db.query("CREATE ROLLUP VIEW usage_buckets BUCKET 60s GROUP BY user_id METRICS COUNT")?;
    let old = versioned("former", 1, false);
    let mut live = versioned("bob", 2, false);
    live.trace_id = old.trace_id;
    live.span_id = old.span_id;
    // Neither view reads the missing blob. Hydrating whole spans would fail here.
    live.output_blob_ref = Some(trajectdb::model::ids::Hash256([0xad; 32]));
    db.ingest_spans(vec![old, versioned("alice", 1, false)])?;
    db.flush()?;
    db.ingest_spans(vec![live])?;
    db.delete_user_data("alice")?;
    // The flushed v1 row loses to the unflushed v2 row of the same key.
    let rows = db.query("SELECT * FROM usage_mv")?.rows;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0][0].as_str(), Some("bob"));
    assert_eq!(rows[0][1].as_i64(), Some(1));
    let buckets = db.query_rollup_view("usage_buckets", "", None, None)?;
    assert_eq!(buckets.rows.len(), 1, "{:?}", buckets.rows);
    assert_eq!(buckets.rows[0][1].as_str(), Some("bob"));
    Ok(())
}

#[test]
fn acknowledged_unflushed_erasure_neither_fences_nor_rewrites_on_open() -> Result<()> {
    let dir = TestDir::new();
    let db = dir.open()?;
    seed(&db)?;
    // Read-only local opens mount flushed segments without replaying the WAL.
    // Flush the seed only. The acknowledged purge remains newer than the flush.
    db.flush()?;
    db.delete_user_data("alice")?;
    assert!(db.wal_last_lsn() > db.flushed_lsn());
    assert!(dir.0.join("span_views.lsn").is_file());
    let path = dir.0.join("mv_states/per_user.bin");
    let checkpoint = fs::read(&path)?;
    drop(db);
    for read_only in [true, false, false] {
        let db = TrajectDb::open(DbConfig::new(&dir.0).with_read_only(read_only))?;
        check_views(&db, false)?;
        assert_eq!(fs::read(&path)?, checkpoint, "read_only={read_only}");
        assert!(!dir.0.join("span_views.pending").exists());
    }
    Ok(())
}

#[test]
fn replica_progress_and_score_replay_survive_failed_rebuilds() -> Result<()> {
    let leader_dir = TestDir::new();
    let follower_dir = TestDir::new();
    let leader = leader_dir.open()?;
    let follower = follower_dir.open()?;
    seed(&follower)?;
    follower.query("CREATE MATERIALIZED VIEW score_counts ENGINE = AggregatingMergeTree \
        ORDER BY name AS SELECT name, count() AS n FROM scores GROUP BY name")?;
    leader.put_score(trajectdb::EvalScore {
        score_id: "score-one".into(),
        trace_id: TraceId::new_random(),
        span_id: None,
        name: "quality".into(),
        value_num: Some(1.0),
        value_bool: None,
        value_cat: None,
        source: trajectdb::ScoreSource::UnitTest,
        evaluator_version: String::new(),
        rationale: String::new(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: 1,
        version_ns: 1,
    })?;
    leader.delete_user_data("alice")?;
    let entries = leader.wal_entries_since(0, 100)?;
    let applied_lsn = entries.last().ok_or("missing leader WAL")?.lsn;
    // Reject the final acknowledgement, not the base mutation or the MV checkpoints.
    let fault = follower_dir.0.join("span_views.lsn");
    fs::create_dir(&fault)?;
    assert!(follower.apply_replicated_wal_entries(entries).is_err());
    drop(follower);
    for _ in 0..2 {
        // The open-time rebuild fails the same way, but base tables stay available.
        let db = follower_dir.open()?;
        assert_eq!(db.last_replicated_lsn(), applied_lsn);
        assert_eq!(db.query("SELECT user_id FROM spans")?.rows.len(), 2);
        assert!(db.query("SELECT * FROM per_user").is_err());
        assert!(db.query_rollup_view("usage_buckets", "", None, None).is_err());
        assert!(follower_dir.0.join("span_views.pending").is_file());
        let report = db.doctor_report();
        assert_eq!(report.get("span_view_rebuild_pending"), Some(&JsonValue::Bool(true)));
        assert_eq!(report.get("span_view_rebuild_error").and_then(JsonValue::as_str), Some("ERR_IO"));
        let scores = db.query("SELECT * FROM score_counts")?;
        assert_eq!(scores.rows.len(), 1, "{:?}", scores.rows);
        assert_eq!(scores.rows[0][1].as_i64(), Some(1));
    }
    fs::remove_dir(&fault)?;
    let recovered = follower_dir.open()?;
    assert!(!follower_dir.0.join("span_views.pending").exists());
    let report = recovered.doctor_report();
    assert_eq!(report.get("span_view_rebuild_pending"), Some(&JsonValue::Bool(false)));
    assert_eq!(report.get("span_view_rebuild_error"), Some(&JsonValue::Null));
    assert_eq!(recovered.apply_replicated_wal_entries(leader.wal_entries_since(0, 100)?)?, 0);
    check_views(&recovered, false)
}

#[test]
fn encrypted_view_rebuild_reopens_with_survivors_only() -> Result<()> {
    let dir = TestDir::new();
    let ring = trajectdb::crypto::aead::KeyRing::new(1, [0x34; 32]);
    let open = || {
        let mut cfg = DbConfig::new(&dir.0);
        cfg.key_ring = Some(ring.clone());
        TrajectDb::open(cfg)
    };
    let db = open()?;
    seed(&db)?;
    db.mv_catalog().flush()?;
    db.delete_user_data("alice")?;
    check_views(&db, false)?;
    db.query("VACUUM")?;
    drop(db);
    check_views(&open()?, false)
}

#[test]
fn stateless_erasure_survives_fresh_catalog_restore() -> Result<()> {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let dir = TestDir::new();
    let open = |node: &str| {
        let cfg = StatelessS3Config::new("span-views", dir.0.join(node)).with_manifest_poll_ttl_ms(0);
        TrajectDb::open_stateless_s3(Arc::clone(&store), cfg, None)
    };
    let writer = open("writer")?;
    seed(&writer)?;
    writer.query("DELETE USER 'alice'")?;
    check_views(&writer, false)?;
    drop(writer);
    check_views(&open("reader")?, false)
}

fn versioned(user: &str, version: i64, deleted: bool) -> Span {
    let mut sp = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "request".into(),
        user_id: user.into(),
        cost_usd: 2.0,
        start_ns: 1_760_000_040_000_000_000,
        end_ns: 1_760_000_040_001_000_000,
        ..Span::default()
    };
    sp.attributes.insert("_peerdb_version".into(), JsonValue::Int(version));
    sp.attributes.insert("_peerdb_is_deleted".into(), JsonValue::Bool(deleted));
    sp
}

const CREATE_USAGE: &str = "CREATE MATERIALIZED VIEW usage_mv ENGINE = AggregatingMergeTree \
    ORDER BY user_id AS SELECT user_id, count() AS n, sum(cost_usd) AS cost FROM spans GROUP BY user_id";

#[test]
fn lww_tombstones_retract_without_backfilling_non_populate_views() -> Result<()> {
    for remote in [false, true] {
        let dir = TestDir::new();
        let db = if remote {
            TrajectDb::open_stateless_s3(
                Arc::new(InMemoryObjectStore::new()),
                StatelessS3Config::new("lww", &dir.0),
                None,
            )?
        } else {
            dir.open()?
        };
        db.ingest_spans_lww(vec![versioned("historical", 1, false)])?;
        db.query(CREATE_USAGE)?;
        let live = versioned("alice", 1, false);
        db.ingest_spans_lww(vec![live.clone()])?;
        db.mv_catalog().flush()?;
        let rows = db.query("SELECT * FROM usage_mv")?.rows;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0][0].as_str(), Some("alice"));
        db.ingest_spans_lww(vec![versioned("never_seen", 2, true)])?;
        assert_eq!(db.query("SELECT * FROM usage_mv")?.rows, rows);
        let mut tomb = versioned("alice", 2, true);
        tomb.trace_id = live.trace_id;
        tomb.span_id = live.span_id;
        db.ingest_spans_lww(vec![tomb, versioned("bob", 1, false)])?;
        let rows = db.query("SELECT * FROM usage_mv")?.rows;
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0][0].as_str(), Some("bob"));
        assert_eq!(rows[0][1].as_i64(), Some(1));
        assert_eq!(rows[0][2].as_i64(), Some(2));
    }
    Ok(())
}

#[test]
fn stateless_delete_retires_older_versions_and_preserves_tombstone_watermarks() -> Result<()> {
    let dir = TestDir::new();
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let open = || TrajectDb::open_stateless_s3(
        Arc::clone(&store), StatelessS3Config::new("versions", &dir.0), None,
    );
    let db = open()?;
    db.query(CREATE_USAGE)?;
    let old = versioned("former", 1, false);
    let mut new = versioned("alice", 2, false);
    new.trace_id = old.trace_id;
    new.span_id = old.span_id;
    let stale = versioned("stale", 1, false);
    let mut deleted = versioned("stale", 2, true);
    deleted.trace_id = stale.trace_id;
    deleted.span_id = stale.span_id;
    db.ingest_spans_lww(vec![old, versioned("alice", 1, false), versioned("bob", 1, false)])?;
    db.ingest_spans_lww(vec![new, versioned("carol", 1, false)])?;
    db.ingest_spans_lww(vec![deleted])?;
    assert_eq!(db.query("SELECT * FROM usage_mv")?.rows.len(), 3);
    db.query("DELETE FROM spans WHERE user_id = 'alice'")?;
    let s3 = db.stateless_s3().ok_or("expected stateless engine")?;
    assert_eq!(s3.list_active_segments()?.len(), 3);
    drop(db);
    let db = open()?;
    // Plain ingest circumvention the in-memory LWW watermark check. Both the
    // manifest and the rebuilt MV must still prefer the persisted tombstone.
    db.ingest_spans(vec![stale])?;
    for sql in ["SELECT user_id FROM spans", "SELECT * FROM usage_mv"] {
        let rows = db.query(sql)?.rows;
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert!(rows.iter().any(|r| r[0].as_str() == Some("bob")));
        assert!(rows.iter().any(|r| r[0].as_str() == Some("carol")));
    }
    Ok(())
}

#[test]
fn stateless_delete_rebases_over_an_append_after_planning() -> Result<()> {
    struct AppendOnFence {
        inner: Arc<dyn ObjectStore>,
        other: StatelessS3ServerEngine,
    }
    impl ObjectStore for AppendOnFence {
        fn put(&self, key: &str, bytes: &[u8]) -> trajectdb::Result<()> {
            self.inner.put(key, bytes)?;
            if key.ends_with("/span_views.pending") {
                self.other.ingest_sync(vec![versioned("concurrent", 1, false)])?;
            }
            Ok(())
        }
        fn put_if_none_match(&self, key: &str, bytes: &[u8]) -> trajectdb::Result<bool> {
            self.inner.put_if_none_match(key, bytes)
        }
        fn get(&self, key: &str) -> trajectdb::Result<Vec<u8>> {
            self.inner.get(key)
        }
        fn get_range(&self, key: &str, start: u64, end: u64) -> trajectdb::Result<Vec<u8>> {
            self.inner.get_range(key, start, end)
        }
        fn exists(&self, key: &str) -> trajectdb::Result<bool> {
            self.inner.exists(key)
        }
        fn delete(&self, key: &str) -> trajectdb::Result<()> {
            self.inner.delete(key)
        }
        fn list(&self, prefix: &str) -> trajectdb::Result<Vec<String>> {
            self.inner.list(prefix)
        }
    }
    let dir = TestDir::new();
    let inner: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let other = StatelessS3ServerEngine::new(
        Arc::clone(&inner), StatelessS3Config::new("append", dir.0.join("other")), None,
    )?;
    let db = TrajectDb::open_stateless_s3(
        Arc::new(AppendOnFence { inner, other }),
        StatelessS3Config::new("append", dir.0.join("writer")),
        None,
    )?;
    db.query(CREATE_USAGE)?;
    db.ingest_spans(vec![versioned("alice", 1, false), versioned("bob", 1, false)])?;
    assert_eq!(db.query("SELECT * FROM usage_mv")?.rows.len(), 2);
    db.delete_user_data("alice")?;
    for sql in ["SELECT user_id FROM spans", "SELECT * FROM usage_mv"] {
        let rows = db.query(sql)?.rows;
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert!(rows.iter().any(|r| r[0].as_str() == Some("bob")));
        assert!(rows.iter().any(|r| r[0].as_str() == Some("concurrent")));
    }
    Ok(())
}

/// Fails the next catalog bundle publish once armed.
struct FailCatalogOnce {
    store: InMemoryObjectStore,
    armed: AtomicBool,
}

impl ObjectStore for FailCatalogOnce {
    fn put(&self, key: &str, bytes: &[u8]) -> trajectdb::Result<()> {
        if key.ends_with("/catalog_bundle.json") && self.armed.swap(false, Ordering::SeqCst) {
            return Err(trajectdb::DbError::Storage("catalog write fault".into()));
        }
        self.store.put(key, bytes)
    }
    fn put_if_none_match(&self, key: &str, bytes: &[u8]) -> trajectdb::Result<bool> {
        self.store.put_if_none_match(key, bytes)
    }
    fn get(&self, key: &str) -> trajectdb::Result<Vec<u8>> {
        self.store.get(key)
    }
    fn get_range(&self, key: &str, start: u64, end: u64) -> trajectdb::Result<Vec<u8>> {
        self.store.get_range(key, start, end)
    }
    fn exists(&self, key: &str) -> trajectdb::Result<bool> {
        self.store.exists(key)
    }
    fn delete(&self, key: &str) -> trajectdb::Result<()> {
        self.store.delete(key)
    }
    fn list(&self, prefix: &str) -> trajectdb::Result<Vec<String>> {
        self.store.list(prefix)
    }
}

#[test]
fn stateless_pending_rebuild_preserves_custom_table_writes() -> Result<()> {
    let dir = TestDir::new();
    let store = Arc::new(FailCatalogOnce {
        store: InMemoryObjectStore::new(),
        armed: AtomicBool::new(false),
    });
    let open = |node: &str| {
        let shared: Arc<dyn ObjectStore> = store.clone();
        TrajectDb::open_stateless_s3(
            shared,
            StatelessS3Config::new("catalog-retry", dir.0.join(node)),
            None,
        )
    };
    let db = open("writer")?;
    seed(&db)?;
    let bundle = stateless_state_key("catalog-retry", "catalog_bundle.json")?;
    let before = store.get(&bundle)?;
    store.armed.store(true, Ordering::SeqCst);
    assert!(db.delete_user_data("alice").is_err());
    assert!(db.query("SELECT * FROM per_user").is_err());
    db.query("CREATE TABLE archive_ids (id Int64) ENGINE = MergeTree ORDER BY id")?;
    db.query("INSERT INTO archive_ids (id) VALUES (42)")?;
    db.query("FLUSH")?;
    let after = store.get(&bundle)?;
    assert!(after != before, "a pending rebuild suppressed unrelated catalog changes");
    let prior_files = bundle_files(&before)?;
    let pending_files = bundle_files(&after)?;
    for name in ["mv_catalog.json", "mv_states/per_user.wal", "streaming/incremental_mvs.timv"] {
        assert!(prior_files.contains_key(name), "{name} missing before the erasure");
        assert_eq!(pending_files.get(name), prior_files.get(name), "{name}");
    }
    assert!(store.exists(&stateless_state_key("catalog-retry", "span_views.pending")?)?);
    drop(db);
    let recovered = open("recovered")?;
    let ids = recovered.query("SELECT id FROM archive_ids")?.rows;
    assert_eq!(ids.len(), 1, "{ids:?}");
    assert_eq!(ids[0][0].as_i64(), Some(42));
    check_views(&recovered, false)
}

#[test]
fn stateless_delete_retires_emptied_segments_in_one_commit() -> Result<()> {
    let dir = TestDir::new();
    let db = TrajectDb::open_stateless_s3(
        Arc::new(InMemoryObjectStore::new()),
        StatelessS3Config::new("delete-cost", &dir.0),
        None,
    )?;
    db.query(CREATE_USAGE)?;
    for _ in 0..3 {
        db.ingest_spans(vec![versioned("alice", 1, false)])?;
        db.ingest_spans(vec![versioned("alice", 1, false), versioned("bob", 1, false)])?;
    }
    let s3 = db.stateless_s3().ok_or("missing stateless engine")?;
    assert_eq!(s3.list_active_segments()?.len(), 6);
    let before = s3.stats().ingest;
    db.delete_user_data("alice")?;
    let after = s3.stats().ingest;
    // Three in-place partial replacements, then one commit retiring the three
    // segments that kept no rows. Every replacement keeps its input's rank.
    assert_eq!(after.full_snapshot_commits - before.full_snapshot_commits, 4);
    assert_eq!(after.delta_commits, before.delta_commits);
    assert_eq!(s3.list_active_segments()?.len(), 3);
    let rows = db.query("SELECT * FROM usage_mv")?.rows;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0][0].as_str(), Some("bob"));
    assert_eq!(rows[0][1].as_i64(), Some(3));
    Ok(())
}

/// The `files` map of a published stateless `catalog_bundle.json`.
fn bundle_files(bytes: &[u8]) -> Result<std::collections::BTreeMap<String, JsonValue>> {
    let bundle = trajectdb::codec::json::parse(std::str::from_utf8(bytes)?)?;
    let files = bundle
        .get("files")
        .and_then(JsonValue::as_object)
        .ok_or("catalog bundle has no files map")?;
    Ok(files.clone())
}

/// With only rollup views, span batches do not publish the catalog bundle. The first batch
/// that updates a rollup view in a process publishes a rollup checkpoint: the snapshot and
/// the list of committed segments it holds, and no other entry changes. Later plain and LWW
/// batches publish nothing; a replacement node feeds their segments to the rollups at open.
/// An erasure still publishes the erased state at once.
#[test]
fn stateless_rollup_only_ingest_publishes_checkpoints_not_batches() -> Result<()> {
    const ROLLUP_SNAPSHOT: &str = "streaming/incremental_mvs.timv";
    const ROLLUP_COVERAGE: &str = "streaming/incremental_mvs.covered";
    let dir = TestDir::new();
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let db = TrajectDb::open_stateless_s3(
        Arc::clone(&store), StatelessS3Config::new("rollup-only", &dir.0), None,
    )?;
    db.query("CREATE ROLLUP VIEW usage_buckets BUCKET 60s GROUP BY user_id METRICS COUNT")?;
    let bundle = stateless_state_key("rollup-only", "catalog_bundle.json")?;
    let before = store.get(&bundle)?;
    db.ingest_spans(vec![versioned("alice", 1, false)])?;
    let checkpoint = store.get(&bundle)?;
    let mut old_files = bundle_files(&before)?;
    let mut new_files = bundle_files(&checkpoint)?;
    assert!(!old_files.contains_key(ROLLUP_COVERAGE));
    new_files
        .remove(ROLLUP_COVERAGE)
        .ok_or("the checkpoint lists the segments its snapshot holds")?;
    let old_snapshot = old_files.remove(ROLLUP_SNAPSHOT).ok_or("no rollup snapshot before")?;
    let new_snapshot = new_files.remove(ROLLUP_SNAPSHOT).ok_or("no rollup snapshot after")?;
    assert_ne!(new_snapshot, old_snapshot, "the checkpoint carries the current rollup snapshot");
    assert_eq!(new_files, old_files, "only the rollup checkpoint may change");
    db.ingest_spans(vec![versioned("carol", 1, false)])?;
    assert_eq!(store.get(&bundle)?, checkpoint, "a plain batch publishes no bundle");
    db.ingest_spans_lww(vec![versioned("bob", 1, false)])?;
    assert_eq!(db.query_rollup_view("usage_buckets", "", None, None)?.rows.len(), 3);
    assert_eq!(store.get(&bundle)?, checkpoint);
    db.delete_user_data("alice")?;
    let erased = store.get(&bundle)?;
    assert_ne!(erased, before);
    assert_ne!(erased, checkpoint);
    assert_eq!(db.query_rollup_view("usage_buckets", "", None, None)?.rows.len(), 2);
    Ok(())
}

/// Stateless rollup record runs hold the group key of each span, here `user_id`, and are
/// stored as content-addressed objects under `stateless_state/state_blobs/`. After `DELETE
/// USER`, and again after `VACUUM`, no object under `stateless_state/` holds the erased value,
/// neither a blob nor a file inline in the catalog bundle, and a fresh pod restores the
/// rebuilt rollup.
#[test]
fn stateless_rollup_erasure_deletes_the_run_blobs_that_held_the_user() -> Result<()> {
    const PREFIX: &str = "rollup-blob-erasure";
    const ERASED: &str = "erase-me-user-7f3a";
    // More spans than a view keeps in memory, so the first checkpoint moves the records to a
    // run; one in 70 belongs to the erased user.
    const SPANS: u32 = 70_000;
    let dir = TestDir::new();
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let open = |node: &str| {
        TrajectDb::open_stateless_s3(
            Arc::clone(&store),
            StatelessS3Config::new(PREFIX, dir.0.join(node)).with_manifest_poll_ttl_ms(0),
            None,
        )
    };
    let state_prefix = stateless_state_key(PREFIX, "catalog_bundle.json")?
        .trim_end_matches("catalog_bundle.json")
        .to_string();
    // Objects under `stateless_state/` that hold `value`, also inside the bundle's inline files.
    let holders = |value: &[u8]| -> Result<Vec<String>> {
        let mut found = Vec::new();
        for key in store.list(&state_prefix)? {
            let bytes = store.get(&key)?;
            let mut contents = vec![bytes.clone()];
            if key.ends_with("catalog_bundle.json") {
                for entry in bundle_files(&bytes)?.values() {
                    if let Some(b64) = entry.as_str() {
                        contents.push(trajectdb::codec::base64::base64_decode(b64)?);
                    }
                }
            }
            if contents.iter().any(|c| c.windows(value.len()).any(|w| w == value)) {
                found.push(key);
            }
        }
        Ok(found)
    };
    let total = |db: &TrajectDb| -> Result<u64> {
        let res = db.query_rollup_view("per_user", "", None, None)?;
        let c = res.columns.iter().position(|c| c == "count").ok_or("no count column")?;
        Ok(res.rows.iter().filter_map(|r| r[c].as_u64()).sum())
    };
    let kept = u64::from(SPANS - SPANS / 70);

    let db = open("writer")?;
    db.query("CREATE ROLLUP VIEW per_user BUCKET 60s GROUP BY user_id METRICS COUNT")?;
    let spans: Vec<Span> = (0..SPANS)
        .map(|i| versioned(if i % 70 == 0 { ERASED } else { "kept-user" }, 1, false))
        .collect();
    db.ingest_spans(spans)?;
    db.flush()?;
    let before = holders(ERASED.as_bytes())?;
    assert!(
        before.iter().any(|key| key.contains("/state_blobs/")),
        "the fixture must hold the erased user's records in a run blob: {before:?}"
    );
    // The rollup snapshot holds the erased user's group key too, and the bundle lists it by
    // hash as a blob, so the checks below also pin that the erasure deletes that blob at once.
    let published = store.get(&format!("{state_prefix}catalog_bundle.json"))?;
    let snapshot = bundle_files(&published)?
        .remove("streaming/incremental_mvs.timv")
        .ok_or("the bundle lists no rollup snapshot")?;
    let snapshot_hash = snapshot
        .get("blake3")
        .and_then(JsonValue::as_str)
        .ok_or("the bundle does not list the rollup snapshot by hash")?;
    let snapshot_key = format!("{state_prefix}state_blobs/{snapshot_hash}");
    assert!(
        before.contains(&snapshot_key),
        "the rollup snapshot blob must hold the erased user's group key: {before:?}"
    );

    db.delete_user_data(ERASED)?;
    assert_eq!(holders(ERASED.as_bytes())?, Vec::<String>::new(), "after DELETE USER");
    db.vacuum()?;
    assert_eq!(holders(ERASED.as_bytes())?, Vec::<String>::new(), "after VACUUM");
    assert_eq!(db.query_rollup_view("per_user", "", None, None)?.rows.len(), 1);
    assert_eq!(total(&db)?, kept);
    drop(db);

    // Every blob the published bundle lists is still stored: a fresh pod restores the rollup.
    let fresh = open("fresh")?;
    assert_eq!(fresh.query_rollup_view("per_user", "", None, None)?.rows.len(), 1);
    assert_eq!(total(&fresh)?, kept);
    Ok(())
}

#[test]
fn raw_retention_keeps_aggregate_history_across_reopen() -> Result<()> {
    let dir = TestDir::new();
    let db = dir.open()?;
    seed(&db)?;
    db.flush()?;
    db.set_retention_policy(RetentionPolicy {
        warm_after_secs: None,
        cold_after_secs: None,
        tape_after_secs: None,
        expire_after_secs: Some(60),
        ..RetentionPolicy::default()
    })?;
    let result = db.apply_retention(None, None, Some(1_760_007_240_000_000_000))?;
    assert_eq!(result.get("expired").and_then(JsonValue::as_i64), Some(1));
    assert!(db.query("SELECT user_id FROM spans")?.rows.is_empty());
    assert!(!db.mv_catalog().is_span_coverage_valid());
    assert_eq!(db.query("SELECT * FROM per_user")?.rows.len(), 2);
    db.mv_catalog().flush()?;
    drop(db);
    let reopened = dir.open()?;
    assert_eq!(reopened.query("SELECT * FROM per_user")?.rows.len(), 2);
    assert_eq!(reopened.query_rollup_view("usage_buckets", "", None, None)?.rows.len(), 2);
    Ok(())
}

#[test]
fn read_only_open_never_acknowledges_shared_recovery() -> Result<()> {
    let dir = TestDir::new();
    let db = dir.open()?;
    seed(&db)?;
    db.flush()?;
    db.mv_catalog().flush()?;
    drop(db);
    let checkpoint = dir.0.join("mv_states/per_user.bin");
    let saved = fs::read(&checkpoint)?;
    let marker = dir.0.join("span_views.pending");
    fs::write(&marker, b"1")?;
    let reader = TrajectDb::open(DbConfig::new(&dir.0).with_read_only(true))?;
    assert!(reader.query("SELECT * FROM per_user").is_err());
    assert!(reader.query_rollup_view("usage_buckets", "", None, None).is_err());
    drop(reader);
    assert_eq!(fs::read(marker)?, b"1");
    assert_eq!(fs::read(checkpoint)?, saved);
    check_views(&dir.open()?, true)?;

    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let prefix = "shared";
    let writer = TrajectDb::open_stateless_s3(
        Arc::clone(&store), StatelessS3Config::new(prefix, dir.0.join("writer")), None,
    )?;
    seed(&writer)?;
    let bundle = stateless_state_key(prefix, "catalog_bundle.json")?;
    let marker = stateless_state_key(prefix, "span_views.pending")?;
    let saved = store.get(&bundle)?;
    store.put(&marker, b"1")?;
    let mut cfg = DbConfig::new(dir.0.join("reader")).with_read_only(true);
    cfg.stateless_s3 = Some((Arc::clone(&store), StatelessS3Config::new(prefix, dir.0.join("reader"))));
    let reader = TrajectDb::open(cfg)?;
    assert!(reader.query("SELECT * FROM per_user").is_err());
    assert!(reader.query_rollup_view("usage_buckets", "", None, None).is_err());
    drop(reader);
    assert_eq!(store.get(&marker)?, b"1");
    assert_eq!(store.get(&bundle)?, saved);
    writer.delete_user_data("alice")?;
    check_views(&writer, false)
}

#[test]
fn invalidated_legacy_checkpoint_waits_for_a_writable_upgrade() -> Result<()> {
    let dir = TestDir::new();
    let db = dir.open()?;
    db.ingest_spans(vec![versioned("historical", 1, false)])?;
    db.flush()?;
    db.query(CREATE_USAGE)?;
    db.ingest_spans(vec![versioned("bob", 1, false)])?;
    db.mv_catalog().invalidate_span_coverage();
    db.flush()?;
    db.mv_catalog().flush()?;
    assert_eq!(db.query("SELECT * FROM usage_mv")?.rows.len(), 1);
    drop(db);
    // Simulate a pre-upgrade v3 checkpoint: an unknown field of equal
    // length preserves framing, and the checksum still covers the payload.
    let path = dir.0.join("mv_states/usage_mv.bin");
    let mut bytes = fs::read(&path)?;
    let tag = b"erasure_aware";
    if let Some(pos) = bytes.windows(tag.len()).position(|w| w == tag) {
        bytes[pos..pos + tag.len()].copy_from_slice(b"legacy_marker");
        let crc = trajectdb::crypto::crc32c::crc32c(&bytes[28..]);
        bytes[24..28].copy_from_slice(&crc.to_le_bytes());
        fs::write(&path, &bytes)?;
    }
    let reader = TrajectDb::open(DbConfig::new(&dir.0).with_read_only(true))?;
    assert!(reader.query("SELECT * FROM usage_mv").is_err());
    drop(reader);
    assert_eq!(fs::read(&path)?, bytes);
    let writer = dir.open()?;
    assert_eq!(writer.query("SELECT * FROM usage_mv")?.rows.len(), 2);
    drop(writer);
    let reader = TrajectDb::open(DbConfig::new(&dir.0).with_read_only(true))?;
    assert_eq!(reader.query("SELECT * FROM usage_mv")?.rows.len(), 2);
    Ok(())
}

#[test]
fn deferred_replica_erasure_waits_for_cold_attachment() -> Result<()> {
    let dir = TestDir::new();
    let leader_dir = TestDir::new();
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let mut cfg = DbConfig::new(&dir.0);
    cfg.cold_store = Some(Arc::clone(&store));
    let db = TrajectDb::open(cfg)?;
    seed(&db)?;
    db.flush()?;
    db.set_retention_policy(RetentionPolicy {
        warm_after_secs: Some(60),
        cold_after_secs: Some(3600),
        tape_after_secs: None,
        expire_after_secs: None,
        ..RetentionPolicy::default()
    })?;
    let result = db.apply_retention(None, None, Some(1_760_007_240_000_000_000))?;
    assert_eq!(result.get("moved_cold").and_then(JsonValue::as_i64), Some(1));
    drop(db);
    let leader = leader_dir.open()?;
    leader.delete_user_data("alice")?;
    let follower = dir.open()?;
    follower.apply_replicated_wal_entries(leader.wal_entries_since(0, 100)?)?;
    assert!(follower.query("SELECT * FROM per_user").is_err());
    assert!(follower.query_rollup_view("usage_buckets", "", None, None).is_err());
    drop(follower);
    let follower = dir.open()?;
    assert!(follower.query("SELECT * FROM per_user").is_err());
    follower.attach_cold_object_store(store)?;
    check_views(&follower, false)?;
    check_files(&dir.0, false)
}

#[test]
fn stateless_replicated_wal_erasure_removes_spans_from_s3() -> Result<()> {
    use trajectdb::storage::wal::WalRecordType;

    let leader_dir = TestDir::new();
    let follower_dir = TestDir::new();
    let reader_dir = TestDir::new();
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let prefix = "replicated-erasure";

    let trace_alice = TraceId::new_random();
    let trace_purge = TraceId::new_random();
    let trace_rebalance = TraceId::new_random();
    let trace_mixed = TraceId::new_random();
    let trace_bob = TraceId::new_random();

    let span = |trace_id, name: &str, user_id: &str| Span {
        trace_id,
        span_id: SpanId::new_random(),
        name: name.into(),
        user_id: user_id.into(),
        model: "m1".into(),
        cost_usd: 1.0,
        start_ns: 1_760_000_040_000_000_000,
        end_ns: 1_760_000_040_001_000_000,
        ..Span::default()
    };

    let spans = vec![
        span(trace_alice, "alice-span", "alice"),
        span(trace_purge, "purge-trace-span", "carol"),
        span(trace_rebalance, "rebalance-span", "carol"),
        span(trace_mixed, "drop-me", "carol"),
        span(trace_mixed, "keep-me", "carol"),
        span(trace_bob, "bob-span", "bob"),
    ];

    let leader = leader_dir.open()?;
    leader.ingest_spans(spans.clone())?;
    let lsn_after_ingest = leader
        .wal_entries_since(0, 100)?
        .last()
        .map(|e| e.lsn)
        .unwrap_or(0);

    let follower = TrajectDb::open_stateless_s3(
        Arc::clone(&store),
        StatelessS3Config::new(prefix, &follower_dir.0),
        None,
    )?;
    follower.ingest_spans(spans)?;
    assert_eq!(follower.query("SELECT count() FROM spans")?.rows[0][0].as_i64(), Some(6));

    // Produce all 4 erasure WAL record types on the leader.
    leader.delete_user_data("alice")?;
    leader.purge_trace(&trace_purge)?;
    leader.purge_trace_spans_batch(&[trace_rebalance])?;
    leader.query("DELETE FROM spans WHERE name = 'drop-me'")?;

    let entries = leader.wal_entries_since(lsn_after_ingest, 200)?;
    assert!(entries.iter().any(|e| e.record_type == WalRecordType::GdprPurgeUser));
    assert!(entries.iter().any(|e| e.record_type == WalRecordType::GdprPurgeTrace));
    assert!(entries.iter().any(|e| e.record_type == WalRecordType::RebalancePruneSpans));
    assert!(entries.iter().any(|e| e.record_type == WalRecordType::SpanDelete));

    follower.apply_replicated_wal_entries(entries)?;
    drop(follower);

    // Reopen a fresh stateless reader against the same S3 store to verify S3 erasure persisted.
    let mut reader_cfg = DbConfig::new(&reader_dir.0).with_read_only(true);
    reader_cfg.stateless_s3 = Some((
        Arc::clone(&store),
        StatelessS3Config::new(prefix, &reader_dir.0),
    ));
    let reader = TrajectDb::open(reader_cfg)?;
    let rows = reader.query("SELECT name FROM spans ORDER BY name")?.rows;
    let names: Vec<_> = rows.iter().filter_map(|r| r[0].as_str()).collect();
    assert_eq!(names, vec!["bob-span", "keep-me"]);
    Ok(())
}

#[test]
fn internal_shard_prune_traces_returns_error_http_status() -> Result<()> {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let dir = TestDir::new();
    let writer = dir.open()?;
    drop(writer);
    let ro = TrajectDb::open(DbConfig::new(&dir.0).with_read_only(true))?;
    let server = trajectdb::server::http::spawn_server(ro, "127.0.0.1:0", 2)?;

    let body = format!(r#"{{"trace_ids":["{}"]}}"#, TraceId::new_random().to_hex());
    let mut stream = TcpStream::connect(&server.addr)?;
    let req = format!(
        "POST /api/v1/internal/shard/prune_traces HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        server.addr,
        body.len(),
        body
    );
    stream.write_all(req.as_bytes())?;
    stream.flush()?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw)?;
    let status: u16 = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    assert_eq!(status, 403, "expected 403 PermissionDenied, got response: {raw}");
    Ok(())
}

// ----: stateless erasure through every entry point, and cache eviction ----

const ALICE_EMAIL: &str = "alice@example.com";

fn erasure_span(trace_id: TraceId, user: &str, input: &str) -> Span {
    Span {
        trace_id,
        span_id: SpanId::new_random(),
        name: "request".into(),
        user_id: user.into(),
        model: "m1".into(),
        cost_usd: 1.0,
        start_ns: 1_760_000_040_000_000_000,
        end_ns: 1_760_000_040_001_000_000,
        input_messages: vec![trajectdb::model::span::ChatMessage {
            role: "user".into(),
            content: input.into(),
            name: None,
            tool_call_id: None,
            parts: None,
            tool_calls: Vec::new(),
        }],
        ..Span::default()
    }
}

fn count_rows(db: &TrajectDb, sql: &str) -> Result<i64> {
    db.query(sql)?
        .rows
        .first()
        .and_then(|r| r.first())
        .and_then(JsonValue::as_i64)
        .ok_or_else(|| format!("no count returned by {sql}").into())
}

fn open_stateless_writer(store: &Arc<dyn ObjectStore>, prefix: &str, dir: &Path) -> Result<TrajectDb> {
    Ok(TrajectDb::open_stateless_s3(
        Arc::clone(store),
        StatelessS3Config::new(prefix, dir).with_manifest_poll_ttl_ms(0),
        None,
    )?)
}

fn open_stateless_reader(store: &Arc<dyn ObjectStore>, prefix: &str, dir: &Path) -> Result<TrajectDb> {
    let mut cfg = DbConfig::new(dir).with_read_only(true);
    cfg.stateless_s3 = Some((
        Arc::clone(store),
        StatelessS3Config::new(prefix, dir).with_manifest_poll_ttl_ms(0),
    ));
    Ok(TrajectDb::open(cfg)?)
}

/// Positive control before any erasure: both subjects are readable, including through the
/// `input_text` predicate the general delete path evaluates.
fn assert_alice_present(db: &TrajectDb, alice: &TraceId, bob: &TraceId) -> Result<()> {
    assert_eq!(count_rows(db, "SELECT count() FROM spans WHERE user_id = 'alice'")?, 1);
    assert_eq!(count_rows(db, "SELECT count() FROM spans WHERE input_text LIKE '%alice@%'")?, 1);
    assert!(!db.get_trace_spans(alice)?.is_empty());
    assert_eq!(count_rows(db, "SELECT count() FROM spans WHERE user_id = 'bob'")?, 1);
    assert!(!db.get_trace_spans(bob)?.is_empty());
    Ok(())
}

/// Bob is the control: his row and trace survive every erasure of alice's.
fn assert_alice_erased(db: &TrajectDb, alice: &TraceId, bob: &TraceId, label: &str) -> Result<()> {
    assert_eq!(
        count_rows(db, "SELECT count() FROM spans WHERE user_id = 'bob'")?,
        1,
        "{label}: bob control row"
    );
    assert!(!db.get_trace_spans(bob)?.is_empty(), "{label}: trace B control");
    assert_eq!(
        count_rows(db, "SELECT count() FROM spans WHERE user_id = 'alice'")?,
        0,
        "{label}: alice rows"
    );
    assert_eq!(
        count_rows(db, "SELECT count() FROM spans WHERE input_text LIKE '%alice@%'")?,
        0,
        "{label}: alice input text"
    );
    assert!(db.get_trace_spans(alice)?.is_empty(), "{label}: trace A");
    Ok(())
}

fn http_call(addr: &str, method: &str, path: &str) -> Result<(u16, String)> {
    use std::io::{Read, Write};
    let mut stream = std::net::TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(30)))?;
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes())?;
    stream.flush()?;
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status: u16 = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = text.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
    Ok((status, body))
}

/// The local segment cache names files `seg_<segment_id>_<digest>.tseg`.
fn cached_segment_file(dir: &Path, segment_id: u64) -> Result<bool> {
    let prefix = format!("seg_{segment_id}_");
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if name.starts_with(&prefix) && name.ends_with(".tseg") {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Count the local segment cache files (`seg_*.tseg`) at the top level of `dir`.
fn cached_segment_files(dir: &Path) -> Result<usize> {
    let mut n = 0;
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if name.starts_with("seg_") && name.ends_with(".tseg") {
            n += 1;
        }
    }
    Ok(n)
}

/// Count NVMe range files, which live at `<dir>/<h0..2>/<stem>.tcache`.
fn tcache_files(dir: &Path) -> Result<usize> {
    let mut n = 0;
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            for sub in fs::read_dir(&path)? {
                if sub?.file_name().to_string_lossy().ends_with(".tcache") {
                    n += 1;
                }
            }
        }
    }
    Ok(n)
}

#[test]
fn stateless_erasure_entry_points_remove_rows_across_reopen_and_second_reader() -> Result<()> {
    for (n, operation) in [
        "PURGE TRACE",
        "HTTP DELETE /api/v1/traces",
        "DELETE FROM spans WHERE input_text LIKE '%alice@%'",
        "ALTER TABLE spans DELETE WHERE user_id = 'alice'",
    ]
    .into_iter()
    .enumerate()
    {
        let dir = TestDir::new();
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let prefix = format!("erasure-entry-{n}");
        let alice = TraceId::new_random();
        let bob = TraceId::new_random();
        let writer = open_stateless_writer(&store, &prefix, &dir.0.join("writer"))?;
        writer.ingest_spans(vec![erasure_span(alice, "alice", ALICE_EMAIL)])?;
        writer.ingest_spans(vec![erasure_span(bob, "bob", "bob@example.org")])?;
        assert_alice_present(&writer, &alice, &bob)?;

        match operation {
            "PURGE TRACE" => {
                let res = writer.query(&format!("PURGE TRACE '{}'", alice.to_hex()))?;
                assert_eq!(res.rows[0][1].as_i64(), Some(1), "{operation}: spans_purged");
            }
            "HTTP DELETE /api/v1/traces" => {
                let server =
                    trajectdb::server::http::spawn_server(writer.clone(), "127.0.0.1:0", 2)?;
                let path_a = format!("/api/v1/traces/{}", alice.to_hex());
                let path_b = format!("/api/v1/traces/{}", bob.to_hex());
                let (status, body) = http_call(&server.addr, "GET", &path_a)?;
                assert_eq!(status, 200, "GET trace A before the delete: {body}");
                let (status, body) = http_call(&server.addr, "DELETE", &path_a)?;
                assert_eq!(status, 200, "DELETE trace A: {body}");
                let res = trajectdb::codec::json::parse(&body)?;
                assert_eq!(
                    res.get("spans_purged").and_then(JsonValue::as_i64),
                    Some(1),
                    "DELETE trace A must report the purged span: {body}"
                );
                let (status, body) = http_call(&server.addr, "GET", &path_a)?;
                assert_eq!(status, 404, "GET trace A after the delete: {body}");
                let (status, body) = http_call(&server.addr, "GET", &path_b)?;
                assert_eq!(status, 200, "GET trace B control after the delete: {body}");
                drop(server);
            }
            sql => {
                let res = writer.query(sql)?;
                assert_eq!(res.rows[0][1].as_i64(), Some(1), "{sql}: affected rows");
            }
        }
        assert_alice_erased(&writer, &alice, &bob, &format!("{operation} (writer)"))?;
        drop(writer);
        let reopened = open_stateless_writer(&store, &prefix, &dir.0.join("reopened"))?;
        assert_alice_erased(&reopened, &alice, &bob, &format!("{operation} (reopened)"))?;
        let reader = open_stateless_reader(&store, &prefix, &dir.0.join("reader"))?;
        assert_alice_erased(&reader, &alice, &bob, &format!("{operation} (second reader)"))?;
    }
    Ok(())
}

#[test]
fn stateless_async_delete_user_before_flush_timer_erases_buffered_span() -> Result<()> {
    use trajectdb::storage::stateless_ingest::StatelessDurability;

    let dir = TestDir::new();
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let prefix = "erasure-async";
    let alice = TraceId::new_random();
    let bob = TraceId::new_random();
    let mut cfg = StatelessS3Config::new(prefix, dir.0.join("writer"))
        .with_durability(StatelessDurability::Async)
        .with_manifest_poll_ttl_ms(0);
    // Keep the flush timer far away so the delete runs while both spans are still buffered.
    cfg.flush_interval_ms = 600_000;
    let writer = TrajectDb::open_stateless_s3(Arc::clone(&store), cfg, None)?;
    writer.ingest_spans(vec![
        erasure_span(alice, "alice", ALICE_EMAIL),
        erasure_span(bob, "bob", "bob@example.org"),
    ])?;
    let s3 = writer.stateless_s3().ok_or("expected stateless engine")?;
    assert!(
        s3.list_active_segments()?.is_empty(),
        "fixture: both spans must still be buffered when DELETE USER runs"
    );
    let res = writer.query("DELETE USER 'alice'")?;
    assert_eq!(
        res.rows[0][1].as_i64(),
        Some(1),
        "DELETE USER must drain the async buffer and erase the buffered span"
    );
    s3.flush()?;
    assert_alice_erased(&writer, &alice, &bob, "async writer after flush")?;
    drop(writer);
    let reopened = open_stateless_writer(&store, prefix, &dir.0.join("reopened"))?;
    assert_alice_erased(&reopened, &alice, &bob, "async (reopened)")?;
    let reader = open_stateless_reader(&store, prefix, &dir.0.join("reader"))?;
    assert_alice_erased(&reader, &alice, &bob, "async (second reader)")?;
    Ok(())
}

#[test]
fn stateless_delete_evicts_retired_segment_from_writer_disk_cache() -> Result<()> {
    let dir = TestDir::new();
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let cache_dir = dir.0.join("writer");
    let alice = TraceId::new_random();
    let bob = TraceId::new_random();
    let writer = open_stateless_writer(&store, "erasure-cache", &cache_dir)?;
    writer.ingest_spans(vec![erasure_span(alice, "alice", ALICE_EMAIL)])?;
    writer.ingest_spans(vec![erasure_span(bob, "bob", "bob@example.org")])?;
    let s3 = writer.stateless_s3().ok_or("expected stateless engine")?;
    let mut alice_seg = None;
    let mut bob_seg = None;
    for seg in s3.list_active_segments()? {
        let users: Vec<String> = s3.read_spans(&seg, None)?.into_iter().map(|sp| sp.user_id).collect();
        if users.iter().any(|u| u == "alice") {
            alice_seg = Some(seg.segment_id);
        }
        if users.iter().any(|u| u == "bob") {
            bob_seg = Some(seg.segment_id);
        }
    }
    let alice_seg = alice_seg.ok_or("alice segment")?;
    let bob_seg = bob_seg.ok_or("bob segment")?;
    assert_ne!(alice_seg, bob_seg, "fixture: alice and bob must land in separate segments");

    // Populate the local segment cache directory with both segments.
    assert_eq!(s3.reader().scan_all()?.len(), 2);
    assert!(cached_segment_file(&cache_dir, alice_seg)?, "positive control: alice segment cached");
    assert!(cached_segment_file(&cache_dir, bob_seg)?, "positive control: bob segment cached");

    let res = writer.query("DELETE USER 'alice'")?;
    assert_eq!(res.rows[0][1].as_i64(), Some(1));
    assert!(
        !cached_segment_file(&cache_dir, alice_seg)?,
        "the retired segment holding alice must leave the writer's cache dir once the delete commits"
    );
    assert!(cached_segment_file(&cache_dir, bob_seg)?, "the untouched bob segment stays cached");
    assert_eq!(s3.stats().disk_cache.entries, 1);
    Ok(())
}

#[test]
fn stateless_refresh_evicts_retired_segments_from_nvme_and_disk_caches() -> Result<()> {
    use trajectdb::storage::nvme_cache_ring::{CachingObjectStore, NvmeCacheConfig, NvmeDiskCache};

    let dir = TestDir::new();
    let backing: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let nvme = Arc::new(NvmeDiskCache::open(NvmeCacheConfig::new(dir.0.join("nvme")))?);
    let store: Arc<dyn ObjectStore> =
        Arc::new(CachingObjectStore::new(Arc::clone(&backing), Arc::clone(&nvme)));
    let disk_dir = dir.0.join("disk");
    let engine = StatelessS3ServerEngine::new(
        store,
        StatelessS3Config::new("evict-nvme", &disk_dir).with_manifest_poll_ttl_ms(0),
        None,
    )?;
    let r1 = engine.ingest_sync(vec![erasure_span(TraceId::new_random(), "alice", ALICE_EMAIL)])?;
    let r2 = engine.ingest_sync(vec![erasure_span(TraceId::new_random(), "bob", "bob@example.org")])?;
    let k1 = r1.segment_key.ok_or("segment key 1")?;
    let k2 = r2.segment_key.ok_or("segment key 2")?;
    let id1 = r1.segment_id.ok_or("segment id 1")?;
    let id2 = r2.segment_id.ok_or("segment id 2")?;

    // Warm the RAM range cache and the NVMe cache under it, then the local segment cache dir.
    for seg in engine.list_active_segments()? {
        engine.read_spans(&seg, None)?;
    }
    assert_eq!(engine.reader().scan_all()?.len(), 2);
    assert!(nvme.entry_count() > 0, "positive control: the NVMe cache holds segment ranges");
    assert!(cached_segment_file(&disk_dir, id1)? && cached_segment_file(&disk_dir, id2)?);
    let gen1 = nvme.object_generation(&k1);
    let gen2 = nvme.object_generation(&k2);

    let compacted = engine.compact_segments(2)?.ok_or("compaction must commit")?;
    assert_eq!(compacted.retired_segment_ids.len(), 2);
    engine.refresh_manifest()?;

    assert!(
        !cached_segment_file(&disk_dir, id1)? && !cached_segment_file(&disk_dir, id2)?,
        "retired segments must leave the local segment cache dir"
    );
    assert_eq!(engine.stats().disk_cache.entries, 0);
    assert!(
        nvme.object_generation(&k1) > gen1 && nvme.object_generation(&k2) > gen2,
        "retired segments must be invalidated in the NVMe cache wrapping the store"
    );
    // The generation advances even when nothing is removed, so also check the entries and the
    // range files. Only the two retired segments were read through the NVMe cache.
    assert_eq!(nvme.entry_count(), 0, "no NVMe range of a retired segment may stay tracked");
    assert_eq!(
        tcache_files(&dir.0.join("nvme"))?,
        0,
        "no NVMe range file of a retired segment may stay on disk"
    );
    // Eviction never deletes objects; grace-period orphan GC owns that.
    assert!(backing.exists(&k1)? && backing.exists(&k2)?);
    assert_eq!(engine.read_all_spans(None, None)?.len(), 2);
    Ok(())
}

#[test]
fn stateless_reopen_sweeps_segment_files_cached_by_an_earlier_process() -> Result<()> {
    let dir = TestDir::new();
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let prefix = "erasure-cache-restart";
    let cache_dir = dir.0.join("writer");
    let alice = TraceId::new_random();
    let bob = TraceId::new_random();
    let (alice_seg, bob_seg) = {
        let writer = open_stateless_writer(&store, prefix, &cache_dir)?;
        writer.ingest_spans(vec![erasure_span(alice, "alice", ALICE_EMAIL)])?;
        writer.ingest_spans(vec![erasure_span(bob, "bob", "bob@example.org")])?;
        let s3 = writer.stateless_s3().ok_or("expected stateless engine")?;
        let (mut alice_seg, mut bob_seg) = (None, None);
        for seg in s3.list_active_segments()? {
            for sp in s3.read_spans(&seg, None)? {
                match sp.user_id.as_str() {
                    "alice" => alice_seg = Some(seg.segment_id),
                    "bob" => bob_seg = Some(seg.segment_id),
                    _ => {}
                }
            }
        }
        // Populate the local segment cache directory with both segments.
        assert_eq!(s3.reader().scan_all()?.len(), 2);
        (alice_seg.ok_or("alice segment")?, bob_seg.ok_or("bob segment")?)
    };
    assert_ne!(alice_seg, bob_seg, "fixture: alice and bob must land in separate segments");
    // The first process is gone. Its cache files are still on disk and no index tracks them.
    assert!(cached_segment_file(&cache_dir, alice_seg)?, "positive control: alice segment cached");
    assert!(cached_segment_file(&cache_dir, bob_seg)?, "positive control: bob segment cached");

    // Restart on the same cache directory and erase alice without reading through the segment
    // cache, so no fetch can re-index the leftover file.
    let reopened = open_stateless_writer(&store, prefix, &cache_dir)?;
    let res = reopened.query("DELETE USER 'alice'")?;
    assert_eq!(res.rows[0][1].as_i64(), Some(1));
    assert_alice_erased(&reopened, &alice, &bob, "after restart")?;
    assert!(
        !cached_segment_file(&cache_dir, alice_seg)?,
        "a segment cached before the restart must not keep alice's bytes in the cache dir"
    );
    let s3 = reopened.stateless_s3().ok_or("expected stateless engine")?;
    assert_eq!(
        cached_segment_files(&cache_dir)?,
        s3.stats().disk_cache.entries,
        "every segment file in the cache dir must be tracked, so a later erasure can evict it"
    );
    Ok(())
}

#[test]
fn stateless_first_install_drops_nvme_ranges_of_segments_retired_while_down() -> Result<()> {
    use trajectdb::storage::nvme_cache_ring::{CachingObjectStore, NvmeCacheConfig, NvmeDiskCache};

    let dir = TestDir::new();
    let backing: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let nvme_dir = dir.0.join("nvme");
    let cfg = |name: &str| {
        StatelessS3Config::new("evict-nvme-restart", dir.0.join(name)).with_manifest_poll_ttl_ms(0)
    };
    let (k1, k2) = {
        let nvme = Arc::new(NvmeDiskCache::open(NvmeCacheConfig::new(&nvme_dir))?);
        let store: Arc<dyn ObjectStore> =
            Arc::new(CachingObjectStore::new(Arc::clone(&backing), Arc::clone(&nvme)));
        let pod = StatelessS3ServerEngine::new(store, cfg("pod"), None)?;
        let r1 = pod.ingest_sync(vec![erasure_span(TraceId::new_random(), "alice", ALICE_EMAIL)])?;
        let r2 = pod.ingest_sync(vec![erasure_span(TraceId::new_random(), "bob", "bob@example.org")])?;
        for seg in pod.list_active_segments()? {
            pod.read_spans(&seg, None)?;
        }
        assert!(nvme.entry_count() > 0, "positive control: the NVMe cache holds segment ranges");
        (r1.segment_key.ok_or("segment key 1")?, r2.segment_key.ok_or("segment key 2")?)
    };
    // While the pod is down, another writer with no NVMe cache retires both segments.
    let other = StatelessS3ServerEngine::new(Arc::clone(&backing), cfg("other"), None)?;
    let compacted = other.compact_segments(2)?.ok_or("compaction must commit")?;
    assert_eq!(compacted.retired_segment_ids.len(), 2);
    let live_key = compacted.compacted_segment_key.ok_or("compacted segment key")?;

    // The restarted pod reloads the retired segments' ranges from its NVMe directory.
    let nvme = Arc::new(NvmeDiskCache::open(NvmeCacheConfig::new(&nvme_dir))?);
    let reloaded = nvme.entry_count();
    assert!(reloaded > 0, "positive control: NVMe entries survive the restart");
    let caching = Arc::new(CachingObjectStore::new(Arc::clone(&backing), Arc::clone(&nvme)));
    // Cache one range of the live segment; the first install must keep it.
    let head = caching.get_range(&live_key, 0, 15)?;
    assert_eq!(head.len(), 16);
    assert_eq!(nvme.entry_count(), reloaded + 1);
    let store: Arc<dyn ObjectStore> = caching;
    let pod = StatelessS3ServerEngine::new(store, cfg("pod"), None)?;
    // The first install has no previous manifest that lists the retired segments.
    pod.refresh_manifest()?;
    assert_eq!(nvme.entry_count(), 1, "only the live segment's range may stay in the NVMe cache");
    assert_eq!(tcache_files(&nvme_dir)?, 1, "retired segments' range files must leave the NVMe dir");
    // Eviction never deletes objects; grace-period orphan GC owns that.
    assert!(backing.exists(&k1)? && backing.exists(&k2)?);
    assert_eq!(pod.read_all_spans(None, None)?.len(), 2);
    Ok(())
}

// ---- Span view materialization, recovery and stateless spill cleanup ----

const CREATE_PROMPTS: &str = "CREATE MATERIALIZED VIEW prompts ENGINE = AggregatingMergeTree \
    ORDER BY prompt AS SELECT attributes->'p' AS prompt, count() AS n FROM spans GROUP BY attributes->'p'";

fn with_prompt(user: &str, value: &JsonValue) -> Span {
    let mut span = versioned(user, 1, false);
    span.attributes.insert("p".into(), value.clone());
    span
}

/// The view groups by the raw attribute, never by a Merkle pointer, and agrees with SQL.
fn check_prompts(db: &TrajectDb, value: &JsonValue, count: i64) -> Result<()> {
    let view = db.query("SELECT * FROM prompts")?.rows;
    assert_eq!(view.len(), 1, "{view:?}");
    assert_eq!(&view[0][0], value);
    assert_eq!(view[0][1].as_i64(), Some(count));
    let base = db
        .query("SELECT attributes->'p', count() FROM spans WHERE user_id = 'bob' GROUP BY attributes->'p'")?
        .rows;
    assert_eq!(base.len(), 1, "{base:?}");
    assert_eq!(base[0][1].as_i64(), Some(count));
    Ok(())
}

#[test]
fn large_attributes_keep_one_logical_group_across_erasure() -> Result<()> {
    let text = JsonValue::String("z".repeat(3072));
    let object = JsonValue::Object(std::collections::BTreeMap::from([("body".to_string(), text.clone())]));
    for value in [text, object] {
        let dir = TestDir::new();
        let db = dir.open()?;
        db.query(CREATE_PROMPTS)?;
        db.ingest_spans(vec![
            with_prompt("alice", &value),
            with_prompt("bob", &value),
            with_prompt("bob", &value),
        ])?;
        db.flush()?;
        // The rebuild reads offloaded attributes back from flushed segments.
        db.delete_user_data("alice")?;
        db.ingest_spans(vec![with_prompt("bob", &value)])?;
        check_prompts(&db, &value, 3)?;
        db.query(
            &CREATE_PROMPTS
                .replace("prompts", "prompts_populated")
                .replace(" AS SELECT", " POPULATE AS SELECT"),
        )?;
        assert_eq!(
            db.query("SELECT * FROM prompts_populated")?.rows,
            db.query("SELECT * FROM prompts")?.rows
        );
        drop(db);
        check_prompts(&dir.open()?, &value, 3)?;
    }
    Ok(())
}

#[test]
fn large_attributes_replay_from_main_wal() -> Result<()> {
    let dir = TestDir::new();
    let db = dir.open()?;
    db.query(CREATE_PROMPTS)?;
    db.mv_catalog().flush()?;
    let wal = dir.0.join("mv_states/prompts.wal");
    let header = fs::read(&wal)?;
    let value = JsonValue::String("v".repeat(3072));
    db.ingest_spans((0..16).map(|_| with_prompt("bob", &value)).collect())?;
    drop(db);
    // Lose the view's own WAL frames. Replay then feeds offloaded spans from the main WAL.
    fs::write(wal, header)?;
    check_prompts(&dir.open()?, &value, 16)
}

#[test]
fn noop_erasure_does_not_acknowledge_an_unwritten_view_wal() -> Result<()> {
    let dir = TestDir::new();
    let db = dir.open()?;
    db.ingest_spans(vec![versioned("historical", 1, false)])?;
    db.flush()?;
    db.query(CREATE_USAGE)?;
    db.mv_catalog().flush()?;
    let wal = dir.0.join("mv_states/usage_mv.wal");
    let header = fs::read(&wal)?;
    db.ingest_spans(vec![versioned("bob", 1, false)])?;
    // Simulate the view WAL trailing a committed main WAL entry.
    fs::write(wal, header)?;
    db.delete_user_data("absent")?;
    assert!(!dir.0.join("span_views.pending").exists());
    drop(db);
    // The no-op erasure neither backfills the view nor hides the missed insert.
    let rows = dir.open()?.query("SELECT * FROM usage_mv")?.rows;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0][0].as_str(), Some("bob"));
    Ok(())
}

#[test]
fn lww_parsing_matches_between_reads_views_and_rebuilds() -> Result<()> {
    let dir = TestDir::new();
    let db = dir.open()?;
    db.query(CREATE_USAGE)?;
    let mut rows = vec![versioned("alice", 1, false)];
    let mut updates = Vec::new();
    // A non-null native `_version` wins over its PeerDB alias, even when malformed.
    for (user, native, peer, challenger) in [
        ("trimmed", JsonValue::String("7 ".into()), 0, 3),
        ("invalid", JsonValue::String("bad".into()), 5, 1),
        ("null", JsonValue::Null, 5, 1),
    ] {
        let mut span = versioned(user, peer, false);
        span.attributes.insert("_version".into(), native);
        let mut newer = versioned(&format!("update-{user}"), challenger, false);
        newer.trace_id = span.trace_id;
        newer.span_id = span.span_id;
        rows.push(span);
        updates.push(newer);
    }
    let mut hidden = versioned("hidden", 1, false);
    hidden.attributes.insert("is_deleted".into(), JsonValue::String(" YES ".into()));
    rows.push(hidden);
    db.ingest_spans(rows)?;
    db.ingest_spans(updates)?;
    db.delete_user_data("alice")?;
    let check = |db: &TrajectDb| -> Result<()> {
        for sql in [
            "SELECT * FROM usage_mv",
            "SELECT user_id, count() FROM spans WHERE name = 'request' GROUP BY user_id",
        ] {
            let rows = db.query(sql)?.rows;
            let mut groups: Vec<(String, Option<i64>)> = rows
                .iter()
                .map(|r| (r[0].as_str().unwrap_or_default().to_string(), r[1].as_i64()))
                .collect();
            groups.sort();
            let expected = [("null", 1), ("trimmed", 1), ("update-invalid", 1)]
                .map(|(user, n)| (user.to_string(), Some(n)));
            assert_eq!(groups, expected, "{sql}");
        }
        Ok(())
    };
    check(&db)?;
    drop(db);
    check(&dir.open()?)
}

#[test]
fn native_and_peerdb_fields_follow_one_json_precedence() -> Result<()> {
    for (fields, expected_version, expected_delete) in [
        (r#"{"_version":"7 ","_peerdb_version":9,"is_deleted":"T"}"#, 7, true),
        (r#"{"_version":2.5,"is_deleted":null,"_peerdb_is_deleted":1}"#, 2, true),
        (r#"{"attributes":{"_version":"bad","_peerdb_version":8,"is_deleted":false,"_peerdb_is_deleted":true}}"#, 0, false),
        (r#"{"attributes":{"_version":null,"_peerdb_version":8,"is_deleted":" YES "}}"#, 8, true),
        (r#"{"_version":"18446744073709551615"}"#, u64::MAX, false),
    ] {
        let row = Span::from_json(&trajectdb::codec::json::parse(fields)?)?;
        assert_eq!(
            (row.lww_version(), row.is_lww_deleted()),
            (expected_version, expected_delete),
            "{fields}"
        );
    }
    Ok(())
}

#[test]
fn parallel_merkle_offload_preserves_large_identity_and_version() -> Result<()> {
    let dir = TestDir::new();
    let db = dir.open()?;
    db.query(CREATE_USAGE)?;
    let mut winner = versioned("bob", 1, false);
    winner.attributes.insert("_version".into(), JsonValue::String(format!("7{}", " ".repeat(2048))));
    winner.attributes.insert("project_id".into(), JsonValue::String("p".repeat(2100)));
    // The extra attribute forces offload work regardless of which keys stay inline.
    winner.attributes.insert("payload".into(), JsonValue::String("x".repeat(3000)));
    let mut stale = winner.clone();
    stale.user_id = "stale".into();
    stale.attributes.insert("_version".into(), JsonValue::Int(2));
    // Sixteen spans in one batch take the parallel offload path.
    let mut batch: Vec<Span> = (0..15).map(|_| versioned("alice", 1, false)).collect();
    batch.push(winner);
    db.ingest_spans(batch)?;
    db.flush()?;
    db.ingest_spans(vec![stale])?;
    db.delete_user_data("alice")?;
    for sql in ["SELECT * FROM usage_mv", "SELECT user_id FROM spans WHERE name = 'request'"] {
        let rows = db.query(sql)?.rows;
        assert_eq!(rows.len(), 1, "{sql} {rows:?}");
        assert_eq!(rows[0][0].as_str(), Some("bob"));
    }
    Ok(())
}

#[test]
fn stateless_pending_rebuild_publishes_custom_table_views() -> Result<()> {
    let dir = TestDir::new();
    let store = Arc::new(FailCatalogOnce {
        store: InMemoryObjectStore::new(),
        armed: AtomicBool::new(false),
    });
    let open = |node: &str| {
        let shared: Arc<dyn ObjectStore> = store.clone();
        TrajectDb::open_stateless_s3(
            shared,
            StatelessS3Config::new("other-views", dir.0.join(node)),
            None,
        )
    };
    let db = open("writer")?;
    seed(&db)?;
    db.query("CREATE TABLE events (id Int64) ENGINE = MergeTree ORDER BY id")?;
    db.query("CREATE MATERIALIZED VIEW event_counts ENGINE = AggregatingMergeTree \
              ORDER BY id AS SELECT id, count() AS n FROM events GROUP BY id")?;
    db.query("INSERT INTO events (id) VALUES (42)")?;
    db.query("FLUSH")?;
    store.armed.store(true, Ordering::SeqCst);
    assert!(db.delete_user_data("alice").is_err());
    assert!(db.query("SELECT * FROM per_user").is_err());
    // Both an existing and a new custom-table view change while span recovery is pending.
    db.query("CREATE MATERIALIZED VIEW later_counts ENGINE = AggregatingMergeTree \
              ORDER BY id AS SELECT id, count() AS n FROM events GROUP BY id")?;
    db.query("INSERT INTO events (id) VALUES (42)")?;
    db.query("FLUSH")?;
    let check = |db: &TrajectDb| -> Result<()> {
        for (sql, n) in [
            ("SELECT id, count() FROM events GROUP BY id", 2),
            ("SELECT * FROM event_counts", 2),
            ("SELECT * FROM later_counts", 1),
        ] {
            let rows = db.query(sql)?.rows;
            assert_eq!(rows.len(), 1, "{sql} {rows:?}");
            assert_eq!(rows[0][1].as_i64(), Some(n), "{sql}");
        }
        Ok(())
    };
    check(&db)?;
    drop(db);
    // A fresh pod sees the current custom-table views and recovers the span views.
    let recovered = open("recovered")?;
    check(&recovered)?;
    check_views(&recovered, false)
}

#[cfg(unix)]
#[test]
fn stateless_open_retires_orphan_spills_and_preserves_active_scans() -> Result<()> {
    let dir = TestDir::new();
    let orphan = dir.0.join(".spill/q_1234_1_500");
    fs::create_dir_all(&orphan)?;
    fs::write(orphan.join("0"), b"retired")?;
    let mut active = trajectdb::query::spill::SpillDir::new(&dir.0);
    let live = active.ensure_created()?.join("0");
    fs::write(&live, b"active")?;
    let _engine = StatelessS3ServerEngine::new(
        Arc::new(InMemoryObjectStore::new()),
        StatelessS3Config::new("spills", &dir.0),
        None,
    )?;
    assert!(!orphan.exists());
    assert_eq!(fs::read(&live)?, b"active");
    drop(active);
    assert!(!live.exists());
    Ok(())
}

#[test]
fn a_failed_rebuild_removes_runs_left_by_a_killed_one() -> Result<()> {
    let dir = TestDir::new();
    let db = dir.open()?;
    seed(&db)?;
    db.query("FLUSH")?;
    db.mv_catalog().flush()?;

    let runs_dir = dir.0.join("streaming/incremental_mvs.runs");
    fs::create_dir_all(&runs_dir)?;
    let stale_run = runs_dir.join("rv900.1.rrun");
    let stale_tmp = runs_dir.join("rv900.2.rrun.tmp");
    fs::write(&stale_run, b"abandoned")?;
    fs::write(&stale_tmp, b"partial")?;

    let path = dir.0.join("mv_states/per_user.bin");
    let saved = dir.0.join("saved.bin");
    fs::rename(&path, &saved)?;
    fs::create_dir(&path)?;

    assert!(db.query("DELETE FROM spans WHERE user_id = 'alice'").is_err());
    assert!(
        !stale_run.exists(),
        "failed rebuild must remove leftover run file from an interrupted rebuild"
    );
    assert!(
        !stale_tmp.exists(),
        "failed rebuild must remove leftover temporary run file from an interrupted rebuild"
    );

    drop(db);
    fs::remove_dir(&path)?;
    fs::rename(saved, path)?;
    let reopened = dir.open()?;
    check_views(&reopened, false)
}

#[test]
fn branch_only_erasure_does_not_rebuild_span_views_or_drop_retention_history() -> Result<()> {
    let tid_alice = "00000000000000000000000000000001";
    let sid_alice = "0000000000000001";
    let tid_carol = "00000000000000000000000000000002";
    let sid_carol_br = "0000000000000002";
    let sid_carol_main = "0000000000000003";

    for (label, erase_sql) in [
        ("delete_user", "DELETE USER 'carol'".to_string()),
        ("purge_trace", format!("PURGE TRACE '{tid_carol}'")),
    ] {
        // 1. Branch-only erasure must NOT populate a view created without POPULATE, also across reopen.
        {
            let dir = TestDir::new();
            {
                let db = dir.open()?;
                db.query(&format!(
                    "INSERT INTO spans (trace_id, span_id, name, user_id) VALUES ('{tid_alice}', '{sid_alice}', 'old', 'alice')"
                ))?;
                db.query("FLUSH")?;
                db.query(
                    "CREATE MATERIALIZED VIEW usage_mv ENGINE = AggregatingMergeTree ORDER BY user_id AS SELECT user_id, count() AS n FROM spans GROUP BY user_id",
                )?;
                db.query("CREATE BRANCH alt")?;
                db.query(&format!(
                    "INSERT INTO spans BRANCH 'alt' (trace_id, span_id, name, user_id) VALUES ('{tid_carol}', '{sid_carol_br}', 'draft', 'carol')"
                ))?;
                let res = db.query(&erase_sql)?;
                let purged_col = res
                    .columns
                    .iter()
                    .position(|c| c == "spans_purged")
                    .expect("spans_purged column");
                assert_eq!(
                    res.rows[0][purged_col].as_i64(),
                    Some(1),
                    "{label}: spans_purged must report the removed branch row"
                );
                assert!(
                    db.query("SELECT user_id FROM spans BRANCH 'alt' WHERE user_id = 'carol'")?
                        .rows
                        .is_empty(),
                    "{label}: branch row must be gone"
                );
                assert!(
                    !dir.0.join("span_views.pending").exists(),
                    "{label}: span_views.pending must not exist"
                );
                assert!(
                    db.query("SELECT * FROM usage_mv")?.rows.is_empty(),
                    "{label}: usage_mv must remain empty after branch-only erasure"
                );
            }
            let reopened = dir.open()?;
            assert!(
                reopened.query("SELECT * FROM usage_mv")?.rows.is_empty(),
                "{label}: usage_mv must remain empty after reopen"
            );
        }

        // 2. Branch-only erasure must preserve aggregate history of expired spans, also across reopen.
        {
            let dir = TestDir::new();
            {
                let db = dir.open()?;
                seed(&db)?;
                db.flush()?;
                db.set_retention_policy(RetentionPolicy {
                    warm_after_secs: None,
                    cold_after_secs: None,
                    tape_after_secs: None,
                    expire_after_secs: Some(60),
                    ..RetentionPolicy::default()
                })?;
                let ret = db.apply_retention(None, None, Some(1_760_007_240_000_000_000))?;
                assert_eq!(ret.get("expired").and_then(JsonValue::as_i64), Some(1));
                assert!(db.query("SELECT user_id FROM spans")?.rows.is_empty());
                assert_eq!(db.query("SELECT * FROM per_user")?.rows.len(), 2);
                assert_eq!(
                    db.query_rollup_view("usage_buckets", "", None, None)?.rows.len(),
                    2
                );

                db.query("CREATE BRANCH alt")?;
                db.query(&format!(
                    "INSERT INTO spans BRANCH 'alt' (trace_id, span_id, name, user_id) VALUES ('{tid_carol}', '{sid_carol_br}', 'draft', 'carol')"
                ))?;
                let res = db.query(&erase_sql)?;
                let purged_col = res
                    .columns
                    .iter()
                    .position(|c| c == "spans_purged")
                    .expect("spans_purged column");
                assert_eq!(res.rows[0][purged_col].as_i64(), Some(1));
                assert_eq!(
                    db.query("SELECT * FROM per_user")?.rows.len(),
                    2,
                    "{label}: per_user must keep expired aggregate history"
                );
                assert_eq!(
                    db.query_rollup_view("usage_buckets", "", None, None)?.rows.len(),
                    2,
                    "{label}: usage_buckets must keep expired aggregate history"
                );
                db.mv_catalog().flush()?;
            }
            let reopened = dir.open()?;
            assert_eq!(
                reopened.query("SELECT * FROM per_user")?.rows.len(),
                2,
                "{label}: per_user must keep 2 rows after reopen"
            );
            assert_eq!(
                reopened
                    .query_rollup_view("usage_buckets", "", None, None)?
                    .rows
                    .len(),
                2,
                "{label}: usage_buckets must keep 2 rows after reopen"
            );
        }

        // 3. Control: when carol ALSO has a row on main (inserted after view creation),
        //    erasure reports 2 purged spans and DOES rebuild usage_mv to exactly `alice, 1`.
        {
            let dir = TestDir::new();
            let db = dir.open()?;
            db.query(&format!(
                "INSERT INTO spans (trace_id, span_id, name, user_id) VALUES ('{tid_alice}', '{sid_alice}', 'old', 'alice')"
            ))?;
            db.query("FLUSH")?;
            db.query(
                "CREATE MATERIALIZED VIEW usage_mv ENGINE = AggregatingMergeTree ORDER BY user_id AS SELECT user_id, count() AS n FROM spans GROUP BY user_id",
            )?;
            db.query(&format!(
                "INSERT INTO spans (trace_id, span_id, name, user_id) VALUES ('{tid_carol}', '{sid_carol_main}', 'live_main', 'carol')"
            ))?;
            let before_rows = db.query("SELECT user_id, n FROM usage_mv ORDER BY user_id")?.rows;
            assert_eq!(
                before_rows,
                vec![vec![JsonValue::String("carol".into()), JsonValue::Int(1)]],
                "{label} control: usage_mv must show carol=1 before erasure"
            );
            db.query("CREATE BRANCH alt")?;
            db.query(&format!(
                "INSERT INTO spans BRANCH 'alt' (trace_id, span_id, name, user_id) VALUES ('{tid_carol}', '{sid_carol_br}', 'draft', 'carol')"
            ))?;
            let res = db.query(&erase_sql)?;
            let purged_col = res
                .columns
                .iter()
                .position(|c| c == "spans_purged")
                .expect("spans_purged column");
            assert_eq!(
                res.rows[0][purged_col].as_i64(),
                Some(2),
                "{label} control: spans_purged must report both main and branch rows"
            );
            let after_rows = db.query("SELECT user_id, n FROM usage_mv ORDER BY user_id")?.rows;
            assert_eq!(
                after_rows,
                vec![vec![JsonValue::String("alice".into()), JsonValue::Int(1)]],
                "{label} control: removing main row must rebuild usage_mv to exactly alice=1"
            );
        }
    }
    Ok(())
}


fn versioned_model_span(
    trace_id: TraceId,
    span_id: SpanId,
    model: &str,
    user_id: &str,
    version: i64,
    deleted: bool,
) -> Span {
    let mut sp = Span {
        trace_id,
        span_id,
        name: "request".into(),
        model: model.into(),
        user_id: user_id.into(),
        cost_usd: 1.0,
        start_ns: 1_760_000_040_000_000_000,
        end_ns: 1_760_000_040_001_000_000,
        ..Span::default()
    };
    sp.attributes.insert("_version".into(), JsonValue::Int(version));
    sp.attributes.insert("is_deleted".into(), JsonValue::Bool(deleted));
    sp
}

fn create_model_mv_and_rollup(db: &TrajectDb) -> Result<()> {
    db.query(
        "CREATE MATERIALIZED VIEW v ENGINE = AggregatingMergeTree ORDER BY model \
         AS SELECT model, count() AS n FROM spans GROUP BY model",
    )?;
    db.query("CREATE ROLLUP VIEW r BUCKET 60s GROUP BY model METRICS COUNT")?;
    Ok(())
}

fn model_mv_rows(db: &TrajectDb) -> Result<Vec<(String, i64)>> {
    let mut out: Vec<(String, i64)> = db
        .query("SELECT model, n FROM v ORDER BY model")?
        .rows
        .into_iter()
        .map(|row| {
            (
                row[0].as_str().unwrap_or_default().to_string(),
                row[1].as_i64().unwrap_or_default(),
            )
        })
        .collect();
    out.sort();
    Ok(out)
}

fn model_rollup_rows(db: &TrajectDb) -> Result<Vec<(String, i64)>> {
    let qr = db.query_rollup_view("r", "", None, None)?;
    let model_col = qr
        .columns
        .iter()
        .position(|c| c == "model")
        .ok_or("missing model column in rollup r")?;
    let count_col = qr
        .columns
        .iter()
        .position(|c| c == "count" || c == "span_count")
        .ok_or("missing count column in rollup r")?;
    let mut out: Vec<(String, i64)> = qr
        .rows
        .into_iter()
        .map(|row| {
            (
                row[model_col].as_str().unwrap_or_default().to_string(),
                row[count_col].as_i64().unwrap_or_default(),
            )
        })
        .collect();
    out.sort();
    Ok(out)
}

#[test]
fn view_rebuild_respects_delete_marks_across_erasure_triggers() -> Result<()> {
    for step5 in ["purge_trace", "delete_user", "delete_where"] {
        let dir = TestDir::new();
        let db = dir.open()?;
        create_model_mv_and_rollup(&db)?;

        let t1 = TraceId::new_random();
        let t2 = TraceId::new_random();
        let s_id = SpanId::new_random();
        let b_id = SpanId::new_random();

        let s_v1 = versioned_model_span(t1, s_id, "a", "", 1, false);
        let b_v1 = versioned_model_span(t2, b_id, "b", "bob", 1, false);
        db.ingest_spans(vec![s_v1.clone(), b_v1])?;
        db.query("FLUSH")?;

        // Mark S deleted at version 2 via LWW dedup path (?dedup_span_id=1).
        let s_del_v2 = versioned_model_span(t1, s_id, "a", "", 2, true);
        db.ingest_spans_lww(vec![s_del_v2])?;

        // Late retry stores S at version 1 again without clearing the delete mark.
        db.ingest_spans(vec![s_v1])?;
        assert_eq!(db.stats()?.memtable_spans, 1, "{step5}: late retry row should be stored");

        match step5 {
            "purge_trace" => {
                db.query(&format!("PURGE TRACE '{}'", t2.to_hex()))?;
            }
            "delete_user" => {
                db.query("DELETE USER 'bob'")?;
            }
            "delete_where" => {
                db.query("DELETE FROM spans WHERE user_id = 'bob'")?;
            }
            _ => unreachable!(),
        }

        assert_eq!(
            db.query("SELECT count() FROM spans")?.rows[0][0].as_i64(),
            Some(0),
            "{step5}: spans count should be 0"
        );
        assert!(
            model_mv_rows(&db)?.is_empty(),
            "{step5}: materialized view v must not contain deleted model a"
        );
        assert!(
            model_rollup_rows(&db)?.is_empty(),
            "{step5}: rollup view r must not contain deleted model a"
        );
    }
    Ok(())
}

#[test]
fn view_rebuild_respects_delete_mark_after_erasing_plain_delete_row() -> Result<()> {
    let dir = TestDir::new();
    let db = dir.open()?;
    create_model_mv_and_rollup(&db)?;

    let t1 = TraceId::new_random();
    let t2 = TraceId::new_random();
    let s_id = SpanId::new_random();
    let b_id = SpanId::new_random();

    // S has no user_id; B belongs to bob.
    let s_v1 = versioned_model_span(t1, s_id, "a", "", 1, false);
    let b_v1 = versioned_model_span(t2, b_id, "b", "bob", 1, false);
    db.ingest_spans(vec![s_v1, b_v1])?;
    db.query("FLUSH")?;

    // Plain delete (without ?dedup_span_id=1) carrying user_id 'alice'.
    let s_del_v2 = versioned_model_span(t1, s_id, "a", "alice", 2, true);
    db.ingest_spans(vec![s_del_v2])?;

    // DELETE USER 'alice' erases only the stored delete row; S remains stored in segment.
    db.query("DELETE USER 'alice'")?;

    assert_eq!(
        db.query("SELECT count() FROM spans WHERE model = 'a'")?.rows[0][0].as_i64(),
        Some(0)
    );
    assert_eq!(
        model_mv_rows(&db)?,
        vec![("b".to_string(), 1)],
        "materialized view v must exclude deleted model a after DELETE USER removes only the delete row"
    );
    assert_eq!(
        model_rollup_rows(&db)?,
        vec![("b".to_string(), 1)],
        "rollup view r must exclude deleted model a after DELETE USER removes only the delete row"
    );
    Ok(())
}

#[test]
fn view_rebuild_counts_newer_live_version_and_preserves_zero_span_and_delete_rows() -> Result<()> {
    let dir = TestDir::new();
    let db = dir.open()?;
    create_model_mv_and_rollup(&db)?;

    let t1 = TraceId::new_random();
    let t2 = TraceId::new_random();
    let t3 = TraceId::new_random();
    let t4 = TraceId::new_random();
    let t_zero = TraceId::new_random();
    let s_id = SpanId::new_random();
    let b_id = SpanId::new_random();
    let kept_del_id = SpanId::new_random();
    let hidden_id = SpanId::new_random();

    let s_v1 = versioned_model_span(t1, s_id, "a", "", 1, false);
    let b_v1 = versioned_model_span(t2, b_id, "b", "bob", 1, false);
    let zero_row = versioned_model_span(t_zero, SpanId::ZERO, "z", "", 1, false);
    let stored_del_v2 = versioned_model_span(t3, kept_del_id, "d", "", 2, true);
    let hidden_v1 = versioned_model_span(t4, hidden_id, "x", "", 1, false);
    db.ingest_spans(vec![s_v1.clone(), b_v1, zero_row, stored_del_v2, hidden_v1.clone()])?;
    db.query("FLUSH")?;

    // Mark S and hidden_id deleted at version 2; send stale v1 retries for both and live v3 for S.
    let s_del_v2 = versioned_model_span(t1, s_id, "a", "", 2, true);
    let hidden_del_v2 = versioned_model_span(t4, hidden_id, "x", "", 2, true);
    db.ingest_spans_lww(vec![s_del_v2, hidden_del_v2])?;
    db.ingest_spans(vec![s_v1, hidden_v1])?;
    // Send S at version 3 with fields left out (incomplete PartialSpanMask) so the v2 delete
    // mark stays active in lww_tombstones and rebuild compares version 3 against mark version 2.
    let s_v3_json = trajectdb::codec::json::parse(&format!(
        r#"{{"trace_id":"{}","span_id":"{}","name":"request","model":"a","start_ns":1760000040000000000,"_version":3,"is_deleted":false}}"#,
        t1.to_hex(),
        s_id.to_hex()
    ))?;
    let s_v3_partial = Span::from_json(&s_v3_json)?;
    assert!(
        s_v3_partial.has_incomplete_partial_mask(),
        "partial v3 request with omitted fields must keep an incomplete PartialSpanMask"
    );
    // Also send a late live copy of hidden_id at version 2 (exact version of the delete mark):
    // rebuild must exclude it because mark version 2 >= live version 2.
    let hidden_eq_v2 = versioned_model_span(t4, hidden_id, "x", "", 2, false);
    db.ingest_spans(vec![s_v3_partial, hidden_eq_v2])?;

    db.query(&format!("PURGE TRACE '{}'", t2.to_hex()))?;

    assert_eq!(
        model_mv_rows(&db)?,
        vec![("a".to_string(), 1), ("z".to_string(), 1)],
        "materialized view v must count partial S v3 once, exclude equal-version v2 live row, and keep zero-span-ID row"
    );
    assert_eq!(
        model_rollup_rows(&db)?,
        vec![("a".to_string(), 1), ("z".to_string(), 1)],
        "rollup view r must count partial S v3 once, exclude equal-version v2 live row, and keep zero-span-ID row"
    );

    // Because stored delete rows were kept during rebuild, both MV v and standalone rollup r
    // retain the v2 tombstone watermark for kept_del_id and ignore a later stale v1 row.
    let stale_d_v1 = versioned_model_span(t3, kept_del_id, "d", "", 1, false);
    db.ingest_spans(vec![stale_d_v1])?;
    assert_eq!(
        model_mv_rows(&db)?,
        vec![("a".to_string(), 1), ("z".to_string(), 1)],
        "materialized view v must keep stored delete watermarks across rebuild"
    );
    assert_eq!(
        model_rollup_rows(&db)?,
        vec![("a".to_string(), 1), ("z".to_string(), 1)],
        "standalone rollup view r must keep stored delete watermarks across rebuild"
    );
    Ok(())
}

#[test]
fn view_rebuild_after_flushed_late_retry_and_failed_checkpoint_reopens_without_deleted_model()
-> Result<()> {
    let dir = TestDir::new();
    let db = dir.open()?;
    create_model_mv_and_rollup(&db)?;

    let t1 = TraceId::new_random();
    let t2 = TraceId::new_random();
    let s_id = SpanId::new_random();
    let b_id = SpanId::new_random();

    let s_v1 = versioned_model_span(t1, s_id, "a", "", 1, false);
    let b_v1 = versioned_model_span(t2, b_id, "b", "bob", 1, false);
    db.ingest_spans(vec![s_v1.clone(), b_v1])?;
    db.query("FLUSH")?;

    let s_del_v2 = versioned_model_span(t1, s_id, "a", "", 2, true);
    db.ingest_spans_lww(vec![s_del_v2])?;

    // Late retry followed by FLUSH so the late row is in a flushed segment on reopen.
    db.ingest_spans(vec![s_v1])?;
    db.query("FLUSH")?;
    db.mv_catalog().flush()?;

    // Force checkpoint rename to fail during rebuild, matching interrupted_predicate_delete.
    let path = dir.0.join("mv_states/v.bin");
    let saved = dir.0.join("saved_v.bin");
    fs::rename(&path, &saved)?;
    fs::create_dir(&path)?;
    assert!(db.query(&format!("PURGE TRACE '{}'", t2.to_hex())).is_err());
    assert!(db.query("SELECT * FROM v").is_err());
    assert!(db.query_rollup_view("r", "", None, None).is_err());
    drop(db);

    fs::remove_dir(&path)?;
    fs::rename(saved, path)?;
    let reopened = dir.open()?;

    assert_eq!(
        reopened.query("SELECT count() FROM spans")?.rows[0][0].as_i64(),
        Some(0)
    );
    assert!(
        model_mv_rows(&reopened)?.is_empty(),
        "reopened materialized view v must not contain deleted model a"
    );
    assert!(
        model_rollup_rows(&reopened)?.is_empty(),
        "reopened rollup view r must not contain deleted model a"
    );
    Ok(())
}


#[test]
fn view_rebuild_propagates_delete_mark_lookup_error_and_stays_pending() -> Result<()> {
    let dir = TestDir::new();
    let db = dir.open()?;
    create_model_mv_and_rollup(&db)?;

    let t1 = TraceId::new_random();
    let t2 = TraceId::new_random();
    let s_id = SpanId::new_random();
    let b_id = SpanId::new_random();

    let s_v1 = versioned_model_span(t1, s_id, "a", "", 1, false);
    let b_v1 = versioned_model_span(t2, b_id, "b", "bob", 1, false);
    db.ingest_spans(vec![s_v1.clone(), b_v1])?;
    db.query("FLUSH")?;

    let s_del_v2 = versioned_model_span(t1, s_id, "a", "", 2, true);
    db.ingest_spans_lww(vec![s_del_v2])?;
    db.ingest_spans(vec![s_v1])?;
    // Flush checkpoints the delete mark into lww_tombstones/*.rrun so lookup_many reads disk.
    db.query("FLUSH")?;

    let tomb_dir = dir.0.join("lww_tombstones");
    let run_path = fs::read_dir(&tomb_dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .find(|p| p.extension().is_some_and(|ext| ext == "rrun"))
        .ok_or("expected spilled lww_tombstones .rrun file after FLUSH")?;
    let saved_run = fs::read(&run_path)?;
    fs::write(&run_path, b"corrupted-tombstone-run-bytes")?;

    // Lookup error during rebuild must propagate and leave span_views.pending intact.
    assert!(db.query(&format!("PURGE TRACE '{}'", t2.to_hex())).is_err());
    assert!(dir.0.join("span_views.pending").is_file());
    assert!(db.query("SELECT * FROM v").is_err());
    assert!(db.query_rollup_view("r", "", None, None).is_err());
    drop(db);

    // Restoring the run file allows reopen to complete the pending rebuild cleanly.
    fs::write(&run_path, saved_run)?;
    let reopened = dir.open()?;
    assert!(!dir.0.join("span_views.pending").exists());
    assert!(model_mv_rows(&reopened)?.is_empty());
    assert!(model_rollup_rows(&reopened)?.is_empty());
    Ok(())
}


fn collect_files_recursive(root: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    if !root.exists() {
        return Ok(());
    }
    if root.is_file() {
        out.push(root.to_path_buf());
        return Ok(());
    }
    for entry in fs::read_dir(root)? {
        let p = entry?.path();
        if p.is_dir() {
            collect_files_recursive(&p, out)?;
        } else if p.is_file() {
            out.push(p);
        }
    }
    Ok(())
}

#[test]
fn view_rebuild_keeps_delete_marks_for_late_retry_and_reopen() -> Result<()> {
    let dir = TestDir::new();
    let db = dir.open()?;
    create_model_mv_and_rollup(&db)?;
    db.query(
        "CREATE ROLLUP VIEW r_max BUCKET 60s GROUP BY model \
         METRICS COUNT, MAX(cost_usd) AS peak",
    )?;
    db.query("CREATE ROLLUP VIEW r_acme BUCKET 60s GROUP BY model METRICS COUNT TENANT 'acme'")?;
    db.query(
        "CREATE MATERIALIZED VIEW v_aj ENGINE = AggregatingMergeTree ORDER BY (model, k) \
         AS SELECT model, k, count() AS n FROM spans ARRAY JOIN ['x', 'y'] AS k GROUP BY model, k",
    )?;

    let t1 = TraceId::new_random();
    let t2 = TraceId::new_random();
    let t3 = TraceId::new_random();
    let s1_id = SpanId::new_random();
    let s2_id = SpanId::new_random();
    let b_id = SpanId::new_random();

    let make_acme_span =
        |tid: TraceId, sid: SpanId, model: &str, user_id: &str, ver: i64, del: bool| {
            let mut sp = versioned_model_span(tid, sid, model, user_id, ver, del);
            sp.cost_usd = 5.0;
            sp.attributes
                .insert("project_id".into(), JsonValue::String("acme".into()));
            sp
        };

    let s1_v1 = make_acme_span(t1, s1_id, "a", "", 1, false);
    let s2_v1 = make_acme_span(t3, s2_id, "a", "", 1, false);
    let b_v1 = make_acme_span(t2, b_id, "b", "bob", 1, false);
    db.ingest_spans(vec![s1_v1.clone(), s2_v1.clone(), b_v1])?;
    db.query("FLUSH")?;

    // Delete S1 and S2 at version 2 via LWW dedup path, then rebuild via PURGE TRACE T2.
    let s1_del_v2 = make_acme_span(t1, s1_id, "a", "", 2, true);
    let s2_del_v2 = make_acme_span(t3, s2_id, "a", "", 2, true);
    db.ingest_spans_lww(vec![s1_del_v2, s2_del_v2])?;
    db.query(&format!("PURGE TRACE '{}'", t2.to_hex()))?;

    // Late retry of S1 at version 1 BEFORE reopen.
    db.ingest_spans(vec![s1_v1])?;

    let assert_all_empty_and_max_readable = |db: &TrajectDb, stage: &str| -> Result<()> {
        assert!(
            model_mv_rows(db)?.is_empty(),
            "{stage}: v must have no model a"
        );
        assert!(
            model_rollup_rows(db)?.is_empty(),
            "{stage}: r must have no model a"
        );
        let max_qr = db.query_rollup_view("r_max", "", None, None)?;
        assert!(
            max_qr.rows.is_empty(),
            "{stage}: r_max must be readable and have no model a: {:?}",
            max_qr.rows
        );
        let acme_qr = db.query_rollup_view("r_acme", "acme", None, None)?;
        assert!(
            acme_qr.rows.is_empty(),
            "{stage}: r_acme (TENANT 'acme') must have no model a: {:?}",
            acme_qr.rows
        );
        let aj_rows = db
            .query("SELECT model, k, n FROM v_aj ORDER BY model, k")?
            .rows;
        assert!(
            aj_rows.is_empty(),
            "{stage}: ARRAY JOIN view v_aj must have no model a: {:?}",
            aj_rows
        );
        Ok(())
    };

    assert_all_empty_and_max_readable(&db, "before_reopen")?;
    drop(db);

    let reopened = dir.open()?;
    assert_all_empty_and_max_readable(&reopened, "after_reopen")?;

    // Late retry of S2 at version 1 AFTER reopen must also be rejected by persisted delete records.
    reopened.ingest_spans(vec![s2_v1])?;
    assert_all_empty_and_max_readable(&reopened, "after_reopen_late_s2")?;
    drop(reopened);
    Ok(())
}

#[test]
fn view_rebuild_omits_user_scoped_rls_delete_marks_from_view_files() -> Result<()> {
    let dir = TestDir::new();
    let db = dir.open()?;
    create_model_mv_and_rollup(&db)?;
    db.query(
        "CREATE MATERIALIZED VIEW v_aj ENGINE = AggregatingMergeTree ORDER BY (model, k) \
         AS SELECT model, k, count() AS n FROM spans ARRAY JOIN ['x', 'y'] AS k GROUP BY model, k",
    )?;
    db.query("CREATE ROLE alice_role WRITE API_KEY 'test_alice_rls_key'")?;
    db.query("GRANT WRITE ON spans TO alice_role")?;
    db.query("CREATE POLICY p_alice ON spans FOR alice_role USING (user_id = 'alice')")?;

    let t1 = TraceId::new_random();
    let t2 = TraceId::new_random();
    let s_id = SpanId::new_random();
    let s2_id = SpanId::new_random();
    let s_v1 = versioned_model_span(t1, s_id, "a", "alice", 1, false);
    let s2_v1 = versioned_model_span(t2, s2_id, "a", "alice", 1, false);
    db.ingest_spans_as_role(vec![s_v1, s2_v1], Some("alice_role"))?;
    db.query("FLUSH")?;

    // Delete S1 via LWW dedup path (leaving an active user_id=alice delete mark in lww_tombstones)
    // and S2 via plain delete (leaving stored delete row erased by DELETE USER 'alice' below).
    let s_del_v2 = versioned_model_span(t1, s_id, "a", "alice", 2, true);
    let s2_del_v2 = versioned_model_span(t2, s2_id, "a", "alice", 2, true);
    db.ingest_spans_lww_as_role(vec![s_del_v2], Some("alice_role"))?;
    db.ingest_spans_as_role(vec![s2_del_v2], Some("alice_role"))?;

    db.query("DELETE USER 'alice'")?;
    db.mv_catalog().flush()?;
    drop(db);

    let mut mv_files = Vec::new();
    collect_files_recursive(&dir.0.join("mv_states"), &mut mv_files)?;
    assert!(
        !mv_files.is_empty(),
        "expected persisted MV state files under {}",
        dir.0.join("mv_states").display()
    );

    let mut rollup_files = Vec::new();
    let rollup_snap = dir.0.join("streaming").join("incremental_mvs.timv");
    if rollup_snap.is_file() {
        rollup_files.push(rollup_snap);
    }
    collect_files_recursive(
        &dir.0.join("streaming").join("incremental_mvs.runs"),
        &mut rollup_files,
    )?;
    assert!(
        !rollup_files.is_empty(),
        "expected persisted rollup view files under {}",
        dir.0.join("streaming").display()
    );

    for path in mv_files.into_iter().chain(rollup_files) {
        let bytes = fs::read(&path)?;
        assert!(
            !bytes.windows(b"alice".len()).any(|w| w == b"alice"),
            "view file {} must not retain erased user_id 'alice'",
            path.display()
        );
    }
    Ok(())
}
