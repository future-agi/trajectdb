//! Deterministic concurrency tests verifying that versioned (LWW) span writes
//! and concurrent erasures (`DELETE USER`, `DELETE FROM spans`, `PURGE TRACE`)
//! linearize in exact commit order on the WAN outbound stream.
//!
//! `pause_after_lww_live_commit` deterministically pauses an LWW writer right
//! after `ingest_spans_internal` releases the shared `memtable_flush_gate` and
//! before `ingest_spans_lww` calls `flush_wan_lww_feed()`. Because WAN staging
//! happens inside `ingest_spans_internal` while the shared flush gate is still
//! held, any concurrent erasure that acquires the exclusive flush gate and
//! removes the committed span always orders after the write in the WAN stream,
//! scrubs the unshipped row, and emits a tombstone with a strictly newer stamp.

use super::*;
use crate::cluster::geo_replication::{
    GeoResidencyPolicy, GeoResidencyRegistry, RegionId, WanAuthConfig, WanReplicationMesh,
    WanStreamConfig,
};
use std::sync::mpsc;
use std::time::Duration;

const BASE_NS: u64 = 1_760_000_050_000_000_000;

type Pause = (mpsc::Sender<()>, mpsc::Receiver<()>);

/// `(engine instance, (signal "committed", wait for "resume"))`.
static PAUSES: Mutex<Vec<(u64, Pause)>> = Mutex::new(Vec::new());

/// Called by `ingest_spans_lww_inner` right after `ingest_spans_internal` returns.
pub(super) fn pause_after_lww_live_commit(db: &TrajectDb) {
    let pause = {
        let mut pauses = PAUSES.lock().unwrap_or_else(|p| p.into_inner());
        pauses
            .iter()
            .position(|(id, _)| *id == db.instance_id)
            .map(|i| pauses.swap_remove(i).1)
    };
    if let Some((reached, resume)) = pause {
        let _ = reached.send(());
        let _ = resume.recv_timeout(Duration::from_secs(120));
    }
}

/// Arm a one-shot pause for the next LWW live commit on `db`.
fn pause_next_lww_live_commit(db: &TrajectDb) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
    let (reached_tx, reached_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    PAUSES
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .push((db.instance_id, (reached_tx, resume_rx)));
    (reached_rx, resume_tx)
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        Self(std::env::temp_dir().join(format!(
            "tdb_wan_erasure_race_{tag}_{}",
            SpanId::new_random().to_hex()
        )))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn wan_registry(us: &RegionId, eu: &RegionId) -> Arc<GeoResidencyRegistry> {
    let reg = Arc::new(GeoResidencyRegistry::new());
    reg.upsert_policy(
        GeoResidencyPolicy::active_active("default", us.clone(), vec![eu.clone()]).unwrap(),
    )
    .unwrap();
    reg
}

fn lww_span(
    trace_byte: u8,
    span_id_num: u64,
    user_id: &str,
    name: &str,
    output: &str,
    version: i64,
) -> Span {
    let mut attributes = BTreeMap::new();
    attributes.insert("tenant_id".into(), JsonValue::String("default".into()));
    attributes.insert("_version".into(), JsonValue::Int(version));
    Span {
        trace_id: TraceId([trace_byte; 16]),
        span_id: if span_id_num == 0 {
            SpanId::ZERO
        } else {
            SpanId(span_id_num.to_be_bytes())
        },
        user_id: user_id.into(),
        name: name.into(),
        output_text: output.into(),
        start_ns: BASE_NS + version as u64 * 1_000,
        end_ns: BASE_NS + version as u64 * 1_000 + 500,
        attributes,
        ..Default::default()
    }
}

fn count_query(db: &TrajectDb, sql: &str) -> i64 {
    db.query(sql).unwrap().rows[0][0].as_i64().unwrap()
}

fn outbound_log_contains(dir: &Path, needle: &str) -> bool {
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("twol"))
        .any(|p| {
            std::fs::read(&p)
                .unwrap()
                .windows(needle.len())
                .any(|w| w == needle.as_bytes())
        })
}

#[test]
fn lww_live_write_paused_before_wan_flush_never_resurrects_after_concurrent_delete_user() {
    let dir_a = TempDir::new("del_user_a");
    let dir_b = TempDir::new("del_user_b");
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();
    let ckpt_a = dir_a.0.join("wan_checkpoint.twnc");
    let out_a = dir_a.0.join("wan_outbound");

    let db_a = Arc::new(TrajectDb::open(DbConfig::new(&dir_a.0)).unwrap());
    let db_b = Arc::new(TrajectDb::open(DbConfig::new(&dir_b.0)).unwrap());
    let mesh_b = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&db_b),
            wan_registry(&us, &eu),
            WanStreamConfig::new(eu.clone()),
            WanAuthConfig::default(),
        )
        .unwrap(),
    );
    db_b.attach_wan_mesh(Arc::clone(&mesh_b)).unwrap();
    let b_addr = mesh_b.local_addr().unwrap().to_string();

    let mesh_a = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&db_a),
            wan_registry(&us, &eu),
            WanStreamConfig::new(us.clone())
                .with_checkpoint(&ckpt_a, None)
                .with_outbound_log_dir(&out_a),
            WanAuthConfig::default(),
        )
        .unwrap(),
    );
    mesh_a
        .add_peer(eu.clone(), &b_addr, WanAuthConfig::default())
        .unwrap();
    db_a.attach_wan_mesh(Arc::clone(&mesh_a)).unwrap();

    // Seed a control span for bob and an initial v1 span for alice, and replicate both to B.
    db_a.ingest_spans_lww(vec![
        lww_span(1, 1, "bob", "bob_keep", "BOB_CONTROL", 1),
        lww_span(2, 2, "alice", "alice_v1", "ALICE_V1_SEED", 1),
    ])
    .unwrap();
    mesh_a.sync_peer(&eu).unwrap();
    assert_eq!(
        count_query(&db_b, "SELECT COUNT(*) FROM spans WHERE user_id = 'bob'"),
        1
    );
    assert_eq!(
        count_query(&db_b, "SELECT COUNT(*) FROM spans WHERE user_id = 'alice'"),
        1,
        "positive control: alice v1 must exist on peer B before the concurrent race"
    );

    // Case 1: Fresh LWW write for alice + LWW v2 update of alice's existing span both commit
    // locally and pause right after `ingest_spans_internal` releases the shared flush gate
    // (before `ingest_spans_lww` calls `flush_wan_lww_feed`). While paused, `DELETE USER alice`
    // erases all of alice's rows locally and flushes WAN.
    let fresh_marker = "ALICE_RACE_FRESH_PAYLOAD_9911";
    let v2_marker = "ALICE_RACE_V2_PAYLOAD_9922";
    let (committed_rx, resume_tx) = pause_next_lww_live_commit(&db_a);
    let db_a_writer = Arc::clone(&db_a);
    let writer = std::thread::spawn(move || {
        db_a_writer
            .ingest_spans_lww(vec![
                lww_span(3, 3, "alice", "alice_fresh", fresh_marker, 1),
                lww_span(2, 2, "alice", "alice_v2", v2_marker, 2),
            ])
            .unwrap()
    });

    committed_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("LWW writer must reach post-commit pause hook");

    let delete_res = db_a.delete_user_data("alice").unwrap();
    assert!(
        delete_res
            .get("spans_purged")
            .and_then(|v| v.as_i64())
            .unwrap()
            >= 2,
        "DELETE USER must observe and purge the newly committed LWW spans locally"
    );

    // Resume the LWW writer so it finishes Phase 5b and runs `flush_wan_lww_feed()`.
    resume_tx.send(()).unwrap();
    writer.join().unwrap();

    // Neither erased payload may remain in A's durable outbound log, and syncing A -> B must
    // remove alice v1 on B without ever resurrecting alice_fresh or alice_v2.
    assert!(
        !outbound_log_contains(&out_a, fresh_marker) && !outbound_log_contains(&out_a, v2_marker),
        "erased LWW spans must be scrubbed from the durable outbound log"
    );

    mesh_a.sync_peer(&eu).unwrap();
    assert_eq!(
        count_query(&db_a, "SELECT COUNT(*) FROM spans WHERE user_id = 'alice'"),
        0,
        "alice must have 0 spans locally on A"
    );
    assert_eq!(
        count_query(&db_b, "SELECT COUNT(*) FROM spans WHERE user_id = 'alice'"),
        0,
        "alice must have 0 spans on peer B after concurrent LWW write + DELETE USER"
    );
    assert_eq!(
        count_query(&db_b, "SELECT COUNT(*) FROM spans WHERE user_id = 'bob'"),
        1,
        "unrelated control user bob must remain intact on peer B"
    );

    db_a.detach_wan_mesh();
    db_b.detach_wan_mesh();
}

#[test]
fn lww_write_paused_before_wan_flush_linearizes_with_delete_spans_and_purge_trace() {
    let dir_a = TempDir::new("del_spans_purge_a");
    let dir_b = TempDir::new("del_spans_purge_b");
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();

    let db_a = Arc::new(TrajectDb::open(DbConfig::new(&dir_a.0)).unwrap());
    let db_b = Arc::new(TrajectDb::open(DbConfig::new(&dir_b.0)).unwrap());
    let mesh_b = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&db_b),
            wan_registry(&us, &eu),
            WanStreamConfig::new(eu.clone()),
            WanAuthConfig::default(),
        )
        .unwrap(),
    );
    db_b.attach_wan_mesh(Arc::clone(&mesh_b)).unwrap();
    let b_addr = mesh_b.local_addr().unwrap().to_string();

    let mesh_a = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&db_a),
            wan_registry(&us, &eu),
            WanStreamConfig::new(us.clone()),
            WanAuthConfig::default(),
        )
        .unwrap(),
    );
    mesh_a
        .add_peer(eu.clone(), &b_addr, WanAuthConfig::default())
        .unwrap();
    db_a.attach_wan_mesh(Arc::clone(&mesh_a)).unwrap();

    // Seed unrelated control span for dave.
    db_a.ingest_spans_lww(vec![lww_span(10, 10, "dave", "dave_keep", "DAVE", 1)])
        .unwrap();
    mesh_a.sync_peer(&eu).unwrap();
    assert_eq!(
        count_query(&db_b, "SELECT COUNT(*) FROM spans WHERE user_id = 'dave'"),
        1
    );

    // 1. Concurrent zero-span-id LWW write (`batch_winners.is_empty()` path) + SQL `DELETE FROM spans`.
    let (committed_rx, resume_tx) = pause_next_lww_live_commit(&db_a);
    let db_a_writer = Arc::clone(&db_a);
    let writer = std::thread::spawn(move || {
        db_a_writer
            .ingest_spans_lww(vec![lww_span(
                11,
                0,
                "carol",
                "carol_zero_sid",
                "CAROL_ZERO_SID_SECRET",
                1,
            )])
            .unwrap()
    });
    committed_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("zero-span-id LWW writer must reach post-commit pause hook");

    db_a.query("DELETE FROM spans WHERE user_id = 'carol'")
        .unwrap();
    resume_tx.send(()).unwrap();
    writer.join().unwrap();

    mesh_a.sync_peer(&eu).unwrap();
    assert_eq!(
        count_query(&db_a, "SELECT COUNT(*) FROM spans WHERE user_id = 'carol'"),
        0
    );
    assert_eq!(
        count_query(&db_b, "SELECT COUNT(*) FROM spans WHERE user_id = 'carol'"),
        0,
        "SQL DELETE FROM spans must prevent concurrent zero-span-id LWW write from surviving on peer B"
    );

    // 2. Concurrent LWW write + `purge_trace`.
    let purge_tid = TraceId([12u8; 16]);
    let (committed_rx2, resume_tx2) = pause_next_lww_live_commit(&db_a);
    let db_a_writer2 = Arc::clone(&db_a);
    let writer2 = std::thread::spawn(move || {
        db_a_writer2
            .ingest_spans_lww(vec![lww_span(
                12,
                12,
                "erin",
                "erin_purged_trace",
                "ERIN_TRACE_SECRET",
                1,
            )])
            .unwrap()
    });
    committed_rx2
        .recv_timeout(Duration::from_secs(30))
        .expect("LWW writer must reach post-commit pause hook before purge_trace");

    db_a.purge_trace(&purge_tid).unwrap();
    resume_tx2.send(()).unwrap();
    writer2.join().unwrap();

    mesh_a.sync_peer(&eu).unwrap();
    assert_eq!(
        count_query(&db_a, "SELECT COUNT(*) FROM spans WHERE user_id = 'erin'"),
        0
    );
    assert_eq!(
        count_query(&db_b, "SELECT COUNT(*) FROM spans WHERE user_id = 'erin'"),
        0,
        "PURGE TRACE must prevent concurrent LWW write from surviving on peer B"
    );

    // 3. Positive control: a post-erasure LWW write (including zero-span-id) MUST still replicate to B.
    db_a.ingest_spans_lww(vec![lww_span(
        13,
        0,
        "carol",
        "carol_post_erasure",
        "CAROL_AFTER",
        1,
    )])
    .unwrap();
    mesh_a.sync_peer(&eu).unwrap();
    assert_eq!(
        count_query(&db_b, "SELECT COUNT(*) FROM spans WHERE user_id = 'carol'"),
        1,
        "post-erasure zero-span-id LWW write must replicate cleanly to peer B"
    );
    assert_eq!(
        count_query(&db_b, "SELECT COUNT(*) FROM spans WHERE user_id = 'dave'"),
        1,
        "unrelated control user dave must remain intact on peer B"
    );

    db_a.detach_wan_mesh();
    db_b.detach_wan_mesh();
}


#[test]
fn lww_cold_purge_after_pause_flush_preserves_same_id_v2_segment() {
    use crate::storage::compactor::StatelessCompactor;
    use crate::storage::object_store::{InMemoryObjectStore, ObjectStore};
    use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

    struct TogglePutFailStore {
        inner: InMemoryObjectStore,
        fail_puts: AtomicBool,
    }

    impl TogglePutFailStore {
        fn new() -> Self {
            Self {
                inner: InMemoryObjectStore::new(),
                fail_puts: AtomicBool::new(false),
            }
        }
    }

    impl ObjectStore for TogglePutFailStore {
        fn uri_root(&self) -> Result<Option<String>> {
            self.inner.uri_root()
        }
        fn put(&self, key: &str, bytes: &[u8]) -> Result<()> {
            if self.fail_puts.load(AtomicOrdering::SeqCst) {
                return Err(DbError::Storage("injected put failure".into()));
            }
            self.inner.put(key, bytes)
        }
        fn put_if_none_match(&self, key: &str, bytes: &[u8]) -> Result<bool> {
            if self.fail_puts.load(AtomicOrdering::SeqCst) {
                return Err(DbError::Storage("injected cas failure".into()));
            }
            self.inner.put_if_none_match(key, bytes)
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
        fn get_range(&self, key: &str, start: u64, end: u64) -> Result<Vec<u8>> {
            self.inner.get_range(key, start, end)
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

    // Exercise both:
    // - upload_succeeds=true: `flush()` uploads v2 as remote seg 3 and reconciles compactor
    //   remote seg 3 so two cold segments share segment_id 3 with distinct paths.
    // - upload_succeeds=false: `flush()` leaves v2 in local seg 3 while manifest refresh mounts
    //   compactor remote seg 3 so a cold segment and a local segment share segment_id 3.
    for upload_succeeds in [true, false] {
        let tag = if upload_succeeds {
            "remote_dup3"
        } else {
            "local_dup3"
        };
        let writer_dir = TempDir::new(&format!("cold_purge_race_{tag}"));
        let comp_dir = TempDir::new(&format!("cold_purge_comp_{tag}"));
        let reader_dir = TempDir::new(&format!("cold_purge_reader_{tag}"));
        let toggle_store = Arc::new(TogglePutFailStore::new());
        let store: Arc<dyn ObjectStore> = toggle_store.clone();
        let prefix = format!("wan-race/cold-purge-dup-id-{tag}");

        let open_writer = || {
            let mut cfg = DbConfig::new(&writer_dir.0).with_manifest_poll_interval_ms(60_000);
            cfg.cold_store = Some(Arc::clone(&store));
            cfg.object_store_primary = true;
            cfg.object_store_prefix = prefix.clone();
            Arc::new(TrajectDb::open(cfg).unwrap())
        };

        let db = open_writer();

        // 1. Upload file 1 (trace 1 v1) and file 2 (trace 2 v1).
        db.ingest_spans_lww(vec![lww_span(1, 1, "u1", "trace1_v1", "T1_V1", 1)])
            .unwrap();
        db.flush().unwrap();

        db.ingest_spans_lww(vec![lww_span(2, 2, "u2", "trace2_v1", "T2_V1", 1)])
            .unwrap();
        db.flush().unwrap();

        // 2. External compactor merges files 1 & 2 into remote file 3; writer has NOT refreshed yet.
        let compactor = StatelessCompactor::new(
            format!("compactor-{tag}"),
            Arc::clone(&store),
            &prefix,
            &comp_dir.0,
            None,
        )
        .unwrap();
        let rep = compactor.compact_once(8, 100_000).unwrap();
        assert!(rep.committed);
        assert_eq!(rep.retired_keys.len(), 2);

        // 3. Write version 2 of trace 1, pause right after Phase 5a commit (before Phase 5b).
        let (committed_rx, resume_tx) = pause_next_lww_live_commit(&db);
        let db_writer = Arc::clone(&db);
        let writer = std::thread::spawn(move || {
            db_writer
                .ingest_spans_lww(vec![lww_span(1, 1, "u1", "trace1_v2", "T1_V2", 2)])
                .unwrap()
        });
        committed_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("LWW writer must reach post-commit pause hook");

        // 4. Flush while paused so version 2 lands in a segment numbered 3 alongside compactor seg 3.
        if upload_succeeds {
            db.flush().unwrap();
        } else {
            toggle_store.fail_puts.store(true, AtomicOrdering::SeqCst);
            assert!(db.flush().is_err());
            toggle_store.fail_puts.store(false, AtomicOrdering::SeqCst);
            db.refresh_object_store_manifest().unwrap();
        }

        // Confirm the exact numeric segment_id 3 collision with two distinct paths is mounted.
        {
            let guard = db.inner.read().unwrap();
            let seg3_paths: Vec<PathBuf> = guard
                .columnar
                .segments
                .iter()
                .filter(|s| s.zonemap.segment_id == 3)
                .map(|s| s.path.clone())
                .collect();
            assert_eq!(
                seg3_paths.len(),
                2,
                "{tag}: expected two mounted segments sharing numeric segment_id 3, got {seg3_paths:?}"
            );
            assert_ne!(
                seg3_paths[0], seg3_paths[1],
                "{tag}: duplicate segment_id 3 segments must have distinct paths"
            );
        }

        // 5. Resume Phase 5b and verify trace 1 has exactly one row (version 2) and trace 2 stays.
        resume_tx.send(()).unwrap();
        writer.join().unwrap();

        let assert_ok = |check_db: &TrajectDb, stage: &str| {
            let t1_hex = TraceId([1u8; 16]).to_hex();
            let t2_hex = TraceId([2u8; 16]).to_hex();
            assert_eq!(
                count_query(check_db, "SELECT COUNT(*) FROM spans"),
                2,
                "{tag}/{stage}: expected 2 total spans (trace 1 v2 and trace 2 v1)"
            );
            let r1 = check_db
                .query(&format!(
                    "SELECT name, output_text FROM spans WHERE trace_id = '{t1_hex}'"
                ))
                .unwrap();
            assert_eq!(
                r1.rows.len(),
                1,
                "{tag}/{stage}: trace 1 must have exactly 1 row, got {:?}",
                r1.rows
            );
            assert_eq!(
                r1.rows[0][0],
                JsonValue::String("trace1_v2".into()),
                "{tag}/{stage}: trace 1 must hold version 2"
            );
            assert_eq!(
                r1.rows[0][1],
                JsonValue::String("T1_V2".into()),
                "{tag}/{stage}: trace 1 output_text must hold version 2"
            );
            let r2 = check_db
                .query(&format!(
                    "SELECT name, output_text FROM spans WHERE trace_id = '{t2_hex}'"
                ))
                .unwrap();
            assert_eq!(
                r2.rows.len(),
                1,
                "{tag}/{stage}: trace 2 must remain intact, got {:?}",
                r2.rows
            );
            assert_eq!(r2.rows[0][0], JsonValue::String("trace2_v1".into()));
        };

        assert_ok(&db, "immediate");
        db.flush().unwrap();
        assert_ok(&db, "after_flush");
        drop(db);

        let reopened = open_writer();
        assert_ok(&reopened, "after_reopen");
        drop(reopened);

        let mut reader_cfg = DbConfig::new(&reader_dir.0)
            .with_read_only(true)
            .with_manifest_poll_interval_ms(60_000);
        reader_cfg.cold_store = Some(Arc::clone(&store));
        reader_cfg.object_store_primary = true;
        reader_cfg.object_store_prefix = prefix.clone();
        let reader = TrajectDb::open(reader_cfg).unwrap();
        assert_ok(&reader, "new_reader");
    }

    // Third mode: v1 upload fails (stays local), write v2 and pause right after Phase 5a, then run
    // a flush that succeeds (uploading v1 to the bucket before Phase 5b runs) and resume: exactly
    // one row (version 2) must remain visible immediately, after flush, after reopen, and in a reader.
    {
        let tag = "v1_upload_fail_then_v2_flush";
        let writer_dir = TempDir::new(&format!("cold_purge_race_{tag}"));
        let reader_dir = TempDir::new(&format!("cold_purge_reader_{tag}"));
        let toggle_store = Arc::new(TogglePutFailStore::new());
        let store: Arc<dyn ObjectStore> = toggle_store.clone();
        let prefix = format!("wan-race/cold-purge-dup-id-{tag}");

        let open_writer = || {
            let mut cfg = DbConfig::new(&writer_dir.0).with_manifest_poll_interval_ms(60_000);
            cfg.cold_store = Some(Arc::clone(&store));
            cfg.object_store_primary = true;
            cfg.object_store_prefix = prefix.clone();
            Arc::new(TrajectDb::open(cfg).unwrap())
        };

        let db = open_writer();
        db.ingest_spans_lww(vec![lww_span(1, 1, "u1", "trace1_v1", "T1_V1", 1)])
            .unwrap();
        toggle_store.fail_puts.store(true, AtomicOrdering::SeqCst);
        assert!(db.flush().is_err(), "{tag}: v1 upload must fail");
        toggle_store.fail_puts.store(false, AtomicOrdering::SeqCst);

        let (committed_rx, resume_tx) = pause_next_lww_live_commit(&db);
        let db_writer = Arc::clone(&db);
        let writer = std::thread::spawn(move || {
            db_writer
                .ingest_spans_lww(vec![lww_span(1, 1, "u1", "trace1_v2", "T1_V2", 2)])
                .unwrap()
        });
        committed_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("LWW writer must reach post-commit pause hook");

        // Flush succeeds while paused, uploading the local v1 file to the bucket.
        db.flush().unwrap();

        resume_tx.send(()).unwrap();
        writer.join().unwrap();

        let assert_v2_only = |check_db: &TrajectDb, stage: &str| {
            let t1_hex = TraceId([1u8; 16]).to_hex();
            assert_eq!(
                count_query(check_db, "SELECT COUNT(*) FROM spans"),
                1,
                "{tag}/{stage}: expected exactly 1 span (v2)"
            );
            let r1 = check_db
                .query(&format!(
                    "SELECT name, output_text FROM spans WHERE trace_id = '{t1_hex}'"
                ))
                .unwrap();
            assert_eq!(r1.rows.len(), 1, "{tag}/{stage}: got {:?}", r1.rows);
            assert_eq!(r1.rows[0][0], JsonValue::String("trace1_v2".into()));
            assert_eq!(r1.rows[0][1], JsonValue::String("T1_V2".into()));
        };

        assert_v2_only(&db, "immediate");
        db.flush().unwrap();
        assert_v2_only(&db, "after_flush");
        drop(db);

        let reopened = open_writer();
        assert_v2_only(&reopened, "after_reopen");
        drop(reopened);

        let mut reader_cfg = DbConfig::new(&reader_dir.0)
            .with_read_only(true)
            .with_manifest_poll_interval_ms(60_000);
        reader_cfg.cold_store = Some(Arc::clone(&store));
        reader_cfg.object_store_primary = true;
        reader_cfg.object_store_prefix = prefix.clone();
        let reader = TrajectDb::open(reader_cfg).unwrap();
        assert_v2_only(&reader, "new_reader");
    }
}
