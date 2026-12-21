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
