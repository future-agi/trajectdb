//! PROVE TRACE keeps an incremental per-tenant proof index that ingest updates in place. Every
//! path that adds or removes spans outside local ingest must invalidate that index, or proofs go
//! stale: replicated WAL entries, retention expiry, trace purges, mounting cold segments with
//! `attach_cold_object_store`, and object-store manifest refreshes on read replicas.
//!
//! Each test proves a trace first so the index is hydrated, then mutates through one of those
//! paths, then checks that the next proof has the expected tree size, that removed traces are no
//! longer provable, that added traces are, and that the root matches an independent rebuild
//! (a reopened database or the writer the replica follows). Local ingest after an invalidation
//! must keep the index consistent too.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::storage::columnar_seg::ColumnarStore;
use trajectdb::storage::object_store::{InMemoryObjectStore, LocalFsObjectStore, ObjectStore};
use trajectdb::storage::tiering::RetentionPolicy;

const TENANT: &str = "proof_index_tenant";

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(tag: &str) -> Dir {
    let path = std::env::temp_dir().join(format!(
        "trajectdb_proof_index_{tag}_{}_{}",
        std::process::id(),
        SpanId::new_random().to_hex()
    ));
    std::fs::create_dir_all(&path).unwrap();
    Dir(path)
}

fn open(dir: &Path) -> TrajectDb {
    TrajectDb::open(DbConfig::new(dir)).unwrap()
}

fn now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64
}

fn span(trace_id: TraceId, name: &str, start_ns: u64) -> Span {
    let mut attributes = BTreeMap::new();
    attributes.insert("tenant_id".into(), JsonValue::String(TENANT.into()));
    attributes.insert("project_id".into(), JsonValue::String(TENANT.into()));
    Span {
        trace_id,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        name: name.into(),
        start_ns,
        end_ns: start_ns + 50_000_000,
        status: SpanStatus::Ok,
        attributes,
        ..Span::default()
    }
}

/// `(merkle_root, tree_size, span_count)` of a fresh proof for `trace`, after checking that the
/// proof verifies.
fn prove(db: &TrajectDb, trace: TraceId, when: &str) -> ([u8; 32], u64, u64) {
    let proof = db
        .prove_trace(&trace.to_hex(), TENANT)
        .unwrap_or_else(|e| panic!("PROVE TRACE {} {when}: {e}", trace.to_hex()));
    let verdict = db
        .verify_proof_json(&proof.to_json_value().to_canonical_string())
        .unwrap_or_else(|e| panic!("verify proof {when}: {e}"));
    assert_eq!(
        verdict.get("valid"),
        Some(&JsonValue::Bool(true)),
        "the proof {when} must verify: {verdict:?}"
    );
    (proof.merkle_root, proof.tree_size, proof.span_count)
}

fn assert_not_provable(db: &TrajectDb, trace: TraceId, when: &str) {
    let res = db.prove_trace(&trace.to_hex(), TENANT);
    assert!(
        matches!(res, Err(DbError::NotFound(_))),
        "PROVE TRACE must not find trace {} {when}, got {:?}",
        trace.to_hex(),
        res.map(|p| p.tree_size)
    );
}

/// Retention expiry, both purge paths and local ingest interleaved on one hydrated index. After
/// each step the proof must reflect exactly the live traces, and the final root must match the
/// root a reopened database builds from storage alone.
#[test]
fn proof_index_follows_retention_purges_and_ingest_and_matches_a_reopen() {
    let dir = temp_dir("local");
    let now = now_ns();
    let (t_old, t_keep, t_purge) = (
        TraceId::new_random(),
        TraceId::new_random(),
        TraceId::new_random(),
    );
    let db = open(&dir.0);
    // Separate flushes keep the expired trace in its own segment.
    db.ingest_spans(vec![span(t_old, "old", 1_000_000_000)])
        .unwrap();
    db.flush().unwrap();
    db.ingest_spans(vec![
        span(t_keep, "keep", now),
        span(t_purge, "purge", now + 1_000),
    ])
    .unwrap();
    db.flush().unwrap();

    // Hydrate the index.
    let (root0, size, _) = prove(&db, t_keep, "before any mutation");
    assert_eq!(size, 3);
    assert_eq!(prove(&db, t_old, "before retention").1, 3);

    // apply_retention expires the old trace.
    db.set_retention_policy(RetentionPolicy {
        policy_id: "proof_index_expire".into(),
        warm_after_secs: None,
        cold_after_secs: None,
        tape_after_secs: None,
        expire_after_secs: Some(365 * 86_400),
        ..RetentionPolicy::default()
    })
    .unwrap();
    db.apply_retention(None, None, Some(now)).unwrap();
    assert_not_provable(&db, t_old, "after retention expired it");
    let (root1, size, _) = prove(&db, t_keep, "after retention");
    assert_eq!(size, 2, "the expired trace must leave the proof tree");
    assert_ne!(root1, root0);

    // Local ingest right after the invalidation: a new trace and a second span on a kept trace.
    let t_new = TraceId::new_random();
    db.ingest_spans(vec![
        span(t_new, "new", now + 2_000),
        span(t_keep, "keep-2", now + 3_000),
    ])
    .unwrap();
    let (root2, size, keep_spans) = prove(&db, t_keep, "after ingest following retention");
    assert_eq!(size, 3);
    assert_eq!(keep_spans, 2, "the updated trace must carry both spans");
    assert_ne!(root2, root1);
    assert_eq!(prove(&db, t_new, "for the new trace").0, root2);

    // purge_trace (purge_trace_except_with_ctx) on a hydrated index.
    db.purge_trace(&t_purge).unwrap();
    assert_not_provable(&db, t_purge, "after purge_trace");
    let (root3, size, _) = prove(&db, t_keep, "after purge_trace");
    assert_eq!(size, 2);
    assert_ne!(root3, root2);

    // purge_trace_spans_batch on a hydrated index.
    assert!(db.purge_trace_spans_batch(&[t_new]).unwrap() > 0);
    assert_not_provable(&db, t_new, "after purge_trace_spans_batch");
    let (root4, size, _) = prove(&db, t_keep, "after purge_trace_spans_batch");
    assert_eq!(size, 1);
    assert_ne!(root4, root3);

    // Ingest once more after the purges.
    let t_last = TraceId::new_random();
    db.ingest_spans(vec![span(t_last, "last", now + 4_000)])
        .unwrap();
    let (root5, size, keep_spans) = prove(&db, t_keep, "after ingest following the purges");
    assert_eq!(size, 2);
    assert_eq!(keep_spans, 2);
    db.flush().unwrap();

    drop(db);
    let db = open(&dir.0);
    assert_eq!(
        prove(&db, t_keep, "after reopen"),
        (root5, 2, 2),
        "the incremental proof must match a rebuild from storage"
    );
    assert_not_provable(&db, t_old, "after reopen");
    assert_not_provable(&db, t_purge, "after reopen");
    assert_not_provable(&db, t_new, "after reopen");
}

/// A follower that restarted with data hydrates its index on the first proof. Replicated WAL
/// entries that add a trace, append a span to an existing trace and purge a trace must all
/// reach the next proof, whose root must equal the leader's.
#[test]
fn follower_with_data_proves_replicated_adds_updates_and_purges_like_the_leader() {
    let leader_dir = temp_dir("leader");
    let follower_dir = temp_dir("follower");
    let now = now_ns();
    let (t1, t2) = (TraceId::new_random(), TraceId::new_random());
    let leader = open(&leader_dir.0);
    leader
        .ingest_spans(vec![span(t1, "a", now), span(t2, "b", now + 1_000)])
        .unwrap();

    let first = leader.wal_entries_since(0, 5_000).unwrap();
    let shipped = first.iter().map(|e| e.lsn).max().unwrap();
    {
        let follower = open(&follower_dir.0);
        assert!(follower.apply_replicated_wal_entries(first).unwrap() >= 2);
        follower.flush().unwrap();
    }

    // The follower restarts with data and hydrates its index from storage.
    let follower = open(&follower_dir.0);
    let leader_root = prove(&leader, t1, "on the leader before the second batch");
    assert_eq!(leader_root.1, 2);
    assert_eq!(
        prove(&follower, t1, "on the restarted follower"),
        leader_root,
        "follower root before the second batch"
    );

    // Second batch: a new trace, a second span on t1, and a purge of t2.
    let t3 = TraceId::new_random();
    leader
        .ingest_spans(vec![
            span(t3, "c", now + 2_000),
            span(t1, "a-2", now + 3_000),
        ])
        .unwrap();
    leader.purge_trace(&t2).unwrap();
    let second = leader.wal_entries_since(shipped, 5_000).unwrap();
    assert!(follower.apply_replicated_wal_entries(second).unwrap() >= 2);

    let leader_root = prove(&leader, t1, "on the leader after the second batch");
    assert_eq!(leader_root.1, 2);
    assert_eq!(leader_root.2, 2);
    assert_eq!(
        prove(&follower, t1, "on the follower after the second batch"),
        leader_root,
        "follower root after the second batch"
    );
    assert_eq!(
        prove(&follower, t3, "for the replicated new trace").0,
        leader_root.0
    );
    assert_not_provable(&follower, t2, "after a replicated purge_trace");
}

/// An object-store read replica that already hydrated its index must see traces and spans the
/// writer publishes later, after `refresh_object_store_manifest_nonblocking` mounts the new
/// manifest.
#[test]
fn object_store_reader_proves_traces_published_after_it_hydrated() {
    const PREFIX: &str = "proof-index-reader";
    let writer_dir = temp_dir("os_writer");
    let reader_dir = temp_dir("os_reader");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let now = now_ns();
    let t1 = TraceId::new_random();

    let mut w_cfg = DbConfig::new(writer_dir.0.as_path());
    w_cfg.cold_store = Some(Arc::clone(&store));
    w_cfg.object_store_primary = true;
    w_cfg.object_store_prefix = PREFIX.into();
    let writer = TrajectDb::open(w_cfg).unwrap();
    writer.ingest_spans(vec![span(t1, "a", now)]).unwrap();
    writer.flush().unwrap();

    let mut r_cfg = DbConfig::new(reader_dir.0.as_path()).with_read_only(true);
    r_cfg.cold_store = Some(Arc::clone(&store));
    r_cfg.object_store_primary = true;
    r_cfg.object_store_prefix = PREFIX.into();
    let reader = TrajectDb::open(r_cfg).unwrap();
    reader.refresh_object_store_manifest_nonblocking().unwrap();
    let writer_root = prove(&writer, t1, "on the writer");
    assert_eq!(writer_root.1, 1);
    assert_eq!(
        prove(&reader, t1, "on the reader"),
        writer_root,
        "reader root before new writes"
    );

    // The writer publishes a new trace and a second span on t1.
    let t2 = TraceId::new_random();
    writer
        .ingest_spans(vec![
            span(t2, "b", now + 1_000),
            span(t1, "a-2", now + 2_000),
        ])
        .unwrap();
    writer.flush().unwrap();
    assert!(
        reader.refresh_object_store_manifest_nonblocking().unwrap(),
        "the reader must mount the newer manifest"
    );

    let writer_root = prove(&writer, t1, "on the writer after new writes");
    assert_eq!((writer_root.1, writer_root.2), (2, 2));
    assert_eq!(
        prove(&reader, t1, "on the reader after the refresh"),
        writer_root,
        "reader root after the refresh"
    );
    assert_eq!(
        prove(&reader, t2, "for the newly published trace").0,
        writer_root.0
    );
}

/// Cold segments mounted by `attach_cold_object_store` add spans the hydrated index has not
/// seen. The next proof must include them, and must match the proof a reopened database builds
/// once the same store is attached again.
#[test]
fn attach_cold_object_store_adds_mounted_traces_to_the_proof() {
    let tmp = temp_dir("cold_attach");
    let data_dir = tmp.0.join("db");
    let cold_dir = tmp.0.join("cold");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(&cold_dir).unwrap();
    let cold_store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&cold_dir).unwrap());
    let now = now_ns();
    let (t_cold, t_hot) = (TraceId::new_random(), TraceId::new_random());

    // Stage one segment holding t_cold and tier it to the cold store before the database opens.
    {
        let mut store = ColumnarStore::open(data_dir.join("segments")).unwrap();
        let spans = vec![
            span(t_cold, "cold-a", now),
            span(t_cold, "cold-b", now + 1_000),
        ];
        let seg = store.flush_spans(&spans, 1, 2).unwrap();
        let seg_id = seg.zonemap.segment_id;
        let raw = std::fs::read(&seg.path).unwrap();
        let key = "cold/seg_proof_index.tseg".to_string();
        cold_store.put(&key, &raw).unwrap();
        store
            .mark_segment_cold(seg_id, key, Arc::clone(&cold_store))
            .unwrap();
    }

    let db = open(&data_dir);
    db.ingest_spans(vec![span(t_hot, "hot", now + 2_000)])
        .unwrap();
    db.flush().unwrap();

    // Hydrate the index while the cold segment is not mounted.
    let (before, size, _) = prove(&db, t_hot, "before attaching the cold store");
    assert_eq!(
        size, 1,
        "the unmounted cold trace must not be in the proof tree yet"
    );

    let mounted = db
        .attach_cold_object_store(Arc::clone(&cold_store))
        .unwrap();
    assert_eq!(mounted, 1, "expected one mounted cold segment");
    let (after, size, _) = prove(&db, t_hot, "after attaching the cold store");
    assert_eq!(size, 2, "the mounted cold trace must join the proof tree");
    assert_ne!(after, before);
    let (cold_root, cold_size, cold_spans) = prove(&db, t_cold, "for the mounted cold trace");
    assert_eq!((cold_root, cold_size, cold_spans), (after, 2, 2));

    drop(db);
    let db = open(&data_dir);
    assert_eq!(
        db.attach_cold_object_store(Arc::clone(&cold_store))
            .unwrap(),
        1
    );
    assert_eq!(
        prove(&db, t_hot, "after reopen and attach"),
        (after, 2, 1),
        "the proof must match a rebuild after reopen"
    );
}
