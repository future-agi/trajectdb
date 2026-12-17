//! TRA-380 acceptance checks: PROVE TRACE commits to the spans that are live when it runs.
//! After a GDPR trace purge, a rebalance prune or a retention expiry, the next proof drops the
//! removed trace and matches the proof the reopened database builds from storage. A follower
//! that applied the leader's WAL, and an object-store reader that refreshed the writer's
//! manifest, return the writer's root before and after a purge. A cached proof tree that these
//! mutations do not invalidate fails these checks.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::storage::tiering::RetentionPolicy;

const TENANT: &str = "tra380_tenant";

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(tag: &str) -> Dir {
    let path = std::env::temp_dir().join(format!(
        "trajectdb_tra380_{tag}_{}_{}",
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

/// `(merkle_root, tree_size)` of a fresh proof for `trace`.
fn proof_root(db: &TrajectDb, trace: TraceId) -> ([u8; 32], u64) {
    let proof = db.prove_trace(&trace.to_hex(), TENANT).unwrap();
    (proof.merkle_root, proof.tree_size)
}

fn assert_not_provable(db: &TrajectDb, trace: TraceId, after: &str) {
    assert!(
        matches!(db.prove_trace(&trace.to_hex(), TENANT), Err(DbError::NotFound(_))),
        "PROVE TRACE must not find a trace removed by {after}"
    );
}

#[test]
fn tra380_proof_drops_purged_and_pruned_traces_and_matches_a_reopen() {
    let dir = temp_dir("purge");
    let now = now_ns();
    let (t1, t2, t3) = (TraceId::new_random(), TraceId::new_random(), TraceId::new_random());
    let db = open(&dir.0);
    db.ingest_spans(vec![
        span(t1, "a", now),
        span(t1, "b", now + 1_000),
        span(t2, "c", now + 2_000),
        span(t3, "d", now + 3_000),
    ])
    .unwrap();
    db.flush().unwrap();
    let (initial, size) = proof_root(&db, t1);
    assert_eq!(size, 3);

    db.purge_trace(&t2).unwrap();
    assert_not_provable(&db, t2, "purge_trace");
    let (after_purge, size) = proof_root(&db, t1);
    assert_eq!(size, 2, "the purged trace must leave the proof tree");
    assert_ne!(after_purge, initial);

    assert!(db.purge_trace_spans_batch(&[t3]).unwrap() > 0);
    assert_not_provable(&db, t3, "purge_trace_spans_batch");
    let (after_prune, size) = proof_root(&db, t1);
    assert_eq!(size, 1, "the pruned trace must leave the proof tree");
    assert_ne!(after_prune, after_purge);

    // A reopened database builds the proof from storage alone.
    drop(db);
    let db = open(&dir.0);
    assert_eq!(proof_root(&db, t1), (after_prune, 1), "the proof must match a rebuild after reopen");
}

#[test]
fn tra380_proof_drops_spans_expired_by_retention_and_matches_a_reopen() {
    let dir = temp_dir("retention");
    let now = now_ns();
    let (t_old, t_new) = (TraceId::new_random(), TraceId::new_random());
    let db = open(&dir.0);
    // Two flushes keep the old and the new trace in separate segments.
    db.ingest_spans(vec![span(t_old, "old", 1_000_000_000)]).unwrap();
    db.flush().unwrap();
    db.ingest_spans(vec![span(t_new, "new", now)]).unwrap();
    db.flush().unwrap();
    let (initial, size) = proof_root(&db, t_new);
    assert_eq!(size, 2);

    db.set_retention_policy(RetentionPolicy {
        policy_id: "tra380_expire".into(),
        warm_after_secs: None,
        cold_after_secs: None,
        tape_after_secs: None,
        expire_after_secs: Some(365 * 86_400),
        ..RetentionPolicy::default()
    })
    .unwrap();
    db.apply_retention(None, None, Some(now)).unwrap();
    assert_not_provable(&db, t_old, "retention expiry");
    let (after_expiry, size) = proof_root(&db, t_new);
    assert_eq!(size, 1, "the expired trace must leave the proof tree");
    assert_ne!(after_expiry, initial);

    drop(db);
    let db = open(&dir.0);
    assert_eq!(proof_root(&db, t_new), (after_expiry, 1), "the proof must match a rebuild after reopen");
}

#[test]
fn tra380_follower_proof_root_matches_the_leader_before_and_after_a_purge() {
    let leader_dir = temp_dir("leader");
    let follower_dir = temp_dir("follower");
    let now = now_ns();
    let (t1, t2) = (TraceId::new_random(), TraceId::new_random());
    let leader = open(&leader_dir.0);
    // The follower opens empty, before any span exists.
    let follower = open(&follower_dir.0);
    leader
        .ingest_spans(vec![span(t1, "a", now), span(t2, "b", now + 1_000)])
        .unwrap();

    let first = leader.wal_entries_since(0, 5_000).unwrap();
    let shipped = first.iter().map(|e| e.lsn).max().unwrap();
    assert!(follower.apply_replicated_wal_entries(first).unwrap() >= 2);
    let leader_root = proof_root(&leader, t1);
    assert_eq!(leader_root.1, 2);
    assert_eq!(proof_root(&follower, t1), leader_root, "follower root before the purge");

    leader.purge_trace(&t2).unwrap();
    let second = leader.wal_entries_since(shipped, 5_000).unwrap();
    assert!(follower.apply_replicated_wal_entries(second).unwrap() >= 1);
    assert_not_provable(&follower, t2, "a replicated purge_trace");
    let leader_root = proof_root(&leader, t1);
    assert_eq!(leader_root.1, 1);
    assert_eq!(proof_root(&follower, t1), leader_root, "follower root after the purge");
}

/// Acceptance (2), reader half: a read-only object-store reader (configured like
/// `trajectdb reader`) proves the writer's root after `refresh_object_store_manifest`, before and
/// after a purge on the writer.
#[test]
fn tra380_object_store_reader_proof_root_matches_the_writer_before_and_after_a_purge() {
    const PREFIX: &str = "tra380-reader";
    let writer_dir = temp_dir("os_writer");
    let reader_dir = temp_dir("os_reader");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let now = now_ns();
    let (t1, t2) = (TraceId::new_random(), TraceId::new_random());

    let mut w_cfg = DbConfig::new(writer_dir.0.as_path());
    w_cfg.cold_store = Some(Arc::clone(&store));
    w_cfg.object_store_primary = true;
    w_cfg.object_store_prefix = PREFIX.into();
    let writer = TrajectDb::open(w_cfg).unwrap();
    writer
        .ingest_spans(vec![span(t1, "a", now), span(t2, "b", now + 1_000)])
        .unwrap();
    writer.flush().unwrap();

    let mut r_cfg = DbConfig::new(reader_dir.0.as_path()).with_read_only(true);
    r_cfg.cold_store = Some(Arc::clone(&store));
    r_cfg.object_store_primary = true;
    r_cfg.object_store_prefix = PREFIX.into();
    let reader = TrajectDb::open(r_cfg).unwrap();
    assert!(reader.is_read_only());
    reader.refresh_object_store_manifest().unwrap();
    let writer_root = proof_root(&writer, t1);
    assert_eq!(writer_root.1, 2);
    assert_eq!(proof_root(&reader, t1), writer_root, "reader root before the purge");

    let epoch_before = reader.reader_manifest_epoch();
    writer.purge_trace(&t2).unwrap();
    writer.flush().unwrap();
    let epoch_after = reader.refresh_object_store_manifest().unwrap();
    assert!(
        epoch_after > epoch_before,
        "the purge must publish a newer manifest epoch ({epoch_before} -> {epoch_after})"
    );
    assert_not_provable(&reader, t2, "a purge_trace on the writer and a reader refresh");
    let writer_root = proof_root(&writer, t1);
    assert_eq!(writer_root.1, 1);
    assert_eq!(proof_root(&reader, t1), writer_root, "reader root after the purge");
}
