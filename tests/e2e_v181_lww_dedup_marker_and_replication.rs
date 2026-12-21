//! Read-time LWW dedup must be on whenever the store may hold superseded versions:
//! 1. data directories without any LWW marker file (written before the markers existed): the flag
//!    is derived from the segments at open and the answer is persisted;
//! 2. WAL replay at open that switches dedup on persists the `lww_unreconciled` marker;
//! 3. WAL-shipped followers (`apply_replicated_wal_entries`);
//! 4. point-in-time restores (`restore_pitr`);
//! 5. segments restored from a tape archive into a store recorded as reconciled;
//! 6. cold segments that were pending (cold store detached) while a newer version was written,
//!    then mounted by the cold-store attach at open or by a runtime `attach_cold_object_store`;
//! 7. an `ingest_spans_lww` update that finds the older copy in a cold segment mounted by a
//!    partial attach (another cold segment still pending), so the cold purge is skipped.
//!
//! Every switch-on must also remove a stale `lww_reconciled`.
//!
//! The open-time derive must also not switch dedup on for stores whose segments carry no LWW
//! attribute key, even when the zonemap trigram bloom says "maybe" (it indexes attribute values
//! too, and it is missing for segments with interned attribute blobs).
//!
//! Pending cold segments (listed in the MANIFEST while no cold store is configured) do not count
//! toward the open-time derive: they are not mounted, so no query can read them. The cold-store
//! attach that later mounts them switches dedup on when they may hold LWW rows.
//!
//! A switch-on whose `lww_unreconciled` write fails must still remove a stale `lww_reconciled`.
//!
//! Every query filters by `trace_id`, which LWW tombstone copies keep, so segment pruning can never
//! hide the winning version from the dedup pass.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use trajectdb::codec::json::JsonValue;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::storage::columnar_seg::ColumnarSegment;
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::storage::wal::SyncMode;
use trajectdb::{DbConfig, DbError, RetentionPolicy, TrajectDb};

const BASE_NS: u64 = 1_780_400_000_000_000_000;

fn make_temp_dir(tag: &str) -> PathBuf {
    let nonce = SpanId::new_random().to_hex();
    let dir = std::env::temp_dir().join(format!("trajectdb_v181_lwwmark_{tag}_{nonce}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn cfg(dir: &Path) -> DbConfig {
    let mut cfg = DbConfig::new(dir);
    cfg.auto_sketch_embeddings = false;
    cfg.auto_cost_estimation = false;
    cfg.async_secondary_indexing = false;
    cfg.enable_query_cache = false;
    // Only explicit `flush()` calls create segments in these tests.
    cfg.span_memtable_flush_rows = 10_000_000;
    cfg.span_memtable_flush_bytes = usize::MAX;
    cfg
}

fn lww_span(tid: TraceId, sid: SpanId, name: &str, ver: u64, deleted: bool) -> Span {
    let mut attrs = BTreeMap::new();
    attrs.insert("_version".to_string(), JsonValue::Int(ver as i64));
    if deleted {
        attrs.insert("is_deleted".to_string(), JsonValue::Int(1));
    }
    Span {
        trace_id: tid,
        span_id: sid,
        name: name.into(),
        kind: SpanKind::Llm,
        start_ns: BASE_NS + ver,
        end_ns: BASE_NS + ver + 1_000,
        status: SpanStatus::Ok,
        attributes: attrs,
        ..Span::default()
    }
}

fn plain_span(name: &str) -> Span {
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: name.into(),
        kind: SpanKind::Llm,
        start_ns: BASE_NS + 10_000,
        end_ns: BASE_NS + 11_000,
        status: SpanStatus::Ok,
        ..Span::default()
    }
}

/// Sorted names of every visible row of trace `tid`.
fn names_for_trace(db: &TrajectDb, tid: TraceId) -> Vec<String> {
    let res = db
        .query(&format!(
            "SELECT name FROM spans WHERE trace_id = '{}'",
            tid.to_hex()
        ))
        .unwrap();
    let mut names: Vec<String> = res
        .rows
        .iter()
        .filter_map(|r| r[0].as_str().map(str::to_string))
        .collect();
    names.sort();
    names
}

fn count_all(db: &TrajectDb) -> i64 {
    let res = db.query("SELECT COUNT(*) FROM spans").unwrap();
    res.rows[0][0].as_i64().unwrap()
}

fn unreconciled_marker(dir: &Path) -> PathBuf {
    dir.join("lww_unreconciled")
}

fn reconciled_marker(dir: &Path) -> PathBuf {
    dir.join("lww_reconciled")
}

/// A plain (non-LWW) span carrying one extra string attribute.
fn plain_span_with_attr(name: &str, key: &str, value: String) -> Span {
    let mut span = plain_span(name);
    span.attributes.insert(key.to_string(), JsonValue::String(value));
    span
}

/// Every `.tseg` file under `dir`, opened.
fn open_segments(dir: &Path) -> Vec<ColumnarSegment> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = fs::read_dir(&d) else { continue };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().and_then(|e| e.to_str()) == Some("tseg") {
                out.push(ColumnarSegment::open(&p).unwrap());
            }
        }
    }
    out
}

#[test]
fn test_marker_less_store_with_lww_segments_dedups_on_reopen() {
    let dir = make_temp_dir("markerless");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let del_tid = TraceId::new_random();
    {
        let db = TrajectDb::open(cfg(&dir)).unwrap();
        // Plain (non-LWW) ingest of two versions of K in two segments, plus a tombstone row.
        db.ingest_spans(vec![lww_span(tid, sid, "k_v1", 1, false)])
            .unwrap();
        db.flush().unwrap();
        db.ingest_spans(vec![lww_span(tid, sid, "k_v2", 2, false)])
            .unwrap();
        db.flush().unwrap();
        db.ingest_spans(vec![
            lww_span(del_tid, SpanId::new_random(), "del_1", 1, true),
            plain_span("live_1"),
        ])
        .unwrap();
        db.flush().unwrap();
    }
    // Model a directory written before the markers existed: neither marker file is present.
    let _ = fs::remove_file(unreconciled_marker(&dir));
    let _ = fs::remove_file(reconciled_marker(&dir));

    let db = TrajectDb::open(cfg(&dir)).unwrap();
    assert_eq!(
        names_for_trace(&db, tid),
        vec!["k_v2".to_string()],
        "only the winning version of K may be visible after reopen"
    );
    assert!(
        names_for_trace(&db, del_tid).is_empty(),
        "a tombstone row must stay hidden after reopen"
    );
    // K (winner only) + live_1; the superseded K row and the tombstone are hidden.
    assert_eq!(count_all(&db), 2);
    assert!(
        unreconciled_marker(&dir).exists(),
        "the derived flag must be persisted as the lww_unreconciled marker"
    );
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_marker_less_store_without_lww_rows_persists_reconciled_marker() {
    let dir = make_temp_dir("markerless_plain");
    {
        let db = TrajectDb::open(cfg(&dir)).unwrap();
        db.ingest_spans(vec![plain_span("plain_1"), plain_span("plain_2")])
            .unwrap();
        db.flush().unwrap();
    }
    let _ = fs::remove_file(unreconciled_marker(&dir));
    let _ = fs::remove_file(reconciled_marker(&dir));

    let db = TrajectDb::open(cfg(&dir)).unwrap();
    assert!(
        reconciled_marker(&dir).exists(),
        "a store whose segments hold no LWW keys must persist lww_reconciled at open"
    );
    assert!(
        !unreconciled_marker(&dir).exists(),
        "a store whose segments hold no LWW keys must not switch dedup on"
    );
    assert_eq!(count_all(&db), 2);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_reconciled_marker_skips_derive_and_its_absence_derives_dedup_on() {
    let dir = make_temp_dir("reconciled_marker");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    {
        let db = TrajectDb::open(cfg(&dir)).unwrap();
        db.ingest_spans(vec![lww_span(tid, sid, "k_v1", 1, false)])
            .unwrap();
        db.flush().unwrap();
        db.ingest_spans(vec![lww_span(tid, sid, "k_v2", 2, false)])
            .unwrap();
        db.flush().unwrap();
    }
    // A recorded reconcile (`lww_reconciled` without `lww_unreconciled`) is trusted at open: the
    // segment zonemaps still advertise LWW keys, but the derive must not run.
    fs::write(reconciled_marker(&dir), b"1").unwrap();
    let _ = fs::remove_file(unreconciled_marker(&dir));
    {
        let _db = TrajectDb::open(cfg(&dir)).unwrap();
        assert!(
            !unreconciled_marker(&dir).exists(),
            "open must not re-derive when lww_reconciled is present"
        );
    }

    // Without either marker the same store derives dedup on.
    fs::remove_file(reconciled_marker(&dir)).unwrap();
    let db = TrajectDb::open(cfg(&dir)).unwrap();
    assert!(unreconciled_marker(&dir).exists());
    assert_eq!(names_for_trace(&db, tid), vec!["k_v2".to_string()]);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_wal_replay_that_switches_dedup_on_persists_marker() {
    let dir = make_temp_dir("replay_persist");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    {
        let mut crash_cfg = cfg(&dir);
        crash_cfg.wal_sync_mode = SyncMode::Always;
        let db = TrajectDb::open(crash_cfg).unwrap();
        db.ingest_spans(vec![lww_span(tid, sid, "k_v1", 1, false)])
            .unwrap();
        db.flush().unwrap();
        // Unflushed: K v2 lives only in the WAL when this handle is dropped.
        db.ingest_spans(vec![lww_span(tid, sid, "k_v2", 2, false)])
            .unwrap();
    }
    // Model a store recorded as reconciled, so only WAL replay can switch dedup on.
    let _ = fs::remove_file(unreconciled_marker(&dir));
    fs::write(reconciled_marker(&dir), b"1").unwrap();
    {
        let db = TrajectDb::open(cfg(&dir)).unwrap();
        assert!(
            unreconciled_marker(&dir).exists(),
            "WAL replay that switches dedup on must persist lww_unreconciled"
        );
        assert!(
            !reconciled_marker(&dir).exists(),
            "WAL replay that switches dedup on must remove the stale lww_reconciled"
        );
        assert_eq!(names_for_trace(&db, tid), vec!["k_v2".to_string()]);
        // K v2 moves into a segment and its WAL entry is checkpointed away.
        db.flush().unwrap();
    }
    // Nothing is left to replay, so only the persisted marker can keep dedup on.
    let db = TrajectDb::open(cfg(&dir)).unwrap();
    assert_eq!(names_for_trace(&db, tid), vec!["k_v2".to_string()]);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_follower_wal_apply_dedups_lww_versions() {
    let base = make_temp_dir("follower");
    let leader_dir = base.join("leader");
    let follower_dir = base.join("follower");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();

    let leader = TrajectDb::open(cfg(&leader_dir)).unwrap();
    leader
        .ingest_spans(vec![lww_span(tid, sid, "k_v1", 1, false)])
        .unwrap();
    leader
        .ingest_spans(vec![lww_span(tid, sid, "k_v2", 2, false)])
        .unwrap();
    let entries = leader.wal_entries_since(0, 5000).unwrap();
    assert!(entries.len() >= 2);
    drop(leader);

    {
        let follower = TrajectDb::open(cfg(&follower_dir)).unwrap();
        // A new, empty follower records itself as reconciled at open.
        assert!(reconciled_marker(&follower_dir).exists());
        let applied = follower.apply_replicated_wal_entries(entries).unwrap();
        assert!(applied >= 2, "applied {applied}");
        // Checked on the live follower, before any flush or reopen, so the open-time derive
        // cannot be what switches dedup on.
        assert_eq!(
            names_for_trace(&follower, tid),
            vec!["k_v2".to_string()],
            "a follower must hide the superseded version it applied"
        );
        assert_eq!(count_all(&follower), 1, "the follower holds one live row");
        assert!(
            unreconciled_marker(&follower_dir).exists(),
            "WAL apply must persist lww_unreconciled"
        );
        assert!(
            !reconciled_marker(&follower_dir).exists(),
            "WAL apply that switches dedup on must remove lww_reconciled"
        );
        follower.flush().unwrap();
        assert_eq!(names_for_trace(&follower, tid), vec!["k_v2".to_string()]);
        assert_eq!(count_all(&follower), 1);
    }

    let follower = TrajectDb::open(cfg(&follower_dir)).unwrap();
    assert_eq!(names_for_trace(&follower, tid), vec!["k_v2".to_string()]);
    assert_eq!(count_all(&follower), 1);
    drop(follower);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn test_restore_pitr_dedups_lww_versions() {
    let base = make_temp_dir("pitr");
    let leader_dir = base.join("leader");
    let pitr_dir = base.join("pitr_restored");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();

    let last_lsn = {
        let leader = TrajectDb::open(cfg(&leader_dir)).unwrap();
        leader
            .ingest_spans(vec![lww_span(tid, sid, "k_v1", 1, false)])
            .unwrap();
        leader
            .ingest_spans(vec![lww_span(tid, sid, "k_v2", 2, false)])
            .unwrap();
        leader.stats().unwrap().last_lsn
    };

    let replayed = TrajectDb::restore_pitr(&leader_dir, &pitr_dir, last_lsn).unwrap();
    assert!(replayed >= 2, "replayed {replayed}");
    // Checked before the restored directory is reopened, so the open-time derive cannot be what
    // records the unreconciled state.
    assert!(
        unreconciled_marker(&pitr_dir).exists(),
        "a PITR restore that applied LWW versions must persist lww_unreconciled"
    );

    let restored = TrajectDb::open(cfg(&pitr_dir)).unwrap();
    assert_eq!(
        names_for_trace(&restored, tid),
        vec!["k_v2".to_string()],
        "a PITR restore must hide the superseded version"
    );
    assert_eq!(count_all(&restored), 1, "the restore holds one live row");
    drop(restored);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn test_marker_less_store_with_lww_key_names_only_in_values_persists_reconciled_marker() {
    let dir = make_temp_dir("markerless_values");
    {
        let db = TrajectDb::open(cfg(&dir)).unwrap();
        // The LWW key names appear only inside an attribute VALUE, never as a key.
        db.ingest_spans(vec![
            plain_span_with_attr(
                "plain_1",
                "note",
                "_version _peerdb_version is_deleted _peerdb_is_deleted".to_string(),
            ),
            plain_span("plain_2"),
        ])
        .unwrap();
        db.flush().unwrap();
    }
    // Precondition: the trigram bloom answers "maybe" for the LWW keys, so only the key-level
    // check can keep dedup off.
    let segs = open_segments(&dir);
    assert!(!segs.is_empty());
    let bloom_says_maybe = segs.iter().any(|s| {
        s.zonemap.unique_attr_keys > 0 && s.zonemap.may_match_attr_trigrams("_version")
    });
    assert!(
        bloom_says_maybe,
        "the bloom must match the LWW key trigrams found in the attribute value"
    );
    let _ = fs::remove_file(unreconciled_marker(&dir));
    let _ = fs::remove_file(reconciled_marker(&dir));

    let db = TrajectDb::open(cfg(&dir)).unwrap();
    assert!(
        reconciled_marker(&dir).exists(),
        "segments without an LWW attribute key must persist lww_reconciled at open"
    );
    assert!(
        !unreconciled_marker(&dir).exists(),
        "a bloom false positive must not switch dedup on"
    );
    assert_eq!(count_all(&db), 2);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_marker_less_store_without_attr_bloom_persists_reconciled_marker() {
    let dir = make_temp_dir("markerless_no_bloom");
    {
        let db = TrajectDb::open(cfg(&dir)).unwrap();
        // A string attribute this large is interned as a blob, and a segment holding an interned
        // attribute blob has no attribute trigram bloom.
        let big: String = (0..8_192).map(|i| (b'a' + (i % 26) as u8) as char).collect();
        db.ingest_spans(vec![
            plain_span_with_attr("plain_big", "big_blob_attr", big),
            plain_span("plain_small"),
        ])
        .unwrap();
        db.flush().unwrap();
    }
    // Precondition: no attribute trigram bloom, so the bloom check alone says "maybe".
    let segs = open_segments(&dir);
    assert!(!segs.is_empty());
    let no_attr_bloom = segs
        .iter()
        .all(|s| s.zonemap.unique_attr_keys > 0 && s.zonemap.attr_trigram_bloom.is_none());
    assert!(
        no_attr_bloom,
        "the test segment must have attribute keys but no attribute trigram bloom"
    );
    let _ = fs::remove_file(unreconciled_marker(&dir));
    let _ = fs::remove_file(reconciled_marker(&dir));

    let db = TrajectDb::open(cfg(&dir)).unwrap();
    assert!(
        reconciled_marker(&dir).exists(),
        "a segment without a bloom but also without LWW keys must persist lww_reconciled at open"
    );
    assert!(
        !unreconciled_marker(&dir).exists(),
        "a missing bloom alone must not switch dedup on"
    );
    assert_eq!(count_all(&db), 2);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_restore_from_tape_into_reconciled_store_dedups_lww_versions() {
    let base = make_temp_dir("tape_restore");
    let dir = base.join("data");
    let tape = base.join("k_v1.ttape");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();

    let db = TrajectDb::open(cfg(&dir)).unwrap();
    // K v1 plus a filler in two segments; one full compaction reconciles them into one segment.
    db.ingest_spans(vec![lww_span(tid, sid, "k_v1", 1, false)])
        .unwrap();
    db.flush().unwrap();
    db.ingest_spans(vec![plain_span("filler_1")]).unwrap();
    db.flush().unwrap();
    let (segs, _ssts) = db.compact().unwrap();
    assert_eq!(segs, 2, "both segments must be merged in one batch");
    assert!(reconciled_marker(&dir).exists());
    assert!(!unreconciled_marker(&dir).exists());

    // Archive that segment (K v1) to tape and offload it from hot storage.
    db.archive_to_tape(&tape, None, true).unwrap();
    assert!(tape.exists());
    assert_eq!(count_all(&db), 0, "the offload must leave no hot rows");

    // K v2 arrives; a second full compaction records the store as reconciled again.
    db.ingest_spans(vec![lww_span(tid, sid, "k_v2", 2, false)])
        .unwrap();
    db.flush().unwrap();
    db.ingest_spans(vec![plain_span("filler_2")]).unwrap();
    db.flush().unwrap();
    let (segs, _ssts) = db.compact().unwrap();
    assert_eq!(segs, 2, "both segments must be merged in one batch");
    assert!(
        reconciled_marker(&dir).exists() && !unreconciled_marker(&dir).exists(),
        "precondition: the store is recorded as reconciled before the restore"
    );
    assert_eq!(names_for_trace(&db, tid), vec!["k_v2".to_string()]);

    // Restoring the archived segment brings K v1 back next to K v2.
    db.restore_from_tape(&tape).unwrap();
    assert!(
        unreconciled_marker(&dir).exists(),
        "restoring a segment with LWW rows must persist lww_unreconciled"
    );
    assert!(
        !reconciled_marker(&dir).exists(),
        "switching dedup on must remove the stale lww_reconciled"
    );
    assert_eq!(
        names_for_trace(&db, tid),
        vec!["k_v2".to_string()],
        "the restored superseded version must stay hidden"
    );
    // K winner + filler_1 + filler_2.
    assert_eq!(count_all(&db), 3);
    drop(db);

    let db = TrajectDb::open(cfg(&dir)).unwrap();
    assert_eq!(names_for_trace(&db, tid), vec!["k_v2".to_string()]);
    assert_eq!(count_all(&db), 3);
    drop(db);
    let _ = fs::remove_dir_all(&base);
}

/// [`cfg`] with a cold object store attached at open.
fn cfg_with_cold_store(dir: &Path, store: &Arc<dyn ObjectStore>) -> DbConfig {
    let mut c = cfg(dir);
    c.cold_store = Some(store.clone());
    c
}

/// Record the store as reconciled (`lww_reconciled` only), as a full reconcile leaves it.
fn mark_reconciled(dir: &Path) {
    let _ = fs::remove_file(unreconciled_marker(dir));
    fs::write(reconciled_marker(dir), b"1").unwrap();
}

/// Builds a store recorded as reconciled whose newest version of K is local while an older one
/// sits in a cold segment that was pending when the newer one was written:
/// 1. with the cold store attached, K v1 (plus a filler) is flushed and tiered to the cold store;
/// 2. reopened WITHOUT the cold store, the cold segment is pending (not mounted, so unreadable).
///    That open does not switch dedup on, since pending cold segments do not count toward the
///    open-time derive. K v2 is then written through `ingest_spans_lww`, which cannot see K v1,
///    and flushed;
/// 3. the markers are reset to reconciled-only after each session, so the reopen in the caller
///    can only switch dedup on through the cold-store attach (at open or at runtime).
fn build_pending_cold_with_newer_version(
    dir: &Path,
    cold_dir: &Path,
    tid: TraceId,
    sid: SpanId,
) -> Arc<dyn ObjectStore> {
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(cold_dir).unwrap());
    {
        let db = TrajectDb::open(cfg_with_cold_store(dir, &store)).unwrap();
        db.ingest_spans(vec![
            lww_span(tid, sid, "k_v1", 1, false),
            plain_span("filler"),
        ])
        .unwrap();
        db.flush().unwrap();
        db.set_retention_policy(RetentionPolicy {
            policy_id: "lww_cold_after_1h".into(),
            warm_after_secs: Some(60),
            cold_after_secs: Some(3_600),
            tape_after_secs: None,
            expire_after_secs: None,
            keep_eval_scores_forever: true,
            rules: Vec::new(),
            created_ns: BASE_NS,
        })
        .unwrap();
        let ret = db
            .apply_retention(None, None, Some(BASE_NS + 7_200 * 1_000_000_000))
            .unwrap();
        assert_eq!(
            ret.get("moved_cold").and_then(|v| v.as_i64()),
            Some(1),
            "the K v1 segment must be tiered to the cold store: {ret:?}"
        );
    }
    mark_reconciled(dir);
    {
        let db = TrajectDb::open(cfg(dir)).unwrap();
        // The MANIFEST lists a pending cold segment, but it is not mounted (no cold store is
        // configured), so it cannot be read and does not count toward the open-time derive: the
        // recorded `lww_reconciled` is kept and dedup stays off.
        assert!(
            !unreconciled_marker(dir).exists(),
            "an open with only unmounted pending cold segments must not switch dedup on"
        );
        assert!(
            reconciled_marker(dir).exists(),
            "an open with only unmounted pending cold segments must keep lww_reconciled"
        );
        db.ingest_spans_lww(vec![lww_span(tid, sid, "k_v2", 2, false)])
            .unwrap();
        db.flush().unwrap();
    }
    mark_reconciled(dir);
    store
}

#[test]
fn test_pending_cold_segment_mounted_at_open_switches_dedup_on() {
    let base = make_temp_dir("cold_attach_at_open");
    let dir = base.join("data");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let store = build_pending_cold_with_newer_version(&dir, &base.join("cold_store"), tid, sid);
    assert!(
        reconciled_marker(&dir).exists() && !unreconciled_marker(&dir).exists(),
        "precondition: the store is recorded as reconciled"
    );

    // The cold-store attach at open mounts the pending segment (K v1). Nothing is pending after
    // the attach, so only the attach's own mount count can make the open derive the flag.
    let db = TrajectDb::open(cfg_with_cold_store(&dir, &store)).unwrap();
    assert!(
        unreconciled_marker(&dir).exists(),
        "mounting a cold segment with LWW rows at open must switch dedup on"
    );
    assert!(
        !reconciled_marker(&dir).exists(),
        "switching dedup on must remove the stale lww_reconciled"
    );
    assert_eq!(
        names_for_trace(&db, tid),
        vec!["k_v2".to_string()],
        "only the newest version of K may be visible"
    );
    // K winner + filler.
    assert_eq!(count_all(&db), 2);
    drop(db);
    let _ = fs::remove_dir_all(&base);
}

/// A cold segment holding LWW keys, attached at runtime AFTER open, switches dedup on before its
/// first read. K v1 sits in the cold segment and K v2 was written through `ingest_spans_lww` while
/// that segment was pending. The open without a cold store keeps dedup off (the pending segment is
/// not mounted and does not count toward the open-time derive), so only the runtime
/// `attach_cold_object_store` can switch it on.
#[test]
fn test_runtime_cold_store_attach_dedups_pending_cold_versions() {
    let base = make_temp_dir("cold_attach_runtime");
    let dir = base.join("data");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let store = build_pending_cold_with_newer_version(&dir, &base.join("cold_store"), tid, sid);
    {
        let db = TrajectDb::open(cfg(&dir)).unwrap();
        // Precondition: the detached open left dedup off, so the attach below is the only thing
        // that can switch it on.
        assert!(
            !unreconciled_marker(&dir).exists(),
            "precondition: the open without a cold store must not switch dedup on"
        );
        assert!(
            reconciled_marker(&dir).exists(),
            "precondition: the open without a cold store must keep lww_reconciled"
        );
        let mounted = db.attach_cold_object_store(store.clone()).unwrap();
        assert_eq!(mounted, 1, "the pending cold segment must be mounted");
        assert!(
            unreconciled_marker(&dir).exists(),
            "mounting a cold segment with LWW keys at runtime must switch dedup on"
        );
        assert!(
            !reconciled_marker(&dir).exists(),
            "switching dedup on must remove the stale lww_reconciled"
        );
        // First read after the attach: the mounted K v1 must already be hidden.
        assert_eq!(
            names_for_trace(&db, tid),
            vec!["k_v2".to_string()],
            "only the newest version of K may be visible after the attach"
        );
        // K winner + filler.
        assert_eq!(count_all(&db), 2);
    }
    let db = TrajectDb::open(cfg_with_cold_store(&dir, &store)).unwrap();
    assert_eq!(names_for_trace(&db, tid), vec!["k_v2".to_string()]);
    assert_eq!(count_all(&db), 2);
    drop(db);
    let _ = fs::remove_dir_all(&base);
}

/// The older copy of K in a pending cold segment carries NO LWW attributes (plain ingest), and K v2
/// arrives through `ingest_spans_lww` while that segment is pending, so it cannot purge K v1. The
/// cold segment alone shows no LWW keys, but the newer LWW version sits locally, so the runtime
/// attach must still switch dedup on before the first read.
#[test]
fn test_runtime_cold_store_attach_dedups_plain_cold_copy_against_local_lww_version() {
    let base = make_temp_dir("cold_attach_plain_v1");
    let dir = base.join("data");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let store: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(base.join("cold_store")).unwrap());
    {
        let db = TrajectDb::open(cfg_with_cold_store(&dir, &store)).unwrap();
        let mut k_v1 = plain_span("k_v1");
        k_v1.trace_id = tid;
        k_v1.span_id = sid;
        db.ingest_spans(vec![k_v1, plain_span("filler")]).unwrap();
        db.flush().unwrap();
        db.set_retention_policy(RetentionPolicy {
            policy_id: "plain_k_cold_after_1h".into(),
            warm_after_secs: Some(60),
            cold_after_secs: Some(3_600),
            tape_after_secs: None,
            expire_after_secs: None,
            keep_eval_scores_forever: true,
            rules: Vec::new(),
            created_ns: BASE_NS,
        })
        .unwrap();
        let ret = db
            .apply_retention(None, None, Some(BASE_NS + 7_200 * 1_000_000_000))
            .unwrap();
        assert_eq!(
            ret.get("moved_cold").and_then(|v| v.as_i64()),
            Some(1),
            "the plain K v1 segment must be tiered to the cold store: {ret:?}"
        );
    }
    mark_reconciled(&dir);
    {
        let db = TrajectDb::open(cfg(&dir)).unwrap();
        db.ingest_spans_lww(vec![lww_span(tid, sid, "k_v2", 2, false)])
            .unwrap();
        db.flush().unwrap();
    }
    mark_reconciled(&dir);
    {
        let db = TrajectDb::open(cfg(&dir)).unwrap();
        assert!(
            !unreconciled_marker(&dir).exists(),
            "precondition: the open without a cold store must not switch dedup on"
        );
        let mounted = db.attach_cold_object_store(store.clone()).unwrap();
        assert_eq!(mounted, 1, "the pending cold segment must be mounted");
        assert!(
            unreconciled_marker(&dir).exists(),
            "mounting a cold segment next to local LWW rows must switch dedup on"
        );
        assert_eq!(
            names_for_trace(&db, tid),
            vec!["k_v2".to_string()],
            "the plain cold copy of K must be hidden by the newer LWW version"
        );
        // K winner + filler.
        assert_eq!(count_all(&db), 2);
    }
    let _ = fs::remove_dir_all(&base);
}

/// As [`test_runtime_cold_store_attach_dedups_plain_cold_copy_against_local_lww_version`], but K v2
/// is still in the memtable (never flushed) when the cold store is attached. The `ingest_spans_lww`
/// and the attach run in the same open session (opened without a cold store), so no WAL replay at
/// open can switch dedup on, and the mounted cold segment holds no LWW keys: only the attach's
/// memtable check can switch it on.
#[test]
fn test_runtime_cold_store_attach_dedups_plain_cold_copy_against_unflushed_lww_version() {
    let base = make_temp_dir("cold_attach_plain_v1_unflushed");
    let dir = base.join("data");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let store: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(base.join("cold_store")).unwrap());
    {
        let db = TrajectDb::open(cfg_with_cold_store(&dir, &store)).unwrap();
        let mut k_v1 = plain_span("k_v1");
        k_v1.trace_id = tid;
        k_v1.span_id = sid;
        db.ingest_spans(vec![k_v1, plain_span("filler")]).unwrap();
        db.flush().unwrap();
        db.set_retention_policy(RetentionPolicy {
            policy_id: "plain_k_cold_after_1h_unflushed".into(),
            warm_after_secs: Some(60),
            cold_after_secs: Some(3_600),
            tape_after_secs: None,
            expire_after_secs: None,
            keep_eval_scores_forever: true,
            rules: Vec::new(),
            created_ns: BASE_NS,
        })
        .unwrap();
        let ret = db
            .apply_retention(None, None, Some(BASE_NS + 7_200 * 1_000_000_000))
            .unwrap();
        assert_eq!(
            ret.get("moved_cold").and_then(|v| v.as_i64()),
            Some(1),
            "the plain K v1 segment must be tiered to the cold store: {ret:?}"
        );
    }
    mark_reconciled(&dir);
    {
        let db = TrajectDb::open(cfg(&dir)).unwrap();
        assert!(
            !unreconciled_marker(&dir).exists(),
            "precondition: the open without a cold store must not switch dedup on"
        );
        assert!(
            reconciled_marker(&dir).exists(),
            "precondition: the open without a cold store must keep lww_reconciled"
        );
        // K v1 is pending (unreadable), so this update cannot see it and inserts K v2 into the
        // memtable without any reconcile against it.
        db.ingest_spans_lww(vec![lww_span(tid, sid, "k_v2", 2, false)])
            .unwrap();
        assert!(
            !unreconciled_marker(&dir).exists(),
            "precondition: an ingest_spans_lww that found no older copy must not switch dedup on"
        );
        assert_eq!(names_for_trace(&db, tid), vec!["k_v2".to_string()]);

        // No flush and no reopen: K v2 is only in the memtable when the cold segment is mounted.
        let mounted = db.attach_cold_object_store(store.clone()).unwrap();
        assert_eq!(mounted, 1, "the pending cold segment must be mounted");
        assert!(
            unreconciled_marker(&dir).exists(),
            "mounting a cold segment while the memtable holds LWW rows must switch dedup on"
        );
        assert!(
            !reconciled_marker(&dir).exists(),
            "switching dedup on must remove the stale lww_reconciled"
        );
        assert_eq!(
            names_for_trace(&db, tid),
            vec!["k_v2".to_string()],
            "the plain cold copy of K must be hidden by the newer LWW version in the memtable"
        );
        // K winner + filler.
        assert_eq!(count_all(&db), 2);
    }
    let _ = fs::remove_dir_all(&base);
}

/// Remote object keys of the `cold_seg=` entries in the segment MANIFEST, in MANIFEST order. That
/// is the order in which the cold-store attach opens pending cold segments.
fn manifest_cold_keys(dir: &Path) -> Vec<String> {
    let manifest = fs::read_to_string(dir.join("segments").join("MANIFEST")).unwrap();
    manifest
        .lines()
        .filter_map(|l| {
            let rest = l.trim().strip_prefix("cold_seg=")?;
            let parts: Vec<&str> = rest.split('|').collect();
            (parts.len() == 3).then(|| parts[1].to_string())
        })
        .collect()
}

/// A cold store that serves every object from a [`LocalFsObjectStore`] except one: every read of
/// `fail_key` fails, as it would while the object store cannot serve that object.
struct FailOneObjectStore {
    inner: LocalFsObjectStore,
    fail_key: String,
    failed_reads: AtomicUsize,
}

impl FailOneObjectStore {
    fn check_read(&self, key: &str) -> trajectdb::Result<()> {
        if key.trim_start_matches('/') == self.fail_key {
            self.failed_reads.fetch_add(1, Ordering::Relaxed);
            return Err(DbError::Storage(format!("injected read failure for '{key}'")));
        }
        Ok(())
    }
}

impl ObjectStore for FailOneObjectStore {
    fn put(&self, key: &str, data: &[u8]) -> trajectdb::Result<()> {
        self.inner.put(key, data)
    }

    fn put_if_none_match(&self, key: &str, data: &[u8]) -> trajectdb::Result<bool> {
        self.inner.put_if_none_match(key, data)
    }

    fn get(&self, key: &str) -> trajectdb::Result<Vec<u8>> {
        self.check_read(key)?;
        self.inner.get(key)
    }

    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> trajectdb::Result<Vec<u8>> {
        self.check_read(key)?;
        self.inner.get_range(key, start, end_inclusive)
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

/// A runtime attach that mounts cold segment S1 (a plain copy of K v1) and fails on S2 returns an
/// error with S2 still pending. S1 holds no LWW keys and the memtable is empty, so that attach
/// leaves dedup off. `ingest_spans_lww(K v2)` then finds K v1 in the mounted S1, but skips the
/// cold purge while S2 is pending, so it must switch dedup on itself, or both versions of K stay
/// visible.
#[test]
fn test_lww_update_after_partial_cold_attach_switches_dedup_on() {
    let base = make_temp_dir("partial_attach_lww");
    let dir = base.join("data");
    let cold_dir = base.join("cold_store");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    {
        let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&cold_dir).unwrap());
        let db = TrajectDb::open(cfg_with_cold_store(&dir, &store)).unwrap();
        // Two flushes, so two segments: S1 = K v1 (plain), S2 = a plain filler.
        let mut k_v1 = plain_span("k_v1");
        k_v1.trace_id = tid;
        k_v1.span_id = sid;
        db.ingest_spans(vec![k_v1]).unwrap();
        db.flush().unwrap();
        db.ingest_spans(vec![plain_span("filler")]).unwrap();
        db.flush().unwrap();
        db.set_retention_policy(RetentionPolicy {
            policy_id: "partial_attach_cold_after_1h".into(),
            warm_after_secs: Some(60),
            cold_after_secs: Some(3_600),
            tape_after_secs: None,
            expire_after_secs: None,
            keep_eval_scores_forever: true,
            rules: Vec::new(),
            created_ns: BASE_NS,
        })
        .unwrap();
        let ret = db
            .apply_retention(None, None, Some(BASE_NS + 7_200 * 1_000_000_000))
            .unwrap();
        assert_eq!(
            ret.get("moved_cold").and_then(|v| v.as_i64()),
            Some(2),
            "both segments must be tiered to the cold store: {ret:?}"
        );
    }

    // Tiering keeps each segment in place, so the MANIFEST lists S1 (flushed first) before S2.
    // The attach opens pending cold segments in MANIFEST order and always opens the first one,
    // so failing every read of the second one mounts S1 only.
    let cold_keys = manifest_cold_keys(&dir);
    assert_eq!(
        cold_keys.len(),
        2,
        "the MANIFEST must list two cold segments: {cold_keys:?}"
    );
    let failing = Arc::new(FailOneObjectStore {
        inner: LocalFsObjectStore::new(&cold_dir).unwrap(),
        fail_key: cold_keys[1].clone(),
        failed_reads: AtomicUsize::new(0),
    });
    let failing_store: Arc<dyn ObjectStore> = failing.clone();

    mark_reconciled(&dir);
    let db = TrajectDb::open(cfg(&dir)).unwrap();
    assert!(
        !unreconciled_marker(&dir).exists() && reconciled_marker(&dir).exists(),
        "precondition: the open without a cold store keeps the store recorded as reconciled"
    );

    let attach = db.attach_cold_object_store(failing_store);
    assert!(
        attach.is_err(),
        "an attach that cannot open S2 must return an error: {attach:?}"
    );
    assert!(
        failing.failed_reads.load(Ordering::Relaxed) > 0,
        "the attach must have tried to read S2"
    );
    // Partial mount: S1 is readable, S2 is still pending.
    assert_eq!(
        names_for_trace(&db, tid),
        vec!["k_v1".to_string()],
        "the failed attach must have mounted S1"
    );
    assert_eq!(
        count_all(&db),
        1,
        "S2 must still be pending, so its filler is not readable"
    );
    assert!(
        !unreconciled_marker(&dir).exists(),
        "precondition: nothing mounted holds LWW keys, so the attach must not switch dedup on"
    );
    assert!(
        reconciled_marker(&dir).exists(),
        "precondition: the attach must keep lww_reconciled"
    );

    // K v2 finds K v1 in the mounted S1; the cold purge is skipped while S2 is pending.
    let applied = db
        .ingest_spans_lww(vec![lww_span(tid, sid, "k_v2", 2, false)])
        .unwrap();
    assert_eq!(applied, 1, "K v2 must be applied as a newer version");
    assert!(
        unreconciled_marker(&dir).exists(),
        "an LWW update whose cold purge is skipped must switch dedup on"
    );
    assert!(
        !reconciled_marker(&dir).exists(),
        "switching dedup on must remove the stale lww_reconciled"
    );
    assert_eq!(
        names_for_trace(&db, tid),
        vec!["k_v2".to_string()],
        "the superseded copy of K in the mounted cold segment must be hidden"
    );
    // K v2 only: K v1 in S1 is hidden and S2's filler is still pending.
    assert_eq!(count_all(&db), 1);
    drop(db);
    let _ = fs::remove_dir_all(&base);
}

/// A runtime attach that mounts cold segment S1 holding LWW keys (K v1 with `_version`) and then
/// fails on S2 must switch dedup on BEFORE it returns the error: the check runs whatever the
/// attach result, so the mounted S1 is covered even though the caller only sees `Err`.
#[test]
fn test_partial_cold_attach_with_lww_rows_switches_dedup_on_before_returning_err() {
    let base = make_temp_dir("partial_attach_lww_s1");
    let dir = base.join("data");
    let cold_dir = base.join("cold_store");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    {
        let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&cold_dir).unwrap());
        let db = TrajectDb::open(cfg_with_cold_store(&dir, &store)).unwrap();
        // Two flushes, so two segments: S1 = K v1 (LWW keys), S2 = a plain filler.
        db.ingest_spans(vec![lww_span(tid, sid, "k_v1", 1, false)])
            .unwrap();
        db.flush().unwrap();
        db.ingest_spans(vec![plain_span("filler")]).unwrap();
        db.flush().unwrap();
        db.set_retention_policy(RetentionPolicy {
            policy_id: "partial_attach_lww_cold_after_1h".into(),
            warm_after_secs: Some(60),
            cold_after_secs: Some(3_600),
            tape_after_secs: None,
            expire_after_secs: None,
            keep_eval_scores_forever: true,
            rules: Vec::new(),
            created_ns: BASE_NS,
        })
        .unwrap();
        let ret = db
            .apply_retention(None, None, Some(BASE_NS + 7_200 * 1_000_000_000))
            .unwrap();
        assert_eq!(
            ret.get("moved_cold").and_then(|v| v.as_i64()),
            Some(2),
            "both segments must be tiered to the cold store: {ret:?}"
        );
    }

    let cold_keys = manifest_cold_keys(&dir);
    assert_eq!(
        cold_keys.len(),
        2,
        "the MANIFEST must list two cold segments: {cold_keys:?}"
    );
    let failing = Arc::new(FailOneObjectStore {
        inner: LocalFsObjectStore::new(&cold_dir).unwrap(),
        fail_key: cold_keys[1].clone(),
        failed_reads: AtomicUsize::new(0),
    });
    let failing_store: Arc<dyn ObjectStore> = failing.clone();

    mark_reconciled(&dir);
    let db = TrajectDb::open(cfg(&dir)).unwrap();
    assert!(
        !unreconciled_marker(&dir).exists() && reconciled_marker(&dir).exists(),
        "precondition: the open without a cold store keeps the store recorded as reconciled"
    );

    let attach = db.attach_cold_object_store(failing_store);
    assert!(
        attach.is_err(),
        "an attach that cannot open S2 must return an error: {attach:?}"
    );
    assert!(
        failing.failed_reads.load(Ordering::Relaxed) > 0,
        "the attach must have tried to read S2"
    );
    // No ingest has run: only the failed attach can have switched dedup on.
    assert!(
        unreconciled_marker(&dir).exists(),
        "a failed attach that mounted a segment with LWW keys must switch dedup on before \
         returning the error"
    );
    assert!(
        !reconciled_marker(&dir).exists(),
        "switching dedup on must remove the stale lww_reconciled"
    );
    assert_eq!(
        names_for_trace(&db, tid),
        vec!["k_v1".to_string()],
        "the failed attach must have mounted S1"
    );
    drop(db);
    let _ = fs::remove_dir_all(&base);
}

/// A tiered store opened WITHOUT its cold store, whose mounted segments hold no LWW rows, must
/// end with `lww_reconciled`, not `lww_unreconciled`: its pending cold segments are not mounted,
/// so they do not count toward the open-time derive. Checked both with `lww_reconciled` already
/// recorded and with no marker at all (the derive runs).
#[test]
fn test_tiered_store_opened_without_cold_store_and_no_lww_rows_records_reconciled() {
    let base = make_temp_dir("pending_cold_plain");
    let dir = base.join("data");
    let store: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(base.join("cold_store")).unwrap());
    {
        let db = TrajectDb::open(cfg_with_cold_store(&dir, &store)).unwrap();
        db.ingest_spans(vec![plain_span("cold_plain_1"), plain_span("cold_plain_2")])
            .unwrap();
        db.flush().unwrap();
        db.set_retention_policy(RetentionPolicy {
            policy_id: "plain_cold_after_1h".into(),
            warm_after_secs: Some(60),
            cold_after_secs: Some(3_600),
            tape_after_secs: None,
            expire_after_secs: None,
            keep_eval_scores_forever: true,
            rules: Vec::new(),
            created_ns: BASE_NS,
        })
        .unwrap();
        let ret = db
            .apply_retention(None, None, Some(BASE_NS + 7_200 * 1_000_000_000))
            .unwrap();
        assert_eq!(
            ret.get("moved_cold").and_then(|v| v.as_i64()),
            Some(1),
            "the plain segment must be tiered to the cold store: {ret:?}"
        );
        // One local plain segment next to the cold one.
        db.ingest_spans(vec![plain_span("local_plain")]).unwrap();
        db.flush().unwrap();
    }

    // 1. `lww_reconciled` recorded: the open without a cold store keeps it.
    mark_reconciled(&dir);
    {
        let _db = TrajectDb::open(cfg(&dir)).unwrap();
        assert!(
            reconciled_marker(&dir).exists(),
            "an open with only unmounted pending cold segments must keep lww_reconciled"
        );
        assert!(
            !unreconciled_marker(&dir).exists(),
            "unmounted pending cold segments must not switch dedup on"
        );
    }

    // 2. Neither marker: the open-time derive runs, ignores the pending cold segment, finds no
    //    LWW rows in the mounted segments and records `lww_reconciled`.
    let _ = fs::remove_file(unreconciled_marker(&dir));
    let _ = fs::remove_file(reconciled_marker(&dir));
    {
        let _db = TrajectDb::open(cfg(&dir)).unwrap();
        assert!(
            reconciled_marker(&dir).exists(),
            "the derive must record lww_reconciled when no mounted segment holds LWW rows"
        );
        assert!(
            !unreconciled_marker(&dir).exists(),
            "the derive must not count unmounted pending cold segments"
        );
    }
    let _ = fs::remove_dir_all(&base);
}

/// A switch-on whose `lww_unreconciled` write fails (here: a directory sits at the marker path,
/// so creating the file fails on every platform) must still remove a stale `lww_reconciled`, so a
/// later open derives the flag from the segments instead of trusting it.
#[test]
fn test_failed_unreconciled_write_still_removes_stale_reconciled_marker() {
    let dir = make_temp_dir("marker_write_fails");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let db = TrajectDb::open(cfg(&dir)).unwrap();
    db.ingest_spans(vec![plain_span("plain_1")]).unwrap();
    db.flush().unwrap();
    assert!(
        reconciled_marker(&dir).exists() && !unreconciled_marker(&dir).exists(),
        "precondition: a new store without LWW rows is recorded as reconciled"
    );

    // Created after open: at open, an existing `lww_unreconciled` path counts as the marker.
    fs::create_dir(unreconciled_marker(&dir)).unwrap();
    // Direct ingest of an LWW-keyed row switches dedup on; the marker write then fails.
    db.ingest_spans(vec![lww_span(tid, sid, "k_v1", 1, false)])
        .unwrap();
    assert!(
        unreconciled_marker(&dir).is_dir(),
        "precondition: the marker path is still a directory, so the write failed"
    );
    assert!(
        !reconciled_marker(&dir).exists(),
        "a failed lww_unreconciled write must still remove the stale lww_reconciled"
    );
    assert_eq!(names_for_trace(&db, tid), vec!["k_v1".to_string()]);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}
