//! Compaction may clear the read-time LWW dedup flag only when the pass reconciled every segment
//! of the store in one merge. A partial compaction (an oversized segment left out) keeps
//! superseded versions and retained tombstones on disk, and `.tdv` reclaim rewrites single
//! segments without any cross-segment LWW work, so in both cases dedup must stay on.
//!
//! `OPTIMIZE TABLE spans FINAL` is the operator-triggered online path to a full reconcile on such
//! a store: it rewrites every local hot segment, oversized ones included, and clears the flag.
//!
//! Cost: `test_partial_compaction_with_oversized_segment_keeps_dedup` ingests and flushes
//! 131,072 tiny spans once to build a segment at the real row ceiling of `compact_all` (the
//! ceiling is a function-local constant, so it cannot be lowered from a test), then runs six
//! queries that, with dedup on, each decode that whole segment.
//! `test_optimize_final_fully_reconciles_store_with_oversized_segment` builds the same segment
//! and then rewrites it once in the full reconcile. The other tests use a handful of spans.
//!
//! Every per-key query filters by `trace_id`, which LWW tombstone copies keep, so segment pruning
//! can never hide the winning version from the dedup pass.
//!
//! A compaction that covers every mounted segment must still keep winning tombstones while a
//! detached cold segment is pending, since that segment may hold older versions of the same keys.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use trajectdb::codec::json::JsonValue;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::storage::columnar_seg::ColumnarSegment;
use trajectdb::{DbConfig, TrajectDb};

const BASE_NS: u64 = 1_780_300_000_000_000_000;

/// Mirrors the function-local exclusion limits of `ColumnarStore::compact_all_with_report`: a hot
/// segment is merged only when it has fewer than this many rows AND is smaller than
/// `COMPACT_SEGMENT_BYTE_CEILING` on disk. Keep these in sync with that function.
const COMPACT_SEGMENT_ROW_CEILING: usize = 131_072;
const COMPACT_SEGMENT_BYTE_CEILING: u64 = 96 * 1024 * 1024;

/// Bulk spans flushed into the oversized segment; with the extra LWW spans it reaches the row
/// ceiling, which is far cheaper than writing more than 96 MiB of payload.
const BULK_SPANS: usize = COMPACT_SEGMENT_ROW_CEILING;
const BULK_INGEST_CHUNK: usize = 8_192;

fn make_temp_dir(tag: &str) -> PathBuf {
    let nonce = SpanId::new_random().to_hex();
    let dir = std::env::temp_dir().join(format!("trajectdb_v181_lwwflag_{tag}_{nonce}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn cfg(dir: &Path) -> DbConfig {
    let mut cfg = DbConfig::new(dir);
    cfg.auto_sketch_embeddings = false;
    cfg.auto_cost_estimation = false;
    cfg.async_secondary_indexing = false;
    cfg.enable_query_cache = false;
    // With dedup on, queries over the oversized segment decode all of its rows; keep debug builds
    // clear of the default 30 s / 256 MiB per-query limits.
    cfg.max_query_ms = None;
    cfg.max_query_memory_bytes = 1024 * 1024 * 1024;
    // Only explicit `flush()` calls create segments in these tests.
    cfg.span_memtable_flush_rows = 10_000_000;
    cfg.span_memtable_flush_bytes = usize::MAX;
    cfg
}

fn lww_span(tid: TraceId, sid: SpanId, name: &str, ver: u64, deleted: bool) -> Span {
    let mut attrs = BTreeMap::new();
    attrs.insert("_version".to_string(), JsonValue::Int(ver as i64));
    if deleted {
        attrs.insert("is_deleted".to_string(), JsonValue::Bool(true));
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

/// A small span with no LWW attributes.
fn plain_span(name: &str) -> Span {
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: name.into(),
        kind: SpanKind::Llm,
        start_ns: BASE_NS + 5_000,
        end_ns: BASE_NS + 6_000,
        status: SpanStatus::Ok,
        ..Span::default()
    }
}

/// Ingest `extra` plus `BULK_SPANS` plain spans, so the next flushed segment holds at least
/// `COMPACT_SEGMENT_ROW_CEILING` rows and `compact_all` never merges it.
fn ingest_oversized_segment(db: &TrajectDb, extra: Vec<Span>) {
    db.ingest_spans(extra).unwrap();
    let mut remaining = BULK_SPANS;
    while remaining > 0 {
        let n = remaining.min(BULK_INGEST_CHUNK);
        db.ingest_spans((0..n).map(|_| plain_span("bulk")).collect())
            .unwrap();
        remaining -= n;
    }
}

/// Walk `dir` recursively and collect every file with extension `ext`.
fn files_with_ext(dir: &Path, ext: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = fs::read_dir(&d) else { continue };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().and_then(|e| e.to_str()) == Some(ext) {
                out.push(p);
            }
        }
    }
    out
}

/// The partial-compaction test relies on one segment being excluded from compaction. Check the
/// same condition `compact_all` uses, so the test fails loudly instead of passing for the wrong
/// reason if an auto-flush split the bulk rows or the limits change.
fn assert_one_segment_excluded(dir: &Path) {
    let paths = files_with_ext(dir, "tseg");
    let excluded = paths
        .iter()
        .map(|p| ColumnarSegment::open(p).unwrap())
        .filter(|seg| {
            seg.zonemap.row_count as usize >= COMPACT_SEGMENT_ROW_CEILING
                || seg.file_size_bytes >= COMPACT_SEGMENT_BYTE_CEILING
        })
        .count();
    assert_eq!(
        excluded,
        1,
        "exactly one of {} segments must be excluded from compaction",
        paths.len()
    );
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

#[test]
fn test_full_single_batch_compaction_clears_flag_durably() {
    let dir = make_temp_dir("full_single_batch");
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
        assert!(unreconciled_marker(&dir).exists());

        let (segs, _ssts) = db.compact().unwrap();
        assert_eq!(segs, 2, "both segments must be merged in one batch");
        assert_eq!(names_for_trace(&db, tid), vec!["k_v2".to_string()]);
        assert!(
            reconciled_marker(&dir).exists(),
            "a full reconcile must record lww_reconciled"
        );
        assert!(
            !unreconciled_marker(&dir).exists(),
            "a full reconcile must remove lww_unreconciled"
        );
    }
    let db = TrajectDb::open(cfg(&dir)).unwrap();
    assert_eq!(names_for_trace(&db, tid), vec!["k_v2".to_string()]);
    assert!(
        !unreconciled_marker(&dir).exists(),
        "reopen after a full reconcile must keep dedup off"
    );
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_partial_compaction_with_oversized_segment_keeps_dedup() {
    let dir = make_temp_dir("partial_oversized");
    // K: v1 in the oversized segment, v2 in a small one (superseded version left on disk).
    let k_tid = TraceId::new_random();
    let k_sid = SpanId::new_random();
    // J: v1 in the oversized segment, deleted at v2 in a small one (retained tombstone).
    let j_tid = TraceId::new_random();
    let j_sid = SpanId::new_random();
    // Bulk rows + K winner + two fillers; the superseded K row and all of J are hidden.
    let expected_total = (BULK_SPANS + 3) as i64;
    {
        let db = TrajectDb::open(cfg(&dir)).unwrap();
        // Segment A: at the row ceiling, never compacted.
        ingest_oversized_segment(
            &db,
            vec![
                lww_span(k_tid, k_sid, "k_v1", 1, false),
                lww_span(j_tid, j_sid, "j_v1", 1, false),
            ],
        );
        db.flush().unwrap();
        assert_one_segment_excluded(&dir);
        // Segment B: K v2 and the J tombstone.
        db.ingest_spans(vec![
            lww_span(k_tid, k_sid, "k_v2", 2, false),
            lww_span(j_tid, j_sid, "j_v2_deleted", 2, true),
        ])
        .unwrap();
        db.flush().unwrap();
        // Segment C: unrelated rows, so B is merged with something.
        db.ingest_spans(vec![plain_span("other_1"), plain_span("other_2")])
            .unwrap();
        db.flush().unwrap();

        let (segs, _ssts) = db.compact().unwrap();
        assert_eq!(segs, 2, "only B and C may be merged; A must be left out");
        assert!(
            unreconciled_marker(&dir).exists(),
            "a partial compaction must keep dedup on"
        );
        assert_eq!(
            names_for_trace(&db, k_tid),
            vec!["k_v2".to_string()],
            "K v1 in the oversized segment must stay hidden"
        );
        assert!(
            names_for_trace(&db, j_tid).is_empty(),
            "the retained tombstone must hide J v1"
        );
        assert_eq!(count_all(&db), expected_total);
    }
    let db = TrajectDb::open(cfg(&dir)).unwrap();
    assert_eq!(names_for_trace(&db, k_tid), vec!["k_v2".to_string()]);
    assert!(names_for_trace(&db, j_tid).is_empty());
    assert_eq!(count_all(&db), expected_total);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_optimize_final_fully_reconciles_store_with_oversized_segment() {
    let dir = make_temp_dir("optimize_final_oversized");
    // K: v1 in the oversized segment, v2 in a small one.
    let k_tid = TraceId::new_random();
    let k_sid = SpanId::new_random();
    // J: v1 in the oversized segment, deleted at v2 in a small one.
    let j_tid = TraceId::new_random();
    let j_sid = SpanId::new_random();
    // Bulk rows + K winner + two fillers.
    let expected_total = (BULK_SPANS + 3) as i64;
    {
        let db = TrajectDb::open(cfg(&dir)).unwrap();
        // Segment A: at the row ceiling, never merged by `compact()`.
        ingest_oversized_segment(
            &db,
            vec![
                lww_span(k_tid, k_sid, "k_v1", 1, false),
                lww_span(j_tid, j_sid, "j_v1", 1, false),
            ],
        );
        db.flush().unwrap();
        assert_one_segment_excluded(&dir);
        // Segment B: K v2 and the J tombstone. Segment C: unrelated rows.
        db.ingest_spans(vec![
            lww_span(k_tid, k_sid, "k_v2", 2, false),
            lww_span(j_tid, j_sid, "j_v2_deleted", 2, true),
        ])
        .unwrap();
        db.flush().unwrap();
        db.ingest_spans(vec![plain_span("other_1"), plain_span("other_2")])
            .unwrap();
        db.flush().unwrap();

        // Neither `compact()` nor `OPTIMIZE TABLE spans` without `FINAL` can merge A, so dedup
        // stays on.
        let (segs, _ssts) = db.compact().unwrap();
        assert_eq!(segs, 2, "only B and C may be merged; A must be left out");
        assert!(unreconciled_marker(&dir).exists());
        let res = db.query("OPTIMIZE TABLE spans").unwrap();
        assert_eq!(res.rows[0][1].as_str(), Some("OPTIMIZED"));
        assert!(
            unreconciled_marker(&dir).exists(),
            "OPTIMIZE without FINAL must not run the full reconcile"
        );
        assert!(!reconciled_marker(&dir).exists());

        // `OPTIMIZE ... FINAL` runs the full reconcile over every hot segment, A included.
        let res = db.query("OPTIMIZE TABLE spans FINAL").unwrap();
        assert_eq!(res.rows[0][1].as_str(), Some("OPTIMIZED"));
        assert!(
            res.rows[0][2].as_i64().unwrap_or(0) >= 2,
            "the full reconcile must rewrite every hot segment: {:?}",
            res.rows
        );
        assert!(
            reconciled_marker(&dir).exists(),
            "a full reconcile must record lww_reconciled"
        );
        assert!(
            !unreconciled_marker(&dir).exists(),
            "a full reconcile must remove lww_unreconciled"
        );
        // With dedup off, only the rewritten segments can hide K v1 and J.
        assert_eq!(names_for_trace(&db, k_tid), vec!["k_v2".to_string()]);
        assert!(
            names_for_trace(&db, j_tid).is_empty(),
            "the full reconcile must drop J v1 and its tombstone"
        );
        assert_eq!(count_all(&db), expected_total);
    }
    let db = TrajectDb::open(cfg(&dir)).unwrap();
    assert!(
        !unreconciled_marker(&dir).exists(),
        "reopen after a full reconcile must keep dedup off"
    );
    assert_eq!(names_for_trace(&db, k_tid), vec!["k_v2".to_string()]);
    assert!(names_for_trace(&db, j_tid).is_empty());
    assert_eq!(count_all(&db), expected_total);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

/// One segment holding two versions of K plus a row soft-deleted through a `.tdv` sidecar:
/// `compact_all` has nothing to merge, and the only work is the `.tdv` reclaim.
fn build_single_segment_with_tdv(dir: &Path, tid: TraceId, sid: SpanId) -> TrajectDb {
    let db = TrajectDb::open(cfg(dir)).unwrap();
    let mut gone = plain_span("gone_row");
    gone.user_id = "user_to_delete".into();
    db.ingest_spans(vec![
        lww_span(tid, sid, "k_v1", 1, false),
        lww_span(tid, sid, "k_v2", 2, false),
        gone,
    ])
    .unwrap();
    db.flush().unwrap();
    db.delete_user_data("user_to_delete").unwrap();
    assert!(
        !files_with_ext(dir, "tdv").is_empty(),
        "delete_user_data must leave a .tdv sidecar"
    );
    assert!(unreconciled_marker(dir).exists());
    assert_eq!(names_for_trace(&db, tid), vec!["k_v2".to_string()]);
    db
}

#[test]
fn test_reclaim_only_compact_keeps_dedup() {
    let dir = make_temp_dir("reclaim_only_compact");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    {
        let db = build_single_segment_with_tdv(&dir, tid, sid);
        let (segs, _ssts) = db.compact().unwrap();
        assert_eq!(segs, 1, "the .tdv reclaim must have rewritten the one segment");
        assert!(
            unreconciled_marker(&dir).exists(),
            "a reclaim-only pass must not clear the dedup flag"
        );
        assert_eq!(
            names_for_trace(&db, tid),
            vec!["k_v2".to_string()],
            "K v1 shares the rewritten segment with K v2 and must stay hidden"
        );
        assert_eq!(count_all(&db), 1, "only the K winner is live");
    }
    let db = TrajectDb::open(cfg(&dir)).unwrap();
    assert_eq!(names_for_trace(&db, tid), vec!["k_v2".to_string()]);
    assert_eq!(count_all(&db), 1);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

/// File names of the local segments listed (`seg=` lines) in the segment `MANIFEST`.
fn manifest_local_segments(segs_dir: &Path) -> Vec<PathBuf> {
    let manifest = fs::read_to_string(segs_dir.join("MANIFEST")).unwrap();
    manifest
        .lines()
        .filter_map(|l| l.trim().strip_prefix("seg="))
        .map(|f| segs_dir.join(f))
        .collect()
}

#[test]
fn test_full_compaction_with_pending_cold_keeps_tombstones() {
    let dir = make_temp_dir("pending_cold_tombstone");
    let segs_dir = dir.join("segments");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    {
        let db = TrajectDb::open(cfg(&dir)).unwrap();
        // Segment A: K v1. Segment B: K deleted at v2, plus a live row so the merge output is
        // never empty.
        db.ingest_spans(vec![lww_span(tid, sid, "k_v1", 1, false)])
            .unwrap();
        db.flush().unwrap();
        db.ingest_spans(vec![
            lww_span(tid, sid, "k_v2_deleted", 2, true),
            plain_span("other_1"),
        ])
        .unwrap();
        db.flush().unwrap();
    }
    // Model a detached cold segment in a footerless legacy MANIFEST: listed in the MANIFEST, but no
    // cold store is attached, so it stays pending (contents unknown) after reopen.
    let mut manifest: String = fs::read_to_string(segs_dir.join("MANIFEST"))
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with("checksum_blake3="))
        .map(|l| format!("{l}\n"))
        .collect();
    manifest.push_str("cold_seg=seg_9999999.tseg|cold/detached/seg_9999999.tseg|4096\n");
    fs::write(segs_dir.join("MANIFEST"), manifest).unwrap();
    // On a standalone server (write_order = true) with dedup on and a detached cold segment,
    // compaction waits until the cold store is attached so local merges cannot outrank unknown
    // detached cold LSNs.
    {
        let db = TrajectDb::open(cfg(&dir)).unwrap();
        let (segs, _ssts) = db.compact().unwrap();
        assert_eq!(
            segs, 0,
            "standalone compaction must not merge live segments while a cold segment is detached"
        );
        assert!(
            unreconciled_marker(&dir).exists(),
            "a pending cold segment must keep dedup on"
        );
    }
    // On a Multi-Raft shard (segment_id order, write_order = false), compaction still merges local
    // segments while retaining winning tombstones because a pending cold segment may hold older copies.
    {
        let mut shard_cfg = cfg(&dir);
        shard_cfg.multi_raft_member = true;
        let db = TrajectDb::open(shard_cfg).unwrap();
        let (segs, _ssts) = db.compact().unwrap();
        assert_eq!(segs, 2, "both mounted segments must be merged in one batch");
        assert!(
            unreconciled_marker(&dir).exists(),
            "a pending cold segment must keep dedup on"
        );
    }
    // Inspect only the segments the MANIFEST lists now (the merged inputs are unlinked once the
    // handle is dropped), so the original tombstone in segment B cannot satisfy the check.
    let manifest = fs::read_to_string(segs_dir.join("MANIFEST")).unwrap();
    assert!(
        manifest.contains("cold_seg=seg_9999999.tseg|"),
        "precondition: the detached cold segment must still be pending after compaction"
    );
    let live = manifest_local_segments(&segs_dir);
    assert_eq!(live.len(), 1, "the merge must leave exactly one local segment");
    let spans = ColumnarSegment::open(&live[0])
        .unwrap()
        .read_all_spans()
        .unwrap();
    assert!(
        spans
            .iter()
            .any(|s| s.trace_id == tid && s.span_id == sid && s.is_lww_deleted()),
        "the winning tombstone for K must be retained while a cold segment is pending"
    );
    assert!(
        !spans
            .iter()
            .any(|s| s.trace_id == tid && s.span_id == sid && !s.is_lww_deleted()),
        "the superseded K v1 must be merged away"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_reclaim_only_vacuum_keeps_dedup() {
    let dir = make_temp_dir("reclaim_only_vacuum");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    {
        let db = build_single_segment_with_tdv(&dir, tid, sid);
        let out = db.vacuum().unwrap();
        assert_eq!(
            out.get("segments_compacted").and_then(|v| v.as_i64()),
            Some(1),
            "the .tdv reclaim must have rewritten the one segment: {out:?}"
        );
        assert!(
            unreconciled_marker(&dir).exists(),
            "a reclaim-only vacuum must not clear the dedup flag"
        );
        assert_eq!(names_for_trace(&db, tid), vec!["k_v2".to_string()]);
        assert_eq!(count_all(&db), 1, "only the K winner is live");
    }
    let db = TrajectDb::open(cfg(&dir)).unwrap();
    assert_eq!(names_for_trace(&db, tid), vec!["k_v2".to_string()]);
    assert_eq!(count_all(&db), 1);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}
