//! TRA-426: every winning LWW tombstone accepted by `ingest_spans_lww` is written to the WAL as a
//! compact `is_deleted` span, also on a plain store (no span MV, no rollup, no pending cold
//! segment). WAL-shipping followers and PITR restores rebuild state only from WAL records, and
//! open-time replay restores the per-key version floor from them, so each of them must hide a
//! key the leader hides:
//! 1. a WAL-shipping follower (`apply_replicated_wal_entries`), also after its flush and reopen;
//! 2. a point-in-time restore (`restore_pitr`);
//! 3. both of them when the leader checkpointed its WAL before the delete;
//! 4. the leader reopened before a checkpoint: a redelivered older version stays rejected;
//! 5. a rollup created after a plain-store delete never counts the deleted row, across reopens:
//!    replay re-feeds the rows already in segments, so the tombstone record must follow them;
//! 6. replay keeps no memtable copy of a tombstone whose storage deletes are applied, so a
//!    reopen, a flush after it and a second reopen leave `total_spans` and `total_traces` (also
//!    under a rebalance filter) where the delete left them, and an identical tombstone retry
//!    after a reopen is skipped, as on a node that never reopened.
//!
//! Dropping a handle neither flushes nor checkpoints, so "drop" below keeps the WAL tail on disk.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use trajectdb::codec::json::JsonValue;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::query::executor::RebalanceExcludeFilter;
use trajectdb::storage::wal::{SyncMode, WalEntry, WalRecordType};
use trajectdb::{DbConfig, TrajectDb};

const BASE_NS: u64 = 1_780_500_000_000_000_000;
const BUCKET_TS: u64 = 1_760_000_040_000_001_000;

fn make_temp_dir(tag: &str) -> PathBuf {
    let nonce = SpanId::new_random().to_hex();
    let dir = std::env::temp_dir().join(format!("trajectdb_tra426_{tag}_{nonce}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn cfg(dir: &Path) -> DbConfig {
    let mut cfg = DbConfig::new(dir);
    cfg.auto_sketch_embeddings = false;
    cfg.auto_cost_estimation = false;
    cfg.async_secondary_indexing = false;
    cfg.enable_query_cache = false;
    // Only explicit `flush()` calls and tombstone-hit flushes create segments in these tests.
    cfg.span_memtable_flush_rows = 10_000_000;
    cfg.span_memtable_flush_bytes = usize::MAX;
    cfg.wal_sync_mode = SyncMode::Always;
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

/// `(trace_id, span_id, version)` of every tombstone `Span` frame in `entries`, sorted. Compact
/// tombstone copies carry no payload reference, so `wal_entries_since` returns them raw.
fn tombstone_frames(entries: &[WalEntry]) -> Vec<(TraceId, SpanId, u64)> {
    let mut out: Vec<(TraceId, SpanId, u64)> = entries
        .iter()
        .filter(|e| e.record_type == WalRecordType::Span)
        .filter_map(|e| Span::decode_bin(&e.payload).ok())
        .filter(Span::is_lww_deleted)
        .map(|sp| (sp.trace_id, sp.span_id, sp.lww_version()))
        .collect();
    out.sort();
    out
}

fn rollup_span(span_hex: &str, cost: f64, ver: i64, deleted: bool) -> Span {
    let tid = TraceId::from_hex("0af7651916cd43dd8448eb211c80426a").unwrap();
    let sid = SpanId::from_hex(span_hex).unwrap();
    let mut attrs = BTreeMap::new();
    attrs.insert("_version".into(), JsonValue::Int(ver));
    if deleted {
        attrs.insert("is_deleted".into(), JsonValue::Int(1));
    }
    Span {
        trace_id: tid,
        span_id: sid,
        name: "llm".into(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        model: "m1".into(),
        start_ns: BUCKET_TS,
        end_ns: BUCKET_TS + 49_000_000,
        cost_usd: cost,
        attributes: attrs,
        ..Default::default()
    }
}

fn query_rollup_count_sum(db: &TrajectDb, view: &str) -> (i64, f64) {
    let qr = db
        .query(&format!("SELECT model, count, sum_cost_usd FROM rollup('{view}')"))
        .expect("query rollup");
    assert_eq!(qr.rows.len(), 1, "expected 1 row in rollup('{view}'), got {:?}", qr.rows);
    (
        qr.rows[0][1].as_i64().unwrap(),
        qr.rows[0][2].as_f64().unwrap(),
    )
}

fn query_base_count_sum(db: &TrajectDb) -> (i64, f64) {
    let qr = db
        .query("SELECT count(), sum(cost_usd) FROM spans WHERE model = 'm1'")
        .expect("query base spans");
    assert_eq!(qr.rows.len(), 1);
    (
        qr.rows[0][0].as_i64().unwrap(),
        qr.rows[0][1].as_f64().unwrap(),
    )
}

#[test]
fn tra426_wal_follower_hides_key_deleted_in_a_later_batch() {
    let base = make_temp_dir("follower");
    let leader_dir = base.join("leader");
    let follower_dir = base.join("follower");
    let (k_tid, k_sid) = (TraceId::new_random(), SpanId::new_random());
    let (j_tid, j_sid) = (TraceId::new_random(), SpanId::new_random());
    let (d_tid, d_sid) = (TraceId::new_random(), SpanId::new_random());

    let leader = TrajectDb::open(cfg(&leader_dir)).unwrap();
    for sp in [
        lww_span(k_tid, k_sid, "k_v19", 19, false),
        lww_span(k_tid, k_sid, "k_v20_deleted", 20, true),
        lww_span(j_tid, j_sid, "j_v1", 1, false),
        lww_span(j_tid, j_sid, "j_v2", 2, false),
        // D was never written: this delete takes the Phase 4 `None` branch.
        lww_span(d_tid, d_sid, "d_v5_deleted", 5, true),
    ] {
        let name = sp.name.clone();
        assert_eq!(leader.ingest_spans_lww(vec![sp]).unwrap(), 1, "{name}");
    }
    assert!(names_for_trace(&leader, k_tid).is_empty(), "leader must hide deleted K");
    assert!(names_for_trace(&leader, d_tid).is_empty(), "leader must hide deleted D");
    assert_eq!(names_for_trace(&leader, j_tid), vec!["j_v2".to_string()]);
    let leader_count = count_all(&leader);
    assert_eq!(leader_count, 1);

    let entries = leader.wal_entries_since(0, 5000).unwrap();
    let mut want: Vec<(TraceId, SpanId, u64)> = vec![(k_tid, k_sid, 20), (d_tid, d_sid, 5)];
    want.sort();
    assert_eq!(
        tombstone_frames(&entries),
        want,
        "the leader WAL must hold every winning tombstone of a plain store"
    );

    let check = |db: &TrajectDb, ctx: &str| {
        assert!(names_for_trace(db, k_tid).is_empty(), "{ctx}: K must stay deleted");
        assert!(names_for_trace(db, d_tid).is_empty(), "{ctx}: D must stay deleted");
        assert_eq!(names_for_trace(db, j_tid), vec!["j_v2".to_string()], "{ctx}");
        assert_eq!(count_all(db), leader_count, "{ctx}: count must match the leader");
    };
    {
        let follower = TrajectDb::open(cfg(&follower_dir)).unwrap();
        follower.apply_replicated_wal_entries(entries).unwrap();
        check(&follower, "follower");
        follower.flush().unwrap();
        check(&follower, "follower after flush");
    }
    let follower = TrajectDb::open(cfg(&follower_dir)).unwrap();
    check(&follower, "follower reopened");
    drop(follower);
    drop(leader);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn tra426_pitr_restore_hides_key_deleted_in_a_later_batch() {
    let base = make_temp_dir("pitr");
    let leader_dir = base.join("leader");
    let pitr_dir = base.join("pitr_restored");
    let (k_tid, k_sid) = (TraceId::new_random(), SpanId::new_random());
    let (f_tid, f_sid) = (TraceId::new_random(), SpanId::new_random());

    let last_lsn = {
        let leader = TrajectDb::open(cfg(&leader_dir)).unwrap();
        for sp in [
            lww_span(k_tid, k_sid, "k_v19", 19, false),
            lww_span(k_tid, k_sid, "k_v20_deleted", 20, true),
            lww_span(f_tid, f_sid, "f_v1", 1, false),
        ] {
            let name = sp.name.clone();
            assert_eq!(leader.ingest_spans_lww(vec![sp]).unwrap(), 1, "{name}");
        }
        assert!(names_for_trace(&leader, k_tid).is_empty(), "leader must hide deleted K");
        leader.stats().unwrap().last_lsn
    };

    let replayed = TrajectDb::restore_pitr(&leader_dir, &pitr_dir, last_lsn).unwrap();
    assert!(
        replayed >= 3,
        "replayed {replayed}: the K v20 tombstone must be one of the WAL records"
    );
    let restored = TrajectDb::open(cfg(&pitr_dir)).unwrap();
    assert!(
        names_for_trace(&restored, k_tid).is_empty(),
        "a PITR restore must hide the deleted K"
    );
    assert_eq!(names_for_trace(&restored, f_tid), vec!["f_v1".to_string()]);
    assert_eq!(count_all(&restored), 1);
    drop(restored);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn tra426_follower_and_pitr_hide_key_deleted_after_leader_flush() {
    let base = make_temp_dir("after_flush");
    let leader_dir = base.join("leader");
    let follower_dir = base.join("follower");
    let pitr_dir = base.join("pitr_restored");
    let (k_tid, k_sid) = (TraceId::new_random(), SpanId::new_random());
    let (f_tid, f_sid) = (TraceId::new_random(), SpanId::new_random());

    let leader = TrajectDb::open(cfg(&leader_dir)).unwrap();
    assert_eq!(
        leader
            .ingest_spans_lww(vec![
                lww_span(k_tid, k_sid, "k_v10", 10, false),
                lww_span(f_tid, f_sid, "f_v1", 1, false),
            ])
            .unwrap(),
        2
    );
    // Checkpoints the WAL through its last LSN and archives the checkpointed WAL segment.
    leader.flush().unwrap();
    // F keeps the segment alive, so the delete soft-deletes K in it.
    assert_eq!(
        leader
            .ingest_spans_lww(vec![lww_span(k_tid, k_sid, "k_v20_deleted", 20, true)])
            .unwrap(),
        1
    );
    assert!(names_for_trace(&leader, k_tid).is_empty(), "leader must hide deleted K");

    // `wal_entries_since` reads `wal_archive/` as well as `wal/`.
    let entries = leader.wal_entries_since(0, 5000).unwrap();
    let want: Vec<(TraceId, SpanId, u64)> = vec![(k_tid, k_sid, 20)];
    assert_eq!(
        tombstone_frames(&entries),
        want,
        "the delete after the checkpoint must be in the leader WAL"
    );
    {
        let follower = TrajectDb::open(cfg(&follower_dir)).unwrap();
        follower.apply_replicated_wal_entries(entries).unwrap();
        assert!(
            names_for_trace(&follower, k_tid).is_empty(),
            "a follower must hide the deleted K"
        );
        assert_eq!(names_for_trace(&follower, f_tid), vec!["f_v1".to_string()]);
        assert_eq!(count_all(&follower), 1);
    }

    let last_lsn = leader.stats().unwrap().last_lsn;
    drop(leader);
    TrajectDb::restore_pitr(&leader_dir, &pitr_dir, last_lsn).unwrap();
    let restored = TrajectDb::open(cfg(&pitr_dir)).unwrap();
    assert!(
        names_for_trace(&restored, k_tid).is_empty(),
        "a PITR restore must hide the deleted K"
    );
    assert_eq!(names_for_trace(&restored, f_tid), vec!["f_v1".to_string()]);
    assert_eq!(count_all(&restored), 1);
    drop(restored);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn tra426_reopen_keeps_floor_for_absent_key_delete() {
    let dir = make_temp_dir("absent_key_floor");
    let (d_tid, d_sid) = (TraceId::new_random(), SpanId::new_random());
    {
        let db = TrajectDb::open(cfg(&dir)).unwrap();
        // D was never written: only the watermark and the WAL frame record this delete.
        assert_eq!(
            db.ingest_spans_lww(vec![lww_span(d_tid, d_sid, "d_v5_deleted", 5, true)])
                .unwrap(),
            1
        );
    }

    // Replay restores the D watermark; with no segment, no memtable copy is kept.
    let db = TrajectDb::open(cfg(&dir)).unwrap();
    assert_eq!(
        db.ingest_spans_lww(vec![lww_span(d_tid, d_sid, "d_v3", 3, false)])
            .unwrap(),
        0,
        "a version older than the delete must stay rejected after reopen"
    );
    assert!(names_for_trace(&db, d_tid).is_empty());
    assert_eq!(
        db.ingest_spans_lww(vec![lww_span(d_tid, d_sid, "d_v5_deleted", 5, true)])
            .unwrap(),
        0,
        "an identical tombstone retry is skipped"
    );
    assert_eq!(
        db.ingest_spans_lww(vec![lww_span(d_tid, d_sid, "d_v6", 6, false)])
            .unwrap(),
        1,
        "a version newer than the delete is accepted"
    );
    assert_eq!(names_for_trace(&db, d_tid), vec!["d_v6".to_string()]);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tra426_reopen_keeps_floor_after_tombstone_hit_flush_dropped_segment() {
    let dir = make_temp_dir("dropped_segment_floor");
    let (k_tid, k_sid) = (TraceId::new_random(), SpanId::new_random());
    {
        let db = TrajectDb::open(cfg(&dir)).unwrap();
        assert_eq!(
            db.ingest_spans_lww(vec![lww_span(k_tid, k_sid, "k_v19", 19, false)])
                .unwrap(),
            1
        );
        // The tombstone-hit flush moves K v19 into a segment that holds only K, and the delete
        // then removes that segment whole.
        assert_eq!(
            db.ingest_spans_lww(vec![lww_span(k_tid, k_sid, "k_v20_deleted", 20, true)])
                .unwrap(),
            1
        );
        assert!(names_for_trace(&db, k_tid).is_empty());
    }

    let db = TrajectDb::open(cfg(&dir)).unwrap();
    assert_eq!(
        db.ingest_spans_lww(vec![lww_span(k_tid, k_sid, "k_v19", 19, false)])
            .unwrap(),
        0,
        "a redelivered version older than the delete must stay rejected after reopen"
    );
    assert!(names_for_trace(&db, k_tid).is_empty());
    assert_eq!(count_all(&db), 0);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tra426_reopen_before_checkpoint_rejects_redelivered_version_soft_deleted_in_segment() {
    let dir = make_temp_dir("soft_deleted_floor");
    let (k_tid, k_sid) = (TraceId::new_random(), SpanId::new_random());
    let (f_tid, f_sid) = (TraceId::new_random(), SpanId::new_random());
    {
        let db = TrajectDb::open(cfg(&dir)).unwrap();
        assert_eq!(
            db.ingest_spans_lww(vec![
                lww_span(k_tid, k_sid, "k_v1", 1, false),
                lww_span(f_tid, f_sid, "f_v1", 1, false),
            ])
            .unwrap(),
            2
        );
        db.flush().unwrap();
        // F keeps the segment alive, so the delete soft-deletes K in it (`.tdv`).
        assert_eq!(
            db.ingest_spans_lww(vec![lww_span(k_tid, k_sid, "k_v2_deleted", 2, true)])
                .unwrap(),
            1
        );
    }

    // Dropped without a flush: the K v2 tombstone is the only WAL record after the checkpoint.
    let db = TrajectDb::open(cfg(&dir)).unwrap();
    assert!(names_for_trace(&db, k_tid).is_empty());
    assert_eq!(names_for_trace(&db, f_tid), vec!["f_v1".to_string()]);
    assert_eq!(
        db.ingest_spans_lww(vec![lww_span(k_tid, k_sid, "k_v1", 1, false)])
            .unwrap(),
        0,
        "a redelivered version soft-deleted in a segment must stay rejected after reopen"
    );
    assert!(names_for_trace(&db, k_tid).is_empty());
    assert_eq!(count_all(&db), 1);
    // The `.tdv` delete already hides K v1, so replay kept only K's watermark and no memtable
    // copy: an identical tombstone retry is an idempotent duplicate (`[T0-3]`), as on a node that
    // never reopened.
    let last_lsn = db.stats().unwrap().last_lsn;
    assert_eq!(
        db.stats().unwrap().memtable_spans, 0,
        "replay keeps no copy of a tombstone whose `.tdv` delete is applied"
    );
    assert_eq!(
        db.ingest_spans_lww(vec![lww_span(k_tid, k_sid, "k_v2_deleted", 2, true)])
            .unwrap(),
        0,
        "an identical tombstone retry after the reopen is skipped"
    );
    assert_eq!(
        db.stats().unwrap().last_lsn, last_lsn,
        "a skipped retry logs no new frame"
    );
    assert!(names_for_trace(&db, k_tid).is_empty());
    assert_eq!(names_for_trace(&db, f_tid), vec!["f_v1".to_string()]);
    assert_eq!(count_all(&db), 1);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tra426_rollup_created_after_plain_store_delete_counts_exactly_once_across_reopen() {
    let dir = make_temp_dir("rollup_after_delete");
    {
        // No view exists while the delete runs.
        let db = TrajectDb::open(cfg(&dir)).unwrap();
        db.ingest_spans_lww(vec![rollup_span("000000000000000a", 5.0, 1, false)])
            .expect("A v1");
        db.ingest_spans_lww(vec![rollup_span("000000000000000b", 1.0, 1, false)])
            .expect("B v1");
        // The tombstone-hit flush writes one segment holding A and B, then soft-deletes B.
        assert_eq!(
            db.ingest_spans_lww(vec![rollup_span("000000000000000b", 0.0, 2, true)])
                .expect("B v2 delete"),
            1
        );
        assert_eq!(query_base_count_sum(&db), (1, 5.0));
        // The backfill skips the deleted B.
        db.query("CREATE ROLLUP VIEW per_min BUCKET 60s GROUP BY model METRICS COUNT, SUM(cost_usd)")
            .expect("create per_min");
        assert_eq!(query_rollup_count_sum(&db, "per_min"), (1, 5.0));
    }

    {
        // Replay re-feeds the rows already in the segment to the rollup; the B v2 tombstone
        // record that follows them must retract B again.
        let db = TrajectDb::open(cfg(&dir)).unwrap();
        assert_eq!(
            query_rollup_count_sum(&db, "per_min"),
            (1, 5.0),
            "the rollup must not count the deleted B after reopen"
        );
        assert_eq!(query_base_count_sum(&db), (1, 5.0));
        // An identical tombstone retry and a stale live B change nothing. The `.tdv` delete
        // already hides B v1, so replay kept only B's watermark and no memtable copy: the retry
        // is skipped as an idempotent duplicate, as on a node that never reopened.
        assert_eq!(
            db.ingest_spans_lww(vec![rollup_span("000000000000000b", 0.0, 2, true)])
                .expect("B v2 delete retry"),
            0,
            "an identical tombstone retry after the reopen is skipped"
        );
        assert_eq!(
            db.ingest_spans_lww(vec![rollup_span("000000000000000b", 1.0, 1, false)])
                .expect("stale B v1"),
            0
        );
        assert_eq!(query_rollup_count_sum(&db, "per_min"), (1, 5.0));
        assert_eq!(query_base_count_sum(&db), (1, 5.0));
    }

    let db = TrajectDb::open(cfg(&dir)).unwrap();
    assert_eq!(
        query_rollup_count_sum(&db, "per_min"),
        (1, 5.0),
        "the rollup must still exclude the deleted B after a second reopen"
    );
    assert_eq!(query_base_count_sum(&db), (1, 5.0));
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tra426_reopen_stats_skip_replayed_tombstone_copy() {
    let dir = make_temp_dir("stats_after_reopen");
    let (k_tid, k_sid) = (TraceId::new_random(), SpanId::new_random());
    let (f_tid, f_sid) = (TraceId::new_random(), SpanId::new_random());
    {
        let db = TrajectDb::open(cfg(&dir)).unwrap();
        assert_eq!(
            db.ingest_spans_lww(vec![
                lww_span(k_tid, k_sid, "k_v1", 1, false),
                lww_span(f_tid, f_sid, "f_v1", 1, false),
            ])
            .unwrap(),
            2
        );
        db.flush().unwrap();
        // F keeps the segment alive, so the delete soft-deletes K in it (`.tdv`) and logs the
        // K v2 tombstone above the flushed LSN.
        assert_eq!(
            db.ingest_spans_lww(vec![lww_span(k_tid, k_sid, "k_v2_deleted", 2, true)])
                .unwrap(),
            1
        );
        let st = db.stats().unwrap();
        assert_eq!(st.total_spans, 1, "only F is a span after the delete");
        assert_eq!(
            st.total_traces, 1,
            "only F's trace has a span after the delete"
        );
    }

    // Dropped without a flush: replay restores K's watermark. The `.tdv` delete already hides
    // K v1, so replay keeps no compact copy of the tombstone in the memtable.
    let db = TrajectDb::open(cfg(&dir)).unwrap();
    let st = db.stats().unwrap();
    assert_eq!(
        st.memtable_spans, 0,
        "replay keeps no copy of a tombstone whose `.tdv` delete is applied"
    );
    assert_eq!(
        st.total_spans, 1,
        "a reopen must not count the replayed tombstone copy as a span"
    );
    assert_eq!(
        st.total_traces, 1,
        "a reopen must not count the fully deleted K trace"
    );
    assert_eq!(count_all(&db), 1);
    assert_eq!(names_for_trace(&db, f_tid), vec!["f_v1".to_string()]);
    assert!(names_for_trace(&db, k_tid).is_empty());
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tra426_stats_unchanged_across_reopen_flush_and_second_reopen() {
    let dir = make_temp_dir("stats_after_reopen_flush");
    // Shard 1 of a two-shard ring takes the migrated traces: the filtered stats path skips them.
    let filter = RebalanceExcludeFilter::parse_header("1;128;0,1").expect("rebalance filter");
    let routed_trace = |excluded: bool| loop {
        let tid = TraceId::new_random();
        if filter.should_exclude_trace_id(&tid) == excluded {
            break tid;
        }
    };
    let (k_tid, k_sid) = (routed_trace(false), SpanId::new_random());
    let (f_tid, f_sid) = (routed_trace(false), SpanId::new_random());
    let (e_tid, e_sid) = (routed_trace(true), SpanId::new_random());
    // F and E are the live spans and K is deleted; the filter excludes only E's trace. A K
    // tombstone row in the memtable or in a segment would raise every count below.
    let check = |db: &TrajectDb, ctx: &str| {
        let st = db.stats().unwrap();
        assert_eq!(st.total_spans, 2, "{ctx}: F and E only");
        assert_eq!(st.total_traces, 2, "{ctx}: no K trace");
        let filtered = db.stats_with_rebalance_filter(Some(&filter)).unwrap();
        assert_eq!(filtered.total_spans, 1, "{ctx}: F only");
        assert_eq!(filtered.total_traces, 1, "{ctx}: F only");
        assert_eq!(count_all(db), 2, "{ctx}");
        assert_eq!(names_for_trace(db, f_tid), vec!["f_v1".to_string()], "{ctx}");
        assert_eq!(names_for_trace(db, e_tid), vec!["e_v1".to_string()], "{ctx}");
        assert!(names_for_trace(db, k_tid).is_empty(), "{ctx}: K must stay deleted");
    };
    {
        let db = TrajectDb::open(cfg(&dir)).unwrap();
        assert_eq!(
            db.ingest_spans_lww(vec![
                lww_span(k_tid, k_sid, "k_v1", 1, false),
                lww_span(f_tid, f_sid, "f_v1", 1, false),
                lww_span(e_tid, e_sid, "e_v1", 1, false),
            ])
            .unwrap(),
            3
        );
        db.flush().unwrap();
        // F and E keep the segment alive, so the delete soft-deletes K in it (`.tdv`) and logs
        // the K v2 tombstone above the flushed LSN.
        assert_eq!(
            db.ingest_spans_lww(vec![lww_span(k_tid, k_sid, "k_v2_deleted", 2, true)])
                .unwrap(),
            1
        );
        check(&db, "after the delete");
    }
    {
        // Dropped without a flush: replay restores K's watermark and keeps no memtable copy, so
        // the flush below has no tombstone row to write into a segment.
        let db = TrajectDb::open(cfg(&dir)).unwrap();
        assert_eq!(
            db.stats().unwrap().memtable_spans, 0,
            "replay keeps no copy of a tombstone whose `.tdv` delete is applied"
        );
        check(&db, "reopened");
        db.flush().unwrap();
        check(&db, "reopened and flushed");
    }
    let db = TrajectDb::open(cfg(&dir)).unwrap();
    check(&db, "reopened after the flush");
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn lww_absent_key_and_soft_deleted_floors_survive_graceful_flush_and_reopen() {
    let dir = make_temp_dir("graceful_flush_floor");
    let (absent_tid, absent_sid) = (TraceId::new_random(), SpanId::new_random());
    let (live_tid, live_sid) = (TraceId::new_random(), SpanId::new_random());
    let (soft_tid, soft_sid) = (TraceId::new_random(), SpanId::new_random());
    {
        let db = TrajectDb::open(cfg(&dir)).unwrap();
        // Seed one live span and one span that will be soft-deleted in a flushed segment.
        assert_eq!(
            db.ingest_spans_lww(vec![
                lww_span(live_tid, live_sid, "keep_live", 1, false),
                lww_span(soft_tid, soft_sid, "soft_v5", 5, false),
            ])
            .unwrap(),
            2
        );
        db.flush().unwrap();
        // Absent-key LWW delete and soft-delete on a plain store (no span MVs or rollups),
        // followed by a graceful flush that advances the WAL checkpoint past both tombstones.
        assert_eq!(
            db.ingest_spans_lww(vec![
                lww_span(absent_tid, absent_sid, "absent_v10_del", 10, true),
                lww_span(soft_tid, soft_sid, "soft_v12_del", 12, true),
            ])
            .unwrap(),
            2
        );
        // Trigger another live write + graceful flush so WAL segments containing the tombstones
        // are checkpointed and pruned, matching a graceful SIGTERM shutdown.
        assert_eq!(
            db.ingest_spans_lww(vec![lww_span(live_tid, live_sid, "keep_live_v2", 2, false)])
                .unwrap(),
            1
        );
        db.flush().unwrap();
    }

    let db = TrajectDb::open(cfg(&dir)).unwrap();
    assert_eq!(names_for_trace(&db, live_tid), vec!["keep_live_v2".to_string()]);
    assert!(names_for_trace(&db, absent_tid).is_empty());
    assert!(names_for_trace(&db, soft_tid).is_empty());
    assert_eq!(
        db.ingest_spans_lww(vec![
            lww_span(absent_tid, absent_sid, "absent_v9_stale", 9, false),
            lww_span(absent_tid, absent_sid, "absent_v10_stale", 10, false),
            lww_span(soft_tid, soft_sid, "soft_v11_stale", 11, false),
        ])
        .unwrap(),
        0,
        "stale live writes at or below flushed delete floors must stay rejected after graceful flush + reopen"
    );
    assert!(names_for_trace(&db, absent_tid).is_empty());
    assert!(names_for_trace(&db, soft_tid).is_empty());

    // Strictly higher live versions supersede the persisted delete floors cleanly.
    assert_eq!(
        db.ingest_spans_lww(vec![
            lww_span(absent_tid, absent_sid, "absent_v11_live", 11, false),
            lww_span(soft_tid, soft_sid, "soft_v13_live", 13, false),
        ])
        .unwrap(),
        2
    );
    assert_eq!(
        names_for_trace(&db, absent_tid),
        vec!["absent_v11_live".to_string()]
    );
    assert_eq!(
        names_for_trace(&db, soft_tid),
        vec!["soft_v13_live".to_string()]
    );
    db.flush().unwrap();
    drop(db);

    // Reopen again: superseded delete floors must not hide the newer live spans.
    let db2 = TrajectDb::open(cfg(&dir)).unwrap();
    assert_eq!(
        names_for_trace(&db2, absent_tid),
        vec!["absent_v11_live".to_string()]
    );
    assert_eq!(
        names_for_trace(&db2, soft_tid),
        vec!["soft_v13_live".to_string()]
    );
    drop(db2);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn lww_winning_delete_replicates_to_http_follower_without_views() {
    let leader_dir = make_temp_dir("http_leader");
    let follower_dir = make_temp_dir("http_follower");
    let leader = TrajectDb::open(cfg(&leader_dir)).unwrap();
    let follower = TrajectDb::open(cfg(&follower_dir)).unwrap();

    let (k_tid, k_sid) = (TraceId::new_random(), SpanId::new_random());
    let (live_tid, live_sid) = (TraceId::new_random(), SpanId::new_random());
    assert_eq!(
        leader
            .ingest_spans_lww(vec![
                lww_span(k_tid, k_sid, "k_v19", 19, false),
                lww_span(live_tid, live_sid, "live_v1", 1, false),
            ])
            .unwrap(),
        2
    );
    assert_eq!(
        leader
            .ingest_spans_lww(vec![lww_span(k_tid, k_sid, "k_v20_deleted", 20, true)])
            .unwrap(),
        1
    );

    let http_srv = trajectdb::server::http::spawn_server(leader.clone(), "127.0.0.1:0", 2)
        .expect("spawn http");
    let url = format!("http://{}", http_srv.addr);
    let applied = follower.replicate_from_leader(&url).unwrap();
    assert!(applied >= 3);
    assert!(
        names_for_trace(&follower, k_tid).is_empty(),
        "HTTP follower must hide LWW-deleted span on a plain store"
    );
    assert_eq!(
        names_for_trace(&follower, live_tid),
        vec!["live_v1".to_string()]
    );
    // Follower flushes and reopens: delete floor stays durable.
    follower.flush().unwrap();
    drop(follower);
    http_srv.stop();

    let follower2 = TrajectDb::open(cfg(&follower_dir)).unwrap();
    assert!(names_for_trace(&follower2, k_tid).is_empty());
    assert_eq!(
        follower2
            .ingest_spans_lww(vec![lww_span(k_tid, k_sid, "k_v19_stale", 19, false)])
            .unwrap(),
        0,
        "HTTP follower must keep the delete floor across flush + reopen"
    );
    drop(follower2);
    drop(leader);
    let _ = fs::remove_dir_all(&leader_dir);
    let _ = fs::remove_dir_all(&follower_dir);
}

#[test]
fn lww_101_seeds_follower_and_pitr_match_leader_with_and_without_limit() {
    fn splitmix64(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn query_pairs(db: &TrajectDb, sql: &str) -> Vec<(String, String)> {
        db.query(sql)
            .unwrap()
            .rows
            .into_iter()
            .map(|r| {
                (
                    r[0].as_str().unwrap_or("").to_string(),
                    r[1].as_str().unwrap_or("").to_string(),
                )
            })
            .collect()
    }

    let root = make_temp_dir("seeds_101_follower_pitr");
    let base_seed: u64 = 1_592_590_336;
    let mut distinct_schedules: std::collections::HashSet<Vec<(usize, u64, bool)>> =
        std::collections::HashSet::new();
    for offset in 0u64..=100 {
        let seed = base_seed + offset;
        let mut rng = seed;
        let seed_dir = root.join(format!("s_{offset}"));
        let leader_dir = seed_dir.join("leader");
        let follower_dir = seed_dir.join("follower");
        let pitr_dir = seed_dir.join("pitr");
        fs::create_dir_all(&leader_dir).unwrap();
        fs::create_dir_all(&follower_dir).unwrap();

        let leader = TrajectDb::open(cfg(&leader_dir)).unwrap();
        let follower = TrajectDb::open(cfg(&follower_dir)).unwrap();

        let keys: Vec<(TraceId, SpanId, String)> = (0u8..10)
            .map(|i| {
                (
                    TraceId::from_hex(&format!("{:032x}", (i as u128) + 1)).unwrap(),
                    SpanId::from_hex(&format!("{:016x}", (i as u64) + 1)).unwrap(),
                    format!("k{i:02}"),
                )
            })
            .collect();

        let mut ops: Vec<(usize, u64, bool, Span)> = Vec::new();
        for (idx, (tid, sid, kname)) in keys.iter().enumerate() {
            // Pin `k08`'s exact out-of-order tombstone sequence (v10 live, v20 delete, v18 delete,
            // v19 live) OUTSIDE the Fisher-Yates shuffle on the named base seed (`offset == 0`) so
            // its literal arrival order is deterministically exercised across separate batches.
            if offset == 0 && idx == 8 {
                continue;
            }
            let n_writes = 2 + (splitmix64(&mut rng) % 4) as usize;
            for _ in 0..n_writes {
                let ver = 1 + (splitmix64(&mut rng) % 25);
                let is_del = splitmix64(&mut rng).is_multiple_of(3);
                let label = format!("{kname}_v{ver}");
                let mut sp = lww_span(*tid, *sid, &label, ver, is_del);
                sp.start_ns = 1_700_000_000_000_000_000 + (idx as u64) * 1_000 + ver;
                sp.end_ns = sp.start_ns + 1;
                ops.push((idx, ver, is_del, sp));
            }
        }
        // Deterministic Fisher-Yates shuffle.
        for i in (1..ops.len()).rev() {
            let j = (splitmix64(&mut rng) as usize) % (i + 1);
            ops.swap(i, j);
        }
        let sig: Vec<(usize, u64, bool)> = ops.iter().map(|&(i, v, d, _)| (i, v, d)).collect();
        distinct_schedules.insert(sig);

        // On the base seed (`offset == 0`), ingest `k08`'s four writes in exact literal order
        // (`v10 live`, `v20 delete`, `v18 delete`, `v19 live`) as separate batches outside the shuffle.
        if offset == 0 {
            let (tid, sid, kname) = &keys[8];
            for (ver, is_del) in [(10u64, false), (20, true), (18, true), (19, false)] {
                let label = format!("{kname}_v{ver}");
                let mut sp = lww_span(*tid, *sid, &label, ver, is_del);
                sp.start_ns = 1_700_000_000_000_000_000 + 8 * 1_000 + ver;
                sp.end_ns = sp.start_ns + 1;
                leader.ingest_spans_lww(vec![sp]).unwrap();
            }
        }

        // Ingest in shuffled batches of 1..=4, occasionally flushing mid-run on some seeds.
        let mut pos = 0usize;
        let mut flushed_mid = false;
        while pos < ops.len() {
            let batch_len = (1 + (splitmix64(&mut rng) % 4) as usize).min(ops.len() - pos);
            let batch: Vec<Span> = ops[pos..pos + batch_len]
                .iter()
                .map(|(_, _, _, sp)| sp.clone())
                .collect();
            leader.ingest_spans_lww(batch).unwrap();
            pos += batch_len;
            if offset % 10 == 0 && !flushed_mid && pos >= ops.len() / 2 {
                leader.flush().unwrap();
                flushed_mid = true;
            }
        }

        let wal_entries = leader.wal_entries_since(0, 100_000).unwrap();
        follower.apply_replicated_wal_entries(wal_entries).unwrap();

        let target_lsn = leader.stats().unwrap().last_lsn;
        TrajectDb::restore_point_in_time_with_keyring(&leader_dir, &pitr_dir, target_lsn, None)
            .expect("PITR restore");
        let restored = TrajectDb::open(cfg(&pitr_dir)).unwrap();

        for sql in [
            "SELECT span_id, name FROM spans ORDER BY span_id",
            "SELECT span_id, name FROM spans ORDER BY span_id LIMIT 4",
        ] {
            let l_rows = query_pairs(&leader, sql);
            let f_rows = query_pairs(&follower, sql);
            let p_rows = query_pairs(&restored, sql);
            assert_eq!(
                f_rows, l_rows,
                "seed {seed} follower mismatch for `{sql}`"
            );
            assert_eq!(
                p_rows, l_rows,
                "seed {seed} PITR mismatch for `{sql}`"
            );
        }
        if offset == 0 {
            let k08_hex = keys[8].1.to_hex();
            let k08_rows = query_pairs(
                &leader,
                &format!("SELECT span_id, name FROM spans WHERE span_id = '{k08_hex}'"),
            );
            assert!(
                k08_rows.is_empty(),
                "k08 (v10 live, v20 del, v18 del, v19 live) must stay deleted: {k08_rows:?}"
            );
        }

        drop(restored);
        drop(follower);
        drop(leader);
        let _ = fs::remove_dir_all(&seed_dir);
    }
    assert_eq!(
        distinct_schedules.len(),
        101,
        "all 101 seeds must produce distinct schedules"
    );

    // Span MV + rollup view integration check: delete retracts cleanly and counts stay exact.
    let mv_dir = root.join("span_mv_and_rollup");
    {
        let db = TrajectDb::open(cfg(&mv_dir)).unwrap();
        db.query(
            "CREATE MATERIALIZED VIEW mv_model_cnt ENGINE = AggregatingMergeTree ORDER BY model AS \
             SELECT model, countState() AS cnt FROM spans GROUP BY model",
        )
        .unwrap();
        db.query(
            "CREATE ROLLUP VIEW rollup_model_cnt BUCKET 60s GROUP BY model METRICS COUNT, SUM(cost_usd)",
        )
        .unwrap();
        let (t1, s1) = (TraceId::new_random(), SpanId::new_random());
        let (t2, s2) = (TraceId::new_random(), SpanId::new_random());
        let mut a = lww_span(t1, s1, "a_v1", 1, false);
        a.model = "gpt-4o".into();
        a.cost_usd = 2.0;
        let mut b = lww_span(t2, s2, "b_v1", 1, false);
        b.model = "gpt-4o".into();
        b.cost_usd = 3.0;
        db.ingest_spans_lww(vec![a, b]).unwrap();
        let mut b_del = lww_span(t2, s2, "b_v2_del", 2, true);
        b_del.model = "gpt-4o".into();
        db.ingest_spans_lww(vec![b_del]).unwrap();
        let mv_rows = db
            .query("SELECT model, countMerge(cnt) FROM mv_model_cnt GROUP BY model")
            .unwrap()
            .rows;
        assert_eq!(
            mv_rows,
            vec![vec![JsonValue::String("gpt-4o".into()), JsonValue::Int(1)]],
            "span MV must retract deleted span exactly once"
        );
        let (rollup_cnt, rollup_sum) = query_rollup_count_sum(&db, "rollup_model_cnt");
        assert_eq!(rollup_cnt, 1, "rollup view must retract deleted span count");
        assert!(
            (rollup_sum - 2.0).abs() < 1e-9,
            "rollup view must retract deleted span cost_usd, got {rollup_sum}"
        );
    }

    let _ = fs::remove_dir_all(&root);
}
