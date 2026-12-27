//! End-to-end tests verifying write-order preservation across local VACUUM/OPTIMIZE and
//! object-store compaction, same-segment duplicate precedence, and unversioned partial-span
//! field merging during object-store compaction.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::storage::columnar_seg::ColumnarStore;
use trajectdb::storage::compactor::{ManifestCatalog, StatelessCompactor};
use trajectdb::storage::fst_index::{override_max_tidx_file_bytes_for_test, tidx_path_for_segment};
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::{DbConfig, TrajectDb};

struct DirGuard(PathBuf);

impl DirGuard {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_compact_lww_{tag}_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }
}

impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn local_db_cfg(dir: &Path) -> DbConfig {
    let mut cfg = DbConfig::new(dir);
    cfg.auto_sketch_embeddings = false;
    cfg.auto_cost_estimation = false;
    cfg.async_secondary_indexing = false;
    cfg.enable_query_cache = false;
    cfg.span_memtable_flush_rows = 10_000_000;
    cfg.span_memtable_flush_bytes = usize::MAX;
    cfg
}

fn object_store_db_cfg(dir: &Path, store: Arc<dyn ObjectStore>, prefix: &str) -> DbConfig {
    let mut cfg = local_db_cfg(dir);
    cfg.cold_store = Some(store);
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.to_string();
    cfg
}

fn plain_span(
    tid: TraceId,
    sid: SpanId,
    start_ns: u64,
    name: &str,
    status: SpanStatus,
    output_text: &str,
) -> Span {
    let mut attrs = BTreeMap::new();
    attrs.insert("project_id".into(), JsonValue::String("proj_compact".into()));
    Span {
        trace_id: tid,
        span_id: sid,
        name: name.into(),
        kind: SpanKind::Llm,
        start_ns,
        end_ns: start_ns + 1_000,
        status,
        output_text: output_text.into(),
        attributes: attrs,
        ..Span::default()
    }
}

fn single_string_cell(db: &TrajectDb, sql: &str) -> String {
    let res = db.query(sql).expect("query ok");
    assert_eq!(res.rows.len(), 1, "expected 1 row for `{sql}`, got {:?}", res.rows);
    match &res.rows[0][0] {
        JsonValue::String(s) => s.clone(),
        other => panic!("expected string cell for `{sql}`, got {other:?}"),
    }
}

fn single_i64_cell(db: &TrajectDb, sql: &str) -> i64 {
    let res = db.query(sql).expect("query ok");
    assert_eq!(res.rows.len(), 1, "expected 1 row for `{sql}`, got {:?}", res.rows);
    res.rows[0][0].as_i64().expect("integer cell")
}

fn assert_span_value_everywhere(
    db: &TrajectDb,
    tid: TraceId,
    sid: SpanId,
    expected_output: &str,
    expected_status: SpanStatus,
    ctx: &str,
) {
    let sid_hex = sid.to_hex();
    let tid_hex = tid.to_hex();
    let sql_out = single_string_cell(
        db,
        &format!("SELECT output_text FROM spans WHERE span_id = '{sid_hex}'"),
    );
    assert_eq!(sql_out, expected_output, "{ctx}: SQL SELECT output_text mismatch");

    let sql_status = single_string_cell(
        db,
        &format!("SELECT status FROM spans WHERE span_id = '{sid_hex}'"),
    );
    assert_eq!(
        sql_status,
        expected_status.as_str(),
        "{ctx}: SQL SELECT status mismatch"
    );

    let cnt_new = single_i64_cell(
        db,
        &format!(
            "SELECT count() FROM spans WHERE trace_id = '{tid_hex}' AND output_text = '{expected_output}'"
        ),
    );
    assert_eq!(cnt_new, 1, "{ctx}: LWW count() for winning value must be 1");

    let trace_spans = db.get_trace_spans_hydrated(&tid).expect("get_trace_spans_hydrated ok");
    let matched: Vec<&Span> = trace_spans.iter().filter(|s| s.span_id == sid).collect();
    assert_eq!(matched.len(), 1, "{ctx}: get_trace_spans_hydrated must return 1 deduplicated copy");
    assert_eq!(
        matched[0].output_text, expected_output,
        "{ctx}: trace output_text mismatch"
    );
    assert_eq!(
        matched[0].status, expected_status,
        "{ctx}: trace status mismatch"
    );
}

#[test]
fn local_vacuum_multi_segment_partial_merge_preserves_newer_unversioned_span() {
    let tmp = DirGuard::new("local_vacuum_9seg");
    let db_dir = tmp.0.join("db");
    let base_ns = 1_750_000_000_000_000_000u64;
    let tid = TraceId::new_random();
    let target_sid = SpanId::new_random();

    let db = TrajectDb::open(local_db_cfg(&db_dir)).expect("open db");

    // Flush 9 segments: segment #1 carries the initial unversioned copy of `target_sid`,
    // segments #2..#8 carry filler spans, and segment #9 carries the updated unversioned copy.
    let mut old_sp = plain_span(
        tid,
        target_sid,
        base_ns,
        "span_v_old",
        SpanStatus::Unset,
        "old_value",
    );
    old_sp.model = "old_model_v1".into();
    old_sp.input_tokens = 11;
    db.ingest_spans(vec![old_sp])
    .unwrap();
    db.flush().unwrap();

    for i in 2..=8u64 {
        db.ingest_spans(vec![plain_span(
            TraceId::new_random(),
            SpanId::new_random(),
            base_ns + i * 1_000,
            &format!("filler_{i}"),
            SpanStatus::Ok,
            &format!("shared_filler_token_{i}"),
        )])
        .unwrap();
        db.flush().unwrap();
    }

    let mut new_sp = plain_span(
        tid,
        target_sid,
        base_ns + 9_000,
        "span_v_new",
        SpanStatus::Ok,
        "new_value",
    );
    new_sp.model = "new_model_v2".into();
    new_sp.input_tokens = 777;
    db.ingest_spans(vec![new_sp])
    .unwrap();
    db.flush().unwrap();

    // Measure actual on-disk `.tidx` sizes of the 9 segments and set a thread-local `.tidx`
    // budget that fits segments #1..#8 into batch 1 while leaving segment #9 uncompacted.
    let segs_dir = db_dir.join("segments");
    let mut tidx_sizes: Vec<(u64, u64)> = Vec::new();
    for entry in fs::read_dir(&segs_dir).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().and_then(|e| e.to_str()) == Some("tseg") {
            let fname = p.file_name().unwrap().to_str().unwrap();
            let id: u64 = fname
                .trim_start_matches("seg_")
                .trim_end_matches(".tseg")
                .parse()
                .unwrap();
            let sz = fs::metadata(tidx_path_for_segment(&p))
                .map(|m| m.len())
                .unwrap_or(0);
            tidx_sizes.push((id, sz));
        }
    }
    tidx_sizes.sort_by_key(|&(id, _)| id);
    assert_eq!(tidx_sizes.len(), 9, "expected 9 flushed segments");
    let sum_1_to_8: u64 = tidx_sizes[..8].iter().map(|&(_, sz)| sz).sum();
    let sz_9 = tidx_sizes[8].1;
    assert!(sum_1_to_8 > 0 && sz_9 > 0, "segments must have non-empty .tidx sidecars");

    // `tidx_batch_budget = (cap / 4) * 3`; choose `cap` so `sum_1_to_8 <= budget < sum_1_to_8 + sz_9`.
    let target_budget = sum_1_to_8 + (sz_9 / 2).max(1);
    assert!(
        target_budget < sum_1_to_8 + sz_9,
        "target_budget must split segment #9 out of batch 1"
    );
    let cap = (target_budget.saturating_mul(4) / 3).saturating_add(4);
    let actual_budget = (cap / 4).saturating_mul(3);
    assert!(
        actual_budget >= sum_1_to_8 && actual_budget < sum_1_to_8 + sz_9,
        "budget {actual_budget} must satisfy {sum_1_to_8} <= budget < {}",
        sum_1_to_8 + sz_9
    );

    {
        let _guard = override_max_tidx_file_bytes_for_test(cap);
        db.query("VACUUM").expect("first partial VACUUM");
    }

    // After first VACUUM, segments #1..#8 were rewritten to a new segment with a HIGHER
    // `segment_id` than segment #9, while segment #9 remains uncompacted with a higher `max_lsn`.
    let seg_count_after_first = fs::read_dir(&segs_dir)
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .ok()
                .and_then(|d| d.path().extension().and_then(|x| x.to_str()).map(|s| s == "tseg"))
                .unwrap_or(false)
        })
        .count();
    assert_eq!(
        seg_count_after_first, 2,
        "first VACUUM must compact segments #1..#8 into 1 segment while leaving segment #9 separate"
    );

    assert_span_value_everywhere(
        &db,
        tid,
        target_sid,
        "new_value",
        SpanStatus::Ok,
        "after first partial VACUUM",
    );
    assert_eq!(
        single_i64_cell(
            &db,
            &format!(
                "SELECT count() FROM spans WHERE trace_id = '{}' AND output_text = 'old_value'",
                tid.to_hex()
            )
        ),
        0,
        "superseded old_value must not appear after first partial VACUUM"
    );
    assert_eq!(
        single_i64_cell(
            &db,
            &format!(
                "SELECT sum(input_tokens) FROM spans WHERE trace_id = '{}'",
                tid.to_hex()
            )
        ),
        777,
        "vectorized LWW sum(input_tokens) must reflect newer uncompacted segment after partial VACUUM"
    );

    let assert_search_rollup_and_mv = |conn: &TrajectDb, tag: &str| {
        // 1. Full-text search: "new" hits target_sid; "old" does NOT.
        let new_hits = conn.search_fulltext("new", 10).expect("search new");
        assert!(
            new_hits.iter().any(|h| h.doc_ref.span_id == target_sid),
            "[{tag}] fulltext search for `new` must return target_sid (hits={:?})",
            new_hits.iter().map(|h| h.doc_ref.span_id.to_hex()).collect::<Vec<_>>()
        );
        let old_hits = conn.search_fulltext("old", 10).expect("search old");
        assert!(
            !old_hits.iter().any(|h| h.doc_ref.span_id == target_sid),
            "[{tag}] fulltext search for `old` must not return target_sid (hits={:?})",
            old_hits.iter().map(|h| h.doc_ref.span_id.to_hex()).collect::<Vec<_>>()
        );

        // 2. Rollup view grouped by model: sees new_model_v2 (count=1) and NOT old_model_v1.
        let rv_name = format!("rv_check_{tag}");
        conn.query(&format!(
            "CREATE ROLLUP VIEW {rv_name} BUCKET 60s GROUP BY model METRICS COUNT"
        ))
        .expect("create rollup view");
        let rv_res = conn
            .query(&format!("SELECT * FROM rollup('{rv_name}')"))
            .expect("query rollup view");
        let model_col = rv_res
            .columns
            .iter()
            .position(|c| c == "model")
            .expect("rollup model col");
        let count_col = rv_res
            .columns
            .iter()
            .position(|c| c == "count" || c == "span_count" || c.contains("count"))
            .expect("rollup count col");
        let has_new_model = rv_res.rows.iter().any(|r| {
            r.get(model_col).and_then(|v| v.as_str()) == Some("new_model_v2")
                && r.get(count_col).and_then(|v| v.as_i64()) == Some(1)
        });
        let has_old_model = rv_res.rows.iter().any(|r| {
            r.get(model_col).and_then(|v| v.as_str()) == Some("old_model_v1")
        });
        assert!(
            has_new_model,
            "[{tag}] rollup must show new_model_v2 with count=1 (rows={:?})",
            rv_res.rows
        );
        assert!(
            !has_old_model,
            "[{tag}] rollup must not show superseded old_model_v1 (rows={:?})",
            rv_res.rows
        );

        // 3. New materialized view on spans sees new_value / new_model_v2 / 777.
        let mv_name = format!("mv_check_{tag}");
        conn.query(&format!(
            "CREATE MATERIALIZED VIEW {mv_name} AS SELECT output_text, model, input_tokens FROM spans WHERE trace_id = '{}'",
            tid.to_hex()
        ))
        .expect("create materialized view");
        let mv_res = conn
            .query(&format!(
                "SELECT output_text, model, input_tokens FROM {mv_name}"
            ))
            .expect("query materialized view");
        assert_eq!(mv_res.rows.len(), 1, "[{tag}] MV expected 1 row, got {:?}", mv_res.rows);
        assert_eq!(mv_res.rows[0][0].as_str(), Some("new_value"));
        assert_eq!(mv_res.rows[0][1].as_str(), Some("new_model_v2"));
        assert_eq!(mv_res.rows[0][2].as_i64(), Some(777));
    };

    assert_search_rollup_and_mv(&db, "after_first_vacuum");

    // Second VACUUM merges the rewritten older batch with segment #9: newer copy MUST win!
    db.query("VACUUM").expect("second full VACUUM");
    assert_span_value_everywhere(
        &db,
        tid,
        target_sid,
        "new_value",
        SpanStatus::Ok,
        "after second VACUUM",
    );
    assert_search_rollup_and_mv(&db, "after_second_vacuum");

    // Reopen from disk and verify newer copy still survives across SQL, search, rollup, and MV!
    drop(db);
    let reopened = TrajectDb::open(local_db_cfg(&db_dir)).expect("reopen db");
    assert_span_value_everywhere(
        &reopened,
        tid,
        target_sid,
        "new_value",
        SpanStatus::Ok,
        "after reopen",
    );
    assert_search_rollup_and_mv(&reopened, "after_reopen");
}

#[test]
fn local_vacuum_and_optimize_respect_skipped_barrier_segment() {
    let tmp = DirGuard::new("local_barrier");
    let db_dir = tmp.0.join("db");
    let base_ns = 1_750_100_000_000_000_000u64;
    let tid = TraceId::new_random();
    let target_sid = SpanId::new_random();

    let db = TrajectDb::open(local_db_cfg(&db_dir)).expect("open db");

    // Seg 1 (small): old copy of `target_sid`
    db.ingest_spans(vec![plain_span(
        tid,
        target_sid,
        base_ns,
        "barrier_old",
        SpanStatus::Unset,
        "old_before_barrier",
    )])
    .unwrap();
    db.flush().unwrap();

    // Seg 2 (larger `.tidx` barrier): updated copy of `target_sid` plus many unique tokens so its
    // `.tidx` sidecar is strictly larger than Seg 1 and Seg 3.
    let mut barrier_batch = vec![plain_span(
        tid,
        target_sid,
        base_ns + 2_000,
        "barrier_new",
        SpanStatus::Ok,
        "new_in_barrier",
    )];
    for i in 0..120u64 {
        barrier_batch.push(plain_span(
            TraceId::new_random(),
            SpanId::new_random(),
            base_ns + 3_000 + i,
            &format!("barrier_item_{i}"),
            SpanStatus::Ok,
            &format!("unique_barrier_lexeme_{i:04}_alpha_{}_beta", i * 17),
        ));
    }
    db.ingest_spans(barrier_batch).unwrap();
    db.flush().unwrap();

    // Seg 3 (small): unrelated filler
    db.ingest_spans(vec![plain_span(
        TraceId::new_random(),
        SpanId::new_random(),
        base_ns + 50_000,
        "after_barrier",
        SpanStatus::Ok,
        "trailing_filler",
    )])
    .unwrap();
    db.flush().unwrap();

    let segs_dir = db_dir.join("segments");
    let mut tidx_sizes: Vec<(u64, u64)> = Vec::new();
    for entry in fs::read_dir(&segs_dir).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().and_then(|e| e.to_str()) == Some("tseg") {
            let id: u64 = p
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .trim_start_matches("seg_")
                .trim_end_matches(".tseg")
                .parse()
                .unwrap();
            let sz = fs::metadata(tidx_path_for_segment(&p))
                .map(|m| m.len())
                .unwrap_or(0);
            tidx_sizes.push((id, sz));
        }
    }
    tidx_sizes.sort_by_key(|&(id, _)| id);
    assert_eq!(tidx_sizes.len(), 3);
    let (sz1, sz2, sz3) = (tidx_sizes[0].1, tidx_sizes[1].1, tidx_sizes[2].1);
    assert!(
        sz2 > sz1 + sz3,
        "middle barrier segment .tidx ({sz2}) must exceed sz1+sz3 ({}+{})",
        sz1,
        sz3
    );

    // Choose a thread-local cap where Seg 1 and Seg 3 are eligible (`< budget`), while Seg 2 is
    // skipped (`>= budget`). VACUUM MUST NOT merge Seg 1 and Seg 3 across skipped Seg 2!
    let target_budget = sz1 + sz3 + ((sz2 - (sz1 + sz3)) / 2).max(1);
    let cap = (target_budget.saturating_mul(4) / 3).saturating_add(4);
    let actual_budget = (cap / 4).saturating_mul(3);
    assert!(sz1 < actual_budget && sz3 < actual_budget && sz2 >= actual_budget);

    {
        let _guard = override_max_tidx_file_bytes_for_test(cap);
        db.query("VACUUM").expect("VACUUM with middle barrier");
    }

    let seg_count_after_vacuum = fs::read_dir(&segs_dir)
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .ok()
                .and_then(|d| d.path().extension().and_then(|x| x.to_str()).map(|s| s == "tseg"))
                .unwrap_or(false)
        })
        .count();
    assert_eq!(
        seg_count_after_vacuum, 3,
        "VACUUM must not merge Seg 1 and Seg 3 across skipped middle barrier Seg 2"
    );
    assert_span_value_everywhere(
        &db,
        tid,
        target_sid,
        "new_in_barrier",
        SpanStatus::Ok,
        "after VACUUM with middle barrier",
    );

    // Update the span again in a later segment, pin earlier segments via a branch, and verify
    // both VACUUM and OPTIMIZE TABLE spans FINAL preserve the newest update.
    db.query("CREATE BRANCH snapshot_pin").expect("create branch");
    db.ingest_spans(vec![plain_span(
        tid,
        target_sid,
        base_ns + 100_000,
        "post_branch_new",
        SpanStatus::Ok,
        "newest_post_branch",
    )])
    .unwrap();
    db.flush().unwrap();
    db.ingest_spans(vec![plain_span(
        TraceId::new_random(),
        SpanId::new_random(),
        base_ns + 101_000,
        "post_branch_filler",
        SpanStatus::Ok,
        "post_branch_filler_out",
    )])
    .unwrap();
    db.flush().unwrap();

    db.query("VACUUM").expect("VACUUM with pinned branch");
    assert_span_value_everywhere(
        &db,
        tid,
        target_sid,
        "newest_post_branch",
        SpanStatus::Ok,
        "after VACUUM with pinned branch",
    );

    db.query("DROP BRANCH snapshot_pin").expect("drop branch");
    db.query("OPTIMIZE TABLE spans FINAL").expect("OPTIMIZE FINAL");
    assert_span_value_everywhere(
        &db,
        tid,
        target_sid,
        "newest_post_branch",
        SpanStatus::Ok,
        "after OPTIMIZE TABLE spans FINAL",
    );

    // Also verify directly on `ColumnarStore` that a pinned middle segment breaks the batch and
    // prevents merging seg 1 + seg 3 across seg 2.
    let raw_dir = tmp.0.join("raw_store");
    let mut store = ColumnarStore::open(&raw_dir).unwrap();
    let s1_id = store
        .flush_spans(
            &[plain_span(tid, target_sid, base_ns, "old", SpanStatus::Unset, "old")],
            1,
            1,
        )
        .unwrap()
        .zonemap
        .segment_id;
    let s2_id = store
        .flush_spans(
            &[plain_span(tid, target_sid, base_ns + 10, "new", SpanStatus::Ok, "new")],
            2,
            2,
        )
        .unwrap()
        .zonemap
        .segment_id;
    let _s3_id = store
        .flush_spans(
            &[plain_span(
                TraceId::new_random(),
                SpanId::new_random(),
                base_ns + 20,
                "f",
                SpanStatus::Ok,
                "f",
            )],
            3,
            3,
        )
        .unwrap()
        .zonemap
        .segment_id;
    let compacted = trajectdb::storage::compactor::compact_local_unpinned_segments(
        &mut store,
        None,
        |id| id == s2_id,
    )
    .unwrap();
    assert_eq!(
        compacted, 0,
        "unpinned compaction must not merge Seg {s1_id} and Seg 3 across pinned Seg {s2_id}"
    );
    assert_eq!(store.segments.len(), 3);
}

#[test]
fn s3_compactor_preserves_newer_unversioned_span_across_batches_and_buckets() {
    let tmp = DirGuard::new("s3_compactor_17segs");
    let obj_dir = tmp.0.join("obj");
    let scratch_dir = tmp.0.join("scratch");
    fs::create_dir_all(&obj_dir).unwrap();
    fs::create_dir_all(&scratch_dir).unwrap();

    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    let prefix = "trajectdb/compact_order_17";
    let hour_ns = 3_600_000_000_000u64;
    let base_ns = 1_750_200_000_000_000_000u64;

    let tid = TraceId::new_random();
    let sid = SpanId::new_random();

    {
        let writer = TrajectDb::open(object_store_db_cfg(
            &tmp.0.join("writer"),
            store.clone(),
            prefix,
        ))
        .unwrap();

        // Seg 1 (hour 2): older unversioned copy of span A
        writer
            .ingest_spans(vec![plain_span(
                tid,
                sid,
                base_ns + 2 * hour_ns,
                "span_a",
                SpanStatus::Unset,
                "old",
            )])
            .unwrap();
        writer.flush().unwrap();

        // Seg 2..16 (hour 2): filler segments
        for seg_idx in 2..=16u64 {
            writer
                .ingest_spans(vec![plain_span(
                    TraceId::new_random(),
                    SpanId::new_random(),
                    base_ns + 2 * hour_ns + seg_idx * 10,
                    &format!("filler_{seg_idx}"),
                    SpanStatus::Ok,
                    &format!("f_{seg_idx}"),
                )])
                .unwrap();
            writer.flush().unwrap();
        }

        // Seg 17 (hour 0 -- earlier min_start_ns than seg 1..16): newer unversioned copy of span A
        writer
            .ingest_spans(vec![plain_span(
                tid,
                sid,
                base_ns,
                "span_a",
                SpanStatus::Ok,
                "new",
            )])
            .unwrap();
        writer.flush().unwrap();
    }

    let compactor =
        StatelessCompactor::new("worker-order-17", store.clone(), prefix, &scratch_dir, None)
            .unwrap();

    // Round 1: compact 16 older segments into a new higher segment_id while keeping max_lsn < seg 17.
    let rep1 = compactor.compact_once(16, 100_000).unwrap();
    assert!(rep1.committed);
    assert_eq!(rep1.input_segments, 16);

    let db1 = TrajectDb::open(object_store_db_cfg(
        &tmp.0.join("db_after_r1"),
        store.clone(),
        prefix,
    ))
    .unwrap();
    assert_span_value_everywhere(&db1, tid, sid, "new", SpanStatus::Ok, "after S3 round 1");

    // Round 2: merge the compacted older batch with seg 17; "new" MUST still win!
    let rep2 = compactor.compact_once(16, 100_000).unwrap();
    assert!(rep2.committed);
    assert_eq!(rep2.input_segments, 2);

    // Verify both live manifest refresh on the open reader AND a fresh reopen!
    db1.refresh_object_store_manifest().expect("refresh manifest after round 2");
    assert_span_value_everywhere(&db1, tid, sid, "new", SpanStatus::Ok, "after live refresh round 2");
    drop(db1);

    let db2 = TrajectDb::open(object_store_db_cfg(
        &tmp.0.join("db_after_r2"),
        store.clone(),
        prefix,
    ))
    .unwrap();
    assert_span_value_everywhere(&db2, tid, sid, "new", SpanStatus::Ok, "after S3 round 2 reopen");

    // Verify only 1 compacted segment remains in manifest.
    let catalog = ManifestCatalog::new(store.clone(), prefix);
    let latest = catalog.load_latest().unwrap().expect("latest manifest");
    assert_eq!(latest.all_segments(store.as_ref()).unwrap().len(), 1);
}

#[test]
fn s3_compactor_never_merges_across_large_barrier_or_interleaved_segment() {
    let tmp = DirGuard::new("s3_compactor_barrier");
    let obj_dir = tmp.0.join("obj");
    let scratch_dir = tmp.0.join("scratch");
    fs::create_dir_all(&obj_dir).unwrap();
    fs::create_dir_all(&scratch_dir).unwrap();

    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    let base_ns = 1_750_300_000_000_000_000u64;
    let hour_ns = 3_600_000_000_000u64;

    // Part A: Large segment above `target_segment_rows` acts as a write-order barrier.
    {
        let prefix = "trajectdb/compact_large_barrier";
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();

        {
            let writer = TrajectDb::open(object_store_db_cfg(
                &tmp.0.join("writer_large"),
                store.clone(),
                prefix,
            ))
            .unwrap();

            // Seg 1 (2 rows): old copy of span A
            writer
                .ingest_spans(vec![
                    plain_span(tid, sid, base_ns, "a", SpanStatus::Unset, "old_before_large"),
                    plain_span(TraceId::new_random(), SpanId::new_random(), base_ns + 1, "f1", SpanStatus::Ok, "f1"),
                ])
                .unwrap();
            writer.flush().unwrap();

            // Seg 2 (2 rows): small filler
            writer
                .ingest_spans(vec![
                    plain_span(TraceId::new_random(), SpanId::new_random(), base_ns + 2, "f2", SpanStatus::Ok, "f2"),
                    plain_span(TraceId::new_random(), SpanId::new_random(), base_ns + 3, "f3", SpanStatus::Ok, "f3"),
                ])
                .unwrap();
            writer.flush().unwrap();

            // Seg 3 (5 rows >= target_segment_rows=4 -> skipped barrier): newer copy of span A
            let mut large_batch = vec![plain_span(
                tid,
                sid,
                base_ns + 4,
                "a",
                SpanStatus::Ok,
                "new_in_large",
            )];
            for i in 0..4u64 {
                large_batch.push(plain_span(
                    TraceId::new_random(),
                    SpanId::new_random(),
                    base_ns + 10 + i,
                    &format!("lg_{i}"),
                    SpanStatus::Ok,
                    &format!("lg_{i}"),
                ));
            }
            writer.ingest_spans(large_batch).unwrap();
            writer.flush().unwrap();

            // Seg 4 (2 rows): small trailing segment
            writer
                .ingest_spans(vec![
                    plain_span(TraceId::new_random(), SpanId::new_random(), base_ns + 20, "f4", SpanStatus::Ok, "f4"),
                    plain_span(TraceId::new_random(), SpanId::new_random(), base_ns + 21, "f5", SpanStatus::Ok, "f5"),
                ])
                .unwrap();
            writer.flush().unwrap();
        }

        let mut compactor =
            StatelessCompactor::new("worker-large-barrier", store.clone(), prefix, &scratch_dir, None)
                .unwrap();
        compactor.target_segment_rows = 4;

        // Round 1 compacts ONLY [Seg 1, Seg 2] (max_lsn < Seg 3's max_lsn).
        let rep1 = compactor.compact_once(16, 100_000).unwrap();
        assert!(rep1.committed);
        assert_eq!(rep1.input_segments, 2);

        let db = TrajectDb::open(object_store_db_cfg(
            &tmp.0.join("db_large_barrier"),
            store.clone(),
            prefix,
        ))
        .unwrap();
        assert_span_value_everywhere(&db, tid, sid, "new_in_large", SpanStatus::Ok, "after round 1");

        // Round 2 MUST NOT bridge the compacted prefix with Seg 4 across large Seg 3!
        let rep2 = compactor.compact_once(16, 100_000).unwrap();
        assert!(
            !rep2.committed,
            "compactor must not merge segments across an intervening oversized segment"
        );
        assert_span_value_everywhere(&db, tid, sid, "new_in_large", SpanStatus::Ok, "after round 2");
    }

    // Part B: Interleaved time buckets (Seg 1 in hour 0, Seg 2 in hour 2, Seg 3 in hour 0) must
    // NEVER merge [Seg 1, Seg 3] while skipping Seg 2.
    {
        let prefix = "trajectdb/compact_interleaved_buckets";
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();

        {
            let writer = TrajectDb::open(object_store_db_cfg(
                &tmp.0.join("writer_interleaved"),
                store.clone(),
                prefix,
            ))
            .unwrap();
            writer
                .ingest_spans(vec![plain_span(
                    tid,
                    sid,
                    base_ns,
                    "b",
                    SpanStatus::Unset,
                    "old_h0",
                )])
                .unwrap();
            writer.flush().unwrap();
            writer
                .ingest_spans(vec![plain_span(
                    tid,
                    sid,
                    base_ns + 2 * hour_ns,
                    "b",
                    SpanStatus::Ok,
                    "new_h2",
                )])
                .unwrap();
            writer.flush().unwrap();
            writer
                .ingest_spans(vec![plain_span(
                    TraceId::new_random(),
                    SpanId::new_random(),
                    base_ns + 50,
                    "f_h0",
                    SpanStatus::Ok,
                    "f_h0",
                )])
                .unwrap();
            writer.flush().unwrap();
        }

        let compactor = StatelessCompactor::new(
            "worker-interleaved",
            store.clone(),
            prefix,
            &scratch_dir,
            None,
        )
        .unwrap();
        let rep = compactor.compact_once(16, 100_000).unwrap();
        assert!(rep.committed);
        assert_eq!(
            rep.input_segments, 3,
            "must compact all 3 contiguous write-order segments rather than bridging Seg 1 + Seg 3 across Seg 2"
        );

        let db = TrajectDb::open(object_store_db_cfg(
            &tmp.0.join("db_interleaved"),
            store.clone(),
            prefix,
        ))
        .unwrap();
        assert_span_value_everywhere(&db, tid, sid, "new_h2", SpanStatus::Ok, "after interleaved merge");
    }
}

#[test]
fn s3_compactor_same_segment_two_unversioned_copies_keeps_later_row() {
    let tmp = DirGuard::new("s3_same_seg_dup");
    let obj_dir = tmp.0.join("obj");
    let scratch_dir = tmp.0.join("scratch");
    fs::create_dir_all(&obj_dir).unwrap();
    fs::create_dir_all(&scratch_dir).unwrap();

    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    let prefix = "trajectdb/same_seg_dup";
    let base_ns = 1_750_400_000_000_000_000u64;

    let tid = TraceId::new_random();
    let sid = SpanId::new_random();

    {
        let writer = TrajectDb::open(object_store_db_cfg(
            &tmp.0.join("writer_same_seg"),
            store.clone(),
            prefix,
        ))
        .unwrap();

        // Two unversioned copies of span S flushed into ONE segment: UNSET first, OK + "done" second.
        let copy1 = plain_span(tid, sid, base_ns, "task", SpanStatus::Unset, "");
        let copy2 = plain_span(tid, sid, base_ns, "task", SpanStatus::Ok, "done");
        writer.ingest_spans(vec![copy1, copy2]).unwrap();
        writer.flush().unwrap();

        // Second segment with an unrelated filler span.
        writer
            .ingest_spans(vec![plain_span(
                TraceId::new_random(),
                SpanId::new_random(),
                base_ns + 100,
                "other",
                SpanStatus::Ok,
                "other_out",
            )])
            .unwrap();
        writer.flush().unwrap();
    }

    let compactor =
        StatelessCompactor::new("worker-same-seg", store.clone(), prefix, &scratch_dir, None)
            .unwrap();
    let rep = compactor.compact_once(16, 100_000).unwrap();
    assert!(rep.committed);
    assert_eq!(rep.input_segments, 2);
    assert_eq!(rep.compacted_rows, 2, "must deduplicate same-segment copies down to 1 + 1 filler");

    let db = TrajectDb::open(object_store_db_cfg(
        &tmp.0.join("db_same_seg"),
        store.clone(),
        prefix,
    ))
    .unwrap();
    assert_span_value_everywhere(&db, tid, sid, "done", SpanStatus::Ok, "same-segment copies");
}

fn make_unversioned_partial_pair(tid: TraceId, sid: SpanId, start_ns: u64) -> (Span, Span) {
    let tid_hex = tid.to_hex();
    let sid_hex = sid.to_hex();
    let p1_json = json::parse(&format!(
        r#"{{
            "trace_id": "{tid_hex}",
            "span_id": "{sid_hex}",
            "name": "llm_generate",
            "model": "gpt-4o",
            "user_id": "user_42",
            "input": [{{"role": "user", "content": "explain compaction"}}],
            "start_ns": {start_ns},
            "attributes": {{"project_id": "proj_partial"}}
        }}"#
    ))
    .unwrap();
    let p2_json = json::parse(&format!(
        r#"{{
            "trace_id": "{tid_hex}",
            "span_id": "{sid_hex}",
            "status": "OK",
            "output_text": "answer",
            "attributes": {{"project_id": "proj_partial"}}
        }}"#
    ))
    .unwrap();
    let part1 = Span::from_json(&p1_json).unwrap();
    let part2 = Span::from_json(&p2_json).unwrap();
    assert!(!part1.has_lww_attrs(), "part1 must be unversioned");
    assert!(!part2.has_lww_attrs(), "part2 must be unversioned");
    assert!(part1.has_incomplete_partial_mask());
    assert!(part2.has_incomplete_partial_mask());
    (part1, part2)
}

fn assert_merged_partial_fields(
    db: &TrajectDb,
    tid: TraceId,
    sid: SpanId,
    expected_start_ns: u64,
    ctx: &str,
) {
    let sid_hex = sid.to_hex();
    let res = db
        .query(&format!(
            "SELECT name, model, user_id, start_ns, status, output_text FROM spans WHERE span_id = '{sid_hex}'"
        ))
        .expect("SQL partial verify");
    assert_eq!(res.rows.len(), 1, "{ctx}: expected 1 merged row, got {:?}", res.rows);
    let row = &res.rows[0];
    assert_eq!(row[0], JsonValue::String("llm_generate".into()), "{ctx}: name");
    assert_eq!(row[1], JsonValue::String("gpt-4o".into()), "{ctx}: model");
    assert_eq!(row[2], JsonValue::String("user_42".into()), "{ctx}: user_id");
    assert_eq!(
        row[3].as_u64(),
        Some(expected_start_ns),
        "{ctx}: start_ns"
    );
    assert_eq!(row[4], JsonValue::String("OK".into()), "{ctx}: status");
    assert_eq!(row[5], JsonValue::String("answer".into()), "{ctx}: output_text");

    let trace = db.get_trace_spans_hydrated(&tid).expect("get_trace_spans_hydrated partial");
    let sp = trace
        .iter()
        .find(|s| s.span_id == sid)
        .expect("merged span in trace");
    assert_eq!(sp.name, "llm_generate", "{ctx}: trace name");
    assert_eq!(sp.model, "gpt-4o", "{ctx}: trace model");
    assert_eq!(sp.user_id, "user_42", "{ctx}: trace user_id");
    assert_eq!(sp.start_ns, expected_start_ns, "{ctx}: trace start_ns");
    assert_eq!(sp.status, SpanStatus::Ok, "{ctx}: trace status");
    assert_eq!(sp.output_text, "answer", "{ctx}: trace output_text");
    assert_eq!(sp.input_messages.len(), 1, "{ctx}: input messages preserved");
    assert_eq!(
        sp.input_messages[0].content, "explain compaction",
        "{ctx}: input content preserved"
    );
}

#[test]
fn s3_compactor_merges_unversioned_partial_span_updates_in_all_layouts() {
    let tmp = DirGuard::new("s3_partial_merge");
    let obj_dir = tmp.0.join("obj");
    let scratch_dir = tmp.0.join("scratch");
    fs::create_dir_all(&obj_dir).unwrap();
    fs::create_dir_all(&scratch_dir).unwrap();

    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    let start_ns = 1_750_500_000_000_000_000u64;

    // (a) Two segments: part 1 in seg 1, part 2 in seg 2.
    {
        let prefix = "trajectdb/partial_two_segs";
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let (part1, part2) = make_unversioned_partial_pair(tid, sid, start_ns);

        {
            let writer = TrajectDb::open(object_store_db_cfg(
                &tmp.0.join("writer_partial_a"),
                store.clone(),
                prefix,
            ))
            .unwrap();
            writer.ingest_spans(vec![part1]).unwrap();
            writer.flush().unwrap();
            writer.ingest_spans(vec![part2]).unwrap();
            writer.flush().unwrap();
        }

        let compactor =
            StatelessCompactor::new("worker-partial-a", store.clone(), prefix, &scratch_dir, None)
                .unwrap();
        let rep = compactor.compact_once(16, 100_000).unwrap();
        assert!(rep.committed);
        assert_eq!(rep.input_segments, 2);
        assert_eq!(rep.compacted_rows, 1);

        let db = TrajectDb::open(object_store_db_cfg(
            &tmp.0.join("db_partial_a"),
            store.clone(),
            prefix,
        ))
        .unwrap();
        assert_merged_partial_fields(&db, tid, sid, start_ns, "two-segment partial merge");
    }

    // (b) Both partial writes in ONE segment + unrelated filler in second segment.
    {
        let prefix = "trajectdb/partial_one_seg";
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let (part1, part2) = make_unversioned_partial_pair(tid, sid, start_ns);
        let unrelated_tid = TraceId::new_random();
        let unrelated_sid = SpanId::new_random();

        {
            let writer = TrajectDb::open(object_store_db_cfg(
                &tmp.0.join("writer_partial_b"),
                store.clone(),
                prefix,
            ))
            .unwrap();
            writer.ingest_spans(vec![part1, part2]).unwrap();
            writer.flush().unwrap();
            writer
                .ingest_spans(vec![plain_span(
                    unrelated_tid,
                    unrelated_sid,
                    start_ns + 50,
                    "unrelated_b",
                    SpanStatus::Ok,
                    "unrelated_b_out",
                )])
                .unwrap();
            writer.flush().unwrap();
        }

        let compactor =
            StatelessCompactor::new("worker-partial-b", store.clone(), prefix, &scratch_dir, None)
                .unwrap();
        let rep = compactor.compact_once(16, 100_000).unwrap();
        assert!(rep.committed);
        assert_eq!(rep.input_segments, 2);
        assert_eq!(rep.compacted_rows, 2);

        let db = TrajectDb::open(object_store_db_cfg(
            &tmp.0.join("db_partial_b"),
            store.clone(),
            prefix,
        ))
        .unwrap();
        assert_merged_partial_fields(&db, tid, sid, start_ns, "same-segment partial merge");
        assert_span_value_everywhere(
            &db,
            unrelated_tid,
            unrelated_sid,
            "unrelated_b_out",
            SpanStatus::Ok,
            "same-segment unrelated sibling",
        );
    }

    // (c1) Two partial segments alongside a third unrelated segment in the SAME compaction batch.
    {
        let prefix = "trajectdb/partial_three_segs_same_bucket";
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let recent_start_ns = trajectdb::model::ids::now_unix_nanos().saturating_sub(1_000_000);
        let (part1, part2) = make_unversioned_partial_pair(tid, sid, recent_start_ns);
        let unrelated_tid = TraceId::new_random();
        let unrelated_sid = SpanId::new_random();

        {
            let writer = TrajectDb::open(object_store_db_cfg(
                &tmp.0.join("writer_partial_c1"),
                store.clone(),
                prefix,
            ))
            .unwrap();
            writer.ingest_spans(vec![part1]).unwrap();
            writer.flush().unwrap();
            writer
                .ingest_spans(vec![plain_span(
                    unrelated_tid,
                    unrelated_sid,
                    recent_start_ns + 100,
                    "unrelated_c1",
                    SpanStatus::Ok,
                    "unrelated_c1_out",
                )])
                .unwrap();
            writer.flush().unwrap();
            writer.ingest_spans(vec![part2]).unwrap();
            writer.flush().unwrap();
        }

        let compactor =
            StatelessCompactor::new("worker-partial-c1", store.clone(), prefix, &scratch_dir, None)
                .unwrap();
        let rep = compactor.compact_once(16, 100_000).unwrap();
        assert!(rep.committed);
        assert_eq!(rep.input_segments, 3);
        assert_eq!(rep.compacted_rows, 2);

        let db = TrajectDb::open(object_store_db_cfg(
            &tmp.0.join("db_partial_c1"),
            store.clone(),
            prefix,
        ))
        .unwrap();
        assert_merged_partial_fields(&db, tid, sid, recent_start_ns, "three-segment same-batch partial merge");
        assert_span_value_everywhere(
            &db,
            unrelated_tid,
            unrelated_sid,
            "unrelated_c1_out",
            SpanStatus::Ok,
            "three-segment same-batch unrelated sibling",
        );
    }

    // (c2) Multi-round compaction when part 1 + unrelated share an older hour bucket and part 2
    // lands in a later bucket: round 1 preserves part 1's fields/mask and round 2 merges part 2.
    {
        let prefix = "trajectdb/partial_three_segs_two_rounds";
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let (part1, part2) = make_unversioned_partial_pair(tid, sid, start_ns);
        let unrelated_tid = TraceId::new_random();
        let unrelated_sid = SpanId::new_random();

        {
            let writer = TrajectDb::open(object_store_db_cfg(
                &tmp.0.join("writer_partial_c2"),
                store.clone(),
                prefix,
            ))
            .unwrap();
            writer.ingest_spans(vec![part1]).unwrap();
            writer.flush().unwrap();
            writer
                .ingest_spans(vec![plain_span(
                    unrelated_tid,
                    unrelated_sid,
                    start_ns + 100,
                    "unrelated_c2",
                    SpanStatus::Ok,
                    "unrelated_c2_out",
                )])
                .unwrap();
            writer.flush().unwrap();
            writer.ingest_spans(vec![part2]).unwrap();
            writer.flush().unwrap();
        }

        let compactor =
            StatelessCompactor::new("worker-partial-c2", store.clone(), prefix, &scratch_dir, None)
                .unwrap();
        let rep1 = compactor.compact_once(16, 100_000).unwrap();
        assert!(rep1.committed);
        assert_eq!(rep1.input_segments, 2);

        let db1 = TrajectDb::open(object_store_db_cfg(
            &tmp.0.join("db_partial_c2_r1"),
            store.clone(),
            prefix,
        ))
        .unwrap();
        assert_merged_partial_fields(&db1, tid, sid, start_ns, "two-round partial merge after round 1");
        drop(db1);

        let rep2 = compactor.compact_once(16, 100_000).unwrap();
        assert!(rep2.committed);
        assert_eq!(rep2.input_segments, 2);
        assert_eq!(rep2.compacted_rows, 2);

        let db2 = TrajectDb::open(object_store_db_cfg(
            &tmp.0.join("db_partial_c2_r2"),
            store.clone(),
            prefix,
        ))
        .unwrap();
        assert_merged_partial_fields(&db2, tid, sid, start_ns, "two-round partial merge after round 2");
        assert_span_value_everywhere(
            &db2,
            unrelated_tid,
            unrelated_sid,
            "unrelated_c2_out",
            SpanStatus::Ok,
            "two-round unrelated sibling",
        );
    }

    // (d) Segment with overflowed dynamic attribute index where `ATTR_PARTIAL_MASK` is NOT in the
    // shredded attribute directory must conservatively run partial-span merging too.
    {
        let prefix = "trajectdb/partial_attr_overflow";
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let (part1, part2) = make_unversioned_partial_pair(tid, sid, start_ns);
        // Two filler spans share > DEFAULT_MAX_DYNAMIC_PATHS (2048) keys (frequency 2), pushing
        // frequency-1 `ATTR_PARTIAL_MASK` out of the shredded directory into `shared_tail` so
        // `has_any_shredded_attr_key` returns `Ok(None)` and exercises the conservative fallback.
        let mut filler_a = plain_span(
            TraceId::new_random(),
            SpanId::new_random(),
            start_ns + 10,
            "overflow_a",
            SpanStatus::Ok,
            "overflow_a_out",
        );
        let mut filler_b = plain_span(
            TraceId::new_random(),
            SpanId::new_random(),
            start_ns + 20,
            "overflow_b",
            SpanStatus::Ok,
            "overflow_b_out",
        );
        for i in 0..2_100u32 {
            let k = format!("hot_k_{i:04}");
            filler_a.attributes.insert(k.clone(), JsonValue::Int(i as i64));
            filler_b.attributes.insert(k, JsonValue::Int(i as i64));
        }

        let writer = TrajectDb::open(object_store_db_cfg(
            &tmp.0.join("writer_partial_d"),
            store.clone(),
            prefix,
        ))
        .unwrap();
        writer.ingest_spans(vec![part1]).unwrap();
        writer.flush().unwrap();
        writer.ingest_spans(vec![filler_a, filler_b, part2]).unwrap();
        writer.flush().unwrap();

        // Confirm segment 2 actually overflowed the dynamic attribute index before compaction.
        let catalog = ManifestCatalog::new(store.clone(), prefix);
        let pre_segs = catalog
            .load_latest()
            .unwrap()
            .expect("pre-compact manifest")
            .all_segments(store.as_ref())
            .unwrap();
        assert_eq!(pre_segs.len(), 2);
        let seg2_opened = trajectdb::storage::columnar_seg::ColumnarSegment::open_remote(
            scratch_dir.join("verify_overflow_seg2.tseg"),
            pre_segs[1].object_key.clone(),
            pre_segs[1].file_size_bytes,
            store.clone(),
            None,
        )
        .unwrap();
        assert!(
            matches!(
                seg2_opened.has_any_shredded_attr_key(&[trajectdb::model::ids::ATTR_PARTIAL_MASK]),
                Ok(None)
            ),
            "segment 2 must return Ok(None) once dynamic paths exceed DEFAULT_MAX_DYNAMIC_PATHS"
        );

        let compactor =
            StatelessCompactor::new("worker-partial-d", store.clone(), prefix, &scratch_dir, None)
                .unwrap();
        let rep = compactor.compact_once(16, 100_000).unwrap();
        assert!(rep.committed);
        assert_eq!(rep.input_segments, 2);
        assert_eq!(rep.compacted_rows, 3);

        writer
            .refresh_object_store_manifest()
            .expect("live refresh after overflow partial compact");
        assert_merged_partial_fields(&writer, tid, sid, start_ns, "overflowed-attr partial merge live refresh");
        drop(writer);

        let db = TrajectDb::open(object_store_db_cfg(
            &tmp.0.join("db_partial_d"),
            store.clone(),
            prefix,
        ))
        .unwrap();
        assert_merged_partial_fields(&db, tid, sid, start_ns, "overflowed-attr partial merge reopen");
    }
}

#[test]
fn local_vacuum_reclaims_deletes_in_equal_max_lsn_group_preserving_order() {
    let tmp = DirGuard::new("equal_max_lsn_reclaim");

    // Part 1: Two output segments from a single VACUUM (> 131,072 merged rows), DELETE a row from
    // the first output segment, then VACUUM again: zero deleted rows may remain on disk.
    {
        let db_dir = tmp.0.join("part1_db");
        let base_ns = 1_750_500_000_000_000_000u64;
        let db = TrajectDb::open(local_db_cfg(&db_dir)).expect("open part1 db");

        let victim_tid = TraceId([0x01; 16]);
        let victim_sid = SpanId([0x01; 8]);
        let survivor_tid = TraceId([0x02; 16]);
        let survivor_sid = SpanId([0x02; 8]);

        let make_light_span = |tid: TraceId, sid: SpanId, ts: u64, name: &str| Span {
            trace_id: tid,
            span_id: sid,
            name: name.into(),
            start_ns: ts,
            end_ns: ts + 10,
            status: SpanStatus::Ok,
            ..Span::default()
        };

        let mut seg1_rows = Vec::with_capacity(65_540);
        seg1_rows.push(make_light_span(victim_tid, victim_sid, base_ns, "victim_row"));
        seg1_rows.push(make_light_span(
            survivor_tid,
            survivor_sid,
            base_ns + 1,
            "survivor_row",
        ));
        for i in 0..65_536u64 {
            let mut tb = [0u8; 16];
            tb[0] = 0x10;
            tb[8..16].copy_from_slice(&i.to_be_bytes());
            let mut sb = [0u8; 8];
            sb.copy_from_slice(&(i + 1).to_be_bytes());
            seg1_rows.push(make_light_span(
                TraceId(tb),
                SpanId(sb),
                base_ns + 100 + i,
                "filler",
            ));
        }
        db.ingest_spans(seg1_rows).unwrap();
        db.flush().unwrap();

        let mut seg2_rows = Vec::with_capacity(65_540);
        for i in 0..65_540u64 {
            let mut tb = [0u8; 16];
            tb[0] = 0x20;
            tb[8..16].copy_from_slice(&i.to_be_bytes());
            let mut sb = [0u8; 8];
            sb.copy_from_slice(&(i + 1).to_be_bytes());
            seg2_rows.push(make_light_span(
                TraceId(tb),
                SpanId(sb),
                base_ns + 100_000 + i,
                "filler",
            ));
        }
        db.ingest_spans(seg2_rows).unwrap();
        db.flush().unwrap();

        db.query("VACUUM").expect("first VACUUM producing two equal-max_lsn outputs");
        drop(db);

        let store_after_v1 =
            trajectdb::storage::columnar_seg::ColumnarStore::open(db_dir.join("segments")).unwrap();
        assert_eq!(
            store_after_v1.segments.len(),
            2,
            "first VACUUM must split >131,072 rows into 2 equal-max_lsn output segments"
        );
        assert_eq!(
            store_after_v1.segments[0].zonemap.max_lsn,
            store_after_v1.segments[1].zonemap.max_lsn,
            "both outputs from one VACUUM must share the same max_lsn"
        );
        let second_seg_id_before = store_after_v1.segments[1].zonemap.segment_id;
        drop(store_after_v1);

        let db = TrajectDb::open(local_db_cfg(&db_dir)).expect("reopen part1 db");
        db.query(&format!(
            "DELETE FROM spans WHERE trace_id = '{}'",
            victim_tid.to_hex()
        ))
        .expect("DELETE from first output segment");
        db.query("VACUUM").expect("second VACUUM reclaiming deleted rows");
        assert_eq!(
            single_i64_cell(
                &db,
                &format!(
                    "SELECT count() FROM spans WHERE trace_id = '{}'",
                    victim_tid.to_hex()
                )
            ),
            0,
            "erased victim trace must stay deleted"
        );
        assert_eq!(
            single_i64_cell(
                &db,
                &format!(
                    "SELECT count() FROM spans WHERE trace_id = '{}'",
                    survivor_tid.to_hex()
                )
            ),
            1,
            "survivor trace must remain readable"
        );
        drop(db);

        let store_after_v2 =
            trajectdb::storage::columnar_seg::ColumnarStore::open(db_dir.join("segments")).unwrap();
        let remaining_deleted: u64 = store_after_v2
            .segments
            .iter()
            .map(|s| s.deleted_row_count())
            .sum();
        assert_eq!(
            remaining_deleted, 0,
            "VACUUM must reclaim deleted rows from non-tail segments in an equal-max_lsn group"
        );
        assert!(
            store_after_v2
                .segments
                .iter()
                .any(|s| s.zonemap.segment_id == second_seg_id_before),
            "second equal-max_lsn file must keep its segment number when first file is rewritten alone (expected seg {second_seg_id_before} in {:?})",
            store_after_v2
                .segments
                .iter()
                .map(|s| s.zonemap.segment_id)
                .collect::<Vec<_>>()
        );
    }

    // Part 2: Two segments in an equal-max_lsn group where the first holds an older copy of span S
    // plus a deleted row and the second holds a newer copy of span S. VACUUM skips reclaiming the
    // first segment so span S still resolves to the newer copy (leaving the deleted row in place),
    // and a subsequent `OPTIMIZE TABLE spans FINAL` removes the deleted row while preserving the
    // newer copy.
    {
        let db_dir = tmp.0.join("part2_db");
        let segs_dir = db_dir.join("segments");
        fs::create_dir_all(&segs_dir).unwrap();
        let base_ns = 1_750_510_000_000_000_000u64;

        let shared_tid = TraceId::new_random();
        let shared_sid = SpanId::new_random();
        let victim_tid = TraceId::new_random();
        let victim_sid = SpanId::new_random();

        let mut seg1_spans = vec![
            plain_span(
                shared_tid,
                shared_sid,
                base_ns,
                "equal_grp_old",
                SpanStatus::Unset,
                "old_in_first_seg",
            ),
            plain_span(
                victim_tid,
                victim_sid,
                base_ns + 100,
                "victim_to_erase",
                SpanStatus::Ok,
                "erase_me_payload",
            ),
        ];
        for i in 0..120u64 {
            seg1_spans.push(plain_span(
                TraceId::new_random(),
                SpanId::new_random(),
                base_ns + 1_000 + i,
                &format!("pad_{i}"),
                SpanStatus::Ok,
                &format!("unique_reclaim_tok_{i:04}_omega_{}", i * 29),
            ));
        }
        let seg2_spans = vec![plain_span(
            shared_tid,
            shared_sid,
            base_ns + 500,
            "equal_grp_new",
            SpanStatus::Ok,
            "new_in_second_seg",
        )];

        let mut store = trajectdb::storage::columnar_seg::ColumnarStore::open(&segs_dir).unwrap();
        let s1_id = store.flush_spans(&seg1_spans, 10, 50).unwrap().zonemap.segment_id;
        let s2_id = store.flush_spans(&seg2_spans, 10, 50).unwrap().zonemap.segment_id;
        assert!(s1_id < s2_id);
        let sz1 = fs::metadata(tidx_path_for_segment(&store.segments[0].path))
            .unwrap()
            .len();
        let sz2 = fs::metadata(tidx_path_for_segment(&store.segments[1].path))
            .unwrap()
            .len();
        assert!(sz1 > sz2 * 2);
        drop(store);

        let db = TrajectDb::open(local_db_cfg(&db_dir)).expect("open part2 db");
        db.query(&format!(
            "DELETE FROM spans WHERE trace_id = '{}'",
            victim_tid.to_hex()
        ))
        .expect("DELETE victim from first segment");

        // Cap `.tidx` budget between sz2 and sz1 so seg1 skips batch merging and uses delete reclaim.
        let target_budget = sz2 + (sz1 - sz2) / 2;
        let cap = (target_budget.saturating_mul(4) / 3).saturating_add(4);
        {
            let _guard = override_max_tidx_file_bytes_for_test(cap);
            db.query("VACUUM").expect("VACUUM reclaim equal-max_lsn group");
        }

        // Part 2 writes segments directly through ColumnarStore (without Merkle payload blobs),
        // so verify inline span fields (`name` and `status`) across SQL SELECT and trace reads!
        assert_eq!(
            single_string_cell(
                &db,
                &format!(
                    "SELECT name FROM spans WHERE trace_id = '{}' AND span_id = '{}'",
                    shared_tid.to_hex(),
                    shared_sid.to_hex()
                )
            ),
            "equal_grp_new",
            "after equal-max_lsn delete reclaim: SQL SELECT must still pick the newer copy"
        );
        assert_eq!(
            single_string_cell(
                &db,
                &format!(
                    "SELECT status FROM spans WHERE trace_id = '{}' AND span_id = '{}'",
                    shared_tid.to_hex(),
                    shared_sid.to_hex()
                )
            ),
            "OK",
            "after equal-max_lsn delete reclaim: SQL SELECT status must still pick the newer copy"
        );
        let trace_spans = db.get_trace_spans_hydrated(&shared_tid).unwrap();
        let target = trace_spans
            .iter()
            .find(|sp| sp.span_id == shared_sid)
            .expect("shared span in trace read");
        assert_eq!(target.name, "equal_grp_new");
        assert_eq!(target.status, SpanStatus::Ok);
        assert_eq!(
            single_i64_cell(
                &db,
                &format!(
                    "SELECT count() FROM spans WHERE trace_id = '{}'",
                    victim_tid.to_hex()
                )
            ),
            0,
            "erased victim must be absent after reclaim"
        );
        drop(db);

        let store_after = trajectdb::storage::columnar_seg::ColumnarStore::open(&segs_dir).unwrap();
        let remaining_deleted: u64 = store_after
            .segments
            .iter()
            .map(|s| s.deleted_row_count())
            .sum();
        assert!(
            remaining_deleted > 0,
            "first file must keep its deleted rows during VACUUM when a later staying file in the same max_lsn group holds a living copy of the same span"
        );
        drop(store_after);

        // One FINAL then removes the remaining deleted rows and still shows the newer copy.
        let db = TrajectDb::open(local_db_cfg(&db_dir)).expect("reopen part2 db for FINAL");
        db.query("OPTIMIZE TABLE spans FINAL")
            .expect("FINAL removes remaining deleted rows");
        assert_eq!(
            single_string_cell(
                &db,
                &format!(
                    "SELECT name FROM spans WHERE trace_id = '{}' AND span_id = '{}'",
                    shared_tid.to_hex(),
                    shared_sid.to_hex()
                )
            ),
            "equal_grp_new",
            "after FINAL: SQL SELECT must still show the newer copy"
        );
        drop(db);

        let store_final = trajectdb::storage::columnar_seg::ColumnarStore::open(&segs_dir).unwrap();
        let final_deleted: u64 = store_final
            .segments
            .iter()
            .map(|s| s.deleted_row_count())
            .sum();
        assert_eq!(final_deleted, 0, "FINAL must remove all remaining deleted rows");
    }
}

#[test]
fn shard_export_orders_renumbered_segments_by_write_order() {
    let tmp = DirGuard::new("shard_export_write_order");
    let db_dir = tmp.0.join("db");
    let base_ns = 1_750_600_000_000_000_000u64;
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();

    let db = TrajectDb::open(local_db_cfg(&db_dir)).expect("open db");

    // Seg 1 (old copy) + Seg 2 (filler) + Seg 3 (large barrier with newer copy).
    db.ingest_spans(vec![plain_span(
        tid,
        sid,
        base_ns,
        "export_old",
        SpanStatus::Unset,
        "old_exported_copy",
    )])
    .unwrap();
    db.flush().unwrap();

    db.ingest_spans(vec![plain_span(
        TraceId::new_random(),
        SpanId::new_random(),
        base_ns + 1_000,
        "export_filler",
        SpanStatus::Ok,
        "filler_copy",
    )])
    .unwrap();
    db.flush().unwrap();

    let mut newer_seg = vec![plain_span(
        tid,
        sid,
        base_ns + 2_000,
        "export_new",
        SpanStatus::Ok,
        "new_exported_copy",
    )];
    for i in 0..120u64 {
        newer_seg.push(plain_span(
            TraceId::new_random(),
            SpanId::new_random(),
            base_ns + 3_000 + i,
            &format!("exp_pad_{i}"),
            SpanStatus::Ok,
            &format!("unique_export_lexeme_{i:04}_sigma_{}", i * 23),
        ));
    }
    db.ingest_spans(newer_seg).unwrap();
    db.flush().unwrap();

    let segs_dir = db_dir.join("segments");
    let mut tidx_sizes: Vec<(u64, u64)> = Vec::new();
    for entry in fs::read_dir(&segs_dir).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().and_then(|e| e.to_str()) == Some("tseg") {
            let id: u64 = p
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .trim_start_matches("seg_")
                .trim_end_matches(".tseg")
                .parse()
                .unwrap();
            let sz = fs::metadata(tidx_path_for_segment(&p))
                .map(|m| m.len())
                .unwrap_or(0);
            tidx_sizes.push((id, sz));
        }
    }
    tidx_sizes.sort_by_key(|&(id, _)| id);
    let (sz1, sz2, sz3) = (tidx_sizes[0].1, tidx_sizes[1].1, tidx_sizes[2].1);
    let target_budget = sz1 + sz2 + ((sz3 - (sz1 + sz2)) / 2).max(1);
    let cap = (target_budget.saturating_mul(4) / 3).saturating_add(4);
    {
        let _guard = override_max_tidx_file_bytes_for_test(cap);
        // Merges Seg 1 + Seg 2 into Seg 4 (higher segment_id than Seg 3, lower max_lsn than Seg 3).
        db.query("VACUUM").expect("VACUUM partial merge");
    }

    let exported = db
        .export_hydrated_spans_page_for("write-order-check", 0, 500)
        .expect("export spans");
    let copies: Vec<String> = exported
        .into_iter()
        .filter(|sp| sp.trace_id == tid && sp.span_id == sid)
        .map(|sp| sp.output_text)
        .collect();
    assert_eq!(
        copies,
        vec![
            "old_exported_copy".to_string(),
            "new_exported_copy".to_string()
        ],
        "shard export must emit older write-order copy before newer copy even after segment renumbering"
    );

    // Also verify the other two export capture paths: empty export_id (unpinned) and
    // pin_export_snapshot + export_pinned_spans_page_for_with_total.
    let unpinned_exported = db
        .export_hydrated_spans_page_for("", 0, 500)
        .expect("unpinned export spans");
    let unpinned_copies: Vec<String> = unpinned_exported
        .into_iter()
        .filter(|sp| sp.trace_id == tid && sp.span_id == sid)
        .map(|sp| sp.output_text)
        .collect();
    assert_eq!(
        unpinned_copies,
        vec![
            "old_exported_copy".to_string(),
            "new_exported_copy".to_string()
        ],
        "unpinned shard export must emit older write-order copy before newer copy"
    );

    let pinned_total = db
        .pin_export_snapshot("pinned-write-order-check")
        .expect("pin export snapshot");
    assert!(pinned_total >= 2);
    let (pinned_exported, _) = db
        .export_pinned_spans_page_for_with_total("pinned-write-order-check", 0, 500)
        .expect("pinned export spans");
    let pinned_copies: Vec<String> = pinned_exported
        .into_iter()
        .filter(|sp| sp.trace_id == tid && sp.span_id == sid)
        .map(|sp| sp.output_text)
        .collect();
    assert_eq!(
        pinned_copies,
        vec![
            "old_exported_copy".to_string(),
            "new_exported_copy".to_string()
        ],
        "pin_export_snapshot path must emit older write-order copy before newer copy"
    );
}

#[test]
fn local_sixteen_flushes_delete_vacuum_final_clears_lww_unreconciled() {
    let tmp = DirGuard::new("sixteen_flushes_final_lww");
    let db_dir = tmp.0.join("db");
    let base_ns = 1_750_800_000_000_000_000u64;
    let db = TrajectDb::open(local_db_cfg(&db_dir)).expect("open db");

    let dup_tid = TraceId([0xAA; 16]);
    let dup_sid = SpanId([0xBB; 8]);
    let make_light = |tid: TraceId, sid: SpanId, ts: u64, name: &str| Span {
        trace_id: tid,
        span_id: sid,
        name: name.into(),
        start_ns: ts,
        end_ns: ts + 10,
        status: SpanStatus::Ok,
        ..Span::default()
    };

    // 16 flushes of 33,000 spans, with a few spans sent twice across flushes so `lww_unreconciled`
    // is created and must be cleared by FINAL.
    let flushes = 16usize;
    let per_flush = 33_000usize;
    for f in 0..flushes {
        let mut batch = Vec::with_capacity(per_flush);
        for i in 0..per_flush {
            let g = (f * per_flush + i) as u64;
            if i == 0 && (f == 0 || f == 7 || f == 15) {
                batch.push(make_light(
                    dup_tid,
                    dup_sid,
                    base_ns + g,
                    &format!("dup_flush_{f}"),
                ));
                continue;
            }
            let mut tb = [0u8; 16];
            tb[0] = (f as u8) + 1;
            tb[8..16].copy_from_slice(&g.to_be_bytes());
            let mut sb = [0u8; 8];
            sb.copy_from_slice(&(g + 1).to_be_bytes());
            batch.push(make_light(TraceId(tb), SpanId(sb), base_ns + g, "s"));
        }
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();
    }

    assert!(
        db_dir.join("lww_unreconciled").exists(),
        "duplicate spans across flushes must create lww_unreconciled"
    );

    db.query("VACUUM").expect("VACUUM 1");
    db.query("VACUUM").expect("VACUUM 2");

    // Pick a trace residing in the second full file (sorted by write order) and delete it.
    let victim_tid = {
        let store =
            trajectdb::storage::columnar_seg::ColumnarStore::open(db_dir.join("segments")).unwrap();
        let mut ordered = store.segments.clone();
        ordered.sort_by_key(|s| (s.zonemap.max_lsn, s.zonemap.segment_id));
        let full_files: Vec<_> = ordered
            .iter()
            .filter(|s| s.zonemap.row_count >= 131_072)
            .collect();
        assert!(
            full_files.len() >= 2,
            "16x33k flushes after VACUUM must produce at least 2 full files (>= 131,072 rows), got {} (counts={:?})",
            full_files.len(),
            ordered.iter().map(|s| s.zonemap.row_count).collect::<Vec<_>>()
        );
        let second = full_files[1];
        let mut mask = trajectdb::storage::columnar_seg::ColMask::default();
        mask.add(trajectdb::storage::columnar_seg::ColMask::TRACE_ID);
        let proj = second.read_projected_columns(mask).unwrap();
        proj.trace_ids
            .as_ref()
            .unwrap()
            .iter()
            .copied()
            .find(|&tid| tid != dup_tid)
            .expect("second full file must have a non-dup trace")
    };

    db.query(&format!(
        "DELETE FROM spans WHERE trace_id = '{}'",
        victim_tid.to_hex()
    ))
    .expect("DELETE one trace in second full file");

    db.query("VACUUM").expect("VACUUM 3");
    db.query("VACUUM").expect("VACUUM 4");
    db.query("OPTIMIZE TABLE spans FINAL")
        .expect("OPTIMIZE TABLE spans FINAL");

    assert!(
        !db_dir.join("lww_unreconciled").exists(),
        "FINAL must converge and clear lww_unreconciled after 16x33k flushes + VACUUM + DELETE + VACUUM"
    );
    assert_eq!(
        single_string_cell(
            &db,
            &format!(
                "SELECT name FROM spans WHERE trace_id = '{}' AND span_id = '{}'",
                dup_tid.to_hex(),
                dup_sid.to_hex()
            )
        ),
        "dup_flush_15",
        "newest duplicate copy must survive FINAL"
    );
    assert_eq!(
        single_i64_cell(
            &db,
            &format!(
                "SELECT count() FROM spans WHERE trace_id = '{}'",
                victim_tid.to_hex()
            )
        ),
        0,
        "deleted trace must stay gone after FINAL"
    );
}

#[test]
fn local_vacuum_reclaims_first_file_alone_with_common_traces_and_cold_third_file() {
    let tmp = DirGuard::new("reclaim_alone_common_traces_and_cold");
    let base_ns = 1_750_850_000_000_000_000u64;

    let make_proj_span = |tid: TraceId, sid: SpanId, ts: u64, proj: &str, name: &str, out: &str| {
        let mut sp = plain_span(tid, sid, ts, name, SpanStatus::Ok, out);
        sp.attributes.insert("project_id".into(), JsonValue::String(proj.to_string()));
        sp
    };

    // Subcase A: Three projects sharing common traces (different span_ids) across 3 equal-max_lsn
    // files, lww_read_dedup_needed ON, DELETE from the first file, VACUUM:
    // the first file is rewritten alone and the other two keep their exact segment numbers!
    {
        let db_dir = tmp.0.join("case_a_db");
        let segs_dir = db_dir.join("segments");
        fs::create_dir_all(&segs_dir).unwrap();

        let shared_tid = TraceId([0x41; 16]);
        let victim_tid = TraceId([0x42; 16]);
        let sid_a = SpanId([0x01; 8]);
        let sid_b = SpanId([0x02; 8]);
        let sid_c = SpanId([0x03; 8]);

        let build_padded_file = |proj: &str, sid: SpanId, tag: &str, include_victim: bool| {
            let mut rows = vec![make_proj_span(
                shared_tid,
                sid,
                base_ns,
                proj,
                &format!("live_{tag}"),
                &format!("out_{tag}"),
            )];
            if include_victim {
                rows.push(make_proj_span(
                    victim_tid,
                    SpanId([0x99; 8]),
                    base_ns + 1,
                    proj,
                    "victim",
                    "delete_me",
                ));
            }
            for i in 0..120u64 {
                rows.push(make_proj_span(
                    TraceId::new_random(),
                    SpanId::new_random(),
                    base_ns + 1_000 + i,
                    proj,
                    &format!("pad_{tag}_{i}"),
                    &format!("unique_tok_{tag}_{i:04}_k_{}", i * 37),
                ));
            }
            rows
        };

        let mut store = trajectdb::storage::columnar_seg::ColumnarStore::open(&segs_dir).unwrap();
        let s1_id = store
            .flush_spans(&build_padded_file("proj_a", sid_a, "a", true), 10, 50)
            .unwrap()
            .zonemap
            .segment_id;
        let s2_id = store
            .flush_spans(&build_padded_file("proj_b", sid_b, "b", false), 10, 50)
            .unwrap()
            .zonemap
            .segment_id;
        let s3_id = store
            .flush_spans(&build_padded_file("proj_c", sid_c, "c", false), 10, 50)
            .unwrap()
            .zonemap
            .segment_id;
        let min_tidx = store
            .segments
            .iter()
            .map(|s| fs::metadata(tidx_path_for_segment(&s.path)).unwrap().len())
            .min()
            .unwrap();
        drop(store);
        // Ensure lww_read_dedup_needed is ON at open.
        fs::write(db_dir.join("lww_unreconciled"), b"1").unwrap();

        let db = TrajectDb::open(local_db_cfg(&db_dir)).expect("open case_a db");
        db.query(&format!(
            "DELETE FROM spans WHERE trace_id = '{}'",
            victim_tid.to_hex()
        ))
        .expect("DELETE from file 1");

        // Cap `.tidx` budget below all 3 files so batch merging skips them and only delete reclaim runs.
        let cap = min_tidx.max(16);
        {
            let _guard = override_max_tidx_file_bytes_for_test(cap);
            db.query("VACUUM").expect("VACUUM case A");
        }
        assert_eq!(
            single_i64_cell(
                &db,
                &format!(
                    "SELECT count() FROM spans WHERE trace_id = '{}'",
                    shared_tid.to_hex()
                )
            ),
            3,
            "all 3 projects' spans in the shared trace must remain readable"
        );
        drop(db);

        let store_after = trajectdb::storage::columnar_seg::ColumnarStore::open(&segs_dir).unwrap();
        let remaining_deleted: u64 = store_after
            .segments
            .iter()
            .map(|s| s.deleted_row_count())
            .sum();
        assert_eq!(remaining_deleted, 0, "zero deleted rows may remain after VACUUM");
        let ids_after: Vec<u64> = store_after
            .segments
            .iter()
            .map(|s| s.zonemap.segment_id)
            .collect();
        assert!(!ids_after.contains(&s1_id), "file 1 must be rewritten to reclaim deletes");
        assert!(
            ids_after.contains(&s2_id),
            "file 2 must keep its segment number {s2_id} (got {ids_after:?})"
        );
        assert!(
            ids_after.contains(&s3_id),
            "file 3 must keep its segment number {s3_id} (got {ids_after:?})"
        );
    }

    // Subcase B: Same 3 projects with common traces and lww_read_dedup_needed ON, with the third
    // file COLD remote: VACUUM still rewrites file 1 alone and leaves zero deleted rows!
    {
        let db_dir = tmp.0.join("case_b_db");
        let cold_dir = tmp.0.join("case_b_cold");
        let segs_dir = db_dir.join("segments");
        fs::create_dir_all(&segs_dir).unwrap();
        fs::create_dir_all(&cold_dir).unwrap();
        let cold_store = Arc::new(LocalFsObjectStore::new(&cold_dir).unwrap());

        let shared_tid = TraceId([0x51; 16]);
        let victim_tid = TraceId([0x52; 16]);
        let sid_a = SpanId([0x11; 8]);
        let sid_b = SpanId([0x12; 8]);
        let sid_c = SpanId([0x13; 8]);

        let build_padded_file = |proj: &str, sid: SpanId, tag: &str, include_victim: bool| {
            let mut rows = vec![make_proj_span(
                shared_tid,
                sid,
                base_ns,
                proj,
                &format!("cold_live_{tag}"),
                &format!("cold_out_{tag}"),
            )];
            if include_victim {
                rows.push(make_proj_span(
                    victim_tid,
                    SpanId([0x88; 8]),
                    base_ns + 1,
                    proj,
                    "victim",
                    "delete_me",
                ));
            }
            for i in 0..120u64 {
                rows.push(make_proj_span(
                    TraceId::new_random(),
                    SpanId::new_random(),
                    base_ns + 1_000 + i,
                    proj,
                    &format!("cpad_{tag}_{i}"),
                    &format!("unique_ctok_{tag}_{i:04}_m_{}", i * 41),
                ));
            }
            rows
        };

        let mut store = trajectdb::storage::columnar_seg::ColumnarStore::open(&segs_dir).unwrap();
        let s1_id = store
            .flush_spans(&build_padded_file("proj_a", sid_a, "a", true), 10, 50)
            .unwrap()
            .zonemap
            .segment_id;
        let s2_id = store
            .flush_spans(&build_padded_file("proj_b", sid_b, "b", false), 10, 50)
            .unwrap()
            .zonemap
            .segment_id;
        let (s3_id, s3_path) = {
            let s3 = store
                .flush_spans(&build_padded_file("proj_c", sid_c, "c", false), 10, 50)
                .unwrap();
            (s3.zonemap.segment_id, s3.path.clone())
        };
        let min_tidx = store
            .segments
            .iter()
            .map(|s| fs::metadata(tidx_path_for_segment(&s.path)).unwrap().len())
            .min()
            .unwrap();

        // Offload file 3 to cold object store.
        let remote_key = format!("cold/seg_{s3_id:06}.tseg");
        cold_store
            .put(&remote_key, &fs::read(&s3_path).unwrap())
            .unwrap();
        let tidx_local = tidx_path_for_segment(&s3_path);
        if tidx_local.exists() {
            cold_store
                .put(
                    &format!("cold/seg_{s3_id:06}.tidx"),
                    &fs::read(&tidx_local).unwrap(),
                )
                .unwrap();
        }
        assert!(
            store
                .mark_segment_cold(s3_id, remote_key, cold_store.clone())
                .unwrap()
        );
        drop(store);
        fs::write(db_dir.join("lww_unreconciled"), b"1").unwrap();

        let mut cfg = local_db_cfg(&db_dir);
        cfg.cold_store = Some(cold_store.clone());
        let db = TrajectDb::open(cfg).expect("open case_b db with cold 3rd file");
        db.query(&format!(
            "DELETE FROM spans WHERE trace_id = '{}'",
            victim_tid.to_hex()
        ))
        .expect("DELETE from file 1");

        let cap = min_tidx.max(16);
        {
            let _guard = override_max_tidx_file_bytes_for_test(cap);
            db.query("VACUUM").expect("VACUUM case B with cold 3rd file");
        }
        assert_eq!(
            single_i64_cell(
                &db,
                &format!(
                    "SELECT count() FROM spans WHERE trace_id = '{}'",
                    shared_tid.to_hex()
                )
            ),
            3,
            "all 3 projects' spans including the cold 3rd file must remain readable"
        );
        drop(db);

        let mut store_after =
            trajectdb::storage::columnar_seg::ColumnarStore::open(&segs_dir).unwrap();
        store_after.attach_cold_store(cold_store.clone()).unwrap();
        let remaining_deleted: u64 = store_after
            .segments
            .iter()
            .map(|s| s.deleted_row_count())
            .sum();
        assert_eq!(
            remaining_deleted, 0,
            "zero deleted rows may remain even when a 3rd equal-max_lsn file with common traces is cold"
        );
        let ids_after: Vec<u64> = store_after
            .segments
            .iter()
            .map(|s| s.zonemap.segment_id)
            .collect();
        assert!(!ids_after.contains(&s1_id), "file 1 must be rewritten");
        assert!(ids_after.contains(&s2_id), "file 2 must keep its number {s2_id}");
        assert!(ids_after.contains(&s3_id), "cold file 3 must keep its number {s3_id}");
    }
}

#[test]
fn manifest_raft_checkpoint_keeps_legacy_order_on_shard_reader_refresh_and_empty_folder() {
    use trajectdb::storage::compactor::{ManifestCatalog, ManifestSegmentEntry, ObjectStoreManifest, RaftCheckpoint};

    let tmp = DirGuard::new("manifest_raft_checkpoint_order");
    let obj_dir = tmp.0.join("obj");
    let build_segs_dir = tmp.0.join("build_segs");
    fs::create_dir_all(&obj_dir).unwrap();
    fs::create_dir_all(&build_segs_dir).unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    let prefix = "raft-cp-order";
    let catalog = ManifestCatalog::new(store.clone(), prefix);

    let tid = TraceId([0x77; 16]);
    let sid = SpanId([0x78; 8]);
    let base_ns = 1_750_900_000_000_000_000u64;

    // Build two remote segments where the OLDER copy sits in the HIGHER segment number (seg 2)
    // with the LOWER max_lsn (5), and the NEWER copy sits in seg 1 with the HIGHER max_lsn (20).
    // - Write-order `(max_lsn, segment_id)` picks seg 1 -> "newer_by_lsn"
    // - Legacy `segment_id` order picks seg 2 -> "older_by_lsn_higher_id"
    let mut builder = trajectdb::storage::columnar_seg::ColumnarStore::open(&build_segs_dir).unwrap();
    builder
        .flush_spans(
            &[plain_span(tid, sid, base_ns + 100, "newer_by_lsn", SpanStatus::Ok, "newer")],
            10,
            20,
        )
        .unwrap();
    builder
        .flush_spans(
            &[plain_span(
                tid,
                sid,
                base_ns,
                "older_by_lsn_higher_id",
                SpanStatus::Ok,
                "older",
            )],
            1,
            5,
        )
        .unwrap();
    let seg1 = builder.segments[0].clone();
    let seg2 = builder.segments[1].clone();
    assert!(seg1.zonemap.segment_id < seg2.zonemap.segment_id);
    assert!(seg1.zonemap.max_lsn > seg2.zonemap.max_lsn);

    let mut entries = Vec::new();
    for seg in [&seg1, &seg2] {
        let key = format!("{prefix}/segments/seg_{:06}.tseg", seg.zonemap.segment_id);
        let bytes = fs::read(&seg.path).unwrap();
        store.put(&key, &bytes).unwrap();
        let tidx_path = tidx_path_for_segment(&seg.path);
        if tidx_path.exists() {
            store
                .put(
                    &format!("{prefix}/segments/seg_{:06}.tidx", seg.zonemap.segment_id),
                    &fs::read(&tidx_path).unwrap(),
                )
                .unwrap();
        }
        entries.push(ManifestSegmentEntry {
            segment_id: seg.zonemap.segment_id,
            filename: format!("seg_{:06}.tseg", seg.zonemap.segment_id),
            object_key: key,
            file_size_bytes: bytes.len() as u64,
            row_count: seg.zonemap.row_count as u64,
            min_start_ns: seg.zonemap.min_start_ns,
            max_start_ns: seg.zonemap.max_start_ns,
            min_lsn: seg.zonemap.min_lsn,
            max_lsn: seg.zonemap.max_lsn,
        });
    }
    drop(builder);

    let query_name = |db: &TrajectDb| -> String {
        single_string_cell(
            db,
            &format!(
                "SELECT name FROM spans WHERE trace_id = '{}' AND span_id = '{}'",
                tid.to_hex(),
                sid.to_hex()
            ),
        )
    };

    // Epoch 1: NO raft_checkpoint (ordinary standalone object-store-primary store).
    let mut m1 = ObjectStoreManifest::empty("node-1");
    m1.epoch = 1;
    m1.next_segment_id = 3;
    m1.flushed_lsn = 20;
    m1.segments = entries.clone();
    m1.span_dedup_needed = Some(true);
    m1.commit_nonce = "nonce-1".into();
    assert!(catalog.try_commit(&m1).unwrap());

    // 1. Control check: ordinary store without raft_checkpoint uses write-order ("newer_by_lsn").
    let ordinary_dir = tmp.0.join("ordinary_db");
    let ordinary_db =
        TrajectDb::open(object_store_db_cfg(&ordinary_dir, store.clone(), prefix)).unwrap();
    assert_eq!(
        query_name(&ordinary_db),
        "newer_by_lsn",
        "ordinary store without raft_checkpoint must use write-order"
    );
    drop(ordinary_db);

    // Open a read-only reader on Epoch 1 (before raft_checkpoint exists); verify it initially sees
    // write-order ("newer_by_lsn"), then keep it open to test refresh to Epoch 2 below!
    let refresh_reader_dir = tmp.0.join("refresh_reader_db");
    let mut rr_cfg = object_store_db_cfg(&refresh_reader_dir, store.clone(), prefix);
    rr_cfg.read_only = true;
    let refresh_reader = TrajectDb::open(rr_cfg).unwrap();
    assert_eq!(
        query_name(&refresh_reader),
        "newer_by_lsn",
        "reader before raft_checkpoint appears uses write-order"
    );

    // Epoch 2: Same segments, NOW with `raft_checkpoint` set!
    let mut m2 = m1.clone();
    m2.epoch = 2;
    m2.commit_nonce = "nonce-2".into();
    m2.raft_checkpoint = Some(RaftCheckpoint {
        shard_id: 7,
        applied_index: 42,
        captured_ns: base_ns,
        apply_level: None,
    });
    assert!(catalog.try_commit(&m2).unwrap());

    // 2. Reader that gets raft_checkpoint ONLY via manifest refresh must switch to legacy order!
    let refreshed_epoch = refresh_reader.refresh_object_store_manifest().unwrap();
    assert_eq!(refreshed_epoch, 2);
    assert_eq!(
        query_name(&refresh_reader),
        "older_by_lsn_higher_id",
        "reader receiving raft_checkpoint via refresh must switch to legacy segment_id order"
    );
    drop(refresh_reader);

    // 3. Fresh read-only reader opening Epoch 2 directly must use legacy order!
    let ro_dir = tmp.0.join("fresh_reader_db");
    let mut ro_cfg = object_store_db_cfg(&ro_dir, store.clone(), prefix);
    ro_cfg.read_only = true;
    let ro_db = TrajectDb::open(ro_cfg).unwrap();
    assert_eq!(
        query_name(&ro_db),
        "older_by_lsn_higher_id",
        "fresh read-only reader mounting manifest with raft_checkpoint must use legacy order"
    );
    drop(ro_db);

    // 4. Writable shard starting with a completely EMPTY folder (before its Raft group opens and
    //    with no raft_apply_level.state on disk) must ALSO use legacy order AND must NOT write
    //    raft_apply_level.state during open!
    let empty_shard_dir = tmp.0.join("empty_shard_db");
    let empty_shard_db =
        TrajectDb::open(object_store_db_cfg(&empty_shard_dir, store.clone(), prefix)).unwrap();
    assert_eq!(
        query_name(&empty_shard_db),
        "older_by_lsn_higher_id",
        "writable shard starting with an empty folder must use legacy order when manifest has raft_checkpoint"
    );
    assert!(
        !empty_shard_dir.join("raft_apply_level.state").exists(),
        "mounting a manifest with raft_checkpoint must NOT pollute raft_apply_level or write raft_apply_level.state"
    );
    drop(empty_shard_db);

    // 5. Writable shard reopening an existing local folder (still without raft_apply_level.state)
    //    must also keep legacy order!
    let shard_reopen_db =
        TrajectDb::open(object_store_db_cfg(&empty_shard_dir, store.clone(), prefix)).unwrap();
    assert_eq!(
        query_name(&shard_reopen_db),
        "older_by_lsn_higher_id",
        "reopened shard mounting manifest with raft_checkpoint must keep legacy order"
    );
    drop(shard_reopen_db);
}

#[test]
fn manifest_raft_checkpoint_apply_level_3_switches_reader_to_write_order() {
    use trajectdb::storage::compactor::{
        ManifestCatalog, ManifestSegmentEntry, ObjectStoreManifest, RaftCheckpoint,
    };

    let tmp = DirGuard::new("manifest_raft_apply_level_order");
    let obj_dir = tmp.0.join("obj");
    let build_segs_dir = tmp.0.join("build_segs");
    fs::create_dir_all(&obj_dir).unwrap();
    fs::create_dir_all(&build_segs_dir).unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    let prefix = "raft-cp-level-order";
    let catalog = ManifestCatalog::new(store.clone(), prefix);

    let tid = TraceId([0x79; 16]);
    let sid = SpanId([0x7A; 8]);
    let base_ns = 1_750_905_000_000_000_000u64;

    // seg 1 has higher max_lsn (20) -> "newer_by_lsn"; seg 2 has higher segment_id (2) -> "older_by_lsn_higher_id".
    let mut builder = trajectdb::storage::columnar_seg::ColumnarStore::open(&build_segs_dir).unwrap();
    builder
        .flush_spans(
            &[plain_span(tid, sid, base_ns + 100, "newer_by_lsn", SpanStatus::Ok, "newer")],
            10,
            20,
        )
        .unwrap();
    builder
        .flush_spans(
            &[plain_span(
                tid,
                sid,
                base_ns,
                "older_by_lsn_higher_id",
                SpanStatus::Ok,
                "older",
            )],
            1,
            5,
        )
        .unwrap();
    let seg1 = builder.segments[0].clone();
    let seg2 = builder.segments[1].clone();

    let mut entries = Vec::new();
    for seg in [&seg1, &seg2] {
        let key = format!("{prefix}/segments/seg_{:06}.tseg", seg.zonemap.segment_id);
        let bytes = fs::read(&seg.path).unwrap();
        store.put(&key, &bytes).unwrap();
        let tidx_path = tidx_path_for_segment(&seg.path);
        if tidx_path.exists() {
            store
                .put(
                    &format!("{prefix}/segments/seg_{:06}.tidx", seg.zonemap.segment_id),
                    &fs::read(&tidx_path).unwrap(),
                )
                .unwrap();
        }
        entries.push(ManifestSegmentEntry {
            segment_id: seg.zonemap.segment_id,
            filename: format!("seg_{:06}.tseg", seg.zonemap.segment_id),
            object_key: key,
            file_size_bytes: bytes.len() as u64,
            row_count: seg.zonemap.row_count as u64,
            min_start_ns: seg.zonemap.min_start_ns,
            max_start_ns: seg.zonemap.max_start_ns,
            min_lsn: seg.zonemap.min_lsn,
            max_lsn: seg.zonemap.max_lsn,
        });
    }
    drop(builder);

    let query_name = |db: &TrajectDb| -> String {
        single_string_cell(
            db,
            &format!(
                "SELECT name FROM spans WHERE trace_id = '{}' AND span_id = '{}'",
                tid.to_hex(),
                sid.to_hex()
            ),
        )
    };

    let make_manifest = |epoch: u64, apply_level: Option<u32>| -> ObjectStoreManifest {
        let mut m = ObjectStoreManifest::empty("writer-a");
        m.epoch = epoch;
        m.parent_epoch = epoch.saturating_sub(1);
        m.flushed_lsn = 20;
        m.next_segment_id = 3;
        m.commit_nonce = format!("nonce-{epoch}");
        m.segments = entries.clone();
        m.span_dedup_needed = Some(true);
        m.raft_checkpoint = Some(RaftCheckpoint {
            shard_id: 7,
            applied_index: 42,
            captured_ns: base_ns,
            apply_level,
        });
        m
    };

    // Epoch 1: checkpoint without raft_apply_level -> JSON omits key, equality ignores apply_level,
    // and reader uses legacy segment_id order (`older_by_lsn_higher_id`).
    let m1 = make_manifest(1, None);
    let m1_json = String::from_utf8(m1.to_json_bytes()).unwrap();
    assert!(!m1_json.contains("raft_apply_level"), "unknown apply_level must be omitted from manifest JSON");
    assert!(catalog.try_commit(&m1).unwrap());

    let rr_dir = tmp.0.join("refresh_reader");
    let mut rr_cfg = object_store_db_cfg(&rr_dir, store.clone(), prefix);
    rr_cfg.read_only = true;
    let refresh_reader = TrajectDb::open(rr_cfg).unwrap();
    assert_eq!(query_name(&refresh_reader), "older_by_lsn_higher_id");

    // Epoch 2: raft_apply_level = 2 -> reader still uses legacy segment_id order.
    let m2 = make_manifest(2, Some(2));
    assert_eq!(m2.raft_checkpoint, m1.raft_checkpoint, "RaftCheckpoint PartialEq must ignore apply_level");
    let m2_decoded = ObjectStoreManifest::from_json_bytes(&m2.to_json_bytes()).unwrap();
    assert_eq!(m2_decoded.raft_checkpoint.and_then(|c| c.apply_level), Some(2));
    assert!(catalog.try_commit(&m2).unwrap());

    assert_eq!(refresh_reader.refresh_object_store_manifest().unwrap(), 2);
    assert_eq!(query_name(&refresh_reader), "older_by_lsn_higher_id");
    {
        let fresh_l2_dir = tmp.0.join("fresh_l2");
        let mut cfg = object_store_db_cfg(&fresh_l2_dir, store.clone(), prefix);
        cfg.read_only = true;
        let fresh_l2 = TrajectDb::open(cfg).unwrap();
        assert_eq!(query_name(&fresh_l2), "older_by_lsn_higher_id");
    }

    // Epoch 3: raft_apply_level = 3 -> both refreshed reader and fresh reader switch to write order (`newer_by_lsn`).
    let m3 = make_manifest(3, Some(3));
    let m3_json = String::from_utf8(m3.to_json_bytes()).unwrap();
    assert!(m3_json.contains("\"raft_apply_level\":3"));
    assert!(catalog.try_commit(&m3).unwrap());

    assert_eq!(refresh_reader.refresh_object_store_manifest().unwrap(), 3);
    assert_eq!(
        query_name(&refresh_reader),
        "newer_by_lsn",
        "read-only reader refreshing to raft_apply_level=3 must switch to write order"
    );
    {
        let fresh_l3_dir = tmp.0.join("fresh_l3");
        let mut cfg = object_store_db_cfg(&fresh_l3_dir, store.clone(), prefix);
        cfg.read_only = true;
        let fresh_l3 = TrajectDb::open(cfg).unwrap();
        assert_eq!(
            query_name(&fresh_l3),
            "newer_by_lsn",
            "fresh read-only reader opening raft_apply_level=3 must use write order"
        );
    }

    // Epoch 4: commit with missing raft_apply_level key (e.g. older compactor) -> reader keeps
    // last seen level 3 and continues returning `newer_by_lsn`.
    let m4 = make_manifest(4, None);
    assert!(catalog.try_commit(&m4).unwrap());
    assert_eq!(refresh_reader.refresh_object_store_manifest().unwrap(), 4);
    assert_eq!(
        query_name(&refresh_reader),
        "newer_by_lsn",
        "missing raft_apply_level key on a later manifest must keep the last seen level for that shard"
    );

    drop(refresh_reader);
}


#[test]
fn local_vacuum_equal_max_lsn_real_case_local_and_cold_third_file() {
    let tmp = DirGuard::new("vacuum_real_case_local_and_cold");
    let base_ns = 1_750_910_000_000_000_000u64;

    let build_padded = |extra: Vec<Span>, tag: &str| {
        let mut rows = extra;
        for i in 0..120u64 {
            rows.push(plain_span(
                TraceId::new_random(),
                SpanId::new_random(),
                base_ns + 10_000 + i,
                &format!("pad_{tag}_{i}"),
                SpanStatus::Ok,
                &format!("unique_real_case_tok_{tag}_{i:04}_r_{}", i * 29),
            ));
        }
        rows
    };

    for third_is_cold in [false, true] {
        let case_dir = tmp.0.join(if third_is_cold { "cold_third" } else { "all_local" });
        let db_dir = case_dir.join("db");
        let segs_dir = db_dir.join("segments");
        let cold_dir = case_dir.join("cold");
        fs::create_dir_all(&segs_dir).unwrap();
        fs::create_dir_all(&cold_dir).unwrap();
        let cold_store = Arc::new(LocalFsObjectStore::new(&cold_dir).unwrap());

        let tid_x = TraceId([0xA1; 16]);
        let sid_x = SpanId([0xB1; 8]);
        let tid_del = TraceId([0xA2; 16]);
        let sid_del = SpanId([0xB2; 8]);

        // Files: [1,7], [1,14] (older X + deleted row), [1,14] (newer X), [1,14] (filler).
        let mut store = trajectdb::storage::columnar_seg::ColumnarStore::open(&segs_dir).unwrap();
        store
            .flush_spans(&build_padded(vec![], "f1"), 1, 7)
            .unwrap();
        store
            .flush_spans(
                &build_padded(
                    vec![
                        plain_span(tid_x, sid_x, base_ns + 10, "x_older", SpanStatus::Ok, "old_x"),
                        plain_span(
                            tid_del,
                            sid_del,
                            base_ns + 11,
                            "victim_row",
                            SpanStatus::Ok,
                            "del",
                        ),
                    ],
                    "f2",
                ),
                1,
                14,
            )
            .unwrap();
        let (f3_id, f3_path) = {
            let s3 = store
                .flush_spans(
                    &build_padded(
                        vec![plain_span(
                            tid_x,
                            sid_x,
                            base_ns + 20,
                            "x_newer",
                            SpanStatus::Ok,
                            "new_x",
                        )],
                        "f3",
                    ),
                    1,
                    14,
                )
                .unwrap();
            (s3.zonemap.segment_id, s3.path.clone())
        };
        store
            .flush_spans(&build_padded(vec![], "f4"), 1, 14)
            .unwrap();

        let min_tidx = store
            .segments
            .iter()
            .map(|s| fs::metadata(tidx_path_for_segment(&s.path)).unwrap().len())
            .min()
            .unwrap();

        if third_is_cold {
            let remote_key = format!("cold/seg_{f3_id:06}.tseg");
            cold_store
                .put(&remote_key, &fs::read(&f3_path).unwrap())
                .unwrap();
            let tidx_local = tidx_path_for_segment(&f3_path);
            if tidx_local.exists() {
                cold_store
                    .put(
                        &format!("cold/seg_{f3_id:06}.tidx"),
                        &fs::read(&tidx_local).unwrap(),
                    )
                    .unwrap();
            }
            assert!(
                store
                    .mark_segment_cold(f3_id, remote_key, cold_store.clone())
                    .unwrap()
            );
        }
        drop(store);
        fs::write(db_dir.join("lww_unreconciled"), b"1").unwrap();

        let mut cfg = local_db_cfg(&db_dir);
        if third_is_cold {
            cfg.cold_store = Some(cold_store.clone());
        }
        let db = TrajectDb::open(cfg).expect("open real case db");
        db.query(&format!(
            "DELETE FROM spans WHERE trace_id = '{}'",
            tid_del.to_hex()
        ))
        .expect("DELETE victim from 2nd file");

        let cap = min_tidx.max(16);
        {
            let _guard = override_max_tidx_file_bytes_for_test(cap);
            db.query("VACUUM").expect("VACUUM real case");
        }

        assert_eq!(
            single_string_cell(
                &db,
                &format!(
                    "SELECT name FROM spans WHERE trace_id = '{}' AND span_id = '{}'",
                    tid_x.to_hex(),
                    sid_x.to_hex()
                )
            ),
            "x_newer",
            "SELECT must still show newer X after VACUUM (third_is_cold={third_is_cold})"
        );
        assert_eq!(
            single_i64_cell(
                &db,
                &format!(
                    "SELECT count() FROM spans WHERE trace_id = '{}'",
                    tid_del.to_hex()
                )
            ),
            0,
            "deleted row must stay hidden (third_is_cold={third_is_cold})"
        );
    }
}

#[test]
fn local_vacuum_off_lock_cold_read_allows_concurrent_select_and_ingest() {
    use std::sync::{Condvar, Mutex};

    struct BlockingGate {
        armed: bool,
        entered: bool,
        released: bool,
    }

    struct BlockingRangeStore {
        inner: Arc<LocalFsObjectStore>,
        gate: Arc<(Mutex<BlockingGate>, Condvar)>,
    }

    impl ObjectStore for BlockingRangeStore {
        fn put(&self, key: &str, data: &[u8]) -> trajectdb::Result<()> {
            self.inner.put(key, data)
        }
        fn put_if_none_match(&self, key: &str, data: &[u8]) -> trajectdb::Result<bool> {
            self.inner.put_if_none_match(key, data)
        }
        fn get(&self, key: &str) -> trajectdb::Result<Vec<u8>> {
            self.inner.get(key)
        }
        fn head_size(&self, key: &str) -> trajectdb::Result<Option<u64>> {
            self.inner.head_size(key)
        }
        fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> trajectdb::Result<Vec<u8>> {
            let (mu, cv) = &*self.gate;
            let mut g = mu.lock().unwrap();
            if g.armed && !g.released {
                g.entered = true;
                cv.notify_all();
                while !g.released {
                    g = cv.wait(g).unwrap();
                }
            }
            drop(g);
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

    let tmp = DirGuard::new("vacuum_off_lock_blocking_get_range");
    let db_dir = tmp.0.join("db");
    let segs_dir = db_dir.join("segments");
    let cold_dir = tmp.0.join("cold");
    fs::create_dir_all(&segs_dir).unwrap();
    fs::create_dir_all(&cold_dir).unwrap();

    let inner_store = Arc::new(LocalFsObjectStore::new(&cold_dir).unwrap());
    let gate = Arc::new((
        Mutex::new(BlockingGate {
            armed: false,
            entered: false,
            released: false,
        }),
        Condvar::new(),
    ));
    let blocking_store: Arc<dyn ObjectStore> = Arc::new(BlockingRangeStore {
        inner: inner_store.clone(),
        gate: gate.clone(),
    });

    let base_ns = 1_750_920_000_000_000_000u64;
    let shared_tid = TraceId([0xC1; 16]);
    let shared_sid = SpanId([0xD1; 8]);
    let victim_tid = TraceId([0xC2; 16]);
    let victim_sid = SpanId([0xD2; 8]);

    let live_tid = TraceId([0xC9; 16]);
    let live_sid = SpanId([0xD9; 8]);

    let make_padded = |extra: Vec<Span>, file_idx: u8, tag: &str| {
        let mut rows = extra;
        for i in 0..120u64 {
            let mut tb = [0u8; 16];
            tb[0] = 0xA0;
            tb[1] = file_idx;
            tb[8..16].copy_from_slice(&i.to_be_bytes());
            let mut sb = [0u8; 8];
            sb[0] = 0xB0;
            sb[1] = file_idx;
            sb[6..8].copy_from_slice(&(i as u16).to_be_bytes());
            rows.push(plain_span(
                TraceId(tb),
                SpanId(sb),
                base_ns + 5_000 + i,
                &format!("pad_{tag}_{i}"),
                SpanStatus::Ok,
                &format!("unique_offlock_tok_{tag}_{i:04}_z_{}", i * 31),
            ));
        }
        rows
    };

    let mut store = trajectdb::storage::columnar_seg::ColumnarStore::open(&segs_dir).unwrap();
    store
        .flush_spans(
            &make_padded(
                vec![
                    plain_span(shared_tid, shared_sid, base_ns, "older_x", SpanStatus::Ok, "old"),
                    plain_span(victim_tid, victim_sid, base_ns + 1, "victim", SpanStatus::Ok, "v"),
                ],
                1,
                "s1",
            ),
            10,
            50,
        )
        .unwrap();
    let (s2_id, s2_path) = {
        let s2 = store
            .flush_spans(
                &make_padded(
                    vec![plain_span(
                        shared_tid,
                        shared_sid,
                        base_ns + 2,
                        "newer_x",
                        SpanStatus::Ok,
                        "new",
                    )],
                    2,
                    "s2",
                ),
                10,
                50,
            )
            .unwrap();
        assert!(
            !s2.zonemap.may_match_trace(&victim_tid) && !s2.zonemap.may_match_trace(&live_tid),
            "deterministic padding must keep cold segment s2 skipped for both victim_tid (0xC2) and live_tid (0xC9)"
        );
        (s2.zonemap.segment_id, s2.path.clone())
    };
    let min_tidx = store
        .segments
        .iter()
        .map(|s| fs::metadata(tidx_path_for_segment(&s.path)).unwrap().len())
        .min()
        .unwrap();

    let remote_key = format!("cold/seg_{s2_id:06}.tseg");
    inner_store
        .put(&remote_key, &fs::read(&s2_path).unwrap())
        .unwrap();
    let tidx_local = tidx_path_for_segment(&s2_path);
    if tidx_local.exists() {
        inner_store
            .put(
                &format!("cold/seg_{s2_id:06}.tidx"),
                &fs::read(&tidx_local).unwrap(),
            )
            .unwrap();
    }
    assert!(
        store
            .mark_segment_cold(s2_id, remote_key, blocking_store.clone())
            .unwrap()
    );
    drop(store);
    fs::write(db_dir.join("lww_unreconciled"), b"1").unwrap();

    let mut cfg = local_db_cfg(&db_dir);
    cfg.cold_store = Some(blocking_store.clone());
    let db = Arc::new(TrajectDb::open(cfg).expect("open db with blocking cold store"));
    db.query(&format!(
        "DELETE FROM spans WHERE trace_id = '{}'",
        victim_tid.to_hex()
    ))
    .expect("DELETE victim from local file 1");

    // Arm the blocking cold store right before VACUUM starts.
    {
        let (mu, _) = &*gate;
        mu.lock().unwrap().armed = true;
    }

    let cap = min_tidx.max(16);
    let _guard = override_max_tidx_file_bytes_for_test(cap);

    let db_vac = db.clone();
    let vac_handle = std::thread::spawn(move || db_vac.query("VACUUM"));

    // Wait until VACUUM is blocked inside `get_range` on the cold file (must happen off-lock!).
    {
        let (mu, cv) = &*gate;
        let mut g = mu.lock().unwrap();
        let (g_after, wait_res) = cv
            .wait_timeout_while(g, std::time::Duration::from_secs(15), |st| !st.entered)
            .unwrap();
        g = g_after;
        assert!(
            !wait_res.timed_out() && g.entered,
            "VACUUM must enter get_range to check the cold staying segment off-lock"
        );
    }

    // While VACUUM is blocked inside get_range, both a SELECT and an ingest MUST complete!
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let db_conc = db.clone();
    std::thread::spawn(move || {
        // SELECT on local data (avoids touching the blocked cold segment)
        let cnt = single_i64_cell(
            &db_conc,
            &format!(
                "SELECT count() FROM spans WHERE trace_id = '{}'",
                victim_tid.to_hex()
            ),
        );
        assert_eq!(cnt, 0);
        // Concurrent ingest into memtable
        db_conc
            .ingest_spans(vec![plain_span(
                live_tid,
                live_sid,
                base_ns + 50_000,
                "concurrent_live",
                SpanStatus::Ok,
                "conc",
            )])
            .expect("concurrent ingest must succeed while VACUUM reads cold file off-lock");
        let got = single_string_cell(
            &db_conc,
            &format!(
                "SELECT name FROM spans WHERE trace_id = '{}' AND span_id = '{}'",
                live_tid.to_hex(),
                live_sid.to_hex()
            ),
        );
        assert_eq!(got, "concurrent_live");
        let _ = done_tx.send(());
    });

    let conc_ok = done_rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .is_ok();

    // Always release the barrier before asserting so the VACUUM thread exits cleanly even on failure.
    {
        let (mu, cv) = &*gate;
        let mut g = mu.lock().unwrap();
        g.released = true;
        cv.notify_all();
    }
    vac_handle.join().unwrap().expect("VACUUM must succeed after barrier release");
    assert!(
        conc_ok,
        "SELECT and ingest must finish without blocking while VACUUM is waiting in cold get_range"
    );
    assert_eq!(
        single_string_cell(
            &db,
            &format!(
                "SELECT name FROM spans WHERE trace_id = '{}' AND span_id = '{}'",
                shared_tid.to_hex(),
                shared_sid.to_hex()
            )
        ),
        "newer_x"
    );
}

#[test]
fn local_final_reconciles_v1132_overlapping_layout_and_32_flushes() {
    let tmp = DirGuard::new("final_v1132_overlaps");
    let base_ns = 1_750_930_000_000_000_000u64;

    // Subcase A: 5 files written in v1.13.2 order: [1,7], [8,14], [15,16], [1,14], [1,14].
    // Span X: older in 1st ([1,7]), newer in 2nd ([8,14]).
    // Span Y: older in 1st [1,14] (4th file), newer in [15,16] (3rd file).
    {
        let db_dir = tmp.0.join("v1132_5_files");
        let segs_dir = db_dir.join("segments");
        fs::create_dir_all(&segs_dir).unwrap();

        let tid_x = TraceId([0xE1; 16]);
        let sid_x = SpanId([0xE1; 8]);
        let tid_y = TraceId([0xE2; 16]);
        let sid_y = SpanId([0xE2; 8]);

        let mut store = trajectdb::storage::columnar_seg::ColumnarStore::open(&segs_dir).unwrap();
        // 1: [1,7] older X
        store
            .flush_spans(
                &[plain_span(tid_x, sid_x, base_ns + 1, "x_old", SpanStatus::Ok, "ox")],
                1,
                7,
            )
            .unwrap();
        // 2: [8,14] newer X
        store
            .flush_spans(
                &[plain_span(tid_x, sid_x, base_ns + 2, "x_new", SpanStatus::Ok, "nx")],
                8,
                14,
            )
            .unwrap();
        // 3: [15,16] newer Y
        store
            .flush_spans(
                &[plain_span(tid_y, sid_y, base_ns + 3, "y_new", SpanStatus::Ok, "ny")],
                15,
                16,
            )
            .unwrap();
        // 4: [1,14] older Y
        store
            .flush_spans(
                &[plain_span(tid_y, sid_y, base_ns + 4, "y_old", SpanStatus::Ok, "oy")],
                1,
                14,
            )
            .unwrap();
        // 5: [1,14] filler
        store
            .flush_spans(
                &[plain_span(
                    TraceId([0xE3; 16]),
                    SpanId([0xE3; 8]),
                    base_ns + 5,
                    "filler",
                    SpanStatus::Ok,
                    "f",
                )],
                1,
                14,
            )
            .unwrap();
        drop(store);
        fs::write(db_dir.join("lww_unreconciled"), b"1").unwrap();

        let db = TrajectDb::open(local_db_cfg(&db_dir)).expect("open 5-file v1.13.2 db");
        db.query("OPTIMIZE TABLE spans FINAL")
            .expect("one FINAL must reconcile all overlapping local files");

        assert!(
            !db_dir.join("lww_unreconciled").exists(),
            "one FINAL must clear lww_unreconciled on v1.13.2 overlapping layout"
        );
        assert_eq!(
            single_string_cell(
                &db,
                &format!(
                    "SELECT name FROM spans WHERE trace_id = '{}' AND span_id = '{}'",
                    tid_x.to_hex(),
                    sid_x.to_hex()
                )
            ),
            "x_new"
        );
        assert_eq!(
            single_string_cell(
                &db,
                &format!(
                    "SELECT name FROM spans WHERE trace_id = '{}' AND span_id = '{}'",
                    tid_y.to_hex(),
                    sid_y.to_hex()
                )
            ),
            "y_new"
        );
        drop(db);

        let store_after = trajectdb::storage::columnar_seg::ColumnarStore::open(&segs_dir).unwrap();
        let total_rows: u64 = store_after.segments.iter().map(|s| s.live_row_count()).sum();
        assert_eq!(total_rows, 3, "exactly one row per unique span (X, Y, filler) must remain");
    }

    // Subcase B: 9 overlapping files covering 32 flushes (v1.13.2 layout).
    {
        let db_dir = tmp.0.join("v1132_9_files_32_flushes");
        let segs_dir = db_dir.join("segments");
        fs::create_dir_all(&segs_dir).unwrap();

        let tid_a = TraceId([0xF1; 16]);
        let sid_a = SpanId([0xF1; 8]);
        let tid_b = TraceId([0xF2; 16]);
        let sid_b = SpanId([0xF2; 8]);

        let ranges: &[(u64, u64)] = &[
            (1, 7),
            (8, 14),
            (15, 21),
            (22, 28),
            (29, 32),
            (1, 14),
            (1, 14),
            (15, 28),
            (15, 28),
        ];
        let mut store = trajectdb::storage::columnar_seg::ColumnarStore::open(&segs_dir).unwrap();
        for (idx, &(lo, hi)) in ranges.iter().enumerate() {
            let mut batch = vec![plain_span(
                TraceId([0xF3 + (idx as u8); 16]),
                SpanId([0x10 + (idx as u8); 8]),
                base_ns + (idx as u64) * 10,
                &format!("unique_{idx}"),
                SpanStatus::Ok,
                "u",
            )];
            if idx == 0 {
                batch.push(plain_span(tid_a, sid_a, base_ns + 1, "a_old", SpanStatus::Ok, "oa"));
            } else if idx == 1 {
                batch.push(plain_span(tid_a, sid_a, base_ns + 2, "a_new", SpanStatus::Ok, "na"));
            } else if idx == 4 {
                batch.push(plain_span(tid_b, sid_b, base_ns + 3, "b_new", SpanStatus::Ok, "nb"));
            } else if idx == 7 {
                batch.push(plain_span(tid_b, sid_b, base_ns + 4, "b_old", SpanStatus::Ok, "ob"));
            }
            store.flush_spans(&batch, lo, hi).unwrap();
        }
        drop(store);
        fs::write(db_dir.join("lww_unreconciled"), b"1").unwrap();

        let db = TrajectDb::open(local_db_cfg(&db_dir)).expect("open 9-file 32-flush db");
        db.query("OPTIMIZE TABLE spans FINAL")
            .expect("one FINAL must reconcile all 9 overlapping files");

        assert!(
            !db_dir.join("lww_unreconciled").exists(),
            "one FINAL must clear lww_unreconciled on the 9-file 32-flush layout"
        );
        assert_eq!(
            single_string_cell(
                &db,
                &format!(
                    "SELECT name FROM spans WHERE trace_id = '{}' AND span_id = '{}'",
                    tid_a.to_hex(),
                    sid_a.to_hex()
                )
            ),
            "a_new"
        );
        assert_eq!(
            single_string_cell(
                &db,
                &format!(
                    "SELECT name FROM spans WHERE trace_id = '{}' AND span_id = '{}'",
                    tid_b.to_hex(),
                    sid_b.to_hex()
                )
            ),
            "b_new"
        );
        drop(db);

        let store_after = trajectdb::storage::columnar_seg::ColumnarStore::open(&segs_dir).unwrap();
        let total_rows: u64 = store_after.segments.iter().map(|s| s.live_row_count()).sum();
        assert_eq!(
            total_rows,
            (ranges.len() + 2) as u64,
            "exactly one row per unique span must remain after FINAL on 9 files"
        );
    }
}

#[test]
fn compact_tenant_partitioned_preserves_cold_and_watermark_lww_state() {
    let tmp = DirGuard::new("compact_tp_cold_and_watermark");
    let base_ns = 1_750_940_000_000_000_000u64;

    // Subcase A: Mounted cold file via `db.compact_tenant_partitioned(262_144)`.
    {
        let db_dir = tmp.0.join("cold_case_db");
        let segs_dir = db_dir.join("segments");
        let cold_dir = tmp.0.join("cold_case_store");
        fs::create_dir_all(&segs_dir).unwrap();
        fs::create_dir_all(&cold_dir).unwrap();
        let cold_store = Arc::new(LocalFsObjectStore::new(&cold_dir).unwrap());

        let tid_x = TraceId([0x61; 16]);
        let sid_x = SpanId([0x61; 8]);

        let mut store = trajectdb::storage::columnar_seg::ColumnarStore::open(&segs_dir).unwrap();
        store
            .flush_spans(
                &[plain_span(tid_x, sid_x, base_ns + 1, "x_old_local", SpanStatus::Ok, "ol")],
                1,
                7,
            )
            .unwrap();
        let (cold_id, cold_path) = {
            let s2 = store
                .flush_spans(
                    &[plain_span(tid_x, sid_x, base_ns + 2, "x_new_cold", SpanStatus::Ok, "nc")],
                    8,
                    14,
                )
                .unwrap();
            (s2.zonemap.segment_id, s2.path.clone())
        };
        store
            .flush_spans(
                &[plain_span(
                    TraceId([0x62; 16]),
                    SpanId([0x62; 8]),
                    base_ns + 3,
                    "after_cold",
                    SpanStatus::Ok,
                    "ac",
                )],
                15,
                20,
            )
            .unwrap();

        let remote_key = format!("cold/seg_{cold_id:06}.tseg");
        cold_store
            .put(&remote_key, &fs::read(&cold_path).unwrap())
            .unwrap();
        let tidx_local = tidx_path_for_segment(&cold_path);
        if tidx_local.exists() {
            cold_store
                .put(
                    &format!("cold/seg_{cold_id:06}.tidx"),
                    &fs::read(&tidx_local).unwrap(),
                )
                .unwrap();
        }
        assert!(
            store
                .mark_segment_cold(cold_id, remote_key, cold_store.clone())
                .unwrap()
        );
        drop(store);
        fs::write(db_dir.join("lww_unreconciled"), b"1").unwrap();

        let mut cfg = local_db_cfg(&db_dir);
        cfg.cold_store = Some(cold_store.clone());
        let db = TrajectDb::open(cfg).expect("open db with mounted cold file");
        db.compact_tenant_partitioned(262_144)
            .expect("compact_tenant_partitioned with mounted cold file");

        assert!(
            db_dir.join("lww_unreconciled").exists(),
            "lww_unreconciled must stay when a mounted cold segment is present"
        );
        assert_eq!(
            single_string_cell(
                &db,
                &format!(
                    "SELECT name FROM spans WHERE trace_id = '{}' AND span_id = '{}'",
                    tid_x.to_hex(),
                    sid_x.to_hex()
                )
            ),
            "x_new_cold"
        );
        drop(db);

        let mut store_after =
            trajectdb::storage::columnar_seg::ColumnarStore::open(&segs_dir).unwrap();
        store_after.attach_cold_store(cold_store.clone()).unwrap();
        assert!(
            store_after
                .segments
                .iter()
                .any(|s| s.zonemap.segment_id == cold_id && s.is_cold_remote()),
            "mounted cold segment must keep its exact segment number {cold_id}"
        );
        let mut x_copies = 0usize;
        let mut id_mask = trajectdb::storage::columnar_seg::ColMask::default();
        id_mask.add(trajectdb::storage::columnar_seg::ColMask::TRACE_ID);
        id_mask.add(trajectdb::storage::columnar_seg::ColMask::SPAN_ID);
        for seg in &store_after.segments {
            let proj = seg.read_projected_columns(id_mask).unwrap();
            if let (Some(tids), Some(sids)) = (proj.trace_ids.as_ref(), proj.span_ids.as_ref()) {
                for (i, (&t, &s)) in tids.iter().zip(sids.iter()).enumerate() {
                    if !seg.is_row_deleted(i) && t == tid_x && s == sid_x {
                        x_copies += 1;
                    }
                }
            }
        }
        assert_eq!(
            x_copies, 2,
            "both copies of X (older local + newer cold) must stay stored"
        );
    }

    // Subcase B: Active incremental Iceberg schedule watermark via `db.compact_tenant_partitioned(262_144)`.
    {
        let db_dir = tmp.0.join("watermark_case_db");
        let lake_dir = db_dir.join("exports").join("lake_wm");
        fs::create_dir_all(&lake_dir).unwrap();

        let tid_x = TraceId([0x71; 16]);
        let sid_x = SpanId([0x71; 8]);

        let db = TrajectDb::open(local_db_cfg(&db_dir)).expect("open watermark db");
        let sched = trajectdb::storage::iceberg::IcebergRefreshSchedule::new(
            "spans-wm-barrier",
            "spans",
            lake_dir.to_string_lossy().as_ref(),
            false,
            "SELECT * FROM spans",
            60,
        )
        .unwrap();
        db.add_iceberg_refresh_schedule(sched).unwrap();

        // Batch 1 (below watermark): older copy of X.
        db.ingest_spans(vec![plain_span(
            tid_x,
            sid_x,
            base_ns + 1,
            "x_before_wm",
            SpanStatus::Ok,
            "old_wm",
        )])
        .unwrap();
        db.flush().unwrap();

        let status = db
            .run_iceberg_refresh_schedule_now("spans-wm-barrier")
            .expect("run iceberg schedule to establish watermark");
        assert!(status.watermark_lsn > 0);

        // Batch 2 (above watermark): newer copy of X.
        db.ingest_spans(vec![plain_span(
            tid_x,
            sid_x,
            base_ns + 2,
            "x_after_wm",
            SpanStatus::Ok,
            "new_wm",
        )])
        .unwrap();
        db.flush().unwrap();
        assert!(db_dir.join("lww_unreconciled").exists());

        db.compact_tenant_partitioned(262_144)
            .expect("compact_tenant_partitioned with iceberg watermark");

        assert!(
            db_dir.join("lww_unreconciled").exists(),
            "lww_unreconciled must stay when an incremental Iceberg watermark barrier splits the store"
        );
        assert_eq!(
            single_string_cell(
                &db,
                &format!(
                    "SELECT name FROM spans WHERE trace_id = '{}' AND span_id = '{}'",
                    tid_x.to_hex(),
                    sid_x.to_hex()
                )
            ),
            "x_after_wm"
        );
        drop(db);

        let store_after =
            trajectdb::storage::columnar_seg::ColumnarStore::open(db_dir.join("segments")).unwrap();
        let mut x_copies = 0usize;
        let mut id_mask = trajectdb::storage::columnar_seg::ColMask::default();
        id_mask.add(trajectdb::storage::columnar_seg::ColMask::TRACE_ID);
        id_mask.add(trajectdb::storage::columnar_seg::ColMask::SPAN_ID);
        for seg in &store_after.segments {
            let proj = seg.read_projected_columns(id_mask).unwrap();
            if let (Some(tids), Some(sids)) = (proj.trace_ids.as_ref(), proj.span_ids.as_ref()) {
                for (i, (&t, &s)) in tids.iter().zip(sids.iter()).enumerate() {
                    if !seg.is_row_deleted(i) && t == tid_x && s == sid_x {
                        x_copies += 1;
                    }
                }
            }
        }
        assert_eq!(
            x_copies, 2,
            "both copies of X across the Iceberg watermark barrier must stay stored"
        );
    }
}


#[test]
fn multi_raft_member_flag_on_empty_folder_uses_segment_id_order() {
    let tmp = DirGuard::new("multi_raft_member_empty_folder");
    let db_dir = tmp.0.join("db");
    fs::create_dir_all(&db_dir).unwrap();

    // Open an empty folder with `multi_raft_member = true` (same switch set by
    // `trajectdb --cluster` shard initialization): must NOT create `raft_apply_level.state`,
    // yet must run in segment_id order.
    {
        let mut cfg = local_db_cfg(&db_dir);
        cfg.multi_raft_member = true;
        let db = TrajectDb::open(cfg).expect("open empty db with multi_raft_member=true");
        assert!(
            !db_dir.join("raft_apply_level.state").exists(),
            "opening with multi_raft_member=true must not write raft_apply_level.state"
        );
        drop(db);
    }

    // Seed two segments where the higher segment_id has a LOWER max_lsn (seg1 [10,20] newer_lsn,
    // seg2 [1,5] older_lsn). Under segment_id order (`multi_raft_member=true`), seg2 wins;
    // under standalone write_order (`multi_raft_member=false`), seg1 wins.
    let segs_dir = db_dir.join("segments");
    let base_ns = 1_750_900_000_000_000_000u64;
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    {
        let mut store = ColumnarStore::open(&segs_dir).unwrap();
        let s1 = plain_span(tid, sid, base_ns, "from_higher_lsn_seg1", SpanStatus::Ok, "");
        let s2 = plain_span(tid, sid, base_ns + 1_000, "from_higher_id_seg2", SpanStatus::Ok, "");
        store.flush_spans(&[s1], 10, 20).unwrap();
        store.flush_spans(&[s2], 1, 5).unwrap();
    }
    fs::write(db_dir.join("lww_unreconciled"), b"1").unwrap();

    // Reopen with `multi_raft_member = true` on a folder that has NO `raft_apply_level.state`:
    // segment_id order picks seg2 ("from_higher_id_seg2").
    {
        let mut cfg = local_db_cfg(&db_dir);
        cfg.multi_raft_member = true;
        let db = TrajectDb::open(cfg).expect("open db with multi_raft_member=true");
        assert!(!db_dir.join("raft_apply_level.state").exists());
        assert_eq!(
            single_string_cell(
                &db,
                &format!(
                    "SELECT name FROM spans WHERE trace_id = '{}' AND span_id = '{}'",
                    tid.to_hex(),
                    sid.to_hex()
                )
            ),
            "from_higher_id_seg2",
            "multi_raft_member=true must use segment_id order even without raft_apply_level.state"
        );
    }

    // Sanity check: the exact same folder opened standalone (`multi_raft_member = false`)
    // uses write_order and picks seg1 ("from_higher_lsn_seg1").
    {
        let db = TrajectDb::open(local_db_cfg(&db_dir)).expect("open standalone db");
        assert_eq!(
            single_string_cell(
                &db,
                &format!(
                    "SELECT name FROM spans WHERE trace_id = '{}' AND span_id = '{}'",
                    tid.to_hex(),
                    sid.to_hex()
                )
            ),
            "from_higher_lsn_seg1",
            "standalone open must use write_order"
        );
    }
}

#[test]
fn detached_cold_store_blocks_vacuum_and_offline_compact_preserving_newer_cold_copy() {
    use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};

    let build_three_file_fixture = |root: &Path| -> (PathBuf, Arc<dyn ObjectStore>, TraceId, SpanId, TraceId) {
        let db_dir = root.join("db");
        let segs_dir = db_dir.join("segments");
        let cold_dir = root.join("cold_store");
        fs::create_dir_all(&segs_dir).unwrap();
        let cold_store: Arc<dyn ObjectStore> =
            Arc::new(LocalFsObjectStore::new(&cold_dir).unwrap());

        let base_ns = 1_750_950_000_000_000_000u64;
        let tid_x = TraceId::new_random();
        let sid_x = SpanId::new_random();
        let tid_dead = TraceId::new_random();

        {
            let mut store = ColumnarStore::open(&segs_dir).unwrap();
            // File 1 [1,10]: old copy of X.
            let old_x = plain_span(tid_x, sid_x, base_ns, "old_x", SpanStatus::Ok, "");
            let _f1 = store.flush_spans(&[old_x], 1, 10).unwrap().zonemap.segment_id;

            // File 2 [11,20]: new copy of X -> offloaded to cold store.
            let new_x = plain_span(
                tid_x,
                sid_x,
                base_ns + 1_000,
                "new_x",
                SpanStatus::Ok,
                "",
            );
            let f2 = store.flush_spans(&[new_x], 11, 20).unwrap().zonemap.segment_id;
            let f2_path = segs_dir.join(format!("seg_{f2:08}.tseg"));
            let f2_bytes = fs::read(&f2_path).unwrap();
            let remote_key = format!("cold/seg_{f2:08}.tseg");
            cold_store.put(&remote_key, &f2_bytes).unwrap();
            assert!(
                store
                    .mark_segment_cold(f2, remote_key, cold_store.clone())
                    .unwrap(),
                "file 2 must become a cold segment"
            );

            // File 3 [21,30]: small local filler segment.
            let filler = plain_span(
                TraceId::new_random(),
                SpanId::new_random(),
                base_ns + 2_000,
                "filler",
                SpanStatus::Ok,
                "filler_val",
            );
            let _f3 = store.flush_spans(&[filler], 21, 30).unwrap().zonemap.segment_id;

            // File 4 [31,40]: a local file whose single row we will fully delete via .tdv
            // so we also verify 100%-deleted files can still be retired alone while live files
            // never merge without the cold store.
            let dead = plain_span(
                tid_dead,
                SpanId::new_random(),
                base_ns + 3_000,
                "dead_only",
                SpanStatus::Ok,
                "dead_val",
            );
            let f4 = store.flush_spans(&[dead], 31, 40).unwrap().zonemap.segment_id;
            let f4_path = segs_dir.join(format!("seg_{f4:08}.tseg"));
            let mut f4_seg = trajectdb::storage::columnar_seg::ColumnarSegment::open(&f4_path).unwrap();
            f4_seg.mark_deleted_rows(&[0]).unwrap();
        }
        fs::write(db_dir.join("lww_unreconciled"), b"1").unwrap();
        (db_dir, cold_store, tid_x, sid_x, tid_dead)
    };

    // Case A: VACUUM without cold store must not merge file 1 and file 3 (may only retire 100%-deleted file 4),
    // so reopening with the cold store still shows `new_x`.
    {
        let tmp = DirGuard::new("detached_cold_vacuum");
        let (db_dir, cold_store, tid_x, sid_x, _tid_dead) = build_three_file_fixture(&tmp.0);

        {
            let db = TrajectDb::open(local_db_cfg(&db_dir)).expect("open without cold store");
            assert!(fs::read_to_string(db_dir.join("segments/MANIFEST")).unwrap().contains("cold_seg="));
            db.query("VACUUM").expect("VACUUM without cold store");
            let local_tsegs: usize = fs::read_dir(db_dir.join("segments"))
                .unwrap()
                .filter(|e| {
                    e.as_ref()
                        .ok()
                        .and_then(|d| {
                            d.path()
                                .extension()
                                .and_then(|x| x.to_str())
                                .map(|s| s == "tseg")
                        })
                        .unwrap_or(false)
                })
                .count();
            assert_eq!(
                local_tsegs, 2,
                "VACUUM without cold store must leave live files 1 and 3 unmerged (retiring only 100%-deleted file 4)"
            );
        }

        let mut cfg_with_cold = local_db_cfg(&db_dir);
        cfg_with_cold.cold_store = Some(cold_store);
        let db = TrajectDb::open(cfg_with_cold).expect("reopen with cold store");
        assert_eq!(
            single_string_cell(
                &db,
                &format!(
                    "SELECT name FROM spans WHERE trace_id = '{}' AND span_id = '{}'",
                    tid_x.to_hex(),
                    sid_x.to_hex()
                )
            ),
            "new_x",
            "reopening with cold store after detached VACUUM must show newer cold copy new_x"
        );
    }

    // Case B: Offline `trajectdb compact --tenant-partition` path (no cold store configured)
    // must likewise not merge file 1 and file 3, so reopening with cold store still shows `new_x`.
    {
        let tmp = DirGuard::new("detached_cold_offline_compact");
        let (db_dir, cold_store, tid_x, sid_x, _tid_dead) = build_three_file_fixture(&tmp.0);

        {
            let mut offline_cfg = DbConfig::new(&db_dir);
            offline_cfg.disable_inmem_secondary_indexes = true;
            offline_cfg.max_mmap_segments = 0;
            offline_cfg.enable_query_cache = false;
            let db = TrajectDb::open(offline_cfg).expect("open offline compact without cold store");
            assert!(fs::read_to_string(db_dir.join("segments/MANIFEST")).unwrap().contains("cold_seg="));
            let (segs_in, _ssts_in) = db
                .compact_tenant_partitioned(262_144)
                .expect("offline compact_tenant_partitioned without cold store");
            assert_eq!(
                segs_in, 1,
                "offline compact without cold store must retire only the 100%-deleted file and merge zero live files"
            );
            let local_tsegs: usize = fs::read_dir(db_dir.join("segments"))
                .unwrap()
                .filter(|e| {
                    e.as_ref()
                        .ok()
                        .and_then(|d| {
                            d.path()
                                .extension()
                                .and_then(|x| x.to_str())
                                .map(|s| s == "tseg")
                        })
                        .unwrap_or(false)
                })
                .count();
            assert_eq!(
                local_tsegs, 2,
                "offline compact without cold store must leave live files 1 and 3 unmerged"
            );
        }

        let mut cfg_with_cold = local_db_cfg(&db_dir);
        cfg_with_cold.cold_store = Some(cold_store);
        let db = TrajectDb::open(cfg_with_cold).expect("reopen with cold store");
        assert_eq!(
            single_string_cell(
                &db,
                &format!(
                    "SELECT name FROM spans WHERE trace_id = '{}' AND span_id = '{}'",
                    tid_x.to_hex(),
                    sid_x.to_hex()
                )
            ),
            "new_x",
            "reopening with cold store after detached offline compact must show newer cold copy new_x"
        );
    }
}


// ── Single-file rewrites preserve write order within equal-max_lsn groups ─────────────

struct FourFileFixture {
    db_dir: PathBuf,
    tid_x: TraceId,
    sid_x: SpanId,
    old_x: Span,
    new_x: Span,
    tid_victim: TraceId,
    victim_user: String,
    f2_id: u64,
    f3_id: u64,
    /// Total distinct spans across all four files after victim removal (7 unique spans:
    /// 2 in f1 + 1 filler in f2 + 1 unique X + 1 filler in f3 + 2 in f4).
    expected_live_without_victim: i64,
}

/// Build the four-file equal-`max_lsn` layout:
/// - File 1 (`[1, 7]`): 2 filler spans
/// - File 2 (`[1, 14]`): older unversioned copy of X + victim span (distinct user, no `keep` tag) + 1 filler
/// - File 3 (`[1, 14]`): newer unversioned copy of X + 1 filler
/// - File 4 (`[1, 14]`): 2 filler spans
fn build_four_file_equal_max_lsn_fixture(
    root: &Path,
    base_ns: u64,
    cold_f2_and_f3: Option<&Arc<dyn ObjectStore>>,
) -> FourFileFixture {
    let db_dir = root.join("db");
    let segs_dir = db_dir.join("segments");
    fs::create_dir_all(&segs_dir).unwrap();

    let tid_x = TraceId::new_random();
    let sid_x = SpanId::new_random();
    let tid_victim = TraceId::new_random();
    let sid_victim = SpanId::new_random();
    let victim_user = "user_only_in_file_two".to_string();

    let make_kept_span = |tid: TraceId,
                          sid: SpanId,
                          start_ns: u64,
                          name: &str,
                          status: SpanStatus,
                          output: &str,
                          model: &str,
                          user_id: &str,
                          emb: Vec<f32>,
                          keep: bool|
     -> Span {
        let mut sp = plain_span(tid, sid, start_ns, name, status, "");
        sp.status_message = output.into();
        sp.model = model.into();
        sp.user_id = user_id.into();
        sp.embedding = Some(emb);
        if keep {
            sp.attributes
                .insert("keep".into(), JsonValue::String("yes".into()));
        }
        sp
    };

    let old_x = make_kept_span(
        tid_x,
        sid_x,
        base_ns + 10_000,
        "x_old",
        SpanStatus::Unset,
        "old_x_value",
        "model_old_x",
        "user_shared_x",
        vec![1.0, 0.0, 0.0, 0.0],
        true,
    );
    let new_x = make_kept_span(
        tid_x,
        sid_x,
        base_ns + 20_000,
        "x_new",
        SpanStatus::Ok,
        "new_x_value",
        "model_new_x",
        "user_shared_x",
        vec![1.0, 0.0, 0.0, 0.0],
        true,
    );
    let victim = make_kept_span(
        tid_victim,
        sid_victim,
        base_ns + 11_000,
        "victim_f2",
        SpanStatus::Ok,
        "victim_f2_value",
        "model_victim",
        &victim_user,
        vec![0.0, 0.0, 1.0, 0.0],
        false,
    );

    let f1_spans = vec![
        make_kept_span(
            TraceId::new_random(),
            SpanId::new_random(),
            base_ns + 1_000,
            "f1_a",
            SpanStatus::Ok,
            "f1_out_a",
            "model_filler",
            "user_f1",
            vec![0.0, 1.0, 0.0, 0.0],
            true,
        ),
        make_kept_span(
            TraceId::new_random(),
            SpanId::new_random(),
            base_ns + 2_000,
            "f1_b",
            SpanStatus::Ok,
            "f1_out_b",
            "model_filler",
            "user_f1",
            vec![0.0, 1.0, 0.0, 0.0],
            true,
        ),
    ];
    let f2_spans = vec![
        old_x.clone(),
        victim,
        make_kept_span(
            TraceId::new_random(),
            SpanId::new_random(),
            base_ns + 12_000,
            "f2_keep",
            SpanStatus::Ok,
            "f2_keep_out",
            "model_filler",
            "user_f2_keep",
            vec![0.0, 1.0, 0.0, 0.0],
            true,
        ),
    ];
    let f3_spans = vec![
        new_x.clone(),
        make_kept_span(
            TraceId::new_random(),
            SpanId::new_random(),
            base_ns + 21_000,
            "f3_keep",
            SpanStatus::Ok,
            "f3_keep_out",
            "model_filler",
            "user_f3_keep",
            vec![0.0, 1.0, 0.0, 0.0],
            true,
        ),
    ];
    let f4_spans = vec![
        make_kept_span(
            TraceId::new_random(),
            SpanId::new_random(),
            base_ns + 30_000,
            "f4_a",
            SpanStatus::Ok,
            "f4_out_a",
            "model_filler",
            "user_f4",
            vec![0.0, 1.0, 0.0, 0.0],
            true,
        ),
        make_kept_span(
            TraceId::new_random(),
            SpanId::new_random(),
            base_ns + 31_000,
            "f4_b",
            SpanStatus::Ok,
            "f4_out_b",
            "model_filler",
            "user_f4",
            vec![0.0, 1.0, 0.0, 0.0],
            true,
        ),
    ];

    let mut store = ColumnarStore::open(&segs_dir).unwrap();
    let f1_id = store.flush_spans(&f1_spans, 1, 7).unwrap().zonemap.segment_id;
    let (f2_id, f2_path) = {
        let s = store.flush_spans(&f2_spans, 1, 14).unwrap();
        (s.zonemap.segment_id, s.path.clone())
    };
    let (f3_id, f3_path) = {
        let s = store.flush_spans(&f3_spans, 1, 14).unwrap();
        (s.zonemap.segment_id, s.path.clone())
    };
    let f4_id = store.flush_spans(&f4_spans, 1, 14).unwrap().zonemap.segment_id;
    assert_eq!((f1_id, f2_id, f3_id, f4_id), (1, 2, 3, 4));

    if let Some(cold_store) = cold_f2_and_f3 {
        for (sid, path) in [(f2_id, &f2_path), (f3_id, &f3_path)] {
            let remote_key = format!("cold/seg_{sid:06}.tseg");
            cold_store.put(&remote_key, &fs::read(path).unwrap()).unwrap();
            let tidx_local = tidx_path_for_segment(path);
            if tidx_local.exists() {
                cold_store
                    .put(
                        &format!("cold/seg_{sid:06}.tidx"),
                        &fs::read(&tidx_local).unwrap(),
                    )
                    .unwrap();
            }
            assert!(store
                .mark_segment_cold(sid, remote_key, Arc::clone(cold_store))
                .unwrap());
        }
    }
    drop(store);
    fs::write(db_dir.join("lww_unreconciled"), b"1").unwrap();

    FourFileFixture {
        db_dir,
        tid_x,
        sid_x,
        old_x,
        new_x,
        tid_victim,
        victim_user,
        f2_id,
        f3_id,
        expected_live_without_victim: 7,
    }
}

fn now_unix_nanos_for_test() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64
}

#[allow(clippy::too_many_arguments)]
fn assert_expected_x_via_select_populate_and_vector_search(
    db: &TrajectDb,
    tid_x: TraceId,
    sid_x: SpanId,
    expected_name: &str,
    expected_output: &str,
    expected_model: &str,
    unexpected_model: &str,
    expected_live_total: i64,
    mv_name: &str,
    ctx: &str,
) {
    let tid_hex = tid_x.to_hex();
    let sid_hex = sid_x.to_hex();

    // 1. SQL SELECT sees the expected copy of X and counts each span once.
    let sel = db
        .query(&format!(
            "SELECT name, status_message, model FROM spans WHERE trace_id = '{tid_hex}' AND span_id = '{sid_hex}'"
        ))
        .expect("SELECT X");
    assert_eq!(sel.rows.len(), 1, "{ctx}: expected 1 row for X, got {:?}", sel.rows);
    assert_eq!(
        sel.rows[0],
        vec![
            JsonValue::String(expected_name.into()),
            JsonValue::String(expected_output.into()),
            JsonValue::String(expected_model.into()),
        ],
        "{ctx}: SELECT returned wrong copy of X"
    );
    assert_eq!(
        single_i64_cell(db, "SELECT count() FROM spans"),
        expected_live_total,
        "{ctx}: SELECT count() must count every unique span once"
    );

    // 2. Materialized view POPULATE counts every unique span once and picks the expected copy of X.
    db.query(&format!(
        "CREATE MATERIALIZED VIEW {mv_name} ENGINE = AggregatingMergeTree() ORDER BY model \
         POPULATE AS SELECT model, countState() AS c FROM spans GROUP BY model"
    ))
    .expect("CREATE MATERIALIZED VIEW POPULATE");
    let mv_rows = db
        .query(&format!(
            "SELECT model, countMerge(c) AS cnt FROM {mv_name} GROUP BY model ORDER BY model ASC"
        ))
        .expect("query POPULATE MV");
    let mut mv_total = 0i64;
    let mut saw_expected_model = false;
    for row in &mv_rows.rows {
        let m = row[0].as_str().expect("model string");
        let cnt = row[1].as_i64().expect("count int");
        assert_ne!(
            m, unexpected_model,
            "{ctx}: POPULATE MV must not contain losing model {unexpected_model}: {:?}",
            mv_rows.rows
        );
        if m == expected_model {
            assert_eq!(
                cnt, 1,
                "{ctx}: POPULATE MV must count X exactly once under {expected_model}: {:?}",
                mv_rows.rows
            );
            saw_expected_model = true;
        }
        mv_total += cnt;
    }
    assert!(
        saw_expected_model,
        "{ctx}: POPULATE MV missing winning model {expected_model}: {:?}",
        mv_rows.rows
    );
    assert_eq!(
        mv_total, expected_live_total,
        "{ctx}: POPULATE MV total row count mismatch: {:?}",
        mv_rows.rows
    );

    // 3. Vector search counts every unique span once and returns the expected copy of X first.
    let vec_res = db
        .query(
            "SELECT span_id, name, status_message FROM spans \
             ORDER BY COSINE_DISTANCE(embedding, [1.0, 0.0, 0.0, 0.0]) LIMIT 50",
        )
        .expect("vector search");
    assert_eq!(
        vec_res.rows.len() as i64,
        expected_live_total,
        "{ctx}: vector search must count every unique span once, got {:?}",
        vec_res.rows
    );
    let x_hits: Vec<&Vec<JsonValue>> = vec_res
        .rows
        .iter()
        .filter(|r| r[0].as_str() == Some(sid_hex.as_str()))
        .collect();
    assert_eq!(
        x_hits.len(),
        1,
        "{ctx}: vector search must return span X exactly once, got {x_hits:?}"
    );
    assert_eq!(
        vec_res.rows[0],
        vec![
            JsonValue::String(sid_hex),
            JsonValue::String(expected_name.into()),
            JsonValue::String(expected_output.into()),
        ],
        "{ctx}: vector search top-1 must be winning copy of X"
    );
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if src_path.is_dir() {
            copy_dir_recursive(&src_path, &dst_path);
        } else {
            fs::copy(&src_path, &dst_path).unwrap();
        }
    }
}

#[test]
fn single_file_rewrite_archive_to_tape_preserves_write_order_and_otlp_resend() {
    let tmp = DirGuard::new("sfr_archive_tape_and_otlp");
    let base_ns = now_unix_nanos_for_test().saturating_sub(5 * 86_400 * 1_000_000_000);
    let fx = build_four_file_equal_max_lsn_fixture(&tmp.0, base_ns, None);
    let tape_dir = tmp.0.join("tape");
    fs::create_dir_all(&tape_dir).unwrap();
    let tape_path = tape_dir.join("out.ttape");

    {
        let mut cfg = local_db_cfg(&fx.db_dir);
        cfg.copy_allowed_dir = Some(tape_dir.clone());
        let db = TrajectDb::open(cfg).expect("open db");

        // Trigger step 3: delete one trace in file 2, then ARCHIVE TO TAPE.
        db.query(&format!(
            "DELETE FROM spans WHERE trace_id = '{}'",
            fx.tid_victim.to_hex()
        ))
        .expect("DELETE victim in file 2");
        db.query(&format!("ARCHIVE TO TAPE '{}'", tape_path.display()))
            .expect("ARCHIVE TO TAPE");

        assert_eq!(
            single_string_cell(
                &db,
                &format!(
                    "SELECT status_message FROM spans WHERE trace_id = '{}' AND span_id = '{}'",
                    fx.tid_x.to_hex(),
                    fx.sid_x.to_hex()
                )
            ),
            "new_x_value",
            "ARCHIVE TO TAPE single-file rewrite must preserve new X"
        );
    }

    // Verify file 2 was rewritten alone to a segment ID > file 3 with `replaces_segment_id = Some(2)`
    // while file 3 kept its original segment number.
    {
        let store = ColumnarStore::open(fx.db_dir.join("segments")).unwrap();
        assert!(
            store.segments.iter().all(|s| s.zonemap.segment_id != fx.f2_id),
            "file 2 must have been replaced"
        );
        let f3 = store
            .segments
            .iter()
            .find(|s| s.zonemap.segment_id == fx.f3_id)
            .expect("file 3 must keep its segment ID");
        assert_eq!(f3.zonemap.replaces_segment_id, None);
        let rewritten_f2 = store
            .segments
            .iter()
            .find(|s| s.zonemap.replaces_segment_id == Some(fx.f2_id))
            .expect("rewritten file 2 must carry replaces_segment_id = Some(2)");
        assert!(
            rewritten_f2.zonemap.segment_id > fx.f3_id,
            "rewritten file 2 ({}) must have a higher segment ID than file 3 ({})",
            rewritten_f2.zonemap.segment_id,
            fx.f3_id
        );
        assert_eq!((rewritten_f2.zonemap.min_lsn, rewritten_f2.zonemap.max_lsn), (1, 14));
    }

    // Snapshot the post-step-3 directory to test OTLP resend of old X independently of FINAL.
    let otlp_dir = tmp.0.join("db_otlp_resend");
    copy_dir_recursive(&fx.db_dir, &otlp_dir);
    {
        let db = TrajectDb::open(local_db_cfg(&otlp_dir)).expect("open otlp resend db");
        // Resending identical new_x is a true duplicate against file 3 and is skipped.
        let dup_new = db
            .ingest_spans_otlp_idempotent_as_role(vec![fx.new_x.clone()], None)
            .expect("OTLP duplicate of new X");
        assert_eq!(
            dup_new.len(),
            0,
            "exact OTLP resend of currently-visible new X must be deduplicated"
        );
        // Resending old_x differs from currently-visible new_x (file 3) and must be written,
        // NOT dropped against the higher-numbered single-file rewrite of file 2.
        let inserted = db
            .ingest_spans_otlp_idempotent_as_role(vec![fx.old_x.clone()], None)
            .expect("OTLP resend of old X");
        assert_eq!(
            inserted.len(),
            1,
            "OTLP resend of old X must NOT be dropped as a duplicate of currently-visible new X"
        );
        assert_eq!(
            single_string_cell(
                &db,
                &format!(
                    "SELECT status_message FROM spans WHERE trace_id = '{}' AND span_id = '{}'",
                    fx.tid_x.to_hex(),
                    fx.sid_x.to_hex()
                )
            ),
            "old_x_value",
            "after resending old X via OTLP, SELECT must show the resent old values"
        );
        // A subsequent identical resend of old_x now matches the newly written latest copy.
        let dup_old = db
            .ingest_spans_otlp_idempotent_as_role(vec![fx.old_x.clone()], None)
            .expect("OTLP second resend of old X");
        assert_eq!(
            dup_old.len(),
            0,
            "second identical OTLP resend of old X must now match the latest stored copy"
        );
    }

    // Reopen main post-step-3 DB: verify SELECT, POPULATE, vector search, then OPTIMIZE FINAL.
    {
        let db = TrajectDb::open(local_db_cfg(&fx.db_dir)).expect("reopen after ARCHIVE TO TAPE");
        assert_expected_x_via_select_populate_and_vector_search(
            &db,
            fx.tid_x,
            fx.sid_x,
            "x_new",
            "new_x_value",
            "model_new_x",
            "model_old_x",
            fx.expected_live_without_victim,
            "mv_after_tape",
            "after ARCHIVE TO TAPE + reopen",
        );

        db.query("OPTIMIZE TABLE spans FINAL")
            .expect("OPTIMIZE TABLE spans FINAL");
        assert_eq!(
            single_string_cell(
                &db,
                &format!(
                    "SELECT status_message FROM spans WHERE trace_id = '{}' AND span_id = '{}'",
                    fx.tid_x.to_hex(),
                    fx.sid_x.to_hex()
                )
            ),
            "new_x_value",
            "OPTIMIZE TABLE spans FINAL must keep new X"
        );
        assert_eq!(
            single_i64_cell(
                &db,
                &format!(
                    "SELECT count() FROM spans WHERE trace_id = '{}' AND span_id = '{}'",
                    fx.tid_x.to_hex(),
                    fx.sid_x.to_hex()
                )
            ),
            1,
            "OPTIMIZE TABLE spans FINAL must leave exactly one row for X"
        );
        assert!(
            !fx.db_dir.join("lww_unreconciled").exists(),
            "OPTIMIZE TABLE spans FINAL must clear lww_unreconciled"
        );
    }

    // Confirm only a single physical copy of X remains on disk after FINAL.
    {
        let store = ColumnarStore::open(fx.db_dir.join("segments")).unwrap();
        let mut physical_x = Vec::new();
        for seg in &store.segments {
            assert_eq!(
                seg.zonemap.replaces_segment_id, None,
                "multi-segment FINAL output must never set replaces_segment_id"
            );
            for sp in seg.read_all_spans().unwrap() {
                if sp.trace_id == fx.tid_x && sp.span_id == fx.sid_x {
                    physical_x.push(sp.status_message);
                }
            }
        }
        assert_eq!(
            physical_x,
            vec!["new_x_value".to_string()],
            "FINAL must leave exactly 1 physical copy of X with new_x_value"
        );
    }
}

#[test]
fn single_file_rewrite_apply_retention_cold_store_preserves_write_order() {
    use trajectdb::storage::tiering::RetentionPolicy;

    let tmp = DirGuard::new("sfr_apply_retention_cold");
    let now = now_unix_nanos_for_test();
    let base_ns = now.saturating_sub(10 * 86_400 * 1_000_000_000);
    let fx = build_four_file_equal_max_lsn_fixture(&tmp.0, base_ns, None);
    let cold_dir = tmp.0.join("cold_store");
    fs::create_dir_all(&cold_dir).unwrap();
    let cold_store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&cold_dir).unwrap());

    {
        let mut cfg = local_db_cfg(&fx.db_dir);
        cfg.cold_store = Some(Arc::clone(&cold_store));
        let db = TrajectDb::open(cfg).expect("open db with cold store");

        db.query(&format!(
            "DELETE FROM spans WHERE trace_id = '{}'",
            fx.tid_victim.to_hex()
        ))
        .expect("DELETE victim in file 2");
        db.set_retention_policy(RetentionPolicy {
            policy_id: "to_cold".into(),
            warm_after_secs: Some(86_400),
            cold_after_secs: Some(2 * 86_400),
            tape_after_secs: None,
            expire_after_secs: None,
            keep_eval_scores_forever: true,
            rules: Vec::new(),
            created_ns: now,
        })
        .expect("set retention policy");
        db.query("APPLY RETENTION").expect("APPLY RETENTION to cold store");
    }

    // Verify file 2 was rewritten to a higher segment ID than file 3 and both are cold.
    {
        let mut store = ColumnarStore::open(fx.db_dir.join("segments")).unwrap();
        let mounted = store.attach_cold_store(Arc::clone(&cold_store)).unwrap();
        assert!(mounted >= 2, "expected cold segments mounted, got {mounted}");
        let f3 = store
            .segments
            .iter()
            .find(|s| s.zonemap.segment_id == fx.f3_id)
            .expect("file 3 must keep its segment ID");
        assert!(f3.is_cold_remote());
        let rewritten_f2 = store
            .segments
            .iter()
            .find(|s| s.zonemap.replaces_segment_id == Some(fx.f2_id))
            .expect("rewritten file 2 must carry replaces_segment_id = Some(2)");
        assert!(rewritten_f2.is_cold_remote());
        assert!(rewritten_f2.zonemap.segment_id > fx.f3_id);
    }

    // Reopen with cold store attached and verify SELECT, POPULATE, and vector search.
    let mut reopen_cfg = local_db_cfg(&fx.db_dir);
    reopen_cfg.cold_store = Some(cold_store);
    let db = TrajectDb::open(reopen_cfg).expect("reopen with cold store");
    assert_expected_x_via_select_populate_and_vector_search(
        &db,
        fx.tid_x,
        fx.sid_x,
        "x_new",
        "new_x_value",
        "model_new_x",
        "model_old_x",
        fx.expected_live_without_victim,
        "mv_after_ret_cold",
        "after APPLY RETENTION to cold store + reopen",
    );
}

#[test]
fn single_file_rewrite_retention_rule_mixed_file_two_preserves_write_order() {
    use trajectdb::storage::tiering::{RetentionPolicy, RetentionRule};

    let tmp = DirGuard::new("sfr_retention_rule_mixed_f2");
    let now = now_unix_nanos_for_test();
    let base_ns = now.saturating_sub(10 * 86_400 * 1_000_000_000);
    let fx = build_four_file_equal_max_lsn_fixture(&tmp.0, base_ns, None);

    {
        let db = TrajectDb::open(local_db_cfg(&fx.db_dir)).expect("open db");
        db.set_retention_policy(RetentionPolicy {
            policy_id: "expire_untagged".into(),
            warm_after_secs: None,
            cold_after_secs: None,
            tape_after_secs: None,
            expire_after_secs: Some(2 * 86_400),
            keep_eval_scores_forever: true,
            rules: vec![RetentionRule {
                rule_id: "protect_keep".into(),
                match_field: "keep".into(),
                match_value: Some("yes".into()),
                warm_after_secs: None,
                cold_after_secs: None,
                tape_after_secs: None,
                expire_after_secs: None,
                never_expire: true,
            }],
            created_ns: now,
        })
        .expect("set mixed retention rule policy");
        db.query("APPLY RETENTION").expect("APPLY RETENTION mixed rule");
    }

    // Verify ONLY file 2 was rewritten to a higher segment ID while file 3 kept its number.
    {
        let store = ColumnarStore::open(fx.db_dir.join("segments")).unwrap();
        assert!(store.segments.iter().all(|s| s.zonemap.segment_id != fx.f2_id));
        let f3 = store
            .segments
            .iter()
            .find(|s| s.zonemap.segment_id == fx.f3_id)
            .expect("file 3 must keep its exact segment ID");
        assert_eq!(f3.zonemap.replaces_segment_id, None);
        let rewritten_f2 = store
            .segments
            .iter()
            .find(|s| s.zonemap.replaces_segment_id == Some(fx.f2_id))
            .expect("mixed-rewritten file 2 must carry replaces_segment_id = Some(2)");
        assert!(rewritten_f2.zonemap.segment_id > fx.f3_id);
    }

    let db = TrajectDb::open(local_db_cfg(&fx.db_dir)).expect("reopen after retention rule");
    assert_eq!(
        single_i64_cell(
            &db,
            &format!(
                "SELECT count() FROM spans WHERE trace_id = '{}'",
                fx.tid_victim.to_hex()
            )
        ),
        0,
        "expired victim row in file 2 must be gone"
    );
    assert_expected_x_via_select_populate_and_vector_search(
        &db,
        fx.tid_x,
        fx.sid_x,
        "x_new",
        "new_x_value",
        "model_new_x",
        "model_old_x",
        fx.expected_live_without_victim,
        "mv_after_ret_rule",
        "after mixed retention rule + reopen",
    );
}

#[test]
fn single_file_rewrite_cold_delete_user_file_two_preserves_write_order() {
    let tmp = DirGuard::new("sfr_cold_delete_user_f2");
    let base_ns = now_unix_nanos_for_test().saturating_sub(5 * 86_400 * 1_000_000_000);
    let cold_dir = tmp.0.join("cold_store");
    fs::create_dir_all(&cold_dir).unwrap();
    let cold_store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&cold_dir).unwrap());
    let fx = build_four_file_equal_max_lsn_fixture(&tmp.0, base_ns, Some(&cold_store));

    {
        let mut cfg = local_db_cfg(&fx.db_dir);
        cfg.cold_store = Some(Arc::clone(&cold_store));
        let db = TrajectDb::open(cfg).expect("open db with cold files 2 and 3");

        db.query(&format!("DELETE USER '{}'", fx.victim_user))
            .expect("DELETE USER only in cold file 2");
        assert_eq!(
            single_i64_cell(
                &db,
                &format!("SELECT count() FROM spans WHERE user_id = '{}'", fx.victim_user)
            ),
            0,
            "deleted user rows must be gone immediately"
        );
    }

    // Verify cold file 2 was rewritten to a higher segment ID while cold file 3 kept its number.
    {
        let mut store = ColumnarStore::open(fx.db_dir.join("segments")).unwrap();
        store.attach_cold_store(Arc::clone(&cold_store)).unwrap();
        assert!(store.segments.iter().all(|s| s.zonemap.segment_id != fx.f2_id));
        let f3 = store
            .segments
            .iter()
            .find(|s| s.zonemap.segment_id == fx.f3_id)
            .expect("cold file 3 must keep its segment ID");
        assert!(f3.is_cold_remote());
        assert_eq!(f3.zonemap.replaces_segment_id, None);
        let rewritten_f2 = store
            .segments
            .iter()
            .find(|s| s.zonemap.replaces_segment_id == Some(fx.f2_id))
            .expect("rewritten file 2 must carry replaces_segment_id = Some(2)");
        assert!(rewritten_f2.zonemap.segment_id > fx.f3_id);
    }

    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingObjectStore {
        inner: Arc<dyn ObjectStore>,
        reads: Arc<AtomicUsize>,
    }

    impl ObjectStore for CountingObjectStore {
        fn put(&self, key: &str, data: &[u8]) -> trajectdb::Result<()> {
            self.inner.put(key, data)
        }
        fn put_if_none_match(&self, key: &str, data: &[u8]) -> trajectdb::Result<bool> {
            self.inner.put_if_none_match(key, data)
        }
        fn get(&self, key: &str) -> trajectdb::Result<Vec<u8>> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            self.inner.get(key)
        }
        fn head_size(&self, key: &str) -> trajectdb::Result<Option<u64>> {
            self.inner.head_size(key)
        }
        fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> trajectdb::Result<Vec<u8>> {
            self.reads.fetch_add(1, Ordering::Relaxed);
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

    let otlp_dir = tmp.0.join("db_cold_del_otlp");
    copy_dir_recursive(&fx.db_dir, &otlp_dir);

    let mut reopen_cfg = local_db_cfg(&fx.db_dir);
    reopen_cfg.cold_store = Some(Arc::clone(&cold_store));
    let db = TrajectDb::open(reopen_cfg).expect("reopen after cold DELETE USER");
    assert_eq!(
        single_i64_cell(
            &db,
            &format!("SELECT count() FROM spans WHERE user_id = '{}'", fx.victim_user)
        ),
        0,
        "deleted user rows must stay gone after reopen"
    );
    assert_expected_x_via_select_populate_and_vector_search(
        &db,
        fx.tid_x,
        fx.sid_x,
        "x_new",
        "new_x_value",
        "model_new_x",
        "model_old_x",
        fx.expected_live_without_victim,
        "mv_after_cold_del_user",
        "after cold DELETE USER + reopen",
    );
    drop(db);

    // Resending old X via OTLP while file 2 is local (rewritten) and file 3 is cold (higher
    // write-order key) must store old X rather than dropping it against local file 2, and must
    // inspect only file 3's in-memory zonemap with zero cold-bucket reads.
    let cold_reads = Arc::new(AtomicUsize::new(0));
    let counting_cold: Arc<dyn ObjectStore> = Arc::new(CountingObjectStore {
        inner: cold_store,
        reads: Arc::clone(&cold_reads),
    });
    let mut otlp_cfg = local_db_cfg(&otlp_dir);
    otlp_cfg.cold_store = Some(counting_cold);
    let otlp_db = TrajectDb::open(otlp_cfg).expect("open cold DELETE USER db for OTLP resend");
    let reads_before = cold_reads.load(Ordering::Relaxed);
    let inserted = otlp_db
        .ingest_spans_otlp_idempotent_as_role(vec![fx.old_x.clone()], None)
        .expect("OTLP resend of old X with cold file 3");
    let reads_after = cold_reads.load(Ordering::Relaxed);
    assert_eq!(
        reads_after, reads_before,
        "OTLP dedup check against cold file must inspect zonemap only with zero bucket reads"
    );
    assert_eq!(
        inserted.len(),
        1,
        "OTLP resend of old X must be stored when a higher-key cold file may hold X"
    );
    assert_eq!(
        single_string_cell(
            &otlp_db,
            &format!(
                "SELECT status_message FROM spans WHERE trace_id = '{}' AND span_id = '{}'",
                fx.tid_x.to_hex(),
                fx.sid_x.to_hex()
            )
        ),
        "old_x_value",
        "after OTLP resend of old X with cold file 3, SELECT must show the resent old values"
    );
    let dup_old = otlp_db
        .ingest_spans_otlp_idempotent_as_role(vec![fx.old_x.clone()], None)
        .expect("second identical OTLP resend of old X");
    assert_eq!(
        dup_old.len(),
        0,
        "second identical OTLP resend of old X must match the newly stored copy"
    );
}

#[test]
fn single_file_rewrite_shards_switch_to_write_order_at_apply_level_3() {
    use trajectdb::cluster::apply_level::{encode_apply_level_state, LEVEL_SPAN_WRITE_ORDER};

    let base_ns = now_unix_nanos_for_test().saturating_sub(5 * 86_400 * 1_000_000_000);

    for level in [1u32, 2, 3] {
        let is_l3 = level >= LEVEL_SPAN_WRITE_ORDER;
        let (exp_name, exp_out, exp_model, unexp_model) = if is_l3 {
            ("x_new", "new_x_value", "model_new_x", "model_old_x")
        } else {
            ("x_old", "old_x_value", "model_old_x", "model_new_x")
        };

        // Case A: Rewriting cold file 2 on a shard at levels 1 and 2 omits tag 14 and keeps
        // v1.13.2 segment-ID order (`x_old`); at level 3 it writes tag 14 (`Some(f2_id)`) and
        // reads `x_new`.
        {
            let tmp = DirGuard::new(&format!("sfr_shard_write_l{level}"));
            let cold_dir = tmp.0.join("cold_store");
            fs::create_dir_all(&cold_dir).unwrap();
            let cold_store: Arc<dyn ObjectStore> =
                Arc::new(LocalFsObjectStore::new(&cold_dir).unwrap());
            let fx = build_four_file_equal_max_lsn_fixture(&tmp.0, base_ns, Some(&cold_store));
            fs::write(
                fx.db_dir.join("raft_apply_level.state"),
                encode_apply_level_state(level),
            )
            .unwrap();

            let mut cfg = local_db_cfg(&fx.db_dir);
            cfg.cold_store = Some(Arc::clone(&cold_store));
            let db = TrajectDb::open(cfg).expect("open shard db");
            db.query(&format!("DELETE USER '{}'", fx.victim_user))
                .expect("DELETE USER on shard");
            drop(db);

            {
                let mut store = ColumnarStore::open(fx.db_dir.join("segments")).unwrap();
                store.attach_cold_store(Arc::clone(&cold_store)).unwrap();
                let rewritten = store
                    .segments
                    .iter()
                    .find(|s| s.zonemap.segment_id > fx.f3_id && s.zonemap.segment_id != 4)
                    .expect("rewritten file 2 must have highest segment ID");
                let expected_replaces = is_l3.then_some(fx.f2_id);
                assert_eq!(
                    rewritten.zonemap.replaces_segment_id, expected_replaces,
                    "shard at level {level} replaces_segment_id mismatch"
                );
            }

            let mut reopen_cfg = local_db_cfg(&fx.db_dir);
            reopen_cfg.cold_store = Some(cold_store);
            let db = TrajectDb::open(reopen_cfg).expect("reopen shard db");
            assert_expected_x_via_select_populate_and_vector_search(
                &db,
                fx.tid_x,
                fx.sid_x,
                exp_name,
                exp_out,
                exp_model,
                unexp_model,
                fx.expected_live_without_victim,
                &format!("mv_shard_w_l{level}"),
                &format!("shard write+read at level {level}"),
            );
        }

        // Case B: A rewritten segment on disk carrying `replaces_segment_id = Some(2)` is ignored
        // at levels 1 and 2 (`x_old`) and honored at level 3 (`x_new`).
        {
            let tmp = DirGuard::new(&format!("sfr_shard_read_l{level}"));
            let fx = build_four_file_equal_max_lsn_fixture(&tmp.0, base_ns, None);
            let tape_dir = tmp.0.join("tape");
            fs::create_dir_all(&tape_dir).unwrap();
            let tape_path = tape_dir.join("out.ttape");

            // Rewrite file 2 in standalone mode so segment 5 carries `replaces_segment_id = Some(2)`.
            {
                let mut cfg = local_db_cfg(&fx.db_dir);
                cfg.copy_allowed_dir = Some(tape_dir);
                let db = TrajectDb::open(cfg).expect("open standalone db");
                db.query(&format!(
                    "DELETE FROM spans WHERE trace_id = '{}'",
                    fx.tid_victim.to_hex()
                ))
                .expect("DELETE victim");
                db.query(&format!("ARCHIVE TO TAPE '{}'", tape_path.display()))
                    .expect("ARCHIVE TO TAPE");
            }

            // Confirm tag 14 is present on disk, then switch the folder to a shard at `level`.
            {
                let store = ColumnarStore::open(fx.db_dir.join("segments")).unwrap();
                assert!(
                    store
                        .segments
                        .iter()
                        .any(|s| s.zonemap.replaces_segment_id == Some(fx.f2_id)
                            && s.zonemap.segment_id > fx.f3_id),
                    "precondition: rewritten file 2 must carry replaces_segment_id = Some(2)"
                );
            }
            fs::write(
                fx.db_dir.join("raft_apply_level.state"),
                encode_apply_level_state(level),
            )
            .unwrap();

            let db = TrajectDb::open(local_db_cfg(&fx.db_dir))
                .expect("open shard db over tagged segment");
            assert_expected_x_via_select_populate_and_vector_search(
                &db,
                fx.tid_x,
                fx.sid_x,
                exp_name,
                exp_out,
                exp_model,
                unexp_model,
                fx.expected_live_without_victim,
                &format!("mv_shard_r_l{level}"),
                &format!("shard read over tag 14 at level {level}"),
            );
        }
    }
}

#[test]
fn single_file_rewrite_publish_and_compact_once_preserves_write_order() {
    let tmp = DirGuard::new("sfr_publish_compact_once");
    let base_ns = now_unix_nanos_for_test().saturating_sub(5 * 86_400 * 1_000_000_000);
    let fx = build_four_file_equal_max_lsn_fixture(&tmp.0, base_ns, None);
    let obj_dir = tmp.0.join("obj_store");
    let scratch_dir = tmp.0.join("compactor_scratch");
    fs::create_dir_all(&obj_dir).unwrap();
    fs::create_dir_all(&scratch_dir).unwrap();
    let obj_store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    let prefix = "trajectdb/sfr_publish_compact_once";

    // Delete victim row in file 2 so publishing rewrites file 2 alone with a higher segment ID.
    {
        let db = TrajectDb::open(local_db_cfg(&fx.db_dir)).expect("open local db");
        db.query(&format!(
            "DELETE FROM spans WHERE trace_id = '{}'",
            fx.tid_victim.to_hex()
        ))
        .expect("DELETE victim in file 2");
    }

    {
        let mut store = ColumnarStore::open(fx.db_dir.join("segments")).unwrap();
        store
            .publish_local_segments_to_object_store(Arc::clone(&obj_store), prefix, "writer-1")
            .expect("publish_local_segments_to_object_store");
    }

    // Verify manifest stays v1.13.2-compatible while the uploaded replacement .tseg carries tag 14.
    let catalog = ManifestCatalog::new(Arc::clone(&obj_store), prefix);
    let manifest_before = catalog.load_latest().unwrap().expect("manifest after publish");
    let manifest_keys = obj_store.list(&format!("{prefix}/manifests")).unwrap();
    assert!(!manifest_keys.is_empty());
    for mk in &manifest_keys {
        let raw = String::from_utf8(obj_store.get(mk).unwrap()).unwrap();
        assert!(
            !raw.contains("replaces_segment_id"),
            "object-store manifest must not serialize replaces_segment_id"
        );
    }
    let published_segs = manifest_before.all_segments(obj_store.as_ref()).unwrap();
    assert_eq!(published_segs.len(), 4);
    assert!(published_segs.iter().all(|s| s.segment_id != fx.f2_id));
    let rewritten_entry = published_segs
        .iter()
        .find(|s| s.segment_id > 4)
        .expect("rewritten file 2 must have segment_id > 4");
    let reopened_remote = trajectdb::storage::columnar_seg::ColumnarSegment::open_remote(
        scratch_dir.join(&rewritten_entry.filename),
        rewritten_entry.object_key.clone(),
        rewritten_entry.file_size_bytes,
        Arc::clone(&obj_store),
        None,
    )
    .unwrap();
    assert_eq!(reopened_remote.zonemap.replaces_segment_id, Some(fx.f2_id));
    assert_eq!(
        (reopened_remote.zonemap.min_lsn, reopened_remote.zonemap.max_lsn),
        (1, 14)
    );

    // Run StatelessCompactor::compact_once across all four files: must order by opened files so
    // new X in file 3 beats old X in rewritten file 2 (seg 5).
    let compactor = StatelessCompactor::new(
        "worker-sfr-1",
        Arc::clone(&obj_store),
        prefix,
        &scratch_dir,
        None,
    )
    .unwrap();
    let rep = compactor.compact_once(16, 100_000).unwrap();
    assert!(rep.committed, "compact_once must commit the 4-segment merge");
    assert_eq!(rep.input_segments, 4);

    let manifest_after = catalog.load_latest().unwrap().expect("manifest after compact");
    let after_segs = manifest_after.all_segments(obj_store.as_ref()).unwrap();
    assert_eq!(after_segs.len(), 1, "all 4 files must compact into 1 output file");
    let compacted_seg = trajectdb::storage::columnar_seg::ColumnarSegment::open_remote(
        scratch_dir.join(&after_segs[0].filename),
        after_segs[0].object_key.clone(),
        after_segs[0].file_size_bytes,
        Arc::clone(&obj_store),
        None,
    )
    .unwrap();
    assert_eq!(
        compacted_seg.zonemap.replaces_segment_id, None,
        "multi-segment compaction output must never set replaces_segment_id"
    );

    // Reopen from object storage and verify SELECT, POPULATE, and vector search see new X once.
    let db = TrajectDb::open(object_store_db_cfg(
        &tmp.0.join("reopen_after_compact"),
        Arc::clone(&obj_store),
        prefix,
    ))
    .expect("reopen object-store db after compact_once");
    assert_eq!(
        single_i64_cell(
            &db,
            &format!(
                "SELECT count() FROM spans WHERE trace_id = '{}'",
                fx.tid_victim.to_hex()
            )
        ),
        0,
        "deleted victim row must stay absent after publish + compact_once"
    );
    assert_expected_x_via_select_populate_and_vector_search(
        &db,
        fx.tid_x,
        fx.sid_x,
        "x_new",
        "new_x_value",
        "model_new_x",
        "model_old_x",
        fx.expected_live_without_victim,
        "mv_after_s3_compact",
        "after publish + compact_once + reopen",
    );
    drop(db);

    let db2 = TrajectDb::open(object_store_db_cfg(
        &tmp.0.join("reopen_after_compact_2"),
        obj_store,
        prefix,
    ))
    .expect("second reopen after compact_once");
    assert_expected_x_via_select_populate_and_vector_search(
        &db2,
        fx.tid_x,
        fx.sid_x,
        "x_new",
        "new_x_value",
        "model_new_x",
        "model_old_x",
        fx.expected_live_without_victim,
        "mv_after_s3_compact_2",
        "after publish + compact_once + second reopen",
    );
}

#[test]
fn single_file_rewrite_publish_and_compact_once_pinned_file_three_and_later_file() {
    let tmp = DirGuard::new("sfr_publish_compact_pinned_f3");
    let base_ns = now_unix_nanos_for_test().saturating_sub(5 * 86_400 * 1_000_000_000);
    let fx = build_four_file_equal_max_lsn_fixture(&tmp.0, base_ns, None);
    let obj_dir = tmp.0.join("obj_store");
    let scratch_dir = tmp.0.join("compactor_scratch");
    fs::create_dir_all(&obj_dir).unwrap();
    fs::create_dir_all(&scratch_dir).unwrap();
    let obj_store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    let prefix = "trajectdb/sfr_publish_compact_pinned";

    let make_later_span = |start_ns: u64, name: &str| {
        let mut sp = plain_span(
            TraceId::new_random(),
            SpanId::new_random(),
            start_ns,
            name,
            SpanStatus::Ok,
            "",
        );
        sp.status_message = format!("{name}_out");
        sp.model = "model_filler".into();
        sp.user_id = format!("user_{name}");
        sp.embedding = Some(vec![0.0, 1.0, 0.0, 0.0]);
        sp
    };

    // Add the later file [15, 16] (seg 5) before deleting in file 2 and publishing.
    let f5_id = {
        let mut store = ColumnarStore::open(fx.db_dir.join("segments")).unwrap();
        let s5 = store
            .flush_spans(&[make_later_span(base_ns + 40_000, "f5_later")], 15, 16)
            .unwrap();
        s5.zonemap.segment_id
    };
    assert_eq!(f5_id, 5);

    // Delete victim row in file 2, then publish all local files to object storage.
    {
        let db = TrajectDb::open(local_db_cfg(&fx.db_dir)).expect("open local db");
        db.query(&format!(
            "DELETE FROM spans WHERE trace_id = '{}'",
            fx.tid_victim.to_hex()
        ))
        .expect("DELETE victim in file 2");
    }
    {
        let mut store = ColumnarStore::open(fx.db_dir.join("segments")).unwrap();
        store
            .publish_local_segments_to_object_store(Arc::clone(&obj_store), prefix, "writer-1")
            .expect("publish_local_segments_to_object_store");
    }

    let expected_5files_total = fx.expected_live_without_victim + 1;

    // Live reader before compact_once sees new X once across SELECT, POPULATE, and vector search.
    let db_live = TrajectDb::open(object_store_db_cfg(
        &tmp.0.join("reader_live"),
        Arc::clone(&obj_store),
        prefix,
    ))
    .expect("open live object-store reader");
    assert_expected_x_via_select_populate_and_vector_search(
        &db_live,
        fx.tid_x,
        fx.sid_x,
        "x_new",
        "new_x_value",
        "model_new_x",
        "model_old_x",
        expected_5files_total,
        "mv_before_pinned_compact",
        "before compact_once with pinned file 3",
    );

    // Pin file 3 and run compact_once: initial choice [seg 4 [1,14], seg 6 [1,14] (replaces=2),
    // seg 5 [15,16]] starts inside equal-max_lsn=14 and holds a single-file rewrite, so
    // compact_once must re-choose without starting there and must NOT promote old X over file 3.
    let f3_id = fx.f3_id;
    let compactor = StatelessCompactor::new(
        "worker-sfr-pinned",
        Arc::clone(&obj_store),
        prefix,
        &scratch_dir,
        None,
    )
    .unwrap()
    .with_segment_pin_checker(Arc::new(move |sid| sid == f3_id));

    let rep = compactor.compact_once(16, 100_000).unwrap();
    assert!(
        !rep.committed,
        "compact_once must not merge a slice starting inside equal-max_lsn=14 holding rewritten file 2"
    );

    db_live
        .refresh_object_store_manifest()
        .expect("refresh live reader after pinned compact_once");
    assert_expected_x_via_select_populate_and_vector_search(
        &db_live,
        fx.tid_x,
        fx.sid_x,
        "x_new",
        "new_x_value",
        "model_new_x",
        "model_old_x",
        expected_5files_total,
        "mv_live_after_pinned_compact",
        "live reader after pinned compact_once",
    );

    let db_reopen = TrajectDb::open(object_store_db_cfg(
        &tmp.0.join("reopen_after_pinned_compact"),
        Arc::clone(&obj_store),
        prefix,
    ))
    .expect("reopen after pinned compact_once");
    assert_expected_x_via_select_populate_and_vector_search(
        &db_reopen,
        fx.tid_x,
        fx.sid_x,
        "x_new",
        "new_x_value",
        "model_new_x",
        "model_old_x",
        expected_5files_total,
        "mv_reopen_after_pinned_compact",
        "reopen after pinned compact_once",
    );
    drop(db_reopen);

    // Add a second later file [17, 18] so re-choosing without starting inside max_lsn=14 commits
    // ONLY the safe later slice [15, 16] + [17, 18] while leaving group 14 and pinned file 3 intact.
    {
        let mut store = ColumnarStore::open(fx.db_dir.join("segments")).unwrap();
        let s7 = store
            .flush_spans(&[make_later_span(base_ns + 50_000, "f7_later")], 17, 18)
            .unwrap();
        assert_eq!(s7.zonemap.segment_id, 7);
        store
            .publish_local_segments_to_object_store(Arc::clone(&obj_store), prefix, "writer-2")
            .expect("publish [17, 18]");
    }
    let rep2 = compactor.compact_once(16, 100_000).unwrap();
    assert!(
        rep2.committed,
        "compact_once must re-choose and commit the safe later files [15,16] + [17,18]"
    );
    assert_eq!(
        rep2.input_segments, 2,
        "re-chosen batch must merge only the two later files without touching equal-max_lsn=14"
    );

    let catalog = ManifestCatalog::new(Arc::clone(&obj_store), prefix);
    let latest_segs = catalog
        .load_latest()
        .unwrap()
        .unwrap()
        .all_segments(obj_store.as_ref())
        .unwrap();
    assert!(
        latest_segs.iter().any(|s| s.segment_id == f3_id),
        "pinned file 3 must remain active"
    );
    assert_eq!(
        latest_segs.iter().filter(|s| s.max_lsn == 14).count(),
        3,
        "all three equal-max_lsn=14 files must stay untouched when file 3 is pinned"
    );

    let expected_6files_total = expected_5files_total + 1;
    db_live
        .refresh_object_store_manifest()
        .expect("refresh live reader after re-chosen compact_once");
    assert_expected_x_via_select_populate_and_vector_search(
        &db_live,
        fx.tid_x,
        fx.sid_x,
        "x_new",
        "new_x_value",
        "model_new_x",
        "model_old_x",
        expected_6files_total,
        "mv_live_after_rechosen_compact",
        "live reader after re-chosen compact_once",
    );
    drop(db_live);

    let db_final = TrajectDb::open(object_store_db_cfg(
        &tmp.0.join("reopen_after_rechosen_compact"),
        obj_store,
        prefix,
    ))
    .expect("reopen after re-chosen compact_once");
    assert_expected_x_via_select_populate_and_vector_search(
        &db_final,
        fx.tid_x,
        fx.sid_x,
        "x_new",
        "new_x_value",
        "model_new_x",
        "model_old_x",
        expected_6files_total,
        "mv_reopen_after_rechosen_compact",
        "reopen after re-chosen compact_once",
    );
}

#[test]
fn single_file_rewrite_vacuum_reclaim_offload_restore_from_tape_preserves_write_order() {
    let tmp = DirGuard::new("sfr_vacuum_reclaim_offload_restore");
    let db_dir = tmp.0.join("db");
    let segs_dir = db_dir.join("segments");
    let tape_dir = tmp.0.join("tape");
    fs::create_dir_all(&segs_dir).unwrap();
    fs::create_dir_all(&tape_dir).unwrap();
    let tape_path = tape_dir.join("file3_offload.ttape");

    let base_ns = now_unix_nanos_for_test().saturating_sub(5 * 86_400 * 1_000_000_000);
    let tid_x = TraceId::new_random();
    let sid_x = SpanId::new_random();
    let tid_victim = TraceId::new_random();
    let sid_victim = SpanId::new_random();

    let make_span = |tid: TraceId,
                     sid: SpanId,
                     start_ns: u64,
                     name: &str,
                     status: SpanStatus,
                     output: &str,
                     model: &str,
                     emb: Vec<f32>|
     -> Span {
        let mut sp = plain_span(tid, sid, start_ns, name, status, "");
        sp.status_message = output.into();
        sp.model = model.into();
        sp.embedding = Some(emb);
        sp
    };

    // File 2 ([1, 14], later start_ns) holds older X + victim + filler.
    // File 3 ([1, 14], earlier start_ns <= cutoff) holds newer X + filler so
    // `ARCHIVE TO TAPE '...' BEFORE <cutoff> OFFLOAD` offloads ONLY file 3.
    let cutoff_ns = base_ns + 5_000;
    let f2_spans = vec![
        make_span(
            tid_x,
            sid_x,
            base_ns + 20_000,
            "x_old",
            SpanStatus::Unset,
            "old_x_value",
            "model_old_x",
            vec![1.0, 0.0, 0.0, 0.0],
        ),
        make_span(
            tid_victim,
            sid_victim,
            base_ns + 21_000,
            "victim_f2",
            SpanStatus::Ok,
            "victim_f2_value",
            "model_victim",
            vec![0.0, 0.0, 1.0, 0.0],
        ),
        make_span(
            TraceId::new_random(),
            SpanId::new_random(),
            base_ns + 22_000,
            "f2_keep",
            SpanStatus::Ok,
            "f2_keep_out",
            "model_filler",
            vec![0.0, 1.0, 0.0, 0.0],
        ),
    ];
    let f3_spans = vec![
        make_span(
            tid_x,
            sid_x,
            base_ns + 1_000,
            "x_new",
            SpanStatus::Ok,
            "new_x_value",
            "model_new_x",
            vec![1.0, 0.0, 0.0, 0.0],
        ),
        make_span(
            TraceId::new_random(),
            SpanId::new_random(),
            base_ns + 2_000,
            "f3_keep",
            SpanStatus::Ok,
            "f3_keep_out",
            "model_filler",
            vec![0.0, 1.0, 0.0, 0.0],
        ),
    ];

    let (f2_id, f3_id) = {
        let mut store = ColumnarStore::open(&segs_dir).unwrap();
        let id2 = store.flush_spans(&f2_spans, 1, 14).unwrap().zonemap.segment_id;
        let id3 = store.flush_spans(&f3_spans, 1, 14).unwrap().zonemap.segment_id;
        assert!(id2 < id3);
        (id2, id3)
    };
    fs::write(db_dir.join("lww_unreconciled"), b"1").unwrap();

    // Exact order: offload file 3 to tape, delete a row in file 2, VACUUM (reclaims file 2 alone
    // to a new higher segment ID), then RESTORE FROM TAPE (brings file 3 back).
    {
        let mut cfg = local_db_cfg(&db_dir);
        cfg.copy_allowed_dir = Some(tape_dir.clone());
        let db = TrajectDb::open(cfg).expect("open db");

        db.query(&format!(
            "ARCHIVE TO TAPE '{}' BEFORE {cutoff_ns} OFFLOAD",
            tape_path.display()
        ))
        .expect("ARCHIVE TO TAPE BEFORE OFFLOAD");

        db.query(&format!(
            "DELETE FROM spans WHERE trace_id = '{}'",
            tid_victim.to_hex()
        ))
        .expect("DELETE victim in file 2");

        db.query("VACUUM").expect("VACUUM single-file delete reclaim");

        db.query(&format!("RESTORE FROM TAPE '{}'", tape_path.display()))
            .expect("RESTORE FROM TAPE");

        assert_expected_x_via_select_populate_and_vector_search(
            &db,
            tid_x,
            sid_x,
            "x_new",
            "new_x_value",
            "model_new_x",
            "model_old_x",
            3,
            "mv_after_vacuum_offload_restore",
            "after OFFLOAD + DELETE + VACUUM + RESTORE FROM TAPE",
        );
    }

    // Verify rewritten file 2 carries replaces_segment_id = Some(f2_id) with segment_id > f3_id,
    // while restored file 3 kept its exact original segment ID.
    {
        let store = ColumnarStore::open(&segs_dir).unwrap();
        assert!(store.segments.iter().all(|s| s.zonemap.segment_id != f2_id));
        let f3 = store
            .segments
            .iter()
            .find(|s| s.zonemap.segment_id == f3_id)
            .expect("restored file 3 must keep its original segment ID");
        assert_eq!(f3.zonemap.replaces_segment_id, None);
        let rewritten_f2 = store
            .segments
            .iter()
            .find(|s| s.zonemap.replaces_segment_id == Some(f2_id))
            .expect("VACUUM single-file delete reclaim must set replaces_segment_id = Some(f2_id)");
        assert!(
            rewritten_f2.zonemap.segment_id > f3_id,
            "rewritten file 2 ({}) must have a higher segment ID than file 3 ({f3_id})",
            rewritten_f2.zonemap.segment_id
        );
        assert_eq!(
            (rewritten_f2.zonemap.min_lsn, rewritten_f2.zonemap.max_lsn),
            (1, 14)
        );
    }

    // Reopen from disk and confirm SELECT, POPULATE, vector search, and FINAL all keep new X.
    {
        let db = TrajectDb::open(local_db_cfg(&db_dir)).expect("reopen after restore");
        assert_expected_x_via_select_populate_and_vector_search(
            &db,
            tid_x,
            sid_x,
            "x_new",
            "new_x_value",
            "model_new_x",
            "model_old_x",
            3,
            "mv_reopen_after_vacuum_offload_restore",
            "after reopen following OFFLOAD + VACUUM + RESTORE",
        );
        db.query("OPTIMIZE TABLE spans FINAL")
            .expect("OPTIMIZE TABLE spans FINAL");
        assert_eq!(
            single_string_cell(
                &db,
                &format!(
                    "SELECT status_message FROM spans WHERE trace_id = '{}' AND span_id = '{}'",
                    tid_x.to_hex(),
                    sid_x.to_hex()
                )
            ),
            "new_x_value",
            "FINAL must keep new X"
        );
    }

    // Multi-segment merge (FINAL) must never set replaces_segment_id.
    {
        let store = ColumnarStore::open(&segs_dir).unwrap();
        assert!(store.segments.iter().all(|s| s.zonemap.replaces_segment_id.is_none()));
    }
}

#[test]
fn single_file_rewrite_final_offload_restore_from_tape_preserves_write_order() {
    let tmp = DirGuard::new("sfr_final_offload_restore");
    let db_dir = tmp.0.join("db");
    let segs_dir = db_dir.join("segments");
    let tape_dir = tmp.0.join("tape");
    fs::create_dir_all(&segs_dir).unwrap();
    fs::create_dir_all(&tape_dir).unwrap();
    let tape_path = tape_dir.join("file3_offload_final.ttape");

    let base_ns = now_unix_nanos_for_test().saturating_sub(5 * 86_400 * 1_000_000_000);
    let tid_x = TraceId::new_random();
    let sid_x = SpanId::new_random();
    let tid_victim = TraceId::new_random();
    let sid_victim = SpanId::new_random();

    let make_span = |tid: TraceId,
                     sid: SpanId,
                     start_ns: u64,
                     name: &str,
                     status: SpanStatus,
                     output: &str,
                     model: &str,
                     emb: Vec<f32>|
     -> Span {
        let mut sp = plain_span(tid, sid, start_ns, name, status, "");
        sp.status_message = output.into();
        sp.model = model.into();
        sp.embedding = Some(emb);
        sp
    };

    // File 2 ([1, 14], later start_ns) holds older X (no _version) + victim + filler (with
    // `_version=1` so restoring file 3 re-enables read-time LWW dedup automatically).
    // File 3 ([1, 14], earlier start_ns <= cutoff) holds newer X (no _version) + filler so
    // `ARCHIVE TO TAPE '...' BEFORE <cutoff> OFFLOAD` offloads ONLY file 3.
    let cutoff_ns = base_ns + 5_000;
    let mut f2_keep = make_span(
        TraceId::new_random(),
        SpanId::new_random(),
        base_ns + 22_000,
        "f2_keep",
        SpanStatus::Ok,
        "f2_keep_out",
        "model_filler",
        vec![0.0, 1.0, 0.0, 0.0],
    );
    f2_keep.attributes.insert("_version".into(), JsonValue::Int(1));
    let f2_spans = vec![
        make_span(
            tid_x,
            sid_x,
            base_ns + 20_000,
            "x_old",
            SpanStatus::Unset,
            "old_x_value",
            "model_old_x",
            vec![1.0, 0.0, 0.0, 0.0],
        ),
        make_span(
            tid_victim,
            sid_victim,
            base_ns + 21_000,
            "victim_f2",
            SpanStatus::Ok,
            "victim_f2_value",
            "model_victim",
            vec![0.0, 0.0, 1.0, 0.0],
        ),
        f2_keep,
    ];
    let f3_spans = vec![
        make_span(
            tid_x,
            sid_x,
            base_ns + 1_000,
            "x_new",
            SpanStatus::Ok,
            "new_x_value",
            "model_new_x",
            vec![1.0, 0.0, 0.0, 0.0],
        ),
        make_span(
            TraceId::new_random(),
            SpanId::new_random(),
            base_ns + 2_000,
            "f3_keep",
            SpanStatus::Ok,
            "f3_keep_out",
            "model_filler",
            vec![0.0, 1.0, 0.0, 0.0],
        ),
    ];

    let (f2_id, f3_id) = {
        let mut store = ColumnarStore::open(&segs_dir).unwrap();
        let id2 = store.flush_spans(&f2_spans, 1, 14).unwrap().zonemap.segment_id;
        let id3 = store.flush_spans(&f3_spans, 1, 14).unwrap().zonemap.segment_id;
        assert!(id2 < id3);
        (id2, id3)
    };
    fs::write(db_dir.join("lww_unreconciled"), b"1").unwrap();

    // Offload file 3 to tape, delete a row in file 2, run OPTIMIZE TABLE spans FINAL (which runs
    // tenant-partitioned compaction over ONLY file 2), then RESTORE FROM TAPE (brings file 3 back).
    {
        let mut cfg = local_db_cfg(&db_dir);
        cfg.copy_allowed_dir = Some(tape_dir.clone());
        let db = TrajectDb::open(cfg).expect("open db");

        db.query(&format!(
            "ARCHIVE TO TAPE '{}' BEFORE {cutoff_ns} OFFLOAD",
            tape_path.display()
        ))
        .expect("ARCHIVE TO TAPE BEFORE OFFLOAD");

        db.query(&format!(
            "DELETE FROM spans WHERE trace_id = '{}'",
            tid_victim.to_hex()
        ))
        .expect("DELETE victim in file 2");

        db.query("OPTIMIZE TABLE spans FINAL")
            .expect("OPTIMIZE TABLE spans FINAL on single remaining file 2");

        db.query(&format!("RESTORE FROM TAPE '{}'", tape_path.display()))
            .expect("RESTORE FROM TAPE");

        assert_expected_x_via_select_populate_and_vector_search(
            &db,
            tid_x,
            sid_x,
            "x_new",
            "new_x_value",
            "model_new_x",
            "model_old_x",
            3,
            "mv_after_final_offload_restore",
            "after OFFLOAD + DELETE + FINAL + RESTORE FROM TAPE",
        );
    }

    // Verify rewritten file 2 carries replaces_segment_id = Some(f2_id) with segment_id > f3_id,
    // while restored file 3 kept its exact original segment ID.
    {
        let store = ColumnarStore::open(&segs_dir).unwrap();
        assert!(store.segments.iter().all(|s| s.zonemap.segment_id != f2_id));
        let f3 = store
            .segments
            .iter()
            .find(|s| s.zonemap.segment_id == f3_id)
            .expect("restored file 3 must keep its original segment ID");
        assert_eq!(f3.zonemap.replaces_segment_id, None);
        let rewritten_f2 = store
            .segments
            .iter()
            .find(|s| s.zonemap.replaces_segment_id == Some(f2_id))
            .expect("FINAL single-file rewrite must set replaces_segment_id = Some(f2_id)");
        assert!(
            rewritten_f2.zonemap.segment_id > f3_id,
            "rewritten file 2 ({}) must have a higher segment ID than file 3 ({f3_id})",
            rewritten_f2.zonemap.segment_id
        );
        assert_eq!(
            (rewritten_f2.zonemap.min_lsn, rewritten_f2.zonemap.max_lsn),
            (1, 14)
        );
    }

    // Reopen from disk and confirm SELECT, POPULATE, vector search, and a subsequent multi-file
    // FINAL all keep new X and clear replaces_segment_id on the multi-file merged output.
    {
        let db = TrajectDb::open(local_db_cfg(&db_dir)).expect("reopen after restore");
        assert_expected_x_via_select_populate_and_vector_search(
            &db,
            tid_x,
            sid_x,
            "x_new",
            "new_x_value",
            "model_new_x",
            "model_old_x",
            3,
            "mv_reopen_after_final_offload_restore",
            "after reopen following OFFLOAD + FINAL + RESTORE",
        );
        db.query("OPTIMIZE TABLE spans FINAL")
            .expect("multi-file OPTIMIZE TABLE spans FINAL");
        assert_eq!(
            single_string_cell(
                &db,
                &format!(
                    "SELECT status_message FROM spans WHERE trace_id = '{}' AND span_id = '{}'",
                    tid_x.to_hex(),
                    sid_x.to_hex()
                )
            ),
            "new_x_value",
            "multi-file FINAL must keep new X"
        );
    }

    {
        let store = ColumnarStore::open(&segs_dir).unwrap();
        assert!(store.segments.iter().all(|s| s.zonemap.replaces_segment_id.is_none()));
    }
}
