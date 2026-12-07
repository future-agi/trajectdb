//! End-to-end tests for Wave-2 Petabyte Hardening:
//! 1. `EvalLsmStore` per-`.tsst` zone maps + bloom filters (zero disk format change),
//!    `compact_all()`, `< 2 ms` cold & warm `trace_id` point lookups, and `< 20 ms`
//!    zero-clone filtered aggregations (`aggregate_scores_filtered` / `for_each_score_filtered`)
//!    over 100,000 scores.
//! 2. Uncompacted L0 multi-SST + memtable LWW update & tombstone exactness and cache invalidation.
//! 3. `CustomTableStore` (`traces_v2` / `DateTime64(6)`) ISO-8601 <-> ClickHouse <-> epoch
//!    timestamp coercion in `CtColPred` & `ZoneMapRange`, Top-K early-stop segment pruning
//!    (`read_rows_filtered_topk`), and multi-segment compaction (`compact_table`).

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use trajectdb::codec::json::JsonValue;
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::storage::custom_tables::{
    CtColPred, CustomColDef, CustomColType, CustomRow, CustomTableEngine, CustomTableSchema,
};
use trajectdb::storage::eval_lsm::{
    EvalLsmStore, EvalScoreFilter, EvalScoreGroupAgg, EvalScoreGroupBy,
};
use trajectdb::{DbConfig, TrajectDb};

static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

const HOUR_NS: u64 = 3_600_000_000_000;
// 2026-11-01T00:00:00Z in Unix nanoseconds (synthetic benchmark timestamp).
const BASE_TS_NS: u64 = 1_793_491_200_000_000_000;

fn temp_test_dir(tag: &str) -> PathBuf {
    let id = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v104_eval_lsm_fast_{tag}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn assert_f64_close(actual: f64, expected: f64, label: &str) {
    let diff = (actual - expected).abs();
    let tol = 1e-6 * expected.abs().max(1.0);
    assert!(
        diff <= tol,
        "{label}: expected {expected}, got {actual} (diff={diff}, tol={tol})"
    );
}

#[derive(Default, Clone)]
struct ExpectedAgg {
    count: u64,
    value_num_count: u64,
    value_num_sum: f64,
    value_num_sum_sq: f64,
    value_num_min: Option<f64>,
    value_num_max: Option<f64>,
    pass_count: u64,
    fail_count: u64,
}

impl ExpectedAgg {
    fn add(&mut self, value_num: Option<f64>, value_bool: Option<bool>) {
        self.count += 1;
        if let Some(v) = value_num
            && v.is_finite()
        {
            self.value_num_count += 1;
            self.value_num_sum += v;
            self.value_num_sum_sq += v * v;
            self.value_num_min = Some(self.value_num_min.map_or(v, |c| c.min(v)));
            self.value_num_max = Some(self.value_num_max.map_or(v, |c| c.max(v)));
        }
        let eff_pass = value_bool.or_else(|| value_num.map(|v| v >= 0.5));
        match eff_pass {
            Some(true) => self.pass_count += 1,
            Some(false) => self.fail_count += 1,
            None => {}
        }
    }

    fn assert_eq(&self, got: &EvalScoreGroupAgg, label: &str) {
        assert_eq!(got.count, self.count, "{label}: count mismatch");
        assert_eq!(
            got.value_num_count, self.value_num_count,
            "{label}: value_num_count mismatch"
        );
        assert_f64_close(
            got.value_num_sum,
            self.value_num_sum,
            &format!("{label}: sum"),
        );
        assert_f64_close(
            got.value_num_sum_sq,
            self.value_num_sum_sq,
            &format!("{label}: sum_sq"),
        );
        match (got.value_num_min, self.value_num_min) {
            (Some(a), Some(e)) => assert_f64_close(a, e, &format!("{label}: min")),
            (None, None) => {}
            (a, e) => panic!("{label}: min mismatch: got {a:?}, expected {e:?}"),
        }
        match (got.value_num_max, self.value_num_max) {
            (Some(a), Some(e)) => assert_f64_close(a, e, &format!("{label}: max")),
            (None, None) => {}
            (a, e) => panic!("{label}: max mismatch: got {a:?}, expected {e:?}"),
        }
        assert_eq!(
            got.pass_count, self.pass_count,
            "{label}: pass_count mismatch"
        );
        assert_eq!(
            got.fail_count, self.fail_count,
            "{label}: fail_count mismatch"
        );
    }
}

fn synthetic_trace_str(trace_idx: usize) -> String {
    if trace_idx.is_multiple_of(2) {
        // Dashed UUID format (exercises lossless raw_trace_id + canonical 128-bit TraceId).
        format!("11111111-2222-4333-8444-{trace_idx:012x}")
    } else {
        // Canonical 32-char lowercase hex format.
        format!("aaaaaaaaaaaaaaaa{:016x}", trace_idx as u64 + 1)
    }
}

#[test]
fn test_eval_lsm_100k_compaction_point_lookup_and_filtered_agg() {
    let dir = temp_test_dir("100k_scores");

    // Track exact ground-truth expectations for all 100,000 live scores.
    const TOTAL_SCORES: usize = 100_000;
    const NUM_TRACES: usize = 10_000;
    const SCORES_PER_TRACE: usize = TOTAL_SCORES / NUM_TRACES; // 10 scores per trace

    let target_project = "00000000-0000-4000-8000-000000000007".to_string();
    let target_metric = "metric_3".to_string();
    let target_window_lo = BASE_TS_NS + 12 * HOUR_NS;
    let target_window_hi = BASE_TS_NS + 36 * HOUR_NS;

    let target_trace_dashed_idx = 4_200usize; // even -> dashed UUID
    let target_trace_dashed_str = synthetic_trace_str(target_trace_dashed_idx);
    let target_trace_hex_idx = 7_777usize; // odd -> 32-hex
    let target_trace_hex_str = synthetic_trace_str(target_trace_hex_idx);

    let mut expected_dashed_ids: Vec<(u64, String)> = Vec::new();
    let mut expected_hex_ids: Vec<(u64, String)> = Vec::new();
    let mut exp_global_proj_win = ExpectedAgg::default();
    let mut exp_by_name_proj: HashMap<String, ExpectedAgg> = HashMap::new();
    let mut exp_by_cfg_proj_win: HashMap<String, ExpectedAgg> = HashMap::new();
    let mut exp_by_proj_all: HashMap<String, ExpectedAgg> = HashMap::new();
    let mut exp_by_hour_proj_name: HashMap<u64, ExpectedAgg> = HashMap::new();
    let mut exp_for_each_count = 0usize;

    {
        // Use 512 KiB flush threshold so 100,000 scores produce dozens of L0 `.tsst` files.
        let mut lsm = EvalLsmStore::open(&dir, 512 * 1024).unwrap();

        for trace_idx in 0..NUM_TRACES {
            let raw_tid_str = synthetic_trace_str(trace_idx);
            let (tid, raw_tid_opt) = TraceId::parse_lossless(&raw_tid_str);
            let proj = format!("00000000-0000-4000-8000-{:012}", trace_idx % 20);

            for k in 0..SCORES_PER_TRACE {
                let global_i = trace_idx * SCORES_PER_TRACE + k;
                let metric = format!("metric_{}", (trace_idx + k) % 8);
                let cfg = format!("cfg_{:02}", (trace_idx * 3 + k) % 16);
                let hour_offset = (global_i % 48) as u64;
                let created_ns =
                    BASE_TS_NS + hour_offset * HOUR_NS + ((global_i as u64 % 3_500) * 1_000_000);
                let value_num = if global_i.is_multiple_of(19) {
                    None
                } else {
                    Some(((global_i % 101) as f64) / 100.0)
                };
                let value_bool = match global_i % 5 {
                    0 => Some(true),
                    1 => Some(false),
                    _ => None, // falls back to value_num >= 0.5
                };
                let score_id = format!("sc_{trace_idx:05}_{k:02}");

                // Exercise BOTH pure-JSON rationale AND text + `\n__meta__:{...}` formats.
                let mut meta_fields = format!(
                    "\"project_id\":\"{proj}\",\"custom_eval_config_id\":\"{cfg}\""
                );
                if let Some(ref raw) = raw_tid_opt {
                    meta_fields.push_str(&format!(",\"__trajectdb_raw_trace_id\":\"{raw}\""));
                }
                let rationale = if global_i.is_multiple_of(2) {
                    format!("{{{meta_fields}}}")
                } else {
                    format!("synthetic judge note #{k}\n__meta__:{{{meta_fields}}}")
                };

                let span_id = if k.is_multiple_of(3) {
                    Some(SpanId(((global_i as u64) + 1).to_be_bytes()))
                } else {
                    None
                };

                let score = EvalScore {
                    score_id: score_id.clone(),
                    trace_id: tid,
                    span_id,
                    name: metric.clone(),
                    value_num,
                    value_bool,
                    value_cat: None,
                    source: ScoreSource::LlmJudge,
                    evaluator_version: "v2".into(),
                    rationale,
                    experiment_id: String::new(),
                    dataset_item_id: String::new(),
                    created_ns,
                    version_ns: created_ns,
                };
                lsm.put_score(&score).unwrap();

                // Accumulate exact ground-truth stats.
                if trace_idx == target_trace_dashed_idx {
                    expected_dashed_ids.push((created_ns, score_id.clone()));
                }
                if trace_idx == target_trace_hex_idx {
                    expected_hex_ids.push((created_ns, score_id));
                }
                exp_by_proj_all
                    .entry(proj.clone())
                    .or_default()
                    .add(value_num, value_bool);
                if proj == target_project {
                    exp_by_name_proj
                        .entry(metric.clone())
                        .or_default()
                        .add(value_num, value_bool);
                    if created_ns >= target_window_lo && created_ns <= target_window_hi {
                        exp_global_proj_win.add(value_num, value_bool);
                        exp_by_cfg_proj_win
                            .entry(cfg)
                            .or_default()
                            .add(value_num, value_bool);
                        exp_for_each_count += 1;
                    }
                    if metric == target_metric {
                        let bucket = (created_ns / HOUR_NS) * HOUR_NS;
                        exp_by_hour_proj_name
                            .entry(bucket)
                            .or_default()
                            .add(value_num, value_bool);
                    }
                }
            }
        }

        // Insert a doomed synthetic score + tombstone to verify `compact_all` purges tombstones.
        let doomed_tid = TraceId::new_random();
        let doomed_score = EvalScore {
            score_id: "doomed_sc".into(),
            trace_id: doomed_tid,
            span_id: None,
            name: "metric_doomed".into(),
            value_num: Some(1.0),
            value_bool: Some(true),
            value_cat: None,
            source: ScoreSource::Heuristic,
            evaluator_version: "v1".into(),
            rationale: "{\"project_id\":\"proj_doomed\"}".into(),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            created_ns: BASE_TS_NS,
            version_ns: BASE_TS_NS,
        };
        let doomed_key = doomed_score.lsm_key();
        lsm.put_score(&doomed_score).unwrap();
        lsm.flush().unwrap();
        lsm.delete_score(&doomed_key, BASE_TS_NS + 1_000).unwrap();
        lsm.flush().unwrap();

        let sst_before = lsm.sst_count();
        // Flush threshold 512 KiB triggers auto-flush + auto-compact every 4 L0 files,
        // leaving L1 + trailing uncompacted L0 files (e.g. doomed score + tombstone L0s).
        assert!(
            sst_before >= 2,
            "expected >= 2 .tsst files (L1 + trailing L0s) before compact_all, got {sst_before}"
        );

        let compact_t0 = Instant::now();
        let merged = lsm.compact_all().unwrap();
        let compact_ms = compact_t0.elapsed().as_secs_f64() * 1000.0;
        let sst_after = lsm.sst_count();
        eprintln!(
            "[eval_lsm 100k] compact_all: {sst_before} -> {sst_after} .tsst files (merged={merged}) in {compact_ms:.2} ms"
        );
        assert!(
            sst_after <= 2,
            "expected <= 2 compacted L1 .tsst files for 100k scores (MAX_L1_ENTRIES=65536), got {sst_after}"
        );
    }

    // Re-open fresh from disk to prove ZERO breaking disk format change and on-open zone-map build!
    let open_t0 = Instant::now();
    let lsm = EvalLsmStore::open(&dir, 512 * 1024).unwrap();
    let open_ms = open_t0.elapsed().as_secs_f64() * 1000.0;
    eprintln!(
        "[eval_lsm 100k] cold reopen ({} .tsst files with zone-map rebuild): {open_ms:.2} ms",
        lsm.sst_count()
    );

    // 1. COLD `trace_id` point lookup (before hot index is built!) — dashed UUID + DESC + LIMIT.
    expected_dashed_ids.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let f_dashed = EvalScoreFilter {
        desc_created_at: true,
        limit: Some(5),
        ..EvalScoreFilter::default().with_trace_id_str(&target_trace_dashed_str)
    };
    let t_cold_dashed = Instant::now();
    let got_dashed = lsm.query_scores_filtered(&f_dashed).unwrap();
    let cold_dashed_ms = t_cold_dashed.elapsed().as_secs_f64() * 1000.0;
    let got_dashed_ids: Vec<(u64, String)> = got_dashed
        .iter()
        .map(|s| (s.created_ns, s.score_id.clone()))
        .collect();
    assert_eq!(got_dashed_ids, expected_dashed_ids[..5]);

    // 2. COLD `trace_id` point lookup — canonical 32-hex trace_id (all 10 scores).
    expected_hex_ids.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let f_hex = EvalScoreFilter {
        desc_created_at: true,
        ..EvalScoreFilter::default().with_trace_id_str(&target_trace_hex_str)
    };
    let t_cold_hex = Instant::now();
    let got_hex = lsm.query_scores_filtered(&f_hex).unwrap();
    let cold_hex_ms = t_cold_hex.elapsed().as_secs_f64() * 1000.0;
    let got_hex_ids: Vec<(u64, String)> = got_hex
        .iter()
        .map(|s| (s.created_ns, s.score_id.clone()))
        .collect();
    assert_eq!(got_hex_ids, expected_hex_ids);

    // 3. COLD bloom-pruned miss (`trace_id` not present) & zone-map-pruned misses!
    let f_missing_tid = EvalScoreFilter::default().with_trace_id_str("ffffffffffffffffffffffffffffffff");
    let t_miss_tid = Instant::now();
    assert!(lsm.query_scores_filtered(&f_missing_tid).unwrap().is_empty());
    let miss_tid_ms = t_miss_tid.elapsed().as_secs_f64() * 1000.0;

    let f_missing_proj = EvalScoreFilter {
        project_id: Some("00000000-0000-4000-8000-999999999999".into()),
        ..EvalScoreFilter::default()
    };
    let t_miss_proj = Instant::now();
    assert!(lsm.query_scores_filtered(&f_missing_proj).unwrap().is_empty());
    let agg_miss = lsm
        .aggregate_scores_filtered(&f_missing_proj, EvalScoreGroupBy::None)
        .unwrap();
    let miss_proj_ms = t_miss_proj.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(agg_miss.len(), 1);
    assert_eq!(agg_miss[0].count, 0);

    let f_missing_time = EvalScoreFilter {
        min_created_ns: Some(BASE_TS_NS + 100 * HOUR_NS),
        ..EvalScoreFilter::default()
    };
    assert!(lsm.query_scores_filtered(&f_missing_time).unwrap().is_empty());

    // Verify doomed tombstone was purged cleanly.
    let f_doomed = EvalScoreFilter {
        project_id: Some("proj_doomed".into()),
        ..EvalScoreFilter::default()
    };
    assert!(lsm.query_scores_filtered(&f_doomed).unwrap().is_empty());

    eprintln!(
        "[eval_lsm 100k] cold lookups: dashed={cold_dashed_ms:.3} ms, hex={cold_hex_ms:.3} ms, miss_tid={miss_tid_ms:.3} ms, miss_proj_zm={miss_proj_ms:.3} ms"
    );

    // 4. Warm up lazy `ScoreHotIndex` and test all `EvalScoreGroupBy` modes + `for_each_score_filtered`!
    let f_proj_win = EvalScoreFilter {
        project_id: Some(target_project.clone()),
        min_created_ns: Some(target_window_lo),
        max_created_ns: Some(target_window_hi),
        // Intentionally set `limit` to verify `aggregate_scores_filtered` ignores `limit`!
        limit: Some(3),
        ..EvalScoreFilter::default()
    };
    let first_agg = lsm
        .aggregate_scores_filtered(&f_proj_win, EvalScoreGroupBy::None)
        .unwrap();
    assert_eq!(first_agg.len(), 1);
    exp_global_proj_win.assert_eq(&first_agg[0], "global_proj_win");

    // Measure warm filtered aggregation latency across every `EvalScoreGroupBy` variant!
    let t_agg_global = Instant::now();
    let got_global = lsm
        .aggregate_scores_filtered(&f_proj_win, EvalScoreGroupBy::None)
        .unwrap();
    let agg_global_ms = t_agg_global.elapsed().as_secs_f64() * 1000.0;
    exp_global_proj_win.assert_eq(&got_global[0], "warm_global_proj_win");

    let f_proj = EvalScoreFilter {
        project_id: Some(target_project.clone()),
        ..EvalScoreFilter::default()
    };
    let t_agg_name = Instant::now();
    let got_by_name = lsm
        .aggregate_scores_filtered(&f_proj, EvalScoreGroupBy::Name)
        .unwrap();
    let agg_name_ms = t_agg_name.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(got_by_name.len(), exp_by_name_proj.len());
    for g in &got_by_name {
        let k = g.group_key.as_deref().unwrap();
        exp_by_name_proj[k].assert_eq(g, &format!("by_name[{k}]"));
    }

    let t_agg_cfg = Instant::now();
    let got_by_cfg = lsm
        .aggregate_scores_filtered(&f_proj_win, EvalScoreGroupBy::CustomEvalConfigId)
        .unwrap();
    let agg_cfg_ms = t_agg_cfg.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(got_by_cfg.len(), exp_by_cfg_proj_win.len());
    for g in &got_by_cfg {
        let k = g.group_key.as_deref().unwrap();
        exp_by_cfg_proj_win[k].assert_eq(g, &format!("by_cfg[{k}]"));
    }

    let t_agg_all_proj = Instant::now();
    let got_by_proj = lsm
        .aggregate_scores_filtered(&EvalScoreFilter::default(), EvalScoreGroupBy::ProjectId)
        .unwrap();
    let agg_all_proj_ms = t_agg_all_proj.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(got_by_proj.len(), exp_by_proj_all.len());
    for g in &got_by_proj {
        let k = g.group_key.as_deref().unwrap();
        exp_by_proj_all[k].assert_eq(g, &format!("by_proj[{k}]"));
    }

    let f_proj_name = EvalScoreFilter {
        project_id: Some(target_project),
        name: Some(target_metric),
        ..EvalScoreFilter::default()
    };
    let t_agg_hour = Instant::now();
    let got_by_hour = lsm
        .aggregate_scores_filtered(&f_proj_name, EvalScoreGroupBy::HourBucket)
        .unwrap();
    let agg_hour_ms = t_agg_hour.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(got_by_hour.len(), exp_by_hour_proj_name.len());
    for g in &got_by_hour {
        let h = g.group_hour_ns.unwrap();
        exp_by_hour_proj_name[&h].assert_eq(g, &format!("by_hour[{h}]"));
    }

    // 5. Warm `trace_id` point lookup + `for_each_score_filtered` exactness & speed.
    let t_warm_tid = Instant::now();
    let warm_hex = lsm.query_scores_filtered(&f_hex).unwrap();
    let warm_tid_ms = t_warm_tid.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(warm_hex.len(), expected_hex_ids.len());

    let mut f_no_lim = f_proj_win;
    f_no_lim.limit = None;
    let mut visited = 0usize;
    let t_visit = Instant::now();
    lsm.for_each_score_filtered(&f_no_lim, |_sc| {
        visited += 1;
    })
    .unwrap();
    let visit_ms = t_visit.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(visited, exp_for_each_count);

    let mut f_lim_7 = f_no_lim;
    f_lim_7.limit = Some(7);
    let mut visited_lim = 0usize;
    lsm.for_each_score_filtered(&f_lim_7, |_| {
        visited_lim += 1;
    })
    .unwrap();
    assert_eq!(visited_lim, 7);

    eprintln!(
        "[eval_lsm 100k] warm: tid={warm_tid_ms:.3} ms, agg_global={agg_global_ms:.3} ms, agg_name={agg_name_ms:.3} ms, agg_cfg={agg_cfg_ms:.3} ms, agg_all_100k={agg_all_proj_ms:.3} ms, agg_hour={agg_hour_ms:.3} ms, for_each={visit_ms:.3} ms"
    );

    // Performance SLAs from Wave-2 spec (`< 2 ms` trace_id lookup, `< 20 ms` filtered agg on 100k scores).
    // Allow modest debug-build headroom while enforcing strict release-mode SLAs!
    let cold_tid_budget_ms = if cfg!(debug_assertions) { 10.0 } else { 2.0 };
    let warm_tid_budget_ms = if cfg!(debug_assertions) { 2.0 } else { 1.0 };
    let warm_agg_budget_ms = if cfg!(debug_assertions) { 20.0 } else { 10.0 };
    assert!(
        cold_dashed_ms < cold_tid_budget_ms && cold_hex_ms < cold_tid_budget_ms,
        "cold trace_id point lookup exceeded {cold_tid_budget_ms} ms budget: dashed={cold_dashed_ms:.3} ms, hex={cold_hex_ms:.3} ms"
    );
    assert!(
        warm_tid_ms < warm_tid_budget_ms,
        "warm trace_id point lookup exceeded {warm_tid_budget_ms} ms budget: {warm_tid_ms:.3} ms"
    );
    assert!(
        agg_global_ms < warm_agg_budget_ms
            && agg_name_ms < warm_agg_budget_ms
            && agg_cfg_ms < warm_agg_budget_ms
            && agg_all_proj_ms < warm_agg_budget_ms
            && agg_hour_ms < warm_agg_budget_ms,
        "warm filtered aggregation exceeded {warm_agg_budget_ms} ms budget: global={agg_global_ms:.3}, name={agg_name_ms:.3}, cfg={agg_cfg_ms:.3}, all={agg_all_proj_ms:.3}, hour={agg_hour_ms:.3}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_eval_lsm_uncompacted_lww_updates_tombstones_and_memtable_consistency() {
    let dir = temp_test_dir("uncompacted_lww");
    let mut lsm = EvalLsmStore::open(&dir, 4 * 1024 * 1024).unwrap();

    let t1 = TraceId::new_random();
    let t2 = TraceId::new_random();

    // SST #1: initial scores
    let mut s_upd = EvalScore {
        score_id: "s_upd".into(),
        trace_id: t1,
        span_id: None,
        name: "faithfulness".into(),
        value_num: Some(0.20),
        value_bool: Some(false),
        value_cat: None,
        source: ScoreSource::LlmJudge,
        evaluator_version: "v1".into(),
        rationale: "{\"project_id\":\"proj_new\",\"custom_eval_config_id\":\"cfg_old\"}".into(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: BASE_TS_NS + 1_000,
        version_ns: 100,
    };
    let s_del_sst = EvalScore {
        score_id: "s_del_sst".into(),
        trace_id: t1,
        span_id: None,
        name: "faithfulness".into(),
        value_num: Some(0.90),
        value_bool: Some(true),
        value_cat: None,
        source: ScoreSource::LlmJudge,
        evaluator_version: "v1".into(),
        rationale: "{\"project_id\":\"proj_keep\",\"custom_eval_config_id\":\"cfg_a\"}".into(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: BASE_TS_NS + 2_000,
        version_ns: 100,
    };
    let s_del_mem = EvalScore {
        score_id: "s_del_mem".into(),
        trace_id: t2,
        span_id: None,
        name: "relevance".into(),
        value_num: Some(0.85),
        value_bool: Some(true),
        value_cat: None,
        source: ScoreSource::LlmJudge,
        evaluator_version: "v1".into(),
        rationale: "{\"project_id\":\"proj_keep\",\"custom_eval_config_id\":\"cfg_b\"}".into(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: BASE_TS_NS + 3_000,
        version_ns: 100,
    };
    lsm.put_score(&s_upd).unwrap();
    lsm.put_score(&s_del_sst).unwrap();
    lsm.put_score(&s_del_mem).unwrap();
    lsm.flush().unwrap();

    // Prime hot cache BEFORE mutations to verify invalidation works!
    let pre_agg = lsm
        .aggregate_scores_filtered(&EvalScoreFilter::default(), EvalScoreGroupBy::None)
        .unwrap();
    assert_eq!(pre_agg[0].count, 3);

    // SST #2: LWW overwrite of `s_upd` (new project_id + value_num + pass) & tombstone for `s_del_sst`.
    s_upd.value_num = Some(0.95);
    s_upd.value_bool = Some(true);
    s_upd.rationale = "{\"project_id\":\"proj_new\",\"custom_eval_config_id\":\"cfg_z\"}".into();
    s_upd.created_ns = BASE_TS_NS + 50_000;
    s_upd.version_ns = 200;
    lsm.put_score(&s_upd).unwrap();
    lsm.delete_score(&s_del_sst.lsm_key(), 200).unwrap();
    lsm.flush().unwrap();

    // Active memtable (unflushed!): tombstone for `s_del_mem` + brand-new score `s_mem`.
    lsm.delete_score(&s_del_mem.lsm_key(), 300).unwrap();
    let s_mem = EvalScore {
        score_id: "s_mem".into(),
        trace_id: t2,
        span_id: None,
        name: "relevance".into(),
        value_num: Some(0.75),
        value_bool: Some(true),
        value_cat: None,
        source: ScoreSource::Human,
        evaluator_version: "v2".into(),
        rationale: "{\"project_id\":\"proj_new\",\"custom_eval_config_id\":\"cfg_z\"}".into(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: BASE_TS_NS + 60_000,
        version_ns: 300,
    };
    lsm.put_score(&s_mem).unwrap();

    // Verify COLD trace_id lookup (invalidate already cleared hot cache!).
    let t1_scores = lsm
        .query_scores_filtered(&EvalScoreFilter {
            trace_id: Some(t1),
            ..EvalScoreFilter::default()
        })
        .unwrap();
    assert_eq!(t1_scores.len(), 1);
    assert_eq!(t1_scores[0].score_id, "s_upd");
    assert_eq!(t1_scores[0].value_num, Some(0.95));

    let t2_scores = lsm
        .query_scores_filtered(&EvalScoreFilter {
            trace_id: Some(t2),
            ..EvalScoreFilter::default()
        })
        .unwrap();
    assert_eq!(t2_scores.len(), 1);
    assert_eq!(t2_scores[0].score_id, "s_mem");

    // Verify stale `cfg_old` (overwritten by LWW) and `proj_keep` (deleted by SST + memtable tombstones) are GONE!
    assert!(
        lsm.query_scores_filtered(&EvalScoreFilter {
            custom_eval_config_id: Some("cfg_old".into()),
            ..EvalScoreFilter::default()
        })
        .unwrap()
        .is_empty()
    );
    assert!(
        lsm.query_scores_filtered(&EvalScoreFilter {
            project_id: Some("proj_keep".into()),
            ..EvalScoreFilter::default()
        })
        .unwrap()
        .is_empty()
    );

    let agg_new = lsm
        .aggregate_scores_filtered(
            &EvalScoreFilter {
                project_id: Some("proj_new".into()),
                ..EvalScoreFilter::default()
            },
            EvalScoreGroupBy::None,
        )
        .unwrap();
    assert_eq!(agg_new[0].count, 2);
    assert_eq!(agg_new[0].pass_count, 2);
    assert_f64_close(agg_new[0].value_num_sum, 1.70, "lww_proj_new_sum");

    // Verify `compact_all()` preserves exact live state and reduces SSTs to 1.
    lsm.compact_all().unwrap();
    assert_eq!(lsm.sst_count(), 1);
    let post_compact = lsm
        .query_scores_filtered(&EvalScoreFilter {
            desc_created_at: true,
            ..EvalScoreFilter::default()
        })
        .unwrap();
    let ids: Vec<&str> = post_compact.iter().map(|s| s.score_id.as_str()).collect();
    assert_eq!(ids, vec!["s_mem", "s_upd"]);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_traces_created_at_timestamp_coercion_topk_pushdown_and_compaction() {
    let dir = temp_test_dir("traces_topk");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // Part A: `traces_v2` ReplacingMergeTree (`ORDER BY (project_id, id)`) with 60 tiny flushed
    // segments -> verify `compact_table` merges into <= 2 compact segments cleanly!
    let schema = CustomTableSchema::futureagi_traces_v2();
    db.custom_tables().create_table(schema, false).unwrap();

    let proj_a = "00000000-0000-4000-8000-0000000000a1";
    let proj_b = "00000000-0000-4000-8000-0000000000b2";
    let heavy_payload = "p".repeat(512);

    // Flush 60 tiny batches of 500 rows = 30,000 rows (with intentional duplicate updates on batch 59).
    for batch in 0..60usize {
        let mut rows = Vec::with_capacity(500);
        for j in 0..500usize {
            let idx = batch * 500 + j;
            let day = 1 + (idx % 28);
            let hour = (idx / 28) % 24;
            let min = (idx / 672) % 60;
            let sec = idx % 60;
            let usec = (idx * 37) % 1_000_000;
            // Mix ClickHouse space format and ISO-8601 `T...Z` format across rows!
            let created_at = if idx.is_multiple_of(3) {
                format!("2026-11-{day:02}T{hour:02}:{min:02}:{sec:02}.{usec:06}Z")
            } else {
                format!("2026-11-{day:02} {hour:02}:{min:02}:{sec:02}.{usec:06}")
            };
            let proj = if idx.is_multiple_of(2) { proj_a } else { proj_b };
            let mut r = CustomRow::new();
            r.insert(
                "id".into(),
                JsonValue::String(format!("00000000-0000-4000-9000-{idx:012}")),
            );
            r.insert("project_id".into(), JsonValue::String(proj.into()));
            r.insert("name".into(), JsonValue::String(format!("trace_{idx}")));
            r.insert("input".into(), JsonValue::String(heavy_payload.clone()));
            r.insert("output".into(), JsonValue::String(heavy_payload.clone()));
            r.insert("created_at".into(), JsonValue::String(created_at));
            r.insert("is_deleted".into(), JsonValue::Int(0));
            r.insert("_version".into(), JsonValue::Int(1));
            rows.push(r);
        }
        db.custom_tables().insert_rows("traces_v2", rows).unwrap();
        db.custom_tables().flush_table("traces_v2").unwrap();
    }

    let stats_before = db.custom_tables().table_disk_stats("traces_v2").unwrap();
    assert!(
        stats_before.segment_count >= 50,
        "expected >= 50 tiny segments before compact_table, got {}",
        stats_before.segment_count
    );

    let t_compact = Instant::now();
    let report = db.custom_tables().compact_table("traces_v2").unwrap();
    let compact_ms = t_compact.elapsed().as_secs_f64() * 1000.0;
    let stats_after = db.custom_tables().table_disk_stats("traces_v2").unwrap();
    eprintln!(
        "[traces_v2 30k] compact_table: {} -> {} segments (rows_in={}, rows_out={}) in {compact_ms:.2} ms",
        stats_before.segment_count,
        stats_after.segment_count,
        report.rows_before,
        report.rows_after
    );
    assert!(
        stats_after.segment_count <= 2,
        "expected <= 2 compact segments after compact_table, got {}",
        stats_after.segment_count
    );
    assert_eq!(stats_after.disk_rows, 30_000);

    // Query with BOTH ISO-8601 bounds AND ClickHouse space bounds against mixed stored formats!
    let iso_preds = vec![
        CtColPred::EqStr("project_id".into(), proj_a.into()),
        CtColPred::GteStr("created_at".into(), "2026-11-10T00:00:00.000000Z".into()),
        CtColPred::LtStr("created_at".into(), "2026-11-20T00:00:00.000000Z".into()),
    ];
    let ch_preds = vec![
        CtColPred::EqStr("project_id".into(), proj_a.into()),
        CtColPred::GteStr("created_at".into(), "2026-11-10 00:00:00.000000".into()),
        CtColPred::LtStr("created_at".into(), "2026-11-20 00:00:00.000000".into()),
    ];
    let needed = vec![
        "id".to_string(),
        "name".to_string(),
        "created_at".to_string(),
    ];

    let t_topk_iso = Instant::now();
    let got_iso = db
        .custom_tables()
        .read_rows_filtered_topk(
            "traces_v2",
            true,
            &iso_preds,
            Some(&needed),
            "created_at",
            true,
            100,
        )
        .unwrap();
    let topk_iso_ms = t_topk_iso.elapsed().as_secs_f64() * 1000.0;

    let got_ch = db
        .custom_tables()
        .read_rows_filtered_topk(
            "traces_v2",
            true,
            &ch_preds,
            Some(&needed),
            "created_at",
            true,
            100,
        )
        .unwrap();
    assert_eq!(got_iso.len(), 100);
    assert_eq!(
        got_iso, got_ch,
        "ISO-8601 and ClickHouse space predicates must return identical Top-100 rows"
    );

    // Ground truth from full scan_rows using parsed nanosecond timestamps.
    let all_rows = db.custom_tables().scan_rows("traces_v2", true).unwrap();
    let lo_ns =
        trajectdb::model::span::parse_timestamp_str_to_ns("2026-11-10T00:00:00.000000Z").unwrap();
    let hi_ns =
        trajectdb::model::span::parse_timestamp_str_to_ns("2026-11-20T00:00:00.000000Z").unwrap();
    let mut expected_all: Vec<(u64, String)> = all_rows
        .iter()
        .filter_map(|r| {
            if r.get("project_id").and_then(|v| v.as_str()) != Some(proj_a) {
                return None;
            }
            let ts_str = r.get("created_at").and_then(|v| v.as_str())?;
            let ns = trajectdb::model::span::parse_timestamp_str_to_ns(ts_str)?;
            if ns >= lo_ns && ns < hi_ns {
                Some((ns, r.get("id")?.as_str()?.to_string()))
            } else {
                None
            }
        })
        .collect();
    expected_all.sort_by_key(|(ns, _)| std::cmp::Reverse(*ns));
    let expected_top100_ts: Vec<u64> = expected_all.iter().take(100).map(|(ns, _)| *ns).collect();
    let got_top100_ts: Vec<u64> = got_iso
        .iter()
        .map(|r| {
            trajectdb::model::span::parse_timestamp_str_to_ns(
                r.get("created_at").unwrap().as_str().unwrap(),
            )
            .unwrap()
        })
        .collect();
    assert_eq!(
        got_top100_ts, expected_top100_ts,
        "Top-100 DESC timestamps must match ground truth exactly"
    );

    // Also verify `needed_cols` WITHOUT `created_at` sorts properly and strips `created_at`!
    let needed_no_ts = vec!["id".to_string(), "name".to_string()];
    let got_stripped = db
        .custom_tables()
        .read_rows_filtered_topk(
            "traces_v2",
            true,
            &iso_preds,
            Some(&needed_no_ts),
            "created_at",
            true,
            10,
        )
        .unwrap();
    assert_eq!(got_stripped.len(), 10);
    for r in &got_stripped {
        assert!(
            !r.contains_key("created_at"),
            "order_col must be stripped when absent from needed_cols"
        );
        assert!(r.contains_key("id") && r.contains_key("name"));
    }

    // Verify uncompacted LWW fallback on `read_rows_filtered_topk` (new update in memtable)!
    let mut upd_row = CustomRow::new();
    upd_row.insert(
        "id".into(),
        JsonValue::String("00000000-0000-4000-9000-000000000000".into()),
    );
    upd_row.insert("project_id".into(), JsonValue::String(proj_a.into()));
    upd_row.insert("name".into(), JsonValue::String("newest_override".into()));
    upd_row.insert(
        "created_at".into(),
        JsonValue::String("2026-11-19 23:59:59.999999".into()),
    );
    upd_row.insert("is_deleted".into(), JsonValue::Int(0));
    upd_row.insert("_version".into(), JsonValue::Int(999));
    db.custom_tables()
        .insert_rows("traces_v2", vec![upd_row])
        .unwrap();
    let got_lww = db
        .custom_tables()
        .read_rows_filtered_topk(
            "traces_v2",
            true,
            &iso_preds,
            Some(&needed),
            "created_at",
            true,
            5,
        )
        .unwrap();
    assert_eq!(
        got_lww[0].get("name").and_then(|v| v.as_str()),
        Some("newest_override")
    );

    // Part B: 20 chronological segments (1,000 rows/day = 20,000 rows) -> verify zone-map Top-K
    // early pruning skips >= 18 of 20 segments AND runs in < 5 ms!
    let ts_schema = CustomTableSchema::new(
        "traces_time_partitioned",
        vec![
            CustomColDef::new("id", CustomColType::String),
            CustomColDef::new("project_id", CustomColType::Uuid),
            CustomColDef::new("created_at", CustomColType::DateTime64(6)),
            CustomColDef::new("payload", CustomColType::String),
        ],
        CustomTableEngine::MergeTree,
        vec!["project_id".into(), "created_at".into()],
    );
    db.custom_tables().create_table(ts_schema, false).unwrap();

    for day in 1..=20usize {
        let mut rows = Vec::with_capacity(1_000);
        for j in 0..1_000usize {
            let min = (j / 60) % 60;
            let sec = j % 60;
            let created_at = format!("2026-11-{day:02} 12:{min:02}:{sec:02}.{:06}", j * 100);
            let mut r = CustomRow::new();
            r.insert("id".into(), JsonValue::String(format!("d{day:02}_{j:04}")));
            r.insert("project_id".into(), JsonValue::String(proj_a.into()));
            r.insert("created_at".into(), JsonValue::String(created_at));
            r.insert("payload".into(), JsonValue::String(heavy_payload.clone()));
            rows.push(r);
        }
        db.custom_tables()
            .insert_rows("traces_time_partitioned", rows)
            .unwrap();
        db.custom_tables()
            .flush_table("traces_time_partitioned")
            .unwrap();
    }

    let proj_only = vec![CtColPred::EqStr("project_id".into(), proj_a.into())];
    let needed_tp = vec!["id".to_string(), "created_at".to_string()];

    // DESC LIMIT 100 -> day 20 alone fills all 100 winners; days 1..=19 MUST be skipped!
    let t_pruned_desc = Instant::now();
    let desc_top100 = db
        .custom_tables()
        .read_rows_filtered_topk(
            "traces_time_partitioned",
            false,
            &proj_only,
            Some(&needed_tp),
            "created_at",
            true,
            100,
        )
        .unwrap();
    let pruned_desc_ms = t_pruned_desc.elapsed().as_secs_f64() * 1000.0;
    let desc_stats = db
        .custom_tables()
        .table_disk_stats("traces_time_partitioned")
        .unwrap();
    assert_eq!(desc_top100.len(), 100);
    assert_eq!(
        desc_top100[0].get("id").and_then(|v| v.as_str()),
        Some("d20_0999")
    );
    assert_eq!(
        desc_top100[99].get("id").and_then(|v| v.as_str()),
        Some("d20_0900")
    );
    assert!(
        desc_stats.last_scan_segments_pruned >= 19,
        "expected >= 19 of 20 segments pruned on DESC Top-100, got {}/{}",
        desc_stats.last_scan_segments_pruned,
        desc_stats.last_scan_segments_total
    );

    // ASC LIMIT 100 -> day 1 alone fills all 100 winners; days 2..=20 MUST be skipped!
    let asc_top100 = db
        .custom_tables()
        .read_rows_filtered_topk(
            "traces_time_partitioned",
            false,
            &proj_only,
            Some(&needed_tp),
            "created_at",
            false,
            100,
        )
        .unwrap();
    let asc_stats = db
        .custom_tables()
        .table_disk_stats("traces_time_partitioned")
        .unwrap();
    assert_eq!(asc_top100.len(), 100);
    assert_eq!(
        asc_top100[0].get("id").and_then(|v| v.as_str()),
        Some("d01_0000")
    );
    assert_eq!(
        asc_top100[99].get("id").and_then(|v| v.as_str()),
        Some("d01_0099")
    );
    assert!(
        asc_stats.last_scan_segments_pruned >= 19,
        "expected >= 19 of 20 segments pruned on ASC Top-100, got {}/{}",
        asc_stats.last_scan_segments_pruned,
        asc_stats.last_scan_segments_total
    );

    // Part C: `Int64` epoch-microsecond `DateTime64(6)` stored rows queried with ISO-8601 &
    // ClickHouse string predicates!
    let int_ts_schema = CustomTableSchema::new(
        "traces_epoch_int",
        vec![
            CustomColDef::new("id", CustomColType::String),
            CustomColDef::new("created_at", CustomColType::DateTime64(6)),
        ],
        CustomTableEngine::MergeTree,
        vec!["created_at".into()],
    );
    db.custom_tables()
        .create_table(int_ts_schema, false)
        .unwrap();
    // 2026-11-01T00:00:00Z + hour in microseconds.
    let base_us = (BASE_TS_NS / 1_000) as i64;
    for seg_i in 0..4i64 {
        let mut rows = Vec::new();
        for h in 0..6i64 {
            let total_h = seg_i * 6 + h;
            let mut r = BTreeMap::new();
            r.insert("id".into(), JsonValue::String(format!("h_{total_h:02}")));
            r.insert(
                "created_at".into(),
                JsonValue::Int(base_us + total_h * 3_600_000_000),
            );
            rows.push(r);
        }
        db.custom_tables()
            .insert_rows("traces_epoch_int", rows)
            .unwrap();
        db.custom_tables().flush_table("traces_epoch_int").unwrap();
    }
    let epoch_preds = vec![
        CtColPred::GteStr("created_at".into(), "2026-11-01T08:00:00Z".into()),
        CtColPred::LtStr("created_at".into(), "2026-11-01 14:00:00.000000".into()),
    ];
    let epoch_got = db
        .custom_tables()
        .read_rows_filtered_topk(
            "traces_epoch_int",
            false,
            &epoch_preds,
            None,
            "created_at",
            true,
            10,
        )
        .unwrap();
    let epoch_ids: Vec<&str> = epoch_got
        .iter()
        .map(|r| r.get("id").unwrap().as_str().unwrap())
        .collect();
    assert_eq!(
        epoch_ids,
        vec!["h_13", "h_12", "h_11", "h_10", "h_09", "h_08"]
    );
    let epoch_stats = db
        .custom_tables()
        .table_disk_stats("traces_epoch_int")
        .unwrap();
    assert!(
        epoch_stats.last_scan_segments_pruned >= 2,
        "expected >= 2 of 4 Int64-epoch segments pruned by ISO/CH string range, got {}/{}",
        epoch_stats.last_scan_segments_pruned,
        epoch_stats.last_scan_segments_total
    );

    eprintln!(
        "[traces_topk] 30k traces_v2 topk={topk_iso_ms:.3} ms, 20k time-partitioned pruned desc top100={pruned_desc_ms:.3} ms (pruned {}/{})",
        desc_stats.last_scan_segments_pruned, desc_stats.last_scan_segments_total
    );
    let topk_budget_ms = if cfg!(debug_assertions) { 15.0 } else { 5.0 };
    assert!(
        pruned_desc_ms < topk_budget_ms,
        "pruned Top-100 exceeded {topk_budget_ms} ms budget: {pruned_desc_ms:.3} ms"
    );

    let _ = fs::remove_dir_all(&dir);
}
