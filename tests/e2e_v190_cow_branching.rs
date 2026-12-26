//! End-to-End Test Suite for (TrajectDB v1.9.0):
//! Zero-Copy `< 1 ms` Copy-on-Write Data Branching & Time-Travel Diff (`BranchCatalog`).

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::aead::{is_aead_envelope, CipherSuite, KeyRing};
use trajectdb::error::DbError;
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{now_unix_nanos, Hash256, SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::storage::branching::{
    BranchCatalog, BranchPersistMode, ConflictKind, EvalRecord, MergeConflictPolicy, SpanRecord,
    MAIN_BRANCH, MAX_BRANCHES, MAX_BRANCHES_PER_TENANT,
};

fn unique_temp_dir(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "trajectdb_e2e_v190_cow_{label}_{}_{}",
        std::process::id(),
        now_unix_nanos()
    ))
}

fn make_span(idx: u64, trace_idx: u64, model: &str, output: &str, cost: f64) -> SpanRecord {
    let mut tid = [0u8; 16];
    tid[8..16].copy_from_slice(&trace_idx.to_be_bytes());
    let sid = idx.to_be_bytes();
    let mut attrs = BTreeMap::new();
    attrs.insert("env".into(), JsonValue::String("rlvr-eval".into()));
    attrs.insert("step".into(), JsonValue::Int(idx as i64));
    Span {
        trace_id: TraceId(tid),
        span_id: SpanId(sid),
        name: format!("step_{idx}"),
        operation_name: "chat".into(),
        kind: SpanKind::Llm,
        provider: "anthropic".into(),
        model: model.into(),
        start_ns: 1_700_000_000_000_000_000 + idx * 1_000,
        end_ns: 1_700_000_000_000_000_000 + idx * 1_000 + 500,
        status: SpanStatus::Ok,
        input_tokens: 512,
        output_tokens: 128,
        cost_usd: cost,
        output_text: output.into(),
        context_dag_head: Some(Hash256([0x11u8; 32])),
        context_depth: 3,
        output_blob_ref: Some(Hash256([0x22u8; 32])),
        attributes: attrs,
        ..Span::default()
    }
}

fn make_eval(trace_idx: u64, metric: &str, score: f64, rationale: &str) -> EvalRecord {
    let mut tid = [0u8; 16];
    tid[8..16].copy_from_slice(&trace_idx.to_be_bytes());
    EvalScore {
        score_id: format!("sc_{trace_idx}_{metric}"),
        trace_id: TraceId(tid),
        span_id: None,
        name: metric.into(),
        value_num: Some(score),
        value_bool: None,
        value_cat: None,
        source: ScoreSource::LlmJudge,
        evaluator_version: "judge-v2".into(),
        rationale: rationale.into(),
        experiment_id: "exp-base".into(),
        dataset_item_id: format!("item_{trace_idx}"),
        created_ns: 1_700_000_000_000_000_000 + trace_idx,
        version_ns: 1_700_000_000_000_000_000 + trace_idx,
    }
}

fn make_row(k: &str, v: &str, score: i64) -> BTreeMap<String, JsonValue> {
    let mut row = BTreeMap::new();
    row.insert("key".into(), JsonValue::String(k.into()));
    row.insert("value".into(), JsonValue::String(v.into()));
    row.insert("score".into(), JsonValue::Int(score));
    row
}

// =============================================================================
// Test 1: Instant Zero-Copy Branch Creation (< 1 ms, 0 bytes copied) + Nested Branching
// =============================================================================
#[test]
fn test_01_instant_zero_copy_branch_creation_and_nested_branching() {
    let dir = unique_temp_dir("zero_copy_nested");
    let cat = BranchCatalog::open_with_mode(&dir, None, BranchPersistMode::DeferredFlush).unwrap();

    // Simulate 1,000 immutable `.tseg`/`.ctseg` segments (representing 100M+ spans on disk).
    let segments: Vec<u64> = (1..=1_000).collect();
    let merkle_root = [0xABu8; 32];

    let t0 = Instant::now();
    let exp_a = cat
        .create_branch(
            "exp-a",
            Some(MAIN_BRANCH),
            "tenant-1",
            100_000,
            segments.clone(),
            merkle_root,
            "GRPO rollout experiment A",
        )
        .unwrap();
    let elapsed = t0.elapsed();

    let budget = if cfg!(debug_assertions) {
        Duration::from_millis(50)
    } else {
        Duration::from_millis(1)
    };
    assert!(
        elapsed < budget,
        "zero-copy create_branch over 1,000 segments must complete in < {budget:?}, took {elapsed:?}"
    );
    assert_eq!(exp_a.segment_bytes_copied(), 0);
    assert_eq!(exp_a.base_segment_ids.len(), 1_000);
    assert_eq!(exp_a.merkle_root_pin, merkle_root);
    assert_eq!(exp_a.parent_branch.as_deref(), Some(MAIN_BRANCH));
    assert_eq!(exp_a.fork_seq, 100_000);

    // Mutate `exp-a` before nested fork so `exp-a-v2` inherits `exp-a`'s delta cleanly.
    cat.write_span_to_branch("exp-a", "tenant-1", make_span(1, 1, "gpt-5", "exp-a-out", 0.02))
        .unwrap();
    cat.write_eval_to_branch("exp-a", "tenant-1", make_eval(1, "accuracy", 0.85, "r1"))
        .unwrap();

    // Multi-level nested branching: `main -> exp-a -> exp-a-v2` (chaining ancestor segment pins!).
    let t1 = Instant::now();
    let exp_a_v2 = cat
        .create_branch(
            "exp-a-v2",
            Some("exp-a"),
            "tenant-1",
            100_050,
            vec![1_001, 1_002],
            [0u8; 32], // zero pin inherits parent's Merkle root!
            "Nested refinement v2",
        )
        .unwrap();
    let nested_elapsed = t1.elapsed();
    assert!(
        nested_elapsed < budget,
        "nested create_branch must complete in < {budget:?}, took {nested_elapsed:?}"
    );
    assert_eq!(exp_a_v2.parent_branch.as_deref(), Some("exp-a"));
    assert_eq!(exp_a_v2.base_segment_ids.len(), 1_002);
    assert_eq!(exp_a_v2.base_segment_ids[0], 1);
    assert_eq!(exp_a_v2.base_segment_ids[1_001], 1_002);
    assert_eq!(exp_a_v2.merkle_root_pin, merkle_root);
    assert_eq!(exp_a_v2.overlay_spans.len(), 1);
    assert_eq!(exp_a_v2.overlay_evals.len(), 1);

    // Mutating `exp-a-v2` MUST NOT affect `exp-a` or `main`!
    cat.write_span_to_branch(
        "exp-a-v2",
        "tenant-1",
        make_span(1, 1, "gpt-5", "exp-a-v2-out", 0.03),
    )
    .unwrap();
    let view_a = cat.resolve_branch_view("exp-a", "tenant-1", &[], &[]).unwrap();
    let view_v2 = cat
        .resolve_branch_view("exp-a-v2", "tenant-1", &[], &[])
        .unwrap();
    let view_main = cat
        .resolve_branch_view(MAIN_BRANCH, "tenant-1", &[], &[])
        .unwrap();
    assert_eq!(view_a.spans[0].output_text, "exp-a-out");
    assert_eq!(view_v2.spans[0].output_text, "exp-a-v2-out");
    assert!(view_main.spans.is_empty());

    // Duplicate branch name must be rejected cleanly.
    let dup = cat.create_branch(
        "exp-a",
        Some(MAIN_BRANCH),
        "tenant-1",
        100_060,
        vec![],
        [0u8; 32],
        "dup",
    );
    assert!(matches!(dup, Err(DbError::InvalidArgument(_))));

    cat.flush().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

// =============================================================================
// Test 2: Strict Isolation of Span, Eval, Custom-Table Mutations & Tombstones
// =============================================================================
#[test]
fn test_02_strict_mutation_and_tombstone_isolation() {
    let cat = BranchCatalog::in_memory();

    let base_spans: Vec<SpanRecord> = (1..=10)
        .map(|i| make_span(i, i, "claude-4", &format!("base_span_{i}"), 0.01))
        .collect();
    let base_evals: Vec<EvalRecord> = (1..=6)
        .map(|i| make_eval(i, "accuracy", 0.70, "base"))
        .collect();
    let base_rows = vec![make_row("cfg", "prod_v1", 10), make_row("temp", "0.7", 20)];

    cat.create_branch(
        "exp/grpo-v4",
        Some(MAIN_BRANCH),
        "t1",
        500,
        vec![1, 2, 3],
        [1u8; 32],
        "GRPO v4 isolation test",
    )
    .unwrap();
    cat.create_branch(
        "exp/sibling",
        Some(MAIN_BRANCH),
        "t1",
        500,
        vec![1, 2, 3],
        [1u8; 32],
        "Untouched sibling",
    )
    .unwrap();

    // On `exp/grpo-v4`: override spans 2 & 3, delete spans 4 & 5, add new span 11.
    cat.write_span_to_branch(
        "exp/grpo-v4",
        "t1",
        make_span(2, 2, "claude-4.5", "override_2", 0.02),
    )
    .unwrap();
    cat.write_span_to_branch(
        "exp/grpo-v4",
        "t1",
        make_span(3, 3, "claude-4.5", "override_3", 0.02),
    )
    .unwrap();
    let sid4 = base_spans[3].display_span_id().into_owned();
    let sid5 = base_spans[4].display_span_id().into_owned();
    cat.delete_span_in_branch("exp/grpo-v4", "t1", &sid4)
        .unwrap();
    cat.delete_span_in_branch("exp/grpo-v4", "t1", &sid5)
        .unwrap();
    cat.write_span_to_branch(
        "exp/grpo-v4",
        "t1",
        make_span(11, 11, "claude-4.5", "brand_new_11", 0.05),
    )
    .unwrap();

    // Relabel evals 1..=3 and add eval 7 on `exp/grpo-v4`.
    for i in 1..=3 {
        cat.write_eval_to_branch("exp/grpo-v4", "t1", make_eval(i, "accuracy", 0.95, "relabeled"))
            .unwrap();
    }
    cat.write_eval_to_branch("exp/grpo-v4", "t1", make_eval(7, "accuracy", 0.99, "added"))
        .unwrap();

    // Write custom-table overlay rows on `exp/grpo-v4`.
    cat.write_table_row_to_branch("exp/grpo-v4", "t1", "prompt_configs", make_row("lr", "1e-5", 1))
        .unwrap();
    cat.write_table_row_to_branch(
        "exp/grpo-v4",
        "t1",
        "prompt_configs",
        make_row("kl_beta", "0.04", 2),
    )
    .unwrap();

    // Resolve `exp/grpo-v4`: 10 base - 2 tombstones + 1 added = 9 spans!
    let v_exp = cat
        .resolve_branch_view("exp/grpo-v4", "t1", &base_spans, &base_evals)
        .unwrap();
    assert_eq!(v_exp.spans.len(), 9);
    assert_eq!(v_exp.stats.tombstones_applied, 2);
    assert_eq!(v_exp.stats.overlay_spans_applied, 3); // 2 overrides + 1 added
    let exp_sids: HashSet<String> = v_exp
        .spans
        .iter()
        .map(|s| s.display_span_id().into_owned())
        .collect();
    assert!(!exp_sids.contains(&sid4));
    assert!(!exp_sids.contains(&sid5));
    assert!(v_exp.spans.iter().any(|s| s.output_text == "override_2"));
    assert!(v_exp.spans.iter().any(|s| s.output_text == "brand_new_11"));

    assert_eq!(v_exp.evals.len(), 7);
    assert_eq!(v_exp.stats.overlay_evals_applied, 4);
    let mean_exp: f64 = v_exp.evals.iter().filter_map(|e| e.value_num).sum::<f64>()
        / v_exp.evals.len() as f64;
    let expected_mean = (3.0 * 0.95 + 3.0 * 0.70 + 0.99) / 7.0;
    assert!((mean_exp - expected_mean).abs() < 1e-12);

    let exp_rows = cat
        .resolve_table_rows("exp/grpo-v4", "t1", "prompt_configs", &base_rows)
        .unwrap();
    assert_eq!(exp_rows.len(), 4);

    // `main` and `exp/sibling` MUST remain 100% untouched!
    for untouched in [MAIN_BRANCH, "exp/sibling"] {
        let v = cat
            .resolve_branch_view(untouched, "t1", &base_spans, &base_evals)
            .unwrap();
        assert_eq!(v.spans.len(), 10);
        assert_eq!(v.stats.tombstones_applied, 0);
        assert_eq!(v.stats.overlay_spans_applied, 0);
        assert!(v.spans.iter().any(|s| s.display_span_id() == sid4));
        assert!(v.spans.iter().all(|s| s.output_text.starts_with("base_span_")));
        assert_eq!(v.evals.len(), 6);
        assert!(v.evals.iter().all(|e| (e.value_num.unwrap() - 0.70).abs() < 1e-12));
        let rows = cat
            .resolve_table_rows(untouched, "t1", "prompt_configs", &base_rows)
            .unwrap();
        assert_eq!(rows.len(), 2);
    }

    // Re-writing a tombstoned span on `exp/grpo-v4` resurrects it cleanly!
    cat.write_span_to_branch(
        "exp/grpo-v4",
        "t1",
        make_span(4, 4, "claude-4.5", "resurrected_4", 0.03),
    )
    .unwrap();
    let v_res = cat
        .resolve_branch_view("exp/grpo-v4", "t1", &base_spans, &base_evals)
        .unwrap();
    assert_eq!(v_res.spans.len(), 10);
    assert!(v_res.spans.iter().any(|s| s.output_text == "resurrected_4"));
}

// =============================================================================
// Test 3: `diff_branches` Exact Added/Modified/Deleted + Eval Metric Mean Delta
// =============================================================================
#[test]
fn test_03_diff_branches_exact_deltas_and_eval_metric_means() {
    let cat = BranchCatalog::in_memory();

    // Seed baseline state on `main`: 100 `accuracy` evals (mean = 0.81), 40 `faithfulness` evals (mean = 0.70),
    // 5 spans, and 2 custom-table rows.
    let mut base_evals = Vec::new();
    for i in 1..=100u64 {
        // 50 at 0.80 + 50 at 0.82 => exact mean 0.81!
        let v = if i <= 50 { 0.80 } else { 0.82 };
        base_evals.push(make_eval(i, "accuracy", v, "baseline"));
    }
    for i in 1..=40u64 {
        base_evals.push(make_eval(i, "faithfulness", 0.70, "baseline"));
    }
    cat.write_evals_to_branch(MAIN_BRANCH, "t1", base_evals)
        .unwrap();

    let base_spans: Vec<SpanRecord> = (1..=5)
        .map(|i| make_span(i, i, "m1", &format!("orig_{i}"), 0.01))
        .collect();
    cat.write_spans_to_branch(MAIN_BRANCH, "t1", base_spans.clone())
        .unwrap();
    cat.write_table_row_to_branch(MAIN_BRANCH, "t1", "eval_notes", make_row("run", "base", 1))
        .unwrap();

    // Fork `exp/grpo-v4` pinning 500 immutable segments!
    cat.create_branch(
        "exp/grpo-v4",
        Some(MAIN_BRANCH),
        "t1",
        9_000,
        (1..=500).collect(),
        [0x55u8; 32],
        "GRPO v4 relabeling",
    )
    .unwrap();

    // Relabel all 100 `accuracy` evals: 50 -> 0.88, 50 -> 0.90 => exact mean 0.89 (delta +0.08)!
    let mut relabeled = Vec::new();
    for i in 1..=100u64 {
        let v = if i <= 50 { 0.88 } else { 0.90 };
        relabeled.push(make_eval(i, "accuracy", v, "grpo-v4-judge"));
    }
    // Improve 20 of 40 `faithfulness` evals from 0.70 -> 0.90 => new mean 0.80 (delta +0.10)!
    for i in 1..=20u64 {
        relabeled.push(make_eval(i, "faithfulness", 0.90, "improved"));
    }
    // Add 10 brand-new `safety` evals at 0.98!
    for i in 101..=110u64 {
        relabeled.push(make_eval(i, "safety", 0.98, "new-metric"));
    }
    cat.write_evals_to_branch("exp/grpo-v4", "t1", relabeled)
        .unwrap();

    // Span mutations on `exp/grpo-v4`: modify span 1 & 2, delete span 3 & external base span 999, add spans 6, 7, 8.
    cat.write_span_to_branch("exp/grpo-v4", "t1", make_span(1, 1, "m2", "mod_1", 0.02))
        .unwrap();
    cat.write_span_to_branch("exp/grpo-v4", "t1", make_span(2, 2, "m2", "mod_2", 0.02))
        .unwrap();
    let sid3 = base_spans[2].display_span_id().into_owned();
    cat.delete_span_in_branch("exp/grpo-v4", "t1", &sid3)
        .unwrap();
    cat.delete_span_in_branch("exp/grpo-v4", "t1", "00000000000003e7")
        .unwrap();
    for i in 6..=8 {
        cat.write_span_to_branch("exp/grpo-v4", "t1", make_span(i, i, "m2", &format!("add_{i}"), 0.03))
            .unwrap();
    }

    // Custom table mutations on `exp/grpo-v4`.
    cat.write_table_row_to_branch("exp/grpo-v4", "t1", "eval_notes", make_row("run", "grpo-v4", 2))
        .unwrap();
    cat.write_table_row_to_branch("exp/grpo-v4", "t1", "eval_notes", make_row("winner", "true", 3))
        .unwrap();

    let diff = cat.diff_branches(MAIN_BRANCH, "exp/grpo-v4", "t1").unwrap();
    assert_eq!(diff.added_spans.len(), 3);
    assert_eq!(diff.modified_spans.len(), 2);
    assert_eq!(diff.deleted_spans.len(), 2);
    let deleted_key = trajectdb::storage::branching::span_overlay_key_for(&base_spans[2]);
    assert!(diff.deleted_spans.contains(&deleted_key));
    assert!(diff.deleted_spans.contains(&"00000000000003e7".to_string()));
    assert_eq!(diff.added_evals.len(), 10);
    assert_eq!(diff.modified_evals.len(), 120); // 100 accuracy + 20 faithfulness
    assert!(diff.deleted_evals.is_empty());
    assert_eq!(diff.zero_copy_shared_segments, 500);

    let acc = diff.eval_metric_deltas.get("accuracy").unwrap();
    assert_eq!(acc.base_count, 100);
    assert_eq!(acc.target_count, 100);
    assert_eq!(acc.modified_count, 100);
    assert!((acc.base_mean.unwrap() - 0.81).abs() < 1e-12);
    assert!((acc.target_mean.unwrap() - 0.89).abs() < 1e-12);
    assert!((acc.mean_delta - 0.08).abs() < 1e-12);

    let faith = diff.eval_metric_deltas.get("faithfulness").unwrap();
    assert_eq!(faith.base_count, 40);
    assert_eq!(faith.target_count, 40);
    assert_eq!(faith.modified_count, 20);
    assert!((faith.base_mean.unwrap() - 0.70).abs() < 1e-12);
    assert!((faith.target_mean.unwrap() - 0.80).abs() < 1e-12);
    assert!((faith.mean_delta - 0.10).abs() < 1e-12);

    let safety = diff.eval_metric_deltas.get("safety").unwrap();
    assert_eq!(safety.base_count, 0);
    assert_eq!(safety.target_count, 10);
    assert_eq!(safety.added_count, 10);
    assert_eq!(safety.base_mean, None);
    assert!((safety.target_mean.unwrap() - 0.98).abs() < 1e-12);

    let tdelta = diff.overlay_table_deltas.get("eval_notes").unwrap();
    assert_eq!(tdelta.base_row_count, 1);
    assert_eq!(tdelta.target_row_count, 3);
    assert_eq!(tdelta.added_rows.len(), 2);
    assert!(tdelta.removed_rows.is_empty());

    // Also verify `diff_branches_with_base` when baseline data lives in immutable segments!
    let cat2 = BranchCatalog::in_memory();
    let seg_spans = vec![make_span(1, 1, "m1", "seg_orig", 0.01)];
    let seg_evals = vec![
        make_eval(1, "accuracy", 0.80, "seg"),
        make_eval(2, "accuracy", 0.82, "seg"),
    ];
    cat2.create_branch("exp/rel", Some(MAIN_BRANCH), "t1", 1, vec![7, 8], [0; 32], "")
        .unwrap();
    cat2.write_span_to_branch("exp/rel", "t1", make_span(1, 1, "m2", "seg_updated", 0.02))
        .unwrap();
    cat2.write_eval_to_branch("exp/rel", "t1", make_eval(1, "accuracy", 0.90, "rel"))
        .unwrap();
    let diff2 = cat2
        .diff_branches_with_base(MAIN_BRANCH, "exp/rel", "t1", &seg_spans, &seg_evals)
        .unwrap();
    assert_eq!(diff2.modified_spans.len(), 1);
    assert_eq!(diff2.added_spans.len(), 0);
    let acc2 = diff2.eval_metric_deltas.get("accuracy").unwrap();
    assert!((acc2.base_mean.unwrap() - 0.81).abs() < 1e-12);
    assert!((acc2.target_mean.unwrap() - 0.86).abs() < 1e-12);
    assert!((acc2.mean_delta - 0.05).abs() < 1e-12);
}

// =============================================================================
// Test 4: Atomic 3-Way Merge Conflict Detection (`FailOnConflict`, `SourceWins`, `TargetWins`)
// =============================================================================
#[test]
fn test_04_merge_branch_3way_conflicts_and_atomic_policies() {
    let cat = BranchCatalog::in_memory();

    // Pre-fork baseline on `main`: spans 1..=4, evals 1..=2.
    for i in 1..=4 {
        cat.write_span_to_branch(MAIN_BRANCH, "t1", make_span(i, i, "m1", &format!("v0_{i}"), 0.01))
            .unwrap();
    }
    cat.write_eval_to_branch(MAIN_BRANCH, "t1", make_eval(1, "accuracy", 0.50, "v0"))
        .unwrap();
    cat.write_eval_to_branch(MAIN_BRANCH, "t1", make_eval(2, "accuracy", 0.50, "v0"))
        .unwrap();

    cat.create_branch("exp/feature", Some(MAIN_BRANCH), "t1", 10, vec![1, 2], [0; 32], "feat")
        .unwrap();

    let sid2 = make_span(2, 2, "m1", "", 0.0).display_span_id().into_owned();
    let sid3 = make_span(3, 3, "m1", "", 0.0).display_span_id().into_owned();

    // Conflicts created AFTER fork:
    // 1. Span 1: write-write conflict (both branches modified span 1 to different values)
    cat.write_span_to_branch("exp/feature", "t1", make_span(1, 1, "m2", "src_1", 0.02))
        .unwrap();
    cat.write_span_to_branch(MAIN_BRANCH, "t1", make_span(1, 1, "m1", "dst_1", 0.01))
        .unwrap();
    // 2. Span 2: delete-modify conflict (source deleted, target modified)
    cat.delete_span_in_branch("exp/feature", "t1", &sid2)
        .unwrap();
    cat.write_span_to_branch(MAIN_BRANCH, "t1", make_span(2, 2, "m1", "dst_2_mod", 0.01))
        .unwrap();
    // 3. Span 3: modify-delete conflict (source modified, target deleted)
    cat.write_span_to_branch("exp/feature", "t1", make_span(3, 3, "m2", "src_3_mod", 0.02))
        .unwrap();
    cat.delete_span_in_branch(MAIN_BRANCH, "t1", &sid3).unwrap();
    // 4. Eval (trace=1, accuracy): write-write conflict
    cat.write_eval_to_branch("exp/feature", "t1", make_eval(1, "accuracy", 0.91, "src"))
        .unwrap();
    cat.write_eval_to_branch(MAIN_BRANCH, "t1", make_eval(1, "accuracy", 0.77, "dst"))
        .unwrap();

    // Non-conflicting changes on `exp/feature` (must NOT partially commit on FailOnConflict!):
    // - Span 4 modified ONLY on source (pre-fork untouched on target -> clean fast-forward!)
    cat.write_span_to_branch("exp/feature", "t1", make_span(4, 4, "m2", "src_4_clean", 0.02))
        .unwrap();
    // - Brand new span 50 on source
    cat.write_span_to_branch("exp/feature", "t1", make_span(50, 50, "m2", "src_50_new", 0.02))
        .unwrap();
    // - Convergent write on span 60 (exact same content on both branches -> NOT a conflict!)
    let conv_span = make_span(60, 60, "m2", "identical_convergent", 0.02);
    cat.write_span_to_branch("exp/feature", "t1", conv_span.clone())
        .unwrap();
    cat.write_span_to_branch(MAIN_BRANCH, "t1", conv_span)
        .unwrap();
    // - Clean eval 2 modified only on source
    cat.write_eval_to_branch("exp/feature", "t1", make_eval(2, "accuracy", 0.88, "src-clean"))
        .unwrap();
    // - Custom table row added on source
    cat.write_table_row_to_branch("exp/feature", "t1", "notes", make_row("m", "clean", 99))
        .unwrap();

    // 1. `FailOnConflict`: MUST reject atomically without leaking span 4, span 50, eval 2, or table row!
    let err = cat
        .merge_branch("exp/feature", MAIN_BRANCH, "t1", MergeConflictPolicy::FailOnConflict)
        .unwrap_err();
    assert!(err.to_string().contains("4 3-way conflict"));

    let main_before = cat.resolve_branch_view(MAIN_BRANCH, "t1", &[], &[]).unwrap();
    assert!(
        !main_before.spans.iter().any(|s| s.output_text == "src_50_new"),
        "FailOnConflict must NEVER commit partial spans"
    );
    assert!(
        main_before.spans.iter().any(|s| s.output_text == "v0_4"),
        "FailOnConflict must NEVER partially fast-forward span 4"
    );
    assert!(
        main_before.overlay_table_rows.is_empty(),
        "FailOnConflict must NEVER commit partial custom-table rows"
    );
    let main_e2 = main_before
        .evals
        .iter()
        .find(|e| e.score_id == "sc_2_accuracy")
        .unwrap();
    assert!((main_e2.value_num.unwrap() - 0.50).abs() < 1e-12);

    // 2. `SourceWins`: resolves all 4 conflicts in favor of source + commits all non-conflicting changes!
    let rep_src = cat
        .merge_branch("exp/feature", MAIN_BRANCH, "t1", MergeConflictPolicy::SourceWins)
        .unwrap();
    assert_eq!(rep_src.conflicts_detected, 4);
    assert_eq!(rep_src.conflicts_resolved, 4);
    let kinds: HashSet<ConflictKind> = rep_src.conflicts.iter().map(|c| c.kind).collect();
    assert!(kinds.contains(&ConflictKind::SpanWriteWrite));
    assert!(kinds.contains(&ConflictKind::SpanDeleteModify));
    assert!(kinds.contains(&ConflictKind::SpanModifyDelete));
    assert!(kinds.contains(&ConflictKind::EvalWriteWrite));
    assert_eq!(rep_src.table_rows_merged, 1);

    let main_after = cat.resolve_branch_view(MAIN_BRANCH, "t1", &[], &[]).unwrap();
    assert!(main_after.spans.iter().any(|s| s.output_text == "src_1"));
    assert!(!main_after.spans.iter().any(|s| s.display_span_id() == sid2));
    assert!(main_after.spans.iter().any(|s| s.output_text == "src_3_mod"));
    assert!(main_after.spans.iter().any(|s| s.output_text == "src_4_clean"));
    assert!(main_after.spans.iter().any(|s| s.output_text == "src_50_new"));
    assert_eq!(main_after.overlay_table_rows["notes"].len(), 1);
    let main_e1 = main_after
        .evals
        .iter()
        .find(|e| e.score_id == "sc_1_accuracy")
        .unwrap();
    assert!((main_e1.value_num.unwrap() - 0.91).abs() < 1e-12);

    // 3. `TargetWins` between sibling branches `exp/left` and `exp/right`:
    cat.create_branch("exp/left", Some(MAIN_BRANCH), "t1", 20, vec![10], [0; 32], "L")
        .unwrap();
    cat.create_branch("exp/right", Some(MAIN_BRANCH), "t1", 20, vec![10], [0; 32], "R")
        .unwrap();
    cat.write_span_to_branch("exp/left", "t1", make_span(70, 70, "mL", "left_conflict", 0.01))
        .unwrap();
    cat.write_span_to_branch("exp/right", "t1", make_span(70, 70, "mR", "right_conflict", 0.01))
        .unwrap();
    cat.write_span_to_branch("exp/left", "t1", make_span(71, 71, "mL", "left_only", 0.01))
        .unwrap();
    cat.write_eval_to_branch("exp/left", "t1", make_eval(70, "accuracy", 0.11, "L"))
        .unwrap();
    cat.write_eval_to_branch("exp/right", "t1", make_eval(70, "accuracy", 0.99, "R"))
        .unwrap();

    let rep_tgt = cat
        .merge_branch("exp/left", "exp/right", "t1", MergeConflictPolicy::TargetWins)
        .unwrap();
    assert_eq!(rep_tgt.conflicts_detected, 2);
    assert_eq!(rep_tgt.conflicts_resolved, 2);
    assert_eq!(rep_tgt.spans_merged, 1); // only span 71 merged; span 70 kept target's version!

    let right_view = cat.resolve_branch_view("exp/right", "t1", &[], &[]).unwrap();
    assert!(right_view.spans.iter().any(|s| s.output_text == "right_conflict"));
    assert!(right_view.spans.iter().any(|s| s.output_text == "left_only"));
    let right_e70 = right_view
        .evals
        .iter()
        .find(|e| e.score_id == "sc_70_accuracy")
        .unwrap();
    assert!((right_e70.value_num.unwrap() - 0.99).abs() < 1e-12);
}

// =============================================================================
// Test 5: `drop_branch` & Segment Reference-Count GC Safety
// =============================================================================
#[test]
fn test_05_drop_branch_and_segment_refcount_gc_safety() {
    let cat = BranchCatalog::in_memory();

    cat.create_branch("exp-1", Some(MAIN_BRANCH), "t1", 1, vec![10, 11, 12], [0; 32], "")
        .unwrap();
    cat.create_branch("exp-2", Some(MAIN_BRANCH), "t1", 2, vec![11, 12, 13], [0; 32], "")
        .unwrap();
    // Nested child inherits [10, 11, 12] + adds [14] => pins [10, 11, 12, 14].
    cat.create_branch("exp-1-child", Some("exp-1"), "t1", 3, vec![14], [0; 32], "")
        .unwrap();

    let refs = cat.pinned_segment_refcounts();
    assert_eq!(refs.get(&10), Some(&2));
    assert_eq!(refs.get(&11), Some(&3));
    assert_eq!(refs.get(&12), Some(&3));
    assert_eq!(refs.get(&13), Some(&1));
    assert_eq!(refs.get(&14), Some(&1));
    for s in 10..=14 {
        assert!(cat.is_segment_pinned(s));
    }
    assert!(!cat.is_segment_pinned(999));

    // Drop `exp-1`: all its segments are STILL pinned by `exp-1-child` and `exp-2`!
    let r1 = cat.drop_branch("exp-1", "t1").unwrap();
    assert_eq!(r1.released_segment_ids, vec![10, 11, 12]);
    assert!(
        r1.unpinned_segment_ids.is_empty(),
        "no segment may be unpinned while exp-1-child still references 10, 11, 12"
    );
    for s in 10..=14 {
        assert!(cat.is_segment_pinned(s));
    }

    // Drop `exp-2`: ONLY segment 13 hits refcount 0; 11 & 12 remain pinned by `exp-1-child`!
    let r2 = cat.drop_branch("exp-2", "t1").unwrap();
    assert_eq!(r2.unpinned_segment_ids, vec![13]);
    assert!(!cat.is_segment_pinned(13));
    assert!(cat.is_segment_pinned(10));
    assert!(cat.is_segment_pinned(11));
    assert!(cat.is_segment_pinned(12));
    assert!(cat.is_segment_pinned(14));

    // Drop `exp-1-child`: final referencing branch gone -> 10, 11, 12, 14 all safe for GC!
    let r3 = cat.drop_branch("exp-1-child", "t1").unwrap();
    assert_eq!(r3.unpinned_segment_ids, vec![10, 11, 12, 14]);
    assert_eq!(r3.remaining_branch_count, 0);
    for s in 10..=14 {
        assert!(!cat.is_segment_pinned(s));
    }
    assert!(cat.pinned_segment_refcounts().is_empty());
}

// =============================================================================
// Test 6: Crash/Restart Persistence Under Plaintext AND KMS Whole-DB TDE (`TAE3`/AEAD)
// =============================================================================
#[test]
fn test_06_crash_restart_persistence_plaintext_and_kms_tde() {
    // ---- Part A: Plaintext Atomic Persistence ----
    let dir_plain = unique_temp_dir("persist_plain");
    let merkle = [0xCDu8; 32];
    let branch_id_saved;
    {
        let cat = BranchCatalog::open(&dir_plain, None).unwrap();
        let meta = cat
            .create_branch(
                "exp/plain-1",
                Some(MAIN_BRANCH),
                "tenant-p",
                777,
                vec![101, 102, 103],
                merkle,
                "plain branch desc",
            )
            .unwrap();
        branch_id_saved = meta.branch_id;
        cat.write_span_to_branch("exp/plain-1", "tenant-p", make_span(1, 1, "m1", "persisted_out", 0.04))
            .unwrap();
        cat.delete_span_in_branch("exp/plain-1", "tenant-p", "deadbeef00000001")
            .unwrap();
        cat.write_eval_to_branch("exp/plain-1", "tenant-p", make_eval(1, "accuracy", 0.94, "plain_rat"))
            .unwrap();
        cat.write_table_row_to_branch("exp/plain-1", "tenant-p", "cfg", make_row("a", "b", 7))
            .unwrap();
        // Drop handle directly (no manual flush — AtomicFsync already persisted atomically!).
    }

    // Reopen plaintext catalog and verify 100% state recovery + refcounts!
    {
        let reopened = BranchCatalog::open(&dir_plain, None).unwrap();
        assert_eq!(reopened.branch_count(), 1);
        let meta = reopened.get_branch("exp/plain-1", "tenant-p").unwrap();
        assert_eq!(meta.branch_id, branch_id_saved);
        assert_eq!(meta.fork_seq, 777);
        assert_eq!(meta.merkle_root_pin, merkle);
        assert_eq!(meta.base_segment_ids, vec![101, 102, 103]);
        assert!(meta.tombstone_span_ids.contains("deadbeef00000001"));
        assert!(reopened.is_segment_pinned(101));
        assert!(reopened.is_segment_pinned(103));
        let view = reopened
            .resolve_branch_view("exp/plain-1", "tenant-p", &[], &[])
            .unwrap();
        assert_eq!(view.spans.len(), 1);
        assert_eq!(view.spans[0].output_text, "persisted_out");
        assert_eq!(view.spans[0].context_dag_head, Some(Hash256([0x11u8; 32])));
        assert_eq!(view.spans[0].output_blob_ref, Some(Hash256([0x22u8; 32])));
        assert_eq!(view.evals.len(), 1);
        assert!((view.evals[0].value_num.unwrap() - 0.94).abs() < 1e-12);
        assert_eq!(view.overlay_table_rows["cfg"].len(), 1);

        // Plaintext downgrade guard: opening a plaintext catalog under an active KMS KeyRing MUST FAIL!
        let kr_active = KeyRing::new(1, [0x99u8; 32]);
        let downgrade = BranchCatalog::open(&dir_plain, Some(kr_active));
        assert!(matches!(downgrade, Err(DbError::Corruption(_))));
    }

    // ---- Part B: KMS Whole-DB TDE (`TAE3` multi-cipher + wrong-key fail-closed + rotation) ----
    let dir_kms = unique_temp_dir("persist_kms_tde");
    let key_v1 = [0x3Au8; 32];
    let key_v2 = [0x7Fu8; 32];
    let wrong_key = [0xE1u8; 32];
    let kr = KeyRing::new(1, key_v1).with_cipher_suite(CipherSuite::XChaCha20Poly1305);

    {
        let cat = BranchCatalog::open(&dir_kms, Some(kr.clone())).unwrap();
        cat.create_branch(
            "secret/grpo-alpha",
            Some(MAIN_BRANCH),
            "tenant-sec",
            888,
            vec![500, 501],
            [0xEEu8; 32],
            "SECRET_BRANCH_DESCRIPTION_42",
        )
        .unwrap();
        cat.write_span_to_branch(
            "secret/grpo-alpha",
            "tenant-sec",
            make_span(9, 9, "secret-model", "SECRET_SPAN_TOKEN_XYZ987", 0.12),
        )
        .unwrap();
        cat.write_eval_to_branch(
            "secret/grpo-alpha",
            "tenant-sec",
            make_eval(9, "accuracy", 0.99, "SECRET_EVAL_RATIONALE_777"),
        )
        .unwrap();
        cat.write_table_row_to_branch(
            "secret/grpo-alpha",
            "tenant-sec",
            "secrets_tbl",
            make_row("api_key", "SECRET_TABLE_PAYLOAD_555", 1),
        )
        .unwrap();
    }

    let catalog_file = dir_kms.join("branches").join("catalog.json");
    let raw_disk = fs::read(&catalog_file).unwrap();
    assert!(is_aead_envelope(&raw_disk), "catalog.json must be AEAD-sealed");
    assert_eq!(&raw_disk[..4], b"TAE3", "XChaCha20Poly1305 uses TAE3 envelope");

    // ZERO plaintext branch secrets may appear anywhere on disk!
    for secret in [
        b"secret/grpo-alpha".as_slice(),
        b"SECRET_BRANCH_DESCRIPTION_42",
        b"SECRET_SPAN_TOKEN_XYZ987",
        b"SECRET_EVAL_RATIONALE_777",
        b"SECRET_TABLE_PAYLOAD_555",
        b"tenant-sec",
    ] {
        assert!(
            !raw_disk.windows(secret.len()).any(|w| w == secret),
            "plaintext secret {:?} leaked to encrypted catalog.json!",
            String::from_utf8_lossy(secret)
        );
    }

    // Fail-closed: missing key MUST be rejected!
    assert!(matches!(
        BranchCatalog::open(&dir_kms, None),
        Err(DbError::PermissionDenied(_))
    ));

    // Fail-closed: wrong key MUST be rejected!
    let kr_wrong = KeyRing::new(1, wrong_key).with_cipher_suite(CipherSuite::XChaCha20Poly1305);
    assert!(matches!(
        BranchCatalog::open(&dir_kms, Some(kr_wrong)),
        Err(DbError::Corruption(_))
    ));

    // Fail-closed: tampered ciphertext byte MUST be rejected!
    let mut tampered = raw_disk.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    let dir_tamper = unique_temp_dir("persist_kms_tamper");
    fs::create_dir_all(dir_tamper.join("branches")).unwrap();
    fs::write(dir_tamper.join("branches").join("catalog.json"), &tampered).unwrap();
    assert!(matches!(
        BranchCatalog::open(&dir_tamper, Some(kr.clone())),
        Err(DbError::Corruption(_))
    ));

    // Correct key reopens cleanly, supports live key rotation to kid=2, and survives another restart!
    kr.rotate(2, key_v2).unwrap();
    {
        let reopened = BranchCatalog::open(&dir_kms, Some(kr.clone())).unwrap();
        let view = reopened
            .resolve_branch_view("secret/grpo-alpha", "tenant-sec", &[], &[])
            .unwrap();
        assert_eq!(view.spans[0].output_text, "SECRET_SPAN_TOKEN_XYZ987");
        assert_eq!(view.evals[0].rationale, "SECRET_EVAL_RATIONALE_777");
        assert!(reopened.is_segment_pinned(500));

        // Write another branch under rotated key kid=2!
        reopened
            .create_branch(
                "secret/grpo-beta",
                Some("secret/grpo-alpha"),
                "tenant-sec",
                900,
                vec![502],
                [0u8; 32],
                "rotated key write",
            )
            .unwrap();
    }

    // Reopen with rotated KeyRing (kid=2 active) — succeeds cleanly!
    let reopened2 = BranchCatalog::open(&dir_kms, Some(kr)).unwrap();
    assert_eq!(reopened2.branch_count(), 2);
    assert!(reopened2.is_segment_pinned(502));

    let _ = fs::remove_dir_all(&dir_plain);
    let _ = fs::remove_dir_all(&dir_kms);
    let _ = fs::remove_dir_all(&dir_tamper);
}

// =============================================================================
// Test 7: Strict Cross-Tenant Isolation
// =============================================================================
#[test]
fn test_07_strict_cross_tenant_isolation() {
    let cat = BranchCatalog::in_memory();

    cat.create_branch(
        "exp/private",
        Some(MAIN_BRANCH),
        "tenant-a",
        42,
        vec![10, 20],
        [0xAAu8; 32],
        "Tenant A confidential experiment",
    )
    .unwrap();
    cat.write_span_to_branch("exp/private", "tenant-a", make_span(1, 1, "m", "tenant-a-only", 0.01))
        .unwrap();
    cat.write_eval_to_branch("exp/private", "tenant-a", make_eval(1, "accuracy", 0.99, "a"))
        .unwrap();

    // Tenant B MUST NOT be able to read, mutate, fork, diff, merge, or drop Tenant A's branch!
    assert!(cat.get_branch("exp/private", "tenant-b").is_err());
    assert!(cat.resolve_branch_view("exp/private", "tenant-b", &[], &[]).is_err());
    assert!(cat
        .write_span_to_branch("exp/private", "tenant-b", make_span(2, 2, "m", "inject", 0.0))
        .is_err());
    assert!(cat.delete_span_in_branch("exp/private", "tenant-b", "0000000000000001").is_err());
    assert!(cat
        .write_eval_to_branch("exp/private", "tenant-b", make_eval(1, "accuracy", 0.0, "poison"))
        .is_err());
    assert!(cat
        .write_table_row_to_branch("exp/private", "tenant-b", "t", make_row("x", "y", 1))
        .is_err());
    assert!(cat.diff_branches(MAIN_BRANCH, "exp/private", "tenant-b").is_err());
    assert!(cat
        .merge_branch("exp/private", MAIN_BRANCH, "tenant-b", MergeConflictPolicy::SourceWins)
        .is_err());
    assert!(cat.drop_branch("exp/private", "tenant-b").is_err());
    assert!(cat
        .create_branch("stolen", Some("exp/private"), "tenant-b", 43, vec![], [0; 32], "")
        .is_err());
    assert!(cat.list_branches(Some("tenant-b")).is_empty());
    assert_eq!(cat.list_branches(Some("tenant-a")).len(), 1);

    // Tenant B can create its OWN isolated branch with the same name without colliding with Tenant A!
    cat.create_branch(
        "exp/private",
        Some(MAIN_BRANCH),
        "tenant-b",
        99,
        vec![20, 30],
        [0xBBu8; 32],
        "Tenant B own branch",
    )
    .unwrap();
    cat.write_span_to_branch("exp/private", "tenant-b", make_span(1, 1, "m", "tenant-b-only", 0.02))
        .unwrap();

    // Segment 20 is pinned by BOTH tenants (refcount == 2).
    assert_eq!(cat.pinned_segment_refcounts().get(&20), Some(&2));

    // Tenant B merges into its own `main` and drops its branch — Tenant A stays 100% untouched!
    cat.merge_branch("exp/private", MAIN_BRANCH, "tenant-b", MergeConflictPolicy::FailOnConflict)
        .unwrap();
    let drop_b = cat.drop_branch("exp/private", "tenant-b").unwrap();
    assert_eq!(drop_b.unpinned_segment_ids, vec![30]); // seg 20 STILL pinned by Tenant A!
    assert!(cat.is_segment_pinned(20));

    let view_a = cat
        .resolve_branch_view("exp/private", "tenant-a", &[], &[])
        .unwrap();
    assert_eq!(view_a.spans[0].output_text, "tenant-a-only");
    let main_a = cat
        .resolve_branch_view(MAIN_BRANCH, "tenant-a", &[], &[])
        .unwrap();
    assert!(main_a.spans.is_empty(), "Tenant B merge must never affect Tenant A main");
}

// =============================================================================
// Test 8: Branch-Name Injection, Protected `"main"` Drop, and Symlink Hardening
// =============================================================================
#[test]
fn test_08_branch_name_injection_and_protected_main_rejection() {
    let cat = BranchCatalog::in_memory();

    let long_name = "x".repeat(129);
    let malicious_names = [
        "",
        ".",
        "..",
        "../secret",
        "exp/../../etc/passwd",
        "foo..bar",
        "/leading/slash",
        "trailing/slash/",
        "double//slash",
        "has space",
        "ctrl\nchar",
        "nul\0byte",
        "back\\slash",
        "exp;DROP TABLE spans",
        "unicode/λ",
        long_name.as_str(),
    ];

    for bad in malicious_names {
        assert!(
            matches!(
                cat.create_branch(bad, Some(MAIN_BRANCH), "t1", 1, vec![], [0; 32], ""),
                Err(DbError::InvalidArgument(_))
            ),
            "create_branch must reject malicious name {bad:?}"
        );
    }

    // Cannot create or drop protected `"main"` branch.
    assert!(matches!(
        cat.create_branch(MAIN_BRANCH, None, "t1", 1, vec![], [0; 32], ""),
        Err(DbError::InvalidArgument(_))
    ));
    assert!(matches!(
        cat.drop_branch(MAIN_BRANCH, "t1"),
        Err(DbError::InvalidArgument(_))
    ));

    // Cannot self-merge.
    cat.create_branch("exp-self", Some(MAIN_BRANCH), "t1", 1, vec![], [0; 32], "")
        .unwrap();
    assert!(matches!(
        cat.merge_branch("exp-self", "exp-self", "t1", MergeConflictPolicy::FailOnConflict),
        Err(DbError::InvalidArgument(_))
    ));

    // Reject malicious table names & tenant IDs.
    assert!(matches!(
        cat.write_table_row_to_branch("exp-self", "t1", "../escape", make_row("a", "b", 1)),
        Err(DbError::InvalidArgument(_))
    ));
    assert!(matches!(
        cat.create_branch("ok", Some(MAIN_BRANCH), "", 1, vec![], [0; 32], ""),
        Err(DbError::InvalidArgument(_))
    ));
    assert!(matches!(
        cat.create_branch("ok", Some(MAIN_BRANCH), "bad\0tenant", 1, vec![], [0; 32], ""),
        Err(DbError::InvalidArgument(_))
    ));
}

// =============================================================================
// Test 9: High-Concurrency Multi-Threaded Branching, Reads, Diffs, and Refcount Integrity
// =============================================================================
#[test]
fn test_09_concurrent_branch_operations_and_refcount_integrity() {
    let cat = Arc::new(BranchCatalog::in_memory());
    let shared_segs: Vec<u64> = (1..=64).collect();

    let mut handles = Vec::new();
    for worker in 0..8usize {
        let c = Arc::clone(&cat);
        let segs = shared_segs.clone();
        handles.push(thread::spawn(move || {
            let tenant = format!("tenant-{}", worker % 2);
            for i in 0..16usize {
                let bname = format!("w{worker}/exp-{i}");
                let extra = 1_000 + (worker * 100 + i) as u64;
                let mut my_segs = segs.clone();
                my_segs.push(extra);
                c.create_branch(&bname, Some(MAIN_BRANCH), &tenant, i as u64, my_segs, [0; 32], "")
                    .unwrap();
                c.write_eval_to_branch(
                    &bname,
                    &tenant,
                    make_eval((worker * 100 + i) as u64, "accuracy", 0.88, "par"),
                )
                .unwrap();
                let diff = c.diff_branches(MAIN_BRANCH, &bname, &tenant).unwrap();
                assert_eq!(diff.zero_copy_shared_segments, 65);
                if !i.is_multiple_of(2) {
                    let drop_rep = c.drop_branch(&bname, &tenant).unwrap();
                    assert_eq!(drop_rep.unpinned_segment_ids, vec![extra]);
                }
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    // 8 workers * 8 surviving branches = 64 active branches, each pinning segments 1..=64!
    assert_eq!(cat.branch_count(), 64);
    let refs = cat.pinned_segment_refcounts();
    for s in 1..=64u64 {
        assert_eq!(refs.get(&s), Some(&64));
    }
}

// =============================================================================
// Test 10: Nested Lineage Resilience After Dropping Intermediate Parent + MAX_BRANCHES Cap
// =============================================================================
#[test]
fn test_10_nested_parent_drop_lineage_and_max_branches_cap() {
    let cat = BranchCatalog::in_memory();

    // Build 3-level hierarchy: main -> lvl1 -> lvl2 -> lvl3
    cat.create_branch("lvl1", Some(MAIN_BRANCH), "t1", 10, vec![1], [1; 32], "")
        .unwrap();
    cat.write_span_to_branch("lvl1", "t1", make_span(1, 1, "m", "from-lvl1", 0.01))
        .unwrap();
    cat.create_branch("lvl2", Some("lvl1"), "t1", 20, vec![2], [0; 32], "")
        .unwrap();
    cat.write_span_to_branch("lvl2", "t1", make_span(2, 2, "m", "from-lvl2", 0.02))
        .unwrap();
    cat.create_branch("lvl3", Some("lvl2"), "t1", 30, vec![3], [0; 32], "")
        .unwrap();
    cat.write_span_to_branch("lvl3", "t1", make_span(3, 3, "m", "from-lvl3", 0.03))
        .unwrap();

    // Drop BOTH intermediate ancestors `lvl1` and `lvl2`!
    cat.drop_branch("lvl1", "t1").unwrap();
    cat.drop_branch("lvl2", "t1").unwrap();

    // All segments 1, 2, 3 remain pinned by `lvl3`!
    assert!(cat.is_segment_pinned(1));
    assert!(cat.is_segment_pinned(2));
    assert!(cat.is_segment_pinned(3));

    // `lvl3` still knows its exact LCA against `main` and merges all 3 levels cleanly!
    let rep = cat
        .merge_branch("lvl3", MAIN_BRANCH, "t1", MergeConflictPolicy::FailOnConflict)
        .unwrap();
    assert_eq!(rep.spans_merged, 3);
    let main_view = cat.resolve_branch_view(MAIN_BRANCH, "t1", &[], &[]).unwrap();
    assert_eq!(main_view.spans.len(), 3);

    // Enforce per-tenant quota (MAX_BRANCHES_PER_TENANT = 128) AND global MAX_BRANCHES = 4096 guardrail!
    let cap_cat = BranchCatalog::in_memory();
    for i in 0..MAX_BRANCHES {
        let tenant = format!("t-{}", i / MAX_BRANCHES_PER_TENANT);
        cap_cat
            .create_branch(
                &format!("b-{i}"),
                Some(MAIN_BRANCH),
                &tenant,
                i as u64,
                vec![1],
                [0; 32],
                "",
            )
            .unwrap();
    }
    let tenant_overflow = cap_cat.create_branch(
        "b-tenant-overflow",
        Some(MAIN_BRANCH),
        "t-0",
        9998,
        vec![1],
        [0; 32],
        "",
    );
    assert!(matches!(tenant_overflow, Err(DbError::ResourceExhausted(_))));
    let overflow = cap_cat.create_branch(
        "b-overflow",
        Some(MAIN_BRANCH),
        "t-extra",
        9999,
        vec![1],
        [0; 32],
        "",
    );
    assert!(matches!(overflow, Err(DbError::ResourceExhausted(_))));
}
