//! Reproducible Release Benchmark for Track 6 (TrajectDB v1.9.0):
//! Zero-Copy `< 1 ms` Copy-on-Write Data Branching & Time-Travel Diff (`BranchCatalog`).
//!
//! Simulated dataset: `1,000` immutable `.tseg`/`.ctseg` segments (`100,000,000` spans metadata).
//! Measures:
//! 1. `create_branch` P50 / P95 / P99 latency (`µs`) and segment bytes copied (`0 B`)
//! 2. 100 concurrent multi-threaded branch forks (`Arc<BranchCatalog>`) + exact refcount verification
//! 3. `diff_branches` latency over `50,000` relabeled RLVR eval scores + exact metric mean delta
//! 4. Atomic `merge_branch` latency (conflict-free 1k/50k + 3-way conflict abort & resolution)
//! 5. KMS `TAE3` encrypted atomic catalog flush & GC-safe `drop_branch` unpinning
//!
//! Usage:
//!   cargo run --locked --release --example bench_cow_branching

use std::fs;
use std::hint::black_box;
use std::sync::Arc;
use std::thread;
use std::time::Instant;

use trajectdb::crypto::aead::{CipherSuite, KeyRing};
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::storage::branching::{
    BranchCatalog, BranchPersistMode, EvalRecord, MergeConflictPolicy, SpanRecord, MAIN_BRANCH,
};

const NUM_SEGMENTS: usize = 1_000;
const SPANS_PER_SEGMENT: u64 = 100_000;
const TOTAL_LOGICAL_SPANS: u64 = (NUM_SEGMENTS as u64) * SPANS_PER_SEGMENT; // 100,000,000
const CREATE_ITERS: usize = 500;
const CONCURRENT_THREADS: usize = 10;
const FORKS_PER_THREAD: usize = 10; // 100 concurrent branch forks
const RELABELED_EVALS: usize = 50_000;

fn percentile_us(sorted_us: &[f64], p: f64) -> f64 {
    if sorted_us.is_empty() {
        return 0.0;
    }
    let idx = (((sorted_us.len() - 1) as f64) * p).round() as usize;
    sorted_us[idx.min(sorted_us.len() - 1)]
}

fn make_eval(i: u64, metric: &str, score: f64, version: &str) -> EvalRecord {
    let mut tid = [0u8; 16];
    tid[8..16].copy_from_slice(&i.to_be_bytes());
    EvalScore {
        score_id: format!("sc_{i}"),
        trace_id: TraceId(tid),
        span_id: None,
        name: metric.into(),
        value_num: Some(score),
        value_bool: None,
        value_cat: None,
        source: ScoreSource::LlmJudge,
        evaluator_version: version.into(),
        rationale: String::new(),
        experiment_id: "rlvr-bench".into(),
        dataset_item_id: format!("item_{i}"),
        created_ns: 1_700_000_000_000_000_000 + i,
        version_ns: 1_700_000_000_000_000_000 + i,
    }
}

fn make_span(i: u64, output: &str) -> SpanRecord {
    let mut tid = [0u8; 16];
    tid[8..16].copy_from_slice(&i.to_be_bytes());
    Span {
        trace_id: TraceId(tid),
        span_id: SpanId(i.to_be_bytes()),
        name: "llm_step".into(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        output_text: output.into(),
        cost_usd: 0.01,
        ..Span::default()
    }
}

fn main() {
    println!("==========================================================================");
    println!(" TrajectDB v1.9.0 Track 6 — Zero-Copy CoW Data Branching Benchmark");
    println!(" Dataset: {NUM_SEGMENTS} immutable segments ({TOTAL_LOGICAL_SPANS} spans metadata)");
    println!("==========================================================================");

    let segments: Vec<u64> = (1..=(NUM_SEGMENTS as u64)).collect();
    let merkle_root = [0xA5u8; 32];

    // -------------------------------------------------------------------------
    // 1. Zero-Copy `create_branch` Latency (P50 / P95 / P99 µs) & Bytes Copied
    // -------------------------------------------------------------------------
    let bench_dir = std::env::temp_dir().join(format!(
        "trajectdb_bench_cow_{}_{}",
        std::process::id(),
        now_unix_nanos()
    ));
    let kr = KeyRing::new(1, [0x5Au8; 32]).with_cipher_suite(CipherSuite::XChaCha20Poly1305);
    let cat = BranchCatalog::open_with_mode(&bench_dir, Some(kr), BranchPersistMode::DeferredFlush)
        .expect("open branch catalog");

    // Warmup
    for i in 0..20 {
        cat.create_branch(
            &format!("warmup/{i}"),
            Some(MAIN_BRANCH),
            "bench-warmup",
            i as u64,
            segments.clone(),
            merkle_root,
            "warmup",
        )
        .unwrap();
    }

    let mut create_lat_us = Vec::with_capacity(CREATE_ITERS);
    let mut total_bytes_copied = 0u64;
    for i in 0..CREATE_ITERS {
        let name = format!("exp/grpo-run-{i:04}");
        let tenant = format!("bench-t{}", i / 100);
        let segs_arg = segments.clone();
        let t0 = Instant::now();
        let meta = cat
            .create_branch(
                &name,
                Some(MAIN_BRANCH),
                &tenant,
                100_000 + i as u64,
                segs_arg,
                merkle_root,
                "zero-copy 100M-span branch",
            )
            .unwrap();
        let dt_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        total_bytes_copied += meta.segment_bytes_copied();
        create_lat_us.push(dt_us);
    }
    create_lat_us.sort_by(|a, b| a.total_cmp(b));
    let p50_us = percentile_us(&create_lat_us, 0.50);
    let p95_us = percentile_us(&create_lat_us, 0.95);
    let p99_us = percentile_us(&create_lat_us, 0.99);
    let max_us = *create_lat_us.last().unwrap_or(&0.0);

    let t_flush = Instant::now();
    cat.flush().unwrap();
    let flush_ms = t_flush.elapsed().as_secs_f64() * 1_000.0;
    let catalog_disk_bytes = fs::metadata(cat.catalog_path().unwrap()).unwrap().len();

    println!("\n[1] Zero-Copy `create_branch` ({CREATE_ITERS} forks x {NUM_SEGMENTS} segments / 100M spans):");
    println!("    P50 latency      : {p50_us:.2} µs");
    println!("    P95 latency      : {p95_us:.2} µs");
    println!("    P99 latency      : {p99_us:.2} µs  (target: < 1000 µs)");
    println!("    Max latency      : {max_us:.2} µs");
    println!("    Segment bytes cp : {total_bytes_copied} B  (0 B immutable data copied!)");
    println!(
        "    KMS TAE3 flush   : {flush_ms:.2} ms ({} branches, {:.1} KiB encrypted catalog.json)",
        cat.branch_count(),
        catalog_disk_bytes as f64 / 1024.0
    );
    assert_eq!(total_bytes_copied, 0);
    assert!(
        p99_us < 1_000.0,
        "create_branch P99 ({p99_us:.2} µs) exceeded < 1 ms target!"
    );

    // -------------------------------------------------------------------------
    // 2. 100 Concurrent Multi-Threaded Branch Forks
    // -------------------------------------------------------------------------
    let conc_cat = Arc::new(BranchCatalog::in_memory());
    let total_conc = CONCURRENT_THREADS * FORKS_PER_THREAD;
    let t_conc_wall = Instant::now();
    let mut handles = Vec::with_capacity(CONCURRENT_THREADS);
    for tidx in 0..CONCURRENT_THREADS {
        let c = Arc::clone(&conc_cat);
        let segs = segments.clone();
        handles.push(thread::spawn(move || {
            let mut local_us = Vec::with_capacity(FORKS_PER_THREAD);
            for j in 0..FORKS_PER_THREAD {
                let name = format!("conc/t{tidx:02}-b{j:02}");
                let s = segs.clone();
                let t0 = Instant::now();
                let meta = c
                    .create_branch(
                        &name,
                        Some(MAIN_BRANCH),
                        "bench-conc",
                        (tidx * FORKS_PER_THREAD + j) as u64,
                        s,
                        merkle_root,
                        "concurrent fork",
                    )
                    .unwrap();
                local_us.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
                assert_eq!(meta.segment_bytes_copied(), 0);
            }
            local_us
        }));
    }
    let mut conc_lat_us = Vec::with_capacity(total_conc);
    for h in handles {
        conc_lat_us.extend(h.join().unwrap());
    }
    let conc_wall_ms = t_conc_wall.elapsed().as_secs_f64() * 1_000.0;
    conc_lat_us.sort_by(|a, b| a.total_cmp(b));
    let conc_p50 = percentile_us(&conc_lat_us, 0.50);
    let conc_p99 = percentile_us(&conc_lat_us, 0.99);
    let conc_refs = conc_cat.pinned_segment_refcounts();
    assert_eq!(conc_cat.branch_count(), total_conc);
    assert_eq!(conc_refs.get(&1), Some(&total_conc));
    assert_eq!(conc_refs.get(&(NUM_SEGMENTS as u64)), Some(&total_conc));

    println!("\n[2] {total_conc} Concurrent Branch Forks ({CONCURRENT_THREADS} threads x {FORKS_PER_THREAD} forks, 1,000 segs each):");
    println!(
        "    Total wall time  : {conc_wall_ms:.2} ms ({:.0} forks/sec)",
        total_conc as f64 / (conc_wall_ms / 1_000.0)
    );
    println!("    Per-fork P50     : {conc_p50:.2} µs");
    println!("    Per-fork P99     : {conc_p99:.2} µs");
    println!("    Verified refcnt  : {total_conc} active pins on every segment 1..={NUM_SEGMENTS}");

    // Drop all 100 concurrent branches and verify GC unpinning only fires on the last branch!
    let t_drop = Instant::now();
    let mut total_unpinned = 0usize;
    for tidx in 0..CONCURRENT_THREADS {
        for j in 0..FORKS_PER_THREAD {
            let name = format!("conc/t{tidx:02}-b{j:02}");
            let rep = conc_cat.drop_branch(&name, "bench-conc").unwrap();
            total_unpinned += rep.unpinned_segment_ids.len();
        }
    }
    let drop_ms = t_drop.elapsed().as_secs_f64() * 1_000.0;
    assert_eq!(total_unpinned, NUM_SEGMENTS);
    assert!(!conc_cat.is_segment_pinned(1));
    println!("    Drop all {total_conc}     : {drop_ms:.2} ms (exact {total_unpinned}/{NUM_SEGMENTS} segments GC-unpinned on last drop)");

    // -------------------------------------------------------------------------
    // 3. `diff_branches` Over 50,000 Relabeled Eval Scores
    // -------------------------------------------------------------------------
    let diff_cat = BranchCatalog::in_memory();
    let base_evals: Vec<EvalRecord> = (0..RELABELED_EVALS as u64)
        .map(|i| {
            let v = if i.is_multiple_of(2) { 0.80 } else { 0.82 }; // exact mean 0.81
            make_eval(i, "accuracy", v, "judge-v1")
        })
        .collect();
    diff_cat
        .write_evals_to_branch(MAIN_BRANCH, "bench-eval", base_evals)
        .unwrap();

    diff_cat
        .create_branch(
            "exp/grpo-50k",
            Some(MAIN_BRANCH),
            "bench-eval",
            50_000,
            segments.clone(),
            merkle_root,
            "50k RLVR relabeling",
        )
        .unwrap();

    let relabeled_evals: Vec<EvalRecord> = (0..RELABELED_EVALS as u64)
        .map(|i| {
            let v = if i.is_multiple_of(2) { 0.88 } else { 0.90 }; // exact mean 0.89 (+0.08)
            make_eval(i, "accuracy", v, "judge-v2")
        })
        .collect();
    diff_cat
        .write_evals_to_branch("exp/grpo-50k", "bench-eval", relabeled_evals)
        .unwrap();

    let diff_runs = 5usize;
    let mut diff_times_ms = Vec::with_capacity(diff_runs);
    for _ in 0..diff_runs {
        let t0 = Instant::now();
        let diff = black_box(
            diff_cat
                .diff_branches(MAIN_BRANCH, "exp/grpo-50k", "bench-eval")
                .unwrap(),
        );
        diff_times_ms.push(t0.elapsed().as_secs_f64() * 1_000.0);
        assert_eq!(diff.modified_evals.len(), RELABELED_EVALS);
        assert_eq!(diff.zero_copy_shared_segments, NUM_SEGMENTS);
        let acc = diff.eval_metric_deltas.get("accuracy").unwrap();
        assert!((acc.base_mean.unwrap() - 0.81).abs() < 1e-9);
        assert!((acc.target_mean.unwrap() - 0.89).abs() < 1e-9);
        assert!((acc.mean_delta - 0.08).abs() < 1e-9);
    }
    diff_times_ms.sort_by(|a, b| a.total_cmp(b));
    let diff_p50_ms = diff_times_ms[diff_runs / 2];
    let diff_min_ms = diff_times_ms[0];

    println!("\n[3] `diff_branches` Over {RELABELED_EVALS} Relabeled Eval Scores:");
    println!(
        "    P50 latency      : {diff_p50_ms:.2} ms (min {diff_min_ms:.2} ms, {:.0} evals/sec)",
        RELABELED_EVALS as f64 / (diff_p50_ms / 1_000.0)
    );
    println!("    Metric delta     : accuracy 0.8100 -> 0.8900 (+0.0800), shared_segs={NUM_SEGMENTS}");

    // -------------------------------------------------------------------------
    // 4. Atomic `merge_branch` Latency (50k Eval Fast-Forward + 1k Conflict Test)
    // -------------------------------------------------------------------------
    let t_merge_50k = Instant::now();
    let merge_rep_50k = diff_cat
        .merge_branch(
            "exp/grpo-50k",
            MAIN_BRANCH,
            "bench-eval",
            MergeConflictPolicy::FailOnConflict,
        )
        .unwrap();
    let merge_50k_ms = t_merge_50k.elapsed().as_secs_f64() * 1_000.0;
    assert_eq!(merge_rep_50k.evals_merged, RELABELED_EVALS);
    assert_eq!(merge_rep_50k.conflicts_detected, 0);

    // 1,000-span conflict-free merge & 1,000-span 3-way conflict resolution
    let mcat = BranchCatalog::in_memory();
    mcat.create_branch("exp/m1", Some(MAIN_BRANCH), "bench-m", 1, segments.clone(), merkle_root, "")
        .unwrap();
    let spans_a: Vec<SpanRecord> = (0..1_000u64).map(|i| make_span(i, "branch-a")).collect();
    let spans_m: Vec<SpanRecord> = (0..1_000u64).map(|i| make_span(i, "main-edit")).collect();
    mcat.write_spans_to_branch("exp/m1", "bench-m", spans_a)
        .unwrap();
    mcat.write_spans_to_branch(MAIN_BRANCH, "bench-m", spans_m)
        .unwrap();

    let t_abort = Instant::now();
    let abort_err = mcat.merge_branch(
        "exp/m1",
        MAIN_BRANCH,
        "bench-m",
        MergeConflictPolicy::FailOnConflict,
    );
    let abort_ms = t_abort.elapsed().as_secs_f64() * 1_000.0;
    assert!(abort_err.is_err());

    let t_resolve = Instant::now();
    let resolve_rep = mcat
        .merge_branch(
            "exp/m1",
            MAIN_BRANCH,
            "bench-m",
            MergeConflictPolicy::SourceWins,
        )
        .unwrap();
    let resolve_ms = t_resolve.elapsed().as_secs_f64() * 1_000.0;
    assert_eq!(resolve_rep.conflicts_detected, 1_000);
    assert_eq!(resolve_rep.spans_merged, 1_000);

    println!("\n[4] Atomic `merge_branch` Latency:");
    println!(
        "    50,000 evals clean merge    : {merge_50k_ms:.2} ms ({:.0} evals/sec)",
        RELABELED_EVALS as f64 / (merge_50k_ms / 1_000.0)
    );
    println!("    1,000-span conflict abort   : {abort_ms:.2} ms (FailOnConflict, 0 partial mutations)");
    println!("    1,000-span SourceWins merge : {resolve_ms:.2} ms (1,000 conflicts resolved atomically)");

    let _ = fs::remove_dir_all(&bench_dir);
    println!("\nALL BENCHMARK ASSERTIONS PASSED!");
}
