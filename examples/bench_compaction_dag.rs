//! Reproducible `--release` benchmark for TrajectDB v1.9.0 Track 1:
//! Native AI Agent Context-Compaction Engine.
//!
//! Benchmarks `10,000` multi-compaction trajectories (`400,000` total turns, `3` nested
//! compactions/trace = `30,000` `CompactionEdge`s):
//! 1. Multi-mode iterative `O(|V|)` rehydration latency & throughput (`ExactLlmView`,
//!    `FullLossless`, `AtTurn(20)`).
//! 2. Single-trace dropped-entity recall & KV-cache attribution forensics latency.
//! 3. Fleet compaction-induced failure causality (`O(|V|)` DAG-memoized Mutual Information +
//!    Pearson `χ²` + Lift) vs naive unmemoized per-trace scan with **100% exact parity**.
//!
//! Run with:
//! `cargo run --locked --release --example bench_compaction_dag`

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::time::Instant;

use trajectdb::model::ids::{Hash256, SpanId};
use trajectdb::model::span::{ChatMessage, ToolCall};
use trajectdb::query::compaction::{
    analyze_compaction, analyze_fleet_compaction_causality, rehydrate_trajectory, sha256_messages,
    CompactionCausalFinding, CompactionFactorKind, EntityKind, FleetCausalityConfig,
    RehydrateMode, TraceOutcomeInput,
};
use trajectdb::storage::merkle_dag::{CompactionEdge, MerkleDagStore};

const NUM_TRACES: usize = 10_000;
const TURNS_PER_TRACE: usize = 40;
const COMPACTIONS_PER_TRACE: usize = 3;
const NUM_WORKFLOW_TEMPLATES: usize = 32;

fn percentile_us(sorted_us: &[f64], p: f64) -> f64 {
    if sorted_us.is_empty() {
        return 0.0;
    }
    let idx = ((sorted_us.len() as f64 - 1.0) * p).round() as usize;
    sorted_us[idx.min(sorted_us.len() - 1)]
}

#[inline]
fn mi_cell_bits(joint: u64, marg_x: u64, marg_y: u64, total: u64) -> f64 {
    if joint == 0 || marg_x == 0 || marg_y == 0 || total == 0 {
        return 0.0;
    }
    let jf = joint as f64;
    let tf = total as f64;
    let ratio = (jf * tf) / ((marg_x as f64) * (marg_y as f64));
    (jf / tf) * ratio.log2()
}

/// Unmemoized naive per-trace scan baseline calling `analyze_compaction` independently for every
/// trajectory (reading & re-extracting entities per trace with ZERO cross-trace chunk memoization)
/// and computing exact 2x2 MI + Pearson χ² + Lift statistics for 100% parity verification.
fn naive_fleet_compaction_causality(
    dag: &MerkleDagStore,
    outcomes: &[TraceOutcomeInput],
    cfg: &FleetCausalityConfig,
) -> Vec<CompactionCausalFinding> {
    let n_u64 = outcomes.len() as u64;
    let mut total_failed = 0u64;
    let mut factor_counts: BTreeMap<CompactionFactorKind, (u64, u64)> = BTreeMap::new();

    for item in outcomes {
        let failed = !item.succeeded;
        if failed {
            total_failed += 1;
        }
        let analysis = analyze_compaction(dag, &item.trace_id, &item.tenant_id).unwrap();
        if analysis.compaction_count == 0 {
            continue;
        }
        let mut trace_factors: BTreeSet<CompactionFactorKind> = BTreeSet::new();
        trace_factors.insert(CompactionFactorKind::AnyCompaction);
        let depth = analysis.max_nesting_depth;
        for k in 1..=depth.min(8) {
            trace_factors.insert(CompactionFactorKind::CompactionDepthAtLeast(k));
        }
        if depth > 8 {
            trace_factors.insert(CompactionFactorKind::CompactionDepthAtLeast(depth));
        }

        let mut trace_strategies: BTreeSet<String> = BTreeSet::new();
        let mut max_edge_drop = 0.0f64;
        for ev in &analysis.events {
            trace_strategies.insert(ev.strategy.clone());
            trace_factors.insert(CompactionFactorKind::Strategy(ev.strategy.clone()));
            if cfg.analyze_entity_drops {
                if ev.entity_drop_rate > max_edge_drop {
                    max_edge_drop = ev.entity_drop_rate;
                }
                if ev.entity_drop_rate >= cfg.high_entity_drop_threshold {
                    trace_factors.insert(CompactionFactorKind::StrategyWithHighEntityDrop(
                        ev.strategy.clone(),
                    ));
                }
                for ent in &ev.dropped_entities {
                    trace_factors.insert(CompactionFactorKind::DroppedEntityKind(ent.kind));
                }
            }
        }
        if analysis.overall_compression_ratio >= cfg.aggressive_compression_ratio {
            trace_factors.insert(CompactionFactorKind::AggressiveCompression);
        }
        if cfg.analyze_entity_drops && max_edge_drop >= cfg.high_entity_drop_threshold {
            trace_factors.insert(CompactionFactorKind::HighEntityDrop);
            for s in &trace_strategies {
                trace_factors.insert(CompactionFactorKind::StrategyWithHighEntityDrop(s.clone()));
            }
        }
        for factor in trace_factors {
            let entry = factor_counts.entry(factor).or_insert((0, 0));
            entry.0 += 1;
            if failed {
                entry.1 += 1;
            }
        }
    }

    let total_succeeded = n_u64 - total_failed;
    let baseline_fail_rate = (total_failed as f64) / (n_u64 as f64);
    let min_support = cfg.min_support.max(1);
    let mut findings = Vec::new();
    for (factor, (n1, f1)) in factor_counts {
        if n1 < min_support {
            continue;
        }
        let s1 = n1 - f1;
        let n0 = n_u64 - n1;
        let f0 = total_failed - f1;
        let s0 = total_succeeded - s1;
        let exposed_fail_rate = (f1 as f64) / (n1 as f64);
        let unexposed_fail_rate = if n0 > 0 { (f0 as f64) / (n0 as f64) } else { 0.0 };
        let failure_rate_lift = exposed_fail_rate - baseline_fail_rate;
        let contrast_lift = exposed_fail_rate - unexposed_fail_rate;
        let relative_risk = if n0 > 0 && unexposed_fail_rate > 0.0 {
            exposed_fail_rate / unexposed_fail_rate
        } else if baseline_fail_rate > 0.0 {
            exposed_fail_rate / baseline_fail_rate
        } else {
            1.0
        };
        let mi_bits = (mi_cell_bits(f1, n1, total_failed, n_u64)
            + mi_cell_bits(s1, n1, total_succeeded, n_u64)
            + mi_cell_bits(f0, n0, total_failed, n_u64)
            + mi_cell_bits(s0, n0, total_succeeded, n_u64))
        .max(0.0);
        let chi2 = if n1 > 0 && n0 > 0 && total_failed > 0 && total_succeeded > 0 {
            let det = (f1 as f64) * (s0 as f64) - (s1 as f64) * (f0 as f64);
            let num = (n_u64 as f64) * det * det;
            let den =
                (n1 as f64) * (n0 as f64) * (total_failed as f64) * (total_succeeded as f64);
            (num / den).max(0.0)
        } else {
            0.0
        };
        let g_statistic = 2.0 * (n_u64 as f64) * std::f64::consts::LN_2 * mi_bits;
        let factor_label = factor.label();
        findings.push(CompactionCausalFinding {
            factor,
            factor_label,
            exposed_total: n1,
            exposed_failed: f1,
            unexposed_total: n0,
            unexposed_failed: f0,
            exposed_fail_rate,
            unexposed_fail_rate,
            baseline_fail_rate,
            failure_rate_lift,
            contrast_lift,
            relative_risk,
            mutual_information_bits: mi_bits,
            chi2,
            g_statistic,
            statistically_significant_failure_driver: chi2 >= 3.841 && failure_rate_lift > 0.0,
        });
    }
    findings.sort_by(|a, b| {
        b.chi2
            .total_cmp(&a.chi2)
            .then_with(|| b.mutual_information_bits.total_cmp(&a.mutual_information_bits))
            .then_with(|| b.failure_rate_lift.total_cmp(&a.failure_rate_lift))
            .then_with(|| a.factor_label.cmp(&b.factor_label))
    });
    if cfg.top_k < findings.len() {
        findings.truncate(cfg.top_k);
    }
    findings
}

struct TemplateNodes {
    n0: Hash256,
    round1_turns: Vec<[u8; 32]>,
    round2_turns: Vec<[u8; 32]>,
    round3_turns: Vec<[u8; 32]>,
    s1_good: [u8; 32],
    s2_good: [u8; 32],
    s3_good: [u8; 32],
    s1_bad: [u8; 32],
    s2_bad: [u8; 32],
    s3_bad: [u8; 32],
    post_first_good: [u8; 32],
    final_head_good: [u8; 32],
    post_first_bad: [u8; 32],
    final_head_bad: [u8; 32],
    original_40_messages: Vec<ChatMessage>,
}

fn build_template(dag: &mut MerkleDagStore, tpl_id: usize) -> TemplateNodes {
    let sys = ChatMessage::new(
        "system",
        format!(
            "Workflow template #{tpl_id}: autonomous Rust systems agent. \
             NEVER modify Cargo.toml or Cargo.lock. MUST preserve tenant isolation."
        ),
    );
    let mut original_40 = Vec::with_capacity(TURNS_PER_TRACE);
    original_40.push(sys.clone());

    let mut r1_msgs = Vec::with_capacity(12);
    for t in 1..=12usize {
        let msg = if t % 3 == 0 {
            ChatMessage {
                role: "assistant".into(),
                content: format!(
                    "Step {t} (tpl {tpl_id}): auditing src/storage/shard_{tpl_id}.rs for E0597 in wal_commit_{tpl_id} (64KiB)."
                ),
                name: None,
                tool_call_id: None,
                tool_calls: vec![ToolCall {
                    id: format!("tc_{tpl_id}_{t}"),
                    name: "fs_read".into(),
                    arguments: format!(r#"{{"path":"src/storage/shard_{tpl_id}.rs"}}"#),
                }],
            }
        } else {
            ChatMessage::new(
                if t % 2 == 1 { "user" } else { "assistant" },
                format!(
                    "Turn {t} (tpl {tpl_id}): verify endpoint https://api.trajectdb.internal/v1/shard/{tpl_id} \
                     with TimeoutError guard 500ms and magic 0x8000_{tpl_id:04x}."
                ),
            )
        };
        original_40.push(msg.clone());
        r1_msgs.push(msg);
    }

    // Intern [sys, r1_msgs[0..12]] -> 13 nodes
    let mut seq1 = vec![sys.clone()];
    seq1.extend(r1_msgs.clone());
    let (h_r1, _) = dag.intern_messages(&seq1).unwrap();
    let chain_r1 = dag.node_chain(h_r1.unwrap()).unwrap();
    let n0 = chain_r1[0].node_hash;
    let round1_turns: Vec<[u8; 32]> = chain_r1[1..].iter().map(|n| n.node_hash.0).collect();

    // Faithful vs lossy Round-1 summaries
    let s1_good_msg = ChatMessage::new(
        "system",
        format!(
            "[Summary #1 tpl {tpl_id}] NEVER modify Cargo.toml or Cargo.lock. MUST preserve tenant isolation. \
             src/storage/shard_{tpl_id}.rs E0597 wal_commit_{tpl_id} TimeoutError 64KiB 500ms 0x8000_{tpl_id:04x} \
             https://api.trajectdb.internal/v1/shard/{tpl_id} fs_read."
        ),
    );
    let s1_bad_msg = ChatMessage::new("system", format!("[Truncated #1 tpl {tpl_id}] Continuing task."));

    let mut r2_msgs = Vec::with_capacity(12);
    for t in 13..=24usize {
        let msg = ChatMessage::new(
            if t % 2 == 1 { "user" } else { "assistant" },
            format!(
                "Turn {t} (tpl {tpl_id}): checking src/query/plan_{tpl_id}.rs against HTTP 503 and v1.9.0."
            ),
        );
        original_40.push(msg.clone());
        r2_msgs.push(msg);
    }

    let mut seq2_good = vec![sys.clone(), s1_good_msg.clone()];
    seq2_good.extend(r2_msgs.clone());
    let (h_r2g, _) = dag.intern_messages(&seq2_good).unwrap();
    let c2g = dag.node_chain(h_r2g.unwrap()).unwrap();
    let s1_good = c2g[1].node_hash.0;
    let round2_turns: Vec<[u8; 32]> = c2g[2..].iter().map(|n| n.node_hash.0).collect();

    let mut seq2_bad = vec![sys.clone(), s1_bad_msg.clone()];
    seq2_bad.extend(r2_msgs.clone());
    let (h_r2b, _) = dag.intern_messages(&seq2_bad).unwrap();
    let c2b = dag.node_chain(h_r2b.unwrap()).unwrap();
    let s1_bad = c2b[1].node_hash.0;

    let s2_good_msg = ChatMessage::new(
        "system",
        format!(
            "[Summary #2 tpl {tpl_id}] NEVER modify Cargo.toml or Cargo.lock. MUST preserve tenant isolation. \
             src/storage/shard_{tpl_id}.rs src/query/plan_{tpl_id}.rs E0597 TimeoutError HTTP 503 wal_commit_{tpl_id} \
             64KiB 500ms 0x8000_{tpl_id:04x} v1.9.0 https://api.trajectdb.internal/v1/shard/{tpl_id} fs_read."
        ),
    );
    let s2_bad_msg = ChatMessage::new("system", format!("[Truncated #2 tpl {tpl_id}] Mid-flight notes."));

    let mut r3_msgs = Vec::with_capacity(12);
    for t in 25..=36usize {
        let msg = ChatMessage::new(
            if t % 2 == 1 { "user" } else { "assistant" },
            format!(
                "Turn {t} (tpl {tpl_id}): validating tests/suite_{tpl_id}.rs with LatencyBudgetExceeded check."
            ),
        );
        original_40.push(msg.clone());
        r3_msgs.push(msg);
    }

    let mut seq3_good = vec![sys.clone(), s2_good_msg.clone()];
    seq3_good.extend(r3_msgs.clone());
    let (h_r3g, _) = dag.intern_messages(&seq3_good).unwrap();
    let c3g = dag.node_chain(h_r3g.unwrap()).unwrap();
    let s2_good = c3g[1].node_hash.0;
    let round3_turns: Vec<[u8; 32]> = c3g[2..].iter().map(|n| n.node_hash.0).collect();

    let mut seq3_bad = vec![sys.clone(), s2_bad_msg.clone()];
    seq3_bad.extend(r3_msgs.clone());
    let (h_r3b, _) = dag.intern_messages(&seq3_bad).unwrap();
    let c3b = dag.node_chain(h_r3b.unwrap()).unwrap();
    let s2_bad = c3b[1].node_hash.0;

    let s3_good_msg = ChatMessage::new(
        "system",
        format!(
            "[Summary #3 tpl {tpl_id}] NEVER modify Cargo.toml or Cargo.lock. MUST preserve tenant isolation. \
             src/storage/shard_{tpl_id}.rs src/query/plan_{tpl_id}.rs tests/suite_{tpl_id}.rs E0597 TimeoutError \
             HTTP 503 LatencyBudgetExceeded wal_commit_{tpl_id} 64KiB 500ms 0x8000_{tpl_id:04x} v1.9.0 \
             https://api.trajectdb.internal/v1/shard/{tpl_id} fs_read."
        ),
    );
    let s3_bad_msg = ChatMessage::new("system", format!("[Truncated #3 tpl {tpl_id}] Almost done."));

    let tail_msgs = vec![
        ChatMessage::new("user", format!("Turn 37 (tpl {tpl_id}): run final checks.")),
        ChatMessage::new("assistant", format!("Turn 38 (tpl {tpl_id}): verification complete.")),
        ChatMessage::new("user", format!("Turn 39 (tpl {tpl_id}): finalize output.")),
    ];
    original_40.extend(tail_msgs.clone());
    assert_eq!(original_40.len(), TURNS_PER_TRACE);

    let mut seq4_good = vec![sys.clone(), s3_good_msg];
    seq4_good.extend(tail_msgs.clone());
    let (h_fg, _) = dag.intern_messages(&seq4_good).unwrap();
    let c4g = dag.node_chain(h_fg.unwrap()).unwrap();

    let mut seq4_bad = vec![sys, s3_bad_msg];
    seq4_bad.extend(tail_msgs);
    let (h_fb, _) = dag.intern_messages(&seq4_bad).unwrap();
    let c4b = dag.node_chain(h_fb.unwrap()).unwrap();

    TemplateNodes {
        n0,
        round1_turns,
        round2_turns,
        round3_turns,
        s1_good,
        s2_good,
        s3_good: c4g[1].node_hash.0,
        s1_bad,
        s2_bad,
        s3_bad: c4b[1].node_hash.0,
        post_first_good: c4g[2].node_hash.0,
        final_head_good: c4g[4].node_hash.0,
        post_first_bad: c4b[2].node_hash.0,
        final_head_bad: c4b[4].node_hash.0,
        original_40_messages: original_40,
    }
}

fn main() {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_bench_compaction_v190_{}",
        SpanId::new_random().to_hex()
    ));
    let mut dag = MerkleDagStore::open(&dir).expect("open MerkleDagStore");

    println!("================================================================================");
    println!("TrajectDB v1.9.0 Track 1 — Native AI Agent Context-Compaction Engine Benchmark");
    println!(
        "Scale: {NUM_TRACES} trajectories | {} logical turns | {} compaction edges ({COMPACTIONS_PER_TRACE}/trace)",
        NUM_TRACES * TURNS_PER_TRACE,
        NUM_TRACES * COMPACTIONS_PER_TRACE
    );
    println!("================================================================================");

    // Phase 0: Build 10,000 multi-compaction trajectories (400,000 turns, 30,000 compaction edges).
    let t_setup = Instant::now();
    dag.begin_solid_batch();
    let mut templates = Vec::with_capacity(NUM_WORKFLOW_TEMPLATES);
    for tpl_id in 0..NUM_WORKFLOW_TEMPLATES {
        templates.push(build_template(&mut dag, tpl_id));
    }
    dag.end_solid_batch().unwrap();

    let mut outcomes: Vec<TraceOutcomeInput> = Vec::with_capacity(NUM_TRACES);
    let tenant = "tenant-bench";

    for i in 0..NUM_TRACES {
        let tpl = &templates[i % NUM_WORKFLOW_TEMPLATES];
        let trace_id = format!("bench-trace-{i:05}");
        let is_bad = i % 4 == 3; // 25% of fleet uses lossy `aggressive_truncate` strategy
        let strategy = match i % 4 {
            0 => "sliding_summary",
            1 => "hierarchical_rollup",
            2 => "tool_prune",
            _ => "aggressive_truncate",
        };
        let (s1, s2, s3, post_first, final_head, sum_tok) = if is_bad {
            (
                tpl.s1_bad,
                tpl.s2_bad,
                tpl.s3_bad,
                tpl.post_first_bad,
                tpl.final_head_bad,
                250u64,
            )
        } else {
            (
                tpl.s1_good,
                tpl.s2_good,
                tpl.s3_good,
                tpl.post_first_good,
                tpl.final_head_good,
                800u64,
            )
        };

        let mut r2_compacted = Vec::with_capacity(13);
        r2_compacted.push(s1);
        r2_compacted.extend_from_slice(&tpl.round2_turns);

        let mut r3_compacted = Vec::with_capacity(13);
        r3_compacted.push(s2);
        r3_compacted.extend_from_slice(&tpl.round3_turns);

        let ts_base = 1_700_000_000_000i64 + (i as i64) * 1000;
        dag.record_compaction_edge(CompactionEdge::new(
            &trace_id,
            tenant,
            1,
            *tpl.round1_turns.last().unwrap(),
            tpl.round1_turns.clone(),
            s1,
            Some(tpl.round2_turns[0]),
            4800,
            sum_tok,
            ts_base,
            strategy,
            BTreeMap::new(),
        ))
        .unwrap();
        dag.record_compaction_edge(CompactionEdge::new(
            &trace_id,
            tenant,
            2,
            *tpl.round2_turns.last().unwrap(),
            r2_compacted,
            s2,
            Some(tpl.round3_turns[0]),
            5200,
            sum_tok,
            ts_base + 100,
            strategy,
            BTreeMap::new(),
        ))
        .unwrap();
        dag.record_compaction_edge(CompactionEdge::new(
            &trace_id,
            tenant,
            3,
            *tpl.round3_turns.last().unwrap(),
            r3_compacted,
            s3,
            Some(post_first),
            5600,
            sum_tok,
            ts_base + 200,
            strategy,
            BTreeMap::new(),
        ))
        .unwrap();
        dag.record_trace_head(&trace_id, tenant, final_head).unwrap();

        // Deterministic synthetic failure distribution:
        // - `aggressive_truncate` (high entity drop): 82% failure rate
        // - faithful strategies: 7% failure rate
        let bucket = (i * 2654435761usize) % 100;
        let failed = if is_bad { bucket < 82 } else { bucket < 7 };
        outcomes.push(TraceOutcomeInput::new(trace_id, tenant, !failed));
    }
    dag.sync().unwrap();
    let _ = templates[0].n0; // retain field usage clarity
    let setup_ms = t_setup.elapsed().as_secs_f64() * 1000.0;
    println!(
        "[Setup] Built 10,000 traces (400,000 turns, 30,000 CompactionEdges) in {setup_ms:.1} ms (unique_chunks={})",
        dag.stats.unique_chunks
    );

    // Phase 1: Rehydration latency & throughput across 2,000 traces (80,000 logical turns) for all 3 modes.
    let rehydrate_sample = 2_000usize;
    for (label, mode) in [
        ("ExactLlmView", RehydrateMode::ExactLlmView),
        ("FullLossless", RehydrateMode::FullLossless),
        ("AtTurn(20)", RehydrateMode::AtTurn(20)),
    ] {
        let mut lats_us = Vec::with_capacity(rehydrate_sample);
        let mut total_turns_out = 0usize;
        let t0 = Instant::now();
        for i in 0..rehydrate_sample {
            let tid = format!("bench-trace-{i:05}");
            let ts = Instant::now();
            let res = rehydrate_trajectory(&dag, &tid, tenant, mode).unwrap();
            lats_us.push(ts.elapsed().as_secs_f64() * 1e6);
            total_turns_out += res.turns.len();
            if matches!(mode, RehydrateMode::FullLossless) && i < NUM_WORKFLOW_TEMPLATES {
                assert_eq!(res.turns.len(), TURNS_PER_TRACE);
                assert_eq!(
                    res.sha256_digest,
                    sha256_messages(&templates[i % NUM_WORKFLOW_TEMPLATES].original_40_messages)
                );
            }
        }
        let elapsed_s = t0.elapsed().as_secs_f64();
        lats_us.sort_by(|a, b| a.total_cmp(b));
        println!(
            "[Rehydrate {label:<12}] {rehydrate_sample} traces ({total_turns_out} turns) in {:.2} ms | {:.0} traces/s | {:.0} turns/s | p50={:.1} us, p95={:.1} us, p99={:.1} us",
            elapsed_s * 1000.0,
            (rehydrate_sample as f64) / elapsed_s,
            (total_turns_out as f64) / elapsed_s,
            percentile_us(&lats_us, 0.50),
            percentile_us(&lats_us, 0.95),
            percentile_us(&lats_us, 0.99),
        );
    }

    // Phase 2: Single-trace dropped-entity & KV-cache forensics latency (`analyze_compaction`).
    let forensics_sample = 500usize;
    let mut f_lats_us = Vec::with_capacity(forensics_sample);
    let t_for = Instant::now();
    for i in 0..forensics_sample {
        let tid = format!("bench-trace-{i:05}");
        let ts = Instant::now();
        let rep = analyze_compaction(&dag, &tid, tenant).unwrap();
        f_lats_us.push(ts.elapsed().as_secs_f64() * 1e6);
        assert_eq!(rep.compaction_count, COMPACTIONS_PER_TRACE);
        assert_eq!(rep.max_nesting_depth, COMPACTIONS_PER_TRACE);
    }
    let for_s = t_for.elapsed().as_secs_f64();
    f_lats_us.sort_by(|a, b| a.total_cmp(b));
    println!(
        "[Forensics] {forensics_sample} traces ({} compaction edges) in {:.2} ms | {:.0} traces/s | p50={:.1} us, p95={:.1} us, p99={:.1} us",
        forensics_sample * COMPACTIONS_PER_TRACE,
        for_s * 1000.0,
        (forensics_sample as f64) / for_s,
        percentile_us(&f_lats_us, 0.50),
        percentile_us(&f_lats_us, 0.95),
        percentile_us(&f_lats_us, 0.99),
    );

    // Phase 3: Fleet Compaction-Induced Failure Causality (`O(|V|)` DAG-Memoized vs Naive Per-Trace Scan)
    // across ALL 10,000 trajectories (400,000 turns, 30,000 compaction edges) with 100% exact parity!
    let cfg = FleetCausalityConfig::default();

    let t_dag = Instant::now();
    let dag_report = analyze_fleet_compaction_causality(&dag, &outcomes, &cfg).unwrap();
    let dag_ms = t_dag.elapsed().as_secs_f64() * 1000.0;

    let t_naive = Instant::now();
    let naive_findings = naive_fleet_compaction_causality(&dag, &outcomes, &cfg);
    let naive_ms = t_naive.elapsed().as_secs_f64() * 1000.0;

    // Strict 100% exact numerical parity check across ALL findings!
    assert_eq!(
        dag_report.findings.len(),
        naive_findings.len(),
        "finding count mismatch between DAG-memoized and naive scan"
    );
    for (df, nf) in dag_report.findings.iter().zip(naive_findings.iter()) {
        assert_eq!(df.factor_label, nf.factor_label);
        assert_eq!(df.exposed_total, nf.exposed_total);
        assert_eq!(df.exposed_failed, nf.exposed_failed);
        assert_eq!(df.unexposed_total, nf.unexposed_total);
        assert_eq!(df.unexposed_failed, nf.unexposed_failed);
        assert!((df.chi2 - nf.chi2).abs() < 1e-11, "chi2 drift on {}", df.factor_label);
        assert!(
            (df.mutual_information_bits - nf.mutual_information_bits).abs() < 1e-12,
            "MI drift on {}",
            df.factor_label
        );
        assert!(
            (df.failure_rate_lift - nf.failure_rate_lift).abs() < 1e-12,
            "lift drift on {}",
            df.factor_label
        );
        assert!(
            (df.relative_risk - nf.relative_risk).abs() < 1e-11,
            "RR drift on {}",
            df.factor_label
        );
    }

    let speedup = naive_ms / dag_ms.max(0.001);
    println!("--------------------------------------------------------------------------------");
    println!(
        "[Fleet Causality (10,000 traces / 400,000 turns / 30,000 edges)]"
    );
    println!(
        "  DAG-Memoized O(|V|) : {dag_ms:.2} ms ({:.0} traces/s | {:.2}M turns/s)",
        (NUM_TRACES as f64) / (dag_ms / 1000.0),
        ((NUM_TRACES * TURNS_PER_TRACE) as f64) / (dag_ms / 1000.0) / 1e6,
    );
    println!(
        "  Naive Per-Trace Scan: {naive_ms:.2} ms ({:.0} traces/s)",
        (NUM_TRACES as f64) / (naive_ms / 1000.0),
    );
    println!(
        "  Speedup             : {speedup:.2}x (100% EXACT parity across all {} findings)",
        dag_report.findings.len()
    );
    println!(
        "  DAG Memoization     : {} unique chunks extracted vs {} turn refs ({} edge recall cache hits)",
        dag_report.unique_chunks_extracted,
        dag_report.total_turn_references,
        dag_report.edge_recall_cache_hits
    );
    println!("  Top Causal Drivers  :");
    for f in dag_report.findings.iter().take(5) {
        println!(
            "    - {:<38} chi2={:>8.1} | MI={:.4} bits | fail={:.1}% (lift={:+.1}%, RR={:.2}x)",
            f.factor_label,
            f.chi2,
            f.mutual_information_bits,
            f.exposed_fail_rate * 100.0,
            f.failure_rate_lift * 100.0,
            f.relative_risk
        );
    }
    println!("================================================================================");

    // Suppress unused import lint if EntityKind is checked directly.
    assert!(dag_report.findings.iter().any(|f| {
        f.factor == CompactionFactorKind::DroppedEntityKind(EntityKind::ErrorCode)
            && f.statistically_significant_failure_driver
    }));

    let _ = fs::remove_dir_all(&dir);
}
