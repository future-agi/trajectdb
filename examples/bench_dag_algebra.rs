//! Head-to-Head Benchmark: Flat Row-Scan Oracle vs. TrajectDB Factorized Homomorphic Merkle-DAG
//! Query Algebra (`v1.7.0`).
//!
//! Run default 50,000 trajectories x 40 turns (2,000,000 logical turns, ~1.2 GB logical corpus):
//!   `cargo run --locked --release --example bench_dag_algebra -- --trajectories 50000 --turns 40 --trees 250 --replicas 8`
//!
//! Write JSON report:
//!   `cargo run --locked --release --example bench_dag_algebra -- --out-json /tmp/dag_algebra_bench.json`

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use trajectdb::codec::base64::hex_encode;
use trajectdb::codec::json::JsonValue;
use trajectdb::query::dag_algebra::{
    compute_prefix_hash, count_tokens_and_query_tf, detect_pii_secrets, match_patterns_bytes,
    parse_bm25_query_terms, Bm25Config, CausalForkConfig, FactorizedMerkleDag,
    KvCounterfactualConfig, PiiSecretKind, TrajectoryMeta, PII_KIND_COUNT,
};

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    #[inline]
    fn next_f64(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) * (1.0 / ((1u64 << 53) as f64))
    }
}

struct BenchArgs {
    trajectories: usize,
    turns: usize,
    trees: usize,
    replicas: usize,
    out_json: Option<PathBuf>,
}

fn parse_args() -> BenchArgs {
    let mut trajectories = 50_000usize;
    let mut turns = 40usize;
    let mut trees = 250usize;
    let mut replicas = 8usize;
    let mut out_json: Option<PathBuf> = None;

    let args: Vec<String> = std::env::args().collect();
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--trajectories" => {
                i += 1;
                if i < args.len() {
                    trajectories = args[i].parse().expect("invalid --trajectories value");
                }
            }
            "--turns" => {
                i += 1;
                if i < args.len() {
                    turns = args[i].parse().expect("invalid --turns value");
                }
            }
            "--trees" => {
                i += 1;
                if i < args.len() {
                    trees = args[i].parse().expect("invalid --trees value");
                }
            }
            "--replicas" => {
                i += 1;
                if i < args.len() {
                    replicas = args[i].parse().expect("invalid --replicas value");
                }
            }
            "--out-json" => {
                i += 1;
                if i < args.len() {
                    out_json = Some(PathBuf::from(&args[i]));
                }
            }
            "--help" | "-h" => {
                println!(
                    "Usage: bench_dag_algebra [--trajectories N] [--turns T] [--trees K] [--replicas R] [--out-json PATH]"
                );
                std::process::exit(0);
            }
            other => {
                eprintln!("Unknown argument: {other}");
                std::process::exit(2);
            }
        }
        i += 1;
    }

    BenchArgs {
        trajectories: trajectories.max(16),
        turns: turns.max(8),
        trees: trees.clamp(1, trajectories.max(1)),
        replicas: replicas.max(1),
        out_json,
    }
}

fn synthetic_prose(seed: u64, target_bytes: usize) -> String {
    const VOCAB: &[&str] = &[
        "scheduler", "executor", "planner", "merkle", "checkpoint", "vector", "segment",
        "compactor", "telemetry", "pipeline", "throughput", "latency", "quorum", "snapshot",
        "verifier", "guardrail", "sandbox", "context", "prefill", "routing", "replica",
        "manifest", "storage", "columnar", "indexing", "token", "budget", "retry",
        "backoff", "isolation", "schema", "partition",
    ];
    let mut rng = SplitMix64::new(seed);
    let mut out = String::with_capacity(target_bytes + 64);
    let mut line = 1u32;
    while out.len() < target_bytes {
        let a = VOCAB[(rng.next_u64() as usize) % VOCAB.len()];
        let b = VOCAB[(rng.next_u64() as usize) % VOCAB.len()];
        let c = VOCAB[(rng.next_u64() as usize) % VOCAB.len()];
        let d = VOCAB[(rng.next_u64() as usize) % VOCAB.len()];
        let num = (rng.next_u64() % 9000) + 1000;
        out.push_str(&format!(
            "step_{line:02}: module={a} op={b} target={c} state={d} seq={num}\n"
        ));
        line += 1;
    }
    out
}

/// Compact zero-fragmentation flat row-scan corpus representing how ClickHouse / DuckDB /
/// Elasticsearch materialize every trajectory's full turn history independently.
struct FlatCorpus {
    arena: Vec<u8>,
    /// Per-turn `(start, end, role_idx, token_count)` stored contiguously per trajectory.
    turn_spans: Vec<(usize, usize, u8, u32)>,
    turns_per_traj: usize,
    failed: Vec<bool>,
    rewards: Vec<f64>,
    costs: Vec<f64>,
}

const ROLES: [&str; 4] = ["system", "user", "assistant", "tool"];

#[inline]
fn role_to_idx(role: &str) -> u8 {
    match role {
        "system" => 0,
        "user" => 1,
        "assistant" => 2,
        _ => 3,
    }
}

#[derive(Debug, Clone, Copy)]
struct FlatForkStats {
    chi2: f64,
    lift: f64,
    reward_delta: f64,
    wasted_cost: f64,
}

struct FlatForkOracleOutput {
    ranked: Vec<([u8; 32], FlatForkStats)>,
    by_hash: HashMap<[u8; 32], FlatForkStats>,
}

impl FlatCorpus {
    fn from_dag(dag: &FactorizedMerkleDag, turns_per_traj: usize) -> Self {
        let s_len = dag.trajectory_count();
        let stats = dag.compression_stats();
        let mut arena = Vec::with_capacity(stats.total_logical_payload_bytes as usize);
        let mut turn_spans = Vec::with_capacity(s_len * turns_per_traj);
        let mut failed = Vec::with_capacity(s_len);
        let mut rewards = Vec::with_capacity(s_len);
        let mut costs = Vec::with_capacity(s_len);

        let nodes = dag.nodes();
        let mut chain_buf: Vec<u32> = Vec::with_capacity(turns_per_traj);

        for traj in dag.trajectories() {
            chain_buf.clear();
            let mut curr = Some(traj.head_node);
            while let Some(v) = curr {
                chain_buf.push(v);
                curr = nodes[v as usize].parent;
            }
            chain_buf.reverse();
            debug_assert_eq!(chain_buf.len(), turns_per_traj);
            for &nid in &chain_buf {
                let node = &nodes[nid as usize];
                let start = arena.len();
                arena.extend_from_slice(&node.payload);
                let end = arena.len();
                turn_spans.push((start, end, role_to_idx(&node.role), node.token_count));
            }
            failed.push(traj.failed);
            rewards.push(traj.reward);
            costs.push(traj.cost_usd);
        }

        Self {
            arena,
            turn_spans,
            turns_per_traj,
            failed,
            rewards,
            costs,
        }
    }

    fn trajectory_count(&self) -> usize {
        self.failed.len()
    }

    /// Flat Row-Scan Oracle for Operator 1a (Multi-Pattern Semiring Scan).
    fn scan_patterns_flat(&self, patterns: &[&str], case_insensitive: bool) -> Vec<(usize, u64, u32)> {
        let s_len = self.trajectory_count();
        let t = self.turns_per_traj;
        let mut matches = Vec::new();
        for s in 0..s_len {
            let base = s * t;
            let mut cum_mask = 0u64;
            let mut first_depth = 0u32;
            for turn_idx in 0..t {
                let (a, b, _, _) = self.turn_spans[base + turn_idx];
                let local = match_patterns_bytes(&self.arena[a..b], patterns, case_insensitive);
                if local != 0 && first_depth == 0 {
                    first_depth = (turn_idx + 1) as u32;
                }
                cum_mask |= local;
            }
            if cum_mask != 0 {
                matches.push((s, cum_mask, first_depth));
            }
        }
        matches
    }

    /// Flat Row-Scan Oracle for Operator 1b (PII & Secrets Scan).
    fn scan_pii_flat(&self) -> (Vec<(usize, u64, u32)>, [usize; PII_KIND_COUNT]) {
        let s_len = self.trajectory_count();
        let t = self.turns_per_traj;
        let mut matches = Vec::new();
        let mut by_kind = [0usize; PII_KIND_COUNT];
        for s in 0..s_len {
            let base = s * t;
            let mut cum_mask = 0u64;
            let mut first_depth = 0u32;
            for turn_idx in 0..t {
                let (a, b, _, _) = self.turn_spans[base + turn_idx];
                let local = detect_pii_secrets(&self.arena[a..b]);
                if local != 0 && first_depth == 0 {
                    first_depth = (turn_idx + 1) as u32;
                }
                cum_mask |= local;
            }
            if cum_mask != 0 {
                for (k, slot) in by_kind.iter_mut().enumerate() {
                    if (cum_mask & (1u64 << k)) != 0 {
                        *slot += 1;
                    }
                }
                matches.push((s, cum_mask, first_depth));
            }
        }
        (matches, by_kind)
    }

    /// Flat Row-Scan Oracle for Operator 2 (Full-History Exact BM25).
    fn search_bm25_flat(&self, query: &str, cfg: &Bm25Config) -> (Vec<u64>, f64, Vec<(usize, f64)>) {
        let qterms = parse_bm25_query_terms(query);
        let m = qterms.len();
        let s_len = self.trajectory_count();
        let t = self.turns_per_traj;

        let mut all_tf: Vec<u32> = vec![0; s_len * m];
        let mut doc_lens: Vec<u64> = vec![0; s_len];
        let mut df: Vec<u64> = vec![0; m];
        let mut total_len: u128 = 0;

        for s in 0..s_len {
            let base = s * t;
            let tf_row = &mut all_tf[s * m..(s + 1) * m];
            let mut dl = 0u64;
            for turn_idx in 0..t {
                let (a, b, _, _) = self.turn_spans[base + turn_idx];
                dl += count_tokens_and_query_tf(&self.arena[a..b], &qterms, tf_row);
            }
            doc_lens[s] = dl;
            total_len += dl as u128;
            for ti in 0..m {
                if tf_row[ti] > 0 {
                    df[ti] += 1;
                }
            }
        }

        let n_f = s_len as f64;
        let avgdl = ((total_len as f64) / n_f).max(1.0);
        let idf: Vec<f64> = df
            .iter()
            .map(|&d| (((n_f - d as f64 + 0.5) / (d as f64 + 0.5)) + 1.0).ln())
            .collect();

        let k1 = cfg.k1;
        let b = cfg.b;
        let mut scored: Vec<(usize, f64)> = Vec::new();
        for s in 0..s_len {
            let tf_row = &all_tf[s * m..(s + 1) * m];
            let dl = doc_lens[s] as f64;
            let norm = k1 * (1.0 - b + b * (dl / avgdl));
            let mut score = 0.0f64;
            let mut matched = false;
            for ti in 0..m {
                if tf_row[ti] > 0 {
                    matched = true;
                    let tf_f = tf_row[ti] as f64;
                    score += idf[ti] * (tf_f * (k1 + 1.0)) / (tf_f + norm);
                }
            }
            if matched && score > 0.0 {
                scored.push((s, score));
            }
        }

        let cmp = |a: &(usize, f64), b: &(usize, f64)| -> Ordering {
            b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0))
        };
        let k = cfg.top_k.min(scored.len());
        if k > 0 && k < scored.len() {
            scored.select_nth_unstable_by(k - 1, cmp);
            scored.truncate(k);
        } else if k == 0 {
            scored.clear();
        }
        scored.sort_by(cmp);
        (df, avgdl, scored)
    }

    /// Flat Row-Scan Oracle for Operator 3 (re-hashing prefixes & grouping across all flat turns).
    fn discover_causal_forks_flat(&self, min_support: u64, top_k: usize) -> FlatForkOracleOutput {
        struct FlatAcc {
            parent: Option<[u8; 32]>,
            total: u64,
            failed: u64,
            reward_sum: f64,
            cost_sum: f64,
            children: HashSet<[u8; 32]>,
        }
        let s_len = self.trajectory_count();
        let t = self.turns_per_traj;
        let mut map: HashMap<[u8; 32], FlatAcc> = HashMap::new();

        for s in 0..s_len {
            let base = s * t;
            let failed = self.failed[s];
            let reward = self.rewards[s];
            let cost = self.costs[s];
            let mut parent_hash: Option<[u8; 32]> = None;
            for turn_idx in 0..t {
                let (a, b, ridx, _) = self.turn_spans[base + turn_idx];
                let h = compute_prefix_hash(parent_hash, ROLES[ridx as usize], &self.arena[a..b]);
                if let Some(ph) = parent_hash
                    && let Some(p_acc) = map.get_mut(&ph)
                {
                    p_acc.children.insert(h);
                }
                let entry = map.entry(h).or_insert_with(|| FlatAcc {
                    parent: parent_hash,
                    total: 0,
                    failed: 0,
                    reward_sum: 0.0,
                    cost_sum: 0.0,
                    children: HashSet::new(),
                });
                entry.total += 1;
                if failed {
                    entry.failed += 1;
                }
                entry.reward_sum += reward;
                entry.cost_sum += cost;
                parent_hash = Some(h);
            }
        }

        let mut ranked: Vec<([u8; 32], FlatForkStats)> = Vec::new();
        for (&ch, acc) in &map {
            if acc.total < min_support {
                continue;
            }
            let Some(ph) = acc.parent else {
                continue;
            };
            let p_acc = &map[&ph];
            if p_acc.children.len() < 2 || p_acc.total <= acc.total {
                continue;
            }
            let np = p_acc.total as f64;
            let fp = p_acc.failed as f64;
            let sp = (p_acc.total - p_acc.failed) as f64;
            let nc = acc.total as f64;
            let fc = acc.failed as f64;
            let sc = (acc.total - acc.failed) as f64;
            let no = np - nc;
            let fo = fp - fc;
            let so = sp - sc;

            let lift = (fc / nc) - (fp / np);
            if lift <= 0.0 {
                continue;
            }
            let chi2 = if nc > 0.0 && no > 0.0 && fp > 0.0 && sp > 0.0 {
                let det = fc * so - sc * fo;
                (np * det * det) / (nc * no * fp * sp)
            } else {
                0.0
            };
            let reward_delta = (acc.reward_sum / nc) - (p_acc.reward_sum / np);
            let wasted_cost = fc * (acc.cost_sum / nc);
            ranked.push((
                ch,
                FlatForkStats {
                    chi2,
                    lift,
                    reward_delta,
                    wasted_cost,
                },
            ));
        }
        let mut by_hash: HashMap<[u8; 32], FlatForkStats> = HashMap::with_capacity(ranked.len());
        for &(ch, stats) in &ranked {
            by_hash.insert(ch, stats);
        }
        ranked.sort_by(|a, b| {
            b.1.chi2
                .total_cmp(&a.1.chi2)
                .then_with(|| b.1.lift.total_cmp(&a.1.lift))
                .then_with(|| a.0.cmp(&b.0))
        });
        ranked.truncate(top_k);
        FlatForkOracleOutput { ranked, by_hash }
    }

    /// Flat Oracle verifying single-cache baseline KV token accounting.
    fn simulate_baseline_kv_flat(&self) -> (u64, u64, u64) {
        let s_len = self.trajectory_count();
        let t = self.turns_per_traj;
        let mut seen: HashSet<[u8; 32]> = HashSet::new();
        let mut total = 0u64;
        let mut cached = 0u64;
        let mut uncached = 0u64;

        for s in 0..s_len {
            let base = s * t;
            let mut parent: Option<[u8; 32]> = None;
            for turn_idx in 0..t {
                let (a, b, ridx, tok) = self.turn_spans[base + turn_idx];
                let h = compute_prefix_hash(parent, ROLES[ridx as usize], &self.arena[a..b]);
                total += tok as u64;
                if seen.insert(h) {
                    uncached += tok as u64;
                } else {
                    cached += tok as u64;
                }
                parent = Some(h);
            }
        }
        (total, cached, uncached)
    }
}

/// Build the realistic multi-turn branching agent corpus and return `(dag, injected_faulty_hashes)`.
fn build_benchmark_dag(args: &BenchArgs) -> (FactorizedMerkleDag, HashSet<[u8; 32]>) {
    let mut dag = FactorizedMerkleDag::with_capacity(args.trees * 256, args.trajectories);
    let mut rng = SplitMix64::new(0x5EED_1700_DA6A_16EB);

    // 5 shared base system/tool prompt templates (turns 1..=8), busted across `trees` roots by
    // dynamic timestamp & UUID headers in turn 1 so Operator 4 can prove counterfactual collapse.
    let templates: Vec<(String, Vec<String>)> = (0..5)
        .map(|tpl| {
            let sys_body = synthetic_prose(0x1000 + tpl as u64, 3400);
            let tool_turns: Vec<String> = (0..7)
                .map(|j| {
                    format!(
                        "[template={tpl} tool_schema={j}] {}\n",
                        synthetic_prose(0x2000 + (tpl * 16 + j) as u64, 1450)
                    )
                })
                .collect();
            (sys_body, tool_turns)
        })
        .collect();

    // Designated trees with injected faulty tool-call root-cause fork (85% failure vs 5% baseline).
    let faulty_tree_count = 5usize.min(args.trees);
    let mut faulty_trees: HashSet<usize> = HashSet::new();
    for k in 0..faulty_tree_count {
        let tid = ((k * 47 + 7) % args.trees).min(args.trees - 1);
        faulty_trees.insert(tid);
    }

    let fork1_turn = (args.turns / 4).clamp(4, args.turns.saturating_sub(4)); // default: turn 10 (1-indexed 11)
    let fork2_turn = ((args.turns * 5) / 8).clamp(fork1_turn + 2, args.turns.saturating_sub(2)); // default: 25
    let fork3_turn = ((args.turns * 7) / 8).clamp(fork2_turn + 1, args.turns.saturating_sub(1)); // default: 35

    let mut injected_faulty_hashes: HashSet<[u8; 32]> = HashSet::new();
    let mut tree_leaf_heads: Vec<(Vec<(u32, bool)>, usize)> = Vec::with_capacity(args.trees);

    for tree_id in 0..args.trees {
        let tpl = tree_id % templates.len();
        let is_faulty_tree = faulty_trees.contains(&tree_id);

        // Turn 0 (depth 1): shared template system prompt + dynamic cache-bust timestamp/UUID!
        let root_payload = format!(
            "System agent_template={tpl} timestamp=2026-12-05T12:{:02}:{:02}Z request_id=550e8400-e29b-41d4-a716-44665544{:04x}\n{}",
            (tree_id / 60) % 60,
            tree_id % 60,
            tree_id,
            templates[tpl].0
        );
        let mut curr = dag
            .intern_node(None, "system", root_payload.into_bytes(), Some(900))
            .unwrap();

        // Turns 1..fork1_turn: shared tool schemas & repo context per tree.
        for turn in 1..fork1_turn {
            let role = if turn <= 7 {
                "system"
            } else if turn % 2 == 0 {
                "user"
            } else {
                "tool"
            };
            let mut text = if turn <= 7 {
                templates[tpl].1[turn - 1].clone()
            } else {
                format!(
                    "[tree={tree_id:03} turn={turn}] repo_context:\n{}",
                    synthetic_prose(((tree_id as u64) << 12) ^ (turn as u64), 1100)
                )
            };
            // Inject PII/secrets at specific known internal prefix nodes.
            if turn == 6 && tree_id % 60 == 3 {
                text.push_str("\nenv_leak aws_access_key=AKIAIOSFODNN7EXAMPLE");
            }
            if turn == 8 && tree_id % 25 == 4 {
                text.push_str("\ncontact_email: oncall.billing@acme-corp.io");
            }
            let tok = (text.len().div_ceil(4)) as u32;
            curr = dag
                .intern_node(Some(curr), role, text.into_bytes(), Some(tok))
                .unwrap();
        }

        // Fork 1: 4 branches per tree (`b1 in 0..4`).
        let mut leaves_for_tree: Vec<(u32, bool)> = Vec::with_capacity(16);
        for b1 in 0..4usize {
            let is_faulty_branch = is_faulty_tree && b1 == 3;
            let mut b1_node = curr;
            for turn in fork1_turn..fork2_turn {
                let role = if turn % 2 == 0 { "assistant" } else { "tool" };
                let mut text = if turn == fork1_turn && is_faulty_branch {
                    format!(
                        "[tree={tree_id:03} branch={b1} turn={turn}] tool_exec=legacy_billing_sql_v1_timeout deadlock_retry_exhausted\n{}",
                        synthetic_prose(((tree_id as u64) << 16) ^ ((b1 as u64) << 8) ^ 0xBAD, 280)
                    )
                } else {
                    format!(
                        "[tree={tree_id:03} branch={b1} turn={turn}] action_plan:\n{}",
                        synthetic_prose(
                            ((tree_id as u64) << 16) ^ ((b1 as u64) << 8) ^ (turn as u64),
                            280
                        )
                    )
                };
                if turn == fork1_turn + 2 && b1 == 1 && tree_id % 40 == 5 {
                    text.push_str("\nauth_header=sk-proj-9876543210abcdefghijklmnop");
                }
                if turn == fork1_turn + 4 && b1 == 2 && tree_id % 35 == 9 {
                    text.push_str("\npayment_card=4532-0151-1283-0366");
                }
                if turn == fork1_turn + 6 && b1 == 0 && tree_id % 50 == 11 {
                    text.push_str("\nkyc_ssn=123-45-6789");
                }
                if turn == fork1_turn + 3 && b1 == 2 && tree_id % 19 == 0 {
                    text.push_str("\ndiagnostic=quorum_wal_checkpoint_mismatch");
                }
                let tok = (text.len().div_ceil(4)) as u32;
                b1_node = dag
                    .intern_node(Some(b1_node), role, text.into_bytes(), Some(tok))
                    .unwrap();
                if turn == fork1_turn && is_faulty_branch {
                    injected_faulty_hashes.insert(dag.get_node(b1_node).unwrap().hash);
                }
            }

            // Fork 2: 2 sub-branches (`b2 in 0..2`).
            for b2 in 0..2usize {
                let mut b2_node = b1_node;
                for turn in fork2_turn..fork3_turn {
                    let role = if turn % 2 == 0 { "assistant" } else { "tool" };
                    let mut text = format!(
                        "[tree={tree_id:03} b1={b1} b2={b2} turn={turn}] verify_step:\n{}",
                        synthetic_prose(
                            ((tree_id as u64) << 20)
                                ^ ((b1 as u64) << 12)
                                ^ ((b2 as u64) << 8)
                                ^ (turn as u64),
                            210
                        )
                    );
                    if turn == fork2_turn + 1 && b1 == 1 && b2 == 1 && tree_id % 55 == 2 {
                        text.push_str("\njwt=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzQyIiwicm9sZSI6ImFkbWluIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c");
                    }
                    if turn == fork2_turn + 2 && b1 == 0 && b2 == 1 && tree_id % 120 == 1 {
                        text.push_str("\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA");
                    }
                    let tok = (text.len().div_ceil(4)) as u32;
                    b2_node = dag
                        .intern_node(Some(b2_node), role, text.into_bytes(), Some(tok))
                        .unwrap();
                }

                // Fork 3: 2 leaf endings (`b3 in 0..2`).
                for b3 in 0..2usize {
                    let mut leaf_node = b2_node;
                    for turn in fork3_turn..args.turns {
                        let role = if turn + 1 == args.turns {
                            "assistant"
                        } else {
                            "tool"
                        };
                        let text = format!(
                            "[tree={tree_id:03} b1={b1} b2={b2} b3={b3} turn={turn}] final_output:\n{}",
                            synthetic_prose(
                                ((tree_id as u64) << 24)
                                    ^ ((b1 as u64) << 16)
                                    ^ ((b2 as u64) << 10)
                                    ^ ((b3 as u64) << 6)
                                    ^ (turn as u64),
                                170
                            )
                        );
                        let tok = (text.len().div_ceil(4)) as u32;
                        leaf_node = dag
                            .intern_node(Some(leaf_node), role, text.into_bytes(), Some(tok))
                            .unwrap();
                    }
                    leaves_for_tree.push((leaf_node, is_faulty_branch));
                }
            }
        }
        tree_leaf_heads.push((leaves_for_tree, tree_id));
    }

    // Attach `args.trajectories` endpoints evenly across trees & leaves.
    for i in 0..args.trajectories {
        let tree_idx = i % args.trees;
        let (leaves, _) = &tree_leaf_heads[tree_idx];
        let leaf_idx = (i / args.trees) % leaves.len();
        let (head_node, is_faulty_branch) = leaves[leaf_idx];

        let fail_prob = if is_faulty_branch { 0.85 } else { 0.05 };
        let failed = rng.next_f64() < fail_prob;
        let reward = if failed {
            0.05 * rng.next_f64()
        } else {
            0.85 + 0.15 * rng.next_f64()
        };
        let latency_ms = if failed { 1450.0 } else { 420.0 } + 100.0 * rng.next_f64();
        let cost_usd = 0.045;

        dag.add_trajectory_with_head(
            head_node,
            TrajectoryMeta {
                span_id: format!("sp-{i:07}"),
                trace_id: format!("tr-{i:07}"),
                failed,
                reward,
                latency_ms,
                cost_usd,
                model: "claude-sonnet-4".into(),
                tenant_id: format!("tenant-{}", tree_idx % 4),
            },
        )
        .unwrap();
    }

    (dag, injected_faulty_hashes)
}

fn main() {
    let args = parse_args();
    println!(
        "=== TrajectDB v1.7.0 Factorized Homomorphic Merkle-DAG Query Algebra Benchmark ==="
    );
    println!(
        "Config: trajectories={}, turns={}, trees={}, gpu_replicas={}",
        args.trajectories, args.turns, args.trees, args.replicas
    );

    let t_build = Instant::now();
    let (dag, injected_faulty_hashes) = build_benchmark_dag(&args);
    let dag_build_ms = t_build.elapsed().as_secs_f64() * 1000.0;
    let stats = dag.compression_stats();

    let t_flat_build = Instant::now();
    let flat = FlatCorpus::from_dag(&dag, args.turns);
    let flat_build_ms = t_flat_build.elapsed().as_secs_f64() * 1000.0;

    println!(
        "Corpus: {} logical turns ({:.2} MB) -> {} unique Merkle nodes ({:.2} MB) | {:.1}x node compression, {:.1}x byte compression",
        stats.total_logical_turns,
        stats.total_logical_payload_bytes as f64 / (1024.0 * 1024.0),
        stats.unique_nodes,
        stats.unique_payload_bytes as f64 / (1024.0 * 1024.0),
        stats.node_compression_ratio,
        stats.byte_compression_ratio,
    );
    println!(
        "Build:  FactorizedMerkleDag={:.1} ms | Flat Materialized Corpus={:.1} ms",
        dag_build_ms, flat_build_ms
    );
    println!();

    // --- Operator 1a: Homomorphic Boolean Semiring Multi-Pattern Scan ---
    let patterns = [
        "legacy_billing_sql_v1_timeout",
        "quorum_wal_checkpoint_mismatch",
        "deadlock_retry_exhausted",
        "AKIAIOSFODNN7EXAMPLE",
        "oncall.billing@acme-corp.io",
        "nonexistent_sentinel_pattern_xyz",
    ];
    let t0 = Instant::now();
    let flat_pat = flat.scan_patterns_flat(&patterns, true);
    let flat_pat_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let t0 = Instant::now();
    let dag_pat_1t = dag.scan_patterns_semiring_with_threads(&patterns, true, 1).unwrap();
    let dag_pat_1t_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let t0 = Instant::now();
    let dag_pat_mt = dag.scan_patterns_semiring(&patterns, true).unwrap();
    let dag_pat_mt_ms = t0.elapsed().as_secs_f64() * 1000.0;

    assert_eq!(dag_pat_1t.matched_trajectories.len(), flat_pat.len());
    assert_eq!(dag_pat_mt.matched_trajectories.len(), flat_pat.len());
    for (rec, &(exp_idx, exp_mask, exp_depth)) in
        dag_pat_mt.matched_trajectories.iter().zip(flat_pat.iter())
    {
        assert_eq!(rec.trajectory_idx, exp_idx);
        assert_eq!(rec.match_mask, exp_mask);
        assert_eq!(rec.first_intro_depth, exp_depth);
    }

    // --- Operator 1b: Homomorphic PII & Secret Semiring Scan ---
    let t0 = Instant::now();
    let (flat_pii, flat_pii_counts) = flat.scan_pii_flat();
    let flat_pii_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let t0 = Instant::now();
    let dag_pii_1t = dag.scan_pii_secrets_semiring_with_threads(1).unwrap();
    let dag_pii_1t_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let t0 = Instant::now();
    let dag_pii_mt = dag.scan_pii_secrets_semiring().unwrap();
    let dag_pii_mt_ms = t0.elapsed().as_secs_f64() * 1000.0;

    assert_eq!(dag_pii_1t.matched_trajectories.len(), flat_pii.len());
    assert_eq!(dag_pii_mt.matched_trajectories.len(), flat_pii.len());
    assert_eq!(dag_pii_mt.per_kind_trajectory_counts, flat_pii_counts);
    for (rec, &(exp_idx, exp_mask, exp_depth)) in
        dag_pii_mt.matched_trajectories.iter().zip(flat_pii.iter())
    {
        assert_eq!(rec.trajectory_idx, exp_idx);
        assert_eq!(rec.pii_mask, exp_mask);
        assert_eq!(rec.first_intro_depth, exp_depth);
    }

    // --- Operator 2: Exact Full-History BM25 Search ---
    let bm25_query = "quorum_wal_checkpoint_mismatch deadlock_retry_exhausted merkle compactor";
    let bm25_cfg = Bm25Config {
        k1: 1.2,
        b: 0.75,
        top_k: 20,
    };
    let t0 = Instant::now();
    let (flat_df, flat_avgdl, flat_bm25_hits) = flat.search_bm25_flat(bm25_query, &bm25_cfg);
    let flat_bm25_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let t0 = Instant::now();
    let dag_bm25_1t = dag
        .search_bm25_factorized_with_config(bm25_query, &bm25_cfg, 1)
        .unwrap();
    let dag_bm25_1t_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let t0 = Instant::now();
    let dag_bm25_mt = dag.search_bm25_factorized(bm25_query, bm25_cfg.top_k).unwrap();
    let dag_bm25_mt_ms = t0.elapsed().as_secs_f64() * 1000.0;

    assert_eq!(dag_bm25_1t.doc_frequencies, flat_df);
    assert_eq!(dag_bm25_mt.doc_frequencies, flat_df);
    assert!((dag_bm25_mt.avg_doc_len - flat_avgdl).abs() < 1e-12);
    assert_eq!(dag_bm25_mt.hits.len(), flat_bm25_hits.len());
    let mut max_bm25_delta = 0.0f64;
    for (hit, &(exp_idx, exp_score)) in dag_bm25_mt.hits.iter().zip(flat_bm25_hits.iter()) {
        assert_eq!(hit.trajectory_idx, exp_idx);
        let delta = (hit.score - exp_score).abs();
        if delta > max_bm25_delta {
            max_bm25_delta = delta;
        }
        assert!(delta < 1e-9, "BM25 score delta {delta} exceeded 1e-9");
    }

    // --- Operator 3: Exact O(|V|) Causal Failure-Fork Discovery ---
    let fork_cfg = CausalForkConfig {
        min_support: 10,
        top_k: 10,
        ..CausalForkConfig::default()
    };
    let t0 = Instant::now();
    let flat_fork_out = flat.discover_causal_forks_flat(fork_cfg.min_support, fork_cfg.top_k);
    let flat_fork_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let t0 = Instant::now();
    let dag_forks = dag.discover_causal_failure_forks(&fork_cfg).unwrap();
    let dag_fork_ms = t0.elapsed().as_secs_f64() * 1000.0;

    assert_eq!(dag_forks.findings.len(), flat_fork_out.ranked.len());
    for (f, &(_, rank_stats)) in dag_forks.findings.iter().zip(flat_fork_out.ranked.iter()) {
        // Exact chi2 value at every rank `0..top_k` (handles exact-score ties deterministically).
        assert!((f.chi2 - rank_stats.chi2).abs() < 1e-9);
        // Exact per-hash parity on chi2, lift, reward_delta, and wasted_cost_usd.
        let exp = flat_fork_out
            .by_hash
            .get(&f.child_hash)
            .expect("DAG causal fork hash missing from flat oracle");
        assert!((f.chi2 - exp.chi2).abs() < 1e-9);
        assert!((f.failure_rate_lift - exp.lift).abs() < 1e-12);
        assert!((f.reward_delta - exp.reward_delta).abs() < 1e-9);
        assert!((f.wasted_cost_usd - exp.wasted_cost).abs() < 1e-9);
    }
    let discovered_injected = dag_forks
        .findings
        .iter()
        .take(injected_faulty_hashes.len())
        .filter(|f| injected_faulty_hashes.contains(&f.child_hash))
        .count();
    assert_eq!(
        discovered_injected,
        injected_faulty_hashes.len(),
        "must discover 100% of injected causal failure forks at top ranks"
    );

    // --- Operator 4: Counterfactual KV-Cache Refactor & R-Replica GPU Prefix-Affinity Router ---
    let kv_cfg = KvCounterfactualConfig {
        input_usd_per_1m: 3.0,
        cached_input_usd_per_1m: 0.30,
        strip_dynamic_root_prefix: true,
        max_context_turns: None,
        num_gpu_replicas: args.replicas,
        max_load_imbalance: 0.15,
        monthly_scale_factor: 30.0,
    };
    let t0 = Instant::now();
    let (flat_kv_total, flat_kv_cached, flat_kv_uncached) = flat.simulate_baseline_kv_flat();
    let flat_kv_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let t0 = Instant::now();
    let kv_res = dag.simulate_kv_counterfactual_and_routing(&kv_cfg).unwrap();
    let dag_kv_ms = t0.elapsed().as_secs_f64() * 1000.0;

    assert_eq!(kv_res.baseline.total_prefill_tokens, flat_kv_total);
    assert_eq!(kv_res.baseline.cached_tokens, flat_kv_cached);
    assert_eq!(kv_res.baseline.uncached_tokens, flat_kv_uncached);

    // Print crisp side-by-side results table.
    let sp_pat_1t = flat_pat_ms / dag_pat_1t_ms.max(1e-6);
    let sp_pat_mt = flat_pat_ms / dag_pat_mt_ms.max(1e-6);
    let sp_pii_1t = flat_pii_ms / dag_pii_1t_ms.max(1e-6);
    let sp_pii_mt = flat_pii_ms / dag_pii_mt_ms.max(1e-6);
    let sp_bm25_1t = flat_bm25_ms / dag_bm25_1t_ms.max(1e-6);
    let sp_bm25_mt = flat_bm25_ms / dag_bm25_mt_ms.max(1e-6);
    let sp_fork = flat_fork_ms / dag_fork_ms.max(1e-6);
    let sp_kv = flat_kv_ms / dag_kv_ms.max(1e-6);

    println!(
        "{:<34} | {:>11} | {:>11} | {:>11} | {:>16} | {:<18}",
        "Operator", "Flat (ms)", "DAG 1T (ms)", "DAG MT (ms)", "Speedup (1T/MT)", "Exact Parity"
    );
    println!("{}", "-".repeat(114));
    println!(
        "{:<34} | {:>11.2} | {:>11.2} | {:>11.2} | {:>7.1}x / {:>5.1}x | 100% ({} hits)",
        "1a. Multi-Pattern Semiring (6x)",
        flat_pat_ms,
        dag_pat_1t_ms,
        dag_pat_mt_ms,
        sp_pat_1t,
        sp_pat_mt,
        dag_pat_mt.matched_trajectories.len()
    );
    println!(
        "{:<34} | {:>11.2} | {:>11.2} | {:>11.2} | {:>7.1}x / {:>5.1}x | 100% ({} hits)",
        "1b. PII & Secrets Semiring (6x)",
        flat_pii_ms,
        dag_pii_1t_ms,
        dag_pii_mt_ms,
        sp_pii_1t,
        sp_pii_mt,
        dag_pii_mt.matched_trajectories.len()
    );
    println!(
        "{:<34} | {:>11.2} | {:>11.2} | {:>11.2} | {:>7.1}x / {:>5.1}x | max d={:.1e}",
        "2. Full-History Exact BM25",
        flat_bm25_ms,
        dag_bm25_1t_ms,
        dag_bm25_mt_ms,
        sp_bm25_1t,
        sp_bm25_mt,
        max_bm25_delta
    );
    println!(
        "{:<34} | {:>11.2} | {:>11.2} | {:>11.2} | {:>7.1}x / {:>5.1}x | {}/{} forks exact",
        "3. Causal Failure-Fork Discovery",
        flat_fork_ms,
        dag_fork_ms,
        dag_fork_ms,
        sp_fork,
        sp_fork,
        discovered_injected,
        injected_faulty_hashes.len()
    );
    println!(
        "{:<34} | {:>11.2} | {:>11.2} | {:>11.2} | {:>7.1}x / {:>5.1}x | 100% exact tokens",
        "4. Counterfactual KV & GPU Router",
        flat_kv_ms,
        dag_kv_ms,
        dag_kv_ms,
        sp_kv,
        sp_kv
    );
    println!();

    println!("PII/Secret Semiring Breakdown:");
    for kind in PiiSecretKind::ALL {
        println!(
            "  - {:<12}: {:>6} affected trajectories from {:>3} unique root-cause nodes",
            kind.as_str(),
            dag_pii_mt.per_kind_trajectory_counts[kind.bit_index()],
            dag_pii_mt.per_kind_introducing_node_counts[kind.bit_index()]
        );
    }
    println!();

    println!("Top Causal Failure-Fork Findings (Zero LLM calls):");
    for (rank, f) in dag_forks.findings.iter().take(5).enumerate() {
        println!(
            "  #{}: depth={} fail={:.1}% (parent={:.1}%, lift=+{:.1}%, RR={:.2}x) chi2={:.1} MI={:.3}b wasted=${:.2} hash={}.. preview=\"{}\"",
            rank + 1,
            f.fork_depth,
            f.child_fail_rate * 100.0,
            f.parent_fail_rate * 100.0,
            f.failure_rate_lift * 100.0,
            f.relative_risk,
            f.chi2,
            f.mutual_information_bits,
            f.wasted_cost_usd,
            &hex_encode(&f.child_hash)[..12],
            f.payload_preview.lines().next().unwrap_or("")
        );
    }
    println!();

    println!(
        "Counterfactual KV-Cache & {}-Replica GPU Prefix-Affinity Router:",
        args.replicas
    );
    println!(
        "  Baseline Roots: {} -> Counterfactual Roots: {} (collapsed {} duplicate prefix nodes)",
        kv_res.baseline.unique_roots,
        kv_res.counterfactual.unique_roots,
        kv_res.counterfactual_collapsed_nodes
    );
    println!(
        "  Single-Cache KV Hit Ratio: baseline={:.2}% -> counterfactual={:.2}% (monthly refactor savings=${:.2})",
        kv_res.baseline.kv_hit_ratio * 100.0,
        kv_res.counterfactual.kv_hit_ratio * 100.0,
        kv_res.monthly_counterfactual_savings_usd
    );
    println!(
        "  {}-Replica Snapshot Routing:  Random={:.2}% vs Merkle Prefix-Affinity={:.2}% (monthly routing savings=${:.2})",
        args.replicas,
        kv_res.routing.random_routing_hit_ratio * 100.0,
        kv_res.routing.merkle_routing_hit_ratio * 100.0,
        kv_res.routing.monthly_routing_savings_usd
    );
    println!(
        "  {}-Replica Multi-Turn L7:     Random={:.2}% vs Merkle Prefix-Affinity={:.2}% (monthly multi-turn savings=${:.2})",
        args.replicas,
        kv_res.routing.stateless_l7_random_multiturn_hit_ratio * 100.0,
        kv_res.routing.merkle_multiturn_hit_ratio * 100.0,
        kv_res.routing.monthly_multiturn_routing_savings_usd
    );
    println!(
        "  Routing Rules Emitted: {} | Load Imbalance: {:.2}% | Combined Monthly Snapshot Savings: ${:.2}",
        kv_res.routing.rules.len(),
        kv_res.routing.load_imbalance_ratio * 100.0,
        kv_res.monthly_combined_savings_usd
    );

    if let Some(out_path) = args.out_json {
        let mut root = BTreeMap::new();
        root.insert("compression".into(), stats.to_json());
        let mut timings = BTreeMap::new();
        timings.insert("flat_pattern_ms".into(), JsonValue::Float(flat_pat_ms));
        timings.insert("dag_pattern_1t_ms".into(), JsonValue::Float(dag_pat_1t_ms));
        timings.insert("dag_pattern_mt_ms".into(), JsonValue::Float(dag_pat_mt_ms));
        timings.insert("pattern_speedup_1t".into(), JsonValue::Float(sp_pat_1t));
        timings.insert("pattern_speedup_mt".into(), JsonValue::Float(sp_pat_mt));
        timings.insert("flat_pii_ms".into(), JsonValue::Float(flat_pii_ms));
        timings.insert("dag_pii_1t_ms".into(), JsonValue::Float(dag_pii_1t_ms));
        timings.insert("dag_pii_mt_ms".into(), JsonValue::Float(dag_pii_mt_ms));
        timings.insert("pii_speedup_1t".into(), JsonValue::Float(sp_pii_1t));
        timings.insert("pii_speedup_mt".into(), JsonValue::Float(sp_pii_mt));
        timings.insert("flat_bm25_ms".into(), JsonValue::Float(flat_bm25_ms));
        timings.insert("dag_bm25_1t_ms".into(), JsonValue::Float(dag_bm25_1t_ms));
        timings.insert("dag_bm25_mt_ms".into(), JsonValue::Float(dag_bm25_mt_ms));
        timings.insert("bm25_speedup_1t".into(), JsonValue::Float(sp_bm25_1t));
        timings.insert("bm25_speedup_mt".into(), JsonValue::Float(sp_bm25_mt));
        timings.insert("bm25_max_score_delta".into(), JsonValue::Float(max_bm25_delta));
        timings.insert("flat_causal_fork_ms".into(), JsonValue::Float(flat_fork_ms));
        timings.insert("dag_causal_fork_ms".into(), JsonValue::Float(dag_fork_ms));
        timings.insert("causal_fork_speedup".into(), JsonValue::Float(sp_fork));
        timings.insert("flat_kv_ms".into(), JsonValue::Float(flat_kv_ms));
        timings.insert("dag_kv_ms".into(), JsonValue::Float(dag_kv_ms));
        timings.insert("kv_speedup".into(), JsonValue::Float(sp_kv));
        root.insert("timings".into(), JsonValue::Object(timings));
        root.insert("causal_forks".into(), dag_forks.to_json());
        root.insert("kv_counterfactual_routing".into(), kv_res.to_json());

        let json_str = JsonValue::Object(root).to_canonical_string();
        fs::write(&out_path, json_str).expect("write benchmark JSON output");
        println!("\nWrote JSON report to {}", out_path.display());
    }
}
