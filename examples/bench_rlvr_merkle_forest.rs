//! Head-to-Head RLVR/GRPO Rollout Forest Benchmark:
//! Baseline Naive Flat Zstd-JSONL Rollout ETL vs. TrajectDB Zero-Decompression `MerkleRolloutForest`.
//!
//! Run full 100,000-rollout (~1 GB logical corpus) benchmark:
//!   `cargo run --release --locked --example bench_rlvr_merkle_forest`
//!
//! Override rollout count for quick smoke tests:
//!   `BENCH_ROLLOUTS=2000 cargo run --locked --example bench_rlvr_merkle_forest`

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Cursor, Write};
use std::path::Path;
use std::time::Instant;

use arrow_ipc::reader::StreamReader as ArrowIpcStreamReader;

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::crypto::blake3::Blake3Hasher;
use trajectdb::model::ids::{now_unix_nanos, Hash256, TraceId};
use trajectdb::model::pricing::approx_tokens;
use trajectdb::model::span::ChatMessage;
use trajectdb::rl::forest_io::{
    compute_rollout_forest_from_triples, encode_rollout_forest_arrow_ipc, RolloutForestMethod,
    RolloutForestQuery,
};
use trajectdb::storage::merkle_dag::MerkleDagStore;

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

    fn next_trace_id(&mut self) -> TraceId {
        let mut bytes = [0u8; 16];
        bytes[..8].copy_from_slice(&self.next_u64().to_le_bytes());
        bytes[8..].copy_from_slice(&self.next_u64().to_le_bytes());
        TraceId(bytes)
    }
}

fn dir_size_bytes(path: &Path) -> u64 {
    let mut total = 0u64;
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if let Ok(meta) = entry.metadata() {
            if meta.is_dir() {
                total = total.saturating_add(dir_size_bytes(&p));
            } else {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

fn realistic_code_block(seed: u64, target_bytes: usize) -> String {
    const TOKENS: &[&str] = &[
        "scheduler", "worker_pool", "steal_batch", "epoch_guard", "atomic_cas",
        "ring_buffer", "park_token", "wake_notify", "acquire_fence", "release_store",
        "backoff_spin", "queue_head", "queue_tail", "slab_alloc", "trace_span",
        "merkle_node", "verify_hash", "checkpoint", "deadlock_check", "lock_graph",
        "thread_local", "futex_wait", "signal_mask", "budget_quota", "retry_policy",
        "frame_decode", "chunk_index", "batch_flush", "cursor_seek", "metric_gauge",
    ];
    let mut prng = SplitMix64::new(seed);
    let mut out = String::with_capacity(target_bytes + 96);
    let mut line_no = 1u32;
    while out.len() < target_bytes {
        let a = TOKENS[(prng.next_u64() as usize) % TOKENS.len()];
        let b = TOKENS[(prng.next_u64() as usize) % TOKENS.len()];
        let c = TOKENS[(prng.next_u64() as usize) % TOKENS.len()];
        let v1 = prng.next_u64() & 0xFFFF;
        let v2 = prng.next_u64() & 0xFFFF;
        out.push_str(&format!(
            "L{line_no:03}: let {a}_{v1:04x} = {b}::eval({c}, 0x{v2:04x});\n"
        ));
        line_no += 1;
    }
    out
}

fn build_shared_prefix(prompt_idx: usize) -> Vec<ChatMessage> {
    // 8 shared turns (~1,024 bytes each => ~8.2 KB shared prompt + repo + tool setup context)
    let roles = [
        "system",
        "user",
        "assistant",
        "tool",
        "assistant",
        "tool",
        "assistant",
        "tool",
    ];
    let labels = [
        "SWE-bench coding agent instructions and safety invariants",
        "Issue report: race condition and memory fence bug in work-stealing scheduler",
        "Inspecting module layout and dependency graph across runtime crate",
        "repo_tree_output: src/scheduler.rs src/queue.rs src/worker.rs tests/concurrency.rs",
        "Reading scheduler worker queue implementation and lock acquisition order",
        "file_excerpt: lock_order_graph worker_steal_loop atomic_epoch_counter",
        "Running existing deterministic loom test harness to reproduce failure",
        "test_output: FAILED test_concurrent_steal_and_park deadlock_detected_cycle_3",
    ];

    (0..8)
        .map(|turn| {
            let header = format!("[prompt={prompt_idx:04} turn={turn}] {}\n", labels[turn]);
            let seed = ((prompt_idx as u64).wrapping_mul(0x9E37_79B9) ^ (turn as u64).wrapping_mul(0xBF58_476D)) | 1;
            let body = realistic_code_block(seed, 960);
            ChatMessage::new(roles[turn], format!("{header}{body}"))
        })
        .collect()
}

fn build_fork_action(prompt_idx: usize, branch_idx: usize) -> ChatMessage {
    let strategies = [
        "STRATEGY_CAS_EPOCH: replace nested mutex with lock-free SeqCst epoch CAS queue",
        "STRATEGY_ORDERED_LOCKS: enforce strict ascending queue_id lock ordering",
        "STRATEGY_RETRY_BACKOFF: add bounded try_lock retry loop with exponential backoff",
        "STRATEGY_GLOBAL_MUTEX: serialize all worker steals behind single global mutex",
    ];
    let header = format!(
        "[prompt={prompt_idx:04} fork_branch={branch_idx}] {}\n",
        strategies[branch_idx % strategies.len()]
    );
    let seed = ((prompt_idx as u64) << 16) ^ ((branch_idx as u64) << 8) ^ 0xA5A5_5A5A;
    let body = realistic_code_block(seed, 960);
    ChatMessage::new("assistant", format!("{header}{body}"))
}

fn build_leaf_verifier_msg(
    prompt_idx: usize,
    branch_idx: usize,
    rollout_idx: usize,
    reward: f64,
) -> ChatMessage {
    let verdict = if reward >= 0.5 { "PASS" } else { "FAIL" };
    let header = format!(
        "[prompt={prompt_idx:04} branch={branch_idx} rollout={rollout_idx:06} verdict={verdict} reward={reward:.2}] verifier_log:\n"
    );
    let seed = ((rollout_idx as u64).wrapping_mul(0x94D0_49BB) ^ (branch_idx as u64)) | 1;
    let body = realistic_code_block(seed, 960);
    ChatMessage::new("tool", format!("{header}{body}"))
}

struct BaselineNodeAcc {
    count: usize,
    sum_reward: f64,
    tokens: u32,
    children: HashSet<Hash256>,
}

struct BaselineSummary {
    rollout_count: usize,
    unique_nodes: usize,
    fork_count: usize,
    mean_reward: f64,
    reward_variance: f64,
    kv_cache_hit_ratio: f64,
    grpo_adv_abs_sum: f64,
    rloo_adv_abs_sum: f64,
    elapsed_ms: f64,
}

fn run_baseline_flat_jsonl_etl(jsonl_zst_path: &Path) -> BaselineSummary {
    let t0 = Instant::now();
    let f = File::open(jsonl_zst_path).expect("open baseline jsonl.zst");
    let dec = zstd::stream::read::Decoder::new(BufReader::with_capacity(256 * 1024, f))
        .expect("init zstd decoder");
    let mut reader = BufReader::with_capacity(256 * 1024, dec);

    let mut nodes: HashMap<Hash256, BaselineNodeAcc> = HashMap::new();
    let mut rollout_count = 0usize;
    let mut reward_sum = 0.0f64;
    let mut reward_sq_sum = 0.0f64;

    let mut line = String::with_capacity(16 * 1024);
    loop {
        line.clear();
        let n = reader.read_line(&mut line).expect("read jsonl line");
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let obj = json::parse(trimmed).expect("parse baseline rollout JSON");
        let reward = obj.get("reward").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let msgs = obj
            .get("messages")
            .and_then(|v| v.as_array())
            .expect("baseline rollout messages array");

        rollout_count += 1;
        reward_sum += reward;
        reward_sq_sum += reward * reward;

        // Group rollouts by exact prompt prefix chain by hashing each full serialized turn
        let mut parent: Option<Hash256> = None;
        for msg_val in msgs {
            let msg = ChatMessage::from_json(msg_val).expect("parse ChatMessage");
            let canonical = msg.canonical_bytes();
            let tokens = approx_tokens(&msg.content) as u32 + 4;

            let mut ch = Blake3Hasher::new();
            ch.update(&[0x00]);
            ch.update(&canonical);
            let chunk_hash = Hash256(ch.finalize());

            let mut nh = Blake3Hasher::new();
            nh.update(&[0x01]);
            nh.update(&parent.unwrap_or(Hash256::ZERO).0);
            nh.update(&chunk_hash.0);
            let node_hash = Hash256(nh.finalize());

            if let Some(p) = parent
                && let Some(p_acc) = nodes.get_mut(&p)
            {
                p_acc.children.insert(node_hash);
            }

            let entry = nodes.entry(node_hash).or_insert_with(|| BaselineNodeAcc {
                count: 0,
                sum_reward: 0.0,
                tokens,
                children: HashSet::new(),
            });
            entry.count += 1;
            entry.sum_reward += reward;
            parent = Some(node_hash);
        }
    }

    let n_f = rollout_count as f64;
    let mean_reward = if rollout_count > 0 {
        reward_sum / n_f
    } else {
        0.0
    };
    let reward_variance = if rollout_count > 0 {
        ((reward_sq_sum / n_f) - mean_reward * mean_reward).max(0.0)
    } else {
        0.0
    };
    let std_reward = reward_variance.sqrt();

    let mut total_logical_tokens = 0u64;
    let mut shared_prefix_tokens = 0u64;
    let mut fork_count = 0usize;
    let mut grpo_adv_abs_sum = 0.0f64;
    let mut rloo_adv_abs_sum = 0.0f64;

    for acc in nodes.values() {
        let tok = acc.tokens as u64;
        total_logical_tokens += (acc.count as u64) * tok;
        shared_prefix_tokens += (acc.count.saturating_sub(1) as u64) * tok;
        if acc.children.len() > 1 {
            fork_count += 1;
        }
        let val = acc.sum_reward / (acc.count as f64);
        let grpo = if std_reward == 0.0 {
            0.0
        } else {
            (val - mean_reward) / std_reward.max(1e-8)
        };
        let rloo = if rollout_count > acc.count {
            let loo_mean = (reward_sum - acc.sum_reward) / ((rollout_count - acc.count) as f64);
            val - loo_mean
        } else {
            0.0
        };
        grpo_adv_abs_sum += grpo.abs();
        rloo_adv_abs_sum += rloo.abs();
    }

    let kv_cache_hit_ratio = if total_logical_tokens > 0 {
        (shared_prefix_tokens as f64) / (total_logical_tokens as f64)
    } else {
        0.0
    };

    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    BaselineSummary {
        rollout_count,
        unique_nodes: nodes.len(),
        fork_count,
        mean_reward,
        reward_variance,
        kv_cache_hit_ratio,
        grpo_adv_abs_sum,
        rloo_adv_abs_sum,
        elapsed_ms,
    }
}

fn main() {
    let num_rollouts: usize = std::env::var("BENCH_ROLLOUTS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(100_000)
        .max(16);

    let num_prompts: usize = (num_rollouts / 400).clamp(4, 250);
    let branches_per_prompt = 4usize;
    let branch_win_probs = [0.88f64, 0.55f64, 0.22f64, 0.04f64];

    let work_dir = std::env::temp_dir().join(format!(
        "trajectdb_bench_rlvr_forest_{}_{}",
        std::process::id(),
        now_unix_nanos()
    ));
    let _ = fs::remove_dir_all(&work_dir);
    let merkle_dir = work_dir.join("merkle");
    fs::create_dir_all(&merkle_dir).expect("create bench dir");
    let baseline_path = work_dir.join("baseline_rollouts.jsonl.zst");

    println!(
        "=== TrajectDB v1.4.0 RLVR/GRPO MerkleRolloutForest Head-to-Head Benchmark ==="
    );
    println!(
        "Generating {num_rollouts} multi-turn rollouts across {num_prompts} prompt trees (8 shared turns + 2 diverging turns)..."
    );

    let setup_t0 = Instant::now();
    let mut rng = SplitMix64::new(0x5EED_1400_CAFE_BABEu64);
    let mut store = MerkleDagStore::open(&merkle_dir).expect("open MerkleDagStore");
    store.begin_solid_batch();

    // Pre-build & intern shared 8-turn prefixes and 4 turn-9 decision forks per prompt tree
    let mut prompt_prefixes: Vec<Vec<ChatMessage>> = Vec::with_capacity(num_prompts);
    let mut prompt_prefix_json_parts: Vec<String> = Vec::with_capacity(num_prompts);
    let mut fork_msgs: Vec<Vec<ChatMessage>> = Vec::with_capacity(num_prompts);
    let mut fork_msg_json: Vec<Vec<String>> = Vec::with_capacity(num_prompts);
    let mut fork_heads: Vec<Vec<Hash256>> = Vec::with_capacity(num_prompts);

    for p in 0..num_prompts {
        let prefix = build_shared_prefix(p);
        let prefix_head = store
            .intern_messages(&prefix)
            .expect("intern shared prefix")
            .0
            .expect("non-empty prefix head");
        let prefix_json_joined = prefix
            .iter()
            .map(|m| m.to_json().to_canonical_string())
            .collect::<Vec<_>>()
            .join(",");

        let mut f_msgs = Vec::with_capacity(branches_per_prompt);
        let mut f_jsons = Vec::with_capacity(branches_per_prompt);
        let mut f_heads = Vec::with_capacity(branches_per_prompt);
        for b in 0..branches_per_prompt {
            let fmsg = build_fork_action(p, b);
            let fjson = fmsg.to_json().to_canonical_string();
            let f_chunk = store
                .intern_blob(fjson.as_bytes())
                .expect("intern fork chunk");
            let f_tok = approx_tokens(&fmsg.content) as u32 + 4;
            let f_node = store
                .put_dag_node(Some(prefix_head), f_chunk, 9, f_tok)
                .expect("put fork dag node");
            f_msgs.push(fmsg);
            f_jsons.push(fjson);
            f_heads.push(f_node.node_hash);
        }

        prompt_prefixes.push(prefix);
        prompt_prefix_json_parts.push(prefix_json_joined);
        fork_msgs.push(f_msgs);
        fork_msg_json.push(f_jsons);
        fork_heads.push(f_heads);
    }

    // Stream identical 10-turn rollouts into BOTH:
    //  (1) Baseline flat Zstd-JSONL rollout file
    //  (2) TrajectDB MerkleDagStore (turn 10 leaf linked to turn 9 fork node)
    let baseline_file = File::create(&baseline_path).expect("create baseline file");
    let mut baseline_enc =
        zstd::stream::write::Encoder::new(BufWriter::with_capacity(256 * 1024, baseline_file), 3)
            .expect("init zstd encoder");

    let mut rollouts: Vec<(TraceId, Hash256, f64)> = Vec::with_capacity(num_rollouts);
    let mut logical_raw_bytes = 0u64;
    let mut first_expected_msgs: Option<Vec<ChatMessage>> = None;

    for i in 0..num_rollouts {
        let p = i % num_prompts;
        let b = (i / num_prompts) % branches_per_prompt;
        let tid = rng.next_trace_id();
        let reward = if rng.next_f64() < branch_win_probs[b] {
            1.0
        } else {
            0.0
        };

        let leaf_msg = build_leaf_verifier_msg(p, b, i, reward);
        let leaf_json = leaf_msg.to_json().to_canonical_string();
        let leaf_chunk = store
            .intern_blob(leaf_json.as_bytes())
            .expect("intern leaf chunk");
        let leaf_tok = approx_tokens(&leaf_msg.content) as u32 + 4;
        let leaf_node = store
            .put_dag_node(Some(fork_heads[p][b]), leaf_chunk, 10, leaf_tok)
            .expect("put leaf dag node");
        rollouts.push((tid, leaf_node.node_hash, reward));

        if i == 0 {
            let mut full = prompt_prefixes[p].clone();
            full.push(fork_msgs[p][b].clone());
            full.push(leaf_msg);
            first_expected_msgs = Some(full);
        }

        let line = format!(
            "{{\"trace_id\":\"{}\",\"prompt_group\":\"prompt-{p:04}\",\"reward\":{reward},\"messages\":[{},{},{}]}}\n",
            tid.to_hex(),
            prompt_prefix_json_parts[p],
            fork_msg_json[p][b],
            leaf_json
        );
        logical_raw_bytes = logical_raw_bytes.saturating_add(line.len() as u64);
        baseline_enc
            .write_all(line.as_bytes())
            .expect("write baseline jsonl");
    }

    baseline_enc.finish().expect("finish baseline zstd stream");
    store.end_solid_batch().expect("end solid batch");
    store.sync_local_only().expect("sync merkle store");

    // Sanity-verify lossless 10-turn reconstruction of rollout 0 from MerkleDagStore
    let reconstructed_0 = store
        .reconstruct_messages(rollouts[0].1)
        .expect("reconstruct rollout 0");
    assert_eq!(
        reconstructed_0,
        first_expected_msgs.unwrap(),
        "MerkleDagStore must reconstruct all 10 turns losslessly"
    );

    let baseline_disk_bytes = fs::metadata(&baseline_path).expect("stat baseline").len();
    let merkle_disk_bytes = dir_size_bytes(&merkle_dir);
    let setup_ms = setup_t0.elapsed().as_secs_f64() * 1000.0;
    println!(
        "Fixture ready in {:.1} ms | Logical raw corpus: {:.2} MiB | Baseline Zstd-JSONL: {:.2} MiB | TrajectDB Merkle: {:.2} MiB",
        setup_ms,
        logical_raw_bytes as f64 / (1024.0 * 1024.0),
        baseline_disk_bytes as f64 / (1024.0 * 1024.0),
        merkle_disk_bytes as f64 / (1024.0 * 1024.0),
    );

    // 1. Run Baseline Naive Flat Zstd-JSONL Rollout ETL
    let baseline = run_baseline_flat_jsonl_etl(&baseline_path);

    // 2. Run TrajectDB MerkleRolloutForest (ZERO payload chunk reads + Arrow IPC serialization!)
    let handle = store.read_handle();
    handle.clear_solid_caches();

    let grpo_q = RolloutForestQuery {
        method: RolloutForestMethod::Grpo,
        hydrate_top_k: 0,
        ..RolloutForestQuery::default()
    };
    let t_tdb = Instant::now();
    let (forest, grpo_rows) =
        compute_rollout_forest_from_triples(&rollouts, &handle, &grpo_q).expect("GRPO forest");
    let arrow_ipc_bytes =
        encode_rollout_forest_arrow_ipc(&grpo_rows).expect("encode Arrow IPC stream");
    let tdb_grpo_arrow_ms = t_tdb.elapsed().as_secs_f64() * 1000.0;

    // Also benchmark Bellman, GAE, and RLOO methods across the full forest!
    let t_extra = Instant::now();
    let (_, bellman_rows) = compute_rollout_forest_from_triples(
        &rollouts,
        &handle,
        &RolloutForestQuery {
            method: RolloutForestMethod::Bellman,
            gamma: 0.99,
            ..RolloutForestQuery::default()
        },
    )
    .expect("Bellman forest");
    let (_, gae_rows) = compute_rollout_forest_from_triples(
        &rollouts,
        &handle,
        &RolloutForestQuery {
            method: RolloutForestMethod::Gae,
            gamma: 0.99,
            gae_lambda: 0.95,
            ..RolloutForestQuery::default()
        },
    )
    .expect("GAE forest");
    let (_, rloo_rows) = compute_rollout_forest_from_triples(
        &rollouts,
        &handle,
        &RolloutForestQuery {
            method: RolloutForestMethod::Rloo,
            ..RolloutForestQuery::default()
        },
    )
    .expect("RLOO forest");
    let tdb_all_4_ms = tdb_grpo_arrow_ms + t_extra.elapsed().as_secs_f64() * 1000.0;

    // Ironclad proof of ZERO payload decompression during all 4 advantage computations!
    let chunk_reads = handle.chunk_reads();
    let solid_bytes_decompressed = handle.solid_bytes_decompressed();
    let dict_frames_decompressed = handle.dict_frames_decompressed();
    assert_eq!(
        chunk_reads, 0,
        "TrajectDB MerkleRolloutForest MUST perform 0 chunk reads"
    );
    assert_eq!(
        solid_bytes_decompressed, 0,
        "TrajectDB MerkleRolloutForest MUST decompress 0 solid bytes"
    );
    assert_eq!(
        dict_frames_decompressed, 0,
        "TrajectDB MerkleRolloutForest MUST decompress 0 ZDF2 frames"
    );

    // Verify Arrow IPC roundtrip decodes cleanly back to the exact row count
    let ipc_reader = ArrowIpcStreamReader::try_new(Cursor::new(&arrow_ipc_bytes), None)
        .expect("decode Arrow IPC stream");
    let ipc_decoded_rows: usize = ipc_reader.map(|b| b.expect("batch").num_rows()).sum();
    assert_eq!(ipc_decoded_rows, grpo_rows.len());
    assert_eq!(bellman_rows.len(), grpo_rows.len());
    assert_eq!(gae_rows.len(), grpo_rows.len());
    assert_eq!(rloo_rows.len(), grpo_rows.len());

    // Exact numerical parity assertions against naive full-scan baseline!
    let tdb_fork_count = forest.nodes.values().filter(|n| n.is_fork_point()).count();
    let tdb_grpo_abs_sum: f64 = grpo_rows.iter().map(|r| r.advantage.abs()).sum();
    let tdb_rloo_abs_sum: f64 = rloo_rows.iter().map(|r| r.advantage.abs()).sum();

    assert_eq!(baseline.rollout_count, forest.rollout_count);
    assert_eq!(baseline.unique_nodes, forest.nodes.len());
    assert_eq!(baseline.fork_count, tdb_fork_count);
    assert!(
        (baseline.mean_reward - forest.fleet_mean_reward).abs() < 1e-9,
        "mean reward mismatch: baseline={} trajectdb={}",
        baseline.mean_reward,
        forest.fleet_mean_reward
    );
    assert!(
        (baseline.reward_variance - forest.fleet_reward_variance).abs() < 1e-9,
        "reward variance mismatch: baseline={} trajectdb={}",
        baseline.reward_variance,
        forest.fleet_reward_variance
    );
    assert!(
        (baseline.kv_cache_hit_ratio - forest.kv_cache.cache_hit_ratio).abs() < 1e-9,
        "KV-cache hit ratio mismatch: baseline={} trajectdb={}",
        baseline.kv_cache_hit_ratio,
        forest.kv_cache.cache_hit_ratio
    );
    assert!(
        (baseline.grpo_adv_abs_sum - tdb_grpo_abs_sum).abs() < 1e-5,
        "GRPO advantage checksum mismatch: baseline={} trajectdb={}",
        baseline.grpo_adv_abs_sum,
        tdb_grpo_abs_sum
    );
    assert!(
        (baseline.rloo_adv_abs_sum - tdb_rloo_abs_sum).abs() < 1e-5,
        "RLOO advantage checksum mismatch: baseline={} trajectdb={}",
        baseline.rloo_adv_abs_sum,
        tdb_rloo_abs_sum
    );

    let baseline_rps = (num_rollouts as f64) / (baseline.elapsed_ms / 1000.0).max(1e-9);
    let tdb_rps = (num_rollouts as f64) / (tdb_grpo_arrow_ms / 1000.0).max(1e-9);
    let speedup_x = baseline.elapsed_ms / tdb_grpo_arrow_ms.max(1e-9);
    let baseline_ratio = (logical_raw_bytes as f64) / (baseline_disk_bytes.max(1) as f64);
    let merkle_ratio = (logical_raw_bytes as f64) / (merkle_disk_bytes.max(1) as f64);

    println!();
    println!("+----------------------------------+----------------------+----------------------+----------------+");
    println!("| Metric                           | Baseline Flat JSONL  | TrajectDB MerkleDAG  | Delta / Notes  |");
    println!("+----------------------------------+----------------------+----------------------+----------------+");
    println!(
        "| Rollouts                         | {:>20} | {:>20} | exact parity   |",
        baseline.rollout_count, forest.rollout_count
    );
    println!(
        "| Unique prefix DAG nodes          | {:>20} | {:>20} | exact parity   |",
        baseline.unique_nodes, forest.nodes.len()
    );
    println!(
        "| Decision fork points             | {:>20} | {:>20} | exact parity   |",
        baseline.fork_count, tdb_fork_count
    );
    println!(
        "| Mean reward                      | {:>20.6} | {:>20.6} | diff < 1e-9    |",
        baseline.mean_reward, forest.fleet_mean_reward
    );
    println!(
        "| Reward variance                  | {:>20.6} | {:>20.6} | diff < 1e-9    |",
        baseline.reward_variance, forest.fleet_reward_variance
    );
    println!(
        "| Fleet KV-cache hit ratio         | {:>19.2}% | {:>19.2}% | exact parity   |",
        baseline.kv_cache_hit_ratio * 100.0,
        forest.kv_cache.cache_hit_ratio * 100.0
    );
    println!(
        "| Logical raw corpus (MiB)         | {:>20.2} | {:>20.2} | identical data |",
        logical_raw_bytes as f64 / (1024.0 * 1024.0),
        logical_raw_bytes as f64 / (1024.0 * 1024.0)
    );
    println!(
        "| On-disk storage (MiB)            | {:>20.2} | {:>20.2} | {:>13.1}x |",
        baseline_disk_bytes as f64 / (1024.0 * 1024.0),
        merkle_disk_bytes as f64 / (1024.0 * 1024.0),
        (baseline_disk_bytes as f64) / (merkle_disk_bytes.max(1) as f64)
    );
    println!(
        "| Compression / dedup ratio        | {:>19.1}x | {:>19.1}x | vs raw logical |",
        baseline_ratio, merkle_ratio
    );
    println!(
        "| Query + Advantage + IPC (ms)     | {:>20.2} | {:>20.2} | {:>13.1}x |",
        baseline.elapsed_ms, tdb_grpo_arrow_ms, speedup_x
    );
    println!(
        "| Throughput (rollouts / sec)      | {:>20.0} | {:>20.0} | {:>13.1}x |",
        baseline_rps, tdb_rps, speedup_x
    );
    println!(
        "| Payload chunk reads              | {:>20} | {:>20} | ZERO decomp!   |",
        baseline.rollout_count * 10,
        chunk_reads
    );
    println!(
        "| Arrow IPC stream output (MiB)    | {:>20} | {:>20.2} | {:>10} rows|",
        "N/A",
        arrow_ipc_bytes.len() as f64 / (1024.0 * 1024.0),
        ipc_decoded_rows
    );
    println!("+----------------------------------+----------------------+----------------------+----------------+");

    // Machine-readable JSON summary
    let mut j = BTreeMap::new();
    j.insert("rollouts".into(), JsonValue::Int(num_rollouts as i64));
    j.insert("prompt_trees".into(), JsonValue::Int(num_prompts as i64));
    j.insert("unique_nodes".into(), JsonValue::Int(forest.nodes.len() as i64));
    j.insert("fork_count".into(), JsonValue::Int(tdb_fork_count as i64));
    j.insert("logical_raw_bytes".into(), JsonValue::Int(logical_raw_bytes as i64));
    j.insert("baseline_disk_bytes".into(), JsonValue::Int(baseline_disk_bytes as i64));
    j.insert("merkle_disk_bytes".into(), JsonValue::Int(merkle_disk_bytes as i64));
    j.insert("baseline_compression_ratio".into(), JsonValue::Float(baseline_ratio));
    j.insert("merkle_compression_dedup_ratio".into(), JsonValue::Float(merkle_ratio));
    j.insert("baseline_wall_clock_ms".into(), JsonValue::Float(baseline.elapsed_ms));
    j.insert("trajectdb_grpo_arrow_ms".into(), JsonValue::Float(tdb_grpo_arrow_ms));
    j.insert("trajectdb_all_4_methods_ms".into(), JsonValue::Float(tdb_all_4_ms));
    j.insert("baseline_throughput_rollouts_per_sec".into(), JsonValue::Float(baseline_rps));
    j.insert("trajectdb_throughput_rollouts_per_sec".into(), JsonValue::Float(tdb_rps));
    j.insert("speedup_x".into(), JsonValue::Float(speedup_x));
    j.insert("chunk_reads".into(), JsonValue::Int(chunk_reads as i64));
    j.insert("solid_bytes_decompressed".into(), JsonValue::Int(solid_bytes_decompressed as i64));
    j.insert("arrow_ipc_bytes".into(), JsonValue::Int(arrow_ipc_bytes.len() as i64));
    j.insert("mean_reward".into(), JsonValue::Float(forest.fleet_mean_reward));
    j.insert("reward_variance".into(), JsonValue::Float(forest.fleet_reward_variance));
    j.insert("kv_cache_hit_ratio".into(), JsonValue::Float(forest.kv_cache.cache_hit_ratio));
    j.insert(
        "kv_cache_estimated_savings_usd".into(),
        JsonValue::Float(forest.kv_cache.estimated_savings_usd),
    );
    j.insert("parity_verified".into(), JsonValue::Bool(true));

    println!("\nJSON_SUMMARY: {}", JsonValue::Object(j).to_canonical_string());

    let _ = fs::remove_dir_all(&work_dir);
}
