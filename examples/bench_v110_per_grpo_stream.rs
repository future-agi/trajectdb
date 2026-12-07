//! Reproducible Release Benchmark for TrajectDB v1.10.0 Track 5:
//! 100,000-Sample `O(log N)` `PerSumTree` Prioritized Experience Replay, 8-Rank Distributed
//! `GrpoStreamSampler` (`G = 8`, 4,000 groups = 32,000 rollouts), `TDBDL1` Zero-Copy Binary
//! Streaming & Apache Arrow `RecordBatch` Encoding, plus `TDBCUR01` Preemption Resume Parity.
//!
//! Workloads & Verification Gates:
//! 1. `PerSumTree` (capacity = `100,000`, `alpha = 0.6`):
//!    - 100,000 `O(log N)` initial pushes + 100,000 ring-eviction pushes (`ops/sec` & `ns/op`)
//!    - 100,000 single priority updates + 500x256 batched priority updates (`ops/sec` & `us/batch`)
//!    - 1,000 stratified batch draws (`batch_size = 256`, `256,000` transitions; P50/P99 `us/batch`)
//!    - Exact floating-point drift (`rel_err < 1e-12`), exact closed-form IS weight parity (`< 1e-12`),
//!      and `PER01` CRC32C binary checkpoint roundtrip parity!
//! 2. 8-Rank Distributed `GrpoStreamSampler` (`G = 8`, 4,000 groups = 32,000 rollouts, 192..=256 tokens):
//!    - Mixed Hot+Cold ingestion (cold `ColdRolloutBatch` + live hot memtable + split-tier groups)
//!    - 8-rank parallel sampling (`rollouts/sec` & `GB/s`) asserting 0 drops, 0 duplicates,
//!      balanced 500 groups/rank, and exact GRPO advantage normalization (`mean ~ 0`, `std ~ 1`)
//!    - `TDBDL1` zero-copy binary streaming encode + 64-byte aligned zero-copy decode (`rollouts/s` & `GB/s`)
//!      with pointer-inside-buffer & 64-byte alignment checks + `active_dlpack_tensors() == 0`
//!    - Apache Arrow `RecordBatch` (`pack_grpo_batch_to_arrow` / `unpack_grpo_batch_from_arrow`)
//!      & Arrow IPC (`grpo_batch_to_arrow_ipc` / `grpo_batch_from_arrow_ipc`) throughput (`rollouts/s` & `GB/s`)
//!    - `TDBCUR01` HMAC-SHA256 signed cursor preemption-resume verification at 40% epoch on a freshly
//!      reconstructed sampler with reversed ingest order -> 100% bit-exact parity + tamper rejection!
//!
//! Usage:
//!   cargo run --locked --release --example bench_v110_per_grpo_stream

use std::collections::BTreeSet;
use std::hint::black_box;
use std::sync::Arc;
use std::thread;
use std::time::Instant;

use trajectdb::error::DbError;
use trajectdb::storage::dlpack_feeder::{
    AlignedTensorBuffer, ColdRolloutBatch, DistributedStreamCursor, GrpoMicroBatch,
    GrpoRolloutRecord, GrpoSamplerConfig, GrpoStreamSampler, PerSumTree, PerSumTreeConfig,
    SplitMix64, TDBDL1_HEADER_SIZE, TENSOR_ALIGNMENT, active_dlpack_tensors,
    decode_dlpack_stream_frame_aligned, grpo_batch_from_arrow_ipc, grpo_batch_to_arrow_ipc,
    next_dlpack_stream_frame_len, pack_grpo_batch_to_arrow, unpack_grpo_batch_from_arrow,
};

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = (((sorted.len() - 1) as f64) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn summarize(mut samples: Vec<f64>) -> (f64, f64, f64, f64) {
    samples.sort_by(|a, b| a.total_cmp(b));
    let mean = samples.iter().sum::<f64>() / samples.len().max(1) as f64;
    (
        mean,
        percentile(&samples, 0.50),
        percentile(&samples, 0.95),
        percentile(&samples, 0.99),
    )
}

fn batch_tensor_bytes(b: &GrpoMicroBatch) -> usize {
    b.packed.token_ids.len()
        + b.packed.attention_mask.len()
        + b.packed.rewards.len()
        + b.packed.advantages.len()
        + b.packed.prompt_group_ids.len()
        + b.rollout_ids.len() * std::mem::size_of::<u64>()
        + b.policy_versions.len() * std::mem::size_of::<u64>()
}

fn assert_grpo_batches_bit_exact(a: &[GrpoMicroBatch], b: &[GrpoMicroBatch]) {
    assert_eq!(a.len(), b.len(), "GRPO batch count mismatch");
    for (idx, (lhs, rhs)) in a.iter().zip(b.iter()).enumerate() {
        assert_eq!(lhs.batch_seq, rhs.batch_seq, "batch {idx} seq mismatch");
        assert_eq!(lhs.rollout_ids, rhs.rollout_ids, "batch {idx} rollout_ids mismatch");
        assert_eq!(
            lhs.policy_versions, rhs.policy_versions,
            "batch {idx} policy_versions mismatch"
        );
        assert_eq!(lhs.cursor_token, rhs.cursor_token, "batch {idx} cursor mismatch");
        assert_eq!(lhs.packed.token_ids.as_slice(), rhs.packed.token_ids.as_slice());
        assert_eq!(
            lhs.packed.attention_mask.as_slice(),
            rhs.packed.attention_mask.as_slice()
        );
        assert_eq!(lhs.packed.rewards.as_slice(), rhs.packed.rewards.as_slice());
        assert_eq!(
            lhs.packed.advantages.as_slice(),
            rhs.packed.advantages.as_slice()
        );
        assert_eq!(
            lhs.packed.prompt_group_ids.as_slice(),
            rhs.packed.prompt_group_ids.as_slice()
        );
    }
}

// ============================================================================
// Part 1: 100,000-Sample O(log N) PerSumTree Benchmark
// ============================================================================

fn bench_per_sumtree_100k() {
    println!("==========================================================================================");
    println!("1. 100,000-Sample O(log N) PerSumTree Push, Priority Update & Stratified Sampling");
    println!("==========================================================================================");

    const CAP: usize = 100_000;
    let mut tree = PerSumTree::with_config(
        PerSumTreeConfig::new(CAP)
            .with_alpha(0.6)
            .with_eps(1e-6)
            .with_min_priority(1e-9)
            .with_recalibrate_interval(16_384),
    )
    .expect("create 100k PerSumTree");

    let mut rng = SplitMix64::new(0x1100_5EED_0100_0001);

    // 1A. Initial 100,000 O(log N) pushes
    let t0 = Instant::now();
    for id in 0..CAP as u64 {
        let td_err = 0.05 + rng.next_f64_unit() * 20.0;
        let ev = tree.push(id, td_err).unwrap();
        assert_eq!(ev, None);
    }
    let fill_s = t0.elapsed().as_secs_f64();
    assert_eq!(tree.len(), CAP);

    // 1B. Steady-state ring-eviction 100,000 pushes
    let t0 = Instant::now();
    for id in (CAP as u64)..(2 * CAP as u64) {
        let td_err = 0.05 + rng.next_f64_unit() * 20.0;
        let ev = tree.push(id, td_err).unwrap();
        assert_eq!(ev, Some(id - CAP as u64));
    }
    let evict_s = t0.elapsed().as_secs_f64();
    assert_eq!(tree.len(), CAP);

    // 1C. 100,000 single priority updates (with wide dynamic range to stress drift recalibration)
    let update_count = 100_000usize;
    let t0 = Instant::now();
    for step in 0..update_count {
        let id = (CAP as u64) + (rng.next_u64() % CAP as u64);
        let p = match step % 16 {
            0 => 1e6 * rng.next_f64_unit() + 1.0,
            1 => 1e-4 * rng.next_f64_unit(),
            _ => 0.1 + rng.next_f64_unit() * 15.0,
        };
        assert!(tree.update_priority(id, p).unwrap());
    }
    let upd_1_s = t0.elapsed().as_secs_f64();

    // Exact floating-point drift check after 300k mutations
    let exact_sum = tree.exact_leaf_sum();
    let tree_sum = tree.total_priority();
    let rel_err = (tree_sum - exact_sum).abs() / exact_sum.max(1e-30);
    assert!(
        rel_err < 1e-12,
        "PerSumTree floating-point drift exceeded 1e-12: rel_err={rel_err:e}"
    );

    // 1D. Batched priority updates: 500 batches x 256 transitions = 128,000 updates
    let upd_batches = 500usize;
    let batch_size = 256usize;
    let mut batch_upd_inputs: Vec<Vec<(u64, f64)>> = Vec::with_capacity(upd_batches);
    for _ in 0..upd_batches {
        let mut pairs = Vec::with_capacity(batch_size);
        for _ in 0..batch_size {
            let id = (CAP as u64) + (rng.next_u64() % CAP as u64);
            pairs.push((id, 0.05 + rng.next_f64_unit() * 25.0));
        }
        batch_upd_inputs.push(pairs);
    }
    let mut batch_upd_us = Vec::with_capacity(upd_batches);
    let t0 = Instant::now();
    for pairs in &batch_upd_inputs {
        let bt = Instant::now();
        let updated = tree.update_priorities(pairs).unwrap();
        assert_eq!(updated, batch_size);
        batch_upd_us.push(bt.elapsed().as_secs_f64() * 1e6);
    }
    let upd_batch_s = t0.elapsed().as_secs_f64();
    let (bu_mean, bu_p50, _, bu_p99) = summarize(batch_upd_us);

    // 1E. Stratified batch sampling: 1,000 batches x 256 transitions = 256,000 draws
    let sample_batches = 1_000usize;
    let beta = 0.6f64;
    let mut sample_us = Vec::with_capacity(sample_batches);
    let n_f64 = tree.len() as f64;
    let total_p = tree.total_priority();
    let min_leaf = tree.min_leaf_priority().unwrap();
    let max_raw_w = (n_f64 * (min_leaf / total_p)).powf(-beta);

    let t0 = Instant::now();
    let mut verified_draws = 0usize;
    for b_idx in 0..sample_batches {
        let bt = Instant::now();
        let batch = tree.sample_batch(batch_size, beta, &mut rng).unwrap();
        sample_us.push(bt.elapsed().as_secs_f64() * 1e6);
        assert_eq!(batch.sample_ids.len(), batch_size);
        // Verify exact closed-form IS weights on first 20 batches (5,120 draws) + bounds on all
        if b_idx < 20 {
            for ((&sid, &leaf_w), &got_w) in batch
                .sample_ids
                .iter()
                .zip(batch.priorities.iter())
                .zip(batch.importance_weights.iter())
            {
                assert!(got_w > 0.0 && got_w <= 1.0);
                assert_eq!(Some(leaf_w), tree.get_priority(sid));
                let expected_w = (n_f64 * (leaf_w / total_p)).powf(-beta) / max_raw_w;
                assert!(
                    (got_w - expected_w).abs() < 1e-12,
                    "IS weight mismatch for sid={sid}: got={got_w}, expected={expected_w}"
                );
                verified_draws += 1;
            }
        }
        black_box(batch);
    }
    let samp_s = t0.elapsed().as_secs_f64();
    let (sp_mean, sp_p50, _, sp_p99) = summarize(sample_us);

    // 1F. PER01 binary checkpoint roundtrip on 100,000-leaf SumTree
    let t_ser = Instant::now();
    let ckpt = tree.to_checkpoint_bytes();
    let ser_ms = t_ser.elapsed().as_secs_f64() * 1000.0;
    let t_des = Instant::now();
    let restored = PerSumTree::from_checkpoint_bytes(&ckpt).unwrap();
    let des_ms = t_des.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(
        tree.sample_batch_seeded(64, beta, 0xCAFE_1100).unwrap(),
        restored.sample_batch_seeded(64, beta, 0xCAFE_1100).unwrap()
    );

    println!(
        "{:<38} {:>14} {:>12} {:>12} {:>12}",
        "PerSumTree Operation (N=100,000)", "Ops / sec", "Mean", "P50", "P99"
    );
    println!("{}", "-".repeat(92));
    println!(
        "{:<38} {:>14.0} {:>9.1} ns {:>12} {:>12}",
        "push (initial fill 100k)",
        CAP as f64 / fill_s,
        (fill_s * 1e9) / CAP as f64,
        "-",
        "-"
    );
    println!(
        "{:<38} {:>14.0} {:>9.1} ns {:>12} {:>12}",
        "push (steady-state ring evict 100k)",
        CAP as f64 / evict_s,
        (evict_s * 1e9) / CAP as f64,
        "-",
        "-"
    );
    println!(
        "{:<38} {:>14.0} {:>9.1} ns {:>12} {:>12}",
        "update_priority (100k random leaves)",
        update_count as f64 / upd_1_s,
        (upd_1_s * 1e9) / update_count as f64,
        "-",
        "-"
    );
    println!(
        "{:<38} {:>14.0} {:>9.1} us {:>9.1} us {:>9.1} us",
        "update_priorities (batch=256)",
        (upd_batches * batch_size) as f64 / upd_batch_s,
        bu_mean,
        bu_p50,
        bu_p99
    );
    println!(
        "{:<38} {:>14.0} {:>9.1} us {:>9.1} us {:>9.1} us",
        "sample_batch stratified (batch=256)",
        (sample_batches * batch_size) as f64 / samp_s,
        sp_mean,
        sp_p50,
        sp_p99
    );
    println!(
        "  Drift check: rel_err={rel_err:.2e} (< 1e-12), auto-recalibrations={}, exact IS weights verified ({verified_draws} draws)",
        tree.recalibration_count()
    );
    println!(
        "  PER01 CRC32C checkpoint (100k leaves): {:.2} MiB | serialize {ser_ms:.2} ms | restore {des_ms:.2} ms (bit-identical)\n",
        ckpt.len() as f64 / (1024.0 * 1024.0)
    );
}

// ============================================================================
// Part 2: 8-Rank Distributed GRPO Sampler + TDBDL1 Zero-Copy + Arrow + Resume
// ============================================================================

fn bench_grpo_8rank_stream_arrow_resume() {
    println!("==========================================================================================");
    println!("2. 8-Rank Distributed GrpoStreamSampler (4,000 Groups x G=8 = 32,000 Rollouts)");
    println!("   + TDBDL1 Zero-Copy Streaming, Arrow RecordBatch/IPC & TDBCUR01 Preemption Resume");
    println!("==========================================================================================");

    const WORLD_SIZE: u32 = 8;
    const GROUP_SIZE: usize = 8;
    const GROUPS: usize = 4_000;
    const TOTAL_ROLLOUTS: usize = GROUPS * GROUP_SIZE; // 32,000 rollouts
    const SEQ_LEN: usize = 256;
    const GROUPS_PER_BATCH: usize = 16; // 16 * 8 = 128 rollouts / micro-batch
    const TENANT: &str = "frontier_rlvr_lab";
    const MIN_POLICY: u64 = 12;
    const EPOCH: u64 = 3;
    const SEED: u64 = 0x1100_6A90_8888_4000;
    let signing_key: [u8; 32] = [0x5Au8; 32];

    let mut rng = SplitMix64::new(0x1100_6A90_0000_0001);
    let mut all_records = Vec::with_capacity(TOTAL_ROLLOUTS);
    let mut rid = 1u64;
    for g in 0..GROUPS as u64 {
        for k in 0..GROUP_SIZE {
            let active_len = 192 + (rng.next_u64() as usize % (SEQ_LEN - 192 + 1));
            let mut token_ids = Vec::with_capacity(active_len);
            for t in 0..active_len {
                token_ids.push(((g as i64 * 131 + k as i64 * 17 + t as i64) % 128_000) + 1);
            }
            let attention_mask = vec![1u8; active_len];
            let reward = match k {
                0..=2 => 0.0f32,
                3..=5 => 0.5f32,
                _ => 1.0f32,
            };
            all_records.push(GrpoRolloutRecord {
                rollout_id: rid,
                rollout_group_id: g,
                tenant_id: TENANT.to_string(),
                policy_version: MIN_POLICY + (g % 4),
                token_ids,
                attention_mask,
                reward,
            });
            rid += 1;
        }
    }

    // Ingest half into ColdRolloutBatch (including split-tier groups across hot & cold!) and half into live hot memtable
    let t_ing = Instant::now();
    let mut sampler = GrpoStreamSampler::new();
    let cold_split = TOTAL_ROLLOUTS / 2 + 4; // intentionally cuts mid-group to prove hot+cold group stitching!
    let cold_batch = ColdRolloutBatch::from_records(&all_records[..cold_split]).unwrap();
    sampler.ingest_batch(cold_batch).unwrap();
    sampler
        .ingest_rollouts(all_records[cold_split..].iter().cloned())
        .unwrap();
    let ing_s = t_ing.elapsed().as_secs_f64();
    assert_eq!(sampler.total_rollouts(), TOTAL_ROLLOUTS);
    assert!(sampler.cold_len() > 0 && sampler.hot_len() > 0);

    let cfg = GrpoSamplerConfig::new(TENANT, GROUP_SIZE, GROUPS_PER_BATCH)
        .with_min_policy_version(MIN_POLICY)
        .with_skip_zero_variance_groups(true)
        .with_advantage_eps(1e-8)
        .with_pad_token_id(-100)
        .with_max_seq_len(Some(SEQ_LEN))
        .with_cursor_signing_key(signing_key);

    let shared_sampler = Arc::new(sampler);

    // 2A. 8-Rank Concurrent GRPO Group-Balanced Sampling
    let t_sample = Instant::now();
    let mut handles = Vec::with_capacity(WORLD_SIZE as usize);
    for rank in 0..WORLD_SIZE {
        let s = Arc::clone(&shared_sampler);
        let c = cfg.clone();
        handles.push(thread::spawn(move || {
            s.sample_rank_batches(&c, rank, WORLD_SIZE, EPOCH, SEED)
                .unwrap()
        }));
    }
    let mut per_rank_batches: Vec<Vec<GrpoMicroBatch>> = Vec::with_capacity(WORLD_SIZE as usize);
    let mut total_tensor_bytes = 0usize;
    let mut seen_groups = BTreeSet::new();
    let mut seen_rollouts = BTreeSet::new();
    let mut rank_group_counts = Vec::with_capacity(WORLD_SIZE as usize);

    for (rank, h) in handles.into_iter().enumerate() {
        let (batches, stats) = h.join().unwrap();
        assert_eq!(stats.eligible_groups_total, GROUPS);
        assert_eq!(stats.rank_groups_assigned, GROUPS / WORLD_SIZE as usize);
        rank_group_counts.push(stats.rank_groups_assigned);

        for b in &batches {
            assert_eq!(b.rank, rank as u32);
            total_tensor_bytes += batch_tensor_bytes(b);
            let gids = b.packed.prompt_group_ids.as_u64_slice().unwrap();
            let advs = b.packed.advantages.as_f32_slice().unwrap();
            for gc in 0..b.group_count {
                let s = gc * GROUP_SIZE;
                let e = s + GROUP_SIZE;
                let gid = gids[s];
                assert!(seen_groups.insert(gid), "DUPLICATE group {gid} across ranks!");
                let mut sum_a = 0.0f64;
                let mut sum_a2 = 0.0f64;
                for i in s..e {
                    assert_eq!(gids[i], gid);
                    assert!(seen_rollouts.insert(b.rollout_ids[i]));
                    sum_a += advs[i] as f64;
                    sum_a2 += (advs[i] as f64) * (advs[i] as f64);
                }
                let mean_a = sum_a / GROUP_SIZE as f64;
                let std_a = (sum_a2 / GROUP_SIZE as f64 - mean_a * mean_a).sqrt();
                assert!(mean_a.abs() < 1e-5, "GRPO advantage mean != 0");
                assert!((std_a - 1.0).abs() < 1e-4, "GRPO advantage std != 1");
            }
        }
        per_rank_batches.push(batches);
    }
    let sample_s = t_sample.elapsed().as_secs_f64();
    assert_eq!(seen_groups.len(), GROUPS);
    assert_eq!(seen_rollouts.len(), TOTAL_ROLLOUTS);

    let total_tensor_gb = (total_tensor_bytes as f64) / (1024.0 * 1024.0 * 1024.0);

    // 2B. TDBDL1 Zero-Copy Binary Streaming Encode & 64-Byte Aligned Zero-Copy Decode (8 ranks parallel)
    let per_rank_arc = Arc::new(per_rank_batches);
    let t_tdb_enc = Instant::now();
    let mut enc_handles = Vec::with_capacity(WORLD_SIZE as usize);
    for rank in 0..WORLD_SIZE as usize {
        let all_b = Arc::clone(&per_rank_arc);
        enc_handles.push(thread::spawn(move || {
            let batches = &all_b[rank];
            let mut frames = Vec::with_capacity(batches.len());
            let mut bytes = 0usize;
            for (idx, b) in batches.iter().enumerate() {
                let frame = b.to_dlpack_stream_frame(idx + 1 == batches.len()).unwrap();
                bytes += frame.len();
                frames.push(frame);
            }
            (frames, bytes)
        }));
    }
    let mut rank_tdb_frames: Vec<Vec<Vec<u8>>> = Vec::with_capacity(WORLD_SIZE as usize);
    let mut total_tdb_wire_bytes = 0usize;
    for h in enc_handles {
        let (frames, bytes) = h.join().unwrap();
        total_tdb_wire_bytes += bytes;
        rank_tdb_frames.push(frames);
    }
    let tdb_enc_s = t_tdb_enc.elapsed().as_secs_f64();

    // Zero-copy aligned decode across all 8 ranks in parallel
    let rank_tdb_aligned: Arc<Vec<Vec<Arc<AlignedTensorBuffer>>>> = Arc::new(
        rank_tdb_frames
            .into_iter()
            .map(|rframes| {
                rframes
                    .into_iter()
                    .map(|f| {
                        let expected_len =
                            next_dlpack_stream_frame_len(&f[..TDBDL1_HEADER_SIZE]).unwrap();
                        assert_eq!(expected_len, f.len());
                        Arc::new(AlignedTensorBuffer::from_bytes(&f).unwrap())
                    })
                    .collect()
            })
            .collect(),
    );

    let t_tdb_dec = Instant::now();
    let mut dec_handles = Vec::with_capacity(WORLD_SIZE as usize);
    for rank in 0..WORLD_SIZE as usize {
        let r_aligned = Arc::clone(&rank_tdb_aligned);
        let orig_b = Arc::clone(&per_rank_arc);
        dec_handles.push(thread::spawn(move || {
            let mut decoded_rows = 0usize;
            for (idx, abuf) in r_aligned[rank].iter().enumerate() {
                let base = abuf.as_ptr() as usize;
                let end = base + abuf.len();
                let zc = decode_dlpack_stream_frame_aligned(Arc::clone(abuf)).unwrap();
                assert_eq!(zc.len(), 7);
                for (_, t) in &zc.tensors {
                    let ptr = t.data_ptr() as usize;
                    assert!(ptr >= base && ptr < end, "TDBDL1 tensor not zero-copy!");
                    assert_eq!(ptr % TENSOR_ALIGNMENT, 0, "TDBDL1 tensor not 64B aligned!");
                }
                if idx == 0 {
                    assert_eq!(
                        zc.get("token_ids").unwrap().as_bytes(),
                        orig_b[rank][idx].packed.token_ids.as_slice()
                    );
                    assert_eq!(
                        zc.get("advantages").unwrap().as_bytes(),
                        orig_b[rank][idx].packed.advantages.as_slice()
                    );
                }
                decoded_rows += orig_b[rank][idx].packed.batch_size;
                black_box(zc);
            }
            decoded_rows
        }));
    }
    let mut tdb_dec_rows = 0usize;
    for h in dec_handles {
        tdb_dec_rows += h.join().unwrap();
    }
    let tdb_dec_s = t_tdb_dec.elapsed().as_secs_f64();
    assert_eq!(tdb_dec_rows, TOTAL_ROLLOUTS);
    assert_eq!(
        active_dlpack_tensors(),
        0,
        "all zero-copy DLPack tensors must release cleanly"
    );

    // 2C. Apache Arrow RecordBatch & Arrow IPC Encoding Throughput (8 ranks parallel)
    let t_arrow_rb = Instant::now();
    let mut rb_handles = Vec::with_capacity(WORLD_SIZE as usize);
    for rank in 0..WORLD_SIZE as usize {
        let all_b = Arc::clone(&per_rank_arc);
        rb_handles.push(thread::spawn(move || {
            let mut rbs = Vec::with_capacity(all_b[rank].len());
            for (idx, b) in all_b[rank].iter().enumerate() {
                let rb = pack_grpo_batch_to_arrow(b).unwrap();
                if idx == 0 {
                    let rt = unpack_grpo_batch_from_arrow(&rb, Some(&signing_key)).unwrap();
                    assert_grpo_batches_bit_exact(std::slice::from_ref(b), &[rt]);
                }
                rbs.push(rb);
            }
            rbs.len()
        }));
    }
    let mut rb_count = 0usize;
    for h in rb_handles {
        rb_count += h.join().unwrap();
    }
    let arrow_rb_s = t_arrow_rb.elapsed().as_secs_f64();

    let t_arrow_ipc = Instant::now();
    let mut ipc_handles = Vec::with_capacity(WORLD_SIZE as usize);
    for rank in 0..WORLD_SIZE as usize {
        let all_b = Arc::clone(&per_rank_arc);
        ipc_handles.push(thread::spawn(move || {
            let mut ipc_bytes = 0usize;
            for (idx, b) in all_b[rank].iter().enumerate() {
                let wire = grpo_batch_to_arrow_ipc(b).unwrap();
                ipc_bytes += wire.len();
                if idx == 0 {
                    let rt = grpo_batch_from_arrow_ipc(&wire, Some(&signing_key)).unwrap();
                    assert_grpo_batches_bit_exact(std::slice::from_ref(b), &[rt]);
                }
                black_box(wire);
            }
            ipc_bytes
        }));
    }
    let mut total_arrow_ipc_bytes = 0usize;
    for h in ipc_handles {
        total_arrow_ipc_bytes += h.join().unwrap();
    }
    let arrow_ipc_s = t_arrow_ipc.elapsed().as_secs_f64();

    // 2D. Preemption Resume Verification (`TDBCUR01` HMAC-SHA256 signed cursor)
    let target_rank = 3usize;
    let uninterrupted = &per_rank_arc[target_rank];
    let split_batch = (uninterrupted.len() * 2) / 5; // 40% checkpoint
    let pre_batches = uninterrupted[..split_batch].to_vec();
    let cursor_token = pre_batches.last().unwrap().cursor_token.clone();
    assert!(cursor_token.starts_with("TDBCUR01."));

    // Tamper check on HMAC tag -> PermissionDenied
    let mut bad_hmac = cursor_token.clone().into_bytes();
    let last_i = bad_hmac.len() - 1;
    bad_hmac[last_i] = if bad_hmac[last_i] == b'0' { b'1' } else { b'0' };
    assert!(matches!(
        DistributedStreamCursor::decode_token(
            std::str::from_utf8(&bad_hmac).unwrap(),
            Some(&signing_key)
        ),
        Err(DbError::PermissionDenied(_))
    ));

    // Rebuild fresh sampler with REVERSED ingest order + full hot->cold flush, then resume!
    let mut recovered_sampler = GrpoStreamSampler::new();
    let reversed: Vec<GrpoRolloutRecord> = all_records.iter().rev().cloned().collect();
    recovered_sampler
        .ingest_rollouts(reversed[..TOTAL_ROLLOUTS / 2].iter().cloned())
        .unwrap();
    recovered_sampler.flush_hot_to_cold().unwrap();
    recovered_sampler
        .ingest_rollouts(reversed[TOTAL_ROLLOUTS / 2..].iter().cloned())
        .unwrap();

    let t_resume = Instant::now();
    let (post_batches, _) = recovered_sampler
        .resume_rank_batches_from_token(&cfg, &cursor_token)
        .unwrap();
    let resume_ms = t_resume.elapsed().as_secs_f64() * 1000.0;

    let mut combined = pre_batches;
    combined.extend(post_batches);
    assert_grpo_batches_bit_exact(uninterrupted, &combined);

    println!(
        "  Dataset: {GROUPS} groups x G={GROUP_SIZE} = {TOTAL_ROLLOUTS} rollouts (seq_len={SEQ_LEN}, raw tensors={:.2} MiB)",
        total_tensor_bytes as f64 / (1024.0 * 1024.0)
    );
    println!(
        "  Hot+Cold ingest (50/50 split-tier): {:.2} ms ({:.0} rollouts/sec) | Rank balance: {:?}\n",
        ing_s * 1000.0,
        TOTAL_ROLLOUTS as f64 / ing_s,
        rank_group_counts
    );

    println!(
        "{:<42} {:>10} {:>14} {:>10}",
        "Distributed GRPO Stage (8 Ranks Parallel)", "Time ms", "Rollouts / s", "GB / sec"
    );
    println!("{}", "-".repeat(80));
    println!(
        "{:<42} {:>10.2} {:>14.0} {:>10.2}",
        "GrpoStreamSampler 8-Rank Sample & Pack",
        sample_s * 1000.0,
        TOTAL_ROLLOUTS as f64 / sample_s,
        total_tensor_gb / sample_s
    );
    println!(
        "{:<42} {:>10.2} {:>14.0} {:>10.2}",
        "TDBDL1 Binary Stream Encode (CRC32C)",
        tdb_enc_s * 1000.0,
        TOTAL_ROLLOUTS as f64 / tdb_enc_s,
        (total_tdb_wire_bytes as f64 / (1024.0 * 1024.0 * 1024.0)) / tdb_enc_s
    );
    println!(
        "{:<42} {:>10.2} {:>14.0} {:>10.2}",
        "TDBDL1 Zero-Copy Aligned Decode (64B)",
        tdb_dec_s * 1000.0,
        TOTAL_ROLLOUTS as f64 / tdb_dec_s,
        total_tensor_gb / tdb_dec_s
    );
    println!(
        "{:<42} {:>10.2} {:>14.0} {:>10.2}",
        "Arrow RecordBatch Encode (pack_grpo)",
        arrow_rb_s * 1000.0,
        TOTAL_ROLLOUTS as f64 / arrow_rb_s,
        total_tensor_gb / arrow_rb_s
    );
    println!(
        "{:<42} {:>10.2} {:>14.0} {:>10.2}",
        "Arrow IPC Wire Encode (grpo_to_ipc)",
        arrow_ipc_s * 1000.0,
        TOTAL_ROLLOUTS as f64 / arrow_ipc_s,
        (total_arrow_ipc_bytes as f64 / (1024.0 * 1024.0 * 1024.0)) / arrow_ipc_s
    );
    println!(
        "  Batches encoded: {rb_count} | TDBDL1 wire={:.2} MiB | Arrow IPC wire={:.2} MiB",
        total_tdb_wire_bytes as f64 / (1024.0 * 1024.0),
        total_arrow_ipc_bytes as f64 / (1024.0 * 1024.0)
    );
    println!(
        "  Preemption resume (Rank {target_rank} @ 40%, reversed cold+hot rebuild): BIT-EXACT in {resume_ms:.2} ms (HMAC tamper REJECTED)\n"
    );
}

fn main() {
    println!("\nTrajectDB v1.10.0 Track 5 — 100k PerSumTree & 8-Rank Distributed GRPO Streaming Benchmark\n");
    bench_per_sumtree_100k();
    bench_grpo_8rank_stream_arrow_resume();
}
