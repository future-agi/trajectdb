//! Regression tests: Live GRPO stream and DLPack shared-memory export must
//! never pool rollouts from different policy checkpoints `(generation_id, policy_version)`
//! into the same advantage group.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::JsonValue;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::rl::RlSignal;
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::storage::dlpack_feeder::{
    GrpoRolloutRecord, GrpoSamplerConfig, GrpoStreamSampler, PopResult, ShmTensorConsumer,
};
use trajectdb::{DbConfig, TrajectDb};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!(
        "tdb_tra329_{tag}_{}_{}",
        std::process::id(),
        nanos
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn make_span(tid: TraceId, tenant: &str, group: &str) -> Span {
    let start_ns = 1_700_000_000_000_000_000;
    let mut sp = Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        name: "rollout".to_string(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        rollout_group_id: group.to_string(),
        start_ns,
        end_ns: start_ns + 1_000_000,
        ..Span::default()
    };
    sp.attributes
        .insert("tenant_id".into(), JsonValue::String(tenant.to_string()));
    sp
}

fn seed_four_rollouts(db: &TrajectDb, tenant: &str, entries: &[(&str, &str, u64, f64)]) {
    for (i, (sig_id, gen_id, pver, rew)) in entries.iter().enumerate() {
        let tid = TraceId::new_random();
        db.ingest_spans(vec![make_span(tid, tenant, "p")]).unwrap();
        db.put_rl_signal_for_tenant(
            tenant,
            RlSignal {
                signal_id: (*sig_id).to_string(),
                trace_id: tid,
                rollout_group_id: "p".into(),
                generation_id: (*gen_id).to_string(),
                policy_version: *pver,
                step_index: 1,
                token_ids: vec![100 + i as u32, 200 + i as u32],
                loss_mask: vec![1, 1],
                outcome_reward: Some(*rew),
                ..RlSignal::default()
            },
        )
        .unwrap();
    }
}

fn read_shm_reward_adv_group(ring_path: &Path) -> Vec<(f32, f32, u64)> {
    let mut consumer = ShmTensorConsumer::open(ring_path).unwrap();
    let mut out = Vec::new();
    loop {
        match consumer.try_pop_batch().unwrap() {
            PopResult::Ready(batch) => {
                let rews = batch.get("rewards").unwrap().as_f32_slice().unwrap();
                let advs = batch.get("advantages").unwrap().as_f32_slice().unwrap();
                let grps = batch
                    .get("prompt_group_ids")
                    .unwrap()
                    .as_u64_slice()
                    .unwrap();
                for i in 0..rews.len() {
                    out.push((rews[i], advs[i], grps[i]));
                }
            }
            PopResult::Closed => break,
            PopResult::Empty => std::thread::sleep(Duration::from_millis(1)),
        }
    }
    out
}

fn assert_split_advantages(pairs: &[(f32, f32)]) {
    assert_eq!(pairs.len(), 4, "expected 4 rollouts, got {pairs:?}");
    let mut sorted = pairs.to_vec();
    sorted.sort_by(|a, b| a.0.total_cmp(&b.0));
    let expected = [(0.0f32, -1.0f32), (0.2, 1.0), (0.8, -1.0), (1.0, 1.0)];
    for ((r, a), (er, ea)) in sorted.iter().zip(expected.iter()) {
        assert!(
            (*r - *er).abs() < 1e-3,
            "reward mismatch: got ({r}, {a}), expected ({er}, {ea}), all={sorted:?}"
        );
        assert!(
            (*a - *ea).abs() < 1e-3,
            "advantage mismatch: got ({r}, {a}), expected ({er}, {ea}), all={sorted:?}"
        );
    }
}

#[test]
fn test_positive_controls() {
    let dir = temp_dir("pos_ctrl");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // 1. Mining on two checkpoints returns 2 separate groups of 2.
    seed_four_rollouts(
        &db,
        "lab",
        &[
            ("sA", "g1", 1, 0.0),
            ("sB", "g1", 1, 0.2),
            ("sC", "g2", 2, 0.8),
            ("sD", "g2", 2, 1.0),
        ],
    );
    let mined = db.mine_grpo_groups(0.01).unwrap();
    assert_eq!(mined.len(), 2, "mining must produce 2 checkpoint groups");
    let mined_pairs: Vec<(f32, f32)> = mined
        .iter()
        .flat_map(|g| g.rollouts.iter().map(|r| (r.reward as f32, r.advantage as f32)))
        .collect();
    assert_split_advantages(&mined_pairs);

    // 2. Stream with min_policy_version = 2 gives 1 group of C and D at -1 and +1.
    let (v2_batches, _) = db
        .stream_grpo_batches("lab", 0, 1, 1, 0, 7, 2, 2, true, None)
        .unwrap();
    assert_eq!(v2_batches.len(), 1);
    assert_eq!(v2_batches[0].group_count, 1);
    let rews = v2_batches[0].packed.rewards.as_f32_slice().unwrap();
    let advs = v2_batches[0].packed.advantages.as_f32_slice().unwrap();
    let mut pairs: Vec<(f32, f32)> = rews.iter().copied().zip(advs.iter().copied()).collect();
    pairs.sort_by(|a, b| a.0.total_cmp(&b.0));
    assert!((pairs[0].0 - 0.8).abs() < 1e-3 && (pairs[0].1 + 1.0).abs() < 1e-3);
    assert!((pairs[1].0 - 1.0).abs() < 1e-3 && (pairs[1].1 - 1.0).abs() < 1e-3);

    // 3. Single checkpoint group of 4 (all g1/v1) gives pooled advantages ~ -1.213, -0.728, +0.728, +1.213.
    seed_four_rollouts(
        &db,
        "single",
        &[
            ("uA", "g1", 1, 0.0),
            ("uB", "g1", 1, 0.2),
            ("uC", "g1", 1, 0.8),
            ("uD", "g1", 1, 1.0),
        ],
    );
    let (single_batches, _) = db
        .stream_grpo_batches("single", 0, 1, 1, 0, 7, 2, 0, true, None)
        .unwrap();
    assert_eq!(single_batches.len(), 1);
    assert_eq!(single_batches[0].group_count, 1);
    let s_rews = single_batches[0].packed.rewards.as_f32_slice().unwrap();
    let s_advs = single_batches[0].packed.advantages.as_f32_slice().unwrap();
    let mut s_pairs: Vec<(f32, f32)> = s_rews.iter().copied().zip(s_advs.iter().copied()).collect();
    s_pairs.sort_by(|a, b| a.0.total_cmp(&b.0));
    assert_eq!(s_pairs.len(), 4, "got {s_pairs:?}");
    assert!((s_pairs[1].1 + 0.7276).abs() < 2e-3, "got {s_pairs:?}");
    assert!((s_pairs[2].1 - 0.7276).abs() < 2e-3, "got {s_pairs:?}");
    assert!((s_pairs[0].1 + 1.2127).abs() < 2e-3, "got {s_pairs:?}");
    assert!((s_pairs[3].1 - 1.2127).abs() < 2e-3, "got {s_pairs:?}");

    // DLPack shared-memory export of the same single-checkpoint tenant pools all four.
    let ring = dir.join("single.ring");
    db.export_rlvr_dlpack_shm(&ring, "single", 0, 1, 4, 7).unwrap();
    let rows = read_shm_reward_adv_group(&ring);
    assert_eq!(rows.len(), 4, "got {rows:?}");
    let shm_groups: HashSet<u64> = rows.iter().map(|&(_, _, g)| g).collect();
    assert_eq!(shm_groups.len(), 1, "single checkpoint must emit one group id: {rows:?}");
    let mut shm_pairs: Vec<(f32, f32)> = rows.iter().map(|&(r, a, _)| (r, a)).collect();
    shm_pairs.sort_by(|a, b| a.0.total_cmp(&b.0));
    for ((_, a), ea) in shm_pairs.iter().zip([-1.2127f32, -0.7276, 0.7276, 1.2127]) {
        assert!((*a - ea).abs() < 2e-3, "got {shm_pairs:?}");
    }

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_live_stream_dlpack_and_reopen_separate_policy_versions() {
    let dir = temp_dir("policy_versions");
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        seed_four_rollouts(
            &db,
            "lab",
            &[
                ("sA", "g1", 1, 0.0),
                ("sB", "g1", 1, 0.2),
                ("sC", "g2", 2, 0.8),
                ("sD", "g2", 2, 1.0),
            ],
        );

        // Check 1: Live stream yields 2 batches (1 group each, 2 rows each, single policy_version each).
        let (batches, _) = db
            .stream_grpo_batches("lab", 0, 1, 1, 0, 7, 2, 0, true, None)
            .unwrap();
        assert_eq!(
            batches.len(),
            2,
            "expected 2 batches (one per checkpoint), got {}",
            batches.len()
        );
        let mut stream_pairs = Vec::new();
        let mut distinct_group_ids = HashSet::new();
        for b in &batches {
            assert_eq!(b.group_count, 1);
            assert_eq!(b.policy_versions.len(), 2);
            assert_eq!(
                b.policy_versions[0], b.policy_versions[1],
                "a single GRPO group must not mix policy versions: {:?}",
                b.policy_versions
            );
            let rews = b.packed.rewards.as_f32_slice().unwrap();
            let advs = b.packed.advantages.as_f32_slice().unwrap();
            let grps = b.packed.prompt_group_ids.as_u64_slice().unwrap();
            assert_eq!(grps[0], grps[1]);
            distinct_group_ids.insert(grps[0]);
            for i in 0..rews.len() {
                stream_pairs.push((rews[i], advs[i]));
            }
        }
        assert_eq!(
            distinct_group_ids.len(),
            2,
            "each checkpoint group must emit a distinct prompt_group_id"
        );
        assert_split_advantages(&stream_pairs);

        // Check 2: DLPack shared-memory export yields the same 4 per-checkpoint advantages.
        let ring = dir.join("lab_grpo.ring");
        db.export_rlvr_dlpack_shm(&ring, "lab", 0, 1, 4, 7).unwrap();
        let rows = read_shm_reward_adv_group(&ring);
        let shm_pairs: Vec<(f32, f32)> = rows.iter().map(|&(r, a, _)| (r, a)).collect();
        let shm_groups: HashSet<u64> = rows.iter().map(|&(_, _, g)| g).collect();
        assert_eq!(shm_groups.len(), 2, "DLPack shm export must emit distinct group IDs per checkpoint");
        assert_split_advantages(&shm_pairs);
    }

    // Check 3: Close and reopen with no new writes -> live stream still holds.
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let (batches, _) = db
            .stream_grpo_batches("lab", 0, 1, 1, 0, 7, 2, 0, true, None)
            .unwrap();
        assert_eq!(batches.len(), 2, "reopened db must still separate checkpoints");
        let mut pairs = Vec::new();
        for b in &batches {
            assert_eq!(b.group_count, 1);
            assert_eq!(b.policy_versions[0], b.policy_versions[1]);
            let rews = b.packed.rewards.as_f32_slice().unwrap();
            let advs = b.packed.advantages.as_f32_slice().unwrap();
            for i in 0..rews.len() {
                pairs.push((rews[i], advs[i]));
            }
        }
        assert_split_advantages(&pairs);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_generation_id_variant_same_policy_version() {
    let dir = temp_dir("gen_variant");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    // Same policy_version=1, different generation_id (g1a vs g1b).
    seed_four_rollouts(
        &db,
        "lab",
        &[
            ("sA", "g1a", 1, 0.0),
            ("sB", "g1a", 1, 0.2),
            ("sC", "g1b", 1, 0.8),
            ("sD", "g1b", 1, 1.0),
        ],
    );

    // Mining reference: 2 groups.
    let mined = db.mine_grpo_groups(0.01).unwrap();
    assert_eq!(mined.len(), 2);

    // Live stream must match mining.
    let (batches, _) = db
        .stream_grpo_batches("lab", 0, 1, 1, 0, 7, 2, 0, true, None)
        .unwrap();
    assert_eq!(
        batches.len(),
        2,
        "different generation_ids with same policy_version must not pool"
    );
    let mut stream_pairs = Vec::new();
    for b in &batches {
        assert_eq!(b.group_count, 1);
        let rews = b.packed.rewards.as_f32_slice().unwrap();
        let advs = b.packed.advantages.as_f32_slice().unwrap();
        for i in 0..rews.len() {
            stream_pairs.push((rews[i], advs[i]));
        }
    }
    assert_split_advantages(&stream_pairs);

    // DLPack shm export must match mining.
    let ring = dir.join("gen_variant.ring");
    db.export_rlvr_dlpack_shm(&ring, "lab", 0, 1, 4, 7).unwrap();
    let rows = read_shm_reward_adv_group(&ring);
    let shm_pairs: Vec<(f32, f32)> = rows.iter().map(|&(r, a, _)| (r, a)).collect();
    assert_split_advantages(&shm_pairs);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_cold_tier_sampler_separates_checkpoints() {
    let mut sampler = GrpoStreamSampler::new();
    for (rid, pver, rew) in [(1u64, 1u64, 0.0f32), (2, 1, 0.2), (3, 2, 0.8), (4, 2, 1.0)] {
        sampler
            .ingest_rollout(GrpoRolloutRecord {
                rollout_id: rid,
                rollout_group_id: 999,
                tenant_id: "lab".into(),
                generation_id: String::new(),
                policy_version: pver,
                token_ids: vec![10, 20],
                attention_mask: vec![1, 1],
                reward: rew,
            })
            .unwrap();
    }
    assert_eq!(sampler.flush_hot_to_cold().unwrap(), 4);
    assert_eq!(sampler.hot_len(), 0);
    assert_eq!(sampler.cold_len(), 4);

    let cfg = GrpoSamplerConfig::new("lab", 2, 1);
    let (batches, stats) = sampler.sample_rank_batches(&cfg, 0, 1, 0, 42).unwrap();
    assert_eq!(stats.eligible_groups_total, 2);
    assert_eq!(batches.len(), 2);
    let mut pairs = Vec::new();
    for b in &batches {
        assert_eq!(b.group_count, 1);
        assert_eq!(b.policy_versions[0], b.policy_versions[1]);
        let rews = b.packed.rewards.as_f32_slice().unwrap();
        let advs = b.packed.advantages.as_f32_slice().unwrap();
        for i in 0..rews.len() {
            pairs.push((rews[i], advs[i]));
        }
    }
    assert_split_advantages(&pairs);
}
