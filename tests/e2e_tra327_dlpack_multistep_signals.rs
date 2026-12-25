//! Regression tests for TRA-327: DLPack RLVR export must assemble every trace from all of
//! its RL signals in numeric `(step_index, created_ns)` order rather than taking only the last
//! signal in string-sorted LSM key order.

use std::fs;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::JsonValue;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::rl::RlSignal;
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::storage::dlpack_feeder::{PopResult, ShmTensorConsumer};
use trajectdb::{DbConfig, TrajectDb};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!(
        "tdb_tra327_{tag}_{}_{}",
        std::process::id(),
        nanos
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn make_ok_span(tid: TraceId, tenant: &str, group: &str) -> Span {
    let start_ns = 1_700_000_000_000_000_000;
    let mut sp = Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        name: "step".to_string(),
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

#[derive(Debug)]
struct ExportedRow {
    tokens: Vec<i64>,
    mask: Vec<u8>,
    reward: f32,
    advantage: f32,
}

fn read_all_rows(ring_path: &std::path::Path) -> Vec<ExportedRow> {
    let mut consumer = ShmTensorConsumer::open(ring_path).unwrap();
    let mut rows = Vec::new();
    loop {
        match consumer.try_pop_batch().unwrap() {
            PopResult::Ready(batch) => {
                let toks = batch.get("token_ids").expect("token_ids");
                let mask = batch.get("attention_mask").expect("attention_mask");
                let rews = batch.get("rewards").expect("rewards");
                let advs = batch.get("advantages").expect("advantages");

                let b = toks.shape()[0] as usize;
                let seq = toks.shape()[1] as usize;
                let tok_slice = toks.as_i64_slice().unwrap();
                let mask_slice = mask.as_bytes();
                let rew_slice = rews.as_f32_slice().unwrap();
                let adv_slice = advs.as_f32_slice().unwrap();

                for i in 0..b {
                    let row_mask = mask_slice[i * seq..(i + 1) * seq].to_vec();
                    let row_toks = tok_slice[i * seq..(i + 1) * seq].to_vec();
                    rows.push(ExportedRow {
                        tokens: row_toks,
                        mask: row_mask,
                        reward: rew_slice[i],
                        advantage: adv_slice[i],
                    });
                }
            }
            PopResult::Closed => break,
            PopResult::Empty => std::thread::sleep(Duration::from_millis(1)),
        }
    }
    rows
}

#[test]
fn test_tra327_positive_control_single_signal() {
    let dir = temp_dir("pos_ctrl");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let tid = TraceId::new_random();
    db.ingest_spans(vec![make_ok_span(tid, "lab", "p")]).unwrap();
    db.put_rl_signal_for_tenant(
        "lab",
        RlSignal {
            signal_id: "s1".into(),
            trace_id: tid,
            rollout_group_id: "p".into(),
            step_index: 1,
            token_ids: vec![101, 201, 301, 102],
            loss_mask: vec![0, 1, 1, 1],
            outcome_reward: Some(0.25),
            ..RlSignal::default()
        },
    )
    .unwrap();

    let ring = dir.join("pos.shm");
    db.export_rlvr_dlpack_shm(&ring, "lab", 0, 1, 1, 42).unwrap();
    let rows = read_all_rows(&ring);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].tokens, vec![101, 201, 301, 102]);
    assert_eq!(rows[0].mask, vec![0, 1, 1, 1]);
    assert!((rows[0].reward - 0.25).abs() < 1e-6);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tra327_ten_step_rollout_stitches_tokens_and_preserves_step10_zero_reward() {
    let dir = temp_dir("ten_steps");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let tid = TraceId::new_random();
    db.ingest_spans(vec![make_ok_span(tid, "lab", "p")]).unwrap();

    for step in 1u32..=10 {
        db.put_rl_signal_for_tenant(
            "lab",
            RlSignal {
                signal_id: format!("s{step}"),
                trace_id: tid,
                rollout_group_id: "p".into(),
                step_index: step,
                token_ids: vec![100 + step],
                loss_mask: vec![1],
                outcome_reward: if step == 10 { Some(0.0) } else { None },
                ..RlSignal::default()
            },
        )
        .unwrap();
    }

    let ring = dir.join("rollout.shm");
    db.export_rlvr_dlpack_shm(&ring, "lab", 0, 1, 1, 42).unwrap();
    let rows = read_all_rows(&ring);
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].tokens,
        vec![101, 102, 103, 104, 105, 106, 107, 108, 109, 110],
        "all 10 step tokens must be stitched in numeric step order"
    );
    assert_eq!(rows[0].mask, vec![1u8; 10]);
    assert!(
        rows[0].reward.abs() < 1e-6,
        "terminal outcome_reward 0.0 on step 10 must be preserved, got {}",
        rows[0].reward
    );

    // Group check: add a second trace in group 'p' with reward 1.0 and export batch_size=2.
    let tid2 = TraceId::new_random();
    db.ingest_spans(vec![make_ok_span(tid2, "lab", "p")]).unwrap();
    db.put_rl_signal_for_tenant(
        "lab",
        RlSignal {
            signal_id: "s_win".into(),
            trace_id: tid2,
            rollout_group_id: "p".into(),
            step_index: 1,
            token_ids: vec![5],
            loss_mask: vec![1],
            outcome_reward: Some(1.0),
            ..RlSignal::default()
        },
    )
    .unwrap();

    let ring_grp = dir.join("rollout_grp.shm");
    db.export_rlvr_dlpack_shm(&ring_grp, "lab", 0, 1, 2, 42)
        .unwrap();
    let grp_rows = read_all_rows(&ring_grp);
    assert_eq!(grp_rows.len(), 2);
    let mut pairs: Vec<(f32, f32)> = grp_rows
        .iter()
        .map(|r| (r.reward, r.advantage))
        .collect();
    pairs.sort_by(|a, b| a.0.total_cmp(&b.0));
    assert!((pairs[0].0 - 0.0).abs() < 1e-5, "expected 0.0 reward row, got {pairs:?}");
    assert!((pairs[1].0 - 1.0).abs() < 1e-5, "expected 1.0 reward row, got {pairs:?}");
    assert!(
        pairs[0].1 < -0.5 && pairs[1].1 > 0.5,
        "advantages must have opposite signs, got {pairs:?}"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tra327_variant_a_step2_and_step10_numeric_order() {
    let dir = temp_dir("var_a");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let tid = TraceId::new_random();
    db.ingest_spans(vec![make_ok_span(tid, "lab", "p")]).unwrap();

    db.put_rl_signal_for_tenant(
        "lab",
        RlSignal {
            signal_id: "s2".into(),
            trace_id: tid,
            rollout_group_id: "p".into(),
            step_index: 2,
            token_ids: vec![7],
            loss_mask: vec![1],
            ..RlSignal::default()
        },
    )
    .unwrap();
    db.put_rl_signal_for_tenant(
        "lab",
        RlSignal {
            signal_id: "s10".into(),
            trace_id: tid,
            rollout_group_id: "p".into(),
            step_index: 10,
            token_ids: vec![8],
            loss_mask: vec![1],
            outcome_reward: Some(0.0),
            ..RlSignal::default()
        },
    )
    .unwrap();

    let ring = dir.join("var_a.shm");
    db.export_rlvr_dlpack_shm(&ring, "lab", 0, 1, 1, 42).unwrap();
    let rows = read_all_rows(&ring);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].tokens, vec![7, 8]);
    assert!(rows[0].reward.abs() < 1e-6);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tra327_variant_b_step0_outcome_only_plus_token_steps_1_to_3() {
    let dir = temp_dir("var_b");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let tid = TraceId::new_random();
    db.ingest_spans(vec![make_ok_span(tid, "lab", "p")]).unwrap();

    // Outcome-only signal with default step_index = 0 and no tokens.
    db.put_rl_signal_for_tenant(
        "lab",
        RlSignal {
            signal_id: "s_outcome".into(),
            trace_id: tid,
            rollout_group_id: "p".into(),
            step_index: 0,
            outcome_reward: Some(0.0),
            ..RlSignal::default()
        },
    )
    .unwrap();
    for step in 1u32..=3 {
        db.put_rl_signal_for_tenant(
            "lab",
            RlSignal {
                signal_id: format!("s{step}"),
                trace_id: tid,
                rollout_group_id: "p".into(),
                step_index: step,
                token_ids: vec![step],
                loss_mask: vec![1],
                ..RlSignal::default()
            },
        )
        .unwrap();
    }

    let ring = dir.join("var_b.shm");
    db.export_rlvr_dlpack_shm(&ring, "lab", 0, 1, 1, 42).unwrap();
    let rows = read_all_rows(&ring);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].tokens, vec![1, 2, 3]);
    assert!(rows[0].reward.abs() < 1e-6);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tra327_signal_ids_reused_across_traces_are_kept() {
    let dir = temp_dir("reused_ids");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let tid_a = TraceId::new_random();
    let tid_b = TraceId::new_random();
    db.ingest_spans(vec![make_ok_span(tid_a, "lab", "p")])
        .unwrap();
    db.ingest_spans(vec![make_ok_span(tid_b, "lab", "p")])
        .unwrap();

    // Both traces use the same signal ids s1..s10.
    for (tid, base, reward) in [(tid_a, 100u32, 0.0f64), (tid_b, 200u32, 1.0f64)] {
        for step in 1u32..=10 {
            db.put_rl_signal_for_tenant(
                "lab",
                RlSignal {
                    signal_id: format!("s{step}"),
                    trace_id: tid,
                    rollout_group_id: "p".into(),
                    step_index: step,
                    token_ids: vec![base + step],
                    loss_mask: vec![1],
                    outcome_reward: if step == 10 { Some(reward) } else { None },
                    ..RlSignal::default()
                },
            )
            .unwrap();
        }
    }

    let ring = dir.join("reused_ids.shm");
    db.export_rlvr_dlpack_shm(&ring, "lab", 0, 1, 2, 42).unwrap();
    let mut rows = read_all_rows(&ring);
    assert_eq!(rows.len(), 2);
    rows.sort_by(|a, b| a.reward.total_cmp(&b.reward));
    assert_eq!(
        rows[0].tokens,
        (101..=110).collect::<Vec<i64>>(),
        "trace A must keep all 10 signals although trace B reuses their ids"
    );
    assert!(rows[0].reward.abs() < 1e-6, "got {}", rows[0].reward);
    assert_eq!(
        rows[1].tokens,
        (201..=210).collect::<Vec<i64>>(),
        "trace B must keep all 10 signals although trace A reuses their ids"
    );
    assert!((rows[1].reward - 1.0).abs() < 1e-6, "got {}", rows[1].reward);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

// ── Live GRPO Stream Per-Trace Assembly Tests ──────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct LiveStreamRow {
    tokens: Vec<i64>,
    mask: Vec<u8>,
    reward: f32,
    advantage: f32,
}

fn collect_live_grpo_rows(db: &TrajectDb, tenant: &str) -> Vec<LiveStreamRow> {
    let (batches, _) = db
        .stream_grpo_batches(tenant, 0, 1, 1, 0, 42, 2, 0, true, None)
        .expect("stream_grpo_batches");
    let mut out = Vec::new();
    for batch in batches {
        let b = batch.packed.batch_size;
        let seq = batch.packed.seq_len;
        let tok_slice = batch.packed.token_ids.as_i64_slice().unwrap();
        let mask_slice = batch.packed.attention_mask.as_slice();
        let rew_slice = batch.packed.rewards.as_f32_slice().unwrap();
        let adv_slice = batch.packed.advantages.as_f32_slice().unwrap();
        for i in 0..b {
            let mut row_toks = Vec::new();
            let mut row_mask = Vec::new();
            for j in 0..seq {
                let m = mask_slice[i * seq + j];
                let t = tok_slice[i * seq + j];
                if m != 0 || t != 0 {
                    row_toks.push(t);
                    row_mask.push(m);
                }
            }
            out.push(LiveStreamRow {
                tokens: row_toks,
                mask: row_mask,
                reward: rew_slice[i],
                advantage: adv_slice[i],
            });
        }
    }
    out
}

fn make_rewarded_span(
    tid: TraceId,
    tenant: &str,
    group: &str,
    reward: f64,
    tokens: &[i64],
    step_index: u32,
    start_ns: u64,
) -> Span {
    let mut sp = Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        name: format!("step_{step_index}"),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        step_index,
        rollout_group_id: group.to_string(),
        start_ns,
        end_ns: start_ns + 1_000_000,
        ..Span::default()
    };
    sp.attributes
        .insert("tenant_id".into(), JsonValue::String(tenant.to_string()));
    sp.attributes
        .insert("outcome_reward".into(), JsonValue::Float(reward));
    if !tokens.is_empty() {
        sp.attributes.insert(
            "token_ids".into(),
            JsonValue::Array(tokens.iter().copied().map(JsonValue::Int).collect()),
        );
    }
    sp
}

#[test]
fn live_ten_steps() {
    let dir = temp_dir("live_ten_steps");
    let tid1 = TraceId::new_random();
    let tid2 = TraceId::new_random();
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.ingest_spans(vec![make_ok_span(tid1, "lab", "p")]).unwrap();
        for step in 1u32..=10 {
            db.put_rl_signal_for_tenant(
                "lab",
                RlSignal {
                    signal_id: format!("s{step}"),
                    trace_id: tid1,
                    rollout_group_id: "p".into(),
                    step_index: step,
                    token_ids: vec![100 + step],
                    loss_mask: vec![1],
                    outcome_reward: if step == 10 { Some(0.0) } else { None },
                    ..RlSignal::default()
                },
            )
            .unwrap();
        }
        db.ingest_spans(vec![make_ok_span(tid2, "lab", "p")]).unwrap();
        db.put_rl_signal_for_tenant(
            "lab",
            RlSignal {
                signal_id: "s_win".into(),
                trace_id: tid2,
                rollout_group_id: "p".into(),
                step_index: 1,
                token_ids: vec![5],
                loss_mask: vec![1],
                outcome_reward: Some(1.0),
                ..RlSignal::default()
            },
        )
        .unwrap();

        let mined = db.mine_grpo_groups(0.01).unwrap();
        assert_eq!(mined.len(), 1);
        assert_eq!(mined[0].rollouts.len(), 2);

        let mut rows = collect_live_grpo_rows(&db, "lab");
        assert_eq!(rows.len(), 2, "10-step trace + 1-step trace must produce 2 rollouts: {rows:?}");
        rows.sort_by(|a, b| a.reward.total_cmp(&b.reward));
        assert!((rows[0].reward - 0.0).abs() < 1e-6);
        assert!((rows[0].advantage - (-1.0)).abs() < 1e-4, "got {}", rows[0].advantage);
        assert_eq!(rows[0].tokens, (101..=110).collect::<Vec<i64>>());
        assert_eq!(rows[0].mask, vec![1u8; 10]);
        assert!((rows[1].reward - 1.0).abs() < 1e-6);
        assert!((rows[1].advantage - 1.0).abs() < 1e-4, "got {}", rows[1].advantage);
        assert_eq!(rows[1].tokens, vec![5]);

        // Compare rewards & advantages against MINE GRPO GROUPS on the same data
        let mut mined_pairs: Vec<(f64, f64)> = mined[0]
            .rollouts
            .iter()
            .map(|r| (r.reward, r.advantage))
            .collect();
        mined_pairs.sort_by(|a, b| a.0.total_cmp(&b.0));
        for (live, (mr, ma)) in rows.iter().zip(mined_pairs.iter()) {
            assert!((f64::from(live.reward) - mr).abs() < 1e-5);
            assert!((f64::from(live.advantage) - ma).abs() < 1e-3);
        }
    }

    // Reopen and confirm recovered live stream still produces identical 2 rollouts
    {
        let db2 = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let mut rows = collect_live_grpo_rows(&db2, "lab");
        assert_eq!(rows.len(), 2, "after reopen must still produce 2 rollouts: {rows:?}");
        rows.sort_by(|a, b| a.reward.total_cmp(&b.reward));
        assert!((rows[0].advantage - (-1.0)).abs() < 1e-4);
        assert_eq!(rows[0].tokens, (101..=110).collect::<Vec<i64>>());
        assert!((rows[1].advantage - 1.0).abs() < 1e-4);
        assert_eq!(rows[1].tokens, vec![5]);
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn reward_first() {
    let dir = temp_dir("reward_first");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let tid1 = TraceId::new_random();
    let tid2 = TraceId::new_random();
    db.ingest_spans(vec![make_ok_span(tid1, "lab", "p"), make_ok_span(tid2, "lab", "p")])
        .unwrap();

    // Send step 10 with reward FIRST, then steps 1..=9 without reward
    db.put_rl_signal_for_tenant(
        "lab",
        RlSignal {
            signal_id: "s10".into(),
            trace_id: tid1,
            rollout_group_id: "p".into(),
            step_index: 10,
            token_ids: vec![110],
            loss_mask: vec![1],
            outcome_reward: Some(0.0),
            ..RlSignal::default()
        },
    )
    .unwrap();
    for step in 1u32..=9 {
        db.put_rl_signal_for_tenant(
            "lab",
            RlSignal {
                signal_id: format!("s{step}"),
                trace_id: tid1,
                rollout_group_id: "p".into(),
                step_index: step,
                token_ids: vec![100 + step],
                loss_mask: vec![1],
                ..RlSignal::default()
            },
        )
        .unwrap();
    }
    db.put_rl_signal_for_tenant(
        "lab",
        RlSignal {
            signal_id: "s_win".into(),
            trace_id: tid2,
            rollout_group_id: "p".into(),
            step_index: 1,
            token_ids: vec![5],
            loss_mask: vec![1],
            outcome_reward: Some(1.0),
            ..RlSignal::default()
        },
    )
    .unwrap();

    let mut rows = collect_live_grpo_rows(&db, "lab");
    assert_eq!(rows.len(), 2, "reward-first multi-step trace must collapse to 2 rows: {rows:?}");
    rows.sort_by(|a, b| a.reward.total_cmp(&b.reward));
    assert_eq!(rows[0].tokens, (101..=110).collect::<Vec<i64>>());
    assert!((rows[0].advantage - (-1.0)).abs() < 1e-4);
    assert!((rows[1].advantage - 1.0).abs() < 1e-4);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rewardless_skipped() {
    let dir = temp_dir("rewardless_skipped");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let t_low = TraceId::new_random();
    let t_high = TraceId::new_random();
    let t_unlabelled_1 = TraceId::new_random();
    let t_unlabelled_2 = TraceId::new_random();
    db.ingest_spans(vec![
        make_ok_span(t_low, "lab", "p"),
        make_ok_span(t_high, "lab", "p"),
        make_ok_span(t_unlabelled_1, "lab", "p"),
        make_ok_span(t_unlabelled_2, "lab", "p"),
    ])
    .unwrap();

    db.put_rl_signal_for_tenant(
        "lab",
        RlSignal {
            signal_id: "low".into(),
            trace_id: t_low,
            rollout_group_id: "p".into(),
            step_index: 1,
            token_ids: vec![11],
            loss_mask: vec![1],
            outcome_reward: Some(0.0),
            ..RlSignal::default()
        },
    )
    .unwrap();
    db.put_rl_signal_for_tenant(
        "lab",
        RlSignal {
            signal_id: "high".into(),
            trace_id: t_high,
            rollout_group_id: "p".into(),
            step_index: 1,
            token_ids: vec![22],
            loss_mask: vec![1],
            outcome_reward: Some(1.0),
            ..RlSignal::default()
        },
    )
    .unwrap();
    for (idx, tid) in [t_unlabelled_1, t_unlabelled_2].into_iter().enumerate() {
        db.put_rl_signal_for_tenant(
            "lab",
            RlSignal {
                signal_id: format!("norew_{idx}"),
                trace_id: tid,
                rollout_group_id: "p".into(),
                step_index: 1,
                token_ids: vec![30 + idx as u32],
                loss_mask: vec![1],
                ..RlSignal::default()
            },
        )
        .unwrap();
    }

    let mut rows = collect_live_grpo_rows(&db, "lab");
    assert_eq!(rows.len(), 2, "unlabelled traces must be excluded: {rows:?}");
    rows.sort_by(|a, b| a.reward.total_cmp(&b.reward));
    assert!((rows[0].advantage - (-1.0)).abs() < 1e-4);
    assert!((rows[1].advantage - 1.0).abs() < 1e-4);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn reused_ids() {
    let dir = temp_dir("live_reused_ids");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let tid_a = TraceId::new_random();
    let tid_b = TraceId::new_random();
    db.ingest_spans(vec![make_ok_span(tid_a, "lab", "p"), make_ok_span(tid_b, "lab", "p")])
        .unwrap();

    for (tid, base, reward) in [(tid_a, 100u32, 0.0f64), (tid_b, 200u32, 1.0f64)] {
        for step in 1u32..=10 {
            db.put_rl_signal_for_tenant(
                "lab",
                RlSignal {
                    signal_id: format!("s{step}"),
                    trace_id: tid,
                    rollout_group_id: "p".into(),
                    step_index: step,
                    token_ids: vec![base + step],
                    loss_mask: vec![1],
                    outcome_reward: if step == 10 { Some(reward) } else { None },
                    ..RlSignal::default()
                },
            )
            .unwrap();
        }
    }

    let mut rows = collect_live_grpo_rows(&db, "lab");
    assert_eq!(rows.len(), 2, "reused signal ids across two traces must yield 2 rows: {rows:?}");
    rows.sort_by(|a, b| a.reward.total_cmp(&b.reward));
    assert_eq!(rows[0].tokens, (101..=110).collect::<Vec<i64>>());
    assert!((rows[0].advantage - (-1.0)).abs() < 1e-4);
    assert_eq!(rows[1].tokens, (201..=210).collect::<Vec<i64>>());
    assert!((rows[1].advantage - 1.0).abs() < 1e-4);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn span_and_signal_reward() {
    for span_first in [true, false] {
        let dir = temp_dir(&format!("span_and_sig_{span_first}"));
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let t1 = TraceId::new_random();
        let t2 = TraceId::new_random();
        let base_ns = 1_700_000_000_000_000_000u64;

        for (idx, (tid, rew)) in [(t1, 0.0f64), (t2, 1.0f64)].into_iter().enumerate() {
            let sp = make_rewarded_span(tid, "lab", "p", rew, &[90 + idx as i64], 1, base_ns);
            let sig = RlSignal {
                signal_id: format!("sig_{idx}"),
                trace_id: tid,
                rollout_group_id: "p".into(),
                step_index: 1,
                token_ids: vec![50 + idx as u32],
                loss_mask: vec![1],
                outcome_reward: Some(rew),
                ..RlSignal::default()
            };
            if span_first {
                db.ingest_spans(vec![sp]).unwrap();
                db.put_rl_signal_for_tenant("lab", sig).unwrap();
            } else {
                db.put_rl_signal_for_tenant("lab", sig).unwrap();
                db.ingest_spans(vec![sp]).unwrap();
            }
        }

        let mut rows = collect_live_grpo_rows(&db, "lab");
        assert_eq!(
            rows.len(),
            2,
            "span_first={span_first}: span reward + signal reward on same trace must produce 1 row per trace (2 total): {rows:?}"
        );
        rows.sort_by(|a, b| a.reward.total_cmp(&b.reward));
        assert_eq!(rows[0].tokens, vec![50]);
        assert!((rows[0].advantage - (-1.0)).abs() < 1e-4);
        assert_eq!(rows[1].tokens, vec![51]);
        assert!((rows[1].advantage - 1.0).abs() < 1e-4);

        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn signal_before_span() {
    let dir = temp_dir("signal_before_span");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let t1 = TraceId::new_random();
    let t2 = TraceId::new_random();

    for (idx, (tid, rew)) in [(t1, 0.0f64), (t2, 1.0f64)].into_iter().enumerate() {
        // Step 1 signal arrives BEFORE any span exists -> index_live_rl_signal finds no owner
        db.put_rl_signal(RlSignal {
            signal_id: format!("pre_{idx}_1"),
            trace_id: tid,
            rollout_group_id: "p".into(),
            step_index: 1,
            token_ids: vec![1],
            loss_mask: vec![1],
            ..RlSignal::default()
        })
        .unwrap();
        // Now span arrives attributing trace to tenant "lab"
        db.ingest_spans(vec![make_ok_span(tid, "lab", "p")]).unwrap();
        // Step 2 signal arrives with reward
        db.put_rl_signal(RlSignal {
            signal_id: format!("pre_{idx}_2"),
            trace_id: tid,
            rollout_group_id: "p".into(),
            step_index: 2,
            token_ids: vec![2],
            loss_mask: vec![1],
            outcome_reward: Some(rew),
            ..RlSignal::default()
        })
        .unwrap();
    }

    let mut rows = collect_live_grpo_rows(&db, "lab");
    assert_eq!(rows.len(), 2, "got {rows:?}");
    rows.sort_by(|a, b| a.reward.total_cmp(&b.reward));
    assert_eq!(rows[0].tokens, vec![1, 2], "step 1 before span must reload and stitch");
    assert_eq!(rows[1].tokens, vec![1, 2], "step 1 before span must reload and stitch");
    assert!((rows[0].advantage - (-1.0)).abs() < 1e-4);
    assert!((rows[1].advantage - 1.0).abs() < 1e-4);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mixed_policy() {
    let dir = temp_dir("mixed_policy");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let t1 = TraceId::new_random();
    let t2 = TraceId::new_random();
    db.ingest_spans(vec![make_ok_span(t1, "lab", "p"), make_ok_span(t2, "lab", "p")])
        .unwrap();

    for (idx, (tid, r1, r2)) in [(t1, 0.0f64, 0.0f64), (t2, 1.0f64, 1.0f64)]
        .into_iter()
        .enumerate()
    {
        db.put_rl_signal_for_tenant(
            "lab",
            RlSignal {
                signal_id: format!("mp_{idx}_v1"),
                trace_id: tid,
                rollout_group_id: "p".into(),
                policy_version: 1,
                step_index: 1,
                token_ids: vec![10 + idx as u32],
                loss_mask: vec![1],
                outcome_reward: Some(r1),
                ..RlSignal::default()
            },
        )
        .unwrap();
        db.put_rl_signal_for_tenant(
            "lab",
            RlSignal {
                signal_id: format!("mp_{idx}_v2"),
                trace_id: tid,
                rollout_group_id: "p".into(),
                policy_version: 2,
                step_index: 2,
                token_ids: vec![20 + idx as u32],
                loss_mask: vec![1],
                outcome_reward: Some(r2),
                ..RlSignal::default()
            },
        )
        .unwrap();
    }

    let rows = collect_live_grpo_rows(&db, "lab");
    assert_eq!(rows.len(), 0, "mixed-policy traces must be excluded from live stream: {rows:?}");

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn reused_ids_two_tenants() {
    let dir = temp_dir("reused_ids_two_tenants");
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        for (tenant, base_tok) in [("a", 10u32), ("b", 200u32)] {
            for (idx, rew) in [0.0f64, 1.0f64].into_iter().enumerate() {
                let tid = TraceId::new_random();
                db.ingest_spans(vec![make_ok_span(tid, tenant, "p")])
                    .unwrap();
                db.put_rl_signal_for_tenant(
                    tenant,
                    RlSignal {
                        signal_id: format!("shared_s_{idx}_1"),
                        trace_id: tid,
                        rollout_group_id: "p".into(),
                        step_index: 1,
                        token_ids: vec![base_tok + idx as u32],
                        loss_mask: vec![1],
                        ..RlSignal::default()
                    },
                )
                .unwrap();
                db.put_rl_signal_for_tenant(
                    tenant,
                    RlSignal {
                        signal_id: format!("shared_s_{idx}_2"),
                        trace_id: tid,
                        rollout_group_id: "p".into(),
                        step_index: 2,
                        token_ids: vec![base_tok + 10 + idx as u32],
                        loss_mask: vec![1],
                        outcome_reward: Some(rew),
                        ..RlSignal::default()
                    },
                )
                .unwrap();
            }
        }
    }

    // Reopen and verify tenant "a" still gets its 2 rows and tenant "b" gets ONLY its own tokens
    {
        let db2 = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let mut rows_a = collect_live_grpo_rows(&db2, "a");
        assert_eq!(rows_a.len(), 2, "tenant a must recover 2 rollouts after reopen: {rows_a:?}");
        rows_a.sort_by(|x, y| x.reward.total_cmp(&y.reward));
        assert_eq!(rows_a[0].tokens, vec![10, 20]);
        assert_eq!(rows_a[1].tokens, vec![11, 21]);

        let mut rows_b = collect_live_grpo_rows(&db2, "b");
        assert_eq!(rows_b.len(), 2, "tenant b must have ONLY its own 2 rollouts: {rows_b:?}");
        rows_b.sort_by(|x, y| x.reward.total_cmp(&y.reward));
        assert_eq!(rows_b[0].tokens, vec![200, 210]);
        assert_eq!(rows_b[1].tokens, vec![201, 211]);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sibling_spans() {
    let dir = temp_dir("sibling_spans");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let tid = TraceId::new_random();
    let base_ns = 1_700_000_000_000_000_000u64;
    db.ingest_spans(vec![
        make_rewarded_span(tid, "lab", "p", 0.0, &[10], 1, base_ns),
        make_rewarded_span(tid, "lab", "p", 1.0, &[20], 2, base_ns + 100),
    ])
    .unwrap();

    let mut rows = collect_live_grpo_rows(&db, "lab");
    assert_eq!(rows.len(), 2, "two rewarded sibling spans without signals must remain 2 rows: {rows:?}");
    rows.sort_by(|a, b| a.reward.total_cmp(&b.reward));
    assert_eq!(rows[0].tokens, vec![10]);
    assert!((rows[0].advantage - (-1.0)).abs() < 1e-4);
    assert_eq!(rows[1].tokens, vec![20]);
    assert!((rows[1].advantage - 1.0).abs() < 1e-4);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn same_key_two_tenants() {
    let dir = temp_dir("same_key_two_tenants");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let shared_tid = TraceId::new_random();
    let a_other_tid = TraceId::new_random();

    // Tenant a writes signal on shared_tid (token 7) + another trace for group of 2
    db.put_rl_signal_for_tenant(
        "a",
        RlSignal {
            signal_id: "same_k".into(),
            trace_id: shared_tid,
            rollout_group_id: "p".into(),
            step_index: 1,
            token_ids: vec![7],
            loss_mask: vec![1],
            outcome_reward: Some(0.0),
            created_ns: 100,
            ..RlSignal::default()
        },
    )
    .unwrap();
    db.put_rl_signal_for_tenant(
        "a",
        RlSignal {
            signal_id: "a_win".into(),
            trace_id: a_other_tid,
            rollout_group_id: "p".into(),
            step_index: 1,
            token_ids: vec![8],
            loss_mask: vec![1],
            outcome_reward: Some(1.0),
            created_ns: 100,
            ..RlSignal::default()
        },
    )
    .unwrap();
    // Tenant b overwrites the exact same LSM key with token 9
    db.put_rl_signal_for_tenant(
        "b",
        RlSignal {
            signal_id: "same_k".into(),
            trace_id: shared_tid,
            rollout_group_id: "p".into(),
            step_index: 1,
            token_ids: vec![9],
            loss_mask: vec![1],
            outcome_reward: Some(0.0),
            created_ns: 200,
            ..RlSignal::default()
        },
    )
    .unwrap();

    // Also trigger partial-trace marking on shared_tid via unattributed put_rl_signal so reload runs
    db.put_rl_signal(RlSignal {
        signal_id: "extra_unattributed".into(),
        trace_id: shared_tid,
        rollout_group_id: "p".into(),
        step_index: 2,
        token_ids: vec![99],
        loss_mask: vec![1],
        created_ns: 300,
        ..RlSignal::default()
    })
    .unwrap();

    // With store-backed streaming, tenant b's overwrite of the exact LSM key reassigns that row's
    // owner to tenant b, so tenant a never observes token 9 (nor unattributed token 99).
    let rows_a = collect_live_grpo_rows(&db, "a");
    for r in &rows_a {
        assert!(
            !r.tokens.contains(&9) && !r.tokens.contains(&99),
            "tenant a must never observe tenant b's token 9 or unattributed token 99: {rows_a:?}"
        );
    }
    // Adding a second unaffected tenant-a signal on shared_tid lets tenant a stream its own rows
    // while continuing to exclude tenant b's overwritten key and unattributed rows.
    db.put_rl_signal_for_tenant(
        "a",
        RlSignal {
            signal_id: "a_step0".into(),
            trace_id: shared_tid,
            rollout_group_id: "p".into(),
            step_index: 0,
            token_ids: vec![7],
            loss_mask: vec![1],
            outcome_reward: Some(0.0),
            created_ns: 350,
            ..RlSignal::default()
        },
    )
    .unwrap();
    let rows_a2 = collect_live_grpo_rows(&db, "a");
    assert_eq!(rows_a2.len(), 2, "tenant a must stream its 2 own rollouts: {rows_a2:?}");
    for r in &rows_a2 {
        assert!(
            !r.tokens.contains(&9) && !r.tokens.contains(&99),
            "tenant a must never observe tenant b's token 9 or unattributed token 99: {rows_a2:?}"
        );
    }

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}
