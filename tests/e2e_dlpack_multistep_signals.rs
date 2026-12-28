//! Regression tests: DLPack RLVR export must assemble every trace from all of
//! its RL signals in numeric `(step_index, created_ns)` order rather than taking only the last
//! signal in string-sorted LSM key order.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use trajectdb::cluster::apply_level::ApplyLevelScope;
use trajectdb::codec::json::JsonValue;
use trajectdb::engine::AuthenticatedPrincipal;
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::rl::RlSignal;
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::server::http::HttpRequest;
use trajectdb::server::routes::handle_request_with_principal;
use trajectdb::storage::dlpack_feeder::{PopResult, ShmTensorConsumer};
use trajectdb::{DbConfig, TrajectDb};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!(
        "tdb_e2e_{tag}_{}_{}",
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
fn test_positive_control_single_signal() {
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
fn test_ten_step_rollout_stitches_tokens_and_preserves_step10_zero_reward() {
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
fn test_variant_a_step2_and_step10_numeric_order() {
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
fn test_variant_b_step0_outcome_only_plus_token_steps_1_to_3() {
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
fn test_signal_ids_reused_across_traces_are_kept() {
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

    // A step of the same trace that nobody owns.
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

    // Tenant b's write took the row, so tenant a's run holds a step that is not its own.
    let incomplete = |tenant: &str| {
        let stats = db.training_stream_stats(tenant).unwrap();
        stats.get("incomplete").and_then(JsonValue::as_i64)
    };
    assert!(collect_live_grpo_rows(&db, "a").is_empty());
    // A step of its own does not complete the run of tenant a.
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
    assert!(rows_a2.is_empty(), "tokens 9 and 99 must never be seen: {rows_a2:?}");
    assert_eq!(incomplete("a"), Some(1), "the run is left out as a whole and counted once");

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn live_grpo_apply_levels_preserve_replies_storage_and_per() {
    for level in [1u32, 2, 3] {
        let dir = temp_dir(&format!("live_grpo_apply_lvl_{level}"));
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");
        let tid1 = TraceId::new_random();
        let tid2 = TraceId::new_random();
        let now = now_unix_nanos();
        for tid in [tid1, tid2] {
            let mut attrs = BTreeMap::new();
            attrs.insert("tenant_id".into(), JsonValue::String("lab".into()));
            db.ingest_spans(vec![Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                name: "step".into(),
                kind: SpanKind::Llm,
                status: SpanStatus::Ok,
                rollout_group_id: "p".into(),
                start_ns: now,
                end_ns: now + 1_000,
                attributes: attrs,
                ..Span::default()
            }])
            .unwrap();
        }

        let principal = AuthenticatedPrincipal {
            actor: "trainer".into(),
            resolved_role: None,
            is_admin: true,
            is_superuser: true,
            can_write: true,
            tenant_scopes: vec!["lab".into()],
            unscoped_single_tenant: false,
            auth_method: "test",
            forwarding_credential: None,
        };

        {
            let _scope = ApplyLevelScope::enter(level);
            for step in 1u32..=10 {
                let rew_field = if step == 10 {
                    r#","outcome_reward":0.0"#
                } else {
                    ""
                };
                let body = format!(
                    r#"{{"signal_id":"s{step}","trace_id":"{}","rollout_group_id":"p","step_index":{step},"token_ids":[{}],"loss_mask":[1]{rew_field}}}"#,
                    tid1.to_hex(),
                    100 + step
                );
                let req = HttpRequest {
                    method: "POST".into(),
                    path: "/api/v1/rl/signals".into(),
                    query: String::new(),
                    headers: HashMap::new(),
                    body: body.into_bytes(),
                };
                let resp = handle_request_with_principal(&db, &req, principal.clone());
                assert_eq!(
                    resp.status,
                    201,
                    "level={level} step={step}: reply must be 201: {}",
                    String::from_utf8_lossy(&resp.body)
                );
            }
            let win_body = format!(
                r#"{{"signal_id":"s_win","trace_id":"{}","rollout_group_id":"p","step_index":1,"token_ids":[5],"loss_mask":[1],"outcome_reward":1.0}}"#,
                tid2.to_hex()
            );
            let win_req = HttpRequest {
                method: "POST".into(),
                path: "/api/v1/rl/signals".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: win_body.into_bytes(),
            };
            let win_resp = handle_request_with_principal(&db, &win_req, principal.clone());
            assert_eq!(win_resp.status, 201, "level={level}: winner reply must be 201");
        }

        // Stored rows, PER len, and PER priority sum (10 leaves at 0.01 + 1 leaf at 1.0, alpha=0.6, eps=1e-6) stay unchanged
        let stored_rows = db
            .query("SELECT COUNT(*) FROM rl_signals")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap();
        assert_eq!(stored_rows, 11, "level={level}: 11 stored rl_signals expected");

        let stats = db.training_stream_stats("lab").unwrap();
        assert_eq!(stats.get("per_len").and_then(|v| v.as_i64()), Some(11), "level={level}");
        let total_prio = stats
            .get("per_total_priority")
            .and_then(|v| v.as_f64())
            .unwrap();
        let expected_prio = 10.0 * (0.01_f64 + 1e-6).powf(0.6) + (1.0_f64 + 1e-6).powf(0.6);
        assert!(
            (total_prio - expected_prio).abs() < 1e-6,
            "level={level}: PER total_priority must remain {expected_prio}, got {total_prio}"
        );
        assert_eq!(
            stats.get("grpo_total_rollouts").and_then(|v| v.as_i64()),
            Some(2),
            "level={level}: stats must report 2 per-trace rollouts"
        );

        let (batches, _) = db
            .stream_grpo_batches("lab", 0, 1, 1, 0, 42, 2, 0, true, None)
            .unwrap();
        assert_eq!(batches.len(), 1, "level={level}");
        assert_eq!(batches[0].packed.batch_size, 2, "level={level}: live stream must emit 2 rows");
        let adv = batches[0].packed.advantages.as_f32_slice().unwrap();
        let rew = batches[0].packed.rewards.as_f32_slice().unwrap();
        let mut pairs: Vec<(f32, f32)> = rew.iter().copied().zip(adv.iter().copied()).collect();
        pairs.sort_by(|a, b| a.0.total_cmp(&b.0));
        assert!((pairs[0].1 - (-1.0)).abs() < 1e-3 && (pairs[1].1 - 1.0).abs() < 1e-3, "level={level}: {pairs:?}");

        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }
}


fn live_signal(id: &str, tid: TraceId, step: u32, tokens: &[u32], reward: Option<f64>) -> RlSignal {
    RlSignal {
        signal_id: id.into(),
        trace_id: tid,
        rollout_group_id: "p".into(),
        step_index: step,
        token_ids: tokens.to_vec(),
        loss_mask: vec![1; tokens.len()],
        outcome_reward: reward,
        ..RlSignal::default()
    }
}

#[test]
fn live_group_of_three_with_one_hole() {
    let dir = temp_dir("live_one_hole");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let ids: Vec<TraceId> = (0..3).map(|_| TraceId::new_random()).collect();
    for (n, &tid) in ids.iter().enumerate() {
        let reward = [0.0, 1.0, 5.0][n];
        let sig = live_signal(&format!("s{n}"), tid, 1, &[10 + n as u32], Some(reward));
        db.put_rl_signal_for_tenant("lab", sig).unwrap();
    }
    // Another customer owns a step of the third run.
    db.put_rl_signal_for_tenant("other", live_signal("x", ids[2], 2, &[99], None)).unwrap();

    let mut rows = collect_live_grpo_rows(&db, "lab");
    rows.sort_by(|a, b| a.reward.total_cmp(&b.reward));
    let shown: Vec<(&[i64], f32)> = rows.iter().map(|r| (r.tokens.as_slice(), r.reward)).collect();
    assert_eq!(shown, [(&[10i64][..], 0.0), (&[11i64][..], 1.0)]);
    // The reward of the run that is left out does not move the advantages of the group.
    assert!((rows[0].advantage + 1.0).abs() < 1e-4, "{rows:?}");
    assert!((rows[1].advantage - 1.0).abs() < 1e-4, "{rows:?}");
    let stats = db.training_stream_stats("lab").unwrap();
    assert_eq!(stats.get("incomplete").and_then(JsonValue::as_i64), Some(1));

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn live_signals_without_tokens_use_span_tokens() {
    let dir = temp_dir("live_span_tokens");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let with_span = TraceId::new_random();
    let without = TraceId::new_random();
    let base_ns = 1_700_000_000_000_000_000u64;
    db.ingest_spans(vec![
        make_rewarded_span(with_span, "lab", "p", 0.0, &[7, 8], 1, base_ns),
        make_ok_span(without, "lab", "p"),
    ])
    .unwrap();
    db.put_rl_signal_for_tenant("lab", live_signal("a", with_span, 1, &[], Some(0.0))).unwrap();
    db.put_rl_signal_for_tenant("lab", live_signal("b", without, 1, &[], Some(1.0))).unwrap();

    // `collect_live_grpo_rows` hides a masked token 0, so read the batch itself.
    let (batches, _) = db.stream_grpo_batches("lab", 0, 1, 1, 0, 42, 2, 0, true, None).unwrap();
    assert_eq!(batches.len(), 1);
    let packed = &batches[0].packed;
    let tokens = packed.token_ids.as_i64_slice().unwrap();
    let mask = packed.attention_mask.as_slice();
    let rewards = packed.rewards.as_f32_slice().unwrap();
    assert_eq!((packed.batch_size, packed.seq_len), (2, 2));
    for (row, &reward) in rewards.iter().enumerate().take(2) {
        let at = row * packed.seq_len..(row + 1) * packed.seq_len;
        if reward == 0.0 {
            assert_eq!((&tokens[at.clone()], &mask[at]), (&[7i64, 8][..], &[1u8, 1][..]));
        } else {
            // No tokens are known, and none are invented.
            assert_eq!((&tokens[at.clone()], &mask[at]), (&[0i64, 0][..], &[0u8, 0][..]));
        }
    }

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn live_same_key_written_twice_streams_last_content() {
    let dir = temp_dir("live_same_key_twice");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let (a, b) = (TraceId::new_random(), TraceId::new_random());
    db.put_rl_signal_for_tenant("lab", live_signal("b", b, 1, &[9], Some(1.0))).unwrap();
    for (version, token) in [(100, 1u32), (200, 2)] {
        let mut sig = live_signal("a", a, 1, &[token], Some(0.0));
        sig.created_ns = version;
        db.put_rl_signal_for_tenant("lab", sig).unwrap();
        let mut rows = collect_live_grpo_rows(&db, "lab");
        rows.sort_by(|x, y| x.reward.total_cmp(&y.reward));
        assert_eq!(rows.len(), 2, "one row for one key: {rows:?}");
        assert_eq!(rows[0].tokens, vec![i64::from(token)]);
    }

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn live_signal_span_second_signal_without_restart() {
    for second_signal in [false, true] {
        let dir = temp_dir(&format!("live_signal_span_{second_signal}"));
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let (a, b) = (TraceId::new_random(), TraceId::new_random());
        // The first signals come before any span, so nobody owns them yet.
        let last = if second_signal { None } else { Some(1.0) };
        db.put_rl_signal(live_signal("a1", a, 1, &[1], last)).unwrap();
        db.put_rl_signal(live_signal("b1", b, 1, &[9], Some(0.0))).unwrap();
        db.ingest_spans(vec![make_ok_span(a, "lab", "p"), make_ok_span(b, "lab", "p")]).unwrap();
        if second_signal {
            db.put_rl_signal(live_signal("a2", a, 2, &[2], Some(1.0))).unwrap();
        }
        let mut rows = collect_live_grpo_rows(&db, "lab");
        rows.sort_by(|x, y| x.reward.total_cmp(&y.reward));
        let shown: Vec<Vec<i64>> = rows.into_iter().map(|r| r.tokens).collect();
        let whole = if second_signal { vec![1, 2] } else { vec![1] };
        assert_eq!(shown, [vec![9], whole], "second_signal={second_signal}");

        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }
}
