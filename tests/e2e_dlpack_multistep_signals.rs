//! Regression tests: DLPack RLVR export must assemble every trace from all of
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
