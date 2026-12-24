//! Integration test: Recursive Self-Improvement RL (PolicyGenerations, RlSignals, DPO, GRPO,
//! clean SFT, SHOW LINEAGE), Bi-Temporal Cognitive Agent Memory (RECALL AS OF vs active),
//! Embodied Robotics Kinematics / VLA / Plans / EXPORT LEROBOT, and Deep BLAKE3 Bit-Rot Scrubbing.

use std::collections::BTreeMap;
use std::fs;
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};

use trajectdb::codec::json::JsonValue;
use trajectdb::memory::{MemoryEdge, MemoryRecord, MemoryTier};
use trajectdb::model::ids::{now_unix_nanos, Hash256, SpanId, TraceId};
use trajectdb::model::rl::{PolicyGeneration, RlSignal};
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::robotics::{PlanGraph, PlanStep, SensorFrame};
use trajectdb::{DbConfig, TrajectDb};

#[test]
fn test_rl_bitemporal_memory_robotics_and_bitrot_scrubber() {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_rl_mem_robo_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);

    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");
    let now = now_unix_nanos();

    // =========================================================================
    // 1. RECURSIVE SELF-IMPROVEMENT RL (gen_0 -> gen_1 -> gen_2, DPO, GRPO, SFT)
    // =========================================================================
    db.put_generation(PolicyGeneration {
        generation_id: "gen_0".into(),
        parent_generation_id: None,
        model_name: "agent-7b-base".into(),
        policy_weights_sha: "sha_gen0".into(),
        training_method: "SFT".into(),
        training_dataset_ref: "seed_v0".into(),
        notes: "initial baseline policy".into(),
        created_ns: now,
    })
    .unwrap();
    db.put_generation(PolicyGeneration {
        generation_id: "gen_1".into(),
        parent_generation_id: Some("gen_0".into()),
        model_name: "agent-7b-dpo-v1".into(),
        policy_weights_sha: "sha_gen1".into(),
        training_method: "DPO".into(),
        training_dataset_ref: "dpo_pairs_gen0".into(),
        notes: "trained on mined preference pairs".into(),
        created_ns: now + 1000,
    })
    .unwrap();
    db.put_generation(PolicyGeneration {
        generation_id: "gen_2".into(),
        parent_generation_id: Some("gen_1".into()),
        model_name: "agent-7b-grpo-v2".into(),
        policy_weights_sha: "sha_gen2".into(),
        training_method: "GRPO".into(),
        training_dataset_ref: "grpo_groups_gen1".into(),
        notes: "group-relative online RLVR".into(),
        created_ns: now + 2000,
    })
    .unwrap();

    // Group 1 (`grp_diverse`): 4 rollouts across gen_0 (2 same-policy rollouts with margin 0.40!), gen_1, gen_2
    let diverse_specs = [
        ("gen_0", 0.15, -18.0, -17.5, false),
        ("gen_0", 0.55, -15.0, -14.8, false),
        ("gen_1", 0.78, -12.0, -12.4, false),
        ("gen_2", 0.96, -10.5, -11.0, false),
    ];
    let mut high_reward_tids = Vec::new();
    for (idx, &(gen_id, reward, lp, ref_lp, has_err)) in diverse_specs.iter().enumerate() {
        let tid = TraceId::new_random();
        if reward >= 0.75 {
            high_reward_tids.push(tid);
        }
        let sid = SpanId::new_random();
        let sp = Span {
            trace_id: tid,
            span_id: sid,
            user_id: "rl_trainer".into(),
            agent_name: "SelfImproveAgent".into(),
            generation_id: gen_id.into(),
            rollout_group_id: "grp_diverse".into(),
            name: format!("rollout_{idx}"),
            kind: SpanKind::Llm,
            model: format!("model_{gen_id}"),
            start_ns: now + (idx as u64) * 10_000_000,
            end_ns: now + (idx as u64) * 10_000_000 + 200_000_000,
            status: if has_err { SpanStatus::Error } else { SpanStatus::Ok },
            input_tokens: 800,
            output_tokens: 200,
            cost_usd: 0.005,
            input_messages: vec![ChatMessage::new("user", "Prove termination of loop X")],
            output_text: format!("Solution candidate {idx} from {gen_id} with reward {reward}"),
            ..Span::default()
        };
        db.ingest_span(sp).unwrap();
        db.put_rl_signal(RlSignal {
            signal_id: format!("sig_div_{idx}"),
            trace_id: tid,
            span_id: Some(sid),
            rollout_group_id: "grp_diverse".into(),
            generation_id: gen_id.into(),
            policy_version: match gen_id {
                "gen_0" => 1,
                "gen_1" => 2,
                _ => 3,
            },
            step_index: 0,
            prm_reward: Some(reward),
            outcome_reward: Some(reward),
            verifier_passed: Some(reward >= 0.5),
            logprob_sum: Some(lp),
            ref_logprob_sum: Some(ref_lp),
            entropy: Some(0.42),
            verifier: "lean4_checker".into(),
            created_ns: now + (idx as u64) * 1000,
            ..RlSignal::default()
        })
        .unwrap();
    }

    // Group 2 (`grp_zero_var`): 3 rollouts ALL with identical reward 0.50 -> GRPO must filter out!
    for idx in 0..3usize {
        let tid = TraceId::new_random();
        let sp = Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            agent_name: "SelfImproveAgent".into(),
            generation_id: "gen_1".into(),
            rollout_group_id: "grp_zero_var".into(),
            name: format!("flat_{idx}"),
            kind: SpanKind::Llm,
            model: "model_gen_1".into(),
            start_ns: now + 100_000_000 + (idx as u64) * 10_000_000,
            end_ns: now + 100_000_000 + (idx as u64) * 10_000_000 + 100_000_000,
            input_messages: vec![ChatMessage::new("user", "Trivial prompt")],
            output_text: format!("Flat answer {idx}"),
            ..Span::default()
        };
        db.ingest_span(sp).unwrap();
        db.put_rl_signal(RlSignal {
            signal_id: format!("sig_flat_{idx}"),
            trace_id: tid,
            span_id: None,
            rollout_group_id: "grp_zero_var".into(),
            generation_id: "gen_1".into(),
            policy_version: 2,
            step_index: 0,
            prm_reward: None,
            outcome_reward: Some(0.50),
            logprob_sum: Some(-10.0),
            ref_logprob_sum: Some(-10.0),
            entropy: Some(0.1),
            verifier: "unit_test".into(),
            created_ns: now + 50_000 + idx as u64,
            ..RlSignal::default()
        })
        .unwrap();
    }

    db.flush().unwrap();

    // Verify SHOW LINEAGE
    let lineage = db.query("SHOW LINEAGE").expect("SHOW LINEAGE");
    assert_eq!(lineage.rows.len(), 3, "expected 3 generations in lineage");
    let rewards_by_gen: BTreeMap<String, f64> = lineage
        .rows
        .iter()
        .map(|r| (r[0].as_str().unwrap().to_string(), r[4].as_f64().unwrap()))
        .collect();
    assert!(
        rewards_by_gen["gen_2"] > rewards_by_gen["gen_1"]
            && rewards_by_gen["gen_1"] > rewards_by_gen["gen_0"],
        "expected monotonic reward improvement across generations: {rewards_by_gen:?}"
    );

    // Verify MINE DPO PAIRS
    let dpo_res = db.query("MINE DPO PAIRS MIN_MARGIN 0.3").expect("MINE DPO");
    assert!(!dpo_res.rows.is_empty(), "expected DPO preference pairs");
    for row in &dpo_res.rows {
        assert_eq!(row[0].as_str(), Some("grp_diverse"));
        assert!(row[5].as_f64().unwrap() >= 0.3);
    }

    // Verify MINE GRPO GROUPS isolates policy generations (never mixing gen_0 with gen_1/gen_2!)
    // and filters out zero-variance grp_zero_var while computing zero-mean advantages
    let grpo_res = db.query("MINE GRPO GROUPS MIN_STD 0.05").expect("MINE GRPO");
    assert_eq!(
        grpo_res.rows.len(),
        1,
        "only policy-consistent non-zero-variance gen_0 grp_diverse must be mined"
    );
    assert_eq!(grpo_res.rows[0][0].as_str(), Some("grp_diverse"));
    assert_eq!(grpo_res.rows[0][1].as_i64(), Some(2));

    let grpo_groups = db.mine_grpo_groups(0.05).unwrap();
    let adv_sum: f64 = grpo_groups[0].rollouts.iter().map(|r| r.advantage).sum();
    assert!(
        adv_sum.abs() < 1e-6,
        "GRPO normalized advantages must sum to 0, got {adv_sum}"
    );
    assert!(grpo_groups[0].rollouts[0].advantage > 0.0);
    assert!(grpo_groups[0].rollouts.last().unwrap().advantage < 0.0);

    // Verify clean SFT rejection sampling
    let sft_tids = db.mine_clean_sft_traces(0.75, true).unwrap();
    assert_eq!(sft_tids.len(), 2);
    for tid in &high_reward_tids {
        assert!(sft_tids.contains(tid));
    }

    // SQL tables `generations` & `rl_signals`
    assert_eq!(db.query("SELECT * FROM generations").unwrap().rows.len(), 3);
    assert_eq!(db.query("SELECT * FROM rl_signals").unwrap().rows.len(), 7);

    // =========================================================================
    // 2. BI-TEMPORAL SIX-TIER COGNITIVE AGENT MEMORY (TIME-TRAVEL RECALL AS OF)
    // =========================================================================
    let mem_v1 = MemoryRecord {
        memory_id: "mem_editor_v1".into(),
        tier: MemoryTier::Semantic,
        agent_name: "PersonalAssistant".into(),
        user_id: "alice".into(),
        conversation_id: "conv_1".into(),
        content: "User prefers Vim editor keybindings and dark monochrome theme".into(),
        edges: vec![MemoryEdge {
            subject: "alice".into(),
            predicate: "prefers_editor".into(),
            object: "Vim".into(),
        }],
        confidence: 0.92,
        salience: 0.85,
        valid_from_ns: 1_000_000,
        valid_until_ns: None,
        recorded_ns: 1_000_000,
        superseded_by: None,
        source_trace_id: Some(high_reward_tids[0]),
        source_span_id: None,
        tags: vec!["preferences".into()],
        attributes: BTreeMap::new(),
    };
    db.put_memory(mem_v1).unwrap();

    // At t = 2_000_000, Alice switches editors -> supersede without destroying history!
    let mem_v2 = MemoryRecord {
        memory_id: "mem_editor_v2".into(),
        tier: MemoryTier::Semantic,
        agent_name: "PersonalAssistant".into(),
        user_id: "alice".into(),
        conversation_id: "conv_2".into(),
        content: "User switched to Helix editor modal keybindings and solarized light theme".into(),
        edges: vec![MemoryEdge {
            subject: "alice".into(),
            predicate: "prefers_editor".into(),
            object: "Helix".into(),
        }],
        confidence: 0.98,
        salience: 0.95,
        valid_from_ns: 2_000_000,
        valid_until_ns: None,
        recorded_ns: 2_000_000,
        superseded_by: None,
        source_trace_id: Some(high_reward_tids[1]),
        source_span_id: None,
        tags: vec!["preferences".into()],
        attributes: BTreeMap::new(),
    };
    db.supersede_memory("mem_editor_v1", mem_v2).unwrap();

    // Time-travel recall at t = 1_500_000 -> MUST recall Vim (mem_editor_v1), NOT Helix!
    let past_recall = db
        .query("RECALL MEMORY 'editor keybindings theme' USER 'alice' AS OF 1500000 LIMIT 5")
        .expect("bi-temporal past recall");
    assert_eq!(past_recall.rows.len(), 1);
    assert_eq!(past_recall.rows[0][0].as_str(), Some("mem_editor_v1"));
    assert!(past_recall.rows[0][5].as_str().unwrap().contains("Vim"));

    // Current active recall (no AS OF) -> MUST recall Helix (mem_editor_v2), NOT superseded Vim!
    let curr_recall = db
        .query("RECALL MEMORY 'editor keybindings theme' USER 'alice' LIMIT 5")
        .expect("active recall");
    assert_eq!(curr_recall.rows.len(), 1);
    assert_eq!(curr_recall.rows[0][0].as_str(), Some("mem_editor_v2"));
    assert!(curr_recall.rows[0][5].as_str().unwrap().contains("Helix"));

    // Full audit table retains both versions
    let all_mem = db
        .query("SELECT memory_id, tier, active FROM memories WHERE user_id = 'alice'")
        .expect("select memories");
    assert_eq!(all_mem.rows.len(), 2);

    // =========================================================================
    // 3. EMBODIED ROBOTICS KINEMATICS / VLA / HIERARCHICAL PLANS / LEROBOT v3
    // =========================================================================
    let robo_tid = TraceId::new_random();
    for step in 0..5u32 {
        let mut blobs = BTreeMap::new();
        blobs.insert(
            "camera.rgb_front".into(),
            Hash256(trajectdb::crypto::blake3::hash(format!("frame_{step}").as_bytes())),
        );
        let frame = SensorFrame {
            frame_id: format!("frm_{step:03}"),
            embodiment_id: "unitree_g1_07".into(),
            episode_id: "ep_pick_cup_01".into(),
            trace_id: robo_tid,
            step_index: step,
            timestamp_ns: now + (step as u64) * 20_000_000, // 50 Hz
            control_hz: 50.0,
            joint_positions: vec![0.1 * step as f32, -0.2, 0.5, 1.1, 0.0, -0.4, 0.25],
            joint_velocities: vec![0.05; 7],
            joint_torques: vec![2.5; 7],
            ee_pose: [0.45, 0.12, 0.88, 0.0, 0.0, 0.0, 1.0],
            action_chunk: vec![0.02, -0.01, 0.03, 0.0, 0.0, 0.0, 1.0],
            modal_blob_refs: blobs,
            task_instruction: "Pick ceramic cup from table and place on tray".into(),
            vla_latency_ms: 14.5 + step as f64,
            safety_interlock_triggered: step == 3,
            battery_pct: 87.5 - step as f32 * 0.1,
            thermal_c: 42.0 + step as f32 * 0.5,
            reward: Some(if step == 4 { 1.0 } else { 0.1 }),
            is_terminal: step == 4,
            attributes: BTreeMap::new(),
            rls_stamp: None,
        };
        db.put_sensor_frame(frame).unwrap();
    }

    db.put_plan(PlanGraph {
        plan_id: "plan_cup_01".into(),
        trace_id: robo_tid,
        agent_name: "ManipulationPlanner".into(),
        version: 1,
        goal: "Place cup safely on tray".into(),
        steps: vec![
            PlanStep {
                node_id: "n1".into(),
                parent_id: None,
                description: "Approach cup handle".into(),
                status: "DONE".into(),
                predicted_outcome: "gripper aligned within 2mm".into(),
                actual_outcome: "gripper aligned within 1.5mm".into(),
                prediction_error: 0.05,
            },
            PlanStep {
                node_id: "n2".into(),
                parent_id: Some("n1".into()),
                description: "Close gripper with force limit 8N".into(),
                status: "REPLANNED".into(),
                predicted_outcome: "no slip".into(),
                actual_outcome: "minor slip -> interlock retry".into(),
                prediction_error: 0.35,
            },
        ],
        created_ns: now,
        rls_stamp: None,
    })
    .unwrap();

    // Export LeRobot v3 bundle
    let lerobot = db
        .query("EXPORT LEROBOT 'ep_pick_cup_01'")
        .expect("EXPORT LEROBOT");
    assert_eq!(lerobot.rows[0][1].as_str(), Some("lerobot_rlds_v3"));
    assert_eq!(lerobot.rows[0][2].as_i64(), Some(5));
    let detail = lerobot.extra_json.expect("lerobot bundle json");
    assert_eq!(detail.get("length").and_then(|v| v.as_i64()), Some(5));

    // Query robotics tables
    let interlock_frames = db
        .query("SELECT frame_id, embodiment_id, step_index FROM sensor_frames WHERE safety_interlock = true")
        .expect("select sensor_frames");
    assert_eq!(interlock_frames.rows.len(), 1);
    assert_eq!(interlock_frames.rows[0][0].as_str(), Some("frm_003"));

    let plans_res = db
        .query("SELECT plan_id, goal, mean_prediction_error FROM plans")
        .expect("select plans");
    assert_eq!(plans_res.rows.len(), 1);
    assert!((plans_res.rows[0][2].as_f64().unwrap() - 0.20).abs() < 1e-6);

    // =========================================================================
    // 4. DEEP BIT-ROT SCRUBBER (VERIFY INTEGRITY -> CLEAN, THEN INJECT 1-BIT ROT)
    // =========================================================================
    db.flush().unwrap();
    let scrub_ok = db.query("VERIFY INTEGRITY").expect("verify clean");
    assert_eq!(scrub_ok.rows[0][0], JsonValue::Bool(true), "expected healthy DB");
    assert_eq!(scrub_ok.rows[0][4].as_i64(), Some(0), "expected 0 corruptions");
    assert!(
        scrub_ok.rows[0][2].as_i64().unwrap() >= 1,
        "expected >=1 BLAKE3 chunks re-hashed"
    );

    // Find a Merkle `.pak` file and flip 1 bit inside a chunk payload!
    let merkle_dir = dir.join("chunks");
    let pak_path = fs::read_dir(&merkle_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|e| e.to_str()) == Some("pak"))
        .expect("expected at least one .pak file");

    {
        let mut f = OpenOptions::new().read(true).write(true).open(&pak_path).unwrap();
        let len = f.metadata().unwrap().len();
        assert!(len > 64);
        // Flip 1 bit near the middle of the packfile payload
        let target_pos = len / 2;
        f.seek(SeekFrom::Start(target_pos)).unwrap();
        let mut byte = [0u8; 1];
        f.read_exact(&mut byte).unwrap();
        byte[0] ^= 0x01;
        f.seek(SeekFrom::Start(target_pos)).unwrap();
        f.write_all(&byte).unwrap();
        f.sync_all().unwrap();
    }

    let scrub_rot = db.query("VERIFY INTEGRITY").expect("verify bit-rot");
    assert_eq!(
        scrub_rot.rows[0][0],
        JsonValue::Bool(false),
        "scrubber MUST detect 1-bit silent rot in .pak file!"
    );
    assert!(
        scrub_rot.rows[0][4].as_i64().unwrap() >= 1,
        "expected >=1 corruption reported"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}
