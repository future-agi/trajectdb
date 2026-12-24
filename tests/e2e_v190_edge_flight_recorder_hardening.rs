//! v1.9.0 Hardening Verification Suite (Edge, Flight-Data-Recorder, Edge Compaction & C-ABI)
//!
//! Adversarially verifies every single Hardening, 4 & 5 finding fixed across:
//! - `src/edge_flight_recorder.rs`
//! - `src/edge_compaction.rs` (hardening check, hardening check, hardening check, hardening-minor)
//! - `src/edge.rs`
//! - `src/edge_abi.rs`
//! - `src/codec/base64.rs`

use std::collections::BTreeMap;
use std::ffi::{CStr, c_char};
use std::ptr;

use trajectdb::codec::base64::{base64_decode_bounded, base64_encode, hex_encode};
use trajectdb::codec::json;
use trajectdb::crypto::crc32c::crc32c;
use trajectdb::edge::{EdgeSpan, ProllySyncTree, TrajectEdgeDb};
use trajectdb::edge_abi::{
    TrajectEdgeHandle, tdb_edge_compaction_analyze_json, tdb_edge_compaction_record_json,
    tdb_edge_compaction_rehydrate_json, tdb_edge_flight_ack_clip, tdb_edge_flight_deploy_policy_json,
    tdb_edge_flight_drain_clips_json, tdb_edge_flight_ingest_frame_json, tdb_edge_flight_nack_clip,
    traject_edge_close, traject_edge_exec_json, traject_edge_free_bytes, traject_edge_free_str,
    traject_edge_last_error, traject_edge_open,
};
use trajectdb::edge_compaction::{
    EDGE_COMPACTION_MAGIC, EDGE_COMPACTION_VERSION, EdgeCompactionLedger, EdgeCompactionRecord,
    EdgeRehydrateMode, MAX_ENTITIES_PER_MESSAGE, extract_entities_from_text,
};
use trajectdb::edge_flight_recorder::{
    EdgeFlightRecorder, EnqueueStatus, FlightRecorderConfig, FrameModality, FrozenClip,
    MAX_FRAME_METRICS, MAX_IDENTIFIER_BYTES, MIN_FLEET_SIGNING_KEY_BYTES, RecorderFrame,
    TriggerCondition, TriggerPolicy, TriggerRule, UploadQueue, decode_clip_bundle,
};

fn steer_rule(id: &str, priority: u8, cooldown_ms: i64, max_per_hour: u32) -> TriggerRule {
    TriggerRule {
        rule_id: id.to_string(),
        condition: TriggerCondition::HumanSteeringOverride { min_torque_nm: 3.0 },
        priority,
        pre_trigger_ms: 2_000,
        post_trigger_ms: 1_000,
        cooldown_ms,
        max_clips_per_hour: max_per_hour,
    }
}

unsafe fn exec_json_str(handle: *mut TrajectEdgeHandle, req: &str) -> Result<String, String> {
    let raw = unsafe { traject_edge_exec_json(handle, req.as_ptr() as *const c_char, req.len()) };
    if raw.is_null() {
        let err = unsafe { CStr::from_ptr(traject_edge_last_error()) }
            .to_string_lossy()
            .into_owned();
        return Err(err);
    }
    let out = unsafe { CStr::from_ptr(raw) }.to_string_lossy().into_owned();
    unsafe { traject_edge_free_str(raw) };
    Ok(out)
}

fn synthetic_clip(id_byte: u8, priority: u8, triggered_at_ms: i64, payload_len: usize) -> FrozenClip {
    let mut id = [0u8; 32];
    id[0] = id_byte;
    id[31] = priority;
    FrozenClip {
        clip_id: id,
        fleet_id: "fleet-rt".to_string(),
        vehicle_or_node_id: "vin-rt".to_string(),
        policy_id: "pol-rt".to_string(),
        policy_version: 1,
        primary_rule_id: format!("rule-{id_byte}"),
        trigger_rule_ids: vec![format!("rule-{id_byte}")],
        priority,
        triggered_at_ms,
        window_start_ms: triggered_at_ms - 1000,
        window_end_ms: triggered_at_ms + 1000,
        frame_count: 1,
        raw_payload_bytes: payload_len,
        encrypted: false,
        compressed: false,
        sealed_bytes: vec![id_byte; payload_len],
    }
}

/// OTA Policy Anti-Rollback (defeating policy-ID bounce), fleet_id binding in hash & HMAC,
/// and fail-closed rejection of weak/empty HMAC keys (< 16 bytes).
#[test]
fn test_01_policy_id_bounce_fleet_binding_and_weak_key_rejection() {
    let secret = b"fleet-signing-secret-key-32bytes";
    assert!(secret.len() >= MIN_FLEET_SIGNING_KEY_BYTES);

    // 1. Weak/empty HMAC keys (< 16 bytes) MUST fail closed in both sign() and verify_signature().
    let mut weak_pol =
        TriggerPolicy::new_for_fleet("pol-a", "fleet-alpha", 1, vec![steer_rule("r1", 0, 100, 60)])
            .unwrap();
    assert!(weak_pol.sign(b"").is_err(), "empty signing key must be rejected");
    assert!(
        weak_pol.sign(b"short-15-bytes!").is_err(),
        "15-byte signing key must be rejected"
    );
    weak_pol.sign(secret).unwrap();
    assert!(
        weak_pol.verify_signature(b"").is_err(),
        "verify_signature must reject empty key"
    );
    assert!(
        weak_pol.verify_signature(b"123456789012345").is_err(),
        "verify_signature must reject < 16-byte key"
    );
    weak_pol.verify_signature(secret).unwrap();

    // 2. fleet_id is cryptographically bound into policy_hash AND HMAC signature.
    let mut tampered_fleet = weak_pol.clone();
    tampered_fleet.fleet_id = "fleet-beta".to_string();
    assert!(
        tampered_fleet.verify_integrity().is_err(),
        "mutating fleet_id must break BLAKE3 policy_hash"
    );
    assert!(
        tampered_fleet.verify_signature(secret).is_err(),
        "mutating fleet_id must break HMAC signature"
    );

    // 3. Cross-fleet policy signed for fleet-beta MUST be rejected by fleet-alpha recorder.
    let cfg = FlightRecorderConfig {
        fleet_id: "fleet-alpha".to_string(),
        ..Default::default()
    };
    let mut rec = EdgeFlightRecorder::new(cfg).unwrap();

    let mut wrong_fleet_pol =
        TriggerPolicy::new_for_fleet("pol-a", "fleet-beta", 1, vec![steer_rule("r1", 0, 100, 60)])
            .unwrap();
    wrong_fleet_pol.sign(secret).unwrap();
    assert!(
        rec.deploy_signed_trigger_policy(wrong_fleet_pol, secret)
            .is_err(),
        "policy bound to another fleet_id must be rejected"
    );

    // 4. Policy-ID bounce anti-rollback defeat:
    //    pol-a v2 -> pol-b v1 -> pol-a v2 (REJECTED!) -> pol-a v1 (REJECTED!) -> pol-a v3 (ACCEPTED!).
    let mut pol_a_v2 =
        TriggerPolicy::new_for_fleet("pol-a", "fleet-alpha", 2, vec![steer_rule("r1", 0, 100, 60)])
            .unwrap();
    pol_a_v2.sign(secret).unwrap();
    rec.deploy_signed_trigger_policy(pol_a_v2.clone(), secret)
        .unwrap();

    let mut pol_b_v1 =
        TriggerPolicy::new_for_fleet("pol-b", "fleet-alpha", 1, vec![steer_rule("r2", 1, 100, 60)])
            .unwrap();
    pol_b_v1.sign(secret).unwrap();
    rec.deploy_signed_trigger_policy(pol_b_v1, secret).unwrap();

    assert!(
        rec.deploy_signed_trigger_policy(pol_a_v2, secret).is_err(),
        "bouncing back to pol-a v2 after switching to pol-b must be rejected"
    );
    let mut pol_a_v1 =
        TriggerPolicy::new_for_fleet("pol-a", "fleet-alpha", 1, vec![steer_rule("r1", 0, 100, 60)])
            .unwrap();
    pol_a_v1.sign(secret).unwrap();
    assert!(
        rec.deploy_signed_trigger_policy(pol_a_v1, secret).is_err(),
        "bouncing back to pol-a v1 after switching to pol-b must be rejected"
    );

    let mut pol_a_v3 =
        TriggerPolicy::new_for_fleet("pol-a", "fleet-alpha", 3, vec![steer_rule("r1", 0, 100, 60)])
            .unwrap();
    pol_a_v3.sign(secret).unwrap();
    let summary = rec.deploy_signed_trigger_policy(pol_a_v3, secret).unwrap();
    assert_eq!(summary.previous_version, Some(2));
    assert_eq!(summary.new_version, 3);
}

/// Metric count & key-length validation on ingest, oversized frame exclusion from
/// pending_clips, strict PendingClip byte/count caps with early force-finalization, and decodability.
#[test]
fn test_02_frame_metric_validation_oversized_exclusion_and_pending_caps() {
    let cfg = FlightRecorderConfig {
        max_ring_bytes: 4 * 1024,
        max_upload_queue_bytes: 8 * 1024,
        max_frozen_clips: 8,
        compress_clips: false,
        ..Default::default()
    };
    let mut rec = EdgeFlightRecorder::new(cfg).unwrap();

    let pol = TriggerPolicy::new(
        "pol-cap",
        1,
        vec![TriggerRule {
            rule_id: "p0-steer".into(),
            condition: TriggerCondition::HumanSteeringOverride { min_torque_nm: 3.0 },
            priority: 0,
            pre_trigger_ms: 5_000,
            post_trigger_ms: 10_000,
            cooldown_ms: 10,
            max_clips_per_hour: 100,
        }],
    )
    .unwrap();
    rec.deploy_trigger_policy(pol).unwrap();

    // 1. Reject metrics.len() > MAX_FRAME_METRICS upfront.
    let mut too_many_metrics = BTreeMap::new();
    for i in 0..=MAX_FRAME_METRICS {
        too_many_metrics.insert(format!("m{i}"), 1.0);
    }
    let bad_count_frame =
        RecorderFrame::new(1_000, FrameModality::CanBus, vec![1u8; 16]).with_metrics(too_many_metrics);
    assert!(
        rec.ingest_frame(bad_count_frame).is_err(),
        "frame with > MAX_FRAME_METRICS must be rejected"
    );

    // 2. Reject metric key length > MAX_IDENTIFIER_BYTES upfront.
    let bad_key_frame = RecorderFrame::new(1_000, FrameModality::CanBus, vec![1u8; 16])
        .with_metric("k".repeat(MAX_IDENTIFIER_BYTES + 1), 1.0);
    assert!(
        rec.ingest_frame(bad_key_frame).is_err(),
        "frame with metric key > MAX_IDENTIFIER_BYTES must be rejected"
    );

    // 3. Arm a pending clip with a normal trigger frame.
    let trig = RecorderFrame::new(2_000, FrameModality::CanBus, vec![0xAA; 256])
        .with_metric("steering_torque_nm", 6.0);
    let evs = rec.ingest_frame(trig).unwrap();
    assert_eq!(evs.len(), 1);
    assert_eq!(rec.pending_clip_count(), 1);

    // 4. Ingest an OVERSIZED frame (> max_ring_bytes = 4 KiB) during the post-trigger window.
    //    It MUST be counted as dropped_oversized AND NEVER appended into pending_clips!
    let huge = RecorderFrame::new(2_500, FrameModality::Camera(0), vec![0xEE; 6 * 1024]);
    rec.ingest_frame(huge).unwrap();
    assert_eq!(rec.stats().frames_dropped_oversized, 1);

    // 5. Flood post-trigger frames exceeding max_upload_queue_bytes (8 KiB) -> pending clip MUST
    //    force-finalize early before exceeding budget instead of growing unboundedly!
    for i in 0..12 {
        let f = RecorderFrame::new(3_000 + i * 50, FrameModality::Camera(0), vec![0x55; 1024]);
        rec.ingest_frame(f).unwrap();
    }
    let _ = rec.flush_pending_clips().unwrap();
    assert_eq!(rec.stats().seal_errors, 0);

    // Every frozen clip MUST decode cleanly and MUST NOT contain the oversized 6 KiB payload!
    let batch = rec.upload_queue_mut().drain_upload_batch(1024 * 1024);
    assert!(!batch.is_empty(), "force-finalized/flushed clip must be in queue");
    for clip in &batch {
        let decoded = decode_clip_bundle(
            &clip.sealed_bytes,
            &clip.fleet_id,
            &clip.vehicle_or_node_id,
            None,
        )
        .unwrap();
        assert!(
            decoded.frames.iter().all(|f| f.payload.len() <= 4 * 1024),
            "oversized frame must NEVER be captured into a sealed clip"
        );
    }
}

/// Out-of-order jitter cannot bypass cooldown (`abs_diff`), `.retain` handles out-of-order
/// hourly rate limits & ring duration eviction, and `VoiceBargeInBurst` window/queue bounds hold.
#[test]
fn test_03_out_of_order_cooldown_rate_limit_and_barge_in_bounds() {
    // 1. VoiceBargeInBurst window_ms > 3_600_000 MUST be rejected.
    let bad_barge = TriggerPolicy::new(
        "pol-bad-barge",
        1,
        vec![TriggerRule {
            rule_id: "barge".into(),
            condition: TriggerCondition::VoiceBargeInBurst {
                count_in_window: 2,
                window_ms: 3_600_001,
            },
            priority: 1,
            pre_trigger_ms: 1000,
            post_trigger_ms: 1000,
            cooldown_ms: 500,
            max_clips_per_hour: 10,
        }],
    );
    assert!(bad_barge.is_err(), "window_ms > 3_600_000 must be rejected");

    // 2. Out-of-order jitter timestamps MUST NOT bypass cooldown!
    let cfg = FlightRecorderConfig {
        max_ring_duration_ms: 5_000,
        ..Default::default()
    };
    let mut rec = EdgeFlightRecorder::new(cfg).unwrap();
    let pol = TriggerPolicy::new(
        "pol-ooo",
        1,
        vec![
            steer_rule("steer-cool", 0, 1_000, 2),
            TriggerRule {
                rule_id: "voice-burst".into(),
                condition: TriggerCondition::VoiceBargeInBurst {
                    count_in_window: 3,
                    window_ms: 5_000,
                },
                priority: 1,
                pre_trigger_ms: 1000,
                post_trigger_ms: 1000,
                cooldown_ms: 1_000,
                max_clips_per_hour: 10,
            },
        ],
    )
    .unwrap();
    rec.deploy_trigger_policy(pol).unwrap();

    // First fire at t=10_000 succeeds.
    let e1 = rec
        .ingest_frame(
            RecorderFrame::new(10_000, FrameModality::CanBus, vec![1; 16])
                .with_metric("steering_torque_nm", 5.0),
        )
        .unwrap();
    assert_eq!(e1.len(), 1);

    // Out-of-order jitter at t=9_999 (abs_diff = 1 < cooldown 1000) MUST be suppressed!
    let e2 = rec
        .ingest_frame(
            RecorderFrame::new(9_999, FrameModality::CanBus, vec![2; 16])
                .with_metric("steering_torque_nm", 5.0),
        )
        .unwrap();
    assert!(e2.is_empty(), "out-of-order jitter must NOT bypass cooldown");
    assert_eq!(rec.stats().triggers_suppressed_cooldown, 1);

    // Second fire at t=11_500 succeeds (hits hourly cap of 2).
    let e3 = rec
        .ingest_frame(
            RecorderFrame::new(11_500, FrameModality::CanBus, vec![3; 16])
                .with_metric("steering_torque_nm", 5.0),
        )
        .unwrap();
    assert_eq!(e3.len(), 1);

    // Third attempt at t=13_000 suppressed by hourly rate limit (max 2/hr).
    let e4 = rec
        .ingest_frame(
            RecorderFrame::new(13_000, FrameModality::CanBus, vec![4; 16])
                .with_metric("steering_torque_nm", 5.0),
        )
        .unwrap();
    assert!(e4.is_empty(), "3rd trigger within 1 hour must be rate-limited");
    assert_eq!(rec.stats().triggers_suppressed_rate_limit, 1);

    // Out-of-order stale frame in ring gets properly expired by `.retain` when advancing time.
    rec.ingest_frame(RecorderFrame::new(12_000, FrameModality::Imu, vec![5; 16]))
        .unwrap();
    rec.ingest_frame(RecorderFrame::new(10_500, FrameModality::Imu, vec![6; 16]))
        .unwrap();
    rec.ingest_frame(RecorderFrame::new(20_000, FrameModality::Imu, vec![7; 16]))
        .unwrap();
    assert!(
        rec.ring_duration_ms() <= 5_000,
        "out-of-order ring expiry must enforce max_ring_duration_ms, got {}",
        rec.ring_duration_ms()
    );

    // Out-of-order barge-in timestamps still evaluate cleanly via `.retain`.
    rec.ingest_frame(
        RecorderFrame::new(30_000, FrameModality::VoiceTurn, vec![])
            .with_metric("barge_in", 1.0),
    )
    .unwrap();
    rec.ingest_frame(
        RecorderFrame::new(29_500, FrameModality::VoiceTurn, vec![])
            .with_metric("barge_in", 1.0),
    )
    .unwrap();
    let burst = rec
        .ingest_frame(
            RecorderFrame::new(31_000, FrameModality::VoiceTurn, vec![])
                .with_metric("barge_in", 1.0),
        )
        .unwrap();
    assert_eq!(burst.len(), 1);
    assert_eq!(burst[0].rule_id, "voice-burst");
}

/// UploadQueue prevents head-of-line starvation when a single P0 clip exceeds the entire
/// tick budget while preserving priority blocking when P0 fits in a full tick; in_flight_ids is
/// bounded and reclaim_in_flight re-enqueues drained clips.
#[test]
fn test_04_upload_queue_no_starvation_and_bounded_in_flight() {
    let mut q = UploadQueue::new(16, 100_000).unwrap();
    let huge_p0 = synthetic_clip(1, 0, 2_000, 10_000);
    let fit_p1 = synthetic_clip(2, 1, 1_900, 1_000);
    let fit_p3 = synthetic_clip(3, 3, 1_800, 500);
    q.enqueue(huge_p0.clone());
    q.enqueue(fit_p1.clone());
    q.enqueue(fit_p3.clone());

    // Tick budget = 1_200 B: huge_p0 (10_000 B) > ENTIRE 1_200 B tick budget -> MUST skip huge_p0
    // so fit_p1 (1_000 B) drains instead of permanently starving P1..P255!
    // Meanwhile fit_p3 (500 B) fits in full 1_200 B budget, just not remaining 200 B.
    let batch1 = q.drain_upload_batch(1_200);
    assert_eq!(batch1.len(), 1);
    assert_eq!(batch1[0].clip_id, fit_p1.clip_id);

    // Reclaim fit_p1 from in-flight cache (LTE dropout retry) -> back in queue!
    let reclaimed = q.reclaim_in_flight(fit_p1.clip_id);
    assert!(matches!(reclaimed, Some(EnqueueStatus::Enqueued { .. })));

    // Priority blocking MUST still hold when two clips fit in full tick:
    // Queue now has huge_p0 (10_000), fit_p1 (1_000), fit_p3 (500).
    // Add another P1 (1_000 B). With 1_600 B budget: huge_p0 skipped (>1600), 1st P1 drains (rem 600),
    // 2nd P1 (1000 <= 1600 but > 600) BLOCKS P3 (500 B)!
    let fit_p1_b = synthetic_clip(4, 1, 2_100, 1_000);
    q.enqueue(fit_p1_b.clone());
    let batch2 = q.drain_upload_batch(1_600);
    assert_eq!(batch2.len(), 1);
    assert_eq!(batch2[0].clip_id, fit_p1_b.clip_id);
    assert_eq!(
        q.len(),
        3,
        "2nd P1 fitting in full tick must block lower-priority P3"
    );

    // Never discard unacknowledged P0s to make space. The combined
    // pending + in-flight count stays bounded even if the uploader stalls.
    let mut big_q = UploadQueue::new(1024, 1024 * 1024).unwrap();
    for i in 0u32..66_000 {
        let mut id = [0u8; 32];
        id[0..4].copy_from_slice(&i.to_le_bytes());
        let mut c = synthetic_clip(0, 0, i as i64, 8);
        c.clip_id = id;
        let status = big_q.enqueue(c);
        if i < 1024 {
            assert_eq!(status, EnqueueStatus::Enqueued { evicted: 0 });
            assert_eq!(big_q.drain_upload_batch(1024).len(), 1);
        } else {
            assert_eq!(status, EnqueueStatus::DroppedLowPriority);
        }
    }
    assert_eq!(big_q.in_flight_count(), 1024);
    let oldest = [0u8; 32];
    assert!(big_q.is_in_flight(&oldest));
    assert_eq!(big_q.reclaim_in_flight(oldest), Some(EnqueueStatus::Enqueued { evicted: 0 }));
    assert_eq!(big_q.drain_upload_batch(1024)[0].clip_id, oldest);
    assert!(big_q.ack_uploaded(oldest));
    assert_eq!(big_q.in_flight_count(), 1023);
}

/// Rejected rollback or invalid config in deploy_flight_trigger_policy_json MUST NOT wipe
/// ring/pending/queue/config, and valid hot-deploy with config overrides uses in-place update_config.
#[test]
fn test_05_rejected_rollback_and_hot_deploy_preserve_ring_clips_and_queue() {
    let mut db = TrajectEdgeDb::new();
    let pol_v2 = r#"{
        "policy_id":"fleet-p",
        "version":2,
        "fleet_id":"fleet-x",
        "vehicle_or_node_id":"vin-1",
        "max_ring_bytes":131072,
        "max_ring_duration_ms":20000,
        "rules":[{"rule_id":"r0","priority":0,"pre_trigger_ms":2000,"post_trigger_ms":500,"cooldown_ms":100,"max_clips_per_hour":60,"condition":{"type":"human_steering_override","min_torque_nm":4.0}}]
    }"#;
    db.deploy_flight_trigger_policy_json(pol_v2).unwrap();

    // Buffer pre-trigger frames, fire a clip, finalize 1 clip in upload queue, and arm a 2nd clip.
    db.flight_ingest_frame_json(
        r#"{"timestamp_ms":1000,"modality":"camera:0","payload_text":"frame-pre","metrics":{"steering_torque_nm":0.2}}"#,
    )
    .unwrap();
    db.flight_ingest_frame_json(
        r#"{"timestamp_ms":1500,"modality":"can_bus","payload_text":"frame-trig-1","metrics":{"steering_torque_nm":6.5}}"#,
    )
    .unwrap();
    db.flight_ingest_frame_json(
        r#"{"timestamp_ms":2500,"modality":"camera:0","payload_text":"frame-close-1","metrics":{"steering_torque_nm":0.1}}"#,
    )
    .unwrap();
    db.flight_ingest_frame_json(
        r#"{"timestamp_ms":3000,"modality":"can_bus","payload_text":"frame-trig-2","metrics":{"steering_torque_nm":7.0}}"#,
    )
    .unwrap();

    let before = db.flight_recorder().stats();
    assert_eq!(before.ring_frames_current, 4);
    assert_eq!(before.upload_queue_clips, 1);
    assert_eq!(before.pending_clips_current, 1);

    // 1. Rejected rollback WITH aggressive config overrides must NOT mutate config or wipe state!
    let bad_rollback = r#"{
        "policy_id":"fleet-p",
        "version":1,
        "fleet_id":"fleet-x",
        "max_ring_bytes":16384,
        "rules":[{"rule_id":"r0","priority":0,"pre_trigger_ms":2000,"post_trigger_ms":500,"cooldown_ms":100,"max_clips_per_hour":60,"condition":{"type":"human_steering_override","min_torque_nm":4.0}}]
    }"#;
    assert!(db.deploy_flight_trigger_policy_json(bad_rollback).is_err());
    let after_fail = db.flight_recorder().stats();
    assert_eq!(after_fail.ring_frames_current, 4);
    assert_eq!(after_fail.upload_queue_clips, 1);
    assert_eq!(after_fail.pending_clips_current, 1);
    assert_eq!(db.flight_recorder().config().max_ring_bytes, 131_072);

    // 2. Valid hot-deploy upgrade (v3) WITH config overrides uses update_config in-place ->
    //    ring, pending clip, upload queue, and high-water marks ALL preserved!
    let valid_v3 = r#"{
        "policy_id":"fleet-p",
        "version":3,
        "fleet_id":"fleet-x",
        "max_ring_bytes":65536,
        "rules":[{"rule_id":"r0","priority":0,"pre_trigger_ms":2000,"post_trigger_ms":500,"cooldown_ms":100,"max_clips_per_hour":60,"condition":{"type":"human_steering_override","min_torque_nm":4.0}}]
    }"#;
    db.deploy_flight_trigger_policy_json(valid_v3).unwrap();
    let after_ok = db.flight_recorder().stats();
    assert_eq!(after_ok.ring_frames_current, 4);
    assert_eq!(after_ok.upload_queue_clips, 1);
    assert_eq!(after_ok.pending_clips_current, 1);
    assert_eq!(db.flight_recorder().config().max_ring_bytes, 65_536);
}

/// Per-turn tenant ownership blocks cross-tenant turn attachment in append_turn,
/// record_trace_head, record_compaction, rehydrate, entity_recall, and binary roundtrip/merge.
#[test]
fn test_06_cross_tenant_turn_ownership_isolation() {
    let mut ledger = EdgeCompactionLedger::new();
    let a_t0 = ledger
        .append_turn(
            "trace-alice",
            "tenant-alice",
            None,
            "user",
            "SECRET_ALICE_API_KEY_9991 in src/vault.rs",
            None,
        )
        .unwrap();
    let a_t1 = ledger
        .append_turn(
            "trace-alice",
            "tenant-alice",
            Some(a_t0),
            "assistant",
            "Acknowledged src/vault.rs",
            None,
        )
        .unwrap();

    // Mallory creates her own turn in her own trace.
    let m_sum = ledger
        .append_turn("trace-mallory", "tenant-mallory", None, "system", "Summary", None)
        .unwrap();

    // 1. Mallory CANNOT attach Alice's turn as parent_hash!
    assert!(
        ledger
            .append_turn("trace-mallory", "tenant-mallory", Some(a_t0), "user", "hijack", None)
            .is_err(),
        "cross-tenant parent_hash attachment must fail closed"
    );

    // 2. Mallory CANNOT set her trace_head to Alice's turn!
    assert!(
        ledger
            .record_trace_head("trace-mallory", "tenant-mallory", a_t1)
            .is_err(),
        "cross-tenant record_trace_head must fail closed"
    );

    // 3. Mallory CANNOT attach Alice's turn hashes into a compaction edge to exfiltrate them!
    let malicious_edge = EdgeCompactionRecord::new(
        "trace-mallory",
        "tenant-mallory",
        1,
        a_t1,
        vec![a_t0, a_t1],
        m_sum,
        None,
        100,
        10,
        1,
        "sliding_summary",
        BTreeMap::new(),
    );
    assert!(
        ledger.record_compaction(malicious_edge).is_err(),
        "cross-tenant compacted_turn_hashes exfiltration must fail closed"
    );

    // 4. Legitimate identical content appended by BOTH Alice and Mallory stays isolated & works!
    let shared_a = ledger
        .append_turn("trace-alice", "tenant-alice", None, "system", "Shared prompt", None)
        .unwrap();
    let shared_m = ledger
        .append_turn("trace-mallory", "tenant-mallory", None, "system", "Shared prompt", None)
        .unwrap();
    assert_eq!(shared_a, shared_m);

    // Binary TECL v2 roundtrip preserves per-turn tenant isolation!
    let encoded = ledger.encode_binary().unwrap();
    let mut decoded = EdgeCompactionLedger::decode_binary(&encoded).unwrap();
    assert!(
        decoded
            .record_trace_head("trace-mallory", "tenant-mallory", a_t0)
            .is_err(),
        "decoded TECL v2 ledger must preserve per-turn tenant isolation"
    );
    assert!(
        decoded
            .rehydrate("trace-alice", "tenant-mallory", EdgeRehydrateMode::FullLossless)
            .is_err(),
        "cross-tenant rehydrate must fail closed"
    );
}

/// Diamond-DAG compaction edges referencing an already-compacted turn hash are rejected,
/// preventing exponential DAG blowup; MAX_REHYDRATED_TURNS guard is enforced.
#[test]
fn test_07_diamond_dag_rejection_and_expansion_cap() {
    let mut ledger = EdgeCompactionLedger::new();
    let t0 = ledger.append_turn("tr-dia", "t1", None, "user", "turn 0", None).unwrap();
    let t1 = ledger.append_turn("tr-dia", "t1", Some(t0), "assistant", "turn 1", None).unwrap();
    let t2 = ledger.append_turn("tr-dia", "t1", Some(t1), "user", "turn 2", None).unwrap();
    let s1 = ledger.append_turn("tr-dia", "t1", None, "system", "summary 1", None).unwrap();
    let s2 = ledger.append_turn("tr-dia", "t1", None, "system", "summary 2", None).unwrap();

    let e1 = EdgeCompactionRecord::new(
        "tr-dia",
        "t1",
        1,
        t1,
        vec![t0, t1],
        s1,
        None,
        50,
        10,
        100,
        "summary",
        BTreeMap::new(),
    );
    ledger.record_compaction(e1).unwrap();

    // Diamond edge reusing `t1` (already compacted by e1) MUST be rejected!
    let diamond = EdgeCompactionRecord::new(
        "tr-dia",
        "t1",
        2,
        t2,
        vec![t1, t2],
        s2,
        None,
        50,
        10,
        200,
        "summary",
        BTreeMap::new(),
    );
    assert!(
        ledger.record_compaction(diamond).is_err(),
        "diamond-DAG edge compacting an already-compacted turn hash must be rejected"
    );

    // Valid nested edge compacting `[s1, t2]` succeeds!
    let nested = EdgeCompactionRecord::new(
        "tr-dia",
        "t1",
        2,
        t2,
        vec![s1, t2],
        s2,
        None,
        50,
        10,
        200,
        "summary",
        BTreeMap::new(),
    );
    ledger.record_compaction(nested).unwrap();
    ledger.record_trace_head("tr-dia", "t1", s2).unwrap();
    let full = ledger
        .rehydrate("tr-dia", "t1", EdgeRehydrateMode::FullLossless)
        .unwrap();
    assert_eq!(full.turns.len(), 3);
}

/// [hardening check & hardening-minor] Extracted entities per message capped at MAX_ENTITIES_PER_MESSAGE (1024),
/// and TECL binary decode rejects empty trace_id/owner and zero/unowned trace_heads.
#[test]
fn test_08_entity_extraction_cap_and_strict_tecl_binary_decode() {
    // 1. Entity extraction spam cap (5,000 unique error codes / paths -> capped at <= 1024).
    let mut spam = String::new();
    for i in 0..5_000 {
        spam.push_str(&format!("src/mod_{i}.rs ERR_CODE_{i} https://host{i}.example.com/p "));
    }
    let extracted = extract_entities_from_text(&spam, &[]);
    assert!(
        extracted.len() <= MAX_ENTITIES_PER_MESSAGE,
        "extracted entities {} must be <= MAX_ENTITIES_PER_MESSAGE ({})",
        extracted.len(),
        MAX_ENTITIES_PER_MESSAGE
    );
    assert_eq!(extracted.len(), MAX_ENTITIES_PER_MESSAGE);

    // Helper to craft a raw TECL v1 payload with custom trace_owners / trace_heads & valid CRC32C.
    let craft_tecl = |owners: &[(&str, &str)], heads: &[(&str, [u8; 32])]| -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&EDGE_COMPACTION_MAGIC);
        buf.push(EDGE_COMPACTION_VERSION);
        buf.extend_from_slice(&0u32.to_le_bytes()); // turns
        buf.extend_from_slice(&0u32.to_le_bytes()); // edges
        buf.extend_from_slice(&(owners.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(heads.len() as u32).to_le_bytes());
        for (tid, own) in owners {
            buf.extend_from_slice(&(tid.len() as u32).to_le_bytes());
            buf.extend_from_slice(tid.as_bytes());
            buf.extend_from_slice(&(own.len() as u32).to_le_bytes());
            buf.extend_from_slice(own.as_bytes());
        }
        for (tid, h) in heads {
            buf.extend_from_slice(&(tid.len() as u32).to_le_bytes());
            buf.extend_from_slice(tid.as_bytes());
            buf.extend_from_slice(h);
        }
        let crc = crc32c(&buf);
        buf.extend_from_slice(&crc.to_le_bytes());
        buf
    };

    // 2. Empty trace_id or owner in trace_owners rejected.
    assert!(EdgeCompactionLedger::decode_binary(&craft_tecl(&[("", "t1")], &[])).is_err());
    assert!(EdgeCompactionLedger::decode_binary(&craft_tecl(&[("tr1", "   ")], &[])).is_err());

    // 3. Zero hash in trace_heads rejected.
    assert!(
        EdgeCompactionLedger::decode_binary(&craft_tecl(&[("tr1", "t1")], &[("tr1", [0u8; 32])]))
            .is_err()
    );

    // 4. Unowned trace_id in trace_heads rejected.
    assert!(
        EdgeCompactionLedger::decode_binary(&craft_tecl(&[], &[("orphan", [7u8; 32])])).is_err()
    );
}

/// ProllySyncTree::from_entries preserves first-seen key order before deduplication so
/// duplicate `span_id`s converge in 1 round with identical root hashes (zero infinite divergence!).
#[test]
fn test_09_duplicate_span_id_prolly_tree_convergence() {
    // Direct unit check on ProllySyncTree::from_entries with duplicate keys.
    let h_first = [0x11u8; 32];
    let h_second = [0x22u8; 32];
    let t_dup = ProllySyncTree::from_entries(vec![
        ("span:z".into(), [0x99; 32]),
        ("span:dup".into(), h_first),
        ("span:a".into(), [0x01; 32]),
        ("span:dup".into(), h_second),
    ]);
    let t_clean = ProllySyncTree::from_entries(vec![
        ("span:a".into(), [0x01; 32]),
        ("span:dup".into(), h_first),
        ("span:z".into(), [0x99; 32]),
    ]);
    assert_eq!(
        t_dup.root_hash(),
        t_clean.root_hash(),
        "ProllySyncTree::from_entries must preserve first-seen value for duplicate keys"
    );

    // End-to-end two-peer sync with duplicate span_id on Peer A -> Peer B converges in 1 round!
    let mut a = TrajectEdgeDb::new();
    let mut b = TrajectEdgeDb::new();
    a.ingest_span(EdgeSpan {
        span_id: "sp-dup".into(),
        trace_id: "tr-1".into(),
        name: "first".into(),
        output_text: Some("first-payload".into()),
        timestamp_ms: 100,
        ..Default::default()
    })
    .unwrap();
    a.ingest_span(EdgeSpan {
        span_id: "sp-dup".into(),
        trace_id: "tr-1".into(),
        name: "second".into(),
        output_text: Some("second-payload".into()),
        timestamp_ms: 200,
        ..Default::default()
    })
    .unwrap();

    let diff = TrajectEdgeDb::prolly_reconcile_diff(&a.prolly_sync_tree(), &b.prolly_sync_tree());
    assert!(diff.missing_on_remote.iter().any(|k| k == "span:sp-dup"));
    let delta = a.build_sync_delta_for_keys(&diff.missing_on_remote);
    b.apply_sync_delta(&delta).unwrap();
    let after = TrajectEdgeDb::prolly_reconcile_diff(&a.prolly_sync_tree(), &b.prolly_sync_tree());
    assert_eq!(after.rounds, 1, "duplicate span_id peers must converge in 1 round");
    assert!(after.missing_on_remote.is_empty());
    assert!(after.missing_on_local.is_empty());
    assert_eq!(
        a.prolly_sync_summary().root_hash,
        b.prolly_sync_summary().root_hash,
        "peer B synced from peer A with duplicate span_id must converge to identical Prolly root"
    );
}

/// C-ABI rejects aliased/overlapping out_ptr & out_len and input/output
/// overlap without clobbering input buffers; tdb_edge_compaction_analyze_json validates bounds;
/// tdb_edge_flight_nack_clip re-enqueues drained clips for LTE retry.
#[test]
fn test_10_c_abi_pointer_overlap_nack_and_analyze_bounds() {
    let h = traject_edge_open();
    assert!(!h.is_null());

    // 1. Aliased out_ptr == out_len MUST fail closed without writing!
    let req = r#"{"kind":"turn","trace_id":"t-abi","tenant_id":"ten","role":"user","content":"hello"}"#;
    let mut slot: [usize; 4] = [0x1111, 0x2222, 0x3333, 0x4444];
    let rc_alias = unsafe {
        tdb_edge_compaction_record_json(
            h,
            req.as_ptr() as *const c_char,
            req.len(),
            slot.as_mut_ptr() as *mut *mut u8,
            slot.as_mut_ptr(),
        )
    };
    assert_eq!(rc_alias, -1, "aliased out_ptr == out_len must be rejected");
    assert_eq!(slot[0], 0x1111, "rejected aliased call must not clobber slot");

    // 2. Partially overlapping out_ptr / out_len (offset by 1 byte) MUST fail closed!
    let mut raw_buf = [0xABu8; 64];
    let rc_partial = unsafe {
        tdb_edge_compaction_record_json(
            h,
            req.as_ptr() as *const c_char,
            req.len(),
            raw_buf.as_mut_ptr() as *mut *mut u8,
            raw_buf.as_mut_ptr().add(1) as *mut usize,
        )
    };
    assert_eq!(rc_partial, -1, "partially overlapping out_ptr/out_len must be rejected");

    // 3. Input overlapping out_ptr MUST fail closed WITHOUT zeroing the input bytes!
    let mut overlap_buf = req.as_bytes().to_vec();
    overlap_buf.resize(overlap_buf.len() + 32, 0);
    let snapshot_before = overlap_buf.clone();
    let mut len_slot: usize = 0;
    let rc_in_ov = unsafe {
        tdb_edge_compaction_record_json(
            h,
            overlap_buf.as_ptr() as *const c_char,
            req.len(),
            overlap_buf.as_mut_ptr() as *mut *mut u8,
            &mut len_slot,
        )
    };
    assert_eq!(rc_in_ov, -1, "input overlapping out_ptr must be rejected");
    assert_eq!(overlap_buf, snapshot_before, "rejected overlap must not clobber input");

    // 4. tdb_edge_compaction_analyze_json rejects null, empty, whitespace, and > 65_536 trace_id.
    let mut out_p: *mut u8 = ptr::null_mut();
    let mut out_l: usize = 0;
    assert_eq!(
        unsafe { tdb_edge_compaction_analyze_json(h, ptr::null(), 0, &mut out_p, &mut out_l) },
        -1
    );
    let empty_s = "";
    assert_eq!(
        unsafe {
            tdb_edge_compaction_analyze_json(
                h,
                empty_s.as_ptr() as *const c_char,
                0,
                &mut out_p,
                &mut out_l,
            )
        },
        -1
    );
    let ws = "   ";
    assert_eq!(
        unsafe {
            tdb_edge_compaction_analyze_json(
                h,
                ws.as_ptr() as *const c_char,
                ws.len(),
                &mut out_p,
                &mut out_l,
            )
        },
        -1
    );
    let huge_tid = "t".repeat(65_537);
    assert_eq!(
        unsafe {
            tdb_edge_compaction_analyze_json(
                h,
                huge_tid.as_ptr() as *const c_char,
                huge_tid.len(),
                &mut out_p,
                &mut out_l,
            )
        },
        -1
    );

    // 5. tdb_edge_flight_nack_clip re-enqueues drained clip across C-ABI boundary!
    let pol = r#"{"policy_id":"cabi-nack","version":1,"fleet_id":"f","vehicle_or_node_id":"v","rules":[{"rule_id":"r0","priority":0,"pre_trigger_ms":500,"post_trigger_ms":100,"cooldown_ms":10,"max_clips_per_hour":60,"condition":{"type":"human_steering_override","min_torque_nm":3.0}}]}"#;
    assert_eq!(
        unsafe { tdb_edge_flight_deploy_policy_json(h, pol.as_ptr() as *const c_char, pol.len()) },
        0
    );
    let f1 = r#"{"timestamp_ms":1000,"modality":"can_bus","payload_text":"p0-frame","metrics":{"steering_torque_nm":6.0}}"#;
    let f2 = r#"{"timestamp_ms":2000,"modality":"can_bus","payload_text":"close","metrics":{"steering_torque_nm":0.1}}"#;
    for f in [f1, f2] {
        let mut p: *mut u8 = ptr::null_mut();
        let mut l: usize = 0;
        assert_eq!(
            unsafe {
                tdb_edge_flight_ingest_frame_json(h, f.as_ptr() as *const c_char, f.len(), &mut p, &mut l)
            },
            0
        );
        unsafe { traject_edge_free_bytes(p, l) };
    }

    // Drain clip, NACK it, drain again -> same clip_id returned, then ACK it!
    let mut dp: *mut u8 = ptr::null_mut();
    let mut dl: usize = 0;
    assert_eq!(
        unsafe { tdb_edge_flight_drain_clips_json(h, 1024 * 1024, &mut dp, &mut dl) },
        0
    );
    let batch_str = unsafe { std::str::from_utf8(std::slice::from_raw_parts(dp, dl)) }
        .unwrap()
        .to_string();
    unsafe { traject_edge_free_bytes(dp, dl) };
    let bv = json::parse(&batch_str).unwrap();
    let clip_id = bv
        .get("clips")
        .and_then(|v| v.as_array())
        .unwrap()[0]
        .get("clip_id")
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();

    assert_eq!(
        unsafe { tdb_edge_flight_nack_clip(h, clip_id.as_ptr() as *const c_char, clip_id.len()) },
        1,
        "tdb_edge_flight_nack_clip must re-enqueue drained in-flight clip"
    );
    let mut dp2: *mut u8 = ptr::null_mut();
    let mut dl2: usize = 0;
    assert_eq!(
        unsafe { tdb_edge_flight_drain_clips_json(h, 1024 * 1024, &mut dp2, &mut dl2) },
        0
    );
    let batch2_str = unsafe { std::str::from_utf8(std::slice::from_raw_parts(dp2, dl2)) }
        .unwrap()
        .to_string();
    unsafe { traject_edge_free_bytes(dp2, dl2) };
    let bv2 = json::parse(&batch2_str).unwrap();
    assert_eq!(
        bv2.get("clips").and_then(|v| v.as_array()).unwrap()[0]
            .get("clip_id")
            .and_then(|v| v.as_str()),
        Some(clip_id.as_str())
    );
    assert_eq!(
        unsafe { tdb_edge_flight_ack_clip(h, clip_id.as_ptr() as *const c_char, clip_id.len()) },
        1
    );

    // Rehydrate overlap check too!
    let tid = "t-abi";
    let mode = "full_lossless";
    assert_eq!(
        unsafe {
            tdb_edge_compaction_rehydrate_json(
                h,
                tid.as_ptr() as *const c_char,
                tid.len(),
                mode.as_ptr() as *const c_char,
                mode.len(),
                slot.as_mut_ptr() as *mut *mut u8,
                slot.as_mut_ptr(),
            )
        },
        -1
    );

    unsafe { traject_edge_close(h) };
}

/// .tedge snapshot rejects trailing garbage bytes inside decompressed payload, preserves
/// compaction ledger when only trace_owners/turns exist, and encrypted TEDE roundtrips with zero leak.
#[test]
fn test_11_snapshot_trailing_bytes_owners_only_and_encrypted_zeroize() {
    let mut db = TrajectEdgeDb::new();
    let canary = "SECRET_COMPACTION_CANARY_RT5_6";
    let t0 = db
        .record_compaction_turn("tr-snap", "ten-a", None, "user", canary, None)
        .unwrap();

    // 1. Plaintext snapshot roundtrip preserves turn + trace_owners.
    let snap = db.to_bytes().unwrap();
    let reloaded = TrajectEdgeDb::from_bytes(&snap).unwrap();
    assert_eq!(reloaded.compaction_ledger().turn_count(), 1);
    assert_eq!(
        reloaded.compaction_ledger().trace_owners().get("tr-snap").map(String::as_str),
        Some("ten-a")
    );
    assert_eq!(reloaded.compaction_ledger().get_turn(&t0).unwrap().content, canary);

    // 2. Trailing unexpected garbage bytes inside .tedge decompressed payload MUST be rejected!
    let raw_len = u32::from_le_bytes(snap[6..10].try_into().unwrap()) as usize;
    let mut raw = trajectdb::codec::lz4::decompress_bounded(&snap[14..], raw_len).unwrap();
    raw.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    let comp_bad = trajectdb::codec::lz4::compress(&raw);
    let crc_bad = crc32c(&comp_bad);
    let mut bad_snap = Vec::with_capacity(14 + comp_bad.len());
    bad_snap.extend_from_slice(&snap[0..6]);
    bad_snap.extend_from_slice(&(raw.len() as u32).to_le_bytes());
    bad_snap.extend_from_slice(&crc_bad.to_le_bytes());
    bad_snap.extend_from_slice(&comp_bad);
    assert!(
        TrajectEdgeDb::from_bytes(&bad_snap).is_err(),
        "trailing garbage bytes inside .tedge snapshot must fail closed"
    );

    // 3. Encrypted TEDE snapshot hides compaction canary completely and roundtrips cleanly.
    let key = [0x42u8; 32];
    db.set_encryption_key(key).unwrap();
    let enc_snap = db.to_bytes().unwrap();
    assert_eq!(&enc_snap[0..4], b"TEDE");
    assert!(
        !enc_snap.windows(canary.len()).any(|w| w == canary.as_bytes()),
        "encrypted TEDE snapshot must leak zero compaction plaintext"
    );
    let dec = TrajectEdgeDb::from_snapshot_bytes_with_key(&enc_snap, Some(key)).unwrap();
    assert_eq!(dec.compaction_ledger().get_turn(&t0).unwrap().content, canary);
}

/// Streaming base64_decode_bounded enforces max_out BEFORE decoding (O(1) DoS rejection)
/// and roundtrips exact payloads with whitespace & padding.
#[test]
fn test_12_base64_decode_bounded_dos_rejection() {
    let sample = b"TrajectDB streaming bounded base64 check 0123456789!";
    let b64 = base64_encode(sample);
    assert_eq!(base64_decode_bounded(&b64, sample.len()).unwrap(), sample);
    assert!(
        base64_decode_bounded(&b64, sample.len() - 1).is_err(),
        "exact max_out - 1 must reject oversized decoded payload"
    );

    // Massive DoS string rejected immediately against small max_out without allocating huge buffer!
    let dos_b64 = "AAAA".repeat(100_000);
    assert!(
        base64_decode_bounded(&dos_b64, 1024).is_err(),
        "oversized base64 DoS payload must be rejected by max_out cap"
    );
    // Reject invalid base64 characters, remainder-1 length, & data after padding cleanly.
    assert!(base64_decode_bounded("!!!!", 16).is_err());
    assert!(base64_decode_bounded("A", 16).is_err());
    assert!(base64_decode_bounded("A=AA", 16).is_err());
}

/// Failed record_compaction_edge with summary_content leaves ZERO orphan summary
/// turns and unchanged trace_head; compaction_prolly_summary().root_hash == compaction_prolly_root_hash().
#[test]
fn test_13_atomic_compaction_edge_and_unified_prolly_root() {
    let mut db = TrajectEdgeDb::new();
    let t0 = db
        .record_compaction_turn("tr-atom", "ten-1", None, "user", "Check src/main.rs", None)
        .unwrap();
    let t1 = db
        .record_compaction_turn("tr-atom", "ten-1", Some(t0), "assistant", "Done src/main.rs", None)
        .unwrap();

    // Attempt to record an INVALID edge (duplicate/missing turn hash) WITH `summary_content`:
    // MUST fail atomically WITHOUT inserting the summary turn or mutating trace_head!
    let bad_req = format!(
        r#"{{"kind":"edge","trace_id":"tr-atom","tenant_id":"ten-1","compaction_seq":1,"pre_compaction_head":"{}","compacted_turn_hashes":["{}","{}"],"summary_content":"ORPHAN_SUMMARY_MUST_NOT_EXIST"}}"#,
        hex_encode(&t1),
        hex_encode(&t0),
        hex_encode(&t0), // duplicate compacted turn hash -> invalid!
    );
    assert!(db.record_compaction_json(&bad_req).is_err());
    assert_eq!(
        db.compaction_ledger().turn_count(),
        2,
        "failed compaction edge must NOT leave orphan summary turn"
    );
    assert_eq!(db.compaction_ledger().edge_count(), 0);
    let reh_before = db
        .compaction_ledger()
        .rehydrate("tr-atom", "ten-1", EdgeRehydrateMode::ExactLlmView)
        .unwrap();
    assert_eq!(
        reh_before.turns.last().unwrap().turn_hash,
        t1,
        "trace_head must remain unchanged on failed edge"
    );

    // Now record a VALID edge and verify hardening check unified Prolly root hash across all APIs!
    let ok_req = format!(
        r#"{{"kind":"edge","trace_id":"tr-atom","tenant_id":"ten-1","compaction_seq":1,"pre_compaction_head":"{}","compacted_turn_hashes":["{}","{}"],"summary_content":"Summary of src/main.rs"}}"#,
        hex_encode(&t1),
        hex_encode(&t0),
        hex_encode(&t1),
    );
    db.record_compaction_json(&ok_req).unwrap();

    let summary_root = hex_encode(&db.compaction_prolly_summary().root_hash);
    let direct_root = hex_encode(&db.compaction_prolly_root_hash());
    let analysis_val = json::parse(&db.analyze_compaction_json("tr-atom").unwrap()).unwrap();
    let analysis_root = analysis_val
        .get("prolly_root_hash")
        .and_then(|v| v.as_str())
        .unwrap();
    assert_eq!(summary_root, direct_root, "compaction_prolly_summary().root_hash must equal compaction_prolly_root_hash()");
    assert_eq!(summary_root, analysis_root, "analyze_compaction_json prolly_root_hash must match ProllySyncTree root");
}

/// Strict integer parsing rejects negative/float/overflowing fields,
/// all 7+1 compaction/flight ops work through `traject_edge_exec_json`, and compaction mutations
/// survive crash recovery via BOTH plaintext `TEDW` and encrypted `TEWE` micro-WAL replay!
#[test]
fn test_14_strict_json_ints_all_exec_ops_and_compaction_wal_recovery() {
    // 1. Strict integer parsing rejects negative, float, and overflowing values!
    let mut db = TrajectEdgeDb::new();
    let bad_policies = [
        // priority > 255
        r#"{"policy_id":"p","version":1,"rules":[{"rule_id":"r","priority":300,"condition":{"type":"human_steering_override","min_torque_nm":3.0}}]}"#,
        // negative priority
        r#"{"policy_id":"p","version":1,"rules":[{"rule_id":"r","priority":-1,"condition":{"type":"human_steering_override","min_torque_nm":3.0}}]}"#,
        // float max_clips_per_hour
        r#"{"policy_id":"p","version":1,"rules":[{"rule_id":"r","priority":0,"max_clips_per_hour":1.5,"condition":{"type":"human_steering_override","min_torque_nm":3.0}}]}"#,
        // negative consecutive_frames
        r#"{"policy_id":"p","version":1,"rules":[{"rule_id":"r","priority":0,"condition":{"type":"shadow_policy_divergence","min_l2":0.5,"consecutive_frames":-2}}]}"#,
        // negative max_ring_bytes
        r#"{"policy_id":"p","version":1,"max_ring_bytes":-100,"rules":[{"rule_id":"r","priority":0,"condition":{"type":"human_steering_override","min_torque_nm":3.0}}]}"#,
    ];
    for (idx, bad) in bad_policies.iter().enumerate() {
        assert!(
            db.deploy_flight_trigger_policy_json(bad).is_err(),
            "bad policy #{idx} with invalid/overflowing integer must be rejected"
        );
    }
    // camera_id > 255 or float timestamp_ms rejected on ingest_frame
    assert!(
        db.flight_ingest_frame_json(r#"{"timestamp_ms":1000,"modality":"camera","camera_id":999}"#)
            .is_err()
    );
    assert!(
        db.flight_ingest_frame_json(r#"{"timestamp_ms":1000.5,"modality":"can_bus"}"#)
            .is_err()
    );
    // negative compaction_seq rejected
    let t0 = db
        .record_compaction_turn("tr-strict", "ten", None, "user", "hello", None)
        .unwrap();
    let bad_seq = format!(
        r#"{{"kind":"edge","trace_id":"tr-strict","tenant_id":"ten","compaction_seq":-5,"pre_compaction_head":"{}","compacted_turn_hashes":["{}"],"summary_content":"sum"}}"#,
        hex_encode(&t0),
        hex_encode(&t0)
    );
    assert!(db.record_compaction_json(&bad_seq).is_err());

    // 2. Wire & verify ALL 7 documented ops + flight_nack_clip through traject_edge_exec_json!
    let h = traject_edge_open();
    assert!(!h.is_null());
    let turn1_s = unsafe {
        exec_json_str(
            h,
            r#"{"op":"compaction_record","kind":"turn","trace_id":"tr-exec","tenant_id":"t-exec","role":"user","content":"Audit src/edge.rs error E0382"}"#,
        )
    }
    .unwrap();
    let turn1_h = json::parse(&turn1_s)
        .unwrap()
        .get("turn_hash")
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();
    let edge_req = format!(
        r#"{{"op":"compaction_record","kind":"edge","trace_id":"tr-exec","tenant_id":"t-exec","compaction_seq":1,"pre_compaction_head":"{turn1_h}","compacted_turn_hashes":["{turn1_h}"],"summary_content":"Audited src/edge.rs"}}"#
    );
    unsafe { exec_json_str(h, &edge_req) }.unwrap();
    let reh_s = unsafe {
        exec_json_str(
            h,
            r#"{"op":"compaction_rehydrate","trace_id":"tr-exec","tenant_id":"t-exec","mode":"full_lossless"}"#,
        )
    }
    .unwrap();
    assert_eq!(
        json::parse(&reh_s)
            .unwrap()
            .get("turns")
            .and_then(|v| v.as_array())
            .unwrap()
            .len(),
        1
    );
    let an_s = unsafe {
        exec_json_str(
            h,
            r#"{"op":"compaction_analyze","trace_id":"tr-exec","tenant_id":"t-exec"}"#,
        )
    }
    .unwrap();
    assert_eq!(
        json::parse(&an_s)
            .unwrap()
            .get("compaction_count")
            .and_then(|v| v.as_i64()),
        Some(1)
    );

    unsafe {
        exec_json_str(
            h,
            r#"{"op":"flight_deploy_policy","policy_id":"exec-p","version":1,"rules":[{"rule_id":"r0","priority":0,"pre_trigger_ms":500,"post_trigger_ms":100,"cooldown_ms":10,"max_clips_per_hour":60,"condition":{"type":"human_steering_override","min_torque_nm":3.0}}]}"#,
        )
    }
    .unwrap();
    let ing_s = unsafe {
        exec_json_str(
            h,
            r#"{"op":"flight_ingest_frame","timestamp_ms":1000,"modality":"can_bus","payload_text":"hi","metrics":{"steering_torque_nm":8.0}}"#,
        )
    }
    .unwrap();
    assert_eq!(
        json::parse(&ing_s)
            .unwrap()
            .get("triggered")
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    unsafe { exec_json_str(h, r#"{"op":"flight_flush_clips"}"#) }.unwrap();
    let dr_s =
        unsafe { exec_json_str(h, r#"{"op":"flight_drain_clips","max_bytes":1048576}"#) }.unwrap();
    let dr_v = json::parse(&dr_s).unwrap();
    assert_eq!(dr_v.get("clip_count").and_then(|v| v.as_i64()), Some(1));
    let cid = dr_v
        .get("clips")
        .and_then(|v| v.as_array())
        .unwrap()[0]
        .get("clip_id")
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();
    let nack_s =
        unsafe { exec_json_str(h, &format!(r#"{{"op":"flight_nack_clip","clip_id":"{cid}"}}"#)) }
            .unwrap();
    assert_eq!(
        json::parse(&nack_s)
            .unwrap()
            .get("re_enqueued")
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    let dr2_s =
        unsafe { exec_json_str(h, r#"{"op":"flight_drain_clips","max_bytes":1048576}"#) }.unwrap();
    assert_eq!(
        json::parse(&dr2_s)
            .unwrap()
            .get("clip_count")
            .and_then(|v| v.as_i64()),
        Some(1)
    );
    let ack_s =
        unsafe { exec_json_str(h, &format!(r#"{{"op":"flight_ack_clip","clip_id":"{cid}"}}"#)) }
            .unwrap();
    assert_eq!(
        json::parse(&ack_s)
            .unwrap()
            .get("acked")
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    unsafe { traject_edge_close(h) };

    // 3. Compaction mutations survive crash recovery via BOTH plaintext TEDW & encrypted TEWE WAL!
    for encrypted in [false, true] {
        let key = [0x99u8; 32];
        let mut src = TrajectEdgeDb::new();
        let mut dst = TrajectEdgeDb::new();
        if encrypted {
            src.set_encryption_key(key).unwrap();
            dst.set_encryption_key(key).unwrap();
        }
        src.enable_wal(true);

        let w0 = src
            .record_compaction_turn("tr-wal", "ten-w", None, "user", "WAL_COMP_CANARY_01", None)
            .unwrap();
        let w1 = src
            .record_compaction_turn("tr-wal", "ten-w", Some(w0), "assistant", "WAL_COMP_CANARY_02", None)
            .unwrap();
        let ws = src
            .record_compaction_turn("tr-wal", "ten-w", None, "system", "WAL_SUMMARY", None)
            .unwrap();
        let rec = EdgeCompactionRecord::new(
            "tr-wal",
            "ten-w",
            1,
            w1,
            vec![w0, w1],
            ws,
            None,
            40,
            10,
            500,
            "summary",
            BTreeMap::new(),
        );
        src.record_compaction_edge(rec).unwrap();
        src.record_compaction_head("tr-wal", "ten-w", ws).unwrap();

        // Also test delta persistence through WAL!
        let mut extra = EdgeCompactionLedger::new();
        extra
            .append_turn("tr-delta", "ten-w", None, "user", "DELTA_WAL_TURN", None)
            .unwrap();
        let delta_bytes = extra.encode_binary().unwrap();
        src.apply_compaction_sync_delta(&delta_bytes).unwrap();

        let wal = src.export_wal_bytes();
        assert!(wal.len() > 20);
        if encrypted {
            assert_eq!(&wal[5..9], b"TEWE");
            assert!(
                !wal.windows(b"WAL_COMP_CANARY_01".len())
                    .any(|w| w == b"WAL_COMP_CANARY_01"),
                "encrypted TEWE compaction WAL must leak zero plaintext"
            );
        }
        let rep = dst.apply_wal_bytes(&wal).unwrap();
        assert_eq!(rep.frames_replayed, 6);

        let src_full = src
            .compaction_ledger()
            .rehydrate("tr-wal", "ten-w", EdgeRehydrateMode::FullLossless)
            .unwrap();
        let dst_full = dst
            .compaction_ledger()
            .rehydrate("tr-wal", "ten-w", EdgeRehydrateMode::FullLossless)
            .unwrap();
        assert_eq!(src_full.blake3_digest, dst_full.blake3_digest);
        assert_eq!(src.compaction_prolly_root_hash(), dst.compaction_prolly_root_hash());
        assert_eq!(dst.compaction_ledger().turn_count(), 4);
        assert_eq!(dst.compaction_ledger().edge_count(), 1);
    }
}

#[test]
fn drained_telemetry_can_yield_space_without_evicting_unacknowledged_p0() {
    let mut q = UploadQueue::new(3, 100).unwrap();
    let p3 = synthetic_clip(1, 3, 10, 40);
    let p0 = synthetic_clip(2, 0, 12, 20);
    let p2 = synthetic_clip(3, 2, 15, 25);
    q.enqueue(p3.clone());
    q.enqueue(p0.clone());
    assert_eq!(q.drain_upload_batch(100).len(), 2);
    q.enqueue(p2.clone());
    let too_big = synthetic_clip(4, 0, 20, 85);
    assert_eq!(q.enqueue(too_big), EnqueueStatus::DroppedLowPriority);
    assert!(q.contains_pending(&p2.clip_id));
    assert_eq!(q.stats().evicted_low_priority, 0);
    let incoming = synthetic_clip(5, 0, 21, 50);
    assert_eq!(q.enqueue(incoming.clone()), EnqueueStatus::Enqueued { evicted: 1 });
    assert!(q.contains_pending(&p2.clip_id));
    assert!(q.is_in_flight(&p0.clip_id));
    assert_eq!(q.nack_upload(p3), EnqueueStatus::DroppedLowPriority);
    assert_eq!(q.reclaim_in_flight(p0.clip_id), Some(EnqueueStatus::Enqueued { evicted: 0 }));
    assert_eq!(q.queued_bytes(), 95);
    assert_eq!(q.drain_upload_batch(100), [incoming, p0, p2]);
}
