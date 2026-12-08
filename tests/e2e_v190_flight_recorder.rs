//! End-to-End Test Suite for TrajectDB v1.9.0 Track 5:
//! Tesla-Grade Shadow-Mode Edge Flight-Data-Recorder & Fleet Trigger Engine.

use std::collections::{BTreeMap, HashSet};

use trajectdb::crypto::crc32c::crc32c;
use trajectdb::crypto::xchacha20;
use trajectdb::edge_flight_recorder::{
    ClipBundle, EdgeEncryptionKey, EdgeFlightRecorder, EnqueueStatus, FlightRecorderConfig,
    FrameModality, FrozenClip, MAX_TRIGGER_CONDITION_DEPTH, RecorderFrame, TDFR_FLAG_ENCRYPTED,
    TDFR_FLAG_LZ4, TDFR_HEADER_BYTES, TDFR_MAGIC, TDFR_TRAILER_BYTES, ThresholdOp,
    TriggerCondition, TriggerEvent, TriggerPolicy, TriggerRule, UploadQueue, decode_clip_bundle,
    encode_clip_bundle,
};

fn make_rule(
    rule_id: &str,
    condition: TriggerCondition,
    priority: u8,
    pre_trigger_ms: i64,
    post_trigger_ms: i64,
    cooldown_ms: i64,
    max_clips_per_hour: u32,
) -> TriggerRule {
    TriggerRule {
        rule_id: rule_id.to_string(),
        condition,
        priority,
        pre_trigger_ms,
        post_trigger_ms,
        cooldown_ms,
        max_clips_per_hour,
    }
}

fn recompute_tdfr_crc(buf: &mut [u8]) {
    let split = buf.len() - TDFR_TRAILER_BYTES;
    let crc = crc32c(&buf[..split]);
    buf[split..].copy_from_slice(&crc.to_le_bytes());
}

// ── Test 1: Continuous Ring Memory & Duration Bounding Under 100k High-Rate Frames ───────────────

#[test]
fn test_01_ring_memory_and_duration_bounds_100k_frames() {
    let max_ring_bytes = 256 * 1024; // 256 KiB tight embedded SoC budget
    let max_ring_duration_ms = 5_000; // 5 s rolling horizon
    let cfg = FlightRecorderConfig {
        vehicle_or_node_id: "fsd-soc-hw4-001".into(),
        fleet_id: "fleet-west".into(),
        max_ring_bytes,
        max_ring_duration_ms,
        max_frozen_clips: 16,
        max_upload_queue_bytes: 2 * 1024 * 1024,
        encryption_key: None,
        compress_clips: true,
    };
    let mut rec = EdgeFlightRecorder::new(cfg).expect("valid config");

    let modalities = [
        FrameModality::Camera(0),
        FrameModality::Camera(1),
        FrameModality::Lidar,
        FrameModality::CanBus,
        FrameModality::Imu,
    ];

    // Stream 100,000 high-rate frames (1 ms cadence = 100 seconds of driving).
    for i in 0..100_000i64 {
        let modality = modalities[(i as usize) % modalities.len()];
        let payload_len = match modality {
            FrameModality::Camera(_) => 512,
            FrameModality::Lidar => 384,
            FrameModality::CanBus => 64,
            _ => 48,
        };
        let frame = RecorderFrame::new(i, modality, vec![(i & 0xFF) as u8; payload_len]);
        let evs = rec.ingest_frame(frame).expect("ingest");
        assert!(evs.is_empty());
        assert!(
            rec.ring_bytes() <= max_ring_bytes,
            "ring_bytes {} breached max_ring_bytes {} at frame {}",
            rec.ring_bytes(),
            max_ring_bytes,
            i
        );
        assert!(
            rec.ring_duration_ms() <= max_ring_duration_ms,
            "ring_duration_ms {} breached max {} at frame {}",
            rec.ring_duration_ms(),
            max_ring_duration_ms,
            i
        );
    }

    let stats = rec.stats();
    assert_eq!(stats.frames_ingested, 100_000);
    assert!(stats.ring_peak_bytes <= max_ring_bytes);
    assert!(stats.frames_evicted_bytes > 0);
    assert!(rec.ring_len() > 0);

    // Oversized single frame larger than the entire ring ceiling must never breach RAM cap.
    let oversized = RecorderFrame::new(
        100_001,
        FrameModality::Camera(7),
        vec![0xDE; max_ring_bytes + 4_096],
    );
    rec.ingest_frame(oversized).expect("oversized handled");
    assert!(rec.ring_bytes() <= max_ring_bytes);
    assert_eq!(rec.stats().frames_dropped_oversized, 1);

    // Stale frame older than rolling horizon must not violate ring_duration_ms.
    let stale = RecorderFrame::new(10_000, FrameModality::Imu, vec![0x11; 32]);
    rec.ingest_frame(stale).expect("stale handled");
    assert!(rec.ring_duration_ms() <= max_ring_duration_ms);
}

// ── Test 2: Shadow-Mode Divergence, TTC, Steering/Brake Override & Voice Barge-In Pre/Post Windows

#[test]
fn test_02_all_trigger_conditions_and_exact_pre_post_windows() {
    let key = EdgeEncryptionKey::from_bytes([0xA5u8; 32]);
    let cfg = FlightRecorderConfig {
        vehicle_or_node_id: "model-y-5YJYGDEE".into(),
        fleet_id: "fsd-shadow-prod".into(),
        max_ring_bytes: 16 * 1024 * 1024,
        max_ring_duration_ms: 60_000,
        max_frozen_clips: 32,
        max_upload_queue_bytes: 32 * 1024 * 1024,
        encryption_key: Some(key.clone()),
        compress_clips: true,
    };
    let mut rec = EdgeFlightRecorder::new(cfg).unwrap();

    let policy = TriggerPolicy::new(
        "fsd-and-voice-v1",
        1,
        vec![
            make_rule(
                "p0-steering-override",
                TriggerCondition::HumanSteeringOverride { min_torque_nm: 3.5 },
                0,
                500,
                300,
                10_000,
                20,
            ),
            make_rule(
                "p0-brake-override",
                TriggerCondition::HumanBrakeOverride { min_decel_mps2: 4.5 },
                0,
                400,
                200,
                10_000,
                20,
            ),
            make_rule(
                "p1-shadow-divergence",
                TriggerCondition::ShadowPolicyDivergence {
                    min_l2: 2.0,
                    consecutive_frames: 3,
                },
                1,
                600,
                400,
                10_000,
                20,
            ),
            make_rule(
                "p0-ttc-highway",
                TriggerCondition::TimeToCollisionBelow {
                    max_ttc_s: 1.2,
                    min_ego_speed_mps: 15.0,
                },
                0,
                500,
                300,
                10_000,
                20,
            ),
            make_rule(
                "p2-voice-barge-in-burst",
                TriggerCondition::VoiceBargeInBurst {
                    count_in_window: 3,
                    window_ms: 1_000,
                },
                2,
                300,
                200,
                10_000,
                20,
            ),
            make_rule(
                "p2-hallucination-compound",
                TriggerCondition::CompoundAnd(vec![
                    TriggerCondition::MetricThreshold {
                        metric: "hallucination_score".into(),
                        op: ThresholdOp::Ge,
                        value: 0.85,
                    },
                    TriggerCondition::CompoundOr(vec![
                        TriggerCondition::MetricThreshold {
                            metric: "confidence".into(),
                            op: ThresholdOp::Lt,
                            value: 0.5,
                        },
                        TriggerCondition::MetricThreshold {
                            metric: "barge_in_ms".into(),
                            op: ThresholdOp::Gt,
                            value: 50.0,
                        },
                    ]),
                ]),
                2,
                200,
                100,
                10_000,
                20,
            ),
        ],
    )
    .unwrap();
    rec.deploy_trigger_policy(policy).unwrap();

    // 1) Human steering override (negative torque = hard left disengagement) at t = 1_000 ms.
    //    Feed 100 ms frames from t = 0..=1_500; expected clip window = [500, 1_300].
    for t in (0..=1_500i64).step_by(100) {
        let mut f = RecorderFrame::new(t, FrameModality::CanBus, format!("can-{t}").into_bytes());
        if t == 1_000 {
            f = f.with_metric("steering_override", -4.2);
        } else if t == 700 {
            // NaN metric must NEVER trigger.
            f = f.with_metric("steering_override", f64::NAN);
        }
        let evs = rec.ingest_frame(f).unwrap();
        if t == 1_000 {
            assert_eq!(evs.len(), 1);
            assert_eq!(evs[0].rule_id, "p0-steering-override");
        } else {
            assert!(evs.is_empty());
        }
    }

    // 2) Tesla Shadow-Mode divergence (3 consecutive shadow frames with interleaved Camera/IMU)
    //    at t = 10_000, 10_100, 10_200 -> fires at t = 10_200; window = [9_600, 10_600].
    for t in (9_400..=10_800i64).step_by(100) {
        rec.ingest_frame(RecorderFrame::new(
            t,
            FrameModality::Camera(0),
            format!("cam0-{t}").into_bytes(),
        ))
        .unwrap();
        rec.ingest_frame(RecorderFrame::new(t + 10, FrameModality::Imu, vec![1, 2, 3]))
            .unwrap();
        if t == 9_800 {
            // Single high divergence broken by low divergence at 9_900 resets streak.
            assert!(
                rec.ingest_frame(
                    RecorderFrame::new(t + 20, FrameModality::ShadowPolicyOutput, vec![9])
                        .with_metric("shadow_l2_divergence", 3.0)
                )
                .unwrap()
                .is_empty()
            );
        } else if t == 9_900 {
            assert!(
                rec.ingest_frame(
                    RecorderFrame::new(t + 20, FrameModality::ShadowPolicyOutput, vec![9])
                        .with_metric("shadow_l2_divergence", 0.4)
                )
                .unwrap()
                .is_empty()
            );
        } else if t == 10_000 || t == 10_100 || t == 10_200 {
            let evs = rec
                .ingest_frame(
                    RecorderFrame::new(t + 20, FrameModality::ShadowPolicyOutput, vec![9])
                        .with_metric("shadow_l2_divergence", 2.5),
                )
                .unwrap();
            if t == 10_200 {
                assert_eq!(evs.len(), 1);
                assert_eq!(evs[0].rule_id, "p1-shadow-divergence");
                assert_eq!(evs[0].triggered_at_ms, 10_220);
            } else {
                assert!(evs.is_empty());
            }
        }
    }

    // 3) Speed-gated TTC: parking speed (3 m/s) must NOT fire; highway speed via recent CAN bus
    //    (25 m/s at t = 20_000) + Lidar ttc_s = 0.9 at t = 20_050 MUST fire!
    rec.ingest_frame(
        RecorderFrame::new(19_500, FrameModality::Lidar, b"parked".to_vec())
            .with_metric("ttc_s", 0.5)
            .with_metric("ego_speed_mps", 3.0),
    )
    .unwrap();
    rec.ingest_frame(
        RecorderFrame::new(20_000, FrameModality::CanBus, b"can-hwy".to_vec())
            .with_metric("ego_speed_mps", 25.0),
    )
    .unwrap();
    let ttc_evs = rec
        .ingest_frame(
            RecorderFrame::new(20_050, FrameModality::Lidar, b"cut-in".to_vec())
                .with_metric("ttc_s", 0.9),
        )
        .unwrap();
    assert_eq!(ttc_evs.len(), 1);
    assert_eq!(ttc_evs[0].rule_id, "p0-ttc-highway");
    // Advance past post_trigger_ms (20_050 + 300 = 20_350).
    rec.ingest_frame(RecorderFrame::new(20_400, FrameModality::Imu, vec![0]))
        .unwrap();

    // 4) Human brake override at t = 30_000 (window [29_600, 30_200]).
    rec.ingest_frame(RecorderFrame::new(29_700, FrameModality::Audio, b"cabin".to_vec()))
        .unwrap();
    let brake_evs = rec
        .ingest_frame(
            RecorderFrame::new(30_000, FrameModality::CanBus, b"hard-brake".to_vec())
                .with_metric("brake_override", 6.2),
        )
        .unwrap();
    assert_eq!(brake_evs.len(), 1);
    assert_eq!(brake_evs[0].rule_id, "p0-brake-override");
    rec.ingest_frame(RecorderFrame::new(30_200, FrameModality::CanBus, b"stopped".to_vec()))
        .unwrap();

    // 5) Edge voice barge-in burst: 3 barge-ins inside 1_000 ms (40_000, 40_300, 40_700).
    for (idx, ts) in [40_000i64, 40_300, 40_700].into_iter().enumerate() {
        let evs = rec
            .ingest_frame(
                RecorderFrame::new(ts, FrameModality::VoiceTurn, format!("turn-{idx}").into_bytes())
                    .with_metric("barge_in_ms", 140.0),
            )
            .unwrap();
        if idx == 2 {
            assert_eq!(evs.len(), 1);
            assert_eq!(evs[0].rule_id, "p2-voice-barge-in-burst");
        } else {
            assert!(evs.is_empty());
        }
    }
    rec.ingest_frame(RecorderFrame::new(40_950, FrameModality::VoiceTurn, b"end".to_vec()))
        .unwrap();

    // 6) CompoundAnd + CompoundOr trigger, then simulate crash/shutdown BEFORE post_trigger_ms
    //    finishes using flush_pending_clips()!
    let comp_evs = rec
        .ingest_frame(
            RecorderFrame::new(50_000, FrameModality::VoiceTurn, b"hallucinated".to_vec())
                .with_metric("hallucination_score", 0.92)
                .with_metric("confidence", 0.31),
        )
        .unwrap();
    assert_eq!(comp_evs.len(), 1);
    assert_eq!(comp_evs[0].rule_id, "p2-hallucination-compound");
    assert_eq!(rec.pending_clip_count(), 1);

    let flushed = rec.flush_pending_clips().unwrap();
    assert_eq!(flushed.len(), 1);
    assert_eq!(flushed[0].primary_rule_id, "p2-hallucination-compound");
    assert_eq!(rec.pending_clip_count(), 0);

    // Drain all 6 frozen clips and verify exact pre/post windows on decoded bundles.
    let clips = rec.drain_upload_batch(64 * 1024 * 1024);
    assert_eq!(clips.len(), 6);

    let by_rule: BTreeMap<String, ClipBundle> = clips
        .iter()
        .map(|c| {
            let b = c.decode(Some(&key)).expect("decrypt valid clip");
            (b.primary_rule_id.clone(), b)
        })
        .collect();

    // Verify exact [500, 1_300] boundary for steering override clip (9 frames: 500,600,...,1300).
    let steer_clip = &by_rule["p0-steering-override"];
    let steer_ts: Vec<i64> = steer_clip.frames.iter().map(|f| f.timestamp_ms).collect();
    assert_eq!(
        steer_ts,
        vec![500, 600, 700, 800, 900, 1_000, 1_100, 1_200, 1_300]
    );

    // Verify shadow divergence clip covers [9_620, 10_620] and excludes frames outside.
    let shadow_clip = &by_rule["p1-shadow-divergence"];
    assert!(
        shadow_clip
            .frames
            .iter()
            .all(|f| f.timestamp_ms >= 9_620 && f.timestamp_ms <= 10_620)
    );
    assert!(shadow_clip.frames.iter().any(|f| f.timestamp_ms == 10_220));

    // Verify TTC clip includes both CAN highway speed frame and Lidar cut-in frame.
    let ttc_clip = &by_rule["p0-ttc-highway"];
    assert!(ttc_clip.frames.iter().any(|f| f.timestamp_ms == 20_000));
    assert!(ttc_clip.frames.iter().any(|f| f.timestamp_ms == 20_050));
    assert!(!ttc_clip.frames.iter().any(|f| f.timestamp_ms == 20_400));

    // Verify brake override clip covers [29_600, 30_200] including endpoint 30_200.
    let brake_clip = &by_rule["p0-brake-override"];
    let brake_ts: Vec<i64> = brake_clip.frames.iter().map(|f| f.timestamp_ms).collect();
    assert_eq!(brake_ts, vec![29_700, 30_000, 30_200]);

    // Verify voice barge-in burst captured all 3 turns inside window.
    let voice_clip = &by_rule["p2-voice-barge-in-burst"];
    assert!(voice_clip.frames.iter().any(|f| f.timestamp_ms == 40_700));
}

// ── Test 3: Overlapping Trigger Merging, Priority Promotion, Cooldown & Hourly Rate Limit ───────

#[test]
fn test_03_overlapping_trigger_merge_cooldown_and_rate_limit() {
    let cfg = FlightRecorderConfig {
        vehicle_or_node_id: "robot-opt-12".into(),
        fleet_id: "fleet-alpha".into(),
        max_ring_bytes: 8 * 1024 * 1024,
        max_ring_duration_ms: 60_000,
        max_frozen_clips: 32,
        max_upload_queue_bytes: 16 * 1024 * 1024,
        encryption_key: None,
        compress_clips: true,
    };
    let mut rec = EdgeFlightRecorder::new(cfg).unwrap();

    let policy = TriggerPolicy::new(
        "merge-and-limit",
        1,
        vec![
            make_rule(
                "p3-telemetry-warn",
                TriggerCondition::MetricThreshold {
                    metric: "temp_c".into(),
                    op: ThresholdOp::Ge,
                    value: 75.0,
                },
                3,
                1_000,
                2_000,
                500,
                100,
            ),
            make_rule(
                "p0-safety-disengage",
                TriggerCondition::HumanSteeringOverride { min_torque_nm: 4.0 },
                0,
                4_000, // Earlier pre-trigger requires backfill!
                3_000, // Later post-trigger extends horizon!
                1_000,
                2, // Strict hourly rate cap of 2 clips/hour
            ),
        ],
    )
    .unwrap();
    rec.deploy_trigger_policy(policy).unwrap();

    // Feed 500 ms frames from t = 5_000..=16_000.
    // t = 10_000: P3 telemetry warning fires -> window [9_000, 12_000], priority = 3.
    // t = 11_000: P0 steering override fires -> window [7_000, 14_000], priority = 0!
    //             Must MERGE into the active P3 clip, promote priority to 0, backfill [7_000..9_000],
    //             extend post_end to 14_000, and contain ZERO duplicate frames!
    for t in (5_000..=16_000i64).step_by(500) {
        let mut f = RecorderFrame::new(t, FrameModality::CanBus, format!("frame-{t}").into_bytes());
        if t == 10_000 {
            f = f.with_metric("temp_c", 82.0);
        }
        if t == 11_000 {
            f = f.with_metric("steering_override", 5.5);
        }
        let evs = rec.ingest_frame(f).unwrap();
        if t == 10_000 {
            assert_eq!(evs.len(), 1);
            assert!(!evs[0].merged_into_active_clip);
        } else if t == 11_000 {
            assert_eq!(evs.len(), 1);
            assert!(evs[0].merged_into_active_clip);
        }
    }

    let clips = rec.drain_upload_batch(16 * 1024 * 1024);
    assert_eq!(clips.len(), 1, "overlapping triggers must merge into 1 clip");
    let merged = &clips[0];
    assert_eq!(merged.priority, 0, "P0 trigger must promote P3 clip to P0");
    assert_eq!(merged.primary_rule_id, "p0-safety-disengage");
    assert_eq!(merged.window_start_ms, 7_000);
    assert_eq!(merged.window_end_ms, 14_000);
    assert_eq!(merged.trigger_rule_ids.len(), 2);

    let bundle = merged.decode(None).unwrap();
    assert_eq!(bundle.trigger_events.len(), 2);
    let timestamps: Vec<i64> = bundle.frames.iter().map(|f| f.timestamp_ms).collect();
    let unique: HashSet<i64> = timestamps.iter().copied().collect();
    assert_eq!(
        timestamps.len(),
        unique.len(),
        "merged clip must contain ZERO duplicate frames"
    );
    assert_eq!(timestamps.first().copied(), Some(7_000));
    assert_eq!(timestamps.last().copied(), Some(14_000));

    // Cooldown test on p0-safety-disengage (cooldown_ms = 1_000, last fired at t = 11_000):
    // Firing at t = 11_500 (delta = 500 < 1_000) -> wait: clock is already at 16_000, so fire at 20_000
    // (2nd hourly fire succeeds), then 20_400 (suppressed by cooldown), then 22_000 (suppressed by
    // max_clips_per_hour = 2!), then 3_700_000 (> 1 hour later, rate limit resets and succeeds!).
    let ev2 = rec
        .ingest_frame(
            RecorderFrame::new(20_000, FrameModality::CanBus, b"f2".to_vec())
                .with_metric("steering_override", 6.0),
        )
        .unwrap();
    assert_eq!(ev2.len(), 1, "2nd hourly firing should succeed");

    let ev_cd = rec
        .ingest_frame(
            RecorderFrame::new(20_400, FrameModality::CanBus, b"cd".to_vec())
                .with_metric("steering_override", 6.0),
        )
        .unwrap();
    assert!(ev_cd.is_empty(), "must be suppressed by 1000ms cooldown");
    assert_eq!(rec.stats().triggers_suppressed_cooldown, 1);

    let ev_rl = rec
        .ingest_frame(
            RecorderFrame::new(22_000, FrameModality::CanBus, b"rl".to_vec())
                .with_metric("steering_override", 6.0),
        )
        .unwrap();
    assert!(ev_rl.is_empty(), "must be suppressed by max_clips_per_hour=2");
    assert_eq!(rec.stats().triggers_suppressed_rate_limit, 1);

    // Advance > 1 hour (3_600_000 ms) past both previous fires -> rate limit window expires.
    let ev_after_hour = rec
        .ingest_frame(
            RecorderFrame::new(3_700_000, FrameModality::CanBus, b"ok-again".to_vec())
                .with_metric("steering_override", 6.0),
        )
        .unwrap();
    assert_eq!(
        ev_after_hour.len(),
        1,
        "rule must recover after sliding 1-hour window passes"
    );
}

// ── Test 4: Forensic Zero-Plaintext Encryption, Unique Nonces, Wrong-Key/AAD & 1-Bit-Flip ───────

#[test]
fn test_04_encrypted_tdfr_forensic_zero_plaintext_and_fail_closed_security() {
    let key = EdgeEncryptionKey::from_passphrase(
        b"tesla-fsd-vehicle-hsm-master-passphrase",
        b"vin-5YJ3E1EA8PF999999-salt",
        2_000,
    )
    .unwrap();
    let wrong_key = EdgeEncryptionKey::from_bytes([0x99u8; 32]);

    let secret_fleet = "FLEET-CLASSIFIED-PROTOTYPE-ALPHA";
    let secret_vin = "VIN-5YJ3E1EA8PF999999-SECRET";
    let secret_policy = "POLICY-SHADOW-FSD-V14-CANARY";
    let secret_rule = "RULE-SECRET-UNPROTECTED-LEFT";
    let secret_payload = b"CANARY-CAMERA-FRAME-LICENSE-PLATE-CA8XYZ999-DO-NOT-LEAK";
    let secret_metric = "secret_canary_metric_score";

    for compress in [false, true] {
        let bundle = ClipBundle {
            clip_id: [0u8; 32],
            fleet_id: secret_fleet.into(),
            vehicle_or_node_id: secret_vin.into(),
            policy_id: secret_policy.into(),
            policy_version: 7,
            primary_rule_id: secret_rule.into(),
            trigger_events: vec![TriggerEvent {
                rule_id: secret_rule.into(),
                policy_id: secret_policy.into(),
                policy_version: 7,
                priority: 0,
                triggered_at_ms: 1_733_500_000_000,
                pre_trigger_ms: 10_000,
                post_trigger_ms: 5_000,
                merged_into_active_clip: false,
            }],
            priority: 0,
            triggered_at_ms: 1_733_500_000_000,
            window_start_ms: 1_733_499_990_000,
            window_end_ms: 1_733_500_005_000,
            frames: vec![
                RecorderFrame::new(
                    1_733_500_000_000,
                    FrameModality::Camera(0),
                    secret_payload.to_vec(),
                )
                .with_metric(secret_metric, 0.987654321),
            ],
        };

        let sealed_a = encode_clip_bundle(&bundle, Some(&key), compress).unwrap();
        let sealed_b = encode_clip_bundle(&bundle, Some(&key), compress).unwrap();

        // IND-CPA: two encryptions of the exact same clip produce distinct 192-bit nonces and
        // distinct ciphertexts, while sharing the exact same content-addressed BLAKE3 clip_id.
        assert_eq!(&sealed_a[0..4], &TDFR_MAGIC);
        assert_eq!(&sealed_a[8..40], &sealed_b[8..40], "same BLAKE3 clip_id");
        assert_ne!(
            &sealed_a[52..76],
            &sealed_b[52..76],
            "unique 192-bit XChaCha20 nonce per seal"
        );
        assert_ne!(
            &sealed_a[TDFR_HEADER_BYTES..sealed_a.len() - 4],
            &sealed_b[TDFR_HEADER_BYTES..sealed_b.len() - 4],
            "IND-CPA ciphertexts must differ"
        );

        // Forensic zero-plaintext scan: NO 8-byte substring of any sensitive field may leak!
        let canaries: &[&[u8]] = &[
            secret_fleet.as_bytes(),
            secret_vin.as_bytes(),
            secret_policy.as_bytes(),
            secret_rule.as_bytes(),
            secret_payload,
            secret_metric.as_bytes(),
        ];
        for canary in canaries {
            for win in canary.windows(8) {
                assert!(
                    !sealed_a.windows(8).any(|w| w == win),
                    "FORENSIC LEAK (compress={compress}): plaintext slice {:?} found in TDFR bundle",
                    String::from_utf8_lossy(win)
                );
            }
        }

        // Valid decode succeeds cleanly and restores exact content.
        let decoded = decode_clip_bundle(&sealed_a, secret_fleet, secret_vin, Some(&key)).unwrap();
        assert_eq!(decoded.frames, bundle.frames);
        assert_eq!(decoded.fleet_id, secret_fleet);
        assert_eq!(decoded.vehicle_or_node_id, secret_vin);

        // Wrong key -> fail closed.
        assert!(decode_clip_bundle(&sealed_a, secret_fleet, secret_vin, Some(&wrong_key)).is_err());

        // Missing key -> fail closed (PermissionDenied).
        assert!(decode_clip_bundle(&sealed_a, secret_fleet, secret_vin, None).is_err());

        // Wrong fleet_id (AAD mismatch) -> fail closed.
        assert!(decode_clip_bundle(&sealed_a, "wrong-fleet", secret_vin, Some(&key)).is_err());

        // Wrong vehicle_or_node_id (AAD mismatch) -> fail closed.
        assert!(decode_clip_bundle(&sealed_a, secret_fleet, "wrong-vin", Some(&key)).is_err());

        // Every single bit-flip across header, nonce, ciphertext, tag, and trailer MUST fail!
        let probe_offsets = [
            0,                        // magic
            4,                        // version
            6,                        // flags
            10,                       // clip_id
            42,                       // triggered_at_ms
            48,                       // priority
            50,                       // reserved
            55,                       // nonce
            TDFR_HEADER_BYTES + 1,    // ciphertext byte
            sealed_a.len() - 10,      // Poly1305 tag
            sealed_a.len() - 1,       // CRC32C trailer
        ];
        for off in probe_offsets {
            // Raw 1-bit flip (caught by CRC32C or header validation)
            let mut flipped = sealed_a.clone();
            flipped[off] ^= 0x01;
            assert!(
                decode_clip_bundle(&flipped, secret_fleet, secret_vin, Some(&key)).is_err(),
                "1-bit flip at offset {off} was not rejected"
            );

            // Adversarial 1-bit flip WITH attacker recomputing a valid trailing CRC32C!
            // Must STILL be caught by XChaCha20-Poly1305 AEAD tag verification!
            if off < sealed_a.len() - TDFR_TRAILER_BYTES {
                let mut forged = sealed_a.clone();
                forged[off] ^= 0x01;
                recompute_tdfr_crc(&mut forged);
                assert!(
                    decode_clip_bundle(&forged, secret_fleet, secret_vin, Some(&key)).is_err(),
                    "CRC-recomputed tamper at offset {off} bypassed AEAD!"
                );
            }
        }
    }

    // Plaintext-downgrade attack: unencrypted bundle given to a cloud receiver expecting encryption
    // (`Some(&key)`) MUST fail closed!
    let plain_bundle = ClipBundle {
        clip_id: [0u8; 32],
        fleet_id: secret_fleet.into(),
        vehicle_or_node_id: secret_vin.into(),
        policy_id: "p".into(),
        policy_version: 1,
        primary_rule_id: "r".into(),
        trigger_events: Vec::new(),
        priority: 0,
        triggered_at_ms: 100,
        window_start_ms: 0,
        window_end_ms: 100,
        frames: vec![RecorderFrame::new(100, FrameModality::Imu, vec![1, 2, 3])],
    };
    let unencrypted = encode_clip_bundle(&plain_bundle, None, false).unwrap();
    assert!(
        decode_clip_bundle(&unencrypted, secret_fleet, secret_vin, Some(&key)).is_err(),
        "plaintext downgrade attack must be rejected when key is supplied"
    );
}

// ── Test 5: Bandwidth-Budgeted Priority Upload Queue, Eviction & Idempotent Ack ──────────────────

fn synth_frozen_clip(id_byte: u8, priority: u8, triggered_at_ms: i64, size: usize) -> FrozenClip {
    let mut clip_id = [0u8; 32];
    clip_id[0] = id_byte;
    clip_id[1] = priority;
    clip_id[2..10].copy_from_slice(&triggered_at_ms.to_le_bytes());
    FrozenClip {
        clip_id,
        fleet_id: "fleet-lte".into(),
        vehicle_or_node_id: "veh-01".into(),
        policy_id: "pol".into(),
        policy_version: 1,
        primary_rule_id: format!("rule-p{priority}-{id_byte}"),
        trigger_rule_ids: vec![format!("rule-p{priority}-{id_byte}")],
        priority,
        triggered_at_ms,
        window_start_ms: triggered_at_ms - 1_000,
        window_end_ms: triggered_at_ms + 1_000,
        frame_count: 10,
        raw_payload_bytes: size,
        encrypted: true,
        compressed: true,
        sealed_bytes: vec![id_byte; size],
    }
}

#[test]
fn test_05_bandwidth_budgeted_priority_upload_queue_and_p0_protection() {
    let mut q = UploadQueue::new(6, 5_000).unwrap();

    // Enqueue 3 noisy P3 clips (1_000 B each = 3_000 B) and 2 P1 clips (1_000 B each = 2_000 B).
    let p3_old = synth_frozen_clip(1, 3, 1_000, 1_000);
    let p3_mid = synth_frozen_clip(2, 3, 2_000, 1_000);
    let p3_new = synth_frozen_clip(3, 3, 3_000, 1_000);
    let p1_old = synth_frozen_clip(4, 1, 1_500, 1_000);
    let p1_new = synth_frozen_clip(5, 1, 2_500, 1_000);

    assert_eq!(q.enqueue(p3_old.clone()), EnqueueStatus::Enqueued { evicted: 0 });
    assert_eq!(q.enqueue(p3_mid.clone()), EnqueueStatus::Enqueued { evicted: 0 });
    assert_eq!(q.enqueue(p3_new.clone()), EnqueueStatus::Enqueued { evicted: 0 });
    assert_eq!(q.enqueue(p1_old.clone()), EnqueueStatus::Enqueued { evicted: 0 });
    assert_eq!(q.enqueue(p1_new.clone()), EnqueueStatus::Enqueued { evicted: 0 });
    assert_eq!(q.queued_bytes(), 5_000);

    // Duplicate rejection while pending.
    assert_eq!(q.enqueue(p1_new.clone()), EnqueueStatus::Duplicate);

    // Now TWO critical P0 safety disengagements arrive (1_000 B each).
    // Queue is at byte ceiling (5_000 B) -> MUST evict oldest P3 clips first, preserving P1 & P0!
    let p0_old = synth_frozen_clip(6, 0, 4_000, 1_000);
    let p0_new = synth_frozen_clip(7, 0, 5_000, 1_000);
    assert_eq!(q.enqueue(p0_old.clone()), EnqueueStatus::Enqueued { evicted: 1 });
    assert_eq!(q.enqueue(p0_new.clone()), EnqueueStatus::Enqueued { evicted: 1 });
    assert!(!q.contains_pending(&p3_old.clip_id));
    assert!(!q.contains_pending(&p3_mid.clip_id));
    assert!(q.contains_pending(&p3_new.clip_id));
    assert!(q.contains_pending(&p0_old.clip_id));
    assert!(q.contains_pending(&p0_new.clip_id));

    // Oversized clip larger than entire queue must return TooLarge WITHOUT evicting existing clips!
    let giant = synth_frozen_clip(8, 0, 9_000, 6_000);
    assert_eq!(q.enqueue(giant), EnqueueStatus::TooLarge);
    assert_eq!(q.len(), 5);

    // Tight LTE cellular budget (2_200 B): MUST drain ONLY the 2 P0 clips (newest P0 first!),
    // holding P1 & P3 until Wi-Fi!
    let lte_batch = q.drain_upload_batch(2_200);
    assert_eq!(lte_batch.len(), 2);
    assert_eq!(lte_batch[0].clip_id, p0_new.clip_id);
    assert_eq!(lte_batch[1].clip_id, p0_old.clip_id);
    assert_eq!(q.in_flight_count(), 2);

    // Duplicate rejection while in-flight.
    assert_eq!(q.enqueue(p0_new.clone()), EnqueueStatus::Duplicate);

    // Simulate transient LTE failure on p0_old -> nack returns it to front of queue!
    assert_eq!(
        q.nack_upload(p0_old.clone()),
        EnqueueStatus::Enqueued { evicted: 0 }
    );
    assert!(!q.is_in_flight(&p0_old.clip_id));

    // Idempotent cloud ack for p0_new.
    assert!(q.ack_uploaded(p0_new.clip_id));
    assert!(!q.ack_uploaded(p0_new.clip_id));
    assert!(q.is_acked(&p0_new.clip_id));
    // Re-enqueuing an already-acked clip is rejected as duplicate.
    assert_eq!(q.enqueue(p0_new), EnqueueStatus::Duplicate);

    // Priority tier protection during drain: if P0_a (1_000 B) drains inside a 1_800 B budget,
    // remaining P0_old (1_000 B <= 1_800 B) does NOT fit in remaining 800 B, so a small 500 B P3
    // clip MUST NOT jump ahead of the waiting P0_old!
    // Conversely, if a single P0_old (1_000 B) exceeds the ENTIRE 800 B tick budget, it is skipped
    // for that metered tick so P3/P1 clips are not permanently starved (RT3-18).
    let p3_tiny = synth_frozen_clip(9, 3, 6_000, 500);
    assert_eq!(q.enqueue(p3_tiny.clone()), EnqueueStatus::Enqueued { evicted: 0 });
    let p0_mid = synth_frozen_clip(10, 0, 4_500, 1_000);
    assert_eq!(q.enqueue(p0_mid.clone()), EnqueueStatus::Enqueued { evicted: 1 });
    let partial_batch = q.drain_upload_batch(1_800);
    assert_eq!(
        partial_batch.len(),
        1,
        "only p0_mid should drain; p3_tiny must not jump ahead of waiting p0_old that fits in full budget"
    );
    assert_eq!(partial_batch[0].clip_id, p0_mid.clip_id);
    assert!(q.contains_pending(&p0_old.clip_id));
    assert!(q.contains_pending(&p3_tiny.clip_id));
    // Now with an 800 B tick budget (< 1_000 B p0_old), p3_tiny drains instead of starving forever.
    let metered_batch = q.drain_upload_batch(800);
    assert_eq!(metered_batch.len(), 1);
    assert_eq!(metered_batch[0].clip_id, p3_tiny.clip_id);

    // Now test P0 safety immunity against P3 flood: fill a tight queue with P0 clips, then flood P3.
    let mut p0_vault = UploadQueue::new(2, 2_000).unwrap();
    let s1 = synth_frozen_clip(20, 0, 1_000, 1_000);
    let s2 = synth_frozen_clip(21, 0, 2_000, 1_000);
    assert_eq!(p0_vault.enqueue(s1.clone()), EnqueueStatus::Enqueued { evicted: 0 });
    assert_eq!(p0_vault.enqueue(s2.clone()), EnqueueStatus::Enqueued { evicted: 0 });
    for i in 30..40u8 {
        let noisy_p3 = synth_frozen_clip(i, 3, 50_000 + i as i64, 500);
        assert_eq!(
            p0_vault.enqueue(noisy_p3),
            EnqueueStatus::DroppedLowPriority,
            "noisy P3 telemetry must NEVER evict P0 safety clips"
        );
    }
    assert!(p0_vault.contains_pending(&s1.clip_id));
    assert!(p0_vault.contains_pending(&s2.clip_id));
    assert_eq!(p0_vault.stats().dropped_low_priority, 10);
}

// ── Test 6: Fleet Trigger Policy Hot-Deployment, Integrity, Signing & Anti-Rollback ─────────────

#[test]
fn test_06_fleet_trigger_policy_hot_deploy_version_upgrade_and_in_flight_safety() {
    let fleet_secret = b"trajectdb-fleet-control-plane-hmac-key-v1";
    let mut rec = EdgeFlightRecorder::new(FlightRecorderConfig {
        vehicle_or_node_id: "cybercab-042".into(),
        fleet_id: "austin-robotaxi".into(),
        ..FlightRecorderConfig::default()
    })
    .unwrap();

    // Deploy signed v1 policy
    let mut pol_v1 = TriggerPolicy::new(
        "austin-fsd-policy",
        1,
        vec![make_rule(
            "brake-v1",
            TriggerCondition::HumanBrakeOverride { min_decel_mps2: 5.0 },
            0,
            500,
            1_000,
            1_000,
            10,
        )],
    )
    .unwrap();
    pol_v1.sign(fleet_secret).unwrap();

    // Tampered policy hash must be rejected
    let mut tampered = pol_v1.clone();
    tampered.rules[0].priority = 250;
    assert!(rec.deploy_trigger_policy(tampered).is_err());

    // Wrong signing key must be rejected
    assert!(
        rec.deploy_signed_trigger_policy(pol_v1.clone(), b"attacker-key")
            .is_err()
    );

    // Valid v1 deploys cleanly
    let sum1 = rec
        .deploy_signed_trigger_policy(pol_v1, fleet_secret)
        .unwrap();
    assert_eq!(sum1.previous_version, None);
    assert_eq!(sum1.new_version, 1);

    // Arm an in-flight P0 clip under v1 at t = 1_000 (post-window ends at 2_000).
    let ev1 = rec
        .ingest_frame(
            RecorderFrame::new(1_000, FrameModality::CanBus, b"brake-start".to_vec())
                .with_metric("brake_override", 6.5),
        )
        .unwrap();
    assert_eq!(ev1.len(), 1);
    assert_eq!(rec.pending_clip_count(), 1);

    // Hot-upgrade to v2 WHILE v1's clip is still mid-capture!
    let mut pol_v2 = TriggerPolicy::new(
        "austin-fsd-policy",
        2,
        vec![make_rule(
            "shadow-v2",
            TriggerCondition::ShadowPolicyDivergence {
                min_l2: 1.0,
                consecutive_frames: 2,
            },
            1,
            200,
            200,
            500,
            50,
        )],
    )
    .unwrap();
    pol_v2.sign(fleet_secret).unwrap();
    let sum2 = rec
        .deploy_signed_trigger_policy(pol_v2.clone(), fleet_secret)
        .unwrap();
    assert_eq!(sum2.previous_version, Some(1));
    assert_eq!(sum2.new_version, 2);

    // Anti-rollback: deploying same version (2) or lower version (1) must fail!
    assert!(rec.deploy_signed_trigger_policy(pol_v2, fleet_secret).is_err());
    let mut pol_rollback = TriggerPolicy::new("austin-fsd-policy", 1, vec![]).unwrap();
    pol_rollback.sign(fleet_secret).unwrap();
    assert!(
        rec.deploy_signed_trigger_policy(pol_rollback, fleet_secret)
            .is_err()
    );

    // Finish capturing the in-flight v1 clip at t = 2_000 AND verify v2 rule is active at t = 3_000!
    rec.ingest_frame(RecorderFrame::new(2_000, FrameModality::CanBus, b"brake-end".to_vec()))
        .unwrap();
    assert_eq!(rec.pending_clip_count(), 0);

    rec.ingest_frame(
        RecorderFrame::new(3_000, FrameModality::ShadowPolicyOutput, b"s1".to_vec())
            .with_metric("shadow_l2_divergence", 1.5),
    )
    .unwrap();
    let ev2 = rec
        .ingest_frame(
            RecorderFrame::new(3_100, FrameModality::ShadowPolicyOutput, b"s2".to_vec())
                .with_metric("shadow_l2_divergence", 1.8),
        )
        .unwrap();
    assert_eq!(ev2.len(), 1);
    assert_eq!(ev2[0].policy_version, 2);
    assert_eq!(ev2[0].rule_id, "shadow-v2");
    rec.ingest_frame(RecorderFrame::new(3_400, FrameModality::Imu, vec![0]))
        .unwrap();

    let drained = rec.drain_upload_batch(10 * 1024 * 1024);
    assert_eq!(drained.len(), 2);
    assert_eq!(drained[0].policy_version, 1); // P0 from v1 preserved intact!
    assert_eq!(drained[0].primary_rule_id, "brake-v1");
    assert_eq!(drained[1].policy_version, 2); // P1 from v2 active!
    assert_eq!(drained[1].primary_rule_id, "shadow-v2");
}

// ── Test 7: Compound Nesting DoS Guard & Corrupt Clip Bundle Rejection ──────────────────────────

#[test]
fn test_07_nesting_dos_guard_and_corrupt_bundle_rejection() {
    // Depth == 8 (MAX_TRIGGER_CONDITION_DEPTH) is accepted.
    let mut depth_8 = TriggerCondition::MetricThreshold {
        metric: "x".into(),
        op: ThresholdOp::Gt,
        value: 1.0,
    };
    for _ in 1..MAX_TRIGGER_CONDITION_DEPTH {
        depth_8 = TriggerCondition::CompoundAnd(vec![depth_8]);
    }
    assert_eq!(depth_8.depth(), MAX_TRIGGER_CONDITION_DEPTH);
    assert!(depth_8.validate().is_ok());

    // Depth == 9 MUST be rejected!
    let depth_9 = TriggerCondition::CompoundOr(vec![depth_8]);
    assert_eq!(depth_9.depth(), MAX_TRIGGER_CONDITION_DEPTH + 1);
    assert!(depth_9.validate().is_err());

    // Empty CompoundAnd / CompoundOr rejected.
    assert!(TriggerCondition::CompoundAnd(vec![]).validate().is_err());
    assert!(TriggerCondition::CompoundOr(vec![]).validate().is_err());

    // NaN / negative thresholds rejected.
    assert!(
        TriggerCondition::HumanSteeringOverride {
            min_torque_nm: f64::NAN
        }
        .validate()
        .is_err()
    );
    assert!(
        TriggerCondition::MetricThreshold {
            metric: "m".into(),
            op: ThresholdOp::Ge,
            value: f64::INFINITY
        }
        .validate()
        .is_err()
    );

    // Wide AST fanout bomb (> 256 nodes) rejected.
    let leaves: Vec<TriggerCondition> = (0..300)
        .map(|i| TriggerCondition::MetricThreshold {
            metric: format!("m{i}"),
            op: ThresholdOp::Gt,
            value: 0.0,
        })
        .collect();
    assert!(TriggerCondition::CompoundOr(leaves).validate().is_err());

    // Corrupt TDFR clip bundle gauntlet:
    // 1. Empty / truncated
    assert!(decode_clip_bundle(&[], "f", "v", None).is_err());
    assert!(decode_clip_bundle(&[0u8; 83], "f", "v", None).is_err());

    // Build valid baseline unencrypted bundle to mutate cleanly.
    let valid_bundle = ClipBundle {
        clip_id: [0u8; 32],
        fleet_id: "fleet-x".into(),
        vehicle_or_node_id: "veh-x".into(),
        policy_id: "pol-x".into(),
        policy_version: 1,
        primary_rule_id: "rule-x".into(),
        trigger_events: Vec::new(),
        priority: 1,
        triggered_at_ms: 1234,
        window_start_ms: 1000,
        window_end_ms: 1500,
        frames: vec![RecorderFrame::new(1234, FrameModality::Imu, b"imu".to_vec())],
    };
    let good = encode_clip_bundle(&valid_bundle, None, false).unwrap();

    // 2. Bad magic
    let mut bad_magic = good.clone();
    bad_magic[0] = b'X';
    recompute_tdfr_crc(&mut bad_magic);
    assert!(decode_clip_bundle(&bad_magic, "fleet-x", "veh-x", None).is_err());

    // 3. Unsupported version
    let mut bad_ver = good.clone();
    bad_ver[4..6].copy_from_slice(&2u16.to_le_bytes());
    recompute_tdfr_crc(&mut bad_ver);
    assert!(decode_clip_bundle(&bad_ver, "fleet-x", "veh-x", None).is_err());

    // 4. Unknown flags
    let mut bad_flags = good.clone();
    let unknown_flags = TDFR_FLAG_ENCRYPTED | TDFR_FLAG_LZ4 | 0x0080;
    bad_flags[6..8].copy_from_slice(&unknown_flags.to_le_bytes());
    recompute_tdfr_crc(&mut bad_flags);
    assert!(decode_clip_bundle(&bad_flags, "fleet-x", "veh-x", None).is_err());

    // 5. Non-zero reserved bytes
    let mut bad_res = good.clone();
    bad_res[49] = 1;
    recompute_tdfr_crc(&mut bad_res);
    assert!(decode_clip_bundle(&bad_res, "fleet-x", "veh-x", None).is_err());

    // 6. Non-zero nonce on unencrypted clip
    let mut bad_nonce = good.clone();
    bad_nonce[52] = 0xAA;
    recompute_tdfr_crc(&mut bad_nonce);
    assert!(decode_clip_bundle(&bad_nonce, "fleet-x", "veh-x", None).is_err());

    // 7. Trailing garbage bytes
    let mut trailing = good.clone();
    trailing.push(0x00);
    assert!(decode_clip_bundle(&trailing, "fleet-x", "veh-x", None).is_err());

    // 8. Tampered inner payload with recomputed CRC -> caught by BLAKE3 clip_id check!
    let mut tampered_body = good.clone();
    tampered_body[TDFR_HEADER_BYTES + 2] ^= 0xFF;
    recompute_tdfr_crc(&mut tampered_body);
    assert!(decode_clip_bundle(&tampered_body, "fleet-x", "veh-x", None).is_err());
}

// ── Test 8: All 8 Modalities + 8-Camera Ring + Entropy Seeding & Key Rotation ───────────────────

#[test]
fn test_08_multimodal_8cam_ring_key_rotation_and_wasm_entropy_seeding() {
    // Exercise explicit CSPRNG seeding path used by bare wasm32-unknown-unknown deployments.
    xchacha20::seed_edge_entropy(b"wasm-crypto-getRandomValues-32-bytes-seed-0123456789").unwrap();

    let key_v1 = EdgeEncryptionKey::from_hex(
        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
    )
    .unwrap();
    let key_v2 = EdgeEncryptionKey::from_hex(
        "f1f2f3f4f5f6f7f8f9fafbfcfdfeff00112233445566778899aabbccddeeff01",
    )
    .unwrap();

    let mut rec = EdgeFlightRecorder::new(FlightRecorderConfig {
        vehicle_or_node_id: "fsd-8cam-ring".into(),
        fleet_id: "fleet-global".into(),
        max_ring_bytes: 8 * 1024 * 1024,
        max_ring_duration_ms: 30_000,
        max_frozen_clips: 16,
        max_upload_queue_bytes: 16 * 1024 * 1024,
        encryption_key: Some(key_v1.clone()),
        compress_clips: true,
    })
    .unwrap();

    let policy = TriggerPolicy::new(
        "8cam-pol",
        1,
        vec![make_rule(
            "manual-mark",
            TriggerCondition::MetricThreshold {
                metric: "manual_save".into(),
                op: ThresholdOp::Eq,
                value: 1.0,
            },
            0,
            1_000,
            0,
            100,
            100,
        )],
    )
    .unwrap();
    rec.deploy_trigger_policy(policy).unwrap();

    // Feed all 8 surround cameras + every other FrameModality variant!
    for cam in 0..8u8 {
        rec.ingest_frame(RecorderFrame::new(
            1_000 + cam as i64,
            FrameModality::Camera(cam),
            vec![cam; 256],
        ))
        .unwrap();
    }
    let other_modalities = [
        FrameModality::Lidar,
        FrameModality::CanBus,
        FrameModality::Imu,
        FrameModality::Audio,
        FrameModality::PlannerAction,
        FrameModality::ShadowPolicyOutput,
        FrameModality::VoiceTurn,
    ];
    for (idx, modality) in other_modalities.into_iter().enumerate() {
        rec.ingest_frame(RecorderFrame::new(
            1_010 + idx as i64,
            modality,
            vec![0x77; 128],
        ))
        .unwrap();
    }

    // Trigger clip 1 under key_v1 (post_trigger_ms = 0 -> immediate freeze!).
    let ev1 = rec
        .ingest_frame(
            RecorderFrame::new(1_050, FrameModality::PlannerAction, b"save-1".to_vec())
                .with_metric("manual_save", 1.0),
        )
        .unwrap();
    assert_eq!(ev1.len(), 1);
    assert_eq!(rec.pending_clip_count(), 0);

    // Rotate encryption key to key_v2 and trigger clip 2!
    rec.rotate_encryption_key(Some(key_v2.clone()));
    let ev2 = rec
        .ingest_frame(
            RecorderFrame::new(1_200, FrameModality::PlannerAction, b"save-2".to_vec())
                .with_metric("manual_save", 1.0),
        )
        .unwrap();
    assert_eq!(ev2.len(), 1);

    let batch = rec.drain_upload_batch(16 * 1024 * 1024);
    assert_eq!(batch.len(), 2);
    // Newest triggered_at_ms DESC first -> clip 2 (t=1_200, key_v2), then clip 1 (t=1_050, key_v1).
    let clip2 = &batch[0];
    let clip1 = &batch[1];

    // Cross-key decode must fail; matching key succeeds!
    assert!(clip2.decode(Some(&key_v1)).is_err());
    assert!(clip1.decode(Some(&key_v2)).is_err());

    let decoded1 = clip1.decode(Some(&key_v1)).unwrap();
    let decoded2 = clip2.decode(Some(&key_v2)).unwrap();

    // Verify all 8 cameras + all 7 non-camera modalities survived exact round-trip!
    for cam in 0..8u8 {
        assert!(
            decoded1
                .frames
                .iter()
                .any(|f| f.modality == FrameModality::Camera(cam) && f.payload == vec![cam; 256])
        );
    }
    for modality in other_modalities {
        assert!(decoded1.frames.iter().any(|f| f.modality == modality));
    }
    assert!(decoded2.frames.iter().any(|f| f.payload == b"save-2"));
}

// ── Test 9: LTE vs Wi-Fi Priority-Capped Drain & Cloud Sync Bundle Parity ───────────────────────

#[test]
fn test_09_lte_vs_wifi_tiered_drain_and_cloud_sync_parity() {
    let key = EdgeEncryptionKey::from_bytes([0x5Cu8; 32]);
    let mut rec = EdgeFlightRecorder::new(FlightRecorderConfig {
        vehicle_or_node_id: "semi-truck-09".into(),
        fleet_id: "freight-fleet".into(),
        max_ring_bytes: 8 * 1024 * 1024,
        max_ring_duration_ms: 60_000,
        max_frozen_clips: 32,
        max_upload_queue_bytes: 16 * 1024 * 1024,
        encryption_key: Some(key.clone()),
        compress_clips: true,
    })
    .unwrap();

    let policy = TriggerPolicy::new(
        "lte-wifi-tiers",
        1,
        vec![
            make_rule(
                "p0-crash-avoid",
                TriggerCondition::TimeToCollisionBelow {
                    max_ttc_s: 0.8,
                    min_ego_speed_mps: 10.0,
                },
                0,
                200,
                0,
                100,
                100,
            ),
            make_rule(
                "p1-shadow-miss",
                TriggerCondition::ShadowPolicyDivergence {
                    min_l2: 2.0,
                    consecutive_frames: 1,
                },
                1,
                200,
                0,
                100,
                100,
            ),
            make_rule(
                "p3-cabin-diag",
                TriggerCondition::MetricThreshold {
                    metric: "cabin_temp".into(),
                    op: ThresholdOp::Gt,
                    value: 40.0,
                },
                3,
                200,
                0,
                100,
                100,
            ),
        ],
    )
    .unwrap();
    rec.deploy_trigger_policy(policy).unwrap();

    rec.ingest_frame(
        RecorderFrame::new(1_000, FrameModality::CanBus, vec![1; 512])
            .with_metric("cabin_temp", 44.0),
    )
    .unwrap();
    rec.ingest_frame(
        RecorderFrame::new(2_000, FrameModality::ShadowPolicyOutput, vec![2; 512])
            .with_metric("shadow_l2_divergence", 3.1),
    )
    .unwrap();
    rec.ingest_frame(
        RecorderFrame::new(3_000, FrameModality::Lidar, vec![3; 512])
            .with_metric("ttc_s", 0.4)
            .with_metric("ego_speed_mps", 22.0),
    )
    .unwrap();

    // Metered LTE link: upload ONLY P0/P1 safety & shadow clips (`max_priority = 1`), holding P3!
    let lte = rec.drain_upload_batch_with_max_priority(2 * 1024 * 1024, 1);
    assert_eq!(lte.len(), 2);
    assert_eq!(lte[0].priority, 0);
    assert_eq!(lte[1].priority, 1);
    assert_eq!(rec.upload_queue().len(), 1, "P3 clip stays queued for Wi-Fi");

    // Re-encode decoded bundle on cloud side and confirm exact deterministic BLAKE3 clip_id parity!
    let decoded = lte[0].decode(Some(&key)).unwrap();
    assert_eq!(decoded.compute_clip_id().unwrap(), lte[0].clip_id);
    assert_eq!(lte[0].clip_id_hex().len(), 64);
    let reencoded = encode_clip_bundle(&decoded, Some(&key), true).unwrap();
    let redecoded =
        decode_clip_bundle(&reencoded, "freight-fleet", "semi-truck-09", Some(&key)).unwrap();
    assert_eq!(redecoded, decoded);

    for c in &lte {
        assert!(rec.ack_uploaded(c.clip_id));
    }

    // Back at depot on Wi-Fi: drain remaining P3 telemetry!
    let wifi = rec.drain_upload_batch(16 * 1024 * 1024);
    assert_eq!(wifi.len(), 1);
    assert_eq!(wifi[0].priority, 3);
    assert!(rec.ack_uploaded(wifi[0].clip_id));
    assert_eq!(rec.stats().clips_acked, 3);
}

// ── Test 10: Out-of-Order Multi-Sensor Chronology & Non-Short-Circuiting Compound State ─────────

#[test]
fn test_10_out_of_order_sensor_chronology_and_compound_stateful_shadow_streak() {
    let mut rec = EdgeFlightRecorder::new(FlightRecorderConfig {
        vehicle_or_node_id: "drone-x4".into(),
        fleet_id: "aerial-fleet".into(),
        max_ring_bytes: 4 * 1024 * 1024,
        max_ring_duration_ms: 30_000,
        max_frozen_clips: 16,
        max_upload_queue_bytes: 8 * 1024 * 1024,
        encryption_key: None,
        compress_clips: false,
    })
    .unwrap();

    // CompoundAnd puts a false-initially condition BEFORE ShadowPolicyDivergence:
    // the shadow divergence streak MUST still accumulate across frames 1..3 so that when
    // altitude_m >= 50.0 becomes true on frame 3, the compound trigger fires!
    let policy = TriggerPolicy::new(
        "compound-stateful",
        1,
        vec![make_rule(
            "high-alt-shadow-div",
            TriggerCondition::CompoundAnd(vec![
                TriggerCondition::MetricThreshold {
                    metric: "altitude_m".into(),
                    op: ThresholdOp::Ge,
                    value: 50.0,
                },
                TriggerCondition::ShadowPolicyDivergence {
                    min_l2: 1.5,
                    consecutive_frames: 3,
                },
            ]),
            1,
            200,
            100,
            500,
            20,
        )],
    )
    .unwrap();
    rec.deploy_trigger_policy(policy).unwrap();

    // Interleave slightly out-of-order sensor timestamps (Camera arrives 5 ms late).
    rec.ingest_frame(RecorderFrame::new(1_010, FrameModality::Imu, b"imu-1010".to_vec()))
        .unwrap();
    rec.ingest_frame(RecorderFrame::new(
        1_005,
        FrameModality::Camera(0),
        b"cam-1005".to_vec(),
    ))
    .unwrap();

    // Frame 1 & 2: altitude_m < 50 (left child false), shadow_l2_divergence >= 1.5 (streak = 1, 2).
    assert!(
        rec.ingest_frame(
            RecorderFrame::new(1_020, FrameModality::ShadowPolicyOutput, b"sh1".to_vec())
                .with_metric("altitude_m", 30.0)
                .with_metric("shadow_l2_divergence", 2.0)
        )
        .unwrap()
        .is_empty()
    );
    assert!(
        rec.ingest_frame(
            RecorderFrame::new(1_040, FrameModality::ShadowPolicyOutput, b"sh2".to_vec())
                .with_metric("altitude_m", 45.0)
                .with_metric("shadow_l2_divergence", 2.2)
        )
        .unwrap()
        .is_empty()
    );

    // Frame 3: altitude_m >= 50 AND streak hits 3 -> MUST fire!
    let evs = rec
        .ingest_frame(
            RecorderFrame::new(1_060, FrameModality::ShadowPolicyOutput, b"sh3".to_vec())
                .with_metric("altitude_m", 62.0)
                .with_metric("shadow_l2_divergence", 2.4),
        )
        .unwrap();
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].rule_id, "high-alt-shadow-div");

    // Finalize post-trigger window at t = 1_200.
    rec.ingest_frame(RecorderFrame::new(1_200, FrameModality::Imu, b"done".to_vec()))
        .unwrap();

    let clips = rec.drain_upload_batch(8 * 1024 * 1024);
    assert_eq!(clips.len(), 1);
    let bundle = clips[0].decode(None).unwrap();
    let ts: Vec<i64> = bundle.frames.iter().map(|f| f.timestamp_ms).collect();
    assert_eq!(
        ts,
        vec![1_005, 1_010, 1_020, 1_040, 1_060],
        "frozen clip frames must be sorted in canonical chronological order"
    );
}
