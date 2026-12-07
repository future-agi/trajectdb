//! Reproducible Release Benchmark for TrajectDB v1.9.0 Track 5:
//! Tesla-Grade Shadow-Mode Edge Flight-Data-Recorder & Fleet Trigger Engine.
//!
//! Simulates a realistic 8-camera + LiDAR + 100 Hz CAN + 1 kHz IMU + 10 Hz Shadow-Policy
//! autonomous vehicle telemetry stream (100,000 frames) and measures:
//! 1. Rolling ring ingest + inline fleet trigger evaluation throughput (`frames/s`, `us/frame`).
//! 2. End-to-end streaming with live Shadow-Mode / TTC / steering / brake triggers and on-vehicle
//!    `TDFR` v1 `XChaCha20-Poly1305` clip encryption.
//! 3. Dedicated clip freeze + `XChaCha20-Poly1305` AEAD seal & verify/decrypt throughput (`MB/s`).
//! 4. Cloud storage & LTE bandwidth savings vs continuous raw sensor upload.
//!
//! Usage:
//!   cargo run --locked --release --example bench_flight_recorder

use std::hint::black_box;
use std::time::Instant;

use trajectdb::edge_flight_recorder::{
    EdgeEncryptionKey, EdgeFlightRecorder, FlightRecorderConfig, FrameModality, RecorderFrame,
    TriggerCondition, TriggerPolicy, TriggerRule, decode_clip_bundle, encode_clip_bundle,
};

const TARGET_FRAMES: usize = 100_000;

/// Deterministic fast PRNG (xorshift64*) for reproducible semi-compressible camera/LiDAR payloads.
fn fill_sensor_payload(buf: &mut [u8], mut seed: u64, compressibility_stride: usize) {
    let mut i = 0usize;
    while i < buf.len() {
        seed ^= seed >> 12;
        seed ^= seed << 25;
        seed ^= seed >> 27;
        let word = seed.wrapping_mul(0x2545_F491_4F6C_DD1D);
        let b = (word & 0xFF) as u8;
        let run = compressibility_stride.min(buf.len() - i);
        for slot in &mut buf[i..i + run] {
            *slot = b;
        }
        i += run;
    }
}

fn build_fleet_policy() -> TriggerPolicy {
    let mut policy = TriggerPolicy::new(
        "tesla-fsd-shadow-v190",
        1,
        vec![
            TriggerRule {
                rule_id: "p0-steering-override".into(),
                condition: TriggerCondition::HumanSteeringOverride { min_torque_nm: 3.5 },
                priority: 0,
                pre_trigger_ms: 2_500,
                post_trigger_ms: 1_500,
                cooldown_ms: 5_000,
                max_clips_per_hour: 30,
            },
            TriggerRule {
                rule_id: "p0-brake-override".into(),
                condition: TriggerCondition::HumanBrakeOverride { min_decel_mps2: 4.5 },
                priority: 0,
                pre_trigger_ms: 2_000,
                post_trigger_ms: 1_000,
                cooldown_ms: 5_000,
                max_clips_per_hour: 30,
            },
            TriggerRule {
                rule_id: "p0-ttc-highway".into(),
                condition: TriggerCondition::TimeToCollisionBelow {
                    max_ttc_s: 1.0,
                    min_ego_speed_mps: 15.0,
                },
                priority: 0,
                pre_trigger_ms: 2_500,
                post_trigger_ms: 1_500,
                cooldown_ms: 5_000,
                max_clips_per_hour: 30,
            },
            TriggerRule {
                rule_id: "p1-shadow-divergence".into(),
                condition: TriggerCondition::ShadowPolicyDivergence {
                    min_l2: 2.0,
                    consecutive_frames: 4,
                },
                priority: 1,
                pre_trigger_ms: 2_000,
                post_trigger_ms: 1_500,
                cooldown_ms: 5_000,
                max_clips_per_hour: 60,
            },
        ],
    )
    .expect("valid fleet policy");
    policy
        .sign(b"trajectdb-fleet-bench-hmac-key")
        .expect("valid fleet signing key");
    policy
}

/// Generate a deterministic 100,000-frame 8-camera + LiDAR + 100 Hz CAN + 1 kHz IMU +
/// 10 Hz Planner/Shadow AV stream (~73 seconds of driving).
fn generate_av_stream(inject_triggers: bool) -> (Vec<RecorderFrame>, usize) {
    let mut frames = Vec::with_capacity(TARGET_FRAMES);
    let mut raw_payload_bytes = 0usize;

    // Pre-built template payloads (varied slightly per frame to stay realistic while fast to generate)
    let mut cam_templates = vec![vec![0u8; 4_096]; 8];
    for (cam, tpl) in cam_templates.iter_mut().enumerate() {
        fill_sensor_payload(tpl, 0xCAFE_0000 + cam as u64, 4);
    }
    let mut lidar_template = vec![0u8; 8_192];
    fill_sensor_payload(&mut lidar_template, 0x11DA_1234, 8);
    let can_template = vec![0x22u8; 96];
    let imu_template = vec![0x33u8; 64];
    let policy_template = vec![0x44u8; 256];

    let mut ms: i64 = 0;
    while frames.len() < TARGET_FRAMES {
        // 1 kHz IMU (every 1 ms)
        if frames.len() < TARGET_FRAMES {
            raw_payload_bytes += imu_template.len();
            frames.push(RecorderFrame::new(ms, FrameModality::Imu, imu_template.clone()));
        }

        // 100 Hz CAN bus (every 10 ms)
        if ms % 10 == 0 && frames.len() < TARGET_FRAMES {
            let mut f = RecorderFrame::new(ms, FrameModality::CanBus, can_template.clone())
                .with_metric("ego_speed_mps", 28.0);
            if inject_triggers && ms == 40_800 {
                // Human steering disengagement 800 ms after highway TTC cut-in -> overlaps & merges!
                f = f.with_metric("steering_override", -5.4);
            }
            if inject_triggers && ms == 62_000 {
                // Hard human brake override
                f = f.with_metric("brake_override", 6.8);
            }
            raw_payload_bytes += f.payload.len();
            frames.push(f);
        }

        // 8-Camera surround ring at 30 Hz per camera (every ~33 ms -> emit all 8 cams at 0, 33, 66 ms)
        if (ms % 100 == 0 || ms % 100 == 33 || ms % 100 == 66) && frames.len() < TARGET_FRAMES {
            for (cam_idx, tpl) in cam_templates.iter().enumerate() {
                if frames.len() >= TARGET_FRAMES {
                    break;
                }
                let mut payload = tpl.clone();
                // Stamp frame timestamp bytes so each frame is distinct.
                payload[0..8].copy_from_slice(&ms.to_le_bytes());
                raw_payload_bytes += payload.len();
                frames.push(RecorderFrame::new(
                    ms,
                    FrameModality::Camera(cam_idx as u8),
                    payload,
                ));
            }
        }

        // 10 Hz LiDAR + PlannerAction + ShadowPolicyOutput (every 100 ms)
        if ms % 100 == 0 {
            if frames.len() < TARGET_FRAMES {
                let mut payload = lidar_template.clone();
                payload[0..8].copy_from_slice(&ms.to_le_bytes());
                let mut f = RecorderFrame::new(ms, FrameModality::Lidar, payload);
                if inject_triggers && ms == 40_000 {
                    // Sudden highway cut-in -> TTC drops to 0.75 s at 28 m/s!
                    f = f.with_metric("ttc_s", 0.75);
                }
                raw_payload_bytes += f.payload.len();
                frames.push(f);
            }
            if frames.len() < TARGET_FRAMES {
                raw_payload_bytes += policy_template.len();
                frames.push(RecorderFrame::new(
                    ms,
                    FrameModality::PlannerAction,
                    policy_template.clone(),
                ));
            }
            if frames.len() < TARGET_FRAMES {
                let divergence = if inject_triggers && (18_000..=18_300).contains(&ms) {
                    2.6 // 4 consecutive Shadow-Mode divergence frames -> triggers P1 clip!
                } else {
                    0.18
                };
                let f = RecorderFrame::new(
                    ms,
                    FrameModality::ShadowPolicyOutput,
                    policy_template.clone(),
                )
                .with_metric("shadow_l2_divergence", divergence);
                raw_payload_bytes += f.payload.len();
                frames.push(f);
            }
        }

        ms += 1;
    }

    (frames, raw_payload_bytes)
}

fn main() {
    println!("==========================================================================================");
    println!("TrajectDB v1.9.0 Track 5 — Edge Flight-Data-Recorder & Fleet Shadow-Mode Trigger Benchmark");
    println!("Stream: 8-Cam (30Hz x 8) + LiDAR (10Hz) + CAN (100Hz) + IMU (1kHz) + Shadow Policy (10Hz)");
    println!("==========================================================================================");

    let key = EdgeEncryptionKey::from_bytes([0x5Au8; 32]);

    // ── Benchmark 1: Pure Ring Ingest + Inline Trigger Evaluation (100,000 frames, no triggers) ─
    let (steady_frames, steady_raw_bytes) = generate_av_stream(false);
    let mut steady_rec = EdgeFlightRecorder::new(FlightRecorderConfig {
        vehicle_or_node_id: "hw4-model-y-001".into(),
        fleet_id: "fleet-fsd-us".into(),
        max_ring_bytes: 64 * 1024 * 1024,
        max_ring_duration_ms: 60_000,
        max_frozen_clips: 64,
        max_upload_queue_bytes: 128 * 1024 * 1024,
        encryption_key: Some(key.clone()),
        compress_clips: true,
    })
    .unwrap();
    steady_rec
        .deploy_signed_trigger_policy(build_fleet_policy(), b"trajectdb-fleet-bench-hmac-key")
        .unwrap();

    let t0 = Instant::now();
    for frame in steady_frames {
        let evs = steady_rec.ingest_frame(frame).unwrap();
        black_box(evs.len());
    }
    let steady_elapsed = t0.elapsed();
    let steady_secs = steady_elapsed.as_secs_f64();
    let steady_fps = TARGET_FRAMES as f64 / steady_secs;
    let steady_us_per_frame = (steady_secs * 1_000_000.0) / TARGET_FRAMES as f64;
    let steady_mb_s = (steady_raw_bytes as f64 / (1024.0 * 1024.0)) / steady_secs;
    let steady_stats = steady_rec.stats();

    println!("\n[1] Steady-State Ring Ingest + Inline Fleet Trigger Evaluation ({TARGET_FRAMES} frames)");
    println!(
        "    Elapsed:           {:.2} ms ({:.2} us/frame)",
        steady_secs * 1000.0,
        steady_us_per_frame
    );
    println!("    Ingest throughput: {:.0} frames/s ({:.1} MiB/s raw sensor stream)", steady_fps, steady_mb_s);
    println!(
        "    Ring RAM ceiling:  {:.2} MiB peak / {:.2} MiB cap (evicted {} byte, {} duration)",
        steady_stats.ring_peak_bytes as f64 / (1024.0 * 1024.0),
        steady_rec.config().max_ring_bytes as f64 / (1024.0 * 1024.0),
        steady_stats.frames_evicted_bytes,
        steady_stats.frames_evicted_duration
    );

    // ── Benchmark 2: Live Shadow-Mode + Safety Triggers + Encrypted TDFR Clip Freezing ─────────
    let (live_frames, live_raw_bytes) = generate_av_stream(true);
    let mut live_rec = EdgeFlightRecorder::new(FlightRecorderConfig {
        vehicle_or_node_id: "hw4-model-y-001".into(),
        fleet_id: "fleet-fsd-us".into(),
        max_ring_bytes: 64 * 1024 * 1024,
        max_ring_duration_ms: 60_000,
        max_frozen_clips: 64,
        max_upload_queue_bytes: 128 * 1024 * 1024,
        encryption_key: Some(key.clone()),
        compress_clips: true,
    })
    .unwrap();
    live_rec
        .deploy_signed_trigger_policy(build_fleet_policy(), b"trajectdb-fleet-bench-hmac-key")
        .unwrap();

    let t1 = Instant::now();
    for frame in live_frames {
        let evs = live_rec.ingest_frame(frame).unwrap();
        black_box(evs.len());
    }
    let _flushed = live_rec.flush_pending_clips().unwrap();
    let live_elapsed = t1.elapsed();
    let live_secs = live_elapsed.as_secs_f64();
    let live_stats = live_rec.stats();

    let savings_pct =
        (1.0 - (live_stats.frozen_sealed_bytes_total as f64 / live_raw_bytes as f64)) * 100.0;
    let compression_x = live_raw_bytes as f64 / live_stats.frozen_sealed_bytes_total.max(1) as f64;

    println!("\n[2] Live Shadow-Mode & Safety Trigger Stream ({TARGET_FRAMES} frames + XChaCha20-Poly1305 Sealing)");
    println!(
        "    End-to-end time:   {:.2} ms ({:.0} frames/s, {:.2} us/frame)",
        live_secs * 1000.0,
        TARGET_FRAMES as f64 / live_secs,
        (live_secs * 1_000_000.0) / TARGET_FRAMES as f64
    );
    println!(
        "    Triggers fired:    {} (merged: {}) -> {} encrypted TDFR v1 clips frozen",
        live_stats.triggers_fired, live_stats.triggers_merged, live_stats.clips_frozen
    );
    println!(
        "    Continuous stream: {:.2} MiB raw  ->  Uploaded encrypted clips: {:.2} MiB sealed",
        live_raw_bytes as f64 / (1024.0 * 1024.0),
        live_stats.frozen_sealed_bytes_total as f64 / (1024.0 * 1024.0)
    );
    println!(
        "    Bandwidth savings: {:.2}% saved ({:.1}x reduction vs continuous cloud upload!)",
        savings_pct, compression_x
    );

    // Drain priority clips for LTE cellular budget (2 MiB) vs Wi-Fi remainder
    let lte_clips = live_rec.drain_upload_batch_with_max_priority(2 * 1024 * 1024, 0);
    let wifi_clips = live_rec.drain_upload_batch(128 * 1024 * 1024);
    println!(
        "    Priority upload:   LTE P0 batch = {} clips ({:.2} MiB), Wi-Fi remaining = {} clips ({:.2} MiB)",
        lte_clips.len(),
        lte_clips.iter().map(|c| c.sealed_len()).sum::<usize>() as f64 / (1024.0 * 1024.0),
        wifi_clips.len(),
        wifi_clips.iter().map(|c| c.sealed_len()).sum::<usize>() as f64 / (1024.0 * 1024.0),
    );

    // ── Benchmark 3: Dedicated Clip Freeze + XChaCha20-Poly1305 Seal & Decrypt Throughput ──────
    let sample_clip = lte_clips
        .first()
        .or_else(|| wifi_clips.first())
        .expect("at least one frozen clip");
    let sample_bundle = sample_clip
        .decode(Some(&key))
        .expect("decode frozen clip");
    let raw_clip_bytes: usize = sample_bundle.frames.iter().map(|f| f.payload.len()).sum();

    println!(
        "\n[3] Clip Freeze + XChaCha20-Poly1305 Encryption & Decryption Throughput (clip = {} frames, {:.2} MiB raw)",
        sample_bundle.frames.len(),
        raw_clip_bytes as f64 / (1024.0 * 1024.0)
    );
    println!(
        "    {:<24} {:>12} {:>14} {:>14}",
        "Mode", "Wire MiB", "Encrypt MB/s", "Decrypt MB/s"
    );
    println!("    {}", "-".repeat(68));

    for (label, compress) in [
        ("XChaCha20 (raw)", false),
        ("XChaCha20 + LZ4", true),
    ] {
        let iters = 25usize;
        let mut last_sealed = Vec::new();
        let te = Instant::now();
        for _ in 0..iters {
            last_sealed = encode_clip_bundle(&sample_bundle, Some(&key), compress).unwrap();
            black_box(last_sealed.len());
        }
        let enc_s = te.elapsed().as_secs_f64();
        let enc_mb_s = ((raw_clip_bytes * iters) as f64 / (1024.0 * 1024.0)) / enc_s;

        let td = Instant::now();
        for _ in 0..iters {
            let dec = decode_clip_bundle(
                black_box(&last_sealed),
                &sample_bundle.fleet_id,
                &sample_bundle.vehicle_or_node_id,
                Some(&key),
            )
            .unwrap();
            black_box(dec.frames.len());
        }
        let dec_s = td.elapsed().as_secs_f64();
        let dec_mb_s = ((raw_clip_bytes * iters) as f64 / (1024.0 * 1024.0)) / dec_s;

        println!(
            "    {:<24} {:>12.2} {:>14.1} {:>14.1}",
            label,
            last_sealed.len() as f64 / (1024.0 * 1024.0),
            enc_mb_s,
            dec_mb_s
        );
    }

    println!("==========================================================================================");
}
