//! End-to-End Integration & Hardening Verification Suite for TrajectDB v1.9.0:
//! - `PC01` Pure-Rust Lossless 3D LiDAR / Point-Cloud Codec & O(1) 3D Spatial Engine
//! - `TA01` Pure-Rust FLAC-Class Lossless Audio Codec & Real-Time `VoiceStreamAnalyzer`
//! - Native ROS 2 / Foxglove `MCAP` v0 Binary Reader/Writer & Nanosecond `ASOF` Sync
//! - `MINE SCENARIOS` Multimodal Hard-Scenario Miner & Arrow IPC / LeRobot v3 / WebDataset Exporters

use std::collections::BTreeMap;
use std::time::Instant;

use arrow_array::{Array, BooleanArray, Float64Array, StringArray};

use trajectdb::codec::audio_lossless::{
    TA01_MAGIC, VadConfig, VoiceChannel, VoiceEventKind, VoiceStreamAnalyzer, VoiceTurnEvent,
    decode_pcm16, decode_pcm24, encode_pcm16, encode_pcm24, inspect_audio_header, sha256_pcm16,
    sha256_pcm24,
};
use trajectdb::codec::pointcloud::{
    LidarPoint, MAX_POINTS_PER_SWEEP, PC01_FLAG_HAS_NON_FINITE, PC01_FLAG_MORTON_SORTED,
    PC01_HEADER_LEN, PC01_MAGIC, decode_lidar_lossless, decode_quantized_mm, decode_xyz_lossless,
    decode_xyz_quantized_mm, deinterleave_bits_21, distance_3d, encode_lidar_lossless,
    encode_morton_octree_mm, encode_quantized_mm, encode_xyz_lossless, encode_xyz_quantized_mm,
    filter_points_within_radius, inspect_header, interleave_bits_21, min_distance_to_bbox,
    sha256_lidar_points, sha256_xyz_points, st_within_bbox,
};
use trajectdb::ingest::mcap::{
    AsofMode, AsofSyncConfig, MAX_MCAP_CHUNK_UNCOMPRESSED, MCAP_MAGIC, McapCompression, McapHeader,
    McapMessage, McapWriteOptions, McapWriter, OP_CHUNK, crc32_ieee, read_mcap,
    sync_multi_sensor_episode,
};
use trajectdb::model::ids::TraceId;
use trajectdb::query::scenario_mining::{
    EmbeddingConstraint, MetricOp, PredicateMatchMode, ScenarioEpisode, ScenarioFrame,
    ScenarioPredicate, ScenarioQuery, SpatialConstraint, export_clips_arrow_ipc,
    export_lerobot_v3_manifest, export_webdataset_tar, mine_scenarios, read_clips_arrow_ipc,
};

fn build_realistic_lidar_sweep(
    rings: u8,
    az_steps: usize,
    quantized_mm: bool,
    ego_offset: [f32; 3],
) -> Vec<LidarPoint> {
    let mut pts = Vec::with_capacity((rings as usize) * az_steps);
    for r in 0..rings {
        let el = -0.32_f64 + (r as f64 / rings.max(1) as f64) * 0.52_f64;
        let cos_el = el.cos();
        let sin_el = el.sin();
        for a in 0..az_steps {
            let az = (a as f64 / az_steps as f64) * std::f64::consts::TAU;
            let range = if sin_el < -0.04 {
                (-1.75 / sin_el).min(50.0)
            } else {
                22.0 + 5.0 * (az * 4.0).sin() + 1.2 * (r as f64 * 0.08).cos()
            };
            let mut x = (range * cos_el * az.cos()) as f32 + ego_offset[0];
            let mut y = (range * cos_el * az.sin()) as f32 + ego_offset[1];
            let mut z = (range * sin_el) as f32 + ego_offset[2];
            if quantized_mm {
                x = (x * 1000.0).round() / 1000.0;
                y = (y * 1000.0).round() / 1000.0;
                z = (z * 1000.0).round() / 1000.0;
            }
            pts.push(LidarPoint {
                x,
                y,
                z,
                intensity: (900 + ((a * 2 + r as usize * 5) % 96)) as u16,
                ring: r,
                timestamp_offset_us: (a as u32) * 98 + (r as u32),
            });
        }
    }
    pts
}

fn build_realistic_speech_pcm16(sample_rate: u32, seconds: usize) -> Vec<i16> {
    let total = (sample_rate as usize) * seconds;
    let mut out = Vec::with_capacity(total);
    for i in 0..total {
        let t = (i as f64) / (sample_rate as f64);
        let syllable = (0.5 + 0.5 * (std::f64::consts::TAU * 3.8 * t).sin()).powf(1.4);
        let pause = if ((t * 1.1) as usize).is_multiple_of(4) {
            0.015
        } else {
            1.0
        };
        let f0 = 148.0 + 24.0 * (std::f64::consts::TAU * 1.1 * t).sin();
        let ph = std::f64::consts::TAU * f0 * t;
        let sig = 0.54 * ph.sin()
            + 0.26 * (2.0 * ph).sin()
            + 0.13 * (3.0 * ph).sin()
            + 0.05 * (4.0 * ph).sin();
        out.push((sig * syllable * pause * 15_000.0).round().clamp(-32768.0, 32767.0) as i16);
    }
    out
}

#[test]
fn test_e2e_01_pc01_bit_exact_lidar_and_xyz_sha256_roundtrip() {
    // 1. 128-beam millimeter-quantized LiDAR sweep (131,072 points -> >= 4x bit-exact lossless!)
    let mut sweep = build_realistic_lidar_sweep(128, 1024, true, [0.0, 0.0, 0.0]);
    // Inject explicit -0.0 bit pattern to prove IEEE-754 bit exactness!
    sweep[0].x = -0.0_f32;
    let raw_bytes = sweep.len() * LidarPoint::RAW_BYTES;
    let expected_sha = sha256_lidar_points(&sweep);

    let encoded = encode_lidar_lossless(&sweep).unwrap();
    assert_eq!(&encoded[0..4], PC01_MAGIC);
    let ratio = (raw_bytes as f64) / (encoded.len() as f64);
    assert!(
        ratio >= 4.0,
        "PC01 bit-exact ratio must be >= 4.0x on quantized 128-beam LiDAR, got {ratio:.2}x"
    );

    let hdr_only = inspect_header(&encoded).unwrap();
    assert_eq!(hdr_only.point_count as usize, sweep.len());
    assert_eq!(hdr_only.raw_sha256, expected_sha);

    let (hdr, decoded) = decode_lidar_lossless(&encoded).unwrap();
    assert_eq!(hdr, hdr_only);
    assert_eq!(decoded.len(), sweep.len());
    assert_eq!(sha256_lidar_points(&decoded), expected_sha);
    assert_eq!(decoded[0].x.to_bits(), (-0.0_f32).to_bits());
    assert!(sweep.iter().zip(decoded.iter()).all(|(a, b)| a.bit_eq(b)));

    // 2. Continuous unquantized IEEE-754 trigonometric LiDAR sweep
    let cont = build_realistic_lidar_sweep(64, 512, false, [10.333_333, -4.123_456, 0.777_777]);
    let enc_cont = encode_lidar_lossless(&cont).unwrap();
    let (hdr_c, dec_cont) = decode_lidar_lossless(&enc_cont).unwrap();
    assert_eq!(hdr_c.raw_sha256, sha256_lidar_points(&cont));
    assert!(cont.iter().zip(dec_cont.iter()).all(|(a, b)| a.bit_eq(b)));

    // 3. General [f32; 3] XYZ cloud + empty cloud
    let xyz: Vec<[f32; 3]> = sweep.iter().take(4096).map(|p| [p.x, p.y, p.z]).collect();
    let enc_xyz = encode_xyz_lossless(&xyz).unwrap();
    let (hdr_x, dec_xyz) = decode_xyz_lossless(&enc_xyz).unwrap();
    assert_eq!(hdr_x.raw_sha256, sha256_xyz_points(&xyz));
    assert_eq!(sha256_xyz_points(&dec_xyz), sha256_xyz_points(&xyz));

    let enc_empty = encode_lidar_lossless(&[]).unwrap();
    let (hdr_e, dec_e) = decode_lidar_lossless(&enc_empty).unwrap();
    assert_eq!(hdr_e.point_count, 0);
    assert!(dec_e.is_empty());
}

#[test]
fn test_e2e_02_pc01_quantized_mm_octree_morton_accuracy_and_ratio() {
    let sweep = build_realistic_lidar_sweep(64, 512, false, [0.0, 0.0, 0.0]);
    let raw_bytes = sweep.len() * LidarPoint::RAW_BYTES;

    // 1 mm quantized mode: >= 8x compression & strictly < 0.5 mm axis error
    let enc_1mm = encode_quantized_mm(&sweep, 1.0).unwrap();
    let ratio_1mm = (raw_bytes as f64) / (enc_1mm.len() as f64);
    assert!(
        ratio_1mm >= 8.0,
        "PC01 1mm quantized mode expected >= 8.0x, got {ratio_1mm:.2}x"
    );
    let (_hdr_1mm, dec_1mm) = decode_quantized_mm(&enc_1mm).unwrap();
    assert_eq!(dec_1mm.len(), sweep.len());
    for (orig, rec) in sweep.iter().zip(dec_1mm.iter()) {
        assert!((orig.x - rec.x).abs() <= 0.000_51);
        assert!((orig.y - rec.y).abs() <= 0.000_51);
        assert!((orig.z - rec.z).abs() <= 0.000_51);
    }

    // Explicit 63-bit Morton-Z octree sorting sets PC01_FLAG_MORTON_SORTED
    let enc_morton = encode_morton_octree_mm(&sweep[..4096], 1.0).unwrap();
    let (hdr_m, dec_m) = decode_quantized_mm(&enc_morton).unwrap();
    assert_ne!(hdr_m.flags & PC01_FLAG_MORTON_SORTED, 0);
    assert_eq!(dec_m.len(), 4096);

    // Verify 0.1 mm high-precision XYZ octree mode accuracy (< 0.05 mm per axis!)
    let sample_xyz: Vec<[f32; 3]> = sweep.iter().take(2000).map(|p| [p.x, p.y, p.z]).collect();
    let enc_01mm = encode_xyz_quantized_mm(&sample_xyz, 0.1).unwrap();
    let (hdr_01, dec_01) = decode_xyz_quantized_mm(&enc_01mm).unwrap();
    assert_eq!(dec_01.len(), sample_xyz.len());
    assert!((hdr_01.quant_step_mm - 0.1).abs() < 1e-6);

    // Every original point must match its corresponding quantized grid cell within < 0.055 mm
    let inv = 1000.0_f64 / (hdr_01.quant_step_mm as f64);
    let step_m = (hdr_01.quant_step_mm as f64) * 0.001_f64;
    let mut expected_codes: Vec<u64> = sample_xyz
        .iter()
        .map(|p| {
            let gx = ((p[0] as f64 - hdr_01.min_xyz[0] as f64) * inv).round() as u32;
            let gy = ((p[1] as f64 - hdr_01.min_xyz[1] as f64) * inv).round() as u32;
            let gz = ((p[2] as f64 - hdr_01.min_xyz[2] as f64) * inv).round() as u32;
            interleave_bits_21(gx, gy, gz)
        })
        .collect();
    expected_codes.sort_unstable();
    for (i, &code) in expected_codes.iter().enumerate() {
        let (gx, gy, gz) = deinterleave_bits_21(code);
        let ex = (hdr_01.min_xyz[0] as f64 + gx as f64 * step_m) as f32;
        let ey = (hdr_01.min_xyz[1] as f64 + gy as f64 * step_m) as f32;
        let ez = (hdr_01.min_xyz[2] as f64 + gz as f64 * step_m) as f32;
        assert_eq!(dec_01[i][0].to_bits(), ex.to_bits());
        assert_eq!(dec_01[i][1].to_bits(), ey.to_bits());
        assert_eq!(dec_01[i][2].to_bits(), ez.to_bits());
    }
}

#[test]
fn test_e2e_03_pc01_header_only_spatial_pruning_and_distance_3d() {
    let near_cloud = build_realistic_lidar_sweep(16, 128, true, [0.0, 0.0, 0.0]);
    let far_cloud = build_realistic_lidar_sweep(16, 128, true, [500.0, 500.0, 0.0]);

    let enc_near = encode_lidar_lossless(&near_cloud).unwrap();
    let enc_far = encode_lidar_lossless(&far_cloud).unwrap();

    // O(1) header-only inspection without decompression!
    let h_near = inspect_header(&enc_near).unwrap();
    let h_far = inspect_header(&enc_far).unwrap();

    let roi_min = [-25.0, -25.0, -3.0];
    let roi_max = [25.0, 25.0, 4.0];
    assert!(st_within_bbox(h_near.min_xyz, h_near.max_xyz, roi_min, roi_max));
    assert!(!st_within_bbox(h_far.min_xyz, h_far.max_xyz, roi_min, roi_max));

    // Exact radius pruning via min_distance_to_bbox
    let pedestrian = [12.0, 0.0, 0.5];
    assert_eq!(min_distance_to_bbox(pedestrian, h_near.min_xyz, h_near.max_xyz), 0.0);
    assert!(min_distance_to_bbox(pedestrian, h_far.min_xyz, h_far.max_xyz) > 600.0);

    // Exact distance_3d & filter_points_within_radius parity with brute-force
    assert!((distance_3d([0.0, 0.0, 0.0], [3.0, 4.0, 12.0]) - 13.0).abs() < 1e-12);
    let radius = 15.0;
    let hits = filter_points_within_radius(&near_cloud, pedestrian, radius);
    let expected: Vec<usize> = near_cloud
        .iter()
        .enumerate()
        .filter(|(_, p)| distance_3d([p.x, p.y, p.z], pedestrian) <= radius)
        .map(|(i, _)| i)
        .collect();
    assert_eq!(hits, expected);
    assert!(!hits.is_empty());
}

#[test]
fn test_e2e_04_ta01_pcm16_mono_stereo_mid_side_and_pcm24_lossless() {
    // 1. Speech PCM16 mono (4s @ 16 kHz)
    let speech = build_realistic_speech_pcm16(16_000, 4);
    let enc_mono = encode_pcm16(&speech, 1, 16_000).unwrap();
    assert_eq!(&enc_mono[0..4], TA01_MAGIC);
    let mono_ratio = (speech.len() * 2) as f64 / enc_mono.len() as f64;
    assert!(
        mono_ratio >= 2.0,
        "TA01 speech PCM16 mono expected >= 2.0x, got {mono_ratio:.2}x"
    );
    let hdr = inspect_audio_header(&enc_mono).unwrap();
    assert_eq!(hdr.raw_sha256, sha256_pcm16(&speech));
    let dec_mono = decode_pcm16(&enc_mono).unwrap();
    assert_eq!(dec_mono.samples, speech);

    // 2. Correlated stereo PCM16 (mid-side decorrelation wins!)
    let mut stereo = Vec::with_capacity(speech.len() * 2);
    for (i, &s) in speech.iter().enumerate() {
        let delta = ((i % 9) as i16) - 4;
        stereo.push(s);
        stereo.push(s.saturating_add(delta));
    }
    let enc_stereo = encode_pcm16(&stereo, 2, 16_000).unwrap();
    let stereo_ratio = (stereo.len() * 2) as f64 / enc_stereo.len() as f64;
    assert!(
        stereo_ratio >= 2.5,
        "TA01 stereo mid-side expected >= 2.5x, got {stereo_ratio:.2}x"
    );
    let dec_stereo = decode_pcm16(&enc_stereo).unwrap();
    assert_eq!(dec_stereo.samples, stereo);

    // 3. PCM24 (full 24-bit dynamic range including extremes)
    let mut pcm24: Vec<i32> = speech.iter().map(|&s| (s as i32) * 200).collect();
    pcm24[0] = -(1 << 23);
    pcm24[1] = (1 << 23) - 1;
    let enc24 = encode_pcm24(&pcm24, 1, 48_000).unwrap();
    let dec24 = decode_pcm24(&enc24).unwrap();
    assert_eq!(dec24.header.raw_sha256, sha256_pcm24(&pcm24));
    assert_eq!(dec24.samples, pcm24);

    // 4. Constant silence & incompressible white noise (verbatim fallback, bounded overhead!)
    let silence = vec![0i16; 16_000];
    let enc_sil = encode_pcm16(&silence, 1, 16_000).unwrap();
    assert!(enc_sil.len() < 200, "constant silence should compress > 160x");
    assert_eq!(decode_pcm16(&enc_sil).unwrap().samples, silence);

    let mut state = 0x1234_5678_9ABC_DEF0u64;
    let noise: Vec<i16> = (0..16_384)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state & 0xFFFF) as i16
        })
        .collect();
    let enc_noise = encode_pcm16(&noise, 1, 16_000).unwrap();
    assert!(
        enc_noise.len() <= noise.len() * 2 + 256,
        "incompressible noise must fallback to verbatim with tiny framing overhead"
    );
    assert_eq!(decode_pcm16(&enc_noise).unwrap().samples, noise);
}

#[test]
fn test_e2e_05_voice_stream_analyzer_vad_barge_in_turn_taking_and_prosody() {
    let mut analyzer = VoiceStreamAnalyzer::new(VadConfig::default());
    let sr = 16_000u32;
    let frame_len = 320usize; // 20 ms
    let silence = vec![0i16; frame_len];

    let synth_voiced = |f0: f64, amp: f64| -> Vec<i16> {
        (0..frame_len)
            .map(|i| {
                let t = i as f64 / sr as f64;
                (amp * (0.7 * (std::f64::consts::TAU * f0 * t).sin()
                    + 0.3 * (std::f64::consts::TAU * 2.0 * f0 * t).sin())) as i16
            })
            .collect()
    };

    let t0 = Instant::now();
    let mut max_frame_us = 0u128;

    // Turn 1: User speaks 0..300 ms, silence 300..520 ms, Agent responds 520..900 ms
    // During Agent response, User barges in at 720 ms, Agent stops at 840 ms -> ~120ms barge-in!
    for step in 0..55usize {
        let ts = (step * 20) as f64;
        let user_pcm = if step < 15 {
            synth_voiced(155.0 + (step % 3) as f64 * 3.0, 9500.0)
        } else if (36..48).contains(&step) {
            synth_voiced(178.0 + (step % 2) as f64 * 2.5, 11_000.0)
        } else {
            silence.clone()
        };
        let agent_pcm = if (26..42).contains(&step) {
            synth_voiced(210.0, 8800.0)
        } else {
            silence.clone()
        };

        let ft0 = Instant::now();
        analyzer.push_audio_frame(VoiceChannel::User, ts, &user_pcm);
        analyzer.push_audio_frame(VoiceChannel::Agent, ts, &agent_pcm);
        let elapsed_us = ft0.elapsed().as_micros();
        if elapsed_us > max_frame_us {
            max_frame_us = elapsed_us;
        }
    }

    // Event-driven Turn 2: explicit turn-taking latency (180 ms) + transcript
    analyzer.push_turn_event(&VoiceTurnEvent {
        timestamp_ms: 1200.0,
        kind: VoiceEventKind::UserSpeechStart,
    });
    analyzer.push_turn_event(&VoiceTurnEvent {
        timestamp_ms: 1500.0,
        kind: VoiceEventKind::UserSpeechEnd,
    });
    analyzer.push_turn_event(&VoiceTurnEvent {
        timestamp_ms: 1680.0,
        kind: VoiceEventKind::AgentSpeechStart,
    });
    analyzer.push_turn_event(&VoiceTurnEvent {
        timestamp_ms: 1700.0,
        kind: VoiceEventKind::TranscriptFinal {
            text: "Take the next left exit immediately".into(),
            confidence: 0.97,
        },
    });

    let analytics = analyzer.finalize();
    let total_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let mean_frame_ms = total_ms / (analytics.total_frames_processed as f64);
    assert!(
        mean_frame_ms < 1.0,
        "mean per-frame VoiceStreamAnalyzer latency must be < 1 ms (got {mean_frame_ms:.3} ms, max={max_frame_us} us, total={total_ms:.2} ms)"
    );
    assert_eq!(analytics.barge_in_count, 1);
    assert!(
        analytics.barge_in_latency_mean_ms > 20.0 && analytics.barge_in_latency_mean_ms <= 260.0,
        "unexpected barge-in latency: {} ms",
        analytics.barge_in_latency_mean_ms
    );
    assert_eq!(analytics.turn_endpoint_latencies_ms.len(), 2);
    assert!(analytics.turn_endpoint_latency_p50_ms > 0.0);
    assert!(analytics.turn_endpoint_latency_p95_ms >= analytics.turn_endpoint_latency_p50_ms);
    assert!(analytics.silence_ratio > 0.0 && analytics.silence_ratio < 1.0);
    assert!(analytics.crosstalk_ratio > 0.0);
    assert!(analytics.mean_pitch_hz >= 140.0 && analytics.mean_pitch_hz <= 230.0);
    assert!(analytics.estimated_mos >= 2.0 && analytics.estimated_mos <= 4.5);
    assert_eq!(analytics.transcript_count, 1);
    assert!((analytics.mean_transcript_confidence - 0.97).abs() < 1e-6);

    let json = analytics.to_json();
    assert_eq!(json.get("barge_in_count").and_then(|v| v.as_i64()), Some(1));
}

#[test]
fn test_e2e_06_mcap_v0_binary_roundtrip_none_lz4_zstd_and_crc_tamper() {
    assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);

    let modes = [
        (false, McapCompression::None),
        (true, McapCompression::None),
        (true, McapCompression::Lz4),
        (true, McapCompression::Zstd),
    ];

    for (use_chunks, comp) in modes {
        let mut w = McapWriter::new(
            McapHeader {
                profile: "ros2".into(),
                library: "trajectdb-e2e".into(),
            },
            McapWriteOptions {
                compression: comp,
                use_chunks,
                chunk_target_bytes: 1500,
            },
        );
        let s_cam = w
            .add_schema("sensor_msgs/msg/CompressedImage", "ros2msg", b"string format\nuint8[] data")
            .unwrap();
        let s_can = w
            .add_schema("fleet_msgs/msg/CanState", "jsonschema", br#"{"type":"object"}"#)
            .unwrap();

        let mut meta = BTreeMap::new();
        meta.insert("frame_id".into(), "cam_front_center".into());
        let c_cam = w.add_channel(s_cam, "/cam/front_center", "cdr", meta).unwrap();
        let c_can = w.add_channel(s_can, "/can/vehicle_state", "json", BTreeMap::new()).unwrap();

        for i in 0..60u32 {
            let t = 1_700_000_000_000_000_000u64 + (i as u64) * 10_000_000;
            w.write_message(&McapMessage {
                channel_id: if i % 2 == 0 { c_cam } else { c_can },
                sequence: i,
                log_time: t + 50_000,
                publish_time: t,
                data: format!("frame_{i:04}_sensor_payload_compressible_block_0123456789").into_bytes(),
            })
            .unwrap();
        }
        let mcap_bytes = w.finish().unwrap();
        assert_eq!(&mcap_bytes[..8], MCAP_MAGIC);
        assert_eq!(&mcap_bytes[mcap_bytes.len() - 8..], MCAP_MAGIC);

        let ep = read_mcap(&mcap_bytes).unwrap();
        assert_eq!(ep.header.profile, "ros2");
        assert_eq!(ep.schemas.len(), 2);
        assert_eq!(ep.channels.len(), 2);
        assert_eq!(ep.messages.len(), 60);
        if use_chunks {
            assert!(ep.chunks_read >= 2);
        }
        let stats = ep.statistics.as_ref().unwrap();
        assert_eq!(stats.message_count, 60);
        assert_eq!(stats.channel_message_counts.get(&c_cam), Some(&30));
        assert_eq!(stats.channel_message_counts.get(&c_can), Some(&30));
        assert_eq!(
            ep.channels.get(&c_cam).unwrap().metadata.get("frame_id").map(String::as_str),
            Some("cam_front_center")
        );

        // Tamper test 1: flip a bit inside the data section -> MUST fail CRC!
        let mut tampered_data = mcap_bytes.clone();
        tampered_data[48] ^= 0x01;
        assert!(read_mcap(&tampered_data).is_err());

        // Tamper test 2: corrupt Footer summary_crc -> MUST fail CRC!
        let mut tampered_footer = mcap_bytes.clone();
        let crc_idx = tampered_footer.len() - 10;
        tampered_footer[crc_idx] ^= 0xFF;
        assert!(read_mcap(&tampered_footer).is_err());
    }
}

#[test]
fn test_e2e_07_mcap_multi_sensor_8cam_lidar_can_imu_asof_sync() {
    // 1 second of a full AV sensor rig:
    // 8 cameras @ 36 FPS, LiDAR @ 10 Hz, CAN @ 100 Hz, IMU @ 1 kHz, Planner @ 20 Hz!
    let mut w = McapWriter::new(
        McapHeader::default(),
        McapWriteOptions {
            compression: McapCompression::Lz4,
            use_chunks: true,
            chunk_target_bytes: 64 * 1024,
        },
    );
    let schema_raw = w.add_schema("raw_bytes", "raw", b"").unwrap();

    let cam_topics = [
        "/cam/front_center",
        "/cam/front_wide",
        "/cam/front_narrow",
        "/cam/left_pillar",
        "/cam/right_pillar",
        "/cam/left_repeater",
        "/cam/right_repeater",
        "/cam/rear",
    ];
    let mut cam_chs = Vec::new();
    for topic in &cam_topics {
        cam_chs.push(w.add_channel(schema_raw, topic, "raw", BTreeMap::new()).unwrap());
    }
    let ch_lidar = w.add_channel(schema_raw, "/lidar/roof", "pc01", BTreeMap::new()).unwrap();
    let ch_can = w.add_channel(schema_raw, "/can/chassis", "raw", BTreeMap::new()).unwrap();
    let ch_imu = w.add_channel(schema_raw, "/imu/data", "raw", BTreeMap::new()).unwrap();
    let ch_plan = w.add_channel(schema_raw, "/planner/tick", "raw", BTreeMap::new()).unwrap();

    let base_ns = 1_750_000_000_000_000_000u64;

    // 8 cameras @ 36 Hz (~27.777 ms) with sub-ms hardware trigger offsets
    for f in 0..36u64 {
        let t_cam = base_ns + f * 27_777_777;
        for (ci, &cid) in cam_chs.iter().enumerate() {
            let offset_ns = if ci == 0 { 0 } else { (ci as u64) * 150_000 }; // up to 1.05ms offset
            w.write_message(&McapMessage {
                channel_id: cid,
                sequence: f as u32,
                log_time: t_cam + offset_ns + 50_000,
                publish_time: t_cam.saturating_sub(offset_ns),
                data: format!("cam{ci}_f{f}").into_bytes(),
            })
            .unwrap();
        }
    }
    // LiDAR @ 10 Hz (100 ms)
    for k in 0..10u64 {
        let t = base_ns + k * 100_000_000;
        w.write_message(&McapMessage {
            channel_id: ch_lidar,
            sequence: k as u32,
            log_time: t + 100_000,
            publish_time: t,
            data: format!("lidar_{k}").into_bytes(),
        })
        .unwrap();
    }
    // CAN bus @ 100 Hz (10 ms)
    for k in 0..100u64 {
        let t = base_ns + k * 10_000_000;
        w.write_message(&McapMessage {
            channel_id: ch_can,
            sequence: k as u32,
            log_time: t + 20_000,
            publish_time: t,
            data: format!("can_{k}").into_bytes(),
        })
        .unwrap();
    }
    // IMU @ 1 kHz (1 ms)
    for k in 0..1000u64 {
        let t = base_ns + k * 1_000_000;
        w.write_message(&McapMessage {
            channel_id: ch_imu,
            sequence: k as u32,
            log_time: t + 5_000,
            publish_time: t,
            data: format!("imu_{k}").into_bytes(),
        })
        .unwrap();
    }
    // Planner @ 20 Hz (50 ms)
    for k in 0..20u64 {
        let t = base_ns + k * 50_000_000;
        w.write_message(&McapMessage {
            channel_id: ch_plan,
            sequence: k as u32,
            log_time: t + 30_000,
            publish_time: t,
            data: format!("plan_{k}").into_bytes(),
        })
        .unwrap();
    }

    let bytes = w.finish().unwrap();
    let ep = read_mcap(&bytes).unwrap();
    assert_eq!(ep.messages.len(), 36 * 8 + 10 + 100 + 1000 + 20);

    // 1. Causal Backward ASOF synced to /cam/front_center
    let mut cfg = AsofSyncConfig::new("/cam/front_center", 60_000_000);
    cfg.mode = AsofMode::Backward;
    cfg.topic_max_skew_ns.insert("/imu/data".into(), 2_000_000); // 2 ms max skew for 1kHz IMU
    cfg.topic_max_skew_ns.insert("/can/chassis".into(), 15_000_000); // 15 ms max skew for 100Hz CAN
    cfg.topic_max_skew_ns.insert("/lidar/roof".into(), 110_000_000); // 110 ms max skew for 10Hz LiDAR

    let synced = sync_multi_sensor_episode(&ep, &cfg).unwrap();
    assert_eq!(synced.stats.total_master_frames, 36);
    assert_eq!(synced.stats.complete_frames, 36);
    assert_eq!(synced.frames.len(), 36);

    for frame in &synced.frames {
        assert_eq!(frame.sensors.len(), 11); // 7 other cams + lidar + can + imu + planner
        assert!(frame.missing_topics.is_empty());
        for sample in frame.sensors.values() {
            assert!(
                sample.skew_ns <= 0,
                "Backward ASOF must never leak future timestamps (got {} ns on {})",
                sample.skew_ns,
                sample.topic
            );
        }
        let imu = frame.sensors.get("/imu/data").unwrap();
        assert!(imu.skew_ns.unsigned_abs() <= 1_000_000);
        let can = frame.sensors.get("/can/chassis").unwrap();
        assert!(can.skew_ns.unsigned_abs() <= 10_000_000);
    }

    // 2. Nearest ASOF mode + SensorFrame bridge
    let mut cfg_near = cfg.clone();
    cfg_near.mode = AsofMode::Nearest;
    let synced_near = sync_multi_sensor_episode(&ep, &cfg_near).unwrap();
    let imu_near = synced_near.stats.per_topic.get("/imu/data").unwrap();
    assert!(imu_near.max_abs_skew_ns <= 500_000); // <= 0.5 ms in Nearest mode for 1 kHz IMU!

    let sensor_frames = synced.to_sensor_frames("av_rig_01", "ep_highway_01", TraceId::new_random(), 36.0);
    assert_eq!(sensor_frames.len(), 36);
    assert_eq!(sensor_frames[0].embodiment_id, "av_rig_01");
}

#[test]
fn test_e2e_08_mine_scenarios_multimodal_tenant_isolation_and_exporters() {
    let pc_inside = encode_lidar_lossless(&build_realistic_lidar_sweep(8, 32, true, [5.0, 2.0, 0.0])).unwrap();
    let pc_outside = encode_lidar_lossless(&build_realistic_lidar_sweep(8, 32, true, [400.0, 400.0, 0.0])).unwrap();
    let hdr_inside = inspect_header(&pc_inside).unwrap();
    let hdr_outside = inspect_header(&pc_outside).unwrap();

    let mut episodes = Vec::new();
    for i in 0..40usize {
        let tenant = if i < 30 { "tenant_alpha" } else { "tenant_beta" };
        let base_t = 1_700_000_000_000_000_000u64 + (i as u64) * 100_000_000_000;
        let mut frames = Vec::new();
        for f in 0..20u32 {
            let ts = base_t + (f as u64) * 1_000_000_000; // 1s apart
            let is_hard = i % 3 == 0 && (f == 8 || f == 10); // 2s apart -> merged under +-5s!
            let is_far_spatial = i % 6 == 1 && f == 8;
            let mut custom = BTreeMap::new();
            custom.insert("lateral_jerk_mps3".into(), if is_hard { 6.5 } else { 0.4 });
            let mut cam_refs = BTreeMap::new();
            cam_refs.insert("cam_front".into(), format!("blake3:ep{i}_f{f}"));

            frames.push(ScenarioFrame {
                frame_index: f,
                timestamp_ns: ts,
                ttc_sec: Some(if is_hard || is_far_spatial { 0.85 } else { 4.5 }),
                human_disengagement: is_hard && f == 8,
                brake_g: Some(if is_hard { 0.78 } else { 0.05 }),
                steering_torque_nm: Some(if is_hard { 9.5 } else { 0.8 }),
                voice_barge_in_latency_ms: Some(if is_hard { 420.0 } else { 90.0 }),
                ego_position_xyz: Some(if is_far_spatial { [400.0, 400.0, 0.0] } else { [5.0, 2.0, 0.0] }),
                pointcloud_header: Some(if is_far_spatial { hdr_outside.clone() } else { hdr_inside.clone() }),
                pointcloud_pc01_bytes: None,
                embedding: Some(if is_hard || is_far_spatial {
                    vec![0.9, 0.4, 0.1, 0.0]
                } else {
                    vec![0.0, 0.0, 0.1, 0.99]
                }),
                custom_metrics: custom,
                camera_refs: cam_refs,
                attributes: BTreeMap::new(),
            });
        }
        episodes.push(ScenarioEpisode {
            episode_id: format!("ep_{i:04}"),
            tenant_id: tenant.into(),
            vehicle_or_robot_id: format!("veh_{:03}", i % 5),
            task_instruction: "urban unprotected left turn".into(),
            start_time_ns: base_t,
            end_time_ns: base_t + 19_000_000_000,
            frames,
        });
    }

    let mut q = ScenarioQuery {
        predicates: vec![
            ScenarioPredicate::TtcBelow(1.2),
            ScenarioPredicate::HumanDisengagement,
            ScenarioPredicate::HardBrakeG(0.65),
            ScenarioPredicate::SteeringTorqueSpike(8.0),
            ScenarioPredicate::VoiceBargeInLatencyAboveMs(300.0),
            ScenarioPredicate::CustomMetricThreshold {
                metric: "lateral_jerk_mps3".into(),
                op: MetricOp::Gt,
                value: 5.0,
            },
        ],
        match_mode: PredicateMatchMode::Any,
        spatial: Some(SpatialConstraint::WithinBbox {
            min_xyz: [-60.0, -60.0, -10.0],
            max_xyz: [60.0, 60.0, 10.0],
        }),
        embedding: Some(EmbeddingConstraint {
            query_embedding: vec![0.9, 0.4, 0.1, 0.0],
            min_cosine_similarity: 0.98,
        }),
        pre_window_ms: 5_000,
        post_window_ms: 5_000,
        tenant_id: Some("tenant_alpha".into()),
        max_clips: None,
        num_threads: Some(1),
    };

    let rep_single = mine_scenarios(&episodes, &q).unwrap();
    q.num_threads = Some(4);
    let rep_parallel = mine_scenarios(&episodes, &q).unwrap();

    // 100% deterministic exact parity between single-thread and multi-thread!
    assert_eq!(rep_single.clips, rep_parallel.clips);
    assert_eq!(rep_single.stats.episodes_scanned, 30);
    assert_eq!(rep_single.stats.episodes_skipped_tenant, 10);
    assert!(rep_single.stats.frames_spatial_pruned >= 5);
    assert_eq!(rep_single.clips.len(), 10); // i in 0..30 with i % 3 == 0 -> 10 episodes, each merged to 1 clip!
    for clip in &rep_single.clips {
        assert_eq!(clip.tenant_id, "tenant_alpha");
        assert_eq!(clip.trigger_count, 2); // f=8 and f=10 merged!
        assert!(clip.has_disengagement);
        assert!(clip.similarity_score >= 0.99);
    }

    // Export Apache Arrow IPC & verify exact roundtrip
    let ipc_bytes = export_clips_arrow_ipc(&rep_single).unwrap();
    let batches = read_clips_arrow_ipc(&ipc_bytes).unwrap();
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0].num_rows(), 10);
    let tenants = batches[0].column(2).as_any().downcast_ref::<StringArray>().unwrap();
    let diseng = batches[0].column(16).as_any().downcast_ref::<BooleanArray>().unwrap();
    let scores = batches[0].column(13).as_any().downcast_ref::<Float64Array>().unwrap();
    for r in 0..10 {
        assert_eq!(tenants.value(r), "tenant_alpha");
        assert!(diseng.value(r));
        assert!(scores.value(r) > 5.0);
    }

    // Export LeRobot v3 manifest
    let lerobot = export_lerobot_v3_manifest(&rep_single, "fleet_hard_scenarios_v1", 36);
    assert_eq!(lerobot.get("codebase_version").and_then(|v| v.as_str()), Some("v3.0"));
    assert_eq!(lerobot.get("total_episodes").and_then(|v| v.as_i64()), Some(10));

    // Export WebDataset TAR & verify POSIX ustar checksums
    let tar = export_webdataset_tar(&rep_single, &episodes).unwrap();
    assert_eq!(tar.len() % 512, 0);
    assert_eq!(&tar[257..262], b"ustar");
    let stored_oct = std::str::from_utf8(&tar[148..154]).unwrap().trim();
    let stored_ck = u32::from_str_radix(stored_oct, 8).unwrap();
    let mut hdr_copy = [0u8; 512];
    hdr_copy.copy_from_slice(&tar[..512]);
    hdr_copy[148..156].fill(b' ');
    let calc_ck: u32 = hdr_copy.iter().map(|&b| b as u32).sum();
    assert_eq!(stored_ck, calc_ck);
}

#[test]
fn test_e2e_09_adversarial_dos_corruption_and_nan_inf_fuzz_resistance() {
    // 1. PC01 crafted over-limit point_count & truncations & NaN/Inf safety
    let valid_pc = encode_lidar_lossless(&build_realistic_lidar_sweep(4, 16, true, [0.0; 3])).unwrap();
    for cut in [0, 3, 4, 12, 50, PC01_HEADER_LEN - 1, PC01_HEADER_LEN, valid_pc.len() - 1] {
        assert!(decode_lidar_lossless(&valid_pc[..cut]).is_err());
    }
    let mut bomb_pc = valid_pc.clone();
    bomb_pc[8..12].copy_from_slice(&((MAX_POINTS_PER_SWEEP as u32) + 1).to_le_bytes());
    assert!(inspect_header(&bomb_pc).is_err());
    assert!(decode_lidar_lossless(&bomb_pc).is_err());

    let nan_cloud = vec![
        LidarPoint { x: f32::NAN, y: f32::INFINITY, z: f32::NEG_INFINITY, intensity: 7, ring: 0, timestamp_offset_us: 0 },
        LidarPoint { x: -0.0, y: 1.5, z: -2.25, intensity: 8, ring: 1, timestamp_offset_us: 5 },
    ];
    let enc_nan = encode_lidar_lossless(&nan_cloud).unwrap();
    let (h_nan, dec_nan) = decode_lidar_lossless(&enc_nan).unwrap();
    assert_ne!(h_nan.flags & PC01_FLAG_HAS_NON_FINITE, 0);
    assert!(nan_cloud.iter().zip(dec_nan.iter()).all(|(a, b)| a.bit_eq(b)));
    assert!(encode_quantized_mm(&nan_cloud, 1.0).is_err()); // cleanly rejects NaN/Inf in quantized mode
    assert!(filter_points_within_radius(&nan_cloud, [0.0, 0.0, 0.0], f64::NAN).is_empty());
    assert!(filter_points_within_radius(&nan_cloud, [0.0, 0.0, 0.0], -5.0).is_empty());

    // 2. TA01 truncations, bit flips, out-of-range PCM24, crafted sample bomb
    let valid_ta = encode_pcm16(&build_realistic_speech_pcm16(16_000, 1), 1, 16_000).unwrap();
    for cut in [0, 3, 20, 55, 56, 65, valid_ta.len() - 1] {
        assert!(decode_pcm16(&valid_ta[..cut]).is_err());
    }
    let mut flip_ta = valid_ta.clone();
    let mid = flip_ta.len() / 2;
    flip_ta[mid] ^= 0x80;
    assert!(decode_pcm16(&flip_ta).is_err());
    assert!(encode_pcm24(&[1 << 24], 1, 48_000).is_err()); // out of 24-bit signed range

    // 3. MCAP oversized compressed payload chunk declaring > 256 MiB uncompressed size & nested chunk & random garbage
    let mut bomb_mcap = Vec::new();
    bomb_mcap.extend_from_slice(MCAP_MAGIC);
    // Minimal header
    bomb_mcap.push(0x01);
    bomb_mcap.extend_from_slice(&8u64.to_le_bytes());
    bomb_mcap.extend_from_slice(&0u32.to_le_bytes());
    bomb_mcap.extend_from_slice(&0u32.to_le_bytes());
    // Forged Chunk declaring 512 MiB uncompressed size
    let mut chunk_body = Vec::new();
    chunk_body.extend_from_slice(&0u64.to_le_bytes());
    chunk_body.extend_from_slice(&0u64.to_le_bytes());
    chunk_body.extend_from_slice(&((MAX_MCAP_CHUNK_UNCOMPRESSED as u64) + 1024).to_le_bytes());
    chunk_body.extend_from_slice(&0u32.to_le_bytes());
    chunk_body.extend_from_slice(&4u32.to_le_bytes());
    chunk_body.extend_from_slice(b"zstd");
    chunk_body.extend_from_slice(&0u64.to_le_bytes());
    bomb_mcap.push(OP_CHUNK);
    bomb_mcap.extend_from_slice(&(chunk_body.len() as u64).to_le_bytes());
    bomb_mcap.extend_from_slice(&chunk_body);
    bomb_mcap.extend_from_slice(MCAP_MAGIC);
    assert!(read_mcap(&bomb_mcap).is_err());

    // Random garbage never panics across any codec
    let garbage: Vec<u8> = (0..1024).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();
    assert!(decode_lidar_lossless(&garbage).is_err());
    assert!(decode_pcm16(&garbage).is_err());
    assert!(read_mcap(&garbage).is_err());
}

#[test]
fn test_e2e_10_full_multimodal_pipeline_pc01_ta01_mcap_asof_scenario_mining() {
    // Full vertical robotics + autonomous driving + cabin voice AI pipeline:
    // 1. Encode 10 LiDAR sweeps as PC01 & cabin speech chunks as TA01 inside an MCAP v0 file
    let mut w = McapWriter::new(McapHeader::default(), McapWriteOptions::default());
    let s_pc = w.add_schema("trajectdb/PC01", "pc01", b"").unwrap();
    let s_ta = w.add_schema("trajectdb/TA01", "ta01", b"").unwrap();
    let s_can = w.add_schema("trajectdb/CanState", "raw", b"").unwrap();

    let ch_lidar = w.add_channel(s_pc, "/lidar/roof", "pc01", BTreeMap::new()).unwrap();
    let ch_voice = w.add_channel(s_ta, "/cabin/voice_user", "ta01", BTreeMap::new()).unwrap();
    let ch_can = w.add_channel(s_can, "/can/state", "raw", BTreeMap::new()).unwrap();

    let base_ns = 1_760_000_000_000_000_000u64;
    let speech_chunk = build_realistic_speech_pcm16(16_000, 1);

    for k in 0..10u64 {
        let t = base_ns + k * 100_000_000; // 10 Hz
        let sweep = build_realistic_lidar_sweep(16, 128, true, [k as f32 * 2.0, 0.0, 0.0]);
        let pc01 = encode_lidar_lossless(&sweep).unwrap();
        w.write_message(&McapMessage {
            channel_id: ch_lidar,
            sequence: k as u32,
            log_time: t,
            publish_time: t,
            data: pc01,
        })
        .unwrap();

        // 100ms slice of speech encoded losslessly in TA01
        let start = (k as usize * 1600) % (speech_chunk.len() - 1600);
        let ta01 = encode_pcm16(&speech_chunk[start..start + 1600], 1, 16_000).unwrap();
        w.write_message(&McapMessage {
            channel_id: ch_voice,
            sequence: k as u32,
            log_time: t + 1_000_000,
            publish_time: t,
            data: ta01,
        })
        .unwrap();

        // CAN state: frame 6 has TTC=0.7s + human disengagement!
        let can_payload = if k == 6 { b"ttc=0.70;diseng=1;brake=0.82".to_vec() } else { b"ttc=4.50;diseng=0;brake=0.05".to_vec() };
        w.write_message(&McapMessage {
            channel_id: ch_can,
            sequence: k as u32,
            log_time: t,
            publish_time: t,
            data: can_payload,
        })
        .unwrap();
    }

    let mcap_bytes = w.finish().unwrap();
    let ep = read_mcap(&mcap_bytes).unwrap();
    let synced = sync_multi_sensor_episode(&ep, &AsofSyncConfig::new("/lidar/roof", 20_000_000)).unwrap();
    assert_eq!(synced.stats.complete_frames, 10);

    // 2. Build ScenarioEpisode using O(1) PC01 header inspection (zero LiDAR decompression!) + decoded TA01 VAD
    let mut vad = VoiceStreamAnalyzer::new(VadConfig::default());
    let mut scenario_frames = Vec::new();
    for sf in &synced.frames {
        let pc_hdr = inspect_header(&sf.master_payload).unwrap();
        let voice_sample = sf.sensors.get("/cabin/voice_user").unwrap();
        let dec_audio = decode_pcm16(&voice_sample.payload).unwrap();
        let vad_res = vad.push_audio_frame(
            VoiceChannel::User,
            (sf.frame_index as f64) * 100.0,
            &dec_audio.samples[..320],
        );
        let can_str = std::str::from_utf8(&sf.sensors.get("/can/state").unwrap().payload).unwrap();
        let is_diseng = can_str.contains("diseng=1");

        let mut custom = BTreeMap::new();
        custom.insert("voice_rms_db".into(), vad_res.rms_db);

        scenario_frames.push(ScenarioFrame {
            frame_index: sf.frame_index,
            timestamp_ns: sf.master_timestamp_ns,
            ttc_sec: Some(if is_diseng { 0.70 } else { 4.50 }),
            human_disengagement: is_diseng,
            brake_g: Some(if is_diseng { 0.82 } else { 0.05 }),
            pointcloud_header: Some(pc_hdr),
            custom_metrics: custom,
            ..Default::default()
        });
    }

    let episode = ScenarioEpisode {
        episode_id: "ep_vertical_mcap_001".into(),
        tenant_id: "av_fleet1".into(),
        vehicle_or_robot_id: "robotaxi_01".into(),
        task_instruction: "downtown pedestrian yield".into(),
        start_time_ns: base_ns,
        end_time_ns: base_ns + 900_000_000,
        frames: scenario_frames,
    };

    let report = mine_scenarios(
        std::slice::from_ref(&episode),
        &ScenarioQuery {
            predicates: vec![ScenarioPredicate::HumanDisengagement, ScenarioPredicate::TtcBelow(1.0)],
            match_mode: PredicateMatchMode::All,
            spatial: Some(SpatialConstraint::WithinRadius {
                center_xyz: [12.0, 0.0, 0.0],
                radius_m: 10.0,
            }),
            pre_window_ms: 500,
            post_window_ms: 500,
            tenant_id: Some("av_fleet1".into()),
            ..Default::default()
        },
    )
    .unwrap();

    assert_eq!(report.clips.len(), 1);
    assert!(report.clips[0].has_disengagement);
    assert_eq!(read_clips_arrow_ipc(&export_clips_arrow_ipc(&report).unwrap()).unwrap()[0].num_rows(), 1);
    assert!(!export_webdataset_tar(&report, &[episode]).unwrap().is_empty());
}
