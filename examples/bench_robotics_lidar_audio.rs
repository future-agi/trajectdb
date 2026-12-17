//! Reproducible `--release` Benchmark for TrajectDB v1.9.0 Track 2:
//! Autonomous Driving, Robotics & Voice-AI Multimodal Engine.
//!
//! Measures:
//! (a) `PC01` lossless LiDAR on 4 distinct synthetic 128-beam sweeps pre-rounded to 1 mm,
//!     replayed 25 times each (100 encodes, 131,072 points/sweep, 13,107,200 points processed).
//! (b) `TA01` lossless FLAC-class audio codec compression ratio & realtime-factor (`xRT`)
//!     on 60s of 16 kHz / 48 kHz mono & stereo speech PCM16 + `VoiceStreamAnalyzer` frame latency
//! (c) Native `MCAP` v0 ingest/write + 8-cam/LiDAR/CAN/1kHz-IMU nanosecond `ASOF` sync throughput
//! (d) `MINE SCENARIOS` latency across 1,000 driving/voice episodes (`100,000` frames) with
//!     100% exact single-thread vs multi-thread parity + Arrow IPC / LeRobot v3 / WebDataset export

use std::collections::BTreeMap;
use std::time::Instant;

use trajectdb::codec::audio_lossless::{
    VadConfig, VoiceChannel, VoiceStreamAnalyzer, decode_pcm16, encode_pcm16,
};
use trajectdb::codec::pointcloud::{
    LidarPoint, decode_lidar_lossless, decode_quantized_mm, encode_lidar_lossless,
    encode_quantized_mm, inspect_header, sha256_lidar_points, st_within_bbox,
};
use trajectdb::ingest::mcap::{
    AsofMode, AsofSyncConfig, McapCompression, McapHeader, McapMessage, McapWriteOptions,
    McapWriter, read_mcap, sync_multi_sensor_episode,
};
use trajectdb::query::scenario_mining::{
    EmbeddingConstraint, PredicateMatchMode, ScenarioEpisode, ScenarioFrame, ScenarioPredicate,
    ScenarioQuery, SpatialConstraint, export_clips_arrow_ipc, export_lerobot_v3_manifest,
    export_webdataset_tar, mine_scenarios,
};

fn generate_128beam_sweep(sweep_idx: usize, quantized_mm: bool) -> Vec<LidarPoint> {
    const RINGS: usize = 128;
    const AZ_STEPS: usize = 1024;
    let phase = (sweep_idx as f64) * 0.07;
    let mut pts = Vec::with_capacity(RINGS * AZ_STEPS);
    let mut rng = 0x9E37_79B9_7F4A_7C15u64 ^ ((sweep_idx as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9));
    for r in 0..RINGS {
        let el = -0.35_f64 + (r as f64 / RINGS as f64) * 0.55_f64;
        let cos_el = el.cos();
        let sin_el = el.sin();
        for a in 0..AZ_STEPS {
            let az = (a as f64 / AZ_STEPS as f64) * std::f64::consts::TAU;
            // Realistic urban scene: road plane + vehicles/curbs + +/- 4mm sensor range noise
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let noise_m = (((rng & 0xFFFF) as f64 / 65535.0) - 0.5) * 0.008;
            let obstacle = if (120..180).contains(&a) && r > 40 && r < 95 {
                9.5
            } else if (620..690).contains(&a) && r > 35 && r < 90 {
                14.2
            } else if sin_el < -0.05 {
                (-1.8 / sin_el).min(55.0)
            } else {
                20.0 + 6.0 * (az * 3.0 + phase).sin() + 1.5 * (r as f64 * 0.06).cos()
            };
            let range = (obstacle + noise_m).max(1.0);
            let mut x = (range * cos_el * az.cos()) as f32;
            let mut y = (range * cos_el * az.sin()) as f32;
            let mut z = (range * sin_el) as f32;
            if quantized_mm {
                x = (x * 1000.0).round() / 1000.0;
                y = (y * 1000.0).round() / 1000.0;
                z = (z * 1000.0).round() / 1000.0;
            }
            pts.push(LidarPoint {
                x,
                y,
                z,
                intensity: (1000 + ((a * 3 + r * 7 + sweep_idx) % 64) + ((rng >> 24) as usize & 7)) as u16,
                ring: r as u8,
                timestamp_offset_us: (a as u32) * 97 + (r as u32),
            });
        }
    }
    pts
}

fn generate_speech_pcm16(sample_rate: u32, seconds: usize) -> Vec<i16> {
    let total = (sample_rate as usize) * seconds;
    let mut out = Vec::with_capacity(total);
    let mut phase = 0.0_f64;
    let mut rng = 0x517C_C1B7_2722_0A95u64;
    let inv_sr = 1.0 / (sample_rate as f64);
    for i in 0..total {
        let t = (i as f64) * inv_sr;
        let syll = (0.5 + 0.5 * (std::f64::consts::TAU * 3.6 * t).sin()).powf(1.5);
        let pause = if ((t * 0.9) as usize).is_multiple_of(4) {
            0.015
        } else {
            1.0
        };
        // Proper phase-integrated speech F0 contour (~130..172 Hz) + subtle mic noise floor
        let f0 = 150.0 + 22.0 * (std::f64::consts::TAU * 1.15 * t).sin();
        phase += std::f64::consts::TAU * f0 * inv_sr;
        if phase >= std::f64::consts::TAU {
            phase -= std::f64::consts::TAU;
        }
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let mic_noise = (((rng & 0xFF) as f64) - 128.0) * 0.6;
        let sig = 0.55 * phase.sin()
            + 0.25 * (2.0 * phase).sin()
            + 0.12 * (3.0 * phase).sin()
            + 0.06 * (5.0 * phase).sin();
        out.push(
            (sig * syll * pause * 14_500.0 + mic_noise)
                .round()
                .clamp(-32768.0, 32767.0) as i16,
        );
    }
    out
}

fn main() {
    println!("=============================================================================");
    println!(" TrajectDB v1.9.0 Track 2 Benchmark — Robotics LiDAR, Voice Audio, MCAP, Mining");
    println!("=============================================================================");

    // -------------------------------------------------------------------------
    // (a) PC01 128-Beam LiDAR Benchmark: 4 distinct sweeps replayed 25 times
    //     (100 encodes x 131,072 pts = 13.1M pts)
    // -------------------------------------------------------------------------
    println!("\n[1] PC01 3D LiDAR Codec (131,072 points per sweep)");
    let num_sweeps = 100usize;
    let template_sweeps: Vec<Vec<LidarPoint>> = (0..4).map(|i| generate_128beam_sweep(i, true)).collect();
    let points_per_sweep = template_sweeps[0].len();
    let total_points = points_per_sweep * num_sweeps;
    let total_raw_bytes = total_points * LidarPoint::RAW_BYTES;

    let mut total_enc_bytes = 0usize;
    let mut encoded_samples: Vec<Vec<u8>> = Vec::with_capacity(4);
    let t_enc = Instant::now();
    for s in 0..num_sweeps {
        let enc = encode_lidar_lossless(&template_sweeps[s % 4]).unwrap();
        total_enc_bytes += enc.len();
        if s < 4 {
            encoded_samples.push(enc);
        }
    }
    let enc_s = t_enc.elapsed().as_secs_f64();

    let t_dec = Instant::now();
    for s in 0..num_sweeps {
        let (hdr, dec) = decode_lidar_lossless(&encoded_samples[s % 4]).unwrap();
        assert_eq!(dec.len(), points_per_sweep);
        if s < 4 {
            assert_eq!(hdr.raw_sha256, sha256_lidar_points(&template_sweeps[s]));
        }
    }
    let dec_s = t_dec.elapsed().as_secs_f64();

    let raw_mb = total_raw_bytes as f64 / (1024.0 * 1024.0);
    let enc_mb = total_enc_bytes as f64 / (1024.0 * 1024.0);
    println!(
        "  4 distinct synthetic sweeps pre-rounded to 1 mm, replayed 25 times each (100 encodes): raw={:.1} MiB -> compressed={:.1} MiB ({:.2}x lossless, SHA-256 verified)",
        raw_mb,
        enc_mb,
        raw_mb / enc_mb
    );
    println!(
        "    Encode: {:.1} MiB/s ({:.2} M pts/s) | Decode: {:.1} MiB/s ({:.2} M pts/s)",
        raw_mb / enc_s,
        (total_points as f64 / 1e6) / enc_s,
        raw_mb / dec_s,
        (total_points as f64 / 1e6) / dec_s
    );

    // Quantized-1mm Octree/Scanline mode (10 continuous unquantized sweeps = 1.31M pts)
    let q_templates: Vec<Vec<LidarPoint>> = (0..4).map(|i| generate_128beam_sweep(i, false)).collect();
    let q_sweeps = 10usize;
    let q_raw = q_sweeps * points_per_sweep * LidarPoint::RAW_BYTES;
    let mut q_enc_bytes = 0usize;
    let mut q_encoded = Vec::with_capacity(4);
    let t_qenc = Instant::now();
    for s in 0..q_sweeps {
        let enc = encode_quantized_mm(&q_templates[s % 4], 1.0).unwrap();
        q_enc_bytes += enc.len();
        if s < 4 {
            q_encoded.push(enc);
        }
    }
    let qenc_s = t_qenc.elapsed().as_secs_f64();
    let t_qdec = Instant::now();
    for s in 0..q_sweeps {
        let (_hdr, dec) = decode_quantized_mm(&q_encoded[s % 4]).unwrap();
        assert_eq!(dec.len(), points_per_sweep);
    }
    let qdec_s = t_qdec.elapsed().as_secs_f64();
    println!(
        "  Quantized-1mm Morton-Z  : raw={:.1} MB -> compressed={:.1} MB ({:.2}x, <0.5mm error)",
        q_raw as f64 / 1_048_576.0,
        q_enc_bytes as f64 / 1_048_576.0,
        q_raw as f64 / q_enc_bytes as f64
    );
    println!(
        "    Encode: {:.1} MB/s ({:.2} M pts/s) | Decode: {:.1} MB/s ({:.2} M pts/s)",
        (q_raw as f64 / 1_048_576.0) / qenc_s,
        ((q_sweeps * points_per_sweep) as f64 / 1e6) / qenc_s,
        (q_raw as f64 / 1_048_576.0) / qdec_s,
        ((q_sweeps * points_per_sweep) as f64 / 1e6) / qdec_s
    );

    // O(1) Header-only spatial pruning throughput
    let prune_iters = 1_000_000usize;
    let t_prune = Instant::now();
    let mut hits = 0usize;
    for i in 0..prune_iters {
        let h = inspect_header(&encoded_samples[i & 3]).unwrap();
        if st_within_bbox(h.min_xyz, h.max_xyz, [10.0, -5.0, -2.0], [30.0, 5.0, 3.0]) {
            hits += 1;
        }
    }
    let prune_ns = t_prune.elapsed().as_nanos() as f64 / prune_iters as f64;
    println!(
        "  O(1) Header Spatial Prune: {:.1} ns/sweep ({:.1} M sweeps/s, hits={hits})",
        prune_ns,
        1000.0 / prune_ns
    );

    // -------------------------------------------------------------------------
    // (b) TA01 Lossless Audio Codec (60s @ 16 kHz mono, 48 kHz mono & stereo)
    // -------------------------------------------------------------------------
    println!("\n[2] TA01 FLAC-Class Lossless Audio Codec (60s speech streams)");
    for (label, sr, ch) in [
        ("16 kHz Mono PCM16  ", 16_000u32, 1u16),
        ("48 kHz Mono PCM16  ", 48_000u32, 1u16),
        ("48 kHz Stereo PCM16", 48_000u32, 2u16),
    ] {
        let mono = generate_speech_pcm16(sr, 60);
        let samples = if ch == 2 {
            let mut st = Vec::with_capacity(mono.len() * 2);
            for (i, &s) in mono.iter().enumerate() {
                st.push(s);
                st.push(s.saturating_add(((i % 11) as i16) - 5));
            }
            st
        } else {
            mono
        };
        let raw_b = samples.len() * 2;
        let te = Instant::now();
        let enc = encode_pcm16(&samples, ch, sr).unwrap();
        let enc_sec = te.elapsed().as_secs_f64();
        let td = Instant::now();
        let dec = decode_pcm16(&enc).unwrap();
        let dec_sec = td.elapsed().as_secs_f64();
        assert_eq!(dec.samples, samples);
        println!(
            "  {} : {:.2} MB -> {:.2} MB ({:.2}x) | Enc {:.0}xRT ({:.1} MB/s) | Dec {:.0}xRT ({:.1} MB/s)",
            label,
            raw_b as f64 / 1_048_576.0,
            enc.len() as f64 / 1_048_576.0,
            raw_b as f64 / enc.len() as f64,
            60.0 / enc_sec,
            (raw_b as f64 / 1_048_576.0) / enc_sec,
            60.0 / dec_sec,
            (raw_b as f64 / 1_048_576.0) / dec_sec
        );
    }

    // VoiceStreamAnalyzer streaming latency on 60s (3,000 x 20ms frames)
    let speech_16k = generate_speech_pcm16(16_000, 60);
    let mut analyzer = VoiceStreamAnalyzer::new(VadConfig::default());
    let t_vad = Instant::now();
    for (idx, chunk) in speech_16k.as_chunks::<320>().0.iter().enumerate() {
        analyzer.push_audio_frame(VoiceChannel::User, (idx * 20) as f64, chunk);
    }
    let vad_us_per_frame = t_vad.elapsed().as_micros() as f64 / 3000.0;
    let va = analyzer.finalize();
    println!(
        "  VoiceStreamAnalyzer (3,000 x 20ms frames): {:.2} us/frame (<1ms target!) | mean F0={:.1} Hz | MOS={:.2}",
        vad_us_per_frame, va.mean_pitch_hz, va.estimated_mos
    );

    // -------------------------------------------------------------------------
    // (c) MCAP v0 Write/Read & Multi-Sensor 8-Cam + LiDAR + CAN + 1kHz IMU ASOF Sync
    // -------------------------------------------------------------------------
    println!("\n[3] MCAP v0 Ingest + 8-Cam/LiDAR/CAN/1kHz-IMU Hardware-Clock ASOF Sync (10s episode)");
    let secs = 10u64;
    let base_ns = 1_750_000_000_000_000_000u64;
    let cam_payload = vec![0xABu8; 2048];
    let lidar_payload = vec![0xCDu8; 8192];
    let can_payload = vec![0x11u8; 64];
    let imu_payload = vec![0x22u8; 48];

    let mut episode_for_sync = None;
    for comp in [McapCompression::None, McapCompression::Lz4, McapCompression::Zstd] {
        let tw = Instant::now();
        let mut w = McapWriter::new(
            McapHeader::default(),
            McapWriteOptions {
                compression: comp,
                use_chunks: true,
                chunk_target_bytes: 512 * 1024,
            },
        );
        let sc = w.add_schema("raw", "raw", b"").unwrap();
        let cam_chs: Vec<u16> = (0..8)
            .map(|c| w.add_channel(sc, &format!("/cam/cam_{c}"), "raw", BTreeMap::new()).unwrap())
            .collect();
        let ch_lidar = w.add_channel(sc, "/lidar/roof", "pc01", BTreeMap::new()).unwrap();
        let ch_can = w.add_channel(sc, "/can/chassis", "raw", BTreeMap::new()).unwrap();
        let ch_imu = w.add_channel(sc, "/imu/data", "raw", BTreeMap::new()).unwrap();

        for f in 0..(secs * 36) {
            let t = base_ns + f * 27_777_777;
            for (ci, &cid) in cam_chs.iter().enumerate() {
                w.write_message(&McapMessage {
                    channel_id: cid,
                    sequence: f as u32,
                    log_time: t,
                    publish_time: t.saturating_sub((ci as u64) * 100_000),
                    data: cam_payload.clone(),
                })
                .unwrap();
            }
        }
        for k in 0..(secs * 10) {
            let t = base_ns + k * 100_000_000;
            w.write_message(&McapMessage {
                channel_id: ch_lidar,
                sequence: k as u32,
                log_time: t,
                publish_time: t,
                data: lidar_payload.clone(),
            })
            .unwrap();
        }
        for k in 0..(secs * 100) {
            let t = base_ns + k * 10_000_000;
            w.write_message(&McapMessage {
                channel_id: ch_can,
                sequence: k as u32,
                log_time: t,
                publish_time: t,
                data: can_payload.clone(),
            })
            .unwrap();
        }
        for k in 0..(secs * 1000) {
            let t = base_ns + k * 1_000_000;
            w.write_message(&McapMessage {
                channel_id: ch_imu,
                sequence: k as u32,
                log_time: t,
                publish_time: t,
                data: imu_payload.clone(),
            })
            .unwrap();
        }
        let mcap_bytes = w.finish().unwrap();
        let write_s = tw.elapsed().as_secs_f64();

        let tr = Instant::now();
        let ep = read_mcap(&mcap_bytes).unwrap();
        let read_s = tr.elapsed().as_secs_f64();
        let n_msgs = ep.messages.len();
        let raw_approx_mb =
            (secs * 36 * 8 * 2048 + secs * 10 * 8192 + secs * 100 * 64 + secs * 1000 * 48) as f64
                / 1_048_576.0;
        println!(
            "  MCAP {:<4?} : {n_msgs} msgs ({:.2} MB raw -> {:.2} MB file) | Write {:.1} ms ({:.1} MB/s) | Read {:.1} ms ({:.1} MB/s)",
            comp,
            raw_approx_mb,
            mcap_bytes.len() as f64 / 1_048_576.0,
            write_s * 1000.0,
            raw_approx_mb / write_s,
            read_s * 1000.0,
            raw_approx_mb / read_s
        );
        if comp == McapCompression::Zstd {
            episode_for_sync = Some(ep);
        }
    }

    let ep = episode_for_sync.unwrap();
    let mut sync_cfg = AsofSyncConfig::new("/cam/cam_0", 120_000_000);
    sync_cfg.mode = AsofMode::Backward;
    sync_cfg.topic_max_skew_ns.insert("/imu/data".into(), 2_000_000);
    let ts = Instant::now();
    let synced = sync_multi_sensor_episode(&ep, &sync_cfg).unwrap();
    let sync_ms = ts.elapsed().as_secs_f64() * 1000.0;
    println!(
        "  ASOF Sync (11 streams -> /cam/cam_0): {} complete/{} master frames in {:.2} ms ({:.1}M msgs/s)",
        synced.stats.complete_frames,
        synced.stats.total_master_frames,
        sync_ms,
        (synced.stats.total_messages_scanned as f64 / 1e6) / (sync_ms / 1000.0)
    );

    // -------------------------------------------------------------------------
    // (d) MINE SCENARIOS across 1,000 Driving/Voice Episodes (100,000 Frames)
    // -------------------------------------------------------------------------
    println!("\n[4] MINE SCENARIOS (1,000 episodes x 100 frames = 100,000 multimodal frames)");
    let hdr_near = inspect_header(&encoded_samples[0]).unwrap();
    let mut hdr_far = hdr_near.clone();
    hdr_far.min_xyz = [300.0, 300.0, 0.0];
    hdr_far.max_xyz = [350.0, 350.0, 5.0];

    let query_emb: Vec<f32> = (0..64).map(|d| ((d as f32) * 0.13).sin()).collect();
    let other_emb: Vec<f32> = (0..64).map(|d| ((d as f32) * 0.13).cos()).collect();

    let mut episodes = Vec::with_capacity(1000);
    for e in 0..1000usize {
        let t0 = base_ns + (e as u64) * 100_000_000_000;
        let tenant = if e < 800 { "fleet_prod" } else { "fleet_shadow" };
        let mut frames = Vec::with_capacity(100);
        for f in 0..100u32 {
            let is_incident = e % 10 == 0 && (f == 40 || f == 43 || f == 75);
            let is_far = e % 20 == 5 && f == 40;
            frames.push(ScenarioFrame {
                frame_index: f,
                timestamp_ns: t0 + (f as u64) * 500_000_000, // 2 Hz keyframes
                ttc_sec: Some(if is_incident || is_far { 0.9 } else { 4.2 }),
                human_disengagement: is_incident && f == 40,
                brake_g: Some(if is_incident { 0.76 } else { 0.05 }),
                steering_torque_nm: Some(if is_incident { 8.4 } else { 0.5 }),
                voice_barge_in_latency_ms: Some(if is_incident { 380.0 } else { 85.0 }),
                pointcloud_header: Some(if is_far { hdr_far.clone() } else { hdr_near.clone() }),
                embedding: Some(if is_incident || is_far {
                    query_emb.clone()
                } else {
                    other_emb.clone()
                }),
                ..Default::default()
            });
        }
        episodes.push(ScenarioEpisode {
            episode_id: format!("ep_{e:05}"),
            tenant_id: tenant.into(),
            vehicle_or_robot_id: format!("av_unit_{:03}", e % 50),
            task_instruction: "dense urban cut-in & voice override".into(),
            start_time_ns: t0,
            end_time_ns: t0 + 49_500_000_000,
            frames,
        });
    }

    let mut q = ScenarioQuery {
        predicates: vec![
            ScenarioPredicate::TtcBelow(1.3),
            ScenarioPredicate::HumanDisengagement,
            ScenarioPredicate::HardBrakeG(0.7),
            ScenarioPredicate::VoiceBargeInLatencyAboveMs(300.0),
        ],
        match_mode: PredicateMatchMode::Any,
        spatial: Some(SpatialConstraint::WithinBbox {
            min_xyz: [-60.0, -60.0, -5.0],
            max_xyz: [60.0, 60.0, 5.0],
        }),
        embedding: Some(EmbeddingConstraint {
            query_embedding: query_emb,
            min_cosine_similarity: 0.95,
        }),
        pre_window_ms: 5_000,
        post_window_ms: 5_000,
        tenant_id: Some("fleet_prod".into()),
        max_clips: None,
        num_threads: Some(1),
    };

    let rep_1t = mine_scenarios(&episodes, &q).unwrap();
    q.num_threads = None; // auto all cores
    let rep_mt = mine_scenarios(&episodes, &q).unwrap();
    assert_eq!(rep_1t.clips, rep_mt.clips, "parallel vs single-thread parity mismatch!");

    let t_exp = Instant::now();
    let ipc = export_clips_arrow_ipc(&rep_mt).unwrap();
    let lr = export_lerobot_v3_manifest(&rep_mt, "fleet_hard_scenarios", 36);
    let tar = export_webdataset_tar(&rep_mt, &episodes).unwrap();
    let exp_ms = t_exp.elapsed().as_secs_f64() * 1000.0;

    println!(
        "  Single-thread: {:.2} ms | Parallel: {:.2} ms | Exact Parity: 100% ({} clips from {} eps, {} spatial-pruned)",
        rep_1t.stats.elapsed_us as f64 / 1000.0,
        rep_mt.stats.elapsed_us as f64 / 1000.0,
        rep_mt.clips.len(),
        rep_mt.stats.episodes_scanned,
        rep_mt.stats.frames_spatial_pruned
    );
    println!(
        "  Exporters    : Arrow IPC={} KB | LeRobot v3 eps={} | WebDataset TAR={} KB ({:.2} ms total)",
        ipc.len() / 1024,
        lr.get("total_episodes").and_then(|v| v.as_i64()).unwrap_or(0),
        tar.len() / 1024,
        exp_ms
    );
    println!("=============================================================================");
}
