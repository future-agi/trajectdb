//! Adversarial Red-Team Regression Suite for TrajectDB v1.9.0 Robotics Codecs,
//! Audio/Voice AI, MCAP v0 + ASOF Sync, and `MINE SCENARIOS` (Findings RT3-02..RT3-16).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use trajectdb::codec::audio_lossless::{
    MAX_TOTAL_DECODED_SAMPLES, SampleFormat, TA01_MAGIC, TA01_VERSION, VadConfig, VoiceChannel,
    VoiceEventKind, VoiceStreamAnalyzer, VoiceTurnEvent, decode_pcm16, decode_pcm24, encode_pcm16,
    inspect_audio_header, sha256_pcm16,
};
use trajectdb::codec::pointcloud::{
    LidarPoint, MAX_POINTS_PER_SWEEP, PC01_HEADER_LEN, PC01_VERSION, PointCloudHeader,
    PointCloudMode, decode_lidar_lossless, decode_quantized_mm, decode_xyz_lossless,
    decode_xyz_quantized_mm, encode_lidar_lossless, encode_quantized_mm, encode_xyz_lossless,
    encode_xyz_quantized_mm, inspect_header, sha256_lidar_points, sha256_xyz_points,
};
use trajectdb::crypto::crc32c::{crc32c, crc32c_append};
use trajectdb::error::DbError;
use trajectdb::ingest::mcap::{
    AsofMode, AsofSyncConfig, MAX_MCAP_TOTAL_UNCOMPRESSED, MCAP_MAGIC, McapChannel,
    McapCompression, McapEpisode, McapFooter, McapHeader, McapMessage, McapWriteOptions,
    McapWriter, OP_CHANNEL, OP_CHUNK, OP_DATA_END, OP_FOOTER, OP_HEADER, OP_MESSAGE, OP_SCHEMA,
    OP_STATISTICS, crc32_ieee, read_mcap, read_mcap_strict, sync_multi_sensor_episode,
};
use trajectdb::query::scenario_mining::{
    MetricOp, PredicateMatchMode, ScenarioEpisode, ScenarioFrame, ScenarioPredicate, ScenarioQuery,
    SpatialConstraint, export_webdataset_tar, mine_scenarios,
};

fn pc01_frame_crc(hdr_bytes: &[u8; PC01_HEADER_LEN], payload: &[u8]) -> u32 {
    let c = crc32c(&hdr_bytes[0..52]);
    let c = crc32c_append(c, &hdr_bytes[56..88]);
    crc32c_append(c, payload)
}

fn build_crafted_pc01_frame(mut hdr: PointCloudHeader, payload: &[u8]) -> Vec<u8> {
    hdr.crc32c = 0;
    let mut hdr_bytes = hdr.to_bytes();
    let crc = pc01_frame_crc(&hdr_bytes, payload);
    hdr_bytes[52..56].copy_from_slice(&crc.to_le_bytes());
    let mut out = Vec::with_capacity(PC01_HEADER_LEN + payload.len());
    out.extend_from_slice(&hdr_bytes);
    out.extend_from_slice(payload);
    out
}

fn write_mcap_record(opcode: u8, body: &[u8], out: &mut Vec<u8>) {
    out.push(opcode);
    out.extend_from_slice(&(body.len() as u64).to_le_bytes());
    out.extend_from_slice(body);
}

fn write_mcap_str(s: &str, out: &mut Vec<u8>) {
    out.extend_from_slice(&(s.len() as u32).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn make_mcap_header_body() -> Vec<u8> {
    let mut h = Vec::new();
    write_mcap_str("ros2", &mut h);
    write_mcap_str("rt3-test", &mut h);
    h
}

fn make_mcap_schema_body(id: u16, name: &str, encoding: &str, data: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&id.to_le_bytes());
    write_mcap_str(name, &mut b);
    write_mcap_str(encoding, &mut b);
    b.extend_from_slice(&(data.len() as u32).to_le_bytes());
    b.extend_from_slice(data);
    b
}

fn make_mcap_channel_body(id: u16, schema_id: u16, topic: &str, enc: &str) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&id.to_le_bytes());
    b.extend_from_slice(&schema_id.to_le_bytes());
    write_mcap_str(topic, &mut b);
    write_mcap_str(enc, &mut b);
    b.extend_from_slice(&0u32.to_le_bytes()); // empty metadata
    b
}

fn make_mcap_chunk_body(
    start_t: u64,
    end_t: u64,
    uncomp_size: u64,
    uncomp_crc: u32,
    comp: &str,
    records: &[u8],
) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&start_t.to_le_bytes());
    b.extend_from_slice(&end_t.to_le_bytes());
    b.extend_from_slice(&uncomp_size.to_le_bytes());
    b.extend_from_slice(&uncomp_crc.to_le_bytes());
    write_mcap_str(comp, &mut b);
    b.extend_from_slice(&(records.len() as u64).to_le_bytes());
    b.extend_from_slice(records);
    b
}

fn finalize_mcap_with_crcs(
    data_records: &[u8],
    summary_records: &[u8],
    data_crc_override: Option<u32>,
    summary_crc_override: Option<u32>,
    summary_start_override: Option<u64>,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(MCAP_MAGIC);
    out.extend_from_slice(data_records);

    let data_crc = data_crc_override.unwrap_or_else(|| crc32_ieee(&out));
    write_mcap_record(OP_DATA_END, &data_crc.to_le_bytes(), &mut out);

    let actual_summary_start = out.len() as u64;
    out.extend_from_slice(summary_records);

    let summary_start = summary_start_override.unwrap_or(actual_summary_start);
    out.push(OP_FOOTER);
    out.extend_from_slice(&20u64.to_le_bytes());
    out.extend_from_slice(&summary_start.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes());
    let summary_crc = summary_crc_override
        .unwrap_or_else(|| crc32_ieee(&out[actual_summary_start as usize..]));
    out.extend_from_slice(&summary_crc.to_le_bytes());
    out.extend_from_slice(MCAP_MAGIC);
    out
}

fn parse_ustar_entries(tar: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut entries = Vec::new();
    let mut pos = 0usize;
    while pos + 512 <= tar.len() {
        let hdr = &tar[pos..pos + 512];
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        let name_end = hdr[..100].iter().position(|&b| b == 0).unwrap_or(100);
        let name = std::str::from_utf8(&hdr[..name_end]).unwrap().to_string();
        let size_str = std::str::from_utf8(&hdr[124..135])
            .unwrap()
            .trim_matches(|c: char| c == '\0' || c == ' ');
        let size = usize::from_str_radix(size_str, 8).unwrap();
        pos += 512;
        let data = tar[pos..pos + size].to_vec();
        pos += size.div_ceil(512) * 512;
        entries.push((name, data));
    }
    entries
}

// ============================================================================
// [RT3-05] PC01 Pre-Validation No-OOM (89 B -> 120 MiB) & Safe Varint Lengths
// ============================================================================

#[test]
fn test_rt3_05_pc01_prevalidation_no_oom_89b_and_varint_overflow() {
    let base_hdr = |mode: PointCloudMode, step_mm: f32| PointCloudHeader {
        version: PC01_VERSION,
        mode,
        flags: 0,
        point_count: MAX_POINTS_PER_SWEEP as u32,
        quant_step_mm: step_mm,
        min_xyz: [0.0; 3],
        max_xyz: [10.0; 3],
        centroid: [5.0; 3],
        crc32c: 0,
        raw_sha256: [0u8; 32],
    };

    let t0 = Instant::now();

    // 89-byte attack frames (88 B header + 1 B sub-codec byte) across all quantized sub-codecs!
    for sub in [3u8, 4u8, 5u8, 6u8] {
        let frame_xyz = build_crafted_pc01_frame(
            base_hdr(PointCloudMode::QuantizedMmXyz, 1.0),
            &[sub],
        );
        assert_eq!(frame_xyz.len(), 89);
        assert!(decode_xyz_quantized_mm(&frame_xyz).is_err());

        let frame_lidar = build_crafted_pc01_frame(
            base_hdr(PointCloudMode::QuantizedMmLidar, 1.0),
            &[sub],
        );
        assert_eq!(frame_lidar.len(), 89);
        assert!(decode_quantized_mm(&frame_lidar).is_err());
    }

    // 93-byte SUB_GRID_RESIDUAL claiming 10M points with 3 zero-length streams
    let grid_bomb = build_crafted_pc01_frame(
        base_hdr(PointCloudMode::BitExactXyz, 1.0),
        &[1u8, 0u8, 0u8, 0u8, 0u8],
    );
    assert!(decode_xyz_lossless(&grid_bomb).is_err());

    // SUB_MORTON_XYZ_DELTA_QUANT claiming 10M points with 3 zero-length streams
    let morton_xyz_bomb = build_crafted_pc01_frame(
        base_hdr(PointCloudMode::QuantizedMmXyz, 1.0),
        &[5u8, 0u8, 0u8, 0u8],
    );
    assert!(decode_xyz_quantized_mm(&morton_xyz_bomb).is_err());

    // Crafted u64::MAX varint stream length (tests usize::try_from / overflow guard)
    let u64_max_varint: [u8; 10] = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01];
    let mut varint_bomb_payload = vec![1u8, 0u8];
    varint_bomb_payload.extend_from_slice(&u64_max_varint);
    let varint_bomb = build_crafted_pc01_frame(
        base_hdr(PointCloudMode::BitExactXyz, 1.0),
        &varint_bomb_payload,
    );
    assert!(decode_xyz_lossless(&varint_bomb).is_err());

    // Must complete almost instantaneously (< 50 ms), proving no 120 MiB allocations occurred!
    assert!(
        t0.elapsed().as_millis() < 200,
        "PC01 pre-validation rejection took too long: {:?}",
        t0.elapsed()
    );
}

// ============================================================================
// [RT3-06] PC01 Extreme Finite f32 Overflow Panic & Silent Saturation Fix
// ============================================================================

#[test]
fn test_rt3_06_pc01_extreme_f32_no_panic_no_saturation() {
    // 1. f32::MAX / -f32::MAX in SUB_UNSHIFTED_QUANT -> rejected cleanly with InvalidArgument
    let extreme_xyz = vec![[-f32::MAX, 0.0, 0.0], [f32::MAX, 0.0, 0.0]];
    assert!(matches!(
        encode_xyz_quantized_mm(&extreme_xyz, 1.0),
        Err(DbError::InvalidArgument(_))
    ));

    let extreme_lidar = vec![
        LidarPoint {
            x: -5.0e15_f32,
            y: 0.0,
            z: 0.0,
            intensity: 100,
            ring: 0,
            timestamp_offset_us: 0,
        },
        LidarPoint {
            x: 5.0e15_f32,
            y: 0.0,
            z: 0.0,
            intensity: 101,
            ring: 0,
            timestamp_offset_us: 10,
        },
    ];
    // At resolution_mm = 1.0, scaled = +-5e18 > i64::MAX / 2 (~4.61e18): must reject cleanly!
    assert!(matches!(
        encode_quantized_mm(&extreme_lidar, 1.0),
        Err(DbError::InvalidArgument(_))
    ));
    assert!(matches!(
        encode_xyz_quantized_mm(&[[-5.0e15_f32, 0.0, 0.0], [5.0e15_f32, 0.0, 0.0]], 1.0),
        Err(DbError::InvalidArgument(_))
    ));

    // 2. Valid giant world-coordinate span (1e10 m = 10 million km!) fits safely in i64/2 and roundtrips!
    let giant_valid = vec![[-1.0e10_f32, 100.0, -50.0], [1.0e10_f32, -100.0, 50.0]];
    let enc_g = encode_xyz_quantized_mm(&giant_valid, 1.0).unwrap();
    let (_hdr_g, dec_g) = decode_xyz_quantized_mm(&enc_g).unwrap();
    assert_eq!(dec_g.len(), 2);
    assert!((dec_g[0][0] - giant_valid[0][0]).abs() <= 2048.0);
    assert!((dec_g[1][0] - giant_valid[1][0]).abs() <= 2048.0);

    // 3. Scanline-ordered cloud clustered near 1e30 (fits_morton_21 == true):
    //    exercises relative min_xyz quantization in is_scanline_ordered_lidar with ZERO overflow panic!
    let clustered_huge: Vec<LidarPoint> = (0..64)
        .map(|i| LidarPoint {
            x: 1.0e30_f32,
            y: 1.0e30_f32,
            z: 1.0e30_f32,
            intensity: i as u16,
            ring: (i % 4) as u8,
            timestamp_offset_us: i * 10,
        })
        .collect();
    let enc_huge = encode_quantized_mm(&clustered_huge, 1.0).unwrap();
    let (_hdr_h, dec_h) = decode_quantized_mm(&enc_huge).unwrap();
    assert_eq!(dec_h.len(), 64);
    assert_eq!(dec_h[0].x, 1.0e30_f32);
}

// ============================================================================
// [RT3-07] PC01 Worst-Case Valid Sweeps Fallback & max_inner Guarantee
// ============================================================================

#[test]
fn test_rt3_07_pc01_worst_case_grid_residual_and_unshifted_roundtrip() {
    // 1. Deceptive sweep: every stride-sampled index (step = 4096 / 256 = 16) sits on exact 1mm grid,
    //    tricking detect_exact_grid into choosing SUB_GRID_RESIDUAL, while all other 3840 points
    //    are arbitrary continuous floats (would blow up exceptions without fallback!).
    let n = 4096usize;
    let mut state = 0xDEAD_BEEF_CAFE_BABEu64;
    let mut next_f32 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let bits = (state as u32 & 0x007F_FFFF) | 0x4100_0000; // finite f32 in [8.0, 16.0)
        f32::from_bits(bits)
    };

    let mut deceptive_lidar = Vec::with_capacity(n);
    let mut deceptive_xyz = Vec::with_capacity(n);
    for i in 0..n {
        let (x, y, z) = if i % 16 == 0 {
            ((i as f32) / 1000.0, 1.0, 2.0)
        } else {
            (next_f32(), next_f32(), next_f32())
        };
        deceptive_xyz.push([x, y, z]);
        deceptive_lidar.push(LidarPoint {
            x,
            y,
            z,
            intensity: ((i * 7919) & 0xFFFF) as u16,
            ring: (i % 64) as u8,
            timestamp_offset_us: (i as u32).wrapping_mul(1_000_003),
        });
    }

    let enc_l = encode_lidar_lossless(&deceptive_lidar).unwrap();
    let (hdr_l, dec_l) = decode_lidar_lossless(&enc_l).unwrap();
    // Fell back to SUB_FLOAT_PRED_SHUFFLE -> quant_step_mm == 0.0!
    assert_eq!(hdr_l.quant_step_mm, 0.0);
    assert!(deceptive_lidar.iter().zip(dec_l.iter()).all(|(a, b)| a.bit_eq(b)));

    let enc_x = encode_xyz_lossless(&deceptive_xyz).unwrap();
    let (hdr_x, dec_x) = decode_xyz_lossless(&enc_x).unwrap();
    assert_eq!(hdr_x.quant_step_mm, 0.0);
    assert_eq!(sha256_xyz_points(&dec_x), sha256_xyz_points(&deceptive_xyz));

    // 2. Worst-case SUB_UNSHIFTED_QUANT sweep with giant alternating +-1e12 m deltas + noisy aux
    //    (each point takes ~36-39 raw inner bytes > old 32 B/pt cap, guaranteed decodable under 48 B/pt!)
    let mut worst_unshifted = Vec::with_capacity(512);
    for i in 0..512usize {
        let sign = if i % 2 == 0 { 1.0_f32 } else { -1.0_f32 };
        worst_unshifted.push(LidarPoint {
            x: sign * (1.0e12_f32 + (i as f32) * 1.0e6),
            y: -sign * (9.0e11_f32 + (i as f32) * 2.0e6),
            z: sign * (8.0e11_f32 + (i as f32) * 3.0e6),
            intensity: if i % 2 == 0 { 0 } else { u16::MAX },
            ring: (i % 256) as u8,
            timestamp_offset_us: if i % 2 == 0 { 0 } else { u32::MAX },
        });
    }
    let enc_u = encode_quantized_mm(&worst_unshifted, 1.0).unwrap();
    let (_hdr_u, dec_u) = decode_quantized_mm(&enc_u).unwrap();
    assert_eq!(dec_u.len(), worst_unshifted.len());
}

// ============================================================================
// [RT3-08] PC01 Header Integrity, AABB Verification & Empty Quantized SHA
// ============================================================================

#[test]
fn test_rt3_08_pc01_header_crc_aabb_tamper_and_empty_quantized_sha() {
    let pts = vec![
        LidarPoint {
            x: 1.0,
            y: 2.0,
            z: 3.0,
            intensity: 100,
            ring: 0,
            timestamp_offset_us: 0,
        },
        LidarPoint {
            x: 10.0,
            y: 20.0,
            z: 30.0,
            intensity: 200,
            ring: 1,
            timestamp_offset_us: 100,
        },
    ];
    let enc_exact = encode_lidar_lossless(&pts).unwrap();
    let enc_quant = encode_quantized_mm(&pts, 1.0).unwrap();

    // 1. Any 1-bit flip in header fields (flags, quant_step_mm, min_xyz, max_xyz, centroid, raw_sha256)
    //    MUST be rejected by CRC32C!
    for byte_offset in [6usize, 12, 16, 28, 40, 60] {
        let mut tam_e = enc_exact.clone();
        tam_e[byte_offset] ^= 0x01;
        assert!(
            decode_lidar_lossless(&tam_e).is_err(),
            "bit-exact decoder accepted 1-bit header tamper at offset {byte_offset}"
        );

        let mut tam_q = enc_quant.clone();
        tam_q[byte_offset] ^= 0x01;
        assert!(
            decode_quantized_mm(&tam_q).is_err(),
            "quantized decoder accepted 1-bit header tamper at offset {byte_offset}"
        );
    }

    // 2. inspect_header rejects NaN, Inf, and inverted min_xyz > max_xyz directly!
    let mut nan_hdr = inspect_header(&enc_exact).unwrap();
    nan_hdr.min_xyz[0] = f32::NAN;
    assert!(inspect_header(&nan_hdr.to_bytes()).is_err());

    let mut inf_hdr = inspect_header(&enc_exact).unwrap();
    inf_hdr.centroid[2] = f32::INFINITY;
    assert!(inspect_header(&inf_hdr.to_bytes()).is_err());

    let mut inv_hdr = inspect_header(&enc_exact).unwrap();
    inv_hdr.min_xyz[1] = 50.0;
    inv_hdr.max_xyz[1] = 10.0;
    assert!(inspect_header(&inv_hdr.to_bytes()).is_err());

    // 3. Forged AABB with recomputed valid CRC32C AND valid raw_sha256 MUST still fail AABB cross-check!
    let mut forged_exact_hdr = inspect_header(&enc_exact).unwrap();
    forged_exact_hdr.max_xyz[0] = 999.0; // inflated AABB
    let forged_exact = build_crafted_pc01_frame(forged_exact_hdr, &enc_exact[PC01_HEADER_LEN..]);
    assert!(matches!(
        decode_lidar_lossless(&forged_exact),
        Err(DbError::Corruption(_))
    ));

    let mut forged_quant_hdr = inspect_header(&enc_quant).unwrap();
    forged_quant_hdr.max_xyz[0] = 999.0; // inflated AABB
    let forged_quant = build_crafted_pc01_frame(forged_quant_hdr, &enc_quant[PC01_HEADER_LEN..]);
    assert!(matches!(
        decode_quantized_mm(&forged_quant),
        Err(DbError::Corruption(_))
    ));

    // 4. Empty quantized frames MUST verify raw_sha256 even when n == 0!
    let empty_q_lidar = encode_quantized_mm(&[], 1.0).unwrap();
    assert_eq!(decode_quantized_mm(&empty_q_lidar).unwrap().1.len(), 0);
    let mut bad_empty_ql = inspect_header(&empty_q_lidar).unwrap();
    bad_empty_ql.raw_sha256[0] ^= 0xFF;
    let bad_empty_ql_bytes = build_crafted_pc01_frame(bad_empty_ql, &[]);
    assert!(matches!(
        decode_quantized_mm(&bad_empty_ql_bytes),
        Err(DbError::Corruption(_))
    ));

    let empty_q_xyz = encode_xyz_quantized_mm(&[], 1.0).unwrap();
    assert_eq!(decode_xyz_quantized_mm(&empty_q_xyz).unwrap().1.len(), 0);
    let mut bad_empty_qx = inspect_header(&empty_q_xyz).unwrap();
    bad_empty_qx.raw_sha256[0] ^= 0xFF;
    let bad_empty_qx_bytes = build_crafted_pc01_frame(bad_empty_qx, &[]);
    assert!(matches!(
        decode_xyz_quantized_mm(&bad_empty_qx_bytes),
        Err(DbError::Corruption(_))
    ));
    let _ = sha256_lidar_points(&[]);
}

// ============================================================================
// [RT3-04] TA01 56 B Eager OOM & Constant-Subframe Zip Bomb Rejection
// ============================================================================

#[test]
fn test_rt3_04_ta01_56b_eager_oom_and_constant_subframe_zip_bomb() {
    let make_ta01_header = |fmt: SampleFormat, ch: u16, block_size: u32, frames: u64| -> Vec<u8> {
        let mut h = Vec::with_capacity(56);
        h.extend_from_slice(TA01_MAGIC);
        h.push(TA01_VERSION);
        h.push(fmt as u8);
        h.extend_from_slice(&ch.to_le_bytes());
        h.extend_from_slice(&48_000u32.to_le_bytes());
        h.extend_from_slice(&block_size.to_le_bytes());
        h.extend_from_slice(&frames.to_le_bytes());
        h.extend_from_slice(&[0u8; 32]);
        h
    };

    // 1. 56-byte header claiming 8 ch x 100M frames (= 800M samples -> 3.2 GiB OOM before fix!)
    let bomb_56b = make_ta01_header(SampleFormat::Pcm16, 8, 65_536, 100_000_000);
    assert_eq!(bomb_56b.len(), 56);
    assert!(inspect_audio_header(&bomb_56b).is_err());
    assert!(decode_pcm16(&bomb_56b).is_err());

    // 2. 56-byte header right at total-sample cap (1 ch x 64M frames) with 0 payload bytes:
    //    must fail truncated check immediately with ZERO 256 MiB eager allocation!
    let t0 = Instant::now();
    let eager_56b = make_ta01_header(
        SampleFormat::Pcm16,
        1,
        65_536,
        MAX_TOTAL_DECODED_SAMPLES as u64,
    );
    assert!(decode_pcm16(&eager_56b).is_err());
    assert!(t0.elapsed().as_millis() < 50);

    // 3. 32-bit truncation trap: (1u64 << 32) + 1 frames_per_channel MUST fail even before usize cast!
    let trunc_56b = make_ta01_header(SampleFormat::Pcm24, 1, 4096, (1u64 << 32) + 1);
    assert!(inspect_audio_header(&trunc_56b).is_err());
    assert!(decode_pcm24(&trunc_56b).is_err());

    // 4. ~65 KiB constant-subframe zip bomb: 8 channels x 1221 frames x 65_536 samples = 640M samples!
    let num_frames = 1221u64;
    let block_size = 65_536u32;
    let frames_per_ch = num_frames * (block_size as u64); // 80,019,456 x 8 = 640M > 64M cap!
    let mut zip_bomb = make_ta01_header(SampleFormat::Pcm16, 8, block_size, frames_per_ch);
    // Build one valid constant frame payload (8 channels x 5 bytes = 40 bytes)
    let mut const_payload = Vec::with_capacity(40);
    for _ in 0..8 {
        const_payload.push(0u8); // SUBFRAME_CONSTANT
        const_payload.extend_from_slice(&0i32.to_le_bytes());
    }
    let frame_crc = crc32c(&const_payload);
    for _ in 0..num_frames {
        zip_bomb.extend_from_slice(&block_size.to_le_bytes());
        zip_bomb.push(0u8); // DECORR_INDEPENDENT
        zip_bomb.extend_from_slice(&(const_payload.len() as u32).to_le_bytes());
        zip_bomb.extend_from_slice(&frame_crc.to_le_bytes());
        zip_bomb.extend_from_slice(&const_payload);
    }
    assert!(zip_bomb.len() < 100_000);
    assert!(inspect_audio_header(&zip_bomb).is_err());
    assert!(decode_pcm16(&zip_bomb).is_err());

    // 5. Legitimate 8-channel audio well within cap still roundtrips 100% bit-exact!
    let valid_8ch: Vec<i16> = (0..8 * 1024).map(|i| ((i * 37) % 1000) as i16).collect();
    let enc = encode_pcm16(&valid_8ch, 8, 48_000).unwrap();
    let dec = decode_pcm16(&enc).unwrap();
    assert_eq!(dec.samples, valid_8ch);
    assert_eq!(dec.header.raw_sha256, sha256_pcm16(&valid_8ch));
}

// ============================================================================
// [RT3-16] VoiceStreamAnalyzer NaN/Inf, Empty-Frame, Neg TS, Autocorr & Bounds
// ============================================================================

#[test]
fn test_rt3_16_voice_stream_analyzer_hardening() {
    // 1. Pathological VadConfig sanitized in new() (sample_rate=0, NaN thresholds, inverted ZCR)
    let bad_cfg = VadConfig {
        sample_rate_hz: 0,
        energy_threshold_db: f64::NAN,
        snr_margin_db: f64::INFINITY,
        zcr_min: 0.9,
        zcr_max: 0.1,
        hangover_frames: usize::MAX,
        barge_in_min_frames: 0,
    };
    let mut analyzer = VoiceStreamAnalyzer::new(bad_cfg);

    // 2. Non-finite timestamps ignored without poisoning analyzer state
    let voiced_frame: Vec<i16> = (0..320)
        .map(|i| {
            let t = (i as f64) / 16_000.0;
            (12_000.0 * (std::f64::consts::TAU * 160.0 * t).sin()) as i16
        })
        .collect();
    let r_nan = analyzer.push_audio_frame(VoiceChannel::User, f64::NAN, &voiced_frame);
    assert!(!r_nan.is_speech);
    analyzer.push_audio_frame(VoiceChannel::Agent, f64::INFINITY, &voiced_frame);
    analyzer.push_turn_event(&VoiceTurnEvent {
        timestamp_ms: f64::NEG_INFINITY,
        kind: VoiceEventKind::UserSpeechEnd,
    });
    analyzer.push_turn_event(&VoiceTurnEvent {
        timestamp_ms: f64::NAN,
        kind: VoiceEventKind::AgentSpeechStart,
    });

    // 3. Empty frame yields frame_dur_ms == 0.0 (does not invent 20 ms!)
    let mut empty_analyzer = VoiceStreamAnalyzer::new(VadConfig {
        sample_rate_hz: 0,
        ..Default::default()
    });
    empty_analyzer.push_audio_frame(VoiceChannel::User, 100.0, &[]);
    let empty_rep = empty_analyzer.finalize();
    assert_eq!(empty_rep.duration_ms, 0.0);
    assert_eq!(empty_rep.user_speech_ms, 0.0);

    // 4. Negative timestamps compute accurate duration & latency (last_ts_ms: Option<f64>)
    let mut neg_analyzer = VoiceStreamAnalyzer::new(VadConfig::default());
    neg_analyzer.push_audio_frame(VoiceChannel::User, -500.0, &voiced_frame); // 20ms -> ends -480
    neg_analyzer.push_audio_frame(VoiceChannel::User, -100.0, &voiced_frame); // 20ms -> ends -80
    let neg_rep = neg_analyzer.finalize();
    assert!(
        (neg_rep.duration_ms - 420.0).abs() < 1e-6,
        "expected 420.0 ms duration for [-500, -80], got {}",
        neg_rep.duration_ms
    );

    // 5. Quadratic autocorrelation DoS resistance on a huge 100,000-sample voiced slice
    let huge_voiced: Vec<i16> = (0..100_000)
        .map(|i| {
            let t = (i as f64) / 16_000.0;
            (11_000.0 * (std::f64::consts::TAU * 150.0 * t).sin()) as i16
        })
        .collect();
    let t0 = Instant::now();
    let res_huge = analyzer.push_audio_frame(VoiceChannel::User, 0.0, &huge_voiced);
    assert!(
        t0.elapsed().as_millis() < 200,
        "huge frame autocorrelation took {:?}",
        t0.elapsed()
    );
    assert!(res_huge.rms_db.is_finite());

    // 6. Unbounded latency vector cap (10,000 entries max!)
    let mut bound_analyzer = VoiceStreamAnalyzer::new(VadConfig::default());
    for i in 0..12_500usize {
        let base = (i as f64) * 100.0;
        bound_analyzer.push_turn_event(&VoiceTurnEvent {
            timestamp_ms: base,
            kind: VoiceEventKind::UserSpeechEnd,
        });
        bound_analyzer.push_turn_event(&VoiceTurnEvent {
            timestamp_ms: base + 20.0,
            kind: VoiceEventKind::AgentSpeechStart,
        });
        bound_analyzer.push_turn_event(&VoiceTurnEvent {
            timestamp_ms: base + 30.0,
            kind: VoiceEventKind::UserSpeechStart,
        });
        bound_analyzer.push_turn_event(&VoiceTurnEvent {
            timestamp_ms: base + 55.0,
            kind: VoiceEventKind::AgentSpeechEnd,
        });
    }
    let brep = bound_analyzer.finalize();
    assert_eq!(brep.barge_in_latencies_ms.len(), 10_000);
    assert_eq!(brep.turn_endpoint_latencies_ms.len(), 10_000);
    assert_eq!(brep.barge_in_count, 12_500);
    assert!(brep.estimated_mos.is_finite());
    assert!(brep.duration_ms.is_finite());
}

// ============================================================================
// [RT3-02] MCAP Cumulative Multi-Chunk Zip Bomb & Zero-Copy ASOF Sharing
// ============================================================================

#[test]
fn test_rt3_02_mcap_cumulative_multi_chunk_zip_bomb_and_zero_copy_asof() {
    // 1. Multi-chunk zip bomb: 5 chunks x 64 MiB = 320 MiB > MAX_MCAP_TOTAL_UNCOMPRESSED (256 MiB)!
    //    Each individual chunk is 64 MiB (<= 256 MiB per-chunk cap) and compresses to ~3 KiB via Zstd!
    let chunk_raw_size = 64 * 1024 * 1024usize;
    assert!(chunk_raw_size * 5 > MAX_MCAP_TOTAL_UNCOMPRESSED);
    // Build one 64 MiB zero-filled unknown-opcode record so zstd compresses it to a tiny payload
    let mut single_chunk_raw = Vec::with_capacity(chunk_raw_size);
    single_chunk_raw.push(0xFE); // unknown extension opcode
    single_chunk_raw.extend_from_slice(&((chunk_raw_size - 9) as u64).to_le_bytes());
    single_chunk_raw.resize(chunk_raw_size, 0u8);
    let chunk_crc = crc32_ieee(&single_chunk_raw);
    let chunk_zstd = zstd::bulk::compress(&single_chunk_raw, 1).unwrap();
    drop(single_chunk_raw);

    let mut data_section = Vec::new();
    write_mcap_record(OP_HEADER, &make_mcap_header_body(), &mut data_section);
    let chunk_body = make_mcap_chunk_body(
        0,
        0,
        chunk_raw_size as u64,
        chunk_crc,
        "zstd",
        &chunk_zstd,
    );
    for _ in 0..5 {
        write_mcap_record(OP_CHUNK, &chunk_body, &mut data_section);
    }
    let bomb_file = finalize_mcap_with_crcs(&data_section, &[], None, None, None);
    assert!(bomb_file.len() < 200_000);
    assert!(matches!(
        read_mcap(&bomb_file),
        Err(DbError::PayloadTooLarge(_))
    ));

    // 2. Zero-copy ASOF: 10,000 master ticks matching ONE 512 KiB slow sensor message ->
    //    shared via Arc<[u8]> (512 KiB total instead of 5 GiB of Vec copies!)
    let mut channels = BTreeMap::new();
    channels.insert(
        1,
        McapChannel {
            id: 1,
            schema_id: 0,
            topic: "/imu/fast".into(),
            message_encoding: "raw".into(),
            metadata: BTreeMap::new(),
        },
    );
    channels.insert(
        2,
        McapChannel {
            id: 2,
            schema_id: 0,
            topic: "/cam/slow_big".into(),
            message_encoding: "raw".into(),
            metadata: BTreeMap::new(),
        },
    );
    let mut messages = Vec::with_capacity(10_001);
    messages.push(McapMessage {
        channel_id: 2,
        sequence: 0,
        log_time: 1_000,
        publish_time: 1_000,
        data: vec![0xABu8; 512 * 1024], // 512 KiB payload
    });
    for i in 0..10_000u64 {
        messages.push(McapMessage {
            channel_id: 1,
            sequence: i as u32,
            log_time: 1_000 + i * 1_000,
            publish_time: 1_000 + i * 1_000,
            data: vec![1u8; 8],
        });
    }
    let ep = McapEpisode {
        header: McapHeader::default(),
        footer: McapFooter::default(),
        schemas: BTreeMap::new(),
        channels,
        messages,
        statistics: None,
        chunks_read: 0,
    };

    let cfg = AsofSyncConfig::new("/imu/fast", 100_000_000);
    let synced = sync_multi_sensor_episode(&ep, &cfg).unwrap();
    assert_eq!(synced.frames.len(), 10_000);
    let p_first = &synced.frames[0].sensors["/cam/slow_big"].payload;
    let p_last = &synced.frames[9_999].sensors["/cam/slow_big"].payload;
    assert_eq!(p_first.len(), 512 * 1024);
    assert!(
        Arc::ptr_eq(p_first, p_last),
        "ASOF synced sensor samples must share Arc<[u8]> zero-copy"
    );
}

// ============================================================================
// [RT3-03] MCAP ASOF Signed Overflow (1u64 << 63 / i64::MIN) No-Panic Fix
// ============================================================================

#[test]
fn test_rt3_03_mcap_asof_signed_overflow_i64_min_no_panic() {
    let mut channels = BTreeMap::new();
    channels.insert(
        1,
        McapChannel {
            id: 1,
            schema_id: 0,
            topic: "/master".into(),
            message_encoding: "raw".into(),
            metadata: BTreeMap::new(),
        },
    );
    channels.insert(
        2,
        McapChannel {
            id: 2,
            schema_id: 0,
            topic: "/sensor".into(),
            message_encoding: "raw".into(),
            metadata: BTreeMap::new(),
        },
    );

    let ep = McapEpisode {
        header: McapHeader::default(),
        footer: McapFooter::default(),
        schemas: BTreeMap::new(),
        channels,
        messages: vec![
            McapMessage {
                channel_id: 2,
                sequence: 0,
                log_time: 0,
                publish_time: 0,
                data: b"s0".to_vec(),
            },
            McapMessage {
                channel_id: 1,
                sequence: 0,
                log_time: 1u64 << 63,
                publish_time: 1u64 << 63,
                data: b"m_half".to_vec(),
            },
            McapMessage {
                channel_id: 1,
                sequence: 1,
                log_time: u64::MAX,
                publish_time: u64::MAX,
                data: b"m_max".to_vec(),
            },
            McapMessage {
                channel_id: 2,
                sequence: 1,
                log_time: u64::MAX,
                publish_time: u64::MAX,
                data: b"s_max".to_vec(),
            },
        ],
        statistics: None,
        chunks_read: 0,
    };

    // Tight skew filter MUST filter out BEFORE signed cast without panicking in BOTH modes!
    for mode in [AsofMode::Backward, AsofMode::Nearest] {
        let mut cfg = AsofSyncConfig::new("/master", 50_000_000);
        cfg.mode = mode;
        let synced = sync_multi_sensor_episode(&ep, &cfg).unwrap();
        assert_eq!(synced.frames.len(), 2);
        // Frame 0 at 1<<63 has no sensor within 50ms -> missing, no panic!
        assert!(!synced.frames[0].sensors.contains_key("/sensor"));
        // Frame 1 at u64::MAX matches s_max at u64::MAX with 0 skew
        assert_eq!(synced.frames[1].sensors["/sensor"].skew_ns, 0);
    }

    // Unlimited skew (u64::MAX) MUST safely clamp signed skew to -i64::MAX / +i64::MAX (zero -i64::MIN panic!)
    for mode in [AsofMode::Backward, AsofMode::Nearest] {
        let mut cfg = AsofSyncConfig::new("/master", u64::MAX);
        cfg.mode = mode;
        let synced = sync_multi_sensor_episode(&ep, &cfg).unwrap();
        assert_eq!(synced.frames.len(), 2);
        let s0 = &synced.frames[0].sensors["/sensor"];
        assert!(s0.skew_ns == -i64::MAX || s0.skew_ns == i64::MAX);
    }
}

// ============================================================================
// [RT3-12] MCAP v0 Spec Hardening & read_mcap_strict
// ============================================================================

#[test]
fn test_rt3_12_mcap_spec_hardening_and_strict_crc() {
    let header_rec = {
        let mut v = Vec::new();
        write_mcap_record(OP_HEADER, &make_mcap_header_body(), &mut v);
        v
    };

    // 1. OP_CHUNK placed inside Summary section (after OP_DATA_END) -> REJECTED!
    let mut sum_with_chunk = Vec::new();
    let empty_chunk = make_mcap_chunk_body(0, 0, 0, 0, "", &[]);
    write_mcap_record(OP_CHUNK, &empty_chunk, &mut sum_with_chunk);
    let file_chunk_in_summary =
        finalize_mcap_with_crcs(&header_rec, &sum_with_chunk, None, None, None);
    assert!(matches!(
        read_mcap(&file_chunk_in_summary),
        Err(DbError::Corruption(_))
    ));

    // 1b. OP_MESSAGE placed inside Summary section -> REJECTED!
    let mut sum_with_msg = Vec::new();
    let msg_body = [0u8; 22];
    write_mcap_record(OP_MESSAGE, &msg_body, &mut sum_with_msg);
    let file_msg_in_summary =
        finalize_mcap_with_crcs(&header_rec, &sum_with_msg, None, None, None);
    assert!(matches!(
        read_mcap(&file_msg_in_summary),
        Err(DbError::Corruption(_))
    ));

    // 1c. OP_STATISTICS with inverted message_start_time > message_end_time -> REJECTED!
    let mut sum_bad_stats = Vec::new();
    let mut bad_stats_body = Vec::new();
    bad_stats_body.extend_from_slice(&1u64.to_le_bytes()); // message_count
    bad_stats_body.extend_from_slice(&0u16.to_le_bytes()); // schema_count
    bad_stats_body.extend_from_slice(&0u32.to_le_bytes()); // channel_count
    bad_stats_body.extend_from_slice(&0u32.to_le_bytes()); // attachment_count
    bad_stats_body.extend_from_slice(&0u32.to_le_bytes()); // metadata_count
    bad_stats_body.extend_from_slice(&0u32.to_le_bytes()); // chunk_count
    bad_stats_body.extend_from_slice(&9_999u64.to_le_bytes()); // message_start_time > end_time!
    bad_stats_body.extend_from_slice(&1_000u64.to_le_bytes()); // message_end_time
    bad_stats_body.extend_from_slice(&0u32.to_le_bytes()); // map_len
    write_mcap_record(OP_STATISTICS, &bad_stats_body, &mut sum_bad_stats);
    let file_bad_stats = finalize_mcap_with_crcs(&header_rec, &sum_bad_stats, None, None, None);
    assert!(read_mcap(&file_bad_stats).is_err());

    // 2. Footer with mismatched summary_start -> REJECTED!
    let file_bad_sum_start = finalize_mcap_with_crcs(&header_rec, &[], None, None, Some(8));
    assert!(matches!(
        read_mcap(&file_bad_sum_start),
        Err(DbError::Corruption(_))
    ));

    // 3. Trailing bytes after Footer before trailing magic -> REJECTED!
    let mut file_trailing = finalize_mcap_with_crcs(&header_rec, &[], None, None, None);
    let insert_at = file_trailing.len() - 8;
    file_trailing.splice(insert_at..insert_at, [0xAA, 0xBB, 0xCC]);
    assert!(matches!(
        read_mcap(&file_trailing),
        Err(DbError::Corruption(_))
    ));

    // 4. Schema.id == 0 -> REJECTED!
    let mut data_schema0 = header_rec.clone();
    write_mcap_record(
        OP_SCHEMA,
        &make_mcap_schema_body(0, "invalid", "raw", b""),
        &mut data_schema0,
    );
    let file_schema0 = finalize_mcap_with_crcs(&data_schema0, &[], None, None, None);
    assert!(read_mcap(&file_schema0).is_err());

    // 5. Chunk with start_time > end_time -> REJECTED!
    let mut data_inv_time = header_rec.clone();
    let bad_time_chunk = make_mcap_chunk_body(2_000, 1_000, 0, 0, "", &[]);
    write_mcap_record(OP_CHUNK, &bad_time_chunk, &mut data_inv_time);
    let file_inv_time = finalize_mcap_with_crcs(&data_inv_time, &[], None, None, None);
    assert!(read_mcap(&file_inv_time).is_err());

    // 6. Conflicting duplicate Schema / Channel definitions -> REJECTED!
    let mut data_dup_schema = header_rec.clone();
    write_mcap_record(
        OP_SCHEMA,
        &make_mcap_schema_body(1, "schema_a", "raw", b"v1"),
        &mut data_dup_schema,
    );
    write_mcap_record(
        OP_SCHEMA,
        &make_mcap_schema_body(1, "schema_conflict", "raw", b"v2"),
        &mut data_dup_schema,
    );
    let file_dup_schema = finalize_mcap_with_crcs(&data_dup_schema, &[], None, None, None);
    assert!(matches!(
        read_mcap(&file_dup_schema),
        Err(DbError::Corruption(_))
    ));

    let mut data_dup_chan = header_rec.clone();
    write_mcap_record(
        OP_CHANNEL,
        &make_mcap_channel_body(1, 0, "/topic_a", "raw"),
        &mut data_dup_chan,
    );
    write_mcap_record(
        OP_CHANNEL,
        &make_mcap_channel_body(1, 0, "/topic_conflict", "raw"),
        &mut data_dup_chan,
    );
    let file_dup_chan = finalize_mcap_with_crcs(&data_dup_chan, &[], None, None, None);
    assert!(matches!(
        read_mcap(&file_dup_chan),
        Err(DbError::Corruption(_))
    ));

    // 7a. Dependent LZ4 frame (FLG bit 0x20 = 0, B.Indep=0) with valid header checksum &
    //     uncompressed size -> ACCEPTED on direct path!
    let mut dep_lz4_chunk_data = header_rec.clone();
    let mut dep_inner = Vec::new();
    write_mcap_record(
        OP_CHANNEL,
        &make_mcap_channel_body(1, 0, "/dep_lz4_topic", "raw"),
        &mut dep_inner,
    );
    // Magic + FLG=0x40 (version=01, B.Indep=0) + BD=0x70 + exact HC=0xDF + uncompressed block + EndMark
    let mut dep_lz4 = vec![0x04, 0x22, 0x4D, 0x18, 0x40, 0x70, 0xDF];
    let block_hdr = (dep_inner.len() as u32) | 0x8000_0000;
    dep_lz4.extend_from_slice(&block_hdr.to_le_bytes());
    dep_lz4.extend_from_slice(&dep_inner);
    dep_lz4.extend_from_slice(&0u32.to_le_bytes());
    let dep_chunk = make_mcap_chunk_body(
        0,
        0,
        dep_inner.len() as u64,
        crc32_ieee(&dep_inner),
        "lz4",
        &dep_lz4,
    );
    write_mcap_record(OP_CHUNK, &dep_chunk, &mut dep_lz4_chunk_data);
    let file_dep_lz4 = finalize_mcap_with_crcs(&dep_lz4_chunk_data, &[], None, None, None);
    let decoded_dep = read_mcap(&file_dep_lz4).expect("direct path decodes valid B.Indep=0 chunk");
    assert_eq!(decoded_dep.channels.len(), 1);
    assert_eq!(decoded_dep.channels[&1].topic, "/dep_lz4_topic");

    // 7b. Same valid B.Indep=0 chunk under unstamped level-1 Raft apply -> REJECTED with B.Indep=0!
    {
        let _l1 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(1);
        let err = read_mcap(&file_dep_lz4)
            .expect_err("unstamped level-1 apply must reject dependent LZ4 blocks");
        assert!(
            matches!(err, DbError::Codec(ref m) if m.contains("B.Indep=0")),
            "expected explicit B.Indep=0 refusal at level 1, got {err:?}"
        );
    }

    // 8. read_mcap_strict accepts valid McapWriter output (None, LZ4, Zstd), rejects crc == 0!
    for comp in [McapCompression::None, McapCompression::Lz4, McapCompression::Zstd] {
        let mut w = McapWriter::new(
            McapHeader::default(),
            McapWriteOptions {
                compression: comp,
                use_chunks: true,
                chunk_target_bytes: 1024,
            },
        );
        let s1 = w.add_schema("test", "raw", b"").unwrap();
        let c1 = w.add_channel(s1, "/ch", "raw", BTreeMap::new()).unwrap();
        w.write_message(&McapMessage {
            channel_id: c1,
            sequence: 0,
            log_time: 100,
            publish_time: 100,
            data: b"hello".to_vec(),
        })
        .unwrap();
        let valid_mcap = w.finish().unwrap();
        assert!(read_mcap_strict(&valid_mcap).is_ok());
    }

    let zero_crc_file = finalize_mcap_with_crcs(&header_rec, &[], Some(0), Some(0), None);
    assert!(read_mcap(&zero_crc_file).is_ok()); // spec permits crc==0 in lenient mode
    assert!(matches!(
        read_mcap_strict(&zero_crc_file),
        Err(DbError::Corruption(_))
    ));
}

// ============================================================================
// [RT3-09] MINE SCENARIOS WebDataset Cross-Tenant Colliding episode_id Fix
// ============================================================================

#[test]
fn test_rt3_09_webdataset_cross_tenant_colliding_episode_id_isolation() {
    let ep_alpha = ScenarioEpisode {
        episode_id: "ep_shared_collision_001".into(),
        tenant_id: "tenant_alpha".into(),
        vehicle_or_robot_id: "veh_alpha".into(),
        task_instruction: "alpha mission".into(),
        start_time_ns: 1_000_000_000,
        end_time_ns: 20_000_000_000,
        frames: vec![ScenarioFrame {
            frame_index: 10,
            timestamp_ns: 10_000_000_000,
            ttc_sec: Some(0.42),
            human_disengagement: true,
            brake_g: Some(0.91),
            ..Default::default()
        }],
    };
    let ep_beta = ScenarioEpisode {
        episode_id: "ep_shared_collision_001".into(),
        tenant_id: "tenant_beta".into(),
        vehicle_or_robot_id: "veh_beta".into(),
        task_instruction: "beta secret mission".into(),
        start_time_ns: 1_000_000_000,
        end_time_ns: 20_000_000_000,
        frames: vec![ScenarioFrame {
            frame_index: 99,
            timestamp_ns: 10_000_000_000,
            ttc_sec: Some(0.88),
            human_disengagement: true,
            brake_g: Some(0.11),
            ..Default::default()
        }],
    };
    let episodes = vec![ep_alpha, ep_beta];

    // Mine strictly for tenant_alpha while passing full multi-tenant slice to export_webdataset_tar
    let q_alpha = ScenarioQuery {
        predicates: vec![ScenarioPredicate::HumanDisengagement],
        tenant_id: Some("tenant_alpha".into()),
        ..Default::default()
    };
    let rep_alpha = mine_scenarios(&episodes, &q_alpha).unwrap();
    assert_eq!(rep_alpha.clips.len(), 1);
    assert_eq!(rep_alpha.clips[0].tenant_id, "tenant_alpha");

    let tar = export_webdataset_tar(&rep_alpha, &episodes).unwrap();
    let entries = parse_ustar_entries(&tar);
    assert_eq!(entries.len(), 2);
    let jsonl = std::str::from_utf8(&entries[1].1).unwrap();
    assert!(
        jsonl.contains("\"frame_index\":10") && jsonl.contains("0.42"),
        "expected tenant_alpha frame in tar, got: {jsonl}"
    );
    assert!(
        !jsonl.contains("\"frame_index\":99") && !jsonl.contains("0.88"),
        "CROSS-TENANT LEAK: tenant_beta frame leaked into tenant_alpha WebDataset tar: {jsonl}"
    );
}

// ============================================================================
// [RT3-14] MINE SCENARIOS 100k Frames / 50k Clips Linear-Time Anti-DoS
// ============================================================================

#[test]
fn test_rt3_14_mine_scenarios_100k_frames_linear_time_no_quadratic_dos() {
    let n_frames = 100_000u32;
    let frames: Vec<ScenarioFrame> = (0..n_frames)
        .map(|i| ScenarioFrame {
            frame_index: i,
            timestamp_ns: 1_000_000_000 + (i as u64) * 1_000_000, // 1 ms apart
            human_disengagement: i % 2 == 0,                      // 50,000 disjoint triggers!
            ttc_sec: Some(if i % 2 == 0 { 0.5 } else { 5.0 }),
            ..Default::default()
        })
        .collect();
    let ep = ScenarioEpisode {
        episode_id: "ep_100k_linear".into(),
        tenant_id: "perf_tenant".into(),
        vehicle_or_robot_id: "veh_01".into(),
        task_instruction: "stress test".into(),
        start_time_ns: 1_000_000_000,
        end_time_ns: 1_000_000_000 + (n_frames as u64) * 1_000_000,
        frames,
    };

    let q = ScenarioQuery {
        predicates: vec![ScenarioPredicate::HumanDisengagement],
        pre_window_ms: 0,
        post_window_ms: 0,
        num_threads: Some(1),
        ..Default::default()
    };

    let t0 = Instant::now();
    let report = mine_scenarios(std::slice::from_ref(&ep), &q).unwrap();
    let mine_elapsed = t0.elapsed();
    assert_eq!(report.clips.len(), 50_000);
    assert!(
        mine_elapsed.as_secs_f64() < 5.0,
        "100k-frame / 50k-clip mine_scenarios took {:?} (expected linear time < 5s)",
        mine_elapsed
    );

    // Spot check frame_idx mapping accuracy
    for clip in report.clips.iter().take(10) {
        assert_eq!(clip.start_frame_idx, clip.end_frame_idx);
        assert_eq!(clip.start_frame_idx % 2, 0);
    }

    // Export top 5,000 clips to WebDataset TAR in O(F log F + M log F)
    let mut sub_report = report;
    sub_report.clips.truncate(5_000);
    let t1 = Instant::now();
    let tar = export_webdataset_tar(&sub_report, &[ep]).unwrap();
    let tar_elapsed = t1.elapsed();
    assert!(
        tar_elapsed.as_secs_f64() < 5.0,
        "WebDataset TAR export of 5k clips from 100k-frame episode took {:?}",
        tar_elapsed
    );
    assert!(!tar.is_empty());
}

// ============================================================================
// [RT3-15] MINE SCENARIOS Empty PC01 Spatial, Unsorted Frames, Neg Thresholds & NaN
// ============================================================================

#[test]
fn test_rt3_15_mine_scenarios_empty_pc01_unsorted_neg_thresholds_and_nan() {
    // 1. Empty PC01 header (point_count == 0, min=max=[0,0,0]) MUST NOT match origin bbox or radius!
    let empty_pc = encode_lidar_lossless(&[]).unwrap();
    let empty_hdr = inspect_header(&empty_pc).unwrap();
    assert_eq!(empty_hdr.point_count, 0);

    let ep_empty_pc = ScenarioEpisode {
        episode_id: "ep_empty_pc".into(),
        tenant_id: "t1".into(),
        vehicle_or_robot_id: "v1".into(),
        task_instruction: "test".into(),
        start_time_ns: 0,
        end_time_ns: 1_000,
        frames: vec![ScenarioFrame {
            frame_index: 0,
            timestamp_ns: 500,
            human_disengagement: true,
            pointcloud_header: Some(empty_hdr),
            ..Default::default()
        }],
    };
    let q_bbox = ScenarioQuery {
        predicates: vec![ScenarioPredicate::HumanDisengagement],
        spatial: Some(SpatialConstraint::WithinBbox {
            min_xyz: [-10.0, -10.0, -10.0],
            max_xyz: [10.0, 10.0, 10.0],
        }),
        ..Default::default()
    };
    assert_eq!(
        mine_scenarios(std::slice::from_ref(&ep_empty_pc), &q_bbox)
            .unwrap()
            .clips
            .len(),
        0,
        "empty PC01 must not false-positive WithinBbox around origin"
    );
    let q_rad = ScenarioQuery {
        predicates: vec![ScenarioPredicate::HumanDisengagement],
        spatial: Some(SpatialConstraint::WithinRadius {
            center_xyz: [0.0, 0.0, 0.0],
            radius_m: 10.0,
        }),
        ..Default::default()
    };
    assert_eq!(
        mine_scenarios(&[ep_empty_pc], &q_rad).unwrap().clips.len(),
        0,
        "empty PC01 must not false-positive WithinRadius around origin"
    );

    // 2. Unsorted frames + narrow episode start/end MUST NOT produce inverted w_start > w_end,
    //    AND non-finite fields on triggering frame MUST be ignored in OpenWindow aggregation!
    let ep_unsorted = ScenarioEpisode {
        episode_id: "ep_unsorted".into(),
        tenant_id: "t1".into(),
        vehicle_or_robot_id: "v1".into(),
        task_instruction: "unsorted test".into(),
        start_time_ns: 5_000_000_000, // intentionally later than earliest frame!
        end_time_ns: 5_000_000_000,
        frames: vec![
            ScenarioFrame {
                frame_index: 2,
                timestamp_ns: 9_000_000_000,
                human_disengagement: false,
                ..Default::default()
            },
            ScenarioFrame {
                frame_index: 0,
                timestamp_ns: 1_000_000_000,
                human_disengagement: true,
                ttc_sec: Some(f64::NAN),
                brake_g: Some(f64::INFINITY),
                steering_torque_nm: Some(f64::NAN),
                voice_barge_in_latency_ms: Some(f64::NEG_INFINITY),
                ..Default::default()
            },
            ScenarioFrame {
                frame_index: 1,
                timestamp_ns: 1_500_000_000,
                human_disengagement: true,
                ttc_sec: Some(0.75),
                brake_g: Some(0.65),
                ..Default::default()
            },
        ],
    };
    let rep_u = mine_scenarios(
        &[ep_unsorted],
        &ScenarioQuery {
            predicates: vec![ScenarioPredicate::HumanDisengagement],
            pre_window_ms: 100,
            post_window_ms: 600,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(rep_u.clips.len(), 1);
    let clip = &rep_u.clips[0];
    assert!(
        clip.clip_start_ns <= clip.peak_trigger_ns && clip.peak_trigger_ns <= clip.clip_end_ns,
        "unsorted episode produced inverted window: [{}, {}] peak={}",
        clip.clip_start_ns,
        clip.clip_end_ns,
        clip.peak_trigger_ns
    );
    assert_eq!(clip.start_frame_idx, 0);
    assert_eq!(clip.end_frame_idx, 1);
    assert_eq!(clip.min_ttc_sec, Some(0.75));
    assert_eq!(clip.max_brake_g, Some(0.65));
    assert_eq!(clip.max_steering_torque_nm, None);
    assert_eq!(clip.max_barge_in_latency_ms, None);

    // 3. Negative physical thresholds MUST be rejected by validate_query
    for bad_pred in [
        ScenarioPredicate::TtcBelow(-0.5),
        ScenarioPredicate::HardBrakeG(-0.1),
        ScenarioPredicate::SteeringTorqueSpike(-1.0),
        ScenarioPredicate::VoiceBargeInLatencyAboveMs(-5.0),
    ] {
        let q = ScenarioQuery {
            predicates: vec![bad_pred],
            match_mode: PredicateMatchMode::Any,
            ..Default::default()
        };
        assert!(matches!(
            mine_scenarios(&[], &q),
            Err(DbError::InvalidArgument(_))
        ));
    }

    // Negative CustomMetricThreshold remains valid (e.g., audio dBFS or temperature < -10 C)
    let q_neg_custom = ScenarioQuery {
        predicates: vec![ScenarioPredicate::CustomMetricThreshold {
            metric: "temp_c".into(),
            op: MetricOp::Lt,
            value: -10.0,
        }],
        ..Default::default()
    };
    assert!(mine_scenarios(&[], &q_neg_custom).is_ok());
}
