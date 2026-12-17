//! In-memory microbenchmark for Multi-Codec Video GOP Indexing (`H.264`/`H.265`/`AV1`),
//! `MultiCamRigIndex::slice_all_fmp4` on synthetic streams (no `TrajectDb` engine, HTTP, or disk I/O),
//! and 100,000-entry 4D Spatio-Temporal Morton `BIGMIN` queries.
//! Note: the engine video GOP store holds streams in process RAM (reloaded fully from `.vgop` files
//! at open) with caps of 64 tracks / 128 MiB per tenant and 512 MiB per process.
//!
//! Workloads & Verification Gates:
//! 1. 8-camera synthetic rig (mixed `H.264` High 1080p, `H.265` 5MP 2896x1876, `H.264`
//!    1280x960 repeaters/pillars/cabin, and `AV1` 1080p rear) — 30 seconds @ 30 fps = 7,200 frames
//!    with realistic NAL/OBU payload sizes (~28 MiB raw). Measures per-codec & aggregate GOP
//!    keyframe indexing (`frames/sec` & `MB/sec`) + 100 synchronized 8-camera zero-transcode
//!    `fMP4` clip slices (P50/P95/P99 `us`), validating EVERY output clip with
//!    `parse_and_validate_mp4_boxes` (exact FourCC, dimensions, keyframe start, frame count, and
//!    `<= 1 GOP` inter-camera keyframe alignment bound). The slice timer covers only the
//!    `slice_all_fmp4` call; the MP4 checks run after it.
//! 2. 100,000-entry 4D Morton `BIGMIN` `Spatial4DIndex`:
//!    - 100,000 WGS-84 fleet ego-pose records across 3 metropolitan hubs over 24 hours:
//!      radius-time query P50/P99 `us`, exact pruning ratio %, speedup vs brute-force linear
//!      scan, and 100% recall & precision parity on EVERY query.
//!    - 100,000 Cartesian 3D LiDAR perception `BBox3D` detections: 4D `query_bbox_intersects_4d`
//!      and exact `st_iou_3d` filtering latency (P50/P99 `us`), pruning ratio %, speedup vs
//!      brute-force linear scan, 100% recall & bit-exact IoU parity, plus `OrientedBBox3D::iou_3d`
//!      throughput.
//!
//! Usage:
//!   cargo run --locked --release --example bench_v110_video_spatial_4d

use std::collections::BTreeMap;
use std::hint::black_box;
use std::time::Instant;

use trajectdb::codec::video_gop::{
    MultiCamRigIndex, VideoCodec, VideoGopIndex, escape_rbsp, parse_and_validate_mp4_boxes,
    write_av1_leb128,
};
use trajectdb::storage::spatial_4d::{
    BBox3D, OrientedBBox3D, Spatial4DEntry, Spatial4DIndex, st_distance_meters, st_iou_3d,
};

// ============================================================================
// Deterministic Spec-Compliant H.264 / H.265 / AV1 Elementary Stream Builders
// ============================================================================

struct BitWriter {
    buf: Vec<u8>,
    cur: u8,
    bits: u8,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            cur: 0,
            bits: 0,
        }
    }

    fn write_bit(&mut self, b: u8) {
        self.cur = (self.cur << 1) | (b & 1);
        self.bits += 1;
        if self.bits == 8 {
            self.buf.push(self.cur);
            self.cur = 0;
            self.bits = 0;
        }
    }

    fn write_bits(&mut self, val: u32, n: u8) {
        for shift in (0..n).rev() {
            self.write_bit(((val >> shift) & 1) as u8);
        }
    }

    fn write_ue(&mut self, val: u32) {
        let code_num = (val as u64) + 1;
        let width = 64 - code_num.leading_zeros();
        for _ in 0..(width - 1) {
            self.write_bit(0);
        }
        self.write_bits(code_num as u32, width as u8);
    }

    fn finish_rbsp(mut self) -> Vec<u8> {
        self.write_bit(1);
        while self.bits != 0 {
            self.write_bit(0);
        }
        self.buf
    }

    fn finish_av1_trailing(mut self) -> Vec<u8> {
        self.write_bit(1);
        while self.bits != 0 {
            self.write_bit(0);
        }
        self.buf
    }
}

fn build_h264_sps_nal(
    profile_idc: u8,
    constraint_flags: u8,
    level_idc: u8,
    width: u32,
    height: u32,
) -> Vec<u8> {
    let coded_w = width.div_ceil(16) * 16;
    let coded_h = height.div_ceil(16) * 16;
    let crop_right = (coded_w - width) / 2;
    let crop_bottom = (coded_h - height) / 2;
    let has_crop = crop_right > 0 || crop_bottom > 0;

    let mut bw = BitWriter::new();
    bw.write_bits(profile_idc as u32, 8);
    bw.write_bits(constraint_flags as u32, 8);
    bw.write_bits(level_idc as u32, 8);
    bw.write_ue(0);
    if matches!(profile_idc, 100 | 110 | 122 | 244) {
        bw.write_ue(1);
        bw.write_ue(0);
        bw.write_ue(0);
        bw.write_bit(0);
        bw.write_bit(0);
    }
    bw.write_ue(0);
    bw.write_ue(0);
    bw.write_ue(0);
    bw.write_ue(2);
    bw.write_bit(0);
    bw.write_ue(coded_w / 16 - 1);
    bw.write_ue(coded_h / 16 - 1);
    bw.write_bit(1);
    bw.write_bit(1);
    bw.write_bit(u8::from(has_crop));
    if has_crop {
        bw.write_ue(0);
        bw.write_ue(crop_right);
        bw.write_ue(0);
        bw.write_ue(crop_bottom);
    }
    let mut nal = vec![0x67];
    nal.extend_from_slice(&escape_rbsp(&bw.finish_rbsp()));
    nal
}

fn build_h265_sps_nal(width: u32, height: u32) -> Vec<u8> {
    let mut bw = BitWriter::new();
    bw.write_bits(0, 4);
    bw.write_bits(0, 3);
    bw.write_bit(1);
    bw.write_bits(0, 2);
    bw.write_bit(0);
    bw.write_bits(1, 5);
    bw.write_bits(0x6000_0000, 32);
    bw.write_bits(0x9000_0000, 32);
    bw.write_bits(0x0000, 16);
    bw.write_bits(120, 8);
    bw.write_ue(0);
    bw.write_ue(1);
    bw.write_ue(width);
    bw.write_ue(height);
    bw.write_bit(0);
    bw.write_ue(0);
    bw.write_ue(0);
    let mut nal = vec![33u8 << 1, 0x01];
    nal.extend_from_slice(&escape_rbsp(&bw.finish_rbsp()));
    nal
}

fn build_av1_seq_hdr_obu(width: u32, height: u32) -> Vec<u8> {
    let mut bw = BitWriter::new();
    bw.write_bits(0, 3);
    bw.write_bit(0);
    bw.write_bit(0);
    bw.write_bit(0);
    bw.write_bit(0);
    bw.write_bits(0, 5);
    bw.write_bits(0, 12);
    bw.write_bits(8, 5);
    bw.write_bit(0);
    bw.write_bits(11, 4);
    bw.write_bits(11, 4);
    bw.write_bits(width - 1, 12);
    bw.write_bits(height - 1, 12);
    bw.write_bit(0);
    bw.write_bit(0);
    bw.write_bit(0);
    bw.write_bit(0);
    bw.write_bit(0);
    bw.write_bit(0);
    bw.write_bit(0);
    bw.write_bit(0);
    bw.write_bit(0);
    bw.write_bit(1);
    bw.write_bit(1);
    bw.write_bit(0);
    bw.write_bit(1);
    bw.write_bit(1);
    bw.write_bit(0);
    bw.write_bit(0);
    bw.write_bit(0);
    bw.write_bit(0);
    bw.write_bits(0, 2);
    let payload = bw.finish_av1_trailing();

    let mut obu = Vec::new();
    obu.push(0x0A);
    write_av1_leb128(payload.len() as u64, &mut obu);
    obu.extend_from_slice(&payload);
    obu
}

struct CamSpec {
    name: &'static str,
    codec: VideoCodec,
    width: u32,
    height: u32,
    profile: u8,
    skew_ns: i64,
    kf_bytes: usize,
    delta_bytes: usize,
}

fn build_h264_stream(
    spec: &CamSpec,
    gop_count: usize,
    frames_per_gop: usize,
    camera_seed: u8,
) -> Vec<u8> {
    let sps = build_h264_sps_nal(spec.profile, 0x00, 40, spec.width, spec.height);
    let pps = vec![0x68, 0xEE, 0x3C, 0x80];
    // Pre-generate realistic non-zero-run payload slices (no accidental start codes)
    let idr_fill: Vec<u8> = (0..spec.kf_bytes)
        .map(|i| (((i.wrapping_mul(37)) ^ (camera_seed as usize)) | 0x41) as u8)
        .collect();
    let p_fill: Vec<u8> = (0..spec.delta_bytes)
        .map(|i| (((i.wrapping_mul(53)) ^ (camera_seed as usize)) | 0x25) as u8)
        .collect();

    let approx_cap = gop_count * (spec.kf_bytes + frames_per_gop * spec.delta_bytes + 1024);
    let mut stream = Vec::with_capacity(approx_cap);
    for g in 0..gop_count {
        for f in 0..frames_per_gop {
            let global_idx = (g * frames_per_gop + f) as u32;
            if f == 0 {
                stream.extend_from_slice(&[0, 0, 0, 1]);
                stream.extend_from_slice(&sps);
                stream.extend_from_slice(&[0, 0, 0, 1]);
                stream.extend_from_slice(&pps);
                stream.extend_from_slice(&[0, 0, 0, 1, 0x65, 0x88, camera_seed | 0x01]);
                stream.extend_from_slice(&escape_rbsp(&global_idx.to_be_bytes()));
                stream.extend_from_slice(&idr_fill);
            } else {
                stream.extend_from_slice(&[0, 0, 1, 0x41, 0x9A, camera_seed | 0x01]);
                stream.extend_from_slice(&escape_rbsp(&global_idx.to_be_bytes()));
                stream.extend_from_slice(&p_fill);
            }
        }
    }
    stream
}

fn build_h265_stream(
    width: u32,
    height: u32,
    gop_count: usize,
    frames_per_gop: usize,
    camera_seed: u8,
    idr_body_len: usize,
    p_body_len: usize,
) -> Vec<u8> {
    let vps = vec![32u8 << 1, 0x01, 0x0C, 0x01, 0xFF, 0xFF, 0x01, 0x60];
    let sps = build_h265_sps_nal(width, height);
    let pps = vec![34u8 << 1, 0x01, 0xC1, 0x73, 0xC0, 0xF1];
    let idr_fill: Vec<u8> = (0..idr_body_len)
        .map(|i| (((i.wrapping_mul(41)) ^ (camera_seed as usize)) | 0x43) as u8)
        .collect();
    let p_fill: Vec<u8> = (0..p_body_len)
        .map(|i| (((i.wrapping_mul(59)) ^ (camera_seed as usize)) | 0x27) as u8)
        .collect();

    let approx_cap = gop_count * (idr_body_len + frames_per_gop * p_body_len + 1024);
    let mut stream = Vec::with_capacity(approx_cap);
    for g in 0..gop_count {
        for f in 0..frames_per_gop {
            let global_idx = (g * frames_per_gop + f) as u32;
            if f == 0 {
                stream.extend_from_slice(&[0, 0, 0, 1]);
                stream.extend_from_slice(&vps);
                stream.extend_from_slice(&[0, 0, 0, 1]);
                stream.extend_from_slice(&sps);
                stream.extend_from_slice(&[0, 0, 0, 1]);
                stream.extend_from_slice(&pps);
                let kf_type = if g % 2 == 0 { 19u8 } else { 21u8 };
                stream.extend_from_slice(&[0, 0, 0, 1, kf_type << 1, 0x01, 0xAF]);
                stream.extend_from_slice(&escape_rbsp(&global_idx.to_be_bytes()));
                stream.extend_from_slice(&idr_fill);
            } else {
                stream.extend_from_slice(&[0, 0, 0, 1, 1u8 << 1, 0x01, 0x90]);
                stream.extend_from_slice(&escape_rbsp(&global_idx.to_be_bytes()));
                stream.extend_from_slice(&p_fill);
            }
        }
    }
    stream
}

fn build_av1_stream(
    width: u32,
    height: u32,
    gop_count: usize,
    frames_per_gop: usize,
    camera_seed: u8,
    kf_body_len: usize,
    inter_body_len: usize,
) -> Vec<u8> {
    let seq_hdr = build_av1_seq_hdr_obu(width, height);
    let kf_fill: Vec<u8> = (0..kf_body_len)
        .map(|i| ((i.wrapping_mul(29)) ^ (camera_seed as usize)) as u8)
        .collect();
    let inter_fill: Vec<u8> = (0..inter_body_len)
        .map(|i| ((i.wrapping_mul(47)) ^ (camera_seed as usize)) as u8)
        .collect();

    let approx_cap = gop_count * (kf_body_len + frames_per_gop * inter_body_len + 1024);
    let mut stream = Vec::with_capacity(approx_cap);
    for g in 0..gop_count {
        for f in 0..frames_per_gop {
            let global_idx = (g * frames_per_gop + f) as u32;
            stream.extend_from_slice(&[0x12, 0x00]); // OBU_TEMPORAL_DELIMITER
            if f == 0 {
                stream.extend_from_slice(&seq_hdr);
                let payload_len = 1 + 4 + kf_fill.len();
                stream.push(0x32); // OBU_FRAME with size
                write_av1_leb128(payload_len as u64, &mut stream);
                stream.push(0x10); // KEY_FRAME
                stream.extend_from_slice(&global_idx.to_be_bytes());
                stream.extend_from_slice(&kf_fill);
            } else {
                let payload_len = 1 + 4 + inter_fill.len();
                stream.push(0x32);
                write_av1_leb128(payload_len as u64, &mut stream);
                stream.push(0x30); // INTER_FRAME
                stream.extend_from_slice(&global_idx.to_be_bytes());
                stream.extend_from_slice(&inter_fill);
            }
        }
    }
    stream
}

struct SplitMix64(u64);
impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn next_f64_unit(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) * (1.0 / ((1u64 << 53) as f64))
    }
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = (((sorted.len() - 1) as f64) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn summarize(mut samples: Vec<f64>) -> (f64, f64, f64, f64) {
    samples.sort_by(|a, b| a.total_cmp(b));
    let mean = samples.iter().sum::<f64>() / samples.len().max(1) as f64;
    (
        mean,
        percentile(&samples, 0.50),
        percentile(&samples, 0.95),
        percentile(&samples, 0.99),
    )
}

// ============================================================================
// Part 1: 8-Camera Synthetic Rig GOP Keyframe Indexing & In-Memory Zero-Transcode fMP4 Slicing
// ============================================================================

fn bench_8cam_video_gop_and_fmp4() {
    println!("==========================================================================================");
    println!("1. 8-Camera Synthetic Rig H.264 / H.265 / AV1 GOP Indexing & Zero-Transcode fMP4 Clip Slicing");
    println!("   (in-memory slice_all_fmp4 microbenchmark on synthetic streams: no engine, HTTP, or disk)");
    println!("==========================================================================================");

    // Synthetic 8-camera multi-codec rig (H.265 5MP front cams + H.264 repeaters/pillars/cabin + AV1 rear)
    let specs = [
        CamSpec {
            name: "front_wide",
            codec: VideoCodec::H265,
            width: 2896,
            height: 1876,
            profile: 1,
            skew_ns: 0,
            kf_bytes: 28_000,
            delta_bytes: 5_200,
        },
        CamSpec {
            name: "front_narrow",
            codec: VideoCodec::H265,
            width: 2896,
            height: 1876,
            profile: 1,
            skew_ns: 4_000_000,
            kf_bytes: 26_000,
            delta_bytes: 4_800,
        },
        CamSpec {
            name: "left_repeater",
            codec: VideoCodec::H264,
            width: 1280,
            height: 960,
            profile: 100,
            skew_ns: 8_000_000,
            kf_bytes: 16_000,
            delta_bytes: 3_200,
        },
        CamSpec {
            name: "right_repeater",
            codec: VideoCodec::H264,
            width: 1280,
            height: 960,
            profile: 100,
            skew_ns: 11_000_000,
            kf_bytes: 16_000,
            delta_bytes: 3_200,
        },
        CamSpec {
            name: "left_pillar",
            codec: VideoCodec::H264,
            width: 1280,
            height: 960,
            profile: 66,
            skew_ns: 15_000_000,
            kf_bytes: 14_000,
            delta_bytes: 2_800,
        },
        CamSpec {
            name: "right_pillar",
            codec: VideoCodec::H264,
            width: 1280,
            height: 960,
            profile: 66,
            skew_ns: 19_000_000,
            kf_bytes: 14_000,
            delta_bytes: 2_800,
        },
        CamSpec {
            name: "rear",
            codec: VideoCodec::Av1,
            width: 1920,
            height: 1080,
            profile: 0,
            skew_ns: 22_000_000,
            kf_bytes: 18_000,
            delta_bytes: 3_000,
        },
        CamSpec {
            name: "cabin",
            codec: VideoCodec::H264,
            width: 1280,
            height: 960,
            profile: 66,
            skew_ns: 26_000_000,
            kf_bytes: 12_000,
            delta_bytes: 2_400,
        },
    ];

    let gop_count = 30usize; // 30 seconds
    let frames_per_gop = 30usize; // 30 fps -> 900 frames/cam -> 7,200 frames across 8 cameras
    let frames_per_cam = gop_count * frames_per_gop;
    let total_frames = frames_per_cam * specs.len();
    let frame_dur_ns = 33_333_333u64;
    let base_epoch_ns = 1_798_000_000_000_000_000i64;

    let mut owned_streams: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut cam_timestamps: Vec<Vec<i64>> = Vec::with_capacity(specs.len());
    let mut total_raw_bytes = 0usize;

    for (idx, sp) in specs.iter().enumerate() {
        let raw = match sp.codec {
            VideoCodec::H264 => build_h264_stream(sp, gop_count, frames_per_gop, (idx + 1) as u8),
            VideoCodec::H265 => build_h265_stream(
                sp.width,
                sp.height,
                gop_count,
                frames_per_gop,
                (idx + 1) as u8,
                sp.kf_bytes,
                sp.delta_bytes,
            ),
            VideoCodec::Av1 => build_av1_stream(
                sp.width,
                sp.height,
                gop_count,
                frames_per_gop,
                (idx + 1) as u8,
                sp.kf_bytes,
                sp.delta_bytes,
            ),
        };
        total_raw_bytes += raw.len();
        owned_streams.insert(sp.name.to_string(), raw);
        let ts: Vec<i64> = (0..frames_per_cam)
            .map(|f| base_epoch_ns + sp.skew_ns + (f as i64) * (frame_dur_ns as i64))
            .collect();
        cam_timestamps.push(ts);
    }

    // 1A. Benchmark GOP keyframe indexing across all 8 cameras (average over 5 runs)
    let index_reps = 5usize;
    let mut codec_frames = [0usize; 3]; // H264, H265, AV1
    let mut codec_bytes = [0usize; 3];
    let mut codec_secs = [0.0f64; 3];
    let mut rig = MultiCamRigIndex::new();
    let mut total_index_s = 0.0f64;

    for rep in 0..index_reps {
        let mut cur_rig = MultiCamRigIndex::new();
        let t_all = Instant::now();
        for (idx, sp) in specs.iter().enumerate() {
            let raw = &owned_streams[sp.name];
            let tc = Instant::now();
            let cam_idx = VideoGopIndex::index_elementary_stream(
                (idx + 1) as u32,
                sp.name,
                sp.codec,
                raw,
                &cam_timestamps[idx],
                frame_dur_ns,
            )
            .expect("index camera elementary stream");
            let dt = tc.elapsed().as_secs_f64();
            let ci = match sp.codec {
                VideoCodec::H264 => 0,
                VideoCodec::H265 => 1,
                VideoCodec::Av1 => 2,
            };
            codec_frames[ci] += cam_idx.total_frames();
            codec_bytes[ci] += raw.len();
            codec_secs[ci] += dt;

            assert_eq!(cam_idx.metadata.width, sp.width);
            assert_eq!(cam_idx.metadata.height, sp.height);
            assert_eq!(cam_idx.gops.len(), gop_count);
            assert_eq!(cam_idx.total_frames(), frames_per_cam);
            cur_rig.add_camera(cam_idx).unwrap();
        }
        total_index_s += t_all.elapsed().as_secs_f64();
        if rep == 0 {
            rig = cur_rig;
        }
    }

    // Verify MCRG01 binary persistence roundtrip
    let rig_bin = rig.encode_bin().unwrap();
    let rig_rt = MultiCamRigIndex::decode_bin(&rig_bin).unwrap();
    assert_eq!(rig_rt, rig);

    println!(
        "{:<34} {:>10} {:>10} {:>14} {:>12}",
        "GOP Indexing Workload (30s @ 30fps)", "Frames", "Stream MB", "Frames / sec", "MB / sec"
    );
    println!("{}", "-".repeat(84));
    for (ci, label) in [
        (0usize, "H.264 Annex-B (5 cams)"),
        (1usize, "H.265 HEVC 5MP (2 cams)"),
        (2usize, "AV1 OBU 1080p (1 cam)"),
    ] {
        let f_per_run = codec_frames[ci] / index_reps;
        let b_per_run = codec_bytes[ci] / index_reps;
        println!(
            "{:<34} {:>10} {:>10.2} {:>14.0} {:>12.1}",
            label,
            f_per_run,
            b_per_run as f64 / (1024.0 * 1024.0),
            codec_frames[ci] as f64 / codec_secs[ci],
            (codec_bytes[ci] as f64 / (1024.0 * 1024.0)) / codec_secs[ci]
        );
    }
    let avg_idx_s = total_index_s / index_reps as f64;
    println!(
        "{:<34} {:>10} {:>10.2} {:>14.0} {:>12.1}",
        "ALL 8 CAMERAS (synthetic rig)",
        total_frames,
        total_raw_bytes as f64 / (1024.0 * 1024.0),
        total_frames as f64 / avg_idx_s,
        (total_raw_bytes as f64 / (1024.0 * 1024.0)) / avg_idx_s
    );
    println!(
        "  MCRG01 binary index size: {} B for 8 cameras / {total_frames} frames (roundtrip VERIFIED)\n",
        rig_bin.len()
    );

    // 1B. Benchmark Zero-Transcode Synchronized 8-Camera fMP4 Slicing (100 random 3-second clips)
    let stream_refs: BTreeMap<String, &[u8]> = owned_streams
        .iter()
        .map(|(k, v)| (k.clone(), v.as_slice()))
        .collect();

    let slice_iters = 100usize;
    let mut rng = SplitMix64(0x1100_CA4E_8888_0001);
    let mut slice_us = Vec::with_capacity(slice_iters);
    let mut total_mp4_bytes = 0usize;
    let mut total_clips_validated = 0usize;

    for _ in 0..slice_iters {
        // Pick a random incident start in [2.0s, 25.0s], 3.0s window -> spans 3-4 GOPs per camera
        let offset_ms = 2_000 + (rng.next_u64() % 23_000) as i64;
        let incident_start = base_epoch_ns + offset_ms * 1_000_000;
        let incident_end = incident_start + 3_000_000_000;

        let t0 = Instant::now();
        let bundle = rig
            .slice_all_fmp4(&stream_refs, incident_start, incident_end)
            .expect("slice_all_fmp4");
        slice_us.push(t0.elapsed().as_secs_f64() * 1e6);

        assert_eq!(bundle.clips.len(), 8);
        let gop_dur_ns = (frames_per_gop as i64) * (frame_dur_ns as i64);
        assert!(
            bundle.alignment.max_keyframe_skew_ns <= gop_dur_ns,
            "inter-camera keyframe skew exceeded 1 GOP ({gop_dur_ns} ns): {} ns",
            bundle.alignment.max_keyframe_skew_ns
        );

        for (name, clip) in &bundle.clips {
            assert!(clip.actual_start_pts_ns <= incident_start);
            assert!(clip.actual_end_pts_ns >= incident_end);
            let val = parse_and_validate_mp4_boxes(&clip.bytes)
                .expect("ISO-BMFF fMP4 box tree must validate");
            let spec = specs.iter().find(|s| s.name == name).unwrap();
            assert_eq!(val.codec, spec.codec);
            assert_eq!(val.width, spec.width);
            assert_eq!(val.height, spec.height);
            assert_eq!(val.samples.len(), clip.frame_count);
            assert!(
                val.samples[0].is_sync_keyframe,
                "camera {name} fMP4 clip MUST start on a sync keyframe"
            );
            total_mp4_bytes += clip.bytes.len();
            total_clips_validated += 1;
        }
    }

    let expected_clips = slice_iters * specs.len();
    assert_eq!(total_clips_validated, expected_clips);
    let (mean_us, p50_us, p95_us, p99_us) = summarize(slice_us);
    let avg_bundle_mb = (total_mp4_bytes as f64 / slice_iters as f64) / (1024.0 * 1024.0);
    let mux_mbs = avg_bundle_mb / (mean_us / 1e6);
    println!(
        "  In-Memory Zero-Transcode 8-Camera Synchronized fMP4 Clip Slicing (synthetic streams, 3s incident window, {slice_iters} runs):"
    );
    println!(
        "    Mean: {mean_us:>7.1} us | P50: {p50_us:>7.1} us | P95: {p95_us:>7.1} us | P99: {p99_us:>7.1} us"
    );
    println!(
        "    Avg 8-cam fMP4 bundle: {avg_bundle_mb:.2} MiB -> {mux_mbs:.1} MiB/s | Validated {total_clips_validated}/{expected_clips} fMP4 clips via parse_and_validate_mp4_boxes\n"
    );
}

// ============================================================================
// Part 2: 100,000-Entry 4D Morton BIGMIN WGS-84 Radius-Time & 3D BBox IoU Queries
// ============================================================================

fn bench_spatial_4d_100k() {
    println!("==========================================================================================");
    println!("2. 100,000-Entry 4D Morton BIGMIN Spatial Index (WGS-84 Radius-Time & 3D BBox IoU)");
    println!("==========================================================================================");

    // 2A. 100,000 WGS-84 fleet ego-pose records across SF, Palo Alto, Austin over 24 hours
    let n = 100_000usize;
    let mut rng = SplitMix64(0x1100_54D4_F5D0_2026);
    let day_start_ns: i64 = 1_798_000_000_000_000_000;
    let day_span_ns: i64 = 86_400_000_000_000;
    let hubs = [
        (37.7749, -122.4194, 30.0), // San Francisco
        (37.4419, -122.1430, 15.0), // Palo Alto
        (30.2672, -97.7431, 150.0), // Austin
    ];

    let mut geo_entries = Vec::with_capacity(n);
    for id in 0..n as u64 {
        let (h_lat, h_lon, h_alt) = hubs[(id as usize) % hubs.len()];
        let lat = h_lat + (rng.next_f64_unit() - 0.5) * 0.24;
        let lon = h_lon + (rng.next_f64_unit() - 0.5) * 0.24;
        let alt = h_alt + (rng.next_f64_unit() - 0.5) * 40.0;
        let ts = day_start_ns + (rng.next_f64_unit() * (day_span_ns as f64)) as i64;
        let mut entry = Spatial4DEntry::geospatial(id, lat, lon, alt, ts, None).unwrap();
        entry.class_id = (id % 6) as u16;
        geo_entries.push(entry);
    }

    let t_build = Instant::now();
    let geo_idx = Spatial4DIndex::build_auto_fit(geo_entries.clone(), true).unwrap();
    let geo_build_ms = t_build.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(geo_idx.len(), n);

    let t_enc = Instant::now();
    let s4dx_bin = geo_idx.encode_bin().unwrap();
    let enc_ms = t_enc.elapsed().as_secs_f64() * 1000.0;
    let t_dec = Instant::now();
    let geo_reloaded = Spatial4DIndex::decode_bin(&s4dx_bin).unwrap();
    let dec_ms = t_dec.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(geo_reloaded.len(), n);

    // Run 100 WGS-84 radius-time queries (1.5-2.0 km radius x 45-min slice)
    let q_count = 100usize;
    let mut morton_geo_us = Vec::with_capacity(q_count);
    let mut brute_geo_us = Vec::with_capacity(q_count);
    let mut sum_prune_geo = 0.0f64;
    let mut sum_jumps_geo = 0usize;
    let mut sum_hits_geo = 0usize;

    for qi in 0..q_count {
        let (h_lat, h_lon, _) = hubs[qi % hubs.len()];
        let q_lat = h_lat + (rng.next_f64_unit() - 0.5) * 0.14;
        let q_lon = h_lon + (rng.next_f64_unit() - 0.5) * 0.14;
        let radius_m = 1_500.0 + (qi % 3) as f64 * 250.0;
        let t0_ns = day_start_ns + ((qi as i64 * 800_000_000_000) % (day_span_ns - 3_600_000_000_000));
        let t1_ns = t0_ns + 2_700_000_000_000; // 45-minute window

        let t_m = Instant::now();
        let res = geo_idx
            .query_radius_time(q_lat, q_lon, radius_m, t0_ns, t1_ns)
            .unwrap();
        morton_geo_us.push(t_m.elapsed().as_secs_f64() * 1e6);

        let t_b = Instant::now();
        let mut brute_ids: Vec<u64> = geo_entries
            .iter()
            .filter(|e| {
                e.timestamp_ns >= t0_ns
                    && e.timestamp_ns <= t1_ns
                    && st_distance_meters(q_lat, q_lon, e.lat(), e.lon()).unwrap() <= radius_m
            })
            .map(|e| e.record_id)
            .collect();
        brute_geo_us.push(t_b.elapsed().as_secs_f64() * 1e6);

        let mut actual_ids: Vec<u64> = res.hits.iter().map(|e| e.record_id).collect();
        actual_ids.sort_unstable();
        brute_ids.sort_unstable();
        assert_eq!(
            actual_ids, brute_ids,
            "WGS-84 radius-time query {qi} MUST have 100% recall & 100% precision"
        );
        sum_prune_geo += res.prune_ratio();
        sum_jumps_geo += res.bigmin_jumps;
        sum_hits_geo += res.hits.len();
    }

    let (m_geo_mean, m_geo_p50, _, m_geo_p99) = summarize(morton_geo_us);
    let (b_geo_mean, b_geo_p50, _, b_geo_p99) = summarize(brute_geo_us);
    let avg_prune_geo = (sum_prune_geo / q_count as f64) * 100.0;
    assert!(
        avg_prune_geo > 95.0,
        "Expected >95% BIGMIN pruning on 100k WGS-84 records, got {avg_prune_geo:.2}%"
    );

    // 2B. 100,000 Cartesian 3D LiDAR BBox3D detections -> 4D bbox intersect + exact st_iou_3d >= 0.05
    let mut cart_entries = Vec::with_capacity(n);
    for id in 0..n as u64 {
        let x = (rng.next_f64_unit() - 0.5) * 160.0;
        let y = (rng.next_f64_unit() - 0.5) * 160.0;
        let z = rng.next_f64_unit() * 2.5;
        let ts = (id as i64) * 10_000_000; // 10ms intervals -> 1,000 seconds
        let bbox = BBox3D::new([x - 2.2, y - 1.0, z - 0.75], [x + 2.2, y + 1.0, z + 0.75]).unwrap();
        cart_entries.push(Spatial4DEntry::cartesian(id, x, y, z, ts, Some(bbox)).unwrap());
    }

    let t_cbuild = Instant::now();
    let cart_idx = Spatial4DIndex::build_auto_fit(cart_entries.clone(), false).unwrap();
    let cart_build_ms = t_cbuild.elapsed().as_secs_f64() * 1000.0;

    let mut morton_iou_us = Vec::with_capacity(q_count);
    let mut brute_iou_us = Vec::with_capacity(q_count);
    let mut sum_prune_iou = 0.0f64;
    let mut sum_jumps_iou = 0usize;
    let mut sum_hits_iou = 0usize;
    let min_iou = 0.05f64;

    for qi in 0..q_count {
        // Anchor each 3D query box near a real tracked detection within a 60-second temporal window
        let anchor = &cart_entries[(qi * 997) % n];
        let cx = anchor.x + (rng.next_f64_unit() - 0.5) * 1.2;
        let cy = anchor.y + (rng.next_f64_unit() - 0.5) * 0.8;
        let cz = anchor.z;
        let roi = BBox3D::new([cx - 3.0, cy - 1.5, cz - 0.8], [cx + 3.0, cy + 1.5, cz + 0.8]).unwrap();
        let t0_ns = (anchor.timestamp_ns - 30_000_000_000).max(0);
        let t1_ns = anchor.timestamp_ns + 30_000_000_000; // 60-second window

        let t_m = Instant::now();
        let res = cart_idx.query_bbox_intersects_4d(&roi, t0_ns, t1_ns).unwrap();
        let mut actual_iou: Vec<(u64, u64)> = res
            .hits
            .iter()
            .filter_map(|e| {
                let iou = st_iou_3d(&roi, &e.bbox?).unwrap();
                if iou >= min_iou {
                    Some((e.record_id, iou.to_bits()))
                } else {
                    None
                }
            })
            .collect();
        morton_iou_us.push(t_m.elapsed().as_secs_f64() * 1e6);

        let t_b = Instant::now();
        let mut brute_iou: Vec<(u64, u64)> = cart_entries
            .iter()
            .filter_map(|e| {
                if e.timestamp_ns < t0_ns || e.timestamp_ns > t1_ns {
                    return None;
                }
                let b = e.bbox?;
                if !b.intersects_unchecked(&roi) {
                    return None;
                }
                let iou = st_iou_3d(&roi, &b).unwrap();
                if iou >= min_iou {
                    Some((e.record_id, iou.to_bits()))
                } else {
                    None
                }
            })
            .collect();
        brute_iou_us.push(t_b.elapsed().as_secs_f64() * 1e6);

        actual_iou.sort_unstable();
        brute_iou.sort_unstable();
        assert!(
            !actual_iou.is_empty(),
            "4D 3D-BBox IoU query {qi} must return non-empty verified matches"
        );
        assert_eq!(
            actual_iou, brute_iou,
            "4D 3D-BBox IoU query {qi} MUST have 100% recall & bit-exact IoU parity"
        );
        sum_prune_iou += res.prune_ratio();
        sum_jumps_iou += res.bigmin_jumps;
        sum_hits_iou += actual_iou.len();
    }

    let (m_iou_mean, m_iou_p50, _, m_iou_p99) = summarize(morton_iou_us);
    let (b_iou_mean, b_iou_p50, _, b_iou_p99) = summarize(brute_iou_us);
    let avg_prune_iou = (sum_prune_iou / q_count as f64) * 100.0;
    assert!(
        avg_prune_iou > 95.0,
        "Expected >95% BIGMIN pruning on 100k 3D BBox records, got {avg_prune_iou:.2}%"
    );

    // 2C. Exact 3D Oriented Bounding Box (yaw-rotated) IoU micro-benchmark
    let obb_a = OrientedBBox3D::new([12.0, 4.5, 0.85], [4.6, 1.9, 1.5], 0.35).unwrap();
    let obb_b = OrientedBBox3D::new([12.8, 4.9, 0.90], [4.5, 1.85, 1.5], 0.52).unwrap();
    let obb_iters = 50_000usize;
    let t_obb = Instant::now();
    let mut obb_acc = 0.0f64;
    for _ in 0..obb_iters {
        obb_acc += obb_a.iou_3d(black_box(&obb_b)).unwrap();
    }
    let obb_s = t_obb.elapsed().as_secs_f64();
    assert!(obb_acc > 0.0);

    println!(
        "  Index build (100,000 WGS-84 records):   {geo_build_ms:.2} ms ({:.0} entries/sec) | S4DX01={:.2} MiB (enc {enc_ms:.1} ms / dec {dec_ms:.1} ms)",
        n as f64 / (geo_build_ms / 1000.0),
        s4dx_bin.len() as f64 / (1024.0 * 1024.0)
    );
    println!(
        "  Index build (100,000 3D BBox records):  {cart_build_ms:.2} ms ({:.0} entries/sec)\n",
        n as f64 / (cart_build_ms / 1000.0)
    );

    println!(
        "{:<34} {:>9} {:>9} {:>9} {:>9} {:>10} {:>8}",
        "4D Query (100,000 entries)", "P50 us", "P99 us", "Brute P50", "Speedup", "Pruned %", "Recall"
    );
    println!("{}", "-".repeat(94));
    println!(
        "{:<34} {:>9.1} {:>9.1} {:>9.1} {:>8.1}x {:>9.2}% {:>8}",
        "WGS-84 Radius-Time (BIGMIN)",
        m_geo_p50,
        m_geo_p99,
        b_geo_p50,
        b_geo_mean / m_geo_mean,
        avg_prune_geo,
        "100.0%"
    );
    println!(
        "{:<34} {:>9.1} {:>9.1} {:>9.1} {:>8.1}x {:>9.2}% {:>8}",
        "4D BBox Intersect + 3D IoU >=0.05",
        m_iou_p50,
        m_iou_p99,
        b_iou_p50,
        b_iou_mean / m_iou_mean,
        avg_prune_iou,
        "100.0%"
    );
    println!(
        "  WGS-84 stats: avg hits={:.1}, avg BIGMIN jumps={:.1}, brute P99={b_geo_p99:.1} us",
        sum_hits_geo as f64 / q_count as f64,
        sum_jumps_geo as f64 / q_count as f64
    );
    println!(
        "  3D BBox IoU stats: avg hits={:.1}, avg BIGMIN jumps={:.1}, brute P99={b_iou_p99:.1} us",
        sum_hits_iou as f64 / q_count as f64,
        sum_jumps_iou as f64 / q_count as f64
    );
    println!(
        "  OrientedBBox3D::iou_3d (rotated Sutherland-Hodgman): {:.0} ops/sec ({:.2} us/op)\n",
        obb_iters as f64 / obb_s,
        (obb_s * 1e6) / obb_iters as f64
    );
}

fn main() {
    println!("\nTrajectDB v1.10.0 Track 4 — 8-Cam Video GOP fMP4 & 100k 4D Morton Spatial Benchmark\n");
    bench_8cam_video_gop_and_fmp4();
    bench_spatial_4d_100k();
}
