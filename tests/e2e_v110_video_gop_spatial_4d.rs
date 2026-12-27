//! Comprehensive E2E test suite for TrajectDB v1.10.0:
//! - Pure-Rust H.264 / H.265 / AV1 bitstream parsing & SPS/SeqHdr decoding
//! - O(log G) GOP keyframe seek table (`VideoGopIndex`, `VGOP01`)
//! - Zero-transcode ISO/IEC 14496-12 Fragmented MP4 (`fMP4`) muxing + strict box-tree validation
//!   + real `ffprobe`/`ffmpeg` decode verification (when installed on host)
//! - 8-camera vehicle-rig synchronized clip slicing across 10 seconds (2,400 frames)
//! - 4D Spatio-Temporal Morton Z-Order Index (`Spatial4DIndex`, `S4DX01`), WGS-84 Haversine/ECEF,
//!   and 3D AABB / Oriented Bounding Box IoU across 50,000 records.


use std::collections::BTreeMap;
use std::process::Command;
use std::time::Instant;

use trajectdb::codec::video_gop::{
    Av1ObuType, MultiCamRigIndex, VideoCodec, VideoGopIndex, convert_frame_to_isobmff_sample,
    escape_rbsp, is_av1_frame_keyframe, parse_and_validate_mp4_boxes, parse_annex_b_nals,
    parse_av1_obus, parse_av1_sequence_header, parse_avcc_nals, parse_h264_sps,
    parse_h265_nal_header, parse_h265_sps, unescape_rbsp, write_av1_leb128, H264NalType,
    H265NalType,
};
use trajectdb::storage::spatial_4d::{
    BBox3D, OrientedBBox3D, Spatial4DEntry, Spatial4DIndex, decode_morton_4d, ecef_to_wgs84,
    encode_morton_4d, st_bbox_intersects, st_distance_meters, st_dwithin_meters, st_iou_3d,
    st_within_bbox, wgs84_to_ecef,
};

// ============================================================================
// Deterministic Bitstream Helpers (pure-Rust spec-compliant NAL & OBU builders)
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

/// Construct a spec-compliant H.264 SPS NAL unit (with RBSP emulation-prevention escaping).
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
    bw.write_ue(0); // seq_parameter_set_id
    if matches!(profile_idc, 100 | 110 | 122 | 244) {
        bw.write_ue(1); // chroma_format_idc = 4:2:0
        bw.write_ue(0); // bit_depth_luma_minus8
        bw.write_ue(0); // bit_depth_chroma_minus8
        bw.write_bit(0); // qpprime_y_zero_transform_bypass
        bw.write_bit(0); // seq_scaling_matrix_present_flag
    }
    bw.write_ue(0); // log2_max_frame_num_minus4
    bw.write_ue(0); // pic_order_cnt_type
    bw.write_ue(0); // log2_max_pic_order_cnt_lsb_minus4
    bw.write_ue(2); // max_num_ref_frames
    bw.write_bit(0); // gaps_in_frame_num_value_allowed
    bw.write_ue(coded_w / 16 - 1);
    bw.write_ue(coded_h / 16 - 1);
    bw.write_bit(1); // frame_mbs_only_flag = progressive
    bw.write_bit(1); // direct_8x8_inference_flag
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

/// Construct a spec-compliant H.265 SPS NAL unit (`nal_unit_type = 33`).
fn build_h265_sps_nal(width: u32, height: u32) -> Vec<u8> {
    let mut bw = BitWriter::new();
    bw.write_bits(0, 4); // sps_video_parameter_set_id
    bw.write_bits(0, 3); // sps_max_sub_layers_minus1
    bw.write_bit(1); // sps_temporal_id_nesting_flag
    // profile_tier_level: Main profile (1), tier 0, level 4.0 (120)
    bw.write_bits(0, 2); // general_profile_space
    bw.write_bit(0); // general_tier_flag
    bw.write_bits(1, 5); // general_profile_idc = Main
    bw.write_bits(0x6000_0000, 32); // general_profile_compatibility_flags
    bw.write_bits(0x9000_0000, 32); // general_constraint_indicator_flags high 32
    bw.write_bits(0x0000, 16); // general_constraint_indicator_flags low 16
    bw.write_bits(120, 8); // general_level_idc = 4.0
    bw.write_ue(0); // sps_seq_parameter_set_id
    bw.write_ue(1); // chroma_format_idc = 4:2:0
    bw.write_ue(width);
    bw.write_ue(height);
    bw.write_bit(0); // conformance_window_flag
    bw.write_ue(0); // bit_depth_luma_minus8
    bw.write_ue(0); // bit_depth_chroma_minus8
    let mut nal = vec![(33u8 << 1), 0x01]; // NAL type 33 (SPS), temporal_id_plus1=1
    nal.extend_from_slice(&escape_rbsp(&bw.finish_rbsp()));
    nal
}

/// Construct a spec-compliant AV1 `OBU_SEQUENCE_HEADER` OBU (with `obu_has_size_field = 1`).
fn build_av1_seq_hdr_obu(width: u32, height: u32) -> Vec<u8> {
    let mut bw = BitWriter::new();
    bw.write_bits(0, 3); // seq_profile = Main (0)
    bw.write_bit(0); // still_picture
    bw.write_bit(0); // reduced_still_picture_header
    bw.write_bit(0); // timing_info_present_flag
    bw.write_bit(0); // initial_display_delay_present_flag
    bw.write_bits(0, 5); // operating_points_cnt_minus_1 = 0
    bw.write_bits(0, 12); // operating_point_idc[0]
    bw.write_bits(8, 5); // seq_level_idx[0] = 4.0 (8)
    bw.write_bit(0); // seq_tier[0] = 0
    bw.write_bits(11, 4); // frame_width_bits_minus_1 = 11 -> 12 bits
    bw.write_bits(11, 4); // frame_height_bits_minus_1 = 11 -> 12 bits
    bw.write_bits(width - 1, 12);
    bw.write_bits(height - 1, 12);
    bw.write_bit(0); // frame_id_numbers_present_flag
    bw.write_bit(0); // use_128x128_superblock
    bw.write_bit(0); // enable_filter_intra
    bw.write_bit(0); // enable_intra_edge_filter
    bw.write_bit(0); // enable_interintra_compound
    bw.write_bit(0); // enable_masked_compound
    bw.write_bit(0); // enable_warped_motion
    bw.write_bit(0); // enable_dual_filter
    bw.write_bit(0); // enable_order_hint
    bw.write_bit(1); // seq_choose_screen_content_tools
    bw.write_bit(1); // seq_choose_integer_mv
    bw.write_bit(0); // enable_superres
    bw.write_bit(1); // enable_cdef
    bw.write_bit(1); // enable_restoration
    // color_config()
    bw.write_bit(0); // high_bitdepth
    bw.write_bit(0); // mono_chrome
    bw.write_bit(0); // color_description_present_flag
    bw.write_bit(0); // color_range
    bw.write_bits(0, 2); // chroma_sample_position = unknown
    let payload = bw.finish_av1_trailing();

    let mut obu = Vec::new();
    // obu_type=1 (SequenceHeader), extension=0, has_size=1 -> (1<<3) | 2 = 0x0A
    obu.push(0x0A);
    write_av1_leb128(payload.len() as u64, &mut obu);
    obu.extend_from_slice(&payload);
    obu
}

/// Build a deterministic multi-GOP H.264 Annex-B elementary stream (with distinct payload bytes per frame).
fn build_h264_multi_gop_stream(
    width: u32,
    height: u32,
    profile_idc: u8,
    gop_count: usize,
    frames_per_gop: usize,
    camera_seed: u8,
) -> Vec<u8> {
    let sps = build_h264_sps_nal(profile_idc, 0x00, 40, width, height);
    let pps = vec![0x68, 0xEE, 0x3C, 0x80];
    let mut stream = Vec::new();

    for g in 0..gop_count {
        for f in 0..frames_per_gop {
            let global_idx = (g * frames_per_gop + f) as u32;
            if f == 0 {
                // Repeat SPS + PPS before IDR keyframe
                stream.extend_from_slice(&[0, 0, 0, 1]);
                stream.extend_from_slice(&sps);
                stream.extend_from_slice(&[0, 0, 0, 1]);
                stream.extend_from_slice(&pps);
                // IDR slice NAL (type 5, MSB of byte 1 = 1 -> first_mb_in_slice = 0)
                let mut rbsp = vec![0x88, camera_seed];
                rbsp.extend_from_slice(&global_idx.to_be_bytes());
                rbsp.extend_from_slice(&[0xAA; 24]);
                stream.extend_from_slice(&[0, 0, 0, 1, 0x65]);
                stream.extend_from_slice(&escape_rbsp(&rbsp));
            } else {
                // Non-IDR P-slice NAL (type 1, 3-byte start code to test mixed 3B/4B Annex-B!)
                let mut rbsp = vec![0x9A, camera_seed];
                rbsp.extend_from_slice(&global_idx.to_be_bytes());
                rbsp.extend_from_slice(&[0x55; 12]);
                stream.extend_from_slice(&[0, 0, 1, 0x41]);
                stream.extend_from_slice(&escape_rbsp(&rbsp));
            }
        }
    }
    stream
}

/// Build a deterministic multi-GOP H.265 Annex-B elementary stream.
fn build_h265_multi_gop_stream(
    width: u32,
    height: u32,
    gop_count: usize,
    frames_per_gop: usize,
) -> Vec<u8> {
    let vps = vec![(32u8 << 1), 0x01, 0x0C, 0x01, 0xFF, 0xFF, 0x01, 0x60];
    let sps = build_h265_sps_nal(width, height);
    let pps = vec![(34u8 << 1), 0x01, 0xC1, 0x73, 0xC0, 0xF1];
    let mut stream = Vec::new();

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
                // Alternate IDR_W_RADL (19) and CRA_NUT (21) keyframes
                let kf_type = if g % 2 == 0 { 19u8 } else { 21u8 };
                // byte 2 MSB = 1 -> first_slice_segment_in_pic_flag = 1
                let mut rbsp = vec![0xAF];
                rbsp.extend_from_slice(&global_idx.to_be_bytes());
                rbsp.extend_from_slice(&[0xCC; 20]);
                stream.extend_from_slice(&[0, 0, 0, 1, kf_type << 1, 0x01]);
                stream.extend_from_slice(&escape_rbsp(&rbsp));
            } else {
                // TRAIL_R (1), first_slice_segment_in_pic_flag = 1
                let mut rbsp = vec![0x90];
                rbsp.extend_from_slice(&global_idx.to_be_bytes());
                rbsp.extend_from_slice(&[0x33; 10]);
                stream.extend_from_slice(&[0, 0, 0, 1, 1u8 << 1, 0x01]);
                stream.extend_from_slice(&escape_rbsp(&rbsp));
            }
        }
    }
    stream
}

/// Build a deterministic multi-GOP AV1 OBU elementary stream.
fn build_av1_multi_gop_stream(
    width: u32,
    height: u32,
    gop_count: usize,
    frames_per_gop: usize,
) -> Vec<u8> {
    let seq_hdr = build_av1_seq_hdr_obu(width, height);
    let mut stream = Vec::new();
    for g in 0..gop_count {
        for f in 0..frames_per_gop {
            let global_idx = (g * frames_per_gop + f) as u32;
            // OBU_TEMPORAL_DELIMITER (type=2, has_size=1, size=0 -> [0x12, 0x00])
            stream.extend_from_slice(&[0x12, 0x00]);
            if f == 0 {
                stream.extend_from_slice(&seq_hdr);
                // OBU_FRAME (type=6, has_size=1 -> (6<<3)|2 = 0x32), byte0=0x10 (show_existing=0, KEY_FRAME=0)
                let mut payload = vec![0x10];
                payload.extend_from_slice(&global_idx.to_be_bytes());
                payload.extend_from_slice(&[0xEE; 18]);
                stream.push(0x32);
                write_av1_leb128(payload.len() as u64, &mut stream);
                stream.extend_from_slice(&payload);
            } else {
                // OBU_FRAME (type=6), byte0=0x30 (show_existing=0, INTER_FRAME=1)
                let mut payload = vec![0x30];
                payload.extend_from_slice(&global_idx.to_be_bytes());
                payload.extend_from_slice(&[0x77; 10]);
                stream.push(0x32);
                write_av1_leb128(payload.len() as u64, &mut stream);
                stream.extend_from_slice(&payload);
            }
        }
    }
    stream
}

fn tool_available(cmd: &str) -> bool {
    Command::new(cmd)
        .arg("-version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Probe an fMP4 file with real `ffprobe` and verify `ffmpeg` can decode every single frame with zero errors.
fn verify_fmp4_with_ffprobe_and_ffmpeg(
    mp4_bytes: &[u8],
    expected_codec_name: &str,
    expected_width: u32,
    expected_height: u32,
    expected_frames: usize,
    tag: &str,
) {
    let tmp = std::env::temp_dir().join(format!(
        "trajectdb_v110_{tag}_{}.mp4",
        std::process::id()
    ));
    std::fs::write(&tmp, mp4_bytes).expect("write temp fMP4");

    let probe = Command::new("ffprobe")
        .args([
            "-v",
            "error",
            "-select_streams",
            "v:0",
            "-count_frames",
            "-show_entries",
            "stream=codec_name,width,height,nb_read_frames",
            "-of",
            "default=noprint_wrappers=1",
        ])
        .arg(&tmp)
        .output()
        .expect("run ffprobe");

    let stdout = String::from_utf8_lossy(&probe.stdout);
    let stderr = String::from_utf8_lossy(&probe.stderr);
    assert!(
        probe.status.success(),
        "ffprobe failed on {tag}: stderr={stderr}, stdout={stdout}"
    );
    assert!(
        stdout.contains(&format!("codec_name={expected_codec_name}")),
        "ffprobe unexpected codec for {tag}: {stdout}"
    );
    assert!(
        stdout.contains(&format!("width={expected_width}")),
        "ffprobe unexpected width for {tag}: {stdout}"
    );
    assert!(
        stdout.contains(&format!("height={expected_height}")),
        "ffprobe unexpected height for {tag}: {stdout}"
    );
    assert!(
        stdout.contains(&format!("nb_read_frames={expected_frames}")),
        "ffprobe frame count mismatch for {tag} (expected {expected_frames}): {stdout}"
    );

    // Full decode pass through ffmpeg to verify zero decode artifacts/errors!
    let decode = Command::new("ffmpeg")
        .args(["-v", "error", "-i"])
        .arg(&tmp)
        .args(["-f", "null", "-"])
        .output()
        .expect("run ffmpeg decode check");
    let dec_err = String::from_utf8_lossy(&decode.stderr);
    assert!(
        decode.status.success() && dec_err.trim().is_empty(),
        "ffmpeg full decode error on {tag}: {dec_err}"
    );

    let _ = std::fs::remove_file(&tmp);
}

// ============================================================================
// Test 1: Real H.264 / H.265 / AV1 Parameter-Set Bitstream Decoding
// ============================================================================

#[test]
fn test_h264_h265_av1_sps_and_sequence_header_decoding() {
    // 1. H.264 High profile 1920x1080 (with 1088 -> 1080 bottom crop) + emulation-prevention bytes
    let sps_1080 = build_h264_sps_nal(100, 0x00, 40, 1920, 1080);
    let info_1080 = parse_h264_sps(&sps_1080).unwrap();
    assert_eq!(info_1080.profile_idc, 100);
    assert_eq!(info_1080.level_idc, 40);
    assert_eq!(info_1080.width, 1920);
    assert_eq!(info_1080.height, 1080);
    assert!(info_1080.frame_cropping_flag);
    assert_eq!(info_1080.crop_bottom, 4);

    // 2. H.264 Baseline 1280x960 (1.2MP automotive camera)
    let sps_960 = build_h264_sps_nal(66, 0xC0, 31, 1280, 960);
    let info_960 = parse_h264_sps(&sps_960).unwrap();
    assert_eq!(info_960.profile_idc, 66);
    assert_eq!(info_960.constraint_set_flags, 0xC0);
    assert_eq!(info_960.level_idc, 31);
    assert_eq!(info_960.width, 1280);
    assert_eq!(info_960.height, 960);

    // 3. Real libx264-encoded 1920x1080 & 1280x960 SPS (known canonical x264 SPS bytes with 00 00 03!)
    let real_x264_1080p_sps: &[u8] = &[
        0x67, 0x64, 0x00, 0x28, 0xAC, 0xD9, 0x40, 0x78, 0x02, 0x27, 0xE5, 0xC0, 0x44, 0x00, 0x00,
        0x03, 0x00, 0x04, 0x00, 0x00, 0x03, 0x00, 0xF0, 0x3C, 0x60, 0xC6, 0x58,
    ];
    let real_info = parse_h264_sps(real_x264_1080p_sps).unwrap();
    assert_eq!(real_info.profile_idc, 100);
    assert_eq!(real_info.level_idc, 40);
    assert_eq!(real_info.width, 1920);
    assert_eq!(real_info.height, 1080);
    // Confirm emulation prevention bytes were genuinely present and unescaped
    assert!(real_x264_1080p_sps.windows(3).any(|w| w == [0, 0, 3]));
    assert!(unescape_rbsp(&real_x264_1080p_sps[1..]).len() < real_x264_1080p_sps.len() - 1);

    // 4. H.265 SPS 2896x1876 (5MP automotive camera)
    let h265_sps = build_h265_sps_nal(2896, 1876);
    let h265_hdr = parse_h265_nal_header(&h265_sps).unwrap();
    assert_eq!(h265_hdr.nal_unit_type, H265NalType::Sps);
    let h265_info = parse_h265_sps(&h265_sps).unwrap();
    assert_eq!(h265_info.width, 2896);
    assert_eq!(h265_info.height, 1876);
    assert_eq!(h265_info.general_profile_idc, 1);
    assert_eq!(h265_info.general_level_idc, 120);

    // 5. AV1 Sequence Header 1920x1080
    let av1_seq = build_av1_seq_hdr_obu(1920, 1080);
    let obus = parse_av1_obus(&av1_seq).unwrap();
    assert_eq!(obus.len(), 1);
    assert_eq!(obus[0].obu_type, Av1ObuType::SequenceHeader);
    let av1_info = parse_av1_sequence_header(obus[0].payload).unwrap();
    assert_eq!(av1_info.width, 1920);
    assert_eq!(av1_info.height, 1080);
    assert_eq!(av1_info.seq_profile, 0);
    assert_eq!(av1_info.seq_level_idx_0, 8);
}

// ============================================================================
// Test 2: Multi-GOP H.264, H.265 & AV1 Ingest -> O(log G) Seek -> Zero-Transcode fMP4
// ============================================================================

#[test]
fn test_h264_h265_av1_multi_gop_seek_and_zero_transcode_fmp4_slicing() {
    let frame_dur_ns: u64 = 33_333_333; // 30 fps
    let gops = 6usize;
    let fpg = 15usize; // 0.5s GOPs -> 90 frames = 3.0s total

    // --- H.264 ---
    let h264_raw = build_h264_multi_gop_stream(1920, 1080, 100, gops, fpg, 0x01);
    let h264_idx = VideoGopIndex::index_elementary_stream(
        1,
        "front_wide",
        VideoCodec::H264,
        &h264_raw,
        &[],
        frame_dur_ns,
    )
    .unwrap();
    assert_eq!(h264_idx.metadata.width, 1920);
    assert_eq!(h264_idx.metadata.height, 1080);
    assert_eq!(h264_idx.gops.len(), gops);
    assert_eq!(h264_idx.total_frames(), gops * fpg);

    // Seek mid-GOP-1 (~0.75s) through mid-GOP-3 (~1.75s): must back up cleanly to GOP 1 keyframe!
    let start_ns = (22 * frame_dur_ns) as i64;
    let end_ns = (52 * frame_dur_ns) as i64;
    let seek = h264_idx.seek_gop_range(start_ns, end_ns).unwrap();
    assert_eq!(seek.first_gop_idx, 1);
    assert_eq!(seek.last_gop_idx, 3);
    assert_eq!(seek.actual_start_pts_ns, (15 * frame_dur_ns) as i64);

    let h264_clip = h264_idx
        .mux_slice_to_fmp4(&h264_raw, start_ns, end_ns)
        .unwrap();
    let h264_report = parse_and_validate_mp4_boxes(&h264_clip.bytes).unwrap();
    assert_eq!(h264_report.codec, VideoCodec::H264);
    assert_eq!(h264_report.codec_config_fourcc, *b"avcC");
    assert_eq!(h264_report.width, 1920);
    assert_eq!(h264_report.height, 1080);
    assert_eq!(h264_report.samples.len(), 38); // frames 15..=52 inclusive
    assert!(h264_report.samples[0].is_sync_keyframe);
    assert!(!h264_report.samples[1].is_sync_keyframe);
    assert!(h264_report.samples[15].is_sync_keyframe); // GOP 2 keyframe (frame 30)
    assert!(h264_report.samples[30].is_sync_keyframe); // GOP 3 keyframe (frame 45)

    // Bit-exact verification of EVERY recovered VCL NAL payload inside `mdat`!
    for (i, sample) in h264_report.samples.iter().enumerate() {
        let orig_frame_idx = 15 + i;
        let g = orig_frame_idx / fpg;
        let f = orig_frame_idx % fpg;
        let orig_entry = &h264_idx.gops[g].frames[f];
        let orig_raw = &h264_raw
            [orig_entry.byte_offset as usize..(orig_entry.byte_offset as usize + orig_entry.byte_len as usize)];
        let expected_avcc = convert_frame_to_isobmff_sample(VideoCodec::H264, orig_raw).unwrap();
        assert_eq!(sample.payload, expected_avcc);
        let avcc_nals = parse_avcc_nals(&sample.payload, 4).unwrap();
        assert_eq!(avcc_nals.len(), 1);
        let nal_type = H264NalType::from_byte(avcc_nals[0][0]);
        if f == 0 {
            assert_eq!(nal_type, H264NalType::IdrSlice);
        } else {
            assert_eq!(nal_type, H264NalType::NonIdrSlice);
        }
    }

    // --- H.265 ---
    let h265_raw = build_h265_multi_gop_stream(1280, 720, gops, fpg);
    let h265_idx = VideoGopIndex::index_elementary_stream(
        2,
        "front_narrow",
        VideoCodec::H265,
        &h265_raw,
        &[],
        frame_dur_ns,
    )
    .unwrap();
    assert_eq!(h265_idx.metadata.width, 1280);
    assert_eq!(h265_idx.metadata.height, 720);
    assert_eq!(h265_idx.gops.len(), gops);

    let h265_clip = h265_idx
        .mux_slice_to_fmp4(&h265_raw, start_ns, end_ns)
        .unwrap();
    let h265_report = parse_and_validate_mp4_boxes(&h265_clip.bytes).unwrap();
    assert_eq!(h265_report.codec, VideoCodec::H265);
    assert_eq!(h265_report.codec_config_fourcc, *b"hvcC");
    assert_eq!(h265_report.width, 1280);
    assert_eq!(h265_report.height, 720);
    assert_eq!(h265_report.samples.len(), 38);
    assert!(h265_report.samples[0].is_sync_keyframe);
    let first_h265_nals = parse_avcc_nals(&h265_report.samples[0].payload, 4).unwrap();
    let first_h265_hdr = parse_h265_nal_header(first_h265_nals[0]).unwrap();
    assert!(first_h265_hdr.nal_unit_type.is_keyframe()); // GOP 1 was CRA_NUT (21)

    // --- AV1 ---
    let av1_raw = build_av1_multi_gop_stream(1920, 1080, gops, fpg);
    let av1_idx = VideoGopIndex::index_elementary_stream(
        3,
        "rear_av1",
        VideoCodec::Av1,
        &av1_raw,
        &[],
        frame_dur_ns,
    )
    .unwrap();
    assert_eq!(av1_idx.metadata.width, 1920);
    assert_eq!(av1_idx.metadata.height, 1080);
    assert_eq!(av1_idx.gops.len(), gops);

    let av1_clip = av1_idx
        .mux_slice_to_fmp4(&av1_raw, start_ns, end_ns)
        .unwrap();
    let av1_report = parse_and_validate_mp4_boxes(&av1_clip.bytes).unwrap();
    assert_eq!(av1_report.codec, VideoCodec::Av1);
    assert_eq!(av1_report.codec_config_fourcc, *b"av1C");
    assert_eq!(av1_report.width, 1920);
    assert_eq!(av1_report.height, 1080);
    assert_eq!(av1_report.samples.len(), 38);
    assert!(av1_report.samples[0].is_sync_keyframe);
    let first_av1_obus = parse_av1_obus(&av1_report.samples[0].payload).unwrap();
    assert!(
        first_av1_obus
            .iter()
            .all(|o| o.obu_type != Av1ObuType::TemporalDelimiter && o.has_size_field),
        "AV1-ISOBMFF samples must omit OBU_TEMPORAL_DELIMITER and carry size fields"
    );
    let frame_obu = first_av1_obus
        .iter()
        .find(|o| o.obu_type == Av1ObuType::Frame)
        .expect("AV1 keyframe OBU");
    assert!(is_av1_frame_keyframe(frame_obu.payload, false).unwrap());

    // VGOP01 binary persistence roundtrip
    let encoded_bin = h264_idx.encode_bin().unwrap();
    let decoded_idx = VideoGopIndex::decode_bin(&encoded_bin).unwrap();
    assert_eq!(decoded_idx, h264_idx);
}

// ============================================================================
// Test 3: Real FFmpeg Encoder -> Zero-Transcode fMP4 Slicer -> Real `ffprobe`/`ffmpeg` Decode!
// ============================================================================

#[test]
#[ignore = "requires ffmpeg and ffprobe"]
fn test_real_ffmpeg_bitstreams_h264_h265_av1_fmp4_verified_by_ffprobe() {
    assert!(
        tool_available("ffmpeg") && tool_available("ffprobe"),
        "ffmpeg and ffprobe must be installed when running ignored bitstream test"
    );

    let pid = std::process::id();
    let frame_dur_ns = 33_333_333u64; // 30 fps

    // 1. Real libx264 640x360, 60 frames (2s), keyint=20 (3 GOPs of 20 frames, no B-frames)
    let h264_path = std::env::temp_dir().join(format!("trajectdb_v110_src_{pid}.h264"));
    let st = Command::new("ffmpeg")
        .args([
            "-y",
            "-v",
            "error",
            "-f",
            "lavfi",
            "-i",
            "testsrc2=size=640x360:rate=30:duration=2",
            "-c:v",
            "libx264",
            "-preset",
            "ultrafast",
            "-bf",
            "0",
            "-g",
            "20",
            "-keyint_min",
            "20",
            "-sc_threshold",
            "0",
            "-f",
            "h264",
        ])
        .arg(&h264_path)
        .status()
        .expect("generate real H.264 stream");
    assert!(st.success(), "ffmpeg libx264 generation failed");
    let h264_bytes = std::fs::read(&h264_path).unwrap();
    let _ = std::fs::remove_file(&h264_path);

    let h264_idx = VideoGopIndex::index_elementary_stream(
        1,
        "real_h264",
        VideoCodec::H264,
        &h264_bytes,
        &[],
        frame_dur_ns,
    )
    .unwrap();
    assert_eq!(h264_idx.metadata.width, 640);
    assert_eq!(h264_idx.metadata.height, 360);
    assert_eq!(h264_idx.gops.len(), 3);
    assert_eq!(h264_idx.total_frames(), 60);

    // Slice from frame 25 (mid-GOP-1) to frame 49 (mid-GOP-2): starts cleanly at GOP 1 (frame 20), 30 frames total!
    let h264_clip = h264_idx
        .mux_slice_to_fmp4(
            &h264_bytes,
            (25 * frame_dur_ns) as i64,
            (49 * frame_dur_ns) as i64,
        )
        .unwrap();
    let h264_val = parse_and_validate_mp4_boxes(&h264_clip.bytes).unwrap();
    assert_eq!(h264_val.samples.len(), 30);
    verify_fmp4_with_ffprobe_and_ffmpeg(&h264_clip.bytes, "h264", 640, 360, 30, "real_h264");

    // 2. Real libx265 640x360, 60 frames (2s), keyint=20 (3 GOPs, no B-frames)
    let h265_path = std::env::temp_dir().join(format!("trajectdb_v110_src_{pid}.h265"));
    let st2 = Command::new("ffmpeg")
        .args([
            "-y",
            "-v",
            "error",
            "-f",
            "lavfi",
            "-i",
            "testsrc2=size=640x360:rate=30:duration=2",
            "-c:v",
            "libx265",
            "-preset",
            "ultrafast",
            "-x265-params",
            "keyint=20:min-keyint=20:scenecut=0:bframes=0:repeat-headers=1:log-level=error",
            "-f",
            "hevc",
        ])
        .arg(&h265_path)
        .status()
        .expect("generate real H.265 stream");
    assert!(st2.success(), "ffmpeg libx265 generation failed");
    let h265_bytes = std::fs::read(&h265_path).unwrap();
    let _ = std::fs::remove_file(&h265_path);

    let h265_idx = VideoGopIndex::index_elementary_stream(
        2,
        "real_h265",
        VideoCodec::H265,
        &h265_bytes,
        &[],
        frame_dur_ns,
    )
    .unwrap();
    assert_eq!(h265_idx.metadata.width, 640);
    assert_eq!(h265_idx.metadata.height, 360);
    assert_eq!(h265_idx.gops.len(), 3);
    assert_eq!(h265_idx.total_frames(), 60);

    let h265_clip = h265_idx
        .mux_slice_to_fmp4(
            &h265_bytes,
            (25 * frame_dur_ns) as i64,
            (49 * frame_dur_ns) as i64,
        )
        .unwrap();
    let h265_val = parse_and_validate_mp4_boxes(&h265_clip.bytes).unwrap();
    assert_eq!(h265_val.samples.len(), 30);
    verify_fmp4_with_ffprobe_and_ffmpeg(&h265_clip.bytes, "hevc", 640, 360, 30, "real_h265");

    // 3. Real libsvtav1 320x180, 40 frames (keyint=20 -> 2 GOPs) raw AV1 OBU stream
    let av1_path = std::env::temp_dir().join(format!("trajectdb_v110_src_{pid}.obu"));
    let st3 = Command::new("ffmpeg")
        .args([
            "-y",
            "-v",
            "error",
            "-f",
            "lavfi",
            "-i",
            "testsrc2=size=320x180:rate=20:duration=2",
            "-c:v",
            "libsvtav1",
            "-preset",
            "12",
            "-g",
            "20",
            "-svtav1-params",
            "hierarchical-levels=0",
            "-f",
            "obu",
        ])
        .arg(&av1_path)
        .status()
        .expect("generate real AV1 OBU stream");
    assert!(st3.success(), "ffmpeg libsvtav1 generation failed");
    let av1_bytes = std::fs::read(&av1_path).unwrap();
    let _ = std::fs::remove_file(&av1_path);

    let av1_dur_ns = 50_000_000u64; // 20 fps
    let av1_idx = VideoGopIndex::index_elementary_stream(
        3,
        "real_av1",
        VideoCodec::Av1,
        &av1_bytes,
        &[],
        av1_dur_ns,
    )
    .unwrap();
    assert_eq!(av1_idx.metadata.width, 320);
    assert_eq!(av1_idx.metadata.height, 180);
    assert!(av1_idx.gops.len() >= 2, "expected >= 2 AV1 GOPs");

    // Slice second half of stream (from second keyframe onward)
    let second_kf_pts = av1_idx.gops[1].keyframe_pts_ns;
    let slice_start = second_kf_pts + (3 * av1_dur_ns) as i64;
    let slice_end = av1_idx.gops.last().unwrap().end_pts_ns;
    let av1_clip = av1_idx
        .mux_slice_to_fmp4(&av1_bytes, slice_start, slice_end)
        .unwrap();
    let av1_val = parse_and_validate_mp4_boxes(&av1_clip.bytes).unwrap();
    assert!(av1_val.samples[0].is_sync_keyframe);
    verify_fmp4_with_ffprobe_and_ffmpeg(
        &av1_clip.bytes,
        "av1",
        320,
        180,
        av1_val.samples.len(),
        "real_av1",
    );
}

// ============================================================================
// Test 4: 8-Camera Vehicle Rig Synchronized Clip Slicing (10s = 300f × 8 = 2,400 frames)
// ============================================================================

#[test]
fn test_8_camera_vehicle_rig_synchronized_10s_clip_slicing() {
    let cameras: [(&str, u32, u32, u8, i64); 8] = [
        ("front_wide", 1920, 1080, 100, 0),
        ("front_narrow", 1920, 1080, 100, 4_000_000),
        ("left_repeater", 1280, 960, 66, 8_000_000),
        ("right_repeater", 1280, 960, 66, 11_000_000),
        ("left_pillar", 1280, 960, 66, 15_000_000),
        ("right_pillar", 1280, 960, 66, 19_000_000),
        ("rear", 1280, 960, 66, 22_000_000),
        ("cabin", 1280, 960, 66, 27_000_000),
    ];

    let gop_count = 10usize; // 10 seconds
    let frames_per_gop = 30usize; // 30 fps -> 300 frames per camera -> 2,400 frames total
    let frame_dur_ns = 33_333_333u64;
    let base_epoch_ns = 1_735_000_000_000_000_000i64;

    let mut rig = MultiCamRigIndex::new();
    let mut owned_streams: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    for (idx, &(name, w, h, profile, skew_ns)) in cameras.iter().enumerate() {
        let raw = build_h264_multi_gop_stream(w, h, profile, gop_count, frames_per_gop, idx as u8);
        let timestamps: Vec<i64> = (0..(gop_count * frames_per_gop))
            .map(|f| base_epoch_ns + skew_ns + (f as i64) * (frame_dur_ns as i64))
            .collect();
        let cam_index = VideoGopIndex::index_elementary_stream(
            (idx + 1) as u32,
            name,
            VideoCodec::H264,
            &raw,
            &timestamps,
            frame_dur_ns,
        )
        .unwrap();
        assert_eq!(cam_index.metadata.width, w);
        assert_eq!(cam_index.metadata.height, h);
        assert_eq!(cam_index.total_frames(), 300);
        assert_eq!(cam_index.gops.len(), 10);

        rig.add_camera(cam_index).unwrap();
        owned_streams.insert(name.to_string(), raw);
    }

    assert_eq!(rig.camera_count(), 8);

    let stream_refs: BTreeMap<String, &[u8]> = owned_streams
        .iter()
        .map(|(k, v)| (k.clone(), v.as_slice()))
        .collect();

    // Incident window: [3.4s, 6.2s] relative to base_epoch_ns
    let incident_start = base_epoch_ns + 3_400_000_000;
    let incident_end = base_epoch_ns + 6_200_000_000;

    let t0 = Instant::now();
    let bundle = rig
        .slice_all_fmp4(&stream_refs, incident_start, incident_end)
        .unwrap();
    let slice_elapsed = t0.elapsed();
    eprintln!(
        "[8-cam rig] sliced 8 cameras (2,400 indexed frames) to fMP4 in {:?} (max_skew={}ms)",
        slice_elapsed,
        bundle.alignment.max_keyframe_skew_ns / 1_000_000
    );

    assert_eq!(bundle.clips.len(), 8);
    assert!(
        bundle.alignment.max_keyframe_skew_ns <= 30_000_000,
        "expected <= 30ms inter-camera keyframe skew, got {} ns",
        bundle.alignment.max_keyframe_skew_ns
    );
    assert!(
        slice_elapsed.as_millis() < 250,
        "8-camera zero-transcode fMP4 slicing took unexpectedly long: {slice_elapsed:?}"
    );

    for (name, clip) in &bundle.clips {
        assert!(
            clip.actual_start_pts_ns <= incident_start,
            "camera {name} clip started AFTER incident_start"
        );
        assert!(
            clip.actual_end_pts_ns >= incident_end,
            "camera {name} clip ended BEFORE incident_end"
        );
        assert_eq!(clip.first_gop_id, 3, "camera {name} should back up to GOP 3");
        assert_eq!(clip.last_gop_id, 6, "camera {name} should reach GOP 6");
        let val = parse_and_validate_mp4_boxes(&clip.bytes).unwrap();
        assert!(
            val.samples[0].is_sync_keyframe,
            "camera {name} clip MUST begin on an IDR keyframe"
        );
        assert_eq!(val.samples.len(), clip.frame_count);
        assert!(clip.keyframe_count == 4); // GOPs 3, 4, 5, 6
    }

    // Also verify raw Annex-B synchronized slicing starts with SPS+PPS+IDR on every camera
    let annex_bundle = rig
        .slice_all_annex_b(&stream_refs, incident_start, incident_end)
        .unwrap();
    assert_eq!(annex_bundle.clips.len(), 8);
    for (name, clip) in &annex_bundle.clips {
        let nals = parse_annex_b_nals(&clip.bytes);
        assert!(
            nals.len() >= 3,
            "camera {name} annex-b clip too few NALs"
        );
        assert_eq!(H264NalType::from_byte(nals[0].payload[0]), H264NalType::Sps);
        assert_eq!(H264NalType::from_byte(nals[1].payload[0]), H264NalType::Pps);
        assert_eq!(H264NalType::from_byte(nals[2].payload[0]), H264NalType::IdrSlice);
    }

    // MCRG01 multi-camera rig binary roundtrip
    let rig_bin = rig.encode_bin().unwrap();
    let rig_decoded = MultiCamRigIndex::decode_bin(&rig_bin).unwrap();
    assert_eq!(rig_decoded, rig);
}

// ============================================================================
// Test 5: 4D Spatio-Temporal Index (50,000 Ego-Pose + 3D Detection Records)
// ============================================================================

/// Fast deterministic SplitMix64 PRNG (zero external crates).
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

#[test]
fn test_spatial_4d_50k_fleet_records_haversine_pruning_iou_and_persistence() {
    // 1. Known WGS-84 city distances (< 0.2% accuracy)
    let sf = (37.7749, -122.4194);
    let palo_alto = (37.4419, -122.1430);
    let austin = (30.2672, -97.7431);

    let d_sf_pa = st_distance_meters(sf.0, sf.1, palo_alto.0, palo_alto.1).unwrap();
    let d_sf_aus = st_distance_meters(sf.0, sf.1, austin.0, austin.1).unwrap();
    let d_pa_aus = st_distance_meters(palo_alto.0, palo_alto.1, austin.0, austin.1).unwrap();
    let d_eq_1deg = st_distance_meters(0.0, 0.0, 0.0, 1.0).unwrap();

    // Reference great-circle distances (IUGG mean Earth radius 6,371,008.8 m):
    // SF-PA: ~44,368 m; SF-Austin: ~2,414,500 m; PA-Austin: ~2,377,500 m; 1° eq: ~111,195 m
    assert!((d_sf_pa - 44_368.0).abs() / 44_368.0 < 0.002, "d_sf_pa={d_sf_pa}");
    assert!((d_sf_aus - 2_414_500.0).abs() / 2_414_500.0 < 0.002, "d_sf_aus={d_sf_aus}");
    assert!((d_pa_aus - 2_377_500.0).abs() / 2_377_500.0 < 0.002, "d_pa_aus={d_pa_aus}");
    assert!((d_eq_1deg - 111_195.0).abs() / 111_195.0 < 0.001, "d_eq_1deg={d_eq_1deg}");
    assert_eq!(st_distance_meters(sf.0, sf.1, sf.0, sf.1).unwrap(), 0.0);
    assert!(st_dwithin_meters(sf.0, sf.1, palo_alto.0, palo_alto.1, 45_000.0).unwrap());
    assert!(!st_dwithin_meters(sf.0, sf.1, palo_alto.0, palo_alto.1, 44_000.0).unwrap());

    // ECEF checks
    let eq = wgs84_to_ecef(0.0, 0.0, 0.0).unwrap();
    assert!((eq[0] - 6_378_137.0).abs() < 1e-6 && eq[1].abs() < 1e-6 && eq[2].abs() < 1e-6);
    let np = wgs84_to_ecef(90.0, 0.0, 0.0).unwrap();
    assert!(np[0].abs() < 1e-6 && np[1].abs() < 1e-6 && (np[2] - 6_356_752.314245).abs() < 1e-3);
    let (rlat, rlon, ralt) = ecef_to_wgs84(
        wgs84_to_ecef(austin.0, austin.1, 165.4).unwrap()[0],
        wgs84_to_ecef(austin.0, austin.1, 165.4).unwrap()[1],
        wgs84_to_ecef(austin.0, austin.1, 165.4).unwrap()[2],
    )
    .unwrap();
    assert!((rlat - austin.0).abs() < 1e-9);
    assert!((rlon - austin.1).abs() < 1e-9);
    assert!((ralt - 165.4).abs() < 1e-4);

    // 2. NaN / Inf / out-of-range validation
    assert!(st_distance_meters(f64::NAN, -122.0, 37.0, -122.0).is_err());
    assert!(st_distance_meters(f64::INFINITY, -122.0, 37.0, -122.0).is_err());
    assert!(st_distance_meters(90.001, 0.0, 0.0, 0.0).is_err());
    assert!(st_distance_meters(-90.001, 0.0, 0.0, 0.0).is_err());
    assert!(st_distance_meters(0.0, 180.001, 0.0, 0.0).is_err());
    assert!(st_dwithin_meters(37.0, -122.0, 37.0, -122.0, -0.1).is_err());
    assert!(st_dwithin_meters(37.0, -122.0, 37.0, -122.0, f64::NAN).is_err());
    assert!(BBox3D::new([2.0, 0.0, 0.0], [1.0, 1.0, 1.0]).is_err());
    assert!(BBox3D::new([f64::NAN, 0.0, 0.0], [1.0, 1.0, 1.0]).is_err());

    // 3. Exact 3D AABB & OrientedBBox3D IoU checks
    let box_a = BBox3D::new([0.0, 0.0, 0.0], [4.0, 2.0, 1.5]).unwrap(); // vol = 12
    let box_b = BBox3D::new([2.0, 0.0, 0.0], [6.0, 2.0, 1.5]).unwrap(); // vol = 12, overlap = 6
    assert!((st_iou_3d(&box_a, &box_a).unwrap() - 1.0).abs() < 1e-12);
    assert!((st_iou_3d(&box_a, &box_b).unwrap() - (6.0 / 18.0)).abs() < 1e-12);
    let box_far = BBox3D::new([10.0, 0.0, 0.0], [14.0, 2.0, 1.5]).unwrap();
    assert_eq!(st_iou_3d(&box_a, &box_far).unwrap(), 0.0);
    assert!(!st_bbox_intersects(&box_a, &box_far).unwrap());
    assert!(st_within_bbox(2.0, 1.0, 0.75, &box_a).unwrap());
    assert!(!st_within_bbox(4.1, 1.0, 0.75, &box_a).unwrap());

    let obb_a = OrientedBBox3D::new([10.0, 5.0, 0.75], [4.5, 1.9, 1.5], 0.0).unwrap();
    let obb_b = OrientedBBox3D::new([10.0, 5.0, 0.75], [4.5, 1.9, 1.5], 0.0).unwrap();
    assert!((obb_a.iou_3d(&obb_b).unwrap() - 1.0).abs() < 1e-12);
    assert!(obb_a.contains_point([11.0, 5.5, 1.0]).unwrap());
    assert!(!obb_a.contains_point([13.0, 5.5, 1.0]).unwrap());

    // 4. 4D Morton key roundtrip spot-check
    let code = encode_morton_4d(10_533, 45_678, 3_210, 54_321);
    assert_eq!(decode_morton_4d(code), (10_533, 45_678, 3_210, 54_321));

    // 5. Generate 50,000 fleet ego-pose + 3D detection records across SF, Palo Alto & Austin over 24h
    let mut rng = SplitMix64(0x5EED_CAFE_F5D0_2026);
    let day_start_ns: i64 = 1_735_000_000_000_000_000;
    let day_span_ns: i64 = 86_400_000_000_000; // 24 hours
    let hubs = [
        (sf.0, sf.1, 30.0),
        (palo_alto.0, palo_alto.1, 15.0),
        (austin.0, austin.1, 150.0),
    ];

    let mut raw_entries = Vec::with_capacity(50_000);
    for id in 0..50_000u64 {
        let (hub_lat, hub_lon, hub_alt) = hubs[(id as usize) % hubs.len()];
        // Spread ±0.12° (~±13 km) around each city center
        let lat = hub_lat + (rng.next_f64_unit() - 0.5) * 0.24;
        let lon = hub_lon + (rng.next_f64_unit() - 0.5) * 0.24;
        let alt = hub_alt + (rng.next_f64_unit() - 0.5) * 40.0;
        let ts = day_start_ns + (rng.next_f64_unit() * (day_span_ns as f64)) as i64;
        let det_bbox = if id % 5 == 0 {
            Some(
                BBox3D::new(
                    [lon - 0.00005, lat - 0.00005, alt - 1.0],
                    [lon + 0.00005, lat + 0.00005, alt + 2.0],
                )
                .unwrap(),
            )
        } else {
            None
        };
        let mut entry = Spatial4DEntry::geospatial(id, lat, lon, alt, ts, det_bbox).unwrap();
        entry.class_id = (id % 4) as u16;
        raw_entries.push(entry);
    }

    let idx = Spatial4DIndex::build_auto_fit(raw_entries.clone(), true).unwrap();
    assert_eq!(idx.len(), 50_000);

    // Query A: 2 km radius around Palo Alto center during a 1-hour slice
    let q_t0 = day_start_ns + 10 * 3_600_000_000_000;
    let q_t1 = q_t0 + 3_600_000_000_000;
    let res_pa = idx
        .query_radius_time(palo_alto.0, palo_alto.1, 2_000.0, q_t0, q_t1)
        .unwrap();

    let mut brute_pa: Vec<u64> = raw_entries
        .iter()
        .filter(|e| {
            e.timestamp_ns >= q_t0
                && e.timestamp_ns <= q_t1
                && st_distance_meters(palo_alto.0, palo_alto.1, e.lat(), e.lon()).unwrap() <= 2_000.0
        })
        .map(|e| e.record_id)
        .collect();
    brute_pa.sort_unstable();

    let mut actual_pa: Vec<u64> = res_pa.hits.iter().map(|e| e.record_id).collect();
    actual_pa.sort_unstable();

    assert_eq!(actual_pa, brute_pa, "Palo Alto query MUST have 100% recall & precision");
    assert!(
        !actual_pa.is_empty(),
        "expected non-empty hits in Palo Alto 2km x 1h window"
    );
    assert!(
        res_pa.prune_ratio() > 0.95,
        "expected >95% pruning on 50k records, got {:.2}% (scanned {}/{}, jumps={})",
        res_pa.prune_ratio() * 100.0,
        res_pa.scanned_entries,
        res_pa.total_entries,
        res_pa.bigmin_jumps
    );
    eprintln!(
        "[4D index] Palo Alto 2km x 1h over 50k records: hits={}, scanned={}/{}, pruned={:.2}%, bigmin_jumps={}",
        res_pa.hits.len(),
        res_pa.scanned_entries,
        res_pa.total_entries,
        res_pa.prune_ratio() * 100.0,
        res_pa.bigmin_jumps
    );

    // Query B: 1.5 km radius around Austin during a 30-min slice
    let q_aus0 = day_start_ns + 18 * 3_600_000_000_000;
    let q_aus1 = q_aus0 + 1_800_000_000_000;
    let res_aus = idx
        .query_radius_time(austin.0, austin.1, 1_500.0, q_aus0, q_aus1)
        .unwrap();
    let mut brute_aus: Vec<u64> = raw_entries
        .iter()
        .filter(|e| {
            e.timestamp_ns >= q_aus0
                && e.timestamp_ns <= q_aus1
                && st_distance_meters(austin.0, austin.1, e.lat(), e.lon()).unwrap() <= 1_500.0
        })
        .map(|e| e.record_id)
        .collect();
    brute_aus.sort_unstable();
    let mut actual_aus: Vec<u64> = res_aus.hits.iter().map(|e| e.record_id).collect();
    actual_aus.sort_unstable();
    assert_eq!(actual_aus, brute_aus, "Austin query MUST have 100% recall & precision");
    assert!(
        res_aus.prune_ratio() > 0.95,
        "expected >95% pruning on Austin query, got {:.2}%",
        res_aus.prune_ratio() * 100.0
    );

    // Query C: 4D Cartesian bounding-box query on 3D LiDAR perception detections
    let mut cart_entries = Vec::with_capacity(5_000);
    for id in 0..5_000u64 {
        let x = (rng.next_f64_unit() - 0.5) * 200.0;
        let y = (rng.next_f64_unit() - 0.5) * 200.0;
        let z = rng.next_f64_unit() * 5.0;
        let ts = (id as i64) * 10_000_000; // 10ms steps -> 50s
        let b = BBox3D::new([x - 2.0, y - 1.0, z - 0.75], [x + 2.0, y + 1.0, z + 0.75]).unwrap();
        cart_entries.push(Spatial4DEntry::cartesian(id, x, y, z, ts, Some(b)).unwrap());
    }
    let cart_idx = Spatial4DIndex::build_auto_fit(cart_entries.clone(), false).unwrap();
    let ego_roi = BBox3D::new([-10.0, -10.0, 0.0], [10.0, 10.0, 3.0]).unwrap();
    let roi_res = cart_idx
        .query_bbox_intersects_4d(&ego_roi, 10_000_000_000, 15_000_000_000)
        .unwrap();
    let mut brute_roi: Vec<u64> = cart_entries
        .iter()
        .filter(|e| {
            e.timestamp_ns >= 10_000_000_000
                && e.timestamp_ns <= 15_000_000_000
                && e.bbox.unwrap().intersects_unchecked(&ego_roi)
        })
        .map(|e| e.record_id)
        .collect();
    brute_roi.sort_unstable();
    let mut actual_roi: Vec<u64> = roi_res.hits.iter().map(|e| e.record_id).collect();
    actual_roi.sort_unstable();
    assert_eq!(actual_roi, brute_roi, "4D bbox_intersects MUST have 100% recall");
    assert!(roi_res.prune_ratio() > 0.90);

    // 6. S4DX01 binary serialization roundtrip on all 50,000 fleet records!
    let bin = idx.encode_bin().unwrap();
    let reloaded = Spatial4DIndex::decode_bin(&bin).unwrap();
    assert_eq!(reloaded.len(), 50_000);
    let res_reloaded = reloaded
        .query_radius_time(palo_alto.0, palo_alto.1, 2_000.0, q_t0, q_t1)
        .unwrap();
    let mut reloaded_ids: Vec<u64> = res_reloaded.hits.iter().map(|e| e.record_id).collect();
    reloaded_ids.sort_unstable();
    assert_eq!(reloaded_ids, brute_pa);

    // CRC32C tamper check
    let mut bad = bin.clone();
    let mid = bad.len() / 2;
    bad[mid] ^= 0x80;
    assert!(Spatial4DIndex::decode_bin(&bad).is_err());
}
