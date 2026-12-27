//! Hardening Regression Suite for TrajectDB v1.10.0:
//! - Video GOP & ISO-BMFF `fMP4` (`[V1]`..`[V8]`)
//! - 4D Spatio-Temporal Morton Index & 3D Geometry (`[S1]`..`[S5]`)
//! - Distributed RLVR, PER SumTree, GRPO Arrow/TDBDL1/TDBCUR01 (`[D1]`..`[D7]`)
//! - Python Training Connectors (`[P1]`..`[P6]` + `[D7]` Python)

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use arrow_array::array::{Float32Array, UInt64Array};
use arrow_array::builder::BinaryBuilder;
use arrow_array::RecordBatch;
use arrow_schema::{DataType, Field, Schema};

use trajectdb::codec::video_gop::{
    BitReader, FrameIndexEntry, GopEntry, MAX_MP4_BOXES, MAX_VGOP_TOTAL_FRAMES, VideoCodec,
    VideoGopIndex, VideoTrackMetadata, convert_frame_to_isobmff_sample, escape_rbsp,
    mux_frames_to_fmp4, parse_and_validate_mp4_boxes, parse_av1_obus, parse_avcc_nals,
    parse_h264_sps, read_av1_leb128, write_av1_leb128,
};
use trajectdb::crypto::crc32c::{crc32c, crc32c_append};
use trajectdb::error::DbError;
use trajectdb::storage::dlpack_feeder::{
    AlignedTensorBuffer, DLDataType, DistributedStreamCursor, FeederConfig, GrpoRolloutRecord,
    GrpoSamplerConfig, GrpoStreamSampler, MAX_PER_SAMPLE_BATCH, NamedTensorRef, PackedRlvrBatch,
    PerSumTree, PerSumTreeConfig, RlvrRollout, SLOT_KIND_NAMED_BUNDLE, ShmRingConfig,
    ShmTensorConsumer, ShmTensorProducer, SplitMix64, TDBDL1_FLAG_CRC32C, TDBDL1_HEADER_SIZE,
    TrainingFeeder, VlaRoboticsFrame, decode_dlpack_stream_frame,
    decode_dlpack_stream_frame_aligned, encode_dlpack_stream_frame, pack_grpo_batch_to_arrow,
    unpack_grpo_batch_from_arrow,
};
use trajectdb::storage::spatial_4d::{
    BBox3D, MAX_S4DX_ENTRIES, OrientedBBox3D, S4DX_MAGIC, S4DX_VERSION, Spatial4DDomain,
    Spatial4DEntry, Spatial4DIndex, ecef_to_wgs84, st_distance_meters, st_iou_3d,
};

// ============================================================================
// Shared Helpers
// ============================================================================

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_tmp_path(prefix: &str, ext: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "tdb_v110_media_{prefix}_{}_{n}.{ext}",
        std::process::id()
    ))
}

struct TempPathGuard(PathBuf);
impl Drop for TempPathGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

struct BitWriter {
    buf: Vec<u8>,
    cur_byte: u8,
    bit_count: u8,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            cur_byte: 0,
            bit_count: 0,
        }
    }
    fn write_bit(&mut self, bit: u8) {
        self.cur_byte = (self.cur_byte << 1) | (bit & 1);
        self.bit_count += 1;
        if self.bit_count == 8 {
            self.buf.push(self.cur_byte);
            self.cur_byte = 0;
            self.bit_count = 0;
        }
    }
    fn write_bits(&mut self, val: u32, n: u8) {
        for shift in (0..n).rev() {
            self.write_bit(((val >> shift) & 1) as u8);
        }
    }
    fn write_ue(&mut self, val: u32) {
        let code_num = (val as u64) + 1;
        let bits = 64 - code_num.leading_zeros();
        let leading_zeros = bits - 1;
        for _ in 0..leading_zeros {
            self.write_bit(0);
        }
        self.write_bits(code_num as u32, bits as u8);
    }
    fn write_se(&mut self, val: i32) {
        let code_num: u64 = if val == 0 {
            0
        } else if val > 0 {
            (val as u64) * 2 - 1
        } else {
            (-(val as i64) as u64) * 2
        };
        let plus1 = code_num + 1;
        let bits = 64 - plus1.leading_zeros();
        let leading_zeros = bits - 1;
        for _ in 0..leading_zeros {
            self.write_bit(0);
        }
        for shift in (0..bits).rev() {
            self.write_bit(((plus1 >> shift) & 1) as u8);
        }
    }
    fn finish_rbsp(mut self) -> Vec<u8> {
        self.write_bit(1);
        while self.bit_count != 0 {
            self.write_bit(0);
        }
        self.buf
    }
    fn finish_zero_padded(mut self) -> Vec<u8> {
        while self.bit_count != 0 {
            self.write_bit(0);
        }
        self.buf
    }
}

fn build_valid_h264_sps_1080p() -> Vec<u8> {
    let mut bw = BitWriter::new();
    bw.write_bits(100, 8);
    bw.write_bits(0x00, 8);
    bw.write_bits(40, 8);
    bw.write_ue(0);
    bw.write_ue(1);
    bw.write_ue(0);
    bw.write_ue(0);
    bw.write_bit(0);
    bw.write_bit(0);
    bw.write_ue(0);
    bw.write_ue(0);
    bw.write_ue(0);
    bw.write_ue(2);
    bw.write_bit(0);
    bw.write_ue(119);
    bw.write_ue(67);
    bw.write_bit(1);
    bw.write_bit(1);
    bw.write_bit(1);
    bw.write_ue(0);
    bw.write_ue(0);
    bw.write_ue(0);
    bw.write_ue(4);
    let mut nal = vec![0x67];
    nal.extend_from_slice(&escape_rbsp(&bw.finish_rbsp()));
    nal
}

fn build_minimal_valid_fmp4() -> Vec<u8> {
    let sps = build_valid_h264_sps_1080p();
    let pps = vec![0x68, 0xEE, 0x3C, 0x80];
    let mut stream = Vec::new();
    stream.extend_from_slice(&[0, 0, 0, 1]);
    stream.extend_from_slice(&sps);
    stream.extend_from_slice(&[0, 0, 0, 1]);
    stream.extend_from_slice(&pps);
    stream.extend_from_slice(&[0, 0, 0, 1, 0x65, 0x88, 0x84, 0x21, 0xAA, 0xBB]);
    let idx = VideoGopIndex::index_elementary_stream(
        1,
        "cam0",
        VideoCodec::H264,
        &stream,
        &[0],
        33_333_333,
    )
    .unwrap();
    idx.mux_slice_to_fmp4(&stream, 0, 33_333_333).unwrap().bytes
}

fn make_box(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let total = (8 + payload.len()) as u32;
    let mut out = Vec::with_capacity(total as usize);
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(fourcc);
    out.extend_from_slice(payload);
    out
}

fn make_largesize_box(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let total = (16 + payload.len()) as u64;
    let mut out = Vec::with_capacity(total as usize);
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(fourcc);
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn make_grpo_rollout(
    rollout_id: u64,
    group_id: u64,
    tenant_id: &str,
    policy_version: u64,
    reward: f32,
) -> GrpoRolloutRecord {
    GrpoRolloutRecord {
        rollout_id,
        rollout_group_id: group_id,
        tenant_id: tenant_id.to_string(),
        generation_id: String::new(),
        policy_version,
        token_ids: vec![101, rollout_id as i64, 202, 303],
        attention_mask: vec![1, 1, 1, 1],
        reward,
    }
}

fn compute_tdbdl_crc(frame: &[u8]) -> u32 {
    let mut crc = crc32c(&frame[0..40]);
    crc = crc32c_append(crc, &[0u8; 4]);
    crc32c_append(crc, &frame[44..])
}

// ============================================================================
// [V1]..[V8]: Video GOP & ISO-BMFF fMP4 Hardening Tests
// ============================================================================

#[test]
fn test_v1_mp4_largesize_overflow_and_max_boxes_dos() {
    // 1. 64-bit largesize overflow: pos=16 + box_size=(u64::MAX - 8) wraps usize without checked_add!
    let mut overflow_mp4 = make_box(b"ftyp", b"isom\x00\x00\x02\x00");
    assert_eq!(overflow_mp4.len(), 16);
    overflow_mp4.extend_from_slice(&1u32.to_be_bytes()); // raw_size = 1 (64-bit largesize)
    overflow_mp4.extend_from_slice(b"free");
    overflow_mp4.extend_from_slice(&(u64::MAX - 8).to_be_bytes());
    let err = parse_and_validate_mp4_boxes(&overflow_mp4).unwrap_err();
    assert!(matches!(err, DbError::Corruption(_)), "unexpected err: {err:?}");

    // 2. Box-count resource-limit bomb: > MAX_MP4_BOXES tiny 8-byte boxes inside moov -> rejected cleanly!
    let mut bomb = make_box(b"ftyp", b"isom\x00\x00\x02\x00");
    let mut inner = Vec::with_capacity((MAX_MP4_BOXES + 16) * 8);
    for _ in 0..(MAX_MP4_BOXES + 16) {
        inner.extend_from_slice(&8u32.to_be_bytes());
        inner.extend_from_slice(b"free");
    }
    bomb.extend_from_slice(&make_box(b"moov", &inner));
    let err_dos = parse_and_validate_mp4_boxes(&bomb).unwrap_err();
    assert!(
        matches!(err_dos, DbError::PayloadTooLarge(_)),
        "expected PayloadTooLarge for >MAX_MP4_BOXES, got {err_dos:?}"
    );
}

#[test]
fn test_v2_trun_oom_bomb_and_missing_sample_size() {
    let valid = build_minimal_valid_fmp4();
    let report = parse_and_validate_mp4_boxes(&valid).unwrap();
    let moof = report.top_level_boxes.iter().find(|b| &b.fourcc == b"moof").unwrap();
    let traf = moof.children.iter().find(|b| &b.fourcc == b"traf").unwrap();
    let trun = traf.children.iter().find(|b| &b.fourcc == b"trun").unwrap();
    let trun_p = trun.offset + trun.header_size;

    // 1. Huge sample_count > MAX_VGOP_TOTAL_FRAMES (oversized allocation payload if allocated before bounds check!)
    let mut oom_bomb = valid.clone();
    oom_bomb[trun_p + 4..trun_p + 8].copy_from_slice(&((MAX_VGOP_TOTAL_FRAMES as u32) + 5).to_be_bytes());
    let err1 = parse_and_validate_mp4_boxes(&oom_bomb).unwrap_err();
    assert!(matches!(err1, DbError::PayloadTooLarge(_)), "got {err1:?}");

    // 2. Sample count within MAX_VGOP_TOTAL_FRAMES (e.g. 500_000) but exceeding trun box length
    let mut trunc_bomb = valid.clone();
    trunc_bomb[trun_p + 4..trun_p + 8].copy_from_slice(&500_000u32.to_be_bytes());
    let err2 = parse_and_validate_mp4_boxes(&trunc_bomb).unwrap_err();
    assert!(matches!(err2, DbError::Corruption(_)), "got {err2:?}");

    // 3. Missing sample_size flag (0x000200 cleared) even with sample_count == 0
    let mut no_size = valid.clone();
    let flags_b2 = no_size[trun_p + 2] & !0x02;
    no_size[trun_p + 2] = flags_b2;
    no_size[trun_p + 4..trun_p + 8].copy_from_slice(&0u32.to_be_bytes());
    let err3 = parse_and_validate_mp4_boxes(&no_size).unwrap_err();
    assert!(matches!(err3, DbError::Corruption(_)), "got {err3:?}");
}

#[test]
fn test_v3_largesize_headers_tfhd_bounds_and_first_sample_flags_bounds() {
    let valid = build_minimal_valid_fmp4();
    let report = parse_and_validate_mp4_boxes(&valid).unwrap();

    // 1. Rewrite ftyp, mdat, and inner boxes with 16-byte 64-bit largesize headers!
    let ftyp = report.top_level_boxes.iter().find(|b| &b.fourcc == b"ftyp").unwrap();
    let moov = report.top_level_boxes.iter().find(|b| &b.fourcc == b"moov").unwrap();
    let moof = report.top_level_boxes.iter().find(|b| &b.fourcc == b"moof").unwrap();
    let mdat = report.top_level_boxes.iter().find(|b| &b.fourcc == b"mdat").unwrap();
    assert_eq!(ftyp.header_size, 8);
    assert_eq!(mdat.header_size, 8);

    let ftyp_lg = make_largesize_box(b"ftyp", &valid[ftyp.offset + 8..ftyp.offset + ftyp.size]);
    let mdat_lg = make_largesize_box(b"mdat", &valid[mdat.offset + 8..mdat.offset + mdat.size]);

    // Rebuild moof with 16-byte largesize tfhd and trun, and updated data_offset pointing past moof + 16 (mdat largesize hdr)!
    let mfhd = moof.children.iter().find(|b| &b.fourcc == b"mfhd").unwrap();
    let traf = moof.children.iter().find(|b| &b.fourcc == b"traf").unwrap();
    let tfhd = traf.children.iter().find(|b| &b.fourcc == b"tfhd").unwrap();
    let tfdt = traf.children.iter().find(|b| &b.fourcc == b"tfdt").unwrap();
    let trun = traf.children.iter().find(|b| &b.fourcc == b"trun").unwrap();

    let mfhd_raw = &valid[mfhd.offset..mfhd.offset + mfhd.size];
    let tfhd_lg = make_largesize_box(b"tfhd", &valid[tfhd.offset + 8..tfhd.offset + tfhd.size]);
    let tfdt_raw = &valid[tfdt.offset..tfdt.offset + tfdt.size];
    let mut trun_payload = valid[trun.offset + 8..trun.offset + trun.size].to_vec();

    // Compute exact new moof size first
    let dummy_trun_lg = make_largesize_box(b"trun", &trun_payload);
    let mut traf_body = Vec::new();
    traf_body.extend_from_slice(&tfhd_lg);
    traf_body.extend_from_slice(tfdt_raw);
    traf_body.extend_from_slice(&dummy_trun_lg);
    let traf_box = make_box(b"traf", &traf_body);
    let mut moof_body = Vec::new();
    moof_body.extend_from_slice(mfhd_raw);
    moof_body.extend_from_slice(&traf_box);
    let moof_size = 8 + moof_body.len();
    // data_offset from moof start to mdat payload (past mdat's 16-byte largesize header!)
    let new_data_offset = (moof_size + 16) as i32;
    trun_payload[8..12].copy_from_slice(&new_data_offset.to_be_bytes());
    let trun_lg = make_largesize_box(b"trun", &trun_payload);

    let mut traf_body2 = Vec::new();
    traf_body2.extend_from_slice(&tfhd_lg);
    traf_body2.extend_from_slice(tfdt_raw);
    traf_body2.extend_from_slice(&trun_lg);
    let traf_box2 = make_box(b"traf", &traf_body2);
    let mut moof_body2 = Vec::new();
    moof_body2.extend_from_slice(mfhd_raw);
    moof_body2.extend_from_slice(&traf_box2);
    let moof_box2 = make_box(b"moof", &moof_body2);

    let mut largesize_mp4 = Vec::new();
    largesize_mp4.extend_from_slice(&ftyp_lg);
    largesize_mp4.extend_from_slice(&valid[moov.offset..moov.offset + moov.size]);
    largesize_mp4.extend_from_slice(&moof_box2);
    largesize_mp4.extend_from_slice(&mdat_lg);

    let lg_report = parse_and_validate_mp4_boxes(&largesize_mp4).unwrap();
    assert_eq!(lg_report.top_level_boxes[0].header_size, 16);
    assert_eq!(lg_report.top_level_boxes[3].header_size, 16);
    assert_eq!(lg_report.samples.len(), report.samples.len());
    assert_eq!(lg_report.samples[0].payload, report.samples[0].payload);

    // 2. Truncated tfhd (size == 8, payload == 0 < 8) -> clean Corruption error, zero panic!
    let mut bad_traf_body = Vec::new();
    bad_traf_body.extend_from_slice(&make_box(b"tfhd", &[])); // empty tfhd payload!
    bad_traf_body.extend_from_slice(tfdt_raw);
    bad_traf_body.extend_from_slice(&valid[trun.offset..trun.offset + trun.size]);
    let mut bad_moof_body = Vec::new();
    bad_moof_body.extend_from_slice(mfhd_raw);
    bad_moof_body.extend_from_slice(&make_box(b"traf", &bad_traf_body));
    let mut bad_tfhd_mp4 = Vec::new();
    bad_tfhd_mp4.extend_from_slice(&valid[ftyp.offset..ftyp.offset + ftyp.size]);
    bad_tfhd_mp4.extend_from_slice(&valid[moov.offset..moov.offset + moov.size]);
    bad_tfhd_mp4.extend_from_slice(&make_box(b"moof", &bad_moof_body));
    bad_tfhd_mp4.extend_from_slice(&valid[mdat.offset..mdat.offset + mdat.size]);
    assert!(matches!(
        parse_and_validate_mp4_boxes(&bad_tfhd_mp4),
        Err(DbError::Corruption(_))
    ));

    // 3. Truncated trun with first_sample_flags (0x000004) set and no bytes left after data_offset!
    let mut trunc_trun_payload = Vec::new();
    trunc_trun_payload.extend_from_slice(&[0x00, 0x00, 0x02, 0x05]); // flags: has_size | first_sample_flags | data_offset
    trunc_trun_payload.extend_from_slice(&0u32.to_be_bytes()); // sample_count = 0
    trunc_trun_payload.extend_from_slice(&0i32.to_be_bytes()); // data_offset (EOF right before first_sample_flags!)
    let mut bad_traf2 = Vec::new();
    bad_traf2.extend_from_slice(&valid[tfhd.offset..tfhd.offset + tfhd.size]);
    bad_traf2.extend_from_slice(tfdt_raw);
    bad_traf2.extend_from_slice(&make_box(b"trun", &trunc_trun_payload));
    let mut bad_moof2 = Vec::new();
    bad_moof2.extend_from_slice(mfhd_raw);
    bad_moof2.extend_from_slice(&make_box(b"traf", &bad_traf2));
    let mut bad_fsf_mp4 = Vec::new();
    bad_fsf_mp4.extend_from_slice(&valid[ftyp.offset..ftyp.offset + ftyp.size]);
    bad_fsf_mp4.extend_from_slice(&valid[moov.offset..moov.offset + moov.size]);
    bad_fsf_mp4.extend_from_slice(&make_box(b"moof", &bad_moof2));
    bad_fsf_mp4.extend_from_slice(&valid[mdat.offset..mdat.offset + mdat.size]);
    assert!(matches!(
        parse_and_validate_mp4_boxes(&bad_fsf_mp4),
        Err(DbError::Corruption(_))
    ));
}

#[test]
fn test_v4_h264_scaling_list_delta_scale_bounds() {
    let build_sps_with_delta = |delta_scale: i32| -> Vec<u8> {
        let mut bw = BitWriter::new();
        bw.write_bits(100, 8); // High profile
        bw.write_bits(0x00, 8);
        bw.write_bits(40, 8);
        bw.write_ue(0); // sps_id
        bw.write_ue(1); // chroma_format_idc = 4:2:0
        bw.write_ue(0); // bit_depth_luma_minus8
        bw.write_ue(0); // bit_depth_chroma_minus8
        bw.write_bit(0); // qpprime_y_zero_transform_bypass_flag
        bw.write_bit(1); // seq_scaling_matrix_present_flag = 1
        bw.write_bit(1); // list 0 present
        bw.write_se(delta_scale);
        // Per ISO/IEC 14496-10 §7.3.2.1.1.1, when last_scale(8) + delta_scale == 0 (delta_scale == -8),
        // next_scale becomes 0 and no further delta_scale values are coded for this scaling list.
        if (8i64 + delta_scale as i64).rem_euclid(256) != 0 {
            for _ in 1..16 {
                bw.write_se(0);
            }
        }
        for _ in 1..8 {
            bw.write_bit(0); // remaining 7 lists absent
        }
        bw.write_ue(0);
        bw.write_ue(0);
        bw.write_ue(0);
        bw.write_ue(2);
        bw.write_bit(0);
        bw.write_ue(79); // 1280
        bw.write_ue(44); // 720
        bw.write_bit(1);
        bw.write_bit(1);
        bw.write_bit(0);
        let mut nal = vec![0x67];
        nal.extend_from_slice(&escape_rbsp(&bw.finish_rbsp()));
        nal
    };

    // Out-of-range delta_scale values including overflow trigger i32::MAX / i32::MIN + 1!
    for bad_delta in [i32::MAX, 128, -129, -100_000, 100_000] {
        let sps = build_sps_with_delta(bad_delta);
        assert!(
            matches!(parse_h264_sps(&sps), Err(DbError::Codec(_))),
            "expected Codec error for delta_scale={bad_delta}"
        );
    }

    // Spec-valid boundary values [-128, 127] must succeed!
    for good_delta in [-128, -8, 0, 127] {
        let sps = build_sps_with_delta(good_delta);
        let info = parse_h264_sps(&sps).unwrap();
        assert_eq!((info.width, info.height), (1280, 720));
    }
}

#[test]
fn test_v5_avcc_hvcc_length_256_511_and_1_and_malformed_sps_rejection() {
    // 1. AVCC H.264 single-NAL frame with length 300 (bytes start with 00 00 01 2C -> looks like 3-byte Annex-B!)
    let mut nal_300 = vec![0x65u8]; // IDR slice, forbidden_zero_bit == 0
    nal_300.resize(300, 0xAB);
    let mut avcc_300 = Vec::with_capacity(4 + 300);
    avcc_300.extend_from_slice(&300u32.to_be_bytes());
    avcc_300.extend_from_slice(&nal_300);

    let mut meta264 = VideoTrackMetadata::new(1, "avcc_cam", VideoCodec::H264);
    assert!(
        meta264.ingest_parameter_sets(&avcc_300).unwrap(),
        "300-byte AVCC IDR must be detected as keyframe, not mangled as Annex-B!"
    );
    let sample_300 = convert_frame_to_isobmff_sample(VideoCodec::H264, &avcc_300).unwrap();
    assert_eq!(sample_300, avcc_300);

    // 2. AVCC H.264 multi-NAL frame: len=1 AUD (00 00 00 01 09) + len=260 IDR (00 00 01 04 65 ...)
    let mut nal_260 = vec![0x65u8];
    nal_260.resize(260, 0xCD);
    let mut avcc_1_and_260 = Vec::new();
    avcc_1_and_260.extend_from_slice(&1u32.to_be_bytes());
    avcc_1_and_260.push(0x09); // AUD (stripped by convert_frame_to_isobmff_sample)
    avcc_1_and_260.extend_from_slice(&260u32.to_be_bytes());
    avcc_1_and_260.extend_from_slice(&nal_260);

    assert!(meta264.ingest_parameter_sets(&avcc_1_and_260).unwrap());
    let sample_260 = convert_frame_to_isobmff_sample(VideoCodec::H264, &avcc_1_and_260).unwrap();
    assert_eq!(sample_260.len(), 4 + 260);
    assert_eq!(&sample_260[4..], nal_260.as_slice());

    // 3. HVCC H.265 frame with length 300 (00 00 01 2C + IDR_W_RADL [0x26, 0x01, ...])
    let mut h265_nal_300 = vec![0x26u8, 0x01]; // type 19 = IDR_W_RADL, forbidden_zero_bit == 0
    h265_nal_300.resize(300, 0xEF);
    let mut hvcc_300 = Vec::with_capacity(4 + 300);
    hvcc_300.extend_from_slice(&300u32.to_be_bytes());
    hvcc_300.extend_from_slice(&h265_nal_300);

    let mut meta265 = VideoTrackMetadata::new(2, "hvcc_cam", VideoCodec::H265);
    assert!(meta265.ingest_parameter_sets(&hvcc_300).unwrap());
    let sample_h265 = convert_frame_to_isobmff_sample(VideoCodec::H265, &hvcc_300).unwrap();
    assert_eq!(sample_h265, hvcc_300);

    // 4. Malformed SPS must NEVER be pushed into `meta.sps`!
    let mut bad_h264_frame = vec![0, 0, 0, 1, 0x67, 0x64, 0x00, 0x28]; // truncated SPS
    bad_h264_frame.extend_from_slice(&[0, 0, 0, 1, 0x65, 0x88]);
    let mut clean264 = VideoTrackMetadata::new(3, "bad_sps_264", VideoCodec::H264);
    assert!(clean264.ingest_parameter_sets(&bad_h264_frame).unwrap());
    assert!(
        clean264.sps.is_empty(),
        "malformed H.264 SPS must not pollute meta.sps"
    );

    let mut bad_h265_frame = vec![0, 0, 0, 1, 0x42, 0x01, 0xFF]; // truncated H.265 SPS (type 33)
    bad_h265_frame.extend_from_slice(&[0, 0, 0, 1, 0x26, 0x01, 0x80]);
    let mut clean265 = VideoTrackMetadata::new(4, "bad_sps_265", VideoCodec::H265);
    assert!(clean265.ingest_parameter_sets(&bad_h265_frame).unwrap());
    assert!(
        clean265.sps.is_empty(),
        "malformed H.265 SPS must not pollute meta.sps"
    );
}

#[test]
fn test_v6_av1_uvlc_32_leading_zeros_and_dos_cap() {
    // 1. 32 leading zeros + terminating 1 bit + 8-bit sentinel 0xA5
    let mut bw = BitWriter::new();
    for _ in 0..32 {
        bw.write_bit(0);
    }
    bw.write_bit(1); // terminating bit MUST be consumed per AV1 Spec §4.10.3!
    bw.write_bits(0xA5, 8);
    let data = bw.finish_zero_padded();
    let mut br = BitReader::new(&data);
    assert_eq!(br.read_av1_uvlc().unwrap(), u32::MAX);
    assert_eq!(br.bit_position(), 33);
    assert_eq!(br.read_bits(8).unwrap(), 0xA5);

    // 2. 64 leading zeros (exact resource-limit cap boundary) + terminating 1 + 0x5A
    let mut bw64 = BitWriter::new();
    for _ in 0..64 {
        bw64.write_bit(0);
    }
    bw64.write_bit(1);
    bw64.write_bits(0x5A, 8);
    let data64 = bw64.finish_zero_padded();
    let mut br64 = BitReader::new(&data64);
    assert_eq!(br64.read_av1_uvlc().unwrap(), u32::MAX);
    assert_eq!(br64.bit_position(), 65);
    assert_eq!(br64.read_bits(8).unwrap(), 0x5A);

    // 3. 65 leading zeros -> rejected by resource-limit cap!
    let zeros_65 = vec![0u8; 10]; // 80 zero bits
    let mut br_dos = BitReader::new(&zeros_65);
    assert!(matches!(br_dos.read_av1_uvlc(), Err(DbError::Codec(_))));

    // 4. 32 leading zeros immediately followed by EOF (no terminating 1 bit) -> rejected!
    let zeros_32_eof = vec![0u8; 4]; // 32 zero bits then EOF
    let mut br_eof = BitReader::new(&zeros_32_eof);
    assert!(matches!(br_eof.read_av1_uvlc(), Err(DbError::Codec(_))));
}

#[test]
fn test_v7_video_integer_boundaries_duration_tkhd_leb128() {
    // 1. duration_ns = u64::MAX must saturate to i64::MAX, NOT wrap negative!
    let mut idx = VideoGopIndex::new(VideoTrackMetadata::new(1, "dur_cam", VideoCodec::H264));
    let frame = [0, 0, 0, 1, 0x65, 0x88];
    idx.append_frame(1_000, 1_000, u64::MAX, 0, &frame).unwrap();
    assert_eq!(idx.gops[0].end_pts_ns, i64::MAX);

    // 2. Oversized width/height >= 65536 must clamp to u16::MAX in tkhd 16.16 fixed point (0xFFFF_0000),
    //    NOT wrap 65536 << 16 == 0!
    let mut meta = VideoTrackMetadata::new(1, "huge_res", VideoCodec::H264);
    meta.width = 65_536; // would wrap to 0 without (w16 as u32) << 16!
    meta.height = 70_000;
    meta.sps.push(build_valid_h264_sps_1080p());
    meta.pps.push(vec![0x68, 0xEE, 0x3C, 0x80]);
    let raw = [0, 0, 0, 1, 0x65, 0x88, 0x84];
    let frames = [FrameIndexEntry {
        pts_ns: 0,
        dts_ns: 0,
        duration_ns: 33_333_333,
        byte_offset: 0,
        byte_len: raw.len() as u32,
        is_keyframe: true,
    }];
    let mp4 = mux_frames_to_fmp4(&meta, &raw, &frames).unwrap();
    let rep = parse_and_validate_mp4_boxes(&mp4).unwrap();
    assert_eq!(rep.width, u16::MAX as u32);
    assert_eq!(rep.height, u16::MAX as u32);
    let moov = rep.top_level_boxes.iter().find(|b| &b.fourcc == b"moov").unwrap();
    let trak = moov.children.iter().find(|b| &b.fourcc == b"trak").unwrap();
    let tkhd = trak.children.iter().find(|b| &b.fourcc == b"tkhd").unwrap();
    let tkhd_end = tkhd.offset + tkhd.size;
    let tkhd_w = u32::from_be_bytes(mp4[tkhd_end - 8..tkhd_end - 4].try_into().unwrap());
    let tkhd_h = u32::from_be_bytes(mp4[tkhd_end - 4..tkhd_end].try_into().unwrap());
    assert_eq!(tkhd_w, (u16::MAX as u32) << 16);
    assert_eq!(tkhd_h, (u16::MAX as u32) << 16);

    // 3. AV1 LEB128 > u32::MAX rejected per AV1 Spec §4.10.5; u32::MAX accepted!
    let mut leb_ok = Vec::new();
    write_av1_leb128(u32::MAX as u64, &mut leb_ok);
    assert_eq!(read_av1_leb128(&leb_ok).unwrap(), (u32::MAX as u64, 5));

    let mut leb_too_big = Vec::new();
    write_av1_leb128((u32::MAX as u64) + 1, &mut leb_too_big);
    assert!(matches!(read_av1_leb128(&leb_too_big), Err(DbError::Codec(_))));

    // 4. Checked addition in parse_avcc_nals and parse_av1_obus on huge length prefixes
    let bad_avcc = [0xFF, 0xFF, 0xFF, 0xFF, 0x65];
    assert!(matches!(parse_avcc_nals(&bad_avcc, 4), Err(DbError::Codec(_))));
    let mut bad_obu = vec![0x32]; // OBU_FRAME with has_size_field=1
    write_av1_leb128(u32::MAX as u64, &mut bad_obu);
    bad_obu.push(0x00);
    assert!(matches!(parse_av1_obus(&bad_obu), Err(DbError::Codec(_))));
}

#[test]
fn test_v8_vgop_decode_invariants_and_seek_inter_gop_gap() {
    let make_valid_idx = || {
        let mut meta = VideoTrackMetadata::new(1, "gap_cam", VideoCodec::H264);
        meta.width = 1920;
        meta.height = 1080;
        let mut idx = VideoGopIndex::new(meta);
        idx.gops.push(GopEntry {
            gop_id: 0,
            keyframe_pts_ns: 0,
            end_pts_ns: 1_000_000_000,
            byte_offset: 0,
            byte_len: 100,
            frame_count: 1,
            frames: vec![FrameIndexEntry {
                pts_ns: 0,
                dts_ns: 0,
                duration_ns: 1_000_000_000,
                byte_offset: 0,
                byte_len: 100,
                is_keyframe: true,
            }],
        });
        idx.gops.push(GopEntry {
            gop_id: 1,
            keyframe_pts_ns: 5_000_000_000,
            end_pts_ns: 6_000_000_000,
            byte_offset: 100,
            byte_len: 100,
            frame_count: 1,
            frames: vec![FrameIndexEntry {
                pts_ns: 5_000_000_000,
                dts_ns: 5_000_000_000,
                duration_ns: 1_000_000_000,
                byte_offset: 100,
                byte_len: 100,
                is_keyframe: true,
            }],
        });
        idx
    };

    // 1. Inter-GOP gap seeking must NOT return disjoint earlier GOP 0!
    let idx = make_valid_idx();
    assert!(matches!(
        idx.seek_gop_range(2_000_000_000, 3_000_000_000),
        Err(DbError::NotFound(_))
    ));
    assert!(matches!(
        idx.seek_gop_range(1_000_000_000, 4_999_999_999),
        Err(DbError::NotFound(_))
    ));
    // Starting in the gap and overlapping GOP 1 must select ONLY GOP 1!
    let seek_g1 = idx.seek_gop_range(2_000_000_000, 5_500_000_000).unwrap();
    assert_eq!(seek_g1.first_gop_idx, 1);
    assert_eq!(seek_g1.last_gop_idx, 1);
    assert_eq!(seek_g1.gop_count, 1);

    // 2. VideoGopIndex::decode_bin rejects frame_count == 0
    let mut zero_frames = make_valid_idx();
    zero_frames.gops[0].frames.clear();
    zero_frames.gops[0].frame_count = 0;
    let bin_zf = zero_frames.encode_bin().unwrap();
    assert!(matches!(
        VideoGopIndex::decode_bin(&bin_zf),
        Err(DbError::Corruption(_))
    ));

    // 3. VideoGopIndex::decode_bin rejects out-of-order keyframe_pts_ns < prev_keyframe_pts_ns
    let mut ooo = make_valid_idx();
    ooo.gops[0].keyframe_pts_ns = 10_000_000_000;
    ooo.gops[0].end_pts_ns = 11_000_000_000;
    let bin_ooo = ooo.encode_bin().unwrap();
    assert!(matches!(
        VideoGopIndex::decode_bin(&bin_ooo),
        Err(DbError::Corruption(_))
    ));

    // 4. VideoGopIndex::decode_bin rejects end_pts_ns < keyframe_pts_ns
    let mut inv_end = make_valid_idx();
    inv_end.gops[1].end_pts_ns = inv_end.gops[1].keyframe_pts_ns - 1;
    let bin_inv = inv_end.encode_bin().unwrap();
    assert!(matches!(
        VideoGopIndex::decode_bin(&bin_inv),
        Err(DbError::Corruption(_))
    ));
}

// ============================================================================
// [S1]..[S5]: 4D Spatio-Temporal Morton Index & 3D Geometry Hardening Tests
// ============================================================================

#[test]
fn test_s1_spatial_4d_bbox_pad_ulp_precision_and_fail_closed_insert() {
    // At 1.0e16, 1 ULP == 2.0, so (1.0e16_f64 - (-1.0)) rounds DOWN to 1.0e16 (losing 1.0)!
    // Without .next_up() / .next_down() outward rounding, query_bbox_intersects_4d misses this hit!
    let mut idx = Spatial4DIndex::new_cartesian(
        [-10.0, 0.0, 0.0],
        [1.0e16, 10.0, 10.0],
        0,
        1_000,
    )
    .unwrap();

    let far_bbox = BBox3D::new([-1.0, 0.0, 0.0], [1.0e16, 1.0, 1.0]).unwrap();
    idx.insert(
        Spatial4DEntry::cartesian(42, 1.0e16, 0.5, 0.5, 500, Some(far_bbox)).unwrap(),
    )
    .unwrap();
    idx.insert(Spatial4DEntry::cartesian(1, -5.0, 0.5, 0.5, 500, None).unwrap())
        .unwrap();

    let q = BBox3D::new([-2.0, 0.0, 0.0], [-1.0, 1.0, 1.0]).unwrap();
    let res = idx.query_bbox_intersects_4d(&q, 0, 1_000).unwrap();
    assert_eq!(res.hits.len(), 1, "IEEE-754 ULP false negative!");
    assert_eq!(res.hits[0].record_id, 42);

    // Extreme finite bbox spanning [-1e308, 1e308] (where p - b.min overflows f64 to +Inf)
    let mut extreme_idx = Spatial4DIndex::new_cartesian(
        [-1.0e308, 0.0, 0.0],
        [1.0e308, 10.0, 10.0],
        0,
        1_000,
    )
    .unwrap();
    let giant_bbox = BBox3D::new([-1.0e308, 0.0, 0.0], [1.0e308, 1.0, 1.0]).unwrap();
    extreme_idx
        .insert(
            Spatial4DEntry::cartesian(99, 1.0e308, 0.5, 0.5, 500, Some(giant_bbox)).unwrap(),
        )
        .unwrap();
    let res_ext = extreme_idx
        .query_bbox_intersects_4d(&BBox3D::new([-1.0e308, 0.0, 0.0], [-0.9e308, 1.0, 1.0]).unwrap(), 0, 1_000)
        .unwrap();
    assert_eq!(res_ext.hits.len(), 1);
    assert_eq!(res_ext.hits[0].record_id, 99);

    // Invalid insert must fail closed BEFORE mutating state (len stays unchanged)
    let bad_entry = Spatial4DEntry {
        record_id: 777,
        x: 0.0,
        y: 0.0,
        z: f64::NAN,
        timestamp_ns: 500,
        class_id: 0,
        bbox: Some(BBox3D::new([-1e10, 0.0, 0.0], [1e10, 1.0, 1.0]).unwrap()),
    };
    assert!(idx.insert(bad_entry).is_err());
    assert_eq!(idx.len(), 2);
}

#[test]
fn test_s2_antimeridian_disjoint_quantized_lon_zero_duplicates() {
    let mut idx = Spatial4DIndex::new_geospatial(0, 10_000).unwrap();
    let pts = [
        (1u64, 0.0, 179.99),
        (2, 0.0, -179.99),
        (3, 0.0, 0.0),
        (4, 0.0, 0.001),
        (5, 0.0, -0.001),
        (6, 0.0, 180.0),
        (7, 0.0, -180.0),
        (8, 10.0, 90.0),
        (9, -10.0, -90.0),
    ];
    for (id, lat, lon) in pts {
        idx.insert(Spatial4DEntry::geospatial(id, lat, lon, 0.0, 5_000, None).unwrap())
            .unwrap();
    }

    // Large radius near antipodal distance from (0, 179.99) causes split lon_ranges to meet near 0°
    // inside the SAME quantized u16 cell! Merging quantized intervals guarantees 0 duplicates & scanned <= total.
    let radius_m = 19_990_000.0;
    let res = idx
        .query_radius_time(0.0, 179.99, radius_m, 0, 10_000)
        .unwrap();
    assert!(
        res.scanned_entries <= res.total_entries,
        "scanned_entries ({}) > total_entries ({})",
        res.scanned_entries,
        res.total_entries
    );
    let ids: Vec<u64> = res.hits.iter().map(|e| e.record_id).collect();
    let unique: HashSet<u64> = ids.iter().copied().collect();
    assert_eq!(ids.len(), unique.len(), "duplicate hits returned: {ids:?}");

    let expected: HashSet<u64> = pts
        .iter()
        .filter(|&&(_, lat, lon)| st_distance_meters(0.0, 179.99, lat, lon).unwrap() <= radius_m)
        .map(|&(id, _, _)| id)
        .collect();
    assert_eq!(unique, expected);
}

#[test]
fn test_s3_s4_iou_3d_extreme_scales_and_large_world_coords() {
    // [S3] Huge AABB volumes (1e150^3 = +Inf -> previously Ok(NaN)!)
    let huge_a = BBox3D::new([0.0, 0.0, 0.0], [1e150, 1e150, 1e150]).unwrap();
    let huge_b = BBox3D::new([0.5e150, 0.0, 0.0], [1.5e150, 1e150, 1e150]).unwrap();
    let iou_huge_same = st_iou_3d(&huge_a, &huge_a).unwrap();
    assert!(iou_huge_same.is_finite() && (iou_huge_same - 1.0).abs() < 1e-12);
    let iou_huge_half = st_iou_3d(&huge_a, &huge_b).unwrap();
    assert!(iou_huge_half.is_finite() && (iou_huge_half - 1.0 / 3.0).abs() < 1e-12);

    // [S3] Extreme [-1e308, 1e308] where max - min overflows f64
    let max_box = BBox3D::new([-1e308, -1e308, -1e308], [1e308, 1e308, 1e308]).unwrap();
    let iou_max = st_iou_3d(&max_box, &max_box).unwrap();
    assert!(iou_max.is_finite() && (iou_max - 1.0).abs() < 1e-12);

    // [S3] Tiny AABB volumes (1e-150^3 = 0 underflow -> rescaled exact 1/3!)
    let tiny_a = BBox3D::new([0.0, 0.0, 0.0], [1e-150, 1e-150, 1e-150]).unwrap();
    let tiny_b = BBox3D::new([0.5e-150, 0.0, 0.0], [1.5e-150, 1e-150, 1e-150]).unwrap();
    let iou_tiny = st_iou_3d(&tiny_a, &tiny_b).unwrap();
    assert!(iou_tiny.is_finite() && (iou_tiny - 1.0 / 3.0).abs() < 1e-12);

    // [S4] OrientedBBox3D at huge world coordinates [1e12, 1e12, 1e12] (UTM/ECEF) rotated 45°!
    let expected_area = 8.0 * (2.0_f64.sqrt() - 1.0);
    let expected_45 = expected_area / (8.0 - expected_area);

    let obb_far1 = OrientedBBox3D::new([1e12, 1e12, 1e12], [2.0, 2.0, 2.0], 0.0).unwrap();
    let obb_far2 =
        OrientedBBox3D::new([1e12, 1e12, 1e12], [2.0, 2.0, 2.0], std::f64::consts::FRAC_PI_4)
            .unwrap();
    let iou_far = obb_far1.iou_3d(&obb_far2).unwrap();
    assert!(
        iou_far.is_finite() && (iou_far - expected_45).abs() < 1e-9,
        "large-coord oriented IoU {iou_far} != expected {expected_45}"
    );

    // [S3]+[S4] OrientedBBox3D at huge (1e150) and tiny (1e-150) scales rotated 45°!
    let obb_h1 = OrientedBBox3D::new([0.0, 0.0, 0.0], [2e150, 2e150, 2e150], 0.0).unwrap();
    let obb_h2 =
        OrientedBBox3D::new([0.0, 0.0, 0.0], [2e150, 2e150, 2e150], std::f64::consts::FRAC_PI_4)
            .unwrap();
    let iou_oh = obb_h1.iou_3d(&obb_h2).unwrap();
    assert!(
        iou_oh.is_finite() && (iou_oh - expected_45).abs() < 1e-9,
        "huge oriented IoU {iou_oh} != {expected_45}"
    );

    let obb_t1 = OrientedBBox3D::new([0.0, 0.0, 0.0], [2e-150, 2e-150, 2e-150], 0.0).unwrap();
    let obb_t2 = OrientedBBox3D::new(
        [0.0, 0.0, 0.0],
        [2e-150, 2e-150, 2e-150],
        std::f64::consts::FRAC_PI_4,
    )
    .unwrap();
    let iou_ot = obb_t1.iou_3d(&obb_t2).unwrap();
    assert!(
        iou_ot.is_finite() && (iou_ot - expected_45).abs() < 1e-9,
        "tiny oriented IoU {iou_ot} != {expected_45}"
    );
}

#[test]
fn test_s5_ecef_hypot_quantize_huge_span_cartesian_radius_err_decode_u64() {
    // 1. ecef_to_wgs84 uses x.hypot(y) so |x| > 1e154 does NOT overflow x*x + y*y!
    let (lat, lon, alt) = ecef_to_wgs84(1e200, 1e200, 0.0).unwrap();
    assert!(lat.is_finite() && lon.is_finite() && alt.is_finite());
    assert!(lat.abs() < 1e-9);
    assert!((lon - 45.0).abs() < 1e-9);

    // 2. quantize_f64 handles non-finite max - min via 0.5 * max - 0.5 * min
    let dom = Spatial4DDomain::new(
        [-1.0e308, -1.0e308, -1.0e308],
        [1.0e308, 1.0e308, 1.0e308],
        0,
        100,
        false,
    )
    .unwrap();
    let (xq, yq, zq, tq) = dom.quantize_point(0.0, 0.0, 0.0, 50);
    assert_eq!((xq, yq, zq), (32767, 32767, 32767));
    assert_eq!(tq, 32767);

    // 3. query_radius_time rejects non-geospatial (Cartesian) index with InvalidArgument
    let mut cart = Spatial4DIndex::new_cartesian([0.0; 3], [100.0; 3], 0, 1_000).unwrap();
    cart.insert(Spatial4DEntry::cartesian(1, 10.0, 10.0, 0.0, 500, None).unwrap())
        .unwrap();
    assert!(matches!(
        cart.query_radius_time(10.0, 10.0, 50.0, 0, 1_000),
        Err(DbError::InvalidArgument(_))
    ));

    // 4. S4DX01 decode_bin rejects huge u64 entry_count (both MAX_S4DX_ENTRIES + 1 and u64::MAX)
    for bad_count in [(MAX_S4DX_ENTRIES as u64) + 1, u64::MAX] {
        let mut buf = Vec::with_capacity(84);
        buf.extend_from_slice(S4DX_MAGIC);
        buf.push(S4DX_VERSION);
        buf.push(0); // cartesian
        for _ in 0..3 {
            buf.extend_from_slice(&0.0f64.to_bits().to_le_bytes());
        }
        for _ in 0..3 {
            buf.extend_from_slice(&1.0f64.to_bits().to_le_bytes());
        }
        buf.extend_from_slice(&0i64.to_le_bytes());
        buf.extend_from_slice(&1i64.to_le_bytes());
        buf.extend_from_slice(&bad_count.to_le_bytes());
        let crc = crc32c(&buf);
        buf.extend_from_slice(&crc.to_le_bytes());
        assert!(
            matches!(Spatial4DIndex::decode_bin(&buf), Err(DbError::PayloadTooLarge(_))),
            "expected PayloadTooLarge for entry_count={bad_count}"
        );
    }
}

// ============================================================================
// [D1]..[D7]: Distributed RLVR, PER SumTree & GRPO Hardening Tests
// ============================================================================

#[test]
fn test_d1_tdbdl1_strided_escape_and_non_contiguous_rejected() {
    let t0_bytes: Vec<u8> = [1.0f32, 2.0, 3.0, 4.0]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    let t1_bytes: Vec<u8> = [10.0f32; 64].iter().flat_map(|v| v.to_le_bytes()).collect();
    let tensors = [
        NamedTensorRef {
            name: "t0",
            dtype: DLDataType::f32(),
            shape: &[2, 2],
            bytes: &t0_bytes,
        },
        NamedTensorRef {
            name: "t1",
            dtype: DLDataType::f32(),
            shape: &[64],
            bytes: &t1_bytes,
        },
    ];
    let valid_frame =
        encode_dlpack_stream_frame(&tensors, 0, 0, 1, 0, TDBDL1_FLAG_CRC32C, None).unwrap();
    assert!(decode_dlpack_stream_frame(&valid_frame).is_ok());

    // 1. Mutate Tensor 0's outer stride from 2 -> 32 so its strided span escapes t0's 16-byte slice
    //    and reads directly into Tensor 1's memory!
    let mut escape_frame = valid_frame.clone();
    // Descriptor 0 starts at TDBDL1_HEADER_SIZE (64); strides[0] is at offset 64 + 96 = 160.
    escape_frame[TDBDL1_HEADER_SIZE + 96..TDBDL1_HEADER_SIZE + 100]
        .copy_from_slice(&32u32.to_le_bytes());
    let new_crc = compute_tdbdl_crc(&escape_frame);
    escape_frame[40..44].copy_from_slice(&new_crc.to_le_bytes());
    let aligned = Arc::new(AlignedTensorBuffer::from_bytes(&escape_frame).unwrap());
    assert!(
        decode_dlpack_stream_frame_aligned(aligned).is_err(),
        "strided tensor escaping desc.byte_len into adjacent tensor must be rejected!"
    );

    // 2. Mutate Tensor 0's strides to Fortran/transposed [1, 2] (fits in 16 bytes, but non-C-contiguous!)
    let mut non_contig = valid_frame.clone();
    non_contig[TDBDL1_HEADER_SIZE + 96..TDBDL1_HEADER_SIZE + 100]
        .copy_from_slice(&1u32.to_le_bytes());
    non_contig[TDBDL1_HEADER_SIZE + 100..TDBDL1_HEADER_SIZE + 104]
        .copy_from_slice(&2u32.to_le_bytes());
    let nc_crc = compute_tdbdl_crc(&non_contig);
    non_contig[40..44].copy_from_slice(&nc_crc.to_le_bytes());
    assert!(
        matches!(decode_dlpack_stream_frame(&non_contig), Err(DbError::Corruption(_))),
        "non-C-contiguous TDBDL1 strides must be rejected!"
    );
}

#[test]
fn test_d2_d3_arrow_nulls_oom_width_mismatch_and_cursor_binding() {
    // ── Part A: PackedRlvrBatch::from_arrow_record_batch [D2] ───────────────────────────────
    let build_rlvr_rb = |seq_len: &str,
                         rew_rank: &str,
                         rew_cols: &str,
                         with_null: bool,
                         tok_bytes: &[u8]| {
        let mut meta = HashMap::new();
        meta.insert("tdb_batch_kind".into(), "rlvr".into());
        meta.insert("seq_len".into(), seq_len.into());
        meta.insert("rewards_rank".into(), rew_rank.into());
        meta.insert("rewards_cols".into(), rew_cols.into());
        meta.insert("advantages_rank".into(), "1".into());
        meta.insert("advantages_cols".into(), "1".into());
        meta.insert("epoch".into(), "0".into());
        meta.insert("rank".into(), "0".into());
        meta.insert("world_size".into(), "1".into());
        let schema = Arc::new(Schema::new_with_metadata(
            vec![
                Field::new("token_ids", DataType::Binary, true),
                Field::new("attention_mask", DataType::Binary, true),
                Field::new("rewards", DataType::Binary, true),
                Field::new("advantages", DataType::Binary, true),
                Field::new("prompt_group_id", DataType::UInt64, true),
            ],
            meta,
        ));
        let mut tok_b = BinaryBuilder::new();
        if with_null {
            tok_b.append_null();
        } else {
            tok_b.append_value(tok_bytes);
        }
        let mut mask_b = BinaryBuilder::new();
        mask_b.append_value([1u8; 2]);
        let mut rew_b = BinaryBuilder::new();
        rew_b.append_value(1.0f32.to_le_bytes());
        let mut adv_b = BinaryBuilder::new();
        adv_b.append_value(0.5f32.to_le_bytes());
        let grp = UInt64Array::from(vec![42u64]);
        RecordBatch::try_new(
            schema,
            vec![
                Arc::new(tok_b.finish()),
                Arc::new(mask_b.finish()),
                Arc::new(rew_b.finish()),
                Arc::new(adv_b.finish()),
                Arc::new(grp),
            ],
        )
        .unwrap()
    };

    // 1. oversized allocation payload: metadata claims seq_len = 500_000_000 (4 GiB!) on a 16-byte row -> rejected BEFORE allocating!
    let rlvr_oom = build_rlvr_rb("500000000", "1", "1", false, &[0u8; 16]);
    assert!(matches!(
        PackedRlvrBatch::from_arrow_record_batch(&rlvr_oom),
        Err(DbError::Corruption(_))
    ));

    // 2. Null column value rejected!
    let rlvr_null = build_rlvr_rb("2", "1", "1", true, &[0u8; 16]);
    assert!(matches!(
        PackedRlvrBatch::from_arrow_record_batch(&rlvr_null),
        Err(DbError::Corruption(_))
    ));

    // 3. Invalid rewards_rank/rewards_cols parity rejected!
    let rlvr_bad_rank = build_rlvr_rb("2", "1", "3", false, &[0u8; 16]);
    assert!(matches!(
        PackedRlvrBatch::from_arrow_record_batch(&rlvr_bad_rank),
        Err(DbError::Corruption(_))
    ));
    let rlvr_rank3 = build_rlvr_rb("2", "3", "1", false, &[0u8; 16]);
    assert!(matches!(
        PackedRlvrBatch::from_arrow_record_batch(&rlvr_rank3),
        Err(DbError::Corruption(_))
    ));

    // ── Part B: unpack_grpo_batch_from_arrow [D2] & [D3] ────────────────────────────────────
    let key = [0x42u8; 32];
    let mut sampler = GrpoStreamSampler::new();
    for k in 0..4u64 {
        sampler
            .ingest_rollout(make_grpo_rollout(k + 1, 100, "tenant_a", 5, k as f32 * 0.3))
            .unwrap();
    }
    let cfg = GrpoSamplerConfig::new("tenant_a", 4, 1)
        .with_min_policy_version(5)
        .with_cursor_signing_key(key);
    let (batches, _) = sampler.sample_rank_batches(&cfg, 0, 1, 3, 99).unwrap();
    assert_eq!(batches.len(), 1);
    let valid_rb = pack_grpo_batch_to_arrow(&batches[0]).unwrap();
    assert!(unpack_grpo_batch_from_arrow(&valid_rb, Some(&key)).is_ok());

    let clone_with_meta = |key_name: &str, new_val: &str| -> RecordBatch {
        let mut m = valid_rb.schema().metadata().clone();
        m.insert(key_name.to_string(), new_val.to_string());
        let schema = Arc::new(Schema::new_with_metadata(
            valid_rb.schema().fields().to_vec(),
            m,
        ));
        RecordBatch::try_new(schema, valid_rb.columns().to_vec()).unwrap()
    };

    // [D2] oversized allocation payload via huge seq_len in GRPO Arrow metadata (fails BEFORE allocating!)
    let grpo_oom = clone_with_meta("seq_len", "500000000");
    assert!(matches!(
        unpack_grpo_batch_from_arrow(&grpo_oom, Some(&key)),
        Err(DbError::Corruption(_))
    ));

    // [D2] Null in GRPO Arrow column rejected!
    let mut null_fields: Vec<Field> = valid_rb
        .schema()
        .fields()
        .iter()
        .map(|f| Field::new(f.name(), f.data_type().clone(), true))
        .collect();
    let null_schema = Arc::new(Schema::new_with_metadata(
        std::mem::take(&mut null_fields),
        valid_rb.schema().metadata().clone(),
    ));
    let mut null_cols = valid_rb.columns().to_vec();
    null_cols[5] = Arc::new(Float32Array::from(vec![Some(0.0), None, Some(0.6), Some(0.9)]));
    let grpo_null_rb = RecordBatch::try_new(null_schema, null_cols).unwrap();
    assert!(matches!(
        unpack_grpo_batch_from_arrow(&grpo_null_rb, Some(&key)),
        Err(DbError::Corruption(_))
    ));

    // [D3] Invalid world_size == 0 or rank >= world_size rejected!
    assert!(matches!(
        unpack_grpo_batch_from_arrow(&clone_with_meta("world_size", "0"), Some(&key)),
        Err(DbError::Corruption(_))
    ));
    assert!(matches!(
        unpack_grpo_batch_from_arrow(&clone_with_meta("rank", "1"), Some(&key)),
        Err(DbError::Corruption(_))
    ));

    // [D3] Metadata vs authenticated next_cursor mismatch on EVERY bound field rejected!
    for (k, v) in [
        ("tenant_id", "tenant_evil"),
        ("epoch", "99"),
        ("batch_seq", "7"),
        ("world_size", "4"),
    ] {
        let tampered = clone_with_meta(k, v);
        assert!(
            matches!(
                unpack_grpo_batch_from_arrow(&tampered, Some(&key)),
                Err(DbError::Corruption(_))
            ),
            "expected Corruption when tampering GRPO Arrow metadata {k}={v}"
        );
    }
}

#[test]
fn test_d4_d5_per_sumtree_oom_bombs_ring_invariants_and_floor() {
    let build_raw_per01 = |capacity: u64,
                           len: u64,
                           write_cursor: u64,
                           min_priority: f64,
                           entries: &[(u64, u64, f64)]| {
        let mut out = Vec::new();
        out.extend_from_slice(b"PER01");
        out.push(1); // version
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&capacity.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&write_cursor.to_le_bytes());
        out.extend_from_slice(&0.6f64.to_bits().to_le_bytes()); // alpha
        out.extend_from_slice(&1e-6f64.to_bits().to_le_bytes()); // eps
        out.extend_from_slice(&min_priority.to_bits().to_le_bytes());
        out.extend_from_slice(&4096u64.to_le_bytes()); // recalibrate_interval
        out.extend_from_slice(&0u64.to_le_bytes()); // recalibration_count
        for &(slot, sid, w) in entries {
            out.extend_from_slice(&slot.to_le_bytes());
            out.extend_from_slice(&sid.to_le_bytes());
            out.extend_from_slice(&w.to_bits().to_le_bytes());
        }
        let crc = crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    };

    // [D4] 1. 76-byte sparse OOM-amplification bomb (capacity = 16_777_216, len = 0) -> rejected!
    let oom_bomb = build_raw_per01(16_777_216, 0, 0, 1e-9, &[]);
    assert_eq!(oom_bomb.len(), 76);
    assert!(matches!(
        PerSumTree::from_checkpoint_bytes(&oom_bomb),
        Err(DbError::PayloadTooLarge(_))
    ));

    // [D4] 2. Normal default-capacity empty tree (capacity = 65_536, len = 0) roundtrips cleanly!
    let default_empty = PerSumTree::with_config(PerSumTreeConfig::new(65_536)).unwrap();
    let default_ckpt = default_empty.to_checkpoint_bytes();
    let restored_empty = PerSumTree::from_checkpoint_bytes(&default_ckpt).unwrap();
    assert_eq!(restored_empty.capacity(), 65_536);
    assert_eq!(restored_empty.len(), 0);

    // [D4] 3. Explicit max_capacity overload enforces tighter ceiling!
    assert!(matches!(
        PerSumTree::from_checkpoint_bytes_with_max_capacity(&default_ckpt, 1024),
        Err(DbError::PayloadTooLarge(_))
    ));

    // [D4] 4. Non-full tree with write_cursor != len -> rejected!
    let bad_cursor = build_raw_per01(16, 2, 5, 1e-6, &[(0, 10, 1.0), (1, 11, 2.0)]);
    assert!(matches!(
        PerSumTree::from_checkpoint_bytes(&bad_cursor),
        Err(DbError::Corruption(_))
    ));

    // [D4] 5. Non-full tree with slot >= len -> rejected!
    let bad_slot = build_raw_per01(16, 2, 2, 1e-6, &[(0, 10, 1.0), (7, 11, 2.0)]);
    assert!(matches!(
        PerSumTree::from_checkpoint_bytes(&bad_slot),
        Err(DbError::Corruption(_))
    ));

    // [D4] 6. Leaf weight below min_priority floor -> rejected!
    let sub_floor = build_raw_per01(16, 1, 1, 1e-3, &[(0, 10, 1e-9)]);
    assert!(matches!(
        PerSumTree::from_checkpoint_bytes(&sub_floor),
        Err(DbError::Corruption(_))
    ));

    // [D5] PerSumTree::sample_batch rejects batch_size > MAX_PER_SAMPLE_BATCH BEFORE allocating!
    let mut tree = PerSumTree::with_config(PerSumTreeConfig::new(32)).unwrap();
    tree.push(1, 2.0).unwrap();
    let mut rng = SplitMix64::new(7);
    assert!(matches!(
        tree.sample_batch(MAX_PER_SAMPLE_BATCH + 1, 0.5, &mut rng),
        Err(DbError::InvalidArgument(_))
    ));
    assert!(matches!(
        tree.sample_batch(usize::MAX, 0.5, &mut rng),
        Err(DbError::InvalidArgument(_))
    ));
}

#[test]
fn test_d6_d7_grpo_checked_resume_epoch_bounds_and_utf8_names() {
    let key = [0x99u8; 32];
    let mut sampler = GrpoStreamSampler::new();
    let mut rid = 1u64;
    for g in 0..8u64 {
        for k in 0..4u64 {
            sampler
                .ingest_rollout(make_grpo_rollout(rid, 200 + g, "tenant_ok", 1, k as f32 * 0.25))
                .unwrap();
            rid += 1;
        }
    }
    let cfg = GrpoSamplerConfig::new("tenant_ok", 4, 2)
        .with_min_policy_version(1)
        .with_cursor_signing_key(key);

    // [D6] 1. resume_rank_batches_checked validates (tenant, epoch, rank, world_size, seed)!
    let (all_batches, _) = sampler.sample_rank_batches(&cfg, 1, 2, 7, 1234).unwrap();
    assert_eq!(all_batches.len(), 2);
    let cur = &all_batches[0].next_cursor;

    let (resumed, _) = sampler
        .resume_rank_batches_checked(&cfg, cur, "tenant_ok", 7, 1, 2, 1234)
        .unwrap();
    assert_eq!(resumed.len(), 1);
    assert_eq!(resumed[0].rollout_ids, all_batches[1].rollout_ids);

    // Every mismatched dimension must fail cleanly!
    assert!(matches!(
        sampler.resume_rank_batches_checked(&cfg, cur, "other_tenant", 7, 1, 2, 1234),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        sampler.resume_rank_batches_checked(&cfg, cur, "tenant_ok", 8, 1, 2, 1234),
        Err(DbError::InvalidArgument(_))
    ));
    assert!(matches!(
        sampler.resume_rank_batches_checked(&cfg, cur, "tenant_ok", 7, 0, 2, 1234),
        Err(DbError::InvalidArgument(_))
    ));
    assert!(matches!(
        sampler.resume_rank_batches_checked(&cfg, cur, "tenant_ok", 7, 1, 4, 1234),
        Err(DbError::InvalidArgument(_))
    ));
    assert!(matches!(
        sampler.resume_rank_batches_checked(&cfg, cur, "tenant_ok", 7, 1, 2, 9999),
        Err(DbError::InvalidArgument(_))
    ));

    // [D6] 2. epoch > u32::MAX rejected cleanly (ZERO silent truncation to 0!)
    let big_epoch = (u32::MAX as u64) + 1;
    assert!(matches!(
        sampler.sample_rank_batches(&cfg, 0, 1, big_epoch, 42),
        Err(DbError::InvalidArgument(_))
    ));
    let feeder = TrainingFeeder::new(FeederConfig::new(0, 1, 1, 2)).unwrap();
    let r = RlvrRollout {
        rollout_id: 1,
        prompt_group_id: 1,
        token_ids: vec![1, 2],
        attention_mask: vec![1, 1],
        rewards: vec![1.0],
        advantages: vec![0.0],
    };
    assert!(matches!(
        feeder.pack_rlvr_epoch(&[r], big_epoch),
        Err(DbError::InvalidArgument(_))
    ));
    let vla = VlaRoboticsFrame {
        frame_id: 1,
        timestamp_ns: 0,
        camera_height: 1,
        camera_width: 1,
        camera_channels: 3,
        camera_rgb: vec![0, 1, 2],
        lidar_xyz: vec![0.0, 0.0, 0.0],
        lidar_point_dim: 3,
        proprio_state: vec![1.0],
        action_horizon: 1,
        action_dim: 1,
        action_chunk: vec![0.5],
    };
    assert!(matches!(
        feeder.pack_vla_epoch(&[vla], big_epoch),
        Err(DbError::InvalidArgument(_))
    ));
    let mut big_epoch_batch = all_batches[0].clone();
    big_epoch_batch.epoch = big_epoch;
    assert!(matches!(
        big_epoch_batch.to_dlpack_stream_frame(true),
        Err(DbError::InvalidArgument(_))
    ));

    // [D7] Multi-byte UTF-8 tensor names crossing byte 32 must truncate on valid UTF-8 char boundaries!
    let data = 42.0f32.to_le_bytes();
    let name_2byte = format!("{}é", "a".repeat(31)); // 31 ASCII + 2-byte UTF-8 = 33 bytes
    let name_4byte = format!("x{}", "🚀".repeat(9)); // 1 + 36 = 37 bytes; byte 32 splits 8th rocket!
    let name_cjk = "日本語テンソル名テストデータ確認用"; // 3-byte chars crossing byte 32
    let refs = [
        NamedTensorRef {
            name: &name_2byte,
            dtype: DLDataType::f32(),
            shape: &[1],
            bytes: &data,
        },
        NamedTensorRef {
            name: &name_4byte,
            dtype: DLDataType::f32(),
            shape: &[1],
            bytes: &data,
        },
        NamedTensorRef {
            name: name_cjk,
            dtype: DLDataType::f32(),
            shape: &[1],
            bytes: &data,
        },
    ];
    let frame = encode_dlpack_stream_frame(&refs, 0, 0, 1, 0, TDBDL1_FLAG_CRC32C, None).unwrap();
    let decoded = decode_dlpack_stream_frame(&frame).unwrap();
    assert_eq!(decoded.tensors.len(), 3);
    assert_eq!(decoded.tensors[0].0, "a".repeat(31));
    assert_eq!(decoded.tensors[1].0, format!("x{}", "🚀".repeat(7)));
    assert!(decoded.tensors[2].0.len() <= 32);
    assert!(name_cjk.starts_with(&decoded.tensors[2].0));

    // Also verify SHM push_named_bundle UTF-8 truncation!
    let ring_path = unique_tmp_path("utf8_names", "shm");
    let _guard = TempPathGuard(ring_path.clone());
    let mut prod = ShmTensorProducer::create(&ring_path, ShmRingConfig::new(4, 16 * 1024)).unwrap();
    prod.push_named_tensors(SLOT_KIND_NAMED_BUNDLE, &refs, 0, 0, 1, Duration::from_secs(1))
        .unwrap();
    prod.close();
    let mut cons = ShmTensorConsumer::open(&ring_path).unwrap();
    let batch = cons.pop_batch(Duration::from_secs(1)).unwrap().unwrap();
    assert_eq!(batch.tensors[0].0, "a".repeat(31));
    assert_eq!(batch.tensors[1].0, format!("x{}", "🚀".repeat(7)));
    assert!(name_cjk.starts_with(&batch.tensors[2].0));
}

// ============================================================================
// [P1]..[P6] + [D7] Python: Live Python Subprocess Regression Suite
// ============================================================================

#[test]
fn test_p1_to_p6_live_python_adversarial_suite() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let sdk_dir = manifest_dir.join("sdk").join("python");
    assert!(sdk_dir.join("trajectdb_dlpack.py").exists());

    // Build 4 distinct SPSC TDBSHM01 rings (each holding 2 batches with unique rollout_ids)
    let mut ring_paths = Vec::new();
    let mut ring_guards = Vec::new();
    for r_idx in 0..4u64 {
        let p = unique_tmp_path(&format!("py_rt_ring_{r_idx}"), "shm");
        let mut prod = ShmTensorProducer::create(&p, ShmRingConfig::new(4, 32 * 1024)).unwrap();
        for b in 0..2u64 {
            let val = (r_idx * 100 + b) as i64;
            let bytes = val.to_le_bytes();
            let refs = [NamedTensorRef {
                name: "tag",
                dtype: DLDataType::i64(),
                shape: &[1],
                bytes: &bytes,
            }];
            prod.push_named_tensors(SLOT_KIND_NAMED_BUNDLE, &refs, 4, 0, 1, Duration::from_secs(1))
                .unwrap();
        }
        prod.close();
        ring_guards.push(TempPathGuard(p.clone()));
        ring_paths.push(p);
    }

    // Build a second set of 4 rings for Ray datasource dict partitioning test
    let mut ray_paths = Vec::new();
    let mut ray_guards = Vec::new();
    for r_idx in 0..4u64 {
        let p = unique_tmp_path(&format!("py_rt_ray_{r_idx}"), "shm");
        let mut prod = ShmTensorProducer::create(&p, ShmRingConfig::new(4, 32 * 1024)).unwrap();
        let val = (1000 + r_idx) as i64;
        let bytes = val.to_le_bytes();
        let refs = [NamedTensorRef {
            name: "tag",
            dtype: DLDataType::i64(),
            shape: &[1],
            bytes: &bytes,
        }];
        prod.push_named_tensors(SLOT_KIND_NAMED_BUNDLE, &refs, 4, 0, 1, Duration::from_secs(1))
            .unwrap();
        prod.close();
        ray_guards.push(TempPathGuard(p.clone()));
        ray_paths.push(p);
    }

    // Build a third set of 4 rings for 2-worker list partitioning test
    let mut mw_paths = Vec::new();
    let mut mw_guards = Vec::new();
    for r_idx in 0..4u64 {
        let p = unique_tmp_path(&format!("py_rt_mw_{r_idx}"), "shm");
        let mut prod = ShmTensorProducer::create(&p, ShmRingConfig::new(4, 32 * 1024)).unwrap();
        let val = (2000 + r_idx) as i64;
        let bytes = val.to_le_bytes();
        let refs = [NamedTensorRef {
            name: "tag",
            dtype: DLDataType::i64(),
            shape: &[1],
            bytes: &bytes,
        }];
        prod.push_named_tensors(SLOT_KIND_NAMED_BUNDLE, &refs, 4, 0, 1, Duration::from_secs(1))
            .unwrap();
        prod.close();
        mw_guards.push(TempPathGuard(p.clone()));
        mw_paths.push(p);
    }

    // Build a Rust HMAC-SHA256 signed cursor + unsigned cursor + TDBDL1 stream (8 batches)!
    let signing_key = [0xABu8; 32];
    let mut sampler = GrpoStreamSampler::new();
    let mut rid = 1u64;
    for g in 0..8u64 {
        for k in 0..4u64 {
            sampler
                .ingest_rollout(make_grpo_rollout(rid, 700 + g, "tenant_sec", 3, k as f32 * 0.25))
                .unwrap();
            rid += 1;
        }
    }
    let cfg = GrpoSamplerConfig::new("tenant_sec", 4, 1)
        .with_min_policy_version(3)
        .with_cursor_signing_key(signing_key);
    let (stream_wire, batches) = sampler.stream_rank_to_tdbdl1(&cfg, 0, 1, 4, 777).unwrap();
    assert_eq!(batches.len(), 8);
    // Signed cursor after batch 3 -> seq_cursor == 4 (batches 0..=3 consumed, resume at 4..=7!)
    let signed_cursor = batches[3].cursor_token.clone();
    let unsigned_cursor = batches[3].next_cursor.encode_token(None);

    // Also build a signed cursor for rank=1/world_size=2 to test mismatch checks
    let cursor_r1 = DistributedStreamCursor {
        epoch: 4,
        rank: 1,
        world_size: 2,
        seq_cursor: 2,
        groups_consumed: 2,
        seed: 777,
        tenant_id: "tenant_sec".into(),
        min_policy_version: 3,
        partition_fingerprint: 12345,
    }
    .encode_token(Some(&signing_key));

    let stream_path = unique_tmp_path("py_rt_stream", "tdbdl1");
    let _stream_guard = TempPathGuard(stream_path.clone());
    fs::write(&stream_path, &stream_wire).unwrap();

    let py_utf8_out_path = unique_tmp_path("py_rt_utf8", "tdbdl1");
    let _py_utf8_guard = TempPathGuard(py_utf8_out_path.clone());

    let py_script = r#"
import base64
import json
import struct
import sys
import types

sys.path.insert(0, sys.argv[1])
ring0, ring1, ring2, ring3 = sys.argv[2:6]
ray0, ray1, ray2, ray3 = sys.argv[6:10]
mw0, mw1, mw2, mw3 = sys.argv[10:14]
stream_path = sys.argv[14]
signed_cursor = sys.argv[15]
unsigned_cursor = sys.argv[16]
cursor_r1 = sys.argv[17]
py_utf8_out = sys.argv[18]
signing_key = bytes([0xAB] * 32)
wrong_key = bytes([0xCD] * 32)

import trajectdb_dlpack as td

# ── [P1]: TrajectDbRlvrIterableDataset._iter_ring ────────────────────────────────────────────────
# 1a. Reject num_workers > 1 on a single SPSC ring_path string!
ds_bad_spsc = td.TrajectDbRlvrIterableDataset(
    ring_path=ring0, rank=0, world_size=1, epoch=4, _worker_info_override=(0, 2)
)
try:
    list(ds_bad_spsc)
    raise AssertionError("expected ValueError for num_workers > 1 on single SPSC ring_path")
except ValueError as e:
    assert "SPSC" in str(e) or "num_workers" in str(e)

# 1b. list/tuple ring_path with 1 worker iterates ALL 4 rings (zero silent drop!)
ds_all4 = td.TrajectDbRlvrIterableDataset(
    ring_path=[ring0, ring1, ring2, ring3], rank=0, world_size=1, epoch=4
)
all4_tags = []
for b in ds_all4:
    with b:
        all4_tags.extend(b["tag"].read_flat())
assert sorted(all4_tags) == [0, 1, 100, 101, 200, 201, 300, 301], f"dropped ring data: {all4_tags}"

# 1c. list/tuple ring_path with 2 workers partitions rp[wid::2] (0 dup, 0 drop!)
mw_tags = []
for wid in (0, 1):
    ds_mw = td.TrajectDbRlvrIterableDataset(
        ring_path=[mw0, mw1, mw2, mw3], rank=0, world_size=1, epoch=4, _worker_info_override=(wid, 2)
    )
    w_tags = []
    for b in ds_mw:
        with b:
            w_tags.extend(b["tag"].read_flat())
    assert len(w_tags) == 2
    mw_tags.extend(w_tags)
assert sorted(mw_tags) == [2000, 2001, 2002, 2003], f"unexpected mw_tags: {mw_tags}"

# 1d. dict ring_path must look up strictly rp.get(eff_rank) when rank != 0 or world_size != 1
ds_dict_r1 = td.TrajectDbRlvrIterableDataset(
    ring_path={0: ray0}, rank=1, world_size=2, epoch=4
)
try:
    list(ds_dict_r1)
    raise AssertionError("rank=1/world_size=2 without an assigned ring must raise ValueError!")
except ValueError as e:
    assert "no ring_path assigned" in str(e), f"unexpected ValueError: {e}"

# ── [P2]: Cursor binding validation, _last_batch_seq init, and epoch auto-reset ─────────────────
with open(stream_path, "rb") as f:
    raw_stream = f.read()

# 2a. Mismatched tenant_id, rank, world_size, epoch rejected in __init__!
for kwargs in (
    dict(tenant_id="wrong_tenant", rank=0, world_size=1, epoch=4, cursor=signed_cursor),
    dict(tenant_id="tenant_sec", rank=0, world_size=1, epoch=5, cursor=signed_cursor),
    dict(tenant_id="tenant_sec", rank=0, world_size=2, epoch=4, cursor=cursor_r1),
    dict(tenant_id="tenant_sec", rank=1, world_size=2, epoch=4, cursor=signed_cursor),
):
    try:
        td.TrajectDbRlvrIterableDataset(stream_bytes=raw_stream, **kwargs)
        raise AssertionError(f"expected ValueError for mismatched cursor kwargs={kwargs}")
    except ValueError:
        pass

# 2b. Passing valid cursor in __init__ initializes _last_batch_seq = seq_cursor - 1 == 3 -> yields [4,5,6,7]!
ds_cur = td.TrajectDbRlvrIterableDataset(
    stream_bytes=raw_stream,
    tenant_id="tenant_sec",
    rank=0,
    world_size=1,
    epoch=4,
    cursor=signed_cursor,
    cursor_signing_key=signing_key,
)
cur_seqs = []
for b in ds_cur:
    with b:
        cur_seqs.append(b.batch_seq)
assert cur_seqs == [4, 5, 6, 7], f"expected [4,5,6,7] resuming from cursor, got {cur_seqs}"

# 2c. Epoch advancement via set_epoch(5) resets cursor/_last_batch_seq -> yields all [0..7]!
ds_cur.set_epoch(5)
assert ds_cur.cursor is None
ep5_seqs = []
for b in ds_cur:
    with b:
        ep5_seqs.append(b.batch_seq)
assert ep5_seqs == list(range(8)), f"expected full epoch after set_epoch, got {ep5_seqs}"

# 2d. Direct mutation `ds.epoch = 6` auto-resets at __iter__ start -> yields all [0..7]!
ds_cur.epoch = 6
ep6_seqs = []
for b in ds_cur:
    with b:
        ep6_seqs.append(b.batch_seq)
assert ep6_seqs == list(range(8)), f"expected full epoch after direct ds.epoch=6, got {ep6_seqs}"

# 2e. load_state_dict validates binding AND syncs _last_batch_seq = max(last_batch_seq, seq_cursor - 1)
ds_lsd = td.TrajectDbRlvrIterableDataset(
    stream_bytes=raw_stream, tenant_id="tenant_sec", rank=0, world_size=1, epoch=4
)
for bad_state in (
    {"version": 1, "epoch": 4, "rank": 0, "world_size": 1, "tenant_id": "evil", "cursor": signed_cursor},
    {"version": 1, "epoch": 9, "rank": 0, "world_size": 1, "tenant_id": "tenant_sec", "cursor": signed_cursor},
    {"version": 1, "epoch": 4, "rank": 1, "world_size": 2, "tenant_id": "tenant_sec", "cursor": cursor_r1},
):
    try:
        ds_lsd.load_state_dict(bad_state)
        raise AssertionError(f"expected ValueError for bad state {bad_state}")
    except ValueError:
        pass

ds_lsd.load_state_dict({
    "version": 1,
    "epoch": 4,
    "rank": 0,
    "world_size": 1,
    "tenant_id": "tenant_sec",
    "cursor": signed_cursor,
    "last_batch_seq": -1,
})
lsd_seqs = []
for b in ds_lsd:
    with b:
        lsd_seqs.append(b.batch_seq)
assert lsd_seqs == [4, 5, 6, 7], f"expected [4,5,6,7] after load_state_dict cursor sync, got {lsd_seqs}"

# ── [P3]: TrajectDbGrainSource repeated __getitem__ on preloaded batches ────────────────────────
pre_b0, _ = td.decode_dlpack_stream_frame(raw_stream)
# Install lightweight fake numpy if numpy is not installed so framework="numpy" always runs!
_had_numpy = "numpy" in sys.modules
try:
    import numpy as _np  # noqa: F401
    _installed_fake_np = False
except ImportError:
    _fake_np = types.ModuleType("numpy")
    def _fake_from_dlpack(view):
        cap = view.__dlpack__(max_version=(1, 0))
        c = td.consume_dlpack_capsule(cap)
        vals = view.read_flat()
        del cap
        c["release"]()
        return list(vals)
    _fake_np.from_dlpack = _fake_from_dlpack
    sys.modules["numpy"] = _fake_np
    _installed_fake_np = True

try:
    grain_pre = td.TrajectDbGrainSource(batches=[pre_b0], framework="numpy")
    first_hit = grain_pre[0]
    second_hit = grain_pre[0]
    third_hit = grain_pre[0]
    assert set(first_hit.keys()) == set(second_hit.keys()) == set(third_hit.keys())
finally:
    pre_b0.release()
    if _installed_fake_np and not _had_numpy:
        sys.modules.pop("numpy", None)

# ── [P4]: TrajectDbRayDatasource dict partitioning when keys != 0..parallelism ──────────────────
ray_ds = td.TrajectDbRayDatasource(
    ring_paths={10: ray0, 20: ray1, 30: ray2, 40: ray3}, epoch=4
)
ray_tasks = ray_ds.get_read_tasks(parallelism=2)
assert len(ray_tasks) == 2
assert ray_tasks[0].metadata["num_blocks"] == 2
assert ray_tasks[1].metadata["num_blocks"] == 2
ray_vals = []
for t in ray_tasks:
    for b in t():
        with b:
            ray_vals.extend(b["tag"].read_flat())
assert sorted(ray_vals) == [1000, 1001, 1002, 1003], f"Ray dropped dict rings: {ray_vals}"

# ── [P5]: logical_bytes == t_len, contiguous strides, DLDataType.struct_format, _read_exact ─────
# 5a. encode_dlpack_stream_frame rejects byte len != logical_bytes
try:
    td.encode_dlpack_stream_frame([("x", td.DLDataType(td.KDL_FLOAT, 32, 1), (2,), b"\x00" * 16)])
    raise AssertionError("expected ValueError when raw_data len != logical_bytes")
except ValueError:
    pass

# 5b. decode_dlpack_stream_frame rejects non-contiguous strides AND byte_len != logical_bytes
good_frame = bytearray(
    td.encode_dlpack_stream_frame(
        [("m", td.DLDataType(td.KDL_FLOAT, 32, 1), (2, 2), struct.pack("<4f", 1.0, 2.0, 3.0, 4.0))]
    )
)
# Mutate strides from (2, 1) to transposed (1, 2) and recompute CRC32C
bad_strides = bytearray(good_frame)
struct.pack_into("<II", bad_strides, 64 + 96, 1, 2)
struct.pack_into("<I", bad_strides, 40, 0)
struct.pack_into("<I", bad_strides, 40, td.crc32c(bad_strides))
try:
    td.decode_dlpack_stream_frame(bad_strides)
    raise AssertionError("expected ValueError for non-contiguous strides")
except ValueError:
    pass

# 5c. DLDataType.struct_format raises ValueError (NOT KeyError!) for unknown bit widths / lanes
for bad_dt in (
    td.DLDataType(td.KDL_INT, 24, 1),
    td.DLDataType(td.KDL_UINT, 128, 1),
    td.DLDataType(td.KDL_FLOAT, 32, 2),
):
    try:
        _ = bad_dt.struct_format
        raise AssertionError(f"expected ValueError for {bad_dt}")
    except ValueError:
        pass

# 5d. _read_exact chunks stream.read() to <= 1 MiB per call!
class _RecordingStream:
    def __init__(self):
        self.calls = []
    def read(self, n):
        self.calls.append(n)
        return b""  # immediate EOF after checking requested read size

rec = _RecordingStream()
got = td._read_exact(rec, 100 * 1024 * 1024)
assert got == b""
assert rec.calls == [1024 * 1024], f"_read_exact did not chunk to 1 MiB: {rec.calls}"

# ── [P6]: Hardened verify_cursor_token (HMAC-SHA256 + strict regex + types) ─────────────────────
verified = td.verify_cursor_token(signed_cursor, signing_key=signing_key)
assert verified["signed"] is True
assert verified["tenant_id"] == "tenant_sec"
assert verified["seq_cursor"] == 4

# Wrong signing key -> rejected!
try:
    td.verify_cursor_token(signed_cursor, signing_key=wrong_key)
    raise AssertionError("expected ValueError for wrong HMAC signing_key")
except ValueError:
    pass

# Unsigned cursor when signing_key provided -> rejected!
try:
    td.verify_cursor_token(unsigned_cursor, signing_key=signing_key)
    raise AssertionError("expected ValueError for unsigned cursor with signing_key")
except ValueError:
    pass

def _forge_cursor(obj_dict, *, crc_override=None, mac_override=None):
    raw = json.dumps(obj_dict, separators=(",", ":")).encode("utf-8")
    b64 = base64.b64encode(raw).decode("ascii")
    crc_hex = crc_override if crc_override is not None else f"{td.crc32c_append(td.crc32c(b'TDBCUR01.'), raw):08x}"
    if mac_override is not None:
        return f"TDBCUR01.{b64}.{crc_hex}.{mac_override}"
    return f"TDBCUR01.{b64}.{crc_hex}"

base_obj = {
    "v": 1, "epoch": "4", "rank": 0, "world_size": 1, "seq_cursor": "1",
    "groups_consumed": "1", "seed": "7", "tenant_id": "t", "min_policy_version": "0",
    "partition_fingerprint": "1",
}
bad_tokens = [
    _forge_cursor(base_obj, crc_override="+0000001"),
    _forge_cursor(base_obj, crc_override="0x000001"),
    _forge_cursor(base_obj, crc_override=" 0000001"),
    _forge_cursor(base_obj, mac_override="z" * 64),
    _forge_cursor({**base_obj, "v": True}),
    _forge_cursor({**base_obj, "rank": True}),
    _forge_cursor({**base_obj, "epoch": -1}),
    _forge_cursor({**base_obj, "tenant_id": None}),
    _forge_cursor({**base_obj, "tenant_id": 12345}),
    _forge_cursor({**base_obj, "tenant_id": ""}),
    _forge_cursor({**base_obj, "seq_cursor": "1.5"}),
]
for bt in bad_tokens:
    try:
        td.verify_cursor_token(bt)
        raise AssertionError(f"expected ValueError for malformed cursor: {bt}")
    except ValueError:
        pass

# ── [D7] Python: UTF-8 char-boundary truncation in Python encode_dlpack_stream_frame ────────────
u_name1 = "a" * 31 + "\u00e9"       # 33 UTF-8 bytes
u_name2 = "x" + "\U0001f680" * 9    # 37 UTF-8 bytes (4-byte emoji split at byte 32)
utf8_frame = td.encode_dlpack_stream_frame(
    [
        (u_name1, td.DLDataType(td.KDL_FLOAT, 32, 1), (1,), struct.pack("<f", 1.5)),
        (u_name2, td.DLDataType(td.KDL_FLOAT, 32, 1), (1,), struct.pack("<f", 2.5)),
    ]
)
dec_utf8, _ = td.decode_dlpack_stream_frame(utf8_frame)
with dec_utf8:
    assert dec_utf8.keys() == ["a" * 31, "x" + "\U0001f680" * 7], f"bad utf8 keys: {dec_utf8.keys()}"
with open(py_utf8_out, "wb") as f:
    f.write(utf8_frame)

assert td.active_dlpack_exports() == 0
print("PYTHON_HARDENING_ALL_OK")
"#;

    let output = Command::new("python3")
        .arg("-c")
        .arg(py_script)
        .arg(&sdk_dir)
        .arg(&ring_paths[0])
        .arg(&ring_paths[1])
        .arg(&ring_paths[2])
        .arg(&ring_paths[3])
        .arg(&ray_paths[0])
        .arg(&ray_paths[1])
        .arg(&ray_paths[2])
        .arg(&ray_paths[3])
        .arg(&mw_paths[0])
        .arg(&mw_paths[1])
        .arg(&mw_paths[2])
        .arg(&mw_paths[3])
        .arg(&stream_path)
        .arg(&signed_cursor)
        .arg(&unsigned_cursor)
        .arg(&cursor_r1)
        .arg(&py_utf8_out_path)
        .output()
        .expect("failed to execute python3");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "Python adversarial test suite failed!\nstatus={:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
    assert!(
        stdout.contains("PYTHON_HARDENING_ALL_OK"),
        "missing success sentinel; stdout={stdout}"
    );

    // Cross-language check: decode Python's UTF-8 truncated TDBDL1 frame directly in Rust!
    let py_utf8_bytes = fs::read(&py_utf8_out_path).unwrap();
    let rust_dec = decode_dlpack_stream_frame(&py_utf8_bytes).unwrap();
    assert_eq!(rust_dec.tensors.len(), 2);
    assert_eq!(rust_dec.tensors[0].0, "a".repeat(31));
    assert_eq!(rust_dec.tensors[1].0, format!("x{}", "🚀".repeat(7)));
}
