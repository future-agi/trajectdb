#![no_main]
use libfuzzer_sys::fuzz_target;

use trajectdb::codec::video_gop::{
    convert_frame_to_isobmff_sample, is_av1_frame_keyframe, parse_and_validate_mp4_boxes,
    parse_annex_b_nals, parse_av1_obus, parse_av1_sequence_header, parse_avcc_nals, parse_h264_sps,
    parse_h265_nal_header, parse_h265_sps, read_av1_leb128, unescape_rbsp, MultiCamRigIndex,
    VideoCodec, VideoGopIndex, VideoTrackMetadata,
};

fuzz_target!(|data: &[u8]| {
    // 1. H.264 / H.265 Annex-B & AVCC NAL parsing + RBSP unescaping + SPS decoders
    let _ = unescape_rbsp(data);
    let nals = parse_annex_b_nals(data);
    for nal in nals.iter().take(16) {
        let _ = parse_h264_sps(nal.payload);
        let _ = parse_h265_nal_header(nal.payload);
        let _ = parse_h265_sps(nal.payload);
    }
    let _ = parse_avcc_nals(data, 4);
    let _ = parse_avcc_nals(data, 2);
    let _ = parse_h264_sps(data);
    let _ = parse_h265_nal_header(data);
    let _ = parse_h265_sps(data);

    // 2. AV1 LEB128, OBU framing, Sequence Header & keyframe detector
    let _ = read_av1_leb128(data);
    if let Ok(obus) = parse_av1_obus(data) {
        for obu in obus.iter().take(16) {
            let _ = parse_av1_sequence_header(obu.payload);
            let _ = is_av1_frame_keyframe(obu.payload, false);
            let _ = is_av1_frame_keyframe(obu.payload, true);
        }
    }
    let _ = parse_av1_sequence_header(data);
    let _ = is_av1_frame_keyframe(data, false);

    // 3. ISO BMFF / fMP4 box parser & validator
    let _ = parse_and_validate_mp4_boxes(data);

    // 4. Binary GOP index & Multi-Cam Rig deserialization + parameter set ingestion
    let _ = VideoGopIndex::decode_bin(data);
    let _ = MultiCamRigIndex::decode_bin(data);

    for codec in [VideoCodec::H264, VideoCodec::H265, VideoCodec::Av1] {
        let mut meta = VideoTrackMetadata::new(1, "fuzz_cam", codec);
        let _ = meta.ingest_parameter_sets(data);
        let _ = convert_frame_to_isobmff_sample(codec, data);
    }
});
