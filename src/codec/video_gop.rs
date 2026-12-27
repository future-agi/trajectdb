//! Pure-Rust Bitstream-Accurate Video GOP Indexer, Multi-Camera Synchronized Slicer,
//! and Zero-Transcode ISO/IEC 14496-12 Fragmented MP4 (`fMP4`) Muxer.
//!
//! Engineered for autonomous-vehicle and embodied-robotics multi-camera pipelines:
//! - **H.264 / AVC (ISO/IEC 14496-10)**: Annex-B (`00 00 01` / `00 00 00 01`) & AVCC parser,
//!   emulation-prevention (`00 00 03`) RBSP unescaping, Exp-Golomb (`ue(v)` / `se(v)`) bitstream
//!   reader, and full SPS decoding (`profile_idc`, `constraint_set_flags`, `level_idc`, coded &
//!   cropped `width` × `height`, `frame_mbs_only_flag`, chroma format, bit depth).
//! - **H.265 / HEVC (ISO/IEC 23008-2)**: Annex-B & HVCC 2-byte NAL header parser (`VPS`/`SPS`/
//!   `PPS`/`IDR_W_RADL`/`IDR_N_LP`/`CRA_NUT`/`TRAIL_N/R`) and full HEVC SPS `profile_tier_level` +
//!   conformance window decoding.
//! - **AV1 OBU (Open Bitstream Unit)**: OBU header + extension + LEB128 size parser, full
//!   `OBU_SEQUENCE_HEADER` decoding (`seq_profile`, `seq_level_idx_0`, `seq_tier_0`, `max_frame_width`
//!   × `max_frame_height`, color config), and `OBU_FRAME` / `OBU_FRAME_HEADER` keyframe detection.
//! - **O(log G) Keyframe-Aligned GOP Seek Table (`VideoGopIndex`)**: binary search to the exact
//!   preceding random-access keyframe through `end_ns` (guaranteed zero decode artifacts), plus
//!   compact CRC32C-verified binary persistence (`VGOP01`) with strict DoS caps.
//! - **Zero-Transcode ISO-BMFF Fragmented MP4 Muxer (`mux_slice_to_fmp4`)**: emits spec-compliant
//!   `ftyp` + `moov` (`mvhd`, `trak`/`tkhd`/`mdia`/`mdhd`/`hdlr`/`minf`/`vmhd`/`dinf`/`dref`/`stbl`/
//!   `stsd` with real `avcC`/`hvcC`/`av1C`, `mvex`/`mehd`/`trex`) + `moof` (`mfhd`, `traf`/`tfhd`/
//!   `tfdt`/`trun`) + `mdat` boxes with verified `data_offset` and built-in strict box-tree validator.
//! - **Multi-Camera N-Rig Synchronized Slicer (`MultiCamRigIndex`)**: aligns all N cameras (e.g.,
//!   an 8-camera vehicle rig) to a shared keyframe-backed `[start_ns, end_ns]` incident window.

use std::collections::BTreeMap;

use crate::crypto::crc32c::crc32c;
use crate::error::{DbError, Result};

/// Binary serialization magic for [`VideoGopIndex`].
pub const VGOP_MAGIC: &[u8; 6] = b"VGOP01";
/// Binary serialization magic for [`MultiCamRigIndex`].
pub const MCRG_MAGIC: &[u8; 6] = b"MCRG01";
/// Wire format version for `VGOP01` / `MCRG01`.
pub const VGOP_VERSION: u8 = 1;

/// Default ISO-BMFF media timescale (90 kHz MPEG/RTP standard clock).
pub const DEFAULT_VIDEO_TIMESCALE: u32 = 90_000;

/// Strict DoS caps on binary decode and parsing.
pub const MAX_VGOP_GOPS: usize = 1_000_000;
pub const MAX_VGOP_FRAMES_PER_GOP: usize = 100_000;
pub const MAX_VGOP_TOTAL_FRAMES: usize = 10_000_000;
pub const MAX_VGOP_PARAM_SETS: usize = 64;
pub const MAX_VGOP_PARAM_SET_BYTES: usize = 65_536;
pub const MAX_VGOP_CAMERA_NAME_BYTES: usize = 1024;
pub const MAX_OBUS_PER_PARSE: usize = 2_000_000;
pub const MAX_MP4_SLICE_BYTES: usize = 512 * 1024 * 1024;
pub const MAX_MP4_BOXES: usize = 65_536;
pub const MAX_RIG_CAMERAS: usize = 256;

// ============================================================================
// 1. Emulation-Prevention Unescaping & Exp-Golomb Bitstream Reader
// ============================================================================

/// Remove ISO/IEC 14496-10 / 23008-2 emulation-prevention three-bytes (`00 00 03` -> `00 00`).
pub fn unescape_rbsp(nal_payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(nal_payload.len());
    let mut zeros = 0usize;
    for &b in nal_payload {
        if zeros >= 2 && b == 0x03 {
            zeros = 0;
            continue;
        }
        if b == 0x00 {
            zeros += 1;
        } else {
            zeros = 0;
        }
        out.push(b);
    }
    out
}

/// Insert emulation-prevention bytes (`00 00 00..=03` -> `00 00 03 00..=03`) when constructing
/// valid H.264/H.265 NAL payloads from raw RBSP bytes.
pub fn escape_rbsp(rbsp: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(rbsp.len() + rbsp.len() / 16);
    let mut zeros = 0usize;
    for &b in rbsp {
        if zeros == 2 && b <= 0x03 {
            out.push(0x03);
            zeros = 0;
        }
        out.push(b);
        if b == 0x00 {
            zeros += 1;
        } else {
            zeros = 0;
        }
    }
    out
}

/// MSB-first bit-level reader supporting fixed-width bits and H.264/H.265/AV1 Exp-Golomb (`ue(v)` / `se(v)` / `uvlc()`).
#[derive(Debug, Clone)]
pub struct BitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    #[inline]
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }

    #[inline]
    pub fn bit_position(&self) -> usize {
        self.bit_pos
    }

    #[inline]
    pub fn bits_remaining(&self) -> usize {
        self.data.len().saturating_mul(8).saturating_sub(self.bit_pos)
    }

    #[inline]
    pub fn read_bit(&mut self) -> Result<u8> {
        let byte_idx = self.bit_pos >> 3;
        if byte_idx >= self.data.len() {
            return Err(DbError::Codec("unexpected EOF in bitstream reader".into()));
        }
        let bit_in_byte = 7 - (self.bit_pos & 7);
        let bit = (self.data[byte_idx] >> bit_in_byte) & 1;
        self.bit_pos += 1;
        Ok(bit)
    }

    pub fn read_bits(&mut self, n: u8) -> Result<u32> {
        if n > 32 {
            return Err(DbError::InvalidArgument(format!(
                "read_bits width {n} exceeds 32"
            )));
        }
        if n == 0 {
            return Ok(0);
        }
        if self.bits_remaining() < n as usize {
            return Err(DbError::Codec("unexpected EOF reading bits".into()));
        }
        let mut val = 0u32;
        for _ in 0..n {
            val = (val << 1) | (self.read_bit()? as u32);
        }
        Ok(val)
    }

    pub fn read_bits_u64(&mut self, n: u8) -> Result<u64> {
        if n > 64 {
            return Err(DbError::InvalidArgument(format!(
                "read_bits_u64 width {n} exceeds 64"
            )));
        }
        if n == 0 {
            return Ok(0);
        }
        if self.bits_remaining() < n as usize {
            return Err(DbError::Codec("unexpected EOF reading 64-bit field".into()));
        }
        let mut val = 0u64;
        for _ in 0..n {
            val = (val << 1) | (self.read_bit()? as u64);
        }
        Ok(val)
    }

    pub fn skip_bits(&mut self, n: usize) -> Result<()> {
        if self.bits_remaining() < n {
            return Err(DbError::Codec("unexpected EOF skipping bits".into()));
        }
        self.bit_pos += n;
        Ok(())
    }

    /// Unsigned Exp-Golomb `ue(v)` per ISO/IEC 14496-10 §9.1.
    pub fn read_ue(&mut self) -> Result<u32> {
        let mut leading_zeros = 0u32;
        while self.read_bit()? == 0 {
            leading_zeros += 1;
            if leading_zeros > 31 {
                return Err(DbError::Codec(
                    "Exp-Golomb ue(v) overflow (>31 leading zeros)".into(),
                ));
            }
        }
        if leading_zeros == 0 {
            return Ok(0);
        }
        let suffix = self.read_bits(leading_zeros as u8)? as u64;
        let code_num = ((1u64 << leading_zeros) - 1) + suffix;
        u32::try_from(code_num)
            .map_err(|_| DbError::Codec("Exp-Golomb ue(v) exceeded u32::MAX".into()))
    }

    /// Signed Exp-Golomb `se(v)` per ISO/IEC 14496-10 §9.1.1.
    pub fn read_se(&mut self) -> Result<i32> {
        let code_num = self.read_ue()? as i64;
        let signed = if code_num == 0 {
            0
        } else if code_num & 1 == 1 {
            (code_num + 1) / 2
        } else {
            -(code_num / 2)
        };
        i32::try_from(signed)
            .map_err(|_| DbError::Codec("Exp-Golomb se(v) exceeded i32 range".into()))
    }

    /// AV1 `uvlc()` variable-length integer per AV1 Spec §4.10.3.
    pub fn read_av1_uvlc(&mut self) -> Result<u32> {
        let mut leading_zeros = 0u32;
        loop {
            let done = self.read_bit()?;
            if done == 1 {
                break;
            }
            leading_zeros += 1;
            if leading_zeros > 64 {
                return Err(DbError::Codec(
                    "AV1 uvlc() leading zeros exceeded DoS cap (64)".into(),
                ));
            }
        }
        if leading_zeros >= 32 {
            return Ok(u32::MAX);
        }
        if leading_zeros == 0 {
            return Ok(0);
        }
        let value = self.read_bits(leading_zeros as u8)?;
        let base = (1u64 << leading_zeros) - 1;
        Ok((base + value as u64).min(u32::MAX as u64) as u32)
    }
}

// ============================================================================
// 2. Codec Enum & Annex-B / AVCC Framing
// ============================================================================

/// Supported hardware video codecs for zero-transcode GOP indexing and fMP4 slicing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum VideoCodec {
    H264 = 1,
    H265 = 2,
    Av1 = 3,
}

impl VideoCodec {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::H264),
            2 => Some(Self::H265),
            3 => Some(Self::Av1),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::H264 => "h264",
            Self::H265 => "h265",
            Self::Av1 => "av1",
        }
    }

    pub fn from_str_name(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "h264" | "avc" | "avc1" => Ok(Self::H264),
            "h265" | "hevc" | "hvc1" | "hev1" => Ok(Self::H265),
            "av1" | "av01" => Ok(Self::Av1),
            other => Err(DbError::InvalidArgument(format!(
                "unsupported video codec '{other}' (expected h264, h265, or av1)"
            ))),
        }
    }

    pub fn isobmff_sample_entry_fourcc(self) -> [u8; 4] {
        match self {
            Self::H264 => *b"avc1",
            Self::H265 => *b"hvc1",
            Self::Av1 => *b"av01",
        }
    }

    pub fn isobmff_config_box_fourcc(self) -> [u8; 4] {
        match self {
            Self::H264 => *b"avcC",
            Self::H265 => *b"hvcC",
            Self::Av1 => *b"av1C",
        }
    }
}

/// Zero-copy view of a single Annex-B NAL unit extracted from an elementary stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnnexBNal<'a> {
    /// Byte offset of the Annex-B start code (`00 00 01` or `00 00 00 01`).
    pub start_code_offset: usize,
    /// Length of the start code prefix (`3` or `4`).
    pub start_code_len: usize,
    /// Byte offset of the NAL header byte (first byte of `payload`).
    pub payload_offset: usize,
    /// Raw NAL bytes excluding the start code prefix.
    pub payload: &'a [u8],
}

/// Scan an Annex-B byte stream (`00 00 01` and `00 00 00 01` start codes) into individual NAL units.
pub fn parse_annex_b_nals(data: &[u8]) -> Vec<AnnexBNal<'_>> {
    let mut starts: Vec<(usize, usize)> = Vec::new();
    let len = data.len();
    let mut i = 0usize;
    while i + 2 < len {
        if data[i] == 0 && data[i + 1] == 0 {
            if i + 3 < len && data[i + 2] == 0 && data[i + 3] == 1 {
                starts.push((i, 4));
                i += 4;
                continue;
            }
            if data[i + 2] == 1 {
                starts.push((i, 3));
                i += 3;
                continue;
            }
        }
        i += 1;
    }

    let mut nals = Vec::with_capacity(starts.len());
    for idx in 0..starts.len() {
        let (sc_off, sc_len) = starts[idx];
        let payload_start = sc_off + sc_len;
        let payload_end = if idx + 1 < starts.len() {
            starts[idx + 1].0
        } else {
            len
        };
        if payload_start < payload_end {
            nals.push(AnnexBNal {
                start_code_offset: sc_off,
                start_code_len: sc_len,
                payload_offset: payload_start,
                payload: &data[payload_start..payload_end],
            });
        }
    }
    nals
}

/// Parse length-prefixed AVCC / HVCC NAL units (`length_size` in `{1, 2, 4}`).
pub fn parse_avcc_nals(data: &[u8], length_size: usize) -> Result<Vec<&[u8]>> {
    if !matches!(length_size, 1 | 2 | 4) {
        return Err(DbError::InvalidArgument(format!(
            "invalid AVCC/HVCC length_size {length_size} (expected 1, 2, or 4)"
        )));
    }
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let len_end = pos
            .checked_add(length_size)
            .ok_or_else(|| DbError::Codec("AVCC/HVCC NAL length offset overflow".into()))?;
        if len_end > data.len() {
            return Err(DbError::Codec(
                "truncated AVCC/HVCC NAL length prefix".into(),
            ));
        }
        let nal_len = match length_size {
            1 => data[pos] as usize,
            2 => u16::from_be_bytes([data[pos], data[pos + 1]]) as usize,
            4 => u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]])
                as usize,
            _ => unreachable!(),
        };
        pos = len_end;
        let nal_end = pos
            .checked_add(nal_len)
            .ok_or_else(|| DbError::Codec("AVCC/HVCC NAL payload offset overflow".into()))?;
        if nal_len == 0 || nal_end > data.len() {
            return Err(DbError::Codec(format!(
                "invalid AVCC/HVCC NAL length {nal_len} at offset {pos} (remaining {})",
                data.len().saturating_sub(pos)
            )));
        }
        out.push(&data[pos..nal_end]);
        pos = nal_end;
    }
    Ok(out)
}

#[inline]
fn starts_with_annex_b(data: &[u8]) -> bool {
    data.starts_with(&[0, 0, 1]) || data.starts_with(&[0, 0, 0, 1])
}

/// Extract NAL units from a single H.264/H.265 frame buffer, attempting exact 4-byte length-prefixed
/// AVCC/HVCC framing (with `forbidden_zero_bit == 0` validation) before falling back to Annex-B.
///
/// Trying exact AVCC/HVCC first avoids misclassifying valid AVCC/HVCC frames whose NAL length is
/// `1` (`00 00 00 01`) or `256..=511` (`00 00 01 xx`) as Annex-B start codes.
fn parse_frame_nals(codec: VideoCodec, frame_bytes: &[u8]) -> Result<Vec<&[u8]>> {
    if let Ok(avcc_nals) = parse_avcc_nals(frame_bytes, 4)
        && !avcc_nals.is_empty()
        && avcc_nals.iter().all(|nal| match codec {
            VideoCodec::H264 => !nal.is_empty() && (nal[0] & 0x80) == 0,
            VideoCodec::H265 => nal.len() >= 2 && (nal[0] & 0x80) == 0,
            VideoCodec::Av1 => false,
        })
    {
        return Ok(avcc_nals);
    }
    if starts_with_annex_b(frame_bytes) {
        return Ok(parse_annex_b_nals(frame_bytes)
            .into_iter()
            .map(|n| n.payload)
            .collect());
    }
    parse_avcc_nals(frame_bytes, 4)
}

// ============================================================================
// 3. H.264 / AVC (ISO/IEC 14496-10) NAL & SPS Parser
// ============================================================================

/// H.264 / AVC NAL unit type (5-bit field `nal[0] & 0x1F`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum H264NalType {
    NonIdrSlice,
    SliceDataA,
    SliceDataB,
    SliceDataC,
    IdrSlice,
    Sei,
    Sps,
    Pps,
    Aud,
    EndOfSeq,
    EndOfStream,
    Filler,
    SpsExt,
    Other(u8),
}

impl H264NalType {
    #[inline]
    pub fn from_byte(nal_header: u8) -> Self {
        match nal_header & 0x1F {
            1 => Self::NonIdrSlice,
            2 => Self::SliceDataA,
            3 => Self::SliceDataB,
            4 => Self::SliceDataC,
            5 => Self::IdrSlice,
            6 => Self::Sei,
            7 => Self::Sps,
            8 => Self::Pps,
            9 => Self::Aud,
            10 => Self::EndOfSeq,
            11 => Self::EndOfStream,
            12 => Self::Filler,
            13 => Self::SpsExt,
            other => Self::Other(other),
        }
    }

    #[inline]
    pub fn is_vcl(self) -> bool {
        matches!(
            self,
            Self::NonIdrSlice
                | Self::SliceDataA
                | Self::SliceDataB
                | Self::SliceDataC
                | Self::IdrSlice
        )
    }

    #[inline]
    pub fn is_keyframe(self) -> bool {
        matches!(self, Self::IdrSlice)
    }
}

/// Decoded H.264 Sequence Parameter Set (SPS) metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H264SpsInfo {
    pub profile_idc: u8,
    pub constraint_set_flags: u8,
    pub level_idc: u8,
    pub seq_parameter_set_id: u32,
    pub chroma_format_idc: u32,
    pub bit_depth_luma_minus8: u32,
    pub bit_depth_chroma_minus8: u32,
    pub pic_width_in_mbs_minus1: u32,
    pub pic_height_in_map_units_minus1: u32,
    pub frame_mbs_only_flag: bool,
    pub frame_cropping_flag: bool,
    pub crop_left: u32,
    pub crop_right: u32,
    pub crop_top: u32,
    pub crop_bottom: u32,
    /// Display width in luma samples after applying frame cropping.
    pub width: u32,
    /// Display height in luma samples after applying frame cropping and field/frame scaling.
    pub height: u32,
}

fn is_h264_high_profile(profile_idc: u8) -> bool {
    matches!(
        profile_idc,
        100 | 110 | 122 | 244 | 44 | 83 | 86 | 118 | 128 | 138 | 139 | 134 | 135
    )
}

fn skip_h264_scaling_list(br: &mut BitReader<'_>, size_of_scaling_list: usize) -> Result<()> {
    let mut last_scale = 8i32;
    let mut next_scale = 8i32;
    for _ in 0..size_of_scaling_list {
        if next_scale != 0 {
            let delta_scale = br.read_se()?;
            if !(-128..=127).contains(&delta_scale) {
                return Err(DbError::Codec(format!(
                    "H.264 scaling list delta_scale {delta_scale} out of ISO/IEC 14496-10 range [-128, 127]"
                )));
            }
            next_scale = (last_scale + delta_scale + 256).rem_euclid(256);
        }
        if next_scale != 0 {
            last_scale = next_scale;
        }
    }
    Ok(())
}

/// Decode an H.264 SPS NAL unit (starting at the NAL header byte, e.g. `0x67` / `0x27`) per
/// ISO/IEC 14496-10 §7.3.2.1.1.
pub fn parse_h264_sps(sps_nal: &[u8]) -> Result<H264SpsInfo> {
    if sps_nal.len() < 4 {
        return Err(DbError::Codec(
            "H.264 SPS NAL unit too short (need >= 4 bytes)".into(),
        ));
    }
    if H264NalType::from_byte(sps_nal[0]) != H264NalType::Sps {
        return Err(DbError::Codec(format!(
            "expected H.264 SPS NAL type 7, got {}",
            sps_nal[0] & 0x1F
        )));
    }
    let rbsp = unescape_rbsp(&sps_nal[1..]);
    let mut br = BitReader::new(&rbsp);

    let profile_idc = br.read_bits(8)? as u8;
    let constraint_set_flags = br.read_bits(8)? as u8;
    let level_idc = br.read_bits(8)? as u8;
    let seq_parameter_set_id = br.read_ue()?;

    let mut chroma_format_idc = 1u32;
    let mut separate_colour_plane_flag = 0u8;
    let mut bit_depth_luma_minus8 = 0u32;
    let mut bit_depth_chroma_minus8 = 0u32;

    if is_h264_high_profile(profile_idc) {
        chroma_format_idc = br.read_ue()?;
        if chroma_format_idc > 3 {
            return Err(DbError::Codec(format!(
                "invalid H.264 chroma_format_idc {chroma_format_idc}"
            )));
        }
        if chroma_format_idc == 3 {
            separate_colour_plane_flag = br.read_bit()?;
        }
        bit_depth_luma_minus8 = br.read_ue()?;
        bit_depth_chroma_minus8 = br.read_ue()?;
        let _qpprime_y_zero_transform_bypass_flag = br.read_bit()?;
        let seq_scaling_matrix_present_flag = br.read_bit()?;
        if seq_scaling_matrix_present_flag == 1 {
            let count = if chroma_format_idc != 3 { 8 } else { 12 };
            for i in 0..count {
                if br.read_bit()? == 1 {
                    skip_h264_scaling_list(&mut br, if i < 6 { 16 } else { 64 })?;
                }
            }
        }
    }

    let _log2_max_frame_num_minus4 = br.read_ue()?;
    let pic_order_cnt_type = br.read_ue()?;
    match pic_order_cnt_type {
        0 => {
            let _log2_max_pic_order_cnt_lsb_minus4 = br.read_ue()?;
        }
        1 => {
            let _delta_pic_order_always_zero_flag = br.read_bit()?;
            let _offset_for_non_ref_pic = br.read_se()?;
            let _offset_for_top_to_bottom_field = br.read_se()?;
            let num_ref_frames_in_poc_cycle = br.read_ue()?;
            if num_ref_frames_in_poc_cycle > 256 {
                return Err(DbError::Codec(
                    "H.264 num_ref_frames_in_pic_order_cnt_cycle exceeds 256".into(),
                ));
            }
            for _ in 0..num_ref_frames_in_poc_cycle {
                let _ = br.read_se()?;
            }
        }
        2 => {}
        other => {
            return Err(DbError::Codec(format!(
                "invalid H.264 pic_order_cnt_type {other}"
            )));
        }
    }

    let _max_num_ref_frames = br.read_ue()?;
    let _gaps_in_frame_num_value_allowed_flag = br.read_bit()?;
    let pic_width_in_mbs_minus1 = br.read_ue()?;
    let pic_height_in_map_units_minus1 = br.read_ue()?;
    let frame_mbs_only_flag = br.read_bit()?;
    if frame_mbs_only_flag == 0 {
        let _mb_adaptive_frame_field_flag = br.read_bit()?;
    }
    let _direct_8x8_inference_flag = br.read_bit()?;
    let frame_cropping_flag = br.read_bit()?;

    let (crop_left, crop_right, crop_top, crop_bottom) = if frame_cropping_flag == 1 {
        (br.read_ue()?, br.read_ue()?, br.read_ue()?, br.read_ue()?)
    } else {
        (0, 0, 0, 0)
    };

    let chroma_array_type = if separate_colour_plane_flag == 0 {
        chroma_format_idc
    } else {
        0
    };
    let (sub_width_c, sub_height_c) = match chroma_format_idc {
        1 => (2u32, 2u32),
        2 => (2u32, 1u32),
        _ => (1u32, 1u32),
    };
    let frame_factor = 2u32 - frame_mbs_only_flag as u32;
    let (crop_unit_x, crop_unit_y) = if chroma_array_type == 0 {
        (1u32, frame_factor)
    } else {
        (sub_width_c, sub_height_c * frame_factor)
    };

    let coded_width = pic_width_in_mbs_minus1
        .checked_add(1)
        .and_then(|v| v.checked_mul(16))
        .ok_or_else(|| DbError::Codec("H.264 coded width overflow".into()))?;
    let coded_height = pic_height_in_map_units_minus1
        .checked_add(1)
        .and_then(|v| v.checked_mul(16))
        .and_then(|v| v.checked_mul(frame_factor))
        .ok_or_else(|| DbError::Codec("H.264 coded height overflow".into()))?;

    let crop_x = crop_left
        .checked_add(crop_right)
        .and_then(|v| v.checked_mul(crop_unit_x))
        .ok_or_else(|| DbError::Codec("H.264 horizontal crop overflow".into()))?;
    let crop_y = crop_top
        .checked_add(crop_bottom)
        .and_then(|v| v.checked_mul(crop_unit_y))
        .ok_or_else(|| DbError::Codec("H.264 vertical crop overflow".into()))?;

    let width = coded_width
        .checked_sub(crop_x)
        .filter(|&w| w > 0)
        .ok_or_else(|| DbError::Codec("H.264 invalid cropped width".into()))?;
    let height = coded_height
        .checked_sub(crop_y)
        .filter(|&h| h > 0)
        .ok_or_else(|| DbError::Codec("H.264 invalid cropped height".into()))?;

    Ok(H264SpsInfo {
        profile_idc,
        constraint_set_flags,
        level_idc,
        seq_parameter_set_id,
        chroma_format_idc,
        bit_depth_luma_minus8,
        bit_depth_chroma_minus8,
        pic_width_in_mbs_minus1,
        pic_height_in_map_units_minus1,
        frame_mbs_only_flag: frame_mbs_only_flag == 1,
        frame_cropping_flag: frame_cropping_flag == 1,
        crop_left,
        crop_right,
        crop_top,
        crop_bottom,
        width,
        height,
    })
}

/// Inspect whether an H.264 VCL slice NAL begins a new frame (`first_mb_in_slice == 0`).
fn h264_slice_is_first_in_pic(nal: &[u8]) -> bool {
    if nal.len() < 2 {
        return true;
    }
    // `first_mb_in_slice = ue(v) == 0` iff the very first bit of RBSP byte 0 is `1`.
    (nal[1] & 0x80) != 0
}

// ============================================================================
// 4. H.265 / HEVC (ISO/IEC 23008-2) NAL & SPS Parser
// ============================================================================

/// H.265 / HEVC NAL unit type (6-bit field `(b0 >> 1) & 0x3F`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum H265NalType {
    TrailN,
    TrailR,
    TsaN,
    TsaR,
    StsaN,
    StsaR,
    RadlN,
    RadlR,
    RaslN,
    RaslR,
    BlaWLp,
    BlaWRadl,
    BlaNLp,
    IdrWRadl,
    IdrNLp,
    CraNut,
    Vps,
    Sps,
    Pps,
    Aud,
    Eos,
    Eob,
    Filler,
    PrefixSei,
    SuffixSei,
    Other(u8),
}

impl H265NalType {
    #[inline]
    pub fn from_raw(raw: u8) -> Self {
        match raw & 0x3F {
            0 => Self::TrailN,
            1 => Self::TrailR,
            2 => Self::TsaN,
            3 => Self::TsaR,
            4 => Self::StsaN,
            5 => Self::StsaR,
            6 => Self::RadlN,
            7 => Self::RadlR,
            8 => Self::RaslN,
            9 => Self::RaslR,
            16 => Self::BlaWLp,
            17 => Self::BlaWRadl,
            18 => Self::BlaNLp,
            19 => Self::IdrWRadl,
            20 => Self::IdrNLp,
            21 => Self::CraNut,
            32 => Self::Vps,
            33 => Self::Sps,
            34 => Self::Pps,
            35 => Self::Aud,
            36 => Self::Eos,
            37 => Self::Eob,
            38 => Self::Filler,
            39 => Self::PrefixSei,
            40 => Self::SuffixSei,
            other => Self::Other(other),
        }
    }

    #[inline]
    pub fn to_raw(self) -> u8 {
        match self {
            Self::TrailN => 0,
            Self::TrailR => 1,
            Self::TsaN => 2,
            Self::TsaR => 3,
            Self::StsaN => 4,
            Self::StsaR => 5,
            Self::RadlN => 6,
            Self::RadlR => 7,
            Self::RaslN => 8,
            Self::RaslR => 9,
            Self::BlaWLp => 16,
            Self::BlaWRadl => 17,
            Self::BlaNLp => 18,
            Self::IdrWRadl => 19,
            Self::IdrNLp => 20,
            Self::CraNut => 21,
            Self::Vps => 32,
            Self::Sps => 33,
            Self::Pps => 34,
            Self::Aud => 35,
            Self::Eos => 36,
            Self::Eob => 37,
            Self::Filler => 38,
            Self::PrefixSei => 39,
            Self::SuffixSei => 40,
            Self::Other(v) => v & 0x3F,
        }
    }

    #[inline]
    pub fn is_vcl(self) -> bool {
        self.to_raw() < 32
    }

    /// Random-access IRAP keyframe NAL types (`IDR_W_RADL`, `IDR_N_LP`, `CRA_NUT`, `BLA_*`).
    #[inline]
    pub fn is_keyframe(self) -> bool {
        matches!(
            self,
            Self::IdrWRadl
                | Self::IdrNLp
                | Self::CraNut
                | Self::BlaWLp
                | Self::BlaWRadl
                | Self::BlaNLp
        )
    }
}

/// Parsed 2-byte H.265 / HEVC NAL header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H265NalHeader {
    pub nal_unit_type: H265NalType,
    pub nuh_layer_id: u8,
    pub nuh_temporal_id_plus1: u8,
}

/// Parse a 2-byte H.265 NAL header per ISO/IEC 23008-2 §7.3.1.2.
pub fn parse_h265_nal_header(nal: &[u8]) -> Result<H265NalHeader> {
    if nal.len() < 2 {
        return Err(DbError::Codec(
            "H.265 NAL unit too short (need >= 2 bytes)".into(),
        ));
    }
    let b0 = nal[0];
    let b1 = nal[1];
    if (b0 & 0x80) != 0 {
        return Err(DbError::Codec(
            "H.265 NAL forbidden_zero_bit is non-zero".into(),
        ));
    }
    let raw_type = (b0 >> 1) & 0x3F;
    let nuh_layer_id = ((b0 & 1) << 5) | ((b1 >> 3) & 0x1F);
    let nuh_temporal_id_plus1 = b1 & 0x07;
    Ok(H265NalHeader {
        nal_unit_type: H265NalType::from_raw(raw_type),
        nuh_layer_id,
        nuh_temporal_id_plus1,
    })
}

/// Decoded H.265 / HEVC Sequence Parameter Set (SPS) metadata for `hvcC` and dimensions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H265SpsInfo {
    pub general_profile_space: u8,
    pub general_tier_flag: u8,
    pub general_profile_idc: u8,
    pub general_profile_compatibility_flags: u32,
    pub general_constraint_indicator_flags: [u8; 6],
    pub general_level_idc: u8,
    pub chroma_format_idc: u32,
    pub bit_depth_luma_minus8: u32,
    pub bit_depth_chroma_minus8: u32,
    pub width: u32,
    pub height: u32,
}

/// Decode an H.265 SPS NAL unit (`nal_unit_type == 33`) per ISO/IEC 23008-2 §7.3.2.2.1.
pub fn parse_h265_sps(sps_nal: &[u8]) -> Result<H265SpsInfo> {
    let hdr = parse_h265_nal_header(sps_nal)?;
    if hdr.nal_unit_type != H265NalType::Sps {
        return Err(DbError::Codec(format!(
            "expected H.265 SPS NAL type 33, got {}",
            hdr.nal_unit_type.to_raw()
        )));
    }
    let rbsp = unescape_rbsp(&sps_nal[2..]);
    let mut br = BitReader::new(&rbsp);

    let _sps_video_parameter_set_id = br.read_bits(4)?;
    let sps_max_sub_layers_minus1 = br.read_bits(3)? as usize;
    let _sps_temporal_id_nesting_flag = br.read_bit()?;

    // profile_tier_level(1, sps_max_sub_layers_minus1)
    let general_profile_space = br.read_bits(2)? as u8;
    let general_tier_flag = br.read_bit()?;
    let general_profile_idc = br.read_bits(5)? as u8;
    let general_profile_compatibility_flags = br.read_bits(32)?;
    let mut general_constraint_indicator_flags = [0u8; 6];
    for slot in &mut general_constraint_indicator_flags {
        *slot = br.read_bits(8)? as u8;
    }
    let general_level_idc = br.read_bits(8)? as u8;

    let mut sub_layer_profile_present = [false; 8];
    let mut sub_layer_level_present = [false; 8];
    for i in 0..sps_max_sub_layers_minus1 {
        sub_layer_profile_present[i] = br.read_bit()? == 1;
        sub_layer_level_present[i] = br.read_bit()? == 1;
    }
    if sps_max_sub_layers_minus1 > 0 {
        for _ in sps_max_sub_layers_minus1..8 {
            let _reserved_zero_2bits = br.read_bits(2)?;
        }
    }
    for i in 0..sps_max_sub_layers_minus1 {
        if sub_layer_profile_present[i] {
            br.skip_bits(88)?;
        }
        if sub_layer_level_present[i] {
            br.skip_bits(8)?;
        }
    }

    let _sps_seq_parameter_set_id = br.read_ue()?;
    let chroma_format_idc = br.read_ue()?;
    if chroma_format_idc > 3 {
        return Err(DbError::Codec(format!(
            "invalid H.265 chroma_format_idc {chroma_format_idc}"
        )));
    }
    if chroma_format_idc == 3 {
        let _separate_colour_plane_flag = br.read_bit()?;
    }
    let pic_width_in_luma_samples = br.read_ue()?;
    let pic_height_in_luma_samples = br.read_ue()?;
    let conformance_window_flag = br.read_bit()?;
    let (win_left, win_right, win_top, win_bottom) = if conformance_window_flag == 1 {
        (br.read_ue()?, br.read_ue()?, br.read_ue()?, br.read_ue()?)
    } else {
        (0, 0, 0, 0)
    };
    let bit_depth_luma_minus8 = br.read_ue()?;
    let bit_depth_chroma_minus8 = br.read_ue()?;

    let sub_width_c = if chroma_format_idc == 1 || chroma_format_idc == 2 {
        2u32
    } else {
        1u32
    };
    let sub_height_c = if chroma_format_idc == 1 { 2u32 } else { 1u32 };

    let crop_x = win_left
        .checked_add(win_right)
        .and_then(|v| v.checked_mul(sub_width_c))
        .ok_or_else(|| DbError::Codec("H.265 horizontal conformance crop overflow".into()))?;
    let crop_y = win_top
        .checked_add(win_bottom)
        .and_then(|v| v.checked_mul(sub_height_c))
        .ok_or_else(|| DbError::Codec("H.265 vertical conformance crop overflow".into()))?;

    let width = pic_width_in_luma_samples
        .checked_sub(crop_x)
        .filter(|&w| w > 0)
        .ok_or_else(|| DbError::Codec("H.265 invalid cropped width".into()))?;
    let height = pic_height_in_luma_samples
        .checked_sub(crop_y)
        .filter(|&h| h > 0)
        .ok_or_else(|| DbError::Codec("H.265 invalid cropped height".into()))?;

    Ok(H265SpsInfo {
        general_profile_space,
        general_tier_flag,
        general_profile_idc,
        general_profile_compatibility_flags,
        general_constraint_indicator_flags,
        general_level_idc,
        chroma_format_idc,
        bit_depth_luma_minus8,
        bit_depth_chroma_minus8,
        width,
        height,
    })
}

/// Inspect whether an H.265 VCL slice NAL begins a new picture (`first_slice_segment_in_pic_flag == 1`).
fn h265_slice_is_first_in_pic(nal: &[u8]) -> bool {
    if nal.len() < 3 {
        return true;
    }
    (nal[2] & 0x80) != 0
}

// ============================================================================
// 5. AV1 OBU (Open Bitstream Unit) Parser
// ============================================================================

/// AV1 Open Bitstream Unit types per AV1 Spec §5.3.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Av1ObuType {
    SequenceHeader,
    TemporalDelimiter,
    FrameHeader,
    TileGroup,
    Metadata,
    Frame,
    RedundantFrameHeader,
    TileList,
    Padding,
    Other(u8),
}

impl Av1ObuType {
    #[inline]
    pub fn from_raw(raw: u8) -> Self {
        match raw & 0x0F {
            1 => Self::SequenceHeader,
            2 => Self::TemporalDelimiter,
            3 => Self::FrameHeader,
            4 => Self::TileGroup,
            5 => Self::Metadata,
            6 => Self::Frame,
            7 => Self::RedundantFrameHeader,
            8 => Self::TileList,
            15 => Self::Padding,
            other => Self::Other(other),
        }
    }

    #[inline]
    pub fn to_raw(self) -> u8 {
        match self {
            Self::SequenceHeader => 1,
            Self::TemporalDelimiter => 2,
            Self::FrameHeader => 3,
            Self::TileGroup => 4,
            Self::Metadata => 5,
            Self::Frame => 6,
            Self::RedundantFrameHeader => 7,
            Self::TileList => 8,
            Self::Padding => 15,
            Self::Other(v) => v & 0x0F,
        }
    }
}

/// Zero-copy view of a parsed AV1 OBU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Av1Obu<'a> {
    pub obu_type: Av1ObuType,
    pub extension_flag: bool,
    pub has_size_field: bool,
    pub temporal_id: u8,
    pub spatial_id: u8,
    pub byte_offset: usize,
    /// Full OBU bytes including header, optional extension, optional LEB128 size, and payload.
    pub raw_bytes: &'a [u8],
    /// Payload bytes after header / extension / size field.
    pub payload: &'a [u8],
}

/// Read an AV1 unsigned LEB128 integer (up to 8 bytes, value `<= u32::MAX` per AV1 Spec §4.10.5).
pub fn read_av1_leb128(data: &[u8]) -> Result<(u64, usize)> {
    let mut value = 0u64;
    for (i, &byte) in data.iter().take(8).enumerate() {
        value |= ((byte & 0x7F) as u64) << (i * 7);
        if (byte & 0x80) == 0 {
            if value > u32::MAX as u64 {
                return Err(DbError::Codec(format!(
                    "AV1 LEB128 value {value} exceeds u32::MAX"
                )));
            }
            return Ok((value, i + 1));
        }
    }
    Err(DbError::Codec(
        "unterminated or oversized AV1 LEB128 integer".into(),
    ))
}

/// Encode an unsigned integer in AV1 LEB128 format.
pub fn write_av1_leb128(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

/// Parse a sequence of AV1 OBUs from a bitstream buffer.
pub fn parse_av1_obus(data: &[u8]) -> Result<Vec<Av1Obu<'_>>> {
    let mut obus = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        if obus.len() >= MAX_OBUS_PER_PARSE {
            return Err(DbError::PayloadTooLarge(
                "AV1 OBU count exceeds safety limit".into(),
            ));
        }
        let start = pos;
        let b0 = data[pos];
        pos += 1;
        if (b0 & 0x80) != 0 {
            return Err(DbError::Codec(
                "AV1 OBU forbidden bit is non-zero".into(),
            ));
        }
        let obu_type = Av1ObuType::from_raw((b0 >> 3) & 0x0F);
        let extension_flag = ((b0 >> 2) & 1) == 1;
        let has_size_field = ((b0 >> 1) & 1) == 1;

        let (temporal_id, spatial_id) = if extension_flag {
            if pos >= data.len() {
                return Err(DbError::Codec(
                    "truncated AV1 OBU extension header".into(),
                ));
            }
            let ext = data[pos];
            pos += 1;
            ((ext >> 5) & 0x07, (ext >> 3) & 0x03)
        } else {
            (0, 0)
        };

        let payload_len = if has_size_field {
            let (sz, consumed) = read_av1_leb128(&data[pos..])?;
            pos += consumed;
            usize::try_from(sz)
                .map_err(|_| DbError::Codec("AV1 OBU size exceeds usize".into()))?
        } else {
            data.len().saturating_sub(pos)
        };

        let payload_end = pos
            .checked_add(payload_len)
            .ok_or_else(|| DbError::Codec("AV1 OBU payload offset overflow".into()))?;
        if payload_end > data.len() {
            return Err(DbError::Codec(format!(
                "truncated AV1 OBU payload: need {payload_len} bytes at offset {pos}, have {}",
                data.len().saturating_sub(pos)
            )));
        }

        let payload = &data[pos..payload_end];
        pos = payload_end;
        obus.push(Av1Obu {
            obu_type,
            extension_flag,
            has_size_field,
            temporal_id,
            spatial_id,
            byte_offset: start,
            raw_bytes: &data[start..pos],
            payload,
        });
    }
    Ok(obus)
}

/// Decoded AV1 `OBU_SEQUENCE_HEADER` metadata (feeds directly into ISO-BMFF `av1C`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Av1SeqHeaderInfo {
    pub seq_profile: u8,
    pub still_picture: bool,
    pub reduced_still_picture_header: bool,
    pub seq_level_idx_0: u8,
    pub seq_tier_0: u8,
    pub width: u32,
    pub height: u32,
    pub high_bitdepth: bool,
    pub twelve_bit: bool,
    pub monochrome: bool,
    pub subsampling_x: u8,
    pub subsampling_y: u8,
    pub chroma_sample_position: u8,
}

/// Decode an AV1 `OBU_SEQUENCE_HEADER` payload per AV1 Spec §5.5.1 & §5.5.2.
pub fn parse_av1_sequence_header(payload: &[u8]) -> Result<Av1SeqHeaderInfo> {
    if payload.is_empty() {
        return Err(DbError::Codec("empty AV1 sequence header payload".into()));
    }
    let mut br = BitReader::new(payload);
    let seq_profile = br.read_bits(3)? as u8;
    let still_picture = br.read_bit()? == 1;
    let reduced_still_picture_header = br.read_bit()? == 1;

    let seq_level_idx_0: u8;
    let seq_tier_0: u8;

    if reduced_still_picture_header {
        seq_level_idx_0 = br.read_bits(5)? as u8;
        seq_tier_0 = 0;
    } else {
        let timing_info_present_flag = br.read_bit()?;
        let mut decoder_model_info_present_flag = 0u8;
        let mut buffer_delay_length_minus_1 = 0u32;
        if timing_info_present_flag == 1 {
            br.skip_bits(32)?; // num_units_in_display_tick
            br.skip_bits(32)?; // time_scale
            let equal_picture_interval = br.read_bit()?;
            if equal_picture_interval == 1 {
                let _ = br.read_av1_uvlc()?;
            }
            decoder_model_info_present_flag = br.read_bit()?;
            if decoder_model_info_present_flag == 1 {
                buffer_delay_length_minus_1 = br.read_bits(5)?;
                br.skip_bits(32)?; // num_units_in_decoding_tick
                br.skip_bits(5)?; // buffer_removal_time_length_minus_1
                br.skip_bits(5)?; // frame_presentation_time_length_minus_1
            }
        }
        let initial_display_delay_present_flag = br.read_bit()?;
        let operating_points_cnt_minus_1 = br.read_bits(5)? as usize;

        let mut lvl0 = 0u8;
        let mut tier0 = 0u8;
        for i in 0..=operating_points_cnt_minus_1 {
            let _operating_point_idc = br.read_bits(12)?;
            let lvl = br.read_bits(5)? as u8;
            let tier = if lvl > 7 { br.read_bit()? } else { 0 };
            if i == 0 {
                lvl0 = lvl;
                tier0 = tier;
            }
            if decoder_model_info_present_flag == 1 {
                let present = br.read_bit()?;
                if present == 1 {
                    let n = (buffer_delay_length_minus_1 as usize) + 1;
                    br.skip_bits(n + n + 1)?;
                }
            }
            if initial_display_delay_present_flag == 1 {
                let present = br.read_bit()?;
                if present == 1 {
                    br.skip_bits(4)?;
                }
            }
        }
        seq_level_idx_0 = lvl0;
        seq_tier_0 = tier0;
    }

    let frame_width_bits_minus_1 = br.read_bits(4)? as u8;
    let frame_height_bits_minus_1 = br.read_bits(4)? as u8;
    let width = br.read_bits(frame_width_bits_minus_1 + 1)? + 1;
    let height = br.read_bits(frame_height_bits_minus_1 + 1)? + 1;

    if !reduced_still_picture_header {
        let frame_id_numbers_present_flag = br.read_bit()?;
        if frame_id_numbers_present_flag == 1 {
            br.skip_bits(4 + 3)?;
        }
    }

    // Superblock / intra / inter / restoration flags before color_config()
    br.skip_bits(3)?; // use_128x128_superblock, enable_filter_intra, enable_intra_edge_filter
    if !reduced_still_picture_header {
        br.skip_bits(4)?; // interintra, masked, warped, dual_filter
        let enable_order_hint = br.read_bit()?;
        if enable_order_hint == 1 {
            br.skip_bits(2)?; // jnt_comp, ref_frame_mvs
        }
        let seq_choose_screen_content_tools = br.read_bit()?;
        let seq_force_screen_content_tools = if seq_choose_screen_content_tools == 1 {
            2
        } else {
            br.read_bit()?
        };
        if seq_force_screen_content_tools > 0 {
            let seq_choose_integer_mv = br.read_bit()?;
            if seq_choose_integer_mv == 0 {
                let _ = br.read_bit()?;
            }
        }
        if enable_order_hint == 1 {
            br.skip_bits(3)?; // order_hint_bits_minus_1
        }
    }
    br.skip_bits(3)?; // enable_superres, enable_cdef, enable_restoration

    // color_config() per AV1 §5.5.2 (gracefully defaults if minimal synthetic header ends early)
    let (high_bitdepth, twelve_bit, monochrome, subsampling_x, subsampling_y, chroma_sample_position) =
        if br.bits_remaining() >= 2 {
            let high_bd = br.read_bit()? == 1;
            let twelve = if seq_profile == 2 && high_bd {
                br.read_bit()? == 1
            } else {
                false
            };
            let mono = if seq_profile != 1 {
                br.read_bit()? == 1
            } else {
                false
            };
            let color_desc_present = br.read_bit()? == 1;
            let (cp, tc, mc) = if color_desc_present {
                (
                    br.read_bits(8)? as u8,
                    br.read_bits(8)? as u8,
                    br.read_bits(8)? as u8,
                )
            } else {
                (2u8, 2u8, 2u8)
            };
            if mono {
                let _color_range = br.read_bit()?;
                (high_bd, twelve, true, 1u8, 1u8, 0u8)
            } else if cp == 1 && tc == 13 && mc == 0 {
                (high_bd, twelve, false, 0u8, 0u8, 0u8)
            } else {
                let _color_range = br.read_bit()?;
                let (sx, sy) = match seq_profile {
                    0 => (1u8, 1u8),
                    1 => (0u8, 0u8),
                    _ => {
                        if twelve {
                            let sx = br.read_bit()?;
                            let sy = if sx == 1 { br.read_bit()? } else { 0 };
                            (sx, sy)
                        } else {
                            (1u8, 0u8)
                        }
                    }
                };
                let csp = if sx == 1 && sy == 1 && br.bits_remaining() >= 2 {
                    br.read_bits(2)? as u8
                } else {
                    0u8
                };
                (high_bd, twelve, false, sx, sy, csp)
            }
        } else {
            (false, false, false, 1u8, 1u8, 0u8)
        };

    Ok(Av1SeqHeaderInfo {
        seq_profile,
        still_picture,
        reduced_still_picture_header,
        seq_level_idx_0,
        seq_tier_0,
        width,
        height,
        high_bitdepth,
        twelve_bit,
        monochrome,
        subsampling_x,
        subsampling_y,
        chroma_sample_position,
    })
}

/// Determine if an AV1 `OBU_FRAME_HEADER` or `OBU_FRAME` payload is a random-access keyframe
/// (`show_existing_frame == 0 && frame_type == KEY_FRAME (0)`).
pub fn is_av1_frame_keyframe(payload: &[u8], reduced_still_picture_header: bool) -> Result<bool> {
    if reduced_still_picture_header {
        return Ok(true);
    }
    if payload.is_empty() {
        return Err(DbError::Codec("empty AV1 frame header payload".into()));
    }
    let show_existing_frame = (payload[0] >> 7) & 1;
    if show_existing_frame == 1 {
        return Ok(false);
    }
    let frame_type = (payload[0] >> 5) & 0x03;
    Ok(frame_type == 0)
}

/// Re-emit an AV1 OBU guaranteed to carry `obu_has_size_field = 1` (required by AV1-ISOBMFF).
fn ensure_av1_obu_has_size(obu: &Av1Obu<'_>, out: &mut Vec<u8>) {
    if obu.has_size_field {
        out.extend_from_slice(obu.raw_bytes);
        return;
    }
    let b0 = ((obu.obu_type.to_raw() & 0x0F) << 3)
        | (u8::from(obu.extension_flag) << 2)
        | 0x02; // obu_has_size_field = 1
    out.push(b0);
    if obu.extension_flag {
        let ext = ((obu.temporal_id & 0x07) << 5) | ((obu.spatial_id & 0x03) << 3);
        out.push(ext);
    }
    write_av1_leb128(obu.payload.len() as u64, out);
    out.extend_from_slice(obu.payload);
}

// ============================================================================
// 6. GOP Keyframe Seek Table (`VideoGopIndex`) & Binary Codec (`VGOP01`)
// ============================================================================

/// Track-level codec and parameter-set metadata stored inside [`VideoGopIndex`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VideoTrackMetadata {
    pub track_id: u32,
    pub camera_name: String,
    pub codec: VideoCodec,
    pub width: u32,
    pub height: u32,
    pub timescale: u32,
    /// H.264 / H.265 SPS NAL units (raw NAL bytes without start code).
    pub sps: Vec<Vec<u8>>,
    /// H.264 / H.265 PPS NAL units (raw NAL bytes without start code).
    pub pps: Vec<Vec<u8>>,
    /// H.265 VPS NAL units (raw NAL bytes without start code).
    pub vps: Vec<Vec<u8>>,
    /// AV1 `OBU_SEQUENCE_HEADER` full OBU bytes (with `obu_has_size_field = 1`).
    pub av1_seq_hdr: Vec<u8>,
}

impl VideoTrackMetadata {
    pub fn new(track_id: u32, camera_name: impl Into<String>, codec: VideoCodec) -> Self {
        Self {
            track_id: track_id.max(1),
            camera_name: camera_name.into(),
            codec,
            width: 0,
            height: 0,
            timescale: DEFAULT_VIDEO_TIMESCALE,
            sps: Vec::new(),
            pps: Vec::new(),
            vps: Vec::new(),
            av1_seq_hdr: Vec::new(),
        }
    }

    fn push_unique(list: &mut Vec<Vec<u8>>, item: &[u8]) {
        if list.len() < MAX_VGOP_PARAM_SETS
            && item.len() <= MAX_VGOP_PARAM_SET_BYTES
            && !list.iter().any(|existing| existing.as_slice() == item)
        {
            list.push(item.to_vec());
        }
    }

    /// Inspect a raw frame buffer to capture SPS/PPS/VPS/SequenceHeader and auto-populate `width`/`height`.
    pub fn ingest_parameter_sets(&mut self, frame_bytes: &[u8]) -> Result<bool> {
        match self.codec {
            VideoCodec::H264 => {
                let mut is_keyframe = false;
                let nal_slices = parse_frame_nals(VideoCodec::H264, frame_bytes)?;
                for nal in nal_slices {
                    if nal.is_empty() {
                        continue;
                    }
                    match H264NalType::from_byte(nal[0]) {
                        H264NalType::Sps => {
                            if let Ok(info) = parse_h264_sps(nal) {
                                Self::push_unique(&mut self.sps, nal);
                                self.width = info.width;
                                self.height = info.height;
                            }
                        }
                        H264NalType::Pps => Self::push_unique(&mut self.pps, nal),
                        H264NalType::IdrSlice => is_keyframe = true,
                        _ => {}
                    }
                }
                Ok(is_keyframe)
            }
            VideoCodec::H265 => {
                let mut is_keyframe = false;
                let nal_slices = parse_frame_nals(VideoCodec::H265, frame_bytes)?;
                for nal in nal_slices {
                    if nal.len() < 2 {
                        continue;
                    }
                    let hdr = parse_h265_nal_header(nal)?;
                    match hdr.nal_unit_type {
                        H265NalType::Vps => Self::push_unique(&mut self.vps, nal),
                        H265NalType::Sps => {
                            if let Ok(info) = parse_h265_sps(nal) {
                                Self::push_unique(&mut self.sps, nal);
                                self.width = info.width;
                                self.height = info.height;
                            }
                        }
                        H265NalType::Pps => Self::push_unique(&mut self.pps, nal),
                        t if t.is_keyframe() => is_keyframe = true,
                        _ => {}
                    }
                }
                Ok(is_keyframe)
            }
            VideoCodec::Av1 => {
                let mut is_keyframe = false;
                let mut reduced_still = if !self.av1_seq_hdr.is_empty() {
                    parse_av1_obus(&self.av1_seq_hdr)
                        .ok()
                        .and_then(|obus| obus.into_iter().next())
                        .and_then(|o| parse_av1_sequence_header(o.payload).ok())
                        .map(|s| s.reduced_still_picture_header)
                        .unwrap_or(false)
                } else {
                    false
                };
                for obu in parse_av1_obus(frame_bytes)? {
                    match obu.obu_type {
                        Av1ObuType::SequenceHeader => {
                            let info = parse_av1_sequence_header(obu.payload)?;
                            self.width = info.width;
                            self.height = info.height;
                            reduced_still = info.reduced_still_picture_header;
                            if self.av1_seq_hdr.is_empty() {
                                let mut canonical = Vec::with_capacity(obu.raw_bytes.len() + 4);
                                ensure_av1_obu_has_size(&obu, &mut canonical);
                                self.av1_seq_hdr = canonical;
                            }
                        }
                        Av1ObuType::FrameHeader | Av1ObuType::Frame
                            if is_av1_frame_keyframe(obu.payload, reduced_still)? =>
                        {
                            is_keyframe = true;
                        }
                        _ => {}
                    }
                }
                Ok(is_keyframe)
            }
        }
    }
}

/// Per-frame byte location and timing metadata within a [`GopEntry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameIndexEntry {
    pub pts_ns: i64,
    pub dts_ns: i64,
    pub duration_ns: u64,
    pub byte_offset: u64,
    pub byte_len: u32,
    pub is_keyframe: bool,
}

/// Single Group-of-Pictures entry beginning with a random-access keyframe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GopEntry {
    pub gop_id: u64,
    pub keyframe_pts_ns: i64,
    /// Exclusive end timestamp (`last_frame.pts_ns + last_frame.duration_ns`).
    pub end_pts_ns: i64,
    pub byte_offset: u64,
    pub byte_len: u64,
    pub frame_count: u32,
    pub frames: Vec<FrameIndexEntry>,
}

/// Result of `O(log G)` [`VideoGopIndex::seek_gop_range`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GopSeekResult {
    pub first_gop_idx: usize,
    pub last_gop_idx: usize,
    pub gop_count: usize,
    pub actual_start_pts_ns: i64,
    pub actual_end_pts_ns: i64,
    pub byte_offset: u64,
    pub byte_len: u64,
    pub frame_count: usize,
}

/// Output of zero-transcode slicing (either ISO-BMFF `fMP4` or raw elementary Annex-B/OBU stream).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlicedClip {
    pub camera_name: String,
    pub codec: VideoCodec,
    pub width: u32,
    pub height: u32,
    pub requested_start_ns: i64,
    pub requested_end_ns: i64,
    pub actual_start_pts_ns: i64,
    pub actual_end_pts_ns: i64,
    pub first_gop_id: u64,
    pub last_gop_id: u64,
    pub frame_count: usize,
    pub keyframe_count: usize,
    pub bytes: Vec<u8>,
}

/// Keyframe-indexed GOP seek table for a single video camera track.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VideoGopIndex {
    pub metadata: VideoTrackMetadata,
    pub gops: Vec<GopEntry>,
}

impl VideoGopIndex {
    pub fn new(metadata: VideoTrackMetadata) -> Self {
        Self {
            metadata,
            gops: Vec::new(),
        }
    }

    /// Total frames indexed across all GOPs.
    pub fn total_frames(&self) -> usize {
        self.gops.iter().map(|g| g.frames.len()).sum()
    }

    /// Append a single compressed access unit (frame) in decode order.
    /// Automatically detects keyframes & caches SPS/PPS/VPS/AV1 sequence headers from `frame_bytes`.
    pub fn append_frame(
        &mut self,
        pts_ns: i64,
        dts_ns: i64,
        duration_ns: u64,
        byte_offset: u64,
        frame_bytes: &[u8],
    ) -> Result<bool> {
        let byte_len = u32::try_from(frame_bytes.len())
            .map_err(|_| DbError::PayloadTooLarge("single video frame exceeds 4 GiB".into()))?;
        let is_keyframe = self.metadata.ingest_parameter_sets(frame_bytes)?;

        let frame = FrameIndexEntry {
            pts_ns,
            dts_ns,
            duration_ns,
            byte_offset,
            byte_len,
            is_keyframe,
        };
        let frame_end_ns = pts_ns.saturating_add(i64::try_from(duration_ns).unwrap_or(i64::MAX));

        if is_keyframe || self.gops.is_empty() {
            if let Some(prev) = self.gops.last()
                && pts_ns < prev.keyframe_pts_ns
            {
                return Err(DbError::InvalidArgument(format!(
                    "out-of-order GOP keyframe timestamp {pts_ns} < previous {}",
                    prev.keyframe_pts_ns
                )));
            }
            let gop_id = self.gops.len() as u64;
            self.gops.push(GopEntry {
                gop_id,
                keyframe_pts_ns: pts_ns,
                end_pts_ns: frame_end_ns,
                byte_offset,
                byte_len: byte_len as u64,
                frame_count: 1,
                frames: vec![frame],
            });
        } else {
            let gop = self.gops.last_mut().expect("non-empty gops");
            gop.frames.push(frame);
            gop.frame_count = gop.frames.len() as u32;
            if frame_end_ns > gop.end_pts_ns {
                gop.end_pts_ns = frame_end_ns;
            }
            let frame_byte_end = byte_offset.saturating_add(byte_len as u64);
            gop.byte_len = frame_byte_end.saturating_sub(gop.byte_offset);
        }

        Ok(is_keyframe)
    }

    /// Parse and index an entire H.264/H.265 Annex-B or AV1 OBU elementary stream into GOPs.
    ///
    /// If `frame_timestamps_ns` is empty, synthetic monotonically increasing timestamps are assigned
    /// at `0, default_frame_duration_ns, 2 * default_frame_duration_ns, ...`.
    /// If provided, `frame_timestamps_ns.len()` must be at least the number of detected frames.
    pub fn index_elementary_stream(
        track_id: u32,
        camera_name: impl Into<String>,
        codec: VideoCodec,
        raw_stream: &[u8],
        frame_timestamps_ns: &[i64],
        default_frame_duration_ns: u64,
    ) -> Result<Self> {
        if raw_stream.is_empty() {
            return Err(DbError::InvalidArgument(
                "cannot index empty elementary video stream".into(),
            ));
        }
        let default_dur = default_frame_duration_ns.max(1);
        let frame_spans = split_elementary_stream_frames(codec, raw_stream)?;
        if frame_spans.is_empty() {
            return Err(DbError::Codec(
                "no decodable video frames found in elementary stream".into(),
            ));
        }
        if !frame_timestamps_ns.is_empty() && frame_timestamps_ns.len() < frame_spans.len() {
            return Err(DbError::InvalidArgument(format!(
                "provided {} timestamps for {} detected video frames",
                frame_timestamps_ns.len(),
                frame_spans.len()
            )));
        }

        let mut index = Self::new(VideoTrackMetadata::new(track_id, camera_name, codec));
        for (i, &(start, end)) in frame_spans.iter().enumerate() {
            let pts_ns = if frame_timestamps_ns.is_empty() {
                i64::try_from(i)
                    .unwrap_or(i64::MAX)
                    .saturating_mul(i64::try_from(default_dur).unwrap_or(i64::MAX))
            } else {
                frame_timestamps_ns[i]
            };
            let duration_ns = if !frame_timestamps_ns.is_empty() && i + 1 < frame_spans.len() {
                let delta = frame_timestamps_ns[i + 1].saturating_sub(pts_ns);
                if delta > 0 { delta as u64 } else { default_dur }
            } else {
                default_dur
            };
            index.append_frame(
                pts_ns,
                pts_ns,
                duration_ns,
                start as u64,
                &raw_stream[start..end],
            )?;
        }

        Ok(index)
    }

    /// `O(log G)` binary search locating the exact GOP range starting from the preceding keyframe
    /// at or before `start_ns` through `end_ns` (guaranteed clean random-access decode).
    pub fn seek_gop_range(&self, start_ns: i64, end_ns: i64) -> Result<GopSeekResult> {
        if start_ns > end_ns {
            return Err(DbError::InvalidArgument(format!(
                "invalid seek range: start_ns ({start_ns}) > end_ns ({end_ns})"
            )));
        }
        if self.gops.is_empty() {
            return Err(DbError::NotFound(format!(
                "camera '{}' has no indexed GOPs",
                self.metadata.camera_name
            )));
        }

        let first_gop_ts = self.gops[0].keyframe_pts_ns;
        let last_gop_end = self
            .gops
            .last()
            .map(|g| g.end_pts_ns)
            .unwrap_or(first_gop_ts);
        if end_ns < first_gop_ts || start_ns > last_gop_end {
            return Err(DbError::NotFound(format!(
                "requested window [{start_ns}, {end_ns}] outside camera '{}' coverage [{first_gop_ts}, {last_gop_end}]",
                self.metadata.camera_name
            )));
        }

        // First GOP whose keyframe_pts_ns > start_ns -> subtract 1 to get preceding keyframe GOP.
        let pos_after_start = self
            .gops
            .partition_point(|g| g.keyframe_pts_ns <= start_ns);
        let mut first_gop_idx = pos_after_start.saturating_sub(1);

        // Helper: GOP covers [keyframe_pts_ns, end_pts_ns) (or point [k, k] when end == keyframe).
        let gop_ends_before_start = |g: &GopEntry| -> bool {
            g.end_pts_ns < start_ns
                || (g.end_pts_ns == start_ns && g.end_pts_ns > g.keyframe_pts_ns)
        };

        // If the preceding GOP ended before `start_ns` (inter-GOP gap), advance to the next GOP.
        if pos_after_start > 0 && gop_ends_before_start(&self.gops[first_gop_idx]) {
            first_gop_idx = pos_after_start;
        }
        if first_gop_idx >= self.gops.len() || self.gops[first_gop_idx].keyframe_pts_ns > end_ns {
            return Err(DbError::NotFound(format!(
                "requested window [{start_ns}, {end_ns}] falls in an inter-GOP gap for camera '{}'",
                self.metadata.camera_name
            )));
        }

        // Last GOP whose keyframe_pts_ns <= end_ns.
        let pos_after_end = self.gops.partition_point(|g| g.keyframe_pts_ns <= end_ns);
        if pos_after_end == 0 {
            return Err(DbError::NotFound(format!(
                "requested window [{start_ns}, {end_ns}] outside camera '{}' coverage",
                self.metadata.camera_name
            )));
        }
        let last_gop_idx = pos_after_end - 1;
        if last_gop_idx < first_gop_idx {
            return Err(DbError::NotFound(format!(
                "requested window [{start_ns}, {end_ns}] falls in an inter-GOP gap for camera '{}'",
                self.metadata.camera_name
            )));
        }

        let selected = &self.gops[first_gop_idx..=last_gop_idx];
        let any_overlap = selected
            .iter()
            .any(|g| g.keyframe_pts_ns <= end_ns && !gop_ends_before_start(g));
        if !any_overlap {
            return Err(DbError::NotFound(format!(
                "requested window [{start_ns}, {end_ns}] has no overlapping GOP for camera '{}'",
                self.metadata.camera_name
            )));
        }
        let byte_offset = selected[0].byte_offset;
        let last_gop = selected.last().expect("non-empty selection");
        let byte_end = last_gop.byte_offset.saturating_add(last_gop.byte_len);
        let frame_count = selected.iter().map(|g| g.frames.len()).sum();

        Ok(GopSeekResult {
            first_gop_idx,
            last_gop_idx,
            gop_count: selected.len(),
            actual_start_pts_ns: selected[0].keyframe_pts_ns,
            actual_end_pts_ns: last_gop.end_pts_ns,
            byte_offset,
            byte_len: byte_end.saturating_sub(byte_offset),
            frame_count,
        })
    }

    /// Collect the exact decode-ordered slice of frames covering `[preceding_keyframe ..= end_ns]`.
    fn collect_slice_frames(
        &self,
        start_ns: i64,
        end_ns: i64,
    ) -> Result<(GopSeekResult, Vec<FrameIndexEntry>)> {
        let seek = self.seek_gop_range(start_ns, end_ns)?;
        let mut frames: Vec<FrameIndexEntry> = Vec::with_capacity(seek.frame_count);
        for gop in &self.gops[seek.first_gop_idx..=seek.last_gop_idx] {
            frames.extend_from_slice(&gop.frames);
        }
        // Trim only trailing frames strictly after `end_ns`, preserving all decode dependencies
        // up through the last frame whose presentation timestamp is `<= end_ns`.
        if let Some(last_needed_idx) = frames.iter().rposition(|f| f.pts_ns <= end_ns) {
            frames.truncate(last_needed_idx + 1);
        } else {
            frames.truncate(1);
        }
        Ok((seek, frames))
    }

    /// Zero-transcode raw Annex-B (H.264/H.265) or OBU (AV1) clip slice starting with parameter
    /// sets and the exact preceding keyframe.
    pub fn slice_annex_b(
        &self,
        raw_stream: &[u8],
        start_ns: i64,
        end_ns: i64,
    ) -> Result<SlicedClip> {
        let (seek, frames) = self.collect_slice_frames(start_ns, end_ns)?;
        let mut out = Vec::new();

        // Prepend cached parameter sets if the first frame does not already carry them.
        if let Some(first_frame) = frames.first() {
            let first_bytes = frame_slice(raw_stream, first_frame)?;
            match self.metadata.codec {
                VideoCodec::H264 => {
                    let has_sps = parse_frame_nals(VideoCodec::H264, first_bytes)
                        .unwrap_or_default()
                        .iter()
                        .any(|n| !n.is_empty() && H264NalType::from_byte(n[0]) == H264NalType::Sps);
                    if !has_sps {
                        for sps in &self.metadata.sps {
                            out.extend_from_slice(&[0, 0, 0, 1]);
                            out.extend_from_slice(sps);
                        }
                        for pps in &self.metadata.pps {
                            out.extend_from_slice(&[0, 0, 0, 1]);
                            out.extend_from_slice(pps);
                        }
                    }
                }
                VideoCodec::H265 => {
                    let has_sps = parse_frame_nals(VideoCodec::H265, first_bytes)
                        .unwrap_or_default()
                        .iter()
                        .any(|n| {
                            parse_h265_nal_header(n)
                                .map(|h| h.nal_unit_type == H265NalType::Sps)
                                .unwrap_or(false)
                        });
                    if !has_sps {
                        for vps in &self.metadata.vps {
                            out.extend_from_slice(&[0, 0, 0, 1]);
                            out.extend_from_slice(vps);
                        }
                        for sps in &self.metadata.sps {
                            out.extend_from_slice(&[0, 0, 0, 1]);
                            out.extend_from_slice(sps);
                        }
                        for pps in &self.metadata.pps {
                            out.extend_from_slice(&[0, 0, 0, 1]);
                            out.extend_from_slice(pps);
                        }
                    }
                }
                VideoCodec::Av1 => {
                    let has_seq = parse_av1_obus(first_bytes)
                        .map(|obus| obus.iter().any(|o| o.obu_type == Av1ObuType::SequenceHeader))
                        .unwrap_or(false);
                    if !has_seq && !self.metadata.av1_seq_hdr.is_empty() {
                        out.extend_from_slice(&self.metadata.av1_seq_hdr);
                    }
                }
            }
        }

        let mut keyframe_count = 0usize;
        for f in &frames {
            if f.is_keyframe {
                keyframe_count += 1;
            }
            let bytes = frame_slice(raw_stream, f)?;
            out.extend_from_slice(bytes);
        }

        let actual_start_pts_ns = frames.first().map(|f| f.pts_ns).unwrap_or(seek.actual_start_pts_ns);
        let actual_end_pts_ns = frames
            .last()
            .map(|f| f.pts_ns.saturating_add(i64::try_from(f.duration_ns).unwrap_or(i64::MAX)))
            .unwrap_or(seek.actual_end_pts_ns);

        Ok(SlicedClip {
            camera_name: self.metadata.camera_name.clone(),
            codec: self.metadata.codec,
            width: self.metadata.width,
            height: self.metadata.height,
            requested_start_ns: start_ns,
            requested_end_ns: end_ns,
            actual_start_pts_ns,
            actual_end_pts_ns,
            first_gop_id: self.gops[seek.first_gop_idx].gop_id,
            last_gop_id: self.gops[seek.last_gop_idx].gop_id,
            frame_count: frames.len(),
            keyframe_count,
            bytes: out,
        })
    }

    /// Zero-transcode ISO/IEC 14496-12 fragmented MP4 (`fMP4`) clip slicer.
    pub fn mux_slice_to_fmp4(
        &self,
        raw_stream: &[u8],
        start_ns: i64,
        end_ns: i64,
    ) -> Result<SlicedClip> {
        let (seek, frames) = self.collect_slice_frames(start_ns, end_ns)?;
        let mp4_bytes = mux_frames_to_fmp4(&self.metadata, raw_stream, &frames)?;
        let keyframe_count = frames.iter().filter(|f| f.is_keyframe).count();
        let actual_start_pts_ns = frames.first().map(|f| f.pts_ns).unwrap_or(seek.actual_start_pts_ns);
        let actual_end_pts_ns = frames
            .last()
            .map(|f| f.pts_ns.saturating_add(i64::try_from(f.duration_ns).unwrap_or(i64::MAX)))
            .unwrap_or(seek.actual_end_pts_ns);

        Ok(SlicedClip {
            camera_name: self.metadata.camera_name.clone(),
            codec: self.metadata.codec,
            width: self.metadata.width,
            height: self.metadata.height,
            requested_start_ns: start_ns,
            requested_end_ns: end_ns,
            actual_start_pts_ns,
            actual_end_pts_ns,
            first_gop_id: self.gops[seek.first_gop_idx].gop_id,
            last_gop_id: self.gops[seek.last_gop_idx].gop_id,
            frame_count: frames.len(),
            keyframe_count,
            bytes: mp4_bytes,
        })
    }

    /// Encode this GOP seek index into compact `VGOP01` binary format with CRC32C checksum.
    pub fn encode_bin(&self) -> Result<Vec<u8>> {
        if self.metadata.camera_name.len() > MAX_VGOP_CAMERA_NAME_BYTES {
            return Err(DbError::PayloadTooLarge(
                "camera_name exceeds MAX_VGOP_CAMERA_NAME_BYTES".into(),
            ));
        }
        if self.gops.len() > MAX_VGOP_GOPS {
            return Err(DbError::PayloadTooLarge(
                "GOP count exceeds MAX_VGOP_GOPS".into(),
            ));
        }
        let mut buf = Vec::with_capacity(256 + self.gops.len() * 64);
        buf.extend_from_slice(VGOP_MAGIC);
        buf.push(VGOP_VERSION);
        buf.push(self.metadata.codec as u8);
        buf.extend_from_slice(&self.metadata.track_id.to_le_bytes());
        buf.extend_from_slice(&self.metadata.width.to_le_bytes());
        buf.extend_from_slice(&self.metadata.height.to_le_bytes());
        buf.extend_from_slice(&self.metadata.timescale.to_le_bytes());

        let name_bytes = self.metadata.camera_name.as_bytes();
        buf.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        buf.extend_from_slice(name_bytes);

        write_param_set_vec(&mut buf, &self.metadata.sps)?;
        write_param_set_vec(&mut buf, &self.metadata.pps)?;
        write_param_set_vec(&mut buf, &self.metadata.vps)?;
        if self.metadata.av1_seq_hdr.len() > MAX_VGOP_PARAM_SET_BYTES {
            return Err(DbError::PayloadTooLarge(
                "av1_seq_hdr exceeds MAX_VGOP_PARAM_SET_BYTES".into(),
            ));
        }
        buf.extend_from_slice(&(self.metadata.av1_seq_hdr.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.metadata.av1_seq_hdr);

        buf.extend_from_slice(&(self.gops.len() as u32).to_le_bytes());
        for gop in &self.gops {
            if gop.frames.len() > MAX_VGOP_FRAMES_PER_GOP {
                return Err(DbError::PayloadTooLarge(
                    "GOP frame count exceeds MAX_VGOP_FRAMES_PER_GOP".into(),
                ));
            }
            buf.extend_from_slice(&gop.gop_id.to_le_bytes());
            buf.extend_from_slice(&gop.keyframe_pts_ns.to_le_bytes());
            buf.extend_from_slice(&gop.end_pts_ns.to_le_bytes());
            buf.extend_from_slice(&gop.byte_offset.to_le_bytes());
            buf.extend_from_slice(&gop.byte_len.to_le_bytes());
            buf.extend_from_slice(&(gop.frames.len() as u32).to_le_bytes());
            for f in &gop.frames {
                buf.extend_from_slice(&f.pts_ns.to_le_bytes());
                buf.extend_from_slice(&f.dts_ns.to_le_bytes());
                buf.extend_from_slice(&f.duration_ns.to_le_bytes());
                buf.extend_from_slice(&f.byte_offset.to_le_bytes());
                buf.extend_from_slice(&f.byte_len.to_le_bytes());
                buf.push(u8::from(f.is_keyframe));
            }
        }

        let checksum = crc32c(&buf);
        buf.extend_from_slice(&checksum.to_le_bytes());
        Ok(buf)
    }

    /// Decode and verify a `VGOP01` binary buffer (magic, version, CRC32C, and DoS caps).
    pub fn decode_bin(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 6 + 1 + 1 + 16 + 2 + 4 {
            return Err(DbError::Corruption("VGOP01 buffer too short".into()));
        }
        if &bytes[0..6] != VGOP_MAGIC {
            return Err(DbError::Corruption("invalid VGOP01 magic header".into()));
        }
        let payload_len = bytes.len() - 4;
        let expected_crc = u32::from_le_bytes(bytes[payload_len..].try_into().unwrap());
        let actual_crc = crc32c(&bytes[..payload_len]);
        if expected_crc != actual_crc {
            return Err(DbError::Corruption(format!(
                "VGOP01 CRC32C mismatch: expected 0x{expected_crc:08x}, got 0x{actual_crc:08x}"
            )));
        }

        let mut cur = BinCursor::new(&bytes[6..payload_len]);
        let version = cur.read_u8()?;
        if version != VGOP_VERSION {
            return Err(DbError::Corruption(format!(
                "unsupported VGOP01 version {version}"
            )));
        }
        let codec_raw = cur.read_u8()?;
        let codec = VideoCodec::from_u8(codec_raw)
            .ok_or_else(|| DbError::Corruption(format!("invalid video codec tag {codec_raw}")))?;
        let track_id = cur.read_u32_le()?;
        let width = cur.read_u32_le()?;
        let height = cur.read_u32_le()?;
        let timescale = cur.read_u32_le()?;

        let name_len = cur.read_u16_le()? as usize;
        if name_len > MAX_VGOP_CAMERA_NAME_BYTES {
            return Err(DbError::PayloadTooLarge(
                "VGOP01 camera_name exceeds safety cap".into(),
            ));
        }
        let name_slice = cur.read_bytes(name_len)?;
        let camera_name = String::from_utf8(name_slice.to_vec())
            .map_err(|_| DbError::Corruption("VGOP01 camera_name is invalid UTF-8".into()))?;

        let sps = read_param_set_vec(&mut cur)?;
        let pps = read_param_set_vec(&mut cur)?;
        let vps = read_param_set_vec(&mut cur)?;
        let av1_len = cur.read_u32_le()? as usize;
        if av1_len > MAX_VGOP_PARAM_SET_BYTES {
            return Err(DbError::PayloadTooLarge(
                "VGOP01 av1_seq_hdr exceeds safety cap".into(),
            ));
        }
        let av1_seq_hdr = cur.read_bytes(av1_len)?.to_vec();

        let gop_count = cur.read_u32_le()? as usize;
        if gop_count > MAX_VGOP_GOPS {
            return Err(DbError::PayloadTooLarge(
                "VGOP01 gop_count exceeds safety cap".into(),
            ));
        }
        let mut gops = Vec::with_capacity(gop_count.min(4096));
        let mut total_frames = 0usize;
        let mut prev_keyframe_pts_ns: Option<i64> = None;
        for _ in 0..gop_count {
            let gop_id = cur.read_u64_le()?;
            let keyframe_pts_ns = cur.read_i64_le()?;
            let end_pts_ns = cur.read_i64_le()?;
            let byte_offset = cur.read_u64_le()?;
            let byte_len = cur.read_u64_le()?;
            let frame_count = cur.read_u32_le()? as usize;
            if frame_count == 0 {
                return Err(DbError::Corruption(format!(
                    "VGOP01 GOP {gop_id} has zero frames"
                )));
            }
            if end_pts_ns < keyframe_pts_ns {
                return Err(DbError::Corruption(format!(
                    "VGOP01 GOP {gop_id} end_pts_ns ({end_pts_ns}) < keyframe_pts_ns ({keyframe_pts_ns})"
                )));
            }
            if let Some(prev) = prev_keyframe_pts_ns
                && keyframe_pts_ns < prev
            {
                return Err(DbError::Corruption(format!(
                    "VGOP01 GOP {gop_id} out-of-order keyframe_pts_ns ({keyframe_pts_ns}) < previous ({prev})"
                )));
            }
            prev_keyframe_pts_ns = Some(keyframe_pts_ns);
            if frame_count > MAX_VGOP_FRAMES_PER_GOP {
                return Err(DbError::PayloadTooLarge(
                    "VGOP01 frames_per_gop exceeds safety cap".into(),
                ));
            }
            total_frames = total_frames.saturating_add(frame_count);
            if total_frames > MAX_VGOP_TOTAL_FRAMES {
                return Err(DbError::PayloadTooLarge(
                    "VGOP01 total frame count exceeds safety cap".into(),
                ));
            }
            let mut frames = Vec::with_capacity(frame_count.min(1024));
            for _ in 0..frame_count {
                let pts_ns = cur.read_i64_le()?;
                let dts_ns = cur.read_i64_le()?;
                let duration_ns = cur.read_u64_le()?;
                let f_off = cur.read_u64_le()?;
                let f_len = cur.read_u32_le()?;
                let is_kf = cur.read_u8()? != 0;
                frames.push(FrameIndexEntry {
                    pts_ns,
                    dts_ns,
                    duration_ns,
                    byte_offset: f_off,
                    byte_len: f_len,
                    is_keyframe: is_kf,
                });
            }
            gops.push(GopEntry {
                gop_id,
                keyframe_pts_ns,
                end_pts_ns,
                byte_offset,
                byte_len,
                frame_count: frame_count as u32,
                frames,
            });
        }
        if cur.remaining() != 0 {
            return Err(DbError::Corruption(format!(
                "VGOP01 has {} unexpected trailing bytes",
                cur.remaining()
            )));
        }

        Ok(Self {
            metadata: VideoTrackMetadata {
                track_id,
                camera_name,
                codec,
                width,
                height,
                timescale,
                sps,
                pps,
                vps,
                av1_seq_hdr,
            },
            gops,
        })
    }
}

/// Split an elementary H.264/H.265 Annex-B or AV1 OBU byte stream into `(start_offset, end_offset)`
/// access-unit frame boundaries.
fn split_elementary_stream_frames(codec: VideoCodec, raw: &[u8]) -> Result<Vec<(usize, usize)>> {
    match codec {
        VideoCodec::H264 => {
            let nals = parse_annex_b_nals(raw);
            let mut frames = Vec::new();
            let mut cur_start: Option<usize> = None;
            let mut cur_has_vcl = false;

            for nal in &nals {
                if nal.payload.is_empty() {
                    continue;
                }
                let ty = H264NalType::from_byte(nal.payload[0]);
                let starts_new_au = match ty {
                    H264NalType::Aud
                    | H264NalType::Sps
                    | H264NalType::Pps
                    | H264NalType::Sei => cur_has_vcl,
                    t if t.is_vcl() => cur_has_vcl && h264_slice_is_first_in_pic(nal.payload),
                    _ => false,
                };
                if starts_new_au && let Some(s) = cur_start.take() {
                    frames.push((s, nal.start_code_offset));
                    cur_has_vcl = false;
                }
                if cur_start.is_none() {
                    cur_start = Some(nal.start_code_offset);
                }
                if ty.is_vcl() {
                    cur_has_vcl = true;
                }
            }
            if let Some(s) = cur_start
                && cur_has_vcl
            {
                frames.push((s, raw.len()));
            }
            Ok(frames)
        }
        VideoCodec::H265 => {
            let nals = parse_annex_b_nals(raw);
            let mut frames = Vec::new();
            let mut cur_start: Option<usize> = None;
            let mut cur_has_vcl = false;

            for nal in &nals {
                if nal.payload.len() < 2 {
                    continue;
                }
                let hdr = parse_h265_nal_header(nal.payload)?;
                let ty = hdr.nal_unit_type;
                let starts_new_au = match ty {
                    H265NalType::Aud
                    | H265NalType::Vps
                    | H265NalType::Sps
                    | H265NalType::Pps
                    | H265NalType::PrefixSei => cur_has_vcl,
                    t if t.is_vcl() => cur_has_vcl && h265_slice_is_first_in_pic(nal.payload),
                    _ => false,
                };
                if starts_new_au && let Some(s) = cur_start.take() {
                    frames.push((s, nal.start_code_offset));
                    cur_has_vcl = false;
                }
                if cur_start.is_none() {
                    cur_start = Some(nal.start_code_offset);
                }
                if ty.is_vcl() {
                    cur_has_vcl = true;
                }
            }
            if let Some(s) = cur_start
                && cur_has_vcl
            {
                frames.push((s, raw.len()));
            }
            Ok(frames)
        }
        VideoCodec::Av1 => {
            let obus = parse_av1_obus(raw)?;
            let has_td = obus
                .iter()
                .any(|o| o.obu_type == Av1ObuType::TemporalDelimiter);
            let mut frames = Vec::new();
            let mut cur_start: Option<usize> = None;
            let mut cur_has_frame = false;

            for obu in &obus {
                let starts_new_tu = if has_td {
                    obu.obu_type == Av1ObuType::TemporalDelimiter && cur_start.is_some()
                } else {
                    match obu.obu_type {
                        Av1ObuType::SequenceHeader
                        | Av1ObuType::FrameHeader
                        | Av1ObuType::Frame => cur_has_frame,
                        _ => false,
                    }
                };
                if starts_new_tu && let Some(s) = cur_start.take() {
                    if cur_has_frame {
                        frames.push((s, obu.byte_offset));
                    }
                    cur_has_frame = false;
                }
                if cur_start.is_none() {
                    cur_start = Some(obu.byte_offset);
                }
                if matches!(obu.obu_type, Av1ObuType::Frame | Av1ObuType::FrameHeader) {
                    cur_has_frame = true;
                }
            }
            if let Some(s) = cur_start
                && cur_has_frame
            {
                frames.push((s, raw.len()));
            }
            Ok(frames)
        }
    }
}

fn frame_slice<'a>(raw_stream: &'a [u8], f: &FrameIndexEntry) -> Result<&'a [u8]> {
    let start = usize::try_from(f.byte_offset)
        .map_err(|_| DbError::Codec("frame byte_offset exceeds usize".into()))?;
    let end = start
        .checked_add(f.byte_len as usize)
        .ok_or_else(|| DbError::Codec("frame byte_offset + byte_len overflow".into()))?;
    if end > raw_stream.len() {
        return Err(DbError::Codec(format!(
            "frame range [{start}..{end}] exceeds raw stream length {}",
            raw_stream.len()
        )));
    }
    Ok(&raw_stream[start..end])
}

// ============================================================================
// 7. ISO/IEC 14496-12 Zero-Transcode Fragmented MP4 (`fMP4`) Muxer
// ============================================================================

/// Convert a single elementary-stream frame into an ISO-BMFF `mdat` sample payload with ZERO transcoding.
/// - H.264 (`avc1`): strips out-of-band `SPS`/`PPS`/`AUD` and emits 4-byte BE length-prefixed NALs.
/// - H.265 (`hvc1`): strips out-of-band `VPS`/`SPS`/`PPS`/`AUD` and emits 4-byte BE length-prefixed NALs.
/// - AV1 (`av01`): strips `OBU_TEMPORAL_DELIMITER` and ensures every OBU carries `obu_has_size_field = 1`.
pub fn convert_frame_to_isobmff_sample(codec: VideoCodec, frame_bytes: &[u8]) -> Result<Vec<u8>> {
    match codec {
        VideoCodec::H264 => {
            let mut out = Vec::with_capacity(frame_bytes.len());
            let nals = parse_frame_nals(VideoCodec::H264, frame_bytes)?;
            for nal in nals {
                if nal.is_empty() {
                    continue;
                }
                match H264NalType::from_byte(nal[0]) {
                    H264NalType::Sps | H264NalType::Pps | H264NalType::Aud => continue,
                    _ => {
                        let len = u32::try_from(nal.len())
                            .map_err(|_| DbError::PayloadTooLarge("H.264 NAL > 4 GiB".into()))?;
                        out.extend_from_slice(&len.to_be_bytes());
                        out.extend_from_slice(nal);
                    }
                }
            }
            if out.is_empty() {
                return Err(DbError::Codec(
                    "H.264 frame contained no non-parameter-set NAL units".into(),
                ));
            }
            Ok(out)
        }
        VideoCodec::H265 => {
            let mut out = Vec::with_capacity(frame_bytes.len());
            let nals = parse_frame_nals(VideoCodec::H265, frame_bytes)?;
            for nal in nals {
                if nal.len() < 2 {
                    continue;
                }
                let hdr = parse_h265_nal_header(nal)?;
                match hdr.nal_unit_type {
                    H265NalType::Vps
                    | H265NalType::Sps
                    | H265NalType::Pps
                    | H265NalType::Aud => continue,
                    _ => {
                        let len = u32::try_from(nal.len())
                            .map_err(|_| DbError::PayloadTooLarge("H.265 NAL > 4 GiB".into()))?;
                        out.extend_from_slice(&len.to_be_bytes());
                        out.extend_from_slice(nal);
                    }
                }
            }
            if out.is_empty() {
                return Err(DbError::Codec(
                    "H.265 frame contained no non-parameter-set NAL units".into(),
                ));
            }
            Ok(out)
        }
        VideoCodec::Av1 => {
            let mut out = Vec::with_capacity(frame_bytes.len() + 8);
            for obu in parse_av1_obus(frame_bytes)? {
                if matches!(
                    obu.obu_type,
                    Av1ObuType::TemporalDelimiter | Av1ObuType::TileList
                ) {
                    continue;
                }
                ensure_av1_obu_has_size(&obu, &mut out);
            }
            if out.is_empty() {
                return Err(DbError::Codec(
                    "AV1 frame contained no sample OBUs".into(),
                ));
            }
            Ok(out)
        }
    }
}

/// Write a standard 8-byte ISO-BMFF box (`size: u32 BE`, `fourcc: [u8; 4]`, `payload`).
fn write_box(out: &mut Vec<u8>, fourcc: &[u8; 4], payload: &[u8]) -> Result<()> {
    let total = 8usize
        .checked_add(payload.len())
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| DbError::PayloadTooLarge("ISO-BMFF box exceeds 4 GiB".into()))?;
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(fourcc);
    out.extend_from_slice(payload);
    Ok(())
}

/// Write an ISO-BMFF FullBox (`size`, `fourcc`, `version: u8`, `flags: 24-bit BE`, `body`).
fn write_full_box(
    out: &mut Vec<u8>,
    fourcc: &[u8; 4],
    version: u8,
    flags: u32,
    body: &[u8],
) -> Result<()> {
    let total = 12usize
        .checked_add(body.len())
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| DbError::PayloadTooLarge("ISO-BMFF full box exceeds 4 GiB".into()))?;
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(fourcc);
    out.push(version);
    out.push(((flags >> 16) & 0xFF) as u8);
    out.push(((flags >> 8) & 0xFF) as u8);
    out.push((flags & 0xFF) as u8);
    out.extend_from_slice(body);
    Ok(())
}

const UNITY_MATRIX: [u32; 9] = [
    0x0001_0000,
    0,
    0,
    0,
    0x0001_0000,
    0,
    0,
    0,
    0x4000_0000,
];

fn ns_to_ticks_u32(ns: u64, timescale: u32) -> u32 {
    if ns == 0 {
        return 1;
    }
    let ticks = ((ns as u128).saturating_mul(timescale as u128) + 500_000_000) / 1_000_000_000;
    ticks.clamp(1, u32::MAX as u128) as u32
}

fn build_avcc_box(meta: &VideoTrackMetadata) -> Result<Vec<u8>> {
    if meta.sps.is_empty() || meta.pps.is_empty() {
        return Err(DbError::Codec(
            "cannot build avcC box: missing H.264 SPS or PPS parameter sets".into(),
        ));
    }
    let first_sps = &meta.sps[0];
    if first_sps.len() < 4 {
        return Err(DbError::Codec(
            "cannot build avcC box: H.264 SPS shorter than 4 bytes".into(),
        ));
    }
    let mut body = vec![
        1,            // configurationVersion
        first_sps[1], // AVCProfileIndication
        first_sps[2], // profile_compatibility
        first_sps[3], // AVCLevelIndication
        0xFF,         // 6 reserved 1-bits + lengthSizeMinusOne = 3 (4-byte NAL length)
    ];
    let sps_count = meta.sps.len().min(31);
    body.push(0xE0 | (sps_count as u8));
    for sps in meta.sps.iter().take(sps_count) {
        let len = u16::try_from(sps.len())
            .map_err(|_| DbError::PayloadTooLarge("H.264 SPS > 64 KiB".into()))?;
        body.extend_from_slice(&len.to_be_bytes());
        body.extend_from_slice(sps);
    }
    let pps_count = meta.pps.len().min(255);
    body.push(pps_count as u8);
    for pps in meta.pps.iter().take(pps_count) {
        let len = u16::try_from(pps.len())
            .map_err(|_| DbError::PayloadTooLarge("H.264 PPS > 64 KiB".into()))?;
        body.extend_from_slice(&len.to_be_bytes());
        body.extend_from_slice(pps);
    }
    // ISO/IEC 14496-15 §5.3.3.1.2 High-profile extension fields
    if matches!(first_sps[1], 100 | 110 | 122 | 144)
        && let Ok(info) = parse_h264_sps(first_sps)
    {
        body.push(0xFC | (info.chroma_format_idc as u8 & 0x03));
        body.push(0xF8 | (info.bit_depth_luma_minus8 as u8 & 0x07));
        body.push(0xF8 | (info.bit_depth_chroma_minus8 as u8 & 0x07));
        body.push(0x00); // numOfSequenceParameterSetExt
    }

    let mut out = Vec::with_capacity(8 + body.len());
    write_box(&mut out, b"avcC", &body)?;
    Ok(out)
}

fn build_hvcc_box(meta: &VideoTrackMetadata) -> Result<Vec<u8>> {
    if meta.sps.is_empty() || meta.pps.is_empty() {
        return Err(DbError::Codec(
            "cannot build hvcC box: missing H.265 SPS or PPS parameter sets".into(),
        ));
    }
    let sps_info = parse_h265_sps(&meta.sps[0])?;

    let mut body = Vec::new();
    body.push(1); // configurationVersion
    let profile_byte = ((sps_info.general_profile_space & 0x03) << 6)
        | ((sps_info.general_tier_flag & 0x01) << 5)
        | (sps_info.general_profile_idc & 0x1F);
    body.push(profile_byte);
    body.extend_from_slice(&sps_info.general_profile_compatibility_flags.to_be_bytes());
    body.extend_from_slice(&sps_info.general_constraint_indicator_flags);
    body.push(sps_info.general_level_idc);
    body.extend_from_slice(&0xF000u16.to_be_bytes()); // min_spatial_segmentation_idc = 0
    body.push(0xFC); // parallelismType = 0
    body.push(0xFC | (sps_info.chroma_format_idc as u8 & 0x03));
    body.push(0xF8 | (sps_info.bit_depth_luma_minus8 as u8 & 0x07));
    body.push(0xF8 | (sps_info.bit_depth_chroma_minus8 as u8 & 0x07));
    body.extend_from_slice(&0u16.to_be_bytes()); // avgFrameRate = 0 (unspecified)
    // constantFrameRate(2)=0, numTemporalLayers(3)=1, temporalIdNested(1)=1, lengthSizeMinusOne(2)=3
    body.push(0x0F);

    let mut arrays: Vec<(u8, &[Vec<u8>])> = Vec::new();
    if !meta.vps.is_empty() {
        arrays.push((32, &meta.vps));
    }
    arrays.push((33, &meta.sps));
    arrays.push((34, &meta.pps));
    body.push(arrays.len() as u8);

    for (nal_type, nals) in arrays {
        body.push(0x80 | (nal_type & 0x3F)); // array_completeness = 1
        body.extend_from_slice(&(nals.len() as u16).to_be_bytes());
        for nal in nals {
            let len = u16::try_from(nal.len())
                .map_err(|_| DbError::PayloadTooLarge("H.265 param NAL > 64 KiB".into()))?;
            body.extend_from_slice(&len.to_be_bytes());
            body.extend_from_slice(nal);
        }
    }

    let mut out = Vec::with_capacity(8 + body.len());
    write_box(&mut out, b"hvcC", &body)?;
    Ok(out)
}

fn build_av1c_box(meta: &VideoTrackMetadata) -> Result<Vec<u8>> {
    if meta.av1_seq_hdr.is_empty() {
        return Err(DbError::Codec(
            "cannot build av1C box: missing AV1 OBU_SEQUENCE_HEADER".into(),
        ));
    }
    let obus = parse_av1_obus(&meta.av1_seq_hdr)?;
    let seq_obu = obus
        .iter()
        .find(|o| o.obu_type == Av1ObuType::SequenceHeader)
        .ok_or_else(|| DbError::Codec("av1_seq_hdr does not contain OBU_SEQUENCE_HEADER".into()))?;
    let info = parse_av1_sequence_header(seq_obu.payload)?;

    let mut body = Vec::with_capacity(4 + meta.av1_seq_hdr.len());
    body.push(0x81); // marker=1, version=1
    body.push(((info.seq_profile & 0x07) << 5) | (info.seq_level_idx_0 & 0x1F));
    let byte2 = ((info.seq_tier_0 & 0x01) << 7)
        | (u8::from(info.high_bitdepth) << 6)
        | (u8::from(info.twelve_bit) << 5)
        | (u8::from(info.monochrome) << 4)
        | ((info.subsampling_x & 0x01) << 3)
        | ((info.subsampling_y & 0x01) << 2)
        | (info.chroma_sample_position & 0x03);
    body.push(byte2);
    body.push(0x00); // initial_presentation_delay_present = 0
    ensure_av1_obu_has_size(seq_obu, &mut body);

    let mut out = Vec::with_capacity(8 + body.len());
    write_box(&mut out, b"av1C", &body)?;
    Ok(out)
}

/// Core ISO/IEC 14496-12 `fMP4` muxer operating on indexed frames with ZERO transcoding.
pub fn mux_frames_to_fmp4(
    meta: &VideoTrackMetadata,
    raw_stream: &[u8],
    frames: &[FrameIndexEntry],
) -> Result<Vec<u8>> {
    if frames.is_empty() {
        return Err(DbError::InvalidArgument(
            "cannot mux empty frame list to fMP4".into(),
        ));
    }
    let timescale = if meta.timescale == 0 {
        DEFAULT_VIDEO_TIMESCALE
    } else {
        meta.timescale
    };
    let track_id = meta.track_id.max(1);
    let width = meta.width;
    let height = meta.height;
    if width == 0 || height == 0 {
        return Err(DbError::Codec(format!(
            "cannot mux fMP4 for camera '{}' with zero dimensions ({width}x{height})",
            meta.camera_name
        )));
    }

    // 1. Convert frames to ISO-BMFF sample payloads (zero-transcode) and compute exact sample timings.
    let mut mdat_payload = Vec::new();
    struct SampleMeta {
        duration_ticks: u32,
        size: u32,
        flags: u32,
        cts_offset: i32,
    }
    let mut samples_meta = Vec::with_capacity(frames.len());
    let mut has_cts_offsets = false;
    let mut total_duration_ticks = 0u64;

    for (i, f) in frames.iter().enumerate() {
        let raw_frame = frame_slice(raw_stream, f)?;
        let sample_bytes = convert_frame_to_isobmff_sample(meta.codec, raw_frame)?;
        if mdat_payload.len().saturating_add(sample_bytes.len()) > MAX_MP4_SLICE_BYTES {
            return Err(DbError::PayloadTooLarge(
                "fMP4 mdat payload exceeds MAX_MP4_SLICE_BYTES".into(),
            ));
        }
        let sample_size = u32::try_from(sample_bytes.len())
            .map_err(|_| DbError::PayloadTooLarge("single MP4 sample > 4 GiB".into()))?;
        mdat_payload.extend_from_slice(&sample_bytes);

        let dur_ns = if i + 1 < frames.len() {
            let delta = frames[i + 1].dts_ns.saturating_sub(f.dts_ns);
            if delta > 0 { delta as u64 } else { f.duration_ns }
        } else {
            f.duration_ns
        };
        let duration_ticks = ns_to_ticks_u32(dur_ns, timescale);
        total_duration_ticks = total_duration_ticks.saturating_add(duration_ticks as u64);

        let cts_ns = f.pts_ns.saturating_sub(f.dts_ns);
        let cts_offset = if cts_ns != 0 {
            has_cts_offsets = true;
            let ticks = ((cts_ns as i128) * (timescale as i128)) / 1_000_000_000;
            i32::try_from(ticks).unwrap_or(0)
        } else {
            0
        };

        // ISO/IEC 14496-12 §8.8.3.1:
        // Keyframe (sync): sample_depends_on = 2 (0x0200_0000), sample_is_non_sync = 0.
        // Non-keyframe:    sample_depends_on = 1 (0x0100_0000), sample_is_non_sync = 1 (0x0001_0000).
        let flags = if f.is_keyframe {
            0x0200_0000u32
        } else {
            0x0101_0000u32
        };

        samples_meta.push(SampleMeta {
            duration_ticks,
            size: sample_size,
            flags,
            cts_offset,
        });
    }

    let default_sample_duration = samples_meta[0].duration_ticks;

    // 2. Build `ftyp`
    let mut ftyp_payload = Vec::with_capacity(24);
    ftyp_payload.extend_from_slice(b"isom");
    ftyp_payload.extend_from_slice(&0x0000_0200u32.to_be_bytes());
    ftyp_payload.extend_from_slice(b"isom");
    ftyp_payload.extend_from_slice(b"iso6");
    ftyp_payload.extend_from_slice(&meta.codec.isobmff_sample_entry_fourcc());
    ftyp_payload.extend_from_slice(b"mp41");

    // 3. Build `moov`
    // 3a. `mvhd` (version 0)
    let mut mvhd_body = Vec::with_capacity(96);
    mvhd_body.extend_from_slice(&0u32.to_be_bytes()); // creation_time
    mvhd_body.extend_from_slice(&0u32.to_be_bytes()); // modification_time
    mvhd_body.extend_from_slice(&timescale.to_be_bytes());
    mvhd_body.extend_from_slice(&0u32.to_be_bytes()); // duration = 0 for fragmented MP4
    mvhd_body.extend_from_slice(&0x0001_0000u32.to_be_bytes()); // rate = 1.0
    mvhd_body.extend_from_slice(&0x0100u16.to_be_bytes()); // volume = 1.0
    mvhd_body.extend_from_slice(&[0u8; 10]); // reserved
    for &m in &UNITY_MATRIX {
        mvhd_body.extend_from_slice(&m.to_be_bytes());
    }
    mvhd_body.extend_from_slice(&[0u8; 24]); // pre_defined
    mvhd_body.extend_from_slice(&(track_id.saturating_add(1)).to_be_bytes()); // next_track_id
    let mut mvhd_box = Vec::new();
    write_full_box(&mut mvhd_box, b"mvhd", 0, 0, &mvhd_body)?;

    // 3b. `tkhd` (version 0, flags = 0x000003 enabled | in_movie)
    let w16 = u16::try_from(width).unwrap_or(u16::MAX);
    let h16 = u16::try_from(height).unwrap_or(u16::MAX);
    let mut tkhd_body = Vec::with_capacity(80);
    tkhd_body.extend_from_slice(&0u32.to_be_bytes()); // creation_time
    tkhd_body.extend_from_slice(&0u32.to_be_bytes()); // modification_time
    tkhd_body.extend_from_slice(&track_id.to_be_bytes());
    tkhd_body.extend_from_slice(&0u32.to_be_bytes()); // reserved
    tkhd_body.extend_from_slice(&0u32.to_be_bytes()); // duration = 0 (fragmented)
    tkhd_body.extend_from_slice(&[0u8; 8]); // reserved
    tkhd_body.extend_from_slice(&0u16.to_be_bytes()); // layer
    tkhd_body.extend_from_slice(&0u16.to_be_bytes()); // alternate_group
    tkhd_body.extend_from_slice(&0u16.to_be_bytes()); // volume = 0 (video)
    tkhd_body.extend_from_slice(&0u16.to_be_bytes()); // reserved
    for &m in &UNITY_MATRIX {
        tkhd_body.extend_from_slice(&m.to_be_bytes());
    }
    tkhd_body.extend_from_slice(&((w16 as u32) << 16).to_be_bytes()); // 16.16 fixed point
    tkhd_body.extend_from_slice(&((h16 as u32) << 16).to_be_bytes());
    let mut tkhd_box = Vec::new();
    write_full_box(&mut tkhd_box, b"tkhd", 0, 0x000003, &tkhd_body)?;

    // 3c. `mdhd` (version 0)
    let mut mdhd_body = Vec::with_capacity(20);
    mdhd_body.extend_from_slice(&0u32.to_be_bytes()); // creation_time
    mdhd_body.extend_from_slice(&0u32.to_be_bytes()); // modification_time
    mdhd_body.extend_from_slice(&timescale.to_be_bytes());
    mdhd_body.extend_from_slice(&0u32.to_be_bytes()); // duration = 0
    mdhd_body.extend_from_slice(&0x55C4u16.to_be_bytes()); // language "und"
    mdhd_body.extend_from_slice(&0u16.to_be_bytes()); // pre_defined
    let mut mdhd_box = Vec::new();
    write_full_box(&mut mdhd_box, b"mdhd", 0, 0, &mdhd_body)?;

    // 3d. `hdlr` ("vide")
    let mut hdlr_body = Vec::with_capacity(48);
    hdlr_body.extend_from_slice(&0u32.to_be_bytes()); // pre_defined
    hdlr_body.extend_from_slice(b"vide");
    hdlr_body.extend_from_slice(&[0u8; 12]); // reserved
    hdlr_body.extend_from_slice(b"TrajectDB VideoHandler\0");
    let mut hdlr_box = Vec::new();
    write_full_box(&mut hdlr_box, b"hdlr", 0, 0, &hdlr_body)?;

    // 3e. `vmhd` (flags = 1 per ISO 14496-12 §12.1.2)
    let mut vmhd_box = Vec::new();
    write_full_box(&mut vmhd_box, b"vmhd", 0, 1, &[0u8; 8])?;

    // 3f. `dinf` -> `dref` -> `url ` (self-contained flags = 1)
    let mut url_box = Vec::new();
    write_full_box(&mut url_box, b"url ", 0, 1, &[])?;
    let mut dref_body = Vec::with_capacity(4 + url_box.len());
    dref_body.extend_from_slice(&1u32.to_be_bytes());
    dref_body.extend_from_slice(&url_box);
    let mut dref_box = Vec::new();
    write_full_box(&mut dref_box, b"dref", 0, 0, &dref_body)?;
    let mut dinf_box = Vec::new();
    write_box(&mut dinf_box, b"dinf", &dref_box)?;

    // 3g. `stbl` -> `stsd` (VisualSampleEntry + real `avcC`/`hvcC`/`av1C`) + empty `stts`/`stsc`/`stsz`/`stco`
    let codec_cfg_box = match meta.codec {
        VideoCodec::H264 => build_avcc_box(meta)?,
        VideoCodec::H265 => build_hvcc_box(meta)?,
        VideoCodec::Av1 => build_av1c_box(meta)?,
    };
    let mut sample_entry_payload = Vec::with_capacity(78 + codec_cfg_box.len());
    sample_entry_payload.extend_from_slice(&[0u8; 6]); // reserved
    sample_entry_payload.extend_from_slice(&1u16.to_be_bytes()); // data_reference_index
    sample_entry_payload.extend_from_slice(&[0u8; 16]); // pre_defined + reserved + pre_defined[3]
    sample_entry_payload.extend_from_slice(&w16.to_be_bytes());
    sample_entry_payload.extend_from_slice(&h16.to_be_bytes());
    sample_entry_payload.extend_from_slice(&0x0048_0000u32.to_be_bytes()); // horizresolution 72 dpi
    sample_entry_payload.extend_from_slice(&0x0048_0000u32.to_be_bytes()); // vertresolution 72 dpi
    sample_entry_payload.extend_from_slice(&0u32.to_be_bytes()); // reserved
    sample_entry_payload.extend_from_slice(&1u16.to_be_bytes()); // frame_count
    let mut compressor = [0u8; 32];
    let label = b"TrajectDB";
    compressor[0] = label.len() as u8;
    compressor[1..1 + label.len()].copy_from_slice(label);
    sample_entry_payload.extend_from_slice(&compressor);
    sample_entry_payload.extend_from_slice(&0x0018u16.to_be_bytes()); // depth = 24
    sample_entry_payload.extend_from_slice(&0xFFFFu16.to_be_bytes()); // pre_defined = -1
    sample_entry_payload.extend_from_slice(&codec_cfg_box);

    let mut visual_entry_box = Vec::new();
    write_box(
        &mut visual_entry_box,
        &meta.codec.isobmff_sample_entry_fourcc(),
        &sample_entry_payload,
    )?;

    let mut stsd_body = Vec::with_capacity(4 + visual_entry_box.len());
    stsd_body.extend_from_slice(&1u32.to_be_bytes()); // entry_count = 1
    stsd_body.extend_from_slice(&visual_entry_box);
    let mut stsd_box = Vec::new();
    write_full_box(&mut stsd_box, b"stsd", 0, 0, &stsd_body)?;

    let mut stts_box = Vec::new();
    write_full_box(&mut stts_box, b"stts", 0, 0, &0u32.to_be_bytes())?;
    let mut stsc_box = Vec::new();
    write_full_box(&mut stsc_box, b"stsc", 0, 0, &0u32.to_be_bytes())?;
    let mut stsz_box = Vec::new();
    write_full_box(&mut stsz_box, b"stsz", 0, 0, &[0u8; 8])?;
    let mut stco_box = Vec::new();
    write_full_box(&mut stco_box, b"stco", 0, 0, &0u32.to_be_bytes())?;

    let mut stbl_payload = Vec::new();
    stbl_payload.extend_from_slice(&stsd_box);
    stbl_payload.extend_from_slice(&stts_box);
    stbl_payload.extend_from_slice(&stsc_box);
    stbl_payload.extend_from_slice(&stsz_box);
    stbl_payload.extend_from_slice(&stco_box);
    let mut stbl_box = Vec::new();
    write_box(&mut stbl_box, b"stbl", &stbl_payload)?;

    let mut minf_payload = Vec::new();
    minf_payload.extend_from_slice(&vmhd_box);
    minf_payload.extend_from_slice(&dinf_box);
    minf_payload.extend_from_slice(&stbl_box);
    let mut minf_box = Vec::new();
    write_box(&mut minf_box, b"minf", &minf_payload)?;

    let mut mdia_payload = Vec::new();
    mdia_payload.extend_from_slice(&mdhd_box);
    mdia_payload.extend_from_slice(&hdlr_box);
    mdia_payload.extend_from_slice(&minf_box);
    let mut mdia_box = Vec::new();
    write_box(&mut mdia_box, b"mdia", &mdia_payload)?;

    let mut trak_payload = Vec::new();
    trak_payload.extend_from_slice(&tkhd_box);
    trak_payload.extend_from_slice(&mdia_box);
    let mut trak_box = Vec::new();
    write_box(&mut trak_box, b"trak", &trak_payload)?;

    // 3h. `mvex` -> `mehd` + `trex`
    let mut mehd_box = Vec::new();
    write_full_box(
        &mut mehd_box,
        b"mehd",
        1,
        0,
        &total_duration_ticks.to_be_bytes(),
    )?;

    let mut trex_body = Vec::with_capacity(20);
    trex_body.extend_from_slice(&track_id.to_be_bytes());
    trex_body.extend_from_slice(&1u32.to_be_bytes()); // default_sample_description_index
    trex_body.extend_from_slice(&default_sample_duration.to_be_bytes());
    trex_body.extend_from_slice(&0u32.to_be_bytes()); // default_sample_size
    trex_body.extend_from_slice(&0x0101_0000u32.to_be_bytes()); // default non-sync flags
    let mut trex_box = Vec::new();
    write_full_box(&mut trex_box, b"trex", 0, 0, &trex_body)?;

    let mut mvex_payload = Vec::with_capacity(mehd_box.len() + trex_box.len());
    mvex_payload.extend_from_slice(&mehd_box);
    mvex_payload.extend_from_slice(&trex_box);
    let mut mvex_box = Vec::new();
    write_box(&mut mvex_box, b"mvex", &mvex_payload)?;

    let mut moov_payload = Vec::with_capacity(mvhd_box.len() + trak_box.len() + mvex_box.len());
    moov_payload.extend_from_slice(&mvhd_box);
    moov_payload.extend_from_slice(&trak_box);
    moov_payload.extend_from_slice(&mvex_box);
    let mut moov_box = Vec::new();
    write_box(&mut moov_box, b"moov", &moov_payload)?;

    // 4. Build `moof` (`mfhd` + `traf` (`tfhd` + `tfdt` + `trun`)) with exact `data_offset`
    let mut mfhd_box = Vec::new();
    write_full_box(&mut mfhd_box, b"mfhd", 0, 0, &1u32.to_be_bytes())?;

    // `tfhd` with `default-base-is-moof` (0x020000) so `trun.data_offset` is relative to `moof` start
    let mut tfhd_box = Vec::new();
    write_full_box(&mut tfhd_box, b"tfhd", 0, 0x02_0000, &track_id.to_be_bytes())?;

    // `tfdt` version 1 (64-bit baseMediaDecodeTime = 0 for standalone sliced clip)
    let mut tfdt_box = Vec::new();
    write_full_box(&mut tfdt_box, b"tfdt", 1, 0, &0u64.to_be_bytes())?;

    // `trun`: flags = data_offset (0x0001) | duration (0x0100) | size (0x0200) | flags (0x0400) [| cts (0x0800)]
    let (trun_version, trun_flags) = if has_cts_offsets {
        (1u8, 0x000F01u32)
    } else {
        (0u8, 0x000701u32)
    };
    let mut trun_body = Vec::with_capacity(8 + samples_meta.len() * if has_cts_offsets { 16 } else { 12 });
    trun_body.extend_from_slice(&(samples_meta.len() as u32).to_be_bytes());
    let data_offset_in_trun_body = trun_body.len();
    trun_body.extend_from_slice(&0i32.to_be_bytes()); // patched once moof size is known
    for s in &samples_meta {
        trun_body.extend_from_slice(&s.duration_ticks.to_be_bytes());
        trun_body.extend_from_slice(&s.size.to_be_bytes());
        trun_body.extend_from_slice(&s.flags.to_be_bytes());
        if has_cts_offsets {
            trun_body.extend_from_slice(&s.cts_offset.to_be_bytes());
        }
    }
    let mut trun_box = Vec::new();
    write_full_box(&mut trun_box, b"trun", trun_version, trun_flags, &trun_body)?;

    let mut traf_payload = Vec::with_capacity(tfhd_box.len() + tfdt_box.len() + trun_box.len());
    traf_payload.extend_from_slice(&tfhd_box);
    traf_payload.extend_from_slice(&tfdt_box);
    let trun_offset_in_traf_payload = traf_payload.len();
    traf_payload.extend_from_slice(&trun_box);
    let mut traf_box = Vec::new();
    write_box(&mut traf_box, b"traf", &traf_payload)?;

    let mut moof_payload = Vec::with_capacity(mfhd_box.len() + traf_box.len());
    moof_payload.extend_from_slice(&mfhd_box);
    let traf_offset_in_moof_payload = moof_payload.len();
    moof_payload.extend_from_slice(&traf_box);
    let mut moof_box = Vec::new();
    write_box(&mut moof_box, b"moof", &moof_payload)?;

    // Exact byte offset of `trun.data_offset` inside `moof_box`:
    // 8 (moof hdr) + traf_offset + 8 (traf hdr) + trun_offset + 12 (trun FullBox hdr) + 4 (sample_count)
    let patch_pos = 8
        + traf_offset_in_moof_payload
        + 8
        + trun_offset_in_traf_payload
        + 12
        + data_offset_in_trun_body;
    let exact_data_offset = i32::try_from(moof_box.len() + 8)
        .map_err(|_| DbError::PayloadTooLarge("moof box exceeds i32::MAX".into()))?;
    moof_box[patch_pos..patch_pos + 4].copy_from_slice(&exact_data_offset.to_be_bytes());

    // 5. Assemble final fMP4: `ftyp` + `moov` + `moof` + `mdat`
    let mut out = Vec::with_capacity(
        8 + ftyp_payload.len() + moov_box.len() + moof_box.len() + 8 + mdat_payload.len(),
    );
    write_box(&mut out, b"ftyp", &ftyp_payload)?;
    out.extend_from_slice(&moov_box);
    out.extend_from_slice(&moof_box);
    write_box(&mut out, b"mdat", &mdat_payload)?;

    Ok(out)
}

// ============================================================================
// 8. Built-in Strict ISO-BMFF Box-Tree Validator (`parse_and_validate_mp4_boxes`)
// ============================================================================

/// Node in the validated ISO-BMFF box tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mp4BoxNode {
    pub fourcc: [u8; 4],
    pub offset: usize,
    pub size: usize,
    pub header_size: usize,
    pub children: Vec<Mp4BoxNode>,
}

/// Verified compressed sample extracted from `mdat` via `moof`/`traf`/`trun` offsets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedMp4Sample {
    pub index: usize,
    pub duration_ticks: u32,
    pub size: u32,
    pub flags: u32,
    pub is_sync_keyframe: bool,
    pub mdat_byte_offset: usize,
    pub payload: Vec<u8>,
}

/// Complete structural and payload verification report from [`parse_and_validate_mp4_boxes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mp4ValidationReport {
    pub top_level_boxes: Vec<Mp4BoxNode>,
    pub major_brand: [u8; 4],
    pub codec: VideoCodec,
    pub codec_config_fourcc: [u8; 4],
    pub codec_config_bytes: Vec<u8>,
    pub width: u32,
    pub height: u32,
    pub timescale: u32,
    pub track_id: u32,
    pub moof_offset: usize,
    pub mdat_offset: usize,
    pub mdat_payload_len: usize,
    pub trun_data_offset: i32,
    pub total_duration_ticks: u64,
    pub samples: Vec<ValidatedMp4Sample>,
}

fn parse_box_children(
    data: &[u8],
    range_start: usize,
    range_end: usize,
    depth: usize,
    box_count: &mut usize,
) -> Result<Vec<Mp4BoxNode>> {
    if depth > 16 {
        return Err(DbError::Corruption("ISO-BMFF box nesting exceeds depth 16".into()));
    }
    let mut nodes = Vec::new();
    let mut pos = range_start;
    while pos < range_end {
        if *box_count >= MAX_MP4_BOXES {
            return Err(DbError::PayloadTooLarge(format!(
                "ISO-BMFF box count exceeds MAX_MP4_BOXES ({MAX_MP4_BOXES})"
            )));
        }
        *box_count += 1;

        if pos.checked_add(8).is_none_or(|e| e > range_end) {
            return Err(DbError::Corruption(format!(
                "truncated ISO-BMFF box header at offset {pos}"
            )));
        }
        let raw_size = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
        let fourcc: [u8; 4] = data[pos + 4..pos + 8].try_into().unwrap();
        let (box_size, hdr_len) = if raw_size == 1 {
            if pos.checked_add(16).is_none_or(|e| e > range_end) {
                return Err(DbError::Corruption("truncated ISO-BMFF 64-bit largesize".into()));
            }
            let sz64 = u64::from_be_bytes(data[pos + 8..pos + 16].try_into().unwrap());
            let sz = usize::try_from(sz64)
                .map_err(|_| DbError::Corruption("ISO-BMFF largesize exceeds usize".into()))?;
            (sz, 16)
        } else if raw_size == 0 {
            (range_end - pos, 8)
        } else {
            (raw_size, 8)
        };
        if box_size < hdr_len {
            return Err(DbError::Corruption(format!(
                "invalid ISO-BMFF box '{}' size {box_size} < header {hdr_len} at offset {pos}",
                String::from_utf8_lossy(&fourcc)
            )));
        }
        let payload_end = pos.checked_add(box_size).ok_or_else(|| {
            DbError::Corruption(format!(
                "ISO-BMFF box '{}' size {box_size} overflows offset {pos}",
                String::from_utf8_lossy(&fourcc)
            ))
        })?;
        if payload_end > range_end {
            return Err(DbError::Corruption(format!(
                "invalid ISO-BMFF box '{}' size {box_size} at offset {pos} (limit {range_end})",
                String::from_utf8_lossy(&fourcc)
            )));
        }

        let payload_start = pos + hdr_len;
        let payload_len = payload_end - payload_start;

        let children = match &fourcc {
            b"moov" | b"trak" | b"mdia" | b"minf" | b"dinf" | b"stbl" | b"mvex" | b"moof"
            | b"traf" => parse_box_children(data, payload_start, payload_end, depth + 1, box_count)?,
            b"dref" | b"stsd" => {
                // FullBox (4B) + entry_count (4B) followed by child boxes
                if payload_len < 8 {
                    return Err(DbError::Corruption("truncated dref/stsd box".into()));
                }
                parse_box_children(data, payload_start + 8, payload_end, depth + 1, box_count)?
            }
            b"avc1" | b"hvc1" | b"av01" => {
                // VisualSampleEntry has 78 fixed bytes before nested codec config box
                if payload_len < 78 {
                    return Err(DbError::Corruption("truncated VisualSampleEntry box".into()));
                }
                parse_box_children(data, payload_start + 78, payload_end, depth + 1, box_count)?
            }
            _ => Vec::new(),
        };

        nodes.push(Mp4BoxNode {
            fourcc,
            offset: pos,
            size: box_size,
            header_size: hdr_len,
            children,
        });
        pos = payload_end;
    }
    Ok(nodes)
}

fn find_box<'a>(nodes: &'a [Mp4BoxNode], fourcc: &[u8; 4]) -> Option<&'a Mp4BoxNode> {
    nodes.iter().find(|n| &n.fourcc == fourcc)
}

/// Strictly parse and validate an ISO/IEC 14496-12 fragmented MP4 (`fMP4`) buffer:
/// verifies every box length, nested box hierarchy, `avcC`/`hvcC`/`av1C` presence, `trun.data_offset`
/// pointing inside `mdat`, and extracts every sample's exact compressed bytes.
pub fn parse_and_validate_mp4_boxes(bytes: &[u8]) -> Result<Mp4ValidationReport> {
    if bytes.len() < 16 {
        return Err(DbError::Corruption("MP4 buffer too small".into()));
    }
    let mut box_count = 0usize;
    let top = parse_box_children(bytes, 0, bytes.len(), 0, &mut box_count)?;

    let payload_start = |b: &Mp4BoxNode| b.offset + b.header_size;
    let payload_len = |b: &Mp4BoxNode| b.size.saturating_sub(b.header_size);

    let ftyp = find_box(&top, b"ftyp")
        .ok_or_else(|| DbError::Corruption("missing required ftyp box".into()))?;
    if payload_len(ftyp) < 8 {
        return Err(DbError::Corruption("ftyp box too small".into()));
    }
    let ftyp_p = payload_start(ftyp);
    let major_brand: [u8; 4] = bytes[ftyp_p..ftyp_p + 4].try_into().unwrap();

    let moov = find_box(&top, b"moov")
        .ok_or_else(|| DbError::Corruption("missing required moov box".into()))?;
    let mvhd = find_box(&moov.children, b"mvhd")
        .ok_or_else(|| DbError::Corruption("missing moov/mvhd box".into()))?;
    if payload_len(mvhd) < 4 {
        return Err(DbError::Corruption("mvhd box truncated".into()));
    }
    let mvhd_p = payload_start(mvhd);
    let timescale = match bytes[mvhd_p] {
        0 => {
            if payload_len(mvhd) < 24 {
                return Err(DbError::Corruption("mvhd v0 box truncated".into()));
            }
            u32::from_be_bytes(bytes[mvhd_p + 12..mvhd_p + 16].try_into().unwrap())
        }
        1 => {
            if payload_len(mvhd) < 32 {
                return Err(DbError::Corruption("mvhd v1 box truncated".into()));
            }
            u32::from_be_bytes(bytes[mvhd_p + 20..mvhd_p + 24].try_into().unwrap())
        }
        v => {
            return Err(DbError::Corruption(format!("unsupported mvhd version {v}")));
        }
    };

    let trak = find_box(&moov.children, b"trak")
        .ok_or_else(|| DbError::Corruption("missing moov/trak box".into()))?;
    let tkhd = find_box(&trak.children, b"tkhd")
        .ok_or_else(|| DbError::Corruption("missing trak/tkhd box".into()))?;
    if payload_len(tkhd) < 4 {
        return Err(DbError::Corruption("tkhd box truncated".into()));
    }
    let tkhd_p = payload_start(tkhd);
    let track_id = match bytes[tkhd_p] {
        0 => {
            if payload_len(tkhd) < 84 {
                return Err(DbError::Corruption("tkhd v0 box truncated".into()));
            }
            u32::from_be_bytes(bytes[tkhd_p + 12..tkhd_p + 16].try_into().unwrap())
        }
        1 => {
            if payload_len(tkhd) < 96 {
                return Err(DbError::Corruption("tkhd v1 box truncated".into()));
            }
            u32::from_be_bytes(bytes[tkhd_p + 20..tkhd_p + 24].try_into().unwrap())
        }
        v => {
            return Err(DbError::Corruption(format!("unsupported tkhd version {v}")));
        }
    };

    let mdia = find_box(&trak.children, b"mdia")
        .ok_or_else(|| DbError::Corruption("missing trak/mdia box".into()))?;
    let _mdhd = find_box(&mdia.children, b"mdhd")
        .ok_or_else(|| DbError::Corruption("missing mdia/mdhd box".into()))?;
    let hdlr = find_box(&mdia.children, b"hdlr")
        .ok_or_else(|| DbError::Corruption("missing mdia/hdlr box".into()))?;
    let hdlr_p = payload_start(hdlr);
    if payload_len(hdlr) < 16 || &bytes[hdlr_p + 8..hdlr_p + 12] != b"vide" {
        return Err(DbError::Corruption("mdia/hdlr is not a 'vide' handler".into()));
    }

    let minf = find_box(&mdia.children, b"minf")
        .ok_or_else(|| DbError::Corruption("missing mdia/minf box".into()))?;
    let _vmhd = find_box(&minf.children, b"vmhd")
        .ok_or_else(|| DbError::Corruption("missing minf/vmhd box".into()))?;
    let dinf = find_box(&minf.children, b"dinf")
        .ok_or_else(|| DbError::Corruption("missing minf/dinf box".into()))?;
    let _dref = find_box(&dinf.children, b"dref")
        .ok_or_else(|| DbError::Corruption("missing dinf/dref box".into()))?;

    let stbl = find_box(&minf.children, b"stbl")
        .ok_or_else(|| DbError::Corruption("missing minf/stbl box".into()))?;
    for req in [b"stsd", b"stts", b"stsc", b"stsz", b"stco"] {
        if find_box(&stbl.children, req).is_none() {
            return Err(DbError::Corruption(format!(
                "missing stbl/{} box",
                String::from_utf8_lossy(req)
            )));
        }
    }
    let stsd = find_box(&stbl.children, b"stsd").unwrap();
    let sample_entry = stsd
        .children
        .first()
        .ok_or_else(|| DbError::Corruption("stsd contains no sample entry".into()))?;

    let (codec, expected_cfg) = match &sample_entry.fourcc {
        b"avc1" => (VideoCodec::H264, *b"avcC"),
        b"hvc1" => (VideoCodec::H265, *b"hvcC"),
        b"av01" => (VideoCodec::Av1, *b"av1C"),
        other => {
            return Err(DbError::Corruption(format!(
                "unexpected sample entry '{}'",
                String::from_utf8_lossy(other)
            )));
        }
    };
    if payload_len(sample_entry) < 78 {
        return Err(DbError::Corruption("VisualSampleEntry payload truncated".into()));
    }
    let se_p = payload_start(sample_entry);
    let width = u16::from_be_bytes(bytes[se_p + 24..se_p + 26].try_into().unwrap()) as u32;
    let height = u16::from_be_bytes(bytes[se_p + 26..se_p + 28].try_into().unwrap()) as u32;

    let cfg_box = find_box(&sample_entry.children, &expected_cfg).ok_or_else(|| {
        DbError::Corruption(format!(
            "missing {} box inside sample entry",
            String::from_utf8_lossy(&expected_cfg)
        ))
    })?;
    let cfg_p = payload_start(cfg_box);
    let codec_config_bytes = bytes[cfg_p..cfg_box.offset + cfg_box.size].to_vec();
    if codec_config_bytes.len() < 4 {
        return Err(DbError::Corruption("codec configuration box too short".into()));
    }

    let mvex = find_box(&moov.children, b"mvex")
        .ok_or_else(|| DbError::Corruption("missing moov/mvex box".into()))?;
    let _trex = find_box(&mvex.children, b"trex")
        .ok_or_else(|| DbError::Corruption("missing mvex/trex box".into()))?;

    let moof = find_box(&top, b"moof")
        .ok_or_else(|| DbError::Corruption("missing required moof box".into()))?;
    let _mfhd = find_box(&moof.children, b"mfhd")
        .ok_or_else(|| DbError::Corruption("missing moof/mfhd box".into()))?;
    let traf = find_box(&moof.children, b"traf")
        .ok_or_else(|| DbError::Corruption("missing moof/traf box".into()))?;
    let tfhd = find_box(&traf.children, b"tfhd")
        .ok_or_else(|| DbError::Corruption("missing traf/tfhd box".into()))?;
    let _tfdt = find_box(&traf.children, b"tfdt")
        .ok_or_else(|| DbError::Corruption("missing traf/tfdt box".into()))?;
    let trun = find_box(&traf.children, b"trun")
        .ok_or_else(|| DbError::Corruption("missing traf/trun box".into()))?;

    if tfhd.size < tfhd.header_size + 8 {
        return Err(DbError::Corruption("tfhd box truncated".into()));
    }
    let tfhd_p = payload_start(tfhd);
    let tfhd_flags = u32::from_be_bytes([
        0,
        bytes[tfhd_p + 1],
        bytes[tfhd_p + 2],
        bytes[tfhd_p + 3],
    ]);
    if (tfhd_flags & 0x02_0000) == 0 {
        return Err(DbError::Corruption(
            "tfhd missing default-base-is-moof flag".into(),
        ));
    }

    let mdat = find_box(&top, b"mdat")
        .ok_or_else(|| DbError::Corruption("missing required mdat box".into()))?;
    let mdat_data_start = payload_start(mdat);
    let mdat_data_end = mdat.offset + mdat.size;

    // Parse `trun` table and validate every sample payload slice inside `mdat`
    if trun.size < trun.header_size + 8 {
        return Err(DbError::Corruption("trun box truncated".into()));
    }
    let trun_p = payload_start(trun);
    let trun_end = trun.offset + trun.size;
    let trun_flags = u32::from_be_bytes([
        0,
        bytes[trun_p + 1],
        bytes[trun_p + 2],
        bytes[trun_p + 3],
    ]);
    let sample_count =
        u32::from_be_bytes(bytes[trun_p + 4..trun_p + 8].try_into().unwrap()) as usize;
    let mut tpos = trun_p + 8;

    let trun_data_offset = if (trun_flags & 0x000001) != 0 {
        let next = tpos
            .checked_add(4)
            .ok_or_else(|| DbError::Corruption("trun data_offset overflow".into()))?;
        if next > trun_end {
            return Err(DbError::Corruption("truncated trun data_offset".into()));
        }
        let v = i32::from_be_bytes(bytes[tpos..next].try_into().unwrap());
        tpos = next;
        v
    } else {
        return Err(DbError::Corruption("trun missing data_offset flag".into()));
    };
    let first_sample_flags = if (trun_flags & 0x000004) != 0 {
        let next = tpos
            .checked_add(4)
            .ok_or_else(|| DbError::Corruption("trun first_sample_flags overflow".into()))?;
        if next > trun_end {
            return Err(DbError::Corruption(
                "truncated trun first_sample_flags".into(),
            ));
        }
        let v = u32::from_be_bytes(bytes[tpos..next].try_into().unwrap());
        tpos = next;
        Some(v)
    } else {
        None
    };

    let resolved_cursor = (moof.offset as i64)
        .checked_add(trun_data_offset as i64)
        .and_then(|v| usize::try_from(v).ok())
        .ok_or_else(|| {
            DbError::Corruption(format!(
                "trun data_offset ({trun_data_offset}) underflows/overflows moof offset {}",
                moof.offset
            ))
        })?;
    let mut sample_cursor = resolved_cursor;
    if sample_cursor < mdat_data_start || sample_cursor > mdat_data_end {
        return Err(DbError::Corruption(format!(
            "trun data_offset ({trun_data_offset}) resolves to {sample_cursor}, outside mdat [{mdat_data_start}..{mdat_data_end}]"
        )));
    }

    let has_dur = (trun_flags & 0x000100) != 0;
    let has_size = (trun_flags & 0x000200) != 0;
    let has_flags = (trun_flags & 0x000400) != 0;
    let has_cts = (trun_flags & 0x000800) != 0;

    if !has_size {
        return Err(DbError::Corruption("trun missing sample_size flag".into()));
    }
    if sample_count > MAX_VGOP_TOTAL_FRAMES {
        return Err(DbError::PayloadTooLarge(format!(
            "trun sample_count {sample_count} exceeds MAX_VGOP_TOTAL_FRAMES ({MAX_VGOP_TOTAL_FRAMES})"
        )));
    }
    let entry_bytes =
        (usize::from(has_dur) + usize::from(has_size) + usize::from(has_flags) + usize::from(has_cts))
            * 4;
    let table_bytes = sample_count
        .checked_mul(entry_bytes)
        .ok_or_else(|| DbError::Corruption("trun sample table size overflow".into()))?;
    let table_end = tpos
        .checked_add(table_bytes)
        .ok_or_else(|| DbError::Corruption("trun sample table offset overflow".into()))?;
    if table_end > trun_end {
        return Err(DbError::Corruption(format!(
            "truncated trun sample table: need {table_bytes} bytes at {tpos}, trun ends at {trun_end}"
        )));
    }

    let mut samples = Vec::with_capacity(sample_count.min(4096));
    let mut total_duration_ticks = 0u64;
    for idx in 0..sample_count {
        let duration_ticks = if has_dur {
            let v = u32::from_be_bytes(bytes[tpos..tpos + 4].try_into().unwrap());
            tpos += 4;
            v
        } else {
            0
        };
        let size = {
            let v = u32::from_be_bytes(bytes[tpos..tpos + 4].try_into().unwrap());
            tpos += 4;
            v
        };
        let flags = if has_flags {
            let v = u32::from_be_bytes(bytes[tpos..tpos + 4].try_into().unwrap());
            tpos += 4;
            v
        } else if idx == 0 {
            first_sample_flags.unwrap_or(0)
        } else {
            0
        };
        if has_cts {
            tpos += 4;
        }

        let end = sample_cursor
            .checked_add(size as usize)
            .ok_or_else(|| DbError::Corruption("sample offset overflow".into()))?;
        if end > mdat_data_end {
            return Err(DbError::Corruption(format!(
                "sample {idx} [{sample_cursor}..{end}] exceeds mdat end {mdat_data_end}"
            )));
        }

        total_duration_ticks = total_duration_ticks.saturating_add(duration_ticks as u64);
        let is_sync_keyframe = (flags & 0x0001_0000) == 0;
        samples.push(ValidatedMp4Sample {
            index: idx,
            duration_ticks,
            size,
            flags,
            is_sync_keyframe,
            mdat_byte_offset: sample_cursor,
            payload: bytes[sample_cursor..end].to_vec(),
        });
        sample_cursor = end;
    }

    if sample_cursor != mdat_data_end {
        return Err(DbError::Corruption(format!(
            "mdat payload mismatch: trun samples ended at {sample_cursor}, mdat ended at {mdat_data_end}"
        )));
    }

    let moof_offset = moof.offset;
    let mdat_offset = mdat.offset;

    Ok(Mp4ValidationReport {
        top_level_boxes: top,
        major_brand,
        codec,
        codec_config_fourcc: expected_cfg,
        codec_config_bytes,
        width,
        height,
        timescale,
        track_id,
        moof_offset,
        mdat_offset,
        mdat_payload_len: mdat_data_end - mdat_data_start,
        trun_data_offset,
        total_duration_ticks,
        samples,
    })
}

// ============================================================================
// 9. Multi-Camera N-Rig Synchronized Slicer (`MultiCamRigIndex`)
// ============================================================================

/// Cross-camera synchronized keyframe alignment window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiCamAlignedWindow {
    pub requested_start_ns: i64,
    pub requested_end_ns: i64,
    /// Earliest preceding keyframe timestamp across all cameras in the rig.
    pub earliest_keyframe_ns: i64,
    /// Latest preceding keyframe timestamp across all cameras in the rig.
    pub latest_keyframe_ns: i64,
    /// Maximum inter-camera GOP start skew (`latest_keyframe_ns - earliest_keyframe_ns`).
    pub max_keyframe_skew_ns: i64,
    pub per_camera: BTreeMap<String, GopSeekResult>,
}

/// Output bundle of synchronized multi-camera slices (one per camera in the rig).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiCamSliceBundle {
    pub alignment: MultiCamAlignedWindow,
    pub clips: BTreeMap<String, SlicedClip>,
}

/// Synchronized N-camera rig GOP index (e.g., an 8-camera autonomous-vehicle rig).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MultiCamRigIndex {
    cameras: BTreeMap<String, VideoGopIndex>,
}

impl MultiCamRigIndex {
    pub fn new() -> Self {
        Self {
            cameras: BTreeMap::new(),
        }
    }

    pub fn add_camera(&mut self, index: VideoGopIndex) -> Result<()> {
        if self.cameras.len() >= MAX_RIG_CAMERAS
            && !self.cameras.contains_key(&index.metadata.camera_name)
        {
            return Err(DbError::PayloadTooLarge(
                "MultiCamRigIndex camera count exceeds MAX_RIG_CAMERAS".into(),
            ));
        }
        self.cameras
            .insert(index.metadata.camera_name.clone(), index);
        Ok(())
    }

    pub fn camera(&self, name: &str) -> Option<&VideoGopIndex> {
        self.cameras.get(name)
    }

    pub fn camera_count(&self) -> usize {
        self.cameras.len()
    }

    pub fn camera_names(&self) -> Vec<&str> {
        self.cameras.keys().map(String::as_str).collect()
    }

    /// Compute the keyframe-aligned `[start_ns, end_ns]` seek window across all cameras in `O(C * log G)`.
    pub fn align_window(&self, start_ns: i64, end_ns: i64) -> Result<MultiCamAlignedWindow> {
        if self.cameras.is_empty() {
            return Err(DbError::NotFound("MultiCamRigIndex contains no cameras".into()));
        }
        let mut per_camera = BTreeMap::new();
        let mut earliest_kf = i64::MAX;
        let mut latest_kf = i64::MIN;

        for (name, idx) in &self.cameras {
            let seek = idx.seek_gop_range(start_ns, end_ns)?;
            earliest_kf = earliest_kf.min(seek.actual_start_pts_ns);
            latest_kf = latest_kf.max(seek.actual_start_pts_ns);
            per_camera.insert(name.clone(), seek);
        }

        Ok(MultiCamAlignedWindow {
            requested_start_ns: start_ns,
            requested_end_ns: end_ns,
            earliest_keyframe_ns: earliest_kf,
            latest_keyframe_ns: latest_kf,
            max_keyframe_skew_ns: latest_kf.saturating_sub(earliest_kf),
            per_camera,
        })
    }

    /// Slice ALL cameras in the rig into zero-transcode `fMP4` clips covering the exact shared window.
    pub fn slice_all_fmp4(
        &self,
        raw_streams: &BTreeMap<String, &[u8]>,
        start_ns: i64,
        end_ns: i64,
    ) -> Result<MultiCamSliceBundle> {
        let alignment = self.align_window(start_ns, end_ns)?;
        let mut clips = BTreeMap::new();
        for (name, idx) in &self.cameras {
            let raw = raw_streams.get(name).ok_or_else(|| {
                DbError::NotFound(format!("missing raw elementary stream for camera '{name}'"))
            })?;
            let clip = idx.mux_slice_to_fmp4(raw, start_ns, end_ns)?;
            clips.insert(name.clone(), clip);
        }
        Ok(MultiCamSliceBundle { alignment, clips })
    }

    /// Slice ALL cameras in the rig into raw Annex-B / OBU elementary clips covering the shared window.
    pub fn slice_all_annex_b(
        &self,
        raw_streams: &BTreeMap<String, &[u8]>,
        start_ns: i64,
        end_ns: i64,
    ) -> Result<MultiCamSliceBundle> {
        let alignment = self.align_window(start_ns, end_ns)?;
        let mut clips = BTreeMap::new();
        for (name, idx) in &self.cameras {
            let raw = raw_streams.get(name).ok_or_else(|| {
                DbError::NotFound(format!("missing raw elementary stream for camera '{name}'"))
            })?;
            let clip = idx.slice_annex_b(raw, start_ns, end_ns)?;
            clips.insert(name.clone(), clip);
        }
        Ok(MultiCamSliceBundle { alignment, clips })
    }

    /// Persist the entire N-camera rig GOP index into compact `MCRG01` binary format with CRC32C.
    pub fn encode_bin(&self) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        buf.extend_from_slice(MCRG_MAGIC);
        buf.push(VGOP_VERSION);
        buf.extend_from_slice(&(self.cameras.len() as u32).to_le_bytes());
        for idx in self.cameras.values() {
            let encoded = idx.encode_bin()?;
            buf.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
            buf.extend_from_slice(&encoded);
        }
        let checksum = crc32c(&buf);
        buf.extend_from_slice(&checksum.to_le_bytes());
        Ok(buf)
    }

    /// Decode and verify an `MCRG01` multi-camera rig index.
    pub fn decode_bin(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 6 + 1 + 4 + 4 {
            return Err(DbError::Corruption("MCRG01 buffer too short".into()));
        }
        if &bytes[0..6] != MCRG_MAGIC {
            return Err(DbError::Corruption("invalid MCRG01 magic".into()));
        }
        let payload_len = bytes.len() - 4;
        let expected_crc = u32::from_le_bytes(bytes[payload_len..].try_into().unwrap());
        let actual_crc = crc32c(&bytes[..payload_len]);
        if expected_crc != actual_crc {
            return Err(DbError::Corruption("MCRG01 CRC32C mismatch".into()));
        }
        let mut cur = BinCursor::new(&bytes[6..payload_len]);
        let version = cur.read_u8()?;
        if version != VGOP_VERSION {
            return Err(DbError::Corruption(format!(
                "unsupported MCRG01 version {version}"
            )));
        }
        let count = cur.read_u32_le()? as usize;
        if count > MAX_RIG_CAMERAS {
            return Err(DbError::PayloadTooLarge(
                "MCRG01 camera count exceeds MAX_RIG_CAMERAS".into(),
            ));
        }
        let mut rig = Self::new();
        for _ in 0..count {
            let len = cur.read_u32_le()? as usize;
            let slice = cur.read_bytes(len)?;
            let cam = VideoGopIndex::decode_bin(slice)?;
            rig.add_camera(cam)?;
        }
        if cur.remaining() != 0 {
            return Err(DbError::Corruption("MCRG01 trailing bytes".into()));
        }
        Ok(rig)
    }
}

// ============================================================================
// Internal Binary Cursor Helpers
// ============================================================================

struct BinCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BinCursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| DbError::Corruption("binary cursor offset overflow".into()))?;
        if end > self.data.len() {
            return Err(DbError::Corruption(
                "unexpected EOF decoding VGOP01/MCRG01".into(),
            ));
        }
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn read_u8(&mut self) -> Result<u8> {
        Ok(self.read_bytes(1)?[0])
    }

    fn read_u16_le(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.read_bytes(2)?.try_into().unwrap()))
    }

    fn read_u32_le(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.read_bytes(4)?.try_into().unwrap()))
    }

    fn read_u64_le(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.read_bytes(8)?.try_into().unwrap()))
    }

    fn read_i64_le(&mut self) -> Result<i64> {
        Ok(i64::from_le_bytes(self.read_bytes(8)?.try_into().unwrap()))
    }
}

fn write_param_set_vec(buf: &mut Vec<u8>, items: &[Vec<u8>]) -> Result<()> {
    if items.len() > MAX_VGOP_PARAM_SETS {
        return Err(DbError::PayloadTooLarge(
            "parameter set count exceeds MAX_VGOP_PARAM_SETS".into(),
        ));
    }
    buf.extend_from_slice(&(items.len() as u16).to_le_bytes());
    for item in items {
        if item.len() > MAX_VGOP_PARAM_SET_BYTES {
            return Err(DbError::PayloadTooLarge(
                "parameter set exceeds MAX_VGOP_PARAM_SET_BYTES".into(),
            ));
        }
        buf.extend_from_slice(&(item.len() as u32).to_le_bytes());
        buf.extend_from_slice(item);
    }
    Ok(())
}

fn read_param_set_vec(cur: &mut BinCursor<'_>) -> Result<Vec<Vec<u8>>> {
    let count = cur.read_u16_le()? as usize;
    if count > MAX_VGOP_PARAM_SETS {
        return Err(DbError::PayloadTooLarge(
            "VGOP01 parameter set count exceeds safety cap".into(),
        ));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let len = cur.read_u32_le()? as usize;
        if len > MAX_VGOP_PARAM_SET_BYTES {
            return Err(DbError::PayloadTooLarge(
                "VGOP01 parameter set size exceeds safety cap".into(),
            ));
        }
        out.push(cur.read_bytes(len)?.to_vec());
    }
    Ok(out)
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// Helper: bit writer for constructing exact spec-compliant bitstreams in unit tests.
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
        fn finish_rbsp(mut self) -> Vec<u8> {
            self.write_bit(1); // rbsp_stop_one_bit
            while self.bit_count != 0 {
                self.write_bit(0);
            }
            self.buf
        }
    }

    #[test]
    fn rbsp_unescape_and_escape_roundtrip() {
        let rbsp = vec![0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xFF];
        let escaped = escape_rbsp(&rbsp);
        assert!(
            !escaped.windows(3).any(|w| w == [0, 0, 1] || w == [0, 0, 0]),
            "escaped payload must not contain start codes"
        );
        assert_eq!(unescape_rbsp(&escaped), rbsp);
    }

    #[test]
    fn exp_golomb_ue_and_se_exact() {
        let mut bw = BitWriter::new();
        for v in [0u32, 1, 2, 3, 7, 15, 67, 119, 1024, 65535] {
            bw.write_ue(v);
        }
        let bytes = bw.finish_rbsp();
        let mut br = BitReader::new(&bytes);
        for expected in [0u32, 1, 2, 3, 7, 15, 67, 119, 1024, 65535] {
            assert_eq!(br.read_ue().unwrap(), expected);
        }

        // Verify se(v) mapping: 0->0, 1->1, 2->-1, 3->2, 4->-2, 5->3, 6->-3
        let mut bw2 = BitWriter::new();
        for code in 0..=6u32 {
            bw2.write_ue(code);
        }
        let b2 = bw2.finish_rbsp();
        let mut br2 = BitReader::new(&b2);
        assert_eq!(br2.read_se().unwrap(), 0);
        assert_eq!(br2.read_se().unwrap(), 1);
        assert_eq!(br2.read_se().unwrap(), -1);
        assert_eq!(br2.read_se().unwrap(), 2);
        assert_eq!(br2.read_se().unwrap(), -2);
        assert_eq!(br2.read_se().unwrap(), 3);
        assert_eq!(br2.read_se().unwrap(), -3);
    }

    #[test]
    fn h264_sps_decode_1920x1080_high_profile_and_1280x960_baseline() {
        // Real 1920x1080 High profile (100), level 4.0 (40), 4:2:0, 1088 cropped by bottom=4 (8px) -> 1080
        let mut bw = BitWriter::new();
        bw.write_bits(100, 8); // High profile
        bw.write_bits(0x00, 8); // constraint flags
        bw.write_bits(40, 8); // level 4.0
        bw.write_ue(0); // sps_id
        bw.write_ue(1); // chroma_format_idc = 4:2:0
        bw.write_ue(0); // bit_depth_luma_minus8
        bw.write_ue(0); // bit_depth_chroma_minus8
        bw.write_bit(0); // qpprime_y_zero_transform_bypass
        bw.write_bit(0); // seq_scaling_matrix_present_flag
        bw.write_ue(0); // log2_max_frame_num_minus4
        bw.write_ue(0); // pic_order_cnt_type
        bw.write_ue(0); // log2_max_pic_order_cnt_lsb_minus4
        bw.write_ue(2); // max_num_ref_frames
        bw.write_bit(0); // gaps_in_frame_num_value_allowed
        bw.write_ue(119); // 120 * 16 = 1920
        bw.write_ue(67); // 68 * 16 = 1088
        bw.write_bit(1); // frame_mbs_only_flag
        bw.write_bit(1); // direct_8x8_inference_flag
        bw.write_bit(1); // frame_cropping_flag
        bw.write_ue(0); // left
        bw.write_ue(0); // right
        bw.write_ue(0); // top
        bw.write_ue(4); // bottom = 4 * 2 = 8px -> 1080
        let mut sps_1080p = vec![0x67];
        sps_1080p.extend_from_slice(&escape_rbsp(&bw.finish_rbsp()));

        let info = parse_h264_sps(&sps_1080p).unwrap();
        assert_eq!(info.profile_idc, 100);
        assert_eq!(info.level_idc, 40);
        assert_eq!(info.width, 1920);
        assert_eq!(info.height, 1080);
        assert!(info.frame_mbs_only_flag);
        assert!(info.frame_cropping_flag);

        // Baseline (66) 1280x960 (1.2MP automotive camera resolution)
        let mut bw2 = BitWriter::new();
        bw2.write_bits(66, 8); // Baseline
        bw2.write_bits(0xC0, 8); // constraint_set0 + constraint_set1
        bw2.write_bits(31, 8); // level 3.1
        bw2.write_ue(0); // sps_id
        bw2.write_ue(0); // log2_max_frame_num_minus4
        bw2.write_ue(2); // pic_order_cnt_type = 2
        bw2.write_ue(1); // max_num_ref_frames
        bw2.write_bit(0); // gaps
        bw2.write_ue(79); // 80 * 16 = 1280
        bw2.write_ue(59); // 60 * 16 = 960
        bw2.write_bit(1); // frame_mbs_only
        bw2.write_bit(1); // direct_8x8
        bw2.write_bit(0); // no cropping
        let mut sps_1280 = vec![0x67];
        sps_1280.extend_from_slice(&escape_rbsp(&bw2.finish_rbsp()));

        let info2 = parse_h264_sps(&sps_1280).unwrap();
        assert_eq!(info2.profile_idc, 66);
        assert_eq!(info2.constraint_set_flags, 0xC0);
        assert_eq!(info2.level_idc, 31);
        assert_eq!(info2.width, 1280);
        assert_eq!(info2.height, 960);
    }

    #[test]
    fn av1_leb128_and_keyframe_detection() {
        let mut encoded = Vec::new();
        write_av1_leb128(0x12345, &mut encoded);
        let (decoded, consumed) = read_av1_leb128(&encoded).unwrap();
        assert_eq!(decoded, 0x12345);
        assert_eq!(consumed, encoded.len());

        // show_existing_frame=0, frame_type=0 (KEY_FRAME) -> 0b000_xxxxx
        assert!(is_av1_frame_keyframe(&[0x00], false).unwrap());
        // show_existing_frame=0, frame_type=1 (INTER_FRAME) -> 0b001_xxxxx
        assert!(!is_av1_frame_keyframe(&[0x20], false).unwrap());
        // show_existing_frame=1 -> 0b100_xxxxx
        assert!(!is_av1_frame_keyframe(&[0x80], false).unwrap());
    }

    #[test]
    fn vgop_binary_roundtrip_and_crc_tamper_detection() {
        let mut meta = VideoTrackMetadata::new(1, "front_wide", VideoCodec::H264);
        meta.width = 1920;
        meta.height = 1080;
        meta.sps.push(vec![0x67, 0x64, 0x00, 0x28]);
        meta.pps.push(vec![0x68, 0xEE, 0x3C, 0x80]);

        let mut idx = VideoGopIndex::new(meta);
        idx.gops.push(GopEntry {
            gop_id: 0,
            keyframe_pts_ns: 0,
            end_pts_ns: 1_000_000_000,
            byte_offset: 0,
            byte_len: 1024,
            frame_count: 1,
            frames: vec![FrameIndexEntry {
                pts_ns: 0,
                dts_ns: 0,
                duration_ns: 33_333_333,
                byte_offset: 0,
                byte_len: 1024,
                is_keyframe: true,
            }],
        });

        let bin = idx.encode_bin().unwrap();
        let decoded = VideoGopIndex::decode_bin(&bin).unwrap();
        assert_eq!(decoded, idx);

        let mut tampered = bin.clone();
        tampered[12] ^= 0x55;
        assert!(VideoGopIndex::decode_bin(&tampered).is_err());
    }

    #[test]
    fn from_str_name_names_wrong_value_and_is_not_rights_refusal() {
        let err = VideoCodec::from_str_name("permission denied").unwrap_err();
        match err {
            DbError::InvalidArgument(msg) => {
                assert_eq!(
                    msg,
                    "unsupported video codec 'permission denied' (expected h264, h265, or av1)"
                );
                assert!(!crate::error::is_rights_refusal_text(&msg));
            }
            other => panic!("expected InvalidArgument, got {other:?}"),
        }
    }
}
