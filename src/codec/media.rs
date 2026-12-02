//! 100% Bit-Exact Lossless Image, Video Frame-Delta, FastCDC Chunker & Universal Blob Codecs.
//!
//! - **Raw Image Lossless (`TI01`)**:
//!   - Reversible Integer Color Transform (**YCoCg-R**, 100% exact lifting with compact 9-bit chroma
//!     overflow bit-plane elided completely when all pixels satisfy `|Co| <= 127 && |Cg| <= 127`).
//!   - Per-row adaptive **PNG Spatial Predictors** (`None`, `Sub`, `Up`, `Average`, `Paeth`)
//!     choosing minimum-SAD scanline filter, compressed via `compress_adaptive`.
//!   - Supports `Gray8`, `Gray16` (16-bit depth maps), `Rgb8`, and `Rgba8` (UI screenshots & robot cameras).
//! - **Temporal Frame-Delta (`TD01`)**: compares Raw Keyframe vs Byte-Sub residual vs XOR residual
//!   and stores the strictly smallest lossless delta with CRC32C verification.
//! - **FastCDC (USENIX ATC 2016)** Gear-hash content-defined chunker with normalized chunking
//!   for shift-invariant cross-trajectory deduplication.
//! - **Universal Lossless Blob (`encode_blob_lossless` / `decode_blob_lossless`)**: auto-detects
//!   already-compressed media/archives (`detect_media_format`) for zero-CPU `Raw` + CRC32C passthrough,
//!   otherwise applies `compress_adaptive`.

use crate::codec::compress::{
    CompressionCodec, CompressionProfile, compress_adaptive, decompress_adaptive,
    detect_media_format, frame_codec,
};
use crate::crypto::crc32c::crc32c;
use crate::error::{DbError, Result};

/// Lossless raw image frame magic (`TI01`).
pub const IMAGE_MAGIC: &[u8; 4] = b"TI01";
/// Image header: `4B magic + 4B width + 4B height + 1B format + 1B flags + 4B crc32c`.
pub const IMAGE_HEADER_LEN: usize = 18;
/// Global safety cap on decoded pixels (64 megapixels).
pub const MAX_IMAGE_PIXELS: usize = 64 * 1024 * 1024;

const IMG_FLAG_YCOCG_R: u8 = 0x01;
const IMG_FLAG_HAS_HI_BITS: u8 = 0x02;

/// Lossless temporal frame-delta magic (`TD01`).
pub const DELTA_MAGIC: &[u8; 4] = b"TD01";
/// Frame-delta header: `4B magic + 1B mode + 4B orig_len + 4B crc32c`.
pub const DELTA_HEADER_LEN: usize = 13;

const DELTA_MODE_KEYFRAME: u8 = 0;
const DELTA_MODE_BYTE_SUB: u8 = 1;
const DELTA_MODE_XOR: u8 = 2;

/// Raw pixel layout for lossless image encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PixelFormat {
    Gray8 = 1,
    Gray16 = 2,
    Rgb8 = 3,
    Rgba8 = 4,
}

impl PixelFormat {
    #[inline]
    pub fn bytes_per_pixel(self) -> usize {
        match self {
            Self::Gray8 => 1,
            Self::Gray16 => 2,
            Self::Rgb8 => 3,
            Self::Rgba8 => 4,
        }
    }

    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Gray8),
            2 => Some(Self::Gray16),
            3 => Some(Self::Rgb8),
            4 => Some(Self::Rgba8),
            _ => None,
        }
    }
}

/// Decoded raw lossless image returned by [`decode_raw_image_lossless`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedRawImage {
    pub width: u32,
    pub height: u32,
    pub format: PixelFormat,
    pub pixels: Vec<u8>,
}

// ============================================================================
// 1. Reversible Integer Color Transform (YCoCg-R) + PNG Spatial Predictors
// ============================================================================

#[inline(always)]
fn pack_chroma_9bit(v: i16) -> (u8, u8) {
    // Bijective encoding of v in -255..=255 into (lo: u8, hi: 0|1) such that
    // v in -128..=127 maps smoothly to lo = v + 128, hi = 0.
    if (-128..=127).contains(&v) {
        ((v + 128) as u8, 0)
    } else if v >= 128 {
        ((v - 128) as u8, 1)
    } else {
        ((v + 384) as u8, 1)
    }
}

#[inline(always)]
fn unpack_chroma_9bit(lo: u8, hi: u8) -> Result<i16> {
    if hi == 0 {
        Ok((lo as i16) - 128)
    } else if lo <= 127 {
        Ok((lo as i16) + 128)
    } else if lo >= 129 {
        Ok((lo as i16) - 384)
    } else {
        Err(DbError::Codec("invalid YCoCg-R 9-bit chroma bit pattern".into()))
    }
}

/// Forward YCoCg-R lifting transform for a single RGB pixel (`0..=255` each).
/// Returns `(y, co_lo, cg_lo, co_hi, cg_hi)`.
#[inline(always)]
fn rgb_to_ycocg_r(r: u8, g: u8, b: u8) -> (u8, u8, u8, u8, u8) {
    let r = r as i16;
    let g = g as i16;
    let b = b as i16;
    let co = r - b;
    let t = b + (co >> 1);
    let cg = g - t;
    let y = (t + (cg >> 1)) as u8;
    let (co_lo, co_hi) = pack_chroma_9bit(co);
    let (cg_lo, cg_hi) = pack_chroma_9bit(cg);
    (y, co_lo, cg_lo, co_hi, cg_hi)
}

/// Exact inverse YCoCg-R lifting transform back to `(r, g, b)`.
#[inline(always)]
fn ycocg_r_to_rgb(y: u8, co_lo: u8, cg_lo: u8, co_hi: u8, cg_hi: u8) -> Result<(u8, u8, u8)> {
    let co = unpack_chroma_9bit(co_lo, co_hi)?;
    let cg = unpack_chroma_9bit(cg_lo, cg_hi)?;
    let t = (y as i16) - (cg >> 1);
    let g = cg + t;
    let b = t - (co >> 1);
    let r = b + co;
    if !(0..=255).contains(&r) || !(0..=255).contains(&g) || !(0..=255).contains(&b) {
        return Err(DbError::Codec("YCoCg-R inverse pixel channel out of range".into()));
    }
    Ok((r as u8, g as u8, b as u8))
}

#[inline(always)]
fn paeth_predictor(a: u8, b: u8, c: u8) -> u8 {
    let ai = a as i32;
    let bi = b as i32;
    let ci = c as i32;
    let p = ai + bi - ci;
    let pa = (p - ai).abs();
    let pb = (p - bi).abs();
    let pc = (p - ci).abs();
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

fn png_filter_scanlines(planes: &[u8], width: usize, height: usize, bpp: usize) -> Vec<u8> {
    let row_bytes = width * bpp;
    let mut out = Vec::with_capacity(height * (row_bytes + 1));
    let mut best_row = vec![0u8; row_bytes];
    let mut cand_row = vec![0u8; row_bytes];

    for y in 0..height {
        let cur = &planes[y * row_bytes..(y + 1) * row_bytes];
        let prev = if y > 0 {
            Some(&planes[(y - 1) * row_bytes..y * row_bytes])
        } else {
            None
        };

        let mut best_filter = 0u8;
        let mut best_sad = u64::MAX;

        for filter in 0u8..5 {
            let mut sad = 0u64;
            for x in 0..row_bytes {
                let a = if x >= bpp { cur[x - bpp] } else { 0 };
                let b = prev.map_or(0, |p| p[x]);
                let c = if x >= bpp {
                    prev.map_or(0, |p| p[x - bpp])
                } else {
                    0
                };
                let pred = match filter {
                    0 => 0,
                    1 => a,
                    2 => b,
                    3 => ((a as u16 + b as u16) >> 1) as u8,
                    _ => paeth_predictor(a, b, c),
                };
                let res = cur[x].wrapping_sub(pred);
                cand_row[x] = res;
                sad += (res as i8 as i32).unsigned_abs() as u64;
            }
            if sad < best_sad {
                best_sad = sad;
                best_filter = filter;
                best_row.copy_from_slice(&cand_row);
                if sad == 0 {
                    break;
                }
            }
        }

        out.push(best_filter);
        out.extend_from_slice(&best_row);
    }

    out
}

fn png_unfilter_scanlines(filtered: &[u8], width: usize, height: usize, bpp: usize) -> Result<Vec<u8>> {
    let row_bytes = width * bpp;
    let expected = height
        .checked_mul(row_bytes + 1)
        .ok_or_else(|| DbError::Codec("PNG unfilter size overflow".into()))?;
    if filtered.len() != expected {
        return Err(DbError::Codec("PNG filtered scanline buffer size mismatch".into()));
    }

    let mut out = vec![0u8; height * row_bytes];
    for y in 0..height {
        let src_base = y * (row_bytes + 1);
        let filter = filtered[src_base];
        if filter > 4 {
            return Err(DbError::Codec(format!("unknown PNG scanline filter {filter}")));
        }
        let src_row = &filtered[src_base + 1..src_base + 1 + row_bytes];
        let dst_base = y * row_bytes;

        for x in 0..row_bytes {
            let a = if x >= bpp { out[dst_base + x - bpp] } else { 0 };
            let b = if y > 0 { out[dst_base - row_bytes + x] } else { 0 };
            let c = if x >= bpp && y > 0 {
                out[dst_base - row_bytes + x - bpp]
            } else {
                0
            };
            let pred = match filter {
                0 => 0,
                1 => a,
                2 => b,
                3 => ((a as u16 + b as u16) >> 1) as u8,
                _ => paeth_predictor(a, b, c),
            };
            out[dst_base + x] = src_row[x].wrapping_add(pred);
        }
    }

    Ok(out)
}

/// Encode raw pixels 100% bit-exact losslessly using `YCoCg-R` (for RGB/RGBA) + per-row adaptive
/// PNG spatial predictors (`None`/`Sub`/`Up`/`Average`/`Paeth`) + `compress_adaptive`.
pub fn encode_raw_image_lossless(
    width: u32,
    height: u32,
    fmt: PixelFormat,
    pixels: &[u8],
    profile: CompressionProfile,
) -> Result<Vec<u8>> {
    let w = width as usize;
    let h = height as usize;
    let num_pixels = w
        .checked_mul(h)
        .ok_or_else(|| DbError::InvalidArgument("image dimensions overflow".into()))?;
    if num_pixels > MAX_IMAGE_PIXELS {
        return Err(DbError::InvalidArgument(format!(
            "image pixel count {num_pixels} exceeds cap {MAX_IMAGE_PIXELS}"
        )));
    }
    let bpp = fmt.bytes_per_pixel();
    let expected_bytes = num_pixels
        .checked_mul(bpp)
        .ok_or_else(|| DbError::InvalidArgument("image byte length overflow".into()))?;
    if pixels.len() != expected_bytes {
        return Err(DbError::InvalidArgument(format!(
            "pixel buffer length {} != expected {} ({}x{}x{})",
            pixels.len(),
            expected_bytes,
            width,
            height,
            bpp
        )));
    }

    let checksum = crc32c(pixels);
    let mut flags = 0u8;

    let payload = if num_pixels == 0 {
        compress_adaptive(&[], profile)
    } else {
        match fmt {
            PixelFormat::Gray8 | PixelFormat::Gray16 => {
                let filtered = png_filter_scanlines(pixels, w, h, bpp);
                compress_adaptive(&filtered, profile)
            }
            PixelFormat::Rgb8 | PixelFormat::Rgba8 => {
                flags |= IMG_FLAG_YCOCG_R;
                let mut transformed = vec![0u8; expected_bytes];
                let hi_bytes_len = (num_pixels * 2).div_ceil(8);
                let mut hi_bits = vec![0u8; hi_bytes_len];
                let mut any_hi = false;

                for p in 0..num_pixels {
                    let off = p * bpp;
                    let (y, co_lo, cg_lo, co_hi, cg_hi) =
                        rgb_to_ycocg_r(pixels[off], pixels[off + 1], pixels[off + 2]);
                    transformed[off] = y;
                    transformed[off + 1] = co_lo;
                    transformed[off + 2] = cg_lo;
                    if bpp == 4 {
                        transformed[off + 3] = pixels[off + 3];
                    }
                    if co_hi != 0 || cg_hi != 0 {
                        any_hi = true;
                        let bit_idx = p * 2;
                        if co_hi != 0 {
                            hi_bits[bit_idx >> 3] |= 1u8 << (bit_idx & 7);
                        }
                        if cg_hi != 0 {
                            hi_bits[(bit_idx + 1) >> 3] |= 1u8 << ((bit_idx + 1) & 7);
                        }
                    }
                }

                let mut filtered = png_filter_scanlines(&transformed, w, h, bpp);
                if any_hi {
                    flags |= IMG_FLAG_HAS_HI_BITS;
                    filtered.extend_from_slice(&hi_bits);
                }
                compress_adaptive(&filtered, profile)
            }
        }
    };

    let mut out = Vec::with_capacity(IMAGE_HEADER_LEN + payload.len());
    out.extend_from_slice(IMAGE_MAGIC);
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out.push(fmt as u8);
    out.push(flags);
    out.extend_from_slice(&checksum.to_le_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Decode a `TI01` lossless raw image frame, validating `width * height <= max_pixels`
/// BEFORE allocation and verifying CRC32C bit-exactness.
pub fn decode_raw_image_lossless(encoded: &[u8], max_pixels: usize) -> Result<DecodedRawImage> {
    if encoded.len() < IMAGE_HEADER_LEN {
        return Err(DbError::Codec("TI01 frame shorter than 18-byte header".into()));
    }
    if &encoded[..4] != IMAGE_MAGIC {
        return Err(DbError::Codec("invalid TI01 image magic".into()));
    }
    let width = u32::from_le_bytes([encoded[4], encoded[5], encoded[6], encoded[7]]);
    let height = u32::from_le_bytes([encoded[8], encoded[9], encoded[10], encoded[11]]);
    let fmt = PixelFormat::from_u8(encoded[12])
        .ok_or_else(|| DbError::Codec(format!("unknown TI01 pixel format {}", encoded[12])))?;
    let flags = encoded[13];
    if (flags & !(IMG_FLAG_YCOCG_R | IMG_FLAG_HAS_HI_BITS)) != 0 {
        return Err(DbError::Codec(format!("unknown TI01 image flags {flags:#04x}")));
    }
    let stored_crc = u32::from_le_bytes([encoded[14], encoded[15], encoded[16], encoded[17]]);

    let w = width as usize;
    let h = height as usize;
    let num_pixels = w
        .checked_mul(h)
        .ok_or_else(|| DbError::Codec("TI01 dimensions overflow".into()))?;
    let cap = max_pixels.min(MAX_IMAGE_PIXELS);
    if num_pixels > cap {
        return Err(DbError::Codec(format!(
            "TI01 pixel count {num_pixels} exceeds safety limit {cap}"
        )));
    }

    let bpp = fmt.bytes_per_pixel();
    let raw_bytes = num_pixels
        .checked_mul(bpp)
        .ok_or_else(|| DbError::Codec("TI01 raw byte length overflow".into()))?;

    if num_pixels == 0 {
        let dec = decompress_adaptive(&encoded[IMAGE_HEADER_LEN..], 0)?;
        if !dec.is_empty() {
            return Err(DbError::Codec("TI01 non-empty payload for 0-pixel image".into()));
        }
        if crc32c(&[]) != stored_crc {
            return Err(DbError::Corruption("TI01 CRC32C mismatch".into()));
        }
        return Ok(DecodedRawImage {
            width,
            height,
            format: fmt,
            pixels: Vec::new(),
        });
    }

    let row_bytes = w
        .checked_mul(bpp)
        .ok_or_else(|| DbError::Codec("TI01 row byte overflow".into()))?;
    let filtered_len = h
        .checked_mul(row_bytes + 1)
        .ok_or_else(|| DbError::Codec("TI01 filtered length overflow".into()))?;
    let has_hi = (flags & IMG_FLAG_HAS_HI_BITS) != 0;
    let hi_len = if has_hi {
        num_pixels
            .checked_mul(2)
            .ok_or_else(|| DbError::Codec("TI01 hi-bit length overflow".into()))?
            .div_ceil(8)
    } else {
        0
    };
    let expected_payload_len = filtered_len
        .checked_add(hi_len)
        .ok_or_else(|| DbError::Codec("TI01 total payload overflow".into()))?;

    let decompressed = decompress_adaptive(&encoded[IMAGE_HEADER_LEN..], expected_payload_len)?;
    if decompressed.len() != expected_payload_len {
        return Err(DbError::Codec(format!(
            "TI01 decompressed length {} != expected {}",
            decompressed.len(),
            expected_payload_len
        )));
    }

    let unfiltered = png_unfilter_scanlines(&decompressed[..filtered_len], w, h, bpp)?;
    let pixels = if (flags & IMG_FLAG_YCOCG_R) != 0 {
        if !matches!(fmt, PixelFormat::Rgb8 | PixelFormat::Rgba8) {
            return Err(DbError::Codec("TI01 YCoCg-R flag set on grayscale format".into()));
        }
        let hi_slice = &decompressed[filtered_len..];
        let mut out = vec![0u8; raw_bytes];
        for p in 0..num_pixels {
            let off = p * bpp;
            let (co_hi, cg_hi) = if has_hi {
                let bit_idx = p * 2;
                let co_h = (hi_slice[bit_idx >> 3] >> (bit_idx & 7)) & 1;
                let cg_h = (hi_slice[(bit_idx + 1) >> 3] >> ((bit_idx + 1) & 7)) & 1;
                (co_h, cg_h)
            } else {
                (0u8, 0u8)
            };
            let (r, g, b) = ycocg_r_to_rgb(
                unfiltered[off],
                unfiltered[off + 1],
                unfiltered[off + 2],
                co_hi,
                cg_hi,
            )?;
            out[off] = r;
            out[off + 1] = g;
            out[off + 2] = b;
            if bpp == 4 {
                out[off + 3] = unfiltered[off + 3];
            }
        }
        out
    } else {
        unfiltered
    };

    let actual_crc = crc32c(&pixels);
    if actual_crc != stored_crc {
        return Err(DbError::Corruption(format!(
            "TI01 CRC32C mismatch: expected {stored_crc:#010x}, got {actual_crc:#010x}"
        )));
    }

    Ok(DecodedRawImage {
        width,
        height,
        format: fmt,
        pixels,
    })
}

// ============================================================================
// 2. Lossless Temporal Frame-Delta Codec (`TD01`)
// ============================================================================

/// Encode `curr_pixels` relative to `prev_pixels` 100% bit-exact losslessly by comparing
/// Byte-Sub residual vs XOR residual vs Raw keyframe, picking the strictly smallest
/// `compress_adaptive` output with CRC32C verification.
pub fn encode_frame_delta_lossless(
    prev_pixels: &[u8],
    curr_pixels: &[u8],
    profile: CompressionProfile,
) -> Result<Vec<u8>> {
    if prev_pixels.len() != curr_pixels.len() {
        return Err(DbError::InvalidArgument(format!(
            "frame delta length mismatch: prev={} != curr={}",
            prev_pixels.len(),
            curr_pixels.len()
        )));
    }
    if curr_pixels.len() > u32::MAX as usize {
        return Err(DbError::InvalidArgument(
            "frame delta exceeds u32::MAX bytes".into(),
        ));
    }

    let checksum = crc32c(curr_pixels);
    let mut sub_res = Vec::with_capacity(curr_pixels.len());
    let mut xor_res = Vec::with_capacity(curr_pixels.len());
    for (&p, &c) in prev_pixels.iter().zip(curr_pixels.iter()) {
        sub_res.push(c.wrapping_sub(p));
        xor_res.push(c ^ p);
    }

    let enc_sub = compress_adaptive(&sub_res, profile);
    let enc_xor = compress_adaptive(&xor_res, profile);
    let enc_raw = compress_adaptive(curr_pixels, profile);

    let (best_mode, best_payload) = if enc_sub.len() <= enc_xor.len() && enc_sub.len() <= enc_raw.len()
    {
        (DELTA_MODE_BYTE_SUB, enc_sub)
    } else if enc_xor.len() <= enc_raw.len() {
        (DELTA_MODE_XOR, enc_xor)
    } else {
        (DELTA_MODE_KEYFRAME, enc_raw)
    };

    let mut out = Vec::with_capacity(DELTA_HEADER_LEN + best_payload.len());
    out.extend_from_slice(DELTA_MAGIC);
    out.push(best_mode);
    out.extend_from_slice(&(curr_pixels.len() as u32).to_le_bytes());
    out.extend_from_slice(&checksum.to_le_bytes());
    out.extend_from_slice(&best_payload);
    Ok(out)
}

/// Reconstruct exact `curr_pixels` from `prev_pixels` and a `TD01` lossless delta frame.
pub fn decode_frame_delta_lossless(prev_pixels: &[u8], delta_encoded: &[u8]) -> Result<Vec<u8>> {
    if delta_encoded.len() < DELTA_HEADER_LEN {
        return Err(DbError::Codec("TD01 frame shorter than 13-byte header".into()));
    }
    if &delta_encoded[..4] != DELTA_MAGIC {
        return Err(DbError::Codec("invalid TD01 frame delta magic".into()));
    }
    let mode = delta_encoded[4];
    let orig_len = u32::from_le_bytes([
        delta_encoded[5],
        delta_encoded[6],
        delta_encoded[7],
        delta_encoded[8],
    ]) as usize;
    let stored_crc = u32::from_le_bytes([
        delta_encoded[9],
        delta_encoded[10],
        delta_encoded[11],
        delta_encoded[12],
    ]);

    if orig_len != prev_pixels.len() {
        return Err(DbError::Codec(format!(
            "TD01 declared length {orig_len} != prev_pixels length {}",
            prev_pixels.len()
        )));
    }

    let residual = decompress_adaptive(&delta_encoded[DELTA_HEADER_LEN..], orig_len)?;
    if residual.len() != orig_len {
        return Err(DbError::Codec("TD01 decoded residual length mismatch".into()));
    }

    let curr = match mode {
        DELTA_MODE_KEYFRAME => residual,
        DELTA_MODE_BYTE_SUB => prev_pixels
            .iter()
            .zip(residual.iter())
            .map(|(&p, &r)| p.wrapping_add(r))
            .collect(),
        DELTA_MODE_XOR => prev_pixels
            .iter()
            .zip(residual.iter())
            .map(|(&p, &r)| p ^ r)
            .collect(),
        _ => return Err(DbError::Codec(format!("unknown TD01 delta mode {mode}"))),
    };

    let actual_crc = crc32c(&curr);
    if actual_crc != stored_crc {
        return Err(DbError::Corruption(format!(
            "TD01 CRC32C mismatch: expected {stored_crc:#010x}, got {actual_crc:#010x}"
        )));
    }
    Ok(curr)
}

// ============================================================================
// 3. FastCDC (USENIX ATC 2016) Gear-Hash Content-Defined Chunker
// ============================================================================

const fn build_gear_table() -> [u64; 256] {
    let mut table = [0u64; 256];
    let mut s: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut i = 0;
    while i < 256 {
        s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = s;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        table[i] = z ^ (z >> 31);
        i += 1;
    }
    table
}

/// Deterministic 256-entry 64-bit Gear hash table for FastCDC content-defined chunking.
static GEAR_TABLE: [u64; 256] = build_gear_table();

/// Split `data` into shift-invariant content-defined `(offset, len)` chunks using
/// **FastCDC (Xia et al., USENIX ATC 2016)** normalized Gear hashing.
pub fn fastcdc_split(
    data: &[u8],
    min_size: usize,
    avg_size: usize,
    max_size: usize,
) -> Vec<(usize, usize)> {
    if data.is_empty() {
        return Vec::new();
    }

    let min_s = min_size.max(64);
    let avg_s = avg_size.max(min_s.saturating_mul(2));
    let max_s = max_size.max(avg_s.saturating_mul(2));

    let bits = avg_s.next_power_of_two().trailing_zeros().clamp(6, 24);
    // Normalized chunking masks placed above bit 16 so every cut depends on a rich
    // 16..64 byte Gear sliding window (shift-invariant after <= 64 identical bytes).
    let mask_s: u64 = ((1u64 << (bits + 1)) - 1) << 16;
    let mask_l: u64 = ((1u64 << (bits - 1)) - 1) << 16;

    let mut chunks = Vec::with_capacity(data.len() / avg_s + 2);
    let mut pos = 0usize;

    while pos < data.len() {
        let rem = data.len() - pos;
        if rem <= min_s {
            chunks.push((pos, rem));
            break;
        }

        let max_end = pos + rem.min(max_s);
        let normal_end = pos + rem.min(avg_s);
        let scan_start = pos + min_s;

        // Warm up 64-byte Gear window right before `scan_start` so fingerprint is purely content-defined
        let warmup_start = scan_start.saturating_sub(64);
        let mut fp: u64 = 0;
        for &b in &data[warmup_start..scan_start] {
            fp = (fp << 1).wrapping_add(GEAR_TABLE[b as usize]);
        }

        let mut cut = max_end;
        let mut i = scan_start;
        while i < normal_end {
            fp = (fp << 1).wrapping_add(GEAR_TABLE[data[i] as usize]);
            if (fp & mask_s) == 0 {
                cut = i + 1;
                break;
            }
            i += 1;
        }
        if cut == max_end {
            while i < max_end {
                fp = (fp << 1).wrapping_add(GEAR_TABLE[data[i] as usize]);
                if (fp & mask_l) == 0 {
                    cut = i + 1;
                    break;
                }
                i += 1;
            }
        }

        chunks.push((pos, cut - pos));
        pos = cut;
    }

    chunks
}

// ============================================================================
// 4. Universal Lossless Blob Compressor
// ============================================================================

/// Universally compress any arbitrary binary/multimodal blob 100% losslessly:
/// - Already-compressed formats (PNG/JPEG/WebP/GIF/MP4/HEIC/AVIF/PDF/FLAC/Ogg/MP3/Gzip/Zstd/ZIP/Parquet)
///   passthrough immediately as `Raw` + CRC32C with zero wasted CPU.
/// - Uncompressed blobs run `compress_adaptive(data, profile)`.
pub fn encode_blob_lossless(data: &[u8], profile: CompressionProfile) -> Vec<u8> {
    if detect_media_format(data).is_already_compressed() {
        return compress_adaptive(data, CompressionProfile::Fast);
    }
    compress_adaptive(data, profile)
}

/// Decode a blob encoded by [`encode_blob_lossless`] with `max_len` zip-bomb & CRC32C guards.
pub fn decode_blob_lossless(encoded: &[u8], max_len: usize) -> Result<Vec<u8>> {
    decompress_adaptive(encoded, max_len)
}

/// Inspect the codec tag inside an encoded blob frame.
pub fn blob_codec(encoded: &[u8]) -> Option<CompressionCodec> {
    frame_codec(encoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn synthetic_ui_rgba_256() -> Vec<u8> {
        let w = 256usize;
        let h = 256usize;
        let mut px = vec![0u8; w * h * 4];
        for y in 0..h {
            for x in 0..w {
                let off = (y * w + x) * 4;
                // Header bar, sidebar, smooth card gradient, and crisp UI buttons
                let (r, g, b, a) = if y < 32 {
                    (24u8, 30u8, 46u8, 255u8)
                } else if x < 56 {
                    (32, 38, 54, 255)
                } else if (80..220).contains(&x) && (70..180).contains(&y) {
                    // Smooth gradient card + saturated accent border
                    if x == 80 || x == 219 || y == 70 || y == 179 {
                        (255, 80, 12, 255) // high chroma (exercises 9-bit YCoCg-R hi-bits!)
                    } else {
                        (
                            (235 - (y - 70) / 4) as u8,
                            (240 - (x - 80) / 8) as u8,
                            248,
                            255,
                        )
                    }
                } else {
                    ((18 + y / 16) as u8, (22 + x / 16) as u8, 36, 255)
                };
                px[off] = r;
                px[off + 1] = g;
                px[off + 2] = b;
                px[off + 3] = a;
            }
        }
        px
    }

    #[test]
    fn test_ycocg_r_exact_bijection_across_rgb_cube() {
        // Test all 8 extreme corners + 64x64x64 dense RGB grid (262,144 triples)
        let extremes = [0u8, 1, 127, 128, 254, 255];
        for &r in &extremes {
            for &g in &extremes {
                for &b in &extremes {
                    let (y, co_lo, cg_lo, co_hi, cg_hi) = rgb_to_ycocg_r(r, g, b);
                    let (r2, g2, b2) = ycocg_r_to_rgb(y, co_lo, cg_lo, co_hi, cg_hi).unwrap();
                    assert_eq!((r, g, b), (r2, g2, b2));
                }
            }
        }
        for r in (0..=255u8).step_by(4) {
            for g in (0..=255u8).step_by(4) {
                for b in (0..=255u8).step_by(4) {
                    let (y, co_lo, cg_lo, co_hi, cg_hi) = rgb_to_ycocg_r(r, g, b);
                    let (r2, g2, b2) = ycocg_r_to_rgb(y, co_lo, cg_lo, co_hi, cg_hi).unwrap();
                    assert_eq!((r, g, b), (r2, g2, b2));
                }
            }
        }
    }

    #[test]
    fn test_raw_image_lossless_rgba_rgb_and_depth16() {
        // 1. 256x256 RGBA UI screenshot (>3x lossless compression guaranteed!)
        let rgba = synthetic_ui_rgba_256();
        let enc_rgba = encode_raw_image_lossless(
            256,
            256,
            PixelFormat::Rgba8,
            &rgba,
            CompressionProfile::Balanced,
        )
        .unwrap();
        let dec_rgba = decode_raw_image_lossless(&enc_rgba, 256 * 256).unwrap();
        assert_eq!(dec_rgba.width, 256);
        assert_eq!(dec_rgba.height, 256);
        assert_eq!(dec_rgba.format, PixelFormat::Rgba8);
        assert_eq!(dec_rgba.pixels, rgba);
        assert!(
            enc_rgba.len() * 3 < rgba.len(),
            "YCoCg-R + Paeth must achieve >3x lossless on 256x256 UI RGBA, got {} -> {}",
            rgba.len(),
            enc_rgba.len()
        );

        // 2. 256x256 RGB camera scene (smooth gradients + subtle noise)
        let mut rgb = Vec::with_capacity(256 * 256 * 3);
        for y in 0..256usize {
            for x in 0..256usize {
                let r = ((x / 2) + (y / 4)) as u8;
                let g = ((x / 2) + (y / 4) + 12) as u8;
                let b = ((x / 2) + (y / 4) + 24) as u8;
                rgb.extend_from_slice(&[r, g, b]);
            }
        }
        let enc_rgb = encode_raw_image_lossless(
            256,
            256,
            PixelFormat::Rgb8,
            &rgb,
            CompressionProfile::Balanced,
        )
        .unwrap();
        let dec_rgb = decode_raw_image_lossless(&enc_rgb, 256 * 256).unwrap();
        assert_eq!(dec_rgb.pixels, rgb);
        assert!(
            enc_rgb.len() * 3 < rgb.len(),
            "YCoCg-R + Paeth must achieve >3x lossless on 256x256 RGB camera image, got {} -> {}",
            rgb.len(),
            enc_rgb.len()
        );

        // 3. 256x256 16-bit depth map (Gray16)
        let mut depth = Vec::with_capacity(256 * 256 * 2);
        for y in 0..256u16 {
            for x in 0..256u16 {
                let mm: u16 = 1200 + x * 4 + y * 3;
                depth.extend_from_slice(&mm.to_le_bytes());
            }
        }
        let enc_depth = encode_raw_image_lossless(
            256,
            256,
            PixelFormat::Gray16,
            &depth,
            CompressionProfile::Balanced,
        )
        .unwrap();
        let dec_depth = decode_raw_image_lossless(&enc_depth, 256 * 256).unwrap();
        assert_eq!(dec_depth.pixels, depth);
        assert!(enc_depth.len() * 4 < depth.len());

        // Zip-bomb / pixel-cap & corrupt-CRC rejection
        assert!(decode_raw_image_lossless(&enc_rgba, 1024).is_err());
        let mut bad = enc_rgba.clone();
        bad[15] ^= 0x55;
        assert!(decode_raw_image_lossless(&bad, 256 * 256).is_err());
    }

    #[test]
    fn test_temporal_frame_delta_over_10x_on_3pct_changed_frame() {
        let prev = synthetic_ui_rgba_256();
        let mut curr = prev.clone();
        // Modify ~3% of pixels (a moving cursor / robot gripper patch of 44x44 pixels)
        for y in 100..144usize {
            for x in 100..144usize {
                let off = (y * 256 + x) * 4;
                curr[off] = curr[off].wrapping_add(17);
                curr[off + 1] = curr[off + 1].wrapping_sub(9);
                curr[off + 2] ^= 0x33;
            }
        }
        let delta = encode_frame_delta_lossless(&prev, &curr, CompressionProfile::Balanced).unwrap();
        let decoded = decode_frame_delta_lossless(&prev, &delta).unwrap();
        assert_eq!(decoded, curr);
        assert!(
            delta.len() * 10 < curr.len(),
            "Temporal frame delta must achieve >10x lossless on 3%-changed frame, got {} -> {} ({:.2}x)",
            curr.len(),
            delta.len(),
            curr.len() as f64 / delta.len() as f64
        );

        // Mismatched prev length or corrupt CRC rejected
        assert!(decode_frame_delta_lossless(&prev[..100], &delta).is_err());
        let mut bad = delta.clone();
        bad[10] ^= 0xFF;
        assert!(decode_frame_delta_lossless(&prev, &bad).is_err());
    }

    #[test]
    fn test_fastcdc_shift_invariance_after_37byte_prefix_insert() {
        // 128 KiB pseudo-random blob
        let mut s: u64 = 0xCAFE_BABE_1234_5678;
        let orig: Vec<u8> = (0..128 * 1024)
            .map(|_| {
                s = s
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                (s >> 56) as u8
            })
            .collect();

        // Insert 37 arbitrary bytes at offset 0
        let mut shifted = Vec::with_capacity(orig.len() + 37);
        shifted.extend_from_slice(b"PREFIX_INSERTION_37_BYTES_FOR_FASTCDC");
        assert_eq!(shifted.len(), 37);
        shifted.extend_from_slice(&orig);

        let chunks_a = fastcdc_split(&orig, 1024, 4096, 16384);
        let chunks_b = fastcdc_split(&shifted, 1024, 4096, 16384);

        // Verify exact partition invariants
        let mut pos = 0;
        for &(off, len) in &chunks_a {
            assert_eq!(off, pos);
            assert!(len > 0);
            pos += len;
        }
        assert_eq!(pos, orig.len());

        // Compare chunk content sets: vast majority of bytes must deduplicate identically!
        let set_a: HashSet<&[u8]> = chunks_a
            .iter()
            .map(|&(o, l)| &orig[o..o + l])
            .collect();
        let matched_bytes: usize = chunks_b
            .iter()
            .filter_map(|&(o, l)| {
                let sl = &shifted[o..o + l];
                set_a.contains(sl).then_some(l)
            })
            .sum();

        let dedup_ratio = matched_bytes as f64 / orig.len() as f64;
        assert!(
            dedup_ratio > 0.80,
            "FastCDC must preserve >80% chunk bytes after 37B prefix insert, got {:.1}%",
            dedup_ratio * 100.0
        );
    }

    #[test]
    fn test_universal_blob_passthrough_and_compression() {
        let mut fake_png = b"\x89PNG\r\n\x1a\n".to_vec();
        fake_png.extend(vec![0xAA; 2048]);
        let enc_png = encode_blob_lossless(&fake_png, CompressionProfile::MaxRatio);
        assert_eq!(blob_codec(&enc_png), Some(CompressionCodec::Raw));
        assert_eq!(decode_blob_lossless(&enc_png, fake_png.len()).unwrap(), fake_png);

        let raw_json = b"{\"event\":\"tool_call\",\"status\":\"ok\",\"data\":\"repeated_payload\"}\n"
            .repeat(120);
        let enc_json = encode_blob_lossless(&raw_json, CompressionProfile::Balanced);
        assert_ne!(blob_codec(&enc_json), Some(CompressionCodec::Raw));
        assert!(enc_json.len() < raw_json.len() / 5);
        assert_eq!(decode_blob_lossless(&enc_json, raw_json.len()).unwrap(), raw_json);
    }
}
