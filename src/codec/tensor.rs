//! 100% Bit-Exact Lossless Vector (`f32`/`f64`/`u16`) & Robotics Tensor Codecs (`TV01`).
//!
//! Preserves every IEEE-754 bit pattern identically (`f32::to_bits()` / `f64::to_bits()`,
//! including `-0.0`, subnormals, `Inf`, and distinct `NaN` payloads):
//! - **Byte-Stream Split** (`byte_stream_split_f32`/`f64`/`u16`) clustering IEEE-754 exponents.
//! - **Bit-Shuffle** (`bit_shuffle_32`/`16`, Blosc2/HDF5-style 8-element bit-plane transpose).
//! - **Chimp128** (Liakos et al., VLDB 2022) 128-entry XOR ring-buffer float codec indexed by
//!   trailing 14-bit hash for smooth robotics kinematics, rewards, and time-series floats.
//! - **Auto-Selecting `TV01` Tensor Encoders** picking the strictly smallest lossless encoding
//!   with CRC32C verification and pre-allocation zip-bomb bounds.

use crate::codec::compress::{
    CompressionProfile, lz4_hc_compress, lz_rans_decode, lz_rans_encode, rle_decode, rle_encode,
};
use crate::codec::{lz4, varint};
use crate::crypto::crc32c::crc32c;
use crate::error::{DbError, Result};

/// Self-describing tensor frame magic (`TV01`).
pub const TENSOR_MAGIC: &[u8; 4] = b"TV01";
/// Header length: `4B magic + 1B elem_type + 1B codec_id + 4B count + 4B crc32c`.
pub const TENSOR_HEADER_LEN: usize = 14;
/// Global element cap per tensor frame (64M elems = 256 MiB for f32).
pub const MAX_TENSOR_ELEMS: usize = 64 * 1024 * 1024;

const ELEM_F32: u8 = 1;
const ELEM_F64: u8 = 2;

const CODEC_RAW: u8 = 0;
const CODEC_RLE: u8 = 1;
const CODEC_BYTE_SPLIT_LZ4_HC: u8 = 2;
const CODEC_BYTE_SPLIT_LZ_RANS: u8 = 3;
const CODEC_BIT_SHUFFLE_LZ4_HC: u8 = 4;
const CODEC_BIT_SHUFFLE_LZ_RANS: u8 = 5;
const CODEC_CHIMP128: u8 = 6;

// ============================================================================
// 1. Byte-Stream Split (IEEE-754 byte-plane transpose)
// ============================================================================

/// Transpose `f32` values into 4 contiguous little-endian byte planes (`[byte0..][byte1..][byte2..][byte3..]`).
pub fn byte_stream_split_f32(vals: &[f32]) -> Vec<u8> {
    let n = vals.len();
    let mut out = vec![0u8; n * 4];
    for (i, &v) in vals.iter().enumerate() {
        let b = v.to_bits().to_le_bytes();
        out[i] = b[0];
        out[n + i] = b[1];
        out[2 * n + i] = b[2];
        out[3 * n + i] = b[3];
    }
    out
}

/// Inverse of [`byte_stream_split_f32`], reconstructing exact IEEE-754 `f32` bit patterns.
pub fn unsplit_f32(bytes: &[u8]) -> Result<Vec<f32>> {
    if !bytes.len().is_multiple_of(4) {
        return Err(DbError::Codec(
            "byte_stream_split_f32 buffer length not divisible by 4".into(),
        ));
    }
    let n = bytes.len() / 4;
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let bits = u32::from_le_bytes([
            bytes[i],
            bytes[n + i],
            bytes[2 * n + i],
            bytes[3 * n + i],
        ]);
        out.push(f32::from_bits(bits));
    }
    Ok(out)
}

/// Transpose `f64` values into 8 contiguous little-endian byte planes.
pub fn byte_stream_split_f64(vals: &[f64]) -> Vec<u8> {
    let n = vals.len();
    let mut out = vec![0u8; n * 8];
    for (i, &v) in vals.iter().enumerate() {
        let b = v.to_bits().to_le_bytes();
        for p in 0..8 {
            out[p * n + i] = b[p];
        }
    }
    out
}

/// Inverse of [`byte_stream_split_f64`], reconstructing exact IEEE-754 `f64` bit patterns.
pub fn unsplit_f64(bytes: &[u8]) -> Result<Vec<f64>> {
    if !bytes.len().is_multiple_of(8) {
        return Err(DbError::Codec(
            "byte_stream_split_f64 buffer length not divisible by 8".into(),
        ));
    }
    let n = bytes.len() / 8;
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let bits = u64::from_le_bytes([
            bytes[i],
            bytes[n + i],
            bytes[2 * n + i],
            bytes[3 * n + i],
            bytes[4 * n + i],
            bytes[5 * n + i],
            bytes[6 * n + i],
            bytes[7 * n + i],
        ]);
        out.push(f64::from_bits(bits));
    }
    Ok(out)
}

/// Transpose `u16` values (e.g., 16-bit depth maps / fp16 / bf16) into 2 contiguous LE byte planes.
pub fn byte_stream_split_u16(vals: &[u16]) -> Vec<u8> {
    let n = vals.len();
    let mut out = vec![0u8; n * 2];
    for (i, &v) in vals.iter().enumerate() {
        let b = v.to_le_bytes();
        out[i] = b[0];
        out[n + i] = b[1];
    }
    out
}

/// Inverse of [`byte_stream_split_u16`].
pub fn unsplit_u16(bytes: &[u8]) -> Result<Vec<u16>> {
    if !bytes.len().is_multiple_of(2) {
        return Err(DbError::Codec(
            "byte_stream_split_u16 buffer length not divisible by 2".into(),
        ));
    }
    let n = bytes.len() / 2;
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        out.push(u16::from_le_bytes([bytes[i], bytes[n + i]]));
    }
    Ok(out)
}

// ============================================================================
// 2. Bit-Shuffle (Blosc2/HDF5-style 8-element global bit-plane transpose)
// ============================================================================

/// Bit-shuffle `u32` elements into 32 contiguous bit-planes across 8-element groups
/// (plus raw LE tail bytes for `vals.len() % 8`).
pub fn bit_shuffle_32(vals: &[u32]) -> Vec<u8> {
    let n = vals.len();
    let full_groups = n / 8;
    let rem_start = full_groups * 8;
    let mut out = vec![0u8; n * 4];

    for g in 0..full_groups {
        let base = g * 8;
        let grp = &vals[base..base + 8];
        for bit in 0..32usize {
            let mut byte = 0u8;
            for (k, &v) in grp.iter().enumerate() {
                byte |= (((v >> bit) & 1) as u8) << k;
            }
            out[bit * full_groups + g] = byte;
        }
    }

    let tail_off = full_groups * 32;
    for (idx, &v) in vals[rem_start..].iter().enumerate() {
        out[tail_off + idx * 4..tail_off + idx * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    out
}

/// Inverse of [`bit_shuffle_32`].
pub fn bit_unshuffle_32(bytes: &[u8]) -> Result<Vec<u32>> {
    if !bytes.len().is_multiple_of(4) {
        return Err(DbError::Codec(
            "bit_shuffle_32 buffer length not divisible by 4".into(),
        ));
    }
    let n = bytes.len() / 4;
    let full_groups = n / 8;
    let rem = n % 8;
    let mut out = vec![0u32; n];

    for g in 0..full_groups {
        let base = g * 8;
        for bit in 0..32usize {
            let byte = bytes[bit * full_groups + g];
            if byte == 0 {
                continue;
            }
            let bit_mask = 1u32 << bit;
            for k in 0..8 {
                if ((byte >> k) & 1) != 0 {
                    out[base + k] |= bit_mask;
                }
            }
        }
    }

    let tail_off = full_groups * 32;
    for idx in 0..rem {
        let o = tail_off + idx * 4;
        out[full_groups * 8 + idx] =
            u32::from_le_bytes([bytes[o], bytes[o + 1], bytes[o + 2], bytes[o + 3]]);
    }
    Ok(out)
}

/// Bit-shuffle `u16` elements into 16 contiguous bit-planes across 8-element groups
/// (plus raw LE tail bytes for `vals.len() % 8`).
pub fn bit_shuffle_16(vals: &[u16]) -> Vec<u8> {
    let n = vals.len();
    let full_groups = n / 8;
    let rem_start = full_groups * 8;
    let mut out = vec![0u8; n * 2];

    for g in 0..full_groups {
        let base = g * 8;
        let grp = &vals[base..base + 8];
        for bit in 0..16usize {
            let mut byte = 0u8;
            for (k, &v) in grp.iter().enumerate() {
                byte |= (((v >> bit) & 1) as u8) << k;
            }
            out[bit * full_groups + g] = byte;
        }
    }

    let tail_off = full_groups * 16;
    for (idx, &v) in vals[rem_start..].iter().enumerate() {
        out[tail_off + idx * 2..tail_off + idx * 2 + 2].copy_from_slice(&v.to_le_bytes());
    }
    out
}

/// Inverse of [`bit_shuffle_16`].
pub fn bit_unshuffle_16(bytes: &[u8]) -> Result<Vec<u16>> {
    if !bytes.len().is_multiple_of(2) {
        return Err(DbError::Codec(
            "bit_shuffle_16 buffer length not divisible by 2".into(),
        ));
    }
    let n = bytes.len() / 2;
    let full_groups = n / 8;
    let rem = n % 8;
    let mut out = vec![0u16; n];

    for g in 0..full_groups {
        let base = g * 8;
        for bit in 0..16usize {
            let byte = bytes[bit * full_groups + g];
            if byte == 0 {
                continue;
            }
            let bit_mask = 1u16 << bit;
            for k in 0..8 {
                if ((byte >> k) & 1) != 0 {
                    out[base + k] |= bit_mask;
                }
            }
        }
    }

    let tail_off = full_groups * 16;
    for idx in 0..rem {
        let o = tail_off + idx * 2;
        out[full_groups * 8 + idx] = u16::from_le_bytes([bytes[o], bytes[o + 1]]);
    }
    Ok(out)
}

// ============================================================================
// 3. Chimp128 (VLDB 2022) Lossless Floating-Point XOR Ring-Buffer Codec
// ============================================================================

const CHIMP_RING_SIZE: usize = 128;
const CHIMP_RING_MASK: usize = CHIMP_RING_SIZE - 1;
const CHIMP_HASH_BITS: usize = 14;
const CHIMP_HASH_SIZE: usize = 1 << CHIMP_HASH_BITS; // 16384
const CHIMP_HASH_MASK: u64 = (CHIMP_HASH_SIZE as u64) - 1;

const LEADING_REP_64: [u8; 8] = [0, 8, 12, 16, 18, 20, 22, 24];
const LEADING_REP_32: [u8; 8] = [0, 4, 8, 10, 12, 14, 16, 20];

#[inline(always)]
fn leading_code_64(lz: u32) -> u8 {
    match lz {
        0..=7 => 0,
        8..=11 => 1,
        12..=15 => 2,
        16..=17 => 3,
        18..=19 => 4,
        20..=21 => 5,
        22..=23 => 6,
        _ => 7,
    }
}

#[inline(always)]
fn leading_code_32(lz: u32) -> u8 {
    match lz {
        0..=3 => 0,
        4..=7 => 1,
        8..=9 => 2,
        10..=11 => 3,
        12..=13 => 4,
        14..=15 => 5,
        16..=19 => 6,
        _ => 7,
    }
}

struct ChimpBitWriter {
    bytes: Vec<u8>,
    acc: u64,
    bits_used: u8,
}

impl ChimpBitWriter {
    fn with_capacity(cap: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(cap),
            acc: 0,
            bits_used: 0,
        }
    }

    #[inline(always)]
    fn write_bits(&mut self, val: u64, count: u8) {
        if count == 0 {
            return;
        }
        if count > 32 {
            let hi_bits = count - 32;
            self.write_bits(val >> 32, hi_bits);
            self.write_bits(val, 32);
            return;
        }
        let mask = if count == 32 {
            u32::MAX as u64
        } else {
            (1u64 << count) - 1
        };
        let v = val & mask;
        self.acc = (self.acc << count) | v;
        self.bits_used += count;
        while self.bits_used >= 8 {
            self.bits_used -= 8;
            self.bytes.push((self.acc >> self.bits_used) as u8);
        }
        if self.bits_used == 0 {
            self.acc = 0;
        } else {
            self.acc &= (1u64 << self.bits_used) - 1;
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.bits_used > 0 {
            self.bytes.push((self.acc << (8 - self.bits_used)) as u8);
        }
        self.bytes
    }
}

struct ChimpBitReader<'a> {
    bytes: &'a [u8],
    byte_idx: usize,
    acc: u64,
    avail: u8,
}

impl<'a> ChimpBitReader<'a> {
    #[inline]
    fn new(bytes: &'a [u8]) -> Self {
        let mut r = Self {
            bytes,
            byte_idx: 0,
            acc: 0,
            avail: 0,
        };
        r.refill();
        r
    }

    #[inline(always)]
    fn refill(&mut self) {
        if self.avail == 0 && self.byte_idx + 8 <= self.bytes.len() {
            let chunk: [u8; 8] = self.bytes[self.byte_idx..self.byte_idx + 8]
                .try_into()
                .unwrap();
            self.acc = u64::from_be_bytes(chunk);
            self.byte_idx += 8;
            self.avail = 64;
            return;
        }
        while self.avail <= 56 && self.byte_idx < self.bytes.len() {
            let shift = 56 - self.avail;
            self.acc |= (self.bytes[self.byte_idx] as u64) << shift;
            self.byte_idx += 1;
            self.avail += 8;
        }
    }

    #[inline(always)]
    fn read_bits(&mut self, count: u8) -> Result<u64> {
        if count == 0 {
            return Ok(0);
        }
        if count > 56 {
            let hi = self.read_bits(32)?;
            let lo = self.read_bits(count - 32)?;
            return Ok((hi << (count - 32)) | lo);
        }
        if self.avail < count {
            self.refill();
            if self.avail < count {
                return Err(DbError::Codec("unexpected EOF in Chimp128 bitstream".into()));
            }
        }
        let val = self.acc >> (64 - count);
        self.acc <<= count;
        self.avail -= count;
        Ok(val)
    }
}

/// Encode `f64` slice losslessly using **Chimp128 (VLDB 2022)** 128-entry XOR ring buffer
/// indexed by trailing 14-bit hash. Preserves every IEEE-754 bit pattern identically.
pub fn encode_chimp128_f64(vals: &[f64]) -> Vec<u8> {
    let mut out = Vec::with_capacity(vals.len() * 6 + 16);
    varint::encode_u64(vals.len() as u64, &mut out);
    if vals.is_empty() {
        return out;
    }

    let first_bits = vals[0].to_bits();
    out.extend_from_slice(&first_bits.to_le_bytes());
    if vals.len() == 1 {
        return out;
    }

    let mut ring = [0u64; CHIMP_RING_SIZE];
    let mut indices = vec![-1i64; CHIMP_HASH_SIZE];
    ring[0] = first_bits;
    indices[(first_bits & CHIMP_HASH_MASK) as usize] = 0;

    let mut bw = ChimpBitWriter::with_capacity(vals.len() * 6);
    let mut stored_lz: u8 = u8::MAX;

    for (i, &val) in vals.iter().enumerate().skip(1) {
        let bits = val.to_bits();
        let key = (bits & CHIMP_HASH_MASK) as usize;
        let cand_idx = indices[key];

        if cand_idx >= 0 && (i as i64 - cand_idx) <= CHIMP_RING_SIZE as i64 {
            let slot = (cand_idx as usize) & CHIMP_RING_MASK;
            let xor_cand = bits ^ ring[slot];
            if xor_cand == 0 {
                // Case 00: exact match in 128-entry ring buffer
                bw.write_bits(0b00, 2);
                bw.write_bits(slot as u64, 7);
            } else {
                // Case 01: >= 14 trailing zeros against ring-buffer candidate
                let lz_code = leading_code_64(xor_cand.leading_zeros());
                let lz = LEADING_REP_64[lz_code as usize];
                let tz = xor_cand.trailing_zeros() as u8;
                let sig_bits = 64 - lz - tz;
                bw.write_bits(0b01, 2);
                bw.write_bits(slot as u64, 7);
                bw.write_bits(lz_code as u64, 3);
                bw.write_bits((sig_bits - 1) as u64, 6);
                bw.write_bits(xor_cand >> tz, sig_bits);
            }
        } else {
            let prev_slot = (i - 1) & CHIMP_RING_MASK;
            let xor = bits ^ ring[prev_slot];
            if xor == 0 {
                bw.write_bits(0b00, 2);
                bw.write_bits(prev_slot as u64, 7);
            } else {
                let lz_code = leading_code_64(xor.leading_zeros());
                let lz = LEADING_REP_64[lz_code as usize];
                let center_bits = 64 - lz;
                if lz == stored_lz {
                    // Case 10: reuse previous leading-zero bucket against immediate predecessor
                    bw.write_bits(0b10, 2);
                    bw.write_bits(xor, center_bits);
                } else {
                    // Case 11: new leading-zero bucket against immediate predecessor
                    bw.write_bits(0b11, 2);
                    bw.write_bits(lz_code as u64, 3);
                    bw.write_bits(xor, center_bits);
                    stored_lz = lz;
                }
            }
        }

        ring[i & CHIMP_RING_MASK] = bits;
        indices[key] = i as i64;
    }

    out.extend_from_slice(&bw.finish());
    out
}

/// Decode a **Chimp128** `f64` stream with pre-allocation `max_len` zip-bomb protection.
pub fn decode_chimp128_f64(data: &[u8], max_len: usize) -> Result<Vec<f64>> {
    let mut pos = 0usize;
    let len = varint::decode_u64(data, &mut pos)? as usize;
    let cap = max_len.min(MAX_TENSOR_ELEMS);
    if len > cap {
        return Err(DbError::Codec(format!(
            "Chimp128 f64 declared len {len} exceeds safety limit {cap}"
        )));
    }
    if len == 0 {
        return Ok(Vec::new());
    }
    if pos + 8 > data.len() {
        return Err(DbError::Codec("truncated Chimp128 f64 first value".into()));
    }
    let first_bits = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
    pos += 8;

    let init_cap = len.min(data.len().saturating_mul(8).max(64));
    let mut out = Vec::with_capacity(init_cap);
    out.push(f64::from_bits(first_bits));
    if len == 1 {
        return Ok(out);
    }

    let mut ring = [0u64; CHIMP_RING_SIZE];
    ring[0] = first_bits;
    let mut br = ChimpBitReader::new(&data[pos..]);
    let mut stored_lz: u8 = u8::MAX;

    for i in 1..len {
        let flag = br.read_bits(2)?;
        let bits = match flag {
            0b00 => {
                let slot = br.read_bits(7)? as usize;
                if i < CHIMP_RING_SIZE && slot >= i {
                    return Err(DbError::Codec("Chimp128 f64 uninitialized ring slot".into()));
                }
                ring[slot]
            }
            0b01 => {
                let slot = br.read_bits(7)? as usize;
                if i < CHIMP_RING_SIZE && slot >= i {
                    return Err(DbError::Codec("Chimp128 f64 uninitialized ring slot".into()));
                }
                let lz_code = br.read_bits(3)? as usize;
                let lz = LEADING_REP_64[lz_code];
                let sig_bits = (br.read_bits(6)? as u8) + 1;
                if lz.saturating_add(sig_bits) > 64 {
                    return Err(DbError::Codec("corrupt Chimp128 f64 bit window".into()));
                }
                let tz = 64 - lz - sig_bits;
                let sig = br.read_bits(sig_bits)?;
                ring[slot] ^ (sig << tz)
            }
            0b10 => {
                if stored_lz == u8::MAX {
                    return Err(DbError::Codec("Chimp128 f64 case 10 without stored_lz".into()));
                }
                let center_bits = 64 - stored_lz;
                let xor = br.read_bits(center_bits)?;
                ring[(i - 1) & CHIMP_RING_MASK] ^ xor
            }
            _ => {
                let lz_code = br.read_bits(3)? as usize;
                let lz = LEADING_REP_64[lz_code];
                stored_lz = lz;
                let center_bits = 64 - lz;
                let xor = br.read_bits(center_bits)?;
                ring[(i - 1) & CHIMP_RING_MASK] ^ xor
            }
        };
        ring[i & CHIMP_RING_MASK] = bits;
        out.push(f64::from_bits(bits));
    }

    Ok(out)
}

/// Encode `f32` slice losslessly using **Chimp128 (VLDB 2022)** 128-entry XOR ring buffer
/// indexed by trailing 14-bit hash. Preserves every IEEE-754 bit pattern identically.
pub fn encode_chimp128_f32(vals: &[f32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(vals.len() * 3 + 12);
    varint::encode_u64(vals.len() as u64, &mut out);
    if vals.is_empty() {
        return out;
    }

    let first_bits = vals[0].to_bits();
    out.extend_from_slice(&first_bits.to_le_bytes());
    if vals.len() == 1 {
        return out;
    }

    let mut ring = [0u32; CHIMP_RING_SIZE];
    let mut indices = vec![-1i64; CHIMP_HASH_SIZE];
    ring[0] = first_bits;
    indices[(first_bits as u64 & CHIMP_HASH_MASK) as usize] = 0;

    let mut bw = ChimpBitWriter::with_capacity(vals.len() * 3);
    let mut stored_lz: u8 = u8::MAX;

    for (i, &val) in vals.iter().enumerate().skip(1) {
        let bits = val.to_bits();
        let key = (bits as u64 & CHIMP_HASH_MASK) as usize;
        let cand_idx = indices[key];

        if cand_idx >= 0 && (i as i64 - cand_idx) <= CHIMP_RING_SIZE as i64 {
            let slot = (cand_idx as usize) & CHIMP_RING_MASK;
            let xor_cand = bits ^ ring[slot];
            if xor_cand == 0 {
                bw.write_bits(0b00, 2);
                bw.write_bits(slot as u64, 7);
            } else {
                let lz_code = leading_code_32(xor_cand.leading_zeros());
                let lz = LEADING_REP_32[lz_code as usize];
                let tz = xor_cand.trailing_zeros() as u8;
                let sig_bits = 32 - lz - tz;
                bw.write_bits(0b01, 2);
                bw.write_bits(slot as u64, 7);
                bw.write_bits(lz_code as u64, 3);
                bw.write_bits((sig_bits - 1) as u64, 5);
                bw.write_bits((xor_cand >> tz) as u64, sig_bits);
            }
        } else {
            let prev_slot = (i - 1) & CHIMP_RING_MASK;
            let xor = bits ^ ring[prev_slot];
            if xor == 0 {
                bw.write_bits(0b00, 2);
                bw.write_bits(prev_slot as u64, 7);
            } else {
                let lz_code = leading_code_32(xor.leading_zeros());
                let lz = LEADING_REP_32[lz_code as usize];
                let center_bits = 32 - lz;
                if lz == stored_lz {
                    bw.write_bits(0b10, 2);
                    bw.write_bits(xor as u64, center_bits);
                } else {
                    bw.write_bits(0b11, 2);
                    bw.write_bits(lz_code as u64, 3);
                    bw.write_bits(xor as u64, center_bits);
                    stored_lz = lz;
                }
            }
        }

        ring[i & CHIMP_RING_MASK] = bits;
        indices[key] = i as i64;
    }

    out.extend_from_slice(&bw.finish());
    out
}

/// Decode a **Chimp128** `f32` stream with pre-allocation `max_len` zip-bomb protection.
pub fn decode_chimp128_f32(data: &[u8], max_len: usize) -> Result<Vec<f32>> {
    let mut pos = 0usize;
    let len = varint::decode_u64(data, &mut pos)? as usize;
    let cap = max_len.min(MAX_TENSOR_ELEMS);
    if len > cap {
        return Err(DbError::Codec(format!(
            "Chimp128 f32 declared len {len} exceeds safety limit {cap}"
        )));
    }
    if len == 0 {
        return Ok(Vec::new());
    }
    if pos + 4 > data.len() {
        return Err(DbError::Codec("truncated Chimp128 f32 first value".into()));
    }
    let first_bits = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
    pos += 4;

    let init_cap = len.min(data.len().saturating_mul(8).max(64));
    let mut out = Vec::with_capacity(init_cap);
    out.push(f32::from_bits(first_bits));
    if len == 1 {
        return Ok(out);
    }

    let mut ring = [0u32; CHIMP_RING_SIZE];
    ring[0] = first_bits;
    let mut br = ChimpBitReader::new(&data[pos..]);
    let mut stored_lz: u8 = u8::MAX;

    for i in 1..len {
        let flag = br.read_bits(2)?;
        let bits = match flag {
            0b00 => {
                let slot = br.read_bits(7)? as usize;
                if i < CHIMP_RING_SIZE && slot >= i {
                    return Err(DbError::Codec("Chimp128 f32 uninitialized ring slot".into()));
                }
                ring[slot]
            }
            0b01 => {
                let slot = br.read_bits(7)? as usize;
                if i < CHIMP_RING_SIZE && slot >= i {
                    return Err(DbError::Codec("Chimp128 f32 uninitialized ring slot".into()));
                }
                let lz_code = br.read_bits(3)? as usize;
                let lz = LEADING_REP_32[lz_code];
                let sig_bits = (br.read_bits(5)? as u8) + 1;
                if lz.saturating_add(sig_bits) > 32 {
                    return Err(DbError::Codec("corrupt Chimp128 f32 bit window".into()));
                }
                let tz = 32 - lz - sig_bits;
                let sig = br.read_bits(sig_bits)? as u32;
                ring[slot] ^ (sig << tz)
            }
            0b10 => {
                if stored_lz == u8::MAX {
                    return Err(DbError::Codec("Chimp128 f32 case 10 without stored_lz".into()));
                }
                let center_bits = 32 - stored_lz;
                let xor = br.read_bits(center_bits)? as u32;
                ring[(i - 1) & CHIMP_RING_MASK] ^ xor
            }
            _ => {
                let lz_code = br.read_bits(3)? as usize;
                let lz = LEADING_REP_32[lz_code];
                stored_lz = lz;
                let center_bits = 32 - lz;
                let xor = br.read_bits(center_bits)? as u32;
                ring[(i - 1) & CHIMP_RING_MASK] ^ xor
            }
        };
        ring[i & CHIMP_RING_MASK] = bits;
        out.push(f32::from_bits(bits));
    }

    Ok(out)
}

// ============================================================================
// 4. Auto-Selecting Lossless Vector / Tensor Encoders (`TV01`)
// ============================================================================

fn wrap_tensor_frame(
    elem_type: u8,
    codec_id: u8,
    count: usize,
    checksum: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(TENSOR_HEADER_LEN + payload.len());
    out.extend_from_slice(TENSOR_MAGIC);
    out.push(elem_type);
    out.push(codec_id);
    out.extend_from_slice(&(count as u32).to_le_bytes());
    out.extend_from_slice(&checksum.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

fn f32_to_le_bytes(vals: &[f32]) -> Vec<u8> {
    let mut raw = Vec::with_capacity(vals.len() * 4);
    for &v in vals {
        raw.extend_from_slice(&v.to_bits().to_le_bytes());
    }
    raw
}

fn f64_to_le_bytes(vals: &[f64]) -> Vec<u8> {
    let mut raw = Vec::with_capacity(vals.len() * 8);
    for &v in vals {
        raw.extend_from_slice(&v.to_bits().to_le_bytes());
    }
    raw
}

/// Inspect the selected codec name in a `TV01` tensor frame for stats and observability.
pub fn tensor_frame_codec(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() < TENSOR_HEADER_LEN || &bytes[..4] != TENSOR_MAGIC {
        return None;
    }
    match (bytes[4], bytes[5]) {
        (ELEM_F32 | ELEM_F64, CODEC_RAW) => Some("raw"),
        (ELEM_F32 | ELEM_F64, CODEC_RLE) => Some("rle"),
        (ELEM_F32 | ELEM_F64, CODEC_BYTE_SPLIT_LZ4_HC) => Some("byte_split+lz4_hc"),
        (ELEM_F32 | ELEM_F64, CODEC_BYTE_SPLIT_LZ_RANS) => Some("byte_split+lz_rans"),
        (ELEM_F32, CODEC_BIT_SHUFFLE_LZ4_HC) => Some("bit_shuffle+lz4_hc"),
        (ELEM_F32, CODEC_BIT_SHUFFLE_LZ_RANS) => Some("bit_shuffle+lz_rans"),
        (ELEM_F32, CODEC_CHIMP128) => Some("chimp128_f32"),
        (ELEM_F64, CODEC_CHIMP128) => Some("chimp128_f64"),
        _ => None,
    }
}

/// Auto-selecting 100% bit-exact lossless `f32` tensor/embedding encoder (`TV01`).
///
/// Compares `{Raw, RLE, ByteStreamSplit+LZ4-HC, ByteStreamSplit+LzRans, BitShuffle+LZ4-HC,
/// BitShuffle+LzRans, Chimp128F32}` (fast subset in `CompressionProfile::Fast`) and stores
/// the strictly smallest frame with CRC32C verification.
pub fn encode_f32_tensor_lossless(vals: &[f32], profile: CompressionProfile) -> Vec<u8> {
    assert!(
        vals.len() <= MAX_TENSOR_ELEMS,
        "f32 tensor exceeds MAX_TENSOR_ELEMS"
    );
    let raw = f32_to_le_bytes(vals);
    let checksum = crc32c(&raw);
    if vals.is_empty() {
        return wrap_tensor_frame(ELEM_F32, CODEC_RAW, 0, checksum, &raw);
    }

    let mut best_codec = CODEC_RAW;
    let mut best_payload: Option<Vec<u8>> = None;
    let mut best_len = raw.len();

    let mut consider = |codec_id: u8, cand: Vec<u8>| {
        if cand.len() < best_len {
            best_len = cand.len();
            best_codec = codec_id;
            best_payload = Some(cand);
        }
    };

    consider(CODEC_RLE, rle_encode(&raw));
    consider(CODEC_CHIMP128, encode_chimp128_f32(vals));

    if vals.len() >= 4 {
        let split = byte_stream_split_f32(vals);
        consider(CODEC_BYTE_SPLIT_LZ4_HC, lz4_hc_compress(&split));

        if profile != CompressionProfile::Fast {
            consider(CODEC_BYTE_SPLIT_LZ_RANS, lz_rans_encode(&split));

            let bits: Vec<u32> = vals.iter().map(|v| v.to_bits()).collect();
            let shuffled = bit_shuffle_32(&bits);
            consider(CODEC_BIT_SHUFFLE_LZ4_HC, lz4_hc_compress(&shuffled));
            consider(CODEC_BIT_SHUFFLE_LZ_RANS, lz_rans_encode(&shuffled));
        }
    }

    match best_payload {
        Some(p) => wrap_tensor_frame(ELEM_F32, best_codec, vals.len(), checksum, &p),
        None => wrap_tensor_frame(ELEM_F32, CODEC_RAW, vals.len(), checksum, &raw),
    }
}

/// Decode a `TV01` `f32` tensor frame, validating `count <= max_elems` BEFORE allocation
/// and verifying CRC32C bit-exactness.
pub fn decode_f32_tensor_lossless(bytes: &[u8], max_elems: usize) -> Result<Vec<f32>> {
    if bytes.len() < TENSOR_HEADER_LEN {
        return Err(DbError::Codec("TV01 frame shorter than 14-byte header".into()));
    }
    if &bytes[..4] != TENSOR_MAGIC {
        return Err(DbError::Codec("invalid TV01 tensor magic".into()));
    }
    if bytes[4] != ELEM_F32 {
        return Err(DbError::Codec(format!(
            "TV01 elem_type {} is not f32",
            bytes[4]
        )));
    }
    let codec_id = bytes[5];
    let count = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
    let stored_crc = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]);

    let cap = max_elems.min(MAX_TENSOR_ELEMS);
    if count > cap {
        return Err(DbError::Codec(format!(
            "TV01 f32 count {count} exceeds safety limit {cap}"
        )));
    }
    let raw_byte_len = count
        .checked_mul(4)
        .ok_or_else(|| DbError::Codec("TV01 f32 byte length overflow".into()))?;
    let payload = &bytes[TENSOR_HEADER_LEN..];

    let vals = match codec_id {
        CODEC_RAW => {
            if payload.len() != raw_byte_len {
                return Err(DbError::Codec("TV01 raw f32 length mismatch".into()));
            }
            let mut out = Vec::with_capacity(count);
            for chunk in payload.as_chunks::<4>().0 {
                out.push(f32::from_bits(u32::from_le_bytes(*chunk)));
            }
            out
        }
        CODEC_RLE => {
            let raw = rle_decode(payload, raw_byte_len)?;
            let mut out = Vec::with_capacity(count);
            for chunk in raw.as_chunks::<4>().0 {
                out.push(f32::from_bits(u32::from_le_bytes(*chunk)));
            }
            out
        }
        CODEC_BYTE_SPLIT_LZ4_HC => {
            let split = lz4::decompress_bounded(payload, raw_byte_len)?;
            if split.len() != raw_byte_len {
                return Err(DbError::Codec("TV01 byte_split+lz4_hc length mismatch".into()));
            }
            unsplit_f32(&split)?
        }
        CODEC_BYTE_SPLIT_LZ_RANS => {
            let split = lz_rans_decode(payload, raw_byte_len)?;
            unsplit_f32(&split)?
        }
        CODEC_BIT_SHUFFLE_LZ4_HC => {
            let shuf = lz4::decompress_bounded(payload, raw_byte_len)?;
            if shuf.len() != raw_byte_len {
                return Err(DbError::Codec("TV01 bit_shuffle+lz4_hc length mismatch".into()));
            }
            bit_unshuffle_32(&shuf)?
                .into_iter()
                .map(f32::from_bits)
                .collect()
        }
        CODEC_BIT_SHUFFLE_LZ_RANS => {
            let shuf = lz_rans_decode(payload, raw_byte_len)?;
            bit_unshuffle_32(&shuf)?
                .into_iter()
                .map(f32::from_bits)
                .collect()
        }
        CODEC_CHIMP128 => {
            let out = decode_chimp128_f32(payload, count)?;
            if out.len() != count {
                return Err(DbError::Codec("TV01 chimp128_f32 count mismatch".into()));
            }
            out
        }
        _ => return Err(DbError::Codec(format!("unknown TV01 f32 codec {codec_id}"))),
    };

    let check_raw = f32_to_le_bytes(&vals);
    let actual_crc = crc32c(&check_raw);
    if actual_crc != stored_crc {
        return Err(DbError::Corruption(format!(
            "TV01 f32 CRC32C mismatch: expected {stored_crc:#010x}, got {actual_crc:#010x}"
        )));
    }
    Ok(vals)
}

/// Auto-selecting 100% bit-exact lossless `f64` tensor encoder (`TV01`).
///
/// Compares `{Raw, RLE, ByteStreamSplit+LZ4-HC, ByteStreamSplit+LzRans, Chimp128F64}`
/// and stores the strictly smallest bit-exact frame with CRC32C verification.
pub fn encode_f64_tensor_lossless(vals: &[f64], profile: CompressionProfile) -> Vec<u8> {
    assert!(
        vals.len() <= MAX_TENSOR_ELEMS / 2,
        "f64 tensor exceeds element limit"
    );
    let raw = f64_to_le_bytes(vals);
    let checksum = crc32c(&raw);
    if vals.is_empty() {
        return wrap_tensor_frame(ELEM_F64, CODEC_RAW, 0, checksum, &raw);
    }

    let mut best_codec = CODEC_RAW;
    let mut best_payload: Option<Vec<u8>> = None;
    let mut best_len = raw.len();

    let mut consider = |codec_id: u8, cand: Vec<u8>| {
        if cand.len() < best_len {
            best_len = cand.len();
            best_codec = codec_id;
            best_payload = Some(cand);
        }
    };

    consider(CODEC_RLE, rle_encode(&raw));
    consider(CODEC_CHIMP128, encode_chimp128_f64(vals));

    if vals.len() >= 4 {
        let split = byte_stream_split_f64(vals);
        consider(CODEC_BYTE_SPLIT_LZ4_HC, lz4_hc_compress(&split));
        if profile != CompressionProfile::Fast {
            consider(CODEC_BYTE_SPLIT_LZ_RANS, lz_rans_encode(&split));
        }
    }

    match best_payload {
        Some(p) => wrap_tensor_frame(ELEM_F64, best_codec, vals.len(), checksum, &p),
        None => wrap_tensor_frame(ELEM_F64, CODEC_RAW, vals.len(), checksum, &raw),
    }
}

/// Decode a `TV01` `f64` tensor frame, validating `count <= max_elems` BEFORE allocation
/// and verifying CRC32C bit-exactness.
pub fn decode_f64_tensor_lossless(bytes: &[u8], max_elems: usize) -> Result<Vec<f64>> {
    if bytes.len() < TENSOR_HEADER_LEN {
        return Err(DbError::Codec("TV01 frame shorter than 14-byte header".into()));
    }
    if &bytes[..4] != TENSOR_MAGIC {
        return Err(DbError::Codec("invalid TV01 tensor magic".into()));
    }
    if bytes[4] != ELEM_F64 {
        return Err(DbError::Codec(format!(
            "TV01 elem_type {} is not f64",
            bytes[4]
        )));
    }
    let codec_id = bytes[5];
    let count = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
    let stored_crc = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]);

    let cap = max_elems.min(MAX_TENSOR_ELEMS / 2);
    if count > cap {
        return Err(DbError::Codec(format!(
            "TV01 f64 count {count} exceeds safety limit {cap}"
        )));
    }
    let raw_byte_len = count
        .checked_mul(8)
        .ok_or_else(|| DbError::Codec("TV01 f64 byte length overflow".into()))?;
    let payload = &bytes[TENSOR_HEADER_LEN..];

    let vals = match codec_id {
        CODEC_RAW => {
            if payload.len() != raw_byte_len {
                return Err(DbError::Codec("TV01 raw f64 length mismatch".into()));
            }
            let mut out = Vec::with_capacity(count);
            for chunk in payload.as_chunks::<8>().0 {
                out.push(f64::from_bits(u64::from_le_bytes(*chunk)));
            }
            out
        }
        CODEC_RLE => {
            let raw = rle_decode(payload, raw_byte_len)?;
            let mut out = Vec::with_capacity(count);
            for chunk in raw.as_chunks::<8>().0 {
                out.push(f64::from_bits(u64::from_le_bytes(*chunk)));
            }
            out
        }
        CODEC_BYTE_SPLIT_LZ4_HC => {
            let split = lz4::decompress_bounded(payload, raw_byte_len)?;
            if split.len() != raw_byte_len {
                return Err(DbError::Codec("TV01 f64 byte_split+lz4_hc length mismatch".into()));
            }
            unsplit_f64(&split)?
        }
        CODEC_BYTE_SPLIT_LZ_RANS => {
            let split = lz_rans_decode(payload, raw_byte_len)?;
            unsplit_f64(&split)?
        }
        CODEC_CHIMP128 => {
            let out = decode_chimp128_f64(payload, count)?;
            if out.len() != count {
                return Err(DbError::Codec("TV01 chimp128_f64 count mismatch".into()));
            }
            out
        }
        _ => return Err(DbError::Codec(format!("unknown TV01 f64 codec {codec_id}"))),
    };

    let check_raw = f64_to_le_bytes(&vals);
    let actual_crc = crc32c(&check_raw);
    if actual_crc != stored_crc {
        return Err(DbError::Corruption(format!(
            "TV01 f64 CRC32C mismatch: expected {stored_crc:#010x}, got {actual_crc:#010x}"
        )));
    }
    Ok(vals)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn normalized_embedding_1536(seed: u64) -> Vec<f32> {
        let mut s = seed;
        let mut v = Vec::with_capacity(1536);
        let mut norm_sq = 0.0f64;
        for _ in 0..1536 {
            // Box-Muller-like pseudo-normal via sum of 4 uniforms
            let mut acc = 0.0f64;
            for _ in 0..4 {
                s = s
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                acc += ((s >> 40) as f64) / ((1u64 << 24) as f64) - 0.5;
            }
            v.push(acc as f32);
            norm_sq += acc * acc;
        }
        let inv = (1.0 / norm_sq.sqrt()) as f32;
        for x in &mut v {
            *x *= inv;
        }
        v
    }

    #[test]
    fn test_byte_split_and_bit_shuffle_exact_bits() {
        let edge_f32 = vec![
            0.0f32,
            -0.0f32,
            1.0,
            -1.0,
            f32::MIN_POSITIVE,
            f32::MAX,
            f32::MIN,
            f32::INFINITY,
            f32::NEG_INFINITY,
            f32::from_bits(0x7FC0_1234), // custom NaN payload 1
            f32::from_bits(0xFFC0_ABCD), // negative custom NaN payload 2
            f32::from_bits(0x0000_0001), // subnormal
            std::f32::consts::PI,
        ];
        let split32 = byte_stream_split_f32(&edge_f32);
        let dec32 = unsplit_f32(&split32).unwrap();
        for (a, b) in edge_f32.iter().zip(dec32.iter()) {
            assert_eq!(a.to_bits(), b.to_bits());
        }

        let bits32: Vec<u32> = edge_f32.iter().map(|v| v.to_bits()).collect();
        let shuf32 = bit_shuffle_32(&bits32);
        assert_eq!(bit_unshuffle_32(&shuf32).unwrap(), bits32);

        let edge_f64 = vec![
            0.0f64,
            -0.0f64,
            f64::MIN_POSITIVE,
            f64::MAX,
            f64::MIN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::from_bits(0x7FF8_0000_DEAD_BEEF),
            f64::from_bits(0xFFF8_1234_5678_9ABC),
            f64::from_bits(1), // subnormal
            std::f64::consts::E,
        ];
        let split64 = byte_stream_split_f64(&edge_f64);
        let dec64 = unsplit_f64(&split64).unwrap();
        for (a, b) in edge_f64.iter().zip(dec64.iter()) {
            assert_eq!(a.to_bits(), b.to_bits());
        }

        let depth16: Vec<u16> = (0..1031).map(|i| ((i * 73) % 65535) as u16).collect();
        assert_eq!(unsplit_u16(&byte_stream_split_u16(&depth16)).unwrap(), depth16);
        assert_eq!(bit_unshuffle_16(&bit_shuffle_16(&depth16)).unwrap(), depth16);
    }

    #[test]
    fn test_chimp128_bit_exact_and_edge_values() {
        let mut f64_vals: Vec<f64> = (0..512)
            .map(|i| {
                // Smooth robotics joint trajectory with periodic quantized values
                let t = i as f64 * 0.02;
                ((t.sin() * 1000.0).round() / 1000.0) + if i % 16 == 0 { 0.0 } else { 0.001 }
            })
            .collect();
        f64_vals[3] = -0.0;
        f64_vals[7] = f64::from_bits(0x7FF8_0000_CAFE_BABE);
        f64_vals[11] = f64::from_bits(0xFFF8_DEAD_0000_0001);
        f64_vals[17] = f64::MAX;
        f64_vals[19] = f64::INFINITY;
        f64_vals[23] = f64::NEG_INFINITY;

        let enc64 = encode_chimp128_f64(&f64_vals);
        let dec64 = decode_chimp128_f64(&enc64, f64_vals.len()).unwrap();
        assert_eq!(dec64.len(), f64_vals.len());
        for (a, b) in f64_vals.iter().zip(dec64.iter()) {
            assert_eq!(a.to_bits(), b.to_bits());
        }

        let mut f32_vals: Vec<f32> = f64_vals.iter().map(|&v| v as f32).collect();
        f32_vals[3] = -0.0f32;
        f32_vals[7] = f32::from_bits(0x7FC0_BEEF);
        f32_vals[11] = f32::from_bits(0xFFC0_1234);
        let enc32 = encode_chimp128_f32(&f32_vals);
        let dec32 = decode_chimp128_f32(&enc32, f32_vals.len()).unwrap();
        assert_eq!(dec32.len(), f32_vals.len());
        for (a, b) in f32_vals.iter().zip(dec32.iter()) {
            assert_eq!(a.to_bits(), b.to_bits());
        }

        // Empty and single element
        assert!(decode_chimp128_f64(&encode_chimp128_f64(&[]), 16).unwrap().is_empty());
        assert_eq!(
            decode_chimp128_f64(&encode_chimp128_f64(&[-0.0]), 16).unwrap()[0].to_bits(),
            (-0.0f64).to_bits()
        );
        assert!(decode_chimp128_f32(&encode_chimp128_f32(&[]), 16).unwrap().is_empty());
        assert_eq!(
            decode_chimp128_f32(&encode_chimp128_f32(&[-0.0]), 16).unwrap()[0].to_bits(),
            (-0.0f32).to_bits()
        );
    }

    #[test]
    fn test_byte_split_lz_rans_beats_raw_lz4_on_1536d_embeddings() {
        let emb = normalized_embedding_1536(0x1234_5678_9ABC_DEF0);
        let raw_bytes = f32_to_le_bytes(&emb);
        let raw_lz4 = lz4::compress(&raw_bytes);
        let split_lz_rans = lz_rans_encode(&byte_stream_split_f32(&emb));
        let auto_frame = encode_f32_tensor_lossless(&emb, CompressionProfile::Balanced);

        let dec = decode_f32_tensor_lossless(&auto_frame, emb.len()).unwrap();
        assert_eq!(dec.len(), emb.len());
        for (a, b) in emb.iter().zip(dec.iter()) {
            assert_eq!(a.to_bits(), b.to_bits(), "f32 embedding must be 100% bit-exact!");
        }
        assert!(
            split_lz_rans.len() < raw_lz4.len(),
            "Byte-Stream Split + LzRans ({}) must beat raw LZ4 ({}) on 1536-dim embeddings",
            split_lz_rans.len(),
            raw_lz4.len()
        );
        assert!(
            auto_frame.len() < raw_lz4.len(),
            "Auto TV01 ({}, codec={:?}) must beat raw LZ4 ({})",
            auto_frame.len(),
            tensor_frame_codec(&auto_frame),
            raw_lz4.len()
        );
    }

    #[test]
    fn test_f64_tensor_auto_and_zip_bomb_guards() {
        let mut joints: Vec<f64> = (0..1024)
            .map(|i| {
                let t = i as f64 * 0.015;
                (t.sin() * 2.5) + (t * 0.3).cos() * 0.5
            })
            .collect();
        joints[5] = -0.0;
        joints[9] = f64::from_bits(0x7FF8_0000_0000_0042);

        let frame = encode_f64_tensor_lossless(&joints, CompressionProfile::Balanced);
        assert!(tensor_frame_codec(&frame).is_some());
        let dec = decode_f64_tensor_lossless(&frame, joints.len()).unwrap();
        for (a, b) in joints.iter().zip(dec.iter()) {
            assert_eq!(a.to_bits(), b.to_bits());
        }

        // Zip-bomb / max_elems rejection
        assert!(decode_f64_tensor_lossless(&frame, 512).is_err());

        // Forged 14-byte header declaring 10M f32 elements rejected before alloc
        let mut fake = Vec::new();
        fake.extend_from_slice(TENSOR_MAGIC);
        fake.push(ELEM_F32);
        fake.push(CODEC_RLE);
        fake.extend_from_slice(&(10_000_000u32).to_le_bytes());
        fake.extend_from_slice(&0u32.to_le_bytes());
        fake.push(0);
        assert!(decode_f32_tensor_lossless(&fake, 4096).is_err());

        // Corrupt CRC rejected
        let mut bad = frame.clone();
        bad[12] ^= 0xFF;
        assert!(decode_f64_tensor_lossless(&bad, joints.len()).is_err());
    }
}
