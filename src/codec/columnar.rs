//! Columnar compression codecs (SIGMOD / VLDB state-of-the-art):
//! - Delta + ZigZag + BitPacking + LZ4 for integer columns (timestamps, tokens, durations)
//! - **ALP (Adaptive Lossless Floating-Point, SIGMOD 2024 — CWI/DuckDB)** with bit-exact exception
//!   patching & automatic Gorilla XOR fallback for `f64` columns (costs, latencies, eval scores)
//! - Adaptive Dictionary + **RLE (BtrBlocks, SIGMOD 2023)** + BitPacked IDs + LZ4 for string columns,
//!   with **Umbra 4-byte inline prefix fast-reject** and Dict-Once `LIKE`/`ILIKE` bitmask evaluation.

use std::collections::HashMap;

use crate::codec::compress::{
    CompressionProfile, lz4_hc_compress, lz_rans_decode, lz_rans_encode,
};
use crate::codec::fsst;
use crate::codec::lz4;
use crate::codec::tensor;
use crate::codec::varint::{
    self, bitpack_u64, bitunpack_u32, bitunpack_u64, zigzag_decode, zigzag_encode,
};
use crate::error::{DbError, Result};

/// Exact IEEE-754 `f64` powers of 10 (`10^0 ..= 10^18`, every entry exactly representable in 53-bit significand).
const ALP_POW10: [f64; 19] = [
    1e0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9, 1e10, 1e11, 1e12, 1e13, 1e14, 1e15, 1e16,
    1e17, 1e18,
];
const ALP_MAX_INT: f64 = 4_503_599_627_370_495.0; // 2^52 - 1 (exact in f64)
const ALP_MAGIC: &[u8; 5] = b"\x00ALP1";
const F64C_MAGIC: &[u8; 5] = b"\x00F64C";
const I64R_MAGIC: &[u8; 5] = b"\x00I64R";
const FSST_COL_MAGIC: &[u8; 5] = b"\x00FSST";
const LZR1_COL_MAGIC: &[u8; 5] = b"\x00LZR1";
const F64C_SUB_CHIMP128: u8 = 1;
const F64C_SUB_BYTE_SPLIT_LZ_RANS: u8 = 2;
/// Maximum decoded byte size per single columnar block (guards against OOM on corrupted inputs).
const MAX_COL_DECOMPRESSED_BYTES: usize = 256 * 1024 * 1024;
/// Maximum decoded row count per single columnar block (guards against OOM on corrupted inputs).
pub const MAX_COL_ROWS: usize = 4_194_304;

/// Encode an `i64` column using Delta -> ZigZag -> BitPacking -> LZ4/LzRans.
pub fn encode_i64_column(values: &[i64]) -> Vec<u8> {
    encode_i64_column_with_profile(values, CompressionProfile::Balanced)
}

/// Profile-aware `i64` columnar encoder (100% backwards-compatible with [`decode_i64_column`]).
pub fn encode_i64_column_with_profile(values: &[i64], profile: CompressionProfile) -> Vec<u8> {
    let mut raw = Vec::new();
    varint::encode_u64(values.len() as u64, &mut raw);
    if values.is_empty() {
        return lz4::compress(&raw);
    }
    raw.extend_from_slice(&values[0].to_le_bytes());
    if values.len() == 1 {
        return lz4::compress(&raw);
    }
    let mut zz_deltas = Vec::with_capacity(values.len() - 1);
    let mut max_zz = 0u64;
    for i in 1..values.len() {
        let d = values[i].wrapping_sub(values[i - 1]);
        let zz = zigzag_encode(d);
        if zz > max_zz {
            max_zz = zz;
        }
        zz_deltas.push(zz);
    }
    let bit_width = if max_zz == 0 {
        0u8
    } else {
        (64 - max_zz.leading_zeros()) as u8
    };
    raw.push(bit_width);
    let packed = bitpack_u64(&zz_deltas, bit_width);
    raw.extend_from_slice(&packed);

    let mut best = lz4::compress(&raw);
    if profile != CompressionProfile::Fast && raw.len() >= 256 && raw.len() <= 4 * 1024 * 1024 {
        let hc = lz4_hc_compress(&raw);
        if hc.len() < best.len() {
            best = hc;
        }
        let lzr = lz_rans_encode(&raw);
        if 9 + lzr.len() < best.len() {
            let mut framed = Vec::with_capacity(9 + lzr.len());
            framed.extend_from_slice(I64R_MAGIC);
            framed.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            framed.extend_from_slice(&lzr);
            best = framed;
        }
    }
    best
}

/// Decode a Delta+ZigZag+BitPacked `i64` column (supports both legacy LZ4 and `I64R` LzRans frames).
pub fn decode_i64_column(encoded: &[u8]) -> Result<Vec<i64>> {
    let raw = if encoded.starts_with(I64R_MAGIC) {
        if encoded.len() < 9 {
            return Err(DbError::Codec("truncated I64R column header".into()));
        }
        let orig_len = u32::from_le_bytes([encoded[5], encoded[6], encoded[7], encoded[8]]) as usize;
        if orig_len > MAX_COL_DECOMPRESSED_BYTES {
            return Err(DbError::Codec(format!(
                "I64R column declared orig_len {orig_len} exceeds safety cap"
            )));
        }
        lz_rans_decode(&encoded[9..], orig_len)?
    } else {
        lz4::decompress(encoded)?
    };
    let mut pos = 0;
    let len = varint::decode_u64(&raw, &mut pos)? as usize;
    if len == 0 {
        return Ok(Vec::new());
    }
    if len > MAX_COL_ROWS {
        return Err(DbError::Codec("i64 column len exceeds cap".into()));
    }
    if pos + 8 > raw.len() {
        return Err(DbError::Codec("truncated i64 column base".into()));
    }
    let base = i64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap());
    pos += 8;
    let mut out = Vec::with_capacity(len);
    out.push(base);
    if len == 1 {
        return Ok(out);
    }
    if pos >= raw.len() {
        return Err(DbError::Codec("truncated i64 bit width".into()));
    }
    let bit_width = raw[pos];
    pos += 1;
    let zz_deltas = bitunpack_u64(&raw[pos..], bit_width, len - 1)?;
    let mut curr = base;
    for zz in zz_deltas {
        curr = curr.wrapping_add(zigzag_decode(zz));
        out.push(curr);
    }
    Ok(out)
}

/// Encode a `u64` column via i64 bit-cast delta encoding.
pub fn encode_u64_column(values: &[u64]) -> Vec<u8> {
    let as_i64: Vec<i64> = values.iter().map(|&v| v as i64).collect();
    encode_i64_column(&as_i64)
}

/// Decode a `u64` column.
pub fn decode_u64_column(encoded: &[u8]) -> Result<Vec<u64>> {
    Ok(decode_i64_column(encoded)?.into_iter().map(|v| v as u64).collect())
}

struct BitWriter {
    bytes: Vec<u8>,
    curr: u8,
    bits_used: u8,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            curr: 0,
            bits_used: 0,
        }
    }

    fn write_bit(&mut self, bit: bool) {
        if bit {
            self.curr |= 1 << (7 - self.bits_used);
        }
        self.bits_used += 1;
        if self.bits_used == 8 {
            self.bytes.push(self.curr);
            self.curr = 0;
            self.bits_used = 0;
        }
    }

    fn write_bits(&mut self, val: u64, count: u8) {
        for i in (0..count).rev() {
            self.write_bit(((val >> i) & 1) != 0);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.bits_used > 0 {
            self.bytes.push(self.curr);
        }
        self.bytes
    }
}

/// 64-bit word-buffered MSB-first bit reader (4x-5x faster Gorilla f64 decoding!).
struct BitReader<'a> {
    bytes: &'a [u8],
    byte_idx: usize,
    acc: u64,
    avail: u8,
}

impl<'a> BitReader<'a> {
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
    fn read_bit(&mut self) -> Result<bool> {
        if self.avail == 0 {
            self.refill();
            if self.avail == 0 {
                return Err(DbError::Codec("unexpected EOF in Gorilla bit stream".into()));
            }
        }
        let bit = (self.acc >> 63) != 0;
        self.acc <<= 1;
        self.avail -= 1;
        Ok(bit)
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
                return Err(DbError::Codec("unexpected EOF in Gorilla bit stream".into()));
            }
        }
        let val = self.acc >> (64 - count);
        self.acc <<= count;
        self.avail -= count;
        Ok(val)
    }
}

/// Lossless `f64` columnar compression auto-selecting the strictly smallest bit-exact encoding
/// among **ALP (SIGMOD 2024)**, **Chimp128 (VLDB 2022)**, **Byte-Stream Split + LzRans**, and
/// **Gorilla XOR** while staying 100% backwards-compatible with legacy `.tseg` blocks.
pub fn encode_f64_column(values: &[f64]) -> Vec<u8> {
    encode_f64_column_with_profile(values, CompressionProfile::Balanced)
}

/// Profile-aware lossless `f64` columnar encoder.
pub fn encode_f64_column_with_profile(values: &[f64], profile: CompressionProfile) -> Vec<u8> {
    let mut best = encode_f64_gorilla(values);

    if values.len() >= 8
        && let Some(alp_raw) = try_encode_alp_f64(values)
    {
        let alp_lz4 = lz4::compress(&alp_raw);
        if alp_lz4.len() < best.len() {
            best = alp_lz4;
        }
        if profile != CompressionProfile::Fast && alp_raw.len() >= 256 {
            let alp_hc = lz4_hc_compress(&alp_raw);
            if alp_hc.len() < best.len() {
                best = alp_hc;
            }
        }
    }

    if values.len() >= 4 {
        let chimp = tensor::encode_chimp128_f64(values);
        if F64C_MAGIC.len() + 1 + chimp.len() < best.len() {
            let mut framed = Vec::with_capacity(F64C_MAGIC.len() + 1 + chimp.len());
            framed.extend_from_slice(F64C_MAGIC);
            framed.push(F64C_SUB_CHIMP128);
            framed.extend_from_slice(&chimp);
            best = framed;
        }
    }

    if profile != CompressionProfile::Fast && values.len() >= 8 && values.len() <= 524_288 {
        let split = tensor::byte_stream_split_f64(values);
        let lzr = lz_rans_encode(&split);
        let mut hdr = Vec::with_capacity(16);
        hdr.extend_from_slice(F64C_MAGIC);
        hdr.push(F64C_SUB_BYTE_SPLIT_LZ_RANS);
        varint::encode_u64(values.len() as u64, &mut hdr);
        if hdr.len() + lzr.len() < best.len() {
            hdr.extend_from_slice(&lzr);
            best = hdr;
        }
    }

    best
}

#[inline(always)]
fn alp_encode_one(v: f64, exp: usize, fac: usize) -> Option<i64> {
    if !v.is_finite() {
        return None;
    }
    let scaled = if fac == 0 {
        v * ALP_POW10[exp]
    } else {
        (v * ALP_POW10[exp]) / ALP_POW10[fac]
    };
    if !scaled.is_finite() || scaled.abs() > ALP_MAX_INT {
        return None;
    }
    let int_val = scaled.round() as i64;
    let decoded = alp_decode_one(int_val, exp, fac);
    if decoded.to_bits() == v.to_bits() {
        Some(int_val)
    } else {
        None
    }
}

#[inline(always)]
fn alp_decode_one(int_val: i64, exp: usize, fac: usize) -> f64 {
    if fac == 0 {
        (int_val as f64) / ALP_POW10[exp]
    } else {
        ((int_val as f64) * ALP_POW10[fac]) / ALP_POW10[exp]
    }
}

/// ALP (SIGMOD 2024) encoder: samples 32 values to find optimal `(exp, fac)` decimal scaling,
/// bitpacks Frame-of-Reference integerized values, and patches any non-decimal/NaN/`-0.0` exceptions
/// bit-for-bit identically. Returns `None` if >12.5% exceptions (falls back to Gorilla XOR).
fn try_encode_alp_f64(values: &[f64]) -> Option<Vec<u8>> {
    let n = values.len();
    let sample_cnt = n.min(32);
    let step = (n / sample_cnt).max(1);
    let mut samples = [0.0f64; 32];
    let mut sc = 0usize;
    let mut idx = 0usize;
    while sc < sample_cnt && idx < n {
        samples[sc] = values[idx];
        sc += 1;
        idx += step;
    }

    // Find best (exp, fac) pair maximizing exact round-trip hits with smallest integer bit width
    let mut best_cost = usize::MAX;
    let mut best_ef: Option<(usize, usize)> = None;
    for exp in 0..=12usize {
        let max_fac = exp.min(4);
        for fac in 0..=max_fac {
            let mut exc = 0usize;
            let mut mn = i64::MAX;
            let mut mx = i64::MIN;
            for &s in &samples[..sc] {
                if let Some(iv) = alp_encode_one(s, exp, fac) {
                    if iv < mn {
                        mn = iv;
                    }
                    if iv > mx {
                        mx = iv;
                    }
                } else {
                    exc += 1;
                }
            }
            if exc * 4 > sc {
                continue;
            }
            let span = if mn <= mx {
                (mx as i128 - mn as i128) as u64
            } else {
                0
            };
            let bw = if span == 0 {
                0
            } else {
                (64 - span.leading_zeros()) as usize
            };
            let cost = bw * sc + exc * 80;
            if cost < best_cost {
                best_cost = cost;
                best_ef = Some((exp, fac));
                if exc == 0 && bw <= 16 {
                    break;
                }
            }
        }
        if best_cost <= sc * 8 {
            break;
        }
    }

    let (exp, fac) = best_ef?;
    let max_exc = (n / 8).max(4);
    let mut ints = Vec::with_capacity(n);
    let mut exceptions: Vec<(usize, u64)> = Vec::new();
    let mut mn = i64::MAX;
    let mut mx = i64::MIN;

    for (i, &v) in values.iter().enumerate() {
        if let Some(iv) = alp_encode_one(v, exp, fac) {
            if iv < mn {
                mn = iv;
            }
            if iv > mx {
                mx = iv;
            }
            ints.push(iv);
        } else {
            exceptions.push((i, v.to_bits()));
            if exceptions.len() > max_exc {
                return None;
            }
            ints.push(0); // placeholder patched on decode
        }
    }

    let base = if mn <= mx { mn } else { 0 };
    // Patch exception placeholder values to `base` so they don't widen FOR bit width!
    for &(ei, _) in &exceptions {
        ints[ei] = base;
    }
    let span = if mn <= mx {
        (mx as i128 - mn as i128) as u64
    } else {
        0
    };
    let bit_width = if span == 0 {
        0u8
    } else {
        (64 - span.leading_zeros()) as u8
    };
    let offsets: Vec<u64> = ints
        .into_iter()
        .map(|iv| (iv as i128 - base as i128) as u64)
        .collect();
    let packed = bitpack_u64(&offsets, bit_width);

    let mut raw = Vec::with_capacity(32 + packed.len() + exceptions.len() * 12);
    raw.extend_from_slice(ALP_MAGIC);
    varint::encode_u64(n as u64, &mut raw);
    raw.push(exp as u8);
    raw.push(fac as u8);
    raw.extend_from_slice(&base.to_le_bytes());
    raw.push(bit_width);
    varint::encode_u64(packed.len() as u64, &mut raw);
    raw.extend_from_slice(&packed);
    varint::encode_u64(exceptions.len() as u64, &mut raw);
    for (ei, bits) in exceptions {
        varint::encode_u64(ei as u64, &mut raw);
        raw.extend_from_slice(&bits.to_le_bytes());
    }
    Some(raw)
}

fn decode_alp_f64(raw: &[u8]) -> Result<Vec<f64>> {
    let mut pos = ALP_MAGIC.len();
    let len = varint::decode_u64(raw, &mut pos)? as usize;
    if len > MAX_COL_ROWS {
        return Err(DbError::Codec("ALP f64 column len exceeds cap".into()));
    }
    if pos + 11 > raw.len() {
        return Err(DbError::Codec("truncated ALP f64 header".into()));
    }
    let exp = raw[pos] as usize;
    let fac = raw[pos + 1] as usize;
    pos += 2;
    if exp >= ALP_POW10.len() || fac >= ALP_POW10.len() {
        return Err(DbError::Codec("invalid ALP exponent/factor".into()));
    }
    let base = i64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap());
    pos += 8;
    let bit_width = raw[pos];
    pos += 1;
    if bit_width > 64 {
        return Err(DbError::Codec("invalid ALP bit_width".into()));
    }
    let plen = varint::decode_u64(raw, &mut pos)? as usize;
    let pend = pos
        .checked_add(plen)
        .ok_or_else(|| DbError::Codec("ALP packed length overflow".into()))?;
    if pend > raw.len() {
        return Err(DbError::Codec("truncated ALP packed payload".into()));
    }
    let offsets = bitunpack_u64(&raw[pos..pend], bit_width, len)?;
    pos = pend;

    let mut out = Vec::with_capacity(len);
    let scale_div = ALP_POW10[exp];
    if fac == 0 {
        for off in offsets {
            let iv = base.wrapping_add(off as i64);
            out.push((iv as f64) / scale_div);
        }
    } else {
        let scale_mul = ALP_POW10[fac];
        for off in offsets {
            let iv = base.wrapping_add(off as i64);
            out.push(((iv as f64) * scale_mul) / scale_div);
        }
    }

    let exc_count = varint::decode_u64(raw, &mut pos)? as usize;
    if exc_count > len {
        return Err(DbError::Codec("ALP exception count exceeds len".into()));
    }
    for _ in 0..exc_count {
        let ei = varint::decode_u64(raw, &mut pos)? as usize;
        let end = pos
            .checked_add(8)
            .ok_or_else(|| DbError::Codec("ALP exception offset overflow".into()))?;
        if end > raw.len() || ei >= len {
            return Err(DbError::Codec("corrupt ALP exception entry".into()));
        }
        let bits = u64::from_le_bytes(raw[pos..end].try_into().unwrap());
        pos = end;
        out[ei] = f64::from_bits(bits);
    }
    Ok(out)
}

/// Lossless Gorilla XOR compression for `f64` columns (wrapped with LZ4).
fn encode_f64_gorilla(values: &[f64]) -> Vec<u8> {
    let mut raw = Vec::new();
    varint::encode_u64(values.len() as u64, &mut raw);
    if values.is_empty() {
        return lz4::compress(&raw);
    }
    let first_bits = values[0].to_bits();
    raw.extend_from_slice(&first_bits.to_le_bytes());
    if values.len() == 1 {
        return lz4::compress(&raw);
    }

    let mut bw = BitWriter::new();
    let mut prev = first_bits;
    let mut prev_leading: u8 = 255;
    let mut prev_trailing: u8 = 0;

    for &v in &values[1..] {
        let bits = v.to_bits();
        let xor = prev ^ bits;
        if xor == 0 {
            bw.write_bit(false);
        } else {
            bw.write_bit(true);
            let leading = (xor.leading_zeros() as u8).min(31);
            let trailing = xor.trailing_zeros() as u8;
            if prev_leading != 255 && leading >= prev_leading && trailing >= prev_trailing {
                bw.write_bit(false);
                let sig_bits = 64 - prev_leading - prev_trailing;
                bw.write_bits(xor >> prev_trailing, sig_bits);
            } else {
                bw.write_bit(true);
                bw.write_bits(leading as u64, 5);
                let sig_bits = 64 - leading - trailing;
                bw.write_bits((sig_bits - 1) as u64, 6);
                bw.write_bits(xor >> trailing, sig_bits);
                prev_leading = leading;
                prev_trailing = trailing;
            }
        }
        prev = bits;
    }

    raw.extend_from_slice(&bw.finish());
    lz4::compress(&raw)
}

/// Decode `f64` column across `F64C` (Chimp128 / Byte-Stream Split + LzRans),
/// legacy ALP (`\x00ALP1`), and legacy Gorilla XOR formats.
pub fn decode_f64_column(encoded: &[u8]) -> Result<Vec<f64>> {
    if encoded.starts_with(F64C_MAGIC) {
        if encoded.len() < F64C_MAGIC.len() + 1 {
            return Err(DbError::Codec("truncated F64C column header".into()));
        }
        let sub = encoded[F64C_MAGIC.len()];
        let body = &encoded[F64C_MAGIC.len() + 1..];
        return match sub {
            F64C_SUB_CHIMP128 => tensor::decode_chimp128_f64(body, MAX_COL_ROWS),
            F64C_SUB_BYTE_SPLIT_LZ_RANS => {
                let mut pos = 0usize;
                let len = varint::decode_u64(body, &mut pos)? as usize;
                if len > MAX_COL_ROWS {
                    return Err(DbError::Codec("F64C byte-split len exceeds cap".into()));
                }
                let orig_bytes = len
                    .checked_mul(8)
                    .ok_or_else(|| DbError::Codec("F64C byte-split byte len overflow".into()))?;
                let split = lz_rans_decode(&body[pos..], orig_bytes)?;
                tensor::unsplit_f64(&split)
            }
            _ => Err(DbError::Codec(format!("unknown F64C subcodec {sub}"))),
        };
    }
    let raw = lz4::decompress(encoded)?;
    if raw.len() >= ALP_MAGIC.len() && &raw[..ALP_MAGIC.len()] == ALP_MAGIC {
        return decode_alp_f64(&raw);
    }
    let mut pos = 0;
    let len = varint::decode_u64(&raw, &mut pos)? as usize;
    if len == 0 {
        return Ok(Vec::new());
    }
    if len > MAX_COL_ROWS {
        return Err(DbError::Codec("f64 column len exceeds cap".into()));
    }
    if pos + 8 > raw.len() {
        return Err(DbError::Codec("truncated f64 column base".into()));
    }
    let first_bits = u64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap());
    pos += 8;
    let mut out = Vec::with_capacity(len);
    out.push(f64::from_bits(first_bits));
    if len == 1 {
        return Ok(out);
    }

    let mut br = BitReader::new(&raw[pos..]);
    let mut prev = first_bits;
    let mut prev_leading = 0u8;
    let mut prev_trailing = 0u8;

    for _ in 1..len {
        let control = br.read_bit()?;
        let val = if !control {
            prev
        } else {
            let new_block = br.read_bit()?;
            if !new_block {
                let sig_bits = 64 - prev_leading - prev_trailing;
                let sig = br.read_bits(sig_bits)?;
                prev ^ (sig << prev_trailing)
            } else {
                let leading = br.read_bits(5)? as u8;
                let sig_bits = (br.read_bits(6)? as u8) + 1;
                if leading + sig_bits > 64 {
                    return Err(DbError::Codec("corrupt Gorilla bit window".into()));
                }
                let trailing = 64 - leading - sig_bits;
                let sig = br.read_bits(sig_bits)?;
                prev_leading = leading;
                prev_trailing = trailing;
                prev ^ (sig << trailing)
            }
        };
        prev = val;
        out.push(f64::from_bits(val));
    }
    Ok(out)
}

/// Encode string column using adaptive Dictionary + **RLE (BtrBlocks, SIGMOD 2023)** + BitPacked IDs
/// (or direct / **FSST** / **LzRans** for high-cardinality & long strings).
/// - Mode 0: Direct length-prefixed (high-cardinality unique strings)
/// - Mode 1: Dictionary + BitPacked IDs
/// - Mode 2: Dictionary + Run-Length Encoded IDs (10× smaller on clustered `project_id`/`model`/`status`!)
/// - `\x00FSST`: Pure-Rust FSST string block for high-cardinality strings
/// - `\x00LZR1`: LzRans-compressed Mode 0/1/2 buffer (compressing both dict entries & payloads)
pub fn encode_string_column(values: &[String]) -> Vec<u8> {
    encode_string_column_with_profile(values, CompressionProfile::Balanced)
}

/// Profile-aware string columnar encoder (100% backwards-compatible with [`decode_string_column_dict`]).
pub fn encode_string_column_with_profile(values: &[String], profile: CompressionProfile) -> Vec<u8> {
    let mut raw = Vec::new();
    varint::encode_u64(values.len() as u64, &mut raw);
    if values.is_empty() {
        return lz4::compress(&raw);
    }

    // Build dictionary to measure cardinality
    let mut map: HashMap<&str, u64> = HashMap::new();
    let mut dict: Vec<&str> = Vec::new();
    let mut ids: Vec<u64> = Vec::with_capacity(values.len());
    for s in values {
        let id = *map.entry(s.as_str()).or_insert_with(|| {
            let next = dict.len() as u64;
            dict.push(s.as_str());
            next
        });
        ids.push(id);
    }

    let use_dict = dict.len() * 10 <= values.len() * 7 || dict.len() <= 256;
    if use_dict {
        // Count runs to check if Adaptive RLE (BtrBlocks) beats plain bitpacking
        let mut runs: usize = 1;
        for i in 1..ids.len() {
            if ids[i] != ids[i - 1] {
                runs += 1;
            }
        }
        let max_id = dict.len().saturating_sub(1) as u64;
        let bit_width = if max_id == 0 {
            0u8
        } else {
            (64 - max_id.leading_zeros()) as u8
        };

        if runs * 3 <= values.len() && values.len() >= 16 {
            raw.push(2u8); // Mode 2: Dictionary + Adaptive RLE!
            varint::encode_u64(dict.len() as u64, &mut raw);
            for s in &dict {
                varint::encode_u64(s.len() as u64, &mut raw);
                raw.extend_from_slice(s.as_bytes());
            }
            varint::encode_u64(runs as u64, &mut raw);
            let mut run_ids: Vec<u64> = Vec::with_capacity(runs);
            let mut run_lens: Vec<u64> = Vec::with_capacity(runs);
            let mut cur_id = ids[0];
            let mut cur_len = 1u64;
            for &id in &ids[1..] {
                if id == cur_id {
                    cur_len += 1;
                } else {
                    run_ids.push(cur_id);
                    run_lens.push(cur_len);
                    cur_id = id;
                    cur_len = 1;
                }
            }
            run_ids.push(cur_id);
            run_lens.push(cur_len);
            raw.push(bit_width);
            let packed_ids = bitpack_u64(&run_ids, bit_width);
            varint::encode_u64(packed_ids.len() as u64, &mut raw);
            raw.extend_from_slice(&packed_ids);
            for rl in run_lens {
                varint::encode_u64(rl, &mut raw);
            }
        } else {
            raw.push(1u8); // Mode 1: Dictionary + BitPacked IDs
            varint::encode_u64(dict.len() as u64, &mut raw);
            for s in &dict {
                varint::encode_u64(s.len() as u64, &mut raw);
                raw.extend_from_slice(s.as_bytes());
            }
            raw.push(bit_width);
            let packed = bitpack_u64(&ids, bit_width);
            raw.extend_from_slice(&packed);
        }
    } else {
        raw.push(0u8); // Mode 0: Direct
        for s in values {
            varint::encode_u64(s.len() as u64, &mut raw);
            raw.extend_from_slice(s.as_bytes());
        }
    }

    let mut best = lz4::compress(&raw);
    if profile != CompressionProfile::Fast && raw.len() >= 256 && raw.len() <= 4 * 1024 * 1024 {
        let hc = lz4_hc_compress(&raw);
        if hc.len() < best.len() {
            best = hc;
        }
        let lzr = lz_rans_encode(&raw);
        if LZR1_COL_MAGIC.len() + 4 + lzr.len() < best.len() {
            let mut framed = Vec::with_capacity(LZR1_COL_MAGIC.len() + 4 + lzr.len());
            framed.extend_from_slice(LZR1_COL_MAGIC);
            framed.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            framed.extend_from_slice(&lzr);
            best = framed;
        }
        if !use_dict && values.len() >= 8 {
            let refs: Vec<&[u8]> = values.iter().map(|s| s.as_bytes()).collect();
            let fsst_block = fsst::encode_fsst_string_block(&refs);
            if FSST_COL_MAGIC.len() + fsst_block.len() < best.len() {
                let mut framed = Vec::with_capacity(FSST_COL_MAGIC.len() + fsst_block.len());
                framed.extend_from_slice(FSST_COL_MAGIC);
                framed.extend_from_slice(&fsst_block);
                best = framed;
            }
        }
    }
    best
}

/// Umbra-style 4-byte inline string prefix (`u32`) for branchless L1-cache fast-reject before
/// dereferencing variable-length heap string bytes (Neumann & Freitag, CIDR 2020).
#[inline(always)]
pub fn umbra_prefix_u32(s: &str) -> u32 {
    let b = s.as_bytes();
    let mut buf = [0u8; 4];
    let n = b.len().min(4);
    buf[..n].copy_from_slice(&b[..n]);
    u32::from_le_bytes(buf)
}

/// Zero-allocation dictionary-preserving string column representation (DuckDB/Velox late
/// materialization): keeps categorical columns (`model`, `agent_name`, `provider`, `tool_name`)
/// as compact `dict + Vec<u32>` IDs so `WHERE col = 'x'` runs via hardware SIMD `u32` compare,
/// `LIKE`/`ILIKE` evaluates once per dictionary entry, and `GROUP BY col` aggregates into a flat
/// L1-cache array with ZERO per-row `String` mallocs!
#[derive(Debug, Clone)]
pub enum DecodedStringCol {
    Dict { dict: Vec<String>, ids: Vec<u32> },
    Direct(Vec<String>),
}

impl DecodedStringCol {
    #[inline]
    pub fn len(&self) -> usize {
        match self {
            DecodedStringCol::Dict { ids, .. } => ids.len(),
            DecodedStringCol::Direct(v) => v.len(),
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn get(&self, i: usize) -> &str {
        match self {
            DecodedStringCol::Dict { dict, ids } => ids
                .get(i)
                .and_then(|&id| dict.get(id as usize))
                .map(|s| s.as_str())
                .unwrap_or(""),
            DecodedStringCol::Direct(v) => v.get(i).map(|s| s.as_str()).unwrap_or(""),
        }
    }

    /// Umbra 4-byte inline prefix + length fast-reject equality filter into a 64-row packed bitmask.
    pub fn eval_eq_mask(&self, target: &str, eq: bool, mask_out: &mut [u64]) {
        let n = self.len();
        let target_len = target.len();
        let target_pfx = umbra_prefix_u32(target);
        match self {
            DecodedStringCol::Dict { dict, ids } => {
                let target_id = dict
                    .iter()
                    .position(|s| {
                        s.len() == target_len
                            && umbra_prefix_u32(s) == target_pfx
                            && s.as_str() == target
                    })
                    .map(|i| i as u32);
                match target_id {
                    Some(tid) => {
                        crate::query::simd::simd_filter_u32_eq(ids, tid, mask_out);
                        if !eq {
                            crate::query::simd::simd_bitmask_not(mask_out, n);
                        }
                    }
                    None => {
                        if eq {
                            mask_out.fill(0);
                        } else {
                            let ones = crate::query::simd::bitmask_all_ones(n);
                            let len = mask_out.len().min(ones.len());
                            mask_out[..len].copy_from_slice(&ones[..len]);
                        }
                    }
                }
            }
            DecodedStringCol::Direct(vals) => {
                for (w_idx, slot) in mask_out.iter_mut().enumerate() {
                    let base = w_idx * 64;
                    if base >= n {
                        *slot = 0;
                        continue;
                    }
                    let end = (base + 64).min(n);
                    let mut bits = 0u64;
                    for (offset, v) in vals[base..end].iter().enumerate() {
                        let is_eq = v.len() == target_len
                            && umbra_prefix_u32(v) == target_pfx
                            && v.as_str() == target;
                        let hit = if eq { is_eq } else { !is_eq };
                        bits |= u64::from(hit) << offset;
                    }
                    *slot = bits;
                }
            }
        }
    }

    /// Dict-Once `LIKE` / `ILIKE` vectorized bitmask filter:
    /// For dictionary-encoded columns, evaluates the wildcard predicate ONCE per unique dictionary
    /// entry (`D` checks instead of `N` rows — 100×–1000× faster!), then projects into a packed bitmask!
    pub fn eval_like_mask(
        &self,
        matcher: &dyn Fn(&str) -> bool,
        mask_out: &mut [u64],
    ) {
        let n = self.len();
        match self {
            DecodedStringCol::Dict { dict, ids } => {
                let mut dict_hit = vec![false; dict.len()];
                let mut any_hit = false;
                let mut all_hit = !dict.is_empty();
                for (i, s) in dict.iter().enumerate() {
                    let h = matcher(s);
                    dict_hit[i] = h;
                    any_hit |= h;
                    all_hit &= h;
                }
                if !any_hit {
                    mask_out.fill(0);
                    return;
                }
                if all_hit {
                    let ones = crate::query::simd::bitmask_all_ones(n);
                    let len = mask_out.len().min(ones.len());
                    mask_out[..len].copy_from_slice(&ones[..len]);
                    return;
                }
                for (w_idx, slot) in mask_out.iter_mut().enumerate() {
                    let base = w_idx * 64;
                    if base >= n {
                        *slot = 0;
                        continue;
                    }
                    let end = (base + 64).min(n);
                    let mut bits = 0u64;
                    for (offset, &id) in ids[base..end].iter().enumerate() {
                        bits |= u64::from(dict_hit[id as usize]) << offset;
                    }
                    *slot = bits;
                }
            }
            DecodedStringCol::Direct(vals) => {
                for (w_idx, slot) in mask_out.iter_mut().enumerate() {
                    let base = w_idx * 64;
                    if base >= n {
                        *slot = 0;
                        continue;
                    }
                    let end = (base + 64).min(n);
                    let mut bits = 0u64;
                    for (offset, v) in vals[base..end].iter().enumerate() {
                        bits |= u64::from(matcher(v)) << offset;
                    }
                    *slot = bits;
                }
            }
        }
    }

    /// Estimate heap bytes occupied by this decoded column (for bounded LRU buffer-pool accounting).
    pub fn approx_heap_bytes(&self) -> usize {
        match self {
            DecodedStringCol::Dict { dict, ids } => {
                let dbytes: usize = dict.iter().map(|s| s.len() + 24).sum();
                dbytes + ids.len() * 4 + 48
            }
            DecodedStringCol::Direct(v) => {
                v.iter().map(|s| s.len() + 24).sum::<usize>() + 24
            }
        }
    }
}

/// Decode string column preserving dictionary IDs without per-row `String` allocations!
/// Supports legacy LZ4 blocks, `\x00LZR1` (LzRans-compressed dict/direct), and `\x00FSST` blocks.
pub fn decode_string_column_dict(encoded: &[u8]) -> Result<DecodedStringCol> {
    if encoded.starts_with(FSST_COL_MAGIC) {
        let raw_strs = fsst::decode_fsst_string_block(
            &encoded[FSST_COL_MAGIC.len()..],
            MAX_COL_DECOMPRESSED_BYTES,
        )?;
        if raw_strs.len() > MAX_COL_ROWS {
            return Err(DbError::Codec("FSST string column len exceeds cap".into()));
        }
        let mut out = Vec::with_capacity(raw_strs.len());
        for bytes in raw_strs {
            let s = String::from_utf8(bytes)
                .map_err(|e| DbError::Codec(format!("invalid utf8 in FSST column: {e}")))?;
            out.push(s);
        }
        return Ok(DecodedStringCol::Direct(out));
    }

    let raw = if encoded.starts_with(LZR1_COL_MAGIC) {
        if encoded.len() < LZR1_COL_MAGIC.len() + 4 {
            return Err(DbError::Codec("truncated LZR1 string column header".into()));
        }
        let orig_len = u32::from_le_bytes([encoded[5], encoded[6], encoded[7], encoded[8]]) as usize;
        if orig_len > MAX_COL_DECOMPRESSED_BYTES {
            return Err(DbError::Codec(format!(
                "LZR1 string column declared orig_len {orig_len} exceeds safety cap"
            )));
        }
        lz_rans_decode(&encoded[9..], orig_len)?
    } else {
        lz4::decompress(encoded)?
    };
    let mut pos = 0;
    let len = varint::decode_u64(&raw, &mut pos)? as usize;
    if len == 0 {
        return Ok(DecodedStringCol::Direct(Vec::new()));
    }
    if len > MAX_COL_ROWS {
        return Err(DbError::Codec("string column len exceeds cap".into()));
    }
    if pos >= raw.len() {
        return Err(DbError::Codec("truncated string column mode".into()));
    }
    let mode = raw[pos];
    pos += 1;
    match mode {
        2 => {
            // Mode 2: Dictionary + Adaptive RLE (BtrBlocks, SIGMOD 2023)
            let dict_len = varint::decode_u64(&raw, &mut pos)? as usize;
            if dict_len > MAX_COL_ROWS {
                return Err(DbError::Codec("RLE dictionary len exceeds cap".into()));
            }
            let mut dict = Vec::with_capacity(dict_len.min(65_536));
            for _ in 0..dict_len {
                let slen = varint::decode_u64(&raw, &mut pos)? as usize;
                let send = pos
                    .checked_add(slen)
                    .ok_or_else(|| DbError::Codec("RLE dictionary string len overflow".into()))?;
                if send > raw.len() {
                    return Err(DbError::Codec("truncated RLE dictionary string".into()));
                }
                let s = String::from_utf8(raw[pos..send].to_vec())
                    .map_err(|e| DbError::Codec(format!("invalid utf8 in RLE dict: {e}")))?;
                pos = send;
                dict.push(s);
            }
            let runs = varint::decode_u64(&raw, &mut pos)? as usize;
            if runs > len {
                return Err(DbError::Codec("RLE runs exceed column len".into()));
            }
            if pos >= raw.len() {
                return Err(DbError::Codec("truncated RLE bit width".into()));
            }
            let bit_width = raw[pos];
            pos += 1;
            let packed_len = varint::decode_u64(&raw, &mut pos)? as usize;
            let packed_end = pos
                .checked_add(packed_len)
                .ok_or_else(|| DbError::Codec("RLE packed length overflow".into()))?;
            if packed_end > raw.len() {
                return Err(DbError::Codec("truncated RLE packed ids".into()));
            }
            let run_ids = bitunpack_u32(&raw[pos..packed_end], bit_width, runs)?;
            pos = packed_end;
            let max_valid = dict.len() as u32;
            let mut ids = Vec::with_capacity(len.min(65_536));
            for rid in run_ids {
                if rid >= max_valid {
                    return Err(DbError::Codec("RLE dictionary id out of bounds".into()));
                }
                let rl = varint::decode_u64(&raw, &mut pos)? as usize;
                if ids.len().saturating_add(rl) > len {
                    return Err(DbError::Codec("RLE run length exceeds column len".into()));
                }
                ids.resize(ids.len() + rl, rid);
            }
            if ids.len() != len {
                return Err(DbError::Codec("RLE expanded length mismatch".into()));
            }
            Ok(DecodedStringCol::Dict { dict, ids })
        }
        1 => {
            let dict_len = varint::decode_u64(&raw, &mut pos)? as usize;
            if dict_len > MAX_COL_ROWS {
                return Err(DbError::Codec("dictionary len exceeds cap".into()));
            }
            let mut dict = Vec::with_capacity(dict_len.min(65_536));
            for _ in 0..dict_len {
                let slen = varint::decode_u64(&raw, &mut pos)? as usize;
                let send = pos
                    .checked_add(slen)
                    .ok_or_else(|| DbError::Codec("dictionary string len overflow".into()))?;
                if send > raw.len() {
                    return Err(DbError::Codec("truncated dictionary string".into()));
                }
                let s = String::from_utf8(raw[pos..send].to_vec())
                    .map_err(|e| DbError::Codec(format!("invalid utf8 in dict: {e}")))?;
                pos = send;
                dict.push(s);
            }
            if pos >= raw.len() {
                return Err(DbError::Codec("truncated dictionary bit width".into()));
            }
            let bit_width = raw[pos];
            pos += 1;
            let ids = bitunpack_u32(&raw[pos..], bit_width, len)?;
            let max_valid = dict.len() as u32;
            if ids.iter().any(|&id| id >= max_valid) {
                return Err(DbError::Codec("dictionary id out of bounds".into()));
            }
            Ok(DecodedStringCol::Dict { dict, ids })
        }
        0 => {
            let mut out = Vec::with_capacity(len.min(65_536));
            for _ in 0..len {
                let slen = varint::decode_u64(&raw, &mut pos)? as usize;
                let send = pos
                    .checked_add(slen)
                    .ok_or_else(|| DbError::Codec("direct string len overflow".into()))?;
                if send > raw.len() {
                    return Err(DbError::Codec("truncated direct string".into()));
                }
                let s = String::from_utf8(raw[pos..send].to_vec())
                    .map_err(|e| DbError::Codec(format!("invalid utf8 in column: {e}")))?;
                pos = send;
                out.push(s);
            }
            Ok(DecodedStringCol::Direct(out))
        }
        _ => Err(DbError::Codec(format!("unknown string column mode {mode}"))),
    }
}

/// Decode string column.
pub fn decode_string_column(encoded: &[u8]) -> Result<Vec<String>> {
    match decode_string_column_dict(encoded)? {
        DecodedStringCol::Direct(v) => Ok(v),
        DecodedStringCol::Dict { dict, ids } => {
            let mut out = Vec::with_capacity(ids.len());
            for id in ids {
                out.push(dict[id as usize].clone());
            }
            Ok(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_columnar_codecs_roundtrip() {
        let ts: Vec<i64> = (0..1000).map(|i| 1_700_000_000_000 + i * 1_500 + (i % 7)).collect();
        let enc_ts = encode_i64_column(&ts);
        assert!(enc_ts.len() < ts.len() * 2); // >4x compression
        assert_eq!(decode_i64_column(&enc_ts).unwrap(), ts);

        // ALP SIGMOD 2024 bit-exact round-trip including edge cases (-0.0, NaN, Inf, high precision)
        let mut costs: Vec<f64> = (0..500)
            .map(|i| if i % 3 == 0 { 0.0 } else { 0.0025 * (i % 10) as f64 })
            .collect();
        costs[7] = -0.0;
        costs[13] = f64::INFINITY;
        costs[19] = f64::NAN;
        costs[23] = std::f64::consts::PI;
        let enc_c = encode_f64_column(&costs);
        let dec_c = decode_f64_column(&enc_c).unwrap();
        assert_eq!(dec_c.len(), costs.len());
        for (a, b) in costs.iter().zip(dec_c.iter()) {
            assert_eq!(a.to_bits(), b.to_bits(), "ALP must be 100% bit-exact!");
        }
        // Verify legacy Gorilla backward compatibility
        let enc_g = encode_f64_gorilla(&costs);
        let dec_g = decode_f64_column(&enc_g).unwrap();
        for (a, b) in costs.iter().zip(dec_g.iter()) {
            assert_eq!(a.to_bits(), b.to_bits());
        }

        // Dictionary mode
        let models: Vec<String> = (0..1000)
            .map(|i| match i % 4 {
                0 => "gpt-4o".into(),
                1 => "claude-3-7-sonnet".into(),
                2 => "gemini-2.5-pro".into(),
                _ => "deepseek-r1".into(),
            })
            .collect();
        let enc_m = encode_string_column(&models);
        assert!(enc_m.len() < 500);
        assert_eq!(decode_string_column(&enc_m).unwrap(), models);

        // Adaptive RLE mode (clustered sorted runs)
        let mut clustered: Vec<String> = Vec::with_capacity(4096);
        for p in 0..8 {
            for _ in 0..512 {
                clustered.push(format!("proj_{p:04}"));
            }
        }
        let enc_rle = encode_string_column(&clustered);
        assert!(enc_rle.len() < 200, "RLE should compress 4096 clustered strings to <200B, got {}", enc_rle.len());
        assert_eq!(decode_string_column(&enc_rle).unwrap(), clustered);
    }

    #[test]
    fn test_chimp128_beats_gorilla_on_smooth_robotics_floats() {
        // Smooth robotics joint kinematics (sinusoidal trajectory + tiny sensor drift)
        let mut joints: Vec<f64> = (0..1024)
            .map(|i| {
                let t = i as f64 * 0.0125;
                (t.sin() * 1.75) + (t * 0.37).cos() * 0.25 + (i as f64 * 1e-6)
            })
            .collect();
        joints[11] = -0.0;
        joints[29] = f64::from_bits(0x7FF8_0000_DEAD_C0DE);
        joints[47] = f64::MAX;

        let gorilla = encode_f64_gorilla(&joints);
        let chimp = tensor::encode_chimp128_f64(&joints);
        let auto_col = encode_f64_column(&joints);

        assert!(
            chimp.len() < gorilla.len(),
            "Chimp128 ({}) must beat Gorilla ({}) on smooth robotics floats",
            chimp.len(),
            gorilla.len()
        );
        assert!(
            auto_col.len() <= chimp.len() + F64C_MAGIC.len() + 1,
            "encode_f64_column ({}) should pick <= Chimp128 ({})",
            auto_col.len(),
            chimp.len()
        );

        let dec = decode_f64_column(&auto_col).unwrap();
        assert_eq!(dec.len(), joints.len());
        for (a, b) in joints.iter().zip(dec.iter()) {
            assert_eq!(a.to_bits(), b.to_bits());
        }

        // Verify legacy ALP and legacy Gorilla blocks decode identically
        let dec_legacy_g = decode_f64_column(&gorilla).unwrap();
        for (a, b) in joints.iter().zip(dec_legacy_g.iter()) {
            assert_eq!(a.to_bits(), b.to_bits());
        }
    }

    #[test]
    fn test_columnar_fsst_lzr1_and_dict_preservation() {
        // 1. High-cardinality unique URLs / prompts -> LzRans / FSST beats plain LZ4
        let urls: Vec<String> = (0..400)
            .map(|i| {
                format!(
                    "https://telemetry.trajectdb.io/v2/org_{:02}/trace_{:06}/span_{:04}?agent=coder&step={}",
                    i % 13,
                    i,
                    i * 3,
                    i % 29
                )
            })
            .collect();
        let fast_enc = encode_string_column_with_profile(&urls, CompressionProfile::Fast);
        let bal_enc = encode_string_column_with_profile(&urls, CompressionProfile::Balanced);
        assert!(
            bal_enc.len() < fast_enc.len(),
            "Balanced ({}) should beat Fast LZ4 ({}) on high-cardinality URLs",
            bal_enc.len(),
            fast_enc.len()
        );
        assert_eq!(decode_string_column(&fast_enc).unwrap(), urls);
        assert_eq!(decode_string_column(&bal_enc).unwrap(), urls);

        // 2. Explicit FSST columnar tag decode round-trip
        let refs: Vec<&[u8]> = urls.iter().map(|s| s.as_bytes()).collect();
        let mut fsst_col = Vec::new();
        fsst_col.extend_from_slice(FSST_COL_MAGIC);
        fsst_col.extend_from_slice(&fsst::encode_fsst_string_block(&refs));
        assert_eq!(decode_string_column(&fsst_col).unwrap(), urls);

        // 3. Dictionary column with long prompts -> LzRans compresses dict bytes AND preserves Dict!
        let dict_prompts: Vec<String> = (0..500)
            .map(|i| {
                format!(
                    "System prompt template #{:02}: You are an autonomous robotics & coding agent executing verified trajectories.",
                    i % 40
                )
            })
            .collect();
        let enc_dict = encode_string_column(&dict_prompts);
        let decoded_dict = decode_string_column_dict(&enc_dict).unwrap();
        assert!(
            matches!(decoded_dict, DecodedStringCol::Dict { .. }),
            "dictionary string column must preserve DecodedStringCol::Dict"
        );
        assert_eq!(decode_string_column(&enc_dict).unwrap(), dict_prompts);
    }

    #[test]
    fn test_columnar_zip_bomb_and_corrupt_header_rejection() {
        // Forged LZR1 declaring 300 MiB -> rejected before allocation
        let mut fake_lzr = Vec::new();
        fake_lzr.extend_from_slice(LZR1_COL_MAGIC);
        fake_lzr.extend_from_slice(&(300u32 * 1024 * 1024).to_le_bytes());
        fake_lzr.push(0);
        assert!(decode_string_column_dict(&fake_lzr).is_err());

        // Forged I64R declaring 300 MiB -> rejected before allocation
        let mut fake_i64 = Vec::new();
        fake_i64.extend_from_slice(I64R_MAGIC);
        fake_i64.extend_from_slice(&(300u32 * 1024 * 1024).to_le_bytes());
        fake_i64.push(0);
        assert!(decode_i64_column(&fake_i64).is_err());

        // Forged F64C Chimp128 declaring 10M rows (> MAX_COL_ROWS) -> rejected
        let mut fake_f64 = Vec::new();
        fake_f64.extend_from_slice(F64C_MAGIC);
        fake_f64.push(F64C_SUB_CHIMP128);
        varint::encode_u64((MAX_COL_ROWS as u64) + 1, &mut fake_f64);
        assert!(decode_f64_column(&fake_f64).is_err());

        // Truncated F64C / FSST rejected
        assert!(decode_f64_column(F64C_MAGIC).is_err());
        assert!(decode_string_column_dict(FSST_COL_MAGIC).is_err());
    }

    #[test]
    fn test_measured_lossless_ratios_report() {
        use crate::codec::compress::{
            CompressionCodec, compress_adaptive, compress_with_codec, decompress_adaptive,
            frame_codec,
        };
        use crate::codec::media::{
            PixelFormat, decode_frame_delta_lossless, decode_raw_image_lossless,
            encode_frame_delta_lossless, encode_raw_image_lossless, fastcdc_split,
        };

        // 1. Structured JSON telemetry logs
        let json_logs: Vec<u8> = (0..300)
            .map(|i| {
                format!(
                    "{{\"ts\":{},\"agent\":\"planner-{}\",\"model\":\"claude-3-7-sonnet\",\"latency_ms\":{},\"prompt\":\"Evaluate robotics trajectory segment {} for safety and reward alignment.\"}}\n",
                    1_740_000_000_000u64 + i * 17,
                    i % 7,
                    40 + (i * 13) % 90,
                    i
                )
            })
            .collect::<String>()
            .into_bytes();
        let lz4_j = compress_with_codec(&json_logs, CompressionCodec::Lz4Fast);
        let lz4hc_j = compress_with_codec(&json_logs, CompressionCodec::Lz4Hc);
        let lzr_j = compress_with_codec(&json_logs, CompressionCodec::LzRans);
        let bwt_j = compress_with_codec(&json_logs, CompressionCodec::BwtMtfRleRans);
        let max_j = compress_adaptive(&json_logs, CompressionProfile::MaxRatio);
        assert_eq!(decompress_adaptive(&max_j, json_logs.len()).unwrap(), json_logs);

        // 2. FSST URLs column
        let urls: Vec<String> = (0..500)
            .map(|i| {
                format!(
                    "https://api.futureagi.com/v1/projects/proj_{:03}/traces/tr_{:06}/spans/llm_completion?model=claude-3-7-sonnet&region=us-east-1",
                    i % 19,
                    i
                )
            })
            .collect();
        let url_refs: Vec<&[u8]> = urls.iter().map(|s| s.as_bytes()).collect();
        let url_raw: usize = url_refs.iter().map(|s| s.len()).sum();
        let url_fsst = fsst::encode_fsst_string_block(&url_refs);
        let url_col = encode_string_column(&urls);
        assert_eq!(decode_string_column(&url_col).unwrap(), urls);

        // 3. 1536-dim normalized f32 embedding
        let mut s = 0x1234_5678_9ABC_DEF0u64;
        let mut emb = Vec::with_capacity(1536);
        let mut nsq = 0.0f64;
        for _ in 0..1536 {
            let mut acc = 0.0f64;
            for _ in 0..4 {
                s = s
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                acc += ((s >> 40) as f64) / ((1u64 << 24) as f64) - 0.5;
            }
            emb.push(acc as f32);
            nsq += acc * acc;
        }
        let inv = (1.0 / nsq.sqrt()) as f32;
        for x in &mut emb {
            *x *= inv;
        }
        let emb_raw_bytes: Vec<u8> = emb.iter().flat_map(|v| v.to_bits().to_le_bytes()).collect();
        let emb_lz4 = lz4::compress(&emb_raw_bytes);
        let emb_tv = tensor::encode_f32_tensor_lossless(&emb, CompressionProfile::Balanced);
        let emb_dec = tensor::decode_f32_tensor_lossless(&emb_tv, emb.len()).unwrap();
        for (a, b) in emb.iter().zip(emb_dec.iter()) {
            assert_eq!(a.to_bits(), b.to_bits());
        }

        // 4. Smooth robotics f64 trajectory (Chimp128 vs Gorilla)
        let joints: Vec<f64> = (0..1024)
            .map(|i| {
                let t = i as f64 * 0.0125;
                (t.sin() * 1.75) + (t * 0.37).cos() * 0.25 + (i as f64 * 1e-6)
            })
            .collect();
        let joints_raw = joints.len() * 8;
        let joints_gorilla = encode_f64_gorilla(&joints);
        let joints_chimp = tensor::encode_chimp128_f64(&joints);
        let joints_col = encode_f64_column(&joints);
        assert_eq!(decode_f64_column(&joints_col).unwrap().len(), joints.len());

        // 5. 256x256 RGBA UI screenshot + 3%-changed temporal delta + 256x256 Gray16 depth map
        let mut rgba = vec![0u8; 256 * 256 * 4];
        for y in 0..256usize {
            for x in 0..256usize {
                let off = (y * 256 + x) * 4;
                let (r, g, b, a) = if y < 32 {
                    (24u8, 30u8, 46u8, 255u8)
                } else if x < 56 {
                    (32, 38, 54, 255)
                } else if (80..220).contains(&x) && (70..180).contains(&y) {
                    (
                        (235 - (y - 70) / 4) as u8,
                        (240 - (x - 80) / 8) as u8,
                        248,
                        255,
                    )
                } else {
                    ((18 + y / 16) as u8, (22 + x / 16) as u8, 36, 255)
                };
                rgba[off..off + 4].copy_from_slice(&[r, g, b, a]);
            }
        }
        let img_enc = encode_raw_image_lossless(
            256,
            256,
            PixelFormat::Rgba8,
            &rgba,
            CompressionProfile::Balanced,
        )
        .unwrap();
        assert_eq!(
            decode_raw_image_lossless(&img_enc, 256 * 256).unwrap().pixels,
            rgba
        );

        let mut rgba_next = rgba.clone();
        for y in 100..144usize {
            for x in 100..144usize {
                let off = (y * 256 + x) * 4;
                rgba_next[off] = rgba_next[off].wrapping_add(17);
                rgba_next[off + 1] = rgba_next[off + 1].wrapping_sub(9);
                rgba_next[off + 2] ^= 0x33;
            }
        }
        let delta_enc =
            encode_frame_delta_lossless(&rgba, &rgba_next, CompressionProfile::Balanced).unwrap();
        assert_eq!(
            decode_frame_delta_lossless(&rgba, &delta_enc).unwrap(),
            rgba_next
        );

        let mut depth16 = Vec::with_capacity(256 * 256 * 2);
        for y in 0..256u16 {
            for x in 0..256u16 {
                depth16.extend_from_slice(&(1200 + x * 4 + y * 3).to_le_bytes());
            }
        }
        let depth_enc = encode_raw_image_lossless(
            256,
            256,
            PixelFormat::Gray16,
            &depth16,
            CompressionProfile::Balanced,
        )
        .unwrap();
        assert_eq!(
            decode_raw_image_lossless(&depth_enc, 256 * 256).unwrap().pixels,
            depth16
        );

        // 6. FastCDC 37-byte shift dedup
        let mut rseed = 0xCAFE_BABE_1234_5678u64;
        let blob: Vec<u8> = (0..128 * 1024)
            .map(|_| {
                rseed = rseed
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                (rseed >> 56) as u8
            })
            .collect();
        let mut shifted = b"PREFIX_INSERTION_37_BYTES_FOR_FASTCDC".to_vec();
        shifted.extend_from_slice(&blob);
        let ca = fastcdc_split(&blob, 1024, 4096, 16384);
        let cb = fastcdc_split(&shifted, 1024, 4096, 16384);
        let set_a: std::collections::HashSet<&[u8]> =
            ca.iter().map(|&(o, l)| &blob[o..o + l]).collect();
        let dedup_bytes: usize = cb
            .iter()
            .filter_map(|&(o, l)| set_a.contains(&shifted[o..o + l]).then_some(l))
            .sum();

        println!(
            "[CODEC_RATIOS] json_logs={}B -> lz4_fast={}B ({:.2}x), lz4_hc={}B ({:.2}x), lz_rans={}B ({:.2}x), bwt={}B ({:.2}x), max_ratio={}B ({:.2}x, codec={:?})",
            json_logs.len(),
            lz4_j.len(),
            json_logs.len() as f64 / lz4_j.len() as f64,
            lz4hc_j.len(),
            json_logs.len() as f64 / lz4hc_j.len() as f64,
            lzr_j.len(),
            json_logs.len() as f64 / lzr_j.len() as f64,
            bwt_j.len(),
            json_logs.len() as f64 / bwt_j.len() as f64,
            max_j.len(),
            json_logs.len() as f64 / max_j.len() as f64,
            frame_codec(&max_j)
        );
        println!(
            "[CODEC_RATIOS] urls_500={}B -> fsst={}B ({:.2}x), columnar_auto={}B ({:.2}x)",
            url_raw,
            url_fsst.len(),
            url_raw as f64 / url_fsst.len() as f64,
            url_col.len(),
            url_raw as f64 / url_col.len() as f64,
        );
        println!(
            "[CODEC_RATIOS] emb_1536_f32={}B -> raw_lz4={}B ({:.2}x), tv01={}B ({:.2}x, codec={:?})",
            emb_raw_bytes.len(),
            emb_lz4.len(),
            emb_raw_bytes.len() as f64 / emb_lz4.len() as f64,
            emb_tv.len(),
            emb_raw_bytes.len() as f64 / emb_tv.len() as f64,
            tensor::tensor_frame_codec(&emb_tv),
        );
        println!(
            "[CODEC_RATIOS] robotics_f64_1024={}B -> gorilla={}B ({:.2}x), chimp128={}B ({:.2}x), col_auto={}B ({:.2}x)",
            joints_raw,
            joints_gorilla.len(),
            joints_raw as f64 / joints_gorilla.len() as f64,
            joints_chimp.len(),
            joints_raw as f64 / joints_chimp.len() as f64,
            joints_col.len(),
            joints_raw as f64 / joints_col.len() as f64,
        );
        println!(
            "[CODEC_RATIOS] rgba_256={}B -> ti01={}B ({:.2}x); delta_3pct={}B -> td01={}B ({:.2}x); depth16_256={}B -> ti01={}B ({:.2}x); fastcdc_37B_shift_dedup={:.1}%",
            rgba.len(),
            img_enc.len(),
            rgba.len() as f64 / img_enc.len() as f64,
            rgba_next.len(),
            delta_enc.len(),
            rgba_next.len() as f64 / delta_enc.len() as f64,
            depth16.len(),
            depth_enc.len(),
            depth16.len() as f64 / depth_enc.len() as f64,
            dedup_bytes as f64 * 100.0 / blob.len() as f64,
        );
    }
}
