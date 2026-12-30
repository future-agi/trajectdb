//! Columnar compression codecs (SIGMOD / VLDB state-of-the-art):
//! - Delta + ZigZag + BitPacking + LZ4 for integer columns (timestamps, tokens, durations)
//! - **ALP (Adaptive Lossless Floating-Point, SIGMOD 2024 — CWI/DuckDB)** with bit-exact exception
//!   patching & automatic Gorilla XOR fallback for `f64` columns (costs, latencies, eval scores)
//! - Adaptive Dictionary + **RLE (BtrBlocks, SIGMOD 2023)** + BitPacked IDs + LZ4 for string columns,
//!   with **Umbra 4-byte inline prefix fast-reject** and Dict-Once `LIKE`/`ILIKE` bitmask evaluation.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crate::codec::bp128::{self, BP128_BLOCK, Bp128Col};
use crate::codec::compress::{
    CompressionProfile, lz4_hc_compress, lz_rans_decode, lz_rans_encode, zstd_decompress_bounded,
    zstd_decompress_bounded_with_dict,
};
use crate::codec::fsst;
use crate::codec::lz4;
use crate::codec::tensor;
use crate::codec::varint::{
    self, bitpack_u64, bitunpack_u32, bitunpack_u64, bitunpack_u64_one, bitunpack_u64_partial,
    bitunpack_u64_tile256, zigzag_decode, zigzag_encode,
};
use crate::crypto::crc32c::crc32c;
use crate::error::{DbError, Result};

/// Exact IEEE-754 `f64` powers of 10 (`10^0 ..= 10^18`, every entry exactly representable in 53-bit significand).
pub const ALP_POW10_F64: [f64; 19] = [
    1e0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9, 1e10, 1e11, 1e12, 1e13, 1e14, 1e15, 1e16,
    1e17, 1e18,
];
/// Exact signed integer powers of 10 (`10^0 ..= 10^18`, all fit in `i64`).
pub const ALP_POW10_I64: [i64; 19] = [
    1,
    10,
    100,
    1_000,
    10_000,
    100_000,
    1_000_000,
    10_000_000,
    100_000_000,
    1_000_000_000,
    10_000_000_000,
    100_000_000_000,
    1_000_000_000_000,
    10_000_000_000_000,
    100_000_000_000_000,
    1_000_000_000_000_000,
    10_000_000_000_000_000,
    100_000_000_000_000_000,
    1_000_000_000_000_000_000,
];
const ALP_POW10: [f64; 19] = ALP_POW10_F64;
const ALP_MAX_INT: f64 = 4_503_599_627_370_495.0; // 2^52 - 1 (exact in f64)
const ALP_MAGIC: &[u8; 5] = b"\x00ALP1";
const F64C_MAGIC: &[u8; 5] = b"\x00F64C";
const I64R_MAGIC: &[u8; 5] = b"\x00I64R";
const U64R_MAGIC: &[u8; 5] = b"\x00U64R";
const FSST_COL_MAGIC: &[u8; 5] = b"\x00FSST";
const LZR1_COL_MAGIC: &[u8; 5] = b"\x00LZR1";
/// v1.11.0 SIMD `BP128` / `Delta-BP128` integer column framing magic.
pub const BP128_COL_MAGIC: &[u8; 5] = b"\x00BP12";
/// v1.11.0 Trained Zstd Dictionary tiled string block framing magic (`ZDF3`).
pub const ZDF3_COL_MAGIC: &[u8; 5] = b"\x00ZDF3";
/// v1.11.0 Frequency-sorted Dictionary + `BP128` IDs string column framing magic.
pub const FDBP_COL_MAGIC: &[u8; 5] = b"\x00FDBP";
/// Default tile granularity (rows per tile) for `ZDF3` trained Zstd dictionary string blocks.
/// 64 rows/tile keeps per-tile random access fast (~4–12 KiB/tile) while letting the shared
/// 16–32 KiB trained Zstd dictionary shrink repetitive prefixes/templates/schemas 15–40% further
/// than plain per-tile Zstd or LZ4!
pub const ZDF3_DEFAULT_TILE_ROWS: usize = 64;
/// Maximum raw trained Zstd dictionary size accepted inside a `ZDF3` string column block.
const MAX_ZDF3_DICT_BYTES: usize = 128 * 1024;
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

    // Pillar 3 (v1.2.0): Adaptive RLE (`\x00U64R`) when runs * 3 <= len (sorted/stepped/constant
    // columns like `step_index`, `cache_read_tokens`, clustered timestamps) — enables O(runs)
    // compressed-domain filtering & `COUNT`/`SUM`/`MIN`/`MAX` without expanding `Vec<u64>`!
    if values.len() >= 16 {
        let mut num_runs = 1usize;
        for i in 1..values.len() {
            if values[i] != values[i - 1] {
                num_runs += 1;
            }
        }
        if num_runs * 3 <= values.len() {
            let mut rle_raw = Vec::with_capacity(16 + num_runs * 4);
            varint::encode_u64(values.len() as u64, &mut rle_raw);
            varint::encode_u64(num_runs as u64, &mut rle_raw);
            let mut run_vals: Vec<i64> = Vec::with_capacity(num_runs);
            let mut run_lens: Vec<u64> = Vec::with_capacity(num_runs);
            let mut cur = values[0];
            let mut rl = 1u64;
            for &v in &values[1..] {
                if v == cur {
                    rl += 1;
                } else {
                    run_vals.push(cur);
                    run_lens.push(rl);
                    cur = v;
                    rl = 1;
                }
            }
            run_vals.push(cur);
            run_lens.push(rl);
            rle_raw.extend_from_slice(&run_vals[0].to_le_bytes());
            if run_vals.len() > 1 {
                let mut r_zz = Vec::with_capacity(run_vals.len() - 1);
                let mut r_max_zz = 0u64;
                for i in 1..run_vals.len() {
                    let zz = zigzag_encode(run_vals[i].wrapping_sub(run_vals[i - 1]));
                    if zz > r_max_zz {
                        r_max_zz = zz;
                    }
                    r_zz.push(zz);
                }
                let r_bw = if r_max_zz == 0 {
                    0u8
                } else {
                    (64 - r_max_zz.leading_zeros()) as u8
                };
                rle_raw.push(r_bw);
                let r_packed = bitpack_u64(&r_zz, r_bw);
                varint::encode_u64(r_packed.len() as u64, &mut rle_raw);
                rle_raw.extend_from_slice(&r_packed);
            }
            for len_i in run_lens {
                varint::encode_u64(len_i, &mut rle_raw);
            }
            let rle_lz4 = lz4::compress(&rle_raw);
            if U64R_MAGIC.len() + rle_lz4.len() <= best.len() {
                let mut framed = Vec::with_capacity(U64R_MAGIC.len() + rle_lz4.len());
                framed.extend_from_slice(U64R_MAGIC);
                framed.extend_from_slice(&rle_lz4);
                best = framed;
            }
        }
    }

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

    // v1.11.0: Evaluate SIMD `FOR-BP128` and `Delta-BP128` (zero-LZ4 direct SIMD decode +
    // per-block zone-maps!). Keep `U64R` (RLE) whenever it already won & is <= BP128 size so
    // clustered/constant columns preserve O(runs) RLE execution.
    if values.len() >= 32 && values.len() <= MAX_COL_ROWS && !best.starts_with(U64R_MAGIC) {
        let bp_for = bp128::encode_bp128_i64(values);
        let bp_delta = bp128::encode_delta_bp128_i64(values);
        let bp_best = if bp_delta.len() <= bp_for.len() {
            bp_delta
        } else {
            bp_for
        };
        let bp_total = BP128_COL_MAGIC.len() + bp_best.len();
        // Select BP128 whenever it strictly shrinks size, OR in `Balanced` profile when `best` is
        // slow scalar `I64R` (~30 MiB/s) and SIMD `BP128` (5–15 GiB/s + direct zone-map exec!) is
        // within 10%, OR in `Fast` profile when within 5% of LZ4 size.
        let prefer_bp128 = bp_total < best.len()
            || (profile == CompressionProfile::Balanced
                && best.starts_with(I64R_MAGIC)
                && bp_total * 10 <= best.len() * 11)
            || (profile == CompressionProfile::Fast && bp_total * 20 <= best.len() * 21);
        if prefer_bp128 {
            let mut framed = Vec::with_capacity(bp_total);
            framed.extend_from_slice(BP128_COL_MAGIC);
            framed.extend_from_slice(&bp_best);
            best = framed;
        }
    }
    best
}

/// Returns `true` if `encoded` is a v1.11.0 `BP128` / `Delta-BP128` framed integer column.
#[inline]
pub fn is_bp128_int_column(encoded: &[u8]) -> bool {
    encoded.starts_with(BP128_COL_MAGIC)
}

/// Explicitly encode a `u64` column using `FOR-BP128` framed with [`BP128_COL_MAGIC`].
pub fn encode_u64_column_bp128(values: &[u64]) -> Vec<u8> {
    let inner = bp128::encode_bp128_u64(values);
    let mut framed = Vec::with_capacity(BP128_COL_MAGIC.len() + inner.len());
    framed.extend_from_slice(BP128_COL_MAGIC);
    framed.extend_from_slice(&inner);
    framed
}

/// Explicitly encode a `u64` column using `Delta-BP128` framed with [`BP128_COL_MAGIC`].
pub fn encode_u64_column_delta_bp128(values: &[u64]) -> Vec<u8> {
    let inner = bp128::encode_delta_bp128_u64(values);
    let mut framed = Vec::with_capacity(BP128_COL_MAGIC.len() + inner.len());
    framed.extend_from_slice(BP128_COL_MAGIC);
    framed.extend_from_slice(&inner);
    framed
}

/// Parse a `BP128`-framed integer column directly into [`Bp128Col`] without allocating a dense
/// `Vec<u64>`, returning `Ok(None)` for legacy LZ4/I64R/U64R blocks.
pub fn decode_u64_column_bp128(encoded: &[u8]) -> Result<Option<Bp128Col>> {
    if !encoded.starts_with(BP128_COL_MAGIC) {
        return Ok(None);
    }
    let col = Bp128Col::from_bytes(&encoded[BP128_COL_MAGIC.len()..])?;
    if col.len() > MAX_COL_ROWS {
        return Err(DbError::Codec("BP128 column len exceeds MAX_COL_ROWS".into()));
    }
    Ok(Some(col))
}

/// Set all bits `[start..end)` inside a 64-row packed bitmask in O((end - start) / 64) word ops.
#[inline]
pub fn set_bitmask_range(mask_out: &mut [u64], start: usize, end: usize) {
    let end = end.min(mask_out.len().saturating_mul(64));
    if start >= end || mask_out.is_empty() {
        return;
    }
    let w_start = start >> 6;
    let w_end = (end - 1) >> 6;
    let b_start = start & 63;
    let b_end = end & 63; // 0 means full word through bit 63
    if w_start == w_end {
        let hi_mask = if b_end == 0 {
            u64::MAX
        } else {
            (1u64 << b_end) - 1
        };
        let lo_mask = u64::MAX << b_start;
        mask_out[w_start] |= lo_mask & hi_mask;
        return;
    }
    mask_out[w_start] |= u64::MAX << b_start;
    for slot in &mut mask_out[w_start + 1..w_end] {
        *slot = u64::MAX;
    }
    let last_mask = if b_end == 0 {
        u64::MAX
    } else {
        (1u64 << b_end) - 1
    };
    mask_out[w_end] |= last_mask;
}

/// Count set bits in `[start..end)` inside a 64-row packed bitmask in O((end - start) / 64) `popcnt` ops.
#[inline]
pub fn popcnt_bitmask_range(mask: &[u64], start: usize, end: usize) -> u64 {
    let end = end.min(mask.len().saturating_mul(64));
    if start >= end || mask.is_empty() {
        return 0;
    }
    let w_start = start >> 6;
    let w_end = (end - 1) >> 6;
    let b_start = start & 63;
    let b_end = end & 63;
    if w_start == w_end {
        let hi_mask = if b_end == 0 {
            u64::MAX
        } else {
            (1u64 << b_end) - 1
        };
        let lo_mask = u64::MAX << b_start;
        return (mask[w_start] & lo_mask & hi_mask).count_ones() as u64;
    }
    let mut cnt = (mask[w_start] & (u64::MAX << b_start)).count_ones() as u64;
    for &w in &mask[w_start + 1..w_end] {
        cnt += w.count_ones() as u64;
    }
    let last_mask = if b_end == 0 {
        u64::MAX
    } else {
        (1u64 << b_end) - 1
    };
    cnt += (mask[w_end] & last_mask).count_ones() as u64;
    cnt
}

/// Compressed-domain RLE-preserving `u64` column representation (Pillar 3, v1.2.0):
/// keeps RLE-encoded and constant (`bit_width == 0`) columns as compact `(vals, run_ends)` arrays
/// so `WHERE` filters and `COUNT`/`SUM`/`MIN`/`MAX` operate in O(runs) instead of O(rows)!
#[derive(Debug, Clone)]
pub enum DecodedU64Col {
    Rle {
        vals: Vec<u64>,
        run_ends: Vec<u32>,
        len: usize,
    },
    Bp128(Bp128Col),
    Dense(Vec<u64>),
}

impl DecodedU64Col {
    #[inline]
    pub fn len(&self) -> usize {
        match self {
            DecodedU64Col::Rle { len, .. } => *len,
            DecodedU64Col::Bp128(c) => c.len(),
            DecodedU64Col::Dense(v) => v.len(),
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn is_rle(&self) -> bool {
        matches!(self, DecodedU64Col::Rle { .. })
    }

    #[inline]
    pub fn is_bp128(&self) -> bool {
        matches!(self, DecodedU64Col::Bp128(_))
    }

    #[inline]
    pub fn get(&self, i: usize) -> u64 {
        match self {
            DecodedU64Col::Rle { vals, run_ends, .. } => {
                if vals.len() == 1 {
                    return vals[0];
                }
                let idx = run_ends.partition_point(|&e| (e as usize) <= i);
                vals.get(idx).copied().unwrap_or(0)
            }
            DecodedU64Col::Bp128(c) => c.get_u64(i).unwrap_or(0),
            DecodedU64Col::Dense(v) => v.get(i).copied().unwrap_or(0),
        }
    }

    /// Direct RLE / BP128 / hardware SIMD comparison filter into a 64-row packed bitmask!
    pub fn eval_cmp_mask(
        &self,
        op: crate::query::simd::SimdCmpOp,
        target: u64,
        mask_out: &mut [u64],
    ) {
        use crate::query::simd::SimdCmpOp;
        match self {
            DecodedU64Col::Dense(v) => {
                crate::query::simd::simd_filter_u64(v, op, target, mask_out);
            }
            DecodedU64Col::Bp128(c) => {
                c.eval_cmp_mask(op, target, mask_out);
            }
            DecodedU64Col::Rle { vals, run_ends, .. } => {
                mask_out.fill(0);
                let mut start = 0usize;
                for (&val, &end_u32) in vals.iter().zip(run_ends.iter()) {
                    let end = end_u32 as usize;
                    let hit = match op {
                        SimdCmpOp::Eq => val == target,
                        SimdCmpOp::Neq => val != target,
                        SimdCmpOp::Lt => val < target,
                        SimdCmpOp::Le => val <= target,
                        SimdCmpOp::Gt => val > target,
                        SimdCmpOp::Ge => val >= target,
                    };
                    if hit {
                        set_bitmask_range(mask_out, start, end);
                    }
                    start = end;
                }
            }
        }
    }

    /// Direct RLE / BP128 / hardware SIMD range `BETWEEN [lo, hi]` filter into a 64-row packed bitmask!
    pub fn eval_between_mask(&self, lo: u64, hi: u64, mask_out: &mut [u64]) {
        use crate::codec::simd_arch::{
            SimdCmpOp, simd_bitmask_and_hw, simd_filter_u64_hw,
        };
        match self {
            DecodedU64Col::Dense(v) => {
                let words = crate::query::simd::bitmask_words(v.len()).min(mask_out.len());
                mask_out[words..].fill(0);
                if words == 0 {
                    return;
                }
                if lo > hi {
                    mask_out[..words].fill(0);
                    return;
                }
                simd_filter_u64_hw(v, SimdCmpOp::Ge, lo, &mut mask_out[..words]);
                let mut hi_blk = [0u64; 16];
                let mut w_off = 0usize;
                while w_off < words {
                    let w_cnt = (words - w_off).min(hi_blk.len());
                    let row_start = w_off * 64;
                    let row_end = ((w_off + w_cnt) * 64).min(v.len());
                    simd_filter_u64_hw(
                        &v[row_start..row_end],
                        SimdCmpOp::Le,
                        hi,
                        &mut hi_blk[..w_cnt],
                    );
                    simd_bitmask_and_hw(&mut mask_out[w_off..w_off + w_cnt], &hi_blk[..w_cnt]);
                    w_off += w_cnt;
                }
            }
            DecodedU64Col::Bp128(c) => {
                c.eval_between_mask(lo, hi, mask_out);
            }
            DecodedU64Col::Rle { vals, run_ends, .. } => {
                mask_out.fill(0);
                let mut start = 0usize;
                for (&val, &end_u32) in vals.iter().zip(run_ends.iter()) {
                    let end = end_u32 as usize;
                    if val >= lo && val <= hi {
                        set_bitmask_range(mask_out, start, end);
                    }
                    start = end;
                }
            }
        }
    }

    /// Direct RLE / BP128 / SIMD unmasked `SUM` (`O(runs)` multiply-accumulate on RLE!).
    ///
    /// The sum is exact: a column of large values passes `u64::MAX` after a few rows.
    pub fn sum_unmasked(&self) -> u128 {
        match self {
            DecodedU64Col::Dense(v) => crate::query::simd::simd_sum_u64(v),
            DecodedU64Col::Bp128(c) => c.agg_masked(None).1,
            DecodedU64Col::Rle { vals, run_ends, .. } => {
                let mut total = 0u128;
                let mut start = 0usize;
                for (&val, &end_u32) in vals.iter().zip(run_ends.iter()) {
                    let end = end_u32 as usize;
                    let rlen = (end - start) as u64;
                    total += u128::from(val) * u128::from(rlen);
                    start = end;
                }
                total
            }
        }
    }

    /// Direct RLE / BP128 / SIMD unmasked `(sum, min, max, count)` in `O(runs)`!
    pub fn agg_unmasked(&self) -> (u128, u64, u64, u64) {
        match self {
            DecodedU64Col::Dense(v) => {
                if v.is_empty() {
                    return (0, u64::MAX, 0, 0);
                }
                let mut sum = 0u128;
                let mut mn = u64::MAX;
                let mut mx = 0u64;
                for &x in v {
                    sum += u128::from(x);
                    if x < mn {
                        mn = x;
                    }
                    if x > mx {
                        mx = x;
                    }
                }
                (sum, mn, mx, v.len() as u64)
            }
            DecodedU64Col::Bp128(c) => {
                let (cnt, sum, mn, mx) = c.agg_masked(None);
                (sum, mn, mx, cnt)
            }
            DecodedU64Col::Rle { vals, run_ends, len } => {
                if *len == 0 {
                    return (0, u64::MAX, 0, 0);
                }
                let mut sum = 0u128;
                let mut mn = u64::MAX;
                let mut mx = 0u64;
                let mut start = 0usize;
                for (&val, &end_u32) in vals.iter().zip(run_ends.iter()) {
                    let end = end_u32 as usize;
                    let rlen = (end - start) as u64;
                    if rlen > 0 {
                        sum += u128::from(val) * u128::from(rlen);
                        if val < mn {
                            mn = val;
                        }
                        if val > mx {
                            mx = val;
                        }
                    }
                    start = end;
                }
                (sum, mn, mx, *len as u64)
            }
        }
    }

    /// Direct RLE / BP128 / SIMD masked `(sum, min, max, count)` — evaluates `popcnt_bitmask_range` ONCE
    /// per run on RLE columns instead of touching individual rows!
    pub fn agg_masked(&self, mask: &[u64]) -> (u128, u64, u64, u64) {
        match self {
            DecodedU64Col::Dense(v) => crate::query::simd::simd_agg_u64_masked(v, mask),
            DecodedU64Col::Bp128(c) => {
                let (cnt, sum, mn, mx) = c.agg_masked(Some(mask));
                (sum, mn, mx, cnt)
            }
            DecodedU64Col::Rle { vals, run_ends, .. } => {
                let mut sum = 0u128;
                let mut mn = u64::MAX;
                let mut mx = 0u64;
                let mut cnt = 0u64;
                let mut start = 0usize;
                for (&val, &end_u32) in vals.iter().zip(run_ends.iter()) {
                    let end = end_u32 as usize;
                    let hits = popcnt_bitmask_range(mask, start, end);
                    if hits > 0 {
                        sum += u128::from(val) * u128::from(hits);
                        if val < mn {
                            mn = val;
                        }
                        if val > mx {
                            mx = val;
                        }
                        cnt += hits;
                    }
                    start = end;
                }
                (sum, mn, mx, cnt)
            }
        }
    }

    /// Expand to dense `Vec<u64>` when a caller needs a flat slice (e.g. legacy callers).
    pub fn to_dense(&self) -> Vec<u64> {
        match self {
            DecodedU64Col::Dense(v) => v.clone(),
            DecodedU64Col::Bp128(c) => c.to_dense_u64(),
            DecodedU64Col::Rle { vals, run_ends, len } => {
                let mut out = Vec::with_capacity(*len);
                let mut start = 0usize;
                for (&val, &end_u32) in vals.iter().zip(run_ends.iter()) {
                    let end = end_u32 as usize;
                    out.resize(end, val);
                    start = end;
                }
                let _ = start;
                out
            }
        }
    }

    pub fn approx_heap_bytes(&self) -> usize {
        match self {
            DecodedU64Col::Dense(v) => v.len() * 8 + 24,
            DecodedU64Col::Bp128(c) => c.approx_heap_bytes(),
            DecodedU64Col::Rle { vals, run_ends, .. } => {
                vals.len() * 8 + run_ends.len() * 4 + 48
            }
        }
    }
}

impl std::ops::Index<usize> for DecodedU64Col {
    type Output = u64;

    #[inline]
    fn index(&self, i: usize) -> &u64 {
        static ZERO: u64 = 0;
        match self {
            DecodedU64Col::Dense(v) => &v[i],
            DecodedU64Col::Bp128(c) => &c.dense_u64_ref()[i],
            DecodedU64Col::Rle { vals, run_ends, .. } => {
                if vals.len() == 1 {
                    return &vals[0];
                }
                let idx = run_ends.partition_point(|&e| (e as usize) <= i);
                vals.get(idx).unwrap_or(&ZERO)
            }
        }
    }
}

fn decode_u64r_runs(encoded_body: &[u8]) -> Result<(Vec<i64>, Vec<u32>, usize)> {
    let raw = lz4::decompress(encoded_body)?;
    let mut pos = 0usize;
    let len = varint::decode_u64(&raw, &mut pos)? as usize;
    if len == 0 {
        return Ok((Vec::new(), Vec::new(), 0));
    }
    if len > MAX_COL_ROWS {
        return Err(DbError::Codec("U64R column len exceeds cap".into()));
    }
    let num_runs = varint::decode_u64(&raw, &mut pos)? as usize;
    if num_runs == 0 || num_runs > len {
        return Err(DbError::Codec("U64R invalid num_runs".into()));
    }
    if pos + 8 > raw.len() {
        return Err(DbError::Codec("truncated U64R base".into()));
    }
    let base = i64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap());
    pos += 8;
    // Each run requires at least a 1-byte run-length varint at the tail.
    if num_runs > raw.len().saturating_sub(pos) {
        return Err(DbError::Codec("U64R truncated run lengths".into()));
    }
    let mut run_vals = Vec::with_capacity(num_runs.min(65_536));
    run_vals.push(base);
    if num_runs > 1 {
        if pos >= raw.len() {
            return Err(DbError::Codec("truncated U64R bit width".into()));
        }
        let bw = raw[pos];
        pos += 1;
        let plen = varint::decode_u64(&raw, &mut pos)? as usize;
        let pend = pos
            .checked_add(plen)
            .ok_or_else(|| DbError::Codec("U64R packed len overflow".into()))?;
        if pend > raw.len() {
            return Err(DbError::Codec("truncated U64R packed run deltas".into()));
        }
        let deltas = bitunpack_u64(&raw[pos..pend], bw, num_runs - 1)?;
        pos = pend;
        let mut curr = base;
        for zz in deltas {
            curr = curr.wrapping_add(zigzag_decode(zz));
            run_vals.push(curr);
        }
    }
    let mut run_ends = Vec::with_capacity(num_runs.min(65_536));
    let mut total = 0usize;
    for _ in 0..num_runs {
        let rl = varint::decode_u64(&raw, &mut pos)? as usize;
        if rl == 0 {
            return Err(DbError::Codec("U64R zero run length".into()));
        }
        total = total
            .checked_add(rl)
            .ok_or_else(|| DbError::Codec("U64R run length sum overflow".into()))?;
        if total > len {
            return Err(DbError::Codec("U64R run length exceeds len".into()));
        }
        run_ends.push(total as u32);
    }
    if total != len {
        return Err(DbError::Codec("U64R total run length mismatch".into()));
    }
    Ok((run_vals, run_ends, len))
}

/// Decode a `u64` column preserving RLE runs (both `\x00U64R` AND legacy `bit_width == 0` constant
/// Delta+BitPack blocks!) without expanding into a dense `Vec<u64>`.
pub fn decode_u64_column_rle(encoded: &[u8]) -> Result<DecodedU64Col> {
    if encoded.starts_with(BP128_COL_MAGIC) {
        let col = Bp128Col::from_bytes(&encoded[BP128_COL_MAGIC.len()..])?;
        if col.len() > MAX_COL_ROWS {
            return Err(DbError::Codec("BP128 u64 column len exceeds cap".into()));
        }
        if col.is_empty() {
            return Ok(DecodedU64Col::Dense(Vec::new()));
        }
        // Single-value constant BP128 fast path -> O(1) RLE representation!
        let blocks = col.blocks();
        let first_v = blocks[0].base_val;
        let all_const = blocks.iter().all(|b| {
            b.bit_width == 0 && b.base_val == first_v && (!col.is_delta() || b.delta_base == 0)
        });
        if all_const {
            return Ok(DecodedU64Col::Rle {
                vals: vec![first_v],
                run_ends: vec![col.len() as u32],
                len: col.len(),
            });
        }
        return Ok(DecodedU64Col::Bp128(col));
    }
    if encoded.starts_with(U64R_MAGIC) {
        let (run_vals, run_ends, len) = decode_u64r_runs(&encoded[U64R_MAGIC.len()..])?;
        let vals: Vec<u64> = run_vals.into_iter().map(|v| v as u64).collect();
        return Ok(DecodedU64Col::Rle { vals, run_ends, len });
    }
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
        return Ok(DecodedU64Col::Dense(Vec::new()));
    }
    if len > MAX_COL_ROWS {
        return Err(DbError::Codec("u64 column len exceeds cap".into()));
    }
    if pos + 8 > raw.len() {
        return Err(DbError::Codec("truncated u64 column base".into()));
    }
    let base = i64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap());
    pos += 8;
    if len == 1 {
        return Ok(DecodedU64Col::Rle {
            vals: vec![base as u64],
            run_ends: vec![1],
            len: 1,
        });
    }
    if pos >= raw.len() {
        return Err(DbError::Codec("truncated u64 bit width".into()));
    }
    let bit_width = raw[pos];
    pos += 1;
    // Constant column fast path (zero expansion even on legacy v1.0/v1.1 `.tseg` files!)
    if bit_width == 0 {
        return Ok(DecodedU64Col::Rle {
            vals: vec![base as u64],
            run_ends: vec![len as u32],
            len,
        });
    }
    if bit_width > 64 {
        return Err(DbError::Codec(format!("invalid bit_width {bit_width}")));
    }
    let total_bits = (len - 1)
        .checked_mul(bit_width as usize)
        .ok_or_else(|| DbError::Codec("bitunpack bit count overflow".into()))?;
    let needed_bytes = total_bits.div_ceil(8);
    if needed_bytes > raw.len().saturating_sub(pos) {
        return Err(DbError::Codec("truncated bitpacked u64 column".into()));
    }
    // Single-allocation in-place bit-unpack + hardware SIMD ZigZag & prefix-sum (eliminates
    // temporary 1+ MiB `zz_deltas` buffer & `munmap` TLB shootdown on cold multi-shard scans!).
    let mut out = vec![0u64; len];
    out[0] = base as u64;
    bitunpack_u64_partial(&raw[pos..], bit_width, len - 1, &mut out[1..])?;
    crate::codec::simd_arch::simd_zigzag_delta_prefix_sum_u64_inplace_hw(&mut out[1..], base as u64);
    Ok(DecodedU64Col::Dense(out))
}

/// Zero-temp-buffer `u8` decoder for small-domain `i64` columns (`col_status`, `col_kind`):
/// decodes `U64R` RLE directly into `Vec<u8>` and Delta+ZigZag+BitPack via 2 KiB stack tiles
/// `[u64; 256]` (eliminates 2+ MiB temporary `Vec<u64>` + `Vec<i64>` `mmap`/`munmap` per segment!).
pub fn decode_i64_column_as_u8(encoded: &[u8]) -> Result<Vec<u8>> {
    if encoded.starts_with(BP128_COL_MAGIC) {
        let col = Bp128Col::from_bytes(&encoded[BP128_COL_MAGIC.len()..])?;
        if col.len() > MAX_COL_ROWS {
            return Err(DbError::Codec("BP128 i64 column len exceeds cap".into()));
        }
        let mut out = Vec::with_capacity(col.len());
        let mut buf = [0u64; bp128::BP128_BLOCK];
        for b in 0..col.num_blocks() {
            let blen = col.unpack_block(b, &mut buf);
            for &v in &buf[..blen] {
                out.push(v as u8);
            }
        }
        return Ok(out);
    }
    if encoded.starts_with(U64R_MAGIC) {
        let (run_vals, run_ends, len) = decode_u64r_runs(&encoded[U64R_MAGIC.len()..])?;
        let mut out = Vec::with_capacity(len);
        for (val, end) in run_vals.into_iter().zip(run_ends) {
            out.resize(end as usize, val as u8);
        }
        return Ok(out);
    }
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
    if len == 1 {
        return Ok(vec![base as u8]);
    }
    if pos >= raw.len() {
        return Err(DbError::Codec("truncated i64 bit width".into()));
    }
    let bit_width = raw[pos];
    pos += 1;
    if bit_width == 0 {
        return Ok(vec![base as u8; len]);
    }
    if bit_width > 64 {
        return Err(DbError::Codec(format!("invalid bit_width {bit_width}")));
    }
    let rem_count = len - 1;
    let src = &raw[pos..];
    let total_bits = rem_count
        .checked_mul(bit_width as usize)
        .ok_or_else(|| DbError::Codec("bitunpack bit count overflow".into()))?;
    if src.len() < total_bits.div_ceil(8) {
        return Err(DbError::Codec("truncated bitpacked buffer".into()));
    }
    let mut out = Vec::with_capacity(len);
    out.push(base as u8);
    let mut curr = base;
    let mut tile = [0u64; 256];
    let full_tiles = rem_count / 256;
    let tile_bytes = 32usize * (bit_width as usize);
    let mut off = 0usize;
    for _ in 0..full_tiles {
        bitunpack_u64_tile256(&src[off..], bit_width, &mut tile)?;
        off += tile_bytes;
        for &zz in &tile {
            curr = curr.wrapping_add(zigzag_decode(zz));
            out.push(curr as u8);
        }
    }
    let tail = rem_count % 256;
    if tail > 0 {
        bitunpack_u64_partial(&src[off..], bit_width, tail, &mut tile[..tail])?;
        for &zz in &tile[..tail] {
            curr = curr.wrapping_add(zigzag_decode(zz));
            out.push(curr as u8);
        }
    }
    Ok(out)
}

/// Decode a Delta+ZigZag+BitPacked `i64` column (supports legacy LZ4, `I64R` LzRans, and `U64R` RLE).
pub fn decode_i64_column(encoded: &[u8]) -> Result<Vec<i64>> {
    if encoded.starts_with(BP128_COL_MAGIC) {
        let col = Bp128Col::from_bytes(&encoded[BP128_COL_MAGIC.len()..])?;
        if col.len() > MAX_COL_ROWS {
            return Err(DbError::Codec("BP128 i64 column len exceeds cap".into()));
        }
        return Ok(col.to_dense_i64());
    }
    if encoded.starts_with(U64R_MAGIC) {
        let (run_vals, run_ends, len) = decode_u64r_runs(&encoded[U64R_MAGIC.len()..])?;
        let mut out = Vec::with_capacity(len);
        for (val, end) in run_vals.into_iter().zip(run_ends) {
            out.resize(end as usize, val);
        }
        return Ok(out);
    }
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
    if len == 1 {
        return Ok(vec![base]);
    }
    if pos >= raw.len() {
        return Err(DbError::Codec("truncated i64 bit width".into()));
    }
    let bit_width = raw[pos];
    pos += 1;
    if bit_width > 64 {
        return Err(DbError::Codec(format!("invalid bit_width {bit_width}")));
    }
    if bit_width == 0 {
        return Ok(vec![base; len]);
    }
    let total_bits = (len - 1)
        .checked_mul(bit_width as usize)
        .ok_or_else(|| DbError::Codec("bitunpack bit count overflow".into()))?;
    let needed_bytes = total_bits.div_ceil(8);
    if needed_bytes > raw.len().saturating_sub(pos) {
        return Err(DbError::Codec("truncated bitpacked i64 column".into()));
    }
    let zz_deltas = bitunpack_u64(&raw[pos..], bit_width, len - 1)?;
    let mut out = Vec::with_capacity(len);
    out.push(base);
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

/// Fast-decode `u64` column encoder (Delta+ZigZag+BitPack+LZ4; skips slow scalar LzRans so
/// cold queries decompress at 4+ GiB/s instead of 30 MiB/s!).
pub fn encode_u64_column_fast(values: &[u64]) -> Vec<u8> {
    let as_i64: Vec<i64> = values.iter().map(|&v| v as i64).collect();
    encode_i64_column_with_profile(&as_i64, CompressionProfile::Fast)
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

/// Public SIGMOD '24 ALP raw encoder (outputs `\x00ALP1`-framed bytes without outer LZ4/Zstd).
/// Returns `None` if >12.5% of values are non-decimal exceptions.
pub fn try_encode_alp_f64_raw(values: &[f64]) -> Option<Vec<u8>> {
    try_encode_alp_f64(values)
}

/// Public SIGMOD '24 ALP raw parser (accepts `\x00ALP1`-framed bytes directly into [`AlpF64Col`]).
pub fn parse_alp_f64_raw(raw: &[u8]) -> Result<AlpF64Col> {
    if raw.len() < ALP_MAGIC.len() || &raw[..ALP_MAGIC.len()] != ALP_MAGIC {
        return Err(DbError::Codec("invalid ALP raw magic".into()));
    }
    parse_alp_f64_col(raw)
}

/// Zero-copy SIGMOD '24 ALP view parser: borrows the bit-packed payload directly from `raw`
/// with zero `malloc` / `memcpy` overhead.
pub fn parse_alp_f64_view(raw: &[u8]) -> Result<AlpF64View<'_>> {
    if raw.len() < ALP_MAGIC.len() || &raw[..ALP_MAGIC.len()] != ALP_MAGIC {
        return Err(DbError::Codec("invalid ALP raw magic".into()));
    }
    parse_alp_f64_col_view(raw)
}

/// ALP (SIGMOD 2024) encoder: samples 32 values to find optimal `(exp, fac)` decimal scaling,
/// bitpacks Frame-of-Reference integerized values, and patches any non-decimal/NaN/`-0.0` exceptions
/// bit-for-bit identically. Returns `None` if >12.5% exceptions (falls back to Gorilla XOR).
fn try_encode_alp_f64(values: &[f64]) -> Option<Vec<u8>> {
    let n = values.len();
    let mut samples = [0.0f64; 32];
    let mut sc = 0usize;
    if n <= 32 {
        for &v in values {
            samples[sc] = v;
            sc += 1;
        }
    } else {
        // 8 clusters of 4 consecutive rows spaced across the column so periodic decimal patterns
        // (e.g. `.00/.25/.50/.75` or mod-10 strides) cannot alias with `n / 32`!
        let max_start = n - 4;
        for c in 0..8usize {
            let base = (c * max_start) / 7;
            for j in 0..4usize {
                samples[sc] = values[base + j];
                sc += 1;
            }
        }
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

#[inline(always)]
fn cmp_f64_op(v: f64, op: crate::query::simd::SimdCmpOp, target: f64) -> bool {
    use crate::query::simd::SimdCmpOp;
    match op {
        SimdCmpOp::Eq => v == target,
        SimdCmpOp::Neq => v != target,
        SimdCmpOp::Lt => v < target,
        SimdCmpOp::Le => v <= target,
        SimdCmpOp::Gt => v > target,
        SimdCmpOp::Ge => v >= target,
    }
}

#[derive(Debug, Clone, Copy)]
enum AlpIntPred {
    AlwaysFalse,
    AlwaysTrue,
    Lt(u64),
    Ge(u64),
    Eq(u64),
    Neq(u64),
    InRange(u64, u64),
    OutRange(u64, u64),
}

/// SIGMOD '24 ALP compressed-domain `f64` column kept bit-packed in RAM (~2 B/row vs 8 B/row):
/// - Evaluates `WHERE` comparisons directly in integer FOR space over 256-row L1 stack tiles with
///   O(1) out-of-range short-circuiting and O(exceptions) IEEE-754 bit-exact patching.
/// - Evaluates masked/unmasked `COUNT`/`SUM`/`MIN`/`MAX` in exact `i128` over 256-row tiles with
///   ONE single scaling division (zero per-row float casts/divisions, zero IEEE-754 summation drift).
#[derive(Debug, Clone)]
pub struct AlpF64ColData<'a> {
    pub exp: u8,
    pub fac: u8,
    pub base: i64,
    pub bit_width: u8,
    pub len: usize,
    pub packed: std::borrow::Cow<'a, [u8]>,
    /// Sorted ascending by row index `u32` (deduplicated last-write-wins).
    pub exceptions: Vec<(u32, f64)>,
}

/// Owned SIGMOD '24 ALP column (`'static`).
pub type AlpF64Col = AlpF64ColData<'static>;
/// Zero-copy borrowed SIGMOD '24 ALP column view.
pub type AlpF64View<'a> = AlpF64ColData<'a>;

/// Const-specialized 128-element (2 × 64-element lanes = `16 * BW` bytes) `u64` bit-unpack kernel
/// for L1-resident ALP 128-row blocks. Eliminates 256-row double-unpacking and scalar byte loops.
#[inline(always)]
fn unpack_alp_block128_const<const BW: usize>(src: &[u8], out: &mut [u64; 128]) {
    const {
        assert!(BW >= 1 && BW <= 64);
    }
    let mask: u64 = if BW == 64 {
        u64::MAX
    } else {
        (1u64 << BW) - 1
    };
    let lane_bytes = BW * 8;
    let w0 = src[0..lane_bytes].as_chunks::<8>().0;
    let w1 = src[lane_bytes..2 * lane_bytes].as_chunks::<8>().0;
    debug_assert_eq!(w0.len(), BW);
    debug_assert_eq!(w1.len(), BW);

    for j in 0..64 {
        let bit_pos = j * BW;
        let wi = bit_pos >> 6;
        let bo = bit_pos & 63;
        if bo + BW <= 64 {
            out[j] = (u64::from_le_bytes(w0[wi]) >> bo) & mask;
            out[64 + j] = (u64::from_le_bytes(w1[wi]) >> bo) & mask;
        } else {
            let lsh = 64 - bo;
            out[j] = ((u64::from_le_bytes(w0[wi]) >> bo)
                | (u64::from_le_bytes(w0[wi + 1]) << lsh))
                & mask;
            out[64 + j] = ((u64::from_le_bytes(w1[wi]) >> bo)
                | (u64::from_le_bytes(w1[wi + 1]) << lsh))
                & mask;
        }
    }
}

#[inline(never)]
fn unpack_alp_block128_u64(src: &[u8], bit_width: u8, out: &mut [u64; 128]) {
    if bit_width == 0 {
        out.fill(0);
        return;
    }
    macro_rules! dispatch_alp_bw {
        ($bw:expr) => {
            match $bw {
                1 => unpack_alp_block128_const::<1>(src, out),
                2 => unpack_alp_block128_const::<2>(src, out),
                3 => unpack_alp_block128_const::<3>(src, out),
                4 => unpack_alp_block128_const::<4>(src, out),
                5 => unpack_alp_block128_const::<5>(src, out),
                6 => unpack_alp_block128_const::<6>(src, out),
                7 => unpack_alp_block128_const::<7>(src, out),
                8 => unpack_alp_block128_const::<8>(src, out),
                9 => unpack_alp_block128_const::<9>(src, out),
                10 => unpack_alp_block128_const::<10>(src, out),
                11 => unpack_alp_block128_const::<11>(src, out),
                12 => unpack_alp_block128_const::<12>(src, out),
                13 => unpack_alp_block128_const::<13>(src, out),
                14 => unpack_alp_block128_const::<14>(src, out),
                15 => unpack_alp_block128_const::<15>(src, out),
                16 => unpack_alp_block128_const::<16>(src, out),
                17 => unpack_alp_block128_const::<17>(src, out),
                18 => unpack_alp_block128_const::<18>(src, out),
                19 => unpack_alp_block128_const::<19>(src, out),
                20 => unpack_alp_block128_const::<20>(src, out),
                21 => unpack_alp_block128_const::<21>(src, out),
                22 => unpack_alp_block128_const::<22>(src, out),
                23 => unpack_alp_block128_const::<23>(src, out),
                24 => unpack_alp_block128_const::<24>(src, out),
                25 => unpack_alp_block128_const::<25>(src, out),
                26 => unpack_alp_block128_const::<26>(src, out),
                27 => unpack_alp_block128_const::<27>(src, out),
                28 => unpack_alp_block128_const::<28>(src, out),
                29 => unpack_alp_block128_const::<29>(src, out),
                30 => unpack_alp_block128_const::<30>(src, out),
                31 => unpack_alp_block128_const::<31>(src, out),
                32 => unpack_alp_block128_const::<32>(src, out),
                33 => unpack_alp_block128_const::<33>(src, out),
                34 => unpack_alp_block128_const::<34>(src, out),
                35 => unpack_alp_block128_const::<35>(src, out),
                36 => unpack_alp_block128_const::<36>(src, out),
                37 => unpack_alp_block128_const::<37>(src, out),
                38 => unpack_alp_block128_const::<38>(src, out),
                39 => unpack_alp_block128_const::<39>(src, out),
                40 => unpack_alp_block128_const::<40>(src, out),
                41 => unpack_alp_block128_const::<41>(src, out),
                42 => unpack_alp_block128_const::<42>(src, out),
                43 => unpack_alp_block128_const::<43>(src, out),
                44 => unpack_alp_block128_const::<44>(src, out),
                45 => unpack_alp_block128_const::<45>(src, out),
                46 => unpack_alp_block128_const::<46>(src, out),
                47 => unpack_alp_block128_const::<47>(src, out),
                48 => unpack_alp_block128_const::<48>(src, out),
                49 => unpack_alp_block128_const::<49>(src, out),
                50 => unpack_alp_block128_const::<50>(src, out),
                51 => unpack_alp_block128_const::<51>(src, out),
                52 => unpack_alp_block128_const::<52>(src, out),
                53 => unpack_alp_block128_const::<53>(src, out),
                54 => unpack_alp_block128_const::<54>(src, out),
                55 => unpack_alp_block128_const::<55>(src, out),
                56 => unpack_alp_block128_const::<56>(src, out),
                57 => unpack_alp_block128_const::<57>(src, out),
                58 => unpack_alp_block128_const::<58>(src, out),
                59 => unpack_alp_block128_const::<59>(src, out),
                60 => unpack_alp_block128_const::<60>(src, out),
                61 => unpack_alp_block128_const::<61>(src, out),
                62 => unpack_alp_block128_const::<62>(src, out),
                63 => unpack_alp_block128_const::<63>(src, out),
                64 => unpack_alp_block128_const::<64>(src, out),
                _ => out.fill(0),
            }
        };
    }
    dispatch_alp_bw!(bit_width);
}

impl<'a> AlpF64ColData<'a> {
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn approx_heap_bytes(&self) -> usize {
        self.packed.len() + self.exceptions.len() * 16 + 64
    }

    /// Number of 128-row ALP blocks covering `self.len`.
    #[inline(always)]
    pub fn block_count(&self) -> usize {
        self.len.div_ceil(128)
    }

    /// Returns `true` iff any row in 128-row block `blk` is patched by an ALP exception.
    /// O(1) when the column has no exceptions (the common decimal case).
    #[inline(always)]
    pub fn block_has_exceptions(&self, blk: usize) -> bool {
        if self.exceptions.is_empty() {
            return false;
        }
        let start = blk.saturating_mul(128);
        if start >= self.len {
            return false;
        }
        let end = (start + 128).min(self.len);
        let pos = self.exceptions.partition_point(|&(r, _)| (r as usize) < start);
        pos < self.exceptions.len() && (self.exceptions[pos].0 as usize) < end
    }

    #[inline(always)]
    fn max_off(&self) -> u64 {
        if self.bit_width == 0 {
            0
        } else if self.bit_width >= 64 {
            u64::MAX
        } else {
            (1u64 << self.bit_width) - 1
        }
    }

    /// Returns `true` iff `self.base + off` never wraps `i64::MAX` for any `off` in `0..=max_off`.
    #[inline(always)]
    pub fn is_monotone_i64(&self) -> bool {
        (self.base as i128) + (self.max_off() as i128) <= i64::MAX as i128
    }

    /// Conservative O(1) integer bounds `(min_i64, max_i64, factor_exp, exponent)` for an
    /// exception-free monotone 128-row block `blk`, where every decoded float equals
    /// `(int_val as f64) * 10^factor_exp / 10^exponent`.
    /// Returns `None` if `blk` is out of range, has exceptions, or `base + max_off` wraps `i64`.
    #[inline(always)]
    pub fn block_int_bounds(&self, blk: usize) -> Option<(i64, i64, i8, i8)> {
        if blk >= self.block_count() || !self.is_monotone_i64() || self.block_has_exceptions(blk) {
            return None;
        }
        let min_i64 = self.base;
        let max_i64 = self.base.wrapping_add(self.max_off() as i64);
        Some((min_i64, max_i64, self.fac as i8, self.exp as i8))
    }

    /// O(1) single-row raw ALP integer lookup for row `idx` (returns `None` if out-of-bounds,
    /// non-monotone `i64`, or patched by an exception).
    #[inline(always)]
    pub fn get_int(&self, idx: usize) -> Option<i64> {
        if idx >= self.len || !self.is_monotone_i64() {
            return None;
        }
        if !self.exceptions.is_empty()
            && self
                .exceptions
                .binary_search_by_key(&(idx as u32), |&(r, _)| r)
                .is_ok()
        {
            return None;
        }
        let off = bitunpack_u64_one(&self.packed, self.bit_width, idx);
        Some(self.base.wrapping_add(off as i64))
    }

    /// Unpack raw FOR `u64` offsets for 128-row block `blk` into `out[..take]`, returning `take`.
    #[inline]
    pub fn unpack_block_offsets(&self, blk: usize, out: &mut [u64; 128]) -> usize {
        let row_start = blk.saturating_mul(128);
        if row_start >= self.len {
            return 0;
        }
        let take = (self.len - row_start).min(128);
        let bw = self.bit_width;
        if bw == 0 {
            out[..take].fill(0);
            return take;
        }
        let byte_off = blk * 16usize * (bw as usize);
        if take == 128 {
            unpack_alp_block128_u64(&self.packed[byte_off..], bw, out);
        } else {
            let _ = bitunpack_u64_partial(&self.packed[byte_off..], bw, take, &mut out[..take]);
        }
        take
    }

    /// Unpack raw signed ALP integers directly for an exception-free monotone 128-row block `blk`
    /// into `out[..take]` WITHOUT any `scvtf`, `fmul`, or `fdiv` instructions!
    /// Returns `Some((take, factor_exp, exponent))` or `None` if the block has exceptions or wraps.
    #[inline]
    pub fn unpack_block_ints(&self, blk: usize, out: &mut [i64; 128]) -> Option<(usize, i8, i8)> {
        if blk >= self.block_count() || !self.is_monotone_i64() || self.block_has_exceptions(blk) {
            return None;
        }
        let row_start = blk * 128;
        let take = (self.len - row_start).min(128);
        let bw = self.bit_width;
        if bw == 0 {
            out[..take].fill(self.base);
            return Some((take, self.fac as i8, self.exp as i8));
        }
        let mut ubuf = [0u64; 128];
        let byte_off = blk * 16usize * (bw as usize);
        if take == 128 {
            unpack_alp_block128_u64(&self.packed[byte_off..], bw, &mut ubuf);
            let base = self.base;
            for i in 0..128 {
                out[i] = base.wrapping_add(ubuf[i] as i64);
            }
        } else {
            let _ = bitunpack_u64_partial(&self.packed[byte_off..], bw, take, &mut ubuf[..take]);
            let base = self.base;
            for i in 0..take {
                out[i] = base.wrapping_add(ubuf[i] as i64);
            }
        }
        Some((take, self.fac as i8, self.exp as i8))
    }

    /// Decode a single 128-row ALP block `blk` into `out[..take]` (100% IEEE-754 bit-exact,
    /// patching any exceptions in `[blk*128, blk*128 + take)`). Returns `take`.
    #[inline]
    pub fn decode_block_range(&self, blk: usize, out: &mut [f64; 128]) -> usize {
        let row_start = blk.saturating_mul(128);
        if row_start >= self.len {
            return 0;
        }
        let mut ubuf = [0u64; 128];
        let take = self.unpack_block_offsets(blk, &mut ubuf);
        let base = self.base;
        if self.fac == 0 {
            if self.exp == 0 {
                for j in 0..take {
                    out[j] = base.wrapping_add(ubuf[j] as i64) as f64;
                }
            } else {
                let scale_div = ALP_POW10[self.exp as usize];
                for j in 0..take {
                    out[j] = (base.wrapping_add(ubuf[j] as i64) as f64) / scale_div;
                }
            }
        } else {
            let scale_mul = ALP_POW10[self.fac as usize];
            let scale_div = ALP_POW10[self.exp as usize];
            for j in 0..take {
                out[j] = ((base.wrapping_add(ubuf[j] as i64) as f64) * scale_mul) / scale_div;
            }
        }
        if !self.exceptions.is_empty() {
            let row_end = row_start + take;
            let mut ei = self
                .exceptions
                .partition_point(|&(r, _)| (r as usize) < row_start);
            while ei < self.exceptions.len() {
                let (r_u32, val) = self.exceptions[ei];
                let r = r_u32 as usize;
                if r >= row_end {
                    break;
                }
                out[r - row_start] = val;
                ei += 1;
            }
        }
        take
    }

    /// Project a scalar IEEE-754 comparison (`Lt`/`Le`/`Gt`/`Ge`/`Eq`) against `threshold` into an
    /// exact inclusive signed ALP integer interval `(lo_int, hi_int)` such that for every
    /// non-exception row in a monotone `i64` ALP column:
    /// `decoded_f64 op threshold  <=>  lo_int <= int_val && int_val <= hi_int`
    /// (with `lo_int > hi_int` denoting the empty/always-false interval).
    /// Returns `None` for `SimdCmpOp::Neq` or non-monotone `i64` columns.
    #[inline]
    pub fn project_cmp_int_bounds(
        &self,
        op: crate::query::simd::SimdCmpOp,
        threshold: f64,
    ) -> Option<(i64, i64)> {
        use crate::query::simd::SimdCmpOp;
        if !self.is_monotone_i64() || matches!(op, SimdCmpOp::Neq) {
            return None;
        }
        if threshold.is_nan() {
            return Some((1, 0));
        }
        let max_off = self.max_off();
        let max_off_u128 = max_off as u128;
        let (lb, ub) = self.project_bounds(threshold);
        let lo_full = self.base;
        let hi_full = self.base.wrapping_add(max_off as i64);
        Some(match op {
            SimdCmpOp::Lt => {
                if lb == 0 {
                    (1, 0)
                } else {
                    (
                        lo_full,
                        lo_full.wrapping_add(((lb - 1).min(max_off_u128) as u64) as i64),
                    )
                }
            }
            SimdCmpOp::Le => {
                if ub == 0 {
                    (1, 0)
                } else {
                    (
                        lo_full,
                        lo_full.wrapping_add(((ub - 1).min(max_off_u128) as u64) as i64),
                    )
                }
            }
            SimdCmpOp::Gt => {
                if ub > max_off_u128 {
                    (1, 0)
                } else {
                    (lo_full.wrapping_add((ub as u64) as i64), hi_full)
                }
            }
            SimdCmpOp::Ge => {
                if lb > max_off_u128 {
                    (1, 0)
                } else {
                    (lo_full.wrapping_add((lb as u64) as i64), hi_full)
                }
            }
            SimdCmpOp::Eq => {
                if lb >= ub || lb > max_off_u128 {
                    (1, 0)
                } else {
                    (
                        lo_full.wrapping_add((lb as u64) as i64),
                        lo_full.wrapping_add(((ub - 1).min(max_off_u128) as u64) as i64),
                    )
                }
            }
            SimdCmpOp::Neq => unreachable!(),
        })
    }

    #[inline(always)]
    fn decode_off(&self, off: u64) -> f64 {
        alp_decode_one(
            self.base.wrapping_add(off as i64),
            self.exp as usize,
            self.fac as usize,
        )
    }

    /// O(1) random access decoding ONLY row `idx` without unpacking the column.
    #[inline]
    pub fn get(&self, idx: usize) -> f64 {
        if idx >= self.len {
            return 0.0;
        }
        if !self.exceptions.is_empty()
            && let Ok(pos) = self
                .exceptions
                .binary_search_by_key(&(idx as u32), |&(r, _)| r)
        {
            return self.exceptions[pos].1;
        }
        let off = bitunpack_u64_one(&self.packed, self.bit_width, idx);
        self.decode_off(off)
    }

    /// Materialize a contiguous tile window `[row_start, row_start + row_len)` into `dst` (100%
    /// IEEE-754 bit-exact), unpacking ONLY the overlapping 256-row bitpacked tiles and patching ONLY
    /// exceptions within the window. Returns the number of elements written.
    pub fn unpack_range(&self, row_start: usize, row_len: usize, dst: &mut [f64]) -> usize {
        let avail = self.len.saturating_sub(row_start).min(row_len).min(dst.len());
        if avail == 0 {
            return 0;
        }
        if row_start.is_multiple_of(128) && avail <= 128 {
            let mut blk_buf = [0.0f64; 128];
            let take = self.decode_block_range(row_start >> 7, &mut blk_buf);
            let n = avail.min(take);
            dst[..n].copy_from_slice(&blk_buf[..n]);
            return n;
        }
        let row_end = row_start + avail;
        let bw = self.bit_width;
        let tile_bytes = 32usize * (bw as usize);
        let full_tiles = self.len / 256;
        let rem = self.len % 256;
        let t_start = row_start / 256;
        let t_end = row_end.div_ceil(256);
        let scale_div = ALP_POW10[self.exp as usize];
        let scale_mul = if self.fac == 0 {
            1.0
        } else {
            ALP_POW10[self.fac as usize]
        };

        let mut tile = [0u64; 256];
        for t in t_start..t_end {
            let tile_row0 = t * 256;
            let tlen = if t < full_tiles { 256 } else { rem };
            if tlen == 0 {
                break;
            }
            if t < full_tiles {
                let _ = bitunpack_u64_tile256(&self.packed[t * tile_bytes..], bw, &mut tile);
            } else {
                let _ = bitunpack_u64_partial(
                    &self.packed[full_tiles * tile_bytes..],
                    bw,
                    rem,
                    &mut tile[..rem],
                );
            }
            let local_start = row_start.saturating_sub(tile_row0);
            let local_end = (row_end - tile_row0).min(tlen);
            let out_off = (tile_row0 + local_start) - row_start;
            let count = local_end - local_start;
            if self.fac == 0 {
                for j in 0..count {
                    let iv = self.base.wrapping_add(tile[local_start + j] as i64);
                    dst[out_off + j] = (iv as f64) / scale_div;
                }
            } else {
                for j in 0..count {
                    let iv = self.base.wrapping_add(tile[local_start + j] as i64);
                    dst[out_off + j] = ((iv as f64) * scale_mul) / scale_div;
                }
            }
        }

        if !self.exceptions.is_empty() {
            let mut ei = self
                .exceptions
                .partition_point(|&(r, _)| (r as usize) < row_start);
            while ei < self.exceptions.len() {
                let (r_u32, val) = self.exceptions[ei];
                let r = r_u32 as usize;
                if r >= row_end {
                    break;
                }
                dst[r - row_start] = val;
                ei += 1;
            }
        }
        avail
    }

    /// Materialize the full dense `Vec<f64>` (100% bit-exact with [`decode_f64_column`]).
    pub fn to_dense(&self) -> Vec<f64> {
        if self.len == 0 {
            return Vec::new();
        }
        let offsets =
            bitunpack_u64(&self.packed, self.bit_width, self.len).unwrap_or_else(|_| vec![0; self.len]);
        let mut out = Vec::with_capacity(self.len);
        let scale_div = ALP_POW10[self.exp as usize];
        if self.fac == 0 {
            for off in offsets {
                let iv = self.base.wrapping_add(off as i64);
                out.push((iv as f64) / scale_div);
            }
        } else {
            let scale_mul = ALP_POW10[self.fac as usize];
            for off in offsets {
                let iv = self.base.wrapping_add(off as i64);
                out.push(((iv as f64) * scale_mul) / scale_div);
            }
        }
        for &(ei, val) in &self.exceptions {
            if (ei as usize) < out.len() {
                out[ei as usize] = val;
            }
        }
        out
    }

    /// Project a non-NaN `threshold` into exact FOR integer bounds `(lb, ub)` in `0..=(max_off + 1)`:
    /// - `decode_off(off) < threshold  <=> (off as u128) < lb`
    /// - `decode_off(off) <= threshold <=> (off as u128) < ub`
    ///
    /// Uses O(1) algebraic projection verified via `alp_decode_one` at `k_cut ± 1` with exact
    /// binary-search fallback for >53-bit plateaus or `±Inf`.
    fn project_bounds(&self, threshold: f64) -> (u128, u128) {
        let max_off = self.max_off();
        let end_hi = (max_off as u128) + 1;
        let min_v = self.decode_off(0);
        if threshold < min_v {
            return (0, 0);
        }
        let max_v = self.decode_off(max_off);
        if threshold > max_v {
            return (end_hi, end_hi);
        }

        let exp = self.exp as usize;
        let fac = self.fac as usize;
        let est = if fac == 0 {
            threshold * ALP_POW10[exp]
        } else {
            (threshold * ALP_POW10[exp]) / ALP_POW10[fac]
        };
        if est.is_finite() {
            let est_round = est.round();
            if est_round >= (i64::MIN as f64) && est_round <= (i64::MAX as f64) {
                let k_raw = (est_round as i128) - (self.base as i128);
                let k_clamped = k_raw.clamp(0, max_off as i128) as u64;
                let w_lo = k_clamped.saturating_sub(2);
                let w_hi = k_clamped.saturating_add(2).min(max_off);
                let lo_lt = w_lo == 0 || self.decode_off(w_lo - 1) < threshold;
                let hi_gt = w_hi == max_off || self.decode_off(w_hi + 1) > threshold;
                if lo_lt && hi_gt {
                    let mut lb = (w_hi as u128) + 1;
                    let mut ub = (w_hi as u128) + 1;
                    for cand in w_lo..=w_hi {
                        let v = self.decode_off(cand);
                        if lb > cand as u128 && v >= threshold {
                            lb = cand as u128;
                        }
                        if ub > cand as u128 && v > threshold {
                            ub = cand as u128;
                        }
                    }
                    return (lb, ub);
                }
            }
        }

        let lb = {
            let mut lo = 0u128;
            let mut hi = end_hi;
            while lo < hi {
                let mid = lo + ((hi - lo) >> 1);
                if self.decode_off(mid as u64) < threshold {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            lo
        };
        let ub = {
            let mut lo = lb;
            let mut hi = end_hi;
            while lo < hi {
                let mid = lo + ((hi - lo) >> 1);
                if self.decode_off(mid as u64) <= threshold {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            lo
        };
        (lb, ub)
    }

    #[inline]
    fn fill_mask_const(val: bool, len: usize, out_mask: &mut [u64]) {
        let words = crate::query::simd::bitmask_words(len);
        let used = words.min(out_mask.len());
        out_mask[used..].fill(0);
        if !val {
            out_mask[..used].fill(0);
        } else {
            out_mask[..used].fill(u64::MAX);
            let rem = len & 63;
            if rem != 0 && used == words && used > 0 {
                out_mask[used - 1] = (1u64 << rem) - 1;
            }
        }
    }

    #[inline]
    fn patch_exceptions_cmp(
        &self,
        op: crate::query::simd::SimdCmpOp,
        threshold: f64,
        out_mask: &mut [u64],
    ) {
        for &(row_u32, exc_val) in &self.exceptions {
            let idx = row_u32 as usize;
            if idx < self.len {
                let w = idx >> 6;
                if w < out_mask.len() {
                    let bit = 1u64 << (idx & 63);
                    if cmp_f64_op(exc_val, op, threshold) {
                        out_mask[w] |= bit;
                    } else {
                        out_mask[w] &= !bit;
                    }
                }
            }
        }
    }

    /// Compressed-domain IEEE-754 bit-exact comparison filter writing a 64-row packed bitmask!
    pub fn eval_cmp_mask(
        &self,
        op: crate::query::simd::SimdCmpOp,
        threshold: f64,
        out_mask: &mut [u64],
    ) {
        use crate::query::simd::SimdCmpOp;
        if self.len == 0 || out_mask.is_empty() {
            out_mask.fill(0);
            return;
        }
        if threshold.is_nan() {
            Self::fill_mask_const(matches!(op, SimdCmpOp::Neq), self.len, out_mask);
            return;
        }

        let words_needed = crate::query::simd::bitmask_words(self.len);
        let words_out = words_needed.min(out_mask.len());
        out_mask[words_out..].fill(0);

        if !self.is_monotone_i64() {
            let bw = self.bit_width;
            let tile_bytes = 32usize * (bw as usize);
            let full_tiles = self.len / 256;
            let rem = self.len % 256;
            let mut tile = [0u64; 256];
            for t in 0..=full_tiles {
                let count = if t < full_tiles { 256 } else { rem };
                if count == 0 {
                    break;
                }
                if t < full_tiles {
                    let _ = bitunpack_u64_tile256(&self.packed[t * tile_bytes..], bw, &mut tile);
                } else {
                    let _ = bitunpack_u64_partial(
                        &self.packed[full_tiles * tile_bytes..],
                        bw,
                        rem,
                        &mut tile[..rem],
                    );
                }
                let base_w = t * 4;
                for wl in 0..4 {
                    let wi = base_w + wl;
                    if wi >= words_out {
                        break;
                    }
                    let lo = wl * 64;
                    if lo >= count {
                        break;
                    }
                    let hi = (lo + 64).min(count);
                    let mut bits = 0u64;
                    for (j, &off) in tile[lo..hi].iter().enumerate() {
                        bits |= u64::from(cmp_f64_op(self.decode_off(off), op, threshold)) << j;
                    }
                    out_mask[wi] = bits;
                }
            }
            self.patch_exceptions_cmp(op, threshold, out_mask);
            return;
        }

        let (lb, ub) = self.project_bounds(threshold);
        let end_hi = (self.max_off() as u128) + 1;
        let pred = match op {
            SimdCmpOp::Lt => {
                if lb == 0 {
                    AlpIntPred::AlwaysFalse
                } else if lb >= end_hi {
                    AlpIntPred::AlwaysTrue
                } else {
                    AlpIntPred::Lt(lb as u64)
                }
            }
            SimdCmpOp::Le => {
                if ub == 0 {
                    AlpIntPred::AlwaysFalse
                } else if ub >= end_hi {
                    AlpIntPred::AlwaysTrue
                } else {
                    AlpIntPred::Lt(ub as u64)
                }
            }
            SimdCmpOp::Gt => {
                if ub == 0 {
                    AlpIntPred::AlwaysTrue
                } else if ub >= end_hi {
                    AlpIntPred::AlwaysFalse
                } else {
                    AlpIntPred::Ge(ub as u64)
                }
            }
            SimdCmpOp::Ge => {
                if lb == 0 {
                    AlpIntPred::AlwaysTrue
                } else if lb >= end_hi {
                    AlpIntPred::AlwaysFalse
                } else {
                    AlpIntPred::Ge(lb as u64)
                }
            }
            SimdCmpOp::Eq => {
                if lb == ub {
                    AlpIntPred::AlwaysFalse
                } else if lb == 0 && ub >= end_hi {
                    AlpIntPred::AlwaysTrue
                } else if ub == lb + 1 {
                    AlpIntPred::Eq(lb as u64)
                } else if ub >= end_hi {
                    AlpIntPred::Ge(lb as u64)
                } else {
                    AlpIntPred::InRange(lb as u64, ub as u64)
                }
            }
            SimdCmpOp::Neq => {
                if lb == ub {
                    AlpIntPred::AlwaysTrue
                } else if lb == 0 && ub >= end_hi {
                    AlpIntPred::AlwaysFalse
                } else if ub == lb + 1 {
                    AlpIntPred::Neq(lb as u64)
                } else if ub >= end_hi {
                    AlpIntPred::Lt(lb as u64)
                } else {
                    AlpIntPred::OutRange(lb as u64, ub as u64)
                }
            }
        };

        match pred {
            AlpIntPred::AlwaysFalse => {
                Self::fill_mask_const(false, self.len, out_mask);
            }
            AlpIntPred::AlwaysTrue => {
                Self::fill_mask_const(true, self.len, out_mask);
            }
            other => {
                let bw = self.bit_width;
                let tile_bytes = 32usize * (bw as usize);
                let full_tiles = self.len / 256;
                let rem = self.len % 256;
                let mut tile = [0u64; 256];
                for t in 0..=full_tiles {
                    let count = if t < full_tiles { 256 } else { rem };
                    if count == 0 {
                        break;
                    }
                    let base_w = t * 4;
                    if base_w >= words_out {
                        break;
                    }
                    if t < full_tiles {
                        let _ =
                            bitunpack_u64_tile256(&self.packed[t * tile_bytes..], bw, &mut tile);
                    } else {
                        let _ = bitunpack_u64_partial(
                            &self.packed[full_tiles * tile_bytes..],
                            bw,
                            rem,
                            &mut tile[..rem],
                        );
                    }
                    let end_w = (base_w + 4).min(words_out);
                    let w_cnt = end_w - base_w;
                    let elem_cnt = count.min(w_cnt * 64);
                    let tile_slice = &tile[..elem_cnt];
                    let dst_words = &mut out_mask[base_w..end_w];
                    let mut tmp_words = [0u64; 4];
                    match other {
                        AlpIntPred::Lt(k) => {
                            crate::codec::simd_arch::simd_filter_u64_hw(
                                tile_slice,
                                SimdCmpOp::Lt,
                                k,
                                dst_words,
                            );
                        }
                        AlpIntPred::Ge(k) => {
                            crate::codec::simd_arch::simd_filter_u64_hw(
                                tile_slice,
                                SimdCmpOp::Ge,
                                k,
                                dst_words,
                            );
                        }
                        AlpIntPred::Eq(k) => {
                            crate::codec::simd_arch::simd_filter_u64_hw(
                                tile_slice,
                                SimdCmpOp::Eq,
                                k,
                                dst_words,
                            );
                        }
                        AlpIntPred::Neq(k) => {
                            crate::codec::simd_arch::simd_filter_u64_hw(
                                tile_slice,
                                SimdCmpOp::Neq,
                                k,
                                dst_words,
                            );
                        }
                        AlpIntPred::InRange(a, b) => {
                            crate::codec::simd_arch::simd_filter_u64_hw(
                                tile_slice,
                                SimdCmpOp::Ge,
                                a,
                                dst_words,
                            );
                            crate::codec::simd_arch::simd_filter_u64_hw(
                                tile_slice,
                                SimdCmpOp::Lt,
                                b,
                                &mut tmp_words[..w_cnt],
                            );
                            crate::codec::simd_arch::simd_bitmask_and_hw(
                                dst_words,
                                &tmp_words[..w_cnt],
                            );
                        }
                        AlpIntPred::OutRange(a, b) => {
                            crate::codec::simd_arch::simd_filter_u64_hw(
                                tile_slice,
                                SimdCmpOp::Lt,
                                a,
                                dst_words,
                            );
                            crate::codec::simd_arch::simd_filter_u64_hw(
                                tile_slice,
                                SimdCmpOp::Ge,
                                b,
                                &mut tmp_words[..w_cnt],
                            );
                            for (d, &t_w) in dst_words.iter_mut().zip(&tmp_words[..w_cnt]) {
                                *d |= t_w;
                            }
                        }
                        AlpIntPred::AlwaysFalse | AlpIntPred::AlwaysTrue => unreachable!(),
                    }
                    // Zero any remaining words in this 4-word tile slice beyond `elem_cnt`
                    let used_w = elem_cnt.div_ceil(64);
                    dst_words[used_w..].fill(0);
                }
            }
        }

        self.patch_exceptions_cmp(op, threshold, out_mask);
    }

    /// Copy `count` bits starting at `local_start` from a 256-bit tile word array `[u64; 4]`
    /// into `out_mask` starting at relative bit offset `out_bit_pos`.
    #[inline]
    fn write_tile256_mask_bits(
        out_mask: &mut [u64],
        out_bit_pos: usize,
        tile_words: &[u64; 4],
        local_start: usize,
        count: usize,
    ) {
        if count == 0 {
            return;
        }
        if local_start == 0 && (out_bit_pos & 63) == 0 {
            let dst_w = out_bit_pos >> 6;
            let w_cnt = count.div_ceil(64);
            for wl in 0..w_cnt {
                if dst_w + wl >= out_mask.len() {
                    break;
                }
                let rem = count - wl * 64;
                let valid = if rem >= 64 {
                    u64::MAX
                } else {
                    (1u64 << rem) - 1
                };
                out_mask[dst_w + wl] = tile_words[wl] & valid;
            }
            return;
        }
        let mut src_bit = local_start;
        let mut dst_bit = out_bit_pos;
        let mut rem = count;
        while rem > 0 {
            let sw = src_bit >> 6;
            let sb = src_bit & 63;
            let dw = dst_bit >> 6;
            if dw >= out_mask.len() {
                break;
            }
            let db = dst_bit & 63;
            let take = rem.min(64 - sb).min(64 - db);
            let piece_mask = if take == 64 {
                u64::MAX
            } else {
                (1u64 << take) - 1
            };
            let piece = (tile_words[sw] >> sb) & piece_mask;
            out_mask[dw] |= piece << db;
            src_bit += take;
            dst_bit += take;
            rem -= take;
        }
    }

    #[inline]
    fn patch_exceptions_cmp_range(
        &self,
        row_start: usize,
        eff_len: usize,
        op: crate::query::simd::SimdCmpOp,
        threshold: f64,
        out_mask: &mut [u64],
    ) {
        if self.exceptions.is_empty() || eff_len == 0 {
            return;
        }
        let row_end = row_start + eff_len;
        let mut ei = self
            .exceptions
            .partition_point(|&(r, _)| (r as usize) < row_start);
        while ei < self.exceptions.len() {
            let (row_u32, exc_val) = self.exceptions[ei];
            let idx = row_u32 as usize;
            if idx >= row_end {
                break;
            }
            let rel = idx - row_start;
            let w = rel >> 6;
            if w < out_mask.len() {
                let bit = 1u64 << (rel & 63);
                if cmp_f64_op(exc_val, op, threshold) {
                    out_mask[w] |= bit;
                } else {
                    out_mask[w] &= !bit;
                }
            }
            ei += 1;
        }
    }

    /// Compressed-domain IEEE-754 bit-exact tile-window comparison filter over
    /// `[row_start, row_start + row_len)`. Bit `k` of `out_mask` corresponds to row `row_start + k`.
    /// Unpacks ONLY the overlapping 256-row bitpacked tiles and patches ONLY in-window exceptions.
    pub fn eval_cmp_mask_range(
        &self,
        row_start: usize,
        row_len: usize,
        op: crate::query::simd::SimdCmpOp,
        threshold: f64,
        out_mask: &mut [u64],
    ) {
        use crate::query::simd::SimdCmpOp;
        let avail = self.len.saturating_sub(row_start).min(row_len);
        if avail == 0 || out_mask.is_empty() {
            out_mask.fill(0);
            return;
        }
        let words_needed = crate::query::simd::bitmask_words(avail);
        let words_out = words_needed.min(out_mask.len());
        out_mask[words_out..].fill(0);
        let eff_len = avail.min(words_out * 64);

        if threshold.is_nan() {
            Self::fill_mask_const(matches!(op, SimdCmpOp::Neq), eff_len, out_mask);
            return;
        }

        let row_end = row_start + eff_len;
        let aligned = (row_start & 255) == 0;
        if !aligned {
            out_mask[..words_out].fill(0);
        }

        let bw = self.bit_width;
        let tile_bytes = 32usize * (bw as usize);
        let full_tiles = self.len / 256;
        let rem = self.len % 256;
        let t_start = row_start / 256;
        let t_end = row_end.div_ceil(256);

        if !self.is_monotone_i64() {
            let mut tile = [0u64; 256];
            for t in t_start..t_end {
                let tile_row0 = t * 256;
                let tlen = if t < full_tiles { 256 } else { rem };
                if tlen == 0 {
                    break;
                }
                if t < full_tiles {
                    let _ = bitunpack_u64_tile256(&self.packed[t * tile_bytes..], bw, &mut tile);
                } else {
                    let _ = bitunpack_u64_partial(
                        &self.packed[full_tiles * tile_bytes..],
                        bw,
                        rem,
                        &mut tile[..rem],
                    );
                }
                let mut twords = [0u64; 4];
                for (wl, wslot) in twords.iter_mut().enumerate() {
                    let lo = wl * 64;
                    if lo >= tlen {
                        break;
                    }
                    let hi = (lo + 64).min(tlen);
                    let mut bits = 0u64;
                    for (j, &off) in tile[lo..hi].iter().enumerate() {
                        bits |= u64::from(cmp_f64_op(self.decode_off(off), op, threshold)) << j;
                    }
                    *wslot = bits;
                }
                let local_start = row_start.saturating_sub(tile_row0);
                let local_end = (row_end - tile_row0).min(tlen);
                let out_bit_pos = (tile_row0 + local_start) - row_start;
                Self::write_tile256_mask_bits(
                    out_mask,
                    out_bit_pos,
                    &twords,
                    local_start,
                    local_end - local_start,
                );
            }
            self.patch_exceptions_cmp_range(row_start, eff_len, op, threshold, out_mask);
            return;
        }

        let (lb, ub) = self.project_bounds(threshold);
        let end_hi = (self.max_off() as u128) + 1;
        let pred = match op {
            SimdCmpOp::Lt => {
                if lb == 0 {
                    AlpIntPred::AlwaysFalse
                } else if lb >= end_hi {
                    AlpIntPred::AlwaysTrue
                } else {
                    AlpIntPred::Lt(lb as u64)
                }
            }
            SimdCmpOp::Le => {
                if ub == 0 {
                    AlpIntPred::AlwaysFalse
                } else if ub >= end_hi {
                    AlpIntPred::AlwaysTrue
                } else {
                    AlpIntPred::Lt(ub as u64)
                }
            }
            SimdCmpOp::Gt => {
                if ub == 0 {
                    AlpIntPred::AlwaysTrue
                } else if ub >= end_hi {
                    AlpIntPred::AlwaysFalse
                } else {
                    AlpIntPred::Ge(ub as u64)
                }
            }
            SimdCmpOp::Ge => {
                if lb == 0 {
                    AlpIntPred::AlwaysTrue
                } else if lb >= end_hi {
                    AlpIntPred::AlwaysFalse
                } else {
                    AlpIntPred::Ge(lb as u64)
                }
            }
            SimdCmpOp::Eq => {
                if lb == ub {
                    AlpIntPred::AlwaysFalse
                } else if lb == 0 && ub >= end_hi {
                    AlpIntPred::AlwaysTrue
                } else if ub == lb + 1 {
                    AlpIntPred::Eq(lb as u64)
                } else if ub >= end_hi {
                    AlpIntPred::Ge(lb as u64)
                } else {
                    AlpIntPred::InRange(lb as u64, ub as u64)
                }
            }
            SimdCmpOp::Neq => {
                if lb == ub {
                    AlpIntPred::AlwaysTrue
                } else if lb == 0 && ub >= end_hi {
                    AlpIntPred::AlwaysFalse
                } else if ub == lb + 1 {
                    AlpIntPred::Neq(lb as u64)
                } else if ub >= end_hi {
                    AlpIntPred::Lt(lb as u64)
                } else {
                    AlpIntPred::OutRange(lb as u64, ub as u64)
                }
            }
        };

        match pred {
            AlpIntPred::AlwaysFalse => {
                Self::fill_mask_const(false, eff_len, out_mask);
            }
            AlpIntPred::AlwaysTrue => {
                Self::fill_mask_const(true, eff_len, out_mask);
            }
            other => {
                let mut tile = [0u64; 256];
                for t in t_start..t_end {
                    let tile_row0 = t * 256;
                    let tlen = if t < full_tiles { 256 } else { rem };
                    if tlen == 0 {
                        break;
                    }
                    if t < full_tiles {
                        let _ =
                            bitunpack_u64_tile256(&self.packed[t * tile_bytes..], bw, &mut tile);
                    } else {
                        let _ = bitunpack_u64_partial(
                            &self.packed[full_tiles * tile_bytes..],
                            bw,
                            rem,
                            &mut tile[..rem],
                        );
                    }
                    let local_start = row_start.saturating_sub(tile_row0);
                    let local_end = (row_end - tile_row0).min(tlen);
                    let count = local_end - local_start;
                    let out_bit_pos = (tile_row0 + local_start) - row_start;
                    let tile_slice = &tile[..tlen];
                    let w_cnt = tlen.div_ceil(64);
                    let mut twords = [0u64; 4];
                    let mut tmp_words = [0u64; 4];
                    match other {
                        AlpIntPred::Lt(k) => {
                            crate::codec::simd_arch::simd_filter_u64_hw(
                                tile_slice,
                                SimdCmpOp::Lt,
                                k,
                                &mut twords[..w_cnt],
                            );
                        }
                        AlpIntPred::Ge(k) => {
                            crate::codec::simd_arch::simd_filter_u64_hw(
                                tile_slice,
                                SimdCmpOp::Ge,
                                k,
                                &mut twords[..w_cnt],
                            );
                        }
                        AlpIntPred::Eq(k) => {
                            crate::codec::simd_arch::simd_filter_u64_hw(
                                tile_slice,
                                SimdCmpOp::Eq,
                                k,
                                &mut twords[..w_cnt],
                            );
                        }
                        AlpIntPred::Neq(k) => {
                            crate::codec::simd_arch::simd_filter_u64_hw(
                                tile_slice,
                                SimdCmpOp::Neq,
                                k,
                                &mut twords[..w_cnt],
                            );
                        }
                        AlpIntPred::InRange(a, b) => {
                            crate::codec::simd_arch::simd_filter_u64_hw(
                                tile_slice,
                                SimdCmpOp::Ge,
                                a,
                                &mut twords[..w_cnt],
                            );
                            crate::codec::simd_arch::simd_filter_u64_hw(
                                tile_slice,
                                SimdCmpOp::Lt,
                                b,
                                &mut tmp_words[..w_cnt],
                            );
                            crate::codec::simd_arch::simd_bitmask_and_hw(
                                &mut twords[..w_cnt],
                                &tmp_words[..w_cnt],
                            );
                        }
                        AlpIntPred::OutRange(a, b) => {
                            crate::codec::simd_arch::simd_filter_u64_hw(
                                tile_slice,
                                SimdCmpOp::Lt,
                                a,
                                &mut twords[..w_cnt],
                            );
                            crate::codec::simd_arch::simd_filter_u64_hw(
                                tile_slice,
                                SimdCmpOp::Ge,
                                b,
                                &mut tmp_words[..w_cnt],
                            );
                            for (d, &t_w) in twords[..w_cnt].iter_mut().zip(&tmp_words[..w_cnt]) {
                                *d |= t_w;
                            }
                        }
                        AlpIntPred::AlwaysFalse | AlpIntPred::AlwaysTrue => unreachable!(),
                    }
                    Self::write_tile256_mask_bits(
                        out_mask,
                        out_bit_pos,
                        &twords,
                        local_start,
                        count,
                    );
                }
            }
        }

        self.patch_exceptions_cmp_range(row_start, eff_len, op, threshold, out_mask);
    }

    /// Compressed-domain IEEE-754 bit-exact tile-window range filter `lo <= v <= hi` over
    /// `[row_start, row_start + row_len)`.
    pub fn eval_between_mask_range(
        &self,
        row_start: usize,
        row_len: usize,
        lo: f64,
        hi: f64,
        out_mask: &mut [u64],
    ) {
        use crate::query::simd::SimdCmpOp;
        let avail = self.len.saturating_sub(row_start).min(row_len);
        let words_needed = crate::query::simd::bitmask_words(avail);
        let words_out = words_needed.min(out_mask.len());
        out_mask[words_out..].fill(0);
        if avail == 0 || words_out == 0 || lo.is_nan() || hi.is_nan() || lo > hi {
            out_mask[..words_out].fill(0);
            return;
        }
        self.eval_cmp_mask_range(row_start, row_len, SimdCmpOp::Ge, lo, &mut out_mask[..words_out]);
        if words_out <= 512 {
            let mut hi_buf = [0u64; 512];
            self.eval_cmp_mask_range(row_start, row_len, SimdCmpOp::Le, hi, &mut hi_buf[..words_out]);
            crate::codec::simd_arch::simd_bitmask_and_hw(&mut out_mask[..words_out], &hi_buf[..words_out]);
        } else {
            let mut hi_buf = vec![0u64; words_out];
            self.eval_cmp_mask_range(row_start, row_len, SimdCmpOp::Le, hi, &mut hi_buf);
            crate::codec::simd_arch::simd_bitmask_and_hw(&mut out_mask[..words_out], &hi_buf);
        }
    }

    /// Compressed-domain masked/unmasked aggregation `(count, sum, min, max)`:
    /// sums integer FOR offsets in exact `i128` across 256-row L1 stack tiles with ONE single
    /// scaling division + exact exception patching (zero `Vec<f64>` allocation, zero drift!).
    pub fn agg_masked(&self, mask: Option<&[u64]>) -> (u64, f64, f64, f64) {
        if self.len == 0 {
            return (0, 0.0, f64::INFINITY, f64::NEG_INFINITY);
        }
        let monotone = self.is_monotone_i64();
        let bw = self.bit_width;
        let tile_bytes = 32usize * (bw as usize);
        let full_tiles = self.len / 256;
        let rem = self.len % 256;
        let mut tile = [0u64; 256];

        let mut norm_cnt = 0u64;
        let mut sum_off = 0i128;
        let mut min_off = u64::MAX;
        let mut max_off = 0u64;

        let mut exc_cnt = 0u64;
        let mut exc_sum = 0.0f64;
        let mut exc_min = f64::INFINITY;
        let mut exc_max = f64::NEG_INFINITY;
        let mut exc_cursor = 0usize;

        for t in 0..=full_tiles {
            let tile_start = t * 256;
            let count = if t < full_tiles { 256 } else { rem };
            if count == 0 {
                break;
            }
            let tile_end = tile_start + count;
            let base_w = t * 4;

            // Build the 4 active-row bitmask words for this 256-row tile.
            let mut m = [0u64; 4];
            for (wl, slot) in m.iter_mut().enumerate() {
                let lo = wl * 64;
                if lo >= count {
                    break;
                }
                let valid = count - lo;
                let valid_mask = if valid >= 64 {
                    u64::MAX
                } else {
                    (1u64 << valid) - 1
                };
                *slot = match mask {
                    Some(ms) => ms.get(base_w + wl).copied().unwrap_or(0) & valid_mask,
                    None => valid_mask,
                };
            }

            // Exclude masked exceptions from integer tile accumulation and fold them directly.
            while exc_cursor < self.exceptions.len()
                && (self.exceptions[exc_cursor].0 as usize) < tile_end
            {
                let (ei, exc_val) = self.exceptions[exc_cursor];
                exc_cursor += 1;
                let rel = (ei as usize) - tile_start;
                let wl = rel >> 6;
                let bit = 1u64 << (rel & 63);
                if (m[wl] & bit) != 0 {
                    m[wl] &= !bit;
                    exc_cnt += 1;
                    exc_sum += exc_val;
                    if exc_val < exc_min {
                        exc_min = exc_val;
                    }
                    if exc_val > exc_max {
                        exc_max = exc_val;
                    }
                }
            }

            if (m[0] | m[1] | m[2] | m[3]) == 0 {
                continue;
            }

            if bw == 0 {
                let c = (m[0].count_ones()
                    + m[1].count_ones()
                    + m[2].count_ones()
                    + m[3].count_ones()) as u64;
                norm_cnt += c;
                if 0 < min_off {
                    min_off = 0;
                }
                continue;
            }

            if t < full_tiles {
                let _ = bitunpack_u64_tile256(&self.packed[t * tile_bytes..], bw, &mut tile);
            } else {
                let _ = bitunpack_u64_partial(
                    &self.packed[full_tiles * tile_bytes..],
                    bw,
                    rem,
                    &mut tile[..rem],
                );
            }

            if monotone {
                for (wl, &word) in m.iter().enumerate() {
                    if word == 0 {
                        continue;
                    }
                    let base_rel = wl * 64;
                    if word == u64::MAX {
                        let slice = &tile[base_rel..base_rel + 64];
                        if bw <= 57 {
                            let mut local_sum = 0u64;
                            for &x in slice {
                                local_sum += x;
                                if x < min_off {
                                    min_off = x;
                                }
                                if x > max_off {
                                    max_off = x;
                                }
                            }
                            sum_off += local_sum as i128;
                        } else {
                            for &x in slice {
                                sum_off += x as i128;
                                if x < min_off {
                                    min_off = x;
                                }
                                if x > max_off {
                                    max_off = x;
                                }
                            }
                        }
                        norm_cnt += 64;
                    } else {
                        let mut w = word;
                        while w != 0 {
                            let b = w.trailing_zeros() as usize;
                            w &= w - 1;
                            let x = tile[base_rel + b];
                            sum_off += x as i128;
                            if x < min_off {
                                min_off = x;
                            }
                            if x > max_off {
                                max_off = x;
                            }
                            norm_cnt += 1;
                        }
                    }
                }
            } else {
                for (wl, &word) in m.iter().enumerate() {
                    let mut w = word;
                    let base_rel = wl * 64;
                    while w != 0 {
                        let b = w.trailing_zeros() as usize;
                        w &= w - 1;
                        let v = self.decode_off(tile[base_rel + b]);
                        exc_cnt += 1;
                        exc_sum += v;
                        if v < exc_min {
                            exc_min = v;
                        }
                        if v > exc_max {
                            exc_max = v;
                        }
                    }
                }
            }
        }

        let total_cnt = norm_cnt + exc_cnt;
        if total_cnt == 0 {
            return (0, 0.0, f64::INFINITY, f64::NEG_INFINITY);
        }
        if norm_cnt == 0 {
            return (exc_cnt, exc_sum, exc_min, exc_max);
        }
        let total_int: i128 = (norm_cnt as i128) * (self.base as i128) + sum_off;
        let norm_sum = if self.fac == 0 {
            (total_int as f64) / ALP_POW10[self.exp as usize]
        } else {
            ((total_int as f64) * ALP_POW10[self.fac as usize]) / ALP_POW10[self.exp as usize]
        };
        let norm_min = self.decode_off(min_off);
        let norm_max = self.decode_off(max_off);

        let sum = if exc_cnt == 0 {
            norm_sum
        } else {
            norm_sum + exc_sum
        };
        let mn = if exc_min < norm_min {
            exc_min
        } else {
            norm_min
        };
        let mx = if exc_max > norm_max {
            exc_max
        } else {
            norm_max
        };
        (total_cnt, sum, mn, mx)
    }
}

/// Compressed-domain `f64` column representation (SIGMOD '24 ALP + dense fallback):
/// keeps ALP columns bit-packed in RAM (~2 B/row vs 8 B/row) for direct integer-domain filtering
/// and exact `i128` aggregation without materializing `Vec<f64>`.
#[derive(Debug, Clone)]
pub enum DecodedF64Col {
    Alp(AlpF64Col),
    Dense(Vec<f64>),
}

impl DecodedF64Col {
    #[inline]
    pub fn len(&self) -> usize {
        match self {
            DecodedF64Col::Alp(a) => a.len(),
            DecodedF64Col::Dense(v) => v.len(),
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn is_alp(&self) -> bool {
        matches!(self, DecodedF64Col::Alp(_))
    }

    #[inline]
    pub fn get(&self, idx: usize) -> f64 {
        match self {
            DecodedF64Col::Alp(a) => a.get(idx),
            DecodedF64Col::Dense(v) => v.get(idx).copied().unwrap_or(0.0),
        }
    }

    /// Expand to dense `Vec<f64>` (100% bit-exact).
    pub fn to_dense(&self) -> Vec<f64> {
        match self {
            DecodedF64Col::Alp(a) => a.to_dense(),
            DecodedF64Col::Dense(v) => v.clone(),
        }
    }

    /// Compressed-domain / SIMD IEEE-754 bit-exact comparison filter writing a 64-row bitmask.
    pub fn eval_cmp_mask(
        &self,
        op: crate::query::simd::SimdCmpOp,
        threshold: f64,
        out_mask: &mut [u64],
    ) {
        match self {
            DecodedF64Col::Alp(a) => a.eval_cmp_mask(op, threshold, out_mask),
            DecodedF64Col::Dense(v) => {
                let words = crate::query::simd::bitmask_words(v.len()).min(out_mask.len());
                out_mask[words..].fill(0);
                crate::codec::simd_arch::simd_filter_f64_hw(v, op, threshold, out_mask);
            }
        }
    }

    /// Compressed-domain / SIMD masked aggregation returning `(count, sum, min, max)`.
    pub fn agg_masked(&self, mask: Option<&[u64]>) -> (u64, f64, f64, f64) {
        match self {
            DecodedF64Col::Alp(a) => a.agg_masked(mask),
            DecodedF64Col::Dense(v) => {
                if v.is_empty() {
                    return (0, 0.0, f64::INFINITY, f64::NEG_INFINITY);
                }
                match mask {
                    Some(m) => {
                        let (sum, mn, mx, cnt) = crate::query::simd::simd_agg_f64_masked(v, m);
                        (cnt, sum, mn, mx)
                    }
                    None => {
                        let (sum, cnt) = crate::codec::simd_arch::simd_sum_f64_hw(v, None);
                        let (mut mn, mut mx) = crate::query::simd::simd_min_max_f64(v);
                        // Guard against SIMD lane NaN poisoning (e.g. NEON vminq/vmaxq):
                        // if any element is NaN (or +Inf + -Inf), `sum.is_nan()` is guaranteed true.
                        if sum.is_nan() || mn.is_nan() || mx.is_nan() {
                            mn = f64::INFINITY;
                            mx = f64::NEG_INFINITY;
                            for &x in v {
                                if x < mn {
                                    mn = x;
                                }
                                if x > mx {
                                    mx = x;
                                }
                            }
                        }
                        (cnt, sum, mn, mx)
                    }
                }
            }
        }
    }

    pub fn approx_heap_bytes(&self) -> usize {
        match self {
            DecodedF64Col::Alp(a) => a.approx_heap_bytes(),
            DecodedF64Col::Dense(v) => v.len() * 8 + 24,
        }
    }
}

fn parse_alp_f64_col(raw: &[u8]) -> Result<AlpF64Col> {
    let view = parse_alp_f64_col_view(raw)?;
    Ok(AlpF64Col {
        exp: view.exp,
        fac: view.fac,
        base: view.base,
        bit_width: view.bit_width,
        len: view.len,
        packed: std::borrow::Cow::Owned(view.packed.into_owned()),
        exceptions: view.exceptions,
    })
}

fn parse_alp_f64_col_view(raw: &[u8]) -> Result<AlpF64View<'_>> {
    let mut pos = ALP_MAGIC.len();
    let len = varint::decode_u64(raw, &mut pos)? as usize;
    if len > MAX_COL_ROWS {
        return Err(DbError::Codec("ALP f64 column len exceeds cap".into()));
    }
    if pos + 11 > raw.len() {
        return Err(DbError::Codec("truncated ALP f64 header".into()));
    }
    let exp = raw[pos];
    let fac = raw[pos + 1];
    pos += 2;
    if (exp as usize) >= ALP_POW10.len() || (fac as usize) >= ALP_POW10.len() {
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
    let needed_bits = len
        .checked_mul(bit_width as usize)
        .ok_or_else(|| DbError::Codec("ALP bit length overflow".into()))?;
    if plen < needed_bits.div_ceil(8) {
        return Err(DbError::Codec("truncated ALP bitpacked offsets".into()));
    }
    let packed = std::borrow::Cow::Borrowed(&raw[pos..pend]);
    pos = pend;

    let exc_count = varint::decode_u64(raw, &mut pos)? as usize;
    if exc_count > len {
        return Err(DbError::Codec("ALP exception count exceeds len".into()));
    }
    let mut exceptions: Vec<(u32, f64)> = Vec::with_capacity(exc_count.min(65_536));
    let mut strictly_sorted = true;
    let mut prev_ei: Option<u32> = None;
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
        let ei_u32 = ei as u32;
        if let Some(p) = prev_ei
            && ei_u32 <= p
        {
            strictly_sorted = false;
        }
        prev_ei = Some(ei_u32);
        exceptions.push((ei_u32, f64::from_bits(bits)));
    }
    if !strictly_sorted && exceptions.len() > 1 {
        // Stable sort by row index and deduplicate keeping last-write-wins (matching decode_alp_f64).
        let mut indexed: Vec<(u32, usize, f64)> = exceptions
            .into_iter()
            .enumerate()
            .map(|(ord, (r, v))| (r, ord, v))
            .collect();
        indexed.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let mut dedup: Vec<(u32, f64)> = Vec::with_capacity(indexed.len());
        for (r, _, v) in indexed {
            if let Some(last) = dedup.last_mut()
                && last.0 == r
            {
                last.1 = v;
            } else {
                dedup.push((r, v));
            }
        }
        exceptions = dedup;
    }

    Ok(AlpF64ColData {
        exp,
        fac,
        base,
        bit_width,
        len,
        packed,
        exceptions,
    })
}

/// Decode an `f64` column preserving compressed-domain **ALP** (`DecodedF64Col::Alp`) in RAM
/// without unpacking into `Vec<f64>` (~2 B/row vs 8 B/row), falling back cleanly to
/// `DecodedF64Col::Dense` for Chimp128, Byte-Stream Split + LzRans, and legacy Gorilla XOR blocks.
pub fn decode_f64_column_compressed(encoded: &[u8]) -> Result<DecodedF64Col> {
    if encoded.starts_with(F64C_MAGIC) {
        return Ok(DecodedF64Col::Dense(decode_f64_column(encoded)?));
    }
    let raw = lz4::decompress(encoded)?;
    if raw.len() >= ALP_MAGIC.len() && &raw[..ALP_MAGIC.len()] == ALP_MAGIC {
        return Ok(DecodedF64Col::Alp(parse_alp_f64_col(&raw)?));
    }
    Ok(DecodedF64Col::Dense(decode_f64_gorilla_raw(&raw)?))
}

fn decode_f64_gorilla_raw(raw: &[u8]) -> Result<Vec<f64>> {
    let mut pos = 0;
    let len = varint::decode_u64(raw, &mut pos)? as usize;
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
    if len == 1 {
        return Ok(vec![f64::from_bits(first_bits)]);
    }
    let avail_bits = raw.len().saturating_sub(pos).saturating_mul(8);
    if len - 1 > avail_bits {
        return Err(DbError::Codec("truncated Gorilla f64 column".into()));
    }
    let mut out = Vec::with_capacity(len.min(65_536));
    out.push(f64::from_bits(first_bits));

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
    decode_f64_gorilla_raw(&raw)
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

/// Build a frequency-sorted dictionary over `values`: the most frequent strings receive the
/// smallest integer IDs (`0, 1, 2, ...`), maximizing leading-zero runs and minimizing per-block
/// `BP128` bit widths on skewed real-world categorical distributions!
fn build_freq_sorted_dict<'a>(values: &'a [String]) -> (Vec<&'a str>, Vec<u64>) {
    let mut map: HashMap<&'a str, u32> = HashMap::new();
    let mut dict: Vec<&'a str> = Vec::new();
    let mut counts: Vec<u32> = Vec::new();
    let mut raw_ids: Vec<u32> = Vec::with_capacity(values.len());
    for s in values {
        let id = *map.entry(s.as_str()).or_insert_with(|| {
            let next = dict.len() as u32;
            dict.push(s.as_str());
            counts.push(0);
            next
        });
        counts[id as usize] = counts[id as usize].saturating_add(1);
        raw_ids.push(id);
    }
    if dict.len() <= 1 {
        return (dict, raw_ids.into_iter().map(|id| id as u64).collect());
    }
    // Sort descending by frequency (ties broken deterministically by original encounter order).
    let mut order: Vec<usize> = (0..dict.len()).collect();
    order.sort_unstable_by(|&a, &b| counts[b].cmp(&counts[a]).then_with(|| a.cmp(&b)));
    let mut remap = vec![0u64; dict.len()];
    let mut sorted_dict = Vec::with_capacity(dict.len());
    for (new_id, &old_id) in order.iter().enumerate() {
        remap[old_id] = new_id as u64;
        sorted_dict.push(dict[old_id]);
    }
    let ids: Vec<u64> = raw_ids.into_iter().map(|old| remap[old as usize]).collect();
    (sorted_dict, ids)
}

/// Returns `true` if `encoded` is a v1.11.0 `ZDF3` trained Zstd dictionary tiled string block.
#[inline]
pub fn is_zdf3_string_column(encoded: &[u8]) -> bool {
    encoded.starts_with(ZDF3_COL_MAGIC)
}

/// Returns `true` if `encoded` is a v1.11.0 `FDBP` frequency-sorted dictionary + `BP128` IDs block.
#[inline]
pub fn is_fdbp_string_column(encoded: &[u8]) -> bool {
    encoded.starts_with(FDBP_COL_MAGIC)
}

/// Encode a dictionary-coded string column using **Frequency-Sorted Dictionary + SIMD `BP128` IDs**
/// (`\x00FDBP` v1 format with CRC32C integrity check).
fn encode_fdbp_from_parts(dict: &[&str], ids: &[u64]) -> Vec<u8> {
    let mut dict_raw = Vec::with_capacity(dict.len() * 16 + 8);
    varint::encode_u64(dict.len() as u64, &mut dict_raw);
    for &s in dict {
        varint::encode_u64(s.len() as u64, &mut dict_raw);
        dict_raw.extend_from_slice(s.as_bytes());
    }
    let (dict_flags, dict_payload) = if dict_raw.len() >= 128
        && let Ok(z) = zstd::bulk::compress(&dict_raw, 3)
        && z.len() < dict_raw.len()
    {
        (1u8, z)
    } else {
        (0u8, dict_raw.clone())
    };
    let bp_ids = bp128::encode_bp128_u64(ids);

    // Layout: [magic 5B][ver 1B][flags 1B][num_rows 4B][dict_raw_len 4B][dict_comp_len 4B]
    //         [dict_payload][bp_ids][crc32c 4B]
    let total = FDBP_COL_MAGIC.len() + 14 + dict_payload.len() + bp_ids.len() + 4;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(FDBP_COL_MAGIC);
    out.push(1u8);
    out.push(dict_flags);
    out.extend_from_slice(&(ids.len() as u32).to_le_bytes());
    out.extend_from_slice(&(dict_raw.len() as u32).to_le_bytes());
    out.extend_from_slice(&(dict_payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&dict_payload);
    out.extend_from_slice(&bp_ids);
    let csum = crc32c(&out);
    out.extend_from_slice(&csum.to_le_bytes());
    out
}

/// Explicitly encode `values` using Frequency-Sorted Dictionary Coding + SIMD `BP128` IDs (`FDBP`).
pub fn encode_string_column_freq_dict_bp128(values: &[String]) -> Vec<u8> {
    if values.is_empty() {
        return encode_fdbp_from_parts(&[], &[]);
    }
    let (dict, ids) = build_freq_sorted_dict(values);
    encode_fdbp_from_parts(&dict, &ids)
}

/// Encode a high-cardinality string column (`URL`, `Referer`, `prompt`, `tool_args`, `attributes`)
/// using **Trained Zstd Dictionary Tiled Blocks (`ZDF3`)**:
/// - Samples strings across the column to train a 16–32 KiB Zstd dictionary (`zstd::dict::from_samples`)
///   so repetitive prefixes, URL templates, JSON keys, and prompt structures compress 15–40% smaller
///   than plain Zstd/LZ4!
/// - Compresses each `tile_rows`-sized tile independently with the shared trained dictionary,
///   keeping per-tile random access (`decode_string_column_at_indices`) fast without decoding the
///   whole column!
pub fn encode_string_column_zdf3(
    values: &[String],
    tile_rows: usize,
    zstd_level: i32,
) -> Result<Vec<u8>> {
    if values.len() > MAX_COL_ROWS {
        return Err(DbError::Codec("ZDF3 string column len exceeds MAX_COL_ROWS".into()));
    }
    let n = values.len();
    let t_rows = tile_rows.clamp(16, 65_536);
    let num_tiles = n.div_ceil(t_rows);

    // 1. Sample up to 1,024 evenly-spaced strings to train a 16–32 KiB Zstd dictionary, then
    //    cost-verify on up to 4 sample tiles so we keep the trained dictionary whenever it beats
    //    plain per-tile Zstd (net of compressed dictionary size!) and automatically downsize or
    //    omit it on degenerate single-template columns.
    const MAX_SAMPLES: usize = 1024;
    const MAX_SAMPLE_ITEM_BYTES: usize = 2048;
    const MAX_SAMPLE_TOTAL_BYTES: usize = 1024 * 1024;
    let total_raw_est: usize = values.iter().map(|s| s.len() + 2).sum();
    let mut dict_raw: Vec<u8> = Vec::new();
    let mut dict_comp: Vec<u8> = Vec::new();

    if n >= 16 && num_tiles >= 4 {
        let step = (n / MAX_SAMPLES).max(1);
        let mut samples: Vec<&[u8]> = Vec::with_capacity(MAX_SAMPLES.min(n));
        let mut total_sample_bytes = 0usize;
        let mut i = 0usize;
        while i < n && samples.len() < MAX_SAMPLES {
            let b = values[i].as_bytes();
            let take = b.len().min(MAX_SAMPLE_ITEM_BYTES);
            if take >= 16 && total_sample_bytes.saturating_add(take) <= MAX_SAMPLE_TOTAL_BYTES {
                samples.push(&b[..take]);
                total_sample_bytes += take;
            }
            i += step;
        }
        if samples.len() >= 16 && total_sample_bytes >= 8 * 1024 {
            // Prepare up to 4 evenly-spaced sample tiles to measure true net dictionary gain.
            let probe_tiles = num_tiles.min(4);
            let mut sample_tile_bufs: Vec<Vec<u8>> = Vec::with_capacity(probe_tiles);
            for p in 0..probe_tiles {
                let tidx = (p * num_tiles) / probe_tiles;
                let s0 = tidx * t_rows;
                let s1 = (s0 + t_rows).min(n);
                let mut tb = Vec::new();
                for s in &values[s0..s1] {
                    varint::encode_u64(s.len() as u64, &mut tb);
                    tb.extend_from_slice(s.as_bytes());
                }
                sample_tile_bufs.push(tb);
            }
            let mut plain_comp = zstd::bulk::Compressor::new(zstd_level)
                .map_err(|e| DbError::Codec(format!("ZDF3 probe Compressor error: {e}")))?;
            let mut plain_sample_bytes = 0usize;
            for tb in &sample_tile_bufs {
                plain_sample_bytes += plain_comp
                    .compress(tb)
                    .map_err(|e| DbError::Codec(format!("ZDF3 probe compress error: {e}")))?
                    .len();
            }
            let mut best_est_total = (plain_sample_bytes * num_tiles) / probe_tiles;

            let primary_target = if total_raw_est >= 256 * 1024 && total_sample_bytes >= 64 * 1024 {
                (total_raw_est / 16).clamp(16 * 1024, 32 * 1024)
            } else {
                (total_sample_bytes / 8)
                    .min(total_raw_est / 10)
                    .clamp(4 * 1024, 16 * 1024)
            };
            let mut candidates = [primary_target, 0usize];
            if primary_target > 8 * 1024 {
                candidates[1] = 8 * 1024;
            }
            for &cand_target in &candidates {
                if cand_target == 0 {
                    continue;
                }
                let Ok(d) = zstd::dict::from_samples(&samples, cand_target) else {
                    continue;
                };
                if d.is_empty() || d.len() > MAX_ZDF3_DICT_BYTES {
                    continue;
                }
                let Ok(dc) = zstd::bulk::compress(&d, zstd_level.max(9)) else {
                    continue;
                };
                let Ok(cd) = zstd::dict::EncoderDictionary::try_copy(&d, zstd_level) else {
                    continue;
                };
                let Ok(mut dcomp) = zstd::bulk::Compressor::with_prepared_dictionary(&cd) else {
                    continue;
                };
                let mut dict_sample_bytes = 0usize;
                let mut ok = true;
                for tb in &sample_tile_bufs {
                    match dcomp.compress(tb) {
                        Ok(cz) => dict_sample_bytes += cz.len(),
                        Err(_) => {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok {
                    let est_total = dc.len() + (dict_sample_bytes * num_tiles) / probe_tiles;
                    if est_total < best_est_total {
                        best_est_total = est_total;
                        dict_raw = d;
                        dict_comp = dc;
                    }
                }
            }
        }
    }

    let cdict = if !dict_raw.is_empty() {
        Some(
            zstd::dict::EncoderDictionary::try_copy(&dict_raw, zstd_level)
                .map_err(|e| DbError::Codec(format!("ZDF3 EncoderDictionary error: {e}")))?,
        )
    } else {
        None
    };

    let mut comp = match &cdict {
        Some(cd) => zstd::bulk::Compressor::with_prepared_dictionary(cd)
            .map_err(|e| DbError::Codec(format!("ZDF3 Compressor init error: {e}")))?,
        None => zstd::bulk::Compressor::new(zstd_level)
            .map_err(|e| DbError::Codec(format!("ZDF3 Compressor init error: {e}")))?,
    };

    let mut tile_descs: Vec<(u32, u32, u32)> = Vec::with_capacity(num_tiles);
    let mut tile_payloads: Vec<u8> = Vec::new();
    let mut tile_raw = Vec::new();
    let mut total_raw = 0usize;

    for chunk in values.chunks(t_rows) {
        tile_raw.clear();
        for s in chunk {
            varint::encode_u64(s.len() as u64, &mut tile_raw);
            tile_raw.extend_from_slice(s.as_bytes());
        }
        total_raw = total_raw.saturating_add(tile_raw.len());
        if total_raw > MAX_COL_DECOMPRESSED_BYTES {
            return Err(DbError::Codec(
                "ZDF3 string column exceeds MAX_COL_DECOMPRESSED_BYTES".into(),
            ));
        }
        let cz = comp
            .compress(&tile_raw)
            .map_err(|e| DbError::Codec(format!("ZDF3 tile compress error: {e}")))?;
        let raw_len = u32::try_from(tile_raw.len())
            .map_err(|_| DbError::Codec("ZDF3 tile raw_len overflow".into()))?;
        let comp_len = u32::try_from(cz.len())
            .map_err(|_| DbError::Codec("ZDF3 tile comp_len overflow".into()))?;
        let tcrc = crc32c(&cz);
        tile_descs.push((raw_len, comp_len, tcrc));
        tile_payloads.extend_from_slice(&cz);
    }

    // Header: [magic 5B][ver 1B][num_rows 4B][tile_rows 4B][num_tiles 4B]
    //         [dict_raw_len 4B][dict_comp_len 4B] = 26B
    let total_size = 26 + num_tiles * 12 + dict_comp.len() + tile_payloads.len() + 4;
    let mut out = Vec::with_capacity(total_size);
    out.extend_from_slice(ZDF3_COL_MAGIC);
    out.push(1u8);
    out.extend_from_slice(&(n as u32).to_le_bytes());
    out.extend_from_slice(&(t_rows as u32).to_le_bytes());
    out.extend_from_slice(&(num_tiles as u32).to_le_bytes());
    out.extend_from_slice(&(dict_raw.len() as u32).to_le_bytes());
    out.extend_from_slice(&(dict_comp.len() as u32).to_le_bytes());
    for (rl, cl, tcrc) in tile_descs {
        out.extend_from_slice(&rl.to_le_bytes());
        out.extend_from_slice(&cl.to_le_bytes());
        out.extend_from_slice(&tcrc.to_le_bytes());
    }
    out.extend_from_slice(&dict_comp);
    out.extend_from_slice(&tile_payloads);
    let stream_crc = crc32c(&out);
    out.extend_from_slice(&stream_crc.to_le_bytes());
    Ok(out)
}

/// Inspect the raw trained Zstd dictionary byte size stored in a `ZDF3` block (returns `None` if
/// `encoded` is not a valid `ZDF3` header).
#[inline]
pub fn zdf3_dict_raw_len(encoded: &[u8]) -> Option<usize> {
    if encoded.len() < 26 || !encoded.starts_with(ZDF3_COL_MAGIC) {
        return None;
    }
    Some(u32::from_le_bytes(encoded[18..22].try_into().unwrap()) as usize)
}

/// Fast-decode string columnar encoder for hot `.tseg` / `SA02` blocks:
/// uses Frequency-Sorted Dictionary+RLE/BP128+LZ4 for low-cardinality strings and FSST (O(1)
/// random access!) or LZ4 for high-cardinality strings — skipping slow scalar `lz4_hc` /
/// `lz_rans_encode` so both segment flushes and cold queries run 5–10× faster!
pub fn encode_string_column_fast_fsst(values: &[String]) -> Vec<u8> {
    let mut raw = Vec::new();
    varint::encode_u64(values.len() as u64, &mut raw);
    if values.is_empty() {
        return lz4::compress(&raw);
    }
    let (dict, ids) = build_freq_sorted_dict(values);
    let use_dict = dict.len() * 10 <= values.len() * 7 || dict.len() <= 256;
    if use_dict {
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
        let used_rle = runs * 3 <= values.len() && values.len() >= 16;
        if used_rle {
            raw.push(2u8);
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
            raw.push(1u8);
            varint::encode_u64(dict.len() as u64, &mut raw);
            for s in &dict {
                varint::encode_u64(s.len() as u64, &mut raw);
                raw.extend_from_slice(s.as_bytes());
            }
            raw.push(bit_width);
            let packed = bitpack_u64(&ids, bit_width);
            raw.extend_from_slice(&packed);
        }
        let mut best = lz4::compress(&raw);
        if !used_rle && values.len() >= 128 && dict.len() >= 8 {
            let fdbp = encode_fdbp_from_parts(&dict, &ids);
            if fdbp.len() < best.len() {
                best = fdbp;
            }
        }
        best
    } else {
        raw.push(0u8);
        for s in values {
            varint::encode_u64(s.len() as u64, &mut raw);
            raw.extend_from_slice(s.as_bytes());
        }
        let mut best = lz4::compress(&raw);
        if values.len() >= 8 && raw.len() >= 256 && raw.len() <= 4 * 1024 * 1024 {
            let refs: Vec<&[u8]> = values.iter().map(|s| s.as_bytes()).collect();
            let fsst_block = fsst::encode_fsst_string_block(&refs);
            let fsst_total = FSST_COL_MAGIC.len() + fsst_block.len();
            // Prefer FSST whenever it beats LZ4 OR stays within 10% of LZ4 while compressing
            // raw strings — unlocking 2×–4× smaller RAM & compressed-domain `=`/`IN`/`GROUP BY`!
            if fsst_total < best.len()
                || (fsst_total * 10 <= best.len() * 11 && fsst_total * 10 < raw.len() * 9)
            {
                let mut framed = Vec::with_capacity(fsst_total);
                framed.extend_from_slice(FSST_COL_MAGIC);
                framed.extend_from_slice(&fsst_block);
                best = framed;
            }
        }
        best
    }
}

/// Profile-aware string columnar encoder (100% backwards-compatible with [`decode_string_column_dict`]).
pub fn encode_string_column_with_profile(values: &[String], profile: CompressionProfile) -> Vec<u8> {
    let mut raw = Vec::new();
    varint::encode_u64(values.len() as u64, &mut raw);
    if values.is_empty() {
        return lz4::compress(&raw);
    }

    // Build frequency-sorted dictionary (smallest IDs assigned to most frequent strings!)
    let (dict, ids) = build_freq_sorted_dict(values);

    let use_dict = dict.len() * 10 <= values.len() * 7 || dict.len() <= 256;
    let mut used_rle = false;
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
            used_rle = true;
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
            raw.push(1u8); // Mode 1: Frequency-Sorted Dictionary + BitPacked IDs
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
    if use_dict && !used_rle && values.len() >= 128 && dict.len() >= 8 {
        let fdbp = encode_fdbp_from_parts(&dict, &ids);
        if fdbp.len() < best.len() {
            best = fdbp;
        }
    }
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
    // v1.11.0: Trained Zstd Dictionary tiled string blocks (`ZDF3`) for high-cardinality strings!
    if !use_dict
        && profile != CompressionProfile::Fast
        && values.len() >= 32
        && raw.len() >= 1024
        && raw.len() <= 32 * 1024 * 1024
    {
        let zlevel = if profile == CompressionProfile::MaxRatio { 6 } else { 3 };
        if let Ok(zdf3) = encode_string_column_zdf3(values, ZDF3_DEFAULT_TILE_ROWS, zlevel)
            && zdf3.len() < best.len()
        {
            best = zdf3;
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

/// Compressed-domain FSST string column kept compressed in RAM (Pillar 2, v1.2.0):
/// - `2×–4×` smaller in the column buffer pool than `Vec<String>` (ZERO per-row heap mallocs!)
/// - Evaluates `=`, `!=`, `IN`, `STARTSWITH`, and `GROUP BY` directly on compressed FSST byte
///   slices, late-materializing UTF-8 strings ONLY for winning rows or unique group keys!
#[derive(Debug, Clone)]
pub struct FsstStringCol {
    pub table: Arc<fsst::FsstTable>,
    pub offsets: Vec<u32>,
    pub data: Vec<u8>,
}

impl FsstStringCol {
    #[inline]
    pub fn len(&self) -> usize {
        self.offsets.len().saturating_sub(1)
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn compressed_slice(&self, i: usize) -> &[u8] {
        if i + 1 >= self.offsets.len() {
            return &[];
        }
        let s = self.offsets[i] as usize;
        let e = self.offsets[i + 1] as usize;
        &self.data[s..e]
    }

    #[inline]
    pub fn decompress_slice_to_string(&self, slice: &[u8]) -> String {
        match self.table.decompress_str(slice, MAX_COL_DECOMPRESSED_BYTES) {
            Ok(bytes) => String::from_utf8(bytes)
                .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()),
            Err(_) => String::new(),
        }
    }

    #[inline]
    pub fn get_owned(&self, i: usize) -> String {
        self.decompress_slice_to_string(self.compressed_slice(i))
    }

    /// Zero-decompression compressed-domain equality filter (`a == b <=> compress(a) == compress(b)`).
    pub fn eval_eq_mask(&self, target: &str, eq: bool, mask_out: &mut [u64]) {
        let n = self.len();
        let needle = self.table.compress_str(target.as_bytes());
        let nlen = needle.len();
        let offs = &self.offsets;
        let data = &self.data;
        for (w_idx, slot) in mask_out.iter_mut().enumerate() {
            let base = w_idx * 64;
            if base >= n {
                *slot = 0;
                continue;
            }
            let end = (base + 64).min(n);
            let mut bits = 0u64;
            for idx in base..end {
                let s = offs[idx] as usize;
                let e = offs[idx + 1] as usize;
                let is_eq = (e - s) == nlen && &data[s..e] == needle.as_slice();
                let hit = if eq { is_eq } else { !is_eq };
                bits |= u64::from(hit) << (idx - base);
            }
            *slot = bits;
        }
    }

    /// Zero-decompression compressed-domain `IN` / `NOT IN` bitmask filter!
    pub fn eval_in_mask(&self, targets: &HashSet<String>, negated: bool, mask_out: &mut [u64]) {
        let n = self.len();
        if targets.is_empty() {
            if negated {
                let ones = crate::query::simd::bitmask_all_ones(n);
                let len = mask_out.len().min(ones.len());
                mask_out[..len].copy_from_slice(&ones[..len]);
            } else {
                mask_out.fill(0);
            }
            return;
        }
        let offs = &self.offsets;
        let data = &self.data;
        if targets.len() <= 8 {
            let needles: Vec<Vec<u8>> = targets
                .iter()
                .map(|s| self.table.compress_str(s.as_bytes()))
                .collect();
            for (w_idx, slot) in mask_out.iter_mut().enumerate() {
                let base = w_idx * 64;
                if base >= n {
                    *slot = 0;
                    continue;
                }
                let end = (base + 64).min(n);
                let mut bits = 0u64;
                for idx in base..end {
                    let sl = &data[offs[idx] as usize..offs[idx + 1] as usize];
                    let found = needles.iter().any(|nd| nd.as_slice() == sl);
                    bits |= u64::from(found ^ negated) << (idx - base);
                }
                *slot = bits;
            }
        } else {
            let needles: HashSet<Vec<u8>> = targets
                .iter()
                .map(|s| self.table.compress_str(s.as_bytes()))
                .collect();
            for (w_idx, slot) in mask_out.iter_mut().enumerate() {
                let base = w_idx * 64;
                if base >= n {
                    *slot = 0;
                    continue;
                }
                let end = (base + 64).min(n);
                let mut bits = 0u64;
                for idx in base..end {
                    let sl = &data[offs[idx] as usize..offs[idx + 1] as usize];
                    let found = needles.contains(sl);
                    bits |= u64::from(found ^ negated) << (idx - base);
                }
                *slot = bits;
            }
        }
    }

    /// Sound compressed-domain `STARTSWITH` filter: rejects non-matching rows directly on the
    /// provably boundary-safe compressed prefix (`i + 8 <= prefix.len()`), then verifies ONLY
    /// surviving rows via zero-allocation streaming prefix decode (`<= prefix.len()` bytes)!
    pub fn eval_starts_with_mask(&self, prefix: &str, negated: bool, mask_out: &mut [u64]) {
        let n = self.len();
        let pb = prefix.as_bytes();
        if pb.is_empty() {
            if negated {
                mask_out.fill(0);
            } else {
                let ones = crate::query::simd::bitmask_all_ones(n);
                let len = mask_out.len().min(ones.len());
                mask_out[..len].copy_from_slice(&ones[..len]);
            }
            return;
        }
        let safe_pfx = self.table.compress_safe_prefix(pb);
        let offs = &self.offsets;
        let data = &self.data;
        for (w_idx, slot) in mask_out.iter_mut().enumerate() {
            let base = w_idx * 64;
            if base >= n {
                *slot = 0;
                continue;
            }
            let end = (base + 64).min(n);
            let mut bits = 0u64;
            for idx in base..end {
                let sl = &data[offs[idx] as usize..offs[idx + 1] as usize];
                let hit = (safe_pfx.is_empty() || sl.starts_with(&safe_pfx))
                    && self.table.decompress_prefix_matches(sl, pb);
                bits |= u64::from(hit ^ negated) << (idx - base);
            }
            *slot = bits;
        }
    }

    /// Zero-decompression DaMoN '26 FSST symbol-automaton `LIKE`/`ILIKE` bitmask evaluator
    /// with optional `active_mask` short-circuiting and graceful fallback to reusable-buffer
    /// decompression when [`fsst::FsstPatternDfa::compile`] returns `None`.
    pub fn eval_like_dfa_mask(
        &self,
        pattern: &str,
        case_insensitive: bool,
        active_mask: Option<&[u64]>,
        out_mask: &mut [u64],
    ) {
        self.eval_like_dfa_mask_ex(pattern, case_insensitive, false, active_mask, out_mask);
    }

    /// Extended FSST symbol-automaton `LIKE`/`ILIKE`/`NOT LIKE`/`NOT ILIKE` bitmask evaluator.
    pub fn eval_like_dfa_mask_ex(
        &self,
        pattern: &str,
        case_insensitive: bool,
        negated: bool,
        active_mask: Option<&[u64]>,
        out_mask: &mut [u64],
    ) {
        self.eval_like_dfa_mask_with_escape(
            pattern,
            case_insensitive,
            negated,
            Some('\\'),
            active_mask,
            out_mask,
        );
    }

    /// Configurable-escape FSST symbol-automaton `LIKE`/`ILIKE` bitmask evaluator (`escape = None`
    /// for ANSI SQL literal backslashes, `Some('\\')` for escaped substring patterns).
    pub fn eval_like_dfa_mask_with_escape(
        &self,
        pattern: &str,
        case_insensitive: bool,
        negated: bool,
        escape: Option<char>,
        active_mask: Option<&[u64]>,
        out_mask: &mut [u64],
    ) {
        let n = self.len();
        if n == 0 || out_mask.is_empty() {
            out_mask.fill(0);
            return;
        }
        if let Some(dfa) =
            fsst::FsstPatternDfa::compile_with_escape(&self.table, pattern, case_insensitive, escape)
        {
            if dfa.always_accept() {
                if negated {
                    out_mask.fill(0);
                    return;
                }
                for (w_idx, slot) in out_mask.iter_mut().enumerate() {
                    let base = w_idx * 64;
                    if base >= n {
                        *slot = 0;
                        continue;
                    }
                    let valid = n - base;
                    let valid_mask = if valid >= 64 {
                        u64::MAX
                    } else {
                        (1u64 << valid) - 1
                    };
                    *slot = match active_mask {
                        Some(act) => act.get(w_idx).copied().unwrap_or(0) & valid_mask,
                        None => valid_mask,
                    };
                }
                return;
            }

            let offs = &self.offsets;
            let data = &self.data;
            let mut scratch: Vec<u8> = Vec::new();
            let mut match_row = |sl: &[u8]| -> bool {
                let raw_hit = match dfa.matches_compressed_unicode_safe(sl) {
                    Some(h) => h,
                    None => {
                        self.table
                            .decompress_into(sl, &mut scratch, MAX_COL_DECOMPRESSED_BYTES)
                            .is_ok()
                            && std::str::from_utf8(&scratch).is_ok_and(|s| {
                                fsst::sql_like_match_with_escape(
                                    s,
                                    pattern,
                                    case_insensitive,
                                    escape,
                                )
                            })
                    }
                };
                raw_hit ^ negated
            };
            for (w_idx, slot) in out_mask.iter_mut().enumerate() {
                let base = w_idx * 64;
                if base >= n {
                    *slot = 0;
                    continue;
                }
                let end = (base + 64).min(n);
                let valid = end - base;
                if let Some(act) = active_mask {
                    let valid_mask = if valid >= 64 {
                        u64::MAX
                    } else {
                        (1u64 << valid) - 1
                    };
                    let mut aw = act.get(w_idx).copied().unwrap_or(0) & valid_mask;
                    if aw == 0 {
                        *slot = 0;
                        continue;
                    }
                    let mut bits = 0u64;
                    if aw == u64::MAX {
                        for idx in base..end {
                            let sl = &data[offs[idx] as usize..offs[idx + 1] as usize];
                            let hit = match_row(sl);
                            bits |= u64::from(hit) << (idx - base);
                        }
                    } else {
                        while aw != 0 {
                            let b = aw.trailing_zeros() as usize;
                            aw &= aw - 1;
                            let idx = base + b;
                            let sl = &data[offs[idx] as usize..offs[idx + 1] as usize];
                            let hit = match_row(sl);
                            bits |= u64::from(hit) << b;
                        }
                    }
                    *slot = bits;
                } else {
                    let mut bits = 0u64;
                    for idx in base..end {
                        let sl = &data[offs[idx] as usize..offs[idx + 1] as usize];
                        let hit = match_row(sl);
                        bits |= u64::from(hit) << (idx - base);
                    }
                    *slot = bits;
                }
            }
            return;
        }

        // Graceful fallback: reusable-buffer decompression honoring `active_mask`.
        self.eval_like_mask_active(
            &|s| fsst::sql_like_match_with_escape(s, pattern, case_insensitive, escape) ^ negated,
            active_mask,
            out_mask,
        );
    }

    /// Reusable-buffer `LIKE` / `Regex` matcher honoring an optional `active_mask`
    /// (skips decompression completely for rows pruned by earlier `AND` conjuncts!).
    pub fn eval_like_mask_active(
        &self,
        matcher: &dyn Fn(&str) -> bool,
        active_mask: Option<&[u64]>,
        mask_out: &mut [u64],
    ) {
        let n = self.len();
        let offs = &self.offsets;
        let data = &self.data;
        let mut scratch: Vec<u8> = Vec::with_capacity(256);
        for (w_idx, slot) in mask_out.iter_mut().enumerate() {
            let base = w_idx * 64;
            if base >= n {
                *slot = 0;
                continue;
            }
            let end = (base + 64).min(n);
            let valid = end - base;
            if let Some(act) = active_mask {
                let valid_mask = if valid >= 64 {
                    u64::MAX
                } else {
                    (1u64 << valid) - 1
                };
                let mut aw = act.get(w_idx).copied().unwrap_or(0) & valid_mask;
                if aw == 0 {
                    *slot = 0;
                    continue;
                }
                let mut bits = 0u64;
                while aw != 0 {
                    let b = aw.trailing_zeros() as usize;
                    aw &= aw - 1;
                    let idx = base + b;
                    let sl = &data[offs[idx] as usize..offs[idx + 1] as usize];
                    let hit = self
                        .table
                        .decompress_into(sl, &mut scratch, MAX_COL_DECOMPRESSED_BYTES)
                        .is_ok()
                        && std::str::from_utf8(&scratch).is_ok_and(matcher);
                    bits |= u64::from(hit) << b;
                }
                *slot = bits;
            } else {
                let mut bits = 0u64;
                for idx in base..end {
                    let sl = &data[offs[idx] as usize..offs[idx + 1] as usize];
                    let hit = self
                        .table
                        .decompress_into(sl, &mut scratch, MAX_COL_DECOMPRESSED_BYTES)
                        .is_ok()
                        && std::str::from_utf8(&scratch).is_ok_and(matcher);
                    bits |= u64::from(hit) << (idx - base);
                }
                *slot = bits;
            }
        }
    }

    /// Reusable-buffer `LIKE` / `Regex` matcher (ZERO per-row heap allocations!).
    pub fn eval_like_mask(&self, matcher: &dyn Fn(&str) -> bool, mask_out: &mut [u64]) {
        self.eval_like_mask_active(matcher, None, mask_out);
    }

    pub fn approx_heap_bytes(&self) -> usize {
        self.offsets.len() * 4 + self.data.len() + 2048
    }
}

/// Zero-allocation compressed-domain string column representation (DuckDB/Velox/FSST/BtrBlocks):
/// - `Dict`: categorical columns (`model`, `agent_name`, `provider`, `tool_name`) as `dict + Vec<u32>`
/// - `DictRle`: clustered/sorted categorical columns (`project_id`, `model`) kept RLE-encoded for
///   O(runs) filtering & aggregation and `10×–100×` smaller RAM!
/// - `Fsst`: high-cardinality columns (`user_id`, `session_id`, URLs, prompts) kept FSST-compressed
///   in RAM with zero-decompression `=`, `!=`, `IN`, `STARTSWITH`, and `GROUP BY`!
/// - `Direct`: uncompressed fallback for tiny/incompressible columns.
#[derive(Debug, Clone)]
pub enum DecodedStringCol {
    Dict {
        dict: Vec<String>,
        ids: Vec<u32>,
    },
    DictRle {
        dict: Vec<String>,
        run_ids: Vec<u32>,
        run_ends: Vec<u32>,
        len: usize,
    },
    Fsst(FsstStringCol),
    Direct(Vec<String>),
}

impl DecodedStringCol {
    #[inline]
    pub fn len(&self) -> usize {
        match self {
            DecodedStringCol::Dict { ids, .. } => ids.len(),
            DecodedStringCol::DictRle { len, .. } => *len,
            DecodedStringCol::Fsst(f) => f.len(),
            DecodedStringCol::Direct(v) => v.len(),
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn get(&self, i: usize) -> Cow<'_, str> {
        match self {
            DecodedStringCol::Dict { dict, ids } => Cow::Borrowed(
                ids.get(i)
                    .and_then(|&id| dict.get(id as usize))
                    .map(|s| s.as_str())
                    .unwrap_or(""),
            ),
            DecodedStringCol::DictRle {
                dict,
                run_ids,
                run_ends,
                ..
            } => {
                let ridx = if run_ids.len() == 1 {
                    0
                } else {
                    run_ends.partition_point(|&e| (e as usize) <= i)
                };
                Cow::Borrowed(
                    run_ids
                        .get(ridx)
                        .and_then(|&id| dict.get(id as usize))
                        .map(|s| s.as_str())
                        .unwrap_or(""),
                )
            }
            DecodedStringCol::Fsst(f) => Cow::Owned(f.get_owned(i)),
            DecodedStringCol::Direct(v) => {
                Cow::Borrowed(v.get(i).map(|s| s.as_str()).unwrap_or(""))
            }
        }
    }

    /// Compressed-domain equality filter (`Dict` SIMD, `DictRle` O(runs), `Fsst` compressed-bytes,
    /// `Direct` Umbra 4-byte prefix fast-reject) into a 64-row packed bitmask.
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
            DecodedStringCol::DictRle {
                dict,
                run_ids,
                run_ends,
                ..
            } => {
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
                        mask_out.fill(0);
                        let mut start = 0usize;
                        for (&rid, &end_u32) in run_ids.iter().zip(run_ends.iter()) {
                            let end = end_u32 as usize;
                            if (rid == tid) == eq {
                                set_bitmask_range(mask_out, start, end);
                            }
                            start = end;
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
            DecodedStringCol::Fsst(f) => f.eval_eq_mask(target, eq, mask_out),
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

    /// Compressed-domain `IN` / `NOT IN` filter (`Dict`/`DictRle` dict-once, `Fsst` compressed-bytes).
    pub fn eval_in_mask(&self, set: &HashSet<String>, negated: bool, mask_out: &mut [u64]) {
        match self {
            DecodedStringCol::Fsst(f) => f.eval_in_mask(set, negated, mask_out),
            _ => self.eval_like_mask(&|s| set.contains(s) ^ negated, mask_out),
        }
    }

    /// Compressed-domain case-sensitive `STARTSWITH` filter (`Fsst` boundary-safe prefix pre-filter).
    pub fn eval_starts_with_mask(&self, prefix: &str, negated: bool, mask_out: &mut [u64]) {
        match self {
            DecodedStringCol::Fsst(f) => f.eval_starts_with_mask(prefix, negated, mask_out),
            _ => self.eval_like_mask(&|s| s.starts_with(prefix) ^ negated, mask_out),
        }
    }

    /// Pattern-aware compressed-domain `LIKE`/`ILIKE` bitmask filter:
    /// - `Fsst`: zero-decompression [`fsst::FsstPatternDfa`] symbol-automaton (`active_mask` aware!)
    /// - `Dict` / `DictRle`: dict-once evaluation + O(runs) bitmask fill
    /// - `Direct`: `active_mask`-pruned scan
    pub fn eval_like_pattern_mask(
        &self,
        pattern: &str,
        case_insensitive: bool,
        negated: bool,
        active_mask: Option<&[u64]>,
        mask_out: &mut [u64],
    ) {
        self.eval_like_pattern_mask_with_escape(
            pattern,
            case_insensitive,
            negated,
            Some('\\'),
            active_mask,
            mask_out,
        );
    }

    pub fn eval_like_pattern_mask_with_escape(
        &self,
        pattern: &str,
        case_insensitive: bool,
        negated: bool,
        escape: Option<char>,
        active_mask: Option<&[u64]>,
        mask_out: &mut [u64],
    ) {
        match self {
            DecodedStringCol::Fsst(f) => {
                f.eval_like_dfa_mask_with_escape(
                    pattern,
                    case_insensitive,
                    negated,
                    escape,
                    active_mask,
                    mask_out,
                );
            }
            _ => {
                self.eval_like_mask(
                    &|s| {
                        fsst::sql_like_match_with_escape(s, pattern, case_insensitive, escape)
                            ^ negated
                    },
                    mask_out,
                );
                if let Some(act) = active_mask {
                    crate::query::simd::simd_bitmask_and(mask_out, act);
                    if mask_out.len() > act.len() {
                        mask_out[act.len()..].fill(0);
                    }
                }
            }
        }
    }

    /// Dict-Once / O(runs) RLE / reusable-buffer FSST `LIKE` / `ILIKE` vectorized bitmask filter!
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
            DecodedStringCol::DictRle {
                dict,
                run_ids,
                run_ends,
                ..
            } => {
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
                mask_out.fill(0);
                let mut start = 0usize;
                for (&rid, &end_u32) in run_ids.iter().zip(run_ends.iter()) {
                    let end = end_u32 as usize;
                    if dict_hit[rid as usize] {
                        set_bitmask_range(mask_out, start, end);
                    }
                    start = end;
                }
            }
            DecodedStringCol::Fsst(f) => f.eval_like_mask(matcher, mask_out),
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
            DecodedStringCol::DictRle {
                dict,
                run_ids,
                run_ends,
                ..
            } => {
                let dbytes: usize = dict.iter().map(|s| s.len() + 24).sum();
                dbytes + run_ids.len() * 4 + run_ends.len() * 4 + 64
            }
            DecodedStringCol::Fsst(f) => f.approx_heap_bytes(),
            DecodedStringCol::Direct(v) => {
                v.iter().map(|s| s.len() + 24).sum::<usize>() + 24
            }
        }
    }
}

const MAX_ZDF3_TILE_ROWS: usize = 65_536;

struct ParsedZdf3<'a> {
    num_rows: usize,
    tile_rows: usize,
    dict_raw_len: usize,
    dict_comp: &'a [u8],
    tiles: Vec<(usize, u32, &'a [u8])>, // (raw_len, crc32c, comp_slice)
}

impl<'a> ParsedZdf3<'a> {
    fn parse(encoded: &'a [u8]) -> Result<Self> {
        if encoded.len() < 30 || !encoded.starts_with(ZDF3_COL_MAGIC) {
            return Err(DbError::Codec("truncated or invalid ZDF3 string block".into()));
        }
        let body_end = encoded.len() - 4;
        let expected_crc = u32::from_le_bytes(encoded[body_end..].try_into().unwrap());
        let actual_crc = crc32c(&encoded[..body_end]);
        if actual_crc != expected_crc {
            return Err(DbError::Codec(format!(
                "ZDF3 CRC32C mismatch (expected {expected_crc:#x}, got {actual_crc:#x})"
            )));
        }
        let ver = encoded[5];
        if ver != 1 {
            return Err(DbError::Codec(format!("unsupported ZDF3 version {ver}")));
        }
        let num_rows = u32::from_le_bytes(encoded[6..10].try_into().unwrap()) as usize;
        let tile_rows = u32::from_le_bytes(encoded[10..14].try_into().unwrap()) as usize;
        let num_tiles = u32::from_le_bytes(encoded[14..18].try_into().unwrap()) as usize;
        let dict_raw_len = u32::from_le_bytes(encoded[18..22].try_into().unwrap()) as usize;
        let dict_comp_len = u32::from_le_bytes(encoded[22..26].try_into().unwrap()) as usize;

        if num_rows > MAX_COL_ROWS {
            return Err(DbError::Codec("ZDF3 num_rows exceeds MAX_COL_ROWS".into()));
        }
        if tile_rows == 0
            || tile_rows > MAX_ZDF3_TILE_ROWS
            || num_tiles != num_rows.div_ceil(tile_rows)
        {
            return Err(DbError::Codec("ZDF3 invalid tile metadata".into()));
        }
        if dict_raw_len > MAX_ZDF3_DICT_BYTES {
            return Err(DbError::Codec(format!(
                "ZDF3 dict_raw_len {dict_raw_len} exceeds safety cap {MAX_ZDF3_DICT_BYTES}"
            )));
        }
        if (dict_raw_len == 0) != (dict_comp_len == 0) {
            return Err(DbError::Codec("ZDF3 inconsistent dict_raw_len/dict_comp_len".into()));
        }
        let desc_bytes = num_tiles
            .checked_mul(12)
            .ok_or_else(|| DbError::Codec("ZDF3 tile descriptor overflow".into()))?;
        let dict_start = 26usize
            .checked_add(desc_bytes)
            .filter(|&e| e <= body_end)
            .ok_or_else(|| DbError::Codec("ZDF3 truncated tile descriptors".into()))?;
        let dict_end = dict_start
            .checked_add(dict_comp_len)
            .filter(|&e| e <= body_end)
            .ok_or_else(|| DbError::Codec("ZDF3 truncated dict payload".into()))?;
        let dict_comp = &encoded[dict_start..dict_end];

        let mut pos = dict_end;
        let mut tiles = Vec::with_capacity(num_tiles.min(65_536));
        let mut total_raw = 0usize;
        for t in 0..num_tiles {
            let doff = 26 + t * 12;
            let raw_len = u32::from_le_bytes(encoded[doff..doff + 4].try_into().unwrap()) as usize;
            let comp_len =
                u32::from_le_bytes(encoded[doff + 4..doff + 8].try_into().unwrap()) as usize;
            let tcrc = u32::from_le_bytes(encoded[doff + 8..doff + 12].try_into().unwrap());
            total_raw = total_raw
                .checked_add(raw_len)
                .filter(|&s| s <= MAX_COL_DECOMPRESSED_BYTES)
                .ok_or_else(|| {
                    DbError::Codec("ZDF3 declared uncompressed bytes exceed safety cap".into())
                })?;
            let next = pos
                .checked_add(comp_len)
                .filter(|&e| e <= body_end)
                .ok_or_else(|| DbError::Codec("ZDF3 truncated tile payload".into()))?;
            tiles.push((raw_len, tcrc, &encoded[pos..next]));
            pos = next;
        }
        if pos != body_end {
            return Err(DbError::Codec("ZDF3 trailing bytes in payload".into()));
        }
        Ok(Self {
            num_rows,
            tile_rows,
            dict_raw_len,
            dict_comp,
            tiles,
        })
    }

    fn build_ddict(&self) -> Result<Option<zstd::dict::DecoderDictionary<'static>>> {
        if self.dict_raw_len == 0 {
            return Ok(None);
        }
        let dict_raw = zstd_decompress_bounded(self.dict_comp, self.dict_raw_len)?;
        if dict_raw.len() != self.dict_raw_len {
            return Err(DbError::Codec("ZDF3 dictionary decompressed length mismatch".into()));
        }
        let dd = zstd::dict::DecoderDictionary::try_copy(&dict_raw)
            .map_err(|e| DbError::Codec(format!("ZDF3 DecoderDictionary error: {e}")))?;
        Ok(Some(dd))
    }

    fn decode_tile(
        &self,
        tile_idx: usize,
        ddict: Option<&zstd::dict::DecoderDictionary<'_>>,
        out: &mut Vec<String>,
    ) -> Result<()> {
        let (raw_len, expected_crc, comp) = self.tiles[tile_idx];
        let actual_crc = crc32c(comp);
        if actual_crc != expected_crc {
            return Err(DbError::Codec(format!(
                "ZDF3 tile {tile_idx} CRC32C mismatch (expected {expected_crc:#x}, got {actual_crc:#x})"
            )));
        }
        let raw = zstd_decompress_bounded_with_dict(comp, raw_len, ddict)?;
        if raw.len() != raw_len {
            return Err(DbError::Codec(format!(
                "ZDF3 tile {tile_idx} decompressed len {} != expected {raw_len}",
                raw.len()
            )));
        }
        let start_row = tile_idx * self.tile_rows;
        let expected_rows = (self.num_rows - start_row).min(self.tile_rows);
        let mut pos = 0usize;
        for _ in 0..expected_rows {
            let slen = varint::decode_u64(&raw, &mut pos)? as usize;
            let send = pos
                .checked_add(slen)
                .filter(|&e| e <= raw.len())
                .ok_or_else(|| DbError::Codec("ZDF3 truncated string in tile".into()))?;
            let s = String::from_utf8(raw[pos..send].to_vec())
                .map_err(|e| DbError::Codec(format!("invalid utf8 in ZDF3 tile: {e}")))?;
            pos = send;
            out.push(s);
        }
        if pos != raw.len() {
            return Err(DbError::Codec("ZDF3 tile trailing bytes".into()));
        }
        Ok(())
    }
}

fn parse_fdbp_parts(encoded: &[u8]) -> Result<(Vec<u8>, Bp128Col, usize)> {
    // [magic 5B][ver 1B][flags 1B][num_rows 4B][dict_raw_len 4B][dict_comp_len 4B][dict][bp128][crc 4B]
    if encoded.len() < 23 || !encoded.starts_with(FDBP_COL_MAGIC) {
        return Err(DbError::Codec("truncated or invalid FDBP block".into()));
    }
    let body_end = encoded.len() - 4;
    let expected_crc = u32::from_le_bytes(encoded[body_end..].try_into().unwrap());
    let actual_crc = crc32c(&encoded[..body_end]);
    if actual_crc != expected_crc {
        return Err(DbError::Codec(format!(
            "FDBP CRC32C mismatch (expected {expected_crc:#x}, got {actual_crc:#x})"
        )));
    }
    let ver = encoded[5];
    if ver != 1 {
        return Err(DbError::Codec(format!("unsupported FDBP version {ver}")));
    }
    let flags = encoded[6];
    if (flags & !0x01) != 0 {
        return Err(DbError::Codec(format!("unknown FDBP flags {flags:#x}")));
    }
    let num_rows = u32::from_le_bytes(encoded[7..11].try_into().unwrap()) as usize;
    let dict_raw_len = u32::from_le_bytes(encoded[11..15].try_into().unwrap()) as usize;
    let dict_comp_len = u32::from_le_bytes(encoded[15..19].try_into().unwrap()) as usize;
    if num_rows > MAX_COL_ROWS {
        return Err(DbError::Codec("FDBP num_rows exceeds MAX_COL_ROWS".into()));
    }
    if dict_raw_len > MAX_COL_DECOMPRESSED_BYTES {
        return Err(DbError::Codec("FDBP dict_raw_len exceeds safety cap".into()));
    }
    let dict_end = 19usize
        .checked_add(dict_comp_len)
        .filter(|&e| e <= body_end)
        .ok_or_else(|| DbError::Codec("FDBP truncated dict bytes".into()))?;
    let dict_raw = if (flags & 0x01) != 0 {
        let d = zstd_decompress_bounded(&encoded[19..dict_end], dict_raw_len)?;
        if d.len() != dict_raw_len {
            return Err(DbError::Codec("FDBP dict decompressed length mismatch".into()));
        }
        d
    } else {
        if dict_comp_len != dict_raw_len {
            return Err(DbError::Codec("FDBP raw dict length mismatch".into()));
        }
        encoded[19..dict_end].to_vec()
    };
    let ids_col = Bp128Col::from_bytes(&encoded[dict_end..body_end])?;
    if ids_col.len() != num_rows {
        return Err(DbError::Codec("FDBP BP128 ID count mismatch".into()));
    }
    Ok((dict_raw, ids_col, num_rows))
}

#[derive(Debug, Clone, Copy)]
struct Zdf3TileDesc {
    raw_len: usize,
    crc32c: u32,
    comp_off: usize,
    comp_len: usize,
}

/// Lazy compressed-domain **Trained Zstd Dictionary Tiled String Column (`ZDF3`)**.
///
/// Keeps all string tiles Zstd-compressed in RAM and decompresses individual tiles on demand
/// (with per-tile CRC32C verification and shared prepared [`zstd::dict::DecoderDictionary`]).
pub struct Zdf3StringCol {
    num_rows: usize,
    tile_rows: usize,
    raw_bytes: Vec<u8>,
    tiles: Vec<Zdf3TileDesc>,
    ddict: Option<zstd::dict::DecoderDictionary<'static>>,
    dict_raw_len: usize,
}

impl std::fmt::Debug for Zdf3StringCol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Zdf3StringCol")
            .field("num_rows", &self.num_rows)
            .field("tile_rows", &self.tile_rows)
            .field("num_tiles", &self.tiles.len())
            .field("compressed_bytes", &self.raw_bytes.len())
            .field("dict_raw_len", &self.dict_raw_len)
            .finish()
    }
}

impl Zdf3StringCol {
    /// Parse and validate a `\x00ZDF3` stream without decompressing ANY string tiles!
    pub fn from_bytes(encoded: &[u8]) -> Result<Self> {
        let parsed = ParsedZdf3::parse(encoded)?;
        let ddict = parsed.build_ddict()?;
        let base_ptr = encoded.as_ptr() as usize;
        let mut tiles = Vec::with_capacity(parsed.tiles.len());
        for (raw_len, tcrc, comp) in parsed.tiles {
            let comp_off = (comp.as_ptr() as usize) - base_ptr;
            tiles.push(Zdf3TileDesc {
                raw_len,
                crc32c: tcrc,
                comp_off,
                comp_len: comp.len(),
            });
        }
        Ok(Self {
            num_rows: parsed.num_rows,
            tile_rows: parsed.tile_rows,
            raw_bytes: encoded.to_vec(),
            tiles,
            ddict,
            dict_raw_len: parsed.dict_raw_len,
        })
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.num_rows
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.num_rows == 0
    }

    #[inline]
    pub fn num_tiles(&self) -> usize {
        self.tiles.len()
    }

    #[inline]
    pub fn tile_rows(&self) -> usize {
        self.tile_rows
    }

    #[inline]
    pub fn approx_heap_bytes(&self) -> usize {
        self.raw_bytes.len()
            + self.tiles.len() * std::mem::size_of::<Zdf3TileDesc>()
            + self.dict_raw_len
            + 96
    }

    /// Decode ONLY tile `tile_idx` into `out` (appending `tile_len` strings), verifying tile CRC32C.
    pub fn decode_tile_into(&self, tile_idx: usize, out: &mut Vec<String>) -> Result<()> {
        let desc = self
            .tiles
            .get(tile_idx)
            .ok_or_else(|| DbError::Codec("ZDF3 tile index out of bounds".into()))?;
        let comp = &self.raw_bytes[desc.comp_off..desc.comp_off + desc.comp_len];
        let actual_crc = crc32c(comp);
        if actual_crc != desc.crc32c {
            return Err(DbError::Codec(format!(
                "ZDF3 tile {tile_idx} CRC32C mismatch (expected {:#x}, got {actual_crc:#x})",
                desc.crc32c
            )));
        }
        let raw = zstd_decompress_bounded_with_dict(comp, desc.raw_len, self.ddict.as_ref())?;
        if raw.len() != desc.raw_len {
            return Err(DbError::Codec(format!(
                "ZDF3 tile {tile_idx} decompressed len {} != expected {}",
                raw.len(),
                desc.raw_len
            )));
        }
        let start_row = tile_idx * self.tile_rows;
        let expected_rows = (self.num_rows - start_row).min(self.tile_rows);
        let mut pos = 0usize;
        for _ in 0..expected_rows {
            let slen = varint::decode_u64(&raw, &mut pos)? as usize;
            let send = pos
                .checked_add(slen)
                .filter(|&e| e <= raw.len())
                .ok_or_else(|| DbError::Codec("ZDF3 truncated string in tile".into()))?;
            let s = String::from_utf8(raw[pos..send].to_vec())
                .map_err(|e| DbError::Codec(format!("invalid utf8 in ZDF3 tile: {e}")))?;
            pos = send;
            out.push(s);
        }
        if pos != raw.len() {
            return Err(DbError::Codec("ZDF3 tile trailing bytes".into()));
        }
        Ok(())
    }

    /// Decode ONLY tile `tile_idx` and return its strings.
    pub fn decode_tile(&self, tile_idx: usize) -> Result<Vec<String>> {
        let mut out = Vec::with_capacity(
            self.tile_rows
                .min(self.num_rows)
                .min(MAX_ZDF3_TILE_ROWS),
        );
        self.decode_tile_into(tile_idx, &mut out)?;
        Ok(out)
    }

    /// Random access to a single string at row `i` (decompresses ONLY the containing tile).
    pub fn get(&self, i: usize) -> Option<String> {
        if i >= self.num_rows {
            return None;
        }
        let tile_idx = i / self.tile_rows;
        let local = i % self.tile_rows;
        let tile = self.decode_tile(tile_idx).ok()?;
        tile.into_iter().nth(local)
    }

    /// Gather strings at sorted row indices (each touched tile decompressed at most once).
    pub fn gather(&self, sorted_indices: &[usize]) -> Result<Vec<String>> {
        let mut out = Vec::with_capacity(sorted_indices.len());
        let mut cached_tile = usize::MAX;
        let mut tile_buf = Vec::new();
        for &idx in sorted_indices {
            if idx >= self.num_rows {
                return Err(DbError::Codec("ZDF3 string column index out of bounds".into()));
            }
            let t = idx / self.tile_rows;
            if t != cached_tile {
                tile_buf.clear();
                self.decode_tile_into(t, &mut tile_buf)?;
                cached_tile = t;
            }
            out.push(tile_buf[idx % self.tile_rows].clone());
        }
        Ok(out)
    }

    /// Materialize the full column into `Vec<String>`.
    pub fn to_dense(&self) -> Result<Vec<String>> {
        let mut out = Vec::with_capacity(self.num_rows.min(65_536));
        for t in 0..self.tiles.len() {
            self.decode_tile_into(t, &mut out)?;
        }
        Ok(out)
    }

    /// Evaluate an equality predicate tile-by-tile without holding the full dense column in RAM.
    pub fn eval_eq_mask(&self, target: &str, eq: bool, mask_out: &mut [u64]) -> Result<()> {
        let target_len = target.len();
        let target_pfx = umbra_prefix_u32(target);
        self.eval_like_mask(
            &|s| {
                let is_eq = s.len() == target_len
                    && umbra_prefix_u32(s) == target_pfx
                    && s == target;
                if eq { is_eq } else { !is_eq }
            },
            mask_out,
        )
    }

    /// Evaluate a predicate closure tile-by-tile into a 64-row bitmask without allocating a dense column.
    /// Propagates any tile CRC32C/decompression error instead of silently returning partial bits.
    pub fn eval_like_mask(
        &self,
        matcher: &dyn Fn(&str) -> bool,
        mask_out: &mut [u64],
    ) -> Result<()> {
        mask_out.fill(0);
        if self.num_rows == 0 || mask_out.is_empty() {
            return Ok(());
        }
        let mut tile_buf = Vec::with_capacity(
            self.tile_rows
                .min(self.num_rows)
                .min(MAX_ZDF3_TILE_ROWS),
        );
        for t in 0..self.tiles.len() {
            let base_row = t * self.tile_rows;
            if (base_row >> 6) >= mask_out.len() {
                break;
            }
            tile_buf.clear();
            if let Err(err) = self.decode_tile_into(t, &mut tile_buf) {
                mask_out.fill(0);
                return Err(err);
            }
            for (local, s) in tile_buf.iter().enumerate() {
                let r = base_row + local;
                let w = r >> 6;
                if w >= mask_out.len() {
                    break;
                }
                if matcher(s) {
                    mask_out[w] |= 1u64 << (r & 63);
                }
            }
        }
        Ok(())
    }
}

/// Zero-unpack compressed-domain string column preserving **FDBP** (`BP128` dict IDs) and
/// lazy **ZDF3** (trained Zstd dictionary tiles) in addition to `Dict`, `DictRle`, `Fsst`, and `Direct`.
#[derive(Debug, Clone)]
pub enum CompressedStringCol {
    Dict {
        dict: Vec<String>,
        ids: Vec<u32>,
    },
    DictRle {
        dict: Vec<String>,
        run_ids: Vec<u32>,
        run_ends: Vec<u32>,
        len: usize,
    },
    Fdbp {
        dict: Vec<String>,
        ids: Bp128Col,
    },
    Zdf3(Arc<Zdf3StringCol>),
    Fsst(FsstStringCol),
    Direct(Vec<String>),
}

impl CompressedStringCol {
    #[inline]
    pub fn from_decoded(col: DecodedStringCol) -> Self {
        match col {
            DecodedStringCol::Dict { dict, ids } => Self::Dict { dict, ids },
            DecodedStringCol::DictRle {
                dict,
                run_ids,
                run_ends,
                len,
            } => Self::DictRle {
                dict,
                run_ids,
                run_ends,
                len,
            },
            DecodedStringCol::Fsst(f) => Self::Fsst(f),
            DecodedStringCol::Direct(v) => Self::Direct(v),
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        match self {
            Self::Dict { ids, .. } => ids.len(),
            Self::DictRle { len, .. } => *len,
            Self::Fdbp { ids, .. } => ids.len(),
            Self::Zdf3(z) => z.len(),
            Self::Fsst(f) => f.len(),
            Self::Direct(v) => v.len(),
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn get(&self, i: usize) -> Cow<'_, str> {
        match self {
            Self::Dict { dict, ids } => Cow::Borrowed(
                ids.get(i)
                    .and_then(|&id| dict.get(id as usize))
                    .map(|s| s.as_str())
                    .unwrap_or(""),
            ),
            Self::DictRle {
                dict,
                run_ids,
                run_ends,
                ..
            } => {
                let ridx = if run_ids.len() == 1 {
                    0
                } else {
                    run_ends.partition_point(|&e| (e as usize) <= i)
                };
                Cow::Borrowed(
                    run_ids
                        .get(ridx)
                        .and_then(|&id| dict.get(id as usize))
                        .map(|s| s.as_str())
                        .unwrap_or(""),
                )
            }
            Self::Fdbp { dict, ids } => Cow::Borrowed(
                ids.get_u64(i)
                    .and_then(|id| dict.get(id as usize))
                    .map(|s| s.as_str())
                    .unwrap_or(""),
            ),
            Self::Zdf3(z) => Cow::Owned(z.get(i).unwrap_or_default()),
            Self::Fsst(f) => Cow::Owned(f.get_owned(i)),
            Self::Direct(v) => Cow::Borrowed(v.get(i).map(|s| s.as_str()).unwrap_or("")),
        }
    }

    /// Compressed-domain equality filter (for `Fdbp`, runs directly on `Bp128Col` with per-block
    /// zone-map skipping — zero unpacking of non-matching 128-row blocks!).
    pub fn eval_eq_mask(&self, target: &str, eq: bool, mask_out: &mut [u64]) -> Result<()> {
        let n = self.len();
        let target_len = target.len();
        let target_pfx = umbra_prefix_u32(target);
        match self {
            Self::Fdbp { dict, ids } => {
                let target_id = dict
                    .iter()
                    .position(|s| {
                        s.len() == target_len
                            && umbra_prefix_u32(s) == target_pfx
                            && s.as_str() == target
                    })
                    .map(|i| i as u64);
                match target_id {
                    Some(tid) => {
                        let op = if eq {
                            crate::codec::simd_arch::SimdCmpOp::Eq
                        } else {
                            crate::codec::simd_arch::SimdCmpOp::Neq
                        };
                        ids.eval_cmp_mask(op, tid, mask_out);
                    }
                    None => {
                        if eq {
                            mask_out.fill(0);
                        } else {
                            let ones = crate::query::simd::bitmask_all_ones(n);
                            let len = mask_out.len().min(ones.len());
                            mask_out[..len].copy_from_slice(&ones[..len]);
                            mask_out[len..].fill(0);
                        }
                    }
                }
                Ok(())
            }
            Self::Zdf3(z) => z.eval_eq_mask(target, eq, mask_out),
            Self::Fsst(f) => {
                f.eval_eq_mask(target, eq, mask_out);
                Ok(())
            }
            Self::Dict { dict, ids } => {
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
                            mask_out[len..].fill(0);
                        }
                    }
                }
                Ok(())
            }
            Self::DictRle {
                dict,
                run_ids,
                run_ends,
                ..
            } => {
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
                        mask_out.fill(0);
                        let mut start = 0usize;
                        for (&rid, &end_u32) in run_ids.iter().zip(run_ends.iter()) {
                            let end = end_u32 as usize;
                            if (rid == tid) == eq {
                                set_bitmask_range(mask_out, start, end);
                            }
                            start = end;
                        }
                    }
                    None => {
                        if eq {
                            mask_out.fill(0);
                        } else {
                            let ones = crate::query::simd::bitmask_all_ones(n);
                            let len = mask_out.len().min(ones.len());
                            mask_out[..len].copy_from_slice(&ones[..len]);
                            mask_out[len..].fill(0);
                        }
                    }
                }
                Ok(())
            }
            Self::Direct(vals) => {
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
                Ok(())
            }
        }
    }

    pub fn eval_in_mask(
        &self,
        set: &HashSet<String>,
        negated: bool,
        mask_out: &mut [u64],
    ) -> Result<()> {
        match self {
            Self::Fsst(f) => {
                f.eval_in_mask(set, negated, mask_out);
                Ok(())
            }
            _ => self.eval_like_mask(&|s| set.contains(s) ^ negated, mask_out),
        }
    }

    pub fn eval_starts_with_mask(
        &self,
        prefix: &str,
        negated: bool,
        mask_out: &mut [u64],
    ) -> Result<()> {
        match self {
            Self::Fsst(f) => {
                f.eval_starts_with_mask(prefix, negated, mask_out);
                Ok(())
            }
            _ => self.eval_like_mask(&|s| s.starts_with(prefix) ^ negated, mask_out),
        }
    }

    pub fn eval_like_pattern_mask(
        &self,
        pattern: &str,
        case_insensitive: bool,
        negated: bool,
        active_mask: Option<&[u64]>,
        mask_out: &mut [u64],
    ) -> Result<()> {
        self.eval_like_pattern_mask_with_escape(
            pattern,
            case_insensitive,
            negated,
            Some('\\'),
            active_mask,
            mask_out,
        )
    }

    pub fn eval_like_pattern_mask_with_escape(
        &self,
        pattern: &str,
        case_insensitive: bool,
        negated: bool,
        escape: Option<char>,
        active_mask: Option<&[u64]>,
        mask_out: &mut [u64],
    ) -> Result<()> {
        match self {
            Self::Fsst(f) => {
                f.eval_like_dfa_mask_with_escape(
                    pattern,
                    case_insensitive,
                    negated,
                    escape,
                    active_mask,
                    mask_out,
                );
                Ok(())
            }
            _ => {
                self.eval_like_mask(
                    &|s| {
                        fsst::sql_like_match_with_escape(s, pattern, case_insensitive, escape)
                            ^ negated
                    },
                    mask_out,
                )?;
                if let Some(act) = active_mask {
                    crate::query::simd::simd_bitmask_and(mask_out, act);
                    if mask_out.len() > act.len() {
                        mask_out[act.len()..].fill(0);
                    }
                }
                Ok(())
            }
        }
    }

    pub fn eval_like_mask(
        &self,
        matcher: &dyn Fn(&str) -> bool,
        mask_out: &mut [u64],
    ) -> Result<()> {
        let n = self.len();
        match self {
            Self::Fdbp { dict, ids } => {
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
                    return Ok(());
                }
                if all_hit {
                    let ones = crate::query::simd::bitmask_all_ones(n);
                    let len = mask_out.len().min(ones.len());
                    mask_out[..len].copy_from_slice(&ones[..len]);
                    mask_out[len..].fill(0);
                    return Ok(());
                }
                mask_out.fill(0);
                let mut buf = [0u64; BP128_BLOCK];
                for b in 0..ids.num_blocks() {
                    let w0 = b * 2;
                    if w0 >= mask_out.len() {
                        break;
                    }
                    let blen = ids.unpack_block(b, &mut buf);
                    let c0 = blen.min(64);
                    let mut bits0 = 0u64;
                    for (j, &id) in buf.iter().enumerate().take(c0) {
                        if dict_hit.get(id as usize).copied().unwrap_or(false) {
                            bits0 |= 1u64 << j;
                        }
                    }
                    mask_out[w0] = bits0;
                    if blen > 64 && w0 + 1 < mask_out.len() {
                        let mut bits1 = 0u64;
                        for (j, &id) in buf[64..blen].iter().enumerate() {
                            if dict_hit.get(id as usize).copied().unwrap_or(false) {
                                bits1 |= 1u64 << j;
                            }
                        }
                        mask_out[w0 + 1] = bits1;
                    }
                }
                Ok(())
            }
            Self::Zdf3(z) => z.eval_like_mask(matcher, mask_out),
            Self::Dict { dict, ids } => {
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
                    return Ok(());
                }
                if all_hit {
                    let ones = crate::query::simd::bitmask_all_ones(n);
                    let len = mask_out.len().min(ones.len());
                    mask_out[..len].copy_from_slice(&ones[..len]);
                    mask_out[len..].fill(0);
                    return Ok(());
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
                Ok(())
            }
            Self::DictRle {
                dict,
                run_ids,
                run_ends,
                ..
            } => {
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
                    return Ok(());
                }
                if all_hit {
                    let ones = crate::query::simd::bitmask_all_ones(n);
                    let len = mask_out.len().min(ones.len());
                    mask_out[..len].copy_from_slice(&ones[..len]);
                    mask_out[len..].fill(0);
                    return Ok(());
                }
                mask_out.fill(0);
                let mut start = 0usize;
                for (&rid, &end_u32) in run_ids.iter().zip(run_ends.iter()) {
                    let end = end_u32 as usize;
                    if dict_hit[rid as usize] {
                        set_bitmask_range(mask_out, start, end);
                    }
                    start = end;
                }
                Ok(())
            }
            Self::Fsst(f) => {
                f.eval_like_mask(matcher, mask_out);
                Ok(())
            }
            Self::Direct(vals) => {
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
                Ok(())
            }
        }
    }

    pub fn approx_heap_bytes(&self) -> usize {
        match self {
            Self::Dict { dict, ids } => {
                let dbytes: usize = dict.iter().map(|s| s.len() + 24).sum();
                dbytes + ids.len() * 4 + 48
            }
            Self::DictRle {
                dict,
                run_ids,
                run_ends,
                ..
            } => {
                let dbytes: usize = dict.iter().map(|s| s.len() + 24).sum();
                dbytes + run_ids.len() * 4 + run_ends.len() * 4 + 64
            }
            Self::Fdbp { dict, ids } => {
                let dbytes: usize = dict.iter().map(|s| s.len() + 24).sum();
                dbytes + ids.approx_heap_bytes() + 48
            }
            Self::Zdf3(z) => z.approx_heap_bytes(),
            Self::Fsst(f) => f.approx_heap_bytes(),
            Self::Direct(v) => v.iter().map(|s| s.len() + 24).sum::<usize>() + 24,
        }
    }

    /// Convert to legacy [`DecodedStringCol`] (only expands `Fdbp` / `Zdf3` if explicitly requested).
    pub fn to_decoded_string_col(self) -> Result<DecodedStringCol> {
        match self {
            Self::Dict { dict, ids } => Ok(DecodedStringCol::Dict { dict, ids }),
            Self::DictRle {
                dict,
                run_ids,
                run_ends,
                len,
            } => Ok(DecodedStringCol::DictRle {
                dict,
                run_ids,
                run_ends,
                len,
            }),
            Self::Fdbp { dict, ids } => {
                let raw = ids.to_dense_u64();
                let max_valid = dict.len() as u64;
                let mut out_ids = Vec::with_capacity(raw.len());
                for id in raw {
                    if id >= max_valid {
                        return Err(DbError::Codec("FDBP dictionary id out of bounds".into()));
                    }
                    out_ids.push(id as u32);
                }
                Ok(DecodedStringCol::Dict { dict, ids: out_ids })
            }
            Self::Zdf3(z) => Ok(DecodedStringCol::Direct(z.to_dense()?)),
            Self::Fsst(f) => Ok(DecodedStringCol::Fsst(f)),
            Self::Direct(v) => Ok(DecodedStringCol::Direct(v)),
        }
    }

    pub fn to_dense(&self) -> Result<Vec<String>> {
        match self {
            Self::Direct(v) => Ok(v.clone()),
            Self::Dict { dict, ids } => Ok(ids
                .iter()
                .map(|&id| dict.get(id as usize).cloned().unwrap_or_default())
                .collect()),
            Self::DictRle {
                dict,
                run_ids,
                run_ends,
                len,
            } => {
                let mut out = Vec::with_capacity(*len);
                let mut start = 0usize;
                for (&rid, &end_u32) in run_ids.iter().zip(run_ends.iter()) {
                    let end = end_u32 as usize;
                    let s = dict.get(rid as usize).map(String::as_str).unwrap_or("");
                    for _ in start..end {
                        out.push(s.to_string());
                    }
                    start = end;
                }
                Ok(out)
            }
            Self::Fdbp { dict, ids } => {
                let mut out = Vec::with_capacity(ids.len());
                let mut buf = [0u64; BP128_BLOCK];
                for b in 0..ids.num_blocks() {
                    let blen = ids.unpack_block(b, &mut buf);
                    for &id in &buf[..blen] {
                        out.push(dict.get(id as usize).cloned().unwrap_or_default());
                    }
                }
                Ok(out)
            }
            Self::Zdf3(z) => z.to_dense(),
            Self::Fsst(f) => Ok((0..f.len()).map(|i| f.get_owned(i)).collect()),
        }
    }
}

/// Zero-unpack compressed-domain string decoder: preserves `\x00FDBP` as
/// [`CompressedStringCol::Fdbp`] (with `Bp128Col` IDs kept bit-packed in RAM!) and `\x00ZDF3` as
/// lazy [`CompressedStringCol::Zdf3`] (decompressing tiles only on demand!).
pub fn decode_string_column_compressed(encoded: &[u8]) -> Result<CompressedStringCol> {
    if encoded.starts_with(FDBP_COL_MAGIC) {
        let (dict_raw, ids_col, num_rows) = parse_fdbp_parts(encoded)?;
        let mut pos = 0usize;
        let dict_len = varint::decode_u64(&dict_raw, &mut pos)? as usize;
        if dict_len > num_rows || dict_len > MAX_COL_ROWS {
            return Err(DbError::Codec(
                "FDBP dictionary len exceeds row count or cap".into(),
            ));
        }
        let mut dict = Vec::with_capacity(dict_len.min(65_536));
        for _ in 0..dict_len {
            let slen = varint::decode_u64(&dict_raw, &mut pos)? as usize;
            let send = pos
                .checked_add(slen)
                .filter(|&e| e <= dict_raw.len())
                .ok_or_else(|| DbError::Codec("FDBP truncated dictionary string".into()))?;
            let s = String::from_utf8(dict_raw[pos..send].to_vec())
                .map_err(|e| DbError::Codec(format!("invalid utf8 in FDBP dict: {e}")))?;
            pos = send;
            dict.push(s);
        }
        if pos != dict_raw.len() {
            return Err(DbError::Codec("FDBP trailing bytes in dictionary".into()));
        }
        if num_rows == 0 {
            return Ok(CompressedStringCol::Direct(Vec::new()));
        }
        let max_valid = dict.len() as u64;
        if max_valid == 0 {
            return Err(DbError::Codec("FDBP dictionary id out of bounds".into()));
        }
        ids_col.as_view().validate_unsigned_bound(max_valid, None)?;
        return Ok(CompressedStringCol::Fdbp { dict, ids: ids_col });
    }
    if encoded.starts_with(ZDF3_COL_MAGIC) {
        let zcol = Zdf3StringCol::from_bytes(encoded)?;
        if zcol.is_empty() {
            return Ok(CompressedStringCol::Direct(Vec::new()));
        }
        return Ok(CompressedStringCol::Zdf3(Arc::new(zcol)));
    }
    Ok(CompressedStringCol::from_decoded(decode_string_column_dict(
        encoded,
    )?))
}

/// Decode string column preserving compressed-domain representations (`Dict`, `DictRle`, `Fsst`)
/// without per-row `String` allocations!
/// Supports legacy LZ4 blocks, `\x00LZR1`, `\x00FSST`, `\x00FDBP` (Freq-Dict + BP128), and `\x00ZDF3`
/// (Trained Zstd Dictionary tiled blocks).
pub fn decode_string_column_dict(encoded: &[u8]) -> Result<DecodedStringCol> {
    if encoded.starts_with(FDBP_COL_MAGIC) {
        let (dict_raw, ids_col, num_rows) = parse_fdbp_parts(encoded)?;
        let mut pos = 0usize;
        let dict_len = varint::decode_u64(&dict_raw, &mut pos)? as usize;
        if dict_len > num_rows || dict_len > MAX_COL_ROWS {
            return Err(DbError::Codec(
                "FDBP dictionary len exceeds row count or cap".into(),
            ));
        }
        let mut dict = Vec::with_capacity(dict_len.min(65_536));
        for _ in 0..dict_len {
            let slen = varint::decode_u64(&dict_raw, &mut pos)? as usize;
            let send = pos
                .checked_add(slen)
                .filter(|&e| e <= dict_raw.len())
                .ok_or_else(|| DbError::Codec("FDBP truncated dictionary string".into()))?;
            let s = String::from_utf8(dict_raw[pos..send].to_vec())
                .map_err(|e| DbError::Codec(format!("invalid utf8 in FDBP dict: {e}")))?;
            pos = send;
            dict.push(s);
        }
        if pos != dict_raw.len() {
            return Err(DbError::Codec("FDBP trailing bytes in dictionary".into()));
        }
        if num_rows == 0 {
            return Ok(DecodedStringCol::Direct(Vec::new()));
        }
        let raw_ids = ids_col.to_dense_u64();
        let max_valid = dict.len() as u64;
        let mut ids = Vec::with_capacity(raw_ids.len());
        for id in raw_ids {
            if id >= max_valid {
                return Err(DbError::Codec("FDBP dictionary id out of bounds".into()));
            }
            ids.push(id as u32);
        }
        return Ok(DecodedStringCol::Dict { dict, ids });
    }
    if encoded.starts_with(ZDF3_COL_MAGIC) {
        let parsed = ParsedZdf3::parse(encoded)?;
        if parsed.num_rows == 0 {
            return Ok(DecodedStringCol::Direct(Vec::new()));
        }
        let ddict = parsed.build_ddict()?;
        let mut out = Vec::with_capacity(parsed.num_rows.min(65_536));
        for t in 0..parsed.tiles.len() {
            parsed.decode_tile(t, ddict.as_ref(), &mut out)?;
        }
        return Ok(DecodedStringCol::Direct(out));
    }
    if encoded.starts_with(FSST_COL_MAGIC) {
        let blk = fsst::FsstBlock::parse(&encoded[FSST_COL_MAGIC.len()..])?;
        if blk.len() > MAX_COL_ROWS {
            return Err(DbError::Codec("FSST string column len exceeds cap".into()));
        }
        let (table, offsets, data) = blk.into_owned_parts()?;
        return Ok(DecodedStringCol::Fsst(FsstStringCol {
            table: Arc::new(table),
            offsets,
            data,
        }));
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
            if runs > raw.len().saturating_sub(pos) {
                return Err(DbError::Codec("truncated RLE run lengths".into()));
            }
            let mut run_ends = Vec::with_capacity(runs.min(65_536));
            let mut total = 0usize;
            for &rid in &run_ids {
                if rid >= max_valid {
                    return Err(DbError::Codec("RLE dictionary id out of bounds".into()));
                }
                let rl = varint::decode_u64(&raw, &mut pos)? as usize;
                total = total.saturating_add(rl);
                if total > len {
                    return Err(DbError::Codec("RLE run length exceeds column len".into()));
                }
                run_ends.push(total as u32);
            }
            if total != len {
                return Err(DbError::Codec("RLE expanded length mismatch".into()));
            }
            Ok(DecodedStringCol::DictRle {
                dict,
                run_ids,
                run_ends,
                len,
            })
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

/// Decode ONLY strings at `sorted_indices` (ascending, deduplicated) from an encoded string column.
/// Uses O(1) random-access `FsstStringBlock::get_one` for FSST columns (zero decompression of
/// unselected rows!) and skips non-target byte slices for Mode 0 direct columns.
pub fn decode_string_column_at_indices(
    encoded: &[u8],
    sorted_indices: &[usize],
) -> Result<Vec<String>> {
    if sorted_indices.is_empty() {
        return Ok(Vec::new());
    }
    if encoded.starts_with(FDBP_COL_MAGIC) {
        let (dict_raw, ids_col, num_rows) = parse_fdbp_parts(encoded)?;
        if sorted_indices.iter().any(|&i| i >= num_rows) {
            return Err(DbError::Codec("FDBP string column index out of bounds".into()));
        }
        let mut pos = 0usize;
        let dict_len = varint::decode_u64(&dict_raw, &mut pos)? as usize;
        if dict_len > num_rows || dict_len > MAX_COL_ROWS {
            return Err(DbError::Codec(
                "FDBP dictionary len exceeds row count or cap".into(),
            ));
        }
        let mut dict_spans: Vec<(usize, usize)> = Vec::with_capacity(dict_len.min(65_536));
        for _ in 0..dict_len {
            let slen = varint::decode_u64(&dict_raw, &mut pos)? as usize;
            let send = pos
                .checked_add(slen)
                .filter(|&e| e <= dict_raw.len())
                .ok_or_else(|| DbError::Codec("FDBP truncated dictionary string".into()))?;
            dict_spans.push((pos, send));
            pos = send;
        }
        if pos != dict_raw.len() {
            return Err(DbError::Codec("FDBP trailing bytes in dictionary".into()));
        }
        let idxs_u32: Vec<u32> = sorted_indices.iter().map(|&i| i as u32).collect();
        let gathered_ids = ids_col.gather_u64(&idxs_u32);
        let mut out = Vec::with_capacity(sorted_indices.len());
        for did in gathered_ids {
            let &(ds, de) = dict_spans
                .get(did as usize)
                .ok_or_else(|| DbError::Codec("FDBP dictionary id out of bounds".into()))?;
            let s = String::from_utf8(dict_raw[ds..de].to_vec())
                .map_err(|e| DbError::Codec(format!("invalid utf8 in FDBP dict: {e}")))?;
            out.push(s);
        }
        return Ok(out);
    }
    if encoded.starts_with(ZDF3_COL_MAGIC) {
        let parsed = ParsedZdf3::parse(encoded)?;
        if sorted_indices.iter().any(|&i| i >= parsed.num_rows) {
            return Err(DbError::Codec("ZDF3 string column index out of bounds".into()));
        }
        let ddict = parsed.build_ddict()?;
        let mut out = Vec::with_capacity(sorted_indices.len());
        let mut cached_tile = usize::MAX;
        let mut tile_strings: Vec<String> = Vec::new();
        for &idx in sorted_indices {
            let t = idx / parsed.tile_rows;
            let local = idx % parsed.tile_rows;
            if t != cached_tile {
                tile_strings.clear();
                parsed.decode_tile(t, ddict.as_ref(), &mut tile_strings)?;
                cached_tile = t;
            }
            out.push(tile_strings[local].clone());
        }
        return Ok(out);
    }
    if encoded.starts_with(FSST_COL_MAGIC) {
        let blk = fsst::FsstBlock::parse(&encoded[FSST_COL_MAGIC.len()..])?;
        if blk.len() > MAX_COL_ROWS {
            return Err(DbError::Codec("FSST string column len exceeds cap".into()));
        }
        let mut out = Vec::with_capacity(sorted_indices.len());
        for &idx in sorted_indices {
            let bytes = blk.get_one(idx, MAX_COL_DECOMPRESSED_BYTES)?;
            let s = String::from_utf8(bytes)
                .map_err(|e| DbError::Codec(format!("invalid utf8 in FSST column: {e}")))?;
            out.push(s);
        }
        return Ok(out);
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
    if len == 0 || len > MAX_COL_ROWS {
        return Err(DbError::Codec("invalid string column len for point read".into()));
    }
    if pos >= raw.len() {
        return Err(DbError::Codec("truncated string column mode".into()));
    }
    let mode = raw[pos];
    if mode == 0 {
        pos += 1;
        let last_idx = *sorted_indices.last().unwrap();
        if last_idx >= len {
            return Err(DbError::Codec("string column index out of bounds".into()));
        }
        let mut out = Vec::with_capacity(sorted_indices.len());
        let mut target_i = 0usize;
        for row_idx in 0..=last_idx {
            let slen = varint::decode_u64(&raw, &mut pos)? as usize;
            let send = pos
                .checked_add(slen)
                .ok_or_else(|| DbError::Codec("direct string len overflow".into()))?;
            if send > raw.len() {
                return Err(DbError::Codec("truncated direct string".into()));
            }
            if sorted_indices[target_i] == row_idx {
                let s = String::from_utf8(raw[pos..send].to_vec())
                    .map_err(|e| DbError::Codec(format!("invalid utf8 in column: {e}")))?;
                out.push(s);
                target_i += 1;
                if target_i >= sorted_indices.len() {
                    break;
                }
            }
            pos = send;
        }
        return Ok(out);
    }
    // Dictionary modes (1/2): parse directly from ALREADY-decompressed `raw` (ZERO double
    // decompression!) and allocate ONLY the `<= K` target dictionary entries instead of all 17k+!
    pos += 1;
    let last_idx = *sorted_indices.last().unwrap();
    if last_idx >= len {
        return Err(DbError::Codec("string column index out of bounds".into()));
    }
    match mode {
        1 => {
            let dict_len = varint::decode_u64(&raw, &mut pos)? as usize;
            if dict_len > MAX_COL_ROWS {
                return Err(DbError::Codec("dictionary len exceeds cap".into()));
            }
            let mut dict_spans: Vec<(usize, usize)> = Vec::with_capacity(dict_len.min(65_536));
            for _ in 0..dict_len {
                let slen = varint::decode_u64(&raw, &mut pos)? as usize;
                let send = pos
                    .checked_add(slen)
                    .ok_or_else(|| DbError::Codec("dictionary string len overflow".into()))?;
                if send > raw.len() {
                    return Err(DbError::Codec("truncated dictionary string".into()));
                }
                dict_spans.push((pos, send));
                pos = send;
            }
            if pos >= raw.len() {
                return Err(DbError::Codec("truncated dictionary bit width".into()));
            }
            let bit_width = raw[pos];
            pos += 1;
            let ids = bitunpack_u32(&raw[pos..], bit_width, len)?;
            let mut out = Vec::with_capacity(sorted_indices.len());
            for &idx in sorted_indices {
                let did = *ids
                    .get(idx)
                    .ok_or_else(|| DbError::Codec("string column index out of bounds".into()))?
                    as usize;
                let &(ds, de) = dict_spans
                    .get(did)
                    .ok_or_else(|| DbError::Codec("dictionary id out of bounds".into()))?;
                let s = String::from_utf8(raw[ds..de].to_vec())
                    .map_err(|e| DbError::Codec(format!("invalid utf8 in dict: {e}")))?;
                out.push(s);
            }
            Ok(out)
        }
        2 => {
            let dict_len = varint::decode_u64(&raw, &mut pos)? as usize;
            if dict_len > MAX_COL_ROWS {
                return Err(DbError::Codec("RLE dictionary len exceeds cap".into()));
            }
            let mut dict_spans: Vec<(usize, usize)> = Vec::with_capacity(dict_len.min(65_536));
            for _ in 0..dict_len {
                let slen = varint::decode_u64(&raw, &mut pos)? as usize;
                let send = pos
                    .checked_add(slen)
                    .ok_or_else(|| DbError::Codec("RLE dictionary string len overflow".into()))?;
                if send > raw.len() {
                    return Err(DbError::Codec("truncated RLE dictionary string".into()));
                }
                dict_spans.push((pos, send));
                pos = send;
            }
            let runs = varint::decode_u64(&raw, &mut pos)? as usize;
            if runs > MAX_COL_ROWS {
                return Err(DbError::Codec("RLE runs exceeds cap".into()));
            }
            if pos >= raw.len() {
                return Err(DbError::Codec("truncated RLE bit width".into()));
            }
            let bit_width = raw[pos];
            pos += 1;
            let packed_len = varint::decode_u64(&raw, &mut pos)? as usize;
            let packed_end = pos
                .checked_add(packed_len)
                .ok_or_else(|| DbError::Codec("RLE packed len overflow".into()))?;
            if packed_end > raw.len() {
                return Err(DbError::Codec("truncated RLE packed ids".into()));
            }
            let run_ids = bitunpack_u32(&raw[pos..packed_end], bit_width, runs)?;
            pos = packed_end;
            let mut out = Vec::with_capacity(sorted_indices.len());
            let mut target_i = 0usize;
            let mut row_base = 0usize;
            for rid in run_ids {
                let rl = varint::decode_u64(&raw, &mut pos)? as usize;
                let row_end = row_base.saturating_add(rl);
                while target_i < sorted_indices.len() && sorted_indices[target_i] < row_end {
                    let &(ds, de) = dict_spans
                        .get(rid as usize)
                        .ok_or_else(|| DbError::Codec("RLE dictionary id out of bounds".into()))?;
                    let s = String::from_utf8(raw[ds..de].to_vec())
                        .map_err(|e| DbError::Codec(format!("invalid utf8 in dict: {e}")))?;
                    out.push(s);
                    target_i += 1;
                }
                row_base = row_end;
                if target_i >= sorted_indices.len() {
                    break;
                }
            }
            if out.len() != sorted_indices.len() {
                return Err(DbError::Codec("RLE string column index out of bounds".into()));
            }
            Ok(out)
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
        DecodedStringCol::DictRle {
            dict,
            run_ids,
            run_ends,
            len,
        } => {
            let mut out = Vec::with_capacity(len);
            for (rid, end) in run_ids.into_iter().zip(run_ends) {
                let s = &dict[rid as usize];
                while out.len() < end as usize {
                    out.push(s.clone());
                }
            }
            Ok(out)
        }
        DecodedStringCol::Fsst(f) => {
            let n = f.len();
            let mut out = Vec::with_capacity(n);
            let mut total = 0usize;
            for i in 0..n {
                let rem = MAX_COL_DECOMPRESSED_BYTES.saturating_sub(total);
                let bytes = f.table.decompress_str(f.compressed_slice(i), rem)?;
                total += bytes.len();
                let s = String::from_utf8(bytes)
                    .map_err(|e| DbError::Codec(format!("invalid utf8 in FSST column: {e}")))?;
                out.push(s);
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

    #[test]
    fn test_fsst_string_col_eval_like_dfa_mask_parity_and_active_mask() {
        use crate::query::simd::bitmask_words;

        // Non-64-aligned row count (2,053 rows) stressing tail bits, escapes, UTF-8, empty strings,
        // and active_mask pruning!
        let n = 2_053usize;
        let mut strings: Vec<String> = Vec::with_capacity(n);
        for i in 0..n {
            let h1 = (i as u64)
                .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                .rotate_left(19);
            let h2 = h1
                .wrapping_mul(0xBF58_476D_1CE4_E5B9)
                .rotate_right(27);
            let s = match i % 10 {
                0 if i < 20 => String::new(),
                1 => format!("https://api.trajectdb.io/v2/org_{h1:016x}/tr_{h2:016x}?model=Claude-Sonnet"),
                2 => format!("https://api.trajectdb.io/v1/org_{h2:016x}/tr_{h1:016x}?model=gpt-4o"),
                3 => format!("usr_100%_match_{h1:016x}_{h2:012x}_end"),
                4 => format!("path\\sub_{:03}\\item_{h2:016x}_{h1:012x}", i % 7),
                5 => format!("unicode_café_日本語_🚀_{h1:016x}_{h2:012x}"),
                6 => format!("UNICODE_CAFÉ_日本語_{h2:016x}_{h1:012x}"),
                7 => format!("a{}b_{h1:016x}_{h2:012x}", if i % 20 == 7 { "日" } else { "x" }),
                8 => format!("prefix_alpha_{h1:012x}_beta_gamma_{h2:016x}"),
                _ => format!("sess-{h1:016x}-{h2:016x}"),
            };
            strings.push(s);
        }

        let enc = encode_string_column_fast_fsst(&strings);
        let col = decode_string_column_dict(&enc).unwrap();
        let fsst_col = match &col {
            DecodedStringCol::Fsst(f) => f,
            other => panic!("expected DecodedStringCol::Fsst, got {:?}", std::mem::discriminant(other)),
        };

        let words = bitmask_words(n);
        // Build a mixed sparse + dense active_mask (full words + sparse bits + empty words)
        let mut active = vec![0u64; words];
        for i in 0..n {
            let w = i / 64;
            let keep = match w % 4 {
                0 => true,           // dense 64-row word
                1 => false,          // completely pruned word
                2 => i % 5 == 0,     // sparse bits
                _ => (i & 1) == 0,   // alternating bits
            };
            if keep {
                active[w] |= 1u64 << (i & 63);
            }
        }

        let cases: &[(&str, bool)] = &[
            ("", false),
            ("%", false),
            ("%%%", true),
            ("https://api.trajectdb.io/v2/%", false),
            ("HTTPS://API.TRAJECTDB.IO/V2/%", true),
            ("%model=claude-sonnet", true),
            ("%model=Claude-Sonnet", false),
            ("%100\\%\\_match%", false),
            ("%path\\\\sub\\____\\\\%", false),
            ("%日%", false),
            ("%🚀%", false),
            ("a_b_%", false),
            ("%alpha%beta%gamma%", false),
            ("%ALPHA%GAMMA%", true),
            // Graceful fallback cases (non-ASCII CI + >64 NFA states + >256 DFA states!)
            ("%café%", true),
            ("%a_________", false),
            ("https://api.trajectdb.io/v2/org_00/tr_000000000000?model=Claude-Sonnet-Extra-Long-Pattern", false),
        ];

        for &(pat, ci) in cases {
            // 1. Unmasked `eval_like_dfa_mask`
            let mut out = vec![u64::MAX; words];
            fsst_col.eval_like_dfa_mask(pat, ci, None, &mut out);
            for (i, s) in strings.iter().enumerate() {
                let got = ((out[i / 64] >> (i & 63)) & 1) != 0;
                let exp = fsst::sql_like_match(s, pat, ci);
                assert_eq!(got, exp, "unmasked DFA mismatch pat={pat:?} ci={ci} row={i} s={s:?}");
            }
            let rem = n & 63;
            if rem != 0 {
                assert_eq!(out[words - 1] >> rem, 0, "tail bits set pat={pat:?}");
            }

            // 2. Active-masked `eval_like_dfa_mask` (both positive and negated via `DecodedStringCol`)
            for negated in [false, true] {
                let mut out_act = vec![u64::MAX; words];
                col.eval_like_pattern_mask(pat, ci, negated, Some(&active), &mut out_act);
                for (i, s) in strings.iter().enumerate() {
                    let is_act = ((active[i / 64] >> (i & 63)) & 1) != 0;
                    let got = ((out_act[i / 64] >> (i & 63)) & 1) != 0;
                    let exp = is_act && (fsst::sql_like_match(s, pat, ci) ^ negated);
                    assert_eq!(
                        got, exp,
                        "active_mask DFA mismatch pat={pat:?} ci={ci} neg={negated} row={i} s={s:?}"
                    );
                }
                if rem != 0 {
                    assert_eq!(out_act[words - 1] >> rem, 0, "tail bits set active pat={pat:?}");
                }
            }
        }
    }

    #[test]
    fn test_alp_compressed_f64_col_cost_usd_and_dense_fallback() {
        use crate::query::simd::{SimdCmpOp, bitmask_words, simd_filter_f64};

        // Realistic cost_usd column (1,037 rows) with negative decimals + edge exceptions!
        let n = 1_037usize;
        let mut costs: Vec<f64> = (0..n)
            .map(|i| {
                let cents = (i as i64 % 500) - 50;
                (cents as f64) / 10_000.0
            })
            .collect();
        costs[0] = -0.0;
        costs[17] = f64::NAN;
        costs[63] = f64::INFINITY;
        costs[64] = f64::NEG_INFINITY;
        costs[255] = std::f64::consts::PI;
        costs[256] = -std::f64::consts::E;
        costs[n - 1] = 0.0;

        let encoded = encode_f64_column(&costs);
        let decoded = decode_f64_column_compressed(&encoded).unwrap();
        assert!(decoded.is_alp(), "decimal cost column must stay DecodedF64Col::Alp in RAM");
        assert!(
            decoded.approx_heap_bytes() < costs.len() * 4,
            "ALP RAM footprint ({}) should be well under half of dense Vec<f64> ({})",
            decoded.approx_heap_bytes(),
            costs.len() * 8
        );

        // Bit-exact `to_dense()` and O(1) `get(i)`
        let dense = decoded.to_dense();
        assert_eq!(dense.len(), n);
        for (i, &orig) in costs.iter().enumerate() {
            assert_eq!(dense[i].to_bits(), orig.to_bits(), "to_dense mismatch row {i}");
            assert_eq!(decoded.get(i).to_bits(), orig.to_bits(), "get mismatch row {i}");
        }

        let words = bitmask_words(n);
        let ops = [
            SimdCmpOp::Eq,
            SimdCmpOp::Neq,
            SimdCmpOp::Lt,
            SimdCmpOp::Le,
            SimdCmpOp::Gt,
            SimdCmpOp::Ge,
        ];
        let thresholds = [
            -10.0,
            -0.0050,
            -0.00255,
            -0.0,
            0.0,
            0.00001,
            0.0025,
            0.0449,
            0.0450,
            std::f64::consts::PI,
            100.0,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
        ];
        for &th in &thresholds {
            for op in ops {
                let mut got = vec![u64::MAX; words];
                let mut exp = vec![0u64; words];
                decoded.eval_cmp_mask(op, th, &mut got);
                simd_filter_f64(&costs, op, th, &mut exp);
                assert_eq!(got, exp, "ALP eval_cmp_mask mismatch op={op:?} th={th:?}");
            }
        }

        // Exact `agg_masked` parity across None, sparse, dense, only-exceptions, empty masks!
        let mut mask_no_nan = vec![0u64; words];
        let mut mask_only_exc = vec![0u64; words];
        let mut mask_sparse = vec![0u64; words];
        for i in 0..n {
            if !costs[i].is_nan() && costs[i].is_finite() {
                mask_no_nan[i / 64] |= 1u64 << (i & 63);
            }
            if i == 0 || i == 255 || i == 256 {
                mask_only_exc[i / 64] |= 1u64 << (i & 63);
            }
            if (i % 7 == 0 || (190..320).contains(&i)) && costs[i].is_finite() {
                mask_sparse[i / 64] |= 1u64 << (i & 63);
            }
        }
        let mask_empty = vec![0u64; words];
        let dense_col = DecodedF64Col::Dense(costs.clone());

        for (label, m) in [
            ("none_with_nan_inf", None),
            ("finite", Some(mask_no_nan.as_slice())),
            ("only_exceptions", Some(mask_only_exc.as_slice())),
            ("sparse", Some(mask_sparse.as_slice())),
            ("empty", Some(mask_empty.as_slice())),
        ] {
            let (ac, asum, amn, amx) = decoded.agg_masked(m);
            let (dc, dsum, dmn, dmx) = dense_col.agg_masked(m);
            assert_eq!(ac, dc, "agg count mismatch on {label}");
            assert_eq!(amn.to_bits(), dmn.to_bits(), "agg min mismatch on {label}");
            assert_eq!(amx.to_bits(), dmx.to_bits(), "agg max mismatch on {label}");
            if dsum.is_nan() {
                assert!(asum.is_nan(), "agg sum expected NaN on {label}, got {asum}");
            } else if dsum.is_infinite() {
                assert_eq!(asum, dsum, "agg sum Inf mismatch on {label}");
            } else {
                assert!(
                    (asum - dsum).abs() <= 1e-10,
                    "agg sum mismatch on {label}: alp={asum} dense={dsum}"
                );
            }
        }

        // Exact drift-free financial sum: 100,000 × 0.0025 == 250.0 exact!
        let uniform = vec![0.0025f64; 100_000];
        let enc_u = encode_f64_column(&uniform);
        let dec_u = decode_f64_column_compressed(&enc_u).unwrap();
        assert!(dec_u.is_alp());
        let (cnt, sum, mn, mx) = dec_u.agg_masked(None);
        assert_eq!(cnt, 100_000);
        assert_eq!(sum, 250.0);
        assert_eq!(mn, 0.0025);
        assert_eq!(mx, 0.0025);

        // Chimp128 & Gorilla fallback decode cleanly to `DecodedF64Col::Dense`
        let smooth: Vec<f64> = (0..300)
            .map(|i| (i as f64 * 0.017).sin() * std::f64::consts::PI)
            .collect();
        let enc_chimp = encode_f64_column(&smooth);
        let dec_chimp = decode_f64_column_compressed(&enc_chimp).unwrap();
        assert!(!dec_chimp.is_alp());
        assert_eq!(dec_chimp.to_dense(), smooth);
        let enc_gor = encode_f64_gorilla(&smooth);
        let dec_gor = decode_f64_column_compressed(&enc_gor).unwrap();
        assert!(!dec_gor.is_alp());
        assert_eq!(dec_gor.to_dense(), smooth);
    }

    #[test]
    fn test_alp_f64_col_exhaustive_all_bit_widths_0_to_64() {
        use crate::query::simd::{SimdCmpOp, bitmask_words, simd_filter_f64};

        let ops = [
            SimdCmpOp::Eq,
            SimdCmpOp::Neq,
            SimdCmpOp::Lt,
            SimdCmpOp::Le,
            SimdCmpOp::Gt,
            SimdCmpOp::Ge,
        ];

        // Test every bit_width 0..=64 with non-256-aligned row count (519 rows = 2 full tiles + 7 tail)
        let n = 519usize;
        let words = bitmask_words(n);
        for bw in 0u8..=64 {
            let max_off: u64 = if bw == 0 {
                0
            } else if bw == 64 {
                u64::MAX
            } else {
                (1u64 << bw) - 1
            };
            // Keep base negative for small/medium bw and safe-monotone up to bw=62, and also
            // exercise wrapping non-monotone fallback at bw=63/64!
            let base: i64 = if bw <= 52 {
                -((max_off / 3) as i64)
            } else if bw <= 62 {
                -(1i64 << 61)
            } else {
                1000 // tests wrapping non-monotone path for bw=63, 64!
            };
            let exp: u8 = (bw % 7) + 1;
            let fac: u8 = if bw % 3 == 0 { 1 } else { 0 };

            let mut rng = 0x1234_5678_9ABC_DEF0u64 ^ ((bw as u64) << 16);
            let mut offsets = Vec::with_capacity(n);
            for i in 0..n {
                rng = rng
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                let off = match i {
                    0 => 0,
                    1 => max_off,
                    2 => max_off / 2,
                    _ => rng & max_off,
                };
                offsets.push(off);
            }
            let packed = bitpack_u64(&offsets, bw);
            let exceptions = vec![
                (5u32, -0.0f64),
                (64u32, f64::NAN),
                (255u32, f64::INFINITY),
                (256u32, f64::NEG_INFINITY),
                (518u32, std::f64::consts::PI),
            ];
            let col = AlpF64Col {
                exp,
                fac,
                base,
                bit_width: bw,
                len: n,
                packed: std::borrow::Cow::Owned(packed),
                exceptions,
            };
            let dense = col.to_dense();
            assert_eq!(dense.len(), n);
            for idx in [0, 1, 2, 5, 63, 64, 255, 256, 517, 518] {
                assert_eq!(
                    col.get(idx).to_bits(),
                    dense[idx].to_bits(),
                    "get mismatch bw={bw} idx={idx}"
                );
            }

            let mid_v = dense[2];
            let min_v = dense[0];
            let max_v = dense[1];
            let th_list = [
                min_v - 1.0,
                min_v,
                mid_v,
                mid_v * 0.999999 + 1e-9,
                max_v,
                max_v + 1.0,
                0.0,
                -0.0,
                f64::NAN,
                f64::INFINITY,
                f64::NEG_INFINITY,
            ];
            for &th in &th_list {
                for op in ops {
                    let mut got = vec![u64::MAX; words];
                    let mut exp_m = vec![0u64; words];
                    col.eval_cmp_mask(op, th, &mut got);
                    simd_filter_f64(&dense, op, th, &mut exp_m);
                    assert_eq!(
                        got, exp_m,
                        "ALP bit-width={bw} op={op:?} th={th:?} mask mismatch"
                    );
                }
            }

            // Masked agg parity on finite subset
            let mut m = vec![0u64; words];
            for (i, &v) in dense.iter().enumerate() {
                if v.is_finite() && (i % 3 != 0 || i == 518) {
                    m[i / 64] |= 1u64 << (i & 63);
                }
            }
            let (ac, asum, amn, amx) = col.agg_masked(Some(&m));
            let (dc, dsum, dmn, dmx) = DecodedF64Col::Dense(dense).agg_masked(Some(&m));
            assert_eq!(ac, dc, "agg count mismatch bw={bw}");
            assert_eq!(amn.to_bits(), dmn.to_bits(), "agg min mismatch bw={bw}");
            assert_eq!(amx.to_bits(), dmx.to_bits(), "agg max mismatch bw={bw}");
            let scale = dsum.abs().max(1.0);
            assert!(
                (asum - dsum).abs() <= scale * 1e-9,
                "agg sum mismatch bw={bw}: alp={asum} dense={dsum}"
            );
        }
    }

    #[test]
    fn test_r6_decode_i64_as_u8_and_inplace_u64_rle_parity() {
        // 1. Test Delta+BitPack (multi-tile + tail: 1,000 rows), U64R RLE, constant, and tiny columns
        for n in [0usize, 1, 2, 255, 256, 257, 1_037] {
            let vals_bp: Vec<i64> = (0..n).map(|i| ((i * 7 + (i >> 3)) % 3) as i64).collect();
            let enc_bp = encode_i64_column_with_profile(&vals_bp, CompressionProfile::Fast);
            let exp_bp: Vec<u8> = decode_i64_column(&enc_bp)
                .unwrap()
                .into_iter()
                .map(|v| v as u8)
                .collect();
            assert_eq!(decode_i64_column_as_u8(&enc_bp).unwrap(), exp_bp, "bp n={n}");

            // U64R RLE (long runs of status 0/1/2)
            let vals_rle: Vec<i64> = (0..n).map(|i| ((i / 64) % 3) as i64).collect();
            let enc_rle = encode_i64_column_with_profile(&vals_rle, CompressionProfile::Fast);
            let exp_rle: Vec<u8> = decode_i64_column(&enc_rle)
                .unwrap()
                .into_iter()
                .map(|v| v as u8)
                .collect();
            assert_eq!(decode_i64_column_as_u8(&enc_rle).unwrap(), exp_rle, "rle n={n}");

            // Constant column (bit_width == 0)
            let vals_const = vec![2i64; n];
            let enc_const = encode_i64_column_with_profile(&vals_const, CompressionProfile::Fast);
            assert_eq!(
                decode_i64_column_as_u8(&enc_const).unwrap(),
                vec![2u8; n],
                "const n={n}"
            );

            // In-place `decode_u64_column_rle` exact parity with `decode_u64_column`
            let ts: Vec<u64> = (0..n)
                .map(|i| 1_760_000_000_000_000_000u64 + (i as u64) * 13_337 + ((i * 19) % 7) as u64)
                .collect();
            let enc_ts = encode_u64_column_fast(&ts);
            let dec_rle = decode_u64_column_rle(&enc_ts).unwrap();
            assert_eq!(dec_rle.len(), n);
            for (i, &want) in ts.iter().enumerate() {
                assert_eq!(dec_rle[i], want, "ts mismatch n={n} i={i}");
            }
        }
    }

    #[test]
    fn v112_decoded_u64_bp128_alp_range_and_compressed_string_col() {
        use crate::query::simd::SimdCmpOp;

        // 1. DecodedU64Col::Bp128 from decode_u64_column_rle
        let ts: Vec<u64> = (0..1_024u64)
            .map(|i| 1_760_000_000_000_000_000 + i * 1_000 + (i % 5))
            .collect();
        let enc_bp = encode_u64_column_delta_bp128(&ts);
        let dec = decode_u64_column_rle(&enc_bp).unwrap();
        assert!(dec.is_bp128(), "BP128 u64 column must stay DecodedU64Col::Bp128");
        assert!(dec.approx_heap_bytes() < ts.len() * 4);
        assert_eq!(dec.get(513), ts[513]);
        let mut mask = vec![0u64; ts.len().div_ceil(64)];
        dec.eval_between_mask(ts[200], ts[350], &mut mask);
        let (sum, mn, mx, cnt) = dec.agg_masked(&mask);
        assert_eq!(cnt, 151);
        assert_eq!(mn, ts[200]);
        assert_eq!(mx, ts[350]);
        assert_eq!(sum, ts[200..=350].iter().map(|&b| u128::from(b)).sum::<u128>());
        // Lazy Index<usize> compatibility
        assert_eq!(dec[200], ts[200]);

        // 2. ALP raw encode/parse + range unpack/filter (aligned + unaligned + exceptions)
        let mut floats: Vec<f64> = (0..1_033usize)
            .map(|i| (((i as i64) * 25 - 2_000) as f64) / 100.0)
            .collect();
        floats[17] = f64::NAN;
        floats[260] = -0.0;
        floats[519] = f64::INFINITY;
        let raw_alp = try_encode_alp_f64_raw(&floats).expect("decimal floats should encode ALP");
        let alp = parse_alp_f64_raw(&raw_alp).unwrap();
        for &(start, len) in &[(0usize, 256usize), (256, 512), (13, 300), (500, 600)] {
            let avail = floats.len().saturating_sub(start).min(len);
            let mut dst = vec![0.0f64; avail];
            assert_eq!(alp.unpack_range(start, len, &mut dst), avail);
            for k in 0..avail {
                assert_eq!(dst[k].to_bits(), floats[start + k].to_bits());
            }
            let mut fmask = vec![u64::MAX; avail.div_ceil(64) + 1];
            let th = 1.5f64;
            for op in [
                SimdCmpOp::Eq,
                SimdCmpOp::Neq,
                SimdCmpOp::Lt,
                SimdCmpOp::Le,
                SimdCmpOp::Gt,
                SimdCmpOp::Ge,
            ] {
                alp.eval_cmp_mask_range(start, len, op, th, &mut fmask);
                for k in 0..avail {
                    let bit = ((fmask[k / 64] >> (k & 63)) & 1) != 0;
                    assert_eq!(
                        bit,
                        cmp_f64_op(floats[start + k], op, th),
                        "ALP range cmp mismatch start={start} len={len} op={op:?} k={k}"
                    );
                }
            }
            alp.eval_between_mask_range(start, len, -0.5, 2.5, &mut fmask);
            for k in 0..avail {
                let bit = ((fmask[k / 64] >> (k & 63)) & 1) != 0;
                let v = floats[start + k];
                assert_eq!(bit, (-0.5..=2.5).contains(&v));
            }
        }

        // 3. CompressedStringCol Fdbp + Zdf3 zero-unpack roundtrip & filters
        let statuses: Vec<String> = (0..1_024)
            .map(|i| match i % 4 {
                0 => "SHIP".to_string(),
                1 => "AIR".to_string(),
                2 => "RAIL".to_string(),
                _ => "TRUCK".to_string(),
            })
            .collect();
        let fdbp_bytes = encode_string_column_freq_dict_bp128(&statuses);
        let fdbp_col = decode_string_column_compressed(&fdbp_bytes).unwrap();
        assert!(matches!(fdbp_col, CompressedStringCol::Fdbp { .. }));
        assert_eq!(fdbp_col.get(7), "TRUCK");
        let mut smask = vec![0u64; statuses.len().div_ceil(64)];
        fdbp_col.eval_eq_mask("RAIL", true, &mut smask).unwrap();
        for (i, s) in statuses.iter().enumerate() {
            assert_eq!(((smask[i / 64] >> (i & 63)) & 1) != 0, s == "RAIL");
        }
        assert_eq!(fdbp_col.to_dense().unwrap(), statuses);

        let urls: Vec<String> = (0..320)
            .map(|i| format!("https://api.trajectdb.dev/v1/traces/{i:06}/spans?region=us-east-{}", i % 5))
            .collect();
        let zdf3_bytes = encode_string_column_zdf3(&urls, 64, 3).unwrap();
        let zdf3_col = decode_string_column_compressed(&zdf3_bytes).unwrap();
        assert!(matches!(zdf3_col, CompressedStringCol::Zdf3(_)));
        assert_eq!(zdf3_col.get(199), urls[199]);
        let mut zmask = vec![0u64; urls.len().div_ceil(64)];
        zdf3_col
            .eval_like_mask(&|s| s.ends_with("us-east-3"), &mut zmask)
            .unwrap();
        for (i, s) in urls.iter().enumerate() {
            assert_eq!(((zmask[i / 64] >> (i & 63)) & 1) != 0, s.ends_with("us-east-3"));
        }
        assert_eq!(zdf3_col.to_dense().unwrap(), urls);
    }
}
