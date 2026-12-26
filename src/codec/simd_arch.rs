//! Explicit Hardware SIMD Intrinsics (`std::arch` AVX2 / SSE2 / ARM64 NEON) with 100% Bit-Exact
//! Scalar Fallback for Columnar Filtering, Aggregation, Bitmask Ops, HLL++ Merging, SwissTable
//! 16-Way Control Probing, FastLanes Bit-Unpacking, and Vectorized Delta Prefix-Sum.
//!
//! Runtime ISA dispatch:
//! - `x86_64`: AVX2 (`#[target_feature(enable = "avx2")]` guarded by `is_x86_feature_detected!("avx2")`),
//!   and baseline SSE2 for 16-way SwissTable probing (`SimdControlProbe16`).
//! - `aarch64`: ARM64 NEON (`std::arch::aarch64::*`, mandatory on all AArch64 CPUs).
//! - All other targets & unaligned tails: exact scalar fallback.

#![allow(unsafe_op_in_unsafe_fn)]

pub use crate::query::simd::SimdCmpOp;

/// SwissTable empty control-byte sentinel (`0b1000_0000`, MSB = 1).
pub const CTRL_EMPTY: u8 = 0x80;
/// SwissTable deleted/tombstone control-byte sentinel (`0b1111_1110`, MSB = 1).
pub const CTRL_DELETED: u8 = 0xFE;

/// Report the active hardware SIMD ISA selected at runtime: `"avx2"`, `"neon"`, or `"scalar"`.
#[inline]
pub fn active_hw_simd_isa() -> &'static str {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            return "avx2";
        }
        "scalar"
    }
    #[cfg(target_arch = "aarch64")]
    {
        "neon"
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        "scalar"
    }
}

// ── Shared AArch64 NEON Bitmask Packing Helpers ──────────────────────────────────────────────────

#[cfg(target_arch = "aarch64")]
mod neon_helpers {
    use std::arch::aarch64::*;

    const BYTE_BIT_WEIGHTS: [u8; 16] = [
        1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128,
    ];

    /// Pack 16 lane masks (each `0x00` or `0xFF`) into a 16-bit bitmask (bit `i` = lane `i`).
    #[target_feature(enable = "neon")]
    #[inline]
    pub unsafe fn movemask_u8x16(v: uint8x16_t) -> u16 {
        let w = vld1q_u8(BYTE_BIT_WEIGHTS.as_ptr());
        let masked = vandq_u8(v, w);
        let p1 = vpaddq_u8(masked, masked);
        let p2 = vpaddq_u8(p1, p1);
        let p3 = vpaddq_u8(p2, p2);
        u16::from_le(vgetq_lane_u16(vreinterpretq_u16_u8(p3), 0))
    }

    /// Pack 4 × 16-byte lane masks (64 total lanes, each `0x00` or `0xFF`) into one `u64` bitmask
    /// using 4 `vpaddq_u8` reductions and a single SIMD-to-GPR transfer!
    #[target_feature(enable = "neon")]
    #[inline]
    pub unsafe fn movemask_4x_u8x16(
        c0: uint8x16_t,
        c1: uint8x16_t,
        c2: uint8x16_t,
        c3: uint8x16_t,
    ) -> u64 {
        let w = vld1q_u8(BYTE_BIT_WEIGHTS.as_ptr());
        let b0 = vandq_u8(c0, w);
        let b1 = vandq_u8(c1, w);
        let b2 = vandq_u8(c2, w);
        let b3 = vandq_u8(c3, w);
        let p01 = vpaddq_u8(b0, b1);
        let p23 = vpaddq_u8(b2, b3);
        let q = vpaddq_u8(p01, p23);
        let r = vpaddq_u8(q, q);
        u64::from_le(vgetq_lane_u64(vreinterpretq_u64_u8(r), 0))
    }

    /// Narrow 8 × `uint64x2_t` comparison masks (16 lanes, each `0` or `!0u64`) into `uint8x16_t`
    /// where each byte is `0x00` or `0xFF`.
    #[target_feature(enable = "neon")]
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn narrow_8x_u64x2_to_u8x16(
        m0: uint64x2_t,
        m1: uint64x2_t,
        m2: uint64x2_t,
        m3: uint64x2_t,
        m4: uint64x2_t,
        m5: uint64x2_t,
        m6: uint64x2_t,
        m7: uint64x2_t,
    ) -> uint8x16_t {
        let a0 = vuzp1q_u32(vreinterpretq_u32_u64(m0), vreinterpretq_u32_u64(m1));
        let a1 = vuzp1q_u32(vreinterpretq_u32_u64(m2), vreinterpretq_u32_u64(m3));
        let a2 = vuzp1q_u32(vreinterpretq_u32_u64(m4), vreinterpretq_u32_u64(m5));
        let a3 = vuzp1q_u32(vreinterpretq_u32_u64(m6), vreinterpretq_u32_u64(m7));
        let b0 = vuzp1q_u16(vreinterpretq_u16_u32(a0), vreinterpretq_u16_u32(a1));
        let b1 = vuzp1q_u16(vreinterpretq_u16_u32(a2), vreinterpretq_u16_u32(a3));
        vuzp1q_u8(vreinterpretq_u8_u16(b0), vreinterpretq_u8_u16(b1))
    }

    /// Narrow 4 × `uint32x4_t` comparison masks (16 lanes) into `uint8x16_t`.
    #[target_feature(enable = "neon")]
    #[inline]
    pub unsafe fn narrow_4x_u32x4_to_u8x16(
        m0: uint32x4_t,
        m1: uint32x4_t,
        m2: uint32x4_t,
        m3: uint32x4_t,
    ) -> uint8x16_t {
        let b0 = vuzp1q_u16(vreinterpretq_u16_u32(m0), vreinterpretq_u16_u32(m1));
        let b1 = vuzp1q_u16(vreinterpretq_u16_u32(m2), vreinterpretq_u16_u32(m3));
        vuzp1q_u8(vreinterpretq_u8_u16(b0), vreinterpretq_u8_u16(b1))
    }
}

// ── 1. Hardware SIMD `f64` Filter ────────────────────────────────────────────────────────────────

#[cfg(any(not(target_arch = "aarch64"), test))]
#[inline]
fn filter_f64_scalar(values: &[f64], op: SimdCmpOp, threshold: f64, out_bitmap: &mut [u64]) {
    let words = values.len().div_ceil(64).min(out_bitmap.len());
    for (w_idx, slot) in out_bitmap.iter_mut().enumerate().take(words) {
        let base = w_idx * 64;
        let end = (base + 64).min(values.len());
        let slice = &values[base..end];
        let mut bits = 0u64;
        match op {
            SimdCmpOp::Eq => {
                for (j, &v) in slice.iter().enumerate() {
                    bits |= u64::from(v == threshold) << j;
                }
            }
            SimdCmpOp::Neq => {
                for (j, &v) in slice.iter().enumerate() {
                    bits |= u64::from(v != threshold) << j;
                }
            }
            SimdCmpOp::Lt => {
                for (j, &v) in slice.iter().enumerate() {
                    bits |= u64::from(v < threshold) << j;
                }
            }
            SimdCmpOp::Le => {
                for (j, &v) in slice.iter().enumerate() {
                    bits |= u64::from(v <= threshold) << j;
                }
            }
            SimdCmpOp::Gt => {
                for (j, &v) in slice.iter().enumerate() {
                    bits |= u64::from(v > threshold) << j;
                }
            }
            SimdCmpOp::Ge => {
                for (j, &v) in slice.iter().enumerate() {
                    bits |= u64::from(v >= threshold) << j;
                }
            }
        }
        *slot = bits;
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn filter_f64_avx2_imm<const IMM: i32>(
    values: &[f64],
    op: SimdCmpOp,
    threshold: f64,
    out_bitmap: &mut [u64],
) {
    use std::arch::x86_64::{_mm256_cmp_pd, _mm256_loadu_pd, _mm256_movemask_pd, _mm256_set1_pd};
    let words = values.len().div_ceil(64).min(out_bitmap.len());
    let vt = _mm256_set1_pd(threshold);
    let ptr = values.as_ptr();
    let full_words = (values.len() / 64).min(words);

    for (w_idx, slot) in out_bitmap.iter_mut().enumerate().take(full_words) {
        let base = ptr.add(w_idx * 64);
        let mut bits = 0u64;
        let mut g = 0usize;
        while g < 64 {
            let m0 = _mm256_movemask_pd(_mm256_cmp_pd::<IMM>(_mm256_loadu_pd(base.add(g)), vt))
                as u64;
            let m1 = _mm256_movemask_pd(_mm256_cmp_pd::<IMM>(
                _mm256_loadu_pd(base.add(g + 4)),
                vt,
            )) as u64;
            let m2 = _mm256_movemask_pd(_mm256_cmp_pd::<IMM>(
                _mm256_loadu_pd(base.add(g + 8)),
                vt,
            )) as u64;
            let m3 = _mm256_movemask_pd(_mm256_cmp_pd::<IMM>(
                _mm256_loadu_pd(base.add(g + 12)),
                vt,
            )) as u64;
            bits |= (m0 | (m1 << 4) | (m2 << 8) | (m3 << 12)) << g;
            g += 16;
        }
        *slot = bits;
    }

    if full_words < words {
        let base_idx = full_words * 64;
        let tail = &values[base_idx..];
        let mut bits = 0u64;
        let mut j = 0usize;
        while j + 4 <= tail.len() {
            let m = _mm256_movemask_pd(_mm256_cmp_pd::<IMM>(
                _mm256_loadu_pd(tail.as_ptr().add(j)),
                vt,
            )) as u64;
            bits |= m << j;
            j += 4;
        }
        while j < tail.len() {
            let v = tail[j];
            let hit = match op {
                SimdCmpOp::Eq => v == threshold,
                SimdCmpOp::Neq => v != threshold,
                SimdCmpOp::Lt => v < threshold,
                SimdCmpOp::Le => v <= threshold,
                SimdCmpOp::Gt => v > threshold,
                SimdCmpOp::Ge => v >= threshold,
            };
            bits |= u64::from(hit) << j;
            j += 1;
        }
        out_bitmap[full_words] = bits;
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn filter_f64_avx2(values: &[f64], op: SimdCmpOp, threshold: f64, out_bitmap: &mut [u64]) {
    use std::arch::x86_64::{
        _CMP_EQ_OQ, _CMP_GE_OQ, _CMP_GT_OQ, _CMP_LE_OQ, _CMP_LT_OQ, _CMP_NEQ_UQ,
    };
    match op {
        SimdCmpOp::Eq => filter_f64_avx2_imm::<_CMP_EQ_OQ>(values, op, threshold, out_bitmap),
        SimdCmpOp::Neq => filter_f64_avx2_imm::<_CMP_NEQ_UQ>(values, op, threshold, out_bitmap),
        SimdCmpOp::Lt => filter_f64_avx2_imm::<_CMP_LT_OQ>(values, op, threshold, out_bitmap),
        SimdCmpOp::Le => filter_f64_avx2_imm::<_CMP_LE_OQ>(values, op, threshold, out_bitmap),
        SimdCmpOp::Gt => filter_f64_avx2_imm::<_CMP_GT_OQ>(values, op, threshold, out_bitmap),
        SimdCmpOp::Ge => filter_f64_avx2_imm::<_CMP_GE_OQ>(values, op, threshold, out_bitmap),
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn filter_f64_neon(values: &[f64], op: SimdCmpOp, threshold: f64, out_bitmap: &mut [u64]) {
    use neon_helpers::{movemask_4x_u8x16, narrow_8x_u64x2_to_u8x16};
    use std::arch::aarch64::*;

    #[target_feature(enable = "neon")]
    #[inline]
    unsafe fn cmp2(v: float64x2_t, vt: float64x2_t, op: SimdCmpOp) -> uint64x2_t {
        match op {
            SimdCmpOp::Eq => vceqq_f64(v, vt),
            SimdCmpOp::Neq => vreinterpretq_u64_u32(vmvnq_u32(vreinterpretq_u32_u64(vceqq_f64(
                v, vt,
            )))),
            SimdCmpOp::Lt => vcltq_f64(v, vt),
            SimdCmpOp::Le => vcleq_f64(v, vt),
            SimdCmpOp::Gt => vcgtq_f64(v, vt),
            SimdCmpOp::Ge => vcgeq_f64(v, vt),
        }
    }

    #[target_feature(enable = "neon")]
    #[inline]
    unsafe fn cmp16(ptr: *const f64, vt: float64x2_t, op: SimdCmpOp) -> uint8x16_t {
        narrow_8x_u64x2_to_u8x16(
            cmp2(vld1q_f64(ptr), vt, op),
            cmp2(vld1q_f64(ptr.add(2)), vt, op),
            cmp2(vld1q_f64(ptr.add(4)), vt, op),
            cmp2(vld1q_f64(ptr.add(6)), vt, op),
            cmp2(vld1q_f64(ptr.add(8)), vt, op),
            cmp2(vld1q_f64(ptr.add(10)), vt, op),
            cmp2(vld1q_f64(ptr.add(12)), vt, op),
            cmp2(vld1q_f64(ptr.add(14)), vt, op),
        )
    }

    let words = values.len().div_ceil(64).min(out_bitmap.len());
    let vt = vdupq_n_f64(threshold);
    let ptr = values.as_ptr();
    let full_words = (values.len() / 64).min(words);

    for (w_idx, slot) in out_bitmap.iter_mut().enumerate().take(full_words) {
        let base = ptr.add(w_idx * 64);
        let c0 = cmp16(base, vt, op);
        let c1 = cmp16(base.add(16), vt, op);
        let c2 = cmp16(base.add(32), vt, op);
        let c3 = cmp16(base.add(48), vt, op);
        *slot = movemask_4x_u8x16(c0, c1, c2, c3);
    }

    if full_words < words {
        let base_idx = full_words * 64;
        let tail = &values[base_idx..];
        let mut bits = 0u64;
        let mut j = 0usize;
        while j + 16 <= tail.len() {
            let c = cmp16(tail.as_ptr().add(j), vt, op);
            bits |= (neon_helpers::movemask_u8x16(c) as u64) << j;
            j += 16;
        }
        while j < tail.len() {
            let v = tail[j];
            let hit = match op {
                SimdCmpOp::Eq => v == threshold,
                SimdCmpOp::Neq => v != threshold,
                SimdCmpOp::Lt => v < threshold,
                SimdCmpOp::Le => v <= threshold,
                SimdCmpOp::Gt => v > threshold,
                SimdCmpOp::Ge => v >= threshold,
            };
            bits |= u64::from(hit) << j;
            j += 1;
        }
        out_bitmap[full_words] = bits;
    }
}

/// Hardware SIMD IEEE-754 `f64` comparison filter writing a 64-row packed bitmask.
///
/// Exact IEEE-754 semantics:
/// - `NaN <op> x == false` for `Eq`, `Lt`, `Le`, `Gt`, `Ge`, and `true` for `Neq`.
/// - `-0.0 == 0.0` is `true`.
/// - Unused high bits in the final partial word are always zeroed.
#[inline]
pub fn simd_filter_f64_hw(values: &[f64], op: SimdCmpOp, threshold: f64, out_bitmap: &mut [u64]) {
    if values.is_empty() || out_bitmap.is_empty() {
        return;
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on AArch64.
        unsafe {
            filter_f64_neon(values, op, threshold, out_bitmap);
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 verified at runtime.
            unsafe {
                filter_f64_avx2(values, op, threshold, out_bitmap);
            }
            return;
        }
        filter_f64_scalar(values, op, threshold, out_bitmap);
    }
}

// ── 2. Hardware SIMD `f64` Horizontal Sum (+ Optional Selection Bitmask) ─────────────────────────

#[cfg(not(target_arch = "aarch64"))]
#[inline]
fn sum_f64_unmasked_scalar(values: &[f64]) -> f64 {
    let mut s0 = 0.0f64;
    let mut s1 = 0.0f64;
    let mut s2 = 0.0f64;
    let mut s3 = 0.0f64;
    let (chunks, rem) = values.as_chunks::<4>();
    for c in chunks {
        s0 += c[0];
        s1 += c[1];
        s2 += c[2];
        s3 += c[3];
    }
    let mut sum = (s0 + s1) + (s2 + s3);
    for &v in rem {
        sum += v;
    }
    sum
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn sum_f64_unmasked_avx2(values: &[f64]) -> f64 {
    use std::arch::x86_64::{_mm256_add_pd, _mm256_loadu_pd, _mm256_setzero_pd, _mm256_storeu_pd};
    let mut a0 = _mm256_setzero_pd();
    let mut a1 = _mm256_setzero_pd();
    let mut a2 = _mm256_setzero_pd();
    let mut a3 = _mm256_setzero_pd();
    let mut i = 0usize;
    let n = values.len();
    let ptr = values.as_ptr();
    while i + 16 <= n {
        a0 = _mm256_add_pd(a0, _mm256_loadu_pd(ptr.add(i)));
        a1 = _mm256_add_pd(a1, _mm256_loadu_pd(ptr.add(i + 4)));
        a2 = _mm256_add_pd(a2, _mm256_loadu_pd(ptr.add(i + 8)));
        a3 = _mm256_add_pd(a3, _mm256_loadu_pd(ptr.add(i + 12)));
        i += 16;
    }
    while i + 4 <= n {
        a0 = _mm256_add_pd(a0, _mm256_loadu_pd(ptr.add(i)));
        i += 4;
    }
    let acc = _mm256_add_pd(_mm256_add_pd(a0, a1), _mm256_add_pd(a2, a3));
    let mut tmp = [0.0f64; 4];
    _mm256_storeu_pd(tmp.as_mut_ptr(), acc);
    let mut sum = (tmp[0] + tmp[1]) + (tmp[2] + tmp[3]);
    while i < n {
        sum += values[i];
        i += 1;
    }
    sum
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn sum_f64_masked_word64_avx2(block: *const f64, mut word: u64) -> f64 {
    use std::arch::x86_64::{
        _mm256_add_pd, _mm256_and_pd, _mm256_and_si256, _mm256_castsi256_pd, _mm256_cmpeq_epi64,
        _mm256_loadu_pd, _mm256_set1_epi64x, _mm256_setr_epi64x, _mm256_setzero_pd,
        _mm256_storeu_pd,
    };
    let bit_quad = _mm256_setr_epi64x(1, 2, 4, 8);
    let mut a0 = _mm256_setzero_pd();
    let mut a1 = _mm256_setzero_pd();
    let mut i = 0usize;
    while i < 64 {
        let vw0 = _mm256_set1_epi64x(word as i64);
        let m0 = _mm256_cmpeq_epi64(_mm256_and_si256(vw0, bit_quad), bit_quad);
        let v0 = _mm256_and_pd(_mm256_loadu_pd(block.add(i)), _mm256_castsi256_pd(m0));
        a0 = _mm256_add_pd(a0, v0);
        word >>= 4;

        let vw1 = _mm256_set1_epi64x(word as i64);
        let m1 = _mm256_cmpeq_epi64(_mm256_and_si256(vw1, bit_quad), bit_quad);
        let v1 = _mm256_and_pd(_mm256_loadu_pd(block.add(i + 4)), _mm256_castsi256_pd(m1));
        a1 = _mm256_add_pd(a1, v1);
        word >>= 4;

        i += 8;
    }
    let acc = _mm256_add_pd(a0, a1);
    let mut tmp = [0.0f64; 4];
    _mm256_storeu_pd(tmp.as_mut_ptr(), acc);
    (tmp[0] + tmp[1]) + (tmp[2] + tmp[3])
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn sum_f64_unmasked_neon(values: &[f64]) -> f64 {
    use std::arch::aarch64::{vaddq_f64, vdupq_n_f64, vgetq_lane_f64, vld1q_f64};
    let mut a0 = vdupq_n_f64(0.0);
    let mut a1 = vdupq_n_f64(0.0);
    let mut a2 = vdupq_n_f64(0.0);
    let mut a3 = vdupq_n_f64(0.0);
    let mut i = 0usize;
    let n = values.len();
    let ptr = values.as_ptr();
    while i + 8 <= n {
        a0 = vaddq_f64(a0, vld1q_f64(ptr.add(i)));
        a1 = vaddq_f64(a1, vld1q_f64(ptr.add(i + 2)));
        a2 = vaddq_f64(a2, vld1q_f64(ptr.add(i + 4)));
        a3 = vaddq_f64(a3, vld1q_f64(ptr.add(i + 6)));
        i += 8;
    }
    while i + 2 <= n {
        a0 = vaddq_f64(a0, vld1q_f64(ptr.add(i)));
        i += 2;
    }
    let acc = vaddq_f64(vaddq_f64(a0, a1), vaddq_f64(a2, a3));
    let mut sum = vgetq_lane_f64(acc, 0) + vgetq_lane_f64(acc, 1);
    while i < n {
        sum += values[i];
        i += 1;
    }
    sum
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn sum_f64_masked_word64_neon(block: *const f64, mut word: u64) -> f64 {
    use std::arch::aarch64::{
        vaddq_f64, vbslq_f64, vdupq_n_f64, vdupq_n_u64, vgetq_lane_f64, vld1q_f64, vld1q_u64,
        vtstq_u64,
    };
    const PAIR0: [u64; 2] = [1, 2];
    const PAIR1: [u64; 2] = [4, 8];
    let p0 = vld1q_u64(PAIR0.as_ptr());
    let p1 = vld1q_u64(PAIR1.as_ptr());
    let zero = vdupq_n_f64(0.0);
    let mut a0 = zero;
    let mut a1 = zero;
    let mut i = 0usize;
    while i < 64 {
        let vw = vdupq_n_u64(word);
        let m0 = vtstq_u64(vw, p0);
        let m1 = vtstq_u64(vw, p1);
        a0 = vaddq_f64(a0, vbslq_f64(m0, vld1q_f64(block.add(i)), zero));
        a1 = vaddq_f64(a1, vbslq_f64(m1, vld1q_f64(block.add(i + 2)), zero));
        word >>= 4;
        i += 4;
    }
    let acc = vaddq_f64(a0, a1);
    vgetq_lane_f64(acc, 0) + vgetq_lane_f64(acc, 1)
}

#[inline]
fn sum_f64_unmasked_hw(values: &[f64]) -> f64 {
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on AArch64.
        unsafe { sum_f64_unmasked_neon(values) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 verified at runtime.
            return unsafe { sum_f64_unmasked_avx2(values) };
        }
        sum_f64_unmasked_scalar(values)
    }
}

/// Hardware SIMD horizontal sum and active-row count over `values`, with optional 64-row packed
/// selection bitmap.
///
/// Unselected lanes are bitwise-masked to `+0.0` (never multiplied by `0.0`), so unselected `NaN`
/// or `±Inf` values never poison the sum while selected `NaN` / `±Inf` preserve IEEE-754 semantics.
#[inline]
pub fn simd_sum_f64_hw(values: &[f64], selection_bitmap: Option<&[u64]>) -> (f64, u64) {
    if values.is_empty() {
        return (0.0, 0);
    }
    let Some(mask) = selection_bitmap else {
        return (sum_f64_unmasked_hw(values), values.len() as u64);
    };
    let n = values.len();
    let mut sum = 0.0f64;
    let mut cnt = 0u64;

    #[cfg(target_arch = "x86_64")]
    let has_avx2 = std::arch::is_x86_feature_detected!("avx2");

    for (w_idx, &word) in mask.iter().enumerate() {
        let base = w_idx * 64;
        if base >= n {
            break;
        }
        if word == 0 {
            continue;
        }
        if word == u64::MAX && base + 64 <= n {
            sum += sum_f64_unmasked_hw(&values[base..base + 64]);
            cnt += 64;
            continue;
        }
        if base + 64 <= n && word.count_ones() >= 24 {
            #[cfg(target_arch = "x86_64")]
            if has_avx2 {
                // SAFETY: AVX2 verified at runtime and `base + 64 <= n`.
                sum += unsafe { sum_f64_masked_word64_avx2(values.as_ptr().add(base), word) };
                cnt += word.count_ones() as u64;
                continue;
            }
            #[cfg(target_arch = "aarch64")]
            {
                // SAFETY: NEON is mandatory on AArch64 and `base + 64 <= n`.
                sum += unsafe { sum_f64_masked_word64_neon(values.as_ptr().add(base), word) };
                cnt += word.count_ones() as u64;
                continue;
            }
        }
        let mut w = word;
        while w != 0 {
            let bit = w.trailing_zeros() as usize;
            let idx = base + bit;
            if idx >= n {
                break;
            }
            sum += values[idx];
            cnt += 1;
            w &= w - 1;
        }
    }
    (sum, cnt)
}

// ── 3. Hardware SIMD `u64` Filter (Full Unsigned `0..=u64::MAX`) ─────────────────────────────────

#[cfg(any(not(target_arch = "aarch64"), test))]
#[inline]
fn filter_u64_scalar(values: &[u64], op: SimdCmpOp, threshold: u64, out_bitmap: &mut [u64]) {
    let words = values.len().div_ceil(64).min(out_bitmap.len());
    for (w_idx, slot) in out_bitmap.iter_mut().enumerate().take(words) {
        let base = w_idx * 64;
        let end = (base + 64).min(values.len());
        let slice = &values[base..end];
        let mut bits = 0u64;
        match op {
            SimdCmpOp::Eq => {
                for (j, &v) in slice.iter().enumerate() {
                    bits |= u64::from(v == threshold) << j;
                }
            }
            SimdCmpOp::Neq => {
                for (j, &v) in slice.iter().enumerate() {
                    bits |= u64::from(v != threshold) << j;
                }
            }
            SimdCmpOp::Lt => {
                for (j, &v) in slice.iter().enumerate() {
                    bits |= u64::from(v < threshold) << j;
                }
            }
            SimdCmpOp::Le => {
                for (j, &v) in slice.iter().enumerate() {
                    bits |= u64::from(v <= threshold) << j;
                }
            }
            SimdCmpOp::Gt => {
                for (j, &v) in slice.iter().enumerate() {
                    bits |= u64::from(v > threshold) << j;
                }
            }
            SimdCmpOp::Ge => {
                for (j, &v) in slice.iter().enumerate() {
                    bits |= u64::from(v >= threshold) << j;
                }
            }
        }
        *slot = bits;
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn filter_u64_avx2(values: &[u64], op: SimdCmpOp, threshold: u64, out_bitmap: &mut [u64]) {
    use std::arch::x86_64::{
        __m256i, _mm256_castsi256_pd, _mm256_cmpeq_epi64, _mm256_cmpgt_epi64, _mm256_loadu_si256,
        _mm256_movemask_pd, _mm256_set1_epi64x, _mm256_xor_si256,
    };

    const SIGN_BIT: u64 = 0x8000_0000_0000_0000;
    let vsign = _mm256_set1_epi64x(SIGN_BIT as i64);
    let vt_raw = _mm256_set1_epi64x(threshold as i64);
    let vt_biased = _mm256_set1_epi64x((threshold ^ SIGN_BIT) as i64);

    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn cmp4(
        ptr: *const u64,
        op: SimdCmpOp,
        vt_raw: __m256i,
        vt_biased: __m256i,
        vsign: __m256i,
    ) -> u64 {
        let v = _mm256_loadu_si256(ptr as *const __m256i);
        let (cmp, invert) = match op {
            SimdCmpOp::Eq => (_mm256_cmpeq_epi64(v, vt_raw), false),
            SimdCmpOp::Neq => (_mm256_cmpeq_epi64(v, vt_raw), true),
            SimdCmpOp::Gt => (_mm256_cmpgt_epi64(_mm256_xor_si256(v, vsign), vt_biased), false),
            SimdCmpOp::Le => (_mm256_cmpgt_epi64(_mm256_xor_si256(v, vsign), vt_biased), true),
            SimdCmpOp::Lt => (_mm256_cmpgt_epi64(vt_biased, _mm256_xor_si256(v, vsign)), false),
            SimdCmpOp::Ge => (_mm256_cmpgt_epi64(vt_biased, _mm256_xor_si256(v, vsign)), true),
        };
        let m = _mm256_movemask_pd(_mm256_castsi256_pd(cmp)) as u64;
        if invert { m ^ 0xF } else { m }
    }

    let words = values.len().div_ceil(64).min(out_bitmap.len());
    let ptr = values.as_ptr();
    let full_words = (values.len() / 64).min(words);

    for (w_idx, slot) in out_bitmap.iter_mut().enumerate().take(full_words) {
        let base = ptr.add(w_idx * 64);
        let mut bits = 0u64;
        let mut g = 0usize;
        while g < 64 {
            let m0 = cmp4(base.add(g), op, vt_raw, vt_biased, vsign);
            let m1 = cmp4(base.add(g + 4), op, vt_raw, vt_biased, vsign);
            let m2 = cmp4(base.add(g + 8), op, vt_raw, vt_biased, vsign);
            let m3 = cmp4(base.add(g + 12), op, vt_raw, vt_biased, vsign);
            bits |= (m0 | (m1 << 4) | (m2 << 8) | (m3 << 12)) << g;
            g += 16;
        }
        *slot = bits;
    }

    if full_words < words {
        let tail = &values[full_words * 64..];
        let mut bits = 0u64;
        let mut j = 0usize;
        while j + 4 <= tail.len() {
            bits |= cmp4(tail.as_ptr().add(j), op, vt_raw, vt_biased, vsign) << j;
            j += 4;
        }
        while j < tail.len() {
            let v = tail[j];
            let hit = match op {
                SimdCmpOp::Eq => v == threshold,
                SimdCmpOp::Neq => v != threshold,
                SimdCmpOp::Lt => v < threshold,
                SimdCmpOp::Le => v <= threshold,
                SimdCmpOp::Gt => v > threshold,
                SimdCmpOp::Ge => v >= threshold,
            };
            bits |= u64::from(hit) << j;
            j += 1;
        }
        out_bitmap[full_words] = bits;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn filter_u64_neon(values: &[u64], op: SimdCmpOp, threshold: u64, out_bitmap: &mut [u64]) {
    use neon_helpers::{movemask_4x_u8x16, movemask_u8x16, narrow_8x_u64x2_to_u8x16};
    use std::arch::aarch64::*;

    #[target_feature(enable = "neon")]
    #[inline]
    unsafe fn cmp2(v: uint64x2_t, vt: uint64x2_t, op: SimdCmpOp) -> uint64x2_t {
        match op {
            SimdCmpOp::Eq => vceqq_u64(v, vt),
            SimdCmpOp::Neq => vreinterpretq_u64_u32(vmvnq_u32(vreinterpretq_u32_u64(vceqq_u64(
                v, vt,
            )))),
            SimdCmpOp::Lt => vcltq_u64(v, vt),
            SimdCmpOp::Le => vcleq_u64(v, vt),
            SimdCmpOp::Gt => vcgtq_u64(v, vt),
            SimdCmpOp::Ge => vcgeq_u64(v, vt),
        }
    }

    #[target_feature(enable = "neon")]
    #[inline]
    unsafe fn cmp16(ptr: *const u64, vt: uint64x2_t, op: SimdCmpOp) -> uint8x16_t {
        narrow_8x_u64x2_to_u8x16(
            cmp2(vld1q_u64(ptr), vt, op),
            cmp2(vld1q_u64(ptr.add(2)), vt, op),
            cmp2(vld1q_u64(ptr.add(4)), vt, op),
            cmp2(vld1q_u64(ptr.add(6)), vt, op),
            cmp2(vld1q_u64(ptr.add(8)), vt, op),
            cmp2(vld1q_u64(ptr.add(10)), vt, op),
            cmp2(vld1q_u64(ptr.add(12)), vt, op),
            cmp2(vld1q_u64(ptr.add(14)), vt, op),
        )
    }

    let words = values.len().div_ceil(64).min(out_bitmap.len());
    let vt = vdupq_n_u64(threshold);
    let ptr = values.as_ptr();
    let full_words = (values.len() / 64).min(words);

    for (w_idx, slot) in out_bitmap.iter_mut().enumerate().take(full_words) {
        let base = ptr.add(w_idx * 64);
        let c0 = cmp16(base, vt, op);
        let c1 = cmp16(base.add(16), vt, op);
        let c2 = cmp16(base.add(32), vt, op);
        let c3 = cmp16(base.add(48), vt, op);
        *slot = movemask_4x_u8x16(c0, c1, c2, c3);
    }

    if full_words < words {
        let tail = &values[full_words * 64..];
        let mut bits = 0u64;
        let mut j = 0usize;
        while j + 16 <= tail.len() {
            bits |= (movemask_u8x16(cmp16(tail.as_ptr().add(j), vt, op)) as u64) << j;
            j += 16;
        }
        while j < tail.len() {
            let v = tail[j];
            let hit = match op {
                SimdCmpOp::Eq => v == threshold,
                SimdCmpOp::Neq => v != threshold,
                SimdCmpOp::Lt => v < threshold,
                SimdCmpOp::Le => v <= threshold,
                SimdCmpOp::Gt => v > threshold,
                SimdCmpOp::Ge => v >= threshold,
            };
            bits |= u64::from(hit) << j;
            j += 1;
        }
        out_bitmap[full_words] = bits;
    }
}

/// Hardware SIMD unsigned `u64` comparison filter over full `0..=u64::MAX` range.
///
/// On AVX2, biases both operands by `0x8000_0000_0000_0000` (`i64::MIN as u64`) so signed
/// `_mm256_cmpgt_epi64` produces exact unsigned ordering across the full 64-bit domain.
#[inline]
pub fn simd_filter_u64_hw(values: &[u64], op: SimdCmpOp, threshold: u64, out_bitmap: &mut [u64]) {
    if values.is_empty() || out_bitmap.is_empty() {
        return;
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on AArch64.
        unsafe {
            filter_u64_neon(values, op, threshold, out_bitmap);
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 verified at runtime.
            unsafe {
                filter_u64_avx2(values, op, threshold, out_bitmap);
            }
            return;
        }
        filter_u64_scalar(values, op, threshold, out_bitmap);
    }
}

// ── 3b. Hardware SIMD Signed `i64` Filter & `u32` Equality Filter ────────────────────────────────

#[cfg(any(not(target_arch = "aarch64"), test))]
#[inline]
fn filter_i64_scalar(values: &[i64], op: SimdCmpOp, threshold: i64, out_bitmap: &mut [u64]) {
    let words = values.len().div_ceil(64).min(out_bitmap.len());
    for (w_idx, slot) in out_bitmap.iter_mut().enumerate().take(words) {
        let base = w_idx * 64;
        let end = (base + 64).min(values.len());
        let slice = &values[base..end];
        let mut bits = 0u64;
        match op {
            SimdCmpOp::Eq => {
                for (j, &v) in slice.iter().enumerate() {
                    bits |= u64::from(v == threshold) << j;
                }
            }
            SimdCmpOp::Neq => {
                for (j, &v) in slice.iter().enumerate() {
                    bits |= u64::from(v != threshold) << j;
                }
            }
            SimdCmpOp::Lt => {
                for (j, &v) in slice.iter().enumerate() {
                    bits |= u64::from(v < threshold) << j;
                }
            }
            SimdCmpOp::Le => {
                for (j, &v) in slice.iter().enumerate() {
                    bits |= u64::from(v <= threshold) << j;
                }
            }
            SimdCmpOp::Gt => {
                for (j, &v) in slice.iter().enumerate() {
                    bits |= u64::from(v > threshold) << j;
                }
            }
            SimdCmpOp::Ge => {
                for (j, &v) in slice.iter().enumerate() {
                    bits |= u64::from(v >= threshold) << j;
                }
            }
        }
        *slot = bits;
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn filter_i64_avx2(values: &[i64], op: SimdCmpOp, threshold: i64, out_bitmap: &mut [u64]) {
    use std::arch::x86_64::{
        __m256i, _mm256_castsi256_pd, _mm256_cmpeq_epi64, _mm256_cmpgt_epi64, _mm256_loadu_si256,
        _mm256_movemask_pd, _mm256_set1_epi64x,
    };

    let vt = _mm256_set1_epi64x(threshold);

    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn cmp4(ptr: *const i64, op: SimdCmpOp, vt: __m256i) -> u64 {
        let v = _mm256_loadu_si256(ptr as *const __m256i);
        let (cmp, invert) = match op {
            SimdCmpOp::Eq => (_mm256_cmpeq_epi64(v, vt), false),
            SimdCmpOp::Neq => (_mm256_cmpeq_epi64(v, vt), true),
            SimdCmpOp::Gt => (_mm256_cmpgt_epi64(v, vt), false),
            SimdCmpOp::Le => (_mm256_cmpgt_epi64(v, vt), true),
            SimdCmpOp::Lt => (_mm256_cmpgt_epi64(vt, v), false),
            SimdCmpOp::Ge => (_mm256_cmpgt_epi64(vt, v), true),
        };
        let m = _mm256_movemask_pd(_mm256_castsi256_pd(cmp)) as u64;
        if invert { m ^ 0xF } else { m }
    }

    let words = values.len().div_ceil(64).min(out_bitmap.len());
    let ptr = values.as_ptr();
    let full_words = (values.len() / 64).min(words);

    for (w_idx, slot) in out_bitmap.iter_mut().enumerate().take(full_words) {
        let base = ptr.add(w_idx * 64);
        let mut bits = 0u64;
        let mut g = 0usize;
        while g < 64 {
            let m0 = cmp4(base.add(g), op, vt);
            let m1 = cmp4(base.add(g + 4), op, vt);
            let m2 = cmp4(base.add(g + 8), op, vt);
            let m3 = cmp4(base.add(g + 12), op, vt);
            bits |= (m0 | (m1 << 4) | (m2 << 8) | (m3 << 12)) << g;
            g += 16;
        }
        *slot = bits;
    }

    if full_words < words {
        let tail = &values[full_words * 64..];
        let mut bits = 0u64;
        let mut j = 0usize;
        while j + 4 <= tail.len() {
            bits |= cmp4(tail.as_ptr().add(j), op, vt) << j;
            j += 4;
        }
        while j < tail.len() {
            let v = tail[j];
            let hit = match op {
                SimdCmpOp::Eq => v == threshold,
                SimdCmpOp::Neq => v != threshold,
                SimdCmpOp::Lt => v < threshold,
                SimdCmpOp::Le => v <= threshold,
                SimdCmpOp::Gt => v > threshold,
                SimdCmpOp::Ge => v >= threshold,
            };
            bits |= u64::from(hit) << j;
            j += 1;
        }
        out_bitmap[full_words] = bits;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn filter_i64_neon(values: &[i64], op: SimdCmpOp, threshold: i64, out_bitmap: &mut [u64]) {
    use neon_helpers::{movemask_4x_u8x16, movemask_u8x16, narrow_8x_u64x2_to_u8x16};
    use std::arch::aarch64::*;

    #[target_feature(enable = "neon")]
    #[inline]
    unsafe fn cmp2(v: int64x2_t, vt: int64x2_t, op: SimdCmpOp) -> uint64x2_t {
        match op {
            SimdCmpOp::Eq => vceqq_s64(v, vt),
            SimdCmpOp::Neq => vreinterpretq_u64_u32(vmvnq_u32(vreinterpretq_u32_u64(vceqq_s64(
                v, vt,
            )))),
            SimdCmpOp::Lt => vcltq_s64(v, vt),
            SimdCmpOp::Le => vcleq_s64(v, vt),
            SimdCmpOp::Gt => vcgtq_s64(v, vt),
            SimdCmpOp::Ge => vcgeq_s64(v, vt),
        }
    }

    #[target_feature(enable = "neon")]
    #[inline]
    unsafe fn cmp16(ptr: *const i64, vt: int64x2_t, op: SimdCmpOp) -> uint8x16_t {
        narrow_8x_u64x2_to_u8x16(
            cmp2(vld1q_s64(ptr), vt, op),
            cmp2(vld1q_s64(ptr.add(2)), vt, op),
            cmp2(vld1q_s64(ptr.add(4)), vt, op),
            cmp2(vld1q_s64(ptr.add(6)), vt, op),
            cmp2(vld1q_s64(ptr.add(8)), vt, op),
            cmp2(vld1q_s64(ptr.add(10)), vt, op),
            cmp2(vld1q_s64(ptr.add(12)), vt, op),
            cmp2(vld1q_s64(ptr.add(14)), vt, op),
        )
    }

    let words = values.len().div_ceil(64).min(out_bitmap.len());
    let vt = vdupq_n_s64(threshold);
    let ptr = values.as_ptr();
    let full_words = (values.len() / 64).min(words);

    for (w_idx, slot) in out_bitmap.iter_mut().enumerate().take(full_words) {
        let base = ptr.add(w_idx * 64);
        let c0 = cmp16(base, vt, op);
        let c1 = cmp16(base.add(16), vt, op);
        let c2 = cmp16(base.add(32), vt, op);
        let c3 = cmp16(base.add(48), vt, op);
        *slot = movemask_4x_u8x16(c0, c1, c2, c3);
    }

    if full_words < words {
        let tail = &values[full_words * 64..];
        let mut bits = 0u64;
        let mut j = 0usize;
        while j + 16 <= tail.len() {
            bits |= (movemask_u8x16(cmp16(tail.as_ptr().add(j), vt, op)) as u64) << j;
            j += 16;
        }
        while j < tail.len() {
            let v = tail[j];
            let hit = match op {
                SimdCmpOp::Eq => v == threshold,
                SimdCmpOp::Neq => v != threshold,
                SimdCmpOp::Lt => v < threshold,
                SimdCmpOp::Le => v <= threshold,
                SimdCmpOp::Gt => v > threshold,
                SimdCmpOp::Ge => v >= threshold,
            };
            bits |= u64::from(hit) << j;
            j += 1;
        }
        out_bitmap[full_words] = bits;
    }
}

/// Hardware SIMD signed `i64` comparison filter writing a 64-row packed bitmask.
#[inline]
pub fn simd_filter_i64_hw(values: &[i64], op: SimdCmpOp, threshold: i64, out_bitmap: &mut [u64]) {
    if values.is_empty() || out_bitmap.is_empty() {
        return;
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on AArch64.
        unsafe {
            filter_i64_neon(values, op, threshold, out_bitmap);
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 verified at runtime.
            unsafe {
                filter_i64_avx2(values, op, threshold, out_bitmap);
            }
            return;
        }
        filter_i64_scalar(values, op, threshold, out_bitmap);
    }
}

#[cfg(any(not(target_arch = "aarch64"), test))]
#[inline]
fn filter_u32_eq_scalar(values: &[u32], target: u32, out_bitmap: &mut [u64]) {
    let words = values.len().div_ceil(64).min(out_bitmap.len());
    for (w_idx, slot) in out_bitmap.iter_mut().enumerate().take(words) {
        let base = w_idx * 64;
        let end = (base + 64).min(values.len());
        let mut bits = 0u64;
        for (j, &v) in values[base..end].iter().enumerate() {
            bits |= u64::from(v == target) << j;
        }
        *slot = bits;
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn filter_u32_eq_avx2(values: &[u32], target: u32, out_bitmap: &mut [u64]) {
    use std::arch::x86_64::{
        __m256i, _mm256_castsi256_ps, _mm256_cmpeq_epi32, _mm256_loadu_si256, _mm256_movemask_ps,
        _mm256_set1_epi32,
    };
    let vt = _mm256_set1_epi32(target as i32);
    let words = values.len().div_ceil(64).min(out_bitmap.len());
    let ptr = values.as_ptr();
    let full_words = (values.len() / 64).min(words);

    for (w_idx, slot) in out_bitmap.iter_mut().enumerate().take(full_words) {
        let base = ptr.add(w_idx * 64);
        let mut bits = 0u64;
        let mut g = 0usize;
        while g < 64 {
            let c0 = _mm256_cmpeq_epi32(_mm256_loadu_si256(base.add(g) as *const __m256i), vt);
            let c1 = _mm256_cmpeq_epi32(_mm256_loadu_si256(base.add(g + 8) as *const __m256i), vt);
            let m0 = _mm256_movemask_ps(_mm256_castsi256_ps(c0)) as u64;
            let m1 = _mm256_movemask_ps(_mm256_castsi256_ps(c1)) as u64;
            bits |= (m0 | (m1 << 8)) << g;
            g += 16;
        }
        *slot = bits;
    }

    if full_words < words {
        let tail = &values[full_words * 64..];
        let mut bits = 0u64;
        let mut j = 0usize;
        while j + 8 <= tail.len() {
            let c =
                _mm256_cmpeq_epi32(_mm256_loadu_si256(tail.as_ptr().add(j) as *const __m256i), vt);
            bits |= (_mm256_movemask_ps(_mm256_castsi256_ps(c)) as u64) << j;
            j += 8;
        }
        while j < tail.len() {
            bits |= u64::from(tail[j] == target) << j;
            j += 1;
        }
        out_bitmap[full_words] = bits;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn filter_u32_eq_neon(values: &[u32], target: u32, out_bitmap: &mut [u64]) {
    use neon_helpers::{movemask_4x_u8x16, movemask_u8x16, narrow_4x_u32x4_to_u8x16};
    use std::arch::aarch64::{uint8x16_t, uint32x4_t, vceqq_u32, vdupq_n_u32, vld1q_u32};

    #[target_feature(enable = "neon")]
    #[inline]
    unsafe fn cmp16(ptr: *const u32, vt: uint32x4_t) -> uint8x16_t {
        narrow_4x_u32x4_to_u8x16(
            vceqq_u32(vld1q_u32(ptr), vt),
            vceqq_u32(vld1q_u32(ptr.add(4)), vt),
            vceqq_u32(vld1q_u32(ptr.add(8)), vt),
            vceqq_u32(vld1q_u32(ptr.add(12)), vt),
        )
    }

    let vt = vdupq_n_u32(target);
    let words = values.len().div_ceil(64).min(out_bitmap.len());
    let ptr = values.as_ptr();
    let full_words = (values.len() / 64).min(words);

    for (w_idx, slot) in out_bitmap.iter_mut().enumerate().take(full_words) {
        let base = ptr.add(w_idx * 64);
        let c0 = cmp16(base, vt);
        let c1 = cmp16(base.add(16), vt);
        let c2 = cmp16(base.add(32), vt);
        let c3 = cmp16(base.add(48), vt);
        *slot = movemask_4x_u8x16(c0, c1, c2, c3);
    }

    if full_words < words {
        let tail = &values[full_words * 64..];
        let mut bits = 0u64;
        let mut j = 0usize;
        while j + 16 <= tail.len() {
            bits |= (movemask_u8x16(cmp16(tail.as_ptr().add(j), vt)) as u64) << j;
            j += 16;
        }
        while j < tail.len() {
            bits |= u64::from(tail[j] == target) << j;
            j += 1;
        }
        out_bitmap[full_words] = bits;
    }
}

/// Hardware SIMD `u32` equality filter (dictionary-ID filtering at 8-wide AVX2 / 16-wide NEON).
#[inline]
pub fn simd_filter_u32_eq_hw(values: &[u32], target: u32, out_bitmap: &mut [u64]) {
    if values.is_empty() || out_bitmap.is_empty() {
        return;
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on AArch64.
        unsafe {
            filter_u32_eq_neon(values, target, out_bitmap);
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 verified at runtime.
            unsafe {
                filter_u32_eq_avx2(values, target, out_bitmap);
            }
            return;
        }
        filter_u32_eq_scalar(values, target, out_bitmap);
    }
}

// ── 4. Hardware SIMD `u8` Equality Filter ────────────────────────────────────────────────────────

#[cfg(any(not(target_arch = "aarch64"), test))]
#[inline]
fn filter_u8_eq_scalar(values: &[u8], target: u8, out_bitmap: &mut [u64]) {
    let words = values.len().div_ceil(64).min(out_bitmap.len());
    for (w_idx, slot) in out_bitmap.iter_mut().enumerate().take(words) {
        let base = w_idx * 64;
        let end = (base + 64).min(values.len());
        let mut bits = 0u64;
        for (j, &v) in values[base..end].iter().enumerate() {
            bits |= u64::from(v == target) << j;
        }
        *slot = bits;
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn filter_u8_eq_avx2(values: &[u8], target: u8, out_bitmap: &mut [u64]) {
    use std::arch::x86_64::{
        __m256i, _mm256_cmpeq_epi8, _mm256_loadu_si256, _mm256_movemask_epi8, _mm256_set1_epi8,
    };
    let vt = _mm256_set1_epi8(target as i8);
    let words = values.len().div_ceil(64).min(out_bitmap.len());
    let ptr = values.as_ptr();
    let full_words = (values.len() / 64).min(words);

    for (w_idx, slot) in out_bitmap.iter_mut().enumerate().take(full_words) {
        let base = ptr.add(w_idx * 64);
        let c0 = _mm256_cmpeq_epi8(_mm256_loadu_si256(base as *const __m256i), vt);
        let c1 = _mm256_cmpeq_epi8(_mm256_loadu_si256(base.add(32) as *const __m256i), vt);
        // Zero-extend `i32 -> u32 -> u64` to avoid sign-extension when bit 31 is set!
        let m0 = (_mm256_movemask_epi8(c0) as u32) as u64;
        let m1 = (_mm256_movemask_epi8(c1) as u32) as u64;
        *slot = m0 | (m1 << 32);
    }

    if full_words < words {
        let tail = &values[full_words * 64..];
        let mut bits = 0u64;
        let mut j = 0usize;
        if tail.len() >= 32 {
            let c0 = _mm256_cmpeq_epi8(_mm256_loadu_si256(tail.as_ptr() as *const __m256i), vt);
            bits = (_mm256_movemask_epi8(c0) as u32) as u64;
            j = 32;
        }
        while j < tail.len() {
            bits |= u64::from(tail[j] == target) << j;
            j += 1;
        }
        out_bitmap[full_words] = bits;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn filter_u8_eq_neon(values: &[u8], target: u8, out_bitmap: &mut [u64]) {
    use neon_helpers::{movemask_4x_u8x16, movemask_u8x16};
    use std::arch::aarch64::{vceqq_u8, vdupq_n_u8, vld1q_u8};

    let vt = vdupq_n_u8(target);
    let words = values.len().div_ceil(64).min(out_bitmap.len());
    let ptr = values.as_ptr();
    let full_words = (values.len() / 64).min(words);

    for (w_idx, slot) in out_bitmap.iter_mut().enumerate().take(full_words) {
        let base = ptr.add(w_idx * 64);
        let c0 = vceqq_u8(vld1q_u8(base), vt);
        let c1 = vceqq_u8(vld1q_u8(base.add(16)), vt);
        let c2 = vceqq_u8(vld1q_u8(base.add(32)), vt);
        let c3 = vceqq_u8(vld1q_u8(base.add(48)), vt);
        *slot = movemask_4x_u8x16(c0, c1, c2, c3);
    }

    if full_words < words {
        let tail = &values[full_words * 64..];
        let mut bits = 0u64;
        let mut j = 0usize;
        while j + 16 <= tail.len() {
            let c = vceqq_u8(vld1q_u8(tail.as_ptr().add(j)), vt);
            bits |= (movemask_u8x16(c) as u64) << j;
            j += 16;
        }
        while j < tail.len() {
            bits |= u64::from(tail[j] == target) << j;
            j += 1;
        }
        out_bitmap[full_words] = bits;
    }
}

/// Hardware SIMD byte equality filter (32-byte AVX2 `_mm256_cmpeq_epi8` + `_mm256_movemask_epi8`,
/// 16-byte NEON `vceqq_u8` + `vpaddq_u8` bit-pack).
#[inline]
pub fn simd_filter_u8_eq_hw(values: &[u8], target: u8, out_bitmap: &mut [u64]) {
    if values.is_empty() || out_bitmap.is_empty() {
        return;
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on AArch64.
        unsafe {
            filter_u8_eq_neon(values, target, out_bitmap);
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 verified at runtime.
            unsafe {
                filter_u8_eq_avx2(values, target, out_bitmap);
            }
            return;
        }
        filter_u8_eq_scalar(values, target, out_bitmap);
    }
}

// ── 5. Hardware SIMD Bitmask AND & POPCNT ────────────────────────────────────────────────────────

#[cfg(any(not(target_arch = "aarch64"), test))]
#[inline]
fn bitmask_and_scalar(dst: &mut [u64], src: &[u64]) {
    let len = dst.len().min(src.len());
    for i in 0..len {
        dst[i] &= src[i];
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn bitmask_and_avx2(dst: &mut [u64], src: &[u64]) {
    use std::arch::x86_64::{__m256i, _mm256_and_si256, _mm256_loadu_si256, _mm256_storeu_si256};
    let len = dst.len().min(src.len());
    let dptr = dst.as_mut_ptr();
    let sptr = src.as_ptr();
    let mut i = 0usize;
    while i + 8 <= len {
        let a0 = _mm256_loadu_si256(dptr.add(i) as *const __m256i);
        let b0 = _mm256_loadu_si256(sptr.add(i) as *const __m256i);
        let a1 = _mm256_loadu_si256(dptr.add(i + 4) as *const __m256i);
        let b1 = _mm256_loadu_si256(sptr.add(i + 4) as *const __m256i);
        _mm256_storeu_si256(dptr.add(i) as *mut __m256i, _mm256_and_si256(a0, b0));
        _mm256_storeu_si256(dptr.add(i + 4) as *mut __m256i, _mm256_and_si256(a1, b1));
        i += 8;
    }
    while i + 4 <= len {
        let a = _mm256_loadu_si256(dptr.add(i) as *const __m256i);
        let b = _mm256_loadu_si256(sptr.add(i) as *const __m256i);
        _mm256_storeu_si256(dptr.add(i) as *mut __m256i, _mm256_and_si256(a, b));
        i += 4;
    }
    while i < len {
        dst[i] &= src[i];
        i += 1;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn bitmask_and_neon(dst: &mut [u64], src: &[u64]) {
    use std::arch::aarch64::{vandq_u64, vld1q_u64, vst1q_u64};
    let len = dst.len().min(src.len());
    let dptr = dst.as_mut_ptr();
    let sptr = src.as_ptr();
    let mut i = 0usize;
    while i + 8 <= len {
        let r0 = vandq_u64(vld1q_u64(dptr.add(i)), vld1q_u64(sptr.add(i)));
        let r1 = vandq_u64(vld1q_u64(dptr.add(i + 2)), vld1q_u64(sptr.add(i + 2)));
        let r2 = vandq_u64(vld1q_u64(dptr.add(i + 4)), vld1q_u64(sptr.add(i + 4)));
        let r3 = vandq_u64(vld1q_u64(dptr.add(i + 6)), vld1q_u64(sptr.add(i + 6)));
        vst1q_u64(dptr.add(i), r0);
        vst1q_u64(dptr.add(i + 2), r1);
        vst1q_u64(dptr.add(i + 4), r2);
        vst1q_u64(dptr.add(i + 6), r3);
        i += 8;
    }
    while i + 2 <= len {
        let r = vandq_u64(vld1q_u64(dptr.add(i)), vld1q_u64(sptr.add(i)));
        vst1q_u64(dptr.add(i), r);
        i += 2;
    }
    if i < len {
        dst[i] &= src[i];
    }
}

/// Hardware SIMD bitwise AND over packed 64-row selection bitmasks (`dst[i] &= src[i]`).
#[inline]
pub fn simd_bitmask_and_hw(dst: &mut [u64], src: &[u64]) {
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on AArch64.
        unsafe {
            bitmask_and_neon(dst, src);
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 verified at runtime.
            unsafe {
                bitmask_and_avx2(dst, src);
            }
            return;
        }
        bitmask_and_scalar(dst, src);
    }
}

#[cfg(any(not(target_arch = "aarch64"), test))]
#[inline]
fn bitmask_popcnt_scalar(mask: &[u64]) -> u64 {
    let mut total = 0u64;
    for &w in mask {
        total += w.count_ones() as u64;
    }
    total
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn bitmask_popcnt_avx2(mask: &[u64]) -> u64 {
    use std::arch::x86_64::{
        __m256i, _mm256_add_epi8, _mm256_add_epi64, _mm256_and_si256, _mm256_loadu_si256,
        _mm256_sad_epu8, _mm256_set1_epi8, _mm256_setr_epi8, _mm256_setzero_si256,
        _mm256_shuffle_epi8, _mm256_srli_epi16, _mm256_storeu_si256,
    };
    let n = mask.len();
    if n < 16 {
        return bitmask_popcnt_scalar(mask);
    }
    let lookup = _mm256_setr_epi8(
        0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4, 0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3,
        3, 4,
    );
    let low_mask = _mm256_set1_epi8(0x0F);
    let zero = _mm256_setzero_si256();
    let mut total_vec = zero;
    let ptr = mask.as_ptr();
    let mut i = 0usize;

    // Accumulate up to 31 vectors (31 * 8 = 248 <= 255) per inner block to avoid u8 overflow.
    while i + 4 <= n {
        let mut local = zero;
        let block_end = (i + 31 * 4).min(n - (n % 4));
        while i + 4 <= block_end {
            let v = _mm256_loadu_si256(ptr.add(i) as *const __m256i);
            let lo = _mm256_and_si256(v, low_mask);
            let hi = _mm256_and_si256(_mm256_srli_epi16(v, 4), low_mask);
            let cnt = _mm256_add_epi8(
                _mm256_shuffle_epi8(lookup, lo),
                _mm256_shuffle_epi8(lookup, hi),
            );
            local = _mm256_add_epi8(local, cnt);
            i += 4;
        }
        total_vec = _mm256_add_epi64(total_vec, _mm256_sad_epu8(local, zero));
    }

    let mut lanes = [0u64; 4];
    _mm256_storeu_si256(lanes.as_mut_ptr() as *mut __m256i, total_vec);
    let mut total = lanes[0] + lanes[1] + lanes[2] + lanes[3];
    while i < n {
        total += mask[i].count_ones() as u64;
        i += 1;
    }
    total
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn bitmask_popcnt_neon(mask: &[u64]) -> u64 {
    use std::arch::aarch64::{
        vaddq_u8, vcntq_u8, vdupq_n_u8, vdupq_n_u64, vgetq_lane_u64, vld1q_u8, vpadalq_u32,
        vpaddlq_u8, vpaddlq_u16,
    };
    let n = mask.len();
    let ptr = mask.as_ptr() as *const u8;
    let mut acc64 = vdupq_n_u64(0);
    let mut i = 0usize;

    // Accumulate up to 30 × 16-byte vectors (30 * 8 = 240 <= 255) per block without u8 overflow.
    while i + 2 <= n {
        let mut acc8 = vdupq_n_u8(0);
        let block_end = (i + 60).min(n & !1usize);
        while i + 2 <= block_end {
            let v = vld1q_u8(ptr.add(i * 8));
            acc8 = vaddq_u8(acc8, vcntq_u8(v));
            i += 2;
        }
        let s16 = vpaddlq_u8(acc8);
        let s32 = vpaddlq_u16(s16);
        acc64 = vpadalq_u32(acc64, s32);
    }

    let mut total = vgetq_lane_u64(acc64, 0) + vgetq_lane_u64(acc64, 1);
    if i < n {
        total += mask[i].count_ones() as u64;
    }
    total
}

/// Hardware SIMD population count across a slice of packed 64-bit bitmask words.
#[inline]
pub fn simd_bitmask_popcnt_hw(mask: &[u64]) -> u64 {
    if mask.is_empty() {
        return 0;
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on AArch64.
        unsafe { bitmask_popcnt_neon(mask) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 verified at runtime.
            return unsafe { bitmask_popcnt_avx2(mask) };
        }
        bitmask_popcnt_scalar(mask)
    }
}

// ── 6. Hardware SIMD HyperLogLog++ Dense Register Max-Merge ──────────────────────────────────────

#[cfg(any(not(target_arch = "aarch64"), test))]
#[inline]
fn hll_dense_max_merge_scalar(dst: &mut [u8], src: &[u8]) {
    let len = dst.len().min(src.len());
    for i in 0..len {
        if src[i] > dst[i] {
            dst[i] = src[i];
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn hll_dense_max_merge_avx2(dst: &mut [u8], src: &[u8]) {
    use std::arch::x86_64::{__m256i, _mm256_loadu_si256, _mm256_max_epu8, _mm256_storeu_si256};
    let len = dst.len().min(src.len());
    let dptr = dst.as_mut_ptr();
    let sptr = src.as_ptr();
    let mut i = 0usize;
    while i + 64 <= len {
        let a0 = _mm256_loadu_si256(dptr.add(i) as *const __m256i);
        let b0 = _mm256_loadu_si256(sptr.add(i) as *const __m256i);
        let a1 = _mm256_loadu_si256(dptr.add(i + 32) as *const __m256i);
        let b1 = _mm256_loadu_si256(sptr.add(i + 32) as *const __m256i);
        _mm256_storeu_si256(dptr.add(i) as *mut __m256i, _mm256_max_epu8(a0, b0));
        _mm256_storeu_si256(dptr.add(i + 32) as *mut __m256i, _mm256_max_epu8(a1, b1));
        i += 64;
    }
    while i + 32 <= len {
        let a = _mm256_loadu_si256(dptr.add(i) as *const __m256i);
        let b = _mm256_loadu_si256(sptr.add(i) as *const __m256i);
        _mm256_storeu_si256(dptr.add(i) as *mut __m256i, _mm256_max_epu8(a, b));
        i += 32;
    }
    while i < len {
        if src[i] > dst[i] {
            dst[i] = src[i];
        }
        i += 1;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn hll_dense_max_merge_neon(dst: &mut [u8], src: &[u8]) {
    use std::arch::aarch64::{vld1q_u8, vmaxq_u8, vst1q_u8};
    let len = dst.len().min(src.len());
    let dptr = dst.as_mut_ptr();
    let sptr = src.as_ptr();
    let mut i = 0usize;
    while i + 64 <= len {
        let m0 = vmaxq_u8(vld1q_u8(dptr.add(i)), vld1q_u8(sptr.add(i)));
        let m1 = vmaxq_u8(vld1q_u8(dptr.add(i + 16)), vld1q_u8(sptr.add(i + 16)));
        let m2 = vmaxq_u8(vld1q_u8(dptr.add(i + 32)), vld1q_u8(sptr.add(i + 32)));
        let m3 = vmaxq_u8(vld1q_u8(dptr.add(i + 48)), vld1q_u8(sptr.add(i + 48)));
        vst1q_u8(dptr.add(i), m0);
        vst1q_u8(dptr.add(i + 16), m1);
        vst1q_u8(dptr.add(i + 32), m2);
        vst1q_u8(dptr.add(i + 48), m3);
        i += 64;
    }
    while i + 16 <= len {
        let m = vmaxq_u8(vld1q_u8(dptr.add(i)), vld1q_u8(sptr.add(i)));
        vst1q_u8(dptr.add(i), m);
        i += 16;
    }
    while i < len {
        if src[i] > dst[i] {
            dst[i] = src[i];
        }
        i += 1;
    }
}

/// Vectorized HyperLogLog++ dense register max-merge (`dst[i] = dst[i].max(src[i])`),
/// processing 32 registers/cycle on AVX2 (`_mm256_max_epu8`) and 16 registers/cycle on NEON
/// (`vmaxq_u8`).
#[inline]
pub fn simd_hll_dense_max_merge_hw(dst: &mut [u8], src: &[u8]) {
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on AArch64.
        unsafe {
            hll_dense_max_merge_neon(dst, src);
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 verified at runtime.
            unsafe {
                hll_dense_max_merge_avx2(dst, src);
            }
            return;
        }
        hll_dense_max_merge_scalar(dst, src);
    }
}

// ── 7. SwissTable 16-Way SIMD Control-Byte Probing ───────────────────────────────────────────────

/// True 16-way hardware SIMD SwissTable control-byte probe group.
///
/// Uses baseline SSE2 (`_mm_cmpeq_epi8` + `_mm_movemask_epi8`) on `x86_64` (always available
/// without runtime feature detection), ARM64 NEON (`vceqq_u8` + pairwise bit-pack) on `aarch64`,
/// and exact scalar fallback on other architectures.
pub struct SimdControlProbe16;

impl SimdControlProbe16 {
    /// Return a 16-bit bitmask where bit `i` is `1` iff `ctrl_group[i] == h2`.
    #[inline]
    pub fn match_byte(ctrl_group: &[u8; 16], h2: u8) -> u16 {
        #[cfg(target_arch = "x86_64")]
        {
            use std::arch::x86_64::{
                __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_set1_epi8,
            };
            // SAFETY: SSE2 is mandatory on all x86_64 CPUs; `ctrl_group` has exactly 16 bytes.
            unsafe {
                let g = _mm_loadu_si128(ctrl_group.as_ptr() as *const __m128i);
                let eq = _mm_cmpeq_epi8(g, _mm_set1_epi8(h2 as i8));
                _mm_movemask_epi8(eq) as u16
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            use std::arch::aarch64::{vceqq_u8, vdupq_n_u8, vld1q_u8};
            // SAFETY: NEON is mandatory on AArch64; `ctrl_group` has exactly 16 bytes.
            unsafe {
                let g = vld1q_u8(ctrl_group.as_ptr());
                neon_helpers::movemask_u8x16(vceqq_u8(g, vdupq_n_u8(h2)))
            }
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            let mut mask = 0u16;
            for (i, &b) in ctrl_group.iter().enumerate() {
                if b == h2 {
                    mask |= 1u16 << i;
                }
            }
            mask
        }
    }

    /// Return a 16-bit bitmask where bit `i` is `1` iff `ctrl_group[i] == CTRL_EMPTY` (`0x80`).
    #[inline]
    pub fn match_empty(ctrl_group: &[u8; 16]) -> u16 {
        Self::match_byte(ctrl_group, CTRL_EMPTY)
    }

    /// Return a 16-bit bitmask where bit `i` is `1` iff `ctrl_group[i]` is `CTRL_EMPTY` (`0x80`)
    /// or `CTRL_DELETED` (`0xFE`).
    #[inline]
    pub fn match_empty_or_deleted(ctrl_group: &[u8; 16]) -> u16 {
        #[cfg(target_arch = "x86_64")]
        {
            use std::arch::x86_64::{
                __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128,
                _mm_set1_epi8,
            };
            // SAFETY: SSE2 is mandatory on all x86_64 CPUs; `ctrl_group` has exactly 16 bytes.
            unsafe {
                let g = _mm_loadu_si128(ctrl_group.as_ptr() as *const __m128i);
                let eq_e = _mm_cmpeq_epi8(g, _mm_set1_epi8(CTRL_EMPTY as i8));
                let eq_d = _mm_cmpeq_epi8(g, _mm_set1_epi8(CTRL_DELETED as i8));
                _mm_movemask_epi8(_mm_or_si128(eq_e, eq_d)) as u16
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            use std::arch::aarch64::{vceqq_u8, vdupq_n_u8, vld1q_u8, vorrq_u8};
            // SAFETY: NEON is mandatory on AArch64; `ctrl_group` has exactly 16 bytes.
            unsafe {
                let g = vld1q_u8(ctrl_group.as_ptr());
                let eq_e = vceqq_u8(g, vdupq_n_u8(CTRL_EMPTY));
                let eq_d = vceqq_u8(g, vdupq_n_u8(CTRL_DELETED));
                neon_helpers::movemask_u8x16(vorrq_u8(eq_e, eq_d))
            }
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            let mut mask = 0u16;
            for (i, &b) in ctrl_group.iter().enumerate() {
                if b == CTRL_EMPTY || b == CTRL_DELETED {
                    mask |= 1u16 << i;
                }
            }
            mask
        }
    }
}

// ── 8. Hardware SIMD FastLanes-Style `u32` Bit-Unpacking ─────────────────────────────────────────

#[inline]
fn unpack_u32_scalar_range(packed: &[u8], bit_width: u8, out: &mut [u32]) {
    if out.is_empty() {
        return;
    }
    if bit_width == 0 {
        out.fill(0);
        return;
    }
    let bw = bit_width as u32;
    let mask: u64 = if bit_width == 32 {
        u32::MAX as u64
    } else {
        (1u64 << bw) - 1
    };
    let mut acc: u64 = 0;
    let mut bits: u32 = 0;
    let mut idx = 0usize;
    for slot in out.iter_mut() {
        while bits < bw {
            acc |= (packed[idx] as u64) << bits;
            bits += 8;
            idx += 1;
        }
        *slot = (acc & mask) as u32;
        acc >>= bw;
        bits -= bw;
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn unpack_u32_avx2(packed: &[u8], bit_width: u8, out: &mut [u32]) {
    use std::arch::x86_64::{
        __m128i, __m256i, _mm_and_si128, _mm_cvtsi32_si128, _mm_loadl_epi64, _mm_loadu_si128,
        _mm_set1_epi8, _mm_setr_epi8, _mm_shuffle_epi8, _mm_srli_epi16, _mm_srli_si128,
        _mm_unpacklo_epi8, _mm256_and_si256, _mm256_cvtepu8_epi32, _mm256_cvtepu16_epi32,
        _mm256_loadu_si256, _mm256_set1_epi32, _mm256_setr_epi32, _mm256_srlv_epi32,
        _mm256_storeu_si256,
    };

    let n = out.len();
    let mut oi = 0usize;
    let mut pi = 0usize;
    let in_ptr = packed.as_ptr();
    let out_ptr = out.as_mut_ptr();

    match bit_width {
        1 => {
            let shifts = _mm256_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7);
            let one = _mm256_set1_epi32(1);
            while oi + 8 <= n && pi < packed.len() {
                let v = _mm256_set1_epi32(packed[pi] as i32);
                let res = _mm256_and_si256(_mm256_srlv_epi32(v, shifts), one);
                _mm256_storeu_si256(out_ptr.add(oi) as *mut __m256i, res);
                oi += 8;
                pi += 1;
            }
        }
        2 => {
            let shuf = _mm_setr_epi8(0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3);
            let shifts = _mm256_setr_epi32(0, 2, 4, 6, 0, 2, 4, 6);
            let mask2 = _mm256_set1_epi32(0x3);
            while oi + 16 <= n && pi + 4 <= packed.len() {
                let word = u32::from_le_bytes([
                    packed[pi],
                    packed[pi + 1],
                    packed[pi + 2],
                    packed[pi + 3],
                ]);
                let b = _mm_shuffle_epi8(_mm_cvtsi32_si128(word as i32), shuf);
                let u0 = _mm256_cvtepu8_epi32(b);
                let u1 = _mm256_cvtepu8_epi32(_mm_srli_si128(b, 8));
                let r0 = _mm256_and_si256(_mm256_srlv_epi32(u0, shifts), mask2);
                let r1 = _mm256_and_si256(_mm256_srlv_epi32(u1, shifts), mask2);
                _mm256_storeu_si256(out_ptr.add(oi) as *mut __m256i, r0);
                _mm256_storeu_si256(out_ptr.add(oi + 8) as *mut __m256i, r1);
                oi += 16;
                pi += 4;
            }
        }
        4 => {
            let low_nib = _mm_set1_epi8(0x0F);
            while oi + 16 <= n && pi + 8 <= packed.len() {
                let v8 = _mm_loadl_epi64(in_ptr.add(pi) as *const __m128i);
                let lo = _mm_and_si128(v8, low_nib);
                let hi = _mm_and_si128(_mm_srli_epi16(v8, 4), low_nib);
                let interleaved = _mm_unpacklo_epi8(lo, hi);
                let r0 = _mm256_cvtepu8_epi32(interleaved);
                let r1 = _mm256_cvtepu8_epi32(_mm_srli_si128(interleaved, 8));
                _mm256_storeu_si256(out_ptr.add(oi) as *mut __m256i, r0);
                _mm256_storeu_si256(out_ptr.add(oi + 8) as *mut __m256i, r1);
                oi += 16;
                pi += 8;
            }
        }
        8 => {
            while oi + 16 <= n && pi + 16 <= packed.len() {
                let v16 = _mm_loadu_si128(in_ptr.add(pi) as *const __m128i);
                let r0 = _mm256_cvtepu8_epi32(v16);
                let r1 = _mm256_cvtepu8_epi32(_mm_srli_si128(v16, 8));
                _mm256_storeu_si256(out_ptr.add(oi) as *mut __m256i, r0);
                _mm256_storeu_si256(out_ptr.add(oi + 8) as *mut __m256i, r1);
                oi += 16;
                pi += 16;
            }
            while oi + 8 <= n && pi + 8 <= packed.len() {
                let v8 = _mm_loadl_epi64(in_ptr.add(pi) as *const __m128i);
                _mm256_storeu_si256(out_ptr.add(oi) as *mut __m256i, _mm256_cvtepu8_epi32(v8));
                oi += 8;
                pi += 8;
            }
        }
        12 => {
            let shuf = _mm_setr_epi8(0, 1, 1, 2, 3, 4, 4, 5, 6, 7, 7, 8, 9, 10, 10, 11);
            let shifts = _mm256_setr_epi32(0, 4, 0, 4, 0, 4, 0, 4);
            let mask12 = _mm256_set1_epi32(0x0FFF);
            // Guard `pi + 16 <= packed.len()` so 16-byte load never reads past input end.
            while oi + 8 <= n && pi + 16 <= packed.len() {
                let v = _mm_loadu_si128(in_ptr.add(pi) as *const __m128i);
                let u16s = _mm_shuffle_epi8(v, shuf);
                let u32s = _mm256_cvtepu16_epi32(u16s);
                let res = _mm256_and_si256(_mm256_srlv_epi32(u32s, shifts), mask12);
                _mm256_storeu_si256(out_ptr.add(oi) as *mut __m256i, res);
                oi += 8;
                pi += 12;
            }
        }
        16 => {
            while oi + 8 <= n && pi + 16 <= packed.len() {
                let v = _mm_loadu_si128(in_ptr.add(pi) as *const __m128i);
                _mm256_storeu_si256(out_ptr.add(oi) as *mut __m256i, _mm256_cvtepu16_epi32(v));
                oi += 8;
                pi += 16;
            }
        }
        32 => {
            while oi + 8 <= n && pi + 32 <= packed.len() {
                let v = _mm256_loadu_si256(in_ptr.add(pi) as *const __m256i);
                _mm256_storeu_si256(out_ptr.add(oi) as *mut __m256i, v);
                oi += 8;
                pi += 32;
            }
        }
        _ => {}
    }

    if oi < n {
        unpack_u32_scalar_range(&packed[pi..], bit_width, &mut out[oi..]);
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn unpack_u32_neon(packed: &[u8], bit_width: u8, out: &mut [u32]) {
    use std::arch::aarch64::*;

    #[target_feature(enable = "neon")]
    #[inline]
    unsafe fn store_u8x16_as_u32(v: uint8x16_t, dst: *mut u32) {
        let lo16 = vmovl_u8(vget_low_u8(v));
        let hi16 = vmovl_u8(vget_high_u8(v));
        vst1q_u32(dst, vmovl_u16(vget_low_u16(lo16)));
        vst1q_u32(dst.add(4), vmovl_u16(vget_high_u16(lo16)));
        vst1q_u32(dst.add(8), vmovl_u16(vget_low_u16(hi16)));
        vst1q_u32(dst.add(12), vmovl_u16(vget_high_u16(hi16)));
    }

    let n = out.len();
    let mut oi = 0usize;
    let mut pi = 0usize;
    let in_ptr = packed.as_ptr();
    let out_ptr = out.as_mut_ptr();

    match bit_width {
        1 => {
            const IDX1: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1];
            const BIT1: [u8; 16] = [1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128];
            let idx = vld1q_u8(IDX1.as_ptr());
            let bmask = vld1q_u8(BIT1.as_ptr());
            let one = vdupq_n_u8(1);
            while oi + 16 <= n && pi + 2 <= packed.len() {
                let w = u16::from_le_bytes([packed[pi], packed[pi + 1]]);
                let src = vreinterpretq_u8_u16(vdupq_n_u16(w));
                let rep = vqtbl1q_u8(src, idx);
                let bits = vandq_u8(vtstq_u8(rep, bmask), one);
                store_u8x16_as_u32(bits, out_ptr.add(oi));
                oi += 16;
                pi += 2;
            }
        }
        2 => {
            const IDX2: [u8; 16] = [0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3];
            const SH2: [i32; 4] = [0, -2, -4, -6];
            let idx = vld1q_u8(IDX2.as_ptr());
            let sh = vld1q_s32(SH2.as_ptr());
            let mask2 = vdupq_n_u32(0x3);
            while oi + 16 <= n && pi + 4 <= packed.len() {
                let w = u32::from_le_bytes([
                    packed[pi],
                    packed[pi + 1],
                    packed[pi + 2],
                    packed[pi + 3],
                ]);
                let rep = vqtbl1q_u8(vreinterpretq_u8_u32(vdupq_n_u32(w)), idx);
                let lo16 = vmovl_u8(vget_low_u8(rep));
                let hi16 = vmovl_u8(vget_high_u8(rep));
                let r0 = vandq_u32(vshlq_u32(vmovl_u16(vget_low_u16(lo16)), sh), mask2);
                let r1 = vandq_u32(vshlq_u32(vmovl_u16(vget_high_u16(lo16)), sh), mask2);
                let r2 = vandq_u32(vshlq_u32(vmovl_u16(vget_low_u16(hi16)), sh), mask2);
                let r3 = vandq_u32(vshlq_u32(vmovl_u16(vget_high_u16(hi16)), sh), mask2);
                vst1q_u32(out_ptr.add(oi), r0);
                vst1q_u32(out_ptr.add(oi + 4), r1);
                vst1q_u32(out_ptr.add(oi + 8), r2);
                vst1q_u32(out_ptr.add(oi + 12), r3);
                oi += 16;
                pi += 4;
            }
        }
        4 => {
            let low_nib = vdup_n_u8(0x0F);
            while oi + 16 <= n && pi + 8 <= packed.len() {
                let v8 = vld1_u8(in_ptr.add(pi));
                let lo = vand_u8(v8, low_nib);
                let hi = vshr_n_u8::<4>(v8);
                let z0 = vzip1_u8(lo, hi);
                let z1 = vzip2_u8(lo, hi);
                let combined = vcombine_u8(z0, z1);
                store_u8x16_as_u32(combined, out_ptr.add(oi));
                oi += 16;
                pi += 8;
            }
        }
        8 => {
            while oi + 16 <= n && pi + 16 <= packed.len() {
                let v = vld1q_u8(in_ptr.add(pi));
                store_u8x16_as_u32(v, out_ptr.add(oi));
                oi += 16;
                pi += 16;
            }
        }
        12 => {
            const IDX12: [u8; 16] = [0, 1, 1, 2, 3, 4, 4, 5, 6, 7, 7, 8, 9, 10, 10, 11];
            const SH12: [i32; 4] = [0, -4, 0, -4];
            let idx = vld1q_u8(IDX12.as_ptr());
            let sh = vld1q_s32(SH12.as_ptr());
            let mask12 = vdupq_n_u32(0x0FFF);
            // Guard `pi + 16 <= packed.len()` so 16-byte load never reads past input end.
            while oi + 8 <= n && pi + 16 <= packed.len() {
                let v = vld1q_u8(in_ptr.add(pi));
                let u16s = vreinterpretq_u16_u8(vqtbl1q_u8(v, idx));
                let lo = vmovl_u16(vget_low_u16(u16s));
                let hi = vmovl_u16(vget_high_u16(u16s));
                vst1q_u32(out_ptr.add(oi), vandq_u32(vshlq_u32(lo, sh), mask12));
                vst1q_u32(out_ptr.add(oi + 4), vandq_u32(vshlq_u32(hi, sh), mask12));
                oi += 8;
                pi += 12;
            }
        }
        16 => {
            while oi + 8 <= n && pi + 16 <= packed.len() {
                let v = vreinterpretq_u16_u8(vld1q_u8(in_ptr.add(pi)));
                vst1q_u32(out_ptr.add(oi), vmovl_u16(vget_low_u16(v)));
                vst1q_u32(out_ptr.add(oi + 4), vmovl_u16(vget_high_u16(v)));
                oi += 8;
                pi += 16;
            }
        }
        32 => {
            while oi + 8 <= n && pi + 32 <= packed.len() {
                let v0 = vreinterpretq_u32_u8(vld1q_u8(in_ptr.add(pi)));
                let v1 = vreinterpretq_u32_u8(vld1q_u8(in_ptr.add(pi + 16)));
                vst1q_u32(out_ptr.add(oi), v0);
                vst1q_u32(out_ptr.add(oi + 4), v1);
                oi += 8;
                pi += 32;
            }
            while oi + 4 <= n && pi + 16 <= packed.len() {
                let v = vreinterpretq_u32_u8(vld1q_u8(in_ptr.add(pi)));
                vst1q_u32(out_ptr.add(oi), v);
                oi += 4;
                pi += 16;
            }
        }
        _ => {}
    }

    if oi < n {
        unpack_u32_scalar_range(&packed[pi..], bit_width, &mut out[oi..]);
    }
}

/// Hardware-accelerated FastLanes-style bit-unpacking of little-endian bit-packed `u32` streams
/// (100% wire-compatible with `crate::codec::varint::bitpack_u64` / `bitunpack_u32`).
///
/// Uses explicit AVX2 / NEON fast paths for common widths (`1, 2, 4, 8, 12, 16, 32`) and an exact
/// scalar fallback for all arbitrary widths `0..=32` and trailing elements.
///
/// Returns the number of `u32` elements unpacked into `out` (`0` if `bit_width > 32`).
#[inline]
pub fn simd_unpack_u32_fastlanes(packed: &[u8], bit_width: u8, out: &mut [u32]) -> usize {
    if bit_width > 32 || out.is_empty() {
        return 0;
    }
    if bit_width == 0 {
        out.fill(0);
        return out.len();
    }
    let avail_bits = packed.len().saturating_mul(8);
    let max_elems = avail_bits / (bit_width as usize);
    let n = out.len().min(max_elems);
    if n == 0 {
        return 0;
    }
    let dst = &mut out[..n];

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2")
            && matches!(bit_width, 1 | 2 | 4 | 8 | 12 | 16 | 32)
        {
            // SAFETY: AVX2 verified at runtime.
            unsafe {
                unpack_u32_avx2(packed, bit_width, dst);
            }
            return n;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if matches!(bit_width, 1 | 2 | 4 | 8 | 12 | 16 | 32) {
            // SAFETY: NEON is mandatory on AArch64.
            unsafe {
                unpack_u32_neon(packed, bit_width, dst);
            }
            return n;
        }
    }
    unpack_u32_scalar_range(packed, bit_width, dst);
    n
}

// ── 9. Hardware SIMD Inclusive `u64` Delta Prefix-Sum & Fused ZigZag+Prefix-Sum ──────────────────

#[cfg(any(not(target_arch = "aarch64"), test))]
#[inline]
fn delta_prefix_sum_u64_scalar(deltas: &[u64], init: u64, out: &mut [u64]) {
    let n = deltas.len().min(out.len());
    let mut acc = init;
    for i in 0..n {
        acc = acc.wrapping_add(deltas[i]);
        out[i] = acc;
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn delta_prefix_sum_u64_avx2(deltas: &[u64], init: u64, out: &mut [u64]) {
    use std::arch::x86_64::{
        __m256i, _mm256_add_epi64, _mm256_blend_epi32, _mm256_loadu_si256,
        _mm256_permute4x64_epi64, _mm256_set1_epi64x, _mm256_setzero_si256, _mm256_slli_si256,
        _mm256_storeu_si256,
    };
    let n = deltas.len().min(out.len());
    let zero = _mm256_setzero_si256();
    let mut carry_vec = _mm256_set1_epi64x(init as i64);
    let dptr = deltas.as_ptr();
    let optr = out.as_mut_ptr();
    let mut i = 0usize;

    while i + 4 <= n {
        let v = _mm256_loadu_si256(dptr.add(i) as *const __m256i);
        // Step 1: [d0, d0+d1, d2, d2+d3]
        let s1 = _mm256_add_epi64(v, _mm256_slli_si256(v, 8));
        // Step 2: [0, 0, d0+d1, d0+d1] -> [d0, d0+d1, d0+d1+d2, d0+d1+d2+d3]
        let bcast1 = _mm256_permute4x64_epi64(s1, 0x55);
        let hi_add = _mm256_blend_epi32(zero, bcast1, 0xF0);
        let local = _mm256_add_epi64(s1, hi_add);
        // Step 3: add running carry and broadcast final lane to next carry_vec
        let res = _mm256_add_epi64(local, carry_vec);
        _mm256_storeu_si256(optr.add(i) as *mut __m256i, res);
        carry_vec = _mm256_permute4x64_epi64(res, 0xFF);
        i += 4;
    }

    let mut tmp = [0u64; 4];
    _mm256_storeu_si256(tmp.as_mut_ptr() as *mut __m256i, carry_vec);
    let mut acc = tmp[3];
    while i < n {
        acc = acc.wrapping_add(deltas[i]);
        out[i] = acc;
        i += 1;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn delta_prefix_sum_u64_neon(deltas: &[u64], init: u64, out: &mut [u64]) {
    use std::arch::aarch64::{
        vaddq_u64, vdupq_laneq_u64, vdupq_n_u64, vextq_u64, vgetq_lane_u64, vld1q_u64, vst1q_u64,
    };
    let n = deltas.len().min(out.len());
    let zero = vdupq_n_u64(0);
    let mut carry = vdupq_n_u64(init);
    let dptr = deltas.as_ptr();
    let optr = out.as_mut_ptr();
    let mut i = 0usize;

    while i + 2 <= n {
        let v = vld1q_u64(dptr.add(i));
        let shifted = vextq_u64::<1>(zero, v);
        let local = vaddq_u64(v, shifted);
        let res = vaddq_u64(local, carry);
        vst1q_u64(optr.add(i), res);
        carry = vdupq_laneq_u64::<1>(res);
        i += 2;
    }

    let mut acc = vgetq_lane_u64(carry, 1);
    while i < n {
        acc = acc.wrapping_add(deltas[i]);
        out[i] = acc;
        i += 1;
    }
}

/// Hardware SIMD inclusive wrapping `u64` prefix sum:
/// `out[0] = init.wrapping_add(deltas[0])`, `out[i] = out[i - 1].wrapping_add(deltas[i])`.
#[inline]
pub fn simd_delta_prefix_sum_u64_hw(deltas: &[u64], init: u64, out: &mut [u64]) {
    let n = deltas.len().min(out.len());
    if n == 0 {
        return;
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on AArch64.
        unsafe {
            delta_prefix_sum_u64_neon(deltas, init, out);
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 verified at runtime.
            unsafe {
                delta_prefix_sum_u64_avx2(deltas, init, out);
            }
            return;
        }
        delta_prefix_sum_u64_scalar(deltas, init, out);
    }
}

#[cfg(any(not(target_arch = "aarch64"), test))]
#[inline]
fn zigzag_delta_prefix_sum_u64_inplace_scalar(buf: &mut [u64], init: u64) {
    let mut acc = init;
    for slot in buf.iter_mut() {
        let zz = *slot;
        let delta = (zz >> 1) ^ 0u64.wrapping_sub(zz & 1);
        acc = acc.wrapping_add(delta);
        *slot = acc;
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn zigzag_delta_prefix_sum_u64_inplace_avx2(buf: &mut [u64], init: u64) {
    use std::arch::x86_64::{
        __m256i, _mm256_add_epi64, _mm256_and_si256, _mm256_blend_epi32, _mm256_loadu_si256,
        _mm256_permute4x64_epi64, _mm256_set1_epi64x, _mm256_setzero_si256, _mm256_slli_si256,
        _mm256_srli_epi64, _mm256_storeu_si256, _mm256_sub_epi64, _mm256_xor_si256,
    };
    let n = buf.len();
    let zero = _mm256_setzero_si256();
    let one = _mm256_set1_epi64x(1);
    let mut carry_vec = _mm256_set1_epi64x(init as i64);
    let ptr = buf.as_mut_ptr();
    let mut i = 0usize;

    while i + 4 <= n {
        let zz = _mm256_loadu_si256(ptr.add(i) as *const __m256i);
        // ZigZag decode: (zz >> 1) ^ -(zz & 1)
        let shifted_zz = _mm256_srli_epi64(zz, 1);
        let sign = _mm256_sub_epi64(zero, _mm256_and_si256(zz, one));
        let v = _mm256_xor_si256(shifted_zz, sign);

        let s1 = _mm256_add_epi64(v, _mm256_slli_si256(v, 8));
        let bcast1 = _mm256_permute4x64_epi64(s1, 0x55);
        let hi_add = _mm256_blend_epi32(zero, bcast1, 0xF0);
        let local = _mm256_add_epi64(s1, hi_add);
        let res = _mm256_add_epi64(local, carry_vec);
        _mm256_storeu_si256(ptr.add(i) as *mut __m256i, res);
        carry_vec = _mm256_permute4x64_epi64(res, 0xFF);
        i += 4;
    }

    let mut tmp = [0u64; 4];
    _mm256_storeu_si256(tmp.as_mut_ptr() as *mut __m256i, carry_vec);
    let mut acc = tmp[3];
    while i < n {
        let zz = buf[i];
        let delta = (zz >> 1) ^ 0u64.wrapping_sub(zz & 1);
        acc = acc.wrapping_add(delta);
        buf[i] = acc;
        i += 1;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn zigzag_delta_prefix_sum_u64_inplace_neon(buf: &mut [u64], init: u64) {
    use std::arch::aarch64::{
        vaddq_u64, vandq_u64, vdupq_laneq_u64, vdupq_n_u64, veorq_u64, vextq_u64, vgetq_lane_u64,
        vld1q_u64, vshrq_n_u64, vst1q_u64, vsubq_u64,
    };
    let n = buf.len();
    let zero = vdupq_n_u64(0);
    let one = vdupq_n_u64(1);
    let mut carry = vdupq_n_u64(init);
    let ptr = buf.as_mut_ptr();
    let mut i = 0usize;

    while i + 2 <= n {
        let zz = vld1q_u64(ptr.add(i));
        let sign = vsubq_u64(zero, vandq_u64(zz, one));
        let v = veorq_u64(vshrq_n_u64::<1>(zz), sign);
        let shifted = vextq_u64::<1>(zero, v);
        let local = vaddq_u64(v, shifted);
        let res = vaddq_u64(local, carry);
        vst1q_u64(ptr.add(i), res);
        carry = vdupq_laneq_u64::<1>(res);
        i += 2;
    }

    let mut acc = vgetq_lane_u64(carry, 1);
    while i < n {
        let zz = buf[i];
        let delta = (zz >> 1) ^ 0u64.wrapping_sub(zz & 1);
        acc = acc.wrapping_add(delta);
        buf[i] = acc;
        i += 1;
    }
}

/// Fused in-place hardware SIMD ZigZag decode + wrapping `u64` inclusive prefix sum
/// (for zero-allocation Delta+ZigZag+BitPack columnar integer decompression).
#[inline]
pub fn simd_zigzag_delta_prefix_sum_u64_inplace_hw(buf: &mut [u64], init: u64) {
    if buf.is_empty() {
        return;
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on AArch64.
        unsafe {
            zigzag_delta_prefix_sum_u64_inplace_neon(buf, init);
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 verified at runtime.
            unsafe {
                zigzag_delta_prefix_sum_u64_inplace_avx2(buf, init);
            }
            return;
        }
        zigzag_delta_prefix_sum_u64_inplace_scalar(buf, init);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::varint::bitpack_u64;

    const EDGE_LENS: &[usize] = &[
        0, 1, 2, 3, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65, 129, 1025,
    ];
    const ALL_OPS: &[SimdCmpOp] = &[
        SimdCmpOp::Eq,
        SimdCmpOp::Neq,
        SimdCmpOp::Lt,
        SimdCmpOp::Le,
        SimdCmpOp::Gt,
        SimdCmpOp::Ge,
    ];

    fn lcg(state: &mut u64) -> u64 {
        *state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        *state
    }

    #[test]
    fn test_active_hw_simd_isa() {
        let isa = active_hw_simd_isa();
        #[cfg(target_arch = "aarch64")]
        assert_eq!(isa, "neon");
        #[cfg(target_arch = "x86_64")]
        assert!(isa == "avx2" || isa == "scalar");
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        assert_eq!(isa, "scalar");
    }

    #[test]
    fn test_simd_filter_f64_hw_bit_exact_and_ieee754_edges() {
        let special = [
            f64::NAN,
            -0.0,
            0.0,
            f64::NEG_INFINITY,
            f64::INFINITY,
            -1e-308,
            1e-308,
            -42.5,
            42.5,
            f64::MIN_POSITIVE,
            f64::MAX,
            f64::MIN,
        ];
        let thresholds = [
            f64::NAN,
            -0.0,
            0.0,
            f64::NEG_INFINITY,
            f64::INFINITY,
            42.5,
            -42.5,
        ];

        for &len in EDGE_LENS {
            let mut rng = 0x1234_5678_9ABC_DEF0u64 ^ (len as u64);
            let mut vals = Vec::with_capacity(len);
            for i in 0..len {
                if i < special.len() {
                    vals.push(special[i]);
                } else {
                    let r = lcg(&mut rng);
                    vals.push(match r & 7 {
                        0 => f64::NAN,
                        1 => -0.0,
                        2 => 0.0,
                        3 => f64::INFINITY,
                        4 => f64::NEG_INFINITY,
                        _ => ((r >> 16) as i32 as f64) * 0.125,
                    });
                }
            }
            let words = len.div_ceil(64);
            for &op in ALL_OPS {
                for &th in &thresholds {
                    let mut got = vec![0xDEAD_BEEF_CAFE_BABEu64; words + 1];
                    let mut exp = vec![0xDEAD_BEEF_CAFE_BABEu64; words + 1];
                    simd_filter_f64_hw(&vals, op, th, &mut got);
                    filter_f64_scalar(&vals, op, th, &mut exp);
                    assert_eq!(
                        got, exp,
                        "simd_filter_f64_hw mismatch len={len} op={op:?} th={th}"
                    );
                }
            }
        }

        // Verify explicit NaN and -0.0 == +0.0 rules directly
        let data = [f64::NAN, -0.0, 0.0, 1.0];
        let mut bm = [0u64; 1];
        simd_filter_f64_hw(&data, SimdCmpOp::Eq, 0.0, &mut bm);
        assert_eq!(bm[0], 0b0110); // -0.0 == 0.0 and 0.0 == 0.0; NaN == 0.0 is false
        simd_filter_f64_hw(&data, SimdCmpOp::Neq, 0.0, &mut bm);
        assert_eq!(bm[0], 0b1001); // NaN != 0.0 is true, 1.0 != 0.0 is true
        simd_filter_f64_hw(&data, SimdCmpOp::Eq, f64::NAN, &mut bm);
        assert_eq!(bm[0], 0);
        simd_filter_f64_hw(&data, SimdCmpOp::Neq, f64::NAN, &mut bm);
        assert_eq!(bm[0], 0b1111);
    }

    #[test]
    fn test_simd_sum_f64_hw_unmasked_and_masked_nan_safe() {
        for &len in EDGE_LENS {
            // Exact dyadic values (multiples of 0.25) give 100% bit-exact float sums.
            let vals: Vec<f64> = (0..len).map(|i| ((i as i64 - 37) as f64) * 0.25).collect();
            let exp_sum: f64 = vals.iter().sum();
            let (got_sum, got_cnt) = simd_sum_f64_hw(&vals, None);
            assert_eq!(got_cnt, len as u64);
            assert_eq!(got_sum, exp_sum, "unmasked sum mismatch len={len}");

            // Dense mask (all ones)
            let words = len.div_ceil(64);
            let mut dense_mask = vec![u64::MAX; words];
            if len % 64 != 0 && !dense_mask.is_empty() {
                *dense_mask.last_mut().unwrap() = (1u64 << (len % 64)) - 1;
            }
            let (msum, mcnt) = simd_sum_f64_hw(&vals, Some(&dense_mask));
            assert_eq!(mcnt, len as u64);
            assert_eq!(msum, exp_sum, "dense masked sum mismatch len={len}");

            // Alternating & sparse masks (testing both dense-blend >=24 popcnt and sparse paths)
            for pattern in [0xAAAA_AAAA_AAAA_AAAAu64, 0x0001_0001_0001_0001u64, 0u64] {
                let mask = vec![pattern; words];
                let mut ref_sum = 0.0f64;
                let mut ref_cnt = 0u64;
                for (idx, &v) in vals.iter().enumerate() {
                    if (mask[idx >> 6] & (1u64 << (idx & 63))) != 0 {
                        ref_sum += v;
                        ref_cnt += 1;
                    }
                }
                let (gs, gc) = simd_sum_f64_hw(&vals, Some(&mask));
                assert_eq!(gc, ref_cnt, "masked cnt mismatch len={len} pat={pattern:#x}");
                assert_eq!(gs, ref_sum, "masked sum mismatch len={len} pat={pattern:#x}");
            }
        }

        // Unselected NaN / +/-Inf MUST NOT poison the masked sum (even in high-popcount SIMD blend path!)
        let mut poisoned = vec![1.0f64; 130];
        poisoned[3] = f64::NAN;
        poisoned[17] = f64::INFINITY;
        poisoned[63] = f64::NEG_INFINITY;
        poisoned[65] = f64::NAN;
        let mut mask = vec![u64::MAX; 3];
        mask[0] &= !((1u64 << 3) | (1u64 << 17) | (1u64 << 63)); // popcnt = 61 -> hits SIMD blend!
        mask[1] &= !(1u64 << 1); // row 65 unselected, popcnt = 63 -> hits SIMD blend!
        let (sum, cnt) = simd_sum_f64_hw(&poisoned, Some(&mask));
        assert_eq!(cnt, 126);
        assert_eq!(sum, 126.0);

        // Selected NaN MUST propagate NaN
        mask[0] |= 1u64 << 3;
        let (sum_nan, cnt_nan) = simd_sum_f64_hw(&poisoned, Some(&mask));
        assert_eq!(cnt_nan, 127);
        assert!(sum_nan.is_nan());
    }

    #[test]
    fn test_simd_filter_u64_and_i64_hw_full_range_parity() {
        let u64_edges = [
            0u64,
            1,
            2,
            (i64::MAX as u64) - 1,
            i64::MAX as u64,
            i64::MIN as u64, // 0x8000_0000_0000_0000
            (i64::MIN as u64) + 1,
            u64::MAX - 1,
            u64::MAX,
        ];
        for &len in EDGE_LENS {
            let mut rng = 0xCAFE_BABE_1111_2222u64 ^ (len as u64);
            let mut uvals = Vec::with_capacity(len);
            let mut ivals = Vec::with_capacity(len);
            for i in 0..len {
                let u = if i < u64_edges.len() {
                    u64_edges[i]
                } else {
                    lcg(&mut rng)
                };
                uvals.push(u);
                ivals.push(u as i64);
            }
            let words = len.div_ceil(64);
            for &op in ALL_OPS {
                for &th in &u64_edges {
                    let mut got = vec![0u64; words];
                    let mut exp = vec![0u64; words];
                    simd_filter_u64_hw(&uvals, op, th, &mut got);
                    filter_u64_scalar(&uvals, op, th, &mut exp);
                    assert_eq!(
                        got, exp,
                        "simd_filter_u64_hw mismatch len={len} op={op:?} th={th:#x}"
                    );

                    let ith = th as i64;
                    let mut igot = vec![0u64; words];
                    let mut iexp = vec![0u64; words];
                    simd_filter_i64_hw(&ivals, op, ith, &mut igot);
                    filter_i64_scalar(&ivals, op, ith, &mut iexp);
                    assert_eq!(
                        igot, iexp,
                        "simd_filter_i64_hw mismatch len={len} op={op:?} th={ith}"
                    );
                }
            }
        }
    }

    #[test]
    fn test_simd_filter_u32_and_u8_eq_hw_parity() {
        for &len in EDGE_LENS {
            let mut rng = 0xA5A5_5A5A_0123_4567u64 ^ (len as u64);
            let u32s: Vec<u32> = (0..len).map(|_| (lcg(&mut rng) % 13) as u32).collect();
            let u8s: Vec<u8> = (0..len).map(|_| (lcg(&mut rng) % 11) as u8).collect();
            let words = len.div_ceil(64);

            for target in [0u32, 5, 12, 999] {
                let mut got = vec![0u64; words];
                let mut exp = vec![0u64; words];
                simd_filter_u32_eq_hw(&u32s, target, &mut got);
                filter_u32_eq_scalar(&u32s, target, &mut exp);
                assert_eq!(got, exp, "simd_filter_u32_eq_hw mismatch len={len} t={target}");
            }
            for target in [0u8, 3, 10, 255] {
                let mut got = vec![0u64; words];
                let mut exp = vec![0u64; words];
                simd_filter_u8_eq_hw(&u8s, target, &mut got);
                filter_u8_eq_scalar(&u8s, target, &mut exp);
                assert_eq!(got, exp, "simd_filter_u8_eq_hw mismatch len={len} t={target}");
            }
        }
    }

    #[test]
    fn test_simd_bitmask_and_and_popcnt_hw_parity() {
        for &len in EDGE_LENS {
            let mut rng = 0x7777_8888_9999_AAAAu64 ^ (len as u64);
            let a: Vec<u64> = (0..len).map(|_| lcg(&mut rng)).collect();
            let b: Vec<u64> = (0..len).map(|_| lcg(&mut rng)).collect();

            let mut got = a.clone();
            let mut exp = a.clone();
            simd_bitmask_and_hw(&mut got, &b);
            bitmask_and_scalar(&mut exp, &b);
            assert_eq!(got, exp, "simd_bitmask_and_hw mismatch len={len}");

            assert_eq!(
                simd_bitmask_popcnt_hw(&got),
                bitmask_popcnt_scalar(&got),
                "simd_bitmask_popcnt_hw mismatch len={len}"
            );
            assert_eq!(
                simd_bitmask_popcnt_hw(&vec![u64::MAX; len]),
                (len as u64) * 64,
                "all-ones popcnt mismatch len={len}"
            );
        }
    }

    #[test]
    fn test_simd_hll_dense_max_merge_hw_parity() {
        // Test all edge lengths + real HLL++ register size (16,384 bytes) + high bytes (> 127)
        let mut lengths: Vec<usize> = EDGE_LENS.to_vec();
        lengths.push(16_384);
        for len in lengths {
            let mut rng = 0xDEAD_C0DE_1357_2468u64 ^ (len as u64);
            let mut a: Vec<u8> = (0..len).map(|_| (lcg(&mut rng) >> 56) as u8).collect();
            let b: Vec<u8> = (0..len).map(|_| (lcg(&mut rng) >> 56) as u8).collect();
            let mut exp = a.clone();
            simd_hll_dense_max_merge_hw(&mut a, &b);
            hll_dense_max_merge_scalar(&mut exp, &b);
            assert_eq!(a, exp, "simd_hll_dense_max_merge_hw mismatch len={len}");
        }
    }

    #[test]
    fn test_simd_control_probe16_swisstable_exact() {
        let mut rng = 0x55AA_33CC_1122_3344u64;
        for trial in 0..256 {
            let mut group = [0u8; 16];
            for (i, slot) in group.iter_mut().enumerate() {
                *slot = match trial {
                    0 => CTRL_EMPTY,
                    1 => CTRL_DELETED,
                    2 => (i as u8) & 0x7F,
                    3 => {
                        if i % 3 == 0 {
                            CTRL_EMPTY
                        } else if i % 3 == 1 {
                            CTRL_DELETED
                        } else {
                            0xFF
                        }
                    }
                    _ => (lcg(&mut rng) >> 56) as u8,
                };
            }
            for target in [0x00u8, 0x05, 0x7F, CTRL_EMPTY, CTRL_DELETED, 0xFF] {
                let mut exp = 0u16;
                for (i, &b) in group.iter().enumerate() {
                    if b == target {
                        exp |= 1u16 << i;
                    }
                }
                assert_eq!(
                    SimdControlProbe16::match_byte(&group, target),
                    exp,
                    "match_byte mismatch trial={trial} target={target:#x}"
                );
            }
            let mut exp_empty = 0u16;
            let mut exp_ed = 0u16;
            for (i, &b) in group.iter().enumerate() {
                if b == CTRL_EMPTY {
                    exp_empty |= 1u16 << i;
                }
                if b == CTRL_EMPTY || b == CTRL_DELETED {
                    exp_ed |= 1u16 << i;
                }
            }
            assert_eq!(SimdControlProbe16::match_empty(&group), exp_empty);
            assert_eq!(SimdControlProbe16::match_empty_or_deleted(&group), exp_ed);
        }
    }

    #[test]
    fn test_simd_unpack_u32_fastlanes_all_widths_0_to_32() {
        for bw in 0u8..=32 {
            let max_v: u32 = if bw == 0 {
                0
            } else if bw == 32 {
                u32::MAX
            } else {
                (1u32 << bw) - 1
            };
            for &len in EDGE_LENS {
                let mut rng = 0xFEED_FACE_0000_0001u64 ^ ((bw as u64) << 24) ^ (len as u64);
                let vals_u32: Vec<u32> = (0..len)
                    .map(|i| match i {
                        0 => 0,
                        1 => max_v,
                        2 => max_v & 0xAAAA_AAAA,
                        3 => max_v & 0x5555_5555,
                        _ => (lcg(&mut rng) as u32) & max_v,
                    })
                    .collect();
                let vals_u64: Vec<u64> = vals_u32.iter().map(|&v| v as u64).collect();
                let packed = bitpack_u64(&vals_u64, bw);
                let mut out = vec![0xDEAD_BEEFu32; len];
                let unpacked = simd_unpack_u32_fastlanes(&packed, bw, &mut out);
                assert_eq!(unpacked, len, "unpacked count mismatch bw={bw} len={len}");
                assert_eq!(out, vals_u32, "fastlanes unpack mismatch bw={bw} len={len}");
            }
        }
        // Invalid bit_width > 32 safely returns 0
        let mut out = [99u32; 8];
        assert_eq!(simd_unpack_u32_fastlanes(&[0u8; 64], 33, &mut out), 0);
        assert_eq!(out, [99u32; 8]);
    }

    #[test]
    fn test_simd_delta_prefix_sum_and_zigzag_inplace_hw_parity() {
        for &len in EDGE_LENS {
            let mut rng = 0xBADC_0FFE_E0DD_F00Du64 ^ (len as u64);
            let deltas: Vec<u64> = (0..len).map(|_| lcg(&mut rng)).collect();
            for init in [0u64, 1, 42, u64::MAX - 5, i64::MIN as u64] {
                let mut got = vec![0u64; len];
                let mut exp = vec![0u64; len];
                simd_delta_prefix_sum_u64_hw(&deltas, init, &mut got);
                delta_prefix_sum_u64_scalar(&deltas, init, &mut exp);
                assert_eq!(
                    got, exp,
                    "simd_delta_prefix_sum_u64_hw mismatch len={len} init={init:#x}"
                );

                let mut zz_got = deltas.clone();
                let mut zz_exp = deltas.clone();
                simd_zigzag_delta_prefix_sum_u64_inplace_hw(&mut zz_got, init);
                zigzag_delta_prefix_sum_u64_inplace_scalar(&mut zz_exp, init);
                assert_eq!(
                    zz_got, zz_exp,
                    "simd_zigzag_delta_prefix_sum_u64_inplace_hw mismatch len={len} init={init:#x}"
                );
            }
        }
    }
}
