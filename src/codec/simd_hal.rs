//! Unified Portable Vector HAL (`simd_hal`) — Zero-Dependency Universal SIMD & Prefetch Layer.
//!
//! Provides identical bit-exact vector primitives across:
//! - **AArch64**: NEON (baseline) + runtime-detected `dotprod` (`vdotq_s32`) + `prfm pldl1keep`.
//! - **x86_64**: Runtime-detected AVX2 (and AVX-512 CPUs via AVX2) + SSE2/SSSE3 + `_mm_prefetch`.
//! - **All other targets (Edge / WASM / RISC-V / scalar fallback)**: Tight auto-vectorizable
//!   scalar & 8-byte SWAR implementations with zero external dependencies and zero UB.

#![allow(unsafe_op_in_unsafe_fn)]

/// Report the active hardware SIMD ISA selected by `simd_hal` at runtime:
/// `"neon+dotprod"`, `"neon"`, `"avx2"`, or `"scalar"`.
#[inline]
pub fn active_simd_hal_isa() -> &'static str {
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("dotprod") {
            return "neon+dotprod";
        }
        "neon"
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            return "avx2";
        }
        "scalar"
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        "scalar"
    }
}

// =============================================================================
// 1. L1 Data Cache Prefetch
// =============================================================================

/// Issue a non-faulting L1 data cache read prefetch hint for `ptr`.
///
/// - `aarch64`: `prfm pldl1keep, [ptr]`
/// - `x86_64`: `_mm_prefetch(ptr, _MM_HINT_T0)`
/// - other targets: no-op
#[inline(always)]
pub fn prefetch_l1<T>(ptr: *const T) {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `prfm pldl1keep` is a non-faulting architectural prefetch hint; it never traps,
    // accesses stack memory, writes memory, or modifies condition flags.
    unsafe {
        core::arch::asm!(
            "prfm pldl1keep, [{p}]",
            p = in(reg) ptr,
            options(nostack, readonly, preserves_flags)
        );
    }

    #[cfg(target_arch = "x86_64")]
    // SAFETY: `_mm_prefetch` (`prefetcht0`) is baseline on all x86_64 CPUs and is a
    // non-faulting cache hint.
    unsafe {
        core::arch::x86_64::_mm_prefetch(ptr as *const i8, core::arch::x86_64::_MM_HINT_T0);
    }

    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let _ = ptr;
    }
}

// =============================================================================
// Shared AArch64 NEON Helpers
// =============================================================================

#[cfg(target_arch = "aarch64")]
mod neon {
    use core::arch::aarch64::*;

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

    /// Pack 4 × 16-byte lane masks (64 total lanes, each `0x00` or `0xFF`) into one `u64`
    /// bitmask (bit `i` = lane `i`).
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

    #[target_feature(enable = "neon")]
    #[inline]
    pub unsafe fn lut64_u8_16(table: &[u8; 64], idx: [u8; 16]) -> [u8; 16] {
        let ptr = table.as_ptr();
        let tbl = uint8x16x4_t(
            vld1q_u8(ptr),
            vld1q_u8(ptr.add(16)),
            vld1q_u8(ptr.add(32)),
            vld1q_u8(ptr.add(48)),
        );
        let v_idx = vld1q_u8(idx.as_ptr());
        let v_res = vqtbl4q_u8(tbl, v_idx);
        let mut out = [0u8; 16];
        vst1q_u8(out.as_mut_ptr(), v_res);
        out
    }

    #[target_feature(enable = "neon")]
    #[inline]
    pub unsafe fn lut64_u8_slice(table: &[u8; 64], idx: &[u8], out: &mut [u8]) {
        let n = idx.len().min(out.len());
        let ptr = table.as_ptr();
        let tbl = uint8x16x4_t(
            vld1q_u8(ptr),
            vld1q_u8(ptr.add(16)),
            vld1q_u8(ptr.add(32)),
            vld1q_u8(ptr.add(48)),
        );
        let in_ptr = idx.as_ptr();
        let out_ptr = out.as_mut_ptr();
        let mut i = 0usize;
        while i + 64 <= n {
            let r0 = vqtbl4q_u8(tbl, vld1q_u8(in_ptr.add(i)));
            let r1 = vqtbl4q_u8(tbl, vld1q_u8(in_ptr.add(i + 16)));
            let r2 = vqtbl4q_u8(tbl, vld1q_u8(in_ptr.add(i + 32)));
            let r3 = vqtbl4q_u8(tbl, vld1q_u8(in_ptr.add(i + 48)));
            vst1q_u8(out_ptr.add(i), r0);
            vst1q_u8(out_ptr.add(i + 16), r1);
            vst1q_u8(out_ptr.add(i + 32), r2);
            vst1q_u8(out_ptr.add(i + 48), r3);
            i += 64;
        }
        while i + 16 <= n {
            let r = vqtbl4q_u8(tbl, vld1q_u8(in_ptr.add(i)));
            vst1q_u8(out_ptr.add(i), r);
            i += 16;
        }
        while i < n {
            let k = *in_ptr.add(i);
            *out_ptr.add(i) = if k < 64 { table[k as usize] } else { 0 };
            i += 1;
        }
    }

    #[target_feature(enable = "neon")]
    #[inline]
    pub unsafe fn filter_u8_range_128(vals: &[u8; 128], lo: u8, hi: u8) -> [u64; 2] {
        let vlo = vdupq_n_u8(lo);
        let vhi = vdupq_n_u8(hi);
        let ptr = vals.as_ptr();

        let v0 = vld1q_u8(ptr);
        let v1 = vld1q_u8(ptr.add(16));
        let v2 = vld1q_u8(ptr.add(32));
        let v3 = vld1q_u8(ptr.add(48));
        let m0 = vandq_u8(vcgeq_u8(v0, vlo), vcleq_u8(v0, vhi));
        let m1 = vandq_u8(vcgeq_u8(v1, vlo), vcleq_u8(v1, vhi));
        let m2 = vandq_u8(vcgeq_u8(v2, vlo), vcleq_u8(v2, vhi));
        let m3 = vandq_u8(vcgeq_u8(v3, vlo), vcleq_u8(v3, vhi));
        let w0 = movemask_4x_u8x16(m0, m1, m2, m3);

        let v4 = vld1q_u8(ptr.add(64));
        let v5 = vld1q_u8(ptr.add(80));
        let v6 = vld1q_u8(ptr.add(96));
        let v7 = vld1q_u8(ptr.add(112));
        let m4 = vandq_u8(vcgeq_u8(v4, vlo), vcleq_u8(v4, vhi));
        let m5 = vandq_u8(vcgeq_u8(v5, vlo), vcleq_u8(v5, vhi));
        let m6 = vandq_u8(vcgeq_u8(v6, vlo), vcleq_u8(v6, vhi));
        let m7 = vandq_u8(vcgeq_u8(v7, vlo), vcleq_u8(v7, vhi));
        let w1 = movemask_4x_u8x16(m4, m5, m6, m7);

        [w0, w1]
    }

    #[target_feature(enable = "neon")]
    #[inline]
    pub unsafe fn filter_u8_eq_128(vals: &[u8; 128], target: u8) -> [u64; 2] {
        let vt = vdupq_n_u8(target);
        let ptr = vals.as_ptr();

        let m0 = vceqq_u8(vld1q_u8(ptr), vt);
        let m1 = vceqq_u8(vld1q_u8(ptr.add(16)), vt);
        let m2 = vceqq_u8(vld1q_u8(ptr.add(32)), vt);
        let m3 = vceqq_u8(vld1q_u8(ptr.add(48)), vt);
        let w0 = movemask_4x_u8x16(m0, m1, m2, m3);

        let m4 = vceqq_u8(vld1q_u8(ptr.add(64)), vt);
        let m5 = vceqq_u8(vld1q_u8(ptr.add(80)), vt);
        let m6 = vceqq_u8(vld1q_u8(ptr.add(96)), vt);
        let m7 = vceqq_u8(vld1q_u8(ptr.add(112)), vt);
        let w1 = movemask_4x_u8x16(m4, m5, m6, m7);

        [w0, w1]
    }

    #[target_feature(enable = "neon")]
    #[inline]
    pub unsafe fn find_byte(haystack: &[u8], needle: u8) -> Option<usize> {
        let len = haystack.len();
        let ptr = haystack.as_ptr();
        let vneedle = vdupq_n_u8(needle);
        let mut i = 0usize;

        while i + 32 <= len {
            let c0 = vceqq_u8(vld1q_u8(ptr.add(i)), vneedle);
            let c1 = vceqq_u8(vld1q_u8(ptr.add(i + 16)), vneedle);
            if vmaxvq_u8(vorrq_u8(c0, c1)) != 0 {
                if vmaxvq_u8(c0) != 0 {
                    return Some(i + movemask_u8x16(c0).trailing_zeros() as usize);
                }
                return Some(i + 16 + movemask_u8x16(c1).trailing_zeros() as usize);
            }
            i += 32;
        }
        if i + 16 <= len {
            let c = vceqq_u8(vld1q_u8(ptr.add(i)), vneedle);
            if vmaxvq_u8(c) != 0 {
                return Some(i + movemask_u8x16(c).trailing_zeros() as usize);
            }
            i += 16;
        }
        while i < len {
            if *ptr.add(i) == needle {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    #[target_feature(enable = "neon")]
    #[inline]
    pub unsafe fn sum_i64_128(vals: &[i64; 128]) -> i64 {
        let mut a0 = vdupq_n_s64(0);
        let mut a1 = vdupq_n_s64(0);
        let mut a2 = vdupq_n_s64(0);
        let mut a3 = vdupq_n_s64(0);
        let ptr = vals.as_ptr();
        let mut i = 0usize;
        while i < 128 {
            a0 = vaddq_s64(a0, vld1q_s64(ptr.add(i)));
            a1 = vaddq_s64(a1, vld1q_s64(ptr.add(i + 2)));
            a2 = vaddq_s64(a2, vld1q_s64(ptr.add(i + 4)));
            a3 = vaddq_s64(a3, vld1q_s64(ptr.add(i + 6)));
            i += 8;
        }
        let acc = vaddq_s64(vaddq_s64(a0, a1), vaddq_s64(a2, a3));
        vaddvq_s64(acc)
    }

    /// ARMv8.2-A `dotprod` accelerated 4-bit unsigned × 8-bit signed dot product (`vdotq_s32`).
    /// Processes 32 dimensions (16 packed bytes) per loop iteration using 2 `vdotq_s32` ops.
    #[target_feature(enable = "neon,dotprod")]
    #[allow(clippy::incompatible_msrv)]
    #[inline]
    pub unsafe fn dot_u4_i8_dotprod(codes_packed: &[u8], q_i8: &[i8]) -> i32 {
        let pairs = codes_packed.len().min(q_i8.len() / 2);
        let c_ptr = codes_packed.as_ptr();
        let q_ptr = q_i8.as_ptr();
        let mask_lo = vdupq_n_u8(0x0F);

        let mut acc0 = vdupq_n_s32(0);
        let mut acc1 = vdupq_n_s32(0);
        let mut k = 0usize;

        while k + 16 <= pairs {
            let packed = vld1q_u8(c_ptr.add(k));
            let lo = vreinterpretq_s8_u8(vandq_u8(packed, mask_lo));
            let hi = vreinterpretq_s8_u8(vshrq_n_u8::<4>(packed));
            let q_deint = vld2q_s8(q_ptr.add(k * 2));
            acc0 = vdotq_s32(acc0, lo, q_deint.0);
            acc1 = vdotq_s32(acc1, hi, q_deint.1);
            k += 16;
        }

        let mut total = vaddvq_s32(vaddq_s32(acc0, acc1));
        while k < pairs {
            let b = *c_ptr.add(k);
            let q0 = i32::from(*q_ptr.add(k * 2));
            let q1 = i32::from(*q_ptr.add(k * 2 + 1));
            total = total
                .wrapping_add(i32::from(b & 0x0F).wrapping_mul(q0))
                .wrapping_add(i32::from(b >> 4).wrapping_mul(q1));
            k += 1;
        }
        if q_i8.len() > pairs * 2 && codes_packed.len() > pairs {
            let b = *c_ptr.add(pairs);
            total = total
                .wrapping_add(i32::from(b & 0x0F).wrapping_mul(i32::from(*q_ptr.add(pairs * 2))));
        }
        total
    }

    /// Baseline AArch64 NEON 4-bit unsigned × 8-bit signed dot product (`vmull_s8` + `vmlal_s8`).
    #[target_feature(enable = "neon")]
    #[inline]
    pub unsafe fn dot_u4_i8_baseline(codes_packed: &[u8], q_i8: &[i8]) -> i32 {
        let pairs = codes_packed.len().min(q_i8.len() / 2);
        let c_ptr = codes_packed.as_ptr();
        let q_ptr = q_i8.as_ptr();
        let mask_lo = vdupq_n_u8(0x0F);

        let mut acc0 = vdupq_n_s32(0);
        let mut acc1 = vdupq_n_s32(0);
        let mut k = 0usize;

        while k + 16 <= pairs {
            let packed = vld1q_u8(c_ptr.add(k));
            let lo = vreinterpretq_s8_u8(vandq_u8(packed, mask_lo));
            let hi = vreinterpretq_s8_u8(vshrq_n_u8::<4>(packed));
            let q_deint = vld2q_s8(q_ptr.add(k * 2));

            // Each product is in [-1920, 1905]; sum of 2 products is in [-3840, 3810],
            // safely within i16 before widening pairwise into s32.
            let s_lo = vmlal_s8(
                vmull_s8(vget_low_s8(lo), vget_low_s8(q_deint.0)),
                vget_low_s8(hi),
                vget_low_s8(q_deint.1),
            );
            let s_hi = vmlal_high_s8(
                vmull_high_s8(lo, q_deint.0),
                hi,
                q_deint.1,
            );
            acc0 = vpadalq_s16(acc0, s_lo);
            acc1 = vpadalq_s16(acc1, s_hi);
            k += 16;
        }

        let mut total = vaddvq_s32(vaddq_s32(acc0, acc1));
        while k < pairs {
            let b = *c_ptr.add(k);
            let q0 = i32::from(*q_ptr.add(k * 2));
            let q1 = i32::from(*q_ptr.add(k * 2 + 1));
            total = total
                .wrapping_add(i32::from(b & 0x0F).wrapping_mul(q0))
                .wrapping_add(i32::from(b >> 4).wrapping_mul(q1));
            k += 1;
        }
        if q_i8.len() > pairs * 2 && codes_packed.len() > pairs {
            let b = *c_ptr.add(pairs);
            total = total
                .wrapping_add(i32::from(b & 0x0F).wrapping_mul(i32::from(*q_ptr.add(pairs * 2))));
        }
        total
    }
}

// =============================================================================
// Shared x86_64 AVX2 Helpers
// =============================================================================

#[cfg(target_arch = "x86_64")]
mod avx2 {
    use core::arch::x86_64::*;

    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn broadcast128_to_256(v: __m128i) -> __m256i {
        _mm256_inserti128_si256::<1>(_mm256_castsi128_si256(v), v)
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    pub unsafe fn lut64_u8_16(table: &[u8; 64], idx: [u8; 16]) -> [u8; 16] {
        let ptr = table.as_ptr();
        let t0 = _mm_loadu_si128(ptr as *const __m128i);
        let t1 = _mm_loadu_si128(ptr.add(16) as *const __m128i);
        let t2 = _mm_loadu_si128(ptr.add(32) as *const __m128i);
        let t3 = _mm_loadu_si128(ptr.add(48) as *const __m128i);

        let v_idx = _mm_loadu_si128(idx.as_ptr() as *const __m128i);
        let lo = _mm_and_si128(v_idx, _mm_set1_epi8(0x0F));
        let hi = _mm_and_si128(v_idx, _mm_set1_epi8(0xF0u8 as i8));

        let eq0 = _mm_cmpeq_epi8(hi, _mm_setzero_si128());
        let eq1 = _mm_cmpeq_epi8(hi, _mm_set1_epi8(0x10));
        let eq2 = _mm_cmpeq_epi8(hi, _mm_set1_epi8(0x20));
        let eq3 = _mm_cmpeq_epi8(hi, _mm_set1_epi8(0x30));

        let r0 = _mm_and_si128(_mm_shuffle_epi8(t0, lo), eq0);
        let r1 = _mm_and_si128(_mm_shuffle_epi8(t1, lo), eq1);
        let r2 = _mm_and_si128(_mm_shuffle_epi8(t2, lo), eq2);
        let r3 = _mm_and_si128(_mm_shuffle_epi8(t3, lo), eq3);
        let res = _mm_or_si128(_mm_or_si128(r0, r1), _mm_or_si128(r2, r3));

        let mut out = [0u8; 16];
        _mm_storeu_si128(out.as_mut_ptr() as *mut __m128i, res);
        out
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    pub unsafe fn lut64_u8_slice(table: &[u8; 64], idx: &[u8], out: &mut [u8]) {
        let n = idx.len().min(out.len());
        let ptr = table.as_ptr();
        let t0_128 = _mm_loadu_si128(ptr as *const __m128i);
        let t1_128 = _mm_loadu_si128(ptr.add(16) as *const __m128i);
        let t2_128 = _mm_loadu_si128(ptr.add(32) as *const __m128i);
        let t3_128 = _mm_loadu_si128(ptr.add(48) as *const __m128i);

        let t0 = broadcast128_to_256(t0_128);
        let t1 = broadcast128_to_256(t1_128);
        let t2 = broadcast128_to_256(t2_128);
        let t3 = broadcast128_to_256(t3_128);

        let mask_lo = _mm256_set1_epi8(0x0F);
        let mask_hi = _mm256_set1_epi8(0xF0u8 as i8);
        let c0 = _mm256_setzero_si256();
        let c1 = _mm256_set1_epi8(0x10);
        let c2 = _mm256_set1_epi8(0x20);
        let c3 = _mm256_set1_epi8(0x30);

        let in_ptr = idx.as_ptr();
        let out_ptr = out.as_mut_ptr();
        let mut i = 0usize;

        while i + 32 <= n {
            let v_idx = _mm256_loadu_si256(in_ptr.add(i) as *const __m256i);
            let lo = _mm256_and_si256(v_idx, mask_lo);
            let hi = _mm256_and_si256(v_idx, mask_hi);

            let r0 = _mm256_and_si256(_mm256_shuffle_epi8(t0, lo), _mm256_cmpeq_epi8(hi, c0));
            let r1 = _mm256_and_si256(_mm256_shuffle_epi8(t1, lo), _mm256_cmpeq_epi8(hi, c1));
            let r2 = _mm256_and_si256(_mm256_shuffle_epi8(t2, lo), _mm256_cmpeq_epi8(hi, c2));
            let r3 = _mm256_and_si256(_mm256_shuffle_epi8(t3, lo), _mm256_cmpeq_epi8(hi, c3));
            let res = _mm256_or_si256(_mm256_or_si256(r0, r1), _mm256_or_si256(r2, r3));
            _mm256_storeu_si256(out_ptr.add(i) as *mut __m256i, res);
            i += 32;
        }
        if i + 16 <= n {
            let v_idx = _mm_loadu_si128(in_ptr.add(i) as *const __m128i);
            let lo = _mm_and_si128(v_idx, _mm_set1_epi8(0x0F));
            let hi = _mm_and_si128(v_idx, _mm_set1_epi8(0xF0u8 as i8));
            let r0 = _mm_and_si128(_mm_shuffle_epi8(t0_128, lo), _mm_cmpeq_epi8(hi, _mm_setzero_si128()));
            let r1 = _mm_and_si128(_mm_shuffle_epi8(t1_128, lo), _mm_cmpeq_epi8(hi, _mm_set1_epi8(0x10)));
            let r2 = _mm_and_si128(_mm_shuffle_epi8(t2_128, lo), _mm_cmpeq_epi8(hi, _mm_set1_epi8(0x20)));
            let r3 = _mm_and_si128(_mm_shuffle_epi8(t3_128, lo), _mm_cmpeq_epi8(hi, _mm_set1_epi8(0x30)));
            let res = _mm_or_si128(_mm_or_si128(r0, r1), _mm_or_si128(r2, r3));
            _mm_storeu_si128(out_ptr.add(i) as *mut __m128i, res);
            i += 16;
        }
        while i < n {
            let k = *in_ptr.add(i);
            *out_ptr.add(i) = if k < 64 { table[k as usize] } else { 0 };
            i += 1;
        }
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    pub unsafe fn filter_u8_range_128(vals: &[u8; 128], lo: u8, hi: u8) -> [u64; 2] {
        // Unsigned range via signed bias `^ 0x80`:
        // `lo <= v && v <= hi`  <==>  `!(biased(lo) > biased(v) || biased(v) > biased(hi))`.
        // Exact across all boundaries including lo=0, hi=255, and lo > hi (returns [0, 0]).
        let bias = _mm256_set1_epi8(0x80u8 as i8);
        let vlo = _mm256_set1_epi8((lo ^ 0x80) as i8);
        let vhi = _mm256_set1_epi8((hi ^ 0x80) as i8);
        let ptr = vals.as_ptr();

        let b0 = _mm256_xor_si256(_mm256_loadu_si256(ptr as *const __m256i), bias);
        let oob0 = _mm256_or_si256(_mm256_cmpgt_epi8(vlo, b0), _mm256_cmpgt_epi8(b0, vhi));
        let m0 = !(_mm256_movemask_epi8(oob0) as u32);

        let b1 = _mm256_xor_si256(_mm256_loadu_si256(ptr.add(32) as *const __m256i), bias);
        let oob1 = _mm256_or_si256(_mm256_cmpgt_epi8(vlo, b1), _mm256_cmpgt_epi8(b1, vhi));
        let m1 = !(_mm256_movemask_epi8(oob1) as u32);

        let b2 = _mm256_xor_si256(_mm256_loadu_si256(ptr.add(64) as *const __m256i), bias);
        let oob2 = _mm256_or_si256(_mm256_cmpgt_epi8(vlo, b2), _mm256_cmpgt_epi8(b2, vhi));
        let m2 = !(_mm256_movemask_epi8(oob2) as u32);

        let b3 = _mm256_xor_si256(_mm256_loadu_si256(ptr.add(96) as *const __m256i), bias);
        let oob3 = _mm256_or_si256(_mm256_cmpgt_epi8(vlo, b3), _mm256_cmpgt_epi8(b3, vhi));
        let m3 = !(_mm256_movemask_epi8(oob3) as u32);

        [
            u64::from(m0) | (u64::from(m1) << 32),
            u64::from(m2) | (u64::from(m3) << 32),
        ]
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    pub unsafe fn filter_u8_eq_128(vals: &[u8; 128], target: u8) -> [u64; 2] {
        let vt = _mm256_set1_epi8(target as i8);
        let ptr = vals.as_ptr();

        let m0 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(
            _mm256_loadu_si256(ptr as *const __m256i),
            vt,
        )) as u32;
        let m1 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(
            _mm256_loadu_si256(ptr.add(32) as *const __m256i),
            vt,
        )) as u32;
        let m2 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(
            _mm256_loadu_si256(ptr.add(64) as *const __m256i),
            vt,
        )) as u32;
        let m3 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(
            _mm256_loadu_si256(ptr.add(96) as *const __m256i),
            vt,
        )) as u32;

        [
            u64::from(m0) | (u64::from(m1) << 32),
            u64::from(m2) | (u64::from(m3) << 32),
        ]
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    pub unsafe fn find_byte(haystack: &[u8], needle: u8) -> Option<usize> {
        let len = haystack.len();
        let ptr = haystack.as_ptr();
        let vneedle = _mm256_set1_epi8(needle as i8);
        let mut i = 0usize;

        while i + 32 <= len {
            let cmp = _mm256_cmpeq_epi8(_mm256_loadu_si256(ptr.add(i) as *const __m256i), vneedle);
            let mask = _mm256_movemask_epi8(cmp) as u32;
            if mask != 0 {
                return Some(i + mask.trailing_zeros() as usize);
            }
            i += 32;
        }
        if i + 16 <= len {
            let vneedle128 = _mm256_castsi256_si128(vneedle);
            let cmp = _mm_cmpeq_epi8(_mm_loadu_si128(ptr.add(i) as *const __m128i), vneedle128);
            let mask = _mm_movemask_epi8(cmp) as u32;
            if mask != 0 {
                return Some(i + mask.trailing_zeros() as usize);
            }
            i += 16;
        }
        while i < len {
            if *ptr.add(i) == needle {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    pub unsafe fn sum_i64_128(vals: &[i64; 128]) -> i64 {
        let mut a0 = _mm256_setzero_si256();
        let mut a1 = _mm256_setzero_si256();
        let mut a2 = _mm256_setzero_si256();
        let mut a3 = _mm256_setzero_si256();
        let ptr = vals.as_ptr();
        let mut i = 0usize;
        while i < 128 {
            a0 = _mm256_add_epi64(a0, _mm256_loadu_si256(ptr.add(i) as *const __m256i));
            a1 = _mm256_add_epi64(a1, _mm256_loadu_si256(ptr.add(i + 4) as *const __m256i));
            a2 = _mm256_add_epi64(a2, _mm256_loadu_si256(ptr.add(i + 8) as *const __m256i));
            a3 = _mm256_add_epi64(a3, _mm256_loadu_si256(ptr.add(i + 12) as *const __m256i));
            i += 16;
        }
        let acc = _mm256_add_epi64(_mm256_add_epi64(a0, a1), _mm256_add_epi64(a2, a3));
        let mut tmp = [0i64; 4];
        _mm256_storeu_si256(tmp.as_mut_ptr() as *mut __m256i, acc);
        tmp[0]
            .wrapping_add(tmp[1])
            .wrapping_add(tmp[2])
            .wrapping_add(tmp[3])
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    pub unsafe fn dot_u4_i8(codes_packed: &[u8], q_i8: &[i8]) -> i32 {
        let pairs = codes_packed.len().min(q_i8.len() / 2);
        let c_ptr = codes_packed.as_ptr();
        let q_ptr = q_i8.as_ptr();

        let mask_lo = _mm_set1_epi8(0x0F);
        let ones16 = _mm256_set1_epi16(1);
        let mut acc = _mm256_setzero_si256();
        let mut k = 0usize;

        while k + 16 <= pairs {
            let p128 = _mm_loadu_si128(c_ptr.add(k) as *const __m128i);
            let lo128 = _mm_and_si128(p128, mask_lo);
            let hi128 = _mm_and_si128(_mm_srli_epi16::<4>(p128), mask_lo);
            let u_lo = _mm_unpacklo_epi8(lo128, hi128);
            let u_hi = _mm_unpackhi_epi8(lo128, hi128);
            let u256 = _mm256_inserti128_si256::<1>(_mm256_castsi128_si256(u_lo), u_hi);

            let q256 = _mm256_loadu_si256(q_ptr.add(k * 2) as *const __m256i);
            // Max pairwise product sum magnitude is 2 * 15 * 128 = 3840 << 32767 (zero saturation).
            let prod16 = _mm256_maddubs_epi16(u256, q256);
            let prod32 = _mm256_madd_epi16(prod16, ones16);
            acc = _mm256_add_epi32(acc, prod32);
            k += 16;
        }

        let mut lanes = [0i32; 8];
        _mm256_storeu_si256(lanes.as_mut_ptr() as *mut __m256i, acc);
        let mut total = lanes[0]
            .wrapping_add(lanes[1])
            .wrapping_add(lanes[2])
            .wrapping_add(lanes[3])
            .wrapping_add(lanes[4])
            .wrapping_add(lanes[5])
            .wrapping_add(lanes[6])
            .wrapping_add(lanes[7]);

        while k < pairs {
            let b = *c_ptr.add(k);
            let q0 = i32::from(*q_ptr.add(k * 2));
            let q1 = i32::from(*q_ptr.add(k * 2 + 1));
            total = total
                .wrapping_add(i32::from(b & 0x0F).wrapping_mul(q0))
                .wrapping_add(i32::from(b >> 4).wrapping_mul(q1));
            k += 1;
        }
        if q_i8.len() > pairs * 2 && codes_packed.len() > pairs {
            let b = *c_ptr.add(pairs);
            total = total
                .wrapping_add(i32::from(b & 0x0F).wrapping_mul(i32::from(*q_ptr.add(pairs * 2))));
        }
        total
    }
}

// =============================================================================
// Portable Scalar / SWAR Reference Implementations
// =============================================================================

#[inline]
#[cfg(any(not(target_arch = "aarch64"), test))]
fn lut64_u8_16_scalar(table: &[u8; 64], idx: [u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut i = 0usize;
    while i < 16 {
        let k = idx[i];
        out[i] = if k < 64 { table[k as usize] } else { 0 };
        i += 1;
    }
    out
}

#[inline]
#[cfg(any(not(target_arch = "aarch64"), test))]
fn lut64_u8_slice_scalar(table: &[u8; 64], idx: &[u8], out: &mut [u8]) {
    let n = idx.len().min(out.len());
    let mut i = 0usize;
    while i + 16 <= n {
        let mut chunk = [0u8; 16];
        chunk.copy_from_slice(&idx[i..i + 16]);
        let res = lut64_u8_16_scalar(table, chunk);
        out[i..i + 16].copy_from_slice(&res);
        i += 16;
    }
    while i < n {
        let k = idx[i];
        out[i] = if k < 64 { table[k as usize] } else { 0 };
        i += 1;
    }
}

#[inline]
#[cfg(any(not(target_arch = "aarch64"), test))]
fn filter_u8_range_128_scalar(vals: &[u8; 128], lo: u8, hi: u8) -> [u64; 2] {
    let mut w0 = 0u64;
    let mut w1 = 0u64;
    let mut i = 0usize;
    while i < 64 {
        let v0 = vals[i];
        w0 |= u64::from(v0 >= lo && v0 <= hi) << i;
        let v1 = vals[64 + i];
        w1 |= u64::from(v1 >= lo && v1 <= hi) << i;
        i += 1;
    }
    [w0, w1]
}

#[inline]
#[cfg(any(not(target_arch = "aarch64"), test))]
fn filter_u8_eq_128_scalar(vals: &[u8; 128], target: u8) -> [u64; 2] {
    let mut w0 = 0u64;
    let mut w1 = 0u64;
    let mut i = 0usize;
    while i < 64 {
        w0 |= u64::from(vals[i] == target) << i;
        w1 |= u64::from(vals[64 + i] == target) << i;
        i += 1;
    }
    [w0, w1]
}

#[inline]
#[cfg(any(not(target_arch = "aarch64"), test))]
fn find_byte_swar(haystack: &[u8], needle: u8) -> Option<usize> {
    const LO_BITS: u64 = 0x0101_0101_0101_0101;
    const HI_BITS: u64 = 0x8080_8080_8080_8080;
    let splat = u64::from(needle).wrapping_mul(LO_BITS);
    let len = haystack.len();
    let mut i = 0usize;

    while i + 8 <= len {
        let word = u64::from_le_bytes([
            haystack[i],
            haystack[i + 1],
            haystack[i + 2],
            haystack[i + 3],
            haystack[i + 4],
            haystack[i + 5],
            haystack[i + 6],
            haystack[i + 7],
        ]);
        let x = word ^ splat;
        let has_zero = x.wrapping_sub(LO_BITS) & !x & HI_BITS;
        if has_zero != 0 {
            return Some(i + ((has_zero.trailing_zeros() as usize) >> 3));
        }
        i += 8;
    }
    while i < len {
        if haystack[i] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[inline]
#[cfg(any(not(target_arch = "aarch64"), test))]
fn sum_i64_128_scalar(vals: &[i64; 128]) -> i64 {
    let mut s0 = 0i64;
    let mut s1 = 0i64;
    let mut s2 = 0i64;
    let mut s3 = 0i64;
    let mut i = 0usize;
    while i < 128 {
        s0 = s0.wrapping_add(vals[i]);
        s1 = s1.wrapping_add(vals[i + 1]);
        s2 = s2.wrapping_add(vals[i + 2]);
        s3 = s3.wrapping_add(vals[i + 3]);
        i += 4;
    }
    s0.wrapping_add(s1).wrapping_add(s2).wrapping_add(s3)
}

#[inline]
#[cfg(any(not(target_arch = "aarch64"), test))]
fn dot_u4_i8_scalar(codes_packed: &[u8], q_i8: &[i8]) -> i32 {
    let pairs = codes_packed.len().min(q_i8.len() / 2);
    let mut total = 0i32;
    let mut k = 0usize;
    while k < pairs {
        let b = codes_packed[k];
        let lo = i32::from(b & 0x0F);
        let hi = i32::from(b >> 4);
        total = total
            .wrapping_add(lo.wrapping_mul(i32::from(q_i8[k * 2])))
            .wrapping_add(hi.wrapping_mul(i32::from(q_i8[k * 2 + 1])));
        k += 1;
    }
    if q_i8.len() > pairs * 2 && codes_packed.len() > pairs {
        let lo = i32::from(codes_packed[pairs] & 0x0F);
        total = total.wrapping_add(lo.wrapping_mul(i32::from(q_i8[pairs * 2])));
    }
    total
}

// =============================================================================
// 2. 64-Entry Byte LUT (`vqtbl4q_u8` / AVX2 4x PSHUFB)
// =============================================================================

/// Map 16 byte indices through a 64-byte lookup table with exact `vqtbl4q_u8` semantics:
/// for each lane `j`, returns `table[idx[j]]` if `idx[j] < 64`, otherwise `0`.
#[inline]
pub fn lut64_u8_16(table: &[u8; 64], idx: [u8; 16]) -> [u8; 16] {
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on all AArch64 targets.
        unsafe { neon::lut64_u8_16(table, idx) }
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 availability verified at runtime above.
            return unsafe { avx2::lut64_u8_16(table, idx) };
        }
        lut64_u8_16_scalar(table, idx)
    }

    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        lut64_u8_16_scalar(table, idx)
    }
}

/// Map a slice of byte indices through a 64-byte lookup table into `out` with exact
/// `vqtbl4q_u8` semantics (`idx[i] < 64 => table[idx[i]]`, else `0`).
/// Processes `idx.len().min(out.len())` elements.
#[inline]
pub fn lut64_u8_slice(table: &[u8; 64], idx: &[u8], out: &mut [u8]) {
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on all AArch64 targets.
        unsafe { neon::lut64_u8_slice(table, idx, out) }
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 availability verified at runtime above.
            unsafe { avx2::lut64_u8_slice(table, idx, out) };
            return;
        }
        lut64_u8_slice_scalar(table, idx, out);
    }

    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        lut64_u8_slice_scalar(table, idx, out);
    }
}

// =============================================================================
// 3. 128-Row Unsigned Byte Filters -> 128-Bit Bitmask `[u64; 2]`
// =============================================================================

/// Evaluate `lo <= vals[i] && vals[i] <= hi` across 128 bytes and return a 128-bit bitmask
/// `[w0, w1]` where bit `i` (`0..64` in `w0`, `64..128` in `w1`) is set iff row `i` matches.
#[inline]
pub fn filter_u8_range_128(vals: &[u8; 128], lo: u8, hi: u8) -> [u64; 2] {
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on all AArch64 targets.
        unsafe { neon::filter_u8_range_128(vals, lo, hi) }
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 availability verified at runtime above.
            return unsafe { avx2::filter_u8_range_128(vals, lo, hi) };
        }
        filter_u8_range_128_scalar(vals, lo, hi)
    }

    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        filter_u8_range_128_scalar(vals, lo, hi)
    }
}

/// Evaluate `vals[i] == target` across 128 bytes and return a 128-bit bitmask `[w0, w1]`
/// where bit `i` (`0..64` in `w0`, `64..128` in `w1`) is set iff row `i` matches.
#[inline]
pub fn filter_u8_eq_128(vals: &[u8; 128], target: u8) -> [u64; 2] {
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on all AArch64 targets.
        unsafe { neon::filter_u8_eq_128(vals, target) }
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 availability verified at runtime above.
            return unsafe { avx2::filter_u8_eq_128(vals, target) };
        }
        filter_u8_eq_128_scalar(vals, target)
    }

    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        filter_u8_eq_128_scalar(vals, target)
    }
}

// =============================================================================
// 4. Fast Byte Search
// =============================================================================

/// Find the first index of `needle` in `haystack`, or `None` if absent.
#[inline]
pub fn find_byte(haystack: &[u8], needle: u8) -> Option<usize> {
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on all AArch64 targets.
        unsafe { neon::find_byte(haystack, needle) }
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 availability verified at runtime above.
            return unsafe { avx2::find_byte(haystack, needle) };
        }
        find_byte_swar(haystack, needle)
    }

    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        find_byte_swar(haystack, needle)
    }
}

// =============================================================================
// 5. 128-Element `i64` Horizontal Sum
// =============================================================================

/// Compute the wrapping sum of 128 `i64` values using 4-way unrolled SIMD lanes.
#[inline]
pub fn sum_i64_128(vals: &[i64; 128]) -> i64 {
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on all AArch64 targets.
        unsafe { neon::sum_i64_128(vals) }
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 availability verified at runtime above.
            return unsafe { avx2::sum_i64_128(vals) };
        }
        sum_i64_128_scalar(vals)
    }

    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        sum_i64_128_scalar(vals)
    }
}

// =============================================================================
// 6. 4-Bit Unsigned × 8-Bit Signed Dot Product (RaBitQ++ / TIV2)
// =============================================================================

/// Compute $\sum_j \mathrm{u4}_j \cdot q_j$ where each byte `codes_packed[k]` packs
/// `(lo_nibble = codes[2*k], hi_nibble = codes[2*k + 1])`.
///
/// Normally `codes_packed.len() * 2 == q_i8.len()`; if `q_i8.len()` is odd and
/// `codes_packed` provides the trailing byte, its low nibble is multiplied with the final
/// element of `q_i8`.
#[inline]
pub fn dot_u4_i8(codes_packed: &[u8], q_i8: &[i8]) -> i32 {
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("dotprod") {
            // SAFETY: `dotprod` + `neon` verified at runtime above.
            return unsafe { neon::dot_u4_i8_dotprod(codes_packed, q_i8) };
        }
        // SAFETY: NEON is mandatory on all AArch64 targets.
        unsafe { neon::dot_u4_i8_baseline(codes_packed, q_i8) }
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 availability verified at runtime above.
            return unsafe { avx2::dot_u4_i8(codes_packed, q_i8) };
        }
        dot_u4_i8_scalar(codes_packed, q_i8)
    }

    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        dot_u4_i8_scalar(codes_packed, q_i8)
    }
}

// =============================================================================
// Exhaustive Bit-Exact Unit Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn prng_next(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    #[test]
    fn test_prefetch_l1_and_isa_reporting() {
        let data = [42u64; 16];
        prefetch_l1(data.as_ptr());
        prefetch_l1(data.as_ptr().wrapping_add(8));
        // Prefetch hint on null/non-dereferenced pointer must also remain non-faulting.
        prefetch_l1(core::ptr::null::<u8>());
        let isa = active_simd_hal_isa();
        assert!(
            matches!(isa, "neon+dotprod" | "neon" | "avx2" | "scalar"),
            "unexpected ISA string: {isa}"
        );
    }

    #[test]
    fn test_lut64_u8_16_all_256_indices_and_out_of_range() {
        let mut table = [0u8; 64];
        for (i, slot) in table.iter_mut().enumerate() {
            *slot = ((i as u8).wrapping_mul(37)).wrapping_add(11);
        }

        // Sweep every single u8 index 0..=255 in 16-lane blocks (covering 0..64 valid + 64..255 OOB).
        for block in 0..16u8 {
            let mut idx = [0u8; 16];
            for lane in 0..16u8 {
                idx[lane as usize] = block * 16 + lane;
            }
            let got = lut64_u8_16(&table, idx);
            let want = lut64_u8_16_scalar(&table, idx);
            assert_eq!(got, want, "mismatch on index block {block}");
            for lane in 0..16 {
                let k = idx[lane];
                if k < 64 {
                    assert_eq!(got[lane], table[k as usize]);
                } else {
                    assert_eq!(got[lane], 0, "expected 0 for out-of-range index {k}");
                }
            }
        }

        // Mixed in-range and out-of-range boundary values (0, 15, 16, 31, 32, 47, 48, 63, 64, 65, 127, 128, 255).
        let boundary_idx: [u8; 16] = [
            0, 15, 16, 31, 32, 47, 48, 63, 64, 65, 96, 127, 128, 191, 254, 255,
        ];
        assert_eq!(
            lut64_u8_16(&table, boundary_idx),
            lut64_u8_16_scalar(&table, boundary_idx)
        );
    }

    #[test]
    fn test_lut64_u8_slice_various_lengths_and_tails() {
        let mut table = [0u8; 64];
        for (i, slot) in table.iter_mut().enumerate() {
            *slot = (i as u8 ^ 0x5A).wrapping_add(3);
        }

        let mut rng = 0x1234_5678_9ABC_DEF1u64;
        for &len in &[0usize, 1, 7, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 257, 1029] {
            let idx: Vec<u8> = (0..len).map(|_| (prng_next(&mut rng) & 0xFF) as u8).collect();
            let mut got = vec![0xAAu8; len];
            let mut want = vec![0xAAu8; len];
            lut64_u8_slice(&table, &idx, &mut got);
            lut64_u8_slice_scalar(&table, &idx, &mut want);
            assert_eq!(got, want, "lut64_u8_slice mismatch at len={len}");
        }

        // Verify oversized `out` buffer leaves trailing bytes untouched.
        let idx = [0u8, 63, 64, 128, 5];
        let mut out = [0xEEu8; 10];
        lut64_u8_slice(&table, &idx, &mut out);
        assert_eq!(out[0], table[0]);
        assert_eq!(out[1], table[63]);
        assert_eq!(out[2], 0);
        assert_eq!(out[3], 0);
        assert_eq!(out[4], table[5]);
        assert_eq!(&out[5..], &[0xEEu8; 5]);
    }

    #[test]
    fn test_filter_u8_range_128_and_eq_128_exhaustive_boundaries() {
        // Test 1: vals = 0..128 and 128..256
        let mut low_vals = [0u8; 128];
        let mut high_vals = [0u8; 128];
        for i in 0..128 {
            low_vals[i] = i as u8;
            high_vals[i] = (128 + i) as u8;
        }

        let ranges: &[(u8, u8)] = &[
            (0, 0),
            (0, 1),
            (0, 127),
            (0, 128),
            (0, 255),
            (1, 254),
            (63, 64),
            (64, 127),
            (127, 127),
            (127, 128),
            (128, 128),
            (128, 255),
            (255, 255),
            (10, 5),     // empty inverted range
            (128, 127),  // inverted across sign-bit boundary
            (255, 0),    // maximally inverted range
            (42, 99),
            (130, 220),
        ];

        for &(lo, hi) in ranges {
            assert_eq!(
                filter_u8_range_128(&low_vals, lo, hi),
                filter_u8_range_128_scalar(&low_vals, lo, hi),
                "low_vals range [{lo}, {hi}]"
            );
            assert_eq!(
                filter_u8_range_128(&high_vals, lo, hi),
                filter_u8_range_128_scalar(&high_vals, lo, hi),
                "high_vals range [{lo}, {hi}]"
            );
        }

        // Single-bit verification for every position 0..128 in both range and eq.
        for pos in 0..128u8 {
            let eq_mask = filter_u8_eq_128(&low_vals, pos);
            let expected = if pos < 64 {
                [1u64 << pos, 0]
            } else {
                [0, 1u64 << (pos - 64)]
            };
            assert_eq!(eq_mask, expected, "eq single bit at pos={pos}");
            assert_eq!(
                filter_u8_range_128(&low_vals, pos, pos),
                expected,
                "singleton range at pos={pos}"
            );
        }

        // Randomized fuzz across 256 random arrays and ranges/targets.
        let mut rng = 0xCAFE_BABE_DEAD_BEEFu64;
        for _ in 0..256 {
            let mut arr = [0u8; 128];
            for slot in &mut arr {
                *slot = (prng_next(&mut rng) & 0xFF) as u8;
            }
            let lo = (prng_next(&mut rng) & 0xFF) as u8;
            let hi = (prng_next(&mut rng) & 0xFF) as u8;
            assert_eq!(
                filter_u8_range_128(&arr, lo, hi),
                filter_u8_range_128_scalar(&arr, lo, hi)
            );
            assert_eq!(
                filter_u8_eq_128(&arr, lo),
                filter_u8_eq_128_scalar(&arr, lo)
            );
        }
    }

    #[test]
    fn test_find_byte_all_positions_lengths_and_swar_parity() {
        assert_eq!(find_byte(&[], 0), None);
        assert_eq!(find_byte_swar(&[], 0), None);

        // Exhaustively place needle at every index across lengths 1..=96, plus absent case.
        for len in 1..=96 {
            let base = vec![0x33u8; len];
            assert_eq!(find_byte(&base, 0x77), None);
            assert_eq!(find_byte_swar(&base, 0x77), None);

            for pos in 0..len {
                let mut buf = base.clone();
                buf[pos] = 0x77;
                // Also place a second copy later to verify FIRST occurrence is returned.
                if pos + 5 < len {
                    buf[pos + 5] = 0x77;
                }
                assert_eq!(
                    find_byte(&buf, 0x77),
                    Some(pos),
                    "find_byte len={len} pos={pos}"
                );
                assert_eq!(
                    find_byte_swar(&buf, 0x77),
                    Some(pos),
                    "find_byte_swar len={len} pos={pos}"
                );
            }
        }

        // Special byte values (0x00, 0x01, 0x7F, 0x80, 0xFF) that historically trip SWAR borrow bugs.
        for &needle in &[0x00u8, 0x01, 0x7F, 0x80, 0xFE, 0xFF] {
            let fill = needle.wrapping_add(1);
            let mut buf = vec![fill; 137];
            for pos in [0, 1, 7, 8, 15, 16, 31, 32, 63, 64, 127, 136] {
                buf.fill(fill);
                buf[pos] = needle;
                // Test adjacent byte = needle + 1 (borrow boundary in SWAR)
                if pos > 0 {
                    buf[pos - 1] = needle.wrapping_add(1);
                }
                assert_eq!(find_byte(&buf, needle), Some(pos));
                assert_eq!(find_byte_swar(&buf, needle), Some(pos));
            }
        }
    }

    #[test]
    fn test_sum_i64_128_parity_and_extremes() {
        let zeros = [0i64; 128];
        assert_eq!(sum_i64_128(&zeros), 0);

        let mut seq = [0i64; 128];
        for (i, slot) in seq.iter_mut().enumerate() {
            *slot = (i as i64) - 50;
        }
        assert_eq!(sum_i64_128(&seq), sum_i64_128_scalar(&seq));

        // Large signed values including wrapping extremes.
        let mut extremes = [0i64; 128];
        for (i, slot) in extremes.iter_mut().enumerate() {
            *slot = match i % 4 {
                0 => i64::MAX / 2,
                1 => i64::MIN / 2,
                2 => i64::MAX,
                _ => -1_000_000_000_000_000i64,
            };
        }
        assert_eq!(sum_i64_128(&extremes), sum_i64_128_scalar(&extremes));

        let mut rng = 0x0123_4567_89AB_CDEFu64;
        for _ in 0..128 {
            let mut arr = [0i64; 128];
            for slot in &mut arr {
                *slot = prng_next(&mut rng) as i64;
            }
            assert_eq!(sum_i64_128(&arr), sum_i64_128_scalar(&arr));
        }
    }

    #[test]
    fn test_dot_u4_i8_all_dims_and_odd_tails() {
        // Test empty, tiny, exact SIMD multiples, RaBitQ++ standard dims, and odd tails
        // (both odd packed byte counts and literal odd dimension lengths).
        let dims: &[usize] = &[
            0, 1, 2, 3, 5, 7, 15, 16, 17, 18, 30, 31, 32, 33, 34, 63, 64, 65, 127, 128, 129, 255,
            256, 384, 512, 767, 768, 769, 1024, 1536, 2049,
        ];

        let mut rng = 0xFEED_FACE_BADC_0FFE_u64;
        for &dim in dims {
            let packed_len = dim.div_ceil(2);
            let codes_packed: Vec<u8> = (0..packed_len)
                .map(|_| (prng_next(&mut rng) & 0xFF) as u8)
                .collect();
            let q_i8: Vec<i8> = (0..dim)
                .map(|_| (prng_next(&mut rng) & 0xFF) as i8)
                .collect();

            let want = dot_u4_i8_scalar(&codes_packed, &q_i8);
            let got = dot_u4_i8(&codes_packed, &q_i8);
            assert_eq!(got, want, "dot_u4_i8 mismatch for dim={dim}");

            #[cfg(target_arch = "aarch64")]
            {
                // Verify baseline NEON path explicitly even on dotprod-capable CPUs.
                // SAFETY: NEON is mandatory on all AArch64 targets.
                let base_got = unsafe { neon::dot_u4_i8_baseline(&codes_packed, &q_i8) };
                assert_eq!(base_got, want, "neon baseline dot_u4_i8 mismatch for dim={dim}");
            }
        }

        // Worst-case extreme magnitudes: all nibbles = 15, all q_i8 = -128 or +127.
        for &q_val in &[-128i8, -1, 0, 1, 127] {
            let codes = vec![0xFFu8; 512]; // 1024 dims of nibble 15
            let q = vec![q_val; 1024];
            let want = 1024i32 * 15 * i32::from(q_val);
            assert_eq!(dot_u4_i8(&codes, &q), want);
            assert_eq!(dot_u4_i8_scalar(&codes, &q), want);
            #[cfg(target_arch = "aarch64")]
            {
                // SAFETY: NEON is mandatory on all AArch64 targets.
                assert_eq!(unsafe { neon::dot_u4_i8_baseline(&codes, &q) }, want);
            }
        }
    }
}
