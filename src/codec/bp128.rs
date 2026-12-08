//! Pure-Rust Runtime-Dispatched SIMD `BP128` + Frame-of-Reference (`FOR`) + `Delta-BP128`
//! Integer Codec & Direct Compressed-Domain Query Execution Engine.
//!
//! Architecture:
//! - Fixed 128-element SIMD blocks (`BP128_BLOCK = 128`) using a canonical 2-lane interleaved
//!   `[u64; 2]` layout (`16 * bit_width` bytes per full block, `0` bytes for constant `bit_width == 0`
//!   blocks), identical across `x86_64` AVX2, `aarch64` NEON, and scalar targets for 100%
//!   cross-architecture binary compatibility.
//! - Per-block `(min_val, max_val, bit_width)` zone-maps in BOTH `FOR-BP128` and `Delta-BP128`
//!   modes (where `Delta-BP128` applies Frame-of-Reference over adjacent signed wrapping deltas,
//!   packing regular timestamp/ID streams down to `0–6` bits/row and beating `Delta+LZ4`).
//! - Self-describing `BP12` v1 stream framing with full-stream CRC32C checksum and strict bounds
//!   checks against truncated/fuzzed/zip-bomb payloads.
//! - Direct compressed execution (`Bp128Col::eval_cmp_mask`, `eval_between_mask`, `agg_masked`
//!   and signed `i64` counterparts) that skips entire 128-element blocks via zone-maps and
//!   evaluates surviving blocks on a 1 KiB L1-resident stack buffer (`[u64; 128]`) with ZERO
//!   dense `Vec<u64>` allocation!

#![allow(unsafe_op_in_unsafe_fn)]

use crate::codec::simd_arch::{SimdCmpOp, simd_filter_u64_hw};
use crate::codec::varint::{self, zigzag_decode, zigzag_encode};
use crate::crypto::crc32c::crc32c;
use crate::error::{DbError, Result};

/// Fixed SIMD block size (128 integers = 2 packed 64-bit bitmask words per block).
pub const BP128_BLOCK: usize = 128;

/// Binary magic header for `BP128` v1 streams.
pub const BP128_MAGIC: &[u8; 4] = b"BP12";
/// Wire format version.
pub const BP128_VERSION: u8 = 1;
/// Stream flag: Frame-of-Reference over adjacent deltas (`Delta-BP128`).
pub const BP128_FLAG_DELTA: u8 = 0x01;
/// Stream flag: signed `i64` zone-map and base encoding semantics.
pub const BP128_FLAG_SIGNED: u8 = 0x02;
/// Hard safety cap on rows per single `BP128` stream (guards against OOM on corrupt headers).
pub const MAX_BP128_ROWS: usize = 16_777_216;

const HEADER_LEN: usize = 14; // magic(4) + ver(1) + flags(1) + len(4) + num_blocks(4)
const FOOTER_LEN: usize = 4; // crc32c(4)
const DELTA_MONO_BIT: u8 = 0x80;

/// Report the active hardware SIMD ISA selected at runtime for `BP128`: `"avx2"`, `"neon"`, or `"scalar"`.
#[inline]
pub fn active_bp128_simd_isa() -> &'static str {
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

/// Exact payload byte size for a block of `blen` elements at `bit_width`.
#[inline(always)]
pub const fn bp128_payload_bytes(blen: usize, bit_width: u8) -> usize {
    if bit_width == 0 || blen == 0 {
        0
    } else if blen == BP128_BLOCK {
        16 * (bit_width as usize)
    } else {
        (blen * (bit_width as usize)).div_ceil(8)
    }
}

#[inline(always)]
const fn bit_width_u64(max_val: u64) -> u8 {
    if max_val == 0 {
        0
    } else {
        (64 - max_val.leading_zeros()) as u8
    }
}

#[inline(always)]
const fn mask_for_bw(bit_width: u8) -> u64 {
    if bit_width == 0 {
        0
    } else if bit_width >= 64 {
        u64::MAX
    } else {
        (1u64 << bit_width) - 1
    }
}

// ── 1. Scalar 128-Element 2-Lane Interleaved Bit-Packing & Unpacking ─────────────────────────────

#[inline]
fn pack_block_128_u64_scalar_bw<const BW: u32>(input: &[u64; BP128_BLOCK], out: &mut [u8]) {
    let mask = (1u64 << BW) - 1;
    let mut acc0 = 0u64;
    let mut acc1 = 0u64;
    let mut bits = 0u32;
    let mut w = 0usize;
    for k in 0..64usize {
        let v0 = input[2 * k] & mask;
        let v1 = input[2 * k + 1] & mask;
        acc0 |= v0 << bits;
        acc1 |= v1 << bits;
        bits += BW;
        if bits >= 64 {
            let off = w * 16;
            out[off..off + 8].copy_from_slice(&acc0.to_le_bytes());
            out[off + 8..off + 16].copy_from_slice(&acc1.to_le_bytes());
            w += 1;
            bits -= 64;
            if bits > 0 {
                let shift = BW - bits;
                acc0 = v0 >> shift;
                acc1 = v1 >> shift;
            } else {
                acc0 = 0;
                acc1 = 0;
            }
        }
    }
    debug_assert_eq!(w, BW as usize);
    debug_assert_eq!(bits, 0);
}

#[inline]
fn unpack_block_128_u64_scalar_bw<const BW: u32>(packed: &[u8], out: &mut [u64; BP128_BLOCK]) {
    let mask = (1u64 << BW) - 1;
    let mut cur0 = u64::from_le_bytes(packed[0..8].try_into().unwrap());
    let mut cur1 = u64::from_le_bytes(packed[8..16].try_into().unwrap());
    let mut w = 1usize;
    let mut bit_off = 0u32;
    for k in 0..64usize {
        let (v0, v1) = if bit_off + BW <= 64 {
            let v0 = (cur0 >> bit_off) & mask;
            let v1 = (cur1 >> bit_off) & mask;
            bit_off += BW;
            if bit_off == 64 {
                bit_off = 0;
                if w < BW as usize {
                    let off = w * 16;
                    cur0 = u64::from_le_bytes(packed[off..off + 8].try_into().unwrap());
                    cur1 = u64::from_le_bytes(packed[off + 8..off + 16].try_into().unwrap());
                    w += 1;
                }
            }
            (v0, v1)
        } else {
            let lo_bits = 64 - bit_off;
            let off = w * 16;
            let nxt0 = u64::from_le_bytes(packed[off..off + 8].try_into().unwrap());
            let nxt1 = u64::from_le_bytes(packed[off + 8..off + 16].try_into().unwrap());
            w += 1;
            let v0 = ((cur0 >> bit_off) | (nxt0 << lo_bits)) & mask;
            let v1 = ((cur1 >> bit_off) | (nxt1 << lo_bits)) & mask;
            cur0 = nxt0;
            cur1 = nxt1;
            bit_off = BW - lo_bits;
            (v0, v1)
        };
        out[2 * k] = v0;
        out[2 * k + 1] = v1;
    }
}

/// Scalar reference encoder for a full 128-element `BP128` block (`bit_width in 0..=64`).
///
/// Writes exactly `16 * bit_width` bytes into `out`.
pub fn pack_block_128_u64_scalar(input: &[u64; BP128_BLOCK], bit_width: u8, out: &mut [u8]) {
    assert!(bit_width <= 64, "BP128 bit_width {bit_width} > 64");
    let needed = 16 * (bit_width as usize);
    assert!(
        out.len() >= needed,
        "BP128 pack output buffer {} < {needed}",
        out.len()
    );
    if bit_width == 0 {
        return;
    }
    if bit_width == 64 {
        for (i, &v) in input.iter().enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
        }
        return;
    }
    let bw = bit_width as u32;
    let mask = (1u64 << bw) - 1;
    let mut acc0 = 0u64;
    let mut acc1 = 0u64;
    let mut bits = 0u32;
    let mut w = 0usize;
    for k in 0..64usize {
        let v0 = input[2 * k] & mask;
        let v1 = input[2 * k + 1] & mask;
        acc0 |= v0 << bits;
        acc1 |= v1 << bits;
        bits += bw;
        if bits >= 64 {
            let off = w * 16;
            out[off..off + 8].copy_from_slice(&acc0.to_le_bytes());
            out[off + 8..off + 16].copy_from_slice(&acc1.to_le_bytes());
            w += 1;
            bits -= 64;
            if bits > 0 {
                let shift = bw - bits;
                acc0 = v0 >> shift;
                acc1 = v1 >> shift;
            } else {
                acc0 = 0;
                acc1 = 0;
            }
        }
    }
}

/// Scalar reference decoder for a full 128-element `BP128` block (`bit_width in 0..=64`).
///
/// Reads exactly `16 * bit_width` bytes from `packed`.
pub fn unpack_block_128_u64_scalar(packed: &[u8], bit_width: u8, out: &mut [u64; BP128_BLOCK]) {
    assert!(bit_width <= 64, "BP128 bit_width {bit_width} > 64");
    let needed = 16 * (bit_width as usize);
    assert!(
        packed.len() >= needed,
        "BP128 unpack input buffer {} < {needed}",
        packed.len()
    );
    if bit_width == 0 {
        out.fill(0);
        return;
    }
    if bit_width == 64 {
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = u64::from_le_bytes(packed[i * 8..i * 8 + 8].try_into().unwrap());
        }
        return;
    }
    macro_rules! dispatch_scalar_unpack {
        ($($bw:literal),* $(,)?) => {
            match bit_width {
                $($bw => unpack_block_128_u64_scalar_bw::<$bw>(packed, out),)*
                _ => {
                    let bw = bit_width as u32;
                    let mask = (1u64 << bw) - 1;
                    let mut cur0 = u64::from_le_bytes(packed[0..8].try_into().unwrap());
                    let mut cur1 = u64::from_le_bytes(packed[8..16].try_into().unwrap());
                    let mut w = 1usize;
                    let mut bit_off = 0u32;
                    for k in 0..64usize {
                        let (v0, v1) = if bit_off + bw <= 64 {
                            let v0 = (cur0 >> bit_off) & mask;
                            let v1 = (cur1 >> bit_off) & mask;
                            bit_off += bw;
                            if bit_off == 64 {
                                bit_off = 0;
                                if w < bw as usize {
                                    let off = w * 16;
                                    cur0 = u64::from_le_bytes(packed[off..off + 8].try_into().unwrap());
                                    cur1 = u64::from_le_bytes(packed[off + 8..off + 16].try_into().unwrap());
                                    w += 1;
                                }
                            }
                            (v0, v1)
                        } else {
                            let lo_bits = 64 - bit_off;
                            let off = w * 16;
                            let nxt0 = u64::from_le_bytes(packed[off..off + 8].try_into().unwrap());
                            let nxt1 = u64::from_le_bytes(packed[off + 8..off + 16].try_into().unwrap());
                            w += 1;
                            let v0 = ((cur0 >> bit_off) | (nxt0 << lo_bits)) & mask;
                            let v1 = ((cur1 >> bit_off) | (nxt1 << lo_bits)) & mask;
                            cur0 = nxt0;
                            cur1 = nxt1;
                            bit_off = bw - lo_bits;
                            (v0, v1)
                        };
                        out[2 * k] = v0;
                        out[2 * k + 1] = v1;
                    }
                }
            }
        };
    }
    dispatch_scalar_unpack!(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 20, 24, 32);
}

// ── 2. ARM64 NEON SIMD Pack / Unpack / FOR-Add / Delta-Prefix-Sum ────────────────────────────────

#[cfg(target_arch = "aarch64")]
mod neon_bp128 {
    use super::BP128_BLOCK;
    use std::arch::aarch64::*;

    /// Exact power-of-two bit-width NEON unpack (`BW` divides `64`: `1, 2, 4, 8, 16, 32`).
    /// Zero boundary crossings, immediate NEON shift `vshrq_n_u64::<BW>`.
    #[target_feature(enable = "neon")]
    #[inline]
    unsafe fn unpack_pow2_neon<const BW: i32>(packed: &[u8], out: &mut [u64; BP128_BLOCK]) {
        let mask_v = vdupq_n_u64((1u64 << BW) - 1);
        let elems_per_word = (64 / BW) as usize;
        let src = packed.as_ptr() as *const u64;
        let dst = out.as_mut_ptr();
        for w in 0..(BW as usize) {
            let mut v = vld1q_u64(src.add(w * 2));
            let base = w * elems_per_word;
            for j in 0..(elems_per_word - 1) {
                vst1q_u64(dst.add((base + j) * 2), vandq_u64(v, mask_v));
                v = vshrq_n_u64::<BW>(v);
            }
            vst1q_u64(dst.add((base + elems_per_word - 1) * 2), vandq_u64(v, mask_v));
        }
    }

    /// Exact power-of-two bit-width NEON pack (`BW` divides `64`: `1, 2, 4, 8, 16, 32`).
    #[target_feature(enable = "neon")]
    #[inline]
    unsafe fn pack_pow2_neon<const BW: i32>(input: &[u64; BP128_BLOCK], out: &mut [u8]) {
        let mask_v = vdupq_n_u64((1u64 << BW) - 1);
        let elems_per_word = (64 / BW) as usize;
        let src = input.as_ptr();
        let dst = out.as_mut_ptr() as *mut u64;
        for w in 0..(BW as usize) {
            let base = w * elems_per_word;
            let mut acc = vandq_u64(vld1q_u64(src.add((base + elems_per_word - 1) * 2)), mask_v);
            for j in (0..(elems_per_word - 1)).rev() {
                let v = vandq_u64(vld1q_u64(src.add((base + j) * 2)), mask_v);
                acc = vorrq_u64(vshlq_n_u64::<BW>(acc), v);
            }
            vst1q_u64(dst.add(w * 2), acc);
        }
    }

    /// General bit-width NEON unpack (`1..=63`) using `uint64x2_t` registers and `vshlq_u64`.
    #[target_feature(enable = "neon")]
    #[inline]
    unsafe fn unpack_general_neon<const BW: u32>(packed: &[u8], out: &mut [u64; BP128_BLOCK]) {
        let mask_v = vdupq_n_u64((1u64 << BW) - 1);
        let src = packed.as_ptr() as *const u64;
        let dst = out.as_mut_ptr();
        let mut cur = vld1q_u64(src);
        let mut w = 1usize;
        let mut bit_off = 0u32;
        for k in 0..64usize {
            let v = if bit_off + BW <= 64 {
                let shifted = if bit_off == 0 {
                    cur
                } else {
                    vshlq_u64(cur, vdupq_n_s64(-(bit_off as i64)))
                };
                let res = vandq_u64(shifted, mask_v);
                bit_off += BW;
                if bit_off == 64 {
                    bit_off = 0;
                    if w < BW as usize {
                        cur = vld1q_u64(src.add(w * 2));
                        w += 1;
                    }
                }
                res
            } else {
                let lo_bits = 64 - bit_off;
                let nxt = vld1q_u64(src.add(w * 2));
                w += 1;
                let lo = vshlq_u64(cur, vdupq_n_s64(-(bit_off as i64)));
                let hi = vshlq_u64(nxt, vdupq_n_s64(lo_bits as i64));
                let res = vandq_u64(vorrq_u64(lo, hi), mask_v);
                cur = nxt;
                bit_off = BW - lo_bits;
                res
            };
            vst1q_u64(dst.add(k * 2), v);
        }
    }

    /// Runtime bit-width NEON unpack for any `bw in 1..=63`.
    #[target_feature(enable = "neon")]
    unsafe fn unpack_dynamic_neon(packed: &[u8], bw: u32, out: &mut [u64; BP128_BLOCK]) {
        let mask_v = vdupq_n_u64((1u64 << bw) - 1);
        let src = packed.as_ptr() as *const u64;
        let dst = out.as_mut_ptr();
        let mut cur = vld1q_u64(src);
        let mut w = 1usize;
        let mut bit_off = 0u32;
        for k in 0..64usize {
            let v = if bit_off + bw <= 64 {
                let shifted = vshlq_u64(cur, vdupq_n_s64(-(bit_off as i64)));
                let res = vandq_u64(shifted, mask_v);
                bit_off += bw;
                if bit_off == 64 {
                    bit_off = 0;
                    if w < bw as usize {
                        cur = vld1q_u64(src.add(w * 2));
                        w += 1;
                    }
                }
                res
            } else {
                let lo_bits = 64 - bit_off;
                let nxt = vld1q_u64(src.add(w * 2));
                w += 1;
                let lo = vshlq_u64(cur, vdupq_n_s64(-(bit_off as i64)));
                let hi = vshlq_u64(nxt, vdupq_n_s64(lo_bits as i64));
                let res = vandq_u64(vorrq_u64(lo, hi), mask_v);
                cur = nxt;
                bit_off = bw - lo_bits;
                res
            };
            vst1q_u64(dst.add(k * 2), v);
        }
    }

    #[target_feature(enable = "neon")]
    unsafe fn pack_dynamic_neon(input: &[u64; BP128_BLOCK], bw: u32, out: &mut [u8]) {
        let mask_v = vdupq_n_u64((1u64 << bw) - 1);
        let src = input.as_ptr();
        let dst = out.as_mut_ptr() as *mut u64;
        let mut acc = vdupq_n_u64(0);
        let mut bits = 0u32;
        let mut w = 0usize;
        for k in 0..64usize {
            let v = vandq_u64(vld1q_u64(src.add(k * 2)), mask_v);
            acc = vorrq_u64(acc, vshlq_u64(v, vdupq_n_s64(bits as i64)));
            bits += bw;
            if bits >= 64 {
                vst1q_u64(dst.add(w * 2), acc);
                w += 1;
                bits -= 64;
                if bits > 0 {
                    let shift = bw - bits;
                    acc = vshlq_u64(v, vdupq_n_s64(-(shift as i64)));
                } else {
                    acc = vdupq_n_u64(0);
                }
            }
        }
    }

    #[target_feature(enable = "neon")]
    pub unsafe fn pack_block_128_u64_neon(
        input: &[u64; BP128_BLOCK],
        bit_width: u8,
        out: &mut [u8],
    ) {
        match bit_width {
            0 => {}
            1 => pack_pow2_neon::<1>(input, out),
            2 => pack_pow2_neon::<2>(input, out),
            4 => pack_pow2_neon::<4>(input, out),
            8 => pack_pow2_neon::<8>(input, out),
            16 => pack_pow2_neon::<16>(input, out),
            32 => pack_pow2_neon::<32>(input, out),
            64 => {
                // Little-endian AArch64: 128 u64s = 1024 bytes direct copy.
                std::ptr::copy_nonoverlapping(input.as_ptr() as *const u8, out.as_mut_ptr(), 1024);
            }
            bw => pack_dynamic_neon(input, bw as u32, out),
        }
    }

    #[target_feature(enable = "neon")]
    pub unsafe fn unpack_block_128_u64_neon(
        packed: &[u8],
        bit_width: u8,
        out: &mut [u64; BP128_BLOCK],
    ) {
        match bit_width {
            0 => out.fill(0),
            1 => unpack_pow2_neon::<1>(packed, out),
            2 => unpack_pow2_neon::<2>(packed, out),
            3 => unpack_general_neon::<3>(packed, out),
            4 => unpack_pow2_neon::<4>(packed, out),
            5 => unpack_general_neon::<5>(packed, out),
            6 => unpack_general_neon::<6>(packed, out),
            7 => unpack_general_neon::<7>(packed, out),
            8 => unpack_pow2_neon::<8>(packed, out),
            9 => unpack_general_neon::<9>(packed, out),
            10 => unpack_general_neon::<10>(packed, out),
            11 => unpack_general_neon::<11>(packed, out),
            12 => unpack_general_neon::<12>(packed, out),
            13 => unpack_general_neon::<13>(packed, out),
            14 => unpack_general_neon::<14>(packed, out),
            15 => unpack_general_neon::<15>(packed, out),
            16 => unpack_pow2_neon::<16>(packed, out),
            17 => unpack_general_neon::<17>(packed, out),
            18 => unpack_general_neon::<18>(packed, out),
            19 => unpack_general_neon::<19>(packed, out),
            20 => unpack_general_neon::<20>(packed, out),
            24 => unpack_general_neon::<24>(packed, out),
            32 => unpack_pow2_neon::<32>(packed, out),
            64 => {
                std::ptr::copy_nonoverlapping(packed.as_ptr(), out.as_mut_ptr() as *mut u8, 1024);
            }
            bw => unpack_dynamic_neon(packed, bw as u32, out),
        }
    }

    /// Vectorized `buf[i] = buf[i].wrapping_add(base)` over a full 128-element block.
    #[target_feature(enable = "neon")]
    pub unsafe fn add_base_128_neon(buf: &mut [u64; BP128_BLOCK], base: u64) {
        let vb = vdupq_n_u64(base);
        let ptr = buf.as_mut_ptr();
        let mut i = 0usize;
        while i < BP128_BLOCK {
            let v0 = vaddq_u64(vld1q_u64(ptr.add(i)), vb);
            let v1 = vaddq_u64(vld1q_u64(ptr.add(i + 2)), vb);
            let v2 = vaddq_u64(vld1q_u64(ptr.add(i + 4)), vb);
            let v3 = vaddq_u64(vld1q_u64(ptr.add(i + 6)), vb);
            vst1q_u64(ptr.add(i), v0);
            vst1q_u64(ptr.add(i + 2), v1);
            vst1q_u64(ptr.add(i + 4), v2);
            vst1q_u64(ptr.add(i + 6), v3);
            i += 8;
        }
    }

    /// Vectorized Delta-FOR reconstruction over a full 128-element block:
    /// given unpacked residuals in `buf[0..128]`, sets `buf[0] = first_val`, adds `delta_base` to
    /// `buf[1..128]`, and computes the in-place wrapping prefix sum using 2-lane NEON scans.
    #[target_feature(enable = "neon")]
    pub unsafe fn delta_for_reconstruct_128_neon(
        buf: &mut [u64; BP128_BLOCK],
        first_val: u64,
        delta_base: u64,
    ) {
        if delta_base != 0 {
            add_base_128_neon(buf, delta_base);
        }
        buf[0] = first_val;
        let zero = vdupq_n_u64(0);
        let mut carry = zero;
        let ptr = buf.as_mut_ptr();
        let mut i = 0usize;
        while i < BP128_BLOCK {
            let v = vld1q_u64(ptr.add(i));
            // [a, b] -> [a, a + b]
            let s = vaddq_u64(v, vextq_u64::<1>(zero, v));
            let r = vaddq_u64(s, carry);
            vst1q_u64(ptr.add(i), r);
            carry = vdupq_laneq_u64::<1>(r);
            i += 2;
        }
    }
}

// ── 3. x86_64 AVX2 SIMD Pack / Unpack / FOR-Add / Delta-Prefix-Sum ───────────────────────────────

#[cfg(target_arch = "x86_64")]
mod avx2_bp128 {
    use super::BP128_BLOCK;
    use std::arch::x86_64::*;

    /// Power-of-two bit-width AVX2 unpack (`BW` divides `64`: `1, 2, 4, 8, 16, 32`).
    /// Processes 2 `[u64; 2]` word pairs (`__m256i` = 4 lanes) per inner step when `BW >= 2`.
    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn unpack_pow2_avx2<const BW: i32>(packed: &[u8], out: &mut [u64; BP128_BLOCK]) {
        let elems_per_word = (64 / BW) as usize;
        let src = packed.as_ptr() as *const u64;
        let dst = out.as_mut_ptr();
        if BW >= 2 {
            let mask256 = _mm256_set1_epi64x(((1u64 << BW) - 1) as i64);
            let mut w = 0usize;
            while w + 2 <= BW as usize {
                let mut v = _mm256_loadu_si256(src.add(w * 2) as *const __m256i);
                let base0 = w * elems_per_word;
                let base1 = (w + 1) * elems_per_word;
                for j in 0..elems_per_word {
                    let masked = _mm256_and_si256(v, mask256);
                    _mm_storeu_si128(
                        dst.add((base0 + j) * 2) as *mut __m128i,
                        _mm256_castsi256_si128(masked),
                    );
                    _mm_storeu_si128(
                        dst.add((base1 + j) * 2) as *mut __m128i,
                        _mm256_extracti128_si256::<1>(masked),
                    );
                    if j + 1 < elems_per_word {
                        v = _mm256_srli_epi64::<BW>(v);
                    }
                }
                w += 2;
            }
        } else {
            let mask128 = _mm_set1_epi64x(1);
            let mut v = _mm_loadu_si128(src as *const __m128i);
            for j in 0..64usize {
                _mm_storeu_si128(dst.add(j * 2) as *mut __m128i, _mm_and_si128(v, mask128));
                v = _mm_srli_epi64::<1>(v);
            }
        }
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn pack_pow2_avx2<const BW: i32>(input: &[u64; BP128_BLOCK], out: &mut [u8]) {
        let mask128 = _mm_set1_epi64x(((1u64 << BW) - 1) as i64);
        let elems_per_word = (64 / BW) as usize;
        let src = input.as_ptr();
        let dst = out.as_mut_ptr() as *mut u64;
        for w in 0..(BW as usize) {
            let base = w * elems_per_word;
            let mut acc = _mm_and_si128(
                _mm_loadu_si128(src.add((base + elems_per_word - 1) * 2) as *const __m128i),
                mask128,
            );
            for j in (0..(elems_per_word - 1)).rev() {
                let v = _mm_and_si128(
                    _mm_loadu_si128(src.add((base + j) * 2) as *const __m128i),
                    mask128,
                );
                acc = _mm_or_si128(_mm_slli_epi64::<BW>(acc), v);
            }
            _mm_storeu_si128(dst.add(w * 2) as *mut __m128i, acc);
        }
    }

    #[target_feature(enable = "avx2")]
    unsafe fn unpack_dynamic_avx2(packed: &[u8], bw: u32, out: &mut [u64; BP128_BLOCK]) {
        let mask_v = _mm_set1_epi64x(((1u64 << bw) - 1) as i64);
        let src = packed.as_ptr() as *const u64;
        let dst = out.as_mut_ptr();
        let mut cur = _mm_loadu_si128(src as *const __m128i);
        let mut w = 1usize;
        let mut bit_off = 0u32;
        for k in 0..64usize {
            let v = if bit_off + bw <= 64 {
                let shifted = _mm_srlv_epi64(cur, _mm_set1_epi64x(bit_off as i64));
                let res = _mm_and_si128(shifted, mask_v);
                bit_off += bw;
                if bit_off == 64 {
                    bit_off = 0;
                    if w < bw as usize {
                        cur = _mm_loadu_si128(src.add(w * 2) as *const __m128i);
                        w += 1;
                    }
                }
                res
            } else {
                let lo_bits = 64 - bit_off;
                let nxt = _mm_loadu_si128(src.add(w * 2) as *const __m128i);
                w += 1;
                let lo = _mm_srlv_epi64(cur, _mm_set1_epi64x(bit_off as i64));
                let hi = _mm_sllv_epi64(nxt, _mm_set1_epi64x(lo_bits as i64));
                let res = _mm_and_si128(_mm_or_si128(lo, hi), mask_v);
                cur = nxt;
                bit_off = bw - lo_bits;
                res
            };
            _mm_storeu_si128(dst.add(k * 2) as *mut __m128i, v);
        }
    }

    #[target_feature(enable = "avx2")]
    unsafe fn pack_dynamic_avx2(input: &[u64; BP128_BLOCK], bw: u32, out: &mut [u8]) {
        let mask_v = _mm_set1_epi64x(((1u64 << bw) - 1) as i64);
        let src = input.as_ptr();
        let dst = out.as_mut_ptr() as *mut u64;
        let mut acc = _mm_setzero_si128();
        let mut bits = 0u32;
        let mut w = 0usize;
        for k in 0..64usize {
            let v = _mm_and_si128(_mm_loadu_si128(src.add(k * 2) as *const __m128i), mask_v);
            acc = _mm_or_si128(acc, _mm_sllv_epi64(v, _mm_set1_epi64x(bits as i64)));
            bits += bw;
            if bits >= 64 {
                _mm_storeu_si128(dst.add(w * 2) as *mut __m128i, acc);
                w += 1;
                bits -= 64;
                if bits > 0 {
                    let shift = bw - bits;
                    acc = _mm_srlv_epi64(v, _mm_set1_epi64x(shift as i64));
                } else {
                    acc = _mm_setzero_si128();
                }
            }
        }
    }

    #[target_feature(enable = "avx2")]
    pub unsafe fn pack_block_128_u64_avx2(
        input: &[u64; BP128_BLOCK],
        bit_width: u8,
        out: &mut [u8],
    ) {
        match bit_width {
            0 => {}
            1 => pack_pow2_avx2::<1>(input, out),
            2 => pack_pow2_avx2::<2>(input, out),
            4 => pack_pow2_avx2::<4>(input, out),
            8 => pack_pow2_avx2::<8>(input, out),
            16 => pack_pow2_avx2::<16>(input, out),
            32 => pack_pow2_avx2::<32>(input, out),
            64 => {
                std::ptr::copy_nonoverlapping(input.as_ptr() as *const u8, out.as_mut_ptr(), 1024);
            }
            bw => pack_dynamic_avx2(input, bw as u32, out),
        }
    }

    #[target_feature(enable = "avx2")]
    pub unsafe fn unpack_block_128_u64_avx2(
        packed: &[u8],
        bit_width: u8,
        out: &mut [u64; BP128_BLOCK],
    ) {
        match bit_width {
            0 => out.fill(0),
            1 => unpack_pow2_avx2::<1>(packed, out),
            2 => unpack_pow2_avx2::<2>(packed, out),
            4 => unpack_pow2_avx2::<4>(packed, out),
            8 => unpack_pow2_avx2::<8>(packed, out),
            16 => unpack_pow2_avx2::<16>(packed, out),
            32 => unpack_pow2_avx2::<32>(packed, out),
            64 => {
                std::ptr::copy_nonoverlapping(packed.as_ptr(), out.as_mut_ptr() as *mut u8, 1024);
            }
            bw => unpack_dynamic_avx2(packed, bw as u32, out),
        }
    }

    #[target_feature(enable = "avx2")]
    pub unsafe fn add_base_128_avx2(buf: &mut [u64; BP128_BLOCK], base: u64) {
        let vb = _mm256_set1_epi64x(base as i64);
        let ptr = buf.as_mut_ptr();
        let mut i = 0usize;
        while i < BP128_BLOCK {
            let v0 = _mm256_add_epi64(_mm256_loadu_si256(ptr.add(i) as *const __m256i), vb);
            let v1 = _mm256_add_epi64(_mm256_loadu_si256(ptr.add(i + 4) as *const __m256i), vb);
            _mm256_storeu_si256(ptr.add(i) as *mut __m256i, v0);
            _mm256_storeu_si256(ptr.add(i + 4) as *mut __m256i, v1);
            i += 8;
        }
    }

    #[target_feature(enable = "avx2")]
    pub unsafe fn delta_for_reconstruct_128_avx2(
        buf: &mut [u64; BP128_BLOCK],
        first_val: u64,
        delta_base: u64,
    ) {
        if delta_base != 0 {
            add_base_128_avx2(buf, delta_base);
        }
        buf[0] = first_val;
        let zero = _mm256_setzero_si256();
        let mut carry = zero;
        let ptr = buf.as_mut_ptr();
        let mut i = 0usize;
        while i < BP128_BLOCK {
            let v = _mm256_loadu_si256(ptr.add(i) as *const __m256i);
            // Step 1: [a, b, c, d] + [0, a, 0, c] = [a, a+b, c, c+d]
            let s1 = _mm256_add_epi64(v, _mm256_slli_si256::<8>(v));
            // Step 2: broadcast lane 1 (a+b) into lanes 2 and 3 via permute
            let lo_pair = _mm256_permute2x128_si256::<0x08>(s1, zero); // [0, 0, a, a+b]
            let broadcast_ab = _mm256_permute4x64_epi64::<0xFF>(_mm256_permute2x128_si256::<0x00>(s1, s1));
            let hi_add = _mm256_blend_epi32::<0xF0>(zero, _mm256_unpackhi_epi64(lo_pair, lo_pair));
            let _ = broadcast_ab;
            let s2 = _mm256_add_epi64(s1, hi_add);
            let r = _mm256_add_epi64(s2, carry);
            _mm256_storeu_si256(ptr.add(i) as *mut __m256i, r);
            carry = _mm256_permute4x64_epi64::<0xFF>(r);
            i += 4;
        }
    }
}

// ── 4. Runtime-Dispatched Public Block Pack / Unpack Primitives ──────────────────────────────────

/// Runtime-dispatched SIMD `BP128` 128-element `u64` bit-packer (`bit_width in 0..=64`).
///
/// Writes exactly `16 * bit_width` bytes into `out` (`0` bytes when `bit_width == 0`).
#[inline]
pub fn pack_block_128_u64(input: &[u64; BP128_BLOCK], bit_width: u8, out: &mut [u8]) {
    assert!(bit_width <= 64, "BP128 bit_width {bit_width} > 64");
    let needed = 16 * (bit_width as usize);
    assert!(
        out.len() >= needed,
        "BP128 pack output buffer {} < {needed}",
        out.len()
    );
    if bit_width == 0 {
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 checked at runtime; `out.len() >= 16 * bit_width`.
            unsafe {
                avx2_bp128::pack_block_128_u64_avx2(input, bit_width, out);
            }
            return;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on AArch64; `out.len() >= 16 * bit_width`.
        unsafe {
            neon_bp128::pack_block_128_u64_neon(input, bit_width, out);
        }
        return;
    }
    #[allow(unreachable_code)]
    {
        macro_rules! dispatch_scalar_pack {
            ($($bw:literal),* $(,)?) => {
                match bit_width {
                    $($bw => pack_block_128_u64_scalar_bw::<$bw>(input, out),)*
                    _ => pack_block_128_u64_scalar(input, bit_width, out),
                }
            };
        }
        dispatch_scalar_pack!(1, 2, 4, 8, 12, 16, 24, 32);
    }
}

/// Runtime-dispatched SIMD `BP128` 128-element `u64` bit-unpacker (`bit_width in 0..=64`).
///
/// Reads exactly `16 * bit_width` bytes from `packed` and populates all 128 elements of `out`.
#[inline]
pub fn unpack_block_128_u64(packed: &[u8], bit_width: u8, out: &mut [u64; BP128_BLOCK]) {
    assert!(bit_width <= 64, "BP128 bit_width {bit_width} > 64");
    let needed = 16 * (bit_width as usize);
    assert!(
        packed.len() >= needed,
        "BP128 unpack input buffer {} < {needed}",
        packed.len()
    );
    if bit_width == 0 {
        out.fill(0);
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 checked at runtime; `packed.len() >= 16 * bit_width`.
            unsafe {
                avx2_bp128::unpack_block_128_u64_avx2(packed, bit_width, out);
            }
            return;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on AArch64; `packed.len() >= 16 * bit_width`.
        unsafe {
            neon_bp128::unpack_block_128_u64_neon(packed, bit_width, out);
        }
        return;
    }
    #[allow(unreachable_code)]
    unpack_block_128_u64_scalar(packed, bit_width, out);
}

#[inline]
fn add_base_128_hw(buf: &mut [u64; BP128_BLOCK], base: u64) {
    if base == 0 {
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 checked at runtime.
            unsafe {
                avx2_bp128::add_base_128_avx2(buf, base);
            }
            return;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on AArch64.
        unsafe {
            neon_bp128::add_base_128_neon(buf, base);
        }
        return;
    }
    #[allow(unreachable_code)]
    for x in buf.iter_mut() {
        *x = x.wrapping_add(base);
    }
}

#[inline]
fn delta_for_reconstruct_128_hw(buf: &mut [u64; BP128_BLOCK], first_val: u64, delta_base: u64) {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 checked at runtime.
            unsafe {
                avx2_bp128::delta_for_reconstruct_128_avx2(buf, first_val, delta_base);
            }
            return;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on AArch64.
        unsafe {
            neon_bp128::delta_for_reconstruct_128_neon(buf, first_val, delta_base);
        }
        return;
    }
    #[allow(unreachable_code)]
    {
        let mut acc = first_val;
        buf[0] = acc;
        for slot in buf.iter_mut().skip(1) {
            acc = acc.wrapping_add(delta_base.wrapping_add(*slot));
            *slot = acc;
        }
    }
}

/// Compact tail bit-packer for partial final blocks (`blen < 128`).
fn pack_tail_u64(vals: &[u64], bit_width: u8, out: &mut Vec<u8>) {
    if bit_width == 0 || vals.is_empty() {
        return;
    }
    if bit_width == 64 {
        for &v in vals {
            out.extend_from_slice(&v.to_le_bytes());
        }
        return;
    }
    let bw = bit_width as u32;
    let mask = (1u64 << bw) - 1;
    let total_bytes = (vals.len() * (bit_width as usize)).div_ceil(8);
    let start = out.len();
    out.resize(start + total_bytes, 0);
    let dst = &mut out[start..];
    let mut bit_pos = 0usize;
    for &raw_v in vals {
        let mut v = raw_v & mask;
        let mut rem = bw as usize;
        while rem > 0 {
            let byte_i = bit_pos >> 3;
            let bit_in_byte = bit_pos & 7;
            let take = (8 - bit_in_byte).min(rem);
            let piece_mask = if take == 8 { 0xFFu64 } else { (1u64 << take) - 1 };
            dst[byte_i] |= ((v & piece_mask) as u8) << bit_in_byte;
            v >>= take;
            bit_pos += take;
            rem -= take;
        }
    }
}

/// Compact tail bit-unpacker for partial final blocks (`blen < 128`).
fn unpack_tail_u64(packed: &[u8], bit_width: u8, blen: usize, out: &mut [u64]) -> Result<()> {
    if blen == 0 {
        return Ok(());
    }
    if bit_width == 0 {
        out[..blen].fill(0);
        return Ok(());
    }
    if bit_width > 64 {
        return Err(DbError::Codec(format!("invalid BP128 tail bit_width {bit_width}")));
    }
    let needed = (blen * (bit_width as usize)).div_ceil(8);
    if packed.len() < needed {
        return Err(DbError::Codec("truncated BP128 tail payload".into()));
    }
    if bit_width == 64 {
        for i in 0..blen {
            out[i] = u64::from_le_bytes(packed[i * 8..i * 8 + 8].try_into().unwrap());
        }
        return Ok(());
    }
    let bw = bit_width as usize;
    let mut bit_pos = 0usize;
    for slot in out.iter_mut().take(blen) {
        let mut val = 0u64;
        let mut filled = 0usize;
        let mut rem = bw;
        while rem > 0 {
            let byte_i = bit_pos >> 3;
            let bit_in_byte = bit_pos & 7;
            let take = (8 - bit_in_byte).min(rem);
            let piece_mask = if take == 8 { 0xFFu8 } else { (1u8 << take) - 1 };
            let piece = ((packed[byte_i] >> bit_in_byte) & piece_mask) as u64;
            val |= piece << filled;
            bit_pos += take;
            filled += take;
            rem -= take;
        }
        *slot = val;
    }
    Ok(())
}

// ── 5. Stream Encoders & Decoders (FOR-BP128 & Delta-BP128, u64 & i64) ───────────────────────────

fn write_stream_header(out: &mut Vec<u8>, flags: u8, len: usize, num_blocks: usize) {
    out.extend_from_slice(BP128_MAGIC);
    out.push(BP128_VERSION);
    out.push(flags);
    out.extend_from_slice(&(len as u32).to_le_bytes());
    out.extend_from_slice(&(num_blocks as u32).to_le_bytes());
}

fn finalize_stream_crc(out: &mut Vec<u8>) {
    let csum = crc32c(out);
    out.extend_from_slice(&csum.to_le_bytes());
}

/// Encode an unsigned `u64` slice using per-block Frame-of-Reference `BP128` (`FOR-BP128`).
pub fn encode_bp128_u64(values: &[u64]) -> Vec<u8> {
    let n = values.len();
    let num_blocks = n.div_ceil(BP128_BLOCK);
    let mut out = Vec::with_capacity(HEADER_LEN + FOOTER_LEN + n.min(65_536) * 2 + num_blocks * 16);
    write_stream_header(&mut out, 0, n, num_blocks);

    let mut offsets = [0u64; BP128_BLOCK];
    for chunk in values.chunks(BP128_BLOCK) {
        let blen = chunk.len();
        let mut mn = chunk[0];
        let mut mx = chunk[0];
        for &v in &chunk[1..] {
            if v < mn {
                mn = v;
            }
            if v > mx {
                mx = v;
            }
        }
        let span = mx - mn;
        let bw = bit_width_u64(span);
        varint::encode_u64(mn, &mut out);
        varint::encode_u64(span, &mut out);
        out.push(bw);
        if bw > 0 {
            for (i, &v) in chunk.iter().enumerate() {
                offsets[i] = v - mn;
            }
            if blen == BP128_BLOCK {
                let pbytes = 16 * (bw as usize);
                let start = out.len();
                out.resize(start + pbytes, 0);
                pack_block_128_u64(&offsets, bw, &mut out[start..]);
            } else {
                pack_tail_u64(&offsets[..blen], bw, &mut out);
            }
        }
    }

    finalize_stream_crc(&mut out);
    out
}

/// Encode a signed `i64` slice using per-block Frame-of-Reference `BP128` (`FOR-BP128` signed).
///
/// Uses order-preserving two's complement unsigned offset `(v as u64).wrapping_sub(min as u64)`,
/// supporting the full `[i64::MIN, i64::MAX]` range without overflow and without wasting 1 ZigZag bit.
pub fn encode_bp128_i64(values: &[i64]) -> Vec<u8> {
    let n = values.len();
    let num_blocks = n.div_ceil(BP128_BLOCK);
    let mut out = Vec::with_capacity(HEADER_LEN + FOOTER_LEN + n.min(65_536) * 2 + num_blocks * 16);
    write_stream_header(&mut out, BP128_FLAG_SIGNED, n, num_blocks);

    let mut offsets = [0u64; BP128_BLOCK];
    for chunk in values.chunks(BP128_BLOCK) {
        let blen = chunk.len();
        let mut mn = chunk[0];
        let mut mx = chunk[0];
        for &v in &chunk[1..] {
            if v < mn {
                mn = v;
            }
            if v > mx {
                mx = v;
            }
        }
        let span = (mx as u64).wrapping_sub(mn as u64);
        let bw = bit_width_u64(span);
        varint::encode_u64(zigzag_encode(mn), &mut out);
        varint::encode_u64(span, &mut out);
        out.push(bw);
        if bw > 0 {
            let mn_u = mn as u64;
            for (i, &v) in chunk.iter().enumerate() {
                offsets[i] = (v as u64).wrapping_sub(mn_u);
            }
            if blen == BP128_BLOCK {
                let pbytes = 16 * (bw as usize);
                let start = out.len();
                out.resize(start + pbytes, 0);
                pack_block_128_u64(&offsets, bw, &mut out[start..]);
            } else {
                pack_tail_u64(&offsets[..blen], bw, &mut out);
            }
        }
    }

    finalize_stream_crc(&mut out);
    out
}

/// Encode an unsigned `u64` slice using `Delta-BP128` (Frame-of-Reference over adjacent deltas).
///
/// Regular timestamps/monotonic IDs with stride `S ± jitter` compress to `ceil(log2(2*jitter))`
/// bits/row (constant stride = `0` bytes/block!) while preserving exact per-block `(min, max)`
/// zone-maps for O(1) compressed block skipping.
pub fn encode_delta_bp128_u64(values: &[u64]) -> Vec<u8> {
    let n = values.len();
    let num_blocks = n.div_ceil(BP128_BLOCK);
    let mut out = Vec::with_capacity(HEADER_LEN + FOOTER_LEN + n.min(65_536) + num_blocks * 20);
    write_stream_header(&mut out, BP128_FLAG_DELTA, n, num_blocks);

    let mut deltas_i64 = [0i64; BP128_BLOCK];
    let mut residuals = [0u64; BP128_BLOCK];
    let mut prev_first_val = 0u64;

    for (b_idx, chunk) in values.chunks(BP128_BLOCK).enumerate() {
        let blen = chunk.len();
        let first_val = chunk[0];
        let mut mn = first_val;
        let mut mx = first_val;
        let mut mono_non_dec = true;

        let mut d_min = i64::MAX;
        let mut d_max = i64::MIN;
        for i in 1..blen {
            let prev = chunk[i - 1];
            let curr = chunk[i];
            if curr < prev {
                mono_non_dec = false;
            }
            if curr < mn {
                mn = curr;
            }
            if curr > mx {
                mx = curr;
            }
            let d = curr.wrapping_sub(prev) as i64;
            deltas_i64[i] = d;
            if d < d_min {
                d_min = d;
            }
            if d > d_max {
                d_max = d;
            }
        }

        let (delta_base, bw) = if blen == 1 {
            (0i64, 0u8)
        } else {
            let d_span = (d_max as u64).wrapping_sub(d_min as u64);
            (d_min, bit_width_u64(d_span))
        };

        if b_idx == 0 {
            varint::encode_u64(first_val, &mut out);
        } else {
            let gap = first_val.wrapping_sub(prev_first_val) as i64;
            varint::encode_u64(zigzag_encode(gap), &mut out);
        }
        prev_first_val = first_val;
        varint::encode_u64(zigzag_encode(delta_base), &mut out);
        let bw_byte = bw | if mono_non_dec { DELTA_MONO_BIT } else { 0 };
        out.push(bw_byte);
        if mono_non_dec {
            varint::encode_u64(mx - first_val, &mut out);
        } else {
            varint::encode_u64(mn, &mut out);
            varint::encode_u64(mx - mn, &mut out);
        }

        if bw > 0 {
            residuals[0] = 0;
            let db_u = delta_base as u64;
            for i in 1..blen {
                residuals[i] = (deltas_i64[i] as u64).wrapping_sub(db_u);
            }
            if blen == BP128_BLOCK {
                let pbytes = 16 * (bw as usize);
                let start = out.len();
                out.resize(start + pbytes, 0);
                pack_block_128_u64(&residuals, bw, &mut out[start..]);
            } else {
                pack_tail_u64(&residuals[..blen], bw, &mut out);
            }
        }
    }

    finalize_stream_crc(&mut out);
    out
}

/// Encode a signed `i64` slice using `Delta-BP128` (Frame-of-Reference over adjacent signed deltas)
/// with exact signed `(min, max)` per-block zone-maps.
pub fn encode_delta_bp128_i64(values: &[i64]) -> Vec<u8> {
    let n = values.len();
    let num_blocks = n.div_ceil(BP128_BLOCK);
    let mut out = Vec::with_capacity(HEADER_LEN + FOOTER_LEN + n.min(65_536) + num_blocks * 20);
    write_stream_header(&mut out, BP128_FLAG_DELTA | BP128_FLAG_SIGNED, n, num_blocks);

    let mut deltas_i64 = [0i64; BP128_BLOCK];
    let mut residuals = [0u64; BP128_BLOCK];
    let mut prev_first_val = 0i64;

    for (b_idx, chunk) in values.chunks(BP128_BLOCK).enumerate() {
        let blen = chunk.len();
        let first_val = chunk[0];
        let mut mn = first_val;
        let mut mx = first_val;
        let mut mono_non_dec = true;

        let mut d_min = i64::MAX;
        let mut d_max = i64::MIN;
        for i in 1..blen {
            let prev = chunk[i - 1];
            let curr = chunk[i];
            if curr < prev {
                mono_non_dec = false;
            }
            if curr < mn {
                mn = curr;
            }
            if curr > mx {
                mx = curr;
            }
            let d = curr.wrapping_sub(prev);
            deltas_i64[i] = d;
            if d < d_min {
                d_min = d;
            }
            if d > d_max {
                d_max = d;
            }
        }

        let (delta_base, bw) = if blen == 1 {
            (0i64, 0u8)
        } else {
            let d_span = (d_max as u64).wrapping_sub(d_min as u64);
            (d_min, bit_width_u64(d_span))
        };

        if b_idx == 0 {
            varint::encode_u64(zigzag_encode(first_val), &mut out);
        } else {
            let gap = first_val.wrapping_sub(prev_first_val);
            varint::encode_u64(zigzag_encode(gap), &mut out);
        }
        prev_first_val = first_val;
        varint::encode_u64(zigzag_encode(delta_base), &mut out);
        let bw_byte = bw | if mono_non_dec { DELTA_MONO_BIT } else { 0 };
        out.push(bw_byte);
        if mono_non_dec {
            varint::encode_u64((mx as u64).wrapping_sub(first_val as u64), &mut out);
        } else {
            varint::encode_u64(zigzag_encode(mn), &mut out);
            varint::encode_u64((mx as u64).wrapping_sub(mn as u64), &mut out);
        }

        if bw > 0 {
            residuals[0] = 0;
            let db_u = delta_base as u64;
            for i in 1..blen {
                residuals[i] = (deltas_i64[i] as u64).wrapping_sub(db_u);
            }
            if blen == BP128_BLOCK {
                let pbytes = 16 * (bw as usize);
                let start = out.len();
                out.resize(start + pbytes, 0);
                pack_block_128_u64(&residuals, bw, &mut out[start..]);
            } else {
                pack_tail_u64(&residuals[..blen], bw, &mut out);
            }
        }
    }

    finalize_stream_crc(&mut out);
    out
}

/// Decode any `FOR-BP128` or `Delta-BP128` stream into a dense `Vec<u64>`.
pub fn decode_bp128_u64(encoded: &[u8]) -> Result<Vec<u64>> {
    let col = Bp128Col::from_bytes(encoded)?;
    Ok(col.to_dense_u64())
}

/// Decode any `FOR-BP128` or `Delta-BP128` stream into a dense `Vec<i64>`.
pub fn decode_bp128_i64(encoded: &[u8]) -> Result<Vec<i64>> {
    let col = Bp128Col::from_bytes(encoded)?;
    Ok(col.to_dense_i64())
}

/// Decode a `Delta-BP128` stream into a dense `Vec<u64>` (verifies `BP128_FLAG_DELTA` is set).
pub fn decode_delta_bp128_u64(encoded: &[u8]) -> Result<Vec<u64>> {
    let col = Bp128Col::from_bytes(encoded)?;
    if !col.is_delta() {
        return Err(DbError::Codec("expected Delta-BP128 stream flag".into()));
    }
    Ok(col.to_dense_u64())
}

/// Decode a signed `Delta-BP128` stream into a dense `Vec<i64>`.
pub fn decode_delta_bp128_i64(encoded: &[u8]) -> Result<Vec<i64>> {
    let col = Bp128Col::from_bytes(encoded)?;
    if !col.is_delta() {
        return Err(DbError::Codec("expected Delta-BP128 stream flag".into()));
    }
    Ok(col.to_dense_i64())
}

// ── 6. Compressed-Domain `Bp128Col` with Zone-Map Skipping & Zero-Alloc Query Execution ──────────

/// Per-block directory entry inside [`Bp128Col`] (enables O(1) zone-map pruning & random access).
#[derive(Debug, Clone, Copy)]
pub struct Bp128BlockMeta {
    /// Block starting value (FOR `min_val` or Delta `first_val`, stored as raw 64-bit pattern).
    pub base_val: u64,
    /// Delta-FOR base stride (0 for non-delta FOR blocks).
    pub delta_base: u64,
    /// Exact block minimum value (unsigned `u64` if `!is_signed`, `i64 as u64` if `is_signed`).
    pub min_val: u64,
    /// Exact block maximum value (unsigned `u64` if `!is_signed`, `i64 as u64` if `is_signed`).
    pub max_val: u64,
    /// Bit width `0..=64` (`0` = constant FOR block or constant-stride Delta block, 0 payload bytes).
    pub bit_width: u8,
    /// Number of valid elements in this block (`1..=128`).
    pub block_len: u8,
    /// Byte offset into `Bp128Col::payload` where this block's packed data begins.
    pub payload_off: u32,
    /// Byte length of this block's packed data.
    pub payload_len: u32,
}

/// Parsed compressed-domain `BP128` / `Delta-BP128` integer column kept bit-packed in RAM.
///
/// Supports direct zone-map-skipping filter evaluation (`eval_cmp_mask`, `eval_between_mask`)
/// and direct masked aggregation (`agg_masked`) without allocating a dense `Vec<u64>`.
#[derive(Debug, Clone)]
pub struct Bp128Col {
    len: usize,
    flags: u8,
    blocks: Vec<Bp128BlockMeta>,
    payload: Vec<u8>,
}

impl Bp128Col {
    /// Parse and validate a `BP128` / `Delta-BP128` binary stream (verifying magic, version,
    /// flags, CRC32C checksum, and every block's byte bounds) WITHOUT unpacking any block payload!
    pub fn from_bytes(encoded: &[u8]) -> Result<Self> {
        if encoded.len() < HEADER_LEN + FOOTER_LEN {
            return Err(DbError::Codec("BP128 stream shorter than header+footer".into()));
        }
        if &encoded[0..4] != BP128_MAGIC {
            return Err(DbError::Codec("invalid BP128 magic".into()));
        }
        let version = encoded[4];
        if version != BP128_VERSION {
            return Err(DbError::Codec(format!(
                "unsupported BP128 version {version}"
            )));
        }
        let flags = encoded[5];
        if (flags & !(BP128_FLAG_DELTA | BP128_FLAG_SIGNED)) != 0 {
            return Err(DbError::Codec(format!("unknown BP128 flags {flags:#x}")));
        }

        let body_end = encoded.len() - FOOTER_LEN;
        let expected_crc = u32::from_le_bytes(encoded[body_end..].try_into().unwrap());
        let actual_crc = crc32c(&encoded[..body_end]);
        if actual_crc != expected_crc {
            return Err(DbError::Codec(format!(
                "BP128 CRC32C mismatch (expected {expected_crc:#x}, got {actual_crc:#x})"
            )));
        }

        let len = u32::from_le_bytes(encoded[6..10].try_into().unwrap()) as usize;
        if len > MAX_BP128_ROWS {
            return Err(DbError::Codec(format!(
                "BP128 declared row count {len} exceeds safety cap {MAX_BP128_ROWS}"
            )));
        }
        let num_blocks = u32::from_le_bytes(encoded[10..14].try_into().unwrap()) as usize;
        let expected_blocks = len.div_ceil(BP128_BLOCK);
        if num_blocks != expected_blocks {
            return Err(DbError::Codec(format!(
                "BP128 num_blocks {num_blocks} != expected {expected_blocks} for len={len}"
            )));
        }

        let is_delta = (flags & BP128_FLAG_DELTA) != 0;
        let is_signed = (flags & BP128_FLAG_SIGNED) != 0;
        let body = &encoded[..body_end];
        let mut pos = HEADER_LEN;
        let mut blocks = Vec::with_capacity(num_blocks.min(65_536));
        let mut prev_delta_first = 0u64;

        for b in 0..num_blocks {
            let remaining = len - b * BP128_BLOCK;
            let blen = remaining.min(BP128_BLOCK);

            let (base_val, delta_base, min_val, max_val, bit_width) = if !is_delta {
                let base_val = if is_signed {
                    zigzag_decode(varint::decode_u64(body, &mut pos)?) as u64
                } else {
                    varint::decode_u64(body, &mut pos)?
                };
                let span = varint::decode_u64(body, &mut pos)?;
                if pos >= body.len() {
                    return Err(DbError::Codec("truncated BP128 block bit_width".into()));
                }
                let bw = body[pos];
                pos += 1;
                if bw > 64 {
                    return Err(DbError::Codec(format!("invalid BP128 bit_width {bw}")));
                }
                if span > mask_for_bw(bw) {
                    return Err(DbError::Codec(
                        "BP128 block span exceeds bit_width capacity".into(),
                    ));
                }
                let max_val = if is_signed {
                    let mn_i = base_val as i64;
                    let mx_i = base_val.wrapping_add(span) as i64;
                    if mx_i < mn_i {
                        return Err(DbError::Codec("BP128 signed block span overflow".into()));
                    }
                    mx_i as u64
                } else {
                    base_val
                        .checked_add(span)
                        .ok_or_else(|| DbError::Codec("BP128 unsigned block span overflow".into()))?
                };
                (base_val, 0u64, base_val, max_val, bw)
            } else {
                let first_val = if b == 0 {
                    if is_signed {
                        zigzag_decode(varint::decode_u64(body, &mut pos)?) as u64
                    } else {
                        varint::decode_u64(body, &mut pos)?
                    }
                } else {
                    let gap = zigzag_decode(varint::decode_u64(body, &mut pos)?) as u64;
                    prev_delta_first.wrapping_add(gap)
                };
                prev_delta_first = first_val;
                let delta_base = zigzag_decode(varint::decode_u64(body, &mut pos)?) as u64;
                if pos >= body.len() {
                    return Err(DbError::Codec("truncated Delta-BP128 block bit_width".into()));
                }
                let bw_byte = body[pos];
                pos += 1;
                let mono = (bw_byte & DELTA_MONO_BIT) != 0;
                let bw = bw_byte & !DELTA_MONO_BIT;
                if bw > 64 {
                    return Err(DbError::Codec(format!("invalid Delta-BP128 bit_width {bw}")));
                }
                let (min_val, max_val) = if mono {
                    let span = varint::decode_u64(body, &mut pos)?;
                    let mx = if is_signed {
                        let mn_i = first_val as i64;
                        let mx_i = first_val.wrapping_add(span) as i64;
                        if mx_i < mn_i {
                            return Err(DbError::Codec(
                                "Delta-BP128 signed monotone span overflow".into(),
                            ));
                        }
                        mx_i as u64
                    } else {
                        first_val.checked_add(span).ok_or_else(|| {
                            DbError::Codec("Delta-BP128 unsigned monotone span overflow".into())
                        })?
                    };
                    (first_val, mx)
                } else {
                    let mn = if is_signed {
                        zigzag_decode(varint::decode_u64(body, &mut pos)?) as u64
                    } else {
                        varint::decode_u64(body, &mut pos)?
                    };
                    let span = varint::decode_u64(body, &mut pos)?;
                    let mx = if is_signed {
                        let mn_i = mn as i64;
                        let mx_i = mn.wrapping_add(span) as i64;
                        if mx_i < mn_i {
                            return Err(DbError::Codec("Delta-BP128 signed span overflow".into()));
                        }
                        mx_i as u64
                    } else {
                        mn.checked_add(span).ok_or_else(|| {
                            DbError::Codec("Delta-BP128 unsigned span overflow".into())
                        })?
                    };
                    (mn, mx)
                };
                (first_val, delta_base, min_val, max_val, bw)
            };

            let pbytes = bp128_payload_bytes(blen, bit_width);
            let pend = pos
                .checked_add(pbytes)
                .filter(|&e| e <= body.len())
                .ok_or_else(|| DbError::Codec("truncated BP128 block payload".into()))?;
            let payload_off = u32::try_from(pos)
                .map_err(|_| DbError::Codec("BP128 payload offset exceeds u32::MAX".into()))?;
            let payload_len = u32::try_from(pbytes)
                .map_err(|_| DbError::Codec("BP128 payload length exceeds u32::MAX".into()))?;
            pos = pend;

            blocks.push(Bp128BlockMeta {
                base_val,
                delta_base,
                min_val,
                max_val,
                bit_width,
                block_len: blen as u8,
                payload_off,
                payload_len,
            });
        }

        if pos != body.len() {
            return Err(DbError::Codec("BP128 stream has trailing bytes".into()));
        }

        Ok(Self {
            len,
            flags,
            blocks,
            payload: body.to_vec(),
        })
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn is_delta(&self) -> bool {
        (self.flags & BP128_FLAG_DELTA) != 0
    }

    #[inline]
    pub fn is_signed(&self) -> bool {
        (self.flags & BP128_FLAG_SIGNED) != 0
    }

    #[inline]
    pub fn num_blocks(&self) -> usize {
        self.blocks.len()
    }

    #[inline]
    pub fn blocks(&self) -> &[Bp128BlockMeta] {
        &self.blocks
    }

    #[inline]
    pub fn approx_heap_bytes(&self) -> usize {
        self.payload.len()
            + self.blocks.len() * std::mem::size_of::<Bp128BlockMeta>()
            + 64
    }

    /// Unpack a single block `block_idx` directly into caller-provided L1 stack buffer `dst`.
    /// Returns the number of valid elements (`1..=128`).
    #[inline]
    pub fn unpack_block(&self, block_idx: usize, dst: &mut [u64; BP128_BLOCK]) -> usize {
        let meta = &self.blocks[block_idx];
        let blen = meta.block_len as usize;
        let off = meta.payload_off as usize;
        let plen = meta.payload_len as usize;
        let slice = &self.payload[off..off + plen];

        if !self.is_delta() {
            if meta.bit_width == 0 {
                dst[..blen].fill(meta.base_val);
                return blen;
            }
            if blen == BP128_BLOCK {
                unpack_block_128_u64(slice, meta.bit_width, dst);
                add_base_128_hw(dst, meta.base_val);
            } else {
                let _ = unpack_tail_u64(slice, meta.bit_width, blen, dst);
                for slot in dst.iter_mut().take(blen) {
                    *slot = slot.wrapping_add(meta.base_val);
                }
            }
        } else if meta.bit_width == 0 {
            let mut acc = meta.base_val;
            let step = meta.delta_base;
            if step == 0 {
                dst[..blen].fill(acc);
            } else {
                dst[0] = acc;
                for slot in dst.iter_mut().take(blen).skip(1) {
                    acc = acc.wrapping_add(step);
                    *slot = acc;
                }
            }
        } else if blen == BP128_BLOCK {
            unpack_block_128_u64(slice, meta.bit_width, dst);
            delta_for_reconstruct_128_hw(dst, meta.base_val, meta.delta_base);
        } else {
            let _ = unpack_tail_u64(slice, meta.bit_width, blen, dst);
            let mut acc = meta.base_val;
            dst[0] = acc;
            for slot in dst.iter_mut().take(blen).skip(1) {
                acc = acc.wrapping_add(meta.delta_base.wrapping_add(*slot));
                *slot = acc;
            }
        }
        blen
    }

    /// Random access to a single `u64` element (unpacks at most 1 block of 128 elements!).
    #[inline]
    pub fn get_u64(&self, idx: usize) -> Option<u64> {
        if idx >= self.len {
            return None;
        }
        let b = idx / BP128_BLOCK;
        let local = idx % BP128_BLOCK;
        let meta = &self.blocks[b];
        if meta.bit_width == 0 {
            if !self.is_delta() {
                return Some(meta.base_val);
            }
            return Some(
                meta.base_val
                    .wrapping_add(meta.delta_base.wrapping_mul(local as u64)),
            );
        }
        let mut buf = [0u64; BP128_BLOCK];
        self.unpack_block(b, &mut buf);
        Some(buf[local])
    }

    /// Random access to a single `i64` element.
    #[inline]
    pub fn get_i64(&self, idx: usize) -> Option<i64> {
        self.get_u64(idx).map(|v| v as i64)
    }

    /// Materialize the full column as `Vec<u64>` using SIMD block unpacking.
    pub fn to_dense_u64(&self) -> Vec<u64> {
        if self.len == 0 {
            return Vec::new();
        }
        let mut out = vec![0u64; self.len];
        let mut scratch = [0u64; BP128_BLOCK];
        for b in 0..self.blocks.len() {
            let start = b * BP128_BLOCK;
            let blen = self.blocks[b].block_len as usize;
            if blen == BP128_BLOCK {
                let dst: &mut [u64; BP128_BLOCK] =
                    (&mut out[start..start + BP128_BLOCK]).try_into().unwrap();
                self.unpack_block(b, dst);
            } else {
                self.unpack_block(b, &mut scratch);
                out[start..start + blen].copy_from_slice(&scratch[..blen]);
            }
        }
        out
    }

    /// Materialize the full column as `Vec<i64>`.
    pub fn to_dense_i64(&self) -> Vec<i64> {
        let u = self.to_dense_u64();
        u.into_iter().map(|v| v as i64).collect()
    }

    /// Decode ONLY elements at sorted row indices (unpacks each touched 128-element block at most once!).
    pub fn gather_u64(&self, sorted_indices: &[u32]) -> Vec<u64> {
        let mut out = Vec::with_capacity(sorted_indices.len());
        let mut cached_block = usize::MAX;
        let mut buf = [0u64; BP128_BLOCK];
        for &idx_u32 in sorted_indices {
            let idx = idx_u32 as usize;
            if idx >= self.len {
                continue;
            }
            let b = idx / BP128_BLOCK;
            let local = idx % BP128_BLOCK;
            let meta = &self.blocks[b];
            if meta.bit_width == 0 {
                let v = if !self.is_delta() {
                    meta.base_val
                } else {
                    meta.base_val
                        .wrapping_add(meta.delta_base.wrapping_mul(local as u64))
                };
                out.push(v);
            } else {
                if b != cached_block {
                    self.unpack_block(b, &mut buf);
                    cached_block = b;
                }
                out.push(buf[local]);
            }
        }
        out
    }

    #[inline(always)]
    fn can_use_unsigned_zonemap(&self, meta: &Bp128BlockMeta) -> bool {
        if !self.is_signed() {
            return true;
        }
        let mn_i = meta.min_val as i64;
        let mx_i = meta.max_val as i64;
        mn_i >= 0 || mx_i < 0
    }

    #[inline(always)]
    fn can_use_signed_zonemap(&self, meta: &Bp128BlockMeta) -> bool {
        if self.is_signed() {
            return true;
        }
        meta.max_val <= i64::MAX as u64 || meta.min_val > i64::MAX as u64
    }

    #[inline(always)]
    fn write_block_mask_const(mask_out: &mut [u64], w0: usize, blen: usize, val: bool) {
        if w0 >= mask_out.len() {
            return;
        }
        if !val {
            mask_out[w0] = 0;
            if blen > 64 && w0 + 1 < mask_out.len() {
                mask_out[w0 + 1] = 0;
            }
            return;
        }
        let c0 = blen.min(64);
        mask_out[w0] = if c0 == 64 { u64::MAX } else { (1u64 << c0) - 1 };
        if blen > 64 && w0 + 1 < mask_out.len() {
            let c1 = blen - 64;
            mask_out[w0 + 1] = if c1 == 64 { u64::MAX } else { (1u64 << c1) - 1 };
        }
    }

    /// Direct compressed-domain unsigned `u64` comparison filter into a 64-row packed bitmask!
    ///
    /// Skips entire 128-element blocks whenever the per-block `(min_val, max_val)` zone-map proves
    /// all-true or all-false, and evaluates surviving blocks on a 1 KiB L1 stack buffer with ZERO
    /// dense vector allocation. Returns the number of 128-element blocks skipped without unpacking.
    pub fn eval_cmp_mask(&self, op: SimdCmpOp, target: u64, mask_out: &mut [u64]) -> usize {
        let total_words = self.len.div_ceil(64);
        let used = total_words.min(mask_out.len());
        mask_out[used..].fill(0);
        if self.len == 0 || used == 0 {
            return 0;
        }

        let mut skipped = 0usize;
        let mut buf = [0u64; BP128_BLOCK];
        for (b, meta) in self.blocks.iter().enumerate() {
            let w0 = b * 2;
            if w0 >= used {
                break;
            }
            let blen = meta.block_len as usize;
            let w_end = (w0 + blen.div_ceil(64)).min(used);

            if self.can_use_unsigned_zonemap(meta) {
                let mn = meta.min_val;
                let mx = meta.max_val;
                let outcome: Option<bool> = match op {
                    SimdCmpOp::Eq => {
                        if target < mn || target > mx {
                            Some(false)
                        } else if mn == mx {
                            Some(true)
                        } else {
                            None
                        }
                    }
                    SimdCmpOp::Neq => {
                        if target < mn || target > mx {
                            Some(true)
                        } else if mn == mx {
                            Some(false)
                        } else {
                            None
                        }
                    }
                    SimdCmpOp::Lt => {
                        if mx < target {
                            Some(true)
                        } else if mn >= target {
                            Some(false)
                        } else {
                            None
                        }
                    }
                    SimdCmpOp::Le => {
                        if mx <= target {
                            Some(true)
                        } else if mn > target {
                            Some(false)
                        } else {
                            None
                        }
                    }
                    SimdCmpOp::Gt => {
                        if mn > target {
                            Some(true)
                        } else if mx <= target {
                            Some(false)
                        } else {
                            None
                        }
                    }
                    SimdCmpOp::Ge => {
                        if mn >= target {
                            Some(true)
                        } else if mx < target {
                            Some(false)
                        } else {
                            None
                        }
                    }
                };
                if let Some(const_res) = outcome {
                    Self::write_block_mask_const(mask_out, w0, blen, const_res);
                    skipped += 1;
                    continue;
                }
            }

            self.unpack_block(b, &mut buf);
            simd_filter_u64_hw(&buf[..blen], op, target, &mut mask_out[w0..w_end]);
        }
        skipped
    }

    /// Direct compressed-domain unsigned `u64` range filter `lo <= v <= hi` into a 64-row packed
    /// bitmask with per-block `(min_val, max_val)` zone-map skipping!
    ///
    /// Returns the number of 128-element blocks skipped without unpacking.
    pub fn eval_between_mask(&self, lo: u64, hi: u64, mask_out: &mut [u64]) -> usize {
        let total_words = self.len.div_ceil(64);
        let used = total_words.min(mask_out.len());
        mask_out[used..].fill(0);
        if self.len == 0 || used == 0 {
            return 0;
        }
        if lo > hi {
            mask_out[..used].fill(0);
            return self.blocks.len();
        }

        let mut skipped = 0usize;
        let mut buf = [0u64; BP128_BLOCK];
        let mut hi_words = [0u64; 2];
        for (b, meta) in self.blocks.iter().enumerate() {
            let w0 = b * 2;
            if w0 >= used {
                break;
            }
            let blen = meta.block_len as usize;
            let w_cnt = blen.div_ceil(64).min(used - w0);

            if self.can_use_unsigned_zonemap(meta) {
                let mn = meta.min_val;
                let mx = meta.max_val;
                if mx < lo || mn > hi {
                    Self::write_block_mask_const(mask_out, w0, blen, false);
                    skipped += 1;
                    continue;
                }
                if mn >= lo && mx <= hi {
                    Self::write_block_mask_const(mask_out, w0, blen, true);
                    skipped += 1;
                    continue;
                }
            }

            self.unpack_block(b, &mut buf);
            simd_filter_u64_hw(&buf[..blen], SimdCmpOp::Ge, lo, &mut mask_out[w0..w0 + w_cnt]);
            simd_filter_u64_hw(&buf[..blen], SimdCmpOp::Le, hi, &mut hi_words[..w_cnt]);
            for j in 0..w_cnt {
                mask_out[w0 + j] &= hi_words[j];
            }
        }
        skipped
    }

    /// Direct compressed-domain signed `i64` comparison filter into a 64-row packed bitmask!
    /// Returns the number of 128-element blocks skipped without unpacking.
    pub fn eval_cmp_mask_i64(&self, op: SimdCmpOp, target: i64, mask_out: &mut [u64]) -> usize {
        let total_words = self.len.div_ceil(64);
        let used = total_words.min(mask_out.len());
        mask_out[used..].fill(0);
        if self.len == 0 || used == 0 {
            return 0;
        }
        // Order-preserving signed->unsigned bijection: `v_i64 ^ (1 << 63)` preserves `<, <=, >, >=, ==, !=`!
        let target_key = (target as u64) ^ (1u64 << 63);
        let mut skipped = 0usize;
        let mut buf = [0u64; BP128_BLOCK];
        for (b, meta) in self.blocks.iter().enumerate() {
            let w0 = b * 2;
            if w0 >= used {
                break;
            }
            let blen = meta.block_len as usize;
            let w_end = (w0 + blen.div_ceil(64)).min(used);

            if self.can_use_signed_zonemap(meta) {
                let mn = meta.min_val as i64;
                let mx = meta.max_val as i64;
                let outcome: Option<bool> = match op {
                    SimdCmpOp::Eq => {
                        if target < mn || target > mx {
                            Some(false)
                        } else if mn == mx {
                            Some(true)
                        } else {
                            None
                        }
                    }
                    SimdCmpOp::Neq => {
                        if target < mn || target > mx {
                            Some(true)
                        } else if mn == mx {
                            Some(false)
                        } else {
                            None
                        }
                    }
                    SimdCmpOp::Lt => {
                        if mx < target {
                            Some(true)
                        } else if mn >= target {
                            Some(false)
                        } else {
                            None
                        }
                    }
                    SimdCmpOp::Le => {
                        if mx <= target {
                            Some(true)
                        } else if mn > target {
                            Some(false)
                        } else {
                            None
                        }
                    }
                    SimdCmpOp::Gt => {
                        if mn > target {
                            Some(true)
                        } else if mx <= target {
                            Some(false)
                        } else {
                            None
                        }
                    }
                    SimdCmpOp::Ge => {
                        if mn >= target {
                            Some(true)
                        } else if mx < target {
                            Some(false)
                        } else {
                            None
                        }
                    }
                };
                if let Some(const_res) = outcome {
                    Self::write_block_mask_const(mask_out, w0, blen, const_res);
                    skipped += 1;
                    continue;
                }
            }

            self.unpack_block(b, &mut buf);
            for slot in buf.iter_mut().take(blen) {
                *slot ^= 1u64 << 63;
            }
            simd_filter_u64_hw(&buf[..blen], op, target_key, &mut mask_out[w0..w_end]);
        }
        skipped
    }

    /// Direct compressed-domain signed `i64` range filter `lo <= v <= hi` into a 64-row packed bitmask!
    /// Returns the number of 128-element blocks skipped without unpacking.
    pub fn eval_between_mask_i64(&self, lo: i64, hi: i64, mask_out: &mut [u64]) -> usize {
        let total_words = self.len.div_ceil(64);
        let used = total_words.min(mask_out.len());
        mask_out[used..].fill(0);
        if self.len == 0 || used == 0 {
            return 0;
        }
        if lo > hi {
            mask_out[..used].fill(0);
            return self.blocks.len();
        }
        let lo_key = (lo as u64) ^ (1u64 << 63);
        let hi_key = (hi as u64) ^ (1u64 << 63);
        let mut skipped = 0usize;
        let mut buf = [0u64; BP128_BLOCK];
        let mut hi_words = [0u64; 2];
        for (b, meta) in self.blocks.iter().enumerate() {
            let w0 = b * 2;
            if w0 >= used {
                break;
            }
            let blen = meta.block_len as usize;
            let w_cnt = blen.div_ceil(64).min(used - w0);

            if self.can_use_signed_zonemap(meta) {
                let mn = meta.min_val as i64;
                let mx = meta.max_val as i64;
                if mx < lo || mn > hi {
                    Self::write_block_mask_const(mask_out, w0, blen, false);
                    skipped += 1;
                    continue;
                }
                if mn >= lo && mx <= hi {
                    Self::write_block_mask_const(mask_out, w0, blen, true);
                    skipped += 1;
                    continue;
                }
            }

            self.unpack_block(b, &mut buf);
            for slot in buf.iter_mut().take(blen) {
                *slot ^= 1u64 << 63;
            }
            simd_filter_u64_hw(&buf[..blen], SimdCmpOp::Ge, lo_key, &mut mask_out[w0..w0 + w_cnt]);
            simd_filter_u64_hw(&buf[..blen], SimdCmpOp::Le, hi_key, &mut hi_words[..w_cnt]);
            for j in 0..w_cnt {
                mask_out[w0 + j] &= hi_words[j];
            }
        }
        skipped
    }

    /// Direct compressed-domain unsigned `u64` masked aggregation returning
    /// `(count, sum_u128, min, max)` without allocating a dense `Vec<u64>`!
    ///
    /// - Skips blocks whose 2 mask words are both zero (`0` unpacking).
    /// - Evaluates constant (`bit_width == 0` FOR / zero-step Delta) blocks in O(1) via `popcnt`!
    /// - Evaluates surviving blocks on a 1 KiB L1 stack buffer.
    /// - When `count == 0`, returns `(0, 0, u64::MAX, 0)`.
    pub fn agg_masked(&self, mask: Option<&[u64]>) -> (u64, u128, u64, u64) {
        if self.len == 0 {
            return (0, 0, u64::MAX, 0);
        }
        let mut count = 0u64;
        let mut sum = 0u128;
        let mut mn = u64::MAX;
        let mut mx = 0u64;
        let mut buf = [0u64; BP128_BLOCK];

        for (b, meta) in self.blocks.iter().enumerate() {
            let blen = meta.block_len as usize;
            let w0 = b * 2;
            let (m0, m1) = match mask {
                None => {
                    let c0 = blen.min(64);
                    let w0_m = if c0 == 64 { u64::MAX } else { (1u64 << c0) - 1 };
                    let w1_m = if blen <= 64 {
                        0
                    } else {
                        let c1 = blen - 64;
                        if c1 == 64 { u64::MAX } else { (1u64 << c1) - 1 }
                    };
                    (w0_m, w1_m)
                }
                Some(m) => {
                    let c0 = blen.min(64);
                    let valid0 = if c0 == 64 { u64::MAX } else { (1u64 << c0) - 1 };
                    let w0_m = m.get(w0).copied().unwrap_or(0) & valid0;
                    let w1_m = if blen <= 64 {
                        0
                    } else {
                        let c1 = blen - 64;
                        let valid1 = if c1 == 64 { u64::MAX } else { (1u64 << c1) - 1 };
                        m.get(w0 + 1).copied().unwrap_or(0) & valid1
                    };
                    (w0_m, w1_m)
                }
            };

            if m0 == 0 && m1 == 0 {
                continue;
            }

            // O(1) constant block fast path (zero unpacking!)
            let is_const = meta.bit_width == 0 && (!self.is_delta() || meta.delta_base == 0);
            if is_const {
                let hits = (m0.count_ones() + m1.count_ones()) as u64;
                let val = meta.base_val;
                count += hits;
                sum += (val as u128) * (hits as u128);
                if val < mn {
                    mn = val;
                }
                if val > mx {
                    mx = val;
                }
                continue;
            }

            self.unpack_block(b, &mut buf);
            // Word 0 (lanes 0..64)
            if m0 == u64::MAX {
                for &v in &buf[..64] {
                    sum += v as u128;
                    if v < mn {
                        mn = v;
                    }
                    if v > mx {
                        mx = v;
                    }
                }
                count += 64;
            } else {
                let mut w = m0;
                while w != 0 {
                    let bit = w.trailing_zeros() as usize;
                    w &= w - 1;
                    let v = buf[bit];
                    sum += v as u128;
                    if v < mn {
                        mn = v;
                    }
                    if v > mx {
                        mx = v;
                    }
                    count += 1;
                }
            }
            // Word 1 (lanes 64..128)
            if m1 == u64::MAX {
                for &v in &buf[64..128] {
                    sum += v as u128;
                    if v < mn {
                        mn = v;
                    }
                    if v > mx {
                        mx = v;
                    }
                }
                count += 64;
            } else {
                let mut w = m1;
                while w != 0 {
                    let bit = w.trailing_zeros() as usize;
                    w &= w - 1;
                    let v = buf[64 + bit];
                    sum += v as u128;
                    if v < mn {
                        mn = v;
                    }
                    if v > mx {
                        mx = v;
                    }
                    count += 1;
                }
            }
        }

        (count, sum, mn, mx)
    }

    /// Direct compressed-domain signed `i64` masked aggregation returning
    /// `(count, sum_i128, min_i64, max_i64)`.
    /// When `count == 0`, returns `(0, 0, i64::MAX, i64::MIN)`.
    pub fn agg_masked_i64(&self, mask: Option<&[u64]>) -> (u64, i128, i64, i64) {
        if self.len == 0 {
            return (0, 0, i64::MAX, i64::MIN);
        }
        let mut count = 0u64;
        let mut sum = 0i128;
        let mut mn = i64::MAX;
        let mut mx = i64::MIN;
        let mut buf = [0u64; BP128_BLOCK];

        for (b, meta) in self.blocks.iter().enumerate() {
            let blen = meta.block_len as usize;
            let w0 = b * 2;
            let (m0, m1) = match mask {
                None => {
                    let c0 = blen.min(64);
                    let w0_m = if c0 == 64 { u64::MAX } else { (1u64 << c0) - 1 };
                    let w1_m = if blen <= 64 {
                        0
                    } else {
                        let c1 = blen - 64;
                        if c1 == 64 { u64::MAX } else { (1u64 << c1) - 1 }
                    };
                    (w0_m, w1_m)
                }
                Some(m) => {
                    let c0 = blen.min(64);
                    let valid0 = if c0 == 64 { u64::MAX } else { (1u64 << c0) - 1 };
                    let w0_m = m.get(w0).copied().unwrap_or(0) & valid0;
                    let w1_m = if blen <= 64 {
                        0
                    } else {
                        let c1 = blen - 64;
                        let valid1 = if c1 == 64 { u64::MAX } else { (1u64 << c1) - 1 };
                        m.get(w0 + 1).copied().unwrap_or(0) & valid1
                    };
                    (w0_m, w1_m)
                }
            };

            if m0 == 0 && m1 == 0 {
                continue;
            }

            let is_const = meta.bit_width == 0 && (!self.is_delta() || meta.delta_base == 0);
            if is_const {
                let hits = (m0.count_ones() + m1.count_ones()) as u64;
                let val = meta.base_val as i64;
                count += hits;
                sum += (val as i128) * (hits as i128);
                if val < mn {
                    mn = val;
                }
                if val > mx {
                    mx = val;
                }
                continue;
            }

            self.unpack_block(b, &mut buf);
            if m0 == u64::MAX {
                for &raw in &buf[..64] {
                    let v = raw as i64;
                    sum += v as i128;
                    if v < mn {
                        mn = v;
                    }
                    if v > mx {
                        mx = v;
                    }
                }
                count += 64;
            } else {
                let mut w = m0;
                while w != 0 {
                    let bit = w.trailing_zeros() as usize;
                    w &= w - 1;
                    let v = buf[bit] as i64;
                    sum += v as i128;
                    if v < mn {
                        mn = v;
                    }
                    if v > mx {
                        mx = v;
                    }
                    count += 1;
                }
            }
            if m1 == u64::MAX {
                for &raw in &buf[64..128] {
                    let v = raw as i64;
                    sum += v as i128;
                    if v < mn {
                        mn = v;
                    }
                    if v > mx {
                        mx = v;
                    }
                }
                count += 64;
            } else {
                let mut w = m1;
                while w != 0 {
                    let bit = w.trailing_zeros() as usize;
                    w &= w - 1;
                    let v = buf[64 + bit] as i64;
                    sum += v as i128;
                    if v < mn {
                        mn = v;
                    }
                    if v > mx {
                        mx = v;
                    }
                    count += 1;
                }
            }
        }

        (count, sum, mn, mx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_unpack_block_128_all_bit_widths_simd_vs_scalar() {
        let mut state = 0xDEAD_BEEF_CAFE_BABEu64;
        for bw in 0u8..=64 {
            let mask = mask_for_bw(bw);
            let mut input = [0u64; BP128_BLOCK];
            for (i, slot) in input.iter_mut().enumerate() {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                *slot = match i {
                    0 => 0,
                    1 => mask,
                    2 => mask >> 1,
                    _ => state & mask,
                };
            }
            let pbytes = 16 * (bw as usize);
            let mut packed_simd = vec![0u8; pbytes];
            let mut packed_scalar = vec![0u8; pbytes];
            pack_block_128_u64(&input, bw, &mut packed_simd);
            pack_block_128_u64_scalar(&input, bw, &mut packed_scalar);
            assert_eq!(packed_simd, packed_scalar, "pack SIMD != scalar at bw={bw}");

            let mut out_simd = [u64::MAX; BP128_BLOCK];
            let mut out_scalar = [u64::MAX; BP128_BLOCK];
            unpack_block_128_u64(&packed_simd, bw, &mut out_simd);
            unpack_block_128_u64_scalar(&packed_scalar, bw, &mut out_scalar);
            assert_eq!(out_simd, input, "SIMD unpack mismatch at bw={bw}");
            assert_eq!(out_scalar, input, "scalar unpack mismatch at bw={bw}");
        }
    }

    #[test]
    fn for_and_delta_bp128_edge_cases_and_direct_query() {
        // Constant block -> 0 payload bytes per block
        let const_vals = vec![42u64; 512];
        let enc_c = encode_bp128_u64(&const_vals);
        assert!(enc_c.len() < 40, "constant 512 u64s should be tiny, got {}", enc_c.len());
        assert_eq!(decode_bp128_u64(&enc_c).unwrap(), const_vals);

        // Full range u64 & i64 edge values
        let u_edges = vec![0, 1, u64::MAX, u64::MAX - 1, 1 << 63, (1 << 63) - 1, 0];
        assert_eq!(decode_bp128_u64(&encode_bp128_u64(&u_edges)).unwrap(), u_edges);
        assert_eq!(
            decode_delta_bp128_u64(&encode_delta_bp128_u64(&u_edges)).unwrap(),
            u_edges
        );

        let i_edges = vec![i64::MIN, i64::MAX, -1, 0, 1, i64::MIN + 1, i64::MAX - 1];
        assert_eq!(decode_bp128_i64(&encode_bp128_i64(&i_edges)).unwrap(), i_edges);
        assert_eq!(
            decode_delta_bp128_i64(&encode_delta_bp128_i64(&i_edges)).unwrap(),
            i_edges
        );

        // Monotonic timestamps with small jitter
        let ts: Vec<u64> = (0..1_031u64)
            .map(|i| 1_760_000_000_000_000_000 + i * 100_000 + (i * 13) % 7)
            .collect();
        let enc_d = encode_delta_bp128_u64(&ts);
        let col = Bp128Col::from_bytes(&enc_d).unwrap();
        assert_eq!(col.to_dense_u64(), ts);

        let words = ts.len().div_ceil(64);
        let mut mask = vec![0u64; words];
        let lo = ts[300];
        let hi = ts[450];
        let skipped = col.eval_between_mask(lo, hi, &mut mask);
        assert!(skipped >= 5, "expected zone-map block skips, got {skipped}");
        for (i, &v) in ts.iter().enumerate() {
            let bit = ((mask[i / 64] >> (i & 63)) & 1) != 0;
            assert_eq!(bit, v >= lo && v <= hi, "between mismatch at {i}");
        }
        let (cnt, sum, mn, mx) = col.agg_masked(Some(&mask));
        assert_eq!(cnt, 151);
        assert_eq!(mn, lo);
        assert_eq!(mx, hi);
        let exp_sum: u128 = ts[300..=450].iter().map(|&v| v as u128).sum();
        assert_eq!(sum, exp_sum);
    }
}
