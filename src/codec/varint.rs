//! Variable-length integer (LEB128), ZigZag, and fixed-width bit-packing primitives.

use crate::error::{DbError, Result};

/// ZigZag encode a signed 64-bit integer to unsigned.
#[inline]
pub fn zigzag_encode(n: i64) -> u64 {
    ((n << 1) ^ (n >> 63)) as u64
}

/// ZigZag decode an unsigned 64-bit integer back to signed.
#[inline]
pub fn zigzag_decode(n: u64) -> i64 {
    ((n >> 1) as i64) ^ (-((n & 1) as i64))
}

/// Append unsigned LEB128 varint to `out`.
#[inline]
pub fn encode_u64(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7F) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// Decode unsigned LEB128 varint from `data` at `*pos`.
#[inline]
pub fn decode_u64(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    loop {
        if *pos >= data.len() {
            return Err(DbError::Codec("unexpected EOF reading varint".into()));
        }
        let byte = data[*pos];
        *pos += 1;
        if shift >= 64 || (shift == 63 && byte > 1) {
            return Err(DbError::Codec("varint overflow".into()));
        }
        result |= ((byte & 0x7F) as u64) << shift;
        if (byte & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
}

/// Append ZigZag-encoded signed LEB128 varint.
#[inline]
pub fn encode_i64(v: i64, out: &mut Vec<u8>) {
    encode_u64(zigzag_encode(v), out);
}

/// Decode ZigZag-encoded signed LEB128 varint.
#[inline]
pub fn decode_i64(data: &[u8], pos: &mut usize) -> Result<i64> {
    Ok(zigzag_decode(decode_u64(data, pos)?))
}

/// Pack `values` using `bit_width` bits each (0..=64).
pub fn bitpack_u64(values: &[u64], bit_width: u8) -> Vec<u8> {
    if bit_width == 0 || values.is_empty() {
        return Vec::new();
    }
    if bit_width == 64 {
        let mut out = Vec::with_capacity(values.len() * 8);
        for &v in values {
            out.extend_from_slice(&v.to_le_bytes());
        }
        return out;
    }
    let total_bits = values.len() * (bit_width as usize);
    let mut out = Vec::with_capacity(total_bits.div_ceil(8));
    let mut acc: u128 = 0;
    let mut bits: u32 = 0;
    let mask: u128 = (1u128 << bit_width) - 1;

    for &v in values {
        acc |= ((v as u128) & mask) << bits;
        bits += bit_width as u32;
        while bits >= 8 {
            out.push(acc as u8);
            acc >>= 8;
            bits -= 8;
        }
    }
    if bits > 0 {
        out.push(acc as u8);
    }
    out
}

/// Const-specialized 256-element (4 × 64-element lanes) `u64` bit-unpack kernel
/// (FastLanes-style vertical parallelism across 4 independent 64-element blocks = `32 * BW` bytes).
/// Because `BW` is a compile-time constant (`1..=64`), shift amounts, word offsets, and masks fold
/// into constants and LLVM auto-vectorizes cleanly under AVX2 / ARM NEON with zero bounds checks.
#[inline(always)]
fn unpack_tile256_u64_const<const BW: usize>(src: &[u8], out: &mut [u64; 256]) {
    const {
        assert!(BW >= 1 && BW <= 64);
    }
    let mask: u64 = if BW == 64 {
        u64::MAX
    } else {
        (1u64 << BW) - 1
    };
    let blk = BW * 8;
    let w0 = src[0..blk].as_chunks::<8>().0;
    let w1 = src[blk..2 * blk].as_chunks::<8>().0;
    let w2 = src[2 * blk..3 * blk].as_chunks::<8>().0;
    let w3 = src[3 * blk..4 * blk].as_chunks::<8>().0;
    debug_assert_eq!(w0.len(), BW);
    debug_assert_eq!(w1.len(), BW);
    debug_assert_eq!(w2.len(), BW);
    debug_assert_eq!(w3.len(), BW);

    for j in 0..64 {
        let bit_pos = j * BW;
        let wi = bit_pos >> 6;
        let bo = bit_pos & 63;
        if bo + BW <= 64 {
            out[j] = (u64::from_le_bytes(w0[wi]) >> bo) & mask;
            out[64 + j] = (u64::from_le_bytes(w1[wi]) >> bo) & mask;
            out[128 + j] = (u64::from_le_bytes(w2[wi]) >> bo) & mask;
            out[192 + j] = (u64::from_le_bytes(w3[wi]) >> bo) & mask;
        } else {
            let lsh = 64 - bo;
            out[j] = ((u64::from_le_bytes(w0[wi]) >> bo)
                | (u64::from_le_bytes(w0[wi + 1]) << lsh))
                & mask;
            out[64 + j] = ((u64::from_le_bytes(w1[wi]) >> bo)
                | (u64::from_le_bytes(w1[wi + 1]) << lsh))
                & mask;
            out[128 + j] = ((u64::from_le_bytes(w2[wi]) >> bo)
                | (u64::from_le_bytes(w2[wi + 1]) << lsh))
                & mask;
            out[192 + j] = ((u64::from_le_bytes(w3[wi]) >> bo)
                | (u64::from_le_bytes(w3[wi + 1]) << lsh))
                & mask;
        }
    }
}

/// Scalar tail unpacker for `< 256` remaining `u64` elements (`1 <= bit_width <= 63`).
#[inline]
fn bitunpack_u64_tail(bytes: &[u8], bit_width: u8, out: &mut [u64]) {
    if out.is_empty() {
        return;
    }
    let bw = bit_width as u32;
    let mask: u128 = (1u128 << bw) - 1;
    let mut acc: u128 = 0;
    let mut bits: u32 = 0;
    let mut idx = 0usize;
    for slot in out.iter_mut() {
        while bits < bw {
            acc |= (bytes[idx] as u128) << bits;
            bits += 8;
            idx += 1;
        }
        *slot = (acc & mask) as u64;
        acc >>= bw;
        bits -= bw;
    }
}

#[inline]
fn unpack_u64_slice_const<const BW: usize>(bytes: &[u8], out: &mut [u64]) {
    let tile_bytes = 32 * BW;
    let (tiles, tail) = out.as_chunks_mut::<256>();
    for (ti, tile) in tiles.iter_mut().enumerate() {
        unpack_tile256_u64_const::<BW>(&bytes[ti * tile_bytes..], tile);
    }
    if !tail.is_empty() {
        bitunpack_u64_tail(&bytes[tiles.len() * tile_bytes..], BW as u8, tail);
    }
}

macro_rules! dispatch_bw64 {
    ($bw:expr, $func:ident, $($arg:expr),+ $(,)?) => {
        match $bw {
            1 => $func::<1>($($arg),+),
            2 => $func::<2>($($arg),+),
            3 => $func::<3>($($arg),+),
            4 => $func::<4>($($arg),+),
            5 => $func::<5>($($arg),+),
            6 => $func::<6>($($arg),+),
            7 => $func::<7>($($arg),+),
            8 => $func::<8>($($arg),+),
            9 => $func::<9>($($arg),+),
            10 => $func::<10>($($arg),+),
            11 => $func::<11>($($arg),+),
            12 => $func::<12>($($arg),+),
            13 => $func::<13>($($arg),+),
            14 => $func::<14>($($arg),+),
            15 => $func::<15>($($arg),+),
            16 => $func::<16>($($arg),+),
            17 => $func::<17>($($arg),+),
            18 => $func::<18>($($arg),+),
            19 => $func::<19>($($arg),+),
            20 => $func::<20>($($arg),+),
            21 => $func::<21>($($arg),+),
            22 => $func::<22>($($arg),+),
            23 => $func::<23>($($arg),+),
            24 => $func::<24>($($arg),+),
            25 => $func::<25>($($arg),+),
            26 => $func::<26>($($arg),+),
            27 => $func::<27>($($arg),+),
            28 => $func::<28>($($arg),+),
            29 => $func::<29>($($arg),+),
            30 => $func::<30>($($arg),+),
            31 => $func::<31>($($arg),+),
            32 => $func::<32>($($arg),+),
            33 => $func::<33>($($arg),+),
            34 => $func::<34>($($arg),+),
            35 => $func::<35>($($arg),+),
            36 => $func::<36>($($arg),+),
            37 => $func::<37>($($arg),+),
            38 => $func::<38>($($arg),+),
            39 => $func::<39>($($arg),+),
            40 => $func::<40>($($arg),+),
            41 => $func::<41>($($arg),+),
            42 => $func::<42>($($arg),+),
            43 => $func::<43>($($arg),+),
            44 => $func::<44>($($arg),+),
            45 => $func::<45>($($arg),+),
            46 => $func::<46>($($arg),+),
            47 => $func::<47>($($arg),+),
            48 => $func::<48>($($arg),+),
            49 => $func::<49>($($arg),+),
            50 => $func::<50>($($arg),+),
            51 => $func::<51>($($arg),+),
            52 => $func::<52>($($arg),+),
            53 => $func::<53>($($arg),+),
            54 => $func::<54>($($arg),+),
            55 => $func::<55>($($arg),+),
            56 => $func::<56>($($arg),+),
            57 => $func::<57>($($arg),+),
            58 => $func::<58>($($arg),+),
            59 => $func::<59>($($arg),+),
            60 => $func::<60>($($arg),+),
            61 => $func::<61>($($arg),+),
            62 => $func::<62>($($arg),+),
            63 => $func::<63>($($arg),+),
            64 => $func::<64>($($arg),+),
            _ => unreachable!("bit_width validated in 1..=64"),
        }
    };
}

/// Unpack a single 256-element tile of `bit_width`-bit unsigned integers (`0..=64`) into an L1
/// stack tile `[u64; 256]`, returning the exact number of input bytes consumed (`32 * bit_width`).
#[inline]
pub fn bitunpack_u64_tile256(bytes: &[u8], bit_width: u8, out: &mut [u64; 256]) -> Result<usize> {
    if bit_width > 64 {
        return Err(DbError::Codec(format!("invalid bit_width {bit_width}")));
    }
    if bit_width == 0 {
        out.fill(0);
        return Ok(0);
    }
    let needed = 32usize * (bit_width as usize);
    if bytes.len() < needed {
        return Err(DbError::Codec("truncated bitpacked tile256 buffer".into()));
    }
    dispatch_bw64!(bit_width, unpack_tile256_u64_const, bytes, out);
    Ok(needed)
}

/// Zero-allocation unpack of `count` elements (`bit_width` in `0..=64`) directly into caller slice
/// `out[..count]`. Uses 256-element const-specialized tiles for full blocks + exact tail decode.
pub fn bitunpack_u64_partial(
    bytes: &[u8],
    bit_width: u8,
    count: usize,
    out: &mut [u64],
) -> Result<()> {
    if count == 0 {
        return Ok(());
    }
    if out.len() < count {
        return Err(DbError::Codec("bitunpack_u64_partial output slice too small".into()));
    }
    if bit_width > 64 {
        return Err(DbError::Codec(format!("invalid bit_width {bit_width}")));
    }
    let dst = &mut out[..count];
    if bit_width == 0 {
        dst.fill(0);
        return Ok(());
    }
    if bit_width == 64 {
        let byte_len = count
            .checked_mul(8)
            .ok_or_else(|| DbError::Codec("bitunpack length overflow".into()))?;
        if bytes.len() < byte_len {
            return Err(DbError::Codec("truncated 64-bit packed buffer".into()));
        }
        for (slot, chunk) in dst.iter_mut().zip(bytes[..byte_len].as_chunks::<8>().0) {
            *slot = u64::from_le_bytes(*chunk);
        }
        return Ok(());
    }
    let total_bits = count
        .checked_mul(bit_width as usize)
        .ok_or_else(|| DbError::Codec("bitunpack bit count overflow".into()))?;
    let needed_bytes = total_bits.div_ceil(8);
    if bytes.len() < needed_bytes {
        return Err(DbError::Codec("truncated bitpacked buffer".into()));
    }
    if bit_width == 8 {
        for (slot, &b) in dst.iter_mut().zip(&bytes[..count]) {
            *slot = b as u64;
        }
        return Ok(());
    }
    dispatch_bw64!(bit_width, unpack_u64_slice_const, bytes, dst);
    Ok(())
}

/// O(1) random-access extraction of element `idx` from a little-endian bitpacked `u64` stream.
/// Caller must ensure `bytes` has at least `((idx + 1) * bit_width).div_ceil(8)` bytes.
#[inline]
pub fn bitunpack_u64_one(bytes: &[u8], bit_width: u8, idx: usize) -> u64 {
    if bit_width == 0 {
        return 0;
    }
    if bit_width == 64 {
        let off = idx * 8;
        return u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
    }
    let bit_pos = idx * (bit_width as usize);
    let byte_off = bit_pos >> 3;
    let bit_off = (bit_pos & 7) as u32;
    let bw = bit_width as u32;
    if bit_off + bw <= 64 && byte_off + 8 <= bytes.len() {
        let word = u64::from_le_bytes(bytes[byte_off..byte_off + 8].try_into().unwrap());
        return (word >> bit_off) & ((1u64 << bw) - 1);
    }
    let need_bytes = ((bit_off as usize) + (bit_width as usize)).div_ceil(8);
    let mut acc = 0u128;
    for k in 0..need_bytes {
        acc |= (bytes[byte_off + k] as u128) << (k * 8);
    }
    let mask = (1u128 << bw) - 1;
    ((acc >> bit_off) & mask) as u64
}

/// Fast const-specialized 256-element tiled `u64` bit-unpacker (100% bit-exact with [`bitpack_u64`]).
pub fn bitunpack_u64_fast(bytes: &[u8], bit_width: u8, count: usize) -> Result<Vec<u64>> {
    if count == 0 {
        return Ok(Vec::new());
    }
    if bit_width > 64 {
        return Err(DbError::Codec(format!("invalid bit_width {bit_width}")));
    }
    if bit_width == 0 {
        if count > 16_777_216 {
            return Err(DbError::Codec("zero-width bitunpack count exceeds cap".into()));
        }
        return Ok(vec![0u64; count]);
    }
    if bit_width == 64 {
        let byte_len = count
            .checked_mul(8)
            .ok_or_else(|| DbError::Codec("bitunpack length overflow".into()))?;
        if bytes.len() < byte_len {
            return Err(DbError::Codec("truncated 64-bit packed buffer".into()));
        }
        let mut out = Vec::with_capacity(count);
        for chunk in bytes[..byte_len].as_chunks::<8>().0 {
            out.push(u64::from_le_bytes(*chunk));
        }
        return Ok(out);
    }
    let total_bits = count
        .checked_mul(bit_width as usize)
        .ok_or_else(|| DbError::Codec("bitunpack bit count overflow".into()))?;
    let needed_bytes = total_bits.div_ceil(8);
    if bytes.len() < needed_bytes {
        return Err(DbError::Codec("truncated bitpacked buffer".into()));
    }
    if bit_width == 8 {
        return Ok(bytes[..count].iter().map(|&b| b as u64).collect());
    }
    let mut out = vec![0u64; count];
    dispatch_bw64!(bit_width, unpack_u64_slice_const, bytes, &mut out);
    Ok(out)
}

/// Unpack `count` integers of `bit_width` bits each (dispatches to [`bitunpack_u64_fast`]).
#[inline]
pub fn bitunpack_u64(bytes: &[u8], bit_width: u8, count: usize) -> Result<Vec<u64>> {
    bitunpack_u64_fast(bytes, bit_width, count)
}

/// Const-specialized 256-element (8 × 32-element lanes) `u32` bit-unpack kernel
/// (`1 <= BW <= 32`, `32 * BW` bytes per tile) for AVX2 8-wide / NEON 2×4-wide auto-vectorization.
#[inline(always)]
fn unpack_tile256_u32_const<const BW: usize>(src: &[u8], out: &mut [u32; 256]) {
    const {
        assert!(BW >= 1 && BW <= 32);
    }
    let mask: u32 = if BW == 32 {
        u32::MAX
    } else {
        (1u32 << BW) - 1
    };
    let blk = BW * 4;
    let w0 = src[0..blk].as_chunks::<4>().0;
    let w1 = src[blk..2 * blk].as_chunks::<4>().0;
    let w2 = src[2 * blk..3 * blk].as_chunks::<4>().0;
    let w3 = src[3 * blk..4 * blk].as_chunks::<4>().0;
    let w4 = src[4 * blk..5 * blk].as_chunks::<4>().0;
    let w5 = src[5 * blk..6 * blk].as_chunks::<4>().0;
    let w6 = src[6 * blk..7 * blk].as_chunks::<4>().0;
    let w7 = src[7 * blk..8 * blk].as_chunks::<4>().0;
    debug_assert_eq!(w0.len(), BW);

    for j in 0..32 {
        let bit_pos = j * BW;
        let wi = bit_pos >> 5;
        let bo = bit_pos & 31;
        if bo + BW <= 32 {
            out[j] = (u32::from_le_bytes(w0[wi]) >> bo) & mask;
            out[32 + j] = (u32::from_le_bytes(w1[wi]) >> bo) & mask;
            out[64 + j] = (u32::from_le_bytes(w2[wi]) >> bo) & mask;
            out[96 + j] = (u32::from_le_bytes(w3[wi]) >> bo) & mask;
            out[128 + j] = (u32::from_le_bytes(w4[wi]) >> bo) & mask;
            out[160 + j] = (u32::from_le_bytes(w5[wi]) >> bo) & mask;
            out[192 + j] = (u32::from_le_bytes(w6[wi]) >> bo) & mask;
            out[224 + j] = (u32::from_le_bytes(w7[wi]) >> bo) & mask;
        } else {
            let lsh = 32 - bo;
            out[j] = ((u32::from_le_bytes(w0[wi]) >> bo)
                | (u32::from_le_bytes(w0[wi + 1]) << lsh))
                & mask;
            out[32 + j] = ((u32::from_le_bytes(w1[wi]) >> bo)
                | (u32::from_le_bytes(w1[wi + 1]) << lsh))
                & mask;
            out[64 + j] = ((u32::from_le_bytes(w2[wi]) >> bo)
                | (u32::from_le_bytes(w2[wi + 1]) << lsh))
                & mask;
            out[96 + j] = ((u32::from_le_bytes(w3[wi]) >> bo)
                | (u32::from_le_bytes(w3[wi + 1]) << lsh))
                & mask;
            out[128 + j] = ((u32::from_le_bytes(w4[wi]) >> bo)
                | (u32::from_le_bytes(w4[wi + 1]) << lsh))
                & mask;
            out[160 + j] = ((u32::from_le_bytes(w5[wi]) >> bo)
                | (u32::from_le_bytes(w5[wi + 1]) << lsh))
                & mask;
            out[192 + j] = ((u32::from_le_bytes(w6[wi]) >> bo)
                | (u32::from_le_bytes(w6[wi + 1]) << lsh))
                & mask;
            out[224 + j] = ((u32::from_le_bytes(w7[wi]) >> bo)
                | (u32::from_le_bytes(w7[wi + 1]) << lsh))
                & mask;
        }
    }
}

#[inline]
fn bitunpack_u32_tail(bytes: &[u8], bit_width: u8, out: &mut [u32]) {
    if out.is_empty() {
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
            acc |= (bytes[idx] as u64) << bits;
            bits += 8;
            idx += 1;
        }
        *slot = (acc & mask) as u32;
        acc >>= bw;
        bits -= bw;
    }
}

#[inline]
fn unpack_u32_slice_const<const BW: usize>(bytes: &[u8], out: &mut [u32]) {
    let tile_bytes = 32 * BW;
    let (tiles, tail) = out.as_chunks_mut::<256>();
    for (ti, tile) in tiles.iter_mut().enumerate() {
        unpack_tile256_u32_const::<BW>(&bytes[ti * tile_bytes..], tile);
    }
    if !tail.is_empty() {
        bitunpack_u32_tail(&bytes[tiles.len() * tile_bytes..], BW as u8, tail);
    }
}

macro_rules! dispatch_bw32 {
    ($bw:expr, $func:ident, $($arg:expr),+ $(,)?) => {
        match $bw {
            1 => $func::<1>($($arg),+),
            2 => $func::<2>($($arg),+),
            3 => $func::<3>($($arg),+),
            4 => $func::<4>($($arg),+),
            5 => $func::<5>($($arg),+),
            6 => $func::<6>($($arg),+),
            7 => $func::<7>($($arg),+),
            8 => $func::<8>($($arg),+),
            9 => $func::<9>($($arg),+),
            10 => $func::<10>($($arg),+),
            11 => $func::<11>($($arg),+),
            12 => $func::<12>($($arg),+),
            13 => $func::<13>($($arg),+),
            14 => $func::<14>($($arg),+),
            15 => $func::<15>($($arg),+),
            16 => $func::<16>($($arg),+),
            17 => $func::<17>($($arg),+),
            18 => $func::<18>($($arg),+),
            19 => $func::<19>($($arg),+),
            20 => $func::<20>($($arg),+),
            21 => $func::<21>($($arg),+),
            22 => $func::<22>($($arg),+),
            23 => $func::<23>($($arg),+),
            24 => $func::<24>($($arg),+),
            25 => $func::<25>($($arg),+),
            26 => $func::<26>($($arg),+),
            27 => $func::<27>($($arg),+),
            28 => $func::<28>($($arg),+),
            29 => $func::<29>($($arg),+),
            30 => $func::<30>($($arg),+),
            31 => $func::<31>($($arg),+),
            32 => $func::<32>($($arg),+),
            _ => unreachable!("u32 bit_width validated in 1..=32"),
        }
    };
}

/// Fast const-specialized 256-element tiled `u32` bit-unpacker for dictionary-encoded string IDs!
pub fn bitunpack_u32_fast(bytes: &[u8], bit_width: u8, count: usize) -> Result<Vec<u32>> {
    if count == 0 {
        return Ok(Vec::new());
    }
    if bit_width > 32 {
        return Err(DbError::Codec(format!(
            "invalid u32 bit_width {bit_width}"
        )));
    }
    if count > 16_777_216 {
        return Err(DbError::Codec("bitunpack_u32 count exceeds cap".into()));
    }
    if bit_width == 0 {
        return Ok(vec![0u32; count]);
    }
    let total_bits = count
        .checked_mul(bit_width as usize)
        .ok_or_else(|| DbError::Codec("bitunpack_u32 bit count overflow".into()))?;
    let needed_bytes = total_bits.div_ceil(8);
    if bytes.len() < needed_bytes {
        return Err(DbError::Codec("truncated bitpacked u32 buffer".into()));
    }
    #[cfg(feature = "full")]
    if matches!(bit_width, 1 | 2 | 4 | 8 | 12 | 16 | 32) {
        let mut out = vec![0u32; count];
        let unpacked =
            crate::codec::simd_arch::simd_unpack_u32_fastlanes(bytes, bit_width, &mut out);
        debug_assert_eq!(unpacked, count);
        return Ok(out);
    }
    let mut out = vec![0u32; count];
    dispatch_bw32!(bit_width, unpack_u32_slice_const, bytes, &mut out);
    Ok(out)
}

/// Zero-allocation SIMD-accelerated `u32` bit-unpacking directly into caller buffer `out`.
/// Uses hardware AVX2 / NEON FastLanes kernels for common widths (`1, 2, 4, 8, 12, 16, 32`)
/// and exact scalar bit-unpacking for all arbitrary widths `0..=32`.
#[inline]
pub fn bitunpack_u32_into(bytes: &[u8], bit_width: u8, out: &mut [u32]) -> Result<usize> {
    if bit_width > 32 {
        return Err(DbError::Codec(format!(
            "invalid u32 bit_width {bit_width}"
        )));
    }
    if out.is_empty() {
        return Ok(0);
    }
    if bit_width == 0 {
        out.fill(0);
        return Ok(out.len());
    }
    let total_bits = out
        .len()
        .checked_mul(bit_width as usize)
        .ok_or_else(|| DbError::Codec("bitunpack_u32 bit count overflow".into()))?;
    let needed_bytes = total_bits.div_ceil(8);
    if bytes.len() < needed_bytes {
        return Err(DbError::Codec("truncated bitpacked u32 buffer".into()));
    }
    #[cfg(feature = "full")]
    {
        Ok(crate::codec::simd_arch::simd_unpack_u32_fastlanes(
            bytes, bit_width, out,
        ))
    }
    #[cfg(not(feature = "full"))]
    {
        dispatch_bw32!(bit_width, unpack_u32_slice_const, bytes, out);
        Ok(out.len())
    }
}

/// Hardware SIMD inclusive wrapping `u64` delta prefix-sum (`out[i] = init + sum(deltas[0..=i])`).
#[inline]
pub fn delta_prefix_sum_u64(deltas: &[u64], init: u64, out: &mut [u64]) {
    #[cfg(feature = "full")]
    {
        crate::codec::simd_arch::simd_delta_prefix_sum_u64_hw(deltas, init, out);
    }
    #[cfg(not(feature = "full"))]
    {
        let mut acc = init;
        for (d, o) in deltas.iter().zip(out.iter_mut()) {
            acc = acc.wrapping_add(*d);
            *o = acc;
        }
    }
}

/// Fast bit-unpacking directly into `Vec<u32>` for dictionary-encoded columnar string IDs!
#[inline]
pub fn bitunpack_u32(bytes: &[u8], bit_width: u8, count: usize) -> Result<Vec<u32>> {
    bitunpack_u32_fast(bytes, bit_width, count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zigzag_and_varint() {
        for v in [0i64, 1, -1, 2, -2, 127, -128, 1_000_000, -1_000_000, i64::MAX, i64::MIN] {
            assert_eq!(zigzag_decode(zigzag_encode(v)), v);
            let mut buf = Vec::new();
            encode_i64(v, &mut buf);
            let mut pos = 0;
            assert_eq!(decode_i64(&buf, &mut pos).unwrap(), v);
            assert_eq!(pos, buf.len());
        }
    }

    #[test]
    fn test_bitpack_all_widths() {
        for w in [0u8, 1, 3, 7, 8, 13, 31, 53, 63, 64] {
            let max = if w == 0 {
                0
            } else if w == 64 {
                u64::MAX
            } else {
                (1u64 << w) - 1
            };
            let vals: Vec<u64> = (0..100)
                .map(|i| if max == 0 { 0 } else { (i * 2654435761) & max })
                .collect();
            let packed = bitpack_u64(&vals, w);
            let unpacked = bitunpack_u64(&packed, w, vals.len()).unwrap();
            assert_eq!(vals, unpacked, "failed at bit_width={w}");
        }
    }

    #[test]
    fn test_fastlanes_const_bw_u64_all_widths_0_to_64() {
        let lengths = [0usize, 1, 7, 63, 64, 65, 255, 256, 257, 512, 513, 1037];
        for w in 0u8..=64 {
            let max = if w == 0 {
                0u64
            } else if w == 64 {
                u64::MAX
            } else {
                (1u64 << w) - 1
            };
            for &len in &lengths {
                let mut state = 0x9E37_79B9_7F4A_7C15u64 ^ ((w as u64) << 32) ^ (len as u64);
                let mut vals = Vec::with_capacity(len);
                for i in 0..len {
                    state = state
                        .wrapping_mul(6_364_136_223_846_793_005)
                        .wrapping_add(1_442_695_040_888_963_407);
                    let v = match i {
                        0 => 0,
                        1 => max,
                        2 => max & 0xAAAA_AAAA_AAAA_AAAA,
                        3 => max & 0x5555_5555_5555_5555,
                        _ => state & max,
                    };
                    vals.push(v);
                }
                let packed = bitpack_u64(&vals, w);
                let fast = bitunpack_u64_fast(&packed, w, len).unwrap();
                assert_eq!(fast, vals, "bitunpack_u64_fast mismatch bw={w} len={len}");
                assert_eq!(
                    bitunpack_u64(&packed, w, len).unwrap(),
                    vals,
                    "bitunpack_u64 mismatch bw={w} len={len}"
                );

                // Partial unpack directly into stack/caller buffer
                let mut partial = vec![0xDEAD_BEEFu64; len];
                bitunpack_u64_partial(&packed, w, len, &mut partial).unwrap();
                assert_eq!(partial, vals, "bitunpack_u64_partial mismatch bw={w} len={len}");

                // Direct 256-element tile unpack on exact tiles
                if len >= 256 {
                    let mut tile = [0u64; 256];
                    let consumed = bitunpack_u64_tile256(&packed, w, &mut tile).unwrap();
                    assert_eq!(consumed, 32 * (w as usize));
                    assert_eq!(
                        &tile[..],
                        &vals[..256],
                        "bitunpack_u64_tile256 tile 0 mismatch bw={w} len={len}"
                    );
                    if len >= 512 {
                        let consumed2 =
                            bitunpack_u64_tile256(&packed[consumed..], w, &mut tile).unwrap();
                        assert_eq!(consumed2, 32 * (w as usize));
                        assert_eq!(
                            &tile[..],
                            &vals[256..512],
                            "bitunpack_u64_tile256 tile 1 mismatch bw={w} len={len}"
                        );
                    }
                }

                // O(1) random-access single-element unpack including last element (buffer end edge!)
                for idx in [0usize, 1, 7, 63, 64, 255, 256, len.saturating_sub(2), len.saturating_sub(1)]
                {
                    if idx < len {
                        assert_eq!(
                            bitunpack_u64_one(&packed, w, idx),
                            vals[idx],
                            "bitunpack_u64_one mismatch bw={w} len={len} idx={idx}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn test_fastlanes_const_bw_u32_all_widths_0_to_32() {
        let lengths = [0usize, 1, 7, 31, 32, 33, 255, 256, 257, 512, 1037];
        for w in 0u8..=32 {
            let max = if w == 0 {
                0u32
            } else if w == 32 {
                u32::MAX
            } else {
                (1u32 << w) - 1
            };
            for &len in &lengths {
                let mut state = 0xCAFE_BABE_1234_5678u64 ^ ((w as u64) << 24) ^ (len as u64);
                let mut vals_u32 = Vec::with_capacity(len);
                let mut vals_u64 = Vec::with_capacity(len);
                for i in 0..len {
                    state = state
                        .wrapping_mul(6_364_136_223_846_793_005)
                        .wrapping_add(1_442_695_040_888_963_407);
                    let v = match i {
                        0 => 0,
                        1 => max,
                        2 => max & 0xAAAA_AAAA,
                        3 => max & 0x5555_5555,
                        _ => (state as u32) & max,
                    };
                    vals_u32.push(v);
                    vals_u64.push(v as u64);
                }
                let packed = bitpack_u64(&vals_u64, w);
                let got = bitunpack_u32_fast(&packed, w, len).unwrap();
                assert_eq!(got, vals_u32, "bitunpack_u32_fast mismatch bw={w} len={len}");
                assert_eq!(bitunpack_u32(&packed, w, len).unwrap(), vals_u32);
            }
        }
    }

    #[test]
    fn test_bitunpack_error_handling() {
        let mut tile = [0u64; 256];
        assert!(bitunpack_u64_tile256(&[], 65, &mut tile).is_err());
        assert!(bitunpack_u64_tile256(&[0u8; 31], 1, &mut tile).is_err());
        assert_eq!(bitunpack_u64_tile256(&[], 0, &mut tile).unwrap(), 0);
        assert!(bitunpack_u64_fast(&[], 65, 1).is_err());
        assert!(bitunpack_u64_fast(&[0u8; 3], 13, 10).is_err());
        assert!(bitunpack_u32_fast(&[], 33, 1).is_err());
        assert!(bitunpack_u32_fast(&[0u8; 3], 13, 10).is_err());
    }
}
