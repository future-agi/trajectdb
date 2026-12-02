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

/// Unpack `count` integers of `bit_width` bits each.
pub fn bitunpack_u64(bytes: &[u8], bit_width: u8, count: usize) -> Result<Vec<u64>> {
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
    let mask: u128 = (1u128 << bit_width) - 1;
    let mut out = Vec::with_capacity(count);
    let mut acc: u128 = 0;
    let mut bits: u32 = 0;
    let mut idx = 0usize;

    for _ in 0..count {
        while bits < bit_width as u32 {
            acc |= (bytes[idx] as u128) << bits;
            bits += 8;
            idx += 1;
        }
        out.push((acc & mask) as u64);
        acc >>= bit_width as u32;
        bits -= bit_width as u32;
    }
    Ok(out)
}

/// Fast bit-unpacking directly into `Vec<u32>` for dictionary-encoded columnar string IDs!
pub fn bitunpack_u32(bytes: &[u8], bit_width: u8, count: usize) -> Result<Vec<u32>> {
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
    if bit_width == 8 {
        return Ok(bytes[..count].iter().map(|&b| b as u32).collect());
    }
    if bit_width == 16 {
        let mut out = Vec::with_capacity(count);
        for c in bytes[..count * 2].as_chunks::<2>().0 {
            out.push(u16::from_le_bytes(*c) as u32);
        }
        return Ok(out);
    }
    let mask: u64 = if bit_width == 32 {
        u32::MAX as u64
    } else {
        (1u64 << bit_width) - 1
    };
    let mut out = Vec::with_capacity(count);
    let mut acc: u64 = 0;
    let mut bits: u32 = 0;
    let mut idx = 0usize;
    let bw = bit_width as u32;
    for _ in 0..count {
        while bits < bw {
            acc |= (bytes[idx] as u64) << bits;
            bits += 8;
            idx += 1;
        }
        out.push((acc & mask) as u32);
        acc >>= bw;
        bits -= bw;
    }
    Ok(out)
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
}
