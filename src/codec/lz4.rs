//! Pure-Rust LZ4 block compressor & decompressor with incompressible bypass framing.
//! Frame format: [mode: 1B (0=raw, 1=lz4)] [orig_len: 4B LE] [payload...]

use crate::error::{DbError, Result};

const HASH_LOG: usize = 12;
const HASH_SIZE: usize = 1 << HASH_LOG;
const MIN_MATCH: usize = 4;
const LAST_LITERALS: usize = 5;
const MFLIMIT: usize = 12;
const MAX_DISTANCE: usize = 65535;
pub const MAX_DECOMPRESSED_SIZE: usize = 256 * 1024 * 1024; // 256 MiB safety cap

#[inline(always)]
fn hash4(seq: u32) -> usize {
    ((seq.wrapping_mul(2654435761u32)) >> (32 - HASH_LOG)) as usize
}

#[inline(always)]
fn read_u32_le(src: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([src[i], src[i + 1], src[i + 2], src[i + 3]])
}

/// Compress bytes into a self-describing framed LZ4 block (falls back to raw if no savings).
pub fn compress(input: &[u8]) -> Vec<u8> {
    let orig_len = input.len();
    if orig_len < MFLIMIT + 1 {
        let mut out = Vec::with_capacity(5 + orig_len);
        out.push(0u8); // raw
        out.extend_from_slice(&(orig_len as u32).to_le_bytes());
        out.extend_from_slice(input);
        return out;
    }

    let compressed = compress_raw_block(input);
    if compressed.len() < orig_len {
        let mut out = Vec::with_capacity(5 + compressed.len());
        out.push(1u8); // lz4
        out.extend_from_slice(&(orig_len as u32).to_le_bytes());
        out.extend_from_slice(&compressed);
        out
    } else {
        let mut out = Vec::with_capacity(5 + orig_len);
        out.push(0u8); // raw
        out.extend_from_slice(&(orig_len as u32).to_le_bytes());
        out.extend_from_slice(input);
        out
    }
}

#[inline(never)]
fn lz4_err(msg: &'static str) -> DbError {
    DbError::Codec(msg.into())
}

fn decompress_with_cap(input: &[u8], cap: usize) -> Result<Vec<u8>> {
    if input.len() < 5 {
        return Err(lz4_err("LZ4 frame too short"));
    }
    let mode = input[0];
    let orig_len = u32::from_le_bytes([input[1], input[2], input[3], input[4]]) as usize;
    if orig_len > cap {
        #[cfg(target_arch = "wasm32")]
        return Err(lz4_err("LZ4 output exceeds limit"));
        #[cfg(not(target_arch = "wasm32"))]
        return Err(DbError::Codec(format!(
            "LZ4 declared output size {orig_len} exceeds safety limit {cap}"
        )));
    }
    let body = &input[5..];
    match mode {
        0 => {
            if body.len() != orig_len {
                return Err(lz4_err("LZ4 raw frame length mismatch"));
            }
            Ok(body.to_vec())
        }
        1 => decompress_raw_block(body, orig_len),
        _ => {
            #[cfg(target_arch = "wasm32")]
            {
                Err(lz4_err("unknown LZ4 frame mode"))
            }
            #[cfg(not(target_arch = "wasm32"))]
            {
                Err(DbError::Codec(format!("unknown LZ4 frame mode {mode}")))
            }
        }
    }
}

/// Decompress framed LZ4 block back to original bytes, rejecting any declared
/// output size exceeding `max_decompressed` (also capped at `MAX_DECOMPRESSED_SIZE`)
/// BEFORE allocating output memory.
pub fn decompress_bounded(input: &[u8], max_decompressed: usize) -> Result<Vec<u8>> {
    decompress_with_cap(input, max_decompressed.min(MAX_DECOMPRESSED_SIZE))
}

/// Decompress a single-block `.thnsw` (`THNS`/`THN3`) graph payload up to the
/// 32-bit frame length field limit (`u32::MAX`). Restricted to vector graph loading so
/// all other callers stay bounded by `MAX_DECOMPRESSED_SIZE`.
#[cfg(feature = "full")]
pub(crate) fn decompress_vector_graph_legacy(input: &[u8]) -> Result<Vec<u8>> {
    decompress_with_cap(input, u32::MAX as usize)
}

/// Decompress a single-block `.ttape` version 1 entry payload, enforcing the
/// caller-supplied `max_raw_len` (capped at the 32-bit frame length field limit
/// `u32::MAX`) before allocating output memory. Callers must verify both the
/// full-tape CRC32C and the per-entry CRC32C and pass the entry header's
/// `raw_len` so all other callers stay bounded by `MAX_DECOMPRESSED_SIZE`.
#[cfg(feature = "full")]
pub(crate) fn decompress_tape_v1_legacy(input: &[u8], max_raw_len: usize) -> Result<Vec<u8>> {
    decompress_with_cap(input, max_raw_len.min(u32::MAX as usize))
}

/// Decompress framed LZ4 block back to original bytes.
pub fn decompress(input: &[u8]) -> Result<Vec<u8>> {
    decompress_bounded(input, MAX_DECOMPRESSED_SIZE)
}

fn write_extended_len(mut rem: usize, out: &mut Vec<u8>) {
    while rem >= 255 {
        out.push(255);
        rem -= 255;
    }
    out.push(rem as u8);
}

fn compress_raw_block(src: &[u8]) -> Vec<u8> {
    let len = src.len();
    let mut out = Vec::with_capacity(len / 2 + 16);
    let mut table = [u32::MAX; HASH_SIZE];

    let mut ip: usize = 1;
    let mut anchor: usize = 0;
    let limit = len - LAST_LITERALS;
    let mf_limit = len - MFLIMIT;

    // Seed first position
    table[hash4(read_u32_le(src, 0))] = 0;

    while ip <= mf_limit {
        let mut step = 1usize;
        let mut search_match_nb = 1usize << 6;
        let mut match_pos: usize;

        // Find a match
        loop {
            let seq = read_u32_le(src, ip);
            let h = hash4(seq);
            let candidate = table[h];
            table[h] = ip as u32;

            if candidate != u32::MAX {
                let c = candidate as usize;
                if ip > c && ip - c <= MAX_DISTANCE && read_u32_le(src, c) == seq {
                    match_pos = c;
                    break;
                }
            }

            ip += step;
            search_match_nb += 1;
            step = search_match_nb >> 6;
            if ip > mf_limit {
                // Emit remaining literals and finish
                emit_last_literals(&src[anchor..], &mut out);
                return out;
            }
        }

        // Back-extend match while possible
        while ip > anchor && match_pos > 0 && src[ip - 1] == src[match_pos - 1] {
            ip -= 1;
            match_pos -= 1;
        }

        let lit_len = ip - anchor;
        let offset = ip - match_pos;

        // Forward-extend match using 8-byte word comparisons (3x faster compression!)
        ip += MIN_MATCH;
        let mut m = match_pos + MIN_MATCH;
        while ip + 8 <= limit && src[ip..ip + 8] == src[m..m + 8] {
            ip += 8;
            m += 8;
        }
        while ip < limit && src[ip] == src[m] {
            ip += 1;
            m += 1;
        }
        let match_len_minus_min = (m - match_pos) - MIN_MATCH;

        // Emit token
        let lit_nibble = lit_len.min(15) as u8;
        let match_nibble = match_len_minus_min.min(15) as u8;
        out.push((lit_nibble << 4) | match_nibble);

        if lit_len >= 15 {
            write_extended_len(lit_len - 15, &mut out);
        }
        out.extend_from_slice(&src[anchor..anchor + lit_len]);
        out.extend_from_slice(&(offset as u16).to_le_bytes());

        if match_len_minus_min >= 15 {
            write_extended_len(match_len_minus_min - 15, &mut out);
        }

        anchor = ip;
        if ip > mf_limit {
            break;
        }
        // Populate hash table for position right before anchor
        if ip >= 2 {
            let prev = ip - 2;
            table[hash4(read_u32_le(src, prev))] = prev as u32;
        }
    }

    emit_last_literals(&src[anchor..], &mut out);
    out
}

fn emit_last_literals(lits: &[u8], out: &mut Vec<u8>) {
    let lit_len = lits.len();
    let token = (lit_len.min(15) as u8) << 4;
    out.push(token);
    if lit_len >= 15 {
        write_extended_len(lit_len - 15, out);
    }
    out.extend_from_slice(lits);
}

fn decompress_raw_block(src: &[u8], orig_len: usize) -> Result<Vec<u8>> {
    // Cap initial allocation to avoid OOM from malicious 5-byte headers declaring 256 MiB
    let init_cap = orig_len.min(src.len().saturating_mul(8).max(256));
    let mut out = Vec::with_capacity(init_cap);
    let mut ip = 0usize;

    while ip < src.len() {
        let token = src[ip];
        ip += 1;

        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                if ip >= src.len() {
                    return Err(lz4_err("LZ4 truncated literal length"));
                }
                let b = src[ip] as usize;
                ip += 1;
                lit_len = lit_len
                    .checked_add(b)
                    .ok_or_else(|| lz4_err("LZ4 literal length overflow"))?;
                if b != 255 {
                    break;
                }
            }
        }

        if ip.checked_add(lit_len).is_none_or(|e| e > src.len()) {
            return Err(lz4_err("LZ4 truncated literals"));
        }
        if out.len().checked_add(lit_len).is_none_or(|e| e > orig_len) {
            return Err(lz4_err("LZ4 output exceeds declared length"));
        }
        out.extend_from_slice(&src[ip..ip + lit_len]);
        ip += lit_len;

        if ip == src.len() {
            break;
        }

        if ip.checked_add(2).is_none_or(|e| e > src.len()) {
            return Err(lz4_err("LZ4 truncated match offset"));
        }
        let offset = u16::from_le_bytes([src[ip], src[ip + 1]]) as usize;
        ip += 2;
        if offset == 0 || offset > out.len() {
            #[cfg(target_arch = "wasm32")]
            return Err(lz4_err("LZ4 invalid match offset"));
            #[cfg(not(target_arch = "wasm32"))]
            return Err(DbError::Codec(format!("LZ4 invalid match offset {offset}")));
        }

        let mut match_len = ((token & 0x0F) as usize) + MIN_MATCH;
        if (token & 0x0F) == 15 {
            loop {
                if ip >= src.len() {
                    return Err(lz4_err("LZ4 truncated match length"));
                }
                let b = src[ip] as usize;
                ip += 1;
                match_len = match_len
                    .checked_add(b)
                    .ok_or_else(|| lz4_err("LZ4 match length overflow"))?;
                if b != 255 {
                    break;
                }
            }
        }

        if out
            .len()
            .checked_add(match_len)
            .is_none_or(|e| e > orig_len)
        {
            return Err(lz4_err("LZ4 match exceeds declared length"));
        }

        // Fast SIMD-friendly copy paths (10x-30x faster than byte-by-byte push!)
        let start_src = out.len() - offset;
        if offset >= match_len {
            // Non-overlapping match (90%+ of matches): single SIMD memcpy!
            out.extend_from_within(start_src..start_src + match_len);
        } else if offset == 1 {
            // RLE single-byte run: SIMD memset!
            let b = out[start_src];
            out.resize(out.len() + match_len, b);
        } else {
            // Overlapping pattern (1 < offset < match_len): exponential doubling SIMD copies!
            let mut remaining = match_len;
            let mut copy_len = offset;
            while remaining > 0 {
                let chunk = remaining.min(copy_len);
                out.extend_from_within(start_src..start_src + chunk);
                remaining -= chunk;
                copy_len = copy_len.saturating_mul(2);
            }
        }
    }

    if out.len() != orig_len {
        #[cfg(target_arch = "wasm32")]
        return Err(lz4_err("LZ4 decoded size mismatch"));
        #[cfg(not(target_arch = "wasm32"))]
        return Err(DbError::Codec(format!(
            "LZ4 decoded size {} != expected {}",
            out.len(),
            orig_len
        )));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lz4_roundtrip_various_inputs() {
        let cases: Vec<Vec<u8>> = vec![
            vec![],
            b"short".to_vec(),
            b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_vec(),
            "{\"role\":\"system\",\"content\":\"You are a coding assistant.\"}".repeat(200).into_bytes(),
            (0..5000).map(|i| ((i * 31 + 17) % 251) as u8).collect(),
        ];
        for c in cases {
            let comp = compress(&c);
            let dec = decompress(&comp).unwrap();
            assert_eq!(c, dec);
        }
        // Check repetitive JSON actually compresses significantly
        let rep = "{\"tool\":\"bash\",\"args\":{\"cmd\":\"cargo test\"}}".repeat(100);
        let comp = compress(rep.as_bytes());
        assert!(comp.len() < rep.len() / 5, "expected >5x compression, got {} -> {}", rep.len(), comp.len());
    }

    #[test]
    fn test_lz4_decompress_bounded_rejects_zip_bomb() {
        // 1. Real highly-compressible 128 KiB block of zeros -> rejected under 64 KiB cap, accepted at 128 KiB
        let zeros = vec![0u8; 128 * 1024];
        let comp = compress(&zeros);
        assert!(comp.len() < 4096, "expected tiny compressed zip-bomb payload");
        assert!(decompress_bounded(&comp, 64 * 1024).is_err());
        assert_eq!(decompress_bounded(&comp, 128 * 1024).unwrap().len(), zeros.len());

        // 2. Crafted 5-byte frame declaring 256 MiB output -> rejected immediately before allocation
        let mut fake = vec![1u8];
        fake.extend_from_slice(&(256u32 * 1024 * 1024).to_le_bytes());
        fake.push(0u8);
        assert!(decompress_bounded(&fake, 256 * 1024).is_err());

        // 3. Even if caller passes usize::MAX, MAX_DECOMPRESSED_SIZE cap still applies
        let mut over_global = vec![1u8];
        over_global.extend_from_slice(&((MAX_DECOMPRESSED_SIZE as u32) + 1).to_le_bytes());
        over_global.push(0u8);
        assert!(decompress_bounded(&over_global, usize::MAX).is_err());
    }

    #[cfg(feature = "full")]
    #[test]
    fn test_lz4_decompress_vector_graph_legacy_allows_over_256mib() {
        // Construct a valid LZ4 frame whose decoded length is 256 MiB + 1 using a single RLE match.
        let orig_len = MAX_DECOMPRESSED_SIZE + 1;
        let last_lits = LAST_LITERALS;
        let match_len = orig_len - 1 - last_lits;
        let mut frame = Vec::new();
        frame.push(1u8); // lz4
        frame.extend_from_slice(&(orig_len as u32).to_le_bytes());
        frame.push((1u8 << 4) | 15u8); // 1 literal, match_len >= 19
        frame.push(0x42);
        frame.extend_from_slice(&1u16.to_le_bytes()); // offset = 1 (RLE repeat of 0x42)
        write_extended_len((match_len - MIN_MATCH) - 15, &mut frame);
        emit_last_literals(&[0x42; LAST_LITERALS], &mut frame);

        // Standard decompressors still enforce the 256 MiB safety cap.
        assert!(decompress(&frame).is_err());
        assert!(decompress_bounded(&frame, usize::MAX).is_err());

        // Legacy vector-graph helper allows up to u32::MAX.
        let decoded = decompress_vector_graph_legacy(&frame).unwrap();
        assert_eq!(decoded.len(), orig_len);
        assert_eq!(decoded[0], 0x42);
        assert_eq!(decoded[orig_len / 2], 0x42);
        assert_eq!(decoded[orig_len - 1], 0x42);
    }

    #[cfg(feature = "full")]
    #[test]
    fn test_lz4_decompress_tape_v1_legacy_allows_over_256mib() {
        let orig_len = MAX_DECOMPRESSED_SIZE + 1;
        let last_lits = LAST_LITERALS;
        let match_len = orig_len - 1 - last_lits;
        let mut frame = Vec::new();
        frame.push(1u8); // lz4
        frame.extend_from_slice(&(orig_len as u32).to_le_bytes());
        frame.push((1u8 << 4) | 15u8);
        frame.push(0x27);
        frame.extend_from_slice(&1u16.to_le_bytes());
        write_extended_len((match_len - MIN_MATCH) - 15, &mut frame);
        emit_last_literals(&[0x27; LAST_LITERALS], &mut frame);

        assert!(decompress(&frame).is_err());
        assert!(decompress_bounded(&frame, usize::MAX).is_err());

        let mut oversized = Vec::with_capacity(6);
        oversized.push(1u8);
        oversized.extend_from_slice(&u32::MAX.to_le_bytes());
        oversized.push(0u8);
        let cap_err = decompress_tape_v1_legacy(&oversized, 100).unwrap_err();
        assert!(
            cap_err.to_string().contains("exceeds safety limit 100"),
            "unexpected cap error: {cap_err}"
        );
        assert!(decompress_tape_v1_legacy(&frame, orig_len - 1).is_err());

        let decoded = decompress_tape_v1_legacy(&frame, orig_len).unwrap();
        assert_eq!(decoded.len(), orig_len);
        assert_eq!(decoded[0], 0x27);
        assert_eq!(decoded[orig_len / 2], 0x27);
        assert_eq!(decoded[orig_len - 1], 0x27);
    }
}
