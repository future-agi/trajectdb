//! Pure-Rust **FSST (Fast Static Symbol Table)** lossless string compression
//! (Boncz, Neumann & Leis — VLDB 2020).
//!
//! - Up to **255 variable-length symbols** (`1..=8` bytes), trained in **3 fast passes** over a
//!   bounded sample (`<= 16 KiB`) so training is always sub-millisecond.
//! - Escape byte `0xFF` followed by 1 literal byte guarantees **100% lossless** encoding for
//!   arbitrary bytes and UTF-8.
//! - Deterministic greedy longest-match encoding ensures `a == b  <=>  compress(a) == compress(b)`,
//!   enabling **compressed-domain exact equality** (`fsst_block_eq_compressed`) without decompressing.
//! - `FsstBlock` (`FS01`) stores a `(N+1)` `u32` offset table for **O(1) random access**
//!   (`fsst_block_get_one`) and a CRC32C integrity trailer.

use std::collections::HashMap;

use crate::crypto::crc32c::crc32c;
use crate::error::{DbError, Result};

/// Escape byte indicating the next byte is a raw literal.
pub const FSST_ESCAPE: u8 = 0xFF;
/// Maximum number of symbols in an FSST table (`0..255`; `255` is reserved for escape).
pub const FSST_MAX_SYMBOLS: usize = 255;
/// Maximum byte length of a single FSST symbol.
pub const FSST_MAX_SYMBOL_LEN: usize = 8;
/// Target sample size in bytes for 3-pass table training.
const FSST_SAMPLE_TARGET: usize = 16_384;
/// Serialized `FsstBlock` magic bytes.
pub const FSST_BLOCK_MAGIC: &[u8; 4] = b"FS01";
/// Maximum string count allowed in a single `FsstBlock` (zip-bomb / DoS guard).
pub const MAX_FSST_STRINGS: usize = 4_194_304;
/// Global safety cap on decompressed bytes from an `FsstBlock` (256 MiB).
pub const MAX_FSST_DECOMPRESSED: usize = 256 * 1024 * 1024;

/// A single variable-length (`1..=8` bytes) FSST dictionary symbol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsstSymbol {
    pub bytes: [u8; FSST_MAX_SYMBOL_LEN],
    pub len: u8,
}

impl FsstSymbol {
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }
}

/// Fast Static Symbol Table (up to 255 symbols of `1..=8` bytes).
#[derive(Debug, Clone)]
pub struct FsstTable {
    symbols: Vec<FsstSymbol>,
    /// Single-byte symbol lookup (`FSST_ESCAPE` if absent).
    single_code: [u8; 256],
    /// Multi-byte symbol codes (`len >= 2`) grouped by first byte and sorted longest-first.
    multi_codes: Vec<u8>,
    first_start: [u16; 256],
    first_count: [u8; 256],
}

impl FsstTable {
    /// Create an empty FSST table (every byte is escaped).
    pub fn empty() -> Self {
        Self {
            symbols: Vec::new(),
            single_code: [FSST_ESCAPE; 256],
            multi_codes: Vec::new(),
            first_start: [0u16; 256],
            first_count: [0u8; 256],
        }
    }

    /// Build a table from validated `1..=8`-byte symbols (up to 255).
    pub fn from_symbols(mut symbols: Vec<FsstSymbol>) -> Self {
        symbols.truncate(FSST_MAX_SYMBOLS);
        let mut single_code = [FSST_ESCAPE; 256];
        let mut buckets: Vec<Vec<u8>> = vec![Vec::new(); 256];

        for (idx, sym) in symbols.iter().enumerate() {
            let code = idx as u8;
            if sym.len == 1 {
                single_code[sym.bytes[0] as usize] = code;
            } else if sym.len >= 2 {
                buckets[sym.bytes[0] as usize].push(code);
            }
        }

        let mut multi_codes = Vec::with_capacity(symbols.len());
        let mut first_start = [0u16; 256];
        let mut first_count = [0u8; 256];

        for b in 0..256 {
            let bucket = &mut buckets[b];
            // Sort longest-first so first match is guaranteed longest match
            bucket.sort_unstable_by(|&a, &c| {
                symbols[c as usize]
                    .len
                    .cmp(&symbols[a as usize].len)
                    .then_with(|| a.cmp(&c))
            });
            first_start[b] = multi_codes.len() as u16;
            first_count[b] = bucket.len() as u8;
            multi_codes.extend_from_slice(bucket);
        }

        Self {
            symbols,
            single_code,
            multi_codes,
            first_start,
            first_count,
        }
    }

    /// Number of symbols currently in the table (`0..=255`).
    #[inline]
    pub fn len(&self) -> usize {
        self.symbols.len()
    }

    /// Returns `true` if the table has no symbols.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.symbols.is_empty()
    }

    /// Access the table's symbols.
    #[inline]
    pub fn symbols(&self) -> &[FsstSymbol] {
        &self.symbols
    }

    #[inline]
    fn find_longest_match(&self, slice: &[u8]) -> Option<(u8, usize)> {
        let first = slice[0] as usize;
        let rem = slice.len();
        if rem >= 2 {
            let start = self.first_start[first] as usize;
            let count = self.first_count[first] as usize;
            for &code in &self.multi_codes[start..start + count] {
                let sym = &self.symbols[code as usize];
                let slen = sym.len as usize;
                if slen <= rem && slice[..slen] == sym.bytes[..slen] {
                    return Some((code, slen));
                }
            }
        }
        let sc = self.single_code[first];
        if sc != FSST_ESCAPE {
            Some((sc, 1))
        } else {
            None
        }
    }

    #[inline]
    fn code_bytes(&self, code: u16) -> ([u8; FSST_MAX_SYMBOL_LEN], u8) {
        if (code as usize) < self.symbols.len() {
            let s = self.symbols[code as usize];
            (s.bytes, s.len)
        } else {
            let mut buf = [0u8; FSST_MAX_SYMBOL_LEN];
            buf[0] = (code - 256) as u8;
            (buf, 1)
        }
    }

    #[inline]
    fn code_len(&self, code: u16) -> usize {
        if (code as usize) < self.symbols.len() {
            self.symbols[code as usize].len as usize
        } else {
            1
        }
    }

    /// Train an `FsstTable` in **3 fast passes** over a bounded sample of `strings`
    /// (building `1 -> 2 -> 4 -> 8` byte variable-length symbols).
    pub fn train(strings: &[&[u8]]) -> Self {
        if strings.is_empty() {
            return Self::empty();
        }

        // Build bounded evenly-spaced sample <= FSST_SAMPLE_TARGET bytes
        let total_bytes: usize = strings.iter().map(|s| s.len()).sum();
        if total_bytes == 0 {
            return Self::empty();
        }
        let mut sample: Vec<&[u8]> = Vec::new();
        let mut sampled_bytes = 0usize;
        if total_bytes <= FSST_SAMPLE_TARGET {
            for &s in strings {
                if !s.is_empty() {
                    sample.push(s);
                    sampled_bytes += s.len();
                }
            }
        } else {
            let stride = (strings.len() / 256).max(1);
            let mut idx = 0usize;
            while idx < strings.len() && sampled_bytes < FSST_SAMPLE_TARGET {
                let s = strings[idx];
                if !s.is_empty() {
                    let take = s.len().min(FSST_SAMPLE_TARGET - sampled_bytes);
                    sample.push(&s[..take]);
                    sampled_bytes += take;
                }
                idx += stride;
            }
        }

        let mut table = Self::empty();

        for pass in 0..3 {
            let mut count1 = [0u32; 512];
            let mut count2: HashMap<(u16, u16), u32> = HashMap::new();

            for &s in &sample {
                let mut i = 0usize;
                let mut prev_code: Option<u16> = None;
                while i < s.len() {
                    let (cur_code, step) = match table.find_longest_match(&s[i..]) {
                        Some((c, l)) => (c as u16, l),
                        None => (256 + s[i] as u16, 1),
                    };
                    count1[cur_code as usize] += 1;
                    if let Some(prev) = prev_code
                        && table.code_len(prev) + step <= FSST_MAX_SYMBOL_LEN
                    {
                        *count2.entry((prev, cur_code)).or_insert(0) += 1;
                    }
                    prev_code = Some(cur_code);
                    i += step;
                }
            }

            let mut candidates: HashMap<([u8; FSST_MAX_SYMBOL_LEN], u8), u64> = HashMap::new();
            for (c, &cnt) in count1.iter().enumerate() {
                if cnt == 0 {
                    continue;
                }
                let key = table.code_bytes(c as u16);
                let gain = (cnt as u64) * (key.1 as u64);
                let entry = candidates.entry(key).or_insert(0);
                if gain > *entry {
                    *entry = gain;
                }
            }

            let min_pair_count = if pass == 2 && sampled_bytes >= 512 { 2 } else { 1 };
            for (&(c1, c2), &cnt) in &count2 {
                if cnt < min_pair_count {
                    continue;
                }
                let (b1, l1) = table.code_bytes(c1);
                let (b2, l2) = table.code_bytes(c2);
                let total_len = (l1 as usize) + (l2 as usize);
                if total_len > FSST_MAX_SYMBOL_LEN {
                    continue;
                }
                let mut merged = [0u8; FSST_MAX_SYMBOL_LEN];
                merged[..l1 as usize].copy_from_slice(&b1[..l1 as usize]);
                merged[l1 as usize..total_len].copy_from_slice(&b2[..l2 as usize]);
                let gain = (cnt as u64) * (total_len as u64);
                *candidates.entry((merged, total_len as u8)).or_insert(0) += gain;
            }

            let mut ranked: Vec<(([u8; FSST_MAX_SYMBOL_LEN], u8), u64)> =
                candidates.into_iter().collect();
            ranked.sort_unstable_by(|a, b| {
                b.1.cmp(&a.1)
                    .then_with(|| b.0.1.cmp(&a.0.1))
                    .then_with(|| a.0.0.cmp(&b.0.0))
            });

            let next_syms: Vec<FsstSymbol> = ranked
                .into_iter()
                .take(FSST_MAX_SYMBOLS)
                .map(|((bytes, len), _)| FsstSymbol { bytes, len })
                .collect();
            table = Self::from_symbols(next_syms);
        }

        table
    }

    /// Compress a single string/byte slice deterministically using greedy longest-match.
    pub fn compress_str(&self, input: &[u8]) -> Vec<u8> {
        if input.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(input.len());
        let mut i = 0usize;
        while i < input.len() {
            if let Some((code, step)) = self.find_longest_match(&input[i..]) {
                out.push(code);
                i += step;
            } else {
                out.push(FSST_ESCAPE);
                out.push(input[i]);
                i += 1;
            }
        }
        out
    }

    /// Decompress an FSST-encoded byte slice, validating output length `<= max_len`.
    pub fn decompress_str(&self, code: &[u8], max_len: usize) -> Result<Vec<u8>> {
        if code.is_empty() {
            return Ok(Vec::new());
        }
        // FSST expands each code byte by at most 8x
        let est_cap = code.len().saturating_mul(2).min(max_len);
        let mut out = Vec::with_capacity(est_cap);
        let mut i = 0usize;
        while i < code.len() {
            let b = code[i];
            i += 1;
            if b == FSST_ESCAPE {
                if i >= code.len() {
                    return Err(DbError::Codec("truncated FSST escape byte".into()));
                }
                if out.len() >= max_len {
                    return Err(DbError::Codec(format!(
                        "FSST decoded string exceeds max_len {max_len}"
                    )));
                }
                out.push(code[i]);
                i += 1;
            } else {
                let sym = self.symbols.get(b as usize).ok_or_else(|| {
                    DbError::Codec(format!("FSST invalid symbol code {b}"))
                })?;
                let slen = sym.len as usize;
                if out.len().checked_add(slen).is_none_or(|e| e > max_len) {
                    return Err(DbError::Codec(format!(
                        "FSST decoded string exceeds max_len {max_len}"
                    )));
                }
                out.extend_from_slice(&sym.bytes[..slen]);
            }
        }
        Ok(out)
    }

    /// Serialize the symbol table bytes (`[count: 1B]([len: 1B][bytes: len])*`).
    pub fn serialize(&self, out: &mut Vec<u8>) {
        out.push(self.symbols.len() as u8);
        for sym in &self.symbols {
            out.push(sym.len);
            out.extend_from_slice(&sym.bytes[..sym.len as usize]);
        }
    }

    /// Deserialize a symbol table starting at `src[*pos]`, advancing `*pos`.
    pub fn deserialize(src: &[u8], pos: &mut usize) -> Result<Self> {
        if *pos >= src.len() {
            return Err(DbError::Codec("truncated FSST table count".into()));
        }
        let count = src[*pos] as usize;
        *pos += 1;
        if count > FSST_MAX_SYMBOLS {
            return Err(DbError::Codec("FSST table count exceeds 255".into()));
        }
        let mut symbols = Vec::with_capacity(count);
        for _ in 0..count {
            if *pos >= src.len() {
                return Err(DbError::Codec("truncated FSST symbol len".into()));
            }
            let slen = src[*pos] as usize;
            *pos += 1;
            if slen == 0 || slen > FSST_MAX_SYMBOL_LEN {
                return Err(DbError::Codec(format!("invalid FSST symbol len {slen}")));
            }
            let end = (*pos)
                .checked_add(slen)
                .ok_or_else(|| DbError::Codec("FSST symbol offset overflow".into()))?;
            if end > src.len() {
                return Err(DbError::Codec("truncated FSST symbol bytes".into()));
            }
            let mut bytes = [0u8; FSST_MAX_SYMBOL_LEN];
            bytes[..slen].copy_from_slice(&src[*pos..end]);
            *pos = end;
            symbols.push(FsstSymbol {
                bytes,
                len: slen as u8,
            });
        }
        Ok(Self::from_symbols(symbols))
    }
}

/// Zero-copy parsed view over a serialized `FS01` `FsstBlock` supporting O(1) random access
/// and compressed-domain exact equality.
#[derive(Debug, Clone)]
pub struct FsstBlock<'a> {
    table: FsstTable,
    num_strings: usize,
    offsets_bytes: &'a [u8],
    payload: &'a [u8],
}

impl<'a> FsstBlock<'a> {
    /// Parse and CRC32C-verify an `FS01` block without decompressing any strings.
    pub fn parse(block: &'a [u8]) -> Result<Self> {
        // Minimum: 4B magic + 4B num_strings + 1B table_len + 4B offset[0] + 4B crc = 17B
        if block.len() < 17 {
            return Err(DbError::Codec("FSST block shorter than minimum header".into()));
        }
        if &block[..4] != FSST_BLOCK_MAGIC {
            return Err(DbError::Codec("invalid FSST block magic".into()));
        }
        let body_len = block.len() - 4;
        let stored_crc = u32::from_le_bytes([
            block[body_len],
            block[body_len + 1],
            block[body_len + 2],
            block[body_len + 3],
        ]);
        let actual_crc = crc32c(&block[..body_len]);
        if actual_crc != stored_crc {
            return Err(DbError::Corruption(format!(
                "FSST block CRC32C mismatch: expected {stored_crc:#010x}, got {actual_crc:#010x}"
            )));
        }

        let body = &block[..body_len];
        let num_strings = u32::from_le_bytes([body[4], body[5], body[6], body[7]]) as usize;
        if num_strings > MAX_FSST_STRINGS {
            return Err(DbError::Codec(format!(
                "FSST block string count {num_strings} exceeds cap {MAX_FSST_STRINGS}"
            )));
        }

        let mut pos = 8usize;
        let table = FsstTable::deserialize(body, &mut pos)?;

        let offsets_byte_len = num_strings
            .checked_add(1)
            .and_then(|n| n.checked_mul(4))
            .ok_or_else(|| DbError::Codec("FSST offset table overflow".into()))?;
        let offsets_end = pos
            .checked_add(offsets_byte_len)
            .ok_or_else(|| DbError::Codec("FSST offset table end overflow".into()))?;
        if offsets_end > body.len() {
            return Err(DbError::Codec("truncated FSST offset table".into()));
        }

        let offsets_bytes = &body[pos..offsets_end];
        let payload = &body[offsets_end..];

        // Validate boundary offsets in O(1)
        let first_off = u32::from_le_bytes([
            offsets_bytes[0],
            offsets_bytes[1],
            offsets_bytes[2],
            offsets_bytes[3],
        ]) as usize;
        let last_idx = num_strings * 4;
        let last_off = u32::from_le_bytes([
            offsets_bytes[last_idx],
            offsets_bytes[last_idx + 1],
            offsets_bytes[last_idx + 2],
            offsets_bytes[last_idx + 3],
        ]) as usize;
        if first_off != 0 || last_off != payload.len() {
            return Err(DbError::Codec("corrupt FSST boundary offsets".into()));
        }

        Ok(Self {
            table,
            num_strings,
            offsets_bytes,
            payload,
        })
    }

    /// Number of strings stored in this block.
    #[inline]
    pub fn len(&self) -> usize {
        self.num_strings
    }

    /// Returns `true` if the block contains zero strings.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.num_strings == 0
    }

    /// Reference to the block's symbol table.
    #[inline]
    pub fn table(&self) -> &FsstTable {
        &self.table
    }

    /// O(1) lookup of the raw compressed slice for string `idx`.
    #[inline]
    pub fn compressed_slice(&self, idx: usize) -> Result<&'a [u8]> {
        if idx >= self.num_strings {
            return Err(DbError::Codec(format!(
                "FSST index {idx} out of bounds (len {})",
                self.num_strings
            )));
        }
        let o0 = idx * 4;
        let o1 = o0 + 4;
        let start = u32::from_le_bytes([
            self.offsets_bytes[o0],
            self.offsets_bytes[o0 + 1],
            self.offsets_bytes[o0 + 2],
            self.offsets_bytes[o0 + 3],
        ]) as usize;
        let end = u32::from_le_bytes([
            self.offsets_bytes[o1],
            self.offsets_bytes[o1 + 1],
            self.offsets_bytes[o1 + 2],
            self.offsets_bytes[o1 + 3],
        ]) as usize;
        if start > end || end > self.payload.len() {
            return Err(DbError::Codec("corrupt FSST string offset range".into()));
        }
        Ok(&self.payload[start..end])
    }

    /// O(1) random access decompressing ONLY string `idx`.
    pub fn get_one(&self, idx: usize, max_len: usize) -> Result<Vec<u8>> {
        let slice = self.compressed_slice(idx)?;
        self.table.decompress_str(slice, max_len.min(MAX_FSST_DECOMPRESSED))
    }

    /// Compressed-domain exact equality check using a pre-compressed needle (ZERO decompression!).
    #[inline]
    pub fn eq_precompressed(&self, idx: usize, compressed_needle: &[u8]) -> Result<bool> {
        Ok(self.compressed_slice(idx)? == compressed_needle)
    }

    /// Compressed-domain exact equality check against an uncompressed `needle`.
    pub fn eq_compressed(&self, idx: usize, needle: &[u8]) -> Result<bool> {
        let needle_comp = self.table.compress_str(needle);
        self.eq_precompressed(idx, &needle_comp)
    }

    /// Decode all strings in the block with strict cumulative `max_total_bytes` validation.
    pub fn decode_all(&self, max_total_bytes: usize) -> Result<Vec<Vec<u8>>> {
        let cap = max_total_bytes.min(MAX_FSST_DECOMPRESSED);
        let mut out = Vec::with_capacity(self.num_strings.min(65_536));
        let mut total = 0usize;
        for idx in 0..self.num_strings {
            let rem = cap - total;
            let s = self.get_one(idx, rem)?;
            total += s.len();
            out.push(s);
        }
        Ok(out)
    }
}

/// Train an FSST symbol table and serialize a column of byte strings into an `FS01` block
/// with O(1) random-access offset table and CRC32C checksum.
pub fn encode_fsst_string_block(strings: &[&[u8]]) -> Vec<u8> {
    assert!(
        strings.len() <= MAX_FSST_STRINGS,
        "FSST string count exceeds MAX_FSST_STRINGS"
    );
    let table = FsstTable::train(strings);
    let mut offsets: Vec<u32> = Vec::with_capacity(strings.len() + 1);
    let mut payload = Vec::new();
    offsets.push(0u32);

    for &s in strings {
        let comp = table.compress_str(s);
        payload.extend_from_slice(&comp);
        assert!(
            payload.len() <= u32::MAX as usize,
            "FSST block payload exceeds u32::MAX"
        );
        offsets.push(payload.len() as u32);
    }

    let mut out = Vec::with_capacity(16 + offsets.len() * 4 + payload.len());
    out.extend_from_slice(FSST_BLOCK_MAGIC);
    out.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    table.serialize(&mut out);
    for off in offsets {
        out.extend_from_slice(&off.to_le_bytes());
    }
    out.extend_from_slice(&payload);
    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

/// Decode all strings from a serialized `FS01` block with zip-bomb `max_total_bytes` protection.
pub fn decode_fsst_string_block(block: &[u8], max_total_bytes: usize) -> Result<Vec<Vec<u8>>> {
    let parsed = FsstBlock::parse(block)?;
    parsed.decode_all(max_total_bytes)
}

/// O(1) random access: decode ONLY string `idx` from an `FS01` block without decompressing
/// the rest of the column.
pub fn fsst_block_get_one(block: &[u8], idx: usize) -> Result<Vec<u8>> {
    fsst_block_get_one_bounded(block, idx, MAX_FSST_DECOMPRESSED)
}

/// Bounded O(1) random access: decode ONLY string `idx`, enforcing `decoded.len() <= max_len`.
pub fn fsst_block_get_one_bounded(block: &[u8], idx: usize, max_len: usize) -> Result<Vec<u8>> {
    let parsed = FsstBlock::parse(block)?;
    parsed.get_one(idx, max_len)
}

/// Compressed-domain exact equality: compares `needle` against string `idx` in `block`
/// by compressing `needle` once with the block's FSST table — ZERO decompression of stored bytes!
pub fn fsst_block_eq_compressed(block: &[u8], idx: usize, needle: &[u8]) -> Result<bool> {
    let parsed = FsstBlock::parse(block)?;
    parsed.eq_compressed(idx, needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fsst_roundtrip_random_access_and_compressed_equality() {
        let owned: Vec<String> = (0..500)
            .map(|i| {
                format!(
                    "https://api.futureagi.com/v1/projects/proj_{:03}/traces/tr_{:06}/spans/llm_completion?model=claude-3-7-sonnet&region=us-east-1",
                    i % 19,
                    i
                )
            })
            .collect();
        let refs: Vec<&[u8]> = owned.iter().map(|s| s.as_bytes()).collect();
        let raw_bytes: usize = refs.iter().map(|s| s.len()).sum();

        let block = encode_fsst_string_block(&refs);
        assert!(
            block.len() < raw_bytes / 2,
            "FSST should get >2x compression on structured URLs, got {} -> {}",
            raw_bytes,
            block.len()
        );

        let decoded = decode_fsst_string_block(&block, raw_bytes).unwrap();
        assert_eq!(decoded.len(), refs.len());
        for (a, b) in refs.iter().zip(decoded.iter()) {
            assert_eq!(*a, b.as_slice());
        }

        // O(1) random access
        for idx in [0, 1, 77, 250, 499] {
            let one = fsst_block_get_one(&block, idx).unwrap();
            assert_eq!(one.as_slice(), refs[idx]);
            assert!(fsst_block_eq_compressed(&block, idx, refs[idx]).unwrap());
            assert!(!fsst_block_eq_compressed(&block, idx, b"not-equal-needle").unwrap());
            let other = (idx + 1) % refs.len();
            assert!(!fsst_block_eq_compressed(&block, idx, refs[other]).unwrap());
        }

        // Out-of-bounds index rejected
        assert!(fsst_block_get_one(&block, 500).is_err());
    }

    #[test]
    fn test_fsst_arbitrary_binary_utf8_and_empty_edges() {
        let mut inputs: Vec<Vec<u8>> = vec![
            vec![],
            vec![0xFF],
            vec![0xFF, 0xFF, 0x00, 0x01, 0xFE],
            (0..=255u8).collect(),
            "🚀 TrajectDB 日本語 café naïve Ω≈ç√∫".as_bytes().to_vec(),
        ];
        // Include strings containing bytes never seen in training to exercise escape paths
        let train_refs: Vec<&[u8]> = vec![b"hello world", b"hello trajectdb"];
        let table = FsstTable::train(&train_refs);
        for data in &inputs {
            let comp = table.compress_str(data);
            let dec = table.decompress_str(&comp, data.len().max(1)).unwrap();
            assert_eq!(&dec, data);
        }

        // Full block with empty + binary + UTF-8
        inputs.push(b"repeated_prefix_value_12345".to_vec());
        let refs: Vec<&[u8]> = inputs.iter().map(|v| v.as_slice()).collect();
        let block = encode_fsst_string_block(&refs);
        let dec = decode_fsst_string_block(&block, 64 * 1024).unwrap();
        assert_eq!(dec, inputs);

        // Empty block
        let empty_block = encode_fsst_string_block(&[]);
        assert!(decode_fsst_string_block(&empty_block, 1024).unwrap().is_empty());
    }

    #[test]
    fn test_fsst_bounds_corrupt_crc_and_truncation() {
        let strs: Vec<String> = (0..64)
            .map(|i| format!("trajectdb_long_repeating_payload_string_{i:04}_end"))
            .collect();
        let refs: Vec<&[u8]> = strs.iter().map(|s| s.as_bytes()).collect();
        let block = encode_fsst_string_block(&refs);

        // Tight max_total_bytes rejects cleanly
        assert!(decode_fsst_string_block(&block, 100).is_err());
        assert!(fsst_block_get_one_bounded(&block, 0, 5).is_err());

        // Corrupt CRC rejected
        let mut bad = block.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0x80;
        assert!(decode_fsst_string_block(&bad, 64 * 1024).is_err());

        // Truncated rejected
        assert!(decode_fsst_string_block(&block[..12], 64 * 1024).is_err());
    }
}
