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

    /// Compress ONLY the provably boundary-safe prefix of `prefix` for sound compressed-domain
    /// `STARTSWITH` pre-filtering (ZERO false negatives!).
    ///
    /// Proof: Because FSST greedy longest-match inspects at most `FSST_MAX_SYMBOL_LEN` (8) bytes
    /// ahead at cursor `i`, for EVERY string `s` starting with `prefix`, at every `i` where
    /// `i + FSST_MAX_SYMBOL_LEN <= prefix.len()`, `s[i..i+8] == prefix[i..i+8]`, so the encoder
    /// MUST emit the exact same symbol codes. Any compressed string that does NOT start with the
    /// returned byte slice is mathematically guaranteed NOT to start with `prefix`.
    pub fn compress_safe_prefix(&self, prefix: &[u8]) -> Vec<u8> {
        if prefix.len() <= FSST_MAX_SYMBOL_LEN {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(prefix.len());
        let mut i = 0usize;
        while i + FSST_MAX_SYMBOL_LEN <= prefix.len() {
            if let Some((code, step)) = self.find_longest_match(&prefix[i..]) {
                out.push(code);
                i += step;
            } else {
                out.push(FSST_ESCAPE);
                out.push(prefix[i]);
                i += 1;
            }
        }
        out
    }

    /// Zero-allocation streaming prefix check on an FSST-compressed slice: decodes at most
    /// `prefix.len()` bytes and returns immediately on first mismatch or full prefix match.
    #[inline]
    pub fn decompress_prefix_matches(&self, code: &[u8], prefix: &[u8]) -> bool {
        if prefix.is_empty() {
            return true;
        }
        let plen = prefix.len();
        let mut matched = 0usize;
        let mut i = 0usize;
        while i < code.len() && matched < plen {
            let b = code[i];
            i += 1;
            if b == FSST_ESCAPE {
                if i >= code.len() || code[i] != prefix[matched] {
                    return false;
                }
                i += 1;
                matched += 1;
            } else {
                let Some(sym) = self.symbols.get(b as usize) else {
                    return false;
                };
                let slen = sym.len as usize;
                let cmp_len = slen.min(plen - matched);
                if sym.bytes[..cmp_len] != prefix[matched..matched + cmp_len] {
                    return false;
                }
                matched += cmp_len;
            }
        }
        matched == plen
    }

    /// Decompress an FSST-encoded byte slice into a caller-owned reusable `out` buffer
    /// (clears `out` first; ZERO heap allocation once `out` has sufficient capacity).
    #[inline]
    pub fn decompress_into(
        &self,
        code: &[u8],
        out: &mut Vec<u8>,
        max_len: usize,
    ) -> Result<()> {
        out.clear();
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
        Ok(())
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

    /// Validate monotonic offsets once and extract owned `(table, offsets, compressed_data)`
    /// for zero-decompression compressed-domain column execution (`DecodedStringCol::Fsst`).
    pub fn into_owned_parts(self) -> Result<(FsstTable, Vec<u32>, Vec<u8>)> {
        let mut offsets = Vec::with_capacity(self.num_strings + 1);
        let mut prev = 0u32;
        let payload_len = u32::try_from(self.payload.len())
            .map_err(|_| DbError::Codec("FSST payload exceeds u32::MAX".into()))?;
        for idx in 0..=self.num_strings {
            let o = idx * 4;
            let cur = u32::from_le_bytes([
                self.offsets_bytes[o],
                self.offsets_bytes[o + 1],
                self.offsets_bytes[o + 2],
                self.offsets_bytes[o + 3],
            ]);
            if cur < prev || cur > payload_len {
                return Err(DbError::Codec("non-monotonic or out-of-bounds FSST offset".into()));
            }
            prev = cur;
            offsets.push(cur);
        }
        Ok((self.table, offsets, self.payload.to_vec()))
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

// ── DaMoN '26 Compression-Aware FSST Symbol-Automaton (`FsstPatternDfa`) ─────────────────────────

/// Bit-15 flag in `FsstPatternDfa` transitions indicating guaranteed acceptance regardless of any
/// remaining bytes (instant short-circuit `true` for `%...%` / `prefix%` patterns!).
pub const DFA_EARLY_ACCEPT: u16 = 0x8000;
/// Sentinel in `FsstPatternDfa` transitions indicating guaranteed rejection (instant `false`!).
pub const DFA_DEAD: u16 = 0xFFFF;
/// Maximum number of live DFA states allowed before gracefully falling back to decompressed scan
/// (`256 * 256 * 2B * 2 tables <= 256 KiB` L2-resident cap).
pub const MAX_DFA_STATES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LikeByteToken {
    Percent,
    AnyChar,
    Literal(u8),
}

#[derive(Debug, Clone, Copy)]
enum ByteNfaState {
    AcceptOnly,
    AllBytes(u64),
    SingleByte(u8, u64),
    AsciiCiByte(u8, u8, u64),
    Utf8Cont(u64),
    Utf8Lead { t1: u64, t2: u64, t3: u64, t4: u64 },
}

impl ByteNfaState {
    #[inline(always)]
    fn step(self, b: u8) -> u64 {
        match self {
            ByteNfaState::AcceptOnly => 0,
            ByteNfaState::AllBytes(t) => t,
            ByteNfaState::SingleByte(expected, t) => {
                if b == expected {
                    t
                } else {
                    0
                }
            }
            ByteNfaState::AsciiCiByte(lo, hi, t) => {
                if b == lo || b == hi {
                    t
                } else {
                    0
                }
            }
            ByteNfaState::Utf8Cont(t) => {
                if (b & 0xC0) == 0x80 {
                    t
                } else {
                    0
                }
            }
            ByteNfaState::Utf8Lead { t1, t2, t3, t4 } => match b {
                0x00..=0x7F => t1,
                0xC2..=0xDF => t2,
                0xE0..=0xEF => t3,
                0xF0..=0xF4 => t4,
                _ => 0,
            },
        }
    }
}

struct BitParallelByteNfa {
    states: [ByteNfaState; 64],
    start_mask: u64,
    accept_bit: u64,
    trailing_percent_bit: u64,
}

impl BitParallelByteNfa {
    fn compile_like(
        pattern: &str,
        case_insensitive: bool,
        escape: Option<char>,
    ) -> Option<Self> {
        if case_insensitive && !pattern.is_ascii() {
            return None;
        }
        let mut tokens: Vec<LikeByteToken> = Vec::with_capacity(pattern.len());
        let mut chars = pattern.chars();
        while let Some(ch) = chars.next() {
            if Some(ch) == escape {
                let lit = chars.next().unwrap_or(ch);
                let mut buf = [0u8; 4];
                for &b in lit.encode_utf8(&mut buf).as_bytes() {
                    tokens.push(LikeByteToken::Literal(b));
                }
            } else if ch == '%' {
                if !matches!(tokens.last(), Some(LikeByteToken::Percent)) {
                    tokens.push(LikeByteToken::Percent);
                }
            } else if ch == '_' {
                tokens.push(LikeByteToken::AnyChar);
            } else {
                let mut buf = [0u8; 4];
                for &b in ch.encode_utf8(&mut buf).as_bytes() {
                    tokens.push(LikeByteToken::Literal(b));
                }
            }
        }

        // Assign NFA state slots (max 64 states for bit-parallel `u64` simulation).
        let mut token_state_idx: Vec<usize> = Vec::with_capacity(tokens.len() + 1);
        let mut next_state = 0usize;
        for &tok in &tokens {
            token_state_idx.push(next_state);
            next_state += match tok {
                LikeByteToken::Percent | LikeByteToken::Literal(_) => 1,
                LikeByteToken::AnyChar => 4,
            };
            if next_state >= 64 {
                return None;
            }
        }
        let s_end = next_state;
        token_state_idx.push(s_end);
        let num_states = s_end + 1;
        if num_states > 64 {
            return None;
        }

        // Pre-compute epsilon closures from end back to start (`%` can match 0 bytes).
        let mut eps_close = vec![0u64; tokens.len() + 1];
        eps_close[tokens.len()] = 1u64 << s_end;
        for k in (0..tokens.len()).rev() {
            let s = token_state_idx[k];
            eps_close[k] = match tokens[k] {
                LikeByteToken::Percent => (1u64 << s) | eps_close[k + 1],
                LikeByteToken::AnyChar | LikeByteToken::Literal(_) => 1u64 << s,
            };
        }

        let mut states = [ByteNfaState::AcceptOnly; 64];
        for (k, &tok) in tokens.iter().enumerate() {
            let s = token_state_idx[k];
            let after = eps_close[k + 1];
            match tok {
                LikeByteToken::Percent => {
                    states[s] = ByteNfaState::AllBytes(eps_close[k]);
                }
                LikeByteToken::Literal(b) => {
                    if case_insensitive && b.is_ascii_alphabetic() {
                        states[s] = ByteNfaState::AsciiCiByte(
                            b.to_ascii_lowercase(),
                            b.to_ascii_uppercase(),
                            after,
                        );
                    } else {
                        states[s] = ByteNfaState::SingleByte(b, after);
                    }
                }
                LikeByteToken::AnyChar => {
                    let c1 = s + 1;
                    let c2 = s + 2;
                    let c3 = s + 3;
                    states[s] = ByteNfaState::Utf8Lead {
                        t1: after,
                        t2: 1u64 << c1,
                        t3: 1u64 << c2,
                        t4: 1u64 << c3,
                    };
                    states[c3] = ByteNfaState::Utf8Cont(1u64 << c2);
                    states[c2] = ByteNfaState::Utf8Cont(1u64 << c1);
                    states[c1] = ByteNfaState::Utf8Cont(after);
                }
            }
        }
        states[s_end] = ByteNfaState::AcceptOnly;

        let trailing_percent_bit = if matches!(tokens.last(), Some(LikeByteToken::Percent)) {
            1u64 << token_state_idx[tokens.len() - 1]
        } else {
            0u64
        };

        Some(Self {
            states,
            start_mask: eps_close[0],
            accept_bit: 1u64 << s_end,
            trailing_percent_bit,
        })
    }

    #[inline(always)]
    fn step_byte(&self, mut mask: u64, b: u8) -> u64 {
        let mut next = 0u64;
        while mask != 0 {
            let s = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            next |= self.states[s].step(b);
        }
        next
    }
}

/// DaMoN '26 Compression-Aware FSST Symbol-Automaton (`FsstPatternDfa`):
/// compiles a SQL `LIKE`/`ILIKE` pattern ONCE per segment into a flat DFA lifted directly over
/// an [`FsstTable`]'s 1..=8-byte symbols + exact `FSST_ESCAPE` (`0xFF`) byte transitions.
///
/// Guarantees 100% lossless bit-exact parity with full decompressed SQL `LIKE`/`ILIKE` (including
/// `%`, UTF-8 codepoint `_`, `\` escapes, and ASCII case-insensitivity) while scanning compressed
/// FSST bytes directly with zero decompression and zero UTF-8 re-validation!
#[derive(Debug, Clone)]
pub struct FsstPatternDfa {
    /// Symbol transition table (`sym_trans[state][code]`): advances 1..=8 bytes in ONE lookup.
    /// Bit 15 (`DFA_EARLY_ACCEPT = 0x8000`) short-circuits `true`; `DFA_DEAD = 0xFFFF` rejects.
    pub sym_trans: Vec<[u16; 256]>,
    /// Exact raw-byte transition table invoked on `FSST_ESCAPE (0xFF)` + next byte.
    pub esc_trans: Vec<[u16; 256]>,
    /// 256-bit mask of valid FSST symbol codes looping `state 0 -> state 0` for tight skip scans.
    pub self_loop_mask: [u64; 4],
    accepting: Vec<bool>,
    always_accept: bool,
    has_self_loops: bool,
}

impl FsstPatternDfa {
    /// Compile a SQL `LIKE`/`ILIKE` pattern (standard `\` escape) lifted over `table`.
    /// Returns `None` gracefully if the pattern requires `> 64` byte-NFA states, `> 256` DFA
    /// states, or non-ASCII Unicode case folding.
    pub fn compile(table: &FsstTable, pattern: &str, case_insensitive: bool) -> Option<Self> {
        Self::compile_with_escape(table, pattern, case_insensitive, Some('\\'))
    }

    /// Compile a SQL `LIKE`/`ILIKE` pattern with configurable escape character (`Some('\\')` or `None`).
    pub fn compile_with_escape(
        table: &FsstTable,
        pattern: &str,
        case_insensitive: bool,
        escape: Option<char>,
    ) -> Option<Self> {
        let nfa = BitParallelByteNfa::compile_like(pattern, case_insensitive, escape)?;
        if (nfa.start_mask & nfa.trailing_percent_bit) != 0 {
            return Some(Self {
                sym_trans: Vec::new(),
                esc_trans: Vec::new(),
                self_loop_mask: [0u64; 4],
                accepting: Vec::new(),
                always_accept: true,
                has_self_loops: false,
            });
        }

        let mut state_masks: Vec<u64> = Vec::with_capacity(32);
        let mut mask_to_id: HashMap<u64, u16> = HashMap::with_capacity(32);
        state_masks.push(nfa.start_mask);
        mask_to_id.insert(nfa.start_mask, 0);

        let mut sym_trans: Vec<[u16; 256]> = Vec::with_capacity(32);
        let mut esc_trans: Vec<[u16; 256]> = Vec::with_capacity(32);
        let mut accepting: Vec<bool> = Vec::with_capacity(32);

        let trailing_pct = nfa.trailing_percent_bit;
        let intern = |next_mask: u64,
                      state_masks: &mut Vec<u64>,
                      mask_to_id: &mut HashMap<u64, u16>|
         -> Option<u16> {
            if next_mask == 0 {
                return Some(DFA_DEAD);
            }
            if (next_mask & trailing_pct) != 0 {
                return Some(DFA_EARLY_ACCEPT);
            }
            if let Some(&id) = mask_to_id.get(&next_mask) {
                return Some(id);
            }
            if state_masks.len() >= MAX_DFA_STATES {
                return None;
            }
            let id = state_masks.len() as u16;
            state_masks.push(next_mask);
            mask_to_id.insert(next_mask, id);
            Some(id)
        };

        let symbols = table.symbols();
        let mut q = 0usize;
        while q < state_masks.len() {
            let mask = state_masks[q];
            accepting.push((mask & nfa.accept_bit) != 0);

            let mut esc_row = [DFA_DEAD; 256];
            for (b, slot) in esc_row.iter_mut().enumerate() {
                let nm = nfa.step_byte(mask, b as u8);
                *slot = intern(nm, &mut state_masks, &mut mask_to_id)?;
            }

            let mut sym_row = [DFA_DEAD; 256];
            for (code, sym) in symbols.iter().enumerate() {
                let slen = sym.len as usize;
                if slen == 0 {
                    sym_row[code] = q as u16;
                    continue;
                }
                let first_tr = esc_row[sym.bytes[0] as usize];
                if slen == 1 || first_tr >= DFA_EARLY_ACCEPT {
                    sym_row[code] = first_tr;
                    continue;
                }
                let mut cur = state_masks[first_tr as usize];
                for &b in &sym.bytes[1..slen] {
                    cur = nfa.step_byte(cur, b);
                    if cur == 0 || (cur & trailing_pct) != 0 {
                        break;
                    }
                }
                sym_row[code] = intern(cur, &mut state_masks, &mut mask_to_id)?;
            }

            esc_trans.push(esc_row);
            sym_trans.push(sym_row);
            q += 1;
        }

        let mut self_loop_mask = [0u64; 4];
        if !sym_trans.is_empty() {
            let row0 = &sym_trans[0];
            for (code, &tr) in row0.iter().enumerate().take(symbols.len()) {
                if tr == 0 {
                    self_loop_mask[code >> 6] |= 1u64 << (code & 63);
                }
            }
        }
        let has_self_loops =
            (self_loop_mask[0] | self_loop_mask[1] | self_loop_mask[2] | self_loop_mask[3]) != 0;

        Some(Self {
            sym_trans,
            esc_trans,
            self_loop_mask,
            accepting,
            always_accept: false,
            has_self_loops,
        })
    }

    /// Returns `true` if this DFA matches every string (e.g. `"%"`).
    #[inline]
    pub fn always_accept(&self) -> bool {
        self.always_accept
    }

    /// Number of live DFA states (`0` when `always_accept`, else `1..=MAX_DFA_STATES`).
    #[inline]
    pub fn num_states(&self) -> usize {
        self.sym_trans.len()
    }

    /// Number of FSST symbol codes that self-loop on state 0.
    #[inline]
    pub fn self_loop_count(&self) -> u32 {
        self.self_loop_mask[0].count_ones()
            + self.self_loop_mask[1].count_ones()
            + self.self_loop_mask[2].count_ones()
            + self.self_loop_mask[3].count_ones()
    }

    /// Match an FSST-compressed byte slice directly in the compressed domain (ZERO decompression!).
    #[inline]
    pub fn matches_compressed(&self, compressed: &[u8]) -> bool {
        if self.always_accept {
            return true;
        }
        let len = compressed.len();
        let mut i = 0usize;
        let mut state = 0usize;
        let sym_trans = &self.sym_trans;
        let esc_trans = &self.esc_trans;
        let slm = &self.self_loop_mask;
        let use_skip = self.has_self_loops;

        loop {
            if use_skip && state == 0 {
                while i < len {
                    let c = compressed[i];
                    if ((slm[(c >> 6) as usize] >> (c & 63)) & 1) == 0 {
                        break;
                    }
                    i += 1;
                }
            }
            if i >= len {
                return self.accepting[state];
            }
            let c = compressed[i];
            i += 1;
            let next = if c == FSST_ESCAPE {
                if i >= len {
                    return false;
                }
                let raw = compressed[i];
                i += 1;
                esc_trans[state][raw as usize]
            } else {
                sym_trans[state][c as usize]
            };
            if next >= DFA_EARLY_ACCEPT {
                return next != DFA_DEAD;
            }
            state = next as usize;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LikeCharAtom {
    Percent,
    AnyChar,
    Literal(char),
}

/// Exact O(|pattern|)-space reference SQL `LIKE`/`ILIKE` matcher supporting `%`, `_`, `\` escapes,
/// ASCII case folding (for ASCII patterns), and full Unicode case folding (for non-ASCII patterns).
pub fn sql_like_match(text: &str, pattern: &str, case_insensitive: bool) -> bool {
    sql_like_match_with_escape(text, pattern, case_insensitive, Some('\\'))
}

/// Configurable-escape exact SQL `LIKE`/`ILIKE` matcher (used as graceful fallback when
/// [`FsstPatternDfa::compile`] returns `None`).
pub fn sql_like_match_with_escape(
    text: &str,
    pattern: &str,
    case_insensitive: bool,
    escape: Option<char>,
) -> bool {
    let ascii_ci = case_insensitive && pattern.is_ascii();
    let unicode_ci = case_insensitive && !ascii_ci;

    let mut atoms: Vec<LikeCharAtom> = Vec::with_capacity(pattern.len());
    let mut chars = pattern.chars();
    while let Some(ch) = chars.next() {
        if Some(ch) == escape {
            let lit = chars.next().unwrap_or(ch);
            if ascii_ci {
                atoms.push(LikeCharAtom::Literal(lit.to_ascii_lowercase()));
            } else if unicode_ci {
                for lc in lit.to_lowercase() {
                    atoms.push(LikeCharAtom::Literal(lc));
                }
            } else {
                atoms.push(LikeCharAtom::Literal(lit));
            }
        } else if ch == '%' {
            if !matches!(atoms.last(), Some(LikeCharAtom::Percent)) {
                atoms.push(LikeCharAtom::Percent);
            }
        } else if ch == '_' {
            atoms.push(LikeCharAtom::AnyChar);
        } else if ascii_ci {
            atoms.push(LikeCharAtom::Literal(ch.to_ascii_lowercase()));
        } else if unicode_ci {
            for lc in ch.to_lowercase() {
                atoms.push(LikeCharAtom::Literal(lc));
            }
        } else {
            atoms.push(LikeCharAtom::Literal(ch));
        }
    }

    let m = atoms.len();
    let mut prev = vec![false; m + 1];
    let mut curr = vec![false; m + 1];
    prev[0] = true;
    for j in 1..=m {
        if atoms[j - 1] == LikeCharAtom::Percent {
            prev[j] = prev[j - 1];
        }
    }

    let step_char = |tc: char, prev: &mut [bool], curr: &mut [bool]| {
        curr[0] = false;
        for j in 1..=m {
            curr[j] = match atoms[j - 1] {
                LikeCharAtom::Percent => prev[j] || curr[j - 1],
                LikeCharAtom::AnyChar => prev[j - 1],
                LikeCharAtom::Literal(pc) => prev[j - 1] && tc == pc,
            };
        }
        prev.copy_from_slice(curr);
    };

    if unicode_ci {
        for tc in text.to_lowercase().chars() {
            step_char(tc, &mut prev, &mut curr);
        }
    } else if ascii_ci {
        for tc in text.chars() {
            step_char(tc.to_ascii_lowercase(), &mut prev, &mut curr);
        }
    } else {
        for tc in text.chars() {
            step_char(tc, &mut prev, &mut curr);
        }
    }
    prev[m]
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

    #[test]
    fn test_fsst_pattern_dfa_10k_randomized_parity_and_edges() {
        // Generate 10,240 diverse strings covering URLs, UUIDs, escapes, UTF-8, empty strings,
        // and unseen-in-training bytes (forcing FSST_ESCAPE 0xFF transitions!).
        let mut rng = 0x517C_C1B7_2722_0A95u64;
        let mut next_u64 = || -> u64 {
            rng = rng
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            rng
        };

        let mut strings: Vec<String> = Vec::with_capacity(10_240);
        // Explicit adversarial edge cases first
        for s in [
            "",
            "a",
            "A",
            "%",
            "_",
            "\\",
            "a%b_c\\d",
            "é",
            "éé",
            "日",
            "日本語",
            "a日b",
            "a🚀b",
            "🚀",
            "café",
            "CAFÉ",
            "foo_bar\\baz%qux",
            "abc\\",
            "ab",
            "aba",
            "ba",
            "zzz_UPPER_lower_123",
            "unicode_日本語_🚀_end",
        ] {
            strings.push(s.to_string());
        }

        let regions = ["us-east-1", "US-WEST-2", "eu-central-1", "ap-tokyo-1"];
        let models = ["claude-3-7-sonnet", "GPT-4o", "gemini-2.5-Pro", "deepseek_r1"];
        let extras = ["", "café", "日本語", "🚀", "100%_ok", "path\\to\\file", "a_b_c"];
        while strings.len() < 10_240 {
            let r = next_u64();
            let s = match r % 8 {
                0 => String::new(),
                1 => format!(
                    "https://api.futureagi.com/v1/projects/proj_{:03}/traces/tr_{:06}?model={}&region={}",
                    r % 37,
                    (r >> 8) % 999_999,
                    models[((r >> 24) as usize) % models.len()],
                    regions[((r >> 28) as usize) % regions.len()],
                ),
                2 => format!(
                    "usr_{:04x}_{}_{:04x}",
                    r & 0xFFFF,
                    extras[((r >> 16) as usize) % extras.len()],
                    (r >> 32) & 0xFFFF,
                ),
                3 => format!(
                    "Prefix_{}_Mid_{}_Suffix\\{}",
                    (b'a' + ((r % 26) as u8)) as char,
                    (b'A' + (((r >> 8) % 26) as u8)) as char,
                    extras[((r >> 20) as usize) % extras.len()],
                ),
                4 => format!(
                    "{:08x}-{:04x}-4{:03x}-8{:03x}-{:012x}",
                    r as u32,
                    (r >> 32) as u16,
                    (r >> 48) & 0x0FFF,
                    (r >> 12) & 0x0FFF,
                    next_u64() & 0xFFFF_FFFF_FFFF,
                ),
                5 => {
                    // Random short strings with UTF-8 + metachars
                    let alphabet = [
                        'a', 'b', 'c', 'A', 'B', 'C', '%', '_', '\\', 'é', '日', '🚀', '0', '9',
                    ];
                    let len = ((r >> 4) % 12) as usize;
                    let mut out = String::with_capacity(len * 2);
                    for _ in 0..len {
                        let ch = alphabet[(next_u64() as usize) % alphabet.len()];
                        out.push(ch);
                    }
                    out
                }
                6 => format!("a{}b", extras[((r >> 5) as usize) % extras.len()]),
                _ => format!(
                    "log::level={}::msg=step_{}_done::tag={}",
                    if (r & 16) != 0 { "ERROR" } else { "info" },
                    r % 500,
                    extras[((r >> 10) as usize) % extras.len()],
                ),
            };
            strings.push(s);
        }

        // Train FSST on ONLY a subset of ASCII URLs so UTF-8, backslashes, and rare chars
        // heavily exercise the FSST_ESCAPE (`0xFF`) path alongside multi-byte symbol paths!
        let train_refs: Vec<&[u8]> = strings
            .iter()
            .filter(|s| s.starts_with("https://") || s.starts_with("log::"))
            .take(400)
            .map(|s| s.as_bytes())
            .collect();
        let table = FsstTable::train(&train_refs);
        assert!(table.len() > 32, "trained table should have rich symbols");
        let compressed: Vec<Vec<u8>> = strings
            .iter()
            .map(|s| table.compress_str(s.as_bytes()))
            .collect();

        let patterns: &[(&str, bool)] = &[
            ("", false),
            ("", true),
            ("%", false),
            ("%%%", true),
            ("_", false),
            ("_", true),
            ("__", false),
            ("_%_", false),
            ("%_", false),
            ("_%", true),
            ("a_b", false),
            ("a_b", true),
            ("a日b", false),
            ("%日%", false),
            ("%🚀", false),
            ("%café%", false),
            ("https://api.futureagi.com/%", false),
            ("HTTPS://API.FUTUREAGI.COM/%", true),
            ("%region=us-east-1", false),
            ("%region=US-EAST-1", true),
            ("%proj_00_%sonnet%", false),
            ("%PROJ_00_%SONNET%", true),
            ("%a%b%c%", false),
            ("%A%b%C%", true),
            ("%100\\%\\_ok%", false),
            ("%100\\%\\_OK%", true),
            ("%\\\\%", false),
            ("%path\\\\to\\\\%", true),
            ("abc\\\\", false),
            ("abc\\", false),
            ("prefix\\_%\\_mid\\__\\_suffix\\\\%", true),
            ("%error%step___done%", true),
            ("%ERROR%step___done%", false),
            ("________-____-4__%", false),
            ("%4___-8___%", false),
            ("%a", false),
            ("%A", true),
            ("a%", false),
            ("A%", true),
            ("exact_missing_needle_xyz", false),
            ("zzz_upper_lower_123", true),
        ];

        for &(pat, ci) in patterns {
            let dfa = FsstPatternDfa::compile(&table, pat, ci)
                .unwrap_or_else(|| panic!("expected DFA to compile for pat={pat:?} ci={ci}"));
            for (idx, (raw, comp)) in strings.iter().zip(compressed.iter()).enumerate() {
                let got = dfa.matches_compressed(comp);
                let exp = sql_like_match(raw, pat, ci);
                assert_eq!(
                    got, exp,
                    "FsstPatternDfa mismatch pat={pat:?} ci={ci} row={idx} raw={raw:?} comp={comp:?}"
                );
            }
        }

        // Verify self-loop skip mask is active on `%needle%` patterns!
        let needle_dfa = FsstPatternDfa::compile(&table, "%sonnet%", false).unwrap();
        assert!(
            needle_dfa.self_loop_count() > (table.len() as u32) / 2,
            "expected >50% self-loop codes on %sonnet%, got {}/{}",
            needle_dfa.self_loop_count(),
            table.len()
        );
        // Bit 0xFF (FSST_ESCAPE) must NEVER be set in self_loop_mask!
        assert_eq!((needle_dfa.self_loop_mask[3] >> 63) & 1, 0);

        // Verify empty FsstTable (100% escapes) still produces 100% exact DFA matches!
        let empty_tab = FsstTable::empty();
        let dfa_empty = FsstPatternDfa::compile(&empty_tab, "%a_b%", true).unwrap();
        for s in ["", "a日b", "xA_By", "xA🚀Bz", "ab"] {
            let comp = empty_tab.compress_str(s.as_bytes());
            assert_eq!(
                dfa_empty.matches_compressed(&comp),
                sql_like_match(s, "%a_b%", true)
            );
        }

        // Verify graceful `None` fallback conditions:
        // 1. Non-ASCII case-insensitive pattern
        assert!(FsstPatternDfa::compile(&table, "%café%", true).is_none());
        assert!(FsstPatternDfa::compile(&table, "%日%", true).is_none());
        // 2. Pattern exceeding 64 NFA states (long literal & many `_` wildcards)
        let long_pat = "a".repeat(70);
        assert!(FsstPatternDfa::compile(&table, &long_pat, false).is_none());
        assert!(
            FsstPatternDfa::compile(&table, "________-____-4___-8___-____________", false).is_none()
        );
        // 3. Pathological exponential DFA blowup exceeding 256 states
        assert!(FsstPatternDfa::compile(&table, "%a_________", false).is_none());
        assert!(FsstPatternDfa::compile(&table, "%-____-4___-8___-%", false).is_none());
        // 4. Truncated escape byte never panics and returns false
        assert!(!needle_dfa.matches_compressed(&[FSST_ESCAPE]));
    }
}
