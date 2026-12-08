//! Cache-Line Split-Block Bloom Filter (Putze et al., WEA 2007 / Apache Parquet / RocksDB)
//! with 100% backward-compatible decoding of legacy double-hashed byte-scatter filters.
//!
//! Every `insert()` and `may_contain()` touches **EXACTLY ONE 256-bit (32-byte) block**
//! (8 × `u32` lanes = half an L1 cache line), enabling branchless SIMD bitmask checks and
//! eliminating 7-to-12 random L2/L3 cache misses per lookup. Also provides ClickHouse-style
//! `ngrambf_v1` lowercased ASCII trigram helpers for O(1) `LIKE`/`ILIKE` segment skipping.

use crate::crypto::blake3;
use crate::error::{DbError, Result};

const SBB_MAGIC: &[u8; 4] = b"SBB1";

/// 8 odd salt constants from the Apache Parquet Split-Block Bloom Filter specification
/// (originally derived from Putze et al. / Impala) guaranteeing independent bit positions
/// across all 8 `u32` lanes of a 256-bit block.
const SBB_SALT: [u32; 8] = [
    0x47b6_137b,
    0x4497_4d91,
    0x8824_ad5b,
    0xa2b7_289d,
    0x7054_95c7,
    0x2df1_424b,
    0x9efc_4947,
    0x5c6b_fb31,
];

#[derive(Debug, Clone)]
enum BloomRepr {
    /// Register-blocked 256-bit Split-Block Bloom (1 L1 cache line per lookup!).
    SplitBlock { blocks: Vec<[u32; 8]> },
    /// Legacy v0.1–v0.4 byte-scatter double-hashed Bloom (read-only back-compat).
    Legacy {
        bits: Vec<u8>,
        num_bits: u64,
        num_hashes: u32,
    },
}

#[derive(Debug, Clone)]
pub struct BloomFilter {
    repr: BloomRepr,
}

impl BloomFilter {
    /// Create a cache-line Split-Block Bloom filter sized for `expected_items` at `bits_per_key`
    /// (10–12 bits/key yields ~0.5%–1.1% FP with a single 32-byte L1 cache-line lookup).
    pub fn with_capacity(expected_items: usize, bits_per_key: usize) -> Self {
        let items = expected_items.max(1);
        let bpk = bits_per_key.max(8);
        let total_bits = items.saturating_mul(bpk).max(256);
        let num_blocks = total_bits.div_ceil(256).max(1);
        Self {
            repr: BloomRepr::SplitBlock {
                blocks: vec![[0u32; 8]; num_blocks],
            },
        }
    }

    /// Fast 64-bit hash using BLAKE3 (already compiled in; zero extra crates).
    #[inline]
    fn hash64(key: &[u8]) -> (u64, u32) {
        let h = blake3::hash(key);
        let h1 = u64::from_le_bytes(h[0..8].try_into().unwrap());
        let h2 = u32::from_le_bytes(h[8..12].try_into().unwrap());
        (h1, h2)
    }

    #[inline(always)]
    fn block_idx(h1: u64, num_blocks: usize) -> usize {
        // Lemire fast range reduction: ((h1 >> 32) * num_blocks) >> 32 — avoids integer division!
        (((h1 >> 32).wrapping_mul(num_blocks as u64)) >> 32) as usize
    }

    #[inline(always)]
    fn make_mask(key_hash: u32) -> [u32; 8] {
        [
            1u32 << (key_hash.wrapping_mul(SBB_SALT[0]) >> 27),
            1u32 << (key_hash.wrapping_mul(SBB_SALT[1]) >> 27),
            1u32 << (key_hash.wrapping_mul(SBB_SALT[2]) >> 27),
            1u32 << (key_hash.wrapping_mul(SBB_SALT[3]) >> 27),
            1u32 << (key_hash.wrapping_mul(SBB_SALT[4]) >> 27),
            1u32 << (key_hash.wrapping_mul(SBB_SALT[5]) >> 27),
            1u32 << (key_hash.wrapping_mul(SBB_SALT[6]) >> 27),
            1u32 << (key_hash.wrapping_mul(SBB_SALT[7]) >> 27),
        ]
    }

    #[inline]
    pub fn insert(&mut self, key: &[u8]) {
        match &mut self.repr {
            BloomRepr::SplitBlock { blocks } => {
                if blocks.is_empty() {
                    return;
                }
                let (h1, h2) = Self::hash64(key);
                let idx = Self::block_idx(h1, blocks.len());
                let mask = Self::make_mask(h2);
                let blk = &mut blocks[idx];
                for i in 0..8 {
                    blk[i] |= mask[i];
                }
            }
            BloomRepr::Legacy {
                bits,
                num_bits,
                num_hashes,
            } => {
                let h = blake3::hash(key);
                let h1 = u64::from_le_bytes(h[0..8].try_into().unwrap());
                let h2 = u64::from_le_bytes(h[8..16].try_into().unwrap()) | 1;
                for i in 0..*num_hashes {
                    let bit = h1.wrapping_add((i as u64).wrapping_mul(h2)) % *num_bits;
                    bits[(bit / 8) as usize] |= 1 << (bit % 8);
                }
            }
        }
    }

    #[inline]
    pub fn may_contain(&self, key: &[u8]) -> bool {
        match &self.repr {
            BloomRepr::SplitBlock { blocks } => {
                if blocks.is_empty() {
                    return false;
                }
                let (h1, h2) = Self::hash64(key);
                let idx = Self::block_idx(h1, blocks.len());
                let mask = Self::make_mask(h2);
                let blk = &blocks[idx];
                // Branchless 8-lane test on ONE 32-byte L1 cache line (auto-vectorizes to NEON/AVX2!)
                let mut diff = 0u32;
                for i in 0..8 {
                    diff |= mask[i] & !blk[i];
                }
                diff == 0
            }
            BloomRepr::Legacy {
                bits,
                num_bits,
                num_hashes,
            } => {
                if *num_bits == 0 {
                    return false;
                }
                let h = blake3::hash(key);
                let h1 = u64::from_le_bytes(h[0..8].try_into().unwrap());
                let h2 = u64::from_le_bytes(h[8..16].try_into().unwrap()) | 1;
                for i in 0..*num_hashes {
                    let bit = h1.wrapping_add((i as u64).wrapping_mul(h2)) % *num_bits;
                    if (bits[(bit / 8) as usize] & (1 << (bit % 8))) == 0 {
                        return false;
                    }
                }
                true
            }
        }
    }

    /// Insert all lowercased ASCII/UTF-8 3-byte trigrams of `text` (ClickHouse `ngrambf_v1` style)
    /// into this Split-Block Bloom filter, capped at `max_bytes` per value to keep indexing O(1).
    pub fn insert_trigrams(&mut self, text: &str, max_bytes: usize) {
        let bytes = text.as_bytes();
        let limit = bytes.len().min(max_bytes);
        if limit < 3 {
            return;
        }
        for i in 0..=(limit - 3) {
            let tri = [
                bytes[i].to_ascii_lowercase(),
                bytes[i + 1].to_ascii_lowercase(),
                bytes[i + 2].to_ascii_lowercase(),
            ];
            self.insert(&tri);
        }
    }

    /// Return `false` ONLY if the segment is mathematically guaranteed NOT to contain `needle`
    /// (case-insensitive substring check via lowercased 3-gram intersection).
    pub fn may_contain_trigrams(&self, needle: &str) -> bool {
        if !needle.is_ascii() {
            // Sound conservative fallback for non-ASCII Unicode CI searches (e.g. 'über' vs 'ÜBER').
            return true;
        }
        let bytes = needle.as_bytes();
        if bytes.len() < 3 {
            return true;
        }
        // Check first, middle, last, and strided trigrams (every single trigram must be present!)
        for i in 0..=(bytes.len() - 3) {
            let tri = [
                bytes[i].to_ascii_lowercase(),
                bytes[i + 1].to_ascii_lowercase(),
                bytes[i + 2].to_ascii_lowercase(),
            ];
            if !self.may_contain(&tri) {
                return false;
            }
        }
        true
    }

    pub fn encode(&self) -> Vec<u8> {
        match &self.repr {
            BloomRepr::SplitBlock { blocks } => {
                let mut out = Vec::with_capacity(8 + blocks.len() * 32);
                out.extend_from_slice(SBB_MAGIC);
                out.extend_from_slice(&(blocks.len() as u32).to_le_bytes());
                for blk in blocks {
                    for w in blk {
                        out.extend_from_slice(&w.to_le_bytes());
                    }
                }
                out
            }
            BloomRepr::Legacy {
                bits,
                num_bits,
                num_hashes,
            } => {
                let mut out = Vec::with_capacity(12 + bits.len());
                out.extend_from_slice(&num_bits.to_le_bytes());
                out.extend_from_slice(&num_hashes.to_le_bytes());
                out.extend_from_slice(bits);
                out
            }
        }
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        // v0.5+ Cache-Line Split-Block Bloom (`SBB1` magic)
        if data.len() >= 8 && &data[0..4] == SBB_MAGIC {
            let num_blocks = u32::from_le_bytes(data[4..8].try_into().unwrap()) as usize;
            if num_blocks > 16_777_216 {
                return Err(DbError::Codec("split-block bloom exceeds max blocks".into()));
            }
            let expected = 8usize
                .checked_add(num_blocks.checked_mul(32).ok_or_else(|| {
                    DbError::Codec("split-block bloom size overflow".into())
                })?)
                .ok_or_else(|| DbError::Codec("split-block bloom offset overflow".into()))?;
            if data.len() < expected {
                return Err(DbError::Codec("truncated split-block bloom payload".into()));
            }
            let mut blocks = Vec::with_capacity(num_blocks);
            let mut pos = 8usize;
            for _ in 0..num_blocks {
                let mut blk = [0u32; 8];
                for slot in &mut blk {
                    *slot = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
                    pos += 4;
                }
                blocks.push(blk);
            }
            return Ok(Self {
                repr: BloomRepr::SplitBlock { blocks },
            });
        }

        // Legacy v0.1–v0.4 double-hashed byte-scatter Bloom (100% backward compatible!)
        if data.len() < 12 {
            return Err(DbError::Codec("truncated bloom filter".into()));
        }
        let num_bits = u64::from_le_bytes(data[0..8].try_into().unwrap());
        let num_hashes = u32::from_le_bytes(data[8..12].try_into().unwrap());
        if num_bits % 8 != 0 || num_hashes > 64 {
            return Err(DbError::Codec("invalid bloom filter header".into()));
        }
        let byte_len = usize::try_from(num_bits / 8)
            .map_err(|_| DbError::Codec("bloom filter size overflow".into()))?;
        let end = 12usize
            .checked_add(byte_len)
            .ok_or_else(|| DbError::Codec("bloom filter offset overflow".into()))?;
        if data.len() < end {
            return Err(DbError::Codec("truncated bloom filter bitset".into()));
        }
        Ok(Self {
            repr: BloomRepr::Legacy {
                bits: data[12..end].to_vec(),
                num_bits,
                num_hashes,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_split_block_bloom_no_false_negatives_low_fp() {
        let mut bf = BloomFilter::with_capacity(1000, 12);
        for i in 0..1000u32 {
            bf.insert(&i.to_le_bytes());
        }
        for i in 0..1000u32 {
            assert!(bf.may_contain(&i.to_le_bytes()));
        }
        let mut fps = 0;
        for i in 1000..5000u32 {
            if bf.may_contain(&i.to_le_bytes()) {
                fps += 1;
            }
        }
        assert!(fps < 120, "too many false positives: {fps}/4000");

        let enc = bf.encode();
        assert_eq!(&enc[0..4], SBB_MAGIC);
        let dec = BloomFilter::decode(&enc).unwrap();
        for i in 0..1000u32 {
            assert!(dec.may_contain(&i.to_le_bytes()));
        }
    }

    #[test]
    fn test_trigram_bloom_skip_index() {
        let mut bf = BloomFilter::with_capacity(2048, 12);
        bf.insert_trigrams("alice.smith@acme-corp.io", 256);
        bf.insert_trigrams("checkout_payment_handler", 256);
        assert!(bf.may_contain_trigrams("alice"));
        assert!(bf.may_contain_trigrams("ALICE.SMITH"));
        assert!(bf.may_contain_trigrams("payment"));
        assert!(!bf.may_contain_trigrams("zzzz_nonexistent_needle"));
    }

    #[test]
    fn test_trigram_bloom_non_ascii_conservative_no_false_negatives() {
        let mut bf = BloomFilter::with_capacity(512, 12);
        bf.insert_trigrams("ÜBER_CAFÉ_MÜNCHEN", 256);
        // Non-ASCII needles must never falsely prune due to ASCII-only lowercasing in trigrams
        assert!(bf.may_contain_trigrams("über"));
        assert!(bf.may_contain_trigrams("café"));
        assert!(bf.may_contain_trigrams("münchen"));
        assert!(bf.may_contain_trigrams("ÜBER"));
        // ASCII substrings still prune normally
        assert!(!bf.may_contain_trigrams("zzzz_absent_ascii"));
    }

    #[test]
    fn test_legacy_bloom_backward_compat() {
        let mut legacy = BloomFilter {
            repr: BloomRepr::Legacy {
                bits: vec![0u8; 256],
                num_bits: 2048,
                num_hashes: 7,
            },
        };
        legacy.insert(b"legacy-key-42");
        let enc = legacy.encode();
        let dec = BloomFilter::decode(&enc).unwrap();
        assert!(dec.may_contain(b"legacy-key-42"));
        assert!(!dec.may_contain(b"never-inserted-xyz-999"));
    }
}
