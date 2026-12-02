//! Pure-Rust HyperLogLog++ (Heule, Nunkesser, Hall — EDBT 2013 / Google BigQuery).
//!
//! Hybrid Exact-Sparse + Dense HLL++ cardinality sketch for petabyte-scale `COUNT(DISTINCT ...)`:
//! - **Exact Sparse Mode (`<= 2,048` unique items):** stores exact 64-bit hashes in a `HashSet<u64>`,
//!   delivering **0.000% error** on small/medium cardinalities (zero pagination or KPI drift!).
//! - **Dense HLL++ Mode (`> 2,048` unique items):** `p = 14` (`m = 16,384` registers = 16 KiB fixed RAM,
//!   ~0.81% standard error, LinearCounting small-range correction, associative `merge(&other)` across
//!   unlimited shards without ever shuffling raw IDs!).

use std::collections::HashSet;

use crate::codec::base64::{base64_decode, base64_encode};
use crate::codec::lz4;
use crate::error::{DbError, Result};

const HLL_P: u32 = 14;
const HLL_M: usize = 1 << HLL_P; // 16,384 registers
const HLL_ALPHA_M: f64 = 0.7213 / (1.0 + 1.079 / (HLL_M as f64));
const SPARSE_LIMIT: usize = 2_048;

/// Fast avalanche 64-bit mixer (xxHash/SplitMix64 quality) over arbitrary byte slices.
#[inline]
pub fn hash64_bytes(data: &[u8]) -> u64 {
    // FNV-1a 64-bit + Murmur3/SplitMix64 finalizer (zero alloc, uniform bit distribution)
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^ (h >> 31)
}

#[derive(Debug, Clone)]
enum HllRepr {
    Sparse(HashSet<u64>),
    Dense(Vec<u8>),
}

/// Mergeable HyperLogLog++ distinct-count sketch with exact sparse small-cardinality mode.
#[derive(Debug, Clone)]
pub struct HllSketch {
    repr: HllRepr,
}

impl Default for HllSketch {
    fn default() -> Self {
        Self::new()
    }
}

impl HllSketch {
    pub fn new() -> Self {
        Self {
            repr: HllRepr::Sparse(HashSet::new()),
        }
    }

    #[inline]
    fn add_hash_to_regs(regs: &mut [u8], h: u64) {
        let idx = (h >> (64 - HLL_P)) as usize;
        let rem = (h << HLL_P) | (1u64 << (HLL_P - 1));
        let rho = (rem.leading_zeros() as u8).saturating_add(1);
        if rho > regs[idx] {
            regs[idx] = rho;
        }
    }

    fn promote_to_dense(&mut self) {
        if let HllRepr::Sparse(ref set) = self.repr {
            let mut regs = vec![0u8; HLL_M];
            for &h in set {
                Self::add_hash_to_regs(&mut regs, h);
            }
            self.repr = HllRepr::Dense(regs);
        }
    }

    #[inline]
    pub fn insert_hash(&mut self, h: u64) {
        match &mut self.repr {
            HllRepr::Sparse(set) => {
                set.insert(h);
                if set.len() > SPARSE_LIMIT {
                    self.promote_to_dense();
                }
            }
            HllRepr::Dense(regs) => Self::add_hash_to_regs(regs, h),
        }
    }

    #[inline]
    pub fn insert_bytes(&mut self, data: &[u8]) {
        self.insert_hash(hash64_bytes(data));
    }

    #[inline]
    pub fn insert_str(&mut self, s: &str) {
        self.insert_bytes(s.as_bytes());
    }

    /// Commutative, associative merge of another shard's `HllSketch` into `self`.
    pub fn merge(&mut self, other: &HllSketch) {
        match (&mut self.repr, &other.repr) {
            (HllRepr::Sparse(a), HllRepr::Sparse(b)) => {
                for &h in b {
                    a.insert(h);
                }
                if a.len() > SPARSE_LIMIT {
                    self.promote_to_dense();
                }
            }
            (HllRepr::Dense(a), HllRepr::Sparse(b)) => {
                for &h in b {
                    Self::add_hash_to_regs(a, h);
                }
            }
            (HllRepr::Sparse(_), HllRepr::Dense(b)) => {
                self.promote_to_dense();
                if let HllRepr::Dense(a) = &mut self.repr {
                    for (da, &db) in a.iter_mut().zip(b.iter()) {
                        if db > *da {
                            *da = db;
                        }
                    }
                }
            }
            (HllRepr::Dense(a), HllRepr::Dense(b)) => {
                for (da, &db) in a.iter_mut().zip(b.iter()) {
                    if db > *da {
                        *da = db;
                    }
                }
            }
        }
    }

    /// Distinct cardinality estimate (exact for `<= 2,048` unique items, ~0.8% std error above).
    pub fn estimate(&self) -> u64 {
        match &self.repr {
            HllRepr::Sparse(set) => set.len() as u64,
            HllRepr::Dense(regs) => {
                let mut sum_inv = 0.0f64;
                let mut zeros = 0usize;
                for &r in regs {
                    if r == 0 {
                        zeros += 1;
                    }
                    sum_inv += 2.0f64.powi(-(r as i32));
                }
                let m = HLL_M as f64;
                let raw_est = HLL_ALPHA_M * m * m / sum_inv;
                let est = if raw_est <= 2.5 * m && zeros > 0 {
                    // LinearCounting small-range correction
                    m * (m / (zeros as f64)).ln()
                } else {
                    raw_est
                };
                est.round().max(0.0) as u64
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        match &self.repr {
            HllRepr::Sparse(set) => set.is_empty(),
            HllRepr::Dense(regs) => regs.iter().all(|&r| r == 0),
        }
    }

    /// Compact LZ4 + Base64 wire representation for distributed Coordinator scatter-gather merges.
    pub fn to_wire_b64(&self) -> String {
        let mut raw = Vec::new();
        match &self.repr {
            HllRepr::Sparse(set) => {
                raw.push(1u8);
                raw.extend_from_slice(&(set.len() as u32).to_le_bytes());
                for &h in set {
                    raw.extend_from_slice(&h.to_le_bytes());
                }
            }
            HllRepr::Dense(regs) => {
                raw.push(2u8);
                raw.extend_from_slice(regs);
            }
        }
        base64_encode(&lz4::compress(&raw))
    }

    pub fn from_wire_b64(b64: &str) -> Result<Self> {
        let comp = base64_decode(b64)?;
        let raw = lz4::decompress_bounded(&comp, 64 * 1024)?;
        if raw.is_empty() {
            return Err(DbError::Codec("empty HLL wire payload".into()));
        }
        match raw[0] {
            1 => {
                if raw.len() < 5 {
                    return Err(DbError::Codec("truncated sparse HLL header".into()));
                }
                let n = u32::from_le_bytes(raw[1..5].try_into().unwrap()) as usize;
                let expected = 5usize
                    .checked_add(
                        n.checked_mul(8)
                            .ok_or_else(|| DbError::Codec("sparse HLL size overflow".into()))?,
                    )
                    .ok_or_else(|| DbError::Codec("sparse HLL size overflow".into()))?;
                if n > SPARSE_LIMIT || raw.len() != expected {
                    return Err(DbError::Codec("corrupt sparse HLL payload".into()));
                }
                let mut set = HashSet::with_capacity(n);
                for i in 0..n {
                    let off = 5 + i * 8;
                    set.insert(u64::from_le_bytes(raw[off..off + 8].try_into().unwrap()));
                }
                Ok(Self {
                    repr: HllRepr::Sparse(set),
                })
            }
            2 => {
                if raw.len() != 1 + HLL_M {
                    return Err(DbError::Codec("corrupt dense HLL register count".into()));
                }
                Ok(Self {
                    repr: HllRepr::Dense(raw[1..].to_vec()),
                })
            }
            other => Err(DbError::Codec(format!("unknown HLL wire tag {other}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hll_exact_sparse_and_distributed_dense_merge() {
        // 1. Small/medium cardinality is 100.000% exact
        let mut exact = HllSketch::new();
        for i in 0..500u64 {
            exact.insert_str(&format!("user_{i}"));
            exact.insert_str(&format!("user_{i}")); // duplicates
        }
        assert_eq!(exact.estimate(), 500);

        // 2. Large distributed cardinality across 3 overlapping shards (50k unique users)
        let mut s1 = HllSketch::new();
        let mut s2 = HllSketch::new();
        let mut s3 = HllSketch::new();
        for i in 0..30_000u64 {
            s1.insert_str(&format!("u_{i:08}"));
        }
        for i in 15_000..40_000u64 {
            s2.insert_str(&format!("u_{i:08}"));
        }
        for i in 25_000..50_000u64 {
            s3.insert_str(&format!("u_{i:08}"));
        }
        let d1 = HllSketch::from_wire_b64(&s1.to_wire_b64()).unwrap();
        let d2 = HllSketch::from_wire_b64(&s2.to_wire_b64()).unwrap();
        let d3 = HllSketch::from_wire_b64(&s3.to_wire_b64()).unwrap();
        let mut merged = HllSketch::new();
        merged.merge(&d1);
        merged.merge(&d2);
        merged.merge(&d3);
        let est = merged.estimate();
        let rel_err = ((est as f64) - 50_000.0).abs() / 50_000.0;
        assert!(
            rel_err < 0.03,
            "HLL++ distributed merge expected ~50,000, got {est} (rel_err={rel_err:.4})"
        );
    }

    #[test]
    fn test_hll_from_wire_b64_rejects_zip_bomb_and_corrupt_sparse() {
        // 1. LZ4 zip-bomb (512 KiB of zeros compressed to tiny payload -> exceeds 64 KiB cap)
        let bomb_raw = vec![0u8; 512 * 1024];
        let bomb_b64 = base64_encode(&lz4::compress(&bomb_raw));
        assert!(HllSketch::from_wire_b64(&bomb_b64).is_err());

        // 2. Forged 5-byte LZ4 header claiming 200 MiB output -> rejected before allocation
        let mut fake_hdr = vec![1u8];
        fake_hdr.extend_from_slice(&(200u32 * 1024 * 1024).to_le_bytes());
        fake_hdr.push(0u8);
        assert!(HllSketch::from_wire_b64(&base64_encode(&fake_hdr)).is_err());

        // 3. Sparse count exceeding SPARSE_LIMIT (2049 hashes) -> rejected
        let over_n = (SPARSE_LIMIT + 1) as u32;
        let mut raw = Vec::with_capacity(5 + (over_n as usize) * 8);
        raw.push(1u8);
        raw.extend_from_slice(&over_n.to_le_bytes());
        for i in 0..over_n {
            raw.extend_from_slice(&(i as u64).to_le_bytes());
        }
        assert!(HllSketch::from_wire_b64(&base64_encode(&lz4::compress(&raw))).is_err());

        // 4. Sparse count u32::MAX -> rejected without overflow panic
        let mut overflow_raw = vec![1u8];
        overflow_raw.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(HllSketch::from_wire_b64(&base64_encode(&lz4::compress(&overflow_raw))).is_err());

        // 5. Trailing garbage in sparse payload -> rejected
        let mut trailing = vec![1u8];
        trailing.extend_from_slice(&1u32.to_le_bytes());
        trailing.extend_from_slice(&42u64.to_le_bytes());
        trailing.push(0xFF);
        assert!(HllSketch::from_wire_b64(&base64_encode(&lz4::compress(&trailing))).is_err());
    }
}
