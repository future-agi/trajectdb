//! Pure-Rust HyperLogLog++ (Heule, Nunkesser, Hall — EDBT 2013 / Google BigQuery).
//!
//! Hybrid Exact-Sparse + Dense HLL++ cardinality sketch for petabyte-scale `COUNT(DISTINCT ...)`:
//! - **Zero-Alloc Tiny / Exact Sparse Mode (`<= 512` unique items):**
//!   - `0..=2` unique hashes are stored inline (`Empty` / `One` / `Two`) with **ZERO heap allocation**
//!     (32 bytes total struct size!).
//!   - `3..=512` unique hashes are stored in a sorted, deduplicated `Vec<u64>` (`24..4,096` bytes
//!     heap), delivering **0.000% error** on small/medium groups and **250x–500x RAM reduction**
//!     compared to eagerly allocating 16 KiB dense registers per group!
//!   - Wire format uses compact uncompressed `b"HLLS"` + `u16 count` + `count * 8` LE bytes
//!     (`14` bytes for 1 item, `46` bytes for 5 items — zero LZ4 overhead on incompressible hashes!).
//! - **Dense HLL++ Mode (`> 512` unique items):** `p = 14` (`m = 16,384` registers = 16 KiB boxed
//!   registers, ~0.81% standard error, LinearCounting small-range correction, associative
//!   `merge(&other)` across unlimited shards without ever shuffling raw IDs!).
//! - **100% Backward-Compatible Decoding:** `from_bytes` / `from_wire_b64` seamlessly decode:
//!   1. Compact `b"HLLS"` sparse wire payloads;
//!   2. Legacy LZ4-framed tag-1 sparse payloads (up to 2,048 hashes, auto-promoting `> 512` to Dense)
//!      and tag-2 dense payloads stored in existing `.tseg` files;
//!   3. Raw 16,384-byte legacy dense register buffers.

use crate::codec::base64::{base64_decode, base64_encode};
use crate::codec::lz4;
use crate::error::{DbError, Result};

const HLL_P: u32 = 14;
const HLL_M: usize = 1 << HLL_P; // 16,384 registers
const HLL_ALPHA_M: f64 = 0.7213 / (1.0 + 1.079 / (HLL_M as f64));
/// Maximum exact 64-bit hashes retained in Sparse mode before automatic promotion to Dense (16 KiB).
pub const SPARSE_LIMIT: usize = 512;
/// Maximum sparse count accepted from legacy LZ4 tag-1 payloads written by pre-Wave-2 `.tseg` segments.
const LEGACY_SPARSE_WIRE_MAX: usize = 2_048;
/// Magic header for compact uncompressed Sparse wire payloads (`b"HLLS"` + `u16 count` + `u64`s LE).
const SPARSE_MAGIC: &[u8; 4] = b"HLLS";
/// Maximum valid HLL register value (`rho <= 64 - HLL_P + 1 = 51`, bounded safely at 64).
const MAX_REGISTER_VAL: u8 = 64;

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

/// Bit-exact register-only equivalent of `hash64_bytes(&trace_id_to_hex_stack(tid))`:
/// hashes the 32 lowercase ASCII hex bytes of a 16-byte `TraceId` without materializing a buffer.
#[inline(always)]
pub fn hash64_trace_id_hex(tid: &[u8; 16]) -> u64 {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in tid {
        h ^= HEX[(b >> 4) as usize] as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
        h ^= HEX[(b & 0x0f) as usize] as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^ (h >> 31)
}

#[inline]
fn alloc_dense_zeros() -> Box<[u8; HLL_M]> {
    // Allocate directly on the heap via Vec to avoid any 16 KiB stack spike on debug worker threads.
    vec![0u8; HLL_M]
        .into_boxed_slice()
        .try_into()
        .expect("HLL_M buffer length matches Box<[u8; HLL_M]>")
}

#[derive(Debug, Clone)]
enum HllStorage {
    Empty,
    One(u64),
    Two([u64; 2]), // sorted strictly ascending: a < b
    Sparse(Vec<u64>), // sorted strictly ascending, len in 3..=SPARSE_LIMIT
    Dense(Box<[u8; HLL_M]>),
}

/// Mergeable HyperLogLog++ distinct-count sketch with zero-alloc tiny & exact sparse modes.
#[derive(Debug, Clone)]
pub struct HllSketch {
    repr: HllStorage,
}

impl Default for HllSketch {
    fn default() -> Self {
        Self::new()
    }
}

impl HllSketch {
    pub fn new() -> Self {
        Self {
            repr: HllStorage::Empty,
        }
    }

    /// Construct a Dense `HllSketch` from a raw 16,384-byte register slice.
    pub fn from_registers(regs: &[u8]) -> Result<Self> {
        if regs.len() != HLL_M {
            return Err(DbError::Codec(format!(
                "corrupt dense HLL register count: expected {HLL_M}, got {}",
                regs.len()
            )));
        }
        if regs.iter().any(|&r| r > MAX_REGISTER_VAL) {
            return Err(DbError::Codec(
                "corrupt dense HLL register value exceeds maximum rho".into(),
            ));
        }
        let mut boxed = alloc_dense_zeros();
        boxed.copy_from_slice(regs);
        Ok(Self {
            repr: HllStorage::Dense(boxed),
        })
    }

    /// Returns `true` when the sketch is currently in compact Sparse/inline mode (not Dense).
    #[inline]
    pub fn is_sparse(&self) -> bool {
        !matches!(self.repr, HllStorage::Dense(_))
    }

    /// Estimated total memory footprint (inline struct + heap allocations) in bytes.
    #[inline]
    pub fn estimated_memory_bytes(&self) -> usize {
        let base = std::mem::size_of::<Self>();
        match &self.repr {
            HllStorage::Empty | HllStorage::One(_) | HllStorage::Two(_) => base,
            HllStorage::Sparse(v) => base + v.capacity() * std::mem::size_of::<u64>(),
            HllStorage::Dense(_) => base + HLL_M,
        }
    }

    #[inline]
    fn sparse_slice(&self) -> Option<&[u64]> {
        match &self.repr {
            HllStorage::Empty => Some(&[]),
            HllStorage::One(h) => Some(std::slice::from_ref(h)),
            HllStorage::Two(pair) => Some(pair.as_slice()),
            HllStorage::Sparse(v) => Some(v.as_slice()),
            HllStorage::Dense(_) => None,
        }
    }

    /// Construct an `HllSketch` from an unsorted/possibly-duplicated list of 64-bit hashes.
    /// Sorts & deduplicates ONCE in O(N log N) instead of O(N²) incremental sorted inserts.
    #[inline]
    pub fn from_unsorted_hashes(mut v: Vec<u64>) -> Self {
        if v.len() > 1 {
            v.sort_unstable();
            v.dedup();
        }
        Self::from_sorted_dedup_vec(v)
    }

    /// Append-only batch accumulator for high-throughput parallel HLL construction & multi-shard
    /// sparse aggregation (`O(1)` push + single `sort_unstable(); dedup()` on finalize/promotion,
    /// avoiding repeated O(N) sorted re-merges across shards/workers).
    #[inline]
    pub fn batch_acc() -> HllBatchAcc {
        HllBatchAcc::default()
    }

    #[inline]
    fn from_sorted_dedup_vec(v: Vec<u64>) -> Self {
        match v.len() {
            0 => Self {
                repr: HllStorage::Empty,
            },
            1 => Self {
                repr: HllStorage::One(v[0]),
            },
            2 => Self {
                repr: HllStorage::Two([v[0], v[1]]),
            },
            n if n <= SPARSE_LIMIT => Self {
                repr: HllStorage::Sparse(v),
            },
            _ => {
                let mut regs = alloc_dense_zeros();
                for &h in &v {
                    Self::add_hash_to_regs(&mut *regs, h);
                }
                Self {
                    repr: HllStorage::Dense(regs),
                }
            }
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

    #[inline]
    pub fn insert_hash(&mut self, h: u64) {
        match &mut self.repr {
            HllStorage::Empty => {
                self.repr = HllStorage::One(h);
            }
            HllStorage::One(a) => {
                let a = *a;
                if h != a {
                    self.repr = if h < a {
                        HllStorage::Two([h, a])
                    } else {
                        HllStorage::Two([a, h])
                    };
                }
            }
            HllStorage::Two([a, b]) => {
                let (a, b) = (*a, *b);
                if h == a || h == b {
                    return;
                }
                let mut v = Vec::with_capacity(4);
                if h < a {
                    v.extend_from_slice(&[h, a, b]);
                } else if h < b {
                    v.extend_from_slice(&[a, h, b]);
                } else {
                    v.extend_from_slice(&[a, b, h]);
                }
                self.repr = HllStorage::Sparse(v);
            }
            HllStorage::Sparse(v) => match v.binary_search(&h) {
                Ok(_) => {}
                Err(pos) => {
                    if v.len() < SPARSE_LIMIT {
                        v.insert(pos, h);
                    } else {
                        let mut regs = alloc_dense_zeros();
                        for &x in v.iter() {
                            Self::add_hash_to_regs(&mut *regs, x);
                        }
                        Self::add_hash_to_regs(&mut *regs, h);
                        self.repr = HllStorage::Dense(regs);
                    }
                }
            },
            HllStorage::Dense(regs) => Self::add_hash_to_regs(&mut **regs, h),
        }
    }

    /// Alias for [`Self::insert_hash`].
    #[inline]
    pub fn add_hash(&mut self, h: u64) {
        self.insert_hash(h);
    }

    #[inline]
    pub fn insert_bytes(&mut self, data: &[u8]) {
        self.insert_hash(hash64_bytes(data));
    }

    #[inline]
    pub fn insert_str(&mut self, s: &str) {
        self.insert_bytes(s.as_bytes());
    }

    /// O(|self| + |sb|) two-pointer sorted union of a strictly ascending deduplicated `sb` slice
    /// into `self` using a reusable `merge_buf: &mut Vec<u64>` scratch (ZERO per-merge allocations!).
    fn merge_sorted_dedup_slice_with_buf(&mut self, sb: &[u64], merge_buf: &mut Vec<u64>) {
        if sb.is_empty() {
            return;
        }
        if let HllStorage::Dense(ref mut regs) = self.repr {
            for &h in sb {
                Self::add_hash_to_regs(&mut **regs, h);
            }
            return;
        }
        if matches!(self.repr, HllStorage::Empty) {
            self.repr = match sb.len() {
                1 => HllStorage::One(sb[0]),
                2 => HllStorage::Two([sb[0], sb[1]]),
                n if n <= SPARSE_LIMIT => HllStorage::Sparse(sb.to_vec()),
                _ => {
                    let mut regs = alloc_dense_zeros();
                    for &h in sb {
                        Self::add_hash_to_regs(&mut *regs, h);
                    }
                    HllStorage::Dense(regs)
                }
            };
            return;
        }
        let Some(sa) = self.sparse_slice() else {
            unreachable!("Dense handled above");
        };
        if sa.len() + sb.len() <= 2 {
            for &h in sb {
                self.insert_hash(h);
            }
            return;
        }
        merge_buf.clear();
        let cap = sa.len().saturating_add(sb.len()).min(SPARSE_LIMIT);
        if merge_buf.capacity() < cap {
            merge_buf.reserve(cap - merge_buf.capacity());
        }
        let (mut i, mut j) = (0usize, 0usize);
        let mut promoted: Option<Box<[u8; HLL_M]>> = None;

        while i < sa.len() && j < sb.len() {
            let next_h = match sa[i].cmp(&sb[j]) {
                std::cmp::Ordering::Less => {
                    let h = sa[i];
                    i += 1;
                    h
                }
                std::cmp::Ordering::Greater => {
                    let h = sb[j];
                    j += 1;
                    h
                }
                std::cmp::Ordering::Equal => {
                    let h = sa[i];
                    i += 1;
                    j += 1;
                    h
                }
            };
            if let Some(ref mut regs) = promoted {
                Self::add_hash_to_regs(&mut **regs, next_h);
            } else if merge_buf.len() < SPARSE_LIMIT {
                merge_buf.push(next_h);
            } else {
                let mut regs = alloc_dense_zeros();
                for &x in merge_buf.iter() {
                    Self::add_hash_to_regs(&mut *regs, x);
                }
                Self::add_hash_to_regs(&mut *regs, next_h);
                promoted = Some(regs);
            }
        }
        for &h in &sa[i..] {
            if let Some(ref mut regs) = promoted {
                Self::add_hash_to_regs(&mut **regs, h);
            } else if merge_buf.len() < SPARSE_LIMIT {
                merge_buf.push(h);
            } else {
                let mut regs = alloc_dense_zeros();
                for &x in merge_buf.iter() {
                    Self::add_hash_to_regs(&mut *regs, x);
                }
                Self::add_hash_to_regs(&mut *regs, h);
                promoted = Some(regs);
            }
        }
        for &h in &sb[j..] {
            if let Some(ref mut regs) = promoted {
                Self::add_hash_to_regs(&mut **regs, h);
            } else if merge_buf.len() < SPARSE_LIMIT {
                merge_buf.push(h);
            } else {
                let mut regs = alloc_dense_zeros();
                for &x in merge_buf.iter() {
                    Self::add_hash_to_regs(&mut *regs, x);
                }
                Self::add_hash_to_regs(&mut *regs, h);
                promoted = Some(regs);
            }
        }

        if let Some(regs) = promoted {
            self.repr = HllStorage::Dense(regs);
            return;
        }
        match merge_buf.len() {
            0 => self.repr = HllStorage::Empty,
            1 => self.repr = HllStorage::One(merge_buf[0]),
            2 => self.repr = HllStorage::Two([merge_buf[0], merge_buf[1]]),
            _ => {
                if let HllStorage::Sparse(ref mut v) = self.repr {
                    v.clear();
                    v.extend_from_slice(merge_buf);
                } else {
                    self.repr = HllStorage::Sparse(merge_buf.clone());
                }
            }
        }
    }

    /// Commutative, associative merge using a reusable `merge_buf` scratch (zero per-merge allocs!).
    pub fn merge_with_scratch(&mut self, other: &HllSketch, merge_buf: &mut Vec<u64>) {
        if other.is_empty() {
            return;
        }
        if self.is_empty() {
            *self = other.clone();
            return;
        }
        if let Some(sb) = other.sparse_slice() {
            self.merge_sorted_dedup_slice_with_buf(sb, merge_buf);
            return;
        }
        self.merge(other);
    }

    /// Commutative, associative merge of another shard's `HllSketch` into `self`.
    pub fn merge(&mut self, other: &HllSketch) {
        if other.is_empty() {
            return;
        }
        if self.is_empty() {
            *self = other.clone();
            return;
        }
        if let (Some(sa), Some(sb)) = (self.sparse_slice(), other.sparse_slice()) {
            // Fast inline path for tiny merges (avoiding Vec allocation when union <= 2)
            if sa.len() + sb.len() <= 2 {
                for &h in sb {
                    self.insert_hash(h);
                }
                return;
            }
            // Linear O(|a| + |b|) two-pointer sorted union with seamless promotion at SPARSE_LIMIT.
            let cap = sa.len().saturating_add(sb.len()).min(SPARSE_LIMIT);
            let mut merged = Vec::with_capacity(cap);
            let (mut i, mut j) = (0usize, 0usize);
            let mut promoted: Option<Box<[u8; HLL_M]>> = None;

            while i < sa.len() && j < sb.len() {
                let next_h = match sa[i].cmp(&sb[j]) {
                    std::cmp::Ordering::Less => {
                        let h = sa[i];
                        i += 1;
                        h
                    }
                    std::cmp::Ordering::Greater => {
                        let h = sb[j];
                        j += 1;
                        h
                    }
                    std::cmp::Ordering::Equal => {
                        let h = sa[i];
                        i += 1;
                        j += 1;
                        h
                    }
                };
                if let Some(ref mut regs) = promoted {
                    Self::add_hash_to_regs(&mut **regs, next_h);
                } else if merged.len() < SPARSE_LIMIT {
                    merged.push(next_h);
                } else {
                    let mut regs = alloc_dense_zeros();
                    for &x in &merged {
                        Self::add_hash_to_regs(&mut *regs, x);
                    }
                    Self::add_hash_to_regs(&mut *regs, next_h);
                    promoted = Some(regs);
                }
            }
            for &h in &sa[i..] {
                if let Some(ref mut regs) = promoted {
                    Self::add_hash_to_regs(&mut **regs, h);
                } else if merged.len() < SPARSE_LIMIT {
                    merged.push(h);
                } else {
                    let mut regs = alloc_dense_zeros();
                    for &x in &merged {
                        Self::add_hash_to_regs(&mut *regs, x);
                    }
                    Self::add_hash_to_regs(&mut *regs, h);
                    promoted = Some(regs);
                }
            }
            for &h in &sb[j..] {
                if let Some(ref mut regs) = promoted {
                    Self::add_hash_to_regs(&mut **regs, h);
                } else if merged.len() < SPARSE_LIMIT {
                    merged.push(h);
                } else {
                    let mut regs = alloc_dense_zeros();
                    for &x in &merged {
                        Self::add_hash_to_regs(&mut *regs, x);
                    }
                    Self::add_hash_to_regs(&mut *regs, h);
                    promoted = Some(regs);
                }
            }

            if let Some(regs) = promoted {
                self.repr = HllStorage::Dense(regs);
            } else {
                *self = Self::from_sorted_dedup_vec(merged);
            }
            return;
        }

        match (&mut self.repr, &other.repr) {
            (HllStorage::Dense(a), _) => {
                if let Some(sb) = other.sparse_slice() {
                    for &h in sb {
                        Self::add_hash_to_regs(&mut **a, h);
                    }
                } else if let HllStorage::Dense(b) = &other.repr {
                    crate::codec::simd_arch::simd_hll_dense_max_merge_hw(&mut **a, &**b);
                }
            }
            (_, HllStorage::Dense(b)) => {
                let mut regs = b.clone();
                if let Some(sa) = self.sparse_slice() {
                    for &h in sa {
                        Self::add_hash_to_regs(&mut *regs, h);
                    }
                }
                self.repr = HllStorage::Dense(regs);
            }
            _ => unreachable!("handled sparse+sparse above"),
        }
    }

    /// Distinct cardinality estimate (exact for `<= 512` unique items, ~0.81% std error above).
    pub fn estimate(&self) -> u64 {
        match &self.repr {
            HllStorage::Empty => 0,
            HllStorage::One(_) => 1,
            HllStorage::Two(_) => 2,
            HllStorage::Sparse(v) => v.len() as u64,
            HllStorage::Dense(regs) => {
                let mut sum_inv = 0.0f64;
                let mut zeros = 0usize;
                for &r in regs.iter() {
                    if r == 0 {
                        zeros += 1;
                        sum_inv += 1.0;
                    } else if r <= MAX_REGISTER_VAL {
                        // Exact IEEE-754 power-of-two `2^(-r)` without libm `powi` overhead.
                        sum_inv += f64::from_bits((1023u64 - (r as u64)) << 52);
                    } else {
                        sum_inv += 2.0f64.powi(-(r as i32));
                    }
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
            HllStorage::Empty => true,
            HllStorage::One(_) | HllStorage::Two(_) => false,
            HllStorage::Sparse(v) => v.is_empty(),
            HllStorage::Dense(regs) => regs.iter().all(|&r| r == 0),
        }
    }

    /// Compact wire/storage representation:
    /// - Sparse (`<= 512` items): `b"HLLS"` + `u16 count LE` + `count * 8B LE` (`14B` for 1 item!).
    /// - Dense (`> 512` items): LZ4-compressed `[2u8, 16384 registers]`.
    pub fn to_bytes(&self) -> Vec<u8> {
        if let Some(hashes) = self.sparse_slice() {
            let mut out = Vec::with_capacity(6 + hashes.len() * 8);
            out.extend_from_slice(SPARSE_MAGIC);
            out.extend_from_slice(&(hashes.len() as u16).to_le_bytes());
            for &h in hashes {
                out.extend_from_slice(&h.to_le_bytes());
            }
            return out;
        }
        match &self.repr {
            HllStorage::Dense(regs) => {
                let mut raw = Vec::with_capacity(1 + HLL_M);
                raw.push(2u8);
                raw.extend_from_slice(&**regs);
                lz4::compress(&raw)
            }
            _ => unreachable!("sparse handled above"),
        }
    }

    /// Decode an `HllSketch` from compact `b"HLLS"` sparse bytes, legacy LZ4-framed sparse/dense
    /// bytes (`.tseg` backward compatibility), or raw 16,384-byte dense register buffers.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() {
            return Err(DbError::Codec("empty HLL wire payload".into()));
        }

        // 1. Fast path: compact uncompressed Sparse format (`b"HLLS"` + u16 + sorted u64s LE)
        if bytes.starts_with(SPARSE_MAGIC) {
            if bytes.len() < 6 {
                return Err(DbError::Codec("truncated sparse HLL header".into()));
            }
            let n = u16::from_le_bytes([bytes[4], bytes[5]]) as usize;
            let expected = 6usize
                .checked_add(
                    n.checked_mul(8)
                        .ok_or_else(|| DbError::Codec("sparse HLL size overflow".into()))?,
                )
                .ok_or_else(|| DbError::Codec("sparse HLL size overflow".into()))?;
            if n > SPARSE_LIMIT || bytes.len() != expected {
                return Err(DbError::Codec("corrupt sparse HLL payload".into()));
            }
            let mut vals = Vec::with_capacity(n);
            let mut sorted = true;
            let mut prev = 0u64;
            for i in 0..n {
                let off = 6 + i * 8;
                let h = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
                if i > 0 && h <= prev {
                    sorted = false;
                }
                prev = h;
                vals.push(h);
            }
            if !sorted {
                vals.sort_unstable();
                vals.dedup();
            }
            return Ok(Self::from_sorted_dedup_vec(vals));
        }

        // 2. Legacy LZ4-framed format (tag 1 = sparse up to 2,048 hashes; tag 2 = 16 KiB dense)
        let lz4_res = Self::decode_legacy_lz4(bytes);
        if lz4_res.is_ok() {
            return lz4_res;
        }

        // 3. Legacy raw uncompressed 16,384-byte dense register buffer backward compatibility
        if bytes.len() == HLL_M && bytes.iter().all(|&r| r <= MAX_REGISTER_VAL) {
            return Self::from_registers(bytes);
        }

        lz4_res
    }

    fn decode_legacy_lz4(comp: &[u8]) -> Result<Self> {
        let raw = lz4::decompress_bounded(comp, 64 * 1024)?;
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
                if n > LEGACY_SPARSE_WIRE_MAX || raw.len() != expected {
                    return Err(DbError::Codec("corrupt sparse HLL payload".into()));
                }
                let mut vals = Vec::with_capacity(n);
                for i in 0..n {
                    let off = 5 + i * 8;
                    vals.push(u64::from_le_bytes(raw[off..off + 8].try_into().unwrap()));
                }
                vals.sort_unstable();
                vals.dedup();
                Ok(Self::from_sorted_dedup_vec(vals))
            }
            2 => {
                if raw.len() != 1 + HLL_M {
                    return Err(DbError::Codec("corrupt dense HLL register count".into()));
                }
                Self::from_registers(&raw[1..])
            }
            other => Err(DbError::Codec(format!("unknown HLL wire tag {other}"))),
        }
    }

    /// Compact Base64 wire representation for distributed Coordinator scatter-gather merges.
    /// Uses a stack buffer for sparse `b"HLLS"` payloads (`<= 4,102` bytes) to avoid intermediate
    /// heap `Vec<u8>` allocations across hundreds of hourly/entity buckets per shard!
    pub fn to_wire_b64(&self) -> String {
        if let Some(hashes) = self.sparse_slice()
            && hashes.len() <= SPARSE_LIMIT
        {
            let total = 6 + hashes.len() * 8;
            let mut stack = [0u8; 6 + SPARSE_LIMIT * 8];
            stack[0..4].copy_from_slice(SPARSE_MAGIC);
            stack[4..6].copy_from_slice(&(hashes.len() as u16).to_le_bytes());
            for (i, &h) in hashes.iter().enumerate() {
                let off = 6 + i * 8;
                stack[off..off + 8].copy_from_slice(&h.to_le_bytes());
            }
            return base64_encode(&stack[..total]);
        }
        base64_encode(&self.to_bytes())
    }

    pub fn from_wire_b64(b64: &str) -> Result<Self> {
        let comp = base64_decode(b64)?;
        Self::from_bytes(&comp)
    }

    #[inline]
    fn merge_dense_registers(&mut self, src_regs: &[u8]) -> Result<()> {
        if src_regs.len() != HLL_M {
            return Err(DbError::Codec(format!(
                "corrupt dense HLL register count: expected {HLL_M}, got {}",
                src_regs.len()
            )));
        }
        if src_regs.iter().any(|&r| r > MAX_REGISTER_VAL) {
            return Err(DbError::Codec(
                "corrupt dense HLL register value exceeds maximum rho".into(),
            ));
        }
        match &mut self.repr {
            HllStorage::Dense(dst) => {
                crate::codec::simd_arch::simd_hll_dense_max_merge_hw(&mut **dst, src_regs);
            }
            HllStorage::Empty => {
                if src_regs.iter().all(|&r| r == 0) {
                    return Ok(());
                }
                let mut regs = alloc_dense_zeros();
                regs.copy_from_slice(src_regs);
                self.repr = HllStorage::Dense(regs);
            }
            _ => {
                if src_regs.iter().all(|&r| r == 0) {
                    return Ok(());
                }
                let mut regs = alloc_dense_zeros();
                regs.copy_from_slice(src_regs);
                if let Some(sa) = self.sparse_slice() {
                    for &h in sa {
                        Self::add_hash_to_regs(&mut *regs, h);
                    }
                }
                self.repr = HllStorage::Dense(regs);
            }
        }
        Ok(())
    }

    /// Zero-alloc O(N) streaming merge directly from raw wire bytes (`b"HLLS"`, LZ4 tag-2 dense,
    /// legacy LZ4 tag-1 sparse, or legacy raw 16 KiB dense) using reusable scratch buffers!
    /// Uses O(N) two-pointer sorted union for `b"HLLS"` sparse payloads instead of O(N²) `insert_hash`.
    pub fn merge_bytes_with_bufs(
        &mut self,
        bytes: &[u8],
        dec_buf: &mut Vec<u8>,
        in_buf: &mut Vec<u64>,
        merge_buf: &mut Vec<u64>,
    ) -> Result<()> {
        if bytes.is_empty() {
            return Err(DbError::Codec("empty HLL wire payload".into()));
        }

        // 1. Fast path: compact uncompressed Sparse format (`b"HLLS"` + u16 + sorted u64s LE)
        if bytes.starts_with(SPARSE_MAGIC) {
            if bytes.len() < 6 {
                return Err(DbError::Codec("truncated sparse HLL header".into()));
            }
            let n = u16::from_le_bytes([bytes[4], bytes[5]]) as usize;
            let expected = 6usize
                .checked_add(
                    n.checked_mul(8)
                        .ok_or_else(|| DbError::Codec("sparse HLL size overflow".into()))?,
                )
                .ok_or_else(|| DbError::Codec("sparse HLL size overflow".into()))?;
            if n > SPARSE_LIMIT || bytes.len() != expected {
                return Err(DbError::Codec("corrupt sparse HLL payload".into()));
            }
            if n == 0 {
                return Ok(());
            }
            if let HllStorage::Dense(ref mut regs) = self.repr {
                for chunk in bytes[6..].as_chunks::<8>().0 {
                    Self::add_hash_to_regs(&mut **regs, u64::from_le_bytes(*chunk));
                }
                return Ok(());
            }
            // Load incoming hashes into reusable `in_buf`, verifying strict ascending order in 1 branch!
            in_buf.clear();
            if in_buf.capacity() < n {
                in_buf.reserve(n - in_buf.capacity());
            }
            let mut sorted = true;
            let mut prev = 0u64;
            for (i, chunk) in bytes[6..].as_chunks::<8>().0.iter().enumerate() {
                let h = u64::from_le_bytes(*chunk);
                if i > 0 && h <= prev {
                    sorted = false;
                }
                prev = h;
                in_buf.push(h);
            }
            if !sorted {
                in_buf.sort_unstable();
                in_buf.dedup();
            }
            self.merge_sorted_dedup_slice_with_buf(in_buf, merge_buf);
            return Ok(());
        }

        // 2. LZ4-framed format (tag 2 = 16 KiB dense; tag 1 = legacy sparse up to 2,048 hashes)
        let lz4_res = decompress_lz4_into(bytes, 64 * 1024, dec_buf);
        if lz4_res.is_ok() {
            if dec_buf.is_empty() {
                return Err(DbError::Codec("empty HLL wire payload".into()));
            }
            return match dec_buf[0] {
                2 => self.merge_dense_registers(&dec_buf[1..]),
                1 => {
                    if dec_buf.len() < 5 {
                        return Err(DbError::Codec("truncated sparse HLL header".into()));
                    }
                    let n = u32::from_le_bytes(dec_buf[1..5].try_into().unwrap()) as usize;
                    let expected = 5usize
                        .checked_add(
                            n.checked_mul(8)
                                .ok_or_else(|| DbError::Codec("sparse HLL size overflow".into()))?,
                        )
                        .ok_or_else(|| DbError::Codec("sparse HLL size overflow".into()))?;
                    if n > LEGACY_SPARSE_WIRE_MAX || dec_buf.len() != expected {
                        return Err(DbError::Codec("corrupt sparse HLL payload".into()));
                    }
                    let mut src = HllSketch::from_bytes(bytes)?;
                    if self.is_empty() {
                        std::mem::swap(self, &mut src);
                    } else {
                        self.merge_with_scratch(&src, merge_buf);
                    }
                    Ok(())
                }
                other => Err(DbError::Codec(format!("unknown HLL wire tag {other}"))),
            };
        }

        // 3. Legacy raw uncompressed 16,384-byte dense register buffer backward compatibility
        if bytes.len() == HLL_M && bytes.iter().all(|&r| r <= MAX_REGISTER_VAL) {
            return self.merge_dense_registers(bytes);
        }

        lz4_res
    }

    /// Zero-alloc streaming merge directly from raw wire bytes (`b"HLLS"`, LZ4 tag-2 dense,
    /// legacy LZ4 tag-1 sparse, or legacy raw 16 KiB dense) using a reusable `dec_buf` scratch!
    pub fn merge_bytes_with_scratch(&mut self, bytes: &[u8], dec_buf: &mut Vec<u8>) -> Result<()> {
        let mut in_buf = Vec::new();
        let mut merge_buf = Vec::new();
        self.merge_bytes_with_bufs(bytes, dec_buf, &mut in_buf, &mut merge_buf)
    }

    /// Zero-alloc O(N) streaming merge directly from a borrowed Base64 wire `&str` using reusable
    /// `(raw_buf, dec_buf, in_buf, merge_buf)` scratch buffers (ZERO per-row heap allocations!).
    pub fn merge_wire_b64_with_bufs(
        &mut self,
        b64: &str,
        raw_buf: &mut Vec<u8>,
        dec_buf: &mut Vec<u8>,
        in_buf: &mut Vec<u64>,
        merge_buf: &mut Vec<u64>,
    ) -> Result<()> {
        decode_b64_into(b64, raw_buf)?;
        self.merge_bytes_with_bufs(raw_buf, dec_buf, in_buf, merge_buf)
    }

    /// Zero-alloc streaming merge directly from a borrowed Base64 wire `&str` using reusable
    /// `(raw_buf, dec_buf)` scratch buffers (zero per-row heap allocations!).
    pub fn merge_wire_b64_with_scratch(
        &mut self,
        b64: &str,
        raw_buf: &mut Vec<u8>,
        dec_buf: &mut Vec<u8>,
    ) -> Result<()> {
        decode_b64_into(b64, raw_buf)?;
        self.merge_bytes_with_scratch(raw_buf, dec_buf)
    }
}

/// High-throughput append-only HyperLogLog++ accumulator:
/// - Collects raw 64-bit hashes in O(1) without per-insert binary search or per-shard re-merging.
/// - Periodically compacts (`sort_unstable(); dedup()`) when buffered hashes exceed `1,024`,
///   promoting cleanly to a 16 KiB `Dense` register buffer once unique count exceeds `SPARSE_LIMIT`.
/// - Produces a 100% bit-exact [`HllSketch`] on [`Self::into_sketch`] or exact estimate on [`Self::estimate`].
#[derive(Debug, Clone, Default)]
pub enum HllBatchAcc {
    #[default]
    Empty,
    One(u64),
    Hashes(Vec<u64>),
    Dense(Box<[u8; HLL_M]>),
}

impl HllBatchAcc {
    const COMPACT_THRESHOLD: usize = 1_024;

    #[inline]
    pub fn push_hash(&mut self, h: u64) {
        match self {
            Self::Empty => *self = Self::One(h),
            Self::One(a) => {
                if h != *a {
                    let mut v = Vec::with_capacity(8);
                    v.push(*a);
                    v.push(h);
                    *self = Self::Hashes(v);
                }
            }
            Self::Hashes(v) => {
                v.push(h);
                if v.len() >= Self::COMPACT_THRESHOLD {
                    self.compact_if_needed();
                }
            }
            Self::Dense(regs) => HllSketch::add_hash_to_regs(&mut **regs, h),
        }
    }

    fn compact_if_needed(&mut self) {
        if let Self::Hashes(v) = self {
            v.sort_unstable();
            v.dedup();
            if v.len() > SPARSE_LIMIT {
                let mut regs = alloc_dense_zeros();
                for &x in v.iter() {
                    HllSketch::add_hash_to_regs(&mut *regs, x);
                }
                *self = Self::Dense(regs);
            }
        }
    }

    pub fn extend_from(&mut self, other: Self) {
        match (self, other) {
            (_, Self::Empty) => {}
            (dst @ Self::Empty, src) => *dst = src,
            (dst, Self::One(h)) => dst.push_hash(h),
            (Self::Dense(a), Self::Hashes(v)) => {
                for h in v {
                    HllSketch::add_hash_to_regs(&mut **a, h);
                }
            }
            (Self::Dense(a), Self::Dense(b)) => {
                crate::codec::simd_arch::simd_hll_dense_max_merge_hw(&mut **a, &*b);
            }
            (dst @ Self::One(_), Self::Hashes(mut v)) => {
                let Self::One(a) = *dst else { unreachable!() };
                v.push(a);
                *dst = Self::Hashes(v);
                if let Self::Hashes(ref cur) = *dst
                    && cur.len() >= Self::COMPACT_THRESHOLD
                {
                    dst.compact_if_needed();
                }
            }
            (dst @ Self::One(_), Self::Dense(mut b)) => {
                let Self::One(a) = *dst else { unreachable!() };
                HllSketch::add_hash_to_regs(&mut *b, a);
                *dst = Self::Dense(b);
            }
            (dst @ Self::Hashes(_), Self::Hashes(ov)) => {
                if let Self::Hashes(v) = dst {
                    v.extend_from_slice(&ov);
                    if v.len() >= Self::COMPACT_THRESHOLD {
                        dst.compact_if_needed();
                    }
                }
            }
            (dst @ Self::Hashes(_), Self::Dense(mut b)) => {
                if let Self::Hashes(v) = dst {
                    for &h in v.iter() {
                        HllSketch::add_hash_to_regs(&mut *b, h);
                    }
                }
                *dst = Self::Dense(b);
            }
        }
    }

    /// Zero-alloc streaming merge directly from a borrowed Base64 wire `&str` into `HllBatchAcc`:
    /// appends `b"HLLS"` raw `u64`s straight onto `Vec<u64>` (zero sorted re-merging across shards!).
    pub fn merge_wire_b64_with_scratch(
        &mut self,
        b64: &str,
        raw_buf: &mut Vec<u8>,
        dec_buf: &mut Vec<u8>,
    ) -> Result<()> {
        decode_b64_into(b64, raw_buf)?;
        self.merge_bytes_with_scratch(raw_buf, dec_buf)
    }

    pub fn merge_bytes_with_scratch(&mut self, bytes: &[u8], dec_buf: &mut Vec<u8>) -> Result<()> {
        if bytes.is_empty() {
            return Err(DbError::Codec("empty HLL wire payload".into()));
        }
        if bytes.starts_with(SPARSE_MAGIC) {
            if bytes.len() < 6 {
                return Err(DbError::Codec("truncated sparse HLL header".into()));
            }
            let n = u16::from_le_bytes([bytes[4], bytes[5]]) as usize;
            let expected = 6usize
                .checked_add(
                    n.checked_mul(8)
                        .ok_or_else(|| DbError::Codec("sparse HLL size overflow".into()))?,
                )
                .ok_or_else(|| DbError::Codec("sparse HLL size overflow".into()))?;
            if n > SPARSE_LIMIT || bytes.len() != expected {
                return Err(DbError::Codec("corrupt sparse HLL payload".into()));
            }
            if n == 0 {
                return Ok(());
            }
            let chunks = bytes[6..].as_chunks::<8>().0;
            match self {
                Self::Dense(regs) => {
                    for c in chunks {
                        HllSketch::add_hash_to_regs(&mut **regs, u64::from_le_bytes(*c));
                    }
                }
                Self::Empty => {
                    if n == 1 {
                        *self = Self::One(u64::from_le_bytes(chunks[0]));
                    } else {
                        let mut v = Vec::with_capacity(n.saturating_mul(2).min(SPARSE_LIMIT));
                        for c in chunks {
                            v.push(u64::from_le_bytes(*c));
                        }
                        *self = Self::Hashes(v);
                    }
                }
                Self::One(a) => {
                    let a_val = *a;
                    let mut v = Vec::with_capacity((n + 1).saturating_mul(2).min(SPARSE_LIMIT));
                    v.push(a_val);
                    for c in chunks {
                        v.push(u64::from_le_bytes(*c));
                    }
                    *self = Self::Hashes(v);
                }
                Self::Hashes(v) => {
                    v.reserve(n);
                    for c in chunks {
                        v.push(u64::from_le_bytes(*c));
                    }
                    if v.len() >= Self::COMPACT_THRESHOLD {
                        self.compact_if_needed();
                    }
                }
            }
            return Ok(());
        }

        // Dense / legacy LZ4 / legacy raw dense fallback
        let mut sk = std::mem::take(self).into_sketch();
        sk.merge_bytes_with_scratch(bytes, dec_buf)?;
        *self = match sk.repr {
            HllStorage::Empty => Self::Empty,
            HllStorage::One(h) => Self::One(h),
            HllStorage::Two([a, b]) => Self::Hashes(vec![a, b]),
            HllStorage::Sparse(v) => Self::Hashes(v),
            HllStorage::Dense(regs) => Self::Dense(regs),
        };
        Ok(())
    }

    pub fn into_sketch(self) -> HllSketch {
        match self {
            Self::Empty => HllSketch::new(),
            Self::One(h) => HllSketch {
                repr: HllStorage::One(h),
            },
            Self::Hashes(v) => HllSketch::from_unsorted_hashes(v),
            Self::Dense(regs) => HllSketch {
                repr: HllStorage::Dense(regs),
            },
        }
    }

    fn estimate_dense_regs(regs: &[u8; HLL_M]) -> u64 {
        let mut sum_inv = 0.0f64;
        let mut zeros = 0usize;
        for &r in regs.iter() {
            if r == 0 {
                zeros += 1;
                sum_inv += 1.0;
            } else if r <= 64 {
                sum_inv += f64::from_bits((1023u64 - (r as u64)) << 52);
            } else {
                sum_inv += 2.0f64.powi(-(r as i32));
            }
        }
        let m = HLL_M as f64;
        let raw_est = HLL_ALPHA_M * m * m / sum_inv;
        let est = if raw_est <= 2.5 * m && zeros > 0 {
            m * (m / (zeros as f64)).ln()
        } else {
            raw_est
        };
        est.round().max(0.0) as u64
    }

    pub fn estimate_mut(&mut self) -> u64 {
        match self {
            Self::Empty => 0,
            Self::One(_) => 1,
            Self::Hashes(_) => {
                self.compact_if_needed();
                match self {
                    Self::Hashes(v) => v.len() as u64,
                    Self::Dense(regs) => Self::estimate_dense_regs(regs),
                    _ => unreachable!(),
                }
            }
            Self::Dense(regs) => Self::estimate_dense_regs(regs),
        }
    }
}

const B64_SKIP: u8 = 0xFE;
const B64_INVALID: u8 = 0xFF;

const B64_DEC_LUT: [u8; 256] = {
    let mut t = [B64_INVALID; 256];
    let mut i = 0u8;
    while i < 26 {
        t[(b'A' + i) as usize] = i;
        t[(b'a' + i) as usize] = i + 26;
        i += 1;
    }
    let mut d = 0u8;
    while d < 10 {
        t[(b'0' + d) as usize] = d + 52;
        d += 1;
    }
    t[b'+' as usize] = 62;
    t[b'-' as usize] = 62;
    t[b'/' as usize] = 63;
    t[b'_' as usize] = 63;
    t[b'=' as usize] = B64_SKIP;
    t[b'\r' as usize] = B64_SKIP;
    t[b'\n' as usize] = B64_SKIP;
    t[b' ' as usize] = B64_SKIP;
    t[b'\t' as usize] = B64_SKIP;
    t
};

/// Zero-alloc Base64 decoder writing directly into reusable `out` (exact parity with `base64_decode`).
fn decode_b64_into(s: &str, out: &mut Vec<u8>) -> Result<()> {
    out.clear();
    let src = s.as_bytes();
    let est = (src.len() / 4) * 3 + 3;
    if out.capacity() < est {
        out.reserve(est - out.capacity());
    }
    let mut i = 0usize;
    // Fast 4-byte chunk path (handles 99.99% of unpadded/standard base64 without whitespace!)
    while i + 4 <= src.len() {
        let v0 = B64_DEC_LUT[src[i] as usize];
        let v1 = B64_DEC_LUT[src[i + 1] as usize];
        let v2 = B64_DEC_LUT[src[i + 2] as usize];
        let v3 = B64_DEC_LUT[src[i + 3] as usize];
        if (v0 | v1 | v2 | v3) & 0xC0 == 0 {
            let n = ((v0 as u32) << 18) | ((v1 as u32) << 12) | ((v2 as u32) << 6) | (v3 as u32);
            out.push((n >> 16) as u8);
            out.push((n >> 8) as u8);
            out.push(n as u8);
            i += 4;
        } else {
            break;
        }
    }
    // Tail / whitespace / padding handler
    let mut quad = [0u8; 4];
    let mut qlen = 0usize;
    while i < src.len() {
        let b = src[i];
        i += 1;
        let v = B64_DEC_LUT[b as usize];
        if v == B64_SKIP {
            continue;
        }
        if v == B64_INVALID {
            return Err(DbError::Codec(format!("invalid base64 char: {}", b as char)));
        }
        quad[qlen] = v;
        qlen += 1;
        if qlen == 4 {
            let n = ((quad[0] as u32) << 18)
                | ((quad[1] as u32) << 12)
                | ((quad[2] as u32) << 6)
                | (quad[3] as u32);
            out.push((n >> 16) as u8);
            out.push((n >> 8) as u8);
            out.push(n as u8);
            qlen = 0;
        }
    }
    match qlen {
        0 => Ok(()),
        2 => {
            let n = ((quad[0] as u32) << 18) | ((quad[1] as u32) << 12);
            out.push((n >> 16) as u8);
            Ok(())
        }
        3 => {
            let n = ((quad[0] as u32) << 18) | ((quad[1] as u32) << 12) | ((quad[2] as u32) << 6);
            out.push((n >> 16) as u8);
            out.push((n >> 8) as u8);
            Ok(())
        }
        _ => Err(DbError::Codec("invalid base64 length".into())),
    }
}

/// Zero-alloc bounded LZ4 frame decompressor writing directly into reusable `out`
/// (exact wire format parity with `crate::codec::lz4::decompress_bounded`).
fn decompress_lz4_into(input: &[u8], max_decompressed: usize, out: &mut Vec<u8>) -> Result<()> {
    out.clear();
    if input.len() < 5 {
        return Err(DbError::Codec("LZ4 frame too short".into()));
    }
    let mode = input[0];
    let orig_len = u32::from_le_bytes([input[1], input[2], input[3], input[4]]) as usize;
    if orig_len > max_decompressed {
        return Err(DbError::Codec(format!(
            "LZ4 declared output size {orig_len} exceeds safety limit {max_decompressed}"
        )));
    }
    let body = &input[5..];
    match mode {
        0 => {
            if body.len() != orig_len {
                return Err(DbError::Codec("LZ4 raw frame length mismatch".into()));
            }
            if out.capacity() < orig_len {
                out.reserve(orig_len - out.capacity());
            }
            out.extend_from_slice(body);
            Ok(())
        }
        1 => {
            if out.capacity() < orig_len {
                out.reserve(orig_len - out.capacity());
            }
            let mut ip = 0usize;
            while ip < body.len() {
                let token = body[ip];
                ip += 1;

                let mut lit_len = (token >> 4) as usize;
                if lit_len == 15 {
                    loop {
                        if ip >= body.len() {
                            return Err(DbError::Codec("LZ4 truncated literal length".into()));
                        }
                        let b = body[ip] as usize;
                        ip += 1;
                        lit_len = lit_len
                            .checked_add(b)
                            .ok_or_else(|| DbError::Codec("LZ4 literal length overflow".into()))?;
                        if b != 255 {
                            break;
                        }
                    }
                }
                if ip.checked_add(lit_len).is_none_or(|e| e > body.len()) {
                    return Err(DbError::Codec("LZ4 truncated literals".into()));
                }
                if out.len().checked_add(lit_len).is_none_or(|e| e > orig_len) {
                    return Err(DbError::Codec("LZ4 output exceeds declared length".into()));
                }
                out.extend_from_slice(&body[ip..ip + lit_len]);
                ip += lit_len;
                if ip == body.len() {
                    break;
                }
                if ip.checked_add(2).is_none_or(|e| e > body.len()) {
                    return Err(DbError::Codec("LZ4 truncated match offset".into()));
                }
                let offset = u16::from_le_bytes([body[ip], body[ip + 1]]) as usize;
                ip += 2;
                if offset == 0 || offset > out.len() {
                    return Err(DbError::Codec(format!("LZ4 invalid match offset {offset}")));
                }
                let mut match_len = ((token & 0x0F) as usize) + 4;
                if (token & 0x0F) == 15 {
                    loop {
                        if ip >= body.len() {
                            return Err(DbError::Codec("LZ4 truncated match length".into()));
                        }
                        let b = body[ip] as usize;
                        ip += 1;
                        match_len = match_len
                            .checked_add(b)
                            .ok_or_else(|| DbError::Codec("LZ4 match length overflow".into()))?;
                        if b != 255 {
                            break;
                        }
                    }
                }
                if out.len().checked_add(match_len).is_none_or(|e| e > orig_len) {
                    return Err(DbError::Codec("LZ4 match exceeds declared length".into()));
                }
                let start_src = out.len() - offset;
                if offset >= match_len {
                    out.extend_from_within(start_src..start_src + match_len);
                } else if offset == 1 {
                    let b = out[start_src];
                    out.resize(out.len() + match_len, b);
                } else {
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
                return Err(DbError::Codec(format!(
                    "LZ4 decoded size {} != expected {}",
                    out.len(),
                    orig_len
                )));
            }
            Ok(())
        }
        _ => Err(DbError::Codec(format!("unknown LZ4 frame mode {mode}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hll_exact_sparse_and_distributed_dense_merge() {
        // 1. Small/medium cardinality is 100.000% exact and stays in Sparse mode
        let mut exact = HllSketch::new();
        for i in 0..500u64 {
            exact.insert_str(&format!("user_{i}"));
            exact.insert_str(&format!("user_{i}")); // duplicates
        }
        assert!(exact.is_sparse());
        assert_eq!(exact.estimate(), 500);
        let rt = HllSketch::from_wire_b64(&exact.to_wire_b64()).unwrap();
        assert!(rt.is_sparse());
        assert_eq!(rt.estimate(), 500);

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
        assert!(!s1.is_sparse());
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
    fn test_hll_compact_sparse_wire_and_legacy_compat() {
        // Tiny sketch (1 item): zero heap alloc + 14-byte wire payload!
        let mut s1 = HllSketch::new();
        s1.insert_str("trace-alpha");
        assert!(s1.is_sparse());
        assert_eq!(s1.estimated_memory_bytes(), std::mem::size_of::<HllSketch>());
        let b = s1.to_bytes();
        assert!(b.starts_with(b"HLLS"));
        assert_eq!(b.len(), 14);
        let dec = HllSketch::from_bytes(&b).unwrap();
        assert_eq!(dec.estimate(), 1);
        assert!(dec.is_sparse());

        // Legacy raw 16,384-byte dense register buffer decodes cleanly
        let mut raw_regs = vec![0u8; HLL_M];
        for i in 0..5_000u64 {
            HllSketch::add_hash_to_regs(&mut raw_regs, hash64_bytes(&i.to_le_bytes()));
        }
        let from_raw = HllSketch::from_bytes(&raw_regs).unwrap();
        assert!(!from_raw.is_sparse());
        let est = from_raw.estimate();
        let err = ((est as f64) - 5_000.0).abs() / 5_000.0;
        assert!(err < 0.03, "raw legacy dense est={est}");

        // Legacy LZ4 tag-1 sparse with 1,000 hashes (> new SPARSE_LIMIT=512) decodes & auto-promotes
        let mut legacy_raw = Vec::with_capacity(5 + 1_000 * 8);
        legacy_raw.push(1u8);
        legacy_raw.extend_from_slice(&1_000u32.to_le_bytes());
        for i in 0..1_000u64 {
            legacy_raw.extend_from_slice(&hash64_bytes(&i.to_le_bytes()).to_le_bytes());
        }
        let dec_legacy = HllSketch::from_bytes(&lz4::compress(&legacy_raw)).unwrap();
        assert!(!dec_legacy.is_sparse());
        let leg_est = dec_legacy.estimate();
        assert!(
            ((leg_est as f64) - 1_000.0).abs() / 1_000.0 < 0.04,
            "legacy 1000 sparse auto-promote est={leg_est}"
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

        // 3. Legacy sparse count exceeding LEGACY_SPARSE_WIRE_MAX (2049 hashes) -> rejected
        let over_n = (LEGACY_SPARSE_WIRE_MAX + 1) as u32;
        let mut raw = Vec::with_capacity(5 + (over_n as usize) * 8);
        raw.push(1u8);
        raw.extend_from_slice(&over_n.to_le_bytes());
        for i in 0..over_n {
            raw.extend_from_slice(&(i as u64).to_le_bytes());
        }
        assert!(HllSketch::from_wire_b64(&base64_encode(&lz4::compress(&raw))).is_err());

        // 4. Compact HLLS count exceeding SPARSE_LIMIT (513 hashes) -> rejected
        let over_compact = (SPARSE_LIMIT + 1) as u16;
        let mut craw = Vec::with_capacity(6 + (over_compact as usize) * 8);
        craw.extend_from_slice(SPARSE_MAGIC);
        craw.extend_from_slice(&over_compact.to_le_bytes());
        for i in 0..over_compact {
            craw.extend_from_slice(&(i as u64).to_le_bytes());
        }
        assert!(HllSketch::from_bytes(&craw).is_err());

        // 5. Sparse count u32::MAX -> rejected without overflow panic
        let mut overflow_raw = vec![1u8];
        overflow_raw.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(HllSketch::from_wire_b64(&base64_encode(&lz4::compress(&overflow_raw))).is_err());

        // 6. Trailing garbage in sparse payload -> rejected
        let mut trailing = vec![1u8];
        trailing.extend_from_slice(&1u32.to_le_bytes());
        trailing.extend_from_slice(&42u64.to_le_bytes());
        trailing.push(0xFF);
        assert!(HllSketch::from_wire_b64(&base64_encode(&lz4::compress(&trailing))).is_err());
    }

    #[test]
    fn test_hll_merge_wire_b64_with_scratch_bit_exact_parity() {
        let mut raw_buf = Vec::new();
        let mut dec_buf = Vec::new();

        // Build Empty, One, Two, Sparse(150), Sparse(450 -> promotion!), Dense(4000), Dense(8000),
        // legacy LZ4 tag-1 sparse (700), and legacy raw 16 KiB dense!
        let empty = HllSketch::new();
        let mut one = HllSketch::new();
        one.insert_str("only-one");
        let mut two = HllSketch::new();
        two.insert_str("only-one");
        two.insert_str("second-item");
        let mut sp_a = HllSketch::new();
        for i in 0..150u64 {
            sp_a.insert_str(&format!("sp_{i}"));
        }
        let mut sp_b = HllSketch::new();
        for i in 100..550u64 {
            sp_b.insert_str(&format!("sp_{i}"));
        }
        let mut dense_a = HllSketch::new();
        for i in 0..4_000u64 {
            dense_a.insert_str(&format!("d_{i}"));
        }
        let mut dense_b = HllSketch::new();
        for i in 2_000..8_000u64 {
            dense_b.insert_str(&format!("d_{i}"));
        }

        // Legacy LZ4 tag-1 sparse (700 items)
        let mut legacy_raw = Vec::with_capacity(5 + 700 * 8);
        legacy_raw.push(1u8);
        legacy_raw.extend_from_slice(&700u32.to_le_bytes());
        for i in 0..700u64 {
            legacy_raw.extend_from_slice(&hash64_bytes(&format!("leg_{i}").into_bytes()).to_le_bytes());
        }
        let legacy_tag1_b64 = base64_encode(&lz4::compress(&legacy_raw));

        // Legacy raw 16 KiB dense buffer
        let mut raw_regs = vec![0u8; HLL_M];
        for i in 0..3_000u64 {
            HllSketch::add_hash_to_regs(&mut raw_regs, hash64_bytes(&format!("raw_{i}").into_bytes()));
        }
        let legacy_raw_dense_b64 = base64_encode(&raw_regs);

        let all_b64s = vec![
            empty.to_wire_b64(),
            one.to_wire_b64(),
            two.to_wire_b64(),
            sp_a.to_wire_b64(),
            sp_b.to_wire_b64(),
            dense_a.to_wire_b64(),
            dense_b.to_wire_b64(),
            legacy_tag1_b64,
            legacy_raw_dense_b64,
        ];

        // 1. Progressive sequence merging every representation into Empty, verifying bit-exact `to_bytes()` parity at EVERY step!
        let mut ref_sk = HllSketch::new();
        let mut fast_sk = HllSketch::new();
        for b64 in &all_b64s {
            let parsed = HllSketch::from_wire_b64(b64).expect("ref from_wire_b64");
            ref_sk.merge(&parsed);
            fast_sk
                .merge_wire_b64_with_scratch(b64, &mut raw_buf, &mut dec_buf)
                .expect("fast merge_wire_b64_with_scratch");
            assert_eq!(fast_sk.estimate(), ref_sk.estimate());
            assert_eq!(fast_sk.is_sparse(), ref_sk.is_sparse());
            assert_eq!(fast_sk.to_bytes(), ref_sk.to_bytes());
        }

        // 2. Dense-first followed by Sparse & Dense (C4 hourly pattern!)
        let mut ref_c4 = HllSketch::new();
        let mut fast_c4 = HllSketch::new();
        for b64 in [dense_a.to_wire_b64(), sp_a.to_wire_b64(), dense_b.to_wire_b64(), one.to_wire_b64()] {
            let parsed = HllSketch::from_wire_b64(&b64).unwrap();
            ref_c4.merge(&parsed);
            fast_c4
                .merge_wire_b64_with_scratch(&b64, &mut raw_buf, &mut dec_buf)
                .unwrap();
            assert_eq!(fast_c4.to_bytes(), ref_c4.to_bytes());
        }

        // 3. All-zero dense payload merged into Empty must stay Empty!
        let mut zero_dense = vec![2u8];
        zero_dense.resize(1 + HLL_M, 0u8);
        let zero_dense_b64 = base64_encode(&lz4::compress(&zero_dense));
        let mut empty_target = HllSketch::new();
        empty_target
            .merge_wire_b64_with_scratch(&zero_dense_b64, &mut raw_buf, &mut dec_buf)
            .unwrap();
        assert!(empty_target.is_empty());
        assert!(empty_target.is_sparse());

        // 4. Malformed inputs rejected identically to `from_wire_b64`!
        let mut sink = HllSketch::new();
        assert!(sink.merge_wire_b64_with_scratch("", &mut raw_buf, &mut dec_buf).is_err());
        assert!(sink.merge_wire_b64_with_scratch("!!!not-b64!!!", &mut raw_buf, &mut dec_buf).is_err());
        assert!(sink.merge_wire_b64_with_scratch("A", &mut raw_buf, &mut dec_buf).is_err());
        let bomb_raw = vec![0u8; 512 * 1024];
        let bomb_b64 = base64_encode(&lz4::compress(&bomb_raw));
        assert!(sink.merge_wire_b64_with_scratch(&bomb_b64, &mut raw_buf, &mut dec_buf).is_err());
        let mut bad_reg = vec![2u8];
        bad_reg.resize(1 + HLL_M, 0u8);
        bad_reg[100] = MAX_REGISTER_VAL + 1;
        let bad_reg_b64 = base64_encode(&lz4::compress(&bad_reg));
        assert!(sink.merge_wire_b64_with_scratch(&bad_reg_b64, &mut raw_buf, &mut dec_buf).is_err());
    }

    #[test]
    fn test_r6_hash64_trace_id_hex_and_on_sorted_sparse_merge_exact_parity() {
        // 1. `hash64_trace_id_hex` must be 100% bit-exact with `hash64_bytes(&hex_string)`.
        let samples: [[u8; 16]; 4] = [
            [0u8; 16],
            [0xffu8; 16],
            [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10],
            [0x68, 0x88, 0x01, 0xb2, 0x1a, 0xa6, 0x4a, 0x0d, 0x95, 0x08, 0x28, 0xfa, 0x01, 0x4f, 0xc5, 0xa2],
        ];
        for tid in &samples {
            let mut hex = String::with_capacity(32);
            for &b in tid {
                hex.push_str(&format!("{b:02x}"));
            }
            assert_eq!(hash64_trace_id_hex(tid), hash64_bytes(hex.as_bytes()));
        }

        // 2. O(N) `merge_wire_b64_with_bufs` + `merge_with_scratch` across 8 overlapping shards
        //    (both staying Sparse <= 512 AND promoting to Dense > 512) + unsorted corrupt wire safety!
        let mut raw_buf = Vec::new();
        let mut dec_buf = Vec::new();
        let mut in_buf = Vec::new();
        let mut merge_buf = Vec::new();

        // 2a. Sparse union across 8 shards (C4 hourly pattern: ~45/shard -> ~320 total <= 512)
        let mut ref_sp = HllSketch::new();
        let mut fast_sp = HllSketch::new();
        let mut scratch_sp = HllSketch::new();
        for s in 0..8u64 {
            let mut sh = HllSketch::new();
            for k in 0..45u64 {
                sh.insert_str(&format!("trace_{}", s * 40 + k));
            }
            let b64 = sh.to_wire_b64();
            ref_sp.merge(&sh);
            fast_sp
                .merge_wire_b64_with_bufs(&b64, &mut raw_buf, &mut dec_buf, &mut in_buf, &mut merge_buf)
                .unwrap();
            scratch_sp.merge_with_scratch(&sh, &mut merge_buf);
            assert_eq!(fast_sp.to_bytes(), ref_sp.to_bytes());
            assert_eq!(scratch_sp.to_bytes(), ref_sp.to_bytes());
        }
        assert!(fast_sp.is_sparse());
        assert_eq!(fast_sp.estimate(), 325);

        // 2b. Unsorted/duplicate wire payload still merges cleanly without corruption
        let mut unsorted_wire = Vec::new();
        unsorted_wire.extend_from_slice(SPARSE_MAGIC);
        unsorted_wire.extend_from_slice(&4u16.to_le_bytes());
        for h in [900u64, 100u64, 900u64, 50u64] {
            unsorted_wire.extend_from_slice(&h.to_le_bytes());
        }
        let mut u_sk = HllSketch::new();
        u_sk.merge_bytes_with_bufs(&unsorted_wire, &mut dec_buf, &mut in_buf, &mut merge_buf)
            .unwrap();
        assert_eq!(u_sk.estimate(), 3);
        let u_ref = HllSketch::from_bytes(&unsorted_wire).unwrap();
        assert_eq!(u_sk.to_bytes(), u_ref.to_bytes());

        // 2c. `HllBatchAcc` exact parity across Sparse, multi-shard append, and Dense promotion
        let mut batch_sp = HllBatchAcc::default();
        let mut ref_b = HllSketch::new();
        for s in 0..8u64 {
            let mut sh = HllSketch::new();
            for k in 0..45u64 {
                sh.insert_str(&format!("b_{}", s * 40 + k));
            }
            ref_b.merge(&sh);
            batch_sp
                .merge_wire_b64_with_scratch(&sh.to_wire_b64(), &mut raw_buf, &mut dec_buf)
                .unwrap();
        }
        assert_eq!(batch_sp.estimate_mut(), ref_b.estimate());
        assert_eq!(batch_sp.into_sketch().to_bytes(), ref_b.to_bytes());

        let mut batch_dn = HllBatchAcc::default();
        let mut ref_dn = HllSketch::new();
        for s in 0..4u64 {
            let mut w = HllBatchAcc::default();
            for k in 0..400u64 {
                let h = hash64_bytes(format!("dn_{}_{}", s, k).as_bytes());
                w.push_hash(h);
                ref_dn.insert_hash(h);
            }
            batch_dn.extend_from(w);
        }
        assert_eq!(batch_dn.estimate_mut(), ref_dn.estimate());
        assert_eq!(batch_dn.into_sketch().to_bytes(), ref_dn.to_bytes());
    }
}
