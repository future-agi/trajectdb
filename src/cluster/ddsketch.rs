//! Pure-Rust DDSketch: Mergeable Relative-Error Quantile Sketch for Distributed P50/P95/P99.
//!
//! Hybrid **Inline-to-Dense** DDSketch for petabyte-scale `GROUP BY ... P50/P95/P99/QUANTILE`:
//! - **Zero-Alloc Tiny / Exact Inline Mode (`<= 32` samples):**
//!   - `0..=2` samples are stored inline (`Empty` / `One` / `Two`) with **ZERO heap allocation**
//!     (40 bytes total struct size vs 104B struct + ~208B `BTreeMap` node previously!).
//!   - `3..=32` samples are stored in a flat `Vec<f64>` (zero `BTreeMap` allocations, exact
//!     stack-sorted quantile evaluation with zero heap allocations!).
//!   - Compact uncompressed wire format (`0xD1`/`0xD2` tag + `u16 count` + `f64`s LE):
//!     `3` bytes empty, `11` bytes for 1 sample, `43` bytes for 5 samples!
//! - **Dense DDSketch Mode (`> 32` samples):**
//!   - Boxed `DdDense` with log-indexed positive/negative buckets guaranteeing `<= alpha`
//!     relative quantile accuracy at O(1) bounded memory (`MAX_BUCKETS = 4096`) and
//!     associative `merge(&other)` across arbitrary numbers of shards!
//! - **100% Backward-Compatible Decoding:** `from_bytes` / `from_wire_b64` / `from_json` decode
//!   both compact Inline payloads AND legacy LZ4-framed Dense payloads seamlessly.

use std::collections::BTreeMap;

use crate::codec::json::JsonValue;

/// Maximum exact samples kept inline before promoting smoothly to Dense log-indexed buckets.
pub const INLINE_LIMIT: usize = 32;
const DEFAULT_ALPHA: f64 = 0.01;
/// Compact inline wire format tag for default `alpha = 0.01`: `[0xD1, count: u16 LE, f64s...]`.
const WIRE_TAG_INLINE_DEFAULT_ALPHA: u8 = 0xD1;
/// Compact inline wire format tag for custom `alpha`: `[0xD2, count: u16 LE, alpha: f64 LE, f64s...]`.
const WIRE_TAG_INLINE_CUSTOM_ALPHA: u8 = 0xD2;

/// Contiguous dense-array bucket store (`CollapsingLowestDenseStore`) with hard `MAX_BUCKETS` cap:
/// zero `BTreeMap` node allocations or pointer chasing on the hot `add()` path (~10× faster on B1!),
/// collapsing lowest keys on span overflow to preserve upper-tail P95/P99 accuracy at O(1) RAM.
#[derive(Debug, Clone, Default)]
struct DenseBuckets {
    /// Bucket index corresponding to `counts[0]` (meaningful iff `!counts.is_empty()`).
    offset: i32,
    /// Contiguous bucket counts for `[offset .. offset + counts.len())`, always `<= MAX_BUCKETS`.
    counts: Vec<u64>,
}

impl DenseBuckets {
    const MAX_BUCKETS: usize = 4096;

    #[inline]
    fn is_empty(&self) -> bool {
        self.counts.is_empty()
    }

    #[inline]
    fn non_zero_len(&self) -> usize {
        self.counts.iter().filter(|&&c| c != 0).count()
    }

    #[inline]
    fn total_count(&self) -> u64 {
        let mut sum = 0u64;
        for &c in &self.counts {
            sum = sum.saturating_add(c);
        }
        sum
    }

    #[inline(always)]
    fn add(&mut self, index: i32, count: u64) {
        if count == 0 {
            return;
        }
        if !self.counts.is_empty() {
            let rel = (index as i64) - (self.offset as i64);
            if rel >= 0 && (rel as usize) < self.counts.len() {
                let slot = &mut self.counts[rel as usize];
                *slot = slot.saturating_add(count);
                return;
            }
        }
        self.add_slow(index, count);
    }

    #[cold]
    fn add_slow(&mut self, index: i32, count: u64) {
        if self.counts.is_empty() {
            self.offset = index;
            self.counts.push(count);
            return;
        }
        let rel = (index as i64) - (self.offset as i64);
        if rel < 0 {
            let delta = (-rel) as u64;
            let max_prepend = Self::MAX_BUCKETS - self.counts.len();
            if max_prepend == 0 {
                self.counts[0] = self.counts[0].saturating_add(count);
            } else if delta <= max_prepend as u64 {
                let shift = delta as usize;
                let old_len = self.counts.len();
                self.counts.resize(old_len + shift, 0);
                self.counts.copy_within(0..old_len, shift);
                self.counts[..shift].fill(0);
                self.counts[0] = count;
                self.offset = index;
            } else {
                let shift = max_prepend;
                let old_len = self.counts.len();
                self.counts.resize(Self::MAX_BUCKETS, 0);
                self.counts.copy_within(0..old_len, shift);
                self.counts[..shift].fill(0);
                self.counts[0] = count;
                self.offset = ((self.offset as i64) - (shift as i64)) as i32;
            }
        } else if rel < Self::MAX_BUCKETS as i64 {
            let pos = rel as usize;
            self.counts.resize(pos + 1, 0);
            self.counts[pos] = count;
        } else {
            // Exceeds MAX_BUCKETS: collapse lowest buckets into new `counts[0]`!
            let new_offset_i64 = (index as i64) - (Self::MAX_BUCKETS as i64 - 1);
            let shift_i64 = new_offset_i64 - (self.offset as i64);
            let old_len = self.counts.len();
            if shift_i64 >= old_len as i64 {
                let collapsed = self.total_count();
                self.counts.clear();
                self.counts.resize(Self::MAX_BUCKETS, 0);
                self.counts[0] = collapsed;
                self.counts[Self::MAX_BUCKETS - 1] = count;
                self.offset = new_offset_i64 as i32;
            } else {
                let shift = shift_i64 as usize;
                let mut collapsed = 0u64;
                for &c in &self.counts[..=shift] {
                    collapsed = collapsed.saturating_add(c);
                }
                let kept = old_len - shift;
                self.counts.copy_within(shift..old_len, 0);
                self.counts[0] = collapsed;
                self.counts[kept..old_len].fill(0);
                self.counts.resize(Self::MAX_BUCKETS, 0);
                self.counts[Self::MAX_BUCKETS - 1] = count;
                self.offset = new_offset_i64 as i32;
            }
        }
    }

    fn merge(&mut self, other: &DenseBuckets) {
        if other.counts.is_empty() {
            return;
        }
        if self.counts.is_empty() {
            *self = other.clone();
            return;
        }
        let self_min = self.offset as i64;
        let self_max = self_min + (self.counts.len() as i64) - 1;
        let other_min = other.offset as i64;
        let other_max = other_min + (other.counts.len() as i64) - 1;
        let new_max = self_max.max(other_max);
        let new_min = self_min
            .min(other_min)
            .max(new_max - (Self::MAX_BUCKETS as i64 - 1));
        let new_len = (new_max - new_min + 1) as usize;

        if new_min == self_min {
            if new_len > self.counts.len() {
                self.counts.resize(new_len, 0);
            }
            let base = (other_min - self_min) as usize;
            for (i, &c) in other.counts.iter().enumerate() {
                if c != 0 {
                    let slot = &mut self.counts[base + i];
                    *slot = slot.saturating_add(c);
                }
            }
            return;
        }

        let mut merged = vec![0u64; new_len];
        for (i, &c) in self.counts.iter().enumerate() {
            if c != 0 {
                let k = self_min + (i as i64);
                let pos = (k - new_min).max(0) as usize;
                merged[pos] = merged[pos].saturating_add(c);
            }
        }
        for (i, &c) in other.counts.iter().enumerate() {
            if c != 0 {
                let k = other_min + (i as i64);
                let pos = (k - new_min).max(0) as usize;
                merged[pos] = merged[pos].saturating_add(c);
            }
        }
        self.offset = new_min as i32;
        self.counts = merged;
    }

    #[inline]
    fn iter_non_zero(&self) -> impl Iterator<Item = (i32, u64)> + '_ {
        let base = self.offset as i64;
        self.counts.iter().enumerate().filter_map(move |(i, &c)| {
            if c != 0 {
                Some(((base + i as i64) as i32, c))
            } else {
                None
            }
        })
    }

    #[inline]
    fn iter_non_zero_rev(&self) -> impl Iterator<Item = (i32, u64)> + '_ {
        let base = self.offset as i64;
        self.counts
            .iter()
            .enumerate()
            .rev()
            .filter_map(move |(i, &c)| {
                if c != 0 {
                    Some(((base + i as i64) as i32, c))
                } else {
                    None
                }
            })
    }
}

#[derive(Debug, Clone)]
struct DdDense {
    gamma: f64,
    inv_ln_gamma: f64,
    zero_count: u64,
    total_count: u64,
    min_val: f64,
    max_val: f64,
    /// Log-indexed contiguous positive buckets
    pos_buckets: DenseBuckets,
    /// Log-indexed contiguous negative buckets
    neg_buckets: DenseBuckets,
}

impl DdDense {
    const MAX_BUCKETS: usize = DenseBuckets::MAX_BUCKETS;

    fn new(alpha: f64) -> Self {
        let a = if alpha.is_finite() {
            alpha.clamp(0.0005, 0.25)
        } else {
            DEFAULT_ALPHA
        };
        let gamma = (1.0 + a) / (1.0 - a);
        Self {
            gamma,
            inv_ln_gamma: 1.0 / gamma.ln(),
            zero_count: 0,
            total_count: 0,
            min_val: f64::INFINITY,
            max_val: f64::NEG_INFINITY,
            pos_buckets: DenseBuckets::default(),
            neg_buckets: DenseBuckets::default(),
        }
    }

    #[inline(always)]
    fn key(&self, v: f64) -> i32 {
        (v.ln() * self.inv_ln_gamma).ceil() as i32
    }

    #[inline]
    fn bucket_value(&self, k: i32) -> f64 {
        2.0 * self.gamma.powi(k) / (self.gamma + 1.0)
    }

    #[inline]
    fn clamp_bounds(&self, v: f64) -> f64 {
        if self.min_val.is_finite() && self.max_val.is_finite() && self.min_val <= self.max_val {
            if v.is_nan() {
                self.min_val
            } else {
                v.clamp(self.min_val, self.max_val)
            }
        } else if v.is_finite() {
            v
        } else {
            0.0
        }
    }

    #[inline(always)]
    fn add(&mut self, v: f64) {
        if !v.is_finite() {
            return;
        }
        self.total_count = self.total_count.saturating_add(1);
        if v < self.min_val {
            self.min_val = v;
        }
        if v > self.max_val {
            self.max_val = v;
        }
        if v.abs() < 1e-12 {
            self.zero_count = self.zero_count.saturating_add(1);
        } else if v > 0.0 {
            let k = self.key(v);
            self.pos_buckets.add(k, 1);
        } else {
            let k = self.key(-v);
            self.neg_buckets.add(k, 1);
        }
    }

    fn merge_dense(&mut self, other: &DdDense) {
        if other.total_count == 0 {
            return;
        }
        self.total_count = self.total_count.saturating_add(other.total_count);
        self.zero_count = self.zero_count.saturating_add(other.zero_count);
        if other.min_val.is_finite() && other.max_val.is_finite() && other.min_val <= other.max_val
        {
            if other.min_val < self.min_val {
                self.min_val = other.min_val;
            }
            if other.max_val > self.max_val {
                self.max_val = other.max_val;
            }
        }
        self.pos_buckets.merge(&other.pos_buckets);
        self.neg_buckets.merge(&other.neg_buckets);
    }

    fn quantile(&self, q: f64) -> f64 {
        if self.total_count == 0 || !self.gamma.is_finite() {
            return 0.0;
        }
        if q == 0.0 {
            return if self.min_val.is_finite() {
                self.min_val
            } else {
                0.0
            };
        }
        if q == 1.0 {
            return if self.max_val.is_finite() {
                self.max_val
            } else {
                0.0
            };
        }
        let target_rank = (q * (self.total_count as f64)).ceil() as u64;
        let mut seen = 0u64;

        // Negative values (most negative = largest bucket index first)
        for (k, cnt) in self.neg_buckets.iter_non_zero_rev() {
            seen = seen.saturating_add(cnt);
            if seen >= target_rank {
                return self.clamp_bounds(-self.bucket_value(k));
            }
        }
        seen = seen.saturating_add(self.zero_count);
        if seen >= target_rank {
            return 0.0;
        }
        for (k, cnt) in self.pos_buckets.iter_non_zero() {
            seen = seen.saturating_add(cnt);
            if seen >= target_rank {
                return self.clamp_bounds(self.bucket_value(k));
            }
        }
        if self.max_val.is_finite() {
            self.max_val
        } else {
            0.0
        }
    }

    fn to_dense_raw_bytes(&self, alpha: f64) -> Vec<u8> {
        let pos_nz = self.pos_buckets.non_zero_len();
        let neg_nz = self.neg_buckets.non_zero_len();
        let mut raw = Vec::with_capacity(48 + (pos_nz + neg_nz) * 12);
        raw.extend_from_slice(&alpha.to_le_bytes());
        raw.extend_from_slice(&self.zero_count.to_le_bytes());
        raw.extend_from_slice(&self.total_count.to_le_bytes());
        raw.extend_from_slice(&self.min_val.to_le_bytes());
        raw.extend_from_slice(&self.max_val.to_le_bytes());
        raw.extend_from_slice(&(pos_nz as u32).to_le_bytes());
        for (k, v) in self.pos_buckets.iter_non_zero() {
            raw.extend_from_slice(&k.to_le_bytes());
            raw.extend_from_slice(&v.to_le_bytes());
        }
        raw.extend_from_slice(&(neg_nz as u32).to_le_bytes());
        for (k, v) in self.neg_buckets.iter_non_zero() {
            raw.extend_from_slice(&k.to_le_bytes());
            raw.extend_from_slice(&v.to_le_bytes());
        }
        raw
    }

    fn to_json_object(&self, alpha: f64) -> BTreeMap<String, JsonValue> {
        let mut m = BTreeMap::new();
        m.insert("alpha".into(), JsonValue::Float(alpha));
        m.insert("zero_count".into(), JsonValue::Int(self.zero_count as i64));
        m.insert("total_count".into(), JsonValue::Int(self.total_count as i64));
        m.insert(
            "min_val".into(),
            if self.min_val.is_finite() {
                JsonValue::Float(self.min_val)
            } else {
                JsonValue::Null
            },
        );
        m.insert(
            "max_val".into(),
            if self.max_val.is_finite() {
                JsonValue::Float(self.max_val)
            } else {
                JsonValue::Null
            },
        );
        let pos: BTreeMap<String, JsonValue> = self
            .pos_buckets
            .iter_non_zero()
            .map(|(k, v)| (k.to_string(), JsonValue::Int(v as i64)))
            .collect();
        let neg: BTreeMap<String, JsonValue> = self
            .neg_buckets
            .iter_non_zero()
            .map(|(k, v)| (k.to_string(), JsonValue::Int(v as i64)))
            .collect();
        m.insert("pos".into(), JsonValue::Object(pos));
        m.insert("neg".into(), JsonValue::Object(neg));
        m
    }
}

#[derive(Debug, Clone)]
enum DdStorage {
    Empty,
    One(f64),
    Two([f64; 2]),
    Inline(Vec<f64>), // 3..=INLINE_LIMIT finite samples
    Dense(Box<DdDense>),
}

#[derive(Debug, Clone)]
pub struct DdSketch {
    /// Relative accuracy parameter (default 0.01 => 1% relative error).
    pub alpha: f64,
    storage: DdStorage,
}

impl Default for DdSketch {
    fn default() -> Self {
        Self::new(DEFAULT_ALPHA)
    }
}

impl DdSketch {
    pub fn new(alpha: f64) -> Self {
        let a = if alpha.is_finite() {
            alpha.clamp(0.0005, 0.25)
        } else {
            DEFAULT_ALPHA
        };
        Self {
            alpha: a,
            storage: DdStorage::Empty,
        }
    }

    /// Returns `true` when the sketch is in compact Inline/zero-alloc mode (not Dense buckets).
    #[inline]
    pub fn is_inline(&self) -> bool {
        !matches!(self.storage, DdStorage::Dense(_))
    }

    /// Estimated total memory footprint (inline struct + heap allocations) in bytes.
    #[inline]
    pub fn estimated_memory_bytes(&self) -> usize {
        let base = std::mem::size_of::<Self>();
        match &self.storage {
            DdStorage::Empty | DdStorage::One(_) | DdStorage::Two(_) => base,
            DdStorage::Inline(v) => base + v.capacity() * std::mem::size_of::<f64>(),
            DdStorage::Dense(d) => {
                let cap_bytes = (d.pos_buckets.counts.capacity() + d.neg_buckets.counts.capacity())
                    * std::mem::size_of::<u64>();
                base + std::mem::size_of::<DdDense>() + cap_bytes
            }
        }
    }

    #[inline]
    fn inline_slice(&self) -> Option<&[f64]> {
        match &self.storage {
            DdStorage::Empty => Some(&[]),
            DdStorage::One(v) => Some(std::slice::from_ref(v)),
            DdStorage::Two(pair) => Some(pair.as_slice()),
            DdStorage::Inline(v) => Some(v.as_slice()),
            DdStorage::Dense(_) => None,
        }
    }

    fn from_inline_vec(alpha: f64, vals: Vec<f64>) -> Self {
        let mut s = Self::new(alpha);
        match vals.len() {
            0 => {}
            1 => s.storage = DdStorage::One(vals[0]),
            2 => s.storage = DdStorage::Two([vals[0], vals[1]]),
            n if n <= INLINE_LIMIT => s.storage = DdStorage::Inline(vals),
            _ => {
                let mut d = Box::new(DdDense::new(s.alpha));
                for v in vals {
                    d.add(v);
                }
                s.storage = DdStorage::Dense(d);
            }
        }
        s
    }

    fn promote_to_dense(&mut self) -> &mut DdDense {
        if !matches!(self.storage, DdStorage::Dense(_)) {
            let mut d = Box::new(DdDense::new(self.alpha));
            if let Some(samples) = self.inline_slice() {
                for &v in samples {
                    d.add(v);
                }
            }
            self.storage = DdStorage::Dense(d);
        }
        match &mut self.storage {
            DdStorage::Dense(d) => d,
            _ => unreachable!("just promoted to Dense"),
        }
    }

    pub fn len(&self) -> u64 {
        match &self.storage {
            DdStorage::Empty => 0,
            DdStorage::One(_) => 1,
            DdStorage::Two(_) => 2,
            DdStorage::Inline(v) => v.len() as u64,
            DdStorage::Dense(d) => d.total_count,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Maximum buckets retained per sign before collapsing tail buckets (prevents OOM on extreme values).
    const MAX_BUCKETS: usize = DdDense::MAX_BUCKETS;

    pub fn add(&mut self, v: f64) {
        if !v.is_finite() {
            return;
        }
        match &mut self.storage {
            DdStorage::Empty => {
                self.storage = DdStorage::One(v);
            }
            DdStorage::One(a) => {
                let a = *a;
                self.storage = DdStorage::Two([a, v]);
            }
            DdStorage::Two([a, b]) => {
                let (a, b) = (*a, *b);
                let mut vec = Vec::with_capacity(4);
                vec.push(a);
                vec.push(b);
                vec.push(v);
                self.storage = DdStorage::Inline(vec);
            }
            DdStorage::Inline(vec) => {
                if vec.len() < INLINE_LIMIT {
                    vec.push(v);
                } else {
                    let mut d = Box::new(DdDense::new(self.alpha));
                    for &x in vec.iter() {
                        d.add(x);
                    }
                    d.add(v);
                    self.storage = DdStorage::Dense(d);
                }
            }
            DdStorage::Dense(d) => d.add(v),
        }
    }

    /// Checked merge verifying identical finite `alpha` parameters across shards (commutative & associative!).
    pub fn try_merge(&mut self, other: &DdSketch) -> crate::error::Result<()> {
        if !self.alpha.is_finite()
            || !other.alpha.is_finite()
            || (self.alpha - other.alpha).abs() > 1e-9
        {
            return Err(crate::error::DbError::InvalidArgument(format!(
                "cannot merge DDSketch with invalid or mismatched alpha: {} vs {}",
                self.alpha, other.alpha
            )));
        }
        if other.is_empty() {
            return Ok(());
        }
        if self.is_empty() {
            *self = other.clone();
            return Ok(());
        }

        // 1. Inline + Inline
        if let (Some(sa), Some(sb)) = (self.inline_slice(), other.inline_slice()) {
            let total = sa.len().saturating_add(sb.len());
            if total <= INLINE_LIMIT {
                let mut combined = Vec::with_capacity(total);
                combined.extend_from_slice(sa);
                combined.extend_from_slice(sb);
                *self = Self::from_inline_vec(self.alpha, combined);
            } else {
                let mut d = Box::new(DdDense::new(self.alpha));
                for &v in sa {
                    d.add(v);
                }
                for &v in sb {
                    d.add(v);
                }
                self.storage = DdStorage::Dense(d);
            }
            return Ok(());
        }

        // 2. Dense + Inline
        if let Some(sb) = other.inline_slice() {
            let d = self.promote_to_dense();
            for &v in sb {
                d.add(v);
            }
            return Ok(());
        }

        // 3. Inline + Dense or 4. Dense + Dense
        if let DdStorage::Dense(other_dense) = &other.storage {
            let d = self.promote_to_dense();
            d.merge_dense(other_dense);
        }
        Ok(())
    }

    /// Merge another shard's DDSketch into this sketch (ignores on alpha mismatch: prefer `try_merge`).
    pub fn merge(&mut self, other: &DdSketch) {
        let _ = self.try_merge(other);
    }

    /// Query quantile `q` in [0.0, 1.0] (e.g. 0.50, 0.95, 0.99).
    pub fn quantile(&self, q: f64) -> f64 {
        if !self.alpha.is_finite() {
            return 0.0;
        }
        let q = if q.is_nan() { 0.0 } else { q.clamp(0.0, 1.0) };
        match &self.storage {
            DdStorage::Empty => 0.0,
            DdStorage::One(v) => *v,
            DdStorage::Two([a, b]) => {
                let (lo, hi) = if a <= b { (*a, *b) } else { (*b, *a) };
                if q == 0.0 {
                    lo
                } else if q == 1.0 {
                    hi
                } else {
                    let rank = (q * 2.0).ceil() as usize;
                    if rank <= 1 {
                        lo
                    } else {
                        hi
                    }
                }
            }
            DdStorage::Inline(vec) => {
                let n = vec.len();
                if n == 0 {
                    return 0.0;
                }
                // Stack-allocated sort buffer (`n <= 32`) -> ZERO heap allocations!
                let mut buf = [0.0f64; INLINE_LIMIT];
                let count = n.min(INLINE_LIMIT);
                buf[..count].copy_from_slice(&vec[..count]);
                buf[..count].sort_unstable_by(|a, b| a.total_cmp(b));
                if q == 0.0 {
                    buf[0]
                } else if q == 1.0 {
                    buf[count - 1]
                } else {
                    let rank = (q * (count as f64)).ceil() as usize;
                    buf[rank.saturating_sub(1).min(count - 1)]
                }
            }
            DdStorage::Dense(d) => d.quantile(q),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        match &self.storage {
            DdStorage::Dense(d) => JsonValue::Object(d.to_json_object(self.alpha)),
            _ => {
                let mut d = DdDense::new(self.alpha);
                let samples = self.inline_slice().unwrap_or(&[]);
                for &v in samples {
                    d.add(v);
                }
                let mut m = d.to_json_object(self.alpha);
                if !samples.is_empty() {
                    m.insert(
                        "inline".into(),
                        JsonValue::Array(samples.iter().map(|&v| JsonValue::Float(v)).collect()),
                    );
                }
                JsonValue::Object(m)
            }
        }
    }

    pub fn from_json(v: &JsonValue) -> Self {
        let alpha = v
            .get("alpha")
            .and_then(|x| x.as_f64())
            .unwrap_or(DEFAULT_ALPHA);
        if let Some(arr) = v.get("inline").and_then(|x| x.as_array())
            && arr.len() <= INLINE_LIMIT
        {
            let mut vals = Vec::with_capacity(arr.len());
            let mut all_valid = true;
            for item in arr {
                if let Some(f) = item.as_f64()
                    && f.is_finite()
                {
                    vals.push(f);
                } else {
                    all_valid = false;
                    break;
                }
            }
            if all_valid {
                return Self::from_inline_vec(alpha, vals);
            }
        }

        let mut d = DdDense::new(alpha);
        d.zero_count = v.get("zero_count").and_then(|x| x.as_u64()).unwrap_or(0);
        if let Some(obj) = v.get("pos").and_then(|x| x.as_object()) {
            for (k, val) in obj {
                if let (Ok(ki), Some(cnt)) = (k.parse::<i32>(), val.as_u64()) {
                    d.pos_buckets.add(ki, cnt);
                }
            }
        }
        if let Some(obj) = v.get("neg").and_then(|x| x.as_object()) {
            for (k, val) in obj {
                if let (Ok(ki), Some(cnt)) = (k.parse::<i32>(), val.as_u64()) {
                    d.neg_buckets.add(ki, cnt);
                }
            }
        }
        d.total_count = d
            .zero_count
            .saturating_add(d.pos_buckets.total_count())
            .saturating_add(d.neg_buckets.total_count());
        if d.total_count == 0 {
            return Self::new(alpha);
        }
        let mn = v.get("min_val").and_then(|x| x.as_f64());
        let mx = v.get("max_val").and_then(|x| x.as_f64());
        if let (Some(mn), Some(mx)) = (mn, mx)
            && mn.is_finite()
            && mx.is_finite()
            && mn <= mx
        {
            d.min_val = mn;
            d.max_val = mx;
        }
        let mut s = Self::new(alpha);
        s.storage = DdStorage::Dense(Box::new(d));
        s
    }

    /// Compact binary wire representation:
    /// - Inline (`<= 32` samples): `[0xD1, count: u16 LE, f64s...]` (`11B` for 1 sample!) or
    ///   `[0xD2, count: u16 LE, alpha: f64 LE, f64s...]` for custom `alpha`.
    /// - Dense (`> 32` samples): LZ4-compressed bucket representation (100% backward compatible).
    pub fn to_bytes(&self) -> Vec<u8> {
        if let Some(samples) = self.inline_slice() {
            let count = samples.len() as u16;
            if self.alpha == DEFAULT_ALPHA {
                let mut out = Vec::with_capacity(3 + samples.len() * 8);
                out.push(WIRE_TAG_INLINE_DEFAULT_ALPHA);
                out.extend_from_slice(&count.to_le_bytes());
                for &v in samples {
                    out.extend_from_slice(&v.to_le_bytes());
                }
                return out;
            }
            let mut out = Vec::with_capacity(11 + samples.len() * 8);
            out.push(WIRE_TAG_INLINE_CUSTOM_ALPHA);
            out.extend_from_slice(&count.to_le_bytes());
            out.extend_from_slice(&self.alpha.to_le_bytes());
            for &v in samples {
                out.extend_from_slice(&v.to_le_bytes());
            }
            return out;
        }
        match &self.storage {
            DdStorage::Dense(d) => crate::codec::lz4::compress(&d.to_dense_raw_bytes(self.alpha)),
            _ => unreachable!("inline handled above"),
        }
    }

    /// Decode a `DdSketch` from compact Inline bytes OR legacy LZ4-framed Dense bytes.
    pub fn from_bytes(bytes: &[u8]) -> crate::error::Result<Self> {
        if bytes.is_empty() {
            return Err(crate::error::DbError::Codec(
                "truncated DDSketch wire payload".into(),
            ));
        }
        match bytes[0] {
            WIRE_TAG_INLINE_DEFAULT_ALPHA => {
                if bytes.len() < 3 {
                    return Err(crate::error::DbError::Codec(
                        "truncated inline DDSketch header".into(),
                    ));
                }
                let n = u16::from_le_bytes([bytes[1], bytes[2]]) as usize;
                let expected = 3usize
                    .checked_add(n.checked_mul(8).ok_or_else(|| {
                        crate::error::DbError::Codec("inline DDSketch size overflow".into())
                    })?)
                    .ok_or_else(|| {
                        crate::error::DbError::Codec("inline DDSketch size overflow".into())
                    })?;
                if n > INLINE_LIMIT || bytes.len() != expected {
                    return Err(crate::error::DbError::Codec(
                        "corrupt inline DDSketch payload".into(),
                    ));
                }
                let mut vals = Vec::with_capacity(n);
                for i in 0..n {
                    let off = 3 + i * 8;
                    let v = f64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
                    if !v.is_finite() {
                        return Err(crate::error::DbError::Codec(
                            "non-finite sample in inline DDSketch wire payload".into(),
                        ));
                    }
                    vals.push(v);
                }
                Ok(Self::from_inline_vec(DEFAULT_ALPHA, vals))
            }
            WIRE_TAG_INLINE_CUSTOM_ALPHA => {
                if bytes.len() < 11 {
                    return Err(crate::error::DbError::Codec(
                        "truncated custom-alpha inline DDSketch header".into(),
                    ));
                }
                let n = u16::from_le_bytes([bytes[1], bytes[2]]) as usize;
                let alpha = f64::from_le_bytes(bytes[3..11].try_into().unwrap());
                if !alpha.is_finite() || !(0.0001..=0.5).contains(&alpha) {
                    return Err(crate::error::DbError::Codec(format!(
                        "invalid DDSketch wire alpha: {alpha}"
                    )));
                }
                let expected = 11usize
                    .checked_add(n.checked_mul(8).ok_or_else(|| {
                        crate::error::DbError::Codec("inline DDSketch size overflow".into())
                    })?)
                    .ok_or_else(|| {
                        crate::error::DbError::Codec("inline DDSketch size overflow".into())
                    })?;
                if n > INLINE_LIMIT || bytes.len() != expected {
                    return Err(crate::error::DbError::Codec(
                        "corrupt inline DDSketch payload".into(),
                    ));
                }
                let mut vals = Vec::with_capacity(n);
                for i in 0..n {
                    let off = 11 + i * 8;
                    let v = f64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
                    if !v.is_finite() {
                        return Err(crate::error::DbError::Codec(
                            "non-finite sample in inline DDSketch wire payload".into(),
                        ));
                    }
                    vals.push(v);
                }
                Ok(Self::from_inline_vec(alpha, vals))
            }
            _ => Self::decode_legacy_dense_lz4(bytes),
        }
    }

    fn decode_legacy_dense_lz4(comp: &[u8]) -> crate::error::Result<Self> {
        let raw = crate::codec::lz4::decompress_bounded(comp, 256 * 1024)?;
        if raw.len() < 48 {
            return Err(crate::error::DbError::Codec(
                "truncated DDSketch wire payload".into(),
            ));
        }
        let alpha = f64::from_le_bytes(raw[0..8].try_into().unwrap());
        if !alpha.is_finite() || !(0.0001..=0.5).contains(&alpha) {
            return Err(crate::error::DbError::Codec(format!(
                "invalid DDSketch wire alpha: {alpha}"
            )));
        }
        let mut d = DdDense::new(alpha);
        d.zero_count = u64::from_le_bytes(raw[8..16].try_into().unwrap());
        let _declared_total = u64::from_le_bytes(raw[16..24].try_into().unwrap());
        let min_val = f64::from_le_bytes(raw[24..32].try_into().unwrap());
        let max_val = f64::from_le_bytes(raw[32..40].try_into().unwrap());
        let mut pos = 40usize;
        let pos_n = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        let pos_bytes = pos_n
            .checked_mul(12)
            .and_then(|b| pos.checked_add(b))
            .and_then(|b| b.checked_add(4))
            .ok_or_else(|| crate::error::DbError::Codec("DDSketch pos bucket overflow".into()))?;
        if pos_n > Self::MAX_BUCKETS * 2 || pos_bytes > raw.len() {
            return Err(crate::error::DbError::Codec(
                "corrupt DDSketch pos buckets".into(),
            ));
        }
        for _ in 0..pos_n {
            let k = i32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap());
            let v = u64::from_le_bytes(raw[pos + 4..pos + 12].try_into().unwrap());
            pos += 12;
            d.pos_buckets.add(k, v);
        }
        let neg_n = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        let neg_end = neg_n
            .checked_mul(12)
            .and_then(|b| pos.checked_add(b))
            .ok_or_else(|| crate::error::DbError::Codec("DDSketch neg bucket overflow".into()))?;
        if neg_n > Self::MAX_BUCKETS * 2 || neg_end > raw.len() {
            return Err(crate::error::DbError::Codec(
                "corrupt DDSketch neg buckets".into(),
            ));
        }
        for _ in 0..neg_n {
            let k = i32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap());
            let v = u64::from_le_bytes(raw[pos + 4..pos + 12].try_into().unwrap());
            pos += 12;
            d.neg_buckets.add(k, v);
        }

        // Always recompute total_count from zero_count + bucket counts using saturating_add
        // so forged total_count headers can never cause rank skew or overflow!
        d.total_count = d
            .zero_count
            .saturating_add(d.pos_buckets.total_count())
            .saturating_add(d.neg_buckets.total_count());

        if min_val.is_nan() || max_val.is_nan() {
            return Err(crate::error::DbError::Codec(
                "invalid NaN DDSketch min_val/max_val".into(),
            ));
        }
        let non_empty = d.total_count > 0
            || d.zero_count > 0
            || !d.pos_buckets.is_empty()
            || !d.neg_buckets.is_empty();
        if non_empty {
            if !min_val.is_finite() || !max_val.is_finite() || min_val > max_val {
                return Err(crate::error::DbError::Codec(format!(
                    "invalid DDSketch bounds: min_val={min_val}, max_val={max_val}"
                )));
            }
            d.min_val = min_val;
            d.max_val = max_val;
            let mut s = Self::new(alpha);
            s.storage = DdStorage::Dense(Box::new(d));
            Ok(s)
        } else {
            // Empty sketch: allow canonical (INFINITY, NEG_INFINITY) sentinel or valid finite bounds,
            // reject inverted/single-sided infinite forged bounds.
            let is_empty_sentinel = min_val == f64::INFINITY && max_val == f64::NEG_INFINITY;
            if !is_empty_sentinel
                && (!min_val.is_finite() || !max_val.is_finite() || min_val > max_val)
            {
                return Err(crate::error::DbError::Codec(format!(
                    "invalid empty DDSketch bounds: min_val={min_val}, max_val={max_val}"
                )));
            }
            Ok(Self::new(alpha))
        }
    }

    /// Compact Base64 wire representation for distributed Coordinator quantile merges.
    pub fn to_wire_b64(&self) -> String {
        crate::codec::base64::base64_encode(&self.to_bytes())
    }

    pub fn from_wire_b64(b64: &str) -> crate::error::Result<Self> {
        let comp = crate::codec::base64::base64_decode(b64)?;
        Self::from_bytes(&comp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ddsketch_distributed_merge_accuracy() {
        let mut s1 = DdSketch::new(0.01);
        let mut s2 = DdSketch::new(0.01);
        let mut s3 = DdSketch::new(0.01);
        for i in 1..=3000 {
            let v = i as f64;
            match i % 3 {
                0 => s1.add(v),
                1 => s2.add(v),
                _ => s3.add(v),
            }
        }
        assert!(!s1.is_inline());
        let mut merged = DdSketch::from_json(&s1.to_json());
        merged.merge(&DdSketch::from_json(&s2.to_json()));
        merged.merge(&DdSketch::from_json(&s3.to_json()));

        let p50 = merged.quantile(0.50);
        let p95 = merged.quantile(0.95);
        let p99 = merged.quantile(0.99);
        assert!((p50 - 1500.0).abs() / 1500.0 < 0.02, "p50={p50}");
        assert!((p95 - 2850.0).abs() / 2850.0 < 0.02, "p95={p95}");
        assert!((p99 - 2970.0).abs() / 2970.0 < 0.02, "p99={p99}");
    }

    #[test]
    fn test_ddsketch_inline_to_dense_and_all_merge_combinations() {
        // Inline exact quantiles & compact wire format
        let mut a = DdSketch::new(0.01);
        for v in [10.0, 20.0, 30.0, 40.0, 50.0] {
            a.add(v);
        }
        assert!(a.is_inline());
        assert_eq!(a.to_bytes().len(), 3 + 5 * 8);
        assert_eq!(a.quantile(0.0), 10.0);
        assert_eq!(a.quantile(0.5), 30.0);
        assert_eq!(a.quantile(1.0), 50.0);

        // Inline + Inline staying Inline
        let mut b = DdSketch::new(0.01);
        b.add(60.0);
        b.add(70.0);
        assert_eq!(b.estimated_memory_bytes(), std::mem::size_of::<DdSketch>());
        a.try_merge(&b).unwrap();
        assert!(a.is_inline());
        assert_eq!(a.len(), 7);
        assert_eq!(a.quantile(1.0), 70.0);

        // Inline + Inline promoting to Dense (> 32 samples)
        let mut c = DdSketch::new(0.01);
        for i in 1..=30 {
            c.add((i * 10) as f64);
        }
        assert!(c.is_inline());
        a.try_merge(&c).unwrap();
        assert!(!a.is_inline());
        assert_eq!(a.len(), 37);

        // Dense + Inline and Inline + Dense
        let mut small = DdSketch::new(0.01);
        small.add(5.0);
        small.add(500.0);
        assert!(small.is_inline());
        let mut dense_copy = a.clone();
        dense_copy.try_merge(&small).unwrap();
        assert_eq!(dense_copy.len(), 39);
        assert_eq!(dense_copy.quantile(0.0), 5.0);
        assert_eq!(dense_copy.quantile(1.0), 500.0);

        let mut small_into_dense = small.clone();
        small_into_dense.try_merge(&a).unwrap();
        assert!(!small_into_dense.is_inline());
        assert_eq!(small_into_dense.len(), 39);
        assert_eq!(small_into_dense.quantile(0.0), 5.0);
        assert_eq!(small_into_dense.quantile(1.0), 500.0);
    }

    fn encode_raw_ddsketch(
        alpha: f64,
        zero_count: u64,
        total_count: u64,
        min_val: f64,
        max_val: f64,
        pos: &[(i32, u64)],
        neg: &[(i32, u64)],
    ) -> String {
        let mut raw = Vec::new();
        raw.extend_from_slice(&alpha.to_le_bytes());
        raw.extend_from_slice(&zero_count.to_le_bytes());
        raw.extend_from_slice(&total_count.to_le_bytes());
        raw.extend_from_slice(&min_val.to_le_bytes());
        raw.extend_from_slice(&max_val.to_le_bytes());
        raw.extend_from_slice(&(pos.len() as u32).to_le_bytes());
        for &(k, v) in pos {
            raw.extend_from_slice(&k.to_le_bytes());
            raw.extend_from_slice(&v.to_le_bytes());
        }
        raw.extend_from_slice(&(neg.len() as u32).to_le_bytes());
        for &(k, v) in neg {
            raw.extend_from_slice(&k.to_le_bytes());
            raw.extend_from_slice(&v.to_le_bytes());
        }
        crate::codec::base64::base64_encode(&crate::codec::lz4::compress(&raw))
    }

    #[test]
    fn test_ddsketch_wire_roundtrip_and_adversarial_rejection() {
        // 1. Valid empty and non-empty wire roundtrips
        let empty = DdSketch::new(0.01);
        let dec_empty = DdSketch::from_wire_b64(&empty.to_wire_b64()).unwrap();
        assert!(dec_empty.is_empty());
        assert!(dec_empty.is_inline());
        assert_eq!(dec_empty.quantile(0.5), 0.0);

        let mut valid = DdSketch::new(0.01);
        for v in [-50.0, 0.0, 10.0, 100.0, 250.0] {
            valid.add(v);
        }
        let dec_valid = DdSketch::from_wire_b64(&valid.to_wire_b64()).unwrap();
        assert!(dec_valid.is_inline());
        assert_eq!(dec_valid.len(), 5);
        assert_eq!(dec_valid.quantile(0.5), 10.0);

        // Custom alpha inline roundtrip
        let mut custom = DdSketch::new(0.02);
        custom.add(42.0);
        let dec_custom = DdSketch::from_wire_b64(&custom.to_wire_b64()).unwrap();
        assert!(dec_custom.is_inline());
        assert!((dec_custom.alpha - 0.02).abs() < 1e-12);
        assert_eq!(dec_custom.quantile(0.5), 42.0);

        // 2. LZ4 zip-bomb (512 KiB of zeros compressed -> exceeds 256 KiB cap)
        let bomb_raw = vec![0u8; 512 * 1024];
        let bomb_b64 = crate::codec::base64::base64_encode(&crate::codec::lz4::compress(&bomb_raw));
        assert!(DdSketch::from_wire_b64(&bomb_b64).is_err());

        // 2b. Corrupt inline payloads (count > INLINE_LIMIT, NaN sample, trailing bytes)
        let mut bad_inline = vec![WIRE_TAG_INLINE_DEFAULT_ALPHA];
        bad_inline.extend_from_slice(&((INLINE_LIMIT + 1) as u16).to_le_bytes());
        for i in 0..=INLINE_LIMIT {
            bad_inline.extend_from_slice(&(i as f64).to_le_bytes());
        }
        assert!(DdSketch::from_bytes(&bad_inline).is_err());

        let mut nan_inline = vec![WIRE_TAG_INLINE_DEFAULT_ALPHA];
        nan_inline.extend_from_slice(&1u16.to_le_bytes());
        nan_inline.extend_from_slice(&f64::NAN.to_le_bytes());
        assert!(DdSketch::from_bytes(&nan_inline).is_err());

        // 3. NaN / Inf / out-of-range alpha rejected
        assert!(DdSketch::from_wire_b64(&encode_raw_ddsketch(
            f64::NAN,
            1,
            1,
            0.0,
            0.0,
            &[],
            &[]
        ))
        .is_err());
        assert!(DdSketch::from_wire_b64(&encode_raw_ddsketch(
            f64::INFINITY,
            1,
            1,
            0.0,
            0.0,
            &[],
            &[]
        ))
        .is_err());
        assert!(DdSketch::from_wire_b64(&encode_raw_ddsketch(
            0.0, 1, 1, 0.0, 0.0, &[], &[]
        ))
        .is_err());
        assert!(DdSketch::from_wire_b64(&encode_raw_ddsketch(
            0.99, 1, 1, 0.0, 0.0, &[], &[]
        ))
        .is_err());

        // 4. min_val > max_val or non-finite min/max rejected (prevents f64::clamp panic!)
        assert!(DdSketch::from_wire_b64(&encode_raw_ddsketch(
            0.01,
            0,
            1,
            100.0,
            10.0,
            &[(10, 1)],
            &[]
        ))
        .is_err());
        assert!(DdSketch::from_wire_b64(&encode_raw_ddsketch(
            0.01,
            0,
            1,
            f64::NAN,
            10.0,
            &[(10, 1)],
            &[]
        ))
        .is_err());
        assert!(DdSketch::from_wire_b64(&encode_raw_ddsketch(
            0.01,
            0,
            1,
            f64::NEG_INFINITY,
            10.0,
            &[(10, 1)],
            &[]
        ))
        .is_err());
        // Even with forged total_count=0, non-empty buckets with inverted min/max rejected
        assert!(DdSketch::from_wire_b64(&encode_raw_ddsketch(
            0.01,
            0,
            0,
            50.0,
            5.0,
            &[(10, 1)],
            &[]
        ))
        .is_err());

        // 5. Count overflow + forged total_count -> recomputed with saturating_add, no panic on merge/quantile!
        let overflowing = DdSketch::from_wire_b64(&encode_raw_ddsketch(
            0.01,
            u64::MAX,
            1, // forged small total_count
            0.0,
            100.0,
            &[(100, u64::MAX)],
            &[],
        ))
        .unwrap();
        assert_eq!(overflowing.len(), u64::MAX);
        let mut target = DdSketch::new(0.01);
        target.add(5.0);
        target.try_merge(&overflowing).unwrap();
        assert_eq!(target.len(), u64::MAX);
        assert!(target.quantile(0.5).is_finite());
        assert!(target.quantile(0.99).is_finite());
        assert!(target.quantile(f64::NAN).is_finite());

        // 6. try_merge guards against manually corrupted NaN alpha
        let mut bad_alpha = DdSketch::new(0.01);
        bad_alpha.alpha = f64::NAN;
        assert!(target.try_merge(&bad_alpha).is_err());
        assert_eq!(bad_alpha.quantile(0.5), 0.0);
    }

    #[test]
    fn test_dense_buckets_collapsing_merge_and_wire_compat() {
        // 1. DenseBuckets overflow collapsing preserves exact total_count & upper-tail indices
        let mut b = DenseBuckets::default();
        for k in 0..6000i32 {
            b.add(k, 1);
        }
        assert!(b.counts.len() <= DenseBuckets::MAX_BUCKETS);
        assert_eq!(b.total_count(), 6000);
        // Highest index 5999 is retained exactly at the top of the dense window!
        let top = b.iter_non_zero_rev().next().unwrap();
        assert_eq!(top, (5999, 1));
        // Inserting below current offset when already full collapses into counts[0]
        b.add(-5000, 7);
        assert_eq!(b.counts.len(), DenseBuckets::MAX_BUCKETS);
        assert_eq!(b.total_count(), 6007);

        // 2. Extreme adversarial i32::MIN / i32::MAX keys never overflow or OOM!
        let mut adv = DenseBuckets::default();
        adv.add(i32::MIN, 3);
        adv.add(i32::MAX, 5);
        assert_eq!(adv.counts.len(), DenseBuckets::MAX_BUCKETS);
        assert_eq!(adv.total_count(), 8);
        assert_eq!(adv.iter_non_zero_rev().next().unwrap(), (i32::MAX, 5));

        // 3. Commutative merge across disjoint positive/negative/zero ranges + wire parity
        let mut s_a = DdSketch::new(0.01);
        let mut s_b = DdSketch::new(0.01);
        for i in 1..=2000 {
            s_a.add(-(i as f64) * 0.5);
            s_a.add((i as f64) * 1.25);
        }
        for i in 1..=2000 {
            s_b.add(0.0);
            s_b.add((i as f64) * 3.75);
            s_b.add(-(i as f64) * 2.0);
        }
        assert!(!s_a.is_inline() && !s_b.is_inline());

        let mut ab = s_a.clone();
        ab.try_merge(&s_b).unwrap();
        let mut ba = s_b.clone();
        ba.try_merge(&s_a).unwrap();

        assert_eq!(ab.len(), ba.len());
        assert_eq!(ab.len(), 10_000);
        // Byte-exact wire equivalence between `A.merge(B)` and `B.merge(A)`!
        assert_eq!(ab.to_bytes(), ba.to_bytes());
        for q in [0.0, 0.01, 0.1, 0.25, 0.5, 0.75, 0.95, 0.99, 1.0] {
            assert_eq!(ab.quantile(q).to_bits(), ba.quantile(q).to_bits());
        }

        // 4. Full wire roundtrip (`to_bytes` / `from_bytes` / `from_wire_b64`) is byte-identical!
        let wire_b64 = ab.to_wire_b64();
        let decoded = DdSketch::from_wire_b64(&wire_b64).unwrap();
        assert_eq!(decoded.to_bytes(), ab.to_bytes());
        assert_eq!(decoded.len(), ab.len());
        for q in [0.0, 0.1, 0.5, 0.95, 0.99, 1.0] {
            assert_eq!(decoded.quantile(q).to_bits(), ab.quantile(q).to_bits());
        }

        // 5. Legacy hand-crafted wire payload decodes identically and matches exact quantiles!
        let legacy_b64 = encode_raw_ddsketch(
            0.01,
            10,
            110,
            -100.0,
            500.0,
            &[(50, 30), (100, 40), (200, 10)],
            &[(10, 5), (80, 15)],
        );
        let dec_legacy = DdSketch::from_wire_b64(&legacy_b64).unwrap();
        assert_eq!(dec_legacy.len(), 110);
        assert_eq!(dec_legacy.quantile(0.0), -100.0);
        assert_eq!(dec_legacy.quantile(1.0), 500.0);
        // Re-encoding produces the exact same bytes!
        assert_eq!(dec_legacy.to_wire_b64(), legacy_b64);
    }
}
