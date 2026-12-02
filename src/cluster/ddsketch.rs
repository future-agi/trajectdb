//! Pure-Rust DDSketch: Mergeable Relative-Error Quantile Sketch for Distributed P50/P95/P99.
//!
//! Each distributed shard computes a tiny serializable DDSketch over its local latencies/costs;
//! the coordinator merges sketches across arbitrary numbers of shards in O(buckets) without
//! shuffling raw data rows, guaranteeing <= 1% relative quantile accuracy at petabyte scale.

use std::collections::BTreeMap;

use crate::codec::json::JsonValue;

#[derive(Debug, Clone)]
pub struct DdSketch {
    /// Relative accuracy parameter (default 0.01 => 1% relative error).
    pub alpha: f64,
    gamma: f64,
    inv_ln_gamma: f64,
    zero_count: u64,
    total_count: u64,
    min_val: f64,
    max_val: f64,
    /// Log-indexed positive buckets: bucket_idx -> count
    pos_buckets: BTreeMap<i32, u64>,
    /// Log-indexed negative buckets: bucket_idx -> count
    neg_buckets: BTreeMap<i32, u64>,
}

impl Default for DdSketch {
    fn default() -> Self {
        Self::new(0.01)
    }
}

impl DdSketch {
    pub fn new(alpha: f64) -> Self {
        let a = if alpha.is_finite() {
            alpha.clamp(0.0005, 0.25)
        } else {
            0.01
        };
        let gamma = (1.0 + a) / (1.0 - a);
        Self {
            alpha: a,
            gamma,
            inv_ln_gamma: 1.0 / gamma.ln(),
            zero_count: 0,
            total_count: 0,
            min_val: f64::INFINITY,
            max_val: f64::NEG_INFINITY,
            pos_buckets: BTreeMap::new(),
            neg_buckets: BTreeMap::new(),
        }
    }

    #[inline]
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

    pub fn len(&self) -> u64 {
        self.total_count
    }

    pub fn is_empty(&self) -> bool {
        self.total_count == 0
    }

    /// Maximum buckets retained per sign before collapsing tail buckets (prevents OOM on extreme values).
    const MAX_BUCKETS: usize = 4096;

    fn collapse_if_needed(buckets: &mut BTreeMap<i32, u64>) {
        while buckets.len() > Self::MAX_BUCKETS {
            // Merge the two lowest-key buckets together to preserve upper-tail P95/P99 accuracy!
            let Some((&k1, _)) = buckets.iter().next() else {
                break;
            };
            let c1 = buckets.remove(&k1).unwrap_or(0);
            if let Some((&k2, _)) = buckets.iter().next() {
                let entry = buckets.entry(k2).or_insert(0);
                *entry = entry.saturating_add(c1);
            }
        }
    }

    pub fn add(&mut self, v: f64) {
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
            let e = self.pos_buckets.entry(k).or_insert(0);
            *e = e.saturating_add(1);
            Self::collapse_if_needed(&mut self.pos_buckets);
        } else {
            let k = self.key(-v);
            let e = self.neg_buckets.entry(k).or_insert(0);
            *e = e.saturating_add(1);
            Self::collapse_if_needed(&mut self.neg_buckets);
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
        if other.total_count == 0 {
            return Ok(());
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
        for (&k, &cnt) in &other.pos_buckets {
            let e = self.pos_buckets.entry(k).or_insert(0);
            *e = e.saturating_add(cnt);
        }
        for (&k, &cnt) in &other.neg_buckets {
            let e = self.neg_buckets.entry(k).or_insert(0);
            *e = e.saturating_add(cnt);
        }
        Self::collapse_if_needed(&mut self.pos_buckets);
        Self::collapse_if_needed(&mut self.neg_buckets);
        Ok(())
    }

    /// Merge another shard's DDSketch into this sketch (ignores on alpha mismatch: prefer `try_merge`).
    pub fn merge(&mut self, other: &DdSketch) {
        let _ = self.try_merge(other);
    }

    /// Query quantile `q` in [0.0, 1.0] (e.g. 0.50, 0.95, 0.99).
    pub fn quantile(&self, q: f64) -> f64 {
        if self.total_count == 0 || !self.alpha.is_finite() || !self.gamma.is_finite() {
            return 0.0;
        }
        let q = if q.is_nan() { 0.0 } else { q.clamp(0.0, 1.0) };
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
        for (&k, &cnt) in self.neg_buckets.iter().rev() {
            seen = seen.saturating_add(cnt);
            if seen >= target_rank {
                return self.clamp_bounds(-self.bucket_value(k));
            }
        }
        seen = seen.saturating_add(self.zero_count);
        if seen >= target_rank {
            return 0.0;
        }
        for (&k, &cnt) in &self.pos_buckets {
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

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("alpha".into(), JsonValue::Float(self.alpha));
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
            .iter()
            .map(|(k, v)| (k.to_string(), JsonValue::Int(*v as i64)))
            .collect();
        let neg: BTreeMap<String, JsonValue> = self
            .neg_buckets
            .iter()
            .map(|(k, v)| (k.to_string(), JsonValue::Int(*v as i64)))
            .collect();
        m.insert("pos".into(), JsonValue::Object(pos));
        m.insert("neg".into(), JsonValue::Object(neg));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Self {
        let alpha = v.get("alpha").and_then(|x| x.as_f64()).unwrap_or(0.01);
        let mut s = Self::new(alpha);
        s.zero_count = v.get("zero_count").and_then(|x| x.as_u64()).unwrap_or(0);
        if let Some(obj) = v.get("pos").and_then(|x| x.as_object()) {
            for (k, val) in obj {
                if let (Ok(ki), Some(cnt)) = (k.parse::<i32>(), val.as_u64()) {
                    let e = s.pos_buckets.entry(ki).or_insert(0);
                    *e = e.saturating_add(cnt);
                }
            }
        }
        if let Some(obj) = v.get("neg").and_then(|x| x.as_object()) {
            for (k, val) in obj {
                if let (Ok(ki), Some(cnt)) = (k.parse::<i32>(), val.as_u64()) {
                    let e = s.neg_buckets.entry(ki).or_insert(0);
                    *e = e.saturating_add(cnt);
                }
            }
        }
        Self::collapse_if_needed(&mut s.pos_buckets);
        Self::collapse_if_needed(&mut s.neg_buckets);
        let mut computed_total = s.zero_count;
        for &cnt in s.pos_buckets.values() {
            computed_total = computed_total.saturating_add(cnt);
        }
        for &cnt in s.neg_buckets.values() {
            computed_total = computed_total.saturating_add(cnt);
        }
        s.total_count = computed_total;
        if s.total_count > 0 {
            let mn = v.get("min_val").and_then(|x| x.as_f64());
            let mx = v.get("max_val").and_then(|x| x.as_f64());
            if let (Some(mn), Some(mx)) = (mn, mx)
                && mn.is_finite()
                && mx.is_finite()
                && mn <= mx
            {
                s.min_val = mn;
                s.max_val = mx;
            }
        }
        s
    }

    /// Compact LZ4 + Base64 wire representation for distributed Coordinator quantile merges.
    pub fn to_wire_b64(&self) -> String {
        let mut raw = Vec::with_capacity(48 + (self.pos_buckets.len() + self.neg_buckets.len()) * 12);
        raw.extend_from_slice(&self.alpha.to_le_bytes());
        raw.extend_from_slice(&self.zero_count.to_le_bytes());
        raw.extend_from_slice(&self.total_count.to_le_bytes());
        raw.extend_from_slice(&self.min_val.to_le_bytes());
        raw.extend_from_slice(&self.max_val.to_le_bytes());
        raw.extend_from_slice(&(self.pos_buckets.len() as u32).to_le_bytes());
        for (&k, &v) in &self.pos_buckets {
            raw.extend_from_slice(&k.to_le_bytes());
            raw.extend_from_slice(&v.to_le_bytes());
        }
        raw.extend_from_slice(&(self.neg_buckets.len() as u32).to_le_bytes());
        for (&k, &v) in &self.neg_buckets {
            raw.extend_from_slice(&k.to_le_bytes());
            raw.extend_from_slice(&v.to_le_bytes());
        }
        crate::codec::base64::base64_encode(&crate::codec::lz4::compress(&raw))
    }

    pub fn from_wire_b64(b64: &str) -> crate::error::Result<Self> {
        let comp = crate::codec::base64::base64_decode(b64)?;
        let raw = crate::codec::lz4::decompress_bounded(&comp, 256 * 1024)?;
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
        let mut s = Self::new(alpha);
        s.zero_count = u64::from_le_bytes(raw[8..16].try_into().unwrap());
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
            let e = s.pos_buckets.entry(k).or_insert(0);
            *e = e.saturating_add(v);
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
            let e = s.neg_buckets.entry(k).or_insert(0);
            *e = e.saturating_add(v);
        }
        Self::collapse_if_needed(&mut s.pos_buckets);
        Self::collapse_if_needed(&mut s.neg_buckets);

        // Always recompute total_count from zero_count + bucket counts using saturating_add
        // so forged total_count headers can never cause rank skew or overflow!
        let mut computed_total = s.zero_count;
        for &cnt in s.pos_buckets.values() {
            computed_total = computed_total.saturating_add(cnt);
        }
        for &cnt in s.neg_buckets.values() {
            computed_total = computed_total.saturating_add(cnt);
        }
        s.total_count = computed_total;

        if min_val.is_nan() || max_val.is_nan() {
            return Err(crate::error::DbError::Codec(
                "invalid NaN DDSketch min_val/max_val".into(),
            ));
        }
        let non_empty = s.total_count > 0
            || s.zero_count > 0
            || !s.pos_buckets.is_empty()
            || !s.neg_buckets.is_empty();
        if non_empty {
            if !min_val.is_finite() || !max_val.is_finite() || min_val > max_val {
                return Err(crate::error::DbError::Codec(format!(
                    "invalid DDSketch bounds: min_val={min_val}, max_val={max_val}"
                )));
            }
            s.min_val = min_val;
            s.max_val = max_val;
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
            s.min_val = f64::INFINITY;
            s.max_val = f64::NEG_INFINITY;
        }
        Ok(s)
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
        assert_eq!(dec_empty.quantile(0.5), 0.0);

        let mut valid = DdSketch::new(0.01);
        for v in [-50.0, 0.0, 10.0, 100.0, 250.0] {
            valid.add(v);
        }
        let dec_valid = DdSketch::from_wire_b64(&valid.to_wire_b64()).unwrap();
        assert_eq!(dec_valid.len(), 5);
        assert!(dec_valid.quantile(0.5).is_finite());

        // 2. LZ4 zip-bomb (512 KiB of zeros compressed -> exceeds 256 KiB cap)
        let bomb_raw = vec![0u8; 512 * 1024];
        let bomb_b64 = crate::codec::base64::base64_encode(&crate::codec::lz4::compress(&bomb_raw));
        assert!(DdSketch::from_wire_b64(&bomb_b64).is_err());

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
}
