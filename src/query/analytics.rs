//! Unified Vectorized Columnar & Time-Series Analytics Engine.
//!
//! Operates directly on contiguous primitive slices (`&[f64]`, `&[u64]`, `&[i64]`, `&[u8]`)
//! with runtime SIMD dispatch (AVX2/FMA on `x86_64`, NEON on `aarch64`, scalar fallback)
//! and lock-free `std::thread::scope` parallelism across six analytical engines:
//!
//! 1. **Sliding Window & Partitioned Window Engine**:
//!    `O(N)` Neumaier compensated running sum + numerically stable online variance with periodic
//!    resync, Lemire's monotonic deque min/max, EWMA, and radix-partitioned SQL window ranking
//!    (`ROW_NUMBER`, `RANK`, `DENSE_RANK`, `LAG`, `LEAD`) and partitioned rolling windows.
//! 2. **Bit-Sliced 64-Bucket Cohort Retention Matrix Engine**:
//!    Radix-partitioned open-addressed flat `FxHash` entity bitmasks merged with bitwise OR and
//!    branch-sparse `trailing_zeros()` cohort survival accumulation.
//! 3. **Parallel Multi-Step Time-Windowed Conversion Funnel Engine**:
//!    ClickHouse-compatible `windowFunnel` (`strict_order`, `strict_dedup`) for up to 8 steps
//!    with exact inter-step median and P95 elapsed times.
//! 4. **`O(N + M)` Parallel Two-Pointer `ASOF JOIN` Engine**:
//!    Radix-partitioned `Backward`, `Forward`, and `Nearest` temporal joins with optional
//!    overflow-safe tolerance bounds.
//! 5. **Parallel SIMD Higher-Order Moments, `K × K` Pearson Correlation Matrix & OLS Regression**:
//!    L1-tiled SIMD Chan/Pébay/Welford parallel moments (`count`, `mean`, `variance`, `stddev`,
//!    `skewness`, `kurtosis`, `min`, `max`), tiled SIMD centered dot products for symmetric
//!    `K × K` correlation matrices, and exact OLS regression `(slope, intercept, r_squared)`.
//! 6. **Real-Time Changepoint, Robust Anomaly & Distribution Drift Engine**:
//!    Two-sided Page-Hinkley / `CUSUM` changepoint detection, `O(log W)` two-sorted-halves
//!    exact rolling `MAD` anomaly detection, and exact distribution drift (`PSI`, `JSD` in bits,
//!    symmetric KL divergence, and two-sample Kolmogorov-Smirnov statistic).

use std::collections::{BTreeMap, VecDeque};

use crate::codec::json::JsonValue;

// ── Shared Constants & Utilities ─────────────────────────────────────────────────────────────────

const FX_HASH_K: u64 = 0x517c_c1b7_2722_0a95;
const PERIODIC_RESYNC_MIN_INTERVAL: usize = 4096;
const STATS_TILE_ROWS: usize = 4096;
const CORR_TILE_ROWS: usize = 32_768;
const RADIX_PARTITIONS: usize = 16;
const MAD_CONSISTENCY_SCALE: f64 = 0.6745;
const DRIFT_EPSILON: f64 = 1e-6;

/// Fast non-cryptographic 64-bit integer mixer for radix partitioning and open-addressed probing.
#[inline]
fn fx_hash_u64(k: u64) -> u64 {
    let mut x = k.wrapping_mul(FX_HASH_K);
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    x
}

/// Convert `f64` to a finite `JsonValue::Float` or `JsonValue::Null` for non-finite values.
#[inline]
fn f64_to_json(v: f64) -> JsonValue {
    if v.is_finite() {
        JsonValue::Float(v)
    } else {
        JsonValue::Null
    }
}

/// Available worker thread count (at least 1).
#[inline]
fn worker_threads(work_items: usize, min_per_thread: usize) -> usize {
    if work_items <= min_per_thread {
        return 1;
    }
    let avail = std::thread::available_parallelism()
        .map(|p| p.get())
        .unwrap_or(1);
    (work_items / min_per_thread.max(1)).clamp(1, avail)
}

/// Total-order `u64` sort key for `f64`:
/// `-Inf < finite negatives < (-0.0 == +0.0) < finite positives < +Inf < NaN`.
/// All `NaN` bit patterns normalize to `u64::MAX` so they sort last and tie with each other.
#[inline]
fn f64_sort_key(x: f64) -> u64 {
    if x.is_nan() {
        return u64::MAX;
    }
    let x = if x == 0.0 { 0.0f64 } else { x };
    let bits = x.to_bits();
    if (bits >> 63) != 0 {
        !bits
    } else {
        bits ^ (1u64 << 63)
    }
}

/// Neumaier improved Kahan-Babuška compensated summation step.
#[inline]
fn neumaier_add(sum: &mut f64, comp: &mut f64, x: f64) {
    let t = *sum + x;
    if sum.abs() >= x.abs() {
        *comp += (*sum - t) + x;
    } else {
        *comp += (x - t) + *sum;
    }
    *sum = t;
}

/// Wrapper around `*mut T` allowing disjoint-index parallel scatter across `std::thread::scope`.
///
/// Safety invariant enforced by all call sites: every index written by thread `a` is strictly
/// disjoint from every index written by thread `b != a` (partition bijectivity over `0..n`).
#[derive(Copy, Clone)]
struct DisjointMutPtr<T>(*mut T);

// SAFETY: Callers exclusively write to strictly disjoint indices partitioned across threads.
unsafe impl<T: Send> Send for DisjointMutPtr<T> {}
// SAFETY: Callers exclusively write to strictly disjoint indices partitioned across threads.
unsafe impl<T: Send> Sync for DisjointMutPtr<T> {}

impl<T> DisjointMutPtr<T> {
    #[inline]
    unsafe fn write_at(self, idx: usize, val: T) {
        // SAFETY: Caller guarantees `idx` is in-bounds and uniquely owned by this thread.
        unsafe {
            self.0.add(idx).write(val);
        }
    }
}

// ── Hardware SIMD Kernels (AVX2/FMA + ARM64 NEON + Scalar Fallback) ──────────────────────────────

#[allow(unsafe_op_in_unsafe_fn)]
mod simd_kernels {
    /// Result of scanning an all-finite `f64` tile for sum, min, and max.
    #[derive(Debug, Clone, Copy)]
    pub struct TilePass1 {
        pub sum: f64,
        pub min: f64,
        pub max: f64,
        pub all_finite: bool,
    }

    /// Result of computing centered higher-order sums `(m2, m3, m4)` over a finite tile.
    #[derive(Debug, Clone, Copy)]
    pub struct TileMoments {
        pub m2: f64,
        pub m3: f64,
        pub m4: f64,
    }

    #[cfg(not(target_arch = "aarch64"))]
    #[inline]
    fn tile_pass1_scalar(slice: &[f64]) -> TilePass1 {
        let mut s0 = 0.0f64;
        let mut s1 = 0.0f64;
        let mut s2 = 0.0f64;
        let mut s3 = 0.0f64;
        let mut min_v = f64::INFINITY;
        let mut max_v = f64::NEG_INFINITY;
        let mut finite_ok = true;

        let (chunks, rem) = slice.as_chunks::<4>();
        for c in chunks {
            let v0 = c[0];
            let v1 = c[1];
            let v2 = c[2];
            let v3 = c[3];
            if !(v0.is_finite() && v1.is_finite() && v2.is_finite() && v3.is_finite()) {
                finite_ok = false;
                break;
            }
            s0 += v0;
            s1 += v1;
            s2 += v2;
            s3 += v3;
            min_v = min_v.min(v0.min(v1)).min(v2.min(v3));
            max_v = max_v.max(v0.max(v1)).max(v2.max(v3));
        }
        if !finite_ok {
            return TilePass1 {
                sum: 0.0,
                min: 0.0,
                max: 0.0,
                all_finite: false,
            };
        }
        let mut sum = (s0 + s1) + (s2 + s3);
        for &v in rem {
            if !v.is_finite() {
                return TilePass1 {
                    sum: 0.0,
                    min: 0.0,
                    max: 0.0,
                    all_finite: false,
                };
            }
            sum += v;
            if v < min_v {
                min_v = v;
            }
            if v > max_v {
                max_v = v;
            }
        }
        TilePass1 {
            sum,
            min: min_v,
            max: max_v,
            all_finite: sum.is_finite(),
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    unsafe fn tile_pass1_avx2(slice: &[f64]) -> TilePass1 {
        use std::arch::x86_64::{
            _mm256_add_pd, _mm256_loadu_pd, _mm256_max_pd, _mm256_min_pd, _mm256_set1_pd,
            _mm256_setzero_pd, _mm256_storeu_pd,
        };
        let n = slice.len();
        let ptr = slice.as_ptr();
        let mut s0 = _mm256_setzero_pd();
        let mut s1 = _mm256_setzero_pd();
        let mut s2 = _mm256_setzero_pd();
        let mut s3 = _mm256_setzero_pd();
        let mut mn0 = _mm256_set1_pd(f64::INFINITY);
        let mut mn1 = _mm256_set1_pd(f64::INFINITY);
        let mut mx0 = _mm256_set1_pd(f64::NEG_INFINITY);
        let mut mx1 = _mm256_set1_pd(f64::NEG_INFINITY);

        let mut i = 0usize;
        while i + 16 <= n {
            let v0 = _mm256_loadu_pd(ptr.add(i));
            let v1 = _mm256_loadu_pd(ptr.add(i + 4));
            let v2 = _mm256_loadu_pd(ptr.add(i + 8));
            let v3 = _mm256_loadu_pd(ptr.add(i + 12));
            s0 = _mm256_add_pd(s0, v0);
            s1 = _mm256_add_pd(s1, v1);
            s2 = _mm256_add_pd(s2, v2);
            s3 = _mm256_add_pd(s3, v3);
            mn0 = _mm256_min_pd(mn0, _mm256_min_pd(v0, v1));
            mn1 = _mm256_min_pd(mn1, _mm256_min_pd(v2, v3));
            mx0 = _mm256_max_pd(mx0, _mm256_max_pd(v0, v1));
            mx1 = _mm256_max_pd(mx1, _mm256_max_pd(v2, v3));
            i += 16;
        }
        while i + 4 <= n {
            let v = _mm256_loadu_pd(ptr.add(i));
            s0 = _mm256_add_pd(s0, v);
            mn0 = _mm256_min_pd(mn0, v);
            mx0 = _mm256_max_pd(mx0, v);
            i += 4;
        }
        let s_acc = _mm256_add_pd(_mm256_add_pd(s0, s1), _mm256_add_pd(s2, s3));
        let mn_acc = _mm256_min_pd(mn0, mn1);
        let mx_acc = _mm256_max_pd(mx0, mx1);
        let mut sb = [0.0f64; 4];
        let mut mnb = [0.0f64; 4];
        let mut mxb = [0.0f64; 4];
        _mm256_storeu_pd(sb.as_mut_ptr(), s_acc);
        _mm256_storeu_pd(mnb.as_mut_ptr(), mn_acc);
        _mm256_storeu_pd(mxb.as_mut_ptr(), mx_acc);

        let mut sum = (sb[0] + sb[1]) + (sb[2] + sb[3]);
        let mut min_v = mnb[0].min(mnb[1]).min(mnb[2].min(mnb[3]));
        let mut max_v = mxb[0].max(mxb[1]).max(mxb[2].max(mxb[3]));
        while i < n {
            let v = *ptr.add(i);
            sum += v;
            min_v = min_v.min(v);
            max_v = max_v.max(v);
            i += 1;
        }
        // If any element was NaN, `sum` is NaN. If any element was ±Inf, `min_v` or `max_v` is ±Inf.
        let all_finite = sum.is_finite() && min_v.is_finite() && max_v.is_finite();
        TilePass1 {
            sum,
            min: min_v,
            max: max_v,
            all_finite,
        }
    }

    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "neon")]
    unsafe fn tile_pass1_neon(slice: &[f64]) -> TilePass1 {
        use std::arch::aarch64::{
            vaddq_f64, vdupq_n_f64, vgetq_lane_f64, vld1q_f64, vmaxq_f64, vminq_f64,
        };
        let n = slice.len();
        let ptr = slice.as_ptr();
        let mut s0 = vdupq_n_f64(0.0);
        let mut s1 = vdupq_n_f64(0.0);
        let mut s2 = vdupq_n_f64(0.0);
        let mut s3 = vdupq_n_f64(0.0);
        let mut mn0 = vdupq_n_f64(f64::INFINITY);
        let mut mn1 = vdupq_n_f64(f64::INFINITY);
        let mut mx0 = vdupq_n_f64(f64::NEG_INFINITY);
        let mut mx1 = vdupq_n_f64(f64::NEG_INFINITY);

        let mut i = 0usize;
        while i + 8 <= n {
            let v0 = vld1q_f64(ptr.add(i));
            let v1 = vld1q_f64(ptr.add(i + 2));
            let v2 = vld1q_f64(ptr.add(i + 4));
            let v3 = vld1q_f64(ptr.add(i + 6));
            s0 = vaddq_f64(s0, v0);
            s1 = vaddq_f64(s1, v1);
            s2 = vaddq_f64(s2, v2);
            s3 = vaddq_f64(s3, v3);
            mn0 = vminq_f64(mn0, vminq_f64(v0, v1));
            mn1 = vminq_f64(mn1, vminq_f64(v2, v3));
            mx0 = vmaxq_f64(mx0, vmaxq_f64(v0, v1));
            mx1 = vmaxq_f64(mx1, vmaxq_f64(v2, v3));
            i += 8;
        }
        while i + 2 <= n {
            let v = vld1q_f64(ptr.add(i));
            s0 = vaddq_f64(s0, v);
            mn0 = vminq_f64(mn0, v);
            mx0 = vmaxq_f64(mx0, v);
            i += 2;
        }
        let s_acc = vaddq_f64(vaddq_f64(s0, s1), vaddq_f64(s2, s3));
        let mn_acc = vminq_f64(mn0, mn1);
        let mx_acc = vmaxq_f64(mx0, mx1);
        let mut sum = vgetq_lane_f64(s_acc, 0) + vgetq_lane_f64(s_acc, 1);
        let mut min_v = vgetq_lane_f64(mn_acc, 0).min(vgetq_lane_f64(mn_acc, 1));
        let mut max_v = vgetq_lane_f64(mx_acc, 0).max(vgetq_lane_f64(mx_acc, 1));
        while i < n {
            let v = *ptr.add(i);
            sum += v;
            min_v = min_v.min(v);
            max_v = max_v.max(v);
            i += 1;
        }
        // Any NaN poisons `sum` to NaN; any ±Inf drives `min_v`/`max_v` to ±Inf.
        let all_finite = sum.is_finite() && min_v.is_finite() && max_v.is_finite();
        TilePass1 {
            sum,
            min: min_v,
            max: max_v,
            all_finite,
        }
    }

    #[inline]
    pub fn tile_pass1_hw(slice: &[f64]) -> TilePass1 {
        if slice.is_empty() {
            return TilePass1 {
                sum: 0.0,
                min: f64::NAN,
                max: f64::NAN,
                all_finite: true,
            };
        }
        #[cfg(target_arch = "aarch64")]
        {
            // SAFETY: NEON is mandatory on AArch64.
            unsafe { tile_pass1_neon(slice) }
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            #[cfg(target_arch = "x86_64")]
            if std::arch::is_x86_feature_detected!("avx2") {
                // SAFETY: AVX2 checked at runtime.
                return unsafe { tile_pass1_avx2(slice) };
            }
            tile_pass1_scalar(slice)
        }
    }

    #[cfg(not(target_arch = "aarch64"))]
    #[inline]
    fn tile_moments_scalar(slice: &[f64], mean: f64) -> TileMoments {
        let mut m2_0 = 0.0f64;
        let mut m2_1 = 0.0f64;
        let mut m3_0 = 0.0f64;
        let mut m3_1 = 0.0f64;
        let mut m4_0 = 0.0f64;
        let mut m4_1 = 0.0f64;
        let (chunks, rem) = slice.as_chunks::<2>();
        for c in chunks {
            let d0 = c[0] - mean;
            let d1 = c[1] - mean;
            let d0_2 = d0 * d0;
            let d1_2 = d1 * d1;
            m2_0 += d0_2;
            m2_1 += d1_2;
            m3_0 += d0_2 * d0;
            m3_1 += d1_2 * d1;
            m4_0 += d0_2 * d0_2;
            m4_1 += d1_2 * d1_2;
        }
        let mut m2 = m2_0 + m2_1;
        let mut m3 = m3_0 + m3_1;
        let mut m4 = m4_0 + m4_1;
        for &v in rem {
            let d = v - mean;
            let d2 = d * d;
            m2 += d2;
            m3 += d2 * d;
            m4 += d2 * d2;
        }
        TileMoments { m2, m3, m4 }
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2,fma")]
    unsafe fn tile_moments_avx2_fma(slice: &[f64], mean: f64) -> TileMoments {
        use std::arch::x86_64::{
            _mm256_add_pd, _mm256_fmadd_pd, _mm256_loadu_pd, _mm256_mul_pd, _mm256_set1_pd,
            _mm256_setzero_pd, _mm256_storeu_pd, _mm256_sub_pd,
        };
        let n = slice.len();
        let ptr = slice.as_ptr();
        let vm = _mm256_set1_pd(mean);
        let mut m2_0 = _mm256_setzero_pd();
        let mut m2_1 = _mm256_setzero_pd();
        let mut m3_0 = _mm256_setzero_pd();
        let mut m3_1 = _mm256_setzero_pd();
        let mut m4_0 = _mm256_setzero_pd();
        let mut m4_1 = _mm256_setzero_pd();
        let mut i = 0usize;
        while i + 8 <= n {
            let d0 = _mm256_sub_pd(_mm256_loadu_pd(ptr.add(i)), vm);
            let d1 = _mm256_sub_pd(_mm256_loadu_pd(ptr.add(i + 4)), vm);
            let d0_2 = _mm256_mul_pd(d0, d0);
            let d1_2 = _mm256_mul_pd(d1, d1);
            m2_0 = _mm256_add_pd(m2_0, d0_2);
            m2_1 = _mm256_add_pd(m2_1, d1_2);
            m3_0 = _mm256_fmadd_pd(d0_2, d0, m3_0);
            m3_1 = _mm256_fmadd_pd(d1_2, d1, m3_1);
            m4_0 = _mm256_fmadd_pd(d0_2, d0_2, m4_0);
            m4_1 = _mm256_fmadd_pd(d1_2, d1_2, m4_1);
            i += 8;
        }
        while i + 4 <= n {
            let d0 = _mm256_sub_pd(_mm256_loadu_pd(ptr.add(i)), vm);
            let d0_2 = _mm256_mul_pd(d0, d0);
            m2_0 = _mm256_add_pd(m2_0, d0_2);
            m3_0 = _mm256_fmadd_pd(d0_2, d0, m3_0);
            m4_0 = _mm256_fmadd_pd(d0_2, d0_2, m4_0);
            i += 4;
        }
        let mut b2 = [0.0f64; 4];
        let mut b3 = [0.0f64; 4];
        let mut b4 = [0.0f64; 4];
        _mm256_storeu_pd(b2.as_mut_ptr(), _mm256_add_pd(m2_0, m2_1));
        _mm256_storeu_pd(b3.as_mut_ptr(), _mm256_add_pd(m3_0, m3_1));
        _mm256_storeu_pd(b4.as_mut_ptr(), _mm256_add_pd(m4_0, m4_1));
        let mut m2 = (b2[0] + b2[1]) + (b2[2] + b2[3]);
        let mut m3 = (b3[0] + b3[1]) + (b3[2] + b3[3]);
        let mut m4 = (b4[0] + b4[1]) + (b4[2] + b4[3]);
        while i < n {
            let d = *ptr.add(i) - mean;
            let d2 = d * d;
            m2 += d2;
            m3 += d2 * d;
            m4 += d2 * d2;
            i += 1;
        }
        TileMoments { m2, m3, m4 }
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    unsafe fn tile_moments_avx2(slice: &[f64], mean: f64) -> TileMoments {
        use std::arch::x86_64::{
            _mm256_add_pd, _mm256_loadu_pd, _mm256_mul_pd, _mm256_set1_pd, _mm256_setzero_pd,
            _mm256_storeu_pd, _mm256_sub_pd,
        };
        let n = slice.len();
        let ptr = slice.as_ptr();
        let vm = _mm256_set1_pd(mean);
        let mut m2_0 = _mm256_setzero_pd();
        let mut m2_1 = _mm256_setzero_pd();
        let mut m3_0 = _mm256_setzero_pd();
        let mut m3_1 = _mm256_setzero_pd();
        let mut m4_0 = _mm256_setzero_pd();
        let mut m4_1 = _mm256_setzero_pd();
        let mut i = 0usize;
        while i + 8 <= n {
            let d0 = _mm256_sub_pd(_mm256_loadu_pd(ptr.add(i)), vm);
            let d1 = _mm256_sub_pd(_mm256_loadu_pd(ptr.add(i + 4)), vm);
            let d0_2 = _mm256_mul_pd(d0, d0);
            let d1_2 = _mm256_mul_pd(d1, d1);
            m2_0 = _mm256_add_pd(m2_0, d0_2);
            m2_1 = _mm256_add_pd(m2_1, d1_2);
            m3_0 = _mm256_add_pd(m3_0, _mm256_mul_pd(d0_2, d0));
            m3_1 = _mm256_add_pd(m3_1, _mm256_mul_pd(d1_2, d1));
            m4_0 = _mm256_add_pd(m4_0, _mm256_mul_pd(d0_2, d0_2));
            m4_1 = _mm256_add_pd(m4_1, _mm256_mul_pd(d1_2, d1_2));
            i += 8;
        }
        while i + 4 <= n {
            let d0 = _mm256_sub_pd(_mm256_loadu_pd(ptr.add(i)), vm);
            let d0_2 = _mm256_mul_pd(d0, d0);
            m2_0 = _mm256_add_pd(m2_0, d0_2);
            m3_0 = _mm256_add_pd(m3_0, _mm256_mul_pd(d0_2, d0));
            m4_0 = _mm256_add_pd(m4_0, _mm256_mul_pd(d0_2, d0_2));
            i += 4;
        }
        let mut b2 = [0.0f64; 4];
        let mut b3 = [0.0f64; 4];
        let mut b4 = [0.0f64; 4];
        _mm256_storeu_pd(b2.as_mut_ptr(), _mm256_add_pd(m2_0, m2_1));
        _mm256_storeu_pd(b3.as_mut_ptr(), _mm256_add_pd(m3_0, m3_1));
        _mm256_storeu_pd(b4.as_mut_ptr(), _mm256_add_pd(m4_0, m4_1));
        let mut m2 = (b2[0] + b2[1]) + (b2[2] + b2[3]);
        let mut m3 = (b3[0] + b3[1]) + (b3[2] + b3[3]);
        let mut m4 = (b4[0] + b4[1]) + (b4[2] + b4[3]);
        while i < n {
            let d = *ptr.add(i) - mean;
            let d2 = d * d;
            m2 += d2;
            m3 += d2 * d;
            m4 += d2 * d2;
            i += 1;
        }
        TileMoments { m2, m3, m4 }
    }

    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "neon")]
    unsafe fn tile_moments_neon(slice: &[f64], mean: f64) -> TileMoments {
        use std::arch::aarch64::{
            vaddq_f64, vdupq_n_f64, vfmaq_f64, vgetq_lane_f64, vld1q_f64, vmulq_f64, vsubq_f64,
        };
        let n = slice.len();
        let ptr = slice.as_ptr();
        let vm = vdupq_n_f64(mean);
        let mut m2_0 = vdupq_n_f64(0.0);
        let mut m2_1 = vdupq_n_f64(0.0);
        let mut m3_0 = vdupq_n_f64(0.0);
        let mut m3_1 = vdupq_n_f64(0.0);
        let mut m4_0 = vdupq_n_f64(0.0);
        let mut m4_1 = vdupq_n_f64(0.0);
        let mut i = 0usize;
        while i + 4 <= n {
            let d0 = vsubq_f64(vld1q_f64(ptr.add(i)), vm);
            let d1 = vsubq_f64(vld1q_f64(ptr.add(i + 2)), vm);
            let d0_2 = vmulq_f64(d0, d0);
            let d1_2 = vmulq_f64(d1, d1);
            m2_0 = vaddq_f64(m2_0, d0_2);
            m2_1 = vaddq_f64(m2_1, d1_2);
            m3_0 = vfmaq_f64(m3_0, d0_2, d0);
            m3_1 = vfmaq_f64(m3_1, d1_2, d1);
            m4_0 = vfmaq_f64(m4_0, d0_2, d0_2);
            m4_1 = vfmaq_f64(m4_1, d1_2, d1_2);
            i += 4;
        }
        while i + 2 <= n {
            let d0 = vsubq_f64(vld1q_f64(ptr.add(i)), vm);
            let d0_2 = vmulq_f64(d0, d0);
            m2_0 = vaddq_f64(m2_0, d0_2);
            m3_0 = vfmaq_f64(m3_0, d0_2, d0);
            m4_0 = vfmaq_f64(m4_0, d0_2, d0_2);
            i += 2;
        }
        let s2 = vaddq_f64(m2_0, m2_1);
        let s3 = vaddq_f64(m3_0, m3_1);
        let s4 = vaddq_f64(m4_0, m4_1);
        let mut m2 = vgetq_lane_f64(s2, 0) + vgetq_lane_f64(s2, 1);
        let mut m3 = vgetq_lane_f64(s3, 0) + vgetq_lane_f64(s3, 1);
        let mut m4 = vgetq_lane_f64(s4, 0) + vgetq_lane_f64(s4, 1);
        while i < n {
            let d = *ptr.add(i) - mean;
            let d2 = d * d;
            m2 += d2;
            m3 += d2 * d;
            m4 += d2 * d2;
            i += 1;
        }
        TileMoments { m2, m3, m4 }
    }

    #[inline]
    pub fn tile_moments_hw(slice: &[f64], mean: f64) -> TileMoments {
        #[cfg(target_arch = "aarch64")]
        {
            // SAFETY: NEON is mandatory on AArch64.
            unsafe { tile_moments_neon(slice, mean) }
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            #[cfg(target_arch = "x86_64")]
            {
                if std::arch::is_x86_feature_detected!("avx2")
                    && std::arch::is_x86_feature_detected!("fma")
                {
                    // SAFETY: AVX2+FMA verified at runtime.
                    return unsafe { tile_moments_avx2_fma(slice, mean) };
                }
                if std::arch::is_x86_feature_detected!("avx2") {
                    // SAFETY: AVX2 verified at runtime.
                    return unsafe { tile_moments_avx2(slice, mean) };
                }
            }
            tile_moments_scalar(slice, mean)
        }
    }

    /// Centered dot product `sum_i (a[i] - mean_a) * (b[i] - mean_b)` over equal-length finite slices.
    #[cfg(not(target_arch = "aarch64"))]
    #[inline]
    fn centered_dot_scalar(a: &[f64], b: &[f64], mean_a: f64, mean_b: f64) -> f64 {
        let n = a.len().min(b.len());
        let mut s0 = 0.0f64;
        let mut s1 = 0.0f64;
        let mut s2 = 0.0f64;
        let mut s3 = 0.0f64;
        let mut i = 0usize;
        while i + 4 <= n {
            s0 += (a[i] - mean_a) * (b[i] - mean_b);
            s1 += (a[i + 1] - mean_a) * (b[i + 1] - mean_b);
            s2 += (a[i + 2] - mean_a) * (b[i + 2] - mean_b);
            s3 += (a[i + 3] - mean_a) * (b[i + 3] - mean_b);
            i += 4;
        }
        let mut sum = (s0 + s1) + (s2 + s3);
        while i < n {
            sum += (a[i] - mean_a) * (b[i] - mean_b);
            i += 1;
        }
        sum
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2,fma")]
    unsafe fn centered_dot_avx2_fma(a: &[f64], b: &[f64], mean_a: f64, mean_b: f64) -> f64 {
        use std::arch::x86_64::{
            _mm256_add_pd, _mm256_fmadd_pd, _mm256_loadu_pd, _mm256_set1_pd, _mm256_setzero_pd,
            _mm256_storeu_pd, _mm256_sub_pd,
        };
        let n = a.len().min(b.len());
        let pa = a.as_ptr();
        let pb = b.as_ptr();
        let vma = _mm256_set1_pd(mean_a);
        let vmb = _mm256_set1_pd(mean_b);
        let mut acc0 = _mm256_setzero_pd();
        let mut acc1 = _mm256_setzero_pd();
        let mut acc2 = _mm256_setzero_pd();
        let mut acc3 = _mm256_setzero_pd();
        let mut i = 0usize;
        while i + 16 <= n {
            let da0 = _mm256_sub_pd(_mm256_loadu_pd(pa.add(i)), vma);
            let db0 = _mm256_sub_pd(_mm256_loadu_pd(pb.add(i)), vmb);
            acc0 = _mm256_fmadd_pd(da0, db0, acc0);

            let da1 = _mm256_sub_pd(_mm256_loadu_pd(pa.add(i + 4)), vma);
            let db1 = _mm256_sub_pd(_mm256_loadu_pd(pb.add(i + 4)), vmb);
            acc1 = _mm256_fmadd_pd(da1, db1, acc1);

            let da2 = _mm256_sub_pd(_mm256_loadu_pd(pa.add(i + 8)), vma);
            let db2 = _mm256_sub_pd(_mm256_loadu_pd(pb.add(i + 8)), vmb);
            acc2 = _mm256_fmadd_pd(da2, db2, acc2);

            let da3 = _mm256_sub_pd(_mm256_loadu_pd(pa.add(i + 12)), vma);
            let db3 = _mm256_sub_pd(_mm256_loadu_pd(pb.add(i + 12)), vmb);
            acc3 = _mm256_fmadd_pd(da3, db3, acc3);

            i += 16;
        }
        while i + 4 <= n {
            let da0 = _mm256_sub_pd(_mm256_loadu_pd(pa.add(i)), vma);
            let db0 = _mm256_sub_pd(_mm256_loadu_pd(pb.add(i)), vmb);
            acc0 = _mm256_fmadd_pd(da0, db0, acc0);
            i += 4;
        }
        let acc = _mm256_add_pd(_mm256_add_pd(acc0, acc1), _mm256_add_pd(acc2, acc3));
        let mut tmp = [0.0f64; 4];
        _mm256_storeu_pd(tmp.as_mut_ptr(), acc);
        let mut sum = (tmp[0] + tmp[1]) + (tmp[2] + tmp[3]);
        while i < n {
            sum += (*pa.add(i) - mean_a) * (*pb.add(i) - mean_b);
            i += 1;
        }
        sum
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    unsafe fn centered_dot_avx2(a: &[f64], b: &[f64], mean_a: f64, mean_b: f64) -> f64 {
        use std::arch::x86_64::{
            _mm256_add_pd, _mm256_loadu_pd, _mm256_mul_pd, _mm256_set1_pd, _mm256_setzero_pd,
            _mm256_storeu_pd, _mm256_sub_pd,
        };
        let n = a.len().min(b.len());
        let pa = a.as_ptr();
        let pb = b.as_ptr();
        let vma = _mm256_set1_pd(mean_a);
        let vmb = _mm256_set1_pd(mean_b);
        let mut acc0 = _mm256_setzero_pd();
        let mut acc1 = _mm256_setzero_pd();
        let mut acc2 = _mm256_setzero_pd();
        let mut acc3 = _mm256_setzero_pd();
        let mut i = 0usize;
        while i + 16 <= n {
            let da0 = _mm256_sub_pd(_mm256_loadu_pd(pa.add(i)), vma);
            let db0 = _mm256_sub_pd(_mm256_loadu_pd(pb.add(i)), vmb);
            acc0 = _mm256_add_pd(acc0, _mm256_mul_pd(da0, db0));

            let da1 = _mm256_sub_pd(_mm256_loadu_pd(pa.add(i + 4)), vma);
            let db1 = _mm256_sub_pd(_mm256_loadu_pd(pb.add(i + 4)), vmb);
            acc1 = _mm256_add_pd(acc1, _mm256_mul_pd(da1, db1));

            let da2 = _mm256_sub_pd(_mm256_loadu_pd(pa.add(i + 8)), vma);
            let db2 = _mm256_sub_pd(_mm256_loadu_pd(pb.add(i + 8)), vmb);
            acc2 = _mm256_add_pd(acc2, _mm256_mul_pd(da2, db2));

            let da3 = _mm256_sub_pd(_mm256_loadu_pd(pa.add(i + 12)), vma);
            let db3 = _mm256_sub_pd(_mm256_loadu_pd(pb.add(i + 12)), vmb);
            acc3 = _mm256_add_pd(acc3, _mm256_mul_pd(da3, db3));

            i += 16;
        }
        while i + 4 <= n {
            let da0 = _mm256_sub_pd(_mm256_loadu_pd(pa.add(i)), vma);
            let db0 = _mm256_sub_pd(_mm256_loadu_pd(pb.add(i)), vmb);
            acc0 = _mm256_add_pd(acc0, _mm256_mul_pd(da0, db0));
            i += 4;
        }
        let acc = _mm256_add_pd(_mm256_add_pd(acc0, acc1), _mm256_add_pd(acc2, acc3));
        let mut tmp = [0.0f64; 4];
        _mm256_storeu_pd(tmp.as_mut_ptr(), acc);
        let mut sum = (tmp[0] + tmp[1]) + (tmp[2] + tmp[3]);
        while i < n {
            sum += (*pa.add(i) - mean_a) * (*pb.add(i) - mean_b);
            i += 1;
        }
        sum
    }

    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "neon")]
    unsafe fn centered_dot_neon(a: &[f64], b: &[f64], mean_a: f64, mean_b: f64) -> f64 {
        use std::arch::aarch64::{
            vaddq_f64, vdupq_n_f64, vfmaq_f64, vgetq_lane_f64, vld1q_f64, vsubq_f64,
        };
        let n = a.len().min(b.len());
        let pa = a.as_ptr();
        let pb = b.as_ptr();
        let vma = vdupq_n_f64(mean_a);
        let vmb = vdupq_n_f64(mean_b);
        let mut acc0 = vdupq_n_f64(0.0);
        let mut acc1 = vdupq_n_f64(0.0);
        let mut acc2 = vdupq_n_f64(0.0);
        let mut acc3 = vdupq_n_f64(0.0);
        let mut i = 0usize;
        while i + 8 <= n {
            let da0 = vsubq_f64(vld1q_f64(pa.add(i)), vma);
            let db0 = vsubq_f64(vld1q_f64(pb.add(i)), vmb);
            acc0 = vfmaq_f64(acc0, da0, db0);

            let da1 = vsubq_f64(vld1q_f64(pa.add(i + 2)), vma);
            let db1 = vsubq_f64(vld1q_f64(pb.add(i + 2)), vmb);
            acc1 = vfmaq_f64(acc1, da1, db1);

            let da2 = vsubq_f64(vld1q_f64(pa.add(i + 4)), vma);
            let db2 = vsubq_f64(vld1q_f64(pb.add(i + 4)), vmb);
            acc2 = vfmaq_f64(acc2, da2, db2);

            let da3 = vsubq_f64(vld1q_f64(pa.add(i + 6)), vma);
            let db3 = vsubq_f64(vld1q_f64(pb.add(i + 6)), vmb);
            acc3 = vfmaq_f64(acc3, da3, db3);

            i += 8;
        }
        while i + 2 <= n {
            let da0 = vsubq_f64(vld1q_f64(pa.add(i)), vma);
            let db0 = vsubq_f64(vld1q_f64(pb.add(i)), vmb);
            acc0 = vfmaq_f64(acc0, da0, db0);
            i += 2;
        }
        let acc = vaddq_f64(vaddq_f64(acc0, acc1), vaddq_f64(acc2, acc3));
        let mut sum = vgetq_lane_f64(acc, 0) + vgetq_lane_f64(acc, 1);
        while i < n {
            sum += (*pa.add(i) - mean_a) * (*pb.add(i) - mean_b);
            i += 1;
        }
        sum
    }

    #[inline]
    pub fn centered_dot_hw(a: &[f64], b: &[f64], mean_a: f64, mean_b: f64) -> f64 {
        #[cfg(target_arch = "aarch64")]
        {
            // SAFETY: NEON is mandatory on AArch64.
            unsafe { centered_dot_neon(a, b, mean_a, mean_b) }
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            #[cfg(target_arch = "x86_64")]
            {
                if std::arch::is_x86_feature_detected!("avx2")
                    && std::arch::is_x86_feature_detected!("fma")
                {
                    // SAFETY: AVX2+FMA verified at runtime.
                    return unsafe { centered_dot_avx2_fma(a, b, mean_a, mean_b) };
                }
                if std::arch::is_x86_feature_detected!("avx2") {
                    // SAFETY: AVX2 verified at runtime.
                    return unsafe { centered_dot_avx2(a, b, mean_a, mean_b) };
                }
            }
            centered_dot_scalar(a, b, mean_a, mean_b)
        }
    }

    /// 4-way register-blocked centered dot products of one `a` slice against 4 `b` slices
    /// simultaneously, cutting memory traffic on `a` by 4x inside L2-resident 32k tiles.
    #[cfg(not(target_arch = "aarch64"))]
    #[inline]
    fn centered_dot4_scalar(
        a: &[f64],
        b: [&[f64]; 4],
        mean_a: f64,
        mean_b: [f64; 4],
    ) -> [f64; 4] {
        let n = a.len();
        let mut s = [0.0f64; 4];
        for i in 0..n {
            let da = a[i] - mean_a;
            s[0] += da * (b[0][i] - mean_b[0]);
            s[1] += da * (b[1][i] - mean_b[1]);
            s[2] += da * (b[2][i] - mean_b[2]);
            s[3] += da * (b[3][i] - mean_b[3]);
        }
        s
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2,fma")]
    unsafe fn centered_dot4_avx2_fma(
        a: &[f64],
        b: [&[f64]; 4],
        mean_a: f64,
        mean_b: [f64; 4],
    ) -> [f64; 4] {
        use std::arch::x86_64::{
            _mm256_fmadd_pd, _mm256_loadu_pd, _mm256_set1_pd, _mm256_setzero_pd, _mm256_storeu_pd,
            _mm256_sub_pd,
        };
        let n = a.len();
        let pa = a.as_ptr();
        let pb0 = b[0].as_ptr();
        let pb1 = b[1].as_ptr();
        let pb2 = b[2].as_ptr();
        let pb3 = b[3].as_ptr();
        let vma = _mm256_set1_pd(mean_a);
        let vmb0 = _mm256_set1_pd(mean_b[0]);
        let vmb1 = _mm256_set1_pd(mean_b[1]);
        let vmb2 = _mm256_set1_pd(mean_b[2]);
        let vmb3 = _mm256_set1_pd(mean_b[3]);
        let mut acc0 = _mm256_setzero_pd();
        let mut acc1 = _mm256_setzero_pd();
        let mut acc2 = _mm256_setzero_pd();
        let mut acc3 = _mm256_setzero_pd();
        let mut i = 0usize;
        while i + 4 <= n {
            let da = _mm256_sub_pd(_mm256_loadu_pd(pa.add(i)), vma);
            acc0 = _mm256_fmadd_pd(da, _mm256_sub_pd(_mm256_loadu_pd(pb0.add(i)), vmb0), acc0);
            acc1 = _mm256_fmadd_pd(da, _mm256_sub_pd(_mm256_loadu_pd(pb1.add(i)), vmb1), acc1);
            acc2 = _mm256_fmadd_pd(da, _mm256_sub_pd(_mm256_loadu_pd(pb2.add(i)), vmb2), acc2);
            acc3 = _mm256_fmadd_pd(da, _mm256_sub_pd(_mm256_loadu_pd(pb3.add(i)), vmb3), acc3);
            i += 4;
        }
        let mut t0 = [0.0f64; 4];
        let mut t1 = [0.0f64; 4];
        let mut t2 = [0.0f64; 4];
        let mut t3 = [0.0f64; 4];
        _mm256_storeu_pd(t0.as_mut_ptr(), acc0);
        _mm256_storeu_pd(t1.as_mut_ptr(), acc1);
        _mm256_storeu_pd(t2.as_mut_ptr(), acc2);
        _mm256_storeu_pd(t3.as_mut_ptr(), acc3);
        let mut out = [
            (t0[0] + t0[1]) + (t0[2] + t0[3]),
            (t1[0] + t1[1]) + (t1[2] + t1[3]),
            (t2[0] + t2[1]) + (t2[2] + t2[3]),
            (t3[0] + t3[1]) + (t3[2] + t3[3]),
        ];
        while i < n {
            let da = *pa.add(i) - mean_a;
            out[0] += da * (*pb0.add(i) - mean_b[0]);
            out[1] += da * (*pb1.add(i) - mean_b[1]);
            out[2] += da * (*pb2.add(i) - mean_b[2]);
            out[3] += da * (*pb3.add(i) - mean_b[3]);
            i += 1;
        }
        out
    }

    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "neon")]
    unsafe fn centered_dot4_neon(
        a: &[f64],
        b: [&[f64]; 4],
        mean_a: f64,
        mean_b: [f64; 4],
    ) -> [f64; 4] {
        use std::arch::aarch64::{
            vaddq_f64, vdupq_n_f64, vfmaq_f64, vgetq_lane_f64, vld1q_f64, vsubq_f64,
        };
        let n = a.len();
        let pa = a.as_ptr();
        let pb0 = b[0].as_ptr();
        let pb1 = b[1].as_ptr();
        let pb2 = b[2].as_ptr();
        let pb3 = b[3].as_ptr();
        let vma = vdupq_n_f64(mean_a);
        let vmb0 = vdupq_n_f64(mean_b[0]);
        let vmb1 = vdupq_n_f64(mean_b[1]);
        let vmb2 = vdupq_n_f64(mean_b[2]);
        let vmb3 = vdupq_n_f64(mean_b[3]);
        let mut a0_0 = vdupq_n_f64(0.0);
        let mut a0_1 = vdupq_n_f64(0.0);
        let mut a1_0 = vdupq_n_f64(0.0);
        let mut a1_1 = vdupq_n_f64(0.0);
        let mut a2_0 = vdupq_n_f64(0.0);
        let mut a2_1 = vdupq_n_f64(0.0);
        let mut a3_0 = vdupq_n_f64(0.0);
        let mut a3_1 = vdupq_n_f64(0.0);
        let mut i = 0usize;
        while i + 4 <= n {
            let da0 = vsubq_f64(vld1q_f64(pa.add(i)), vma);
            let da1 = vsubq_f64(vld1q_f64(pa.add(i + 2)), vma);

            a0_0 = vfmaq_f64(a0_0, da0, vsubq_f64(vld1q_f64(pb0.add(i)), vmb0));
            a0_1 = vfmaq_f64(a0_1, da1, vsubq_f64(vld1q_f64(pb0.add(i + 2)), vmb0));

            a1_0 = vfmaq_f64(a1_0, da0, vsubq_f64(vld1q_f64(pb1.add(i)), vmb1));
            a1_1 = vfmaq_f64(a1_1, da1, vsubq_f64(vld1q_f64(pb1.add(i + 2)), vmb1));

            a2_0 = vfmaq_f64(a2_0, da0, vsubq_f64(vld1q_f64(pb2.add(i)), vmb2));
            a2_1 = vfmaq_f64(a2_1, da1, vsubq_f64(vld1q_f64(pb2.add(i + 2)), vmb2));

            a3_0 = vfmaq_f64(a3_0, da0, vsubq_f64(vld1q_f64(pb3.add(i)), vmb3));
            a3_1 = vfmaq_f64(a3_1, da1, vsubq_f64(vld1q_f64(pb3.add(i + 2)), vmb3));

            i += 4;
        }
        let s0 = vaddq_f64(a0_0, a0_1);
        let s1 = vaddq_f64(a1_0, a1_1);
        let s2 = vaddq_f64(a2_0, a2_1);
        let s3 = vaddq_f64(a3_0, a3_1);
        let mut out = [
            vgetq_lane_f64(s0, 0) + vgetq_lane_f64(s0, 1),
            vgetq_lane_f64(s1, 0) + vgetq_lane_f64(s1, 1),
            vgetq_lane_f64(s2, 0) + vgetq_lane_f64(s2, 1),
            vgetq_lane_f64(s3, 0) + vgetq_lane_f64(s3, 1),
        ];
        while i < n {
            let da = *pa.add(i) - mean_a;
            out[0] += da * (*pb0.add(i) - mean_b[0]);
            out[1] += da * (*pb1.add(i) - mean_b[1]);
            out[2] += da * (*pb2.add(i) - mean_b[2]);
            out[3] += da * (*pb3.add(i) - mean_b[3]);
            i += 1;
        }
        out
    }

    #[inline]
    pub fn centered_dot4_hw(
        a: &[f64],
        b: [&[f64]; 4],
        mean_a: f64,
        mean_b: [f64; 4],
    ) -> [f64; 4] {
        debug_assert!(b.iter().all(|s| s.len() >= a.len()));
        #[cfg(target_arch = "aarch64")]
        {
            // SAFETY: NEON is mandatory on AArch64 and lengths match.
            unsafe { centered_dot4_neon(a, b, mean_a, mean_b) }
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            #[cfg(target_arch = "x86_64")]
            if std::arch::is_x86_feature_detected!("avx2")
                && std::arch::is_x86_feature_detected!("fma")
            {
                // SAFETY: AVX2+FMA verified at runtime and lengths match.
                return unsafe { centered_dot4_avx2_fma(a, b, mean_a, mean_b) };
            }
            centered_dot4_scalar(a, b, mean_a, mean_b)
        }
    }
}

// ═════════════════════════════════════════════════════════════════════════════════════════════════
// MODULE 1: O(N) Monotonic-Deque & Compensated-Sum Sliding Window Engine
// ═════════════════════════════════════════════════════════════════════════════════════════════════

/// Rolling sum, mean, population standard deviation, and non-NaN count per row.
#[derive(Debug, Clone)]
pub struct RollingStatsResult {
    pub window: usize,
    pub count: Vec<u32>,
    pub sum: Vec<f64>,
    pub avg: Vec<f64>,
    pub stddev: Vec<f64>,
}

impl RollingStatsResult {
    pub fn len(&self) -> usize {
        self.count.len()
    }

    pub fn is_empty(&self) -> bool {
        self.count.is_empty()
    }

    pub fn to_json(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("window".into(), JsonValue::Int(self.window as i64));
        obj.insert("len".into(), JsonValue::Int(self.len() as i64));
        obj.insert(
            "count".into(),
            JsonValue::Array(self.count.iter().map(|&c| JsonValue::Int(c as i64)).collect()),
        );
        obj.insert(
            "sum".into(),
            JsonValue::Array(self.sum.iter().map(|&v| f64_to_json(v)).collect()),
        );
        obj.insert(
            "avg".into(),
            JsonValue::Array(self.avg.iter().map(|&v| f64_to_json(v)).collect()),
        );
        obj.insert(
            "stddev".into(),
            JsonValue::Array(self.stddev.iter().map(|&v| f64_to_json(v)).collect()),
        );
        JsonValue::Object(obj)
    }
}

/// Rolling minimum and maximum per row computed via Lemire's monotonic deque.
#[derive(Debug, Clone)]
pub struct RollingMinMaxResult {
    pub window: usize,
    pub min: Vec<f64>,
    pub max: Vec<f64>,
}

impl RollingMinMaxResult {
    pub fn len(&self) -> usize {
        self.min.len()
    }

    pub fn is_empty(&self) -> bool {
        self.min.is_empty()
    }

    pub fn to_json(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("window".into(), JsonValue::Int(self.window as i64));
        obj.insert("len".into(), JsonValue::Int(self.len() as i64));
        obj.insert(
            "min".into(),
            JsonValue::Array(self.min.iter().map(|&v| f64_to_json(v)).collect()),
        );
        obj.insert(
            "max".into(),
            JsonValue::Array(self.max.iter().map(|&v| f64_to_json(v)).collect()),
        );
        JsonValue::Object(obj)
    }
}

/// Combined rolling window result (`count`, `sum`, `avg`, `stddev`, `min`, `max`).
#[derive(Debug, Clone)]
pub struct RollingWindowResult {
    pub window: usize,
    pub count: Vec<u32>,
    pub sum: Vec<f64>,
    pub avg: Vec<f64>,
    pub stddev: Vec<f64>,
    pub min: Vec<f64>,
    pub max: Vec<f64>,
}

impl RollingWindowResult {
    pub fn len(&self) -> usize {
        self.count.len()
    }

    pub fn is_empty(&self) -> bool {
        self.count.is_empty()
    }

    pub fn to_json(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("window".into(), JsonValue::Int(self.window as i64));
        obj.insert("len".into(), JsonValue::Int(self.len() as i64));
        obj.insert(
            "count".into(),
            JsonValue::Array(self.count.iter().map(|&c| JsonValue::Int(c as i64)).collect()),
        );
        obj.insert(
            "sum".into(),
            JsonValue::Array(self.sum.iter().map(|&v| f64_to_json(v)).collect()),
        );
        obj.insert(
            "avg".into(),
            JsonValue::Array(self.avg.iter().map(|&v| f64_to_json(v)).collect()),
        );
        obj.insert(
            "stddev".into(),
            JsonValue::Array(self.stddev.iter().map(|&v| f64_to_json(v)).collect()),
        );
        obj.insert(
            "min".into(),
            JsonValue::Array(self.min.iter().map(|&v| f64_to_json(v)).collect()),
        );
        obj.insert(
            "max".into(),
            JsonValue::Array(self.max.iter().map(|&v| f64_to_json(v)).collect()),
        );
        JsonValue::Object(obj)
    }
}

/// Exponentially Weighted Moving Average (`EWMA`) output.
#[derive(Debug, Clone)]
pub struct EwmaResult {
    pub alpha: f64,
    pub values: Vec<f64>,
}

impl EwmaResult {
    pub fn len(&self) -> usize {
        self.values.len()
    }

    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    pub fn to_json(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("alpha".into(), f64_to_json(self.alpha));
        obj.insert("len".into(), JsonValue::Int(self.values.len() as i64));
        obj.insert(
            "values".into(),
            JsonValue::Array(self.values.iter().map(|&v| f64_to_json(v)).collect()),
        );
        JsonValue::Object(obj)
    }
}

/// Partitioned SQL window ranking and navigation outputs aligned to input row indices.
#[derive(Debug, Clone)]
pub struct PartitionedWindowRankResult {
    pub row_number: Vec<u32>,
    pub rank: Vec<u32>,
    pub dense_rank: Vec<u32>,
    pub lag: Vec<f64>,
    pub lead: Vec<f64>,
}

impl PartitionedWindowRankResult {
    pub fn len(&self) -> usize {
        self.row_number.len()
    }

    pub fn is_empty(&self) -> bool {
        self.row_number.is_empty()
    }

    pub fn to_json(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("len".into(), JsonValue::Int(self.len() as i64));
        obj.insert(
            "row_number".into(),
            JsonValue::Array(
                self.row_number
                    .iter()
                    .map(|&v| JsonValue::Int(v as i64))
                    .collect(),
            ),
        );
        obj.insert(
            "rank".into(),
            JsonValue::Array(self.rank.iter().map(|&v| JsonValue::Int(v as i64)).collect()),
        );
        obj.insert(
            "dense_rank".into(),
            JsonValue::Array(
                self.dense_rank
                    .iter()
                    .map(|&v| JsonValue::Int(v as i64))
                    .collect(),
            ),
        );
        obj.insert(
            "lag".into(),
            JsonValue::Array(self.lag.iter().map(|&v| f64_to_json(v)).collect()),
        );
        obj.insert(
            "lead".into(),
            JsonValue::Array(self.lead.iter().map(|&v| f64_to_json(v)).collect()),
        );
        JsonValue::Object(obj)
    }
}

/// Numerically stable online rolling window state (origin-shifted Neumaier sum + compensated
/// sliding Welford variance, immune to catastrophic cancellation on large offsets like `1e9 + x`).
#[derive(Debug, Clone, Default)]
struct RollingStatsState {
    finite_count: u32,
    pos_inf_count: u32,
    neg_inf_count: u32,
    base: f64,
    sum: f64,
    comp: f64,
    d_sum: f64,
    d_comp: f64,
    mean_d: f64,
    m2: f64,
    m2_comp: f64,
}

impl RollingStatsState {
    /// Exact two-pass compensated resync over `slice` (eliminates all accumulated drift and
    /// recenters `base` to the exact window mean).
    fn resync(&mut self, slice: &[f64]) {
        self.finite_count = 0;
        self.pos_inf_count = 0;
        self.neg_inf_count = 0;
        self.base = 0.0;
        self.sum = 0.0;
        self.comp = 0.0;
        self.d_sum = 0.0;
        self.d_comp = 0.0;
        self.mean_d = 0.0;
        self.m2 = 0.0;
        self.m2_comp = 0.0;

        for &v in slice {
            if v.is_finite() {
                self.finite_count += 1;
                neumaier_add(&mut self.sum, &mut self.comp, v);
            } else if v.is_infinite() {
                if v.is_sign_positive() {
                    self.pos_inf_count += 1;
                } else {
                    self.neg_inf_count += 1;
                }
            }
        }
        if self.finite_count > 0 {
            let base = (self.sum + self.comp) / (self.finite_count as f64);
            self.base = base;
            for &v in slice {
                if v.is_finite() {
                    let d = v - base;
                    neumaier_add(&mut self.d_sum, &mut self.d_comp, d);
                }
            }
            let mean_d = (self.d_sum + self.d_comp) / (self.finite_count as f64);
            self.mean_d = mean_d;
            for &v in slice {
                if v.is_finite() {
                    let diff = (v - base) - mean_d;
                    neumaier_add(&mut self.m2, &mut self.m2_comp, diff * diff);
                }
            }
            if self.m2 + self.m2_comp < 0.0 {
                self.m2 = 0.0;
                self.m2_comp = 0.0;
            }
        }
    }

    #[inline]
    fn push_only(&mut self, x: f64) {
        if x.is_finite() {
            if self.finite_count == 0 {
                self.base = x;
                self.sum = x;
                self.comp = 0.0;
                self.d_sum = 0.0;
                self.d_comp = 0.0;
                self.mean_d = 0.0;
                self.m2 = 0.0;
                self.m2_comp = 0.0;
                self.finite_count = 1;
                return;
            }
            neumaier_add(&mut self.sum, &mut self.comp, x);
            let d = x - self.base;
            neumaier_add(&mut self.d_sum, &mut self.d_comp, d);
            self.finite_count += 1;
            let k = self.finite_count as f64;
            let old_mean_d = self.mean_d;
            let new_mean_d = (self.d_sum + self.d_comp) / k;
            self.mean_d = new_mean_d;
            neumaier_add(
                &mut self.m2,
                &mut self.m2_comp,
                (d - old_mean_d) * (d - new_mean_d),
            );
            if self.m2 + self.m2_comp < 0.0 {
                self.m2 = 0.0;
                self.m2_comp = 0.0;
            }
        } else if x.is_infinite() {
            if x.is_sign_positive() {
                self.pos_inf_count += 1;
            } else {
                self.neg_inf_count += 1;
            }
        }
    }

    /// Returns `true` if a drastic magnitude collapse suggests an exact resync is advisable.
    #[inline]
    fn pop_only(&mut self, old: f64) -> bool {
        if old.is_finite() {
            let prev_m2 = self.m2 + self.m2_comp;
            let prev_mean_d = self.mean_d;
            neumaier_add(&mut self.sum, &mut self.comp, -old);
            let d_old = old - self.base;
            neumaier_add(&mut self.d_sum, &mut self.d_comp, -d_old);
            self.finite_count = self.finite_count.saturating_sub(1);
            if self.finite_count == 0 {
                self.base = 0.0;
                self.sum = 0.0;
                self.comp = 0.0;
                self.d_sum = 0.0;
                self.d_comp = 0.0;
                self.mean_d = 0.0;
                self.m2 = 0.0;
                self.m2_comp = 0.0;
                return false;
            }
            let k = self.finite_count as f64;
            let new_mean_d = (self.d_sum + self.d_comp) / k;
            self.mean_d = new_mean_d;
            if self.finite_count == 1 {
                self.m2 = 0.0;
                self.m2_comp = 0.0;
                return old.abs() > 1e6 * (self.sum + self.comp).abs().max(1.0);
            }
            let step = (d_old - prev_mean_d) * (d_old - new_mean_d);
            neumaier_add(&mut self.m2, &mut self.m2_comp, -step);
            let cur_m2 = self.m2 + self.m2_comp;
            let total_sum = self.sum + self.comp;
            let collapse = !cur_m2.is_finite()
                || !total_sum.is_finite()
                || cur_m2 < 0.0
                || (prev_m2 > 0.0 && cur_m2 < 1e-6 * prev_m2)
                || old.abs() > 1e6 * total_sum.abs().max(1.0);
            if cur_m2 < 0.0 {
                self.m2 = 0.0;
                self.m2_comp = 0.0;
            }
            collapse
        } else if old.is_infinite() {
            if old.is_sign_positive() {
                self.pos_inf_count = self.pos_inf_count.saturating_sub(1);
            } else {
                self.neg_inf_count = self.neg_inf_count.saturating_sub(1);
            }
            false
        } else {
            false
        }
    }

    /// Steady-state simultaneous add `x_new` and remove `x_old`.
    /// Returns `true` if an extreme outlier exit caused significant cancellation in `sum` or `m2`.
    #[inline]
    fn replace(&mut self, x_old: f64, x_new: f64) -> bool {
        if x_old.is_finite() && x_new.is_finite() {
            if self.finite_count <= 1 {
                self.base = x_new;
                self.sum = x_new;
                self.comp = 0.0;
                self.d_sum = 0.0;
                self.d_comp = 0.0;
                self.mean_d = 0.0;
                self.m2 = 0.0;
                self.m2_comp = 0.0;
                return false;
            }
            let prev_m2 = self.m2 + self.m2_comp;
            let old_mean_d = self.mean_d;
            let d_new = x_new - self.base;
            let d_old = x_old - self.base;
            neumaier_add(&mut self.sum, &mut self.comp, x_new);
            neumaier_add(&mut self.sum, &mut self.comp, -x_old);
            neumaier_add(&mut self.d_sum, &mut self.d_comp, d_new);
            neumaier_add(&mut self.d_sum, &mut self.d_comp, -d_old);
            let k = self.finite_count as f64;
            let total_sum = self.sum + self.comp;
            let new_mean_d = (self.d_sum + self.d_comp) / k;
            self.mean_d = new_mean_d;
            let delta = (d_new - d_old) * ((d_new - new_mean_d) + (d_old - old_mean_d));
            neumaier_add(&mut self.m2, &mut self.m2_comp, delta);
            let cur_m2 = self.m2 + self.m2_comp;
            let collapse = !cur_m2.is_finite()
                || !total_sum.is_finite()
                || cur_m2 < 0.0
                || (prev_m2 > 0.0 && delta < 0.0 && cur_m2 < 1e-6 * prev_m2)
                || x_old.abs() > 1e6 * total_sum.abs().max(1.0);
            if cur_m2 < 0.0 {
                self.m2 = 0.0;
                self.m2_comp = 0.0;
            }
            collapse
        } else {
            let c1 = self.pop_only(x_old);
            self.push_only(x_new);
            c1
        }
    }

    #[inline]
    fn emit(&self) -> (u32, f64, f64, f64) {
        if self.pos_inf_count > 0 && self.neg_inf_count > 0 {
            let cnt = self.finite_count + self.pos_inf_count + self.neg_inf_count;
            (cnt, f64::NAN, f64::NAN, f64::NAN)
        } else if self.pos_inf_count > 0 {
            let cnt = self.finite_count + self.pos_inf_count;
            (cnt, f64::INFINITY, f64::INFINITY, f64::NAN)
        } else if self.neg_inf_count > 0 {
            let cnt = self.finite_count + self.neg_inf_count;
            (cnt, f64::NEG_INFINITY, f64::NEG_INFINITY, f64::NAN)
        } else if self.finite_count == 0 {
            (0, 0.0, f64::NAN, f64::NAN)
        } else {
            let sum = self.sum + self.comp;
            let avg = self.base + self.mean_d;
            let std = if self.finite_count <= 1 {
                0.0
            } else {
                ((self.m2 + self.m2_comp) / (self.finite_count as f64))
                    .max(0.0)
                    .sqrt()
            };
            (self.finite_count, sum, avg, std)
        }
    }
}

/// Process a contiguous output range `start..end` of `rolling_sum_avg_std_f64`.
fn rolling_stats_chunk(
    values: &[f64],
    window: usize,
    start: usize,
    out_count: &mut [u32],
    out_sum: &mut [f64],
    out_avg: &mut [f64],
    out_std: &mut [f64],
) {
    let len = out_count.len();
    if len == 0 {
        return;
    }
    let mut state = RollingStatsState::default();
    let resync_interval = PERIODIC_RESYNC_MIN_INTERVAL.max(window);
    let mut steps_since_resync = 0usize;
    // Cooldown ensures even pathological alternating spikes cannot break strict O(N).
    let outlier_cooldown = (window / 4).max(1);
    let mut steps_since_outlier_resync = outlier_cooldown;

    if start > 0 {
        let warm_start = start.saturating_sub(window);
        state.resync(&values[warm_start..start]);
    }

    for offset in 0..len {
        let i = start + offset;
        let x_new = values[i];
        let mut need_resync = false;

        if i >= window {
            let x_old = values[i - window];
            let collapsed = state.replace(x_old, x_new);
            let corrupted = !state.m2.is_finite()
                || !state.m2_comp.is_finite()
                || !state.sum.is_finite()
                || !state.comp.is_finite();
            if corrupted || (collapsed && steps_since_outlier_resync >= outlier_cooldown) {
                need_resync = true;
                steps_since_outlier_resync = 0;
            }
        } else {
            state.push_only(x_new);
        }

        steps_since_resync += 1;
        steps_since_outlier_resync += 1;
        if steps_since_resync >= resync_interval {
            need_resync = true;
        }
        if need_resync {
            let win_start = (i + 1).saturating_sub(window);
            state.resync(&values[win_start..=i]);
            steps_since_resync = 0;
        }

        let (cnt, s, a, sd) = state.emit();
        out_count[offset] = cnt;
        out_sum[offset] = s;
        out_avg[offset] = a;
        out_std[offset] = sd;
    }
}

/// Strict `O(N)` rolling sum, mean, and population standard deviation using Neumaier compensated
/// running sum + online sliding Welford variance with exact periodic resync every
/// `max(4096, window)` rows.
///
/// - `NaN` values are skipped (not counted).
/// - `±Inf` values are tracked separately so windows recover cleanly once `±Inf` exits.
/// - `window == 0` produces `count = 0`, `sum = 0.0`, `avg = NaN`, `stddev = NaN`.
pub fn rolling_sum_avg_std_f64(values: &[f64], window: usize) -> RollingStatsResult {
    let n = values.len();
    if n == 0 {
        return RollingStatsResult {
            window,
            count: Vec::new(),
            sum: Vec::new(),
            avg: Vec::new(),
            stddev: Vec::new(),
        };
    }
    if window == 0 {
        return RollingStatsResult {
            window,
            count: vec![0; n],
            sum: vec![0.0; n],
            avg: vec![f64::NAN; n],
            stddev: vec![f64::NAN; n],
        };
    }

    let mut count = vec![0u32; n];
    let mut sum = vec![0.0f64; n];
    let mut avg = vec![0.0f64; n];
    let mut stddev = vec![0.0f64; n];

    let min_chunk = (window.saturating_mul(4)).max(65_536);
    let threads = worker_threads(n, min_chunk);

    if threads <= 1 {
        rolling_stats_chunk(values, window, 0, &mut count, &mut sum, &mut avg, &mut stddev);
    } else {
        let chunk_size = n.div_ceil(threads);
        std::thread::scope(|s| {
            let mut c_rest = count.as_mut_slice();
            let mut s_rest = sum.as_mut_slice();
            let mut a_rest = avg.as_mut_slice();
            let mut d_rest = stddev.as_mut_slice();
            let mut start = 0usize;
            while start < n {
                let take = chunk_size.min(n - start);
                let (c_chunk, c_tail) = c_rest.split_at_mut(take);
                let (s_chunk, s_tail) = s_rest.split_at_mut(take);
                let (a_chunk, a_tail) = a_rest.split_at_mut(take);
                let (d_chunk, d_tail) = d_rest.split_at_mut(take);
                c_rest = c_tail;
                s_rest = s_tail;
                a_rest = a_tail;
                d_rest = d_tail;
                let chunk_start = start;
                s.spawn(move || {
                    rolling_stats_chunk(
                        values,
                        window,
                        chunk_start,
                        c_chunk,
                        s_chunk,
                        a_chunk,
                        d_chunk,
                    );
                });
                start += take;
            }
        });
    }

    RollingStatsResult {
        window,
        count,
        sum,
        avg,
        stddev,
    }
}

/// Process a contiguous range `start..start+out_min.len()` using Lemire's monotonic deques.
fn rolling_min_max_chunk(
    values: &[f64],
    window: usize,
    start: usize,
    out_min: &mut [f64],
    out_max: &mut [f64],
) {
    let len = out_min.len();
    if len == 0 {
        return;
    }
    let cap = window.min(values.len()).saturating_add(1);
    let mut min_dq: VecDeque<usize> = VecDeque::with_capacity(cap);
    let mut max_dq: VecDeque<usize> = VecDeque::with_capacity(cap);

    let warm_start = start.saturating_sub(window - 1);
    for (idx, &v) in values.iter().enumerate().take(start).skip(warm_start) {
        if v.is_nan() {
            continue;
        }
        while let Some(&back) = min_dq.back() {
            if values[back] >= v {
                min_dq.pop_back();
            } else {
                break;
            }
        }
        min_dq.push_back(idx);

        while let Some(&back) = max_dq.back() {
            if values[back] <= v {
                max_dq.pop_back();
            } else {
                break;
            }
        }
        max_dq.push_back(idx);
    }

    for offset in 0..len {
        let i = start + offset;
        if i >= window {
            let expire = i - window;
            while let Some(&front) = min_dq.front() {
                if front <= expire {
                    min_dq.pop_front();
                } else {
                    break;
                }
            }
            while let Some(&front) = max_dq.front() {
                if front <= expire {
                    max_dq.pop_front();
                } else {
                    break;
                }
            }
        }

        let v = values[i];
        if !v.is_nan() {
            while let Some(&back) = min_dq.back() {
                if values[back] >= v {
                    min_dq.pop_back();
                } else {
                    break;
                }
            }
            min_dq.push_back(i);

            while let Some(&back) = max_dq.back() {
                if values[back] <= v {
                    max_dq.pop_back();
                } else {
                    break;
                }
            }
            max_dq.push_back(i);
        }

        out_min[offset] = min_dq.front().map_or(f64::NAN, |&idx| values[idx]);
        out_max[offset] = max_dq.front().map_or(f64::NAN, |&idx| values[idx]);
    }
}

/// Strict `O(N)` rolling min and max via Lemire's Monotonic Deque (`VecDeque<usize>` pre-allocated
/// to `min(window, n) + 1`), skipping `NaN` values soundly and parallelized across chunks.
pub fn rolling_min_max_f64(values: &[f64], window: usize) -> RollingMinMaxResult {
    let n = values.len();
    if n == 0 {
        return RollingMinMaxResult {
            window,
            min: Vec::new(),
            max: Vec::new(),
        };
    }
    if window == 0 {
        return RollingMinMaxResult {
            window,
            min: vec![f64::NAN; n],
            max: vec![f64::NAN; n],
        };
    }

    let mut min = vec![0.0f64; n];
    let mut max = vec![0.0f64; n];

    let min_chunk = (window.saturating_mul(4)).max(65_536);
    let threads = worker_threads(n, min_chunk);

    if threads <= 1 {
        rolling_min_max_chunk(values, window, 0, &mut min, &mut max);
    } else {
        let chunk_size = n.div_ceil(threads);
        std::thread::scope(|s| {
            let mut mn_rest = min.as_mut_slice();
            let mut mx_rest = max.as_mut_slice();
            let mut start = 0usize;
            while start < n {
                let take = chunk_size.min(n - start);
                let (mn_chunk, mn_tail) = mn_rest.split_at_mut(take);
                let (mx_chunk, mx_tail) = mx_rest.split_at_mut(take);
                mn_rest = mn_tail;
                mx_rest = mx_tail;
                let chunk_start = start;
                s.spawn(move || {
                    rolling_min_max_chunk(values, window, chunk_start, mn_chunk, mx_chunk);
                });
                start += take;
            }
        });
    }

    RollingMinMaxResult { window, min, max }
}

/// Unified `O(N)` sliding window engine computing `count`, `sum`, `avg`, `stddev`, `min`, and
/// `max` concurrently across `values`.
pub fn rolling_window_f64(values: &[f64], window: usize) -> RollingWindowResult {
    let (stats, mm) = std::thread::scope(|s| {
        let h_mm = s.spawn(|| rolling_min_max_f64(values, window));
        let stats = rolling_sum_avg_std_f64(values, window);
        let mm = h_mm.join().expect("rolling_min_max worker panicked");
        (stats, mm)
    });
    RollingWindowResult {
        window,
        count: stats.count,
        sum: stats.sum,
        avg: stats.avg,
        stddev: stats.stddev,
        min: mm.min,
        max: mm.max,
    }
}

/// Partitioned `O(N)` sliding windows (`OVER (PARTITION BY key)` preserving input order within
/// each partition) using radix partitioning and `std::thread::scope` with zero `BTreeMap` usage.
pub fn partitioned_rolling_windows(
    keys: &[u64],
    values: &[f64],
    window: usize,
) -> RollingWindowResult {
    let n = keys.len().min(values.len());
    if n == 0 {
        return RollingWindowResult {
            window,
            count: Vec::new(),
            sum: Vec::new(),
            avg: Vec::new(),
            stddev: Vec::new(),
            min: Vec::new(),
            max: Vec::new(),
        };
    }
    if window == 0 {
        return RollingWindowResult {
            window,
            count: vec![0; n],
            sum: vec![0.0; n],
            avg: vec![f64::NAN; n],
            stddev: vec![f64::NAN; n],
            min: vec![f64::NAN; n],
            max: vec![f64::NAN; n],
        };
    }

    assert!(
        n <= u32::MAX as usize,
        "partitioned_rolling_windows supports up to u32::MAX rows"
    );

    #[derive(Clone, Copy)]
    struct KeyIdxVal {
        key: u64,
        orig_idx: u32,
        val: f64,
    }

    let partitions = RADIX_PARTITIONS;
    let shift = 64 - partitions.trailing_zeros();
    let threads = worker_threads(n, 65_536);

    // Phase 1: Parallel radix scatter into per-thread shard buckets (merged in parallel in Phase 2).
    let thread_buckets: Vec<Vec<Vec<KeyIdxVal>>> = if threads <= 1 {
        let mut shards: Vec<Vec<KeyIdxVal>> = (0..partitions)
            .map(|_| Vec::with_capacity(n / partitions + 64))
            .collect();
        for i in 0..n {
            let k = keys[i];
            let p = (fx_hash_u64(k) >> shift) as usize;
            shards[p].push(KeyIdxVal {
                key: k,
                orig_idx: i as u32,
                val: values[i],
            });
        }
        vec![shards]
    } else {
        let chunk_size = n.div_ceil(threads);
        std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(threads);
            for t in 0..threads {
                let start = t * chunk_size;
                let end = (start + chunk_size).min(n);
                handles.push(s.spawn(move || {
                    let mut local: Vec<Vec<KeyIdxVal>> = (0..partitions)
                        .map(|_| Vec::with_capacity((end - start) / partitions + 32))
                        .collect();
                    for i in start..end {
                        let k = keys[i];
                        let p = (fx_hash_u64(k) >> shift) as usize;
                        local[p].push(KeyIdxVal {
                            key: k,
                            orig_idx: i as u32,
                            val: values[i],
                        });
                    }
                    local
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("partition scatter worker panicked"))
                .collect()
        })
    };

    let mut out_count = vec![0u32; n];
    let mut out_sum = vec![0.0f64; n];
    let mut out_avg = vec![0.0f64; n];
    let mut out_std = vec![0.0f64; n];
    let mut out_min = vec![0.0f64; n];
    let mut out_max = vec![0.0f64; n];

    let p_count = DisjointMutPtr(out_count.as_mut_ptr());
    let p_sum = DisjointMutPtr(out_sum.as_mut_ptr());
    let p_avg = DisjointMutPtr(out_avg.as_mut_ptr());
    let p_std = DisjointMutPtr(out_std.as_mut_ptr());
    let p_min = DisjointMutPtr(out_min.as_mut_ptr());
    let p_max = DisjointMutPtr(out_max.as_mut_ptr());

    // Phase 2: Parallel per-shard gather + sort by `(key, orig_idx)` + per-key O(N_k) rolling windows.
    let tb_ref = &thread_buckets;
    std::thread::scope(|s| {
        for p in 0..partitions {
            s.spawn(move || {
                let total: usize = tb_ref.iter().map(|tb| tb[p].len()).sum();
                if total == 0 {
                    return;
                }
                let mut shard = Vec::with_capacity(total);
                for tb in tb_ref {
                    shard.extend_from_slice(&tb[p]);
                }
                shard.sort_unstable_by_key(|r| (r.key, r.orig_idx));
                let mut run_vals: Vec<f64> = Vec::new();
                let mut r_cnt: Vec<u32> = Vec::new();
                let mut r_sum: Vec<f64> = Vec::new();
                let mut r_avg: Vec<f64> = Vec::new();
                let mut r_std: Vec<f64> = Vec::new();
                let mut r_min: Vec<f64> = Vec::new();
                let mut r_max: Vec<f64> = Vec::new();

                let mut i = 0usize;
                while i < shard.len() {
                    let k = shard[i].key;
                    let mut j = i + 1;
                    while j < shard.len() && shard[j].key == k {
                        j += 1;
                    }
                    let run_len = j - i;
                    run_vals.clear();
                    run_vals.extend(shard[i..j].iter().map(|r| r.val));
                    r_cnt.resize(run_len, 0);
                    r_sum.resize(run_len, 0.0);
                    r_avg.resize(run_len, 0.0);
                    r_std.resize(run_len, 0.0);
                    r_min.resize(run_len, 0.0);
                    r_max.resize(run_len, 0.0);

                    rolling_stats_chunk(
                        &run_vals,
                        window,
                        0,
                        &mut r_cnt,
                        &mut r_sum,
                        &mut r_avg,
                        &mut r_std,
                    );
                    rolling_min_max_chunk(&run_vals, window, 0, &mut r_min, &mut r_max);

                    for offset in 0..run_len {
                        let dst = shard[i + offset].orig_idx as usize;
                        // SAFETY: Every `orig_idx` in `0..n` belongs to exactly one shard.
                        unsafe {
                            p_count.write_at(dst, r_cnt[offset]);
                            p_sum.write_at(dst, r_sum[offset]);
                            p_avg.write_at(dst, r_avg[offset]);
                            p_std.write_at(dst, r_std[offset]);
                            p_min.write_at(dst, r_min[offset]);
                            p_max.write_at(dst, r_max[offset]);
                        }
                    }
                    i = j;
                }
            });
        }
    });

    RollingWindowResult {
        window,
        count: out_count,
        sum: out_sum,
        avg: out_avg,
        stddev: out_std,
        min: out_min,
        max: out_max,
    }
}

/// Exponentially Weighted Moving Average (`EWMA`):
/// `s_0 = x_0`, `s_t = alpha * x_t + (1 - alpha) * s_{t-1}`.
///
/// - If `alpha` is non-finite or outside `[0.0, 1.0]`, returns all `NaN`.
/// - Leading `NaN`s emit `NaN`; interior `NaN`s carry forward the previous EWMA state.
/// - `±Inf` values emit `±Inf` at that index without poisoning subsequent finite EWMA state.
pub fn ewma_f64(values: &[f64], alpha: f64) -> EwmaResult {
    let n = values.len();
    if n == 0 {
        return EwmaResult {
            alpha,
            values: Vec::new(),
        };
    }
    if !alpha.is_finite() || !(0.0..=1.0).contains(&alpha) {
        return EwmaResult {
            alpha,
            values: vec![f64::NAN; n],
        };
    }

    let one_minus_alpha = 1.0 - alpha;
    let mut out = Vec::with_capacity(n);
    let mut initialized = false;
    let mut state = f64::NAN;

    for &x in values {
        if x.is_finite() {
            if !initialized {
                state = x;
                initialized = true;
            } else {
                state = alpha.mul_add(x, one_minus_alpha * state);
            }
            out.push(state);
        } else if x.is_nan() {
            out.push(if initialized { state } else { f64::NAN });
        } else {
            // ±Inf emitted locally without corrupting finite EWMA state.
            out.push(x);
        }
    }

    EwmaResult { alpha, values: out }
}

/// Partitioned SQL window ranking (`ROW_NUMBER`, `RANK`, `DENSE_RANK`, `LAG`, `LEAD`) over
/// `(keys, order_vals)` using radix-partitioned parallel sort with zero `BTreeMap` allocation.
///
/// Within each partition key, rows are ordered ascending by `order_vals` (`-0.0 == +0.0`,
/// `NaN` sorted last and tying with each other; original row index breaks ties deterministically).
pub fn partitioned_window_rank(keys: &[u64], order_vals: &[f64]) -> PartitionedWindowRankResult {
    let n = keys.len().min(order_vals.len());
    if n == 0 {
        return PartitionedWindowRankResult {
            row_number: Vec::new(),
            rank: Vec::new(),
            dense_rank: Vec::new(),
            lag: Vec::new(),
            lead: Vec::new(),
        };
    }

    assert!(
        n <= u32::MAX as usize,
        "partitioned_window_rank supports up to u32::MAX rows"
    );

    #[derive(Clone, Copy)]
    struct RankEntry {
        key: u64,
        sort_val: u64,
        orig_idx: u32,
    }

    let partitions = RADIX_PARTITIONS;
    let shift = 64 - partitions.trailing_zeros();
    let threads = worker_threads(n, 65_536);

    let thread_buckets: Vec<Vec<Vec<RankEntry>>> = if threads <= 1 {
        let mut shards: Vec<Vec<RankEntry>> = (0..partitions)
            .map(|_| Vec::with_capacity(n / partitions + 64))
            .collect();
        for i in 0..n {
            let k = keys[i];
            let p = (fx_hash_u64(k) >> shift) as usize;
            shards[p].push(RankEntry {
                key: k,
                sort_val: f64_sort_key(order_vals[i]),
                orig_idx: i as u32,
            });
        }
        vec![shards]
    } else {
        let chunk_size = n.div_ceil(threads);
        std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(threads);
            for t in 0..threads {
                let start = t * chunk_size;
                let end = (start + chunk_size).min(n);
                handles.push(s.spawn(move || {
                    let mut local: Vec<Vec<RankEntry>> = (0..partitions)
                        .map(|_| Vec::with_capacity((end - start) / partitions + 32))
                        .collect();
                    for i in start..end {
                        let k = keys[i];
                        let p = (fx_hash_u64(k) >> shift) as usize;
                        local[p].push(RankEntry {
                            key: k,
                            sort_val: f64_sort_key(order_vals[i]),
                            orig_idx: i as u32,
                        });
                    }
                    local
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("rank scatter worker panicked"))
                .collect()
        })
    };

    let mut row_number = vec![0u32; n];
    let mut rank = vec![0u32; n];
    let mut dense_rank = vec![0u32; n];
    let mut lag = vec![f64::NAN; n];
    let mut lead = vec![f64::NAN; n];

    let p_rn = DisjointMutPtr(row_number.as_mut_ptr());
    let p_rk = DisjointMutPtr(rank.as_mut_ptr());
    let p_drk = DisjointMutPtr(dense_rank.as_mut_ptr());
    let p_lag = DisjointMutPtr(lag.as_mut_ptr());
    let p_lead = DisjointMutPtr(lead.as_mut_ptr());

    let tb_ref = &thread_buckets;
    std::thread::scope(|s| {
        for p in 0..partitions {
            s.spawn(move || {
                let total: usize = tb_ref.iter().map(|tb| tb[p].len()).sum();
                if total == 0 {
                    return;
                }
                let mut shard = Vec::with_capacity(total);
                for tb in tb_ref {
                    shard.extend_from_slice(&tb[p]);
                }
                shard.sort_unstable_by_key(|e| (e.key, e.sort_val, e.orig_idx));
                let mut i = 0usize;
                while i < shard.len() {
                    let k = shard[i].key;
                    let mut j = i + 1;
                    while j < shard.len() && shard[j].key == k {
                        j += 1;
                    }
                    let mut cur_rank = 1u32;
                    let mut cur_dense = 1u32;
                    for pos in i..j {
                        let offset = pos - i;
                        let rn = (offset + 1) as u32;
                        if offset > 0 && shard[pos].sort_val != shard[pos - 1].sort_val {
                            cur_rank = rn;
                            cur_dense += 1;
                        }
                        let lag_v = if offset == 0 {
                            f64::NAN
                        } else {
                            order_vals[shard[pos - 1].orig_idx as usize]
                        };
                        let lead_v = if pos + 1 == j {
                            f64::NAN
                        } else {
                            order_vals[shard[pos + 1].orig_idx as usize]
                        };
                        let dst = shard[pos].orig_idx as usize;
                        // SAFETY: Every `orig_idx` in `0..n` belongs to exactly one shard.
                        unsafe {
                            p_rn.write_at(dst, rn);
                            p_rk.write_at(dst, cur_rank);
                            p_drk.write_at(dst, cur_dense);
                            p_lag.write_at(dst, lag_v);
                            p_lead.write_at(dst, lead_v);
                        }
                    }
                    i = j;
                }
            });
        }
    });

    PartitionedWindowRankResult {
        row_number,
        rank,
        dense_rank,
        lag,
        lead,
    }
}

// ═════════════════════════════════════════════════════════════════════════════════════════════════
// MODULE 2: Bit-Sliced 64-Bucket Cohort Retention Matrix Engine
// ═════════════════════════════════════════════════════════════════════════════════════════════════

/// Open-addressed flat `FxHash` table mapping `entity_id: u64 -> activity_bitmask: u64`.
///
/// Uses `mask == 0` as the empty-slot sentinel so every 64-bit `entity_id` (including `0` and
/// `u64::MAX`) is supported without a separate occupancy array.
#[derive(Debug, Clone)]
struct FlatEntityMaskMap {
    slots: Vec<EntityMaskSlot>,
    len: usize,
    mask: usize,
}

#[derive(Debug, Clone, Copy, Default)]
struct EntityMaskSlot {
    key: u64,
    bitmask: u64,
}

impl FlatEntityMaskMap {
    fn with_capacity(expected_entities: usize) -> Self {
        let cap = (expected_entities.saturating_mul(2).max(16)).next_power_of_two();
        Self {
            slots: vec![EntityMaskSlot::default(); cap],
            len: 0,
            mask: cap - 1,
        }
    }

    #[inline]
    fn insert_or(&mut self, key: u64, bits: u64) {
        debug_assert!(bits != 0);
        if (self.len + 1) * 10 >= self.slots.len() * 7 {
            self.grow();
        }
        let mut idx = (fx_hash_u64(key) as usize) & self.mask;
        loop {
            let slot = &mut self.slots[idx];
            if slot.bitmask == 0 {
                slot.key = key;
                slot.bitmask = bits;
                self.len += 1;
                return;
            }
            if slot.key == key {
                slot.bitmask |= bits;
                return;
            }
            idx = (idx + 1) & self.mask;
        }
    }

    fn grow(&mut self) {
        let new_cap = (self.slots.len() * 2).max(16);
        let new_mask = new_cap - 1;
        let mut new_slots = vec![EntityMaskSlot::default(); new_cap];
        for slot in &self.slots {
            if slot.bitmask == 0 {
                continue;
            }
            let mut idx = (fx_hash_u64(slot.key) as usize) & new_mask;
            while new_slots[idx].bitmask != 0 {
                idx = (idx + 1) & new_mask;
            }
            new_slots[idx] = *slot;
        }
        self.slots = new_slots;
        self.mask = new_mask;
    }

    fn accumulate_cohort_matrix(&self, counts: &mut [[u64; 64]; 64]) {
        for slot in &self.slots {
            let mask = slot.bitmask;
            if mask == 0 {
                continue;
            }
            let birth = mask.trailing_zeros() as usize;
            let mut rel = mask >> birth;
            let row = &mut counts[birth];
            while rel != 0 {
                let period = rel.trailing_zeros() as usize;
                row[period] += 1;
                rel &= rel - 1;
            }
        }
    }
}

/// 64 × 64 Cohort Retention Matrix output.
///
/// - `counts[birth][rel_period]` = number of distinct entities whose first activity occurred in
///   bucket `birth` (`0..64`) and who were active in bucket `birth + rel_period`.
/// - `cohort_sizes[birth] == counts[birth][0]`.
/// - `rates[birth][rel_period] = counts[birth][rel_period] / cohort_sizes[birth]` (`0.0` if empty).
#[derive(Debug, Clone)]
pub struct CohortRetentionResult {
    pub total_events: u64,
    pub valid_events: u64,
    pub ignored_out_of_range_events: u64,
    pub unique_entities: u64,
    pub cohort_sizes: [u64; 64],
    pub counts: [[u64; 64]; 64],
    pub rates: [[f64; 64]; 64],
}

impl CohortRetentionResult {
    pub fn to_json(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("total_events".into(), JsonValue::Int(self.total_events as i64));
        obj.insert("valid_events".into(), JsonValue::Int(self.valid_events as i64));
        obj.insert(
            "ignored_out_of_range_events".into(),
            JsonValue::Int(self.ignored_out_of_range_events as i64),
        );
        obj.insert(
            "unique_entities".into(),
            JsonValue::Int(self.unique_entities as i64),
        );
        obj.insert(
            "cohort_sizes".into(),
            JsonValue::Array(
                self.cohort_sizes
                    .iter()
                    .map(|&v| JsonValue::Int(v as i64))
                    .collect(),
            ),
        );
        let mut active_cohorts = Vec::new();
        for birth in 0..64 {
            if self.cohort_sizes[birth] == 0 {
                continue;
            }
            let max_rel = 64 - birth;
            let mut row = BTreeMap::new();
            row.insert("birth_bucket".into(), JsonValue::Int(birth as i64));
            row.insert(
                "cohort_size".into(),
                JsonValue::Int(self.cohort_sizes[birth] as i64),
            );
            row.insert(
                "counts".into(),
                JsonValue::Array(
                    self.counts[birth][..max_rel]
                        .iter()
                        .map(|&v| JsonValue::Int(v as i64))
                        .collect(),
                ),
            );
            row.insert(
                "rates".into(),
                JsonValue::Array(
                    self.rates[birth][..max_rel]
                        .iter()
                        .map(|&v| f64_to_json(v))
                        .collect(),
                ),
            );
            active_cohorts.push(JsonValue::Object(row));
        }
        obj.insert("active_cohorts".into(), JsonValue::Array(active_cohorts));
        JsonValue::Object(obj)
    }
}

/// Bit-sliced 64-bucket cohort retention engine over parallel slices `(entity_ids, bucket_indices)`.
///
/// Events with `bucket >= 64` are safely ignored and reported in `ignored_out_of_range_events`.
pub fn compute_cohort_retention_u64(
    entity_ids: &[u64],
    bucket_indices: &[u8],
) -> CohortRetentionResult {
    let n = entity_ids.len().min(bucket_indices.len());
    if n == 0 {
        return CohortRetentionResult {
            total_events: 0,
            valid_events: 0,
            ignored_out_of_range_events: 0,
            unique_entities: 0,
            cohort_sizes: [0; 64],
            counts: [[0; 64]; 64],
            rates: [[0.0; 64]; 64],
        };
    }

    let threads = worker_threads(n, 32_768);
    let mut counts = [[0u64; 64]; 64];
    let valid_events: u64;
    let unique_entities: u64;

    if threads <= 1 {
        let mut map = FlatEntityMaskMap::with_capacity((n / 4).clamp(64, 65_536));
        let mut valid = 0u64;
        for i in 0..n {
            let b = bucket_indices[i];
            if b < 64 {
                map.insert_or(entity_ids[i], 1u64 << b);
                valid += 1;
            }
        }
        map.accumulate_cohort_matrix(&mut counts);
        valid_events = valid;
        unique_entities = map.len as u64;
    } else {
        struct CohortShardBuf {
            ids: Vec<u64>,
            buckets: Vec<u8>,
        }

        struct CohortShardChunk {
            valid: u64,
            shards: Vec<CohortShardBuf>,
        }

        let partitions = RADIX_PARTITIONS;
        let shift = 64 - partitions.trailing_zeros();
        let chunk_size = n.div_ceil(threads);

        // Phase 1: Parallel radix scatter into compact SoA `(Vec<u64>, Vec<u8>)` shard buffers
        // (9 bytes/event vs 16 bytes for padded `(u64, u8)` tuples).
        let shard_chunks: Vec<CohortShardChunk> = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(threads);
            for t in 0..threads {
                let start = t * chunk_size;
                let end = (start + chunk_size).min(n);
                handles.push(s.spawn(move || {
                    let est = (end - start) / partitions + 64;
                    let mut local: Vec<CohortShardBuf> = (0..partitions)
                        .map(|_| CohortShardBuf {
                            ids: Vec::with_capacity(est),
                            buckets: Vec::with_capacity(est),
                        })
                        .collect();
                    let mut valid = 0u64;
                    for i in start..end {
                        let b = bucket_indices[i];
                        if b < 64 {
                            let id = entity_ids[i];
                            let p = (fx_hash_u64(id) >> shift) as usize;
                            local[p].ids.push(id);
                            local[p].buckets.push(b);
                            valid += 1;
                        }
                    }
                    CohortShardChunk {
                        valid,
                        shards: local,
                    }
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("cohort scatter worker panicked"))
                .collect()
        });

        valid_events = shard_chunks.iter().map(|c| c.valid).sum();

        // Phase 2: Full 16-way parallel per-partition flat FxHash accumulation + bit-sliced matrix.
        let chunks_ref = &shard_chunks;

        let partial_results: Vec<(u64, [[u64; 64]; 64])> = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(partitions);
            for p in 0..partitions {
                handles.push(s.spawn(move || {
                    let shard_events: usize =
                        chunks_ref.iter().map(|c| c.shards[p].ids.len()).sum();
                    let mut map =
                        FlatEntityMaskMap::with_capacity((shard_events / 4).clamp(64, 131_072));
                    for c in chunks_ref {
                        let sbuf = &c.shards[p];
                        for (&id, &b) in sbuf.ids.iter().zip(sbuf.buckets.iter()) {
                            map.insert_or(id, 1u64 << b);
                        }
                    }
                    let mut local_counts = [[0u64; 64]; 64];
                    map.accumulate_cohort_matrix(&mut local_counts);
                    (map.len as u64, local_counts)
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("cohort reduce worker panicked"))
                .collect()
        });

        let mut total_unique = 0u64;
        for (u, part) in partial_results {
            total_unique += u;
            for b in 0..64 {
                for r in 0..(64 - b) {
                    counts[b][r] += part[b][r];
                }
            }
        }
        unique_entities = total_unique;
    }

    let mut cohort_sizes = [0u64; 64];
    let mut rates = [[0.0f64; 64]; 64];
    for b in 0..64 {
        let size = counts[b][0];
        cohort_sizes[b] = size;
        if size > 0 {
            let inv = 1.0 / (size as f64);
            for r in 0..(64 - b) {
                rates[b][r] = (counts[b][r] as f64) * inv;
            }
        }
    }

    CohortRetentionResult {
        total_events: n as u64,
        valid_events,
        ignored_out_of_range_events: (n as u64).saturating_sub(valid_events),
        unique_entities,
        cohort_sizes,
        counts,
        rates,
    }
}

// ═════════════════════════════════════════════════════════════════════════════════════════════════
// MODULE 3: Parallel Multi-Step Time-Windowed Conversion Funnel Engine
// ═════════════════════════════════════════════════════════════════════════════════════════════════

/// Configuration for ClickHouse-compatible `windowFunnel` evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowFunnelConfig {
    /// Number of ordered funnel steps (`1..=8`).
    pub num_steps: usize,
    /// Maximum allowed elapsed time (`ts[step] - ts[0] <= window_ms`) in milliseconds.
    pub window_ms: i64,
    /// Require strictly ordered funnel steps (an out-of-order funnel event resets active chains).
    pub strict_order: bool,
    /// Disallow consecutive duplicate events of the currently matched step within the window.
    pub strict_dedup: bool,
}

impl WindowFunnelConfig {
    pub fn new(num_steps: usize, window_ms: i64) -> Self {
        Self {
            num_steps,
            window_ms,
            strict_order: false,
            strict_dedup: false,
        }
    }

    pub fn with_strict_order(mut self, strict_order: bool) -> Self {
        self.strict_order = strict_order;
        self
    }

    pub fn with_strict_dedup(mut self, strict_dedup: bool) -> Self {
        self.strict_dedup = strict_dedup;
        self
    }
}

/// Multi-step time-windowed conversion funnel output.
#[derive(Debug, Clone)]
pub struct WindowFunnelResult {
    pub num_steps: usize,
    pub window_ms: i64,
    pub strict_order: bool,
    pub strict_dedup: bool,
    pub total_events: u64,
    pub unique_entities: u64,
    /// `step_reached_counts[s]` = entities that reached at least step `s` (`0..num_steps`).
    pub step_reached_counts: Vec<u64>,
    /// Step-to-step conversion rate: `step_reached_counts[s] / step_reached_counts[s - 1]`
    /// (with index `0` equal to `1.0` when `step_reached_counts[0] > 0`, else `0.0`).
    pub step_conversion_rates: Vec<f64>,
    /// Cumulative conversion rate from step 0: `step_reached_counts[s] / step_reached_counts[0]`.
    pub cumulative_conversion_rates: Vec<f64>,
    /// Overall funnel conversion rate: `step_reached_counts[K - 1] / step_reached_counts[0]`.
    pub overall_conversion_rate: f64,
    /// Exact median elapsed time (`ms`) between step `s` and step `s + 1` (`len = K - 1`).
    pub median_inter_step_ms: Vec<f64>,
    /// Exact P95 elapsed time (`ms`) between step `s` and step `s + 1` (`len = K - 1`).
    pub p95_inter_step_ms: Vec<f64>,
}

impl WindowFunnelResult {
    pub fn to_json(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("num_steps".into(), JsonValue::Int(self.num_steps as i64));
        obj.insert("window_ms".into(), JsonValue::Int(self.window_ms));
        obj.insert("strict_order".into(), JsonValue::Bool(self.strict_order));
        obj.insert("strict_dedup".into(), JsonValue::Bool(self.strict_dedup));
        obj.insert("total_events".into(), JsonValue::Int(self.total_events as i64));
        obj.insert(
            "unique_entities".into(),
            JsonValue::Int(self.unique_entities as i64),
        );
        obj.insert(
            "step_reached_counts".into(),
            JsonValue::Array(
                self.step_reached_counts
                    .iter()
                    .map(|&v| JsonValue::Int(v as i64))
                    .collect(),
            ),
        );
        obj.insert(
            "step_conversion_rates".into(),
            JsonValue::Array(
                self.step_conversion_rates
                    .iter()
                    .map(|&v| f64_to_json(v))
                    .collect(),
            ),
        );
        obj.insert(
            "cumulative_conversion_rates".into(),
            JsonValue::Array(
                self.cumulative_conversion_rates
                    .iter()
                    .map(|&v| f64_to_json(v))
                    .collect(),
            ),
        );
        obj.insert(
            "overall_conversion_rate".into(),
            f64_to_json(self.overall_conversion_rate),
        );
        obj.insert(
            "median_inter_step_ms".into(),
            JsonValue::Array(
                self.median_inter_step_ms
                    .iter()
                    .map(|&v| f64_to_json(v))
                    .collect(),
            ),
        );
        obj.insert(
            "p95_inter_step_ms".into(),
            JsonValue::Array(
                self.p95_inter_step_ms
                    .iter()
                    .map(|&v| f64_to_json(v))
                    .collect(),
            ),
        );
        JsonValue::Object(obj)
    }
}

#[derive(Clone, Copy)]
struct FunnelEvent {
    entity_id: u64,
    ts_ms: i64,
    orig_idx: u32,
    mask: u8,
}

/// Evaluate one entity's timestamp-sorted events and return `(max_level_reached, winning_timestamps)`.
#[inline]
fn evaluate_entity_funnel(events: &[FunnelEvent], cfg: WindowFunnelConfig) -> (usize, [i64; 8]) {
    let k = cfg.num_steps;
    let valid_mask: u8 = if k == 8 { u8::MAX } else { (1u8 << k) - 1 };
    let window_i128 = cfg.window_ms as i128;

    let mut best_start: [Option<i64>; 8] = [None; 8];
    let mut chain_ts: [[i64; 8]; 8] = [[0; 8]; 8];
    let mut max_reached = 0usize;
    let mut winning_ts = [0i64; 8];

    let strict_mode = cfg.strict_order || cfg.strict_dedup;

    for ev in events {
        let m = ev.mask & valid_mask;
        if m == 0 {
            continue;
        }
        let ts = ev.ts_ms;

        if !strict_mode {
            for s in (0..k).rev() {
                if (m & (1u8 << s)) == 0 {
                    continue;
                }
                if s == 0 {
                    best_start[0] = Some(ts);
                    chain_ts[0][0] = ts;
                    if max_reached < 1 {
                        max_reached = 1;
                        winning_ts[0] = ts;
                    }
                } else if let Some(t0) = best_start[s - 1] {
                    let elapsed = (ts as i128) - (t0 as i128);
                    if elapsed >= 0 && elapsed <= window_i128 && ts >= chain_ts[s - 1][s - 1] {
                        let should_update = best_start[s].is_none_or(|prev_t0| t0 > prev_t0);
                        if should_update {
                            best_start[s] = Some(t0);
                            let mut next_chain = chain_ts[s - 1];
                            next_chain[s] = ts;
                            chain_ts[s] = next_chain;
                        }
                        if s + 1 > max_reached {
                            max_reached = s + 1;
                            winning_ts = chain_ts[s];
                        }
                    }
                }
            }
        } else {
            // Strict state machine (`strict_order` and/or `strict_dedup`).
            // First expire any chain whose window has already elapsed.
            for slot in best_start.iter_mut().take(k) {
                if let Some(t0) = *slot {
                    let elapsed = (ts as i128) - (t0 as i128);
                    if elapsed < 0 || elapsed > window_i128 {
                        *slot = None;
                    }
                }
            }

            let mut next_start: [Option<i64>; 8] = [None; 8];
            let mut next_chains: [[i64; 8]; 8] = [[0; 8]; 8];

            // Propagate or invalidate existing active chains at stage `s`.
            for s in 0..k {
                let Some(t0) = best_start[s] else {
                    continue;
                };
                let can_advance = s + 1 < k
                    && (m & (1u8 << (s + 1))) != 0
                    && ts >= chain_ts[s][s]
                    && ((ts as i128) - (t0 as i128)) <= window_i128;

                // In strict_order, an event carrying unexpected bits (other than s+1, or s when !strict_dedup)
                // invalidates the chain unless it cleanly advances to s+1 without stray out-of-order bits.
                let allowed_bits_for_stage = {
                    let mut allow = 0u8;
                    if s + 1 < k {
                        allow |= 1u8 << (s + 1);
                    }
                    if !cfg.strict_dedup {
                        allow |= 1u8 << s;
                    }
                    allow
                };
                let has_out_of_order = cfg.strict_order && (m & !allowed_bits_for_stage) != 0;
                let has_dup_current = cfg.strict_dedup && (m & (1u8 << s)) != 0;

                if can_advance && !has_out_of_order && !has_dup_current {
                    let target = s + 1;
                    if next_start[target].is_none_or(|prev| t0 > prev) {
                        next_start[target] = Some(t0);
                        let mut c = chain_ts[s];
                        c[target] = ts;
                        next_chains[target] = c;
                    }
                    if target + 1 > max_reached {
                        max_reached = target + 1;
                        winning_ts = next_chains[target];
                    }
                } else if !has_out_of_order && !has_dup_current {
                    // Event didn't violate strictness for stage `s`; keep chain alive at stage `s`.
                    if next_start[s].is_none_or(|prev| t0 > prev) {
                        next_start[s] = Some(t0);
                        next_chains[s] = chain_ts[s];
                    }
                }
            }

            // Handle step-0 starts/refreshes.
            if (m & 1u8) != 0 {
                let dup_active_step0 = cfg.strict_dedup && best_start[0].is_some();
                let out_of_order_step0 = cfg.strict_order && (m & !1u8) != 0;
                if !dup_active_step0 && !out_of_order_step0 {
                    next_start[0] = Some(ts);
                    next_chains[0][0] = ts;
                    if max_reached < 1 {
                        max_reached = 1;
                        winning_ts[0] = ts;
                    }
                }
            }

            best_start = next_start;
            chain_ts = next_chains;
        }

        if max_reached == k {
            break;
        }
    }

    (max_reached, winning_ts)
}

/// Exact quantile (`q in [0.0, 1.0]`, linear interpolation) on a mutable slice via quickselect.
fn exact_quantile_i64(values: &mut [i64], q: f64) -> f64 {
    let n = values.len();
    if n == 0 {
        return f64::NAN;
    }
    if n == 1 {
        return values[0] as f64;
    }
    let pos = q.clamp(0.0, 1.0) * ((n - 1) as f64);
    let lo = pos.floor() as usize;
    let hi = pos.ceil() as usize;
    let frac = pos - (lo as f64);
    values.select_nth_unstable(lo);
    let v_lo = values[lo] as f64;
    if lo == hi {
        return v_lo;
    }
    let v_hi = *values[lo + 1..].iter().min().unwrap_or(&values[lo]) as f64;
    v_lo + frac * (v_hi - v_lo)
}

/// Parallel multi-step time-windowed conversion funnel (`windowFunnel`) operating on columnar
/// slices `(entity_ids, timestamps_ms, step_masks)` for up to 8 ordered steps.
///
/// Radix-partitions by `entity_id` across `P = 16` partitions so all threads sort and evaluate
/// entity state machines in parallel with zero lock contention.
pub fn compute_window_funnel(
    entity_ids: &[u64],
    timestamps_ms: &[i64],
    step_masks: &[u8],
    config: WindowFunnelConfig,
) -> WindowFunnelResult {
    let n = entity_ids.len().min(timestamps_ms.len()).min(step_masks.len());
    let k = config.num_steps.min(8);

    if n == 0 || k == 0 || config.window_ms < 0 {
        return WindowFunnelResult {
            num_steps: k,
            window_ms: config.window_ms,
            strict_order: config.strict_order,
            strict_dedup: config.strict_dedup,
            total_events: n as u64,
            unique_entities: 0,
            step_reached_counts: vec![0; k],
            step_conversion_rates: vec![0.0; k],
            cumulative_conversion_rates: vec![0.0; k],
            overall_conversion_rate: 0.0,
            median_inter_step_ms: vec![f64::NAN; k.saturating_sub(1)],
            p95_inter_step_ms: vec![f64::NAN; k.saturating_sub(1)],
        };
    }

    let eff_cfg = WindowFunnelConfig {
        num_steps: k,
        ..config
    };
    let valid_mask: u8 = if k == 8 { u8::MAX } else { (1u8 << k) - 1 };

    let partitions = RADIX_PARTITIONS;
    let shift = 64 - partitions.trailing_zeros();
    let threads = worker_threads(n, 65_536);

    // Phase 1: Parallel radix partition by `entity_id` across P = 16 partitions.
    let thread_buckets: Vec<Vec<Vec<FunnelEvent>>> = if threads <= 1 {
        let mut shards: Vec<Vec<FunnelEvent>> = (0..partitions)
            .map(|_| Vec::with_capacity(n / partitions + 32))
            .collect();
        for i in 0..n {
            let m = step_masks[i] & valid_mask;
            if m == 0 {
                continue;
            }
            let id = entity_ids[i];
            let p = (fx_hash_u64(id) >> shift) as usize;
            shards[p].push(FunnelEvent {
                entity_id: id,
                ts_ms: timestamps_ms[i],
                orig_idx: i as u32,
                mask: m,
            });
        }
        vec![shards]
    } else {
        let chunk_size = n.div_ceil(threads);
        std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(threads);
            for t in 0..threads {
                let start = t * chunk_size;
                let end = (start + chunk_size).min(n);
                handles.push(s.spawn(move || {
                    let mut local: Vec<Vec<FunnelEvent>> = (0..partitions)
                        .map(|_| Vec::with_capacity((end - start) / partitions + 32))
                        .collect();
                    for i in start..end {
                        let m = step_masks[i] & valid_mask;
                        if m == 0 {
                            continue;
                        }
                        let id = entity_ids[i];
                        let p = (fx_hash_u64(id) >> shift) as usize;
                        local[p].push(FunnelEvent {
                            entity_id: id,
                            ts_ms: timestamps_ms[i],
                            orig_idx: i as u32,
                            mask: m,
                        });
                    }
                    local
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("funnel scatter worker panicked"))
                .collect()
        })
    };

    // Phase 2: Parallel per-partition gather + sort + state-machine evaluation.
    struct ShardFunnelStats {
        unique_entities: u64,
        step_counts: [u64; 8],
        inter_step_deltas: Vec<Vec<i64>>,
    }

    let tb_ref = &thread_buckets;
    let shard_results: Vec<ShardFunnelStats> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(partitions);
        for p in 0..partitions {
            handles.push(s.spawn(move || {
                let mut step_counts = [0u64; 8];
                let mut inter_step_deltas: Vec<Vec<i64>> =
                    (0..k.saturating_sub(1)).map(|_| Vec::new()).collect();
                let total: usize = tb_ref.iter().map(|tb| tb[p].len()).sum();
                if total == 0 {
                    return ShardFunnelStats {
                        unique_entities: 0,
                        step_counts,
                        inter_step_deltas,
                    };
                }
                let mut shard = Vec::with_capacity(total);
                for tb in tb_ref {
                    shard.extend_from_slice(&tb[p]);
                }
                shard.sort_unstable_by_key(|e| (e.entity_id, e.ts_ms, e.orig_idx));
                let mut unique = 0u64;
                let mut i = 0usize;
                while i < shard.len() {
                    let eid = shard[i].entity_id;
                    let mut j = i + 1;
                    while j < shard.len() && shard[j].entity_id == eid {
                        j += 1;
                    }
                    unique += 1;
                    let (reached, ts_arr) = evaluate_entity_funnel(&shard[i..j], eff_cfg);
                    for cnt in step_counts.iter_mut().take(reached) {
                        *cnt += 1;
                    }
                    for s_idx in 1..reached {
                        let delta = ts_arr[s_idx].saturating_sub(ts_arr[s_idx - 1]);
                        inter_step_deltas[s_idx - 1].push(delta);
                    }
                    i = j;
                }
                ShardFunnelStats {
                    unique_entities: unique,
                    step_counts,
                    inter_step_deltas,
                }
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().expect("funnel eval worker panicked"))
            .collect()
    });

    let mut unique_entities = 0u64;
    let mut step_reached_counts = vec![0u64; k];
    let mut all_deltas: Vec<Vec<i64>> = (0..k.saturating_sub(1))
        .map(|s_idx| {
            let cap: usize = shard_results
                .iter()
                .map(|r| r.inter_step_deltas[s_idx].len())
                .sum();
            Vec::with_capacity(cap)
        })
        .collect();

    for mut sr in shard_results {
        unique_entities += sr.unique_entities;
        for (dst, &src) in step_reached_counts.iter_mut().zip(sr.step_counts.iter()) {
            *dst += src;
        }
        for (dst, src) in all_deltas.iter_mut().zip(sr.inter_step_deltas.iter_mut()) {
            dst.append(src);
        }
    }

    let mut step_conversion_rates = vec![0.0f64; k];
    let mut cumulative_conversion_rates = vec![0.0f64; k];
    let step0 = step_reached_counts[0];
    if step0 > 0 {
        step_conversion_rates[0] = 1.0;
        cumulative_conversion_rates[0] = 1.0;
        for s_idx in 1..k {
            let prev = step_reached_counts[s_idx - 1];
            step_conversion_rates[s_idx] = if prev > 0 {
                step_reached_counts[s_idx] as f64 / prev as f64
            } else {
                0.0
            };
            cumulative_conversion_rates[s_idx] = step_reached_counts[s_idx] as f64 / step0 as f64;
        }
    }
    let overall_conversion_rate = if step0 > 0 {
        step_reached_counts[k - 1] as f64 / step0 as f64
    } else {
        0.0
    };

    let mut median_inter_step_ms = Vec::with_capacity(k.saturating_sub(1));
    let mut p95_inter_step_ms = Vec::with_capacity(k.saturating_sub(1));
    for deltas in &mut all_deltas {
        median_inter_step_ms.push(exact_quantile_i64(deltas, 0.50));
        p95_inter_step_ms.push(exact_quantile_i64(deltas, 0.95));
    }

    WindowFunnelResult {
        num_steps: k,
        window_ms: config.window_ms,
        strict_order: config.strict_order,
        strict_dedup: config.strict_dedup,
        total_events: n as u64,
        unique_entities,
        step_reached_counts,
        step_conversion_rates,
        cumulative_conversion_rates,
        overall_conversion_rate,
        median_inter_step_ms,
        p95_inter_step_ms,
    }
}

// ═════════════════════════════════════════════════════════════════════════════════════════════════
// MODULE 4: O(N + M) Parallel Two-Pointer ASOF JOIN Engine
// ═════════════════════════════════════════════════════════════════════════════════════════════════

/// Temporal matching direction for `asof_join_columnar`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AsofDirection {
    /// Latest right event with `right_ts <= left_ts` (ties broken by highest right row index).
    Backward,
    /// Earliest right event with `right_ts >= left_ts` (ties broken by lowest right row index).
    Forward,
    /// Closest right event minimizing `|left_ts - right_ts|` (exact ties prefer `Backward`).
    Nearest,
}

impl AsofDirection {
    pub fn as_str(&self) -> &'static str {
        match self {
            AsofDirection::Backward => "backward",
            AsofDirection::Forward => "forward",
            AsofDirection::Nearest => "nearest",
        }
    }
}

/// Columnar `ASOF JOIN` output mapping each left row index `i` to `Option<u32>` right row index.
#[derive(Debug, Clone)]
pub struct AsofJoinResult {
    pub matched_right_indices: Vec<Option<u32>>,
    pub left_rows: usize,
    pub right_rows: usize,
    pub matched_count: u64,
    pub unmatched_count: u64,
    pub direction: AsofDirection,
    pub tolerance_ms: Option<i64>,
}

impl AsofJoinResult {
    pub fn to_json(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("left_rows".into(), JsonValue::Int(self.left_rows as i64));
        obj.insert("right_rows".into(), JsonValue::Int(self.right_rows as i64));
        obj.insert("matched_count".into(), JsonValue::Int(self.matched_count as i64));
        obj.insert(
            "unmatched_count".into(),
            JsonValue::Int(self.unmatched_count as i64),
        );
        obj.insert(
            "direction".into(),
            JsonValue::String(self.direction.as_str().to_string()),
        );
        obj.insert(
            "tolerance_ms".into(),
            match self.tolerance_ms {
                Some(t) => JsonValue::Int(t),
                None => JsonValue::Null,
            },
        );
        JsonValue::Object(obj)
    }
}

#[derive(Clone, Copy)]
struct KeyTsIdx {
    key: u64,
    ts: i64,
    idx: u32,
}

/// Radix-partitioned parallel two-pointer `ASOF JOIN` engine (`O(N_p + M_p)` per sorted shard).
///
/// Matches each left row `(left_keys[i], left_ts[i])` against `(right_keys[j], right_ts[j])`
/// with `right_keys[j] == left_keys[i]` according to `direction` and optional `tolerance_ms`.
///
/// Negative `tolerance_ms` yields zero matches. Timestamp differences use `i128` to prevent
/// signed 64-bit overflow near `i64::MIN`/`i64::MAX`.
pub fn asof_join_columnar(
    left_keys: &[u64],
    left_ts: &[i64],
    right_keys: &[u64],
    right_ts: &[i64],
    direction: AsofDirection,
    tolerance_ms: Option<i64>,
) -> AsofJoinResult {
    let n_left = left_keys.len().min(left_ts.len());
    let n_right = right_keys.len().min(right_ts.len());
    assert!(
        n_left <= u32::MAX as usize,
        "asof_join_columnar supports up to u32::MAX left rows"
    );
    assert!(
        n_right <= u32::MAX as usize,
        "asof_join_columnar supports up to u32::MAX right rows"
    );

    if n_left == 0 || n_right == 0 || tolerance_ms.is_some_and(|t| t < 0) {
        return AsofJoinResult {
            matched_right_indices: vec![None; n_left],
            left_rows: n_left,
            right_rows: n_right,
            matched_count: 0,
            unmatched_count: n_left as u64,
            direction,
            tolerance_ms,
        };
    }

    let tol_i128 = tolerance_ms.map(|t| t as i128);
    let partitions = RADIX_PARTITIONS;
    let shift = 64 - partitions.trailing_zeros();
    let per_side_threads = (worker_threads(n_left.max(n_right), 65_536) / 2).clamp(1, 8);

    fn scatter_side(
        keys: &[u64],
        ts: &[i64],
        n: usize,
        partitions: usize,
        shift: u32,
        threads: usize,
    ) -> Vec<Vec<Vec<KeyTsIdx>>> {
        if threads <= 1 {
            let mut shards: Vec<Vec<KeyTsIdx>> = (0..partitions)
                .map(|_| Vec::with_capacity(n / partitions + 32))
                .collect();
            for i in 0..n {
                let k = keys[i];
                let p = (fx_hash_u64(k) >> shift) as usize;
                shards[p].push(KeyTsIdx {
                    key: k,
                    ts: ts[i],
                    idx: i as u32,
                });
            }
            return vec![shards];
        }
        let chunk_size = n.div_ceil(threads);
        std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(threads);
            for t in 0..threads {
                let start = t * chunk_size;
                let end = (start + chunk_size).min(n);
                handles.push(s.spawn(move || {
                    let mut local: Vec<Vec<KeyTsIdx>> = (0..partitions)
                        .map(|_| Vec::with_capacity((end - start) / partitions + 32))
                        .collect();
                    for i in start..end {
                        let k = keys[i];
                        let p = (fx_hash_u64(k) >> shift) as usize;
                        local[p].push(KeyTsIdx {
                            key: k,
                            ts: ts[i],
                            idx: i as u32,
                        });
                    }
                    local
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("asof scatter worker panicked"))
                .collect()
        })
    }

    let (left_buckets, right_buckets) = std::thread::scope(|s| {
        let h_r = s.spawn(|| {
            scatter_side(right_keys, right_ts, n_right, partitions, shift, per_side_threads)
        });
        let l = scatter_side(left_keys, left_ts, n_left, partitions, shift, per_side_threads);
        let r = h_r.join().expect("asof right scatter panicked");
        (l, r)
    });

    let mut matched_right_indices: Vec<Option<u32>> = vec![None; n_left];
    let p_out = DisjointMutPtr(matched_right_indices.as_mut_ptr());
    let l_ref = &left_buckets;
    let r_ref = &right_buckets;

    let matched_counts: Vec<u64> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(partitions);
        for p in 0..partitions {
            handles.push(s.spawn(move || {
                let l_total: usize = l_ref.iter().map(|tb| tb[p].len()).sum();
                let r_total: usize = r_ref.iter().map(|tb| tb[p].len()).sum();
                if l_total == 0 || r_total == 0 {
                    return 0u64;
                }
                let mut l_shard = Vec::with_capacity(l_total);
                for tb in l_ref {
                    l_shard.extend_from_slice(&tb[p]);
                }
                let mut r_shard = Vec::with_capacity(r_total);
                for tb in r_ref {
                    r_shard.extend_from_slice(&tb[p]);
                }
                if !l_shard
                    .windows(2)
                    .all(|w| (w[0].key, w[0].ts, w[0].idx) <= (w[1].key, w[1].ts, w[1].idx))
                {
                    l_shard.sort_unstable_by_key(|e| (e.key, e.ts, e.idx));
                }
                if !r_shard
                    .windows(2)
                    .all(|w| (w[0].key, w[0].ts, w[0].idx) <= (w[1].key, w[1].ts, w[1].idx))
                {
                    r_shard.sort_unstable_by_key(|e| (e.key, e.ts, e.idx));
                }

                let mut matched = 0u64;
                let mut li = 0usize;
                let mut ri = 0usize;
                let l_len = l_shard.len();
                let r_len = r_shard.len();

                while li < l_len && ri < r_len {
                    let lk = l_shard[li].key;
                    let rk = r_shard[ri].key;
                    if lk < rk {
                        li += 1;
                        while li < l_len && l_shard[li].key == lk {
                            li += 1;
                        }
                        continue;
                    }
                    if rk < lk {
                        ri += 1;
                        while ri < r_len && r_shard[ri].key == rk {
                            ri += 1;
                        }
                        continue;
                    }

                    // Matching key run `l_shard[li..l_end]` and `r_shard[ri..r_end]`.
                    let mut l_end = li + 1;
                    while l_end < l_len && l_shard[l_end].key == lk {
                        l_end += 1;
                    }
                    let mut r_end = ri + 1;
                    while r_end < r_len && r_shard[r_end].key == rk {
                        r_end += 1;
                    }

                    let mut r_ptr = ri;
                    match direction {
                        AsofDirection::Backward => {
                            for l in &l_shard[li..l_end] {
                                while r_ptr < r_end && r_shard[r_ptr].ts <= l.ts {
                                    r_ptr += 1;
                                }
                                if r_ptr > ri {
                                    let cand = r_shard[r_ptr - 1];
                                    let dist = (l.ts as i128) - (cand.ts as i128);
                                    if tol_i128.is_none_or(|tol| dist <= tol) {
                                        // SAFETY: Every `l.idx` in `0..n_left` belongs to exactly one shard.
                                        unsafe {
                                            p_out.write_at(l.idx as usize, Some(cand.idx));
                                        }
                                        matched += 1;
                                    }
                                }
                            }
                        }
                        AsofDirection::Forward => {
                            for l in &l_shard[li..l_end] {
                                while r_ptr < r_end && r_shard[r_ptr].ts < l.ts {
                                    r_ptr += 1;
                                }
                                if r_ptr < r_end {
                                    let cand = r_shard[r_ptr];
                                    let dist = (cand.ts as i128) - (l.ts as i128);
                                    if tol_i128.is_none_or(|tol| dist <= tol) {
                                        // SAFETY: Every `l.idx` in `0..n_left` belongs to exactly one shard.
                                        unsafe {
                                            p_out.write_at(l.idx as usize, Some(cand.idx));
                                        }
                                        matched += 1;
                                    }
                                }
                            }
                        }
                        AsofDirection::Nearest => {
                            for l in &l_shard[li..l_end] {
                                while r_ptr < r_end && r_shard[r_ptr].ts <= l.ts {
                                    r_ptr += 1;
                                }
                                let chosen = match (r_ptr > ri, r_ptr < r_end) {
                                    (true, true) => {
                                        let back = r_shard[r_ptr - 1];
                                        let fwd = r_shard[r_ptr];
                                        let db = (l.ts as i128) - (back.ts as i128);
                                        let df = (fwd.ts as i128) - (l.ts as i128);
                                        if db <= df {
                                            Some((back.idx, db))
                                        } else {
                                            Some((fwd.idx, df))
                                        }
                                    }
                                    (true, false) => {
                                        let back = r_shard[r_ptr - 1];
                                        Some((back.idx, (l.ts as i128) - (back.ts as i128)))
                                    }
                                    (false, true) => {
                                        let fwd = r_shard[r_ptr];
                                        Some((fwd.idx, (fwd.ts as i128) - (l.ts as i128)))
                                    }
                                    (false, false) => None,
                                };
                                if let Some((r_idx, dist)) = chosen
                                    && tol_i128.is_none_or(|tol| dist <= tol)
                                {
                                    // SAFETY: Every `l.idx` in `0..n_left` belongs to exactly one shard.
                                    unsafe {
                                        p_out.write_at(l.idx as usize, Some(r_idx));
                                    }
                                    matched += 1;
                                }
                            }
                        }
                    }

                    li = l_end;
                    ri = r_end;
                }
                matched
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().expect("asof merge worker panicked"))
            .collect()
    });

    let matched_count: u64 = matched_counts.into_iter().sum();
    AsofJoinResult {
        matched_right_indices,
        left_rows: n_left,
        right_rows: n_right,
        matched_count,
        unmatched_count: (n_left as u64).saturating_sub(matched_count),
        direction,
        tolerance_ms,
    }
}

// ═════════════════════════════════════════════════════════════════════════════════════════════════
// MODULE 5: Parallel SIMD Welford/Pébay Higher-Order Moments, K×K Correlation Matrix & OLS
// ═════════════════════════════════════════════════════════════════════════════════════════════════

/// Internal Chan/Pébay/Terriberry accumulator for exact parallel higher-order moments.
#[derive(Debug, Clone, Copy)]
struct PebayAccum {
    n: u64,
    pos_inf: u64,
    neg_inf: u64,
    mean: f64,
    m2: f64,
    m3: f64,
    m4: f64,
    min: f64,
    max: f64,
    has_non_finite: bool,
}

impl Default for PebayAccum {
    fn default() -> Self {
        Self {
            n: 0,
            pos_inf: 0,
            neg_inf: 0,
            mean: 0.0,
            m2: 0.0,
            m3: 0.0,
            m4: 0.0,
            min: f64::INFINITY,
            max: f64::NEG_INFINITY,
            has_non_finite: false,
        }
    }
}

impl PebayAccum {
    #[inline]
    fn push_scalar(&mut self, x: f64) {
        if x.is_nan() {
            self.has_non_finite = true;
            return;
        }
        if x.is_infinite() {
            self.has_non_finite = true;
            if x.is_sign_positive() {
                self.pos_inf += 1;
                self.max = f64::INFINITY;
                if self.min == f64::INFINITY && self.n == 0 && self.neg_inf == 0 {
                    self.min = f64::INFINITY;
                }
            } else {
                self.neg_inf += 1;
                self.min = f64::NEG_INFINITY;
                if self.max == f64::NEG_INFINITY && self.n == 0 && self.pos_inf == 0 {
                    self.max = f64::NEG_INFINITY;
                }
            }
            return;
        }
        let n1 = self.n as f64;
        self.n += 1;
        let nf = self.n as f64;
        let delta = x - self.mean;
        let delta_n = delta / nf;
        let delta_n2 = delta_n * delta_n;
        let term1 = delta * delta_n * n1;
        self.mean += delta_n;
        self.m4 += term1 * delta_n2 * (nf * nf - 3.0 * nf + 3.0)
            + 6.0 * delta_n2 * self.m2
            - 4.0 * delta_n * self.m3;
        self.m3 += term1 * delta_n * (nf - 2.0) - 3.0 * delta_n * self.m2;
        self.m2 += term1;
        if x < self.min {
            self.min = x;
        }
        if x > self.max {
            self.max = x;
        }
    }

    #[inline]
    fn merge(&mut self, other: &Self) {
        self.has_non_finite |= other.has_non_finite;
        self.pos_inf += other.pos_inf;
        self.neg_inf += other.neg_inf;
        if other.min < self.min {
            self.min = other.min;
        }
        if other.max > self.max {
            self.max = other.max;
        }
        if other.n == 0 {
            return;
        }
        if self.n == 0 {
            self.n = other.n;
            self.mean = other.mean;
            self.m2 = other.m2;
            self.m3 = other.m3;
            self.m4 = other.m4;
            return;
        }
        let na = self.n as f64;
        let nb = other.n as f64;
        let n = self.n + other.n;
        let nf = n as f64;
        let delta = other.mean - self.mean;
        let delta_n = delta / nf;
        let delta_n2 = delta_n * delta_n;

        let new_mean = self.mean + nb * delta_n;
        let new_m2 = self.m2 + other.m2 + delta * delta_n * na * nb;
        let new_m3 = self.m3
            + other.m3
            + delta * delta_n2 * na * nb * (na - nb)
            + 3.0 * delta_n * (na * other.m2 - nb * self.m2);
        let new_m4 = self.m4
            + other.m4
            + delta * delta_n * delta_n2 * na * nb * (na * na - na * nb + nb * nb)
            + 6.0 * delta_n2 * (na * na * other.m2 + nb * nb * self.m2)
            + 4.0 * delta_n * (na * other.m3 - nb * self.m3);

        self.n = n;
        self.mean = new_mean;
        self.m2 = new_m2;
        self.m3 = new_m3;
        self.m4 = new_m4;
    }

    fn accumulate_slice(&mut self, values: &[f64]) {
        for tile in values.chunks(STATS_TILE_ROWS) {
            let p1 = simd_kernels::tile_pass1_hw(tile);
            if p1.all_finite {
                let tile_n = tile.len() as u64;
                let tile_mean = p1.sum / (tile_n as f64);
                let tm = simd_kernels::tile_moments_hw(tile, tile_mean);
                let tile_acc = PebayAccum {
                    n: tile_n,
                    pos_inf: 0,
                    neg_inf: 0,
                    mean: tile_mean,
                    m2: tm.m2,
                    m3: tm.m3,
                    m4: tm.m4,
                    min: p1.min,
                    max: p1.max,
                    has_non_finite: false,
                };
                self.merge(&tile_acc);
            } else {
                for &v in tile {
                    self.push_scalar(v);
                }
            }
        }
    }

    fn finalize(self) -> ColumnStats {
        let total_non_nan = self.n + self.pos_inf + self.neg_inf;
        if total_non_nan == 0 {
            return ColumnStats {
                count: 0,
                mean: f64::NAN,
                variance: f64::NAN,
                stddev: f64::NAN,
                skewness: f64::NAN,
                kurtosis: f64::NAN,
                min: f64::NAN,
                max: f64::NAN,
            };
        }
        if self.pos_inf > 0 || self.neg_inf > 0 {
            let mean = if self.pos_inf > 0 && self.neg_inf > 0 {
                f64::NAN
            } else if self.pos_inf > 0 {
                f64::INFINITY
            } else {
                f64::NEG_INFINITY
            };
            let min_v = if self.neg_inf > 0 {
                f64::NEG_INFINITY
            } else {
                self.min
            };
            let max_v = if self.pos_inf > 0 {
                f64::INFINITY
            } else {
                self.max
            };
            return ColumnStats {
                count: total_non_nan,
                mean,
                variance: f64::NAN,
                stddev: f64::NAN,
                skewness: f64::NAN,
                kurtosis: f64::NAN,
                min: min_v,
                max: max_v,
            };
        }

        let nf = self.n as f64;
        let variance = (self.m2 / nf).max(0.0);
        let stddev = variance.sqrt();
        let (skewness, kurtosis) = if variance == 0.0 {
            (0.0, 0.0)
        } else {
            let m2_safe = self.m2.max(0.0);
            let skew = (self.m3 / nf) / (variance * stddev);
            let kurt_excess = (nf * self.m4) / (m2_safe * m2_safe) - 3.0;
            (skew, kurt_excess)
        };

        ColumnStats {
            count: self.n,
            mean: self.mean,
            variance,
            stddev,
            skewness,
            kurtosis,
            min: self.min,
            max: self.max,
        }
    }
}

/// Higher-order summary statistics for a column (`count`, `mean`, population `variance`/`stddev`,
/// Fisher `skewness` and excess `kurtosis`, `min`, `max`).
#[derive(Debug, Clone, Copy)]
pub struct ColumnStats {
    pub count: u64,
    pub mean: f64,
    pub variance: f64,
    pub stddev: f64,
    pub skewness: f64,
    /// Fisher excess kurtosis (`0.0` for an ideal Gaussian distribution).
    pub kurtosis: f64,
    pub min: f64,
    pub max: f64,
}

impl ColumnStats {
    /// Unbiased sample variance (`n / (n - 1) * variance`), or `NaN` if `count < 2`.
    pub fn sample_variance(&self) -> f64 {
        if self.count < 2 || !self.variance.is_finite() {
            return f64::NAN;
        }
        self.variance * (self.count as f64) / ((self.count - 1) as f64)
    }

    /// Raw (Pearson) kurtosis (`kurtosis + 3.0`, equal to `3.0` for an ideal Gaussian).
    pub fn raw_kurtosis(&self) -> f64 {
        self.kurtosis + 3.0
    }

    pub fn to_json(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("count".into(), JsonValue::Int(self.count as i64));
        obj.insert("mean".into(), f64_to_json(self.mean));
        obj.insert("variance".into(), f64_to_json(self.variance));
        obj.insert("stddev".into(), f64_to_json(self.stddev));
        obj.insert("skewness".into(), f64_to_json(self.skewness));
        obj.insert("kurtosis".into(), f64_to_json(self.kurtosis));
        obj.insert("min".into(), f64_to_json(self.min));
        obj.insert("max".into(), f64_to_json(self.max));
        JsonValue::Object(obj)
    }
}

fn column_stats_accum_parallel(values: &[f64]) -> PebayAccum {
    let n = values.len();
    if n == 0 {
        return PebayAccum::default();
    }
    let threads = worker_threads(n, 131_072);
    if threads <= 1 {
        let mut acc = PebayAccum::default();
        acc.accumulate_slice(values);
        return acc;
    }
    let chunk_size = n.div_ceil(threads);
    let partials: Vec<PebayAccum> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(threads);
        for chunk in values.chunks(chunk_size) {
            handles.push(s.spawn(move || {
                let mut local = PebayAccum::default();
                local.accumulate_slice(chunk);
                local
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().expect("column_stats worker panicked"))
            .collect()
    });

    let mut total = PebayAccum::default();
    for p in partials {
        total.merge(&p);
    }
    total
}

/// Parallel L1-tiled SIMD Chan/Pébay/Welford higher-order moments (`count`, `mean`, `variance`,
/// `stddev`, `skewness`, excess `kurtosis`, `min`, `max`), strictly ignoring `NaN` values.
pub fn column_stats_simd(values: &[f64]) -> ColumnStats {
    column_stats_accum_parallel(values).finalize()
}

/// Ordinary Least Squares linear regression `y = slope * x + intercept` with Pearson `r` and `r^2`.
#[derive(Debug, Clone, Copy)]
pub struct OlsRegressionResult {
    pub count: u64,
    pub slope: f64,
    pub intercept: f64,
    pub pearson_r: f64,
    pub r_squared: f64,
    pub mean_x: f64,
    pub mean_y: f64,
}

impl OlsRegressionResult {
    pub fn to_json(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("count".into(), JsonValue::Int(self.count as i64));
        obj.insert("slope".into(), f64_to_json(self.slope));
        obj.insert("intercept".into(), f64_to_json(self.intercept));
        obj.insert("pearson_r".into(), f64_to_json(self.pearson_r));
        obj.insert("r_squared".into(), f64_to_json(self.r_squared));
        obj.insert("mean_x".into(), f64_to_json(self.mean_x));
        obj.insert("mean_y".into(), f64_to_json(self.mean_y));
        JsonValue::Object(obj)
    }
}

/// Parallel pairwise co-moment accumulator for exact NaN/Inf-aware covariance & OLS.
#[derive(Debug, Clone, Copy, Default)]
struct CovAccum {
    n: u64,
    mean_x: f64,
    mean_y: f64,
    sxx: f64,
    syy: f64,
    sxy: f64,
}

impl CovAccum {
    #[inline]
    fn push_finite_pair(&mut self, x: f64, y: f64) {
        self.n += 1;
        let nf = self.n as f64;
        let dx = x - self.mean_x;
        let dy = y - self.mean_y;
        self.mean_x += dx / nf;
        self.mean_y += dy / nf;
        let dx2 = x - self.mean_x;
        let dy2 = y - self.mean_y;
        self.sxx += dx * dx2;
        self.syy += dy * dy2;
        self.sxy += dx * dy2;
    }

    #[inline]
    fn merge(&mut self, other: &Self) {
        if other.n == 0 {
            return;
        }
        if self.n == 0 {
            *self = *other;
            return;
        }
        let na = self.n as f64;
        let nb = other.n as f64;
        let n = self.n + other.n;
        let nf = n as f64;
        let dx = other.mean_x - self.mean_x;
        let dy = other.mean_y - self.mean_y;
        let factor = (na * nb) / nf;
        self.mean_x += dx * (nb / nf);
        self.mean_y += dy * (nb / nf);
        self.sxx += other.sxx + dx * dx * factor;
        self.syy += other.syy + dy * dy * factor;
        self.sxy += other.sxy + dx * dy * factor;
        self.n = n;
    }

    fn accumulate_slice(&mut self, x: &[f64], y: &[f64]) {
        let n = x.len().min(y.len());
        for i in 0..n {
            let xi = x[i];
            let yi = y[i];
            if xi.is_finite() && yi.is_finite() {
                self.push_finite_pair(xi, yi);
            }
        }
    }

    fn finalize_ols(self) -> OlsRegressionResult {
        if self.n < 2 {
            return OlsRegressionResult {
                count: self.n,
                slope: f64::NAN,
                intercept: f64::NAN,
                pearson_r: f64::NAN,
                r_squared: f64::NAN,
                mean_x: if self.n == 1 { self.mean_x } else { f64::NAN },
                mean_y: if self.n == 1 { self.mean_y } else { f64::NAN },
            };
        }
        let sxx = self.sxx.max(0.0);
        let syy = self.syy.max(0.0);
        let slope = if sxx > 0.0 {
            self.sxy / sxx
        } else {
            f64::NAN
        };
        let intercept = if slope.is_finite() {
            self.mean_y - slope * self.mean_x
        } else {
            f64::NAN
        };
        let denom = (sxx * syy).sqrt();
        let pearson_r = if denom > 0.0 {
            (self.sxy / denom).clamp(-1.0, 1.0)
        } else {
            f64::NAN
        };
        let r_squared = if pearson_r.is_finite() {
            (pearson_r * pearson_r).clamp(0.0, 1.0)
        } else {
            f64::NAN
        };
        OlsRegressionResult {
            count: self.n,
            slope,
            intercept,
            pearson_r,
            r_squared,
            mean_x: self.mean_x,
            mean_y: self.mean_y,
        }
    }
}

/// Pairwise covariance across two slices with SIMD fast path when both slices are all-finite.
fn pairwise_cov_simd(x: &[f64], y: &[f64]) -> CovAccum {
    let n = x.len().min(y.len());
    if n == 0 {
        return CovAccum::default();
    }
    let (acc_x, acc_y) = std::thread::scope(|s| {
        let hy = s.spawn(|| column_stats_accum_parallel(&y[..n]));
        let ax = column_stats_accum_parallel(&x[..n]);
        let ay = hy.join().expect("ols stats worker panicked");
        (ax, ay)
    });

    if !acc_x.has_non_finite && !acc_y.has_non_finite {
        let mx = acc_x.mean;
        let my = acc_y.mean;
        let threads = worker_threads(n, CORR_TILE_ROWS);
        let sxy = if threads <= 1 {
            simd_kernels::centered_dot_hw(&x[..n], &y[..n], mx, my)
        } else {
            let chunk_size = n.div_ceil(threads);
            let partials: Vec<f64> = std::thread::scope(|s| {
                let mut handles = Vec::with_capacity(threads);
                let mut start = 0usize;
                while start < n {
                    let end = (start + chunk_size).min(n);
                    handles.push(s.spawn(move || {
                        let mut local = 0.0f64;
                        let mut t = start;
                        while t < end {
                            let te = (t + CORR_TILE_ROWS).min(end);
                            local += simd_kernels::centered_dot_hw(&x[t..te], &y[t..te], mx, my);
                            t = te;
                        }
                        local
                    }));
                    start = end;
                }
                handles
                    .into_iter()
                    .map(|h| h.join().expect("ols dot worker panicked"))
                    .collect()
            });
            partials.into_iter().sum()
        };
        return CovAccum {
            n: n as u64,
            mean_x: mx,
            mean_y: my,
            sxx: acc_x.m2.max(0.0),
            syy: acc_y.m2.max(0.0),
            sxy,
        };
    }

    // Pairwise-finite fallback (exact parallel Chan covariance merge).
    let threads = worker_threads(n, CORR_TILE_ROWS);
    if threads <= 1 {
        let mut acc = CovAccum::default();
        acc.accumulate_slice(&x[..n], &y[..n]);
        return acc;
    }
    let chunk_size = n.div_ceil(threads);
    let partials: Vec<CovAccum> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(threads);
        let mut start = 0usize;
        while start < n {
            let end = (start + chunk_size).min(n);
            handles.push(s.spawn(move || {
                let mut local = CovAccum::default();
                local.accumulate_slice(&x[start..end], &y[start..end]);
                local
            }));
            start = end;
        }
        handles
            .into_iter()
            .map(|h| h.join().expect("ols fallback worker panicked"))
            .collect()
    });
    let mut total = CovAccum::default();
    for p in partials {
        total.merge(&p);
    }
    total
}

/// Parallel SIMD Ordinary Least Squares regression (`y = slope * x + intercept`, `r`, `r^2`).
/// Rows where either `x[i]` or `y[i]` is non-finite (`NaN` / `±Inf`) are excluded pairwise.
pub fn ols_regression_simd(x: &[f64], y: &[f64]) -> OlsRegressionResult {
    pairwise_cov_simd(x, y).finalize_ols()
}

/// Pairwise OLS parameters predicting column `j` from column `i` inside `CorrelationMatrixResult`.
#[derive(Debug, Clone, Copy)]
pub struct OlsPair {
    pub slope: f64,
    pub intercept: f64,
    pub r_squared: f64,
    pub count: u64,
}

impl OlsPair {
    pub fn to_json(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("slope".into(), f64_to_json(self.slope));
        obj.insert("intercept".into(), f64_to_json(self.intercept));
        obj.insert("r_squared".into(), f64_to_json(self.r_squared));
        obj.insert("count".into(), JsonValue::Int(self.count as i64));
        JsonValue::Object(obj)
    }
}

/// Symmetric `K × K` Pearson correlation matrix + pairwise OLS regression matrix.
#[derive(Debug, Clone)]
pub struct CorrelationMatrixResult {
    pub num_cols: usize,
    pub num_rows: usize,
    pub column_stats: Vec<ColumnStats>,
    pub pearson: Vec<Vec<f64>>,
    /// `ols[i][j]` holds OLS regression predicting column `j` from column `i`.
    pub ols: Vec<Vec<OlsPair>>,
}

impl CorrelationMatrixResult {
    pub fn to_json(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("num_cols".into(), JsonValue::Int(self.num_cols as i64));
        obj.insert("num_rows".into(), JsonValue::Int(self.num_rows as i64));
        obj.insert(
            "column_stats".into(),
            JsonValue::Array(self.column_stats.iter().map(ColumnStats::to_json).collect()),
        );
        obj.insert(
            "pearson".into(),
            JsonValue::Array(
                self.pearson
                    .iter()
                    .map(|row| JsonValue::Array(row.iter().map(|&v| f64_to_json(v)).collect()))
                    .collect(),
            ),
        );
        obj.insert(
            "ols".into(),
            JsonValue::Array(
                self.ols
                    .iter()
                    .map(|row| JsonValue::Array(row.iter().map(OlsPair::to_json).collect()))
                    .collect(),
            ),
        );
        JsonValue::Object(obj)
    }
}

/// Parallel tiled SIMD `K × K` Pearson correlation matrix and pairwise OLS regression engine.
///
/// Uses L2-resident `32k`-row tiles with 4-way register-blocked AVX2+FMA / NEON centered dot
/// products when columns are finite, and exact pairwise Chan covariance merge for any column
/// pair containing `NaN` / `±Inf`.
pub fn correlation_matrix_simd(cols: &[&[f64]]) -> CorrelationMatrixResult {
    let k = cols.len();
    if k == 0 {
        return CorrelationMatrixResult {
            num_cols: 0,
            num_rows: 0,
            column_stats: Vec::new(),
            pearson: Vec::new(),
            ols: Vec::new(),
        };
    }
    let n = cols.iter().map(|c| c.len()).min().unwrap_or(0);

    // Step 1: Compute per-column higher-order stats & finite flags in parallel.
    let col_accums: Vec<PebayAccum> = if k >= 4 {
        std::thread::scope(|s| {
            let handles: Vec<_> = cols
                .iter()
                .map(|col| s.spawn(move || column_stats_accum_parallel(&col[..n])))
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("corr col_stats worker panicked"))
                .collect()
        })
    } else {
        cols.iter()
            .map(|col| column_stats_accum_parallel(&col[..n]))
            .collect()
    };

    let column_stats: Vec<ColumnStats> = col_accums.iter().copied().map(PebayAccum::finalize).collect();
    let mut pearson = vec![vec![f64::NAN; k]; k];
    let mut ols = vec![
        vec![
            OlsPair {
                slope: f64::NAN,
                intercept: f64::NAN,
                r_squared: f64::NAN,
                count: 0,
            };
            k
        ];
        k
    ];

    if n == 0 {
        return CorrelationMatrixResult {
            num_cols: k,
            num_rows: 0,
            column_stats,
            pearson,
            ols,
        };
    }

    // Fill diagonal entries.
    for i in 0..k {
        let st = column_stats[i];
        if st.count >= 2 && st.variance.is_finite() && st.variance > 0.0 {
            pearson[i][i] = 1.0;
            ols[i][i] = OlsPair {
                slope: 1.0,
                intercept: 0.0,
                r_squared: 1.0,
                count: st.count,
            };
        } else {
            ols[i][i].count = st.count;
        }
    }

    let all_cols_finite = col_accums.iter().all(|a| !a.has_non_finite);
    let means: Vec<f64> = col_accums.iter().map(|a| a.mean).collect();
    let m2s: Vec<f64> = col_accums.iter().map(|a| a.m2.max(0.0)).collect();

    if all_cols_finite {
        // Fast path: tile over 32k-row blocks in parallel across threads using 4-way SIMD dots.
        let num_tiles = n.div_ceil(CORR_TILE_ROWS);
        let pair_count = k * (k - 1) / 2;
        let threads = worker_threads(num_tiles, 1).min(num_tiles.max(1));

        let sxy_flat: Vec<f64> = if threads <= 1 || num_tiles <= 1 {
            let mut local = vec![0.0f64; k * k];
            let mut row_start = 0usize;
            while row_start < n {
                let row_end = (row_start + CORR_TILE_ROWS).min(n);
                for a in 0..k {
                    let sa = &cols[a][row_start..row_end];
                    let ma = means[a];
                    let mut b = a + 1;
                    while b + 4 <= k {
                        let dots = simd_kernels::centered_dot4_hw(
                            sa,
                            [
                                &cols[b][row_start..row_end],
                                &cols[b + 1][row_start..row_end],
                                &cols[b + 2][row_start..row_end],
                                &cols[b + 3][row_start..row_end],
                            ],
                            ma,
                            [means[b], means[b + 1], means[b + 2], means[b + 3]],
                        );
                        local[a * k + b] += dots[0];
                        local[a * k + b + 1] += dots[1];
                        local[a * k + b + 2] += dots[2];
                        local[a * k + b + 3] += dots[3];
                        b += 4;
                    }
                    while b < k {
                        local[a * k + b] += simd_kernels::centered_dot_hw(
                            sa,
                            &cols[b][row_start..row_end],
                            ma,
                            means[b],
                        );
                        b += 1;
                    }
                }
                row_start = row_end;
            }
            local
        } else if pair_count >= threads * 4 && num_tiles <= 2 {
            // Small row count, many columns: parallelize across `(a, b)` column pairs.
            let mut pairs = Vec::with_capacity(pair_count);
            for a in 0..k {
                for b in (a + 1)..k {
                    pairs.push((a, b));
                }
            }
            let chunk_p = pairs.len().div_ceil(threads);
            let pair_results: Vec<Vec<(usize, usize, f64)>> = std::thread::scope(|s| {
                let mut handles = Vec::with_capacity(threads);
                for p_chunk in pairs.chunks(chunk_p) {
                    let means_ref = &means;
                    handles.push(s.spawn(move || {
                        let mut res = Vec::with_capacity(p_chunk.len());
                        for &(a, b) in p_chunk {
                            let dot = simd_kernels::centered_dot_hw(
                                &cols[a][..n],
                                &cols[b][..n],
                                means_ref[a],
                                means_ref[b],
                            );
                            res.push((a, b, dot));
                        }
                        res
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| h.join().expect("corr pair worker panicked"))
                    .collect()
            });
            let mut total = vec![0.0f64; k * k];
            for chunk in pair_results {
                for (a, b, val) in chunk {
                    total[a * k + b] = val;
                }
            }
            total
        } else {
            // Large row count: parallelize across 32k-row tiles so each tile stays L2-hot!
            let tiles_per_thread = num_tiles.div_ceil(threads);
            let partials: Vec<Vec<f64>> = std::thread::scope(|s| {
                let mut handles = Vec::with_capacity(threads);
                for t in 0..threads {
                    let tile_start = t * tiles_per_thread;
                    let tile_end = (tile_start + tiles_per_thread).min(num_tiles);
                    if tile_start >= tile_end {
                        continue;
                    }
                    let means_ref = &means;
                    handles.push(s.spawn(move || {
                        let mut local = vec![0.0f64; k * k];
                        for tile_idx in tile_start..tile_end {
                            let row_start = tile_idx * CORR_TILE_ROWS;
                            let row_end = (row_start + CORR_TILE_ROWS).min(n);
                            for a in 0..k {
                                let sa = &cols[a][row_start..row_end];
                                let ma = means_ref[a];
                                let mut b = a + 1;
                                while b + 4 <= k {
                                    let dots = simd_kernels::centered_dot4_hw(
                                        sa,
                                        [
                                            &cols[b][row_start..row_end],
                                            &cols[b + 1][row_start..row_end],
                                            &cols[b + 2][row_start..row_end],
                                            &cols[b + 3][row_start..row_end],
                                        ],
                                        ma,
                                        [
                                            means_ref[b],
                                            means_ref[b + 1],
                                            means_ref[b + 2],
                                            means_ref[b + 3],
                                        ],
                                    );
                                    local[a * k + b] += dots[0];
                                    local[a * k + b + 1] += dots[1];
                                    local[a * k + b + 2] += dots[2];
                                    local[a * k + b + 3] += dots[3];
                                    b += 4;
                                }
                                while b < k {
                                    local[a * k + b] += simd_kernels::centered_dot_hw(
                                        sa,
                                        &cols[b][row_start..row_end],
                                        ma,
                                        means_ref[b],
                                    );
                                    b += 1;
                                }
                            }
                        }
                        local
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| h.join().expect("corr tile worker panicked"))
                    .collect()
            });
            let mut total = vec![0.0f64; k * k];
            for part in partials {
                for idx in 0..(k * k) {
                    total[idx] += part[idx];
                }
            }
            total
        };

        for a in 0..k {
            for b in (a + 1)..k {
                let sxy = sxy_flat[a * k + b];
                let sxx = m2s[a];
                let syy = m2s[b];
                let denom = (sxx * syy).sqrt();
                let r = if n >= 2 && denom > 0.0 {
                    (sxy / denom).clamp(-1.0, 1.0)
                } else {
                    f64::NAN
                };
                let r2 = if r.is_finite() {
                    (r * r).clamp(0.0, 1.0)
                } else {
                    f64::NAN
                };
                pearson[a][b] = r;
                pearson[b][a] = r;

                let slope_ab = if n >= 2 && sxx > 0.0 {
                    sxy / sxx
                } else {
                    f64::NAN
                };
                let intercept_ab = if slope_ab.is_finite() {
                    means[b] - slope_ab * means[a]
                } else {
                    f64::NAN
                };
                ols[a][b] = OlsPair {
                    slope: slope_ab,
                    intercept: intercept_ab,
                    r_squared: r2,
                    count: n as u64,
                };

                let slope_ba = if n >= 2 && syy > 0.0 {
                    sxy / syy
                } else {
                    f64::NAN
                };
                let intercept_ba = if slope_ba.is_finite() {
                    means[a] - slope_ba * means[b]
                } else {
                    f64::NAN
                };
                ols[b][a] = OlsPair {
                    slope: slope_ba,
                    intercept: intercept_ba,
                    r_squared: r2,
                    count: n as u64,
                };
            }
        }
    } else {
        // Mixed finite / NaN-Inf path: handle each pair cleanly (SIMD for finite pairs,
        // exact Chan pairwise-finite merge for pairs containing NaN/Inf).
        let mut pairs = Vec::with_capacity(k * (k - 1) / 2);
        for a in 0..k {
            for b in (a + 1)..k {
                pairs.push((a, b));
            }
        }
        let threads = worker_threads(pairs.len(), 1).min(pairs.len().max(1));
        let chunk_p = pairs.len().div_ceil(threads.max(1));
        let accums_ref = &col_accums;
        let pair_covs: Vec<Vec<(usize, usize, CovAccum)>> = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(threads);
            for p_chunk in pairs.chunks(chunk_p.max(1)) {
                handles.push(s.spawn(move || {
                    let mut out = Vec::with_capacity(p_chunk.len());
                    for &(a, b) in p_chunk {
                        let cov = if !accums_ref[a].has_non_finite && !accums_ref[b].has_non_finite
                        {
                            let sxy = simd_kernels::centered_dot_hw(
                                &cols[a][..n],
                                &cols[b][..n],
                                accums_ref[a].mean,
                                accums_ref[b].mean,
                            );
                            CovAccum {
                                n: n as u64,
                                mean_x: accums_ref[a].mean,
                                mean_y: accums_ref[b].mean,
                                sxx: accums_ref[a].m2.max(0.0),
                                syy: accums_ref[b].m2.max(0.0),
                                sxy,
                            }
                        } else {
                            let mut c = CovAccum::default();
                            c.accumulate_slice(&cols[a][..n], &cols[b][..n]);
                            c
                        };
                        out.push((a, b, cov));
                    }
                    out
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("corr mixed pair worker panicked"))
                .collect()
        });

        for chunk in pair_covs {
            for (a, b, cov) in chunk {
                let res_ab = cov.finalize_ols();
                pearson[a][b] = res_ab.pearson_r;
                pearson[b][a] = res_ab.pearson_r;
                ols[a][b] = OlsPair {
                    slope: res_ab.slope,
                    intercept: res_ab.intercept,
                    r_squared: res_ab.r_squared,
                    count: res_ab.count,
                };
                let slope_ba = if cov.n >= 2 && cov.syy > 0.0 {
                    cov.sxy / cov.syy
                } else {
                    f64::NAN
                };
                let intercept_ba = if slope_ba.is_finite() {
                    cov.mean_x - slope_ba * cov.mean_y
                } else {
                    f64::NAN
                };
                ols[b][a] = OlsPair {
                    slope: slope_ba,
                    intercept: intercept_ba,
                    r_squared: res_ab.r_squared,
                    count: res_ab.count,
                };
            }
        }
    }

    CorrelationMatrixResult {
        num_cols: k,
        num_rows: n,
        column_stats,
        pearson,
        ols,
    }
}

// ═════════════════════════════════════════════════════════════════════════════════════════════════
// MODULE 6: Real-Time Changepoint (CUSUM), Rolling MAD Anomaly & Distribution Drift Engine
// ═════════════════════════════════════════════════════════════════════════════════════════════════

/// Direction of a detected CUSUM / Page-Hinkley regime shift.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShiftDirection {
    Upward,
    Downward,
}

impl ShiftDirection {
    pub fn as_str(&self) -> &'static str {
        match self {
            ShiftDirection::Upward => "upward",
            ShiftDirection::Downward => "downward",
        }
    }
}

/// Single detected regime shift event from two-sided Page-Hinkley / `CUSUM`.
#[derive(Debug, Clone, Copy)]
pub struct CusumChangepoint {
    /// Stream index where cumulative evidence exceeded `threshold_h`.
    pub index: usize,
    /// Estimated onset index where the cumulative excursion lifted above zero.
    pub estimated_onset_index: usize,
    pub direction: ShiftDirection,
    /// Cumulative CUSUM statistic at alarm time.
    pub score: f64,
    pub value: f64,
    pub pre_shift_mean: f64,
}

impl CusumChangepoint {
    pub fn to_json(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("index".into(), JsonValue::Int(self.index as i64));
        obj.insert(
            "estimated_onset_index".into(),
            JsonValue::Int(self.estimated_onset_index as i64),
        );
        obj.insert(
            "direction".into(),
            JsonValue::String(self.direction.as_str().to_string()),
        );
        obj.insert("score".into(), f64_to_json(self.score));
        obj.insert("value".into(), f64_to_json(self.value));
        obj.insert("pre_shift_mean".into(), f64_to_json(self.pre_shift_mean));
        JsonValue::Object(obj)
    }
}

/// Output of `detect_cusum_changepoints`.
#[derive(Debug, Clone)]
pub struct CusumResult {
    pub drift_k: f64,
    pub threshold_h: f64,
    pub processed_count: u64,
    pub skipped_non_finite: u64,
    pub max_pos_score: f64,
    pub max_neg_score: f64,
    pub changepoints: Vec<CusumChangepoint>,
}

impl CusumResult {
    pub fn to_json(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("drift_k".into(), f64_to_json(self.drift_k));
        obj.insert("threshold_h".into(), f64_to_json(self.threshold_h));
        obj.insert(
            "processed_count".into(),
            JsonValue::Int(self.processed_count as i64),
        );
        obj.insert(
            "skipped_non_finite".into(),
            JsonValue::Int(self.skipped_non_finite as i64),
        );
        obj.insert("max_pos_score".into(), f64_to_json(self.max_pos_score));
        obj.insert("max_neg_score".into(), f64_to_json(self.max_neg_score));
        obj.insert(
            "changepoints".into(),
            JsonValue::Array(self.changepoints.iter().map(CusumChangepoint::to_json).collect()),
        );
        JsonValue::Object(obj)
    }
}

/// `O(N)` single-pass two-sided Page-Hinkley / `CUSUM` changepoint detector with adaptive segment
/// mean estimation and automatic reset after each detected regime shift.
///
/// - `drift_k`: allowable slack/drift (`>= 0.0`, finite).
/// - `threshold_h`: alarm threshold (`> 0.0`, finite).
/// - Non-finite (`NaN`/`±Inf`) samples are skipped without corrupting running state.
pub fn detect_cusum_changepoints(values: &[f64], drift_k: f64, threshold_h: f64) -> CusumResult {
    if values.is_empty()
        || !drift_k.is_finite()
        || drift_k < 0.0
        || !threshold_h.is_finite()
        || threshold_h <= 0.0
    {
        return CusumResult {
            drift_k,
            threshold_h,
            processed_count: 0,
            skipped_non_finite: values.iter().filter(|v| !v.is_finite()).count() as u64,
            max_pos_score: 0.0,
            max_neg_score: 0.0,
            changepoints: Vec::new(),
        };
    }

    let mut changepoints = Vec::new();
    let mut processed = 0u64;
    let mut skipped = 0u64;
    let mut seg_count = 0u64;
    let mut seg_mean = 0.0f64;
    let mut u_pos = 0.0f64;
    let mut u_neg = 0.0f64;
    let mut pos_onset = 0usize;
    let mut neg_onset = 0usize;
    let mut max_pos = 0.0f64;
    let mut max_neg = 0.0f64;

    for (idx, &x) in values.iter().enumerate() {
        if !x.is_finite() {
            skipped += 1;
            continue;
        }
        processed += 1;
        if seg_count == 0 {
            seg_mean = x;
            seg_count = 1;
            continue;
        }

        let prev_mean = seg_mean;
        let diff = x - prev_mean;

        let next_pos = u_pos + diff - drift_k;
        if next_pos > 0.0 {
            if u_pos == 0.0 {
                pos_onset = idx;
            }
            u_pos = next_pos;
        } else {
            u_pos = 0.0;
        }

        let next_neg = u_neg - diff - drift_k;
        if next_neg > 0.0 {
            if u_neg == 0.0 {
                neg_onset = idx;
            }
            u_neg = next_neg;
        } else {
            u_neg = 0.0;
        }

        if u_pos > max_pos {
            max_pos = u_pos;
        }
        if u_neg > max_neg {
            max_neg = u_neg;
        }

        if u_pos > threshold_h {
            changepoints.push(CusumChangepoint {
                index: idx,
                estimated_onset_index: pos_onset,
                direction: ShiftDirection::Upward,
                score: u_pos,
                value: x,
                pre_shift_mean: prev_mean,
            });
            u_pos = 0.0;
            u_neg = 0.0;
            seg_mean = x;
            seg_count = 1;
        } else if u_neg > threshold_h {
            changepoints.push(CusumChangepoint {
                index: idx,
                estimated_onset_index: neg_onset,
                direction: ShiftDirection::Downward,
                score: u_neg,
                value: x,
                pre_shift_mean: prev_mean,
            });
            u_pos = 0.0;
            u_neg = 0.0;
            seg_mean = x;
            seg_count = 1;
        } else {
            seg_count += 1;
            seg_mean += (x - seg_mean) / (seg_count as f64);
        }
    }

    CusumResult {
        drift_k,
        threshold_h,
        processed_count: processed,
        skipped_non_finite: skipped,
        max_pos_score: max_pos,
        max_neg_score: max_neg,
        changepoints,
    }
}

/// Two-sided tabular `CUSUM` changepoint detector against a fixed known baseline `target_mean`.
pub fn detect_cusum_changepoints_with_baseline(
    values: &[f64],
    target_mean: f64,
    drift_k: f64,
    threshold_h: f64,
) -> CusumResult {
    if values.is_empty()
        || !target_mean.is_finite()
        || !drift_k.is_finite()
        || drift_k < 0.0
        || !threshold_h.is_finite()
        || threshold_h <= 0.0
    {
        return CusumResult {
            drift_k,
            threshold_h,
            processed_count: 0,
            skipped_non_finite: values.iter().filter(|v| !v.is_finite()).count() as u64,
            max_pos_score: 0.0,
            max_neg_score: 0.0,
            changepoints: Vec::new(),
        };
    }

    let mut changepoints = Vec::new();
    let mut processed = 0u64;
    let mut skipped = 0u64;
    let mut u_pos = 0.0f64;
    let mut u_neg = 0.0f64;
    let mut pos_onset = 0usize;
    let mut neg_onset = 0usize;
    let mut max_pos = 0.0f64;
    let mut max_neg = 0.0f64;

    for (idx, &x) in values.iter().enumerate() {
        if !x.is_finite() {
            skipped += 1;
            continue;
        }
        processed += 1;
        let diff = x - target_mean;

        let next_pos = u_pos + diff - drift_k;
        if next_pos > 0.0 {
            if u_pos == 0.0 {
                pos_onset = idx;
            }
            u_pos = next_pos;
        } else {
            u_pos = 0.0;
        }

        let next_neg = u_neg - diff - drift_k;
        if next_neg > 0.0 {
            if u_neg == 0.0 {
                neg_onset = idx;
            }
            u_neg = next_neg;
        } else {
            u_neg = 0.0;
        }

        if u_pos > max_pos {
            max_pos = u_pos;
        }
        if u_neg > max_neg {
            max_neg = u_neg;
        }

        if u_pos > threshold_h {
            changepoints.push(CusumChangepoint {
                index: idx,
                estimated_onset_index: pos_onset,
                direction: ShiftDirection::Upward,
                score: u_pos,
                value: x,
                pre_shift_mean: target_mean,
            });
            u_pos = 0.0;
            u_neg = 0.0;
        } else if u_neg > threshold_h {
            changepoints.push(CusumChangepoint {
                index: idx,
                estimated_onset_index: neg_onset,
                direction: ShiftDirection::Downward,
                score: u_neg,
                value: x,
                pre_shift_mean: target_mean,
            });
            u_pos = 0.0;
            u_neg = 0.0;
        }
    }

    CusumResult {
        drift_k,
        threshold_h,
        processed_count: processed,
        skipped_non_finite: skipped,
        max_pos_score: max_pos,
        max_neg_score: max_neg,
        changepoints,
    }
}

/// Output of `detect_mad_anomalies` (Rolling Robust Median / MAD Anomaly Detector).
#[derive(Debug, Clone)]
pub struct MadAnomalyResult {
    pub window: usize,
    pub threshold_z: f64,
    pub medians: Vec<f64>,
    pub mads: Vec<f64>,
    pub z_scores: Vec<f64>,
    pub anomaly_indices: Vec<usize>,
}

impl MadAnomalyResult {
    pub fn len(&self) -> usize {
        self.z_scores.len()
    }

    pub fn is_empty(&self) -> bool {
        self.z_scores.is_empty()
    }

    pub fn to_json(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("window".into(), JsonValue::Int(self.window as i64));
        obj.insert("threshold_z".into(), f64_to_json(self.threshold_z));
        obj.insert("len".into(), JsonValue::Int(self.len() as i64));
        obj.insert(
            "anomaly_count".into(),
            JsonValue::Int(self.anomaly_indices.len() as i64),
        );
        obj.insert(
            "anomaly_indices".into(),
            JsonValue::Array(
                self.anomaly_indices
                    .iter()
                    .map(|&i| JsonValue::Int(i as i64))
                    .collect(),
            ),
        );
        JsonValue::Object(obj)
    }
}

/// Exact `r`-th smallest element (0-indexed) of the union of two ascending sequences `A[0..na]`
/// and `B[0..nb]` in `O(log(min(na, nb)))` time with zero allocations.
#[inline]
fn kth_of_two_sorted(
    na: usize,
    nb: usize,
    get_a: impl Fn(usize) -> f64,
    get_b: impl Fn(usize) -> f64,
    r: usize,
) -> f64 {
    let target = r + 1;
    let mut lo = target.saturating_sub(nb);
    let mut hi = na.min(target);
    while lo < hi {
        let i = lo + (hi - lo) / 2;
        let j = target - i;
        if get_a(i) < get_b(j - 1) {
            lo = i + 1;
        } else {
            hi = i;
        }
    }
    let i = lo;
    let j = target - i;
    match (i > 0, j > 0) {
        (true, true) => get_a(i - 1).max(get_b(j - 1)),
        (true, false) => get_a(i - 1),
        (false, true) => get_b(j - 1),
        (false, false) => f64::NAN,
    }
}

/// Compute exact `(median, mad)` directly from an already-sorted finite slice `sorted` in
/// `O(log W)` time using the two-monotonic-halves property around the median!
#[inline]
fn exact_median_and_mad_from_sorted(sorted: &[f64]) -> (f64, f64) {
    let k = sorted.len();
    if k == 0 {
        return (f64::NAN, f64::NAN);
    }
    if k == 1 {
        return (sorted[0], 0.0);
    }
    let mid = k / 2;
    let median = if k & 1 == 1 {
        sorted[mid]
    } else {
        let a = sorted[mid - 1];
        let b = sorted[mid];
        a + 0.5 * (b - a)
    };
    let na = mid;
    let nb = k - mid;
    let get_a = |p: usize| median - sorted[mid - 1 - p];
    let get_b = |q: usize| sorted[mid + q] - median;
    let mad = if k & 1 == 1 {
        kth_of_two_sorted(na, nb, get_a, get_b, mid)
    } else {
        let lo = kth_of_two_sorted(na, nb, get_a, get_b, mid - 1);
        let hi = kth_of_two_sorted(na, nb, get_a, get_b, mid);
        lo + 0.5 * (hi - lo)
    };
    (median, mad)
}

/// Maintained sorted buffer backed by a flat `Vec<f64>` (for `W <= 1024`) or chunked sorted
/// blocks (for larger windows), supporting exact `O(log W)` median and MAD queries.
struct SortedWindowBuf {
    // 2-level sorted blocks (`block_cap = 256` -> small L1 memmoves even at W = 100_000).
    blocks: Vec<Vec<f64>>,
    len: usize,
}

impl SortedWindowBuf {
    const BLOCK_SPLIT: usize = 256;

    fn new() -> Self {
        Self {
            blocks: Vec::new(),
            len: 0,
        }
    }

    #[inline]
    fn find_block_for_insert(&self, x: f64) -> usize {
        // Binary search by each block's maximum element (`block.last()`).
        let mut lo = 0usize;
        let mut hi = self.blocks.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let last = *self.blocks[mid].last().unwrap();
            if last < x {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo == self.blocks.len() {
            lo.saturating_sub(1)
        } else {
            lo
        }
    }

    #[inline]
    fn insert(&mut self, x: f64) {
        if self.blocks.is_empty() {
            let mut b = Vec::with_capacity(Self::BLOCK_SPLIT);
            b.push(x);
            self.blocks.push(b);
            self.len = 1;
            return;
        }
        let b_idx = self.find_block_for_insert(x);
        let blk = &mut self.blocks[b_idx];
        let pos = blk.partition_point(|&v| v < x);
        blk.insert(pos, x);
        self.len += 1;
        if blk.len() >= Self::BLOCK_SPLIT {
            let right = blk.split_off(Self::BLOCK_SPLIT / 2);
            self.blocks.insert(b_idx + 1, right);
        }
    }

    #[inline]
    fn remove(&mut self, x: f64) {
        if self.blocks.is_empty() {
            return;
        }
        let b_idx = self.find_block_for_insert(x);
        let blk = &mut self.blocks[b_idx];
        let pos = blk.partition_point(|&v| v < x);
        if pos < blk.len() && blk[pos] == x {
            blk.remove(pos);
            self.len -= 1;
            if blk.is_empty() {
                self.blocks.remove(b_idx);
            }
        }
    }

    #[inline]
    fn get(&self, mut index: usize) -> f64 {
        for blk in &self.blocks {
            if index < blk.len() {
                return blk[index];
            }
            index -= blk.len();
        }
        f64::NAN
    }

    #[inline]
    fn median_and_mad(&self) -> (f64, f64) {
        let k = self.len;
        if k == 0 {
            return (f64::NAN, f64::NAN);
        }
        if self.blocks.len() == 1 {
            return exact_median_and_mad_from_sorted(&self.blocks[0]);
        }
        if k == 1 {
            return (self.get(0), 0.0);
        }
        let mid = k / 2;
        let median = if k & 1 == 1 {
            self.get(mid)
        } else {
            let a = self.get(mid - 1);
            let b = self.get(mid);
            a + 0.5 * (b - a)
        };
        let na = mid;
        let nb = k - mid;
        let get_a = |p: usize| median - self.get(mid - 1 - p);
        let get_b = |q: usize| self.get(mid + q) - median;
        let mad = if k & 1 == 1 {
            kth_of_two_sorted(na, nb, get_a, get_b, mid)
        } else {
            let lo = kth_of_two_sorted(na, nb, get_a, get_b, mid - 1);
            let hi = kth_of_two_sorted(na, nb, get_a, get_b, mid);
            lo + 0.5 * (hi - lo)
        };
        (median, mad)
    }
}

struct MadChunkOut<'a> {
    medians: &'a mut [f64],
    mads: &'a mut [f64],
    z_scores: &'a mut [f64],
    anomalies: &'a mut Vec<usize>,
}

fn mad_chunk(
    values: &[f64],
    window: usize,
    threshold_z: f64,
    start: usize,
    out: MadChunkOut<'_>,
) {
    let out_med = out.medians;
    let out_mad = out.mads;
    let out_z = out.z_scores;
    let out_anomalies = out.anomalies;
    let len = out_z.len();
    if len == 0 {
        return;
    }
    let valid_thresh = threshold_z.is_finite() && threshold_z >= 0.0;

    // Fast path for windows <= 255: single contiguous L1-resident `Vec<f64>`.
    if window < SortedWindowBuf::BLOCK_SPLIT {
        let mut sorted: Vec<f64> = Vec::with_capacity(window + 1);
        let warm_start = start.saturating_sub(window);
        for &v in &values[warm_start..start] {
            if v.is_finite() {
                let pos = sorted.partition_point(|&s| s < v);
                sorted.insert(pos, v);
            }
        }
        for offset in 0..len {
            let i = start + offset;
            if i >= window {
                let old = values[i - window];
                if old.is_finite() {
                    let pos = sorted.partition_point(|&s| s < old);
                    if pos < sorted.len() && sorted[pos] == old {
                        sorted.remove(pos);
                    }
                }
            }
            let x = values[i];
            if x.is_finite() {
                let pos = sorted.partition_point(|&s| s < x);
                sorted.insert(pos, x);
            }
            let (med, mad) = exact_median_and_mad_from_sorted(&sorted);
            let z = if !x.is_finite() || med.is_nan() {
                f64::NAN
            } else if mad == 0.0 {
                let diff = x - med;
                if diff == 0.0 {
                    0.0
                } else if diff > 0.0 {
                    f64::INFINITY
                } else {
                    f64::NEG_INFINITY
                }
            } else {
                MAD_CONSISTENCY_SCALE * (x - med) / mad
            };
            out_med[offset] = med;
            out_mad[offset] = mad;
            out_z[offset] = z;
            if valid_thresh && z.abs() > threshold_z {
                out_anomalies.push(i);
            }
        }
        return;
    }

    // General path for larger windows: 2-level sorted blocks.
    let mut buf = SortedWindowBuf::new();
    let warm_start = start.saturating_sub(window);
    for &v in &values[warm_start..start] {
        if v.is_finite() {
            buf.insert(v);
        }
    }
    for offset in 0..len {
        let i = start + offset;
        if i >= window {
            let old = values[i - window];
            if old.is_finite() {
                buf.remove(old);
            }
        }
        let x = values[i];
        if x.is_finite() {
            buf.insert(x);
        }
        let (med, mad) = buf.median_and_mad();
        let z = if !x.is_finite() || med.is_nan() {
            f64::NAN
        } else if mad == 0.0 {
            let diff = x - med;
            if diff == 0.0 {
                0.0
            } else if diff > 0.0 {
                f64::INFINITY
            } else {
                f64::NEG_INFINITY
            }
        } else {
            MAD_CONSISTENCY_SCALE * (x - med) / mad
        };
        out_med[offset] = med;
        out_mad[offset] = mad;
        out_z[offset] = z;
        if valid_thresh && z.abs() > threshold_z {
            out_anomalies.push(i);
        }
    }
}

/// Parallel rolling robust Median / `MAD` (Median Absolute Deviation) anomaly detector computing
/// `z_robust = 0.6745 * (x - median) / mad` with exact `O(log W)` two-sorted-halves MAD lookup.
pub fn detect_mad_anomalies(values: &[f64], window: usize, threshold_z: f64) -> MadAnomalyResult {
    let n = values.len();
    if n == 0 || window == 0 {
        return MadAnomalyResult {
            window,
            threshold_z,
            medians: vec![f64::NAN; n],
            mads: vec![f64::NAN; n],
            z_scores: vec![f64::NAN; n],
            anomaly_indices: Vec::new(),
        };
    }

    let mut medians = vec![f64::NAN; n];
    let mut mads = vec![f64::NAN; n];
    let mut z_scores = vec![f64::NAN; n];
    let mut anomaly_indices = Vec::new();

    let min_chunk = (window.saturating_mul(4)).max(16_384);
    let threads = worker_threads(n, min_chunk);

    if threads <= 1 {
        mad_chunk(
            values,
            window,
            threshold_z,
            0,
            MadChunkOut {
                medians: &mut medians,
                mads: &mut mads,
                z_scores: &mut z_scores,
                anomalies: &mut anomaly_indices,
            },
        );
    } else {
        let chunk_size = n.div_ceil(threads);
        let chunk_anomalies: Vec<Vec<usize>> = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(threads);
            let mut m_rest = medians.as_mut_slice();
            let mut d_rest = mads.as_mut_slice();
            let mut z_rest = z_scores.as_mut_slice();
            let mut start = 0usize;
            while start < n {
                let take = chunk_size.min(n - start);
                let (m_chunk, m_tail) = m_rest.split_at_mut(take);
                let (d_chunk, d_tail) = d_rest.split_at_mut(take);
                let (z_chunk, z_tail) = z_rest.split_at_mut(take);
                m_rest = m_tail;
                d_rest = d_tail;
                z_rest = z_tail;
                let chunk_start = start;
                handles.push(s.spawn(move || {
                    let mut local_anoms = Vec::new();
                    mad_chunk(
                        values,
                        window,
                        threshold_z,
                        chunk_start,
                        MadChunkOut {
                            medians: m_chunk,
                            mads: d_chunk,
                            z_scores: z_chunk,
                            anomalies: &mut local_anoms,
                        },
                    );
                    local_anoms
                }));
                start += take;
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("mad worker panicked"))
                .collect()
        });
        for mut a in chunk_anomalies {
            anomaly_indices.append(&mut a);
        }
    }

    MadAnomalyResult {
        window,
        threshold_z,
        medians,
        mads,
        z_scores,
        anomaly_indices,
    }
}

/// Output of `compute_distribution_drift` across two cohorts (`baseline` vs `current`).
#[derive(Debug, Clone)]
pub struct DistributionDriftResult {
    pub bins: usize,
    pub baseline_count: u64,
    pub current_count: u64,
    pub baseline_ignored: u64,
    pub current_ignored: u64,
    /// Population Stability Index: `sum_i (q_i - p_i) * ln(q_i / p_i)` (>= 0.0).
    pub psi: f64,
    /// Jensen-Shannon Divergence in bits (base-2 log), strictly in `[0.0, 1.0]`.
    pub jsd_bits: f64,
    /// Symmetric KL divergence: `0.5 * (KL(P || Q) + KL(Q || P))` in nats (>= 0.0).
    pub symmetric_kl: f64,
    /// Directed KL divergence `KL(baseline || current)` in nats (>= 0.0).
    pub kl_baseline_to_current: f64,
    /// Directed KL divergence `KL(current || baseline)` in nats (>= 0.0).
    pub kl_current_to_baseline: f64,
    /// Exact two-sample Kolmogorov-Smirnov statistic `sup_x |F_base(x) - F_curr(x)|` in `[0.0, 1.0]`.
    pub ks_statistic: f64,
    pub bin_edges: Vec<f64>,
    pub baseline_bin_counts: Vec<u64>,
    pub current_bin_counts: Vec<u64>,
}

impl DistributionDriftResult {
    pub fn to_json(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("bins".into(), JsonValue::Int(self.bins as i64));
        obj.insert(
            "baseline_count".into(),
            JsonValue::Int(self.baseline_count as i64),
        );
        obj.insert(
            "current_count".into(),
            JsonValue::Int(self.current_count as i64),
        );
        obj.insert(
            "baseline_ignored".into(),
            JsonValue::Int(self.baseline_ignored as i64),
        );
        obj.insert(
            "current_ignored".into(),
            JsonValue::Int(self.current_ignored as i64),
        );
        obj.insert("psi".into(), f64_to_json(self.psi));
        obj.insert("jsd_bits".into(), f64_to_json(self.jsd_bits));
        obj.insert("symmetric_kl".into(), f64_to_json(self.symmetric_kl));
        obj.insert(
            "kl_baseline_to_current".into(),
            f64_to_json(self.kl_baseline_to_current),
        );
        obj.insert(
            "kl_current_to_baseline".into(),
            f64_to_json(self.kl_current_to_baseline),
        );
        obj.insert("ks_statistic".into(), f64_to_json(self.ks_statistic));
        obj.insert(
            "bin_edges".into(),
            JsonValue::Array(self.bin_edges.iter().map(|&v| f64_to_json(v)).collect()),
        );
        obj.insert(
            "baseline_bin_counts".into(),
            JsonValue::Array(
                self.baseline_bin_counts
                    .iter()
                    .map(|&v| JsonValue::Int(v as i64))
                    .collect(),
            ),
        );
        obj.insert(
            "current_bin_counts".into(),
            JsonValue::Array(
                self.current_bin_counts
                    .iter()
                    .map(|&v| JsonValue::Int(v as i64))
                    .collect(),
            ),
        );
        JsonValue::Object(obj)
    }
}

/// Parallel sample-sort of `f64` values (using integer-order keys) for fast exact KS computation.
fn parallel_sort_finite_f64(src: &[f64]) -> Vec<f64> {
    let mut keys: Vec<u64> = Vec::with_capacity(src.len());
    for &v in src {
        if v.is_finite() {
            keys.push(f64_sort_key(v));
        }
    }
    let n = keys.len();
    let threads = worker_threads(n, 65_536);

    if threads <= 1 {
        keys.sort_unstable();
    } else {
        // Sample-split parallel sort: pick `threads - 1` evenly spaced splitters, bucket in parallel,
        // and sort each disjoint value-range bucket independently!
        let sample_count = (threads * 32).min(n);
        let stride = (n / sample_count).max(1);
        let mut samples: Vec<u64> = (0..sample_count).map(|i| keys[i * stride]).collect();
        samples.sort_unstable();
        let mut splitters: Vec<u64> = Vec::with_capacity(threads - 1);
        for t in 1..threads {
            splitters.push(samples[t * samples.len() / threads]);
        }

        let chunk_size = n.div_ceil(threads);
        let thread_buckets: Vec<Vec<Vec<u64>>> = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(threads);
            for chunk in keys.chunks(chunk_size) {
                let sp = &splitters;
                handles.push(s.spawn(move || {
                    let mut local: Vec<Vec<u64>> = (0..threads)
                        .map(|_| Vec::with_capacity(chunk.len() / threads + 32))
                        .collect();
                    for &k in chunk {
                        let b = sp.partition_point(|&s_val| s_val < k);
                        local[b].push(k);
                    }
                    local
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("ks sample-sort scatter panicked"))
                .collect()
        });

        let tb_ref = &thread_buckets;
        let sorted_buckets: Vec<Vec<f64>> = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(threads);
            for b in 0..threads {
                handles.push(s.spawn(move || {
                    let total: usize = tb_ref.iter().map(|tb| tb[b].len()).sum();
                    let mut bucket = Vec::with_capacity(total);
                    for tb in tb_ref {
                        bucket.extend_from_slice(&tb[b]);
                    }
                    bucket.sort_unstable();
                    bucket
                        .into_iter()
                        .map(|bits| {
                            let raw = if (bits >> 63) != 0 {
                                bits ^ (1u64 << 63)
                            } else {
                                !bits
                            };
                            f64::from_bits(raw)
                        })
                        .collect()
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("ks bucket sort worker panicked"))
                .collect()
        });

        let mut out = Vec::with_capacity(n);
        for mut b in sorted_buckets {
            out.append(&mut b);
        }
        return out;
    }

    // Invert `f64_sort_key` back to `f64`.
    keys.into_iter()
        .map(|bits| {
            let raw = if (bits >> 63) != 0 {
                bits ^ (1u64 << 63)
            } else {
                !bits
            };
            f64::from_bits(raw)
        })
        .collect()
}

/// Exact two-sample Kolmogorov-Smirnov statistic on two ascending finite slices with proper tie handling.
fn exact_ks_sorted(a: &[f64], b: &[f64]) -> f64 {
    let na = a.len();
    let nb = b.len();
    if na == 0 || nb == 0 {
        return f64::NAN;
    }
    let inv_a = 1.0 / (na as f64);
    let inv_b = 1.0 / (nb as f64);
    let mut i = 0usize;
    let mut j = 0usize;
    let mut max_diff = 0.0f64;

    while i < na || j < nb {
        let v = if i < na && j < nb {
            a[i].min(b[j])
        } else if i < na {
            a[i]
        } else {
            b[j]
        };
        while i < na && a[i] == v {
            i += 1;
        }
        while j < nb && b[j] == v {
            j += 1;
        }
        let diff = ((i as f64) * inv_a - (j as f64) * inv_b).abs();
        if diff > max_diff {
            max_diff = diff;
        }
    }
    max_diff.clamp(0.0, 1.0)
}

/// Parallel histogram count over finite elements in `sorted_vals` across equal-width `[lo, hi]`.
fn histogram_sorted_equal_width(sorted_vals: &[f64], lo: f64, hi: f64, bins: usize) -> Vec<u64> {
    let mut counts = vec![0u64; bins];
    if sorted_vals.is_empty() || bins == 0 {
        return counts;
    }
    if hi <= lo {
        counts[0] = sorted_vals.len() as u64;
        return counts;
    }
    let half_lo = 0.5 * lo;
    let half_span = 0.5 * hi - half_lo;
    let inv_half_width = (bins as f64) / half_span;
    let max_bin = bins - 1;
    let threads = worker_threads(sorted_vals.len(), 65_536);

    if threads <= 1 {
        for &v in sorted_vals {
            let idx = (((0.5 * v - half_lo) * inv_half_width) as usize).min(max_bin);
            counts[idx] += 1;
        }
        return counts;
    }

    let chunk_size = sorted_vals.len().div_ceil(threads);
    let partials: Vec<Vec<u64>> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(threads);
        for chunk in sorted_vals.chunks(chunk_size) {
            handles.push(s.spawn(move || {
                let mut local = vec![0u64; bins];
                for &v in chunk {
                    let idx = (((0.5 * v - half_lo) * inv_half_width) as usize).min(max_bin);
                    local[idx] += 1;
                }
                local
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().expect("drift histogram worker panicked"))
            .collect()
    });
    for p in partials {
        for b in 0..bins {
            counts[b] += p[b];
        }
    }
    counts
}

/// Exact distribution drift suite computing Population Stability Index (`PSI`), Jensen-Shannon
/// Divergence (`JSD`, in bits `0..=1`), Symmetric KL Divergence (`nats`), and exact two-sample
/// Kolmogorov-Smirnov (`KS`) statistic across two cohorts.
///
/// Non-finite values (`NaN`, `±Inf`) are filtered out and counted cleanly.
pub fn compute_distribution_drift(
    baseline: &[f64],
    current: &[f64],
    bins: usize,
) -> DistributionDriftResult {
    let (sorted_base, sorted_curr) = std::thread::scope(|s| {
        let hc = s.spawn(|| parallel_sort_finite_f64(current));
        let sb = parallel_sort_finite_f64(baseline);
        let sc = hc.join().expect("drift sort worker panicked");
        (sb, sc)
    });

    let base_count = sorted_base.len() as u64;
    let curr_count = sorted_curr.len() as u64;
    let base_ignored = (baseline.len() as u64).saturating_sub(base_count);
    let curr_ignored = (current.len() as u64).saturating_sub(curr_count);

    if base_count == 0 || curr_count == 0 || bins == 0 {
        return DistributionDriftResult {
            bins,
            baseline_count: base_count,
            current_count: curr_count,
            baseline_ignored: base_ignored,
            current_ignored: curr_ignored,
            psi: f64::NAN,
            jsd_bits: f64::NAN,
            symmetric_kl: f64::NAN,
            kl_baseline_to_current: f64::NAN,
            kl_current_to_baseline: f64::NAN,
            ks_statistic: if base_count == 0 || curr_count == 0 {
                f64::NAN
            } else {
                exact_ks_sorted(&sorted_base, &sorted_curr)
            },
            bin_edges: Vec::new(),
            baseline_bin_counts: Vec::new(),
            current_bin_counts: Vec::new(),
        };
    }

    let lo = sorted_base[0].min(sorted_curr[0]);
    let hi = (*sorted_base.last().unwrap()).max(*sorted_curr.last().unwrap());

    let (ks_statistic, (base_bins, curr_bins)) = std::thread::scope(|s| {
        let h_ks = s.spawn(|| exact_ks_sorted(&sorted_base, &sorted_curr));
        let h_cb = s.spawn(|| histogram_sorted_equal_width(&sorted_curr, lo, hi, bins));
        let bb = histogram_sorted_equal_width(&sorted_base, lo, hi, bins);
        let cb = h_cb.join().expect("drift curr hist worker panicked");
        let ks = h_ks.join().expect("drift ks worker panicked");
        (ks, (bb, cb))
    });

    let mut bin_edges = Vec::with_capacity(bins + 1);
    let half_step = if hi > lo {
        (0.5 * hi - 0.5 * lo) / (bins as f64)
    } else {
        0.0
    };
    for b in 0..=bins {
        bin_edges.push(if b == bins {
            hi
        } else {
            let delta = half_step * (b as f64);
            (lo + delta) + delta
        });
    }

    let inv_b = 1.0 / (base_count as f64);
    let inv_c = 1.0 / (curr_count as f64);

    // Exact unsmoothed JSD in bits [0.0, 1.0].
    let mut jsd_bits = 0.0f64;
    let mut active_bins = 0usize;
    for i in 0..bins {
        let p = (base_bins[i] as f64) * inv_b;
        let q = (curr_bins[i] as f64) * inv_c;
        if p == 0.0 && q == 0.0 {
            continue;
        }
        active_bins += 1;
        let m = 0.5 * (p + q);
        if p > 0.0 {
            jsd_bits += 0.5 * p * (p / m).log2();
        }
        if q > 0.0 {
            jsd_bits += 0.5 * q * (q / m).log2();
        }
    }
    jsd_bits = jsd_bits.clamp(0.0, 1.0);

    // Epsilon-smoothed renormalized distributions on active bins for Gibbs-safe KL & PSI.
    let mut psi = 0.0f64;
    let mut kl_p_to_q = 0.0f64;
    let mut kl_q_to_p = 0.0f64;
    if active_bins > 0 {
        let norm_p = 1.0 + (active_bins as f64) * DRIFT_EPSILON;
        let norm_q = 1.0 + (active_bins as f64) * DRIFT_EPSILON;
        for i in 0..bins {
            let p_raw = (base_bins[i] as f64) * inv_b;
            let q_raw = (curr_bins[i] as f64) * inv_c;
            if p_raw == 0.0 && q_raw == 0.0 {
                continue;
            }
            let p_s = (p_raw + DRIFT_EPSILON) / norm_p;
            let q_s = (q_raw + DRIFT_EPSILON) / norm_q;
            let ln_pq = (p_s / q_s).ln();
            kl_p_to_q += p_s * ln_pq;
            kl_q_to_p += q_s * (-ln_pq);
            psi += (q_s - p_s) * (-ln_pq);
        }
    }
    kl_p_to_q = kl_p_to_q.max(0.0);
    kl_q_to_p = kl_q_to_p.max(0.0);
    psi = psi.max(0.0);
    let symmetric_kl = 0.5 * (kl_p_to_q + kl_q_to_p);

    DistributionDriftResult {
        bins,
        baseline_count: base_count,
        current_count: curr_count,
        baseline_ignored: base_ignored,
        current_ignored: curr_ignored,
        psi,
        jsd_bits,
        symmetric_kl,
        kl_baseline_to_current: kl_p_to_q,
        kl_current_to_baseline: kl_q_to_p,
        ks_statistic,
        bin_edges,
        baseline_bin_counts: base_bins,
        current_bin_counts: curr_bins,
    }
}

// ═════════════════════════════════════════════════════════════════════════════════════════════════
// UNIT TESTS
// ═════════════════════════════════════════════════════════════════════════════════════════════════

#[cfg(test)]
mod tests {
    use super::*;

    fn approx_eq(a: f64, b: f64, tol: f64) -> bool {
        if a.is_nan() && b.is_nan() {
            return true;
        }
        if a.is_infinite() && b.is_infinite() && a.is_sign_positive() == b.is_sign_positive() {
            return true;
        }
        (a - b).abs() <= tol * (1.0 + a.abs().max(b.abs()))
    }

    #[test]
    fn unit_rolling_stats_and_minmax_basic_and_adversarial_scale() {
        // Large offset 1e9 + small variance tests cancellation immunity.
        let vals: Vec<f64> = (0..5000).map(|i| 1e9 + (i % 17) as f64).collect();
        let stats = rolling_sum_avg_std_f64(&vals, 32);
        let mm = rolling_min_max_f64(&vals, 32);
        assert_eq!(stats.len(), 5000);
        assert_eq!(mm.len(), 5000);

        for i in [0usize, 1, 31, 32, 4095, 4096, 4097, 4999] {
            let s_idx = (i + 1).saturating_sub(32);
            let slice = &vals[s_idx..=i];
            let sum: f64 = slice.iter().sum();
            let mean = sum / slice.len() as f64;
            let var = slice.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / slice.len() as f64;
            let min_v = slice.iter().copied().fold(f64::INFINITY, f64::min);
            let max_v = slice.iter().copied().fold(f64::NEG_INFINITY, f64::max);
            assert!(approx_eq(stats.sum[i], sum, 1e-11), "sum mismatch at {i}");
            assert!(approx_eq(stats.avg[i], mean, 1e-12), "avg mismatch at {i}");
            assert!(
                approx_eq(stats.stddev[i], var.sqrt(), 1e-9),
                "std mismatch at {i}: got {}, expected {}",
                stats.stddev[i],
                var.sqrt()
            );
            assert_eq!(mm.min[i], min_v);
            assert_eq!(mm.max[i], max_v);
        }
    }

    #[test]
    fn unit_rolling_spike_exit_and_inf_recovery() {
        let vals = vec![1e12, 1.0, 2.0, 3.0, 4.0, 5.0, f64::INFINITY, 10.0, 20.0, 30.0, 40.0];
        let r = rolling_sum_avg_std_f64(&vals, 4);
        // At index 4: window [1, 2, 3, 4], 1e12 just exited.
        assert!(approx_eq(r.sum[4], 10.0, 1e-12));
        assert!(approx_eq(r.avg[4], 2.5, 1e-12));
        assert!(approx_eq(r.stddev[4], (1.25f64).sqrt(), 1e-12));
        // At index 6: +Inf enters.
        assert!(r.sum[6].is_infinite() && r.sum[6].is_sign_positive());
        // At index 10: window [10, 20, 30, 40], +Inf exited cleanly with zero NaN poisoning!
        assert!(approx_eq(r.sum[10], 100.0, 1e-12));
        assert!(approx_eq(r.avg[10], 25.0, 1e-12));
        assert!(approx_eq(r.stddev[10], (125.0f64).sqrt(), 1e-12));
    }

    #[test]
    fn unit_partitioned_window_rank_ties_and_nans() {
        let keys = vec![1, 1, 1, 1, 2, 2, 2];
        let vals = vec![10.0, 5.0, 10.0, f64::NAN, -0.0, 0.0, 3.0];
        let res = partitioned_window_rank(&keys, &vals);

        // Partition 1 sorted: idx 1 (5.0), idx 0 (10.0), idx 2 (10.0), idx 3 (NaN)
        assert_eq!(res.row_number[1], 1);
        assert_eq!(res.rank[1], 1);
        assert_eq!(res.dense_rank[1], 1);
        assert!(res.lag[1].is_nan());
        assert_eq!(res.lead[1], 10.0);

        assert_eq!(res.row_number[0], 2);
        assert_eq!(res.rank[0], 2);
        assert_eq!(res.dense_rank[0], 2);

        assert_eq!(res.row_number[2], 3);
        assert_eq!(res.rank[2], 2);
        assert_eq!(res.dense_rank[2], 2);

        assert_eq!(res.row_number[3], 4);
        assert_eq!(res.rank[3], 4);
        assert_eq!(res.dense_rank[3], 3);
        assert!(res.lead[3].is_nan());

        // Partition 2: -0.0 and +0.0 tie!
        assert_eq!(res.rank[4], 1);
        assert_eq!(res.rank[5], 1);
        assert_eq!(res.dense_rank[6], 2);
        assert_eq!(res.rank[6], 3);
    }

    #[test]
    fn unit_cohort_retention_bit_sliced() {
        let entities = vec![0, 0, 0, u64::MAX, u64::MAX, 42, 42];
        let buckets = vec![0, 1, 3, 0, 2, 5, 64]; // 64 is out-of-range
        let res = compute_cohort_retention_u64(&entities, &buckets);
        assert_eq!(res.unique_entities, 3);
        assert_eq!(res.valid_events, 6);
        assert_eq!(res.ignored_out_of_range_events, 1);
        assert_eq!(res.cohort_sizes[0], 2);
        assert_eq!(res.counts[0][0], 2);
        assert_eq!(res.counts[0][1], 1);
        assert_eq!(res.counts[0][2], 1);
        assert_eq!(res.counts[0][3], 1);
        assert_eq!(res.cohort_sizes[5], 1);
        assert!(res.to_json().get("unique_entities").is_some());
    }

    #[test]
    fn unit_window_funnel_modes() {
        // Entity 1: A(0) -> B(10) -> D(15) -> C(20)
        // Entity 2: A(0) -> B(10) -> B(15) -> C(20)
        let eids = vec![1, 1, 1, 1, 2, 2, 2, 2];
        let ts = vec![0, 10, 15, 20, 0, 10, 15, 20];
        let masks = vec![1, 2, 8, 4, 1, 2, 2, 4];

        let r_std = compute_window_funnel(&eids, &ts, &masks, WindowFunnelConfig::new(4, 100));
        assert_eq!(r_std.step_reached_counts, vec![2, 2, 2, 0]);

        let r_order = compute_window_funnel(
            &eids,
            &ts,
            &masks,
            WindowFunnelConfig::new(4, 100).with_strict_order(true),
        );
        // Entity 1 stopped at B (D out of order), Entity 2 reaches C.
        assert_eq!(r_order.step_reached_counts, vec![2, 2, 1, 0]);

        let r_dedup = compute_window_funnel(
            &eids,
            &ts,
            &masks,
            WindowFunnelConfig::new(4, 100).with_strict_dedup(true),
        );
        // Entity 2 stopped at B (duplicate B), Entity 1 reaches C.
        assert_eq!(r_dedup.step_reached_counts, vec![2, 2, 1, 0]);
    }

    #[test]
    fn unit_asof_join_directions_and_tolerance() {
        let lk = vec![1, 1, 1, 2];
        let lt = vec![5, 15, 30, 10];
        let rk = vec![1, 1, 1];
        let rt = vec![10, 20, 25];

        let back = asof_join_columnar(&lk, &lt, &rk, &rt, AsofDirection::Backward, Some(6));
        assert_eq!(back.matched_right_indices, vec![None, Some(0), Some(2), None]);

        let fwd = asof_join_columnar(&lk, &lt, &rk, &rt, AsofDirection::Forward, Some(5));
        assert_eq!(fwd.matched_right_indices, vec![Some(0), Some(1), None, None]);

        let near = asof_join_columnar(&lk, &lt, &rk, &rt, AsofDirection::Nearest, None);
        // ts=15 is equidistant from 10 and 20 -> prefers Backward (idx 0)!
        assert_eq!(
            near.matched_right_indices,
            vec![Some(0), Some(0), Some(2), None]
        );
    }

    #[test]
    fn unit_pebay_moments_and_ols_parity() {
        let x: Vec<f64> = (0..10_000).map(|i| (i as f64) * 0.1 - 500.0).collect();
        let y: Vec<f64> = x.iter().map(|&v| 2.5 * v - 7.0).collect();
        let st = column_stats_simd(&x);
        assert_eq!(st.count, 10_000);
        let ols = ols_regression_simd(&x, &y);
        assert!(approx_eq(ols.slope, 2.5, 1e-12));
        assert!(approx_eq(ols.intercept, -7.0, 1e-12));
        assert!(approx_eq(ols.r_squared, 1.0, 1e-12));

        let cm = correlation_matrix_simd(&[&x, &y]);
        assert!(approx_eq(cm.pearson[0][1], 1.0, 1e-12));
        assert!(approx_eq(cm.ols[0][1].slope, 2.5, 1e-12));
        assert!(approx_eq(cm.ols[1][0].slope, 0.4, 1e-12));
    }

    #[test]
    fn unit_cusum_mad_and_drift_sanity() {
        let mut series = vec![10.0; 200];
        series.extend(vec![30.0; 200]);
        let cusum = detect_cusum_changepoints(&series, 2.0, 25.0);
        assert_eq!(cusum.changepoints.len(), 1);
        assert_eq!(cusum.changepoints[0].direction, ShiftDirection::Upward);
        assert_eq!(cusum.changepoints[0].estimated_onset_index, 200);

        let mut mad_data = vec![10.0, 11.0, 9.0, 10.5, 9.5, 10.2, 9.8, 10.0, 10.1, 9.9];
        mad_data.push(100.0);
        let mad = detect_mad_anomalies(&mad_data, 11, 3.5);
        assert_eq!(mad.anomaly_indices, vec![10]);

        let a: Vec<f64> = (0..1000).map(|i| i as f64 / 1000.0).collect();
        let d_same = compute_distribution_drift(&a, &a, 20);
        assert_eq!(d_same.ks_statistic, 0.0);
        assert_eq!(d_same.jsd_bits, 0.0);
        assert_eq!(d_same.psi, 0.0);

        let b: Vec<f64> = (0..1000).map(|i| 10.0 + i as f64 / 1000.0).collect();
        let d_disjoint = compute_distribution_drift(&a, &b, 20);
        assert!(approx_eq(d_disjoint.ks_statistic, 1.0, 1e-12));
        assert!(approx_eq(d_disjoint.jsd_bits, 1.0, 1e-12));
        assert!(d_disjoint.psi > 5.0);
    }
}
