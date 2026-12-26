//! Pure-Rust **PGM-Index** (`ε`-Bounded Piecewise-Linear Geometric Model,
//! Ferragina & Vinciguerra, VLDB 2020) with exact `i128` shrinking-cone convex
//! hull construction, multi-level recursive index hierarchy, branchless L1
//! binary search, conservative zero-key-access range windows, and CRC32C-checked
//! `PGM1` binary serialization.
//!
//! # Guarantees
//! - **Exactness:** For any non-decreasing `sorted_keys: &[i64]` (including
//!   arbitrary duplicates, negative values, and `i64::MIN..=i64::MAX`),
//!   [`PgmIndex::lower_bound`] returns the exact `sorted_keys.partition_point(|&x| x < key)`
//!   and [`PgmIndex::range_bounds`] returns the exact `[start, end)` half-open
//!   slice of all rows with `lo_key <= k <= hi_key`.
//! - **Zero-Key-Access Range Window:** [`PgmIndex::approx_range_window`]
//!   computes a guaranteed-sound conservative `[min_row, max_row)` window
//!   covering EVERY row in `[lo_key, hi_key]` **without reading `sorted_keys`**,
//!   allowing `.ctseg` scans to skip non-matching Zstd tiles before
//!   decompression.
//! - **Corruption Resilience:** [`PgmIndex::from_bytes`] verifies `PGM1` magic,
//!   CRC32C, strict key monotonicity, finite non-negative slopes, and bounded
//!   segment counts before allocating — never panics or OOMs on corrupt bytes.

use std::cmp::Ordering;

use crate::crypto::crc32c::crc32c;
use crate::error::{DbError, Result};

const PGM_MAGIC: &[u8; 4] = b"PGM1";
const PGM_VERSION: u32 = 1;
const PGM_HEADER_LEN: usize = 48;
const PGM_FOOTER_LEN: usize = 4;
const PGM_SEGMENT_BYTES: usize = 24;
const MAX_PGM_EPSILON: usize = 1_000_000;
const MAX_PGM_LEVELS: usize = 32;
/// Stop building recursive upper levels once a level fits in `<= 16` segments
/// (`<= 384 B`, searched in at most 4 branchless steps in L1 cache).
const TOP_LEVEL_MAX_SEGMENTS: usize = 16;

/// Single linear piece `pos(k) = intercept + floor((k - first_key) * slope)`
/// covering keys in `[first_key, next_segment.first_key)`.
#[derive(Debug, Clone, Copy, PartialEq)]
#[repr(C)]
pub struct PgmSegment {
    pub first_key: i64,
    pub slope: f64,
    pub intercept: i64,
}

impl PgmSegment {
    /// Raw integer prediction for `key >= self.first_key`.
    /// Monotonically non-decreasing in `key` because `self.slope >= 0.0` and
    /// `key.wrapping_sub(self.first_key) as u64` is exact across `i64::MIN..=i64::MAX`.
    #[inline(always)]
    pub(crate) fn predict_raw(&self, key: i64) -> i64 {
        let dx = key.wrapping_sub(self.first_key) as u64;
        let prod = (dx as f64) * self.slope;
        let delta = if !prod.is_finite() || prod <= 0.0 {
            0i64
        } else if prod >= (i64::MAX as f64) {
            i64::MAX
        } else {
            prod as i64
        };
        self.intercept.saturating_add(delta)
    }

    #[inline(always)]
    fn predict_clamped(&self, key: i64, upper_cap: usize) -> usize {
        let raw = self.predict_raw(key);
        if raw <= 0 {
            0
        } else {
            (raw as usize).min(upper_cap)
        }
    }
}

/// Multi-level `ε`-bounded Piecewise-Linear Geometric Index over sorted `i64` keys.
#[derive(Debug, Clone, PartialEq)]
pub struct PgmIndex {
    n: usize,
    epsilon: usize,
    epsilon_recursive: usize,
    min_key: i64,
    max_key: i64,
    /// `levels[0]` = base level covering `sorted_keys`;
    /// `levels[levels.len() - 1]` = top level (`<= 16` segments).
    levels: Vec<Vec<PgmSegment>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HullPoint {
    x: i128,
    y: i128,
}

impl HullPoint {
    #[inline(always)]
    const fn new(x: i128, y: i128) -> Self {
        Self { x, y }
    }
}

/// Exact overflow-free sign of 2D cross product `(b - a) x (c - a)`:
/// returns `Greater` for CCW / left turn (steeper slope), `Less` for CW / right turn.
#[inline(always)]
fn orient(a: HullPoint, b: HullPoint, c: HullPoint) -> Ordering {
    let ux = b.x - a.x;
    let uy = b.y - a.y;
    let vx = c.x - a.x;
    let vy = c.y - a.y;
    if let (Some(lhs), Some(rhs)) = (ux.checked_mul(vy), uy.checked_mul(vx)) {
        lhs.cmp(&rhs)
    } else {
        cmp_i128_products(ux, vy, uy, vx)
    }
}

/// Exact comparison of `a * b` vs `c * d` in signed 256-bit arithmetic (cold fallback
/// triggered only if `|dx * dy|` ever exceeds `i128::MAX`).
#[cold]
fn cmp_i128_products(a: i128, b: i128, c: i128, d: i128) -> Ordering {
    #[inline]
    fn signed_mul_256(x: i128, y: i128) -> (bool, u128, u128) {
        if x == 0 || y == 0 {
            return (false, 0, 0);
        }
        let neg = (x < 0) ^ (y < 0);
        let ax = x.unsigned_abs();
        let ay = y.unsigned_abs();
        let x_lo = ax & 0xFFFF_FFFF_FFFF_FFFF;
        let x_hi = ax >> 64;
        let y_lo = ay & 0xFFFF_FFFF_FFFF_FFFF;
        let y_hi = ay >> 64;

        let p0 = x_lo * y_lo;
        let p1 = x_lo * y_hi;
        let p2 = x_hi * y_lo;
        let p3 = x_hi * y_hi;

        let mid = (p0 >> 64) + (p1 & 0xFFFF_FFFF_FFFF_FFFF) + (p2 & 0xFFFF_FFFF_FFFF_FFFF);
        let lo = (p0 & 0xFFFF_FFFF_FFFF_FFFF) | (mid << 64);
        let hi = p3 + (p1 >> 64) + (p2 >> 64) + (mid >> 64);
        (neg, hi, lo)
    }

    let (neg_l, hi_l, lo_l) = signed_mul_256(a, b);
    let (neg_r, hi_r, lo_r) = signed_mul_256(c, d);
    match (neg_l, neg_r) {
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        (false, false) => (hi_l, lo_l).cmp(&(hi_r, lo_r)),
        (true, true) => (hi_r, lo_r).cmp(&(hi_l, lo_l)),
    }
}

/// Exact `O(N)` O'Rourke / Ferragina-Vinciguerra shrinking-cone convex-hull builder.
struct OptimalPlaBuilder {
    eps: i128,
    points_in_hull: usize,
    first_x: i64,
    first_y: i128,
    r0: HullPoint,
    r1: HullPoint,
    r2: HullPoint,
    r3: HullPoint,
    lower: Vec<HullPoint>,
    upper: Vec<HullPoint>,
    lower_start: usize,
    upper_start: usize,
}

impl OptimalPlaBuilder {
    fn new(epsilon: usize) -> Self {
        let z = HullPoint::new(0, 0);
        Self {
            eps: epsilon as i128,
            points_in_hull: 0,
            first_x: 0,
            first_y: 0,
            r0: z,
            r1: z,
            r2: z,
            r3: z,
            lower: Vec::with_capacity(64),
            upper: Vec::with_capacity(64),
            lower_start: 0,
            upper_start: 0,
        }
    }

    #[inline]
    fn reset(&mut self) {
        self.points_in_hull = 0;
        self.lower.clear();
        self.upper.clear();
        self.lower_start = 0;
        self.upper_start = 0;
    }

    /// Try to add strictly increasing `(x, y)` to the current segment.
    /// Returns `true` if accepted, `false` if infeasible (caller should finalize
    /// the current segment and re-add `(x, y)` to a fresh segment).
    #[inline]
    fn add_point(&mut self, x: i64, y: usize) -> bool {
        let xi = x as i128;
        let yi = y as i128;
        let p_minus = HullPoint::new(xi, yi - self.eps);
        let p_plus = HullPoint::new(xi, yi + self.eps);

        if self.points_in_hull == 0 {
            self.first_x = x;
            self.first_y = yi;
            self.r0 = p_minus;
            self.r1 = p_plus;
            self.points_in_hull = 1;
            return true;
        }

        if self.points_in_hull == 1 {
            self.r2 = p_plus;
            self.r3 = p_minus;
            self.lower.clear();
            self.upper.clear();
            self.lower.push(self.r0);
            self.lower.push(self.r3);
            self.upper.push(self.r1);
            self.upper.push(self.r2);
            self.lower_start = 0;
            self.upper_start = 0;
            self.points_in_hull = 2;
            return true;
        }

        // Feasibility check against the shrinking cone [L_min (r1->r3), L_max (r0->r2)].
        let min_feasible = orient(self.r1, self.r3, p_plus) != Ordering::Less;
        let max_feasible = orient(self.r0, self.r2, p_minus) != Ordering::Greater;
        if !min_feasible || !max_feasible {
            return false;
        }

        // Tighten L_min if p_minus lies strictly above current L_min (r1 -> r3).
        if orient(self.r1, self.r3, p_minus) == Ordering::Greater {
            while self.upper_start + 1 < self.upper.len()
                && orient(
                    self.upper[self.upper_start],
                    p_minus,
                    self.upper[self.upper_start + 1],
                ) != Ordering::Greater
            {
                self.upper_start += 1;
            }
            self.r1 = self.upper[self.upper_start];
            self.r3 = p_minus;

            while self.lower.len() - self.lower_start >= 2 {
                let n = self.lower.len();
                if orient(self.lower[n - 2], self.lower[n - 1], p_minus) != Ordering::Less {
                    self.lower.pop();
                } else {
                    break;
                }
            }
            self.lower.push(p_minus);
        }

        // Tighten L_max if p_plus lies strictly below current L_max (r0 -> r2).
        if orient(self.r0, self.r2, p_plus) == Ordering::Less {
            while self.lower_start + 1 < self.lower.len()
                && orient(
                    self.lower[self.lower_start],
                    p_plus,
                    self.lower[self.lower_start + 1],
                ) != Ordering::Less
            {
                self.lower_start += 1;
            }
            self.r0 = self.lower[self.lower_start];
            self.r2 = p_plus;

            while self.upper.len() - self.upper_start >= 2 {
                let n = self.upper.len();
                if orient(self.upper[n - 2], self.upper[n - 1], p_plus) != Ordering::Greater {
                    self.upper.pop();
                } else {
                    break;
                }
            }
            self.upper.push(p_plus);
        }

        self.points_in_hull += 1;
        true
    }

    /// Finalize the current cone into a [`PgmSegment`] with `slope >= 0.0`.
    /// Uses `first_x`-shifted coordinates before `f64` conversion so clustered
    /// 64-bit timestamps (e.g. `1.7e18` ns) retain full 53-bit mantissa precision.
    fn finish_segment(&self) -> PgmSegment {
        debug_assert!(self.points_in_hull >= 1);
        if self.points_in_hull == 1 {
            return PgmSegment {
                first_key: self.first_x,
                slope: 0.0,
                intercept: self.first_y as i64,
            };
        }

        let x0_base = self.first_x as i128;
        let r0x = (self.r0.x - x0_base) as f64;
        let r0y = self.r0.y as f64;
        let r1x = (self.r1.x - x0_base) as f64;
        let r1y = self.r1.y as f64;

        let d0x = (self.r2.x - self.r0.x) as f64;
        let d0y = (self.r2.y - self.r0.y) as f64;
        let d1x = (self.r3.x - self.r1.x) as f64;
        let d1y = (self.r3.y - self.r1.y) as f64;

        let slope_max = if d0x > 0.0 { d0y / d0x } else { 0.0 };
        let slope_min = if d1x > 0.0 { d1y / d1x } else { 0.0 };

        // Clamp negative lower slope to 0.0 so the chosen line stays inside
        // [slope_min, slope_max] while guaranteeing monotone non-decreasing predictions.
        let s_hi = if slope_max.is_finite() {
            slope_max.max(0.0)
        } else {
            0.0
        };
        let s_lo = if slope_min.is_finite() {
            slope_min.max(0.0).min(s_hi)
        } else {
            0.0
        };
        let slope = 0.5 * (s_lo + s_hi);

        // Compute intersection apex of L_max (r0->r2) and L_min (r1->r3) in shifted coords.
        let denom = d0x * d1y - d0y * d1x;
        let b_f64 = if denom.is_finite() && denom.abs() > 1e-18 {
            let num = (r1x - r0x) * d1y - (r1y - r0y) * d1x;
            let t = num / denom;
            let ox = r0x + t * d0x;
            let oy = r0y + t * d0y;
            let candidate = oy - slope * ox;
            if candidate.is_finite() {
                candidate
            } else {
                0.5 * ((r0y - slope * r0x) + (r1y - slope * r1x))
            }
        } else {
            // Parallel supporting lines: midpoint of their intercepts at dx = 0.
            0.5 * ((r0y - slope * r0x) + (r1y - slope * r1x))
        };

        let intercept = if b_f64.is_finite() {
            b_f64.round().clamp(i64::MIN as f64, i64::MAX as f64) as i64
        } else {
            self.first_y as i64
        };

        PgmSegment {
            first_key: self.first_x,
            slope: if slope.is_finite() && slope >= 0.0 {
                slope
            } else {
                0.0
            },
            intercept,
        }
    }
}

/// Evaluate the signed error range `(min_err, max_err)` where `err = pred(x) - y`
/// across a sequence of `(x, y)` control points covered by `seg`.
#[inline]
fn segment_error_bounds<I>(seg: &PgmSegment, iter: I) -> (i128, i128)
where
    I: Iterator<Item = (i64, usize)>,
{
    let mut min_err = i128::MAX;
    let mut max_err = i128::MIN;
    for (x, y) in iter {
        let err = (seg.predict_raw(x) as i128) - (y as i128);
        if err < min_err {
            min_err = err;
        }
        if err > max_err {
            max_err = err;
        }
    }
    (min_err, max_err)
}

/// Try to emit `seg` for control points yielded by `make_iter()`; adjusts `intercept`
/// in O(1) if rounding shifted the segment off-center, and falls back to exact splitting
/// ONLY if extreme `f64` precision loss prevents a single segment from achieving `<= eps`.
fn emit_verified_segment<F, I>(
    mut seg: PgmSegment,
    epsilon: usize,
    make_iter: F,
    out: &mut Vec<PgmSegment>,
) where
    F: Fn() -> I,
    I: Iterator<Item = (i64, usize)>,
{
    let eps = epsilon as i128;
    let (min_err, max_err) = segment_error_bounds(&seg, make_iter());
    if min_err >= -eps && max_err <= eps {
        out.push(seg);
        return;
    }

    // Fast O(1) recentering when total span `max_err - min_err <= 2 * eps`.
    if max_err - min_err <= 2 * eps {
        let shift = (min_err + max_err).div_euclid(2);
        let cand = seg.intercept.saturating_sub(shift as i64);
        let adjusted = PgmSegment {
            intercept: cand,
            ..seg
        };
        let (mn2, mx2) = segment_error_bounds(&adjusted, make_iter());
        if mn2 >= -eps && mx2 <= eps {
            out.push(adjusted);
            return;
        }
        for delta in [-1i64, 1i64] {
            let adj2 = PgmSegment {
                intercept: cand.saturating_add(delta),
                ..seg
            };
            let (mn3, mx3) = segment_error_bounds(&adj2, make_iter());
            if mn3 >= -eps && mx3 <= eps {
                out.push(adj2);
                return;
            }
        }
        seg = adjusted;
    }

    // Cold path: extreme 64-bit dynamic range caused `f64` slope rounding > eps.
    // Collect just this segment's control points and recursively split until exact.
    let pts: Vec<(i64, usize)> = make_iter().collect();
    split_and_emit_exact(&pts, epsilon, seg, out);
}

#[cold]
fn split_and_emit_exact(
    pts: &[(i64, usize)],
    epsilon: usize,
    _failed: PgmSegment,
    out: &mut Vec<PgmSegment>,
) {
    if pts.is_empty() {
        return;
    }
    if pts.len() == 1 {
        out.push(PgmSegment {
            first_key: pts[0].0,
            slope: 0.0,
            intercept: pts[0].1 as i64,
        });
        return;
    }
    let eps = epsilon as i128;
    if pts.len() == 2 {
        let (x0, y0) = pts[0];
        let (x1, y1) = pts[1];
        let dx = (x1.wrapping_sub(x0) as u64) as f64;
        let dy = (y1.saturating_sub(y0)) as f64;
        let base_slope = if dx > 0.0 { (dy / dx).max(0.0) } else { 0.0 };
        for s in [base_slope, base_slope.next_up(), base_slope.next_down().max(0.0)] {
            if !s.is_finite() || s < 0.0 {
                continue;
            }
            let cand = PgmSegment {
                first_key: x0,
                slope: s,
                intercept: y0 as i64,
            };
            let err1 = (cand.predict_raw(x1) as i128) - (y1 as i128);
            if err1.abs() <= eps {
                out.push(cand);
                return;
            }
        }
        // Fallback: two exact single-point segments.
        out.push(PgmSegment {
            first_key: x0,
            slope: 0.0,
            intercept: y0 as i64,
        });
        out.push(PgmSegment {
            first_key: x1,
            slope: 0.0,
            intercept: y1 as i64,
        });
        return;
    }

    let mid = pts.len() / 2;
    for half in [&pts[..mid], &pts[mid..]] {
        let mut builder = OptimalPlaBuilder::new(epsilon);
        let mut all_ok = true;
        for &(x, y) in half {
            if !builder.add_point(x, y) {
                all_ok = false;
                break;
            }
        }
        if all_ok {
            let seg = builder.finish_segment();
            let (mn, mx) = segment_error_bounds(&seg, half.iter().copied());
            if mn >= -eps && mx <= eps {
                out.push(seg);
                continue;
            }
            if mx - mn <= 2 * eps {
                let shift = (mn + mx).div_euclid(2);
                let adj = PgmSegment {
                    intercept: seg.intercept.saturating_sub(shift as i64),
                    ..seg
                };
                let (mn2, mx2) = segment_error_bounds(&adj, half.iter().copied());
                if mn2 >= -eps && mx2 <= eps {
                    out.push(adj);
                    continue;
                }
            }
            split_and_emit_exact(half, epsilon, seg, out);
        } else {
            // Re-run PLA cleanly on this half slice.
            build_segments_from_slice(half, epsilon, out);
        }
    }
}

fn build_segments_from_slice(pts: &[(i64, usize)], epsilon: usize, out: &mut Vec<PgmSegment>) {
    let mut builder = OptimalPlaBuilder::new(epsilon);
    let mut start = 0usize;
    for (i, &(x, y)) in pts.iter().enumerate() {
        if !builder.add_point(x, y) {
            let seg = builder.finish_segment();
            let slice = &pts[start..i];
            emit_verified_segment(seg, epsilon, || slice.iter().copied(), out);
            builder.reset();
            start = i;
            let ok = builder.add_point(x, y);
            debug_assert!(ok);
        }
    }
    if builder.points_in_hull > 0 {
        let seg = builder.finish_segment();
        let slice = &pts[start..];
        emit_verified_segment(seg, epsilon, || slice.iter().copied(), out);
    }
}

/// Exact slice-bounded control-point iterator over the canonical control points
/// of a sorted `i64` slice (handles arbitrary duplicates with exact step transitions).
///
/// For each maximal run of equal key `u` spanning `[a, b]` (inclusive):
/// - Yields `(u, a)`
/// - If `b > a` (duplicates exist) and `u < i64::MAX` and the next run in the full
///   `keys` slice does NOT start at `u + 1`, yields `(u + 1, b + 1)`.
///
/// Properties:
/// 1. Strictly increasing `x` coordinates.
/// 2. Non-decreasing `y` coordinates, with `y == partition_point(k < x)`.
/// 3. For every gap `p_t < k < p_{t+1}`, `y_{t+1} - y_t <= 1`, guaranteeing
///    exact `ε`-bounded lower-bound bracketing for ALL existent and non-existent
///    keys across `i64::MIN..=i64::MAX`.
struct FullContextControlPointIter<'a> {
    keys: &'a [i64],
    pos: usize,
    end: usize,
    pending_after_dup: Option<(i64, usize)>,
}

impl<'a> FullContextControlPointIter<'a> {
    #[inline]
    fn new(keys: &'a [i64], start: usize, end: usize) -> Self {
        let clamped_end = end.min(keys.len());
        Self {
            keys,
            pos: start.min(clamped_end),
            end: clamped_end,
            pending_after_dup: None,
        }
    }
}

impl Iterator for FullContextControlPointIter<'_> {
    type Item = (i64, usize);

    #[inline]
    fn next(&mut self) -> Option<(i64, usize)> {
        if let Some(pt) = self.pending_after_dup.take() {
            return Some(pt);
        }
        if self.pos >= self.end {
            return None;
        }
        let a = self.pos;
        // SAFETY: `new` clamps `self.end <= self.keys.len()`, and the check above guarantees
        // `a = self.pos < self.end <= self.keys.len()`.
        let u = unsafe { *self.keys.get_unchecked(a) };
        let mut next_pos = a + 1;
        while next_pos < self.end {
            // SAFETY: loop condition guarantees `next_pos < self.end <= self.keys.len()`.
            if unsafe { *self.keys.get_unchecked(next_pos) } != u {
                break;
            }
            next_pos += 1;
        }
        let b = next_pos - 1;
        self.pos = next_pos;
        if b > a && u < i64::MAX {
            let next_starts_at_u_plus_1 = if next_pos < self.keys.len() {
                // SAFETY: guarded by `next_pos < self.keys.len()` immediately above.
                unsafe { *self.keys.get_unchecked(next_pos) == u + 1 }
            } else {
                false
            };
            if !next_starts_at_u_plus_1 {
                self.pending_after_dup = Some((u + 1, b + 1));
            }
        }
        Some((u, a))
    }
}

/// Build base PGM segments using [`FullContextControlPointIter`] for exact boundary
/// verification with zero per-key heap allocations.
fn build_base_level_exact(sorted_keys: &[i64], epsilon: usize) -> Vec<PgmSegment> {
    let n = sorted_keys.len();
    if n == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity((n / (epsilon.max(1) * 2)).clamp(1, 65_536));
    let mut builder = OptimalPlaBuilder::new(epsilon);

    let mut seg_lead_pt: Option<(i64, usize)> = None;
    let mut seg_key_start: usize = 0;
    let mut seg_key_end: usize = 0;

    let mut pos = 0usize;
    while pos < n {
        let a = pos;
        let u = sorted_keys[a];
        let mut next_pos = a + 1;
        while next_pos < n && sorted_keys[next_pos] == u {
            next_pos += 1;
        }
        let b = next_pos - 1;

        if !builder.add_point(u, a) {
            let seg = builder.finish_segment();
            let lead = seg_lead_pt;
            let ks = seg_key_start;
            let ke = seg_key_end;
            emit_verified_segment(
                seg,
                epsilon,
                || lead.into_iter().chain(FullContextControlPointIter::new(sorted_keys, ks, ke)),
                &mut out,
            );
            builder.reset();
            seg_lead_pt = None;
            seg_key_start = a;
            let ok = builder.add_point(u, a);
            debug_assert!(ok);
        }

        let emit_after_dup =
            b > a && u < i64::MAX && !(next_pos < n && sorted_keys[next_pos] == u + 1);
        if emit_after_dup {
            let pt2 = (u + 1, b + 1);
            if !builder.add_point(pt2.0, pt2.1) {
                let seg = builder.finish_segment();
                let lead = seg_lead_pt;
                let ks = seg_key_start;
                let ke = a;
                let trail = Some((u, a));
                emit_verified_segment(
                    seg,
                    epsilon,
                    || {
                        lead.into_iter()
                            .chain(FullContextControlPointIter::new(sorted_keys, ks, ke))
                            .chain(trail)
                    },
                    &mut out,
                );
                builder.reset();
                seg_lead_pt = Some(pt2);
                seg_key_start = next_pos;
                seg_key_end = next_pos;
                let ok = builder.add_point(pt2.0, pt2.1);
                debug_assert!(ok);
            } else {
                seg_key_end = next_pos;
            }
        } else {
            seg_key_end = next_pos;
        }

        pos = next_pos;
    }

    if builder.points_in_hull > 0 {
        let seg = builder.finish_segment();
        let lead = seg_lead_pt;
        let ks = seg_key_start;
        let ke = seg_key_end;
        emit_verified_segment(
            seg,
            epsilon,
            || lead.into_iter().chain(FullContextControlPointIter::new(sorted_keys, ks, ke)),
            &mut out,
        );
    }

    out
}

/// Build an upper recursive PGM level over strictly increasing `prev_level[i].first_key`.
fn build_upper_level(prev_level: &[PgmSegment], epsilon: usize) -> Vec<PgmSegment> {
    let m = prev_level.len();
    if m == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity((m / (epsilon.max(1) * 2)).max(1));
    let mut builder = OptimalPlaBuilder::new(epsilon);
    let mut start = 0usize;

    for (i, s) in prev_level.iter().enumerate() {
        if !builder.add_point(s.first_key, i) {
            let seg = builder.finish_segment();
            let ks = start;
            let ke = i;
            emit_verified_segment(
                seg,
                epsilon,
                || (ks..ke).map(|idx| (prev_level[idx].first_key, idx)),
                &mut out,
            );
            builder.reset();
            start = i;
            let ok = builder.add_point(s.first_key, i);
            debug_assert!(ok);
        }
    }

    if builder.points_in_hull > 0 {
        let seg = builder.finish_segment();
        let ks = start;
        let ke = m;
        emit_verified_segment(
            seg,
            epsilon,
            || (ks..ke).map(|idx| (prev_level[idx].first_key, idx)),
            &mut out,
        );
    }

    out
}

/// Branchless lower_bound (`partition_point(|&x| x < key)`) over `slice`.
/// Compiles to branchless `cmp` + `csel` / `cmov` instructions with zero branch mispredicts.
#[inline(always)]
fn branchless_lower_bound_i64(slice: &[i64], key: i64) -> usize {
    let mut base = 0usize;
    let mut len = slice.len();
    while len > 1 {
        let half = len >> 1;
        let mid = base + half;
        // SAFETY: `len > 1 => 0 < half < len => mid < base + len <= slice.len()`.
        let v = unsafe { *slice.get_unchecked(mid) };
        if v < key {
            base = mid;
        }
        len -= half;
    }
    // SAFETY: when `len == 1`, loop invariant maintains `base + len <= slice.len()`, so `base < slice.len()`.
    if len == 1 && unsafe { *slice.get_unchecked(base) } < key {
        base + 1
    } else {
        base
    }
}

/// Branchless search returning the largest `idx` in `lo..=hi_incl` such that
/// `segs[idx].first_key <= key`. Precondition: `lo <= hi_incl < segs.len()` and
/// `segs[lo].first_key <= key`.
#[inline(always)]
fn branchless_last_le_segment(
    segs: &[PgmSegment],
    lo: usize,
    hi_incl: usize,
    key: i64,
) -> usize {
    let mut base = lo;
    let mut len = hi_incl - lo + 1;
    while len > 1 {
        let half = len >> 1;
        let mid = base + half;
        // SAFETY: `mid < base + len <= hi_incl + 1 <= segs.len()`.
        let fk = unsafe { segs.get_unchecked(mid).first_key };
        if fk <= key {
            base = mid;
        }
        len -= half;
    }
    base
}

impl PgmIndex {
    /// Build an optimal multi-level `ε`-bounded PGM-Index over non-decreasing `sorted_keys`.
    ///
    /// - `epsilon` is clamped to `1..=1_000_000`.
    /// - Runs in `O(N)` time using exact `i128` shrinking-cone convex hulls.
    /// - Handles empty slices, single keys, heavy duplicates, negative keys, and
    ///   full `i64::MIN..=i64::MAX` spans without overflow.
    pub fn build(sorted_keys: &[i64], epsilon: usize) -> Self {
        let eps = epsilon.clamp(1, MAX_PGM_EPSILON);
        let eps_rec = eps.clamp(1, 4);
        let n = sorted_keys.len();
        if n == 0 {
            return Self {
                n: 0,
                epsilon: eps,
                epsilon_recursive: eps_rec,
                min_key: 0,
                max_key: 0,
                levels: Vec::new(),
            };
        }
        debug_assert!(
            sorted_keys.windows(2).all(|w| w[0] <= w[1]),
            "PgmIndex::build requires sorted_keys to be monotonically non-decreasing"
        );
        let min_key = sorted_keys[0];
        let max_key = sorted_keys[n - 1];

        let mut levels: Vec<Vec<PgmSegment>> = Vec::with_capacity(4);
        let base = build_base_level_exact(sorted_keys, eps);
        levels.push(base);

        while levels.len() < MAX_PGM_LEVELS {
            let prev = levels.last().unwrap();
            if prev.len() <= TOP_LEVEL_MAX_SEGMENTS {
                break;
            }
            let next = build_upper_level(prev, eps_rec);
            if next.len() >= prev.len() {
                break;
            }
            levels.push(next);
        }

        Self {
            n,
            epsilon: eps,
            epsilon_recursive: eps_rec,
            min_key,
            max_key,
            levels,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.n
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    #[inline]
    pub fn epsilon(&self) -> usize {
        self.epsilon
    }

    #[inline]
    pub fn min_key(&self) -> Option<i64> {
        (self.n > 0).then_some(self.min_key)
    }

    #[inline]
    pub fn max_key(&self) -> Option<i64> {
        (self.n > 0).then_some(self.max_key)
    }

    #[inline]
    pub fn num_levels(&self) -> usize {
        self.levels.len()
    }

    #[inline]
    pub fn base_segment_count(&self) -> usize {
        self.levels.first().map_or(0, Vec::len)
    }

    #[inline]
    pub fn segment_count(&self) -> usize {
        self.levels.iter().map(Vec::len).sum()
    }

    /// Approximate in-memory footprint in bytes (struct + all segment arrays).
    #[inline]
    pub fn size_in_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.levels.len() * std::mem::size_of::<Vec<PgmSegment>>()
            + self.segment_count() * std::mem::size_of::<PgmSegment>()
    }

    /// Traverse the multi-level hierarchy to find the unique base-level segment
    /// covering `key` (`min_key < key <= max_key`).
    #[inline(always)]
    fn find_base_segment(&self, key: i64) -> usize {
        let top_idx = self.levels.len() - 1;
        // SAFETY: `find_base_segment` is only called when `self.n > 0`, where construction and
        // `from_bytes` enforce `self.levels.len() >= 1` and every level is non-empty.
        let top = unsafe { self.levels.get_unchecked(top_idx) };
        let mut idx = branchless_last_le_segment(top, 0, top.len() - 1, key);
        let eps_rec = self.epsilon_recursive;
        for level_idx in (1..=top_idx).rev() {
            // SAFETY: `1 <= level_idx <= top_idx = self.levels.len() - 1`.
            let cur_level = unsafe { self.levels.get_unchecked(level_idx) };
            // SAFETY: `level_idx >= 1`, so `level_idx - 1 < self.levels.len()`.
            let next_level = unsafe { self.levels.get_unchecked(level_idx - 1) };
            // SAFETY: `branchless_last_le_segment` returns an index in `0..cur_level.len()`.
            let seg = unsafe { cur_level.get_unchecked(idx) };
            let cap = if idx + 1 < cur_level.len() {
                // SAFETY: guarded by `idx + 1 < cur_level.len()`.
                let next_ic = unsafe { cur_level.get_unchecked(idx + 1).intercept };
                if next_ic <= 0 {
                    0
                } else {
                    (next_ic as usize).min(next_level.len())
                }
            } else {
                next_level.len()
            };
            let pred = seg.predict_clamped(key, cap);
            let max_next = next_level.len() - 1;
            let lo = pred.saturating_sub(eps_rec + 1).min(max_next);
            let hi_incl = pred.saturating_add(eps_rec + 1).min(max_next);
            idx = branchless_last_le_segment(next_level, lo, hi_incl, key);
        }
        idx
    }

    /// Return `(lo, hi)` (`0 <= lo <= hi <= self.len()`, `hi - lo <= 2 * epsilon + 2`)
    /// guaranteed to bracket the exact `sorted_keys.partition_point(|&x| x < key)`
    /// (`lo <= exact_pos <= hi`).
    #[inline]
    pub fn approx_pos(&self, key: i64) -> (usize, usize) {
        if self.n == 0 || key <= self.min_key {
            return (0, 0);
        }
        if key > self.max_key {
            return (self.n, self.n);
        }
        let seg_idx = self.find_base_segment(key);
        // SAFETY: `self.n > 0` guarantees `self.levels` has at least one non-empty base level.
        let base = unsafe { self.levels.get_unchecked(0) };
        // SAFETY: `find_base_segment` returns a valid index in `0..base.len()`.
        let seg = unsafe { base.get_unchecked(seg_idx) };
        let cap = if seg_idx + 1 < base.len() {
            // SAFETY: guarded by `seg_idx + 1 < base.len()`.
            let next_ic = unsafe { base.get_unchecked(seg_idx + 1).intercept };
            if next_ic <= 0 {
                0
            } else {
                (next_ic as usize).min(self.n)
            }
        } else {
            self.n
        };
        let pred = seg.predict_clamped(key, cap);
        let lo = pred.saturating_sub(self.epsilon).min(self.n);
        let hi = pred.saturating_add(self.epsilon + 1).min(self.n);
        (lo, hi)
    }

    /// Exact `lower_bound`: returns `sorted_keys.partition_point(|&x| x < key)` via
    /// branchless binary search over the `<= 2ε + 1` bracket returned by [`Self::approx_pos`].
    #[inline]
    pub fn lower_bound(&self, sorted_keys: &[i64], key: i64) -> usize {
        if self.n == 0 || sorted_keys.is_empty() || key <= self.min_key {
            return 0;
        }
        if key > self.max_key {
            return sorted_keys.len();
        }
        let (lo, hi) = self.approx_pos(key);
        let hi_clamped = hi.min(sorted_keys.len());
        let lo_clamped = lo.min(hi_clamped);
        // SAFETY: `lo_clamped <= hi_clamped <= sorted_keys.len()`.
        let window = unsafe { sorted_keys.get_unchecked(lo_clamped..hi_clamped) };
        lo_clamped + branchless_lower_bound_i64(window, key)
    }

    /// Exact `[start_idx, end_idx)` of all keys in `sorted_keys` satisfying
    /// `lo_key <= k <= hi_key`. Handles duplicates, out-of-range keys, `i64::MIN`,
    /// `i64::MAX`, and inverted bounds (`lo_key > hi_key`).
    #[inline]
    pub fn range_bounds(&self, sorted_keys: &[i64], lo_key: i64, hi_key: i64) -> (usize, usize) {
        if self.n == 0
            || sorted_keys.is_empty()
            || lo_key > hi_key
            || hi_key < self.min_key
            || lo_key > self.max_key
        {
            return (0, 0);
        }
        let start = self.lower_bound(sorted_keys, lo_key);
        let end = if hi_key >= self.max_key {
            sorted_keys.len()
        } else {
            // `hi_key < self.max_key <= i64::MAX`, so `hi_key + 1` cannot overflow.
            self.lower_bound(sorted_keys, hi_key + 1)
        };
        (start, end.max(start))
    }

    /// Zero-key-access conservative row window `[min_row, max_row)` guaranteed to
    /// contain EVERY row `r` satisfying `lo_key <= sorted_keys[r] <= hi_key`.
    ///
    /// Requires ZERO reads of `sorted_keys`, making it ideal for pruning `.ctseg`
    /// Zstd tiles BEFORE decompressing any column block.
    #[inline]
    pub fn approx_range_window(&self, lo_key: i64, hi_key: i64) -> (usize, usize) {
        if self.n == 0 || lo_key > hi_key || hi_key < self.min_key || lo_key > self.max_key {
            return (0, 0);
        }
        let min_row = if lo_key <= self.min_key {
            0
        } else {
            self.approx_pos(lo_key).0
        };
        let max_row = if hi_key >= self.max_key {
            self.n
        } else {
            // `hi_key < self.max_key <= i64::MAX`, so `hi_key + 1` cannot overflow.
            self.approx_pos(hi_key + 1).1
        };
        (min_row.min(max_row), max_row)
    }

    /// Serialize this `PgmIndex` into compact `PGM1` binary format with CRC32C footer.
    pub fn to_bytes(&self) -> Vec<u8> {
        let total_segs = self.segment_count();
        let cap = PGM_HEADER_LEN
            + self.levels.len() * 4
            + total_segs * PGM_SEGMENT_BYTES
            + PGM_FOOTER_LEN;
        let mut buf = Vec::with_capacity(cap);

        buf.extend_from_slice(PGM_MAGIC);
        buf.extend_from_slice(&PGM_VERSION.to_le_bytes());
        buf.extend_from_slice(&(self.n as u64).to_le_bytes());
        buf.extend_from_slice(&self.min_key.to_le_bytes());
        buf.extend_from_slice(&self.max_key.to_le_bytes());
        buf.extend_from_slice(&(self.epsilon as u32).to_le_bytes());
        buf.extend_from_slice(&(self.epsilon_recursive as u32).to_le_bytes());
        buf.extend_from_slice(&(self.levels.len() as u32).to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // reserved
        debug_assert_eq!(buf.len(), PGM_HEADER_LEN);

        for level in &self.levels {
            buf.extend_from_slice(&(level.len() as u32).to_le_bytes());
            for seg in level {
                buf.extend_from_slice(&seg.first_key.to_le_bytes());
                buf.extend_from_slice(&seg.slope.to_bits().to_le_bytes());
                buf.extend_from_slice(&seg.intercept.to_le_bytes());
            }
        }

        let checksum = crc32c(&buf);
        buf.extend_from_slice(&checksum.to_le_bytes());
        buf
    }

    /// Deserialize and strictly validate a `PGM1` byte buffer.
    ///
    /// Verifies CRC32C, magic/version, bounds before allocation (zero OOM risk),
    /// finite non-negative slopes, strictly monotonic `first_key`s, and cross-level
    /// structural invariants.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < PGM_HEADER_LEN + PGM_FOOTER_LEN {
            return Err(DbError::Corruption(format!(
                "PGM1 buffer too short ({} bytes)",
                bytes.len()
            )));
        }
        let body_len = bytes.len() - PGM_FOOTER_LEN;
        let stored_crc = u32::from_le_bytes(bytes[body_len..].try_into().unwrap());
        let actual_crc = crc32c(&bytes[..body_len]);
        if actual_crc != stored_crc {
            return Err(DbError::Corruption(format!(
                "PGM1 CRC32C mismatch (expected {stored_crc:#x}, got {actual_crc:#x})"
            )));
        }
        if &bytes[0..4] != PGM_MAGIC {
            return Err(DbError::Corruption("PGM1 invalid magic".into()));
        }
        let version = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        if version != PGM_VERSION {
            return Err(DbError::Corruption(format!(
                "PGM1 unsupported version {version}"
            )));
        }
        let n_u64 = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
        let n = usize::try_from(n_u64)
            .map_err(|_| DbError::Corruption("PGM1 key count overflows usize".into()))?;
        let min_key = i64::from_le_bytes(bytes[16..24].try_into().unwrap());
        let max_key = i64::from_le_bytes(bytes[24..32].try_into().unwrap());
        let epsilon = u32::from_le_bytes(bytes[32..36].try_into().unwrap()) as usize;
        let epsilon_recursive = u32::from_le_bytes(bytes[36..40].try_into().unwrap()) as usize;
        let num_levels = u32::from_le_bytes(bytes[40..44].try_into().unwrap()) as usize;
        let reserved = u32::from_le_bytes(bytes[44..48].try_into().unwrap());

        if reserved != 0 {
            return Err(DbError::Corruption(format!(
                "PGM1 non-zero reserved header field {reserved}"
            )));
        }
        if epsilon == 0 || epsilon > MAX_PGM_EPSILON {
            return Err(DbError::Corruption(format!(
                "PGM1 invalid epsilon {epsilon}"
            )));
        }
        if epsilon_recursive == 0 || epsilon_recursive > MAX_PGM_EPSILON {
            return Err(DbError::Corruption(format!(
                "PGM1 invalid epsilon_recursive {epsilon_recursive}"
            )));
        }

        if n == 0 {
            if num_levels != 0 || min_key != 0 || max_key != 0 || body_len != PGM_HEADER_LEN {
                return Err(DbError::Corruption(
                    "PGM1 empty index has non-zero levels or metadata".into(),
                ));
            }
            return Ok(Self {
                n: 0,
                epsilon,
                epsilon_recursive,
                min_key: 0,
                max_key: 0,
                levels: Vec::new(),
            });
        }

        if min_key > max_key {
            return Err(DbError::Corruption(format!(
                "PGM1 min_key ({min_key}) > max_key ({max_key})"
            )));
        }
        if num_levels == 0 || num_levels > MAX_PGM_LEVELS {
            return Err(DbError::Corruption(format!(
                "PGM1 invalid num_levels {num_levels}"
            )));
        }

        let mut pos = PGM_HEADER_LEN;
        let mut levels: Vec<Vec<PgmSegment>> = Vec::with_capacity(num_levels);
        let mut prev_level_len: usize = n;
        let mut prev_level_first_key: i64 = min_key;

        for level_idx in 0..num_levels {
            if pos + 4 > body_len {
                return Err(DbError::Corruption(format!(
                    "PGM1 truncated level {level_idx} segment count"
                )));
            }
            let seg_count = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if seg_count == 0 {
                return Err(DbError::Corruption(format!(
                    "PGM1 level {level_idx} has zero segments"
                )));
            }
            if level_idx > 0 && seg_count > prev_level_len {
                return Err(DbError::Corruption(format!(
                    "PGM1 level {level_idx} segment count {seg_count} exceeds child level {prev_level_len}"
                )));
            }
            let seg_bytes = seg_count
                .checked_mul(PGM_SEGMENT_BYTES)
                .ok_or_else(|| DbError::Corruption("PGM1 segment byte size overflow".into()))?;
            if pos
                .checked_add(seg_bytes)
                .is_none_or(|end| end > body_len)
            {
                return Err(DbError::Corruption(format!(
                    "PGM1 truncated level {level_idx} segments (need {seg_bytes} bytes)"
                )));
            }

            let level_eps = if level_idx == 0 {
                epsilon
            } else {
                epsilon_recursive
            } as i128;
            let min_allowed_ic = -(level_eps + 1);
            let max_allowed_ic = (prev_level_len as i128) + level_eps + 1;

            let mut segs = Vec::with_capacity(seg_count);
            let mut prev_key: Option<i64> = None;
            for s in 0..seg_count {
                let first_key = i64::from_le_bytes(bytes[pos..pos + 8].try_into().unwrap());
                let slope_bits = u64::from_le_bytes(bytes[pos + 8..pos + 16].try_into().unwrap());
                let slope = f64::from_bits(slope_bits);
                let intercept = i64::from_le_bytes(bytes[pos + 16..pos + 24].try_into().unwrap());
                pos += PGM_SEGMENT_BYTES;

                if !slope.is_finite() || slope < 0.0 {
                    return Err(DbError::Corruption(format!(
                        "PGM1 level {level_idx} seg {s} invalid slope {slope}"
                    )));
                }
                if let Some(pk) = prev_key
                    && first_key <= pk
                {
                    return Err(DbError::Corruption(format!(
                        "PGM1 level {level_idx} seg {s} non-monotonic first_key ({first_key} <= {pk})"
                    )));
                }
                let ic128 = intercept as i128;
                if ic128 < min_allowed_ic || ic128 > max_allowed_ic {
                    return Err(DbError::Corruption(format!(
                        "PGM1 level {level_idx} seg {s} intercept {intercept} out of bounds [{min_allowed_ic}, {max_allowed_ic}]"
                    )));
                }
                prev_key = Some(first_key);
                segs.push(PgmSegment {
                    first_key,
                    slope,
                    intercept,
                });
            }

            if segs[0].first_key != prev_level_first_key {
                return Err(DbError::Corruption(format!(
                    "PGM1 level {level_idx} first_key ({}) != expected ({prev_level_first_key})",
                    segs[0].first_key
                )));
            }
            prev_level_len = segs.len();
            prev_level_first_key = segs[0].first_key;
            levels.push(segs);
        }

        if pos != body_len {
            return Err(DbError::Corruption(format!(
                "PGM1 trailing bytes ({} unread)",
                body_len - pos
            )));
        }

        Ok(Self {
            n,
            epsilon,
            epsilon_recursive,
            min_key,
            max_key,
            levels,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verify_exhaustive(keys: &[i64], pgm: &PgmIndex, probe_keys: &[i64]) {
        for &q in probe_keys {
            let exact = keys.partition_point(|&x| x < q);
            let (lo, hi) = pgm.approx_pos(q);
            assert!(
                hi >= lo && hi <= keys.len(),
                "invalid approx_pos({q}) = ({lo}, {hi}) for len={}",
                keys.len()
            );
            assert!(
                hi - lo <= 2 * pgm.epsilon() + 2,
                "approx_pos({q}) window too wide: {hi} - {lo} > {}",
                2 * pgm.epsilon() + 2
            );
            assert!(
                lo <= exact && exact <= hi,
                "approx_pos({q}) = ({lo}, {hi}) missed exact lower_bound {exact}"
            );
            assert_eq!(
                pgm.lower_bound(keys, q),
                exact,
                "lower_bound mismatch for key={q}"
            );
        }
    }

    #[test]
    fn test_pgm_empty_and_single_and_tiny() {
        let empty: Vec<i64> = Vec::new();
        let pgm0 = PgmIndex::build(&empty, 32);
        assert!(pgm0.is_empty());
        assert_eq!(pgm0.len(), 0);
        assert_eq!(pgm0.min_key(), None);
        assert_eq!(pgm0.max_key(), None);
        assert_eq!(pgm0.approx_pos(42), (0, 0));
        assert_eq!(pgm0.lower_bound(&empty, 42), 0);
        assert_eq!(pgm0.range_bounds(&empty, i64::MIN, i64::MAX), (0, 0));
        assert_eq!(pgm0.approx_range_window(i64::MIN, i64::MAX), (0, 0));
        let rt0 = PgmIndex::from_bytes(&pgm0.to_bytes()).unwrap();
        assert_eq!(rt0, pgm0);

        let single = vec![42i64];
        let pgm1 = PgmIndex::build(&single, 16);
        assert_eq!(pgm1.len(), 1);
        assert_eq!(pgm1.min_key(), Some(42));
        assert_eq!(pgm1.max_key(), Some(42));
        verify_exhaustive(&single, &pgm1, &[i64::MIN, 41, 42, 43, i64::MAX]);
        assert_eq!(pgm1.range_bounds(&single, 42, 42), (0, 1));
        assert_eq!(pgm1.range_bounds(&single, 41, 41), (0, 0));
        assert_eq!(pgm1.range_bounds(&single, 43, 100), (0, 0));
        let (wlo, whi) = pgm1.approx_range_window(42, 42);
        assert!(wlo == 0 && whi == 1);

        let pair = vec![i64::MIN, i64::MAX];
        let pgm2 = PgmIndex::build(&pair, 4);
        verify_exhaustive(
            &pair,
            &pgm2,
            &[i64::MIN, i64::MIN + 1, -1, 0, 1, i64::MAX - 1, i64::MAX],
        );
        assert_eq!(pgm2.range_bounds(&pair, i64::MIN, i64::MIN), (0, 1));
        assert_eq!(pgm2.range_bounds(&pair, i64::MAX, i64::MAX), (1, 2));
        assert_eq!(pgm2.range_bounds(&pair, i64::MIN, i64::MAX), (0, 2));
        assert_eq!(pgm2.range_bounds(&pair, -100, 100), (1, 1));
    }

    #[test]
    fn test_pgm_linear_uses_one_segment_and_exact_lookups() {
        let keys: Vec<i64> = (0..100_000i64).map(|i| i * 7 - 500_000).collect();
        let pgm = PgmIndex::build(&keys, 32);
        assert_eq!(pgm.base_segment_count(), 1);
        assert_eq!(pgm.num_levels(), 1);

        let mut probes = vec![i64::MIN, -600_000, -500_001, -500_000, 0, 1, 2, i64::MAX];
        for i in (0..keys.len()).step_by(97) {
            probes.push(keys[i] - 1);
            probes.push(keys[i]);
            probes.push(keys[i] + 1);
            probes.push(keys[i] + 3);
        }
        verify_exhaustive(&keys, &pgm, &probes);
    }

    #[test]
    fn test_pgm_duplicates_and_huge_gaps_soundness() {
        let mut keys = Vec::new();
        keys.extend(std::iter::repeat_n(i64::MIN, 500));
        keys.extend(std::iter::repeat_n(-10_000, 3_000));
        keys.extend(std::iter::repeat_n(-9_999, 1_500));
        keys.extend(std::iter::repeat_n(5, 50_000));
        keys.extend(std::iter::repeat_n(1_000_000_000, 2_000));
        keys.extend(std::iter::repeat_n(i64::MAX, 700));

        for eps in [1usize, 4, 16, 64] {
            let pgm = PgmIndex::build(&keys, eps);
            let probes = [
                i64::MIN,
                i64::MIN + 1,
                -10_001,
                -10_000,
                -9_999,
                -9_998,
                0,
                4,
                5,
                6,
                7,
                500_000,
                999_999_999,
                1_000_000_000,
                1_000_000_001,
                i64::MAX - 1,
                i64::MAX,
            ];
            verify_exhaustive(&keys, &pgm, &probes);

            // Verify approx_range_window soundness for every pair of probes!
            for &a in &probes {
                for &b in &probes {
                    let (es, ee) = pgm.range_bounds(&keys, a, b);
                    let ref_s = keys.partition_point(|&x| x < a);
                    let ref_e = keys.partition_point(|&x| x <= b);
                    if a <= b && ref_s < ref_e {
                        assert_eq!((es, ee), (ref_s, ref_e));
                        let (ws, we) = pgm.approx_range_window(a, b);
                        assert!(
                            ws <= ref_s && ref_e <= we && we <= keys.len(),
                            "eps={eps} approx_range_window({a}, {b}) = ({ws}, {we}) failed to cover [{ref_s}, {ref_e})"
                        );
                    } else {
                        assert_eq!(es, ee);
                    }
                }
            }
        }
    }

    #[test]
    fn test_pgm_all_equal_keys() {
        for v in [i64::MIN, -1, 0, 42, i64::MAX] {
            let keys = vec![v; 20_000];
            let pgm = PgmIndex::build(&keys, 32);
            let mut probes = vec![i64::MIN, v, i64::MAX];
            if v > i64::MIN {
                probes.push(v - 1);
            }
            if v < i64::MAX {
                probes.push(v + 1);
            }
            verify_exhaustive(&keys, &pgm, &probes);
            assert_eq!(pgm.range_bounds(&keys, v, v), (0, 20_000));
            assert_eq!(pgm.approx_range_window(v, v), (0, 20_000));
        }
    }

    #[test]
    fn test_pgm_clustered_nanosecond_timestamps_and_skew() {
        // Simulated nanosecond timestamps around 1.73e18 (exceeds f64 53-bit mantissa!).
        let base_ns: i64 = 1_733_450_000_000_000_000;
        let mut keys = Vec::with_capacity(100_000);
        let mut cur = base_ns;
        let mut state: u64 = 0xDEAD_BEEF_CAFE_BABEu64;
        for i in 0..100_000usize {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let delta = if i % 500 == 0 {
                // Burst gap of ~10 seconds
                10_000_000_000i64
            } else {
                // Clustered microsecond ticks with occasional exact ties
                ((state >> 40) % 5_000) as i64
            };
            cur = cur.saturating_add(delta);
            keys.push(cur);
        }

        let pgm = PgmIndex::build(&keys, 32);
        assert!(pgm.num_levels() >= 1);
        let mut probes = Vec::with_capacity(4_000);
        for i in (0..keys.len()).step_by(53) {
            probes.push(keys[i] - 1);
            probes.push(keys[i]);
            probes.push(keys[i] + 1);
            probes.push(keys[i] + 777);
        }
        verify_exhaustive(&keys, &pgm, &probes);

        let bytes = pgm.to_bytes();
        let decoded = PgmIndex::from_bytes(&bytes).unwrap();
        assert_eq!(decoded, pgm);
        verify_exhaustive(&keys, &decoded, &probes[..500]);
    }

    #[test]
    fn test_pgm_serialization_rejects_corruption() {
        let keys: Vec<i64> = (0..50_000i64).map(|i| i * i / 17).collect();
        let pgm = PgmIndex::build(&keys, 16);
        let raw = pgm.to_bytes();
        assert_eq!(PgmIndex::from_bytes(&raw).unwrap(), pgm);

        // 1. Truncated buffers.
        for cut in [0, 4, 47, 51, raw.len() - 1] {
            assert!(matches!(
                PgmIndex::from_bytes(&raw[..cut]),
                Err(DbError::Corruption(_))
            ));
        }

        // 2. Flipped bit caught by CRC32C.
        let mut flipped = raw.clone();
        flipped[20] ^= 0x01;
        assert!(matches!(
            PgmIndex::from_bytes(&flipped),
            Err(DbError::Corruption(_))
        ));

        // 3. Corrupt NaN slope with recomputed valid CRC32C -> rejected!
        let mut nan_slope = raw.clone();
        let slope_off = PGM_HEADER_LEN + 4 + 8;
        nan_slope[slope_off..slope_off + 8].copy_from_slice(&f64::NAN.to_bits().to_le_bytes());
        let body = nan_slope.len() - 4;
        let new_crc = crc32c(&nan_slope[..body]);
        nan_slope[body..].copy_from_slice(&new_crc.to_le_bytes());
        assert!(matches!(
            PgmIndex::from_bytes(&nan_slope),
            Err(DbError::Corruption(_))
        ));

        // 4. Negative slope with valid CRC32C -> rejected!
        let mut neg_slope = raw.clone();
        neg_slope[slope_off..slope_off + 8].copy_from_slice(&(-1.5f64).to_bits().to_le_bytes());
        let new_crc = crc32c(&neg_slope[..body]);
        neg_slope[body..].copy_from_slice(&new_crc.to_le_bytes());
        assert!(matches!(
            PgmIndex::from_bytes(&neg_slope),
            Err(DbError::Corruption(_))
        ));

        // 5. Huge forged segment count (OOM trap) with valid CRC32C -> rejected cleanly!
        let mut oom_trap = raw.clone();
        oom_trap[PGM_HEADER_LEN..PGM_HEADER_LEN + 4]
            .copy_from_slice(&u32::MAX.to_le_bytes());
        let new_crc = crc32c(&oom_trap[..body]);
        oom_trap[body..].copy_from_slice(&new_crc.to_le_bytes());
        assert!(matches!(
            PgmIndex::from_bytes(&oom_trap),
            Err(DbError::Corruption(_))
        ));

        // 6. Non-monotonic first_key across segments with valid CRC32C -> rejected!
        if pgm.base_segment_count() >= 2 {
            let mut non_mono = raw.clone();
            let seg1_key_off = PGM_HEADER_LEN + 4 + PGM_SEGMENT_BYTES;
            non_mono[seg1_key_off..seg1_key_off + 8]
                .copy_from_slice(&pgm.levels[0][0].first_key.to_le_bytes());
            let new_crc = crc32c(&non_mono[..body]);
            non_mono[body..].copy_from_slice(&new_crc.to_le_bytes());
            assert!(matches!(
                PgmIndex::from_bytes(&non_mono),
                Err(DbError::Corruption(_))
            ));
        }
    }
}
