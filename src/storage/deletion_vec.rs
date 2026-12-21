//! Pure-Rust Roaring Bitmap (`RoaringBitmap32`) & Iceberg-v3-Style `.tdv` Deletion Vectors (`TDV1`).
//!
//! A sidecar records matching physical rows without rewriting partially deleted local
//! `.tseg` files. Engine deletes scan unpruned segments under an exclusive write lock
//! that blocks local ingest. General predicates and RLS require decoding live spans.
//! Cold matches can require rewrites. Purges also scan Eval LSM data and rebuild indexes.
//!
//! - Deleted row indices (`u32`) are stored in a 3-container Roaring bitmap:
//!   - `ArrayContainer`: `<= 4096` sorted `u16` values (sparse GDPR/point deletes)
//!   - `BitmapContainer`: `[u64; 1024]` = 8 KiB dense bitset (scattered bulk deletes)
//!   - `RunContainer`: sorted contiguous `(start, len_minus_1)` runs (4B per 65,536-row TTL purge!)
//! - Containers automatically convert across `Array <-> Bitmap <-> Run` thresholds.
//! - `mask_out_bitmask(base_row, n, live_mask)` clears deleted bits directly inside packed
//!   `&mut [u64]` SIMD selection masks in **O(words)** time.
//! - On-disk `TDV1` sidecar format (`<segment_path>.tdv`): atomic write via temp file + `fsync` +
//!   rename, protected by trailing `CRC32C` and strict checked-arithmetic zip-bomb guards.

use std::cmp::Ordering;
use std::fs::{self, File};
use std::io::Write;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

use crate::crypto::crc32c::crc32c;
use crate::error::{DbError, Result};

/// Magic bytes identifying a TrajectDB Deletion Vector sidecar file.
pub const TDV_MAGIC: &[u8; 4] = b"TDV1";
/// Current on-disk TDV format version.
pub const TDV_VERSION: u32 = 1;
/// Magic bytes identifying an incarnation-bound staged `.tdv.staged` wrapper.
pub const STAGED_TDV_MAGIC: &[u8; 4] = b"TDVS";
/// Current on-disk staged TDV wrapper version.
pub const STAGED_TDV_VERSION: u32 = 1;
/// Fixed header size of `TDVS`: magic (4) + version (4) + tseg_len (8) + tseg_fingerprint (32).
const STAGED_TDV_HEADER_LEN: usize = 4 + 4 + 8 + 32;
/// Maximum cardinality of an `ArrayContainer` before auto-converting to `BitmapContainer`.
pub const ARRAY_MAX_CARDINALITY: usize = 4_096;
/// Maximum number of runs in a `RunContainer` before auto-converting to `BitmapContainer`
/// (`2048 * 4B = 8192B`, exact parity with a dense 8 KiB bitmap).
pub const RUN_MAX_COUNT: usize = 2_048;
/// Maximum containers in a 32-bit Roaring bitmap (high 16-bit key space).
const MAX_CONTAINERS: usize = 65_536;
/// Hard ceiling on a `.tdv` file size (`65536 * (7 + 8192) + 32` ~ 537 MiB).
const MAX_TDV_FILE_BYTES: u64 = 560 * 1024 * 1024;

const KIND_ARRAY: u8 = 1;
const KIND_BITMAP: u8 = 2;
const KIND_RUN: u8 = 3;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Public classification of a Roaring 16-bit container (useful for telemetry & testing).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerKind {
    Array,
    Bitmap,
    Run,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Container {
    /// Strictly sorted unique low-16 values (`1..=4096`).
    Array(Vec<u16>),
    /// Dense 65,536-bit bitset (`[u64; 1024]` = 8 KiB) plus cached cardinality (`1..=65536`).
    Bitmap(Box<[u64; 1024]>, u32),
    /// Strictly sorted, non-overlapping, non-adjacent inclusive runs `(start, len_minus_1)`
    /// plus cached cardinality (`1..=65536`).
    Run(Vec<(u16, u16)>, u32),
}

impl Container {
    #[inline]
    fn kind(&self) -> ContainerKind {
        match self {
            Container::Array(_) => ContainerKind::Array,
            Container::Bitmap(_, _) => ContainerKind::Bitmap,
            Container::Run(_, _) => ContainerKind::Run,
        }
    }

    #[inline]
    fn cardinality(&self) -> u32 {
        match self {
            Container::Array(v) => v.len() as u32,
            Container::Bitmap(_, card) => *card,
            Container::Run(_, card) => *card,
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.cardinality() == 0
    }

    #[inline]
    fn contains(&self, lo: u16) -> bool {
        match self {
            Container::Array(vals) => vals.binary_search(&lo).is_ok(),
            Container::Bitmap(words, _) => {
                let w = (lo >> 6) as usize;
                let b = (lo & 63) as u32;
                (words[w] & (1u64 << b)) != 0
            }
            Container::Run(runs, _) => {
                let x = lo as u32;
                let idx = runs.partition_point(|&(start, len_m1)| {
                    (start as u32) + (len_m1 as u32) < x
                });
                if idx < runs.len() {
                    let (start, _) = runs[idx];
                    x >= start as u32
                } else {
                    false
                }
            }
        }
    }

    /// Insert a single low-16 value; returns `true` if newly inserted.
    /// Automatically converts `Array -> Bitmap` when `len > 4096` and `Run -> Bitmap` when `runs > 2048`.
    fn insert(&mut self, lo: u16) -> bool {
        match self {
            Container::Array(vals) => match vals.binary_search(&lo) {
                Ok(_) => false,
                Err(pos) => {
                    vals.insert(pos, lo);
                    if vals.len() > ARRAY_MAX_CARDINALITY {
                        *self = Self::array_to_bitmap(vals);
                    }
                    true
                }
            },
            Container::Bitmap(words, card) => {
                let w = (lo >> 6) as usize;
                let mask = 1u64 << (lo & 63);
                if (words[w] & mask) != 0 {
                    false
                } else {
                    words[w] |= mask;
                    *card += 1;
                    true
                }
            }
            Container::Run(runs, card) => {
                let added = insert_run_range(runs, lo as u32, lo as u32);
                if added == 0 {
                    return false;
                }
                *card += added;
                if runs.len() > RUN_MAX_COUNT {
                    *self = Self::runs_to_bitmap(runs, *card);
                }
                true
            }
        }
    }

    /// Remove a single low-16 value; returns `true` if it was present.
    fn remove(&mut self, lo: u16) -> bool {
        match self {
            Container::Array(vals) => match vals.binary_search(&lo) {
                Ok(pos) => {
                    vals.remove(pos);
                    true
                }
                Err(_) => false,
            },
            Container::Bitmap(words, card) => {
                let w = (lo >> 6) as usize;
                let mask = 1u64 << (lo & 63);
                if (words[w] & mask) == 0 {
                    false
                } else {
                    words[w] &= !mask;
                    *card -= 1;
                    if (*card as usize) <= ARRAY_MAX_CARDINALITY && *card > 0 {
                        *self = Self::bitmap_to_array(words, *card as usize);
                    }
                    true
                }
            }
            Container::Run(runs, card) => {
                let x = lo as u32;
                let idx = runs.partition_point(|&(s, lm1)| (s as u32) + (lm1 as u32) < x);
                if idx >= runs.len() {
                    return false;
                }
                let (s, lm1) = runs[idx];
                let start = s as u32;
                let end = start + lm1 as u32;
                if x < start {
                    return false;
                }
                if start == end {
                    runs.remove(idx);
                } else if x == start {
                    runs[idx] = ((start + 1) as u16, (end - start - 1) as u16);
                } else if x == end {
                    runs[idx] = (s, (end - start - 1) as u16);
                } else {
                    // Split into two runs: [start..=x-1] and [x+1..=end]
                    runs[idx] = (s, (x - 1 - start) as u16);
                    runs.insert(idx + 1, ((x + 1) as u16, (end - (x + 1)) as u16));
                }
                *card -= 1;
                if runs.len() > RUN_MAX_COUNT {
                    *self = Self::runs_to_bitmap(runs, *card);
                }
                true
            }
        }
    }

    /// Insert an inclusive low-16 range `[lo..=hi]` and optimize the container representation.
    fn insert_range(&mut self, lo: u16, hi: u16) {
        if lo > hi {
            return;
        }
        let range_len = (hi as u32) - (lo as u32) + 1;
        // Fast path: full container replacement -> 1-entry RunContainer (4 bytes!)
        if lo == 0 && hi == u16::MAX {
            *self = Container::Run(vec![(0, u16::MAX)], 65_536);
            return;
        }
        match self {
            Container::Run(runs, card) => {
                let added = insert_run_range(runs, lo as u32, hi as u32);
                *card += added;
                self.optimize();
            }
            Container::Bitmap(words, card) => {
                let added = set_bitmap_range(words, lo as u32, hi as u32);
                *card += added;
                self.optimize();
            }
            Container::Array(vals) => {
                if range_len >= 3 {
                    // Convert existing array to runs, merge new range, and pick optimal representation
                    let mut runs = array_to_runs(vals);
                    let mut card = vals.len() as u32;
                    card += insert_run_range(&mut runs, lo as u32, hi as u32);
                    *self = Container::Run(runs, card);
                    self.optimize();
                } else {
                    for v in lo..=hi {
                        self.insert(v);
                    }
                }
            }
        }
    }

    /// In-place set union `self |= other`.
    fn union_with(&mut self, other: &Container) {
        if other.is_empty() {
            return;
        }
        let mut replacement: Option<Container> = None;
        match (&mut *self, other) {
            (Container::Bitmap(w_dst, card_dst), Container::Bitmap(w_src, _)) => {
                let mut total = 0u32;
                for i in 0..1024 {
                    w_dst[i] |= w_src[i];
                    total += w_dst[i].count_ones();
                }
                *card_dst = total;
            }
            (Container::Bitmap(w_dst, card_dst), Container::Array(vals)) => {
                for &v in vals {
                    let w = (v >> 6) as usize;
                    let mask = 1u64 << (v & 63);
                    if (w_dst[w] & mask) == 0 {
                        w_dst[w] |= mask;
                        *card_dst += 1;
                    }
                }
            }
            (Container::Bitmap(w_dst, card_dst), Container::Run(runs, _)) => {
                for &(s, lm1) in runs {
                    *card_dst += set_bitmap_range(w_dst, s as u32, s as u32 + lm1 as u32);
                }
            }
            (Container::Array(a), Container::Array(b)) => {
                let mut merged =
                    Vec::with_capacity((a.len() + b.len()).min(ARRAY_MAX_CARDINALITY + 1));
                let (mut i, mut j) = (0usize, 0usize);
                while i < a.len() && j < b.len() {
                    match a[i].cmp(&b[j]) {
                        Ordering::Less => {
                            merged.push(a[i]);
                            i += 1;
                        }
                        Ordering::Greater => {
                            merged.push(b[j]);
                            j += 1;
                        }
                        Ordering::Equal => {
                            merged.push(a[i]);
                            i += 1;
                            j += 1;
                        }
                    }
                }
                merged.extend_from_slice(&a[i..]);
                merged.extend_from_slice(&b[j..]);
                if merged.len() > ARRAY_MAX_CARDINALITY {
                    replacement = Some(Self::array_to_bitmap(&merged));
                } else {
                    *a = merged;
                }
            }
            (Container::Run(r_dst, c_dst), Container::Run(r_src, _)) => {
                for &(s, lm1) in r_src {
                    *c_dst += insert_run_range(r_dst, s as u32, s as u32 + lm1 as u32);
                }
                if r_dst.len() > RUN_MAX_COUNT {
                    replacement = Some(Self::runs_to_bitmap(r_dst, *c_dst));
                }
            }
            (Container::Run(r_dst, c_dst), Container::Array(vals)) => {
                for &v in vals {
                    *c_dst += insert_run_range(r_dst, v as u32, v as u32);
                }
                if r_dst.len() > RUN_MAX_COUNT {
                    replacement = Some(Self::runs_to_bitmap(r_dst, *c_dst));
                }
            }
            (dst, src) => {
                // Convert `dst` to Bitmap, union cleanly, and pick the optimal representation
                let mut bm = dst.to_bitmap_container();
                bm.union_with(src);
                bm.optimize();
                *dst = bm;
            }
        }
        if let Some(new_c) = replacement {
            *self = new_c;
        }
    }

    /// Automatically pick the smallest of `Array`, `Bitmap`, and `Run` representations.
    fn optimize(&mut self) {
        let card = self.cardinality() as usize;
        if card == 0 {
            return;
        }
        let array_bytes = if card <= ARRAY_MAX_CARDINALITY {
            card * 2
        } else {
            usize::MAX
        };
        let bitmap_bytes = 8_192usize;

        let num_runs = self.count_runs();
        let run_bytes = if num_runs <= RUN_MAX_COUNT {
            num_runs * 4
        } else {
            usize::MAX
        };

        let best = array_bytes.min(bitmap_bytes).min(run_bytes);
        if best == run_bytes && run_bytes < array_bytes && run_bytes < bitmap_bytes {
            if !matches!(self, Container::Run(_, _)) {
                let runs = self.to_runs();
                *self = Container::Run(runs, card as u32);
            }
        } else if best == array_bytes && card <= ARRAY_MAX_CARDINALITY {
            if !matches!(self, Container::Array(_)) {
                let arr = self.to_array_vec();
                *self = Container::Array(arr);
            }
        } else if !matches!(self, Container::Bitmap(_, _)) {
            *self = self.to_bitmap_container();
        }
    }

    fn count_runs(&self) -> usize {
        match self {
            Container::Run(runs, _) => runs.len(),
            Container::Array(vals) => {
                if vals.is_empty() {
                    return 0;
                }
                let mut runs = 1usize;
                for w in vals.windows(2) {
                    if w[1] != w[0].wrapping_add(1) {
                        runs += 1;
                    }
                }
                runs
            }
            Container::Bitmap(words, _) => {
                // Branchless O(1024) run-start count: bit `i` starts a run iff bit `i` is 1 and bit `i-1` is 0!
                let mut runs = 0usize;
                let mut prev_msb = 0u64;
                for &w in words.iter() {
                    let shifted = (w << 1) | prev_msb;
                    let starts = w & !shifted;
                    runs += starts.count_ones() as usize;
                    prev_msb = w >> 63;
                }
                runs
            }
        }
    }

    fn to_runs(&self) -> Vec<(u16, u16)> {
        match self {
            Container::Run(runs, _) => runs.clone(),
            Container::Array(vals) => array_to_runs(vals),
            Container::Bitmap(words, _) => bitmap_to_runs(words),
        }
    }

    fn to_array_vec(&self) -> Vec<u16> {
        match self {
            Container::Array(vals) => vals.clone(),
            Container::Bitmap(words, card) => bitmap_to_array_vec(words, *card as usize),
            Container::Run(runs, card) => {
                let mut out = Vec::with_capacity(*card as usize);
                for &(s, lm1) in runs {
                    let end = (s as u32) + (lm1 as u32);
                    for v in (s as u32)..=end {
                        out.push(v as u16);
                    }
                }
                out
            }
        }
    }

    fn to_bitmap_container(&self) -> Container {
        match self {
            Container::Bitmap(words, card) => Container::Bitmap(words.clone(), *card),
            Container::Array(vals) => Self::array_to_bitmap(vals),
            Container::Run(runs, card) => Self::runs_to_bitmap(runs, *card),
        }
    }

    fn array_to_bitmap(vals: &[u16]) -> Container {
        let mut words = Box::new([0u64; 1024]);
        for &v in vals {
            words[(v >> 6) as usize] |= 1u64 << (v & 63);
        }
        Container::Bitmap(words, vals.len() as u32)
    }

    fn bitmap_to_array(words: &[u64; 1024], card: usize) -> Container {
        Container::Array(bitmap_to_array_vec(words, card))
    }

    fn runs_to_bitmap(runs: &[(u16, u16)], card: u32) -> Container {
        let mut words = Box::new([0u64; 1024]);
        for &(s, lm1) in runs {
            let _ = set_bitmap_range(&mut words, s as u32, s as u32 + lm1 as u32);
        }
        Container::Bitmap(words, card)
    }

    /// Clear bits in `live_mask` for all values in this container that fall within
    /// `[lo_min .. lo_max_excl)` (where bit `0` of `live_mask` corresponds to global `base_row`,
    /// and this container begins at `cont_base = (hi as u64) << 16`).
    fn mask_out_range(
        &self,
        cont_base: u64,
        base_row: u64,
        lo_min: u32,
        lo_max_excl: u32,
        live_mask: &mut [u64],
    ) {
        if lo_min >= lo_max_excl {
            return;
        }
        match self {
            Container::Array(vals) => {
                let start_idx = vals.partition_point(|&v| (v as u32) < lo_min);
                for &v in &vals[start_idx..] {
                    let vu = v as u32;
                    if vu >= lo_max_excl {
                        break;
                    }
                    let rel = (cont_base + vu as u64 - base_row) as usize;
                    live_mask[rel >> 6] &= !(1u64 << (rel & 63));
                }
            }
            Container::Bitmap(words, _) => {
                let w_start = (lo_min >> 6) as usize;
                let w_end_excl = ((lo_max_excl + 63) >> 6) as usize;
                let start_bit_in_first = lo_min & 63;
                let end_bit_in_last = lo_max_excl & 63;

                if (base_row & 63) == 0 {
                    // Ultra-fast 64-bit aligned word-by-word path (LLVM auto-vectorizes!)
                    let word_delta = (cont_base as i64 - base_row as i64) >> 6;
                    for (idx, w) in (w_start..w_end_excl).enumerate() {
                        let mut bits = words[w];
                        if idx == 0 && start_bit_in_first != 0 {
                            bits &= !0u64 << start_bit_in_first;
                        }
                        if w + 1 == w_end_excl && end_bit_in_last != 0 {
                            bits &= (1u64 << end_bit_in_last) - 1;
                        }
                        let dst_w = (w as i64 + word_delta) as usize;
                        live_mask[dst_w] &= !bits;
                    }
                } else {
                    // Arbitrary unaligned `base_row` still runs in O(words) via bit-shifting!
                    for (idx, w) in (w_start..w_end_excl).enumerate() {
                        let mut bits = words[w];
                        if idx == 0 && start_bit_in_first != 0 {
                            bits &= !0u64 << start_bit_in_first;
                        }
                        if w + 1 == w_end_excl && end_bit_in_last != 0 {
                            bits &= (1u64 << end_bit_in_last) - 1;
                        }
                        if bits == 0 {
                            continue;
                        }
                        let word_global_start = cont_base + ((w as u64) << 6);
                        if word_global_start >= base_row {
                            let rel_bit = (word_global_start - base_row) as usize;
                            let dst_w = rel_bit >> 6;
                            let shift = (rel_bit & 63) as u32;
                            if dst_w < live_mask.len() {
                                live_mask[dst_w] &= !(bits << shift);
                            }
                            if shift != 0 && dst_w + 1 < live_mask.len() {
                                live_mask[dst_w + 1] &= !(bits >> (64 - shift));
                            }
                        } else {
                            // `word_global_start < base_row`: only high bits >= (base_row - word_global_start)
                            // survived the `lo_min` mask above, so shifting right aligns them to bit 0!
                            let rshift = (base_row - word_global_start) as u32;
                            debug_assert!(rshift < 64);
                            live_mask[0] &= !(bits >> rshift);
                        }
                    }
                }
            }
            Container::Run(runs, _) => {
                let start_idx = runs.partition_point(|&(s, lm1)| (s as u32) + (lm1 as u32) < lo_min);
                for &(s, lm1) in &runs[start_idx..] {
                    let rs = s as u32;
                    if rs >= lo_max_excl {
                        break;
                    }
                    let r_lo = rs.max(lo_min);
                    let r_hi_excl = (rs + lm1 as u32 + 1).min(lo_max_excl);
                    if r_lo >= r_hi_excl {
                        continue;
                    }
                    let rel_lo = (cont_base + r_lo as u64 - base_row) as usize;
                    let rel_hi_excl = (cont_base + r_hi_excl as u64 - base_row) as usize;
                    clear_bit_range(live_mask, rel_lo, rel_hi_excl);
                }
            }
        }
    }

    fn has_any_in_range(&self, lo_min: u32, lo_max_excl: u32) -> bool {
        if lo_min >= lo_max_excl {
            return false;
        }
        match self {
            Container::Array(vals) => {
                let idx = vals.partition_point(|&v| (v as u32) < lo_min);
                vals.get(idx).is_some_and(|&v| (v as u32) < lo_max_excl)
            }
            Container::Bitmap(words, _) => {
                let w_start = (lo_min >> 6) as usize;
                let w_end_excl = (lo_max_excl as usize).div_ceil(64);
                let start_bit = lo_min & 63;
                let end_bit = lo_max_excl & 63;
                for w in w_start..w_end_excl {
                    let mut bits = words[w];
                    if w == w_start && start_bit != 0 {
                        bits &= !0u64 << start_bit;
                    }
                    if w + 1 == w_end_excl && end_bit != 0 {
                        bits &= (1u64 << end_bit) - 1;
                    }
                    if bits != 0 {
                        return true;
                    }
                }
                false
            }
            Container::Run(runs, _) => {
                let idx = runs.partition_point(|&(s, lm1)| (s as u32) + (lm1 as u32) < lo_min);
                runs.get(idx).is_some_and(|&(s, _)| (s as u32) < lo_max_excl)
            }
        }
    }
}

/// Clear all bits in `[bit_lo .. bit_hi_excl)` inside `mask` in O(words).
#[inline]
fn clear_bit_range(mask: &mut [u64], bit_lo: usize, bit_hi_excl: usize) {
    if bit_lo >= bit_hi_excl {
        return;
    }
    let w_lo = bit_lo >> 6;
    let w_hi = (bit_hi_excl - 1) >> 6;
    let b_lo = (bit_lo & 63) as u32;
    let b_hi = (bit_hi_excl & 63) as u32; // 0 means full word through bit 63
    if w_lo == w_hi {
        let lo_mask = !0u64 << b_lo;
        let hi_mask = if b_hi == 0 {
            !0u64
        } else {
            (1u64 << b_hi) - 1
        };
        mask[w_lo] &= !(lo_mask & hi_mask);
    } else {
        mask[w_lo] &= !(!0u64 << b_lo);
        for word in &mut mask[(w_lo + 1)..w_hi] {
            *word = 0;
        }
        if b_hi == 0 {
            mask[w_hi] = 0;
        } else {
            mask[w_hi] &= !((1u64 << b_hi) - 1);
        }
    }
}

/// Set inclusive bit range `[lo..=hi]` in a 1024-word bitmap; returns count of newly set bits.
fn set_bitmap_range(words: &mut [u64; 1024], lo: u32, hi: u32) -> u32 {
    if lo > hi {
        return 0;
    }
    let w_lo = (lo >> 6) as usize;
    let w_hi = (hi >> 6) as usize;
    let b_lo = lo & 63;
    let b_hi = hi & 63;
    if w_lo == w_hi {
        let m_lo = !0u64 << b_lo;
        let m_hi = if b_hi == 63 {
            !0u64
        } else {
            (1u64 << (b_hi + 1)) - 1
        };
        let mask = m_lo & m_hi;
        let added = (mask & !words[w_lo]).count_ones();
        words[w_lo] |= mask;
        added
    } else {
        let mut added = 0u32;
        let first_mask = !0u64 << b_lo;
        added += (first_mask & !words[w_lo]).count_ones();
        words[w_lo] |= first_mask;
        for w in &mut words[(w_lo + 1)..w_hi] {
            added += (!*w).count_ones();
            *w = !0u64;
        }
        let last_mask = if b_hi == 63 {
            !0u64
        } else {
            (1u64 << (b_hi + 1)) - 1
        };
        added += (last_mask & !words[w_hi]).count_ones();
        words[w_hi] |= last_mask;
        added
    }
}

/// Insert inclusive range `[lo..=hi]` into a sorted non-overlapping, non-adjacent run list,
/// coalescing overlapping and adjacent runs. Returns number of newly added elements.
fn insert_run_range(runs: &mut Vec<(u16, u16)>, lo: u32, hi: u32) -> u32 {
    debug_assert!(lo <= hi && hi <= u16::MAX as u32);
    // Find first run whose end + 1 >= lo (can overlap or be immediately adjacent on left)
    let first = runs.partition_point(|&(s, lm1)| (s as u32) + (lm1 as u32) + 1 < lo);
    // Fast check: no overlap/adjacency with `first`
    if first == runs.len() || (runs[first].0 as u32) > hi + 1 {
        runs.insert(first, (lo as u16, (hi - lo) as u16));
        return hi - lo + 1;
    }
    // Find range [first..last_excl) of runs with start <= hi + 1
    let mut last_excl = first;
    let mut merged_lo = lo;
    let mut merged_hi = hi;
    let mut existing_covered = 0u32;
    while last_excl < runs.len() {
        let (s, lm1) = runs[last_excl];
        let rs = s as u32;
        let re = rs + lm1 as u32;
        if rs > hi + 1 {
            break;
        }
        merged_lo = merged_lo.min(rs);
        merged_hi = merged_hi.max(re);
        existing_covered += re - rs + 1;
        last_excl += 1;
    }
    let new_len = merged_hi - merged_lo + 1;
    let added = new_len - existing_covered;
    runs[first] = (merged_lo as u16, (merged_hi - merged_lo) as u16);
    if last_excl > first + 1 {
        runs.drain((first + 1)..last_excl);
    }
    added
}

fn array_to_runs(vals: &[u16]) -> Vec<(u16, u16)> {
    if vals.is_empty() {
        return Vec::new();
    }
    let mut runs = Vec::new();
    let mut start = vals[0];
    let mut prev = vals[0];
    for &v in &vals[1..] {
        if v == prev.wrapping_add(1) {
            prev = v;
        } else {
            runs.push((start, prev - start));
            start = v;
            prev = v;
        }
    }
    runs.push((start, prev - start));
    runs
}

fn bitmap_to_runs(words: &[u64; 1024]) -> Vec<(u16, u16)> {
    let mut runs = Vec::new();
    let mut in_run = false;
    let mut run_start = 0u32;
    for (w_idx, &word_orig) in words.iter().enumerate() {
        let base = (w_idx as u32) << 6;
        if word_orig == 0 {
            if in_run {
                runs.push((run_start as u16, (base - 1 - run_start) as u16));
                in_run = false;
            }
            continue;
        }
        if word_orig == !0u64 {
            if !in_run {
                run_start = base;
                in_run = true;
            }
            continue;
        }
        let mut bit = 0u32;
        while bit < 64 {
            if !in_run {
                let rem = word_orig >> bit;
                if rem == 0 {
                    break;
                }
                let tz = rem.trailing_zeros();
                bit += tz;
                run_start = base + bit;
                in_run = true;
            } else {
                let rem = (!word_orig) >> bit;
                if rem == 0 {
                    // Stays 1 through end of word
                    break;
                }
                let ones = rem.trailing_zeros();
                bit += ones;
                let end = base + bit - 1;
                runs.push((run_start as u16, (end - run_start) as u16));
                in_run = false;
            }
        }
    }
    if in_run {
        runs.push((run_start as u16, (65_535 - run_start) as u16));
    }
    runs
}

fn bitmap_to_array_vec(words: &[u64; 1024], card: usize) -> Vec<u16> {
    let mut out = Vec::with_capacity(card);
    for (w_idx, &word) in words.iter().enumerate() {
        let mut w = word;
        let base = (w_idx as u16) << 6;
        while w != 0 {
            let tz = w.trailing_zeros() as u16;
            out.push(base | tz);
            w &= w - 1;
        }
    }
    out
}

/// Pure-Rust 32-bit Roaring Bitmap supporting `Array`, `Bitmap`, and `Run` containers with
/// automatic threshold transitions and O(words) vectorized selection-mask deletion masking.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RoaringBitmap32 {
    containers: Vec<(u16, Container)>,
}

impl RoaringBitmap32 {
    #[inline]
    pub fn new() -> Self {
        Self {
            containers: Vec::new(),
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.containers.is_empty()
    }

    #[inline]
    pub fn container_count(&self) -> usize {
        self.containers.len()
    }

    /// Inspect the internal container kind for high 16-bit key `hi` (`row >> 16`).
    #[inline]
    pub fn container_kind(&self, hi: u16) -> Option<ContainerKind> {
        self.containers
            .binary_search_by_key(&hi, |&(k, _)| k)
            .ok()
            .map(|idx| self.containers[idx].1.kind())
    }

    /// Total number of set bits across all containers.
    pub fn cardinality(&self) -> u64 {
        self.containers
            .iter()
            .map(|(_, c)| c.cardinality() as u64)
            .sum()
    }

    /// Insert a single row index; returns `true` if newly inserted.
    pub fn insert(&mut self, row: u32) -> bool {
        let hi = (row >> 16) as u16;
        let lo = (row & 0xFFFF) as u16;
        match self.containers.binary_search_by_key(&hi, |&(k, _)| k) {
            Ok(idx) => self.containers[idx].1.insert(lo),
            Err(pos) => {
                self.containers.insert(pos, (hi, Container::Array(vec![lo])));
                true
            }
        }
    }

    /// Remove a single row index; returns `true` if it was present.
    pub fn remove(&mut self, row: u32) -> bool {
        let hi = (row >> 16) as u16;
        let lo = (row & 0xFFFF) as u16;
        match self.containers.binary_search_by_key(&hi, |&(k, _)| k) {
            Ok(idx) => {
                let removed = self.containers[idx].1.remove(lo);
                if removed && self.containers[idx].1.is_empty() {
                    self.containers.remove(idx);
                }
                removed
            }
            Err(_) => false,
        }
    }

    /// Insert an inclusive range of row indices (`lo..=hi`), automatically using compact
    /// `RunContainer`s for contiguous spans (e.g. TTL range purges).
    pub fn insert_range(&mut self, range: RangeInclusive<u32>) {
        let (lo, hi) = (*range.start(), *range.end());
        if lo > hi {
            return;
        }
        let hi_start = (lo >> 16) as u16;
        let hi_end = (hi >> 16) as u16;
        for key in hi_start..=hi_end {
            let sub_lo = if key == hi_start {
                (lo & 0xFFFF) as u16
            } else {
                0u16
            };
            let sub_hi = if key == hi_end {
                (hi & 0xFFFF) as u16
            } else {
                u16::MAX
            };
            match self.containers.binary_search_by_key(&key, |&(k, _)| k) {
                Ok(idx) => self.containers[idx].1.insert_range(sub_lo, sub_hi),
                Err(pos) => {
                    let len = (sub_hi as u32) - (sub_lo as u32) + 1;
                    let cont = if len >= 3 {
                        Container::Run(vec![(sub_lo, sub_hi - sub_lo)], len)
                    } else {
                        let vals: Vec<u16> = (sub_lo..=sub_hi).collect();
                        Container::Array(vals)
                    };
                    self.containers.insert(pos, (key, cont));
                }
            }
        }
    }

    /// Point membership query in O(log containers + log container).
    #[inline]
    pub fn contains(&self, row: u32) -> bool {
        let hi = (row >> 16) as u16;
        let lo = (row & 0xFFFF) as u16;
        match self.containers.binary_search_by_key(&hi, |&(k, _)| k) {
            Ok(idx) => self.containers[idx].1.contains(lo),
            Err(_) => false,
        }
    }

    /// Return `true` if any row in `[start_row .. start_row + count)` is present in this bitmap.
    #[inline]
    pub fn has_any_in_range(&self, start_row: u32, count: u32) -> bool {
        if count == 0 || self.containers.is_empty() {
            return false;
        }
        let base64 = start_row as u64;
        let end_excl = base64
            .saturating_add(count as u64)
            .min((u32::MAX as u64) + 1);
        if base64 >= end_excl {
            return false;
        }
        let hi_start = (base64 >> 16) as u16;
        let hi_end = ((end_excl - 1) >> 16) as u16;
        let mut idx = self.containers.partition_point(|&(k, _)| k < hi_start);
        while idx < self.containers.len() {
            let (hi, ref cont) = self.containers[idx];
            if hi > hi_end {
                break;
            }
            let cont_base = (hi as u64) << 16;
            let lo_min = base64.saturating_sub(cont_base) as u32;
            let lo_max_excl = (end_excl - cont_base).min(65_536) as u32;
            if cont.has_any_in_range(lo_min, lo_max_excl) {
                return true;
            }
            idx += 1;
        }
        false
    }

    /// In-place set union `self |= other`.
    pub fn union_with(&mut self, other: &Self) {
        if other.is_empty() {
            return;
        }
        if self.is_empty() {
            self.containers = other.containers.clone();
            return;
        }
        let mut merged = Vec::with_capacity(self.containers.len() + other.containers.len());
        let old = std::mem::take(&mut self.containers);
        let mut i = 0usize;
        let mut j = 0usize;
        let mut old_iter: Vec<Option<(u16, Container)>> = old.into_iter().map(Some).collect();
        while i < old_iter.len() && j < other.containers.len() {
            let k_a = old_iter[i].as_ref().unwrap().0;
            let k_b = other.containers[j].0;
            match k_a.cmp(&k_b) {
                Ordering::Less => {
                    merged.push(old_iter[i].take().unwrap());
                    i += 1;
                }
                Ordering::Greater => {
                    merged.push(other.containers[j].clone());
                    j += 1;
                }
                Ordering::Equal => {
                    let (k, mut c) = old_iter[i].take().unwrap();
                    c.union_with(&other.containers[j].1);
                    merged.push((k, c));
                    i += 1;
                    j += 1;
                }
            }
        }
        while i < old_iter.len() {
            merged.push(old_iter[i].take().unwrap());
            i += 1;
        }
        while j < other.containers.len() {
            merged.push(other.containers[j].clone());
            j += 1;
        }
        self.containers = merged;
    }

    /// Convert every container to its minimum-byte representation (`Array`, `Bitmap`, or `Run`).
    pub fn run_optimize(&mut self) {
        for (_, c) in &mut self.containers {
            c.optimize();
        }
    }

    /// Clear bits in `live_mask` for all rows in `[base_row .. base_row + n)` that are present in
    /// this Roaring bitmap. Runs in **O(words)** for `Bitmap` and `Run` containers and touches only
    /// overlapping 16-bit containers.
    pub fn mask_out_bitmask(&self, base_row: u32, n: usize, live_mask: &mut [u64]) {
        if n == 0 || self.containers.is_empty() || live_mask.is_empty() {
            return;
        }
        let max_bits = live_mask.len().saturating_mul(64);
        let eff_n = n.min(max_bits);
        if eff_n == 0 {
            return;
        }
        let base64 = base_row as u64;
        let end_excl = base64
            .saturating_add(eff_n as u64)
            .min((u32::MAX as u64) + 1);
        if base64 >= end_excl {
            return;
        }
        let hi_start = (base64 >> 16) as u16;
        let hi_end = ((end_excl - 1) >> 16) as u16;
        let mut idx = self.containers.partition_point(|&(k, _)| k < hi_start);
        while idx < self.containers.len() {
            let (hi, ref cont) = self.containers[idx];
            if hi > hi_end {
                break;
            }
            let cont_base = (hi as u64) << 16;
            let lo_min = if base64 > cont_base {
                (base64 - cont_base) as u32
            } else {
                0u32
            };
            let lo_max_excl = (end_excl - cont_base).min(65_536) as u32;
            cont.mask_out_range(cont_base, base64, lo_min, lo_max_excl, live_mask);
            idx += 1;
        }
    }

    /// Iterate all set row indices in strictly ascending order.
    pub fn iter(&self) -> Vec<u32> {
        let mut out = Vec::with_capacity(self.cardinality().min(16_777_216) as usize);
        for (hi, cont) in &self.containers {
            let hi_shift = (*hi as u32) << 16;
            match cont {
                Container::Array(vals) => {
                    for &v in vals {
                        out.push(hi_shift | v as u32);
                    }
                }
                Container::Bitmap(words, _) => {
                    for (w_idx, &word) in words.iter().enumerate() {
                        let mut w = word;
                        let base = hi_shift | ((w_idx as u32) << 6);
                        while w != 0 {
                            let tz = w.trailing_zeros();
                            out.push(base | tz);
                            w &= w - 1;
                        }
                    }
                }
                Container::Run(runs, _) => {
                    for &(s, lm1) in runs {
                        let end = (s as u32) + (lm1 as u32);
                        for v in (s as u32)..=end {
                            out.push(hi_shift | v);
                        }
                    }
                }
            }
        }
        out
    }

    /// Approximate heap bytes occupied by this bitmap in RAM.
    pub fn approx_heap_bytes(&self) -> usize {
        let mut bytes = self.containers.len() * std::mem::size_of::<(u16, Container)>();
        for (_, c) in &self.containers {
            bytes += match c {
                Container::Array(v) => v.len() * 2,
                Container::Bitmap(_, _) => 8_192,
                Container::Run(r, _) => r.len() * 4,
            };
        }
        bytes
    }

    fn encode_containers(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.containers.len() as u32).to_le_bytes());
        for (hi, cont) in &self.containers {
            out.extend_from_slice(&hi.to_le_bytes());
            match cont {
                Container::Array(vals) => {
                    out.push(KIND_ARRAY);
                    out.extend_from_slice(&(vals.len() as u32).to_le_bytes());
                    for &v in vals {
                        out.extend_from_slice(&v.to_le_bytes());
                    }
                }
                Container::Bitmap(words, _) => {
                    out.push(KIND_BITMAP);
                    out.extend_from_slice(&8_192u32.to_le_bytes());
                    for &w in words.iter() {
                        out.extend_from_slice(&w.to_le_bytes());
                    }
                }
                Container::Run(runs, _) => {
                    out.push(KIND_RUN);
                    out.extend_from_slice(&(runs.len() as u32).to_le_bytes());
                    for &(s, lm1) in runs {
                        out.extend_from_slice(&s.to_le_bytes());
                        out.extend_from_slice(&lm1.to_le_bytes());
                    }
                }
            }
        }
    }

    fn decode_containers(payload: &[u8], pos: &mut usize) -> Result<Self> {
        let end_u32 = pos
            .checked_add(4)
            .ok_or_else(|| DbError::Corruption("TDV1 container_count offset overflow".into()))?;
        if end_u32 > payload.len() {
            return Err(DbError::Corruption("truncated TDV1 container_count".into()));
        }
        let container_count =
            u32::from_le_bytes(payload[*pos..end_u32].try_into().unwrap()) as usize;
        *pos = end_u32;

        // Zip-bomb / allocation guard: at most 65,536 high-16 containers and >= 7B per container!
        if container_count > MAX_CONTAINERS {
            return Err(DbError::Corruption(format!(
                "TDV1 container_count {container_count} exceeds max {MAX_CONTAINERS}"
            )));
        }
        let min_needed = container_count
            .checked_mul(7)
            .and_then(|v| pos.checked_add(v))
            .ok_or_else(|| DbError::Corruption("TDV1 container table size overflow".into()))?;
        if min_needed > payload.len() {
            return Err(DbError::Corruption(
                "TDV1 truncated container table (possible zip-bomb header)".into(),
            ));
        }

        let mut containers = Vec::with_capacity(container_count);
        let mut prev_hi: Option<u16> = None;

        for _ in 0..container_count {
            let hdr_end = pos
                .checked_add(7)
                .ok_or_else(|| DbError::Corruption("TDV1 container header overflow".into()))?;
            if hdr_end > payload.len() {
                return Err(DbError::Corruption("truncated TDV1 container header".into()));
            }
            let hi = u16::from_le_bytes(payload[*pos..*pos + 2].try_into().unwrap());
            let kind = payload[*pos + 2];
            let count_or_len =
                u32::from_le_bytes(payload[*pos + 3..*pos + 7].try_into().unwrap()) as usize;
            *pos = hdr_end;

            if let Some(prev) = prev_hi
                && hi <= prev
            {
                return Err(DbError::Corruption(
                    "TDV1 containers out of order or duplicate key".into(),
                ));
            }
            prev_hi = Some(hi);

            let cont = match kind {
                KIND_ARRAY => {
                    if count_or_len == 0 || count_or_len > ARRAY_MAX_CARDINALITY {
                        return Err(DbError::Corruption(format!(
                            "TDV1 invalid ArrayContainer cardinality {count_or_len}"
                        )));
                    }
                    let byte_len = count_or_len
                        .checked_mul(2)
                        .ok_or_else(|| DbError::Corruption("TDV1 array length overflow".into()))?;
                    let body_end = pos
                        .checked_add(byte_len)
                        .ok_or_else(|| DbError::Corruption("TDV1 array offset overflow".into()))?;
                    if body_end > payload.len() {
                        return Err(DbError::Corruption("truncated TDV1 ArrayContainer".into()));
                    }
                    let mut vals = Vec::with_capacity(count_or_len);
                    let mut prev_v: Option<u16> = None;
                    for i in 0..count_or_len {
                        let off = *pos + i * 2;
                        let v = u16::from_le_bytes(payload[off..off + 2].try_into().unwrap());
                        if let Some(pv) = prev_v
                            && v <= pv
                        {
                            return Err(DbError::Corruption(
                                "TDV1 ArrayContainer values not strictly ascending".into(),
                            ));
                        }
                        prev_v = Some(v);
                        vals.push(v);
                    }
                    *pos = body_end;
                    Container::Array(vals)
                }
                KIND_BITMAP => {
                    if count_or_len != 8_192 {
                        return Err(DbError::Corruption(format!(
                            "TDV1 invalid BitmapContainer byte_len {count_or_len} != 8192"
                        )));
                    }
                    let body_end = pos
                        .checked_add(8_192)
                        .ok_or_else(|| DbError::Corruption("TDV1 bitmap offset overflow".into()))?;
                    if body_end > payload.len() {
                        return Err(DbError::Corruption("truncated TDV1 BitmapContainer".into()));
                    }
                    let mut words = Box::new([0u64; 1024]);
                    let mut card = 0u32;
                    for (i, slot) in words.iter_mut().enumerate() {
                        let off = *pos + i * 8;
                        let w = u64::from_le_bytes(payload[off..off + 8].try_into().unwrap());
                        *slot = w;
                        card += w.count_ones();
                    }
                    if card == 0 {
                        return Err(DbError::Corruption("empty TDV1 BitmapContainer".into()));
                    }
                    *pos = body_end;
                    Container::Bitmap(words, card)
                }
                KIND_RUN => {
                    if count_or_len == 0 || count_or_len > RUN_MAX_COUNT {
                        return Err(DbError::Corruption(format!(
                            "TDV1 invalid RunContainer count {count_or_len}"
                        )));
                    }
                    let byte_len = count_or_len
                        .checked_mul(4)
                        .ok_or_else(|| DbError::Corruption("TDV1 run length overflow".into()))?;
                    let body_end = pos
                        .checked_add(byte_len)
                        .ok_or_else(|| DbError::Corruption("TDV1 run offset overflow".into()))?;
                    if body_end > payload.len() {
                        return Err(DbError::Corruption("truncated TDV1 RunContainer".into()));
                    }
                    let mut runs = Vec::with_capacity(count_or_len);
                    let mut card = 0u32;
                    let mut prev_end: Option<u32> = None;
                    for i in 0..count_or_len {
                        let off = *pos + i * 4;
                        let start = u16::from_le_bytes(payload[off..off + 2].try_into().unwrap());
                        let lm1 = u16::from_le_bytes(payload[off + 2..off + 4].try_into().unwrap());
                        let end = (start as u32) + (lm1 as u32);
                        if end > u16::MAX as u32 {
                            return Err(DbError::Corruption(
                                "TDV1 RunContainer run exceeds u16::MAX".into(),
                            ));
                        }
                        if let Some(pe) = prev_end
                            && (start as u32) <= pe
                        {
                            return Err(DbError::Corruption(
                                "TDV1 RunContainer runs overlap or out of order".into(),
                            ));
                        }
                        prev_end = Some(end);
                        card += lm1 as u32 + 1;
                        runs.push((start, lm1));
                    }
                    *pos = body_end;
                    Container::Run(runs, card)
                }
                other => {
                    return Err(DbError::Corruption(format!(
                        "TDV1 unknown container kind {other}"
                    )));
                }
            };
            containers.push((hi, cont));
        }

        Ok(Self { containers })
    }
}

/// Compute the canonical `.tdv` sidecar path for a `.tseg` segment (`<segment_path>.tdv`).
pub fn tdv_path_for_segment(seg_path: &Path) -> PathBuf {
    let mut os = seg_path.as_os_str().to_os_string();
    os.push(".tdv");
    PathBuf::from(os)
}

/// Compute the staged `.tdv` sidecar path (`<segment_path>.tdv.staged`) written before
/// `MANIFEST` publication and promoted atomically once `MANIFEST` commits.
pub fn staged_tdv_path_for_segment(seg_path: &Path) -> PathBuf {
    let mut os = seg_path.as_os_str().to_os_string();
    os.push(".tdv.staged");
    PathBuf::from(os)
}

/// Durable `TDV1` Deletion Vector attached to an immutable `.tseg` columnar segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletionVector {
    pub seg_id: u64,
    pub revision: u64,
    pub bitmap: RoaringBitmap32,
}

impl DeletionVector {
    pub fn new(seg_id: u64) -> Self {
        Self {
            seg_id,
            revision: 0,
            bitmap: RoaringBitmap32::new(),
        }
    }

    pub fn from_rows(seg_id: u64, rows: &[u32]) -> Self {
        let mut bm = RoaringBitmap32::new();
        for &r in rows {
            bm.insert(r);
        }
        bm.run_optimize();
        Self {
            seg_id,
            revision: if bm.is_empty() { 0 } else { 1 },
            bitmap: bm,
        }
    }

    #[inline]
    pub fn contains(&self, row: u32) -> bool {
        self.bitmap.contains(row)
    }

    #[inline]
    pub fn has_any_in_range(&self, start_row: u32, count: u32) -> bool {
        self.bitmap.has_any_in_range(start_row, count)
    }

    #[inline]
    pub fn cardinality(&self) -> u64 {
        self.bitmap.cardinality()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.bitmap.is_empty()
    }

    #[inline]
    pub fn insert(&mut self, row: u32) -> bool {
        self.bitmap.insert(row)
    }

    #[inline]
    pub fn insert_range(&mut self, range: RangeInclusive<u32>) {
        self.bitmap.insert_range(range);
    }

    #[inline]
    pub fn union_with(&mut self, other: &Self) {
        self.bitmap.union_with(&other.bitmap);
    }

    #[inline]
    pub fn mask_out_bitmask(&self, base_row: u32, n: usize, live_mask: &mut [u64]) {
        self.bitmap.mask_out_bitmask(base_row, n, live_mask);
    }

    /// Encode this deletion vector into the `TDV1` binary wire format with trailing `CRC32C`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + self.bitmap.approx_heap_bytes().min(65_536));
        out.extend_from_slice(TDV_MAGIC);
        out.extend_from_slice(&TDV_VERSION.to_le_bytes());
        out.extend_from_slice(&self.seg_id.to_le_bytes());
        out.extend_from_slice(&self.revision.to_le_bytes());
        self.bitmap.encode_containers(&mut out);
        let crc = crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    }

    /// Decode and verify a `TDV1` binary payload (verifies magic, version, CRC32C, exact bounds,
    /// container invariants, and zip-bomb guards).
    pub fn decode(data: &[u8]) -> Result<Self> {
        // Header (24B: magic+version+seg_id+revision) + container_count (4B) + CRC32C (4B) = 32B min
        if data.len() < 32 {
            return Err(DbError::Corruption(format!(
                "truncated TDV1 payload ({} bytes < 32)",
                data.len()
            )));
        }
        if &data[0..4] != TDV_MAGIC {
            return Err(DbError::Corruption("invalid TDV1 magic bytes".into()));
        }
        let version = u32::from_le_bytes(data[4..8].try_into().unwrap());
        if version != TDV_VERSION {
            return Err(DbError::Corruption(format!(
                "unsupported TDV version {version}"
            )));
        }
        let payload = &data[..data.len() - 4];
        let stored_crc = u32::from_le_bytes(data[data.len() - 4..].try_into().unwrap());
        let computed_crc = crc32c(payload);
        if stored_crc != computed_crc {
            return Err(DbError::Corruption(format!(
                "TDV1 CRC32C mismatch (stored={stored_crc:#010x}, computed={computed_crc:#010x})"
            )));
        }
        let seg_id = u64::from_le_bytes(payload[8..16].try_into().unwrap());
        let revision = u64::from_le_bytes(payload[16..24].try_into().unwrap());
        let mut pos = 24usize;
        let bitmap = RoaringBitmap32::decode_containers(payload, &mut pos)?;
        if pos != payload.len() {
            return Err(DbError::Corruption(format!(
                "TDV1 trailing unparsed bytes ({} != {})",
                pos,
                payload.len()
            )));
        }
        Ok(Self {
            seg_id,
            revision,
            bitmap,
        })
    }

    /// Load and CRC32C-verify a `.tdv` file from disk.
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let meta = fs::metadata(path)?;
        if meta.len() > MAX_TDV_FILE_BYTES {
            return Err(DbError::Corruption(format!(
                "TDV1 file {:?} exceeds max allowed size ({} > {})",
                path,
                meta.len(),
                MAX_TDV_FILE_BYTES
            )));
        }
        let data = fs::read(path)?;
        Self::decode(&data)
    }

    /// Load a `.tdv` sidecar if it exists, or return `Ok(None)` if absent.
    pub fn load_optional(path: impl AsRef<Path>) -> Result<Option<Self>> {
        let path = path.as_ref();
        match fs::metadata(path) {
            Ok(_) => match Self::load(path) {
                Ok(dv) => Ok(Some(dv)),
                Err(DbError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Encode this deletion vector inside a `TDVS` staged wrapper bound to the exact
    /// `(tseg_len, tseg_fingerprint)` incarnation of its target `.tseg` file.
    pub fn encode_staged(&self, tseg_len: u64, tseg_fingerprint: [u8; 32]) -> Vec<u8> {
        let inner = self.encode();
        let mut out = Vec::with_capacity(STAGED_TDV_HEADER_LEN + inner.len() + 4);
        out.extend_from_slice(STAGED_TDV_MAGIC);
        out.extend_from_slice(&STAGED_TDV_VERSION.to_le_bytes());
        out.extend_from_slice(&tseg_len.to_le_bytes());
        out.extend_from_slice(&tseg_fingerprint);
        out.extend_from_slice(&inner);
        let crc = crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    }

    /// Decode a `TDVS` staged wrapper, returning `(DeletionVector, tseg_len, tseg_fingerprint)`.
    pub fn decode_staged(data: &[u8]) -> Result<(Self, u64, [u8; 32])> {
        if data.len() < STAGED_TDV_HEADER_LEN + 4 {
            return Err(DbError::Corruption(format!(
                "TDVS staged file too small ({} bytes)",
                data.len()
            )));
        }
        if &data[0..4] != STAGED_TDV_MAGIC {
            return Err(DbError::Corruption("invalid TDVS magic".into()));
        }
        let version = u32::from_le_bytes(data[4..8].try_into().unwrap());
        if version != STAGED_TDV_VERSION {
            return Err(DbError::Corruption(format!(
                "unsupported TDVS version {version}"
            )));
        }
        let body = &data[..data.len() - 4];
        let expected_crc = u32::from_le_bytes(data[data.len() - 4..].try_into().unwrap());
        let actual_crc = crc32c(body);
        if actual_crc != expected_crc {
            return Err(DbError::Corruption(format!(
                "TDVS CRC32C mismatch: expected {expected_crc:#010x}, got {actual_crc:#010x}"
            )));
        }
        let tseg_len = u64::from_le_bytes(data[8..16].try_into().unwrap());
        let mut tseg_fingerprint = [0u8; 32];
        tseg_fingerprint.copy_from_slice(&data[16..48]);
        let dv = Self::decode(&body[STAGED_TDV_HEADER_LEN..])?;
        Ok((dv, tseg_len, tseg_fingerprint))
    }

    /// Load a `.tdv.staged` wrapper if it exists, returning `Ok(None)` if absent (including
    /// when it disappears concurrently during promotion into `.tdv`).
    pub fn load_staged_optional(
        path: impl AsRef<Path>,
    ) -> Result<Option<(Self, u64, [u8; 32])>> {
        let path = path.as_ref();
        let meta = match fs::metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        if meta.len() > MAX_TDV_FILE_BYTES + (STAGED_TDV_HEADER_LEN as u64) + 4 {
            return Err(DbError::Corruption(format!(
                "TDVS file {:?} exceeds max allowed size ({})",
                path,
                meta.len()
            )));
        }
        let data = match fs::read(path) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        Self::decode_staged(&data).map(Some)
    }

    fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let seq = TMP_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
        let pid = std::process::id();
        let mut tmp_os = path.as_os_str().to_os_string();
        tmp_os.push(format!(".tmp.{pid}.{seq}"));
        let tmp_path = PathBuf::from(tmp_os);

        let write_res = (|| -> Result<()> {
            let mut f = File::create(&tmp_path)?;
            f.write_all(bytes)?;
            f.sync_data()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
        if let Err(e) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e.into());
        }
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = crate::storage::kernel_io::sync_dir(parent);
        }
        Ok(())
    }

    /// Persist this `TDV1` deletion vector atomically via sibling temp file + `fsync` + `rename`
    /// + parent directory sync. Never leaves a torn or partially-written `.tdv` file!
    pub fn save_atomic(&self, path: impl AsRef<Path>) -> Result<()> {
        let encoded = self.encode();
        Self::write_bytes_atomic(path.as_ref(), &encoded)
    }

    /// Persist this deletion vector atomically in a `TDVS` staged wrapper bound to the exact
    /// `(tseg_len, tseg_fingerprint)` incarnation of its target `.tseg` file.
    pub fn save_staged_atomic(
        &self,
        path: impl AsRef<Path>,
        tseg_len: u64,
        tseg_fingerprint: [u8; 32],
    ) -> Result<()> {
        let encoded = self.encode_staged(tseg_len, tseg_fingerprint);
        Self::write_bytes_atomic(path.as_ref(), &encoded)
    }

    /// Atomically merge `new_deleted_rows` into `<path>` (creating it if absent), bump `revision`,
    /// run container optimization, and persist atomically.
    pub fn merge_and_persist(path: impl AsRef<Path>, new_deleted_rows: &[u32]) -> Result<Self> {
        let path = path.as_ref();
        let existing_seg_id = Self::load_optional(path)?.map(|dv| dv.seg_id).unwrap_or(0);
        Self::merge_and_persist_for_segment(path, existing_seg_id, new_deleted_rows)
    }

    /// Segment-checked variant of `merge_and_persist` that verifies `seg_id` consistency.
    pub fn merge_and_persist_for_segment(
        path: impl AsRef<Path>,
        seg_id: u64,
        new_deleted_rows: &[u32],
    ) -> Result<Self> {
        let path = path.as_ref();
        let mut dv = match Self::load_optional(path)? {
            Some(existing) => {
                if existing.seg_id != 0 && seg_id != 0 && existing.seg_id != seg_id {
                    return Err(DbError::Corruption(format!(
                        "TDV1 seg_id mismatch in {:?}: file has {}, expected {}",
                        path, existing.seg_id, seg_id
                    )));
                }
                existing
            }
            None => Self::new(seg_id),
        };
        if dv.seg_id == 0 {
            dv.seg_id = seg_id;
        }
        let mut changed = false;
        for &r in new_deleted_rows {
            if dv.bitmap.insert(r) {
                changed = true;
            }
        }
        if changed || !path.exists() {
            dv.revision = dv.revision.saturating_add(1);
            dv.bitmap.run_optimize();
            dv.save_atomic(path)?;
        }
        Ok(dv)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_roaring_container_transitions_and_ops() {
        let mut bm = RoaringBitmap32::new();
        assert!(bm.is_empty());

        // 1. Insert 4,096 even rows -> stays ArrayContainer
        for i in 0..4_096u32 {
            assert!(bm.insert(i * 2));
        }
        assert_eq!(bm.cardinality(), 4_096);
        assert_eq!(bm.container_kind(0), Some(ContainerKind::Array));

        // 2. Insert 4,097th non-contiguous row -> auto-converts to BitmapContainer
        assert!(bm.insert(4_096 * 2));
        assert_eq!(bm.cardinality(), 4_097);
        assert_eq!(bm.container_kind(0), Some(ContainerKind::Bitmap));
        assert!(bm.contains(0));
        assert!(!bm.contains(1));
        assert!(bm.contains(8_192));

        // 3. Insert contiguous range filling gaps -> auto-converts to RunContainer!
        bm.insert_range(0..=10_000);
        assert_eq!(bm.cardinality(), 10_001);
        assert_eq!(bm.container_kind(0), Some(ContainerKind::Run));
        for r in 0..=10_000 {
            assert!(bm.contains(r));
        }
        assert!(!bm.contains(10_001));

        // 4. Multi-container range spanning 65,536 boundary
        bm.insert_range(65_500..=131_100);
        assert_eq!(bm.container_kind(1), Some(ContainerKind::Run));
        assert_eq!(bm.container_kind(2), Some(ContainerKind::Run));
        assert!(bm.contains(65_535));
        assert!(bm.contains(65_536));
        assert!(bm.contains(131_100));
        assert!(!bm.contains(131_101));
    }

    #[test]
    fn test_mask_out_bitmask_all_containers_aligned_and_unaligned() {
        let mut bm = RoaringBitmap32::new();
        // Container 0: Array (sparse)
        for i in [0u32, 3, 63, 64, 65, 127, 500, 65_535] {
            bm.insert(i);
        }
        assert_eq!(bm.container_kind(0), Some(ContainerKind::Array));

        // Container 1: Bitmap (5,000 even numbers)
        for i in 0..5_000u32 {
            bm.insert(65_536 + i * 2);
        }
        assert_eq!(bm.container_kind(1), Some(ContainerKind::Bitmap));

        // Container 2: Run (contiguous TTL purge)
        bm.insert_range(131_072 + 10..=131_072 + 250);
        assert_eq!(bm.container_kind(2), Some(ContainerKind::Run));

        // Test aligned & unaligned base_row values spanning container boundaries!
        for &(base, n) in &[
            (0u32, 1024usize),
            (1, 200),
            (63, 130),
            (65_500, 300),
            (65_536, 4096),
            (65_539, 500),
            (131_060, 300),
            (131_072, 300),
            (131_075, 280),
        ] {
            let words = n.div_ceil(64);
            let mut mask = vec![!0u64; words];
            bm.mask_out_bitmask(base, n, &mut mask);
            for i in 0..n {
                let row = base + i as u32;
                let bit_set = (mask[i >> 6] & (1u64 << (i & 63))) != 0;
                assert_eq!(
                    bit_set,
                    !bm.contains(row),
                    "mismatch at base={base}, i={i}, row={row}"
                );
            }
        }
    }

    #[test]
    fn test_tdv1_roundtrip_tamper_and_zip_bomb() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_tdv_unit_{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let path = dir.join("seg_00000007.tseg.tdv");

        let mut dv = DeletionVector::new(7);
        dv.insert(5);
        dv.insert_range(100..=500);
        dv.revision = 1;
        dv.save_atomic(&path).unwrap();

        let loaded = DeletionVector::load(&path).unwrap();
        assert_eq!(loaded, dv);

        // Tamper 1 bit -> CRC32C rejection!
        let mut raw = fs::read(&path).unwrap();
        raw[10] ^= 0x01;
        assert!(DeletionVector::decode(&raw).is_err());

        // Craft zip-bomb header with VALID CRC32C claiming 60,000 containers in 32B!
        let mut bomb = Vec::new();
        bomb.extend_from_slice(TDV_MAGIC);
        bomb.extend_from_slice(&TDV_VERSION.to_le_bytes());
        bomb.extend_from_slice(&7u64.to_le_bytes());
        bomb.extend_from_slice(&1u64.to_le_bytes());
        bomb.extend_from_slice(&60_000u32.to_le_bytes());
        let crc = crc32c(&bomb);
        bomb.extend_from_slice(&crc.to_le_bytes());
        assert!(DeletionVector::decode(&bomb).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
