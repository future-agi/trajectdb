//! Wave 2 Lock-Free Multi-Way L2/L3-Resident Radix Hash Aggregation Primitives.
//!
//! Pure data structures and two-pass lock-free chunk-scatter helpers used by the
//! multi-segment ClickBench / OLAP execution engines in `custom_tables.rs`:
//! - **Radix Engine 1**: 512/1024-way compact 24B-row / 40B-slot pair inline map (`Q30`–`Q32`, `Q40`, `Q41`)
//! - **Radix Engine 2**: Disjoint empty-string fast lane + 512-way radix (`Q16`, `Q18`, `Q14`)
//! - **Radix Engine 3**: Zero-copy 20B-row / 24B-slot pointer radix for strings (`Q33`, `Q34`, `Q12`) + `1-Int` (`Q15`, `Q35`)
//! - **Radix Engine 4**: 256-way lock-free L2-resident `COUNT(DISTINCT)` (`Q04`, `Q05`, `Q08`, `Q09`, `Q10`, `Q13`) + 64-way `(Int, Str)` (`Q11`)

use super::*;

#[inline]
pub(super) fn total_active_rows(active_segs: &[&CtsegMeta]) -> u64 {
    active_segs.iter().map(|s| s.row_count).sum()
}

/// Adaptive power-of-two radix fanout (`P`) scaling smoothly from unit tests & 1M datasets
/// (`lo_parts`) up to 100M datasets (`hi_parts`) so Pass-2 hash tables stay L2/L3-resident.
#[inline]
pub(super) fn adaptive_radix_parts(
    total_rows: u64,
    lo_parts: usize,
    mid_parts: usize,
    hi_parts: usize,
) -> usize {
    let p = if total_rows >= 20_000_000 {
        hi_parts
    } else if total_rows >= 2_000_000 {
        mid_parts
    } else {
        lo_parts
    };
    debug_assert!(p.is_power_of_two() && (2..=4096).contains(&p));
    p
}

/// Right-shift amount to extract the top `log2(parts)` bits of a 64-bit hash, keeping radix
/// partition routing completely orthogonal to the low bits probed by Pass-2 hash tables.
#[inline(always)]
pub(super) fn radix_part_shift(parts: usize) -> u32 {
    debug_assert!(parts.is_power_of_two() && (2..=4096).contains(&parts));
    64 - parts.trailing_zeros()
}

#[inline(always)]
pub(super) fn radix_part_of(h: u64, shift: u32) -> usize {
    (h >> shift) as usize
}

/// Lock-free-Pass-2 partitioned chunk collector for fixed-size `Copy` items.
///
/// Pass-1 workers scatter into small thread-local staging `Vec<T>`s and perform a single pointer
/// push per full chunk (zero hash-table locking!). Pass-2 workers atomically steal partitions
/// `0..P`, take all chunks, probe ONE worker-reused L2/L3-resident hash table, and drop each
/// chunk immediately after scanning it for bounded peak RSS.
pub(super) struct RadixPartChunks<T> {
    parts: Vec<Mutex<Vec<Vec<T>>>>,
    mem: CtAtomicMemGuard,
}

impl<T> RadixPartChunks<T> {
    #[inline]
    pub(super) fn new(num_parts: usize) -> Self {
        let parts = (0..num_parts).map(|_| Mutex::new(Vec::new())).collect();
        Self {
            parts,
            mem: CtAtomicMemGuard::current(),
        }
    }

    #[inline(always)]
    pub(super) fn is_failed(&self) -> bool {
        self.mem.is_failed()
    }

    #[inline]
    pub(super) fn check(&self) -> Result<()> {
        self.mem.check()
    }

    #[inline(always)]
    pub(super) fn push_chunk(&self, p: usize, chunk: Vec<T>) {
        if !chunk.is_empty() {
            let bytes = chunk.capacity().saturating_mul(std::mem::size_of::<T>());
            if !self.mem.reserve_ok(bytes) {
                return;
            }
            self.parts[p].lock().unwrap().push(chunk);
        }
    }

    #[inline]
    pub(super) fn take_part(&self, p: usize) -> Vec<Vec<T>> {
        let chunks = std::mem::take(&mut *self.parts[p].lock().unwrap());
        let bytes: usize = chunks
            .iter()
            .map(|c| c.capacity().saturating_mul(std::mem::size_of::<T>()))
            .sum();
        self.mem.release(bytes);
        chunks
    }
}

pub(super) struct RadixScatterBufs<T> {
    bufs: Vec<Vec<T>>,
    chunk_cap: usize,
    shift: u32,
}

impl<T> RadixScatterBufs<T> {
    /// Lazily allocates each partition's staging buffer on first push so sparse/filtered
    /// queries allocate zero memory for untouched partitions.
    #[inline]
    pub(super) fn new(num_parts: usize, chunk_cap: usize) -> Self {
        let bufs = (0..num_parts).map(|_| Vec::new()).collect();
        Self {
            bufs,
            chunk_cap: chunk_cap.max(16),
            shift: radix_part_shift(num_parts),
        }
    }

    #[inline(always)]
    pub(super) fn push(&mut self, hash: u64, item: T, dst: &RadixPartChunks<T>) {
        if dst.is_failed() {
            return;
        }
        let p = radix_part_of(hash, self.shift);
        let b = &mut self.bufs[p];
        if b.is_empty() {
            b.reserve_exact(self.chunk_cap);
        }
        b.push(item);
        if b.len() >= self.chunk_cap {
            let full = std::mem::replace(b, Vec::with_capacity(self.chunk_cap));
            dst.push_chunk(p, full);
        }
    }

    /// Flush all partial staging buffers at worker exit, staggering by `wid` to avoid lock convoy
    /// and trimming excess capacity on partial chunks for tight peak RSS.
    pub(super) fn flush_all(&mut self, dst: &RadixPartChunks<T>, wid: usize) {
        if dst.is_failed() {
            return;
        }
        let n = self.bufs.len();
        let mask = n - 1;
        let off = wid.wrapping_mul(7) & mask;
        for k in 0..n {
            let p = (k + off) & mask;
            if !self.bufs[p].is_empty() {
                let mut chunk = std::mem::take(&mut self.bufs[p]);
                if chunk.capacity() > chunk.len().saturating_mul(2) && chunk.capacity() >= 256 {
                    chunk.shrink_to_fit();
                }
                dst.push_chunk(p, chunk);
            }
        }
    }
}

/// Contiguous byte-arena + fixed-size header chunk for variable-length string radix partitions.
pub(super) struct StrPayloadChunk<H> {
    pub(super) bytes: Vec<u8>,
    pub(super) items: Vec<H>,
}

impl<H> StrPayloadChunk<H> {
    #[inline]
    fn new_empty() -> Self {
        Self {
            bytes: Vec::new(),
            items: Vec::new(),
        }
    }
}

pub(super) struct RadixStrChunks<H> {
    parts: Vec<Mutex<Vec<StrPayloadChunk<H>>>>,
    mem: CtAtomicMemGuard,
}

impl<H> RadixStrChunks<H> {
    #[inline]
    pub(super) fn new(num_parts: usize) -> Self {
        let parts = (0..num_parts).map(|_| Mutex::new(Vec::new())).collect();
        Self {
            parts,
            mem: CtAtomicMemGuard::current(),
        }
    }

    #[inline(always)]
    pub(super) fn is_failed(&self) -> bool {
        self.mem.is_failed()
    }

    #[inline(always)]
    pub(super) fn push_chunk(&self, p: usize, chunk: StrPayloadChunk<H>) {
        if !chunk.items.is_empty() {
            let bytes = chunk
                .bytes
                .capacity()
                .saturating_add(chunk.items.capacity().saturating_mul(std::mem::size_of::<H>()));
            if !self.mem.reserve_ok(bytes) {
                return;
            }
            self.parts[p].lock().unwrap().push(chunk);
        }
    }

    #[inline]
    pub(super) fn take_part(&self, p: usize) -> Vec<StrPayloadChunk<H>> {
        let chunks = std::mem::take(&mut *self.parts[p].lock().unwrap());
        let bytes: usize = chunks
            .iter()
            .map(|c| {
                c.bytes
                    .capacity()
                    .saturating_add(c.items.capacity().saturating_mul(std::mem::size_of::<H>()))
            })
            .sum();
        self.mem.release(bytes);
        chunks
    }
}

pub(super) struct RadixStrScatterBufs<H> {
    bufs: Vec<StrPayloadChunk<H>>,
    byte_cap: usize,
    item_cap: usize,
    shift: u32,
}

impl<H> RadixStrScatterBufs<H> {
    #[inline]
    pub(super) fn new(num_parts: usize, byte_cap: usize, item_cap: usize) -> Self {
        let bufs = (0..num_parts)
            .map(|_| StrPayloadChunk::new_empty())
            .collect();
        Self {
            bufs,
            byte_cap: byte_cap.max(4096),
            item_cap: item_cap.max(32),
            shift: radix_part_shift(num_parts),
        }
    }

    /// Push a string slice + header constructed from `(byte_off, byte_len)` into partition routed by
    /// `route_hash`. Returns `false` only if `s.len() >= u32::MAX as usize`.
    #[inline(always)]
    pub(super) fn push<F>(
        &mut self,
        route_hash: u64,
        s: &[u8],
        make_hdr: F,
        dst: &RadixStrChunks<H>,
    ) -> bool
    where
        F: FnOnce(u32, u32) -> H,
    {
        if dst.is_failed() {
            return true;
        }
        if s.len() >= u32::MAX as usize {
            return false;
        }
        let p = radix_part_of(route_hash, self.shift);
        if s.len() >= self.byte_cap {
            if !self.bufs[p].items.is_empty() {
                let prev = std::mem::replace(&mut self.bufs[p], StrPayloadChunk::new_empty());
                dst.push_chunk(p, prev);
            }
            let chunk = StrPayloadChunk {
                bytes: s.to_vec(),
                items: vec![make_hdr(0, s.len() as u32)],
            };
            dst.push_chunk(p, chunk);
            return true;
        }
        let b = &mut self.bufs[p];
        if !b.items.is_empty()
            && (b.bytes.len().saturating_add(s.len()) > self.byte_cap
                || b.items.len() >= self.item_cap)
        {
            let full = std::mem::replace(b, StrPayloadChunk::new_empty());
            dst.push_chunk(p, full);
        }
        let b = &mut self.bufs[p];
        if b.items.is_empty() {
            b.bytes.reserve(self.byte_cap.min(16_384).max(s.len()));
            b.items.reserve(self.item_cap.min(512));
        }
        let off = b.bytes.len() as u32;
        b.bytes.extend_from_slice(s);
        b.items.push(make_hdr(off, s.len() as u32));
        if b.bytes.len() >= self.byte_cap || b.items.len() >= self.item_cap {
            let full = std::mem::replace(b, StrPayloadChunk::new_empty());
            dst.push_chunk(p, full);
        }
        true
    }

    pub(super) fn flush_all(&mut self, dst: &RadixStrChunks<H>, wid: usize) {
        if dst.is_failed() {
            return;
        }
        let n = self.bufs.len();
        let mask = n - 1;
        let off = wid.wrapping_mul(7) & mask;
        for k in 0..n {
            let p = (k + off) & mask;
            if !self.bufs[p].items.is_empty() {
                let mut chunk = std::mem::replace(&mut self.bufs[p], StrPayloadChunk::new_empty());
                if chunk.bytes.capacity() > chunk.bytes.len().saturating_mul(2)
                    && chunk.bytes.capacity() >= 4096
                {
                    chunk.bytes.shrink_to_fit();
                }
                if chunk.items.capacity() > chunk.items.len().saturating_mul(2)
                    && chunk.items.capacity() >= 128
                {
                    chunk.items.shrink_to_fit();
                }
                dst.push_chunk(p, chunk);
            }
        }
    }
}

// =============================================================================
// Radix Engine 1: Compact 24B-Row / 40B-Slot Pair Inline Map (Q30, Q31, Q32, Q41)
// =============================================================================

/// Exact 24-byte scatter tuple for `(k0: i64, k1: i32)` + up to 2 `i32` agg payloads + null mask.
/// - `nulls` bit 0: `k0` is NULL (`k0` canonicalized to `0`)
/// - `nulls` bit 1: `k1` is NULL (`k1` canonicalized to `0`)
/// - `nulls` bit 2: non-CountStar agg slot 0 is NULL
/// - `nulls` bit 3: non-CountStar agg slot 1 is NULL
#[derive(Clone, Copy)]
pub(super) struct CompactPairRow {
    pub(super) k0: i64,
    pub(super) k1: i32,
    pub(super) a0: i32,
    pub(super) a1: i32,
    pub(super) nulls: u32,
}
const _: () = assert!(std::mem::size_of::<CompactPairRow>() == 24);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum CompactAggRole {
    CountStar,
    Slot0Count,
    Slot0SumAvg,
    Slot1Count,
    Slot1SumAvg,
}

#[derive(Clone, Copy)]
pub(super) struct CompactPairAggPlan {
    pub(super) n_aggs: usize,
    pub(super) roles: [CompactAggRole; 3],
    pub(super) s0_agg_idx: Option<usize>,
    pub(super) s1_agg_idx: Option<usize>,
    pub(super) s0_has_sum: bool,
    pub(super) s1_has_sum: bool,
}

impl CompactPairAggPlan {
    /// Build a compact plan when `1 <= n_aggs <= 3`, every agg is `CountStar|CountCol|SumInt|AvgInt`,
    /// at most 2 aggs are non-`CountStar`, and every `SumInt|AvgInt` column fits in `i32`.
    pub(super) fn try_build(
        aggs: &[CustomFastAgg],
        final_inline_kinds: &[InlineAggKind],
        schema: &CustomTableSchema,
        col_idx_by_low: &CtFastHashMap<String, usize>,
        active_segs: &[&CtsegMeta],
        total_rows: u64,
    ) -> Option<Self> {
        // Guarantee 30-bit row_cnt (< 1_073_741_824) and exact i64 SUM(i32) (1e9 * 2.15e9 < 9.22e18).
        if total_rows > 1_000_000_000 || final_inline_kinds.is_empty() || final_inline_kinds.len() > 3
        {
            return None;
        }
        let mut roles = [CompactAggRole::CountStar; 3];
        let mut s0_agg_idx = None;
        let mut s1_agg_idx = None;
        let mut s0_has_sum = false;
        let mut s1_has_sum = false;
        let mut non_star = 0usize;

        for (ai, (&kind, spec)) in final_inline_kinds.iter().zip(aggs.iter()).enumerate() {
            match kind {
                InlineAggKind::CountStar => {
                    roles[ai] = CompactAggRole::CountStar;
                }
                InlineAggKind::CountCol(_) => {
                    if non_star == 0 {
                        roles[ai] = CompactAggRole::Slot0Count;
                        s0_agg_idx = Some(ai);
                    } else if non_star == 1 {
                        roles[ai] = CompactAggRole::Slot1Count;
                        s1_agg_idx = Some(ai);
                    } else {
                        return None;
                    }
                    non_star += 1;
                }
                InlineAggKind::SumInt(_) | InlineAggKind::AvgInt(_) => {
                    let col_name = spec.column_name()?;
                    let ci = *col_idx_by_low.get(&col_name.to_ascii_lowercase())?;
                    if !col_guaranteed_fits_i32(active_segs, schema, ci) {
                        return None;
                    }
                    if non_star == 0 {
                        roles[ai] = CompactAggRole::Slot0SumAvg;
                        s0_agg_idx = Some(ai);
                        s0_has_sum = true;
                    } else if non_star == 1 {
                        roles[ai] = CompactAggRole::Slot1SumAvg;
                        s1_agg_idx = Some(ai);
                        s1_has_sum = true;
                    } else {
                        return None;
                    }
                    non_star += 1;
                }
                _ => return None,
            }
        }
        Some(Self {
            n_aggs: final_inline_kinds.len(),
            roles,
            s0_agg_idx,
            s1_agg_idx,
            s0_has_sum,
            s1_has_sum,
        })
    }
}

/// Returns `true` iff column `col_idx` is declared as an `i32`-fitting integer type AND every
/// active segment's zone map (when present) confirms all non-null values lie in `i32::MIN..=i32::MAX`.
#[inline]
pub(super) fn col_guaranteed_fits_i32(
    active_segs: &[&CtsegMeta],
    schema: &CustomTableSchema,
    col_idx: usize,
) -> bool {
    if !is_declared_fits_i32(&schema.columns[col_idx].col_type) {
        return false;
    }
    let cid = schema.columns[col_idx].col_id;
    for seg in active_segs {
        if seg.row_count == 0 {
            continue;
        }
        let Some(ent) = seg.cols_by_id.get(&cid) else {
            return false;
        };
        if ent.non_null_count == 0 {
            continue;
        }
        match ent.zone_map.as_ref() {
            Some(ZoneMapRange::Int { min, max }) => {
                if *min < i32::MIN as i64 || *max > i32::MAX as i64 {
                    return false;
                }
            }
            Some(ZoneMapRange::UInt { max, .. }) => {
                if *max > i32::MAX as u64 {
                    return false;
                }
            }
            // No zone map (e.g. encrypted column): decline compact i32 narrowing for 100% safety.
            _ => return false,
        }
    }
    true
}

#[inline]
pub(super) fn is_declared_fits_i32(ct: &CustomColType) -> bool {
    match ct {
        CustomColType::Nullable(inner) | CustomColType::LowCardinality(inner) => {
            is_declared_fits_i32(inner)
        }
        CustomColType::Int8
        | CustomColType::Int16
        | CustomColType::Int32
        | CustomColType::UInt8
        | CustomColType::UInt16 => true,
        _ => false,
    }
}

/// Exact 40-byte inline open-addressed hash table slot for `(k0: i64, k1: i32)` + up to 3 inline
/// numeric aggregates (at most 2 non-`CountStar`).
/// - `meta == 0` is the empty sentinel.
/// - Bits `0..30` of `meta`: group row count (`1..=1_073_741_823`).
/// - Bit 30: `k0` is NULL; Bit 31: `k1` is NULL.
#[derive(Clone, Copy)]
pub(super) struct CompactPairSlot {
    pub(super) k0: i64,
    pub(super) sum0: i64,
    pub(super) sum1: i64,
    pub(super) k1: i32,
    pub(super) meta: u32,
    pub(super) cnt0: u32,
    pub(super) cnt1: u32,
}
const _: () = assert!(std::mem::size_of::<CompactPairSlot>() == 40);

impl CompactPairSlot {
    const EMPTY: Self = Self {
        k0: 0,
        sum0: 0,
        sum1: 0,
        k1: 0,
        meta: 0,
        cnt0: 0,
        cnt1: 0,
    };
    const NULL_MASK: u32 = 0xC000_0000;
    const CNT_MASK: u32 = 0x3FFF_FFFF;

    #[inline(always)]
    pub(super) fn row_cnt(self) -> u32 {
        self.meta & Self::CNT_MASK
    }

    #[inline(always)]
    pub(super) fn key_nulls_u8(self) -> u8 {
        (self.meta >> 30) as u8
    }

    #[inline(always)]
    pub(super) fn to_packed_key(self) -> PackedPairKey {
        PackedPairKey {
            k0: self.k0,
            k1: self.k1 as i64,
            nulls: self.key_nulls_u8(),
        }
    }

    #[inline(always)]
    pub(super) fn to_inline_accs(self, plan: &CompactPairAggPlan) -> [InlineNumAcc; 3] {
        let mut out = [InlineNumAcc::ZERO; 3];
        let rcnt = self.row_cnt() as u64;
        for (dst, &role) in out.iter_mut().zip(plan.roles.iter()).take(plan.n_aggs) {
            *dst = match role {
                CompactAggRole::CountStar => InlineNumAcc {
                    int_sum: 0,
                    flt_sum: 0.0,
                    count_flags: rcnt,
                },
                CompactAggRole::Slot0Count => InlineNumAcc {
                    int_sum: 0,
                    flt_sum: 0.0,
                    count_flags: self.cnt0 as u64,
                },
                CompactAggRole::Slot0SumAvg => InlineNumAcc {
                    int_sum: self.sum0 as i128,
                    flt_sum: 0.0,
                    count_flags: self.cnt0 as u64,
                },
                CompactAggRole::Slot1Count => InlineNumAcc {
                    int_sum: 0,
                    flt_sum: 0.0,
                    count_flags: self.cnt1 as u64,
                },
                CompactAggRole::Slot1SumAvg => InlineNumAcc {
                    int_sum: self.sum1 as i128,
                    flt_sum: 0.0,
                    count_flags: self.cnt1 as u64,
                },
            };
        }
        out
    }
}

pub(super) struct CompactPairMap {
    pub(super) slots: Vec<CompactPairSlot>,
    mask: usize,
    pub(super) len: usize,
}

impl CompactPairMap {
    #[inline]
    pub(super) fn with_capacity(est: usize) -> Self {
        let cap = est.saturating_mul(2).max(16).next_power_of_two();
        Self {
            slots: vec![CompactPairSlot::EMPTY; cap],
            mask: cap - 1,
            len: 0,
        }
    }

    #[inline(always)]
    pub(super) fn hash_k(k0: i64, k1: i32, key_nulls: u8) -> u64 {
        FlatPairArenaMap::hash_pk(PackedPairKey {
            k0,
            k1: k1 as i64,
            nulls: key_nulls,
        })
    }

    #[inline]
    pub(super) fn clear(&mut self) {
        if self.len > 0 {
            self.slots.fill(CompactPairSlot::EMPTY);
            self.len = 0;
        }
    }

    #[inline(always)]
    pub(super) fn add_row(&mut self, r: CompactPairRow, plan: &CompactPairAggPlan) {
        if (self.len + 1) * 3 >= self.slots.len() * 2 {
            self.grow();
        }
        let key_nulls = (r.nulls & 3) as u8;
        let null_hi = (key_nulls as u32) << 30;
        let mut idx = (Self::hash_k(r.k0, r.k1, key_nulls) as usize) & self.mask;
        loop {
            let s = &mut self.slots[idx];
            if s.meta == 0 {
                s.k0 = r.k0;
                s.k1 = r.k1;
                s.meta = null_hi | 1;
                if plan.s0_agg_idx.is_some() && (r.nulls & (1 << 2)) == 0 {
                    s.cnt0 = 1;
                    s.sum0 = if plan.s0_has_sum { r.a0 as i64 } else { 0 };
                } else {
                    s.cnt0 = 0;
                    s.sum0 = 0;
                }
                if plan.s1_agg_idx.is_some() && (r.nulls & (1 << 3)) == 0 {
                    s.cnt1 = 1;
                    s.sum1 = if plan.s1_has_sum { r.a1 as i64 } else { 0 };
                } else {
                    s.cnt1 = 0;
                    s.sum1 = 0;
                }
                self.len += 1;
                return;
            }
            if s.k0 == r.k0 && s.k1 == r.k1 && (s.meta & CompactPairSlot::NULL_MASK) == null_hi {
                s.meta += 1;
                if plan.s0_agg_idx.is_some() && (r.nulls & (1 << 2)) == 0 {
                    s.cnt0 += 1;
                    if plan.s0_has_sum {
                        s.sum0 += r.a0 as i64;
                    }
                }
                if plan.s1_agg_idx.is_some() && (r.nulls & (1 << 3)) == 0 {
                    s.cnt1 += 1;
                    if plan.s1_has_sum {
                        s.sum1 += r.a1 as i64;
                    }
                }
                return;
            }
            idx = (idx + 1) & self.mask;
        }
    }

    #[cold]
    fn grow(&mut self) {
        let new_cap = (self.slots.len() * 2).max(16);
        let new_mask = new_cap - 1;
        let mut new_slots = vec![CompactPairSlot::EMPTY; new_cap];
        for &s in &self.slots {
            if s.meta != 0 {
                let mut idx = (Self::hash_k(s.k0, s.k1, s.key_nulls_u8()) as usize) & new_mask;
                while new_slots[idx].meta != 0 {
                    idx = (idx + 1) & new_mask;
                }
                new_slots[idx] = s;
            }
        }
        self.slots = new_slots;
        self.mask = new_mask;
    }

    #[inline]
    pub(super) fn iter_slots(&self) -> impl Iterator<Item = CompactPairSlot> + '_ {
        self.slots.iter().copied().filter(|s| s.meta != 0)
    }

    #[inline(always)]
    pub(super) fn merge_slot(&mut self, src: CompactPairSlot, plan: &CompactPairAggPlan) {
        if src.meta == 0 {
            return;
        }
        if (self.len + 1) * 3 >= self.slots.len() * 2 {
            self.grow();
        }
        let key_nulls = src.key_nulls_u8();
        let null_hi = src.meta & CompactPairSlot::NULL_MASK;
        let src_cnt = src.row_cnt();
        let mut idx = (Self::hash_k(src.k0, src.k1, key_nulls) as usize) & self.mask;
        loop {
            let s = &mut self.slots[idx];
            if s.meta == 0 {
                *s = src;
                self.len += 1;
                return;
            }
            if s.k0 == src.k0 && s.k1 == src.k1 && (s.meta & CompactPairSlot::NULL_MASK) == null_hi
            {
                s.meta = null_hi | (s.row_cnt().saturating_add(src_cnt) & CompactPairSlot::CNT_MASK);
                if plan.s0_agg_idx.is_some() {
                    s.cnt0 = s.cnt0.saturating_add(src.cnt0);
                    if plan.s0_has_sum {
                        s.sum0 += src.sum0;
                    }
                }
                if plan.s1_agg_idx.is_some() {
                    s.cnt1 = s.cnt1.saturating_add(src.cnt1);
                    if plan.s1_has_sum {
                        s.sum1 += src.sum1;
                    }
                }
                return;
            }
            idx = (idx + 1) & self.mask;
        }
    }
}

// =============================================================================
// Radix Engine 2: Disjoint Empty-String Fast Lane Pair Count Maps (Q16, Q18, Q14)
// =============================================================================

/// Exact 16-byte run-length-coalesced scatter row for Lane 0 (`s == ""`) when `n_ints == 1` (`Q16`).
#[derive(Clone, Copy)]
pub(super) struct EmptyStrSingleRow {
    pub(super) k0: i64,
    pub(super) count: u64,
}
const _: () = assert!(std::mem::size_of::<EmptyStrSingleRow>() == 16);

/// Exact 16-byte run-length-coalesced scatter row for Lane 0 (`s == ""`) when `n_ints == 2` and
/// `k1` fits in `i32` (e.g. `Q18`: `(UserID: i64, EXTRACT(MINUTE FROM EventTime): 0..=59, "")`).
/// - Bits `30..32` of `meta`: key null mask (bit 30 = `k0` NULL, bit 31 = `k1` NULL).
/// - Bits `0..30` of `meta`: coalesced run count (`1..=0x3FFF_FFFF`).
#[derive(Clone, Copy)]
pub(super) struct EmptyStrPairRow {
    pub(super) k0: i64,
    pub(super) k1: i32,
    pub(super) meta: u32,
}
const _: () = assert!(std::mem::size_of::<EmptyStrPairRow>() == 16);

impl EmptyStrPairRow {
    pub(super) const MAX_RUN_CNT: u32 = 0x3FFF_FFFF;

    #[inline(always)]
    pub(super) fn new(k0: i64, k1: i32, nulls: u8, count: u32) -> Self {
        debug_assert!((1..=Self::MAX_RUN_CNT).contains(&count));
        Self {
            k0,
            k1,
            meta: (((nulls & 3) as u32) << 30) | (count & Self::MAX_RUN_CNT),
        }
    }

    #[inline(always)]
    pub(super) fn nulls(self) -> u32 {
        self.meta >> 30
    }

    #[inline(always)]
    pub(super) fn count(self) -> u32 {
        self.meta & Self::MAX_RUN_CNT
    }
}

/// Weighted scatter row for Lane 0 (`s == ""`) when `n_ints == 2` and `k1` is full `i64`.
#[derive(Clone, Copy)]
pub(super) struct EmptyStrWidePairRow {
    pub(super) pk: PackedPairKey,
    pub(super) count: u64,
}

#[derive(Clone, Copy)]
pub(super) struct CompactPairCountSlot {
    pub(super) k0: i64,
    pub(super) count: u64, // 0 == empty
    pub(super) k1: i32,
    pub(super) nulls: u32,
}
const _: () = assert!(std::mem::size_of::<CompactPairCountSlot>() == 24);

pub(super) struct FlatCompactPairCountMap {
    slots: Vec<CompactPairCountSlot>,
    mask: usize,
    pub(super) len: usize,
}

impl FlatCompactPairCountMap {
    const EMPTY: CompactPairCountSlot = CompactPairCountSlot {
        k0: 0,
        count: 0,
        k1: 0,
        nulls: 0,
    };

    #[inline]
    pub(super) fn with_capacity(est: usize) -> Self {
        let cap = est.saturating_mul(2).max(16).next_power_of_two();
        Self {
            slots: vec![Self::EMPTY; cap],
            mask: cap - 1,
            len: 0,
        }
    }

    #[inline(always)]
    pub(super) fn hash_row(r: EmptyStrPairRow) -> u64 {
        CompactPairMap::hash_k(r.k0, r.k1, r.nulls() as u8)
    }

    #[inline]
    pub(super) fn clear(&mut self) {
        if self.len > 0 {
            self.slots.fill(Self::EMPTY);
            self.len = 0;
        }
    }

    #[inline(always)]
    pub(super) fn add_weighted(&mut self, k0: i64, k1: i32, nulls: u32, cnt: u64) {
        if cnt == 0 {
            return;
        }
        if (self.len + 1) * 3 >= self.slots.len() * 2 {
            self.grow();
        }
        let mut idx = (CompactPairMap::hash_k(k0, k1, nulls as u8) as usize) & self.mask;
        loop {
            let s = &mut self.slots[idx];
            if s.count == 0 {
                s.k0 = k0;
                s.k1 = k1;
                s.nulls = nulls;
                s.count = cnt;
                self.len += 1;
                return;
            }
            if s.k0 == k0 && s.k1 == k1 && s.nulls == nulls {
                s.count += cnt;
                return;
            }
            idx = (idx + 1) & self.mask;
        }
    }

    #[inline(always)]
    pub(super) fn add_row(&mut self, r: EmptyStrPairRow) {
        self.add_weighted(r.k0, r.k1, r.nulls(), r.count() as u64);
    }

    #[cold]
    fn grow(&mut self) {
        let new_cap = (self.slots.len() * 2).max(16);
        let new_mask = new_cap - 1;
        let mut new_slots = vec![Self::EMPTY; new_cap];
        for &s in &self.slots {
            if s.count != 0 {
                let mut idx =
                    (CompactPairMap::hash_k(s.k0, s.k1, s.nulls as u8) as usize) & new_mask;
                while new_slots[idx].count != 0 {
                    idx = (idx + 1) & new_mask;
                }
                new_slots[idx] = s;
            }
        }
        self.slots = new_slots;
        self.mask = new_mask;
    }

    #[inline]
    pub(super) fn iter(&self) -> impl Iterator<Item = CompactPairCountSlot> + '_ {
        self.slots.iter().copied().filter(|s| s.count != 0)
    }
}

/// Wide `(i64, i64, nulls) -> u64` frequency table for Lane 0 (`s == ""`) when `k1` is full `i64`.
#[derive(Clone, Copy)]
pub(super) struct WidePairCountSlot {
    pub(super) pk: PackedPairKey,
    pub(super) count: u64, // 0 == empty
}

pub(super) struct FlatWidePairCountMap {
    slots: Vec<WidePairCountSlot>,
    mask: usize,
    pub(super) len: usize,
}

impl FlatWidePairCountMap {
    const EMPTY: WidePairCountSlot = WidePairCountSlot {
        pk: PackedPairKey {
            k0: 0,
            k1: 0,
            nulls: 0,
        },
        count: 0,
    };

    #[inline]
    pub(super) fn with_capacity(est: usize) -> Self {
        let cap = est.saturating_mul(2).max(16).next_power_of_two();
        Self {
            slots: vec![Self::EMPTY; cap],
            mask: cap - 1,
            len: 0,
        }
    }

    #[inline]
    pub(super) fn clear(&mut self) {
        if self.len > 0 {
            self.slots.fill(Self::EMPTY);
            self.len = 0;
        }
    }

    #[inline(always)]
    pub(super) fn add_weighted(&mut self, pk: PackedPairKey, cnt: u64) {
        if cnt == 0 {
            return;
        }
        if (self.len + 1) * 3 >= self.slots.len() * 2 {
            self.grow();
        }
        let mut idx = (FlatPairArenaMap::hash_pk(pk) as usize) & self.mask;
        loop {
            let s = &mut self.slots[idx];
            if s.count == 0 {
                s.pk = pk;
                s.count = cnt;
                self.len += 1;
                return;
            }
            if s.pk == pk {
                s.count += cnt;
                return;
            }
            idx = (idx + 1) & self.mask;
        }
    }

    #[cold]
    fn grow(&mut self) {
        let new_cap = (self.slots.len() * 2).max(16);
        let new_mask = new_cap - 1;
        let mut new_slots = vec![Self::EMPTY; new_cap];
        for &s in &self.slots {
            if s.count != 0 {
                let mut idx = (FlatPairArenaMap::hash_pk(s.pk) as usize) & new_mask;
                while new_slots[idx].count != 0 {
                    idx = (idx + 1) & new_mask;
                }
                new_slots[idx] = s;
            }
        }
        self.slots = new_slots;
        self.mask = new_mask;
    }

    #[inline]
    pub(super) fn iter(&self) -> impl Iterator<Item = (PackedPairKey, u64)> + '_ {
        self.slots
            .iter()
            .filter(|s| s.count != 0)
            .map(|s| (s.pk, s.count))
    }
}

/// Chunk header for Lane 1 (`s0 != Some(b"")`, i.e., non-empty string or NULL string) in Radix Engine 2.
#[derive(Clone, Copy)]
pub(super) struct Lane1StrItem {
    pub(super) hash: u64,
    pub(super) i0: i64,
    pub(super) i1: i64,
    pub(super) off: u32,
    pub(super) len: u32,
    pub(super) nulls: u8,
}

// =============================================================================
// Radix Engine 3: Zero-Copy 20B-Row / 24B-Slot Pointer Radix (Q33, Q34, Q12)
// =============================================================================

/// Exact 20-byte zero-copy string pointer referencing `&tile_bufs[tile_id][off..off + len]`.
#[derive(Clone, Copy)]
pub(super) struct StrPtrRow {
    hash_lo: u32,
    hash_hi: u32,
    pub(super) tile_id: u32,
    pub(super) off: u32,
    pub(super) len: u32,
}
const _: () = assert!(std::mem::size_of::<StrPtrRow>() == 20);

impl StrPtrRow {
    #[inline(always)]
    pub(super) fn new(hash: u64, tile_id: u32, off: u32, len: u32) -> Self {
        Self {
            hash_lo: hash as u32,
            hash_hi: (hash >> 32) as u32,
            tile_id,
            off,
            len,
        }
    }

    #[inline(always)]
    pub(super) fn hash(self) -> u64 {
        (self.hash_lo as u64) | ((self.hash_hi as u64) << 32)
    }
}

/// Exact 24-byte zero-copy open-addressed slot for `1-Str + COUNT(*)` (`total_rows <= u32::MAX`).
/// `hash == 0` is the empty sentinel; occupied slots store `h | 1`.
#[derive(Clone, Copy)]
pub(super) struct StrPtrSlot {
    pub(super) hash: u64,
    pub(super) tile_id: u32,
    pub(super) off: u32,
    pub(super) len: u32,
    pub(super) count: u32,
}
const _: () = assert!(std::mem::size_of::<StrPtrSlot>() == 24);

pub(super) struct StrPtrCountMap {
    pub(super) slots: Vec<StrPtrSlot>,
    mask: usize,
    pub(super) len: usize,
}

impl StrPtrCountMap {
    const EMPTY: StrPtrSlot = StrPtrSlot {
        hash: 0,
        tile_id: 0,
        off: 0,
        len: 0,
        count: 0,
    };

    #[inline]
    pub(super) fn with_capacity(est: usize) -> Self {
        let cap = est.saturating_mul(2).max(16).next_power_of_two();
        Self {
            slots: vec![Self::EMPTY; cap],
            mask: cap - 1,
            len: 0,
        }
    }

    #[inline]
    pub(super) fn clear(&mut self) {
        if self.len > 0 {
            self.slots.fill(Self::EMPTY);
            self.len = 0;
        }
    }

    #[inline(always)]
    pub(super) fn slice_of<'t>(slot: &StrPtrSlot, tiles: &'t [Arc<Vec<u8>>]) -> &'t [u8] {
        if slot.len == 0 {
            return &[];
        }
        let st = slot.off as usize;
        &tiles[slot.tile_id as usize][st..st + slot.len as usize]
    }

    #[inline(always)]
    pub(super) fn add_ptr(&mut self, e: StrPtrRow, tiles: &[Arc<Vec<u8>>]) {
        if (self.len + 1) * 3 >= self.slots.len() * 2 {
            self.grow();
        }
        let stored_h = e.hash() | 1;
        let mut idx = (stored_h as usize) & self.mask;
        loop {
            let s = &mut self.slots[idx];
            if s.hash == 0 {
                s.hash = stored_h;
                s.tile_id = e.tile_id;
                s.off = e.off;
                s.len = e.len;
                s.count = 1;
                self.len += 1;
                return;
            }
            if s.hash == stored_h && s.len == e.len {
                if e.len == 0 || (s.tile_id == e.tile_id && s.off == e.off) {
                    s.count += 1;
                    return;
                }
                let s_st = s.off as usize;
                let e_st = e.off as usize;
                let n = e.len as usize;
                if tiles[s.tile_id as usize][s_st..s_st + n]
                    == tiles[e.tile_id as usize][e_st..e_st + n]
                {
                    s.count += 1;
                    return;
                }
            }
            idx = (idx + 1) & self.mask;
        }
    }

    #[cold]
    fn grow(&mut self) {
        let new_cap = (self.slots.len() * 2).max(16);
        let new_mask = new_cap - 1;
        let mut new_slots = vec![Self::EMPTY; new_cap];
        for &s in &self.slots {
            if s.hash != 0 {
                let mut idx = (s.hash as usize) & new_mask;
                while new_slots[idx].hash != 0 {
                    idx = (idx + 1) & new_mask;
                }
                new_slots[idx] = s;
            }
        }
        self.slots = new_slots;
        self.mask = new_mask;
    }

    #[inline]
    pub(super) fn iter_slots(&self) -> impl Iterator<Item = StrPtrSlot> + '_ {
        self.slots.iter().copied().filter(|s| s.hash != 0)
    }
}

/// Chunk header for weighted `(bytes, hash, count)` string entries (`DictStr` `Q12`, expr keys,
/// and `Q13`/`Q10` Pass-3 count merging).
#[derive(Clone, Copy)]
pub(super) struct WeightedStrItem {
    pub(super) hash: u64,
    pub(super) off: u32,
    pub(super) len: u32,
    pub(super) count: u64,
}

// =============================================================================
// Radix Engine 4: Lock-Free COUNT(DISTINCT) Helpers (Q13, Q10, Q11)
// =============================================================================

/// Chunk header for `(str, uid)` pairs in `Q13` / `Q10`.
#[derive(Clone, Copy)]
pub(super) struct StrDistItem {
    pub(super) str_hash: u64,
    pub(super) uid: i64,
    pub(super) off: u32,
    pub(super) len: u32,
}

/// Chunk header for `(k_int, str, gk_nulls, uid)` in `Q11`.
/// `gk_nulls`: bit 0 = `k_int` is NULL (`k_int == 0`), bit 1 = `str` is NULL (`len == 0`).
#[derive(Clone, Copy)]
pub(super) struct IntStrDistItem {
    pub(super) gk_hash: u64,
    pub(super) k_int: i64,
    pub(super) uid: i64,
    pub(super) off: u32,
    pub(super) len: u32,
    pub(super) gk_nulls: u8,
}

/// Chunk header for Pass-3 merged `(k_int, str, gk_nulls, count)` counts in `Q11`.
#[derive(Clone, Copy)]
pub(super) struct IntStrCountItem {
    pub(super) gk_hash: u64,
    pub(super) k_int: i64,
    pub(super) count: u64,
    pub(super) off: u32,
    pub(super) len: u32,
    pub(super) gk_nulls: u8,
}

/// Exact 32-byte open-addressed slot mapping `(k_int, &[u8], gk_nulls) -> id: u32` for `Q11` Pass 2.
#[derive(Clone, Copy)]
struct FlatIntStrIdSlot {
    hash: u64, // 0 == empty; occupied stores (gk_hash | 1)
    k_int: i64,
    off: u32,
    len: u32,
    id: u32,
    gk_nulls: u8,
}
const _: () = assert!(std::mem::size_of::<FlatIntStrIdSlot>() == 32);

impl FlatIntStrIdSlot {
    const EMPTY: Self = Self {
        hash: 0,
        k_int: 0,
        off: 0,
        len: 0,
        id: 0,
        gk_nulls: 0,
    };
}

/// Worker-reusable L2-resident `(k_int, str, gk_nulls)` + `uid` deduplicator for `Q11` Pass 2!
pub(super) struct FlatIntStrPairDistinctShard {
    arena: Vec<u8>,
    slots: Vec<FlatIntStrIdSlot>,
    mask: usize,
    len: usize,
    counts: Vec<u64>,
    pair_set: FlatPairSet,
}

impl FlatIntStrPairDistinctShard {
    #[inline]
    pub(super) fn with_capacity(est_keys: usize, est_arena: usize, est_pairs: usize) -> Self {
        let cap = est_keys.saturating_mul(2).max(16).next_power_of_two();
        Self {
            arena: Vec::with_capacity(est_arena),
            slots: vec![FlatIntStrIdSlot::EMPTY; cap],
            mask: cap - 1,
            len: 0,
            counts: Vec::with_capacity(est_keys),
            pair_set: FlatPairSet::with_capacity(est_pairs),
        }
    }

    #[inline(always)]
    pub(super) fn hash_gk_with_str_hash(k_int: i64, s_hash: u64, gk_nulls: u8) -> u64 {
        let mut h = (gk_nulls as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        h = (h.rotate_left(7) ^ (k_int as u64)).wrapping_mul(0x517C_C1B7_2722_0A95);
        if (gk_nulls & 2) == 0 {
            h = (h.rotate_left(11) ^ s_hash).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        }
        (h ^ (h >> 33)) | 1
    }

    #[inline(always)]
    pub(super) fn hash_gk(k_int: i64, s: &[u8], gk_nulls: u8) -> u64 {
        let sh = if (gk_nulls & 2) == 0 {
            ct_hash_bytes(s)
        } else {
            0
        };
        Self::hash_gk_with_str_hash(k_int, sh, gk_nulls)
    }

    #[inline]
    pub(super) fn clear(&mut self) {
        if self.len > 0 {
            self.slots.fill(FlatIntStrIdSlot::EMPTY);
            self.arena.clear();
            self.counts.clear();
            self.len = 0;
        }
        self.pair_set.clear();
    }

    #[inline(always)]
    pub(super) fn try_insert_pair(
        &mut self,
        k_int: i64,
        s: &[u8],
        gk_nulls: u8,
        gk_hash: u64,
        uid: i64,
    ) -> bool {
        if (self.len + 1) * 3 >= self.slots.len() * 2 {
            self.grow();
        }
        let stored_h = gk_hash | 1;
        let has_str = (gk_nulls & 2) == 0;
        let mut idx = (stored_h as usize) & self.mask;
        let kid: usize = loop {
            let sh = self.slots[idx].hash;
            if sh == 0 {
                let next_id = self.counts.len();
                if next_id >= u32::MAX as usize {
                    return false;
                }
                let add = if has_str { s.len() } else { 0 };
                let Some(end) = self.arena.len().checked_add(add) else {
                    return false;
                };
                if end >= u32::MAX as usize {
                    return false;
                }
                let off = if add > 0 {
                    let o = self.arena.len() as u32;
                    self.arena.extend_from_slice(s);
                    o
                } else {
                    0
                };
                self.slots[idx] = FlatIntStrIdSlot {
                    hash: stored_h,
                    k_int,
                    off,
                    len: add as u32,
                    id: next_id as u32,
                    gk_nulls,
                };
                self.counts.push(0);
                self.len += 1;
                break next_id;
            }
            if sh == stored_h
                && self.slots[idx].gk_nulls == gk_nulls
                && self.slots[idx].k_int == k_int
            {
                let sl = &self.slots[idx];
                let str_eq = !has_str
                    || (sl.len as usize == s.len()
                        && (s.is_empty()
                            || &self.arena[sl.off as usize..sl.off as usize + s.len()] == s));
                if str_eq {
                    break sl.id as usize;
                }
            }
            idx = (idx + 1) & self.mask;
        };
        if self.pair_set.insert(kid as i64, uid) {
            self.counts[kid] += 1;
        }
        true
    }

    #[cold]
    fn grow(&mut self) {
        let new_cap = (self.slots.len() * 2).max(16);
        let new_mask = new_cap - 1;
        let mut new_slots = vec![FlatIntStrIdSlot::EMPTY; new_cap];
        for &s in &self.slots {
            if s.hash != 0 {
                let mut idx = (s.hash as usize) & new_mask;
                while new_slots[idx].hash != 0 {
                    idx = (idx + 1) & new_mask;
                }
                new_slots[idx] = s;
            }
        }
        self.slots = new_slots;
        self.mask = new_mask;
    }

    #[inline]
    pub(super) fn iter_counts(&self) -> impl Iterator<Item = (i64, &[u8], u8, u64, u64)> + '_ {
        let arena = &self.arena;
        let counts = &self.counts;
        self.slots.iter().filter(|s| s.hash != 0).map(move |s| {
            let b = if (s.gk_nulls & 2) != 0 || s.len == 0 {
                &[][..]
            } else {
                let st = s.off as usize;
                &arena[st..st + s.len as usize]
            };
            (s.k_int, b, s.gk_nulls, s.hash, counts[s.id as usize])
        })
    }
}

// =============================================================================
// Radix Engine 5 (V4): Zero-Copy L2 Zipfian Hot-Domain + 256-Way Radix for Q28
// =============================================================================

/// Exact order-preserving 8-byte big-endian prefix of a byte slice (zero-padded on the right).
/// Mathematically guaranteed:
/// - `first_8_bytes_be_u64(a) < first_8_bytes_be_u64(b)` ALWAYS implies `a < b`!
/// - `first_8_bytes_be_u64(a) > first_8_bytes_be_u64(b)` ALWAYS implies `a > b`!
///   Only on prefix equality (`==`) do callers compare full slices.
#[inline(always)]
pub(super) fn first_8_bytes_be_u64(b: &[u8]) -> u64 {
    let n = b.len();
    if n >= 8 {
        u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    } else {
        let mut buf = [0u8; 8];
        buf[..n].copy_from_slice(b);
        u64::from_be_bytes(buf)
    }
}

pub(super) const Q28_HOT_CAP: usize = 16_384;
pub(super) const Q28_HOT_MASK: usize = Q28_HOT_CAP - 1;
pub(super) const Q28_HOT_MAX_OCCUPIED: usize = 8_192;
pub(super) const Q28_MAX_LOCAL_TILES: usize = 1 << 20;
const Q28_LOCAL_TID_MASK: u32 = 0x000F_FFFF;

/// Pack `(worker_id: 0..255, dom_delta: 0..15, local_tid: 0..1_048_575)` into one `u32`.
/// Because `extract_clickbench_url_domain_bytes(ref)` ALWAYS returns a sub-slice starting at offset
/// `dom_delta` (`0`, `7`, `8`, `11`, or `12`) inside `ref`, BOTH `dom` and `MIN(Referer)` are
/// addressed zero-copy from the single `min_tile_meta + min_off` pointer!
#[inline(always)]
pub(super) fn q28_pack_tile_meta(wid: usize, dom_delta: usize, local_tid: usize) -> u32 {
    debug_assert!(wid < 256 && dom_delta < 16 && local_tid < Q28_MAX_LOCAL_TILES);
    ((wid as u32) << 24) | (((dom_delta as u32) & 0xF) << 20) | ((local_tid as u32) & Q28_LOCAL_TID_MASK)
}

#[inline(always)]
pub(super) fn q28_unpack_tile_meta(meta: u32) -> (usize, usize, usize) {
    (
        (meta >> 24) as usize,
        ((meta >> 20) & 0xF) as usize,
        (meta & Q28_LOCAL_TID_MASK) as usize,
    )
}

/// Exact 32-byte zero-copy tail-spill row scattered into 256-way lock-free radix when a worker's
/// L2-resident hot-domain map reaches `8,192` occupied domains.
#[derive(Clone, Copy)]
pub(super) struct Q28RadixRow {
    pub(super) hash: u64,
    pub(super) min_pfx: u64,
    pub(super) tile_meta: u32,
    pub(super) ref_off: u32,
    pub(super) ref_len: u32,
    pub(super) dom_len: u32,
}
const _: () = assert!(std::mem::size_of::<Q28RadixRow>() == 32);

/// Exact 48-byte L2-resident open-addressed slot for Pass-1 Zipfian hot-domain pre-aggregation
/// (`16_384 * 48B = 768 KiB`, strictly inside Neoverse-V2's 1 MiB L2 cache!).
/// Also flushed as-is into the 256 Pass-2 partitions at worker exit (`<= 8_192` slots/worker).
#[derive(Clone, Copy)]
pub(super) struct Q28HotSlot {
    pub(super) hash: u64, // 0 == empty; occupied stores (h | 1)
    pub(super) len_sum: u64,
    pub(super) min_pfx: u64,
    pub(super) count: u32,
    pub(super) min_tile_meta: u32,
    pub(super) min_off: u32,
    pub(super) min_len: u32,
    pub(super) dom_len: u32,
}
const _: () = assert!(std::mem::size_of::<Q28HotSlot>() == 48);

impl Q28HotSlot {
    const EMPTY: Self = Self {
        hash: 0,
        len_sum: 0,
        min_pfx: 0,
        count: 0,
        min_tile_meta: 0,
        min_off: 0,
        min_len: 0,
        dom_len: 0,
    };
}

/// Fixed-size L2-resident Pass-1 hot-domain map (`16_384` slots, freezes inserts at `8_192` entries).
pub(super) struct Q28HotMap {
    slots: Vec<Q28HotSlot>,
    pub(super) len: usize,
}

impl Q28HotMap {
    #[inline]
    pub(super) fn new() -> Self {
        Self {
            slots: vec![Q28HotSlot::EMPTY; Q28_HOT_CAP],
            len: 0,
        }
    }

    /// Probe L2 hot map for `dom`; updates in-place on hit or inserts if `len < 8_192`.
    /// Returns `true` if absorbed into the hot map, `false` if the caller should scatter a
    /// 32-byte `Q28RadixRow` into the 256-way radix.
    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn try_add(
        &mut self,
        dom: &[u8],
        ref_bytes: &[u8],
        hash: u64,
        ref_pfx: u64,
        tile_meta: u32,
        ref_off: u32,
        ref_len: u32,
        dom_len: u32,
        my_tiles: &[Arc<Vec<u8>>],
    ) -> bool {
        let stored_h = hash | 1;
        let mut idx = (stored_h as usize) & Q28_HOT_MASK;
        loop {
            let s = &mut self.slots[idx];
            if s.hash == 0 {
                if self.len >= Q28_HOT_MAX_OCCUPIED {
                    return false;
                }
                s.hash = stored_h;
                s.len_sum = ref_len as u64;
                s.min_pfx = ref_pfx;
                s.count = 1;
                s.min_tile_meta = tile_meta;
                s.min_off = ref_off;
                s.min_len = ref_len;
                s.dom_len = dom_len;
                self.len += 1;
                return true;
            }
            if s.hash == stored_h && s.dom_len == dom_len {
                let (_, s_delta, s_ltid) = q28_unpack_tile_meta(s.min_tile_meta);
                let s_buf = my_tiles[s_ltid].as_slice();
                let s_dom_st = s.min_off as usize + s_delta;
                if &s_buf[s_dom_st..s_dom_st + dom_len as usize] == dom {
                    if s.count == u32::MAX {
                        return false;
                    }
                    s.count += 1;
                    s.len_sum += ref_len as u64;
                    if ref_pfx < s.min_pfx {
                        s.min_pfx = ref_pfx;
                        s.min_tile_meta = tile_meta;
                        s.min_off = ref_off;
                        s.min_len = ref_len;
                    } else if ref_pfx == s.min_pfx {
                        let s_ref_st = s.min_off as usize;
                        if ref_bytes < &s_buf[s_ref_st..s_ref_st + s.min_len as usize] {
                            s.min_tile_meta = tile_meta;
                            s.min_off = ref_off;
                            s.min_len = ref_len;
                        }
                    }
                    return true;
                }
            }
            idx = (idx + 1) & Q28_HOT_MASK;
        }
    }

    #[inline]
    pub(super) fn iter_occupied(&self) -> impl Iterator<Item = Q28HotSlot> + '_ {
        self.slots.iter().copied().filter(|s| s.hash != 0)
    }
}

/// Exact 48-byte Pass-2 open-addressed slot with full `u64` count for 256-way `Q28` merging.
#[derive(Clone, Copy)]
pub(super) struct Q28PartSlot {
    pub(super) hash: u64, // 0 == empty; occupied stores (h | 1)
    pub(super) len_sum: u64,
    pub(super) count: u64,
    pub(super) min_pfx: u64,
    pub(super) min_tile_meta: u32,
    pub(super) min_off: u32,
    pub(super) min_len: u32,
    pub(super) dom_len: u32,
}
const _: () = assert!(std::mem::size_of::<Q28PartSlot>() == 48);

impl Q28PartSlot {
    const EMPTY: Self = Self {
        hash: 0,
        len_sum: 0,
        count: 0,
        min_pfx: 0,
        min_tile_meta: 0,
        min_off: 0,
        min_len: 0,
        dom_len: 0,
    };

    #[inline(always)]
    pub(super) fn dom_slice<'t>(&self, worker_tiles: &'t [Vec<Arc<Vec<u8>>>]) -> &'t [u8] {
        let (w, delta, ltid) = q28_unpack_tile_meta(self.min_tile_meta);
        let st = self.min_off as usize + delta;
        &worker_tiles[w][ltid][st..st + self.dom_len as usize]
    }

    #[inline(always)]
    pub(super) fn min_ref_slice<'t>(&self, worker_tiles: &'t [Vec<Arc<Vec<u8>>>]) -> &'t [u8] {
        let (w, _, ltid) = q28_unpack_tile_meta(self.min_tile_meta);
        let st = self.min_off as usize;
        &worker_tiles[w][ltid][st..st + self.min_len as usize]
    }
}

/// Worker-reusable L2-resident Pass-2 partition map merging BOTH `Q28HotSlot`s and `Q28RadixRow`s!
pub(super) struct Q28PartMap {
    slots: Vec<Q28PartSlot>,
    mask: usize,
    pub(super) len: usize,
}

impl Q28PartMap {
    #[inline]
    pub(super) fn with_capacity(est: usize) -> Self {
        let cap = est.saturating_mul(2).max(16).next_power_of_two();
        Self {
            slots: vec![Q28PartSlot::EMPTY; cap],
            mask: cap - 1,
            len: 0,
        }
    }

    #[inline]
    pub(super) fn clear(&mut self) {
        if self.len > 0 {
            self.slots.fill(Q28PartSlot::EMPTY);
            self.len = 0;
        }
    }

    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    fn merge_entry(
        &mut self,
        stored_h: u64,
        len_sum: u64,
        count: u64,
        min_pfx: u64,
        tile_meta: u32,
        ref_off: u32,
        ref_len: u32,
        dom_len: u32,
        worker_tiles: &[Vec<Arc<Vec<u8>>>],
    ) {
        if (self.len + 1) * 3 >= self.slots.len() * 2 {
            self.grow();
        }
        let (ew, edelta, eltid) = q28_unpack_tile_meta(tile_meta);
        let e_buf = worker_tiles[ew][eltid].as_slice();
        let e_dom_st = ref_off as usize + edelta;
        let e_dom = &e_buf[e_dom_st..e_dom_st + dom_len as usize];

        let mut idx = (stored_h as usize) & self.mask;
        loop {
            let s = &mut self.slots[idx];
            if s.hash == 0 {
                s.hash = stored_h;
                s.len_sum = len_sum;
                s.count = count;
                s.min_pfx = min_pfx;
                s.min_tile_meta = tile_meta;
                s.min_off = ref_off;
                s.min_len = ref_len;
                s.dom_len = dom_len;
                self.len += 1;
                return;
            }
            if s.hash == stored_h && s.dom_len == dom_len {
                let (sw, sdelta, sltid) = q28_unpack_tile_meta(s.min_tile_meta);
                let s_buf = worker_tiles[sw][sltid].as_slice();
                let s_dom_st = s.min_off as usize + sdelta;
                if &s_buf[s_dom_st..s_dom_st + dom_len as usize] == e_dom {
                    s.len_sum += len_sum;
                    s.count += count;
                    if min_pfx < s.min_pfx {
                        s.min_pfx = min_pfx;
                        s.min_tile_meta = tile_meta;
                        s.min_off = ref_off;
                        s.min_len = ref_len;
                    } else if min_pfx == s.min_pfx {
                        let e_ref_st = ref_off as usize;
                        let s_ref_st = s.min_off as usize;
                        if e_buf[e_ref_st..e_ref_st + ref_len as usize]
                            < s_buf[s_ref_st..s_ref_st + s.min_len as usize]
                        {
                            s.min_tile_meta = tile_meta;
                            s.min_off = ref_off;
                            s.min_len = ref_len;
                        }
                    }
                    return;
                }
            }
            idx = (idx + 1) & self.mask;
        }
    }

    #[inline(always)]
    pub(super) fn merge_hot_slot(&mut self, e: Q28HotSlot, worker_tiles: &[Vec<Arc<Vec<u8>>>]) {
        self.merge_entry(
            e.hash | 1,
            e.len_sum,
            e.count as u64,
            e.min_pfx,
            e.min_tile_meta,
            e.min_off,
            e.min_len,
            e.dom_len,
            worker_tiles,
        );
    }

    #[inline(always)]
    pub(super) fn add_radix_row(&mut self, r: Q28RadixRow, worker_tiles: &[Vec<Arc<Vec<u8>>>]) {
        self.merge_entry(
            r.hash | 1,
            r.ref_len as u64,
            1,
            r.min_pfx,
            r.tile_meta,
            r.ref_off,
            r.ref_len,
            r.dom_len,
            worker_tiles,
        );
    }

    #[cold]
    fn grow(&mut self) {
        let new_cap = (self.slots.len() * 2).max(16);
        let new_mask = new_cap - 1;
        let mut new_slots = vec![Q28PartSlot::EMPTY; new_cap];
        for &s in &self.slots {
            if s.hash != 0 {
                let mut idx = (s.hash as usize) & new_mask;
                while new_slots[idx].hash != 0 {
                    idx = (idx + 1) & new_mask;
                }
                new_slots[idx] = s;
            }
        }
        self.slots = new_slots;
        self.mask = new_mask;
    }

    #[inline]
    pub(super) fn iter_occupied(&self) -> impl Iterator<Item = Q28PartSlot> + '_ {
        self.slots.iter().copied().filter(|s| s.hash != 0)
    }
}

// =============================================================================
// Radix Engine 5: Lock-Free 1-Int Sum/Avg Radix (`TPC-H Q18` HAVING Pushdown)
// =============================================================================

/// Exact 24-byte pre-aggregated scatter tuple for `1-Int + SUM/AVG(Float64)` radix (`TPC-H Q18`).
/// `cnt == 0` encodes a group with seen rows whose values were all NULL.
#[derive(Clone, Copy)]
pub(super) struct RadixIntF64Row {
    pub(super) key: i64,
    pub(super) sum: f64,
    pub(super) cnt: u64,
}
const _: () = assert!(std::mem::size_of::<RadixIntF64Row>() == 24);

/// Exact 24-byte open-addressed slot for `1-Int + SUM/AVG(Float64)` Pass-2 radix partition.
/// `cnt_flags == 0` is the empty sentinel; bit 63 is always `1` for occupied slots, and bits
/// `0..63` store the count of non-null values (`0` means an all-NULL group).
#[derive(Clone, Copy)]
pub(super) struct RadixIntF64Slot {
    pub(super) key: i64,
    pub(super) sum: f64,
    pub(super) cnt_flags: u64,
}
const _: () = assert!(std::mem::size_of::<RadixIntF64Slot>() == 24);

/// Worker-reusable L2/L3-resident `i64 -> (f64, u64)` map for `1-Int + SUM/AVG(Float64)` Pass 2.
pub(super) struct FlatIntF64Map {
    slots: Vec<RadixIntF64Slot>,
    mask: usize,
    pub(super) len: usize,
}

impl FlatIntF64Map {
    const OCCUPIED_BIT: u64 = 1u64 << 63;
    const CNT_MASK: u64 = !Self::OCCUPIED_BIT;
    const EMPTY: RadixIntF64Slot = RadixIntF64Slot {
        key: 0,
        sum: 0.0,
        cnt_flags: 0,
    };

    #[inline]
    pub(super) fn with_capacity(est: usize) -> Self {
        let cap = est.saturating_mul(2).max(16).next_power_of_two();
        Self {
            slots: vec![Self::EMPTY; cap],
            mask: cap - 1,
            len: 0,
        }
    }

    #[inline]
    pub(super) fn clear(&mut self) {
        if self.len > 0 {
            self.slots.fill(Self::EMPTY);
            self.len = 0;
        }
    }

    #[inline(always)]
    pub(super) fn add(&mut self, key: i64, sum: f64, cnt: u64) {
        if (self.len + 1) * 3 >= self.slots.len() * 2 {
            self.grow();
        }
        let mut idx = (ct_mul_hash_u64(key as u64) as usize) & self.mask;
        loop {
            let s = &mut self.slots[idx];
            if s.cnt_flags == 0 {
                s.key = key;
                s.sum = if cnt > 0 { sum } else { 0.0 };
                s.cnt_flags = Self::OCCUPIED_BIT | (cnt & Self::CNT_MASK);
                self.len += 1;
                return;
            }
            if s.key == key {
                if cnt > 0 {
                    s.sum += sum;
                    let cur = s.cnt_flags & Self::CNT_MASK;
                    s.cnt_flags = Self::OCCUPIED_BIT | (cur.saturating_add(cnt) & Self::CNT_MASK);
                }
                return;
            }
            idx = (idx + 1) & self.mask;
        }
    }

    #[cold]
    fn grow(&mut self) {
        let new_cap = (self.slots.len() * 2).max(16);
        let new_mask = new_cap - 1;
        let mut new_slots = vec![Self::EMPTY; new_cap];
        for &s in &self.slots {
            if s.cnt_flags != 0 {
                let mut idx = (ct_mul_hash_u64(s.key as u64) as usize) & new_mask;
                while new_slots[idx].cnt_flags != 0 {
                    idx = (idx + 1) & new_mask;
                }
                new_slots[idx] = s;
            }
        }
        self.slots = new_slots;
        self.mask = new_mask;
    }

    #[inline]
    pub(super) fn iter(&self) -> impl Iterator<Item = (i64, f64, u64)> + '_ {
        self.slots
            .iter()
            .filter(|s| s.cnt_flags != 0)
            .map(|s| (s.key, s.sum, s.cnt_flags & Self::CNT_MASK))
    }
}

/// Exact 32-byte pre-aggregated scatter tuple for `1-Int + SUM/AVG(Int64)` radix (`TPC-H Q18`).
#[derive(Clone, Copy)]
pub(super) struct RadixIntI128Row {
    pub(super) key: i64,
    pub(super) cnt: u64,
    pub(super) sum: i128,
}
const _: () = assert!(std::mem::size_of::<RadixIntI128Row>() == 32);

/// Exact 32-byte open-addressed slot for `1-Int + SUM/AVG(Int64)` Pass-2 radix partition.
/// `cnt_flags == 0` is the empty sentinel; bit 63 is `1` for occupied slots.
#[derive(Clone, Copy)]
pub(super) struct RadixIntI128Slot {
    pub(super) key: i64,
    pub(super) cnt_flags: u64,
    pub(super) sum: i128,
}
const _: () = assert!(std::mem::size_of::<RadixIntI128Slot>() == 32);

/// Worker-reusable L2/L3-resident `i64 -> (i128, u64)` map for `1-Int + SUM/AVG(Int64)` Pass 2.
pub(super) struct FlatIntI128Map {
    slots: Vec<RadixIntI128Slot>,
    mask: usize,
    pub(super) len: usize,
}

impl FlatIntI128Map {
    const OCCUPIED_BIT: u64 = 1u64 << 63;
    const CNT_MASK: u64 = !Self::OCCUPIED_BIT;
    const EMPTY: RadixIntI128Slot = RadixIntI128Slot {
        key: 0,
        cnt_flags: 0,
        sum: 0,
    };

    #[inline]
    pub(super) fn with_capacity(est: usize) -> Self {
        let cap = est.saturating_mul(2).max(16).next_power_of_two();
        Self {
            slots: vec![Self::EMPTY; cap],
            mask: cap - 1,
            len: 0,
        }
    }

    #[inline]
    pub(super) fn clear(&mut self) {
        if self.len > 0 {
            self.slots.fill(Self::EMPTY);
            self.len = 0;
        }
    }

    #[inline(always)]
    pub(super) fn add(&mut self, key: i64, sum: i128, cnt: u64) {
        if (self.len + 1) * 3 >= self.slots.len() * 2 {
            self.grow();
        }
        let mut idx = (ct_mul_hash_u64(key as u64) as usize) & self.mask;
        loop {
            let s = &mut self.slots[idx];
            if s.cnt_flags == 0 {
                s.key = key;
                s.sum = if cnt > 0 { sum } else { 0 };
                s.cnt_flags = Self::OCCUPIED_BIT | (cnt & Self::CNT_MASK);
                self.len += 1;
                return;
            }
            if s.key == key {
                if cnt > 0 {
                    s.sum += sum;
                    let cur = s.cnt_flags & Self::CNT_MASK;
                    s.cnt_flags = Self::OCCUPIED_BIT | (cur.saturating_add(cnt) & Self::CNT_MASK);
                }
                return;
            }
            idx = (idx + 1) & self.mask;
        }
    }

    #[cold]
    fn grow(&mut self) {
        let new_cap = (self.slots.len() * 2).max(16);
        let new_mask = new_cap - 1;
        let mut new_slots = vec![Self::EMPTY; new_cap];
        for &s in &self.slots {
            if s.cnt_flags != 0 {
                let mut idx = (ct_mul_hash_u64(s.key as u64) as usize) & new_mask;
                while new_slots[idx].cnt_flags != 0 {
                    idx = (idx + 1) & new_mask;
                }
                new_slots[idx] = s;
            }
        }
        self.slots = new_slots;
        self.mask = new_mask;
    }

    #[inline]
    pub(super) fn iter(&self) -> impl Iterator<Item = (i64, i128, u64)> + '_ {
        self.slots
            .iter()
            .filter(|s| s.cnt_flags != 0)
            .map(|s| (s.key, s.sum, s.cnt_flags & Self::CNT_MASK))
    }
}

// =============================================================================
// Radix Engine 6 (JSONBench Q2): 1-Str Low-Card GROUP BY + COUNT(*) + uniqExact(Str)
// =============================================================================

/// Exact 24-byte radix scatter header carrying a string key (`did`) and a 64-bit group bitmask
/// (`bit g = 1` iff `did` appeared in global group slot `g`; bit 63 = NULL group).
#[derive(Clone, Copy)]
pub(super) struct BitmaskStrDistItem {
    pub(super) hash: u64,
    pub(super) mask: u64,
    pub(super) off: u32,
    pub(super) len: u32,
}
const _: () = assert!(std::mem::size_of::<BitmaskStrDistItem>() == 24);

/// Worker-reusable L1/L2-resident `bytes -> u64 group bitmask` hash table for Q2 Pass 2!
pub(super) struct FlatStrBitmaskMap {
    arena: Vec<u8>,
    slots: Vec<BitmaskStrDistItem>, // hash == 0 -> empty; occupied stores (h | 1)
    mask: usize,
    pub(super) len: usize,
}

impl FlatStrBitmaskMap {
    const EMPTY: BitmaskStrDistItem = BitmaskStrDistItem {
        hash: 0,
        mask: 0,
        off: 0,
        len: 0,
    };

    #[inline]
    pub(super) fn with_capacity(est_keys: usize, est_arena: usize) -> Self {
        let cap = est_keys.saturating_mul(2).max(16).next_power_of_two();
        Self {
            arena: Vec::with_capacity(est_arena),
            slots: vec![Self::EMPTY; cap],
            mask: cap - 1,
            len: 0,
        }
    }

    #[inline]
    pub(super) fn clear(&mut self) {
        if self.len > 0 {
            self.slots.fill(Self::EMPTY);
            self.arena.clear();
            self.len = 0;
        }
    }

    #[inline(always)]
    pub(super) fn add_mask(&mut self, s: &[u8], raw_hash: u64, g_mask: u64) -> bool {
        if (self.len + 1) * 3 >= self.slots.len() * 2 {
            self.grow();
        }
        let stored_h = raw_hash | 1;
        let mut idx = (stored_h as usize) & self.mask;
        loop {
            let sh = self.slots[idx].hash;
            if sh == 0 {
                let Some(end) = self.arena.len().checked_add(s.len()) else {
                    return false;
                };
                if end >= u32::MAX as usize {
                    return false;
                }
                let off = self.arena.len() as u32;
                self.arena.extend_from_slice(s);
                self.slots[idx] = BitmaskStrDistItem {
                    hash: stored_h,
                    mask: g_mask,
                    off,
                    len: s.len() as u32,
                };
                self.len += 1;
                return true;
            }
            if sh == stored_h && self.slots[idx].len as usize == s.len() {
                let st = self.slots[idx].off as usize;
                if s.is_empty() || &self.arena[st..st + s.len()] == s {
                    self.slots[idx].mask |= g_mask;
                    return true;
                }
            }
            idx = (idx + 1) & self.mask;
        }
    }

    #[cold]
    fn grow(&mut self) {
        let new_cap = (self.slots.len() * 2).max(16);
        let new_mask = new_cap - 1;
        let mut new_slots = vec![Self::EMPTY; new_cap];
        for &s in &self.slots {
            if s.hash != 0 {
                let mut idx = (s.hash as usize) & new_mask;
                while new_slots[idx].hash != 0 {
                    idx = (idx + 1) & new_mask;
                }
                new_slots[idx] = s;
            }
        }
        self.slots = new_slots;
        self.mask = new_mask;
    }

    #[inline]
    pub(super) fn accumulate_group_distincts(&self, out_counts: &mut [u64; 64]) {
        for s in &self.slots {
            if s.hash != 0 {
                let mut m = s.mask;
                while m != 0 {
                    let bit = m.trailing_zeros() as usize;
                    out_counts[bit] += 1;
                    m &= m - 1;
                }
            }
        }
    }
}

/// Exact 24-byte radix scatter header for `64 <= G <= 4096` `(group_slot, distinct_str)` pairs.
#[derive(Clone, Copy)]
pub(super) struct SlotStrDistItem {
    pub(super) hash: u64,
    pub(super) g_slot: u32, // u32::MAX == NULL group
    pub(super) off: u32,
    pub(super) len: u32,
    pub(super) _pad: u32,
}
const _: () = assert!(std::mem::size_of::<SlotStrDistItem>() == 24);

/// Worker-reusable L2-resident `(g_slot, str_bytes)` deduplicating set for `64 <= G <= 4096`.
pub(super) struct FlatSlotStrDistSet {
    arena: Vec<u8>,
    slots: Vec<SlotStrDistItem>, // hash == 0 -> empty; occupied stores (h | 1)
    mask: usize,
    pub(super) len: usize,
}

impl FlatSlotStrDistSet {
    const EMPTY: SlotStrDistItem = SlotStrDistItem {
        hash: 0,
        g_slot: 0,
        off: 0,
        len: 0,
        _pad: 0,
    };

    #[inline]
    pub(super) fn with_capacity(est_keys: usize, est_arena: usize) -> Self {
        let cap = est_keys.saturating_mul(2).max(16).next_power_of_two();
        Self {
            arena: Vec::with_capacity(est_arena),
            slots: vec![Self::EMPTY; cap],
            mask: cap - 1,
            len: 0,
        }
    }

    #[inline]
    pub(super) fn clear(&mut self) {
        if self.len > 0 {
            self.slots.fill(Self::EMPTY);
            self.arena.clear();
            self.len = 0;
        }
    }

    #[inline(always)]
    pub(super) fn insert_pair(&mut self, g_slot: u32, s: &[u8], pair_hash: u64) -> Option<bool> {
        if (self.len + 1) * 3 >= self.slots.len() * 2 {
            self.grow();
        }
        let stored_h = pair_hash | 1;
        let mut idx = (stored_h as usize) & self.mask;
        loop {
            let sh = self.slots[idx].hash;
            if sh == 0 {
                let end = self.arena.len().checked_add(s.len())?;
                if end >= u32::MAX as usize {
                    return None;
                }
                let off = self.arena.len() as u32;
                self.arena.extend_from_slice(s);
                self.slots[idx] = SlotStrDistItem {
                    hash: stored_h,
                    g_slot,
                    off,
                    len: s.len() as u32,
                    _pad: 0,
                };
                self.len += 1;
                return Some(true);
            }
            if sh == stored_h
                && self.slots[idx].g_slot == g_slot
                && self.slots[idx].len as usize == s.len()
            {
                let st = self.slots[idx].off as usize;
                if s.is_empty() || &self.arena[st..st + s.len()] == s {
                    return Some(false);
                }
            }
            idx = (idx + 1) & self.mask;
        }
    }

    #[cold]
    fn grow(&mut self) {
        let new_cap = (self.slots.len() * 2).max(16);
        let new_mask = new_cap - 1;
        let mut new_slots = vec![Self::EMPTY; new_cap];
        for &s in &self.slots {
            if s.hash != 0 {
                let mut idx = (s.hash as usize) & new_mask;
                while new_slots[idx].hash != 0 {
                    idx = (idx + 1) & new_mask;
                }
                new_slots[idx] = s;
            }
        }
        self.slots = new_slots;
        self.mask = new_mask;
    }
}

/// Multi-segment (and 1-segment!) low-cardinality `1-Str GROUP BY` + `[CountStar?, CountDistinctCol(Str)]`
/// engine (`JSONBench Q2`).
///
/// - When distinct groups `G <= 63` (e.g. Bluesky `commit.collection`: `G = 14`), uses a 64-bit
///   group-membership bitmask per distinct `did`!
///   - When `did` is `DictStrFdbp`: Pass 1 updates a segment-local `Vec<AtomicU64>` (`seen_mask[did_code]`)
///     with read-before-RMW (`ZERO` hashing in the inner row loop!) and scatters EACH unique `did`
///     ONCE with its full 64-bit group bitmask into `P`-way lock-free radix!
///   - When `did` is `TiledZstdStr`/`ChunkedStr`/`PlainStr`: Pass 1 scatters `(1u64 << g_slot, did_bytes)`
///     into the exact same `P`-way lock-free radix!
///   - Pass 2 folds each partition in ONE worker-reused L1/L2 `FlatStrBitmaskMap`!
/// - When `64 <= G <= 4096`, falls through to exact `(g_slot, did_bytes)` `P`-way lock-free radix.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub(super) fn execute_multi_seg_1str_count_distinct_str(
    active_segs: &[&CtsegMeta],
    schema: &CustomTableSchema,
    pred_plan: &CompiledCtPlan<'_>,
    load_col_indices: &[usize],
    group_col_idx: usize,
    dist_col_idx: usize,
    aggs: &[CustomFastAgg],
    top_k: Option<&CtAggTopK>,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<Option<(Vec<(Vec<JsonValue>, Vec<JsonValue>)>, u64)>> {
    const MAX_LOW_CARD_GROUPS: usize = 4_096;
    const NULL_SLOT: u32 = u32::MAX;

    if active_segs.is_empty() {
        return Ok(Some((Vec::new(), 0)));
    }
    let total_rows = total_active_rows(active_segs);
    let num_parts = adaptive_radix_parts(total_rows, 64, 256, 256);

    // Phase 0: Prepare all segments & discover low-cardinality group dictionary.
    // Note: use flat prep for `active_segs.len() <= 16` local, or parallel seg prep!
    let mut ready_segs: Vec<FlatPreparedSeg> = Vec::with_capacity(active_segs.len());
    let mut total_pgm_sk = 0u64;
    if active_segs.len() == 1 && !active_segs[0].is_remote() {
        let full_w = ct_worker_count().max(1);
        for (seg_idx, &seg) in active_segs.iter().enumerate() {
            let Some(prep) = prepare_segment_raw_for_multi_agg(
                seg,
                schema,
                pred_plan,
                load_col_indices,
                key_ring,
                block_cache,
                full_w,
            )?
            else {
                return Ok(None);
            };
            match prep {
                PreparedSegRaw::Empty(sk) => total_pgm_sk = total_pgm_sk.saturating_add(sk),
                PreparedSegRaw::Ready {
                    raw_blocks,
                    active_col_indices,
                    pgm_row_window,
                    tile_range,
                    phase1_sels,
                    pgm_tiles_skipped,
                } => {
                    total_pgm_sk = total_pgm_sk.saturating_add(pgm_tiles_skipped);
                    ready_segs.push(FlatPreparedSeg {
                        seg_idx,
                        raw_blocks,
                        active_col_indices,
                        pgm_row_window,
                        tile_range,
                        phase1_sels,
                    });
                }
            }
        }
    } else {
        let (seg_w, per_seg_w) = multi_seg_worker_plan(active_segs);
        let preps = run_ct_tasks(active_segs.len(), seg_w, |seg_idx| {
            prepare_segment_raw_for_multi_agg(
                active_segs[seg_idx],
                schema,
                pred_plan,
                load_col_indices,
                key_ring,
                block_cache,
                per_seg_w,
            )
        })?;
        for (seg_idx, prep_opt) in preps.into_iter().enumerate() {
            let Some(prep) = prep_opt else {
                return Ok(None);
            };
            match prep {
                PreparedSegRaw::Empty(sk) => total_pgm_sk = total_pgm_sk.saturating_add(sk),
                PreparedSegRaw::Ready {
                    raw_blocks,
                    active_col_indices,
                    pgm_row_window,
                    tile_range,
                    phase1_sels,
                    pgm_tiles_skipped,
                } => {
                    total_pgm_sk = total_pgm_sk.saturating_add(pgm_tiles_skipped);
                    ready_segs.push(FlatPreparedSeg {
                        seg_idx,
                        raw_blocks,
                        active_col_indices,
                        pgm_row_window,
                        tile_range,
                        phase1_sels,
                    });
                }
            }
        }
    }
    if ready_segs.is_empty() {
        return Ok(Some((Vec::new(), total_pgm_sk)));
    }

    // Parse views & intern all group dictionary strings globally (must be low-card DictStr or all-NULL).
    let mut group_strs: Vec<Box<[u8]>> = Vec::new();
    let mut group_map: CtFastHashMap<Box<[u8]>, u32> =
        HashMap::with_hasher(CtBuildHasher::default());

    struct ParsedQ2Seg<'a> {
        row_count: usize,
        views: Vec<CtBlockView<'a>>,
        gv: usize,
        dv: usize,
        bound_pred: BoundTilePlan<'a>,
        pgm_row_window: Option<(usize, usize)>,
        phase1_sels: Option<&'a [Vec<u16>]>,
        dense_unfiltered: bool,
        /// `None` => all-NULL sparse group column; `Some(vec)` => `seg_dict_code -> global_group_slot`.
        g_code_to_slot: Option<Vec<u32>>,
        did_dict_len: Option<usize>,
        did_seen_mask: Vec<AtomicU64>,
    }

    let mut parsed: Vec<ParsedQ2Seg<'_>> = Vec::with_capacity(ready_segs.len());
    let mut flat_tiles: Vec<(usize, usize)> = Vec::new();
    let mut flat_work_rows = 0usize;

    for rseg in &ready_segs {
        let seg = active_segs[rseg.seg_idx];
        let row_count = seg.row_count as usize;
        let Some((views, col_idx_to_view)) = parse_prepared_views(
            &rseg.raw_blocks,
            &rseg.active_col_indices,
            schema,
            row_count,
            seg,
            key_ring,
            block_cache,
        )?
        else {
            return Ok(None);
        };
        let gv = col_idx_to_view[&group_col_idx];
        let dv = col_idx_to_view[&dist_col_idx];
        if !view_is_str(&views[gv]) || !view_is_str(&views[dv]) {
            return Ok(None);
        }
        let g_code_to_slot = if let Some(dict) = views[gv].dict_entries() {
            let mut remap = Vec::with_capacity(dict.len());
            for &entry in dict {
                if let Some(&slot) = group_map.get(entry) {
                    remap.push(slot);
                } else {
                    if group_strs.len() >= MAX_LOW_CARD_GROUPS {
                        return Ok(None);
                    }
                    let slot = group_strs.len() as u32;
                    let boxed: Box<[u8]> = entry.to_vec().into_boxed_slice();
                    group_strs.push(boxed.clone());
                    group_map.insert(boxed, slot);
                    remap.push(slot);
                }
            }
            Some(remap)
        } else if matches!(views[gv], CtBlockView::PlainStr { body, .. } if body.len() == row_count.div_ceil(8))
        {
            // Synthesized all-NULL sparse segment block!
            None
        } else {
            return Ok(None);
        };

        let bound_pred =
            BoundTilePlan::bind_for_seg(pred_plan, &col_idx_to_view, &views, seg, schema);
        if bound_pred.always_false {
            continue;
        }
        let sels_ref = rseg.phase1_sels.as_deref();
        let dense_unfiltered = sels_ref.is_none() && bound_pred.is_empty();
        let did_dict_len = views[dv].dict_entries().map(<[&[u8]]>::len);
        let seg_pos = parsed.len();
        let (ts, te) = rseg.tile_range;
        for t in ts..te {
            let rows_in_t = if let Some(s) = sels_ref {
                s[t].len()
            } else {
                (row_count - t * CT_TILE_ROWS).min(CT_TILE_ROWS)
            };
            if rows_in_t > 0 {
                flat_tiles.push((seg_pos, t));
                flat_work_rows = flat_work_rows.saturating_add(rows_in_t);
            }
        }
        parsed.push(ParsedQ2Seg {
            row_count,
            views,
            gv,
            dv,
            bound_pred,
            pgm_row_window: rseg.pgm_row_window,
            phase1_sels: sels_ref,
            dense_unfiltered,
            g_code_to_slot,
            did_dict_len,
            did_seen_mask: Vec::new(),
        });
    }

    if flat_tiles.is_empty() {
        return Ok(Some((Vec::new(), total_pgm_sk)));
    }

    let num_groups = group_strs.len();
    let use_bitmask64 = num_groups <= 63;

    // Allocate lock-free atomic `did_seen_mask` arrays ONLY for `use_bitmask64` + `DictStrFdbp` `did` segments!
    if use_bitmask64 {
        for ps in &mut parsed {
            if let Some(dlen) = ps.did_dict_len {
                ps.did_seen_mask = (0..dlen).map(|_| AtomicU64::new(0)).collect();
            }
        }
    }

    let workers = ct_worker_count()
        .min(flat_tiles.len())
        .min(flat_work_rows.div_ceil(2048).max(1))
        .max(1);

    let parsed_ref = parsed.as_slice();
    let ft_ref = flat_tiles.as_slice();
    let next_ft = AtomicUsize::new(0);
    let next_ft_ref = &next_ft;
    let fallback = AtomicBool::new(false);
    let fb_ref = &fallback;

    let mut total_group_counts = vec![0u64; num_groups];
    let mut total_null_group_count = 0u64;
    let mut total_group_distincts = vec![0u64; num_groups];
    let mut total_null_group_distinct = 0u64;

    if use_bitmask64 {
        let mask_parts: RadixStrChunks<BitmaskStrDistItem> = RadixStrChunks::new(num_parts);
        let mask_parts_ref = &mask_parts;

        // Pass 1A: Flat `(seg, tile)` wave across ALL CPU cores!
        // - For `DictStrFdbp` `did` segments: ZERO hashing! Read-before-RMW `AtomicU64` bitmask OR!
        // - For non-dict `did` segments: scatter `(1u64 << g_slot, did_hash, did_bytes)` into 256-way radix!
        let worker_counts: Vec<(Vec<u64>, u64)> = run_ct_workers(workers, |wid| {
            let mut local_counts = vec![0u64; num_groups];
            let mut local_null = 0u64;
            let mut sc = RadixStrScatterBufs::<BitmaskStrDistItem>::new(num_parts, 32_768, 512);
            let mut mask_buf = Vec::new();
            let mut sel_buf = Vec::new();
            let mut g_buf = [u32::MAX; 128];
            let mut d_buf = [u32::MAX; 128];
            let mut g_reader = CachedDictCodeBlockReader::new();
            let mut d_reader = CachedDictCodeBlockReader::new();
            let mut str_cursors: Vec<CtTileStrCursor<'_>> = Vec::new();
            let mut last_seg: Option<usize> = None;

            loop {
                if fb_ref.load(AtomicOrdering::Relaxed) {
                    break;
                }
                let pos = next_ft_ref.fetch_add(1, AtomicOrdering::Relaxed);
                if pos >= ft_ref.len() {
                    break;
                }
                let (seg_pos, t) = ft_ref[pos];
                let ps = &parsed_ref[seg_pos];
                if last_seg != Some(seg_pos) {
                    str_cursors.clear();
                    str_cursors.resize_with(ps.views.len(), CtTileStrCursor::new_empty);
                    g_reader.reset();
                    d_reader.reset();
                    last_seg = Some(seg_pos);
                }

                let gv = ps.gv;
                let dv = ps.dv;
                let g_remap = ps.g_code_to_slot.as_deref();
                let seen_masks = ps.did_seen_mask.as_slice();
                let is_did_dict = !seen_masks.is_empty();

                if is_did_dict && ps.dense_unfiltered {
                    let start = t * CT_TILE_ROWS;
                    let len = (ps.row_count - start).min(CT_TILE_ROWS);
                    let (r_lo, r_hi) = if let Some((w_lo, w_hi)) = ps.pgm_row_window {
                        (w_lo.max(start), w_hi.min(start + len))
                    } else {
                        (start, start + len)
                    };
                    let mut row = r_lo;
                    while row < r_hi {
                        let take = (r_hi - row).min(128);
                        ps.views[dv].unpack_dict_codes_range(row, take, &mut d_buf[..take]);
                        if let Some(remap) = g_remap {
                            ps.views[gv].unpack_dict_codes_range(row, take, &mut g_buf[..take]);
                            for j in 0..take {
                                let gc = g_buf[j];
                                let g_bit = if gc == u32::MAX {
                                    local_null += 1;
                                    1u64 << 63
                                } else {
                                    let slot = remap[gc as usize] as usize;
                                    local_counts[slot] += 1;
                                    1u64 << slot
                                };
                                let dc = d_buf[j];
                                if dc != u32::MAX {
                                    let cell = &seen_masks[dc as usize];
                                    if (cell.load(AtomicOrdering::Relaxed) & g_bit) == 0 {
                                        cell.fetch_or(g_bit, AtomicOrdering::Relaxed);
                                    }
                                }
                            }
                        } else {
                            local_null += take as u64;
                            let g_bit = 1u64 << 63;
                            for &dc in &d_buf[..take] {
                                if dc != u32::MAX {
                                    let cell = &seen_masks[dc as usize];
                                    if (cell.load(AtomicOrdering::Relaxed) & g_bit) == 0 {
                                        cell.fetch_or(g_bit, AtomicOrdering::Relaxed);
                                    }
                                }
                            }
                        }
                        row += take;
                    }
                } else {
                    let tile_start = t * CT_TILE_ROWS;
                    let tile_len = (ps.row_count - tile_start).min(CT_TILE_ROWS);
                    let rows_sels: &[u16] = if ps.dense_unfiltered && ps.pgm_row_window.is_none() {
                        sel_buf.clear();
                        sel_buf.extend(0..tile_len as u16);
                        &sel_buf
                    } else if let Some(sels) = ps.phase1_sels {
                        &sels[t]
                    } else {
                        for (c, v) in str_cursors.iter_mut().zip(ps.views.iter()) {
                            c.reset_for_tile(v, t, tile_start);
                        }
                        let words =
                            init_tile_mask(&mut mask_buf, tile_start, tile_len, ps.pgm_row_window);
                        if !eval_bound_plan_on_tile(
                            &ps.bound_pred,
                            &ps.views,
                            t,
                            tile_start,
                            tile_len,
                            &mut mask_buf[..words],
                            &mut str_cursors,
                        )? {
                            continue;
                        }
                        compact_mask_to_sel_u16(&mask_buf, words, &mut sel_buf);
                        &sel_buf
                    };
                    if rows_sels.is_empty() {
                        continue;
                    }
                    if is_did_dict {
                        for &off in rows_sels {
                            let row = tile_start + off as usize;
                            let g_bit = if let Some(remap) = g_remap {
                                match g_reader.get(&ps.views[gv], row, ps.row_count) {
                                    Some(gc) => {
                                        let slot = remap[gc] as usize;
                                        local_counts[slot] += 1;
                                        1u64 << slot
                                    }
                                    None => {
                                        local_null += 1;
                                        1u64 << 63
                                    }
                                }
                            } else {
                                local_null += 1;
                                1u64 << 63
                            };
                            if let Some(dc) = d_reader.get(&ps.views[dv], row, ps.row_count) {
                                let cell = &seen_masks[dc];
                                if (cell.load(AtomicOrdering::Relaxed) & g_bit) == 0 {
                                    cell.fetch_or(g_bit, AtomicOrdering::Relaxed);
                                }
                            }
                        }
                    } else {
                        str_cursors[dv].reset_for_tile(&ps.views[dv], t, tile_start);
                        for &off in rows_sels {
                            let row = tile_start + off as usize;
                            let g_bit = if let Some(remap) = g_remap {
                                match g_reader.get(&ps.views[gv], row, ps.row_count) {
                                    Some(gc) => {
                                        let slot = remap[gc] as usize;
                                        local_counts[slot] += 1;
                                        1u64 << slot
                                    }
                                    None => {
                                        local_null += 1;
                                        1u64 << 63
                                    }
                                }
                            } else {
                                local_null += 1;
                                1u64 << 63
                            };
                            if let Some(db) =
                                read_view_bytes_at(&ps.views[dv], &mut str_cursors[dv], row)?
                            {
                                let dh = ct_hash_bytes(db);
                                if !sc.push(
                                    dh,
                                    db,
                                    |off, len| BitmaskStrDistItem {
                                        hash: dh,
                                        mask: g_bit,
                                        off,
                                        len,
                                    },
                                    mask_parts_ref,
                                ) {
                                    fb_ref.store(true, AtomicOrdering::Relaxed);
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            sc.flush_all(mask_parts_ref, wid);
            Ok((local_counts, local_null))
        })?;
        if fallback.load(AtomicOrdering::Relaxed) {
            return Ok(None);
        }
        for (lc, ln) in worker_counts {
            for (d, s) in total_group_counts.iter_mut().zip(lc) {
                *d += s;
            }
            total_null_group_count += ln;
        }

        // Pass 1B: For `DictStrFdbp` `did` segments, scatter EACH unique seen `did` ONCE (parallel)!
        let dict_segs: Vec<usize> = parsed
            .iter()
            .enumerate()
            .filter(|(_, ps)| !ps.did_seen_mask.is_empty())
            .map(|(i, _)| i)
            .collect();
        if !dict_segs.is_empty() {
            // If only 1 segment total and it's dict-encoded, we don't even need Pass 2!
            if parsed.len() == 1 {
                let mut dist_arr = [0u64; 64];
                for cell in &parsed[0].did_seen_mask {
                    let mut m = cell.load(AtomicOrdering::Relaxed);
                    while m != 0 {
                        let bit = m.trailing_zeros() as usize;
                        dist_arr[bit] += 1;
                        m &= m - 1;
                    }
                }
                for (i, d) in total_group_distincts.iter_mut().enumerate() {
                    *d = dist_arr[i];
                }
                total_null_group_distinct = dist_arr[63];
            } else {
                // Chunk dict ranges `(seg_pos, start_code, end_code)` across all CPU cores!
                let mut dict_chunks: Vec<(usize, usize, usize)> = Vec::new();
                for &sp in &dict_segs {
                    let dlen = parsed[sp].did_seen_mask.len();
                    let mut st = 0usize;
                    while st < dlen {
                        let en = (st + 8192).min(dlen);
                        dict_chunks.push((sp, st, en));
                        st = en;
                    }
                }
                let next_dc = AtomicUsize::new(0);
                let dc_ref = dict_chunks.as_slice();
                let next_dc_ref = &next_dc;
                let sc_workers = ct_worker_count().min(dict_chunks.len()).max(1);
                let _ = run_ct_workers(sc_workers, |wid| {
                    let mut sc =
                        RadixStrScatterBufs::<BitmaskStrDistItem>::new(num_parts, 32_768, 512);
                    loop {
                        if fb_ref.load(AtomicOrdering::Relaxed) {
                            break;
                        }
                        let pos = next_dc_ref.fetch_add(1, AtomicOrdering::Relaxed);
                        if pos >= dc_ref.len() {
                            break;
                        }
                        let (sp, st, en) = dc_ref[pos];
                        let ps = &parsed_ref[sp];
                        let dict = ps.views[ps.dv].dict_entries().unwrap();
                        let masks = &ps.did_seen_mask;
                        for c in st..en {
                            let m = masks[c].load(AtomicOrdering::Relaxed);
                            if m != 0 {
                                let db = dict[c];
                                let dh = ct_hash_bytes(db);
                                if !sc.push(
                                    dh,
                                    db,
                                    |off, len| BitmaskStrDistItem {
                                        hash: dh,
                                        mask: m,
                                        off,
                                        len,
                                    },
                                    mask_parts_ref,
                                ) {
                                    fb_ref.store(true, AtomicOrdering::Relaxed);
                                    break;
                                }
                            }
                        }
                    }
                    sc.flush_all(mask_parts_ref, wid);
                    Ok(())
                })?;
                if fallback.load(AtomicOrdering::Relaxed) {
                    return Ok(None);
                }
            }
        }

        // Pass 2: Parallel L1/L2-resident dedup across `0..num_parts` (skipped if 1-seg dict shortcut ran)!
        let ran_single_seg_dict_shortcut = parsed.len() == 1 && !parsed[0].did_seen_mask.is_empty();
        if !ran_single_seg_dict_shortcut {
            let p2_workers = ct_worker_count().min(num_parts).max(1);
            let next_p = AtomicUsize::new(0);
            let next_p_ref = &next_p;
            let part_dists: Vec<[u64; 64]> = run_ct_workers(p2_workers, |_| {
                let mut map = FlatStrBitmaskMap::with_capacity(512, 16_384);
                let mut local_dist = [0u64; 64];
                loop {
                    if fb_ref.load(AtomicOrdering::Relaxed) {
                        break;
                    }
                    let p = next_p_ref.fetch_add(1, AtomicOrdering::Relaxed);
                    if p >= num_parts {
                        break;
                    }
                    let chunks = mask_parts_ref.take_part(p);
                    if chunks.is_empty() {
                        continue;
                    }
                    map.clear();
                    for chunk in chunks {
                        let bytes = chunk.bytes.as_slice();
                        for it in &chunk.items {
                            let st = it.off as usize;
                            let s = &bytes[st..st + it.len as usize];
                            if !map.add_mask(s, it.hash, it.mask) {
                                fb_ref.store(true, AtomicOrdering::Relaxed);
                                break;
                            }
                        }
                    }
                    map.accumulate_group_distincts(&mut local_dist);
                }
                Ok(local_dist)
            })?;
            if fallback.load(AtomicOrdering::Relaxed) {
                return Ok(None);
            }
            for pd in part_dists {
                for (i, d) in total_group_distincts.iter_mut().enumerate() {
                    *d += pd[i];
                }
                total_null_group_distinct += pd[63];
            }
        }
    } else {
        // General low-card path (`64 <= G <= 4096`): scatter `(g_slot, did_bytes)` into `P`-way radix!
        let slot_parts: RadixStrChunks<SlotStrDistItem> = RadixStrChunks::new(num_parts);
        let slot_parts_ref = &slot_parts;

        let worker_counts: Vec<(Vec<u64>, u64)> = run_ct_workers(workers, |wid| {
            let mut local_counts = vec![0u64; num_groups];
            let mut local_null = 0u64;
            let mut sc = RadixStrScatterBufs::<SlotStrDistItem>::new(num_parts, 32_768, 512);
            let mut mask_buf = Vec::new();
            let mut sel_buf = Vec::new();
            let mut g_reader = CachedDictCodeBlockReader::new();
            let mut str_cursors: Vec<CtTileStrCursor<'_>> = Vec::new();
            let mut last_seg: Option<usize> = None;

            loop {
                if fb_ref.load(AtomicOrdering::Relaxed) {
                    break;
                }
                let pos = next_ft_ref.fetch_add(1, AtomicOrdering::Relaxed);
                if pos >= ft_ref.len() {
                    break;
                }
                let (seg_pos, t) = ft_ref[pos];
                let ps = &parsed_ref[seg_pos];
                if last_seg != Some(seg_pos) {
                    str_cursors.clear();
                    str_cursors.resize_with(ps.views.len(), CtTileStrCursor::new_empty);
                    g_reader.reset();
                    last_seg = Some(seg_pos);
                }
                let gv = ps.gv;
                let dv = ps.dv;
                let g_remap = ps.g_code_to_slot.as_deref();
                let tile_start = t * CT_TILE_ROWS;
                let tile_len = (ps.row_count - tile_start).min(CT_TILE_ROWS);
                let rows_sels: &[u16] = if ps.dense_unfiltered && ps.pgm_row_window.is_none() {
                    sel_buf.clear();
                    sel_buf.extend(0..tile_len as u16);
                    &sel_buf
                } else if let Some(sels) = ps.phase1_sels {
                    &sels[t]
                } else {
                    for (c, v) in str_cursors.iter_mut().zip(ps.views.iter()) {
                        c.reset_for_tile(v, t, tile_start);
                    }
                    let words =
                        init_tile_mask(&mut mask_buf, tile_start, tile_len, ps.pgm_row_window);
                    if !eval_bound_plan_on_tile(
                        &ps.bound_pred,
                        &ps.views,
                        t,
                        tile_start,
                        tile_len,
                        &mut mask_buf[..words],
                        &mut str_cursors,
                    )? {
                        continue;
                    }
                    compact_mask_to_sel_u16(&mask_buf, words, &mut sel_buf);
                    &sel_buf
                };
                if rows_sels.is_empty() {
                    continue;
                }
                str_cursors[dv].reset_for_tile(&ps.views[dv], t, tile_start);
                for &off in rows_sels {
                    let row = tile_start + off as usize;
                    let g_slot = if let Some(remap) = g_remap {
                        match g_reader.get(&ps.views[gv], row, ps.row_count) {
                            Some(gc) => {
                                let slot = remap[gc];
                                local_counts[slot as usize] += 1;
                                slot
                            }
                            None => {
                                local_null += 1;
                                NULL_SLOT
                            }
                        }
                    } else {
                        local_null += 1;
                        NULL_SLOT
                    };
                    if let Some(db) = read_view_bytes_at(&ps.views[dv], &mut str_cursors[dv], row)?
                    {
                        let dh = ct_hash_bytes(db);
                        let ph = FlatPairSet::hash_pair(g_slot as i64, dh as i64);
                        if !sc.push(
                            ph,
                            db,
                            |off, len| SlotStrDistItem {
                                hash: ph,
                                g_slot,
                                off,
                                len,
                                _pad: 0,
                            },
                            slot_parts_ref,
                        ) {
                            fb_ref.store(true, AtomicOrdering::Relaxed);
                            break;
                        }
                    }
                }
            }
            sc.flush_all(slot_parts_ref, wid);
            Ok((local_counts, local_null))
        })?;
        if fallback.load(AtomicOrdering::Relaxed) {
            return Ok(None);
        }
        for (lc, ln) in worker_counts {
            for (d, s) in total_group_counts.iter_mut().zip(lc) {
                *d += s;
            }
            total_null_group_count += ln;
        }

        let p2_workers = ct_worker_count().min(num_parts).max(1);
        let next_p = AtomicUsize::new(0);
        let next_p_ref = &next_p;
        let part_dists: Vec<(Vec<u64>, u64)> = run_ct_workers(p2_workers, |_| {
            let mut set = FlatSlotStrDistSet::with_capacity(512, 16_384);
            let mut local_dist = vec![0u64; num_groups];
            let mut local_null_dist = 0u64;
            loop {
                if fb_ref.load(AtomicOrdering::Relaxed) {
                    break;
                }
                let p = next_p_ref.fetch_add(1, AtomicOrdering::Relaxed);
                if p >= num_parts {
                    break;
                }
                let chunks = slot_parts_ref.take_part(p);
                if chunks.is_empty() {
                    continue;
                }
                set.clear();
                for chunk in chunks {
                    let bytes = chunk.bytes.as_slice();
                    for it in &chunk.items {
                        let st = it.off as usize;
                        let s = &bytes[st..st + it.len as usize];
                        match set.insert_pair(it.g_slot, s, it.hash) {
                            Some(true) => {
                                if it.g_slot == NULL_SLOT {
                                    local_null_dist += 1;
                                } else {
                                    local_dist[it.g_slot as usize] += 1;
                                }
                            }
                            Some(false) => {}
                            None => {
                                fb_ref.store(true, AtomicOrdering::Relaxed);
                                break;
                            }
                        }
                    }
                }
            }
            Ok((local_dist, local_null_dist))
        })?;
        if fallback.load(AtomicOrdering::Relaxed) {
            return Ok(None);
        }
        for (ld, lnd) in part_dists {
            for (d, s) in total_group_distincts.iter_mut().zip(ld) {
                *d += s;
            }
            total_null_group_distinct += lnd;
        }
    }

    // Build final rows!
    let mut rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = Vec::with_capacity(num_groups + 1);
    for (g, bytes) in group_strs.iter().enumerate() {
        let cnt = total_group_counts[g];
        if cnt == 0 {
            continue;
        }
        let dist = total_group_distincts[g];
        let vals: Vec<JsonValue> = aggs
            .iter()
            .map(|a| match a {
                CustomFastAgg::CountStar => JsonValue::Int(cnt as i64),
                CustomFastAgg::CountDistinctCol(_) => JsonValue::Int(dist as i64),
                _ => JsonValue::Null,
            })
            .collect();
        rows.push((
            vec![JsonValue::String(
                String::from_utf8_lossy(bytes).into_owned(),
            )],
            vals,
        ));
    }
    if total_null_group_count > 0 {
        let vals: Vec<JsonValue> = aggs
            .iter()
            .map(|a| match a {
                CustomFastAgg::CountStar => JsonValue::Int(total_null_group_count as i64),
                CustomFastAgg::CountDistinctCol(_) => JsonValue::Int(total_null_group_distinct as i64),
                _ => JsonValue::Null,
            })
            .collect();
        rows.push((vec![JsonValue::Null], vals));
    }
    apply_final_rows_topk(&mut rows, top_k);
    Ok(Some((rows, total_pgm_sk)))
}

// =============================================================================
// L1 Flat Array Engine (JSONBench Q3): `(DictStrFdbp, ExtractHour[Micro]) + COUNT(*)`
// =============================================================================

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub(super) fn execute_multi_seg_dict_str_extract_hour_count(
    active_segs: &[&CtsegMeta],
    schema: &CustomTableSchema,
    pred_plan: &CompiledCtPlan<'_>,
    load_col_indices: &[usize],
    str_col_idx: usize,
    ts_col_idx: usize,
    is_micro: bool,
    str_first: bool,
    top_k: Option<&CtAggTopK>,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<Option<(Vec<(Vec<JsonValue>, Vec<JsonValue>)>, u64)>> {
    const MAX_FLAT_DICT: usize = 16_384;
    const HOURS_STRIDE: usize = 25; // 0..24 = UTC hour, 24 = NULL timestamp

    if active_segs.is_empty() {
        return Ok(Some((Vec::new(), 0)));
    }

    let mut ready_segs: Vec<FlatPreparedSeg> = Vec::with_capacity(active_segs.len());
    let mut total_pgm_sk = 0u64;
    if active_segs.len() == 1 && !active_segs[0].is_remote() {
        let full_w = ct_worker_count().max(1);
        for (seg_idx, &seg) in active_segs.iter().enumerate() {
            let Some(prep) = prepare_segment_raw_for_multi_agg(
                seg,
                schema,
                pred_plan,
                load_col_indices,
                key_ring,
                block_cache,
                full_w,
            )?
            else {
                return Ok(None);
            };
            match prep {
                PreparedSegRaw::Empty(sk) => total_pgm_sk = total_pgm_sk.saturating_add(sk),
                PreparedSegRaw::Ready {
                    raw_blocks,
                    active_col_indices,
                    pgm_row_window,
                    tile_range,
                    phase1_sels,
                    pgm_tiles_skipped,
                } => {
                    total_pgm_sk = total_pgm_sk.saturating_add(pgm_tiles_skipped);
                    ready_segs.push(FlatPreparedSeg {
                        seg_idx,
                        raw_blocks,
                        active_col_indices,
                        pgm_row_window,
                        tile_range,
                        phase1_sels,
                    });
                }
            }
        }
    } else {
        let (seg_w, per_seg_w) = multi_seg_worker_plan(active_segs);
        let preps = run_ct_tasks(active_segs.len(), seg_w, |seg_idx| {
            prepare_segment_raw_for_multi_agg(
                active_segs[seg_idx],
                schema,
                pred_plan,
                load_col_indices,
                key_ring,
                block_cache,
                per_seg_w,
            )
        })?;
        for (seg_idx, prep_opt) in preps.into_iter().enumerate() {
            let Some(prep) = prep_opt else {
                return Ok(None);
            };
            match prep {
                PreparedSegRaw::Empty(sk) => total_pgm_sk = total_pgm_sk.saturating_add(sk),
                PreparedSegRaw::Ready {
                    raw_blocks,
                    active_col_indices,
                    pgm_row_window,
                    tile_range,
                    phase1_sels,
                    pgm_tiles_skipped,
                } => {
                    total_pgm_sk = total_pgm_sk.saturating_add(pgm_tiles_skipped);
                    ready_segs.push(FlatPreparedSeg {
                        seg_idx,
                        raw_blocks,
                        active_col_indices,
                        pgm_row_window,
                        tile_range,
                        phase1_sels,
                    });
                }
            }
        }
    }
    if ready_segs.is_empty() {
        return Ok(Some((Vec::new(), total_pgm_sk)));
    }

    let mut group_strs: Vec<Box<[u8]>> = Vec::new();
    let mut group_map: CtFastHashMap<Box<[u8]>, u32> =
        HashMap::with_hasher(CtBuildHasher::default());

    struct ParsedQ3Seg<'a> {
        row_count: usize,
        views: Vec<CtBlockView<'a>>,
        sv: usize,
        tv: usize,
        bound_pred: BoundTilePlan<'a>,
        pgm_row_window: Option<(usize, usize)>,
        phase1_sels: Option<&'a [Vec<u16>]>,
        dense_unfiltered: bool,
        s_code_to_slot: Option<Vec<u32>>,
    }

    let mut parsed: Vec<ParsedQ3Seg<'_>> = Vec::with_capacity(ready_segs.len());
    let mut flat_tiles: Vec<(usize, usize)> = Vec::new();
    let mut flat_work_rows = 0usize;

    for rseg in &ready_segs {
        let seg = active_segs[rseg.seg_idx];
        let row_count = seg.row_count as usize;
        let Some((views, col_idx_to_view)) = parse_prepared_views(
            &rseg.raw_blocks,
            &rseg.active_col_indices,
            schema,
            row_count,
            seg,
            key_ring,
            block_cache,
        )?
        else {
            return Ok(None);
        };
        let sv = col_idx_to_view[&str_col_idx];
        let tv = col_idx_to_view[&ts_col_idx];
        if !views[tv].is_int_col() {
            return Ok(None);
        }
        let s_code_to_slot = if let Some(dict) = views[sv].dict_entries() {
            let mut remap = Vec::with_capacity(dict.len());
            for &entry in dict {
                if let Some(&slot) = group_map.get(entry) {
                    remap.push(slot);
                } else {
                    if group_strs.len() >= MAX_FLAT_DICT {
                        return Ok(None);
                    }
                    let slot = group_strs.len() as u32;
                    let boxed: Box<[u8]> = entry.to_vec().into_boxed_slice();
                    group_strs.push(boxed.clone());
                    group_map.insert(boxed, slot);
                    remap.push(slot);
                }
            }
            Some(remap)
        } else if matches!(views[sv], CtBlockView::PlainStr { body, .. } if body.len() == row_count.div_ceil(8))
        {
            None
        } else {
            return Ok(None);
        };
        let bound_pred =
            BoundTilePlan::bind_for_seg(pred_plan, &col_idx_to_view, &views, seg, schema);
        if bound_pred.always_false {
            continue;
        }
        let sels_ref = rseg.phase1_sels.as_deref();
        let dense_unfiltered = sels_ref.is_none() && bound_pred.is_empty();
        let seg_pos = parsed.len();
        let (ts, te) = rseg.tile_range;
        for t in ts..te {
            let rows_in_t = if let Some(s) = sels_ref {
                s[t].len()
            } else {
                (row_count - t * CT_TILE_ROWS).min(CT_TILE_ROWS)
            };
            if rows_in_t > 0 {
                flat_tiles.push((seg_pos, t));
                flat_work_rows = flat_work_rows.saturating_add(rows_in_t);
            }
        }
        parsed.push(ParsedQ3Seg {
            row_count,
            views,
            sv,
            tv,
            bound_pred,
            pgm_row_window: rseg.pgm_row_window,
            phase1_sels: sels_ref,
            dense_unfiltered,
            s_code_to_slot,
        });
    }

    if flat_tiles.is_empty() {
        return Ok(Some((Vec::new(), total_pgm_sk)));
    }

    let num_str_slots = group_strs.len();
    let null_str_slot = num_str_slots;
    let table_len = (num_str_slots + 1) * HOURS_STRIDE;

    let workers = ct_worker_count()
        .min(flat_tiles.len())
        .min(flat_work_rows.div_ceil(2048).max(1))
        .max(1);
    let parsed_ref = parsed.as_slice();
    let ft_ref = flat_tiles.as_slice();
    let next_ft = AtomicUsize::new(0);
    let next_ft_ref = &next_ft;

    #[inline(always)]
    fn fast_hour_slot(ts: i64, is_micro: bool) -> usize {
        if is_micro {
            if ts >= 0 {
                (((ts as u64 / 1_000_000) % 86_400) / 3_600) as usize
            } else {
                epoch_us_i64_to_hour_of_day(ts) as usize
            }
        } else {
            epoch_i64_to_hour_of_day(ts) as usize
        }
    }

    let partials: Vec<Vec<u64>> = run_ct_workers(workers, |_| {
        let mut counts = vec![0u64; table_len];
        let mut mask_buf = Vec::new();
        let mut sel_buf = Vec::new();
        let mut c_buf = [u32::MAX; 128];
        let mut t_buf = [0i64; 128];
        let mut c_reader = CachedDictCodeBlockReader::new();
        let mut t_reader = CachedI64BlockReader::new();
        let mut str_cursors: Vec<CtTileStrCursor<'_>> = Vec::new();
        let mut last_seg: Option<usize> = None;

        loop {
            let pos = next_ft_ref.fetch_add(1, AtomicOrdering::Relaxed);
            if pos >= ft_ref.len() {
                break;
            }
            let (seg_pos, t) = ft_ref[pos];
            let ps = &parsed_ref[seg_pos];
            if last_seg != Some(seg_pos) {
                str_cursors.clear();
                str_cursors.resize_with(ps.views.len(), CtTileStrCursor::new_empty);
                c_reader.reset();
                t_reader.reset();
                last_seg = Some(seg_pos);
            }
            let sv = ps.sv;
            let tv = ps.tv;
            let s_remap = ps.s_code_to_slot.as_deref();
            let tv_nbm = ps.views[tv].null_bitmap();

            if ps.dense_unfiltered {
                let start = t * CT_TILE_ROWS;
                let len = (ps.row_count - start).min(CT_TILE_ROWS);
                let (r_lo, r_hi) = if let Some((w_lo, w_hi)) = ps.pgm_row_window {
                    (w_lo.max(start), w_hi.min(start + len))
                } else {
                    (start, start + len)
                };
                let mut row = r_lo;
                while row < r_hi {
                    let take = (r_hi - row).min(128);
                    ps.views[tv].unpack_i64_range(row, take, &mut t_buf[..take]);
                    if let Some(remap) = s_remap {
                        ps.views[sv].unpack_dict_codes_range(row, take, &mut c_buf[..take]);
                        if let Some(nbm) = tv_nbm {
                            for j in 0..take {
                                let r = row + j;
                                let s_slot = if c_buf[j] == u32::MAX {
                                    null_str_slot
                                } else {
                                    remap[c_buf[j] as usize] as usize
                                };
                                let h_slot = if (nbm[r >> 3] & (1u8 << (r & 7))) != 0 {
                                    24
                                } else {
                                    fast_hour_slot(t_buf[j], is_micro)
                                };
                                counts[s_slot * HOURS_STRIDE + h_slot] += 1;
                            }
                        } else {
                            for j in 0..take {
                                let s_slot = if c_buf[j] == u32::MAX {
                                    null_str_slot
                                } else {
                                    remap[c_buf[j] as usize] as usize
                                };
                                let h_slot = fast_hour_slot(t_buf[j], is_micro);
                                counts[s_slot * HOURS_STRIDE + h_slot] += 1;
                            }
                        }
                    } else {
                        for (j, &ts_v) in t_buf.iter().enumerate().take(take) {
                            let r = row + j;
                            let h_slot = if tv_nbm
                                .is_some_and(|nbm| (nbm[r >> 3] & (1u8 << (r & 7))) != 0)
                            {
                                24
                            } else {
                                fast_hour_slot(ts_v, is_micro)
                            };
                            counts[null_str_slot * HOURS_STRIDE + h_slot] += 1;
                        }
                    }
                    row += take;
                }
            } else {
                let tile_start = t * CT_TILE_ROWS;
                let tile_len = (ps.row_count - tile_start).min(CT_TILE_ROWS);
                let rows_sels: &[u16] = if let Some(sels) = ps.phase1_sels {
                    &sels[t]
                } else {
                    for (c, v) in str_cursors.iter_mut().zip(ps.views.iter()) {
                        c.reset_for_tile(v, t, tile_start);
                    }
                    let words =
                        init_tile_mask(&mut mask_buf, tile_start, tile_len, ps.pgm_row_window);
                    if !eval_bound_plan_on_tile(
                        &ps.bound_pred,
                        &ps.views,
                        t,
                        tile_start,
                        tile_len,
                        &mut mask_buf[..words],
                        &mut str_cursors,
                    )? {
                        continue;
                    }
                    compact_mask_to_sel_u16(&mask_buf, words, &mut sel_buf);
                    &sel_buf
                };
                if rows_sels.is_empty() {
                    continue;
                }
                for &off in rows_sels {
                    let row = tile_start + off as usize;
                    let s_slot = if let Some(remap) = s_remap {
                        match c_reader.get(&ps.views[sv], row, ps.row_count) {
                            Some(gc) => remap[gc] as usize,
                            None => null_str_slot,
                        }
                    } else {
                        null_str_slot
                    };
                    let h_slot = match t_reader.get(&ps.views[tv], row, ps.row_count) {
                        Some(ts) => fast_hour_slot(ts, is_micro),
                        None => 24,
                    };
                    counts[s_slot * HOURS_STRIDE + h_slot] += 1;
                }
            }
        }
        Ok(counts)
    })?;

    let mut merged = vec![0u64; table_len];
    for p in partials {
        for (d, s) in merged.iter_mut().zip(p) {
            *d += s;
        }
    }

    let mut rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = Vec::new();
    for s_slot in 0..=num_str_slots {
        let base = s_slot * HOURS_STRIDE;
        let mut s_val_opt: Option<JsonValue> = None;
        for h in 0..HOURS_STRIDE {
            let c = merged[base + h];
            if c == 0 {
                continue;
            }
            let sv = s_val_opt.get_or_insert_with(|| {
                group_strs.get(s_slot).map_or(JsonValue::Null, |b| {
                    JsonValue::String(String::from_utf8_lossy(b).into_owned())
                })
            });
            let hv = if h == 24 {
                JsonValue::Null
            } else {
                JsonValue::Int(h as i64)
            };
            let gkeys = if str_first {
                vec![sv.clone(), hv]
            } else {
                vec![hv, sv.clone()]
            };
            rows.push((gkeys, vec![JsonValue::Int(c as i64)]));
        }
    }
    apply_final_rows_topk(&mut rows, top_k);
    Ok(Some((rows, total_pgm_sk)))
}

// =============================================================================
// Radix Engine 7 (JSONBench Q4 & Q5): 256-Way Lock-Free `1-Str GROUP BY + MIN/MAX(Int64)`
// =============================================================================

/// Exact 32-byte scatter & Pass-2 open-addressed slot for `1-Str + MIN(i64) / MAX(i64)` (`Q4`/`Q5`).
/// - `hash == 0` is the empty sentinel; occupied slots store `h | 1`.
/// - Bit 31 of `len_flags` = `has_val` (`1` if at least one non-null `i64` was observed for this key).
#[derive(Clone, Copy)]
pub(super) struct StrMinMaxSlot {
    pub(super) hash: u64,
    pub(super) min_v: i64,
    pub(super) max_v: i64,
    pub(super) off: u32,
    pub(super) len_flags: u32,
}
const _: () = assert!(std::mem::size_of::<StrMinMaxSlot>() == 32);

impl StrMinMaxSlot {
    const EMPTY: Self = Self {
        hash: 0,
        min_v: i64::MAX,
        max_v: i64::MIN,
        off: 0,
        len_flags: 0,
    };
    const HAS_VAL_BIT: u32 = 1u32 << 31;
    const LEN_MASK: u32 = !Self::HAS_VAL_BIT;

    #[inline(always)]
    pub(super) fn str_len(self) -> usize {
        (self.len_flags & Self::LEN_MASK) as usize
    }

    #[inline(always)]
    pub(super) fn has_val(self) -> bool {
        (self.len_flags & Self::HAS_VAL_BIT) != 0
    }
}

/// Worker-reusable L2-resident `bytes -> (min_i64, max_i64, has_val)` open-addressed table for Q4/Q5 Pass 2!
pub(super) struct FlatStrMinMaxMap {
    arena: Vec<u8>,
    slots: Vec<StrMinMaxSlot>,
    mask: usize,
    pub(super) len: usize,
}

impl FlatStrMinMaxMap {
    #[inline]
    pub(super) fn with_capacity(est_keys: usize, est_arena: usize) -> Self {
        let cap = est_keys.saturating_mul(2).max(16).next_power_of_two();
        Self {
            arena: Vec::with_capacity(est_arena),
            slots: vec![StrMinMaxSlot::EMPTY; cap],
            mask: cap - 1,
            len: 0,
        }
    }

    #[inline]
    pub(super) fn clear(&mut self) {
        if self.len > 0 {
            self.slots.fill(StrMinMaxSlot::EMPTY);
            self.arena.clear();
            self.len = 0;
        }
    }

    #[inline(always)]
    pub(super) fn merge_item(
        &mut self,
        s: &[u8],
        raw_hash: u64,
        min_v: i64,
        max_v: i64,
        has_val: bool,
    ) -> bool {
        if (self.len + 1) * 3 >= self.slots.len() * 2 {
            self.grow();
        }
        let stored_h = raw_hash | 1;
        let mut idx = (stored_h as usize) & self.mask;
        loop {
            let sh = self.slots[idx].hash;
            if sh == 0 {
                let Some(end) = self.arena.len().checked_add(s.len()) else {
                    return false;
                };
                if end >= u32::MAX as usize || s.len() > StrMinMaxSlot::LEN_MASK as usize {
                    return false;
                }
                let off = self.arena.len() as u32;
                self.arena.extend_from_slice(s);
                self.slots[idx] = StrMinMaxSlot {
                    hash: stored_h,
                    min_v: if has_val { min_v } else { i64::MAX },
                    max_v: if has_val { max_v } else { i64::MIN },
                    off,
                    len_flags: (s.len() as u32)
                        | if has_val {
                            StrMinMaxSlot::HAS_VAL_BIT
                        } else {
                            0
                        },
                };
                self.len += 1;
                return true;
            }
            if sh == stored_h && self.slots[idx].str_len() == s.len() {
                let st = self.slots[idx].off as usize;
                if s.is_empty() || &self.arena[st..st + s.len()] == s {
                    if has_val {
                        let sl = &mut self.slots[idx];
                        if sl.has_val() {
                            if min_v < sl.min_v {
                                sl.min_v = min_v;
                            }
                            if max_v > sl.max_v {
                                sl.max_v = max_v;
                            }
                        } else {
                            sl.min_v = min_v;
                            sl.max_v = max_v;
                            sl.len_flags |= StrMinMaxSlot::HAS_VAL_BIT;
                        }
                    }
                    return true;
                }
            }
            idx = (idx + 1) & self.mask;
        }
    }

    #[cold]
    fn grow(&mut self) {
        let new_cap = (self.slots.len() * 2).max(16);
        let new_mask = new_cap - 1;
        let mut new_slots = vec![StrMinMaxSlot::EMPTY; new_cap];
        for &s in &self.slots {
            if s.hash != 0 {
                let mut idx = (s.hash as usize) & new_mask;
                while new_slots[idx].hash != 0 {
                    idx = (idx + 1) & new_mask;
                }
                new_slots[idx] = s;
            }
        }
        self.slots = new_slots;
        self.mask = new_mask;
    }

    #[inline(always)]
    pub(super) fn slice_of(&self, slot: &StrMinMaxSlot) -> &[u8] {
        let n = slot.str_len();
        if n == 0 {
            return &[];
        }
        let st = slot.off as usize;
        &self.arena[st..st + n]
    }
}

/// 256-way lock-free radix fast lane for `1-Str GROUP BY` + `MIN(Int64) / MAX(Int64)` on the
/// same integer column (`JSONBench Q4` & `Q5`!), eliminating 32-mutex contention on ~2M unique
/// `did`s AND extracting parallel per-partition Top-K (`MIN ASC` or `MAX - MIN DESC`) BEFORE
/// `JsonValue::String` materialization!
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub(super) fn try_execute_multi_seg_1str_minmax_int_radix(
    active_segs: &[&CtsegMeta],
    schema: &CustomTableSchema,
    pred_plan: &CompiledCtPlan<'_>,
    load_col_indices: &[usize],
    col_idx_by_low: &CtFastHashMap<String, usize>,
    group_col_idx: usize,
    aggs: &[CustomFastAgg],
    top_k: Option<&CtAggTopK>,
    span_top_k: Option<&CtAggSpanTopK>,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<Option<(Vec<(Vec<JsonValue>, Vec<JsonValue>)>, u64)>> {
    if active_segs.is_empty() || aggs.is_empty() {
        return Ok(None);
    }
    // Check that EVERY agg is `MinCol(c)` or `MaxCol(c)` on the SAME declared Int64 column `val_col_idx`.
    let mut val_col_idx_opt: Option<usize> = None;
    let mut agg_is_max: Vec<bool> = Vec::with_capacity(aggs.len());
    for agg in aggs {
        let (c, is_max) = match agg {
            CustomFastAgg::MinCol(c) => (c.as_str(), false),
            CustomFastAgg::MaxCol(c) => (c.as_str(), true),
            _ => return Ok(None),
        };
        let Some(&ci) = col_idx_by_low.get(&c.to_ascii_lowercase()) else {
            return Ok(None);
        };
        if !is_declared_int_non_temporal(&schema.columns[ci].col_type) {
            return Ok(None);
        }
        if let Some(prev) = val_col_idx_opt {
            if prev != ci {
                return Ok(None);
            }
        } else {
            val_col_idx_opt = Some(ci);
        }
        agg_is_max.push(is_max);
    }
    let val_col_idx = val_col_idx_opt.unwrap();

    let total_rows = total_active_rows(active_segs);
    let num_parts = adaptive_radix_parts(total_rows, 64, 256, 256);
    let radix_parts: RadixStrChunks<StrMinMaxSlot> = RadixStrChunks::new(num_parts);
    let radix_parts_ref = &radix_parts;
    let pgm_skipped = AtomicU64::new(0);
    let fallback = AtomicBool::new(false);
    let pgm_ref = &pgm_skipped;
    let fb_ref = &fallback;

    // Pass 1: Lock-free parallel scan into `radix_parts`!
    // Uses flat `(seg, tile)` scheduling for local `active_segs.len() < ct_worker_count()`, and
    // segment-parallel workers for `>= ct_worker_count()` (e.g. 100M 100-segment JSONBench!).
    #[derive(Clone, Copy)]
    struct NullGroupMinMax {
        seen: bool,
        has_val: bool,
        min_v: i64,
        max_v: i64,
    }
    impl NullGroupMinMax {
        const EMPTY: Self = Self {
            seen: false,
            has_val: false,
            min_v: i64::MAX,
            max_v: i64::MIN,
        };
        #[inline(always)]
        fn add(&mut self, v_opt: Option<i64>) {
            self.seen = true;
            if let Some(v) = v_opt {
                if self.has_val {
                    if v < self.min_v {
                        self.min_v = v;
                    }
                    if v > self.max_v {
                        self.max_v = v;
                    }
                } else {
                    self.min_v = v;
                    self.max_v = v;
                    self.has_val = true;
                }
            }
        }
        #[inline(always)]
        fn merge(&mut self, other: Self) {
            if other.seen {
                self.seen = true;
                if other.has_val {
                    if self.has_val {
                        self.min_v = self.min_v.min(other.min_v);
                        self.max_v = self.max_v.max(other.max_v);
                    } else {
                        self.min_v = other.min_v;
                        self.max_v = other.max_v;
                        self.has_val = true;
                    }
                }
            }
        }
    }

    let mut null_agg = NullGroupMinMax::EMPTY;

    let use_flat = active_segs.len() < ct_worker_count() && !active_segs.iter().any(|s| s.is_remote());
    if use_flat {
        let mut ready_segs: Vec<FlatPreparedSeg> = Vec::with_capacity(active_segs.len());
        let mut sk_sum = 0u64;
        if active_segs.len() == 1 {
            let full_w = ct_worker_count().max(1);
            for (seg_idx, &seg) in active_segs.iter().enumerate() {
                let Some(prep) = prepare_segment_raw_for_multi_agg(
                    seg,
                    schema,
                    pred_plan,
                    load_col_indices,
                    key_ring,
                    block_cache,
                    full_w,
                )?
                else {
                    return Ok(None);
                };
                match prep {
                    PreparedSegRaw::Empty(sk) => sk_sum = sk_sum.saturating_add(sk),
                    PreparedSegRaw::Ready {
                        raw_blocks,
                        active_col_indices,
                        pgm_row_window,
                        tile_range,
                        phase1_sels,
                        pgm_tiles_skipped,
                    } => {
                        sk_sum = sk_sum.saturating_add(pgm_tiles_skipped);
                        ready_segs.push(FlatPreparedSeg {
                            seg_idx,
                            raw_blocks,
                            active_col_indices,
                            pgm_row_window,
                            tile_range,
                            phase1_sels,
                        });
                    }
                }
            }
        } else {
            let (seg_w, per_seg_w) = multi_seg_worker_plan(active_segs);
            let preps = run_ct_tasks(active_segs.len(), seg_w, |seg_idx| {
                prepare_segment_raw_for_multi_agg(
                    active_segs[seg_idx],
                    schema,
                    pred_plan,
                    load_col_indices,
                    key_ring,
                    block_cache,
                    per_seg_w,
                )
            })?;
            for (seg_idx, prep_opt) in preps.into_iter().enumerate() {
                let Some(prep) = prep_opt else {
                    return Ok(None);
                };
                match prep {
                    PreparedSegRaw::Empty(sk) => sk_sum = sk_sum.saturating_add(sk),
                    PreparedSegRaw::Ready {
                        raw_blocks,
                        active_col_indices,
                        pgm_row_window,
                        tile_range,
                        phase1_sels,
                        pgm_tiles_skipped,
                    } => {
                        sk_sum = sk_sum.saturating_add(pgm_tiles_skipped);
                        ready_segs.push(FlatPreparedSeg {
                            seg_idx,
                            raw_blocks,
                            active_col_indices,
                            pgm_row_window,
                            tile_range,
                            phase1_sels,
                        });
                    }
                }
            }
        }
        pgm_skipped.fetch_add(sk_sum, AtomicOrdering::Relaxed);
        if ready_segs.is_empty() {
            return Ok(Some((Vec::new(), sk_sum)));
        }

        struct ParsedQ45Seg<'a> {
            row_count: usize,
            views: Vec<CtBlockView<'a>>,
            gv: usize,
            vv: usize,
            bound_pred: BoundTilePlan<'a>,
            pgm_row_window: Option<(usize, usize)>,
            phase1_sels: Option<&'a [Vec<u16>]>,
            dense_unfiltered: bool,
            dict_len: Option<usize>,
        }
        let mut parsed: Vec<ParsedQ45Seg<'_>> = Vec::with_capacity(ready_segs.len());
        let mut flat_tiles: Vec<(usize, usize)> = Vec::new();
        let mut flat_work_rows = 0usize;

        for rseg in &ready_segs {
            let seg = active_segs[rseg.seg_idx];
            let row_count = seg.row_count as usize;
            let Some((views, col_idx_to_view)) = parse_prepared_views(
                &rseg.raw_blocks,
                &rseg.active_col_indices,
                schema,
                row_count,
                seg,
                key_ring,
                block_cache,
            )?
            else {
                return Ok(None);
            };
            let gv = col_idx_to_view[&group_col_idx];
            let vv = col_idx_to_view[&val_col_idx];
            if !view_is_str(&views[gv]) || !views[vv].is_int_col() {
                return Ok(None);
            }
            let bound_pred =
                BoundTilePlan::bind_for_seg(pred_plan, &col_idx_to_view, &views, seg, schema);
            if bound_pred.always_false {
                continue;
            }
            let sels_ref = rseg.phase1_sels.as_deref();
            let dense_unfiltered = sels_ref.is_none() && bound_pred.is_empty();
            let dict_len = views[gv].dict_entries().map(<[&[u8]]>::len);
            let seg_pos = parsed.len();
            let (ts, te) = rseg.tile_range;
            for t in ts..te {
                let rows_in_t = if let Some(s) = sels_ref {
                    s[t].len()
                } else {
                    (row_count - t * CT_TILE_ROWS).min(CT_TILE_ROWS)
                };
                if rows_in_t > 0 {
                    flat_tiles.push((seg_pos, t));
                    flat_work_rows = flat_work_rows.saturating_add(rows_in_t);
                }
            }
            parsed.push(ParsedQ45Seg {
                row_count,
                views,
                gv,
                vv,
                bound_pred,
                pgm_row_window: rseg.pgm_row_window,
                phase1_sels: sels_ref,
                dense_unfiltered,
                dict_len,
            });
        }

        if flat_tiles.is_empty() {
            return Ok(Some((Vec::new(), pgm_skipped.load(AtomicOrdering::Relaxed))));
        }

        let workers = ct_worker_count()
            .min(flat_tiles.len())
            .min(flat_work_rows.div_ceil(2048).max(1))
            .max(1);
        let parsed_ref = parsed.as_slice();
        let ft_ref = flat_tiles.as_slice();
        let next_ft = AtomicUsize::new(0);
        let next_ft_ref = &next_ft;

        let worker_nulls: Vec<NullGroupMinMax> = run_ct_workers(workers, |wid| {
            let mut sc = RadixStrScatterBufs::<StrMinMaxSlot>::new(num_parts, 32_768, 512);
            let mut w_null = NullGroupMinMax::EMPTY;
            let mut mask_buf = Vec::new();
            let mut sel_buf = Vec::new();
            let mut c_reader = CachedDictCodeBlockReader::new();
            let mut v_reader = CachedI64BlockReader::new();
            let mut str_cursors: Vec<CtTileStrCursor<'_>> = Vec::new();
            let mut last_seg: Option<usize> = None;
            // Per-worker flat dict pre-aggregation (only allocated when a segment has DictStr!)
            let mut dict_aggs: Vec<Option<(Vec<(i64, i64, u8)>, Vec<u32>)>> =
                vec![None; parsed_ref.len()];

            loop {
                if fb_ref.load(AtomicOrdering::Relaxed) {
                    break;
                }
                let pos = next_ft_ref.fetch_add(1, AtomicOrdering::Relaxed);
                if pos >= ft_ref.len() {
                    break;
                }
                let (seg_pos, t) = ft_ref[pos];
                let ps = &parsed_ref[seg_pos];
                if last_seg != Some(seg_pos) {
                    str_cursors.clear();
                    str_cursors.resize_with(ps.views.len(), CtTileStrCursor::new_empty);
                    c_reader.reset();
                    v_reader.reset();
                    last_seg = Some(seg_pos);
                }
                let gv = ps.gv;
                let vv = ps.vv;
                let tile_start = t * CT_TILE_ROWS;
                let tile_len = (ps.row_count - tile_start).min(CT_TILE_ROWS);
                let rows_sels: &[u16] = if ps.dense_unfiltered && ps.pgm_row_window.is_none() {
                    sel_buf.clear();
                    sel_buf.extend(0..tile_len as u16);
                    &sel_buf
                } else if let Some(sels) = ps.phase1_sels {
                    &sels[t]
                } else {
                    for (c, v) in str_cursors.iter_mut().zip(ps.views.iter()) {
                        c.reset_for_tile(v, t, tile_start);
                    }
                    let words =
                        init_tile_mask(&mut mask_buf, tile_start, tile_len, ps.pgm_row_window);
                    if !eval_bound_plan_on_tile(
                        &ps.bound_pred,
                        &ps.views,
                        t,
                        tile_start,
                        tile_len,
                        &mut mask_buf[..words],
                        &mut str_cursors,
                    )? {
                        continue;
                    }
                    compact_mask_to_sel_u16(&mask_buf, words, &mut sel_buf);
                    &sel_buf
                };
                if rows_sels.is_empty() {
                    continue;
                }

                if let Some(dlen) = ps.dict_len
                    && dlen <= 4_096
                {
                    let (ref mut arr, ref mut touched) = *dict_aggs[seg_pos]
                        .get_or_insert_with(|| (vec![(i64::MAX, i64::MIN, 0u8); dlen], Vec::new()));
                    for &off in rows_sels {
                        let row = tile_start + off as usize;
                        let v_opt = v_reader.get(&ps.views[vv], row, ps.row_count);
                        if let Some(gc) = c_reader.get(&ps.views[gv], row, ps.row_count) {
                            let entry = &mut arr[gc];
                            if entry.2 == 0 {
                                touched.push(gc as u32);
                                if let Some(v) = v_opt {
                                    *entry = (v, v, 2);
                                } else {
                                    entry.2 = 1;
                                }
                            } else if let Some(v) = v_opt {
                                if entry.2 == 2 {
                                    if v < entry.0 {
                                        entry.0 = v;
                                    }
                                    if v > entry.1 {
                                        entry.1 = v;
                                    }
                                } else {
                                    *entry = (v, v, 2);
                                }
                            }
                        } else {
                            w_null.add(v_opt);
                        }
                    }
                } else if let Some(dict) = ps.views[gv].dict_entries() {
                    // High-card DictStr (`dlen > 4096`, e.g. 65k Bluesky `did`s): scatter directly
                    // from dictionary slice without allocating a 1.5 MiB array per worker × segment!
                    for &off in rows_sels {
                        let row = tile_start + off as usize;
                        let v_opt = v_reader.get(&ps.views[vv], row, ps.row_count);
                        if let Some(gc) = c_reader.get(&ps.views[gv], row, ps.row_count) {
                            let gb = dict[gc];
                            let gh = ct_hash_bytes(gb);
                            let (min_v, max_v, has_val) = match v_opt {
                                Some(v) => (v, v, true),
                                None => (i64::MAX, i64::MIN, false),
                            };
                            if !sc.push(
                                gh,
                                gb,
                                |off, len| StrMinMaxSlot {
                                    hash: gh,
                                    min_v,
                                    max_v,
                                    off,
                                    len_flags: len
                                        | if has_val {
                                            StrMinMaxSlot::HAS_VAL_BIT
                                        } else {
                                            0
                                        },
                                },
                                radix_parts_ref,
                            ) {
                                fb_ref.store(true, AtomicOrdering::Relaxed);
                                break;
                            }
                        } else {
                            w_null.add(v_opt);
                        }
                    }
                } else {
                    str_cursors[gv].reset_for_tile(&ps.views[gv], t, tile_start);
                    for &off in rows_sels {
                        let row = tile_start + off as usize;
                        let v_opt = v_reader.get(&ps.views[vv], row, ps.row_count);
                        if let Some(gb) =
                            read_view_bytes_at(&ps.views[gv], &mut str_cursors[gv], row)?
                        {
                            let gh = ct_hash_bytes(gb);
                            let (min_v, max_v, has_val) = match v_opt {
                                Some(v) => (v, v, true),
                                None => (i64::MAX, i64::MIN, false),
                            };
                            if !sc.push(
                                gh,
                                gb,
                                |off, len| StrMinMaxSlot {
                                    hash: gh,
                                    min_v,
                                    max_v,
                                    off,
                                    len_flags: len
                                        | if has_val {
                                            StrMinMaxSlot::HAS_VAL_BIT
                                        } else {
                                            0
                                        },
                                },
                                radix_parts_ref,
                            ) {
                                fb_ref.store(true, AtomicOrdering::Relaxed);
                                break;
                            }
                        } else {
                            w_null.add(v_opt);
                        }
                    }
                }
            }

            // Flush worker's touched dict entries into lock-free radix!
            for (seg_pos, opt) in dict_aggs.into_iter().enumerate() {
                if let Some((arr, touched)) = opt {
                    let dict = parsed_ref[seg_pos].views[parsed_ref[seg_pos].gv]
                        .dict_entries()
                        .unwrap();
                    for gc in touched {
                        let (min_v, max_v, st) = arr[gc as usize];
                        let has_val = st == 2;
                        let gb = dict[gc as usize];
                        let gh = ct_hash_bytes(gb);
                        if !sc.push(
                            gh,
                            gb,
                            |off, len| StrMinMaxSlot {
                                hash: gh,
                                min_v,
                                max_v,
                                off,
                                len_flags: len
                                    | if has_val {
                                        StrMinMaxSlot::HAS_VAL_BIT
                                    } else {
                                        0
                                    },
                            },
                            radix_parts_ref,
                        ) {
                            fb_ref.store(true, AtomicOrdering::Relaxed);
                            break;
                        }
                    }
                }
            }
            sc.flush_all(radix_parts_ref, wid);
            Ok(w_null)
        })?;
        if fallback.load(AtomicOrdering::Relaxed) {
            return Ok(None);
        }
        for wn in worker_nulls {
            null_agg.merge(wn);
        }
    } else {
        // Segment-parallel Pass 1 (`active_segs.len() >= ct_worker_count()`, e.g. 100M JSONBench!)
        let (seg_workers, per_seg_workers) = multi_seg_worker_plan(active_segs);
        let next_seg = AtomicUsize::new(0);
        let next_seg_ref = &next_seg;
        let worker_nulls: Vec<NullGroupMinMax> = run_ct_workers(seg_workers, |wid| {
            let mut sc = RadixStrScatterBufs::<StrMinMaxSlot>::new(num_parts, 32_768, 512);
            let mut w_null = NullGroupMinMax::EMPTY;
            let mut local_sk = 0u64;
            let mut mask_buf = Vec::new();
            let mut sel_buf = Vec::new();
            let mut c_reader = CachedDictCodeBlockReader::new();
            let mut v_reader = CachedI64BlockReader::new();

            loop {
                if fb_ref.load(AtomicOrdering::Relaxed) {
                    break;
                }
                let idx = next_seg_ref.fetch_add(1, AtomicOrdering::Relaxed);
                if idx >= active_segs.len() {
                    break;
                }
                let seg = active_segs[idx];
                let Some(prep) = prepare_segment_raw_for_multi_agg(
                    seg,
                    schema,
                    pred_plan,
                    load_col_indices,
                    key_ring,
                    block_cache,
                    per_seg_workers,
                )?
                else {
                    fb_ref.store(true, AtomicOrdering::Relaxed);
                    break;
                };
                let PreparedSegRaw::Ready {
                    raw_blocks,
                    active_col_indices,
                    pgm_row_window,
                    tile_range: (tile_start, tile_end),
                    phase1_sels,
                    pgm_tiles_skipped,
                } = prep
                else {
                    if let PreparedSegRaw::Empty(sk) = prep {
                        local_sk = local_sk.saturating_add(sk);
                    }
                    continue;
                };
                local_sk = local_sk.saturating_add(pgm_tiles_skipped);
                let row_count = seg.row_count as usize;
                let Some((views, col_idx_to_view)) = parse_prepared_views(
                    &raw_blocks,
                    &active_col_indices,
                    schema,
                    row_count,
                    seg,
                    key_ring,
                    block_cache,
                )?
                else {
                    fb_ref.store(true, AtomicOrdering::Relaxed);
                    break;
                };
                let gv = col_idx_to_view[&group_col_idx];
                let vv = col_idx_to_view[&val_col_idx];
                if !view_is_str(&views[gv]) || !views[vv].is_int_col() {
                    fb_ref.store(true, AtomicOrdering::Relaxed);
                    break;
                }
                let bound_pred =
                    BoundTilePlan::bind_for_seg(pred_plan, &col_idx_to_view, &views, seg, schema);
                if bound_pred.always_false {
                    continue;
                }
                let sels_ref = phase1_sels.as_deref();
                let dense_unfiltered = sels_ref.is_none() && bound_pred.is_empty();
                let mut str_cursors: Vec<CtTileStrCursor<'_>> = (0..views.len())
                    .map(|_| CtTileStrCursor::new_empty())
                    .collect();
                c_reader.reset();
                v_reader.reset();

                let surv_est = sels_ref.map_or(row_count, |s| {
                    s[tile_start..tile_end].iter().map(Vec::len).sum()
                });
                if let Some(dict) = views[gv].dict_entries()
                    && (dict.len() <= 16_384 || surv_est > dict.len().saturating_mul(2))
                {
                    let mut arr = vec![(i64::MAX, i64::MIN, 0u8); dict.len()];
                    let mut touched: Vec<u32> = Vec::new();
                    for t in tile_start..tile_end {
                        let t_start = t * CT_TILE_ROWS;
                        let t_len = (row_count - t_start).min(CT_TILE_ROWS);
                        let rows_sels: &[u16] = if dense_unfiltered && pgm_row_window.is_none() {
                            sel_buf.clear();
                            sel_buf.extend(0..t_len as u16);
                            &sel_buf
                        } else if let Some(sels) = sels_ref {
                            &sels[t]
                        } else {
                            for (c, v) in str_cursors.iter_mut().zip(views.iter()) {
                                c.reset_for_tile(v, t, t_start);
                            }
                            let words = init_tile_mask(&mut mask_buf, t_start, t_len, pgm_row_window);
                            if !eval_bound_plan_on_tile(
                                &bound_pred,
                                &views,
                                t,
                                t_start,
                                t_len,
                                &mut mask_buf[..words],
                                &mut str_cursors,
                            )? {
                                continue;
                            }
                            compact_mask_to_sel_u16(&mask_buf, words, &mut sel_buf);
                            &sel_buf
                        };
                        for &off in rows_sels {
                            let row = t_start + off as usize;
                            let v_opt = v_reader.get(&views[vv], row, row_count);
                            if let Some(gc) = c_reader.get(&views[gv], row, row_count) {
                                let entry = &mut arr[gc];
                                if entry.2 == 0 {
                                    touched.push(gc as u32);
                                    if let Some(v) = v_opt {
                                        *entry = (v, v, 2);
                                    } else {
                                        entry.2 = 1;
                                    }
                                } else if let Some(v) = v_opt {
                                    if entry.2 == 2 {
                                        if v < entry.0 {
                                            entry.0 = v;
                                        }
                                        if v > entry.1 {
                                            entry.1 = v;
                                        }
                                    } else {
                                        *entry = (v, v, 2);
                                    }
                                }
                            } else {
                                w_null.add(v_opt);
                            }
                        }
                    }
                    for gc in touched {
                        let (min_v, max_v, st) = arr[gc as usize];
                        let has_val = st == 2;
                        let gb = dict[gc as usize];
                        let gh = ct_hash_bytes(gb);
                        if !sc.push(
                            gh,
                            gb,
                            |off, len| StrMinMaxSlot {
                                hash: gh,
                                min_v,
                                max_v,
                                off,
                                len_flags: len
                                    | if has_val {
                                        StrMinMaxSlot::HAS_VAL_BIT
                                    } else {
                                        0
                                    },
                            },
                            radix_parts_ref,
                        ) {
                            fb_ref.store(true, AtomicOrdering::Relaxed);
                            break;
                        }
                    }
                } else {
                    for t in tile_start..tile_end {
                        let t_start = t * CT_TILE_ROWS;
                        let t_len = (row_count - t_start).min(CT_TILE_ROWS);
                        let rows_sels: &[u16] = if dense_unfiltered && pgm_row_window.is_none() {
                            sel_buf.clear();
                            sel_buf.extend(0..t_len as u16);
                            &sel_buf
                        } else if let Some(sels) = sels_ref {
                            &sels[t]
                        } else {
                            for (c, v) in str_cursors.iter_mut().zip(views.iter()) {
                                c.reset_for_tile(v, t, t_start);
                            }
                            let words = init_tile_mask(&mut mask_buf, t_start, t_len, pgm_row_window);
                            if !eval_bound_plan_on_tile(
                                &bound_pred,
                                &views,
                                t,
                                t_start,
                                t_len,
                                &mut mask_buf[..words],
                                &mut str_cursors,
                            )? {
                                continue;
                            }
                            compact_mask_to_sel_u16(&mask_buf, words, &mut sel_buf);
                            &sel_buf
                        };
                        if rows_sels.is_empty() {
                            continue;
                        }
                        str_cursors[gv].reset_for_tile(&views[gv], t, t_start);
                        for &off in rows_sels {
                            let row = t_start + off as usize;
                            let v_opt = v_reader.get(&views[vv], row, row_count);
                            if let Some(gb) =
                                read_view_bytes_at(&views[gv], &mut str_cursors[gv], row)?
                            {
                                let gh = ct_hash_bytes(gb);
                                let (min_v, max_v, has_val) = match v_opt {
                                    Some(v) => (v, v, true),
                                    None => (i64::MAX, i64::MIN, false),
                                };
                                if !sc.push(
                                    gh,
                                    gb,
                                    |off, len| StrMinMaxSlot {
                                        hash: gh,
                                        min_v,
                                        max_v,
                                        off,
                                        len_flags: len
                                            | if has_val {
                                                StrMinMaxSlot::HAS_VAL_BIT
                                            } else {
                                                0
                                            },
                                    },
                                    radix_parts_ref,
                                ) {
                                    fb_ref.store(true, AtomicOrdering::Relaxed);
                                    break;
                                }
                            } else {
                                w_null.add(v_opt);
                            }
                        }
                    }
                }
            }
            sc.flush_all(radix_parts_ref, wid);
            if local_sk > 0 {
                pgm_ref.fetch_add(local_sk, AtomicOrdering::Relaxed);
            }
            Ok(w_null)
        })?;
        if fallback.load(AtomicOrdering::Relaxed) {
            return Ok(None);
        }
        for wn in worker_nulls {
            null_agg.merge(wn);
        }
    }

    // Determine fast numeric per-partition Top-K mode (Q4: `MIN/MAX ASC/DESC LIMIT k`, Q5: `span DESC LIMIT k`)!
    #[derive(Clone, Copy)]
    enum PartTopKMode {
        None,
        SingleAgg {
            limit: usize,
            is_max: bool,
            desc: bool,
        },
        Span {
            limit: usize,
            micro_to_ms_boundary: bool,
            desc: bool,
        },
    }
    let tk_mode = if let Some(stk) = span_top_k
        && stk.limit >= 1
        && stk.min_agg_idx < agg_is_max.len()
        && stk.max_agg_idx < agg_is_max.len()
        && !agg_is_max[stk.min_agg_idx]
        && agg_is_max[stk.max_agg_idx]
    {
        PartTopKMode::Span {
            limit: stk.limit,
            micro_to_ms_boundary: stk.micro_to_ms_boundary,
            desc: stk.desc,
        }
    } else if let Some(tk) = top_k
        && tk.limit >= 1
        && tk.order_by.len() == 1
        && !tk.order_by[0].is_group_key
        && tk.order_by[0].index < agg_is_max.len()
    {
        PartTopKMode::SingleAgg {
            limit: tk.limit,
            is_max: agg_is_max[tk.order_by[0].index],
            desc: tk.order_by[0].desc,
        }
    } else {
        PartTopKMode::None
    };

    #[inline(always)]
    fn slot_rank_key(sl: &StrMinMaxSlot, mode: PartTopKMode) -> Option<i64> {
        if !sl.has_val() {
            return None;
        }
        match mode {
            PartTopKMode::None => None,
            PartTopKMode::SingleAgg { is_max, .. } => {
                Some(if is_max { sl.max_v } else { sl.min_v })
            }
            PartTopKMode::Span {
                micro_to_ms_boundary,
                ..
            } => Some(if micro_to_ms_boundary {
                sl.max_v
                    .div_euclid(1_000)
                    .saturating_sub(sl.min_v.div_euclid(1_000))
            } else {
                sl.max_v.saturating_sub(sl.min_v)
            }),
        }
    }

    #[inline(always)]
    fn cmp_opt_i64_nulls_last(a: Option<i64>, b: Option<i64>, desc: bool) -> Ordering {
        match (a, b) {
            (Some(av), Some(bv)) => {
                if desc {
                    bv.cmp(&av)
                } else {
                    av.cmp(&bv)
                }
            }
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        }
    }

    let make_agg_vals = |min_v: i64, max_v: i64, has_val: bool| -> Vec<JsonValue> {
        if !has_val {
            vec![JsonValue::Null; agg_is_max.len()]
        } else {
            agg_is_max
                .iter()
                .map(|&is_max| JsonValue::Int(if is_max { max_v } else { min_v }))
                .collect()
        }
    };
    let make_agg_vals_ref = &make_agg_vals;

    // Pass 2: Parallel L2-resident partition merging + per-partition Top-K extraction BEFORE String alloc!
    let p2_workers = ct_worker_count().min(num_parts).max(1);
    let next_p = AtomicUsize::new(0);
    let next_p_ref = &next_p;

    let part_rows: Vec<Vec<(Vec<JsonValue>, Vec<JsonValue>)>> = run_ct_workers(p2_workers, |_| {
        let mut map = FlatStrMinMaxMap::with_capacity(512, 16_384);
        let mut out_rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = Vec::new();
        let mut top_cands: Vec<(Option<i64>, usize)> = Vec::new();
        loop {
            if fb_ref.load(AtomicOrdering::Relaxed) {
                break;
            }
            let p = next_p_ref.fetch_add(1, AtomicOrdering::Relaxed);
            if p >= num_parts {
                break;
            }
            let chunks = radix_parts_ref.take_part(p);
            if chunks.is_empty() {
                continue;
            }
            map.clear();
            for chunk in chunks {
                let bytes = chunk.bytes.as_slice();
                for it in &chunk.items {
                    let st = it.off as usize;
                    let s = &bytes[st..st + it.str_len()];
                    if !map.merge_item(s, it.hash, it.min_v, it.max_v, it.has_val()) {
                        fb_ref.store(true, AtomicOrdering::Relaxed);
                        break;
                    }
                }
            }
            match tk_mode {
                PartTopKMode::None => {
                    for sl in &map.slots {
                        if sl.hash != 0 {
                            let s = String::from_utf8_lossy(map.slice_of(sl)).into_owned();
                            out_rows.push((
                                vec![JsonValue::String(s)],
                                make_agg_vals_ref(sl.min_v, sl.max_v, sl.has_val()),
                            ));
                        }
                    }
                }
                PartTopKMode::SingleAgg { limit, desc, .. }
                | PartTopKMode::Span { limit, desc, .. } => {
                    top_cands.clear();
                    for (si, sl) in map.slots.iter().enumerate() {
                        if sl.hash != 0 {
                            top_cands.push((slot_rank_key(sl, tk_mode), si));
                        }
                    }
                    if top_cands.len() > limit {
                        top_cands.select_nth_unstable_by(limit - 1, |a, b| {
                            cmp_opt_i64_nulls_last(a.0, b.0, desc)
                        });
                        top_cands.truncate(limit);
                    }
                    for &(_, si) in &top_cands {
                        let sl = &map.slots[si];
                        let s = String::from_utf8_lossy(map.slice_of(sl)).into_owned();
                        out_rows.push((
                            vec![JsonValue::String(s)],
                            make_agg_vals_ref(sl.min_v, sl.max_v, sl.has_val()),
                        ));
                    }
                }
            }
        }
        Ok(out_rows)
    })?;

    if fallback.load(AtomicOrdering::Relaxed) {
        return Ok(None);
    }

    let total_len: usize = part_rows.iter().map(Vec::len).sum::<usize>() + usize::from(null_agg.seen);
    let mut rows = Vec::with_capacity(total_len);
    for pr in part_rows {
        rows.extend(pr);
    }
    if null_agg.seen {
        rows.push((
            vec![JsonValue::Null],
            make_agg_vals(null_agg.min_v, null_agg.max_v, null_agg.has_val),
        ));
    }

    match tk_mode {
        PartTopKMode::Span {
            limit,
            micro_to_ms_boundary,
            desc,
        } => {
            let min_i = span_top_k.unwrap().min_agg_idx;
            let max_i = span_top_k.unwrap().max_agg_idx;
            let span_of = |row: &(Vec<JsonValue>, Vec<JsonValue>)| -> Option<i64> {
                match (&row.1[min_i], &row.1[max_i]) {
                    (JsonValue::Int(lo), JsonValue::Int(hi)) => Some(if micro_to_ms_boundary {
                        hi.div_euclid(1_000).saturating_sub(lo.div_euclid(1_000))
                    } else {
                        hi.saturating_sub(*lo)
                    }),
                    _ => None,
                }
            };
            if rows.len() > limit {
                rows.select_nth_unstable_by(limit - 1, |a, b| {
                    cmp_opt_i64_nulls_last(span_of(a), span_of(b), desc)
                });
                rows.truncate(limit);
            }
            rows.sort_by(|a, b| cmp_opt_i64_nulls_last(span_of(a), span_of(b), desc));
        }
        _ => apply_final_rows_topk(&mut rows, top_k),
    }

    Ok(Some((rows, pgm_skipped.load(AtomicOrdering::Relaxed))))
}
