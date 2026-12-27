//! Two-pass, bounded-memory visible-span selection for general `DELETE FROM spans WHERE` and
//! `ALTER TABLE spans DELETE WHERE` on standalone stores and inside replicated Multi-Raft entries
//! at apply level 3 and above.
//!
//! When Pass 1 finds no repeated tracked IDs and the store has no active LWW tombstones or LWW
//! attributes in mounted segments or the memtable, selection stops after Pass 1 (`Ok(None)`) so
//! the caller uses the single-pass per-row delete loop.
//!
//! When a store may hold multiple physical copies of a span:
//! - Pass 1 scans tracked 24-byte `(trace_id, span_id)` identities across mounted segments and
//!   the memtable into a pair of bit tables (`seen` and `again`, capped at 128 MiB each).
//! - Pass 2 immediately evaluates rows whose 24-byte ID is provably unique without retaining
//!   them (storing only the 24-byte ID on a match), and routes rows whose ID may repeat into
//!   hash-partitioned spill buffers keyed by the 24-byte ID.
//! - Each partition is resolved independently with [`SpanLwwMerger`] (pushing active LWW
//!   tombstones as barriers before [`SpanLwwMerger::finalize`]) so merge memory scales with the
//!   largest partition and the number of copies of a single span rather than the entire store.
//! - Stored rows lying at or below an active LWW tombstone are also tested individually; when any
//!   such row matches, all stored copies of that span at or below the mark are removed without
//!   incrementing the visible deleted count (and without replicating the cleanup when a visible
//!   version stays).

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::hash::{BuildHasher, RandomState};
use std::path::Path;

use super::{
    pack_ivf_id, span_is_deleted, span_lww_version, span_row_id, DbInner, LwwTombstoneSnapshot,
};
use crate::crypto::aead::KeyRing;
use crate::error::{DbError, Result};
use crate::model::span::{Span, SpanLwwKey, SpanLwwMerger};
use crate::query::executor::QueryExecutionContext;
use crate::query::spill::{read_spill_frame, write_spill_frame, SpillDir};
use crate::storage::columnar_seg::ColMask;

/// Hard cap per bit table (`seen` and `again`): 128 MiB each (`1 << 30` bits).
const MAX_BIT_TABLE_BYTES: usize = 128 * 1024 * 1024;
const MAX_BIT_TABLE_BITS: u64 = (MAX_BIT_TABLE_BYTES as u64) * 8;
const MIN_BIT_TABLE_BITS: u64 = 4096;

/// Target number of multi-occurrence rows per spill partition.
const TARGET_ROWS_PER_PARTITION: u64 = 8_192;
/// Upper bound on partition fanout (does not cap total row count).
const MAX_PARTITIONS: usize = 4_096;
/// Aggregate in-memory write buffer budget across all spill partitions.
const TOTAL_WRITE_BUFFER_BYTES: usize = 32 * 1024 * 1024;
const MIN_FRAME_BYTES: usize = 4 * 1024;
const MAX_FRAME_BYTES: usize = 256 * 1024;
/// When a single partition suffices, avoid spilling unless buffered bytes exceed 32 MiB.
const SINGLE_PART_SPILL_BYTES: usize = 32 * 1024 * 1024;
/// Batch size for amortized tombstone lookups on unique-ID rows when tombstones exist.
const UNIQUE_TOMB_BATCH: usize = 1_024;
/// Fixed spill record header: `source_order: u64`, `row_ordinal: u64`, `row_len: u32`.
const RECORD_HEADER: usize = 8 + 8 + 4;

#[derive(Default, Clone, Copy)]
pub(super) struct SpillOptions {
    pub(super) force_partitions: Option<usize>,
    pub(super) force_frame_bytes: Option<usize>,
}

pub(super) struct VisibleDeleteSelection {
    /// 24-byte `(trace_id, span_id)` IDs of unique-occurrence tracked spans whose visible row
    /// satisfied RLS and `WHERE`. Because each ID occurred once across the store, 24-byte
    /// matching is exact across projects without storing `SpanLwwKey`.
    pub(super) unique_ids: HashSet<[u8; 24]>,
    /// 24-byte `(trace_id, span_id)` IDs of unique-occurrence tracked spans lying at or below an
    /// active LWW tombstone whose stored row matched RLS and `WHERE` (removed without counting or
    /// sending a cross-region delete).
    pub(super) hidden_unique_ids: HashSet<[u8; 24]>,
    /// Multi-occurrence tracked [`SpanLwwKey`]s whose merged visible span satisfied RLS and
    /// `WHERE`; every stored physical copy of these keys is deleted.
    pub(super) multi_keys: HashSet<SpanLwwKey>,
    /// Multi-occurrence tracked [`SpanLwwKey`]s not in `multi_keys` that had at least one stored
    /// row at or below their active LWW tombstone matching RLS and `WHERE`. Maps each key to
    /// `(tombstone_version, visible_survives)`: every stored copy at or below `tombstone_version`
    /// is removed without incrementing `visible_count` or replicating a cross-region delete.
    pub(super) hidden_multi_keys: HashMap<SpanLwwKey, (u64, bool)>,
    /// 24-byte `(trace_id, span_id)` filter covering `multi_keys` and `hidden_multi_keys` so the
    /// final purge loop can skip non-matching local rows before decoding `Span`.
    pub(super) multi_id_filter: HashSet<[u8; 24]>,
    /// Exact count of visible tracked spans matched (excludes tombstone-shadowed hidden rows).
    pub(super) visible_count: usize,
    /// `true` when at least one memtable row is targeted for deletion (requiring a flush before
    /// segment deletion).
    pub(super) mem_has_match: bool,
    /// `true` when at least one untracked `(trace_id = 0, span_id = 0)` row exists in segments
    /// (or matched in the memtable and will be flushed to a segment) and must be evaluated
    /// directly in the purge loop.
    pub(super) has_untracked_segment_rows: bool,
    /// Number of rows routed through the multi-occurrence partition/merge path.
    pub(super) buffered_multi_rows: u64,
    /// Number of frames spilled to disk (used by unit tests verifying spill parity).
    #[cfg(test)]
    pub(super) spilled_frames: usize,
}

impl VisibleDeleteSelection {
    #[inline]
    pub(super) fn has_no_segment_work(&self) -> bool {
        self.unique_ids.is_empty()
            && self.hidden_unique_ids.is_empty()
            && self.multi_keys.is_empty()
            && self.hidden_multi_keys.is_empty()
            && !self.has_untracked_segment_rows
    }
}

#[inline]
fn check_cancel(qctx: Option<&QueryExecutionContext>) -> Result<()> {
    if let Some(qc) = qctx {
        // Honour explicit KILL / server shutdown during the read-only selection passes without
        // aborting large single-server DELETE scans at the default `max_query_ms` query deadline.
        qc.check_shutdown_or_cancel()?;
    }
    Ok(())
}

/// Pair of 3-hash monotone bit tables (`seen`, `again`) identifying 24-byte IDs that occur
/// more than once with zero false negatives and negligible false positives.
struct DupBitTables {
    seen: Vec<u64>,
    again: Vec<u64>,
    mask: u64,
    h1: RandomState,
    h2: RandomState,
    h3: RandomState,
    dup_hits: u64,
}

struct RepeatFilter {
    again: Vec<u64>,
    mask: u64,
    h1: RandomState,
    h2: RandomState,
    h3: RandomState,
    dup_hits: u64,
}

impl DupBitTables {
    #[inline]
    fn bit_table_bits(total_rows: u64) -> u64 {
        total_rows
            .saturating_mul(32)
            .checked_next_power_of_two()
            .unwrap_or(MAX_BIT_TABLE_BITS)
            .clamp(MIN_BIT_TABLE_BITS, MAX_BIT_TABLE_BITS)
    }

    fn new(total_rows: u64) -> Self {
        let bits = Self::bit_table_bits(total_rows);
        let words = (bits / 64) as usize;
        Self {
            seen: vec![0u64; words],
            again: vec![0u64; words],
            mask: bits - 1,
            h1: RandomState::new(),
            h2: RandomState::new(),
            h3: RandomState::new(),
            dup_hits: 0,
        }
    }

    #[inline]
    fn mark(&mut self, id: &[u8; 24]) {
        let b1 = (self.h1.hash_one(id) & self.mask) as usize;
        let b2 = (self.h2.hash_one(id) & self.mask) as usize;
        let b3 = (self.h3.hash_one(id) & self.mask) as usize;
        let w1 = b1 >> 6;
        let m1 = 1u64 << (b1 & 63);
        let w2 = b2 >> 6;
        let m2 = 1u64 << (b2 & 63);
        let w3 = b3 >> 6;
        let m3 = 1u64 << (b3 & 63);
        if (self.seen[w1] & m1) != 0
            && (self.seen[w2] & m2) != 0
            && (self.seen[w3] & m3) != 0
        {
            self.again[w1] |= m1;
            self.again[w2] |= m2;
            self.again[w3] |= m3;
            self.dup_hits = self.dup_hits.saturating_add(1);
        } else {
            self.seen[w1] |= m1;
            self.seen[w2] |= m2;
            self.seen[w3] |= m3;
        }
    }

    /// Release the `seen` table before Pass 2, keeping only `again`.
    fn finish_marking(self) -> RepeatFilter {
        RepeatFilter {
            again: self.again,
            mask: self.mask,
            h1: self.h1,
            h2: self.h2,
            h3: self.h3,
            dup_hits: self.dup_hits,
        }
    }
}

impl RepeatFilter {
    #[inline]
    fn may_repeat(&self, id: &[u8; 24]) -> bool {
        if self.dup_hits == 0 {
            return false;
        }
        let b1 = (self.h1.hash_one(id) & self.mask) as usize;
        let b2 = (self.h2.hash_one(id) & self.mask) as usize;
        let b3 = (self.h3.hash_one(id) & self.mask) as usize;
        (self.again[b1 >> 6] & (1u64 << (b1 & 63))) != 0
            && (self.again[b2 >> 6] & (1u64 << (b2 & 63))) != 0
            && (self.again[b3 >> 6] & (1u64 << (b3 & 63))) != 0
    }
}

#[derive(Default)]
struct SpillPartition {
    buf: Vec<u8>,
    frames: usize,
}

struct MultiRowPartitions {
    hash: RandomState,
    parts: Vec<SpillPartition>,
    spill: SpillDir,
    frame_bytes: usize,
    rows_added: u64,
    spilled_frames: usize,
}

struct MultiFinishOut<'a> {
    multi_keys: &'a mut HashSet<SpanLwwKey>,
    hidden_multi_keys: &'a mut HashMap<SpanLwwKey, (u64, bool)>,
    multi_id_filter: &'a mut HashSet<[u8; 24]>,
    visible_count: &'a mut usize,
    mem_has_match: &'a mut bool,
}

impl MultiRowPartitions {
    fn new(root: &Path, kr: Option<&KeyRing>, dup_hits: u64, opts: SpillOptions) -> Self {
        if dup_hits == 0 {
            return Self {
                hash: RandomState::new(),
                parts: Vec::new(),
                spill: SpillDir::new(root).with_key_ring(kr.cloned()),
                frame_bytes: SINGLE_PART_SPILL_BYTES,
                rows_added: 0,
                spilled_frames: 0,
            };
        }
        let est_multi = dup_hits.saturating_mul(2).max(1);
        let count = opts
            .force_partitions
            .unwrap_or_else(|| {
                (est_multi.div_ceil(TARGET_ROWS_PER_PARTITION) as usize)
                    .clamp(1, MAX_PARTITIONS)
            })
            .max(1);
        let frame_bytes = opts
            .force_frame_bytes
            .unwrap_or_else(|| {
                if count == 1 {
                    SINGLE_PART_SPILL_BYTES
                } else {
                    (TOTAL_WRITE_BUFFER_BYTES / count).clamp(MIN_FRAME_BYTES, MAX_FRAME_BYTES)
                }
            })
            .max(1);
        Self {
            hash: RandomState::new(),
            parts: (0..count).map(|_| SpillPartition::default()).collect(),
            spill: SpillDir::new(root).with_key_ring(kr.cloned()),
            frame_bytes,
            rows_added: 0,
            spilled_frames: 0,
        }
    }

    fn add(
        &mut self,
        id: &[u8; 24],
        source_order: u64,
        row_ordinal: u64,
        row_bytes: &[u8],
    ) -> Result<()> {
        debug_assert!(!self.parts.is_empty());
        let index = if self.parts.len() == 1 {
            0
        } else {
            (self.hash.hash_one(id) % self.parts.len() as u64) as usize
        };
        let len = u32::try_from(row_bytes.len()).map_err(|_| {
            DbError::ResourceExhausted("span row exceeds u32 during visible delete".into())
        })?;
        let part = &mut self.parts[index];
        part.buf.extend_from_slice(&source_order.to_le_bytes());
        part.buf.extend_from_slice(&row_ordinal.to_le_bytes());
        part.buf.extend_from_slice(&len.to_le_bytes());
        part.buf.extend_from_slice(row_bytes);
        self.rows_added = self.rows_added.saturating_add(1);
        if part.buf.len() >= self.frame_bytes {
            let path = self.spill.ensure_created()?.join(index.to_string());
            let mut file = OpenOptions::new().create(true).append(true).open(path)?;
            let aad = format!("visible-delete/{index}/{}", part.frames);
            write_spill_frame(&mut file, &part.buf, self.spill.key_ring(), aad.as_bytes())?;
            part.frames += 1;
            self.spilled_frames = self.spilled_frames.saturating_add(1);
            part.buf.clear();
        }
        Ok(())
    }

    fn visit_frame_records(
        mut bytes: &[u8],
        qctx: Option<&QueryExecutionContext>,
        mut visit: impl FnMut(u64, u64, &[u8]) -> Result<()>,
    ) -> Result<()> {
        let invalid = || DbError::Corruption("invalid visible delete spill".into());
        let mut records = 0u64;
        while !bytes.is_empty() {
            if (records & 255) == 0 {
                check_cancel(qctx)?;
            }
            records = records.wrapping_add(1);
            let (header, rest) = bytes.split_at_checked(RECORD_HEADER).ok_or_else(invalid)?;
            let source_order = u64::from_le_bytes(header[..8].try_into().map_err(|_| invalid())?);
            let row_ordinal = u64::from_le_bytes(header[8..16].try_into().map_err(|_| invalid())?);
            let len = u32::from_le_bytes(header[16..20].try_into().map_err(|_| invalid())?) as usize;
            let (row_bytes, tail) = rest.split_at_checked(len).ok_or_else(invalid)?;
            visit(source_order, row_ordinal, row_bytes)?;
            bytes = tail;
        }
        Ok(())
    }

    fn feed_frame(
        bytes: &[u8],
        mergers: &mut HashMap<SpanLwwKey, (u64, SpanLwwMerger)>,
        first_ord: &mut u64,
        qctx: Option<&QueryExecutionContext>,
    ) -> Result<()> {
        Self::visit_frame_records(bytes, qctx, |source_order, row_ordinal, row_bytes| {
            let sp = Span::decode_bin(row_bytes)?;
            let rank = ((source_order as u128) << 64) | (row_ordinal.min(u64::MAX - 1) as u128);
            let key = sp.lww_key();
            let ver = span_lww_version(&sp);
            let del = span_is_deleted(&sp);
            match mergers.entry(key) {
                std::collections::hash_map::Entry::Vacant(e) => {
                    let ord = *first_ord;
                    *first_ord = first_ord.saturating_add(1);
                    e.insert((ord, SpanLwwMerger::new(ver, del, rank, sp)));
                }
                std::collections::hash_map::Entry::Occupied(mut e) => {
                    e.get_mut().1.push(ver, del, rank, sp);
                }
            }
            Ok(())
        })
    }

    fn scan_hidden_rows_in_frame(
        bytes: &[u8],
        resolved: &HashMap<SpanLwwKey, u64>,
        surviving_visible: &HashSet<SpanLwwKey>,
        qctx: Option<&QueryExecutionContext>,
        eval_visible: &mut impl FnMut(&mut Span, bool) -> Result<bool>,
        out: &mut MultiFinishOut<'_>,
    ) -> Result<()> {
        Self::visit_frame_records(bytes, qctx, |source_order, _row_ordinal, row_bytes| {
            let mut sp = Span::decode_bin(row_bytes)?;
            if span_is_deleted(&sp) {
                return Ok(());
            }
            let key = sp.lww_key();
            if out.multi_keys.contains(&key) || out.hidden_multi_keys.contains_key(&key) {
                return Ok(());
            }
            if let Some(&tv) = resolved.get(&key)
                && span_lww_version(&sp) <= tv
                && eval_visible(&mut sp, true)?
            {
                let id = pack_ivf_id(sp.trace_id, sp.span_id);
                let visible_survives = surviving_visible.contains(&key);
                out.multi_id_filter.insert(id);
                out.hidden_multi_keys.insert(key, (tv, visible_survives));
                if source_order == u64::MAX {
                    *out.mem_has_match = true;
                }
            }
            Ok(())
        })
    }

    fn finish(
        mut self,
        tomb_snap: Option<(&LwwTombstoneSnapshot, Option<&KeyRing>)>,
        qctx: Option<&QueryExecutionContext>,
        eval_visible: &mut impl FnMut(&mut Span, bool) -> Result<bool>,
        out: &mut MultiFinishOut<'_>,
    ) -> Result<(u64, usize)> {
        let rows_added = self.rows_added;
        let spilled_frames = self.spilled_frames;
        for (index, part) in std::mem::take(&mut self.parts).into_iter().enumerate() {
            check_cancel(qctx)?;
            if part.frames == 0 && part.buf.is_empty() {
                continue;
            }
            let mut mergers: HashMap<SpanLwwKey, (u64, SpanLwwMerger)> = HashMap::new();
            let mut first_ord = 0u64;
            if part.frames > 0 {
                let mut file = File::open(self.spill.path().join(index.to_string()))?;
                for frame in 0..part.frames {
                    check_cancel(qctx)?;
                    let aad = format!("visible-delete/{index}/{frame}");
                    let bytes = read_spill_frame(&mut file, self.spill.key_ring(), aad.as_bytes())?
                        .ok_or_else(|| {
                            DbError::Corruption("missing visible delete spill frame".into())
                        })?;
                    Self::feed_frame(&bytes, &mut mergers, &mut first_ord, qctx)?;
                }
            }
            if !part.buf.is_empty() {
                Self::feed_frame(&part.buf, &mut mergers, &mut first_ord, qctx)?;
            }
            let resolved_tombs = if let Some((tombs, tomb_kr)) = tomb_snap
                && !mergers.is_empty()
            {
                let resolved = tombs.lookup_many(mergers.keys(), tomb_kr)?;
                for (k, (_, merger)) in &mut mergers {
                    if !k.span_id.is_zero()
                        && let Some(&tv) = resolved.get(k)
                    {
                        merger.push(tv, true, u128::MAX, Span::default());
                    }
                }
                Some(resolved)
            } else {
                None
            };
            let mut ordered: Vec<(u64, SpanLwwKey, SpanLwwMerger)> =
                mergers.into_iter().map(|(k, (ord, m))| (ord, k, m)).collect();
            ordered.sort_unstable_by_key(|(ord, _, _)| *ord);
            let mut surviving_visible: HashSet<SpanLwwKey> = HashSet::new();
            for (idx, (_, key, merger)) in ordered.into_iter().enumerate() {
                if (idx & 255) == 0 {
                    check_cancel(qctx)?;
                }
                let (_, del, _, mut merged_sp) = merger.finalize();
                if del {
                    continue;
                }
                if eval_visible(&mut merged_sp, false)? {
                    out.multi_id_filter
                        .insert(pack_ivf_id(key.trace_id, key.span_id));
                    if out.multi_keys.insert(key) {
                        *out.visible_count = out.visible_count.saturating_add(1);
                    }
                } else if resolved_tombs
                    .as_ref()
                    .is_some_and(|r| r.contains_key(&key))
                {
                    surviving_visible.insert(key);
                }
            }
            // Test stored rows lying at or below an active LWW tombstone individually; if any
            // matches, remove all non-delete-mark stored rows of that key at or below the mark
            // (preserving the delete mark itself for followers/PITR, without counting them, and
            // suppressing cross-region delete notification only when a visible version stays).
            if let Some(ref resolved) = resolved_tombs
                && resolved
                    .keys()
                    .any(|k| !k.span_id.is_zero() && !out.multi_keys.contains(k))
            {
                if part.frames > 0 {
                    let mut file = File::open(self.spill.path().join(index.to_string()))?;
                    for frame in 0..part.frames {
                        check_cancel(qctx)?;
                        let aad = format!("visible-delete/{index}/{frame}");
                        let bytes =
                            read_spill_frame(&mut file, self.spill.key_ring(), aad.as_bytes())?
                                .ok_or_else(|| {
                                    DbError::Corruption("missing visible delete spill frame".into())
                                })?;
                        Self::scan_hidden_rows_in_frame(
                            &bytes,
                            resolved,
                            &surviving_visible,
                            qctx,
                            eval_visible,
                            out,
                        )?;
                    }
                }
                if !part.buf.is_empty() {
                    Self::scan_hidden_rows_in_frame(
                        &part.buf,
                        resolved,
                        &surviving_visible,
                        qctx,
                        eval_visible,
                        out,
                    )?;
                }
            }
        }
        Ok((rows_added, spilled_frames))
    }
}

struct UniqueBatchOut<'a> {
    unique_ids: &'a mut HashSet<[u8; 24]>,
    hidden_unique_ids: &'a mut HashSet<[u8; 24]>,
    visible_count: &'a mut usize,
    mem_has_match: &'a mut bool,
}

fn flush_unique_tomb_batch(
    batch: &mut Vec<(SpanLwwKey, [u8; 24], Span, bool)>,
    tombs: &LwwTombstoneSnapshot,
    tomb_kr: Option<&KeyRing>,
    qctx: Option<&QueryExecutionContext>,
    eval_visible: &mut impl FnMut(&mut Span, bool) -> Result<bool>,
    out: &mut UniqueBatchOut<'_>,
) -> Result<()> {
    if batch.is_empty() {
        return Ok(());
    }
    check_cancel(qctx)?;
    let resolved = tombs.lookup_many(batch.iter().map(|(k, _, _, _)| k), tomb_kr)?;
    for (idx, (key, id, mut sp, from_mem)) in batch.drain(..).enumerate() {
        if (idx & 255) == 0 {
            check_cancel(qctx)?;
        }
        let shadowed = resolved
            .get(&key)
            .is_some_and(|&tv| span_lww_version(&sp) <= tv);
        if eval_visible(&mut sp, shadowed)? {
            if shadowed {
                out.hidden_unique_ids.insert(id);
            } else {
                out.unique_ids.insert(id);
                *out.visible_count = out.visible_count.saturating_add(1);
            }
            if from_mem {
                *out.mem_has_match = true;
            }
        }
    }
    Ok(())
}

/// Select all visible tracked span keys matching `eval_visible(span, under_delete_mark)` across
/// segments (ordered via `in_write_order_or_id()`, matching `SELECT`) and the memtable, honoring
/// inline delete markers and active LWW tombstones.
///
/// Returns `Ok(None)` right after Pass 1 when no tracked ID repeats and there are no active LWW
/// tombstones or LWW attributes in mounted segments or the memtable, signalling the caller to run
/// the single-pass per-row delete loop instead of decoding every row twice.
pub(super) fn select_visible(
    storage_root: &Path,
    db: &DbInner,
    qctx: Option<&QueryExecutionContext>,
    eval_visible: impl FnMut(&mut Span, bool) -> Result<bool>,
) -> Result<Option<VisibleDeleteSelection>> {
    select_visible_with_options(storage_root, db, qctx, SpillOptions::default(), eval_visible)
}

pub(super) fn select_visible_with_options(
    storage_root: &Path,
    db: &DbInner,
    qctx: Option<&QueryExecutionContext>,
    spill_opts: SpillOptions,
    mut eval_visible: impl FnMut(&mut Span, bool) -> Result<bool>,
) -> Result<Option<VisibleDeleteSelection>> {
    let mem_snap = db.snapshot_all_memtable();
    let ordered_segs = db.columnar.in_write_order_or_id();

    let total_rows = ordered_segs
        .iter()
        .fold(mem_snap.len() as u64, |acc, seg| {
            acc.saturating_add(seg.live_row_count())
        });
    if total_rows == 0 {
        return Ok(Some(VisibleDeleteSelection {
            unique_ids: HashSet::new(),
            hidden_unique_ids: HashSet::new(),
            multi_keys: HashSet::new(),
            hidden_multi_keys: HashMap::new(),
            multi_id_filter: HashSet::new(),
            visible_count: 0,
            mem_has_match: false,
            has_untracked_segment_rows: false,
            buffered_multi_rows: 0,
            #[cfg(test)]
            spilled_frames: 0,
        }));
    }

    // Pass 1: mark every tracked 24-byte `(trace_id, span_id)` in `seen` and `again`.
    let mut bit_tables = DupBitTables::new(total_rows);
    let mut id_cm = ColMask::default();
    id_cm.add(ColMask::TRACE_ID);
    id_cm.add(ColMask::SPAN_ID);
    for seg in &ordered_segs {
        check_cancel(qctx)?;
        let n = seg.zonemap.row_count as usize;
        if n == 0 || seg.live_row_count() == 0 {
            continue;
        }
        let mut projected_ok = false;
        let proj = seg.read_projected_columns(id_cm)?;
        if let (Some(tids), Some(sids)) = (proj.trace_ids, proj.span_ids) {
            let len = n.min(tids.len()).min(sids.len());
            for i in 0..len {
                if (i & 1023) == 0 {
                    check_cancel(qctx)?;
                }
                if !seg.is_row_deleted(i) && (!tids[i].is_zero() || !sids[i].is_zero()) {
                    bit_tables.mark(&pack_ivf_id(tids[i], sids[i]));
                }
            }
            projected_ok = true;
        }
        if !projected_ok {
            let mut scanned = 0u64;
            seg.visit_live_span_bytes(|_, row| {
                if (scanned & 1023) == 0 {
                    check_cancel(qctx)?;
                }
                scanned = scanned.wrapping_add(1);
                let id = span_row_id(row)?;
                if *id != [0u8; 24] {
                    bit_tables.mark(id);
                }
                Ok(())
            })?;
        }
    }
    for (i, sp) in mem_snap.iter().enumerate() {
        if (i & 1023) == 0 {
            check_cancel(qctx)?;
        }
        if !sp.trace_id.is_zero() || !sp.span_id.is_zero() {
            bit_tables.mark(&pack_ivf_id(sp.trace_id, sp.span_id));
        }
    }
    let repeat_filter = bit_tables.finish_marking();

    // When no tracked ID repeats and the store has no active LWW tombstones or LWW attributes in
    // segments or the memtable, every live row is its own unique visible span: stop after Pass 1
    // and let the caller run the single-pass per-row loop without decoding every row twice.
    if repeat_filter.dup_hits == 0
        && !db.has_active_lww_tombstones()
        && !super::store_may_hold_lww_rows(&db.columnar)
        && !db.memtable_has_lww_attrs()
    {
        return Ok(None);
    }

    // Pass 2: test unique-ID rows immediately (keeping only their 24-byte ID on a match),
    // and route multi-occurrence rows into hash-partitioned spill buffers.
    let kr = db.config.resolved_key_ring();
    let tomb_snap = db
        .has_active_lww_tombstones()
        .then(|| db.active_lww_tombstone_snapshot());
    let mut partitions =
        MultiRowPartitions::new(storage_root, kr.as_ref(), repeat_filter.dup_hits, spill_opts);
    let mut unique_ids: HashSet<[u8; 24]> = HashSet::new();
    let mut hidden_unique_ids: HashSet<[u8; 24]> = HashSet::new();
    let mut multi_keys: HashSet<SpanLwwKey> = HashSet::new();
    let mut hidden_multi_keys: HashMap<SpanLwwKey, (u64, bool)> = HashMap::new();
    let mut multi_id_filter: HashSet<[u8; 24]> = HashSet::new();
    let mut visible_count = 0usize;
    let mut mem_has_match = false;
    let mut has_untracked_segment_rows = false;
    let mut unique_tomb_batch: Vec<(SpanLwwKey, [u8; 24], Span, bool)> = Vec::new();
    let mut row_ordinal = 0u64;

    for (seg_idx, seg) in ordered_segs.iter().enumerate() {
        check_cancel(qctx)?;
        if seg.zonemap.row_count == 0 || seg.live_row_count() == 0 {
            continue;
        }
        let seg_order = seg_idx as u64;
        let mut scanned = 0u64;
        seg.visit_live_span_bytes(|_, row| {
            if (scanned & 255) == 0 {
                check_cancel(qctx)?;
            }
            scanned = scanned.wrapping_add(1);
            let id = span_row_id(row)?;
            if *id == [0u8; 24] {
                has_untracked_segment_rows = true;
                return Ok(());
            }
            if repeat_filter.may_repeat(id) {
                row_ordinal = row_ordinal.saturating_add(1);
                partitions.add(id, seg_order, row_ordinal, row)?;
                return Ok(());
            }
            let mut sp = Span::decode_bin(row)?;
            if span_is_deleted(&sp) {
                return Ok(());
            }
            if let Some(ref tombs) = tomb_snap
                && !sp.span_id.is_zero()
            {
                let key = sp.lww_key();
                unique_tomb_batch.push((key, *id, sp, false));
                if unique_tomb_batch.len() >= UNIQUE_TOMB_BATCH {
                    flush_unique_tomb_batch(
                        &mut unique_tomb_batch,
                        tombs,
                        kr.as_ref(),
                        qctx,
                        &mut eval_visible,
                        &mut UniqueBatchOut {
                            unique_ids: &mut unique_ids,
                            hidden_unique_ids: &mut hidden_unique_ids,
                            visible_count: &mut visible_count,
                            mem_has_match: &mut mem_has_match,
                        },
                    )?;
                }
                return Ok(());
            }
            if eval_visible(&mut sp, false)? {
                unique_ids.insert(*id);
                visible_count = visible_count.saturating_add(1);
            }
            Ok(())
        })?;
    }

    for (idx, sp) in mem_snap.iter().enumerate() {
        if (idx & 255) == 0 {
            check_cancel(qctx)?;
        }
        if sp.trace_id.is_zero() && sp.span_id.is_zero() {
            let mut tmp = (**sp).clone();
            if eval_visible(&mut tmp, false)? {
                mem_has_match = true;
                has_untracked_segment_rows = true;
            }
            continue;
        }
        let id = pack_ivf_id(sp.trace_id, sp.span_id);
        if repeat_filter.may_repeat(&id) {
            row_ordinal = row_ordinal.saturating_add(1);
            let encoded = sp.encode_bin();
            partitions.add(&id, u64::MAX, row_ordinal, &encoded)?;
            continue;
        }
        if span_is_deleted(sp) {
            continue;
        }
        let mut tmp = (**sp).clone();
        if let Some(ref tombs) = tomb_snap
            && !tmp.span_id.is_zero()
        {
            let key = tmp.lww_key();
            unique_tomb_batch.push((key, id, tmp, true));
            if unique_tomb_batch.len() >= UNIQUE_TOMB_BATCH {
                flush_unique_tomb_batch(
                    &mut unique_tomb_batch,
                    tombs,
                    kr.as_ref(),
                    qctx,
                    &mut eval_visible,
                    &mut UniqueBatchOut {
                        unique_ids: &mut unique_ids,
                        hidden_unique_ids: &mut hidden_unique_ids,
                        visible_count: &mut visible_count,
                        mem_has_match: &mut mem_has_match,
                    },
                )?;
            }
            continue;
        }
        if eval_visible(&mut tmp, false)? {
            unique_ids.insert(id);
            visible_count = visible_count.saturating_add(1);
            mem_has_match = true;
        }
    }

    if let Some(ref tombs) = tomb_snap {
        flush_unique_tomb_batch(
            &mut unique_tomb_batch,
            tombs,
            kr.as_ref(),
            qctx,
            &mut eval_visible,
            &mut UniqueBatchOut {
                unique_ids: &mut unique_ids,
                hidden_unique_ids: &mut hidden_unique_ids,
                visible_count: &mut visible_count,
                mem_has_match: &mut mem_has_match,
            },
        )?;
    }

    // Free `again` bit table before merging partitions.
    drop(repeat_filter);

    let mut finish_out = MultiFinishOut {
        multi_keys: &mut multi_keys,
        hidden_multi_keys: &mut hidden_multi_keys,
        multi_id_filter: &mut multi_id_filter,
        visible_count: &mut visible_count,
        mem_has_match: &mut mem_has_match,
    };
    let (buffered_multi_rows, _spilled_frames) = partitions.finish(
        tomb_snap.as_ref().map(|t| (t, kr.as_ref())),
        qctx,
        &mut eval_visible,
        &mut finish_out,
    )?;

    if !mem_has_match
        && (!unique_ids.is_empty()
            || !hidden_unique_ids.is_empty()
            || !multi_keys.is_empty()
            || !hidden_multi_keys.is_empty())
    {
        mem_has_match = mem_snap.iter().any(|sp| {
            if sp.trace_id.is_zero() && sp.span_id.is_zero() {
                return false;
            }
            let id = pack_ivf_id(sp.trace_id, sp.span_id);
            if unique_ids.contains(&id) || hidden_unique_ids.contains(&id) {
                return true;
            }
            if !multi_id_filter.contains(&id) {
                return false;
            }
            let key = sp.lww_key();
            multi_keys.contains(&key)
                || hidden_multi_keys
                    .get(&key)
                    .is_some_and(|&(tv, _)| !span_is_deleted(sp) && span_lww_version(sp) <= tv)
        });
    }

    Ok(Some(VisibleDeleteSelection {
        unique_ids,
        hidden_unique_ids,
        multi_keys,
        hidden_multi_keys,
        multi_id_filter,
        visible_count,
        mem_has_match,
        has_untracked_segment_rows,
        buffered_multi_rows,
        #[cfg(test)]
        spilled_frames: _spilled_frames,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::json;
    use crate::model::ids::{SpanId, TraceId};
    use crate::model::span::SpanStatus;
    use crate::{DbConfig, TrajectDb};
    use std::path::PathBuf;
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    fn parse_span(raw: &str) -> Span {
        let v = json::parse(raw).expect("valid span json");
        Span::from_json(&v).expect("Span::from_json")
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_visible_delete_unit_{tag}_{}",
            SpanId::new_random().to_hex()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn test_cfg(dir: &Path, kr: Option<KeyRing>) -> DbConfig {
        let mut cfg = DbConfig::new(dir);
        cfg.auto_sketch_embeddings = false;
        cfg.auto_cost_estimation = false;
        cfg.async_secondary_indexing = false;
        cfg.enable_query_cache = false;
        cfg.span_memtable_flush_rows = 10_000_000;
        cfg.span_memtable_flush_bytes = usize::MAX;
        cfg.key_ring = kr;
        cfg
    }

    #[test]
    fn dup_bit_tables_zero_false_negatives_and_low_false_positives_at_200k() {
        let unique_count = 200_000u64;
        let dup_ids: [[u8; 24]; 4] = [
            pack_ivf_id(TraceId::new_random(), SpanId::new_random()),
            pack_ivf_id(TraceId::new_random(), SpanId::new_random()),
            pack_ivf_id(TraceId::new_random(), SpanId::new_random()),
            pack_ivf_id(TraceId::new_random(), SpanId::new_random()),
        ];
        let mut tables = DupBitTables::new(unique_count + (dup_ids.len() as u64) * 2);
        assert!(tables.seen.len() * 8 <= MAX_BIT_TABLE_BYTES);
        assert!(tables.again.len() * 8 <= MAX_BIT_TABLE_BYTES);

        let make_unique_id = |i: u64| -> [u8; 24] {
            let mut id = [0u8; 24];
            id[..8].copy_from_slice(&i.to_le_bytes());
            id[8..16].copy_from_slice(&0x9e37_79b9_7f4a_7c15u64.wrapping_mul(i + 1).to_le_bytes());
            id[16..24].copy_from_slice(&(i + 1).to_le_bytes());
            id
        };

        for i in 0..unique_count {
            tables.mark(&make_unique_id(i));
        }
        for id in &dup_ids {
            tables.mark(id);
            tables.mark(id);
        }
        let filter = tables.finish_marking();

        for id in &dup_ids {
            assert!(filter.may_repeat(id), "duplicate ID must never be missed");
        }
        let mut false_positives = 0u64;
        for i in 0..unique_count {
            if filter.may_repeat(&make_unique_id(i)) {
                false_positives += 1;
            }
        }
        assert!(
            false_positives < 100,
            "3-hash bit tables must keep false positives tiny on 200k unique IDs, got {false_positives}"
        );
    }

    #[test]
    fn dup_bit_tables_respect_128_mib_cap() {
        assert_eq!(DupBitTables::bit_table_bits(0), MIN_BIT_TABLE_BITS);
        assert_eq!(DupBitTables::bit_table_bits(u64::MAX / 2), MAX_BIT_TABLE_BITS);
        assert_eq!(DupBitTables::bit_table_bits(u64::MAX), MAX_BIT_TABLE_BITS);
        let tables = DupBitTables::new(100_000_000);
        assert_eq!(tables.seen.len() * 8, MAX_BIT_TABLE_BYTES);
        assert_eq!(tables.again.len() * 8, MAX_BIT_TABLE_BYTES);
        assert_eq!(tables.mask, MAX_BIT_TABLE_BITS - 1);
    }

    #[test]
    fn spilled_selection_matches_in_memory_with_and_without_encryption() -> Result<()> {
        for use_encryption in [false, true] {
            let dir = temp_dir(if use_encryption { "enc" } else { "plain" });
            let kr = use_encryption.then(|| KeyRing::new(1, [0x42; 32]));
            let db = TrajectDb::open(test_cfg(&dir, kr))?;

            let t1 = "11111111111111111111111111111111";
            let s1 = "1111111111111111";
            let t2 = "22222222222222222222222222222222";
            let s2 = "2222222222222222";
            let t3 = "33333333333333333333333333333333";
            let s3 = "3333333333333333";
            let t4 = "44444444444444444444444444444444";
            let s4 = "4444444444444444";

            // Multi-version span 1: OK -> ERROR (partial update keeping name="alpha")
            let sp1_v1 = parse_span(&format!(
                r#"{{"trace_id":"{t1}","span_id":"{s1}","name":"alpha","status":"OK","start_ns":1700000001000000000,"attributes":{{"project_id":"p1"}}}}"#
            ));
            let sp1_v2 = parse_span(&format!(
                r#"{{"trace_id":"{t1}","span_id":"{s1}","status":"ERROR","attributes":{{"project_id":"p1"}}}}"#
            ));
            // Same (t1, s1) in project p2 stays OK.
            let sp1_p2 = parse_span(&format!(
                r#"{{"trace_id":"{t1}","span_id":"{s1}","name":"alpha","status":"OK","start_ns":1700000001100000000,"attributes":{{"project_id":"p2"}}}}"#
            ));
            // Span 2: v1 name="alpha" -> v2 tombstone -> v3 partial status="ERROR" (barrier blocks name="alpha")
            let sp2_v1 = parse_span(&format!(
                r#"{{"trace_id":"{t2}","span_id":"{s2}","name":"alpha","status":"OK","start_ns":1700000001200000000,"_version":1}}"#
            ));
            let sp2_v2 = parse_span(&format!(
                r#"{{"trace_id":"{t2}","span_id":"{s2}","start_ns":1700000001300000000,"_version":2,"is_deleted":true}}"#
            ));
            let sp2_v3 = parse_span(&format!(
                r#"{{"trace_id":"{t2}","span_id":"{s2}","status":"ERROR","_version":3}}"#
            ));
            // Span 3: unique matching span
            let sp3 = parse_span(&format!(
                r#"{{"trace_id":"{t3}","span_id":"{s3}","name":"alpha","status":"ERROR","start_ns":1700000001400000000}}"#
            ));
            // Span 4: span hidden by tombstone
            let sp4_v1 = parse_span(&format!(
                r#"{{"trace_id":"{t4}","span_id":"{s4}","name":"alpha","status":"ERROR","start_ns":1700000001500000000,"_version":1}}"#
            ));
            let sp4_v2 = parse_span(&format!(
                r#"{{"trace_id":"{t4}","span_id":"{s4}","start_ns":1700000001600000000,"_version":2,"is_deleted":true}}"#
            ));

            db.ingest_spans(vec![sp1_v1, sp1_p2, sp2_v1, sp3, sp4_v1])?;
            db.flush()?;
            db.ingest_spans(vec![sp2_v2, sp4_v2])?;
            db.flush()?;
            db.ingest_spans(vec![sp1_v2, sp2_v3])?;

            let inner = db.inner.read().unwrap();
            let pred = |sp: &mut Span, _under_mark: bool| {
                Ok(sp.name == "alpha" && sp.status.as_str() == "ERROR")
            };

            let in_mem = select_visible_with_options(
                &db.storage_root,
                &inner,
                None,
                SpillOptions {
                    force_partitions: Some(1),
                    force_frame_bytes: Some(SINGLE_PART_SPILL_BYTES),
                },
                pred,
            )?
            .expect("multi-version store must run Pass 2");
            assert_eq!(in_mem.spilled_frames, 0, "in-memory baseline must not spill");

            let spilled = select_visible_with_options(
                &db.storage_root,
                &inner,
                None,
                SpillOptions {
                    force_partitions: Some(8),
                    force_frame_bytes: Some(1),
                },
                pred,
            )?
            .expect("multi-version store must run Pass 2");
            assert!(
                spilled.spilled_frames >= 4,
                "forced-spill run must spill every multi-row record, got {}",
                spilled.spilled_frames
            );
            assert_eq!(in_mem.unique_ids, spilled.unique_ids);
            assert_eq!(in_mem.hidden_unique_ids, spilled.hidden_unique_ids);
            assert_eq!(in_mem.multi_keys, spilled.multi_keys);
            assert_eq!(in_mem.hidden_multi_keys, spilled.hidden_multi_keys);
            assert_eq!(in_mem.visible_count, spilled.visible_count);
            assert_eq!(in_mem.mem_has_match, spilled.mem_has_match);
            assert_eq!(in_mem.has_untracked_segment_rows, spilled.has_untracked_segment_rows);
            // Expect sp1 (project p1) in multi_keys and sp3 in unique_ids (total 2 visible);
            // sp1_p2 is OK, sp2 lost name across tombstone barrier, sp4 is tombstoned (its
            // hidden v1 matches so it lands in hidden_multi_keys without increasing visible_count).
            assert_eq!(spilled.unique_ids.len(), 1);
            assert_eq!(spilled.multi_keys.len(), 1);
            assert_eq!(spilled.visible_count, 2);
            assert!(spilled.mem_has_match);

            drop(inner);
            drop(db);
            let _ = std::fs::remove_dir_all(&dir);
        }
        Ok(())
    }

    #[test]
    fn select_visible_ignores_expired_deadline_but_honors_explicit_cancel() -> Result<()> {
        let dir = temp_dir("cancel_vs_deadline");
        let db = TrajectDb::open(test_cfg(&dir, None))?;
        let tid = "55555555555555555555555555555555";
        let sid = "5555555555555551";
        db.ingest_spans(vec![parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"keep","status":"OK","start_ns":1700000001000000000}}"#
        ))])?;
        db.flush()?;
        db.ingest_spans(vec![parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","status":"ERROR"}}"#
        ))])?;

        let inner = db.inner.read().unwrap();

        // Already-expired wall-clock deadline must NOT abort Pass 1/Pass 2 scan.
        let mut expired_ctx = QueryExecutionContext::new(Some(1), 64 * 1024 * 1024, None);
        expired_ctx.deadline = Some(Instant::now() - Duration::from_secs(10));
        let sel = select_visible(&db.storage_root, &inner, Some(&expired_ctx), |sp, _| {
            Ok(sp.status.as_str() == "ERROR")
        })?
        .expect("repeated-ID store must run Pass 2");
        assert_eq!(sel.visible_count, 1);

        // Explicit KILL / cancel flag MUST abort Pass 1 cleanly before mutation.
        let cancelled_ctx = QueryExecutionContext::new(None, 64 * 1024 * 1024, None);
        cancelled_ctx.cancel.store(true, Ordering::Release);
        let err = select_visible(&db.storage_root, &inner, Some(&cancelled_ctx), |sp, _| {
            Ok(sp.status.as_str() == "ERROR")
        })
        .err()
        .expect("explicit cancel must stop select_visible");
        assert!(
            matches!(err, DbError::QueryCancelled(_)),
            "expected QueryCancelled, got {err:?}"
        );

        drop(inner);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn delete_spans_handles_actual_stored_zero_id_rows_alongside_lww() -> Result<()> {
        let dir = temp_dir("actual_zero_id");
        let db = TrajectDb::open(test_cfg(&dir, None))?;

        let tid = "66666666666666666666666666666666";
        let sid = "6666666666666661";
        let part1 = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"tracked_call","status":"OK","start_ns":1700000001000000000}}"#
        ));
        let part2 = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","status":"ERROR"}}"#
        ));
        db.ingest_spans(vec![part1])?;
        db.flush()?;
        db.ingest_spans(vec![part2])?;

        // Store two genuine `(TraceId::ZERO, SpanId::ZERO)` rows directly into a segment,
        // without ingest ID auto-generation so on-disk row IDs are literally `[0u8; 24]`.
        let zero_drop = Span {
            trace_id: TraceId::ZERO,
            span_id: SpanId::ZERO,
            name: "zero_drop".into(),
            status: SpanStatus::Error,
            start_ns: 1_700_000_001_100_000_000,
            ..Span::default()
        };
        let zero_keep = Span {
            trace_id: TraceId::ZERO,
            span_id: SpanId::ZERO,
            name: "zero_keep".into(),
            status: SpanStatus::Ok,
            start_ns: 1_700_000_001_200_000_000,
            ..Span::default()
        };
        {
            let mut inner = db.inner.write().unwrap();
            let seg = inner.columnar.flush_spans(&[zero_drop, zero_keep], 100, 101)?;
            let mut zero_count = 0usize;
            seg.visit_live_span_bytes(|_, row| {
                assert_eq!(span_row_id(row)?, &[0u8; 24]);
                zero_count += 1;
                Ok(())
            })?;
            assert_eq!(zero_count, 2, "segment must contain two literal [0; 24] rows");
        }

        // Verify select_visible flags `has_untracked_segment_rows = true`.
        {
            let inner = db.inner.read().unwrap();
            let sel = select_visible(&db.storage_root, &inner, None, |sp, _| {
                Ok(sp.name == "zero_drop")
            })?
            .expect("store with repeated tracked ID must run Pass 2");
            assert!(sel.has_untracked_segment_rows);
            assert!(sel.unique_ids.is_empty());
            assert!(sel.multi_keys.is_empty());
            assert_eq!(sel.visible_count, 0);
        }

        // DELETE WHERE name = 'zero_drop' removes only the matching [0; 24] row and returns 1.
        let r1 = db.query("DELETE FROM spans WHERE name = 'zero_drop'")?;
        assert_eq!(r1.rows[0][1].as_i64(), Some(1));
        let q_drop = db.query("SELECT count(*) FROM spans WHERE name = 'zero_drop'")?;
        assert_eq!(q_drop.rows[0][0].as_i64(), Some(0));
        let q_keep = db.query("SELECT count(*) FROM spans WHERE name = 'zero_keep'")?;
        assert_eq!(q_keep.rows[0][0].as_i64(), Some(1));

        // Tracked multi-version span still behaves accurately under LWW merge.
        let r_ok = db.query("DELETE FROM spans WHERE name = 'tracked_call' AND status = 'OK'")?;
        assert_eq!(r_ok.rows[0][1].as_i64(), Some(0));
        let r_err = db.query("DELETE FROM spans WHERE name = 'tracked_call' AND status = 'ERROR'")?;
        assert_eq!(r_err.rows[0][1].as_i64(), Some(1));

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn delete_spans_where_with_ctx_and_qctx_honors_cancelled_context() -> Result<()> {
        let dir = temp_dir("delete_where_cancelled_qctx");
        let db = TrajectDb::open(test_cfg(&dir, None))?;
        let tid = "77777777777777777777777777777777";
        let sid = "7777777777777771";
        db.ingest_spans(vec![parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"alt_target","status":"OK","start_ns":1700000001000000000}}"#
        ))])?;
        db.flush()?;
        db.ingest_spans(vec![parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","status":"ERROR"}}"#
        ))])?;

        let stmt =
            crate::query::parser::parse_query("DELETE FROM spans WHERE status = 'ERROR'")?;
        let where_clause = match stmt {
            crate::query::ast::Statement::DeleteFrom { where_clause, .. } => where_clause,
            other => panic!("expected DeleteFrom statement, got {other:?}"),
        };
        let eval_ctx = crate::query::executor::EvalContext::default();

        // A pre-cancelled context must abort `delete_spans_where_with_ctx_and_qctx` directly
        // before mutating any stored spans.
        let cancelled = QueryExecutionContext::new(None, 64 * 1024 * 1024, None);
        cancelled.cancel.store(true, Ordering::Release);
        let err = db
            .delete_spans_where_with_ctx_and_qctx(
                where_clause.as_ref(),
                &[],
                &eval_ctx,
                Some(&cancelled),
            )
            .expect_err("cancelled context must abort delete_spans_where_with_ctx_and_qctx");
        assert!(
            matches!(err, DbError::QueryCancelled(_)),
            "expected QueryCancelled, got {err:?}"
        );
        let remaining = db.query("SELECT name, status FROM spans")?;
        assert_eq!(remaining.rows.len(), 1);
        assert_eq!(remaining.rows[0][0].as_str(), Some("alt_target"));
        assert_eq!(remaining.rows[0][1].as_str(), Some("ERROR"));

        // Passing `None` (used on replicated apply) completes the delete cleanly.
        let deleted =
            db.delete_spans_where_with_ctx_and_qctx(where_clause.as_ref(), &[], &eval_ctx, None)?;
        assert_eq!(deleted, 1);
        assert_eq!(db.query("SELECT name FROM spans")?.rows.len(), 0);

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn single_versioned_memtable_span_does_not_enable_by_visible_when_dedup_off() -> Result<()> {
        let dir = temp_dir("single_ver_mem");
        let db = TrajectDb::open(test_cfg(&dir, None))?;
        let tid = "81818181818181818181818181818181";
        let sid = "8181818181818181";
        // Flush span + delete marker in two separate segments, then VACUUM so 0 stored rows
        // remain and `lww_read_dedup_needed` resets to false (while durable tombstone tv=2 stays).
        db.ingest_spans(vec![parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"solo_ver","status":"OK","start_ns":1700000001000000000,"_version":1}}"#
        ))])?;
        db.flush()?;
        db.ingest_spans(vec![parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","start_ns":1700000001100000000,"_version":2,"is_deleted":true}}"#
        ))])?;
        db.flush()?;
        db.query("VACUUM")?;

        // Resend without `_version`, flush with an unrelated span, and clear read-time LWW dedup
        // directly so SELECT shows it (`lww_read_dedup_needed` is false).
        db.ingest_spans(vec![parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"solo_ver","status":"OK","start_ns":1700000001200000000}}"#
        ))])?;
        db.flush()?;
        db.ingest_spans(vec![parse_span(
            r#"{"trace_id":"82828282828282828282828282828282","span_id":"8282828282828281","name":"other","status":"OK","start_ns":1700000001300000000}"#,
        )])?;
        db.flush()?;
        {
            let inner = db.inner.read().unwrap();
            super::super::clear_lww_dedup_if_fully_reconciled(&inner, true);
        }

        // Ingest an unrelated versioned span via reconciled LWW ingest so `memtable_has_lww_attrs()`
        // is true while `lww_read_dedup_needed` stays false. SELECT still shows `solo_ver`, so
        // DELETE must take the same path and answer 1 (not 0).
        db.ingest_spans_lww(vec![parse_span(
            r#"{"trace_id":"83838383838383838383838383838383","span_id":"8383838383838381","name":"mem_ver","status":"OK","start_ns":1700000001400000000,"_version":1}"#,
        )])?;
        {
            let inner = db.inner.read().unwrap();
            assert!(!inner.lww_read_dedup_needed.load(Ordering::Acquire));
            assert!(inner.memtable_has_lww_attrs());
        }
        let sel_before = db.query("SELECT COUNT(*) FROM spans WHERE name = 'solo_ver'")?;
        assert_eq!(sel_before.rows[0][0].as_i64(), Some(1));
        let del = db.query("DELETE FROM spans WHERE name = 'solo_ver'")?;
        assert_eq!(del.rows[0][1].as_i64(), Some(1));
        let sel_after = db.query("SELECT COUNT(*) FROM spans WHERE name = 'solo_ver'")?;
        assert_eq!(sel_after.rows[0][0].as_i64(), Some(0));

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn select_visible_stops_after_pass1_when_no_repeats_or_lww() -> Result<()> {
        // 1. Unique IDs in segments + memtable, no tombstones, no LWW attrs -> Ok(None), 0 eval calls.
        let dir = temp_dir("pass1_bailout");
        let db = TrajectDb::open(test_cfg(&dir, None))?;
        db.ingest_spans(vec![parse_span(
            r#"{"trace_id":"91919191919191919191919191919191","span_id":"9191919191919191","name":"u1","status":"OK","start_ns":1700000001000000000}"#,
        )])?;
        db.flush()?;
        db.ingest_spans(vec![parse_span(
            r#"{"trace_id":"92929292929292929292929292929292","span_id":"9292929292929292","name":"u2","status":"ERROR","start_ns":1700000001100000000}"#,
        )])?;
        {
            let inner = db.inner.read().unwrap();
            let mut calls = 0usize;
            let sel = select_visible(&db.storage_root, &inner, None, |_sp, _| {
                calls += 1;
                Ok(true)
            })?;
            assert!(sel.is_none(), "unique store without LWW state must stop after Pass 1");
            assert_eq!(calls, 0, "Pass 2 predicate must not run when stopping after Pass 1");
        }

        // 2. Replicated level-3 DELETE on that store takes the old single-pass loop and deletes accurately.
        {
            let _scope = crate::cluster::apply_level::ApplyLevelScope::enter(
                crate::cluster::apply_level::LEVEL_DELETE_BY_VISIBLE_SPAN,
            );
            let del = db.query("DELETE FROM spans WHERE status = 'ERROR'")?;
            assert_eq!(del.rows[0][1].as_i64(), Some(1));
        }
        assert_eq!(db.visible_delete_old_loop_fallbacks(), 1);
        assert_eq!(db.visible_delete_pass2_runs(), 0);
        assert_eq!(db.query("SELECT name FROM spans")?.rows.len(), 1);

        // 3. Adding a second part of an existing ID (no `_version`) forces Pass 2.
        db.ingest_spans(vec![parse_span(
            r#"{"trace_id":"91919191919191919191919191919191","span_id":"9191919191919191","output":"p2","status":"ERROR"}"#,
        )])?;
        {
            let inner = db.inner.read().unwrap();
            let sel = select_visible(&db.storage_root, &inner, None, |sp, _| {
                Ok(sp.status.as_str() == "ERROR")
            })?;
            assert!(sel.is_some(), "repeated ID must proceed to Pass 2");
        }
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);

        // 4. Unique span with `_version` in memtable (`memtable_has_lww_attrs`), then flushed (`store_may_hold_lww_rows`).
        let dir2 = temp_dir("pass1_lww_attrs");
        let db2 = TrajectDb::open(test_cfg(&dir2, None))?;
        db2.ingest_spans(vec![parse_span(
            r#"{"trace_id":"93939393939393939393939393939393","span_id":"9393939393939393","name":"v1","status":"OK","start_ns":1700000001000000000,"_version":1}"#,
        )])?;
        {
            let inner = db2.inner.read().unwrap();
            assert!(inner.memtable_has_lww_attrs());
            let sel = select_visible(&db2.storage_root, &inner, None, |_, _| Ok(false))?;
            assert!(sel.is_some(), "memtable_has_lww_attrs must proceed to Pass 2");
        }
        db2.flush()?;
        {
            let inner = db2.inner.read().unwrap();
            assert!(!inner.memtable_has_lww_attrs());
            assert!(super::super::store_may_hold_lww_rows(&inner.columnar));
            let sel = select_visible(&db2.storage_root, &inner, None, |_, _| Ok(false))?;
            assert!(sel.is_some(), "store_may_hold_lww_rows must proceed to Pass 2");
        }
        drop(db2);
        let _ = std::fs::remove_dir_all(&dir2);

        // 5. Unique non-LWW span alongside an active durable tombstone (`has_active_lww_tombstones`).
        let dir3 = temp_dir("pass1_tomb");
        let db3 = TrajectDb::open(test_cfg(&dir3, None))?;
        db3.ingest_spans(vec![parse_span(
            r#"{"trace_id":"94949494949494949494949494949494","span_id":"9494949494949494","name":"gone","status":"OK","start_ns":1700000001000000000,"_version":1}"#,
        )])?;
        db3.flush()?;
        db3.ingest_spans(vec![parse_span(
            r#"{"trace_id":"94949494949494949494949494949494","span_id":"9494949494949494","start_ns":1700000001100000000,"_version":2,"is_deleted":true}"#,
        )])?;
        db3.flush()?;
        db3.query("VACUUM")?;
        db3.ingest_spans(vec![parse_span(
            r#"{"trace_id":"95959595959595959595959595959595","span_id":"9595959595959595","name":"plain","status":"OK","start_ns":1700000001200000000}"#,
        )])?;
        db3.flush()?;
        {
            let inner = db3.inner.read().unwrap();
            assert!(inner.has_active_lww_tombstones());
            assert!(!super::super::store_may_hold_lww_rows(&inner.columnar));
            let sel = select_visible(&db3.storage_root, &inner, None, |_, _| Ok(false))?;
            assert!(sel.is_some(), "has_active_lww_tombstones must proceed to Pass 2");
        }
        drop(db3);
        let _ = std::fs::remove_dir_all(&dir3);
        Ok(())
    }

    #[test]
    fn hidden_row_client_error_ignored_inside_replicated_entry_for_unique_and_multi() -> Result<()> {
        let level3 = crate::cluster::apply_level::LEVEL_DELETE_BY_VISIBLE_SPAN;

        // Case A: unique-ID stored row shadowed by an active durable tombstone (`flush_unique_tomb_batch`).
        {
            let dir = temp_dir("hidden_err_unique");
            let db = TrajectDb::open(test_cfg(&dir, None))?;
            let tid_bad = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
            let sid_bad = "a1a1a1a1a1a1a1a1";
            let tid_ok = "a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2";
            let sid_ok = "a2a2a2a2a2a2a2a2";

            // Establish durable tombstone tv=2 for (tid_bad, sid_bad) and vacuum away stored rows.
            db.ingest_spans(vec![parse_span(&format!(
                r#"{{"trace_id":"{tid_bad}","span_id":"{sid_bad}","name":"seed","status":"OK","start_ns":1700000001000000000,"_version":1}}"#
            ))])?;
            db.flush()?;
            db.ingest_spans(vec![parse_span(&format!(
                r#"{{"trace_id":"{tid_bad}","span_id":"{sid_bad}","start_ns":1700000001100000000,"_version":2,"is_deleted":true}}"#
            ))])?;
            db.flush()?;
            db.query("VACUUM")?;

            // Re-introduce a single shadowed row (v=1 <= tv=2) with non-numeric output alongside a visible match.
            db.ingest_spans(vec![
                parse_span(&format!(
                    r#"{{"trace_id":"{tid_bad}","span_id":"{sid_bad}","name":"shadowed","output":"not_a_number","status":"UNSET","start_ns":1700000001200000000,"_version":1}}"#
                )),
                parse_span(&format!(
                    r#"{{"trace_id":"{tid_ok}","span_id":"{sid_ok}","name":"visible_ok","output":"42","status":"OK","start_ns":1700000001300000000}}"#
                )),
            ])?;
            db.flush()?;

            // Inside level-3 replicated apply: hidden unique row's client error means "no match".
            let deleted = {
                let _scope = crate::cluster::apply_level::ApplyLevelScope::enter(level3);
                db.query("DELETE FROM spans WHERE output_text = 42")?
            };
            assert_eq!(deleted.rows[0][1].as_i64(), Some(1));
            assert_eq!(db.query("SELECT name FROM spans")?.rows.len(), 0);

            // Guard: a client error on a VISIBLE row still returns Err inside level-3 replicated apply.
            db.ingest_spans(vec![parse_span(
                r#"{"trace_id":"a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3","span_id":"a3a3a3a3a3a3a3a3","name":"vis_bad","output":"not_a_number","status":"OK","start_ns":1700000001400000000}"#,
            )])?;
            db.flush()?;
            let err = {
                let _scope = crate::cluster::apply_level::ApplyLevelScope::enter(level3);
                db.query("DELETE FROM spans WHERE output_text = 42")
            }
            .expect_err("visible row client error must still fail inside replicated apply");
            assert!(
                matches!(err, DbError::InvalidArgument(_)),
                "expected InvalidArgument, got {err:?}"
            );

            drop(db);
            let _ = std::fs::remove_dir_all(&dir);
        }

        // Case B: multi-row shadowed under delete mark (`scan_hidden_rows_in_frame`), including standalone contrast.
        {
            let dir = temp_dir("hidden_err_multi");
            let db = TrajectDb::open(test_cfg(&dir, None))?;
            let tid_bad = "b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1";
            let sid_bad = "b1b1b1b1b1b1b1b1";
            let tid_ok = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";
            let sid_ok = "b2b2b2b2b2b2b2b2";
            db.ingest_spans(vec![parse_span(&format!(
                r#"{{"trace_id":"{tid_bad}","span_id":"{sid_bad}","name":"shadowed","output":"not_a_number","status":"UNSET","start_ns":1700000001000000000,"_version":1}}"#
            ))])?;
            db.flush()?;
            db.ingest_spans(vec![
                parse_span(&format!(
                    r#"{{"trace_id":"{tid_bad}","span_id":"{sid_bad}","start_ns":1700000001100000000,"_version":2,"is_deleted":true}}"#
                )),
                parse_span(&format!(
                    r#"{{"trace_id":"{tid_ok}","span_id":"{sid_ok}","name":"visible_ok","output":"42","status":"OK","start_ns":1700000001200000000}}"#
                )),
            ])?;
            db.flush()?;

            // Outside ApplyLevelScope (standalone): client error still surfaces.
            let standalone_err = db
                .query("DELETE FROM spans WHERE output_text = 42")
                .expect_err("standalone DELETE keeps error on shadowed row");
            assert!(matches!(standalone_err, DbError::InvalidArgument(_)));

            // Inside level-3 replicated apply: hidden multi-row client error means "no match".
            let deleted = {
                let _scope = crate::cluster::apply_level::ApplyLevelScope::enter(level3);
                db.query("DELETE FROM spans WHERE output_text = 42")?
            };
            assert_eq!(deleted.rows[0][1].as_i64(), Some(1));
            assert_eq!(db.query("SELECT name FROM spans")?.rows.len(), 0);

            drop(db);
            let _ = std::fs::remove_dir_all(&dir);
        }

        Ok(())
    }
}
