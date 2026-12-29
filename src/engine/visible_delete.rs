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
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::Arc;

use super::{
    hydrate_span_with_handle, pack_ivf_id, span_is_deleted, span_lww_version, span_row_id, DbInner,
    LwwTombstoneSnapshot,
};
use crate::codec::json::JsonValue;
use crate::crypto::aead::KeyRing;
use crate::error::{DbError, Result};
use crate::model::ids::TraceId;
use crate::model::span::{Span, SpanLwwKey, SpanLwwMerger};
use crate::query::executor::{QueryExecutionContext, QueryScratch};
use crate::query::spill::{read_spill_frame, write_spill_frame, SpillDir};
use crate::storage::columnar_seg::{ColMask, ColumnarSegment};
use crate::storage::merkle_dag::MerkleReadHandle;
use crate::storage::stateless_ingest::span_memory_bytes;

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
/// Batch size emitted by joined snapshot span export.
pub(super) const JOINED_EXPORT_BATCH_SIZE: usize = 256;
/// Maximum hydrated byte size of a single joined span before falling back to emitting its
/// stored rows one by one (keeping every snapshot RPC chunk well below the 96 MiB body cap).
pub(super) const MAX_JOINED_SPAN_BYTES: usize = 32 * 1024 * 1024;
/// Maximum raw spill frame size (matches `query::spill::MAX_SPILL_FRAME_BYTES`).
const MAX_SPILL_RAW_BYTES: usize = 64 * 1024 * 1024;

#[derive(Default, Clone, Copy)]
pub(super) struct SpillOptions {
    pub(super) force_partitions: Option<usize>,
    pub(super) force_frame_bytes: Option<usize>,
}

/// Output event streamed by joined pinned snapshot span export.
pub(crate) enum JoinedSpanEvent {
    /// A batch of hydrated spans belonging to the requested shard traces.
    Batch(Vec<Span>),
    /// End the current snapshot stream piece before emitting subsequent joined rows.
    EndPiece,
}

#[derive(Clone, Copy)]
pub(super) struct JoinedExportOptions {
    pub(super) spill: SpillOptions,
    pub(super) max_joined_span_bytes: usize,
    pub(super) apply_level: Option<u32>,
}

impl Default for JoinedExportOptions {
    fn default() -> Self {
        Self {
            spill: SpillOptions::default(),
            max_joined_span_bytes: MAX_JOINED_SPAN_BYTES,
            apply_level: None,
        }
    }
}

#[derive(Default, Debug, Clone, Copy)]
pub(crate) struct JoinedVisitStats {
    pub(crate) rows_read: usize,
    pub(crate) partition_rows_in: u64,
    pub(crate) partition_rows_out: u64,
    pub(crate) emitted_spans: usize,
    pub(crate) stopped: bool,
    #[cfg(test)]
    pub(crate) spilled_frames: usize,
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
    aad_prefix: &'static str,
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
        Self::new_with_aad(root, kr, dup_hits, opts, "visible-delete")
    }

    fn planned_part_count(dup_hits: u64, opts: SpillOptions) -> usize {
        if dup_hits == 0 {
            return 0;
        }
        let est_multi = dup_hits.saturating_mul(2).max(1);
        opts.force_partitions
            .unwrap_or_else(|| {
                (est_multi.div_ceil(TARGET_ROWS_PER_PARTITION) as usize)
                    .clamp(1, MAX_PARTITIONS)
            })
            .max(1)
    }

    fn new_with_aad(
        root: &Path,
        kr: Option<&KeyRing>,
        dup_hits: u64,
        opts: SpillOptions,
        aad_prefix: &'static str,
    ) -> Self {
        let count = Self::planned_part_count(dup_hits, opts);
        if count == 0 {
            return Self {
                hash: RandomState::new(),
                parts: Vec::new(),
                spill: SpillDir::new(root).with_key_ring(kr.cloned()),
                aad_prefix,
                frame_bytes: SINGLE_PART_SPILL_BYTES,
                rows_added: 0,
                spilled_frames: 0,
            };
        }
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
            aad_prefix,
            frame_bytes,
            rows_added: 0,
            spilled_frames: 0,
        }
    }

    fn flush_partition_buf(&mut self, index: usize) -> Result<()> {
        let part = &mut self.parts[index];
        if part.buf.is_empty() {
            return Ok(());
        }
        let path = self.spill.ensure_created()?.join(index.to_string());
        let mut file = OpenOptions::new().create(true).append(true).open(path)?;
        let aad = format!("{}/{index}/{}", self.aad_prefix, part.frames);
        write_spill_frame(&mut file, &part.buf, self.spill.key_ring(), aad.as_bytes())?;
        part.frames += 1;
        self.spilled_frames = self.spilled_frames.saturating_add(1);
        part.buf.clear();
        Ok(())
    }

    fn add(
        &mut self,
        id: &[u8; 24],
        source_order: u64,
        row_ordinal: u64,
        row_bytes: &[u8],
    ) -> Result<()> {
        self.add_with_scratch(id, source_order, row_ordinal, row_bytes, None)
    }

    fn add_with_scratch(
        &mut self,
        id: &[u8; 24],
        source_order: u64,
        row_ordinal: u64,
        row_bytes: &[u8],
        mut scratch: Option<&mut QueryScratch<'_>>,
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
        let record_len = RECORD_HEADER.saturating_add(row_bytes.len());
        if !self.parts[index].buf.is_empty()
            && self.parts[index].buf.len().saturating_add(record_len) > MAX_SPILL_RAW_BYTES
        {
            self.flush_partition_buf(index)?;
        }
        let part = &mut self.parts[index];
        let old_cap = part.buf.capacity();
        let needed = part.buf.len().saturating_add(record_len);
        if needed > old_cap
            && let Some(sc) = &mut scratch
        {
            sc.reserve(needed - old_cap)?;
        }
        part.buf.extend_from_slice(&source_order.to_le_bytes());
        part.buf.extend_from_slice(&row_ordinal.to_le_bytes());
        part.buf.extend_from_slice(&len.to_le_bytes());
        part.buf.extend_from_slice(row_bytes);
        let new_cap = part.buf.capacity();
        let already_charged = old_cap.max(needed);
        if new_cap > already_charged
            && let Some(sc) = &mut scratch
        {
            sc.reserve(new_cap - already_charged)?;
        }
        self.rows_added = self.rows_added.saturating_add(1);
        if self.parts[index].buf.len() >= self.frame_bytes {
            self.flush_partition_buf(index)?;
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
                    let aad = format!("{}/{index}/{frame}", self.aad_prefix);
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
                        let aad = format!("{}/{index}/{frame}", self.aad_prefix);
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

    fn visit_frame_records_stoppable<C>(
        mut bytes: &[u8],
        records_checked: &mut u64,
        check_stop: &mut C,
        mut visit: impl FnMut(u64, u64, &[u8], &mut C) -> Result<ControlFlow<()>>,
    ) -> Result<ControlFlow<()>>
    where
        C: FnMut() -> Result<ControlFlow<()>>,
    {
        let invalid = || DbError::Corruption("invalid snapshot join spill".into());
        while !bytes.is_empty() {
            if *records_checked > 0 && (*records_checked & 1023) == 0 && check_stop()?.is_break() {
                return Ok(ControlFlow::Break(()));
            }
            *records_checked = records_checked.wrapping_add(1);
            let (header, rest) = bytes.split_at_checked(RECORD_HEADER).ok_or_else(invalid)?;
            let source_order = u64::from_le_bytes(header[..8].try_into().map_err(|_| invalid())?);
            let row_ordinal = u64::from_le_bytes(header[8..16].try_into().map_err(|_| invalid())?);
            let len = u32::from_le_bytes(header[16..20].try_into().map_err(|_| invalid())?) as usize;
            let (row_bytes, tail) = rest.split_at_checked(len).ok_or_else(invalid)?;
            if visit(source_order, row_ordinal, row_bytes, check_stop)?.is_break() {
                return Ok(ControlFlow::Break(()));
            }
            bytes = tail;
        }
        Ok(ControlFlow::Continue(()))
    }

    fn finish_joined<F>(
        mut self,
        tomb_snap: Option<(&LwwTombstoneSnapshot, Option<&KeyRing>)>,
        merkle_handle: &MerkleReadHandle,
        max_joined_span_bytes: usize,
        apply_level: Option<u32>,
        check_stop: &mut impl FnMut() -> Result<ControlFlow<()>>,
        batcher: &mut JoinedSpanBatcher<'_, F>,
    ) -> Result<(u64, u64, usize, bool)>
    where
        F: FnMut(JoinedSpanEvent) -> Result<()>,
    {
        struct JoinedMergerEntry {
            first_ord: u64,
            merger: SpanLwwMerger,
            /// Highest-precedence stored delete row seen for this key:
            /// `(version, rank, span)`.
            best_stored_delete: Option<(u64, u128, Span)>,
            stored_rows: usize,
        }

        let rows_in = self.rows_added;
        let spilled_frames = self.spilled_frames;
        let mut rows_out = 0u64;
        let mut records_checked = 0u64;

        for (index, part) in std::mem::take(&mut self.parts).into_iter().enumerate() {
            if check_stop()?.is_break() {
                return Ok((rows_in, rows_out, spilled_frames, true));
            }
            if part.frames == 0 && part.buf.is_empty() {
                continue;
            }
            let mut entries: HashMap<SpanLwwKey, JoinedMergerEntry> = HashMap::new();
            let mut first_ord = 0u64;

            let feed_joined = |bytes: &[u8],
                               entries: &mut HashMap<SpanLwwKey, JoinedMergerEntry>,
                               first_ord: &mut u64,
                               rows_out: &mut u64,
                               records_checked: &mut u64,
                               check_stop: &mut dyn FnMut() -> Result<ControlFlow<()>>|
             -> Result<ControlFlow<()>> {
                Self::visit_frame_records_stoppable(
                    bytes,
                    records_checked,
                    &mut || check_stop(),
                    |source_order, row_ordinal, row_bytes, _| {
                        *rows_out = rows_out.saturating_add(1);
                        let sp = Span::decode_bin(row_bytes)?;
                        let rank = ((source_order as u128) << 64)
                            | (row_ordinal.min(u64::MAX - 1) as u128);
                        let key = sp.lww_key();
                        let ver = span_lww_version(&sp);
                        let del = span_is_deleted(&sp);
                        let _fold_level =
                            apply_level.map(crate::cluster::apply_level::ApplyLevelScope::enter);
                        match entries.entry(key) {
                            std::collections::hash_map::Entry::Vacant(e) => {
                                let ord = *first_ord;
                                *first_ord = first_ord.saturating_add(1);
                                let best_stored_delete = del.then(|| (ver, rank, sp.clone()));
                                e.insert(JoinedMergerEntry {
                                    first_ord: ord,
                                    merger: SpanLwwMerger::new(ver, del, rank, sp),
                                    best_stored_delete,
                                    stored_rows: 1,
                                });
                            }
                            std::collections::hash_map::Entry::Occupied(mut e) => {
                                let slot = e.get_mut();
                                if del {
                                    let replace = slot
                                        .best_stored_delete
                                        .as_ref()
                                        .is_none_or(|(pv, pr, _)| (ver, rank) > (*pv, *pr));
                                    if replace {
                                        slot.best_stored_delete = Some((ver, rank, sp.clone()));
                                    }
                                }
                                slot.merger.push(ver, del, rank, sp);
                                slot.stored_rows = slot.stored_rows.saturating_add(1);
                            }
                        }
                        Ok(ControlFlow::Continue(()))
                    },
                )
            };

            if part.frames > 0 {
                let mut file = File::open(self.spill.path().join(index.to_string()))?;
                for frame in 0..part.frames {
                    if check_stop()?.is_break() {
                        return Ok((rows_in, rows_out, spilled_frames, true));
                    }
                    let aad = format!("{}/{index}/{frame}", self.aad_prefix);
                    let bytes = read_spill_frame(&mut file, self.spill.key_ring(), aad.as_bytes())?
                        .ok_or_else(|| {
                            DbError::Corruption("missing snapshot join spill frame".into())
                        })?;
                    if feed_joined(
                        &bytes,
                        &mut entries,
                        &mut first_ord,
                        &mut rows_out,
                        &mut records_checked,
                        check_stop,
                    )?
                    .is_break()
                    {
                        return Ok((rows_in, rows_out, spilled_frames, true));
                    }
                }
            }
            if !part.buf.is_empty()
                && feed_joined(
                    &part.buf,
                    &mut entries,
                    &mut first_ord,
                    &mut rows_out,
                    &mut records_checked,
                    check_stop,
                )?
                .is_break()
            {
                return Ok((rows_in, rows_out, spilled_frames, true));
            }

            if let Some((tombs, tomb_kr)) = tomb_snap
                && !entries.is_empty()
            {
                if check_stop()?.is_break() {
                    return Ok((rows_in, rows_out, spilled_frames, true));
                }
                let resolved = tombs.lookup_many(entries.keys(), tomb_kr)?;
                let _fold_level =
                    apply_level.map(crate::cluster::apply_level::ApplyLevelScope::enter);
                for (k, entry) in &mut entries {
                    // Push a durable delete mark ONLY strictly below `best_ver()` so it acts as a
                    // backfill barrier while its placeholder `Span::default()` can never become the
                    // winner or be emitted. Open masks stay open.
                    if !k.span_id.is_zero()
                        && let Some(&tv) = resolved.get(k)
                        && tv < entry.merger.best_ver()
                    {
                        entry.merger.push(tv, true, u128::MAX, Span::default());
                    }
                }
            }

            let mut ordered: Vec<(u64, SpanLwwKey, JoinedMergerEntry)> = entries
                .into_iter()
                .map(|(k, e)| (e.first_ord, k, e))
                .collect();
            ordered.sort_unstable_by_key(|(ord, _, _)| *ord);

            struct JoinedSpanCandidate {
                key: SpanLwwKey,
                span: Span,
                stored_rows: usize,
            }
            let mut partition_deletes: Vec<Span> = Vec::new();
            let mut joined: Vec<JoinedSpanCandidate> = Vec::with_capacity(ordered.len());
            for (idx, (_, key, entry)) in ordered.into_iter().enumerate() {
                if idx > 0 && (idx & 1023) == 0 && check_stop()?.is_break() {
                    return Ok((rows_in, rows_out, spilled_frames, true));
                }
                let (win_ver, win_del, _win_rank, win_sp) = {
                    let _fold_level =
                        apply_level.map(crate::cluster::apply_level::ApplyLevelScope::enter);
                    entry.merger.finalize()
                };
                if !win_del
                    && win_sp.has_incomplete_partial_mask()
                    && let Some((del_ver, _del_rank, del_sp)) = entry.best_stored_delete
                    && del_ver < win_ver
                {
                    partition_deletes.push(del_sp);
                }
                joined.push(JoinedSpanCandidate {
                    key,
                    span: win_sp,
                    stored_rows: entry.stored_rows,
                });
            }

            // Phase A: for open live winners above a stored delete row in this partition, send
            // those delete rows first and end the piece before emitting any joined rows so a
            // returning follower deletes its older values before importing the open live winner.
            if !partition_deletes.is_empty() {
                for mut del_sp in partition_deletes {
                    hydrate_span_with_handle(&mut del_sp, merkle_handle)?;
                    if batcher.push(del_sp, check_stop)?.is_break() {
                        return Ok((rows_in, rows_out, spilled_frames, true));
                    }
                }
                if batcher.flush(check_stop)?.is_break() {
                    return Ok((rows_in, rows_out, spilled_frames, true));
                }
                batcher.end_piece()?;
            }

            // Phase B: hydrate joined rows one by one and emit in bounded batches; fall back to
            // stored rows for any multi-row joined span exceeding `max_joined_span_bytes`.
            let mut oversized: HashSet<SpanLwwKey> = HashSet::new();
            for JoinedSpanCandidate {
                key,
                span: mut win_sp,
                stored_rows,
            } in joined
            {
                hydrate_span_with_handle(&mut win_sp, merkle_handle)?;
                let loaded_bytes = estimated_loaded_span_bytes(&win_sp);
                if stored_rows > 1 && loaded_bytes > max_joined_span_bytes {
                    eprintln!(
                        "[trajectdb][snapshot-export] joined span size ({loaded_bytes} bytes from {stored_rows} stored rows) exceeds {max_joined_span_bytes} byte limit; sending stored rows separately"
                    );
                    drop(win_sp);
                    oversized.insert(key);
                    continue;
                }
                if batcher.push(win_sp, check_stop)?.is_break() {
                    return Ok((rows_in, rows_out, spilled_frames, true));
                }
            }

            // Phase C: emit stored rows one by one for oversized joined spans in this partition.
            // Keep any stored delete row in its own place even if it was already sent in Phase A so
            // rows below and above the delete never sit side by side in the same piece on a new
            // server; the receiver ignores the repeated delete.
            if !oversized.is_empty() {
                if batcher.flush(check_stop)?.is_break() {
                    return Ok((rows_in, rows_out, spilled_frames, true));
                }
                let mut rescan_checked = 0u64;
                let emit_oversized = |bytes: &[u8],
                                      rescan_checked: &mut u64,
                                      check_stop: &mut dyn FnMut() -> Result<ControlFlow<()>>,
                                      batcher: &mut JoinedSpanBatcher<'_, F>|
                 -> Result<ControlFlow<()>> {
                    Self::visit_frame_records_stoppable(
                        bytes,
                        rescan_checked,
                        &mut || check_stop(),
                        |_source_order, _row_ordinal, row_bytes, stop_fn| {
                            let mut sp = Span::decode_bin(row_bytes)?;
                            let key = sp.lww_key();
                            if oversized.contains(&key) {
                                hydrate_span_with_handle(&mut sp, merkle_handle)?;
                                if batcher.emit_single(sp, stop_fn)?.is_break() {
                                    return Ok(ControlFlow::Break(()));
                                }
                            }
                            Ok(ControlFlow::Continue(()))
                        },
                    )
                };
                if part.frames > 0 {
                    let mut file = File::open(self.spill.path().join(index.to_string()))?;
                    for frame in 0..part.frames {
                        if check_stop()?.is_break() {
                            return Ok((rows_in, rows_out, spilled_frames, true));
                        }
                        let aad = format!("{}/{index}/{frame}", self.aad_prefix);
                        let bytes =
                            read_spill_frame(&mut file, self.spill.key_ring(), aad.as_bytes())?
                                .ok_or_else(|| {
                                    DbError::Corruption("missing snapshot join spill frame".into())
                                })?;
                        if emit_oversized(
                            &bytes,
                            &mut rescan_checked,
                            check_stop,
                            batcher,
                        )?
                        .is_break()
                        {
                            return Ok((rows_in, rows_out, spilled_frames, true));
                        }
                    }
                }
                if !part.buf.is_empty()
                    && emit_oversized(&part.buf, &mut rescan_checked, check_stop, batcher)?
                        .is_break()
                {
                    return Ok((rows_in, rows_out, spilled_frames, true));
                }
            }
        }
        Ok((rows_in, rows_out, spilled_frames, false))
    }

    /// Finish partitioned repeated rows for full-scan view reads (rebuilds, rollup fills, and
    /// `POPULATE`). For each `SpanLwwKey`:
    /// - if every stored row is live with `_version == 0`, `!span_id.is_zero()`, and no delete
    ///   mark exists in `tomb_snap`, emit the `SpanLwwMerger`-joined row (newest first);
    /// - in every other case, emit the winning (last) row as stored without partial merging and
    ///   without applying delete marks.
    #[allow(clippy::too_many_arguments)]
    fn finish_view_v0_joined(
        mut self,
        tomb_snap: Option<(&LwwTombstoneSnapshot, Option<&KeyRing>)>,
        qctx: Option<&QueryExecutionContext>,
        mut part_scratch: Option<&mut QueryScratch<'_>>,
        mut batch_scratch: Option<&mut QueryScratch<'_>>,
        check_stop: &mut impl FnMut() -> Result<ControlFlow<()>>,
        emit: &mut impl FnMut(&mut [Span]) -> Result<()>,
        batch: &mut Vec<Span>,
    ) -> Result<bool> {
        const VIEW_BATCH_SIZE: usize = 1_024;
        for (index, part) in std::mem::take(&mut self.parts).into_iter().enumerate() {
            let part_buf_cap = part.buf.capacity();
            if check_stop()?.is_break() {
                return Ok(true);
            }
            if part.frames == 0 && part.buf.is_empty() {
                drop(part);
                if let Some(sc) = &mut part_scratch {
                    sc.release_partial(part_buf_cap);
                }
                continue;
            }

            struct ViewJoinedEntry {
                first_ord: u64,
                all_live_v0: bool,
                retained_bytes: usize,
                merger: SpanLwwMerger,
            }

            let mut partition_scratch = qctx.map(QueryScratch::new);
            let mut entries: HashMap<SpanLwwKey, ViewJoinedEntry> = HashMap::new();
            let mut first_ord = 0u64;
            let mut records_checked = 0u64;

            let feed_view = |bytes: &[u8],
                             entries: &mut HashMap<SpanLwwKey, ViewJoinedEntry>,
                             first_ord: &mut u64,
                             records_checked: &mut u64,
                             mut part_read_scratch: Option<&mut QueryScratch<'_>>,
                             check_stop: &mut dyn FnMut() -> Result<ControlFlow<()>>|
             -> Result<ControlFlow<()>> {
                Self::visit_frame_records_stoppable(
                    bytes,
                    records_checked,
                    &mut || check_stop(),
                    |source_order, row_ordinal, row_bytes, _| {
                        let sp = Span::decode_bin(row_bytes)?;
                        let sp_bytes = span_memory_bytes(&sp);
                        if let Some(sc) = &mut part_read_scratch {
                            sc.reserve(sp_bytes)?;
                        }
                        let rank = ((source_order as u128) << 64)
                            | (row_ordinal.min(u64::MAX - 1) as u128);
                        let key = sp.lww_key();
                        let ver = span_lww_version(&sp);
                        let del = span_is_deleted(&sp);
                        let live_v0 = !del && ver == 0 && !key.span_id.is_zero();
                        match entries.entry(key) {
                            std::collections::hash_map::Entry::Vacant(e) => {
                                if let Some(sc) = &mut part_read_scratch {
                                    let entry_overhead =
                                        std::mem::size_of::<(SpanLwwKey, ViewJoinedEntry)>()
                                            + e.key().tenant_scope.len()
                                            + e.key()
                                                .raw_span_id
                                                .as_ref()
                                                .map_or(0, String::len)
                                            + 64;
                                    sc.reserve(entry_overhead)?;
                                }
                                let ord = *first_ord;
                                *first_ord = first_ord.saturating_add(1);
                                e.insert(ViewJoinedEntry {
                                    first_ord: ord,
                                    all_live_v0: live_v0,
                                    retained_bytes: sp_bytes,
                                    merger: SpanLwwMerger::new(ver, del, rank, sp),
                                });
                            }
                            std::collections::hash_map::Entry::Occupied(mut e) => {
                                let slot = e.get_mut();
                                if !live_v0 {
                                    slot.all_live_v0 = false;
                                }
                                let new_needs_backfill =
                                    !del && sp.has_incomplete_partial_mask();
                                let old_needs_backfill = slot.merger.needs_older_backfill();
                                let replaced = slot.merger.push(ver, del, rank, sp);
                                if replaced {
                                    if new_needs_backfill {
                                        slot.retained_bytes =
                                            slot.retained_bytes.saturating_add(sp_bytes);
                                    } else {
                                        let released = slot.retained_bytes;
                                        slot.retained_bytes = sp_bytes;
                                        if let Some(sc) = &mut part_read_scratch {
                                            sc.release_partial(released);
                                        }
                                    }
                                } else if old_needs_backfill {
                                    slot.retained_bytes =
                                        slot.retained_bytes.saturating_add(sp_bytes);
                                } else if let Some(sc) = &mut part_read_scratch {
                                    sc.release_partial(sp_bytes);
                                }
                            }
                        }
                        Ok(ControlFlow::Continue(()))
                    },
                )
            };

            if part.frames > 0 {
                let mut file = File::open(self.spill.path().join(index.to_string()))?;
                for frame in 0..part.frames {
                    if check_stop()?.is_break() {
                        return Ok(true);
                    }
                    let aad = format!("{}/{index}/{frame}", self.aad_prefix);
                    let bytes = read_spill_frame(&mut file, self.spill.key_ring(), aad.as_bytes())?
                        .ok_or_else(|| {
                            DbError::Corruption("missing view join spill frame".into())
                        })?;
                    let mut frame_scratch = qctx.map(QueryScratch::new);
                    if let Some(sc) = frame_scratch.as_mut() {
                        sc.reserve(bytes.len())?;
                    }
                    if feed_view(
                        &bytes,
                        &mut entries,
                        &mut first_ord,
                        &mut records_checked,
                        partition_scratch.as_mut(),
                        check_stop,
                    )?
                    .is_break()
                    {
                        return Ok(true);
                    }
                    drop(bytes);
                    drop(frame_scratch);
                }
            }
            if !part.buf.is_empty()
                && feed_view(
                    &part.buf,
                    &mut entries,
                    &mut first_ord,
                    &mut records_checked,
                    partition_scratch.as_mut(),
                    check_stop,
                )?
                .is_break()
            {
                return Ok(true);
            }
            drop(part);
            if let Some(sc) = &mut part_scratch {
                sc.release_partial(part_buf_cap);
            }

            if let Some((tombs, tomb_kr)) = tomb_snap {
                let v0_keys: Vec<SpanLwwKey> = entries
                    .iter()
                    .filter(|(_, e)| e.all_live_v0)
                    .map(|(k, _)| k.clone())
                    .collect();
                if !v0_keys.is_empty() {
                    if check_stop()?.is_break() {
                        return Ok(true);
                    }
                    let resolved = tombs.lookup_many(v0_keys.iter(), tomb_kr)?;
                    for k in resolved.keys() {
                        if let Some(entry) = entries.get_mut(k) {
                            entry.all_live_v0 = false;
                        }
                    }
                }
            }

            let mut ordered: Vec<(u64, ViewJoinedEntry)> = entries
                .into_values()
                .map(|e| (e.first_ord, e))
                .collect();
            ordered.sort_unstable_by_key(|(ord, _)| *ord);

            for (idx, (_, entry)) in ordered.into_iter().enumerate() {
                if idx > 0 && (idx & 1023) == 0 && check_stop()?.is_break() {
                    return Ok(true);
                }
                let retained = entry.retained_bytes;
                let sp = if entry.all_live_v0 {
                    entry.merger.finalize().3
                } else {
                    entry.merger.into_best().3
                };
                if let Some(sc) = partition_scratch.as_mut() {
                    sc.release_partial(retained);
                }
                if let Some(sc) = &mut batch_scratch {
                    sc.reserve(span_memory_bytes(&sp))?;
                }
                batch.push(sp);
                if view_batch_ready(
                    batch.len(),
                    VIEW_BATCH_SIZE,
                    qctx,
                    batch_scratch.as_deref(),
                ) {
                    if check_stop()?.is_break() {
                        return Ok(true);
                    }
                    emit(batch.as_mut_slice())?;
                    batch.clear();
                    if let Some(sc) = &mut batch_scratch {
                        sc.release_partial(usize::MAX);
                    }
                }
            }
        }
        Ok(false)
    }
}

struct JoinedSpanBatcher<'a, F> {
    batch_size: usize,
    buf: Vec<Span>,
    emitted_spans: usize,
    emit: &'a mut F,
}

impl<'a, F> JoinedSpanBatcher<'a, F>
where
    F: FnMut(JoinedSpanEvent) -> Result<()>,
{
    fn new(batch_size: usize, emit: &'a mut F) -> Self {
        Self {
            batch_size: batch_size.max(1),
            buf: Vec::with_capacity(batch_size.min(JOINED_EXPORT_BATCH_SIZE)),
            emitted_spans: 0,
            emit,
        }
    }

    fn push(
        &mut self,
        sp: Span,
        check_stop: &mut impl FnMut() -> Result<ControlFlow<()>>,
    ) -> Result<ControlFlow<()>> {
        self.buf.push(sp);
        if self.buf.len() >= self.batch_size {
            return self.flush(check_stop);
        }
        Ok(ControlFlow::Continue(()))
    }

    fn flush(
        &mut self,
        check_stop: &mut impl FnMut() -> Result<ControlFlow<()>>,
    ) -> Result<ControlFlow<()>> {
        if self.buf.is_empty() {
            return Ok(ControlFlow::Continue(()));
        }
        if check_stop()?.is_break() {
            self.buf.clear();
            return Ok(ControlFlow::Break(()));
        }
        let batch = std::mem::replace(
            &mut self.buf,
            Vec::with_capacity(self.batch_size.min(JOINED_EXPORT_BATCH_SIZE)),
        );
        self.emitted_spans = self.emitted_spans.saturating_add(batch.len());
        (self.emit)(JoinedSpanEvent::Batch(batch))?;
        Ok(ControlFlow::Continue(()))
    }

    fn emit_single(
        &mut self,
        sp: Span,
        check_stop: &mut impl FnMut() -> Result<ControlFlow<()>>,
    ) -> Result<ControlFlow<()>> {
        if self.flush(check_stop)?.is_break() {
            return Ok(ControlFlow::Break(()));
        }
        if check_stop()?.is_break() {
            return Ok(ControlFlow::Break(()));
        }
        self.emitted_spans = self.emitted_spans.saturating_add(1);
        (self.emit)(JoinedSpanEvent::Batch(vec![sp]))?;
        Ok(ControlFlow::Continue(()))
    }

    fn end_piece(&mut self) -> Result<()> {
        debug_assert!(self.buf.is_empty());
        (self.emit)(JoinedSpanEvent::EndPiece)
    }
}

fn json_value_est_bytes(root: &JsonValue) -> usize {
    let mut total = 0usize;
    let mut stack: Vec<&JsonValue> = vec![root];
    while let Some(v) = stack.pop() {
        match v {
            JsonValue::Null => total = total.saturating_add(4),
            JsonValue::Bool(_) => total = total.saturating_add(5),
            JsonValue::Int(_) | JsonValue::Float(_) => total = total.saturating_add(24),
            #[cfg(feature = "full")]
            JsonValue::UInt(_) => total = total.saturating_add(24),
            JsonValue::String(s) => total = total.saturating_add(s.len()).saturating_add(2),
            JsonValue::Array(arr) => {
                total = total.saturating_add(2).saturating_add(arr.len());
                for item in arr {
                    stack.push(item);
                }
            }
            JsonValue::Object(map) => {
                total = total.saturating_add(2);
                for (k, val) in map {
                    total = total.saturating_add(k.len()).saturating_add(4);
                    stack.push(val);
                }
            }
        }
    }
    total
}

fn estimated_loaded_span_bytes(sp: &Span) -> usize {
    let mut est = 512usize
        .saturating_add(sp.session_id.len())
        .saturating_add(sp.conversation_id.len())
        .saturating_add(sp.user_id.len())
        .saturating_add(sp.agent_name.len())
        .saturating_add(sp.agent_version.len())
        .saturating_add(sp.generation_id.len())
        .saturating_add(sp.rollout_group_id.len())
        .saturating_add(sp.embodiment_id.len())
        .saturating_add(sp.name.len())
        .saturating_add(sp.operation_name.len())
        .saturating_add(sp.provider.len())
        .saturating_add(sp.model.len())
        .saturating_add(sp.status_message.len())
        .saturating_add(sp.finish_reason.len())
        .saturating_add(sp.tool_name.len())
        .saturating_add(sp.mcp_method.len())
        .saturating_add(sp.mcp_resource_uri.len())
        .saturating_add(sp.output_text.len())
        .saturating_add(sp.tool_args.len())
        .saturating_add(sp.tool_result.len())
        .saturating_add(sp.experiment_id.len())
        .saturating_add(sp.dataset_item_id.len());
    for m in &sp.input_messages {
        est = est
            .saturating_add(m.role.len())
            .saturating_add(m.content.len())
            .saturating_add(32)
            .saturating_add(m.estimated_parts_bytes());
    }
    if let Some(ref emb) = sp.embedding {
        est = est.saturating_add(emb.len().saturating_mul(16));
    }
    for t in &sp.tags {
        est = est.saturating_add(t.len()).saturating_add(4);
    }
    for (k, v) in &sp.attributes {
        est = est
            .saturating_add(k.len())
            .saturating_add(16)
            .saturating_add(json_value_est_bytes(v));
    }
    for ev in &sp.events {
        est = est.saturating_add(ev.name.len()).saturating_add(32);
        for (k, v) in &ev.attributes {
            est = est
                .saturating_add(k.len())
                .saturating_add(4)
                .saturating_add(json_value_est_bytes(v));
        }
    }
    est
}

/// Shared pass-1 scan over all three row sources (projected ID columns, full encoded rows
/// fallback, and memtable rows). Skips deleted rows, all-zero IDs, and rows whose `trace_id`
/// does not pass `trace_filter`. Calls `check_stop` at the start of every segment/memtable and
/// every 1,024 scanned rows. Returning `ControlFlow::Break(())` from either `check_stop` or
/// `on_id` stops cleanly without error.
pub(super) fn scan_tracked_ids(
    segments: &[Arc<ColumnarSegment>],
    memtable: &[Arc<Span>],
    mut check_stop: impl FnMut() -> Result<ControlFlow<()>>,
    mut trace_filter: impl FnMut(TraceId) -> bool,
    mut on_id: impl FnMut(&[u8; 24]) -> Result<ControlFlow<()>>,
) -> Result<ControlFlow<()>> {
    let mut id_cm = ColMask::default();
    id_cm.add(ColMask::TRACE_ID);
    id_cm.add(ColMask::SPAN_ID);
    let mut scanned = 0u64;
    for seg in segments {
        if check_stop()?.is_break() {
            return Ok(ControlFlow::Break(()));
        }
        let n = seg.zonemap.row_count as usize;
        if n == 0 || seg.live_row_count() == 0 {
            continue;
        }
        let mut projected_ok = false;
        let proj = seg.read_projected_columns(id_cm)?;
        if let (Some(tids), Some(sids)) = (proj.trace_ids, proj.span_ids) {
            let len = n.min(tids.len()).min(sids.len());
            for i in 0..len {
                if scanned > 0 && (scanned & 1023) == 0 && check_stop()?.is_break() {
                    return Ok(ControlFlow::Break(()));
                }
                scanned = scanned.wrapping_add(1);
                if !seg.is_row_deleted(i)
                    && (!tids[i].is_zero() || !sids[i].is_zero())
                    && trace_filter(tids[i])
                    && on_id(&pack_ivf_id(tids[i], sids[i]))?.is_break()
                {
                    return Ok(ControlFlow::Break(()));
                }
            }
            projected_ok = true;
        }
        if !projected_ok
            && seg
                .visit_live_span_bytes_until(|_, row| {
                    if scanned > 0 && (scanned & 1023) == 0 && check_stop()?.is_break() {
                        return Ok(ControlFlow::Break(()));
                    }
                    scanned = scanned.wrapping_add(1);
                    let id = span_row_id(row)?;
                    if *id != [0u8; 24] {
                        let tid = TraceId(
                            id[..16]
                                .try_into()
                                .expect("24-byte span row id always holds 16-byte trace_id"),
                        );
                        if trace_filter(tid) && on_id(id)?.is_break() {
                            return Ok(ControlFlow::Break(()));
                        }
                    }
                    Ok(ControlFlow::Continue(()))
                })?
                .is_break()
        {
            return Ok(ControlFlow::Break(()));
        }
    }
    if !memtable.is_empty() {
        if check_stop()?.is_break() {
            return Ok(ControlFlow::Break(()));
        }
        for sp in memtable {
            if scanned > 0 && (scanned & 1023) == 0 && check_stop()?.is_break() {
                return Ok(ControlFlow::Break(()));
            }
            scanned = scanned.wrapping_add(1);
            if (!sp.trace_id.is_zero() || !sp.span_id.is_zero())
                && trace_filter(sp.trace_id)
                && on_id(&pack_ivf_id(sp.trace_id, sp.span_id))?.is_break()
            {
                return Ok(ControlFlow::Break(()));
            }
        }
    }
    Ok(ControlFlow::Continue(()))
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
/// Returns `Ok(None)` right after Pass 1 when no tracked ID actually repeats and the store has no
/// active LWW delete marks, signalling the caller to run the single-pass per-row delete loop
/// instead of reading segment files twice (only matching repeated spans are decoded again in the
/// purge loop).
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
    let _ = scan_tracked_ids(
        &ordered_segs,
        &mem_snap,
        || {
            check_cancel(qctx)?;
            Ok(ControlFlow::Continue(()))
        },
        |_| true,
        |id| {
            bit_tables.mark(id);
            Ok(ControlFlow::Continue(()))
        },
    )?;
    let repeat_filter = bit_tables.finish_marking();

    // When no tracked ID actually repeats and the store has no active LWW delete marks, every live
    // non-deleted tracked row is its own unique visible span: stop after Pass 1 and let the caller
    // run the single-pass per-row loop (skipping inline delete marks) instead of reading segment
    // files twice (when Pass 2 runs, files are read twice and only matching repeated spans are
    // decoded again). For `dup_hits` in `1..=262_144`, verify exact IDs so hash collisions do not
    // defeat the early exit.
    const EXACT_REPEAT_VERIFY_MAX_HITS: u64 = 262_144;
    if !db.has_active_lww_tombstones() {
        let has_real_repeat = if repeat_filter.dup_hits == 0 {
            false
        } else if repeat_filter.dup_hits <= EXACT_REPEAT_VERIFY_MAX_HITS {
            let mut seen_candidates: HashSet<[u8; 24]> =
                HashSet::with_capacity((repeat_filter.dup_hits as usize).min(65_536));
            let flow = scan_tracked_ids(
                &ordered_segs,
                &mem_snap,
                || {
                    check_cancel(qctx)?;
                    Ok(ControlFlow::Continue(()))
                },
                |_| true,
                |id| {
                    if repeat_filter.may_repeat(id) && !seen_candidates.insert(*id) {
                        return Ok(ControlFlow::Break(()));
                    }
                    Ok(ControlFlow::Continue(()))
                },
            )?;
            flow.is_break()
        } else {
            true
        };
        if !has_real_repeat {
            return Ok(None);
        }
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

/// Visit pinned segment files and memtable rows for snapshot export, joining repeated span IDs
/// via [`MultiRowPartitions::finish_joined`] while emitting single-occurrence and all-zero IDs
/// unchanged. Rows whose `trace_id` is outside `owned_traces` are skipped before `mark()` and
/// `add()` while still counted in `rows_read` so callers can verify `rows_read == expected_pin_rows`.
#[allow(clippy::too_many_arguments)]
pub(super) fn visit_joined_rows(
    storage_root: &Path,
    kr: Option<&KeyRing>,
    segments: &[Arc<ColumnarSegment>],
    memtable: &[Arc<Span>],
    owned_traces: Option<&HashSet<TraceId>>,
    tomb_snap: Option<(&LwwTombstoneSnapshot, Option<&KeyRing>)>,
    merkle_handle: &MerkleReadHandle,
    opts: JoinedExportOptions,
    mut check_stop: impl FnMut() -> Result<ControlFlow<()>>,
    mut emit: impl FnMut(JoinedSpanEvent) -> Result<()>,
) -> Result<JoinedVisitStats> {
    let total_rows = segments.iter().fold(memtable.len() as u64, |acc, seg| {
        acc.saturating_add(seg.live_row_count())
    });
    if total_rows == 0 {
        if check_stop()?.is_break() {
            return Ok(JoinedVisitStats {
                stopped: true,
                ..Default::default()
            });
        }
        return Ok(JoinedVisitStats::default());
    }

    // Pass 1: mark every owned, non-zero 24-byte `(trace_id, span_id)` in `seen` and `again`.
    let mut bit_tables = DupBitTables::new(total_rows);
    if scan_tracked_ids(
        segments,
        memtable,
        &mut check_stop,
        |tid| owned_traces.is_none_or(|ot| ot.contains(&tid)),
        |id| {
            bit_tables.mark(id);
            Ok(ControlFlow::Continue(()))
        },
    )?
    .is_break()
    {
        return Ok(JoinedVisitStats {
            stopped: true,
            ..Default::default()
        });
    }
    let repeat_filter = bit_tables.finish_marking();

    // Pass 2: emit unique and all-zero rows unchanged in bounded batches of 256, and route
    // repeated owned rows into hash-partitioned spill buffers.
    let mut partitions = MultiRowPartitions::new_with_aad(
        storage_root,
        kr,
        repeat_filter.dup_hits,
        opts.spill,
        "snapshot-join",
    );
    let mut batcher = JoinedSpanBatcher::new(JOINED_EXPORT_BATCH_SIZE, &mut emit);
    let mut rows_read = 0usize;
    let mut row_ordinal = 0u64;

    for (seg_idx, seg) in segments.iter().enumerate() {
        if check_stop()?.is_break() {
            return Ok(JoinedVisitStats {
                rows_read,
                partition_rows_in: partitions.rows_added,
                emitted_spans: batcher.emitted_spans,
                stopped: true,
                ..Default::default()
            });
        }
        if seg.zonemap.row_count == 0 || seg.live_row_count() == 0 {
            continue;
        }
        let seg_order = seg_idx as u64;
        if seg
            .visit_live_span_bytes_until(|_, row| {
                if rows_read > 0 && (rows_read & 1023) == 0 && check_stop()?.is_break() {
                    return Ok(ControlFlow::Break(()));
                }
                rows_read = rows_read.saturating_add(1);
                let id = span_row_id(row)?;
                let tid = TraceId(
                    id[..16]
                        .try_into()
                        .expect("24-byte span row id always holds 16-byte trace_id"),
                );
                if owned_traces.is_some_and(|ot| !ot.contains(&tid)) {
                    return Ok(ControlFlow::Continue(()));
                }
                if *id != [0u8; 24] && repeat_filter.may_repeat(id) {
                    row_ordinal = row_ordinal.saturating_add(1);
                    partitions.add(id, seg_order, row_ordinal, row)?;
                    return Ok(ControlFlow::Continue(()));
                }
                let mut sp = Span::decode_bin(row)?;
                hydrate_span_with_handle(&mut sp, merkle_handle)?;
                batcher.push(sp, &mut check_stop)
            })?
            .is_break()
        {
            return Ok(JoinedVisitStats {
                rows_read,
                partition_rows_in: partitions.rows_added,
                emitted_spans: batcher.emitted_spans,
                stopped: true,
                ..Default::default()
            });
        }
    }

    if !memtable.is_empty() {
        if check_stop()?.is_break() {
            return Ok(JoinedVisitStats {
                rows_read,
                partition_rows_in: partitions.rows_added,
                emitted_spans: batcher.emitted_spans,
                stopped: true,
                ..Default::default()
            });
        }
        for sp in memtable {
            if rows_read > 0 && (rows_read & 1023) == 0 && check_stop()?.is_break() {
                return Ok(JoinedVisitStats {
                    rows_read,
                    partition_rows_in: partitions.rows_added,
                    emitted_spans: batcher.emitted_spans,
                    stopped: true,
                    ..Default::default()
                });
            }
            rows_read = rows_read.saturating_add(1);
            if owned_traces.is_some_and(|ot| !ot.contains(&sp.trace_id)) {
                continue;
            }
            if sp.trace_id.is_zero() && sp.span_id.is_zero() {
                let mut owned = (**sp).clone();
                hydrate_span_with_handle(&mut owned, merkle_handle)?;
                if batcher.push(owned, &mut check_stop)?.is_break() {
                    return Ok(JoinedVisitStats {
                        rows_read,
                        partition_rows_in: partitions.rows_added,
                        emitted_spans: batcher.emitted_spans,
                        stopped: true,
                        ..Default::default()
                    });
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
            let mut owned = (**sp).clone();
            hydrate_span_with_handle(&mut owned, merkle_handle)?;
            if batcher.push(owned, &mut check_stop)?.is_break() {
                return Ok(JoinedVisitStats {
                    rows_read,
                    partition_rows_in: partitions.rows_added,
                    emitted_spans: batcher.emitted_spans,
                    stopped: true,
                    ..Default::default()
                });
            }
        }
    }

    // Free `again` bit table before merging partitions.
    drop(repeat_filter);

    let (partition_rows_in, partition_rows_out, _spilled_frames, stopped) = partitions
        .finish_joined(
            tomb_snap,
            merkle_handle,
            opts.max_joined_span_bytes,
            opts.apply_level,
            &mut check_stop,
            &mut batcher,
        )?;
    if stopped {
        return Ok(JoinedVisitStats {
            rows_read,
            partition_rows_in,
            partition_rows_out,
            emitted_spans: batcher.emitted_spans,
            stopped: true,
            #[cfg(test)]
            spilled_frames: _spilled_frames,
        });
    }
    if batcher.flush(&mut check_stop)?.is_break() {
        return Ok(JoinedVisitStats {
            rows_read,
            partition_rows_in,
            partition_rows_out,
            emitted_spans: batcher.emitted_spans,
            stopped: true,
            #[cfg(test)]
            spilled_frames: _spilled_frames,
        });
    }
    Ok(JoinedVisitStats {
        rows_read,
        partition_rows_in,
        partition_rows_out,
        emitted_spans: batcher.emitted_spans,
        stopped: false,
        #[cfg(test)]
        spilled_frames: _spilled_frames,
    })
}

/// True when the batch is full or its charged bytes reach an eighth of the statement's limit.
fn view_batch_ready(
    batch_len: usize,
    max_rows: usize,
    qctx: Option<&QueryExecutionContext>,
    batch_scratch: Option<&QueryScratch<'_>>,
) -> bool {
    if batch_len >= max_rows {
        return true;
    }
    if batch_len == 0 {
        return false;
    }
    if let (Some(ctx), Some(sc)) = (qctx, batch_scratch)
        && ctx.max_memory_bytes > 0
        && sc.charged_bytes() >= (ctx.max_memory_bytes / 8).max(1)
    {
        return true;
    }
    false
}

/// Visit pinned segments (in `in_write_order_or_id()` order) and memtable rows for full-scan
/// view reads (`try_finish_span_view_rebuild`, `fill_rollup_views`, `mv_populate::backfill`),
/// reusing [`DupBitTables`], [`scan_tracked_ids`], [`MultiRowPartitions`], and [`SpanLwwMerger`].
///
/// Unique rows are emitted unchanged without full payload hydration; repeated spans are joined
/// with [`SpanLwwMerger`] ONLY when all their stored rows are live with `_version == 0`,
/// `!span_id.is_zero()`, and no delete mark exists in `tomb_snap`, otherwise handing over the
/// winning (last) row unchanged.
#[allow(clippy::too_many_arguments)]
pub(crate) fn visit_view_span_rows(
    storage_root: &Path,
    kr: Option<&KeyRing>,
    segments: &[Arc<ColumnarSegment>],
    memtable: &[Arc<Span>],
    tomb_snap: Option<(&LwwTombstoneSnapshot, Option<&KeyRing>)>,
    skip_deleted_zero_ids: bool,
    qctx: Option<&QueryExecutionContext>,
    mut check_stop: impl FnMut() -> Result<ControlFlow<()>>,
    mut emit: impl FnMut(&mut [Span]) -> Result<()>,
) -> Result<()> {
    const VIEW_BATCH_SIZE: usize = 1_024;

    let total_rows = segments.iter().fold(memtable.len() as u64, |acc, seg| {
        acc.saturating_add(seg.live_row_count())
    });
    if total_rows == 0 {
        let _ = check_stop()?;
        return Ok(());
    }

    let bit_table_bytes = (DupBitTables::bit_table_bits(total_rows) / 8) as usize;
    let mut bit_scratch = qctx.map(QueryScratch::new);
    if let Some(sc) = bit_scratch.as_mut() {
        sc.reserve(bit_table_bytes.saturating_mul(2))?;
    }
    let mut bit_tables = DupBitTables::new(total_rows);
    if scan_tracked_ids(
        segments,
        memtable,
        &mut check_stop,
        |_| true,
        |id| {
            bit_tables.mark(id);
            Ok(ControlFlow::Continue(()))
        },
    )?
    .is_break()
    {
        return Ok(());
    }
    let repeat_filter = bit_tables.finish_marking();
    if let Some(sc) = bit_scratch.as_mut() {
        // `seen` was dropped by `finish_marking`; keep only `again` charged.
        sc.release_partial(bit_table_bytes);
    }

    let mut spill_opts = SpillOptions::default();
    let planned_parts = MultiRowPartitions::planned_part_count(repeat_filter.dup_hits, spill_opts);
    if let Some(qc) = qctx
        && qc.max_memory_bytes > 0
        && planned_parts > 0
    {
        let cap = (qc.max_memory_bytes / 4).max(MIN_FRAME_BYTES);
        if cap < TOTAL_WRITE_BUFFER_BYTES {
            let fb = if planned_parts == 1 {
                cap
            } else {
                (cap / planned_parts).clamp(MIN_FRAME_BYTES, MAX_FRAME_BYTES)
            };
            spill_opts.force_frame_bytes = Some(fb);
        }
    }
    let mut part_scratch = qctx.map(QueryScratch::new);
    if let Some(sc) = part_scratch.as_mut() {
        sc.reserve(planned_parts.saturating_mul(std::mem::size_of::<SpillPartition>()))?;
    }
    let mut partitions = MultiRowPartitions::new_with_aad(
        storage_root,
        kr,
        repeat_filter.dup_hits,
        spill_opts,
        "view-v0-join",
    );
    let mut batch: Vec<Span> = Vec::with_capacity(VIEW_BATCH_SIZE);
    let mut batch_scratch = qctx.map(QueryScratch::new);
    let mut rows_read = 0usize;
    let mut row_ordinal = 0u64;

    for (seg_idx, seg) in segments.iter().enumerate() {
        if check_stop()?.is_break() {
            return Ok(());
        }
        if seg.zonemap.row_count == 0 || seg.live_row_count() == 0 {
            continue;
        }
        let seg_order = seg_idx as u64;
        if seg
            .visit_live_span_bytes_until(|_, row| {
                if rows_read > 0 && (rows_read & 1023) == 0 && check_stop()?.is_break() {
                    return Ok(ControlFlow::Break(()));
                }
                rows_read = rows_read.saturating_add(1);
                let id = span_row_id(row)?;
                if *id != [0u8; 24] && repeat_filter.may_repeat(id) {
                    row_ordinal = row_ordinal.saturating_add(1);
                    partitions.add_with_scratch(
                        id,
                        seg_order,
                        row_ordinal,
                        row,
                        part_scratch.as_mut(),
                    )?;
                    return Ok(ControlFlow::Continue(()));
                }
                let sp = Span::decode_bin(row)?;
                if *id == [0u8; 24] && skip_deleted_zero_ids && sp.is_lww_deleted() {
                    return Ok(ControlFlow::Continue(()));
                }
                if let Some(sc) = batch_scratch.as_mut() {
                    sc.reserve(span_memory_bytes(&sp))?;
                }
                batch.push(sp);
                if view_batch_ready(
                    batch.len(),
                    VIEW_BATCH_SIZE,
                    qctx,
                    batch_scratch.as_ref(),
                ) {
                    if check_stop()?.is_break() {
                        return Ok(ControlFlow::Break(()));
                    }
                    emit(batch.as_mut_slice())?;
                    batch.clear();
                    if let Some(sc) = batch_scratch.as_mut() {
                        sc.release_partial(usize::MAX);
                    }
                }
                Ok(ControlFlow::Continue(()))
            })?
            .is_break()
        {
            return Ok(());
        }
    }

    if !memtable.is_empty() {
        if check_stop()?.is_break() {
            return Ok(());
        }
        for sp in memtable {
            if rows_read > 0 && (rows_read & 1023) == 0 && check_stop()?.is_break() {
                return Ok(());
            }
            rows_read = rows_read.saturating_add(1);
            if sp.trace_id.is_zero() && sp.span_id.is_zero() {
                if skip_deleted_zero_ids && sp.is_lww_deleted() {
                    continue;
                }
                let owned = (**sp).clone();
                if let Some(sc) = batch_scratch.as_mut() {
                    sc.reserve(span_memory_bytes(&owned))?;
                }
                batch.push(owned);
                if view_batch_ready(
                    batch.len(),
                    VIEW_BATCH_SIZE,
                    qctx,
                    batch_scratch.as_ref(),
                ) {
                    if check_stop()?.is_break() {
                        return Ok(());
                    }
                    emit(batch.as_mut_slice())?;
                    batch.clear();
                    if let Some(sc) = batch_scratch.as_mut() {
                        sc.release_partial(usize::MAX);
                    }
                }
                continue;
            }
            let id = pack_ivf_id(sp.trace_id, sp.span_id);
            if repeat_filter.may_repeat(&id) {
                row_ordinal = row_ordinal.saturating_add(1);
                let encoded = sp.encode_bin();
                partitions.add_with_scratch(
                    &id,
                    u64::MAX,
                    row_ordinal,
                    &encoded,
                    part_scratch.as_mut(),
                )?;
                continue;
            }
            let owned = (**sp).clone();
            if let Some(sc) = batch_scratch.as_mut() {
                sc.reserve(span_memory_bytes(&owned))?;
            }
            batch.push(owned);
            if view_batch_ready(
                batch.len(),
                VIEW_BATCH_SIZE,
                qctx,
                batch_scratch.as_ref(),
            ) {
                if check_stop()?.is_break() {
                    return Ok(());
                }
                emit(batch.as_mut_slice())?;
                batch.clear();
                if let Some(sc) = batch_scratch.as_mut() {
                    sc.release_partial(usize::MAX);
                }
            }
        }
    }

    drop(repeat_filter);
    drop(bit_scratch);

    if partitions.finish_view_v0_joined(
        tomb_snap,
        qctx,
        part_scratch.as_mut(),
        batch_scratch.as_mut(),
        &mut check_stop,
        &mut emit,
        &mut batch,
    )? {
        return Ok(());
    }
    drop(part_scratch);
    if !batch.is_empty() && !check_stop()?.is_break() {
        emit(batch.as_mut_slice())?;
        batch.clear();
        if let Some(sc) = batch_scratch.as_mut() {
            sc.release_partial(usize::MAX);
        }
    }
    Ok(())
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

        // 4. A lone `_version` span (in memtable or flushed, without repeats or recorded delete marks)
        // now exits early after Pass 1; the old loop handles it and skips any lone inline delete mark.
        let dir2 = temp_dir("pass1_lww_attrs");
        let db2 = TrajectDb::open(test_cfg(&dir2, None))?;
        db2.ingest_spans(vec![parse_span(
            r#"{"trace_id":"93939393939393939393939393939393","span_id":"9393939393939393","name":"v1","status":"OK","start_ns":1700000001000000000,"_version":1}"#,
        )])?;
        {
            let inner = db2.inner.read().unwrap();
            assert!(inner.memtable_has_lww_attrs());
            let sel = select_visible(&db2.storage_root, &inner, None, |_, _| Ok(false))?;
            assert!(sel.is_none(), "lone _version row in memtable must exit early after Pass 1");
        }
        db2.flush()?;
        {
            let inner = db2.inner.read().unwrap();
            assert!(!inner.memtable_has_lww_attrs());
            assert!(super::super::store_may_hold_lww_rows(&inner.columnar));
            let sel = select_visible(&db2.storage_root, &inner, None, |_, _| Ok(false))?;
            assert!(sel.is_none(), "lone _version row in segment must exit early after Pass 1");
        }
        // Delete still matches and removes the lone `_version` span accurately via the old loop.
        {
            let _scope = crate::cluster::apply_level::ApplyLevelScope::enter(
                crate::cluster::apply_level::LEVEL_DELETE_BY_VISIBLE_SPAN,
            );
            let del = db2.query("DELETE FROM spans WHERE status = 'OK'")?;
            assert_eq!(del.rows[0][1].as_i64(), Some(1));
        }
        assert!(db2.query("SELECT name FROM spans")?.rows.is_empty());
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
    fn select_visible_exact_early_exit_200k_unique_and_real_repeats() -> Result<()> {
        // 1. Level 3, 200,000 unique IDs across flushed segments + memtable:
        //    DupBitTables sees hash collisions (`dup_hits > 0`), yet exact verification finds
        //    zero real repeats so `DELETE FROM spans WHERE status = 'ERROR'` takes the old loop
        //    (fallbacks == 1, pass 2 runs == 0).
        let dir = temp_dir("exact_early_exit_200k");
        let mut cfg = test_cfg(&dir, None);
        cfg.span_memtable_flush_rows = 10_000_000;
        cfg.span_memtable_flush_bytes = usize::MAX;
        let db = TrajectDb::open(cfg)?;

        const TOTAL: u64 = 200_000;
        const BATCH: u64 = 20_000;
        let mut expected_errors = 0usize;
        let mut batch = Vec::with_capacity(BATCH as usize);
        for i in 0..TOTAL {
            let mut tid_bytes = [0u8; 16];
            tid_bytes[..8].copy_from_slice(&(i + 1).to_le_bytes());
            tid_bytes[8..].copy_from_slice(&0xA5A5_5A5A_1234_5678u64.to_le_bytes());
            let mut sid_bytes = [0u8; 8];
            sid_bytes.copy_from_slice(&(i + 1).to_le_bytes());
            let is_err = (i % 10_000) == 0;
            if is_err {
                expected_errors += 1;
            }
            let mut sp = Span {
                trace_id: TraceId(tid_bytes),
                span_id: SpanId(sid_bytes),
                name: format!("u{i}"),
                start_ns: 1_760_000_000_000_000_000 + i,
                ..Span::default()
            };
            sp.status = if is_err {
                crate::model::span::SpanStatus::Error
            } else {
                crate::model::span::SpanStatus::Ok
            };
            batch.push(sp);
            if batch.len() == BATCH as usize {
                db.ingest_spans(std::mem::take(&mut batch))?;
                // Flush the first 180,000 rows in segments and keep the last 20,000 in memtable.
                if i + 1 < TOTAL {
                    db.flush()?;
                }
            }
        }
        assert!(batch.is_empty());

        // Confirm `DupBitTables` actually hits hash collisions on these 200k unique IDs.
        {
            let inner = db.inner.read().unwrap();
            let mem_snap = inner.snapshot_all_memtable();
            let ordered_segs = inner.columnar.in_write_order_or_id();
            let total_rows = ordered_segs
                .iter()
                .fold(mem_snap.len() as u64, |acc, s| acc.saturating_add(s.live_row_count()));
            assert_eq!(total_rows, TOTAL);
            let mut bt = DupBitTables::new(total_rows);
            let _ = scan_tracked_ids(
                &ordered_segs,
                &mem_snap,
                || Ok(ControlFlow::Continue(())),
                |_| true,
                |id| {
                    bt.mark(id);
                    Ok(ControlFlow::Continue(()))
                },
            )?;
            let rf = bt.finish_marking();
            assert!(
                rf.dup_hits > 0 && rf.dup_hits <= 262_144,
                "expected hash collisions in 1..=262_144 on 200k unique IDs, got dup_hits={}",
                rf.dup_hits
            );
        }

        {
            let _scope = crate::cluster::apply_level::ApplyLevelScope::enter(
                crate::cluster::apply_level::LEVEL_DELETE_BY_VISIBLE_SPAN,
            );
            let del = db.query("DELETE FROM spans WHERE status = 'ERROR'")?;
            assert_eq!(del.rows[0][1].as_i64(), Some(expected_errors as i64));
        }
        assert_eq!(
            db.visible_delete_old_loop_fallbacks(),
            1,
            "200,000 unique IDs must take old-loop fallback even when DupBitTables has hash collisions"
        );
        assert_eq!(
            db.visible_delete_pass2_runs(),
            0,
            "200,000 unique IDs must not run Pass 2"
        );
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);

        // 2. One real repeat in (a) two files, (b) file + memory, or (c) memory -> Pass 2 runs.
        for placement in ["two_files", "file_plus_mem", "mem_only"] {
            let d = temp_dir(&format!("real_repeat_{placement}"));
            let db_r = TrajectDb::open(test_cfg(&d, None))?;
            let p1 = parse_span(
                r#"{"trace_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","span_id":"bbbbbbbbbbbbbbbb","name":"chat","status":"UNSET","start_ns":1760000000000000000}"#,
            );
            let p2 = parse_span(
                r#"{"trace_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","span_id":"bbbbbbbbbbbbbbbb","output":"4","status":"OK","start_ns":1760000000000000000}"#,
            );
            let uniq = parse_span(
                r#"{"trace_id":"cccccccccccccccccccccccccccccccc","span_id":"dddddddddddddddd","name":"other","status":"ERROR","start_ns":1760000000000000001}"#,
            );
            match placement {
                "two_files" => {
                    db_r.ingest_spans(vec![p1, uniq])?;
                    db_r.flush()?;
                    db_r.ingest_spans(vec![p2])?;
                    db_r.flush()?;
                }
                "file_plus_mem" => {
                    db_r.ingest_spans(vec![p1, uniq])?;
                    db_r.flush()?;
                    db_r.ingest_spans(vec![p2])?;
                }
                "mem_only" => {
                    db_r.ingest_spans(vec![p1, uniq, p2])?;
                }
                _ => unreachable!(),
            }
            {
                let _scope = crate::cluster::apply_level::ApplyLevelScope::enter(
                    crate::cluster::apply_level::LEVEL_DELETE_BY_VISIBLE_SPAN,
                );
                let del = db_r.query("DELETE FROM spans WHERE name = 'chat'")?;
                assert_eq!(del.rows[0][1].as_i64(), Some(1), "{placement}");
            }
            assert_eq!(
                db_r.visible_delete_pass2_runs(),
                1,
                "{placement}: real repeat must run Pass 2"
            );
            assert_eq!(
                db_r.visible_delete_old_loop_fallbacks(),
                0,
                "{placement}: real repeat must not fall back to old loop"
            );
            let rows = db_r.query("SELECT name FROM spans")?.rows;
            assert_eq!(rows.len(), 1, "{placement}");
            assert_eq!(rows[0][0].as_str(), Some("other"), "{placement}");
            drop(db_r);
            let _ = std::fs::remove_dir_all(&d);
        }

        // 3. Lone inline delete mark (non-zero ID, `is_deleted: true`) exits early AND is skipped
        //    by the old loop when `by_visible` is set without a selection (both memtable & segment).
        for flush_first in [false, true] {
            let d = temp_dir(&format!("lone_inline_del_{flush_first}"));
            let db_d = TrajectDb::open(test_cfg(&d, None))?;
            // Simulate a legacy inline delete-mark row stored without an active durable tombstone.
            {
                let inner = db_d.inner.write().unwrap();
                inner.durable_lww_tombstones.store(false, Ordering::Release);
            }
            db_d.ingest_spans(vec![parse_span(
                r#"{"trace_id":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","span_id":"ffffffffffffffff","name":"ghost","status":"OK","start_ns":1760000000000000000,"_version":2,"is_deleted":true}"#,
            )])?;
            if flush_first {
                db_d.flush()?;
            }
            assert!(
                !db_d.inner.read().unwrap().has_active_lww_tombstones(),
                "flush={flush_first}: expected no active durable tombstones"
            );
            {
                let _scope = crate::cluster::apply_level::ApplyLevelScope::enter(
                    crate::cluster::apply_level::LEVEL_DELETE_BY_VISIBLE_SPAN,
                );
                let del = db_d.query("DELETE FROM spans WHERE status = 'OK'")?;
                assert_eq!(
                    del.rows[0][1].as_i64(),
                    Some(0),
                    "flush={flush_first}: old loop under by_visible must skip lone inline delete mark"
                );
            }
            assert_eq!(db_d.visible_delete_old_loop_fallbacks(), 1);
            assert_eq!(db_d.visible_delete_pass2_runs(), 0);
            drop(db_d);
            let _ = std::fs::remove_dir_all(&d);
        }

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

    #[test]
    fn visit_joined_rows_tenants_zeros_spill_parity_and_foreign_skip() -> Result<()> {
        for use_encryption in [false, true] {
            let dir = temp_dir(if use_encryption {
                "join_enc"
            } else {
                "join_plain"
            });
            let kr = use_encryption.then(|| KeyRing::new(1, [0x53; 32]));
            let db = TrajectDb::open(test_cfg(&dir, kr))?;

            let t_shared = "11111111111111111111111111111111";
            let s_shared = "1111111111111111";
            let t_unique = "22222222222222222222222222222222";
            let s_unique = "2222222222222222";
            let t_foreign = "33333333333333333333333333333333";
            let s_foreign = "3333333333333333";

            let long_input = "x".repeat(3_000);
            // Same 24-byte ID in two tenants: tenant_a has 2 parts (must join to 1 row),
            // tenant_b has 1 row (must remain its own 2nd row for the same 24-byte ID).
            let shared_a_p1 = parse_span(&format!(
                r#"{{"trace_id":"{t_shared}","span_id":"{s_shared}","name":"alpha","input":"{long_input}","start_ns":1700000001000000000,"attributes":{{"project_id":"tenant_a"}}}}"#
            ));
            let shared_a_p2 = parse_span(&format!(
                r#"{{"trace_id":"{t_shared}","span_id":"{s_shared}","output":"done_a","status":"OK","start_ns":1700000001000000000,"end_ns":1700000002000000000,"attributes":{{"project_id":"tenant_a"}}}}"#
            ));
            let shared_b = parse_span(&format!(
                r#"{{"trace_id":"{t_shared}","span_id":"{s_shared}","name":"beta","output":"done_b","status":"OK","start_ns":1700000001100000000,"attributes":{{"project_id":"tenant_b"}}}}"#
            ));
            // Two literal all-zero ID rows (one flushed directly to a segment, one in memtable)
            // without ingest ID auto-generation: both must be emitted unchanged.
            let zero_1 = Span {
                trace_id: TraceId::ZERO,
                span_id: SpanId::ZERO,
                name: "zero_1".into(),
                start_ns: 1_700_000_001_200_000_000,
                ..Span::default()
            };
            let zero_2 = Span {
                trace_id: TraceId::ZERO,
                span_id: SpanId::ZERO,
                name: "zero_2".into(),
                start_ns: 1_700_000_001_300_000_000,
                ..Span::default()
            };
            // Unique owned span.
            let unique_owned = parse_span(&format!(
                r#"{{"trace_id":"{t_unique}","span_id":"{s_unique}","name":"solo","start_ns":1700000001400000000}}"#
            ));
            // Foreign repeated span (3 copies across segments + memtable): must be skipped before
            // mark() and add(), never reaching partitions.
            let foreign_1 = parse_span(&format!(
                r#"{{"trace_id":"{t_foreign}","span_id":"{s_foreign}","name":"for_1","start_ns":1700000001500000000}}"#
            ));
            let foreign_2 = parse_span(&format!(
                r#"{{"trace_id":"{t_foreign}","span_id":"{s_foreign}","name":"for_2","start_ns":1700000001600000000}}"#
            ));
            let foreign_3 = parse_span(&format!(
                r#"{{"trace_id":"{t_foreign}","span_id":"{s_foreign}","name":"for_3","start_ns":1700000001700000000}}"#
            ));

            db.ingest_spans(vec![shared_a_p1, shared_b, unique_owned, foreign_1])?;
            db.flush()?;
            db.ingest_spans(vec![foreign_2])?;
            db.flush()?;
            {
                let mut inner = db.inner.write().unwrap();
                let seg = inner.columnar.flush_spans(&[zero_1], 100, 100)?;
                let mut zero_seen = 0usize;
                seg.visit_live_span_bytes(|_, row| {
                    assert_eq!(span_row_id(row)?, &[0u8; 24]);
                    zero_seen += 1;
                    Ok(())
                })?;
                assert_eq!(zero_seen, 1, "segment must contain literal [0; 24] row");
            }
            // Keep second part of tenant_a and third foreign row in memtable, plus literal zero_2.
            db.ingest_spans(vec![shared_a_p2, foreign_3])?;

            let mut owned: HashSet<TraceId> = HashSet::new();
            owned.insert(TraceId::from_hex(t_shared).unwrap());
            owned.insert(TraceId::ZERO);
            owned.insert(TraceId::from_hex(t_unique).unwrap());

            let (segs, mut mem, merkle_handle, resolved_kr) = {
                let inner = db.inner.read().unwrap();
                (
                    inner.columnar.in_write_order_or_id(),
                    inner.snapshot_all_memtable(),
                    inner.merkle.read_handle(),
                    inner.config.resolved_key_ring(),
                )
            };
            mem.push(Arc::new(zero_2));

            let run_once = |spill: SpillOptions| -> Result<(Vec<Span>, JoinedVisitStats)> {
                let mut out = Vec::new();
                let stats = visit_joined_rows(
                    &db.storage_root,
                    resolved_kr.as_ref(),
                    &segs,
                    &mem,
                    Some(&owned),
                    None,
                    &merkle_handle,
                    JoinedExportOptions {
                        spill,
                        max_joined_span_bytes: MAX_JOINED_SPAN_BYTES,
                        apply_level: None,
                    },
                    || Ok(ControlFlow::Continue(())),
                    |ev| {
                        if let JoinedSpanEvent::Batch(b) = ev {
                            out.extend(b);
                        }
                        Ok(())
                    },
                )?;
                Ok((out, stats))
            };

            let (in_mem_rows, in_mem_stats) = run_once(SpillOptions::default())?;
            assert_eq!(in_mem_stats.spilled_frames, 0, "in-memory run must not spill");

            let (spilled_rows, spilled_stats) = run_once(SpillOptions {
                force_partitions: Some(4),
                force_frame_bytes: Some(1),
            })?;
            assert!(
                spilled_stats.spilled_frames >= 3,
                "forced-spill run must spill multi-row records, got {}",
                spilled_stats.spilled_frames
            );

            // Total pinned rows: 5 (seg0) + 1 (seg1) + 3 (mem) = 9.
            assert_eq!(in_mem_stats.rows_read, 9);
            assert_eq!(spilled_stats.rows_read, 9);
            // Only the 3 owned rows sharing (t_shared, s_shared) enter partitions; none of the 3
            // repeated foreign rows may reach partitions.
            assert_eq!(in_mem_stats.partition_rows_in, 3);
            assert_eq!(in_mem_stats.partition_rows_out, 3);
            assert_eq!(spilled_stats.partition_rows_in, 3);
            assert_eq!(spilled_stats.partition_rows_out, 3);

            // Normalize and assert spilled equals in-memory and exact expected rows.
            let normalize = |rows: &[Span]| {
                let mut v: Vec<(String, String, String, String, String, String)> = rows
                    .iter()
                    .map(|sp| {
                        (
                            sp.lww_tenant_scope(),
                            sp.trace_id.to_hex(),
                            sp.span_id.to_hex(),
                            sp.name.clone(),
                            sp.output_text.clone(),
                            sp.attributes
                                .get("input")
                                .and_then(|val| val.as_str())
                                .unwrap_or("")
                                .to_string(),
                        )
                    })
                    .collect();
                v.sort();
                v
            };
            let norm_mem = normalize(&in_mem_rows);
            let norm_spill = normalize(&spilled_rows);
            assert_eq!(norm_mem, norm_spill, "spilled output must equal in-memory output");

            // One ID in two tenants -> 2 rows; two all-zero IDs -> 2 rows; unique owned -> 1 row.
            assert_eq!(in_mem_rows.len(), 5);
            let shared_rows: Vec<&Span> = in_mem_rows
                .iter()
                .filter(|s| s.trace_id.to_hex() == t_shared && s.span_id.to_hex() == s_shared)
                .collect();
            assert_eq!(shared_rows.len(), 2, "same ID in two tenants must emit 2 rows");
            let tenant_a = shared_rows
                .iter()
                .find(|s| s.lww_tenant_scope() == "tenant_a")
                .expect("tenant_a row");
            assert_eq!(tenant_a.name, "alpha");
            assert_eq!(tenant_a.output_text, "done_a");
            assert_eq!(tenant_a.status, SpanStatus::Ok);
            assert_eq!(
                tenant_a.attributes.get("input").and_then(|v| v.as_str()),
                Some(long_input.as_str())
            );
            let tenant_b = shared_rows
                .iter()
                .find(|s| s.lww_tenant_scope() == "tenant_b")
                .expect("tenant_b row");
            assert_eq!(tenant_b.name, "beta");
            assert_eq!(tenant_b.output_text, "done_b");

            let zero_rows: Vec<&Span> = in_mem_rows
                .iter()
                .filter(|s| s.trace_id.is_zero() && s.span_id.is_zero())
                .collect();
            assert_eq!(zero_rows.len(), 2, "two all-zero IDs must emit 2 rows");
            assert!(
                in_mem_rows
                    .iter()
                    .all(|s| s.trace_id.to_hex() != t_foreign),
                "foreign rows must never be emitted"
            );

            // Prove foreign repeats alone NEVER trigger partitions (partition_rows_in == 0).
            let mut only_unique: HashSet<TraceId> = HashSet::new();
            only_unique.insert(TraceId::from_hex(t_unique).unwrap());
            let mut only_unique_out = Vec::new();
            let foreign_only_stats = visit_joined_rows(
                &db.storage_root,
                resolved_kr.as_ref(),
                &segs,
                &mem,
                Some(&only_unique),
                None,
                &merkle_handle,
                JoinedExportOptions::default(),
                || Ok(ControlFlow::Continue(())),
                |ev| {
                    if let JoinedSpanEvent::Batch(b) = ev {
                        only_unique_out.extend(b);
                    }
                    Ok(())
                },
            )?;
            assert_eq!(foreign_only_stats.rows_read, 9);
            assert_eq!(
                foreign_only_stats.partition_rows_in, 0,
                "foreign repeated rows must never reach partitions"
            );
            assert_eq!(foreign_only_stats.partition_rows_out, 0);
            assert_eq!(only_unique_out.len(), 1);
            assert_eq!(only_unique_out[0].name, "solo");

            drop(db);
            let _ = std::fs::remove_dir_all(&dir);
        }
        Ok(())
    }
}
