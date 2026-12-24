//! Two-pass, bounded-memory visible-span selection for general `DELETE FROM spans WHERE` and
//! `ALTER TABLE spans DELETE WHERE` outside replicated Multi-Raft entries.
//!
//! When a store may hold multiple physical copies of a span or active LWW tombstones:
//! - Pass 1 scans tracked 24-byte `(trace_id, span_id)` identities across mounted segments and
//!   the memtable into a pair of bit tables (`seen` and `again`, capped at 128 MiB each).
//! - Pass 2 immediately evaluates rows whose 24-byte ID is provably unique (skipping delete
//!   markers and rows shadowed by active LWW tombstones) without retaining them, and routes
//!   rows whose ID may repeat into hash-partitioned spill buffers keyed by the 24-byte ID.
//! - Each partition is resolved independently with [`SpanLwwMerger`] (pushing active LWW
//!   tombstones before [`SpanLwwMerger::finalize`]) so memory stays bounded regardless of store
//!   size, with no artificial row limit.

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
use crate::storage::columnar_seg::{ColMask, ColumnarSegment};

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
    /// Selected tracked [`SpanLwwKey`]s whose merged visible span satisfied RLS and `WHERE`.
    pub(super) keys: HashSet<SpanLwwKey>,
    /// `true` when at least one memtable row belongs to a selected key or matched an untracked
    /// `(trace_id = 0, span_id = 0)` row, requiring a flush before segment deletion.
    pub(super) mem_has_match: bool,
    /// `true` when at least one untracked `(trace_id = 0, span_id = 0)` row exists in segments
    /// (or was matched in the memtable and will be flushed to a segment) and must be evaluated
    /// directly in the purge loop.
    pub(super) has_untracked_segment_rows: bool,
    /// Number of rows routed through the multi-occurrence partition/merge path.
    pub(super) buffered_multi_rows: u64,
    /// Number of frames spilled to disk (used by unit tests verifying spill parity).
    #[cfg(test)]
    pub(super) spilled_frames: usize,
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
    fn new(total_rows: u64) -> Self {
        let bits = total_rows
            .saturating_mul(32)
            .checked_next_power_of_two()
            .unwrap_or(MAX_BIT_TABLE_BITS)
            .clamp(MIN_BIT_TABLE_BITS, MAX_BIT_TABLE_BITS);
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

    fn feed_frame(
        mut bytes: &[u8],
        mergers: &mut HashMap<SpanLwwKey, (u64, SpanLwwMerger)>,
        first_ord: &mut u64,
        qctx: Option<&QueryExecutionContext>,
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
            bytes = tail;
        }
        Ok(())
    }

    fn finish(
        mut self,
        tomb_snap: Option<(&LwwTombstoneSnapshot, Option<&KeyRing>)>,
        qctx: Option<&QueryExecutionContext>,
        eval_visible: &mut impl FnMut(&mut Span) -> Result<bool>,
        selected_keys: &mut HashSet<SpanLwwKey>,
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
            if let Some((tombs, tomb_kr)) = tomb_snap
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
            }
            let mut ordered: Vec<(u64, SpanLwwKey, SpanLwwMerger)> =
                mergers.into_iter().map(|(k, (ord, m))| (ord, k, m)).collect();
            ordered.sort_unstable_by_key(|(ord, _, _)| *ord);
            for (idx, (_, key, merger)) in ordered.into_iter().enumerate() {
                if (idx & 255) == 0 {
                    check_cancel(qctx)?;
                }
                let (_, del, _, mut merged_sp) = merger.finalize();
                if del {
                    continue;
                }
                if eval_visible(&mut merged_sp)? {
                    selected_keys.insert(key);
                }
            }
        }
        Ok((rows_added, spilled_frames))
    }
}

fn flush_unique_tomb_batch(
    batch: &mut Vec<(SpanLwwKey, Span, bool)>,
    tombs: &LwwTombstoneSnapshot,
    tomb_kr: Option<&KeyRing>,
    qctx: Option<&QueryExecutionContext>,
    eval_visible: &mut impl FnMut(&mut Span) -> Result<bool>,
    selected_keys: &mut HashSet<SpanLwwKey>,
    mem_has_match: &mut bool,
) -> Result<()> {
    if batch.is_empty() {
        return Ok(());
    }
    check_cancel(qctx)?;
    let resolved = tombs.lookup_many(batch.iter().map(|(k, _, _)| k), tomb_kr)?;
    for (idx, (key, mut sp, from_mem)) in batch.drain(..).enumerate() {
        if (idx & 255) == 0 {
            check_cancel(qctx)?;
        }
        if let Some(&tv) = resolved.get(&key)
            && span_lww_version(&sp) <= tv
        {
            continue;
        }
        if eval_visible(&mut sp)? {
            selected_keys.insert(key);
            if from_mem {
                *mem_has_match = true;
            }
        }
    }
    Ok(())
}

/// Select all visible tracked span keys matching `eval_visible` across segments (sorted by
/// `segment_id`) and the memtable, honoring inline delete markers and active LWW tombstones.
pub(super) fn select_visible(
    storage_root: &Path,
    db: &DbInner,
    qctx: Option<&QueryExecutionContext>,
    eval_visible: impl FnMut(&mut Span) -> Result<bool>,
) -> Result<VisibleDeleteSelection> {
    select_visible_with_options(storage_root, db, qctx, SpillOptions::default(), eval_visible)
}

pub(super) fn select_visible_with_options(
    storage_root: &Path,
    db: &DbInner,
    qctx: Option<&QueryExecutionContext>,
    spill_opts: SpillOptions,
    mut eval_visible: impl FnMut(&mut Span) -> Result<bool>,
) -> Result<VisibleDeleteSelection> {
    let mem_snap = db.snapshot_all_memtable();
    let mut ordered_segs: Vec<&std::sync::Arc<ColumnarSegment>> =
        db.columnar.segments.iter().collect();
    ordered_segs.sort_by_key(|seg| seg.zonemap.segment_id);

    let total_rows = ordered_segs
        .iter()
        .fold(mem_snap.len() as u64, |acc, seg| {
            acc.saturating_add(seg.live_row_count())
        });
    if total_rows == 0 {
        return Ok(VisibleDeleteSelection {
            keys: HashSet::new(),
            mem_has_match: false,
            has_untracked_segment_rows: false,
            buffered_multi_rows: 0,
            #[cfg(test)]
            spilled_frames: 0,
        });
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
        if !seg.is_cold_remote() {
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

    // Pass 2: test unique-ID rows immediately (skipping delete markers & active tombstones),
    // and route multi-occurrence rows into hash-partitioned spill buffers.
    let kr = db.config.resolved_key_ring();
    let tomb_snap = db
        .has_active_lww_tombstones()
        .then(|| db.active_lww_tombstone_snapshot());
    let mut partitions =
        MultiRowPartitions::new(storage_root, kr.as_ref(), repeat_filter.dup_hits, spill_opts);
    let mut selected_keys: HashSet<SpanLwwKey> = HashSet::new();
    let mut mem_has_match = false;
    let mut has_untracked_segment_rows = false;
    let mut unique_tomb_batch: Vec<(SpanLwwKey, Span, bool)> = Vec::new();
    let mut row_ordinal = 0u64;

    for seg in &ordered_segs {
        check_cancel(qctx)?;
        if seg.zonemap.row_count == 0 || seg.live_row_count() == 0 {
            continue;
        }
        let seg_order = seg.zonemap.segment_id;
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
            let key = sp.lww_key();
            if let Some(ref tombs) = tomb_snap
                && !sp.span_id.is_zero()
            {
                unique_tomb_batch.push((key, sp, false));
                if unique_tomb_batch.len() >= UNIQUE_TOMB_BATCH {
                    flush_unique_tomb_batch(
                        &mut unique_tomb_batch,
                        tombs,
                        kr.as_ref(),
                        qctx,
                        &mut eval_visible,
                        &mut selected_keys,
                        &mut mem_has_match,
                    )?;
                }
                return Ok(());
            }
            if eval_visible(&mut sp)? {
                selected_keys.insert(key);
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
            if eval_visible(&mut tmp)? {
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
        let key = tmp.lww_key();
        if let Some(ref tombs) = tomb_snap
            && !tmp.span_id.is_zero()
        {
            unique_tomb_batch.push((key, tmp, true));
            if unique_tomb_batch.len() >= UNIQUE_TOMB_BATCH {
                flush_unique_tomb_batch(
                    &mut unique_tomb_batch,
                    tombs,
                    kr.as_ref(),
                    qctx,
                    &mut eval_visible,
                    &mut selected_keys,
                    &mut mem_has_match,
                )?;
            }
            continue;
        }
        if eval_visible(&mut tmp)? {
            selected_keys.insert(key);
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
            &mut selected_keys,
            &mut mem_has_match,
        )?;
    }

    // Free `again` bit table before merging partitions.
    drop(repeat_filter);

    let (buffered_multi_rows, _spilled_frames) = partitions.finish(
        tomb_snap.as_ref().map(|t| (t, kr.as_ref())),
        qctx,
        &mut eval_visible,
        &mut selected_keys,
    )?;

    if !mem_has_match && !selected_keys.is_empty() {
        mem_has_match = mem_snap.iter().any(|sp| {
            (!sp.trace_id.is_zero() || !sp.span_id.is_zero())
                && selected_keys.contains(&sp.lww_key())
        });
    }

    Ok(VisibleDeleteSelection {
        keys: selected_keys,
        mem_has_match,
        has_untracked_segment_rows,
        buffered_multi_rows,
        #[cfg(test)]
        spilled_frames: _spilled_frames,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::json;
    use crate::model::ids::{SpanId, TraceId};
    use crate::{DbConfig, TrajectDb};
    use std::path::PathBuf;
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
        let bits = (u64::MAX / 2)
            .saturating_mul(32)
            .checked_next_power_of_two()
            .unwrap_or(MAX_BIT_TABLE_BITS)
            .clamp(MIN_BIT_TABLE_BITS, MAX_BIT_TABLE_BITS);
        assert_eq!(bits, MAX_BIT_TABLE_BITS);
        assert_eq!((bits / 8) as usize, MAX_BIT_TABLE_BYTES);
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
            // Span 4: unique span hidden by tombstone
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
            let pred = |sp: &mut Span| Ok(sp.name == "alpha" && sp.status.as_str() == "ERROR");

            let in_mem = select_visible_with_options(
                &db.storage_root,
                &inner,
                None,
                SpillOptions {
                    force_partitions: Some(1),
                    force_frame_bytes: Some(SINGLE_PART_SPILL_BYTES),
                },
                pred,
            )?;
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
            )?;
            assert!(
                spilled.spilled_frames >= 4,
                "forced-spill run must spill every multi-row record, got {}",
                spilled.spilled_frames
            );
            assert_eq!(in_mem.keys, spilled.keys);
            assert_eq!(in_mem.mem_has_match, spilled.mem_has_match);
            assert_eq!(in_mem.has_untracked_segment_rows, spilled.has_untracked_segment_rows);
            // Expect exactly sp1 (project p1) and sp3 (unique): sp1_p2 is OK, sp2 lost name across
            // tombstone barrier, sp4 is tombstoned.
            assert_eq!(spilled.keys.len(), 2);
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
        let sel = select_visible(&db.storage_root, &inner, Some(&expired_ctx), |sp| {
            Ok(sp.status.as_str() == "ERROR")
        })?;
        assert_eq!(sel.keys.len(), 1);

        // Explicit KILL / cancel flag MUST abort Pass 1 cleanly before mutation.
        let cancelled_ctx = QueryExecutionContext::new(None, 64 * 1024 * 1024, None);
        cancelled_ctx
            .cancel
            .store(true, std::sync::atomic::Ordering::Release);
        let err = select_visible(&db.storage_root, &inner, Some(&cancelled_ctx), |sp| {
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
}
