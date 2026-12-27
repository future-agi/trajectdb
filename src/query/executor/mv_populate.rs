//! POPULATE visits one decoded row at a time. The first local pass retains
//! only the LWW rank per identity, charged to the query. The second pass
//! applies filters and aggregates only to winners (including non-invertible
//! MIN/MAX/sketch states). Stateless scans already resolve winners by trace.
use super::*;
use crate::storage::materialized_views::Population;
use crate::storage::stateless_ingest::span_memory_bytes;

pub(super) fn backfill(
    db: &TrajectDb,
    build: &mut Population<'_>,
    ctx: &QueryExecutionContext,
    visible: impl Fn(&Span) -> bool,
) -> Result<usize> {
    let cut = build.cut()?;
    let mut count = 0;
    if let Some(remote) = db.stateless_s3() {
        remote.flush()?;
        let segments = remote.list_active_segments()?;
        drop(cut);
        remote.visit_query_spans(&segments, (None, None), ctx, |row| {
            ctx.check()?;
            if visible(&row) {
                count += build.spans(std::slice::from_ref(&row), true)?;
            }
            Ok(true)
        })?;
        return Ok(count);
    }
    let join_v0_parts = db.join_v0_parts_for_full_view_reads();
    let mut snapshot = QueryScratch::new(ctx);
    let (segments, memory, merkle, write_order, kr, tomb_snap) = {
        let inner = db
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        snapshot.reserve(
            (inner.columnar.segments.len() + inner.total_memtable_len())
                * std::mem::size_of::<Arc<Span>>(),
        )?;
        let segs = if join_v0_parts {
            inner.columnar.in_write_order_or_id()
        } else {
            inner.columnar.segments.clone()
        };
        let tomb_snap = (join_v0_parts && inner.has_active_lww_tombstones())
            .then(|| inner.active_lww_tombstone_snapshot());
        (
            segs,
            inner.snapshot_all_memtable(),
            inner.merkle.read_handle(),
            inner.columnar.write_order(),
            inner.config.resolved_key_ring(),
            tomb_snap,
        )
    };
    drop(cut);
    if join_v0_parts {
        crate::engine::visible_delete::visit_view_span_rows(
            db.storage_root(),
            kr.as_ref(),
            &segments,
            &memory,
            tomb_snap.as_ref().map(|t| (t, kr.as_ref())),
            false,
            || {
                ctx.check()?;
                Ok(std::ops::ControlFlow::Continue(()))
            },
            |batch| {
                for sp in batch.iter_mut() {
                    ctx.check()?;
                    let mut row = QueryScratch::new(ctx);
                    row.reserve(span_memory_bytes(sp))?;
                    if !sp.is_lww_deleted() {
                        row.reserve(crate::engine::hydrate_span_with_handle(sp, &merkle)?)?;
                    }
                    if visible(sp) {
                        let accepted = build.spans(std::slice::from_ref(sp), true)?;
                        if !sp.is_lww_deleted() {
                            count += accepted;
                        }
                    }
                }
                Ok(())
            },
        )?;
        return Ok(count);
    }
    type SourceOrder = (u8, crate::storage::columnar_seg::SegmentWriteOrderKey);
    let seg_source_order = |seg: &ColumnarSegment| -> SourceOrder {
        if write_order {
            (0, crate::storage::columnar_seg::segment_write_order_key(seg))
        } else {
            (0, (0, 0, seg.zonemap.segment_id))
        }
    };
    const MEM_SOURCE_ORDER: SourceOrder = (1, (0, 0, 0));
    let mut ranks = HashMap::new();
    let mut index = |span: &Span, source: SourceOrder, pos: usize| -> Result<()> {
        ctx.check()?;
        if span.trace_id.is_zero() && span.span_id.is_zero() {
            return Ok(());
        }
        let key = span.lww_key();
        let rank = (span.lww_version(), span.is_lww_deleted(), source, pos);
        match ranks.entry(key) {
            std::collections::hash_map::Entry::Vacant(slot) => {
                snapshot.reserve(
                    256 + slot.key().tenant_scope.len()
                        + slot.key().raw_span_id.as_ref().map_or(0, String::len),
                )?;
                slot.insert(rank);
            }
            std::collections::hash_map::Entry::Occupied(mut slot) => {
                if rank > *slot.get() {
                    slot.insert(rank);
                }
            }
        }
        Ok(())
    };
    for seg in &segments {
        let source = seg_source_order(seg);
        seg.visit_query_rows(ctx, (None, None), None, |pos, sp| {
            index(&sp, source, pos)?;
            Ok(true)
        })?;
    }
    for (pos, sp) in memory.iter().enumerate() {
        index(sp, MEM_SOURCE_ORDER, pos)?;
    }
    let mut fold = |mut sp: Span, source: SourceOrder, pos: usize| -> Result<()> {
        ctx.check()?;
        if !(sp.trace_id.is_zero() && sp.span_id.is_zero())
            && ranks
                .get(&sp.lww_key())
                .is_some_and(|&(_, _, s, p)| (source, pos) != (s, p))
        {
            return Ok(());
        }
        let mut row = QueryScratch::new(ctx);
        if !sp.is_lww_deleted() {
            row.reserve(crate::engine::hydrate_span_with_handle(&mut sp, &merkle)?)?;
        }
        if visible(&sp) {
            let accepted = build.spans(std::slice::from_ref(&sp), true)?;
            if !sp.is_lww_deleted() {
                count += accepted;
            }
        }
        Ok(())
    };
    for seg in &segments {
        let source = seg_source_order(seg);
        seg.visit_query_rows(ctx, (None, None), None, |pos, sp| {
            fold(sp, source, pos)?;
            Ok(true)
        })?;
    }
    for (pos, sp) in memory.into_iter().enumerate() {
        let mut row = QueryScratch::new(ctx);
        row.reserve(span_memory_bytes(&sp))?;
        fold((*sp).clone(), MEM_SOURCE_ORDER, pos)?;
    }
    Ok(count)
}
