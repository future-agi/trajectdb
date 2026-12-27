//! POPULATE backfills a materialized view within the statement's memory budget.
//! From apply level 3 (and on standalone stores), local scans reuse
//! `visit_view_span_rows` to emit unique spans directly and join repeated live
//! version-0 span parts per partition, charging the bit tables, partition
//! buffers, partition reads, batch rows, and each taken hydrated span to the
//! query before dropping it ahead of the next row. Below apply level 3, the
//! first local pass retains only the LWW rank per identity and the second pass
//! feeds winners unchanged. Stateless scans already resolve winners by trace.
use super::*;
use crate::storage::materialized_views::Population;
use crate::storage::stateless_ingest::span_memory_bytes;

#[cfg(test)]
pub(crate) mod test_hooks {
    use std::cell::Cell;

    thread_local! {
        static PEAK_LIVE_LOADED_BYTES: Cell<usize> = const { Cell::new(0) };
    }

    pub(crate) fn reset_peak_live_loaded_bytes() {
        PEAK_LIVE_LOADED_BYTES.with(|c| c.set(0));
    }

    pub(crate) fn take_peak_live_loaded_bytes() -> usize {
        PEAK_LIVE_LOADED_BYTES.with(|c| c.replace(0))
    }

    pub(super) fn observe_live_loaded_bytes(bytes: usize) {
        PEAK_LIVE_LOADED_BYTES.with(|c| {
            if bytes > c.get() {
                c.set(bytes);
            }
        });
    }
}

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
            Some(ctx),
            || {
                ctx.check()?;
                Ok(std::ops::ControlFlow::Continue(()))
            },
            |batch| {
                #[cfg(test)]
                let mut live_batch_bytes: usize = batch.iter().map(span_memory_bytes).sum();
                for slot in batch.iter_mut() {
                    #[cfg(test)]
                    let slot_before = span_memory_bytes(slot);
                    let mut sp = std::mem::take(slot);
                    #[cfg(test)]
                    {
                        live_batch_bytes = live_batch_bytes
                            .saturating_sub(slot_before)
                            .saturating_add(span_memory_bytes(slot));
                    }
                    ctx.check()?;
                    let mut row = QueryScratch::new(ctx);
                    if !sp.is_lww_deleted() {
                        row.reserve(crate::engine::hydrate_span_with_handle(&mut sp, &merkle)?)?;
                    }
                    #[cfg(test)]
                    test_hooks::observe_live_loaded_bytes(
                        live_batch_bytes.saturating_add(span_memory_bytes(&sp)),
                    );
                    if visible(&sp) {
                        let accepted = build.spans(std::slice::from_ref(&sp), true)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ids::{SpanId, TraceId};
    use crate::query::{executor::execute_statement_with_ctx, parser::parse_query};
    use crate::DbConfig;
    use std::sync::atomic::Ordering;

    #[test]
    fn view_live_second_part_populate_bounded_loaded_bytes_and_single_span_limit() {
        const SPAN_COUNT: usize = 1_500;
        const PAYLOAD_BYTES: usize = 128 * 1024;
        const BUDGET: usize = 16 * 1024 * 1024;

        let dir = std::env::temp_dir().join(format!(
            "tdb_populate_bounded_loaded_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = DbConfig::new(&dir);
        cfg.auto_sketch_embeddings = false;
        cfg.auto_cost_estimation = false;
        cfg.async_secondary_indexing = false;
        let db = TrajectDb::open(cfg).expect("open");

        let filler = "x".repeat(PAYLOAD_BYTES - 16);
        for start in (0..SPAN_COUNT).step_by(100) {
            let end = (start + 100).min(SPAN_COUNT);
            let rows: Vec<Span> = (start..end)
                .map(|i| {
                    let id = (i + 1) as u64;
                    Span {
                        trace_id: TraceId([0x42; 16]),
                        span_id: SpanId(id.to_be_bytes()),
                        start_ns: 1_760_000_000_000_000_000 + id,
                        end_ns: 1_760_000_000_000_000_001 + id,
                        model: "gpt-4o".into(),
                        output_text: format!("{id:015}_{filler}"),
                        ..Default::default()
                    }
                })
                .collect();
            db.ingest_spans(rows).expect("ingest batch");
            db.flush().expect("flush batch");
        }
        // Also write a second part for a handful of spans so MultiRowPartitions runs under budget.
        let second_parts: Vec<Span> = (1..=8u64)
            .map(|id| {
                let raw = format!(
                    r#"{{"trace_id":"{}","span_id":"{}","start_ns":{},"end_ns":{},"status":"OK"}}"#,
                    TraceId([0x42; 16]).to_hex(),
                    SpanId(id.to_be_bytes()).to_hex(),
                    1_760_000_000_000_000_000 + id,
                    1_760_000_000_000_001_000 + id
                );
                Span::from_json(&crate::codec::json::parse(&raw).unwrap()).unwrap()
            })
            .collect();
        db.ingest_spans(second_parts).expect("ingest second parts");
        db.flush().expect("flush second parts");

        let ctx = QueryExecutionContext::new(None, BUDGET, None);
        test_hooks::reset_peak_live_loaded_bytes();
        let ddl = "CREATE MATERIALIZED VIEW m_big TO m_big_t POPULATE AS SELECT model, countState() AS c FROM spans GROUP BY model";
        execute_statement_with_ctx(&db, parse_query(ddl).unwrap(), None, "test", &ctx)
            .expect("1,500 x 128 KiB POPULATE must succeed within 16 MiB budget");

        let peak = test_hooks::take_peak_live_loaded_bytes();
        assert!(
            peak >= PAYLOAD_BYTES,
            "peak counter must observe loaded 128 KiB payload, got {peak}"
        );
        assert!(
            peak < 4 * 1024 * 1024,
            "peak live loaded bytes must stay well below 16 MiB (was {peak} bytes)"
        );
        assert_eq!(ctx.used_bytes.load(Ordering::Relaxed), 0);
        assert_eq!(
            db.query("SELECT countMerge(c) FROM m_big_t")
                .unwrap()
                .rows[0][0]
                .as_u64(),
            Some(SPAN_COUNT as u64)
        );

        // A single span whose hydrated payload exceeds the 16 MiB limit must still be refused.
        let huge = Span {
            trace_id: TraceId([0x99; 16]),
            span_id: SpanId(999_999u64.to_be_bytes()),
            start_ns: 1_760_000_000_000_000_000,
            end_ns: 1_760_000_000_000_000_001,
            model: "gpt-4o".into(),
            output_text: "y".repeat(BUDGET + 1024 * 1024),
            ..Default::default()
        };
        db.ingest_spans(vec![huge]).expect("ingest huge span");
        db.flush().expect("flush huge span");

        let ctx_over = QueryExecutionContext::new(None, BUDGET, None);
        let ddl_over = "CREATE MATERIALIZED VIEW m_over TO m_over_t POPULATE AS SELECT model, countState() AS c FROM spans GROUP BY model";
        let err =
            execute_statement_with_ctx(&db, parse_query(ddl_over).unwrap(), None, "test", &ctx_over)
                .expect_err("single span above 16 MiB limit must be refused");
        assert!(
            matches!(err, DbError::ResourceExhausted(_)),
            "expected ResourceExhausted for oversized span, got {err:?}"
        );
        assert_eq!(ctx_over.used_bytes.load(Ordering::Relaxed), 0);

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn view_populate_1100_inline_20k_spans_within_16mib_limit() {
        const SPAN_COUNT: usize = 1_100;
        const BUDGET: usize = 16 * 1024 * 1024;

        let dir = std::env::temp_dir().join(format!(
            "tdb_populate_inline_20k_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = DbConfig::new(&dir);
        cfg.auto_sketch_embeddings = false;
        cfg.auto_cost_estimation = false;
        cfg.async_secondary_indexing = false;
        let db = TrajectDb::open(cfg).expect("open");

        let chunk = "a".repeat(1_024);
        for start in (0..SPAN_COUNT).step_by(100) {
            let end = (start + 100).min(SPAN_COUNT);
            let rows: Vec<Span> = (start..end)
                .map(|i| {
                    let id = (i + 1) as u64;
                    let mut attrs = std::collections::BTreeMap::new();
                    for k in 0..20usize {
                        attrs.insert(
                            format!("inline_{k:02}"),
                            crate::codec::json::JsonValue::String(chunk.clone()),
                        );
                    }
                    Span {
                        trace_id: TraceId([0x55; 16]),
                        span_id: SpanId(id.to_be_bytes()),
                        start_ns: 1_760_000_000_000_000_000 + id,
                        end_ns: 1_760_000_000_000_000_001 + id,
                        model: "gpt-4o".into(),
                        attributes: attrs,
                        ..Default::default()
                    }
                })
                .collect();
            db.ingest_spans(rows).expect("ingest inline batch");
            db.flush().expect("flush inline batch");
        }

        let ctx = QueryExecutionContext::new(None, BUDGET, None);
        let ddl = "CREATE MATERIALIZED VIEW m_inline TO m_inline_t POPULATE AS SELECT model, countState() AS c FROM spans GROUP BY model";
        execute_statement_with_ctx(&db, parse_query(ddl).unwrap(), None, "test", &ctx)
            .expect("1,100 x 20 KiB inline-attribute POPULATE must succeed within 16 MiB limit");
        assert_eq!(ctx.used_bytes.load(Ordering::Relaxed), 0);
        assert_eq!(
            db.query("SELECT countMerge(c) FROM m_inline_t")
                .unwrap()
                .rows[0][0]
                .as_u64(),
            Some(SPAN_COUNT as u64)
        );

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

