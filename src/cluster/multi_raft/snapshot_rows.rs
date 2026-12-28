//! Row repair shared by the streamed and the single-payload snapshot receivers.
use super::*;

/// Local spans that differ from the snapshot being installed. Both receivers collect them before
/// any span changes and then drop the same traces, so a replica ends with the same rows whichever
/// way the snapshot arrives.
#[derive(Default)]
pub(super) struct SnapshotRowDiff {
    /// Differing keys with their trace and the local long-value hashes to queue for reclaim.
    refill: HashMap<SpanLwwKey, (TraceId, Vec<crate::Hash256>)>,
    /// Keys whose local row holds more than the snapshot row at the same version.
    kept: HashMap<SpanLwwKey, TraceId>,
    uncompared_traces: HashSet<TraceId>,
}

impl SnapshotRowDiff {
    /// Compare live snapshot `rows`, at most one per key, with the stored rows.
    pub(super) fn compare(
        &mut self,
        db: &TrajectDb,
        rows: &[&Span],
        snap_apply_level: u32,
    ) -> Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        let found = db.snapshot_rows_to_refill(rows, snap_apply_level)?;
        for (key, tid, hashes) in found.refill {
            self.refill.insert(key, (tid, hashes));
        }
        for (key, tid) in found.kept {
            self.kept.insert(key, tid);
        }
        Ok(())
    }

    /// Leave a span out of the comparison because the snapshot carries it in several live rows.
    /// Its trace is not dropped, or the rows would come back one at a time and lose parts.
    pub(super) fn leave_out(&mut self, key: &SpanLwwKey) {
        self.refill.remove(key);
        self.kept.remove(key);
        self.uncompared_traces.insert(key.trace_id);
    }

    /// Drop the local spans of every differing trace so the snapshot rows replace them, and
    /// return those traces. A trace with a kept span stays, and one in `reconciled` was already
    /// purged. All traces go in one call, so views rebuild once and local scores stay untouched.
    pub(super) fn drop_differing_spans(
        self,
        db: &TrajectDb,
        reconciled: impl Fn(&TraceId) -> bool,
    ) -> Result<HashSet<TraceId>> {
        let kept_traces: HashSet<TraceId> = self.kept.into_values().collect();
        let mut dropped: HashSet<TraceId> = HashSet::new();
        let mut reclaim_hashes: Vec<crate::Hash256> = Vec::new();
        for (tid, hashes) in self.refill.into_values() {
            if kept_traces.contains(&tid)
                || self.uncompared_traces.contains(&tid)
                || reconciled(&tid)
            {
                continue;
            }
            dropped.insert(tid);
            reclaim_hashes.extend(hashes);
        }
        db.queue_merkle_reclaim_hashes(reclaim_hashes)?;
        if !dropped.is_empty() {
            let traces: Vec<TraceId> = dropped.iter().copied().collect();
            db.purge_trace_spans_for_snapshot_refill(&traces)?;
        }
        Ok(dropped)
    }
}
