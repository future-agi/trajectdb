//! Row repair shared by the streamed and the single-payload snapshot receivers.
use super::*;
use crate::model::span::SpanLwwMerger;

/// Most bytes of incomplete spans held while the rows of a stream are joined. This also keeps a
/// joined span below the largest section a segment can be read back with.
const MAX_OPEN_JOIN_BYTES: usize = 128 * 1024 * 1024;

#[cfg(test)]
std::thread_local! {
    static TEST_MAX_OPEN_JOIN_BYTES: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
}

pub(super) fn max_open_join_bytes() -> usize {
    #[cfg(test)]
    if let Some(limit) = TEST_MAX_OPEN_JOIN_BYTES.with(std::cell::Cell::get) {
        return limit;
    }
    MAX_OPEN_JOIN_BYTES
}

/// Lowers [`max_open_join_bytes`] for installs on the current thread until dropped.
#[cfg(test)]
pub(super) struct TestJoinLimit(Option<usize>);

#[cfg(test)]
impl TestJoinLimit {
    pub(super) fn set(limit: usize) -> Self {
        Self(TEST_MAX_OPEN_JOIN_BYTES.with(|cell| cell.replace(Some(limit))))
    }
}

#[cfg(test)]
impl Drop for TestJoinLimit {
    fn drop(&mut self) {
        TEST_MAX_OPEN_JOIN_BYTES.with(|cell| cell.set(self.0));
    }
}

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

    /// Discard the result for a span compared before all of its rows were known.
    pub(super) fn forget(&mut self, key: &SpanLwwKey) {
        self.refill.remove(key);
        self.kept.remove(key);
    }

    /// Leave a span out of the comparison because its rows could not be joined. Its trace is not
    /// dropped, or the rows would come back one at a time and lose parts.
    pub(super) fn leave_out(&mut self, key: &SpanLwwKey) {
        self.forget(key);
        self.uncompared_traces.insert(key.trace_id);
    }

    /// Drop the local spans of every differing trace so the snapshot rows replace them, and
    /// return those traces. A trace with a kept span stays, and one in `reconciled` was already
    /// purged. The spans of the traces in `also` go in any case. All traces go in one call, so
    /// views rebuild once and local scores stay untouched.
    pub(super) fn drop_differing_spans(
        self,
        db: &TrajectDb,
        also: HashSet<TraceId>,
        reconciled: impl Fn(&TraceId) -> bool,
    ) -> Result<HashSet<TraceId>> {
        let kept_traces: HashSet<TraceId> = self.kept.into_values().collect();
        let mut dropped: HashSet<TraceId> = HashSet::new();
        let mut reclaim_hashes: Vec<crate::Hash256> = Vec::new();
        for (tid, hashes) in self.refill.into_values() {
            if !also.contains(&tid)
                && (kept_traces.contains(&tid)
                    || self.uncompared_traces.contains(&tid)
                    || reconciled(&tid))
            {
                continue;
            }
            dropped.insert(tid);
            reclaim_hashes.extend(hashes);
        }
        for tid in also {
            reclaim_hashes.extend(db.trace_row_value_refs(&tid)?);
            dropped.insert(tid);
        }
        db.queue_merkle_reclaim_hashes(reclaim_hashes)?;
        if !dropped.is_empty() {
            let traces: Vec<TraceId> = dropped.iter().copied().collect();
            db.purge_trace_spans_for_snapshot_refill(&traces)?;
        }
        Ok(dropped)
    }
}

/// Most spans remembered while the pieces of a stream arrive (about 40 MiB).
const MAX_REMEMBERED_SPANS: usize = 3_500_000;
/// Most spans found in several pieces. Their rows are then counted under the full key.
const MAX_SPLIT_SPANS: usize = 200_000;

/// Finds the spans whose live rows arrive in more than one piece of a stream. Rows of one piece
/// are joined by the import, but a row in a later piece would be skipped as a repeat. Holds only
/// a hash of each key, so a match means that the rows have to be counted, not that they differ.
pub(super) struct SplitSpans {
    hasher: std::hash::RandomState,
    seen: HashSet<u64>,
    split: HashSet<u64>,
    /// Spans with several live rows in one piece.
    repeated: HashSet<u64>,
    max_seen: usize,
    max_split: usize,
    incomplete: bool,
    repeats_incomplete: bool,
}

impl SplitSpans {
    pub(super) fn new() -> Self {
        Self::with_limits(MAX_REMEMBERED_SPANS, MAX_SPLIT_SPANS)
    }

    fn with_limits(max_seen: usize, max_split: usize) -> Self {
        Self {
            hasher: std::hash::RandomState::new(),
            seen: HashSet::new(),
            split: HashSet::new(),
            repeated: HashSet::new(),
            max_seen,
            max_split,
            incomplete: false,
            repeats_incomplete: false,
        }
    }

    fn hash(&self, sp: &Span) -> u64 {
        std::hash::BuildHasher::hash_one(&self.hasher, sp.lww_key())
    }

    pub(super) fn add_piece(&mut self, spans: &[Span]) {
        let mut piece: HashSet<u64> = HashSet::new();
        for sp in spans.iter().filter(|sp| !sp.span_id.is_zero() && !sp.is_lww_deleted()) {
            let hash = self.hash(sp);
            if piece.insert(hash) {
                continue;
            }
            if self.repeated.len() < self.max_split {
                self.repeated.insert(hash);
            } else if !self.repeated.contains(&hash) {
                self.repeats_incomplete = true;
            }
        }
        for hash in piece {
            let (set, limit) = if self.seen.contains(&hash) {
                (&mut self.split, self.max_split)
            } else {
                (&mut self.seen, self.max_seen)
            };
            if set.len() < limit {
                set.insert(hash);
            } else if !set.contains(&hash) {
                self.incomplete = true;
            }
        }
    }

    /// Count spans repeated inside one piece as well. The import joins such rows without the
    /// delete marks of the snapshot, so a stream with marks has to join them before.
    pub(super) fn add_repeats(&mut self) {
        self.split.extend(self.repeated.drain());
        self.incomplete |= self.repeats_incomplete;
    }

    pub(super) fn is_empty(&self) -> bool {
        self.split.is_empty()
    }

    pub(super) fn contains(&self, sp: &Span) -> bool {
        !self.split.is_empty() && self.split.contains(&self.hash(sp))
    }

    /// Whether the stream has more spans than are remembered, so some split spans are not known.
    pub(super) fn is_incomplete(&self) -> bool {
        self.incomplete
    }
}

/// Rows a snapshot carries for one span key.
#[derive(Clone, Copy, Default)]
pub(super) struct RowCount {
    all: u32,
    live: u32,
}

impl RowCount {
    pub(super) fn add(&mut self, sp: &Span) {
        self.all = self.all.saturating_add(1);
        if !sp.is_lww_deleted() {
            self.live = self.live.saturating_add(1);
        }
    }

    pub(super) fn is_single(&self) -> bool {
        self.live == 1
    }

    /// Whether the span arrives in two or more live rows: an earlier build sends rows as stored,
    /// and a span too large for one piece is sent in parts.
    pub(super) fn is_several(&self) -> bool {
        self.live > 1
    }
}

/// What the rows of one key have to be joined with.
#[derive(Clone, Copy)]
pub(super) struct PendingJoin {
    /// Rows still to come.
    rows: u32,
    /// Version of the delete mark the snapshot carries for the key.
    delete_mark: Option<u64>,
}

/// Keys whose rows have to be joined. Rows without a span ID are separate spans that only share
/// the missing ID, so they are never joined.
pub(super) fn rows_to_join(
    counts: &HashMap<SpanLwwKey, RowCount>,
) -> HashMap<SpanLwwKey, PendingJoin> {
    counts
        .iter()
        .filter(|(key, count)| count.is_several() && !key.span_id.is_zero())
        .map(|(key, count)| (key.clone(), PendingJoin { rows: count.all, delete_mark: None }))
        .collect()
}

/// Note the snapshot's delete `marks` for the keys to join. A mark can have no stored row, and
/// without it a joined span would show values that the leader hides.
pub(super) fn add_delete_marks<'a>(
    pending: &mut HashMap<SpanLwwKey, PendingJoin>,
    marks: impl IntoIterator<Item = &'a (SpanLwwKey, u64)>,
) {
    for (key, version) in marks {
        if let Some(join) = pending.get_mut(key) {
            join.delete_mark = join.delete_mark.max(Some(*version));
        }
    }
}

/// A span joined from all of its snapshot rows.
pub(super) struct JoinedRow {
    /// Newest delete below an incomplete `row`. Importing it first keeps values from before the
    /// delete out of the span, as in a snapshot whose rows the leader joined.
    delete: Option<Span>,
    pub(super) row: Span,
}

impl JoinedRow {
    pub(super) fn into_rows(self) -> impl Iterator<Item = Span> {
        self.delete.into_iter().chain([self.row])
    }
}

/// Joins snapshot rows of one span the way a read joins its stored rows: the highest version
/// wins, a later row wins at the same version, and fields the winner omits come from older rows
/// above the newest delete. Snapshots send rows in write order.
pub(super) struct RowJoiner {
    pending: HashMap<SpanLwwKey, PendingJoin>,
    open: HashMap<SpanLwwKey, (SpanLwwMerger, usize)>,
    open_bytes: usize,
    max_open_bytes: usize,
    next_rank: u128,
    apply_level: u32,
    given_up: Vec<SpanLwwKey>,
}

impl RowJoiner {
    pub(super) fn new(
        pending: HashMap<SpanLwwKey, PendingJoin>,
        apply_level: u32,
        max_open_bytes: usize,
    ) -> Self {
        Self {
            pending,
            open: HashMap::new(),
            open_bytes: 0,
            max_open_bytes,
            next_rank: 1,
            apply_level,
            given_up: Vec::new(),
        }
    }

    /// Take the rows to join out of `spans` and return the spans completed by them.
    pub(super) fn take_joined(&mut self, spans: &mut Vec<Span>) -> Vec<JoinedRow> {
        if self.pending.is_empty() {
            return Vec::new();
        }
        let _level = crate::cluster::apply_level::ApplyLevelScope::enter(self.apply_level);
        let mut joined = Vec::new();
        let mut others = Vec::with_capacity(spans.len());
        for sp in std::mem::take(spans) {
            let key = sp.lww_key();
            let Some(join) = self.pending.get_mut(&key) else {
                others.push(sp);
                continue;
            };
            join.rows = join.rows.saturating_sub(1);
            let complete = join.rows == 0;
            let delete_mark = join.delete_mark;
            let bytes = crate::storage::relations::estimate_span_bytes(&sp);
            let (version, deleted, rank) = (sp.lww_version(), sp.is_lww_deleted(), self.next_rank);
            self.next_rank += 1;
            self.open_bytes = self.open_bytes.saturating_add(bytes);
            let (mut merger, held_bytes) = match self.open.remove(&key) {
                Some((mut merger, held_bytes)) => {
                    merger.push(version, deleted, rank, sp);
                    (merger, held_bytes.saturating_add(bytes))
                }
                None => (SpanLwwMerger::new(version, deleted, rank, sp), bytes),
            };
            if complete {
                self.pending.remove(&key);
                self.open_bytes = self.open_bytes.saturating_sub(held_bytes);
                // The mark only keeps older values out. It ranks below a delete row of the same
                // version and its placeholder is never imported: the mark arrives by itself.
                if let Some(version) = delete_mark.filter(|&mark| mark < merger.best_ver()) {
                    merger.push(version, true, 0, Span::default());
                }
                let (_, _, _, row, delete) = merger.finalize_with_barrier_delete();
                joined.push(JoinedRow { delete: delete.filter(Span::is_lww_deleted), row });
                continue;
            }
            self.open.insert(key, (merger, held_bytes));
            if self.open_bytes > self.max_open_bytes {
                for (key, _) in self.open.drain() {
                    self.pending.remove(&key);
                    self.given_up.push(key);
                }
                self.open_bytes = 0;
            }
        }
        *spans = others;
        joined
    }

    /// Keys given up because their incomplete rows took more than the allowed memory.
    pub(super) fn finish(self) -> Result<Vec<SpanLwwKey>> {
        if !self.pending.is_empty() {
            return Err(DbError::Corruption(
                "staged snapshot lacks rows it carried before".into(),
            ));
        }
        Ok(self.given_up)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(span: u8, version: u64, fields: &str) -> Span {
        Span::from_json(
            &json::parse(&format!(
                r#"{{"trace_id":"cbf92f3577b34da6a3ce929d0e0e5700","span_id":"80f067aa0ba903{span:02x}","start_ns":1760000000000000000,"_version":{version}{fields}}}"#
            ))
            .unwrap(),
        )
        .unwrap()
    }

    fn joiner(rows: &[&Span], max_open_bytes: usize) -> RowJoiner {
        let mut counts: HashMap<SpanLwwKey, RowCount> = HashMap::new();
        for sp in rows {
            counts.entry(sp.lww_key()).or_default().add(sp);
        }
        RowJoiner::new(rows_to_join(&counts), 1, max_open_bytes)
    }

    /// Rows spread over pieces join once the last one arrives: a later row wins at the same
    /// version and inherits omitted fields, but nothing from before a delete. A span with one
    /// live row passes through untouched.
    #[test]
    fn rows_join_in_stream_order_and_stop_at_a_delete() {
        let part_1 = row(1, 1, r#","name":"chat","user_id":"alice""#);
        let part_2 = row(1, 1, r#","user_id":"bob","output":"4""#);
        let before_delete = row(2, 1, r#","name":"old""#);
        let delete = row(2, 2, r#","is_deleted":true"#);
        let after_delete = row(2, 3, r#","output":"new""#);
        let single = row(3, 1, r#","name":"single""#);
        let rows = [&part_1, &before_delete, &delete, &single, &after_delete, &part_2];
        let mut joiner = joiner(&rows, usize::MAX);

        let mut piece = vec![part_1.clone(), before_delete.clone(), delete.clone()];
        assert!(joiner.take_joined(&mut piece).is_empty());
        assert!(piece.is_empty());

        let mut piece = vec![single.clone(), after_delete.clone(), part_2.clone()];
        let joined = joiner.take_joined(&mut piece);
        assert_eq!(piece.len(), 1);
        assert_eq!(piece[0].name, "single");
        assert_eq!(joined.len(), 2);
        assert_eq!((joined[0].row.name.as_str(), joined[0].row.output_text.as_str()), ("", "new"));
        let versions: Vec<u64> = joined
            .into_iter()
            .flat_map(|join| {
                if join.row.span_id == part_1.span_id {
                    assert_eq!(join.row.name, "chat");
                    assert_eq!(join.row.user_id, "bob");
                    assert_eq!(join.row.output_text, "4");
                }
                join.into_rows().map(|sp| sp.lww_version())
            })
            .collect();
        assert_eq!(versions, vec![2, 3, 1], "the delete is imported before the row above it");
        assert!(joiner.finish().unwrap().is_empty());
    }

    /// A delete mark without a stored row keeps the rows below it out of the joined span, and its
    /// placeholder is not imported. A delete row of the same version is, and a mark at or above
    /// the newest row changes nothing, because the mark itself then hides the span.
    #[test]
    fn a_delete_mark_separates_rows_like_a_stored_delete() {
        let below = row(1, 1, r#","name":"old""#);
        let delete = row(1, 2, r#","is_deleted":true"#);
        let above = row(1, 3, r#","output":"new""#);
        for (marks, with_delete_row, name, imported) in [
            (vec![], false, "old", vec![3]),
            (vec![2], false, "", vec![3]),
            (vec![1, 2], true, "", vec![2, 3]),
            (vec![3], false, "old", vec![3]),
        ] {
            let mut piece = vec![above.clone(), below.clone()];
            if with_delete_row {
                piece.push(delete.clone());
            }
            let mut counts: HashMap<SpanLwwKey, RowCount> = HashMap::new();
            for sp in &piece {
                counts.entry(sp.lww_key()).or_default().add(sp);
            }
            let mut pending = rows_to_join(&counts);
            let marks: Vec<(SpanLwwKey, u64)> =
                marks.into_iter().map(|version| (above.lww_key(), version)).collect();
            add_delete_marks(&mut pending, &marks);
            add_delete_marks(&mut pending, &[(row(9, 1, "").lww_key(), 7)]);
            let mut joiner = RowJoiner::new(pending, 2, usize::MAX);
            let mut joined = joiner.take_joined(&mut piece);
            assert_eq!(joined.len(), 1);
            assert_eq!(joined[0].row.name, name, "marks {marks:?}");
            assert_eq!(joined[0].row.output_text, "new");
            let versions: Vec<u64> =
                joined.remove(0).into_rows().map(|sp| sp.lww_version()).collect();
            assert_eq!(versions, imported, "marks {marks:?}");
        }
    }

    /// Only live rows of one span in different pieces count as split. Above the limits the rest is
    /// reported as unknown instead of taking more memory.
    #[test]
    fn split_spans_are_found_within_their_limits() {
        let (a, b, c) = (row(1, 1, ""), row(2, 1, ""), row(3, 1, ""));
        let delete = row(3, 2, r#","is_deleted":true"#);
        let without_id = Span { span_id: SpanId::ZERO, ..a.clone() };
        let mut split = SplitSpans::new();
        split.add_piece(&[a.clone(), b.clone(), b.clone(), c.clone(), without_id.clone()]);
        assert!(split.is_empty(), "rows of one piece are joined by the import");
        split.add_piece(&[a.clone(), delete, without_id.clone()]);
        split.add_piece(std::slice::from_ref(&a));
        assert!(!split.is_empty());
        let found: Vec<bool> =
            [&a, &b, &c, &without_id].into_iter().map(|sp| split.contains(sp)).collect();
        assert_eq!(found, [true, false, false, false]);
        assert!(!split.is_incomplete());

        let mut few_seen = SplitSpans::with_limits(1, 8);
        few_seen.add_piece(std::slice::from_ref(&a));
        few_seen.add_piece(std::slice::from_ref(&a));
        assert!(!few_seen.is_incomplete());
        few_seen.add_piece(std::slice::from_ref(&b));
        few_seen.add_piece(std::slice::from_ref(&b));
        assert!(few_seen.is_incomplete() && few_seen.contains(&a) && !few_seen.contains(&b));

        let mut few_split = SplitSpans::with_limits(8, 1);
        for _ in 0..2 {
            few_split.add_piece(std::slice::from_ref(&a));
        }
        assert!(!few_split.is_incomplete());
        for _ in 0..2 {
            few_split.add_piece(std::slice::from_ref(&b));
        }
        assert!(few_split.is_incomplete() && few_split.contains(&a) && !few_split.contains(&b));

        let mut repeats = SplitSpans::with_limits(8, 1);
        repeats.add_piece(&[a.clone(), b.clone(), b.clone()]);
        assert!(repeats.is_empty());
        repeats.add_repeats();
        assert!(!repeats.is_incomplete() && repeats.contains(&b) && !repeats.contains(&a));
        let mut few_repeats = SplitSpans::with_limits(8, 1);
        few_repeats.add_piece(&[a.clone(), a.clone(), b.clone(), b.clone()]);
        assert!(!few_repeats.is_incomplete(), "without delete marks repeats do not matter");
        few_repeats.add_repeats();
        assert!(few_repeats.is_incomplete() && few_repeats.contains(&a) && !few_repeats.contains(&b));
    }

    /// Spans stored without an ID share one key, and joining them would leave only one of them.
    #[test]
    fn rows_without_a_span_id_are_never_joined() {
        let without_id = |name: &str| Span {
            span_id: SpanId::ZERO,
            ..row(1, 0, &format!(r#","name":"{name}""#))
        };
        let (first, second) = (without_id("first"), without_id("second"));
        assert_eq!(first.lww_key(), second.lww_key());
        let mut joiner = joiner(&[&first, &second], usize::MAX);
        let mut piece = vec![first, second];
        assert!(joiner.take_joined(&mut piece).is_empty());
        let names: Vec<&str> = piece.iter().map(|sp| sp.name.as_str()).collect();
        assert_eq!(names, ["first", "second"]);
        assert!(joiner.finish().unwrap().is_empty());
    }

    /// Incomplete spans above the memory limit are given up and later rows pass through, so the
    /// caller imports them as they arrive. A missing row is an error, never a lost span.
    #[test]
    fn oversized_open_rows_are_given_up_and_missing_rows_are_an_error() {
        let part_1 = row(1, 1, r#","name":"chat""#);
        let part_2 = row(1, 1, r#","output":"4""#);
        let mut limited = joiner(&[&part_1, &part_2], 1);
        assert!(limited.take_joined(&mut vec![part_1.clone()]).is_empty());
        let mut piece = vec![part_2.clone()];
        assert!(limited.take_joined(&mut piece).is_empty());
        assert_eq!(piece.len(), 1);
        assert_eq!(limited.finish().unwrap(), vec![part_1.lww_key()]);

        let mut incomplete = joiner(&[&part_1, &part_2], usize::MAX);
        assert!(incomplete.take_joined(&mut vec![part_1.clone()]).is_empty());
        assert!(incomplete.finish().is_err());
    }
}
