//! Durable, span-only DELETE selectors shared by local, startup and follower execution.
use super::*;

pub(super) const DELETE_ALL: u8 = 0;
const DELETE_USER: u8 = 1;
const DELETE_USER_PADDED: u8 = 4;

// A legacy SpanDelete is exactly N packed 24-byte IDs. Keep that shape
// unambiguous, including usernames whose length is 23 modulo 24.
pub(super) fn delete_user_selector(uid: &str) -> Vec<u8> {
    let mut payload = if (uid.len() + 1).is_multiple_of(24) {
        vec![DELETE_USER_PADDED, 0]
    } else {
        vec![DELETE_USER]
    };
    payload.extend_from_slice(uid.as_bytes());
    payload
}

pub(super) const DELETE_TRACE: u8 = 2;
pub(super) const DELETE_ROWS: u8 = 3;
pub(super) const DELETE_ROWS_RETENTION: u8 = 5;

pub(super) fn is_retention_expiry_payload(payload: &[u8]) -> bool {
    !payload.is_empty()
        && !payload.len().is_multiple_of(24)
        && payload[0] == DELETE_ROWS_RETENTION
}
const DELETE_ROW_BYTES: usize = 24 + 32;
const DELETE_FRAME_ROWS: usize = 8192;
const DELETE_FRAME_BYTES: usize = 1 + DELETE_FRAME_ROWS * DELETE_ROW_BYTES;
const DELETE_BATCH_FRAMES: usize = 16;

pub(super) struct SpanDeletePlan<'a> {
    pub(super) ids: &'a mut HashSet<[u8; 24]>,
    pub(super) frames: Vec<Vec<u8>>,
    pub(super) current: Vec<u8>,
    pub(super) local_actions: Vec<(u64, PathBuf, Vec<u32>, bool)>,
    pub(super) prev_journal_snap: Option<IvfExclusionSnapshot>,
    pub(super) wal_written: bool,
}

/// Append previously persisted `SpanDelete` WAL frames again (used by `flush_local_data`
/// to re-log unfinished replicated span delete frames behind `target_lsn`).
pub(super) fn relog_span_delete_frames(
    wal: &mut WriteAheadLog,
    frames: &[Vec<u8>],
) -> Result<()> {
    if frames.is_empty() {
        return Ok(());
    }
    if frames.len() == 1 {
        wal.append(WalRecordType::SpanDelete, &frames[0])?;
    } else {
        for batch in frames.chunks(DELETE_BATCH_FRAMES) {
            wal.append_batch(WalRecordType::SpanDelete, batch)?;
        }
    }
    Ok(())
}

impl SpanDeletePlan<'_> {
    pub(super) fn add_row(&mut self, id: [u8; 24], row: &[u8]) {
        self.ids.insert(id);
        self.add_hidden_row(id, row);
    }

    /// Log a physical row deletion frame without inserting `id` into `self.ids` (used when
    /// removing tombstone-shadowed copies of a span while a higher-version visible copy remains).
    pub(super) fn add_hidden_row(&mut self, id: [u8; 24], row: &[u8]) {
        if self.current.len() == DELETE_FRAME_BYTES {
            let tag = self.current.first().copied().unwrap_or(DELETE_ROWS);
            self.frames
                .push(std::mem::replace(&mut self.current, vec![tag]));
        }
        self.current.extend_from_slice(&id);
        self.current
            .extend_from_slice(&crate::crypto::blake3::hash(row));
    }

    /// Re-pack multi-frame visible-span DELETE records so all stored copies of a span
    /// stay in the same WAL frame whenever possible.
    ///
    /// Sorts the 56-byte `(id, blake3)` rows by their leading 24-byte span ID and cuts
    /// frames only between distinct IDs (at most `DELETE_FRAME_ROWS` rows per frame),
    /// splitting a single ID only when it has more than `DELETE_FRAME_ROWS` copies.
    /// Never emits an empty final frame.
    pub(super) fn keep_copies_together(&mut self) {
        if self.frames.is_empty() {
            return;
        }
        let tag = self
            .frames
            .first()
            .and_then(|f| f.first().copied())
            .or_else(|| self.current.first().copied())
            .unwrap_or(DELETE_ROWS);
        let total_rows: usize = self
            .frames
            .iter()
            .chain(std::iter::once(&self.current))
            .map(|f| f.len().saturating_sub(1) / DELETE_ROW_BYTES)
            .sum();
        if total_rows == 0 {
            return;
        }
        let mut rows: Vec<[u8; DELETE_ROW_BYTES]> = Vec::with_capacity(total_rows);
        for frame in std::mem::take(&mut self.frames)
            .into_iter()
            .chain(std::iter::once(std::mem::take(&mut self.current)))
        {
            if frame.len() <= 1 {
                continue;
            }
            debug_assert_eq!((frame.len() - 1) % DELETE_ROW_BYTES, 0);
            for row in frame[1..].as_chunks::<DELETE_ROW_BYTES>().0 {
                rows.push(*row);
            }
        }
        // Lexicographic order sorts by the leading 24-byte packed `(trace_id, span_id)`
        // and breaks ties deterministically by the 32-byte row digest.
        rows.sort_unstable();

        let mut remaining = rows.len();
        let mut out_frames: Vec<Vec<u8>> = Vec::new();
        let mut current =
            Vec::with_capacity(1 + remaining.min(DELETE_FRAME_ROWS) * DELETE_ROW_BYTES);
        current.push(tag);
        let mut cur_rows = 0usize;

        for run in rows.chunk_by(|a, b| a[..24] == b[..24]) {
            if cur_rows > 0 && cur_rows + run.len() > DELETE_FRAME_ROWS {
                out_frames.push(std::mem::replace(
                    &mut current,
                    Vec::with_capacity(1 + remaining.min(DELETE_FRAME_ROWS) * DELETE_ROW_BYTES),
                ));
                current.push(tag);
                cur_rows = 0;
            }
            for chunk in run.chunks(DELETE_FRAME_ROWS) {
                if cur_rows == DELETE_FRAME_ROWS {
                    out_frames.push(std::mem::replace(
                        &mut current,
                        Vec::with_capacity(1 + remaining.min(DELETE_FRAME_ROWS) * DELETE_ROW_BYTES),
                    ));
                    current.push(tag);
                    cur_rows = 0;
                }
                for row in chunk {
                    current.extend_from_slice(row);
                }
                cur_rows += chunk.len();
                remaining -= chunk.len();
            }
        }
        debug_assert_eq!(remaining, 0);
        debug_assert!(cur_rows > 0 && cur_rows <= DELETE_FRAME_ROWS);
        self.frames = out_frames;
        self.current = current;
    }

    pub(super) fn persist(&mut self, wal: &mut WriteAheadLog, config: &DbConfig) -> Result<()> {
        if self.ids.is_empty()
            && self.local_actions.is_empty()
            && self.frames.is_empty()
            && self.current.len() <= 1
        {
            return Ok(());
        }
        if self.frames.is_empty() {
            self.frames.push(std::mem::take(&mut self.current));
            wal.append(WalRecordType::SpanDelete, &self.frames[0])?;
            self.wal_written = true;
        } else {
            self.frames.push(std::mem::take(&mut self.current));
            // append_batch builds a contiguous buffer and rotates only between
            // calls. Never concatenate the entire statement into one WAL segment.
            for batch in self.frames.chunks(DELETE_BATCH_FRAMES) {
                wal.append_batch(WalRecordType::SpanDelete, batch)?;
                self.wal_written = true;
            }
        }
        if config.wal_sync_mode != SyncMode::Always {
            wal.sync()?;
        }
        let kr = config.resolved_key_ring();
        self.prev_journal_snap =
            Some(snapshot_ivf_exclusions(&config.data_dir, self.ids, kr.as_ref())?);
        record_ivf_exclusions_durable(&config.data_dir, self.ids, &HashSet::new(), kr.as_ref())
    }
}

pub(super) fn span_row_id(row: &[u8]) -> Result<&[u8; 24]> {
    row.first_chunk::<24>()
        .ok_or_else(|| DbError::Corruption("short span row during DELETE".into()))
}

pub(super) fn log_span_delete(db: &mut DbInner, payload: &[u8]) -> Result<()> {
    db.wal.append(WalRecordType::SpanDelete, payload)?;
    // A persisted deletion vector must never get ahead of its redo record.
    if db.config.wal_sync_mode != SyncMode::Always {
        db.wal.sync()?;
    }
    Ok(())
}

pub(super) enum TapeSpanDelete<'a> {
    User(&'a str),
    Trace(TraceId),
}

pub(super) enum SpanDelete<'a> {
    All,
    User(&'a str),
    Trace(TraceId),
    Rows {
        ids: HashSet<[u8; 24]>,
        hashes: HashSet<[u8; 32]>,
    },
}

impl<'a> SpanDelete<'a> {
    pub(super) fn is_tape_target_payload(payload: &[u8]) -> bool {
        !payload.is_empty()
            && !payload.len().is_multiple_of(24)
            && matches!(payload[0], DELETE_USER | DELETE_USER_PADDED | DELETE_TRACE)
    }

    pub(super) fn decode_tape_target(payload: &'a [u8]) -> Result<Option<TapeSpanDelete<'a>>> {
        if !Self::is_tape_target_payload(payload) {
            return Ok(None);
        }
        match payload {
            [DELETE_USER, uid @ ..] | [DELETE_USER_PADDED, 0, uid @ ..] => {
                let uid =
                    std::str::from_utf8(uid).map_err(|e| DbError::Corruption(e.to_string()))?;
                Ok(Some(TapeSpanDelete::User(uid)))
            }
            [DELETE_TRACE, tid @ ..] if tid.len() == 16 => {
                let mut bytes = [0; 16];
                bytes.copy_from_slice(tid);
                Ok(Some(TapeSpanDelete::Trace(TraceId(bytes))))
            }
            _ => Err(DbError::Corruption("invalid span DELETE record".into())),
        }
    }

    /// Adjacent row selectors commute. Share a scan for a bounded run, never
    /// crossing an intervening insert, a missing LSN or the PITR target.
    pub(super) fn decode(entry: &'a WalEntry, following: &[WalEntry]) -> Result<(Self, usize)> {
        if !entry.payload.is_empty() && entry.payload.len().is_multiple_of(24) {
            let ids = entry.payload.as_chunks::<24>().0.iter().copied().collect();
            return Ok((
                Self::Rows {
                    ids,
                    hashes: HashSet::new(),
                },
                0,
            ));
        }
        match entry.payload.as_slice() {
            [DELETE_ALL] => Ok((Self::All, 0)),
            [DELETE_USER, uid @ ..] | [DELETE_USER_PADDED, 0, uid @ ..] => {
                let uid =
                    std::str::from_utf8(uid).map_err(|e| DbError::Corruption(e.to_string()))?;
                Ok((Self::User(uid), 0))
            }
            [DELETE_TRACE, tid @ ..] if tid.len() == 16 => {
                let mut bytes = [0; 16];
                bytes.copy_from_slice(tid);
                Ok((Self::Trace(TraceId(bytes)), 0))
            }
            [tag @ (DELETE_ROWS | DELETE_ROWS_RETENTION), ..] => {
                let tag = *tag;
                let extra = following
                    .iter()
                    .take(DELETE_BATCH_FRAMES - 1)
                    .enumerate()
                    .take_while(|(i, next)| {
                        next.record_type == WalRecordType::SpanDelete
                            && !next.payload.len().is_multiple_of(24)
                            && next.payload.first() == Some(&tag)
                            && entry.lsn.checked_add(*i as u64 + 1) == Some(next.lsn)
                    })
                    .count();
                let frames = std::iter::once(entry).chain(&following[..extra]);
                let mut count = 0;
                for frame in frames.clone() {
                    let len = frame.payload.len();
                    if len <= 1
                        || len > DELETE_FRAME_BYTES
                        || !(len - 1).is_multiple_of(DELETE_ROW_BYTES)
                    {
                        return Err(DbError::Corruption("invalid span DELETE rows".into()));
                    }
                    count += (len - 1) / DELETE_ROW_BYTES;
                }
                let mut ids = HashSet::with_capacity(count);
                let mut hashes = HashSet::with_capacity(count);
                for frame in frames {
                    for row in frame.payload[1..].as_chunks::<DELETE_ROW_BYTES>().0 {
                        let mut id = [0; 24];
                        let mut hash = [0; 32];
                        id.copy_from_slice(&row[..24]);
                        hash.copy_from_slice(&row[24..]);
                        ids.insert(id);
                        hashes.insert(hash);
                    }
                }
                Ok((Self::Rows { ids, hashes }, extra))
            }
            _ => Err(DbError::Corruption("invalid span DELETE record".into())),
        }
    }

    fn matches(&self, sp: &Span) -> bool {
        match self {
            Self::All => true,
            Self::User(uid) => sp.user_id == *uid,
            Self::Trace(tid) => sp.trace_id == *tid,
            Self::Rows { ids, hashes } => {
                ids.contains(&pack_ivf_id(sp.trace_id, sp.span_id))
                    && (hashes.is_empty()
                        || hashes.contains(&crate::crypto::blake3::hash(&sp.encode_bin())))
            }
        }
    }

    pub(super) fn retain(&self, sp: &Span, excluded: &mut HashSet<[u8; 24]>) -> bool {
        if !self.matches(sp) {
            return true;
        }
        excluded.insert(pack_ivf_id(sp.trace_id, sp.span_id));
        false
    }

    pub(super) fn replay_segments(
        &self,
        columnar: &mut ColumnarStore,
        excluded: &mut HashSet<[u8; 24]>,
        data_dir: &Path,
        key_ring: Option<&KeyRing>,
    ) -> Result<()> {
        let mut actions = Vec::new();
        columnar.purge_mounted_segments_with(
            excluded,
            |excluded, seg| {
                if seg.live_row_count() == 0
                    || matches!(self, Self::User(uid) if !uid.is_empty() && !seg.zonemap.may_match_user(uid))
                    || matches!(self, Self::Trace(tid) if !seg.zonemap.may_match_trace(tid))
                {
                    return Ok((Vec::new(), 0));
                }
                let cold = seg.is_cold_remote();
                let mut kept = Vec::new();
                let mut dropped = 0;
                let mut rows = Vec::new();
                seg.visit_live_span_bytes(|idx, row| {
                    let id = span_row_id(row)?;
                    let matched = match self {
                        Self::All => true,
                        Self::Trace(tid) => id[..16] == tid.0,
                        Self::User(uid) => {
                            let sp = Span::decode_bin(row)?;
                            if sp.user_id != *uid {
                                if cold {
                                    kept.push(sp);
                                }
                                return Ok(());
                            }
                            true
                        }
                        Self::Rows { ids, hashes } => {
                            ids.contains(id)
                                && (hashes.is_empty()
                                    || hashes.contains(&crate::crypto::blake3::hash(row)))
                        }
                    };
                    if matched {
                        excluded.insert(*id);
                        if cold {
                            dropped += 1;
                        } else {
                            rows.push(idx as u32);
                        }
                    } else if cold {
                        kept.push(Span::decode_bin(row)?);
                    }
                    Ok(())
                })?;
                if !rows.is_empty() {
                    actions.push((seg.zonemap.segment_id, seg.path.clone(), rows));
                }
                Ok((kept, dropped))
            },
            |ids| record_ivf_exclusions_durable(data_dir, ids, &HashSet::new(), key_ring),
        )?;
        // Even a fully deleted file can still be pinned by a CoW branch.
        for (id, path, rows) in actions {
            columnar.soft_delete_rows_in_segment_by_path(id, &path, &rows)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "trajectdb_span_delete_unit_{tag}_{}",
                SpanId::new_random().to_hex()
            ));
            std::fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn make_id(n: u64) -> [u8; 24] {
        let mut id = [0u8; 24];
        id[..8].copy_from_slice(&n.to_be_bytes());
        id[16..24].copy_from_slice(&(n ^ 0x55aa_1234_5678_9abcu64).to_be_bytes());
        id
    }

    fn make_row(id_num: u64, copy_idx: u64) -> Vec<u8> {
        let mut buf = Vec::with_capacity(32);
        buf.extend_from_slice(&make_id(id_num));
        buf.extend_from_slice(&copy_idx.to_le_bytes());
        buf
    }

    fn persist_and_verify_wal(
        plan: &mut SpanDeletePlan<'_>,
        tag: &str,
    ) -> Vec<crate::storage::wal::WalEntry> {
        let dir = TempDir::new(tag);
        let cfg = DbConfig::new(&dir.0);
        let (mut wal, _, _) =
            WriteAheadLog::open(dir.0.join("wal"), 64 * 1024 * 1024, SyncMode::Always)
                .expect("open wal");
        plan.persist(&mut wal, &cfg).expect("persist plan");
        let entries = wal.read_entries_since(0, 1000).expect("read wal entries");
        assert!(!entries.is_empty(), "expected persisted SpanDelete frames");
        // Verify every individual frame and contiguous batch decodes cleanly under the
        // unchanged v1.13.2 SpanDelete::decode validation (including non-empty last frame).
        for entry in &entries {
            assert_eq!(entry.record_type, WalRecordType::SpanDelete);
            let len = entry.payload.len();
            assert!(len > 1, "frame must hold at least one row");
            assert!(len <= DELETE_FRAME_BYTES, "frame must not exceed 8,192 rows");
            assert_eq!((len - 1) % DELETE_ROW_BYTES, 0);
            let (decoded, extra) = SpanDelete::decode(entry, &[]).expect("decode single frame");
            assert_eq!(extra, 0);
            assert!(matches!(decoded, SpanDelete::Rows { .. }));
        }
        let mut idx = 0;
        while idx < entries.len() {
            let (_, extra) =
                SpanDelete::decode(&entries[idx], &entries[idx + 1..]).expect("decode batch");
            idx += 1 + extra;
        }
        entries
    }

    fn frame_rows(frame: &[u8]) -> Vec<[u8; DELETE_ROW_BYTES]> {
        assert!(frame.len() > 1);
        assert_eq!(frame[0], DELETE_ROWS);
        assert_eq!((frame.len() - 1) % DELETE_ROW_BYTES, 0);
        frame[1..]
            .as_chunks::<DELETE_ROW_BYTES>()
            .0
            .to_vec()
    }

    #[test]
    fn keep_copies_together_splits_single_id_with_8200_copies_into_two_non_empty_frames() {
        let mut ids = HashSet::new();
        let mut plan = SpanDeletePlan {
            ids: &mut ids,
            frames: Vec::new(),
            current: vec![DELETE_ROWS],
            local_actions: Vec::new(),
            prev_journal_snap: None,
            wal_written: false,
        };
        let target_id = make_id(42);
        let mut expected_hashes = HashSet::with_capacity(8_200);
        for copy in 0u64..8_200 {
            let row = make_row(42, copy);
            expected_hashes.insert(crate::crypto::blake3::hash(&row));
            plan.add_row(target_id, &row);
        }

        plan.keep_copies_together();
        assert_eq!(plan.frames.len(), 1);
        assert_eq!(frame_rows(&plan.frames[0]).len(), DELETE_FRAME_ROWS);
        assert_eq!(frame_rows(&plan.current).len(), 8_200 - DELETE_FRAME_ROWS);

        let entries = persist_and_verify_wal(&mut plan, "single_id_8200");
        assert_eq!(entries.len(), 2);
        assert_eq!(frame_rows(&entries[0].payload).len(), 8_192);
        assert_eq!(frame_rows(&entries[1].payload).len(), 8);

        let (decoded, extra) = SpanDelete::decode(&entries[0], &entries[1..]).unwrap();
        assert_eq!(extra, 1);
        match decoded {
            SpanDelete::Rows { ids, hashes } => {
                assert_eq!(ids.len(), 1);
                assert!(ids.contains(&target_id));
                assert_eq!(hashes, expected_hashes);
            }
            _ => panic!("expected SpanDelete::Rows"),
        }
    }

    #[test]
    fn keep_copies_together_multi_span_never_splits_span_id_across_frames() {
        // Case 1: 9,000 two-part spans added in segment order (all part 1s, then all part 2s).
        {
            let mut ids = HashSet::new();
            let mut plan = SpanDeletePlan {
                ids: &mut ids,
                frames: Vec::new(),
                current: vec![DELETE_ROWS],
                local_actions: Vec::new(),
                prev_journal_snap: None,
                wal_written: false,
            };
            let mut expected = HashMap::<[u8; DELETE_ROW_BYTES], usize>::new();
            for part in 0u64..2 {
                for span_idx in 0u64..9_000 {
                    let id = make_id(span_idx);
                    let row = make_row(span_idx, part);
                    let mut packed = [0u8; DELETE_ROW_BYTES];
                    packed[..24].copy_from_slice(&id);
                    packed[24..].copy_from_slice(&crate::crypto::blake3::hash(&row));
                    *expected.entry(packed).or_insert(0) += 1;
                    plan.add_row(id, &row);
                }
            }

            plan.keep_copies_together();
            let entries = persist_and_verify_wal(&mut plan, "multi_2part_9000");
            assert_eq!(entries.len(), 3);
            assert_eq!(frame_rows(&entries[0].payload).len(), 8_192);
            assert_eq!(frame_rows(&entries[1].payload).len(), 8_192);
            assert_eq!(frame_rows(&entries[2].payload).len(), 1_616);

            let mut seen_ids = HashMap::<[u8; 24], usize>::new();
            let mut actual = HashMap::<[u8; DELETE_ROW_BYTES], usize>::new();
            for (frame_idx, entry) in entries.iter().enumerate() {
                let rows = frame_rows(&entry.payload);
                assert!(!rows.is_empty() && rows.len() <= DELETE_FRAME_ROWS);
                for row in rows {
                    let mut id = [0u8; 24];
                    id.copy_from_slice(&row[..24]);
                    if let Some(&prev_frame) = seen_ids.get(&id) {
                        assert_eq!(
                            prev_frame, frame_idx,
                            "span ID must not be split across frames {prev_frame} and {frame_idx}"
                        );
                    } else {
                        seen_ids.insert(id, frame_idx);
                    }
                    *actual.entry(row).or_insert(0) += 1;
                }
            }
            assert_eq!(actual, expected);
        }

        // Case 2: 3,000 three-part spans (9,000 rows; 8,192 % 3 == 2 so frame 0 must cut at
        // 8,190 rows between distinct IDs rather than splitting span 2,730).
        {
            let mut ids = HashSet::new();
            let mut plan = SpanDeletePlan {
                ids: &mut ids,
                frames: Vec::new(),
                current: vec![DELETE_ROWS],
                local_actions: Vec::new(),
                prev_journal_snap: None,
                wal_written: false,
            };
            let mut expected = HashMap::<[u8; DELETE_ROW_BYTES], usize>::new();
            for part in 0u64..3 {
                for span_idx in 0u64..3_000 {
                    let id = make_id(span_idx);
                    let row = make_row(span_idx, part);
                    let mut packed = [0u8; DELETE_ROW_BYTES];
                    packed[..24].copy_from_slice(&id);
                    packed[24..].copy_from_slice(&crate::crypto::blake3::hash(&row));
                    *expected.entry(packed).or_insert(0) += 1;
                    plan.add_row(id, &row);
                }
            }

            plan.keep_copies_together();
            let entries = persist_and_verify_wal(&mut plan, "multi_3part_3000");
            assert_eq!(entries.len(), 2);
            assert_eq!(frame_rows(&entries[0].payload).len(), 8_190);
            assert_eq!(frame_rows(&entries[1].payload).len(), 810);

            let mut seen_ids = HashMap::<[u8; 24], usize>::new();
            let mut actual = HashMap::<[u8; DELETE_ROW_BYTES], usize>::new();
            for (frame_idx, entry) in entries.iter().enumerate() {
                for row in frame_rows(&entry.payload) {
                    let mut id = [0u8; 24];
                    id.copy_from_slice(&row[..24]);
                    if let Some(&prev_frame) = seen_ids.get(&id) {
                        assert_eq!(
                            prev_frame, frame_idx,
                            "3-part span ID must not be split across frames"
                        );
                    } else {
                        seen_ids.insert(id, frame_idx);
                    }
                    *actual.entry(row).or_insert(0) += 1;
                }
            }
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn keep_copies_together_exact_frame_multiples_and_mixed_oversized_id() {
        // 16,384 copies of one ID -> exactly 2 full frames, never an empty 3rd frame.
        {
            let mut ids = HashSet::new();
            let mut plan = SpanDeletePlan {
                ids: &mut ids,
                frames: Vec::new(),
                current: vec![DELETE_ROWS],
                local_actions: Vec::new(),
                prev_journal_snap: None,
                wal_written: false,
            };
            let id = make_id(1);
            for copy in 0u64..(2 * DELETE_FRAME_ROWS as u64) {
                plan.add_row(id, &make_row(1, copy));
            }
            plan.keep_copies_together();
            let entries = persist_and_verify_wal(&mut plan, "exact_16384_one_id");
            assert_eq!(entries.len(), 2);
            assert_eq!(frame_rows(&entries[0].payload).len(), 8_192);
            assert_eq!(frame_rows(&entries[1].payload).len(), 8_192);
        }

        // Two IDs of exactly 8,192 copies each -> 2 full frames, neither split, no empty tail.
        {
            let mut ids = HashSet::new();
            let mut plan = SpanDeletePlan {
                ids: &mut ids,
                frames: Vec::new(),
                current: vec![DELETE_ROWS],
                local_actions: Vec::new(),
                prev_journal_snap: None,
                wal_written: false,
            };
            for copy in 0u64..(DELETE_FRAME_ROWS as u64) {
                plan.add_row(make_id(10), &make_row(10, copy));
                plan.add_row(make_id(20), &make_row(20, copy));
            }
            plan.keep_copies_together();
            let entries = persist_and_verify_wal(&mut plan, "exact_two_8192");
            assert_eq!(entries.len(), 2);
            assert_eq!(frame_rows(&entries[0].payload).len(), 8_192);
            assert_eq!(frame_rows(&entries[1].payload).len(), 8_192);
            assert!(frame_rows(&entries[0].payload)
                .iter()
                .all(|r| r[..24] == make_id(10)));
            assert!(frame_rows(&entries[1].payload)
                .iter()
                .all(|r| r[..24] == make_id(20)));
        }

        // Mixed: ID 1 (100 copies), ID 2 (8,200 copies), ID 3 (100 copies).
        // Only ID 2 (> 8,192 copies) is split; ID 1 and ID 3 stay whole.
        {
            let mut ids = HashSet::new();
            let mut plan = SpanDeletePlan {
                ids: &mut ids,
                frames: Vec::new(),
                current: vec![DELETE_ROWS],
                local_actions: Vec::new(),
                prev_journal_snap: None,
                wal_written: false,
            };
            for copy in 0u64..100 {
                plan.add_row(make_id(3), &make_row(3, copy));
                plan.add_row(make_id(1), &make_row(1, copy));
            }
            for copy in 0u64..8_200 {
                plan.add_row(make_id(2), &make_row(2, copy));
            }
            plan.keep_copies_together();
            let entries = persist_and_verify_wal(&mut plan, "mixed_oversized");
            assert_eq!(entries.len(), 3);
            assert_eq!(frame_rows(&entries[0].payload).len(), 100);
            assert_eq!(frame_rows(&entries[1].payload).len(), 8_192);
            assert_eq!(frame_rows(&entries[2].payload).len(), 108);
            assert!(frame_rows(&entries[0].payload)
                .iter()
                .all(|r| r[..24] == make_id(1)));
            assert!(frame_rows(&entries[1].payload)
                .iter()
                .all(|r| r[..24] == make_id(2)));
            let f2 = frame_rows(&entries[2].payload);
            assert_eq!(f2.iter().filter(|r| r[..24] == make_id(2)).count(), 8);
            assert_eq!(f2.iter().filter(|r| r[..24] == make_id(3)).count(), 100);
        }
    }

    #[test]
    fn keep_copies_together_single_frame_is_noop() {
        for count in [0u64, 1, DELETE_FRAME_ROWS as u64] {
            let mut ids = HashSet::new();
            let mut plan = SpanDeletePlan {
                ids: &mut ids,
                frames: Vec::new(),
                current: vec![DELETE_ROWS],
                local_actions: Vec::new(),
                prev_journal_snap: None,
                wal_written: false,
            };
            for i in 0..count {
                // Reverse order so we can verify no-op does not reorder single-frame plans.
                let id_num = count - i;
                plan.add_row(make_id(id_num), &make_row(id_num, 0));
            }
            let before_current = plan.current.clone();
            plan.keep_copies_together();
            assert!(plan.frames.is_empty());
            assert_eq!(plan.current, before_current);
        }
    }
}
