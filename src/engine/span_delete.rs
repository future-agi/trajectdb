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
const DELETE_FRAME_BYTES: usize = 1 + 8192 * DELETE_ROW_BYTES;
const DELETE_BATCH_FRAMES: usize = 16;

pub(super) struct SpanDeletePlan<'a> {
    pub(super) ids: &'a mut HashSet<[u8; 24]>,
    pub(super) frames: Vec<Vec<u8>>,
    pub(super) current: Vec<u8>,
    pub(super) local_actions: Vec<(u64, PathBuf, Vec<u32>, bool)>,
    pub(super) prev_journal_snap: Option<IvfExclusionSnapshot>,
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

    pub(super) fn persist(&mut self, wal: &mut WriteAheadLog, config: &DbConfig) -> Result<()> {
        if self.ids.is_empty()
            && self.local_actions.is_empty()
            && self.frames.is_empty()
            && self.current.len() <= 1
        {
            return Ok(());
        }
        if self.frames.is_empty() {
            wal.append(WalRecordType::SpanDelete, &self.current)?;
        } else {
            self.frames.push(std::mem::take(&mut self.current));
            // append_batch builds a contiguous buffer and rotates only between
            // calls. Never concatenate the entire statement into one WAL segment.
            for batch in self.frames.chunks(DELETE_BATCH_FRAMES) {
                wal.append_batch(WalRecordType::SpanDelete, batch)?;
            }
            self.frames.clear();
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
