//! Segmented, CRC32C-verified Write-Ahead Log (WAL) with crash recovery and torn-tail repair.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::crypto::aead::KeyRing;
use crate::crypto::crc32c::{crc32c, crc32c_append};
use crate::error::{DbError, Result};

const WAL_MAGIC: &[u8; 4] = b"TWAL";
const WAL_VERSION: u32 = 1;
const FILE_HEADER_LEN: usize = 8;
const FRAME_OVERHEAD: usize = 4 + 4; // payload_len(u32) + crc32c(u32)

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncMode {
    /// `sync_data()` on every write (strictest ACID durability).
    Always,
    /// `sync_data()` every N appends or on explicit flush.
    EveryN(u64),
    /// Rely on OS page cache; explicit flush syncs.
    Buffered,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WalRecordType {
    Span = 1,
    EvalPut = 2,
    EvalDelete = 3,
    DatasetSnapshot = 4,
    Experiment = 5,
    Checkpoint = 6,
    FlushMarker = 7,
    RlGeneration = 8,
    RlSignal = 9,
    Memory = 10,
    SensorFrame = 11,
    PlanGraph = 12,
    MediaAsset = 13,
    ComputerAction = 14,
    MaterializedView = 15,
    MaterializedViewDrop = 16,
    GdprPurgeUser = 17,
    GdprPurgeTrace = 18,
    UserTablePut = 19,
    UserTableDrop = 20,
    SecondaryIndex = 21,
    RolePut = 22,
    PolicyPut = 23,
    TriggerPut = 24,
    VoiceSession = 25,
    VoiceTurn = 26,
    MediaTrack = 27,
    MediaChunk = 28,
    RoleDrop = 29,
    PolicyDrop = 30,
    TriggerDrop = 31,
    SecondaryIndexDrop = 32,
    RebalancePruneSpans = 33,
    SpanDelete = 34,
    CliRoleBatch = 35,
    RebalancePruneAux = 36,
    UserTableDelta = 37,
}

impl WalRecordType {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(WalRecordType::Span),
            2 => Ok(WalRecordType::EvalPut),
            3 => Ok(WalRecordType::EvalDelete),
            4 => Ok(WalRecordType::DatasetSnapshot),
            5 => Ok(WalRecordType::Experiment),
            6 => Ok(WalRecordType::Checkpoint),
            7 => Ok(WalRecordType::FlushMarker),
            8 => Ok(WalRecordType::RlGeneration),
            9 => Ok(WalRecordType::RlSignal),
            10 => Ok(WalRecordType::Memory),
            11 => Ok(WalRecordType::SensorFrame),
            12 => Ok(WalRecordType::PlanGraph),
            13 => Ok(WalRecordType::MediaAsset),
            14 => Ok(WalRecordType::ComputerAction),
            15 => Ok(WalRecordType::MaterializedView),
            16 => Ok(WalRecordType::MaterializedViewDrop),
            17 => Ok(WalRecordType::GdprPurgeUser),
            18 => Ok(WalRecordType::GdprPurgeTrace),
            19 => Ok(WalRecordType::UserTablePut),
            20 => Ok(WalRecordType::UserTableDrop),
            21 => Ok(WalRecordType::SecondaryIndex),
            22 => Ok(WalRecordType::RolePut),
            23 => Ok(WalRecordType::PolicyPut),
            24 => Ok(WalRecordType::TriggerPut),
            25 => Ok(WalRecordType::VoiceSession),
            26 => Ok(WalRecordType::VoiceTurn),
            27 => Ok(WalRecordType::MediaTrack),
            28 => Ok(WalRecordType::MediaChunk),
            29 => Ok(WalRecordType::RoleDrop),
            30 => Ok(WalRecordType::PolicyDrop),
            31 => Ok(WalRecordType::TriggerDrop),
            32 => Ok(WalRecordType::SecondaryIndexDrop),
            33 => Ok(WalRecordType::RebalancePruneSpans),
            34 => Ok(WalRecordType::SpanDelete),
            35 => Ok(WalRecordType::CliRoleBatch),
            36 => Ok(WalRecordType::RebalancePruneAux),
            37 => Ok(WalRecordType::UserTableDelta),
            other => Err(DbError::Corruption(format!("unknown WAL record type {other}"))),
        }
    }
}

/// Why a WAL append is refused under a vault-only database key ring.
pub const VAULT_ONLY_WAL_REFUSAL: &str = "span ingest and other writes to the main write-ahead log are disabled: the database key ring is vault-only (named column keys, no master key), so WAL records cannot be sealed; configure a master key, for example with rotate_encryption_key, to enable them";

/// Refuse to seal a WAL frame under a vault-only key ring, which has no master key, with an
/// error that names the cause. Nothing is written in plaintext either way. While a replicated
/// entry is applied the append is left to fail in `KeyRing::encrypt` as before, so every build
/// classifies that failure the same way (it halts apply instead of skipping the entry).
fn refuse_vault_only_frame_sealing(kr: &KeyRing) -> Result<()> {
    if kr.is_vault_only()
        && !crate::engine::in_replicated_apply()
        && crate::cluster::multi_raft::current_raft_apply_entry().is_none()
    {
        return Err(DbError::PermissionDenied(VAULT_ONLY_WAL_REFUSAL.into()));
    }
    Ok(())
}

/// Canonical 9-byte AEAD Associated Data binding every WAL frame to its exact `(lsn, record_type)`.
#[inline]
pub fn wal_frame_aad(lsn: u64, record_type: WalRecordType) -> [u8; 9] {
    let mut aad = [0u8; 9];
    aad[0..8].copy_from_slice(&lsn.to_le_bytes());
    aad[8] = record_type as u8;
    aad
}

#[derive(Debug, Clone)]
pub struct WalEntry {
    pub lsn: u64,
    pub record_type: WalRecordType,
    pub payload: Vec<u8>,
}

#[derive(Debug, Default, Clone)]
pub struct WalRecoveryReport {
    pub segments_scanned: usize,
    pub entries_recovered: usize,
    pub last_lsn: u64,
    pub truncated_corrupt_tail_bytes: u64,
}

/// Prepared under the exclusive engine lock while the old writer is still
/// usable. No retired segment is removed until the encrypted marker is durable.
pub(crate) struct EncryptionCheckpoint {
    retired: Vec<PathBuf>,
    watermark: Option<StagedPruningWatermark>,
}

pub struct WriteAheadLog {
    dir: PathBuf,
    segment_id: u64,
    file: File,
    file_size: u64,
    max_segment_bytes: u64,
    next_lsn: u64,
    sync_mode: SyncMode,
    writes_since_sync: u64,
    // A successful checkpoint left just its own marker in the active WAL.
    clean_checkpoint: Option<u64>,
    key_ring: Option<KeyRing>,
    // Set once an fsync of the active segment failed, or a frame write failed in a way that
    // cannot be undone safely; see `sync_fault` and `write_frames`.
    sync_fault: bool,
    #[cfg(test)]
    fail_next_sync: bool,
    // Fail the next frame write with this error kind after writing half of the frames.
    #[cfg(test)]
    fail_next_write: Option<std::io::ErrorKind>,
    // Make the rollback after the next failed frame write fail.
    #[cfg(test)]
    fail_next_rollback: bool,
}

/// Retry delay suggested to clients while the WAL refuses writes after a failed fsync.
pub(crate) const WAL_SYNC_FAULT_RETRY_MS: u64 = 10_000;

/// The error for the write whose fsync failed. It is ambiguous: the frames were written and the
/// rollback truncation is not itself synced, so WAL recovery after a crash or restart may still
/// replay them.
fn wal_sync_failed_error(e: &std::io::Error) -> DbError {
    DbError::unavailable(
        "wal_sync_failed",
        WAL_SYNC_FAULT_RETRY_MS,
        true,
        format!(
            "WAL fsync failed ({e}); this write may or may not be durable, and the WAL refuses writes until the node restarts and WAL recovery runs"
        ),
    )
}

/// The error for a frame write that failed in a way the WAL cannot safely recover from in
/// place: an I/O error other than a full disk, quota or file-size limit, or a failed rollback.
/// It is ambiguous: complete frames written before the error may still be replayed by WAL
/// recovery, because the rollback truncation is not synced.
fn wal_write_failed_error(e: &std::io::Error, rolled_back: bool) -> DbError {
    let rollback = if rolled_back {
        ""
    } else {
        " and the partial frame could not be removed"
    };
    DbError::unavailable(
        "wal_sync_failed",
        WAL_SYNC_FAULT_RETRY_MS,
        true,
        format!(
            "WAL write failed ({e}){rollback}; this write may or may not be durable, and the WAL refuses writes until the node restarts and WAL recovery runs"
        ),
    )
}

/// Write failures after which the WAL stays usable once the partial frame is removed: the
/// disk or quota is full, or the file reached its size limit. The write is refused with its
/// own I/O class and a later write can succeed once space is freed.
fn wal_write_error_keeps_wal_usable(kind: std::io::ErrorKind) -> bool {
    matches!(
        kind,
        std::io::ErrorKind::StorageFull
            | std::io::ErrorKind::QuotaExceeded
            | std::io::ErrorKind::FileTooLarge
    )
}

impl WriteAheadLog {
    /// `true` once an fsync of the WAL failed, or a frame write failed with an I/O error other
    /// than a full disk, quota or file-size limit or could not be rolled back. After a failed
    /// fsync the kernel may already have dropped the dirty pages, so a later fsync can report
    /// success for data that never reached the disk. The writer therefore never retries: it
    /// refuses every later append, sync and rotation until the process restarts and recovery
    /// rereads the WAL from disk.
    pub(crate) fn sync_fault(&self) -> bool {
        self.sync_fault
    }

    fn check_no_sync_fault(&self) -> Result<()> {
        if self.sync_fault {
            return Err(DbError::unavailable(
                "wal_sync_failed",
                WAL_SYNC_FAULT_RETRY_MS,
                false,
                "an earlier WAL write or fsync failed; the WAL refuses writes until the node restarts and WAL recovery runs",
            ));
        }
        Ok(())
    }

    /// `sync_data` on the active segment that records a failure in `sync_fault`.
    fn sync_data_tracked(&mut self) -> std::io::Result<()> {
        #[cfg(test)]
        if std::mem::take(&mut self.fail_next_sync) {
            self.sync_fault = true;
            return Err(std::io::Error::other("injected WAL fsync failure"));
        }
        let res = self.file.sync_data();
        if res.is_err() {
            self.sync_fault = true;
        }
        res
    }

    /// Make the next fsync of this WAL fail, as a failing disk would.
    #[cfg(test)]
    pub(crate) fn fail_next_sync_for_test(&mut self) {
        self.fail_next_sync = true;
    }

    /// Make the next frame write fail with `kind` after half of the frames reached the file,
    /// and, if `fail_rollback`, make the truncation that removes them fail too.
    #[cfg(test)]
    pub(crate) fn fail_next_write_for_test(&mut self, kind: std::io::ErrorKind, fail_rollback: bool) {
        self.fail_next_write = Some(kind);
        self.fail_next_rollback = fail_rollback;
    }

    /// Append `frames` at `prev_size`, the current end of the active segment. On a failed
    /// write, truncate back to `prev_size`. A full disk, quota or file-size limit then returns
    /// its own I/O error and leaves the WAL usable. Any other write error, or a failed
    /// truncation, latches the WAL like a failed fsync: a partial frame left in the segment
    /// would sit in front of every later write, and recovery truncates at the first torn frame,
    /// which would drop those later acknowledged writes.
    fn write_frames(&mut self, frames: &[u8], prev_size: u64) -> Result<()> {
        let Err(e) = self.write_all_tracked(frames) else {
            return Ok(());
        };
        let rolled_back = self.rollback_to(prev_size);
        if rolled_back && wal_write_error_keeps_wal_usable(e.kind()) {
            return Err(e.into());
        }
        self.sync_fault = true;
        Err(wal_write_failed_error(&e, rolled_back))
    }

    fn write_all_tracked(&mut self, frames: &[u8]) -> std::io::Result<()> {
        #[cfg(test)]
        if let Some(kind) = self.fail_next_write.take() {
            // A failing disk can accept part of the frames before it reports the error.
            self.file.write_all(&frames[..frames.len() / 2])?;
            return Err(std::io::Error::new(kind, "injected WAL write failure"));
        }
        self.file.write_all(frames)
    }

    /// Truncate the active segment back to `prev_size` and seek there; `false` if either fails.
    fn rollback_to(&mut self, prev_size: u64) -> bool {
        #[cfg(test)]
        if std::mem::take(&mut self.fail_next_rollback) {
            return false;
        }
        self.file.set_len(prev_size).is_ok() && self.file.seek(SeekFrom::Start(prev_size)).is_ok()
    }

    /// Open WAL directory, replay all valid frames, truncate any torn tail, and position for append.
    pub fn open(
        dir: impl AsRef<Path>,
        max_segment_bytes: u64,
        sync_mode: SyncMode,
    ) -> Result<(Self, Vec<WalEntry>, WalRecoveryReport)> {
        Self::open_with_keyring(dir, max_segment_bytes, sync_mode, None)
    }

    /// Open WAL with optional static 256-bit key (auto-wrapped into a KMS `KeyRing` with `kid = 1`).
    pub fn open_with_encryption(
        dir: impl AsRef<Path>,
        max_segment_bytes: u64,
        sync_mode: SyncMode,
        encryption_key: Option<[u8; 32]>,
    ) -> Result<(Self, Vec<WalEntry>, WalRecoveryReport)> {
        Self::open_with_keyring(
            dir,
            max_segment_bytes,
            sync_mode,
            KeyRing::from_optional_key(encryption_key),
        )
    }

    /// Open WAL with a live rotatable KMS `KeyRing` (`TAE2` AES-256-GCM + HKDF-SHA256 envelopes).
    pub fn open_with_keyring(
        dir: impl AsRef<Path>,
        max_segment_bytes: u64,
        sync_mode: SyncMode,
        key_ring: Option<KeyRing>,
    ) -> Result<(Self, Vec<WalEntry>, WalRecoveryReport)> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;

        let mut seg_files = list_wal_segments(&dir)?;
        seg_files.sort_by_key(|(id, _)| *id);

        let mut entries = Vec::new();
        let mut report = WalRecoveryReport::default();
        let mut max_lsn = 0u64;

        for (idx, (_seg_id, path)) in seg_files.iter().enumerate() {
            report.segments_scanned += 1;
            let is_last = idx + 1 == seg_files.len();
            let (seg_entries, truncated) =
                read_and_repair_segment_with_keyring(path, is_last, key_ring.as_ref())?;
            report.truncated_corrupt_tail_bytes += truncated;
            for e in seg_entries {
                if e.lsn > max_lsn {
                    max_lsn = e.lsn;
                }
                entries.push(e);
            }
        }
        report.entries_recovered = entries.len();
        report.last_lsn = max_lsn;

        let (segment_id, file, file_size) = if let Some((last_id, last_path)) = seg_files.last() {
            let f = OpenOptions::new().read(true).write(true).open(last_path)?;
            let sz = f.metadata()?.len();
            let mut f = f;
            f.seek(SeekFrom::End(0))?;
            (*last_id, f, sz)
        } else {
            let (f, sz) = create_wal_segment(&dir, 1)?;
            (1, f, sz)
        };

        Ok((
            Self {
                dir,
                segment_id,
                file,
                file_size,
                max_segment_bytes: max_segment_bytes.max(64 * 1024),
                next_lsn: max_lsn + 1,
                sync_mode,
                writes_since_sync: 0,
                clean_checkpoint: (seg_files.len() == 1 && entries.len() == 1
                    && entries[0].record_type == WalRecordType::FlushMarker).then_some(max_lsn),
                key_ring,
                sync_fault: false,
                #[cfg(test)]
                fail_next_sync: false,
                #[cfg(test)]
                fail_next_write: None,
                #[cfg(test)]
                fail_next_rollback: false,
            },
            entries,
            report,
        ))
    }

    pub fn last_lsn(&self) -> u64 {
        self.next_lsn.saturating_sub(1)
    }

    /// Advance `next_lsn` so future WAL appends always receive an LSN strictly greater than
    /// `floor_lsn` (and strictly greater than any already-recovered local WAL LSN).
    /// Prevents post-data-dir-loss restarts from reusing LSNs below an existing remote/local
    /// `flushed_lsn` watermark (`TRA-17`).
    pub fn fast_forward_lsn(&mut self, floor_lsn: u64) {
        let min_next = floor_lsn.saturating_add(1);
        if self.next_lsn < min_next {
            self.next_lsn = min_next;
        }
    }

    pub(crate) fn writer_key_ring(&self) -> Option<&KeyRing> {
        self.key_ring.as_ref()
    }

    pub fn set_key_ring(&mut self, key_ring: Option<KeyRing>) {
        self.key_ring = key_ring;
    }

    /// Append a record to the WAL and return its assigned monotonic LSN.
    /// On ANY write or fsync failure, truncates back to the exact pre-append offset and rolls back
    /// LSN so a partial frame can NEVER poison subsequent acknowledged writes!
    pub fn append(&mut self, record_type: WalRecordType, payload: &[u8]) -> Result<u64> {
        self.check_no_sync_fault()?;
        #[cfg(test)]
        if FAIL_NEXT_APPEND_OF.get() == Some(record_type) {
            FAIL_NEXT_APPEND_OF.set(None);
            return Err(std::io::Error::other("injected WAL append failure").into());
        }
        let lsn = self.next_lsn;

        let sealed_buf: Vec<u8>;
        let stored_payload: &[u8] = if let Some(ref kr) = self.key_ring {
            refuse_vault_only_frame_sealing(kr)?;
            let aad = wal_frame_aad(lsn, record_type);
            sealed_buf = kr.encrypt(&aad, payload)?;
            &sealed_buf
        } else {
            payload
        };

        let body_len = 8 + 1 + stored_payload.len();
        let body_len_u32 = u32::try_from(body_len)
            .map_err(|_| DbError::Storage("WAL record exceeds u32::MAX".into()))?;
        let mut frame = Vec::with_capacity(FRAME_OVERHEAD + body_len);
        frame.extend_from_slice(&body_len_u32.to_le_bytes());

        let mut body = Vec::with_capacity(body_len);
        body.extend_from_slice(&lsn.to_le_bytes());
        body.push(record_type as u8);
        body.extend_from_slice(stored_payload);

        let checksum = crc32c(&body);
        frame.extend_from_slice(&checksum.to_le_bytes());
        frame.extend_from_slice(&body);

        if self.file_size + (frame.len() as u64) > self.max_segment_bytes
            && self.file_size > FILE_HEADER_LEN as u64
        {
            self.rotate()?;
        }

        let prev_size = self.file_size;
        self.write_frames(&frame, prev_size)?;

        let needs_sync = match self.sync_mode {
            SyncMode::Always => true,
            SyncMode::EveryN(n) if n > 0 && self.writes_since_sync + 1 >= n => true,
            _ => false,
        };
        if needs_sync {
            if let Err(e) = self.sync_data_tracked() {
                let _ = self.file.set_len(prev_size);
                let _ = self.file.seek(SeekFrom::Start(prev_size));
                return Err(wal_sync_failed_error(&e));
            }
            self.writes_since_sync = 0;
        } else {
            self.writes_since_sync += 1;
        }

        self.file_size = prev_size + frame.len() as u64;
        self.next_lsn = lsn + 1;
        Ok(lsn)
    }

    /// High-throughput group-commit batch append:
    /// encodes all records into a SINGLE contiguous write buffer (1 `write_all` syscall + at most 1 `sync_data`),
    /// with atomic rollback to `prev_size` on any I/O or fsync error.
    /// Returns `(min_lsn, max_lsn)` of the committed batch!
    pub fn append_batch(
        &mut self,
        record_type: WalRecordType,
        payloads: &[Vec<u8>],
    ) -> Result<(u64, u64)> {
        if payloads.is_empty() {
            return Ok((self.last_lsn(), self.last_lsn()));
        }
        self.check_no_sync_fault()?;
        if let Some(ref kr) = self.key_ring {
            refuse_vault_only_frame_sealing(kr)?;
        }
        let start_lsn = self.next_lsn;
        let est_bytes: usize = payloads.iter().map(|p| p.len() + 96).sum();
        let mut batch_buf = Vec::with_capacity(est_bytes);

        let mut lsn = start_lsn;
        for payload in payloads {
            let sealed_buf: Vec<u8>;
            let stored_payload: &[u8] = if let Some(ref kr) = self.key_ring {
                let aad = wal_frame_aad(lsn, record_type);
                sealed_buf = kr.encrypt(&aad, payload)?;
                &sealed_buf
            } else {
                payload.as_slice()
            };
            let body_len = 8 + 1 + stored_payload.len();
            let body_len_u32 = u32::try_from(body_len)
                .map_err(|_| DbError::Storage("WAL record exceeds u32::MAX".into()))?;
            // Zero-allocation in-place WAL frame assembly directly into `batch_buf`!
            let hdr_pos = batch_buf.len();
            batch_buf.extend_from_slice(&body_len_u32.to_le_bytes());
            batch_buf.extend_from_slice(&[0u8; 4]); // placeholder for hardware CRC32C
            let body_start = batch_buf.len();
            batch_buf.extend_from_slice(&lsn.to_le_bytes());
            batch_buf.push(record_type as u8);
            batch_buf.extend_from_slice(stored_payload);
            let checksum = crc32c(&batch_buf[body_start..]);
            batch_buf[hdr_pos + 4..hdr_pos + 8].copy_from_slice(&checksum.to_le_bytes());
            lsn += 1;
        }

        if self.file_size + (batch_buf.len() as u64) > self.max_segment_bytes
            && self.file_size > FILE_HEADER_LEN as u64
        {
            self.rotate()?;
        }

        let prev_size = self.file_size;
        self.write_frames(&batch_buf, prev_size)?;

        let count = payloads.len() as u64;
        let needs_sync = match self.sync_mode {
            SyncMode::Always => true,
            SyncMode::EveryN(n) if n > 0 && self.writes_since_sync + count >= n => true,
            _ => false,
        };
        if needs_sync {
            if let Err(e) = self.sync_data_tracked() {
                let _ = self.file.set_len(prev_size);
                let _ = self.file.seek(SeekFrom::Start(prev_size));
                return Err(wal_sync_failed_error(&e));
            }
            self.writes_since_sync = 0;
        } else {
            self.writes_since_sync += count;
        }

        self.file_size = prev_size + batch_buf.len() as u64;
        self.next_lsn = lsn;
        Ok((start_lsn, lsn - 1))
    }

    /// Group-commit batch append for heterogeneous record types: encodes all `(record_type, payload)`
    /// entries into one contiguous write buffer (one `write_all` and at most one `sync_data`),
    /// rolling back to `prev_size` on any I/O or fsync failure.
    pub fn append_mixed_batch(
        &mut self,
        records: &[(WalRecordType, Vec<u8>)],
    ) -> Result<(u64, u64)> {
        if records.is_empty() {
            return Ok((self.last_lsn(), self.last_lsn()));
        }
        self.check_no_sync_fault()?;
        #[cfg(test)]
        if let Some(fail_rt) = FAIL_NEXT_APPEND_OF.get()
            && records.iter().any(|(rt, _)| *rt == fail_rt)
        {
            FAIL_NEXT_APPEND_OF.set(None);
            return Err(std::io::Error::other("injected WAL append failure").into());
        }
        if let Some(ref kr) = self.key_ring {
            refuse_vault_only_frame_sealing(kr)?;
        }
        let start_lsn = self.next_lsn;
        let est_bytes: usize = records.iter().map(|(_, p)| p.len() + 96).sum();
        let mut batch_buf = Vec::with_capacity(est_bytes);

        let mut lsn = start_lsn;
        for (record_type, payload) in records {
            let sealed_buf: Vec<u8>;
            let stored_payload: &[u8] = if let Some(ref kr) = self.key_ring {
                let aad = wal_frame_aad(lsn, *record_type);
                sealed_buf = kr.encrypt(&aad, payload)?;
                &sealed_buf
            } else {
                payload.as_slice()
            };
            let body_len = 8 + 1 + stored_payload.len();
            let body_len_u32 = u32::try_from(body_len)
                .map_err(|_| DbError::Storage("WAL record exceeds u32::MAX".into()))?;
            let hdr_pos = batch_buf.len();
            batch_buf.extend_from_slice(&body_len_u32.to_le_bytes());
            batch_buf.extend_from_slice(&[0u8; 4]);
            let body_start = batch_buf.len();
            batch_buf.extend_from_slice(&lsn.to_le_bytes());
            batch_buf.push(*record_type as u8);
            batch_buf.extend_from_slice(stored_payload);
            let checksum = crc32c(&batch_buf[body_start..]);
            batch_buf[hdr_pos + 4..hdr_pos + 8].copy_from_slice(&checksum.to_le_bytes());
            lsn += 1;
        }

        if self.file_size + (batch_buf.len() as u64) > self.max_segment_bytes
            && self.file_size > FILE_HEADER_LEN as u64
        {
            self.rotate()?;
        }

        let prev_size = self.file_size;
        self.write_frames(&batch_buf, prev_size)?;

        let count = records.len() as u64;
        let needs_sync = match self.sync_mode {
            SyncMode::Always => true,
            SyncMode::EveryN(n) if n > 0 && self.writes_since_sync + count >= n => true,
            _ => false,
        };
        if needs_sync {
            if let Err(e) = self.sync_data_tracked() {
                let _ = self.file.set_len(prev_size);
                let _ = self.file.seek(SeekFrom::Start(prev_size));
                return Err(wal_sync_failed_error(&e));
            }
            self.writes_since_sync = 0;
        } else {
            self.writes_since_sync += count;
        }

        self.file_size = prev_size + batch_buf.len() as u64;
        self.next_lsn = lsn;
        Ok((start_lsn, lsn - 1))
    }

    /// Returns `true` if `append_batch` for `batch_count` records (~`approx_payload_bytes`) will
    /// fsync or rotate the WAL — callers MUST fsync referenced Merkle pack/DAG files first!
    pub fn will_sync_on_batch(&self, batch_count: usize, approx_payload_bytes: usize) -> bool {
        let count = batch_count as u64;
        let will_rotate = self.file_size
            + (approx_payload_bytes as u64)
            + count.saturating_mul(64)
            > self.max_segment_bytes
            && self.file_size > FILE_HEADER_LEN as u64;
        if will_rotate {
            return true;
        }
        match self.sync_mode {
            SyncMode::Always => true,
            SyncMode::EveryN(n) if n > 0 && self.writes_since_sync + count >= n => true,
            _ => false,
        }
    }

    pub(crate) fn sync_pending(&mut self) -> Result<()> {
        if self.writes_since_sync != 0 {
            self.sync()?;
        }
        Ok(())
    }

    /// Appended records not yet covered by a WAL sync.
    #[cfg(test)]
    pub(crate) fn writes_since_sync(&self) -> u64 {
        self.writes_since_sync
    }

    pub fn sync(&mut self) -> Result<()> {
        self.check_no_sync_fault()?;
        self.sync_data_tracked()
            .map_err(|e| wal_sync_failed_error(&e))?;
        self.writes_since_sync = 0;
        Ok(())
    }

    pub(crate) fn rotate(&mut self) -> Result<()> {
        self.check_no_sync_fault()?;
        let next = self.segment_id.checked_add(1)
            .ok_or_else(|| DbError::Storage("WAL segment ID exhausted".into()))?;
        self.sync_data_tracked()
            .map_err(|e| wal_sync_failed_error(&e))?;
        let (f, sz) = create_wal_segment(&self.dir, next)?;
        self.segment_id = next;
        self.clean_checkpoint = None;
        self.file = f;
        self.file_size = sz;
        self.writes_since_sync = 0;
        Ok(())
    }

    /// Validate the plaintext WAL and reserve the new files before activating
    /// any key. A bad segment or failed write must leave the old writer usable.
    pub(crate) fn prepare_encryption_checkpoint(&mut self) -> Result<EncryptionCheckpoint> {
        let mut retired = Vec::new();
        let mut last_data = 0;
        for (_, path) in list_wal_segments(&self.dir)? {
            let (entries, _) = read_and_repair_segment_with_keyring(&path, false, None)?;
            for entry in entries {
                if entry.record_type != WalRecordType::FlushMarker {
                    last_data = last_data.max(entry.lsn);
                }
            }
            retired.push(path);
        }
        // A marker-only rotation loses no rows and must not force a snapshot.
        let mut watermark = None;
        if last_data != 0 {
            let parent = self.dir.parent().ok_or_else(|| {
                DbError::Storage("missing WAL parent during encryption checkpoint".into())
            })?;
            let archive = parent.join("wal_archive");
            fs::create_dir_all(&archive)?;
            if last_data > load_archive_pruned_lsn(&archive)? {
                watermark = Some(StagedPruningWatermark::new(&archive, last_data)?);
                crate::storage::kernel_io::sync_dir(parent)?;
            }
        }
        self.rotate()?;
        Ok(EncryptionCheckpoint { retired, watermark })
    }

    /// Complete the first plaintext-to-encrypted checkpoint under the exclusive engine lock.
    /// The caller rotated before changing keys and has flushed every old record to disk.
    /// Do not feed the old files to the encrypted reader or archive plaintext under the new key.
    pub(crate) fn finish_encryption_checkpoint(
        &mut self,
        ring: KeyRing,
        flushed_lsn: u64,
        checkpoint: EncryptionCheckpoint,
    ) -> Result<()> {
        if self.file_size != FILE_HEADER_LEN as u64 || self.last_lsn() != flushed_lsn {
            return Err(DbError::Storage("WAL changed during encryption checkpoint".into()));
        }
        self.set_key_ring(Some(ring));
        let marker = self.append(WalRecordType::FlushMarker, &flushed_lsn.to_le_bytes())?;
        self.sync()?;
        // Retiring unarchived data creates a replication gap. Publish the
        // greatest lost data LSN durably before unlinking the first segment.
        if let Some(watermark) = checkpoint.watermark {
            watermark.publish()?;
        }
        for path in checkpoint.retired {
            fs::remove_file(path)?;
        }
        crate::storage::kernel_io::sync_dir(&self.dir)?;
        self.clean_checkpoint = Some(marker);
        Ok(())
    }

    /// Returns `true` when the next [`Self::checkpoint_and_prune`] could push `wal_archive` past
    /// its configured segment or byte retention cap (triggering oldest-segment pruning).
    pub(crate) fn archive_would_prune(&self) -> bool {
        self.archive_would_prune_with_caps(wal_archive_max_segments(), wal_archive_max_bytes())
    }

    /// The checkpoint rotates first and then archives every older `wal/` segment whose records
    /// it covers, so count every current `wal/` segment (not only the active one) on top of the
    /// archive. A segment the checkpoint keeps or discards is still counted: this can report a
    /// prune that does not happen, but never misses one (`TRA-60`).
    fn archive_would_prune_with_caps(&self, max_segments: usize, max_bytes: u64) -> bool {
        let Some(archive_dir) = self.dir.parent().map(|p| p.join("wal_archive")) else {
            return false;
        };
        let mut total_segs = 0usize;
        let mut total_bytes = 0u64;
        for dir in [self.dir.as_path(), archive_dir.as_path()] {
            let Ok(segs) = list_wal_segments(dir) else {
                continue;
            };
            total_segs += segs.len();
            for (_, p) in segs {
                total_bytes = total_bytes
                    .saturating_add(fs::metadata(&p).map(|m| m.len()).unwrap_or(0));
            }
        }
        total_segs > 1 && (total_segs > max_segments || total_bytes > max_bytes)
    }

    /// Record a flush marker and prune older WAL segments whose data records are strictly <= `flushed_lsn`.
    pub fn checkpoint_and_prune(&mut self, flushed_lsn: u64) -> Result<usize> {
        if self.clean_checkpoint == Some(self.last_lsn()) {
            return Ok(0);
        }
        // Rotate FIRST so the new FlushMarker lands in the fresh segment and the old segment can be pruned!
        self.rotate()?;
        self.append(WalRecordType::FlushMarker, &flushed_lsn.to_le_bytes())?;
        self.sync()?;

        let mut segs = list_wal_segments(&self.dir)?;
        segs.sort_by_key(|(id, _)| *id);
        let mut pruned = 0usize;
        let old_segments = segs.len().saturating_sub(1);
        let archive_dir = self.dir.parent().map(|p| p.join("wal_archive"));
        if let Some(ref ad) = archive_dir {
            fs::create_dir_all(ad)?;
        }
        for (id, path) in segs {
            if id >= self.segment_id {
                continue;
            }
            // Pre-TRA-241 incomplete headers contain no frame and should not be archived.
            if path.metadata()?.len() < FILE_HEADER_LEN as u64 {
                fs::remove_file(&path)?;
                crate::storage::kernel_io::sync_dir(&self.dir)?;
                pruned += 1;
                continue;
            }
            let (entries, _) =
                read_and_repair_segment_with_keyring(&path, false, self.key_ring.as_ref())?;
            let seg_min = entries
                .iter()
                .filter(|e| e.record_type != WalRecordType::FlushMarker)
                .map(|e| e.lsn)
                .min()
                .unwrap_or(0);
            let seg_max = entries
                .iter()
                .filter(|e| e.record_type != WalRecordType::FlushMarker)
                .map(|e| e.lsn)
                .max()
                .unwrap_or(0);
            if seg_max <= flushed_lsn {
                // DURABLE WAL ARCHIVE: copy to temp -> sync_data -> atomic rename -> fsync archive dir -> index LSN bounds -> ONLY THEN unlink!
                if let Some(ref ad) = archive_dir
                    && let Some(fname) = path.file_name()
                {
                    let tmp = ad.join(format!(".tmp.{}", fname.to_string_lossy()));
                    let dst = ad.join(fname);
                    fs::copy(&path, &tmp)?;
                    crate::storage::kernel_io::open_file_for_sync(&tmp)?.sync_data()?;
                    fs::rename(&tmp, &dst)?;
                    crate::storage::kernel_io::sync_dir(ad)?;
                    append_archive_index(ad, id, seg_min, seg_max)?;
                }
                fs::remove_file(&path)?;
                crate::storage::kernel_io::sync_dir(&self.dir)?;
                pruned += 1;
            }
        }
        // Bounded archive retention cap (default: 512 MiB total bytes AND 4096 archived segments,
        // configurable via `TRAJECTDB_WAL_ARCHIVE_MAX_BYTES` and `TRAJECTDB_WAL_ARCHIVE_MAX_SEGMENTS`)
        // so frequent small FLUSH checkpoints do not prematurely prune PITR WAL history.
        if let Some(ref ad) = archive_dir {
            let max_segs = wal_archive_max_segments();
            let max_bytes = wal_archive_max_bytes();
            prune_old_archive_segments(ad, max_segs, max_bytes)?;
        }
        if pruned == old_segments {
            self.clean_checkpoint = Some(self.last_lsn());
        }
        Ok(pruned)
    }

    /// One-time tape ledger migration, or backfill of a ledger written before archived
    /// SQL span deletes were imported. Read only retained history, even if the
    /// archive has already rolled over, and keep at most one segment of span data.
    /// When TDE is enabled after earlier plaintext flushes, pre-TDE plaintext
    /// segments strictly older than the earliest encrypted segment / active WAL
    /// boundary are still readable here, while any plaintext segment at or after
    /// the TDE boundary is rejected by downgrade protection.
    pub(crate) fn archived_gdpr_purges(
        &self,
        mut keep: impl FnMut(&WalEntry) -> bool,
    ) -> Result<Vec<WalEntry>> {
        let mut purges = Vec::new();
        if let Some(dir) = self.dir.parent().map(|p| p.join("wal_archive"))
            && dir.try_exists()?
        {
            let earliest_active_seg_id = list_wal_segments(&self.dir)?
                .first()
                .map(|(id, _)| *id);
            let mut saw_encrypted = false;
            for (seg_id, path) in list_wal_segments(&dir)? {
                // Ordinary recovery tolerates a pre-upgrade empty WAL. When
                // seeding an erasure ledger, a damaged archive cannot prove
                // absence of a purge. Leave the migration retryable.
                if fs::metadata(&path)?.len() < FILE_HEADER_LEN as u64 {
                    return Err(DbError::Corruption(format!(
                        "incomplete archived WAL header in {}", path.display()
                    )));
                }
                let policy = if self.key_ring.is_some()
                    && !saw_encrypted
                    && earliest_active_seg_id.is_none_or(|min_active| seg_id < min_active)
                {
                    PlaintextPolicy::AllowWholePlaintextSegment
                } else {
                    PlaintextPolicy::RejectWithKeyRing
                };
                let (entries, _, seg_encrypted) = read_segment_with_keyring_and_policy(
                    &path,
                    false,
                    self.key_ring.as_ref(),
                    None,
                    policy,
                )?;
                if seg_encrypted {
                    saw_encrypted = true;
                }
                purges.extend(entries.into_iter().filter(|e| keep(e)));
            }
        }
        Ok(purges)
    }

    /// Read committed WAL entries with `lsn > from_lsn` using the archive LSN index to skip
    /// irrelevant historical WAL files in O(1) for live Primary->Follower WAL shipping & PITR!
    /// Fails loudly if `from_lsn` falls before pruned WAL history (caller must take a fresh snapshot!).
    pub fn read_entries_since(&self, from_lsn: u64, limit: usize) -> Result<Vec<WalEntry>> {
        let mut all_paths: Vec<(u64, PathBuf)> = Vec::new();
        // Push active `wal/` segments BEFORE `wal_archive/` segments so intact active segments
        // ALWAYS win deduplication if a segment exists in both directories during crash recovery.
        all_paths.extend(list_wal_segments(&self.dir)?);
        let archive_bounds = if let Some(ad) = self.dir.parent().map(|p| p.join("wal_archive")) {
            if ad.try_exists()? {
                let pruned_lsn = load_archive_pruned_lsn(&ad)?;
                if pruned_lsn > 0 && from_lsn < pruned_lsn {
                    return Err(DbError::Storage(format!(
                        "WAL history truncated up to LSN {pruned_lsn} (requested from_lsn={from_lsn}; full snapshot required)"
                    )));
                }
                all_paths.extend(list_wal_segments(&ad)?);
                load_archive_index(&ad)
            } else {
                std::collections::HashMap::new()
            }
        } else {
            std::collections::HashMap::new()
        };
        all_paths.sort_by_key(|(id, p)| {
            let is_archive = p
                .parent()
                .and_then(|d| d.file_name())
                .and_then(|n| n.to_str())
                == Some("wal_archive");
            (*id, is_archive)
        });
        all_paths.dedup_by_key(|(id, _)| *id);

        let mut out = Vec::new();
        let mut delete_bytes = 0usize;
        for (seg_id, path) in all_paths {
            // Skip archived segments whose indexed max_lsn <= from_lsn in O(1)!
            if let Some(&(_, max_lsn)) = archive_bounds.get(&seg_id)
                && max_lsn <= from_lsn
                && path.parent().and_then(|p| p.file_name()).and_then(|n| n.to_str()) == Some("wal_archive")
            {
                continue;
            }
            let (entries, _) =
                read_and_repair_segment_with_keyring(&path, false, self.key_ring.as_ref())?;
            for e in entries {
                if e.lsn > from_lsn && e.record_type != WalRecordType::FlushMarker {
                    if e.record_type == WalRecordType::SpanDelete {
                        delete_bytes = delete_bytes.saturating_add(e.payload.len());
                        if !out.is_empty() && delete_bytes > 8 * 1024 * 1024 {
                            return Ok(out);
                        }
                    }
                    let keep_tx_open = e.record_type == WalRecordType::UserTableDelta
                        && crate::storage::relations::is_open_user_tx_delta(&e.payload);
                    out.push(e);
                    if out.len() >= limit && !keep_tx_open {
                        return Ok(out);
                    }
                }
            }
        }
        Ok(out)
    }
}

fn append_archive_index(archive_dir: &Path, seg_id: u64, min_lsn: u64, max_lsn: u64) -> Result<()> {
    let idx_path = archive_dir.join("ARCHIVE_INDEX");
    let mut f = OpenOptions::new().create(true).append(true).open(&idx_path)?;
    writeln!(f, "{seg_id},{min_lsn},{max_lsn}")?;
    f.sync_data()?;
    Ok(())
}

fn load_archive_index(archive_dir: &Path) -> std::collections::HashMap<u64, (u64, u64)> {
    let mut map = std::collections::HashMap::new();
    let idx_path = archive_dir.join("ARCHIVE_INDEX");
    if let Ok(text) = fs::read_to_string(&idx_path) {
        for line in text.lines() {
            let parts: Vec<&str> = line.split(',').collect();
            if parts.len() == 3
                && let (Ok(id), Ok(mn), Ok(mx)) = (
                    parts[0].parse::<u64>(),
                    parts[1].parse::<u64>(),
                    parts[2].parse::<u64>(),
                )
            {
                map.insert(id, (mn, mx));
            }
        }
    }
    map
}

fn load_archive_pruned_lsn(archive_dir: &Path) -> Result<u64> {
    match fs::read_to_string(archive_dir.join("ARCHIVE_PRUNED_LSN")) {
        Ok(text) => text
            .trim()
            .parse::<u64>()
            .map_err(|_| DbError::Corruption("invalid ARCHIVE_PRUNED_LSN".into())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(e.into()),
    }
}

struct StagedPruningWatermark {
    tmp: PathBuf,
    archive: PathBuf,
}

impl StagedPruningWatermark {
    fn new(archive: &Path, lsn: u64) -> Result<Self> {
        let tmp = archive.join("ARCHIVE_PRUNED_LSN.tmp");
        let mut f = File::create(&tmp)?;
        let staged = Self {
            tmp,
            archive: archive.to_owned(),
        };
        writeln!(f, "{lsn}")?;
        f.sync_data()?;
        Ok(staged)
    }

    fn publish(self) -> Result<()> {
        fs::rename(&self.tmp, self.archive.join("ARCHIVE_PRUNED_LSN"))?;
        crate::storage::kernel_io::sync_dir(&self.archive)?;
        Ok(())
    }
}

impl Drop for StagedPruningWatermark {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.tmp);
    }
}

/// Scan frame headers of a WAL segment file to determine its exact maximum LSN (works even if encrypted).
pub fn scan_segment_max_lsn(path: &Path) -> u64 {
    let Ok(raw) = fs::read(path) else {
        return 0;
    };
    if raw.len() < FILE_HEADER_LEN || &raw[0..4] != WAL_MAGIC {
        return 0;
    }
    let mut pos = FILE_HEADER_LEN;
    let mut max_lsn = 0u64;
    while pos + FRAME_OVERHEAD <= raw.len() {
        let body_len = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
        let expected_crc = u32::from_le_bytes(raw[pos + 4..pos + 8].try_into().unwrap());
        let Some(frame_end) = pos
            .checked_add(FRAME_OVERHEAD)
            .and_then(|v| v.checked_add(body_len))
        else {
            break;
        };
        if body_len < 9 || frame_end > raw.len() {
            break;
        }
        let body = &raw[pos + FRAME_OVERHEAD..frame_end];
        if crc32c(body) != expected_crc {
            break;
        }
        let lsn = u64::from_le_bytes(body[0..8].try_into().unwrap());
        max_lsn = max_lsn.max(lsn);
        pos = frame_end;
    }
    max_lsn
}

pub const DEFAULT_WAL_ARCHIVE_MAX_SEGMENTS: usize = 4096;
pub const DEFAULT_WAL_ARCHIVE_MAX_BYTES: u64 = 512 * 1024 * 1024;

pub fn wal_archive_max_segments() -> usize {
    std::env::var("TRAJECTDB_WAL_ARCHIVE_MAX_SEGMENTS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n >= 1)
        .unwrap_or(DEFAULT_WAL_ARCHIVE_MAX_SEGMENTS)
}

pub fn wal_archive_max_bytes() -> u64 {
    std::env::var("TRAJECTDB_WAL_ARCHIVE_MAX_BYTES")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&n| n >= 1)
        .unwrap_or(DEFAULT_WAL_ARCHIVE_MAX_BYTES)
}

impl WriteAheadLog {
    /// Atomic multi-type batch append: encodes heterogeneous `(WalRecordType, payload)` frames
    /// into ONE contiguous buffer (single `write_frames` call + single fsync when `force_sync` or
    /// `sync_mode` requires it), rolling back `file_size` and `next_lsn` completely on ANY write,
    /// sync, or injected fault error. Returns `(first_lsn, last_lsn)`.
    pub(crate) fn append_records_atomic(
        &mut self,
        records: &[(WalRecordType, &[u8])],
        force_sync: bool,
    ) -> Result<(u64, u64)> {
        if records.is_empty() {
            return Ok((self.last_lsn(), self.last_lsn()));
        }
        self.check_no_sync_fault()?;
        #[cfg(test)]
        if let Some(fail_rt) = FAIL_NEXT_APPEND_OF.get()
            && records.iter().any(|(rt, _)| *rt == fail_rt)
        {
            FAIL_NEXT_APPEND_OF.set(None);
            return Err(std::io::Error::other("injected WAL append failure").into());
        }
        if let Some(ref kr) = self.key_ring {
            refuse_vault_only_frame_sealing(kr)?;
        }
        let start_lsn = self.next_lsn;
        let est_bytes: usize = records.iter().map(|(_, p)| p.len() + 96).sum();
        let mut batch_buf = Vec::with_capacity(est_bytes);

        let mut lsn = start_lsn;
        for &(record_type, payload) in records {
            let sealed_buf: Vec<u8>;
            let stored_payload: &[u8] = if let Some(ref kr) = self.key_ring {
                let aad = wal_frame_aad(lsn, record_type);
                sealed_buf = kr.encrypt(&aad, payload)?;
                &sealed_buf
            } else {
                payload
            };
            let body_len = 8 + 1 + stored_payload.len();
            let body_len_u32 = u32::try_from(body_len)
                .map_err(|_| DbError::Storage("WAL record exceeds u32::MAX".into()))?;
            let hdr_pos = batch_buf.len();
            batch_buf.extend_from_slice(&body_len_u32.to_le_bytes());
            batch_buf.extend_from_slice(&[0u8; 4]);
            let body_start = batch_buf.len();
            batch_buf.extend_from_slice(&lsn.to_le_bytes());
            batch_buf.push(record_type as u8);
            batch_buf.extend_from_slice(stored_payload);
            let checksum = crc32c(&batch_buf[body_start..]);
            batch_buf[hdr_pos + 4..hdr_pos + 8].copy_from_slice(&checksum.to_le_bytes());
            lsn += 1;
        }

        if self.file_size + (batch_buf.len() as u64) > self.max_segment_bytes
            && self.file_size > FILE_HEADER_LEN as u64
        {
            self.rotate()?;
        }

        let prev_size = self.file_size;
        self.write_frames(&batch_buf, prev_size)?;

        let count = records.len() as u64;
        let needs_sync = force_sync
            || match self.sync_mode {
                SyncMode::Always => true,
                SyncMode::EveryN(n) if n > 0 && self.writes_since_sync + count >= n => true,
                _ => false,
            };
        if needs_sync {
            if let Err(e) = self.sync_data_tracked() {
                let _ = self.file.set_len(prev_size);
                let _ = self.file.seek(SeekFrom::Start(prev_size));
                return Err(wal_sync_failed_error(&e));
            }
            self.writes_since_sync = 0;
        } else {
            self.writes_since_sync += count;
        }

        self.file_size = prev_size + batch_buf.len() as u64;
        self.next_lsn = lsn;
        Ok((start_lsn, lsn - 1))
    }
}

fn prune_old_archive_segments(
    archive_dir: &Path,
    max_keep_segments: usize,
    max_keep_bytes: u64,
) -> Result<()> {
    let mut segs = list_wal_segments(archive_dir)?;
    if segs.len() <= 1 {
        return Ok(());
    }
    segs.sort_by_key(|(id, _)| *id);
    let sizes: Vec<u64> = segs
        .iter()
        .map(|(_, p)| fs::metadata(p).map(|m| m.len()).unwrap_or(0))
        .collect();
    let mut remaining_bytes: u64 = sizes.iter().copied().sum();
    let mut remaining_segs: usize = segs.len();
    let mut drop_n: usize = 0;
    while remaining_segs > 1
        && (remaining_segs > max_keep_segments || remaining_bytes > max_keep_bytes)
    {
        remaining_bytes = remaining_bytes.saturating_sub(sizes[drop_n]);
        remaining_segs -= 1;
        drop_n += 1;
    }
    if drop_n == 0 {
        return Ok(());
    }
    let mut idx_map = load_archive_index(archive_dir);
    let mut max_pruned_lsn = load_archive_pruned_lsn(archive_dir)?;
    let mut to_remove: Vec<PathBuf> = Vec::with_capacity(drop_n);

    // 1. Compute exact new `max_pruned_lsn` FIRST (reading segment headers if missing from ARCHIVE_INDEX)
    for (id, p) in segs.into_iter().take(drop_n) {
        let seg_max = match idx_map.remove(&id) {
            Some((_, mx)) => mx,
            None => scan_segment_max_lsn(&p),
        };
        max_pruned_lsn = max_pruned_lsn.max(seg_max);
        to_remove.push(p);
    }

    // 2. Crash-safe ordering: durably persist `ARCHIVE_PRUNED_LSN` and compacted `ARCHIVE_INDEX` BEFORE unlinking!
    if max_pruned_lsn > 0 {
        StagedPruningWatermark::new(archive_dir, max_pruned_lsn)?.publish()?;
    }
    if !to_remove.is_empty() {
        let mut lines = String::new();
        let mut entries: Vec<(u64, (u64, u64))> = idx_map.into_iter().collect();
        entries.sort_by_key(|(id, _)| *id);
        for (id, (mn, mx)) in entries {
            lines.push_str(&format!("{id},{mn},{mx}\n"));
        }
        let tmp = archive_dir.join("ARCHIVE_INDEX.tmp");
        let dst = archive_dir.join("ARCHIVE_INDEX");
        {
            let mut f = File::create(&tmp)?;
            f.write_all(lines.as_bytes())?;
            f.sync_data()?;
        }
        fs::rename(&tmp, &dst)?;
        crate::storage::kernel_io::sync_dir(archive_dir)?;

        // 3. Watermark & index are durably persisted — NOW unlink pruned segments!
        for p in to_remove {
            let _ = fs::remove_file(p);
        }
    }
    Ok(())
}

/// Inspect records through `target_lsn`, rejecting a pruned archive. To
/// inspect a partial tail, use [`read_available_wal_history_up_to_with_keyring`].
/// Exact recovery separately verifies continuity, including flush markers.
pub fn read_wal_history_up_to(data_dir: &Path, target_lsn: u64) -> Result<Vec<WalEntry>> {
    read_wal_history_up_to_with_key(data_dir, target_lsn, None)
}

pub fn read_wal_history_up_to_with_key(
    data_dir: &Path,
    target_lsn: u64,
    encryption_key: Option<&[u8; 32]>,
) -> Result<Vec<WalEntry>> {
    read_wal_history_up_to_with_keyring(
        data_dir,
        target_lsn,
        KeyRing::from_optional_key(encryption_key.copied()).as_ref(),
    )
}

pub fn read_wal_history_up_to_with_keyring(
    data_dir: &Path,
    target_lsn: u64,
    key_ring: Option<&KeyRing>,
) -> Result<Vec<WalEntry>> {
    // Preserve the public range readers' contract: consumers requiring a complete
    // log must never silently receive only a post-pruning tail.
    let archive_dir = data_dir.join("wal_archive");
    if archive_dir.try_exists()? {
        let pruned_lsn = load_archive_pruned_lsn(&archive_dir)?;
        if pruned_lsn > 0 {
            return Err(DbError::Storage(format!(
                "PITR unavailable: WAL history pruned up to LSN {pruned_lsn}"
            )));
        }
    }
    read_available_wal_history_up_to_with_keyring(data_dir, target_lsn, key_ring)
}

/// Explicitly inspect remaining, readable non-marker records in LSN order.
/// This can return a partial history and does not establish recoverability.
pub fn read_available_wal_history_up_to_with_keyring(
    data_dir: &Path,
    target_lsn: u64,
    key_ring: Option<&KeyRing>,
) -> Result<Vec<WalEntry>> {
    let mut entries = read_wal_history(data_dir, target_lsn, key_ring, false)?;
    // Range reads promise LSN order even when segment IDs no longer reflect it.
    // PITR instead checks continuity in physical order before applying records.
    entries.sort_by_key(|entry| entry.lsn);
    Ok(entries)
}

/// Unlike the range reader, RESTORE PITR requires the exact continuous prefix
/// starting from LSN 1 through `target_lsn` (including flush markers).
pub(crate) fn read_pitr_history(
    data_dir: &Path,
    target_lsn: u64,
    key_ring: Option<&KeyRing>,
) -> Result<Vec<WalEntry>> {
    read_wal_history_from(data_dir, 0, target_lsn, key_ring, true)
}

/// Read the exact continuous WAL tail strictly after `start_after_lsn` through `target_lsn`
/// for base-snapshot-plus-tail PITR after older WAL archive segments have been pruned.
pub(crate) fn read_pitr_history_from(
    data_dir: &Path,
    start_after_lsn: u64,
    target_lsn: u64,
    key_ring: Option<&KeyRing>,
) -> Result<Vec<WalEntry>> {
    if target_lsn < start_after_lsn {
        return Err(DbError::Storage(format!(
            "PITR unavailable: target LSN {target_lsn} precedes PITR base snapshot at LSN {start_after_lsn}"
        )));
    }
    if target_lsn == start_after_lsn {
        return Ok(Vec::new());
    }
    read_wal_history_from(data_dir, start_after_lsn, target_lsn, key_ring, true)
}

fn read_wal_history(
    data_dir: &Path,
    target_lsn: u64,
    key_ring: Option<&KeyRing>,
    require_prefix: bool,
) -> Result<Vec<WalEntry>> {
    read_wal_history_from(data_dir, 0, target_lsn, key_ring, require_prefix)
}

fn read_wal_history_from(
    data_dir: &Path,
    start_after_lsn: u64,
    target_lsn: u64,
    key_ring: Option<&KeyRing>,
    require_prefix: bool,
) -> Result<Vec<WalEntry>> {
    let mut all_paths: Vec<(u64, PathBuf)> = Vec::new();
    // Push active `wal/` files BEFORE `wal_archive/` files so intact active segments win deduplication.
    for sub in ["wal", "wal_archive"] {
        let d = data_dir.join(sub);
        if d.exists() {
            all_paths.extend(list_wal_segments(&d)?);
        }
    }
    all_paths.sort_by_key(|(id, p)| {
        let is_archive = p
            .parent()
            .and_then(|d| d.file_name())
            .and_then(|n| n.to_str())
            == Some("wal_archive");
        (*id, is_archive)
    });
    all_paths.dedup_by_key(|(id, _)| *id);
    if require_prefix && all_paths.is_empty() {
        return Err(DbError::Storage("PITR unavailable: no WAL segments".into()));
    }
    // A pruning watermark beyond all surviving records indicates an incomplete source.
    // A stale watermark alone is harmless once the operator has restored the original WAL prefix.
    if require_prefix {
        let pruned = load_archive_pruned_lsn(&data_dir.join("wal_archive"))?;
        if pruned > start_after_lsn
            && pruned > target_lsn
            && !all_paths
                .iter()
                .any(|(_, p)| scan_segment_max_lsn(p) >= pruned)
        {
            return Err(DbError::Storage(format!(
                "PITR unavailable: WAL history pruned up to LSN {pruned}, beyond supplied history"
            )));
        }
    }
    let mut last = start_after_lsn;
    let mut out = Vec::new();
    for (_, path) in all_paths {
        if require_prefix && last == target_lsn {
            break;
        }
        let (entries, _) = read_segment_with_keyring(
            &path,
            false,
            key_ring,
            require_prefix.then_some(target_lsn),
        )?;
        for e in entries {
            if start_after_lsn > 0 && e.lsn <= start_after_lsn {
                continue;
            }
            if require_prefix && e.lsn != last + 1 {
                let pruned = load_archive_pruned_lsn(&data_dir.join("wal_archive"))?;
                return Err(DbError::Storage(format!(
                    "PITR unavailable: expected LSN {}, found {} (archive pruned through LSN {pruned}, target {target_lsn})",
                    last + 1,
                    e.lsn
                )));
            }
            last = e.lsn;
            if e.lsn <= target_lsn && e.record_type != WalRecordType::FlushMarker {
                out.push(e);
            }
        }
    }
    if require_prefix && last != target_lsn {
        return Err(DbError::Storage(format!(
            "PITR unavailable: target LSN {target_lsn} exceeds available WAL ending at LSN {last}"
        )));
    }
    Ok(out)
}

fn wal_segment_path(dir: &Path, id: u64) -> PathBuf {
    dir.join(format!("wal_{id:08}.log"))
}

#[cfg(test)]
std::thread_local! {
    static FAIL_HEADER_AFTER: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    static FAIL_NEXT_APPEND_OF: std::cell::Cell<Option<WalRecordType>> =
        const { std::cell::Cell::new(None) };
}

/// Make the next [`WriteAheadLog::append`] of `record_type` on this thread fail before it
/// writes anything, as a failed write or fsync does after its rollback.
#[cfg(test)]
pub(crate) fn fail_next_append_of(record_type: WalRecordType) {
    FAIL_NEXT_APPEND_OF.set(Some(record_type));
}

fn create_wal_segment(dir: &Path, id: u64) -> Result<(File, u64)> {
    let path = wal_segment_path(dir, id);
    let temp = dir.join(format!(".wal_{id:08}.{}.tmp", crate::model::ids::SpanId::new_random().to_hex()));
    let mut file = OpenOptions::new().create_new(true).read(true).write(true).open(&temp)?;
    let mut published = false;
    let result = (|| -> Result<()> {
        crate::storage::kernel_io::hint_wal_file(&file, 8 * 1024 * 1024, false);
        #[cfg(test)]
        if let Some(bytes) = FAIL_HEADER_AFTER.take() {
            file.write_all(&WAL_MAGIC[..bytes])?;
            return Err(std::io::Error::from(std::io::ErrorKind::StorageFull).into());
        }
        file.write_all(WAL_MAGIC)?;
        file.write_all(&WAL_VERSION.to_le_bytes())?;
        file.sync_all()?;
        let parent = crate::storage::kernel_io::DirSync::open(dir)?;
        if path.try_exists()? {
            return Err(DbError::Storage(format!("WAL segment {} already exists", path.display())));
        }
        fs::rename(&temp, &path)?;
        published = true;
        parent.sync_all()?;
        Ok(())
    })();
    if let Err(err) = result {
        drop(file);
        let _ = fs::remove_file(if published { &path } else { &temp });
        return Err(err);
    }
    Ok((file, FILE_HEADER_LEN as u64))
}

/// List all WAL segment files in `dir` matching `wal_<u64>.log` (created as `wal_{id:08}.log`),
/// sorted ascending by segment ID.
pub fn list_wal_segments(dir: &Path) -> Result<Vec<(u64, PathBuf)>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if let Some(rest) = name.strip_prefix("wal_").and_then(|s| s.strip_suffix(".log"))
            && let Ok(id) = rest.parse::<u64>() {
                out.push((id, entry.path()));
            }
    }
    out.sort_by_key(|(id, _)| *id);
    Ok(out)
}

/// Decode all valid WAL entries from a single segment file without modifying it.
pub fn read_wal_segment_entries(path: &Path) -> Result<Vec<WalEntry>> {
    let (entries, _) = read_and_repair_segment_with_keyring(path, false, None)?;
    Ok(entries)
}

/// `true` when `data_dir` holds a WAL segment file in `wal/` or `wal_archive/`.
pub(crate) fn has_wal_segments(data_dir: &Path) -> Result<bool> {
    for sub in ["wal", "wal_archive"] {
        let dir = data_dir.join(sub);
        if dir.exists() && !list_wal_segments(&dir)?.is_empty() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The highest LSN among the checksum-valid frames at the start of a WAL segment file, as
/// [`scan_segment_max_lsn`] computes it, and whether any of those frames carries an encrypted
/// payload. No payload is decoded.
fn scan_segment_max_lsn_and_encryption(path: &Path) -> (u64, bool) {
    let Ok(raw) = fs::read(path) else {
        return (0, false);
    };
    if raw.len() < FILE_HEADER_LEN || &raw[0..4] != WAL_MAGIC {
        return (0, false);
    }
    let (mut pos, mut max_lsn, mut encrypted) = (FILE_HEADER_LEN, 0u64, false);
    while pos + FRAME_OVERHEAD <= raw.len() {
        let body_len = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
        let expected_crc = u32::from_le_bytes(raw[pos + 4..pos + 8].try_into().unwrap());
        let Some(frame_end) = pos
            .checked_add(FRAME_OVERHEAD)
            .and_then(|v| v.checked_add(body_len))
        else {
            break;
        };
        if body_len < 9 || frame_end > raw.len() {
            break;
        }
        let body = &raw[pos + FRAME_OVERHEAD..frame_end];
        if crc32c(body) != expected_crc {
            break;
        }
        max_lsn = max_lsn.max(u64::from_le_bytes(body[0..8].try_into().unwrap()));
        encrypted |= crate::crypto::aead::is_aead_envelope(&body[9..]);
        pos = frame_end;
    }
    (max_lsn, encrypted)
}

/// Passes the records of the `wal/` and `wal_archive/` segments of `data_dir`, flush markers
/// included, to `visit` one segment at a time in segment order, read without modifying any file,
/// so at most one decoded segment is held in memory. A segment present in both directories is
/// read from `wal/`. Segments whose highest LSN is at or below `skip_through` are not decoded.
/// Callers check continuity and skip a repeated LSN. Does nothing when `data_dir` has no WAL
/// segment files.
///
/// Under a key ring a plaintext frame is refused as a downgrade, except in a segment written
/// before at-rest encryption was enabled: one that is wholly plaintext, older than every `wal/`
/// segment, preceded by no segment that holds an encrypted frame (decoded or not), and whose
/// highest LSN is at or below `plaintext_through`. This is the boundary the `wal_archive/` import of the
/// tape purge ledger applies, bounded by `plaintext_through` so that a caller can require every
/// record above that LSN to be authenticated.
pub(crate) fn visit_wal_segments_above(
    data_dir: &Path,
    skip_through: u64,
    plaintext_through: u64,
    key_ring: Option<&KeyRing>,
    mut visit: impl FnMut(Vec<WalEntry>) -> Result<()>,
) -> Result<()> {
    let mut paths: Vec<(u64, bool, PathBuf)> = Vec::new();
    for (sub, is_archive) in [("wal", false), ("wal_archive", true)] {
        let dir = data_dir.join(sub);
        if dir.exists() {
            paths.extend(
                list_wal_segments(&dir)?
                    .into_iter()
                    .map(|(id, path)| (id, is_archive, path)),
            );
        }
    }
    paths.sort_by_key(|(id, is_archive, _)| (*id, *is_archive));
    paths.dedup_by_key(|(id, _, _)| *id);
    let first_active = paths
        .iter()
        .find(|(_, is_archive, _)| !is_archive)
        .map(|(id, _, _)| *id);
    let mut saw_encrypted = false;
    for (id, _, path) in paths {
        let (max_lsn, encrypted) = scan_segment_max_lsn_and_encryption(&path);
        let after_encrypted = saw_encrypted;
        saw_encrypted |= encrypted;
        if max_lsn != 0 && max_lsn <= skip_through {
            continue;
        }
        let policy = if key_ring.is_some()
            && !after_encrypted
            && max_lsn <= plaintext_through
            && first_active.is_none_or(|active| id < active)
        {
            PlaintextPolicy::AllowWholePlaintextSegment
        } else {
            PlaintextPolicy::RejectWithKeyRing
        };
        let (entries, _, _) =
            read_segment_with_keyring_and_policy(&path, false, key_ring, None, policy)?;
        visit(entries)?;
    }
    Ok(())
}

/// Snapshot `(segment_id, is_archive, path, synced_byte_len)` across `wal/` and `wal_archive/`,
/// deduplicated by segment ID with active `wal/` taking priority. Intended to be captured under
/// the engine write lock after `wal.sync()` so off-lock readers decode a consistent prefix.
pub(crate) fn snapshot_wal_segments(data_dir: &Path) -> Result<Vec<(u64, bool, PathBuf, u64)>> {
    let mut paths: Vec<(u64, bool, PathBuf)> = Vec::new();
    for (sub, is_archive) in [("wal", false), ("wal_archive", true)] {
        let dir = data_dir.join(sub);
        if dir.exists() {
            paths.extend(
                list_wal_segments(&dir)?
                    .into_iter()
                    .map(|(id, path)| (id, is_archive, path)),
            );
        }
    }
    paths.sort_by_key(|(id, is_archive, _)| (*id, *is_archive));
    paths.dedup_by_key(|(id, _, _)| *id);
    let mut out = Vec::with_capacity(paths.len());
    for (id, is_archive, path) in paths {
        let len = match fs::metadata(&path) {
            Ok(m) => m.len(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        out.push((id, is_archive, path, len));
    }
    Ok(out)
}

/// Visit the entries of a previously snapshotted `wal/` + `wal_archive/` segment set without
/// mutating any file. Reads at most each segment's snapshotted byte length so concurrent appends
/// to active WAL segments never surface partial tail frames.
pub(crate) fn visit_wal_segment_snapshot(
    data_dir: &Path,
    snapshot: &[(u64, bool, PathBuf, u64)],
    key_ring: Option<&KeyRing>,
    visit: impl FnMut(Vec<WalEntry>) -> Result<()>,
) -> Result<()> {
    let _ = visit_wal_segment_snapshot_inner(data_dir, snapshot, key_ring, false, visit)?;
    Ok(())
}

/// Like [`visit_wal_segment_snapshot`], skipping unreadable or corrupted WAL segments instead of
/// failing the entire scan. Returns `Ok(true)` when every present segment decoded cleanly and
/// `Ok(false)` when one or more segments were skipped due to read or checksum errors.
pub(crate) fn visit_wal_segment_snapshot_best_effort(
    data_dir: &Path,
    snapshot: &[(u64, bool, PathBuf, u64)],
    key_ring: Option<&KeyRing>,
    visit: impl FnMut(Vec<WalEntry>) -> Result<()>,
) -> Result<bool> {
    visit_wal_segment_snapshot_inner(data_dir, snapshot, key_ring, true, visit)
}

fn visit_wal_segment_snapshot_inner(
    data_dir: &Path,
    snapshot: &[(u64, bool, PathBuf, u64)],
    key_ring: Option<&KeyRing>,
    skip_errors: bool,
    mut visit: impl FnMut(Vec<WalEntry>) -> Result<()>,
) -> Result<bool> {
    let first_active = snapshot
        .iter()
        .find(|(_, is_archive, _, _)| !is_archive)
        .map(|(id, _, _, _)| *id);
    let mut saw_encrypted = false;
    let mut all_clean = true;
    for &(id, is_archive, ref path, snap_len) in snapshot {
        if snap_len < FILE_HEADER_LEN as u64 {
            continue;
        }
        let resolved = match path.try_exists() {
            Ok(true) => path.clone(),
            Ok(false) => {
                if !is_archive
                    && let Some(fname) = path.file_name()
                    && data_dir
                        .join("wal_archive")
                        .join(fname)
                        .try_exists()
                        .unwrap_or(false)
                {
                    data_dir.join("wal_archive").join(fname)
                } else {
                    // Segment was concurrently pruned from `wal_archive/`.
                    continue;
                }
            }
            Err(e) if skip_errors => {
                eprintln!(
                    "[trajectdb] skipping unreadable WAL segment {:?} during owner backfill: {e}",
                    path
                );
                all_clean = false;
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        let (_, encrypted) = scan_segment_max_lsn_and_encryption(&resolved);
        let after_encrypted = saw_encrypted;
        saw_encrypted |= encrypted;
        let policy = if key_ring.is_some()
            && !after_encrypted
            && first_active.is_none_or(|active| id < active)
        {
            PlaintextPolicy::AllowWholePlaintextSegment
        } else {
            PlaintextPolicy::RejectWithKeyRing
        };
        match read_segment_prefix_with_keyring_and_policy(
            &resolved,
            Some(snap_len),
            false,
            key_ring,
            None,
            policy,
        ) {
            Ok((entries, _, _)) => visit(entries)?,
            Err(DbError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) if skip_errors => {
                eprintln!(
                    "[trajectdb] skipping damaged WAL segment {:?} during owner backfill: {e}",
                    resolved
                );
                all_clean = false;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(all_clean)
}

/// A torn body can contain many overlapping candidate frame lengths. Once direct
/// checksum work exceeds a linear budget, index prefix CRCs every 256 bytes so
/// even repetitive payloads do not trigger quadratic hashing during recovery.
struct TailCrcIndex {
    prefixes: Vec<u32>,
    shifts: [[u32; 32]; 32],
}

impl TailCrcIndex {
    const BLOCK: usize = 256;

    fn apply(matrix: &[u32; 32], mut crc: u32) -> u32 {
        let mut out = 0;
        while crc != 0 {
            out ^= matrix[crc.trailing_zeros() as usize];
            crc &= crc - 1;
        }
        out
    }

    fn new(raw: &[u8]) -> Self {
        let mut prefixes = Vec::with_capacity(raw.len() / Self::BLOCK + 1);
        let mut crc = 0;
        prefixes.push(crc);
        for block in raw.as_chunks::<{ Self::BLOCK }>().0 {
            crc = crc32c_append(crc, block);
            prefixes.push(crc);
        }

        // CRC(A || B) = shift(CRC(A), len(B)) XOR CRC(B). Subtract the
        // CRC of a zero byte to get the linear one-byte shift, then square
        // it for each bit of a u32 frame length.
        let mut shifts = [[0; 32]; 32];
        let zero = crc32c(&[0]);
        shifts[0] = std::array::from_fn(|bit| crc32c_append(1 << bit, &[0]) ^ zero);
        for i in 1..shifts.len() {
            let prev = &shifts[i - 1];
            shifts[i] = std::array::from_fn(|bit| Self::apply(prev, prev[bit]));
        }
        Self { prefixes, shifts }
    }

    fn range(&self, raw: &[u8], start: usize, end: usize) -> u32 {
        let prefix = |offset: usize| {
            let block = offset / Self::BLOCK;
            crc32c_append(self.prefixes[block], &raw[block * Self::BLOCK..offset])
        };
        let mut lhs = prefix(start);
        let mut len = end - start;
        while len != 0 {
            lhs = Self::apply(&self.shifts[len.trailing_zeros() as usize], lhs);
            len &= len - 1;
        }
        prefix(end) ^ lhs
    }
}

/// Search only a proposed truncation, without trusting the broken frame's
/// length. The checksum covers the stored body even when its payload is encrypted.
fn later_valid_frame(tail: &[u8], previous_lsn: u64) -> Option<(usize, u64)> {
    let mut checksum_budget = tail.len().saturating_mul(2);
    let mut index = None;
    for (offset, header) in tail.windows(FRAME_OVERHEAD + 9).enumerate().skip(1) {
        let len = u32::from_le_bytes(header[..4].try_into().unwrap()) as usize;
        let start = offset + FRAME_OVERHEAD;
        if len < 9 || len > tail.len() - start || header[FRAME_OVERHEAD + 8] == 0 {
            continue;
        }
        let body = &tail[start..start + len];
        let lsn = u64::from_le_bytes(body[..8].try_into().unwrap());
        if lsn <= previous_lsn {
            continue;
        }
        let expected = u32::from_le_bytes(header[4..8].try_into().unwrap());
        let actual = if len <= TailCrcIndex::BLOCK || len <= checksum_budget {
            checksum_budget = checksum_budget.saturating_sub(len);
            crc32c(body)
        } else {
            index.get_or_insert_with(|| TailCrcIndex::new(tail)).range(tail, start, start + len)
        };
        if actual == expected && WalRecordType::from_u8(body[8]).is_ok() {
            return Some((offset, lsn));
        }
    }
    None
}

fn warn_wal_repair(path: &Path, offset: usize, bytes: u64) {
    eprintln!(
        "[trajectdb-wal] warning: repaired torn tail in {} at offset {offset}, truncated {bytes} bytes",
        path.display()
    );
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PlaintextPolicy {
    /// Strict downgrade protection for active WAL and all post-TDE segments:
    /// reject any plaintext frame whenever a KMS KeyRing is configured.
    RejectWithKeyRing,
    /// Archive-migration mode strictly before the TDE boundary: allow a segment
    /// that is wholly plaintext (pre-TDE) OR wholly encrypted (post-TDE), while
    /// still rejecting mixed plaintext/encrypted frames within the same segment.
    AllowWholePlaintextSegment,
}

fn read_and_repair_segment_with_keyring(
    path: &Path,
    repair_tail: bool,
    key_ring: Option<&KeyRing>,
) -> Result<(Vec<WalEntry>, u64)> {
    read_segment_with_keyring(path, repair_tail, key_ring, None)
}

fn read_segment_with_keyring(
    path: &Path,
    repair_tail: bool,
    key_ring: Option<&KeyRing>,
    stop_at: Option<u64>,
) -> Result<(Vec<WalEntry>, u64)> {
    let (entries, truncated, _) = read_segment_with_keyring_and_policy(
        path,
        repair_tail,
        key_ring,
        stop_at,
        PlaintextPolicy::RejectWithKeyRing,
    )?;
    Ok((entries, truncated))
}

fn read_segment_with_keyring_and_policy(
    path: &Path,
    repair_tail: bool,
    key_ring: Option<&KeyRing>,
    stop_at: Option<u64>,
    plaintext_policy: PlaintextPolicy,
) -> Result<(Vec<WalEntry>, u64, bool)> {
    read_segment_prefix_with_keyring_and_policy(
        path,
        None,
        repair_tail,
        key_ring,
        stop_at,
        plaintext_policy,
    )
}

fn read_segment_prefix_with_keyring_and_policy(
    path: &Path,
    max_bytes: Option<u64>,
    repair_tail: bool,
    key_ring: Option<&KeyRing>,
    stop_at: Option<u64>,
    plaintext_policy: PlaintextPolicy,
) -> Result<(Vec<WalEntry>, u64, bool)> {
    let mut raw = Vec::new();
    {
        let mut f = File::open(path)?;
        match max_bytes {
            Some(cap) => {
                f.take(cap).read_to_end(&mut raw)?;
            }
            None => {
                f.read_to_end(&mut raw)?;
            }
        }
    }
    if raw.len() < FILE_HEADER_LEN {
        if repair_tail {
            let truncated = raw.len() as u64;
            let mut f = OpenOptions::new().write(true).truncate(true).open(path)?;
            f.write_all(WAL_MAGIC)?;
            f.write_all(&WAL_VERSION.to_le_bytes())?;
            f.sync_data()?;
            warn_wal_repair(path, 0, truncated);
            return Ok((Vec::new(), truncated, false));
        }
        // Older versions published the filename before writing the header. A short
        // header cannot contain a WAL frame. Never repair a historical frame in place.
        return Ok((Vec::new(), 0, false));
    }
    if &raw[0..4] != WAL_MAGIC {
        return Err(DbError::Corruption(format!("bad WAL magic in {:?}", path)));
    }
    let version = u32::from_le_bytes(raw[4..8].try_into().unwrap());
    if version != WAL_VERSION {
        return Err(DbError::Corruption(format!(
            "unsupported WAL version {version} in {:?}",
            path
        )));
    }

    let mut entries = Vec::new();
    let mut pos = FILE_HEADER_LEN;
    let mut valid_end = pos;
    let mut seg_saw_encrypted = false;
    let mut seg_saw_plaintext = false;

    while pos < raw.len() {
        let all_zero_tail = raw[pos..].iter().all(|&b| b == 0);
        if pos + FRAME_OVERHEAD > raw.len() {
            if repair_tail {
                break;
            }
            return Err(DbError::Corruption(format!(
                "truncated WAL frame header in {:?} at byte {pos}",
                path
            )));
        }
        let body_len = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
        let expected_crc = u32::from_le_bytes(raw[pos + 4..pos + 8].try_into().unwrap());
        let frame_end_opt = pos
            .checked_add(FRAME_OVERHEAD)
            .and_then(|v| v.checked_add(body_len));
        let reaches_eof = frame_end_opt.is_none_or(|end| end >= raw.len());
        if body_len < 9 || frame_end_opt.is_none_or(|end| end > raw.len()) {
            if repair_tail && (reaches_eof || all_zero_tail) {
                break;
            }
            return Err(DbError::Corruption(format!(
                "mid-segment WAL frame length corruption in {:?} at byte {pos} (body_len={body_len}, file_len={})",
                path,
                raw.len()
            )));
        }
        let frame_end = frame_end_opt.unwrap();
        let body = &raw[pos + FRAME_OVERHEAD..frame_end];
        let actual_crc = crc32c(body);
        if actual_crc != expected_crc {
            if repair_tail && (frame_end >= raw.len() || all_zero_tail) {
                break;
            }
            return Err(DbError::Corruption(format!(
                "mid-segment WAL CRC32C corruption in {:?} at byte {pos} (frame_end={frame_end} < file_len={}); refusing to silently truncate committed entries",
                path,
                raw.len()
            )));
        }
        let lsn = u64::from_le_bytes(body[0..8].try_into().unwrap());
        let record_type = match WalRecordType::from_u8(body[8]) {
            Ok(rt) => rt,
            Err(e) => {
                if repair_tail && (frame_end >= raw.len() || all_zero_tail) {
                    break;
                }
                return Err(e);
            }
        };
        let raw_payload = &body[9..];
        let payload = if let Some(kr) = key_ring {
            if crate::crypto::aead::is_aead_envelope(raw_payload) {
                if seg_saw_plaintext {
                    return Err(DbError::Corruption(format!(
                        "mixed plaintext and encrypted WAL frames in {} at LSN {lsn}",
                        path.display()
                    )));
                }
                seg_saw_encrypted = true;
                let aad = wal_frame_aad(lsn, record_type);
                kr.decrypt(&aad, raw_payload)?
            } else {
                if plaintext_policy == PlaintextPolicy::RejectWithKeyRing || seg_saw_encrypted {
                    return Err(DbError::Corruption(format!(
                        "plaintext WAL frame at LSN {lsn} rejected while KMS KeyRing is configured (downgrade protection)"
                    )));
                }
                seg_saw_plaintext = true;
                raw_payload.to_vec()
            }
        } else if crate::crypto::aead::is_aead_envelope(raw_payload) {
            return Err(DbError::Corruption(
                "WAL record is AEAD-encrypted but no KMS KeyRing was configured".into(),
            ));
        } else {
            raw_payload.to_vec()
        };
        entries.push(WalEntry {
            lsn,
            record_type,
            payload,
        });
        pos = frame_end;
        valid_end = pos;
        // A corrupt or incomplete suffix cannot affect an earlier target.
        if stop_at == Some(lsn) {
            return Ok((entries, 0, seg_saw_encrypted));
        }
    }

    let truncated = (raw.len() - valid_end) as u64;
    if truncated > 0 {
        if repair_tail {
            let previous_lsn = entries.last().map_or(0, |entry| entry.lsn);
            if let Some((offset, lsn)) = later_valid_frame(&raw[valid_end..], previous_lsn) {
                return Err(DbError::Corruption(format!(
                    "WAL corruption in {} at byte {valid_end}: valid frame at byte {} with LSN {lsn}; refusing to truncate committed entries",
                    path.display(), valid_end + offset
                )));
            }
            let f = OpenOptions::new().write(true).open(path)?;
            f.set_len(valid_end as u64)?;
            f.sync_data()?;
            warn_wal_repair(path, valid_end, truncated);
        } else {
            return Err(DbError::Corruption(format!(
                "corrupted historical WAL segment {:?} at byte {valid_end}",
                path
            )));
        }
    }

    Ok((entries, truncated, seg_saw_encrypted))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A failed fsync is never retried: the failing write gets an ambiguous `Unavailable`
    /// error and every later append, batch, sync and rotation is refused without touching the
    /// file. Reopening the WAL (a restart) runs recovery and accepts writes again.
    #[test]
    fn failed_fsync_latches_the_wal_until_reopen() {
        let dir = std::env::temp_dir()
            .join(format!("wal-sync-fault-{}", crate::model::ids::SpanId::new_random().to_hex()))
            .join("wal");
        let (mut wal, _, _) = WriteAheadLog::open(&dir, 1 << 20, SyncMode::Always).unwrap();
        assert_eq!(wal.append(WalRecordType::Span, b"before").unwrap(), 1);

        wal.fail_next_sync_for_test();
        let err = wal
            .append_batch(WalRecordType::Span, &[b"a".to_vec(), b"b".to_vec()])
            .unwrap_err();
        assert_eq!(err.error_code(), "ERR_UNAVAILABLE", "{err}");
        assert!(err.is_ambiguous(), "{err}");
        assert_eq!(err.retry_after_ms(), Some(WAL_SYNC_FAULT_RETRY_MS));
        assert!(wal.sync_fault());

        let size_after_fault = fs::metadata(wal_segment_path(&dir, 1)).unwrap().len();
        for attempt in [
            wal.append(WalRecordType::Span, b"later").map(|_| ()),
            wal.append_batch(WalRecordType::Span, &[b"later".to_vec()]).map(|_| ()),
            wal.sync(),
            wal.rotate(),
        ] {
            let err = attempt.unwrap_err();
            assert_eq!(err.error_code(), "ERR_UNAVAILABLE", "{err}");
            assert!(!err.is_ambiguous(), "a refused write never reached the WAL: {err}");
        }
        assert_eq!(
            fs::metadata(wal_segment_path(&dir, 1)).unwrap().len(),
            size_after_fault,
            "a latched WAL must not write"
        );
        drop(wal);

        let (mut wal, entries, _) = WriteAheadLog::open(&dir, 1 << 20, SyncMode::Always).unwrap();
        assert!(!wal.sync_fault());
        assert!(entries.iter().any(|e| e.payload == b"before"));
        assert!(wal.append(WalRecordType::Span, b"after restart").is_ok());
        let _ = fs::remove_dir_all(dir.parent().unwrap());
    }

    /// A frame write that fails on a full disk and rolls back cleanly keeps its I/O class and
    /// leaves the WAL usable. Any other write error latches the WAL like a failed fsync, and so
    /// does a failed rollback, even on a full disk: the partial frame left behind would sit in
    /// front of every later write, and recovery truncates at the first torn frame.
    #[test]
    fn failed_frame_write_latches_unless_a_full_disk_rolled_back() {
        let root = std::env::temp_dir().join(format!(
            "wal-write-fault-{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let dir = root.join("wal");
        let segment_len = || fs::metadata(wal_segment_path(&dir, 1)).unwrap().len();
        let (mut wal, _, _) = WriteAheadLog::open(&dir, 1 << 20, SyncMode::Always).unwrap();
        assert_eq!(wal.append(WalRecordType::Span, b"before").unwrap(), 1);

        // Full disk, clean rollback: an I/O error, no latch, no partial frame left.
        let clean_len = segment_len();
        wal.fail_next_write_for_test(std::io::ErrorKind::StorageFull, false);
        let err = wal
            .append_batch(WalRecordType::Span, &[b"full-a".to_vec(), b"full-b".to_vec()])
            .unwrap_err();
        assert!(
            matches!(&err, DbError::Io(e) if e.kind() == std::io::ErrorKind::StorageFull),
            "{err}"
        );
        assert!(!wal.sync_fault());
        assert_eq!(segment_len(), clean_len);
        assert_eq!(wal.append(WalRecordType::Span, b"after-full").unwrap(), 2);

        // Another write error latches even after a clean rollback.
        wal.fail_next_write_for_test(std::io::ErrorKind::Other, false);
        let err = wal.append(WalRecordType::Span, b"eio").unwrap_err();
        assert_eq!(err.error_code(), "ERR_UNAVAILABLE", "{err}");
        assert!(err.is_ambiguous(), "{err}");
        assert!(wal.sync_fault());
        let refused = wal.append(WalRecordType::Span, b"later").unwrap_err();
        assert!(!refused.is_ambiguous(), "{refused}");
        drop(wal);

        // A failed rollback latches even on a full disk, and the torn frame stays on disk.
        let (mut wal, entries, _) = WriteAheadLog::open(&dir, 1 << 20, SyncMode::Always).unwrap();
        let payloads: Vec<&[u8]> = entries.iter().map(|e| e.payload.as_slice()).collect();
        assert_eq!(payloads, [b"before".as_slice(), b"after-full".as_slice()]);
        let clean_len = segment_len();
        wal.fail_next_write_for_test(std::io::ErrorKind::StorageFull, true);
        let err = wal.append(WalRecordType::Span, b"torn").unwrap_err();
        assert_eq!(err.error_code(), "ERR_UNAVAILABLE", "{err}");
        assert!(err.is_ambiguous(), "{err}");
        assert!(wal.sync_fault(), "a frame that could not be removed must latch the WAL");
        let torn_len = segment_len();
        assert!(torn_len > clean_len, "the injected partial frame stays in the segment");
        let refused = wal.append(WalRecordType::Span, b"later").unwrap_err();
        assert_eq!(refused.error_code(), "ERR_UNAVAILABLE", "{refused}");
        assert_eq!(segment_len(), torn_len, "a latched WAL must not append after a torn frame");
        drop(wal);

        // Restart: recovery removes the torn tail and keeps every acknowledged write.
        let (mut wal, entries, report) =
            WriteAheadLog::open(&dir, 1 << 20, SyncMode::Always).unwrap();
        assert!(report.truncated_corrupt_tail_bytes > 0);
        let payloads: Vec<&[u8]> = entries.iter().map(|e| e.payload.as_slice()).collect();
        assert_eq!(payloads, [b"before".as_slice(), b"after-full".as_slice()]);
        assert!(!wal.sync_fault());
        assert!(wal.append(WalRecordType::Span, b"after restart").is_ok());
        drop(wal);
        let _ = fs::remove_dir_all(root);
    }

    /// A WAL under a vault-only key ring refuses appends with an error that names the cause and
    /// writes nothing. While a replicated entry is applied the append fails as before, with the
    /// error a missing master key has always given, so apply keeps halting on it instead of
    /// recording a skippable refusal. A master key restored into the shared ring ends the refusal.
    #[test]
    fn vault_only_ring_refuses_appends_with_a_named_error() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_wal_vault_only_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let ring = KeyRing::new_named_vault_only();
        let (mut wal, _, _) = WriteAheadLog::open_with_keyring(
            &dir,
            1 << 20,
            SyncMode::Always,
            Some(ring.clone()),
        )
        .unwrap();
        let size_before = wal.file_size;
        match wal.append(WalRecordType::Span, b"payload") {
            Err(DbError::PermissionDenied(msg)) => assert_eq!(msg, VAULT_ONLY_WAL_REFUSAL),
            other => panic!("a vault-only ring must refuse the append by name: {other:?}"),
        }
        match wal.append_batch(WalRecordType::Span, &[b"a".to_vec(), b"b".to_vec()]) {
            Err(DbError::PermissionDenied(msg)) => assert_eq!(msg, VAULT_ONLY_WAL_REFUSAL),
            other => panic!("a vault-only ring must refuse the batch by name: {other:?}"),
        }
        {
            let _apply = crate::engine::ReplicatedApplyGuard::enter(0);
            match wal.append(WalRecordType::Span, b"payload") {
                Err(DbError::Corruption(msg)) => {
                    assert!(msg.contains("active KMS key missing or locked"), "{msg}")
                }
                other => panic!("replicated apply must keep the earlier error: {other:?}"),
            }
        }
        assert_eq!(wal.file_size, size_before, "a refused append writes nothing");
        assert_eq!(wal.last_lsn(), 0);

        ring.restore_master_key(1, [9; 32]).unwrap();
        let lsn = wal.append(WalRecordType::Span, b"payload").unwrap();
        assert_eq!(lsn, 1, "a ring with a master key seals the append");
        drop(wal);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tra119_index_matches_direct_crc_for_unaligned_ranges() {
        let raw: Vec<u8> = (0..100_000).map(|i| (i * 37 % 251) as u8).collect();
        let index = TailCrcIndex::new(&raw);
        for start in [0, 1, 127, 255, 256, 257, 4097] {
            for len in [9, 251, 256, 701, 32_000, 65_537, raw.len() - start] {
                assert_eq!(index.range(&raw, start, start + len), crc32c(&raw[start..start + len]));
            }
        }
    }

    #[test]
    fn tra241_failed_header_does_not_advance_rotation_or_publish_a_file() {
        for mode in ["checkpoint", "append", "batch"] {
            let root = std::env::temp_dir().join(format!(
                "tra241-{}", crate::model::ids::SpanId::new_random().to_hex()
            ));
            let dir = root.join("wal");
            FAIL_HEADER_AFTER.set(Some(0));
            assert!(WriteAheadLog::open(&dir, 65536, SyncMode::Always).is_err());
            assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
            let (mut wal, _, _) = WriteAheadLog::open(&dir, 65536, SyncMode::Always).unwrap();
            let large = vec![7u8; 65536];
            assert_eq!(wal.append(WalRecordType::Span, &large).unwrap(), 1);
            let rotate = |w: &mut WriteAheadLog| -> Result<()> {
                match mode {
                    "checkpoint" => { w.checkpoint_and_prune(0)?; }
                    "append" => { w.append(WalRecordType::Span, b"retry")?; }
                    _ => { w.append_batch(WalRecordType::Span, &[b"retry".to_vec()])?; }
                }
                Ok(())
            };
            for failed_after in [0, 4] {
                FAIL_HEADER_AFTER.set(Some(failed_after));
                let e = rotate(&mut wal).unwrap_err();
                assert!(matches!(e, DbError::Io(e) if e.kind() == std::io::ErrorKind::StorageFull));
                assert_eq!(wal.segment_id, 1);
                assert_eq!(wal.last_lsn(), 1);
                assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
            }
            rotate(&mut wal).unwrap();
            assert_eq!(wal.segment_id, 2);
            drop(wal);
            let (mut wal, entries, _) = WriteAheadLog::open(&dir, 65536, SyncMode::Always).unwrap();
            assert_eq!(entries.len(), 2);
            assert_eq!(entries[0].payload, large);
            if mode != "checkpoint" {
                assert_eq!(entries[1].payload, b"retry");
            }
            assert_eq!(wal.checkpoint_and_prune(2).unwrap(), 2);
            drop(wal);
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn tra60_archive_would_prune_counts_every_wal_segment_the_checkpoint_archives() {
        let root = std::env::temp_dir().join(format!(
            "tra60-would-prune-{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let dir = root.join("wal");
        let (mut wal, _, _) = WriteAheadLog::open(&dir, 65536, SyncMode::Always).unwrap();
        let large = vec![7u8; 65536];
        assert_eq!(wal.append(WalRecordType::Span, &large).unwrap(), 1);
        assert_eq!(wal.append(WalRecordType::Span, b"second").unwrap(), 2);
        // The second append rotated: two `wal/` segments and no archive yet. The next
        // checkpoint archives both, so a one-segment cap must report a prune. Counting only
        // the active segment reported none here.
        assert_eq!(list_wal_segments(&dir).unwrap().len(), 2);
        assert!(wal.archive_would_prune_with_caps(1, u64::MAX));
        assert!(!wal.archive_would_prune_with_caps(2, u64::MAX));

        assert_eq!(wal.checkpoint_and_prune(2).unwrap(), 2);
        assert_eq!(list_wal_segments(&root.join("wal_archive")).unwrap().len(), 2);
        assert_eq!(list_wal_segments(&dir).unwrap().len(), 1);
        // Archived segments count as well, by number and by bytes.
        assert!(wal.archive_would_prune_with_caps(2, u64::MAX));
        assert!(!wal.archive_would_prune_with_caps(3, u64::MAX));
        assert!(wal.archive_would_prune_with_caps(usize::MAX, 1));
        drop(wal);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn tra241_first_encryption_rotation_failure_keeps_plaintext_wal_replayable() {
        use crate::{DbConfig, Span, SpanId, TraceId, TrajectDb};
        let dir = std::env::temp_dir().join(format!("tra241-tde-{}", SpanId::new_random().to_hex()));
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let trace_id = TraceId::new_random();
        let span = || Span { trace_id, span_id: SpanId::new_random(), ..Span::default() };
        db.ingest_spans(vec![span()]).unwrap();
        let before = list_wal_segments(&dir.join("wal")).unwrap();
        FAIL_HEADER_AFTER.set(Some(4));
        assert!(db.rotate_encryption_key(1, [17; 32]).is_err());
        assert_eq!(list_wal_segments(&dir.join("wal")).unwrap(), before);
        assert!(!db.has_key_ring());
        db.ingest_spans(vec![span()]).unwrap();
        drop(db);
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        assert_eq!(db.get_trace_spans(&trace_id).unwrap().len(), 2);
        db.rotate_encryption_key(1, [17; 32]).unwrap();
        db.ingest_spans(vec![span()]).unwrap();
        drop(db);
        let mut cfg = DbConfig::new(&dir);
        cfg.key_ring = Some(KeyRing::new(1, [17; 32]));
        let db = TrajectDb::open(cfg).unwrap();
        assert_eq!(db.get_trace_spans(&trace_id).unwrap().len(), 3);
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_wal_crash_recovery_torn_tail() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_wal_test_{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        {
            let (mut wal, recovered, _) =
                WriteAheadLog::open(&dir, 1024 * 1024, SyncMode::Always).unwrap();
            assert!(recovered.is_empty());
            assert_eq!(wal.append(WalRecordType::Span, b"span-one").unwrap(), 1);
            assert_eq!(wal.append(WalRecordType::Span, b"span-two").unwrap(), 2);
        }
        // Simulate power-loss torn write at the tail
        let seg_path = dir.join("wal_00000001.log");
        {
            let mut f = OpenOptions::new().append(true).open(&seg_path).unwrap();
            f.write_all(&[0xFF, 0x00, 0x00, 0x00, 0xDE, 0xAD, 0xBE]).unwrap();
        }
        let (mut wal2, recovered, report) =
            WriteAheadLog::open(&dir, 1024 * 1024, SyncMode::Always).unwrap();
        assert_eq!(recovered.len(), 2);
        assert_eq!(report.truncated_corrupt_tail_bytes, 7);
        assert_eq!(recovered[0].payload, b"span-one");
        assert_eq!(recovered[1].payload, b"span-two");
        assert_eq!(wal2.append(WalRecordType::EvalPut, b"score-1").unwrap(), 3);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_fast_forward_lsn_monotonic_and_saturating() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_wal_ff_test_{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let (mut wal, recovered, _) =
            WriteAheadLog::open(&dir, 1024 * 1024, SyncMode::Always).unwrap();
        assert!(recovered.is_empty());
        assert_eq!(wal.last_lsn(), 0);

        // Fast-forward raises next_lsn strictly past floor_lsn
        wal.fast_forward_lsn(10_000);
        assert_eq!(wal.last_lsn(), 10_000);
        assert_eq!(wal.append(WalRecordType::Span, b"post-ff-1").unwrap(), 10_001);
        assert_eq!(wal.last_lsn(), 10_001);

        // Calling fast_forward_lsn with a lower floor is a strict no-op
        wal.fast_forward_lsn(500);
        assert_eq!(wal.last_lsn(), 10_001);
        assert_eq!(wal.append(WalRecordType::Span, b"post-ff-2").unwrap(), 10_002);

        // Saturates cleanly at u64::MAX without overflow panic
        wal.fast_forward_lsn(u64::MAX);
        assert_eq!(wal.last_lsn(), u64::MAX - 1);

        let _ = fs::remove_dir_all(&dir);
    }
}
