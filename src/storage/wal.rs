//! Segmented, CRC32C-verified Write-Ahead Log (WAL) with crash recovery and torn-tail repair.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::crypto::aead::KeyRing;
use crate::crypto::crc32c::crc32c;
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
            other => Err(DbError::Corruption(format!("unknown WAL record type {other}"))),
        }
    }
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

pub struct WriteAheadLog {
    dir: PathBuf,
    segment_id: u64,
    file: File,
    file_size: u64,
    max_segment_bytes: u64,
    next_lsn: u64,
    sync_mode: SyncMode,
    writes_since_sync: u64,
    key_ring: Option<KeyRing>,
}

impl WriteAheadLog {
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
                key_ring,
            },
            entries,
            report,
        ))
    }

    pub fn last_lsn(&self) -> u64 {
        self.next_lsn.saturating_sub(1)
    }

    pub fn set_key_ring(&mut self, key_ring: Option<KeyRing>) {
        self.key_ring = key_ring;
    }

    /// Append a record to the WAL and return its assigned monotonic LSN.
    /// On ANY write or fsync failure, truncates back to the exact pre-append offset and rolls back
    /// LSN so a partial frame can NEVER poison subsequent acknowledged writes!
    pub fn append(&mut self, record_type: WalRecordType, payload: &[u8]) -> Result<u64> {
        let lsn = self.next_lsn;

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
        if let Err(e) = self.file.write_all(&frame) {
            let _ = self.file.set_len(prev_size);
            let _ = self.file.seek(SeekFrom::Start(prev_size));
            return Err(e.into());
        }

        let needs_sync = match self.sync_mode {
            SyncMode::Always => true,
            SyncMode::EveryN(n) if n > 0 && self.writes_since_sync + 1 >= n => true,
            _ => false,
        };
        if needs_sync {
            if let Err(e) = self.file.sync_data() {
                let _ = self.file.set_len(prev_size);
                let _ = self.file.seek(SeekFrom::Start(prev_size));
                return Err(e.into());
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
        if let Err(e) = self.file.write_all(&batch_buf) {
            let _ = self.file.set_len(prev_size);
            let _ = self.file.seek(SeekFrom::Start(prev_size));
            return Err(e.into());
        }

        let count = payloads.len() as u64;
        let needs_sync = match self.sync_mode {
            SyncMode::Always => true,
            SyncMode::EveryN(n) if n > 0 && self.writes_since_sync + count >= n => true,
            _ => false,
        };
        if needs_sync {
            if let Err(e) = self.file.sync_data() {
                let _ = self.file.set_len(prev_size);
                let _ = self.file.seek(SeekFrom::Start(prev_size));
                return Err(e.into());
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

    pub fn sync(&mut self) -> Result<()> {
        self.file.sync_data()?;
        self.writes_since_sync = 0;
        Ok(())
    }

    fn rotate(&mut self) -> Result<()> {
        self.file.sync_data()?;
        self.segment_id += 1;
        let (f, sz) = create_wal_segment(&self.dir, self.segment_id)?;
        self.file = f;
        self.file_size = sz;
        self.writes_since_sync = 0;
        Ok(())
    }

    /// Record a flush marker and prune older WAL segments whose data records are strictly <= `flushed_lsn`.
    pub fn checkpoint_and_prune(&mut self, flushed_lsn: u64) -> Result<usize> {
        // Rotate FIRST so the new FlushMarker lands in the fresh segment and the old segment can be pruned!
        self.rotate()?;
        self.append(WalRecordType::FlushMarker, &flushed_lsn.to_le_bytes())?;
        self.sync()?;

        let mut segs = list_wal_segments(&self.dir)?;
        segs.sort_by_key(|(id, _)| *id);
        let mut pruned = 0usize;
        let archive_dir = self.dir.parent().map(|p| p.join("wal_archive"));
        if let Some(ref ad) = archive_dir {
            fs::create_dir_all(ad)?;
        }
        for (id, path) in segs {
            if id >= self.segment_id {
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
                    File::open(&tmp)?.sync_data()?;
                    fs::rename(&tmp, &dst)?;
                    File::open(ad)?.sync_all()?;
                    append_archive_index(ad, id, seg_min, seg_max)?;
                }
                fs::remove_file(&path)?;
                File::open(&self.dir)?.sync_all()?;
                pruned += 1;
            }
        }
        // Bounded archive retention cap (keep 16 most recent archived WAL segments <= 512 MiB
        // for live follower WAL shipping & PITR without leaking multi-GiB dead WAL archives!)
        if let Some(ref ad) = archive_dir {
            prune_old_archive_segments(ad, 16)?;
        }
        Ok(pruned)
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
            if ad.exists() {
                let pruned_lsn = load_archive_pruned_lsn(&ad);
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
                    out.push(e);
                    if out.len() >= limit {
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

fn load_archive_pruned_lsn(archive_dir: &Path) -> u64 {
    let p = archive_dir.join("ARCHIVE_PRUNED_LSN");
    fs::read_to_string(p)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0)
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

fn prune_old_archive_segments(archive_dir: &Path, max_keep: usize) -> Result<()> {
    let mut segs = list_wal_segments(archive_dir)?;
    if segs.len() <= max_keep {
        return Ok(());
    }
    segs.sort_by_key(|(id, _)| *id);
    let drop_n = segs.len() - max_keep;
    let mut idx_map = load_archive_index(archive_dir);
    let mut max_pruned_lsn = load_archive_pruned_lsn(archive_dir);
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
        let p_tmp = archive_dir.join("ARCHIVE_PRUNED_LSN.tmp");
        let p_dst = archive_dir.join("ARCHIVE_PRUNED_LSN");
        {
            let mut f = File::create(&p_tmp)?;
            writeln!(f, "{max_pruned_lsn}")?;
            f.sync_data()?;
        }
        fs::rename(&p_tmp, &p_dst)?;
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
        File::open(archive_dir)?.sync_all()?;

        // 3. Watermark & index are durably persisted — NOW unlink pruned segments!
        for p in to_remove {
            let _ = fs::remove_file(p);
        }
    }
    Ok(())
}

/// Read all WAL entries across `wal_archive/` + `wal/` up to `target_lsn` for Point-in-Time Recovery.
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
    let archive_dir = data_dir.join("wal_archive");
    if archive_dir.exists() {
        let pruned_lsn = load_archive_pruned_lsn(&archive_dir);
        if pruned_lsn > 0 {
            return Err(DbError::Storage(format!(
                "PITR unavailable: WAL history pruned up to LSN {pruned_lsn}"
            )));
        }
    }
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
    let mut out = Vec::new();
    for (_, path) in all_paths {
        let (entries, _) = read_and_repair_segment_with_keyring(&path, false, key_ring)?;
        for e in entries {
            if e.lsn <= target_lsn && e.record_type != WalRecordType::FlushMarker {
                out.push(e);
            }
        }
    }
    out.sort_by_key(|e| e.lsn);
    Ok(out)
}

fn wal_segment_path(dir: &Path, id: u64) -> PathBuf {
    dir.join(format!("wal_{id:08}.log"))
}

fn create_wal_segment(dir: &Path, id: u64) -> Result<(File, u64)> {
    let path = wal_segment_path(dir, id);
    let mut f = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(true)
        .open(path)?;
    // Pre-allocate contiguous NVMe extents on Linux (`fallocate(FALLOC_FL_KEEP_SIZE)`)
    // to eliminate filesystem extent-tree metadata locks during WAL appends!
    crate::storage::kernel_io::hint_wal_file(&f, 8 * 1024 * 1024, false);
    f.write_all(WAL_MAGIC)?;
    f.write_all(&WAL_VERSION.to_le_bytes())?;
    f.sync_data()?;
    File::open(dir)?.sync_all()?;
    Ok((f, FILE_HEADER_LEN as u64))
}

fn list_wal_segments(dir: &Path) -> Result<Vec<(u64, PathBuf)>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if let Some(rest) = name.strip_prefix("wal_").and_then(|s| s.strip_suffix(".log"))
            && let Ok(id) = rest.parse::<u64>() {
                out.push((id, entry.path()));
            }
    }
    Ok(out)
}

fn read_and_repair_segment_with_keyring(
    path: &Path,
    repair_tail: bool,
    key_ring: Option<&KeyRing>,
) -> Result<(Vec<WalEntry>, u64)> {
    let mut raw = Vec::new();
    {
        let mut f = File::open(path)?;
        f.read_to_end(&mut raw)?;
    }
    if raw.len() < FILE_HEADER_LEN {
        if repair_tail {
            let truncated = raw.len() as u64;
            let mut f = OpenOptions::new().write(true).truncate(true).open(path)?;
            f.write_all(WAL_MAGIC)?;
            f.write_all(&WAL_VERSION.to_le_bytes())?;
            f.sync_data()?;
            return Ok((Vec::new(), truncated));
        }
        return Err(DbError::Corruption(format!(
            "WAL segment {:?} shorter than header",
            path
        )));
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
            if !crate::crypto::aead::is_aead_envelope(raw_payload) {
                return Err(DbError::Corruption(format!(
                    "plaintext WAL frame at LSN {lsn} rejected while KMS KeyRing is configured (downgrade protection)"
                )));
            }
            let aad = wal_frame_aad(lsn, record_type);
            kr.decrypt(&aad, raw_payload)?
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
    }

    let truncated = (raw.len() - valid_end) as u64;
    if truncated > 0 {
        if repair_tail {
            let f = OpenOptions::new().write(true).open(path)?;
            f.set_len(valid_end as u64)?;
            f.sync_data()?;
        } else {
            return Err(DbError::Corruption(format!(
                "corrupted historical WAL segment {:?} at byte {valid_end}",
                path
            )));
        }
    }

    Ok((entries, truncated))
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
