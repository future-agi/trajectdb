//! Durable outbound log for cross-region WAN replication.
//!
//! Every local span change queued for WAN peers is appended here, and the append is synced to
//! disk before the write that produced it is acknowledged. Each peer reads the log from its own
//! cursor, so a restart or a long peer outage does not lose queued records. Retention is
//! bounded by the stream: a peer that falls further behind than the retention cap is marked as
//! needing a full resync and stops holding log space, the way PostgreSQL invalidates a
//! replication slot past `max_slot_wal_keep_size`.
//!
//! On disk the log is a directory of segment files named `<first_seq>.twol`. A segment starts
//! with a 32-byte header: magic `TWOL01`, version, flags, first sequence number, first logical
//! byte offset and a CRC32C of those fields. Frames follow as `len u32 | crc32c u32 | payload`,
//! where the payload is the canonical JSON of one [`WanWalRecord`], sealed with the key ring
//! when one is configured. A torn frame at the end of the last segment is cut off at open, and
//! so is a newest segment whose header a crash left incomplete (it can hold no record).
//! Whole segments are deleted once every record in them is no longer retained. A plaintext log
//! is sealed in place when a key ring is installed later ([`WanOutboundLog::install_key_ring`]).
//!
//! Without a directory the log is held in memory with the same sequence and offset rules.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::codec::json;
use crate::crypto::aead::KeyRing;
use crate::crypto::crc32c::crc32c;
use crate::error::{DbError, Result};

use super::geo_replication::WanWalRecord;

const SEGMENT_MAGIC: &[u8; 6] = b"TWOL01";
const SEGMENT_VERSION: u8 = 1;
const SEGMENT_FLAG_ENCRYPTED: u8 = 0x01;
const SEGMENT_HEADER_LEN: u64 = 32;
const FRAME_HEADER_LEN: u64 = 8;
const SEGMENT_SUFFIX: &str = ".twol";
/// Suffix of the temporary file a segment is rewritten into before it replaces the segment.
const REWRITE_SUFFIX: &str = ".sealing";
const LOG_AEAD_AAD: &[u8] = b"trajectdb-twol01-record-v1";
const MAX_READ_HINTS: usize = 16;

/// Largest encoded record accepted in one frame (64 MiB), checked before allocation.
pub const MAX_WAN_LOG_RECORD_BYTES: usize = 64 * 1024 * 1024;
/// Segment size after which the next append starts a new segment file (16 MiB).
pub const DEFAULT_WAN_LOG_SEGMENT_BYTES: u64 = 16 * 1024 * 1024;

/// One record read back from the outbound log.
#[derive(Debug, Clone)]
pub struct WanLogEntry {
    /// Dense log sequence number.
    pub seq: u64,
    /// Logical byte offset just past this record.
    pub end_offset: u64,
    /// Length of the record's canonical JSON encoding.
    pub json_len: usize,
    pub record: WanWalRecord,
}

struct MemRecord {
    seq: u64,
    end_offset: u64,
    json_len: usize,
    record: WanWalRecord,
}

struct Segment {
    path: PathBuf,
    first_seq: u64,
    first_offset: u64,
    file_len: u64,
}

struct DiskLog {
    dir: PathBuf,
    key_ring: Option<KeyRing>,
    segment_bytes: u64,
    segments: Vec<Segment>,
    /// `(seq, segment first_seq, file position of the frame holding seq)` for recent reads, so a
    /// peer that continues where it stopped does not rescan its segment.
    read_hints: VecDeque<(u64, u64, u64)>,
}

enum Backend {
    Memory(VecDeque<MemRecord>),
    Disk(DiskLog),
}

/// Append-only outbound WAN log with dense sequence numbers and logical byte offsets.
pub struct WanOutboundLog {
    backend: Backend,
    /// Sequence number of the oldest retained record (equals `next_seq` when empty).
    first_seq: u64,
    /// Sequence number the next appended record receives.
    next_seq: u64,
    /// Logical offset where the oldest retained record starts.
    first_offset: u64,
    /// Logical offset just past the newest record.
    end_offset: u64,
    /// Highest record LSN appended or found at open.
    last_lsn: u64,
}

impl WanOutboundLog {
    /// An outbound log held in memory only.
    pub fn in_memory() -> Self {
        Self {
            backend: Backend::Memory(VecDeque::new()),
            first_seq: 1,
            next_seq: 1,
            first_offset: 0,
            end_offset: 0,
            last_lsn: 0,
        }
    }

    /// Open (or create) a durable outbound log in `dir`. When the directory holds no segment,
    /// the first record receives `empty_start_seq` and starts at `empty_start_offset`, so the
    /// numbering continues above any cursor persisted by an earlier run.
    pub fn open_dir(
        dir: &Path,
        key_ring: Option<KeyRing>,
        empty_start_seq: u64,
        empty_start_offset: u64,
    ) -> Result<Self> {
        Self::open_dir_with_segment_bytes(
            dir,
            key_ring,
            empty_start_seq,
            empty_start_offset,
            DEFAULT_WAN_LOG_SEGMENT_BYTES,
        )
    }

    pub(crate) fn open_dir_with_segment_bytes(
        dir: &Path,
        key_ring: Option<KeyRing>,
        empty_start_seq: u64,
        empty_start_offset: u64,
        segment_bytes: u64,
    ) -> Result<Self> {
        ensure_private_dir(dir)?;
        let mut found: Vec<(u64, PathBuf)> = Vec::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if name
                .strip_suffix(REWRITE_SUFFIX)
                .is_some_and(|s| s.ends_with(SEGMENT_SUFFIX))
            {
                // A segment rewrite interrupted before its rename; the segment itself is intact.
                let _ = fs::remove_file(entry.path());
                continue;
            }
            let Some(stem) = name.strip_suffix(SEGMENT_SUFFIX) else {
                continue;
            };
            let Ok(seq) = stem.parse::<u64>() else {
                continue;
            };
            found.push((seq, entry.path()));
        }
        found.sort_by_key(|(seq, _)| *seq);

        let mut segments: Vec<Segment> = Vec::with_capacity(found.len());
        let newest = found.len().checked_sub(1);
        // Name of a newest segment removed as a torn roll; numbering continues from it.
        let mut torn_roll_seq: u64 = 0;
        for (idx, (name_seq, path)) in found.into_iter().enumerate() {
            let (first_seq, first_offset, encrypted, file_len) = match read_segment_header(&path) {
                Ok(h) => h,
                Err(_) if Some(idx) == newest && is_torn_roll(&path) => {
                    // A crash while rolling to a new segment, before its header was synced,
                    // leaves a newest file no longer than a header with an incomplete or
                    // invalid header. Appends only follow a synced header, so the file holds
                    // no record. A bad header in front of frames is corruption and still fails.
                    fs::remove_file(&path)?;
                    sync_dir(dir);
                    torn_roll_seq = name_seq;
                    continue;
                }
                Err(e) => return Err(e),
            };
            if first_seq != name_seq {
                return Err(DbError::Corruption(format!(
                    "WAN outbound log segment '{}' declares first sequence {first_seq}",
                    path.display()
                )));
            }
            check_segment_encryption(encrypted, key_ring.is_some(), &path)?;
            if let Some(prev) = segments.last()
                && (first_seq <= prev.first_seq || first_offset < prev.first_offset)
            {
                return Err(DbError::Corruption(format!(
                    "WAN outbound log segment '{}' does not follow '{}'",
                    path.display(),
                    prev.path.display()
                )));
            }
            segments.push(Segment {
                path,
                first_seq,
                first_offset,
                file_len,
            });
        }

        let start_seq = empty_start_seq.max(torn_roll_seq).max(1);
        let mut log = Self {
            backend: Backend::Memory(VecDeque::new()),
            first_seq: start_seq,
            next_seq: start_seq,
            first_offset: empty_start_offset,
            end_offset: empty_start_offset,
            last_lsn: 0,
        };
        if let Some(last_idx) = segments.len().checked_sub(1) {
            let (count, good_end, last_payload) = {
                let last = &mut segments[last_idx];
                let (count, good_end, last_payload) = scan_frames(&last.path, last.file_len)?;
                if good_end < last.file_len {
                    // A crash during an append leaves a torn frame; those records were never
                    // acknowledged, so cut them off.
                    let f = OpenOptions::new().write(true).open(&last.path)?;
                    f.set_len(good_end)?;
                    f.sync_all()?;
                    last.file_len = good_end;
                }
                (count, good_end, last_payload)
            };
            let last = &segments[last_idx];
            log.first_seq = segments[0].first_seq;
            log.first_offset = segments[0].first_offset;
            log.next_seq = last.first_seq.saturating_add(count);
            log.end_offset = last
                .first_offset
                .saturating_add(good_end.saturating_sub(SEGMENT_HEADER_LEN));
            let payload = match last_payload {
                Some(p) => Some(p),
                None if last_idx > 0 => {
                    let prev = &segments[last_idx - 1];
                    scan_frames(&prev.path, prev.file_len)?.2
                }
                None => None,
            };
            if let Some(p) = payload {
                let rec = decode_payload(&p, key_ring.as_ref())?.1;
                log.last_lsn = rec.lsn;
            }
        }
        log.backend = Backend::Disk(DiskLog {
            dir: dir.to_path_buf(),
            key_ring,
            segment_bytes: segment_bytes.max(SEGMENT_HEADER_LEN + 1),
            segments,
            read_hints: VecDeque::new(),
        });
        Ok(log)
    }

    /// `true` when records are written to disk.
    pub fn is_durable(&self) -> bool {
        matches!(self.backend, Backend::Disk(_))
    }

    pub fn first_seq(&self) -> u64 {
        self.first_seq
    }

    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    pub fn first_offset(&self) -> u64 {
        self.first_offset
    }

    pub fn end_offset(&self) -> u64 {
        self.end_offset
    }

    pub fn last_lsn(&self) -> u64 {
        self.last_lsn
    }

    /// Number of retained records.
    pub fn retained_len(&self) -> u64 {
        self.next_seq.saturating_sub(self.first_seq)
    }

    /// Logical bytes held by retained records.
    pub fn retained_bytes(&self) -> u64 {
        self.end_offset.saturating_sub(self.first_offset)
    }

    /// Append `records` and sync them to disk (durable mode) before returning. Returns the
    /// sequence number of the first appended record. On error nothing is appended.
    pub fn append(&mut self, records: &[WanWalRecord]) -> Result<u64> {
        let first = self.next_seq;
        if records.is_empty() {
            return Ok(first);
        }
        match &mut self.backend {
            Backend::Memory(q) => {
                let mut off = self.end_offset;
                let mut staged = Vec::with_capacity(records.len());
                for (i, rec) in records.iter().enumerate() {
                    let json_len = rec.to_json().to_canonical_string().len();
                    if json_len > MAX_WAN_LOG_RECORD_BYTES {
                        return Err(record_too_large(json_len));
                    }
                    off = off.saturating_add(FRAME_HEADER_LEN + json_len as u64);
                    staged.push(MemRecord {
                        seq: first + i as u64,
                        end_offset: off,
                        json_len,
                        record: rec.clone(),
                    });
                }
                q.extend(staged);
                self.end_offset = off;
            }
            Backend::Disk(d) => {
                let mut buf: Vec<u8> = Vec::new();
                for rec in records {
                    let plain = rec.to_json().to_canonical_string().into_bytes();
                    if plain.len() > MAX_WAN_LOG_RECORD_BYTES {
                        return Err(record_too_large(plain.len()));
                    }
                    let payload = match &d.key_ring {
                        Some(kr) => kr.encrypt(LOG_AEAD_AAD, &plain)?,
                        None => plain,
                    };
                    if payload.len() > MAX_WAN_LOG_RECORD_BYTES {
                        return Err(record_too_large(payload.len()));
                    }
                    let len = u32::try_from(payload.len())
                        .map_err(|_| record_too_large(payload.len()))?;
                    buf.extend_from_slice(&len.to_le_bytes());
                    buf.extend_from_slice(&crc32c(&payload).to_le_bytes());
                    buf.extend_from_slice(&payload);
                }
                d.ensure_active_segment(first, self.end_offset)?;
                let seg = d
                    .segments
                    .last_mut()
                    .ok_or_else(|| DbError::Storage("WAN outbound log has no segment".into()))?;
                let before = seg.file_len;
                let mut f = OpenOptions::new().write(true).open(&seg.path)?;
                let res = f
                    .seek(SeekFrom::Start(before))
                    .and_then(|_| f.write_all(&buf))
                    .and_then(|()| f.sync_data());
                if let Err(e) = res {
                    let _ = f.set_len(before);
                    let _ = f.sync_data();
                    return Err(DbError::Io(e));
                }
                seg.file_len = before + buf.len() as u64;
                self.end_offset = self.end_offset.saturating_add(buf.len() as u64);
            }
        }
        self.next_seq = first + records.len() as u64;
        if let Some(max_lsn) = records.iter().map(|r| r.lsn).max() {
            self.last_lsn = self.last_lsn.max(max_lsn);
        }
        Ok(first)
    }

    /// Read up to `max_records` records starting at `from_seq`. Fails with `NotFound` when
    /// `from_seq` is older than the oldest retained record.
    pub fn read_from(&mut self, from_seq: u64, max_records: usize) -> Result<Vec<WanLogEntry>> {
        if from_seq < self.first_seq {
            return Err(DbError::NotFound(format!(
                "WAN outbound log no longer holds sequence {from_seq} (oldest retained is {})",
                self.first_seq
            )));
        }
        if from_seq >= self.next_seq || max_records == 0 {
            return Ok(Vec::new());
        }
        let next_seq = self.next_seq;
        match &mut self.backend {
            Backend::Memory(q) => {
                let base = q.front().map(|r| r.seq).unwrap_or(next_seq);
                let start = usize::try_from(from_seq.saturating_sub(base)).unwrap_or(usize::MAX);
                Ok(q.iter()
                    .skip(start)
                    .take(max_records)
                    .map(|r| WanLogEntry {
                        seq: r.seq,
                        end_offset: r.end_offset,
                        json_len: r.json_len,
                        record: r.record.clone(),
                    })
                    .collect())
            }
            Backend::Disk(d) => d.read(from_seq, max_records, next_seq),
        }
    }

    /// Release every record with a sequence number below `seq`. On disk only whole segments are
    /// removed, so a few older records can stay until their segment is fully released.
    pub fn truncate_before(&mut self, seq: u64) -> Result<()> {
        let seq = seq.min(self.next_seq);
        if seq <= self.first_seq {
            return Ok(());
        }
        let (next_seq, end_offset) = (self.next_seq, self.end_offset);
        match &mut self.backend {
            Backend::Memory(q) => {
                while let Some(front) = q.front() {
                    if front.seq >= seq {
                        break;
                    }
                    self.first_offset = front.end_offset;
                    q.pop_front();
                }
                self.first_seq = q.front().map(|r| r.seq).unwrap_or(next_seq);
                if q.is_empty() {
                    self.first_offset = end_offset;
                }
            }
            Backend::Disk(d) => {
                d.remove_leading_segments(next_seq, end_offset, |seg_end_seq, _| seg_end_seq <= seq)?;
                let (seg_first_seq, seg_first_offset) = d
                    .segments
                    .first()
                    .map(|s| (s.first_seq, s.first_offset))
                    .unwrap_or((next_seq, end_offset));
                self.first_seq = seg_first_seq;
                self.first_offset = seg_first_offset;
            }
        }
        Ok(())
    }

    /// Release the oldest records until at most `max_bytes` logical bytes stay retained (whole
    /// segments on disk).
    pub fn trim_to_bytes(&mut self, max_bytes: u64) -> Result<()> {
        if self.retained_bytes() <= max_bytes {
            return Ok(());
        }
        let (next_seq, end_offset) = (self.next_seq, self.end_offset);
        match &mut self.backend {
            Backend::Memory(q) => {
                while let Some(front) = q.front() {
                    if end_offset.saturating_sub(self.first_offset) <= max_bytes {
                        break;
                    }
                    self.first_offset = front.end_offset;
                    q.pop_front();
                }
                self.first_seq = q.front().map(|r| r.seq).unwrap_or(next_seq);
                if q.is_empty() {
                    self.first_offset = end_offset;
                }
            }
            Backend::Disk(d) => {
                let mut retained = self.end_offset.saturating_sub(self.first_offset);
                d.remove_leading_segments(next_seq, end_offset, |_, seg_end_offset| {
                    if retained <= max_bytes {
                        return false;
                    }
                    retained = end_offset.saturating_sub(seg_end_offset);
                    true
                })?;
                let (seg_first_seq, seg_first_offset) = d
                    .segments
                    .first()
                    .map(|s| (s.first_seq, s.first_offset))
                    .unwrap_or((next_seq, end_offset));
                self.first_seq = seg_first_seq;
                self.first_offset = seg_first_offset;
            }
        }
        Ok(())
    }

    /// Seal a plaintext durable log with `key_ring`, for example when TDE is turned on at
    /// runtime. Every retained segment is rewritten sealed into a temporary file, synced and
    /// renamed over the segment, then the directory is synced; every later append is sealed.
    ///
    /// Sealed frames are longer than plaintext ones, so the logical offsets of the retained
    /// records move. The returned map gives the new end offset of each sequence in
    /// `offsets_for` that is still retained (`first_seq - 1` maps to the unchanged first
    /// offset). Returns `None` and changes nothing when the log is in memory or already sealed.
    /// After an error some segments can be sealed and others not; the log then refuses to open
    /// under either setting, like the other stores after a failed TDE upgrade.
    pub fn install_key_ring(
        &mut self,
        key_ring: KeyRing,
        offsets_for: &[u64],
    ) -> Result<Option<HashMap<u64, u64>>> {
        let (first_seq, next_seq, first_offset) = (self.first_seq, self.next_seq, self.first_offset);
        let Backend::Disk(d) = &mut self.backend else {
            return Ok(None);
        };
        if d.key_ring.is_some() {
            return Ok(None);
        }
        let wanted: HashSet<u64> = offsets_for.iter().copied().collect();
        let mut moved: HashMap<u64, u64> = HashMap::new();
        if let Some(before_first) = first_seq.checked_sub(1)
            && wanted.contains(&before_first)
        {
            moved.insert(before_first, first_offset);
        }
        let mut offset = first_offset;
        for idx in 0..d.segments.len() {
            let (path, seg_first_seq, file_len) = {
                let s = &d.segments[idx];
                (s.path.clone(), s.first_seq, s.file_len)
            };
            let seg_end_seq = d
                .segments
                .get(idx + 1)
                .map(|n| n.first_seq)
                .unwrap_or(next_seq);
            let expected = seg_end_seq.saturating_sub(seg_first_seq);
            let payloads = read_segment_payloads(&path, file_len)?;
            if payloads.len() as u64 != expected {
                return Err(DbError::Corruption(format!(
                    "WAN outbound log segment '{}' holds {} records where {expected} were expected",
                    path.display(),
                    payloads.len()
                )));
            }
            let seg_first_offset = offset;
            let mut buf: Vec<u8> = Vec::with_capacity(
                usize::try_from(file_len).unwrap_or(0).saturating_add(payloads.len() * 64),
            );
            buf.extend_from_slice(&encode_segment_header(
                seg_first_seq,
                seg_first_offset,
                SEGMENT_FLAG_ENCRYPTED,
            ));
            for (i, plain) in payloads.iter().enumerate() {
                let sealed = key_ring.encrypt(LOG_AEAD_AAD, plain)?;
                if sealed.len() > MAX_WAN_LOG_RECORD_BYTES {
                    return Err(record_too_large(sealed.len()));
                }
                let len =
                    u32::try_from(sealed.len()).map_err(|_| record_too_large(sealed.len()))?;
                buf.extend_from_slice(&len.to_le_bytes());
                buf.extend_from_slice(&crc32c(&sealed).to_le_bytes());
                buf.extend_from_slice(&sealed);
                offset = offset.saturating_add(FRAME_HEADER_LEN + sealed.len() as u64);
                let seq = seg_first_seq + i as u64;
                if wanted.contains(&seq) {
                    moved.insert(seq, offset);
                }
            }
            replace_file_synced(&path, &buf)?;
            let s = &mut d.segments[idx];
            s.first_offset = seg_first_offset;
            s.file_len = buf.len() as u64;
        }
        sync_dir(&d.dir);
        d.key_ring = Some(key_ring);
        d.read_hints.clear();
        self.end_offset = offset;
        Ok(Some(moved))
    }

    /// Replace every retained record matching `should_scrub` with the replacement returned by
    /// `make_replacement`, keeping dense sequence numbers continuous and rewriting affected
    /// durable segments atomically on disk.
    ///
    /// Returns `Ok(None)` without rewriting anything when no retained record matches. Otherwise
    /// returns `Ok(Some((scrubbed_count, moved_offsets)))`, where `moved_offsets` maps each
    /// retained sequence in `offsets_for` (and `first_seq - 1`) to its updated logical end offset.
    pub fn scrub_records(
        &mut self,
        offsets_for: &[u64],
        mut should_scrub: impl FnMut(&WanWalRecord) -> bool,
        mut make_replacement: impl FnMut(&WanWalRecord) -> WanWalRecord,
    ) -> Result<Option<(usize, HashMap<u64, u64>)>> {
        let (first_seq, next_seq, first_offset) =
            (self.first_seq, self.next_seq, self.first_offset);
        let wanted: HashSet<u64> = offsets_for.iter().copied().collect();
        match &mut self.backend {
            Backend::Memory(q) => {
                let mut scrubbed = 0usize;
                for r in q.iter_mut() {
                    if should_scrub(&r.record) {
                        let repl = make_replacement(&r.record);
                        let json_len = repl.to_json().to_canonical_string().len();
                        if json_len > MAX_WAN_LOG_RECORD_BYTES {
                            return Err(record_too_large(json_len));
                        }
                        r.record = repl;
                        r.json_len = json_len;
                        scrubbed += 1;
                    }
                }
                if scrubbed == 0 {
                    return Ok(None);
                }
                let mut moved: HashMap<u64, u64> = HashMap::new();
                if let Some(before_first) = first_seq.checked_sub(1)
                    && wanted.contains(&before_first)
                {
                    moved.insert(before_first, first_offset);
                }
                let mut offset = first_offset;
                for r in q.iter_mut() {
                    offset = offset.saturating_add(FRAME_HEADER_LEN + r.json_len as u64);
                    r.end_offset = offset;
                    if wanted.contains(&r.seq) {
                        moved.insert(r.seq, offset);
                    }
                }
                self.end_offset = offset;
                Ok(Some((scrubbed, moved)))
            }
            Backend::Disk(d) => {
                if d.segments.is_empty() {
                    return Ok(None);
                }
                let flags = if d.key_ring.is_some() {
                    SEGMENT_FLAG_ENCRYPTED
                } else {
                    0
                };
                let mut scrubbed = 0usize;
                let mut any_rewritten = false;
                let mut moved: HashMap<u64, u64> = HashMap::new();
                if let Some(before_first) = first_seq.checked_sub(1)
                    && wanted.contains(&before_first)
                {
                    moved.insert(before_first, first_offset);
                }
                let mut offset = first_offset;
                for idx in 0..d.segments.len() {
                    let (path, seg_first_seq, orig_first_offset, file_len) = {
                        let s = &d.segments[idx];
                        (s.path.clone(), s.first_seq, s.first_offset, s.file_len)
                    };
                    let seg_end_seq = d
                        .segments
                        .get(idx + 1)
                        .map(|n| n.first_seq)
                        .unwrap_or(next_seq);
                    let expected = seg_end_seq.saturating_sub(seg_first_seq);
                    let payloads = read_segment_payloads(&path, file_len)?;
                    if payloads.len() as u64 != expected {
                        return Err(DbError::Corruption(format!(
                            "WAN outbound log segment '{}' holds {} records where {expected} were expected",
                            path.display(),
                            payloads.len()
                        )));
                    }
                    let mut seg_changed = false;
                    let mut out_payloads: Vec<Vec<u8>> = Vec::with_capacity(payloads.len());
                    for raw_payload in payloads {
                        let (_, rec) = decode_payload(&raw_payload, d.key_ring.as_ref())?;
                        if should_scrub(&rec) {
                            let repl = make_replacement(&rec);
                            let plain = repl.to_json().to_canonical_string().into_bytes();
                            if plain.len() > MAX_WAN_LOG_RECORD_BYTES {
                                return Err(record_too_large(plain.len()));
                            }
                            let sealed = match &d.key_ring {
                                Some(kr) => kr.encrypt(LOG_AEAD_AAD, &plain)?,
                                None => plain,
                            };
                            if sealed.len() > MAX_WAN_LOG_RECORD_BYTES {
                                return Err(record_too_large(sealed.len()));
                            }
                            out_payloads.push(sealed);
                            seg_changed = true;
                            scrubbed += 1;
                        } else {
                            out_payloads.push(raw_payload);
                        }
                    }
                    let seg_first_offset = offset;
                    let header_shifted = seg_first_offset != orig_first_offset;
                    if seg_changed || header_shifted {
                        let mut buf: Vec<u8> =
                            Vec::with_capacity(usize::try_from(file_len).unwrap_or(0));
                        buf.extend_from_slice(&encode_segment_header(
                            seg_first_seq,
                            seg_first_offset,
                            flags,
                        ));
                        for (i, payload) in out_payloads.iter().enumerate() {
                            let len = u32::try_from(payload.len())
                                .map_err(|_| record_too_large(payload.len()))?;
                            buf.extend_from_slice(&len.to_le_bytes());
                            buf.extend_from_slice(&crc32c(payload).to_le_bytes());
                            buf.extend_from_slice(payload);
                            offset = offset.saturating_add(FRAME_HEADER_LEN + payload.len() as u64);
                            let seq = seg_first_seq + i as u64;
                            if wanted.contains(&seq) {
                                moved.insert(seq, offset);
                            }
                        }
                        replace_file_synced(&path, &buf)?;
                        let s = &mut d.segments[idx];
                        s.first_offset = seg_first_offset;
                        s.file_len = buf.len() as u64;
                        any_rewritten = true;
                    } else {
                        for (i, payload) in out_payloads.iter().enumerate() {
                            offset = offset.saturating_add(FRAME_HEADER_LEN + payload.len() as u64);
                            let seq = seg_first_seq + i as u64;
                            if wanted.contains(&seq) {
                                moved.insert(seq, offset);
                            }
                        }
                    }
                }
                if scrubbed == 0 {
                    return Ok(None);
                }
                if any_rewritten {
                    sync_dir(&d.dir);
                    d.read_hints.clear();
                }
                self.end_offset = offset;
                Ok(Some((scrubbed, moved)))
            }
        }
    }
}

impl DiskLog {
    /// Make sure the last segment can take the next append, starting a new segment when it is
    /// full or when no segment exists.
    fn ensure_active_segment(&mut self, next_seq: u64, end_offset: u64) -> Result<()> {
        let needs_new = match self.segments.last() {
            None => true,
            Some(seg) => seg.file_len >= self.segment_bytes && seg.file_len > SEGMENT_HEADER_LEN,
        };
        if !needs_new {
            return Ok(());
        }
        let path = self.dir.join(format!("{next_seq:020}{SEGMENT_SUFFIX}"));
        let flags = if self.key_ring.is_some() {
            SEGMENT_FLAG_ENCRYPTED
        } else {
            0
        };
        let header = encode_segment_header(next_seq, end_offset, flags);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&path)?;
        if let Err(e) = f.write_all(&header).and_then(|()| f.sync_all()) {
            drop(f);
            let _ = fs::remove_file(&path);
            return Err(DbError::Io(e));
        }
        sync_dir(&self.dir);
        self.segments.push(Segment {
            path,
            first_seq: next_seq,
            first_offset: end_offset,
            file_len: SEGMENT_HEADER_LEN,
        });
        Ok(())
    }

    /// Remove segments from the front while `release(segment_end_seq, segment_end_offset)`
    /// returns `true`. A segment whose file cannot be removed stays in place.
    fn remove_leading_segments(
        &mut self,
        log_next_seq: u64,
        log_end_offset: u64,
        mut release: impl FnMut(u64, u64) -> bool,
    ) -> Result<()> {
        let mut removed_any = false;
        while let Some(first) = self.segments.first() {
            let (seg_end_seq, seg_end_offset) = self
                .segments
                .get(1)
                .map(|s| (s.first_seq, s.first_offset))
                .unwrap_or((log_next_seq, log_end_offset));
            if !release(seg_end_seq, seg_end_offset) {
                break;
            }
            if let Err(e) = fs::remove_file(&first.path)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                eprintln!(
                    "[trajectdb] WAN outbound log: could not remove segment '{}': {e}",
                    first.path.display()
                );
                break;
            }
            let gone = self.segments.remove(0);
            self.read_hints.retain(|h| h.1 != gone.first_seq);
            removed_any = true;
        }
        if removed_any {
            sync_dir(&self.dir);
        }
        Ok(())
    }

    fn read(&mut self, from_seq: u64, max_records: usize, log_next_seq: u64) -> Result<Vec<WanLogEntry>> {
        let mut out: Vec<WanLogEntry> = Vec::new();
        let mut seq = from_seq;
        let Some(mut idx) = self.segments.iter().rposition(|s| s.first_seq <= seq) else {
            return Err(DbError::NotFound(format!(
                "WAN outbound log has no segment holding sequence {seq}"
            )));
        };
        while out.len() < max_records && seq < log_next_seq && idx < self.segments.len() {
            let (path, seg_first_seq, seg_first_offset, file_len) = {
                let s = &self.segments[idx];
                (s.path.clone(), s.first_seq, s.first_offset, s.file_len)
            };
            let seg_end_seq = self
                .segments
                .get(idx + 1)
                .map(|n| n.first_seq)
                .unwrap_or(log_next_seq);
            if seq >= seg_end_seq {
                idx += 1;
                continue;
            }
            let hint = self
                .read_hints
                .iter()
                .find(|h| h.0 == seq && h.1 == seg_first_seq)
                .map(|h| h.2);
            let (mut cur, mut pos) = match hint {
                Some(p) => (seq, p),
                None => (seg_first_seq, SEGMENT_HEADER_LEN),
            };
            let mut file = BufReader::new(File::open(&path)?);
            file.seek(SeekFrom::Start(pos))?;
            while cur < seq {
                let (len, _) = read_frame_header(&mut file, pos, file_len, &path)?;
                file.seek_relative(len as i64)?;
                pos += FRAME_HEADER_LEN + len;
                cur += 1;
            }
            while out.len() < max_records && cur < seg_end_seq {
                let (len, crc) = read_frame_header(&mut file, pos, file_len, &path)?;
                let mut payload = vec![0u8; len as usize];
                file.read_exact(&mut payload)?;
                if crc32c(&payload) != crc {
                    return Err(DbError::Corruption(format!(
                        "WAN outbound log segment '{}': CRC32C mismatch at sequence {cur}",
                        path.display()
                    )));
                }
                let (json_len, record) = decode_payload(&payload, self.key_ring.as_ref())?;
                pos += FRAME_HEADER_LEN + len;
                out.push(WanLogEntry {
                    seq: cur,
                    end_offset: seg_first_offset.saturating_add(pos - SEGMENT_HEADER_LEN),
                    json_len,
                    record,
                });
                cur += 1;
            }
            seq = cur;
            if cur < seg_end_seq {
                self.read_hints.retain(|h| h.0 != cur);
                if self.read_hints.len() >= MAX_READ_HINTS {
                    self.read_hints.pop_front();
                }
                self.read_hints.push_back((cur, seg_first_seq, pos));
            }
            idx += 1;
        }
        Ok(out)
    }
}

fn record_too_large(len: usize) -> DbError {
    DbError::PayloadTooLarge(format!(
        "WAN outbound record of {len} bytes exceeds the {MAX_WAN_LOG_RECORD_BYTES} byte limit"
    ))
}

fn encode_segment_header(first_seq: u64, first_offset: u64, flags: u8) -> [u8; 32] {
    let mut h = [0u8; 32];
    h[0..6].copy_from_slice(SEGMENT_MAGIC);
    h[6] = SEGMENT_VERSION;
    h[7] = flags;
    h[8..16].copy_from_slice(&first_seq.to_le_bytes());
    h[16..24].copy_from_slice(&first_offset.to_le_bytes());
    let crc = crc32c(&h[0..24]);
    h[24..28].copy_from_slice(&crc.to_le_bytes());
    h
}

/// Returns `(first_seq, first_offset, encrypted, file_len)`.
fn read_segment_header(path: &Path) -> Result<(u64, u64, bool, u64)> {
    let md = fs::symlink_metadata(path)?;
    if md.file_type().is_symlink() || !md.is_file() {
        return Err(DbError::InvalidArgument(format!(
            "WAN outbound log segment '{}' is not a regular file",
            path.display()
        )));
    }
    let file_len = md.len();
    if file_len < SEGMENT_HEADER_LEN {
        return Err(DbError::Corruption(format!(
            "WAN outbound log segment '{}' is shorter than its header",
            path.display()
        )));
    }
    let mut h = [0u8; 32];
    File::open(path)?.read_exact(&mut h)?;
    if &h[0..6] != SEGMENT_MAGIC {
        return Err(DbError::Corruption(format!(
            "WAN outbound log segment '{}' has the wrong magic",
            path.display()
        )));
    }
    if h[6] != SEGMENT_VERSION {
        return Err(DbError::Corruption(format!(
            "WAN outbound log segment '{}' has unsupported version {}",
            path.display(),
            h[6]
        )));
    }
    if h[7] & !SEGMENT_FLAG_ENCRYPTED != 0 {
        return Err(DbError::Corruption(format!(
            "WAN outbound log segment '{}' has unknown flags 0x{:02x}",
            path.display(),
            h[7]
        )));
    }
    let stored_crc = u32::from_le_bytes([h[24], h[25], h[26], h[27]]);
    if crc32c(&h[0..24]) != stored_crc {
        return Err(DbError::Corruption(format!(
            "WAN outbound log segment '{}' header CRC32C mismatch",
            path.display()
        )));
    }
    let mut seq = [0u8; 8];
    seq.copy_from_slice(&h[8..16]);
    let mut off = [0u8; 8];
    off.copy_from_slice(&h[16..24]);
    Ok((
        u64::from_le_bytes(seq),
        u64::from_le_bytes(off),
        h[7] & SEGMENT_FLAG_ENCRYPTED != 0,
        file_len,
    ))
}

fn check_segment_encryption(encrypted: bool, have_key_ring: bool, path: &Path) -> Result<()> {
    match (encrypted, have_key_ring) {
        (true, false) => Err(DbError::PermissionDenied(format!(
            "WAN outbound log segment '{}' is encrypted; the key ring is required to open it",
            path.display()
        ))),
        (false, true) => Err(DbError::PermissionDenied(format!(
            "WAN outbound log segment '{}' is unencrypted while a key ring is active; refusing to read plaintext replication records",
            path.display()
        ))),
        _ => Ok(()),
    }
}

/// Read one frame header at `pos`, checking it fits in the segment.
fn read_frame_header(
    file: &mut BufReader<File>,
    pos: u64,
    file_len: u64,
    path: &Path,
) -> Result<(u64, u32)> {
    if pos + FRAME_HEADER_LEN > file_len {
        return Err(DbError::Corruption(format!(
            "WAN outbound log segment '{}' ends inside a frame header at byte {pos}",
            path.display()
        )));
    }
    let mut hdr = [0u8; 8];
    file.read_exact(&mut hdr)?;
    let len = u64::from(u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]));
    let crc = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    if len > MAX_WAN_LOG_RECORD_BYTES as u64 || pos + FRAME_HEADER_LEN + len > file_len {
        return Err(DbError::Corruption(format!(
            "WAN outbound log segment '{}' has an invalid frame length {len} at byte {pos}",
            path.display()
        )));
    }
    Ok((len, crc))
}

/// Scan every frame of a segment. Returns `(complete frames, end of the last complete frame,
/// payload of the last complete frame)`. Stops at the first torn or corrupt frame.
fn scan_frames(path: &Path, file_len: u64) -> Result<(u64, u64, Option<Vec<u8>>)> {
    let mut file = BufReader::new(File::open(path)?);
    file.seek(SeekFrom::Start(SEGMENT_HEADER_LEN))?;
    let mut pos = SEGMENT_HEADER_LEN;
    let mut count = 0u64;
    let mut last: Option<Vec<u8>> = None;
    loop {
        if pos + FRAME_HEADER_LEN > file_len {
            break;
        }
        let mut hdr = [0u8; 8];
        if file.read_exact(&mut hdr).is_err() {
            break;
        }
        let len = u64::from(u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]));
        let crc = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        if len > MAX_WAN_LOG_RECORD_BYTES as u64 || pos + FRAME_HEADER_LEN + len > file_len {
            break;
        }
        let mut payload = vec![0u8; len as usize];
        if file.read_exact(&mut payload).is_err() || crc32c(&payload) != crc {
            break;
        }
        pos += FRAME_HEADER_LEN + len;
        count += 1;
        last = Some(payload);
    }
    Ok((count, pos, last))
}

/// Every frame payload of a segment, in order. Fails on a torn or corrupt frame.
fn read_segment_payloads(path: &Path, file_len: u64) -> Result<Vec<Vec<u8>>> {
    let mut file = BufReader::new(File::open(path)?);
    file.seek(SeekFrom::Start(SEGMENT_HEADER_LEN))?;
    let mut pos = SEGMENT_HEADER_LEN;
    let mut out: Vec<Vec<u8>> = Vec::new();
    while pos < file_len {
        let (len, crc) = read_frame_header(&mut file, pos, file_len, path)?;
        let mut payload = vec![0u8; len as usize];
        file.read_exact(&mut payload)?;
        if crc32c(&payload) != crc {
            return Err(DbError::Corruption(format!(
                "WAN outbound log segment '{}': CRC32C mismatch at byte {pos}",
                path.display()
            )));
        }
        pos += FRAME_HEADER_LEN + len;
        out.push(payload);
    }
    Ok(out)
}

/// Replace `path` with `bytes`: write a new owner-only file next to it, sync it and rename it
/// over `path`. The caller syncs the directory.
fn replace_file_synced(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut tmp_name = path.as_os_str().to_os_string();
    tmp_name.push(REWRITE_SUFFIX);
    let tmp = PathBuf::from(tmp_name);
    let _ = fs::remove_file(&tmp);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let res = opts
        .open(&tmp)
        .and_then(|mut f| {
            f.write_all(bytes)?;
            f.sync_all()
        })
        .and_then(|()| fs::rename(&tmp, path));
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(DbError::Io(e));
    }
    Ok(())
}

/// `true` when `path` is a regular file no longer than a segment header: what a crash leaves
/// when it interrupts the creation of a new segment before the header is synced.
fn is_torn_roll(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .is_ok_and(|md| md.file_type().is_file() && md.len() <= SEGMENT_HEADER_LEN)
}

/// Unseal and parse one frame payload. Returns `(canonical JSON length, record)`.
fn decode_payload(payload: &[u8], key_ring: Option<&KeyRing>) -> Result<(usize, WanWalRecord)> {
    let plain = match key_ring {
        Some(kr) => kr.decrypt(LOG_AEAD_AAD, payload)?,
        None => payload.to_vec(),
    };
    let text = std::str::from_utf8(&plain)
        .map_err(|_| DbError::Corruption("WAN outbound log record is not valid UTF-8".into()))?;
    let value = json::parse(text)?;
    Ok((plain.len(), WanWalRecord::from_json(&value)?))
}

fn ensure_private_dir(dir: &Path) -> Result<()> {
    if let Ok(md) = fs::symlink_metadata(dir) {
        if md.file_type().is_symlink() {
            return Err(DbError::InvalidArgument(format!(
                "refusing to use symlinked WAN outbound log directory '{}'",
                dir.display()
            )));
        }
        if !md.is_dir() {
            return Err(DbError::InvalidArgument(format!(
                "WAN outbound log path '{}' is not a directory",
                dir.display()
            )));
        }
        return Ok(());
    }
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    if let Some(parent) = dir.parent() {
        sync_dir(parent);
    }
    Ok(())
}

fn sync_dir(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::geo_replication::{LwwStamp, RegionId, RegionVectorClock, WanRecordOp};
    use crate::codec::json::JsonValue;
    use std::collections::BTreeMap;

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_wan_log_{label}_{}_{}",
            std::process::id(),
            crate::model::ids::now_unix_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn rec(lsn: u64, pad: usize) -> WanWalRecord {
        let mut row = BTreeMap::new();
        row.insert("v".to_string(), JsonValue::String("x".repeat(pad)));
        WanWalRecord {
            lsn,
            tenant_id: "tenant-a".into(),
            stamp: LwwStamp {
                hlc_ts_ns: 1_700_000_000_000_000_000 + lsn,
                hlc_logical: 0,
                region_id: RegionId::new("us-east-1").unwrap(),
                lsn,
                is_deleted: false,
            },
            vector_clock: RegionVectorClock::new(),
            op: WanRecordOp::TableRowUpsert {
                table: "t".into(),
                pk: format!("k{lsn}"),
                row,
            },
        }
    }

    fn lsns(entries: &[WanLogEntry]) -> Vec<u64> {
        entries.iter().map(|e| e.record.lsn).collect()
    }

    #[test]
    fn memory_log_assigns_dense_sequences_and_offsets() {
        let mut log = WanOutboundLog::in_memory();
        assert!(!log.is_durable());
        assert_eq!(log.append(&[rec(1, 4), rec(2, 4), rec(3, 4)]).unwrap(), 1);
        assert_eq!(log.next_seq(), 4);
        let all = log.read_from(1, 10).unwrap();
        assert_eq!(lsns(&all), vec![1, 2, 3]);
        assert_eq!(all.last().unwrap().end_offset, log.end_offset());
        assert_eq!(lsns(&log.read_from(2, 1).unwrap()), vec![2]);
        log.truncate_before(3).unwrap();
        assert_eq!(log.first_seq(), 3);
        assert_eq!(log.first_offset(), all[1].end_offset);
        assert_eq!(log.retained_len(), 1);
        assert!(matches!(log.read_from(2, 1), Err(DbError::NotFound(_))));
        log.trim_to_bytes(0).unwrap();
        assert_eq!(log.retained_len(), 0);
        assert_eq!(log.first_seq(), log.next_seq());
    }

    #[test]
    fn disk_log_survives_reopen_and_cuts_a_torn_tail() {
        let dir = temp_dir("reopen");
        {
            let mut log = WanOutboundLog::open_dir(&dir, None, 1, 0).unwrap();
            assert!(log.is_durable());
            log.append(&[rec(1, 8), rec(2, 8)]).unwrap();
            log.append(&[rec(3, 8)]).unwrap();
        }
        let seg = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .find(|p| p.extension().and_then(|x| x.to_str()) == Some("twol"))
            .unwrap();
        // A crash in the middle of an append leaves a partial frame behind.
        let mut f = OpenOptions::new().append(true).open(&seg).unwrap();
        f.write_all(&[0x40, 0, 0, 0, 1, 2]).unwrap();
        drop(f);
        let mut log = WanOutboundLog::open_dir(&dir, None, 1, 0).unwrap();
        assert_eq!(log.next_seq(), 4);
        assert_eq!(log.last_lsn(), 3);
        let end_before = log.end_offset();
        assert_eq!(lsns(&log.read_from(1, 10).unwrap()), vec![1, 2, 3]);
        assert_eq!(log.append(&[rec(4, 8)]).unwrap(), 4);
        assert!(log.end_offset() > end_before);
        assert_eq!(lsns(&log.read_from(3, 10).unwrap()), vec![3, 4]);
        drop(log);
        let mut reopened = WanOutboundLog::open_dir(&dir, None, 1, 0).unwrap();
        assert_eq!(lsns(&reopened.read_from(1, 10).unwrap()), vec![1, 2, 3, 4]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn disk_log_releases_whole_segments_only() {
        let dir = temp_dir("segments");
        let mut log =
            WanOutboundLog::open_dir_with_segment_bytes(&dir, None, 1, 0, 200).unwrap();
        for lsn in 1..=6 {
            log.append(&[rec(lsn, 120)]).unwrap();
        }
        let segment_count = || {
            fs::read_dir(&dir)
                .unwrap()
                .filter(|e| {
                    e.as_ref()
                        .ok()
                        .and_then(|e| e.path().extension().map(|x| x == "twol"))
                        .unwrap_or(false)
                })
                .count()
        };
        assert_eq!(segment_count(), 6, "each record exceeds the segment size");
        log.truncate_before(4).unwrap();
        assert_eq!(log.first_seq(), 4);
        assert_eq!(segment_count(), 3);
        // Reads continue across segment boundaries after the release.
        assert_eq!(lsns(&log.read_from(4, 10).unwrap()), vec![4, 5, 6]);
        assert_eq!(lsns(&log.read_from(5, 1).unwrap()), vec![5]);
        assert_eq!(lsns(&log.read_from(6, 1).unwrap()), vec![6]);
        let retained = log.retained_bytes();
        log.trim_to_bytes(retained - 1).unwrap();
        assert_eq!(log.first_seq(), 5);
        drop(log);
        let mut reopened =
            WanOutboundLog::open_dir_with_segment_bytes(&dir, None, 1, 0, 200).unwrap();
        assert_eq!(reopened.first_seq(), 5);
        assert_eq!(reopened.next_seq(), 7);
        assert_eq!(lsns(&reopened.read_from(5, 10).unwrap()), vec![5, 6]);
        // Releasing everything removes the active segment too; the numbering continues.
        reopened.truncate_before(7).unwrap();
        assert_eq!(reopened.retained_len(), 0);
        assert_eq!(reopened.append(&[rec(7, 4)]).unwrap(), 7);
        assert_eq!(lsns(&reopened.read_from(7, 10).unwrap()), vec![7]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_directory_continues_numbering_from_the_given_start() {
        let dir = temp_dir("start");
        let mut log = WanOutboundLog::open_dir(&dir, None, 42, 9_000).unwrap();
        assert_eq!(log.first_seq(), 42);
        assert_eq!(log.append(&[rec(1, 1)]).unwrap(), 42);
        assert!(log.end_offset() > 9_000);
        drop(log);
        let reopened = WanOutboundLog::open_dir(&dir, None, 1, 0).unwrap();
        assert_eq!(reopened.first_seq(), 42);
        assert_eq!(reopened.first_offset(), 9_000);
        assert_eq!(reopened.next_seq(), 43);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn encrypted_segments_need_the_key_ring_and_plaintext_is_refused_under_one() {
        let kr = KeyRing::new(1, [0x5Au8; 32]);
        let dir = temp_dir("sealed");
        {
            let mut log = WanOutboundLog::open_dir(&dir, Some(kr.clone()), 1, 0).unwrap();
            log.append(&[rec(1, 16)]).unwrap();
        }
        let seg = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .find(|p| p.extension().and_then(|x| x.to_str()) == Some("twol"))
            .unwrap();
        let raw = fs::read(&seg).unwrap();
        assert!(
            !raw.windows(8).any(|w| w == b"tenant-a"),
            "sealed segments must not hold plaintext records"
        );
        assert!(matches!(
            WanOutboundLog::open_dir(&dir, None, 1, 0),
            Err(DbError::PermissionDenied(_))
        ));
        let mut log = WanOutboundLog::open_dir(&dir, Some(kr), 1, 0).unwrap();
        assert_eq!(lsns(&log.read_from(1, 10).unwrap()), vec![1]);
        drop(log);

        let plain_dir = temp_dir("plain");
        {
            let mut log = WanOutboundLog::open_dir(&plain_dir, None, 1, 0).unwrap();
            log.append(&[rec(1, 16)]).unwrap();
        }
        assert!(matches!(
            WanOutboundLog::open_dir(&plain_dir, Some(KeyRing::new(1, [0x11u8; 32])), 1, 0),
            Err(DbError::PermissionDenied(_))
        ));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&plain_dir);
    }

    fn segment_files(dir: &Path) -> Vec<PathBuf> {
        fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("twol"))
            .collect()
    }

    #[test]
    fn installing_a_key_ring_seals_retained_plaintext_records() {
        let kr = KeyRing::new(1, [0x3Cu8; 32]);
        let dir = temp_dir("install_ring");
        let mut log =
            WanOutboundLog::open_dir_with_segment_bytes(&dir, None, 1, 0, 200).unwrap();
        for lsn in 1..=4 {
            log.append(&[rec(lsn, 120)]).unwrap();
        }
        log.truncate_before(2).unwrap();
        assert_eq!(log.first_seq(), 2);
        let plain_end = log.end_offset();
        let moved = log
            .install_key_ring(kr.clone(), &[1, 2, 4])
            .unwrap()
            .expect("a plaintext durable log is sealed");
        assert_eq!(moved.get(&1u64), Some(&log.first_offset()));
        assert_eq!(moved.get(&4u64), Some(&log.end_offset()));
        assert!(moved[&2u64] < moved[&4u64]);
        assert!(log.end_offset() > plain_end, "sealed frames are longer");
        assert!(
            log.install_key_ring(kr.clone(), &[4]).unwrap().is_none(),
            "an already sealed log is left as it is"
        );
        for seg in segment_files(&dir) {
            let raw = fs::read(&seg).unwrap();
            assert!(
                !raw.windows(8).any(|w| w == b"tenant-a"),
                "segment '{}' still holds plaintext records",
                seg.display()
            );
        }
        let entries = log.read_from(2, 10).unwrap();
        assert_eq!(lsns(&entries), vec![2, 3, 4]);
        assert_eq!(entries.last().unwrap().end_offset, log.end_offset());
        log.append(&[rec(5, 16)]).unwrap();
        drop(log);
        for seg in segment_files(&dir) {
            assert!(!fs::read(&seg).unwrap().windows(8).any(|w| w == b"tenant-a"));
        }
        // A rewrite interrupted before its rename leaves a temporary file that open removes.
        let stray = dir.join(format!("{:020}{SEGMENT_SUFFIX}{REWRITE_SUFFIX}", 3));
        fs::write(&stray, b"partial").unwrap();
        assert!(matches!(
            WanOutboundLog::open_dir_with_segment_bytes(&dir, None, 1, 0, 200),
            Err(DbError::PermissionDenied(_))
        ));
        let mut reopened =
            WanOutboundLog::open_dir_with_segment_bytes(&dir, Some(kr), 1, 0, 200).unwrap();
        assert!(!stray.exists());
        assert_eq!(lsns(&reopened.read_from(2, 10).unwrap()), vec![2, 3, 4, 5]);
        assert_eq!(reopened.next_seq(), 6);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_memory_log_ignores_a_key_ring_install() {
        let mut log = WanOutboundLog::in_memory();
        log.append(&[rec(1, 4)]).unwrap();
        assert!(log
            .install_key_ring(KeyRing::new(1, [0x21u8; 32]), &[1])
            .unwrap()
            .is_none());
        assert_eq!(lsns(&log.read_from(1, 10).unwrap()), vec![1]);
    }

    #[test]
    fn a_torn_newest_segment_is_removed_at_open_but_a_bad_header_before_frames_fails() {
        let dir = temp_dir("torn_roll");
        {
            let mut log =
                WanOutboundLog::open_dir_with_segment_bytes(&dir, None, 1, 0, 200).unwrap();
            log.append(&[rec(1, 120)]).unwrap();
            log.append(&[rec(2, 120)]).unwrap();
        }
        // A crash while rolling to segment 3 left a file shorter than a header.
        let torn = dir.join(format!("{:020}{SEGMENT_SUFFIX}", 3));
        fs::write(&torn, [0u8; 10]).unwrap();
        let mut log =
            WanOutboundLog::open_dir_with_segment_bytes(&dir, None, 1, 0, 200).unwrap();
        assert!(!torn.exists(), "the torn segment is removed");
        assert_eq!(log.next_seq(), 3);
        assert_eq!(lsns(&log.read_from(1, 10).unwrap()), vec![1, 2]);
        assert_eq!(log.append(&[rec(3, 120)]).unwrap(), 3);
        drop(log);

        // A header-sized file whose header never reached the disk is a torn roll as well.
        let torn = dir.join(format!("{:020}{SEGMENT_SUFFIX}", 4));
        fs::write(&torn, [0u8; 32]).unwrap();
        let log = WanOutboundLog::open_dir_with_segment_bytes(&dir, None, 1, 0, 200).unwrap();
        assert!(!torn.exists());
        assert_eq!(log.next_seq(), 4);
        drop(log);

        // A bad header in front of frames is corruption: open fails and keeps the file.
        let newest = dir.join(format!("{:020}{SEGMENT_SUFFIX}", 3));
        let mut raw = fs::read(&newest).unwrap();
        assert!(raw.len() as u64 > SEGMENT_HEADER_LEN);
        raw[0] ^= 0xFF;
        fs::write(&newest, &raw).unwrap();
        assert!(matches!(
            WanOutboundLog::open_dir_with_segment_bytes(&dir, None, 1, 0, 200),
            Err(DbError::Corruption(_))
        ));
        assert!(newest.exists());

        // With no other segment left, numbering continues from the removed segment.
        let lone = temp_dir("torn_roll_lone");
        fs::create_dir_all(&lone).unwrap();
        fs::write(lone.join(format!("{:020}{SEGMENT_SUFFIX}", 7)), [0u8; 5]).unwrap();
        let log = WanOutboundLog::open_dir(&lone, None, 1, 0).unwrap();
        assert_eq!(log.next_seq(), 7);
        assert!(segment_files(&lone).is_empty());
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&lone);
    }

    #[test]
    fn scrub_records_rewrites_memory_and_disk_segments_and_updates_offsets() {
        let skipped = |r: &WanWalRecord| WanWalRecord {
            lsn: r.lsn,
            tenant_id: r.tenant_id.clone(),
            stamp: r.stamp.clone(),
            vector_clock: RegionVectorClock::new(),
            op: WanRecordOp::Skipped,
        };

        // In-memory log
        let mut mem = WanOutboundLog::in_memory();
        let mut r1 = rec(1, 20);
        r1.tenant_id = "keep-tenant".into();
        let mut r2 = rec(2, 80);
        r2.tenant_id = "erase-secret-marker".into();
        let mut r3 = rec(3, 20);
        r3.tenant_id = "keep-tenant".into();
        mem.append(&[r1.clone(), r2.clone(), r3.clone()]).unwrap();
        let before_end = mem.end_offset();
        let (n, moved) = mem
            .scrub_records(&[0, 1, 2, 3], |r| r.lsn == 2, skipped)
            .unwrap()
            .expect("record 2 matched");
        assert_eq!(n, 1);
        assert!(mem.end_offset() < before_end);
        assert_eq!(moved.get(&3u64), Some(&mem.end_offset()));
        let entries = mem.read_from(1, 10).unwrap();
        assert_eq!(entries.len(), 3);
        assert!(matches!(entries[1].record.op, WanRecordOp::Skipped));
        assert_eq!(entries[2].end_offset, mem.end_offset());

        // Plaintext and encrypted multi-segment durable logs
        for kr in [None, Some(KeyRing::new(1, [0x42u8; 32]))] {
            let label = if kr.is_some() { "scrub_enc" } else { "scrub_plain" };
            let dir = temp_dir(label);
            let mut log =
                WanOutboundLog::open_dir_with_segment_bytes(&dir, kr.clone(), 1, 0, 220).unwrap();
            let mut s1 = rec(1, 120);
            s1.tenant_id = "keep-1".into();
            let mut s2 = rec(2, 120);
            if let WanRecordOp::TableRowUpsert { ref mut row, .. } = s2.op {
                row.insert(
                    "v".into(),
                    JsonValue::String("SENSITIVE_ERASE_PAYLOAD_9876543210".into()),
                );
            }
            let mut s3 = rec(3, 120);
            s3.tenant_id = "keep-3".into();
            log.append(&[s1]).unwrap();
            log.append(&[s2]).unwrap();
            log.append(&[s3]).unwrap();
            assert_eq!(segment_files(&dir).len(), 3);

            assert!(log
                .scrub_records(&[1, 2, 3], |_| false, skipped)
                .unwrap()
                .is_none());

            let (count, moved) = log
                .scrub_records(&[0, 1, 2, 3], |r| r.lsn == 2, skipped)
                .unwrap()
                .expect("record 2 scrubbed");
            assert_eq!(count, 1);
            assert_eq!(moved.get(&0u64), Some(&log.first_offset()));
            assert_eq!(moved.get(&3u64), Some(&log.end_offset()));
            for seg in segment_files(&dir) {
                let raw = fs::read(&seg).unwrap();
                assert!(
                    !raw.windows(24)
                        .any(|w| w == b"SENSITIVE_ERASE_PAYLOAD_"),
                    "scrubbed payload must not remain on disk in {}",
                    seg.display()
                );
            }
            drop(log);

            let mut reopened =
                WanOutboundLog::open_dir_with_segment_bytes(&dir, kr, 1, 0, 220).unwrap();
            assert_eq!(reopened.first_seq(), 1);
            assert_eq!(reopened.next_seq(), 4);
            let entries = reopened.read_from(1, 10).unwrap();
            assert_eq!(entries.len(), 3);
            assert_eq!(entries[0].record.lsn, 1);
            assert!(matches!(entries[1].record.op, WanRecordOp::Skipped));
            assert_eq!(entries[2].record.lsn, 3);
            assert_eq!(entries[2].end_offset, reopened.end_offset());
            let _ = fs::remove_dir_all(&dir);
        }
    }
}
