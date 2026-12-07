//! Bounded-RAM Spill-to-Disk External Query Operators (`spill`).
//!
//! Pure-Rust, zero-new-crate external execution primitives that prevent OOM on multi-million-group
//! `GROUP BY` and large `ORDER BY` queries:
//! - [`SpillDir`]: Lazily-created per-query temporary directory under `<base_dir>/.spill/` with
//!   guaranteed RAII cleanup on `Drop` (even on error, cancellation, or panic).
//! - [`ExternalMergeSorter`]: Bounded-RAM run generation + LZ4-compressed CRC32C-verified run
//!   files + exact SQL k-way min-heap merge with `OFFSET` / `LIMIT` early-stop.
//! - [`ExternalHashAggregator`]: 16-partition hash-partitioned spill-to-disk aggregation supporting
//!   `COUNT`, `SUM`, `AVG`, `MIN`, `MAX`, `HLL++`, `DDSketch`, `Welford` (`STDDEV`/`VAR`), and
//!   `ANY` — cutting peak working RAM by `16×` while producing 100% identical final aggregates!
//! - [`ExternalGraceHashJoin`]: Adaptive hybrid RAM -> 32-partition BLAKE3 Grace-hash spill join
//!   supporting `INNER`, `LEFT`, `RIGHT`, `FULL`, `SEMI`, and `ANTI` equi-joins with LZ4 framing,
//!   CRC32C verification, and optional KMS AEAD encryption.

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

use crate::cluster::ddsketch::DdSketch;
use crate::cluster::hll::HllSketch;
use crate::codec::json::JsonValue;
use crate::codec::lz4;
use crate::codec::varint;
use crate::crypto::aead::KeyRing;
use crate::crypto::crc32c::crc32c;
use crate::error::{DbError, Result};
use crate::model::ids::now_unix_nanos;

const SPILL_FRAME_MAGIC: &[u8; 4] = b"SPL1";
const DEFAULT_SPILL_PARTITIONS: usize = 16;
const DEFAULT_GRACE_JOIN_PARTITIONS: usize = 32;
const MAX_GRACE_JOIN_PARTITIONS: usize = 64;
const GRACE_JOIN_MAX_FRAME_RAW_BYTES: usize = 4 * 1024 * 1024;
const MAX_SPILL_FRAME_BYTES: usize = 64 * 1024 * 1024;
const MAX_SPILL_VEC_LEN: usize = 16 * 1024 * 1024;
const MAX_MERGE_FAN_IN: usize = 64;

/// Sort specification for one `ORDER BY` key column inside [`ExternalMergeSorter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpillSortSpec {
    pub desc: bool,
    pub nulls_first: bool,
}

/// Canonical SQL total ordering for `JsonValue` matching `executor::compare_json_total`
/// (with `Null` ordered less than all non-`Null` values, exact 64-bit `Int` ordering,
/// `f64::total_cmp`, `Bool`/`String` ordering, and element-wise `Array` ordering).
#[inline]
pub fn cmp_json_total(a: &JsonValue, b: &JsonValue) -> Ordering {
    match (a, b) {
        (JsonValue::Null, JsonValue::Null) => Ordering::Equal,
        (JsonValue::Null, _) => Ordering::Less,
        (_, JsonValue::Null) => Ordering::Greater,
        (JsonValue::Bool(x), JsonValue::Bool(y)) => x.cmp(y),
        (JsonValue::Int(x), JsonValue::Int(y)) => x.cmp(y),
        (JsonValue::Float(x), JsonValue::Float(y)) => x.total_cmp(y),
        (JsonValue::Int(x), JsonValue::Float(y)) => (*x as f64).total_cmp(y),
        (JsonValue::Float(x), JsonValue::Int(y)) => x.total_cmp(&(*y as f64)),
        (JsonValue::String(x), JsonValue::String(y)) => x.cmp(y),
        (JsonValue::Array(xs), JsonValue::Array(ys)) => {
            for (x, y) in xs.iter().zip(ys.iter()) {
                let ord = cmp_json_total(x, y);
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            xs.len().cmp(&ys.len())
        }
        _ => a.to_canonical_string().cmp(&b.to_canonical_string()),
    }
}

/// Canonical SQL comparison for `JsonValue` matching `executor::cmp_json` semantics.
#[inline]
pub fn cmp_json_spill(a: &JsonValue, b: &JsonValue, spec: SpillSortSpec) -> Ordering {
    match (a, b) {
        (JsonValue::Null, JsonValue::Null) => Ordering::Equal,
        (JsonValue::Null, _) => {
            if spec.nulls_first {
                Ordering::Less
            } else {
                Ordering::Greater
            }
        }
        (_, JsonValue::Null) => {
            if spec.nulls_first {
                Ordering::Greater
            } else {
                Ordering::Less
            }
        }
        _ => {
            let base = match (a, b) {
                (JsonValue::Int(x), JsonValue::Int(y)) => x.cmp(y),
                (JsonValue::Float(x), JsonValue::Float(y)) => x.total_cmp(y),
                (JsonValue::Int(x), JsonValue::Float(y)) => (*x as f64).total_cmp(y),
                (JsonValue::Float(x), JsonValue::Int(y)) => x.total_cmp(&(*y as f64)),
                (JsonValue::Bool(x), JsonValue::Bool(y)) => x.cmp(y),
                (JsonValue::String(x), JsonValue::String(y)) => x.cmp(y),
                _ => a.to_canonical_string().cmp(&b.to_canonical_string()),
            };
            if spec.desc {
                base.reverse()
            } else {
                base
            }
        }
    }
}

#[inline]
pub fn cmp_sort_keys(a: &[JsonValue], b: &[JsonValue], specs: &[SpillSortSpec]) -> Ordering {
    for ((va, vb), &spec) in a.iter().zip(b.iter()).zip(specs.iter()) {
        let o = cmp_json_spill(va, vb, spec);
        if o != Ordering::Equal {
            return o;
        }
    }
    Ordering::Equal
}

/// Lazily initialized temporary spill directory with guaranteed RAII cleanup on `Drop`
/// and optional KMS AEAD frame encryption when at-rest encryption is active.
pub struct SpillDir {
    path: PathBuf,
    created: bool,
    key_ring: Option<KeyRing>,
}

impl std::fmt::Debug for SpillDir {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpillDir")
            .field("path", &self.path)
            .field("created", &self.created)
            .field("encrypted", &self.key_ring.is_some())
            .finish()
    }
}

impl SpillDir {
    pub fn new(base_dir: &Path) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, AtomicOrdering::Relaxed);
        let pid = std::process::id();
        let ts = now_unix_nanos();
        let path = base_dir
            .join(".spill")
            .join(format!("q_{pid}_{seq}_{ts}"));
        Self {
            path,
            created: false,
            key_ring: None,
        }
    }

    /// Attach an optional KMS [`KeyRing`] so every spilled frame is AEAD-encrypted on disk.
    pub fn with_key_ring(mut self, key_ring: Option<KeyRing>) -> Self {
        self.key_ring = key_ring;
        self
    }

    pub fn key_ring(&self) -> Option<&KeyRing> {
        self.key_ring.as_ref()
    }

    /// Sweep orphaned `<data_dir>/.spill/q_*` directories left behind by a prior `SIGKILL` / crash.
    /// Intended to be called on `TrajectDb::open` after acquiring the exclusive data-dir lock.
    pub fn sweep_stale_dirs(data_dir: &Path) -> usize {
        let spill_root = data_dir.join(".spill");
        let Ok(entries) = fs::read_dir(&spill_root) else {
            return 0;
        };
        let mut removed = 0usize;
        for entry in entries.flatten() {
            let p = entry.path();
            let is_q = entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.starts_with("q_"));
            if is_q {
                let res = if p.is_dir() {
                    fs::remove_dir_all(&p)
                } else {
                    fs::remove_file(&p)
                };
                if res.is_ok() {
                    removed += 1;
                }
            }
        }
        removed
    }

    pub fn ensure_created(&mut self) -> Result<&Path> {
        if !self.created {
            fs::create_dir_all(&self.path)?;
            self.created = true;
        }
        Ok(&self.path)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for SpillDir {
    fn drop(&mut self) {
        if self.created {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

// ---------------------------------------------------------------------------
// Compact binary JsonValue & LZ4/CRC32C framed spill I/O
// ---------------------------------------------------------------------------

fn encode_json_val(v: &JsonValue, out: &mut Vec<u8>) {
    match v {
        JsonValue::Null => out.push(0),
        JsonValue::Bool(false) => out.push(1),
        JsonValue::Bool(true) => out.push(2),
        JsonValue::Int(i) => {
            out.push(3);
            out.extend_from_slice(&i.to_le_bytes());
        }
        JsonValue::Float(f) => {
            out.push(4);
            out.extend_from_slice(&f.to_bits().to_le_bytes());
        }
        JsonValue::String(s) => {
            out.push(5);
            varint::encode_u64(s.len() as u64, out);
            out.extend_from_slice(s.as_bytes());
        }
        JsonValue::Array(_) | JsonValue::Object(_) => {
            out.push(6);
            let canon = v.to_canonical_string();
            varint::encode_u64(canon.len() as u64, out);
            out.extend_from_slice(canon.as_bytes());
        }
    }
}

fn decode_json_val(buf: &[u8], pos: &mut usize) -> Result<JsonValue> {
    if *pos >= buf.len() {
        return Err(DbError::Corruption("truncated spill JsonValue tag".into()));
    }
    let tag = buf[*pos];
    *pos += 1;
    match tag {
        0 => Ok(JsonValue::Null),
        1 => Ok(JsonValue::Bool(false)),
        2 => Ok(JsonValue::Bool(true)),
        3 => {
            if *pos + 8 > buf.len() {
                return Err(DbError::Corruption("truncated spill Int".into()));
            }
            let i = i64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap());
            *pos += 8;
            Ok(JsonValue::Int(i))
        }
        4 => {
            if *pos + 8 > buf.len() {
                return Err(DbError::Corruption("truncated spill Float".into()));
            }
            let bits = u64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap());
            *pos += 8;
            Ok(JsonValue::Float(f64::from_bits(bits)))
        }
        5 => {
            let len = varint::decode_u64(buf, pos)? as usize;
            let end = pos
                .checked_add(len)
                .ok_or_else(|| DbError::Corruption("spill str len overflow".into()))?;
            if end > buf.len() {
                return Err(DbError::Corruption("truncated spill String".into()));
            }
            let s = String::from_utf8(buf[*pos..end].to_vec())
                .map_err(|e| DbError::Corruption(e.to_string()))?;
            *pos = end;
            Ok(JsonValue::String(s))
        }
        6 => {
            let len = varint::decode_u64(buf, pos)? as usize;
            let end = pos
                .checked_add(len)
                .ok_or_else(|| DbError::Corruption("spill json len overflow".into()))?;
            if end > buf.len() {
                return Err(DbError::Corruption("truncated spill JSON".into()));
            }
            let s = std::str::from_utf8(&buf[*pos..end])
                .map_err(|e| DbError::Corruption(e.to_string()))?;
            *pos = end;
            crate::codec::json::parse(s)
        }
        _ => Err(DbError::Corruption(format!("invalid spill JsonValue tag {tag}"))),
    }
}

fn estimate_json_bytes(v: &JsonValue) -> usize {
    match v {
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Int(_) | JsonValue::Float(_) => 24,
        JsonValue::String(s) => 32 + s.len(),
        JsonValue::Array(a) => 32 + a.iter().map(estimate_json_bytes).sum::<usize>(),
        JsonValue::Object(m) => {
            48 + m
                .iter()
                .map(|(k, val)| k.len() + estimate_json_bytes(val))
                .sum::<usize>()
        }
    }
}

fn write_spill_frame<W: Write>(
    w: &mut W,
    raw_payload: &[u8],
    key_ring: Option<&KeyRing>,
    aad: &[u8],
) -> Result<u64> {
    if raw_payload.len() > MAX_SPILL_FRAME_BYTES {
        return Err(DbError::Storage(format!(
            "spill frame payload {} exceeds max {MAX_SPILL_FRAME_BYTES}",
            raw_payload.len()
        )));
    }
    let comp = lz4::compress(raw_payload);
    let stored = if let Some(kr) = key_ring {
        kr.encrypt(aad, &comp)?
    } else {
        comp
    };
    if stored.len() > MAX_SPILL_FRAME_BYTES {
        return Err(DbError::Storage(format!(
            "encoded spill frame {} exceeds max {MAX_SPILL_FRAME_BYTES}",
            stored.len()
        )));
    }
    let len_u32 = u32::try_from(stored.len())
        .map_err(|_| DbError::Storage("spill frame exceeds u32::MAX".into()))?;
    let crc = crc32c(&stored);
    w.write_all(SPILL_FRAME_MAGIC)?;
    w.write_all(&len_u32.to_le_bytes())?;
    w.write_all(&crc.to_le_bytes())?;
    w.write_all(&stored)?;
    Ok(12 + stored.len() as u64)
}

fn read_spill_frame<R: Read>(
    r: &mut R,
    key_ring: Option<&KeyRing>,
    aad: &[u8],
) -> Result<Option<Vec<u8>>> {
    let mut hdr = [0u8; 12];
    match r.read_exact(&mut hdr) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(DbError::Io(e)),
    }
    if &hdr[0..4] != SPILL_FRAME_MAGIC {
        return Err(DbError::Corruption("invalid spill frame magic".into()));
    }
    let clen = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
    if clen == 0 || clen > MAX_SPILL_FRAME_BYTES {
        return Err(DbError::Corruption(format!(
            "invalid spill frame length {clen} (must be 1..={MAX_SPILL_FRAME_BYTES})"
        )));
    }
    let stored_crc = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
    let mut stored = vec![0u8; clen];
    r.read_exact(&mut stored)?;
    if crc32c(&stored) != stored_crc {
        return Err(DbError::Corruption("CRC32C mismatch in spill frame".into()));
    }
    let comp = if crate::crypto::aead::is_aead_envelope(&stored) {
        let kr = key_ring.ok_or_else(|| {
            DbError::Corruption(
                "spill frame is AEAD-encrypted but no encryption key_ring was configured".into(),
            )
        })?;
        kr.decrypt(aad, &stored)?
    } else if key_ring.is_some() {
        return Err(DbError::Corruption(
            "plaintext spill frame rejected while at-rest encryption is configured".into(),
        ));
    } else {
        stored
    };
    lz4::decompress_bounded(&comp, MAX_SPILL_FRAME_BYTES).map(Some)
}

// ---------------------------------------------------------------------------
// 1. External K-Way Merge Sorter (`ORDER BY` spill-to-disk)
// ---------------------------------------------------------------------------

struct RunRow {
    sort_keys: Vec<JsonValue>,
    row: Vec<JsonValue>,
}

struct RunReader {
    reader: BufReader<File>,
    file_tag: String,
    key_ring: Option<KeyRing>,
    frame_idx: u64,
    pending_buf: Vec<u8>,
    pending_pos: usize,
    pending_rem: usize,
}

impl RunReader {
    fn open(path: &Path, key_ring: Option<KeyRing>) -> Result<Self> {
        let file_tag = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("run")
            .to_string();
        Ok(Self {
            reader: BufReader::with_capacity(64 * 1024, File::open(path)?),
            file_tag,
            key_ring,
            frame_idx: 0,
            pending_buf: Vec::new(),
            pending_pos: 0,
            pending_rem: 0,
        })
    }

    fn next_row(&mut self) -> Result<Option<RunRow>> {
        while self.pending_rem == 0 {
            let aad = format!("spill:{}:frame:{}", self.file_tag, self.frame_idx);
            let Some(frame) =
                read_spill_frame(&mut self.reader, self.key_ring.as_ref(), aad.as_bytes())?
            else {
                return Ok(None);
            };
            self.frame_idx = self.frame_idx.saturating_add(1);
            let mut pos = 0usize;
            let count = varint::decode_u64(&frame, &mut pos)? as usize;
            if count > MAX_SPILL_VEC_LEN {
                return Err(DbError::Corruption(format!(
                    "spill run frame row count {count} exceeds max {MAX_SPILL_VEC_LEN}"
                )));
            }
            self.pending_buf = frame;
            self.pending_pos = pos;
            self.pending_rem = count;
        }
        let klen = varint::decode_u64(&self.pending_buf, &mut self.pending_pos)? as usize;
        if klen > MAX_SPILL_VEC_LEN
            || klen > self.pending_buf.len().saturating_sub(self.pending_pos)
        {
            return Err(DbError::Corruption(format!(
                "spill run sort_keys length {klen} exceeds safe bounds"
            )));
        }
        let mut sort_keys = Vec::with_capacity(klen);
        for _ in 0..klen {
            sort_keys.push(decode_json_val(&self.pending_buf, &mut self.pending_pos)?);
        }
        let rlen = varint::decode_u64(&self.pending_buf, &mut self.pending_pos)? as usize;
        if rlen > MAX_SPILL_VEC_LEN
            || rlen > self.pending_buf.len().saturating_sub(self.pending_pos)
        {
            return Err(DbError::Corruption(format!(
                "spill run row length {rlen} exceeds safe bounds"
            )));
        }
        let mut row = Vec::with_capacity(rlen);
        for _ in 0..rlen {
            row.push(decode_json_val(&self.pending_buf, &mut self.pending_pos)?);
        }
        self.pending_rem -= 1;
        Ok(Some(RunRow { sort_keys, row }))
    }
}

struct HeapItem<'a> {
    run_idx: usize,
    item: RunRow,
    specs: &'a [SpillSortSpec],
}

impl Eq for HeapItem<'_> {}
impl PartialEq for HeapItem<'_> {
    fn eq(&self, other: &Self) -> bool {
        cmp_sort_keys(&self.item.sort_keys, &other.item.sort_keys, self.specs) == Ordering::Equal
            && self.run_idx == other.run_idx
    }
}
impl Ord for HeapItem<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        // BinaryHeap is a max-heap; reverse comparison so smallest sorted row pops FIRST!
        cmp_sort_keys(&other.item.sort_keys, &self.item.sort_keys, self.specs)
            .then_with(|| other.run_idx.cmp(&self.run_idx))
    }
}
impl PartialOrd for HeapItem<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Bounded-RAM external k-way merge sorter for arbitrary SQL `ORDER BY` results.
pub struct ExternalMergeSorter {
    spill_dir: SpillDir,
    specs: Vec<SpillSortSpec>,
    memory_budget_bytes: usize,
    in_mem: Vec<RunRow>,
    in_mem_bytes: usize,
    run_paths: Vec<PathBuf>,
    spilled_bytes: u64,
}

impl ExternalMergeSorter {
    pub fn new(base_dir: &Path, specs: Vec<SpillSortSpec>, memory_budget_bytes: usize) -> Self {
        Self {
            spill_dir: SpillDir::new(base_dir),
            specs,
            memory_budget_bytes: memory_budget_bytes.max(16 * 1024),
            in_mem: Vec::new(),
            in_mem_bytes: 0,
            run_paths: Vec::new(),
            spilled_bytes: 0,
        }
    }

    /// Attach an optional KMS [`KeyRing`] so spilled sort run files are AEAD-encrypted on disk.
    pub fn with_key_ring(mut self, key_ring: Option<KeyRing>) -> Self {
        self.spill_dir = self.spill_dir.with_key_ring(key_ring);
        self
    }

    pub fn push(&mut self, sort_keys: Vec<JsonValue>, row: Vec<JsonValue>) -> Result<()> {
        let est = 48
            + sort_keys.iter().map(estimate_json_bytes).sum::<usize>()
            + row.iter().map(estimate_json_bytes).sum::<usize>();
        self.in_mem.push(RunRow { sort_keys, row });
        self.in_mem_bytes += est;
        if self.in_mem_bytes >= self.memory_budget_bytes {
            self.flush_run()?;
        }
        Ok(())
    }

    pub fn spilled_run_count(&self) -> usize {
        self.run_paths.len()
    }

    pub fn spilled_bytes(&self) -> u64 {
        self.spilled_bytes
    }

    fn flush_run(&mut self) -> Result<()> {
        if self.in_mem.is_empty() {
            return Ok(());
        }
        let specs = &self.specs;
        self.in_mem
            .sort_by(|a, b| cmp_sort_keys(&a.sort_keys, &b.sort_keys, specs));
        let run_idx = self.run_paths.len();
        let file_name = format!("run_{run_idx:05}.spill");
        let key_ring = self.spill_dir.key_ring().cloned();
        let dir = self.spill_dir.ensure_created()?;
        let run_path = dir.join(&file_name);
        let mut w = BufWriter::with_capacity(64 * 1024, File::create(&run_path)?);
        let mut frame = Vec::with_capacity(64 * 1024);
        const ROWS_PER_FRAME: usize = 512;
        for (frame_idx, chunk) in self.in_mem.chunks(ROWS_PER_FRAME).enumerate() {
            frame.clear();
            varint::encode_u64(chunk.len() as u64, &mut frame);
            for rr in chunk {
                varint::encode_u64(rr.sort_keys.len() as u64, &mut frame);
                for k in &rr.sort_keys {
                    encode_json_val(k, &mut frame);
                }
                varint::encode_u64(rr.row.len() as u64, &mut frame);
                for c in &rr.row {
                    encode_json_val(c, &mut frame);
                }
            }
            let aad = format!("spill:{file_name}:frame:{frame_idx}");
            self.spilled_bytes += write_spill_frame(&mut w, &frame, key_ring.as_ref(), aad.as_bytes())?;
        }
        w.flush()?;
        self.run_paths.push(run_path);
        self.in_mem.clear();
        self.in_mem_bytes = 0;
        Ok(())
    }

    fn merge_run_batch_to_file(
        &mut self,
        batch: &[PathBuf],
        out_name: &str,
    ) -> Result<PathBuf> {
        let key_ring = self.spill_dir.key_ring().cloned();
        let mut readers: Vec<RunReader> = Vec::with_capacity(batch.len());
        for p in batch {
            readers.push(RunReader::open(p, key_ring.clone())?);
        }
        let mut heap: BinaryHeap<HeapItem<'_>> = BinaryHeap::with_capacity(readers.len());
        for (ri, rdr) in readers.iter_mut().enumerate() {
            if let Some(rr) = rdr.next_row()? {
                heap.push(HeapItem {
                    run_idx: ri,
                    item: rr,
                    specs: &self.specs,
                });
            }
        }
        let out_path = self.spill_dir.path().join(out_name);
        let mut w = BufWriter::with_capacity(64 * 1024, File::create(&out_path)?);
        let mut frame = Vec::with_capacity(64 * 1024);
        const ROWS_PER_FRAME: usize = 512;
        let mut buffered: Vec<RunRow> = Vec::with_capacity(ROWS_PER_FRAME);
        let mut frame_idx: u64 = 0;

        let flush_chunk = |buf: &mut Vec<RunRow>,
                           frame: &mut Vec<u8>,
                           w: &mut BufWriter<File>,
                           fidx: &mut u64|
         -> Result<u64> {
            frame.clear();
            varint::encode_u64(buf.len() as u64, frame);
            for rr in buf.iter() {
                varint::encode_u64(rr.sort_keys.len() as u64, frame);
                for k in &rr.sort_keys {
                    encode_json_val(k, frame);
                }
                varint::encode_u64(rr.row.len() as u64, frame);
                for c in &rr.row {
                    encode_json_val(c, frame);
                }
            }
            let aad = format!("spill:{out_name}:frame:{}", *fidx);
            *fidx += 1;
            buf.clear();
            write_spill_frame(w, frame, key_ring.as_ref(), aad.as_bytes())
        };

        while let Some(top) = heap.pop() {
            let ri = top.run_idx;
            if let Some(nxt) = readers[ri].next_row()? {
                heap.push(HeapItem {
                    run_idx: ri,
                    item: nxt,
                    specs: &self.specs,
                });
            }
            buffered.push(top.item);
            if buffered.len() >= ROWS_PER_FRAME {
                self.spilled_bytes += flush_chunk(&mut buffered, &mut frame, &mut w, &mut frame_idx)?;
            }
        }
        if !buffered.is_empty() {
            self.spilled_bytes += flush_chunk(&mut buffered, &mut frame, &mut w, &mut frame_idx)?;
        }
        w.flush()?;
        drop(heap);
        drop(readers);
        for p in batch {
            let _ = fs::remove_file(p);
        }
        Ok(out_path)
    }

    /// Finalize sort and return rows applying `offset` and optional `limit` (early-stopping merge!).
    pub fn finish(mut self, offset: usize, limit: Option<usize>) -> Result<Vec<Vec<JsonValue>>> {
        if limit == Some(0) {
            return Ok(Vec::new());
        }
        if self.run_paths.is_empty() {
            let specs = &self.specs;
            self.in_mem
                .sort_by(|a, b| cmp_sort_keys(&a.sort_keys, &b.sort_keys, specs));
            let iter = self.in_mem.into_iter().skip(offset);
            return Ok(match limit {
                Some(l) => iter.take(l).map(|r| r.row).collect(),
                None => iter.map(|r| r.row).collect(),
            });
        }
        if !self.in_mem.is_empty() {
            self.flush_run()?;
        }
        // Free in-memory sort buffer capacity BEFORE opening k-way merge readers!
        self.in_mem = Vec::new();

        // Multi-pass fan-in cap (at most `MAX_MERGE_FAN_IN` = 64 open run FDs per pass) so
        // huge sorts never exhaust OS file descriptors or reader buffer RAM!
        let mut pass_idx = 0usize;
        while self.run_paths.len() > MAX_MERGE_FAN_IN {
            let old_runs = std::mem::take(&mut self.run_paths);
            let mut next_runs = Vec::with_capacity(old_runs.len().div_ceil(MAX_MERGE_FAN_IN));
            for (batch_idx, chunk) in old_runs.chunks(MAX_MERGE_FAN_IN).enumerate() {
                if chunk.len() == 1 {
                    next_runs.push(chunk[0].clone());
                } else {
                    let out_name = format!("pass_{pass_idx:03}_run_{batch_idx:05}.spill");
                    let merged = self.merge_run_batch_to_file(chunk, &out_name)?;
                    next_runs.push(merged);
                }
            }
            self.run_paths = next_runs;
            pass_idx += 1;
        }

        let key_ring = self.spill_dir.key_ring().cloned();
        let mut readers: Vec<RunReader> = Vec::with_capacity(self.run_paths.len());
        for p in &self.run_paths {
            readers.push(RunReader::open(p, key_ring.clone())?);
        }
        let mut heap: BinaryHeap<HeapItem<'_>> = BinaryHeap::with_capacity(readers.len());
        for (ri, rdr) in readers.iter_mut().enumerate() {
            if let Some(rr) = rdr.next_row()? {
                heap.push(HeapItem {
                    run_idx: ri,
                    item: rr,
                    specs: &self.specs,
                });
            }
        }
        let mut out = Vec::with_capacity(limit.unwrap_or(1024).min(65_536));
        let mut skipped = 0usize;
        while let Some(top) = heap.pop() {
            let ri = top.run_idx;
            if let Some(nxt) = readers[ri].next_row()? {
                heap.push(HeapItem {
                    run_idx: ri,
                    item: nxt,
                    specs: &self.specs,
                });
            }
            if skipped < offset {
                skipped += 1;
                continue;
            }
            out.push(top.item.row);
            if let Some(lim) = limit
                && out.len() >= lim
            {
                break;
            }
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// 2. Partitioned Spill-to-Disk Hash Aggregator (`GROUP BY` spill-to-disk)
// ---------------------------------------------------------------------------

/// Serializable group key for spillable hash aggregation.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SpillGroupKey {
    Null,
    Bool(bool),
    Int(i64),
    FloatBits(u64),
    Str(String),
}

impl SpillGroupKey {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Null => out.push(0),
            Self::Bool(false) => out.push(1),
            Self::Bool(true) => out.push(2),
            Self::Int(i) => {
                out.push(3);
                out.extend_from_slice(&i.to_le_bytes());
            }
            Self::FloatBits(b) => {
                out.push(4);
                out.extend_from_slice(&b.to_le_bytes());
            }
            Self::Str(s) => {
                out.push(5);
                varint::encode_u64(s.len() as u64, out);
                out.extend_from_slice(s.as_bytes());
            }
        }
    }

    fn decode(buf: &[u8], pos: &mut usize) -> Result<Self> {
        if *pos >= buf.len() {
            return Err(DbError::Corruption("truncated SpillGroupKey".into()));
        }
        let tag = buf[*pos];
        *pos += 1;
        match tag {
            0 => Ok(Self::Null),
            1 => Ok(Self::Bool(false)),
            2 => Ok(Self::Bool(true)),
            3 => {
                if *pos + 8 > buf.len() {
                    return Err(DbError::Corruption("truncated SpillGroupKey::Int".into()));
                }
                let v = i64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap());
                *pos += 8;
                Ok(Self::Int(v))
            }
            4 => {
                if *pos + 8 > buf.len() {
                    return Err(DbError::Corruption(
                        "truncated SpillGroupKey::FloatBits".into(),
                    ));
                }
                let v = u64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap());
                *pos += 8;
                Ok(Self::FloatBits(v))
            }
            5 => {
                let len = varint::decode_u64(buf, pos)? as usize;
                let end = pos
                    .checked_add(len)
                    .ok_or_else(|| DbError::Corruption("SpillGroupKey str overflow".into()))?;
                if end > buf.len() {
                    return Err(DbError::Corruption("truncated SpillGroupKey::Str".into()));
                }
                let s = String::from_utf8(buf[*pos..end].to_vec())
                    .map_err(|e| DbError::Corruption(e.to_string()))?;
                *pos = end;
                Ok(Self::Str(s))
            }
            _ => Err(DbError::Corruption(format!("invalid SpillGroupKey tag {tag}"))),
        }
    }

    fn est_bytes(&self) -> usize {
        match self {
            Self::Str(s) => 32 + s.len(),
            _ => 16,
        }
    }
}

/// Serializable partial aggregate state for [`ExternalHashAggregator`].
#[derive(Clone, Debug)]
pub enum SpillAcc {
    Count(u64),
    Sum(f64, bool),
    Avg(f64, u64),
    Min(f64),
    Max(f64),
    Hll(HllSketch),
    DdSketch(DdSketch),
    Welford { count: u64, mean: f64, m2: f64 },
    AnyVal(Option<JsonValue>, bool), // (value, is_last)
    MinJson(Option<JsonValue>),
    MaxJson(Option<JsonValue>),
}

impl SpillAcc {
    pub fn merge(&mut self, other: Self) {
        match (self, other) {
            (Self::Count(a), Self::Count(b)) => *a += b,
            (Self::Sum(sa, aa), Self::Sum(sb, ab)) => {
                *sa += sb;
                *aa |= ab;
            }
            (Self::Avg(sa, ca), Self::Avg(sb, cb)) => {
                *sa += sb;
                *ca += cb;
            }
            (Self::Min(a), Self::Min(b)) => {
                if b < *a {
                    *a = b;
                }
            }
            (Self::Max(a), Self::Max(b)) => {
                if b > *a {
                    *a = b;
                }
            }
            (Self::Hll(a), Self::Hll(b)) => a.merge(&b),
            (Self::DdSketch(a), Self::DdSketch(b)) => a.merge(&b),
            (
                Self::Welford {
                    count: ca,
                    mean: ma,
                    m2: m2a,
                },
                Self::Welford {
                    count: cb,
                    mean: mb,
                    m2: m2b,
                },
            ) => {
                if cb > 0 {
                    if *ca == 0 {
                        *ca = cb;
                        *ma = mb;
                        *m2a = m2b;
                    } else {
                        let total = *ca + cb;
                        let delta = mb - *ma;
                        *ma += delta * (cb as f64 / total as f64);
                        *m2a += m2b + delta * delta * (*ca as f64) * (cb as f64) / (total as f64);
                        *ca = total;
                    }
                }
            }
            (Self::AnyVal(a, is_last), Self::AnyVal(b, _)) => {
                if *is_last {
                    if b.is_some() {
                        *a = b;
                    }
                } else if a.is_none() {
                    *a = b;
                }
            }
            (Self::MinJson(a), Self::MinJson(b)) => {
                if let Some(bv) = b
                    && !matches!(bv, JsonValue::Null)
                {
                    match a {
                        None => *a = Some(bv),
                        Some(av) => {
                            if matches!(av, JsonValue::Null)
                                || cmp_json_total(&bv, av) == Ordering::Less
                            {
                                *av = bv;
                            }
                        }
                    }
                }
            }
            (Self::MaxJson(a), Self::MaxJson(b)) => {
                if let Some(bv) = b
                    && !matches!(bv, JsonValue::Null)
                {
                    match a {
                        None => *a = Some(bv),
                        Some(av) => {
                            if matches!(av, JsonValue::Null)
                                || cmp_json_total(&bv, av) == Ordering::Greater
                            {
                                *av = bv;
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Count(c) => {
                out.push(0);
                varint::encode_u64(*c, out);
            }
            Self::Sum(s, any) => {
                out.push(1);
                out.extend_from_slice(&s.to_bits().to_le_bytes());
                out.push(if *any { 1 } else { 0 });
            }
            Self::Avg(s, c) => {
                out.push(2);
                out.extend_from_slice(&s.to_bits().to_le_bytes());
                varint::encode_u64(*c, out);
            }
            Self::Min(m) => {
                out.push(3);
                out.extend_from_slice(&m.to_bits().to_le_bytes());
            }
            Self::Max(m) => {
                out.push(4);
                out.extend_from_slice(&m.to_bits().to_le_bytes());
            }
            Self::Hll(h) => {
                out.push(5);
                let b = h.to_bytes();
                varint::encode_u64(b.len() as u64, out);
                out.extend_from_slice(&b);
            }
            Self::DdSketch(d) => {
                out.push(6);
                let b = d.to_bytes();
                varint::encode_u64(b.len() as u64, out);
                out.extend_from_slice(&b);
            }
            Self::Welford { count, mean, m2 } => {
                out.push(7);
                varint::encode_u64(*count, out);
                out.extend_from_slice(&mean.to_bits().to_le_bytes());
                out.extend_from_slice(&m2.to_bits().to_le_bytes());
            }
            Self::AnyVal(v, is_last) => {
                out.push(8);
                out.push(if *is_last { 1 } else { 0 });
                match v {
                    None => out.push(0),
                    Some(jv) => {
                        out.push(1);
                        encode_json_val(jv, out);
                    }
                }
            }
            Self::MinJson(v) => {
                out.push(9);
                match v {
                    None => out.push(0),
                    Some(jv) => {
                        out.push(1);
                        encode_json_val(jv, out);
                    }
                }
            }
            Self::MaxJson(v) => {
                out.push(10);
                match v {
                    None => out.push(0),
                    Some(jv) => {
                        out.push(1);
                        encode_json_val(jv, out);
                    }
                }
            }
        }
    }

    fn decode(buf: &[u8], pos: &mut usize) -> Result<Self> {
        if *pos >= buf.len() {
            return Err(DbError::Corruption("truncated SpillAcc tag".into()));
        }
        let tag = buf[*pos];
        *pos += 1;
        match tag {
            0 => Ok(Self::Count(varint::decode_u64(buf, pos)?)),
            1 => {
                if *pos + 9 > buf.len() {
                    return Err(DbError::Corruption("truncated SpillAcc::Sum".into()));
                }
                let s = f64::from_bits(u64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap()));
                let any = buf[*pos + 8] != 0;
                *pos += 9;
                Ok(Self::Sum(s, any))
            }
            2 => {
                if *pos + 8 > buf.len() {
                    return Err(DbError::Corruption("truncated SpillAcc::Avg".into()));
                }
                let s = f64::from_bits(u64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap()));
                *pos += 8;
                let c = varint::decode_u64(buf, pos)?;
                Ok(Self::Avg(s, c))
            }
            3 => {
                if *pos + 8 > buf.len() {
                    return Err(DbError::Corruption("truncated SpillAcc::Min".into()));
                }
                let m = f64::from_bits(u64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap()));
                *pos += 8;
                Ok(Self::Min(m))
            }
            4 => {
                if *pos + 8 > buf.len() {
                    return Err(DbError::Corruption("truncated SpillAcc::Max".into()));
                }
                let m = f64::from_bits(u64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap()));
                *pos += 8;
                Ok(Self::Max(m))
            }
            5 => {
                let len = varint::decode_u64(buf, pos)? as usize;
                let end = pos
                    .checked_add(len)
                    .ok_or_else(|| DbError::Corruption("SpillAcc HLL overflow".into()))?;
                if end > buf.len() {
                    return Err(DbError::Corruption("truncated SpillAcc HLL".into()));
                }
                let h = HllSketch::from_bytes(&buf[*pos..end])?;
                *pos = end;
                Ok(Self::Hll(h))
            }
            6 => {
                let len = varint::decode_u64(buf, pos)? as usize;
                let end = pos
                    .checked_add(len)
                    .ok_or_else(|| DbError::Corruption("SpillAcc DdSketch overflow".into()))?;
                if end > buf.len() {
                    return Err(DbError::Corruption("truncated SpillAcc DdSketch".into()));
                }
                let d = DdSketch::from_bytes(&buf[*pos..end])?;
                *pos = end;
                Ok(Self::DdSketch(d))
            }
            7 => {
                let count = varint::decode_u64(buf, pos)?;
                if *pos + 16 > buf.len() {
                    return Err(DbError::Corruption("truncated SpillAcc::Welford".into()));
                }
                let mean =
                    f64::from_bits(u64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap()));
                let m2 =
                    f64::from_bits(u64::from_le_bytes(buf[*pos + 8..*pos + 16].try_into().unwrap()));
                *pos += 16;
                Ok(Self::Welford { count, mean, m2 })
            }
            8 => {
                if *pos + 2 > buf.len() {
                    return Err(DbError::Corruption("truncated SpillAcc::AnyVal".into()));
                }
                let is_last = buf[*pos] != 0;
                let has_val = buf[*pos + 1] != 0;
                *pos += 2;
                let v = if has_val {
                    Some(decode_json_val(buf, pos)?)
                } else {
                    None
                };
                Ok(Self::AnyVal(v, is_last))
            }
            9 | 10 => {
                if *pos >= buf.len() {
                    return Err(DbError::Corruption(
                        "truncated SpillAcc::MinJson/MaxJson".into(),
                    ));
                }
                let has_val = buf[*pos] != 0;
                *pos += 1;
                let v = if has_val {
                    Some(decode_json_val(buf, pos)?)
                } else {
                    None
                };
                if tag == 9 {
                    Ok(Self::MinJson(v))
                } else {
                    Ok(Self::MaxJson(v))
                }
            }
            _ => Err(DbError::Corruption(format!("invalid SpillAcc tag {tag}"))),
        }
    }

    fn est_bytes(&self) -> usize {
        match self {
            Self::Hll(_) => 16_384,
            Self::DdSketch(_) => 4_096,
            Self::AnyVal(Some(v), _) | Self::MinJson(Some(v)) | Self::MaxJson(Some(v)) => {
                32 + estimate_json_bytes(v)
            }
            _ => 32,
        }
    }
}

fn hash_spill_key(key: &[SpillGroupKey]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for k in key {
        match k {
            SpillGroupKey::Null => h = (h ^ 0xA1).wrapping_mul(0x100_0000_01b3),
            SpillGroupKey::Bool(b) => h = (h ^ (*b as u64 + 1)).wrapping_mul(0x100_0000_01b3),
            SpillGroupKey::Int(i) => h = (h ^ (*i as u64)).wrapping_mul(0x100_0000_01b3),
            SpillGroupKey::FloatBits(f) => h = (h ^ *f).wrapping_mul(0x100_0000_01b3),
            SpillGroupKey::Str(s) => {
                for &b in s.as_bytes() {
                    h = (h ^ (b as u64)).wrapping_mul(0x100_0000_01b3);
                }
            }
        }
    }
    h ^= h >> 33;
    h
}

/// 16-partition hash-partitioned spill-to-disk aggregator for high-cardinality `GROUP BY`.
pub struct ExternalHashAggregator {
    spill_dir: SpillDir,
    num_partitions: usize,
    memory_budget_bytes: usize,
    in_mem: HashMap<Vec<SpillGroupKey>, Vec<SpillAcc>>,
    in_mem_bytes: usize,
    part_paths: Vec<Option<PathBuf>>,
    part_frame_counts: Vec<u64>,
    spilled_bytes: u64,
    spill_flushes: usize,
}

impl ExternalHashAggregator {
    pub fn new(base_dir: &Path, memory_budget_bytes: usize) -> Self {
        Self::with_partitions(base_dir, memory_budget_bytes, DEFAULT_SPILL_PARTITIONS)
    }

    pub fn with_partitions(
        base_dir: &Path,
        memory_budget_bytes: usize,
        num_partitions: usize,
    ) -> Self {
        let p = num_partitions.clamp(2, 64);
        Self {
            spill_dir: SpillDir::new(base_dir),
            num_partitions: p,
            memory_budget_bytes: memory_budget_bytes.max(4 * 1024),
            in_mem: HashMap::new(),
            in_mem_bytes: 0,
            part_paths: vec![None; p],
            part_frame_counts: vec![0; p],
            spilled_bytes: 0,
            spill_flushes: 0,
        }
    }

    /// Attach an optional KMS [`KeyRing`] so spilled hash partitions are AEAD-encrypted on disk.
    pub fn with_key_ring(mut self, key_ring: Option<KeyRing>) -> Self {
        self.spill_dir = self.spill_dir.with_key_ring(key_ring);
        self
    }

    /// Merge a `(group_key, partial_accs)` entry, automatically spilling hash partitions to disk
    /// whenever working RAM crosses `memory_budget_bytes`.
    pub fn merge_group(&mut self, key: Vec<SpillGroupKey>, accs: Vec<SpillAcc>) -> Result<()> {
        if let Some(existing) = self.in_mem.get_mut(&key) {
            for (dst, src) in existing.iter_mut().zip(accs) {
                dst.merge(src);
            }
            return Ok(());
        }
        let est = 64
            + key.iter().map(SpillGroupKey::est_bytes).sum::<usize>()
            + accs.iter().map(SpillAcc::est_bytes).sum::<usize>();
        self.in_mem.insert(key, accs);
        self.in_mem_bytes += est;
        if self.in_mem_bytes >= self.memory_budget_bytes {
            self.flush_partitions()?;
        }
        Ok(())
    }

    pub fn spill_flushes(&self) -> usize {
        self.spill_flushes
    }

    pub fn spilled_bytes(&self) -> u64 {
        self.spilled_bytes
    }

    fn flush_partitions(&mut self) -> Result<()> {
        if self.in_mem.is_empty() {
            return Ok(());
        }
        let key_ring = self.spill_dir.key_ring().cloned();
        let dir = self.spill_dir.ensure_created()?.to_path_buf();
        let mut buckets: Vec<Vec<(Vec<SpillGroupKey>, Vec<SpillAcc>)>> =
            (0..self.num_partitions).map(|_| Vec::new()).collect();
        for (k, v) in self.in_mem.drain() {
            let pid = (hash_spill_key(&k) as usize) % self.num_partitions;
            buckets[pid].push((k, v));
        }
        self.in_mem_bytes = 0;

        let mut frame = Vec::with_capacity(64 * 1024);
        let mut body_bytes = Vec::with_capacity(64 * 1024);
        let mut item_scratch = Vec::with_capacity(512);
        for (pid, items) in buckets.into_iter().enumerate() {
            if items.is_empty() {
                continue;
            }
            let path = self.part_paths[pid]
                .get_or_insert_with(|| dir.join(format!("part_{pid:03}.spill")))
                .clone();
            let f = OpenOptions::new().create(true).append(true).open(&path)?;
            let mut w = BufWriter::with_capacity(64 * 1024, f);
            let mut idx = 0usize;
            while idx < items.len() {
                body_bytes.clear();
                let mut chunk_count = 0usize;
                while idx < items.len() {
                    let (k, accs) = &items[idx];
                    item_scratch.clear();
                    varint::encode_u64(k.len() as u64, &mut item_scratch);
                    for kp in k {
                        kp.encode(&mut item_scratch);
                    }
                    varint::encode_u64(accs.len() as u64, &mut item_scratch);
                    for a in accs {
                        a.encode(&mut item_scratch);
                    }
                    if chunk_count > 0
                        && body_bytes.len().saturating_add(item_scratch.len())
                            >= GRACE_JOIN_MAX_FRAME_RAW_BYTES
                    {
                        break;
                    }
                    body_bytes.extend_from_slice(&item_scratch);
                    chunk_count += 1;
                    idx += 1;
                    if body_bytes.len() >= GRACE_JOIN_MAX_FRAME_RAW_BYTES {
                        break;
                    }
                }
                frame.clear();
                varint::encode_u64(chunk_count as u64, &mut frame);
                frame.extend_from_slice(&body_bytes);
                let fidx = self.part_frame_counts[pid];
                self.part_frame_counts[pid] = fidx.saturating_add(1);
                let aad = format!("spill:part_{pid:03}.spill:frame:{fidx}");
                self.spilled_bytes +=
                    write_spill_frame(&mut w, &frame, key_ring.as_ref(), aad.as_bytes())?;
            }
            w.flush()?;
        }
        self.spill_flushes += 1;
        Ok(())
    }

    /// Finalize all partitions one at a time, invoking `on_group(key, merged_accs)` with strictly
    /// bounded RAM (`~1/num_partitions` of total cardinality!).
    pub fn finalize_each<F>(mut self, mut on_group: F) -> Result<()>
    where
        F: FnMut(Vec<SpillGroupKey>, Vec<SpillAcc>) -> Result<()>,
    {
        if self.spill_flushes == 0 {
            for (k, accs) in self.in_mem.drain() {
                on_group(k, accs)?;
            }
            return Ok(());
        }
        if !self.in_mem.is_empty() {
            self.flush_partitions()?;
        }
        self.in_mem = HashMap::new();
        let key_ring = self.spill_dir.key_ring().cloned();
        for (pid, path_opt) in self.part_paths.iter().enumerate() {
            let Some(path) = path_opt else {
                continue;
            };
            let mut rdr = BufReader::with_capacity(64 * 1024, File::open(path)?);
            let mut part_map: HashMap<Vec<SpillGroupKey>, Vec<SpillAcc>> = HashMap::new();
            let mut fidx = 0u64;
            loop {
                let aad = format!("spill:part_{pid:03}.spill:frame:{fidx}");
                let Some(frame) =
                    read_spill_frame(&mut rdr, key_ring.as_ref(), aad.as_bytes())?
                else {
                    break;
                };
                fidx = fidx.saturating_add(1);
                let mut pos = 0usize;
                let count = varint::decode_u64(&frame, &mut pos)? as usize;
                if count > MAX_SPILL_VEC_LEN {
                    return Err(DbError::Corruption(format!(
                        "spill partition group count {count} exceeds max {MAX_SPILL_VEC_LEN}"
                    )));
                }
                for _ in 0..count {
                    let klen = varint::decode_u64(&frame, &mut pos)? as usize;
                    if klen > MAX_SPILL_VEC_LEN || klen > frame.len().saturating_sub(pos) {
                        return Err(DbError::Corruption(format!(
                            "spill partition key length {klen} exceeds safe bounds"
                        )));
                    }
                    let mut k = Vec::with_capacity(klen);
                    for _ in 0..klen {
                        k.push(SpillGroupKey::decode(&frame, &mut pos)?);
                    }
                    let alen = varint::decode_u64(&frame, &mut pos)? as usize;
                    if alen > MAX_SPILL_VEC_LEN || alen > frame.len().saturating_sub(pos) {
                        return Err(DbError::Corruption(format!(
                            "spill partition accs length {alen} exceeds safe bounds"
                        )));
                    }
                    let mut accs = Vec::with_capacity(alen);
                    for _ in 0..alen {
                        accs.push(SpillAcc::decode(&frame, &mut pos)?);
                    }
                    if let Some(existing) = part_map.get_mut(&k) {
                        for (dst, src) in existing.iter_mut().zip(accs) {
                            dst.merge(src);
                        }
                    } else {
                        part_map.insert(k, accs);
                    }
                }
            }
            for (k, accs) in part_map {
                on_group(k, accs)?;
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 3. Adaptive Hybrid Out-of-Core Grace-Hash Join (`ExternalGraceHashJoin`)
// ---------------------------------------------------------------------------

/// Join strategy supported by [`ExternalGraceHashJoin`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraceJoinType {
    Inner,
    Left,
    Right,
    Full,
    Semi,
    Anti,
}

/// Telemetry reported by [`ExternalGraceHashJoin`] during and after execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GraceHashJoinMetrics {
    pub spilled: bool,
    pub partitions: usize,
    pub spilled_bytes: u64,
    pub build_rows: u64,
    pub probe_rows: u64,
    pub output_rows: u64,
}

/// Canonical SQL equi-join key atom (`NULL` is filtered prior to hashing/matching).
///
/// Guarantees exact SQL equality across `Int`/`Float` (e.g. `5 == 5.0`, `-0.0 == 0.0`)
/// and deterministic domain-separated BLAKE3 partition hashing.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum JoinKeyAtom {
    Bool(bool),
    Int(i64),
    FloatBits(u64),
    Str(String),
    Complex(String),
}

impl JoinKeyAtom {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Bool(false) => out.push(0),
            Self::Bool(true) => out.push(1),
            Self::Int(i) => {
                out.push(2);
                out.extend_from_slice(&i.to_le_bytes());
            }
            Self::FloatBits(bits) => {
                out.push(3);
                out.extend_from_slice(&bits.to_le_bytes());
            }
            Self::Str(s) => {
                out.push(4);
                varint::encode_u64(s.len() as u64, out);
                out.extend_from_slice(s.as_bytes());
            }
            Self::Complex(s) => {
                out.push(5);
                varint::encode_u64(s.len() as u64, out);
                out.extend_from_slice(s.as_bytes());
            }
        }
    }

    fn decode(buf: &[u8], pos: &mut usize) -> Result<Self> {
        if *pos >= buf.len() {
            return Err(DbError::Corruption("truncated JoinKeyAtom tag".into()));
        }
        let tag = buf[*pos];
        *pos += 1;
        match tag {
            0 => Ok(Self::Bool(false)),
            1 => Ok(Self::Bool(true)),
            2 => {
                if *pos + 8 > buf.len() {
                    return Err(DbError::Corruption("truncated JoinKeyAtom::Int".into()));
                }
                let v = i64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap());
                *pos += 8;
                Ok(Self::Int(v))
            }
            3 => {
                if *pos + 8 > buf.len() {
                    return Err(DbError::Corruption(
                        "truncated JoinKeyAtom::FloatBits".into(),
                    ));
                }
                let v = u64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap());
                *pos += 8;
                Ok(Self::FloatBits(v))
            }
            4 | 5 => {
                let len = varint::decode_u64(buf, pos)? as usize;
                let end = pos
                    .checked_add(len)
                    .ok_or_else(|| DbError::Corruption("JoinKeyAtom str len overflow".into()))?;
                if end > buf.len() {
                    return Err(DbError::Corruption("truncated JoinKeyAtom string".into()));
                }
                let s = String::from_utf8(buf[*pos..end].to_vec())
                    .map_err(|e| DbError::Corruption(e.to_string()))?;
                *pos = end;
                if tag == 4 {
                    Ok(Self::Str(s))
                } else {
                    Ok(Self::Complex(s))
                }
            }
            _ => Err(DbError::Corruption(format!("invalid JoinKeyAtom tag {tag}"))),
        }
    }

    fn est_bytes(&self) -> usize {
        match self {
            Self::Str(s) | Self::Complex(s) => 32 + s.len(),
            _ => 16,
        }
    }
}

/// Convert a multi-column SQL join key tuple into canonical [`JoinKeyAtom`]s.
/// Returns `None` if ANY column in `key` is `JsonValue::Null` (SQL `NULL != NULL`).
pub fn canonicalize_join_key(key: &[JsonValue]) -> Option<Vec<JoinKeyAtom>> {
    let mut out = Vec::with_capacity(key.len());
    for v in key {
        match v {
            JsonValue::Null => return None,
            JsonValue::Bool(b) => out.push(JoinKeyAtom::Bool(*b)),
            JsonValue::Int(i) => out.push(JoinKeyAtom::Int(*i)),
            JsonValue::Float(f) => {
                if f.is_nan() {
                    out.push(JoinKeyAtom::FloatBits(f64::NAN.to_bits()));
                } else if *f == 0.0 {
                    out.push(JoinKeyAtom::Int(0));
                } else if f.is_finite()
                    && f.fract() == 0.0
                    && *f >= (i64::MIN as f64)
                    && *f < 9223372036854775808.0
                    && ((*f as i64) as f64) == *f
                {
                    out.push(JoinKeyAtom::Int(*f as i64));
                } else {
                    out.push(JoinKeyAtom::FloatBits(f.to_bits()));
                }
            }
            JsonValue::String(s) => out.push(JoinKeyAtom::Str(s.clone())),
            other => out.push(JoinKeyAtom::Complex(other.to_canonical_string())),
        }
    }
    Some(out)
}

/// Deterministically map a canonical join key tuple to a partition in `0..num_partitions`
/// using BLAKE3 hashing.
pub fn blake3_join_partition(key: &[JoinKeyAtom], num_partitions: usize) -> usize {
    let p = num_partitions.max(1);
    let mut buf = Vec::with_capacity(key.len().saturating_mul(16) + 8);
    varint::encode_u64(key.len() as u64, &mut buf);
    for atom in key {
        atom.encode(&mut buf);
    }
    let digest = crate::crypto::blake3::hash(&buf);
    let h = u64::from_le_bytes(digest[0..8].try_into().unwrap());
    (h as usize) % p
}

struct JoinPartitionReader {
    reader: BufReader<File>,
    file_tag: String,
    key_ring: Option<KeyRing>,
    frame_idx: u64,
    pending_buf: Vec<u8>,
    pending_pos: usize,
    pending_rem: usize,
}

impl JoinPartitionReader {
    fn open(path: &Path, key_ring: Option<KeyRing>) -> Result<Self> {
        let file_tag = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("join_part")
            .to_string();
        Ok(Self {
            reader: BufReader::with_capacity(64 * 1024, File::open(path)?),
            file_tag,
            key_ring,
            frame_idx: 0,
            pending_buf: Vec::new(),
            pending_pos: 0,
            pending_rem: 0,
        })
    }

    fn next_entry(&mut self) -> Result<Option<(Vec<JoinKeyAtom>, Vec<JsonValue>)>> {
        while self.pending_rem == 0 {
            let aad = format!("spill:{}:frame:{}", self.file_tag, self.frame_idx);
            let Some(frame) =
                read_spill_frame(&mut self.reader, self.key_ring.as_ref(), aad.as_bytes())?
            else {
                return Ok(None);
            };
            self.frame_idx = self.frame_idx.saturating_add(1);
            let mut pos = 0usize;
            let count = varint::decode_u64(&frame, &mut pos)? as usize;
            if count > MAX_SPILL_VEC_LEN {
                return Err(DbError::Corruption(format!(
                    "spill join frame row count {count} exceeds max {MAX_SPILL_VEC_LEN}"
                )));
            }
            self.pending_buf = frame;
            self.pending_pos = pos;
            self.pending_rem = count;
        }
        let klen = varint::decode_u64(&self.pending_buf, &mut self.pending_pos)? as usize;
        if klen > MAX_SPILL_VEC_LEN
            || klen > self.pending_buf.len().saturating_sub(self.pending_pos)
        {
            return Err(DbError::Corruption(format!(
                "spill join key length {klen} exceeds safe bounds"
            )));
        }
        let mut key = Vec::with_capacity(klen);
        for _ in 0..klen {
            key.push(JoinKeyAtom::decode(&self.pending_buf, &mut self.pending_pos)?);
        }
        let rlen = varint::decode_u64(&self.pending_buf, &mut self.pending_pos)? as usize;
        if rlen > MAX_SPILL_VEC_LEN
            || rlen > self.pending_buf.len().saturating_sub(self.pending_pos)
        {
            return Err(DbError::Corruption(format!(
                "spill join row length {rlen} exceeds safe bounds"
            )));
        }
        let mut row = Vec::with_capacity(rlen);
        for _ in 0..rlen {
            row.push(decode_json_val(&self.pending_buf, &mut self.pending_pos)?);
        }
        self.pending_rem -= 1;
        Ok(Some((key, row)))
    }
}

struct JoinNullRowReader {
    reader: BufReader<File>,
    file_tag: String,
    key_ring: Option<KeyRing>,
    frame_idx: u64,
    pending_buf: Vec<u8>,
    pending_pos: usize,
    pending_rem: usize,
}

impl JoinNullRowReader {
    fn open(path: &Path, key_ring: Option<KeyRing>) -> Result<Self> {
        let file_tag = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("join_null")
            .to_string();
        Ok(Self {
            reader: BufReader::with_capacity(64 * 1024, File::open(path)?),
            file_tag,
            key_ring,
            frame_idx: 0,
            pending_buf: Vec::new(),
            pending_pos: 0,
            pending_rem: 0,
        })
    }

    fn next_row(&mut self) -> Result<Option<Vec<JsonValue>>> {
        while self.pending_rem == 0 {
            let aad = format!("spill:{}:frame:{}", self.file_tag, self.frame_idx);
            let Some(frame) =
                read_spill_frame(&mut self.reader, self.key_ring.as_ref(), aad.as_bytes())?
            else {
                return Ok(None);
            };
            self.frame_idx = self.frame_idx.saturating_add(1);
            let mut pos = 0usize;
            let count = varint::decode_u64(&frame, &mut pos)? as usize;
            if count > MAX_SPILL_VEC_LEN {
                return Err(DbError::Corruption(format!(
                    "spill join null-frame row count {count} exceeds max {MAX_SPILL_VEC_LEN}"
                )));
            }
            self.pending_buf = frame;
            self.pending_pos = pos;
            self.pending_rem = count;
        }
        let rlen = varint::decode_u64(&self.pending_buf, &mut self.pending_pos)? as usize;
        if rlen > MAX_SPILL_VEC_LEN
            || rlen > self.pending_buf.len().saturating_sub(self.pending_pos)
        {
            return Err(DbError::Corruption(format!(
                "spill join null-row length {rlen} exceeds safe bounds"
            )));
        }
        let mut row = Vec::with_capacity(rlen);
        for _ in 0..rlen {
            row.push(decode_json_val(&self.pending_buf, &mut self.pending_pos)?);
        }
        self.pending_rem -= 1;
        Ok(Some(row))
    }
}

/// Adaptive hybrid out-of-core Grace-hash equi-join operator (`INNER`, `LEFT`, `RIGHT`, `FULL`,
/// `SEMI`, `ANTI`) over arbitrary multi-column `Vec<JsonValue>` keys.
///
/// - **Zero-overhead in-memory mode:** When the build side stays within `memory_budget_bytes`,
///   executes completely in RAM with zero disk I/O and zero temp-dir creation.
/// - **Grace-hash spill mode:** The moment build-side bytes exceed `memory_budget_bytes`,
///   transitions automatically to `P` (default `32`) BLAKE3-hashed partitions written as
///   LZ4-compressed, CRC32C-verified, and optionally KMS-AEAD-encrypted (`SPL1`) partition files
///   under RAII [`SpillDir`]. During `finish*()`, loads one build partition at a time into RAM
///   (`O(N / P)` working set) and streams the matching probe partition row-by-row.
pub struct ExternalGraceHashJoin {
    spill_dir: SpillDir,
    join_type: GraceJoinType,
    num_partitions: usize,
    memory_budget_bytes: usize,
    spilled: bool,
    spilled_bytes: u64,
    build_rows_total: u64,
    probe_rows_total: u64,
    build_width: Option<usize>,
    probe_width: Option<usize>,
    // In-memory staging (used until build side crosses `memory_budget_bytes`).
    build_in_mem: Vec<(Vec<JoinKeyAtom>, Vec<JsonValue>)>,
    probe_in_mem: Vec<(Vec<JoinKeyAtom>, Vec<JsonValue>)>,
    null_build_in_mem: Vec<Vec<JsonValue>>,
    null_probe_in_mem: Vec<Vec<JsonValue>>,
    build_in_mem_bytes: usize,
    // Grace-hash partitioned disk spill state (allocated lazily only if `spilled == true`).
    build_part_bufs: Vec<Vec<(Vec<JoinKeyAtom>, Vec<JsonValue>)>>,
    build_part_buf_bytes: usize,
    build_part_paths: Vec<Option<PathBuf>>,
    build_part_frame_counts: Vec<u64>,
    probe_part_bufs: Vec<Vec<(Vec<JoinKeyAtom>, Vec<JsonValue>)>>,
    probe_part_buf_bytes: usize,
    probe_part_paths: Vec<Option<PathBuf>>,
    probe_part_frame_counts: Vec<u64>,
    null_build_buf: Vec<Vec<JsonValue>>,
    null_build_buf_bytes: usize,
    null_build_path: Option<PathBuf>,
    null_build_frame_count: u64,
    null_probe_buf: Vec<Vec<JsonValue>>,
    null_probe_buf_bytes: usize,
    null_probe_path: Option<PathBuf>,
    null_probe_frame_count: u64,
}

impl ExternalGraceHashJoin {
    pub fn new(base_dir: &Path, join_type: GraceJoinType, memory_budget_bytes: usize) -> Self {
        Self::with_partitions(
            base_dir,
            join_type,
            memory_budget_bytes,
            DEFAULT_GRACE_JOIN_PARTITIONS,
        )
    }

    pub fn with_partitions(
        base_dir: &Path,
        join_type: GraceJoinType,
        memory_budget_bytes: usize,
        num_partitions: usize,
    ) -> Self {
        let p = num_partitions.clamp(2, MAX_GRACE_JOIN_PARTITIONS);
        Self {
            spill_dir: SpillDir::new(base_dir),
            join_type,
            num_partitions: p,
            memory_budget_bytes: memory_budget_bytes.max(512),
            spilled: false,
            spilled_bytes: 0,
            build_rows_total: 0,
            probe_rows_total: 0,
            build_width: None,
            probe_width: None,
            build_in_mem: Vec::new(),
            probe_in_mem: Vec::new(),
            null_build_in_mem: Vec::new(),
            null_probe_in_mem: Vec::new(),
            build_in_mem_bytes: 0,
            build_part_bufs: Vec::new(),
            build_part_buf_bytes: 0,
            build_part_paths: Vec::new(),
            build_part_frame_counts: Vec::new(),
            probe_part_bufs: Vec::new(),
            probe_part_buf_bytes: 0,
            probe_part_paths: Vec::new(),
            probe_part_frame_counts: Vec::new(),
            null_build_buf: Vec::new(),
            null_build_buf_bytes: 0,
            null_build_path: None,
            null_build_frame_count: 0,
            null_probe_buf: Vec::new(),
            null_probe_buf_bytes: 0,
            null_probe_path: None,
            null_probe_frame_count: 0,
        }
    }

    /// Attach an optional KMS [`KeyRing`] so spilled join partition files are AEAD-encrypted.
    pub fn with_key_ring(mut self, key_ring: Option<KeyRing>) -> Self {
        self.spill_dir = self.spill_dir.with_key_ring(key_ring);
        self
    }

    /// Explicitly specify expected probe (left) and build (right) column counts for outer-join
    /// NULL padding even when one side receives zero rows.
    pub fn with_widths(mut self, probe_width: usize, build_width: usize) -> Self {
        self.probe_width = Some(probe_width);
        self.build_width = Some(build_width);
        self
    }

    #[inline]
    pub fn spilled(&self) -> bool {
        self.spilled
    }

    #[inline]
    pub fn partitions(&self) -> usize {
        self.num_partitions
    }

    #[inline]
    pub fn spilled_bytes(&self) -> u64 {
        self.spilled_bytes
    }

    pub fn spill_dir_path(&self) -> &Path {
        self.spill_dir.path()
    }

    pub fn metrics(&self) -> GraceHashJoinMetrics {
        GraceHashJoinMetrics {
            spilled: self.spilled,
            partitions: self.num_partitions,
            spilled_bytes: self.spilled_bytes,
            build_rows: self.build_rows_total,
            probe_rows: self.probe_rows_total,
            output_rows: 0,
        }
    }

    #[inline]
    fn spill_flush_watermark(&self) -> usize {
        (self.memory_budget_bytes / 2).clamp(2048, 4 * 1024 * 1024)
    }

    #[inline]
    fn estimate_entry_bytes(key: &[JoinKeyAtom], row: &[JsonValue]) -> usize {
        64 + key.iter().map(JoinKeyAtom::est_bytes).sum::<usize>()
            + row.iter().map(estimate_json_bytes).sum::<usize>()
    }

    #[inline]
    fn estimate_row_bytes(row: &[JsonValue]) -> usize {
        32 + row.iter().map(estimate_json_bytes).sum::<usize>()
    }

    /// Ingest a build-side (right-side) row with its arbitrary multi-column join key.
    pub fn push_build(&mut self, join_key: Vec<JsonValue>, row: Vec<JsonValue>) -> Result<()> {
        if self.build_width.is_none() {
            self.build_width = Some(row.len());
        }
        self.build_rows_total = self.build_rows_total.saturating_add(1);
        let keep_null_build = matches!(self.join_type, GraceJoinType::Right | GraceJoinType::Full);
        let Some(canon_key) = canonicalize_join_key(&join_key) else {
            if !keep_null_build {
                return Ok(());
            }
            let est = Self::estimate_row_bytes(&row);
            if !self.spilled {
                self.null_build_in_mem.push(row);
                self.build_in_mem_bytes = self.build_in_mem_bytes.saturating_add(est);
                if self.build_in_mem_bytes > self.memory_budget_bytes {
                    self.transition_to_spilled()?;
                }
            } else {
                self.null_build_buf.push(row);
                self.null_build_buf_bytes = self.null_build_buf_bytes.saturating_add(est);
                if self.null_build_buf_bytes >= self.spill_flush_watermark() {
                    self.flush_null_build_buf()?;
                }
            }
            return Ok(());
        };

        let est = Self::estimate_entry_bytes(&canon_key, &row);
        if !self.spilled {
            self.build_in_mem.push((canon_key, row));
            self.build_in_mem_bytes = self.build_in_mem_bytes.saturating_add(est);
            if self.build_in_mem_bytes > self.memory_budget_bytes {
                self.transition_to_spilled()?;
            }
        } else {
            let pid = blake3_join_partition(&canon_key, self.num_partitions);
            self.build_part_bufs[pid].push((canon_key, row));
            self.build_part_buf_bytes = self.build_part_buf_bytes.saturating_add(est);
            if self.build_part_buf_bytes >= self.spill_flush_watermark() {
                self.flush_build_part_bufs(false)?;
            }
        }
        Ok(())
    }

    /// Ingest a probe-side (left-side) row with its arbitrary multi-column join key.
    pub fn push_probe(&mut self, join_key: Vec<JsonValue>, row: Vec<JsonValue>) -> Result<()> {
        if self.probe_width.is_none() {
            self.probe_width = Some(row.len());
        }
        self.probe_rows_total = self.probe_rows_total.saturating_add(1);
        let keep_null_probe = matches!(
            self.join_type,
            GraceJoinType::Left | GraceJoinType::Full | GraceJoinType::Anti
        );
        let Some(canon_key) = canonicalize_join_key(&join_key) else {
            if !keep_null_probe {
                return Ok(());
            }
            if !self.spilled {
                self.null_probe_in_mem.push(row);
            } else {
                let est = Self::estimate_row_bytes(&row);
                self.null_probe_buf.push(row);
                self.null_probe_buf_bytes = self.null_probe_buf_bytes.saturating_add(est);
                if self.null_probe_buf_bytes >= self.spill_flush_watermark() {
                    self.flush_null_probe_buf()?;
                }
            }
            return Ok(());
        };

        if !self.spilled {
            self.probe_in_mem.push((canon_key, row));
        } else {
            let est = Self::estimate_entry_bytes(&canon_key, &row);
            let pid = blake3_join_partition(&canon_key, self.num_partitions);
            self.probe_part_bufs[pid].push((canon_key, row));
            self.probe_part_buf_bytes = self.probe_part_buf_bytes.saturating_add(est);
            if self.probe_part_buf_bytes >= self.spill_flush_watermark() {
                self.flush_probe_part_bufs(false)?;
            }
        }
        Ok(())
    }

    fn transition_to_spilled(&mut self) -> Result<()> {
        if self.spilled {
            return Ok(());
        }
        self.spill_dir.ensure_created()?;
        let p = self.num_partitions;
        self.build_part_bufs = (0..p).map(|_| Vec::new()).collect();
        self.build_part_paths = vec![None; p];
        self.build_part_frame_counts = vec![0; p];
        self.probe_part_bufs = (0..p).map(|_| Vec::new()).collect();
        self.probe_part_paths = vec![None; p];
        self.probe_part_frame_counts = vec![0; p];
        self.spilled = true;

        let build_existing = std::mem::take(&mut self.build_in_mem);
        self.build_in_mem_bytes = 0;
        for (k, r) in build_existing {
            let pid = blake3_join_partition(&k, p);
            self.build_part_bufs[pid].push((k, r));
        }
        self.flush_build_part_bufs(true)?;

        let null_b = std::mem::take(&mut self.null_build_in_mem);
        if !null_b.is_empty() {
            self.null_build_buf.extend(null_b);
            self.flush_null_build_buf()?;
        }

        let probe_existing = std::mem::take(&mut self.probe_in_mem);
        if !probe_existing.is_empty() {
            for (k, r) in probe_existing {
                let pid = blake3_join_partition(&k, p);
                self.probe_part_bufs[pid].push((k, r));
            }
            self.flush_probe_part_bufs(true)?;
        }

        let null_p = std::mem::take(&mut self.null_probe_in_mem);
        if !null_p.is_empty() {
            self.null_probe_buf.extend(null_p);
            self.flush_null_probe_buf()?;
        }
        Ok(())
    }

    fn write_keyed_partition_frames(
        dir: &Path,
        key_ring: Option<&KeyRing>,
        prefix: &str,
        pid: usize,
        items: &mut Vec<(Vec<JoinKeyAtom>, Vec<JsonValue>)>,
        path_slot: &mut Option<PathBuf>,
        frame_count: &mut u64,
    ) -> Result<u64> {
        if items.is_empty() {
            return Ok(0);
        }
        let file_name = format!("{prefix}_p{pid:03}.spill");
        let path = path_slot
            .get_or_insert_with(|| dir.join(&file_name))
            .clone();
        let f = OpenOptions::new().create(true).append(true).open(&path)?;
        let mut w = BufWriter::with_capacity(32 * 1024, f);
        let mut written = 0u64;
        let mut frame = Vec::with_capacity(16 * 1024);
        let mut row_scratch = Vec::with_capacity(512);

        let mut idx = 0usize;
        while idx < items.len() {
            let chunk_start = idx;
            let mut body_bytes = Vec::with_capacity(16 * 1024);
            let mut chunk_count = 0usize;
            while idx < items.len() {
                let (k, r) = &items[idx];
                row_scratch.clear();
                varint::encode_u64(k.len() as u64, &mut row_scratch);
                for atom in k {
                    atom.encode(&mut row_scratch);
                }
                varint::encode_u64(r.len() as u64, &mut row_scratch);
                for cell in r {
                    encode_json_val(cell, &mut row_scratch);
                }
                if chunk_count > 0
                    && body_bytes.len().saturating_add(row_scratch.len())
                        > GRACE_JOIN_MAX_FRAME_RAW_BYTES
                {
                    break;
                }
                body_bytes.extend_from_slice(&row_scratch);
                chunk_count += 1;
                idx += 1;
                if chunk_count >= 512 {
                    break;
                }
            }
            debug_assert!(idx > chunk_start);
            frame.clear();
            varint::encode_u64(chunk_count as u64, &mut frame);
            frame.extend_from_slice(&body_bytes);
            let fidx = *frame_count;
            *frame_count = fidx.saturating_add(1);
            let aad = format!("spill:{file_name}:frame:{fidx}");
            written += write_spill_frame(&mut w, &frame, key_ring, aad.as_bytes())?;
        }
        w.flush()?;
        items.clear();
        Ok(written)
    }

    fn write_null_row_frames(
        dir: &Path,
        key_ring: Option<&KeyRing>,
        file_name: &str,
        items: &mut Vec<Vec<JsonValue>>,
        path_slot: &mut Option<PathBuf>,
        frame_count: &mut u64,
    ) -> Result<u64> {
        if items.is_empty() {
            return Ok(0);
        }
        let path = path_slot
            .get_or_insert_with(|| dir.join(file_name))
            .clone();
        let f = OpenOptions::new().create(true).append(true).open(&path)?;
        let mut w = BufWriter::with_capacity(32 * 1024, f);
        let mut written = 0u64;
        let mut frame = Vec::with_capacity(16 * 1024);
        let mut row_scratch = Vec::with_capacity(512);

        let mut idx = 0usize;
        while idx < items.len() {
            let mut body_bytes = Vec::with_capacity(16 * 1024);
            let mut chunk_count = 0usize;
            while idx < items.len() {
                let r = &items[idx];
                row_scratch.clear();
                varint::encode_u64(r.len() as u64, &mut row_scratch);
                for cell in r {
                    encode_json_val(cell, &mut row_scratch);
                }
                if chunk_count > 0
                    && body_bytes.len().saturating_add(row_scratch.len())
                        > GRACE_JOIN_MAX_FRAME_RAW_BYTES
                {
                    break;
                }
                body_bytes.extend_from_slice(&row_scratch);
                chunk_count += 1;
                idx += 1;
                if chunk_count >= 512 {
                    break;
                }
            }
            frame.clear();
            varint::encode_u64(chunk_count as u64, &mut frame);
            frame.extend_from_slice(&body_bytes);
            let fidx = *frame_count;
            *frame_count = fidx.saturating_add(1);
            let aad = format!("spill:{file_name}:frame:{fidx}");
            written += write_spill_frame(&mut w, &frame, key_ring, aad.as_bytes())?;
        }
        w.flush()?;
        items.clear();
        Ok(written)
    }

    fn flush_build_part_bufs(&mut self, flush_all: bool) -> Result<()> {
        let key_ring = self.spill_dir.key_ring().cloned();
        let dir = self.spill_dir.ensure_created()?.to_path_buf();
        if flush_all {
            for pid in 0..self.num_partitions {
                if !self.build_part_bufs[pid].is_empty() {
                    self.spilled_bytes += Self::write_keyed_partition_frames(
                        &dir,
                        key_ring.as_ref(),
                        "join_build",
                        pid,
                        &mut self.build_part_bufs[pid],
                        &mut self.build_part_paths[pid],
                        &mut self.build_part_frame_counts[pid],
                    )?;
                }
            }
            self.build_part_buf_bytes = 0;
        } else {
            // Flush the largest staging partition first to maximize LZ4 frame batching.
            let target = self.spill_flush_watermark() / 2;
            while self.build_part_buf_bytes > target {
                let Some((best_pid, _)) = self
                    .build_part_bufs
                    .iter()
                    .enumerate()
                    .filter(|(_, b)| !b.is_empty())
                    .max_by_key(|(_, b)| b.len())
                else {
                    self.build_part_buf_bytes = 0;
                    break;
                };
                let est: usize = self.build_part_bufs[best_pid]
                    .iter()
                    .map(|(k, r)| Self::estimate_entry_bytes(k, r))
                    .sum();
                self.spilled_bytes += Self::write_keyed_partition_frames(
                    &dir,
                    key_ring.as_ref(),
                    "join_build",
                    best_pid,
                    &mut self.build_part_bufs[best_pid],
                    &mut self.build_part_paths[best_pid],
                    &mut self.build_part_frame_counts[best_pid],
                )?;
                self.build_part_buf_bytes = self.build_part_buf_bytes.saturating_sub(est);
            }
        }
        Ok(())
    }

    fn flush_probe_part_bufs(&mut self, flush_all: bool) -> Result<()> {
        let key_ring = self.spill_dir.key_ring().cloned();
        let dir = self.spill_dir.ensure_created()?.to_path_buf();
        if flush_all {
            for pid in 0..self.num_partitions {
                if !self.probe_part_bufs[pid].is_empty() {
                    self.spilled_bytes += Self::write_keyed_partition_frames(
                        &dir,
                        key_ring.as_ref(),
                        "join_probe",
                        pid,
                        &mut self.probe_part_bufs[pid],
                        &mut self.probe_part_paths[pid],
                        &mut self.probe_part_frame_counts[pid],
                    )?;
                }
            }
            self.probe_part_buf_bytes = 0;
        } else {
            let target = self.spill_flush_watermark() / 2;
            while self.probe_part_buf_bytes > target {
                let Some((best_pid, _)) = self
                    .probe_part_bufs
                    .iter()
                    .enumerate()
                    .filter(|(_, b)| !b.is_empty())
                    .max_by_key(|(_, b)| b.len())
                else {
                    self.probe_part_buf_bytes = 0;
                    break;
                };
                let est: usize = self.probe_part_bufs[best_pid]
                    .iter()
                    .map(|(k, r)| Self::estimate_entry_bytes(k, r))
                    .sum();
                self.spilled_bytes += Self::write_keyed_partition_frames(
                    &dir,
                    key_ring.as_ref(),
                    "join_probe",
                    best_pid,
                    &mut self.probe_part_bufs[best_pid],
                    &mut self.probe_part_paths[best_pid],
                    &mut self.probe_part_frame_counts[best_pid],
                )?;
                self.probe_part_buf_bytes = self.probe_part_buf_bytes.saturating_sub(est);
            }
        }
        Ok(())
    }

    fn flush_null_build_buf(&mut self) -> Result<()> {
        if self.null_build_buf.is_empty() {
            return Ok(());
        }
        let key_ring = self.spill_dir.key_ring().cloned();
        let dir = self.spill_dir.ensure_created()?.to_path_buf();
        self.spilled_bytes += Self::write_null_row_frames(
            &dir,
            key_ring.as_ref(),
            "join_build_null.spill",
            &mut self.null_build_buf,
            &mut self.null_build_path,
            &mut self.null_build_frame_count,
        )?;
        self.null_build_buf_bytes = 0;
        Ok(())
    }

    fn flush_null_probe_buf(&mut self) -> Result<()> {
        if self.null_probe_buf.is_empty() {
            return Ok(());
        }
        let key_ring = self.spill_dir.key_ring().cloned();
        let dir = self.spill_dir.ensure_created()?.to_path_buf();
        self.spilled_bytes += Self::write_null_row_frames(
            &dir,
            key_ring.as_ref(),
            "join_probe_null.spill",
            &mut self.null_probe_buf,
            &mut self.null_probe_path,
            &mut self.null_probe_frame_count,
        )?;
        self.null_probe_buf_bytes = 0;
        Ok(())
    }

    /// Execute the join and stream every output `(Option<&[JsonValue]>, Option<&[JsonValue]>)`
    /// pair into `on_match`, applying an optional residual `predicate(probe_row, build_row)`.
    ///
    /// - `(Some(probe), Some(build))` -> matched pair (`Inner`, `Left`, `Right`, `Full`)
    /// - `(Some(probe), None)` -> unmatched probe row (`Left`, `Full`, `Anti`) or matched probe row (`Semi`)
    /// - `(None, Some(build))` -> unmatched build row (`Right`, `Full`)
    pub fn finish_each_filtered<P, F>(
        mut self,
        mut predicate: P,
        mut on_match: F,
    ) -> Result<GraceHashJoinMetrics>
    where
        P: FnMut(&[JsonValue], &[JsonValue]) -> bool,
        F: FnMut(Option<&[JsonValue]>, Option<&[JsonValue]>) -> Result<()>,
    {
        let join_type = self.join_type;
        let track_build_matched = matches!(join_type, GraceJoinType::Right | GraceJoinType::Full);
        let emit_unmatched_probe = matches!(
            join_type,
            GraceJoinType::Left | GraceJoinType::Full | GraceJoinType::Anti
        );
        let mut output_rows = 0u64;

        let probe_against_partition =
            |build_rows: &[Vec<JsonValue>],
             build_index: &HashMap<Vec<JoinKeyAtom>, Vec<usize>>,
             probe_key: &[JoinKeyAtom],
             probe_row: &[JsonValue],
             build_matched: &mut [bool],
             predicate: &mut P,
             on_match: &mut F,
             output_rows: &mut u64|
             -> Result<()> {
                let mut any_match = false;
                if let Some(indices) = build_index.get(probe_key) {
                    match join_type {
                        GraceJoinType::Semi => {
                            for &bi in indices {
                                if predicate(probe_row, &build_rows[bi]) {
                                    any_match = true;
                                    break;
                                }
                            }
                            if any_match {
                                on_match(Some(probe_row), None)?;
                                *output_rows = output_rows.saturating_add(1);
                            }
                        }
                        GraceJoinType::Anti => {
                            for &bi in indices {
                                if predicate(probe_row, &build_rows[bi]) {
                                    any_match = true;
                                    break;
                                }
                            }
                        }
                        GraceJoinType::Inner
                        | GraceJoinType::Left
                        | GraceJoinType::Right
                        | GraceJoinType::Full => {
                            for &bi in indices {
                                if predicate(probe_row, &build_rows[bi]) {
                                    any_match = true;
                                    if track_build_matched {
                                        build_matched[bi] = true;
                                    }
                                    on_match(Some(probe_row), Some(&build_rows[bi]))?;
                                    *output_rows = output_rows.saturating_add(1);
                                }
                            }
                        }
                    }
                }
                if !any_match && emit_unmatched_probe {
                    on_match(Some(probe_row), None)?;
                    *output_rows = output_rows.saturating_add(1);
                }
                Ok(())
            };

        if !self.spilled {
            // Fast in-memory execution path (zero disk I/O!).
            let build_entries = std::mem::take(&mut self.build_in_mem);
            let mut build_rows: Vec<Vec<JsonValue>> = Vec::with_capacity(build_entries.len());
            let mut build_index: HashMap<Vec<JoinKeyAtom>, Vec<usize>> =
                HashMap::with_capacity(build_entries.len());
            for (k, row) in build_entries {
                let idx = build_rows.len();
                build_rows.push(row);
                build_index.entry(k).or_default().push(idx);
            }
            let mut build_matched = if track_build_matched {
                vec![false; build_rows.len()]
            } else {
                Vec::new()
            };
            let probe_entries = std::mem::take(&mut self.probe_in_mem);
            for (pkey, prow) in probe_entries {
                probe_against_partition(
                    &build_rows,
                    &build_index,
                    &pkey,
                    &prow,
                    &mut build_matched,
                    &mut predicate,
                    &mut on_match,
                    &mut output_rows,
                )?;
            }
            if track_build_matched {
                for (bi, brow) in build_rows.iter().enumerate() {
                    if !build_matched[bi] {
                        on_match(None, Some(brow))?;
                        output_rows = output_rows.saturating_add(1);
                    }
                }
            }
            if emit_unmatched_probe {
                for prow in std::mem::take(&mut self.null_probe_in_mem) {
                    on_match(Some(&prow), None)?;
                    output_rows = output_rows.saturating_add(1);
                }
            }
            if track_build_matched {
                for brow in std::mem::take(&mut self.null_build_in_mem) {
                    on_match(None, Some(&brow))?;
                    output_rows = output_rows.saturating_add(1);
                }
            }
            return Ok(GraceHashJoinMetrics {
                spilled: false,
                partitions: self.num_partitions,
                spilled_bytes: 0,
                build_rows: self.build_rows_total,
                probe_rows: self.probe_rows_total,
                output_rows,
            });
        }

        // Spilled Grace-Hash phase 2: flush remaining staging buffers, reclaim RAM,
        // then join one BLAKE3 partition at a time (`O(N / P)` memory).
        self.flush_build_part_bufs(true)?;
        self.flush_probe_part_bufs(true)?;
        self.flush_null_build_buf()?;
        self.flush_null_probe_buf()?;
        self.build_part_bufs = Vec::new();
        self.probe_part_bufs = Vec::new();
        self.null_build_buf = Vec::new();
        self.null_probe_buf = Vec::new();

        let key_ring = self.spill_dir.key_ring().cloned();
        for pid in 0..self.num_partitions {
            let b_path = self.build_part_paths[pid].as_deref();
            let p_path = self.probe_part_paths[pid].as_deref();
            match (b_path, p_path) {
                (None, None) => continue,
                (None, Some(pp)) => {
                    if emit_unmatched_probe {
                        let mut prdr = JoinPartitionReader::open(pp, key_ring.clone())?;
                        while let Some((_, prow)) = prdr.next_entry()? {
                            on_match(Some(&prow), None)?;
                            output_rows = output_rows.saturating_add(1);
                        }
                    }
                }
                (Some(bp), None) => {
                    if track_build_matched {
                        let mut brdr = JoinPartitionReader::open(bp, key_ring.clone())?;
                        while let Some((_, brow)) = brdr.next_entry()? {
                            on_match(None, Some(&brow))?;
                            output_rows = output_rows.saturating_add(1);
                        }
                    }
                }
                (Some(bp), Some(pp)) => {
                    // Load ONLY this single build partition into bounded RAM.
                    let mut brdr = JoinPartitionReader::open(bp, key_ring.clone())?;
                    let mut build_rows: Vec<Vec<JsonValue>> = Vec::new();
                    let mut build_index: HashMap<Vec<JoinKeyAtom>, Vec<usize>> = HashMap::new();
                    while let Some((bkey, brow)) = brdr.next_entry()? {
                        let idx = build_rows.len();
                        build_rows.push(brow);
                        build_index.entry(bkey).or_default().push(idx);
                    }
                    drop(brdr);

                    let mut build_matched = if track_build_matched {
                        vec![false; build_rows.len()]
                    } else {
                        Vec::new()
                    };

                    // Stream matching probe partition row-by-row.
                    let mut prdr = JoinPartitionReader::open(pp, key_ring.clone())?;
                    while let Some((pkey, prow)) = prdr.next_entry()? {
                        probe_against_partition(
                            &build_rows,
                            &build_index,
                            &pkey,
                            &prow,
                            &mut build_matched,
                            &mut predicate,
                            &mut on_match,
                            &mut output_rows,
                        )?;
                    }
                    drop(prdr);

                    if track_build_matched {
                        for (bi, brow) in build_rows.iter().enumerate() {
                            if !build_matched[bi] {
                                on_match(None, Some(brow))?;
                                output_rows = output_rows.saturating_add(1);
                            }
                        }
                    }
                }
            }
        }

        if emit_unmatched_probe && let Some(ref pnull) = self.null_probe_path {
            let mut rdr = JoinNullRowReader::open(pnull, key_ring.clone())?;
            while let Some(prow) = rdr.next_row()? {
                on_match(Some(&prow), None)?;
                output_rows = output_rows.saturating_add(1);
            }
        }
        if track_build_matched && let Some(ref bnull) = self.null_build_path {
            let mut rdr = JoinNullRowReader::open(bnull, key_ring.clone())?;
            while let Some(brow) = rdr.next_row()? {
                on_match(None, Some(&brow))?;
                output_rows = output_rows.saturating_add(1);
            }
        }

        Ok(GraceHashJoinMetrics {
            spilled: true,
            partitions: self.num_partitions,
            spilled_bytes: self.spilled_bytes,
            build_rows: self.build_rows_total,
            probe_rows: self.probe_rows_total,
            output_rows,
        })
    }

    /// Execute the join and stream every output `(Option<&[JsonValue]>, Option<&[JsonValue]>)`
    /// pair into `on_match`.
    pub fn finish_each<F>(self, on_match: F) -> Result<GraceHashJoinMetrics>
    where
        F: FnMut(Option<&[JsonValue]>, Option<&[JsonValue]>) -> Result<()>,
    {
        self.finish_each_filtered(|_, _| true, on_match)
    }

    /// Execute the join and materialize concatenated output rows together with execution metrics.
    ///
    /// - `Inner`/`Left`/`Right`/`Full`: `[probe_cols..., build_cols...]` (NULL-padded on unmatched side).
    /// - `Semi`/`Anti`: `[probe_cols...]` (each matching/unmatched probe row emitted once).
    pub fn finish_with_metrics(self) -> Result<(Vec<Vec<JsonValue>>, GraceHashJoinMetrics)> {
        let join_type = self.join_type;
        let probe_w = self.probe_width.unwrap_or(0);
        let build_w = self.build_width.unwrap_or(0);
        let mut out: Vec<Vec<JsonValue>> = Vec::new();
        let metrics = self.finish_each(|probe_opt, build_opt| {
            match join_type {
                GraceJoinType::Semi | GraceJoinType::Anti => {
                    if let Some(p) = probe_opt {
                        out.push(p.to_vec());
                    }
                }
                GraceJoinType::Inner
                | GraceJoinType::Left
                | GraceJoinType::Right
                | GraceJoinType::Full => {
                    let mut combined = Vec::with_capacity(probe_w + build_w);
                    match probe_opt {
                        Some(p) => combined.extend_from_slice(p),
                        None => combined.resize(probe_w, JsonValue::Null),
                    }
                    match build_opt {
                        Some(b) => combined.extend_from_slice(b),
                        None => combined.resize(combined.len() + build_w, JsonValue::Null),
                    }
                    out.push(combined);
                }
            }
            Ok(())
        })?;
        Ok((out, metrics))
    }

    /// Execute the join and materialize all output rows.
    pub fn finish(self) -> Result<Vec<Vec<JsonValue>>> {
        self.finish_with_metrics().map(|(rows, _)| rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_external_merge_sorter_spills_and_cleans_up() {
        let base = std::env::temp_dir().join(format!("tdb_spill_sort_{}", now_unix_nanos()));
        let specs = vec![SpillSortSpec {
            desc: true,
            nulls_first: false,
        }];
        let mut sorter = ExternalMergeSorter::new(&base, specs, 16 * 1024);
        let spill_path = sorter.spill_dir.path().to_path_buf();
        for i in 0..2_000i64 {
            let k = (i * 7919) % 2_000;
            sorter
                .push(
                    vec![JsonValue::Int(k)],
                    vec![JsonValue::Int(k), JsonValue::String(format!("row_{k:04}"))],
                )
                .unwrap();
        }
        assert!(sorter.spilled_run_count() >= 2);
        assert!(sorter.spilled_bytes() > 0);
        let top10 = sorter.finish(5, Some(10)).unwrap();
        assert_eq!(top10.len(), 10);
        for (idx, row) in top10.iter().enumerate() {
            assert_eq!(row[0], JsonValue::Int(1999 - 5 - idx as i64));
        }
        // RAII Drop must remove the per-query spill directory cleanly!
        assert!(!spill_path.exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_external_hash_aggregator_spills_and_matches_exact() {
        let base = std::env::temp_dir().join(format!("tdb_spill_agg_{}", now_unix_nanos()));
        let mut agg = ExternalHashAggregator::new(&base, 24 * 1024);
        let spill_path = agg.spill_dir.path().to_path_buf();
        for i in 0..3_000u64 {
            let g = format!("user_{:04}", i % 600);
            agg.merge_group(
                vec![SpillGroupKey::Str(g)],
                vec![
                    SpillAcc::Count(1),
                    SpillAcc::Sum(i as f64, true),
                    SpillAcc::Min(i as f64),
                    SpillAcc::Max(i as f64),
                ],
            )
            .unwrap();
        }
        assert!(agg.spill_flushes() >= 2);
        let mut out: HashMap<String, (u64, f64, f64, f64)> = HashMap::new();
        agg.finalize_each(|k, accs| {
            let SpillGroupKey::Str(name) = &k[0] else {
                unreachable!();
            };
            let SpillAcc::Count(c) = accs[0] else { unreachable!() };
            let SpillAcc::Sum(s, _) = accs[1] else { unreachable!() };
            let SpillAcc::Min(mn) = accs[2] else { unreachable!() };
            let SpillAcc::Max(mx) = accs[3] else { unreachable!() };
            out.insert(name.clone(), (c, s, mn, mx));
            Ok(())
        })
        .unwrap();
        assert_eq!(out.len(), 600);
        // user_0000 saw i in {0, 600, 1200, 1800, 2400} -> count=5, sum=6000, min=0, max=2400
        assert_eq!(out["user_0000"], (5, 6000.0, 0.0, 2400.0));
        assert!(!spill_path.exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_external_merge_sorter_limit_zero_and_multipass_fan_in() {
        let base = std::env::temp_dir().join(format!("tdb_spill_lim0_{}", now_unix_nanos()));
        let specs = vec![SpillSortSpec {
            desc: false,
            nulls_first: true,
        }];
        // 1. LIMIT 0 with spilled runs MUST return 0 rows (not 1!)
        let mut sorter = ExternalMergeSorter::new(&base, specs.clone(), 16 * 1024);
        for i in 0..1_000i64 {
            sorter
                .push(
                    vec![JsonValue::Int(i)],
                    vec![JsonValue::Int(i), JsonValue::String(format!("r_{i:04}"))],
                )
                .unwrap();
        }
        assert!(sorter.spilled_run_count() >= 2);
        let empty = sorter.finish(0, Some(0)).unwrap();
        assert!(empty.is_empty(), "LIMIT 0 on spilled sorter must return 0 rows");

        // 2. Multi-pass merge (> 64 spilled runs -> capped at 64 runs/pass!)
        let mut big = ExternalMergeSorter::new(&base, specs, 16 * 1024);
        let total = 2_500i64;
        for i in 0..total {
            let k = (i * 1999) % total;
            big.push(
                vec![JsonValue::Int(k)],
                vec![
                    JsonValue::Int(k),
                    JsonValue::String(format!("payload_{k:04}_{}", "x".repeat(400))),
                ],
            )
            .unwrap();
        }
        assert!(
            big.spilled_run_count() > MAX_MERGE_FAN_IN,
            "expected > {MAX_MERGE_FAN_IN} runs to exercise multi-pass merge, got {}",
            big.spilled_run_count()
        );
        let top20 = big.finish(10, Some(20)).unwrap();
        assert_eq!(top20.len(), 20);
        for (idx, row) in top20.iter().enumerate() {
            assert_eq!(row[0], JsonValue::Int(10 + idx as i64));
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_spill_corrupt_crc_oversized_clen_and_vec_caps() {
        // 1. Oversized clen (> 64 MiB) rejected immediately without allocating 4 GiB!
        let mut huge_hdr = Vec::new();
        huge_hdr.extend_from_slice(SPILL_FRAME_MAGIC);
        huge_hdr.extend_from_slice(&(u32::MAX).to_le_bytes());
        huge_hdr.extend_from_slice(&0u32.to_le_bytes());
        let mut cursor = std::io::Cursor::new(huge_hdr);
        assert!(matches!(
            read_spill_frame(&mut cursor, None, b"aad"),
            Err(DbError::Corruption(_))
        ));

        // 2. Zero-length clen rejected!
        let mut zero_hdr = Vec::new();
        zero_hdr.extend_from_slice(SPILL_FRAME_MAGIC);
        zero_hdr.extend_from_slice(&0u32.to_le_bytes());
        zero_hdr.extend_from_slice(&0u32.to_le_bytes());
        let mut cursor = std::io::Cursor::new(zero_hdr);
        assert!(matches!(
            read_spill_frame(&mut cursor, None, b"aad"),
            Err(DbError::Corruption(_))
        ));

        // 3. Corrupt CRC32C rejected!
        let mut frame_buf = Vec::new();
        write_spill_frame(&mut frame_buf, b"hello_spill_world", None, b"aad").unwrap();
        let last = frame_buf.len() - 1;
        frame_buf[last] ^= 0xFF;
        let mut cursor = std::io::Cursor::new(frame_buf);
        assert!(matches!(
            read_spill_frame(&mut cursor, None, b"aad"),
            Err(DbError::Corruption(_))
        ));

        // 4. Oversized klen in RunReader rejected without OOM!
        let base = std::env::temp_dir().join(format!("tdb_spill_badvec_{}", now_unix_nanos()));
        fs::create_dir_all(&base).unwrap();
        let bad_run = base.join("bad_run.spill");
        let mut payload = Vec::new();
        varint::encode_u64(1, &mut payload); // 1 row
        varint::encode_u64((MAX_SPILL_VEC_LEN as u64) + 10, &mut payload); // huge klen!
        {
            let mut f = File::create(&bad_run).unwrap();
            write_spill_frame(&mut f, &payload, None, b"spill:bad_run.spill:frame:0").unwrap();
        }
        let mut rdr = RunReader::open(&bad_run, None).unwrap();
        assert!(matches!(rdr.next_row(), Err(DbError::Corruption(_))));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_spill_kms_aead_roundtrip_wrong_key_and_sweep_stale_dirs() {
        let base = std::env::temp_dir().join(format!("tdb_spill_kms_{}", now_unix_nanos()));
        let kr1 = KeyRing::new(1, [0x33u8; 32]);
        let kr_wrong = KeyRing::new(1, [0x44u8; 32]);

        // 1. KMS AEAD frame round-trip + wrong-key / missing-key / downgrade fail-closed!
        let secret = b"TOP_SECRET_SPILL_PAYLOAD_1234567890";
        let mut enc_frame = Vec::new();
        write_spill_frame(&mut enc_frame, secret, Some(&kr1), b"spill:test:frame:0").unwrap();
        assert!(
            !enc_frame.windows(secret.len()).any(|w| w == secret),
            "encrypted spill frame must never contain plaintext!"
        );
        // Correct key succeeds:
        let dec = read_spill_frame(
            &mut std::io::Cursor::new(&enc_frame),
            Some(&kr1),
            b"spill:test:frame:0",
        )
        .unwrap()
        .unwrap();
        assert_eq!(dec, secret);
        // Wrong key fails closed:
        assert!(
            read_spill_frame(
                &mut std::io::Cursor::new(&enc_frame),
                Some(&kr_wrong),
                b"spill:test:frame:0",
            )
            .is_err()
        );
        // Wrong AAD fails closed:
        assert!(
            read_spill_frame(
                &mut std::io::Cursor::new(&enc_frame),
                Some(&kr1),
                b"spill:test:frame:1",
            )
            .is_err()
        );
        // Missing key fails closed:
        assert!(
            read_spill_frame(&mut std::io::Cursor::new(&enc_frame), None, b"spill:test:frame:0")
                .is_err()
        );
        // Plaintext frame rejected when keyring is configured (downgrade protection!):
        let mut plain_frame = Vec::new();
        write_spill_frame(&mut plain_frame, secret, None, b"spill:test:frame:0").unwrap();
        assert!(
            read_spill_frame(
                &mut std::io::Cursor::new(&plain_frame),
                Some(&kr1),
                b"spill:test:frame:0",
            )
            .is_err()
        );

        // 2. ExternalMergeSorter + ExternalHashAggregator full KMS AEAD round-trip!
        let specs = vec![SpillSortSpec {
            desc: false,
            nulls_first: true,
        }];
        let mut sorter =
            ExternalMergeSorter::new(&base, specs, 16 * 1024).with_key_ring(Some(kr1.clone()));
        for i in (0..600i64).rev() {
            sorter
                .push(
                    vec![JsonValue::Int(i)],
                    vec![JsonValue::Int(i), JsonValue::String(format!("secret_{i:04}"))],
                )
                .unwrap();
        }
        assert!(sorter.spilled_run_count() >= 2);
        let sorted = sorter.finish(0, Some(5)).unwrap();
        assert_eq!(sorted.len(), 5);
        assert_eq!(sorted[0][0], JsonValue::Int(0));
        assert_eq!(sorted[4][0], JsonValue::Int(4));

        let mut agg = ExternalHashAggregator::new(&base, 16 * 1024).with_key_ring(Some(kr1));
        for i in 0..1_200u64 {
            let mut hll = HllSketch::new();
            hll.add_hash(i);
            let mut dd = DdSketch::new(0.01);
            dd.add((i % 50) as f64 + 1.0);
            agg.merge_group(
                vec![
                    SpillGroupKey::Int((i % 200) as i64),
                    SpillGroupKey::Bool(i % 2 == 0),
                    SpillGroupKey::Null,
                    SpillGroupKey::FloatBits((1.5f64).to_bits()),
                ],
                vec![
                    SpillAcc::Avg(i as f64, 1),
                    SpillAcc::Hll(hll),
                    SpillAcc::DdSketch(dd),
                    SpillAcc::Welford {
                        count: 1,
                        mean: i as f64,
                        m2: 0.0,
                    },
                    SpillAcc::AnyVal(Some(JsonValue::Int(i as i64)), true),
                ],
            )
            .unwrap();
        }
        assert!(agg.spill_flushes() >= 1);
        let mut group_cnt = 0usize;
        agg.finalize_each(|_k, accs| {
            assert_eq!(accs.len(), 5);
            group_cnt += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(group_cnt, 200);

        // 3. `sweep_stale_dirs` removes orphaned `q_*` directories cleanly!
        let orphan1 = base.join(".spill").join("q_99999_1_12345");
        let orphan2 = base.join(".spill").join("q_99999_2_67890");
        let keep_file = base.join(".spill").join("keep_me.txt");
        fs::create_dir_all(&orphan1).unwrap();
        fs::create_dir_all(&orphan2).unwrap();
        fs::write(orphan1.join("run_00000.spill"), b"orphaned").unwrap();
        fs::write(&keep_file, b"ok").unwrap();
        let swept = SpillDir::sweep_stale_dirs(&base);
        assert_eq!(swept, 2);
        assert!(!orphan1.exists());
        assert!(!orphan2.exists());
        assert!(keep_file.exists());
        let _ = fs::remove_dir_all(&base);
    }

    fn naive_nested_loop_join(
        probe: &[(Vec<JsonValue>, Vec<JsonValue>)],
        build: &[(Vec<JsonValue>, Vec<JsonValue>)],
        join_type: GraceJoinType,
        probe_w: usize,
        build_w: usize,
    ) -> Vec<Vec<JsonValue>> {
        let keys_eq = |a: &[JsonValue], b: &[JsonValue]| -> bool {
            match (canonicalize_join_key(a), canonicalize_join_key(b)) {
                (Some(ka), Some(kb)) => ka == kb,
                _ => false,
            }
        };
        let mut out = Vec::new();
        let mut build_matched = vec![false; build.len()];
        for (pk, pr) in probe {
            let mut matched = false;
            for (bi, (bk, br)) in build.iter().enumerate() {
                if keys_eq(pk, bk) {
                    matched = true;
                    build_matched[bi] = true;
                    match join_type {
                        GraceJoinType::Inner
                        | GraceJoinType::Left
                        | GraceJoinType::Right
                        | GraceJoinType::Full => {
                            let mut row = pr.clone();
                            row.extend_from_slice(br);
                            out.push(row);
                        }
                        GraceJoinType::Semi => {
                            out.push(pr.clone());
                            break;
                        }
                        GraceJoinType::Anti => {
                            break;
                        }
                    }
                }
            }
            if !matched {
                match join_type {
                    GraceJoinType::Left | GraceJoinType::Full => {
                        let mut row = pr.clone();
                        row.resize(probe_w + build_w, JsonValue::Null);
                        out.push(row);
                    }
                    GraceJoinType::Anti => {
                        out.push(pr.clone());
                    }
                    _ => {}
                }
            }
        }
        if matches!(join_type, GraceJoinType::Right | GraceJoinType::Full) {
            for (bi, (_, br)) in build.iter().enumerate() {
                if !build_matched[bi] {
                    let mut row = vec![JsonValue::Null; probe_w];
                    row.extend_from_slice(br);
                    out.push(row);
                }
            }
        }
        out
    }

    fn canonical_sort_rows(rows: &mut [Vec<JsonValue>]) {
        rows.sort_by(|a, b| {
            let sa: Vec<String> = a.iter().map(JsonValue::to_canonical_string).collect();
            let sb: Vec<String> = b.iter().map(JsonValue::to_canonical_string).collect();
            sa.cmp(&sb)
        });
    }

    #[test]
    fn test_external_grace_hash_join_all_modes_forced_spill_plain_and_kms() {
        let base = std::env::temp_dir().join(format!("tdb_grace_join_{}", now_unix_nanos()));
        let kr = KeyRing::new(1, [0xA7u8; 32]);

        // Dataset with:
        // - Composite 2-column join keys (Int/Float numeric equivalence + String)
        // - Heavily skewed hot key ("hot", 7) with many duplicates on both sides
        // - SQL NULL keys in col 0, col 1, or both on both sides
        // - Unmatched probe keys and unmatched build keys
        let mut build_data: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = Vec::new();
        for i in 0..220i64 {
            let key = if i < 35 {
                vec![JsonValue::Int(7), JsonValue::String("hot".into())]
            } else if i < 50 {
                vec![JsonValue::Null, JsonValue::String(format!("bn_{i}"))]
            } else if i < 60 {
                vec![JsonValue::Int(i), JsonValue::Null]
            } else if i % 4 == 0 {
                // Float 5.0 must match Int 5 on probe side!
                vec![JsonValue::Float((i % 30) as f64), JsonValue::String(format!("k_{}", i % 30))]
            } else if i < 160 {
                vec![JsonValue::Int(i % 45), JsonValue::String(format!("k_{}", i % 45))]
            } else {
                vec![JsonValue::Int(10_000 + i), JsonValue::String(format!("only_b_{i}"))]
            };
            let row = vec![
                JsonValue::Int(i),
                JsonValue::String(format!("build_secret_payload_{i:04}")),
            ];
            build_data.push((key, row));
        }

        let mut probe_data: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = Vec::new();
        for j in 0..180i64 {
            let key = if j < 20 {
                vec![JsonValue::Int(7), JsonValue::String("hot".into())]
            } else if j < 35 {
                vec![JsonValue::Null, JsonValue::String(format!("pn_{j}"))]
            } else if j < 45 {
                vec![JsonValue::Int(j), JsonValue::Null]
            } else if j < 130 {
                vec![JsonValue::Int(j % 45), JsonValue::String(format!("k_{}", j % 45))]
            } else {
                vec![JsonValue::Int(20_000 + j), JsonValue::String(format!("only_p_{j}"))]
            };
            let row = vec![
                JsonValue::Int(j),
                JsonValue::String(format!("probe_val_{j:04}")),
                JsonValue::Bool(j % 2 == 0),
            ];
            probe_data.push((key, row));
        }

        let all_modes = [
            GraceJoinType::Inner,
            GraceJoinType::Left,
            GraceJoinType::Right,
            GraceJoinType::Full,
            GraceJoinType::Semi,
            GraceJoinType::Anti,
        ];

        for &mode in &all_modes {
            let mut expected = naive_nested_loop_join(&probe_data, &build_data, mode, 3, 2);
            canonical_sort_rows(&mut expected);

            // 1. In-memory adaptive fast path (high budget -> zero disk I/O!)
            let mut mem_join = ExternalGraceHashJoin::new(&base, mode, 64 * 1024 * 1024)
                .with_widths(3, 2);
            let mem_dir = mem_join.spill_dir_path().to_path_buf();
            for (k, r) in &build_data {
                mem_join.push_build(k.clone(), r.clone()).unwrap();
            }
            for (k, r) in &probe_data {
                mem_join.push_probe(k.clone(), r.clone()).unwrap();
            }
            assert!(!mem_join.spilled(), "mode {mode:?} should stay in RAM under 64 MiB");
            assert!(!mem_dir.exists(), "zero temp dir creation when in RAM");
            let (mut mem_rows, mem_metrics) = mem_join.finish_with_metrics().unwrap();
            assert!(!mem_metrics.spilled);
            assert_eq!(mem_metrics.spilled_bytes, 0);
            canonical_sort_rows(&mut mem_rows);
            assert_eq!(mem_rows, expected, "in-memory parity mismatch for {mode:?}");

            // 2. Forced Grace-Hash spill (4096 bytes) WITHOUT KMS encryption
            let mut plain_join = ExternalGraceHashJoin::new(&base, mode, 4096).with_widths(3, 2);
            let plain_dir = plain_join.spill_dir_path().to_path_buf();
            for (k, r) in &build_data {
                plain_join.push_build(k.clone(), r.clone()).unwrap();
            }
            for (k, r) in &probe_data {
                plain_join.push_probe(k.clone(), r.clone()).unwrap();
            }
            assert!(plain_join.spilled(), "mode {mode:?} must spill at 4096B budget");
            assert_eq!(plain_join.partitions(), 32);
            let (mut plain_rows, plain_metrics) = plain_join.finish_with_metrics().unwrap();
            assert!(plain_metrics.spilled);
            assert!(plain_metrics.spilled_bytes > 0);
            assert_eq!(plain_metrics.partitions, 32);
            assert!(!plain_dir.exists(), "RAII Drop must delete spill dir");
            canonical_sort_rows(&mut plain_rows);
            assert_eq!(plain_rows, expected, "spilled plain parity mismatch for {mode:?}");

            // 3. Forced Grace-Hash spill (4096 bytes) WITH KMS KeyRing AEAD encryption
            let mut kms_join = ExternalGraceHashJoin::new(&base, mode, 4096)
                .with_key_ring(Some(kr.clone()))
                .with_widths(3, 2);
            let kms_dir = kms_join.spill_dir_path().to_path_buf();
            for (k, r) in &build_data {
                kms_join.push_build(k.clone(), r.clone()).unwrap();
            }
            for (k, r) in &probe_data {
                kms_join.push_probe(k.clone(), r.clone()).unwrap();
            }
            assert!(kms_join.spilled());
            // Verify zero plaintext leakage on disk across all spilled KMS files!
            for entry in fs::read_dir(&kms_dir).unwrap().flatten() {
                let raw = fs::read(entry.path()).unwrap();
                assert!(
                    !raw.windows(b"build_secret_payload_".len())
                        .any(|w| w == b"build_secret_payload_"),
                    "KMS-encrypted join spill file must never contain plaintext!"
                );
            }
            let (mut kms_rows, kms_metrics) = kms_join.finish_with_metrics().unwrap();
            assert!(kms_metrics.spilled);
            assert!(kms_metrics.spilled_bytes > 0);
            assert!(!kms_dir.exists(), "RAII Drop must delete KMS spill dir");
            canonical_sort_rows(&mut kms_rows);
            assert_eq!(kms_rows, expected, "spilled KMS parity mismatch for {mode:?}");
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_external_grace_hash_join_tamper_rejection_and_raii_cleanup() {
        let base = std::env::temp_dir().join(format!("tdb_grace_tamper_{}", now_unix_nanos()));
        let kr = KeyRing::new(1, [0x5Cu8; 32]);

        for use_kms in [false, true] {
            let mut join = ExternalGraceHashJoin::new(&base, GraceJoinType::Inner, 4096)
                .with_key_ring(if use_kms { Some(kr.clone()) } else { None })
                .with_widths(2, 2);
            let spill_path = join.spill_dir_path().to_path_buf();
            for i in 0..200i64 {
                join.push_build(
                    vec![JsonValue::Int(i % 50)],
                    vec![JsonValue::Int(i), JsonValue::String(format!("secret_row_{i:04}"))],
                )
                .unwrap();
            }
            for i in 0..100i64 {
                join.push_probe(
                    vec![JsonValue::Int(i % 50)],
                    vec![JsonValue::Int(i), JsonValue::String(format!("probe_row_{i:04}"))],
                )
                .unwrap();
            }
            assert!(join.spilled());
            // Corrupt a spilled build partition file on disk!
            let target_file = fs::read_dir(&spill_path)
                .unwrap()
                .flatten()
                .map(|e| e.path())
                .find(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|s| s.starts_with("join_build_p"))
                })
                .expect("expected at least one spilled build partition file");
            let mut bytes = fs::read(&target_file).unwrap();
            assert!(bytes.len() > 16);
            let flip_idx = bytes.len() - 3;
            bytes[flip_idx] ^= 0xAA;
            fs::write(&target_file, &bytes).unwrap();

            let err = join.finish();
            assert!(
                matches!(err, Err(DbError::Corruption(_))),
                "corrupted spill file (use_kms={use_kms}) must fail closed with Corruption, got: {err:?}"
            );
            assert!(
                !spill_path.exists(),
                "RAII Drop must still clean up spill dir on corruption error"
            );
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_out_of_core_group_by_and_join_spill_parity_through_db_query() {
        use crate::engine::{DbConfig, TrajectDb};
        use crate::model::eval::EvalScore;
        use crate::model::ids::{SpanId, TraceId};
        use crate::model::span::Span;

        let ts = now_unix_nanos();
        let dir_mem = std::env::temp_dir().join(format!("tdb_qspill_mem_{ts}"));
        let dir_spill = std::env::temp_dir().join(format!("tdb_qspill_disk_{ts}"));
        let dir_env = std::env::temp_dir().join(format!("tdb_qspill_env_{ts}"));

        let mut cfg_mem = DbConfig::new(&dir_mem);
        cfg_mem.enable_query_cache = false;
        cfg_mem.max_query_memory_bytes = 256 * 1024 * 1024;
        cfg_mem.query_spill_threshold_bytes = None;

        let mut cfg_spill = DbConfig::new(&dir_spill);
        cfg_spill.enable_query_cache = false;
        // Tight memory budget + 4 KiB spill threshold + KMS AEAD key_ring!
        cfg_spill.max_query_memory_bytes = 2 * 1024 * 1024;
        cfg_spill.query_spill_threshold_bytes = Some(4096);
        cfg_spill.key_ring = Some(KeyRing::new(1, [0x71u8; 32]));

        let mut cfg_env = DbConfig::new(&dir_env);
        cfg_env.enable_query_cache = false;
        cfg_env.query_spill_threshold_bytes = None;

        let db_mem = TrajectDb::open(cfg_mem).unwrap();
        let db_spill = TrajectDb::open(cfg_spill).unwrap();
        let db_env = TrajectDb::open(cfg_env).unwrap();

        let mut spans = Vec::new();
        let mut scores = Vec::new();
        for i in 0..480u64 {
            let user_idx = i % 160;
            let tid = TraceId((10_000 + i as u128).to_be_bytes());
            let sid = SpanId((50_000 + i).to_be_bytes());
            let start_ns = 1_700_000_000_000_000_000 + i * 1_000_000;
            let end_ns = start_ns + ((i % 25) + 1) * 1_000_000;
            let status = if i % 9 == 0 { "ERROR" } else { "OK" };
            let span_json = format!(
                r#"{{"trace_id":"{}","span_id":"{}","name":"span_{i}","kind":"LLM","user_id":"user_{user_idx:04}","model":"model_{}","start_ns":{start_ns},"end_ns":{end_ns},"input_tokens":{},"output_tokens":{},"cost_usd":{},"status":"{status}"}}"#,
                tid.to_hex(),
                sid.to_hex(),
                i % 5,
                10 + (i % 50),
                20 + (i % 70),
                ((i % 17) as f64) * 0.01 + 0.005,
            );
            let sp = Span::from_json(&crate::codec::json::parse(&span_json).unwrap()).unwrap();
            spans.push(sp);

            if i % 2 == 0 {
                let score_json = format!(
                    r#"{{"score_id":"sc_{i:04}","trace_id":"{}","name":"metric_{:03}","value_num":{},"value_cat":"user_{user_idx:04}","source":"LLM_JUDGE"}}"#,
                    tid.to_hex(),
                    (i / 2) % 120,
                    ((i % 100) as f64) / 100.0,
                );
                let sc =
                    EvalScore::from_json(&crate::codec::json::parse(&score_json).unwrap()).unwrap();
                scores.push(sc);
            }
        }

        for db in [&db_mem, &db_spill, &db_env] {
            db.ingest_spans(spans[..240].to_vec()).unwrap();
            db.flush().unwrap();
            db.ingest_spans(spans[240..].to_vec()).unwrap();
            db.ingest_scores_as_role(scores.clone(), None).unwrap();
        }

        // 1. Vectorized spans GROUP BY (segment + memtable) with HAVING + ORDER BY + LIMIT
        //    (round float SUM in ORDER BY to 6 decimals so 1-ULP IEEE-754 merge-order variance
        //     cannot break mathematically tied `total_cost` groups across spill flushes!)
        let q_spans_gb = "SELECT user_id, COUNT(*) AS cnt, SUM(cost_usd) AS total_cost, \
            AVG(duration_ms) AS avg_dur, MIN(input_tokens) AS min_in, MAX(output_tokens) AS max_out \
            FROM spans GROUP BY user_id HAVING COUNT(*) >= 2 \
            ORDER BY ROUND(total_cost, 6) DESC, user_id ASC LIMIT 30";
        let r_mem = db_mem.query(q_spans_gb).unwrap();
        let r_spill = db_spill.query(q_spans_gb).unwrap();
        assert_eq!(r_mem.columns, r_spill.columns);
        assert_eq!(r_mem.rows.len(), 30);
        assert_eq!(r_spill.rows.len(), r_mem.rows.len());
        for (a, b) in r_mem.rows.iter().zip(r_spill.rows.iter()) {
            assert_eq!(a[0], b[0]); // user_id
            assert_eq!(a[1], b[1]); // cnt
            assert!((a[2].as_f64().unwrap() - b[2].as_f64().unwrap()).abs() < 1e-9);
            assert!((a[3].as_f64().unwrap() - b[3].as_f64().unwrap()).abs() < 1e-9);
            assert_eq!(a[4], b[4]);
            assert_eq!(a[5], b[5]);
        }

        // 2. General-purpose execute_aggregation GROUP BY on `scores`
        let q_scores_gb = "SELECT name, COUNT(*) AS cnt, SUM(value_num) AS s, \
            AVG(value_num) AS a, MIN(value_num) AS mn, MAX(value_num) AS mx \
            FROM scores GROUP BY name ORDER BY name ASC";
        let s_mem = db_mem.query(q_scores_gb).unwrap();
        let s_spill = db_spill.query(q_scores_gb).unwrap();
        assert_eq!(s_mem.columns, s_spill.columns);
        assert_eq!(s_mem.rows.len(), 120);
        assert_eq!(s_spill.rows.len(), s_mem.rows.len());
        for (a, b) in s_mem.rows.iter().zip(s_spill.rows.iter()) {
            assert_eq!(a[0], b[0]);
            assert_eq!(a[1], b[1]);
            assert!((a[2].as_f64().unwrap() - b[2].as_f64().unwrap()).abs() < 1e-9);
            assert!((a[3].as_f64().unwrap() - b[3].as_f64().unwrap()).abs() < 1e-9);
            assert!((a[4].as_f64().unwrap() - b[4].as_f64().unwrap()).abs() < 1e-9);
            assert!((a[5].as_f64().unwrap() - b[5].as_f64().unwrap()).abs() < 1e-9);
        }

        // 3. Forced-spill Grace-Hash JOIN (`LEFT JOIN` and `INNER JOIN`) through TrajectDb::query
        let q_join = "SELECT s.user_id, sc.name, sc.value_num \
            FROM spans s LEFT JOIN scores sc ON s.trace_id = sc.trace_id \
            ORDER BY s.user_id ASC, sc.name ASC LIMIT 50";
        let j_mem = db_mem.query(q_join).unwrap();
        let j_spill = db_spill.query(q_join).unwrap();
        assert_eq!(j_mem.columns, j_spill.columns);
        assert_eq!(j_mem.rows, j_spill.rows);

        // 4. TRAJECTDB_SPILL_MEMORY_MB environment variable wiring check
        // SAFETY: unit test restores the environment variable immediately after reading.
        unsafe {
            std::env::set_var("TRAJECTDB_SPILL_MEMORY_MB", "0.004");
        }
        let env_bytes = crate::query::executor::QueryExecutionContext::env_spill_memory_bytes();
        let r_env = db_env.query(q_spans_gb).unwrap();
        let s_env = db_env.query(q_scores_gb).unwrap();
        unsafe {
            std::env::remove_var("TRAJECTDB_SPILL_MEMORY_MB");
        }
        assert!(env_bytes.is_some_and(|b| (4000..=4500).contains(&b)));
        assert_eq!(r_env.rows.len(), r_mem.rows.len());
        assert_eq!(s_env.rows.len(), s_mem.rows.len());

        // 5. Verify RAII cleaned up all temporary `q_*` spill directories!
        for d in [&dir_spill, &dir_env] {
            let spill_root = d.join(".spill");
            if spill_root.exists() {
                let remaining: Vec<_> = fs::read_dir(&spill_root)
                    .unwrap()
                    .flatten()
                    .collect();
                assert!(
                    remaining.is_empty(),
                    "expected zero leftover spill dirs under {}, found {:?}",
                    spill_root.display(),
                    remaining
                );
            }
        }

        drop(db_mem);
        drop(db_spill);
        drop(db_env);
        let _ = fs::remove_dir_all(&dir_mem);
        let _ = fs::remove_dir_all(&dir_spill);
        let _ = fs::remove_dir_all(&dir_env);
    }

    #[test]
    fn test_spill_acc_min_max_json_types_and_64bit_precision() {
        let base = std::env::temp_dir().join(format!("tdb_spill_min_max_json_{}", now_unix_nanos()));
        let mut agg = ExternalHashAggregator::new(&base, 16 * 1024);
        let base_ns: i64 = 1_700_000_000_000_000_000; // > 2^53 (exact i64 needed!)
        for i in 0..1_200i64 {
            let g = format!("grp_{:03}", i % 200);
            let s_val = if i % 10 == 0 {
                None
            } else {
                Some(JsonValue::String(format!("model_{:04}", (i * 37) % 1000)))
            };
            let ts_val = if g == "grp_199" {
                None // all-NULL group!
            } else {
                Some(JsonValue::Int(base_ns + i))
            };
            let b_val = Some(JsonValue::Bool(i % 400 >= 200));
            let f_val = Some(JsonValue::Float((i % 50) as f64 + 0.25));
            agg.merge_group(
                vec![SpillGroupKey::Str(g)],
                vec![
                    SpillAcc::MinJson(s_val.clone()),
                    SpillAcc::MaxJson(s_val),
                    SpillAcc::MinJson(ts_val.clone()),
                    SpillAcc::MaxJson(ts_val),
                    SpillAcc::MinJson(b_val.clone()),
                    SpillAcc::MaxJson(b_val),
                    SpillAcc::MinJson(f_val.clone()),
                    SpillAcc::MaxJson(f_val),
                ],
            )
            .unwrap();
        }
        assert!(
            agg.spill_flushes() >= 2,
            "expected multiple spill flushes to exercise MinJson/MaxJson codec"
        );
        let mut results: HashMap<String, Vec<Option<JsonValue>>> = HashMap::new();
        agg.finalize_each(|k, accs| {
            let SpillGroupKey::Str(name) = &k[0] else {
                unreachable!();
            };
            let vals: Vec<Option<JsonValue>> = accs
                .into_iter()
                .map(|a| match a {
                    SpillAcc::MinJson(v) | SpillAcc::MaxJson(v) => v,
                    _ => unreachable!(),
                })
                .collect();
            results.insert(name.clone(), vals);
            Ok(())
        })
        .unwrap();

        assert_eq!(results.len(), 200);
        // grp_001 saw i in {1, 201, 401, 601, 801, 1001}
        let g1 = &results["grp_001"];
        assert_eq!(g1[0], Some(JsonValue::String("model_0037".into())));
        assert_eq!(g1[1], Some(JsonValue::String("model_0837".into())));
        // Exact 64-bit i64 preserved (> 2^53)
        assert_eq!(g1[2], Some(JsonValue::Int(base_ns + 1)));
        assert_eq!(g1[3], Some(JsonValue::Int(base_ns + 1001)));
        // Exact Bool preserved
        assert_eq!(g1[4], Some(JsonValue::Bool(false)));
        assert_eq!(g1[5], Some(JsonValue::Bool(true)));
        // Exact Float preserved
        assert_eq!(g1[6], Some(JsonValue::Float(1.25)));
        assert_eq!(g1[7], Some(JsonValue::Float(1.25)));

        // grp_199 had all-NULL timestamps -> None
        let g199 = &results["grp_199"];
        assert_eq!(g199[2], None);
        assert_eq!(g199[3], None);

        let _ = fs::remove_dir_all(&base);
    }
}
