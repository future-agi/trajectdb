//! General-purpose columnar scan and deduplication accelerators:
//!
//! 1. **Zero-Copy Parallel 256-Way Radix Dictionary Dedup** (`COUNT(DISTINCT str_col)` on
//!    `COL_ENC_DICT_STR_FDBP` / `COL_ENC_DICT_STR`): reads ONLY dictionary headers (zero row-code
//!    reads, zero string byte copies!), scatters compact 16-byte `(hash, entry_off, seg_idx, byte_len)`
//!    handles across 256 radix partitions in parallel, and deduplicates each partition in an L2-resident
//!    16B/slot open-addressed table that dereferences segment dictionary bytes ONLY on 64-bit hash match.
//! 2. **Lazy `.ctb` Split-Block Bloom Pruning for 2-Phase Unordered `GROUP BY ... LIMIT K`**:
//!    prunes Phase-2 segments in parallel across all non-temporal integer group columns using both
//!    zone maps and per-segment `.ctb` Split-Block Bloom filters before reading ANY `.ctseg` data block
//!    (zero false negatives; absent/corrupt `.ctb` falls back conservatively).
//! 3. **Native `DICT_STR_FDBP` / `DICT_STR` Direct Length Pass + `HAVING COUNT(*) > T` Heavy-Hitter
//!    Pre-Filter**: direct 128-row BP128 block scanning with O(1) constant-key & constant-code fast
//!    paths, branchless empty-string skipping, and an optional `g_col`-only Phase-0 heavy-hitter
//!    pre-filter that skips reading string blocks for segments & constant-key blocks that cannot
//!    satisfy `HAVING COUNT(*) > T`.
//! 4. **Register-Level Consecutive-Row Duplicate Skip + Direct 128-Row BP128 Unpack** for ungrouped
//!    `COUNT(DISTINCT int_col)`: unpacks BP128 blocks straight into an L1 `[u64; 128]` register buffer
//!    with O(1) constant-block emission and `if v == prev_val { continue; }` before touching
//!    `L1I64PreDedup`.

use std::sync::OnceLock;

use super::*;

#[cfg(test)]
pub(super) static DICT_DISTINCT_RADIX_FAST_EXECUTIONS: AtomicU64 = AtomicU64::new(0);
#[cfg(test)]
pub(super) static UNORDERED_LIMIT_BLOOM_PRUNED_SEGS: AtomicU64 = AtomicU64::new(0);
#[cfg(test)]
pub(super) static DICT_LEN_FDBP_DIRECT_TILES: AtomicU64 = AtomicU64::new(0);
#[cfg(test)]
pub(super) static DICT_LEN_HAVING_PRUNED_SEGS: AtomicU64 = AtomicU64::new(0);

// =============================================================================
// 1. Zero-Copy Parallel 256-Way Radix Dictionary Dedup (COUNT(DISTINCT str_col))
// =============================================================================

/// 64-bit byte-slice hash with splitmix64 avalanche so BOTH the top 8 bits (256-way radix
/// partition) and the low bits (Pass-2 open-addressed probe) are uniformly distributed and
/// completely orthogonal.
#[inline(always)]
fn ct_hash_bytes_strong(bytes: &[u8]) -> u64 {
    let mut h = ct_hash_bytes(bytes);
    h = h.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
    h ^ (h >> 33)
}

/// Pinned read-only backing buffer for one segment's dictionary entries:
/// - `LenPrefixed`: zero-copy slice of `[len: u32][bytes]` from a cached canonical block or legacy
///   v1 `flags & 0x08` header-only pread.
/// - `FlatHeader`: `DictStrFdbpHeader` loaded via partial `pread` on Compact V2 blocks
///   with zero BP128 row-code I/O and no re-packing.
enum DictSegBacking {
    LenPrefixed {
        buf: Arc<Vec<u8>>,
        base_off: usize,
        dict_end: usize,
    },
    FlatHeader(Arc<DictStrFdbpHeader>),
}

impl DictSegBacking {
    /// Returns the dictionary entry bytes for `entry_off` (byte offset for `LenPrefixed`,
    /// dictionary code index for `FlatHeader` — both validated during Pass 1).
    #[inline(always)]
    fn entry_bytes(&self, entry_off: u32) -> &[u8] {
        match self {
            Self::LenPrefixed { buf, base_off, .. } => {
                let p = *base_off + (entry_off as usize);
                let slen = u32::from_le_bytes(buf[p..p + 4].try_into().unwrap()) as usize;
                &buf[p + 4..p + 4 + slen]
            }
            Self::FlatHeader(hdr) => hdr.dict_bytes(entry_off as usize),
        }
    }
}

/// Compact 16-byte handle scattered across 256 radix partitions without string byte copies.
/// `entry_off == u32::MAX` is reserved as the empty-slot sentinel in [`FlatDictRefSet`].
#[derive(Clone, Copy)]
#[repr(C)]
struct DictRadixEntry {
    hash: u64,
    entry_off: u32,
    seg_idx: u16,
    byte_len: u16,
}

impl DictRadixEntry {
    const EMPTY_OFF: u32 = u32::MAX;
    const EMPTY: Self = Self {
        hash: 0,
        entry_off: Self::EMPTY_OFF,
        seg_idx: 0,
        byte_len: 0,
    };
}

/// Worker-reused L2-resident 16B/slot open-addressed table for zero-copy dictionary deduplication.
/// Dereferences `DictSegBacking::entry_bytes` ONLY when BOTH `hash` and `byte_len` match!
struct FlatDictRefSet {
    slots: Vec<DictRadixEntry>,
    mask: usize,
    len: usize,
}

impl FlatDictRefSet {
    #[inline]
    fn with_capacity(est: usize) -> Self {
        let cap = (est.saturating_mul(2)).max(64).next_power_of_two();
        Self {
            slots: vec![DictRadixEntry::EMPTY; cap],
            mask: cap - 1,
            len: 0,
        }
    }

    #[inline]
    fn ensure_capacity_empty(&mut self, est: usize) {
        debug_assert_eq!(self.len, 0);
        let needed = (est.saturating_add(1).saturating_mul(3) / 2 + 2)
            .max(64)
            .next_power_of_two();
        if needed > self.slots.len() {
            self.slots = vec![DictRadixEntry::EMPTY; needed];
            self.mask = needed - 1;
        }
    }

    #[inline]
    fn clear(&mut self) {
        if self.len > 0 {
            self.slots.fill(DictRadixEntry::EMPTY);
            self.len = 0;
        }
    }

    #[inline(always)]
    fn insert(&mut self, entry: DictRadixEntry, backings: &[Option<&DictSegBacking>]) {
        if (self.len + 1) * 3 >= self.slots.len() * 2 {
            self.grow();
        }
        let mut idx = (entry.hash as usize) & self.mask;
        loop {
            let slot = self.slots[idx];
            if slot.entry_off == DictRadixEntry::EMPTY_OFF {
                self.slots[idx] = entry;
                self.len += 1;
                return;
            }
            if slot.hash == entry.hash && slot.byte_len == entry.byte_len {
                let a = backings[slot.seg_idx as usize]
                    .unwrap()
                    .entry_bytes(slot.entry_off);
                let b = backings[entry.seg_idx as usize]
                    .unwrap()
                    .entry_bytes(entry.entry_off);
                if a == b {
                    return;
                }
            }
            idx = (idx + 1) & self.mask;
        }
    }

    #[cold]
    fn grow(&mut self) {
        let new_cap = (self.slots.len() * 2).max(64);
        let new_mask = new_cap - 1;
        let mut new_slots = vec![DictRadixEntry::EMPTY; new_cap];
        for &s in &self.slots {
            if s.entry_off != DictRadixEntry::EMPTY_OFF {
                let mut idx = (s.hash as usize) & new_mask;
                while new_slots[idx].entry_off != DictRadixEntry::EMPTY_OFF {
                    idx = (idx + 1) & new_mask;
                }
                new_slots[idx] = s;
            }
        }
        self.slots = new_slots;
        self.mask = new_mask;
    }
}

enum LoadedSegDict {
    Empty,
    NotApplicable,
    Ready {
        backing: DictSegBacking,
        dict_len: usize,
        require_exact_end: bool,
    },
    ReadyFlat(Arc<DictStrFdbpHeader>),
}

/// Extract `(base_off, dict_end, dict_len, require_exact_end)` from an in-memory raw `.ctseg`
/// block if it is `COL_ENC_DICT_STR_FDBP` or `COL_ENC_DICT_STR`.
fn parse_raw_block_dict_slice(raw: &Arc<Vec<u8>>) -> Result<LoadedSegDict> {
    if raw.is_empty() {
        return Ok(LoadedSegDict::NotApplicable);
    }
    match raw[0] {
        COL_ENC_DICT_STR_FDBP => {
            let body = &raw[1..];
            if body.len() < 5 {
                return Err(DbError::Corruption(
                    "truncated FDBP dict string header".into(),
                ));
            }
            let flags = body[0];
            if (flags & !DICT_FDBP_CANONICAL_VALID_FLAGS) != 0 {
                return Err(DbError::Corruption(format!(
                    "invalid FDBP dict string flags {flags:#x}"
                )));
            }
            let has_dict_bytes_len = (flags & 0x08) != 0;
            let dict_len = usize::try_from(u32::from_le_bytes(body[1..5].try_into().unwrap()))
                .map_err(|_| DbError::Corruption("FDBP dict_len overflow".into()))?;
            let (base_off, dict_end, require_exact_end) = if has_dict_bytes_len {
                if body.len() < 9 {
                    return Err(DbError::Corruption(
                        "truncated FDBP dict_bytes_len header".into(),
                    ));
                }
                let dict_bytes_len = u32::from_le_bytes(body[5..9].try_into().unwrap()) as usize;
                let end = 9usize
                    .checked_add(dict_bytes_len)
                    .filter(|&e| e <= body.len())
                    .ok_or_else(|| DbError::Corruption("truncated FDBP dict bytes".into()))?;
                if dict_len > dict_bytes_len / 4 {
                    return Err(DbError::Corruption(format!(
                        "corrupt FDBP dict_len {dict_len} exceeds dict_bytes_len capacity {}",
                        dict_bytes_len / 4
                    )));
                }
                (1 + 9, 1 + end, true)
            } else {
                if dict_len > (body.len().saturating_sub(5)) / 4 {
                    return Err(DbError::Corruption(
                        "corrupt FDBP dict_len exceeds body capacity".into(),
                    ));
                }
                (1 + 5, raw.len(), false)
            };
            if dict_end.saturating_sub(base_off) >= DictRadixEntry::EMPTY_OFF as usize {
                return Ok(LoadedSegDict::NotApplicable);
            }
            Ok(LoadedSegDict::Ready {
                backing: DictSegBacking::LenPrefixed {
                    buf: Arc::clone(raw),
                    base_off,
                    dict_end,
                },
                dict_len,
                require_exact_end,
            })
        }
        COL_ENC_DICT_STR => {
            // Legacy `COL_ENC_DICT_STR` has no entry-count checksum/validation without decoding
            // all row codes; let the standard full-block validator handle it so out-of-bounds
            // row codes always report `DbError::Corruption`.
            Ok(LoadedSegDict::NotApplicable)
        }
        _ => Ok(LoadedSegDict::NotApplicable),
    }
}

/// Load ONLY the dictionary bytes of `dist_cid` for `seg` (zero row-code scan on cached OR cold
/// `CTSEG_CODEC_RAW + COL_ENC_DICT_STR_FDBP` with `flags & 0x08`!).
///
/// A dictionary read from the segment file is charged to `dict_mem`, which must live as long as
/// the returned backing. One found in `block_cache` is not charged: the cache size bounds it.
fn load_seg_dict_backing_header_only(
    seg: &CtsegMeta,
    schema: &CustomTableSchema,
    dist_col_idx: usize,
    dist_cid: u32,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
    dict_mem: &CtAtomicMemGuard,
) -> Result<LoadedSegDict> {
    if schema
        .col_cleared_before_seq
        .get(&dist_cid)
        .is_some_and(|&c| c > seg.min_write_seq)
    {
        return Ok(LoadedSegDict::Empty);
    }
    let Some(col_entry) = seg.cols_by_id.get(&dist_cid) else {
        return Ok(LoadedSegDict::Empty);
    };
    if col_entry.col_type != schema.columns[dist_col_idx].col_type {
        return Ok(LoadedSegDict::NotApplicable);
    }
    if col_entry.non_null_count == 0 {
        return Ok(LoadedSegDict::Empty);
    }

    // 1. Hot block_cache hit: zero allocation, zero decompression, zero string copies!
    let cache_allowed = !seg.tde_encrypted || key_ring.is_some_and(|kr| kr.has_master_key());
    if cache_allowed
        && let Some(cache) = block_cache
        && CtBlockCache::is_cacheable(schema, dist_cid)
    {
        if let Some(hdr) = cache.get_dict_header(
            &schema.name,
            seg.seg_id,
            dist_cid,
            seg.row_count as usize,
        ) {
            if hdr.dict_len() >= DictRadixEntry::EMPTY_OFF as usize {
                return Ok(LoadedSegDict::NotApplicable);
            }
            return Ok(LoadedSegDict::ReadyFlat(hdr));
        }
        if let Some(raw) = cache.get(&schema.name, seg.seg_id, dist_cid) {
            return parse_raw_block_dict_slice(&raw);
        }
    }

    let comp_len = col_entry.compressed_len as usize;
    if comp_len < 11 {
        return Ok(LoadedSegDict::NotApplicable);
    }

    // 2. Cold non-TDE v2+ segment: probe first 64 KiB for `CTSEG_CODEC_RAW + COL_ENC_DICT_STR_FDBP`
    //    with `flags & 0x08` (`dict_bytes_len`) so we NEVER read or decompress the BP128 row codes!
    if !seg.tde_encrypted && seg.format_version != CTSEG_VERSION_V1 {
        let mut rdr = seg.open_reader()?;
        let probe_len = comp_len.min(65_536);
        let mut probe = rdr.read_range_exact(col_entry.offset, probe_len)?;
        if probe.len() >= 11 && probe[0] == CTSEG_CODEC_RAW {
            if probe[1] != COL_ENC_DICT_STR_FDBP {
                // Immediately bail out on non-FDBP columns (`COL_ENC_STRING_TILED_ZSTD`,
                // `ZDF3`, `HEX32`, or legacy `COL_ENC_DICT_STR`) with 0 extra I/O!
                return Ok(LoadedSegDict::NotApplicable);
            } else {
                let flags = probe[2];
                if (flags & DICT_FDBP_FLAG_COMPACT_V2) != 0 {
                    // Compact V2 front-coded Zstd dictionary: delegate to the real
                    // partial-pread header reader (no BP128 row-code I/O or block_cache
                    // pollution!).
                    if let Some(hdr) = read_dict_str_fdbp_header_only(
                        seg,
                        schema,
                        dist_cid,
                        key_ring,
                        block_cache,
                    )? {
                        if hdr.dict_len() >= DictRadixEntry::EMPTY_OFF as usize {
                            return Ok(LoadedSegDict::NotApplicable);
                        }
                        // The decoded size is known only now, so one header per worker can
                        // briefly exceed the budget.
                        dict_mem.reserve(hdr.heap_bytes())?;
                        return Ok(LoadedSegDict::ReadyFlat(hdr));
                    }
                    return Ok(LoadedSegDict::NotApplicable);
                }
                let has_dict_bytes_len = (flags & 0x08) != 0;
                if has_dict_bytes_len && (flags & 0x04) == 0 {
                    if (flags & !DICT_FDBP_CANONICAL_VALID_FLAGS) != 0 {
                        return Err(DbError::Corruption(format!(
                            "invalid FDBP dict string flags {flags:#x}"
                        )));
                    }
                    let dict_len =
                        usize::try_from(u32::from_le_bytes(probe[3..7].try_into().unwrap()))
                            .map_err(|_| DbError::Corruption("FDBP dict_len overflow".into()))?;
                    let dict_bytes_len =
                        u32::from_le_bytes(probe[7..11].try_into().unwrap()) as usize;
                    if dict_len > dict_bytes_len / 4 {
                        return Err(DbError::Corruption(format!(
                            "corrupt FDBP dict_len {dict_len} exceeds dict_bytes_len capacity {}",
                            dict_bytes_len / 4
                        )));
                    }
                    let Some(total_needed) = 11usize.checked_add(dict_bytes_len) else {
                        return Err(DbError::Corruption("FDBP dict_bytes_len overflow".into()));
                    };
                    if total_needed > comp_len {
                        return Err(DbError::Corruption("truncated FDBP dict bytes".into()));
                    }
                    if dict_bytes_len >= DictRadixEntry::EMPTY_OFF as usize {
                        return Ok(LoadedSegDict::NotApplicable);
                    }
                    dict_mem.reserve(total_needed)?;
                    if total_needed > probe.len() {
                        let tail = rdr.read_range_exact(
                            col_entry.offset + probe.len() as u64,
                            total_needed - probe.len(),
                        )?;
                        probe.extend_from_slice(&tail);
                    }
                    // Keep only the charged bytes: the probe can also hold row codes.
                    probe.truncate(total_needed);
                    probe.shrink_to_fit();
                    return Ok(LoadedSegDict::Ready {
                        backing: DictSegBacking::LenPrefixed {
                            buf: Arc::new(probe),
                            base_off: 11,
                            dict_end: total_needed,
                        },
                        dict_len,
                        require_exact_end: true,
                    });
                } else if has_dict_bytes_len && (flags & 0x04) != 0 {
                    // Inner-Zstd FDBP: stream-decompress ONLY `[dict_len][dict_bytes_len][dict_bytes]`.
                    if (flags & !0x0F) != 0 {
                        return Err(DbError::Corruption(format!(
                            "invalid inner-zstd FDBP flags {flags:#x}"
                        )));
                    }
                    let body_raw_len =
                        u32::from_le_bytes(probe[3..7].try_into().unwrap()) as usize;
                    if body_raw_len > MAX_CTSEG_BLOCK_UNCOMPRESSED_BYTES.saturating_sub(2) {
                        return Err(DbError::Corruption(format!(
                            "inner-zstd FDBP declared size {body_raw_len} exceeds 256 MiB cap"
                        )));
                    }
                    let read_dict_from_stream =
                        |mut reader: Box<dyn std::io::Read + '_>| -> Result<Option<(usize, Vec<u8>)>> {
                            let Ok(mut dec) = zstd::stream::read::Decoder::new(&mut reader) else {
                                return Ok(None);
                            };
                            let mut hdr8 = [0u8; 8];
                            if std::io::Read::read_exact(&mut dec, &mut hdr8).is_err() {
                                return Ok(None);
                            }
                            let dict_len = usize::try_from(u32::from_le_bytes(
                                hdr8[0..4].try_into().unwrap(),
                            ))
                            .map_err(|_| DbError::Corruption("FDBP dict_len overflow".into()))?;
                            let dict_bytes_len =
                                u32::from_le_bytes(hdr8[4..8].try_into().unwrap()) as usize;
                            if dict_len > dict_bytes_len / 4
                                || 8usize
                                    .checked_add(dict_bytes_len)
                                    .is_none_or(|e| e > body_raw_len)
                            {
                                return Err(DbError::Corruption(
                                    "corrupt inner-zstd FDBP dict header".into(),
                                ));
                            }
                            dict_mem.reserve(dict_bytes_len)?;
                            let mut dict_buf = vec![0u8; dict_bytes_len];
                            if std::io::Read::read_exact(&mut dec, &mut dict_buf).is_err() {
                                // The stream ends early, so step 3 loads and charges the block.
                                dict_mem.release(dict_bytes_len);
                                return Ok(None);
                            }
                            Ok(Some((dict_len, dict_buf)))
                        };
                    let dict_opt = if probe.len() == comp_len {
                        read_dict_from_stream(Box::new(std::io::Cursor::new(&probe[7..])))?
                    } else if let CtsegReader::Local(ref mut file) = rdr {
                        use std::io::{Read, Seek, SeekFrom};
                        file.seek(SeekFrom::Start(col_entry.offset + probe.len() as u64))?;
                        let rem = (comp_len - probe.len()) as u64;
                        let chained = std::io::Cursor::new(&probe[7..]).chain(file.take(rem));
                        read_dict_from_stream(Box::new(chained))?
                    } else {
                        read_dict_from_stream(Box::new(std::io::Cursor::new(&probe[7..])))?
                    };
                    if let Some((dict_len, dict_buf)) = dict_opt {
                        let dlen = dict_buf.len();
                        if dlen < DictRadixEntry::EMPTY_OFF as usize {
                            return Ok(LoadedSegDict::Ready {
                                backing: DictSegBacking::LenPrefixed {
                                    buf: Arc::new(dict_buf),
                                    base_off: 0,
                                    dict_end: dlen,
                                },
                                dict_len,
                                require_exact_end: true,
                            });
                        }
                        dict_mem.release(dlen);
                    }
                }
            }
        } else if !probe.is_empty() && probe[0] == CTSEG_CODEC_STRING_TILED_AEAD {
            return Ok(LoadedSegDict::NotApplicable);
        }
    }

    // 3. Fallback for small compressed/TDE/legacy dict blocks (<= 16 MiB): load once via selective
    //    reader (which populates block_cache), and use zero-copy dict slice if it is dict-encoded.
    if comp_len <= 16 * 1024 * 1024 {
        let mut raw_map: HashMap<u32, Arc<Vec<u8>>> = HashMap::with_capacity(1);
        let mut rdr = seg.open_reader()?;
        read_ctseg_raw_blocks_selective(
            &mut rdr,
            seg,
            &[dist_cid],
            None,
            seg.row_count as usize,
            &mut raw_map,
            schema,
            key_ring,
            block_cache,
        )?;
        if let Some(raw) = raw_map.remove(&dist_cid) {
            let loaded = parse_raw_block_dict_slice(&raw)?;
            if matches!(loaded, LoadedSegDict::Ready { .. }) {
                dict_mem.reserve(raw.capacity())?;
            }
            return Ok(loaded);
        }
    }

    Ok(LoadedSegDict::NotApplicable)
}

/// Zero-copy parallel 256-way radix dictionary deduplication for unfiltered
/// `SELECT COUNT(DISTINCT str_col)` when all non-empty active segments are dictionary-encoded
/// (`COL_ENC_DICT_STR_FDBP` or `COL_ENC_DICT_STR`).
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub(super) fn try_execute_multi_seg_ungrouped_count_distinct_dict_fast(
    active_segs: &[&CtsegMeta],
    schema: &CustomTableSchema,
    pred_plan: &CompiledCtPlan<'_>,
    dist_col_idx: usize,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<Option<(Vec<(Vec<JsonValue>, Vec<JsonValue>)>, u64)>> {
    if ct_int_expr_legacy() {
        return Ok(None);
    }
    if !pred_plan.is_empty() || active_segs.is_empty() || active_segs.len() > u16::MAX as usize {
        return Ok(None);
    }
    run_with_heavy_scan_gate_for_active_segs(active_segs, 64 * 1024 * 1024, || {
        try_execute_multi_seg_ungrouped_count_distinct_dict_fast_inner(
            active_segs,
            schema,
            dist_col_idx,
            key_ring,
            block_cache,
        )
    })
}

#[allow(clippy::type_complexity)]
fn try_execute_multi_seg_ungrouped_count_distinct_dict_fast_inner(
    active_segs: &[&CtsegMeta],
    schema: &CustomTableSchema,
    dist_col_idx: usize,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<Option<(Vec<(Vec<JsonValue>, Vec<JsonValue>)>, u64)>> {
    ct_query_check()?;
    let dist_cid = schema.columns[dist_col_idx].col_id;
    let total_rows = total_active_rows(active_segs);
    let num_parts: usize = if active_segs.len() >= 4 || total_rows >= 500_000 {
        256
    } else {
        64
    };
    let mut mem = CtMemGuard::current();
    let seg_workers = ct_worker_count().min(active_segs.len()).max(1);
    let scatter_bytes = seg_workers
        .saturating_mul(num_parts)
        .saturating_mul(64)
        .saturating_mul(std::mem::size_of::<DictRadixEntry>());
    mem.reserve(scatter_bytes.max(num_parts.saturating_mul(256)))?;
    let part_chunks: RadixPartChunks<DictRadixEntry> = RadixPartChunks::new(num_parts);
    // Pass 2 compares entries inside the dictionaries, so they stay loaded, and charged, until it
    // ends. Declared before the backings, so that the charge outlives them.
    let dict_mem = CtAtomicMemGuard::current();
    let seg_backings: Vec<OnceLock<DictSegBacking>> =
        (0..active_segs.len()).map(|_| OnceLock::new()).collect();
    let seen_empty = AtomicBool::new(false);
    let fallback = AtomicBool::new(false);
    let next_seg = AtomicUsize::new(0);

    let parts_ref = &part_chunks;
    let backings_ref = seg_backings.as_slice();
    let dict_mem_ref = &dict_mem;
    let seen_empty_ref = &seen_empty;
    let fb_ref = &fallback;
    let next_ref = &next_seg;

    let _ = run_ct_workers(seg_workers, |wid| {
        let mut scatter = RadixScatterBufs::<DictRadixEntry>::new(num_parts, 512);
        let mut local_seen_empty = false;
        loop {
            if fb_ref.load(AtomicOrdering::Relaxed) {
                return Ok(());
            }
            let seg_idx = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
            if seg_idx >= active_segs.len() {
                break;
            }
            ct_query_check()?;
            let seg = active_segs[seg_idx];
            match load_seg_dict_backing_header_only(
                seg,
                schema,
                dist_col_idx,
                dist_cid,
                key_ring,
                block_cache,
                dict_mem_ref,
            )? {
                LoadedSegDict::Empty => continue,
                LoadedSegDict::NotApplicable => {
                    fb_ref.store(true, AtomicOrdering::Relaxed);
                    return Ok(());
                }
                LoadedSegDict::ReadyFlat(hdr) => {
                    let seg_u16 = seg_idx as u16;
                    let dlen = hdr.dict_len();
                    for code in 0..dlen {
                        let bytes = hdr.dict_bytes(code);
                        let slen = bytes.len();
                        if slen == 0 {
                            local_seen_empty = true;
                            continue;
                        }
                        let h = ct_hash_bytes_strong(bytes);
                        scatter.push(
                            h,
                            DictRadixEntry {
                                hash: h,
                                entry_off: code as u32,
                                seg_idx: seg_u16,
                                byte_len: slen.min(u16::MAX as usize) as u16,
                            },
                            parts_ref,
                        );
                    }
                    let _ = backings_ref[seg_idx].set(DictSegBacking::FlatHeader(hdr));
                }
                LoadedSegDict::Ready {
                    backing,
                    dict_len,
                    require_exact_end,
                } => {
                    let DictSegBacking::LenPrefixed {
                        ref buf,
                        base_off,
                        dict_end,
                    } = backing
                    else {
                        unreachable!();
                    };
                    let dict_slice = &buf[base_off..dict_end];
                    let mut pos = 0usize;
                    let seg_u16 = seg_idx as u16;
                    for _ in 0..dict_len {
                        let entry_off = pos;
                        let len_end = pos
                            .checked_add(4)
                            .filter(|&e| e <= dict_slice.len())
                            .ok_or_else(|| {
                                DbError::Corruption(
                                    "truncated dict entry len in parallel dict dedup".into(),
                                )
                            })?;
                        let slen = u32::from_le_bytes(
                            dict_slice[pos..len_end].try_into().unwrap(),
                        ) as usize;
                        pos = len_end;
                        let entry_end = pos
                            .checked_add(slen)
                            .filter(|&e| e <= dict_slice.len())
                            .ok_or_else(|| {
                                DbError::Corruption(
                                    "truncated dict entry bytes in parallel dict dedup".into(),
                                )
                            })?;
                        let bytes = &dict_slice[pos..entry_end];
                        pos = entry_end;
                        if slen == 0 {
                            local_seen_empty = true;
                            continue;
                        }
                        let h = ct_hash_bytes_strong(bytes);
                        scatter.push(
                            h,
                            DictRadixEntry {
                                hash: h,
                                entry_off: entry_off as u32,
                                seg_idx: seg_u16,
                                byte_len: slen.min(u16::MAX as usize) as u16,
                            },
                            parts_ref,
                        );
                    }
                    if require_exact_end && pos != dict_slice.len() {
                        return Err(DbError::Corruption(format!(
                            "dict_bytes_len mismatch in parallel dict dedup (parsed {pos}, expected {})",
                            dict_slice.len()
                        )));
                    }
                    let _ = backings_ref[seg_idx].set(backing);
                }
            }
        }
        scatter.flush_all(parts_ref, wid);
        if local_seen_empty {
            seen_empty_ref.store(true, AtomicOrdering::Relaxed);
        }
        Ok(())
    })?;

    if fallback.load(AtomicOrdering::Relaxed) {
        return Ok(None);
    }
    part_chunks.check()?;

    // Pass 2 (100% LOCK-FREE!): deduplicate 256 partitions in parallel using L2-resident
    // 16B/slot `FlatDictRefSet`, touching dict bytes ONLY on 64-bit hash + length match!
    let backings_ptrs: Vec<Option<&DictSegBacking>> =
        seg_backings.iter().map(OnceLock::get).collect();
    let backings_slice = backings_ptrs.as_slice();
    let p2_workers = ct_worker_count().min(num_parts).max(1);
    let next_p = AtomicUsize::new(0);
    let next_p_ref = &next_p;
    let p2_mem = CtAtomicMemGuard::current();
    p2_mem.reserve(p2_workers.saturating_mul(2048 * 16))?;
    let p2_mem_ref = &p2_mem;

    let worker_totals: Vec<u64> = run_ct_workers(p2_workers, |_| {
        let mut set = FlatDictRefSet::with_capacity(2048);
        let mut charged_cap = 2048usize;
        let mut local_total = 0u64;
        loop {
            if p2_mem_ref.is_failed() {
                break;
            }
            let p = next_p_ref.fetch_add(1, AtomicOrdering::Relaxed);
            if p >= num_parts {
                break;
            }
            ct_query_check()?;
            let chunks = parts_ref.take_part(p);
            if chunks.is_empty() {
                continue;
            }
            let part_items: usize = chunks.iter().map(Vec::len).sum();
            let need_cap = part_items.saturating_mul(2).next_power_of_two();
            if need_cap > charged_cap {
                if !p2_mem_ref.reserve_ok((need_cap - charged_cap).saturating_mul(16)) {
                    break;
                }
                charged_cap = need_cap;
            }
            set.ensure_capacity_empty(part_items);
            for chunk in chunks {
                for entry in chunk {
                    set.insert(entry, backings_slice);
                }
            }
            local_total += set.len as u64;
            set.clear();
        }
        Ok(local_total)
    })?;
    p2_mem.check()?;

    #[cfg(test)]
    DICT_DISTINCT_RADIX_FAST_EXECUTIONS.fetch_add(1, AtomicOrdering::Relaxed);

    let total: u64 = worker_totals.into_iter().sum::<u64>()
        + u64::from(seen_empty.load(AtomicOrdering::Relaxed));
    Ok(Some((
        vec![(Vec::new(), vec![JsonValue::Int(total as i64)])],
        0,
    )))
}

// =============================================================================
// 2. Lazy `.ctb` Split-Block Bloom Pruning for 2-Phase Unordered GROUP BY LIMIT K
// =============================================================================

/// Conservative `.ctb` Split-Block Bloom test for a small set of candidate `i64` keys.
/// Returns `false` ONLY when the segment's CRC-verified `.ctb` filter mathematically proves
/// none of `candidates` exist in the segment (zero false negatives).
#[inline]
pub(super) fn seg_int_bloom_may_contain_any(
    seg: &CtsegMeta,
    col_id: u32,
    block_crc32c: u32,
    candidates: &[i64],
) -> bool {
    if candidates.is_empty() {
        return false;
    }
    let Some(bloom) = seg.int_bloom_for_col(col_id, block_crc32c) else {
        return true;
    };
    candidates.iter().any(|&v| bloom.may_contain_u64(v as u64))
}

struct Phase2IntColConstraint {
    col_id: u32,
    min_v: i64,
    max_v: i64,
    bloom_eligible: bool,
    vals: Vec<i64>,
}

/// Build Phase-2 remaining segment work items `(seg_idx, start_row)` for
/// `try_multi_seg_unordered_limit_2phase_probe`, pruning segments in TWO stages:
/// 1. In-memory zero-I/O zone-map & `non_null_count` pruning across ALL non-null integer group cols.
/// 2. Parallel lazy `.ctb` Split-Block Bloom pruning across all bloom-eligible integer group cols
///    BEFORE reading any `.ctseg` data block (cutting cold I/O from 139 segments down to ~2–5!).
pub(super) fn build_2phase_p2_work_with_ctb_bloom(
    active_segs: &[&CtsegMeta],
    schema: &CustomTableSchema,
    group_col_indices: &[usize],
    discovered_keys: &[Vec<CtCanonicalKey>],
    stop_seg_idx: usize,
    stop_row_exclusive: usize,
) -> Result<Vec<(usize, usize)>> {
    let mut constraints: Vec<Phase2IntColConstraint> = Vec::new();
    for (g_pos, &ci) in group_col_indices.iter().enumerate() {
        let cdef = &schema.columns[ci];
        if !is_declared_int_non_temporal(&cdef.col_type) {
            continue;
        }
        let mut vals: Vec<i64> = Vec::with_capacity(discovered_keys.len());
        let mut has_null = false;
        let mut all_int_or_null = true;
        for gk in discovered_keys {
            match gk[g_pos] {
                CtCanonicalKey::Int(v) => vals.push(v),
                CtCanonicalKey::Null => has_null = true,
                _ => {
                    all_int_or_null = false;
                    break;
                }
            }
        }
        if !all_int_or_null || has_null || vals.is_empty() {
            continue;
        }
        vals.sort_unstable();
        vals.dedup();
        let min_v = vals[0];
        let max_v = *vals.last().unwrap();
        let bloom_eligible = is_int_bloom_col_type(&cdef.col_type)
            && !cdef.col_type.is_temporal()
            && cdef.encryption.is_none()
            && vals.len() <= CTSEG_INT_BLOOM_MAX_IN_LIST;
        constraints.push(Phase2IntColConstraint {
            col_id: cdef.col_id,
            min_v,
            max_v,
            bloom_eligible,
            vals,
        });
    }

    // Stage 1: Zero-I/O in-memory zone-map & non-null pruning.
    let mut zm_surviving: Vec<(usize, usize)> = Vec::new();
    for (seg_idx, &seg) in active_segs.iter().enumerate().skip(stop_seg_idx) {
        let start_row = if seg_idx == stop_seg_idx {
            stop_row_exclusive
        } else {
            0
        };
        if start_row >= seg.row_count as usize {
            continue;
        }
        let mut pruned = false;
        for c in &constraints {
            if let Some(entry) = seg.cols_by_id.get(&c.col_id) {
                if entry.non_null_count == 0 {
                    pruned = true;
                    break;
                }
                if let Some(ZoneMapRange::Int { min, max }) = entry.zone_map
                    && (max < c.min_v || min > c.max_v)
                {
                    pruned = true;
                    break;
                }
            }
        }
        if !pruned {
            zm_surviving.push((seg_idx, start_row));
        }
    }

    let any_bloom = constraints.iter().any(|c| c.bloom_eligible);
    if !any_bloom || zm_surviving.is_empty() {
        return Ok(zm_surviving);
    }

    // Stage 2: Parallel lazy `.ctb` Split-Block Bloom pruning across surviving segments.
    // Skip `.ctb` lookup on `stop_seg_idx` ONLY when Phase 1 already observed candidate keys in it
    // (`stop_row_exclusive > 0`).
    let check_seg_bloom = |seg_idx: usize| -> bool {
        if seg_idx == stop_seg_idx && stop_row_exclusive > 0 {
            return true;
        }
        let seg = active_segs[seg_idx];
        for c in &constraints {
            if !c.bloom_eligible {
                continue;
            }
            let Some(entry) = seg.cols_by_id.get(&c.col_id) else {
                continue;
            };
            if !seg_int_bloom_may_contain_any(seg, entry.col_id, entry.block_crc32c, &c.vals) {
                return false;
            }
        }
        true
    };

    let keep_flags: Vec<bool> = if zm_surviving.len() >= 4 {
        let n = zm_surviving.len();
        let workers = ct_worker_count().min(n).max(1);
        let flags: Vec<AtomicBool> = (0..n).map(|_| AtomicBool::new(true)).collect();
        let next_i = AtomicUsize::new(0);
        let zm_ref = zm_surviving.as_slice();
        let flags_ref = flags.as_slice();
        let next_ref = &next_i;
        let check_ref = &check_seg_bloom;
        let _ = run_ct_workers(workers, |_| {
            loop {
                let i = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                if i >= zm_ref.len() {
                    break;
                }
                if !check_ref(zm_ref[i].0) {
                    flags_ref[i].store(false, AtomicOrdering::Relaxed);
                }
            }
            Ok(())
        })?;
        flags
            .into_iter()
            .map(|f| f.load(AtomicOrdering::Relaxed))
            .collect()
    } else {
        zm_surviving
            .iter()
            .map(|&(seg_idx, _)| check_seg_bloom(seg_idx))
            .collect()
    };

    let mut out = Vec::with_capacity(zm_surviving.len());
    #[cfg(test)]
    let mut pruned_by_bloom = 0u64;
    for (item, keep) in zm_surviving.into_iter().zip(keep_flags) {
        if keep {
            out.push(item);
        } else {
            #[cfg(test)]
            {
                pruned_by_bloom += 1;
            }
        }
    }
    #[cfg(test)]
    if pruned_by_bloom > 0 {
        UNORDERED_LIMIT_BLOOM_PRUNED_SEGS.fetch_add(pruned_by_bloom, AtomicOrdering::Relaxed);
    }
    Ok(out)
}

/// Output of smart `.ctb` selectivity-ranked candidate selection for unordered
/// `GROUP BY... LIMIT K`: the `<= k_lim` chosen indices into `discovered_keys`
/// (minimizing the union of remaining segments that may contain ANY chosen key) and the exact
/// Phase-2 `(seg_idx, start_row)` work list.
pub(super) struct Selected2PhasePlan {
    pub(super) chosen_indices: Vec<usize>,
    pub(super) p2_work: Vec<(usize, usize)>,
}

/// General-purpose `.ctb` selectivity-ranked candidate picker for 2-phase unordered
/// `GROUP BY ... LIMIT K`:
/// - When Phase 1 collected a small candidate pool (`k_lim < N <= 256` keys from the first
///   segment(s)), probes each remaining segment's zone map + lazy `.ctb` Split-Block Bloom
///   filter in parallel for every candidate's integer group key(s).
/// - Greedily selects the `k_lim` candidates minimizing the total union of remaining segments
///   (naturally avoiding ubiquitous values present in every segment, without special-casing).
/// - Returns the exact remaining segment union (`p2_work`) with zero false negatives.
pub(super) fn select_2phase_candidates_and_p2_work_with_ctb_bloom(
    active_segs: &[&CtsegMeta],
    schema: &CustomTableSchema,
    group_col_indices: &[usize],
    discovered_keys: &[Vec<CtCanonicalKey>],
    k_lim: usize,
    stop_seg_idx: usize,
    stop_row_exclusive: usize,
) -> Result<Selected2PhasePlan> {
    let n_cands = discovered_keys.len();
    if n_cands <= k_lim {
        let p2_work = build_2phase_p2_work_with_ctb_bloom(
            active_segs,
            schema,
            group_col_indices,
            discovered_keys,
            stop_seg_idx,
            stop_row_exclusive,
        )?;
        return Ok(Selected2PhasePlan {
            chosen_indices: (0..n_cands).collect(),
            p2_work,
        });
    }

    let partial_stop_seg: Option<(usize, usize)> = if stop_seg_idx < active_segs.len()
        && stop_row_exclusive > 0
        && stop_row_exclusive < active_segs[stop_seg_idx].row_count as usize
    {
        Some((stop_seg_idx, stop_row_exclusive))
    } else {
        None
    };
    let rem_start = if stop_row_exclusive > 0 {
        stop_seg_idx.saturating_add(1)
    } else {
        stop_seg_idx
    };
    if rem_start >= active_segs.len() {
        return Ok(Selected2PhasePlan {
            chosen_indices: (0..k_lim).collect(),
            p2_work: partial_stop_seg.into_iter().collect(),
        });
    }

    struct IntGroupColInfo {
        col_id: u32,
        bloom_eligible: bool,
        cand_vals: Vec<Option<i64>>,
    }

    let mut int_cols: Vec<IntGroupColInfo> = Vec::new();
    for (g_pos, &ci) in group_col_indices.iter().enumerate() {
        let cdef = &schema.columns[ci];
        if !is_declared_int_non_temporal(&cdef.col_type) {
            continue;
        }
        let mut cand_vals: Vec<Option<i64>> = Vec::with_capacity(n_cands);
        let mut all_int_or_null = true;
        for gk in discovered_keys {
            match gk[g_pos] {
                CtCanonicalKey::Int(v) => cand_vals.push(Some(v)),
                CtCanonicalKey::Null => cand_vals.push(None),
                _ => {
                    all_int_or_null = false;
                    break;
                }
            }
        }
        if !all_int_or_null {
            continue;
        }
        let bloom_eligible = is_int_bloom_col_type(&cdef.col_type)
            && !cdef.col_type.is_temporal()
            && cdef.encryption.is_none();
        int_cols.push(IntGroupColInfo {
            col_id: cdef.col_id,
            bloom_eligible,
            cand_vals,
        });
    }

    let rem_segs = &active_segs[rem_start..];
    let rem_len = rem_segs.len();
    if int_cols.is_empty() {
        let mut p2_work = Vec::with_capacity(rem_len + usize::from(partial_stop_seg.is_some()));
        if let Some(ps) = partial_stop_seg {
            p2_work.push(ps);
        }
        for s in rem_start..active_segs.len() {
            p2_work.push((s, 0));
        }
        return Ok(Selected2PhasePlan {
            chosen_indices: (0..k_lim).collect(),
            p2_work,
        });
    }

    let cand_words = n_cands.div_ceil(64);
    let last_word_mask = if (n_cands & 63) == 0 {
        u64::MAX
    } else {
        (1u64 << (n_cands & 63)) - 1
    };

    let eval_rem_seg = |rel_s: usize| -> (Vec<u64>, Vec<u64>) {
        let seg = rem_segs[rel_s];
        let mut zm_mask = vec![u64::MAX; cand_words];
        zm_mask[cand_words - 1] = last_word_mask;
        let mut full_mask = zm_mask.clone();

        for col in &int_cols {
            let Some(entry) = seg.cols_by_id.get(&col.col_id) else {
                continue;
            };
            let zm = &entry.zone_map;
            let nn = entry.non_null_count;
            let rc = seg.row_count;

            // Stage 1: Zero-I/O zone-map & non-null filter per candidate.
            for w in 0..cand_words {
                let mut bits = zm_mask[w];
                while bits != 0 {
                    let b = bits.trailing_zeros() as usize;
                    bits &= bits - 1;
                    let c = (w << 6) + b;
                    let pruned = match col.cand_vals[c] {
                        Some(v) => {
                            nn == 0
                                || matches!(zm, Some(ZoneMapRange::Int { min, max }) if v < *min || v > *max)
                        }
                        None => u64::from(nn) >= rc,
                    };
                    if pruned {
                        let bit = 1u64 << b;
                        zm_mask[w] &= !bit;
                        full_mask[w] &= !bit;
                    }
                }
            }

            // Stage 2: Lazy `.ctb` Split-Block Bloom filter per surviving candidate.
            if col.bloom_eligible && full_mask.iter().any(|&w| w != 0) {
                let Some(bloom) = seg.int_bloom_for_col(col.col_id, entry.block_crc32c) else {
                    continue;
                };
                for (w, fm_word) in full_mask.iter_mut().enumerate().take(cand_words) {
                    let mut bits = *fm_word;
                    while bits != 0 {
                        let b = bits.trailing_zeros() as usize;
                        bits &= bits - 1;
                        let c = (w << 6) + b;
                        if let Some(v) = col.cand_vals[c]
                            && !bloom.may_contain_u64(v as u64)
                        {
                            *fm_word &= !(1u64 << b);
                        }
                    }
                }
            }
        }
        (zm_mask, full_mask)
    };

    let seg_masks: Vec<(Vec<u64>, Vec<u64>)> = if rem_len >= 4 {
        let workers = ct_worker_count().min(rem_len).max(1);
        let next_s = AtomicUsize::new(0);
        let next_ref = &next_s;
        let eval_ref = &eval_rem_seg;
        type SegMaskBatch = Vec<(usize, Vec<u64>, Vec<u64>)>;
        let per_w: Vec<SegMaskBatch> = run_ct_workers(workers, |_| {
            let mut local = Vec::new();
            loop {
                let s = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                if s >= rem_len {
                    break;
                }
                let (zm, fm) = eval_ref(s);
                local.push((s, zm, fm));
            }
            Ok(local)
        })?;
        let mut ordered: Vec<Option<(Vec<u64>, Vec<u64>)>> = (0..rem_len).map(|_| None).collect();
        for chunk in per_w {
            for (s, zm, fm) in chunk {
                ordered[s] = Some((zm, fm));
            }
        }
        ordered.into_iter().map(Option::unwrap).collect()
    } else {
        (0..rem_len).map(eval_rem_seg).collect()
    };

    // Transpose `seg -> cand_mask` into `cand -> seg_bitset` for O(K * N) greedy min-union!
    let rem_words = rem_len.div_ceil(64);
    let mut cand_seg_bits: Vec<Vec<u64>> = vec![vec![0u64; rem_words]; n_cands];
    for (rel_s, (_, full_mask)) in seg_masks.iter().enumerate() {
        let sw = rel_s >> 6;
        let sbit = 1u64 << (rel_s & 63);
        for (cw, &word) in full_mask.iter().enumerate() {
            let mut bits = word;
            while bits != 0 {
                let b = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let c = (cw << 6) + b;
                cand_seg_bits[c][sw] |= sbit;
            }
        }
    }
    let cand_hit_counts: Vec<u32> = cand_seg_bits
        .iter()
        .map(|bits| bits.iter().map(|w| w.count_ones()).sum())
        .collect();

    // Greedy minimum-marginal-union selection of `k_lim` distinct candidates.
    let mut chosen_indices: Vec<usize> = Vec::with_capacity(k_lim);
    let mut picked = vec![false; n_cands];
    let mut union_bits = vec![0u64; rem_words];
    for _ in 0..k_lim {
        let mut best_c = usize::MAX;
        let mut best_added = u32::MAX;
        let mut best_total_hits = u32::MAX;
        for c in 0..n_cands {
            if picked[c] {
                continue;
            }
            let cb = &cand_seg_bits[c];
            let mut added = 0u32;
            for w in 0..rem_words {
                added += (cb[w] & !union_bits[w]).count_ones();
            }
            let total_h = cand_hit_counts[c];
            if added < best_added || (added == best_added && total_h < best_total_hits) {
                best_added = added;
                best_total_hits = total_h;
                best_c = c;
                if added == 0 && total_h == 0 {
                    break;
                }
            }
        }
        picked[best_c] = true;
        chosen_indices.push(best_c);
        for w in 0..rem_words {
            union_bits[w] |= cand_seg_bits[best_c][w];
        }
    }

    let mut p2_work: Vec<(usize, usize)> = Vec::with_capacity(
        union_bits.iter().map(|w| w.count_ones() as usize).sum::<usize>()
            + usize::from(partial_stop_seg.is_some()),
    );
    if let Some(ps) = partial_stop_seg {
        p2_work.push(ps);
    }
    #[cfg(test)]
    let mut pruned_by_bloom = 0u64;
    for (rel_s, (zm_mask, _)) in seg_masks.iter().enumerate() {
        let keep = (union_bits[rel_s >> 6] & (1u64 << (rel_s & 63))) != 0;
        if keep {
            p2_work.push((rem_start + rel_s, 0));
        } else {
            #[cfg(test)]
            {
                let passed_zm_for_any_chosen = chosen_indices
                    .iter()
                    .any(|&c| (zm_mask[c >> 6] & (1u64 << (c & 63))) != 0);
                if passed_zm_for_any_chosen {
                    pruned_by_bloom += 1;
                }
            }
            #[cfg(not(test))]
            let _ = zm_mask;
        }
    }
    #[cfg(test)]
    if pruned_by_bloom > 0 {
        UNORDERED_LIMIT_BLOOM_PRUNED_SEGS.fetch_add(pruned_by_bloom, AtomicOrdering::Relaxed);
    }

    Ok(Selected2PhasePlan {
        chosen_indices,
        p2_work,
    })
}

// =============================================================================
// 3. Native DICT_STR_FDBP / DICT_STR Direct Length Pass + HAVING Heavy-Hitter Filter
// =============================================================================

/// Exact precomputed per-segment dictionary length lookup table for fused `AVG(length(col))` /
/// `SUM(length(col))` / `AVG(char_length(col))` / `WHERE col <> ''` passes.
pub(super) struct FusedDictLenMeta {
    pub(super) dict_lens: Vec<u32>,
    pub(super) dict_char_lens: Option<Vec<u32>>,
    pub(super) empty_code: Option<u32>,
    /// True iff at most one dictionary code has byte-length 0 (always true for unique dicts).
    pub(super) single_empty_code: bool,
}

pub(super) fn build_fused_dict_len_meta(
    dict: &[&[u8]],
    lex_sorted: bool,
    skip_empty: bool,
    has_byte_len: bool,
    has_char_len: bool,
) -> FusedDictLenMeta {
    let mut empty_code: Option<u32> = None;
    let mut empty_count = 0usize;
    if skip_empty {
        if lex_sorted {
            if dict.first().is_some_and(|s| s.is_empty()) {
                empty_code = Some(0);
                empty_count = 1;
            }
        } else {
            for (i, &s) in dict.iter().enumerate() {
                if s.is_empty() {
                    if empty_code.is_none() {
                        empty_code = Some(i as u32);
                    }
                    empty_count += 1;
                }
            }
        }
    }
    let single_empty_code = empty_count <= 1;

    let (dict_lens, dict_char_lens) = if !has_char_len {
        let mut lens = Vec::with_capacity(dict.len());
        for &s in dict {
            lens.push(s.len() as u32);
        }
        (lens, None)
    } else if !has_byte_len {
        let mut lens = Vec::with_capacity(dict.len());
        for &s in dict {
            lens.push(if s.is_ascii() {
                s.len() as u32
            } else {
                utf8_char_len(s) as u32
            });
        }
        (lens, None)
    } else {
        let mut blens = Vec::with_capacity(dict.len());
        let mut clens = Vec::with_capacity(dict.len());
        for &s in dict {
            let bl = s.len() as u32;
            blens.push(bl);
            clens.push(if s.is_ascii() {
                bl
            } else {
                utf8_char_len(s) as u32
            });
        }
        (blens, Some(clens))
    };

    FusedDictLenMeta {
        dict_lens,
        dict_char_lens,
        empty_code,
        single_empty_code,
    }
}

/// Optional Phase-0 heavy-hitter pre-filter for `GROUP BY int_col HAVING COUNT(*) > T` (or `>= T`
/// or `COUNT(col) > T`). Because `WHERE` filters can only decrease per-key counts, any key whose
/// unfiltered global row count is `< min_req` can NEVER pass `HAVING`.
pub(super) struct HavingHeavyIntFilter {
    pub(super) heavy_keys: FlatI64Set,
    pub(super) surviving_segs: Vec<usize>,
}

/// Extract a sound integer lower bound `min_req` such that every `c: u64` satisfying `hv` has
/// `c >= min_req` (and `!hv.matches_u64(min_req - 1)`). Returns `None` if `hv` is not a useful
/// lower-bound count filter.
#[inline]
fn having_min_required_count(
    having: &CtAggHaving,
    final_inline_kinds: &[InlineAggKind],
) -> Option<u64> {
    let kind = *final_inline_kinds.get(having.agg_idx)?;
    if !matches!(kind, InlineAggKind::CountStar | InlineAggKind::CountCol(_)) {
        return None;
    }
    if !having.rhs.is_finite() || having.rhs < 64.0 || having.rhs > (u64::MAX as f64) * 0.5 {
        return None;
    }
    let mut min_req = match having.op {
        CtHavingCmpOp::Gt => (having.rhs.floor() as u64).saturating_add(1),
        CtHavingCmpOp::Ge => having.rhs.ceil() as u64,
        _ => return None,
    };
    // Guard against any IEEE-754 rounding edge near >2^53: step down until `min_req - 1` fails.
    while min_req > 0 && having.matches_u64(min_req - 1) {
        min_req -= 1;
    }
    (min_req >= 64).then_some(min_req)
}

/// Parallel `g_col`-only count pre-pass for `HAVING COUNT(*) > T`:
/// - Reads ONLY `group_col_idx` (sorted `ORDER BY[0]` int cols are ~1–3 MB total!).
/// - Counts constant 128-row BP128 blocks in O(1) (`counts.add(base_val, blen)`).
/// - Returns surviving segment indices + exact `FlatI64Set` of keys with unfiltered count >= `min_req`,
///   allowing the main pass to SKIP reading string/payload blocks for all non-heavy segments & blocks!
#[allow(clippy::too_many_arguments)]
pub(super) fn precompute_having_heavy_int_keys(
    active_segs: &[&CtsegMeta],
    schema: &CustomTableSchema,
    load_col_indices: &[usize],
    group_col_idx: usize,
    final_inline_kinds: &[InlineAggKind],
    having: Option<&CtAggHaving>,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<Option<HavingHeavyIntFilter>> {
    let Some(hv) = having else {
        return Ok(None);
    };
    ct_query_check()?;
    let mut hv_mem = CtMemGuard::current();
    hv_mem.reserve(8192)?;
    let Some(min_req) = having_min_required_count(hv, final_inline_kinds) else {
        return Ok(None);
    };
    // Only beneficial when there are >= 2 columns to load (so skipping segments saves I/O on other
    // columns like `URL`) and >= 2 segments.
    if load_col_indices.len() < 2 || active_segs.len() < 2 {
        return Ok(None);
    }
    let g_def = &schema.columns[group_col_idx];
    let g_cid = g_def.col_id;
    const MAX_WORKER_DISTINCT: usize = 262_144;

    // Validate schema stability for `g_col` across all segments up front (0 I/O).
    for &seg in active_segs {
        if schema
            .col_cleared_before_seq
            .get(&g_cid)
            .is_some_and(|&c| c > seg.min_write_seq)
        {
            return Ok(None);
        }
        let Some(ent) = seg.cols_by_id.get(&g_cid) else {
            return Ok(None);
        };
        if ent.col_type != g_def.col_type {
            return Ok(None);
        }
    }

    let next_seg = AtomicUsize::new(0);
    let bail = AtomicBool::new(false);
    let workers = ct_worker_count().min(active_segs.len()).max(1);
    let hv_atomic_mem = CtAtomicMemGuard::current();
    hv_atomic_mem.reserve(workers.saturating_mul(2048 * 24 + 256 * 8))?;
    let hv_mem_ref = &hv_atomic_mem;
    let next_ref = &next_seg;
    let bail_ref = &bail;

    // Per-segment unique key list (capped) + worker-local global counts.
    struct SegKeySummary {
        seg_idx: usize,
        has_null: bool,
        keys: Vec<i64>,
    }

    let worker_res: Vec<(FlatIntCountMap, u64, Vec<SegKeySummary>)> =
        run_ct_workers(workers, |_| {
            let mut counts = FlatIntCountMap::with_capacity(2048);
            let mut seg_seen = FlatI64Set::with_capacity(256);
            let mut charged_counts_len = 2048usize;
            let mut null_cnt = 0u64;
            let mut summaries: Vec<SegKeySummary> = Vec::new();
            let mut ubuf = [0u64; 128];
            loop {
                if bail_ref.load(AtomicOrdering::Relaxed) || hv_mem_ref.is_failed() {
                    return Ok((counts, null_cnt, summaries));
                }
                let seg_idx = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                if seg_idx >= active_segs.len() {
                    break;
                }
                ct_query_check()?;
                if counts.len > charged_counts_len {
                    let delta = counts.len - charged_counts_len;
                    if !hv_mem_ref.reserve_ok(delta.saturating_mul(24)) {
                        return Ok((counts, null_cnt, summaries));
                    }
                    charged_counts_len = counts.len;
                }
                let seg = active_segs[seg_idx];
                let row_count = seg.row_count as usize;
                if row_count == 0 {
                    continue;
                }
                let cache_allowed =
                    !seg.tde_encrypted || key_ring.is_some_and(|kr| kr.has_master_key());
                let g_raw = if cache_allowed
                    && CtBlockCache::is_cacheable(schema, g_cid)
                    && let Some(cache) = block_cache
                    && let Some(hit) = cache.get(&schema.name, seg.seg_id, g_cid)
                {
                    hit
                } else {
                    let mut raw_map: HashMap<u32, Arc<Vec<u8>>> = HashMap::with_capacity(1);
                    let mut file = seg.open_reader()?;
                    read_ctseg_raw_blocks_selective(
                        &mut file,
                        seg,
                        &[g_cid],
                        None,
                        row_count,
                        &mut raw_map,
                        schema,
                        key_ring,
                        block_cache,
                    )?;
                    let Some(raw) = raw_map.remove(&g_cid) else {
                        bail_ref.store(true, AtomicOrdering::Relaxed);
                        return Ok((counts, null_cnt, summaries));
                    };
                    raw
                };
                let Some(g_view) = CtBlockView::parse_cached(
                    &g_raw,
                    row_count,
                    block_cache,
                    seg,
                    schema,
                    g_cid,
                    key_ring,
                )?
                else {
                    bail_ref.store(true, AtomicOrdering::Relaxed);
                    return Ok((counts, null_cnt, summaries));
                };
                seg_seen.clear();
                let mut seg_has_null = false;
                let mut run_k = 0i64;
                let mut run_c = 0u64;
                let flush_run = |rk: i64,
                                 rc: &mut u64,
                                 counts: &mut FlatIntCountMap,
                                 seg_seen: &mut FlatI64Set| {
                    if *rc > 0 {
                        counts.add(rk, *rc);
                        seg_seen.insert(rk);
                        *rc = 0;
                    }
                };
                match &g_view {
                    CtBlockView::Int64Bp128(p) => {
                        let scale = p.scale;
                        let is_delta = p.bp.is_delta();
                        let blocks = p.bp.blocks();
                        let mut row_base = 0usize;
                        for (b_idx, meta) in blocks.iter().enumerate() {
                            let blen = meta.block_len as usize;
                            let is_const =
                                meta.bit_width == 0 && (!is_delta || meta.delta_base == 0);
                            if p.null_bm.is_none() && is_const {
                                let v = (meta.base_val as i64).wrapping_mul(scale);
                                if run_c > 0 && run_k == v {
                                    run_c += blen as u64;
                                } else {
                                    flush_run(run_k, &mut run_c, &mut counts, &mut seg_seen);
                                    run_k = v;
                                    run_c = blen as u64;
                                }
                            } else {
                                p.bp.unpack_block(b_idx, &mut ubuf);
                                if scale != 1 {
                                    for slot in &mut ubuf[..blen] {
                                        *slot = (*slot as i64).wrapping_mul(scale) as u64;
                                    }
                                }
                                if let Some(bm) = p.null_bm {
                                    for (j, &raw_v) in ubuf[..blen].iter().enumerate() {
                                        let r = row_base + j;
                                        if (bm[r >> 3] & (1u8 << (r & 7))) != 0 {
                                            null_cnt += 1;
                                            seg_has_null = true;
                                        } else {
                                            let v = raw_v as i64;
                                            if run_c > 0 && run_k == v {
                                                run_c += 1;
                                            } else {
                                                flush_run(
                                                    run_k,
                                                    &mut run_c,
                                                    &mut counts,
                                                    &mut seg_seen,
                                                );
                                                run_k = v;
                                                run_c = 1;
                                            }
                                        }
                                    }
                                } else {
                                    for &raw_v in &ubuf[..blen] {
                                        let v = raw_v as i64;
                                        if run_c > 0 && run_k == v {
                                            run_c += 1;
                                        } else {
                                            flush_run(
                                                run_k,
                                                &mut run_c,
                                                &mut counts,
                                                &mut seg_seen,
                                            );
                                            run_k = v;
                                            run_c = 1;
                                        }
                                    }
                                }
                            }
                            row_base += blen;
                            if counts.len > MAX_WORKER_DISTINCT {
                                bail_ref.store(true, AtomicOrdering::Relaxed);
                                return Ok((counts, null_cnt, summaries));
                            }
                        }
                    }
                    CtBlockView::Int64 { null_bm, data } => {
                        for r in 0..row_count {
                            if null_bm.is_some_and(|bm| (bm[r >> 3] & (1u8 << (r & 7))) != 0) {
                                null_cnt += 1;
                                seg_has_null = true;
                                continue;
                            }
                            let off = r * 8;
                            let v = i64::from_le_bytes(data[off..off + 8].try_into().unwrap());
                            if run_c > 0 && run_k == v {
                                run_c += 1;
                            } else {
                                flush_run(run_k, &mut run_c, &mut counts, &mut seg_seen);
                                run_k = v;
                                run_c = 1;
                            }
                            if counts.len > MAX_WORKER_DISTINCT {
                                bail_ref.store(true, AtomicOrdering::Relaxed);
                                return Ok((counts, null_cnt, summaries));
                            }
                        }
                    }
                    _ => {
                        bail_ref.store(true, AtomicOrdering::Relaxed);
                        return Ok((counts, null_cnt, summaries));
                    }
                }
                flush_run(run_k, &mut run_c, &mut counts, &mut seg_seen);
                if counts.len > MAX_WORKER_DISTINCT {
                    bail_ref.store(true, AtomicOrdering::Relaxed);
                    return Ok((counts, null_cnt, summaries));
                }
                let mut seg_keys = Vec::with_capacity(seg_seen.len());
                if seg_seen.has_min {
                    seg_keys.push(FlatI64Set::EMPTY);
                }
                for &v in &seg_seen.slots {
                    if v != FlatI64Set::EMPTY {
                        seg_keys.push(v);
                    }
                }
                summaries.push(SegKeySummary {
                    seg_idx,
                    has_null: seg_has_null,
                    keys: seg_keys,
                });
            }
            Ok((counts, null_cnt, summaries))
        })?;

    if bail.load(AtomicOrdering::Relaxed) {
        return Ok(None);
    }

    // Merge global counts across workers.
    let mut global_counts = FlatIntCountMap::with_capacity(4096);
    let mut global_null = 0u64;
    let mut all_summaries: Vec<SegKeySummary> = Vec::with_capacity(active_segs.len());
    for (wc, wn, ws) in worker_res {
        global_null += wn;
        for s in &wc.slots {
            if s.count != 0 {
                global_counts.add(s.key, s.count);
            }
        }
        all_summaries.extend(ws);
    }

    let null_is_heavy = global_null >= min_req;
    let mut heavy_keys = FlatI64Set::with_capacity(256);
    for s in &global_counts.slots {
        if s.count >= min_req {
            heavy_keys.insert(s.key);
        }
    }

    let mut surviving_segs: Vec<usize> = Vec::with_capacity(active_segs.len());
    for sum in all_summaries {
        let keep = (null_is_heavy && sum.has_null)
            || sum.keys.iter().any(|&k| heavy_keys.contains(k));
        if keep {
            surviving_segs.push(sum.seg_idx);
        }
    }
    surviving_segs.sort_unstable();

    #[cfg(test)]
    {
        let pruned = active_segs.len().saturating_sub(surviving_segs.len()) as u64;
        if pruned > 0 {
            DICT_LEN_HAVING_PRUNED_SEGS.fetch_add(pruned, AtomicOrdering::Relaxed);
        }
    }

    // Only keep per-block heavy-key filtering active when it actually prunes keys or segments;
    // still return `Some(...)` even if `surviving_segs` is empty so caller returns `[]` immediately!
    if surviving_segs.len() == active_segs.len()
        && heavy_keys.len().saturating_mul(10) >= global_counts.len.saturating_mul(9)
    {
        return Ok(None);
    }

    Ok(Some(HavingHeavyIntFilter {
        heavy_keys,
        surviving_segs,
    }))
}

#[derive(Clone, Copy)]
pub(super) enum DictLenAggShape {
    LenAndCount { len_idx: usize, cnt_idx: usize },
    SingleLen,
}

/// High-speed direct 128-row BP128 block scanner for on `DictStrFdbp` (when both `gv` and
/// `sv` are null-free, `gv` is `Int64Bp128`, and aggs are `LenAndCount` or `SingleLen`):
/// - Constant `gv` BP128 block (`tenant_id` sorted!): checks `heavy_keys` & `run_k` ONCE per 128 rows!
/// - Constant `d.ids` BP128 block: O(1) `slen * take` without an inner loop.
/// - Branchless empty-string skipping (`dict_lens[ec] == 0` -> `blk_sum += dict_lens[c]; blk_cnt += u64::from(c != ec)`)!
/// - Direct `unpack_block()` into L1 `[u64; 128]` with zero `unpack_range_i64` scratch copy!
#[allow(clippy::too_many_arguments)]
pub(super) fn scan_dict_len_fdbp_bp128_nullfree_tile<F>(
    g_bp: &ParsedInt64Bp128<'_>,
    d: &FdbpIdsView<'_>,
    meta: &FusedDictLenMeta,
    skip_empty: bool,
    shape: DictLenAggShape,
    heavy_keys: Option<&FlatI64Set>,
    t: usize,
    start: usize,
    len: usize,
    lmap: &mut FlatIntInlineMap,
    last_key: &mut Option<(i64, usize)>,
    spill_limit: usize,
    tw_wid: usize,
    spill_fn: &F,
) where
    F: Fn(&mut FlatIntInlineMap, usize),
{
    let dict_lens = meta.dict_lens.as_slice();
    let empty_code = meta.empty_code;
    let single_empty_code = meta.single_empty_code;
    if skip_empty && d.lex_sorted && empty_code == Some(0) && d.tile_minmax(t).1 == 0 {
        return;
    }

    #[cfg(test)]
    DICT_LEN_FDBP_DIRECT_TILES.fetch_add(1, AtomicOrdering::Relaxed);

    let tile_no_empty = !skip_empty
        || empty_code.is_none()
        || (d.lex_sorted && empty_code == Some(0) && d.tile_minmax(t).0 > 0);
    let ec_u64 = empty_code.unwrap_or(u32::MAX) as u64;

    let g_scale = g_bp.scale;
    let g_blocks = g_bp.bp.blocks();
    let g_is_delta = g_bp.bp.is_delta();
    let id_blocks = d.ids.blocks();
    let id_is_delta = d.ids.is_delta();

    let b_start = start / 128;
    let b_end = (start + len).div_ceil(128);
    let mut g_ubuf = [0u64; 128];
    let mut c_buf = [0u64; 128];

    let mut run_k = 0i64;
    let mut run_off = 0usize;
    let mut run_sum = 0u64;
    let mut run_cnt = 0u64;

    let flush_run = |lmap: &mut FlatIntInlineMap,
                     run_off: usize,
                     run_sum: &mut u64,
                     run_cnt: &mut u64| {
        if *run_cnt > 0 {
            let accs = lmap.accs_slice_mut(run_off);
            match shape {
                DictLenAggShape::LenAndCount { len_idx, cnt_idx } => {
                    accs[len_idx].int_sum += *run_sum as i128;
                    accs[len_idx].add_count(*run_cnt);
                    accs[cnt_idx].add_count(*run_cnt);
                }
                DictLenAggShape::SingleLen => {
                    accs[0].int_sum += *run_sum as i128;
                    accs[0].add_count(*run_cnt);
                }
            }
            *run_sum = 0;
            *run_cnt = 0;
        }
    };

    for b in b_start..b_end {
        let g_meta = &g_blocks[b];
        let id_meta = &id_blocks[b];
        let take = g_meta.block_len as usize;
        let g_const = g_meta.bit_width == 0 && (!g_is_delta || g_meta.delta_base == 0);

        if g_const {
            let k = (g_meta.base_val as i64).wrapping_mul(g_scale);
            if let Some(hk) = heavy_keys
                && !hk.contains(k)
            {
                continue;
            }
            let id_const = id_meta.bit_width == 0 && (!id_is_delta || id_meta.delta_base == 0);
            let (blk_sum, blk_cnt) = if id_const {
                let code = id_meta.base_val as usize;
                let slen = dict_lens[code] as u64;
                if skip_empty && slen == 0 {
                    continue;
                }
                (slen * (take as u64), take as u64)
            } else {
                d.ids.unpack_block(b, &mut c_buf);
                let blk_no_empty = tile_no_empty
                    || (single_empty_code
                        && (id_meta.min_val > ec_u64 || id_meta.max_val < ec_u64));
                if blk_no_empty {
                    let mut s = 0u64;
                    for &c in &c_buf[..take] {
                        s += dict_lens[c as usize] as u64;
                    }
                    (s, take as u64)
                } else if single_empty_code {
                    // `dict_lens[ec_u64] == 0` so adding it is a no-op -> 100% branchless!
                    let mut s = 0u64;
                    let mut cnt = 0u64;
                    for &c in &c_buf[..take] {
                        s += dict_lens[c as usize] as u64;
                        cnt += u64::from(c != ec_u64);
                    }
                    if cnt == 0 {
                        continue;
                    }
                    (s, cnt)
                } else {
                    let mut s = 0u64;
                    let mut cnt = 0u64;
                    for &c in &c_buf[..take] {
                        let slen = dict_lens[c as usize] as u64;
                        s += slen;
                        cnt += u64::from(slen != 0);
                    }
                    if cnt == 0 {
                        continue;
                    }
                    (s, cnt)
                }
            };

            if run_cnt > 0 && run_k == k {
                run_sum += blk_sum;
                run_cnt += blk_cnt;
            } else {
                flush_run(lmap, run_off, &mut run_sum, &mut run_cnt);
                if lmap.len >= spill_limit {
                    spill_fn(lmap, tw_wid);
                }
                let o = lmap.get_or_insert_off(k);
                *last_key = Some((k, o));
                run_k = k;
                run_off = o;
                run_sum = blk_sum;
                run_cnt = blk_cnt;
            }
            continue;
        }

        // General non-constant `g_col` block: direct BP128 unpack of both columns.
        g_bp.bp.unpack_block(b, &mut g_ubuf);
        if g_scale != 1 {
            for slot in &mut g_ubuf[..take] {
                *slot = (*slot as i64).wrapping_mul(g_scale) as u64;
            }
        }
        let id_const = id_meta.bit_width == 0 && (!id_is_delta || id_meta.delta_base == 0);
        if id_const {
            let code = id_meta.base_val as usize;
            let slen = dict_lens[code] as u64;
            if skip_empty && slen == 0 {
                continue;
            }
            for &raw_k in &g_ubuf[..take] {
                let k = raw_k as i64;
                if let Some(hk) = heavy_keys
                    && !hk.contains(k)
                {
                    continue;
                }
                if run_cnt > 0 && run_k == k {
                    run_sum += slen;
                    run_cnt += 1;
                } else {
                    flush_run(lmap, run_off, &mut run_sum, &mut run_cnt);
                    if lmap.len >= spill_limit {
                        spill_fn(lmap, tw_wid);
                    }
                    let o = lmap.get_or_insert_off(k);
                    *last_key = Some((k, o));
                    run_k = k;
                    run_off = o;
                    run_sum = slen;
                    run_cnt = 1;
                }
            }
            continue;
        }

        d.ids.unpack_block(b, &mut c_buf);
        let blk_no_empty = tile_no_empty
            || (single_empty_code && (id_meta.min_val > ec_u64 || id_meta.max_val < ec_u64));
        for j in 0..take {
            let c = c_buf[j];
            if !blk_no_empty {
                if single_empty_code {
                    if c == ec_u64 {
                        continue;
                    }
                } else if dict_lens[c as usize] == 0 {
                    continue;
                }
            }
            let k = g_ubuf[j] as i64;
            if let Some(hk) = heavy_keys
                && !hk.contains(k)
            {
                continue;
            }
            let slen = dict_lens[c as usize] as u64;
            if run_cnt > 0 && run_k == k {
                run_sum += slen;
                run_cnt += 1;
            } else {
                flush_run(lmap, run_off, &mut run_sum, &mut run_cnt);
                if lmap.len >= spill_limit {
                    spill_fn(lmap, tw_wid);
                }
                let o = lmap.get_or_insert_off(k);
                *last_key = Some((k, o));
                run_k = k;
                run_off = o;
                run_sum = slen;
                run_cnt = 1;
            }
        }
    }

    flush_run(lmap, run_off, &mut run_sum, &mut run_cnt);
    if lmap.len >= spill_limit {
        spill_fn(lmap, tw_wid);
        *last_key = None;
    }
}

// =============================================================================
// 4. Register-Level Consecutive-Row Duplicate Skip + Direct BP128 Unpack
// =============================================================================

/// Dense unfiltered tile scanner for ungrouped `COUNT(DISTINCT int_col)`:
/// - Unpacks `Int64Bp128` blocks directly into an L1 `[u64; 128]` buffer (zero `unpack_range_i64`
///   scratch copy!).
/// - Emits constant 128-row BP128 blocks in O(1) (1 value instead of 128).
/// - Keeps `prev_val` in a CPU register (`if v == prev_val { continue; }`) BEFORE touching
///   `L1I64PreDedup::check_insert_no_rle`, skipping 60–80% of rows on clustered columns in 1 cycle!
#[inline]
pub(super) fn scan_dense_int_distinct_unfiltered_tile(
    view: &CtBlockView<'_>,
    dv_nbm: Option<&[u8]>,
    r_lo: usize,
    r_hi: usize,
    dedup: &mut L1I64PreDedup,
    scatter: &mut RadixScatterBufs<i64>,
    parts_ref: &RadixPartChunks<i64>,
) {
    if r_lo >= r_hi {
        return;
    }

    let mut has_prev = false;
    let mut prev_val = 0i64;

    match view {
        CtBlockView::Int64Bp128(p) => {
            let scale = p.scale;
            let blocks = p.bp.blocks();
            let is_delta = p.bp.is_delta();
            let b_start = r_lo / 128;
            let b_end = r_hi.div_ceil(128);
            let mut ubuf = [0u64; 128];

            if let Some(bm) = dv_nbm {
                for (b, meta) in blocks.iter().enumerate().take(b_end).skip(b_start) {
                    let blk_row0 = b * 128;
                    let blen = meta.block_len as usize;
                    let local_start = r_lo.saturating_sub(blk_row0);
                    let local_end = (r_hi - blk_row0).min(blen);
                    if local_start >= local_end {
                        continue;
                    }
                    let is_const = meta.bit_width == 0 && (!is_delta || meta.delta_base == 0);
                    if is_const {
                        let v = (meta.base_val as i64).wrapping_mul(scale);
                        if has_prev && v == prev_val {
                            continue;
                        }
                        let mut any_non_null = false;
                        for j in local_start..local_end {
                            let r = blk_row0 + j;
                            if (bm[r >> 3] & (1u8 << (r & 7))) == 0 {
                                any_non_null = true;
                                break;
                            }
                        }
                        if any_non_null {
                            has_prev = true;
                            prev_val = v;
                            if let Some(h) = dedup.check_insert_no_rle(v) {
                                scatter.push(h, v, parts_ref);
                            }
                        }
                        continue;
                    }
                    p.bp.unpack_block(b, &mut ubuf);
                    if scale != 1 {
                        for slot in &mut ubuf[local_start..local_end] {
                            *slot = (*slot as i64).wrapping_mul(scale) as u64;
                        }
                    }
                    for (j, &raw) in ubuf[local_start..local_end].iter().enumerate() {
                        let r = blk_row0 + local_start + j;
                        if (bm[r >> 3] & (1u8 << (r & 7))) != 0 {
                            continue;
                        }
                        let v = raw as i64;
                        if has_prev && v == prev_val {
                            continue;
                        }
                        has_prev = true;
                        prev_val = v;
                        if let Some(h) = dedup.check_insert_no_rle(v) {
                            scatter.push(h, v, parts_ref);
                        }
                    }
                }
            } else {
                for (b, meta) in blocks.iter().enumerate().take(b_end).skip(b_start) {
                    let blk_row0 = b * 128;
                    let blen = meta.block_len as usize;
                    let local_start = r_lo.saturating_sub(blk_row0);
                    let local_end = (r_hi - blk_row0).min(blen);
                    if local_start >= local_end {
                        continue;
                    }
                    let is_const = meta.bit_width == 0 && (!is_delta || meta.delta_base == 0);
                    if is_const {
                        let v = (meta.base_val as i64).wrapping_mul(scale);
                        if !has_prev || v != prev_val {
                            has_prev = true;
                            prev_val = v;
                            if let Some(h) = dedup.check_insert_no_rle(v) {
                                scatter.push(h, v, parts_ref);
                            }
                        }
                        continue;
                    }
                    p.bp.unpack_block(b, &mut ubuf);
                    if scale != 1 {
                        for slot in &mut ubuf[local_start..local_end] {
                            *slot = (*slot as i64).wrapping_mul(scale) as u64;
                        }
                    }
                    let slice = &ubuf[local_start..local_end];
                    let mut iter = slice.iter();
                    if !has_prev
                        && let Some(&first_raw) = iter.next()
                    {
                        let first_v = first_raw as i64;
                        has_prev = true;
                        prev_val = first_v;
                        if let Some(h) = dedup.check_insert_no_rle(first_v) {
                            scatter.push(h, first_v, parts_ref);
                        }
                    }
                    for &raw in iter {
                        let v = raw as i64;
                        if v == prev_val {
                            continue;
                        }
                        prev_val = v;
                        if let Some(h) = dedup.check_insert_no_rle(v) {
                            scatter.push(h, v, parts_ref);
                        }
                    }
                }
            }
        }
        CtBlockView::Int64 { data, .. } => {
            if let Some(bm) = dv_nbm {
                for r in r_lo..r_hi {
                    if (bm[r >> 3] & (1u8 << (r & 7))) != 0 {
                        continue;
                    }
                    let off = r * 8;
                    let v = i64::from_le_bytes(data[off..off + 8].try_into().unwrap());
                    if has_prev && v == prev_val {
                        continue;
                    }
                    has_prev = true;
                    prev_val = v;
                    if let Some(h) = dedup.check_insert_no_rle(v) {
                        scatter.push(h, v, parts_ref);
                    }
                }
            } else {
                let first_v =
                    i64::from_le_bytes(data[r_lo * 8..r_lo * 8 + 8].try_into().unwrap());
                prev_val = first_v;
                if let Some(h) = dedup.check_insert_no_rle(first_v) {
                    scatter.push(h, first_v, parts_ref);
                }
                for r in (r_lo + 1)..r_hi {
                    let off = r * 8;
                    let v = i64::from_le_bytes(data[off..off + 8].try_into().unwrap());
                    if v == prev_val {
                        continue;
                    }
                    prev_val = v;
                    if let Some(h) = dedup.check_insert_no_rle(v) {
                        scatter.push(h, v, parts_ref);
                    }
                }
            }
        }
        _ => {
            let mut ibuf = [0i64; 128];
            let mut row = r_lo;
            while row < r_hi {
                let take = (r_hi - row).min(128);
                view.unpack_i64_range(row, take, &mut ibuf[..take]);
                if let Some(bm) = dv_nbm {
                    for (j, &v) in ibuf[..take].iter().enumerate() {
                        let r = row + j;
                        if (bm[r >> 3] & (1u8 << (r & 7))) != 0 {
                            continue;
                        }
                        if has_prev && v == prev_val {
                            continue;
                        }
                        has_prev = true;
                        prev_val = v;
                        if let Some(h) = dedup.check_insert_no_rle(v) {
                            scatter.push(h, v, parts_ref);
                        }
                    }
                } else {
                    for &v in &ibuf[..take] {
                        if has_prev && v == prev_val {
                            continue;
                        }
                        has_prev = true;
                        prev_val = v;
                        if let Some(h) = dedup.check_insert_no_rle(v) {
                            scatter.push(h, v, parts_ref);
                        }
                    }
                }
                row += take;
            }
        }
    }
}

// =============================================================================
// 5. Direct BP128 Unpack + Register-Level Consecutive `(g, u)` Skip +
//    Inline Agg Run-Collapse for `GROUP BY int_col` + `COUNT(DISTINCT int_col)`
// =============================================================================

/// Dense, unfiltered, non-null tile scanner for `GROUP BY int_col` + `COUNT(DISTINCT int_col)`
/// (+ optional `<= 4` inline numeric aggregates `COUNT(*)/COUNT(col)/SUM(int)/AVG(int)`,
/// columnar):
/// - Unpacks `Int64Bp128` blocks directly into L1 `[u64; 128]` buffers (respecting `p.scale`!),
///   eliminating `unpack_i64_range` double-copies and intermediate allocations.
/// - Handles constant 128-row BP128 blocks in O(1) (including skipping unpack of constant-0
///   inline columns such as `category_id`!).
/// - Keeps `(has_prev, prev_g, prev_u)` in CPU registers to skip consecutive duplicate `(g, u)`
///   pairs in 1 cycle before calling `L1PairPreDedup::check_insert_no_rle`.
/// - Collapses consecutive identical `g` runs into CPU registers `(run_k, run_cnt, run_sums)`
///   before touching `FlatIntInlineMap`, slashing hash-table probes by 3-5x!
pub(super) type DenseInlineAccs<'a> = (i64, &'a mut [[InlineNumAcc; 4]], &'a mut [u64]);

#[allow(clippy::too_many_arguments)]
#[inline]
pub(super) fn scan_1int_count_distinct_dense_tile(
    views_ref: &[CtBlockView<'_>],
    gv: usize,
    dv: usize,
    oik_ref: &[InlineAggKind],
    o_int_views: &[Option<usize>; 4],
    r_lo: usize,
    r_hi: usize,
    pdedup: &mut L1PairPreDedup,
    psc: &mut RadixScatterBufs<(i64, i64)>,
    parts_ref: &RadixPartChunks<(i64, i64)>,
    o_map: &mut FlatIntInlineMap,
    mut dense_opt: Option<DenseInlineAccs<'_>>,
) {
    if r_lo >= r_hi {
        return;
    }
    let other_n = oik_ref.len();
    let mut o_is_val = [false; 4];
    for (oi, &kind) in oik_ref.iter().enumerate() {
        o_is_val[oi] = matches!(kind, InlineAggKind::SumInt(_) | InlineAggKind::AvgInt(_));
    }

    let mut has_prev = false;
    let mut prev_g = 0i64;
    let mut prev_u = 0i64;

    let mut run_active = false;
    let mut run_k = 0i64;
    let mut run_cnt = 0u64;
    let mut run_sums = [0i128; 4];

    let flush_run = |o_map: &mut FlatIntInlineMap,
                     dense_opt: &mut Option<DenseInlineAccs<'_>>,
                     run_active: &mut bool,
                     run_k: i64,
                     run_cnt: &mut u64,
                     run_sums: &mut [i128; 4]| {
        if *run_active && *run_cnt > 0 {
            let cnt = *run_cnt;
            let mut wrote_dense = false;
            if let Some((dmin, d_accs, d_pres)) = dense_opt.as_mut() {
                let idx = run_k.wrapping_sub(*dmin) as usize;
                if idx < d_accs.len() {
                    d_pres[idx >> 6] |= 1u64 << (idx & 63);
                    let accs = &mut d_accs[idx];
                    for oi in 0..other_n {
                        accs[oi].add_count(cnt);
                        if o_is_val[oi] {
                            accs[oi].int_sum += run_sums[oi];
                        }
                    }
                    wrote_dense = true;
                }
            }
            if !wrote_dense {
                let accs = o_map.get_or_insert_slice(run_k);
                for oi in 0..other_n {
                    accs[oi].add_count(cnt);
                    if o_is_val[oi] {
                        accs[oi].int_sum += run_sums[oi];
                    }
                }
            }
            *run_cnt = 0;
            *run_sums = [0i128; 4];
        }
        *run_active = false;
    };

    if let (CtBlockView::Int64Bp128(p_g), CtBlockView::Int64Bp128(p_u)) =
        (&views_ref[gv], &views_ref[dv])
    {
        let g_scale = p_g.scale;
        let u_scale = p_u.scale;
        let g_blocks = p_g.bp.blocks();
        let u_blocks = p_u.bp.blocks();
        let g_is_delta = p_g.bp.is_delta();
        let u_is_delta = p_u.bp.is_delta();
        let b_start = r_lo / 128;
        let b_end = r_hi.div_ceil(128);
        let mut g_ubuf = [0u64; 128];
        let mut u_ubuf = [0u64; 128];
        let mut o_ubufs = [[0u64; 128]; 4];
        let mut o_ibuf = [0i64; 128];

        for b in b_start..b_end {
            let g_meta = &g_blocks[b];
            let u_meta = &u_blocks[b];
            let blk_row0 = b * 128;
            let blen = g_meta.block_len as usize;
            let local_start = r_lo.saturating_sub(blk_row0);
            let local_end = (r_hi - blk_row0).min(blen);
            if local_start >= local_end {
                continue;
            }
            let g_const = g_meta.bit_width == 0 && (!g_is_delta || g_meta.delta_base == 0);
            let u_const = u_meta.bit_width == 0 && (!u_is_delta || u_meta.delta_base == 0);

            if other_n == 0 {
                // fast lane: zero inline agg overhead!
                if g_const && u_const {
                    let k = (g_meta.base_val as i64).wrapping_mul(g_scale);
                    let u = (u_meta.base_val as i64).wrapping_mul(u_scale);
                    if !has_prev || k != prev_g || u != prev_u {
                        has_prev = true;
                        prev_g = k;
                        prev_u = u;
                        if let Some(h) = pdedup.check_insert_no_rle(k, u) {
                            psc.push(h, (k, u), parts_ref);
                        }
                    }
                    continue;
                }
                if g_const {
                    let k = (g_meta.base_val as i64).wrapping_mul(g_scale);
                    p_u.bp.unpack_block(b, &mut u_ubuf);
                    if u_scale != 1 {
                        for slot in &mut u_ubuf[local_start..local_end] {
                            *slot = (*slot as i64).wrapping_mul(u_scale) as u64;
                        }
                    }
                    for &raw_u in &u_ubuf[local_start..local_end] {
                        let u = raw_u as i64;
                        if has_prev && k == prev_g && u == prev_u {
                            continue;
                        }
                        has_prev = true;
                        prev_g = k;
                        prev_u = u;
                        if let Some(h) = pdedup.check_insert_no_rle(k, u) {
                            psc.push(h, (k, u), parts_ref);
                        }
                    }
                    continue;
                }
                if u_const {
                    let u = (u_meta.base_val as i64).wrapping_mul(u_scale);
                    p_g.bp.unpack_block(b, &mut g_ubuf);
                    if g_scale != 1 {
                        for slot in &mut g_ubuf[local_start..local_end] {
                            *slot = (*slot as i64).wrapping_mul(g_scale) as u64;
                        }
                    }
                    for &raw_g in &g_ubuf[local_start..local_end] {
                        let k = raw_g as i64;
                        if has_prev && k == prev_g && u == prev_u {
                            continue;
                        }
                        has_prev = true;
                        prev_g = k;
                        prev_u = u;
                        if let Some(h) = pdedup.check_insert_no_rle(k, u) {
                            psc.push(h, (k, u), parts_ref);
                        }
                    }
                    continue;
                }
                p_g.bp.unpack_block(b, &mut g_ubuf);
                if g_scale != 1 {
                    for slot in &mut g_ubuf[local_start..local_end] {
                        *slot = (*slot as i64).wrapping_mul(g_scale) as u64;
                    }
                }
                p_u.bp.unpack_block(b, &mut u_ubuf);
                if u_scale != 1 {
                    for slot in &mut u_ubuf[local_start..local_end] {
                        *slot = (*slot as i64).wrapping_mul(u_scale) as u64;
                    }
                }
                for j in local_start..local_end {
                    let k = g_ubuf[j] as i64;
                    let u = u_ubuf[j] as i64;
                    if has_prev && k == prev_g && u == prev_u {
                        continue;
                    }
                    has_prev = true;
                    prev_g = k;
                    prev_u = u;
                    if let Some(h) = pdedup.check_insert_no_rle(k, u) {
                        psc.push(h, (k, u), parts_ref);
                    }
                }
                continue;
            }

            // fast lane (`other_n in 1..=4`): inspect/unpack inline agg columns for block `b`.
            let mut o_const_val: [Option<i64>; 4] = [None; 4];
            let take = local_end - local_start;
            for oi in 0..other_n {
                if let Some(ov) = o_int_views[oi] {
                    match &views_ref[ov] {
                        CtBlockView::Int64Bp128(p_o) => {
                            let om = &p_o.bp.blocks()[b];
                            if om.bit_width == 0 && (!p_o.bp.is_delta() || om.delta_base == 0) {
                                o_const_val[oi] =
                                    Some((om.base_val as i64).wrapping_mul(p_o.scale));
                            } else {
                                p_o.bp.unpack_block(b, &mut o_ubufs[oi]);
                                if p_o.scale != 1 {
                                    for slot in &mut o_ubufs[oi][local_start..local_end] {
                                        *slot = (*slot as i64).wrapping_mul(p_o.scale) as u64;
                                    }
                                }
                            }
                        }
                        other_v => {
                            other_v.unpack_i64_range(blk_row0 + local_start, take, &mut o_ibuf[..take]);
                            for j in 0..take {
                                o_ubufs[oi][local_start + j] = o_ibuf[j] as u64;
                            }
                        }
                    }
                }
            }

            if g_const {
                let k = (g_meta.base_val as i64).wrapping_mul(g_scale);
                if u_const {
                    let u = (u_meta.base_val as i64).wrapping_mul(u_scale);
                    if !has_prev || k != prev_g || u != prev_u {
                        has_prev = true;
                        prev_g = k;
                        prev_u = u;
                        if let Some(h) = pdedup.check_insert_no_rle(k, u) {
                            psc.push(h, (k, u), parts_ref);
                        }
                    }
                } else {
                    p_u.bp.unpack_block(b, &mut u_ubuf);
                    if u_scale != 1 {
                        for slot in &mut u_ubuf[local_start..local_end] {
                            *slot = (*slot as i64).wrapping_mul(u_scale) as u64;
                        }
                    }
                    for &raw_u in &u_ubuf[local_start..local_end] {
                        let u = raw_u as i64;
                        if has_prev && k == prev_g && u == prev_u {
                            continue;
                        }
                        has_prev = true;
                        prev_g = k;
                        prev_u = u;
                        if let Some(h) = pdedup.check_insert_no_rle(k, u) {
                            psc.push(h, (k, u), parts_ref);
                        }
                    }
                }
                if !run_active || run_k != k {
                    flush_run(o_map, &mut dense_opt, &mut run_active, run_k, &mut run_cnt, &mut run_sums);
                    run_active = true;
                    run_k = k;
                }
                let take_u64 = take as u64;
                run_cnt += take_u64;
                for oi in 0..other_n {
                    if !o_is_val[oi] {
                        continue;
                    }
                    if let Some(cv) = o_const_val[oi] {
                        if cv != 0 {
                            run_sums[oi] += (cv as i128) * (take_u64 as i128);
                        }
                    } else {
                        let mut s = 0i128;
                        for &raw in &o_ubufs[oi][local_start..local_end] {
                            s += (raw as i64) as i128;
                        }
                        run_sums[oi] += s;
                    }
                }
                continue;
            }

            p_g.bp.unpack_block(b, &mut g_ubuf);
            if g_scale != 1 {
                for slot in &mut g_ubuf[local_start..local_end] {
                    *slot = (*slot as i64).wrapping_mul(g_scale) as u64;
                }
            }
            let u_cval = if u_const {
                (u_meta.base_val as i64).wrapping_mul(u_scale)
            } else {
                p_u.bp.unpack_block(b, &mut u_ubuf);
                if u_scale != 1 {
                    for slot in &mut u_ubuf[local_start..local_end] {
                        *slot = (*slot as i64).wrapping_mul(u_scale) as u64;
                    }
                }
                0
            };

            for j in local_start..local_end {
                let k = g_ubuf[j] as i64;
                let u = if u_const { u_cval } else { u_ubuf[j] as i64 };
                if !(has_prev && k == prev_g && u == prev_u) {
                    has_prev = true;
                    prev_g = k;
                    prev_u = u;
                    if let Some(h) = pdedup.check_insert_no_rle(k, u) {
                        psc.push(h, (k, u), parts_ref);
                    }
                }
                if !run_active || k != run_k {
                    flush_run(o_map, &mut dense_opt, &mut run_active, run_k, &mut run_cnt, &mut run_sums);
                    run_active = true;
                    run_k = k;
                }
                run_cnt += 1;
                for oi in 0..other_n {
                    if o_is_val[oi] {
                        let v = match o_const_val[oi] {
                            Some(cv) => cv,
                            None => o_ubufs[oi][j] as i64,
                        };
                        run_sums[oi] += v as i128;
                    }
                }
            }
        }
        flush_run(o_map, &mut dense_opt, &mut run_active, run_k, &mut run_cnt, &mut run_sums);
        return;
    }

    // Fallback for non-BP128 integer encodings (raw Int64, Int32, etc.): still uses register-level
    // consecutive `(g, u)` duplicate skip + inline agg run-collapse!
    let mut g_buf = [0i64; 128];
    let mut u_buf = [0i64; 128];
    let mut o_bufs = [[0i64; 128]; 4];
    let mut row = r_lo;
    while row < r_hi {
        let take = (r_hi - row).min(128);
        views_ref[gv].unpack_i64_range(row, take, &mut g_buf[..take]);
        views_ref[dv].unpack_i64_range(row, take, &mut u_buf[..take]);
        for oi in 0..other_n {
            if let Some(ov) = o_int_views[oi] {
                views_ref[ov].unpack_i64_range(row, take, &mut o_bufs[oi][..take]);
            }
        }
        if other_n == 0 {
            for j in 0..take {
                let k = g_buf[j];
                let u = u_buf[j];
                if has_prev && k == prev_g && u == prev_u {
                    continue;
                }
                has_prev = true;
                prev_g = k;
                prev_u = u;
                if let Some(h) = pdedup.check_insert_no_rle(k, u) {
                    psc.push(h, (k, u), parts_ref);
                }
            }
        } else {
            for j in 0..take {
                let k = g_buf[j];
                let u = u_buf[j];
                if !(has_prev && k == prev_g && u == prev_u) {
                    has_prev = true;
                    prev_g = k;
                    prev_u = u;
                    if let Some(h) = pdedup.check_insert_no_rle(k, u) {
                        psc.push(h, (k, u), parts_ref);
                    }
                }
                if !run_active || k != run_k {
                    flush_run(o_map, &mut dense_opt, &mut run_active, run_k, &mut run_cnt, &mut run_sums);
                    run_active = true;
                    run_k = k;
                }
                run_cnt += 1;
                for oi in 0..other_n {
                    if o_is_val[oi] {
                        run_sums[oi] += o_bufs[oi][j] as i128;
                    }
                }
            }
        }
        row += take;
    }
    flush_run(o_map, &mut dense_opt, &mut run_active, run_k, &mut run_cnt, &mut run_sums);
}

// =============================================================================
// Unit Tests for All 4 columnar Micro-Optimizations
// =============================================================================

#[cfg(test)]
mod columnar_fast_scan_tests {
    use super::*;

    fn micro_tmp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "tdb_fast_scan_{tag}_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn dict_radix_entry_is_16_bytes() {
        assert_eq!(std::mem::size_of::<DictRadixEntry>(), 16);
    }

    #[test]
    fn parallel_radix_dict_dedup_exact_across_segments_nulls_and_empty() {
        let dir = micro_tmp_dir("dict_dedup");
        let store = CustomTableStore::open(&dir).unwrap();
        let schema = CustomTableSchema::new(
            "t_dict_dedup",
            vec![
                CustomColDef::new("k", CustomColType::Int64),
                CustomColDef::new("s", CustomColType::String),
            ],
            CustomTableEngine::MergeTree,
            vec!["k".into()],
        );
        store.create_table(schema, false).unwrap();

        // Insert 5 distinct segments with overlapping dictionaries, empty strings, NULLs, and
        // an all-NULL segment (seg 3). Low cardinality per segment -> guaranteed COL_ENC_DICT_STR_FDBP!
        let mut expected: HashSet<String> = HashSet::new();
        for seg_idx in 0..5usize {
            let mut batch: Vec<CustomRow> = Vec::with_capacity(400);
            for r in 0..400usize {
                let mut row = CustomRow::new();
                row.insert("k".into(), JsonValue::Int((seg_idx * 400 + r) as i64));
                if seg_idx == 3 || r % 25 == 0 {
                    row.insert("s".into(), JsonValue::Null);
                } else if r % 19 == 0 {
                    row.insert("s".into(), JsonValue::String(String::new()));
                    expected.insert(String::new());
                } else {
                    // Mix shared strings across segments + segment-unique strings.
                    let val = if r % 2 == 0 {
                        format!("shared_url_{}", r % 30)
                    } else {
                        format!("seg{seg_idx}_url_{}", r % 40)
                    };
                    expected.insert(val.clone());
                    row.insert("s".into(), JsonValue::String(val));
                }
                batch.push(row);
            }
            store.insert_rows("t_dict_dedup", batch).unwrap();
            store.flush_table("t_dict_dedup").unwrap();
        }

        // Verify cold run (cache clear) AND hot run (cache warm) both hit the zero-copy dict path!
        store.clear_block_cache();
        let before = DICT_DISTINCT_RADIX_FAST_EXECUTIONS.load(AtomicOrdering::Relaxed);
        let cold = store
            .aggregate_columnar_fast_multi_topk_with_having(
                "t_dict_dedup",
                false,
                &[],
                &[],
                &[CustomFastAgg::CountDistinctCol("s".into())],
                None,
                None,
            )
            .unwrap()
            .expect("fast agg must run on cold dict-dedup");
        let after_cold = DICT_DISTINCT_RADIX_FAST_EXECUTIONS.load(AtomicOrdering::Relaxed);
        assert!(
            after_cold > before,
            "cold dict-dedup must execute zero-copy parallel dict dedup"
        );
        assert_eq!(cold[0].1[0], JsonValue::Int(expected.len() as i64));

        // Populate cache via normal scan and re-run hot.
        let _ = store.read_rows_filtered("t_dict_dedup", &[], None, None).unwrap();
        let hot = store
            .aggregate_columnar_fast_multi_topk_with_having(
                "t_dict_dedup",
                false,
                &[],
                &[],
                &[CustomFastAgg::CountDistinctCol("s".into())],
                None,
                None,
            )
            .unwrap()
            .expect("fast agg must run on hot dict-dedup");
        let after_hot = DICT_DISTINCT_RADIX_FAST_EXECUTIONS.load(AtomicOrdering::Relaxed);
        assert!(
            after_hot > after_cold,
            "hot dict-dedup must execute zero-copy parallel dict dedup"
        );
        assert_eq!(hot[0].1[0], JsonValue::Int(expected.len() as i64));

        let _ = fs::remove_dir_all(&dir);
    }

    /// Create table `t` with 8 segments of 512 rows. Every segment repeats the same 64 random
    /// 4 KiB strings, so each dictionary holds 256 KiB of text. `compact` selects the current
    /// dictionary layout, else the one that replicated apply writes.
    fn write_wide_dict_segments(dir: &Path, compact: bool) {
        let db = crate::TrajectDb::open(crate::DbConfig::new(dir)).unwrap();
        db.query("CREATE TABLE t (id Int64, s String) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let strings: Vec<String> = (0..64)
            .map(|_| {
                (0..4096)
                    .map(|_| {
                        state ^= state << 13;
                        state ^= state >> 7;
                        state ^= state << 17;
                        char::from(b'0' + ((state >> 32) % 64) as u8)
                    })
                    .collect()
            })
            .collect();
        for seg in 0..8i64 {
            let rows: Vec<CustomRow> = (0..512i64)
                .map(|r| {
                    CustomRow::from([
                        ("id".into(), JsonValue::Int(seg * 512 + r)),
                        ("s".into(), JsonValue::String(strings[r as usize % 64].clone())),
                    ])
                })
                .collect();
            db.insert_custom_rows("t", rows).unwrap();
            with_ct_int_expr_legacy_for_test(!compact, || db.custom_tables().flush_table("t"))
                .unwrap();
        }
        assert_eq!(db.custom_tables().tables.get("t").unwrap().segments.len(), 8);
    }

    /// Open the data again with an empty block cache, no result cache and a query memory limit.
    fn reopen_with_query_memory(dir: &Path, bytes: usize) -> crate::TrajectDb {
        let mut cfg = crate::DbConfig::new(dir);
        cfg.max_query_memory_bytes = bytes;
        cfg.enable_query_cache = false;
        crate::TrajectDb::open(cfg).unwrap()
    }

    #[test]
    fn count_distinct_dict_fast_charges_cold_dictionaries() {
        for compact in [true, false] {
            let dir = micro_tmp_dir("dict_charge");
            write_wide_dict_segments(&dir, compact);

            // One worker reserves 256 KiB of scatter buffers, so the third dictionary of at least
            // 256 KiB no longer fits into 1 MiB.
            let db = reopen_with_query_memory(&dir, 1024 * 1024);
            let res = with_ct_worker_cap_for_test(1, || {
                db.query("SELECT count(DISTINCT s) FROM t")
            });
            assert!(
                matches!(res, Err(DbError::ResourceExhausted(_))),
                "compact={compact}: {:?}",
                res.map(|r| r.rows)
            );

            drop(db);
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn count_distinct_dict_fast_keeps_result_with_enough_memory() {
        for compact in [true, false] {
            let dir = micro_tmp_dir("dict_fits");
            write_wide_dict_segments(&dir, compact);

            let db = reopen_with_query_memory(&dir, 16 * 1024 * 1024);
            for run in ["cold", "warm"] {
                let before = DICT_DISTINCT_RADIX_FAST_EXECUTIONS.load(AtomicOrdering::Relaxed);
                let rows = db.query("SELECT count(DISTINCT s) FROM t").unwrap().rows;
                assert_eq!(rows, [vec![JsonValue::Int(64)]], "compact={compact}: {run} run");
                assert!(
                    DICT_DISTINCT_RADIX_FAST_EXECUTIONS.load(AtomicOrdering::Relaxed) > before,
                    "compact={compact}: the {run} run must use the dictionary path"
                );
            }

            drop(db);
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn two_phase_unordered_limit_prunes_segments_with_ctb_bloom_and_survives_corruption() {
        let dir = micro_tmp_dir("ctb_bloom");
        let store = CustomTableStore::open(&dir).unwrap();
        let schema = CustomTableSchema::new(
            "t_ctb_bloom",
            vec![
                CustomColDef::new("cid", CustomColType::Int64),
                CustomColDef::new("uid", CustomColType::Int64),
                CustomColDef::new("phrase", CustomColType::String),
            ],
            CustomTableEngine::MergeTree,
            vec!["cid".into()],
        );
        store.create_table(schema, false).unwrap();

        // Build 8 segments of 2,000 rows each (> CTSEG_INT_BLOOM_MIN_ROWS, 64-bit-span
        // non-monotonic high-card `uid` meeting slim CTB1 criteria, with overlapping
        // min..max across ALL segments so zone maps CANNOT prune ANY segment for seg 0's early
        // `uid`s!). Place exact duplicates of seg 0's first 10 `uid`s ONLY in seg 5 so Phase 2
        // must find seg 5 and prune the other 6 segments via `.ctb` Split-Block Bloom!
        let mix_uid64 = |seed: u64| -> i64 {
            let h = seed
                .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                .wrapping_add(0xBF58_476D_1CE4_E5B9);
            let h = (h ^ (h >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            let h = (h ^ (h >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            let h = h ^ (h >> 31);
            // Wide 64-bit positive range `[1_000_000_000_000 .. 1_000_000_000_000 + 2^46]`
            1_000_000_000_000i64 + ((h & 0x3FFF_FFFF_FFFF) as i64)
        };
        let mut expected_counts: HashMap<(i64, String), u64> = HashMap::new();
        for seg_idx in 0..8usize {
            let mut batch: Vec<CustomRow> = Vec::with_capacity(2000);
            for r in 0..2000usize {
                let uid = if r == 1998 {
                    1 + seg_idx as i64 // distinct low anchor per seg so zone maps overlap
                } else if r == 1999 {
                    (1i64 << 50) - seg_idx as i64 // distinct 64-bit high anchor (> u32::MAX span!)
                } else if seg_idx == 5 && r < 10 {
                    // Match seg 0's early rows (r = 0..9)
                    mix_uid64(r as u64 + 1)
                } else {
                    mix_uid64((seg_idx as u64) * 100_000 + (r as u64) + 1)
                };
                let phrase = format!("p_{}", r % 3);
                *expected_counts.entry((uid, phrase.clone())).or_insert(0) += 1;
                let mut row = CustomRow::new();
                row.insert("cid".into(), JsonValue::Int((seg_idx * 2000 + r) as i64));
                row.insert("uid".into(), JsonValue::Int(uid));
                row.insert("phrase".into(), JsonValue::String(phrase));
                batch.push(row);
            }
            store.insert_rows("t_ctb_bloom", batch).unwrap();
            store.flush_table("t_ctb_bloom").unwrap();
        }

        // Reopen cold so `int_bloom_cache` starts `Unloaded` (testing lazy `.ctb` load on cold).
        drop(store);
        let store = CustomTableStore::open(&dir).unwrap();
        {
            let g = store.tables.get("t_ctb_bloom").unwrap();
            assert_eq!(g.segments.len(), 8);
            for seg in &g.segments {
                assert!(
                    ctseg_ctb_path(&seg.path).exists(),
                    "expected .ctb sidecar for seg {}",
                    seg.seg_id
                );
            }
        }

        let top_k = CtAggTopK {
            order_by: Vec::new(),
            limit: 5,
        };
        let pruned_before = UNORDERED_LIMIT_BLOOM_PRUNED_SEGS.load(AtomicOrdering::Relaxed);
        let rows = store
            .aggregate_columnar_fast_multi_topk_with_having(
                "t_ctb_bloom",
                false,
                &[],
                &["uid".into(), "phrase".into()],
                &[CustomFastAgg::CountStar],
                Some(&top_k),
                None,
            )
            .unwrap()
            .expect("2-phase unordered LIMIT probe must run");
        let pruned_after = UNORDERED_LIMIT_BLOOM_PRUNED_SEGS.load(AtomicOrdering::Relaxed);

        assert_eq!(rows.len(), 5);
        assert!(
            pruned_after >= pruned_before + 4,
            "expected .ctb Bloom to prune >= 4 non-matching segments in Phase 2 (pruned {})",
            pruned_after - pruned_before
        );
        for (gk, aggs) in &rows {
            let JsonValue::Int(uid) = gk[0] else {
                panic!("expected int uid");
            };
            let JsonValue::String(ref ph) = gk[1] else {
                panic!("expected str phrase");
            };
            let expected = expected_counts[&(uid, ph.clone())];
            assert_eq!(
                aggs[0],
                JsonValue::Int(expected as i64),
                "exact global count mismatch for ({uid}, {ph})"
            );
        }

        // Corrupt `.ctb` sidecar on seg 5 (which holds cross-segment matches) -> MUST fall back
        // conservatively with zero false negatives.
        let seg5_path = {
            let g = store.tables.get("t_ctb_bloom").unwrap();
            g.segments[5].path.clone()
        };
        fs::write(ctseg_ctb_path(&seg5_path), b"CORRUPT_CTB_BLOOM").unwrap();
        drop(store);
        let store = CustomTableStore::open(&dir).unwrap();
        let rows2 = store
            .aggregate_columnar_fast_multi_topk_with_having(
                "t_ctb_bloom",
                false,
                &[],
                &["uid".into(), "phrase".into()],
                &[CustomFastAgg::CountStar],
                Some(&top_k),
                None,
            )
            .unwrap()
            .expect("corrupt .ctb must still run exact 2-phase probe");
        assert_eq!(rows2.len(), 5);
        for (gk, aggs) in &rows2 {
            let JsonValue::Int(uid) = gk[0] else {
                panic!("expected int uid");
            };
            let JsonValue::String(ref ph) = gk[1] else {
                panic!("expected str phrase");
            };
            assert_eq!(
                aggs[0],
                JsonValue::Int(expected_counts[&(uid, ph.clone())] as i64)
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fdbp_direct_len_pass_char_len_and_having_heavy_hitter_prune() {
        let dir = micro_tmp_dir("fdbp_having");
        let store = CustomTableStore::open(&dir).unwrap();
        let schema = CustomTableSchema::new(
            "t_dict_len",
            vec![
                CustomColDef::new("cid", CustomColType::Int64),
                CustomColDef::new("url", CustomColType::String),
            ],
            CustomTableEngine::MergeTree,
            vec!["cid".into()],
        );
        store.create_table(schema, false).unwrap();

        // 4 segments:
        // - Seg 0: heavy cid=10 (300 rows) + light cid=11 (40 rows)
        // - Seg 1: ONLY light cids 20..30 (20 rows each -> pruned by HAVING COUNT(*) > 150!)
        // - Seg 2: ONLY light cids 40..50 (20 rows each -> pruned by HAVING COUNT(*) > 150!)
        // - Seg 3: heavy cid=10 (200 more rows -> total 500) + heavy cid=99 (220 rows)
        let mut expected_byte: HashMap<i64, (u64, u64)> = HashMap::new();
        let mut expected_char: HashMap<i64, (u64, u64)> = HashMap::new();
        let urls = [
            "",
            "https://example.com/a",
            "https://café.io/path",
            "https://futureagi.com/docs/xyz",
        ];

        let mut push_seg = |pairs: Vec<(i64, usize)>| {
            let mut batch = Vec::with_capacity(pairs.len());
            for (cid, ui) in pairs {
                let u = urls[ui];
                if !u.is_empty() {
                    let e = expected_byte.entry(cid).or_insert((0, 0));
                    e.0 += u.len() as u64;
                    e.1 += 1;
                    let ec = expected_char.entry(cid).or_insert((0, 0));
                    ec.0 += u.chars().count() as u64;
                    ec.1 += 1;
                }
                let mut row = CustomRow::new();
                row.insert("cid".into(), JsonValue::Int(cid));
                row.insert("url".into(), JsonValue::String(u.to_string()));
                batch.push(row);
            }
            store.insert_rows("t_dict_len", batch).unwrap();
            store.flush_table("t_dict_len").unwrap();
        };

        let mut s0 = Vec::new();
        for i in 0..300 {
            s0.push((10, i % urls.len()));
        }
        for i in 0..40 {
            s0.push((11, 1 + (i % 3)));
        }
        push_seg(s0);

        let mut s1 = Vec::new();
        for cid in 20..30 {
            for i in 0..20 {
                s1.push((cid, 1 + (i % 3)));
            }
        }
        push_seg(s1);

        let mut s2 = Vec::new();
        for cid in 40..50 {
            for i in 0..20 {
                s2.push((cid, 1 + (i % 3)));
            }
        }
        push_seg(s2);

        let mut s3 = Vec::new();
        for i in 0..200 {
            s3.push((10, i % urls.len()));
        }
        for i in 0..220 {
            s3.push((99, 1 + (i % 3)));
        }
        push_seg(s3);

        let pred = CtColPred::NotEqStr("url".into(), String::new());
        let having = CtAggHaving {
            agg_idx: 1,
            op: CtHavingCmpOp::Gt,
            rhs: 150.0,
        };

        let tiles_before = DICT_LEN_FDBP_DIRECT_TILES.load(AtomicOrdering::Relaxed);
        let pruned_before = DICT_LEN_HAVING_PRUNED_SEGS.load(AtomicOrdering::Relaxed);
        let rows_byte = store
            .aggregate_columnar_fast_multi_topk_with_having(
                "t_dict_len",
                false,
                std::slice::from_ref(&pred),
                &["cid".into()],
                &[
                    CustomFastAgg::AvgByteLen("url".into()),
                    CustomFastAgg::CountStar,
                ],
                None,
                Some(&having),
            )
            .unwrap()
            .expect("dict byte-len fast path must run");
        let tiles_after = DICT_LEN_FDBP_DIRECT_TILES.load(AtomicOrdering::Relaxed);
        let pruned_after = DICT_LEN_HAVING_PRUNED_SEGS.load(AtomicOrdering::Relaxed);
        assert!(tiles_after > tiles_before, "FDBP direct tile pass must fire");
        assert!(
            pruned_after >= pruned_before + 2,
            "HAVING heavy-hitter pre-filter must prune 2 light-only segments"
        );

        let mut got_byte: HashMap<i64, (f64, i64)> = HashMap::new();
        for (gk, aggs) in rows_byte {
            let JsonValue::Int(cid) = gk[0] else {
                panic!("expected int cid");
            };
            let JsonValue::Float(avg) = aggs[0] else {
                panic!("expected float avg");
            };
            let JsonValue::Int(cnt) = aggs[1] else {
                panic!("expected int cnt");
            };
            got_byte.insert(cid, (avg, cnt));
        }
        assert_eq!(got_byte.len(), 2);
        for cid in [10i64, 99i64] {
            let (sum, cnt) = expected_byte[&cid];
            let (got_avg, got_cnt) = got_byte[&cid];
            assert_eq!(got_cnt, cnt as i64);
            assert!((got_avg - (sum as f64 / cnt as f64)).abs() < 1e-9);
        }

        // Also test `AvgCharLen` (`AVG(char_length(url))`) multi-byte UTF-8 parity!
        let rows_char = store
            .aggregate_columnar_fast_multi_topk_with_having(
                "t_dict_len",
                false,
                &[pred],
                &["cid".into()],
                &[
                    CustomFastAgg::AvgCharLen("url".into()),
                    CustomFastAgg::CountStar,
                ],
                None,
                Some(&having),
            )
            .unwrap()
            .expect("dict char-len fast path must run");
        assert_eq!(rows_char.len(), 2);
        for (gk, aggs) in rows_char {
            let JsonValue::Int(cid) = gk[0] else {
                panic!("expected int cid");
            };
            let JsonValue::Float(avg) = aggs[0] else {
                panic!("expected float avg");
            };
            let JsonValue::Int(cnt) = aggs[1] else {
                panic!("expected int cnt");
            };
            let (sum, exp_cnt) = expected_char[&cid];
            assert_eq!(cnt, exp_cnt as i64);
            assert!((avg - (sum as f64 / exp_cnt as f64)).abs() < 1e-9);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn register_rle_and_direct_bp128_count_distinct_int_exact() {
        let dir = micro_tmp_dir("rle_bp128");
        let store = CustomTableStore::open(&dir).unwrap();
        let schema = CustomTableSchema::new(
            "t_int_distinct",
            vec![
                CustomColDef::new("cid", CustomColType::Int64),
                CustomColDef::new("uid", CustomColType::Int64),
                CustomColDef::new("uid_nullable", CustomColType::Int64),
            ],
            CustomTableEngine::MergeTree,
            vec!["cid".into()],
        );
        store.create_table(schema, false).unwrap();

        let mut expected_uid: HashSet<i64> = HashSet::new();
        let mut expected_nullable: HashSet<i64> = HashSet::new();
        for seg_idx in 0..3usize {
            let mut batch = Vec::with_capacity(600);
            for r in 0..600usize {
                // Mix constant 128-row blocks, clustered runs (8 repeats), and i64::MIN / i64::MAX.
                let uid = if r < 128 {
                    42_000 + seg_idx as i64
                } else if r == 128 {
                    i64::MIN
                } else if r == 129 {
                    i64::MAX
                } else {
                    ((seg_idx * 40) + (r / 8)) as i64
                };
                expected_uid.insert(uid);
                let mut row = CustomRow::new();
                row.insert("cid".into(), JsonValue::Int((seg_idx * 600 + r) as i64));
                row.insert("uid".into(), JsonValue::Int(uid));
                if r % 5 == 0 {
                    row.insert("uid_nullable".into(), JsonValue::Null);
                } else {
                    let v = uid.wrapping_add(1);
                    expected_nullable.insert(v);
                    row.insert("uid_nullable".into(), JsonValue::Int(v));
                }
                batch.push(row);
            }
            store.insert_rows("t_int_distinct", batch).unwrap();
            store.flush_table("t_int_distinct").unwrap();
        }

        let res1 = store
            .aggregate_columnar_fast_multi_topk_with_having(
                "t_int_distinct",
                false,
                &[],
                &[],
                &[CustomFastAgg::CountDistinctCol("uid".into())],
                None,
                None,
            )
            .unwrap()
            .expect("int-distinct non-null fast path must run");
        assert_eq!(res1[0].1[0], JsonValue::Int(expected_uid.len() as i64));

        let res2 = store
            .aggregate_columnar_fast_multi_topk_with_having(
                "t_int_distinct",
                false,
                &[],
                &[],
                &[CustomFastAgg::CountDistinctCol("uid_nullable".into())],
                None,
                None,
            )
            .unwrap()
            .expect("int-distinct nullable fast path must run");
        assert_eq!(res2[0].1[0], JsonValue::Int(expected_nullable.len() as i64));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_fast_scan_scaled_int_distinct_mixed_scales_and_dict_dedup_compact_v2_cold() {
        // Explicit correctness tests for Compact V2 & micro-kernels:
        // 1. `scan_dense_int_distinct_unfiltered_tile` across 3 segments with DIFFERENT GCD scales
        //    (`1_000_000_000`, `1_000`, and `1`) sharing overlapping values -> proves cross-segment
        //    dedup NEVER double-counts due to missing `p.scale`!
        // 2. `try_execute_multi_seg_ungrouped_count_distinct_dict_fast` on Compact V2 `.ctseg`
        //    segments executes COLD with `block_cache.raw_entries == 0` (zero BP128 reads!) AND
        //    matches HOT cache-warmed execution identically!
        // 3. `scan_dict_len_fdbp_bp128_nullfree_tile` on a `scale = 1_000_000` group key!
        let dir = micro_tmp_dir("scaled_ungrouped_and_len_aggs");
        let store = CustomTableStore::open(&dir).unwrap();
        let schema = CustomTableSchema::new(
            "scaled_micro",
            vec![
                CustomColDef::new("id", CustomColType::Int64),
                CustomColDef::new("ts_mixed", CustomColType::Int64),
                CustomColDef::new("grp_scaled", CustomColType::Int64),
                CustomColDef::new("phrase", CustomColType::String),
            ],
            CustomTableEngine::MergeTree,
            vec!["id".into()],
        );
        store.create_table(schema, false).unwrap();

        let mut exp_ts: HashSet<i64> = HashSet::new();
        let mut exp_phrase: HashSet<String> = HashSet::new();
        let mut exp_len_agg: HashMap<i64, (usize, usize)> = HashMap::new();

        for seg_i in 0..3usize {
            let mut batch = Vec::with_capacity(600);
            for r in 0..600usize {
                let id = (seg_i * 1000 + r) as i64;
                // Seg 0: all multiples of 1e9 (scale=1e9)
                // Seg 1: multiples of 1e9 PLUS multiples of 1e3 (scale=1e3)
                // Seg 2: multiples of 1e9 PLUS odd numbers (scale=1)
                let ts_v = match seg_i {
                    0 => ((r % 25) as i64 + 1) * 1_000_000_000i64,
                    1 => {
                        if r < 300 {
                            ((r % 25) as i64 + 1) * 1_000_000_000i64
                        } else {
                            ((r % 20) as i64 + 1) * 1_000i64
                        }
                    }
                    _ => {
                        if r < 300 {
                            ((r % 25) as i64 + 1) * 1_000_000_000i64
                        } else {
                            (r % 15) as i64 + 7
                        }
                    }
                };
                let grp_v = ((r / 200) as i64 + 1) * 1_000_000i64;
                let phrase = if r < 30 {
                    String::new()
                } else {
                    format!("kw-seg{}-{}", seg_i % 2, r % 60)
                };
                exp_ts.insert(ts_v);
                exp_phrase.insert(phrase.clone());
                if !phrase.is_empty() {
                    let ent = exp_len_agg.entry(grp_v).or_insert((0, 0));
                    ent.0 += phrase.len();
                    ent.1 += 1;
                }
                let mut row = CustomRow::new();
                row.insert("id".into(), JsonValue::Int(id));
                row.insert("ts_mixed".into(), JsonValue::Int(ts_v));
                row.insert("grp_scaled".into(), JsonValue::Int(grp_v));
                row.insert("phrase".into(), JsonValue::String(phrase));
                batch.push(row);
            }
            store.insert_rows("scaled_micro", batch).unwrap();
            store.flush_table("scaled_micro").unwrap();
        }

        // 1. Cold Compact V2 front-coded dict partial pread -> `raw_entries == 0`!
        let dict_dedup_cold = store
            .aggregate_columnar_fast_multi(
                "scaled_micro",
                false,
                &[],
                &[],
                &[CustomFastAgg::CountDistinctCol("phrase".into())],
            )
            .unwrap()
            .unwrap();
        assert_eq!(dict_dedup_cold[0].1[0], JsonValue::Int(exp_phrase.len() as i64));
        assert_eq!(
            store.block_cache_stats_detailed().raw_entries,
            0,
            "cold dict-dedup on Compact V2 segments must NOT read/cache full BP128 blocks!"
        );

        // 2. across mixed scales (1e9, 1e3, 1): exact cross-segment dedup!
        let int_dist = store
            .aggregate_columnar_fast_multi(
                "scaled_micro",
                false,
                &[],
                &[],
                &[CustomFastAgg::CountDistinctCol("ts_mixed".into())],
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            int_dist[0].1[0],
            JsonValue::Int(exp_ts.len() as i64),
            "mixed-scale COUNT(DISTINCT) must not double-count scaled values"
        );

        // 3. on `scale = 1_000_000` group key + Compact V2 `phrase` (also warms `phrase` cache!)
        let len_agg = store
            .aggregate_columnar_fast_multi(
                "scaled_micro",
                false,
                &[CtColPred::NotEqStr("phrase".into(), String::new())],
                &["grp_scaled".into()],
                &[
                    CustomFastAgg::AvgByteLen("phrase".into()),
                    CustomFastAgg::CountStar,
                ],
            )
            .unwrap()
            .unwrap();
        assert_eq!(len_agg.len(), exp_len_agg.len());
        for (gk, av) in len_agg {
            let k = gk[0].as_i64().unwrap();
            let (exp_sum, exp_cnt) = exp_len_agg[&k];
            assert_eq!(av[1], JsonValue::Int(exp_cnt as i64));
            let got_avg = av[0].as_f64().unwrap();
            let exp_avg = (exp_sum as f64) / (exp_cnt as f64);
            assert!(
                (got_avg - exp_avg).abs() < 1e-6,
                "dict-len avg mismatch for scaled key {k}: {got_avg} vs {exp_avg}"
            );
        }

        // 4. Hot (now that `phrase` canonical blocks with `0x6B` flags are in `block_cache`!)
        assert!(store.block_cache_stats_detailed().raw_entries > 0);
        let dict_dedup_hot = store
            .aggregate_columnar_fast_multi(
                "scaled_micro",
                false,
                &[],
                &[],
                &[CustomFastAgg::CountDistinctCol("phrase".into())],
            )
            .unwrap()
            .unwrap();
        assert_eq!(dict_dedup_hot[0].1[0], JsonValue::Int(exp_phrase.len() as i64));

        let _ = fs::remove_dir_all(&dir);
    }

    /// Parity test for ( smart `.ctb` selectivity-ranked candidate
    /// picking): puts a ubiquitous key (`account_id = 0`) at row 0 of every one of 12 segments
    /// and verifies `.ctb`-independent deterministic candidate selection + exact global
    /// `COUNT(*)` across all 12 segments.
    #[test]
    fn unordered_2phase_probe_deterministic_exact_across_12_segments() {
        let dir = micro_tmp_dir("smart_ctb_select");
        let store = CustomTableStore::open(&dir).unwrap();
        let schema = CustomTableSchema::new(
            "events_smart_ctb",
            vec![
                CustomColDef::new("id", CustomColType::Int64),
                CustomColDef::new("account_id", CustomColType::Int64),
                CustomColDef::new("query_text", CustomColType::String),
            ],
            CustomTableEngine::MergeTree,
            vec!["id".into()],
        );
        store.create_table(schema, false).unwrap();

        let mut exact_counts: HashMap<(i64, String), i64> = HashMap::new();
        let mut next_id = 1i64;
        let num_segs = 12usize;

        for seg_i in 0..num_segs {
            let mut batch = Vec::with_capacity(600);
            for r in 0..10 {
                let phrase = if r < 5 {
                    String::new()
                } else {
                    "common".to_string()
                };
                *exact_counts.entry((0, phrase.clone())).or_insert(0) += 1;
                let mut row = CustomRow::new();
                row.insert("id".into(), JsonValue::Int(next_id));
                row.insert("account_id".into(), JsonValue::Int(0));
                row.insert("query_text".into(), JsonValue::String(phrase));
                batch.push(row);
                next_id += 1;
            }
            let base_uid: i64 = 1_000_000_000_000i64 + (seg_i as i64) * 10_000_000_000i64;
            for k in 0..250i64 {
                let mixed = ((k as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 24) as i64;
                let uid = if k == 249 {
                    i64::MAX / 2
                } else if seg_i == 1 && k < 5 {
                    1_000_000_000_000i64
                        + (((k as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 24) as i64)
                } else {
                    base_uid + mixed
                };
                let phrase = format!("p_{}", k % 4);
                let reps = if k < 20 { 3 } else { 1 };
                for _ in 0..reps {
                    *exact_counts.entry((uid, phrase.clone())).or_insert(0) += 1;
                    let mut row = CustomRow::new();
                    row.insert("id".into(), JsonValue::Int(next_id));
                    row.insert("account_id".into(), JsonValue::Int(uid));
                    row.insert("query_text".into(), JsonValue::String(phrase.clone()));
                    batch.push(row);
                    next_id += 1;
                }
            }
            store.insert_rows("events_smart_ctb", batch).unwrap();
            store.flush_table("events_smart_ctb").unwrap();
        }

        let tk_unordered = CtAggTopK {
            limit: 5,
            order_by: Vec::new(),
        };
        let got = store
            .aggregate_columnar_fast_multi_topk(
                "events_smart_ctb",
                false,
                &[],
                &["account_id".into(), "query_text".into()],
                &[CustomFastAgg::CountStar],
                Some(&tk_unordered),
            )
            .unwrap()
            .expect("unordered 2-phase probe must execute");

        assert_eq!(got.len(), 5, "must return exact LIMIT 5 groups");
        let mut seen_keys = HashSet::new();
        for (gk, av) in &got {
            let uid = gk[0].as_i64().unwrap();
            let sp = gk[1].as_str().unwrap().to_string();
            let cnt = av[0].as_i64().unwrap();
            assert!(seen_keys.insert((uid, sp.clone())), "duplicate group key");
            assert_eq!(
                cnt,
                exact_counts[&(uid, sp)],
                "2-phase count must match exact global count across all 12 segments"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    /// Parity test for ( direct BP128 + consecutive `(g, u)`
    /// register skip + inline agg run-collapse + constant-0 inline block skip + mixed GCD scales).
    #[test]
    fn grouped_distinct_register_skip_direct_bp128_and_mixed_scales_exact_parity() {
        let dir = micro_tmp_dir("grouped_distinct_bp128");
        let store = CustomTableStore::open(&dir).unwrap();
        let schema = CustomTableSchema::new(
            "events_grouped_distinct",
            vec![
                CustomColDef::new("zone_id", CustomColType::Int64),
                CustomColDef::new("account_id", CustomColType::Int64),
                CustomColDef::new("category_id", CustomColType::Int32),
                CustomColDef::new("width", CustomColType::Int32),
            ],
            CustomTableEngine::MergeTree,
            vec![],
        );
        store.create_table(schema, false).unwrap();

        let mut bf_distinct: HashMap<i64, HashSet<i64>> = HashMap::new();
        let mut bf_inline: HashMap<i64, (i128, i64, i128)> = HashMap::new();

        for seg_i in 0..4usize {
            let mut batch = Vec::with_capacity(640);
            for r in 0..640usize {
                let (reg, uid, adv, resw) = if r < 128 {
                    (1000i64, 50_000i64, 0i64, 1920i64)
                } else if r < 256 {
                    (2000i64, 10_000i64 + ((r / 4) as i64) * 1000, 0i64, 1280 + ((r % 3) as i64) * 100)
                } else if r < 384 {
                    (3000i64 + ((r / 8) as i64) * 1000, 77_000i64, if r % 16 == 0 { 5 } else { 0 }, 1600i64)
                } else {
                    let scale_uid = if seg_i % 2 == 0 { 1_000_000i64 } else { 1_000i64 };
                    let reg_v = ((r / 3) % 15) as i64 * 1000;
                    let uid_v = (((r / 2) % 40) as i64 + 1) * scale_uid;
                    let adv_v = if r % 11 == 0 { (r % 7) as i64 } else { 0 };
                    let rw = 800 + ((r % 5) as i64) * 240;
                    (reg_v, uid_v, adv_v, rw)
                };
                bf_distinct.entry(reg).or_default().insert(uid);
                let e = bf_inline.entry(reg).or_insert((0, 0, 0));
                e.0 += adv as i128;
                e.1 += 1;
                e.2 += resw as i128;

                let mut row = CustomRow::new();
                row.insert("zone_id".into(), JsonValue::Int(reg));
                row.insert("account_id".into(), JsonValue::Int(uid));
                row.insert("category_id".into(), JsonValue::Int(adv));
                row.insert("width".into(), JsonValue::Int(resw));
                batch.push(row);
            }
            store.insert_rows("events_grouped_distinct", batch).unwrap();
            store.flush_table("events_grouped_distinct").unwrap();
        }

        let tk_dist = CtAggTopK {
            limit: 10,
            order_by: vec![
                CtAggOrderKey {
                    is_group_key: false,
                    index: 0,
                    desc: true,
                },
                CtAggOrderKey {
                    is_group_key: true,
                    index: 0,
                    desc: false,
                },
            ],
        };
        let got_dist = store
            .aggregate_columnar_fast_multi_topk(
                "events_grouped_distinct",
                false,
                &[],
                &["zone_id".into()],
                &[CustomFastAgg::CountDistinctCol("account_id".into())],
                Some(&tk_dist),
            )
            .unwrap()
            .unwrap();
        let mut exp_dist: Vec<(i64, i64)> = bf_distinct
            .iter()
            .map(|(&k, s)| (k, s.len() as i64))
            .collect();
        exp_dist.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        exp_dist.truncate(10);
        assert_eq!(
            got_dist,
            exp_dist
                .into_iter()
                .map(|(k, u)| (vec![JsonValue::Int(k)], vec![JsonValue::Int(u)]))
                .collect::<Vec<_>>()
        );

        let tk_multi = CtAggTopK {
            limit: 10,
            order_by: vec![
                CtAggOrderKey {
                    is_group_key: false,
                    index: 1,
                    desc: true,
                },
                CtAggOrderKey {
                    is_group_key: true,
                    index: 0,
                    desc: false,
                },
            ],
        };
        let got_multi = store
            .aggregate_columnar_fast_multi_topk(
                "events_grouped_distinct",
                false,
                &[],
                &["zone_id".into()],
                &[
                    CustomFastAgg::SumCol("category_id".into()),
                    CustomFastAgg::CountStar,
                    CustomFastAgg::AvgCol("width".into()),
                    CustomFastAgg::CountDistinctCol("account_id".into()),
                ],
                Some(&tk_multi),
            )
            .unwrap()
            .unwrap();
        let mut exp_multi: Vec<(i64, i128, i64, f64, i64)> = bf_inline
            .iter()
            .map(|(&k, &(s_adv, cnt, s_rw))| {
                (
                    k,
                    s_adv,
                    cnt,
                    (s_rw as f64) / (cnt as f64),
                    bf_distinct[&k].len() as i64,
                )
            })
            .collect();
        exp_multi.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
        exp_multi.truncate(10);
        assert_eq!(got_multi.len(), exp_multi.len());
        for ((gk, av), (ek, es_adv, ecnt, eavg, edist)) in got_multi.iter().zip(exp_multi.iter()) {
            assert_eq!(gk[0].as_i64().unwrap(), *ek);
            assert_eq!(av[0].as_i64().unwrap() as i128, *es_adv);
            assert_eq!(av[1].as_i64().unwrap(), *ecnt);
            assert!((av[2].as_f64().unwrap() - *eavg).abs() < 1e-9);
            assert_eq!(av[3].as_i64().unwrap(), *edist);
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
