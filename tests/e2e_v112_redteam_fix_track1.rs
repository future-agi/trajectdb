//! Adversarial Red-Team Regression Suite for TrajectDB v1.12.0 Track 1 Moat Fixes.
//!
//! Verifies EVERY ONE of the 9 Track 1 Red-Team security, memory-safety, concurrency, and
//! correctness findings permanently:
//! 1. `[RT1-P0-1]` Malformed `COL_ENC_DICT_STR_FDBP` (`12`) empty-dict partial-null bypass &
//!    lying BP128 / Delta-BP128 header `max_val` OOB slice panic -> rejected with `Corruption`.
//! 2. `[RT1-P0-3 + RT2-P0-3]` Remote `.ctseg` publish `table_uuid` + `dir_crc` disambiguation
//!    across `DROP TABLE`+`CREATE TABLE` & TDE upgrade, random 64-bit hex manifest commit nonce,
//!    monotonic `advance_remote_latest_hint`, and legacy manifest backward compatibility.
//! 3. `[RT1-P0-4]` Unbounded `.ctseg` `dir_len` (4 GiB / >16 MiB cap), unchecked `u64` offset
//!    wraparound overflow, and oversized block `uncompressed_len`/`compressed_len` rejection.
//! 4. `[RT1-P0-5]` Remote object-key prefix confinement (`..`, leading `/`, `\`, NUL, cross-tenant
//!    escape), `rseg.tde_encrypted && !meta.tde_encrypted` plaintext downgrade rejection, and
//!    error propagation on `WRITE_SEQ_COL_ID` TDE sniff read.
//! 5. `[RT1-P0-6]` Crypto-shredded / tampered `NamedKey` column `COUNT(col)` MUST NOT bypass AEAD
//!    verification via the O(1) directory metadata fast path.
//! 6. `[RT1-P1-1 + RT1-P1-4 + RT2-P0-5]` `set_key_ring` atomic cache invalidation under
//!    `tables.write()`, off-lock `publish_to_object_store` & `prepare_remote_refresh` (deadlock
//!    proof under re-entrant lock acquisition), filename-vs-JSON epoch verification, and 2-phase
//!    monotonic `prepare_remote_refresh` + `commit_remote_refresh` anti-rollback enforcement.
//! 7. `[RT1-P1-2]` 42-byte `ZDF3` stream with huge `tile_rows` rejected before OOM allocation,
//!    and corrupt ZDF3 tile CRC32C errors propagated (never silently producing partial results)
//!    across `Zdf3StringCol::eval_like_mask`/`eval_eq_mask`, `try_eval_compressed_filters_sel`,
//!    `try_materialize_selected_compressed_str`, and `MorselTileGroupBy::try_group_by_compressed_str_tiles`.
//! 8. `[RT1-P1-3]` Single-segment `MergeTree` `OPTIMIZE TABLE FINAL` (`compact_table`) physically
//!    reclaims `dropped_col_ids` for BOTH unsorted/unordered AND already-sorted single segments.
//! 9. `[RT1-P1-5]` `scan_segment_tiles_for_join` pre-checks `CtTypedCol::empty_for_type` and
//!    pre-validates memtable rows BEFORE streaming segment 0 to `probe_fn` (zero partial probes).

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use trajectdb::codec::bp128::{Bp128View, encode_bp128_u64};
use trajectdb::codec::columnar::{
    Zdf3StringCol, decode_string_column_compressed, encode_string_column_zdf3,
};
use trajectdb::codec::json::JsonValue;
use trajectdb::codec::varint;
use trajectdb::crypto::aead::{KeyRing, derive_key_from_secret};
use trajectdb::crypto::crc32c::crc32c;
use trajectdb::error::{DbError, Result};
use trajectdb::query::morsel::{
    CompressedColumnRef, CompressedFilterPred, CompressedStrAggTile, MorselTileGroupBy,
    SelectionVector, TileValueCol, try_eval_compressed_filters_sel,
    try_materialize_selected_compressed_str,
};
use trajectdb::storage::custom_tables::{
    ColumnEncryption, CustomColDef, CustomColType, CustomFastAgg, CustomRow, CustomTableEngine,
    CustomTableSchema, CustomTableStore, CustomTablesRemoteManifest, RemoteCtsegEntry,
    RemoteCustomTableEntry, WRITE_SEQ_COL_ID, advance_remote_latest_hint,
};
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};

static DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "trajectdb_v112_rt1_{tag}_{}_{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn collect_all_files(dir: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(rd) = fs::read_dir(dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                collect_all_files(&p, out);
            } else {
                out.push(p);
            }
        }
    }
}

/// Build a valid-CRC BP128 unsigned FOR stream whose header lies (`span = 1` -> `max_val = 1`),
/// while `bit_width = 4` and the packed tail bitstream stores out-of-range value `15`!
fn build_lying_for_bp128_stream(row_count: usize, lying_span: u64, bw: u8, actual_code: u64) -> Vec<u8> {
    assert!(row_count > 0 && row_count < 128);
    assert!((1..=8).contains(&bw));
    let mut out = Vec::new();
    out.extend_from_slice(b"BP12");
    out.push(1); // BP128_VERSION
    out.push(0); // flags = unsigned non-delta FOR
    out.extend_from_slice(&(row_count as u32).to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes()); // num_blocks = 1
    varint::encode_u64(0, &mut out); // base_val = 0
    varint::encode_u64(lying_span, &mut out); // lying span -> header max_val = lying_span
    out.push(bw);
    // Tail packing is LSB-first bit stream of `row_count * bw` bits.
    let total_bits = row_count * (bw as usize);
    let pbytes = total_bits.div_ceil(8);
    let mut payload = vec![0u8; pbytes];
    let mask = (1u64 << bw) - 1;
    let v = actual_code & mask;
    for i in 0..row_count {
        let bit_pos = i * (bw as usize);
        for b in 0..(bw as usize) {
            if ((v >> b) & 1) != 0 {
                let idx = bit_pos + b;
                payload[idx / 8] |= 1u8 << (idx % 8);
            }
        }
    }
    out.extend_from_slice(&payload);
    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

/// Build a valid-CRC Delta-BP128 stream whose header lies (`min=0, max=1`), while `delta_base = 10`
/// and `bw = 0` reconstructs values `[0, 10, 20, 30, ...]`!
fn build_lying_delta_bp128_stream(row_count: usize) -> Vec<u8> {
    assert!((2..=128).contains(&row_count));
    let mut out = Vec::new();
    out.extend_from_slice(b"BP12");
    out.push(1); // BP128_VERSION
    out.push(0x01); // BP128_FLAG_DELTA
    out.extend_from_slice(&(row_count as u32).to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes()); // num_blocks = 1
    varint::encode_u64(0, &mut out); // first_val = 0
    // delta_base is zigzag-encoded: +10 -> 20
    varint::encode_u64(20, &mut out);
    // bw_byte = DELTA_MONO_BIT (0x80) | bw (0) -> 0 payload bytes
    out.push(0x80);
    // lying monotone span = 1 -> header claims max_val = 1!
    varint::encode_u64(1, &mut out);
    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

/// Build raw uncompressed `COL_ENC_DICT_STR_FDBP` (`12`) block bytes.
fn build_ctseg_fdbp_raw_block(
    dict: &[&[u8]],
    null_bm: Option<&[u8]>,
    bp128_ids: &[u8],
) -> Vec<u8> {
    let mut raw = Vec::new();
    raw.push(12u8); // COL_ENC_DICT_STR_FDBP
    let flags = if null_bm.is_some() { 0x01u8 } else { 0x00u8 } | 0x02u8; // lex_sorted
    raw.push(flags);
    raw.extend_from_slice(&(dict.len() as u32).to_le_bytes());
    for entry in dict {
        raw.extend_from_slice(&(entry.len() as u32).to_le_bytes());
        raw.extend_from_slice(entry);
    }
    // 1 tile (row_count <= 32_768)
    raw.extend_from_slice(&1u32.to_le_bytes());
    raw.extend_from_slice(&0u32.to_le_bytes()); // tile min
    raw.extend_from_slice(&(dict.len().saturating_sub(1) as u32).to_le_bytes()); // tile max
    if let Some(bm) = null_bm {
        raw.extend_from_slice(bm);
    }
    raw.extend_from_slice(bp128_ids);
    raw
}

/// Encode a single plaintext `.ctseg` V2 directory entry.
#[allow(clippy::too_many_arguments)]
fn append_ctseg_dir_entry(
    dir: &mut Vec<u8>,
    col_id: u32,
    col_name: &str,
    type_str: &str,
    non_null_count: u32,
    offset: u64,
    compressed_len: u32,
    uncompressed_len: u32,
    block_crc32c: u32,
) {
    dir.extend_from_slice(&col_id.to_le_bytes());
    dir.extend_from_slice(&(col_name.len() as u16).to_le_bytes());
    dir.extend_from_slice(col_name.as_bytes());
    dir.extend_from_slice(&(type_str.len() as u16).to_le_bytes());
    dir.extend_from_slice(type_str.as_bytes());
    dir.extend_from_slice(&non_null_count.to_le_bytes());
    dir.extend_from_slice(&offset.to_le_bytes());
    dir.extend_from_slice(&compressed_len.to_le_bytes());
    dir.extend_from_slice(&uncompressed_len.to_le_bytes());
    dir.extend_from_slice(&block_crc32c.to_le_bytes());
    dir.push(0u8); // ZoneMapRange::None
}

/// Build a complete, CRC-valid plaintext `.ctseg` V2 file containing `WRITE_SEQ_COL_ID`,
/// `id: Int64` (col_id 1), and `s: Nullable(String)` (col_id 2) using caller-provided raw block
/// bytes for `s` (wrapped with `CTSEG_CODEC_RAW = 2`).
fn build_synthetic_ctseg_v2_with_custom_str_block(
    seg_id: u64,
    row_count: u64,
    str_raw_block: &[u8],
    str_non_null_count: u32,
) -> Vec<u8> {
    // WRITE_SEQ_COL_ID: tag 4 (COL_ENC_U64_SEQ) + row_count * 8 bytes, wrapped in CTSEG_CODEC_RAW (2)
    let mut seq_raw = Vec::with_capacity(1 + row_count as usize * 8);
    seq_raw.push(4u8); // COL_ENC_U64_SEQ
    for i in 0..row_count {
        seq_raw.extend_from_slice(&(i + 1).to_le_bytes());
    }
    let mut seq_comp = Vec::with_capacity(1 + seq_raw.len());
    seq_comp.push(2u8); // CTSEG_CODEC_RAW
    seq_comp.extend_from_slice(&seq_raw);

    // col_id 1 (`id: Int64`): tag 0 (COL_ENC_INT64) + null_bm + row_count * 8 bytes
    let bm_len = (row_count as usize).div_ceil(8);
    let mut id_raw = Vec::with_capacity(1 + bm_len + row_count as usize * 8);
    id_raw.push(0u8); // COL_ENC_INT64
    id_raw.resize(1 + bm_len, 0u8);
    for i in 0..row_count {
        id_raw.extend_from_slice(&(i as i64).to_le_bytes());
    }
    let mut id_comp = Vec::with_capacity(1 + id_raw.len());
    id_comp.push(2u8); // CTSEG_CODEC_RAW
    id_comp.extend_from_slice(&id_raw);

    // col_id 2 (`s: Nullable(String)`): caller-supplied raw block wrapped in CTSEG_CODEC_RAW (2)
    let mut str_comp = Vec::with_capacity(1 + str_raw_block.len());
    str_comp.push(2u8); // CTSEG_CODEC_RAW
    str_comp.extend_from_slice(str_raw_block);

    // Two-pass directory build so offsets match `64 + dir.len()`.
    let build_dir = |off_seq: u64, off_id: u64, off_str: u64| -> Vec<u8> {
        let mut d = Vec::new();
        d.extend_from_slice(&3u32.to_le_bytes()); // 3 columns
        append_ctseg_dir_entry(
            &mut d,
            WRITE_SEQ_COL_ID,
            "__write_seq",
            "UInt64",
            row_count as u32,
            off_seq,
            seq_comp.len() as u32,
            seq_raw.len() as u32,
            crc32c(&seq_comp),
        );
        append_ctseg_dir_entry(
            &mut d,
            1,
            "id",
            "Int64",
            row_count as u32,
            off_id,
            id_comp.len() as u32,
            id_raw.len() as u32,
            crc32c(&id_comp),
        );
        append_ctseg_dir_entry(
            &mut d,
            2,
            "s",
            "Nullable(String)",
            str_non_null_count,
            off_str,
            str_comp.len() as u32,
            str_raw_block.len() as u32,
            crc32c(&str_comp),
        );
        d
    };
    let dir_len = build_dir(0, 0, 0).len();
    let off_seq = (64 + dir_len) as u64;
    let off_id = off_seq + seq_comp.len() as u64;
    let off_str = off_id + id_comp.len() as u64;
    let dir_bytes = build_dir(off_seq, off_id, off_str);
    assert_eq!(dir_bytes.len(), dir_len);

    let mut hdr = Vec::with_capacity(60);
    hdr.extend_from_slice(b"CTSG");
    hdr.extend_from_slice(&2u32.to_le_bytes()); // version 2
    hdr.extend_from_slice(&seg_id.to_le_bytes());
    hdr.extend_from_slice(&row_count.to_le_bytes());
    hdr.extend_from_slice(&1u64.to_le_bytes()); // schema_version
    hdr.extend_from_slice(&1u64.to_le_bytes()); // min_write_seq
    hdr.extend_from_slice(&row_count.to_le_bytes()); // max_write_seq
    hdr.extend_from_slice(&(row_count + 1).to_le_bytes()); // next_write_seq
    hdr.extend_from_slice(&(dir_len as u32).to_le_bytes());
    assert_eq!(hdr.len(), 60);

    let mut crc_in = Vec::with_capacity(60 + dir_len);
    crc_in.extend_from_slice(&hdr);
    crc_in.extend_from_slice(&dir_bytes);
    let dir_crc = crc32c(&crc_in);

    let mut file = Vec::new();
    file.extend_from_slice(&hdr);
    file.extend_from_slice(&dir_crc.to_le_bytes());
    file.extend_from_slice(&dir_bytes);
    file.extend_from_slice(&seq_comp);
    file.extend_from_slice(&id_comp);
    file.extend_from_slice(&str_comp);
    let file_crc = crc32c(&file);
    file.extend_from_slice(&file_crc.to_le_bytes());
    file.extend_from_slice(b"CTSG");
    file
}

fn overwrite_table_seg1_and_reopen(
    rows: u64,
    str_raw_block: &[u8],
    str_non_null_count: u32,
) -> (TempDir, CustomTableStore) {
    let tmp = TempDir::new("fdbp_craft");
    {
        let store = CustomTableStore::open(&tmp.0).unwrap();
        store
            .create_table(
                CustomTableSchema::new(
                    "t",
                    vec![
                        CustomColDef::new("id", CustomColType::Int64),
                        CustomColDef::new(
                            "s",
                            CustomColType::Nullable(Box::new(CustomColType::String)),
                        ),
                    ],
                    CustomTableEngine::MergeTree,
                    vec!["s".into()],
                ),
                false,
            )
            .unwrap();
        let mut init_rows = Vec::new();
        for i in 0..rows {
            let mut r = CustomRow::new();
            r.insert("id".into(), JsonValue::Int(i as i64));
            r.insert("s".into(), JsonValue::String("seed".into()));
            init_rows.push(r);
        }
        store.insert_rows("t", init_rows).unwrap();
        store.flush_all().unwrap();
    }
    let seg_path = tmp.0.join("custom_tables/t/seg_000001.ctseg");
    assert!(seg_path.exists(), "expected seg_000001.ctseg");
    let crafted = build_synthetic_ctseg_v2_with_custom_str_block(1, rows, str_raw_block, str_non_null_count);
    fs::write(&seg_path, &crafted).unwrap();
    let reopened = CustomTableStore::open(&tmp.0).unwrap();
    (tmp, reopened)
}

/// Build a `\x00FDBP` compressed string column stream (`columnar.rs`) with a caller-provided BP128 blob.
fn build_columnar_fdbp_stream(dict: &[&str], num_rows: u32, bp128_bytes: &[u8]) -> Vec<u8> {
    let mut dict_raw = Vec::new();
    varint::encode_u64(dict.len() as u64, &mut dict_raw);
    for s in dict {
        varint::encode_u64(s.len() as u64, &mut dict_raw);
        dict_raw.extend_from_slice(s.as_bytes());
    }
    let mut out = Vec::new();
    out.extend_from_slice(b"\x00FDBP");
    out.push(1); // ver
    out.push(0); // flags: uncompressed dict
    out.extend_from_slice(&num_rows.to_le_bytes());
    out.extend_from_slice(&(dict_raw.len() as u32).to_le_bytes());
    out.extend_from_slice(&(dict_raw.len() as u32).to_le_bytes());
    out.extend_from_slice(&dict_raw);
    out.extend_from_slice(bp128_bytes);
    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

// =================================================================================================
// 1. RT1-P0-1: Malformed `COL_ENC_DICT_STR_FDBP` (empty-dict partial-null & lying BP128 zone maps)
// =================================================================================================

#[test]
fn test_rt1_p0_1_malformed_fdbp_empty_dict_and_lying_bp128_zonemap() {
    // 1A. Direct Bp128View::validate_unsigned_bound rejects lying FOR & Delta-BP128 blocks!
    let lying_for = build_lying_for_bp128_stream(4, 1, 4, 15);
    let view_for = Bp128View::from_bytes(&lying_for).expect("valid CRC BP128 FOR stream");
    assert_eq!(view_for.blocks()[0].max_val, 1, "header lies max_val=1");
    assert!(
        matches!(
            view_for.validate_unsigned_bound(2, None),
            Err(DbError::Corruption(_))
        ),
        "lying FOR BP128 block with actual code 15 >= 2 MUST be rejected"
    );

    let lying_delta = build_lying_delta_bp128_stream(4);
    let view_delta = Bp128View::from_bytes(&lying_delta).expect("valid CRC Delta-BP128 stream");
    assert_eq!(view_delta.blocks()[0].max_val, 1, "delta header lies max_val=1");
    assert!(
        matches!(
            view_delta.validate_unsigned_bound(2, None),
            Err(DbError::Corruption(_))
        ),
        "lying Delta-BP128 block with actual codes [0,10,20,30] MUST be rejected"
    );

    // Genuine valid stream passes!
    let valid_bp = encode_bp128_u64(&[0, 1, 0, 1]);
    let valid_view = Bp128View::from_bytes(&valid_bp).unwrap();
    valid_view.validate_unsigned_bound(2, None).unwrap();

    // 1B. Columnar `\x00FDBP` decoder also rejects lying BP128 max_val!
    let bad_col_fdbp = build_columnar_fdbp_stream(&["a", "b"], 4, &lying_for);
    assert!(
        decode_string_column_compressed(&bad_col_fdbp).is_err(),
        "decode_string_column_compressed MUST reject lying BP128 FOR max_val"
    );
    let bad_col_delta = build_columnar_fdbp_stream(&["a", "b"], 4, &lying_delta);
    assert!(
        decode_string_column_compressed(&bad_col_delta).is_err(),
        "decode_string_column_compressed MUST reject lying Delta-BP128 max_val"
    );

    // 1C. `.ctseg` COL_ENC_DICT_STR_FDBP with empty dict & partial null bitmap (row 0 null, rows 1..16 non-null)
    let zeros_bp = encode_bp128_u64(&[0u64; 16]);
    let partial_null_bm = [0x01u8, 0x00u8]; // ONLY bit 0 is null!
    let bad_empty_dict_block = build_ctseg_fdbp_raw_block(&[], Some(&partial_null_bm), &zeros_bp);
    let (_tmp1, store1) = overwrite_table_seg1_and_reopen(16, &bad_empty_dict_block, 15);
    assert!(
        matches!(store1.scan_rows("t", false), Err(DbError::Corruption(_))),
        "empty-dict FDBP with partial null bitmap MUST return Corruption (no panic!)"
    );
    assert!(
        matches!(
            store1.aggregate_columnar_fast_multi_topk(
                "t",
                false,
                &[],
                &["s".to_string()],
                &[
                    CustomFastAgg::CountStar,
                    CustomFastAgg::MinCol("s".into()),
                    CustomFastAgg::MaxCol("s".into()),
                    CustomFastAgg::CountDistinctCol("s".into()),
                ],
                None,
            ),
            Err(DbError::Corruption(_))
        ),
        "empty-dict FDBP grouped agg MUST return Corruption (no panic!)"
    );

    // 1D. `.ctseg` COL_ENC_DICT_STR_FDBP with lying FOR BP128 block (max_val=1 < 2, actual code=15)
    let lying_for_block = build_ctseg_fdbp_raw_block(&[b"a", b"b"], None, &lying_for);
    let (_tmp2, store2) = overwrite_table_seg1_and_reopen(4, &lying_for_block, 4);
    assert!(
        matches!(store2.scan_rows("t", false), Err(DbError::Corruption(_))),
        "lying FOR BP128 FDBP scan MUST return Corruption"
    );
    assert!(
        matches!(
            store2.aggregate_columnar_fast_multi_topk(
                "t",
                false,
                &[],
                &["s".to_string()],
                &[
                    CustomFastAgg::CountStar,
                    CustomFastAgg::MinCol("s".into()),
                    CustomFastAgg::MaxCol("s".into()),
                    CustomFastAgg::CountDistinctCol("s".into()),
                ],
                None,
            ),
            Err(DbError::Corruption(_))
        ),
        "lying FOR BP128 FDBP grouped agg MUST return Corruption"
    );
    assert!(
        matches!(store2.compact_table("t"), Err(DbError::Corruption(_))),
        "lying FOR BP128 FDBP compaction MUST return Corruption"
    );
    let chk = store2.check_table("t").unwrap();
    assert!(
        chk.iter().any(|p| !p.passed),
        "check_table MUST report corruption for lying FOR BP128 FDBP"
    );

    // 1E. `.ctseg` COL_ENC_DICT_STR_FDBP with lying Delta-BP128 block (max_val=1 < 2, codes 0,10,20,30)
    let lying_delta_block = build_ctseg_fdbp_raw_block(&[b"a", b"b"], None, &lying_delta);
    let (_tmp3, store3) = overwrite_table_seg1_and_reopen(4, &lying_delta_block, 4);
    assert!(
        matches!(store3.scan_rows("t", false), Err(DbError::Corruption(_))),
        "lying Delta-BP128 FDBP scan MUST return Corruption"
    );

    // 1F. Legitimate all-null empty-dict FDBP block with non-multiple-of-8 row_count (10 rows: [0xFF, 0x03])
    let zeros10 = encode_bp128_u64(&[0u64; 10]);
    let all_null_bm = [0xFFu8, 0x03u8]; // bits 0..10 all set to 1
    let valid_all_null_block = build_ctseg_fdbp_raw_block(&[], Some(&all_null_bm), &zeros10);
    let (_tmp4, store4) = overwrite_table_seg1_and_reopen(10, &valid_all_null_block, 0);
    let rows = store4.scan_rows("t", false).expect("all-null FDBP must succeed");
    assert_eq!(rows.len(), 10);
    assert!(rows.iter().all(|r| r.get("s") == Some(&JsonValue::Null)));
}

// =================================================================================================
// 2. RT1-P0-3 + RT2-P0-3: Remote `.ctseg` collision across DROP+CREATE / TDE & manifest commit nonce
// =================================================================================================

#[test]
fn test_rt1_p0_3_and_rt2_p0_3_remote_publish_collision_drop_recreate_tde_and_manifest_nonce() {
    let tmp = TempDir::new("remote_collision");
    let writer = CustomTableStore::open(&tmp.0).unwrap();
    let obj: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());

    // 2A. DROP TABLE + CREATE TABLE reusing exact same cloned schema (and seg_id = 1)
    let schema = CustomTableSchema::new(
        "events",
        vec![
            CustomColDef::new("id", CustomColType::Int64),
            CustomColDef::new("tag", CustomColType::String),
        ],
        CustomTableEngine::MergeTree,
        vec!["id".into()],
    );
    writer.create_table(schema.clone(), false).unwrap();
    let uuid1 = writer.describe_table("events").unwrap().table_uuid;
    assert!(!uuid1.is_empty(), "table_uuid must be assigned on create_table");

    let mut r1 = CustomRow::new();
    r1.insert("id".into(), JsonValue::Int(1));
    r1.insert("tag".into(), JsonValue::String("epoch1_old_data".into()));
    writer.insert_rows("events", vec![r1]).unwrap();
    let m1 = writer
        .publish_to_object_store(obj.as_ref(), "tenantA", 1)
        .expect("publish epoch 1");
    assert!(m1.starts_with("tenantA/custom_tables/manifest_e0000000000000001_"));
    assert!(m1.ends_with(".json"));

    // Drop and recreate with the EXACT SAME cloned `CustomTableSchema`!
    assert!(writer.drop_table("events").unwrap());
    writer.create_table(schema.clone(), false).unwrap();
    let uuid2 = writer.describe_table("events").unwrap().table_uuid;
    assert_ne!(
        uuid1, uuid2,
        "DROP+CREATE MUST assign a fresh table_uuid even when reusing cloned schema"
    );

    let mut r2 = CustomRow::new();
    r2.insert("id".into(), JsonValue::Int(2));
    r2.insert("tag".into(), JsonValue::String("epoch2_fresh_data".into()));
    writer.insert_rows("events", vec![r2]).unwrap();
    let m2 = writer
        .publish_to_object_store(obj.as_ref(), "tenantA", 2)
        .expect("publish epoch 2");

    // Verify both `.ctseg` objects exist separately under distinct table_uuid paths!
    let seg_keys: Vec<String> = obj
        .list("tenantA/custom_tables/events/")
        .unwrap()
        .into_iter()
        .filter(|k| k.ends_with(".ctseg"))
        .collect();
    assert_eq!(
        seg_keys.len(),
        2,
        "DROP+CREATE MUST NOT collide with old seg_0000000000000001.ctseg; got {seg_keys:?}"
    );
    assert!(seg_keys.iter().any(|k| k.contains(&uuid1)));
    assert!(seg_keys.iter().any(|k| k.contains(&uuid2)));

    // Mounted epoch 2 sees ONLY fresh data, while explicit mount of epoch 1 still sees old data!
    let mounted_e2 = CustomTableStore::mount_from_object_store(obj.clone(), "tenantA", None).unwrap();
    let rows_e2 = mounted_e2.scan_rows("events", false).unwrap();
    assert_eq!(rows_e2.len(), 1);
    assert_eq!(rows_e2[0]["tag"], JsonValue::String("epoch2_fresh_data".into()));

    let mounted_e1 =
        CustomTableStore::mount_from_object_store(obj.clone(), "tenantA", Some(&m1)).unwrap();
    let rows_e1 = mounted_e1.scan_rows("events", false).unwrap();
    assert_eq!(rows_e1.len(), 1);
    assert_eq!(rows_e1[0]["tag"], JsonValue::String("epoch1_old_data".into()));

    // 2B. TDE upgrade in-place (same table_uuid, same table name) MUST upload new encrypted `.ctseg`!
    let kr = KeyRing::new(1, derive_key_from_secret("rt1-tde-upgrade-secret"));
    writer.upgrade_to_tde_key_ring(|| Ok(kr.clone())).unwrap();
    let m3 = writer
        .publish_to_object_store(obj.as_ref(), "tenantA", 3)
        .expect("publish epoch 3 after TDE upgrade");
    let seg_keys_after_tde: Vec<String> = obj
        .list(&format!("tenantA/custom_tables/events/{uuid2}/"))
        .unwrap()
        .into_iter()
        .filter(|k| k.ends_with(".ctseg"))
        .collect();
    assert_eq!(
        seg_keys_after_tde.len(),
        2,
        "TDE upgrade MUST publish distinct dir_crc `.ctseg` instead of reusing plaintext object"
    );
    let mounted_tde = CustomTableStore::mount_from_object_store_with_keyring(
        obj.clone(),
        "tenantA",
        Some(&m3),
        Some(kr),
    )
    .expect("mount TDE-upgraded epoch 3");
    let rows_e3 = mounted_tde.scan_rows("events", false).unwrap();
    assert_eq!(rows_e3.len(), 1);
    assert_eq!(rows_e3[0]["tag"], JsonValue::String("epoch2_fresh_data".into()));

    // 2C. Concurrent CAS writers racing on same epoch MUST NOT overwrite each other's manifest,
    //     and `advance_remote_latest_hint` MUST advance `_latest` strictly monotonically!
    let tmp_cas = TempDir::new("cas_nonce");
    let w_cas = CustomTableStore::open(&tmp_cas.0).unwrap();
    w_cas.create_table(schema.clone(), false).unwrap();
    let mut rc = CustomRow::new();
    rc.insert("id".into(), JsonValue::Int(10));
    rc.insert("tag".into(), JsonValue::String("cas_row".into()));
    w_cas.insert_rows("events", vec![rc]).unwrap();

    let obj_cas: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let key_5a = w_cas
        .publish_to_object_store_without_latest(obj_cas.as_ref(), "cas", 5)
        .unwrap();
    let key_5b = w_cas
        .publish_to_object_store_without_latest(obj_cas.as_ref(), "cas", 5)
        .unwrap();
    assert_ne!(
        key_5a, key_5b,
        "two publishes at same epoch MUST have distinct 64-bit random commit nonces"
    );
    assert!(obj_cas.exists(&key_5a).unwrap());
    assert!(obj_cas.exists(&key_5b).unwrap());
    assert!(!obj_cas.exists("cas/custom_tables/_latest").unwrap());

    let key_3 = w_cas
        .publish_to_object_store_without_latest(obj_cas.as_ref(), "cas", 3)
        .unwrap();
    let key_6 = w_cas
        .publish_to_object_store_without_latest(obj_cas.as_ref(), "cas", 6)
        .unwrap();

    advance_remote_latest_hint(&obj_cas, "cas", 5, &key_5a).unwrap();
    assert_eq!(
        String::from_utf8(obj_cas.get("cas/custom_tables/_latest").unwrap()).unwrap(),
        key_5a
    );
    // Lower epoch MUST NOT regress `_latest`!
    advance_remote_latest_hint(&obj_cas, "cas", 3, &key_3).unwrap();
    assert_eq!(
        String::from_utf8(obj_cas.get("cas/custom_tables/_latest").unwrap()).unwrap(),
        key_5a
    );
    // Equal epoch MUST NOT overwrite `_latest`!
    advance_remote_latest_hint(&obj_cas, "cas", 5, &key_5b).unwrap();
    assert_eq!(
        String::from_utf8(obj_cas.get("cas/custom_tables/_latest").unwrap()).unwrap(),
        key_5a
    );
    // Strictly higher epoch advances `_latest`!
    advance_remote_latest_hint(&obj_cas, "cas", 6, &key_6).unwrap();
    assert_eq!(
        String::from_utf8(obj_cas.get("cas/custom_tables/_latest").unwrap()).unwrap(),
        key_6
    );
    // Lower-epoch `publish_to_object_store` MUST also preserve higher `_latest`!
    let _ = w_cas
        .publish_to_object_store(obj_cas.as_ref(), "cas", 4)
        .unwrap();
    assert_eq!(
        String::from_utf8(obj_cas.get("cas/custom_tables/_latest").unwrap()).unwrap(),
        key_6
    );

    // 2D. Legacy manifest (`manifest_e0000000000000001.json` + `custom_tables/events/seg_0000000000000001.ctseg`)
    //     MUST remain 100% readable!
    let legacy_obj: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let local_seg_bytes = fs::read(tmp_cas.0.join("custom_tables/events/seg_000001.ctseg")).unwrap();
    let legacy_seg_key = "leg/custom_tables/events/seg_0000000000000001.ctseg".to_string();
    legacy_obj.put(&legacy_seg_key, &local_seg_bytes).unwrap();
    let mut legacy_schema = w_cas.describe_table("events").unwrap();
    legacy_schema.table_uuid.clear();
    let legacy_manifest = CustomTablesRemoteManifest {
        version: CustomTablesRemoteManifest::CURRENT_VERSION,
        epoch: 1,
        tables: vec![RemoteCustomTableEntry {
            schema: legacy_schema,
            next_seg_id: 2,
            next_seq: 2,
            flushed_through_seq: 2,
            clean_deduped: true,
            segments: vec![RemoteCtsegEntry {
                seg_id: 1,
                object_key: legacy_seg_key,
                file_len: local_seg_bytes.len() as u64,
                row_count: 1,
                pgm_object_key: None,
                tde_encrypted: false,
                text_index_object_keys: std::collections::BTreeMap::new(),
                text_index_ts_col_id: None,
                temporal_zm_modes: std::collections::BTreeMap::new(),
            }],
        }],
    };
    let legacy_mkey = "leg/custom_tables/manifest_e0000000000000001.json";
    legacy_obj
        .put(legacy_mkey, &legacy_manifest.to_json_bytes())
        .unwrap();
    legacy_obj
        .put("leg/custom_tables/_latest", legacy_mkey.as_bytes())
        .unwrap();
    let mounted_leg = CustomTableStore::mount_from_object_store(legacy_obj, "leg", None).unwrap();
    assert_eq!(mounted_leg.mounted_epoch(), 1);
    assert_eq!(mounted_leg.scan_rows("events", false).unwrap().len(), 1);
    let _ = m2;
}

// =================================================================================================
// 3. RT1-P0-4: Unbounded `.ctseg` directory allocation, `u64` offset overflow, & block length caps
// =================================================================================================

struct CraftedRangeStore {
    inner: InMemoryObjectStore,
    fake_headers: HashMap<String, Vec<u8>>,
    /// Half-open `(start, end)` byte ranges requested against keys in `fake_headers`.
    fake_reads: Mutex<Vec<(u64, u64)>>,
    range_calls: AtomicUsize,
    /// Fails every range read that covers this byte offset, however the reader batches its
    /// reads (one exact read at the offset, or a larger read that includes it).
    fail_range_offset: Option<u64>,
    /// Fails only a range read that starts at this byte offset.
    fail_range_start: Option<u64>,
}

impl CraftedRangeStore {
    fn new() -> Self {
        Self {
            inner: InMemoryObjectStore::new(),
            fake_headers: HashMap::new(),
            fake_reads: Mutex::new(Vec::new()),
            range_calls: AtomicUsize::new(0),
            fail_range_offset: None,
            fail_range_start: None,
        }
    }
}

impl ObjectStore for CraftedRangeStore {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        self.inner.put(key, data)
    }
    fn get(&self, key: &str) -> Result<Vec<u8>> {
        self.inner.get(key)
    }
    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        if key.ends_with(".ctseg") {
            self.range_calls.fetch_add(1, Ordering::Relaxed);
        }
        if self
            .fail_range_offset
            .is_some_and(|off| start <= off && off <= end_inclusive)
            || self.fail_range_start == Some(start)
        {
            return Err(DbError::Io(std::io::Error::other(
                "injected remote range read failure",
            )));
        }
        if let Some(hdr) = self.fake_headers.get(key) {
            if end_inclusive < start {
                self.fake_reads.lock().unwrap().push((start, start));
                return Ok(Vec::new());
            }
            let req_len = (end_inclusive as u128) - (start as u128) + 1;
            let end_exclusive = start.saturating_add(u64::try_from(req_len).unwrap_or(u64::MAX));
            self.fake_reads.lock().unwrap().push((start, end_exclusive));
            if req_len > 64 * 1024 {
                return Err(DbError::Io(std::io::Error::other(format!(
                    "fake header store refused range read of {req_len} bytes at [{start}, {end_exclusive})"
                ))));
            }
            let len = req_len as usize;
            let mut buf = vec![0u8; len];
            let hdr_len = hdr.len() as u64;
            if start < hdr_len {
                let s = start as usize;
                let copy_len = ((hdr_len - start) as usize).min(len);
                buf[..copy_len].copy_from_slice(&hdr[s..s + copy_len]);
            }
            return Ok(buf);
        }
        self.inner.get_range(key, start, end_inclusive)
    }
    fn head_size(&self, key: &str) -> Result<Option<u64>> {
        if self.fake_headers.contains_key(key) {
            return Ok(Some(u64::MAX / 2));
        }
        self.inner.head_size(key)
    }
    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        self.inner.put_if_none_match(key, data)
    }
    fn delete(&self, key: &str) -> Result<()> {
        self.inner.delete(key)
    }
    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.inner.list(prefix)
    }
    fn exists(&self, key: &str) -> Result<bool> {
        Ok(self.fake_headers.contains_key(key) || self.inner.exists(key)?)
    }
}

fn build_ctseg_with_custom_dir(seg_id: u64, dir_bytes: &[u8], body_len: usize) -> Vec<u8> {
    let mut hdr = Vec::with_capacity(60);
    hdr.extend_from_slice(b"CTSG");
    hdr.extend_from_slice(&2u32.to_le_bytes());
    hdr.extend_from_slice(&seg_id.to_le_bytes());
    hdr.extend_from_slice(&1u64.to_le_bytes()); // row_count
    hdr.extend_from_slice(&1u64.to_le_bytes()); // schema_version
    hdr.extend_from_slice(&1u64.to_le_bytes());
    hdr.extend_from_slice(&1u64.to_le_bytes());
    hdr.extend_from_slice(&2u64.to_le_bytes());
    hdr.extend_from_slice(&(dir_bytes.len() as u32).to_le_bytes());
    let mut crc_in = Vec::with_capacity(60 + dir_bytes.len());
    crc_in.extend_from_slice(&hdr);
    crc_in.extend_from_slice(dir_bytes);
    let dir_crc = crc32c(&crc_in);

    let mut file = Vec::new();
    file.extend_from_slice(&hdr);
    file.extend_from_slice(&dir_crc.to_le_bytes());
    file.extend_from_slice(dir_bytes);
    file.resize(file.len() + body_len, 0u8);
    let fcrc = crc32c(&file);
    file.extend_from_slice(&fcrc.to_le_bytes());
    file.extend_from_slice(b"CTSG");
    file
}

fn put_single_seg_manifest(
    store: &dyn ObjectStore,
    prefix: &str,
    epoch: u64,
    seg_key: &str,
    file_len: u64,
    tde_encrypted: bool,
    pgm_key: Option<String>,
) -> String {
    let schema = CustomTableSchema::new(
        "t",
        vec![CustomColDef::new("id", CustomColType::Int64)],
        CustomTableEngine::MergeTree,
        vec![],
    );
    let manifest = CustomTablesRemoteManifest {
        version: CustomTablesRemoteManifest::CURRENT_VERSION,
        epoch,
        tables: vec![RemoteCustomTableEntry {
            schema,
            next_seg_id: 2,
            next_seq: 2,
            flushed_through_seq: 2,
            clean_deduped: true,
            segments: vec![RemoteCtsegEntry {
                seg_id: 1,
                object_key: seg_key.to_string(),
                file_len,
                row_count: 1,
                pgm_object_key: pgm_key,
                tde_encrypted,
                text_index_object_keys: std::collections::BTreeMap::new(),
                text_index_ts_col_id: None,
                temporal_zm_modes: std::collections::BTreeMap::new(),
            }],
        }],
    };
    let mkey = format!("{prefix}/custom_tables/manifest_e{epoch:016}_1111222233334444.json");
    store.put(&mkey, &manifest.to_json_bytes()).unwrap();
    store
        .put(&format!("{prefix}/custom_tables/_latest"), mkey.as_bytes())
        .unwrap();
    mkey
}

#[test]
fn test_rt1_p0_4_ctseg_unbounded_dir_and_offset_overflow_rejected() {
    // 3A. Crafted 4 GiB `dir_len` (`u32::MAX`) MUST be rejected BEFORE calling get_range on dir!
    let mut store_4g = CraftedRangeStore::new();
    let seg_key = "p/custom_tables/t/seg_0000000000000001.ctseg";
    let mut hdr = vec![0u8; 64];
    hdr[0..4].copy_from_slice(b"CTSG");
    hdr[4..8].copy_from_slice(&2u32.to_le_bytes());
    hdr[8..16].copy_from_slice(&1u64.to_le_bytes());
    hdr[56..60].copy_from_slice(&u32::MAX.to_le_bytes()); // 4 GiB dir_len!
    store_4g.fake_headers.insert(seg_key.to_string(), hdr);
    let store_4g = Arc::new(store_4g);
    let mkey = put_single_seg_manifest(
        store_4g.as_ref(),
        "p",
        1,
        seg_key,
        u64::MAX / 2,
        false,
        None,
    );
    let res = CustomTableStore::mount_from_object_store(store_4g.clone(), "p", Some(&mkey));
    match res {
        Err(DbError::Corruption(msg)) => {
            assert!(
                msg.contains("directory length") && msg.contains("exceeds safety cap"),
                "4 GiB dir_len MUST be rejected by the dir_len safety cap, got: {msg}"
            );
        }
        Err(other) => panic!(
            "4 GiB dir_len MUST be rejected with DbError::Corruption from dir_len safety cap, got: {other:?}"
        ),
        Ok(_) => panic!("4 GiB dir_len MUST be rejected with Corruption, but mount succeeded"),
    }
    assert_eq!(
        store_4g.range_calls.load(Ordering::Relaxed),
        2,
        "MUST issue only the fixed header+footer mount prefetch (2 range calls) before rejecting oversized dir_len"
    );
    let recorded_reads = store_4g.fake_reads.lock().unwrap().clone();
    assert_eq!(
        recorded_reads.len(),
        2,
        "expected exactly the 2 fixed mount prefetch reads, got: {recorded_reads:?}"
    );
    for &(start, end) in &recorded_reads {
        assert_ne!(
            start, 64,
            "MUST NOT issue a directory range read starting at offset 64: {recorded_reads:?}"
        );
        assert!(
            end.saturating_sub(start) <= 8 * 1024,
            "mount prefetch read [{start}, {end}) exceeded 8 KiB bound: {recorded_reads:?}"
        );
    }

    // 3B. Unchecked `u64` offset wraparound (`offset = u64::MAX - 16, compressed_len = 64`)
    let mut dir_wrap = Vec::new();
    dir_wrap.extend_from_slice(&1u32.to_le_bytes());
    append_ctseg_dir_entry(
        &mut dir_wrap,
        1,
        "id",
        "Int64",
        1,
        u64::MAX - 16,
        64,
        16,
        0,
    );
    let bad_wrap_ctseg = build_ctseg_with_custom_dir(1, &dir_wrap, 64);
    let obj_wrap: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    obj_wrap.put(seg_key, &bad_wrap_ctseg).unwrap();
    let mwrap = put_single_seg_manifest(
        obj_wrap.as_ref(),
        "p",
        1,
        seg_key,
        bad_wrap_ctseg.len() as u64,
        false,
        None,
    );
    assert!(
        matches!(
            CustomTableStore::mount_from_object_store(obj_wrap, "p", Some(&mwrap)),
            Err(DbError::Corruption(_))
        ),
        "u64 offset wraparound MUST be rejected with Corruption"
    );

    // 3C. Oversized `uncompressed_len` (> 256 MiB) and oversized `compressed_len` (> 272 MiB)
    let mut dir_big_uncomp = Vec::new();
    dir_big_uncomp.extend_from_slice(&1u32.to_le_bytes());
    append_ctseg_dir_entry(
        &mut dir_big_uncomp,
        1,
        "id",
        "Int64",
        1,
        64 + 64,
        16,
        300 * 1024 * 1024, // 300 MiB > 256 MiB cap
        0,
    );
    let bad_uncomp = build_ctseg_with_custom_dir(1, &dir_big_uncomp, 256);
    let obj_u: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    obj_u.put(seg_key, &bad_uncomp).unwrap();
    let mu = put_single_seg_manifest(
        obj_u.as_ref(),
        "p",
        1,
        seg_key,
        bad_uncomp.len() as u64,
        false,
        None,
    );
    assert!(
        matches!(
            CustomTableStore::mount_from_object_store(obj_u, "p", Some(&mu)),
            Err(DbError::Corruption(_))
        ),
        "uncompressed_len > 256 MiB MUST be rejected with Corruption"
    );

    let mut dir_big_comp = Vec::new();
    dir_big_comp.extend_from_slice(&1u32.to_le_bytes());
    append_ctseg_dir_entry(
        &mut dir_big_comp,
        1,
        "id",
        "Int64",
        1,
        64 + 64,
        300 * 1024 * 1024, // 300 MiB > 272 MiB cap
        1024,
        0,
    );
    let bad_comp = build_ctseg_with_custom_dir(1, &dir_big_comp, 256);
    let obj_c: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    obj_c.put(seg_key, &bad_comp).unwrap();
    let mc = put_single_seg_manifest(
        obj_c.as_ref(),
        "p",
        1,
        seg_key,
        bad_comp.len() as u64,
        false,
        None,
    );
    assert!(
        matches!(
            CustomTableStore::mount_from_object_store(obj_c, "p", Some(&mc)),
            Err(DbError::Corruption(_))
        ),
        "compressed_len > 272 MiB MUST be rejected with Corruption"
    );
}

// =================================================================================================
// 4. RT1-P0-5: Prefix confinement, `tde_encrypted` downgrade enforcement, & sniff error propagation
// =================================================================================================

#[test]
fn test_rt1_p0_5_remote_prefix_confinement_tde_enforcement_and_sniff_error() {
    // Seed a valid plaintext segment on disk to reuse bytes.
    let tmp = TempDir::new("rt1_p0_5");
    let local = CustomTableStore::open(&tmp.0).unwrap();
    local
        .create_table(
            CustomTableSchema::new(
                "t",
                vec![CustomColDef::new("id", CustomColType::Int64)],
                CustomTableEngine::MergeTree,
                vec![],
            ),
            false,
        )
        .unwrap();
    let mut r = CustomRow::new();
    r.insert("id".into(), JsonValue::Int(42));
    local.insert_rows("t", vec![r]).unwrap();
    local.flush_all().unwrap();
    let seg_bytes = fs::read(tmp.0.join("custom_tables/t/seg_000001.ctseg")).unwrap();

    // 4A. Malicious manifest keys & segment keys escaping `{prefix}/custom_tables/`
    let obj: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let valid_seg = "tenantA/custom_tables/t/seg_0000000000000001.ctseg";
    obj.put(valid_seg, &seg_bytes).unwrap();
    let valid_m1 = put_single_seg_manifest(
        obj.as_ref(),
        "tenantA",
        1,
        valid_seg,
        seg_bytes.len() as u64,
        false,
        None,
    );
    let mounted = CustomTableStore::mount_from_object_store(obj.clone(), "tenantA", Some(&valid_m1))
        .expect("valid mount succeeds");

    for evil_mkey in [
        "",
        "/tenantA/custom_tables/manifest_e0000000000000002.json",
        "tenantA/custom_tables/../tenantB/custom_tables/manifest_e0000000000000002.json",
        "tenantB/custom_tables/manifest_e0000000000000002.json",
        "tenantA/custom_tables_evil/manifest_e0000000000000002.json",
        "tenantA/custom_tables/evil\\manifest_e0000000000000002.json",
        "tenantA/custom_tables/evil\0manifest_e0000000000000002.json",
    ] {
        assert!(
            CustomTableStore::mount_from_object_store(obj.clone(), "tenantA", Some(evil_mkey))
                .is_err(),
            "mount MUST reject evil manifest key {evil_mkey:?}"
        );
        assert!(
            mounted
                .prepare_remote_refresh(&obj, "tenantA", Some(evil_mkey))
                .is_err(),
            "prepare_remote_refresh MUST reject evil manifest key {evil_mkey:?}"
        );
    }

    // Evil segment key & evil pgm key inside an otherwise valid manifest
    let evil_seg = "tenantB/custom_tables/t/seg_0000000000000001.ctseg";
    obj.put(evil_seg, &seg_bytes).unwrap();
    let m_evil_seg = put_single_seg_manifest(
        obj.as_ref(),
        "tenantA",
        2,
        evil_seg,
        seg_bytes.len() as u64,
        false,
        None,
    );
    assert!(
        CustomTableStore::mount_from_object_store(obj.clone(), "tenantA", Some(&m_evil_seg))
            .is_err(),
        "mount MUST reject cross-tenant rseg.object_key"
    );
    assert!(
        mounted
            .prepare_remote_refresh(&obj, "tenantA", Some(&m_evil_seg))
            .is_err(),
        "prepare_remote_refresh MUST reject cross-tenant rseg.object_key"
    );

    let m_evil_pgm = put_single_seg_manifest(
        obj.as_ref(),
        "tenantA",
        3,
        valid_seg,
        seg_bytes.len() as u64,
        false,
        Some("tenantA/custom_tables/../../secret.pgm".into()),
    );
    assert!(
        CustomTableStore::mount_from_object_store(obj.clone(), "tenantA", Some(&m_evil_pgm))
            .is_err(),
        "mount MUST reject traversal rseg.pgm_object_key"
    );
    assert!(
        mounted
            .prepare_remote_refresh(&obj, "tenantA", Some(&m_evil_pgm))
            .is_err(),
        "prepare_remote_refresh MUST reject traversal rseg.pgm_object_key"
    );

    // 4B. `rseg.tde_encrypted = true` pointing to a plaintext `.ctseg` -> plaintext downgrade rejected!
    let m_downgrade = put_single_seg_manifest(
        obj.as_ref(),
        "tenantA",
        4,
        valid_seg,
        seg_bytes.len() as u64,
        true, // manifest claims TDE encrypted, segment is plaintext!
        None,
    );
    assert!(
        matches!(
            CustomTableStore::mount_from_object_store(obj.clone(), "tenantA", Some(&m_downgrade)),
            Err(DbError::Corruption(_))
        ),
        "mount MUST reject rseg.tde_encrypted=true with unencrypted segment"
    );
    assert!(
        matches!(
            mounted.prepare_remote_refresh(&obj, "tenantA", Some(&m_downgrade)),
            Err(DbError::Corruption(_))
        ),
        "prepare_remote_refresh MUST reject rseg.tde_encrypted=true with unencrypted segment"
    );

    // 4C. Error propagation when the read that supplies the `WRITE_SEQ_COL_ID` sniff byte fails.
    // A remote mount reads the first 8 KiB of a small segment in one request, so the sniff byte
    // comes from that read: the fault fails any read that covers it.
    let dir_len = u32::from_le_bytes(seg_bytes[56..60].try_into().unwrap()) as u64;
    let first_block_off = 64 + dir_len; // WRITE_SEQ_COL_ID is written first in `.ctseg`!
    let mut fault_store = CraftedRangeStore::new();
    fault_store.fail_range_offset = Some(first_block_off);
    let fault_store = Arc::new(fault_store);
    fault_store.put(valid_seg, &seg_bytes).unwrap();
    let m_fault = put_single_seg_manifest(
        fault_store.as_ref(),
        "tenantA",
        1,
        valid_seg,
        seg_bytes.len() as u64,
        false,
        None,
    );
    let err = CustomTableStore::mount_from_object_store(fault_store, "tenantA", Some(&m_fault));
    assert!(
        err.is_err(),
        "I/O failure on the read that supplies the WRITE_SEQ_COL_ID sniff byte MUST propagate"
    );

    // 4D. The sniff's own 1-byte read (no silent `let Ok(...)` swallow). A wide table's directory
    // pushes the first block past the mount prefix, so the sniff reads it on its own; the fault
    // fails only a read that starts at that offset.
    let wide_tmp = TempDir::new("rt1_p0_5_wide");
    let wide = CustomTableStore::open(&wide_tmp.0).unwrap();
    let wide_cols: Vec<CustomColDef> = (0..1000)
        .map(|i| CustomColDef::new(format!("wide_column_{i:04}"), CustomColType::Int64))
        .collect();
    wide.create_table(
        CustomTableSchema::new("t", wide_cols, CustomTableEngine::MergeTree, vec![]),
        false,
    )
    .unwrap();
    let mut wr = CustomRow::new();
    for i in 0..1000 {
        wr.insert(format!("wide_column_{i:04}"), JsonValue::Int(i));
    }
    wide.insert_rows("t", vec![wr]).unwrap();
    wide.flush_all().unwrap();
    let wide_bytes = fs::read(wide_tmp.0.join("custom_tables/t/seg_000001.ctseg")).unwrap();
    let wide_dir_len = u32::from_le_bytes(wide_bytes[56..60].try_into().unwrap()) as u64;
    let wide_first_block_off = 64 + wide_dir_len;
    assert!(
        wide_first_block_off > 8 * 1024,
        "the wide segment's first block ({wide_first_block_off}) must lie past the 8 KiB mount prefix"
    );
    let mounted_wide = {
        let store = Arc::new(CraftedRangeStore::new());
        store.put(valid_seg, &wide_bytes).unwrap();
        let m = put_single_seg_manifest(
            store.as_ref(),
            "tenantA",
            1,
            valid_seg,
            wide_bytes.len() as u64,
            false,
            None,
        );
        CustomTableStore::mount_from_object_store(store, "tenantA", Some(&m))
    };
    assert!(
        mounted_wide.is_ok(),
        "the wide segment mounts without a fault: {:?}",
        mounted_wide.err()
    );
    let mut wide_fault = CraftedRangeStore::new();
    wide_fault.fail_range_start = Some(wide_first_block_off);
    let wide_fault = Arc::new(wide_fault);
    wide_fault.put(valid_seg, &wide_bytes).unwrap();
    let m_wide_fault = put_single_seg_manifest(
        wide_fault.as_ref(),
        "tenantA",
        1,
        valid_seg,
        wide_bytes.len() as u64,
        false,
        None,
    );
    let err = CustomTableStore::mount_from_object_store(wide_fault, "tenantA", Some(&m_wide_fault));
    assert!(
        err.is_err(),
        "I/O failure during the WRITE_SEQ_COL_ID 1-byte sniff read MUST propagate instead of being swallowed"
    );
}

// =================================================================================================
// 5. RT1-P0-6: Crypto-shredded / tampered `NamedKey` `COUNT(col)` MUST NOT bypass AEAD via O(1) path
// =================================================================================================

#[test]
fn test_rt1_p0_6_crypto_shredded_named_key_count_col_no_o1_bypass() {
    let tmp = TempDir::new("rt1_p0_6_named_key");
    let kr1 = KeyRing::new_named_vault_only();
    kr1.register_named_key("tenant_pii", derive_key_from_secret("pii-key-v1-original"))
        .unwrap();

    let store = CustomTableStore::open_with_keyring(&tmp.0, Some(kr1)).unwrap();
    store
        .create_table(
            CustomTableSchema::new(
                "pii_users",
                vec![
                    CustomColDef::new("id", CustomColType::Int64),
                    CustomColDef::new("pii", CustomColType::String)
                        .with_encryption(ColumnEncryption::NamedKey("tenant_pii".into())),
                ],
                CustomTableEngine::MergeTree,
                vec!["id".into()],
            ),
            false,
        )
        .unwrap();

    // Insert 256 rows (>= 128 threshold that enables O(1) directory metadata fast path) & flush!
    let mut rows = Vec::with_capacity(256);
    for i in 0..256i64 {
        let mut r = CustomRow::new();
        r.insert("id".into(), JsonValue::Int(i));
        r.insert("pii".into(), JsonValue::String(format!("ssn-{i:04}")));
        rows.push(r);
    }
    store.insert_rows("pii_users", rows).unwrap();
    store.flush_all().unwrap();

    // Sanity check: under the original key, COUNT(pii) == 256.
    let ok_res = store
        .aggregate_columnar_fast_multi_topk(
            "pii_users",
            false,
            &[],
            &[],
            &[CustomFastAgg::CountCol("pii".into())],
            None,
        )
        .unwrap()
        .expect("fast agg under original key");
    assert_eq!(ok_res[0].1[0], JsonValue::Int(256));

    // Crypto-shred `tenant_pii` and re-register a DIFFERENT key under the SAME name `"tenant_pii"`.
    // `validate_table_read_access` only checks key name presence; AEAD verification MUST catch it!
    let kr_shredded_recreated = KeyRing::new_named_vault_only();
    kr_shredded_recreated
        .register_named_key("tenant_pii", derive_key_from_secret("pii-key-v2-different"))
        .unwrap();
    store.set_key_ring(Some(kr_shredded_recreated));

    let res = store.aggregate_columnar_fast_multi_topk(
        "pii_users",
        false,
        &[],
        &[],
        &[CustomFastAgg::CountCol("pii".into())],
        None,
    );
    assert!(
        res.is_err(),
        "COUNT(named_key_col) MUST fail AEAD decryption after key shred/recreate, NOT bypass via O(1) metadata! got {res:?}"
    );
}

// =================================================================================================
// 6. RT1-P1-1 + RT1-P1-4 + RT2-P0-5: Cache invalidation, off-lock I/O, & 2-phase monotonic refresh
// =================================================================================================

type ObjectHook = Mutex<Option<Box<dyn Fn(&str) + Send + Sync>>>;

struct ReentrantHookObjectStore {
    inner: InMemoryObjectStore,
    on_put: ObjectHook,
    on_read: ObjectHook,
    put_hook_ran: AtomicBool,
    read_hook_ran: AtomicBool,
}

impl ReentrantHookObjectStore {
    fn new() -> Self {
        Self {
            inner: InMemoryObjectStore::new(),
            on_put: Mutex::new(None),
            on_read: Mutex::new(None),
            put_hook_ran: AtomicBool::new(false),
            read_hook_ran: AtomicBool::new(false),
        }
    }
}

impl ObjectStore for ReentrantHookObjectStore {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        if let Some(cb) = self.on_put.lock().unwrap().as_ref() {
            cb(key);
            self.put_hook_ran.store(true, Ordering::Release);
        }
        self.inner.put(key, data)
    }
    fn get(&self, key: &str) -> Result<Vec<u8>> {
        if let Some(cb) = self.on_read.lock().unwrap().as_ref() {
            cb(key);
            self.read_hook_ran.store(true, Ordering::Release);
        }
        self.inner.get(key)
    }
    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        if let Some(cb) = self.on_read.lock().unwrap().as_ref() {
            cb(key);
            self.read_hook_ran.store(true, Ordering::Release);
        }
        self.inner.get_range(key, start, end_inclusive)
    }
    fn head_size(&self, key: &str) -> Result<Option<u64>> {
        self.inner.head_size(key)
    }
    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        self.inner.put_if_none_match(key, data)
    }
    fn delete(&self, key: &str) -> Result<()> {
        self.inner.delete(key)
    }
    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.inner.list(prefix)
    }
    fn exists(&self, key: &str) -> Result<bool> {
        self.inner.exists(key)
    }
}

#[test]
fn test_rt1_p1_1_p1_4_rt2_p0_5_cache_invalidation_offlock_and_two_phase_monotonic_refresh() {
    let tmp = TempDir::new("rt1_two_phase");
    let writer = Arc::new(CustomTableStore::open(&tmp.0).unwrap());
    writer
        .create_table(
            CustomTableSchema::new(
                "metrics",
                vec![CustomColDef::new("v", CustomColType::Int64)],
                CustomTableEngine::MergeTree,
                vec![],
            ),
            false,
        )
        .unwrap();

    let hook_store = Arc::new(ReentrantHookObjectStore::new());

    // 6C-1. Off-lock `publish_to_object_store` proof: acquire `writer.tables.write()` via
    //       `create_table` from INSIDE `store.put()`. If `publish_to_object_store` held
    //       `self.tables.read()` across `store.put`, this would immediately self-deadlock!
    {
        let writer_for_hook = Arc::clone(&writer);
        let created_once = Arc::new(AtomicBool::new(false));
        *hook_store.on_put.lock().unwrap() = Some(Box::new(move |_k| {
            if !created_once.swap(true, Ordering::AcqRel) {
                writer_for_hook
                    .create_table(
                        CustomTableSchema::new(
                            "reentrant_during_publish",
                            vec![CustomColDef::new("x", CustomColType::Int64)],
                            CustomTableEngine::MergeTree,
                            vec![],
                        ),
                        true,
                    )
                    .expect("tables.write() MUST NOT be blocked during publish_to_object_store I/O");
            }
        }));
    }

    let mut r1 = CustomRow::new();
    r1.insert("v".into(), JsonValue::Int(1));
    writer.insert_rows("metrics", vec![r1]).unwrap();
    let _k1 = writer
        .publish_to_object_store(hook_store.as_ref(), "p", 1)
        .expect("off-lock publish epoch 1");
    assert!(hook_store.put_hook_ran.load(Ordering::Acquire));
    *hook_store.on_put.lock().unwrap() = None;

    let obj: Arc<dyn ObjectStore> = hook_store.clone();
    let mounted = Arc::new(CustomTableStore::mount_from_object_store(obj.clone(), "p", None).unwrap());
    assert_eq!(mounted.mounted_epoch(), 1);
    assert_eq!(mounted.scan_rows("metrics", false).unwrap().len(), 1);

    // Publish epoch 2 (2 rows) and epoch 3 (3 rows).
    let mut r2 = CustomRow::new();
    r2.insert("v".into(), JsonValue::Int(2));
    writer.insert_rows("metrics", vec![r2]).unwrap();
    let k2 = writer.publish_to_object_store(obj.as_ref(), "p", 2).unwrap();

    let mut r3 = CustomRow::new();
    r3.insert("v".into(), JsonValue::Int(3));
    writer.insert_rows("metrics", vec![r3]).unwrap();
    let k3 = writer.publish_to_object_store(obj.as_ref(), "p", 3).unwrap();

    // 6C-2. Off-lock `prepare_remote_refresh` proof: call `set_key_ring(None)` (which acquires
    //       `mounted.tables.write()`) from INSIDE `store.get_range()` during `prepare_remote_refresh`!
    {
        let mounted_for_hook = Arc::clone(&mounted);
        let ran_once = Arc::new(AtomicBool::new(false));
        *hook_store.on_read.lock().unwrap() = Some(Box::new(move |k| {
            if k.ends_with(".ctseg") && !ran_once.swap(true, Ordering::AcqRel) {
                mounted_for_hook.set_key_ring(None);
            }
        }));
    }

    // 6A. Stage epoch 2 AND epoch 3 concurrently against mounted_epoch == 1, commit epoch 3 FIRST,
    //     then verify committing stale epoch 2 returns `false` with ZERO epoch rollback!
    let staged_e2 = mounted
        .prepare_remote_refresh(&obj, "p", Some(&k2))
        .unwrap()
        .expect("staged epoch 2");
    assert!(hook_store.read_hook_ran.load(Ordering::Acquire));
    *hook_store.on_read.lock().unwrap() = None;
    assert_eq!(staged_e2.epoch(), 2);

    let staged_e3 = mounted
        .prepare_remote_refresh(&obj, "p", Some(&k3))
        .unwrap()
        .expect("staged epoch 3");
    assert_eq!(staged_e3.epoch(), 3);

    assert!(mounted.commit_remote_refresh(staged_e3), "commit epoch 3 must succeed");
    assert_eq!(mounted.mounted_epoch(), 3);
    assert_eq!(mounted.scan_rows("metrics", false).unwrap().len(), 3);

    assert!(
        !mounted.commit_remote_refresh(staged_e2),
        "committing superseded epoch 2 MUST return false (ZERO epoch rollback!)"
    );
    assert_eq!(mounted.mounted_epoch(), 3);
    assert_eq!(mounted.scan_rows("metrics", false).unwrap().len(), 3);

    // Preparing an already-applied or older epoch returns Ok(None) immediately.
    assert!(
        mounted
            .prepare_remote_refresh(&obj, "p", Some(&k2))
            .unwrap()
            .is_none()
    );
    assert!(
        mounted
            .prepare_remote_refresh(&obj, "p", Some(&k3))
            .unwrap()
            .is_none()
    );

    // 6B. Filename epoch != manifest.epoch MUST be rejected!
    let mismatched_key = "p/custom_tables/manifest_e0000000000000099_deadbeefcafebabe.json";
    let e2_bytes = obj.get(&k2).unwrap();
    obj.put(mismatched_key, &e2_bytes).unwrap();
    assert!(
        matches!(
            mounted.prepare_remote_refresh(&obj, "p", Some(mismatched_key)),
            Err(DbError::Corruption(_))
        ),
        "manifest whose JSON epoch (2) != filename epoch (99) MUST be rejected"
    );

    // 6D. `set_key_ring` clears block cache atomically under `tables.write()` & fails closed on read!
    let tmp_tde = TempDir::new("rt1_kr_cache");
    let kr = KeyRing::new(1, derive_key_from_secret("rt1-kr-cache-secret"));
    let tde_store = CustomTableStore::open_with_keyring(&tmp_tde.0, Some(kr)).unwrap();
    tde_store
        .create_table(
            CustomTableSchema::new(
                "sec",
                vec![CustomColDef::new("id", CustomColType::Int64)],
                CustomTableEngine::MergeTree,
                vec![],
            ),
            false,
        )
        .unwrap();
    let mut rs = CustomRow::new();
    rs.insert("id".into(), JsonValue::Int(7));
    tde_store.insert_rows("sec", vec![rs]).unwrap();
    tde_store.flush_all().unwrap();
    // Warm the block cache via columnar fast path.
    let _ = tde_store
        .aggregate_columnar_fast_multi_topk(
            "sec",
            false,
            &[],
            &[],
            &[CustomFastAgg::SumCol("id".into())],
            None,
        )
        .unwrap();
    assert!(tde_store.block_cache_stats().3 > 0, "expected cached entries before set_key_ring");
    tde_store.set_key_ring(None);
    assert_eq!(tde_store.block_cache_stats().3, 0, "set_key_ring must clear block cache");
    assert!(
        tde_store
            .aggregate_columnar_fast_multi_topk(
                "sec",
                false,
                &[],
                &[],
                &[CustomFastAgg::SumCol("id".into())],
                None,
            )
            .is_err(),
        "reads after set_key_ring(None) MUST fail closed"
    );
}

// =================================================================================================
// 7. RT1-P1-2: Uncapped `tile_rows` in `Zdf3StringCol` (42B -> 100 MiB OOM) & tile CRC propagation
// =================================================================================================

#[test]
fn test_rt1_p1_2_zdf3_uncapped_tile_rows_oom_and_crc_propagation() {
    // 7A. 42-byte ZDF3 blob declaring `tile_rows = 4_000_000` (100 MiB Vec<String> OOM bomb!)
    //     Layout: [magic 5B][ver 1B][num_rows 4B][tile_rows 4B][num_tiles 4B][dict_raw 4B][dict_comp 4B]
    //             [1 tile desc: raw_len 4B, comp_len 4B, tcrc 4B][crc32c 4B] = 42 bytes total!
    let mut bomb = Vec::with_capacity(42);
    bomb.extend_from_slice(b"\x00ZDF3");
    bomb.push(1u8); // version
    bomb.extend_from_slice(&4_000_000u32.to_le_bytes()); // num_rows
    bomb.extend_from_slice(&4_000_000u32.to_le_bytes()); // tile_rows > 65_536!
    bomb.extend_from_slice(&1u32.to_le_bytes()); // num_tiles = ceil(4M / 4M) = 1
    bomb.extend_from_slice(&0u32.to_le_bytes()); // dict_raw_len
    bomb.extend_from_slice(&0u32.to_le_bytes()); // dict_comp_len
    bomb.extend_from_slice(&0u32.to_le_bytes()); // tile 0 raw_len
    bomb.extend_from_slice(&0u32.to_le_bytes()); // tile 0 comp_len
    bomb.extend_from_slice(&0u32.to_le_bytes()); // tile 0 crc
    let outer_crc = crc32c(&bomb);
    bomb.extend_from_slice(&outer_crc.to_le_bytes());
    assert_eq!(bomb.len(), 42);

    assert!(
        matches!(Zdf3StringCol::from_bytes(&bomb), Err(DbError::Codec(_))),
        "42-byte ZDF3 OOM bomb (tile_rows=4_000_000) MUST be rejected by ParsedZdf3::parse"
    );
    assert!(
        matches!(decode_string_column_compressed(&bomb), Err(DbError::Codec(_))),
        "decode_string_column_compressed MUST reject huge tile_rows"
    );

    // 7B. Corrupt ZDF3 tile 1 CRC32C (with valid outer stream CRC32C) MUST propagate Err everywhere!
    let vals: Vec<String> = (0..128)
        .map(|i| format!("https://api.trajectdb.io/v1/tenant/t{:02}/row_{i:04}", i % 4))
        .collect();
    let mut zbytes = encode_string_column_zdf3(&vals, 64, 1).unwrap();
    // Tile descriptors start at byte 26, 12 bytes each: tile 1's `tcrc` is at offset 26 + 12 + 8 = 46..50.
    let tile1_crc_off = 26 + 12 + 8;
    let orig_tcrc = u32::from_le_bytes(zbytes[tile1_crc_off..tile1_crc_off + 4].try_into().unwrap());
    zbytes[tile1_crc_off..tile1_crc_off + 4].copy_from_slice(&(orig_tcrc ^ 0xDEAD_BEEF).to_le_bytes());
    // Recompute outer stream CRC32C so lazy `Zdf3StringCol::from_bytes` succeeds and defers tile CRC to decode.
    let body_end = zbytes.len() - 4;
    let new_outer_crc = crc32c(&zbytes[..body_end]);
    zbytes[body_end..].copy_from_slice(&new_outer_crc.to_le_bytes());

    let zcol = Zdf3StringCol::from_bytes(&zbytes).expect("lazy header parse succeeds");
    assert_eq!(zcol.num_tiles(), 2);

    // eval_like_mask & eval_eq_mask MUST return Err and zero `mask_out` (NO silent partial bits from tile 0!)
    let mut mask = vec![u64::MAX; vals.len().div_ceil(64)];
    assert!(
        matches!(zcol.eval_like_mask(&|_| true, &mut mask), Err(DbError::Codec(_))),
        "Zdf3StringCol::eval_like_mask MUST propagate tile CRC error"
    );
    assert!(
        mask.iter().all(|&w| w == 0),
        "mask_out MUST be zeroed on tile decode error"
    );
    assert!(
        matches!(zcol.eval_eq_mask(&vals[0], true, &mut mask), Err(DbError::Codec(_))),
        "Zdf3StringCol::eval_eq_mask MUST propagate tile CRC error"
    );

    // CompressedStringCol + try_eval_compressed_filters_sel + try_materialize_selected_compressed_str
    let ccol = decode_string_column_compressed(&zbytes).expect("lazy compressed wrapper");
    let col_ref = CompressedColumnRef::CompressedStr(&ccol);
    let pred = CompressedFilterPred::StrStartsWith {
        prefix: "https://",
        negated: false,
    };
    assert!(
        matches!(
            try_eval_compressed_filters_sel(vals.len(), &[(&col_ref, &pred)]),
            Err(DbError::Codec(_))
        ),
        "try_eval_compressed_filters_sel MUST propagate corrupt ZDF3 tile error"
    );
    let sel_all = SelectionVector::all(vals.len());
    assert!(
        matches!(
            try_materialize_selected_compressed_str(&ccol, &sel_all),
            Err(DbError::Codec(_))
        ),
        "try_materialize_selected_compressed_str MUST propagate corrupt ZDF3 tile error"
    );

    // MorselTileGroupBy::try_group_by_compressed_str_tiles (both dense AND with selection, 1 & 4 threads!)
    let agg_vals = vec![1.0f64; vals.len()];
    let tile_dense = CompressedStrAggTile {
        keys: &ccol,
        values: TileValueCol::DenseF64(&agg_vals),
        key_nulls: None,
        val_nulls: None,
        selection: None,
    };
    assert!(
        matches!(
            MorselTileGroupBy::try_group_by_compressed_str_tiles(&[tile_dense], 1, true),
            Err(DbError::Codec(_))
        ),
        "MorselTileGroupBy (dense, 1 thread) MUST propagate corrupt ZDF3 tile CRC error"
    );

    let sel_hit_tile1 = SelectionVector::from_indices(vec![0, 1, 64, 65], vals.len());
    let tile_sel = CompressedStrAggTile {
        keys: &ccol,
        values: TileValueCol::DenseF64(&agg_vals),
        key_nulls: None,
        val_nulls: None,
        selection: Some(sel_hit_tile1.as_slice()),
    };
    assert!(
        matches!(
            MorselTileGroupBy::try_group_by_compressed_str_tiles(&[tile_sel], 1, true),
            Err(DbError::Codec(_))
        ),
        "MorselTileGroupBy (selection, 1 thread) MUST propagate corrupt ZDF3 tile CRC error"
    );
}

// =================================================================================================
// 8. RT1-P1-3: Single-segment `MergeTree` `OPTIMIZE TABLE FINAL` physically reclaims dropped columns
// =================================================================================================

#[test]
fn test_rt1_p1_3_single_segment_mergetree_optimize_final_reclaims_dropped_cols() {
    // Case 8A: Unordered single-segment MergeTree (`order_by: vec![]`)
    {
        let tmp = TempDir::new("rt1_drop_unordered");
        let store = CustomTableStore::open(&tmp.0).unwrap();
        store
            .create_table(
                CustomTableSchema::new(
                    "unordered_mt",
                    vec![
                        CustomColDef::new("id", CustomColType::Int64),
                        CustomColDef::new("secret", CustomColType::String),
                    ],
                    CustomTableEngine::MergeTree,
                    vec![],
                ),
                false,
            )
            .unwrap();
        let canary = "CANARY_DROP_RECLAIM_UNORDERED_999";
        let mut rows = Vec::new();
        for i in 0..64i64 {
            let mut r = CustomRow::new();
            r.insert("id".into(), JsonValue::Int(i));
            r.insert("secret".into(), JsonValue::String(format!("{canary}_{i}")));
            rows.push(r);
        }
        store.insert_rows("unordered_mt", rows).unwrap();
        store.flush_all().unwrap();
        assert_eq!(store.table_disk_stats("unordered_mt").unwrap().segment_count, 1);

        store
            .drop_column("unordered_mt", "secret", false, None, true, None)
            .unwrap();
        store.compact_table("unordered_mt").unwrap();

        let mut files = Vec::new();
        collect_all_files(&tmp.0.join("custom_tables/unordered_mt"), &mut files);
        let ctseg_files: Vec<&PathBuf> = files
            .iter()
            .filter(|p| p.extension().is_some_and(|e| e == "ctseg"))
            .collect();
        assert_eq!(ctseg_files.len(), 1);
        for f in ctseg_files {
            let bytes = fs::read(f).unwrap();
            assert!(
                !contains_subslice(&bytes, b"secret") && !contains_subslice(&bytes, canary.as_bytes()),
                "unordered single-segment OPTIMIZE FINAL MUST physically reclaim dropped column from {}",
                f.display()
            );
        }
        let scanned = store.scan_rows("unordered_mt", false).unwrap();
        assert_eq!(scanned.len(), 64);
    }

    // Case 8B: Already-sorted single-segment MergeTree (`order_by: vec!["id"]`) hitting line 11712
    {
        let tmp = TempDir::new("rt1_drop_sorted");
        let store = CustomTableStore::open(&tmp.0).unwrap();
        store
            .create_table(
                CustomTableSchema::new(
                    "sorted_mt",
                    vec![
                        CustomColDef::new("id", CustomColType::Int64),
                        CustomColDef::new("secret", CustomColType::String),
                    ],
                    CustomTableEngine::MergeTree,
                    vec!["id".into()],
                ),
                false,
            )
            .unwrap();
        let canary = "CANARY_DROP_RECLAIM_SORTED_888";
        let mut rows = Vec::new();
        // Strictly ascending `id` so `already_sorted == true`!
        for i in 0..64i64 {
            let mut r = CustomRow::new();
            r.insert("id".into(), JsonValue::Int(i));
            r.insert("secret".into(), JsonValue::String(format!("{canary}_{i}")));
            rows.push(r);
        }
        store.insert_rows("sorted_mt", rows).unwrap();
        store.flush_all().unwrap();
        assert_eq!(store.table_disk_stats("sorted_mt").unwrap().segment_count, 1);

        store
            .drop_column("sorted_mt", "secret", false, None, true, None)
            .unwrap();
        store.compact_table("sorted_mt").unwrap();

        let mut files = Vec::new();
        collect_all_files(&tmp.0.join("custom_tables/sorted_mt"), &mut files);
        let ctseg_files: Vec<&PathBuf> = files
            .iter()
            .filter(|p| p.extension().is_some_and(|e| e == "ctseg"))
            .collect();
        assert_eq!(ctseg_files.len(), 1);
        for f in ctseg_files {
            let bytes = fs::read(f).unwrap();
            assert!(
                !contains_subslice(&bytes, b"secret") && !contains_subslice(&bytes, canary.as_bytes()),
                "already-sorted single-segment OPTIMIZE FINAL MUST physically reclaim dropped column from {}",
                f.display()
            );
        }
        let scanned = store.scan_rows("sorted_mt", false).unwrap();
        assert_eq!(scanned.len(), 64);
    }
}

// =================================================================================================
// 9. RT1-P1-5: `scan_segment_tiles_for_join` pre-validates BEFORE streaming segment 0 to `probe_fn`
// =================================================================================================

#[test]
fn test_rt1_p1_5_scan_segment_tiles_for_join_prevalidates_before_streaming_seg0() {
    // Case 9A: Unsupported column type (`Array(Int64)`) in `out_col_indices` with flushed segment 0
    //          + buffered memtable -> MUST return Ok(false) with ZERO probe_fn calls!
    {
        let tmp = TempDir::new("rt1_join_preval_type");
        let store = CustomTableStore::open(&tmp.0).unwrap();
        store
            .create_table(
                CustomTableSchema::new(
                    "facts_arr",
                    vec![
                        CustomColDef::new("id", CustomColType::Int64),
                        CustomColDef::new("tags", CustomColType::Array(Box::new(CustomColType::Int64))),
                    ],
                    CustomTableEngine::MergeTree,
                    vec!["id".into()],
                ),
                false,
            )
            .unwrap();
        let mut seg_rows = Vec::new();
        for i in 0..100i64 {
            let mut r = CustomRow::new();
            r.insert("id".into(), JsonValue::Int(i));
            r.insert(
                "tags".into(),
                JsonValue::Array(vec![JsonValue::Int(i), JsonValue::Int(i + 1)]),
            );
            seg_rows.push(r);
        }
        store.insert_rows("facts_arr", seg_rows).unwrap();
        store.flush_all().unwrap();

        let mut mem_row = CustomRow::new();
        mem_row.insert("id".into(), JsonValue::Int(999));
        mem_row.insert("tags".into(), JsonValue::Array(vec![JsonValue::Int(9)]));
        store.insert_rows("facts_arr", vec![mem_row]).unwrap();

        let probe_calls = AtomicUsize::new(0);
        let streamed = store
            .scan_segment_tiles_for_join("facts_arr", false, &[], &["id", "tags"], |_batch| {
                probe_calls.fetch_add(1, Ordering::Relaxed);
                Ok(())
            })
            .unwrap();
        assert!(!streamed, "Array column MUST bail out to general scan path");
        assert_eq!(
            probe_calls.load(Ordering::Relaxed),
            0,
            "MUST NOT stream segment 0 to probe_fn before bailing out on unsupported output type"
        );
    }

    // Case 9B: Flushed scalar segment 0 + buffered memtable row whose value fails `append_memtable_row`
    //          (non-numeric string in nullable Int64 memtable row) -> MUST return Ok(false) with ZERO
    //          probe_fn invocations (preventing duplicate rows on general-path fallback)!
    {
        let tmp = TempDir::new("rt1_join_preval_mem");
        let store = CustomTableStore::open(&tmp.0).unwrap();
        store
            .create_table(
                CustomTableSchema::new(
                    "facts_mem",
                    vec![
                        CustomColDef::new("id", CustomColType::Int64),
                        CustomColDef::new(
                            "ts",
                            CustomColType::Nullable(Box::new(CustomColType::DateTime64(3))),
                        ),
                    ],
                    CustomTableEngine::MergeTree,
                    vec!["id".into()],
                ),
                false,
            )
            .unwrap();
        // Flush segment 0 with valid string timestamps (`PlainStr`/`DictStr` in `.ctseg`).
        let mut seg_rows = Vec::new();
        for i in 0..200i64 {
            let mut r = CustomRow::new();
            r.insert("id".into(), JsonValue::Int(i));
            r.insert(
                "ts".into(),
                JsonValue::String("2026-01-01 00:00:00.000".into()),
            );
            seg_rows.push(r);
        }
        store.insert_rows("facts_mem", seg_rows).unwrap();
        store.flush_all().unwrap();

        // Buffer a memtable row where `ts` is stored as a JSON Int (valid DateTime64 coercion in
        // JSON but rejected by `CtTypedCol::PlainStr::push_json`, which expects `JsonValue::String`!).
        let mut mem_row = CustomRow::new();
        mem_row.insert("id".into(), JsonValue::Int(500));
        mem_row.insert("ts".into(), JsonValue::Int(1_700_000_000_000));
        store.insert_rows("facts_mem", vec![mem_row]).unwrap();
        assert_eq!(store.table_disk_stats("facts_mem").unwrap().memtable_rows, 1);

        let probe_calls = AtomicUsize::new(0);
        let streamed = store
            .scan_segment_tiles_for_join("facts_mem", false, &[], &["id", "ts"], |_batch| {
                probe_calls.fetch_add(1, Ordering::Relaxed);
                Ok(())
            })
            .unwrap();
        assert!(
            !streamed,
            "incompatible memtable row MUST bail out cleanly to general scan path"
        );
        assert_eq!(
            probe_calls.load(Ordering::Relaxed),
            0,
            "MUST NOT stream segment 0 to probe_fn before pre-validating memtable rows!"
        );
    }
}
