//! Adversarial Red-Team 1 Regression Suite for TrajectDB v1.11.0 (Track 1 Moat Hardening).
//!
//! Proves all 11 verified Red Team 1 findings (`4 P0 + 7 P1`) now fail closed or preserve
//! bit-exact parity:
//! - `[RT1-P0-1]` `SHRD01` TDE plaintext downgrade rejection when KMS `KeyRing` is configured.
//! - `[RT1-P0-2]` `CatalogV3` (`CATV3` root & `CATL3` leaf) TDE plaintext downgrade rejection.
//! - `[RT1-P0-3]` `SHRD01` `Float64` zone-map never drops `NaN` rows on `Neq` predicates.
//! - `[RT1-P0-4]` `SHRD01` multi-column decoded heap zip-bomb OOM (`~132 KiB -> 66 GiB`) rejected.
//! - `[RT1-P1-1]` `CATV3` duplicate `super_block_id` & `segment_count > SUPER_BLOCK_SEGMENTS` rejected.
//! - `[RT1-P1-2]` `FDBP` unbounded unused dictionary amplification (`dict_len > num_rows`) & trailing
//!   bytes rejected in both `decode_string_column_dict` and `decode_string_column_at_indices`.
//! - `[RT1-P1-3]` `decode_string_column_at_indices` rejects unsorted/OOB indices upfront in `FDBP`
//!   (no silent drop/truncation) and `ZDF3` (no OOB panic).
//! - `[RT1-P1-4]` `SHRD01` duplicate shredded column keys rejected.
//! - `[RT1-P1-5]` `CATL3` `LeafTraceFilter::Exact` unsorted / duplicate fingerprint lists rejected.
//! - `[RT1-P1-6]` `CatalogV3` pre-serialization size guards (`MAX_ROOT_RAW_BYTES`, `MAX_LEAF_RAW_BYTES`)
//!   return `DbError::PayloadTooLarge` before `as u32` truncation.
//! - `[RT1-P1-7]` `morsel.rs` zeros `scratch` per predicate in `eval_compressed_filters_sel`, guards
//!   `materialize_selected_str` & `materialize_selected_alp_f64` against OOB indices, and
//!   fixes `TileValueCol::val_at` for `AlpF64` to return `None` when OOB.

use std::collections::BTreeMap;
use std::sync::Arc;

use trajectdb::codec::bp128::{Bp128Col, encode_bp128_u64};
use trajectdb::codec::columnar::{
    DecodedF64Col, DecodedStringCol, FDBP_COL_MAGIC, MAX_COL_ROWS, decode_f64_column_compressed,
    decode_string_column_at_indices, decode_string_column_dict, encode_f64_column,
    encode_string_column_freq_dict_bp128, encode_string_column_zdf3,
};
use trajectdb::codec::json::JsonValue;
use trajectdb::codec::lz4;
use trajectdb::codec::simd_arch::SimdCmpOp;
use trajectdb::codec::varint;
use trajectdb::crypto::aead::KeyRing;
use trajectdb::crypto::crc32c::crc32c;
use trajectdb::error::DbError;
use trajectdb::query::morsel::{
    CompressedColumnRef, CompressedFilterPred, DictStrAggTile, MorselTileGroupBy, SelectionVector,
    TileValueCol, eval_compressed_filters_sel, materialize_selected_alp_f64,
    materialize_selected_str,
};
use trajectdb::storage::attr_shred::{
    AttrPredOp, AttrShredConfig, SHRD01_MAGIC, SHRD01_VERSION, ShredColType, SubcolumnarAttrStore,
    eval_json_attr_pred,
};
use trajectdb::storage::catalog_v3::{
    CATL3_MAGIC, CATV3_VERSION, CatalogQueryPred, CatalogV3, CatalogV3Root, SUPER_BLOCK_SEGMENTS,
    SegmentCatalogInput, SuperBlockSummary,
};
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};

fn wrap_shrd01_plaintext(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SHRD01_MAGIC.len() + 2 + body.len() + 4);
    out.extend_from_slice(SHRD01_MAGIC);
    out.push(SHRD01_VERSION);
    out.push(0u8); // flags = plaintext
    out.extend_from_slice(body);
    let csum = crc32c(&out);
    out.extend_from_slice(&csum.to_le_bytes());
    out
}

fn build_crafted_fdbp(num_rows: usize, dict_raw: &[u8], compress_dict: bool, ids: &[u64]) -> Vec<u8> {
    let (flags, dict_payload) = if compress_dict {
        (1u8, zstd::bulk::compress(dict_raw, 3).unwrap())
    } else {
        (0u8, dict_raw.to_vec())
    };
    let bp_ids = encode_bp128_u64(ids);
    let mut out = Vec::with_capacity(19 + dict_payload.len() + bp_ids.len() + 4);
    out.extend_from_slice(FDBP_COL_MAGIC);
    out.push(1u8); // version
    out.push(flags);
    out.extend_from_slice(&(num_rows as u32).to_le_bytes());
    out.extend_from_slice(&(dict_raw.len() as u32).to_le_bytes());
    out.extend_from_slice(&(dict_payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&dict_payload);
    out.extend_from_slice(&bp_ids);
    let csum = crc32c(&out);
    out.extend_from_slice(&csum.to_le_bytes());
    out
}

fn build_crafted_catl3_exact(sb_id: u32, hashes: &[u64]) -> Vec<u8> {
    let mut raw = Vec::new();
    raw.extend_from_slice(&1u64.to_le_bytes()); // segment_id
    let key = b"segs/seg_000001.tseg";
    varint::encode_u64(key.len() as u64, &mut raw);
    raw.extend_from_slice(key);
    raw.extend_from_slice(&100u64.to_le_bytes()); // min_start_ns
    raw.extend_from_slice(&200u64.to_le_bytes()); // max_start_ns
    raw.extend_from_slice(&10u64.to_le_bytes()); // row_count
    raw.extend_from_slice(&1024u64.to_le_bytes()); // byte_size
    // tenant_bloom (8) + project_bloom (8) + model_bloom (4) = 20 u64s
    for _ in 0..20 {
        raw.extend_from_slice(&u64::MAX.to_le_bytes());
    }
    raw.push(1u8); // LeafTraceFilter::Exact
    raw.push(hashes.len() as u8);
    for &h in hashes {
        raw.extend_from_slice(&h.to_le_bytes());
    }

    let comp = zstd::bulk::compress(&raw, 3).unwrap();
    let mut out = Vec::with_capacity(19 + comp.len() + 4);
    out.extend_from_slice(CATL3_MAGIC);
    out.push(CATV3_VERSION);
    out.push(0u8); // plaintext
    out.extend_from_slice(&sb_id.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes()); // num_segs = 1
    out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
    out.extend_from_slice(&comp);
    let csum = crc32c(&out);
    out.extend_from_slice(&csum.to_le_bytes());
    out
}

fn dummy_super_block(sb_id: u32, segment_count: u32, leaf_key: &str, leaf_crc32c: u32) -> SuperBlockSummary {
    SuperBlockSummary {
        super_block_id: sb_id,
        first_segment_id: 1,
        last_segment_id: segment_count as u64,
        segment_count,
        min_start_ns: 0,
        max_start_ns: 1_000,
        total_rows: 100,
        total_bytes: 1_024,
        leaf_object_key: leaf_key.to_string(),
        leaf_crc32c,
        tenant_bloom: [u64::MAX; 8],
        project_bloom: [u64::MAX; 8],
        model_bloom: [u64::MAX; 4],
        trace_bloom: [u64::MAX; 128],
    }
}

// ── [RT1-P0-1] SHRD01 TDE Plaintext Downgrade Bypass ─────────────────────────────────────────────

#[test]
fn rt1_p0_1_shrd01_tde_plaintext_downgrade_rejected() {
    let mut rows = Vec::new();
    for i in 0..32usize {
        let mut m = BTreeMap::new();
        m.insert("tenant".into(), JsonValue::String(format!("t_{}", i % 4)));
        m.insert("tokens".into(), JsonValue::Int(i as i64 * 10));
        rows.push(m);
    }
    let store = SubcolumnarAttrStore::build(&rows, &AttrShredConfig::default()).unwrap();
    let kr = KeyRing::new(1, [0x42u8; 32]);

    let plain_bytes = store.to_bytes(None).unwrap();
    let enc_bytes = store.to_bytes(Some(&kr)).unwrap();

    // Positive controls
    assert_eq!(
        SubcolumnarAttrStore::from_bytes(&plain_bytes, None)
            .unwrap()
            .reconstruct_all()
            .unwrap(),
        rows
    );
    assert_eq!(
        SubcolumnarAttrStore::from_bytes(&enc_bytes, Some(&kr))
            .unwrap()
            .reconstruct_all()
            .unwrap(),
        rows
    );

    // Exploit: plaintext SHRD01 supplied while KMS KeyRing is configured MUST be rejected!
    let err = SubcolumnarAttrStore::from_bytes(&plain_bytes, Some(&kr)).unwrap_err();
    assert!(
        matches!(err, DbError::PermissionDenied(_)),
        "expected PermissionDenied on SHRD01 plaintext downgrade, got: {err:?}"
    );

    // Encrypted SHRD01 without KeyRing must remain rejected
    let err_no_key = SubcolumnarAttrStore::from_bytes(&enc_bytes, None).unwrap_err();
    assert!(
        matches!(err_no_key, DbError::PermissionDenied(_)),
        "expected PermissionDenied when KeyRing missing on encrypted SHRD01, got: {err_no_key:?}"
    );
}

// ── [RT1-P0-2] CatalogV3 (CATV3 Root & CATL3 Leaf) TDE Plaintext Downgrade Bypass ────────────────

#[test]
fn rt1_p0_2_catalog_v3_tde_plaintext_downgrade_rejected() {
    let kr = KeyRing::new(1, [0x7Au8; 32]);
    let inputs = vec![SegmentCatalogInput {
        segment_id: 1,
        object_key: "segs/seg_000001.tseg".into(),
        min_start_ns: 100,
        max_start_ns: 200,
        row_count: 50,
        byte_size: 4096,
        tenants: vec!["acme".into()],
        projects: vec!["proj".into()],
        models: vec!["claude".into()],
        trace_ids: vec!["tr-1".into()],
    }];

    // Build a plaintext catalog
    let plain_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let plain_cat =
        CatalogV3::build_and_store(Arc::clone(&plain_store), "prod", 1, &inputs, None, 4).unwrap();
    let plain_root_bytes = plain_store.get(plain_cat.root_key()).unwrap();
    let plain_leaf_key = plain_cat.root().super_blocks[0].leaf_object_key.clone();
    let plain_leaf_bytes = plain_store.get(&plain_leaf_key).unwrap();

    // Exploit A: plaintext CATV3 root manifest rejected when KMS KeyRing is configured
    let err_root = CatalogV3::deserialize_root_manifest(&plain_root_bytes, Some(&kr)).unwrap_err();
    assert!(
        matches!(err_root, DbError::PermissionDenied(_)),
        "expected PermissionDenied on plaintext CATV3 root with KeyRing, got: {err_root:?}"
    );
    let err_open = CatalogV3::open(
        Arc::clone(&plain_store),
        plain_cat.root_key(),
        Some(kr.clone()),
        4,
    );
    assert!(
        matches!(err_open, Err(DbError::PermissionDenied(_))),
        "expected PermissionDenied from CatalogV3::open on plaintext root"
    );

    // Exploit B: legitimately encrypted CATV3 root pointing to a swapped plaintext CATL3 leaf
    // with matching CRC32C MUST still be rejected by deserialize_leaf_block!
    let hybrid_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    hybrid_store.put(&plain_leaf_key, &plain_leaf_bytes).unwrap();
    let hybrid_root = plain_cat.root().clone();
    let enc_root_bytes = CatalogV3::serialize_root_manifest(&hybrid_root, Some(&kr)).unwrap();
    let hybrid_root_key = "prod/catalog_v3/hybrid_root.catv3";
    hybrid_store.put(hybrid_root_key, &enc_root_bytes).unwrap();

    let mounted = CatalogV3::open(Arc::clone(&hybrid_store), hybrid_root_key, Some(kr.clone()), 4)
        .expect("encrypted root should mount");
    let err_leaf = mounted
        .prune_for_query(&CatalogQueryPred::default())
        .unwrap_err();
    assert!(
        matches!(err_leaf, DbError::PermissionDenied(_)),
        "expected PermissionDenied on plaintext CATL3 leaf with KeyRing, got: {err_leaf:?}"
    );

    // Positive control: fully encrypted catalog succeeds end-to-end
    let enc_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let enc_cat = CatalogV3::build_and_store(
        Arc::clone(&enc_store),
        "prod",
        2,
        &inputs,
        Some(kr.clone()),
        4,
    )
    .unwrap();
    let reopened = CatalogV3::open(enc_store, enc_cat.root_key(), Some(kr), 4).unwrap();
    let res = reopened.prune_for_query(&CatalogQueryPred::default()).unwrap();
    assert_eq!(res.matched_segments.len(), 1);
    assert_eq!(res.matched_segments[0].segment_id, 1);
}

// ── [RT1-P0-3] SHRD01 Float64 Zone-Map False-Negative Pruning on NaN + Neq ───────────────────────

#[test]
fn rt1_p0_3_shrd01_float64_nan_neq_not_pruned() {
    let mut r0 = BTreeMap::new();
    r0.insert("score".into(), JsonValue::Float(1.0));
    let mut r1 = BTreeMap::new();
    r1.insert("score".into(), JsonValue::Float(f64::NAN));
    let rows = vec![r0, r1];

    let store = SubcolumnarAttrStore::build(&rows, &AttrShredConfig::default()).unwrap();
    let zm = store.zone_map_for("score").expect("score must be shredded");
    assert_eq!(zm.col_type, ShredColType::Float64);
    assert_eq!(zm.min_f64, Some(1.0));
    assert_eq!(zm.max_f64, Some(1.0));
    assert!(!zm.has_residual_overflow);

    // Exact PoC: `[{"score": 1.0}, {"score": NaN}]` queried with `Neq(1.0)` MUST return `[1]`!
    assert!(store.may_match_predicate("score", AttrPredOp::Neq, &JsonValue::Float(1.0)));
    assert_eq!(
        store
            .eval_attr_predicate("score", AttrPredOp::Neq, &JsonValue::Float(1.0))
            .unwrap(),
        vec![1]
    );
    assert_eq!(
        store
            .eval_attr_predicate("score", AttrPredOp::Neq, &JsonValue::Int(1))
            .unwrap(),
        vec![1]
    );

    // Verify full roundtrip & exhaustive operator parity vs naive JSON evaluation
    let bytes = store.to_bytes(None).unwrap();
    let reloaded = SubcolumnarAttrStore::from_bytes(&bytes, None).unwrap();
    let ops = [
        AttrPredOp::Eq,
        AttrPredOp::Neq,
        AttrPredOp::Lt,
        AttrPredOp::Le,
        AttrPredOp::Gt,
        AttrPredOp::Ge,
    ];
    let targets = [
        JsonValue::Float(1.0),
        JsonValue::Float(0.0),
        JsonValue::Float(2.0),
        JsonValue::Float(f64::NAN),
        JsonValue::Int(1),
    ];
    for op in ops {
        for target in &targets {
            let got = reloaded.eval_attr_predicate("score", op, target).unwrap();
            let expected: Vec<u32> = rows
                .iter()
                .enumerate()
                .filter_map(|(i, m)| {
                    m.get("score")
                        .is_some_and(|v| eval_json_attr_pred(v, op, target))
                        .then_some(i as u32)
                })
                .collect();
            assert_eq!(got, expected, "parity mismatch on op={op:?}, target={target:?}");
        }
    }

    // All-NaN Float64 column edge case
    let mut n0 = BTreeMap::new();
    n0.insert("score".into(), JsonValue::Float(f64::NAN));
    let mut n1 = BTreeMap::new();
    n1.insert("score".into(), JsonValue::Float(f64::NAN));
    let nan_store = SubcolumnarAttrStore::build(&[n0, n1], &AttrShredConfig::default()).unwrap();
    assert_eq!(
        nan_store
            .eval_attr_predicate("score", AttrPredOp::Neq, &JsonValue::Float(1.0))
            .unwrap(),
        vec![0, 1]
    );
    assert_eq!(
        nan_store
            .eval_attr_predicate("score", AttrPredOp::Eq, &JsonValue::Float(1.0))
            .unwrap(),
        Vec::<u32>::new()
    );
}

// ── [RT1-P0-4] SHRD01 Multi-Column Decoded Heap Zip-Bomb OOM Rejection ───────────────────────────

#[test]
fn rt1_p0_4_shrd01_multi_column_heap_zip_bomb_rejected() {
    let row_count = MAX_COL_ROWS; // 4,194,304 -> mask_words = 65,536 (512 KiB/bitmap)
    let mask_words = row_count.div_ceil(64);

    // Exploit A: ~132 KiB -> ~66 GiB RAM String Dict zip-bomb (4,096 columns * 16.5 MiB each!)
    // Craft a tiny LZ4 Mode-1 dictionary payload: len = MAX_COL_ROWS, mode = 1, dict = [""], bw = 0.
    let mut raw_str_col = Vec::new();
    varint::encode_u64(row_count as u64, &mut raw_str_col);
    raw_str_col.push(1u8); // mode 1: Dict
    varint::encode_u64(1, &mut raw_str_col); // dict_len = 1
    varint::encode_u64(0, &mut raw_str_col); // "" (len 0)
    raw_str_col.push(0u8); // bit_width = 0 -> 0 packed bytes!
    let tiny_str_payload = lz4::compress(&raw_str_col);

    let num_cols_str = 4_096usize;
    let mut body = Vec::new();
    body.extend_from_slice(&(row_count as u32).to_le_bytes());
    body.extend_from_slice(&(row_count as u32).to_le_bytes()); // 1 tile
    body.extend_from_slice(&(num_cols_str as u32).to_le_bytes());
    body.extend_from_slice(&1u32.to_le_bytes()); // num_tiles = 1
    body.push(0u8); // residual_presence: tag 0 (all zeros -> 512 KiB from 1 byte!)
    for ci in 0..num_cols_str {
        let key = format!("c{ci:04}");
        varint::encode_u64(key.len() as u64, &mut body);
        body.extend_from_slice(key.as_bytes());
        body.push(ShredColType::String as u8);
        body.push(0u8); // has_residual_overflow
        body.extend_from_slice(&(row_count as u32).to_le_bytes()); // present_count
        body.extend_from_slice(&0u32.to_le_bytes()); // null_count
        body.push(0u8); // min_str = None
        body.push(0u8); // max_str = None
        body.push(1u8); // presence_bitmap: tag 1 (all ones -> 512 KiB from 1 byte!)
        body.extend_from_slice(&(tiny_str_payload.len() as u32).to_le_bytes());
        body.extend_from_slice(&tiny_str_payload);
    }
    body.extend_from_slice(&0u32.to_le_bytes()); // tile 0 raw_len = 0
    body.extend_from_slice(&0u32.to_le_bytes()); // tile 0 comp_len = 0

    let bomb_str = wrap_shrd01_plaintext(&body);
    assert!(
        bomb_str.len() < 256 * 1024,
        "zip-bomb wire payload should be tiny (<256 KiB), got {}B",
        bomb_str.len()
    );
    let err_str = SubcolumnarAttrStore::from_bytes(&bomb_str, None).unwrap_err();
    assert!(
        matches!(err_str, DbError::Corruption(_)),
        "expected Corruption on multi-column String heap zip-bomb, got: {err_str:?}"
    );

    // Exploit B: Pre-allocation bitmap + Bool zip-bomb (600 Bool cols * 1 MiB = 600 MiB > 256 MiB)
    let raw_zeros = vec![0u8; mask_words * 8];
    let zstd_zeros = zstd::bulk::compress(&raw_zeros, 3).unwrap();
    let mut bool_payload = Vec::with_capacity(1 + zstd_zeros.len());
    bool_payload.push(1u8); // zstd
    bool_payload.extend_from_slice(&zstd_zeros);

    let num_cols_bool = 600usize;
    let mut bool_body = Vec::new();
    bool_body.extend_from_slice(&(row_count as u32).to_le_bytes());
    bool_body.extend_from_slice(&(row_count as u32).to_le_bytes());
    bool_body.extend_from_slice(&(num_cols_bool as u32).to_le_bytes());
    bool_body.extend_from_slice(&1u32.to_le_bytes());
    bool_body.push(0u8); // residual_presence: tag 0 (512 KiB)
    for ci in 0..num_cols_bool {
        let key = format!("b{ci:04}");
        varint::encode_u64(key.len() as u64, &mut bool_body);
        bool_body.extend_from_slice(key.as_bytes());
        bool_body.push(ShredColType::Bool as u8);
        bool_body.push(0u8);
        bool_body.extend_from_slice(&(row_count as u32).to_le_bytes());
        bool_body.extend_from_slice(&0u32.to_le_bytes());
        bool_body.push(0u8); // min_bool = None
        bool_body.push(0u8); // max_bool = None
        bool_body.push(0u8); // presence_bitmap: tag 0 (512 KiB)
        bool_body.extend_from_slice(&(bool_payload.len() as u32).to_le_bytes());
        bool_body.extend_from_slice(&bool_payload);
    }
    bool_body.extend_from_slice(&0u32.to_le_bytes());
    bool_body.extend_from_slice(&0u32.to_le_bytes());

    let bomb_bool = wrap_shrd01_plaintext(&bool_body);
    assert!(
        bomb_bool.len() < 128 * 1024,
        "Bool zip-bomb should be <128 KiB, got {}B",
        bomb_bool.len()
    );
    let err_bool = SubcolumnarAttrStore::from_bytes(&bomb_bool, None).unwrap_err();
    assert!(
        matches!(err_bool, DbError::Corruption(_)),
        "expected Corruption on multi-column Bool/bitmap zip-bomb, got: {err_bool:?}"
    );
}

// ── [RT1-P1-1] CatalogV3 Duplicate super_block_id & Oversized segment_count Rejection ────────────

#[test]
fn rt1_p1_1_catalog_v3_duplicate_super_block_id_and_oversized_segment_count_rejected() {
    // Exploit A: duplicate super_block_id = 0 pointing to different leaf keys (cache poisoning!)
    let dup_root = CatalogV3Root {
        epoch: 1,
        super_block_size: SUPER_BLOCK_SEGMENTS as u32,
        total_segments: 2,
        total_rows: 200,
        total_bytes: 2_048,
        super_blocks: vec![
            dummy_super_block(0, 1, "prod/catalog_v3/sb_0_a.catl3", 0x1111_2222),
            dummy_super_block(0, 1, "prod/catalog_v3/sb_0_b.catl3", 0x3333_4444),
        ],
    };
    let dup_bytes = CatalogV3::serialize_root_manifest(&dup_root, None).unwrap();
    let err_dup = CatalogV3::deserialize_root_manifest(&dup_bytes, None).unwrap_err();
    assert!(
        matches!(err_dup, DbError::Corruption(_)),
        "expected Corruption on duplicate super_block_id, got: {err_dup:?}"
    );

    // Exploit B: segment_count > SUPER_BLOCK_SEGMENTS
    let big_seg_root = CatalogV3Root {
        epoch: 1,
        super_block_size: SUPER_BLOCK_SEGMENTS as u32,
        total_segments: (SUPER_BLOCK_SEGMENTS + 1) as u64,
        total_rows: 100,
        total_bytes: 1_024,
        super_blocks: vec![dummy_super_block(
            0,
            (SUPER_BLOCK_SEGMENTS as u32) + 1,
            "prod/catalog_v3/sb_0.catl3",
            0x5555_6666,
        )],
    };
    let big_bytes = CatalogV3::serialize_root_manifest(&big_seg_root, None).unwrap();
    let err_big = CatalogV3::deserialize_root_manifest(&big_bytes, None).unwrap_err();
    assert!(
        matches!(err_big, DbError::Corruption(_)),
        "expected Corruption on segment_count > SUPER_BLOCK_SEGMENTS, got: {err_big:?}"
    );
}

// ── [RT1-P1-2] FDBP Unused Dictionary Amplification & Trailing Bytes Rejection ───────────────────

#[test]
fn rt1_p1_2_fdbp_dict_amplification_and_trailing_bytes_rejected() {
    // Exploit A: num_rows = 1, dict_len = 5000 unused dictionary entries!
    let mut bloated_dict = Vec::new();
    varint::encode_u64(5_000, &mut bloated_dict);
    for _ in 0..5_000 {
        varint::encode_u64(4, &mut bloated_dict);
        bloated_dict.extend_from_slice(b"junk");
    }
    let crafted_amp = build_crafted_fdbp(1, &bloated_dict, true, &[0]);
    assert!(
        matches!(decode_string_column_dict(&crafted_amp), Err(DbError::Codec(_))),
        "decode_string_column_dict must reject FDBP dict_len > num_rows"
    );
    assert!(
        matches!(
            decode_string_column_at_indices(&crafted_amp, &[0]),
            Err(DbError::Codec(_))
        ),
        "decode_string_column_at_indices must reject FDBP dict_len > num_rows"
    );

    // Exploit B: num_rows = 0 with non-empty dictionary or trailing bytes
    let mut nonzero_empty_dict = Vec::new();
    varint::encode_u64(1, &mut nonzero_empty_dict);
    varint::encode_u64(1, &mut nonzero_empty_dict);
    nonzero_empty_dict.push(b'x');
    let crafted_zero_amp = build_crafted_fdbp(0, &nonzero_empty_dict, false, &[]);
    assert!(matches!(
        decode_string_column_dict(&crafted_zero_amp),
        Err(DbError::Codec(_))
    ));
    let crafted_zero_trail = build_crafted_fdbp(0, &[0u8, 0xFF], false, &[]);
    assert!(matches!(
        decode_string_column_dict(&crafted_zero_trail),
        Err(DbError::Codec(_))
    ));

    // Exploit C: valid dict_len <= num_rows, PLUS trailing garbage byte in dict_raw
    let mut trailing_dict = Vec::new();
    varint::encode_u64(2, &mut trailing_dict);
    varint::encode_u64(1, &mut trailing_dict);
    trailing_dict.push(b'a');
    varint::encode_u64(1, &mut trailing_dict);
    trailing_dict.push(b'b');
    trailing_dict.push(0x99); // trailing byte!
    let crafted_trail = build_crafted_fdbp(3, &trailing_dict, false, &[0, 1, 0]);
    assert!(
        matches!(decode_string_column_dict(&crafted_trail), Err(DbError::Codec(_))),
        "decode_string_column_dict must reject FDBP trailing dictionary bytes"
    );
    assert!(
        matches!(
            decode_string_column_at_indices(&crafted_trail, &[0, 2]),
            Err(DbError::Codec(_))
        ),
        "decode_string_column_at_indices must reject FDBP trailing dictionary bytes"
    );

    // Positive controls: valid empty and non-empty FDBP still succeed
    let valid_empty = encode_string_column_freq_dict_bp128(&[]);
    assert_eq!(decode_string_column_dict(&valid_empty).unwrap().len(), 0);
    let valid_vals = vec!["a".to_string(), "b".to_string(), "a".to_string()];
    let valid_fdbp = encode_string_column_freq_dict_bp128(&valid_vals);
    assert_eq!(decode_string_column_dict(&valid_fdbp).unwrap().len(), 3);
    assert_eq!(
        decode_string_column_at_indices(&valid_fdbp, &[0, 2]).unwrap(),
        vec!["a".to_string(), "a".to_string()]
    );
}

// ── [RT1-P1-3] decode_string_column_at_indices Unsorted/OOB Indices (FDBP & ZDF3) ────────────────

#[test]
fn rt1_p1_3_decode_string_at_indices_unsorted_and_oob_no_panic_no_drop() {
    let vals: Vec<String> = (0..128)
        .map(|i| format!("https://api.example.org/v1/resource/item_{i:04}?region=us-east-1"))
        .collect();
    let fdbp = encode_string_column_freq_dict_bp128(&vals);
    let zdf3 = encode_string_column_zdf3(&vals, 32, 3).unwrap();

    // Exploit A: unsorted OOB index followed by small index `[999, 0]`
    // Previously FDBP silently dropped `999` and returned len=1; ZDF3 panicked!
    assert!(
        matches!(
            decode_string_column_at_indices(&fdbp, &[999, 0]),
            Err(DbError::Codec(_))
        ),
        "FDBP must reject unsorted OOB index [999, 0]"
    );
    assert!(
        matches!(
            decode_string_column_at_indices(&zdf3, &[999, 0]),
            Err(DbError::Codec(_))
        ),
        "ZDF3 must reject unsorted OOB index [999, 0] without panicking"
    );

    // Exploit B: boundary `num_rows` OOB index `[128, 0]`
    assert!(matches!(
        decode_string_column_at_indices(&fdbp, &[128, 0]),
        Err(DbError::Codec(_))
    ));
    assert!(matches!(
        decode_string_column_at_indices(&zdf3, &[128, 0]),
        Err(DbError::Codec(_))
    ));

    // Exploit C: 32-bit wraparound OOB index `[1usize << 32, 0]` on 64-bit targets
    #[cfg(target_pointer_width = "64")]
    {
        let wrap_idx = 1usize << 32;
        assert!(matches!(
            decode_string_column_at_indices(&fdbp, &[wrap_idx, 0]),
            Err(DbError::Codec(_))
        ));
        assert!(matches!(
            decode_string_column_at_indices(&zdf3, &[wrap_idx, 0]),
            Err(DbError::Codec(_))
        ));
    }

    // Positive control: unsorted IN-BOUNDS indices work with exact parity
    let idxs = [127, 0, 64, 63, 0];
    let expected: Vec<String> = idxs.iter().map(|&i| vals[i].clone()).collect();
    assert_eq!(decode_string_column_at_indices(&fdbp, &idxs).unwrap(), expected);
    assert_eq!(decode_string_column_at_indices(&zdf3, &idxs).unwrap(), expected);
}

// ── [RT1-P1-4] SHRD01 Duplicate Shredded Column Keys Rejection ───────────────────────────────────

#[test]
fn rt1_p1_4_shrd01_duplicate_shredded_column_keys_rejected() {
    let row_count = 4usize;
    let bool_payload = vec![0u8, 0x0Fu8, 0, 0, 0, 0, 0, 0, 0]; // tag 0 (raw) + 1 u64 word

    let mut body = Vec::new();
    body.extend_from_slice(&(row_count as u32).to_le_bytes());
    body.extend_from_slice(&16u32.to_le_bytes()); // residual_tile_rows
    body.extend_from_slice(&2u32.to_le_bytes()); // num_shredded = 2
    body.extend_from_slice(&1u32.to_le_bytes()); // num_tiles = 1
    body.push(0u8); // residual_presence: tag 0

    for _ in 0..2 {
        let key = b"dup_key";
        varint::encode_u64(key.len() as u64, &mut body);
        body.extend_from_slice(key);
        body.push(ShredColType::Bool as u8);
        body.push(0u8); // has_residual_overflow
        body.extend_from_slice(&4u32.to_le_bytes()); // present_count
        body.extend_from_slice(&0u32.to_le_bytes()); // null_count
        body.push(2u8); // min_bool = Some(true)
        body.push(2u8); // max_bool = Some(true)
        body.push(1u8); // presence_bitmap: all ones
        body.extend_from_slice(&(bool_payload.len() as u32).to_le_bytes());
        body.extend_from_slice(&bool_payload);
    }
    body.extend_from_slice(&0u32.to_le_bytes()); // tile 0 raw_len = 0
    body.extend_from_slice(&0u32.to_le_bytes()); // tile 0 comp_len = 0

    let crafted = wrap_shrd01_plaintext(&body);
    let err = SubcolumnarAttrStore::from_bytes(&crafted, None).unwrap_err();
    assert!(
        matches!(err, DbError::Corruption(_)),
        "expected Corruption on duplicate SHRD01 shredded column key, got: {err:?}"
    );
}

// ── [RT1-P1-5] CATL3 Unvalidated LeafTraceFilter::Exact Ordering Rejection ───────────────────────

#[test]
fn rt1_p1_5_catalog_v3_leaf_exact_trace_filter_ordering_validated() {
    let run_case = |hashes: &[u64]| {
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let leaf_key = "prod/catalog_v3/sb_000000.catl3";
        let leaf_bytes = build_crafted_catl3_exact(0, hashes);
        let leaf_crc = crc32c(&leaf_bytes);
        store.put(leaf_key, &leaf_bytes).unwrap();

        let root = CatalogV3Root {
            epoch: 1,
            super_block_size: SUPER_BLOCK_SEGMENTS as u32,
            total_segments: 1,
            total_rows: 10,
            total_bytes: 1_024,
            super_blocks: vec![dummy_super_block(0, 1, leaf_key, leaf_crc)],
        };
        let root_key = "prod/catalog_v3/root.catv3";
        let root_bytes = CatalogV3::serialize_root_manifest(&root, None).unwrap();
        store.put(root_key, &root_bytes).unwrap();

        let cat = CatalogV3::open(store, root_key, None, 4).unwrap();
        cat.prune_for_query(&CatalogQueryPred::default())
    };

    // Exploit A: unsorted exact hashes (would break binary_search!)
    let err_unsorted = run_case(&[300, 100, 200]).unwrap_err();
    assert!(
        matches!(err_unsorted, DbError::Corruption(_)),
        "expected Corruption on unsorted LeafTraceFilter::Exact, got: {err_unsorted:?}"
    );

    // Exploit B: duplicate exact hashes (`w[0] >= w[1]`)
    let err_dup = run_case(&[100, 100]).unwrap_err();
    assert!(
        matches!(err_dup, DbError::Corruption(_)),
        "expected Corruption on duplicate LeafTraceFilter::Exact, got: {err_dup:?}"
    );

    // Positive control: strictly ascending unique hashes succeed
    let ok = run_case(&[100, 200, 300]).unwrap();
    assert_eq!(ok.matched_segments.len(), 1);
}

// ── [RT1-P1-6] CatalogV3 Pre-Serialization Size Guards (MAX_ROOT_RAW_BYTES / MAX_LEAF_RAW_BYTES) ─

#[test]
fn rt1_p1_6_catalog_v3_pre_serialization_size_guards() {
    // Root manifest exceeding MAX_ROOT_RAW_BYTES (64 MiB) -> PayloadTooLarge
    let huge_leaf_key = "x".repeat(64 * 1024 * 1024 + 1);
    let huge_root = CatalogV3Root {
        epoch: 1,
        super_block_size: SUPER_BLOCK_SEGMENTS as u32,
        total_segments: 1,
        total_rows: 1,
        total_bytes: 1,
        super_blocks: vec![dummy_super_block(0, 1, &huge_leaf_key, 0)],
    };
    let err_root = CatalogV3::serialize_root_manifest(&huge_root, None).unwrap_err();
    assert!(
        matches!(err_root, DbError::PayloadTooLarge(_)),
        "expected PayloadTooLarge on oversized CATV3 root manifest, got: {err_root:?}"
    );

    // Leaf block exceeding MAX_LEAF_RAW_BYTES (16 MiB) -> PayloadTooLarge via build_and_store
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let huge_seg = SegmentCatalogInput {
        segment_id: 1,
        object_key: "y".repeat(16 * 1024 * 1024 + 1),
        min_start_ns: 1,
        max_start_ns: 2,
        row_count: 1,
        byte_size: 1,
        tenants: vec![],
        projects: vec![],
        models: vec![],
        trace_ids: vec![],
    };
    let err_leaf = CatalogV3::build_and_store(store, "prod", 1, &[huge_seg], None, 4);
    assert!(
        matches!(err_leaf, Err(DbError::PayloadTooLarge(_))),
        "expected PayloadTooLarge on oversized CATL3 leaf block"
    );
}

// ── [RT1-P1-7] Morsel Scratch Zeroing & OOB Guards (Materialization + TileValueCol::AlpF64) ──────

#[test]
fn rt1_p1_7_morsel_scratch_zeroing_and_oob_guards() {
    // 1. `eval_compressed_filters_sel`: stale `scratch` bits must NOT leak across predicates when
    //    a later column is shorter than `row_count`!
    let bp_long = Bp128Col::from_bytes(&encode_bp128_u64(&vec![10u64; 200])).unwrap();
    // 64-row Dict column where all rows match -> `all_hit` branch only writes 1 word of `scratch`!
    let str_short = DecodedStringCol::Dict {
        dict: vec!["hit".to_string()],
        ids: vec![0u32; 64],
    };
    let bp_short = Bp128Col::from_bytes(&encode_bp128_u64(&vec![7u64; 64])).unwrap();

    let sel_str = eval_compressed_filters_sel(
        200,
        &[
            (
                &CompressedColumnRef::Bp128U64(&bp_long),
                &CompressedFilterPred::U64Cmp {
                    op: SimdCmpOp::Eq,
                    target: 10,
                },
            ),
            (
                &CompressedColumnRef::Str(&str_short),
                &CompressedFilterPred::StrEq {
                    target: "hit",
                    eq: true,
                },
            ),
        ],
    );
    let expected_0_64: Vec<u32> = (0..64).collect();
    assert_eq!(
        sel_str.as_slice(),
        expected_0_64.as_slice(),
        "stale scratch bits leaked beyond shorter Dict column length"
    );

    let sel_bp = eval_compressed_filters_sel(
        200,
        &[
            (
                &CompressedColumnRef::Bp128U64(&bp_long),
                &CompressedFilterPred::U64Cmp {
                    op: SimdCmpOp::Eq,
                    target: 10,
                },
            ),
            (
                &CompressedColumnRef::Bp128U64(&bp_short),
                &CompressedFilterPred::U64Cmp {
                    op: SimdCmpOp::Eq,
                    target: 7,
                },
            ),
        ],
    );
    assert_eq!(
        sel_bp.as_slice(),
        expected_0_64.as_slice(),
        "stale scratch bits leaked beyond shorter Bp128U64 column length"
    );

    // 2. `materialize_selected_alp_f64` and `materialize_selected_str` skip OOB indices cleanly
    let alp_vals: Vec<f64> = (0..256u64)
        .map(|i| {
            let h = i
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (10_000 + ((h >> 20) % 50_000)) as f64 / 10_000.0
        })
        .collect();
    let DecodedF64Col::Alp(alp_col) =
        decode_f64_column_compressed(&encode_f64_column(&alp_vals)).unwrap()
    else {
        panic!("256 varied decimal floats must encode as AlpF64Col");
    };
    let oob_sel_alp = SelectionVector::from_indices(vec![0, 2, 256, 300, 999], 1_000);
    assert_eq!(
        materialize_selected_alp_f64(&alp_col, &oob_sel_alp),
        vec![alp_vals[0], alp_vals[2]],
        "materialize_selected_alp_f64 must not fabricate 0.0 for OOB indices"
    );

    let oob_sel_str = SelectionVector::from_indices(vec![0, 2, 4, 10, 999], 1_000);
    let dict_col = DecodedStringCol::Dict {
        dict: vec!["alpha".into(), "beta".into()],
        ids: vec![0, 1, 0, 1],
    };
    assert_eq!(
        materialize_selected_str(&dict_col, &oob_sel_str),
        vec!["alpha".to_string(), "alpha".to_string()],
        "materialize_selected_str(Dict) must not fabricate empty strings for OOB indices"
    );

    // Single-run DictRle previously returned dict[0] for OOB rows!
    let rle_col = DecodedStringCol::DictRle {
        dict: vec!["only_val".into()],
        run_ids: vec![0],
        run_ends: vec![4],
        len: 4,
    };
    assert_eq!(
        materialize_selected_str(&rle_col, &oob_sel_str),
        vec!["only_val".to_string(), "only_val".to_string()],
        "materialize_selected_str(DictRle) must not fabricate dict[0] for OOB indices"
    );

    // 3. `TileValueCol::val_at` for `AlpF64` returns `None` when OOB (parity with `DenseF64`)
    let mut key_ids = vec![0u32; 255]; // rows 0..255 -> group "a" (all in-bounds)
    key_ids.extend_from_slice(&[1, 1, 1]); // row 255 in-bounds, rows 256 & 257 OOB!
    let keys = DecodedStringCol::Dict {
        dict: vec!["a".into(), "b".into()],
        ids: key_ids,
    };
    let tile_alp = DictStrAggTile {
        keys: &keys,
        values: TileValueCol::AlpF64(&alp_col),
        key_nulls: None,
        val_nulls: None,
        selection: None,
    };
    let tile_dense = DictStrAggTile {
        keys: &keys,
        values: TileValueCol::DenseF64(&alp_vals),
        key_nulls: None,
        val_nulls: None,
        selection: None,
    };
    let got_alp = MorselTileGroupBy::group_by_dict_str_tiles(&[tile_alp], 1, true);
    let got_dense = MorselTileGroupBy::group_by_dict_str_tiles(&[tile_dense], 1, true);
    assert_eq!(
        got_alp, got_dense,
        "TileValueCol::AlpF64 OOB handling must match DenseF64 (return None, never Some(0.0))"
    );
    assert_eq!(got_alp.len(), 2);
    // Group "b" has rows 255, 256, 257 -> only row 255 is in-bounds of `alp_col`!
    let v_last = alp_vals[255];
    assert_eq!(got_alp[1].0.as_deref(), Some("b"));
    assert_eq!(got_alp[1].1.row_count, 3);
    assert_eq!(got_alp[1].1.val_count, 1);
    assert!((got_alp[1].1.sum - v_last).abs() < 1e-9);
    assert!((got_alp[1].1.min - v_last).abs() < 1e-9);
    assert!((got_alp[1].1.max - v_last).abs() < 1e-9);
}
