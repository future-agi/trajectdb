//! End-to-End Verification Suite for TrajectDB `v0.8.0` Row-ID-Aligned Object-Storage FST +
//! 128-Row Block-Bitpacked Inverted Index (`.tidx` / `TIX1`).
//!
//! Verifies:
//! 1. Soundness & precision on 5,000-span dense Python/Rust source code (zero 32K Bloom saturation,
//!    exact 7/5000 = 0.14% hit ratio, mid-word substring `"DecodeErr"`, whole-word token search,
//!    and `AttributesOnly` / `CoreAndPayload` namespace isolation).
//! 2. `.tdv` Roaring Deletion Vector integration + graceful legacy `.tseg` compatibility (`Ok(None)`)
//!    + retired `.tidx` sidecar cleanup on drop/compaction.
//! 3. S3 byte-range coalescing (`12 -> 2` GETs), range-only term queries without full-file load,
//!    `TIX1` CRC32C tamper rejection & oversized compressed payload guards, and S3 ObjectStore publish/mount lifecycle.
//! 4. Overflow-row mathematical soundness (`RoaringBitmap32` guarantees 0 false negatives on 100 KB
//!    oversized spans & unresolved Merkle-DAG refs while still pruning >99% of normal spans).

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::aead::{derive_key_from_secret, KeyRing};
use trajectdb::crypto::crc32c::crc32c;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::storage::columnar_seg::{ColumnarSegment, ColumnarStore};
use trajectdb::storage::deletion_vec::DeletionVector;
use trajectdb::storage::fst_index::{
    coalesce_byte_ranges, is_encrypted_tidx_envelope, tidx_key_for_segment_key, FstQueryScope,
    SegmentFstIndex, DEFAULT_COALESCE_GAP_BYTES, DEFAULT_COALESCE_MAX_BYTES,
    DEFAULT_MAX_TEXT_BYTES_PER_SPAN, NS_CORE_TRIGRAM, NS_CORE_WORD, TIXE_MAGIC, TIX_HEADER_BYTES,
    TIX_MAGIC, TIX_VERSION,
};
use trajectdb::storage::merkle_dag::MerkleDagStore;
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v08_fst_{label}_{}",
        SpanId::new_random().to_hex()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Generate realistic multi-KB Python + Rust source-code span payloads with high lexical diversity
/// (many unique identifiers & trigrams per span, mirroring SWE-smith / coding-agent telemetry!).
fn make_dense_code_span(
    idx: u32,
    inject_unicode_err: bool,
    inject_canary_attr: bool,
) -> Span {
    let mut tb = [0u8; 16];
    tb[0..4].copy_from_slice(&(idx / 5).to_le_bytes());
    tb[4..8].copy_from_slice(&0xCAFE_BABEu32.to_le_bytes());
    let mut sb = [0u8; 8];
    sb[0..4].copy_from_slice(&idx.to_le_bytes());
    sb[4..8].copy_from_slice(&0x1337_0001u32.to_le_bytes());

    let sym_a = format!("module_{:04}_handler_{:03}", idx % 97, idx % 131);
    let sym_b = format!("async_worker_v{}_{:x}", idx % 53, idx.wrapping_mul(2654435761));
    let sym_c = format!("pyopenssl_ctx_{:04}_{:02}", idx % 173, idx % 29);

    let mut code = String::with_capacity(2_600);
    code.push_str(&format!(
        "```python\n# File: repo/pkg_{:03}/{sym_a}.py\nimport asyncio, hashlib, ssl\n\
         class {sym_a}:\n\
             def __init__(self, endpoint: str, retries: int = {}):\n\
                 self.endpoint = endpoint\n\
                 self.retries = retries\n\
                 self.token = '{sym_b}'\n\
             async def execute_{sym_c}(self, payload: bytes) -> dict:\n\
                 digest = hashlib.sha256(payload).hexdigest()\n\
                 frames = [payload[i:i+64] for i in range(0, len(payload), 64)]\n",
        idx % 200,
        (idx % 7) + 1
    ));
    for line_i in 0..24u32 {
        let h = idx
            .wrapping_mul(31)
            .wrapping_add(line_i.wrapping_mul(997))
            .wrapping_mul(2_246_822_519);
        code.push_str(&format!(
            "                 val_{line_i:02} = process_frame_{:04x}(frames, seed=0x{h:08x}, tag='w_{}_{}')\n",
            (h >> 16) & 0xFFFF,
            idx % 101,
            line_i
        ));
    }
    if inject_unicode_err {
        code.push_str(
            "                 raise UnicodeDecodeError('utf-8', b'\\xff', 0, 1, 'invalid start byte')\n",
        );
    } else {
        code.push_str(
            "                 return {'ok': True, 'digest': digest, 'status': 'settled'}\n",
        );
    }
    code.push_str("```\n");

    let mut attributes = BTreeMap::new();
    attributes.insert(
        "project_id".into(),
        JsonValue::String(format!("proj_{:02}", idx % 16)),
    );
    attributes.insert(
        "repo_slug".into(),
        JsonValue::String(format!("org/swe_repo_{:03}", idx % 64)),
    );
    attributes.insert("attempt_num".into(), JsonValue::Int((idx % 5) as i64));
    if inject_canary_attr {
        attributes.insert(
            "canary_marker".into(),
            JsonValue::String("tenant_canary_cobalt_91_active".into()),
        );
    } else {
        attributes.insert(
            "environment".into(),
            JsonValue::String(if idx.is_multiple_of(2) { "staging" } else { "prod" }.into()),
        );
    }

    Span {
        trace_id: TraceId(tb),
        span_id: SpanId(sb),
        session_id: format!("sess_{:04}", idx / 10),
        conversation_id: format!("conv_{:04}", idx / 10),
        user_id: format!("dev_user_{:03}", idx % 120),
        agent_name: "swe-agent-v8".into(),
        name: format!("code_eval_step_{idx}"),
        kind: SpanKind::Llm,
        provider: "anthropic".into(),
        model: "claude-sonnet-4".into(),
        start_ns: 1_750_000_000_000_000_000 + (idx as u64) * 1_000_000,
        end_ns: 1_750_000_000_000_500_000 + (idx as u64) * 1_000_000,
        status: if inject_unicode_err {
            SpanStatus::Error
        } else {
            SpanStatus::Ok
        },
        status_message: if inject_unicode_err {
            "python_runtime_exception".into()
        } else {
            "ok".into()
        },
        input_messages: vec![ChatMessage::new(
            "user",
            format!("Inspect patch #{idx} in {sym_a} and verify tls {sym_c}."),
        )],
        output_text: code,
        tool_name: "python_repl".into(),
        experiment_id: format!("exp_swe_{:02}", idx % 10),
        attributes,
        ..Span::default()
    }
}

/// Test 1 — Soundness & Precision on Dense Source Code (5,000 multi-KB spans).
#[test]
fn test_1_dense_source_code_soundness_precision_and_scope_isolation() {
    let dir = temp_dir("test1_dense_code");
    let total_spans = 5_000u32;
    let err_indices: HashSet<u32> = [17, 412, 1_337, 2_048, 3_141, 4_095, 4_991]
        .into_iter()
        .collect();
    let attr_indices: HashSet<u32> = [55, 888, 2_500, 3_777, 4_800].into_iter().collect();

    let spans: Vec<Span> = (0..total_spans)
        .map(|i| {
            make_dense_code_span(i, err_indices.contains(&i), attr_indices.contains(&i))
        })
        .collect();

    let seg = ColumnarSegment::write(&dir, 1, 1, total_spans as u64, &spans).unwrap();
    assert!(seg.has_fst_index(), ".tidx sidecar must be created inline on write");
    assert!(seg.tidx_path().exists(), ".tidx file must exist on disk");

    let fst = seg.fst_index().unwrap();
    assert_eq!(fst.seg_id(), 1);
    assert_eq!(fst.row_count(), total_spans);
    assert_eq!(
        fst.overflow_row_count(),
        0,
        "normal ~2.6KB code spans should fit cleanly without overflowing"
    );
    assert!(
        fst.term_count() > 20_000,
        "dense source code should produce rich un-saturated FST vocabulary (got {})",
        fst.term_count()
    );

    // 1. Exact identifier search: `UnicodeDecodeError` -> exact 7 rows (0.14% of 5,000 spans!)
    let hit_rows = seg
        .fst_search_rows("UnicodeDecodeError", FstQueryScope::AllText)
        .unwrap()
        .expect("ASCII >= 3B needle must use .tidx");
    assert_eq!(
        hit_rows.len(),
        7,
        "must pinpoint exact 7 matching rows (0.14% scan!), got {:?}",
        hit_rows
    );
    let hydrated = seg.read_spans_at_rows(&hit_rows).unwrap();
    assert_eq!(hydrated.len(), 7);
    let expected_err_span_ids: HashSet<SpanId> = err_indices
        .iter()
        .map(|&i| spans[i as usize].span_id)
        .collect();
    let got_err_span_ids: HashSet<SpanId> = hydrated.iter().map(|s| s.span_id).collect();
    assert_eq!(got_err_span_ids, expected_err_span_ids);

    // 2. Arbitrary mid-word substring search (case-insensitive): `DecodeErr` -> STILL exact 7 rows!
    let sub_rows = seg
        .fst_search_rows("DecodeErr", FstQueryScope::AllText)
        .unwrap()
        .unwrap();
    assert_eq!(sub_rows, hit_rows, "mid-word substring must have 0 false negatives");
    let sub_rows_lower = seg
        .fst_search_rows("decodeerr", FstQueryScope::CoreAndPayload)
        .unwrap()
        .unwrap();
    assert_eq!(sub_rows_lower, hit_rows);

    // 3. Whole-word exact token lookup (`O(log V)` single-term lookup!)
    let word_rows = seg
        .fst_search_word_tokens(&["UnicodeDecodeError"], FstQueryScope::CoreAndPayload)
        .unwrap()
        .unwrap();
    assert_eq!(word_rows, hit_rows);
    let word_all_rows = seg
        .fst_search_word_tokens(
            &["unicodedecodeerror", "python_runtime_exception"],
            FstQueryScope::AllText,
        )
        .unwrap()
        .unwrap();
    assert_eq!(word_all_rows, hit_rows);

    // 4. `AttributesOnly` scope isolation!
    let attr_miss = seg
        .fst_search_rows("UnicodeDecodeError", FstQueryScope::AttributesOnly)
        .unwrap()
        .unwrap();
    assert!(
        attr_miss.is_empty(),
        "UnicodeDecodeError only exists in output_text, NOT attributes"
    );

    let attr_hits = seg
        .fst_search_rows("tenant_canary_cobalt_91", FstQueryScope::AttributesOnly)
        .unwrap()
        .unwrap();
    assert_eq!(attr_hits.len(), 5);
    let attr_sub_hits = seg
        .fst_search_rows("cobalt_91", FstQueryScope::AttributesOnly)
        .unwrap()
        .unwrap();
    assert_eq!(attr_sub_hits, attr_hits);
    let got_attr_span_ids: HashSet<SpanId> = seg
        .read_spans_at_rows(&attr_hits)
        .unwrap()
        .into_iter()
        .map(|s| s.span_id)
        .collect();
    let expected_attr_span_ids: HashSet<SpanId> = attr_indices
        .iter()
        .map(|&i| spans[i as usize].span_id)
        .collect();
    assert_eq!(got_attr_span_ids, expected_attr_span_ids);

    // CoreAndPayload must NOT return attribute-only matches!
    let core_miss = seg
        .fst_search_rows("tenant_canary_cobalt_91", FstQueryScope::CoreAndPayload)
        .unwrap()
        .unwrap();
    assert!(core_miss.is_empty());

    // AllText MUST find attribute matches too!
    let all_attr_hits = seg
        .fst_search_rows("tenant_canary_cobalt_91", FstQueryScope::AllText)
        .unwrap()
        .unwrap();
    assert_eq!(all_attr_hits, attr_hits);

    // 5. Sound fallback (`Ok(None)`) for <3B needles and non-ASCII Unicode case-folding needles!
    assert_eq!(
        seg.fst_search_rows("ab", FstQueryScope::AllText).unwrap(),
        None
    );
    assert_eq!(
        seg.fst_search_rows("ÜBER", FstQueryScope::AllText).unwrap(),
        None
    );

    // 6. Auto-load verification via both `open_footer_only` (O(1) RAM) and `open` (full CRC32C)
    let reopened_fast = ColumnarSegment::open_footer_only(&seg.path).unwrap();
    assert!(reopened_fast.has_fst_index());
    assert_eq!(
        reopened_fast
            .fst_search_rows("DecodeErr", FstQueryScope::AllText)
            .unwrap()
            .unwrap(),
        hit_rows
    );
    let reopened_full = ColumnarSegment::open(&seg.path).unwrap();
    assert!(reopened_full.has_fst_index());
    assert_eq!(
        reopened_full
            .fst_search_rows("UnicodeDecodeError", FstQueryScope::AllText)
            .unwrap()
            .unwrap(),
        hit_rows
    );

    let _ = fs::remove_dir_all(&dir);
}

/// Test 2 — `.tdv` Soft-Delete Integration, Legacy `.tseg` Fallback, & Sidecar Cleanup on Drop.
#[test]
fn test_2_tdv_soft_delete_integration_and_legacy_compatibility() {
    let dir = temp_dir("test2_tdv_and_legacy");
    let err_indices: HashSet<u32> = [5, 42, 111, 250, 399, 512, 777].into_iter().collect();
    let spans: Vec<Span> = (0..800u32)
        .map(|i| make_dense_code_span(i, err_indices.contains(&i), false))
        .collect();

    let mut seg = ColumnarSegment::write(&dir, 7, 1, 800, &spans).unwrap();
    let initial_hits = seg
        .fst_search_rows("UnicodeDecodeError", FstQueryScope::AllText)
        .unwrap()
        .unwrap();
    assert_eq!(initial_hits.len(), 7);

    // Soft-delete 3 of the 7 matching rows via `.tdv` Roaring Deletion Vector!
    let deleted_3 = vec![initial_hits[0], initial_hits[3], initial_hits[6]];
    let expected_live_4 = vec![
        initial_hits[1],
        initial_hits[2],
        initial_hits[4],
        initial_hits[5],
    ];
    assert_eq!(seg.mark_deleted_rows(&deleted_3).unwrap(), 3);

    // Live FST search (substring, word, and multi-substring) MUST return ONLY the 4 live rows!
    assert_eq!(
        seg.fst_search_rows("UnicodeDecodeError", FstQueryScope::AllText)
            .unwrap()
            .unwrap(),
        expected_live_4
    );
    assert_eq!(
        seg.fst_search_rows("DecodeErr", FstQueryScope::CoreAndPayload)
            .unwrap()
            .unwrap(),
        expected_live_4
    );
    assert_eq!(
        seg.fst_search_word_tokens(&["UnicodeDecodeError"], FstQueryScope::AllText)
            .unwrap()
            .unwrap(),
        expected_live_4
    );
    assert_eq!(
        seg.fst_search_multi_substrings(&[
            ("DecodeErr", FstQueryScope::AllText),
            ("python_runtime", FstQueryScope::CoreAndPayload),
        ])
        .unwrap()
        .unwrap(),
        expected_live_4
    );

    // Reopen fresh from disk -> both `.tdv` and `.tidx` auto-load and still return exact 4 live rows!
    let reopened = ColumnarSegment::open_footer_only(&seg.path).unwrap();
    assert_eq!(
        reopened
            .fst_search_rows("UnicodeDecodeError", FstQueryScope::AllText)
            .unwrap()
            .unwrap(),
        expected_live_4
    );

    // Simulate a legacy v0.7 `.tseg` segment by deleting the `.tidx` sidecar file!
    let seg_path = seg.path.clone();
    let tidx_path = seg.tidx_path();
    drop(reopened);
    drop(seg);
    assert!(tidx_path.exists());
    fs::remove_file(&tidx_path).unwrap();
    assert!(!tidx_path.exists());

    let legacy_fast = ColumnarSegment::open_footer_only(&seg_path).unwrap();
    assert!(!legacy_fast.has_fst_index());
    assert!(legacy_fast.fst_index.is_none());
    assert_eq!(
        legacy_fast
            .fst_search_rows("UnicodeDecodeError", FstQueryScope::AllText)
            .unwrap(),
        None,
        "legacy .tseg without .tidx must gracefully return Ok(None)"
    );
    assert_eq!(legacy_fast.live_row_count(), 797);

    let legacy_full = ColumnarSegment::open(&seg_path).unwrap();
    assert!(!legacy_full.has_fst_index());
    assert_eq!(
        legacy_full
            .fst_search_rows("DecodeErr", FstQueryScope::AllText)
            .unwrap(),
        None
    );

    // Verify retired segment cleanup unlinks `.tidx` automatically on drop!
    let store_dir = temp_dir("test2_drop_cleanup");
    {
        let mut store = ColumnarStore::open(&store_dir).unwrap();
        store.flush_spans(&spans[0..200], 1, 200).unwrap();
        store.flush_spans(&spans[200..400], 201, 400).unwrap();
        let old_seg1_tidx = store.segments[0].tidx_path();
        let old_seg2_tidx = store.segments[1].tidx_path();
        assert!(old_seg1_tidx.exists());
        assert!(old_seg2_tidx.exists());

        let compacted = store.compact_all().unwrap();
        assert_eq!(compacted, 2);
        assert_eq!(store.segments.len(), 1);
        assert!(store.segments[0].has_fst_index());
        assert!(store.segments[0].tidx_path().exists());
        assert!(
            !old_seg1_tidx.exists(),
            "retired seg1 .tidx must be unlinked on compaction drop"
        );
        assert!(
            !old_seg2_tidx.exists(),
            "retired seg2 .tidx must be unlinked on compaction drop"
        );
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&store_dir);
}

/// Test 3 — S3 Range-Read Coalescing (12 -> 2 GETs), Tamper/Zip-Bomb Safety, & S3 Publish/Mount.
#[test]
fn test_3_s3_range_coalescing_corrupt_safety_and_object_store_publish_mount() {
    // ── Part A: `coalesce_byte_ranges` merges 12 scattered ranges into exact 2 coalesced GETs! ──
    let scattered_12: Vec<(u64, u64)> = vec![
        // Cluster 1: 6 ranges within ~35 KiB (< 64 KiB gap threshold)
        (10_000, 1_200),
        (14_500, 900),
        (21_000, 1_500),
        (29_000, 800),
        (36_000, 1_100),
        (44_000, 1_000),
        // Cluster 2: 6 ranges ~500 KiB further (> 64 KiB gap from Cluster 1!)
        (550_000, 1_000),
        (554_000, 1_300),
        (560_500, 750),
        (566_000, 1_400),
        (572_000, 950),
        (580_000, 1_100),
    ];
    let coalesced = coalesce_byte_ranges(
        &scattered_12,
        DEFAULT_COALESCE_GAP_BYTES,
        DEFAULT_COALESCE_MAX_BYTES,
    );
    assert_eq!(
        coalesced.len(),
        2,
        "12 scattered ranges in 2 clusters must coalesce into exact 2 GETs"
    );
    assert_eq!(coalesced[0].offset, 10_000);
    assert_eq!(coalesced[0].len, 35_000); // 45_000 - 10_000
    assert_eq!(coalesced[0].sub_ranges.len(), 6);
    assert_eq!(coalesced[1].offset, 550_000);
    assert_eq!(coalesced[1].len, 31_100); // 581_100 - 550_000
    assert_eq!(coalesced[1].sub_ranges.len(), 6);

    // ── Part B: `query_terms_from_ranges` reads ONLY needed byte ranges (never whole .tidx!) ──
    let dir = temp_dir("test3_coalesce_and_safety");
    let spans: Vec<Span> = (0..600u32)
        .map(|i| make_dense_code_span(i, i == 33 || i == 222 || i == 511, i == 99))
        .collect();
    let seg = ColumnarSegment::write(&dir, 11, 1, 600, &spans).unwrap();
    let raw_tidx = fs::read(seg.tidx_path()).unwrap();
    let idx = SegmentFstIndex::open(seg.tidx_path()).unwrap();

    let query_terms = vec![
        [&[NS_CORE_WORD][..], b"unicodedecodeerror"].concat(),
        [&[NS_CORE_TRIGRAM][..], b"uni"].concat(),
        [&[NS_CORE_TRIGRAM][..], b"dec"].concat(),
        [&[NS_CORE_TRIGRAM][..], b"ode"].concat(),
        [&[NS_CORE_TRIGRAM][..], b"err"].concat(),
    ];
    let range_calls = AtomicUsize::new(0);
    let (postings, stats) = idx
        .query_terms_from_ranges(
            &query_terms,
            DEFAULT_COALESCE_GAP_BYTES,
            DEFAULT_COALESCE_MAX_BYTES,
            |off, len| {
                range_calls.fetch_add(1, Ordering::Relaxed);
                let s = off as usize;
                let e = s + len as usize;
                Ok(raw_tidx[s..e].to_vec())
            },
        )
        .unwrap();
    assert_eq!(postings.len(), query_terms.len());
    assert_eq!(
        postings[0].as_ref().unwrap().len(),
        3,
        "exact 3 rows for word 'unicodedecodeerror'"
    );
    assert_eq!(range_calls.load(Ordering::Relaxed), stats.coalesced_gets);
    assert!(
        stats.coalesced_gets <= stats.logical_ranges,
        "coalescing must reduce or equal logical range count"
    );
    assert!(
        stats.bytes_fetched < idx.file_size_bytes(),
        "range query must NOT load entire .tidx ({} >= {})",
        stats.bytes_fetched,
        idx.file_size_bytes()
    );

    // ── Part C: `TIX1` CRC32C Tamper Rejection & Zip-Bomb Bounds ──
    // 1. Tamper header byte -> rejected by `open` (footer_crc covers header || footer)!
    let mut bad_head = raw_tidx.clone();
    bad_head[10] ^= 0x01;
    let bad_head_path = dir.join("tampered_head.tidx");
    fs::write(&bad_head_path, &bad_head).unwrap();
    assert!(matches!(
        SegmentFstIndex::open(&bad_head_path),
        Err(DbError::Corruption(_))
    ));

    // 2. Tamper footer byte -> rejected by `open`!
    let mut bad_foot = raw_tidx.clone();
    let f_off = idx.header().footer_offset as usize + 2;
    bad_foot[f_off] ^= 0x80;
    let bad_foot_path = dir.join("tampered_foot.tidx");
    fs::write(&bad_foot_path, &bad_foot).unwrap();
    assert!(matches!(
        SegmentFstIndex::open(&bad_foot_path),
        Err(DbError::Corruption(_))
    ));

    // 3. Tamper dictionary body byte -> rejected by `open_verified`, `from_bytes`, & `verify_file_crc`!
    let mut bad_body = raw_tidx.clone();
    let d_off = idx.header().dict_offset as usize + 4;
    bad_body[d_off] ^= 0x40;
    let bad_body_path = dir.join("tampered_body.tidx");
    fs::write(&bad_body_path, &bad_body).unwrap();
    assert!(matches!(
        SegmentFstIndex::open_verified(&bad_body_path),
        Err(DbError::Corruption(_))
    ));
    assert!(matches!(
        SegmentFstIndex::from_bytes(bad_body.clone()),
        Err(DbError::Corruption(_))
    ));
    let opened_unverified = SegmentFstIndex::open(&bad_body_path).unwrap();
    assert!(matches!(
        opened_unverified.verify_file_crc(),
        Err(DbError::Corruption(_))
    ));

    // 4. Craft a oversized compressed payload `TIX1` buffer with VALID footer CRC + VALID full-file CRC claiming
    //    500,000 anchor blocks inside a tiny 100-byte payload!
    let empty_ov = DeletionVector::new(1).encode();
    let mut bomb_foot_body = Vec::new();
    bomb_foot_body.extend_from_slice(&500_000u32.to_le_bytes()); // fake huge block_count!
    bomb_foot_body.extend_from_slice(&(empty_ov.len() as u32).to_le_bytes());
    bomb_foot_body.extend_from_slice(&empty_ov);
    bomb_foot_body.extend_from_slice(&(empty_ov.len() as u32).to_le_bytes());
    bomb_foot_body.extend_from_slice(&empty_ov);

    let mut bomb_head = [0u8; TIX_HEADER_BYTES];
    bomb_head[0..4].copy_from_slice(TIX_MAGIC);
    bomb_head[4..8].copy_from_slice(&TIX_VERSION.to_le_bytes());
    bomb_head[8..16].copy_from_slice(&1u64.to_le_bytes()); // seg_id
    bomb_head[16..20].copy_from_slice(&100u32.to_le_bytes()); // row_count
    bomb_head[24..32].copy_from_slice(&500_000u64.to_le_bytes()); // term_count
    bomb_head[32..40].copy_from_slice(&(TIX_HEADER_BYTES as u64).to_le_bytes()); // dict_offset
    bomb_head[40..48].copy_from_slice(&0u64.to_le_bytes()); // dict_len
    bomb_head[48..56].copy_from_slice(&(TIX_HEADER_BYTES as u64).to_le_bytes()); // postings_offset
    bomb_head[56..64].copy_from_slice(&0u64.to_le_bytes()); // postings_len
    bomb_head[64..72].copy_from_slice(&(TIX_HEADER_BYTES as u64).to_le_bytes()); // footer_offset
    bomb_head[72..80].copy_from_slice(&((bomb_foot_body.len() + 4) as u64).to_le_bytes());

    let bomb_foot_crc = trajectdb::crypto::crc32c::crc32c_append(crc32c(&bomb_head), &bomb_foot_body);
    let mut bomb_buf = Vec::new();
    bomb_buf.extend_from_slice(&bomb_head);
    bomb_buf.extend_from_slice(&bomb_foot_body);
    bomb_buf.extend_from_slice(&bomb_foot_crc.to_le_bytes());
    let bomb_file_crc = crc32c(&bomb_buf);
    bomb_buf.extend_from_slice(&bomb_file_crc.to_le_bytes());
    bomb_buf.extend_from_slice(TIX_MAGIC);

    assert!(
        matches!(SegmentFstIndex::from_bytes(bomb_buf), Err(DbError::Corruption(_))),
        "zip-bomb TIX1 header with valid CRC MUST be rejected without huge allocation"
    );

    // ── Part D: S3 ObjectStore Publish & Stateless Mount carries `.tidx` alongside `.tseg`! ──
    let pub_dir = temp_dir("test3_s3_pub");
    let mount_dir = temp_dir("test3_s3_mount");
    let legacy_mount_dir = temp_dir("test3_s3_legacy_mount");
    let obj_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());

    let mut pub_store = ColumnarStore::open(&pub_dir).unwrap();
    pub_store.flush_spans(&spans, 1, 600).unwrap();
    let local_tseg = pub_store.segments[0].path.clone();
    let local_tidx = pub_store.segments[0].tidx_path();
    assert!(local_tseg.exists());
    assert!(local_tidx.exists());

    let epoch = pub_store
        .publish_local_segments_to_object_store(obj_store.clone(), "v08-fst-s3", "writer-fst")
        .unwrap();
    assert!(epoch >= 1);
    // Local files unlinked cleanly after S3 publish!
    assert!(!local_tseg.exists());
    assert!(!local_tidx.exists());

    // ObjectStore MUST hold BOTH `.tseg` AND `.tidx`!
    let keys = obj_store.list("v08-fst-s3/segments/").unwrap();
    let tseg_key = keys.iter().find(|k| k.ends_with(".tseg")).unwrap().clone();
    let expected_tidx_key = tidx_key_for_segment_key(&tseg_key);
    assert!(
        keys.contains(&expected_tidx_key),
        "S3 publish MUST upload .tidx sidecar '{expected_tidx_key}' alongside '{tseg_key}' (got {keys:?})"
    );

    // Publisher's own handle seamlessly switches to remote `.tidx`!
    assert!(pub_store.segments[0].has_fst_index());
    assert!(pub_store.segments[0].fst_index().unwrap().is_remote());
    assert_eq!(
        pub_store.segments[0]
            .fst_search_rows("UnicodeDecodeError", FstQueryScope::AllText)
            .unwrap()
            .unwrap()
            .len(),
        3
    );

    // Stateless reader pod mounts from ZERO local disk -> remote `.tidx` auto-mounts via 2 range GETs!
    let mut stateless = ColumnarStore::open(&mount_dir).unwrap();
    let mounted_epoch = stateless
        .mount_object_store_manifest(obj_store.clone(), "v08-fst-s3")
        .unwrap();
    assert_eq!(mounted_epoch, epoch);
    assert_eq!(stateless.segments.len(), 1);
    let remote_seg = &stateless.segments[0];
    assert!(remote_seg.has_fst_index());
    assert!(remote_seg.fst_index().unwrap().is_remote());

    let remote_hits = remote_seg
        .fst_search_rows("DecodeErr", FstQueryScope::AllText)
        .unwrap()
        .unwrap();
    assert_eq!(remote_hits.len(), 3);
    let remote_spans = remote_seg.read_spans_at_rows(&remote_hits).unwrap();
    assert_eq!(remote_spans.len(), 3);
    assert!(remote_spans
        .iter()
        .all(|s| s.output_text.is_empty() && s.status == SpanStatus::Error));

    // Legacy S3 compatibility: remove `.tidx` from S3 and mount fresh -> graceful `Ok(None)`!
    obj_store.delete(&expected_tidx_key).unwrap();
    let mut legacy_stateless = ColumnarStore::open(&legacy_mount_dir).unwrap();
    legacy_stateless
        .mount_object_store_manifest(obj_store.clone(), "v08-fst-s3")
        .unwrap();
    assert!(!legacy_stateless.segments[0].has_fst_index());
    assert_eq!(
        legacy_stateless.segments[0]
            .fst_search_rows("DecodeErr", FstQueryScope::AllText)
            .unwrap(),
        None
    );

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&pub_dir);
    let _ = fs::remove_dir_all(&mount_dir);
    let _ = fs::remove_dir_all(&legacy_mount_dir);
}

/// Test 4 — Overflow-Row Mathematical Soundness (100 KB span with rare token at byte 99,900
/// + Merkle-offloaded span soundness!).
#[test]
fn test_4_overflow_row_mathematical_soundness_and_merkle() {
    let dir = temp_dir("test4_overflow_soundness");
    let mut spans: Vec<Span> = (0..1_000u32)
        .map(|i| make_dense_code_span(i, false, false))
        .collect();

    // Inject an extra-large (>256 KiB) core payload with a unique rare token placed past the budget!
    let overflow_pad_len = DEFAULT_MAX_TEXT_BYTES_PER_SPAN + 10_000;
    let mut big_payload = "a".repeat(overflow_pad_len);
    big_payload.push_str(" phantom_sentinel_at_99900_end ");
    assert!(big_payload.len() > DEFAULT_MAX_TEXT_BYTES_PER_SPAN);
    let big_core_span_id = spans[420].span_id;
    spans[420].output_text = big_payload;

    // Also inject an extra-large (>256 KiB) attribute value with a rare token placed past the budget!
    let mut big_attr = "b".repeat(overflow_pad_len);
    big_attr.push_str(" attr_sentinel_at_99900_end ");
    let big_attr_span_id = spans[730].span_id;
    spans[730]
        .attributes
        .insert("giant_blob".into(), JsonValue::String(big_attr));

    let seg = ColumnarSegment::write(&dir, 21, 1, 1_000, &spans).unwrap();
    let fst = seg.fst_index().unwrap();
    assert_eq!(
        fst.core_overflow_rows().cardinality(),
        1,
        "exact 1 core span exceeded per-span text budget"
    );
    assert_eq!(
        fst.attr_overflow_rows().cardinality(),
        1,
        "exact 1 attr span exceeded per-span text budget"
    );
    assert_eq!(fst.overflow_row_count(), 2);

    // Find physical row indices of both oversized spans in the sorted segment
    let all_phys = seg.read_all_spans().unwrap();
    let core_phys_row = all_phys
        .iter()
        .position(|s| s.span_id == big_core_span_id)
        .unwrap() as u32;
    let attr_phys_row = all_phys
        .iter()
        .position(|s| s.span_id == big_attr_span_id)
        .unwrap() as u32;
    assert!(fst.core_overflow_rows().contains(core_phys_row));
    assert!(fst.attr_overflow_rows().contains(attr_phys_row));

    // Query for rare token at byte 99,900 (NOT in dictionary!) -> `overflow_rows` guarantees
    // 0 false negatives while still pruning 99.8% of normal spans!
    let cands_all = seg
        .fst_search_rows("phantom_sentinel_at_99900", FstQueryScope::AllText)
        .unwrap()
        .unwrap();
    assert!(
        cands_all.contains(&core_phys_row),
        "100 KB span MUST be returned via overflow_rows (0 false negatives!)"
    );
    assert_eq!(
        cands_all.len(),
        2,
        "only the 2 overflowed spans should be candidates out of 1,000 (99.8% pruned!)"
    );

    let cands_core = seg
        .fst_search_rows("sentinel_at_999", FstQueryScope::CoreAndPayload)
        .unwrap()
        .unwrap();
    assert_eq!(cands_core, vec![core_phys_row]);

    let cands_attr = seg
        .fst_search_rows("attr_sentinel_at_99900", FstQueryScope::AttributesOnly)
        .unwrap()
        .unwrap();
    assert_eq!(cands_attr, vec![attr_phys_row]);

    // Also verify Merkle-DAG offloaded spans:
    // 1. With `MerkleDagStore` passed -> indexed directly (0 overflow, exact 1 hit)!
    // 2. Without `MerkleDagStore` passed -> safely added to `core_overflow_rows` (0 false negatives)!
    let merkle_dir = temp_dir("test4_merkle");
    let mut merkle = MerkleDagStore::open(&merkle_dir).unwrap();
    let blob_ref = merkle
        .intern_blob(b"Traceback: merkle_offloaded_needle_xyz789 in module.py")
        .unwrap();

    let mut m_spans: Vec<Span> = (0..50u32)
        .map(|i| make_dense_code_span(i, false, false))
        .collect();
    let merkle_span_id = m_spans[12].span_id;
    m_spans[12].output_text.clear();
    m_spans[12].output_blob_ref = Some(blob_ref);

    let seg_with_merkle = ColumnarSegment::write_with_keyring_and_merkle(
        &dir,
        22,
        1,
        50,
        &m_spans,
        None,
        Some(&merkle),
    )
    .unwrap();
    assert_eq!(seg_with_merkle.fst_index().unwrap().overflow_row_count(), 0);
    let merkle_hits = seg_with_merkle
        .fst_search_rows("merkle_offloaded_needle_xyz789", FstQueryScope::AllText)
        .unwrap()
        .unwrap();
    assert_eq!(merkle_hits.len(), 1);
    assert_eq!(
        seg_with_merkle.read_span_at(merkle_hits[0] as usize).unwrap().unwrap().span_id,
        merkle_span_id
    );

    let seg_no_merkle = ColumnarSegment::write(&dir, 23, 1, 50, &m_spans).unwrap();
    assert_eq!(
        seg_no_merkle
            .fst_index()
            .unwrap()
            .core_overflow_rows()
            .cardinality(),
        1,
        "unresolved Merkle ref must go into core_overflow_rows for 0 false negatives"
    );
    let no_merkle_hits = seg_no_merkle
        .fst_search_rows("merkle_offloaded_needle_xyz789", FstQueryScope::AllText)
        .unwrap()
        .unwrap();
    assert_eq!(no_merkle_hits.len(), 1);
    assert_eq!(
        seg_no_merkle
            .read_span_at(no_merkle_hits[0] as usize)
            .unwrap()
            .unwrap()
            .span_id,
        merkle_span_id
    );

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&merkle_dir);
}

/// Test 5 — KMS / KeyRing AEAD-Encrypted `.tidx` (`TIXE` Envelope), Key Rotation, Tamper &
/// Downgrade Protection, Encrypted S3 Publish/Mount, and Live Encrypted `TrajectDb` Query!
#[test]
fn test_5_kms_encrypted_tidx_envelope_rotation_s3_and_downgrade_protection() {
    let dir = temp_dir("test5_kms_tidx");
    let key_v1 = derive_key_from_secret("trajectdb-v08-kms-master-v1");
    let key_v2 = derive_key_from_secret("trajectdb-v08-kms-master-v2");
    let wrong_key = derive_key_from_secret("trajectdb-v08-wrong-kms-key");

    let key_ring = KeyRing::new(1, key_v1);
    let wrong_ring = KeyRing::new(1, wrong_key);

    let err_indices: HashSet<u32> = [9, 64, 128, 211, 305, 389].into_iter().collect();
    let attr_indices: HashSet<u32> = [14, 150, 275, 390].into_iter().collect();
    let mut spans: Vec<Span> = (0..400u32)
        .map(|i| make_dense_code_span(i, err_indices.contains(&i), false))
        .collect();
    for &idx in &attr_indices {
        spans[idx as usize].attributes.insert(
            "kms_secret_tag".into(),
            JsonValue::String("secret_kms_canary_99_sealed".into()),
        );
    }

    // 1. Write encrypted segment -> `.tidx` MUST be built inline & sealed in `TIXE` AEAD envelope!
    let seg1 = ColumnarSegment::write_with_keyring(
        &dir,
        101,
        1,
        400,
        &spans,
        Some(key_ring.clone()),
    )
    .unwrap();
    assert!(seg1.has_fst_index(), "KMS-encrypted segment must attach .tidx");
    assert!(
        seg1.fst_index().unwrap().is_encrypted(),
        "KMS-encrypted .tidx must report is_encrypted() == true"
    );
    assert!(seg1.tidx_path().exists());

    // Verify ZERO plaintext leakage in the on-disk `TIXE` ciphertext!
    let raw_tixe = fs::read(seg1.tidx_path()).unwrap();
    assert!(is_encrypted_tidx_envelope(&raw_tixe));
    assert_eq!(&raw_tixe[0..4], TIXE_MAGIC);
    assert_eq!(&raw_tixe[raw_tixe.len() - 4..], TIXE_MAGIC);
    for forbidden in [
        b"unicodedecodeerror".as_slice(),
        b"UnicodeDecodeError".as_slice(),
        b"secret_kms_canary_99".as_slice(),
        b"pyopenssl".as_slice(),
    ] {
        assert!(
            !raw_tixe.windows(forbidden.len()).any(|w| w == forbidden),
            "plaintext token {:?} leaked inside encrypted TIXE file!",
            String::from_utf8_lossy(forbidden)
        );
    }

    // Exact query acceleration under KMS encryption!
    let hits = seg1
        .fst_search_rows("UnicodeDecodeError", FstQueryScope::AllText)
        .unwrap()
        .unwrap();
    assert_eq!(hits.len(), 6);
    assert_eq!(
        seg1.fst_search_rows("DecodeErr", FstQueryScope::CoreAndPayload)
            .unwrap()
            .unwrap(),
        hits
    );
    let attr_hits = seg1
        .fst_search_rows("secret_kms_canary_99", FstQueryScope::AttributesOnly)
        .unwrap()
        .unwrap();
    assert_eq!(attr_hits.len(), 4);

    // Reopen via both `open_footer_only_with_keyring` and `open_with_keyring`!
    let re1_fast =
        ColumnarSegment::open_footer_only_with_keyring(&seg1.path, Some(key_ring.clone())).unwrap();
    assert!(re1_fast.has_fst_index());
    assert!(re1_fast.fst_index().unwrap().is_encrypted());
    assert_eq!(
        re1_fast
            .fst_search_rows("DecodeErr", FstQueryScope::AllText)
            .unwrap()
            .unwrap(),
        hits
    );
    let re1_full =
        ColumnarSegment::open_with_keyring(&seg1.path, Some(key_ring.clone())).unwrap();
    assert!(re1_full.has_fst_index());
    assert!(re1_full.fst_index().unwrap().is_encrypted());
    assert_eq!(
        re1_full
            .fst_search_rows("secret_kms_canary_99", FstQueryScope::AttributesOnly)
            .unwrap()
            .unwrap(),
        attr_hits
    );

    // 2. KMS key rotation (`kid 1 -> kid 2`): write seg2 under kid=2, reopen BOTH under rotated ring!
    key_ring.rotate(2, key_v2).unwrap();
    let seg2 = ColumnarSegment::write_with_keyring(
        &dir,
        102,
        401,
        500,
        &spans[0..100],
        Some(key_ring.clone()),
    )
    .unwrap();
    assert!(seg2.has_fst_index());
    assert!(seg2.fst_index().unwrap().is_encrypted());

    let re1_rotated =
        ColumnarSegment::open_footer_only_with_keyring(&seg1.path, Some(key_ring.clone())).unwrap();
    let re2_rotated =
        ColumnarSegment::open_footer_only_with_keyring(&seg2.path, Some(key_ring.clone())).unwrap();
    assert_eq!(
        re1_rotated
            .fst_search_rows("UnicodeDecodeError", FstQueryScope::AllText)
            .unwrap()
            .unwrap(),
        hits
    );
    assert_eq!(
        re2_rotated
            .fst_search_rows("UnicodeDecodeError", FstQueryScope::AllText)
            .unwrap()
            .unwrap()
            .len(),
        2 // indices 9 and 64 in spans[0..100]
    );

    // 3. Security checks: wrong key, missing key, 1-bit tamper, cross-segment swap, & downgrade malformed input!
    assert!(matches!(
        SegmentFstIndex::open_with_keyring(seg1.tidx_path(), Some(&wrong_ring)),
        Err(DbError::Corruption(_))
    ));
    assert!(matches!(
        SegmentFstIndex::open(seg1.tidx_path()),
        Err(DbError::Corruption(_))
    ));
    let mut tampered = raw_tixe.clone();
    tampered[32] ^= 0x01;
    let tampered_path = dir.join("tampered_kms.tidx");
    fs::write(&tampered_path, &tampered).unwrap();
    assert!(matches!(
        SegmentFstIndex::open_with_keyring(&tampered_path, Some(&key_ring)),
        Err(DbError::Corruption(_))
    ));

    // Cross-segment AAD/metadata swap: copy seg1.tidx onto seg2.tidx -> MUST be rejected!
    let orig_seg2_tidx = fs::read(seg2.tidx_path()).unwrap();
    fs::write(seg2.tidx_path(), &raw_tixe).unwrap();
    assert!(matches!(
        ColumnarSegment::open_footer_only_with_keyring(&seg2.path, Some(key_ring.clone())),
        Err(DbError::Corruption(_))
    ));
    // Downgrade malformed input: replace encrypted seg2.tidx with plaintext TIX1 -> MUST be rejected!
    let plain_refs: Vec<&Span> = spans[0..100].iter().collect();
    let plain_tix1 = SegmentFstIndex::build_bytes(102, &plain_refs, None).unwrap();
    fs::write(seg2.tidx_path(), &plain_tix1).unwrap();
    assert!(matches!(
        ColumnarSegment::open_footer_only_with_keyring(&seg2.path, Some(key_ring.clone())),
        Err(DbError::Corruption(_))
    ));
    // Restore valid encrypted seg2.tidx
    fs::write(seg2.tidx_path(), &orig_seg2_tidx).unwrap();
    assert!(
        ColumnarSegment::open_footer_only_with_keyring(&seg2.path, Some(key_ring.clone()))
            .unwrap()
            .has_fst_index()
    );

    // 4. KMS-encrypted S3 publish & stateless pod mount!
    let pub_dir = temp_dir("test5_kms_s3_pub");
    let mount_dir = temp_dir("test5_kms_s3_mount");
    let obj_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());

    let mut pub_store = ColumnarStore::open_with_keyring(&pub_dir, Some(key_ring.clone())).unwrap();
    pub_store.flush_spans(&spans, 1, 400).unwrap();
    assert!(pub_store.segments[0].has_fst_index());
    assert!(pub_store.segments[0].fst_index().unwrap().is_encrypted());

    let epoch = pub_store
        .publish_local_segments_to_object_store(obj_store.clone(), "kms-fst-s3", "kms-writer")
        .unwrap();
    assert!(epoch >= 1);

    // S3 object MUST be `TIXE` ciphertext!
    let keys = obj_store.list("kms-fst-s3/segments/").unwrap();
    let s3_tidx_key = keys.iter().find(|k| k.ends_with(".tidx")).unwrap().clone();
    let s3_tidx_raw = obj_store.get(&s3_tidx_key).unwrap();
    assert!(is_encrypted_tidx_envelope(&s3_tidx_raw));
    assert!(!s3_tidx_raw
        .windows(b"unicodedecodeerror".len())
        .any(|w| w == b"unicodedecodeerror"));

    // Publisher's switched remote handle STILL works after local unlink!
    assert!(pub_store.segments[0].fst_index().unwrap().is_remote());
    assert!(pub_store.segments[0].fst_index().unwrap().is_encrypted());
    assert_eq!(
        pub_store.segments[0]
            .fst_search_rows("UnicodeDecodeError", FstQueryScope::AllText)
            .unwrap()
            .unwrap()
            .len(),
        6
    );

    // Brand-new stateless pod mounts from ZERO local disk with `key_ring` -> decrypts `TIXE` from S3!
    let mut stateless =
        ColumnarStore::open_with_keyring(&mount_dir, Some(key_ring.clone())).unwrap();
    let mounted_epoch = stateless
        .mount_object_store_manifest(obj_store.clone(), "kms-fst-s3")
        .unwrap();
    assert_eq!(mounted_epoch, epoch);
    assert!(stateless.segments[0].has_fst_index());
    assert!(stateless.segments[0].fst_index().unwrap().is_remote());
    assert!(stateless.segments[0].fst_index().unwrap().is_encrypted());
    assert_eq!(
        stateless.segments[0]
            .fst_search_rows("DecodeErr", FstQueryScope::AllText)
            .unwrap()
            .unwrap()
            .len(),
        6
    );
    assert_eq!(
        stateless.segments[0]
            .fst_search_rows("secret_kms_canary_99", FstQueryScope::AttributesOnly)
            .unwrap()
            .unwrap()
            .len(),
        4
    );

    // Wrong-key stateless pod MUST fail to decrypt!
    let wrong_mount_dir = temp_dir("test5_kms_s3_wrong");
    let mut bad_stateless =
        ColumnarStore::open_with_keyring(&wrong_mount_dir, Some(wrong_ring)).unwrap();
    assert!(bad_stateless
        .mount_object_store_manifest(obj_store.clone(), "kms-fst-s3")
        .is_err());

    // 5. End-to-End encrypted `TrajectDb` instance: flush -> verify `TIXE` on disk -> SQL SEARCH_TEXT!
    let db_dir = temp_dir("test5_kms_db");
    {
        let mut cfg = DbConfig::new(&db_dir);
        cfg.encryption_key = Some(key_v1);
        let db = TrajectDb::open(cfg).unwrap();
        db.ingest_spans(spans.clone()).unwrap();
        db.flush().unwrap();

        let seg_dir = db_dir.join("segments");
        let tidx_files: Vec<PathBuf> = fs::read_dir(&seg_dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|x| x.path()))
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("tidx"))
            .collect();
        assert!(
            !tidx_files.is_empty(),
            "encrypted TrajectDb flush MUST emit TIXE .tidx sidecar"
        );
        for tf in &tidx_files {
            let bytes = fs::read(tf).unwrap();
            assert!(is_encrypted_tidx_envelope(&bytes));
        }

        let res = db
            .query("SELECT span_id FROM spans WHERE SEARCH_TEXT('UnicodeDecodeError')")
            .unwrap();
        assert_eq!(res.rows.len(), 6);

        let attr_res = db
            .query("SELECT span_id FROM spans WHERE ANY_ATTR_CONTAINS('secret_kms_canary_99')")
            .unwrap();
        assert_eq!(attr_res.rows.len(), 4);
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&pub_dir);
    let _ = fs::remove_dir_all(&mount_dir);
    let _ = fs::remove_dir_all(&wrong_mount_dir);
    let _ = fs::remove_dir_all(&db_dir);
}
