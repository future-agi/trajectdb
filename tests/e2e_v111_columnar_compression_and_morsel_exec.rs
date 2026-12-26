//! End-to-End Test Suite for TrajectDB v1.11.0:
//! **Real Speed, Compression & Scale Parity & Performance**
//!
//! Verifies all 4 engines end-to-end with 100% bit-exact parity, security/TDE guarantees,
//! fuzz/corruption rejection, and real compression/pruning proofs:
//! 1. `BP128` + `Delta-BP128` SIMD vs scalar parity across `0..=64` bit widths, edge cases,
//!    direct compressed `eval_cmp_mask` / `eval_between_mask` / `agg_masked`, fuzz rejection,
//!    and `columnar.rs` transparent auto-selection & roundtrip.
//! 2. `ZDF3` trained Zstd dictionary + `FDBP` frequency-sorted dictionary + `BP128` IDs roundtrip,
//!    point random access, oversized compressed payload rejection, and real compression gain vs LZ4 & plain Zstd.
//! 3. `SubcolumnarAttrStore` (`SHRD01`) bit-exact JSON reconstruction, KMS `KeyRing` zero-plaintext
//!    verification, O(1) zone-map pruning, and direct shredded predicate parity vs naive JSON scan.
//! 4. `.ctseg` multi-segment parallel morsel + direct dict-ID `GROUP BY` + SIMD filters +
//!    compressed `SelectionVector` late-materialization parity (including NULLs, high-cardinality
//!    `DictStr`, and KMS TDE-encrypted segments).
//! 5. `CatalogV3` 100,000-segment (`10B`-span logical scale) build, serialize/deserialize, KMS TDE
//!    roundtrip, `< 256 KiB` root RAM, `< 32 MiB` total RAM, `> 99.9%` pruning, `100%` exact recall,
//!    and `< 25 ms` query plan latency.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use trajectdb::codec::bp128::{
    self, BP128_BLOCK, BP128_MAGIC, Bp128Col, MAX_BP128_ROWS, decode_bp128_i64, decode_bp128_u64,
    decode_delta_bp128_i64, decode_delta_bp128_u64, encode_bp128_i64, encode_bp128_u64,
    encode_delta_bp128_i64, encode_delta_bp128_u64, pack_block_128_u64, pack_block_128_u64_scalar,
    unpack_block_128_u64, unpack_block_128_u64_scalar,
};
use trajectdb::codec::columnar::{
    DecodedF64Col, DecodedStringCol, FDBP_COL_MAGIC, MAX_COL_ROWS, ZDF3_COL_MAGIC,
    ZDF3_DEFAULT_TILE_ROWS, decode_f64_column_compressed, decode_i64_column,
    decode_i64_column_as_u8, decode_string_column, decode_string_column_at_indices,
    decode_string_column_dict, decode_u64_column, decode_u64_column_bp128, decode_u64_column_rle,
    encode_f64_column, encode_i64_column, encode_i64_column_with_profile, encode_string_column,
    encode_string_column_fast_fsst, encode_string_column_freq_dict_bp128,
    encode_string_column_with_profile, encode_string_column_zdf3, encode_u64_column,
    encode_u64_column_bp128, encode_u64_column_delta_bp128, encode_u64_column_fast,
    is_bp128_int_column, is_fdbp_string_column, is_zdf3_string_column, zdf3_dict_raw_len,
};
use trajectdb::codec::compress::CompressionProfile;
use trajectdb::codec::json::JsonValue;
use trajectdb::codec::lz4;
use trajectdb::codec::simd_arch::SimdCmpOp;
use trajectdb::crypto::aead::KeyRing;
use trajectdb::query::morsel::{
    CompressedColumnRef, CompressedFilterPred, DictStrAggTile, IntAggTile, MorselTileGroupBy,
    TileGroupAggState, TileIntKeyCol, TileValueCol, eval_compressed_filters_sel,
    materialize_selected_alp_f64, materialize_selected_bp128_i64, materialize_selected_bp128_u64,
    materialize_selected_str,
};
use trajectdb::storage::attr_shred::{
    AttrPredOp, AttrShredConfig, SHRD01_MAGIC, SubcolumnarAttrStore, eval_json_attr_pred,
};
use trajectdb::storage::catalog_v3::{
    CatalogQueryPred, CatalogV3, DEFAULT_MAX_CACHED_LEAVES, SUPER_BLOCK_SEGMENTS,
    SegmentCatalogInput,
};
use trajectdb::storage::custom_tables::{
    CtColPred, CustomColDef, CustomColType, CustomFastAgg, CustomRow, CustomTableEngine,
    CustomTableSchema, CustomTableStore,
};
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};

fn temp_test_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v111_t1_{tag}_{}_{nanos}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

// ── 1. BP128 + Delta-BP128 SIMD/Scalar Parity, Direct Query & Fuzz Rejection ─────────────────────

#[test]
fn test_1_bp128_and_delta_bp128_exhaustive_parity_direct_exec_and_fuzz() {
    // 1A. All 65 bit widths (0..=64): SIMD pack/unpack == Scalar pack/unpack bit-for-bit.
    let mut rng = 0x517C_C1B7_2722_0A95u64;
    for bw in 0u8..=64 {
        let mask = if bw == 0 {
            0
        } else if bw == 64 {
            u64::MAX
        } else {
            (1u64 << bw) - 1
        };
        let mut block = [0u64; BP128_BLOCK];
        for (i, slot) in block.iter_mut().enumerate() {
            rng = rng
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *slot = match i {
                0 => 0,
                1 => mask,
                2 => mask >> 1,
                3 => 1 & mask,
                _ => rng & mask,
            };
        }
        let pbytes = 16 * (bw as usize);
        let mut p_simd = vec![0u8; pbytes];
        let mut p_scalar = vec![0u8; pbytes];
        pack_block_128_u64(&block, bw, &mut p_simd);
        pack_block_128_u64_scalar(&block, bw, &mut p_scalar);
        assert_eq!(p_simd, p_scalar, "pack SIMD != scalar at bw={bw}");

        let mut u_simd = [0xAAu64; BP128_BLOCK];
        let mut u_scalar = [0x55u64; BP128_BLOCK];
        unpack_block_128_u64(&p_simd, bw, &mut u_simd);
        unpack_block_128_u64_scalar(&p_scalar, bw, &mut u_scalar);
        assert_eq!(u_simd, block, "unpack SIMD mismatch at bw={bw}");
        assert_eq!(u_scalar, block, "unpack scalar mismatch at bw={bw}");
    }

    // 1B. Roundtrip across non-multiples of 128 and extreme edge values (0, u64::MAX, i64::MIN/MAX).
    let edge_u64 = [
        0u64,
        1,
        u64::MAX,
        u64::MAX - 1,
        1u64 << 63,
        (1u64 << 63) - 1,
        42,
        42,
        42,
    ];
    let edge_i64 = [
        i64::MIN,
        i64::MAX,
        i64::MIN + 1,
        i64::MAX - 1,
        -1,
        0,
        1,
        -999_999_999_999,
        999_999_999_999,
    ];
    for len in [0usize, 1, 2, 7, 63, 64, 65, 127, 128, 129, 255, 256, 257, 1_031] {
        let uvals: Vec<u64> = (0..len).map(|i| edge_u64[i % edge_u64.len()]).collect();
        let ivals: Vec<i64> = (0..len).map(|i| edge_i64[i % edge_i64.len()]).collect();

        assert_eq!(decode_bp128_u64(&encode_bp128_u64(&uvals)).unwrap(), uvals);
        assert_eq!(
            decode_delta_bp128_u64(&encode_delta_bp128_u64(&uvals)).unwrap(),
            uvals
        );
        assert_eq!(decode_bp128_i64(&encode_bp128_i64(&ivals)).unwrap(), ivals);
        assert_eq!(
            decode_delta_bp128_i64(&encode_delta_bp128_i64(&ivals)).unwrap(),
            ivals
        );

        // Constant block zero-payload check for len >= 128
        let const_u = vec![777_777u64; len];
        let enc_cu = encode_bp128_u64(&const_u);
        assert_eq!(decode_bp128_u64(&enc_cu).unwrap(), const_u);
        if len >= 256 {
            let col_c = Bp128Col::from_bytes(&enc_cu).unwrap();
            assert!(col_c.blocks().iter().all(|b| b.bit_width == 0 && b.payload_len == 0));
        }
    }

    // 1C. Direct compressed execution parity (eval_cmp_mask, eval_between_mask, agg_masked)
    //     on BOTH FOR-BP128 (u64 & i64) and Delta-BP128 (realistic jittered timestamps & signed series).
    let splitmix64 = |mut z: u64| -> u64 {
        z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };
    let n = 1_547usize; // 12 full 128-row blocks + 11 tail rows
    let ts: Vec<u64> = (0..n as u64)
        .map(|i| {
            let jitter = splitmix64(i) & 0x3F;
            1_760_000_000_000_000_000 + i * 50_000 + jitter
        })
        .collect();
    let enc_ts = encode_delta_bp128_u64(&ts);
    // Delta-FOR packs jitter 0..10 into ~5 bits/row (< 1 byte/row vs 8 bytes/row raw!)
    assert!(
        enc_ts.len() < ts.len() * 2,
        "Delta-BP128 should achieve >4x compression on timestamps, got {}B for {} rows",
        enc_ts.len(),
        n
    );
    let col_ts = Bp128Col::from_bytes(&enc_ts).unwrap();
    let words = n.div_ceil(64);
    let ops = [
        SimdCmpOp::Eq,
        SimdCmpOp::Neq,
        SimdCmpOp::Lt,
        SimdCmpOp::Le,
        SimdCmpOp::Gt,
        SimdCmpOp::Ge,
    ];
    let targets = [0u64, ts[0], ts[300], ts[300] + 1, ts[1000], ts[n - 1], u64::MAX];
    for &t in &targets {
        for op in ops {
            let mut mask = vec![u64::MAX; words];
            let skipped = col_ts.eval_cmp_mask(op, t, &mut mask);
            if t == ts[300] && op == SimdCmpOp::Eq {
                assert!(skipped >= 10, "expected >=10 blocks skipped on point Eq, got {skipped}");
            }
            for (i, &v) in ts.iter().enumerate() {
                let got = ((mask[i / 64] >> (i & 63)) & 1) != 0;
                let exp = match op {
                    SimdCmpOp::Eq => v == t,
                    SimdCmpOp::Neq => v != t,
                    SimdCmpOp::Lt => v < t,
                    SimdCmpOp::Le => v <= t,
                    SimdCmpOp::Gt => v > t,
                    SimdCmpOp::Ge => v >= t,
                };
                assert_eq!(got, exp, "Delta-BP128 u64 cmp mismatch op={op:?} t={t} i={i}");
            }
            let rem = n & 63;
            assert_eq!(mask[words - 1] >> rem, 0, "tail bits must be zero");
        }
    }

    // Range filter + masked aggregation parity
    let lo = ts[400];
    let hi = ts[610];
    let mut range_mask = vec![0u64; words];
    let skipped = col_ts.eval_between_mask(lo, hi, &mut range_mask);
    assert!(skipped >= 9, "expected >=9 blocks skipped on range filter, got {skipped}");
    let (cnt, sum, mn, mx) = col_ts.agg_masked(Some(&range_mask));
    assert_eq!(cnt, 211);
    assert_eq!(mn, lo);
    assert_eq!(mx, hi);
    assert_eq!(sum, ts[400..=610].iter().map(|&v| v as u128).sum::<u128>());
    // Empty range (lo > hi)
    let mut empty_mask = vec![u64::MAX; words];
    col_ts.eval_between_mask(hi + 1, lo, &mut empty_mask);
    assert!(empty_mask.iter().all(|&w| w == 0));
    assert_eq!(col_ts.agg_masked(Some(&empty_mask)), (0, 0, u64::MAX, 0));

    // Signed i64 FOR-BP128 with negative & positive values
    let signed_vals: Vec<i64> = (0..n as i64)
        .map(|i| -50_000 + (i / 128) * 10_000 + ((i * 29) % 200) - 100)
        .collect();
    let col_i64 = Bp128Col::from_bytes(&encode_bp128_i64(&signed_vals)).unwrap();
    for &t in &[i64::MIN, -50_000, -10_000, 0, 25_000, i64::MAX] {
        for op in ops {
            let mut mask = vec![0u64; words];
            col_i64.eval_cmp_mask_i64(op, t, &mut mask);
            for (i, &v) in signed_vals.iter().enumerate() {
                let got = ((mask[i / 64] >> (i & 63)) & 1) != 0;
                let exp = match op {
                    SimdCmpOp::Eq => v == t,
                    SimdCmpOp::Neq => v != t,
                    SimdCmpOp::Lt => v < t,
                    SimdCmpOp::Le => v <= t,
                    SimdCmpOp::Gt => v > t,
                    SimdCmpOp::Ge => v >= t,
                };
                assert_eq!(got, exp, "FOR-BP128 i64 cmp mismatch op={op:?} t={t} i={i}");
            }
        }
    }
    let mut smask = vec![0u64; words];
    col_i64.eval_between_mask_i64(-20_000, 15_000, &mut smask);
    let (scnt, ssum, smn, smx) = col_i64.agg_masked_i64(Some(&smask));
    let mut exp_c = 0u64;
    let mut exp_s = 0i128;
    let mut exp_mn = i64::MAX;
    let mut exp_mx = i64::MIN;
    for &v in &signed_vals {
        if (-20_000..=15_000).contains(&v) {
            exp_c += 1;
            exp_s += v as i128;
            exp_mn = exp_mn.min(v);
            exp_mx = exp_mx.max(v);
        }
    }
    assert_eq!((scnt, ssum, smn, smx), (exp_c, exp_s, exp_mn, exp_mx));

    // 1D. Columnar integration parity (`encode_i64_column`, `encode_u64_column`, `decode_u64_column_rle`, `decode_i64_column_as_u8`).
    let enc_col_ts = encode_u64_column(&ts);
    assert!(is_bp128_int_column(&enc_col_ts), "monotonic timestamps should auto-select BP128");
    assert_eq!(decode_u64_column(&enc_col_ts).unwrap(), ts);
    assert_eq!(decode_u64_column_rle(&enc_col_ts).unwrap().to_dense(), ts);
    assert!(decode_u64_column_bp128(&enc_col_ts).unwrap().is_some());

    let enc_col_fast = encode_u64_column_fast(&ts);
    assert_eq!(decode_u64_column(&enc_col_fast).unwrap(), ts);
    let small_u8: Vec<i64> = (0..512).map(|i| ((i * 7) % 5) as i64).collect();
    let enc_small = encode_i64_column_with_profile(&small_u8, CompressionProfile::Fast);
    assert_eq!(
        decode_i64_column_as_u8(&enc_small).unwrap(),
        small_u8.iter().map(|&v| v as u8).collect::<Vec<u8>>()
    );
    let explicit_bp = encode_u64_column_bp128(&ts);
    let explicit_dbp = encode_u64_column_delta_bp128(&ts);
    assert_eq!(decode_u64_column(&explicit_bp).unwrap(), ts);
    assert_eq!(decode_u64_column(&explicit_dbp).unwrap(), ts);
    assert_eq!(decode_i64_column(&encode_i64_column(&signed_vals)).unwrap(), signed_vals);

    // 1E. Fuzz / corrupt stream rejection.
    assert!(Bp128Col::from_bytes(&[]).is_err());
    assert!(Bp128Col::from_bytes(b"NOPE01234567890123").is_err());
    let mut bad_crc = enc_ts.clone();
    bad_crc[15] ^= 0x01;
    assert!(Bp128Col::from_bytes(&bad_crc).is_err());
    let mut truncated = enc_ts.clone();
    truncated.truncate(enc_ts.len() - 7);
    assert!(Bp128Col::from_bytes(&truncated).is_err());
    let mut trailing = enc_ts.clone();
    trailing.push(0xFF);
    assert!(Bp128Col::from_bytes(&trailing).is_err());
    // Forged header claiming len > MAX_BP128_ROWS with valid CRC32C!
    let mut forged = Vec::new();
    forged.extend_from_slice(BP128_MAGIC);
    forged.push(1);
    forged.push(0);
    forged.extend_from_slice(&((MAX_BP128_ROWS as u32) + 1).to_le_bytes());
    forged.extend_from_slice(&1u32.to_le_bytes());
    let fcrc = trajectdb::crypto::crc32c::crc32c(&forged);
    forged.extend_from_slice(&fcrc.to_le_bytes());
    assert!(Bp128Col::from_bytes(&forged).is_err());
    assert!(!bp128::active_bp128_simd_isa().is_empty());
}

// ── 2. ZDF3 Trained Zstd Dictionary + Frequency-Sorted Dict (`FDBP`) Compression Proof ───────────

#[test]
fn test_2_zdf3_trained_dict_and_freq_sorted_dict_bp128_compression_and_random_access() {
    // 2A. Realistic high-cardinality multi-template ClickBench URL / Agent tool_args column (8,192 rows).
    //     Real web URLs & agent telemetry span 100+ distinct domains/routes/JSON schemas so any single
    //     64-row tile rarely repeats the same route twice, whereas a shared 16–32 KiB trained Zstd
    //     dictionary memorizes all common templates across the column!
    let n = 8_192usize;
    let domains = [
        "api.futureagi.com",
        "telemetry.openai-proxy.internal",
        "gateway.anthropic-enterprise.cloud",
        "search.ecommerce-catalog.example.org",
        "warehouse.snowflake-bridge.prod.net",
        "docs.kubernetes-platform.io",
        "analytics.clickstream-ingest.eu-west.net",
        "registry.ml-artifacts-central.ai",
        "billing.stripe-webhooks.finance.io",
        "checkout.retail-storefront.shop",
        "support.zendesk-knowledgebase.help",
        "code.github-enterprise.dev",
    ];
    let routes = [
        "/v2/workspaces/evaluations/hallucination-rubric/judge/execute",
        "/v1/embeddings/hybrid-dense-sparse/rerank/cross-encoder-large",
        "/api/internal/sql-planner/logical-optimize/cost-based-join-order",
        "/catalog/electronics/laptops/workstations/compare-specifications",
        "/pipelines/streaming/kafka-consumer/partition-offset-checkpoint",
        "/agents/orchestrator/multi-turn/tool-invocation/sandbox-python",
        "/observability/otel/v1/traces/batch-ingest/protobuf-zstd",
        "/retrieval/vector-index/hnsw-ef-search/filtered-metadata-lookup",
        "/compliance/pii-redaction/presidio-ner/audit-trail-verification",
        "/deployments/canary-rollout/traffic-split/latency-slo-monitor",
        "/billing/usage-metering/token-attribution/cost-center-rollup",
        "/security/kms-envelope/key-rotation/aead-ciphertext-reencrypt",
        "/browser/playwright-worker/dom-accessibility-tree/snapshot-diff",
        "/memory/knowledge-graph/entity-resolution/temporal-fact-merge",
        "/prompts/template-registry/version-pinning/ab-experiment-eval",
        "/guardrails/jailbreak-classifier/policy-enforcement/block-action",
    ];
    let payloads = [
        r#"{"tool":"vector_hybrid_search_v2","top_k":20,"ef_search":128,"metric":"cosine","filter_mode":"pre"}"#,
        r#"{"tool":"code_interpreter_sandbox","runtime":"python3.12","timeout_ms":15000,"memory_mb":512}"#,
        r#"{"tool":"sql_warehouse_query_planner","dialect":"duckdb","max_scan_rows":5000000,"pushdown":true}"#,
        r#"{"tool":"browser_dom_snapshot_extractor","viewport":"1440x900","wait_until":"networkidle"}"#,
        r#"{"tool":"eval_rubric_hallucination_judge","model":"claude-3-7-sonnet","temperature":0.0}"#,
        r#"{"tool":"document_chunk_reranker_cross_encoder","batch_size":32,"normalize_scores":true}"#,
        r#"{"tool":"memory_graph_traversal_agent","max_hops":3,"decay_half_life_days":14}"#,
        r#"{"tool":"git_diff_patch_verifier","run_clippy":true,"deny_warnings":true,"locked":true}"#,
    ];
    let urls: Vec<String> = (0..n)
        .map(|i| {
            let h = (i as u64)
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(0x9E37_79B9_7F4A_7C15);
            let dom = domains[(h as usize) % domains.len()];
            let route = routes[((h >> 12) as usize) % routes.len()];
            let body = payloads[((h >> 24) as usize) % payloads.len()];
            format!(
                "https://{dom}{route}?req={:010x}&tenant=org_{:02}&body={body}",
                h & 0xFF_FFFF_FFFF,
                (h >> 40) % 40
            )
        })
        .collect();

    let zdf3 = encode_string_column_zdf3(&urls, ZDF3_DEFAULT_TILE_ROWS, 3).unwrap();
    assert!(is_zdf3_string_column(&zdf3));
    let dict_sz = zdf3_dict_raw_len(&zdf3).expect("valid ZDF3 header");
    assert!(
        dict_sz >= 4 * 1024,
        "ZDF3 should retain a trained dictionary on multi-template URLs, got dict_raw_len={dict_sz}"
    );
    assert_eq!(decode_string_column(&zdf3).unwrap(), urls);

    // Random-access point read via `decode_string_column_at_indices` (touches only matching tiles!)
    let idxs = vec![0, 17, 255, 256, 1_024, 3_999, n - 1];
    let picked = decode_string_column_at_indices(&zdf3, &idxs).unwrap();
    for (&idx, got) in idxs.iter().zip(picked.iter()) {
        assert_eq!(got, &urls[idx], "ZDF3 random-access mismatch at row {idx}");
    }

    // Compare against whole-column LZ4, tiled LZ4, AND plain per-tile Zstd (without trained dictionary)!
    let mut raw_direct = Vec::new();
    for s in &urls {
        trajectdb::codec::varint::encode_u64(s.len() as u64, &mut raw_direct);
        raw_direct.extend_from_slice(s.as_bytes());
    }
    let lz4_bytes = lz4::compress(&raw_direct);
    // Plain per-tile Zstd & tiled LZ4 (same 64-row random-access tiles, NO trained dictionary)
    let mut plain_tiled_zstd = 0usize;
    let mut plain_tiled_lz4 = 0usize;
    for chunk in urls.chunks(ZDF3_DEFAULT_TILE_ROWS) {
        let mut tb = Vec::new();
        for s in chunk {
            trajectdb::codec::varint::encode_u64(s.len() as u64, &mut tb);
            tb.extend_from_slice(s.as_bytes());
        }
        plain_tiled_zstd += zstd::bulk::compress(&tb, 3).unwrap().len();
        plain_tiled_lz4 += lz4::compress(&tb).len();
    }
    assert!(
        zdf3.len() < lz4_bytes.len() && zdf3.len() * 2 < plain_tiled_lz4,
        "ZDF3 ({}B) must strictly beat untiled LZ4 ({}B) and achieve >2x vs tiled LZ4 ({}B)",
        zdf3.len(),
        lz4_bytes.len(),
        plain_tiled_lz4
    );
    assert!(
        zdf3.len() * 100 <= plain_tiled_zstd * 85,
        "ZDF3 with trained dict ({}B, dict={}B) must beat plain tiled Zstd ({}B) by >=15%",
        zdf3.len(),
        dict_sz,
        plain_tiled_zstd
    );

    // Auto-selection in `encode_string_column` roundtrips bit-exact
    let auto_enc = encode_string_column(&urls);
    assert_eq!(decode_string_column(&auto_enc).unwrap(), urls);
    assert_eq!(decode_string_column_at_indices(&auto_enc, &idxs).unwrap(), picked);

    // 2B. Frequency-sorted dictionary + BP128 IDs (`FDBP`) on Zipfian skewed categorical strings
    let mut skewed: Vec<String> = Vec::with_capacity(8_192);
    for i in 0..8_192usize {
        // 92% of rows hit top 4 hot models; 8% hit 500 rare fine-tuned models -> BP128 crushes fixed width!
        let s = if i % 16 != 0 {
            match i % 4 {
                0 => "claude-3-7-sonnet-20250219".to_string(),
                1 => "gpt-4o-2024-11-20".to_string(),
                2 => "gemini-2.5-pro-preview".to_string(),
                _ => "deepseek-r1-distill-70b".to_string(),
            }
        } else {
            format!("ft-org-model-checkpoint-{:04}", (i / 16) % 500)
        };
        skewed.push(s);
    }
    let fdbp = encode_string_column_freq_dict_bp128(&skewed);
    assert!(is_fdbp_string_column(&fdbp));
    let dec_dict = decode_string_column_dict(&fdbp).unwrap();
    match &dec_dict {
        DecodedStringCol::Dict { dict, ids } => {
            assert_eq!(ids.len(), skewed.len());
            // Top 4 most frequent strings MUST have received the smallest IDs `0..4`!
            let top4: HashSet<&str> = dict.iter().take(4).map(|s| s.as_str()).collect();
            assert!(top4.contains("claude-3-7-sonnet-20250219"));
            assert!(top4.contains("gpt-4o-2024-11-20"));
            assert!(top4.contains("gemini-2.5-pro-preview"));
            assert!(top4.contains("deepseek-r1-distill-70b"));
        }
        other => panic!("FDBP must decode as DecodedStringCol::Dict, got {:?}", std::mem::discriminant(other)),
    }
    assert_eq!(decode_string_column(&fdbp).unwrap(), skewed);
    let fdbp_idxs = vec![0, 15, 16, 128, 1024, 8_191];
    let fdbp_picked = decode_string_column_at_indices(&fdbp, &fdbp_idxs).unwrap();
    for (&idx, got) in fdbp_idxs.iter().zip(fdbp_picked.iter()) {
        assert_eq!(got, &skewed[idx]);
    }
    let auto_skew = encode_string_column_with_profile(&skewed, CompressionProfile::Fast);
    assert_eq!(decode_string_column(&auto_skew).unwrap(), skewed);
    let fast_fsst = encode_string_column_fast_fsst(&skewed);
    assert_eq!(decode_string_column(&fast_fsst).unwrap(), skewed);

    // 2C. Corrupt & oversized compressed payload `ZDF3` / `FDBP` rejection.
    let mut bad_zdf3 = zdf3.clone();
    bad_zdf3[30] ^= 0x80;
    assert!(decode_string_column(&bad_zdf3).is_err());

    let mut forged_zdf3 = Vec::new();
    forged_zdf3.extend_from_slice(ZDF3_COL_MAGIC);
    forged_zdf3.push(1);
    forged_zdf3.extend_from_slice(&((MAX_COL_ROWS as u32) + 1).to_le_bytes());
    forged_zdf3.extend_from_slice(&256u32.to_le_bytes());
    forged_zdf3.extend_from_slice(&1u32.to_le_bytes());
    forged_zdf3.extend_from_slice(&0u32.to_le_bytes());
    forged_zdf3.extend_from_slice(&0u32.to_le_bytes());
    let zcrc = trajectdb::crypto::crc32c::crc32c(&forged_zdf3);
    forged_zdf3.extend_from_slice(&zcrc.to_le_bytes());
    assert!(decode_string_column(&forged_zdf3).is_err());

    let mut bad_fdbp = fdbp.clone();
    bad_fdbp[20] ^= 0x40;
    assert!(decode_string_column(&bad_fdbp).is_err());
    assert!(decode_string_column(FDBP_COL_MAGIC).is_err());
}

// ── 3. SubcolumnarAttrStore (`SHRD01`) Lossless Parity, KMS TDE Zero-Plaintext & Pruning ─────────

#[test]
fn test_3_subcolumnar_attr_store_lossless_kms_tde_zonemaps_and_predicate_parity() {
    let n = 2_048usize;
    let mut rows: Vec<BTreeMap<String, JsonValue>> = Vec::with_capacity(n);
    let models = [
        "claude-3-7-sonnet",
        "gpt-4o",
        "gemini-2.5-pro",
        "llama-3.3-70b",
    ];
    let regions = ["us-east-1", "us-west-2", "eu-central-1", "ap-northeast-1"];

    for i in 0..n {
        let mut m = BTreeMap::new();
        // Hot promoted keys across all 4 native typed streams (Int64, Float64, Bool, String)
        m.insert("llm.tokens_in".into(), JsonValue::Int(100 + ((i * 17) % 4_000) as i64));
        m.insert("llm.tokens_out".into(), JsonValue::Int(20 + ((i * 13) % 1_200) as i64));
        m.insert("llm.cost_usd".into(), JsonValue::Float(((i % 200) as f64) * 0.0005));
        m.insert("llm.cache_hit".into(), JsonValue::Bool(i.is_multiple_of(4)));
        m.insert("llm.model".into(), JsonValue::String(models[i % models.len()].into()));
        if !i.is_multiple_of(5) {
            // 80% presence (>10% threshold) -> shredded with partial presence bitmap!
            m.insert("cloud.region".into(), JsonValue::String(regions[i % regions.len()].into()));
        }
        // Rare sparse key (< 3% presence -> stays in residual JSON!)
        if i.is_multiple_of(41) {
            m.insert("debug.secret_canary".into(), JsonValue::String(format!("SECRET_CANARY_{i}")));
        }
        // Nested object & array + explicit Null -> preserved losslessly in residual JSON!
        if i.is_multiple_of(37) {
            let mut nested = BTreeMap::new();
            nested.insert("attempt".into(), JsonValue::Int((i % 5) as i64));
            nested.insert("ok".into(), JsonValue::Bool(true));
            m.insert("retry.meta".into(), JsonValue::Object(nested));
            m.insert(
                "tool.tags".into(),
                JsonValue::Array(vec![JsonValue::String("rag".into()), JsonValue::Int(i as i64)]),
            );
            m.insert("optional.explicit_null".into(), JsonValue::Null);
        }
        // Mixed-type overflow on a shredded column (`llm.tokens_in` is String on row 19!)
        if i == 19 {
            m.insert("llm.tokens_in".into(), JsonValue::String("overflow_string".into()));
        }
        rows.push(m);
    }

    let store = SubcolumnarAttrStore::build(&rows, &AttrShredConfig::default()).unwrap();
    assert_eq!(store.row_count(), n);
    assert_eq!(store.shredded_col_count(), 6);
    assert!(store.zone_map_for("llm.tokens_in").unwrap().has_residual_overflow);
    assert!(!store.zone_map_for("llm.cost_usd").unwrap().has_residual_overflow);
    assert!(store.zone_map_for("debug.secret_canary").is_none());

    // Plaintext SHRD01 roundtrip + 100% lossless bit-exact reconstruction
    let plain_bytes = store.to_bytes(None).unwrap();
    assert!(plain_bytes.starts_with(SHRD01_MAGIC));
    let reloaded = SubcolumnarAttrStore::from_bytes(&plain_bytes, None).unwrap();
    assert_eq!(reloaded.reconstruct_all().unwrap(), rows);
    for idx in [0, 1, 19, 37, 41, 1024, n - 1] {
        assert_eq!(reloaded.reconstruct_row(idx).unwrap(), rows[idx]);
    }

    // Compression ratio proof vs raw Zstd-compressed JSON lines!
    let mut raw_jsonl = Vec::new();
    for m in &rows {
        raw_jsonl.extend_from_slice(JsonValue::Object(m.clone()).to_canonical_string().as_bytes());
        raw_jsonl.push(b'\n');
    }
    let jsonl_zstd = zstd::bulk::compress(&raw_jsonl, 3).unwrap();
    assert!(
        plain_bytes.len() < jsonl_zstd.len(),
        "SHRD01 ({}B) should compress smaller than raw JSONL+Zstd ({}B)",
        plain_bytes.len(),
        jsonl_zstd.len()
    );

    // KMS TDE encryption + ZERO plaintext leakage verification!
    let kr = KeyRing::new(1, [0xA5u8; 32]);
    let wrong_kr = KeyRing::new(1, [0x5Au8; 32]);
    let enc_bytes = store.to_bytes(Some(&kr)).unwrap();
    assert!(enc_bytes.starts_with(SHRD01_MAGIC));
    for needle in [
        b"claude-3-7-sonnet".as_slice(),
        b"SECRET_CANARY_".as_slice(),
        b"llm.tokens_in".as_slice(),
        b"overflow_string".as_slice(),
    ] {
        assert!(
            !enc_bytes.windows(needle.len()).any(|w| w == needle),
            "plaintext leaked inside KMS-encrypted SHRD01 bytes!"
        );
    }
    assert!(SubcolumnarAttrStore::from_bytes(&enc_bytes, None).is_err());
    assert!(SubcolumnarAttrStore::from_bytes(&enc_bytes, Some(&wrong_kr)).is_err());
    let mut tampered = enc_bytes.clone();
    tampered[20] ^= 0x01;
    assert!(SubcolumnarAttrStore::from_bytes(&tampered, Some(&kr)).is_err());
    let dec_tde = SubcolumnarAttrStore::from_bytes(&enc_bytes, Some(&kr)).unwrap();
    assert_eq!(dec_tde.reconstruct_all().unwrap(), rows);

    // O(1) zone-map pruning verification
    assert!(!dec_tde.may_match_predicate("llm.cost_usd", AttrPredOp::Gt, &JsonValue::Float(5.0)));
    assert!(!dec_tde.may_match_predicate("llm.cost_usd", AttrPredOp::Lt, &JsonValue::Float(0.0)));
    assert!(!dec_tde.may_match_predicate("llm.tokens_out", AttrPredOp::Gt, &JsonValue::Int(50_000)));
    assert!(!dec_tde.may_match_predicate(
        "cloud.region",
        AttrPredOp::Eq,
        &JsonValue::String("zz-nonexistent".into())
    ));

    // Exhaustive predicate parity vs naive JSON scan across shredded, overflow, and residual keys!
    let predicates: Vec<(&str, AttrPredOp, JsonValue)> = vec![
        ("llm.tokens_in", AttrPredOp::Ge, JsonValue::Int(3_500)),
        ("llm.tokens_in", AttrPredOp::Eq, JsonValue::String("overflow_string".into())),
        ("llm.tokens_out", AttrPredOp::Lt, JsonValue::Int(100)),
        ("llm.cost_usd", AttrPredOp::Ge, JsonValue::Float(0.08)),
        ("llm.cost_usd", AttrPredOp::Eq, JsonValue::Float(0.025)),
        ("llm.cache_hit", AttrPredOp::Eq, JsonValue::Bool(true)),
        ("llm.cache_hit", AttrPredOp::Eq, JsonValue::Bool(false)),
        ("llm.model", AttrPredOp::Eq, JsonValue::String("claude-3-7-sonnet".into())),
        ("llm.model", AttrPredOp::Neq, JsonValue::String("gpt-4o".into())),
        ("cloud.region", AttrPredOp::StartsWith, JsonValue::String("us-".into())),
        ("cloud.region", AttrPredOp::Contains, JsonValue::String("central".into())),
        ("cloud.region", AttrPredOp::IsPresent, JsonValue::Null),
        ("debug.secret_canary", AttrPredOp::Eq, JsonValue::String("SECRET_CANARY_41".into())),
        ("debug.secret_canary", AttrPredOp::StartsWith, JsonValue::String("SECRET_".into())),
    ];
    for (k, op, val) in predicates {
        let got = dec_tde.eval_attr_predicate(k, op, &val).unwrap();
        let expected: Vec<u32> = rows
            .iter()
            .enumerate()
            .filter_map(|(r, m)| {
                m.get(k)
                    .is_some_and(|rv| eval_json_attr_pred(rv, op, &val))
                    .then_some(r as u32)
            })
            .collect();
        assert_eq!(got, expected, "predicate parity mismatch for ({k}, {op:?}, {val:?})");
    }
}

// ── 4. `.ctseg` Parallel Morsel + Direct Dict-ID GROUP BY + Late-Materialization Parity ──────────

#[test]
fn test_4_ctseg_parallel_morsel_direct_dict_groupby_tde_and_late_materialization() {
    // 4A. Direct compressed `SelectionVector` + `MorselTileGroupBy` parity across 4 tiles (65,536 rows)
    let tile_rows = 16_384usize;
    let num_tiles = 4usize;
    let mut bp_ts_tiles: Vec<Bp128Col> = Vec::with_capacity(num_tiles);
    let mut bp_uid_tiles: Vec<Bp128Col> = Vec::with_capacity(num_tiles);
    let mut alp_cost_tiles: Vec<DecodedF64Col> = Vec::with_capacity(num_tiles);
    let mut str_cat_tiles: Vec<DecodedStringCol> = Vec::with_capacity(num_tiles);
    let mut key_nulls_tiles: Vec<Vec<u64>> = Vec::with_capacity(num_tiles);
    let mut val_nulls_tiles: Vec<Vec<u64>> = Vec::with_capacity(num_tiles);
    let mut raw_rows: Vec<(u64, i64, f64, String, bool, bool)> = Vec::with_capacity(tile_rows * num_tiles);

    for t in 0..num_tiles {
        let mut ts_v = Vec::with_capacity(tile_rows);
        let mut uid_v = Vec::with_capacity(tile_rows);
        let mut cost_v = Vec::with_capacity(tile_rows);
        let mut cat_v = Vec::with_capacity(tile_rows);
        let words = tile_rows.div_ceil(64);
        let mut kn = vec![0u64; words];
        let mut vn = vec![0u64; words];

        for r in 0..tile_rows {
            let g = t * tile_rows + r;
            let h = (g as u64)
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let ts = 1_760_000_000_000u64 + (g as u64) * 100 + ((h >> 58) & 0x07);
            let uid = ((h >> 32) % 3_500) as i64 - 500;
            // Exact 4-decimal IEEE-754 USD cost (`(k as f64) / 10_000.0`, identical to SQL/JSON decimal parsing)
            let cost = (((h >> 20) % 50_000) as f64) / 10_000.0;
            let cat = format!("service_group_{:04}", (g * 13) % 250);
            let k_null = g.is_multiple_of(97);
            let v_null = g.is_multiple_of(53);
            if k_null {
                kn[r >> 6] |= 1u64 << (r & 63);
            }
            if v_null {
                vn[r >> 6] |= 1u64 << (r & 63);
            }
            ts_v.push(ts);
            uid_v.push(uid);
            cost_v.push(cost);
            cat_v.push(cat.clone());
            raw_rows.push((ts, uid, cost, cat, k_null, v_null));
        }

        bp_ts_tiles.push(Bp128Col::from_bytes(&encode_delta_bp128_u64(&ts_v)).unwrap());
        bp_uid_tiles.push(Bp128Col::from_bytes(&encode_bp128_i64(&uid_v)).unwrap());
        let dec_f = decode_f64_column_compressed(&encode_f64_column(&cost_v)).unwrap();
        assert!(dec_f.is_alp());
        alp_cost_tiles.push(dec_f);
        let dec_s = decode_string_column_dict(&encode_string_column_freq_dict_bp128(&cat_v)).unwrap();
        assert!(matches!(dec_s, DecodedStringCol::Dict { .. }));
        str_cat_tiles.push(dec_s);
        key_nulls_tiles.push(kn);
        val_nulls_tiles.push(vn);
    }

    // Evaluate compressed filters into per-tile `SelectionVector`s + verify late materialization!
    let ts_lo = 1_760_000_500_000u64;
    let ts_hi = 1_760_005_500_000u64;
    let cost_min = 2.50f64;
    let mut sels = Vec::with_capacity(num_tiles);
    for t in 0..num_tiles {
        let c_ts = CompressedColumnRef::Bp128U64(&bp_ts_tiles[t]);
        let c_cost = CompressedColumnRef::F64(&alp_cost_tiles[t]);
        let c_cat = CompressedColumnRef::Str(&str_cat_tiles[t]);
        let p_ts = CompressedFilterPred::U64Between { lo: ts_lo, hi: ts_hi };
        let p_cost = CompressedFilterPred::F64Cmp {
            op: SimdCmpOp::Ge,
            target: cost_min,
        };
        let p_cat = CompressedFilterPred::StrStartsWith {
            prefix: "service_group_0",
            negated: false,
        };
        let sel = eval_compressed_filters_sel(
            tile_rows,
            &[(&c_ts, &p_ts), (&c_cost, &p_cost), (&c_cat, &p_cat)],
        );

        // Verify late-materialized projected values match brute-force exact!
        let mat_ts = materialize_selected_bp128_u64(&bp_ts_tiles[t], &sel);
        let mat_uid = materialize_selected_bp128_i64(&bp_uid_tiles[t], &sel);
        let mat_cost = match &alp_cost_tiles[t] {
            DecodedF64Col::Alp(a) => materialize_selected_alp_f64(a, &sel),
            _ => unreachable!(),
        };
        let mat_str = materialize_selected_str(&str_cat_tiles[t], &sel);
        for (k, &r_u32) in sel.as_slice().iter().enumerate() {
            let g = t * tile_rows + r_u32 as usize;
            assert_eq!(mat_ts[k], raw_rows[g].0);
            assert_eq!(mat_uid[k], raw_rows[g].1);
            assert_eq!(mat_cost[k].to_bits(), raw_rows[g].2.to_bits());
            assert_eq!(mat_str[k], raw_rows[g].3);
        }
        sels.push(sel);
    }

    // Parallel `MorselTileGroupBy::group_by_dict_str_tiles` vs brute-force oracle!
    let dict_tiles: Vec<DictStrAggTile<'_>> = (0..num_tiles)
        .map(|t| DictStrAggTile {
            keys: &str_cat_tiles[t],
            values: match &alp_cost_tiles[t] {
                DecodedF64Col::Alp(a) => TileValueCol::AlpF64(a),
                DecodedF64Col::Dense(v) => TileValueCol::DenseF64(v),
            },
            key_nulls: Some(&key_nulls_tiles[t]),
            val_nulls: Some(&val_nulls_tiles[t]),
            selection: Some(sels[t].as_slice()),
        })
        .collect();
    let got_dict_gb = MorselTileGroupBy::group_by_dict_str_tiles(&dict_tiles, 4, true);

    let mut exp_dict_gb: HashMap<Option<String>, TileGroupAggState> = HashMap::new();
    let mut exp_int_gb: HashMap<Option<i64>, TileGroupAggState> = HashMap::new();
    for &(ts, uid, cost, ref cat, k_null, v_null) in &raw_rows {
        if ts >= ts_lo && ts <= ts_hi && cost >= cost_min && cat.starts_with("service_group_0") {
            let v_opt = if v_null { None } else { Some(cost) };
            let sk = if k_null { None } else { Some(cat.clone()) };
            exp_dict_gb
                .entry(sk)
                .or_insert_with(TileGroupAggState::empty)
                .add_row(v_opt);
            let ik = if k_null { None } else { Some(uid) };
            exp_int_gb
                .entry(ik)
                .or_insert_with(TileGroupAggState::empty)
                .add_row(v_opt);
        }
    }
    assert_eq!(got_dict_gb.len(), exp_dict_gb.len());
    for (k, st) in got_dict_gb {
        let exp = exp_dict_gb[&k];
        assert_eq!(st.row_count, exp.row_count);
        assert_eq!(st.val_count, exp.val_count);
        assert!((st.sum - exp.sum).abs() <= 1e-9 * exp.sum.abs().max(1.0));
        if exp.val_count > 0 {
            assert_eq!(st.min.to_bits(), exp.min.to_bits());
            assert_eq!(st.max.to_bits(), exp.max.to_bits());
        }
    }

    // Parallel `MorselTileGroupBy::group_by_i64_tiles` (directly over compressed `Bp128Col`!)
    let int_tiles: Vec<IntAggTile<'_>> = (0..num_tiles)
        .map(|t| IntAggTile {
            keys: TileIntKeyCol::Bp128I64(&bp_uid_tiles[t]),
            values: match &alp_cost_tiles[t] {
                DecodedF64Col::Alp(a) => TileValueCol::AlpF64(a),
                DecodedF64Col::Dense(v) => TileValueCol::DenseF64(v),
            },
            key_nulls: Some(&key_nulls_tiles[t]),
            val_nulls: Some(&val_nulls_tiles[t]),
            selection: Some(sels[t].as_slice()),
        })
        .collect();
    let got_int_gb = MorselTileGroupBy::group_by_i64_tiles(&int_tiles, 4, true);
    assert_eq!(got_int_gb.len(), exp_int_gb.len());
    for (k, st) in got_int_gb {
        let exp = exp_int_gb[&k];
        assert_eq!(st.row_count, exp.row_count);
        assert_eq!(st.val_count, exp.val_count);
        assert!((st.sum - exp.sum).abs() <= 1e-9 * exp.sum.abs().max(1.0));
    }

    // 4B. Full `.ctseg` multi-segment + TDE-encrypted table parity (including high-cardinality
    //     `DictStr` > 2,500 entries triggering `Mode 1DictHash`, NULLs, and SIMD Float64/Int64 filters!)
    for use_tde in [false, true] {
        let dir = temp_test_dir(if use_tde { "ctseg_tde" } else { "ctseg_plain" });
        let kr = use_tde.then(|| KeyRing::new(1, [0x77u8; 32]));
        let store = CustomTableStore::open_with_keyring(&dir, kr)
            .unwrap()
            .with_memtable_max_rows(20_000); // forces 4 segments for 80,000 rows!

        let schema = CustomTableSchema::new(
            "events_analytics",
            vec![
                CustomColDef::new("id", CustomColType::Int64),
                CustomColDef::new("region", CustomColType::Nullable(Box::new(CustomColType::String))),
                CustomColDef::new("endpoint", CustomColType::Nullable(Box::new(CustomColType::String))),
                CustomColDef::new("latency_ms", CustomColType::Int64),
                CustomColDef::new("cost_usd", CustomColType::Float64),
            ],
            CustomTableEngine::MergeTree,
            vec!["id".into()],
        );
        store.create_table(schema, false).unwrap();

        let total_rows = 80_000usize;
        let mut batch = Vec::with_capacity(20_000);
        let mut oracle_low: HashMap<Option<String>, (i64, f64)> = HashMap::new();
        let mut oracle_hi: HashMap<Option<String>, i64> = HashMap::new();

        for i in 0..total_rows {
            let region = if i.is_multiple_of(29) {
                None
            } else {
                Some(format!("reg_{}", i % 8))
            };
            // 3,000 distinct endpoints -> triggers `Mode 1DictHash` (`dict.len() > 2048`)!
            let endpoint = if i.is_multiple_of(43) {
                None
            } else {
                Some(format!("/api/v2/ep_{:04}", (i * 17) % 3_000))
            };
            let latency = ((i * 23) % 500) as i64;
            let cost = ((i % 100) as f64) * 0.01;

            let mut row: CustomRow = BTreeMap::new();
            row.insert("id".into(), JsonValue::Int(i as i64));
            row.insert(
                "region".into(),
                region.clone().map_or(JsonValue::Null, JsonValue::String),
            );
            row.insert(
                "endpoint".into(),
                endpoint.clone().map_or(JsonValue::Null, JsonValue::String),
            );
            row.insert("latency_ms".into(), JsonValue::Int(latency));
            row.insert("cost_usd".into(), JsonValue::Float(cost));
            batch.push(row);

            if latency >= 150 && cost >= 0.25 {
                let e = oracle_low.entry(region).or_insert((0, 0.0));
                e.0 += 1;
                e.1 += cost;
                *oracle_hi.entry(endpoint).or_insert(0) += 1;
            }

            if batch.len() == 20_000 {
                store.insert_rows("events_analytics", std::mem::take(&mut batch)).unwrap();
                store.flush_table("events_analytics").unwrap();
            }
        }
        assert!(store.list_parts(Some("events_analytics")).len() >= 4);

        let preds = vec![
            CtColPred::GteNum("latency_ms".into(), 150.0),
            CtColPred::GteNum("cost_usd".into(), 0.25),
        ];

        // Query 1: Low-cardinality DictStr GROUP BY across 4 segments (parallel work-stealing!)
        let res_low = store
            .aggregate_columnar_fast_multi(
                "events_analytics",
                false,
                &preds,
                &["region".into()],
                &[CustomFastAgg::CountStar, CustomFastAgg::SumCol("cost_usd".into())],
            )
            .unwrap()
            .expect("fast columnar multi-segment agg should trigger");
        assert_eq!(res_low.len(), oracle_low.len());
        for (gk, vals) in res_low {
            let k = match &gk[0] {
                JsonValue::Null => None,
                JsonValue::String(s) => Some(s.clone()),
                other => panic!("unexpected key {other:?}"),
            };
            let (exp_c, exp_s) = oracle_low[&k];
            assert_eq!(vals[0], JsonValue::Int(exp_c), "tde={use_tde} count mismatch for {k:?}");
            let got_s = vals[1].as_f64().unwrap();
            assert!((got_s - exp_s).abs() <= 1e-6 * exp_s.abs().max(1.0));
        }

        // Query 2: High-cardinality DictStr (`dict.len() = 3000 > 2048`, `Mode 1DictHash`) across 4 segments!
        let res_hi = store
            .aggregate_columnar_fast_multi(
                "events_analytics",
                false,
                &preds,
                &["endpoint".into()],
                &[CustomFastAgg::CountStar],
            )
            .unwrap()
            .expect("high-card DictStr fast agg should trigger");
        assert_eq!(res_hi.len(), oracle_hi.len());
        for (gk, vals) in res_hi {
            let k = match &gk[0] {
                JsonValue::Null => None,
                JsonValue::String(s) => Some(s.clone()),
                other => panic!("unexpected key {other:?}"),
            };
            assert_eq!(vals[0], JsonValue::Int(oracle_hi[&k]));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}

// ── 5. CatalogV3 100,000-Segment (10B-Span) Scale, RAM Budget, KMS TDE & <25ms Pruning ───────────

#[test]
fn test_5_catalog_v3_100k_segments_10b_spans_tde_ram_and_pruning() {
    let total_segs = 100_000usize; // 100,000 segments × 100,000 spans/seg = 10,000,000,000 (10B spans!)
    let mut inputs = Vec::with_capacity(total_segs);
    let base_ns = 1_700_000_000_000_000_000u64;
    let seg_dur_ns = 1_000_000_000u64; // 1s per segment

    for i in 0..total_segs as u64 {
        let t_start = base_ns + i * seg_dur_ns;
        inputs.push(SegmentCatalogInput {
            segment_id: i + 1,
            object_key: format!("s3/prod/seg_{i:06}.tseg"),
            min_start_ns: t_start,
            max_start_ns: t_start + seg_dur_ns - 1,
            row_count: 100_000,
            byte_size: 4_194_304,
            tenants: vec![format!("tenant_{:04}", i / 200)],
            projects: vec![format!("proj_{:03}", i % 128)],
            models: vec![match i % 4 {
                0 => "claude-3-7-sonnet".into(),
                1 => "gpt-4o".into(),
                2 => "gemini-2.5-pro".into(),
                _ => "deepseek-r1".into(),
            }],
            trace_ids: vec![format!("trace_uniq_{i:06}")],
        });
    }

    // 5A. Build & mount plaintext 100,000-segment CatalogV3
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let built = CatalogV3::build_and_store(
        Arc::clone(&store),
        "cluster-us-east",
        42,
        &inputs,
        None,
        DEFAULT_MAX_CACHED_LEAVES,
    )
    .unwrap();
    assert_eq!(built.root().total_segments, 100_000);
    assert_eq!(built.root().total_rows, 10_000_000_000u64); // 10B spans!
    assert_eq!(
        built.root().super_blocks.len(),
        total_segs.div_ceil(SUPER_BLOCK_SEGMENTS)
    );

    let mounted = CatalogV3::open(
        Arc::clone(&store),
        built.root_key(),
        None,
        DEFAULT_MAX_CACHED_LEAVES,
    )
    .unwrap();
    assert_eq!(mounted.cached_leaf_count(), 0);
    let root_ram = mounted.root_ram_bytes();
    assert!(
        root_ram < 256 * 1024,
        "Root manifest RAM for 100K segments must be < 256 KiB, got {root_ram} bytes"
    );

    // 5B. Selective point + time-window + tenant query across 100,000 segments!
    let target_seg_idx = 73_421u64;
    let pred = CatalogQueryPred {
        min_start_ns: Some(base_ns + (target_seg_idx - 5) * seg_dur_ns),
        max_start_ns: Some(base_ns + (target_seg_idx + 5) * seg_dur_ns),
        tenant_id: Some(format!("tenant_{:04}", target_seg_idx / 200)),
        trace_id: Some(format!("trace_uniq_{target_seg_idx:06}")),
        ..Default::default()
    };

    let t0 = Instant::now();
    let res = mounted.prune_for_query(&pred).unwrap();
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    // 100% exact recall check!
    assert!(
        res.matched_segments
            .iter()
            .any(|s| s.segment_id == target_seg_idx + 1),
        "100% recall violated: target segment {} missing!",
        target_seg_idx + 1
    );
    assert_eq!(res.matched_segments.len(), 1, "exact trace filter should isolate 1 segment");
    let pruned_pct = (res.segments_pruned as f64) * 100.0 / (res.total_segments as f64);
    assert!(
        pruned_pct > 99.9,
        "expected > 99.9% segments pruned, got {pruned_pct:.4}%"
    );
    assert!(
        res.super_blocks_pruned >= 96,
        "expected >=96/98 super-blocks pruned at Level 1, got {}",
        res.super_blocks_pruned
    );
    let prune_budget_ms = if cfg!(debug_assertions) { 250.0 } else { 25.0 };
    assert!(
        elapsed_ms < prune_budget_ms,
        "100K-segment CatalogV3 prune took {elapsed_ms:.2} ms (budget < {prune_budget_ms:.0} ms)"
    );
    assert!(
        mounted.total_ram_bytes() < 32 * 1024 * 1024,
        "total RAM {} bytes must stay < 32 MiB",
        mounted.total_ram_bytes()
    );

    // Warm LRU cache check on repeated query
    let res_warm = mounted.prune_for_query(&pred).unwrap();
    assert_eq!(res_warm.leaf_blocks_loaded, 0);
    assert_eq!(res_warm.leaf_cache_hits, 1);
    assert_eq!(res_warm.matched_segments, res.matched_segments);

    // 5C. KMS TDE encrypted CatalogV3 roundtrip + zero-plaintext verification (5,000 segments)
    let tde_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let kr = KeyRing::new(1, [0x99u8; 32]);
    let wrong_kr = KeyRing::new(1, [0x11u8; 32]);
    let tde_inputs = &inputs[..5_000];
    let tde_built = CatalogV3::build_and_store(
        Arc::clone(&tde_store),
        "secure-tenant",
        99,
        tde_inputs,
        Some(kr.clone()),
        8,
    )
    .unwrap();

    // Verify ZERO plaintext leakage in root manifest & leaf block bytes!
    let root_raw = tde_store.get(tde_built.root_key()).unwrap();
    assert!(!root_raw.windows(b"seg_0000".len()).any(|w| w == b"seg_0000"));
    assert!(!root_raw.windows(b"sb_000000".len()).any(|w| w == b"sb_000000"));
    let leaf0_raw = tde_store
        .get(&tde_built.root().super_blocks[0].leaf_object_key)
        .unwrap();
    assert!(!leaf0_raw.windows(b"seg_0000".len()).any(|w| w == b"seg_0000"));

    // Fail-closed without key or with wrong key
    assert!(CatalogV3::open(Arc::clone(&tde_store), tde_built.root_key(), None, 8).is_err());
    assert!(
        CatalogV3::open(
            Arc::clone(&tde_store),
            tde_built.root_key(),
            Some(wrong_kr),
            8
        )
        .is_err()
    );

    let tde_mounted = CatalogV3::open(
        Arc::clone(&tde_store),
        tde_built.root_key(),
        Some(kr),
        8,
    )
    .unwrap();
    let tde_res = tde_mounted
        .prune_for_query(&CatalogQueryPred {
            trace_id: Some("trace_uniq_003456".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(tde_res.matched_segments.len(), 1);
    assert_eq!(tde_res.matched_segments[0].segment_id, 3457);
}
