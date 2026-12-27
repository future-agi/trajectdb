//! End-to-End Verification Suite for TrajectDB v1.12.0 Hybrid Search & CBO:
//! 1. ACORN-style inline prefilter pushdown in `TIV2` RaBitQ++ (`Bits4` / `Bits2`) & `TIV1` (`Bits1`)
//!    with >= 98% Recall@10 on 1% selective filters over 10,000 multi-tenant vectors, 0 cross-tenant
//!    leaks, zero top-K starvation, and O(1) empty-prefilter fast-path.
//! 2. Inline prefilter pushdown in `FullTextIndex` (`search_with_prefilter`) preserving exact
//!    corpus-level Okapi BM25 ranking & score parity vs post-filtered full corpus.
//! 3. Exact Reciprocal Rank Fusion (`compute_rrf_score`, `fuse_hybrid_rrf`) including ties,
//!    single-side matches, custom `k`/weights, deduplication, and NaN/Inf safety.
//! 4. Cost-based hybrid / vector / BM25 top-K optimizer (`HybridSearchCostModel`) and SQL planner
//!    (`QueryPlanner::plan`) recognizing `ORDER BY RRF(BM25_SCORE(...), COSINE_DISTANCE(...))`
//!    (both direct and via `SELECT ... AS alias`), standalone `BM25_SCORE` and vector top-K,
//!    choosing `PrefilterFirst` vs `IndexFirstFusedRrf`, and rendering `explain_summary()`.
//! 5. PGwire transaction & session SQL parser extensions (`START TRANSACTION`, `BEGIN READ ONLY`,
//!    `BEGIN ISOLATION LEVEL SERIALIZABLE READ WRITE`, `COMMIT WORK`, `ROLLBACK WORK`, `END`,
//!    `RELEASE [SAVEPOINT]`).

use std::collections::{HashMap, HashSet};
use std::fs;

use trajectdb::model::ids::{Rng64, SpanId, TraceId};
use trajectdb::query::ast::{HybridQueryKind, Statement, VectorDistanceOp};
use trajectdb::query::cbo::{
    HybridSearchCostModel, HybridSearchInput, HybridSearchStrategy,
    DEFAULT_HYBRID_MAX_OVERFETCH, DEFAULT_HYBRID_PREFILTER_THRESHOLD,
};
use trajectdb::query::parser::parse_query;
use trajectdb::query::planner::QueryPlanner;
use trajectdb::storage::fulltext::{compute_rrf_score, fuse_hybrid_rrf, FullTextIndex, DEFAULT_RRF_K};
use trajectdb::storage::ivf_vector::{
    simd_dot_f32, IvfBuildConfig, IvfQuantBits, IvfSearchHit, IvfVectorIndex, IvfVectorItem,
};
use trajectdb::storage::vector::{l2_normalize, DistanceMetric};
use trajectdb::{DbConfig, TrajectDb};

fn next_gaussian(rng: &mut Rng64) -> f32 {
    let u1 = rng.next_f64().clamp(1e-12, 1.0 - 1e-12);
    let u2 = rng.next_f64();
    let r = (-2.0 * u1.ln()).sqrt();
    let theta = 2.0 * std::f64::consts::PI * u2;
    (r * theta.cos()) as f32
}

fn make_id(seed: u64, idx: usize) -> (TraceId, SpanId) {
    let mut tid = [0u8; 16];
    tid[0..8].copy_from_slice(&(idx as u64).to_be_bytes());
    tid[8..16].copy_from_slice(&seed.to_be_bytes());
    let mut sid = [0u8; 8];
    sid.copy_from_slice(
        &(idx as u64)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(seed)
            .to_be_bytes(),
    );
    (TraceId(tid), SpanId(sid))
}

fn make_multitenant_corpus(
    n: usize,
    dim: usize,
    num_clusters: usize,
    num_tenants: usize,
    seed: u64,
) -> (Vec<IvfVectorItem>, Vec<Vec<f32>>) {
    let mut rng = Rng64::from_seed(seed);
    let mut centers = Vec::with_capacity(num_clusters);
    for _ in 0..num_clusters {
        let mut c = vec![0.0f32; dim];
        for slot in &mut c {
            *slot = next_gaussian(&mut rng);
        }
        l2_normalize(&mut c);
        centers.push(c);
    }

    let noise_sigma = 0.65 / (dim as f32).sqrt().max(1.0);
    let mut items = Vec::with_capacity(n);
    for i in 0..n {
        let tidx = i % num_tenants;
        let cid = (i * 7 + tidx * 3) % num_clusters;
        let center = &centers[cid];
        let mut v = vec![0.0f32; dim];
        for d in 0..dim {
            v[d] = center[d] + noise_sigma * next_gaussian(&mut rng);
        }
        l2_normalize(&mut v);
        let (trace_id, span_id) = make_id(seed, i);
        items.push(IvfVectorItem {
            trace_id,
            span_id,
            tenant_id: format!("tenant_{tidx:02}"),
            vector: v,
        });
    }
    (items, centers)
}

fn exact_cosine_dist(a: &[f32], b: &[f32]) -> f32 {
    1.0 - simd_dot_f32(a, b).clamp(-1.0, 1.0)
}

fn brute_force_top_k(
    items: &[IvfVectorItem],
    query: &[f32],
    top_k: usize,
    tenant_id: Option<&str>,
    allowed_ids: Option<&HashSet<(TraceId, SpanId)>>,
) -> Vec<(TraceId, SpanId, f32)> {
    let mut scored: Vec<(TraceId, SpanId, f32)> = items
        .iter()
        .filter(|it| {
            tenant_id.is_none_or(|t| it.tenant_id == t)
                && allowed_ids.is_none_or(|set| set.contains(&(it.trace_id, it.span_id)))
        })
        .map(|it| (it.trace_id, it.span_id, exact_cosine_dist(query, &it.vector)))
        .collect();
    scored.sort_by(|a, b| {
        a.2.total_cmp(&b.2)
            .then_with(|| a.0.0.cmp(&b.0.0))
            .then_with(|| a.1.0.cmp(&b.1.0))
    });
    scored.truncate(top_k);
    scored
}

#[test]
fn test_tiv2_rabitq_prefilter_10k_multitenant_recall_zero_leaks_and_zero_starvation() {
    let dir = std::env::temp_dir().join(format!(
        "v112_tiv2_prefilter_10k_{}",
        SpanId::new_random().to_hex()
    ));
    fs::create_dir_all(&dir).unwrap();
    let idx_path = dir.join("corpus_10k_b4.tivf");

    let n = 10_000usize;
    let dim = 128usize;
    let num_tenants = 10usize;
    let (items, centers) = make_multitenant_corpus(n, dim, 48, num_tenants, 0x1120_C0DE_0001);

    let cfg = IvfBuildConfig {
        dim,
        metric: DistanceMetric::Cosine,
        nlist: 64,
        kmeans_iters: 8,
        store_exact_f32: true,
        seed: 0x1120_5EED_0004,
        rabitq_bits: IvfQuantBits::Bits4,
        rot_seed: 0x5241_4249_5451_0112,
        key_ring: None,
    };
    let idx = IvfVectorIndex::build_and_save(&items, &cfg, &idx_path).unwrap();

    // Map (TraceId, SpanId) -> tenant_id for strict cross-tenant leak assertions.
    let id_to_tenant: HashMap<(TraceId, SpanId), &str> = items
        .iter()
        .map(|it| ((it.trace_id, it.span_id), it.tenant_id.as_str()))
        .collect();

    // Build a 1% selective allowed_ids set (100 vectors strictly from tenant_03, scattered
    // across clusters), plus a mixed-tenant set (100 from tenant_03 + 50 decoys from tenant_07)
    // to prove tenant_id + allowed_ids are enforced jointly with 0 cross-tenant leaks.
    let tenant3_items: Vec<&IvfVectorItem> = items
        .iter()
        .filter(|it| it.tenant_id == "tenant_03")
        .collect();
    assert_eq!(tenant3_items.len(), 1_000);
    let allowed_1pct: HashSet<(TraceId, SpanId)> = tenant3_items
        .iter()
        .step_by(10)
        .take(100)
        .map(|it| (it.trace_id, it.span_id))
        .collect();
    assert_eq!(allowed_1pct.len(), 100);

    let mut allowed_with_decoys = allowed_1pct.clone();
    for decoy in items
        .iter()
        .filter(|it| it.tenant_id == "tenant_07")
        .take(50)
    {
        allowed_with_decoys.insert((decoy.trace_id, decoy.span_id));
    }

    // 1. O(1) empty-prefilter fast-path: zero clusters probed, zero candidates scanned.
    let empty_set: HashSet<(TraceId, SpanId)> = HashSet::new();
    let (empty_hits, empty_stats) = idx
        .search_with_prefilter_stats(&centers[0], 10, 4, Some("tenant_03"), Some(&empty_set), 4)
        .unwrap();
    assert!(empty_hits.is_empty());
    assert_eq!(empty_stats.clusters_probed, 0);
    assert_eq!(empty_stats.candidates_scanned, 0);

    // 2. 1% selective prefilter with deliberately tiny nprobe=4 over 20 diverse queries:
    //    verify >= 98% Recall@10, 0 cross-tenant leaks, and zero top-K starvation!
    let mut q_rng = Rng64::from_seed(0x9999_1120_BEEF);
    let mut total_hits = 0usize;
    let mut total_recall_matches = 0usize;
    let top_k = 10usize;
    for qi in 0..20usize {
        let mut q = centers[qi % centers.len()].clone();
        for slot in &mut q {
            *slot += 0.08 * next_gaussian(&mut q_rng);
        }
        l2_normalize(&mut q);

        let truth = brute_force_top_k(&items, &q, top_k, Some("tenant_03"), Some(&allowed_1pct));
        assert_eq!(truth.len(), top_k);

        // Pass `allowed_with_decoys` + `tenant_id = Some("tenant_03")`: decoys from tenant_07
        // MUST be rejected inline!
        let hits: Vec<IvfSearchHit> = idx
            .search_with_prefilter(
                &q,
                top_k,
                4,
                Some("tenant_03"),
                Some(&allowed_with_decoys),
                4,
            )
            .unwrap();

        assert_eq!(
            hits.len(),
            top_k,
            "query {qi}: expected {top_k} hits (zero starvation), got {}",
            hits.len()
        );
        for h in &hits {
            assert_eq!(
                id_to_tenant.get(&(h.trace_id, h.span_id)).copied(),
                Some("tenant_03"),
                "CROSS-TENANT LEAK detected on query {qi}!"
            );
            assert!(
                allowed_1pct.contains(&(h.trace_id, h.span_id)),
                "disallowed ID leaked past prefilter on query {qi}!"
            );
        }

        let truth_set: HashSet<(TraceId, SpanId)> =
            truth.iter().map(|&(t, s, _)| (t, s)).collect();
        let matched = hits
            .iter()
            .filter(|h| truth_set.contains(&(h.trace_id, h.span_id)))
            .count();
        total_recall_matches += matched;
        total_hits += top_k;
    }

    let recall = total_recall_matches as f64 / total_hits as f64;
    assert!(
        recall >= 0.98,
        "Expected >= 98% Recall@10 on 1% selective TIV2 prefilter, got {:.2}% ({total_recall_matches}/{total_hits})",
        recall * 100.0
    );

    // 3. 0.5% ultra-selective filter (50 allowed vectors out of 10,000) via both HashSet and
    //    predicate closure `search_with_filter_fn` with tiny nprobe=2 -> zero starvation!
    let allowed_half_pct: HashSet<(TraceId, SpanId)> =
        allowed_1pct.iter().copied().take(50).collect();
    let (fn_hits, fn_stats) = idx
        .search_with_filter_fn(&centers[5], 10, 2, Some("tenant_03"), 4, |t, s| {
            allowed_half_pct.contains(&(t, s))
        })
        .unwrap();
    assert_eq!(fn_hits.len(), 10, "closure prefilter must not starve top-10");
    assert!(fn_stats.tenant_filtered_out > 0);
    assert!(fn_stats.prefilter_filtered_out > 0);
    for h in &fn_hits {
        assert_eq!(
            id_to_tenant.get(&(h.trace_id, h.span_id)).copied(),
            Some("tenant_03")
        );
        assert!(allowed_half_pct.contains(&(h.trace_id, h.span_id)));
    }

    // 4. Verify TIV2 Bits2 (2-bit FastScan) and TIV1 Bits1 also honor inline prefilter cleanly.
    let small_items = &items[..2_000];
    let small_allowed: HashSet<(TraceId, SpanId)> = small_items
        .iter()
        .filter(|it| it.tenant_id == "tenant_01")
        .take(25)
        .map(|it| (it.trace_id, it.span_id))
        .collect();
    for (tag, bits) in [("b2", IvfQuantBits::Bits2), ("b1", IvfQuantBits::Bits1)] {
        let p = dir.join(format!("corpus_2k_{tag}.tivf"));
        let sub_cfg = IvfBuildConfig {
            dim,
            metric: DistanceMetric::Cosine,
            nlist: 32,
            kmeans_iters: 6,
            store_exact_f32: true,
            seed: 0x1120_5EED_0002,
            rabitq_bits: bits,
            rot_seed: 0x5241_4249_5451_0222,
            key_ring: None,
        };
        let sub_idx = IvfVectorIndex::build_and_save(small_items, &sub_cfg, &p).unwrap();
        let hits = sub_idx
            .search_with_prefilter(&centers[3], 10, 2, Some("tenant_01"), Some(&small_allowed), 4)
            .unwrap();
        assert_eq!(hits.len(), 10, "{tag} prefilter must return full top-10");
        for h in &hits {
            assert!(small_allowed.contains(&(h.trace_id, h.span_id)));
            assert_eq!(
                id_to_tenant.get(&(h.trace_id, h.span_id)).copied(),
                Some("tenant_01")
            );
        }
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_fulltext_bm25_prefilter_exact_corpus_parity() {
    let mut ft = FullTextIndex::new();
    let mut all_ids = Vec::with_capacity(400);

    let templates = [
        "RateLimitError HTTP 429 too many requests from Anthropic API backoff retry",
        "PostgreSQL connection timeout on primary shard during batch flush",
        "Anthropic Claude tool_use rate limit exceeded with exponential backoff",
        "Rust compiler borrow checker warning in vector query planner",
        "Debug trace heartbeat ok latency 12ms status healthy",
    ];

    for i in 0..400usize {
        let (tid, sid) = make_id(0xB25_2026, i);
        all_ids.push((tid, sid));
        let tmpl = templates[i % templates.len()];
        let extra = if i % 7 == 0 {
            "rate limit rate limit critical anthropic timeout"
        } else if i % 11 == 0 {
            "debug verbose rate limit"
        } else {
            ""
        };
        let code = if i % 3 == 0 { "429" } else { "200" };
        ft.index_document(
            tid,
            sid,
            &[tmpl, extra],
            &[
                ("error.code".into(), code.into()),
                ("tenant".into(), format!("t{}", i % 10)),
            ],
        );
    }

    // Tombstone a handful of docs to verify deleted_docs handling matches full search too.
    for i in (0..400).step_by(37) {
        let (tid, sid) = all_ids[i];
        assert!(ft.remove_document(tid, sid));
    }

    // Select a 6% subset (~24 docs) as the prefilter.
    let allowed: HashSet<(TraceId, SpanId)> = all_ids
        .iter()
        .enumerate()
        .filter(|(i, _)| i % 17 == 0)
        .map(|(_, &id)| id)
        .collect();
    assert!(!allowed.is_empty());

    // O(1) empty allowed_ids -> empty result.
    let empty: HashSet<(TraceId, SpanId)> = HashSet::new();
    assert!(
        ft.search_with_prefilter("rate limit", 10, Some(&empty))
            .is_empty()
    );

    // Non-existent IDs -> empty result.
    let mut ghost = HashSet::new();
    ghost.insert(make_id(0xDEAD_BEEF, 999_999));
    assert!(
        ft.search_with_prefilter("rate limit", 10, Some(&ghost))
            .is_empty()
    );

    // Exact ranking & score parity against post-filtered full corpus across diverse queries.
    for query in [
        "rate limit 429",
        "anthropic timeout backoff",
        "error.code=429 rate",
        "rate* -debug",
    ] {
        let prefiltered = ft.search_with_prefilter(query, 10, Some(&allowed));
        let expected: Vec<(TraceId, SpanId, f64)> = ft
            .search(query, usize::MAX)
            .into_iter()
            .filter(|h| allowed.contains(&(h.doc_ref.trace_id, h.doc_ref.span_id)))
            .take(10)
            .map(|h| (h.doc_ref.trace_id, h.doc_ref.span_id, h.score))
            .collect();

        assert_eq!(
            prefiltered.len(),
            expected.len(),
            "query '{query}': hit count mismatch"
        );
        for (got, exp) in prefiltered.iter().zip(expected.iter()) {
            assert_eq!(got.0, exp.0, "query '{query}': trace_id rank mismatch");
            assert_eq!(got.1, exp.1, "query '{query}': span_id rank mismatch");
            assert!(
                (got.2 - exp.2).abs() < 1e-12,
                "query '{query}': BM25 score mismatch got={} vs expected={}",
                got.2,
                exp.2
            );
        }

        // Unfiltered `allowed_ids = None` must also match `search(query, 10)` identically.
        let unfilt_pref = ft.search_with_prefilter(query, 10, None);
        let unfilt_base = ft.search(query, 10);
        assert_eq!(unfilt_pref.len(), unfilt_base.len());
        for (got, exp) in unfilt_pref.iter().zip(unfilt_base.iter()) {
            assert_eq!(got.0, exp.doc_ref.trace_id);
            assert_eq!(got.1, exp.doc_ref.span_id);
            assert!((got.2 - exp.score).abs() < 1e-12);
        }
    }
}

#[test]
fn test_rrf_score_and_fuse_hybrid_rrf_math_ties_and_nan_safety() {
    // 1. Exact compute_rrf_score formula checks.
    let s_both = compute_rrf_score(Some(1), Some(2), DEFAULT_RRF_K, 1.0, 1.0);
    assert!((s_both - (1.0 / 61.0 + 1.0 / 62.0)).abs() < 1e-15);

    let s_bm_only = compute_rrf_score(Some(3), None, 60.0, 1.0, 1.0);
    assert!((s_bm_only - (1.0 / 63.0)).abs() < 1e-15);

    let s_vec_only = compute_rrf_score(None, Some(1), 20.0, 1.0, 2.5);
    assert!((s_vec_only - (2.5 / 21.0)).abs() < 1e-15);

    assert_eq!(compute_rrf_score(None, None, 60.0, 1.0, 1.0), 0.0);

    // NaN / Inf / negative parameter safety.
    let s_nan_k = compute_rrf_score(Some(1), Some(1), f64::NAN, 1.0, 1.0);
    assert!(s_nan_k.is_finite());
    assert!((s_nan_k - (2.0 / 61.0)).abs() < 1e-15);

    let s_inf_k = compute_rrf_score(Some(1), None, f64::INFINITY, 1.0, 1.0);
    assert!(s_inf_k.is_finite());
    assert!((s_inf_k - (1.0 / 61.0)).abs() < 1e-15);

    let s_bad_w = compute_rrf_score(Some(1), Some(2), 60.0, f64::NAN, f64::NEG_INFINITY);
    assert_eq!(s_bad_w, 0.0);

    let s_rank0 = compute_rrf_score(Some(0), Some(0), 0.0, 1.0, 1.0);
    assert!(s_rank0.is_finite());
    assert!((s_rank0 - 2.0).abs() < 1e-15);

    // 2. Deterministic fuse_hybrid_rrf with ties, single-side matches, custom k, duplicates, and NaNs.
    let id_a = make_id(1, 1);
    let id_b = make_id(1, 2);
    let id_c = make_id(1, 3);
    let id_d = make_id(1, 4);
    let id_bad = make_id(1, 5);

    // id_a: BM25 #1 (score 9.0), Vec #2 (dist 0.15) -> 1/61 + 1/62
    // id_b: BM25 #2 (score 7.0), Vec #1 (dist 0.05) -> 1/62 + 1/61 (EXACT RRF TIE with id_a!)
    // id_c: BM25 #3 (score 4.0), Vec absent        -> 1/63
    // id_d: BM25 absent,         Vec #3 (dist 0.30) -> 1/63 (EXACT RRF TIE with id_c!)
    // id_bad: NaN BM25 + Inf Vec -> safely excluded!
    let bm25_hits = vec![
        (id_c.0, id_c.1, 4.0),
        (id_a.0, id_a.1, 9.0),
        (id_a.0, id_a.1, 3.0), // lower duplicate for id_a -> deduplicated keeping 9.0
        (id_b.0, id_b.1, 7.0),
        (id_bad.0, id_bad.1, f64::NAN),
    ];
    let vec_hits = vec![
        (id_d.0, id_d.1, 0.30f32),
        (id_b.0, id_b.1, 0.05f32),
        (id_a.0, id_a.1, 0.15f32),
        (id_a.0, id_a.1, 0.99f32), // worse duplicate for id_a -> deduplicated keeping 0.15
        (id_bad.0, id_bad.1, f32::INFINITY),
    ];

    let fused = fuse_hybrid_rrf(&bm25_hits, &vec_hits, 10, DEFAULT_RRF_K, 1.0, 1.0);
    assert_eq!(fused.len(), 4);
    // id_a < id_b lexicographically, so exact tie places id_a before id_b deterministically.
    assert_eq!((fused[0].trace_id, fused[0].span_id), id_a);
    assert_eq!((fused[1].trace_id, fused[1].span_id), id_b);
    assert!((fused[0].rrf_score - fused[1].rrf_score).abs() < 1e-15);
    assert_eq!(fused[0].bm25_rank, Some(1));
    assert_eq!(fused[0].vector_rank, Some(2));
    assert_eq!(fused[1].bm25_rank, Some(2));
    assert_eq!(fused[1].vector_rank, Some(1));

    // Single-side matches id_c (BM25-only) and id_d (Vec-only) tie at 1/63; id_c < id_d.
    assert_eq!((fused[2].trace_id, fused[2].span_id), id_c);
    assert_eq!(fused[2].bm25_rank, Some(3));
    assert_eq!(fused[2].vector_rank, None);
    assert_eq!((fused[3].trace_id, fused[3].span_id), id_d);
    assert_eq!(fused[3].bm25_rank, None);
    assert_eq!(fused[3].vector_rank, Some(3));
    assert!((fused[2].rrf_score - (1.0 / 63.0)).abs() < 1e-15);
    assert!((fused[3].rrf_score - (1.0 / 63.0)).abs() < 1e-15);

    // Custom k=10 + higher BM25 weight breaks the id_a vs id_b tie strictly in favor of id_a!
    let weighted = fuse_hybrid_rrf(&bm25_hits, &vec_hits, 2, 10.0, 2.0, 1.0);
    assert_eq!(weighted.len(), 2);
    assert_eq!((weighted[0].trace_id, weighted[0].span_id), id_a);
    assert!((weighted[0].rrf_score - (2.0 / 11.0 + 1.0 / 12.0)).abs() < 1e-15);
    assert!((weighted[1].rrf_score - (2.0 / 12.0 + 1.0 / 11.0)).abs() < 1e-15);
    assert!(weighted[0].rrf_score > weighted[1].rrf_score);

    // top_k = 0 returns empty cleanly.
    assert!(fuse_hybrid_rrf(&bm25_hits, &vec_hits, 0, 60.0, 1.0, 1.0).is_empty());
}

#[test]
fn test_cbo_hybrid_search_cost_model_and_query_planner() {
    let model = HybridSearchCostModel::default();
    assert_eq!(model.prefilter_threshold, DEFAULT_HYBRID_PREFILTER_THRESHOLD);
    assert_eq!(model.max_overfetch, DEFAULT_HYBRID_MAX_OVERFETCH);

    // 1. Direct HybridSearchCostModel checks: selective vs broad vs unfiltered vs single-leg vs fallback.
    let selective_plan = model.plan(&HybridSearchInput {
        corpus_rows: 100_000,
        where_selectivity: 0.01, // 1,000 rows <= 4,096
        limit: 10,
        has_tiv2_vector_index: true,
        has_fulltext_index: true,
        query_kind: HybridQueryKind::HybridRrf,
        vector_metric: Some(VectorDistanceOp::Cosine),
        has_tenant_filter: true,
    });
    assert_eq!(selective_plan.strategy, HybridSearchStrategy::PrefilterFirst);
    assert!(selective_plan.push_prefilter);
    assert!(selective_plan.push_tenant_inline);
    assert!(selective_plan.uses_tiv2_index);
    assert!(selective_plan.uses_fulltext_index);
    let sel_explain = selective_plan.explain_summary();
    assert!(sel_explain.contains("strategy=PrefilterFirst"));
    assert!(sel_explain.contains("kind=HybridRrf"));
    assert!(sel_explain.contains("push_prefilter=true"));

    let broad_plan = model.plan(&HybridSearchInput {
        corpus_rows: 100_000,
        where_selectivity: 0.50, // 50,000 rows > 4,096
        limit: 10,
        has_tiv2_vector_index: true,
        has_fulltext_index: true,
        query_kind: HybridQueryKind::HybridRrf,
        vector_metric: Some(VectorDistanceOp::Cosine),
        has_tenant_filter: false,
    });
    assert_eq!(broad_plan.strategy, HybridSearchStrategy::IndexFirstFusedRrf);
    assert!(!broad_plan.push_prefilter);
    assert!(broad_plan.fallback_expand_on_underfill);
    // M = clamp((10 * 4) / 0.50, 40, 8192) = 80
    assert_eq!(broad_plan.overfetch_limit, 80);
    let broad_explain = broad_plan.explain_summary();
    assert!(broad_explain.contains("strategy=IndexFirstFusedRrf"));
    assert!(broad_explain.contains("overfetch=80"));

    // Verify adaptive overfetch clamping at 8,192 and selectivity floor 0.05.
    assert_eq!(model.adaptive_overfetch(10, 0.01), 800); // 40 / 0.05 = 800
    assert_eq!(model.adaptive_overfetch(500, 0.05), 8_192); // clamped to 8,192
    assert_eq!(model.adaptive_overfetch(10, 1.0), 40);

    // Standalone vector-only & BM25-only & no-index fallback.
    let vec_plan = model.plan(&HybridSearchInput {
        corpus_rows: 50_000,
        where_selectivity: 1.0,
        limit: 10,
        has_tiv2_vector_index: true,
        has_fulltext_index: false,
        query_kind: HybridQueryKind::VectorOnly,
        vector_metric: Some(VectorDistanceOp::L2),
        has_tenant_filter: false,
    });
    assert_eq!(vec_plan.strategy, HybridSearchStrategy::VectorOnlyTopK);
    assert!(vec_plan.uses_tiv2_index);
    assert!(!vec_plan.uses_fulltext_index);

    let bm25_plan = model.plan(&HybridSearchInput {
        corpus_rows: 50_000,
        where_selectivity: 0.02, // 1,000 <= 4,096
        limit: 15,
        has_tiv2_vector_index: false,
        has_fulltext_index: true,
        query_kind: HybridQueryKind::Bm25Only,
        vector_metric: None,
        has_tenant_filter: false,
    });
    assert_eq!(bm25_plan.strategy, HybridSearchStrategy::Bm25OnlyTopK);
    assert!(bm25_plan.push_prefilter);
    assert!(bm25_plan.uses_fulltext_index);

    let fallback_plan = model.plan(&HybridSearchInput {
        corpus_rows: 50_000,
        where_selectivity: 0.5,
        limit: 10,
        has_tiv2_vector_index: false,
        has_fulltext_index: false,
        query_kind: HybridQueryKind::HybridRrf,
        vector_metric: Some(VectorDistanceOp::Cosine),
        has_tenant_filter: false,
    });
    assert_eq!(fallback_plan.strategy, HybridSearchStrategy::FullScanFallback);

    // 2. SQL -> Parser -> QueryPlanner::plan E2E recognition & strategy selection.
    let parse_select = |sql: &str| match parse_query(sql).expect(sql) {
        Statement::Select(s) => s,
        other => panic!("expected Select for `{sql}`, got {other:?}"),
    };

    // 2a. Direct ORDER BY RRF(...) DESC LIMIT 10 (unfiltered -> IndexFirstFusedRrf).
    let stmt_direct = parse_select(
        "SELECT span_id, name FROM spans \
         ORDER BY RRF(BM25_SCORE('rate limit 429'), COSINE_DISTANCE(embedding, [0.1, -0.2, 0.3])) DESC \
         LIMIT 10",
    );
    let plan_direct = QueryPlanner::plan(&stmt_direct, &[]);
    let spec_direct = plan_direct.hybrid_order().expect("direct RRF spec");
    assert_eq!(spec_direct.kind, HybridQueryKind::HybridRrf);
    assert_eq!(spec_direct.bm25_query.as_deref(), Some("rate limit 429"));
    assert_eq!(spec_direct.vector_column.as_deref(), Some("embedding"));
    assert_eq!(spec_direct.query_vector.as_deref(), Some(&[0.1f32, -0.2, 0.3][..]));
    assert_eq!(spec_direct.vector_metric, Some(VectorDistanceOp::Cosine));
    assert_eq!(spec_direct.rrf_k, 60.0);
    assert_eq!(spec_direct.limit, Some(10));
    assert_eq!(spec_direct.resolved_alias, None);
    let hp_direct = plan_direct.hybrid_plan().expect("direct RRF CBO plan");
    assert_eq!(hp_direct.strategy, HybridSearchStrategy::IndexFirstFusedRrf);
    assert!(plan_direct.render_explain().contains("strategy=IndexFirstFusedRrf"));

    // 2b. SELECT ... RRF(..., 40) AS hybrid_score with highly selective WHERE -> PrefilterFirst!
    let stmt_alias_sel = parse_select(
        "SELECT span_id, RRF(BM25_SCORE('anthropic timeout'), COSINE_DISTANCE(embedding, ARRAY[0.5, 0.5]), 40) AS hybrid_score \
         FROM spans \
         WHERE project_id = 'acme' AND start_ns >= 1700000000000000000 AND start_ns <= 1700003600000000000 AND model = 'gpt-4o' \
         ORDER BY hybrid_score DESC \
         LIMIT 10",
    );
    let plan_alias_sel = QueryPlanner::plan(&stmt_alias_sel, &[]);
    let spec_alias_sel = plan_alias_sel.hybrid_order().expect("aliased RRF spec");
    assert_eq!(spec_alias_sel.kind, HybridQueryKind::HybridRrf);
    assert_eq!(spec_alias_sel.resolved_alias.as_deref(), Some("hybrid_score"));
    assert_eq!(spec_alias_sel.rrf_k, 40.0);
    assert_eq!(spec_alias_sel.query_vector.as_deref(), Some(&[0.5f32, 0.5][..]));
    let hp_alias_sel = plan_alias_sel.hybrid_plan().expect("aliased RRF CBO plan");
    assert_eq!(hp_alias_sel.strategy, HybridSearchStrategy::PrefilterFirst);
    assert!(hp_alias_sel.push_prefilter);
    assert!(hp_alias_sel.push_tenant_inline);
    assert!(plan_alias_sel.render_explain().contains("strategy=PrefilterFirst"));

    // 2c. SELECT ... RRF(...) AS score with broad WHERE -> IndexFirstFusedRrf!
    let stmt_alias_broad = parse_select(
        "SELECT span_id, RRF(BM25_SCORE('timeout'), COSINE_DISTANCE(embedding, '[0.25, 0.75]')) AS score \
         FROM spans \
         WHERE cost_usd >= 0.0 \
         ORDER BY score DESC \
         LIMIT 10",
    );
    let plan_alias_broad = QueryPlanner::plan(&stmt_alias_broad, &[]);
    let hp_alias_broad = plan_alias_broad.hybrid_plan().expect("broad RRF CBO plan");
    assert_eq!(hp_alias_broad.strategy, HybridSearchStrategy::IndexFirstFusedRrf);
    assert!(hp_alias_broad.fallback_expand_on_underfill);
    assert!(hp_alias_broad.explain_summary().contains("IndexFirstFusedRrf"));

    // 2d. Nested SELECT aliases inside RRF(bm_score, vec_dist) AS fused_score!
    let stmt_nested = parse_select(
        "SELECT span_id, BM25_SCORE('retry') AS bm, COSINE_DISTANCE(embedding, [1.0, 0.0]) AS vd, \
                RRF(bm, vd, 50) AS fused_score \
         FROM spans \
         ORDER BY fused_score DESC LIMIT 5",
    );
    let plan_nested = QueryPlanner::plan(&stmt_nested, &[]);
    let spec_nested = plan_nested.hybrid_order().expect("nested alias RRF spec");
    assert_eq!(spec_nested.kind, HybridQueryKind::HybridRrf);
    assert_eq!(spec_nested.rrf_k, 50.0);
    assert_eq!(spec_nested.bm25_query.as_deref(), Some("retry"));
    assert_eq!(spec_nested.resolved_alias.as_deref(), Some("fused_score"));

    // 2e. Standalone BM25_SCORE DESC LIMIT K.
    let stmt_bm25 = parse_select(
        "SELECT span_id FROM spans \
         WHERE project_id = 'acme' AND user_id = 'u42' \
         ORDER BY BM25_SCORE('rate limit') DESC LIMIT 12",
    );
    let plan_bm25 = QueryPlanner::plan(&stmt_bm25, &[]);
    let spec_bm25 = plan_bm25.hybrid_order().expect("BM25 spec");
    assert_eq!(spec_bm25.kind, HybridQueryKind::Bm25Only);
    assert_eq!(spec_bm25.bm25_query.as_deref(), Some("rate limit"));
    assert_eq!(spec_bm25.limit, Some(12));
    let hp_bm25 = plan_bm25.hybrid_plan().expect("BM25 plan");
    assert_eq!(hp_bm25.strategy, HybridSearchStrategy::Bm25OnlyTopK);
    assert!(hp_bm25.push_prefilter);

    // 2f. Standalone COSINE_DISTANCE / L2_DISTANCE / DOT_PRODUCT top-K.
    for (sql, exp_metric, exp_desc) in [
        (
            "SELECT span_id FROM spans ORDER BY COSINE_DISTANCE(embedding, [1.0, 0.0]) ASC LIMIT 8",
            VectorDistanceOp::Cosine,
            false,
        ),
        (
            "SELECT span_id FROM spans ORDER BY L2_DISTANCE(embedding, [1.0, 0.0]) ASC LIMIT 8",
            VectorDistanceOp::L2,
            false,
        ),
        (
            "SELECT span_id FROM spans ORDER BY DOT_PRODUCT(embedding, [1.0, 0.0]) DESC LIMIT 8",
            VectorDistanceOp::Dot,
            true,
        ),
    ] {
        let stmt_v = parse_select(sql);
        let plan_v = QueryPlanner::plan(&stmt_v, &[]);
        let spec_v = plan_v.hybrid_order().expect(sql);
        assert_eq!(spec_v.kind, HybridQueryKind::VectorOnly);
        assert_eq!(spec_v.vector_metric, Some(exp_metric));
        assert_eq!(spec_v.descending, exp_desc);
        assert_eq!(spec_v.limit, Some(8));
        let hp_v = plan_v.hybrid_plan().expect(sql);
        assert_eq!(hp_v.strategy, HybridSearchStrategy::VectorOnlyTopK);
    }

    // 2g. Non-hybrid query preserves 100% backward-compatible QueryPlan behavior.
    let stmt_plain = parse_select(
        "SELECT span_id FROM spans WHERE model = 'gpt-4o' ORDER BY start_ns DESC LIMIT 10",
    );
    let plan_plain = QueryPlanner::plan(&stmt_plain, &[]);
    assert!(plan_plain.hybrid_order().is_none());
    assert!(plan_plain.hybrid_plan().is_none());
}

#[test]
fn test_pgwire_transaction_and_session_parser_extensions() {
    // 1. All PostgreSQL / ANSI transaction begin variants -> Statement::BeginTx
    for sql in [
        "BEGIN",
        "BEGIN;",
        "BEGIN WORK",
        "BEGIN TRANSACTION",
        "BEGIN READ ONLY",
        "BEGIN READ WRITE",
        "BEGIN ISOLATION LEVEL READ UNCOMMITTED",
        "BEGIN ISOLATION LEVEL READ COMMITTED",
        "BEGIN ISOLATION LEVEL REPEATABLE READ",
        "BEGIN ISOLATION LEVEL SERIALIZABLE",
        "BEGIN ISOLATION LEVEL SERIALIZABLE READ WRITE",
        "BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE, READ ONLY, DEFERRABLE",
        "BEGIN WORK ISOLATION LEVEL REPEATABLE READ NOT DEFERRABLE",
        "START TRANSACTION",
        "START TRANSACTION READ ONLY",
        "START TRANSACTION ISOLATION LEVEL READ COMMITTED READ WRITE",
        "START TRANSACTION ISOLATION LEVEL SERIALIZABLE, READ ONLY",
    ] {
        let stmt = parse_query(sql).unwrap_or_else(|e| panic!("failed to parse `{sql}`: {e}"));
        let expect_ro = sql.contains("READ ONLY");
        assert!(
            matches!(stmt, Statement::BeginTx { read_only } if read_only == expect_ro),
            "expected BeginTx(read_only={expect_ro}) for `{sql}`, got {stmt:?}"
        );
    }

    // 2. Commit & END variants -> Statement::CommitTx
    for sql in [
        "COMMIT",
        "COMMIT WORK",
        "COMMIT TRANSACTION",
        "COMMIT WORK AND NO CHAIN",
        "END",
        "END WORK",
        "END TRANSACTION",
        "END AND CHAIN",
    ] {
        let stmt = parse_query(sql).unwrap_or_else(|e| panic!("failed to parse `{sql}`: {e}"));
        let expect_chain = sql.contains("AND CHAIN");
        assert!(
            matches!(stmt, Statement::CommitTx { and_chain } if and_chain == expect_chain),
            "expected CommitTx(and_chain={expect_chain}) for `{sql}`, got {stmt:?}"
        );
    }

    // 3. Rollback & Abort variants -> Statement::RollbackTx
    for sql in [
        "ROLLBACK",
        "ROLLBACK WORK",
        "ROLLBACK TRANSACTION",
        "ROLLBACK WORK AND NO CHAIN",
        "ABORT",
        "ABORT WORK",
        "ABORT TRANSACTION",
    ] {
        let stmt = parse_query(sql).unwrap_or_else(|e| panic!("failed to parse `{sql}`: {e}"));
        let expect_chain = sql.contains("AND CHAIN");
        assert!(
            matches!(stmt, Statement::RollbackTx { and_chain } if and_chain == expect_chain),
            "expected RollbackTx(and_chain={expect_chain}) for `{sql}`, got {stmt:?}"
        );
    }

    // 4. Savepoint, Rollback To Savepoint, and Release Savepoint
    for sql in [
        "ROLLBACK TO sp1",
        "ROLLBACK TO SAVEPOINT sp1",
        "ROLLBACK WORK TO SAVEPOINT sp1",
        "ROLLBACK TRANSACTION TO sp1",
    ] {
        let stmt = parse_query(sql).unwrap_or_else(|e| panic!("failed to parse `{sql}`: {e}"));
        assert!(
            matches!(stmt, Statement::RollbackToSavepoint { ref name } if name == "sp1"),
            "expected RollbackToSavepoint(sp1) for `{sql}`, got {stmt:?}"
        );
    }

    let sp_stmt = parse_query("SAVEPOINT sp1").expect("SAVEPOINT sp1");
    assert!(
        matches!(sp_stmt, Statement::Savepoint { ref name } if name == "sp1"),
        "expected Savepoint(sp1), got {sp_stmt:?}"
    );
    for sql in ["RELEASE sp1", "RELEASE SAVEPOINT sp1"] {
        let stmt = parse_query(sql).unwrap_or_else(|e| panic!("failed to parse `{sql}`: {e}"));
        assert!(
            matches!(stmt, Statement::ReleaseSavepoint { ref name } if name == "sp1"),
            "expected ReleaseSavepoint(sp1) for `{sql}`, got {stmt:?}"
        );
    }

    // 5. Invalid syntax cleanly rejected
    for bad_sql in [
        "START",
        "START FOO",
        "BEGIN ISOLATION LEVEL BOGUS",
        "BEGIN READ BOGUS",
        "BEGIN READ ONLY,",
        "RELEASE",
        "RELEASE SAVEPOINT",
    ] {
        assert!(
            parse_query(bad_sql).is_err(),
            "expected parse error for invalid SQL `{bad_sql}`"
        );
    }

    // 6. Execute full PGwire-style transaction flow end-to-end against TrajectDb executor!
    let dir = std::env::temp_dir().join(format!(
        "v112_pgwire_tx_parser_{}",
        SpanId::new_random().to_hex()
    ));
    fs::create_dir_all(&dir).unwrap();
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.query("CREATE TABLE kv_tx (id INT, val TEXT)").unwrap();

    db.query("START TRANSACTION ISOLATION LEVEL SERIALIZABLE READ WRITE")
        .unwrap();
    db.query("INSERT INTO kv_tx (id, val) VALUES (1, 'committed')")
        .unwrap();
    db.query("SAVEPOINT sp1").unwrap();
    db.query("INSERT INTO kv_tx (id, val) VALUES (2, 'kept')")
        .unwrap();
    db.query("RELEASE SAVEPOINT sp1").unwrap();
    db.query("COMMIT WORK").unwrap();

    db.query("BEGIN READ ONLY").unwrap();
    db.query("ROLLBACK WORK").unwrap();

    db.query("BEGIN TRANSACTION").unwrap();
    db.query("INSERT INTO kv_tx (id, val) VALUES (3, 'end_committed')")
        .unwrap();
    db.query("END").unwrap();

    let qr = db.query("SELECT id FROM kv_tx ORDER BY id ASC").unwrap();
    assert_eq!(qr.rows.len(), 3);
    assert_eq!(qr.rows[0][0].as_i64(), Some(1));
    assert_eq!(qr.rows[1][0].as_i64(), Some(2));
    assert_eq!(qr.rows[2][0].as_i64(), Some(3));

    let _ = fs::remove_dir_all(&dir);
}
