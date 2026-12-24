use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind};
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::storage::compactor::AutoTenantCompactorConfig;
use trajectdb::storage::ivf_vector::{IvfBuildConfig, IvfVectorIndex, IvfVectorItem};
use trajectdb::storage::object_store::LocalFsObjectStore;
use trajectdb::storage::vector::DistanceMetric;

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "trajectdb_tra79_{tag}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn open_nocache(dir: &Path) -> TrajectDb {
    let mut cfg = DbConfig::new(dir);
    cfg.enable_query_cache = false;
    TrajectDb::open(cfg).unwrap()
}

fn mk_span(
    tid: TraceId,
    sid: SpanId,
    start_ns: u64,
    tenant: &str,
    output_text: &str,
    emb: Vec<f32>,
) -> Span {
    let mut attrs = BTreeMap::new();
    attrs.insert("project_id".into(), JsonValue::String(tenant.into()));
    Span {
        trace_id: tid,
        span_id: sid,
        kind: SpanKind::Llm,
        model: "tra79-model".into(),
        start_ns,
        end_ns: start_ns + 1_000_000,
        output_text: output_text.into(),
        embedding: Some(emb),
        attributes: attrs,
        ..Span::default()
    }
}

/// Seed 5,000 baseline spans (>4,096), flush, build `.tivf`, configure `rls_reader`, and ingest Z.
fn seed_baseline_and_z(dir: &Path) -> (TrajectDb, TraceId, SpanId, String) {
    let base_ns = 1_700_000_000_000_000_000u64;
    let db = open_nocache(dir);

    let mut spans = Vec::with_capacity(5_000);
    let mut items = Vec::with_capacity(5_000);
    for i in 0..5_000usize {
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let mut emb = vec![0.0f32; 8];
        emb[i % 7] = 1.0;
        emb[(i + 1) % 7] = 0.25;
        let text = if i < 2 {
            format!("span {i} contains alphaterm keyword")
        } else {
            format!("baseline span {i} ordinary text")
        };
        spans.push(mk_span(
            tid,
            sid,
            base_ns + (i as u64) * 1_000,
            "tenant_a",
            &text,
            emb.clone(),
        ));
        items.push(IvfVectorItem {
            trace_id: tid,
            span_id: sid,
            vector: emb,
            tenant_id: "tenant_a".into(),
        });
    }
    db.ingest_spans(spans).unwrap();
    db.flush().unwrap();

    let ivf_cfg = IvfBuildConfig {
        dim: 8,
        metric: DistanceMetric::Cosine,
        nlist: 16,
        ..IvfBuildConfig::default()
    };
    db.build_ivf_vector_index(&items, &ivf_cfg).unwrap();

    db.create_role(RoleDef {
        role_name: "rls_reader".into(),
        api_key: Some("k-rls-79".into()),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["spans".into()]),
        created_ns: base_ns,
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "tenant_a_only".into(),
        role_name: "rls_reader".into(),
        table_name: "spans".into(),
        filter_column: "project_id".into(),
        filter_value: "tenant_a".into(),
        created_ns: base_ns,
    })
    .unwrap();

    let z_tid = TraceId::new_random();
    let z_sid = SpanId::new_random();
    let z_sid_hex = z_sid.to_hex();
    let z_span = mk_span(
        z_tid,
        z_sid,
        base_ns + 6_000_000,
        "tenant_a",
        "post build span z completely distinct text",
        vec![0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0],
    );
    db.ingest_spans(vec![z_span]).unwrap();
    (db, z_tid, z_sid, z_sid_hex)
}

fn parse_segment_ids_on_disk(dir: &Path) -> Vec<u64> {
    let seg_dir = dir.join("segments");
    let mut ids = Vec::new();
    if let Ok(rd) = fs::read_dir(&seg_dir) {
        for e in rd.flatten() {
            if let Some(name) = e.file_name().to_str()
                && let Some(stem) = name.strip_prefix("seg_").and_then(|s| s.strip_suffix(".tseg"))
                && let Ok(id) = stem.parse::<u64>()
            {
                ids.push(id);
            }
        }
    }
    ids.sort_unstable();
    ids
}

fn parse_ivf_coverage_file(dir: &Path) -> HashSet<u64> {
    let p = dir.join("indexes").join("ivf_coverage.bin");
    let raw = fs::read(&p).expect("ivf_coverage.bin must exist after build_ivf_vector_index");
    assert!(raw.len() >= 44 && &raw[0..4] == b"TIVC", "bad ivf_coverage.bin header");
    let count = u64::from_le_bytes(raw[36..44].try_into().unwrap()) as usize;
    assert!(
        raw.len() == 44 + count * 8 || raw.len() == 44 + count * 8 + 8,
        "unexpected ivf_coverage.bin length {} for count {}",
        raw.len(),
        count
    );
    let mut out = HashSet::with_capacity(count);
    for i in 0..count {
        let off = 44 + i * 8;
        out.insert(u64::from_le_bytes(raw[off..off + 8].try_into().unwrap()));
    }
    out
}

/// Step 5a (isolated with query cache DISABLED): admin VectorOnly before & after flush + coverage file check.
#[test]
fn test_tra79_admin_vector_only_post_build_flush_no_cache() {
    let dir = TempDir::new("admin_vec_nocache");
    let (db, _, _, z_sid_hex) = seed_baseline_and_z(&dir.0);
    let pre_segs = parse_segment_ids_on_disk(&dir.0);
    assert!(!pre_segs.is_empty(), "expected pre-build flushed segment(s)");

    let vec_sql = "SELECT span_id, COSINE_DISTANCE(embedding,[0,0,0,0,0,0,0,1]) AS d FROM spans ORDER BY d ASC LIMIT 10";

    // Positive control before flush
    let before = db.query(vec_sql).unwrap();
    assert_eq!(before.rows.len(), 10);
    assert_eq!(before.rows[0][0].as_str(), Some(z_sid_hex.as_str()));
    assert!(before.rows[0][1].as_f64().unwrap() < 1e-5);

    // Flush Z into a new post-build segment (query cache is OFF so 5a MUST actually execute!)
    db.flush().unwrap();
    let post_segs = parse_segment_ids_on_disk(&dir.0);
    let z_segs: Vec<u64> = post_segs
        .iter()
        .copied()
        .filter(|id| !pre_segs.contains(id))
        .collect();
    assert!(!z_segs.is_empty(), "expected new post-build flushed segment for Z");

    // Step 5a: Admin VectorOnly after flush (query cache disabled!)
    let after = db.query(vec_sql).unwrap();
    assert_eq!(after.rows.len(), 10);
    assert_eq!(
        after.rows[0][0].as_str(),
        Some(z_sid_hex.as_str()),
        "after flush (query_cache=false): Z must still be row 0"
    );
    assert!(after.rows[0][1].as_f64().unwrap() < 1e-5);

    // Verify `ivf_coverage.bin` lists pre-build segment(s) and NOT Z's post-build segment!
    let cov = parse_ivf_coverage_file(&dir.0);
    for sid in &pre_segs {
        assert!(
            cov.contains(sid),
            "ivf_coverage.bin must list pre-build segment {sid}, got {cov:?}"
        );
    }
    for sid in &z_segs {
        assert!(
            !cov.contains(sid),
            "ivf_coverage.bin must NOT list Z's post-build segment {sid}, got {cov:?}"
        );
    }
    drop(db);

    // Reopen (query cache disabled!)
    let db2 = open_nocache(&dir.0);
    let reopened = db2.query(vec_sql).unwrap();
    assert_eq!(reopened.rows[0][0].as_str(), Some(z_sid_hex.as_str()));
    assert!(reopened.rows[0][1].as_f64().unwrap() < 1e-5);
}

/// Admin HybridRrf after post-build flush (with query cache disabled).
#[test]
fn test_tra79_admin_rrf_post_build_flush_no_cache() {
    let dir = TempDir::new("admin_rrf_nocache");
    let (db, _, _, z_sid_hex) = seed_baseline_and_z(&dir.0);
    db.flush().unwrap();

    let rrf_sql = "SELECT span_id, RRF(BM25_SCORE('alphaterm'), COSINE_DISTANCE(embedding,[0,0,0,0,0,0,0,1])) AS rrf FROM spans ORDER BY rrf DESC LIMIT 10";
    let rrf_after = db.query(rrf_sql).unwrap();
    assert_eq!(rrf_after.rows.len(), 10);
    assert!(
        rrf_after
            .rows
            .iter()
            .any(|r| r[0].as_str() == Some(z_sid_hex.as_str())),
        "after flush (admin RRF): Z ({z_sid_hex}) must appear in top-10 RRF rows"
    );
    drop(db);

    let db2 = open_nocache(&dir.0);
    let r2_rrf = db2.query(rrf_sql).unwrap();
    assert!(r2_rrf.rows.iter().any(|r| r[0].as_str() == Some(z_sid_hex.as_str())));
}

/// RLS VectorOnly after post-build flush (> 4,096 allowed rows, query cache disabled).
#[test]
fn test_tra79_rls_vector_post_build_flush_no_cache() {
    let dir = TempDir::new("rls_vec_nocache");
    let (db, _, _, z_sid_hex) = seed_baseline_and_z(&dir.0);
    db.flush().unwrap();

    let vec_sql = "SELECT span_id, COSINE_DISTANCE(embedding,[0,0,0,0,0,0,0,1]) AS d FROM spans ORDER BY d ASC LIMIT 10";
    let rls_vec = db.query_as_role(vec_sql, Some("rls_reader")).unwrap();
    assert_eq!(rls_vec.rows.len(), 10);
    assert_eq!(
        rls_vec.rows[0][0].as_str(),
        Some(z_sid_hex.as_str()),
        "after flush (RLS VectorOnly >4096 rows): Z must be row 0"
    );
    assert!(rls_vec.rows[0][1].as_f64().unwrap() < 1e-5);
    drop(db);

    let db2 = open_nocache(&dir.0);
    let r2_rls_vec = db2.query_as_role(vec_sql, Some("rls_reader")).unwrap();
    assert_eq!(r2_rls_vec.rows[0][0].as_str(), Some(z_sid_hex.as_str()));
}

/// RLS HybridRrf after post-build flush (forces `mem_rows == 0` prefilter branch > 4,096 rows).
#[test]
fn test_tra79_rls_rrf_post_build_flush_no_cache() {
    let dir = TempDir::new("rls_rrf_nocache");
    let (db, _, _, z_sid_hex) = seed_baseline_and_z(&dir.0);
    db.flush().unwrap();

    let rrf_sql = "SELECT span_id, RRF(BM25_SCORE('alphaterm'), COSINE_DISTANCE(embedding,[0,0,0,0,0,0,0,1])) AS rrf FROM spans ORDER BY rrf DESC LIMIT 10";
    let rls_rrf = db.query_as_role(rrf_sql, Some("rls_reader")).unwrap();
    assert_eq!(rls_rrf.rows.len(), 10);
    assert!(
        rls_rrf
            .rows
            .iter()
            .any(|r| r[0].as_str() == Some(z_sid_hex.as_str())),
        "after flush (RLS HybridRrf prefilter branch >4096 rows): Z ({z_sid_hex}) must appear in top-10 RRF rows"
    );
    drop(db);

    let db2 = open_nocache(&dir.0);
    let r2_rls_rrf = db2.query_as_role(rrf_sql, Some("rls_reader")).unwrap();
    assert!(
        r2_rls_rrf
            .rows
            .iter()
            .any(|r| r[0].as_str() == Some(z_sid_hex.as_str())),
        "after reopen (RLS HybridRrf): Z must appear in top-10 RRF rows"
    );
}

/// Recall check when `mem_rows > 0` with > 4,096 allowed rows + `attach_remote_ivf_vector_index`
/// deletes stale local `ivf_coverage.bin` so a later reload never resurrects local coverage.
#[test]
fn test_tra79_mem_rows_exact_recall_and_remote_attach_deletes_coverage() {
    let dir = TempDir::new("recall_and_remote");
    let data_dir = dir.0.join("db");
    let obj_dir = dir.0.join("obj");
    fs::create_dir_all(&data_dir).unwrap();
    let store = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    let base_ns = 1_700_000_000_000_000_000u64;

    let db = open_nocache(&data_dir);
    // 4,500 spans (> 4,096!) with deterministic varied unit-ish vectors + 1 exact target inside
    // the covered pre-build set!
    let target_tid = TraceId::new_random();
    let target_sid = SpanId::new_random();
    let qvec = vec![0.1f32, 0.2, 0.3, 0.4, 0.5, 0.6, 0.2, 0.1];

    let mut spans = Vec::with_capacity(4_501);
    let mut items = Vec::with_capacity(4_501);
    for i in 0..4_500usize {
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let mut emb = vec![0.0f32; 8];
        emb[i % 8] = 1.0;
        emb[(i * 3 + 1) % 8] += 0.15;
        spans.push(mk_span(
            tid,
            sid,
            base_ns + i as u64,
            "tenant_a",
            "bg",
            emb.clone(),
        ));
        items.push(IvfVectorItem {
            trace_id: tid,
            span_id: sid,
            vector: emb,
            tenant_id: "tenant_a".into(),
        });
    }
    spans.push(mk_span(
        target_tid,
        target_sid,
        base_ns + 5_000,
        "tenant_a",
        "exact target",
        qvec.clone(),
    ));
    items.push(IvfVectorItem {
        trace_id: target_tid,
        span_id: target_sid,
        vector: qvec.clone(),
        tenant_id: "tenant_a".into(),
    });
    db.ingest_spans(spans).unwrap();
    db.flush().unwrap();

    // Build IVF with nlist=64 so nprobe=sqrt(64)=8 probes a subset of clusters; with `mem_rows > 0`,
    // exact prefilter scoring must still deliver 100% recall on the covered exact target!
    let ivf_cfg = IvfBuildConfig {
        dim: 8,
        metric: DistanceMetric::Cosine,
        nlist: 64,
        ..IvfBuildConfig::default()
    };
    db.build_ivf_vector_index(&items, &ivf_cfg).unwrap();
    assert!(data_dir.join("indexes").join("ivf_coverage.bin").exists());

    // Leave 1 unrelated span in memtable (`mem_rows == 1 > 0`)!
    db.ingest_spans(vec![mk_span(
        TraceId::new_random(),
        SpanId::new_random(),
        base_ns + 9_000,
        "tenant_a",
        "memtable row",
        vec![-1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
    )])
    .unwrap();

    let res = db
        .query("SELECT span_id, COSINE_DISTANCE(embedding,[0.1,0.2,0.3,0.4,0.5,0.6,0.2,0.1]) AS d FROM spans ORDER BY d ASC LIMIT 5")
        .unwrap();
    assert_eq!(res.rows.len(), 5);
    assert_eq!(
        res.rows[0][0].as_str(),
        Some(target_sid.to_hex().as_str()),
        "mem_rows > 0 exact path must find exact top-1 target with 100% recall"
    );
    assert!(res.rows[0][1].as_f64().unwrap() < 1e-5);

    // Publish `.tivf` and attach remotely -> MUST delete local `indexes/ivf_coverage.bin`!
    let remote_bytes = IvfVectorIndex::publish_file_to_object_store(
        &data_dir.join("indexes").join("vectors.tivf"),
        store.as_ref(),
        "remote/t79.tivf",
    )
    .unwrap();
    db.attach_remote_ivf_vector_index("remote/t79.tivf", remote_bytes, store)
        .unwrap();
    assert!(
        !data_dir.join("indexes").join("ivf_coverage.bin").exists(),
        "TRA-79: attach_remote_ivf_vector_index MUST delete local indexes/ivf_coverage.bin"
    );
}

fn lcg_vec8(seed: &mut u64) -> Vec<f32> {
    let mut v = Vec::with_capacity(8);
    let mut norm_sq = 0.0f64;
    for _ in 0..8 {
        *seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let u = (((*seed >> 33) as f64) / ((1u64 << 31) as f64)) * 2.0 - 1.0;
        v.push(u as f32);
        norm_sq += u * u;
    }
    let inv = (norm_sq.sqrt().max(1e-6)) as f32;
    for x in &mut v {
        *x /= inv;
    }
    v
}

fn cosine_dist(a: &[f32], b: &[f32]) -> f32 {
    let mut dot = 0.0f64;
    let mut na = 0.0f64;
    let mut nb = 0.0f64;
    for (&x, &y) in a.iter().zip(b.iter()) {
        dot += (x as f64) * (y as f64);
        na += (x as f64) * (x as f64);
        nb += (y as f64) * (y as f64);
    }
    (1.0 - (dot / (na.sqrt() * nb.sqrt())).clamp(-1.0, 1.0)) as f32
}

/// Assert the first 5 rows (`span_id`, score) equal the brute-force expectation in order.
fn assert_top5_matches(label: &str, rows: &[Vec<JsonValue>], expected: &[(f32, &str)]) {
    assert!(
        rows.len() >= 5 && expected.len() >= 5,
        "{label}: need 5 rows and 5 expected entries, got {} and {}",
        rows.len(),
        expected.len()
    );
    for (i, (row, (score, id))) in rows.iter().zip(expected.iter()).take(5).enumerate() {
        assert_eq!(
            row[0].as_str(),
            Some(*id),
            "{label} row {i}: span_id must match brute force"
        );
        let got = row[1]
            .as_f64()
            .unwrap_or_else(|| panic!("{label} row {i}: score must be numeric, got {:?}", row[1]));
        assert!(
            (got - f64::from(*score)).abs() < 1e-5,
            "{label} row {i}: score {got} must match brute force {score}"
        );
    }
}

/// Covered segments stay on IVF while memtable rows are scored directly and merged accurately;
/// when no live segment is IVF-covered, exact brute-force fallback delivers 1.0 top-10 recall.
#[test]
fn test_tra79_discriminating_mem_rows_random_recall_exact() {
    use trajectdb::query::executor::{execute_statement_with_ctx, QueryExecutionContext};
    use trajectdb::query::parser::parse_query;

    let dir = TempDir::new("random_recall");
    let db = open_nocache(&dir.0);
    let base_ns = 1_700_000_000_000_000_000u64;
    let mut seed = 0x005E_ED79_u64;

    let mut spans = Vec::with_capacity(4_500);
    let mut items = Vec::with_capacity(4_500);
    let mut corpus: Vec<(String, Vec<f32>)> = Vec::with_capacity(4_501);
    for i in 0..4_500usize {
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let emb = lcg_vec8(&mut seed);
        corpus.push((sid.to_hex(), emb.clone()));
        spans.push(mk_span(tid, sid, base_ns + i as u64, "tenant_a", "rand", emb.clone()));
        items.push(IvfVectorItem {
            trace_id: tid,
            span_id: sid,
            vector: emb,
            tenant_id: "tenant_a".into(),
        });
    }
    db.ingest_spans(spans).unwrap();
    db.flush().unwrap();
    let ivf_cfg = IvfBuildConfig {
        dim: 8,
        metric: DistanceMetric::Cosine,
        nlist: 64,
        ..IvfBuildConfig::default()
    };
    db.build_ivf_vector_index(&items, &ivf_cfg).unwrap();

    // Add 1 memtable row (`mem_rows == 1 > 0`) alongside the covered segment!
    let m_tid = TraceId::new_random();
    let m_sid = SpanId::new_random();
    let m_emb = lcg_vec8(&mut seed);
    let m_sid_hex = m_sid.to_hex();
    corpus.push((m_sid_hex.clone(), m_emb.clone()));
    db.ingest_spans(vec![mk_span(
        m_tid,
        m_sid,
        base_ns + 9_999,
        "tenant_a",
        "mem",
        m_emb.clone(),
    )])
    .unwrap();

    // Part A: Covered segment stays on IVF while the live memtable row is included accurately!
    let mqstr = m_emb
        .iter()
        .map(|v| format!("{v:.6}"))
        .collect::<Vec<_>>()
        .join(",");
    let mstmt = parse_query(&format!(
        "SELECT span_id, COSINE_DISTANCE(embedding,[{mqstr}]) AS d FROM spans ORDER BY d ASC LIMIT 5"
    ))
    .unwrap();
    let mctx = QueryExecutionContext::default();
    let mres = execute_statement_with_ctx(&db, mstmt, None, "", &mctx).unwrap();
    assert_eq!(mres.rows.len(), 5);
    assert_eq!(
        mres.rows[0][0].as_str(),
        Some(m_sid_hex.as_str()),
        "memtable row must be ranked exact top-1 alongside IVF-covered segments"
    );
    assert!(mres.rows[0][1].as_f64().unwrap() < 1e-5);
    assert!(
        mctx.exec_stats.vector_topk_ivf_uses() >= 1,
        "covered segment must stay on IVF while memtable rows are present"
    );

    let corpus_map: std::collections::HashMap<&str, &[f32]> = corpus
        .iter()
        .map(|(id, emb)| (id.as_str(), emb.as_slice()))
        .collect();
    let mut qseed = 0xCAFE_BEEFu64;
    let mut total_hits = 0usize;
    for q_idx in 0..20usize {
        let qv = lcg_vec8(&mut qseed);
        let mut brute: Vec<(f32, &str)> = corpus
            .iter()
            .map(|(id, emb)| (cosine_dist(emb, &qv), id.as_str()))
            .collect();
        brute.sort_by(|a, b| a.0.total_cmp(&b.0));
        let expected_top10: std::collections::HashSet<&str> =
            brute.iter().take(10).map(|x| x.1).collect();
        let qstr = qv
            .iter()
            .map(|v| format!("{v:.6}"))
            .collect::<Vec<_>>()
            .join(",");
        let stmt = parse_query(&format!(
            "SELECT span_id, COSINE_DISTANCE(embedding,[{qstr}]) AS d FROM spans ORDER BY d ASC LIMIT 10"
        ))
        .unwrap();
        let ctx = QueryExecutionContext::default();
        let res = execute_statement_with_ctx(&db, stmt, None, "", &ctx).unwrap();
        assert_eq!(res.rows.len(), 10, "query {q_idx}: expected 10 rows");
        assert!(
            ctx.exec_stats.vector_topk_ivf_uses() >= 1,
            "query {q_idx}: covered segment must use IVF even with memtable rows"
        );
        let mut prev_d = f64::NEG_INFINITY;
        for row in &res.rows {
            let sid = row[0].as_str().unwrap();
            let d = row[1].as_f64().unwrap();
            assert!(d >= prev_d - 1e-6, "query {q_idx}: distances must be sorted ascending");
            prev_d = d;
            let expected_d = f64::from(cosine_dist(corpus_map[sid], &qv));
            assert!(
                (d - expected_d).abs() < 1e-4,
                "query {q_idx}: returned distance {d} must match exact distance {expected_d}"
            );
            if expected_top10.contains(sid) {
                total_hits += 1;
            }
        }
    }
    assert!(
        total_hits >= 150,
        "expected strong IVF+memtable top-10 recall across 20 random queries, got {total_hits}/200"
    );

    // Part B: When NO live segment is IVF-covered, SQL vector top-k MUST fall back to exact
    // brute-force scan (vector_topk_ivf_uses == 0) with 1.0 recall across all 20 random queries!
    let dir_uncov = TempDir::new("random_recall_uncovered");
    let db_uncov = open_nocache(&dir_uncov.0);
    let mut u_seed = 0x005E_ED80_u64;
    let mut u_spans = Vec::with_capacity(400);
    let mut u_corpus: Vec<(String, Vec<f32>)> = Vec::with_capacity(401);
    for i in 0..400usize {
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let emb = lcg_vec8(&mut u_seed);
        u_corpus.push((sid.to_hex(), emb.clone()));
        u_spans.push(mk_span(tid, sid, base_ns + i as u64, "tenant_a", "uncov", emb));
    }
    db_uncov.ingest_spans(u_spans).unwrap();
    db_uncov.flush().unwrap();
    // Build `.tivf` from an unrelated synthetic vector so zero live segments are IVF-covered.
    db_uncov
        .build_ivf_vector_index(
            &[IvfVectorItem {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                vector: vec![1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
                tenant_id: "other".into(),
            }],
            &IvfBuildConfig {
                dim: 8,
                metric: DistanceMetric::Cosine,
                nlist: 1,
                ..IvfBuildConfig::default()
            },
        )
        .unwrap();
    let um_tid = TraceId::new_random();
    let um_sid = SpanId::new_random();
    let um_emb = lcg_vec8(&mut u_seed);
    u_corpus.push((um_sid.to_hex(), um_emb.clone()));
    db_uncov
        .ingest_spans(vec![mk_span(um_tid, um_sid, base_ns + 9_999, "tenant_a", "umem", um_emb)])
        .unwrap();

    let mut uqseed = 0xCAFE_BEEFu64;
    for q_idx in 0..20usize {
        let qv = lcg_vec8(&mut uqseed);
        let mut brute: Vec<(f32, &str)> = u_corpus
            .iter()
            .map(|(id, emb)| (cosine_dist(emb, &qv), id.as_str()))
            .collect();
        brute.sort_by(|a, b| a.0.total_cmp(&b.0));
        let expected_top10: std::collections::HashSet<&str> =
            brute.iter().take(10).map(|x| x.1).collect();
        let qstr = qv
            .iter()
            .map(|v| format!("{v:.6}"))
            .collect::<Vec<_>>()
            .join(",");
        let stmt = parse_query(&format!(
            "SELECT span_id, COSINE_DISTANCE(embedding,[{qstr}]) AS d FROM spans ORDER BY d ASC LIMIT 10"
        ))
        .unwrap();
        let ctx = QueryExecutionContext::default();
        let res = execute_statement_with_ctx(&db_uncov, stmt, None, "", &ctx).unwrap();
        assert_eq!(
            ctx.exec_stats.vector_topk_ivf_uses(),
            0,
            "query {q_idx}: uncovered segments must use exact scan fallback (0 IVF uses)"
        );
        let got: std::collections::HashSet<&str> = res
            .rows
            .iter()
            .filter_map(|r| r[0].as_str())
            .collect();
        assert_eq!(
            got, expected_top10,
            "query {q_idx}: uncovered exact fallback recall must be 1.0 vs brute force"
        );
    }
}

/// Cap & directionality test: 300 post-build flushed spans across Cosine ASC/DESC, DOT DESC, and
/// RRF for both admin and a 5% RLS role + compaction preserves `ivf_covered_segments`.
#[test]
fn test_tra79_uncovered_cap_directions_rls_and_compaction_preserves_coverage() {
    let dir = TempDir::new("cap_and_compact");
    let db = open_nocache(&dir.0);
    let base_ns = 1_700_000_000_000_000_000u64;
    let mut seed = 0x79C0_FFEE_u64;

    // Seed two pre-build flushed segments (100 rows each, so compaction merges them cleanly).
    let mut pre_items = Vec::new();
    for seg_i in 0..2usize {
        let mut batch = Vec::new();
        for j in 0..100usize {
            let tid = TraceId::new_random();
            let sid = SpanId::new_random();
            let mut emb = lcg_vec8(&mut seed);
            // Keep pre-build vectors on the negative side of dim 0 so uncovered vectors dominate top-10.
            emb[0] = -emb[0].abs() - 0.5;
            let pid = if (seg_i * 100 + j) % 20 == 0 { "vip" } else { "other" };
            batch.push(mk_span(tid, sid, base_ns + (seg_i * 100 + j) as u64, pid, "pre", emb.clone()));
            pre_items.push(IvfVectorItem {
                trace_id: tid,
                span_id: sid,
                vector: emb,
                tenant_id: pid.into(),
            });
        }
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();
    }
    let ivf_cfg = IvfBuildConfig {
        dim: 8,
        metric: DistanceMetric::Cosine,
        nlist: 4,
        ..IvfBuildConfig::default()
    };
    db.build_ivf_vector_index(&pre_items, &ivf_cfg).unwrap();

    // Compact the two covered pre-build segments -> compacted output segment MUST remain covered!
    let pre_compact_ids: HashSet<u64> = parse_segment_ids_on_disk(&dir.0).into_iter().collect();
    let (compacted, _) = db.compact().unwrap();
    assert!(compacted >= 1, "expected pre-build segments to compact");
    let post_compact_ids: HashSet<u64> = parse_segment_ids_on_disk(&dir.0).into_iter().collect();
    assert_ne!(
        post_compact_ids, pre_compact_ids,
        "compaction should replace pre-build segments with a new merged segment ID"
    );
    let cov_after_compact = parse_ivf_coverage_file(&dir.0);
    assert_eq!(
        cov_after_compact, post_compact_ids,
        "compacted pre-build segment must preserve ivf_covered_segments on disk"
    );
    let after_compact = db
        .query("SELECT span_id, COSINE_DISTANCE(embedding,[1,0,0,0,0,0,0,0]) AS d FROM spans ORDER BY d ASC LIMIT 5")
        .unwrap();
    assert_eq!(after_compact.rows.len(), 5);
    assert!(
        after_compact.segments_scanned <= 1,
        "compacted covered segment must not trigger an extra uncovered scan (segments_scanned={})",
        after_compact.segments_scanned
    );

    // Register 5% RLS role ("vip_reader" owns `project_id = 'vip'`).
    db.create_role(RoleDef {
        role_name: "vip_reader".into(),
        api_key: Some("k-vip-79".into()),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["spans".into()]),
        created_ns: base_ns,
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_vip".into(),
        role_name: "vip_reader".into(),
        table_name: "spans".into(),
        filter_column: "project_id".into(),
        filter_value: "vip".into(),
        created_ns: base_ns,
    })
    .unwrap();

    // Now ingest and flush 300 uncovered spans (15 owned by 'vip' = 5%)!
    let mut post_spans = Vec::with_capacity(300);
    let mut post_meta: Vec<(String, String, Vec<f32>)> = Vec::with_capacity(300);
    for i in 0..300usize {
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let mut emb = lcg_vec8(&mut seed);
        emb[0] = 2.0 + (i as f32) * 0.05; // strictly higher positive alignment along dim 0
        let pid = if i % 20 == 0 { "vip" } else { "other" };
        let txt = if i % 30 == 0 { "betaterm post" } else { "post" };
        post_meta.push((sid.to_hex(), pid.into(), emb.clone()));
        post_spans.push(mk_span(tid, sid, base_ns + 10_000 + i as u64, pid, txt, emb));
    }
    db.ingest_spans(post_spans).unwrap();
    db.flush().unwrap();

    let q = [1.0f32, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
    // 1. Cosine ASC admin top-5 vs brute force over post_meta (all post_meta have cos_dist < pre_items).
    let mut expected_asc: Vec<(f32, &str)> = post_meta
        .iter()
        .map(|(id, _, emb)| (cosine_dist(emb, &q), id.as_str()))
        .collect();
    expected_asc.sort_by(|a, b| a.0.total_cmp(&b.0));
    let got_asc = db
        .query("SELECT span_id, COSINE_DISTANCE(embedding,[1,0,0,0,0,0,0,0]) AS d FROM spans ORDER BY d ASC LIMIT 5")
        .unwrap();
    assert_eq!(got_asc.rows.len(), 5);
    assert_top5_matches(
        "Cosine ASC top-5 vs brute force over 300 uncovered spans",
        &got_asc.rows,
        &expected_asc,
    );

    // 1b. Cosine DESC admin top-5 vs brute force over all spans (pre-build vectors have distance > 1).
    let mut expected_desc: Vec<(f32, String)> = pre_items
        .iter()
        .map(|it| (cosine_dist(&it.vector, &q), it.span_id.to_hex()))
        .chain(
            post_meta
                .iter()
                .map(|(id, _, emb)| (cosine_dist(emb, &q), id.clone())),
        )
        .collect();
    expected_desc.sort_by(|a, b| b.0.total_cmp(&a.0));
    let expected_desc_refs: Vec<(f32, &str)> = expected_desc
        .iter()
        .map(|(d, id)| (*d, id.as_str()))
        .collect();
    let got_desc = db
        .query("SELECT span_id, COSINE_DISTANCE(embedding,[1,0,0,0,0,0,0,0]) AS d FROM spans ORDER BY d DESC LIMIT 5")
        .unwrap();
    assert_eq!(got_desc.rows.len(), 5);
    assert_top5_matches(
        "Cosine DESC top-5 vs brute force over all spans",
        &got_desc.rows,
        &expected_desc_refs,
    );

    // 2. DOT DESC admin top-1 (highest dot = post_meta with largest emb[0]!).
    let mut expected_dot: Vec<(f32, &str)> = post_meta
        .iter()
        .map(|(id, _, emb)| (emb[0], id.as_str()))
        .collect();
    expected_dot.sort_by(|a, b| b.0.total_cmp(&a.0));
    let got_dot = db
        .query("SELECT span_id, DOT_PRODUCT(embedding,[1,0,0,0,0,0,0,0]) AS s FROM spans ORDER BY s DESC LIMIT 5")
        .unwrap();
    assert_eq!(got_dot.rows.len(), 5);
    assert_top5_matches(
        "DOT_PRODUCT DESC top-5 vs brute force over 300 uncovered spans",
        &got_dot.rows,
        &expected_dot,
    );

    // 3. 5% RLS Cosine ASC top-5 (must return ONLY 'vip' rows and match brute force over 'vip'!).
    let mut expected_vip: Vec<(f32, &str)> = post_meta
        .iter()
        .filter(|(_, p, _)| p == "vip")
        .map(|(id, _, emb)| (cosine_dist(emb, &q), id.as_str()))
        .collect();
    expected_vip.sort_by(|a, b| a.0.total_cmp(&b.0));
    let got_vip = db
        .query_as_role(
            "SELECT span_id, COSINE_DISTANCE(embedding,[1,0,0,0,0,0,0,0]) AS d FROM spans ORDER BY d ASC LIMIT 5",
            Some("vip_reader"),
        )
        .unwrap();
    assert_eq!(got_vip.rows.len(), 5);
    assert_top5_matches(
        "5% RLS Cosine ASC top-5 vs brute force over vip uncovered spans",
        &got_vip.rows,
        &expected_vip,
    );

    // 4. RRF admin & 5% RLS must both include top uncovered spans!
    let rrf_sql = "SELECT span_id, RRF(BM25_SCORE('betaterm'), COSINE_DISTANCE(embedding,[1,0,0,0,0,0,0,0])) AS rrf FROM spans ORDER BY rrf DESC LIMIT 10";
    let got_rrf_admin = db.query(rrf_sql).unwrap();
    assert_eq!(got_rrf_admin.rows.len(), 10);
    // Admin RRF is answered by the vector top-k snapshot route, which runs before the cost-based
    // route and caps neither leg, so the scores are an exact RRF (k = 60) over all 500 spans.
    // The vector leg ranks the 300 uncovered spans 1..=300 in `expected_asc` order (every
    // covered span is farther away). Only the 10 `betaterm` spans (i = 0, 30, ..., 270) are
    // BM25 hits. Each is in both legs, so it scores at least 1/70 + 1/360, more than 1/61,
    // the most a span in only one leg can score. So the 10 rows are exactly the `betaterm` spans,
    // and the 11th row is the best uncovered span without `betaterm` (score 1/(60 + its vector
    // rank)), which reaches the rows only through the vector leg. If uncovered segments were
    // skipped, the `betaterm` spans would score at most 1/61 and covered spans would take rows.
    let betaterm_ids: HashSet<&str> = post_meta
        .iter()
        .enumerate()
        .filter(|(i, _)| i % 30 == 0)
        .map(|(_, (id, _, _))| id.as_str())
        .collect();
    let got_admin_ids: HashSet<&str> = got_rrf_admin
        .rows
        .iter()
        .filter_map(|r| r[0].as_str())
        .collect();
    assert_eq!(
        got_admin_ids, betaterm_ids,
        "admin RRF top 10 must be exactly the 10 betaterm spans, got {:?}",
        got_rrf_admin.rows
    );
    for row in &got_rrf_admin.rows {
        let score = row[1]
            .as_f64()
            .unwrap_or_else(|| panic!("admin RRF score must be numeric, got {:?}", row[1]));
        assert!(
            score > 1.0 / 61.0 + 1e-9,
            "betaterm span {:?} must get a vector-leg contribution, RRF score {score}",
            row[0]
        );
    }
    let best_vector_only_pos = expected_asc
        .iter()
        .position(|(_, id)| !betaterm_ids.contains(id))
        .expect("an uncovered span without betaterm");
    let best_vector_only = expected_asc[best_vector_only_pos].1;
    let got_rrf_admin_11 = db.query(&rrf_sql.replace("LIMIT 10", "LIMIT 11")).unwrap();
    assert_eq!(got_rrf_admin_11.rows.len(), 11);
    assert_eq!(
        got_rrf_admin_11.rows[10][0].as_str(),
        Some(best_vector_only),
        "admin RRF row 11 must be the best uncovered span without betaterm, got {:?}",
        got_rrf_admin_11.rows
    );
    let vector_only_score = got_rrf_admin_11.rows[10][1].as_f64().unwrap_or_else(|| {
        panic!(
            "admin RRF score must be numeric, got {:?}",
            got_rrf_admin_11.rows[10][1]
        )
    });
    let want_vector_only_score = 1.0 / (60.0 + (best_vector_only_pos + 1) as f64);
    assert!(
        (vector_only_score - want_vector_only_score).abs() < 1e-9,
        "best uncovered span without betaterm must score 1/(60 + its vector rank {}) = {want_vector_only_score}, got {vector_only_score}",
        best_vector_only_pos + 1
    );
    let got_rrf_vip = db.query_as_role(rrf_sql, Some("vip_reader")).unwrap();
    assert_eq!(got_rrf_vip.rows.len(), 10);
    assert!(
        got_rrf_vip.rows.iter().any(|r| r[0].as_str() == Some(expected_vip[0].1)),
        "5% RLS RRF must surface best uncovered vip span"
    );
}

/// The full LWW reconcile behind `OPTIMIZE TABLE spans FINAL` (`reconcile_lww_full`) rewrites
/// every hot segment. When every input segment was covered by the local `.tivf`, the rewritten
/// segments must be recorded as covered too, so later IndexFirst vector queries do not decode them.
#[test]
fn test_tra79_optimize_final_full_reconcile_preserves_ivf_coverage() {
    let dir = TempDir::new("optimize_final_cov");
    let db = open_nocache(&dir.0);
    let base_ns = 1_700_000_000_000_000_000u64;
    let mut seed = 0x79F1_7A1C_u64;

    // Key K: v1 in segment A, v2 in segment B, so read-time LWW dedup is on.
    let k_tid = TraceId::new_random();
    let k_sid = SpanId::new_random();
    let k_v1_emb = vec![1.0f32, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
    let k_v2_emb = vec![0.0f32, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0];
    let mut items: Vec<IvfVectorItem> = Vec::new();
    for (ver, k_emb) in [(1i64, k_v1_emb), (2i64, k_v2_emb.clone())] {
        let mut batch = Vec::with_capacity(51);
        let mut k = mk_span(
            k_tid,
            k_sid,
            base_ns + ver as u64,
            "tenant_a",
            "lww key",
            k_emb,
        );
        k.attributes.insert("_version".into(), JsonValue::Int(ver));
        batch.push(k);
        for j in 0..50usize {
            let tid = TraceId::new_random();
            let sid = SpanId::new_random();
            let mut emb = lcg_vec8(&mut seed);
            // Keep fillers away from the K v2 direction so K v2 is the unique top-1.
            emb[7] = -emb[7].abs() - 0.5;
            batch.push(mk_span(
                tid,
                sid,
                base_ns + 1_000 + (ver as u64) * 100 + j as u64,
                "tenant_a",
                "filler",
                emb.clone(),
            ));
            items.push(IvfVectorItem {
                trace_id: tid,
                span_id: sid,
                vector: emb,
                tenant_id: "tenant_a".into(),
            });
        }
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();
    }
    items.push(IvfVectorItem {
        trace_id: k_tid,
        span_id: k_sid,
        vector: k_v2_emb,
        tenant_id: "tenant_a".into(),
    });
    assert!(
        dir.0.join("lww_unreconciled").exists(),
        "fixture must leave read-time LWW dedup on so the full reconcile runs"
    );
    // One list, so the auto-probe always scans it and the top-1 check is deterministic.
    let ivf_cfg = IvfBuildConfig {
        dim: 8,
        metric: DistanceMetric::Cosine,
        nlist: 1,
        ..IvfBuildConfig::default()
    };
    db.build_ivf_vector_index(&items, &ivf_cfg).unwrap();

    let pre_ids: HashSet<u64> = parse_segment_ids_on_disk(&dir.0).into_iter().collect();
    assert_eq!(pre_ids.len(), 2, "expected two flushed pre-build segments");
    assert_eq!(
        parse_ivf_coverage_file(&dir.0),
        pre_ids,
        "both pre-build segments must start out covered"
    );

    let (segs, _ssts, _dedup_cleared) = db
        .reconcile_lww_full()
        .unwrap()
        .expect("with LWW dedup on, the full reconcile must run");
    assert!(segs >= 2, "the full reconcile must rewrite both segments, got {segs}");

    let post_ids: HashSet<u64> = parse_segment_ids_on_disk(&dir.0).into_iter().collect();
    let new_ids: HashSet<u64> = post_ids.difference(&pre_ids).copied().collect();
    assert!(
        !new_ids.is_empty(),
        "the full reconcile must write new segments: pre={pre_ids:?} post={post_ids:?}"
    );
    assert_eq!(
        parse_ivf_coverage_file(&dir.0),
        new_ids,
        "OPTIMIZE ... FINAL must record exactly the rewritten, fully covered segments in ivf_coverage.bin"
    );

    let vec_sql = "SELECT span_id, COSINE_DISTANCE(embedding,[0,0,0,0,0,0,0,1]) AS d FROM spans ORDER BY d ASC LIMIT 5";
    let res = db.query(vec_sql).unwrap();
    assert_eq!(res.rows.len(), 5);
    assert_eq!(res.rows[0][0].as_str(), Some(k_sid.to_hex().as_str()));
    assert!(res.rows[0][1].as_f64().unwrap() < 1e-3);
    assert_eq!(
        res.rows
            .iter()
            .filter(|r| r[0].as_str() == Some(k_sid.to_hex().as_str()))
            .count(),
        1,
        "only the winning K version may survive the reconcile"
    );
    drop(db);

    let db2 = open_nocache(&dir.0);
    let reopened = db2.query(vec_sql).unwrap();
    assert_eq!(reopened.rows[0][0].as_str(), Some(k_sid.to_hex().as_str()));
}

/// The background tenant repack (`AutoTenantCompactor`) replaces mixed-tenant segments with
/// tenant-pure ones. Repacking only covered inputs must keep the outputs covered.
#[test]
fn test_tra79_background_tenant_repack_preserves_ivf_coverage() {
    let dir = TempDir::new("repack_cov");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    cfg.auto_tenant_compaction = AutoTenantCompactorConfig {
        enabled: true,
        // Only the explicit trigger below may run a pass.
        check_interval: Duration::from_secs(3_600),
        min_mixed_segments: 2,
        tenant_split_threshold_rows: 100,
        auto_upgrade_scores_scol: false,
        max_segments_per_cycle: 16,
    };
    let db = TrajectDb::open(cfg).unwrap();
    let base_ns = 1_700_000_000_000_000_000u64;
    let mut seed = 0x79AE_9ACC_u64;

    let mut items: Vec<IvfVectorItem> = Vec::with_capacity(440);
    for batch_i in 0..2usize {
        let mut batch = Vec::with_capacity(220);
        for i in 0..220usize {
            let tenant = if i.is_multiple_of(2) {
                "tenant_alpha"
            } else {
                "tenant_beta"
            };
            let tid = TraceId::new_random();
            let sid = SpanId::new_random();
            let emb = lcg_vec8(&mut seed);
            batch.push(mk_span(
                tid,
                sid,
                base_ns + (batch_i * 1_000 + i) as u64,
                tenant,
                "repack",
                emb.clone(),
            ));
            items.push(IvfVectorItem {
                trace_id: tid,
                span_id: sid,
                vector: emb,
                tenant_id: tenant.into(),
            });
        }
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();
    }
    // One list, so the auto-probe always scans it and the top-1 check is deterministic.
    let ivf_cfg = IvfBuildConfig {
        dim: 8,
        metric: DistanceMetric::Cosine,
        nlist: 1,
        ..IvfBuildConfig::default()
    };
    db.build_ivf_vector_index(&items, &ivf_cfg).unwrap();

    let pre_ids: HashSet<u64> = parse_segment_ids_on_disk(&dir.0).into_iter().collect();
    assert_eq!(
        parse_ivf_coverage_file(&dir.0),
        pre_ids,
        "both mixed pre-build segments must start out covered"
    );

    assert!(db.trigger_auto_tenant_compaction_and_wait(Duration::from_secs(60)));
    let stats = db.auto_tenant_compactor_stats().unwrap();
    assert!(
        stats.segments_repacked >= 2 && stats.errors == 0,
        "expected the background pass to repack both mixed segments, got {stats:?}"
    );

    let post_ids: HashSet<u64> = parse_segment_ids_on_disk(&dir.0).into_iter().collect();
    let new_ids: Vec<u64> = post_ids.difference(&pre_ids).copied().collect();
    assert!(!new_ids.is_empty(), "the repack must create new segment ids");
    let cov = parse_ivf_coverage_file(&dir.0);
    for id in &new_ids {
        assert!(
            cov.contains(id),
            "repacked output segment {id} must be recorded as covered, got {cov:?}"
        );
    }
    for id in pre_ids.difference(&post_ids) {
        assert!(
            !cov.contains(id),
            "retired input segment {id} must leave ivf_coverage.bin, got {cov:?}"
        );
    }

    // Correctness after the repack: the exact item vector is still row 0 with distance 0.
    let target = &items[123];
    let qstr = target
        .vector
        .iter()
        .map(|v| format!("{v:.6}"))
        .collect::<Vec<_>>()
        .join(",");
    let res = db
        .query(&format!(
            "SELECT span_id, COSINE_DISTANCE(embedding,[{qstr}]) AS d FROM spans ORDER BY d ASC LIMIT 5"
        ))
        .unwrap();
    assert_eq!(res.rows.len(), 5);
    assert_eq!(
        res.rows[0][0].as_str(),
        Some(target.span_id.to_hex().as_str())
    );
    assert!(res.rows[0][1].as_f64().unwrap() < 1e-3);
}
