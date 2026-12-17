//! Comprehensive Adversarial Red-Team Regression Suite for TrajectDB v1.12.0 Track 3C & Engine
//! (Red-Team Fixer Swarm 5 — 13 Verified Findings):
//! 1.  RT5-P0-1: Cross-tenant `(TraceId, SpanId)` collision & zero global corpus IDF side-channel.
//! 2.  RT5-P0-2: LWW tombstone non-resurrection, LWW embedding recomputation, & GDPR-deleted vectors.
//! 3.  RT5-P0-3: `EXPLAIN` / `EXPLAIN ANALYZE` / `EXPLAIN ESTIMATE` RBAC & cross-tenant oracle closure.
//! 4.  RT5-P0-4: `RELEASE SAVEPOINT`, `COMMIT/ROLLBACK AND CHAIN`, & `BEGIN READ ONLY` write guard.
//! 5.  RT5-P0-5: 20-level nested CTE/subquery on 2 MiB debug stack, depth cap, & single CTE eval.
//! 6.  RT5-P1-6: Active RLS zero top-K starvation & `inline_tenant` column mismatch fallback.
//! 7.  RT5-P1-7: CBO hybrid search correctness guards, non-Cosine guard, `OFFSET >= 8192`,
//!     swapped `RRF(vec, bm25, k, w0, w1)` weights, & multi-`BM25_SCORE` cache keying.
//! 8.  RT5-P1-8: Zero-norm cosine empty & NaN/Inf rejection, >50% deleted BM25 live df, & monotonic scalar RRF.
//! 9.  RT5-P1-9: `VERSION()` dialect tag, `system.databases` restriction, RO role `BEGIN READ ONLY`, & duplicate tx guard.
//! 10. RT1-P0-2: Vectorized join/agg `(l.l_quantity = 999 OR false)` predicate NOT silently dropped.
//! 11. RT2-P0-1: Read-only replica `ensure_writable()?` coverage & in-memory OIDC role resolution (`can_write = false`).
//! 12. RT2-P0-4 & RT2-P0-5: Fail-closed `CatalogV3::open` & atomic single-flight `refresh_object_store_manifest_nonblocking`.
//! 13. RT2-P0-2 & RT2-P1-16: Multi-prefix `cmd_reader` mounting all shards + KMS-enabled `cmd_gc`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::cluster::geo_replication::{GeoResidencyPolicy, RegionId};
use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::aead::KeyRing;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::query::ast::Statement;
use trajectdb::query::parser::parse_query;
use trajectdb::query::planner::extract_hybrid_order_spec;
use trajectdb::query::streaming_alerts::{
    AlertCondition, AlertRule, AlertSeverity, AlertSinkConfig,
};
use trajectdb::security::{sign_jwt_hs256, OidcConfig, RlsPolicy, RoleDef};
use trajectdb::storage::branching::MergeConflictPolicy;
use trajectdb::storage::compactor::{ManifestCatalog, ManifestEvalSstEntry};
use trajectdb::storage::fulltext::FullTextIndex;
use trajectdb::storage::ivf_vector::{
    IvfBuildConfig, IvfQuantBits, IvfVectorIndex, IvfVectorItem,
};
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::storage::vector::DistanceMetric;
use trajectdb::streaming::incremental_mv::{RollupMetricSpec, RollupViewDef};
use trajectdb::{DbConfig, DbError, TrajectDb};

const TRAJECTDB_BIN: &str = env!("CARGO_BIN_EXE_trajectdb");

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_v112_rt5_{label}_{}_{}",
            std::process::id(),
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixed_ids(a: u64, b: u64) -> (TraceId, SpanId) {
    let mut t = [0u8; 16];
    t[0..8].copy_from_slice(&a.to_be_bytes());
    t[8..16].copy_from_slice(&b.to_be_bytes());
    (TraceId(t), SpanId(b.to_be_bytes()))
}

fn make_span(
    trace_id: TraceId,
    span_id: SpanId,
    project_id: &str,
    user_id: &str,
    input_text: &str,
    embedding: Vec<f32>,
) -> Span {
    let mut sp = Span {
        trace_id,
        span_id,
        name: "llm.call".to_string(),
        kind: SpanKind::Llm,
        user_id: user_id.to_string(),
        input_messages: vec![ChatMessage::new("user", input_text)],
        output_text: format!("resp:{input_text}"),
        embedding: Some(embedding),
        status: SpanStatus::Ok,
        start_ns: 1_700_000_000_000_000_000,
        end_ns: 1_700_000_000_100_000_000,
        ..Span::default()
    };
    sp.attributes.insert(
        "project_id".into(),
        JsonValue::String(project_id.to_string()),
    );
    sp.attributes.insert(
        "org_id".into(),
        JsonValue::String(format!("org_{project_id}")),
    );
    sp
}

fn create_rls_role(db: &TrajectDb, role_name: &str, project_id: &str, can_write: bool) {
    db.create_role(RoleDef {
        role_name: role_name.into(),
        is_superuser: false,
        can_write,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: None,
        created_ns: 1,
    })
    .expect("create role");
    db.create_policy(RlsPolicy {
        policy_name: format!("pol_{role_name}"),
        table_name: "*".into(),
        role_name: role_name.into(),
        filter_column: "project_id".into(),
        filter_value: project_id.into(),
        created_ns: 1,
    })
    .expect("create policy");
}

fn json_as_f64(v: &JsonValue) -> f64 {
    match v {
        JsonValue::Float(f) => *f,
        JsonValue::Int(i) => *i as f64,
        other => panic!("expected numeric JSON value, got {other:?}"),
    }
}

fn json_as_i64(v: &JsonValue) -> i64 {
    match v {
        JsonValue::Int(i) => *i,
        JsonValue::Float(f) => *f as i64,
        other => panic!("expected integer JSON value, got {other:?}"),
    }
}

fn json_as_str(v: &JsonValue) -> &str {
    match v {
        JsonValue::String(s) => s.as_str(),
        other => panic!("expected string JSON value, got {other:?}"),
    }
}

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind port 0");
    l.local_addr().unwrap().port()
}

fn http_get(addr: &str, path: &str) -> Result<(u16, String), String> {
    let sock: SocketAddr = addr.parse().map_err(|e| format!("{e}"))?;
    let mut s =
        TcpStream::connect_timeout(&sock, Duration::from_secs(2)).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).map_err(|e| e.to_string())?;
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    let head = String::from_utf8_lossy(&raw[..sep]);
    let code = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| format!("missing status code: {head}"))?;
    let body = String::from_utf8_lossy(&raw[sep + 4..]).to_string();
    Ok((code, body))
}

// ============================================================================
// 1. RT5-P0-1: Cross-Tenant Content/Vector Oracle & Zero Global Corpus IDF Side-Channel
// ============================================================================
#[test]
fn test_rt5_p0_1_cross_tenant_collision_and_zero_idf_side_channel() {
    // 1a. Direct FullTextIndex tenant-scoped key isolation + TIZ3 persistence round-trip
    let (shared_tid, shared_sid) = fixed_ids(0xAA11, 0xBB22);
    let mut ft = FullTextIndex::new();
    ft.index_document_scoped(
        "tenant_a",
        shared_tid,
        shared_sid,
        &["quantum widget alpha"],
        &[],
    );
    ft.index_document_scoped(
        "tenant_b",
        shared_tid,
        shared_sid,
        &["secret banana gamma"],
        &[],
    );
    assert!(ft.has_scoped_document("tenant_a", shared_tid, shared_sid));
    assert!(ft.has_scoped_document("tenant_b", shared_tid, shared_sid));

    let bytes = ft.to_bytes().expect("serialize TIZ5");
    assert_eq!(&bytes[..4], b"TIZ5", "non-empty tenant scopes must persist in TIZ5 format");
    let ft_reloaded = FullTextIndex::from_bytes(&bytes).expect("reload TIZ5");
    assert!(ft_reloaded.has_scoped_document("tenant_a", shared_tid, shared_sid));
    assert!(ft_reloaded.has_scoped_document("tenant_b", shared_tid, shared_sid));

    let allowed_a: HashSet<(String, TraceId, SpanId)> =
        [("tenant_a".to_string(), shared_tid, shared_sid)]
            .into_iter()
            .collect();
    let hits_a_quantum = ft_reloaded.search_with_scoped_corpus("quantum", 10, &allowed_a);
    assert_eq!(hits_a_quantum.len(), 1, "tenant_a doc must NOT be shadowed by tenant_b");
    let hits_a_secret = ft_reloaded.search_with_scoped_corpus("banana", 10, &allowed_a);
    assert!(hits_a_secret.is_empty(), "tenant_a must NEVER see tenant_b terms");

    // 1b. End-to-end TrajectDb: colliding (TraceId, SpanId), colliding vector, & zero IDF side-channel
    let dir = TempDirGuard::new("p0_1");
    let mut cfg = DbConfig::new(dir.path());
    cfg.vector_dim = 4;
    cfg.auto_sketch_embeddings = false;
    let db = TrajectDb::open(cfg).expect("open db");
    create_rls_role(&db, "role_a", "proj_a", false);
    create_rls_role(&db, "role_b", "proj_b", false);

    // Tenant A has 3 spans including the colliding (shared_tid, shared_sid).
    let (t_a2, s_a2) = fixed_ids(0xAA12, 0xBB23);
    let (t_a3, s_a3) = fixed_ids(0xAA13, 0xBB24);
    db.ingest_spans(vec![
        make_span(
            shared_tid,
            shared_sid,
            "proj_a",
            "user_a",
            "quantum widget alpha",
            vec![1.0, 0.0, 0.0, 0.0],
        ),
        make_span(
            t_a2,
            s_a2,
            "proj_a",
            "user_a",
            "ordinary neutral span",
            vec![0.0, 0.0, 1.0, 0.0],
        ),
        make_span(
            t_a3,
            s_a3,
            "proj_a",
            "user_a",
            "another neutral span",
            vec![0.0, 0.0, 0.0, 1.0],
        ),
    ])
    .expect("ingest tenant A");

    // Tenant B ingests the EXACT SAME (shared_tid, shared_sid) with orthogonal vector [0,1,0,0]
    // and different text.
    db.ingest_span(make_span(
        shared_tid,
        shared_sid,
        "proj_b",
        "user_b",
        "classified banana secret",
        vec![0.0, 1.0, 0.0, 0.0],
    ))
    .expect("ingest tenant B colliding span");
    db.flush().expect("flush");

    // Poison .tivf with empty tenant_id (so inline_tenant is bypassed) and ONLY Tenant B's
    // colliding embedding [0,1,0,0] under (shared_tid, shared_sid)!
    let ivf_items = vec![
        IvfVectorItem {
            trace_id: shared_tid,
            span_id: shared_sid,
            tenant_id: String::new(),
            vector: vec![0.0, 1.0, 0.0, 0.0],
        },
        IvfVectorItem {
            trace_id: t_a2,
            span_id: s_a2,
            tenant_id: String::new(),
            vector: vec![0.0, 0.0, 1.0, 0.0],
        },
        IvfVectorItem {
            trace_id: t_a3,
            span_id: s_a3,
            tenant_id: String::new(),
            vector: vec![0.0, 0.0, 0.0, 1.0],
        },
    ];
    let ivf_cfg = IvfBuildConfig {
        dim: 4,
        metric: DistanceMetric::Cosine,
        nlist: 1,
        rabitq_bits: IvfQuantBits::Bits4,
        ..IvfBuildConfig::default()
    };
    db.build_ivf_vector_index(&ivf_items, &ivf_cfg)
        .expect("build ivf");

    // Verify Tenant A's vector distance against [0,1,0,0] is recomputed from Tenant A's own
    // [1,0,0,0] embedding (~1.0), NEVER matching Tenant B's [0,1,0,0] (~0.0)!
    let vec_res = db
        .query_as_role(
            "SELECT span_id, COSINE_DISTANCE(embedding, [0.0, 1.0, 0.0, 0.0]) AS dist \
             FROM spans ORDER BY dist ASC LIMIT 3",
            Some("role_a"),
        )
        .expect("role_a vector query");
    assert_eq!(vec_res.rows.len(), 3);
    for row in &vec_res.rows {
        let d = json_as_f64(&row[1]);
        assert!(
            d > 0.9,
            "Tenant A must NEVER match Tenant B's colliding [0,1,0,0] embedding, got dist={d}"
        );
    }

    // Measure Tenant A's exact BM25_SCORE('quantum') BEFORE Tenant B floods the corpus with "quantum"
    let bm25_before = db
        .query_as_role(
            "SELECT span_id, BM25_SCORE('quantum') AS sc \
             FROM spans ORDER BY sc DESC LIMIT 5",
            Some("role_a"),
        )
        .expect("role_a bm25 before");
    assert!(!bm25_before.rows.is_empty(), "Tenant A must find its 'quantum' span");
    let score_before = json_as_f64(&bm25_before.rows[0][1]);
    assert!(score_before > 0.0, "expected positive BM25 score, got {score_before}");

    // Tenant B ingests 120 spans containing "quantum" (would drastically alter global corpus df/IDF!)
    let mut flood = Vec::with_capacity(120);
    for i in 0..120u64 {
        let (tid, sid) = fixed_ids(0xBB00 + i, 0xCC00 + i);
        flood.push(make_span(
            tid,
            sid,
            "proj_b",
            "user_b",
            "quantum quantum quantum noise flood",
            vec![0.0, 1.0, 0.0, 0.0],
        ));
    }
    db.ingest_spans(flood).expect("ingest tenant B flood");
    db.flush().expect("flush flood");

    // Re-measure Tenant A's BM25_SCORE('quantum') — MUST be bit-for-bit identical!
    let bm25_after = db
        .query_as_role(
            "SELECT span_id, BM25_SCORE('quantum') AS sc \
             FROM spans ORDER BY sc DESC LIMIT 5",
            Some("role_a"),
        )
        .expect("role_a bm25 after");
    assert!(!bm25_after.rows.is_empty());
    let score_after = json_as_f64(&bm25_after.rows[0][1]);
    assert!(
        (score_before - score_after).abs() < 1e-12,
        "Cross-tenant IDF side-channel detected! before={score_before} after={score_after}"
    );
}

// ============================================================================
// 2. RT5-P0-2: LWW Tombstone Non-Resurrection & GDPR-Deleted Vectors
// ============================================================================
#[test]
fn test_rt5_p0_2_lww_tombstone_no_resurrection_and_gdpr_deleted_vectors() {
    let dir = TempDirGuard::new("p0_2");
    let (t_tomb, s_tomb) = fixed_ids(0x1001, 0x2001);
    let (t_gdpr, s_gdpr) = fixed_ids(0x1002, 0x2002);
    let (t_upd, s_upd) = fixed_ids(0x1003, 0x2003);
    let (t_live, s_live) = fixed_ids(0x1004, 0x2004);

    {
        let mut cfg = DbConfig::new(dir.path());
        cfg.vector_dim = 4;
        cfg.auto_sketch_embeddings = false;
        let db = TrajectDb::open(cfg).expect("open db");

        let mut sp_tomb = make_span(
            t_tomb,
            s_tomb,
            "proj_1",
            "user_ok",
            "dragonfire unique token",
            vec![1.0, 0.0, 0.0, 0.0],
        );
        sp_tomb
            .attributes
            .insert("_version".into(), JsonValue::Int(1));
        sp_tomb
            .attributes
            .insert("is_deleted".into(), JsonValue::Int(0));

        let sp_gdpr = make_span(
            t_gdpr,
            s_gdpr,
            "proj_1",
            "gdpr_victim",
            "phoenix gdpr secret",
            vec![0.0, 1.0, 0.0, 0.0],
        );

        let mut sp_upd = make_span(
            t_upd,
            s_upd,
            "proj_1",
            "user_ok",
            "phoenix updated span",
            vec![0.0, 0.0, 1.0, 0.0],
        );
        sp_upd
            .attributes
            .insert("_version".into(), JsonValue::Int(1));

        let sp_live = make_span(
            t_live,
            s_live,
            "proj_1",
            "user_ok",
            "survivor live anchor",
            vec![0.0, 0.0, 0.0, 1.0],
        );

        db.ingest_spans(vec![sp_tomb, sp_gdpr, sp_upd, sp_live])
            .expect("ingest v1");
        db.flush().expect("flush seg 1");

        // Build .tivf with ALL 4 v1 vectors
        let ivf_items = vec![
            IvfVectorItem {
                trace_id: t_tomb,
                span_id: s_tomb,
                tenant_id: "proj_1".into(),
                vector: vec![1.0, 0.0, 0.0, 0.0],
            },
            IvfVectorItem {
                trace_id: t_gdpr,
                span_id: s_gdpr,
                tenant_id: "proj_1".into(),
                vector: vec![0.0, 1.0, 0.0, 0.0],
            },
            IvfVectorItem {
                trace_id: t_upd,
                span_id: s_upd,
                tenant_id: "proj_1".into(),
                vector: vec![0.0, 0.0, 1.0, 0.0],
            },
            IvfVectorItem {
                trace_id: t_live,
                span_id: s_live,
                tenant_id: "proj_1".into(),
                vector: vec![0.0, 0.0, 0.0, 1.0],
            },
        ];
        let ivf_cfg = IvfBuildConfig {
            dim: 4,
            metric: DistanceMetric::Cosine,
            nlist: 1,
            rabitq_bits: IvfQuantBits::Bits4,
            ..IvfBuildConfig::default()
        };
        db.build_ivf_vector_index(&ivf_items, &ivf_cfg)
            .expect("build ivf");

        // Write LWW tombstone (_version = 2, is_deleted = 1) for (t_tomb, s_tomb)
        // AND LWW embedding update (_version = 2, embedding = [0, 0, 0, 1]) for (t_upd, s_upd)
        let mut tomb_v2 = make_span(
            t_tomb,
            s_tomb,
            "proj_1",
            "user_ok",
            "tombstoned",
            vec![1.0, 0.0, 0.0, 0.0],
        );
        tomb_v2
            .attributes
            .insert("_version".into(), JsonValue::Int(2));
        tomb_v2
            .attributes
            .insert("is_deleted".into(), JsonValue::Int(1));

        let mut upd_v2 = make_span(
            t_upd,
            s_upd,
            "proj_1",
            "user_ok",
            "phoenix updated span",
            vec![0.0, 0.0, 0.0, 1.0],
        );
        upd_v2
            .attributes
            .insert("_version".into(), JsonValue::Int(2));
        upd_v2
            .attributes
            .insert("is_deleted".into(), JsonValue::Int(0));

        db.ingest_spans(vec![tomb_v2, upd_v2])
            .expect("ingest LWW v2 updates");

        // Hybrid search MUST NOT resurrect LWW tombstone (t_tomb, s_tomb)!
        let tomb_hex = s_tomb.to_hex();
        for sql in [
            "SELECT span_id FROM spans ORDER BY BM25_SCORE('dragonfire') DESC LIMIT 10",
            "SELECT span_id FROM spans ORDER BY COSINE_DISTANCE(embedding, [1.0, 0.0, 0.0, 0.0]) ASC LIMIT 10",
            "SELECT span_id FROM spans ORDER BY RRF(BM25_SCORE('dragonfire'), COSINE_DISTANCE(embedding, [1.0, 0.0, 0.0, 0.0])) DESC LIMIT 10",
        ] {
            let res = db.query(sql).expect("hybrid query with LWW tombstone");
            for r in &res.rows {
                assert_ne!(
                    json_as_str(&r[0]),
                    tomb_hex,
                    "LWW tombstone resurrected by SQL: {sql}"
                );
            }
        }

        // LWW-updated (t_upd, s_upd) MUST have its vector distance recomputed from winning [0,0,0,1]
        // (distance ~1.0 to stale [0,0,1,0], distance ~0.0 to new [0,0,0,1])!
        let upd_hex = s_upd.to_hex();
        let upd_res = db
            .query(
                "SELECT span_id, COSINE_DISTANCE(embedding, [0.0, 0.0, 1.0, 0.0]) AS stale_d \
                 FROM spans ORDER BY stale_d ASC LIMIT 10",
            )
            .expect("query updated vector");
        let upd_row = upd_res
            .rows
            .iter()
            .find(|r| json_as_str(&r[0]) == upd_hex)
            .expect("updated span must be present");
        let stale_d = json_as_f64(&upd_row[1]);
        assert!(
            stale_d > 0.9,
            "LWW-updated span must NOT use stale .tivf distance (expected >0.9, got {stale_d})"
        );

        // Now execute GDPR right-to-be-forgotten deletion for `gdpr_victim`!
        db.delete_user_data("gdpr_victim")
            .expect("GDPR delete_user_data");

        // Verify GDPR-deleted vector is COMPLETELY ABSENT from search_vector_ivf, search_vector_raw, and SQL hybrid!
        let (ivf_hits, _) = db
            .search_vector_ivf(&[0.0, 1.0, 0.0, 0.0], 10, 4, None)
            .expect("search_vector_ivf");
        assert!(
            !ivf_hits.iter().any(|h| h.span_id == s_gdpr),
            "GDPR-deleted vector leaked in search_vector_ivf!"
        );

        let raw_hits = db
            .search_vector_raw(&[0.0, 1.0, 0.0, 0.0], 10)
            .expect("search_vector_raw");
        assert!(
            !raw_hits.iter().any(|h| h.span_id == s_gdpr),
            "GDPR-deleted vector leaked in search_vector_raw!"
        );

        let gdpr_hex = s_gdpr.to_hex();
        let sql_hits = db
            .query(
                "SELECT span_id FROM spans \
                 ORDER BY RRF(BM25_SCORE('phoenix'), COSINE_DISTANCE(embedding, [0.0, 1.0, 0.0, 0.0])) DESC LIMIT 10",
            )
            .expect("hybrid after GDPR delete");
        assert!(
            !sql_hits.rows.iter().any(|r| json_as_str(&r[0]) == gdpr_hex),
            "GDPR-deleted span leaked in SQL hybrid search!"
        );
    }

    // Reopen from disk and confirm GDPR-deleted vector STILL cannot return from persisted vectors.tivf!
    let mut cfg = DbConfig::new(dir.path());
    cfg.vector_dim = 4;
    cfg.auto_sketch_embeddings = false;
    let db_reopened = TrajectDb::open(cfg).expect("reopen db");
    let (ivf_hits_reopened, _) = db_reopened
        .search_vector_ivf(&[0.0, 1.0, 0.0, 0.0], 10, 4, None)
        .expect("search_vector_ivf after reopen");
    assert!(
        !ivf_hits_reopened.iter().any(|h| h.span_id == s_gdpr),
        "GDPR-deleted vector resurrected from vectors.tivf after restart!"
    );
}

// ============================================================================
// 3. RT5-P0-3: Cross-Tenant EXPLAIN / EXPLAIN ANALYZE / EXPLAIN ESTIMATE Oracle & RBAC
// ============================================================================
#[test]
fn test_rt5_p0_3_explain_rbac_and_cross_tenant_oracle_closed() {
    let dir = TempDirGuard::new("p0_3");
    let db = TrajectDb::open(DbConfig::new(dir.path())).expect("open db");
    create_rls_role(&db, "role_a", "proj_a", true);
    create_rls_role(&db, "role_b", "proj_b", true);

    // Role B creates its own private custom table and inserts 25 rows.
    db.query_as_role(
        "CREATE TABLE tenant_b_secrets (id INT64, project_id STRING, secret STRING)",
        Some("role_b"),
    )
    .expect("role_b create table");
    for i in 0..25 {
        db.query_as_role(
            &format!(
                "INSERT INTO tenant_b_secrets (id, project_id, secret) VALUES ({i}, 'proj_b', 'topsecret_{i}')"
            ),
            Some("role_b"),
        )
        .expect("role_b insert");
    }

    // Ingest 40 spans for proj_b and 3 spans for proj_a, then flush.
    for i in 0..40u64 {
        let (tid, sid) = fixed_ids(0x3000 + i, 0x4000 + i);
        db.ingest_span(make_span(
            tid,
            sid,
            "proj_b",
            "u_b",
            "victim corpus text",
            vec![1.0, 0.0, 0.0, 0.0],
        ))
        .unwrap();
    }
    for i in 0..3u64 {
        let (tid, sid) = fixed_ids(0x3100 + i, 0x4100 + i);
        db.ingest_span(make_span(
            tid,
            sid,
            "proj_a",
            "u_a",
            "tenant a corpus text",
            vec![0.0, 1.0, 0.0, 0.0],
        ))
        .unwrap();
    }
    db.flush().expect("flush");

    // All unauthorized EXPLAIN / EXPLAIN ANALYZE / EXPLAIN ESTIMATE vectors MUST be rejected!
    let forbidden_queries = [
        "EXPLAIN SELECT * FROM system.query_log",
        "EXPLAIN ANALYZE SELECT * FROM system.query_log",
        "EXPLAIN ESTIMATE SELECT * FROM system.query_log",
        "EXPLAIN SELECT span_id FROM spans UNION ALL SELECT query FROM system.query_log",
        "EXPLAIN SELECT span_id FROM spans ORDER BY (SELECT count(*) FROM system.query_log)",
        "EXPLAIN SELECT * FROM tenant_b_secrets",
        "EXPLAIN ANALYZE SELECT * FROM tenant_b_secrets",
        "EXPLAIN ESTIMATE SELECT * FROM tenant_b_secrets",
    ];
    for sql in forbidden_queries {
        let res = db.query_as_role(sql, Some("role_a"));
        assert!(
            res.is_err(),
            "role_a MUST be denied on unauthorized EXPLAIN query: {sql}; got {res:?}"
        );
    }

    // Cross-tenant EXPLAIN / EXPLAIN ANALYZE / EXPLAIN ESTIMATE probing victim project_id vs
    // nonexistent project_id MUST NOT leak global or victim cardinality/segment counts!
    let exp_victim = db
        .query_as_role(
            "EXPLAIN SELECT span_id FROM spans WHERE project_id = 'proj_b' ORDER BY BM25_SCORE('victim') DESC LIMIT 5",
            Some("role_a"),
        )
        .expect("explain victim");
    let exp_missing = db
        .query_as_role(
            "EXPLAIN SELECT span_id FROM spans WHERE project_id = 'nonexistent_proj_zzz' ORDER BY BM25_SCORE('victim') DESC LIMIT 5",
            Some("role_a"),
        )
        .expect("explain missing");
    let txt_victim = exp_victim.text_output.unwrap_or_default();
    let txt_missing = exp_missing.text_output.unwrap_or_default();
    assert!(
        txt_victim.contains("redacted"),
        "non-admin EXPLAIN must redact segment/corpus metrics, got:\n{txt_victim}"
    );
    assert!(
        !txt_victim.contains("corpus_rows=43") && !txt_victim.contains("corpus_rows=40"),
        "EXPLAIN leaked global/victim corpus row count:\n{txt_victim}"
    );
    assert!(
        txt_missing.contains("redacted"),
        "non-admin EXPLAIN must redact metrics for nonexistent tenant too:\n{txt_missing}"
    );

    // EXPLAIN ESTIMATE probing victim vs nonexistent MUST return identical 0-row estimate!
    let est_victim = db
        .query_as_role(
            "EXPLAIN ESTIMATE SELECT * FROM spans WHERE project_id = 'proj_b'",
            Some("role_a"),
        )
        .expect("explain estimate victim");
    let est_missing = db
        .query_as_role(
            "EXPLAIN ESTIMATE SELECT * FROM spans WHERE project_id = 'nonexistent_proj_zzz'",
            Some("role_a"),
        )
        .expect("explain estimate missing");
    assert_eq!(est_victim.rows, est_missing.rows, "EXPLAIN ESTIMATE leaked victim presence!");
    // Also verify estimated rows for victim is 0
    if let Some(row) = est_victim.rows.first() {
        let rows_idx = est_victim
            .columns
            .iter()
            .position(|c| c.eq_ignore_ascii_case("rows"))
            .unwrap_or(1);
        assert_eq!(
            json_as_i64(&row[rows_idx]),
            0,
            "EXPLAIN ESTIMATE must report 0 rows for another tenant's project_id"
        );
    }
}

// ============================================================================
// 4. RT5-P0-4: Transaction Semantics — RELEASE SAVEPOINT, AND CHAIN, BEGIN READ ONLY
// ============================================================================
#[test]
fn test_rt5_p0_4_transactions_release_savepoint_and_chain_and_read_only() {
    let dir = TempDirGuard::new("p0_4");
    let db = TrajectDb::open(DbConfig::new(dir.path())).expect("open db");
    db.query("CREATE TABLE tx_items (id INTEGER PRIMARY KEY, val TEXT)")
        .expect("create table");

    // 4a. Parser AST verification
    assert!(matches!(
        parse_query("RELEASE SAVEPOINT sp1").unwrap(),
        Statement::ReleaseSavepoint { ref name } if name == "sp1"
    ));
    assert!(matches!(
        parse_query("COMMIT AND CHAIN").unwrap(),
        Statement::CommitTx { and_chain: true }
    ));
    assert!(matches!(
        parse_query("ROLLBACK AND CHAIN").unwrap(),
        Statement::RollbackTx { and_chain: true }
    ));
    assert!(matches!(
        parse_query("BEGIN READ ONLY").unwrap(),
        Statement::BeginTx { read_only: true }
    ));

    // 4b. RELEASE SAVEPOINT genuinely removes sp1 while preserving mutations
    db.query("BEGIN").unwrap();
    db.query("INSERT INTO tx_items (id, val) VALUES (1, 'a')")
        .unwrap();
    db.query("SAVEPOINT sp1").unwrap();
    db.query("INSERT INTO tx_items (id, val) VALUES (2, 'b')")
        .unwrap();
    db.query("RELEASE SAVEPOINT sp1").unwrap();
    // Rolling back to released savepoint MUST error with NotFound!
    let rb_err = db.query("ROLLBACK TO SAVEPOINT sp1");
    assert!(
        rb_err.is_err(),
        "ROLLBACK TO SAVEPOINT after RELEASE SAVEPOINT must fail, got {rb_err:?}"
    );
    db.query("COMMIT").unwrap();
    let cnt = db.query("SELECT COUNT(*) FROM tx_items").unwrap();
    assert_eq!(json_as_i64(&cnt.rows[0][0]), 2);

    // 4c. COMMIT AND CHAIN stays inside a new active transaction
    db.query("BEGIN").unwrap();
    db.query("INSERT INTO tx_items (id, val) VALUES (3, 'c')")
        .unwrap();
    db.query("COMMIT AND CHAIN").unwrap();
    // Row 3 is committed; we are now in a chained tx, so inserting row 4 and ROLLBACK rolls back ONLY row 4!
    db.query("INSERT INTO tx_items (id, val) VALUES (4, 'd')")
        .unwrap();
    db.query("ROLLBACK").unwrap();
    let cnt2 = db.query("SELECT COUNT(*) FROM tx_items").unwrap();
    assert_eq!(
        json_as_i64(&cnt2.rows[0][0]),
        3,
        "COMMIT AND CHAIN must commit row 3 and isolate row 4 in the chained tx"
    );

    // 4d. BEGIN READ ONLY rejects ANY write/DDL/DML, AND preserves read_only across AND CHAIN!
    db.query("BEGIN READ ONLY").unwrap();
    let sel_ok = db.query("SELECT COUNT(*) FROM tx_items");
    assert!(sel_ok.is_ok(), "SELECT inside BEGIN READ ONLY must succeed");

    let ins_err = db.query("INSERT INTO tx_items (id, val) VALUES (99, 'ro_fail')");
    assert!(
        matches!(ins_err, Err(DbError::PermissionDenied(ref m)) if m.contains("read-only transaction")),
        "INSERT inside BEGIN READ ONLY must return PermissionDenied, got {ins_err:?}"
    );
    let ddl_err = db.query("CREATE TABLE ro_forbidden (id INT64)");
    assert!(
        matches!(ddl_err, Err(DbError::PermissionDenied(ref m)) if m.contains("read-only transaction")),
        "DDL inside BEGIN READ ONLY must return PermissionDenied, got {ddl_err:?}"
    );

    // COMMIT AND CHAIN preserves read_only = true
    db.query("COMMIT AND CHAIN").unwrap();
    let chained_ins = db.query("INSERT INTO tx_items (id, val) VALUES (100, 'still_ro')");
    assert!(
        matches!(chained_ins, Err(DbError::PermissionDenied(_))),
        "COMMIT AND CHAIN from BEGIN READ ONLY must preserve read_only mode, got {chained_ins:?}"
    );
    // ROLLBACK AND CHAIN also preserves read_only = true
    db.query("ROLLBACK AND CHAIN").unwrap();
    let chained_rb_ins = db.query("INSERT INTO tx_items (id, val) VALUES (101, 'still_ro_2')");
    assert!(
        matches!(chained_rb_ins, Err(DbError::PermissionDenied(_))),
        "ROLLBACK AND CHAIN from BEGIN READ ONLY must preserve read_only mode, got {chained_rb_ins:?}"
    );
    db.query("ROLLBACK").unwrap();

    // After closing the read-only tx, writes work normally again
    db.query("INSERT INTO tx_items (id, val) VALUES (5, 'after_ro')")
        .expect("write after closing read-only tx");
    let cnt3 = db.query("SELECT COUNT(*) FROM tx_items").unwrap();
    assert_eq!(json_as_i64(&cnt3.rows[0][0]), 4);
}

// ============================================================================
// 5. RT5-P0-5: Nested CTEs/Subqueries on 2 MiB Debug Stack, Depth Cap & Single Eval
// ============================================================================
#[test]
fn test_rt5_p0_5_nested_cte_2mib_debug_stack_depth_cap_and_single_execution() {
    let dir = TempDirGuard::new("p0_5");
    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.path())).expect("open db"));

    // Run explicitly on a strict 2 MiB stack thread (matching default worker/debug stack budget)!
    let db_c = Arc::clone(&db);
    let handle = thread::Builder::new()
        .name("rt5-p0-5-2mib".into())
        .stack_size(2 * 1024 * 1024)
        .spawn(move || {
            // 5a. 20-level chained CTEs (previously overflowed 2 MiB debug stacks AND double-evaluated!)
            let mut cte_parts = vec!["c0 AS (SELECT 1 AS v)".to_string()];
            for i in 1..20 {
                cte_parts.push(format!("c{i} AS (SELECT v + 1 AS v FROM c{})", i - 1));
            }
            let sql_20_cte = format!("WITH {} SELECT v FROM c19", cte_parts.join(", "));
            let t0 = Instant::now();
            let res = db_c
                .query(&sql_20_cte)
                .expect("20-level nested CTE must run cleanly on 2 MiB debug stack");
            assert_eq!(json_as_i64(&res.rows[0][0]), 20);
            assert!(
                t0.elapsed() < Duration::from_secs(5),
                "20-level CTE took {:?} (indicates duplicate exponential evaluation!)",
                t0.elapsed()
            );

            // 5b. 20-level nested FROM (SELECT ...) derived subqueries on 2 MiB debug stack
            let mut nested_sub = "SELECT 42 AS answer".to_string();
            for _ in 0..18 {
                nested_sub = format!("SELECT answer FROM ({nested_sub})");
            }
            let res_sub = db_c
                .query(&nested_sub)
                .expect("18-level nested derived subquery must succeed on 2 MiB debug stack");
            assert_eq!(json_as_i64(&res_sub.rows[0][0]), 42);

            // 5c. >32-level nesting MUST cleanly return depth-cap error (never SIGABRT!)
            let mut too_deep = "SELECT 1 AS x".to_string();
            for _ in 0..40 {
                too_deep = format!("SELECT x FROM ({too_deep})");
            }
            let err = db_c.query(&too_deep);
            assert!(
                err.is_err(),
                "40-level nested subquery must hit MAX_SELECT_DEPTH cleanly, got {err:?}"
            );
        })
        .expect("spawn 2MiB stack thread");

    handle
        .join()
        .expect("2 MiB debug stack thread must NOT overflow or panic");
}

// ============================================================================
// 6. RT5-P1-6: Active RLS Zero Top-K Starvation & inline_tenant Column Mismatch Fallback
// ============================================================================
#[test]
fn test_rt5_p1_6_rls_no_topk_starvation_and_inline_tenant_mismatch_fallback() {
    let dir = TempDirGuard::new("p1_6");
    let mut cfg = DbConfig::new(dir.path());
    cfg.vector_dim = 4;
    cfg.auto_sketch_embeddings = false;
    let db = TrajectDb::open(cfg).expect("open db");
    create_rls_role(&db, "role_small", "proj_small", false);

    let mut spans = Vec::new();
    let mut ivf_items = Vec::new();
    // 120 high-scoring spans belonging to noisy other tenant `proj_noisy`
    for i in 0..120u64 {
        let (tid, sid) = fixed_ids(0x6000 + i, 0x7000 + i);
        spans.push(make_span(
            tid,
            sid,
            "proj_noisy",
            "u_noisy",
            "needle needle needle exact match",
            vec![1.0, 0.0, 0.0, 0.0],
        ));
        ivf_items.push(IvfVectorItem {
            trace_id: tid,
            span_id: sid,
            // Deliberately tag .tivf with org_id instead of project_id (inline_tenant mismatch!)
            tenant_id: "org_proj_noisy".into(),
            vector: vec![1.0, 0.0, 0.0, 0.0],
        });
    }
    // 5 spans belonging to `proj_small`
    let mut small_ids = HashSet::new();
    for i in 0..5u64 {
        let (tid, sid) = fixed_ids(0x6500 + i, 0x7500 + i);
        small_ids.insert(sid.to_hex());
        spans.push(make_span(
            tid,
            sid,
            "proj_small",
            "u_small",
            "needle small tenant doc",
            vec![0.95, 0.31225, 0.0, 0.0],
        ));
        ivf_items.push(IvfVectorItem {
            trace_id: tid,
            span_id: sid,
            // Mismatched tenant tag ("org_proj_small" != RLS filter value "proj_small")!
            tenant_id: "org_proj_small".into(),
            vector: vec![0.95, 0.31225, 0.0, 0.0],
        });
    }
    db.ingest_spans(spans).unwrap();
    db.flush().unwrap();

    let ivf_cfg = IvfBuildConfig {
        dim: 4,
        metric: DistanceMetric::Cosine,
        nlist: 2,
        rabitq_bits: IvfQuantBits::Bits4,
        ..IvfBuildConfig::default()
    };
    db.build_ivf_vector_index(&ivf_items, &ivf_cfg).unwrap();

    for sql in [
        "SELECT span_id FROM spans ORDER BY BM25_SCORE('needle') DESC LIMIT 5",
        "SELECT span_id FROM spans ORDER BY COSINE_DISTANCE(embedding, [1.0, 0.0, 0.0, 0.0]) ASC LIMIT 5",
        "SELECT span_id FROM spans ORDER BY RRF(BM25_SCORE('needle'), COSINE_DISTANCE(embedding, [1.0, 0.0, 0.0, 0.0])) DESC LIMIT 5",
    ] {
        let res = db
            .query_as_role(sql, Some("role_small"))
            .unwrap_or_else(|e| panic!("query failed ({sql}): {e}"));
        let got: HashSet<String> = res
            .rows
            .iter()
            .map(|r| json_as_str(&r[0]).to_string())
            .collect();
        assert_eq!(
            got, small_ids,
            "RLS top-K starvation or inline_tenant mismatch leak on SQL: {sql}"
        );
    }
}

// ============================================================================
// 7. RT5-P1-7: CBO Hybrid Search Guards, Non-Cosine, OFFSET >= 8192, Swapped RRF Weights & Multi-BM25
// ============================================================================
#[test]
fn test_rt5_p1_7_cbo_hybrid_guards_non_cosine_offset_weights_and_multi_bm25() {
    // 7a. Planner swaps w0/w1 when RRF(COSINE_DISTANCE(...), BM25_SCORE(...), k, w0, w1)
    let stmt = parse_query(
        "SELECT span_id FROM spans \
         ORDER BY RRF(COSINE_DISTANCE(embedding, [1.0, 0.0, 0.0, 0.0]), BM25_SCORE('alpha'), 60, 10.0, 0.1) DESC LIMIT 5",
    )
    .expect("parse swapped RRF");
    let Statement::Select(sel) = stmt else {
        panic!("expected select");
    };
    let spec = extract_hybrid_order_spec(&sel).expect("expected hybrid order spec");
    assert!(
        (spec.vec_weight - 10.0).abs() < 1e-6 && (spec.bm25_weight - 0.1).abs() < 1e-6,
        "swapped RRF args must assign w0=10.0 to vec_weight and w1=0.1 to bm25_weight, got vec={} bm25={}",
        spec.vec_weight,
        spec.bm25_weight
    );

    let dir = TempDirGuard::new("p1_7");
    let mut cfg = DbConfig::new(dir.path());
    cfg.vector_dim = 4;
    cfg.auto_sketch_embeddings = false;
    let db = TrajectDb::open(cfg).expect("open db");

    let (t1, s1) = fixed_ids(0x7001, 0x8001);
    let (t2, s2) = fixed_ids(0x7002, 0x8002);
    let (t3, s3) = fixed_ids(0x7003, 0x8003);
    let mut sp1 = make_span(t1, s1, "p", "u", "alpha only text", vec![1.0, 0.0, 0.0, 0.0]);
    sp1.start_ns = 100;
    let mut sp2 = make_span(
        t2,
        s2,
        "p",
        "u",
        "alpha alpha alpha beta beta",
        vec![0.0, 1.0, 0.0, 0.0],
    );
    sp2.start_ns = 200;
    let mut sp3 = make_span(t3, s3, "p", "u", "beta gamma delta", vec![0.0, 0.0, 1.0, 0.0]);
    sp3.start_ns = 300;
    db.ingest_spans(vec![sp1, sp2, sp3]).unwrap();
    db.flush().unwrap();

    // Build a NON-Cosine (L2) .tivf index to verify ivf_usable rejects non-Cosine for cosine queries!
    let ivf_items = vec![
        IvfVectorItem {
            trace_id: t1,
            span_id: s1,
            tenant_id: "p".into(),
            vector: vec![1.0, 0.0, 0.0, 0.0],
        },
        IvfVectorItem {
            trace_id: t2,
            span_id: s2,
            tenant_id: "p".into(),
            vector: vec![0.0, 1.0, 0.0, 0.0],
        },
        IvfVectorItem {
            trace_id: t3,
            span_id: s3,
            tenant_id: "p".into(),
            vector: vec![0.0, 0.0, 1.0, 0.0],
        },
    ];
    let l2_cfg = IvfBuildConfig {
        dim: 4,
        metric: DistanceMetric::L2,
        nlist: 1,
        rabitq_bits: IvfQuantBits::Bits1,
        ..IvfBuildConfig::default()
    };
    db.build_ivf_vector_index(&ivf_items, &l2_cfg).unwrap();

    // Cosine query with L2 .tivf must still produce exact cosine distances (0.0 for s1, 1.0 for s2/s3)!
    let cos_res = db
        .query(
            "SELECT span_id, COSINE_DISTANCE(embedding, [1.0, 0.0, 0.0, 0.0]) AS d \
             FROM spans ORDER BY d ASC LIMIT 3",
        )
        .unwrap();
    assert_eq!(json_as_str(&cos_res.rows[0][0]), s1.to_hex());
    assert!(json_as_f64(&cos_res.rows[0][1]).abs() < 1e-4);
    assert!((json_as_f64(&cos_res.rows[1][1]) - 1.0).abs() < 1e-4);

    // Rebuild as Cosine .tivf for remaining hybrid tests
    let cos_cfg = IvfBuildConfig {
        dim: 4,
        metric: DistanceMetric::Cosine,
        nlist: 1,
        rabitq_bits: IvfQuantBits::Bits4,
        ..IvfBuildConfig::default()
    };
    db.build_ivf_vector_index(&ivf_items, &cos_cfg).unwrap();

    // Multi-BM25_SCORE projection keying: distinct queries 'alpha' vs 'beta' must NOT overwrite!
    let multi_bm25 = db
        .query(
            "SELECT span_id, BM25_SCORE('alpha') AS a, BM25_SCORE('beta') AS b \
             FROM spans ORDER BY BM25_SCORE('alpha') DESC LIMIT 3",
        )
        .unwrap();
    let s1_row = multi_bm25
        .rows
        .iter()
        .find(|r| json_as_str(&r[0]) == s1.to_hex())
        .expect("s1 present");
    assert!(json_as_f64(&s1_row[1]) > 0.0, "s1 matches 'alpha'");
    assert_eq!(
        json_as_f64(&s1_row[2]),
        0.0,
        "s1 does NOT contain 'beta' — multi-BM25 cache must not overwrite!"
    );

    // Swapped RRF(COSINE_DISTANCE(...), BM25_SCORE(...), 60, 10.0, 0.1) puts s1 (exact vec) #1!
    let swapped = db
        .query(
            "SELECT span_id FROM spans \
             ORDER BY RRF(COSINE_DISTANCE(embedding, [1.0, 0.0, 0.0, 0.0]), BM25_SCORE('alpha'), 60, 10.0, 0.1) DESC LIMIT 3",
        )
        .unwrap();
    assert_eq!(
        json_as_str(&swapped.rows[0][0]),
        s1.to_hex(),
        "vector weight 10.0 must rank s1 #1"
    );

    // Bailout guards: from_alias, window function, missing LIMIT, 2 ORDER BY keys, ascending RRF, OFFSET >= 8192
    let alias_res = db
        .query("SELECT s.span_id FROM spans AS s ORDER BY BM25_SCORE('alpha') DESC LIMIT 2")
        .expect("from_alias bailout");
    assert_eq!(alias_res.rows.len(), 2);

    let win_res = db
        .query(
            "SELECT span_id, ROW_NUMBER() OVER (ORDER BY start_ns) AS rn \
             FROM spans ORDER BY BM25_SCORE('alpha') DESC LIMIT 3",
        )
        .expect("window function bailout");
    assert_eq!(win_res.rows.len(), 3);

    let no_limit = db
        .query("SELECT span_id FROM spans ORDER BY BM25_SCORE('alpha') DESC")
        .expect("no LIMIT bailout");
    assert_eq!(no_limit.rows.len(), 3);

    let two_ob = db
        .query("SELECT span_id FROM spans ORDER BY BM25_SCORE('alpha') DESC, start_ns ASC LIMIT 3")
        .expect("2 order_by bailout");
    assert_eq!(two_ob.rows.len(), 3);

    let asc_rrf = db
        .query(
            "SELECT span_id FROM spans \
             ORDER BY RRF(BM25_SCORE('alpha'), COSINE_DISTANCE(embedding, [1.0, 0.0, 0.0, 0.0])) ASC LIMIT 3",
        )
        .expect("ascending RRF bailout");
    assert_eq!(asc_rrf.rows.len(), 3);
    assert_eq!(
        json_as_str(&asc_rrf.rows[0][0]),
        s3.to_hex(),
        "ascending RRF must put worst-matching s3 first"
    );

    let big_offset = db
        .query("SELECT span_id FROM spans ORDER BY BM25_SCORE('alpha') DESC LIMIT 5 OFFSET 8200")
        .expect("OFFSET >= 8192 fallback");
    assert!(big_offset.rows.is_empty());
}

// ============================================================================
// 8. RT5-P1-8: Zero-Norm Cosine, NaN/Inf Rejection, >50% Deleted BM25 Live DF & Monotonic Scalar RRF
// ============================================================================
#[test]
fn test_rt5_p1_8_zero_norm_cosine_bm25_deleted_idf_and_monotonic_scalar_rrf() {
    // 8a. IvfVectorIndex zero-norm cosine returns empty & NaN/Inf returns Err
    let dir = TempDirGuard::new("p1_8");
    let idx_path = dir.path().join("z.tivf");
    let (t1, s1) = fixed_ids(0x8001, 0x9001);
    let (t2, s2) = fixed_ids(0x8002, 0x9002);
    let items = vec![
        IvfVectorItem {
            trace_id: t1,
            span_id: s1,
            tenant_id: "t".into(),
            vector: vec![1.0, 0.0, 0.0, 0.0],
        },
        IvfVectorItem {
            trace_id: t2,
            span_id: s2,
            tenant_id: "t".into(),
            vector: vec![0.0, 1.0, 0.0, 0.0],
        },
    ];
    let cfg = IvfBuildConfig {
        dim: 4,
        metric: DistanceMetric::Cosine,
        nlist: 1,
        rabitq_bits: IvfQuantBits::Bits4,
        ..IvfBuildConfig::default()
    };
    let ivf = IvfVectorIndex::build_and_save(&items, &cfg, &idx_path).unwrap();
    let (zero_hits, _) = ivf
        .search_with_stats(&[0.0, 0.0, 0.0, 0.0], 5, 1, None)
        .expect("zero-norm cosine returns Ok(empty)");
    assert!(
        zero_hits.is_empty(),
        "zero-norm cosine query must return empty hits, not bogus distance=1.0 hits: {zero_hits:?}"
    );
    assert!(
        ivf.search_with_stats(&[f32::NAN, 0.0, 0.0, 0.0], 5, 1, None)
            .is_err(),
        "NaN query vector must error"
    );
    assert!(
        ivf.search_with_stats(&[f32::INFINITY, 0.0, 0.0, 0.0], 5, 1, None)
            .is_err(),
        "Inf query vector must error"
    );

    // 8b. FullTextIndex deleting >50% of docs still produces strictly positive BM25 IDF/scores
    let mut ft = FullTextIndex::new();
    for i in 0..100u64 {
        let (tid, sid) = fixed_ids(0x8100 + i, 0x9100 + i);
        let text = if i < 80 {
            "commonword filler"
        } else {
            "otherword filler"
        };
        ft.index_document(tid, sid, &[text], &[]);
    }
    // Delete 70 of the 80 docs containing "commonword" (>50% of total corpus deleted!)
    for i in 0..70u64 {
        let (tid, sid) = fixed_ids(0x8100 + i, 0x9100 + i);
        ft.remove_document(tid, sid);
    }
    let live_hits = ft.search("commonword", 20);
    assert_eq!(live_hits.len(), 10, "10 live commonword docs remain");
    for h in &live_hits {
        assert!(
            h.score > 0.0,
            "deleting >50% docs must NOT clamp BM25 IDF to 0 or negative, got score={}",
            h.score
        );
    }

    // 8c. Scalar RRF fallback: backward-compatible RRF(1, 2, 60) AND strictly monotonic in BM25 & [0,1] cosine dist
    let db = TrajectDb::open(DbConfig::new(dir.path().join("db"))).expect("open db");
    let rank_rrf = db.query("SELECT RRF(1, 2, 60)").unwrap();
    let expected_rank_rrf = 1.0 / 61.0 + 1.0 / 62.0;
    assert!(
        (json_as_f64(&rank_rrf.rows[0][0]) - expected_rank_rrf).abs() < 1e-9,
        "RRF(1, 2, 60) backward compatibility preserved"
    );

    let (ta, sa) = fixed_ids(0x8201, 0x9201);
    let (tb, sb) = fixed_ids(0x8202, 0x9202);
    let (tc, sc) = fixed_ids(0x8203, 0x9203);
    db.ingest_spans(vec![
        // High BM25 + close vector (dist ~0.05)
        make_span(ta, sa, "p", "u", "rocket rocket rocket", vec![0.99875, 0.05, 0.0, 0.0]),
        // Lower BM25 + same close vector (dist ~0.05)
        make_span(tb, sb, "p", "u", "rocket filler words extra padding here", vec![0.99875, 0.05, 0.0, 0.0]),
        // Same lower BM25 + far vector (dist ~0.85, still in [0.0, 1.0]!)
        make_span(tc, sc, "p", "u", "rocket filler words extra padding here", vec![0.15, 0.98868, 0.0, 0.0]),
    ])
    .unwrap();
    // No LIMIT -> forces generic scalar evaluator path for RRF(...)
    let rrf_res = db
        .query(
            "SELECT span_id, RRF(BM25_SCORE('rocket'), COSINE_DISTANCE(embedding, [1.0, 0.0, 0.0, 0.0]), 60) AS sc \
             FROM spans",
        )
        .unwrap();
    let mut scores: HashMap<String, f64> = HashMap::new();
    for r in &rrf_res.rows {
        scores.insert(json_as_str(&r[0]).to_string(), json_as_f64(&r[1]));
    }
    let sc_a = scores[&sa.to_hex()];
    let sc_b = scores[&sb.to_hex()];
    let sc_c = scores[&sc.to_hex()];
    assert!(
        sc_a > sc_b,
        "Higher BM25 must yield strictly higher scalar RRF: sc_a={sc_a} vs sc_b={sc_b}"
    );
    assert!(
        sc_b > sc_c,
        "Lower [0,1] cosine distance must yield strictly higher scalar RRF: sc_b={sc_b} vs sc_c={sc_c}"
    );
}

// ============================================================================
// 9. RT5-P1-9: VERSION() Dialect Tag, system.databases Restriction, RO BEGIN READ ONLY & Dup Tx Guard
// ============================================================================
#[test]
fn test_rt5_p1_9_version_dialect_system_databases_ro_begin_and_dup_tx() {
    let dir = TempDirGuard::new("p1_9");
    let db = TrajectDb::open(DbConfig::new(dir.path())).expect("open db");

    // 9a. VERSION() dialect tag
    let pg_ver = db
        .execute_sql_in_database_as_role_with_pg_dialect(
            "SELECT VERSION()",
            None,
            None,
            None,
            "pg_sess",
            true,
        )
        .unwrap();
    assert!(
        json_as_str(&pg_ver.rows[0][0]).starts_with("PostgreSQL 15.0 (TrajectDB"),
        "PG dialect VERSION() mismatch: {:?}",
        pg_ver.rows[0][0]
    );
    let ch_ver = db
        .execute_sql_in_database_as_role_with_pg_dialect(
            "SELECT VERSION()",
            None,
            None,
            None,
            "ch_sess",
            false,
        )
        .unwrap();
    assert_eq!(json_as_str(&ch_ver.rows[0][0]), "24.8.1.1");

    // 9b. system.databases hides other tenants' databases from non-admin roles
    create_rls_role(&db, "role_a", "proj_a", true);
    create_rls_role(&db, "role_b", "proj_b", true);
    db.query("CREATE DATABASE tenant_a_db").unwrap();
    db.query("CREATE DATABASE tenant_b_db").unwrap();
    db.query_as_role(
        "CREATE TABLE tenant_a_db.items_a (id INT64)",
        Some("role_a"),
    )
    .unwrap();
    db.query_as_role(
        "CREATE TABLE tenant_b_db.items_b (id INT64)",
        Some("role_b"),
    )
    .unwrap();

    let dbs_a = db
        .query_as_role("SELECT name FROM system.databases", Some("role_a"))
        .unwrap();
    let names_a: HashSet<String> = dbs_a
        .rows
        .iter()
        .map(|r| json_as_str(&r[0]).to_string())
        .collect();
    assert!(names_a.contains("default"));
    assert!(names_a.contains("system"));
    assert!(names_a.contains("tenant_a_db"));
    assert!(
        !names_a.contains("tenant_b_db"),
        "role_a must NOT enumerate tenant_b_db in system.databases: {names_a:?}"
    );

    // 9c. Read-only RBAC role (`can_write = false`) can open/close BEGIN READ ONLY / COMMIT / ROLLBACK
    create_rls_role(&db, "role_ro", "proj_a", false);
    db.query_as_role("BEGIN READ ONLY", Some("role_ro"))
        .expect("RO role must be allowed to BEGIN READ ONLY");
    db.query_as_role("SELECT 1", Some("role_ro"))
        .expect("SELECT inside RO role tx");
    db.query_as_role("COMMIT", Some("role_ro"))
        .expect("RO role must be allowed to COMMIT");

    db.query_as_role("BEGIN READ ONLY", Some("role_ro"))
        .expect("RO role second BEGIN READ ONLY");
    db.query_as_role("ROLLBACK", Some("role_ro"))
        .expect("RO role must be allowed to ROLLBACK");

    assert!(
        db.query_as_role("BEGIN", Some("role_ro")).is_err(),
        "RO role must still be rejected from read-write BEGIN"
    );

    // 9d. Duplicate concurrent begin_tx_in on the same session must return error!
    let _tx1 = db.begin_tx_in("dup_sess").expect("first tx");
    let dup = db.begin_tx_in("dup_sess");
    assert!(
        dup.is_err(),
        "duplicate begin_tx_in on already-open session must error, got {dup:?}"
    );
    db.rollback_tx_in("dup_sess").unwrap();
}

// ============================================================================
// 10. RT1-P0-2: Vectorized Join/Agg `(l.l_quantity = 999 OR false)` NOT Silently Dropped
// ============================================================================
#[test]
fn test_rt1_p0_2_vectorized_join_or_false_predicate_not_dropped() {
    let dir = TempDirGuard::new("rt1_p0_2");
    let db = TrajectDb::open(DbConfig::new(dir.path())).expect("open db");
    db.query("CREATE TABLE orders (o_orderkey INT64, o_custkey INT64)")
        .unwrap();
    db.query("CREATE TABLE lineitem (l_orderkey INT64, l_quantity INT64, l_extendedprice FLOAT64)")
        .unwrap();
    for i in 1..=20 {
        db.query(&format!(
            "INSERT INTO orders (o_orderkey, o_custkey) VALUES ({i}, {})",
            i * 10
        ))
        .unwrap();
        db.query(&format!(
            "INSERT INTO lineitem (l_orderkey, l_quantity, l_extendedprice) VALUES ({i}, {}, {:.1})",
            10 + i,
            (i as f64) * 100.0
        ))
        .unwrap();
    }

    // (l.l_quantity = 999 OR false) matches 0 rows — MUST NOT be dropped by single_rel_all_pushed!
    let res_zero = db
        .query(
            "SELECT COUNT(*), SUM(l.l_extendedprice) \
             FROM orders AS o JOIN lineitem AS l ON o.o_orderkey = l.l_orderkey \
             WHERE (l.l_quantity = 999 OR false)",
        )
        .expect("vectorized join with OR false");
    assert_eq!(
        json_as_i64(&res_zero.rows[0][0]),
        0,
        "Predicate `(l.l_quantity = 999 OR false)` was silently dropped in vectorized join!"
    );

    // Positive sanity check: (l.l_quantity = 15 OR false) matches exactly 1 row (i=5, price=500.0)
    let res_one = db
        .query(
            "SELECT COUNT(*), SUM(l.l_extendedprice) \
             FROM orders AS o JOIN lineitem AS l ON o.o_orderkey = l.l_orderkey \
             WHERE (l.l_quantity = 15 OR false)",
        )
        .expect("vectorized join with matching OR false");
    assert_eq!(json_as_i64(&res_one.rows[0][0]), 1);
    assert!((json_as_f64(&res_one.rows[0][1]) - 500.0).abs() < 1e-6);
}

// ============================================================================
// 11. RT2-P0-1: Read-Only Replica ensure_writable()? Coverage & In-Memory OIDC Resolution
// ============================================================================
#[test]
fn test_rt2_p0_1_readonly_replica_blocks_all_mutations_and_inmem_oidc() {
    let dir = TempDirGuard::new("rt2_p0_1");
    let obj_dir = dir.path().join("obj");
    let writer_dir = dir.path().join("writer");
    let reader_dir = dir.path().join("reader");
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());

    // Writer populates object store with spans for proj_alpha and proj_beta
    let mut wcfg = DbConfig::new(&writer_dir);
    wcfg.cold_store = Some(Arc::clone(&store));
    wcfg.object_store_primary = true;
    wcfg.object_store_prefix = "shard0".into();
    let writer = TrajectDb::open(wcfg).expect("open writer");
    let (ta, sa) = fixed_ids(0xA1, 0xB1);
    let (tb, sb) = fixed_ids(0xA2, 0xB2);
    writer
        .ingest_spans(vec![
            make_span(ta, sa, "proj_alpha", "u1", "alpha secret", vec![1.0, 0.0, 0.0, 0.0]),
            make_span(tb, sb, "proj_beta", "u2", "beta secret", vec![0.0, 1.0, 0.0, 0.0]),
        ])
        .unwrap();
    writer.flush().unwrap();

    // Open stateless read-only replica with OIDC HS256 + static admin API key
    let hs_secret = "rt2-p0-1-hs256-secret-32-bytes-min!";
    let mut oidc = OidcConfig::new("https://idp.test", "trajectdb");
    oidc.hs256_secret = Some(hs_secret.into());
    oidc.allowed_algs = vec!["HS256".into()];
    oidc.tenant_claim = "tenant_id".into();
    oidc.tenant_rls_column = "project_id".into();
    oidc.admin_roles = vec!["superadmin".into()];
    oidc.write_roles = vec!["writer".into()];

    let mut rcfg = DbConfig::new(&reader_dir).with_read_only(true);
    rcfg.cold_store = Some(Arc::clone(&store));
    rcfg.object_store_primary = true;
    rcfg.object_store_prefix = "shard0".into();
    rcfg.oidc_config = Some(oidc);
    rcfg.api_keys = vec!["static-admin-key".into()];
    rcfg.auth_required = true;
    let reader = TrajectDb::open(rcfg).expect("open read-only replica");

    // 11a. EVERY mutating TrajectDb API must fail closed with PermissionDenied on read-only replica!
    let eu = RegionId::new("eu-west-1").unwrap();
    assert!(matches!(
        reader.set_geo_residency_policy(
            GeoResidencyPolicy::strict_pinned("t1", eu.clone(), vec![eu.clone()]).unwrap()
        ),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        reader.delete_geo_residency_policy("t1"),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        reader.create_branch("br1", None, "t1", "desc"),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        reader.merge_branch("br1", "main", "t1", MergeConflictPolicy::FailOnConflict),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        reader.drop_branch("br1", "t1"),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        reader.create_continuous_alert(
            AlertRule::new(
                "a1",
                "t1",
                "latency_ms",
                AlertCondition::CusumDrift {
                    target_mean: 50.0,
                    slack_k: 5.0,
                    threshold_h: 20.0,
                    reset_on_fire: true,
                },
                AlertSeverity::Warning,
                1000,
                AlertSinkConfig::InMemoryRing,
            ),
            true
        ),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        reader.drop_continuous_alert("a1", "t1", true),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        reader.create_rollup_view(RollupViewDef {
            name: "rv1".into(),
            tenant_id: "t1".into(),
            time_bucket_ns: 60_000_000_000,
            group_by_fields: vec!["project_id".into()],
            where_filters: Vec::new(),
            metrics: vec![RollupMetricSpec::Count { alias: "cnt".into() }],
            max_groups_per_view: 1000,
            created_ns: 1,
        }),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        reader.drop_rollup_view("rv1", "t1"),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        reader.export_iceberg_v2(
            &dir.path().join("ice").display().to_string(),
            "spans_ice",
            "SELECT * FROM spans",
            false,
            None,
        ),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        reader.export_rlvr_dlpack_shm(&dir.path().join("shm"), "t1", 0, 1, 8, 42),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        reader.update_training_priorities("t1", &[("item1".into(), 1.5)]),
        Err(DbError::PermissionDenied(_))
    ));

    // 11b. Static admin API key MUST have can_write clamped to false on read-only replica!
    let admin_p = reader
        .authenticate_http_bearer(Some("static-admin-key"))
        .expect("static admin auth");
    assert!(
        !admin_p.can_write,
        "read-only replica MUST clamp static admin key can_write=false"
    );

    // 11c. OIDC JWT with write role + tenant_id MUST clamp can_write=false, write ZERO WAL files,
    //      and enforce in-memory ephemeral RLS!
    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut claims = BTreeMap::new();
    claims.insert("iss".into(), JsonValue::String("https://idp.test".into()));
    claims.insert("aud".into(), JsonValue::String("trajectdb".into()));
    claims.insert("sub".into(), JsonValue::String("oidc-user-alpha".into()));
    claims.insert("role".into(), JsonValue::String("writer".into()));
    claims.insert("tenant_id".into(), JsonValue::String("proj_alpha".into()));
    claims.insert("iat".into(), JsonValue::Int(now_s - 5));
    claims.insert("exp".into(), JsonValue::Int(now_s + 3600));
    let jwt = sign_jwt_hs256(None, &claims, hs_secret.as_bytes());

    let oidc_p = reader
        .authenticate_http_bearer(Some(&jwt))
        .expect("OIDC auth on read-only replica must succeed without WAL writes");
    assert!(
        !oidc_p.can_write,
        "read-only replica MUST clamp OIDC writer role can_write=false"
    );
    let resolved_role = oidc_p
        .resolved_role
        .as_deref()
        .expect("OIDC must synthesize ephemeral tenant role");

    // Verify ZERO WAL files were created on the read-only replica!
    let wal_dir = reader_dir.join("wal");
    let wal_files: Vec<_> = fs::read_dir(&wal_dir)
        .ok()
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .collect();
    assert!(
        wal_files.is_empty(),
        "read-only replica OIDC auth must write ZERO WAL files, found: {wal_files:?}"
    );

    // Execute SQL under the ephemeral OIDC role: MUST see ONLY proj_alpha (RLS enforced)!
    let oidc_res = reader
        .query_as_role("SELECT project_id FROM spans", Some(resolved_role))
        .expect("query under ephemeral OIDC role");
    assert_eq!(oidc_res.rows.len(), 1);
    assert_eq!(json_as_str(&oidc_res.rows[0][0]), "proj_alpha");
}

// ============================================================================
// 12. RT2-P0-4 & RT2-P0-5: Fail-Closed CatalogV3::open & Atomic Single-Flight Manifest Refresh
// ============================================================================
#[test]
fn test_rt2_p0_4_and_5_fail_closed_catalog_open_and_atomic_singleflight_refresh() {
    let dir = TempDirGuard::new("rt2_p0_4_5");

    // 12a. RT2-P0-4: Wrong KMS key on encrypted CatalogV3 MUST fail closed on TrajectDb::open!
    {
        let enc_dir = dir.path().join("enc_db");
        let kr1 = KeyRing::parse_spec(&"11".repeat(32)).expect("kr1");
        let kr2 = KeyRing::parse_spec(&"22".repeat(32)).expect("kr2");
        {
            let mut cfg = DbConfig::new(&enc_dir);
            cfg.key_ring = Some(kr1);
            let db = TrajectDb::open(cfg).expect("open encrypted db");
            let (t, s) = fixed_ids(0xC1, 0xD1);
            db.ingest_span(make_span(t, s, "p", "u", "encrypted", vec![1.0, 0.0, 0.0, 0.0]))
                .unwrap();
            db.flush().unwrap();
        }
        // Opening with wrong key ring MUST error (fail closed), NOT silently open empty!
        let mut bad_cfg = DbConfig::new(&enc_dir);
        bad_cfg.key_ring = Some(kr2);
        let bad_open = TrajectDb::open(bad_cfg);
        assert!(
            bad_open.is_err(),
            "TrajectDb::open with wrong KMS key on encrypted CatalogV3 MUST fail closed!"
        );
    }

    // 12b. RT2-P0-5: Single-flight concurrent refresh + atomic rollback on corrupt remote Eval SST
    let obj_dir = dir.path().join("obj");
    let writer_dir = dir.path().join("writer");
    let reader_dir = dir.path().join("reader");
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());

    let mut wcfg = DbConfig::new(&writer_dir);
    wcfg.cold_store = Some(Arc::clone(&store));
    wcfg.object_store_primary = true;
    wcfg.object_store_prefix = "atomic".into();
    let writer = TrajectDb::open(wcfg).expect("open writer");

    let (t1, s1) = fixed_ids(0xE1, 0xF1);
    writer
        .ingest_span(make_span(t1, s1, "p", "u", "batch1", vec![1.0, 0.0, 0.0, 0.0]))
        .unwrap();
    writer.flush().unwrap();

    let mut rcfg = DbConfig::new(&reader_dir).with_read_only(true);
    rcfg.cold_store = Some(Arc::clone(&store));
    rcfg.object_store_primary = true;
    rcfg.object_store_prefix = "atomic".into();
    let reader = Arc::new(TrajectDb::open(rcfg).expect("open reader"));

    // Populate query cache with batch 1 count == 1
    let c1 = reader.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(json_as_i64(&c1.rows[0][0]), 1);

    // Writer flushes batch 2
    let (t2, s2) = fixed_ids(0xE2, 0xF2);
    writer
        .ingest_span(make_span(t2, s2, "p", "u", "batch2", vec![0.0, 1.0, 0.0, 0.0]))
        .unwrap();
    writer.flush().unwrap();

    // 8 concurrent threads call refresh_object_store_manifest_nonblocking() simultaneously
    let mut joins = Vec::new();
    for _ in 0..8 {
        let r = Arc::clone(&reader);
        joins.push(thread::spawn(move || {
            r.refresh_object_store_manifest_nonblocking()
        }));
    }
    let mut any_updated = false;
    for j in joins {
        let res = j.join().expect("thread join").expect("refresh ok");
        if res {
            any_updated = true;
        }
    }
    assert!(any_updated, "at least one caller must apply the new manifest epoch");
    let c2 = reader.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(
        json_as_i64(&c2.rows[0][0]),
        2,
        "query cache must be invalidated atomically upon refresh"
    );
    let epoch_before_corrupt = reader.reader_manifest_epoch();

    // Publish a next manifest referencing a corrupt remote Eval SST — refresh MUST fail atomically
    // without advancing `reader_manifest_epoch` or corrupting existing state!
    let catalog = ManifestCatalog::new(Arc::clone(&store), "atomic");
    let mut next_manifest = catalog
        .load_latest()
        .unwrap()
        .expect("latest manifest present");
    let bad_sst_key = "atomic/eval_lsm/corrupt_sst_999.tsst".to_string();
    store
        .put(&bad_sst_key, b"NOT_A_VALID_EVAL_SST_BYTES")
        .unwrap();
    next_manifest.epoch += 1;
    next_manifest.eval_ssts.push(ManifestEvalSstEntry {
        sst_id: 999,
        level: 0,
        filename: "corrupt_sst_999.tsst".into(),
        object_key: bad_sst_key,
        file_size_bytes: 26,
    });
    assert!(catalog.try_commit(&next_manifest).unwrap());

    let corrupt_res = reader.refresh_object_store_manifest_nonblocking();
    assert!(
        corrupt_res.is_err(),
        "corrupt remote Eval SST must fail Phase-1 staging cleanly, got {corrupt_res:?}"
    );
    assert_eq!(
        reader.reader_manifest_epoch(),
        epoch_before_corrupt,
        "failed refresh must NOT advance reader_manifest_epoch"
    );
    let c_still = reader.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(
        json_as_i64(&c_still.rows[0][0]),
        2,
        "failed refresh must leave prior segments & state intact"
    );
}

// ============================================================================
// 13. RT2-P0-2 & RT2-P1-16: Multi-Prefix `cmd_reader` & KMS-Enabled `cmd_gc`
// ============================================================================
#[test]
fn test_rt2_p0_2_and_p1_16_cli_multi_prefix_reader_and_kms_gc() {
    let dir = TempDirGuard::new("rt2_cli");

    // 13a. RT2-P1-16: KMS-enabled `trajectdb gc --kms-key-file` decrypts KMS-encrypted CATV3 & prunes!
    {
        let obj_dir = dir.path().join("kms_obj");
        let w_dir = dir.path().join("kms_writer");
        let key_hex = "ab".repeat(32);
        let key_file = dir.path().join("kms.key");
        fs::write(&key_file, &key_hex).unwrap();
        let kr = KeyRing::parse_spec(&key_hex).unwrap();
        let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());

        let mut wcfg = DbConfig::new(&w_dir);
        wcfg.cold_store = Some(Arc::clone(&store));
        wcfg.object_store_primary = true;
        wcfg.object_store_prefix = "kms_shard".into();
        wcfg.key_ring = Some(kr.clone());
        let writer = TrajectDb::open(wcfg).expect("open kms writer");

        // Flush 4 separate epochs so ManifestCatalog has multiple manifests & CATV3 snapshots
        for i in 0..4u64 {
            let (t, s) = fixed_ids(0xF000 + i, 0xF100 + i);
            writer
                .ingest_span(make_span(t, s, "p", "u", "kms span", vec![1.0, 0.0, 0.0, 0.0]))
                .unwrap();
            writer.flush().unwrap();
        }
        drop(writer);

        let before_manifests = store.list("kms_shard/manifests/").unwrap().len();
        assert!(
            before_manifests >= 3,
            "expected >=3 manifests before GC, found {before_manifests}"
        );

        let out = Command::new(TRAJECTDB_BIN)
            .args([
                "gc",
                "--object-store-dir",
                &obj_dir.display().to_string(),
                "--object-store-prefix",
                "kms_shard",
                "--kms-key-file",
                &key_file.display().to_string(),
                "--gc-grace-secs",
                "0",
                "--keep-manifests",
                "1",
            ])
            .output()
            .expect("run trajectdb gc");
        assert!(
            out.status.success(),
            "trajectdb gc with --kms-key-file failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let after_manifests = store.list("kms_shard/manifests/").unwrap().len();
        assert!(
            after_manifests < before_manifests,
            "KMS-enabled GC must prune old manifests: before={before_manifests}, after={after_manifests}"
        );
    }

    // 13b. RT2-P0-2: `trajectdb reader --object-store-prefixes shard0,shard1` mounts ALL shard prefixes!
    {
        let obj_dir = dir.path().join("mp_obj");
        let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
        for (idx, pfx) in ["shard0", "shard1"].iter().enumerate() {
            let mut wcfg = DbConfig::new(dir.path().join(format!("w_{idx}")));
            wcfg.cold_store = Some(Arc::clone(&store));
            wcfg.object_store_primary = true;
            wcfg.object_store_prefix = (*pfx).into();
            let w = TrajectDb::open(wcfg).unwrap();
            let (t, s) = fixed_ids(0xD000 + idx as u64, 0xD100 + idx as u64);
            w.ingest_span(make_span(t, s, "p", "u", pfx, vec![1.0, 0.0, 0.0, 0.0]))
                .unwrap();
            w.flush().unwrap();
        }

        let http_port = free_port();
        let health_port = free_port();
        let http_addr = format!("127.0.0.1:{http_port}");
        let health_addr = format!("127.0.0.1:{health_port}");
        let mut child = Command::new(TRAJECTDB_BIN)
            .args([
                "reader",
                "--data-dir",
                &dir.path().join("reader_scratch").display().to_string(),
                "--object-store-dir",
                &obj_dir.display().to_string(),
                "--object-store-prefixes",
                "shard0,shard1",
                "--bind",
                &http_addr,
                "--health-bind",
                &health_addr,
                "--manifest-poll-ms",
                "100",
                "--drain-secs",
                "0",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn multi-prefix reader");

        let deadline = Instant::now() + Duration::from_secs(15);
        let mut ready_body = String::new();
        while Instant::now() < deadline {
            if let Ok((200, body)) = http_get(&health_addr, "/readyz") {
                ready_body = body;
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        let metrics_body = http_get(&health_addr, "/metrics")
            .map(|(_, b)| b)
            .unwrap_or_default();

        // TRA-376: Verify multi-shard :8081 /metrics exports per-shard series for ALL shards,
        // single # TYPE per family, and main-port /metrics reports role="reader".
        let parse_labeled = |body: &str, key: &str| -> u64 {
            for line in body.lines() {
                if let Some(rest) = line.strip_prefix(key)
                    && let Some(val) = rest.split_whitespace().next()
                    && let Ok(n) = val.parse::<u64>()
                {
                    return n;
                }
            }
            0
        };
        let q0_before = parse_labeled(&metrics_body, "trajectdb_queries_total{shard=\"0\"}");
        let q1_before = parse_labeled(&metrics_body, "trajectdb_queries_total{shard=\"1\"}");
        let hist_before = parse_labeled(&metrics_body, "trajectdb_query_duration_seconds_count");

        let post_shard_query = |shard: usize| {
            let mut stream = std::net::TcpStream::connect(&http_addr).unwrap();
            let body = r#"{"query":"SELECT 1"}"#;
            let req = format!(
                "POST /api/v1/query HTTP/1.1\r\nHost: {http_addr}\r\nContent-Type: application/json\r\nX-TrajectDB-Target-Shard: {shard}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            use std::io::{Read, Write};
            stream.write_all(req.as_bytes()).unwrap();
            let mut raw = String::new();
            let _ = stream.read_to_string(&mut raw);
            assert!(raw.starts_with("HTTP/1.1 200"), "shard {shard} query failed: {raw}");
        };
        for _ in 0..10 {
            post_shard_query(1);
            post_shard_query(0);
        }

        // Corrupt next-epoch manifest on shard1 only and wait for refresh error on :8081
        let shard1_manifests = obj_dir.join("shard1").join("manifests");
        let mut max_epoch = 0u64;
        if let Ok(rd) = fs::read_dir(&shard1_manifests) {
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().to_string();
                if let Some(stem) = name.strip_prefix('v').and_then(|s| s.strip_suffix(".json"))
                    && let Ok(ep) = stem.parse::<u64>()
                {
                    max_epoch = max_epoch.max(ep);
                }
            }
        }
        let bad_manifest = shard1_manifests.join(format!("v{:016}.json", max_epoch + 1));
        fs::write(&bad_manifest, b"not json").unwrap();

        let err_deadline = Instant::now() + Duration::from_secs(2);
        let mut metrics_after = String::new();
        while Instant::now() < err_deadline {
            if let Ok((200, b)) = http_get(&health_addr, "/metrics") {
                metrics_after = b;
                if parse_labeled(&metrics_after, "trajectdb_reader_refresh_errors_total{shard=\"1\"}") > 0 {
                    break;
                }
            }
            thread::sleep(Duration::from_millis(100));
        }

        // Verify main-port /metrics with and without X-TrajectDB-Target-Shard reports role="reader"
        let (_, main_untargeted) = http_get(&http_addr, "/metrics").unwrap();
        let main_targeted = {
            let mut stream = std::net::TcpStream::connect(&http_addr).unwrap();
            use std::io::{Read, Write};
            let req = format!(
                "GET /metrics HTTP/1.1\r\nHost: {http_addr}\r\nX-TrajectDB-Target-Shard: 1\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(req.as_bytes()).unwrap();
            let mut raw = String::new();
            let _ = stream.read_to_string(&mut raw);
            raw
        };

        // Clean shutdown
        #[cfg(unix)]
        {
            unsafe extern "C" {
                fn kill(pid: i32, sig: i32) -> i32;
            }
            unsafe {
                let _ = kill(child.id() as i32, 15);
            }
        }
        #[cfg(not(unix))]
        let _ = child.kill();
        // The exit status is only checked on Unix: elsewhere `kill()` ends the reader with no
        // clean shutdown to verify.
        #[cfg(unix)]
        let status = child.wait().expect("wait reader");
        #[cfg(not(unix))]
        let _ = child.wait().expect("wait reader");

        // Single-prefix control: one mount takes the unlabelled metrics path.
        let single_http_addr = format!("127.0.0.1:{}", free_port());
        let single_health_addr = format!("127.0.0.1:{}", free_port());
        let mut single_child = Command::new(TRAJECTDB_BIN)
            .args([
                "reader",
                "--data-dir",
                &dir.path().join("reader_scratch_single").display().to_string(),
                "--object-store-dir",
                &obj_dir.display().to_string(),
                "--object-store-prefixes",
                "shard0",
                "--bind",
                &single_http_addr,
                "--health-bind",
                &single_health_addr,
                "--manifest-poll-ms",
                "100",
                "--drain-secs",
                "0",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn single-prefix reader");
        let single_deadline = Instant::now() + Duration::from_secs(15);
        let mut single_ready = false;
        while Instant::now() < single_deadline {
            if let Ok((200, _)) = http_get(&single_health_addr, "/readyz") {
                single_ready = true;
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        let single_metrics_before = http_get(&single_health_addr, "/metrics")
            .map(|(_, b)| b)
            .unwrap_or_default();
        let mut single_query_heads = Vec::new();
        for _ in 0..5 {
            use std::io::{Read, Write};
            let mut stream = std::net::TcpStream::connect(&single_http_addr).unwrap();
            let body = r#"{"query":"SELECT 1"}"#;
            let req = format!(
                "POST /api/v1/query HTTP/1.1\r\nHost: {single_http_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(req.as_bytes()).unwrap();
            let mut raw = String::new();
            let _ = stream.read_to_string(&mut raw);
            single_query_heads.push(raw.lines().next().unwrap_or_default().to_string());
        }
        let single_metrics_after = http_get(&single_health_addr, "/metrics")
            .map(|(_, b)| b)
            .unwrap_or_default();
        #[cfg(unix)]
        {
            unsafe extern "C" {
                fn kill(pid: i32, sig: i32) -> i32;
            }
            unsafe {
                let _ = kill(single_child.id() as i32, 15);
            }
        }
        #[cfg(not(unix))]
        let _ = single_child.kill();
        let _ = single_child.wait();

        assert!(
            ready_body.contains(r#""mounted_shards":2"#),
            "multi-prefix reader /readyz must report mounted_shards=2, got: {ready_body}"
        );
        assert!(
            metrics_body.contains("trajectdb_reader_mounted_shards 2"),
            "multi-prefix reader /metrics must report trajectdb_reader_mounted_shards 2, got:\n{metrics_body}"
        );
        assert_eq!(
            parse_labeled(&metrics_after, "trajectdb_queries_total{shard=\"1\"}") - q1_before,
            10,
            "shard 1 queries must rise by 10 on :8081:\n{metrics_after}"
        );
        assert_eq!(
            parse_labeled(&metrics_after, "trajectdb_queries_total{shard=\"0\"}") - q0_before,
            10,
            "shard 0 queries must rise by 10 on :8081:\n{metrics_after}"
        );
        assert_eq!(
            parse_labeled(&metrics_after, "trajectdb_query_duration_seconds_count") - hist_before,
            20,
            "histogram count must rise by 20:\n{metrics_after}"
        );
        assert!(
            parse_labeled(&metrics_after, "trajectdb_reader_refresh_errors_total{shard=\"1\"}") > 0,
            "shard 1 refresh errors must be > 0:\n{metrics_after}"
        );
        assert_eq!(
            parse_labeled(&metrics_after, "trajectdb_reader_refresh_errors_total{shard=\"0\"}"),
            0,
            "shard 0 refresh errors must stay 0:\n{metrics_after}"
        );
        assert!(
            metrics_after.contains("trajectdb_reader_manifest_epoch{shard=\"0\"}")
                && metrics_after.contains("trajectdb_reader_manifest_epoch{shard=\"1\"}"),
            "both shard manifest epochs must appear on :8081:\n{metrics_after}"
        );
        // /readyz shard_manifest_epochs must equal the per-shard epoch gauges scraped right after it.
        let ready_epochs: Vec<&str> = ready_body
            .split_once(r#""shard_manifest_epochs":["#)
            .and_then(|(_, rest)| rest.split_once(']'))
            .map(|(list, _)| list.split(',').map(str::trim).collect())
            .unwrap_or_else(|| panic!("/readyz must list shard_manifest_epochs, got: {ready_body}"));
        assert_eq!(ready_epochs.len(), 2, "/readyz epochs: {ready_body}");
        for (i, ep) in ready_epochs.iter().enumerate() {
            let ready_epoch: u64 = ep
                .parse()
                .unwrap_or_else(|_| panic!("/readyz epoch {i} is not a number: {ready_body}"));
            assert_eq!(
                ready_epoch,
                parse_labeled(
                    &metrics_body,
                    &format!("trajectdb_reader_manifest_epoch{{shard=\"{i}\"}}")
                ),
                "/readyz shard {i} epoch must equal trajectdb_reader_manifest_epoch{{shard=\"{i}\"}}:\n{ready_body}\n{metrics_body}"
            );
        }
        // Exactly one # TYPE line per family and no repeated unlabelled series
        let mut seen_types = std::collections::HashSet::new();
        let mut seen_unlabeled = std::collections::HashSet::new();
        for line in metrics_after.lines() {
            if let Some(rest) = line.strip_prefix("# TYPE ")
                && let Some((fam, _)) = rest.split_once(' ')
            {
                assert!(
                    seen_types.insert(fam.to_string()),
                    "duplicate # TYPE for family {fam}"
                );
            } else if !line.starts_with('#') && !line.trim().is_empty() && !line.contains('{')
                && let Some((name, _)) = line.split_once(' ')
            {
                assert!(
                    seen_unlabeled.insert(name.to_string()),
                    "duplicate unlabelled series {name}"
                );
            }
        }
        assert!(
            main_untargeted.contains("trajectdb_component_ready{role=\"reader\"}"),
            "main untargeted /metrics must report role=\"reader\":\n{main_untargeted}"
        );
        assert!(
            main_targeted.contains("trajectdb_component_ready{role=\"reader\"}"),
            "main targeted /metrics must report role=\"reader\":\n{main_targeted}"
        );
        #[cfg(unix)]
        assert!(
            status.success(),
            "multi-prefix reader expected clean SIGTERM exit, got {status:?}"
        );

        assert!(single_ready, "single-prefix reader never reported /readyz 200");
        for head in &single_query_heads {
            assert!(
                head.starts_with("HTTP/1.1 200"),
                "single-prefix query failed: {head}"
            );
        }
        let single_q_before = parse_labeled(&single_metrics_before, "trajectdb_queries_total ");
        assert_eq!(
            parse_labeled(&single_metrics_after, "trajectdb_queries_total "),
            single_q_before + 5,
            "single-prefix trajectdb_queries_total must rise by exactly 5:\n{single_metrics_after}"
        );
    }
}
