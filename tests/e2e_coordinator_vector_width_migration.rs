//! Multi-shard coordinator vector search during embedding-width migration.

use super::cluster_http_common::http_raw;
use trajectdb::cluster::coordinator::spawn_coordinator;
use trajectdb::cluster::sharding::{ConsistentHashRing, DEFAULT_VNODES_PER_SHARD};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::server::http::spawn_server;
use trajectdb::{DbConfig, Span, SpanId, TraceId, TrajectDb};

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!(
        "tdb_coord_vec_width_{tag}_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn vec_lit(dim: usize, hot_idx: usize) -> String {
    let mut v = vec![0.0f32; dim];
    v[hot_idx] = 1.0;
    v.iter().map(|x| format!("{x}")).collect::<Vec<_>>().join(",")
}

fn post_sql(addr: &str, sql: &str, headers: &[(&str, &str)]) -> (u16, String) {
    let body = format!(
        r#"{{"query":{}}}"#,
        JsonValue::String(sql.into()).to_canonical_string()
    );
    let (status, _, raw) = http_raw(addr, "POST", "/api/v1/query", headers, body.as_bytes());
    (status, String::from_utf8_lossy(&raw).into_owned())
}

#[test]
fn cluster_vector_search_succeeds_during_embedding_width_migration() {
    let dir1 = temp_dir("shard1");
    let dir2 = temp_dir("shard2");

    let mut cfg1 = DbConfig::new(&dir1);
    cfg1.enable_query_cache = false;
    cfg1.async_secondary_indexing = false;
    let db1 = TrajectDb::open(cfg1).unwrap();

    let mut cfg2 = DbConfig::new(&dir2);
    cfg2.enable_query_cache = false;
    cfg2.async_secondary_indexing = false;
    let db2 = TrajectDb::open(cfg2).unwrap();

    // Shard 1 holds only 768-wide embeddings.
    for i in 0..4usize {
        let mut emb = vec![0.0f32; 768];
        emb[0] = 1.0;
        emb[1] = (i as f32) * 0.1;
        let start_ns = 1_700_000_000_000_000_000 + (i as u64) * 1_000;
        let sp = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: format!("s1_768_{i}"),
            output_text: format!("migration_needle old model shard1 doc {i}"),
            embedding: Some(emb),
            start_ns,
            end_ns: start_ns + 500,
            ..Default::default()
        };
        db1.ingest_span(sp).unwrap();
    }

    // Shard 2 holds only 1024-wide embeddings.
    let mut shard2_ivf_items = Vec::new();
    for i in 0..4usize {
        let trace_id = TraceId::new_random();
        let span_id = SpanId::new_random();
        let mut emb = vec![0.0f32; 1024];
        emb[0] = 1.0;
        emb[1] = (i as f32) * 0.1;
        shard2_ivf_items.push(trajectdb::storage::ivf_vector::IvfVectorItem {
            trace_id,
            span_id,
            vector: emb.clone(),
            tenant_id: String::new(),
        });
        let start_ns = 1_700_000_000_010_000_000 + (i as u64) * 1_000;
        let sp = Span {
            trace_id,
            span_id,
            name: format!("s2_1024_{i}"),
            output_text: format!("migration_needle new model shard2 doc {i}"),
            embedding: Some(emb),
            start_ns,
            end_ns: start_ns + 500,
            ..Default::default()
        };
        db2.ingest_span(sp).unwrap();
    }

    let srv1 = spawn_server(db1.clone(), "127.0.0.1:0", 4).expect("spawn shard 1");
    let srv2 = spawn_server(db2.clone(), "127.0.0.1:0", 4).expect("spawn shard 2");
    let mut ring = ConsistentHashRing::new(DEFAULT_VNODES_PER_SHARD);
    ring.add_shard(0, vec![format!("http://{}", srv1.addr)]);
    ring.add_shard(1, vec![format!("http://{}", srv2.addr)]);
    let coord = spawn_coordinator(ring, "127.0.0.1:0").expect("spawn coordinator");

    // 1. 1024-wide vector search across both shards must succeed with Shard 2's rows.
    let q1024 = format!(
        "SELECT name FROM spans ORDER BY cosineDistance(embedding, [{}]) LIMIT 10",
        vec_lit(1024, 0)
    );
    let (st, body) = post_sql(&coord.addr, &q1024, &[]);
    assert_eq!(st, 200, "1024D cluster search must succeed during migration: {body}");
    let doc = json::parse(&body).unwrap();
    let rows = doc.get("rows").and_then(|v| v.as_array()).unwrap();
    assert_eq!(rows.len(), 4, "expected 4 rows from shard 2, got {rows:?}");
    assert_eq!(
        rows[0].get("name").and_then(|v| v.as_str()),
        Some("s2_1024_0")
    );
    let cov = doc
        .get("detail")
        .and_then(|d| d.get("vector_leg_coverage"))
        .and_then(|v| v.as_str());
    assert_eq!(
        cov,
        Some("vector leg covered 4 of 8 rows"),
        "cluster search across mixed-width shards must report cluster-wide vector_leg_coverage, got {doc:?}"
    );

    // 2. 768-wide vector search across both shards must succeed with Shard 1's rows.
    let q768 = format!(
        "SELECT name FROM spans ORDER BY cosineDistance(embedding, [{}]) LIMIT 10",
        vec_lit(768, 0)
    );
    let (st768, body768) = post_sql(&coord.addr, &q768, &[]);
    assert_eq!(st768, 200, "768D cluster search must succeed during migration: {body768}");
    let doc768 = json::parse(&body768).unwrap();
    let rows768 = doc768.get("rows").and_then(|v| v.as_array()).unwrap();
    assert_eq!(rows768.len(), 4, "expected 4 rows from shard 1, got {rows768:?}");
    assert_eq!(
        rows768[0].get("name").and_then(|v| v.as_str()),
        Some("s1_768_0")
    );

    // 3. RRF query with 1024-wide vector must succeed across both shards.
    let q_rrf_1024 = format!(
        "SELECT name FROM spans ORDER BY RRF(BM25('migration_needle'), cosineDistance(embedding, [{}])) DESC LIMIT 10",
        vec_lit(1024, 0)
    );
    let (st_rrf, body_rrf) = post_sql(&coord.addr, &q_rrf_1024, &[]);
    assert_eq!(st_rrf, 200, "1024D RRF cluster search must succeed: {body_rrf}");

    // 4. 512-wide query matches ZERO rows on ALL shards -> coordinator must return 400
    //    listing both available dimensions [768, 1024].
    let q512 = format!(
        "SELECT name FROM spans ORDER BY cosineDistance(embedding, [{}]) LIMIT 10",
        vec_lit(512, 0)
    );
    let (st512, body512) = post_sql(&coord.addr, &q512, &[]);
    assert_eq!(st512, 400, "512D cluster search matching 0 shards must return 400: {body512}");
    assert!(
        body512.contains("768") && body512.contains("1024"),
        "400 error must list all cluster available dimensions [768, 1024], got: {body512}"
    );

    // 5. Unmatched 512-wide RRF query across both shards must also return 400 listing [768, 1024].
    let q_rrf_512 = format!(
        "SELECT name FROM spans ORDER BY RRF(BM25('migration_needle'), cosineDistance(embedding, [{}])) DESC LIMIT 10",
        vec_lit(512, 0)
    );
    let (st_rrf_512, body_rrf_512) = post_sql(&coord.addr, &q_rrf_512, &[]);
    assert_eq!(
        st_rrf_512, 400,
        "512D RRF cluster search matching 0 shards must return 400: {body_rrf_512}"
    );
    assert!(
        body_rrf_512.contains("768") && body_rrf_512.contains("1024"),
        "RRF 400 error must list all available dimensions [768, 1024], got: {body_rrf_512}"
    );

    // 6. Client-supplied internal defer header on coordinator must be stripped and still return 400.
    let (st_ext_hdr, body_ext_hdr) = post_sql(
        &coord.addr,
        &q512,
        &[("X-TrajectDB-Defer-Vector-Width", "1")],
    );
    assert_eq!(
        st_ext_hdr, 400,
        "coordinator must strip client-supplied defer header and still return 400: {body_ext_hdr}"
    );

    // 7. Flushed Shard 2 with attached 1024D IVF index must still succeed across shards.
    db1.flush().unwrap();
    db2.flush().unwrap();
    db2.build_ivf_vector_index(
        &shard2_ivf_items,
        &trajectdb::storage::ivf_vector::IvfBuildConfig {
            dim: 1024,
            nlist: 2,
            ..trajectdb::storage::ivf_vector::IvfBuildConfig::default()
        },
    )
    .unwrap();
    let (st_ivf, body_ivf) = post_sql(&coord.addr, &q1024, &[]);
    assert_eq!(
        st_ivf, 200,
        "1024D cluster search with IVF on shard 2 must succeed: {body_ivf}"
    );
    let doc_ivf = json::parse(&body_ivf).unwrap();
    let rows_ivf = doc_ivf.get("rows").and_then(|v| v.as_array()).unwrap();
    assert_eq!(rows_ivf.len(), 4);

    drop(coord);
    drop(srv1);
    drop(srv2);
    drop(db1);
    drop(db2);
    let _ = std::fs::remove_dir_all(&dir1);
    let _ = std::fs::remove_dir_all(&dir2);
}
