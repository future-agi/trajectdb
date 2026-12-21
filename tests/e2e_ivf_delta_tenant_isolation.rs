//! End-to-end tests proving tenant-filtered IVF delta merging pre-filters by tenant
//! before cutting the top-k shortlist so one tenant's LWW update volume never starves
//! or alters another tenant's top-k results.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::server::http::spawn_server;
use trajectdb::storage::ivf_vector::{IvfBuildConfig, IvfVectorItem};
use trajectdb::storage::vector::DistanceMetric;
use trajectdb::{DbConfig, TrajectDb};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("{prefix}_{}_{nanos}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn http_post_json(addr: &str, path: &str, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream.set_read_timeout(Some(Duration::from_secs(30))).ok();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp);
    let split = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("valid HTTP response");
    let head = String::from_utf8_lossy(&resp[..split]).into_owned();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let raw_body = String::from_utf8_lossy(&resp[split + 4..]).into_owned();
    (status, raw_body)
}

fn mk_tenant_span(
    tid: TraceId,
    sid: SpanId,
    tenant_id: &str,
    version: i64,
    embedding: Vec<f32>,
    start_ns: u64,
) -> Span {
    let mut attrs = BTreeMap::new();
    attrs.insert("tenant_id".into(), JsonValue::String(tenant_id.to_string()));
    attrs.insert("_version".into(), JsonValue::Int(version));
    Span {
        trace_id: tid,
        span_id: sid,
        name: format!("span_{tenant_id}_v{version}"),
        start_ns,
        end_ns: start_ns + 1_000,
        embedding: Some(embedding),
        attributes: attrs,
        ..Span::default()
    }
}

fn cosine_distance(a: &[f32], b: &[f32]) -> f32 {
    let dot: f32 = a.iter().zip(b).map(|(x, y)| x * y).sum();
    let na: f32 = a.iter().map(|x| x * x).sum::<f32>().sqrt();
    let nb: f32 = b.iter().map(|x| x * x).sum::<f32>().sqrt();
    if na == 0.0 || nb == 0.0 {
        1.0
    } else {
        1.0 - (dot / (na * nb))
    }
}

fn brute_force_topk(
    live: &[(TraceId, SpanId, Vec<f32>)],
    query: &[f32],
    k: usize,
) -> Vec<(String, String, f32)> {
    let mut ranked: Vec<(f32, TraceId, SpanId)> = live
        .iter()
        .map(|(tid, sid, vec)| (cosine_distance(query, vec), *tid, *sid))
        .collect();
    ranked.sort_by(|a, b| {
        a.0.total_cmp(&b.0)
            .then_with(|| a.1 .0.cmp(&b.1 .0))
            .then_with(|| a.2 .0.cmp(&b.2 .0))
    });
    ranked.truncate(k);
    ranked
        .into_iter()
        .map(|(d, tid, sid)| (tid.to_hex(), sid.to_hex(), d))
        .collect()
}

fn rest_ivf_search(
    addr: &str,
    query: &[f32],
    k: usize,
    nprobe: usize,
    tenant_id: &str,
) -> Vec<(String, String, f32)> {
    let body = format!(
        r#"{{"vector":[{},{}],"k":{k},"nprobe":{nprobe},"tenant_id":"{tenant_id}","require_index":"ivf"}}"#,
        query[0], query[1]
    );
    let (status, resp) = http_post_json(addr, "/api/v1/vectors/search", &body);
    assert_eq!(status, 200, "POST /api/v1/vectors/search failed: {resp}");
    let parsed = json::parse(&resp).expect("valid JSON response");
    assert_eq!(
        parsed.get("index_used").and_then(|v| v.as_str()),
        Some("ivf"),
        "expected IVF index answer: {resp}"
    );
    let degraded = parsed.get("degraded_reason");
    assert!(
        matches!(degraded, Some(JsonValue::Null))
            || matches!(degraded, Some(JsonValue::String(r)) if r == "ivf_needs_rebuild"),
        "unexpected degraded_reason: {resp}"
    );
    parsed
        .get("hits")
        .and_then(|v| v.as_array())
        .expect("hits array")
        .iter()
        .map(|h| {
            let tid = h
                .get("trace_id")
                .and_then(|v| v.as_str())
                .unwrap()
                .to_string();
            let sid = h
                .get("span_id")
                .and_then(|v| v.as_str())
                .unwrap()
                .to_string();
            let dist = h.get("distance").and_then(|v| v.as_f64()).unwrap() as f32;
            (tid, sid, dist)
        })
        .collect()
}

#[test]
fn ivf_delta_thousand_span_tenant_top1_not_starved_by_other_tenant_updates() {
    let tmp = TempDirGuard::new("ivf_delta_1000_tenant_top1");
    let mut cfg = DbConfig::new(&tmp.0);
    cfg.vector_dim = 2;
    cfg.async_secondary_indexing = false;
    let db = TrajectDb::open(cfg).unwrap();

    // 1,000 initial spans: 900 tenant_a + 100 tenant_b, all initially far from query [0, 1].
    let mut initial_spans = Vec::with_capacity(1_000);
    let mut ivf_items = Vec::with_capacity(1_000);
    let mut tenant_a_ids = Vec::with_capacity(900);
    let mut tenant_b_live: Vec<(TraceId, SpanId, Vec<f32>)> = Vec::with_capacity(100);

    for i in 0..900usize {
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let v = vec![0.99, 0.05 + (i as f32) * 1e-4];
        initial_spans.push(mk_tenant_span(
            tid,
            sid,
            "tenant_a",
            1,
            v.clone(),
            1_000 + i as u64,
        ));
        ivf_items.push(IvfVectorItem {
            trace_id: tid,
            span_id: sid,
            tenant_id: "tenant_a".to_string(),
            vector: v,
        });
        tenant_a_ids.push((tid, sid));
    }

    for i in 0..100usize {
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let v = vec![0.98, 0.10 + (i as f32) * 1e-3];
        initial_spans.push(mk_tenant_span(
            tid,
            sid,
            "tenant_b",
            1,
            v.clone(),
            10_000 + i as u64,
        ));
        ivf_items.push(IvfVectorItem {
            trace_id: tid,
            span_id: sid,
            tenant_id: "tenant_b".to_string(),
            vector: v.clone(),
        });
        tenant_b_live.push((tid, sid, v));
    }

    db.ingest_spans(initial_spans).unwrap();
    db.build_ivf_vector_index(
        &ivf_items,
        &IvfBuildConfig {
            dim: 2,
            metric: DistanceMetric::Cosine,
            nlist: 4,
            ..IvfBuildConfig::default()
        },
    )
    .unwrap();

    // LWW-update 70 tenant_a spans (> 64) to vectors nearer [0, 1] than [0.1, 0.995].
    let mut updates = Vec::with_capacity(71);
    for (i, &(tid, sid)) in tenant_a_ids.iter().take(70).enumerate() {
        let v = vec![0.001 * (i as f32), 1.0];
        updates.push(mk_tenant_span(
            tid,
            sid,
            "tenant_a",
            2,
            v,
            20_000 + i as u64,
        ));
    }
    // LWW-update 1 tenant_b span to [0.1, 0.995] (cosine distance to [0, 1] ~ 0.005 < 0.01).
    let target_b = (tenant_b_live[0].0, tenant_b_live[0].1);
    let target_b_vec = vec![0.1f32, 0.995];
    tenant_b_live[0].2 = target_b_vec.clone();
    updates.push(mk_tenant_span(
        target_b.0,
        target_b.1,
        "tenant_b",
        2,
        target_b_vec,
        30_000,
    ));
    db.ingest_spans_lww(updates).unwrap();

    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
    let addr = srv.addr.to_string();
    let query = [0.0f32, 1.0];

    let hits_k1 = rest_ivf_search(&addr, &query, 1, 4, "tenant_b");
    let hits_k9 = rest_ivf_search(&addr, &query, 9, 4, "tenant_b");
    let expected_top1 = brute_force_topk(&tenant_b_live, &query, 1);

    assert_eq!(hits_k1.len(), 1, "k=1 must return 1 hit for tenant_b");
    assert_eq!(
        hits_k1[0].0,
        target_b.0.to_hex(),
        "k=1 top-1 trace_id must be tenant_b's updated span"
    );
    assert_eq!(
        hits_k1[0].1,
        target_b.1.to_hex(),
        "k=1 top-1 span_id must be tenant_b's updated span"
    );
    assert!(
        hits_k1[0].2 < 0.01,
        "expected distance < 0.01 for [0.1, 0.995], got {}",
        hits_k1[0].2
    );
    assert_eq!(
        (hits_k1[0].0.clone(), hits_k1[0].1.clone()),
        (hits_k9[0].0.clone(), hits_k9[0].1.clone()),
        "k=1 top-1 must match k=9 top-1"
    );
    assert_eq!(
        (hits_k1[0].0.clone(), hits_k1[0].1.clone()),
        (expected_top1[0].0.clone(), expected_top1[0].1.clone()),
        "k=1 top-1 must match exact brute-force top-1"
    );
}

#[test]
fn ivf_delta_all_updated_66_spans_never_returns_empty_for_other_tenant() {
    let tmp = TempDirGuard::new("ivf_delta_66_all_updated");
    let mut cfg = DbConfig::new(&tmp.0);
    cfg.vector_dim = 2;
    cfg.async_secondary_indexing = false;
    let db = TrajectDb::open(cfg).unwrap();

    // 66 spans total: 65 tenant_a + 1 tenant_b, all initially [1, 0].
    let mut initial_spans = Vec::with_capacity(66);
    let mut ivf_items = Vec::with_capacity(66);
    let mut tenant_a_ids = Vec::with_capacity(65);

    for i in 0..65usize {
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let v = vec![1.0, 0.0];
        initial_spans.push(mk_tenant_span(
            tid,
            sid,
            "tenant_a",
            1,
            v.clone(),
            1_000 + i as u64,
        ));
        ivf_items.push(IvfVectorItem {
            trace_id: tid,
            span_id: sid,
            tenant_id: "tenant_a".to_string(),
            vector: v,
        });
        tenant_a_ids.push((tid, sid));
    }

    let tb_tid = TraceId::new_random();
    let tb_sid = SpanId::new_random();
    initial_spans.push(mk_tenant_span(
        tb_tid,
        tb_sid,
        "tenant_b",
        1,
        vec![1.0, 0.0],
        2_000,
    ));
    ivf_items.push(IvfVectorItem {
        trace_id: tb_tid,
        span_id: tb_sid,
        tenant_id: "tenant_b".to_string(),
        vector: vec![1.0, 0.0],
    });

    db.ingest_spans(initial_spans).unwrap();
    db.build_ivf_vector_index(
        &ivf_items,
        &IvfBuildConfig {
            dim: 2,
            metric: DistanceMetric::Cosine,
            nlist: 1,
            ..IvfBuildConfig::default()
        },
    )
    .unwrap();

    // Update ALL 66 spans so .tivf masks every span and all live vectors are in the delta.
    let mut updates = Vec::with_capacity(66);
    for (i, &(tid, sid)) in tenant_a_ids.iter().enumerate() {
        updates.push(mk_tenant_span(
            tid,
            sid,
            "tenant_a",
            2,
            vec![0.001 * (i as f32), 1.0],
            5_000 + i as u64,
        ));
    }
    updates.push(mk_tenant_span(
        tb_tid,
        tb_sid,
        "tenant_b",
        2,
        vec![0.1, 0.995],
        6_000,
    ));
    db.ingest_spans_lww(updates).unwrap();

    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
    let addr = srv.addr.to_string();
    let hits = rest_ivf_search(&addr, &[0.0, 1.0], 1, 1, "tenant_b");
    assert_eq!(
        hits.len(),
        1,
        "tenant_b k=1 must NOT return empty hits when all 66 spans are updated"
    );
    assert_eq!(hits[0].0, tb_tid.to_hex());
    assert_eq!(hits[0].1, tb_sid.to_hex());
    assert!(hits[0].2 < 0.01, "expected distance < 0.01, got {}", hits[0].2);
}

#[test]
fn ivf_delta_tenant_topk_matches_brute_force_and_is_invariant_to_other_tenant_updates() {
    let tmp = TempDirGuard::new("ivf_delta_topk_invariance");
    let mut cfg = DbConfig::new(&tmp.0);
    cfg.vector_dim = 2;
    cfg.async_secondary_indexing = false;
    let db = TrajectDb::open(cfg).unwrap();

    // 200 tenant_a spans + 25 tenant_b spans.
    let mut initial_spans = Vec::with_capacity(225);
    let mut ivf_items = Vec::with_capacity(225);
    let mut tenant_a_ids = Vec::with_capacity(200);
    let mut tenant_b_live: Vec<(TraceId, SpanId, Vec<f32>)> = Vec::with_capacity(25);

    for i in 0..200usize {
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let v = vec![1.0, 0.01 + (i as f32) * 1e-4];
        initial_spans.push(mk_tenant_span(
            tid,
            sid,
            "tenant_a",
            1,
            v.clone(),
            1_000 + i as u64,
        ));
        ivf_items.push(IvfVectorItem {
            trace_id: tid,
            span_id: sid,
            tenant_id: "tenant_a".to_string(),
            vector: v,
        });
        tenant_a_ids.push((tid, sid));
    }

    for i in 0..25usize {
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        // Spread un-updated tenant_b spans across distinct angles so exact order is unambiguous.
        let angle = 0.8 + (i as f32) * 0.025;
        let v = vec![angle.sin(), angle.cos()];
        initial_spans.push(mk_tenant_span(
            tid,
            sid,
            "tenant_b",
            1,
            v.clone(),
            5_000 + i as u64,
        ));
        ivf_items.push(IvfVectorItem {
            trace_id: tid,
            span_id: sid,
            tenant_id: "tenant_b".to_string(),
            vector: v.clone(),
        });
        tenant_b_live.push((tid, sid, v));
    }

    db.ingest_spans(initial_spans).unwrap();
    db.build_ivf_vector_index(
        &ivf_items,
        &IvfBuildConfig {
            dim: 2,
            metric: DistanceMetric::Cosine,
            nlist: 4,
            ..IvfBuildConfig::default()
        },
    )
    .unwrap();

    // LWW-update 15 tenant_b spans to distinct angles closer to [0, 1] (angles 0.10..0.52 rad).
    let mut tb_updates = Vec::with_capacity(15);
    for (i, entry) in tenant_b_live.iter_mut().enumerate().take(15) {
        let angle = 0.10 + (i as f32) * 0.03;
        let v = vec![angle.sin(), angle.cos()];
        entry.2 = v.clone();
        tb_updates.push(mk_tenant_span(
            entry.0,
            entry.1,
            "tenant_b",
            2,
            v,
            10_000 + i as u64,
        ));
    }
    db.ingest_spans_lww(tb_updates).unwrap();

    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
    let addr = srv.addr.to_string();
    let query = [0.0f32, 1.0];

    // Record baseline results at 0 tenant_a updates and verify against exact brute-force.
    let mut baseline_by_k: Vec<Vec<(String, String)>> = Vec::with_capacity(10);
    for k in 1..=10usize {
        let expected: Vec<(String, String)> = brute_force_topk(&tenant_b_live, &query, k)
            .into_iter()
            .map(|(t, s, _)| (t, s))
            .collect();
        let got: Vec<(String, String)> = rest_ivf_search(&addr, &query, k, 4, "tenant_b")
            .into_iter()
            .map(|(t, s, _)| (t, s))
            .collect();
        assert_eq!(got, expected, "0 tenant_a updates: k={k} must match brute force");
        baseline_by_k.push(got);
    }

    // Incrementally add tenant_a updates up to 200, all closer to [0, 1] than every tenant_b span.
    let mut updated_so_far = 0usize;
    for target_count in [32usize, 65, 128, 200] {
        let mut ta_updates = Vec::with_capacity(target_count - updated_so_far);
        for (i, &(tid, sid)) in tenant_a_ids
            .iter()
            .enumerate()
            .take(target_count)
            .skip(updated_so_far)
        {
            let angle = 0.0002 * (i as f32);
            ta_updates.push(mk_tenant_span(
                tid,
                sid,
                "tenant_a",
                2,
                vec![angle.sin(), angle.cos()],
                20_000 + i as u64,
            ));
        }
        db.ingest_spans_lww(ta_updates).unwrap();
        updated_so_far = target_count;

        for k in 1..=10usize {
            let got: Vec<(String, String)> = rest_ivf_search(&addr, &query, k, 4, "tenant_b")
                .into_iter()
                .map(|(t, s, _)| (t, s))
                .collect();
            assert_eq!(
                got,
                baseline_by_k[k - 1],
                "after {target_count} tenant_a updates, k={k} must remain identical to 0-update baseline and brute force"
            );
        }

        // Also verify batch IVF search path preserves identical tenant_b top-10.
        let batch = db
            .search_vector_ivf_batch_threads(&[(&query, Some("tenant_b"))], 10, 4, 0, 1)
            .unwrap();
        let batch_ids: Vec<(String, String)> = batch[0]
            .0
            .iter()
            .map(|h| (h.trace_id.to_hex(), h.span_id.to_hex()))
            .collect();
        assert_eq!(
            batch_ids, baseline_by_k[9],
            "batch IVF search after {target_count} tenant_a updates must match brute force"
        );
    }
}

#[test]
fn ivf_delta_dimension_mismatched_sidecar_tenant_isolation() {
    let tmp = TempDirGuard::new("ivf_delta_dim_mismatch_tenant");
    let mut cfg = DbConfig::new(&tmp.0);
    // Default HNSW dim (128) != .tivf dim (2), exercising the explicit-vector sidecar.
    cfg.vector_dim = 128;
    cfg.async_secondary_indexing = false;
    let db = TrajectDb::open(cfg).unwrap();

    let mut initial_spans = Vec::with_capacity(66);
    let mut ivf_items = Vec::with_capacity(66);
    let mut tenant_a_ids = Vec::with_capacity(65);
    for i in 0..65usize {
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        initial_spans.push(mk_tenant_span(
            tid,
            sid,
            "tenant_a",
            1,
            vec![1.0, 0.0],
            1_000 + i as u64,
        ));
        ivf_items.push(IvfVectorItem {
            trace_id: tid,
            span_id: sid,
            tenant_id: "tenant_a".to_string(),
            vector: vec![1.0, 0.0],
        });
        tenant_a_ids.push((tid, sid));
    }
    let tb_tid = TraceId::new_random();
    let tb_sid = SpanId::new_random();
    initial_spans.push(mk_tenant_span(
        tb_tid,
        tb_sid,
        "tenant_b",
        1,
        vec![1.0, 0.0],
        2_000,
    ));
    ivf_items.push(IvfVectorItem {
        trace_id: tb_tid,
        span_id: tb_sid,
        tenant_id: "tenant_b".to_string(),
        vector: vec![1.0, 0.0],
    });
    db.ingest_spans(initial_spans).unwrap();
    db.build_ivf_vector_index(
        &ivf_items,
        &IvfBuildConfig {
            dim: 2,
            metric: DistanceMetric::Cosine,
            nlist: 1,
            ..IvfBuildConfig::default()
        },
    )
    .unwrap();

    let mut updates = Vec::with_capacity(66);
    for (i, &(tid, sid)) in tenant_a_ids.iter().enumerate() {
        updates.push(mk_tenant_span(
            tid,
            sid,
            "tenant_a",
            2,
            vec![0.001 * (i as f32), 1.0],
            5_000 + i as u64,
        ));
    }
    updates.push(mk_tenant_span(
        tb_tid,
        tb_sid,
        "tenant_b",
        2,
        vec![0.1, 0.995],
        6_000,
    ));
    db.ingest_spans_lww(updates).unwrap();

    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
    let addr = srv.addr.to_string();
    let hits = rest_ivf_search(&addr, &[0.0, 1.0], 1, 1, "tenant_b");
    assert_eq!(hits.len(), 1, "dimension-mismatched sidecar must return tenant_b hit");
    assert_eq!(hits[0].0, tb_tid.to_hex());
    assert_eq!(hits[0].1, tb_sid.to_hex());
    assert!(hits[0].2 < 0.01, "expected distance < 0.01, got {}", hits[0].2);
}
