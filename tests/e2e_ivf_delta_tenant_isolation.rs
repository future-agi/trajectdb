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
    let vec_json: Vec<String> = query.iter().map(|v| format!("{v}")).collect();
    let body = format!(
        r#"{{"vector":[{}],"k":{k},"nprobe":{nprobe},"tenant_id":"{tenant_id}","require_index":"ivf"}}"#,
        vec_json.join(",")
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

fn rest_ivf_search_unscoped(
    addr: &str,
    query: &[f32],
    k: usize,
    nprobe: usize,
) -> (Vec<(String, String, f32)>, String) {
    let vec_json: Vec<String> = query.iter().map(|v| format!("{v}")).collect();
    let body = format!(
        r#"{{"vector":[{}],"k":{k},"nprobe":{nprobe},"require_index":"ivf"}}"#,
        vec_json.join(",")
    );
    let (status, resp) = http_post_json(addr, "/api/v1/vectors/search", &body);
    assert_eq!(status, 200, "vectors/search failed: status={status} body={resp}");
    let parsed = json::parse(&resp).expect("valid search json");
    let index_used = parsed
        .get("index_used")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let arr = parsed
        .get("hits")
        .and_then(|v| v.as_array())
        .expect("hits array");
    let hits = arr
        .iter()
        .map(|h| {
            let tid = h.get("trace_id").and_then(|v| v.as_str()).unwrap().to_string();
            let sid = h.get("span_id").and_then(|v| v.as_str()).unwrap().to_string();
            let dist = h.get("distance").and_then(|v| v.as_f64()).unwrap() as f32;
            (tid, sid, dist)
        })
        .collect();
    (hits, index_used)
}

fn http_post_text(addr: &str, path: &str, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream.set_read_timeout(Some(Duration::from_secs(30))).ok();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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

/// End-to-end REST `/api/v1/vectors/search` verification for LWW embedding updates on a 32-span
/// 4-dim IVF index: immediately in memtable, after `SYSTEM FLUSH`, across multiple server
/// restarts (including an unflushed subsequent version update), and verifying LWW tombstones
/// never resurrect after restart.
#[test]
fn rest_ivf_search_lww_embedding_update_visible_before_flush_after_flush_and_after_restart() {
    let tmp = TempDirGuard::new("rest_ivf_lww_update_restart");
    let dir = tmp.0.clone();

    let target_tid = TraceId::parse_flexible("00000000000000000000000000000001").unwrap();
    let target_sid = SpanId::parse_flexible("0000000000000001").unwrap();
    let target_sid_hex = target_sid.to_hex();
    let target_tid_hex = target_tid.to_hex();

    let old_vec = [1.0f32, 0.0, 0.0, 0.0];
    let new_vec_v2 = [0.0f32, 1.0, 0.0, 0.0];
    let new_vec_v3 = [0.0f32, 0.0, 0.0, 1.0];

    let assert_rest_sees_vector = |addr: &str,
                                   want_vec: &[f32; 4],
                                   stale_vecs: &[&[f32; 4]],
                                   stage: &str| {
        let (hits, idx_used) = rest_ivf_search_unscoped(addr, want_vec, 10, 4);
        assert_eq!(idx_used, "ivf", "{stage}: expected ivf index");
        assert!(
            !hits.is_empty(),
            "{stage}: expected non-empty hits for updated vector"
        );
        assert_eq!(
            hits[0].1, target_sid_hex,
            "{stage}: expected updated span first for new vector, got {hits:?}"
        );
        assert!(
            hits[0].2 < 1e-4,
            "{stage}: expected distance ~0 for new vector, got {:?}",
            hits[0]
        );
        for stale in stale_vecs {
            let (stale_top5, idx_used) = rest_ivf_search_unscoped(addr, *stale, 5, 4);
            assert_eq!(idx_used, "ivf", "{stage}: expected ivf index on stale query");
            assert!(
                !stale_top5.iter().any(|h| h.1 == target_sid_hex && h.2 < 0.5),
                "{stage}: superseded vector returned for stale query {stale:?}: {stale_top5:?}"
            );
            let (stale_all, _) = rest_ivf_search_unscoped(addr, *stale, 64, 4);
            assert!(
                !stale_all.iter().any(|h| h.1 == target_sid_hex && h.2 < 0.5),
                "{stage}: superseded vector returned at distance < 0.5 in top-64 for {stale:?}: {stale_all:?}"
            );
        }
    };

    // Phase 1 & 2: Ingest 32 spans with explicit 4-dim embeddings, build IVF via REST,
    // re-ingest span 0000000000000001 with _version=2 and [0,1,0,0], verify before and after flush.
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
        let addr = srv.addr.to_string();

        let mut initial_rows = String::new();
        let mut build_items = Vec::with_capacity(32);
        initial_rows.push_str(&format!(
            r#"{{"trace_id":"{target_tid_hex}","span_id":"{target_sid_hex}","name":"target_v1","start_ns":1000,"end_ns":2000,"embedding":[1,0,0,0],"attributes":{{"_version":1}}}}"#
        ));
        initial_rows.push('\n');
        build_items.push(format!(
            r#"{{"trace_id":"{target_tid_hex}","span_id":"{target_sid_hex}","vector":[1,0,0,0]}}"#
        ));
        for i in 2u64..=32 {
            let tid_hex = format!("{i:032x}");
            let sid_hex = format!("{i:016x}");
            let angle = (i as f32) * 0.02;
            // Fillers near [0.95, 0, 0.3, ...] so top-5 for [1,0,0,0] is filled with close neighbors.
            let x = 0.95 - angle * 0.1;
            let z = 0.30 + angle * 0.1;
            initial_rows.push_str(&format!(
                r#"{{"trace_id":"{tid_hex}","span_id":"{sid_hex}","name":"filler_{i}","start_ns":{},"end_ns":{},"embedding":[{x},0,{z},0],"attributes":{{"_version":1}}}}"#,
                1000 + i * 10,
                2000 + i * 10
            ));
            initial_rows.push('\n');
            build_items.push(format!(
                r#"{{"trace_id":"{tid_hex}","span_id":"{sid_hex}","vector":[{x},0,{z},0]}}"#
            ));
        }

        let (st, body) = http_post_text(
            &addr,
            "/?query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow",
            &initial_rows,
        );
        assert_eq!(st, 200, "initial 32-span ingest failed: {st} {body}");

        let build_body = format!(
            r#"{{"dim":4,"nlist":4,"metric":"cosine","items":[{}]}}"#,
            build_items.join(",")
        );
        let (st, body) = http_post_json(&addr, "/api/v1/vectors/build", &build_body);
        assert_eq!(st, 200, "vectors/build failed: {st} {body}");

        // Control: q=[1,0,0,0] returns span 0000000000000001 first, d=0.
        let (ctrl_hits, idx_used) = rest_ivf_search_unscoped(&addr, &old_vec, 10, 4);
        assert_eq!(idx_used, "ivf");
        assert_eq!(ctrl_hits[0].1, target_sid_hex);
        assert!(ctrl_hits[0].2 < 1e-4, "control d={}", ctrl_hits[0].2);

        // Re-ingest span 0000000000000001 with _version=2 and new explicit embedding [0,1,0,0].
        let update_row = format!(
            r#"{{"trace_id":"{target_tid_hex}","span_id":"{target_sid_hex}","name":"target_v2","start_ns":3000,"end_ns":4000,"embedding":[0,1,0,0],"attributes":{{"_version":2}}}}"#
        );
        let (st, body) = http_post_text(
            &addr,
            "/?query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow",
            &update_row,
        );
        assert_eq!(st, 200, "LWW v2 update failed: {st} {body}");

        // SQL confirms the new vector is stored and ranks first at d=0.
        let sql_res = db
            .query(
                "SELECT span_id, COSINE_DISTANCE(embedding, [0, 1, 0, 0]) AS d \
                 FROM spans ORDER BY d ASC LIMIT 1",
            )
            .unwrap();
        assert_eq!(sql_res.rows.len(), 1);
        assert!(
            format!("{:?}", sql_res.rows[0][0]).contains(&target_sid_hex),
            "SQL did not return updated span first: {:?}",
            sql_res.rows
        );

        // Immediately (before flush, in memtable):
        assert_rest_sees_vector(&addr, &new_vec_v2, &[&old_vec], "before flush");

        // After SYSTEM FLUSH:
        let (st, body) = http_post_text(&addr, "/", "SYSTEM FLUSH");
        assert_eq!(st, 200, "SYSTEM FLUSH failed: {st} {body}");
        assert_rest_sees_vector(&addr, &new_vec_v2, &[&old_vec], "after SYSTEM FLUSH");
        srv.stop();
    }

    // Phase 3: After server restart #1 (compacts old vector out of .tivf, restores delta).
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
        let addr = srv.addr.to_string();
        assert_rest_sees_vector(&addr, &new_vec_v2, &[&old_vec], "after restart #1");
        srv.stop();
    }

    // Phase 4: After server restart #2 (applied_fp already matches .tivf, zero writes between restarts)
    // followed by a v3 update left unflushed in WAL before restart #3.
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
        let addr = srv.addr.to_string();
        assert_rest_sees_vector(&addr, &new_vec_v2, &[&old_vec], "after restart #2");

        let update_v3 = format!(
            r#"{{"trace_id":"{target_tid_hex}","span_id":"{target_sid_hex}","name":"target_v3","start_ns":5000,"end_ns":6000,"embedding":[0,0,0,1],"attributes":{{"_version":3}}}}"#
        );
        let (st, body) = http_post_text(
            &addr,
            "/?query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow",
            &update_v3,
        );
        assert_eq!(st, 200, "LWW v3 update failed: {st} {body}");
        assert_rest_sees_vector(
            &addr,
            &new_vec_v3,
            &[&old_vec, &new_vec_v2],
            "v3 before flush",
        );
        // Stop server and drop without flushing so v3 is replayed from WAL on restart #3.
        srv.stop();
    }

    // Phase 5: After restart #3 (unflushed v3 replayed from WAL), then LWW-delete at v4.
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
        let addr = srv.addr.to_string();
        assert_rest_sees_vector(
            &addr,
            &new_vec_v3,
            &[&old_vec, &new_vec_v2],
            "v3 after unflushed restart #3",
        );

        let tombstone_v4 = format!(
            r#"{{"trace_id":"{target_tid_hex}","span_id":"{target_sid_hex}","name":"target_del","start_ns":7000,"end_ns":8000,"attributes":{{"_version":4,"is_deleted":1}}}}"#
        );
        let (st, body) = http_post_text(
            &addr,
            "/?query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow",
            &tombstone_v4,
        );
        assert_eq!(st, 200, "LWW v4 tombstone failed: {st} {body}");
        srv.stop();
    }

    // Phase 6: After restart #4, the LWW-deleted span must not appear for any vector.
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
        let addr = srv.addr.to_string();
        for (label, q) in [
            ("v1", &old_vec),
            ("v2", &new_vec_v2),
            ("v3", &new_vec_v3),
        ] {
            let (hits, idx_used) = rest_ivf_search_unscoped(&addr, q, 64, 4);
            assert_eq!(idx_used, "ivf");
            assert!(
                !hits.iter().any(|h| h.1 == target_sid_hex),
                "LWW-deleted span resurrected on {label} query after restart: {hits:?}"
            );
        }
        srv.stop();
    }
}

/// Tenant-filtered REST IVF search across LWW embedding updates, tenant reassignment,
/// embedding removal, KMS encryption, and read-only reopen.
#[test]
fn rest_ivf_search_lww_update_tenant_filter_kms_and_readonly_survive_restart() {
    let tmp = TempDirGuard::new("rest_ivf_lww_tenant_kms_restart");
    let dir = tmp.0.clone();
    let kr = trajectdb::crypto::aead::KeyRing::new(1, [0x4Au8; 32]);

    let tid_a = TraceId::new_random();
    let sid_a = SpanId::new_random();
    let tid_b = TraceId::new_random();
    let sid_b = SpanId::new_random();
    let tid_cleared = TraceId::new_random();
    let sid_cleared = SpanId::new_random();

    let open_cfg = |read_only: bool| {
        let mut cfg = DbConfig::new(&dir);
        cfg.key_ring = Some(kr.clone());
        cfg.read_only = read_only;
        cfg
    };

    {
        let db = TrajectDb::open(open_cfg(false)).unwrap();
        let mut spans = vec![
            mk_tenant_span(tid_a, sid_a, "tenant_a", 1, vec![1.0, 0.0, 0.0, 0.0], 1_000),
            mk_tenant_span(tid_b, sid_b, "tenant_b", 1, vec![1.0, 0.0, 0.0, 0.0], 1_100),
            mk_tenant_span(
                tid_cleared,
                sid_cleared,
                "tenant_a",
                1,
                vec![0.0, 0.0, 1.0, 0.0],
                1_200,
            ),
        ];
        let mut items = vec![
            IvfVectorItem {
                trace_id: tid_a,
                span_id: sid_a,
                tenant_id: "tenant_a".into(),
                vector: vec![1.0, 0.0, 0.0, 0.0],
            },
            IvfVectorItem {
                trace_id: tid_b,
                span_id: sid_b,
                tenant_id: "tenant_b".into(),
                vector: vec![1.0, 0.0, 0.0, 0.0],
            },
            IvfVectorItem {
                trace_id: tid_cleared,
                span_id: sid_cleared,
                tenant_id: "tenant_a".into(),
                vector: vec![0.0, 0.0, 1.0, 0.0],
            },
        ];
        for i in 0..16u64 {
            let tid = TraceId::new_random();
            let sid = SpanId::new_random();
            let tenant = if i % 2 == 0 { "tenant_a" } else { "tenant_b" };
            let v = vec![0.9, 0.0, 0.1 + (i as f32) * 0.01, 0.0];
            spans.push(mk_tenant_span(tid, sid, tenant, 1, v.clone(), 2_000 + i));
            items.push(IvfVectorItem {
                trace_id: tid,
                span_id: sid,
                tenant_id: tenant.into(),
                vector: v,
            });
        }
        db.ingest_spans_lww(spans).unwrap();
        db.flush().unwrap();
        db.build_ivf_vector_index(
            &items,
            &IvfBuildConfig {
                dim: 4,
                metric: DistanceMetric::Cosine,
                nlist: 4,
                key_ring: Some(kr.clone()),
                ..IvfBuildConfig::default()
            },
        )
        .unwrap();

        // Update sid_a to [0,1,0,0] (keeping tenant_a), update sid_b to [0,0,0,1] (keeping tenant_b),
        // and update sid_cleared with embedding: None.
        let mut cleared_v2 =
            mk_tenant_span(tid_cleared, sid_cleared, "tenant_a", 2, vec![], 4_200);
        cleared_v2.embedding = None;
        db.ingest_spans_lww(vec![
            mk_tenant_span(tid_a, sid_a, "tenant_a", 2, vec![0.0, 1.0, 0.0, 0.0], 4_000),
            mk_tenant_span(tid_b, sid_b, "tenant_b", 2, vec![0.0, 0.0, 0.0, 1.0], 4_100),
            cleared_v2,
        ])
        .unwrap();
        db.flush().unwrap();
    }

    // Check both read-only reopen (in-memory masking, zero disk writes) and writable reopen.
    for (label, read_only) in [("read-only reopen", true), ("writable reopen", false)] {
        let db = TrajectDb::open(open_cfg(read_only)).unwrap();
        let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
        let addr = srv.addr.to_string();

        let hits_a = rest_ivf_search(&addr, &[0.0, 1.0, 0.0, 0.0], 1, 4, "tenant_a");
        assert_eq!(hits_a.len(), 1, "{label}: tenant_a must see updated sid_a");
        assert_eq!(hits_a[0].1, sid_a.to_hex(), "{label}: wrong top-1 for tenant_a");
        assert!(hits_a[0].2 < 1e-4, "{label}: expected d~0, got {:?}", hits_a[0]);

        // tenant_b must NOT see tenant_a's updated span, and MUST see its own updated sid_b.
        let hits_b_on_a = rest_ivf_search(&addr, &[0.0, 1.0, 0.0, 0.0], 10, 4, "tenant_b");
        assert!(
            !hits_b_on_a.iter().any(|h| h.1 == sid_a.to_hex()),
            "{label}: tenant_a span leaked into tenant_b search: {hits_b_on_a:?}"
        );
        let hits_b = rest_ivf_search(&addr, &[0.0, 0.0, 0.0, 1.0], 1, 4, "tenant_b");
        assert_eq!(hits_b.len(), 1, "{label}: tenant_b must see updated sid_b");
        assert_eq!(hits_b[0].1, sid_b.to_hex(), "{label}: wrong top-1 for tenant_b");
        assert!(hits_b[0].2 < 1e-4, "{label}: expected d~0, got {:?}", hits_b[0]);

        // Span updated with embedding=None must stay absent.
        let hits_cleared = rest_ivf_search(&addr, &[0.0, 0.0, 1.0, 0.0], 32, 4, "tenant_a");
        assert!(
            !hits_cleared.iter().any(|h| h.1 == sid_cleared.to_hex()),
            "{label}: span whose embedding was cleared must not appear: {hits_cleared:?}"
        );
        srv.stop();
    }
}

/// Remote `.tivf` re-attach after restart restores live LWW-updated span vectors into the delta
/// while keeping superseded old vectors and deleted spans masked.
#[test]
fn ivf_delta_restored_after_remote_reattach_on_restart() {
    let tmp = TempDirGuard::new("ivf_remote_reattach_delta_restore");
    let build_dir = tmp.0.join("build");
    let data_dir = tmp.0.join("db");
    let obj_dir = tmp.0.join("obj");
    fs::create_dir_all(&build_dir).unwrap();
    fs::create_dir_all(&data_dir).unwrap();
    let store = std::sync::Arc::new(
        trajectdb::storage::object_store::LocalFsObjectStore::new(&obj_dir).unwrap(),
    );

    let upd_tid = TraceId::new_random();
    let upd_sid = SpanId::new_random();
    let del_tid = TraceId::new_random();
    let del_sid = SpanId::new_random();
    let keep_tid = TraceId::new_random();
    let keep_sid = SpanId::new_random();

    let items = vec![
        IvfVectorItem {
            trace_id: upd_tid,
            span_id: upd_sid,
            tenant_id: "tenant_r".into(),
            vector: vec![1.0, 0.0, 0.0, 0.0],
        },
        IvfVectorItem {
            trace_id: del_tid,
            span_id: del_sid,
            tenant_id: "tenant_r".into(),
            vector: vec![0.0, 0.0, 1.0, 0.0],
        },
        IvfVectorItem {
            trace_id: keep_tid,
            span_id: keep_sid,
            tenant_id: "tenant_r".into(),
            vector: vec![0.0, 0.0, 0.0, 1.0],
        },
    ];
    let remote_bytes = {
        let src = TrajectDb::open(DbConfig::new(&build_dir)).unwrap();
        src.build_ivf_vector_index(
            &items,
            &IvfBuildConfig {
                dim: 4,
                metric: DistanceMetric::Cosine,
                nlist: 2,
                ..IvfBuildConfig::default()
            },
        )
        .unwrap();
        trajectdb::storage::ivf_vector::IvfVectorIndex::publish_file_to_object_store(
            &build_dir.join("indexes").join("vectors.tivf"),
            store.as_ref(),
            "remote/lww_restore.tivf",
        )
        .unwrap()
    };

    {
        let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
        db.ingest_spans_lww(vec![
            mk_tenant_span(upd_tid, upd_sid, "tenant_r", 1, vec![1.0, 0.0, 0.0, 0.0], 1_000),
            mk_tenant_span(del_tid, del_sid, "tenant_r", 1, vec![0.0, 0.0, 1.0, 0.0], 1_100),
            mk_tenant_span(keep_tid, keep_sid, "tenant_r", 1, vec![0.0, 0.0, 0.0, 1.0], 1_200),
        ])
        .unwrap();
        db.flush().unwrap();
        db.attach_remote_ivf_vector_index("remote/lww_restore.tivf", remote_bytes, store.clone())
            .unwrap();

        let mut tomb = mk_tenant_span(del_tid, del_sid, "tenant_r", 2, vec![0.0, 0.0, 1.0, 0.0], 2_100);
        tomb.attributes.insert("is_deleted".into(), JsonValue::Int(1));
        db.ingest_spans_lww(vec![
            mk_tenant_span(upd_tid, upd_sid, "tenant_r", 2, vec![0.0, 1.0, 0.0, 0.0], 2_000),
            tomb,
        ])
        .unwrap();
        db.flush().unwrap();
    }

    let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
    db.attach_remote_ivf_vector_index("remote/lww_restore.tivf", remote_bytes, store)
        .unwrap();
    let (new_hits, _) = db
        .search_vector_ivf(&[0.0, 1.0, 0.0, 0.0], 1, 2, Some("tenant_r"))
        .unwrap();
    assert_eq!(new_hits.first().map(|h| h.span_id), Some(upd_sid));
    assert!(new_hits[0].distance < 1e-4);

    let (old_hits, _) = db
        .search_vector_ivf(&[1.0, 0.0, 0.0, 0.0], 10, 2, Some("tenant_r"))
        .unwrap();
    assert!(
        !old_hits.iter().any(|h| h.span_id == upd_sid && h.distance < 0.5),
        "old vector leaked after remote reattach: {old_hits:?}"
    );
    let (del_hits, _) = db
        .search_vector_ivf(&[0.0, 0.0, 1.0, 0.0], 10, 2, Some("tenant_r"))
        .unwrap();
    assert!(
        !del_hits.iter().any(|h| h.span_id == del_sid),
        "deleted span leaked after remote reattach: {del_hits:?}"
    );
    let (keep_hits, _) = db
        .search_vector_ivf(&[0.0, 0.0, 0.0, 1.0], 1, 2, Some("tenant_r"))
        .unwrap();
    assert_eq!(keep_hits.first().map(|h| h.span_id), Some(keep_sid));
}

#[test]
fn new_spans_searchable_in_rest_c_abi_and_sql_with_ivf_attached() {
    use std::ffi::{CStr, CString};

    let dir = std::env::temp_dir().join(format!(
        "tdb_ivf_new_spans_rest_cabi_sql_{}",
        SpanId::new_random().to_hex()
    ));
    let new_tid = TraceId([0xEE; 16]);
    let new_sid = SpanId([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x99]);
    let new_tid_hex = new_tid.to_hex();
    let new_sid_hex = new_sid.to_hex();
    let base_target_sid_hex = SpanId(1u64.to_be_bytes()).to_hex();
    let q_base = [1.0f32, 0.0, 0.0, 0.0];
    let q_new = [0.0f32, 1.0, 0.0, 0.0];

    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
        let addr = srv.addr.to_string();

        // Seed 32 spans in the (x, z) plane so [0, 1, 0, 0] is strictly orthogonal to all base vectors.
        let mut initial_rows = String::new();
        let mut build_items = Vec::with_capacity(32);
        for i in 1u64..=32 {
            let tid = TraceId([0x11; 16]);
            let sid = SpanId(i.to_be_bytes());
            let (x, z) = if i == 1 {
                (1.0f32, 0.0f32)
            } else {
                let a = (i as f32) * 0.08 + 0.15;
                (a.cos(), a.sin())
            };
            let tid_hex = tid.to_hex();
            let sid_hex = sid.to_hex();
            initial_rows.push_str(&format!(
                r#"{{"trace_id":"{tid_hex}","span_id":"{sid_hex}","name":"base_{i}","start_ns":{},"end_ns":{},"embedding":[{x},0,{z},0],"attributes":{{"tenant_id":"t_alpha"}}}}"#,
                1000 + i * 10,
                2000 + i * 10
            ));
            initial_rows.push('\n');
            build_items.push(format!(
                r#"{{"trace_id":"{tid_hex}","span_id":"{sid_hex}","tenant_id":"t_alpha","vector":[{x},0,{z},0]}}"#
            ));
        }

        let (st, body) = http_post_text(
            &addr,
            "/?query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow",
            &initial_rows,
        );
        assert_eq!(st, 200, "initial ingest failed: {st} {body}");
        let (st, body) = http_post_text(&addr, "/", "SYSTEM FLUSH");
        assert_eq!(st, 200, "initial flush failed: {st} {body}");

        let build_body = format!(
            r#"{{"dim":4,"nlist":4,"metric":"cosine","items":[{}]}}"#,
            build_items.join(",")
        );
        let (st, body) = http_post_json(&addr, "/api/v1/vectors/build", &build_body);
        assert_eq!(st, 200, "vectors/build failed: {st} {body}");

        // Positive control: base span is rank 1 via REST IVF search.
        let (ctrl_hits, idx_used) = rest_ivf_search_unscoped(&addr, &q_base, 5, 4);
        assert_eq!(idx_used, "ivf");
        assert_eq!(ctrl_hits[0].1, base_target_sid_hex);
        assert!(ctrl_hits[0].2 < 1e-4);

        // Ingest a brand-new span (never present in the IVF index!) with vector [0, 1, 0, 0].
        let new_row = format!(
            r#"{{"trace_id":"{new_tid_hex}","span_id":"{new_sid_hex}","name":"brand_new","start_ns":5000,"end_ns":6000,"embedding":[0,1,0,0],"attributes":{{"tenant_id":"t_alpha"}}}}"#
        );
        let (st, body) = http_post_text(
            &addr,
            "/?query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow",
            &new_row,
        );
        assert_eq!(st, 200, "new span ingest failed: {st} {body}");

        // 1. REST IVF search BEFORE flush (in memtable) must return brand-new span at rank 1.
        let (hits_mem, idx_mem) = rest_ivf_search_unscoped(&addr, &q_new, 5, 4);
        assert_eq!(idx_mem, "ivf", "REST must still answer via IVF");
        assert_eq!(
            hits_mem.first().map(|h| h.1.as_str()),
            Some(new_sid_hex.as_str()),
            "brand-new span missing from REST IVF search before flush: {hits_mem:?}"
        );
        assert!(hits_mem[0].2 < 1e-4, "expected d~0, got {}", hits_mem[0].2);

        // Tenant-filtered REST IVF search must also return the brand-new span at rank 1 and exclude other tenants.
        let t_hits = rest_ivf_search(&addr, &q_new, 5, 4, "t_alpha");
        assert_eq!(t_hits.first().map(|h| h.1.as_str()), Some(new_sid_hex.as_str()));
        let other_hits = rest_ivf_search(&addr, &q_new, 5, 4, "t_other");
        assert!(
            !other_hits.iter().any(|h| h.1 == new_sid_hex),
            "other tenant must not see t_alpha new span: {other_hits:?}"
        );

        // SQL vector search must return brand-new span at rank 1 before flush.
        let sql_mem = db
            .query("SELECT span_id, COSINE_DISTANCE(embedding, [0, 1, 0, 0]) AS d FROM spans ORDER BY d ASC LIMIT 1")
            .unwrap();
        assert_eq!(sql_mem.rows.len(), 1);
        assert!(format!("{:?}", sql_mem.rows[0][0]).contains(&new_sid_hex));

        // 2. After SYSTEM FLUSH (brand-new span in a new uncovered segment):
        let (st, body) = http_post_text(&addr, "/", "SYSTEM FLUSH");
        assert_eq!(st, 200, "flush failed: {st} {body}");
        let (hits_flushed, idx_flushed) = rest_ivf_search_unscoped(&addr, &q_new, 5, 4);
        assert_eq!(idx_flushed, "ivf");
        assert_eq!(
            hits_flushed.first().map(|h| h.1.as_str()),
            Some(new_sid_hex.as_str()),
            "brand-new span missing from REST IVF search after flush: {hits_flushed:?}"
        );
        assert!(hits_flushed[0].2 < 1e-4);

        let sql_flushed = db
            .query("SELECT span_id, COSINE_DISTANCE(embedding, [0, 1, 0, 0]) AS d FROM spans ORDER BY d ASC LIMIT 1")
            .unwrap();
        assert_eq!(sql_flushed.rows.len(), 1);
        assert!(format!("{:?}", sql_flushed.rows[0][0]).contains(&new_sid_hex));

        srv.stop();
    }

    // 3. After restart: C ABI must also return the brand-new span at rank 1 with require_index=ivf.
    unsafe {
        let c_path = CString::new(dir.to_string_lossy().as_ref()).unwrap();
        let h = trajectdb::ffi::trajectdb_open(c_path.as_ptr());
        assert!(!h.is_null(), "trajectdb_open failed");
        let req = CString::new(
            r#"{"vector":[0,1,0,0],"k":5,"nprobe":4,"require_index":"ivf"}"#,
        )
        .unwrap();
        let ptr = trajectdb::ffi::trajectdb_vector_search_json(h, req.as_ptr());
        assert!(!ptr.is_null(), "C ABI IVF search returned NULL");
        let raw = CStr::from_ptr(ptr).to_str().unwrap().to_string();
        trajectdb::ffi::trajectdb_free_string(ptr);
        assert_eq!(trajectdb::ffi::trajectdb_close(h), 0);

        let parsed = trajectdb::codec::json::parse(&raw).unwrap();
        assert_eq!(parsed.get("index").and_then(|v| v.as_str()), Some("ivf"));
        let hits = parsed.get("hits").and_then(|v| v.as_array()).unwrap();
        assert_eq!(
            hits.first().and_then(|h| h.get("span_id")).and_then(|v| v.as_str()),
            Some(new_sid_hex.as_str()),
            "brand-new span missing from C ABI IVF search after restart: {raw}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sql_vector_topk_keeps_ivf_active_during_live_ingest() {
    use trajectdb::query::executor::{QueryExecutionContext, execute_statement_with_ctx};
    use trajectdb::query::parser::parse_query;

    let dir = std::env::temp_dir().join(format!(
        "tdb_sql_ivf_live_ingest_{}",
        SpanId::new_random().to_hex()
    ));
    let mut cfg = DbConfig::new(&dir);
    cfg.auto_sketch_embeddings = false;
    let db = TrajectDb::open(cfg).unwrap();

    // Seed 32 spans in a flushed covered segment and build `.tivf`.
    let mut base_spans = Vec::with_capacity(32);
    let mut ivf_items = Vec::with_capacity(32);
    let base_sid = SpanId(1u64.to_be_bytes());
    for i in 1u64..=32 {
        let tid = TraceId([0x22; 16]);
        let sid = SpanId(i.to_be_bytes());
        let (x, z) = if i == 1 {
            (1.0f32, 0.0f32)
        } else {
            let a = (i as f32) * 0.08 + 0.15;
            (a.cos(), a.sin())
        };
        let v = vec![x, 0.0, z, 0.0];
        base_spans.push(Span {
            trace_id: tid,
            span_id: sid,
            name: format!("cov_{i}"),
            embedding: Some(v.clone()),
            start_ns: 1_000 + i * 10,
            end_ns: 2_000 + i * 10,
            ..Span::default()
        });
        ivf_items.push(IvfVectorItem {
            trace_id: tid,
            span_id: sid,
            tenant_id: String::new(),
            vector: v,
        });
    }
    db.ingest_spans(base_spans).unwrap();
    db.flush().unwrap();
    db.build_ivf_vector_index(
        &ivf_items,
        &IvfBuildConfig {
            dim: 4,
            nlist: 4,
            ..IvfBuildConfig::default()
        },
    )
    .unwrap();

    // Ingest a brand-new span into the memtable (unflushed!).
    let new_sid = SpanId(0xAAu64.to_be_bytes());
    db.ingest_span(Span {
        trace_id: TraceId([0x33; 16]),
        span_id: new_sid,
        name: "live_mem".into(),
        embedding: Some(vec![0.0, 1.0, 0.0, 0.0]),
        start_ns: 9_000,
        end_ns: 9_500,
        ..Span::default()
    })
    .unwrap();

    // SQL query while memtable is non-empty MUST still use IVF on covered segments AND find the live span!
    let q_new = parse_query(
        "SELECT span_id, COSINE_DISTANCE(embedding, [0, 1, 0, 0]) AS d FROM spans ORDER BY d ASC LIMIT 1",
    )
    .unwrap();
    let ctx_mem = QueryExecutionContext::default();
    let r_mem = execute_statement_with_ctx(&db, q_new.clone(), None, "", &ctx_mem).unwrap();
    assert_eq!(r_mem.rows[0][0].as_str(), Some(new_sid.to_hex().as_str()));
    assert!(
        ctx_mem.exec_stats.vector_topk_ivf_uses() >= 1,
        "SQL vector top-k must keep IVF active on covered segments while memtable is non-empty"
    );

    // Flush the new span into an uncovered segment and verify IVF stays active for both base and new queries!
    db.flush().unwrap();
    let ctx_uncov = QueryExecutionContext::default();
    let r_uncov = execute_statement_with_ctx(&db, q_new, None, "", &ctx_uncov).unwrap();
    assert_eq!(r_uncov.rows[0][0].as_str(), Some(new_sid.to_hex().as_str()));
    assert!(
        ctx_uncov.exec_stats.vector_topk_ivf_uses() >= 1,
        "SQL vector top-k must keep IVF active on covered segments when uncovered segments exist"
    );

    let q_base = parse_query(
        "SELECT span_id, COSINE_DISTANCE(embedding, [1, 0, 0, 0]) AS d FROM spans ORDER BY d ASC LIMIT 1",
    )
    .unwrap();
    let ctx_base = QueryExecutionContext::default();
    let r_base = execute_statement_with_ctx(&db, q_base, None, "", &ctx_base).unwrap();
    assert_eq!(r_base.rows[0][0].as_str(), Some(base_sid.to_hex().as_str()));
    assert!(ctx_base.exec_stats.vector_topk_ivf_uses() >= 1);

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
