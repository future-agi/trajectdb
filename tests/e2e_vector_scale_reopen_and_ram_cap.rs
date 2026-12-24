use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::crypto::aead::KeyRing;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::server::http::{HttpServerConfig, spawn_server_with_config};
use trajectdb::storage::vector::{DistanceMetric, HnswIndex};

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_temp_dir(tag: &str) -> TempDirGuard {
    let dir = std::env::temp_dir().join(format!(
        "tdb_vec_scale_{tag}_{}_{}",
        std::process::id(),
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    TempDirGuard(dir)
}

fn http_req(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect");
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let mut raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    raw.push_str("\r\n");
    raw.push_str(body);
    stream.write_all(raw.as_bytes()).unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).unwrap();
    let text = String::from_utf8_lossy(&resp).into_owned();
    let (head, body_part) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, body_part.to_string())
}

#[test]
fn hnsw_roundtrip_above_256mib_uncompressed_and_64m_exact_floats_succeeds() {
    // 4,200 nodes x 65,536 dims => ~275 MiB uncompressed SQ8 graph (> 256 MiB LZ4 output cap!)
    // AND 275,251,200 exact f32 values (> 64M MAX_TENSOR_ELEMS cap!).
    // Positive control first: small graph round-trips cleanly.
    let mut small = HnswIndex::new(16, DistanceMetric::Cosine);
    let t0 = TraceId::new_random();
    let s0 = SpanId::new_random();
    let v0: Vec<f32> = (0..16).map(|i| (i as f32 + 1.0) / 16.0).collect();
    small.insert(t0, s0, &v0);
    let small_bytes = small.to_bytes().expect("small to_bytes");
    let small_reloaded = HnswIndex::from_bytes(&small_bytes).expect("small from_bytes");
    assert_eq!(small_reloaded.len(), 1);
    assert_eq!(
        small_reloaded.get_exact_vector_for_span(t0, s0),
        Some(v0.as_slice())
    );

    // Now cross BOTH the 256 MiB uncompressed graph wall AND the 64M exact-vector element wall.
    // Using dim=16_384 x 4_200 nodes = 68,812,800 floats (> 67,108,864 MAX_TENSOR_ELEMS) first,
    // and dim=65_536 x 4_200 nodes = ~275 MiB uncompressed (> 268,435,456 256 MiB LZ4 cap!).
    let dim = 65_536usize;
    let n = 4_200usize;
    let mut idx = HnswIndex::new(dim, DistanceMetric::Cosine);
    let mut sample_ids = Vec::new();
    let mut vec_buf = vec![0.0f32; dim];
    for i in 0..n {
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        // Fast distinct vectors with non-trivial variation across coordinates.
        vec_buf.fill(0.0);
        vec_buf[i % dim] = 1.0;
        vec_buf[(i * 17 + 3) % dim] = 0.5;
        vec_buf[(i * 31 + 7) % dim] = -0.25;
        idx.insert(tid, sid, &vec_buf);
        if i == 0 || i == n / 2 || i == n - 1 {
            sample_ids.push((tid, sid, i));
        }
    }
    let bytes = idx.to_bytes().expect("large HNSW to_bytes must succeed");
    let reloaded = HnswIndex::from_bytes(&bytes)
        .expect("large HNSW above 256 MiB uncompressed must deserialize cleanly");
    assert_eq!(reloaded.len(), n);
    for (tid, sid, i) in &sample_ids {
        let exact = reloaded
            .get_exact_vector_for_span(*tid, *sid)
            .expect("exact f32 vector must survive save/load past 64M elements");
        assert_eq!(exact.len(), dim);
        assert_eq!(exact[i % dim], 1.0);
        assert_eq!(exact[(i * 17 + 3) % dim], 0.5);
    }
}

#[test]
fn encrypted_store_reopens_cleanly_when_corrupt_or_oversize_thnsw_present() {
    let dir = make_temp_dir("enc_reopen");
    let key_ring = KeyRing::new(1, [0x42u8; 32]);
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    {
        let mut cfg = DbConfig::new(&dir.0);
        cfg.key_ring = Some(key_ring.clone());
        cfg.vector_dim = 64;
        let db = TrajectDb::open(cfg).unwrap();
        let mut obj = BTreeMap::new();
        obj.insert("trace_id".into(), JsonValue::String(tid.to_hex()));
        obj.insert("span_id".into(), JsonValue::String(sid.to_hex()));
        obj.insert("name".into(), JsonValue::String("enc_vec_span".into()));
        obj.insert("kind".into(), JsonValue::String("LLM".into()));
        obj.insert("status".into(), JsonValue::String("OK".into()));
        obj.insert(
            "embedding".into(),
            JsonValue::Array((0..64).map(|i| JsonValue::Float(if i == 0 { 1.0 } else { 0.0 })).collect()),
        );
        let sp = Span::from_json(&JsonValue::Object(obj)).unwrap();
        db.ingest_spans(vec![sp]).unwrap();
        db.flush().unwrap();
    }
    // Simulate a truncated/oversize secondary vectors.thnsw cache file (non-AEAD header or
    // corrupted secondary index payload while segments & WAL remain intact and encrypted).
    // Note: an encrypted store with intact segments should rebuild its secondary vector index
    // instead of refusing to open when the secondary .thnsw file hits a codec/format error.
    let thnsw_path = dir.0.join("indexes").join("vectors.thnsw");
    assert!(thnsw_path.exists());
    // Write a valid AEAD envelope (with the real secondary HNSW AAD) wrapping an oversize/invalid
    // THN3 LZ4 payload, simulating a secondary cache file hitting a codec/format limit while
    // primary encrypted segments remain intact and authenticated.
    let mut bad_inner = Vec::new();
    bad_inner.extend_from_slice(b"THN3");
    bad_inner.extend_from_slice(&5u32.to_le_bytes()); // comp_len = 5
    bad_inner.push(1u8); // lz4 mode
    bad_inner.extend_from_slice(&(300_000_000u32).to_le_bytes()); // declared > 256 MiB
    bad_inner.push(0u8); // flags
    let crc = trajectdb::crypto::crc32c::crc32c(&bad_inner);
    bad_inner.extend_from_slice(&crc.to_le_bytes());
    let env = key_ring.encrypt(b"trajectdb:idx:hnsw", &bad_inner).unwrap();
    fs::write(&thnsw_path, env).unwrap();

    let mut cfg = DbConfig::new(&dir.0);
    cfg.key_ring = Some(key_ring);
    cfg.vector_dim = 64;
    let db = TrajectDb::open(cfg).expect("encrypted store must rebuild secondary vector index on reopen");
    let mut qv = vec![0.0f32; 64];
    qv[0] = 1.0;
    let hits = db.search_vector_raw(&qv, 5).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].trace_id, tid);
}

#[test]
fn rest_vectors_build_honors_rabitq_bits_and_cache_size() {
    let dir = make_temp_dir("rest_ivf_opts");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.api_keys = vec!["vec-admin-key".into()];
    let db = TrajectDb::open(cfg).unwrap();
    let http = spawn_server_with_config(db, HttpServerConfig::new("127.0.0.1:0")).unwrap();

    let mut items = Vec::new();
    for i in 0..32usize {
        let mut v = vec![0.0f64; 32];
        v[i % 32] = 1.0;
        let mut it = BTreeMap::new();
        it.insert("trace_id".into(), JsonValue::String(TraceId::new_random().to_hex()));
        it.insert("span_id".into(), JsonValue::String(SpanId::new_random().to_hex()));
        it.insert(
            "vector".into(),
            JsonValue::Array(v.into_iter().map(JsonValue::Float).collect()),
        );
        items.push(JsonValue::Object(it));
    }
    let mut req = BTreeMap::new();
    req.insert("items".into(), JsonValue::Array(items));
    req.insert("dim".into(), JsonValue::Int(32));
    req.insert("nlist".into(), JsonValue::Int(4));
    req.insert("rabitq_bits".into(), JsonValue::Int(4));
    req.insert("cache_mb".into(), JsonValue::Int(128));
    req.insert("store_exact_f32".into(), JsonValue::Bool(false));

    let (status, body) = http_req(
        &http.addr,
        "POST",
        "/api/v1/vectors/build",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", "Bearer vec-admin-key"),
        ],
        &JsonValue::Object(req).to_canonical_string(),
    );
    assert_eq!(status, 200, "vectors/build failed: {body}");
    let parsed = json::parse(&body).expect("parse build response");
    assert_eq!(
        parsed.get("rabitq_bits").and_then(|v| v.as_i64()),
        Some(4),
        "REST /api/v1/vectors/build must honor and report rabitq_bits=4: {body}"
    );
    assert_eq!(
        parsed.get("cache_bytes").and_then(|v| v.as_i64()),
        Some(128 * 1024 * 1024),
        "REST /api/v1/vectors/build must honor and report cache_mb=128: {body}"
    );

    // Also verify SQL SET settings + REST rerank toggle on an exact-enabled IVF build!
    let mut items2 = Vec::new();
    for i in 0..32usize {
        let mut v = vec![0.0f64; 32];
        v[i % 32] = 1.0;
        let mut it = BTreeMap::new();
        it.insert("trace_id".into(), JsonValue::String(TraceId::new_random().to_hex()));
        it.insert("span_id".into(), JsonValue::String(SpanId::new_random().to_hex()));
        it.insert(
            "vector".into(),
            JsonValue::Array(v.into_iter().map(JsonValue::Float).collect()),
        );
        items2.push(JsonValue::Object(it));
    }
    let mut req2 = BTreeMap::new();
    req2.insert("items".into(), JsonValue::Array(items2));
    req2.insert("dim".into(), JsonValue::Int(32));
    req2.insert("nlist".into(), JsonValue::Int(4));
    req2.insert("rabitq_bits".into(), JsonValue::Int(4));
    req2.insert("store_exact_f32".into(), JsonValue::Bool(true));
    let (st2, b2) = http_req(
        &http.addr,
        "POST",
        "/api/v1/vectors/build",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", "Bearer vec-admin-key"),
        ],
        &JsonValue::Object(req2).to_canonical_string(),
    );
    assert_eq!(st2, 200, "second vectors/build failed: {b2}");

    let mut qv = vec![0.0f64; 32];
    qv[0] = 1.0;
    let mut sreq_no_rerank = BTreeMap::new();
    sreq_no_rerank.insert(
        "vector".into(),
        JsonValue::Array(qv.iter().copied().map(JsonValue::Float).collect()),
    );
    sreq_no_rerank.insert("k".into(), JsonValue::Int(5));
    sreq_no_rerank.insert("rerank".into(), JsonValue::Bool(false));
    let (st_nr, b_nr) = http_req(
        &http.addr,
        "POST",
        "/api/v1/vectors/search",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", "Bearer vec-admin-key"),
        ],
        &JsonValue::Object(sreq_no_rerank).to_canonical_string(),
    );
    assert_eq!(st_nr, 200, "search rerank=false failed: {b_nr}");
    let p_nr = json::parse(&b_nr).unwrap();
    assert_eq!(
        p_nr.get("stats")
            .and_then(|s| s.get("used_exact_rerank"))
            .and_then(|v| v.as_bool()),
        Some(false),
        "rerank=false must skip Stage-2 exact TV01 rerank: {b_nr}"
    );
}

#[test]
fn hnsw_incremental_tombstones_and_bounded_ram_budget_work_cleanly() {
    // 1. Incremental tombstone persistence without full graph rebuild on save/load.
    let mut idx = HnswIndex::new(64, DistanceMetric::Cosine);
    let mut ids = Vec::new();
    for i in 0..500usize {
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let mut v = vec![0.0f32; 64];
        v[i % 64] = 1.0;
        v[(i * 7 + 1) % 64] = 0.25;
        idx.insert(tid, sid, &v);
        ids.push((tid, sid, v));
    }
    for &(tid, sid, _) in &ids[..20] {
        assert!(idx.remove(tid, sid));
    }
    assert_eq!(idx.len(), 480);
    let bytes = idx.to_bytes().expect("save with incremental tombstones");
    assert_eq!(
        &bytes[..4],
        b"THN4",
        "incremental tombstone persistence must emit chunked THN4 without rebuild"
    );
    let reloaded = HnswIndex::from_bytes(&bytes).expect("reload THN4 with tombstones");
    assert_eq!(reloaded.len(), 480);
    for &(tid, sid, _) in &ids[..20] {
        assert!(!reloaded.contains(tid, sid), "tombstoned node must stay deleted");
    }
    for &(tid, sid, ref v) in &ids[20..25] {
        assert!(reloaded.contains(tid, sid));
        assert_eq!(reloaded.get_exact_vector_for_span(tid, sid), Some(v.as_slice()));
    }

    // 2. Bounded RAM mode via DbConfig & SQL SET: resident vector memory drops exact_vectors
    // and stays bounded under configured budget without OOM.
    let dir = make_temp_dir("vec_ram_cap");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.vector_dim = 512;
    cfg.max_vector_memory_bytes = Some(1024 * 1024); // 1 MiB cap
    let db = TrajectDb::open(cfg).unwrap();
    let mut batch = Vec::new();
    for i in 0..1_200usize {
        let mut obj = BTreeMap::new();
        obj.insert("trace_id".into(), JsonValue::String(TraceId::new_random().to_hex()));
        obj.insert("span_id".into(), JsonValue::String(SpanId::new_random().to_hex()));
        obj.insert("name".into(), JsonValue::String(format!("cap_{i}")));
        obj.insert("kind".into(), JsonValue::String("LLM".into()));
        obj.insert("status".into(), JsonValue::String("OK".into()));
        let emb: Vec<JsonValue> = (0..512)
            .map(|d| JsonValue::Float(if d == (i % 512) { 1.0 } else { 0.01 }))
            .collect();
        obj.insert("embedding".into(), JsonValue::Array(emb));
        batch.push(Span::from_json(&JsonValue::Object(obj)).unwrap());
    }
    db.ingest_spans(batch).unwrap();
    db.sync_secondary_indexes();
    // Raw f32 alone for 1,200 x 512 would be 2.4 MiB + SQ8 + RaBitQ (~3.2 MiB); with 1 MiB cap
    // resident vector memory must remain bounded well below raw f32 size.
    let mem = db.vector_memory_bytes();
    assert!(
        mem <= 1_200_000,
        "bounded vector memory cap (1 MiB) must hold resident vector bytes <= 1.2 MB, got {mem}"
    );

    // 3. SQL runtime SET knobs for vector memory, IVF cache, quantization bits, and rerank.
    db.query("SET max_vector_memory_mb = 4").unwrap();
    db.query("SET ivf_cache_mb = 32").unwrap();
    db.query("SET ivf_rabitq_bits = 4").unwrap();
    db.query("SET ivf_rerank = false").unwrap();
    assert_eq!(db.ivf_default_rabitq_bits().bits(), 4);
}
