//! E2E Verification Suite for Petabyte Wave-2:
//! 1. Sparse-to-Dense `HllSketch` + Inline-to-Dense `DdSketch` (50,000 groups < 15 MiB RAM & < 100B wire)
//! 2. Exact Sparse->Dense / Inline->Dense promotion & cross-shard `merge()` accuracy
//! 3. Legacy Dense wire/storage decoding backward-compatibility (HLL raw 16KiB + LZ4; DDSketch LZ4)
//! 4. `QueryConcurrencyGovernor` concurrency bounding, RAII release on drop/error/panic, and
//!    ClickHouse TCP + HTTP health/metrics/ingest non-blocking behavior
//! 5. `bulk_convert` companion table `.ctseg` compaction (`traces` packed cleanly with ReplacingMergeTree dedup)

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::cluster::ddsketch::{DdSketch, INLINE_LIMIT};
use trajectdb::cluster::hll::{hash64_bytes, HllSketch, SPARSE_LIMIT};
use trajectdb::codec::base64::base64_encode;
use trajectdb::codec::lz4;
use trajectdb::engine::{AuthenticatedPrincipal, DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::server::clickhouse_tcp::{ClickHouseTcpHandler, LocalDbClickHouseHandler};
use trajectdb::server::http::HttpRequest;
use trajectdb::server::routes::handle_request;
use trajectdb::server::{
    classify_query_lane, global_query_governor, is_heavy_fulltext_or_scan_query,
    QueryConcurrencyGovernor, QueryLane,
};
use trajectdb::storage::bulk_convert::{bulk_convert, BulkConvertConfig, CompanionTableInput};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v104_sketch_gov_{}_{}_{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn test_50k_sparse_hll_and_ddsketch_groups_ram_and_wire_budget() {
    const GROUPS: usize = 50_000;
    let mut hll_traces = Vec::with_capacity(GROUPS);
    let mut hll_sessions = Vec::with_capacity(GROUPS);
    let mut dd_latencies = Vec::with_capacity(GROUPS);

    for g in 0..GROUPS {
        // Realistic user/session cardinality distribution: 1..=5 traces, 1..=3 sessions, 1..=5 latencies
        let n_traces = (g % 5) + 1;
        let mut ht = HllSketch::new();
        for t in 0..n_traces {
            ht.insert_hash(hash64_bytes(&((g as u64) << 16 | (t as u64)).to_le_bytes()));
        }
        assert!(ht.is_sparse());
        assert_eq!(ht.estimate(), n_traces as u64);

        let n_sessions = (g % 3) + 1;
        let mut hs = HllSketch::new();
        for s in 0..n_sessions {
            hs.insert_hash(hash64_bytes(
                &(((g as u64) << 16) | 0x8000 | (s as u64)).to_le_bytes(),
            ));
        }
        assert!(hs.is_sparse());
        assert_eq!(hs.estimate(), n_sessions as u64);

        let mut dd = DdSketch::new(0.01);
        for t in 0..n_traces {
            dd.add(10.0 + ((g % 100) as f64) + (t as f64) * 5.0);
        }
        assert!(dd.is_inline());
        assert_eq!(dd.len(), n_traces as u64);

        hll_traces.push(ht);
        hll_sessions.push(hs);
        dd_latencies.push(dd);
    }

    // 1. Total RAM across 50,000 groups (100,000 HLL + 50,000 DDSketch) MUST be < 15 MiB
    //    (compared to > 1,600 MiB if dense 16 KiB HLL registers were allocated per group!).
    let total_hll_bytes: usize = hll_traces
        .iter()
        .chain(hll_sessions.iter())
        .map(HllSketch::estimated_memory_bytes)
        .sum();
    let total_dd_bytes: usize = dd_latencies
        .iter()
        .map(DdSketch::estimated_memory_bytes)
        .sum();
    let total_bytes = total_hll_bytes + total_dd_bytes;
    assert!(
        total_bytes < 15 * 1024 * 1024,
        "50k sparse groups used {} bytes ({:.2} MiB), exceeding 15 MiB budget!",
        total_bytes,
        total_bytes as f64 / (1024.0 * 1024.0)
    );

    // 2. Every individual sparse HLL & inline DDSketch MUST serialize to < 100 bytes
    let mut max_hll_wire = 0usize;
    let mut max_dd_wire = 0usize;
    let mut total_wire_bytes = 0usize;
    for i in 0..GROUPS {
        let bt = hll_traces[i].to_bytes();
        let bs = hll_sessions[i].to_bytes();
        let bd = dd_latencies[i].to_bytes();
        assert!(
            bt.len() < 100,
            "sparse HLL trace wire size {} >= 100B",
            bt.len()
        );
        assert!(
            bs.len() < 100,
            "sparse HLL session wire size {} >= 100B",
            bs.len()
        );
        assert!(
            bd.len() < 100,
            "inline DDSketch wire size {} >= 100B",
            bd.len()
        );
        max_hll_wire = max_hll_wire.max(bt.len()).max(bs.len());
        max_dd_wire = max_dd_wire.max(bd.len());
        total_wire_bytes += bt.len() + bs.len() + bd.len();

        // Spot-check roundtrip accuracy
        if i % 500 == 0 {
            let rt_ht = HllSketch::from_bytes(&bt).unwrap();
            let rt_dd = DdSketch::from_bytes(&bd).unwrap();
            assert_eq!(rt_ht.estimate(), hll_traces[i].estimate());
            assert_eq!(rt_dd.quantile(0.95), dd_latencies[i].quantile(0.95));
        }
    }

    assert!(max_hll_wire <= 46, "max 5-item HLL wire size={max_hll_wire}");
    assert!(max_dd_wire <= 43, "max 5-item DDSketch wire size={max_dd_wire}");
    assert!(
        total_wire_bytes < 6 * 1024 * 1024,
        "total 50k wire payload {} bytes unexpectedly large",
        total_wire_bytes
    );

    println!(
        "[v104-sketch-bench] 50k groups (100k HLL + 50k DDSketch): \
         HLL_RAM={:.2} MiB, DDSketch_RAM={:.2} MiB, TOTAL_RAM={:.2} MiB (sizeof Hll={}B, Dd={}B), \
         max_HLL_wire={}B, max_DD_wire={}B, total_wire={:.2} MiB",
        total_hll_bytes as f64 / (1024.0 * 1024.0),
        total_dd_bytes as f64 / (1024.0 * 1024.0),
        total_bytes as f64 / (1024.0 * 1024.0),
        std::mem::size_of::<HllSketch>(),
        std::mem::size_of::<DdSketch>(),
        max_hll_wire,
        max_dd_wire,
        total_wire_bytes as f64 / (1024.0 * 1024.0),
    );
}

#[test]
fn test_sparse_to_dense_promotion_and_cross_shard_merge_accuracy() {
    // ── 1. HllSketch exact sparse up to SPARSE_LIMIT, then smooth Dense promotion ─────────────
    let mut hll = HllSketch::new();
    for i in 0..SPARSE_LIMIT as u64 {
        hll.insert_str(&format!("exact-item-{i}"));
        hll.insert_str(&format!("exact-item-{i}")); // duplicate
    }
    assert!(hll.is_sparse(), "must stay Sparse at SPARSE_LIMIT");
    assert_eq!(hll.estimate(), SPARSE_LIMIT as u64);

    // Next distinct item promotes to Dense
    hll.insert_str("exact-item-trigger-dense");
    assert!(!hll.is_sparse(), "must promote to Dense past SPARSE_LIMIT");

    // Cross-shard 4-shard merge over 100,000 unique IDs (with overlap) within 2% accuracy
    let mut shards: Vec<HllSketch> = (0..4).map(|_| HllSketch::new()).collect();
    for i in 0..100_000u64 {
        let key = format!("global-trace-{i:08}");
        shards[(i % 4) as usize].insert_str(&key);
        if i % 5 == 0 {
            // Cross-shard overlap duplicate
            shards[((i + 1) % 4) as usize].insert_str(&key);
        }
    }
    let mut merged_hll = HllSketch::new();
    for sh in &shards {
        let wire = sh.to_wire_b64();
        let dec = HllSketch::from_wire_b64(&wire).unwrap();
        merged_hll.merge(&dec);
    }
    let est = merged_hll.estimate();
    let hll_rel_err = ((est as f64) - 100_000.0).abs() / 100_000.0;
    assert!(
        hll_rel_err < 0.02,
        "4-shard HLL merge expected ~100,000 within 2%, got {est} (rel_err={hll_rel_err:.4})"
    );

    // Sparse + Sparse staying Sparse, Sparse + Sparse promoting, Sparse + Dense, Dense + Sparse
    let mut sp_a = HllSketch::new();
    let mut sp_b = HllSketch::new();
    for i in 0..300u64 {
        sp_a.insert_str(&format!("sp-{i}"));
    }
    for i in 200..500u64 {
        sp_b.insert_str(&format!("sp-{i}"));
    }
    let mut sp_stay = sp_a.clone();
    sp_stay.merge(&sp_b);
    assert!(sp_stay.is_sparse());
    assert_eq!(sp_stay.estimate(), 500);

    let mut sp_c = HllSketch::new();
    for i in 500..700u64 {
        sp_c.insert_str(&format!("sp-{i}"));
    }
    sp_stay.merge(&sp_c);
    assert!(!sp_stay.is_sparse(), "union of 700 > 512 must promote to Dense");
    let prom_err = ((sp_stay.estimate() as f64) - 700.0).abs() / 700.0;
    assert!(prom_err < 0.04, "promoted HLL est={}", sp_stay.estimate());

    // Sparse merged into Dense and Dense merged into Sparse match
    let mut d_plus_s = merged_hll.clone();
    d_plus_s.merge(&sp_a);
    let mut s_plus_d = sp_a.clone();
    s_plus_d.merge(&merged_hll);
    assert_eq!(d_plus_s.estimate(), s_plus_d.estimate());

    // ── 2. DdSketch exact Inline up to INLINE_LIMIT, then smooth Dense promotion ──────────────
    let mut dd = DdSketch::new(0.01);
    for i in 1..=INLINE_LIMIT {
        dd.add((i * 10) as f64);
    }
    assert!(dd.is_inline(), "must stay Inline at INLINE_LIMIT");
    assert_eq!(dd.quantile(0.50), 160.0);
    assert_eq!(dd.quantile(1.00), (INLINE_LIMIT * 10) as f64);

    // 33rd sample promotes to Dense
    dd.add(330.0);
    assert!(!dd.is_inline(), "must promote to Dense past INLINE_LIMIT");

    // Cross-shard 4-shard merge over 40,000 samples within 1% relative quantile accuracy
    let mut dd_shards: Vec<DdSketch> = (0..4).map(|_| DdSketch::new(0.005)).collect();
    for i in 1..=40_000u64 {
        dd_shards[(i % 4) as usize].add(i as f64);
    }
    let mut merged_dd = DdSketch::new(0.005);
    for sh in &dd_shards {
        let wire = sh.to_wire_b64();
        let dec = DdSketch::from_wire_b64(&wire).unwrap();
        merged_dd.try_merge(&dec).unwrap();
    }
    let p50 = merged_dd.quantile(0.50);
    let p95 = merged_dd.quantile(0.95);
    let p99 = merged_dd.quantile(0.99);
    assert!(
        (p50 - 20_000.0).abs() / 20_000.0 < 0.01,
        "4-shard DDSketch P50={p50} drifted >= 1%"
    );
    assert!(
        (p95 - 38_000.0).abs() / 38_000.0 < 0.01,
        "4-shard DDSketch P95={p95} drifted >= 1%"
    );
    assert!(
        (p99 - 39_600.0).abs() / 39_600.0 < 0.01,
        "4-shard DDSketch P99={p99} drifted >= 1%"
    );

    // Verify all 4 DDSketch merge combinations (Inline+Inline, Inline+Dense, Dense+Inline, Dense+Dense)
    let mut tiny = DdSketch::new(0.005);
    tiny.add(1.0);
    tiny.add(40_001.0);
    assert!(tiny.is_inline());

    let mut d_into_i = tiny.clone();
    d_into_i.try_merge(&merged_dd).unwrap();
    let mut i_into_d = merged_dd.clone();
    i_into_d.try_merge(&tiny).unwrap();
    assert_eq!(d_into_i.len(), 40_002);
    assert_eq!(i_into_d.len(), 40_002);
    assert!((d_into_i.quantile(0.95) - i_into_d.quantile(0.95)).abs() < 1e-6);
}

#[test]
fn test_legacy_dense_byte_decoding_backward_compatibility() {
    // 1. Legacy raw 16,384-byte HLL dense register array (uncompressed, no magic header)
    let mut raw_regs = vec![0u8; 16_384];
    for i in 0..8_000u64 {
        let h = hash64_bytes(&format!("legacy-raw-user-{i}").into_bytes());
        let idx = (h >> (64 - 14)) as usize;
        let rem = (h << 14) | (1u64 << 13);
        let rho = (rem.leading_zeros() as u8).saturating_add(1);
        if rho > raw_regs[idx] {
            raw_regs[idx] = rho;
        }
    }
    let from_raw = HllSketch::from_bytes(&raw_regs).unwrap();
    assert!(!from_raw.is_sparse());
    let est_raw = from_raw.estimate();
    assert!(
        ((est_raw as f64) - 8_000.0).abs() / 8_000.0 < 0.03,
        "legacy raw 16KiB HLL estimate={est_raw}"
    );
    let from_raw_b64 = HllSketch::from_wire_b64(&base64_encode(&raw_regs)).unwrap();
    assert_eq!(from_raw_b64.estimate(), est_raw);

    // 2. Legacy LZ4 tag-2 dense HLL payload (`.tseg` format)
    let mut tag2_raw = Vec::with_capacity(1 + 16_384);
    tag2_raw.push(2u8);
    tag2_raw.extend_from_slice(&raw_regs);
    let dec_tag2 = HllSketch::from_bytes(&lz4::compress(&tag2_raw)).unwrap();
    assert_eq!(dec_tag2.estimate(), est_raw);

    // 3. Legacy LZ4 tag-1 sparse HLL payload with 1,200 hashes (old SPARSE_LIMIT=2048)
    let mut tag1_raw = Vec::with_capacity(5 + 1_200 * 8);
    tag1_raw.push(1u8);
    tag1_raw.extend_from_slice(&1_200u32.to_le_bytes());
    for i in 0..1_200u64 {
        tag1_raw.extend_from_slice(&hash64_bytes(&format!("leg-sp-{i}").into_bytes()).to_le_bytes());
    }
    let dec_tag1 = HllSketch::from_bytes(&lz4::compress(&tag1_raw)).unwrap();
    let est_tag1 = dec_tag1.estimate();
    assert!(
        ((est_tag1 as f64) - 1_200.0).abs() / 1_200.0 < 0.04,
        "legacy tag-1 1200-hash HLL estimate={est_tag1}"
    );

    // 4. Legacy LZ4 Dense DDSketch payload (pre-Wave-2 wire format without inline tag)
    let alpha = 0.01f64;
    let gamma = (1.0 + alpha) / (1.0 - alpha);
    let inv_ln_gamma = 1.0 / gamma.ln();
    let mut buckets = std::collections::BTreeMap::<i32, u64>::new();
    for i in 1..=1_000u64 {
        let v = i as f64;
        let k = (v.ln() * inv_ln_gamma).ceil() as i32;
        *buckets.entry(k).or_insert(0) += 1;
    }
    let mut dd_raw = Vec::new();
    dd_raw.extend_from_slice(&alpha.to_le_bytes());
    dd_raw.extend_from_slice(&0u64.to_le_bytes()); // zero_count
    dd_raw.extend_from_slice(&1_000u64.to_le_bytes()); // total_count
    dd_raw.extend_from_slice(&1.0f64.to_le_bytes()); // min_val
    dd_raw.extend_from_slice(&1_000.0f64.to_le_bytes()); // max_val
    dd_raw.extend_from_slice(&(buckets.len() as u32).to_le_bytes());
    for (&k, &cnt) in &buckets {
        dd_raw.extend_from_slice(&k.to_le_bytes());
        dd_raw.extend_from_slice(&cnt.to_le_bytes());
    }
    dd_raw.extend_from_slice(&0u32.to_le_bytes()); // neg_n
    let dd_legacy_comp = lz4::compress(&dd_raw);
    let mut dec_dd = DdSketch::from_bytes(&dd_legacy_comp).unwrap();
    assert!(!dec_dd.is_inline());
    assert_eq!(dec_dd.len(), 1_000);
    assert!((dec_dd.quantile(0.50) - 500.0).abs() / 500.0 < 0.02);

    // Merge a new compact Inline DDSketch into the decoded legacy Dense DDSketch
    let mut inline_dd = DdSketch::new(0.01);
    inline_dd.add(2_000.0);
    let inline_rt = DdSketch::from_bytes(&inline_dd.to_bytes()).unwrap();
    assert!(inline_rt.is_inline());
    dec_dd.try_merge(&inline_rt).unwrap();
    assert_eq!(dec_dd.len(), 1_001);
    assert_eq!(dec_dd.quantile(1.0), 2_000.0);
}

#[test]
fn test_query_concurrency_governor_bounds_and_raii_release() {
    // 1. Bounded concurrency under 8 competing threads (cap = 4 active + 4 bounded waiters)
    let gov = Arc::new(QueryConcurrencyGovernor::new(4));
    let active_now = Arc::new(AtomicUsize::new(0));
    let peak_active = Arc::new(AtomicUsize::new(0));
    let start_barrier = Arc::new(Barrier::new(8));

    let mut handles = Vec::with_capacity(8);
    for _ in 0..8 {
        let gov_c = Arc::clone(&gov);
        let active_c = Arc::clone(&active_now);
        let peak_c = Arc::clone(&peak_active);
        let bar_c = Arc::clone(&start_barrier);
        handles.push(thread::spawn(move || {
            bar_c.wait();
            let _permit = gov_c
                .acquire_timeout(Duration::from_secs(5))
                .expect("permit should be acquired within timeout");
            let cur = active_c.fetch_add(1, Ordering::SeqCst) + 1;
            peak_c.fetch_max(cur, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(12));
            active_c.fetch_sub(1, Ordering::SeqCst);
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let peak = peak_active.load(Ordering::SeqCst);
    assert!(
        peak <= 4,
        "governor cap violated: observed peak concurrency {peak} > 4"
    );
    assert_eq!(peak, 4, "expected governor to utilize full 4-slot capacity");
    let snap = gov.snapshot();
    assert_eq!(snap.active, 0, "all permits must be released");
    assert_eq!(snap.waiting, 0);
    assert_eq!(snap.acquired_total, 8);
    assert_eq!(snap.rejected_total, 0);

    // 2. Saturation timeout cleanly rejects & tracks rejected_total
    let p1 = gov.try_acquire().unwrap();
    let p2 = gov.try_acquire().unwrap();
    let p3 = gov.try_acquire().unwrap();
    let p4 = gov.try_acquire().unwrap();
    assert!(gov.try_acquire().is_none());
    assert!(gov.acquire_timeout(Duration::from_millis(30)).is_none());
    assert_eq!(gov.snapshot().rejected_total, 1);

    // 3. Permit releases cleanly on error / panic unwind!
    drop(p1);
    assert_eq!(gov.active(), 3);
    let gov_panic = Arc::clone(&gov);
    let panic_res = thread::spawn(move || {
        let _held = gov_panic.try_acquire().unwrap();
        assert_eq!(gov_panic.active(), 4);
        panic!("simulated query panic while holding permit");
    })
    .join();
    assert!(panic_res.is_err());
    assert_eq!(
        gov.active(),
        3,
        "permit MUST be released even when query panics"
    );
    drop((p2, p3, p4));
    assert_eq!(gov.active(), 0);

    // 4. ClickHouse TCP LocalDbClickHouseHandler rejects with retryable ResourceExhausted when saturated
    let dir = temp_dir("ch_tcp_gov");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let ch_gov = Arc::new(QueryConcurrencyGovernor::new(1));
    let handler = LocalDbClickHouseHandler::new(db.clone())
        .with_governor(Arc::clone(&ch_gov), Duration::from_millis(40));
    let admin = AuthenticatedPrincipal {
        actor: "test".into(),
        resolved_role: None,
        is_admin: true,
        is_superuser: true,
        can_write: true,
        tenant_scopes: vec!["*".into()],
        unscoped_single_tenant: true,
        auth_method: "anonymous",
        forwarding_credential: None,
    };

    // Hold the single permit -> ClickHouse TCP query fails cleanly with retryable concurrency error
    let held = ch_gov.try_acquire().unwrap();
    let err = handler
        .execute_query("SELECT count() FROM spans", &admin)
        .unwrap_err();
    assert!(
        matches!(err, DbError::ResourceExhausted(ref msg) if msg.contains("simultaneous")),
        "expected ResourceExhausted concurrency rejection, got {err:?}"
    );
    assert_eq!(ch_gov.snapshot().rejected_total, 1);

    // Release permit -> query succeeds immediately and releases permit on return
    drop(held);
    let ok = handler
        .execute_query("SELECT count() FROM spans", &admin)
        .unwrap();
    assert_eq!(ok.rows.len(), 1);
    assert_eq!(ch_gov.active(), 0);

    // 5. HTTP `/health`, `/metrics`, and `/api/v1/spans` stay fast & unblocked, and `/metrics` exposes governor
    let health_req = HttpRequest {
        method: "GET".into(),
        path: "/health".into(),
        query: String::new(),
        headers: Default::default(),
        body: Vec::new(),
    };
    assert_eq!(handle_request(&db, &health_req).status, 200);

    let metrics_req = HttpRequest {
        method: "GET".into(),
        path: "/metrics".into(),
        query: String::new(),
        headers: Default::default(),
        body: Vec::new(),
    };
    let mresp = handle_request(&db, &metrics_req);
    assert_eq!(mresp.status, 200);
    let mbody = String::from_utf8_lossy(&mresp.body);
    assert!(mbody.contains("trajectdb_query_governor_max_concurrent"));

    let q_req = HttpRequest {
        method: "POST".into(),
        path: "/api/v1/query".into(),
        query: String::new(),
        headers: Default::default(),
        body: br#"{"query":"SELECT count() FROM spans"}"#.to_vec(),
    };
    assert_eq!(handle_request(&db, &q_req).status, 200);
    assert_eq!(global_query_governor().active(), 0);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_bulk_convert_compacts_companion_traces_ctseg_segments() {
    let dir = temp_dir("bulk_ctseg_compact");
    let in_dir = dir.join("in");
    let out_dir = dir.join("out");
    fs::create_dir_all(&in_dir).unwrap();

    // Generate 300 trace rows with duplicate versions (ReplacingMergeTree) and tiny parse_batch_lines=25
    // so uncompacted bulk_convert would have fragmented into many small .ctseg segments!
    let traces_path = in_dir.join("traces.jsonl");
    let mut lines = String::new();
    for i in 0..300u64 {
        let tid = format!("00000000-0000-0000-0000-{:012x}", i % 200);
        let ver = if i < 200 { 1 } else { 2 };
        lines.push_str(&format!(
            "{{\"id\":\"{tid}\",\"project_id\":\"11111111-1111-1111-1111-111111111111\",\"name\":\"trace_{i}\",\"created_at\":\"2026-11-24T12:00:00Z\",\"_version\":{ver},\"is_deleted\":0}}\n"
        ));
    }
    fs::write(&traces_path, lines).unwrap();

    let cfg = BulkConvertConfig {
        span_files: Vec::new(),
        companion_files: vec![CompanionTableInput {
            table: "traces".into(),
            path: traces_path,
        }],
        num_shards: 2,
        out_dir: Some(out_dir.clone()),
        parse_batch_lines: 25,
        verify_integrity: true,
        ..BulkConvertConfig::default()
    };
    let report = bulk_convert(&cfg).unwrap();
    assert_eq!(report.companion_rows_converted, 300);

    let mut total_deduped_rows = 0i64;
    for sid in 0..2 {
        let shard_dir = out_dir.join(format!("shard_{sid}"));
        let traces_ct_dir = shard_dir.join("custom_tables").join("traces");
        let ctseg_count = fs::read_dir(&traces_ct_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.ends_with(".ctseg"))
            })
            .count();
        assert!(
            ctseg_count <= 1,
            "shard_{sid} traces should compact to <= 1 .ctseg segment, found {ctseg_count}"
        );

        let db = TrajectDb::open(DbConfig::new(&shard_dir)).unwrap();
        let res = db.query("SELECT count() FROM traces").unwrap();
        total_deduped_rows += res.rows[0][0].as_i64().unwrap();
    }
    assert_eq!(
        total_deduped_rows, 200,
        "ReplacingMergeTree compaction must deduplicate 300 input rows -> 200 unique traces"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_two_lane_governor_prevents_heavy_starvation_of_fast_queries() {
    // 1. Verify SQL lane classification (case-insensitive, word-bounded, literal-safe):
    //    Filtered similarity can read payloads outside the hot index. Only the separate
    //    `TRAJECTORY` and `HYBRID SEARCH` operators retain their fast slots.
    for heavy_sql in [
        "SELECT * FROM spans WHERE SIMILAR_TO('tool failure') LIMIT 10",
        "SELECT trace_id FROM traces WHERE similar_to 'tool failure' TOP 10",
        "SELECT * FROM spans WHERE SEARCH_TEXT('tok_citation_ok') LIMIT 25",
        "SELECT * FROM spans WHERE positionCaseInsensitive(input, 'error') > 0",
        "SELECT * FROM spans WHERE positionCaseInsensitiveUTF8(output, 'timeout') > 0",
        "SELECT * FROM spans WHERE ANY_ATTR_CONTAINS('gpt-4o')",
        "SELECT * FROM spans WHERE input ilike '%rate limit%' LIMIT 10",
    ] {
        assert!(
            is_heavy_fulltext_or_scan_query(heavy_sql),
            "expected heavy lane for SQL: {heavy_sql}"
        );
        assert_eq!(classify_query_lane(heavy_sql), QueryLane::Heavy);
    }

    for fast_sql in [
        "SELECT count(), P95(latency_ms) FROM spans WHERE project_id = 'p1'",
        "SELECT * FROM traces WHERE project_id = 'p1' ORDER BY created_at DESC LIMIT 100",
        "SELECT * FROM trajectory_items WHERE project_id = 'p1' LIMIT 50",
        "SELECT * FROM spans WHERE name = 'SEARCH_TEXT' AND model = 'HYBRID SEARCH'",
        "SELECT * FROM scores WHERE trace_id = '11111111-1111-1111-1111-111111111111'",
        "HYBRID SEARCH 'vector rerank' TOP 20",
        "hybrid\n  search 'agent memory' TOP 5",
        "SELECT * FROM spans WHERE name = 'SIMILAR_TO' -- SIMILAR_TO",
        "SELECT similar_to_count FROM metrics",
        "SELECT * FROM traces WHERE project_id = 'p1' AND TRAJECTORY 'llm -> tool'",
    ] {
        assert!(
            !is_heavy_fulltext_or_scan_query(fast_sql),
            "expected fast lane for SQL: {fast_sql}"
        );
        assert_eq!(classify_query_lane(fast_sql), QueryLane::Fast);
    }

    // 2. Saturate heavy lane (max_concurrent=12, max_heavy=2 -> 10 fast slots reserved!) with 10 heavy threads
    let gov = Arc::new(QueryConcurrencyGovernor::with_lanes(12, 2));
    assert_eq!(gov.max_concurrent(), 12);
    assert_eq!(gov.max_heavy_concurrent(), 2);
    assert_eq!(gov.reserved_fast_slots(), 10);

    let heavy_sqls = [
        "SELECT * FROM spans WHERE SEARCH_TEXT('alpha')",
        "SELECT * FROM spans WHERE positionCaseInsensitive(input, 'beta') > 0",
        "SELECT * FROM spans WHERE ANY_ATTR_CONTAINS('gamma')",
        "SELECT * FROM spans WHERE output ILIKE '%delta%'",
        "SELECT * FROM spans WHERE positionCaseInsensitiveUTF8(input, 'epsilon') > 0",
        "SELECT * FROM spans WHERE ANY_ATTR_CONTAINS('zeta')",
        "SELECT * FROM spans WHERE SEARCH_TEXT('kappa')",
        "SELECT * FROM spans WHERE SEARCH_TEXT('eta')",
        "SELECT * FROM spans WHERE positionCaseInsensitive(output, 'theta') > 0",
        "SELECT * FROM spans WHERE input ILIKE '%iota%'",
    ];

    let active_heavy = Arc::new(AtomicUsize::new(0));
    let peak_heavy = Arc::new(AtomicUsize::new(0));
    let release_gate = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut heavy_handles = Vec::with_capacity(heavy_sqls.len());

    for &sql in &heavy_sqls {
        let gov_c = Arc::clone(&gov);
        let active_c = Arc::clone(&active_heavy);
        let peak_c = Arc::clone(&peak_heavy);
        let gate_c = Arc::clone(&release_gate);
        heavy_handles.push(thread::spawn(move || {
            let Some(permit) = gov_c.acquire_for_sql_timeout(sql, Duration::from_secs(5)) else {
                // Bounded heavy waiter cap fast-rejects excess threads beyond max_heavy waiters.
                return;
            };
            assert_eq!(permit.lane(), QueryLane::Heavy);
            let cur = active_c.fetch_add(1, Ordering::SeqCst) + 1;
            peak_c.fetch_max(cur, Ordering::SeqCst);
            // First wave holds until fast-lane starvation check finishes; subsequent waves release quickly
            while !gate_c.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(2));
            }
            thread::sleep(Duration::from_millis(5));
            active_c.fetch_sub(1, Ordering::SeqCst);
        }));
    }

    // Wait until heavy lane is completely saturated (2 active + 2 bounded waiters + 6 fast-rejected)
    let wait_start = Instant::now();
    while gov.heavy_active() < 2
        || gov.heavy_waiting() < 2
        || gov.snapshot().heavy_rejected_total < 6
    {
        assert!(
            wait_start.elapsed() < Duration::from_secs(2),
            "timed out waiting for heavy lane saturation: {:?}",
            gov.snapshot()
        );
        thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(gov.heavy_active(), 2);
    assert_eq!(gov.heavy_waiting(), 2);
    assert_eq!(gov.snapshot().heavy_rejected_total, 6);

    // 3. Similarity must wait with the other payload scans, leaving the fast slots free.
    assert!(
        gov.try_acquire_for_sql("SELECT span_id FROM spans WHERE SIMILAR_TO 'tool failure' TOP 10")
            .is_none()
    );
    for i in 0..20 {
        let fast_sql = match i {
            0 => "SELECT * FROM traces WHERE project_id = 'p_0' AND TRAJECTORY 'llm -> tool'".to_string(),
            1 => "SELECT * FROM spans WHERE name = 'SIMILAR_TO' LIMIT 10".to_string(),
            2 => "HYBRID SEARCH 'agent memory' TOP 10".to_string(),
            _ => format!("SELECT count() FROM spans WHERE project_id = 'p_{i}'"),
        };
        let t0 = Instant::now();
        let permit = gov
            .acquire_for_sql_timeout(&fast_sql, Duration::from_secs(1))
            .expect("fast query must NEVER be starved by heavy burst");
        let wait_elapsed = t0.elapsed();
        assert_eq!(permit.lane(), QueryLane::Fast);
        assert!(
            wait_elapsed < Duration::from_millis(250),
            "fast query #{i} waited {:?} >= 250ms while heavy lane was saturated!",
            wait_elapsed
        );
    }

    // 4. Verify live ClickHouse TCP handler executes fast query immediately while rejecting overflow heavy query
    let dir = temp_dir("two_lane_ch_tcp");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let handler = LocalDbClickHouseHandler::new(db.clone())
        .with_governor(Arc::clone(&gov), Duration::from_millis(25));
    let admin = AuthenticatedPrincipal {
        actor: "test".into(),
        resolved_role: None,
        is_admin: true,
        is_superuser: true,
        can_write: true,
        tenant_scopes: vec!["*".into()],
        unscoped_single_tenant: true,
        auth_method: "anonymous",
        forwarding_credential: None,
    };

    // Fast query succeeds immediately even though 10 heavy queries are saturating heavy lane
    // (if misrouted to the heavy lane it would fail with ResourceExhausted after 25ms).
    let t_fast = Instant::now();
    let fast_res = handler
        .execute_query("SELECT count() FROM spans", &admin)
        .expect("fast ClickHouse TCP query must bypass saturated heavy lane");
    assert_eq!(fast_res.rows.len(), 1);
    assert!(
        t_fast.elapsed() < Duration::from_millis(500),
        "fast ClickHouse query unexpectedly slow: {:?}",
        t_fast.elapsed()
    );

    // 11th heavy query times out cleanly on heavy lane without blocking fast queries
    let heavy_err = handler
        .execute_query(
            "SELECT * FROM spans WHERE SEARCH_TEXT('saturated_heavy_probe')",
            &admin,
        )
        .unwrap_err();
    assert!(
        matches!(heavy_err, DbError::ResourceExhausted(ref m) if m.contains("simultaneous")),
        "expected heavy-lane rejection, got {heavy_err:?}"
    );

    // Release all 10 heavy workers and verify exact accounting & Prometheus metrics
    release_gate.store(true, Ordering::Release);
    for h in heavy_handles {
        h.join().unwrap();
    }

    assert_eq!(
        peak_heavy.load(Ordering::SeqCst),
        2,
        "heavy lane concurrency MUST be strictly capped at max_heavy=2"
    );
    let snap = gov.snapshot();
    assert_eq!(snap.active, 0);
    assert_eq!(snap.fast_active, 0);
    assert_eq!(snap.heavy_active, 0);
    assert_eq!(snap.waiting, 0);
    assert_eq!(snap.fast_waiting, 0);
    assert_eq!(snap.heavy_waiting, 0);
    assert_eq!(snap.fast_acquired_total, 21);
    assert_eq!(snap.heavy_acquired_total, 4);
    assert_eq!(snap.fast_rejected_total, 0);
    assert_eq!(snap.heavy_rejected_total, 7);

    // Verify both fast & heavy Prometheus counters render on `/metrics`
    let prom = gov.prometheus_metrics();
    for metric in [
        "trajectdb_query_governor_max_concurrent 12",
        "trajectdb_query_governor_max_heavy_concurrent 2",
        "trajectdb_query_governor_fast_active 0",
        "trajectdb_query_governor_heavy_active 0",
        "trajectdb_query_governor_fast_waiting 0",
        "trajectdb_query_governor_heavy_waiting 0",
        "trajectdb_query_governor_fast_acquired_total 21",
        "trajectdb_query_governor_heavy_acquired_total 4",
        "trajectdb_query_governor_fast_rejected_total 0",
        "trajectdb_query_governor_heavy_rejected_total 7",
    ] {
        assert!(prom.contains(metric), "missing Prometheus metric '{metric}' in:\n{prom}");
    }

    let mresp = handle_request(
        &db,
        &HttpRequest {
            method: "GET".into(),
            path: "/metrics".into(),
            query: String::new(),
            headers: Default::default(),
            body: Vec::new(),
        },
    );
    assert_eq!(mresp.status, 200);
    let mbody = String::from_utf8_lossy(&mresp.body);
    assert!(mbody.contains("trajectdb_query_governor_max_heavy_concurrent"));
    assert!(mbody.contains("trajectdb_query_governor_fast_acquired_total"));
    assert!(mbody.contains("trajectdb_query_governor_heavy_acquired_total"));

    let _ = fs::remove_dir_all(&dir);
}

/// PostgreSQL wire and ClickHouse native TCP serve one connection per thread, so a heavy query
/// waiting for a permit blocks only its own client. The same 10-query burst that unclassified
/// threads see refused above (6 of 10) queues here: no query is refused, the heavy lane stays
/// capped at 2, the fast lane stays free, and every query runs once a slot frees.
#[test]
fn test_per_connection_heavy_waiters_queue_instead_of_rejecting() {
    let gov = Arc::new(QueryConcurrencyGovernor::with_lanes(12, 2));
    let active_heavy = Arc::new(AtomicUsize::new(0));
    let peak_heavy = Arc::new(AtomicUsize::new(0));
    let release_gate = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let handles: Vec<_> = (0..10)
        .map(|i| {
            let gov_c = Arc::clone(&gov);
            let active_c = Arc::clone(&active_heavy);
            let peak_c = Arc::clone(&peak_heavy);
            let gate_c = Arc::clone(&release_gate);
            thread::spawn(move || {
                trajectdb::server::set_thread_wait_class(
                    trajectdb::server::WaitClass::PerConnection,
                );
                let sql = format!("SELECT * FROM spans WHERE SEARCH_TEXT('per_conn_{i}')");
                let Some(permit) = gov_c.acquire_for_sql_timeout(&sql, Duration::from_secs(20))
                else {
                    return false;
                };
                assert_eq!(permit.lane(), QueryLane::Heavy);
                let cur = active_c.fetch_add(1, Ordering::SeqCst) + 1;
                peak_c.fetch_max(cur, Ordering::SeqCst);
                while !gate_c.load(Ordering::Acquire) {
                    thread::sleep(Duration::from_millis(2));
                }
                thread::sleep(Duration::from_millis(2));
                active_c.fetch_sub(1, Ordering::SeqCst);
                true
            })
        })
        .collect();

    let wait_start = Instant::now();
    while gov.heavy_active() < 2 || gov.heavy_waiting() < 8 {
        assert!(
            wait_start.elapsed() < Duration::from_secs(5),
            "timed out waiting for 2 active + 8 queued heavy queries: {:?}",
            gov.snapshot()
        );
        thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(gov.snapshot().heavy_rejected_total, 0, "per-connection waits are never refused at the lane limit");

    let fast = gov
        .acquire_for_sql_timeout("SELECT count() FROM spans", Duration::from_secs(1))
        .expect("the fast lane stays free while heavy queries queue");
    assert_eq!(fast.lane(), QueryLane::Fast);
    drop(fast);

    // A ClickHouse native TCP connection thread queues behind them as well.
    let dir = temp_dir("per_conn_ch_tcp");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let handler = LocalDbClickHouseHandler::new(db.clone())
        .with_governor(Arc::clone(&gov), Duration::from_secs(20));
    let admin = AuthenticatedPrincipal {
        actor: "test".into(),
        resolved_role: None,
        is_admin: true,
        is_superuser: true,
        can_write: true,
        tenant_scopes: vec!["*".into()],
        unscoped_single_tenant: true,
        auth_method: "anonymous",
        forwarding_credential: None,
    };
    let ch = thread::spawn(move || {
        trajectdb::server::set_thread_wait_class(trajectdb::server::WaitClass::PerConnection);
        let res = handler.execute_query(
            "SELECT * FROM spans WHERE SEARCH_TEXT('queued_ch_tcp_probe')",
            &admin,
        );
        !matches!(res, Err(DbError::ResourceExhausted(ref m)) if m.contains("simultaneous"))
    });
    let wait_start = Instant::now();
    while gov.heavy_waiting() < 9 {
        assert!(
            wait_start.elapsed() < Duration::from_secs(5),
            "timed out waiting for the ClickHouse TCP query to queue: {:?}",
            gov.snapshot()
        );
        thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(gov.snapshot().heavy_rejected_total, 0);

    release_gate.store(true, Ordering::Release);
    for h in handles {
        assert!(h.join().unwrap(), "every queued per-connection query must get a permit");
    }
    assert!(ch.join().unwrap(), "the queued ClickHouse TCP query must not be refused by the governor");
    assert_eq!(peak_heavy.load(Ordering::SeqCst), 2, "the heavy lane stays capped at 2");
    let snap = gov.snapshot();
    assert_eq!(snap.heavy_acquired_total, 11);
    assert_eq!(snap.heavy_rejected_total, 0);
    assert_eq!(snap.heavy_waiting, 0);
    assert_eq!(snap.heavy_active, 0);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}
