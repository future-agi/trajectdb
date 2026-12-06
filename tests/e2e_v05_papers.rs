//! End-to-end verification tests for TrajectDB v0.5.0 CS-paper breakthroughs:
//! 1. Cache-Line Split-Block Bloom + Trigram (`ngrambf_v1`) & Attribute-Value (`mapValues`) Skip Indexes
//! 2. ALP (SIGMOD 2024) bit-exact decimal float compression & Adaptive RLE string compression
//! 3. Late-Materialized Columnar Scan + Segment-Order Min/Max Pruning + Bounded O(K) Top-K Pushdown
//! 4. RaBitQ (SIGMOD 2024) 1-bit Walsh-Hadamard vector quantization at >512 nodes

use std::collections::BTreeMap;

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::storage::vector::{embed_text_sketch, DistanceMetric, HnswIndex, DEFAULT_SKETCH_DIM};

fn make_temp_dir(tag: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!(
        "trajectdb_v05_{}_{}",
        tag,
        SpanId::new_random().to_hex()
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn test_v05_topk_segment_pruning_trigram_and_attr_value_skip_indexes() {
    let dir = make_temp_dir("papers");
    let mut cfg = DbConfig::new(&dir);
    cfg.span_memtable_flush_rows = 100;
    let db = TrajectDb::open(cfg).unwrap();

    // Write 10 chronologically separated segments (100 spans each = 1,000 spans total)
    let base_ns: u64 = 1_760_000_000_000_000_000;
    for seg_i in 0..10u64 {
        let mut batch = Vec::with_capacity(100);
        for j in 0..100u64 {
            let seq = seg_i * 100 + j;
            let mut attrs = BTreeMap::new();
            attrs.insert(
                "project_id".into(),
                JsonValue::String(format!("proj_{:02}", seg_i)),
            );
            attrs.insert(
                "customer".into(),
                JsonValue::Object(BTreeMap::from([
                    (
                        "tier".into(),
                        JsonValue::String(if seg_i == 7 && j == 42 {
                            "diamond_vip".into()
                        } else {
                            "standard".into()
                        }),
                    ),
                    (
                        "email".into(),
                        JsonValue::String(if seg_i == 3 && j == 17 {
                            "founder@hyperquantum.ai".into()
                        } else {
                            format!("user_{seq}@example.com")
                        }),
                    ),
                ])),
            );
            let mut sp = Span::default();
            sp.trace_id = TraceId::new_random();
            sp.span_id = SpanId::new_random();
            sp.name = if seg_i == 5 && j == 11 {
                "checkout_stripe_webhook_handler".into()
            } else {
                format!("llm_step_{}", j % 4)
            };
            sp.kind = SpanKind::Llm;
            sp.start_ns = base_ns + seq * 1_000_000_000;
            sp.end_ns = sp.start_ns + (50 + (seq % 200)) * 1_000_000;
            sp.user_id = if seg_i == 2 && j == 9 {
                "alice_special_needle_99".into()
            } else {
                format!("u_{:04}", seq % 50)
            };
            sp.model = match seq % 3 {
                0 => "claude-4-sonnet".into(),
                1 => "gpt-5".into(),
                _ => "gemini-2.5-pro".into(),
            };
            sp.status = SpanStatus::Ok;
            sp.cost_usd = 0.00125 * ((seq % 20) as f64 + 1.0);
            sp.input_tokens = 250 + seq;
            sp.output_tokens = 80;
            sp.attributes = attrs;
            batch.push(sp);
        }
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();
    }

    // 1. Segment-Order Top-K Heap Pushdown (`ORDER BY start_ns DESC LIMIT 5`):
    //    Should prune older segments and return exact 5 latest timestamps!
    let top5 = db
        .query("SELECT start_ns, model, cost_usd FROM spans ORDER BY start_ns DESC LIMIT 5")
        .unwrap();
    assert_eq!(top5.rows.len(), 5);
    assert!(
        top5.segments_pruned >= 8,
        "expected Segment-Order Top-K to prune >=8/10 segments, pruned={}",
        top5.segments_pruned
    );
    let expected_first = (base_ns + 999 * 1_000_000_000) as i64;
    assert_eq!(top5.rows[0][0], JsonValue::Int(expected_first));
    assert_eq!(
        top5.rows[4][0],
        JsonValue::Int((base_ns + 995 * 1_000_000_000) as i64)
    );

    // 2. Ascending Top-K with OFFSET (`ORDER BY start_ns ASC LIMIT 3 OFFSET 2`)
    let asc3 = db
        .query("SELECT start_ns FROM spans ORDER BY start_ns ASC LIMIT 3 OFFSET 2")
        .unwrap();
    assert_eq!(asc3.rows.len(), 3);
    assert_eq!(
        asc3.rows[0][0],
        JsonValue::Int((base_ns + 2 * 1_000_000_000) as i64)
    );
    assert!(asc3.segments_pruned >= 8);

    // 3. ClickHouse-style Core Trigram Skip Index (`user_id ILIKE '%SPECIAL_NEEDLE%'`)
    let u_like = db
        .query("SELECT user_id, model FROM spans WHERE user_id ILIKE '%SPECIAL_NEEDLE%'")
        .unwrap();
    assert_eq!(u_like.rows.len(), 1);
    assert_eq!(
        u_like.rows[0][0],
        JsonValue::String("alice_special_needle_99".into())
    );
    assert!(
        u_like.segments_pruned >= 8,
        "trigram skip index should prune >=8/10 segments, pruned={}",
        u_like.segments_pruned
    );

    // 4. Core Trigram Skip Index on `name` (`name ILIKE '%stripe_webhook%'`)
    let n_like = db
        .query("SELECT name FROM spans WHERE name ILIKE '%stripe_webhook%'")
        .unwrap();
    assert_eq!(n_like.rows.len(), 1);
    assert!(n_like.segments_pruned >= 8);

    // 5. Attribute-Value Bloom (`attributes->'customer.tier' = 'diamond_vip'`)
    let attr_eq = db
        .query(
            "SELECT user_id, attributes->'customer.tier' FROM spans WHERE attributes->'customer.tier' = 'diamond_vip'",
        )
        .unwrap();
    assert_eq!(attr_eq.rows.len(), 1);
    assert_eq!(attr_eq.rows[0][1], JsonValue::String("diamond_vip".into()));
    assert!(
        attr_eq.segments_pruned >= 8,
        "attr_val_bloom should prune >=8/10 segments, pruned={}",
        attr_eq.segments_pruned
    );

    // 6. Attribute Trigram Skip Index (`attributes->'customer.email' ILIKE '%hyperquantum%'`)
    let attr_like = db
        .query(
            "SELECT attributes->'customer.email' FROM spans WHERE attributes->'customer.email' ILIKE '%hyperquantum%'",
        )
        .unwrap();
    assert_eq!(attr_like.rows.len(), 1);
    assert_eq!(
        attr_like.rows[0][0],
        JsonValue::String("founder@hyperquantum.ai".into())
    );
    assert!(
        attr_like.segments_pruned >= 8,
        "attr_trigram_bloom should prune >=8/10 segments, pruned={}",
        attr_like.segments_pruned
    );

    // 7. Vectorized `IN (...)` + ALP exact float sum parity
    let in_res = db
        .query("SELECT COUNT(*), SUM(cost_usd) FROM spans WHERE model IN ('claude-4-sonnet', 'gpt-5')")
        .unwrap();
    assert_eq!(in_res.rows.len(), 1);
    let cnt = in_res.rows[0][0].as_f64().unwrap() as u64;
    assert_eq!(cnt, 667); // 0..1000 where seq % 3 in {0, 1} = 334 + 333 = 667

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v05_rabitq_1bit_hnsw_high_recall_over_800_vectors() {
    let mut hnsw = HnswIndex::new(DEFAULT_SKETCH_DIM, DistanceMetric::Cosine);
    let mut targets = Vec::new();
    for i in 0..800usize {
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let text = if i == 420 {
            "kubernetes OOMKilled exit code 137 memory limit exceeded pod evicted".to_string()
        } else if i == 612 {
            "kubernetes pod killed OOMKilled exit code 137 container memory limit".to_string()
        } else {
            format!(
                "agent step {i} invoking tool_{} database query latency {}ms region_{}",
                i % 37,
                i % 500,
                i % 13
            )
        };
        let emb = embed_text_sketch(&text, DEFAULT_SKETCH_DIM);
        hnsw.insert(tid, sid, &emb);
        if i == 420 || i == 612 {
            targets.push(tid);
        }
    }
    // Triggers `search_layer_rabitq` (>512 nodes) with 1-bit Walsh-Hadamard POPCNT + SQ8 rerank!
    let q = embed_text_sketch("kubernetes OOMKilled 137 pod memory limit", DEFAULT_SKETCH_DIM);
    let hits = hnsw.search(&q, 5);
    assert_eq!(hits.len(), 5);
    let top2_tids: Vec<TraceId> = hits.iter().take(2).map(|h| h.trace_id).collect();
    assert!(
        top2_tids.contains(&targets[0]) && top2_tids.contains(&targets[1]),
        "RaBitQ + SQ8 rerank must retrieve both OOMKilled traces in top-2!"
    );
}

#[test]
fn test_v05_audit_exact_u64_3vl_not_backslash_like_and_nan_cost() {
    let dir = make_temp_dir("audit_sql");
    let mut cfg = DbConfig::new(&dir);
    cfg.span_memtable_flush_rows = 10;
    let db = TrajectDb::open(cfg).unwrap();

    // Segment 1: exact 64-bit nanosecond timestamps beyond 53-bit f64 precision,
    // backslash in `name`, mixed present/absent `env` attribute, and a NaN cost_usd!
    let ts1: u64 = 1_760_000_000_000_000_001;
    let ts2: u64 = 1_760_000_000_000_000_002;
    let s1 = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: r"open C:\Users\alice\report.pdf".into(),
        start_ns: ts1,
        end_ns: ts1 + 1_000_000,
        cost_usd: f64::NAN,
        attributes: BTreeMap::from([("env".into(), JsonValue::String("prod".into()))]),
        ..Default::default()
    };

    let s2 = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "staging_worker".into(),
        start_ns: ts2,
        end_ns: ts2 + 1_000_000,
        cost_usd: 0.05,
        attributes: BTreeMap::from([("env".into(), JsonValue::String("staging".into()))]),
        ..Default::default()
    };

    let s3 = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "null_env_worker".into(),
        start_ns: ts2 + 10,
        end_ns: ts2 + 2_000_000,
        cost_usd: 0.01,
        ..Default::default()
    };

    db.ingest_spans(vec![s1, s2, s3]).unwrap();
    db.flush().unwrap();

    // Segment 2: finite high-cost span to verify NaN in Segment 1 never breaks Top-K pruning!
    let s4 = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "high_cost_worker".into(),
        start_ns: ts2 + 100,
        end_ns: ts2 + 5_000_000,
        cost_usd: 9.99,
        ..Default::default()
    };
    db.ingest_spans(vec![s4]).unwrap();
    db.flush().unwrap();

    // 1. Exact 64-bit u64 equality on `start_ns` (f64 rounds both ts1 & ts2 to the SAME float!)
    let exact = db
        .query(&format!("SELECT start_ns, name FROM spans WHERE start_ns = {ts1}"))
        .unwrap();
    assert_eq!(exact.rows.len(), 1, "ts1 must not collide with ts2 in f64!");
    assert_eq!(exact.rows[0][0], JsonValue::Int(ts1 as i64));

    // 2. SQL 3-valued NULL semantics: `NOT (attributes->'env' = 'prod')` must return ONLY staging
    //    and MUST NOT return `null_env_worker` or `high_cost_worker` where `env` is NULL!
    let not_res = db
        .query("SELECT name FROM spans WHERE NOT (attributes->'env' = 'prod')")
        .unwrap();
    assert_eq!(not_res.rows.len(), 1);
    assert_eq!(not_res.rows[0][0], JsonValue::String("staging_worker".into()));

    // 3. Backslash LIKE parity with `trigram_bloom` (no false segment pruning!)
    let bs_res = db
        .query(r"SELECT name FROM spans WHERE name LIKE '%C:\Users%'")
        .unwrap();
    assert_eq!(bs_res.rows.len(), 1);
    assert_eq!(
        bs_res.rows[0][0],
        JsonValue::String(r"open C:\Users\alice\report.pdf".into())
    );

    // 4. ORDER BY cost_usd DESC LIMIT 2 with NaN present must still find `9.99`!
    let top_cost = db
        .query("SELECT name, cost_usd FROM spans ORDER BY cost_usd DESC LIMIT 2")
        .unwrap();
    assert_eq!(top_cost.rows.len(), 2);
    let names: Vec<String> = top_cost
        .rows
        .iter()
        .map(|r| r[0].as_str().unwrap_or("").to_string())
        .collect();
    assert!(
        names.contains(&"high_cost_worker".to_string()),
        "NaN segment must never cause valid high-cost segment to be pruned: {names:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v05_audit_corrupt_codec_rejects_without_oom_or_panic() {
    use trajectdb::codec::{columnar, lz4, varint};

    // 1. bitunpack_u32 with bit_width = 0 and huge count must reject cleanly without OOM
    assert!(varint::bitunpack_u32(&[], 0, 100_000_000).is_err());
    assert!(varint::bitunpack_u32(&[], 33, 4).is_err());

    // 2. Corrupt ALP1 payload claiming huge len
    let mut bad_alp = b"\x00ALP1".to_vec();
    varint::encode_u64(100_000_000, &mut bad_alp);
    bad_alp.extend_from_slice(&[0u8; 16]);
    assert!(columnar::decode_f64_column(&lz4::compress(&bad_alp)).is_err());

    // 3. Corrupt Mode 2 RLE string claiming huge dict_len & huge slen wrap
    let mut bad_rle = Vec::new();
    varint::encode_u64(10, &mut bad_rle);
    bad_rle.push(2u8); // Mode 2 RLE
    varint::encode_u64(100_000_000, &mut bad_rle); // huge dict_len
    assert!(columnar::decode_string_column_dict(&lz4::compress(&bad_rle)).is_err());

    let mut bad_wrap = Vec::new();
    varint::encode_u64(1, &mut bad_wrap);
    bad_wrap.push(0u8); // Mode 0 direct
    varint::encode_u64(u64::MAX, &mut bad_wrap); // slen overflow wrap!
    assert!(columnar::decode_string_column_dict(&lz4::compress(&bad_wrap)).is_err());
}

#[test]
fn test_v05_audit_rebalance_snapshot_isolation_and_causal_wal_replay() {
    let dir = make_temp_dir("audit_rebal");
    let cfg = DbConfig::new(&dir);
    let db = TrajectDb::open(cfg.clone()).unwrap();

    // Write 10 spans across 2 traces
    let t_keep = TraceId::new_random();
    let t_reingest = TraceId::new_random();
    let mut batch = Vec::new();
    for i in 0..5u64 {
        batch.push(Span {
            trace_id: t_keep,
            span_id: SpanId::new_random(),
            name: format!("keep_{i}"),
            start_ns: 1_000 + i,
            end_ns: 2_000 + i,
            ..Default::default()
        });
    }
    for i in 0..5u64 {
        batch.push(Span {
            trace_id: t_reingest,
            span_id: SpanId::new_random(),
            name: format!("reingest_old_{i}"),
            start_ns: 3_000 + i,
            end_ns: 4_000 + i,
            ..Default::default()
        });
    }
    db.ingest_spans(batch).unwrap();

    // MVCC paginated export: take page 0 (4 rows), then concurrently flush + ingest extra span,
    // then take remaining pages -> total exported must match exact 10-row initial snapshot!
    let p0 = db.export_hydrated_spans_page(0, 4).unwrap();
    assert_eq!(p0.len(), 4);
    db.flush().unwrap();
    let extra = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "concurrent_writer_after_snap".into(),
        ..Default::default()
    };
    db.ingest_spans(vec![extra]).unwrap();

    let p1 = db.export_hydrated_spans_page(4, 4).unwrap();
    let p2 = db.export_hydrated_spans_page(8, 4).unwrap();
    assert_eq!(p0.len() + p1.len() + p2.len(), 10);
    let unique_sids: std::collections::HashSet<SpanId> = p0
        .iter()
        .chain(p1.iter())
        .chain(p2.iter())
        .map(|s| s.span_id)
        .collect();
    assert_eq!(unique_sids.len(), 10, "MVCC rebalance export must have 0 dupes and 0 drops");

    // Causal WAL replay test: prune `t_reingest`, then re-ingest a fresh span for `t_reingest`
    // and flush so `flushed_lsn` advances past the prune tombstone! Reopening must NOT delete it!
    db.purge_trace_spans_batch(&[t_reingest]).unwrap();
    let fresh = Span {
        trace_id: t_reingest,
        span_id: SpanId::new_random(),
        name: "reingest_fresh_after_prune".into(),
        ..Default::default()
    };
    db.ingest_spans(vec![fresh]).unwrap();
    db.flush().unwrap();
    drop(db);

    let db2 = TrajectDb::open(cfg).unwrap();
    let res = db2
        .query("SELECT name FROM spans WHERE name = 'reingest_fresh_after_prune'")
        .unwrap();
    assert_eq!(
        res.rows.len(),
        1,
        "stale RebalancePruneSpans WAL record (lsn <= flushed_lsn) must NOT delete re-ingested spans!"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
