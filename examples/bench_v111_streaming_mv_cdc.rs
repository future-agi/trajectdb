//! TrajectDB v1.11.0 Track 3 Proof Benchmark:
//! 1. True O(1) `IncrementalRollupEngine` spans/sec ingest throughput (Count, Sum, Min, Max, Avg,
//!    DDSketch P50/P95/P99, HLL++ distinct traces/users).
//! 2. O(1) incremental rollup query latency vs raw full-scan aggregation speedup.
//! 3. Pure-Rust Kafka RecordBatch v2 (hardware-accelerated CRC32C) encode & decode throughput.
//! 4. KMS-encrypted `TIMV01` snapshot save & recovery latency.
//!
//! Run:
//!   `cargo run --locked --release --example bench_v111_streaming_mv_cdc`

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::time::Instant;

use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::aead::KeyRing;
use trajectdb::model::ids::{now_unix_nanos, Rng64, SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::streaming::incremental_mv::{
    IncrementalRollupEngine, RollupMetricSpec, RollupViewDef,
};
use trajectdb::streaming::kafka_nats::{
    decode_record_batches, encode_record_batch_v2, KafkaProduceRecord, KafkaRecordHeader,
};

fn build_spans(n: usize) -> Vec<Span> {
    let tenants = ["tenant_0", "tenant_1", "tenant_2", "tenant_3"];
    let models = ["claude-sonnet-4", "claude-opus-4", "gpt-4o", "gemini-2.5-pro"];
    let agents = ["planner", "coder", "reviewer"];
    let bucket_ns = 60_000_000_000u64;
    let base_ns = 1_760_000_000_000_000_000u64 - (1_760_000_000_000_000_000u64 % bucket_ns);
    let mut rng = Rng64::from_seed(0xBEEF_1110_2026_0003);
    let mut spans = Vec::with_capacity(n);

    for i in 0..n as u64 {
        let t = tenants[(i as usize) % tenants.len()];
        let org = if (i & 1) == 0 { "org_a" } else { "org_b" };
        let model = models[rng.next_usize(models.len())];
        let agent = agents[rng.next_usize(agents.len())];
        let status = if (i % 13) == 0 {
            SpanStatus::Error
        } else {
            SpanStatus::Ok
        };
        let bucket_idx = i % 12;
        let start_ns = base_ns + bucket_idx * bucket_ns + (i % 59) * 1_000_000_000;
        let u = rng.next_f64();
        let dur_ms = 12.0 + u * u * 1800.0;
        let mut tid = [0u8; 16];
        let trace_seed = (i % 8_000) + 1;
        tid[0..8].copy_from_slice(&trace_seed.to_be_bytes());
        tid[8..16].copy_from_slice(&(trace_seed.wrapping_mul(0x9E37_79B9_7F4A_7C15)).to_be_bytes());

        let mut attrs = BTreeMap::new();
        attrs.insert("tenant_id".into(), JsonValue::String(t.into()));
        attrs.insert("project_id".into(), JsonValue::String(t.into()));
        attrs.insert("org_id".into(), JsonValue::String(org.into()));

        spans.push(Span {
            trace_id: TraceId(tid),
            span_id: SpanId((i + 1).to_be_bytes()),
            user_id: format!("user_{}", i % 2_000),
            agent_name: agent.into(),
            name: "llm.generate".into(),
            kind: SpanKind::Llm,
            provider: "anthropic".into(),
            model: model.into(),
            start_ns,
            end_ns: start_ns.saturating_add((dur_ms * 1_000_000.0) as u64),
            status,
            input_tokens: 128 + (i % 2048),
            output_tokens: 64 + (i % 1024),
            cost_usd: 0.001 + ((i % 25) as f64) * 0.0004,
            attributes: attrs,
            ..Default::default()
        });
    }
    spans
}

fn raw_full_scan_aggregate(spans: &[Span], tenant: &str) -> usize {
    #[derive(Default)]
    struct Acc {
        count: u64,
        sum_cost: f64,
        min_dur: f64,
        max_dur: f64,
        sum_dur: f64,
        durs: Vec<f64>,
        traces: HashSet<[u8; 16]>,
        users: HashSet<String>,
    }
    let mut map: HashMap<(String, String, String, String), Acc> = HashMap::new();
    for sp in spans {
        if sp.tenant_scope() != tenant {
            continue;
        }
        let org = sp
            .attributes
            .get("org_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let key = (
            org,
            sp.model.clone(),
            sp.agent_name.clone(),
            sp.status.as_str().to_string(),
        );
        let acc = map.entry(key).or_insert_with(|| Acc {
            min_dur: f64::INFINITY,
            max_dur: f64::NEG_INFINITY,
            ..Default::default()
        });
        let dur = sp.duration_ms();
        acc.count += 1;
        acc.sum_cost += sp.cost_usd;
        acc.min_dur = acc.min_dur.min(dur);
        acc.max_dur = acc.max_dur.max(dur);
        acc.sum_dur += dur;
        acc.durs.push(dur);
        acc.traces.insert(sp.trace_id.0);
        acc.users.insert(sp.user_id.clone());
    }
    let mut checksum = 0usize;
    for acc in map.values_mut() {
        acc.durs.sort_unstable_by(|a, b| a.total_cmp(b));
        let p99 = acc.durs[(acc.durs.len() * 99) / 100];
        checksum = checksum
            .wrapping_add(acc.count as usize)
            .wrapping_add(acc.traces.len())
            .wrapping_add(acc.users.len())
            .wrapping_add(p99 as usize);
    }
    checksum
}

fn main() {
    println!("=========================================================================");
    println!(" TrajectDB v1.11.0 Track 3 Benchmark: Incremental Rollup MV & Kafka v2 Wire");
    println!("=========================================================================");

    // 1. IncrementalRollupEngine Ingest Throughput
    let total_spans = 250_000usize;
    let spans = build_spans(total_spans);
    let engine = IncrementalRollupEngine::new();
    let bucket_ns = 60_000_000_000u64;

    for idx in 0..4 {
        let tenant = format!("tenant_{idx}");
        engine
            .create_view(RollupViewDef {
                name: format!("mv_{tenant}"),
                tenant_id: tenant,
                time_bucket_ns: bucket_ns,
                group_by_fields: vec![
                    "org_id".into(),
                    "model".into(),
                    "agent_name".into(),
                    "status".into(),
                ],
                where_filters: vec![],
                metrics: vec![
                    RollupMetricSpec::count(),
                    RollupMetricSpec::sum("cost_usd"),
                    RollupMetricSpec::min("duration_ms"),
                    RollupMetricSpec::max("duration_ms"),
                    RollupMetricSpec::avg("duration_ms"),
                    RollupMetricSpec::quantile_ddsketch("duration_ms"),
                    RollupMetricSpec::uniq_hll("trace_id"),
                    RollupMetricSpec::uniq_hll("user_id"),
                ],
                max_groups_per_view: 100_000,
                created_ns: now_unix_nanos(),
            })
            .expect("create view");
    }

    let t_ingest = Instant::now();
    for chunk in spans.chunks(4_096) {
        engine.ingest_batch(chunk).expect("ingest batch");
    }
    let ingest_elapsed = t_ingest.elapsed();
    let spans_per_sec = (total_spans as f64) / ingest_elapsed.as_secs_f64();
    println!(
        "\n[1] IncrementalRollupEngine Ingest ({total_spans} spans, 8 metrics incl. DDSketch + 2x HLL++):"
    );
    println!(
        "    Elapsed: {:.2} ms | Throughput: {:.0} spans/sec ({:.2} M spans/sec)",
        ingest_elapsed.as_secs_f64() * 1000.0,
        spans_per_sec,
        spans_per_sec / 1_000_000.0
    );

    // 2. O(1) Rollup Query Latency vs Raw Full Scan
    let query_iters = 200usize;
    let t_mv = Instant::now();
    let mut mv_rows = 0usize;
    for _ in 0..query_iters {
        let res = engine
            .query_rollup("mv_tenant_0", "tenant_0", None, &[])
            .expect("query rollup");
        mv_rows = res.rows.len();
    }
    let mv_avg_us = (t_mv.elapsed().as_secs_f64() * 1_000_000.0) / (query_iters as f64);

    let scan_iters = 10usize;
    let t_scan = Instant::now();
    let mut sink = 0usize;
    for _ in 0..scan_iters {
        sink ^= raw_full_scan_aggregate(&spans, "tenant_0");
    }
    let scan_avg_us = (t_scan.elapsed().as_secs_f64() * 1_000_000.0) / (scan_iters as f64);
    let speedup = scan_avg_us / mv_avg_us.max(0.001);

    println!("\n[2] Analytical Rollup Query Latency (tenant_0, {mv_rows} groups, P50/P95/P99 + HLL++):");
    println!("    O(1) IncrementalRollupEngine: {:8.1} us/query", mv_avg_us);
    println!(
        "    Raw Full Scan (250k spans):   {:8.1} us/query  (checksum={sink})",
        scan_avg_us
    );
    println!("    Speedup:                      {:8.1}x faster!", speedup);

    // 3. KMS-Encrypted TIMV01 Snapshot Save & Crash-Recovery Load
    let snap_path = std::env::temp_dir().join(format!(
        "trajectdb_bench_v111_mv_{}.timv",
        std::process::id()
    ));
    let kr = KeyRing::new(1, [0x77u8; 32]);
    let t_save = Instant::now();
    engine.save_snapshot(&snap_path, Some(&kr)).expect("save TIMV01");
    let save_ms = t_save.elapsed().as_secs_f64() * 1000.0;
    let snap_bytes = fs::metadata(&snap_path).unwrap().len();

    let t_load = Instant::now();
    let _recovered = IncrementalRollupEngine::load_snapshot(&snap_path, Some(&kr))
        .expect("load TIMV01");
    let load_ms = t_load.elapsed().as_secs_f64() * 1000.0;
    let _ = fs::remove_file(&snap_path);

    println!("\n[3] KMS-Encrypted TIMV01 Snapshot Persistence (AES-256-GCM + CRC32C, 0600):");
    println!(
        "    Snapshot Size: {:.1} KiB | Save: {:.2} ms | Crash Recovery Load: {:.2} ms",
        (snap_bytes as f64) / 1024.0,
        save_ms,
        load_ms
    );

    // 4. Pure-Rust Kafka RecordBatch v2 (CRC32C) Encode & Decode Throughput
    let batch_size = 500usize;
    let batch_iters = 500usize; // 250,000 total Kafka records
    let sample_payload = spans[0].to_json().to_canonical_string().into_bytes();
    let sample_recs: Vec<KafkaProduceRecord> = (0..batch_size)
        .map(|i| KafkaProduceRecord {
            key: Some(format!("tenant_0:span_{i}").into_bytes()),
            value: Some(sample_payload.clone()),
            timestamp_ms: Some(1_760_000_000_000 + (i as i64)),
            headers: vec![KafkaRecordHeader {
                key: "content-type".into(),
                value: Some(b"application/json".to_vec()),
            }],
        })
        .collect();

    let t_enc = Instant::now();
    let mut encoded = Vec::new();
    let mut total_wire_bytes = 0usize;
    for i in 0..batch_iters {
        encoded = encode_record_batch_v2((i * batch_size) as i64, &sample_recs).unwrap();
        total_wire_bytes += encoded.len();
    }
    let enc_elapsed = t_enc.elapsed();
    let total_k_recs = (batch_size * batch_iters) as f64;
    let enc_recs_s = total_k_recs / enc_elapsed.as_secs_f64();
    let enc_mb_s = (total_wire_bytes as f64 / (1024.0 * 1024.0)) / enc_elapsed.as_secs_f64();

    let t_dec = Instant::now();
    let mut decoded_total = 0usize;
    for _ in 0..batch_iters {
        let recs = decode_record_batches(&encoded).unwrap();
        decoded_total += recs.len();
    }
    let dec_elapsed = t_dec.elapsed();
    let dec_recs_s = (decoded_total as f64) / dec_elapsed.as_secs_f64();
    let dec_mb_s = (total_wire_bytes as f64 / (1024.0 * 1024.0)) / dec_elapsed.as_secs_f64();

    println!(
        "\n[4] Pure-Rust Kafka RecordBatch v2 (Hardware CRC32C, {} records, {:.1} MiB wire):",
        batch_size * batch_iters,
        (total_wire_bytes as f64) / (1024.0 * 1024.0)
    );
    println!(
        "    Encode + CRC32C: {:10.0} records/sec | {:7.1} MiB/sec",
        enc_recs_s, enc_mb_s
    );
    println!(
        "    Decode + CRC32C: {:10.0} records/sec | {:7.1} MiB/sec",
        dec_recs_s, dec_mb_s
    );
    println!("=========================================================================");
}
