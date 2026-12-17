//! Live 64-Client Concurrent Mixed Read/Write/Compaction/BM25+Vector RRF P99 Soak Benchmark.
//!
//! Spawns real OS threads hammering a shared `Arc<TrajectDb>` concurrently:
//! - Writers continuously ingesting custom-table columnar batches + live spans with 128-d vectors
//! - Background compactor repeatedly calling `compact_table` concurrently with readers & writers
//! - 64 concurrent client reader threads split across:
//!   - Analytical SQL (`GROUP BY` + `SUM`/`COUNT`/`AVG` + `HAVING`, query cache OFF!)
//!   - Filtered range + `COUNT(DISTINCT)` analytical queries (query cache OFF!)
//!   - Hybrid `RRF(BM25_SCORE(...), COSINE_DISTANCE(...))` vector + full-text queries
//!
//! Verifies zero errors; per-tenant writer bounds and per-tenant monotonic counts on every agg
//! read; generator-derived values on every range and hybrid read; and the exact final row
//! count, quantized sum, per-tenant totals and span count. Reports P50 / P95 / P99 / Max
//! latency + sustained QPS and ingest throughput.

use std::collections::HashSet;
use std::fmt::Write as FmtWrite;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use trajectdb::codec::json::JsonValue;
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::{DbConfig, SpanId, TraceId, TrajectDb};

/// `sum * 4` as an exact integer. Every generated `val` is a whole number of quarter units
/// (`q * 0.25`), and f64 holds every multiple of 0.25 below 2^51 exactly, so a correct SUM
/// is a whole number of quarter units whatever the summation order. Returns `None` for any
/// fractional part (no tolerance), for a negative or non-finite sum, and from 2^53 quarter
/// units up, where f64 no longer holds every integer.
fn exact_sum_q(sum: f64) -> Option<u64> {
    let q = sum * 4.0;
    if !q.is_finite() || q < 0.0 || q.fract() != 0.0 || q >= (1u64 << 53) as f64 {
        return None;
    }
    Some(q as u64)
}

#[allow(clippy::too_many_arguments)]
fn verify_soak_final_audit(
    got_rows: i64,
    got_sum: f64,
    got_per_tenant: &[(i64, u64)],
    got_spans: u64,
    want_rows: i64,
    want_sum_q: u64,
    want_per_tenant: &[(i64, u64)],
    want_spans: u64,
) -> std::result::Result<(), String> {
    if got_rows != want_rows {
        return Err(format!("FINAL ROW COUNT MISMATCH: got {got_rows}, want {want_rows}"));
    }
    let Some(got_sum_q) = exact_sum_q(got_sum) else {
        return Err(format!(
            "FINAL SUM QUANTIZATION DRIFT: got {got_sum}, 4*got={}",
            got_sum * 4.0
        ));
    };
    if got_sum_q != want_sum_q {
        return Err(format!(
            "FINAL EXACT SUM_Q MISMATCH: got_q={got_sum_q} ({got_sum}), want_q={want_sum_q} ({})",
            (want_sum_q as f64) * 0.25
        ));
    }
    if got_per_tenant != want_per_tenant {
        return Err(format!(
            "FINAL PER-TENANT MISMATCH: got={got_per_tenant:?}, want={want_per_tenant:?}"
        ));
    }
    if got_spans != want_spans {
        return Err(format!("FINAL SPANS COUNT MISMATCH: got {got_spans}, want {want_spans}"));
    }
    Ok(())
}

/// Per-tenant agg-reader invariant for one snapshot of
/// `SELECT tenant, COUNT(*), SUM(val) FROM events GROUP BY tenant ORDER BY tenant ASC`.
/// Row `t` must be tenant `tNN`. Its count and quantized sum (`val * 4`) must lie between
/// the writer's committed totals read before the query (`min_*`) and its started totals
/// read after it (`max_*`), and its count must not fall below the count this reader saw
/// for the same tenant last time (`prev_cnt`, updated here). Returns one message per
/// violation; an empty result means the snapshot passed.
fn check_agg_reader_snapshot(
    rows: &[Vec<JsonValue>],
    prev_cnt: &mut [u64; 32],
    min_cnt: &[u64; 32],
    max_cnt: &[u64; 32],
    min_sum_q: &[u64; 32],
    max_sum_q: &[u64; 32],
) -> Vec<String> {
    if rows.len() != 32 {
        return vec![format!("agg row len {} != 32", rows.len())];
    }
    let mut violations = Vec::new();
    for (expected_t, row) in rows.iter().enumerate() {
        let t_ok = match row.first() {
            Some(JsonValue::String(s)) => s == &format!("t{expected_t:02}"),
            _ => false,
        };
        let got_c = match row.get(1) {
            Some(JsonValue::Int(x)) if *x >= 0 => *x as u64,
            _ => 0,
        };
        let got_s = match row.get(2) {
            Some(JsonValue::Float(f)) => *f,
            Some(JsonValue::Int(i)) => *i as f64,
            _ => -1.0,
        };
        // `None` when the sum is not a whole number of quarter units (no tolerance).
        let got_q = exact_sum_q(got_s);
        let q_ok = got_q
            .is_some_and(|q| (min_sum_q[expected_t]..=max_sum_q[expected_t]).contains(&q));
        if !t_ok
            || !q_ok
            || got_c < prev_cnt[expected_t]
            || got_c < min_cnt[expected_t]
            || got_c > max_cnt[expected_t]
        {
            violations.push(format!(
                "tenant {expected_t} invariant violation: c={got_c} (prev={} min={} max={}), s={got_s} q={got_q:?} (min={} max={})",
                prev_cnt[expected_t], min_cnt[expected_t], max_cnt[expected_t],
                min_sum_q[expected_t], max_sum_q[expected_t]
            ));
        }
        prev_cnt[expected_t] = got_c;
    }
    violations
}

/// Per-tenant `(count, sum_q)` from the final
/// `SELECT tenant, COUNT(*), SUM(val) FROM events GROUP BY tenant ORDER BY tenant ASC`.
/// Each sum goes through [`exact_sum_q`], so a tenant sum that is not a whole number of
/// quarter units fails here instead of being rounded to the expected value.
fn final_per_tenant_totals(rows: &[Vec<JsonValue>]) -> Result<Vec<(i64, u64)>, String> {
    rows.iter()
        .enumerate()
        .map(|(t, r)| {
            let c = match r.get(1) {
                Some(JsonValue::Int(x)) => *x,
                other => {
                    return Err(format!(
                        "FINAL PER-TENANT COUNT: tenant row {t} has count {other:?}"
                    ));
                }
            };
            let s = match r.get(2) {
                Some(JsonValue::Float(f)) => *f,
                Some(JsonValue::Int(i)) => *i as f64,
                other => {
                    return Err(format!("FINAL PER-TENANT SUM: tenant row {t} has sum {other:?}"));
                }
            };
            let q = exact_sum_q(s).ok_or_else(|| {
                format!(
                    "FINAL PER-TENANT SUM QUANTIZATION DRIFT: tenant row {t} sum {s}, 4*sum={}",
                    s * 4.0
                )
            })?;
            Ok((c, q))
        })
        .collect()
}

/// RRF smoothing constant of the hybrid reader query (the engine default, `DEFAULT_RRF_K`).
const HYBRID_RRF_K: f64 = 60.0;
/// `LIMIT` of the hybrid reader query.
const HYBRID_LIMIT: usize = 10;

/// Hybrid-reader invariant for one snapshot of
/// `SELECT span_id, RRF(BM25_SCORE('alien telemetry latency'), COSINE_DISTANCE(embedding, q))
/// AS rrf FROM spans ORDER BY rrf DESC LIMIT 10`, where `q` is span 1's embedding.
///
/// With `k = 60` and unit weights, a span scores `1/(k + bm25_rank) + 1/(k + vector_rank)`,
/// each term present only when the span is in that leg, with distinct 1-based ranks. From
/// the generator (`init_spans` seeded spans, all with embeddings; seed `s` holds every query
/// term when `s % 5 == 0` and none otherwise; live spans hold two of them):
/// - the seeds are visible, so there are `min(10, init_spans)` to 10 rows, with distinct
///   span ids that decode to a sequence number a writer had started (`1..=max_seq`);
/// - scores are non-increasing and at most `2/(k+1)`;
/// - row `i` (0-based) scores at least `1/(k+1+i)`, because the spans at ranks `1..=i+1` of
///   one leg each score that much. Row 0 always qualifies; later rows need `i + 1` seeded
///   BM25 matches (`init_spans / 5`);
/// - a seed with `s % 5 != 0` has no BM25 match, so it scores at most `1/(k+1)`, and span 1
///   is the query vector itself (vector rank 1), so it scores exactly `1/(k+1)`.
///
/// Returns one message per failing row (or for the row count); empty means the snapshot passed.
fn check_hybrid_rrf_snapshot(rows: &[Vec<JsonValue>], init_spans: u64, max_seq: u64) -> Vec<String> {
    const EPS: f64 = 1e-12;
    let mut violations = Vec::new();
    let min_rows = HYBRID_LIMIT.min(usize::try_from(init_spans).unwrap_or(usize::MAX));
    if !(min_rows..=HYBRID_LIMIT).contains(&rows.len()) {
        violations.push(format!(
            "hybrid row len {} not in {min_rows}..={HYBRID_LIMIT}",
            rows.len()
        ));
    }
    let top = 1.0 / (HYBRID_RRF_K + 1.0);
    let seeded_matches = init_spans / 5;
    let mut seen = HashSet::new();
    let mut prev_rrf = f64::INFINITY;
    for (i, row) in rows.iter().enumerate() {
        let seq = match row.first() {
            Some(JsonValue::String(s)) if s.len() == 16 => u64::from_str_radix(s, 16).ok(),
            _ => None,
        };
        let rrf = match row.get(1) {
            Some(JsonValue::Float(f)) => *f,
            Some(JsonValue::Int(n)) => *n as f64,
            _ => -1.0,
        };
        let mut bad: Vec<&str> = Vec::new();
        match seq {
            Some(s) if (1..=max_seq).contains(&s) => {
                if !seen.insert(s) {
                    bad.push("duplicate span");
                }
                if s == 1 && (rrf - top).abs() > EPS {
                    bad.push("span 1 (the query vector) must score exactly 1/(k+1)");
                }
                if s <= init_spans && !s.is_multiple_of(5) && rrf > top + EPS {
                    bad.push("seed without query terms scored above 1/(k+1)");
                }
            }
            _ => bad.push("span_id is not a generated span"),
        }
        if !rrf.is_finite() || rrf <= 0.0 || rrf > 2.0 * top + EPS {
            bad.push("score outside (0, 2/(k+1)]");
        }
        if rrf > prev_rrf + EPS {
            bad.push("score above the previous row");
        }
        if (i == 0 || (i as u64) < seeded_matches)
            && rrf < 1.0 / (HYBRID_RRF_K + 1.0 + i as f64) - EPS
        {
            bad.push("score below 1/(k+1+row)");
        }
        if !bad.is_empty() {
            violations.push(format!(
                "hybrid row {i} invariant violation: span_id={:?} seq={seq:?} rrf={rrf} prev={prev_rrf} max_seq={max_seq}: {}",
                row.first(),
                bad.join(", ")
            ));
        }
        prev_rrf = rrf;
    }
    violations
}

/// Per-tenant row counts and quantized sums (`val * 4`) of one seed segment.
#[derive(Clone, Copy)]
struct SeedSegmentTotals {
    cnt: [u64; 32],
    sum_q: [u64; 32],
}

/// Fault hook: returns the agg snapshot a reader would get if `seg` were missing
/// from its read snapshot, by taking that segment's per-tenant row counts and quantized
/// sums off every tenant row. Only a `cfg(test)` build can arm it (see
/// `SoakOpts::fault_drop_seed_segment`); benchmark runs never apply it.
fn drop_seed_segment_from_agg_snapshot(
    rows: &[Vec<JsonValue>],
    seg: &SeedSegmentTotals,
) -> Vec<Vec<JsonValue>> {
    rows.iter()
        .enumerate()
        .map(|(t, row)| {
            let mut out = row.clone();
            if t < 32 {
                if let Some(JsonValue::Int(c)) = out.get_mut(1) {
                    *c -= seg.cnt[t] as i64;
                }
                let sum = match out.get(2) {
                    Some(JsonValue::Float(f)) => Some(*f),
                    Some(JsonValue::Int(i)) => Some(*i as f64),
                    _ => None,
                };
                if let Some(s) = sum {
                    out[2] = JsonValue::Float(s - (seg.sum_q[t] as f64) * 0.25);
                }
            }
            out
        })
        .collect()
}

/// One soak run's parameters.
struct SoakOpts {
    data_dir: PathBuf,
    duration_secs: u64,
    clients: usize,
    init_rows: i64,
    init_spans: u64,
    /// Rows per `events` writer batch (2,000 in the benchmark).
    writer_batch_rows: i64,
    /// Fault hook, settable only in `cfg(test)` builds: agg reader 0 drops seed
    /// segment 0 from its first successful query snapshot before checking it.
    #[cfg(test)]
    fault_drop_seed_segment: bool,
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = (((sorted.len() - 1) as f64) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn mk_unit_vec(seed: u64, dim: usize) -> Vec<f32> {
    let mut v = Vec::with_capacity(dim);
    let mut norm2 = 0.0f32;
    for d in 0..dim {
        let h = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add((d as u64).wrapping_mul(1442695040888963407));
        let x = (((h >> 33) % 2001) as f32 - 1000.0) / 1000.0;
        norm2 += x * x;
        v.push(x);
    }
    let inv = norm2.sqrt().max(1e-6);
    for x in &mut v {
        *x /= inv;
    }
    v
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut data_dir = PathBuf::from("/tmp/trajectdb_concurrent_soak_64");
    let mut duration_secs: u64 = 15;
    let mut clients: usize = 64;
    let mut init_rows: i64 = 200_000;
    let mut init_spans: u64 = 4_000;
    let mut out_json: Option<PathBuf> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--data-dir" => {
                i += 1;
                data_dir = PathBuf::from(&args[i]);
            }
            "--duration-secs" => {
                i += 1;
                duration_secs = args[i].parse().expect("duration-secs");
            }
            "--clients" => {
                i += 1;
                clients = args[i].parse().expect("clients");
            }
            "--init-rows" => {
                i += 1;
                init_rows = args[i].parse().expect("init-rows");
            }
            "--init-spans" => {
                i += 1;
                init_spans = args[i].parse().expect("init-spans");
            }
            "--out-json" => {
                i += 1;
                out_json = Some(PathBuf::from(&args[i]));
            }
            other => panic!("unknown arg: {other}"),
        }
        i += 1;
    }

    let opts = SoakOpts {
        data_dir,
        duration_secs,
        clients,
        init_rows,
        init_spans,
        writer_batch_rows: 2_000,
        #[cfg(test)]
        fault_drop_seed_segment: false,
    };
    let report = run_soak(&opts).unwrap_or_else(|e| panic!("{e}"));
    println!("{report}");
    if let Some(p) = out_json {
        fs::write(&p, &report).expect("write out_json");
    }
}

/// Runs one soak and returns its JSON report, or the first failed check: a final-audit
/// mismatch, or a nonzero count of reader/writer/compactor errors.
fn run_soak(opts: &SoakOpts) -> Result<String, String> {
    let data_dir = opts.data_dir.clone();
    let duration_secs = opts.duration_secs;
    let clients = opts.clients;
    let init_rows = opts.init_rows;
    let init_spans = opts.init_spans;
    let writer_batch_rows = opts.writer_batch_rows;
    #[cfg(test)]
    let fault_drop_seed_segment = opts.fault_drop_seed_segment;
    #[cfg(not(test))]
    let fault_drop_seed_segment = false;

    let _ = fs::remove_dir_all(&data_dir);
    fs::create_dir_all(&data_dir).expect("create data_dir");

    let mut cfg = DbConfig::new(&data_dir);
    // Strict benchmark hygiene: query cache OFF so every single reader executes real columnar/search work!
    cfg.enable_query_cache = false;
    cfg.block_cache_bytes = 2 * 1024 * 1024 * 1024;
    let db = Arc::new(TrajectDb::open(cfg).expect("open TrajectDb"));

    // 1. Seed analytical table (`events`: init_rows across 16 segments)
    db.query(
        "CREATE TABLE events (id Int64, tenant String, region Int64, val Float64) ENGINE = MergeTree",
    )
    .expect("create events");
    let t_seed = Instant::now();
    let seg_rows = (init_rows / 16).max(1);
    let mut expected_rows = 0i64;
    let mut expected_sum_q = 0u64;
    let mut seed_tenant_cnt = [0u64; 32];
    let mut seed_tenant_sum_q = [0u64; 32];
    let mut seed_seg0 = SeedSegmentTotals {
        cnt: [0u64; 32],
        sum_q: [0u64; 32],
    };
    for seg in 0..16i64 {
        let mut nd = String::with_capacity((seg_rows as usize) * 64);
        for j in 0..seg_rows {
            let id = seg * seg_rows + j + 1;
            let t_idx = (id % 32) as usize;
            let tenant = format!("t{t_idx:02}");
            let region = id % 8;
            let q = ((id % 1000) + 1) as u64;
            let val = (q as f64) * 0.25;
            expected_rows += 1;
            expected_sum_q += q;
            seed_tenant_cnt[t_idx] += 1;
            seed_tenant_sum_q[t_idx] += q;
            if seg == 0 {
                seed_seg0.cnt[t_idx] += 1;
                seed_seg0.sum_q[t_idx] += q;
            }
            let _ = writeln!(
                nd,
                "{{\"id\":{id},\"tenant\":\"{tenant}\",\"region\":{region},\"val\":{val}}}"
            );
        }
        db.custom_tables()
            .insert_json_each_row_columnar("events", nd.as_bytes())
            .expect("seed events");
    }

    // 2. Seed spans with 128-d unit vectors + full-text payloads
    let dim = 128usize;
    let mut batch = Vec::with_capacity(500);
    for s in 1..=init_spans {
        let mut tid = [0u8; 16];
        tid[8..].copy_from_slice(&s.to_be_bytes());
        let mut sid = [0u8; 8];
        sid.copy_from_slice(&s.to_be_bytes());
        batch.push(Span {
            trace_id: TraceId(tid),
            span_id: SpanId(sid),
            name: format!("svc.op_{}", s % 8),
            kind: SpanKind::Llm,
            user_id: format!("u{}", s % 50),
            output_text: if s % 5 == 0 {
                "alien telemetry latency spike anomaly resolved in cluster".into()
            } else {
                "healthy production inference request completed normally".into()
            },
            embedding: Some(mk_unit_vec(s, dim)),
            status: SpanStatus::Ok,
            start_ns: 1_700_000_000_000_000_000u64 + s * 1_000_000,
            end_ns: 1_700_000_000_000_000_000u64 + s * 1_000_000 + 35_000,
            ..Span::default()
        });
        if batch.len() == 500 {
            db.ingest_spans(std::mem::take(&mut batch)).expect("seed spans");
        }
    }
    if !batch.is_empty() {
        db.ingest_spans(batch).expect("seed spans tail");
    }
    db.flush().expect("flush seed spans");
    eprintln!(
        "[soak] seeded {expected_rows} event rows + {init_spans} 128-d spans in {:.2}s; launching {clients} concurrent readers + 2 writers + live compactor for {duration_secs}s (query_cache=OFF)...",
        t_seed.elapsed().as_secs_f64()
    );

    let stop = Arc::new(AtomicBool::new(false));
    let ingested_event_rows = Arc::new(AtomicU64::new(0));
    let ingested_event_sum_q = Arc::new(AtomicU64::new(0)); // val * 4 exact integer sum!
    let ingested_spans_cnt = Arc::new(AtomicU64::new(0));
    // Highest span sequence number writer 2 has handed to `ingest_spans` (seeds are 1..=init_spans).
    // Published before each insert, so a span a reader sees is never above it.
    let span_seq_started = Arc::new(AtomicU64::new(init_spans));
    let compactions_cnt = Arc::new(AtomicU64::new(0));
    let errors_cnt = Arc::new(AtomicU64::new(0));

    let started_tenant_cnt: Arc<[AtomicU64; 32]> =
        Arc::new(std::array::from_fn(|t| AtomicU64::new(seed_tenant_cnt[t])));
    let started_tenant_sum_q: Arc<[AtomicU64; 32]> =
        Arc::new(std::array::from_fn(|t| AtomicU64::new(seed_tenant_sum_q[t])));
    let committed_tenant_cnt: Arc<[AtomicU64; 32]> =
        Arc::new(std::array::from_fn(|t| AtomicU64::new(seed_tenant_cnt[t])));
    let committed_tenant_sum_q: Arc<[AtomicU64; 32]> =
        Arc::new(std::array::from_fn(|t| AtomicU64::new(seed_tenant_sum_q[t])));

    let t_run_start = Instant::now();

    // Writer 1: Continuous columnar batch ingest into `events` (2,000 rows/batch)
    let db_w1 = Arc::clone(&db);
    let stop_w1 = Arc::clone(&stop);
    let rows_w1 = Arc::clone(&ingested_event_rows);
    let sumq_w1 = Arc::clone(&ingested_event_sum_q);
    let st_cnt_w1 = Arc::clone(&started_tenant_cnt);
    let st_sum_w1 = Arc::clone(&started_tenant_sum_q);
    let cm_cnt_w1 = Arc::clone(&committed_tenant_cnt);
    let cm_sum_w1 = Arc::clone(&committed_tenant_sum_q);
    let err_w1 = Arc::clone(&errors_cnt);
    let next_id_start = expected_rows + 1;
    let h_w1 = std::thread::spawn(move || {
        let mut cur_id = next_id_start;
        let batch_n = writer_batch_rows;
        while !stop_w1.load(Ordering::Acquire) {
            let mut nd = String::with_capacity((batch_n as usize) * 64);
            let mut local_q = 0u64;
            let mut batch_t_cnt = [0u64; 32];
            let mut batch_t_sum_q = [0u64; 32];
            for _ in 0..batch_n {
                let id = cur_id;
                cur_id += 1;
                let t_idx = (id % 32) as usize;
                let tenant = format!("t{t_idx:02}");
                let region = id % 8;
                let q = ((id % 1000) + 1) as u64;
                let val = (q as f64) * 0.25;
                local_q += q;
                batch_t_cnt[t_idx] += 1;
                batch_t_sum_q[t_idx] += q;
                let _ = writeln!(
                    nd,
                    "{{\"id\":{id},\"tenant\":\"{tenant}\",\"region\":{region},\"val\":{val}}}"
                );
            }
            for t in 0..32 {
                st_cnt_w1[t].fetch_add(batch_t_cnt[t], Ordering::Release);
                st_sum_w1[t].fetch_add(batch_t_sum_q[t], Ordering::Release);
            }
            match db_w1
                .custom_tables()
                .insert_json_each_row_columnar("events", nd.as_bytes())
            {
                Ok(_) => {
                    for t in 0..32 {
                        cm_cnt_w1[t].fetch_add(batch_t_cnt[t], Ordering::Release);
                        cm_sum_w1[t].fetch_add(batch_t_sum_q[t], Ordering::Release);
                    }
                    rows_w1.fetch_add(batch_n as u64, Ordering::Relaxed);
                    sumq_w1.fetch_add(local_q, Ordering::Relaxed);
                }
                Err(e) => {
                    eprintln!("[soak] writer_ct error: {e}");
                    err_w1.fetch_add(1, Ordering::Relaxed);
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    });

    // Writer 2: Continuous live spans + 128-d embeddings + periodic flush
    let db_w2 = Arc::clone(&db);
    let stop_w2 = Arc::clone(&stop);
    let spans_w2 = Arc::clone(&ingested_spans_cnt);
    let seq_hi_w2 = Arc::clone(&span_seq_started);
    let err_w2 = Arc::clone(&errors_cnt);
    let h_w2 = std::thread::spawn(move || {
        let mut seq = init_spans + 1;
        while !stop_w2.load(Ordering::Acquire) {
            let mut b = Vec::with_capacity(50);
            for _ in 0..50 {
                let s = seq;
                seq += 1;
                let mut tid = [0u8; 16];
                tid[8..].copy_from_slice(&s.to_be_bytes());
                let mut sid = [0u8; 8];
                sid.copy_from_slice(&s.to_be_bytes());
                b.push(Span {
                    trace_id: TraceId(tid),
                    span_id: SpanId(sid),
                    name: "svc.live".into(),
                    kind: SpanKind::Llm,
                    user_id: format!("u{}", s % 50),
                    output_text: "alien telemetry live concurrent stream anomaly".into(),
                    embedding: Some(mk_unit_vec(s, dim)),
                    status: SpanStatus::Ok,
                    start_ns: 1_700_000_000_000_000_000u64 + s * 1_000_000,
                    end_ns: 1_700_000_000_000_000_000u64 + s * 1_000_000 + 30_000,
                    ..Span::default()
                });
            }
            seq_hi_w2.store(seq - 1, Ordering::Release);
            if let Err(e) = db_w2.ingest_spans(b) {
                eprintln!("[soak] writer_span error: {e}");
                err_w2.fetch_add(1, Ordering::Relaxed);
            } else {
                spans_w2.fetch_add(50, Ordering::Relaxed);
            }
            if seq.is_multiple_of(500)
                && let Err(e) = db_w2.flush()
            {
                eprintln!("[soak] flush error: {e}");
                err_w2.fetch_add(1, Ordering::Relaxed);
            }
            std::thread::sleep(Duration::from_millis(40));
        }
    });

    // Compactor: Live concurrent `compact_table("events")` every 500ms!
    let db_cmp = Arc::clone(&db);
    let stop_cmp = Arc::clone(&stop);
    let cnt_cmp = Arc::clone(&compactions_cnt);
    let err_cmp = Arc::clone(&errors_cnt);
    let h_cmp = std::thread::spawn(move || {
        while !stop_cmp.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(500));
            if stop_cmp.load(Ordering::Acquire) {
                break;
            }
            match db_cmp.custom_tables().compact_table("events") {
                Ok(_) => {
                    cnt_cmp.fetch_add(1, Ordering::Relaxed);
                }
                Err(e) => {
                    eprintln!("[soak] compactor error: {e}");
                    err_cmp.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    });

    // 64 Concurrent Readers split across 3 workloads:
    // - 24 Analytical GROUP BY + SUM/COUNT readers (monotonic visibility check!)
    // - 24 Filtered Range + COUNT(DISTINCT) readers
    // - 16 Hybrid BM25 + 128-d Vector RRF readers
    let mut reader_handles = Vec::with_capacity(clients);
    let q_vec = mk_unit_vec(1, dim);
    let q_lit = Arc::new(format!(
        "[{}]",
        q_vec
            .iter()
            .map(|x| format!("{x:.5}"))
            .collect::<Vec<_>>()
            .join(",")
    ));
    for cid in 0..clients {
        let db_r = Arc::clone(&db);
        let stop_r = Arc::clone(&stop);
        let err_r = Arc::clone(&errors_cnt);
        let ql = Arc::clone(&q_lit);
        let st_cnt_r = Arc::clone(&started_tenant_cnt);
        let st_sum_r = Arc::clone(&started_tenant_sum_q);
        let cm_cnt_r = Arc::clone(&committed_tenant_cnt);
        let cm_sum_r = Arc::clone(&committed_tenant_sum_q);
        let seq_hi_r = Arc::clone(&span_seq_started);
        let kind = cid % 8; // 3 agg, 3 range_distinct, 2 hybrid_rrf => 24/24/16 at clients=64
        reader_handles.push(std::thread::spawn(move || -> (u8, Vec<f64>) {
            let mut lats = Vec::with_capacity(2048);
            if kind < 3 {
                let mut prev_cnt = [0u64; 32];
                // Fault hook (armed only from cfg(test) builds): reader 0 drops seed
                // segment 0 from its first successful snapshot.
                let mut fault = if fault_drop_seed_segment && cid == 0 {
                    Some(seed_seg0)
                } else {
                    None
                };
                // A faulted reader runs at least one query even if `stop` is already set.
                let mut must_run = fault.is_some();
                while must_run || !stop_r.load(Ordering::Acquire) {
                    must_run = false;
                    let min_cnt: [u64; 32] = std::array::from_fn(|t| cm_cnt_r[t].load(Ordering::Acquire));
                    let min_sum_q: [u64; 32] = std::array::from_fn(|t| cm_sum_r[t].load(Ordering::Acquire));
                    let t0 = Instant::now();
                    match db_r.query(
                        "SELECT tenant, COUNT(*) AS c, SUM(val) AS s FROM events GROUP BY tenant ORDER BY tenant ASC",
                    ) {
                        Ok(res) => {
                            lats.push(t0.elapsed().as_secs_f64() * 1000.0);
                            let max_cnt: [u64; 32] = std::array::from_fn(|t| st_cnt_r[t].load(Ordering::Acquire));
                            let max_sum_q: [u64; 32] = std::array::from_fn(|t| st_sum_r[t].load(Ordering::Acquire));
                            let rows = match fault.take() {
                                Some(seg) => drop_seed_segment_from_agg_snapshot(&res.rows, &seg),
                                None => res.rows,
                            };
                            for violation in check_agg_reader_snapshot(
                                &rows,
                                &mut prev_cnt,
                                &min_cnt,
                                &max_cnt,
                                &min_sum_q,
                                &max_sum_q,
                            ) {
                                eprintln!("[soak] {violation}");
                                err_r.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        Err(e) => {
                            eprintln!("[soak] agg reader error: {e}");
                            err_r.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                (0u8, lats)
            } else if kind < 6 {
                let lo = 50.0 + ((cid % 5) as f64) * 20.0;
                let sql = format!(
                    "SELECT region, COUNT(DISTINCT tenant) AS nt, AVG(val) AS av \
                     FROM events WHERE val >= {lo} GROUP BY region ORDER BY region ASC"
                );
                while !stop_r.load(Ordering::Acquire) {
                    let t0 = Instant::now();
                    match db_r.query(&sql) {
                        Ok(res) => {
                            lats.push(t0.elapsed().as_secs_f64() * 1000.0);
                            if res.rows.len() != 8 {
                                err_r.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                            for row in &res.rows {
                                let nt = match row.get(1) {
                                    Some(JsonValue::Int(x)) => *x,
                                    _ => -1,
                                };
                                let av = match row.get(2) {
                                    Some(JsonValue::Float(f)) => *f,
                                    Some(JsonValue::Int(i)) => *i as f64,
                                    _ => -1.0,
                                };
                                if nt != 4 || !(lo - 1e-6..=250.0 + 1e-6).contains(&av) {
                                    eprintln!("[soak] range invariant violation: nt={nt} av={av} lo={lo}");
                                    err_r.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                        Err(e) => {
                            eprintln!("[soak] range reader error: {e}");
                            err_r.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                (1u8, lats)
            } else {
                let sql = format!(
                    "SELECT span_id, RRF(BM25_SCORE('alien telemetry latency'), COSINE_DISTANCE(embedding, {ql})) AS rrf \
                     FROM spans ORDER BY rrf DESC LIMIT 10"
                );
                while !stop_r.load(Ordering::Acquire) {
                    let t0 = Instant::now();
                    match db_r.query(&sql) {
                        Ok(res) => {
                            lats.push(t0.elapsed().as_secs_f64() * 1000.0);
                            if res.rows.is_empty() {
                                err_r.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                            // Read after the query, like the agg readers' upper bounds.
                            let max_seq = seq_hi_r.load(Ordering::Acquire);
                            for violation in check_hybrid_rrf_snapshot(&res.rows, init_spans, max_seq) {
                                eprintln!("[soak] {violation}");
                                err_r.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        Err(e) => {
                            eprintln!("[soak] hybrid reader error: {e}");
                            err_r.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                (2u8, lats)
            }
        }));
    }

    std::thread::sleep(Duration::from_secs(duration_secs));
    stop.store(true, Ordering::Release);

    h_w1.join().expect("w1 panicked");
    h_w2.join().expect("w2 panicked");
    h_cmp.join().expect("compactor panicked");

    let mut agg_lats = Vec::new();
    let mut rng_lats = Vec::new();
    let mut rrf_lats = Vec::new();
    for h in reader_handles {
        let (k, mut v) = h.join().expect("reader panicked");
        match k {
            0 => agg_lats.append(&mut v),
            1 => rng_lats.append(&mut v),
            _ => rrf_lats.append(&mut v),
        }
    }
    let elapsed_s = t_run_start.elapsed().as_secs_f64();

    // Final exact row-count, exact quantized SUM(val * 4), per-tenant parity & span-count audit
    let final_res = db
        .query("SELECT COUNT(*) AS c, SUM(val) AS s FROM events")
        .expect("final audit query");
    let extra_rows = ingested_event_rows.load(Ordering::Relaxed) as i64;
    let extra_sum_q = ingested_event_sum_q.load(Ordering::Relaxed);
    let want_rows = expected_rows + extra_rows;
    let want_sum_q = expected_sum_q + extra_sum_q;
    let got_rows = match final_res.rows[0][0] {
        JsonValue::Int(x) => x,
        _ => panic!("expected int count"),
    };
    let got_sum = match final_res.rows[0][1] {
        JsonValue::Float(x) => x,
        JsonValue::Int(x) => x as f64,
        _ => panic!("expected float sum"),
    };

    let final_tenant_res = db
        .query("SELECT tenant, COUNT(*) AS c, SUM(val) AS s FROM events GROUP BY tenant ORDER BY tenant ASC")
        .expect("final per-tenant audit");
    if final_tenant_res.rows.len() != 32 {
        return Err(format!(
            "expected 32 tenants, got {}",
            final_tenant_res.rows.len()
        ));
    }
    let got_per_tenant = final_per_tenant_totals(&final_tenant_res.rows)
        .map_err(|e| format!("final soak audit: {e}"))?;
    let want_per_tenant: Vec<(i64, u64)> = (0..32)
        .map(|t| {
            (
                committed_tenant_cnt[t].load(Ordering::Acquire) as i64,
                committed_tenant_sum_q[t].load(Ordering::Acquire),
            )
        })
        .collect();

    let span_res = db.query("SELECT COUNT(*) AS c FROM spans").expect("final span count");
    let got_spans = match span_res.rows[0][0] {
        JsonValue::Int(x) => x as u64,
        _ => panic!("expected span count"),
    };
    let want_spans = init_spans + ingested_spans_cnt.load(Ordering::Relaxed);

    verify_soak_final_audit(
        got_rows,
        got_sum,
        &got_per_tenant,
        got_spans,
        want_rows,
        want_sum_q,
        &want_per_tenant,
        want_spans,
    )
    .map_err(|e| format!("final soak audit: {e}"))?;

    let total_errors = errors_cnt.load(Ordering::Relaxed);
    if total_errors != 0 {
        return Err(format!("soak had {total_errors} errors!"));
    }

    agg_lats.sort_by(f64::total_cmp);
    rng_lats.sort_by(f64::total_cmp);
    rrf_lats.sort_by(f64::total_cmp);
    let mut all_lats = Vec::with_capacity(agg_lats.len() + rng_lats.len() + rrf_lats.len());
    all_lats.extend_from_slice(&agg_lats);
    all_lats.extend_from_slice(&rng_lats);
    all_lats.extend_from_slice(&rrf_lats);
    all_lats.sort_by(f64::total_cmp);

    let total_q = all_lats.len();
    let qps = (total_q as f64) / elapsed_s;
    let report = format!(
        "{{\n\
         \x20 \"clients\": {clients},\n\
         \x20 \"duration_s\": {elapsed_s:.3},\n\
         \x20 \"query_cache\": false,\n\
         \x20 \"errors\": {total_errors},\n\
         \x20 \"exact_consistency_verified\": true,\n\
         \x20 \"final_event_rows\": {got_rows},\n\
         \x20 \"ingested_event_rows\": {extra_rows},\n\
         \x20 \"ingested_spans\": {},\n\
         \x20 \"live_compactions\": {},\n\
         \x20 \"total_queries\": {total_q},\n\
         \x20 \"total_qps\": {qps:.1},\n\
         \x20 \"all_p50_ms\": {:.3},\n\
         \x20 \"all_p95_ms\": {:.3},\n\
         \x20 \"all_p99_ms\": {:.3},\n\
         \x20 \"agg_queries\": {},\n\
         \x20 \"agg_p50_ms\": {:.3},\n\
         \x20 \"agg_p95_ms\": {:.3},\n\
         \x20 \"agg_p99_ms\": {:.3},\n\
         \x20 \"range_distinct_queries\": {},\n\
         \x20 \"range_distinct_p50_ms\": {:.3},\n\
         \x20 \"range_distinct_p95_ms\": {:.3},\n\
         \x20 \"range_distinct_p99_ms\": {:.3},\n\
         \x20 \"hybrid_rrf_queries\": {},\n\
         \x20 \"hybrid_rrf_p50_ms\": {:.3},\n\
         \x20 \"hybrid_rrf_p95_ms\": {:.3},\n\
         \x20 \"hybrid_rrf_p99_ms\": {:.3}\n\
         }}\n",
        ingested_spans_cnt.load(Ordering::Relaxed),
        compactions_cnt.load(Ordering::Relaxed),
        percentile(&all_lats, 0.50),
        percentile(&all_lats, 0.95),
        percentile(&all_lats, 0.99),
        agg_lats.len(),
        percentile(&agg_lats, 0.50),
        percentile(&agg_lats, 0.95),
        percentile(&agg_lats, 0.99),
        rng_lats.len(),
        percentile(&rng_lats, 0.50),
        percentile(&rng_lats, 0.95),
        percentile(&rng_lats, 0.99),
        rrf_lats.len(),
        percentile(&rrf_lats, 0.50),
        percentile(&rrf_lats, 0.95),
        percentile(&rrf_lats, 0.99),
    );
    let _ = fs::remove_dir_all(&data_dir);
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tra137_soak_final_audit_catches_exact_quantized_sum_and_tenant_faults() {
        let want_t = vec![(100, 1000u64); 32];
        verify_soak_final_audit(3200, 8000.0, &want_t, 500, 3200, 32000, &want_t, 500).unwrap();

        // Dropped row
        assert!(
            verify_soak_final_audit(3199, 8000.0, &want_t, 500, 3200, 32000, &want_t, 500).is_err()
        );
        // Quantized 1-quarter-unit (0.25) sum drift fails (no 1e-9 float fuzz!)
        assert!(
            verify_soak_final_audit(3200, 7999.75, &want_t, 500, 3200, 32000, &want_t, 500)
                .is_err()
        );
        // Same global sum, swapped per-tenant sum fails
        let mut swapped_t = want_t.clone();
        swapped_t[0].1 += 1;
        swapped_t[1].1 -= 1;
        assert!(
            verify_soak_final_audit(3200, 8000.0, &swapped_t, 500, 3200, 32000, &want_t, 500)
                .is_err()
        );
        // Dropped span
        assert!(
            verify_soak_final_audit(3200, 8000.0, &want_t, 499, 3200, 32000, &want_t, 500).is_err()
        );
    }

    /// 32 agg rows where tenant `t` has `cnt[t]` rows summing to `sum_q[t] / 4`.
    fn tra137_agg_rows(cnt: &[u64; 32], sum_q: &[u64; 32]) -> Vec<Vec<JsonValue>> {
        (0..32usize)
            .map(|t| {
                vec![
                    JsonValue::String(format!("t{t:02}")),
                    JsonValue::Int(cnt[t] as i64),
                    JsonValue::Float(sum_q[t] as f64 * 0.25),
                ]
            })
            .collect()
    }

    #[test]
    fn tra137_agg_reader_check_enforces_per_tenant_bounds_and_monotonicity() {
        let min_cnt = [100u64; 32];
        let max_cnt = [110u64; 32];
        let min_sum_q = [1000u64; 32];
        let max_sum_q = [1100u64; 32];
        let ok_cnt = [105u64; 32];
        let ok_sum_q = [1050u64; 32];
        let mut prev = [0u64; 32];

        let ok_rows = tra137_agg_rows(&ok_cnt, &ok_sum_q);
        assert!(
            check_agg_reader_snapshot(&ok_rows, &mut prev, &min_cnt, &max_cnt, &min_sum_q, &max_sum_q)
                .is_empty()
        );
        assert_eq!(prev, ok_cnt);

        // One tenant below the committed count (a missing segment).
        let mut low = ok_cnt;
        low[7] = 99;
        let mut prev = [0u64; 32];
        let v = check_agg_reader_snapshot(
            &tra137_agg_rows(&low, &ok_sum_q),
            &mut prev,
            &min_cnt,
            &max_cnt,
            &min_sum_q,
            &max_sum_q,
        );
        assert_eq!(v.len(), 1);
        assert!(v[0].starts_with("tenant 7 "), "{v:?}");

        // One tenant above the started count (a phantom row).
        let mut high = ok_cnt;
        high[3] = 111;
        let mut prev = [0u64; 32];
        assert_eq!(
            check_agg_reader_snapshot(
                &tra137_agg_rows(&high, &ok_sum_q),
                &mut prev,
                &min_cnt,
                &max_cnt,
                &min_sum_q,
                &max_sum_q,
            )
            .len(),
            1
        );

        // One tenant's sum outside its bounds while its count is in range.
        let mut bad_sum = ok_sum_q;
        bad_sum[0] = 999;
        let mut prev = [0u64; 32];
        assert_eq!(
            check_agg_reader_snapshot(
                &tra137_agg_rows(&ok_cnt, &bad_sum),
                &mut prev,
                &min_cnt,
                &max_cnt,
                &min_sum_q,
                &max_sum_q,
            )
            .len(),
            1
        );

        // Per-tenant monotonicity: a tenant's count may not go below this reader's last read,
        // even when it is still inside the writer bounds.
        let mut prev = [108u64; 32];
        let v = check_agg_reader_snapshot(&ok_rows, &mut prev, &min_cnt, &max_cnt, &min_sum_q, &max_sum_q);
        assert_eq!(v.len(), 32);

        // Rows out of tenant order fail even when the totals are equal.
        let mut swapped = ok_rows.clone();
        swapped.swap(0, 1);
        let mut prev = [0u64; 32];
        assert_eq!(
            check_agg_reader_snapshot(&swapped, &mut prev, &min_cnt, &max_cnt, &min_sum_q, &max_sum_q)
                .len(),
            2
        );

        // A missing tenant row fails.
        let mut prev = [0u64; 32];
        assert_eq!(
            check_agg_reader_snapshot(
                &ok_rows[..31],
                &mut prev,
                &min_cnt,
                &max_cnt,
                &min_sum_q,
                &max_sum_q,
            )
            .len(),
            1
        );
    }

    #[test]
    fn tra137_drop_seed_segment_fault_removes_that_segments_rows() {
        let seg = SeedSegmentTotals {
            cnt: [3u64; 32],
            sum_q: [12u64; 32],
        };
        let rows = tra137_agg_rows(&[10u64; 32], &[40u64; 32]);
        let faulted = drop_seed_segment_from_agg_snapshot(&rows, &seg);
        assert_eq!(faulted.len(), 32);
        for (t, row) in faulted.iter().enumerate() {
            assert_eq!(row[0], JsonValue::String(format!("t{t:02}")));
            assert_eq!(row[1], JsonValue::Int(7));
            assert_eq!(row[2], JsonValue::Float(7.0));
        }
    }

    /// 4*SUM must be a whole number exactly. Each drift below is under the 1e-6 tolerance the
    /// checks used to allow, so each case passed before and must fail now.
    #[test]
    fn tra137_quantized_sums_admit_no_fractional_drift() {
        assert_eq!(exact_sum_q(8000.0), Some(32_000));
        assert_eq!(exact_sum_q(0.25), Some(1));
        assert_eq!(exact_sum_q(0.0), Some(0));
        assert_eq!(exact_sum_q(8000.0 + 1e-7), None);
        assert_eq!(exact_sum_q(0.25 + 1e-9), None);
        assert_eq!(exact_sum_q(-0.25), None);
        assert_eq!(exact_sum_q(f64::NAN), None);
        assert_eq!(exact_sum_q(f64::INFINITY), None);

        // Final audit, global SUM.
        let want_t = vec![(100, 1000u64); 32];
        let err = verify_soak_final_audit(3200, 8000.0 + 1e-7, &want_t, 500, 3200, 32000, &want_t, 500)
            .unwrap_err();
        assert!(err.starts_with("FINAL SUM QUANTIZATION DRIFT"), "{err}");

        // Final audit, per-tenant SUM.
        let mut rows = tra137_agg_rows(&[100u64; 32], &[1000u64; 32]);
        assert_eq!(final_per_tenant_totals(&rows).unwrap(), want_t);
        rows[5][2] = JsonValue::Float(250.0 + 1e-8);
        let err = final_per_tenant_totals(&rows).unwrap_err();
        assert!(err.contains("QUANTIZATION DRIFT: tenant row 5 "), "{err}");

        // Concurrent agg check: the same drift on one tenant is one violation.
        let mut prev = [0u64; 32];
        let v = check_agg_reader_snapshot(&rows, &mut prev, &[100; 32], &[100; 32], &[1000; 32], &[1000; 32]);
        assert_eq!(v.len(), 1, "{v:?}");
        assert!(v[0].starts_with("tenant 5 "), "{v:?}");
    }

    /// Hybrid rows `(seq, rrf)` as the reader query returns them: 16-hex span ids, then the score.
    fn tra137_hybrid_rows(rows: &[(u64, f64)]) -> Vec<Vec<JsonValue>> {
        rows.iter()
            .map(|&(seq, rrf)| vec![JsonValue::String(format!("{seq:016x}")), JsonValue::Float(rrf)])
            .collect()
    }

    /// RRF with k = 60 and unit weights, as the engine scores it.
    fn tra137_rrf(bm25_rank: Option<u32>, vector_rank: Option<u32>) -> f64 {
        bm25_rank.map_or(0.0, |r| 1.0 / (HYBRID_RRF_K + f64::from(r)))
            + vector_rank.map_or(0.0, |r| 1.0 / (HYBRID_RRF_K + f64::from(r)))
    }

    /// Sorts rows by score, highest first, as `ORDER BY rrf DESC` returns them.
    fn tra137_sorted(mut rows: Vec<(u64, f64)>) -> Vec<(u64, f64)> {
        rows.sort_by(|a, b| b.1.total_cmp(&a.1));
        rows
    }

    #[test]
    fn tra137_hybrid_reader_check_enforces_generator_derived_values() {
        // A consistent top 10 over 500 seeds with live spans up to seq 600: seeds 5, 10, ...
        // and live span 505 match BM25, span 1 is the query vector, seed 2 matches only by vector.
        let good = tra137_sorted(vec![
            (20, tra137_rrf(Some(4), Some(2))),
            (505, tra137_rrf(Some(7), Some(3))),
            (10, tra137_rrf(Some(2), Some(9))),
            (5, tra137_rrf(Some(1), Some(40))),
            (1, tra137_rrf(None, Some(1))),
            (2, tra137_rrf(None, Some(2))),
            (15, tra137_rrf(Some(3), None)),
            (25, tra137_rrf(Some(5), None)),
            (30, tra137_rrf(Some(6), None)),
            (35, tra137_rrf(Some(8), None)),
        ]);
        let check = |rows: &[(u64, f64)]| check_hybrid_rrf_snapshot(&tra137_hybrid_rows(rows), 500, 600);
        assert!(check(&good).is_empty(), "{:?}", check(&good));

        // Shape alone is not enough: 9 rows when 500 spans are seeded.
        assert_eq!(check(&good[..9]).len(), 1);

        // Span 1 scored as if it also had a BM25 match.
        let mut bad = good.clone();
        for row in &mut bad {
            if row.0 == 1 {
                row.1 = tra137_rrf(Some(9), Some(1));
            }
        }
        let v = check(&tra137_sorted(bad));
        assert_eq!(v.len(), 1, "{v:?}");
        assert!(v[0].contains("span 1 (the query vector)"), "{v:?}");

        // Seed 2 holds none of the query terms but scored above 1/(k+1).
        let mut bad = good.clone();
        for row in &mut bad {
            if row.0 == 2 {
                row.1 = tra137_rrf(Some(10), Some(2));
            }
        }
        let v = check(&tra137_sorted(bad));
        assert_eq!(v.len(), 1, "{v:?}");
        assert!(v[0].contains("seed without query terms"), "{v:?}");

        // A span id no writer had started, and one that is no span id at all.
        for seq in [0, 601] {
            let mut bad = good.clone();
            bad[9].0 = seq;
            let v = check(&bad);
            assert_eq!(v.len(), 1, "{v:?}");
            assert!(v[0].contains("not a generated span"), "{v:?}");
        }
        let mut rows = tra137_hybrid_rows(&good);
        rows[9][0] = JsonValue::String("not-a-span-id!!!".into());
        assert_eq!(check_hybrid_rrf_snapshot(&rows, 500, 600).len(), 1);

        // The same span twice.
        let mut bad = good.clone();
        bad[9].0 = bad[8].0;
        let v = check(&bad);
        assert_eq!(v.len(), 1, "{v:?}");
        assert!(v[0].contains("duplicate span"), "{v:?}");

        // Last row below 1/(k+10), first row below 1/(k+1), and a non-finite score.
        let mut bad = good.clone();
        bad[9].1 = 1.0 / (HYBRID_RRF_K + 11.0);
        assert_eq!(check(&bad).len(), 1);
        // Row i scores exactly its floor 1/(k+1+i), except row 0, which scores 1/(k+2).
        let low_top: Vec<(u64, f64)> = (0..10u32)
            .map(|i| (u64::from(i + 1) * 5, 1.0 / (HYBRID_RRF_K + 1.0 + f64::from(i.max(1)))))
            .collect();
        let v = check(&low_top);
        assert_eq!(v.len(), 1, "{v:?}");
        assert!(v[0].starts_with("hybrid row 0 "), "{v:?}");
        let mut bad = good.clone();
        bad[9].1 = f64::NAN;
        assert_eq!(check(&bad).len(), 1);

        // Out of order.
        let mut bad = good.clone();
        bad.swap(0, 1);
        assert!(!check(&bad).is_empty());

        // With fewer seeds than the limit, fewer rows and no lower bound past row 0 are expected.
        let few: [(u64, f64); 3] =
            [(1, tra137_rrf(None, Some(1))), (2, tra137_rrf(None, Some(2))), (3, tra137_rrf(None, Some(3)))];
        assert!(check_hybrid_rrf_snapshot(&tra137_hybrid_rows(&few), 3, 3).is_empty());
    }

    fn tra137_soak_opts(tag: &str, fault_drop_seed_segment: bool) -> SoakOpts {
        SoakOpts {
            data_dir: std::env::temp_dir()
                .join(format!("tra137_soak_{tag}_{}", std::process::id())),
            duration_secs: 1,
            clients: 8,
            init_rows: 64_000,
            init_spans: 500,
            writer_batch_rows: 32,
            fault_drop_seed_segment,
        }
    }

    /// Acceptance: the soak passes with 0 errors without the fault, and
    /// fails when one agg reader's snapshot is missing one seed segment.
    ///
    /// Seed segment 0 holds ids 1..=4,000, so 125 rows per tenant. With 32-row writer
    /// batches the writer adds 1 row per tenant per batch, and each batch is followed by
    /// a 50 ms sleep. The faulted count can only stay inside the reader's
    /// [committed-before, started-after] bounds if more than 125 batches (over 6 s of
    /// writing) land during that one query, so the fault is always detected.
    #[test]
    fn tra137_soak_fails_when_one_reader_snapshot_misses_a_segment() {
        let clean = tra137_soak_opts("clean", false);
        let res = run_soak(&clean);
        let _ = fs::remove_dir_all(&clean.data_dir);
        let report = res.expect("soak without the fault must pass");
        assert!(report.contains("\"errors\": 0"), "{report}");

        let faulted = tra137_soak_opts("fault", true);
        let res = run_soak(&faulted);
        let _ = fs::remove_dir_all(&faulted.data_dir);
        let err = res.expect_err("soak must fail when one reader snapshot misses a segment");
        assert!(err.starts_with("soak had "), "unexpected failure: {err}");
    }
}
