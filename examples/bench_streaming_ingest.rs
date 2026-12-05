//! Multi-Writer Concurrent Streaming Ingest + Concurrent Analytical Query Benchmark.
//!
//! Exercises a real `TrajectDb` backed by `StripedSpanMemTable`, WAL Group Commit,
//! Merkle-DAG prefix deduplication, and background `.tseg` segment flushing under
//! `N` concurrent writer threads (`--writers 1,4,8,16,32`, default `16`) streaming
//! multi-turn LLM + robotics spans while `4` concurrent reader threads continuously run
//! `SELECT count(), avg(duration_ms) FROM spans` against live data.
//!
//! Example:
//!   `cargo run --locked --release --example bench_streaming_ingest -- --writers 8 --batches 200 --batch-size 100`
//!   `cargo run --locked --release --example bench_streaming_ingest -- --writers 1,4,8,16,32 --batches 100 --batch-size 100`

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Instant;

use trajectdb::codec::json::JsonValue;
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::storage::wal::SyncMode;
use trajectdb::{DbConfig, TrajectDb};

const MODELS: [&str; 4] = [
    "claude-sonnet-4",
    "claude-opus-4",
    "gpt-4o",
    "gemini-2.5-pro",
];
const PROVIDERS: [&str; 4] = ["anthropic", "anthropic", "openai", "google"];
const EMBODIMENTS: [&str; 4] = ["arm-ur5e-01", "arm-franka-02", "quadruped-b2-03", "humanoid-g1-04"];
const ROBOT_ACTIONS: [&str; 4] = ["grasp_object", "move_cartesian", "release_gripper", "navigate_waypoint"];

struct BenchConfig {
    writer_counts: Vec<usize>,
    batches_per_writer: usize,
    batch_size: usize,
    readers: usize,
    flush_rows: usize,
    sync_mode: SyncMode,
    sync_label: String,
}

fn parse_args() -> BenchConfig {
    let mut writer_counts = vec![16usize];
    let mut batches_per_writer = 200usize;
    let mut batch_size = 100usize;
    let mut readers = 4usize;
    let mut flush_rows = 32_768usize;
    let mut sync_mode = SyncMode::EveryN(1_024);
    let mut sync_label = "everyn(1024)".to_string();

    let args: Vec<String> = env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--writers" if i + 1 < args.len() => {
                i += 1;
                let parsed: Vec<usize> = args[i]
                    .split(',')
                    .filter_map(|s| s.trim().parse::<usize>().ok())
                    .filter(|&n| n > 0)
                    .collect();
                if !parsed.is_empty() {
                    writer_counts = parsed;
                }
            }
            "--batches" if i + 1 < args.len() => {
                i += 1;
                if let Ok(v) = args[i].parse::<usize>() {
                    batches_per_writer = v.max(1);
                }
            }
            "--batch-size" if i + 1 < args.len() => {
                i += 1;
                if let Ok(v) = args[i].parse::<usize>() {
                    batch_size = v.max(1);
                }
            }
            "--readers" if i + 1 < args.len() => {
                i += 1;
                if let Ok(v) = args[i].parse::<usize>() {
                    readers = v;
                }
            }
            "--flush-rows" if i + 1 < args.len() => {
                i += 1;
                if let Ok(v) = args[i].parse::<usize>() {
                    flush_rows = v.max(128);
                }
            }
            "--sync-mode" if i + 1 < args.len() => {
                i += 1;
                match args[i].to_ascii_lowercase().as_str() {
                    "buffered" => {
                        sync_mode = SyncMode::Buffered;
                        sync_label = "buffered".to_string();
                    }
                    "always" => {
                        sync_mode = SyncMode::Always;
                        sync_label = "always".to_string();
                    }
                    "everyn" | "everyn1024" => {
                        sync_mode = SyncMode::EveryN(1_024);
                        sync_label = "everyn(1024)".to_string();
                    }
                    "everyn64" => {
                        sync_mode = SyncMode::EveryN(64);
                        sync_label = "everyn(64)".to_string();
                    }
                    other => {
                        if let Ok(n) = other.parse::<u64>() {
                            sync_mode = SyncMode::EveryN(n.max(1));
                            sync_label = format!("everyn({})", n.max(1));
                        }
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }

    BenchConfig {
        writer_counts,
        batches_per_writer,
        batch_size,
        readers,
        flush_rows,
        sync_mode,
        sync_label,
    }
}

fn deterministic_trace_id(writer_id: usize, trace_seq: u64) -> TraceId {
    let mut b = [0u8; 16];
    b[0..8].copy_from_slice(&((writer_id as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15)).to_be_bytes());
    b[8..16].copy_from_slice(&(trace_seq.wrapping_add(1)).to_be_bytes());
    TraceId(b)
}

fn deterministic_span_id(global_seq: u64) -> SpanId {
    let mut z = global_seq.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    if z == 0 {
        z = 1;
    }
    SpanId(z.to_be_bytes())
}

/// Build a realistic mixed batch of multi-turn LLM + robotics control spans.
fn build_mixed_span_batch(
    writer_id: usize,
    batch_idx: usize,
    batch_size: usize,
    base_ts_ns: u64,
) -> Vec<Span> {
    let mut out = Vec::with_capacity(batch_size);
    let traces_per_batch = (batch_size / 4).max(1);
    let system_prompt = format!(
        "You are an autonomous multi-agent coding and robotics planner (fleet shard {}). Follow safety constraints strictly.",
        writer_id % 4
    );

    for i in 0..batch_size {
        let local_trace = i / 4;
        let step = (i % 4) as u32;
        let trace_seq = (batch_idx * traces_per_batch + local_trace) as u64;
        let global_seq = ((writer_id as u64) << 40)
            | ((batch_idx as u64) << 20)
            | (i as u64 + 1);
        let tid = deterministic_trace_id(writer_id, trace_seq);
        let sid = deterministic_span_id(global_seq);
        let start_ns = base_ts_ns + (batch_idx as u64) * 5_000_000 + (i as u64) * 200_000;
        let duration_ns = 12_000_000 + ((global_seq % 85) * 1_000_000);
        let end_ns = start_ns + duration_ns;

        let mut attrs = BTreeMap::new();
        attrs.insert(
            "project_id".into(),
            JsonValue::String(format!("proj_{:02}", (writer_id + local_trace) % 16)),
        );
        attrs.insert("environment".into(), JsonValue::String("production".into()));

        if i % 2 == 0 {
            // Multi-turn LLM reasoning span sharing common system/prefix turns across steps.
            let m_idx = (writer_id + i) % MODELS.len();
            let mut msgs = Vec::with_capacity(step as usize + 2);
            msgs.push(ChatMessage::new("system", system_prompt.clone()));
            for turn in 0..=step {
                msgs.push(ChatMessage::new(
                    "user",
                    format!("Turn {turn}: evaluate trajectory step {trace_seq} with joint state telemetry."),
                ));
            }
            attrs.insert("ttft_ms".into(), JsonValue::Float(18.5 + (i % 25) as f64));
            out.push(Span {
                trace_id: tid,
                span_id: sid,
                session_id: format!("sess_{writer_id}_{}", batch_idx / 4),
                conversation_id: format!("conv_{writer_id}_{}", batch_idx / 4),
                user_id: format!("user_{:03}", (writer_id * 17 + i) % 256),
                agent_name: format!("llm_planner_{}", writer_id % 4),
                agent_version: "1.5.0".into(),
                name: format!("chat {}", MODELS[m_idx]),
                operation_name: "chat".into(),
                kind: SpanKind::Llm,
                provider: PROVIDERS[m_idx].into(),
                model: MODELS[m_idx].into(),
                start_ns,
                end_ns,
                status: if i % 37 == 0 {
                    SpanStatus::Error
                } else {
                    SpanStatus::Ok
                },
                status_message: if i % 37 == 0 {
                    "rate_limit_retry".into()
                } else {
                    String::new()
                },
                input_tokens: 600 + (step as u64) * 180,
                output_tokens: 96 + (i % 64) as u64,
                cache_read_tokens: if step > 0 { 450 } else { 0 },
                step_index: step,
                input_messages: msgs,
                output_text: format!(
                    "Planned control delta for episode {trace_seq} turn {step}: target_pose=[0.42, -0.18, 0.71]."
                ),
                attributes: attrs,
                ..Span::default()
            });
        } else {
            // Robotics control/tool execution span with embodiment & rollout metadata.
            let e_idx = (writer_id + i) % EMBODIMENTS.len();
            let a_idx = (batch_idx + i) % ROBOT_ACTIONS.len();
            attrs.insert("control_hz".into(), JsonValue::Int(50));
            attrs.insert("joint_torque_nm".into(), JsonValue::Float(4.2 + (i % 10) as f64 * 0.3));
            out.push(Span {
                trace_id: tid,
                span_id: sid,
                session_id: format!("ep_{writer_id}_{}", batch_idx / 4),
                user_id: format!("operator_{:02}", writer_id % 8),
                agent_name: "robotics_policy_controller".into(),
                agent_version: "1.5.0".into(),
                generation_id: "policy_gen_42".into(),
                rollout_group_id: format!("rollout_{writer_id}_{batch_idx}"),
                embodiment_id: EMBODIMENTS[e_idx].into(),
                name: format!("robot.{}", ROBOT_ACTIONS[a_idx]),
                operation_name: "execute_tool".into(),
                kind: SpanKind::Tool,
                start_ns,
                end_ns,
                status: SpanStatus::Ok,
                step_index: step,
                tool_name: ROBOT_ACTIONS[a_idx].into(),
                tool_args: format!(
                    r#"{{"embodiment":"{}","xyz":[0.42,-0.18,0.71],"force_n":12.5}}"#,
                    EMBODIMENTS[e_idx]
                ),
                tool_result: r#"{"reached":true,"residual_mm":0.31}"#.into(),
                attributes: attrs,
                ..Span::default()
            });
        }
    }
    out
}

fn percentile_ms(sorted_us: &[u64], pct: f64) -> f64 {
    if sorted_us.is_empty() {
        return 0.0;
    }
    let idx = (((sorted_us.len() - 1) as f64) * pct).round() as usize;
    sorted_us[idx.min(sorted_us.len() - 1)] as f64 / 1_000.0
}

/// Sample current process resident set size (RSS) in KiB without external crates or `unsafe`.
fn sample_rss_kib() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmHWM:").or_else(|| line.strip_prefix("VmRSS:"))
                    && let Some(kib) = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok())
                {
                    return kib;
                }
            }
        }
    }
    let pid = std::process::id().to_string();
    std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &pid])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

fn run_single_benchmark(writers: usize, cfg: &BenchConfig) {
    let dir: PathBuf = env::temp_dir().join(format!(
        "trajectdb_bench_streaming_{}_{}_{}",
        writers,
        std::process::id(),
        now_unix_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);

    let mut db_cfg = DbConfig::new(&dir);
    db_cfg.wal_sync_mode = cfg.sync_mode;
    db_cfg.span_memtable_flush_rows = cfg.flush_rows;
    db_cfg.async_secondary_indexing = true;
    let db = TrajectDb::open(db_cfg).expect("open TrajectDb");

    let expected_spans = (writers * cfg.batches_per_writer * cfg.batch_size) as u64;
    let base_ts_ns = now_unix_nanos();
    let writers_done = Arc::new(AtomicBool::new(false));
    let write_errors = Arc::new(AtomicUsize::new(0));
    let read_errors = Arc::new(AtomicUsize::new(0));
    let total_queries = Arc::new(AtomicU64::new(0));
    let peak_rss_kib = Arc::new(AtomicU64::new(sample_rss_kib()));
    let barrier = Arc::new(Barrier::new(writers + cfg.readers + 1));

    let mut writer_handles = Vec::with_capacity(writers);
    for w in 0..writers {
        let db_w = db.clone();
        let bar = Arc::clone(&barrier);
        let errs = Arc::clone(&write_errors);
        let peak = Arc::clone(&peak_rss_kib);
        let batches_per_writer = cfg.batches_per_writer;
        let batch_size = cfg.batch_size;
        writer_handles.push(thread::spawn(move || {
            let mut lats_us = Vec::with_capacity(batches_per_writer);
            bar.wait();
            for b_idx in 0..batches_per_writer {
                let batch = build_mixed_span_batch(w, b_idx, batch_size, base_ts_ns);
                let t0 = Instant::now();
                match db_w.ingest_spans(batch) {
                    Ok(ids) => {
                        if ids.is_empty() {
                            errs.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Err(e) => {
                        eprintln!("[writer {w}] ingest error on batch {b_idx}: {e}");
                        errs.fetch_add(1, Ordering::Relaxed);
                    }
                }
                lats_us.push(t0.elapsed().as_micros() as u64);
                if w == 0 && b_idx % 25 == 0 {
                    peak.fetch_max(sample_rss_kib(), Ordering::Relaxed);
                }
            }
            lats_us
        }));
    }

    let mut reader_handles = Vec::with_capacity(cfg.readers);
    for r in 0..cfg.readers {
        let db_r = db.clone();
        let bar = Arc::clone(&barrier);
        let done = Arc::clone(&writers_done);
        let r_errs = Arc::clone(&read_errors);
        let q_cnt = Arc::clone(&total_queries);
        reader_handles.push(thread::spawn(move || {
            let mut lats_us = Vec::with_capacity(1_024);
            let mut last_seen_count = 0i64;
            bar.wait();
            while !done.load(Ordering::Acquire) {
                let t0 = Instant::now();
                match db_r.query("SELECT count(), avg(duration_ms) FROM spans") {
                    Ok(res) => {
                        if let Some(row) = res.rows.first()
                            && let Some(JsonValue::Int(cnt)) = row.first()
                        {
                            if *cnt < last_seen_count {
                                eprintln!(
                                    "[reader {r}] non-monotonic span count: {cnt} < {last_seen_count}"
                                );
                                r_errs.fetch_add(1, Ordering::Relaxed);
                            }
                            last_seen_count = *cnt;
                        }
                    }
                    Err(e) => {
                        eprintln!("[reader {r}] query error: {e}");
                        r_errs.fetch_add(1, Ordering::Relaxed);
                    }
                }
                lats_us.push(t0.elapsed().as_micros() as u64);
                q_cnt.fetch_add(1, Ordering::Relaxed);
            }
            lats_us
        }));
    }

    barrier.wait();
    let wall_start = Instant::now();

    let mut all_write_lats_us = Vec::with_capacity(writers * cfg.batches_per_writer);
    for h in writer_handles {
        let lats = h.join().expect("writer thread panicked");
        all_write_lats_us.extend(lats);
    }
    let ingest_elapsed = wall_start.elapsed();
    writers_done.store(true, Ordering::Release);

    let mut all_read_lats_us = Vec::new();
    for h in reader_handles {
        let lats = h.join().expect("reader thread panicked");
        all_read_lats_us.extend(lats);
    }
    peak_rss_kib.fetch_max(sample_rss_kib(), Ordering::Relaxed);

    // 1. Live read-your-own-writes exact count check BEFORE explicit flush!
    let live_res = db
        .query("SELECT count(), avg(duration_ms) FROM spans")
        .expect("live final count query");
    let live_count = live_res
        .rows
        .first()
        .and_then(|r| r.first())
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let live_avg_ms = live_res
        .rows
        .first()
        .and_then(|r| r.get(1))
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);

    // 2. Durable flush + exact count check AFTER flush!
    db.flush().expect("final flush");
    let flushed_res = db
        .query("SELECT count(), avg(duration_ms) FROM spans")
        .expect("post-flush final count query");
    let flushed_count = flushed_res
        .rows
        .first()
        .and_then(|r| r.first())
        .and_then(|v| v.as_u64())
        .unwrap_or(0);

    let w_errs = write_errors.load(Ordering::Relaxed);
    let r_errs = read_errors.load(Ordering::Relaxed);
    let (gc_batches, gc_writers) = db.group_commit_stats();

    all_write_lats_us.sort_unstable();
    all_read_lats_us.sort_unstable();
    let spans_per_sec = expected_spans as f64 / ingest_elapsed.as_secs_f64().max(1e-9);
    let write_p50_ms = percentile_ms(&all_write_lats_us, 0.50);
    let write_p95_ms = percentile_ms(&all_write_lats_us, 0.95);
    let read_p50_ms = percentile_ms(&all_read_lats_us, 0.50);
    let read_p95_ms = percentile_ms(&all_read_lats_us, 0.95);
    let peak_rss_mib = peak_rss_kib.load(Ordering::Relaxed) as f64 / 1024.0;
    let queries_run = total_queries.load(Ordering::Relaxed);

    println!(
        "writers={writers:>2} | readers={} | spans={expected_spans:>7} | elapsed={:>6.3}s | throughput={:>10.0} spans/s | write_p50={:>6.2}ms write_p95={:>6.2}ms | query_p50={:>6.2}ms query_p95={:>6.2}ms (n={queries_run}) | gc_coalesce={:.2}x | peak_rss={:.1} MiB | live_cnt={live_count} flushed_cnt={flushed_count} avg_dur={live_avg_ms:.2}ms | errors={}",
        cfg.readers,
        ingest_elapsed.as_secs_f64(),
        spans_per_sec,
        write_p50_ms,
        write_p95_ms,
        read_p50_ms,
        read_p95_ms,
        gc_writers as f64 / gc_batches.max(1) as f64,
        peak_rss_mib,
        w_errs + r_errs,
    );

    assert_eq!(w_errs, 0, "expected 0 write errors");
    assert_eq!(r_errs, 0, "expected 0 concurrent query errors");
    assert_eq!(
        live_count, expected_spans,
        "LOST SPANS before flush: expected {expected_spans}, got {live_count}"
    );
    assert_eq!(
        flushed_count, expected_spans,
        "LOST SPANS after flush: expected {expected_spans}, got {flushed_count}"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

fn main() {
    let cfg = parse_args();
    println!(
        "=== TrajectDB Striped Streaming Ingest + Concurrent Query Benchmark ===\n\
         sync_mode={} | flush_rows={} | batches/writer={} | batch_size={} | readers={}",
        cfg.sync_label, cfg.flush_rows, cfg.batches_per_writer, cfg.batch_size, cfg.readers
    );
    for &w in &cfg.writer_counts {
        run_single_benchmark(w, &cfg);
    }
    println!("ALL VERIFICATION CHECKS PASSED (0 lost spans, 0 errors).");
}
