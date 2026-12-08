//! Reproducible Release Benchmark for Track 7 (TrajectDB v1.9.0):
//! Sub-Millisecond Streaming Continuous Alerts & Live Guardrail Engine (`CREATE CONTINUOUS ALERT`).
//!
//! Evaluates `1,000,000` streaming telemetry events across 10 active production rules
//! (`CUSUM` x2, `StreamingPsi` x2, `RollingMadOutlier` x2, `PiiSecretLeak`, `KvCacheCliff`,
//! `SafetyTrigger::TimeToCollision`, `MetricThreshold`), measuring:
//! 1. Zero-rule global fast-path overhead (`~0 ns`).
//! 2. Zero-rule tenant isolation fast-path overhead (`tenant_no_rules` alongside 10 active rules).
//! 3. `1,000,000` inline single-event evaluations (`evaluate_event`) — throughput (`events/sec`)
//!    and exact P50 / P95 / P99 / P99.9 per-event latency (`ns`/`µs`, verifying `< 50 µs` budget!).
//! 4. `1,000,000` batched evaluations (`evaluate_batch`, batch=256) across 10 active rules.
//! 5. `1,000,000` events across 16 concurrent writer threads (simulating 16-stripe ingest hot path).
//!
//! Run:
//!   `cargo run --locked --release --example bench_streaming_alerts`

use std::hint::black_box;
use std::sync::Arc;
use std::thread;
use std::time::Instant;

use trajectdb::model::ids::Rng64;
use trajectdb::query::streaming_alerts::{
    AlertCondition, AlertRule, AlertSeverity, AlertSinkConfig, ComparisonOp, SafetyTriggerKind,
    StreamingAlertEngine, StreamingEvent,
};

const TOTAL_EVENTS: usize = 1_000_000;
const POOL_SIZE: usize = 4_096;
const LATENCY_SAMPLE_STRIDE: usize = 10; // 100,000 exact per-event latency samples

fn next_normal(rng: &mut Rng64, mean: f64, std_dev: f64) -> f64 {
    let u1 = rng.next_f64().max(1e-12);
    let u2 = rng.next_f64();
    let z = (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos();
    mean + std_dev * z
}

fn percentile_ns(sorted: &[u64], pct: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (((sorted.len() - 1) as f64) * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn register_10_active_rules(engine: &StreamingAlertEngine, tenant: &str) {
    let mut rng = Rng64::from_seed(0xB30C_1907);
    let latency_baseline: Vec<f64> = (0..2_000)
        .map(|_| next_normal(&mut rng, 45.0, 6.0))
        .collect();
    let reward_baseline: Vec<f64> = (0..2_000)
        .map(|_| next_normal(&mut rng, 0.78, 0.08))
        .collect();

    let rules = vec![
        // 1. CUSUM on latency_ms
        AlertRule::new(
            "r01_cusum_latency",
            tenant,
            "latency_ms",
            AlertCondition::CusumDrift {
                target_mean: 45.0,
                slack_k: 4.0,
                threshold_h: 40.0,
                reset_on_fire: true,
            },
            AlertSeverity::Warning,
            5_000,
            AlertSinkConfig::InMemoryRing,
        ),
        // 2. CUSUM on cost_usd
        AlertRule::new(
            "r02_cusum_cost",
            tenant,
            "cost_usd",
            AlertCondition::CusumDrift {
                target_mean: 0.012,
                slack_k: 0.003,
                threshold_h: 0.05,
                reset_on_fire: true,
            },
            AlertSeverity::Warning,
            5_000,
            AlertSinkConfig::InMemoryRing,
        ),
        // 3. Streaming PSI on latency_ms
        AlertRule::new(
            "r03_psi_latency",
            tenant,
            "latency_ms",
            AlertCondition::streaming_psi_from_baseline(&latency_baseline, 10, 256, 0.25).unwrap(),
            AlertSeverity::Critical,
            5_000,
            AlertSinkConfig::InMemoryRing,
        ),
        // 4. Streaming PSI on reward_score
        AlertRule::new(
            "r04_psi_reward",
            tenant,
            "reward_score",
            AlertCondition::streaming_psi_from_baseline(&reward_baseline, 10, 256, 0.25).unwrap(),
            AlertSeverity::Warning,
            5_000,
            AlertSinkConfig::InMemoryRing,
        ),
        // 5. Rolling MAD outlier on latency_ms
        AlertRule::new(
            "r05_mad_latency",
            tenant,
            "latency_ms",
            AlertCondition::RollingMadOutlier {
                window_size: 64,
                z_sigma: 5.0,
                min_samples: 32,
                min_mad: 1e-6,
            },
            AlertSeverity::Warning,
            5_000,
            AlertSinkConfig::InMemoryRing,
        ),
        // 6. Rolling MAD outlier on cost_usd
        AlertRule::new(
            "r06_mad_cost",
            tenant,
            "cost_usd",
            AlertCondition::RollingMadOutlier {
                window_size: 64,
                z_sigma: 5.0,
                min_samples: 32,
                min_mad: 1e-9,
            },
            AlertSeverity::Warning,
            5_000,
            AlertSinkConfig::InMemoryRing,
        ),
        // 7. Zero-allocation 6-class PII & secret leak guardrail
        AlertRule::new(
            "r07_pii_guard",
            tenant,
            "output_text",
            AlertCondition::PiiSecretLeak { classes: vec![] },
            AlertSeverity::Critical,
            5_000,
            AlertSinkConfig::SseBroadcast,
        ),
        // 8. KV-cache prefix cliff detector
        AlertRule::new(
            "r08_kv_cache_cliff",
            tenant,
            "kv_cache_hit_ratio",
            AlertCondition::KvCacheCliff {
                min_hit_ratio: 0.50,
                min_consecutive: 3,
                min_prompt_tokens: 256,
            },
            AlertSeverity::Warning,
            5_000,
            AlertSinkConfig::InMemoryRing,
        ),
        // 9. Autonomous driving / robotics Time-To-Collision safety trigger
        AlertRule::new(
            "r09_av_ttc_safety",
            tenant,
            "ttc_s",
            AlertCondition::SafetyTrigger(SafetyTriggerKind::TimeToCollision { min_ttc_s: 1.5 }),
            AlertSeverity::Critical,
            5_000,
            AlertSinkConfig::InMemoryRing,
        ),
        // 10. Generic metric threshold with hysteresis
        AlertRule::new(
            "r10_latency_hard_cap",
            tenant,
            "latency_ms",
            AlertCondition::MetricThreshold {
                op: ComparisonOp::Gt,
                threshold: 500.0,
                consecutive_breaches: 2,
            },
            AlertSeverity::Critical,
            5_000,
            AlertSinkConfig::InMemoryRing,
        ),
    ];

    for r in rules {
        engine.add_rule(r).unwrap();
    }
    assert_eq!(engine.list_rules(Some(tenant)).len(), 10);
}

fn build_event_pool(tenant: &str) -> Vec<StreamingEvent> {
    let mut rng = Rng64::from_seed(0xFA57_1907);
    let mut pool = Vec::with_capacity(POOL_SIZE);
    for i in 0..POOL_SIZE {
        let is_spike = i % 2048 == 1024;
        let latency = if is_spike {
            620.0
        } else {
            next_normal(&mut rng, 45.0, 5.0).max(5.0)
        };
        let cost = next_normal(&mut rng, 0.012, 0.0015).max(0.001);
        let reward = next_normal(&mut rng, 0.78, 0.07).clamp(0.0, 1.0);
        let ttc = if i % 4096 == 2000 { 1.1 } else { 4.2 };
        let kv_hit = if i % 1024 == 500 { 0.25 } else { 0.91 };
        let text = if i % 4096 == 3000 {
            "Debug trace leaked key sk-proj-9a8b7c6d5e4f3210ABC1234567890"
        } else {
            "Agent step completed cleanly: retrieved 4 chunks from index, synthesized response in 44ms with 91% KV cache reuse."
        };
        let ev = StreamingEvent::metric(tenant, "latency_ms", latency)
            .with_timestamp_ns(1_700_000_000_000_000_000 + (i as u64) * 1_000_000)
            .with_session_id(format!("sess_{}", i % 32))
            .with_extra_metric("cost_usd", cost)
            .with_extra_metric("reward_score", reward)
            .with_text(text)
            .with_kv_hit_ratio(kv_hit)
            .with_ttc_s(ttc);
        pool.push(ev);
    }
    pool
}

fn main() {
    println!("=============================================================================");
    println!(" TrajectDB v1.9.0 Track 7 — Streaming Continuous Alerts Benchmark");
    println!(" Events: {TOTAL_EVENTS} | Active Rules: 10 (CUSUM x2, PSI x2, MAD x2, PII, KV, TTC, Thr)");
    println!(" Inline Hot-Path Latency Budget: < 50.0 µs (50,000 ns) per event");
    println!("=============================================================================\n");

    let prod_pool = build_event_pool("tenant_prod");
    let zero_tenant_pool = build_event_pool("tenant_zero_rules");

    // -------------------------------------------------------------------------
    // 1. Zero-Rule Global Fast-Path (0 rules registered in engine)
    // -------------------------------------------------------------------------
    {
        let empty_engine = StreamingAlertEngine::new();
        let t0 = Instant::now();
        for i in 0..TOTAL_EVENTS {
            let res = empty_engine.evaluate_event(&prod_pool[i & (POOL_SIZE - 1)]);
            black_box(res);
        }
        let dt = t0.elapsed();
        let eps = TOTAL_EVENTS as f64 / dt.as_secs_f64();
        let avg_ns = dt.as_nanos() as f64 / TOTAL_EVENTS as f64;
        println!(
            "[1] Zero-Rule Global Fast-Path   : {:>12.0} events/sec | avg {:>6.1} ns/event | total {:.2} ms",
            eps,
            avg_ns,
            dt.as_secs_f64() * 1e3
        );
    }

    // -------------------------------------------------------------------------
    // 2. Zero-Rule Tenant Fast-Path (tenant_zero_rules while tenant_prod has 10 rules)
    // -------------------------------------------------------------------------
    let engine = StreamingAlertEngine::new();
    register_10_active_rules(&engine, "tenant_prod");
    {
        let t0 = Instant::now();
        for i in 0..TOTAL_EVENTS {
            let res = engine.evaluate_event(&zero_tenant_pool[i & (POOL_SIZE - 1)]);
            black_box(res);
        }
        let dt = t0.elapsed();
        let eps = TOTAL_EVENTS as f64 / dt.as_secs_f64();
        let avg_ns = dt.as_nanos() as f64 / TOTAL_EVENTS as f64;
        println!(
            "[2] Zero-Rule Tenant Fast-Path   : {:>12.0} events/sec | avg {:>6.1} ns/event | total {:.2} ms",
            eps,
            avg_ns,
            dt.as_secs_f64() * 1e3
        );
    }

    // -------------------------------------------------------------------------
    // 3A. 1,000,000 Inline Single-Event Throughput across 10 Active Rules
    // -------------------------------------------------------------------------
    {
        let engine_tp = StreamingAlertEngine::new();
        register_10_active_rules(&engine_tp, "tenant_prod");
        let t0 = Instant::now();
        for i in 0..TOTAL_EVENTS {
            let res = engine_tp.evaluate_event(&prod_pool[i & (POOL_SIZE - 1)]);
            black_box(res);
        }
        let dt = t0.elapsed();
        let st = engine_tp.stats();
        let eps = TOTAL_EVENTS as f64 / dt.as_secs_f64();
        let avg_ns = dt.as_nanos() as f64 / TOTAL_EVENTS as f64;
        println!(
            "[3] 1M Inline Single-Event (10R) : {:>12.0} events/sec | avg {:>6.1} ns ({:.3} µs) | fired={} suppressed={}",
            eps,
            avg_ns,
            avg_ns / 1_000.0,
            st.alerts_fired,
            st.alerts_suppressed_cooldown
        );
    }

    // -------------------------------------------------------------------------
    // 3B. Exact Per-Event Latency Distribution (100k exact samples over 1M run)
    // -------------------------------------------------------------------------
    {
        let engine_lat = StreamingAlertEngine::new();
        register_10_active_rules(&engine_lat, "tenant_prod");
        let mut samples_ns = Vec::with_capacity(TOTAL_EVENTS / LATENCY_SAMPLE_STRIDE);
        for i in 0..TOTAL_EVENTS {
            let ev = &prod_pool[i & (POOL_SIZE - 1)];
            if i.is_multiple_of(LATENCY_SAMPLE_STRIDE) {
                let s0 = Instant::now();
                let res = engine_lat.evaluate_event(ev);
                black_box(res);
                samples_ns.push(s0.elapsed().as_nanos() as u64);
            } else {
                let res = engine_lat.evaluate_event(ev);
                black_box(res);
            }
        }
        samples_ns.sort_unstable();
        let p50 = percentile_ns(&samples_ns, 0.50);
        let p95 = percentile_ns(&samples_ns, 0.95);
        let p99 = percentile_ns(&samples_ns, 0.99);
        let p999 = percentile_ns(&samples_ns, 0.999);
        println!(
            "    Per-Event Latency (100k smp) : P50={} ns ({:.2} µs) | P95={} ns ({:.2} µs) | P99={} ns ({:.2} µs) | P99.9={} ns ({:.2} µs)",
            p50,
            p50 as f64 / 1_000.0,
            p95,
            p95 as f64 / 1_000.0,
            p99,
            p99 as f64 / 1_000.0,
            p999,
            p999 as f64 / 1_000.0
        );
        assert!(
            p99 < 50_000,
            "P99 per-event latency ({p99} ns) exceeded 50 µs inline hot-path budget!"
        );
    }

    // -------------------------------------------------------------------------
    // 4. 1,000,000 Batch Evaluations (`evaluate_batch`, batch=256) across 10 Active Rules
    // -------------------------------------------------------------------------
    {
        let engine_batch = StreamingAlertEngine::new();
        register_10_active_rules(&engine_batch, "tenant_prod");
        let batch_size = 256usize;
        let full_batches = TOTAL_EVENTS / batch_size;
        let rem = TOTAL_EVENTS % batch_size;
        let t0 = Instant::now();
        for b in 0..full_batches {
            let start = (b * batch_size) & (POOL_SIZE - batch_size);
            let res = engine_batch.evaluate_batch(&prod_pool[start..start + batch_size]);
            black_box(res);
        }
        if rem > 0 {
            let res = engine_batch.evaluate_batch(&prod_pool[..rem]);
            black_box(res);
        }
        let dt = t0.elapsed();
        let eps = TOTAL_EVENTS as f64 / dt.as_secs_f64();
        let avg_ns = dt.as_nanos() as f64 / TOTAL_EVENTS as f64;
        println!(
            "[4] 1M Batched (b=256, 10 Rules) : {:>12.0} events/sec | avg {:>6.1} ns ({:.3} µs) | total {:.2} ms",
            eps,
            avg_ns,
            avg_ns / 1_000.0,
            dt.as_secs_f64() * 1e3
        );
    }

    // -------------------------------------------------------------------------
    // 5. 16-Stripe Concurrent Multi-Tenant Ingest Hot-Path (16 threads x 62,500 = 1M events)
    // -------------------------------------------------------------------------
    {
        let engine_mt = Arc::new(StreamingAlertEngine::new());
        let threads = 16usize;
        let per_thread = TOTAL_EVENTS / threads;
        let mut pools = Vec::with_capacity(threads);
        for t in 0..threads {
            let tid = format!("tenant_stripe_{t}");
            register_10_active_rules(&engine_mt, &tid);
            pools.push(Arc::new(build_event_pool(&tid)));
        }

        let t0 = Instant::now();
        let mut handles = Vec::with_capacity(threads);
        for pool in pools {
            let eng = Arc::clone(&engine_mt);
            handles.push(thread::spawn(move || {
                let batch_sz = 128usize;
                let n_batches = per_thread / batch_sz;
                for b in 0..n_batches {
                    let start = (b * batch_sz) & (POOL_SIZE - batch_sz);
                    let res = eng.evaluate_batch(&pool[start..start + batch_sz]);
                    black_box(res);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let dt = t0.elapsed();
        let actual_events = engine_mt.stats().events_evaluated;
        let eps = actual_events as f64 / dt.as_secs_f64();
        println!(
            "[5] 16-Stripe Parallel (160R tot): {:>12.0} events/sec | total {:.2} ms | evaluated={}",
            eps,
            dt.as_secs_f64() * 1e3,
            actual_events
        );
    }

    println!("\nPASS: Sub-millisecond streaming alert hot-path (< 50 µs budget) verified!");
}
