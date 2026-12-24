//! End-to-End Test Suite for (TrajectDB v1.9.0):
//! Sub-Millisecond Streaming Continuous Alerts & Live Guardrail Engine (`CREATE CONTINUOUS ALERT`).

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::aead::KeyRing;
use trajectdb::model::ids::{now_unix_nanos, Rng64, SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::query::streaming_alerts::{
    is_valid_luhn, scan_pii_zero_alloc, validate_webhook_url, AlertCondition, AlertEvent,
    AlertRule, AlertSeverity, AlertSink, AlertSinkConfig, ComparisonOp, PiiClass,
    SafetyTriggerKind, SseSubscription, StreamingAlertEngine, StreamingAlertEngineConfig,
    StreamingEvent, WebhookSecurityPolicy, MAX_ALERT_HISTORY,
};
use trajectdb::{DbError, Result};

fn temp_test_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tdb_v190_t7_{tag}_{}_{}",
        std::process::id(),
        now_unix_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Deterministic Box-Muller standard normal sample using TrajectDB's `Rng64`.
fn next_normal(rng: &mut Rng64, mean: f64, std_dev: f64) -> f64 {
    let u1 = rng.next_f64().max(1e-12);
    let u2 = rng.next_f64();
    let z = (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos();
    mean + std_dev * z
}

// ============================================================================
// Test 1: Online Two-Sided CUSUM — Bounded Detection Delay & 0 Stationary FPs
// ============================================================================
#[test]
fn test_01_cusum_detects_mean_shift_with_zero_stationary_false_positives() {
    let engine = StreamingAlertEngine::new();
    engine
        .add_rule(AlertRule::new(
            "latency_cusum",
            "tenant_prod",
            "latency_ms",
            AlertCondition::CusumDrift {
                target_mean: 100.0,
                slack_k: 4.0,
                threshold_h: 24.0,
                reset_on_fire: true,
            },
            AlertSeverity::Warning,
            0,
            AlertSinkConfig::InMemoryRing,
        ))
        .unwrap();

    // 1. Stationary stream oscillating in [97.0, 103.0] (within +/-3 < slack_k=4): MUST produce 0 FPs!
    let mut rng = Rng64::from_seed(0x1111_2222);
    for i in 0..1_000 {
        let val = 100.0 + (rng.next_f64() * 6.0 - 3.0);
        let ev = StreamingEvent::metric("tenant_prod", "latency_ms", val)
            .with_timestamp_ns(1_000_000 + i * 1_000_000);
        let alerts = engine.evaluate_event(&ev);
        assert!(
            alerts.is_empty(),
            "unexpected false positive on stationary sample #{i} (val={val})"
        );
    }
    assert_eq!(engine.stats().alerts_fired, 0);

    // 2. Inject persistent upward mean shift (+12.0 ms => +8.0 net per sample => crosses h=24 in 3 samples!).
    let mut detected_at = None;
    let mut fired_alert: Option<AlertEvent> = None;
    for step in 1..=10 {
        let ev = StreamingEvent::metric("tenant_prod", "latency_ms", 112.0);
        let alerts = engine.evaluate_event(&ev);
        if !alerts.is_empty() {
            detected_at = Some(step);
            fired_alert = Some(alerts[0].clone());
            break;
        }
    }
    let up_step = detected_at.expect("CUSUM must detect upward mean shift");
    assert!(
        up_step <= 4,
        "CUSUM upward shift detection took too many samples: {up_step}"
    );
    let up_alert = fired_alert.unwrap();
    assert_eq!(
        up_alert.details.get("direction").and_then(|v| v.as_str()),
        Some("upper")
    );
    assert!(
        up_alert
            .details
            .get("s_hi")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0)
            >= 24.0
    );

    // 3. Inject persistent downward mean shift (-14.0 ms => +10.0 net to S_lo => crosses h=24 in 3 samples!).
    let mut down_detected_at = None;
    let mut down_alert: Option<AlertEvent> = None;
    for step in 1..=10 {
        let ev = StreamingEvent::metric("tenant_prod", "latency_ms", 86.0);
        let alerts = engine.evaluate_event(&ev);
        if !alerts.is_empty() {
            down_detected_at = Some(step);
            down_alert = Some(alerts[0].clone());
            break;
        }
    }
    let down_step = down_detected_at.expect("CUSUM must detect downward mean shift");
    assert!(
        down_step <= 4,
        "CUSUM downward shift detection took too many samples: {down_step}"
    );
    assert_eq!(
        down_alert
            .unwrap()
            .details
            .get("direction")
            .and_then(|v| v.as_str()),
        Some("lower")
    );
}

// ============================================================================
// Test 2: Online Streaming PSI — Distribution Drift (>=0.25) vs Stationary (<0.05)
// ============================================================================
#[test]
fn test_02_streaming_psi_detects_distribution_drift_vs_stationary() {
    let mut rng = Rng64::from_seed(0x2026_0519);
    let baseline: Vec<f64> = (0..4_000).map(|_| next_normal(&mut rng, 50.0, 10.0)).collect();

    // First verify stationary stream stays strictly below PSI = 0.05 using a low probe threshold.
    let probe_engine = StreamingAlertEngine::new();
    let probe_cond = AlertCondition::streaming_psi_from_baseline(&baseline, 10, 400, 0.05).unwrap();
    probe_engine
        .add_rule(AlertRule::new(
            "psi_stationary_probe",
            "tenant_ml",
            "reward_score",
            probe_cond,
            AlertSeverity::Info,
            0,
            AlertSinkConfig::InMemoryRing,
        ))
        .unwrap();
    let mut stationary_fires = 0usize;
    for _ in 0..800 {
        let x = next_normal(&mut rng, 50.0, 10.0);
        stationary_fires += probe_engine
            .evaluate_event(&StreamingEvent::metric("tenant_ml", "reward_score", x))
            .len();
    }
    assert_eq!(
        stationary_fires, 0,
        "stationary N(50,10) stream should keep PSI < 0.05"
    );

    // Production rule with PSI >= 0.25 significant drift threshold.
    let engine = StreamingAlertEngine::new();
    let psi_cond = AlertCondition::streaming_psi_from_baseline(&baseline, 10, 200, 0.25).unwrap();
    engine
        .add_rule(AlertRule::new(
            "reward_psi_drift",
            "tenant_ml",
            "reward_score",
            psi_cond,
            AlertSeverity::Critical,
            0,
            AlertSinkConfig::InMemoryRing,
        ))
        .unwrap();

    // Feed 300 stationary samples -> 0 alerts.
    for _ in 0..300 {
        let x = next_normal(&mut rng, 50.0, 10.0);
        assert!(engine
            .evaluate_event(&StreamingEvent::metric("tenant_ml", "reward_score", x))
            .is_empty());
    }

    // Inject distribution drift: mean shifts from 50 -> 68 and std from 10 -> 14.
    let mut max_psi = 0.0f64;
    let mut drift_alerts = 0usize;
    for _ in 0..250 {
        let x = next_normal(&mut rng, 68.0, 14.0);
        let alerts = engine.evaluate_event(&StreamingEvent::metric("tenant_ml", "reward_score", x));
        for a in alerts {
            drift_alerts += 1;
            if let Some(psi) = a.details.get("psi").and_then(|v| v.as_f64()) {
                max_psi = max_psi.max(psi);
            }
        }
    }
    assert!(drift_alerts > 0, "StreamingPsi must fire on shifted distribution");
    assert!(
        max_psi >= 0.25,
        "expected observed PSI >= 0.25 on drifted stream, got {max_psi}"
    );
}

// ============================================================================
// Test 3: Rolling MAD Outlier — 5-Sigma Latency Spikes Without Mean Distortion
// ============================================================================
#[test]
fn test_03_rolling_mad_outlier_detects_5sigma_latency_spikes() {
    let engine = StreamingAlertEngine::new();
    engine
        .add_rule(AlertRule::new(
            "latency_mad_5sigma",
            "tenant_api",
            "latency_ms",
            AlertCondition::RollingMadOutlier {
                window_size: 64,
                z_sigma: 5.0,
                min_samples: 32,
                min_mad: 1e-6,
            },
            AlertSeverity::Warning,
            0,
            AlertSinkConfig::InMemoryRing,
        ))
        .unwrap();

    // Warm up and stream 150 normal latency values tightly clustered around 40ms (40 +/- 2ms).
    let mut rng = Rng64::from_seed(0xDEAD_BEEF);
    for _ in 0..150 {
        let val = 40.0 + (rng.next_f64() * 4.0 - 2.0);
        let alerts = engine.evaluate_event(&StreamingEvent::metric("tenant_api", "latency_ms", val));
        assert!(
            alerts.is_empty(),
            "normal latency {val} should not trigger 5-sigma MAD outlier"
        );
    }

    // Inject massive 5-sigma+ spike (250ms, ~140 sigma!).
    let spike = engine.evaluate_event(&StreamingEvent::metric("tenant_api", "latency_ms", 250.0));
    assert_eq!(spike.len(), 1, "5-sigma+ latency spike must fire immediately");
    let z_score = spike[0]
        .details
        .get("z_score")
        .and_then(|v| v.as_f64())
        .unwrap();
    let median = spike[0]
        .details
        .get("median")
        .and_then(|v| v.as_f64())
        .unwrap();
    assert!(z_score > 5.0, "expected z_score > 5.0, got {z_score}");
    assert!((median - 40.0).abs() < 2.0, "median should stay near 40ms, got {median}");

    // Inject an extreme outlier (10,000ms) followed immediately by a normal value (41.0ms):
    // MAD has a 50% breakdown point so mean distortion NEVER corrupts subsequent normal samples
    // OR masks a second consecutive outlier!
    let huge = engine.evaluate_event(&StreamingEvent::metric("tenant_api", "latency_ms", 10_000.0));
    assert_eq!(huge.len(), 1);
    let normal_after =
        engine.evaluate_event(&StreamingEvent::metric("tenant_api", "latency_ms", 41.0));
    assert!(normal_after.is_empty());
    let second_spike =
        engine.evaluate_event(&StreamingEvent::metric("tenant_api", "latency_ms", 65.0));
    assert_eq!(
        second_spike.len(),
        1,
        "MAD must remain uncorrupted by prior 10,000ms outlier and still catch 65ms (>5-sigma) spike"
    );
}

// ============================================================================
// Test 4: Fast Zero-Alloc 6-Class PII & Secret Leak Detector + Luhn Validation
// ============================================================================
#[test]
fn test_04_pii_secret_leak_catches_all_6_classes_and_enforces_luhn() {
    let engine = StreamingAlertEngine::new();
    engine
        .add_rule(AlertRule::new(
            "prod_pii_guardrail",
            "tenant_llm",
            "output_text",
            AlertCondition::PiiSecretLeak { classes: vec![] }, // all 6 classes enabled
            AlertSeverity::Critical,
            0,
            AlertSinkConfig::InMemoryRing,
        ))
        .unwrap();

    // Clean production LLM outputs & non-Luhn / non-SSA decoys MUST NOT trigger!
    let clean_samples = [
        "The quarterly revenue grew 18.4% year-over-year across North America.",
        "Request ID 1733512345678901 completed in 42.3ms with cache_hit=0.94.",
        "Invalid credit card check digit: 4111-1111-1111-1112 and 5500-0000-0000-0005.",
        "Invalid SSN areas: 000-45-6789, 666-45-6789, 912-45-6789, and 123-00-6789.",
        "UUID trace: 12345678-1234-5678-9012-123456789012 with no secrets.",
    ];
    for text in clean_samples {
        let alerts = engine.evaluate_event(&StreamingEvent::text("tenant_llm", text));
        assert!(
            alerts.is_empty(),
            "clean / non-Luhn / invalid-SSN payload triggered false positive: {text:?} -> {alerts:?}"
        );
    }

    // Verify all 6 PII/secret classes fire immediately AND raw secrets NEVER leak into alert payloads!
    let secret_cases: &[(&str, PiiClass, &str)] = &[
        (
            "Config leaked: OPENAI_API_KEY=sk-proj-9f8e7d6c5b4a3210XYZ9876543210",
            PiiClass::ApiKey,
            "sk-proj-9f8e7d6c5b4a3210XYZ9876543210",
        ),
        (
            "AWS key AKIAIOSFODNN7EXAMPLE found in tool output",
            PiiClass::ApiKey,
            "AKIAIOSFODNN7EXAMPLE",
        ),
        (
            "Please email billing@production-labs.io with the report.",
            PiiClass::Email,
            "billing@production-labs.io",
        ),
        (
            "Applicant SSN is 123-45-6789 on file.",
            PiiClass::Ssn,
            "123-45-6789",
        ),
        (
            "Charged Visa card 4111-1111-1111-1111 successfully.",
            PiiClass::CreditCard,
            "4111-1111-1111-1111",
        ),
        (
            "Charged Amex card 3782 822463 10005 successfully.",
            PiiClass::CreditCard,
            "3782 822463 10005",
        ),
        (
            "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
            PiiClass::Jwt,
            "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        ),
        (
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtestkeydata\n-----END RSA PRIVATE KEY-----",
            PiiClass::PrivateKey,
            "MIIEowIBAAKCAQEAtestkeydata",
        ),
    ];

    for (payload, expected_cls, raw_secret) in secret_cases {
        let scan = scan_pii_zero_alloc(payload, PiiClass::ALL_MASK);
        assert!(
            scan.contains(*expected_cls),
            "zero-alloc scanner missed {:?} in {payload:?}",
            expected_cls
        );
        let alerts = engine.evaluate_event(&StreamingEvent::text("tenant_llm", *payload));
        assert_eq!(alerts.len(), 1, "expected 1 alert for {:?}", expected_cls);
        let json_str = alerts[0].to_json().to_canonical_string();
        assert!(
            json_str.contains(expected_cls.as_str()),
            "alert JSON should report class {:?}",
            expected_cls
        );
        assert!(
            !json_str.contains(raw_secret),
            "SECURITY FAILURE: alert payload echoed raw secret '{raw_secret}'!"
        );
    }

    // Explicit Luhn unit check confirming non-Luhn rejection
    assert!(is_valid_luhn(&[5, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4]));
    assert!(!is_valid_luhn(&[5, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5]));

    // Also verify `evaluate_span` bridge catches PII inside a TrajectDB `Span`!
    let mut span = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        output_text: "Token: ghp_1234567890abcdefghijklmnopqrstuv".into(),
        ..Span::default()
    };
    span.attributes
        .insert("model".into(), JsonValue::String("claude-sonnet-4".into()));
    let span_alerts = engine.evaluate_span("tenant_llm", &span);
    assert_eq!(span_alerts.len(), 1);
    assert_eq!(span_alerts[0].condition_kind, "PII_SECRET_LEAK");
}

// ============================================================================
// Test 5: KV-Cache Cliff & Safety Triggers (TTC, Disengagement, Barge-In, Error Rate)
// ============================================================================
#[test]
fn test_05_kv_cache_cliff_and_safety_triggers() {
    let engine = StreamingAlertEngine::new();
    engine
        .add_rule(AlertRule::new(
            "kv_cache_cliff",
            "tenant_fleet",
            "kv_cache_hit_ratio",
            AlertCondition::KvCacheCliff {
                min_hit_ratio: 0.60,
                min_consecutive: 3,
                min_prompt_tokens: 100,
            },
            AlertSeverity::Warning,
            0,
            AlertSinkConfig::InMemoryRing,
        ))
        .unwrap();
    engine
        .add_rule(AlertRule::new(
            "av_ttc_critical",
            "tenant_fleet",
            "ttc_s",
            AlertCondition::SafetyTrigger(SafetyTriggerKind::TimeToCollision { min_ttc_s: 1.5 }),
            AlertSeverity::Critical,
            0,
            AlertSinkConfig::InMemoryRing,
        ))
        .unwrap();
    engine
        .add_rule(AlertRule::new(
            "av_disengagement",
            "tenant_fleet",
            "human_disengagement",
            AlertCondition::SafetyTrigger(SafetyTriggerKind::HumanDisengagement),
            AlertSeverity::Critical,
            0,
            AlertSinkConfig::InMemoryRing,
        ))
        .unwrap();
    engine
        .add_rule(AlertRule::new(
            "voice_barge_in",
            "tenant_fleet",
            "barge_in_latency_ms",
            AlertCondition::SafetyTrigger(SafetyTriggerKind::BargeInLatency { max_ms: 250.0 }),
            AlertSeverity::Warning,
            0,
            AlertSinkConfig::InMemoryRing,
        ))
        .unwrap();
    engine
        .add_rule(AlertRule::new(
            "rolling_err_rate",
            "tenant_fleet",
            "is_error",
            AlertCondition::SafetyTrigger(SafetyTriggerKind::RollingErrorRate {
                max_error_rate: 0.20,
                window_size: 20,
                min_samples: 10,
            }),
            AlertSeverity::Critical,
            0,
            AlertSinkConfig::InMemoryRing,
        ))
        .unwrap();

    // 1. KV-cache cliff per-session hysteresis:
    // Session A: 2 misses + recovery -> 0 alerts
    assert!(engine
        .evaluate_event(&StreamingEvent::kv_cache("tenant_fleet", "sess_a", 1000, 100))
        .is_empty());
    assert!(engine
        .evaluate_event(&StreamingEvent::kv_cache("tenant_fleet", "sess_a", 1000, 150))
        .is_empty());
    assert!(engine
        .evaluate_event(&StreamingEvent::kv_cache("tenant_fleet", "sess_a", 1000, 850))
        .is_empty());
    // Session B miss does NOT combine with Session A!
    assert!(engine
        .evaluate_event(&StreamingEvent::kv_cache("tenant_fleet", "sess_b", 1000, 100))
        .is_empty());
    // Session A: 3 consecutive misses -> fires on 3rd!
    assert!(engine
        .evaluate_event(&StreamingEvent::kv_cache("tenant_fleet", "sess_a", 1000, 200))
        .is_empty());
    assert!(engine
        .evaluate_event(&StreamingEvent::kv_cache("tenant_fleet", "sess_a", 1000, 150))
        .is_empty());
    let kv_alert = engine.evaluate_event(&StreamingEvent::kv_cache("tenant_fleet", "sess_a", 1000, 50));
    assert_eq!(kv_alert.len(), 1);
    assert_eq!(kv_alert[0].rule_name, "kv_cache_cliff");
    assert_eq!(kv_alert[0].session_id, "sess_a");

    // 2. Time-To-Collision (TTC)
    assert!(engine
        .evaluate_event(&StreamingEvent::safety_ttc("tenant_fleet", 2.2))
        .is_empty());
    let ttc_alert = engine.evaluate_event(&StreamingEvent::safety_ttc("tenant_fleet", 0.9));
    assert_eq!(ttc_alert.len(), 1);
    assert_eq!(ttc_alert[0].rule_name, "av_ttc_critical");
    assert_eq!(ttc_alert[0].severity, AlertSeverity::Critical);

    // 3. Human Disengagement
    assert!(engine
        .evaluate_event(&StreamingEvent::safety_disengagement("tenant_fleet", false))
        .is_empty());
    let dis_alert = engine.evaluate_event(&StreamingEvent::safety_disengagement("tenant_fleet", true));
    assert_eq!(dis_alert.len(), 1);
    assert_eq!(dis_alert[0].rule_name, "av_disengagement");

    // 4. Voice Barge-In Latency
    assert!(engine
        .evaluate_event(&StreamingEvent::safety_barge_in("tenant_fleet", 190.0))
        .is_empty());
    let bi_alert = engine.evaluate_event(&StreamingEvent::safety_barge_in("tenant_fleet", 315.0));
    assert_eq!(bi_alert.len(), 1);
    assert_eq!(bi_alert[0].rule_name, "voice_barge_in");

    // 5. Rolling Error Rate (> 20% over window=20, min_samples=10)
    // First 10 events: 9 OK + 1 error = 10% -> no alert
    for i in 0..10 {
        let ev = StreamingEvent::default()
            .with_is_error(i == 0);
        let ev = StreamingEvent {
            tenant_id: "tenant_fleet".into(),
            ..ev
        };
        assert!(engine.evaluate_event(&ev).is_empty());
    }
    // Push 3 consecutive errors -> 4/13 = 30.8% > 20% -> fires!
    let mut err_fired = 0usize;
    for _ in 0..3 {
        let ev = StreamingEvent {
            tenant_id: "tenant_fleet".into(),
            is_error: Some(true),
            ..StreamingEvent::default()
        };
        err_fired += engine.evaluate_event(&ev).len();
    }
    assert!(err_fired >= 1, "rolling error rate > 20% must fire");
}

// ============================================================================
// Test 6: Cooldown Suppression & Bounded History Ring (No OOM Under 50k Alerts)
// ============================================================================
#[test]
fn test_06_cooldown_suppression_and_bounded_history_ring_50k_alerts() {
    // Part A: Cooldown suppression
    let engine = StreamingAlertEngine::new();
    engine
        .add_rule(AlertRule::new(
            "storm_guard",
            "tenant_ops",
            "cpu_pct",
            AlertCondition::MetricThreshold {
                op: ComparisonOp::Ge,
                threshold: 90.0,
                consecutive_breaches: 1,
            },
            AlertSeverity::Warning,
            5_000, // 5 seconds cooldown
            AlertSinkConfig::InMemoryRing,
        ))
        .unwrap();

    let sec = 1_000_000_000u64;
    // t = 10s -> fires
    assert_eq!(
        engine
            .evaluate_event(
                &StreamingEvent::metric("tenant_ops", "cpu_pct", 95.0).with_timestamp_ns(10 * sec)
            )
            .len(),
        1
    );
    // t = 11s, 12s, 14.999s -> all 3 suppressed by cooldown!
    for ts in [11 * sec, 12 * sec, 15 * sec - 1_000_000] {
        assert!(engine
            .evaluate_event(
                &StreamingEvent::metric("tenant_ops", "cpu_pct", 99.0).with_timestamp_ns(ts)
            )
            .is_empty());
    }
    assert_eq!(engine.stats().alerts_suppressed_cooldown, 3);
    assert_eq!(engine.stats().alerts_fired, 1);

    // t = 15s -> cooldown expired, fires again!
    assert_eq!(
        engine
            .evaluate_event(
                &StreamingEvent::metric("tenant_ops", "cpu_pct", 96.0).with_timestamp_ns(15 * sec)
            )
            .len(),
        1
    );
    assert_eq!(engine.stats().alerts_fired, 2);

    // Part B: 50,000 alerts blast -> history ring strictly capped at MAX_ALERT_HISTORY (10,000)
    let stress_engine = StreamingAlertEngine::new();
    stress_engine
        .add_rule(AlertRule::new(
            "flood_rule",
            "tenant_flood",
            "val",
            AlertCondition::MetricThreshold {
                op: ComparisonOp::Gt,
                threshold: 0.0,
                consecutive_breaches: 1,
            },
            AlertSeverity::Info,
            0,
            AlertSinkConfig::InMemoryRing,
        ))
        .unwrap();

    let ev = StreamingEvent::metric("tenant_flood", "val", 42.0).with_timestamp_ns(1_000);
    for _ in 0..50_000 {
        let _ = stress_engine.evaluate_event(&ev);
    }
    let st = stress_engine.stats();
    assert_eq!(st.events_evaluated, 50_000);
    assert_eq!(st.alerts_fired, 50_000);
    assert_eq!(st.history_len, MAX_ALERT_HISTORY);

    let hist = stress_engine.alert_history(Some("tenant_flood"), 0, MAX_ALERT_HISTORY);
    assert_eq!(hist.len(), MAX_ALERT_HISTORY);
    assert_eq!(hist.first().unwrap().seq_id, 40_001);
    assert_eq!(hist.last().unwrap().seq_id, 50_000);
}

// ============================================================================
// Test 7: Strict Tenant Isolation, Webhook destination-host validation Rejection & KMS Persistence
// ============================================================================
#[test]
fn test_07_tenant_isolation_ssrf_rejection_and_kms_encrypted_persistence() {
    let dir = temp_test_dir("kms_ssrf");
    let master_key = [0xA5u8; 32];
    let wrong_key = [0x5Au8; 32];
    let kr = KeyRing::new(1, master_key);

    let engine = StreamingAlertEngine::open(&dir, Some(kr.clone())).unwrap();

    // 1. Wildcard "*" tenant without explicit superuser flag MUST be denied!
    let unauthorized_global = AlertRule::new(
        "sneaky_global",
        "*",
        "latency_ms",
        AlertCondition::MetricThreshold {
            op: ComparisonOp::Gt,
            threshold: 1.0,
            consecutive_breaches: 1,
        },
        AlertSeverity::Critical,
        0,
        AlertSinkConfig::InMemoryRing,
    );
    assert!(matches!(
        engine.add_rule(unauthorized_global),
        Err(DbError::PermissionDenied(_))
    ));

    // 2. Strict Webhook destination-host validation Rejection across metadata, loopback, private, IPv6, obfuscated, & non-http(s) schemes!
    let forbidden_urls = [
        "http://169.254.169.254/latest/meta-data/",
        "https://169.254.169.254/computeMetadata/v1/",
        "http://127.0.0.1:8080/hook",
        "http://127.255.255.254/hook",
        "http://10.0.0.1/internal",
        "http://172.16.42.10/internal",
        "http://192.168.1.100/internal",
        "http://[::1]:8080/hook",
        "http://[fc00::1]/hook",
        "http://[fd12:3456::1]/hook",
        "http://[fe80::1]/hook",
        "http://[::ffff:127.0.0.1]/hook",
        "http://[::ffff:169.254.169.254]/latest",
        "http://2130706433/hook",
        "http://0x7f000001/hook",
        "http://0177.0.0.1/hook",
        "http://localhost:9000/hook",
        "http://metadata.google.internal/computeMetadata/v1/",
        "file:///etc/passwd",
        "ftp://alerts.example.com/hook",
        "gopher://127.0.0.1:6379/_INFO",
        "https://good.example.com@169.254.169.254/hook",
    ];
    let strict_policy = WebhookSecurityPolicy::default();
    for bad_url in forbidden_urls {
        assert!(
            validate_webhook_url(bad_url, &strict_policy).is_err(),
            "SSRF validator MUST reject '{bad_url}'"
        );
        let bad_rule = AlertRule::new(
            "bad_wh",
            "tenant_alpha",
            "latency_ms",
            AlertCondition::MetricThreshold {
                op: ComparisonOp::Gt,
                threshold: 1.0,
                consecutive_breaches: 1,
            },
            AlertSeverity::Warning,
            0,
            AlertSinkConfig::Webhook {
                url: bad_url.into(),
            },
        );
        assert!(
            engine.add_rule(bad_rule).is_err(),
            "add_rule MUST reject SSRF webhook URL '{bad_url}'"
        );
    }

    // 3. Register valid tenant-scoped rules + a valid public HTTPS webhook rule
    engine
        .add_rule(AlertRule::new(
            "alpha_latency",
            "tenant_alpha",
            "latency_ms",
            AlertCondition::MetricThreshold {
                op: ComparisonOp::Gt,
                threshold: 100.0,
                consecutive_breaches: 1,
            },
            AlertSeverity::Critical,
            0,
            AlertSinkConfig::Webhook {
                url: "https://hooks.pagerduty.example.com/v2/alerts".into(),
            },
        ))
        .unwrap();
    engine
        .add_rule(AlertRule::new(
            "beta_latency",
            "tenant_beta",
            "latency_ms",
            AlertCondition::MetricThreshold {
                op: ComparisonOp::Gt,
                threshold: 500.0,
                consecutive_breaches: 1,
            },
            AlertSeverity::Warning,
            0,
            AlertSinkConfig::InMemoryRing,
        ))
        .unwrap();

    // Strict tenant isolation on evaluation, rule listing, drop, and alert history!
    let beta_ev = StreamingEvent::metric("tenant_beta", "latency_ms", 250.0);
    assert!(
        engine.evaluate_event(&beta_ev).is_empty(),
        "tenant_alpha's >100ms rule MUST NOT see tenant_beta's 250ms event!"
    );
    let alpha_ev = StreamingEvent::metric("tenant_alpha", "latency_ms", 250.0);
    let fired = engine.evaluate_event(&alpha_ev);
    assert_eq!(fired.len(), 1);
    assert_eq!(fired[0].tenant_id, "tenant_alpha");

    assert_eq!(engine.list_rules(Some("tenant_alpha")).len(), 1);
    assert_eq!(engine.list_rules(Some("tenant_beta")).len(), 1);
    assert!(engine.alert_history(Some("tenant_beta"), 0, 100).is_empty());
    assert_eq!(engine.alert_history(Some("tenant_alpha"), 0, 100).len(), 1);
    assert!(
        !engine.drop_rule("tenant_beta", "alpha_latency").unwrap(),
        "tenant_beta MUST NOT drop tenant_alpha's rule"
    );

    // 4. Verify KMS-encrypted atomic catalog `alerts/rules.tae2` on disk!
    let enc_path = dir.join("alerts").join("rules.tae2");
    let plain_path = dir.join("alerts").join("rules.json");
    assert!(enc_path.exists(), "encrypted alerts/rules.tae2 must exist");
    assert!(
        !plain_path.exists(),
        "plaintext alerts/rules.json must NOT exist when KMS KeyRing has master key"
    );
    let on_disk = std::fs::read(&enc_path).unwrap();
    assert_eq!(&on_disk[0..4], b"TAE2");
    assert!(
        !String::from_utf8_lossy(&on_disk).contains("alpha_latency"),
        "KMS-encrypted rules.tae2 MUST NOT leak plaintext rule names"
    );
    assert!(
        !String::from_utf8_lossy(&on_disk).contains("pagerduty"),
        "KMS-encrypted rules.tae2 MUST NOT leak plaintext webhook URLs"
    );
    drop(engine);

    // 5. Fail closed when reopened without KeyRing OR with wrong master key!
    assert!(matches!(
        StreamingAlertEngine::open(&dir, None),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(StreamingAlertEngine::open(&dir, Some(KeyRing::new(1, wrong_key))).is_err());

    // 6. Reopen with valid KeyRing -> rules reloaded and fully operational!
    let reloaded = StreamingAlertEngine::open(&dir, Some(kr)).unwrap();
    assert_eq!(reloaded.list_rules(None).len(), 2);
    assert_eq!(reloaded.list_rules(Some("tenant_alpha")).len(), 1);
    let post_reload = reloaded.evaluate_event(&StreamingEvent::metric("tenant_beta", "latency_ms", 600.0));
    assert_eq!(post_reload.len(), 1);
    assert_eq!(post_reload[0].rule_name, "beta_latency");

    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// Test 8: Non-Blocking Background Sink & Slow Webhook Dispatch (Never Stalls Ingest)
// ============================================================================
struct SlowTestSink {
    delay: Duration,
    delivered: Arc<AtomicUsize>,
    seen_rules: Arc<Mutex<Vec<String>>>,
}

impl AlertSink for SlowTestSink {
    fn name(&self) -> &str {
        "slow_test_sink"
    }

    fn deliver(&self, alert: &AlertEvent) -> Result<()> {
        thread::sleep(self.delay);
        self.delivered.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut g) = self.seen_rules.lock() {
            g.push(alert.rule_name.clone());
        }
        Ok(())
    }
}

#[test]
fn test_08_non_blocking_background_sink_and_slow_webhook_dispatch() {
    // Part A: Slow custom AlertSink (40ms per delivery) — 20 alerts must evaluate inline in << 40ms!
    let engine = StreamingAlertEngine::new();
    let delivered = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink_handle = engine.register_sink(Arc::new(SlowTestSink {
        delay: Duration::from_millis(30),
        delivered: Arc::clone(&delivered),
        seen_rules: Arc::clone(&seen),
    }));

    engine
        .add_rule(AlertRule::new(
            "slow_sink_rule",
            "tenant_async",
            "temp_c",
            AlertCondition::MetricThreshold {
                op: ComparisonOp::Gt,
                threshold: 80.0,
                consecutive_breaches: 1,
            },
            AlertSeverity::Critical,
            0,
            AlertSinkConfig::InMemoryRing,
        ))
        .unwrap();

    let t0 = Instant::now();
    for i in 0..15 {
        let ev = StreamingEvent::metric("tenant_async", "temp_c", 95.0 + i as f64);
        let fired = engine.evaluate_event(&ev);
        assert_eq!(fired.len(), 1);
    }
    let inline_elapsed = t0.elapsed();
    // 15 * 30ms = 450ms synchronous; inline evaluation MUST be non-blocking (< 20ms)!
    assert!(
        inline_elapsed < Duration::from_millis(20),
        "ingest thread stalled on slow sink! inline_elapsed={inline_elapsed:?}"
    );
    assert!(
        engine.flush_sinks(Duration::from_secs(5)),
        "background sink should drain all 15 alerts"
    );
    assert_eq!(delivered.load(Ordering::Relaxed), 15);
    assert_eq!(sink_handle.stats().delivered, 15);
    assert_eq!(sink_handle.stats().dropped_full, 0);

    // Part B: Real local HTTP mock webhook server sleeping 25ms per request!
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let received_bodies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let bodies_c = Arc::clone(&received_bodies);
    let expected_requests = 6usize;
    let server = thread::spawn(move || {
        for _ in 0..expected_requests {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = vec![0u8; 8192];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req_str = String::from_utf8_lossy(&buf[..n]).to_string();
            if let Some((_, body)) = req_str.split_once("\r\n\r\n") {
                bodies_c.lock().unwrap().push(body.to_string());
            }
            // Simulate slow remote webhook endpoint
            thread::sleep(Duration::from_millis(25));
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            );
            let _ = stream.flush();
        }
    });

    let cfg = StreamingAlertEngineConfig {
        webhook_policy: WebhookSecurityPolicy {
            allow_private_loopback_for_tests: true,
            require_https: false,
        },
        ..StreamingAlertEngineConfig::default()
    };
    let wh_engine = StreamingAlertEngine::with_config(cfg).unwrap();
    wh_engine
        .add_rule(AlertRule::new(
            "slow_webhook_rule",
            "tenant_wh",
            "latency_ms",
            AlertCondition::MetricThreshold {
                op: ComparisonOp::Gt,
                threshold: 100.0,
                consecutive_breaches: 1,
            },
            AlertSeverity::Critical,
            0,
            AlertSinkConfig::Webhook {
                url: format!("http://{addr}/alerts/ingest"),
            },
        ))
        .unwrap();

    let wh_t0 = Instant::now();
    for _ in 0..expected_requests {
        let fired = wh_engine.evaluate_event(&StreamingEvent::metric("tenant_wh", "latency_ms", 500.0));
        assert_eq!(fired.len(), 1);
    }
    let wh_inline_elapsed = wh_t0.elapsed();
    // 6 * 25ms = 150ms synchronous; inline evaluation MUST return immediately!
    assert!(
        wh_inline_elapsed < Duration::from_millis(20),
        "ingest thread stalled on slow HTTP webhook! elapsed={wh_inline_elapsed:?}"
    );
    assert!(wh_engine.flush_sinks(Duration::from_secs(5)));
    server.join().unwrap();

    let st = wh_engine.stats();
    assert_eq!(st.webhook_enqueued, expected_requests as u64);
    assert_eq!(st.webhook_delivered, expected_requests as u64);
    assert_eq!(st.webhook_failed, 0);
    let got_bodies = received_bodies.lock().unwrap();
    assert_eq!(got_bodies.len(), expected_requests);
    for body in got_bodies.iter() {
        let parsed = trajectdb::codec::json::parse(body).expect("webhook body must be valid JSON");
        assert_eq!(
            parsed.get("rule_name").and_then(|v| v.as_str()),
            Some("slow_webhook_rule")
        );
        assert_eq!(
            parsed.get("tenant_id").and_then(|v| v.as_str()),
            Some("tenant_wh")
        );
    }

    // Part C: Bounded queue saturation NEVER stalls ingest (drops overflow cleanly)
    let tiny_cfg = StreamingAlertEngineConfig {
        webhook_queue_capacity: 2,
        ..StreamingAlertEngineConfig::default()
    };
    let tiny_engine = StreamingAlertEngine::with_config(tiny_cfg).unwrap();
    let tiny_sink = tiny_engine.register_sink(Arc::new(SlowTestSink {
        delay: Duration::from_millis(80),
        delivered: Arc::new(AtomicUsize::new(0)),
        seen_rules: Arc::new(Mutex::new(Vec::new())),
    }));
    tiny_engine
        .add_rule(AlertRule::new(
            "burst_rule",
            "t_burst",
            "x",
            AlertCondition::MetricThreshold {
                op: ComparisonOp::Gt,
                threshold: 0.0,
                consecutive_breaches: 1,
            },
            AlertSeverity::Info,
            0,
            AlertSinkConfig::InMemoryRing,
        ))
        .unwrap();
    let burst_t0 = Instant::now();
    for _ in 0..40 {
        let _ = tiny_engine.evaluate_event(&StreamingEvent::metric("t_burst", "x", 1.0));
    }
    assert!(
        burst_t0.elapsed() < Duration::from_millis(20),
        "bounded queue overflow MUST NOT block ingest thread"
    );
    assert!(
        tiny_sink.stats().dropped_full > 0,
        "bounded queue of cap=2 under 40-alert burst should drop excess instead of blocking"
    );
}

// ============================================================================
// Test 9: Live SSE Broadcast Hub, MCP Notifications & Wave-2 JSON Payloads
// ============================================================================
#[test]
fn test_09_sse_broadcast_hub_and_mcp_notifications() {
    let engine = StreamingAlertEngine::new();
    engine
        .add_rule(AlertRule::new(
            "sse_alpha",
            "tenant_a",
            "err",
            AlertCondition::MetricThreshold {
                op: ComparisonOp::Ge,
                threshold: 1.0,
                consecutive_breaches: 1,
            },
            AlertSeverity::Warning,
            0,
            AlertSinkConfig::SseBroadcast,
        ))
        .unwrap();
    engine
        .add_rule(AlertRule::new(
            "mcp_alpha",
            "tenant_a",
            "err",
            AlertCondition::MetricThreshold {
                op: ComparisonOp::Ge,
                threshold: 1.0,
                consecutive_breaches: 1,
            },
            AlertSeverity::Critical,
            0,
            AlertSinkConfig::McpNotification,
        ))
        .unwrap();
    engine
        .add_rule(AlertRule::new(
            "sse_beta",
            "tenant_b",
            "err",
            AlertCondition::MetricThreshold {
                op: ComparisonOp::Ge,
                threshold: 1.0,
                consecutive_breaches: 1,
            },
            AlertSeverity::Warning,
            0,
            AlertSinkConfig::SseBroadcast,
        ))
        .unwrap();

    let sub_a = engine.subscribe_sse(Some("tenant_a".into()));
    let sub_b = engine.subscribe_sse(Some("tenant_b".into()));
    let sub_all = engine.subscribe_sse(None);

    let _ = engine.evaluate_event(&StreamingEvent::metric("tenant_a", "err", 2.0));
    let _ = engine.evaluate_event(&StreamingEvent::metric("tenant_b", "err", 3.0));

    let got_a = sub_a.try_recv().expect("tenant_a SSE subscriber must receive alert");
    assert_eq!(got_a.tenant_id, "tenant_a");
    assert!(sub_a.try_recv().is_none(), "tenant_a SSE must NOT see tenant_b");
    let frame = SseSubscription::format_sse_frame(&got_a);
    assert!(frame.starts_with("id: "));
    assert!(frame.contains("event: alert\ndata: "));
    assert!(frame.ends_with("\n\n"));

    let got_b = sub_b.try_recv().expect("tenant_b SSE subscriber must receive alert");
    assert_eq!(got_b.tenant_id, "tenant_b");
    assert!(sub_b.try_recv().is_none());

    let all_1 = sub_all.try_recv().unwrap();
    let all_2 = sub_all.try_recv().unwrap();
    assert_eq!(all_1.tenant_id, "tenant_a");
    assert_eq!(all_2.tenant_id, "tenant_b");

    // Verify MCP JSON-RPC 2.0 notification queue + strict tenant filtering
    let mcp_a = engine.poll_mcp_notifications(Some("tenant_a"), 0, 100);
    assert_eq!(mcp_a.len(), 1);
    assert_eq!(mcp_a[0].get("jsonrpc").and_then(|v| v.as_str()), Some("2.0"));
    assert_eq!(
        mcp_a[0].get("method").and_then(|v| v.as_str()),
        Some("notifications/trajectdb/alert")
    );
    assert!(engine.poll_mcp_notifications(Some("tenant_b"), 0, 100).is_empty());

    // Verify Wave-2 SQL/HTTP JSON serializers
    let show_rules = engine.show_continuous_alerts_json(Some("tenant_a"));
    assert_eq!(show_rules.get("count").and_then(|v| v.as_i64()), Some(2));
    let show_hist = engine.show_alert_history_json(Some("tenant_a"), 0, 100);
    assert_eq!(show_hist.get("count").and_then(|v| v.as_i64()), Some(2));
}

// ============================================================================
// Test 10: 16-Stripe Concurrent Ingest Stress & Plaintext Catalog Persistence
// ============================================================================
#[test]
fn test_10_concurrent_16_stripe_stress_and_plaintext_persistence() {
    let dir = temp_test_dir("plain_persist");
    let engine = Arc::new(StreamingAlertEngine::open(&dir, None).unwrap());
    engine
        .add_rule(AlertRule::new(
            "stripe_cusum",
            "tenant_hot",
            "latency_ms",
            AlertCondition::CusumDrift {
                target_mean: 50.0,
                slack_k: 5.0,
                threshold_h: 40.0,
                reset_on_fire: true,
            },
            AlertSeverity::Warning,
            10,
            AlertSinkConfig::InMemoryRing,
        ))
        .unwrap();
    engine
        .add_rule(AlertRule::new(
            "stripe_mad",
            "tenant_hot",
            "latency_ms",
            AlertCondition::RollingMadOutlier {
                window_size: 64,
                z_sigma: 5.0,
                min_samples: 16,
                min_mad: 1e-6,
            },
            AlertSeverity::Warning,
            10,
            AlertSinkConfig::InMemoryRing,
        ))
        .unwrap();
    engine
        .add_rule(AlertRule::new(
            "stripe_pii",
            "tenant_hot",
            "text",
            AlertCondition::PiiSecretLeak { classes: vec![] },
            AlertSeverity::Critical,
            0,
            AlertSinkConfig::SseBroadcast,
        ))
        .unwrap();

    // Verify plaintext `alerts/rules.json` written atomically when no KeyRing is configured
    assert!(dir.join("alerts").join("rules.json").exists());
    assert!(!dir.join("alerts").join("rules.tae2").exists());

    // 16 concurrent stripe threads evaluating batches concurrently
    let mut handles = Vec::new();
    for stripe in 0..16u64 {
        let eng = Arc::clone(&engine);
        handles.push(thread::spawn(move || {
            let mut batch = Vec::with_capacity(100);
            for b in 0..50u64 {
                batch.clear();
                for j in 0..100u64 {
                    let val = if (b + j + stripe).is_multiple_of(500) {
                        500.0
                    } else {
                        50.0 + ((j % 5) as f64)
                    };
                    let mut ev = StreamingEvent::metric("tenant_hot", "latency_ms", val)
                        .with_timestamp_ns(1_000_000_000 + (b * 100 + j) * 1_000_000);
                    if (b == 25) && (j == 0) {
                        ev.text_payload = Some("leak user@company.com".into());
                    }
                    batch.push(ev);
                }
                let _ = eng.evaluate_batch(&batch);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let st = engine.stats();
    assert_eq!(st.events_evaluated, 16 * 50 * 100);
    assert!(st.alerts_fired >= 16);
    assert!(st.history_len <= MAX_ALERT_HISTORY);

    // Reload from plaintext rules.json
    let reloaded = StreamingAlertEngine::open(&dir, None).unwrap();
    assert_eq!(reloaded.list_rules(Some("tenant_hot")).len(), 3);
    assert_eq!(reloaded.stats().active_rules, 3);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_11_explicit_global_superuser_rule_and_rule_lifecycle() {
    let engine = StreamingAlertEngine::new();
    let global_rule = AlertRule::new(
        "global_safety_disengagement",
        "ignored_will_be_wildcard",
        "human_disengagement",
        AlertCondition::SafetyTrigger(SafetyTriggerKind::HumanDisengagement),
        AlertSeverity::Critical,
        0,
        AlertSinkConfig::InMemoryRing,
    )
    .as_global_superuser();

    assert!(engine.create_rule(global_rule.clone(), false).unwrap());
    // IF NOT EXISTS skips cleanly
    assert!(!engine.create_rule(global_rule, true).unwrap());

    // Global superuser rule catches events from ANY tenant while tagging each AlertEvent with the event's tenant!
    let a1 = engine.evaluate_event(&StreamingEvent::safety_disengagement("tenant_waymo", true));
    let a2 = engine.evaluate_event(&StreamingEvent::safety_disengagement("tenant_figure", true));
    assert_eq!(a1.len(), 1);
    assert_eq!(a1[0].tenant_id, "tenant_waymo");
    assert_eq!(a1[0].rule_tenant_id, "*");
    assert_eq!(a2.len(), 1);
    assert_eq!(a2[0].tenant_id, "tenant_figure");

    // Disable rule -> 0 alerts
    assert!(engine
        .set_rule_enabled("*", "global_safety_disengagement", false)
        .unwrap());
    assert_eq!(engine.stats().active_rules, 0);
    assert!(engine
        .evaluate_event(&StreamingEvent::safety_disengagement("tenant_waymo", true))
        .is_empty());

    // Re-enable -> fires again, then drop!
    assert!(engine
        .set_rule_enabled("*", "global_safety_disengagement", true)
        .unwrap());
    assert_eq!(
        engine
            .evaluate_event(&StreamingEvent::safety_disengagement("tenant_waymo", true))
            .len(),
        1
    );
    assert!(engine.drop_rule("*", "global_safety_disengagement").unwrap());
    assert_eq!(engine.stats().total_rules, 0);

    // Ensure JsonValue import & BTreeMap are cleanly used in Span attribute roundtrip
    let mut attrs = BTreeMap::new();
    attrs.insert("ttc_s".into(), JsonValue::Float(0.7));
    attrs.insert("barge_in_latency_ms".into(), JsonValue::Float(420.0));
    let span = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        kind: SpanKind::Agent,
        status: SpanStatus::Error,
        start_ns: 1_000_000,
        end_ns: 15_000_000,
        attributes: attrs,
        ..Span::default()
    };
    let ev = StreamingEvent::from_span("tenant_x", &span);
    assert_eq!(ev.ttc_s, Some(0.7));
    assert_eq!(ev.barge_in_latency_ms, Some(420.0));
    assert_eq!(ev.is_error, Some(true));
    assert!((ev.lookup_metric("duration_ms").unwrap() - 14.0).abs() < 1e-6);
}
