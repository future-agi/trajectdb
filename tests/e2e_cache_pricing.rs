//! Inclusive OpenTelemetry cache totals and the exclusive-input fallback.
use trajectdb::model::pricing::estimate_cost_usd;

#[test]
fn cache_read_and_write_tokens_are_priced_once() {
    for (input, read, write, expected) in [
        (10_000, 0, 8_000, 0.051),
        (10_000, 3_000, 5_000, 0.04065),
        (10_000, 8_000, 0, 0.0234),
        (10_000, 0, 0, 0.045),
        (10_000, 0, 10_000, 0.0525),
        (10_000, 7_000, 5_000, 0.06585),
        (10_000, 12_000, 0, 0.0486),
    ] {
        let cost = estimate_cost_usd("claude-sonnet-4", input, 1_000, read, write, 0);
        assert!(
            (cost - expected).abs() < 1e-9,
            "read={read} write={write} cost={cost}"
        );
    }
}

#[test]
fn overlarge_cache_total_is_exclusive_even_if_the_sum_overflows() {
    let max = u64::MAX;
    let cost = estimate_cost_usd("claude-sonnet-4", max, 0, max, max, 0);
    let expected = max as f64 * (3.0 + 0.30 + 3.75) / 1_000_000.0;
    assert!((cost / expected - 1.0).abs() < 1e-12, "got {cost}");
}

use std::sync::Arc;
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::storage::stateless_ingest::{StatelessDurability, StatelessS3Config};
use trajectdb::{DbConfig, Span, SpanId, TraceId, TrajectDb};

fn billable(id: u64, cost: f64) -> Span {
    Span {
        trace_id: TraceId((id as u128).to_be_bytes()),
        span_id: SpanId(id.to_be_bytes()),
        name: format!("billable-{id}"),
        model: "claude-sonnet-4".into(),
        input_tokens: 10_000,
        output_tokens: 1_000,
        cache_read_tokens: 3_000,
        cache_write_tokens: 5_000,
        cost_usd: cost,
        start_ns: 1_733_990_000_000_000_000 + id,
        end_ns: 1_733_990_001_000_000_000 + id,
        ..Default::default()
    }
}

fn check_costs(db: &TrajectDb, expected: &[f64]) {
    let result = db
        .query("SELECT name, cost_usd FROM spans ORDER BY name")
        .unwrap();
    assert_eq!(result.rows.len(), expected.len());
    for (row, expected) in result.rows.iter().zip(expected) {
        let actual = row[1].as_f64().unwrap();
        assert!(
            (actual - expected).abs() < 1e-9,
            "{row:?}, expected {expected}"
        );
    }
}

#[test]
fn typed_lww_prices_new_winners_but_does_not_reprice_historical_rows() {
    for durability in [StatelessDurability::Sync, StatelessDurability::Async] {
        let dir = std::env::temp_dir().join(format!("tra186-{}", SpanId::new_random().to_hex()));
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let open = |path: &str, estimate| {
            let cfg = StatelessS3Config::new("pricing", dir.join(format!("{path}-cache")))
                .with_durability(durability)
                .with_manifest_poll_ttl_ms(0);
            let mut db = DbConfig::new(dir.join(path)).with_stateless_s3(store.clone(), cfg);
            db.auto_cost_estimation = estimate;
            TrajectDb::open(db).unwrap()
        };
        let db = open("old", false);
        db.ingest_spans_lww(vec![billable(1, 0.0), billable(2, 0.075)])
            .unwrap();
        db.flush().unwrap();
        check_costs(&db, &[0.0, 0.075]);
        drop(db);

        let db = open("new", true);
        db.ingest_spans_lww(vec![billable(3, 0.0), billable(4, 0.5)])
            .unwrap();
        db.ingest_spans_dedup(vec![billable(5, 0.0)]).unwrap();
        db.flush().unwrap();
        let want = [0.0, 0.075, 0.04065, 0.5, 0.04065];
        check_costs(&db, &want);
        db.stateless_s3()
            .unwrap()
            .compact_segments(2)
            .unwrap()
            .expect("merged segments");
        drop(db);
        let reader = open("cold", true);
        check_costs(&reader, &want);
        drop(reader);
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn wal_recovery_keeps_an_unpriced_zero_and_previously_supplied_cost() {
    let dir = std::env::temp_dir().join(format!("tra186-local-{}", SpanId::new_random().to_hex()));
    let mut cfg = DbConfig::new(&dir);
    cfg.auto_cost_estimation = false;
    let writer = TrajectDb::open(cfg).unwrap();
    writer
        .ingest_spans_lww(vec![billable(1, 0.0), billable(2, 0.075)])
        .unwrap();
    writer.sync_wal().unwrap();
    drop(writer);
    let reader = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    check_costs(&reader, &[0.0, 0.075]);
    reader.ingest_spans_lww(vec![billable(3, 0.0)]).unwrap();
    check_costs(&reader, &[0.0, 0.075, 0.04065]);
    drop(reader);
    let _ = std::fs::remove_dir_all(dir);
}
