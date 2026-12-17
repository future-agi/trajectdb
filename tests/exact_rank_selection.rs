//! Exact rank selection on the vectorized `spans` aggregation: shared sample
//! slots, repeated evaluation, spill, and one memory charge per sample.
use trajectdb::codec::json::JsonValue;
use trajectdb::query::executor::{QueryExecutionContext, execute_statement_with_ctx};
use trajectdb::query::parser::parse_query;
use trajectdb::{DbConfig, Span, SpanId, TraceId, TrajectDb};

const BASE: i64 = 1_700_000_000_000_000_001;

/// 8,192 spans in two flushed segments of 4,096. Span `i` has model `m{i % 512}`
/// (16 spans per model), `start_ns = BASE + i`, `duration_ns = 1 + (97 * i) % 8192`
/// (a permutation of `1..=8192`), `input_tokens = i / 1024 + 10` and
/// `cost_usd = (i / 512) * 0.5`.
fn fixture(test: impl FnOnce(&TrajectDb)) {
    let path = std::env::temp_dir().join(format!("ranks_{}", SpanId::new_random().to_hex()));
    let mut cfg = DbConfig::new(&path);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    for first in [0u64, 4096] {
        db.ingest_spans(
            (first..first + 4096)
                .map(|i| Span {
                    trace_id: TraceId(((i + 1) as u128).to_be_bytes()),
                    span_id: SpanId((i + 1).to_be_bytes()),
                    start_ns: BASE as u64 + i,
                    end_ns: BASE as u64 + i + 1 + (i * 97) % 8192,
                    model: format!("m{:03}", i % 512),
                    input_tokens: i / 1024 + 10,
                    cost_usd: (i / 512) as f64 * 0.5,
                    ..Span::default()
                })
                .collect(),
        )
        .unwrap();
        db.flush().unwrap();
    }
    test(&db);
    drop(db);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn many_small_exact_groups_pay_for_samples_without_sketches() {
    fixture(|db| {
        // 512 groups of 16 samples and two sample buffers per group: Int64
        // `start_ns` for PERCENTILE_DISC, and one `duration_ns` buffer shared by
        // quantilesExact and quantileExact. A fixed sketch-sized reserve of 8 KiB
        // per exact buffer would need more than 8 MiB here.
        let sql = "SELECT model, PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY start_ns DESC) AS d, \
                   quantilesExact(1, 0.5, 0.25, 0.5, 0)(duration_ns) AS q, \
                   quantileExact(0.5, duration_ns) AS m \
                   FROM spans GROUP BY model ORDER BY d";
        let run = |limit: usize| {
            let ctx = QueryExecutionContext::new(None, limit, None);
            execute_statement_with_ctx(db, parse_query(sql).unwrap(), None, "__default__", &ctx)
        };
        let too_small = run(32 * 1024).unwrap_err();
        assert!(too_small.to_string().contains("memory"), "{too_small}");
        let result = run(4 * 1024 * 1024).unwrap();
        assert_eq!(result.rows.len(), 512);
        for (g, row) in result.rows.iter().enumerate() {
            let g = g as i64;
            // Group g holds start_ns = BASE + g + 512k and, once sorted,
            // duration_ns = 1 + a + 512k for k in 0..16, where a = 97g mod 512.
            let a = 97 * g % 512;
            let duration = |k: i64| Some((1 + a + 512 * k) as f64);
            assert_eq!(row[0].as_str(), Some(format!("m{g:03}").as_str()));
            assert_eq!(row[1], JsonValue::Int(BASE + g + 512 * 8));
            let levels: Vec<Option<f64>> = row[2]
                .as_array()
                .expect("quantilesExact returns an array")
                .iter()
                .map(JsonValue::as_f64)
                .collect();
            assert_eq!(levels, [15, 8, 4, 8, 0].map(duration), "m{g:03}");
            assert_eq!(row[3].as_f64(), duration(8), "m{g:03}");
        }
    });
}

#[test]
fn exact_shared_samples_survive_repeated_evaluation_and_spill() {
    fixture(|db| {
        // Every aggregate reads one shared `cost_usd` buffer per group, holding
        // 0.0, 0.5, ..., 7.5: PERCENTILE_DISC, quantilesExact with a repeated
        // level, median, p25 and the HAVING median select ranks in it in turn.
        let sql = "SELECT model, PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY cost_usd), \
                   quantilesExact(0.9, 0.01, 0.9, 0.5)(cost_usd), median(cost_usd), p25(cost_usd) \
                   FROM spans GROUP BY model HAVING median(cost_usd) > 3 ORDER BY model";
        let expected = db.query(sql).unwrap();
        assert_eq!(expected.rows.len(), 512);
        for (g, row) in expected.rows.iter().enumerate() {
            assert_eq!(row[0].as_str(), Some(format!("m{g:03}").as_str()));
            assert_eq!(row[1], JsonValue::Float(3.5));
            assert_eq!(
                row[2],
                JsonValue::Array(vec![
                    JsonValue::Float(7.0),
                    JsonValue::Float(0.0),
                    JsonValue::Float(7.0),
                    JsonValue::Float(4.0),
                ])
            );
            assert_eq!(row[3], JsonValue::Float(3.75));
            assert_eq!(row[4], JsonValue::Float(1.875));
        }
        let spill =
            std::env::temp_dir().join(format!("rankspill_{}", SpanId::new_random().to_hex()));
        std::fs::create_dir_all(&spill).unwrap();
        let ctx = QueryExecutionContext::default().with_spill(spill.clone(), 32 * 1024);
        let actual =
            execute_statement_with_ctx(db, parse_query(sql).unwrap(), None, "__default__", &ctx);
        let _ = std::fs::remove_dir_all(&spill);
        let actual = actual.unwrap();
        assert!(
            ctx.exec_stats.agg_spill_flushes() > 0,
            "512 groups over a 32 KiB threshold must spill"
        );
        assert_eq!(actual.rows, expected.rows);
    });
}

#[test]
fn unfiltered_and_masked_integer_ranks_match_ordered_input() {
    fixture(|db| {
        // Ungrouped, unfiltered PERCENTILE_DISC over one integer column appends
        // the decoded column to a single Int64 buffer shared by both directions.
        // input_tokens holds runs of 10..=17, 1,024 times each; start_ns values
        // are above 2^53; duration_ns is a permutation of 1..=8192.
        for (column, asc, desc) in [
            ("input_tokens", 13, 14),
            ("start_ns", BASE + 4095, BASE + 4096),
            ("duration_ns", 4096, 4097),
        ] {
            let sql = format!(
                "SELECT PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY {column}), \
                 PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY {column} DESC) FROM spans"
            );
            // 8,192 samples of 8 bytes exceed a 32 KiB budget.
            let ctx = QueryExecutionContext::new(None, 32 * 1024, None);
            let err =
                execute_statement_with_ctx(db, parse_query(&sql).unwrap(), None, "__default__", &ctx)
                    .unwrap_err();
            assert!(err.to_string().contains("memory"), "{column}: {err}");
            let result = db.query(&sql).unwrap();
            assert_eq!(
                result.rows,
                vec![vec![JsonValue::Int(asc), JsonValue::Int(desc)]],
                "{column}"
            );
        }
        // Mixed plans keep row-at-a-time accumulation, with and without a row
        // mask: one buffer shared by quantileExact and quantilesExact, and one
        // Int64 buffer shared by both PERCENTILE_DISC directions. The selected
        // durations are a permutation of 1..=n.
        for (filter, n) in [("", 8192i64), ("WHERE duration_ns <= 4096", 4096)] {
            let sql = format!(
                "SELECT quantileExact(0.5)(duration_ns), \
                 PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY duration_ns), \
                 PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY duration_ns DESC), \
                 quantilesExact(1, 0, 0.5, 0.5, 0.25)(duration_ns) FROM spans {filter}"
            );
            let result = db.query(&sql).unwrap();
            let row = &result.rows[0];
            assert_eq!(row[0].as_f64(), Some((n / 2 + 1) as f64), "{filter}");
            assert_eq!(row[1], JsonValue::Int(n / 2), "{filter}");
            assert_eq!(row[2], JsonValue::Int(n / 2 + 1), "{filter}");
            let levels: Vec<Option<f64>> = row[3]
                .as_array()
                .expect("quantilesExact returns an array")
                .iter()
                .map(JsonValue::as_f64)
                .collect();
            assert_eq!(
                levels,
                [n, 1, n / 2 + 1, n / 2 + 1, n / 4 + 1].map(|v| Some(v as f64)),
                "{filter}"
            );
        }
    });
}
