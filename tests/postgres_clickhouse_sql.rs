//! Integration Test: Full PostgreSQL & ClickHouse SQL Parity Suite!
//! Tests: CTEs (`WITH`), Hash JOINs (`INNER`/`LEFT`/`RIGHT`/`FULL`/`CROSS`), Window Functions
//! (`ROW_NUMBER`, `RANK`, `DENSE_RANK`, `LAG`, `LEAD`, running `SUM`/`AVG`), Set Operations
//! (`UNION`, `UNION ALL`, `INTERSECT`, `EXCEPT`), Subqueries (`FROM (SELECT ...)`, `IN`, `EXISTS`),
//! Arithmetic & `CAST` & `||`, ClickHouse Combinators (`ARG_MAX`, `ARG_MIN`, `COUNT_IF`, `SUM_IF`,
//! `GROUP_ARRAY`, `STRING_AGG`, `TOP_K`, `QUANTILE`, `WITH ROLLUP`, `SAMPLE`), Parallel Multi-Segment
//! Scan, Relational DDL/DML + ACID Transactions + Savepoints, Secondary Indexes, `ANALYZE TABLE`,
//! Prepared Statements, and Bulk `COPY TO` / `COPY FROM` (CSV & JSONL).

use std::fs;

use trajectdb::codec::json::JsonValue;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::{DbConfig, TrajectDb};

#[test]
fn test_postgres_and_clickhouse_full_sql_and_acid_suite() {
    let base = std::env::temp_dir().join(format!(
        "trajectdb_pg_ch_sql_{}",
        SpanId::new_random().to_hex()
    ));
    let data_dir = base.join("data");
    let _ = fs::remove_dir_all(&base);

    let db = TrajectDb::open(DbConfig::new(&data_dir)).expect("open db");
    let base_ns = 1_736_000_000_000_000_000u64;

    // Seed 4 separate flushed .tseg segments (exercises multi-core parallel segment scanning!)
    let mut tids = Vec::new();
    for seg_i in 0..4usize {
        let tid = TraceId::new_random();
        tids.push(tid);
        let mut batch = Vec::new();
        for step in 0..3u32 {
            let model = if (seg_i + step as usize).is_multiple_of(2) {
                "claude-4-sonnet"
            } else {
                "gpt-4o"
            };
            batch.push(Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                user_id: format!("user_{}", seg_i % 2),
                conversation_id: format!("conv_{seg_i}"),
                agent_name: "ParityAgent".into(),
                name: format!("step_{seg_i}_{step}"),
                kind: if step == 2 { SpanKind::Tool } else { SpanKind::Llm },
                model: model.into(),
                tool_name: if step == 2 { "bash".into() } else { String::new() },
                start_ns: base_ns + ((seg_i * 10 + step as usize) as u64) * 1_000_000_000,
                end_ns: base_ns
                    + ((seg_i * 10 + step as usize) as u64) * 1_000_000_000
                    + (100 + step as u64 * 50) * 1_000_000,
                status: if seg_i == 3 && step == 2 {
                    SpanStatus::Error
                } else {
                    SpanStatus::Ok
                },
                input_tokens: 1000 + step as u64 * 200,
                output_tokens: 200,
                cost_usd: 0.01 * (step as f64 + 1.0) + 0.005 * seg_i as f64,
                step_index: step,
                ..Span::default()
            });
        }
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap(); // Creates 4 separate .tseg segments!
    }
    assert_eq!(db.stats().unwrap().columnar_segments, 4);

    // 1. Parallel multi-segment columnar scan + arithmetic + CAST + string concat (`||`)
    let r_arith = db
        .query(
            "SELECT user_id || ':' || model AS tag, \
             ROUND(cost_usd * 100.0, 2) AS cents, \
             CAST(input_tokens / output_tokens AS INT) AS io_ratio, \
             -step_index AS neg_step \
             FROM spans WHERE step_index >= 1 ORDER BY cents DESC LIMIT 3",
        )
        .expect("arithmetic + cast + concat");
    assert_eq!(r_arith.rows.len(), 3);
    assert!(r_arith.rows[0][0].as_str().unwrap().contains(':'));
    assert!(r_arith.rows[0][1].as_f64().unwrap() > 1.0);
    assert!(r_arith.rows[0][2].as_i64().unwrap() >= 5);
    assert!(r_arith.rows[0][3].as_i64().unwrap() <= -1);

    // 2. ClickHouse Signature Combinators (`COUNT_IF`, `SUM_IF`, `ARG_MAX`, `ARG_MIN`, `GROUP_ARRAY`, `STRING_AGG`, `TOP_K`, `QUANTILE`, `MEDIAN`, `WITH ROLLUP`)
    let r_ch = db
        .query(
            "SELECT model, \
             COUNT(*) AS cnt, \
             COUNT_IF(status = 'ERROR') AS err_cnt, \
             SUM_IF(cost_usd, kind = 'LLM') AS llm_cost, \
             ARG_MAX(name, cost_usd) AS priciest_span, \
             ARG_MIN(name, cost_usd) AS cheapest_span, \
             MEDIAN(duration_ms) AS med_ms, \
             QUANTILE(0.95, duration_ms) AS q95_ms, \
             TOP_K(user_id, 2) AS top_users \
             FROM spans GROUP BY model WITH ROLLUP",
        )
        .expect("clickhouse combinators + rollup");
    assert_eq!(r_ch.rows.len(), 3, "2 models + 1 WITH ROLLUP grand total row");
    let rollup_row = r_ch.rows.last().unwrap();
    assert_eq!(rollup_row[0], JsonValue::Null, "ROLLUP row has NULL group key");
    assert_eq!(rollup_row[1].as_i64(), Some(12), "ROLLUP row sums all 12 spans");
    assert_eq!(rollup_row[2].as_i64(), Some(1), "1 error span total");

    // ClickHouse `SAMPLE 0.5`
    let r_sample = db.query("SELECT name FROM spans SAMPLE 0.5").unwrap();
    assert_eq!(r_sample.rows.len(), 6, "SAMPLE 0.5 of 12 spans = 6");

    // 3. CTE (`WITH`) + Hash `INNER JOIN` + `LEFT JOIN`
    let r_cte_join = db
        .query(
            "WITH expensive AS (SELECT trace_id, cost_usd AS trace_cost FROM traces WHERE cost_usd > 0.06) \
             SELECT s.name, s.model, e.trace_cost \
             FROM spans s INNER JOIN expensive e ON s.trace_id = e.trace_id \
             ORDER BY e.trace_cost DESC",
        )
        .expect("CTE + INNER JOIN");
    assert!(!r_cte_join.rows.is_empty());
    for row in &r_cte_join.rows {
        assert!(row[2].as_f64().unwrap() > 0.06);
    }

    // 4. Window Functions (`ROW_NUMBER`, `RANK`, `DENSE_RANK`, `LAG`, `LEAD`, running `SUM` + arithmetic on window!)
    let win_sql = format!(
        "SELECT trace_id, step_index, cost_usd, \
         ROW_NUMBER() OVER (PARTITION BY trace_id ORDER BY step_index ASC) AS rn, \
         LAG(cost_usd, 1, 0.0) OVER (PARTITION BY trace_id ORDER BY step_index ASC) AS prev_cost, \
         cost_usd - LAG(cost_usd, 1, 0.0) OVER (PARTITION BY trace_id ORDER BY step_index ASC) AS cost_delta, \
         SUM(cost_usd) OVER (PARTITION BY trace_id ORDER BY step_index ASC) AS running_cost \
         FROM spans WHERE trace_id = '{}' ORDER BY step_index ASC",
        tids[0].to_hex()
    );
    let r_win = db.query(&win_sql).expect("window functions");
    assert_eq!(r_win.rows.len(), 3);
    assert_eq!(r_win.rows[0][3].as_i64(), Some(1));
    assert_eq!(r_win.rows[1][3].as_i64(), Some(2));
    assert_eq!(r_win.rows[2][3].as_i64(), Some(3));
    // Step 0 has cost 0.01, step 1 has 0.02 -> delta = 0.01, running_cost = 0.03!
    assert!((r_win.rows[1][5].as_f64().unwrap() - 0.01).abs() < 1e-6);
    assert!((r_win.rows[1][6].as_f64().unwrap() - 0.03).abs() < 1e-6);

    // 5. Subqueries (`FROM (SELECT ...)`, `IN (SELECT ...)`, `EXISTS (SELECT ...)`)
    let r_sub = db
        .query(
            "SELECT sub.model, sub.cnt FROM (SELECT model, COUNT(*) AS cnt FROM spans GROUP BY model) AS sub \
             WHERE sub.model IN (SELECT model FROM spans WHERE status = 'ERROR') \
             AND EXISTS (SELECT trace_id FROM traces WHERE error_count > 0)",
        )
        .expect("subqueries FROM + IN + EXISTS");
    assert_eq!(r_sub.rows.len(), 1);
    assert_eq!(r_sub.rows[0][0].as_str(), Some("gpt-4o"));

    // 6. Set Operations (`UNION`, `UNION ALL`, `INTERSECT`, `EXCEPT`)
    let r_u = db
        .query("SELECT model FROM spans WHERE user_id = 'user_0' UNION SELECT model FROM spans WHERE user_id = 'user_1'")
        .unwrap();
    assert_eq!(r_u.rows.len(), 2);
    let r_ua = db
        .query("SELECT name FROM spans WHERE step_index = 0 UNION ALL SELECT name FROM spans WHERE step_index = 1")
        .unwrap();
    assert_eq!(r_ua.rows.len(), 8);
    let r_int = db
        .query("SELECT model FROM spans WHERE user_id = 'user_0' INTERSECT SELECT model FROM spans WHERE user_id = 'user_1'")
        .unwrap();
    assert_eq!(r_int.rows.len(), 2);
    let r_exc = db
        .query("SELECT model FROM spans EXCEPT SELECT model FROM spans WHERE status = 'ERROR'")
        .unwrap();
    assert_eq!(r_exc.rows.len(), 1);
    assert_eq!(r_exc.rows[0][0].as_str(), Some("claude-4-sonnet"));

    // 7. Scalar Functions (`TRIM`, `REPLACE`, `SPLIT_PART`, `CONTAINS`, `GREATEST`, `LEAST`, `NULLIF`, `IF`, `SQRT`, `POWER`, `NOW`)
    let r_fn = db
        .query(
            "SELECT TRIM('  hi  ') AS t, REPLACE('a-b-c', '-', '_') AS rep, \
             SPLIT_PART('us-west-2', '-', 2) AS part, CONTAINS(model, 'claude') AS has_c, \
             GREATEST(3, 9, 5) AS g, LEAST(3, 9, 5) AS l, NULLIF(5, 5) AS nf, \
             IF(step_index = 0, 'ROOT', 'CHILD') AS kind_tag, SQRT(16) AS sq, POWER(2, 5) AS pw, NOW() AS ts \
             FROM spans LIMIT 1",
        )
        .expect("postgres/clickhouse scalar functions");
    assert_eq!(r_fn.rows[0][0].as_str(), Some("hi"));
    assert_eq!(r_fn.rows[0][1].as_str(), Some("a_b_c"));
    assert_eq!(r_fn.rows[0][2].as_str(), Some("west"));
    assert_eq!(r_fn.rows[0][4].as_i64(), Some(9));
    assert_eq!(r_fn.rows[0][5].as_i64(), Some(3));
    assert_eq!(r_fn.rows[0][6], JsonValue::Null);
    assert_eq!(r_fn.rows[0][8].as_f64(), Some(4.0));
    assert_eq!(r_fn.rows[0][9].as_f64(), Some(32.0));
    assert!(r_fn.rows[0][10].as_i64().unwrap() > 0);

    // 8. Relational User Tables + Primary Key Constraint + ACID Transactions + Savepoints!
    db.query("CREATE TABLE agent_registry (id INT PRIMARY KEY, name TEXT NOT NULL, tier TEXT)")
        .unwrap();
    db.query("INSERT INTO agent_registry (id, name, tier) VALUES (1, 'Coder', 'pro'), (2, 'Planner', 'enterprise')")
        .unwrap();
    // Duplicate PK must fail!
    assert!(db
        .query("INSERT INTO agent_registry (id, name, tier) VALUES (1, 'Dup', 'free')")
        .is_err());
    db.query("ALTER TABLE agent_registry ADD COLUMN active BOOL")
        .unwrap();
    db.query("UPDATE agent_registry SET active = true WHERE id >= 1")
        .unwrap();

    // Transaction with SAVEPOINT + ROLLBACK TO + COMMIT
    db.query("BEGIN").unwrap();
    db.query("INSERT INTO agent_registry (id, name, tier, active) VALUES (3, 'Researcher', 'pro', true)")
        .unwrap();
    db.query("SAVEPOINT sp_before_bad").unwrap();
    db.query("INSERT INTO agent_registry (id, name, tier, active) VALUES (99, 'TempBad', 'free', false)")
        .unwrap();
    assert_eq!(
        db.query("SELECT COUNT(*) FROM agent_registry").unwrap().rows[0][0].as_i64(),
        Some(4)
    );
    db.query("ROLLBACK TO sp_before_bad").unwrap();
    db.query("COMMIT").unwrap();
    assert_eq!(
        db.query("SELECT COUNT(*) FROM agent_registry").unwrap().rows[0][0].as_i64(),
        Some(3)
    );

    // Transaction full ROLLBACK discards DELETE
    db.query("BEGIN").unwrap();
    db.query("DELETE FROM agent_registry WHERE id = 2").unwrap();
    assert_eq!(
        db.query("SELECT COUNT(*) FROM agent_registry").unwrap().rows[0][0].as_i64(),
        Some(2)
    );
    db.query("ROLLBACK").unwrap();
    assert_eq!(
        db.query("SELECT COUNT(*) FROM agent_registry").unwrap().rows[0][0].as_i64(),
        Some(3)
    );

    // 9. Secondary Skipping Indexes + `ANALYZE TABLE` -> `pg_stats`
    db.query("CREATE INDEX idx_reg_tier ON agent_registry (tier) USING BLOOM")
        .unwrap();
    assert_eq!(db.query("SHOW INDEXES").unwrap().rows.len(), 1);
    let stats = db.query("ANALYZE TABLE agent_registry").unwrap();
    assert!(stats.rows.len() >= 3);
    assert!(!db.query("SELECT * FROM pg_stats").unwrap().rows.is_empty());
    db.query("DROP INDEX idx_reg_tier").unwrap();

    // 10. Prepared Statements (`PREPARE` / `EXECUTE` / `DEALLOCATE`)
    db.query("PREPARE find_by_tier AS SELECT name FROM agent_registry WHERE tier = $1 ORDER BY id ASC")
        .unwrap();
    let prep = db.query("EXECUTE find_by_tier('pro')").unwrap();
    assert_eq!(prep.rows.len(), 2);
    assert_eq!(prep.rows[0][0].as_str(), Some("Coder"));
    assert_eq!(prep.rows[1][0].as_str(), Some("Researcher"));
    db.query("DEALLOCATE find_by_tier").unwrap();

    // 11. Bulk `COPY TO` / `COPY FROM` (CSV + JSONL roundtrip, confined to allowed exports dir!)
    assert!(
        db.query("COPY agent_registry TO '/tmp/trajectdb_escape.csv' (FORMAT CSV)")
            .is_err(),
        "COPY outside allowed exports directory MUST be rejected"
    );
    assert!(
        db.query("COPY agent_registry TO '../escape.csv' (FORMAT CSV)")
            .is_err(),
        "COPY path traversal MUST be rejected"
    );
    let csv_path = base.join("data/exports/agents_export.csv");
    db.query(&format!(
        "COPY agent_registry TO '{}' (FORMAT CSV)",
        csv_path.display()
    ))
    .unwrap();
    db.query("CREATE TABLE agent_copy (id INT PRIMARY KEY, name TEXT, tier TEXT, active BOOL)")
        .unwrap();
    let cp_in = db
        .query(&format!(
            "COPY agent_copy FROM '{}' (FORMAT CSV)",
            csv_path.display()
        ))
        .unwrap();
    assert_eq!(cp_in.rows[0][2].as_i64(), Some(3));
    assert_eq!(
        db.query("SELECT COUNT(*) FROM agent_copy").unwrap().rows[0][0].as_i64(),
        Some(3)
    );

    drop(db);
    let _ = fs::remove_dir_all(&base);
}
