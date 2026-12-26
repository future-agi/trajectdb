//! SQL numeric comparison parity for projections, view filters and mixed data.
use std::path::PathBuf;
use trajectdb::codec::json::JsonValue;
use trajectdb::{DbConfig, Result, Span, SpanId, TraceId, TrajectDb};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn with_db(check: impl FnOnce(&TrajectDb) -> Result<()>) -> Result<()> {
    let root =
        Scratch(std::env::temp_dir().join(format!("tra226_{}", SpanId::new_random().to_hex())));
    let mut cfg = DbConfig::new(&root.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg)?;
    check(&db)
}

fn ints(db: &TrajectDb, sql: &str, expected: &[i64]) -> Result<()> {
    let result = db.query(sql)?;
    assert_eq!(
        result.rows,
        expected
            .iter()
            .map(|&i| vec![JsonValue::Int(i)])
            .collect::<Vec<_>>(),
        "{sql}"
    );
    Ok(())
}

fn invalid(db: &TrajectDb, sql: &str) {
    let err = db.query(sql).expect_err(sql);
    assert!(err.to_string().contains("22P02"), "{sql}: {err}");
}

#[test]
fn live_views_defer_ambiguous_conversions_and_preserve_numeric_equality() -> Result<()> {
    with_db(|db| {
        db.query("CREATE TABLE readings (id Int64, n Int64, amount Float64, label String) ENGINE=MergeTree ORDER BY id")?;
        db.query("INSERT INTO readings VALUES (1,60,1.5,'500'), (2,1200,0.5,'0500')")?;
        db.query("CREATE VIEW displayed AS SELECT id AS rid, n, amount, label, CASE WHEN id=1 THEN '0.50' ELSE amount END AS fee FROM readings")?;
        for _ in 0..2 {
            for predicate in [
                "n='01200'",
                "'01200'=n",
                "amount='0.50'",
                "n>label",
                "n>=concat('5','00')",
                "n BETWEEN label AND '2000'",
                "label='0500'",
            ] {
                ints(
                    db,
                    &format!("SELECT rid FROM displayed WHERE {predicate}"),
                    &[2],
                )?;
            }
            ints(db, "SELECT rid FROM displayed WHERE label='500'", &[1])?;
            ints(
                db,
                "SELECT rid FROM displayed WHERE label=500 ORDER BY rid",
                &[1, 2],
            )?;
            invalid(db, "SELECT rid FROM displayed WHERE n='bad'");
            invalid(db, "SELECT rid FROM displayed WHERE n>concat('ba','d')");
            // The scalar aggregate loads the view before the join. The same
            // equality must match both a text cell and a floating-point cell.
            ints(
                db,
                "SELECT r.id FROM readings r INNER JOIN displayed d ON r.id=d.rid
                       WHERE d.fee='0.50' AND d.n >= (SELECT MIN(n) FROM displayed) ORDER BY r.id",
                &[1, 2],
            )?;
            db.flush()?;
        }
        Ok(())
    })
}

#[test]
fn extras_do_not_retype_declared_columns() -> Result<()> {
    with_db(|db| {
        db.query("CREATE TABLE flex (id Int64, prompt_version String) ENGINE=MergeTree ORDER BY id SETTINGS allow_extra_columns=1")?;
        db.query("INSERT INTO flex (id,prompt_version,revision) VALUES (1,'12',12),(2,'latest','alice'),(3,'012','012')")?;
        for _ in 0..2 {
            ints(db, "SELECT id FROM flex WHERE revision='alice'", &[2])?;
            ints(
                db,
                "SELECT id FROM flex WHERE revision IN ('alice','012') ORDER BY id",
                &[1, 2, 3],
            )?;
            ints(db, "SELECT id FROM flex WHERE prompt_version='012'", &[3])?;
            invalid(db, "SELECT id FROM flex WHERE prompt_version=12");
            invalid(db, "SELECT id FROM flex WHERE id='invalid'");
            db.flush()?;
        }
        db.query("UPDATE flex SET prompt_version='marked' WHERE revision='alice'")?;
        ints(
            db,
            "SELECT id FROM flex WHERE prompt_version='marked'",
            &[2],
        )?;
        db.query("DELETE FROM flex WHERE revision='alice'")?;
        ints(db, "SELECT id FROM flex ORDER BY id", &[1, 3])
    })
}

#[test]
fn promoted_and_json_attributes_match_across_scan_plans() -> Result<()> {
    with_db(|db| {
        let values = [
            JsonValue::Int(12),
            JsonValue::String("alice".into()),
            JsonValue::String("012".into()),
            JsonValue::String("12".into()),
        ];
        for (i, value) in values.into_iter().enumerate() {
            let mut span = Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: "sample".into(),
                model: "text".into(),
                input_tokens: i as u64 + 1,
                start_ns: 1_767_225_600_000_000_000 + i as u64,
                end_ns: 1_767_225_600_000_001_000 + i as u64,
                ..Span::default()
            };
            for key in ["prompt_version", "project_id", "code"] {
                span.attributes.insert(key.into(), value.clone());
            }
            db.ingest_span(span)?;
            if i == 0 {
                db.flush()?;
            }
        }
        for _ in 0..2 {
            for (pred, expected) in [
                ("prompt_version='alice'", vec![2]),
                ("prompt_version='012'", vec![1, 3]),
                ("prompt_version IN ('alice','012')", vec![1, 2, 3]),
                ("COALESCE(prompt_version,'na')='alice'", vec![2]),
                ("project_id='012'", vec![1, 3]),
                ("attributes->'project_id'='012'", vec![1, 3]),
                ("attributes->'code' BETWEEN 10 AND 20", vec![1, 3, 4]),
                ("attributes->'code' > 10", vec![1, 3, 4]),
            ] {
                ints(
                    db,
                    &format!("SELECT input_tokens FROM spans WHERE {pred} ORDER BY 1"),
                    &expected,
                )?;
                ints(
                    db,
                    &format!("SELECT count(*) FROM spans WHERE {pred}"),
                    &[expected.len() as i64],
                )?;
            }
            ints(
                db,
                "SELECT s.input_tokens FROM spans s WHERE s.prompt_version='alice'",
                &[2],
            )?;
            invalid(
                db,
                "SELECT input_tokens FROM spans WHERE input_tokens >= 'not-a-number'",
            );
            invalid(db, "SELECT input_tokens FROM spans WHERE model=5");
            db.flush()?;
        }
        db.query("DELETE FROM spans WHERE prompt_version='012'")?;
        ints(db, "SELECT input_tokens FROM spans ORDER BY 1", &[2, 4])
    })
}

#[test]
fn altered_tables_use_the_same_bounds_even_when_empty() -> Result<()> {
    with_db(|db| {
        for (table, schema) in [
            (
                "custom_values",
                "(n Int64, marker String) ENGINE=MergeTree ORDER BY n",
            ),
            ("rel_values", "(n INT, marker TEXT)"),
        ] {
            db.query(&format!("CREATE TABLE {table} {schema}"))?;
            invalid(db, &format!("ALTER TABLE {table} DELETE WHERE n='invalid'"));
            invalid(
                db,
                &format!("ALTER TABLE {table} UPDATE marker='x' WHERE n > 'NaN'"),
            );
            db.query(&format!(
                "INSERT INTO {table} VALUES (60,'low'), (1200,'high')"
            ))?;
            db.query(&format!(
                "ALTER TABLE {table} UPDATE marker='chosen' WHERE n BETWEEN '500' AND '2000'"
            ))?;
            ints(
                db,
                &format!("SELECT n FROM {table} WHERE marker='chosen'"),
                &[1200],
            )?;
            db.query(&format!("ALTER TABLE {table} DELETE WHERE n IN ('01200')"))?;
            ints(db, &format!("SELECT n FROM {table}"), &[60])?;
        }
        invalid(db, "ALTER TABLE spans DELETE WHERE input_tokens>'bad'");
        Ok(())
    })
}

#[test]
fn wide_numeric_text_masks_survive_flush() -> Result<()> {
    with_db(|db| {
        const B: i64 = 1_700_000_000_000_000_001;
        for (i, value) in [
            (B - 1).to_string(),
            B.to_string(),
            (B + 1).to_string(),
            "abc".into(),
            "".into(),
        ]
        .into_iter()
        .enumerate()
        {
            let mut span = Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: "sample".into(),
                input_tokens: i as u64 + 1,
                start_ns: B as u64 + i as u64,
                end_ns: B as u64 + i as u64 + 1,
                ..Span::default()
            };
            if !value.is_empty() {
                let n = B - 1 + i as i64;
                span.attributes.insert("t".into(), JsonValue::String(value));
                span.attributes
                    .insert("negative".into(), JsonValue::String((-n).to_string()));
                span.attributes
                    .insert("padded".into(), JsonValue::String(format!(" {n} ")));
                span.attributes.insert("wide".into(), JsonValue::Int(n));
                span.attributes
                    .insert("rounded".into(), JsonValue::Float(n as f64));
                span.attributes
                    .insert("flag".into(), JsonValue::Bool(i % 2 == 0));
            }
            db.ingest_span(span)?;
        }
        for flushed in [false, true] {
            if flushed {
                db.flush()?;
            }
            for (pred, expected) in [
                (format!("attributes['t'] > {B}"), vec![3]),
                (format!("attributes->'t' = {B}"), vec![2]),
                (format!("attributes.t != {B}"), vec![1, 3, 4]),
                (format!("{B} >= attributes->'t'"), vec![1, 2]),
                (
                    format!("attributes.t BETWEEN {B} AND {}", B + 1),
                    vec![2, 3],
                ),
                ("attributes.t > 5".into(), vec![1, 2, 3]),
                (format!("attributes->'negative' <= -{B}"), vec![2, 3, 4]),
                (format!("attributes->'padded' = {B}"), vec![2]),
                (format!("attributes->'wide' = {}.0", B - 1), vec![1]),
                (format!("attributes->'rounded' = {B}"), vec![]),
                (format!("attributes->'flag' != {B}"), vec![1, 2, 3, 4]),
            ] {
                ints(
                    db,
                    &format!("SELECT input_tokens FROM spans WHERE {pred} ORDER BY 1"),
                    &expected,
                )?;
                for distinct in ["", "DISTINCT"] {
                    ints(
                        db,
                        &format!("SELECT {distinct} count() FROM spans WHERE {pred}"),
                        &[expected.len() as i64],
                    )?;
                }
            }
        }
        assert_eq!(db.stats()?.query_cache_hits, 0);
        Ok(())
    })
}

#[test]
fn numeric_text_subquery_membership_matches_projection() -> Result<()> {
    numeric_text_subquery_membership(false)
}

#[test]
fn numeric_text_subquery_membership_matches_dml() -> Result<()> {
    with_db(|db| {
        db.query("CREATE TABLE choices (key String) ENGINE=MergeTree ORDER BY key")?;
        db.query("INSERT INTO choices VALUES ('500.0'),('other')")?;
        db.query("CREATE TABLE num_choices (n Int64) ENGINE=MergeTree ORDER BY n")?;
        db.query("INSERT INTO num_choices VALUES (500)")?;
        db.query("CREATE TABLE events (id Int64, marker String) ENGINE=MergeTree ORDER BY id SETTINGS allow_extra_columns=1")?;
        let rows: Vec<std::collections::BTreeMap<String, JsonValue>> = vec![
            [
                ("id".into(), JsonValue::Int(1)),
                ("code".into(), JsonValue::Int(500)),
                ("marker".into(), JsonValue::String("old".into())),
            ]
            .into_iter()
            .collect(),
            [
                ("id".into(), JsonValue::Int(2)),
                ("code".into(), JsonValue::String("500.0".into())),
                ("marker".into(), JsonValue::String("old".into())),
            ]
            .into_iter()
            .collect(),
            [
                ("id".into(), JsonValue::Int(3)),
                ("code".into(), JsonValue::String("500".into())),
                ("marker".into(), JsonValue::String("old".into())),
            ]
            .into_iter()
            .collect(),
            [
                ("id".into(), JsonValue::Int(4)),
                ("code".into(), JsonValue::String("unknown".into())),
                ("marker".into(), JsonValue::String("old".into())),
            ]
            .into_iter()
            .collect(),
        ];
        db.custom_tables().insert_rows("events", rows)?;
        // Against string subquery ('500.0', 'other'): Int(500) matches numerically and
        // String("500.0") matches as text; String("500") compares as text and does NOT match.
        db.query("UPDATE events SET marker='str_hit' WHERE code IN (SELECT key FROM choices)")?;
        ints(
            db,
            "SELECT id FROM events WHERE marker='str_hit' ORDER BY 1",
            &[1, 2],
        )?;
        // Against integer subquery (500): Int(500), String("500.0"), and String("500") all match.
        db.query("UPDATE events SET marker='num_hit' WHERE code IN (SELECT n FROM num_choices)")?;
        ints(
            db,
            "SELECT id FROM events WHERE marker='num_hit' ORDER BY 1",
            &[1, 2, 3],
        )?;
        Ok(())
    })
}

#[test]
fn numeric_text_subquery_membership_matches_declared_dml_columns() -> Result<()> {
    with_db(|db| {
        db.query("CREATE TABLE choices (key String) ENGINE=MergeTree ORDER BY key")?;
        db.query("INSERT INTO choices VALUES ('500.0'),('other')")?;
        db.query("CREATE TABLE num_choices (n Int64) ENGINE=MergeTree ORDER BY n")?;
        db.query("INSERT INTO num_choices VALUES (500)")?;
        db.query("CREATE TABLE typed_events (id Int64, amount Int64, label String, marker String) ENGINE=MergeTree ORDER BY id")?;
        db.query("INSERT INTO typed_events VALUES (1,500,'500','old'),(2,501,'500.0','old'),(3,7,'abc','old')")?;
        // A declared Int64 column against a String subquery with non-numeric keys ('500.0', 'other'):
        // 500 matches '500.0' numerically without raising 22P02 on 'other', for both UPDATE and DELETE.
        db.query("UPDATE typed_events SET marker='str_hit' WHERE amount IN (SELECT key FROM choices)")?;
        ints(
            db,
            "SELECT id FROM typed_events WHERE marker='str_hit' ORDER BY 1",
            &[1],
        )?;
        // A declared String column against an Int64 subquery: '500' and '500.0' match 500; 'abc' does not error.
        db.query("UPDATE typed_events SET marker='num_hit' WHERE label IN (SELECT n FROM num_choices)")?;
        ints(
            db,
            "SELECT id FROM typed_events WHERE marker='num_hit' ORDER BY 1",
            &[1, 2],
        )?;
        db.query("DELETE FROM typed_events WHERE amount IN (SELECT key FROM choices)")?;
        ints(db, "SELECT id FROM typed_events ORDER BY 1", &[2, 3])?;
        db.query("DELETE FROM typed_events WHERE label IN (SELECT n FROM num_choices)")?;
        ints(db, "SELECT id FROM typed_events ORDER BY 1", &[3])
    })
}

#[test]
fn wide_int_predicates_bypass_f64_expr_vm() -> Result<()> {
    with_db(|db| {
        db.query("CREATE TABLE wide_values (id Int64, k Int64) ENGINE=MergeTree ORDER BY id")?;
        let rows = (0..300)
            .map(|i| {
                format!(
                    "{{\"id\":{i},\"k\":{}}}\n",
                    1_700_000_000_000_000_000i64 + i
                )
            })
            .collect::<String>();
        db.custom_tables()
            .insert_json_each_row_columnar("wide_values", rows.as_bytes())?;
        ints(
            db,
            "SELECT count(*) FROM wide_values WHERE k > 1700000000000000000.0",
            &[299],
        )?;
        ints(
            db,
            "SELECT id FROM wide_values WHERE k = 1700000000000000000.0 ORDER BY id",
            &[0],
        )?;
        Ok(())
    })
}

#[test]
fn wide_timestamp_text_comparisons_preserve_nanoseconds() -> Result<()> {
    with_db(|db| {
        db.query("CREATE TABLE timestamp_values (id Int64, ts String) ENGINE=MergeTree ORDER BY id")?;
        db.query("INSERT INTO timestamp_values VALUES (1,'2023-11-14 22:13:20.000000001'),(2,'2023-11-14 22:13:20.000000000')")?;
        for _ in 0..2 {
            ints(
                db,
                "SELECT id FROM timestamp_values WHERE ts > 1700000000000000000.0 ORDER BY id",
                &[1],
            )?;
            ints(
                db,
                "SELECT id FROM timestamp_values WHERE ts = 1700000000000000000.0 ORDER BY id",
                &[2],
            )?;
            db.flush()?;
        }
        Ok(())
    })
}

#[test]
fn numeric_text_membership_in_large_subquery() -> Result<()> {
    numeric_text_subquery_membership(true)
}

fn numeric_text_subquery_membership(large: bool) -> Result<()> {
    with_db(|db| {
        db.query("CREATE TABLE choices (key String) ENGINE=MergeTree ORDER BY key")?;
        if large {
            for start in (0..500_000).step_by(50_000) {
                let data = (start..start + 50_000)
                    .map(|n| format!("{{\"key\":\"label_{n}\"}}\n"))
                    .collect::<String>();
                db.custom_tables()
                    .insert_json_each_row_columnar("choices", data.as_bytes())?;
            }
        }
        db.query("INSERT INTO choices VALUES ('500.0'),('unknown')")?;
        if large {
            ints(db, "SELECT count(*) FROM choices", &[500_002])?;
        }
        for (i, value) in [
            JsonValue::Int(500),
            JsonValue::String("500.0".into()),
            JsonValue::String("500".into()),
        ]
        .into_iter()
        .enumerate()
        {
            let mut span = Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: "label".into(),
                input_tokens: i as u64 + 1,
                start_ns: 1_700_000_000_000_000_000 + i as u64,
                end_ns: 1_700_000_000_000_000_001 + i as u64,
                ..Span::default()
            };
            span.attributes.insert("code".into(), value);
            db.ingest_span(span)?;
        }
        for flush in [false, true] {
            if flush {
                db.flush()?;
            }
            for (op, keys) in [("IN", vec![1, 2]), ("NOT IN", vec![3])] {
                let pred = format!("attributes->'code' {op} (SELECT key FROM choices)");
                ints(
                    db,
                    &format!("SELECT input_tokens FROM spans WHERE {pred} ORDER BY 1"),
                    &keys,
                )?;
                ints(
                    db,
                    &format!("SELECT count() FROM spans WHERE {pred}"),
                    &[keys.len() as i64],
                )?;
            }
        }
        Ok(())
    })
}

#[test]
#[ignore = "timing comparison for typed, repeated and high-cardinality numeric text"]
fn benchmark_numeric_attribute_masks_and_ranks() -> Result<()> {
    use JsonValue::{Int, String as Text};
    use std::time::Instant;
    with_db(|db| {
        const BOUND: i64 = 1_700_000_000_000_000_001;
        for start in [1u64, 8193] {
            let batch = (start..start + 8192)
                .map(|k| {
                    let mut span = Span {
                        trace_id: TraceId([1; 16]),
                        span_id: SpanId(k.to_be_bytes()),
                        name: "sample".into(),
                        start_ns: BOUND as u64 + k,
                        end_ns: BOUND as u64 + k * 2,
                        ..Span::default()
                    };
                    let repeated = BOUND + (k % 4) as i64 - 1;
                    for (key, value) in [
                        ("typed", Int(repeated)),
                        ("dict", Text(repeated.to_string())),
                        (
                            "runs",
                            Text((BOUND + ((k - 1) / 512 % 4) as i64 - 1).to_string()),
                        ),
                        ("unique", Text((BOUND + k as i64 - 8192).to_string())),
                    ] {
                        span.attributes.insert(key.into(), value);
                    }
                    span
                })
                .collect();
            db.ingest_spans(batch)?;
            db.flush()?;
        }
        let stats = db.stats()?;
        assert_eq!(stats.memtable_spans, 0);
        assert!(stats.columnar_segments >= 2);
        let mut cases = Vec::new();
        for key in ["typed", "dict", "runs", "unique"] {
            cases.push((
                format!("SELECT count(*) FROM spans WHERE attributes->'{key}' > {BOUND}"),
                Int(8192),
            ));
        }
        cases.push((
            "SELECT quantileExact(0.5)(attributes->'unique') FROM spans".into(),
            Int(BOUND + 1),
        ));
        for (sql, want) in cases {
            let mut samples = Vec::new();
            for trial in 0..7 {
                let start = Instant::now();
                let output = db.query(&sql)?;
                let elapsed = start.elapsed();
                assert_eq!(output.rows[0][0], want, "{sql}");
                assert!(output.segments_scanned >= 2);
                if trial >= 2 {
                    samples.push(elapsed);
                }
            }
            samples.sort_unstable();
            eprintln!("median={:?} {sql}", samples[2]);
        }
        assert_eq!(db.stats()?.query_cache_hits, 0);
        Ok(())
    })
}
