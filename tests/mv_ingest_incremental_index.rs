//! Public-API workload runs unchanged with the pre-index engine.
use std::fs;
use std::time::Instant;
use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::storage::materialized_views::{
    MaterializedViewDef, MvAggregateFunc, MvAggregateSpec, MvGroupKey, MvSourceTable,
};

fn dir() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("mv_scale_{}", SpanId::new_random().to_hex()))
}

fn defs(n: usize) -> Vec<JsonValue> {
    (0..=n)
        .map(|i| {
            let (name, table, key) = if i == 0 {
                ("spans".into(), MvSourceTable::Spans, "model")
            } else {
                (i.to_string(), MvSourceTable::Custom("events".into()), "k")
            };
            MaterializedViewDef::new(
                format!("mv_{name}"),
                table,
                Some(format!("tgt_{name}")),
                vec![MvGroupKey::Column(key.into())],
                None,
                vec![MvAggregateSpec::new("c", MvAggregateFunc::Count, "")],
            )
            .to_json()
        })
        .collect()
}

fn timed_inserts(db: &TrajectDb, n: usize) -> u128 {
    let mut samples = Vec::with_capacity(n);
    for _ in 0..n {
        let start = Instant::now();
        db.query("INSERT INTO unrelated VALUES (1)").unwrap();
        samples.push(start.elapsed().as_nanos());
    }
    samples.sort_unstable();
    samples[n / 2]
}

#[test]
#[ignore = "manual 10k catalog latency comparison"]
fn unrelated_insert_median() {
    let path = dir();
    let mut medians = Vec::new();
    for n in [0, 10_000] {
        if n > 0 {
            // Load the catalog in one step to exclude quadratic CREATE time.
            let catalog = JsonValue::Object(
                [
                    ("version".into(), JsonValue::Int(1)),
                    ("views".into(), JsonValue::Array(defs(n))),
                ]
                .into(),
            );
            fs::write(path.join("mv_catalog.json"), catalog.to_canonical_string()).unwrap();
        }
        let db = TrajectDb::open(DbConfig::new(&path)).unwrap();
        if n == 0 {
            db.query("CREATE TABLE unrelated (id Int64) ENGINE=MergeTree ORDER BY id")
                .unwrap();
        } else {
            assert_eq!(db.mv_catalog().list_mvs().unwrap().len(), n + 1);
        }
        timed_inserts(&db, 10);
        let median = timed_inserts(&db, 200);
        println!("events MVs={n}, unrelated insert median {median} ns");
        medians.push(median);
    }
    fs::remove_dir_all(path).unwrap();
    assert!(
        medians[1] * 2 <= medians[0] * 3,
        "medians in ns: {medians:?}"
    );
}

#[test]
fn source_and_wal_controls_after_reopen() {
    let path = dir();
    let check = |db: &TrajectDb| {
        for (name, expected) in [("1", 100), ("3", 100), ("spans", 1)] {
            let query = format!("SELECT countMerge(c) FROM tgt_{name}");
            assert_eq!(
                db.query(&query).unwrap().rows[0][0].as_u64(),
                Some(expected)
            );
        }
    };
    {
        let db = TrajectDb::open(DbConfig::new(&path)).unwrap();
        db.query("CREATE TABLE events (k String) ENGINE=MergeTree ORDER BY k")
            .unwrap();
        for d in defs(3) {
            db.mv_catalog()
                .create_mv(MaterializedViewDef::from_json(&d).unwrap(), false)
                .unwrap();
        }
        for _ in 0..100 {
            db.query("INSERT INTO events VALUES ('A')").unwrap();
        }
        db.ingest_spans(vec![Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            model: "model".into(),
            ..Span::default()
        }])
        .unwrap();
        db.flush().unwrap();
        check(&db);
    }
    check(&TrajectDb::open(DbConfig::new(&path)).unwrap());
    fs::remove_dir_all(path).unwrap();
}
