//! A raw row cannot supply a computed SELECT alias for early LIMIT truncation.
use std::fs;
use trajectdb::{DbConfig, Span, SpanId, TraceId, TrajectDb};

fn make(id: u64, near: bool) -> Span {
    Span {
        trace_id: TraceId([1; 16]),
        span_id: SpanId(id.to_be_bytes()),
        name: if near { "near" } else { "far" }.into(),
        start_ns: 1_790_000_000_000_000_000 + if near { 501 } else { id },
        end_ns: 1_790_000_000_000_003_000,
        output_text: if near { "ultrarare" } else { "ordinary" }.into(),
        embedding: Some(if near {
            vec![1., 0., 0., 0.]
        } else {
            vec![0., 1., 0., 0.]
        }),
        ..Default::default()
    }
}

#[test]
fn computed_sort_keys_survive_limit_and_ties() {
    let path = std::env::temp_dir().join(format!("tra236_{}", SpanId::new_random().to_hex()));
    let mut cfg = DbConfig::new(&path);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    let mut spans: Vec<_> = (1..=1000).map(|id| make(id, false)).collect();
    spans.insert(500, make(0xffff_ffff_ffff_00aa, true));
    db.ingest_spans(spans).unwrap();
    for phase in ["memtable", "flushed"] {
        if phase == "flushed" {
            db.flush().unwrap();
        }
        for (source, order, limit, n) in [
            ("spans", "d", "5", 5),
            ("spans AS s", "d", "5", 5),
            ("spans AS s", "d", "1 OFFSET 0", 1),
            ("spans", "d, span_id", "5", 5),
            ("spans AS s", "d", "2000", 1001),
        ] {
            let sql = format!(
                "SELECT span_id, name, COSINE_DISTANCE(embedding, [1,0,0,0]) AS d FROM {source} ORDER BY {order} ASC LIMIT {limit}"
            );
            let rows = db.query(&sql).unwrap().rows;
            assert_eq!(rows.len(), n, "{phase} {sql}");
            assert_eq!(
                rows[0][0].as_str(),
                Some("ffffffffffff00aa"),
                "{phase} {sql}"
            );
            assert_eq!(rows[0][2].as_f64(), Some(0.0));
            for (i, row) in rows.iter().enumerate().skip(1) {
                assert_eq!(row[2].as_f64(), Some(1.0));
                if order.contains("span_id") {
                    assert_eq!(row[0].as_str(), Some(format!("{i:016x}").as_str()));
                }
            }
        }
        let sql = "SELECT name, BM25_SCORE('ultrarare') AS score FROM spans ORDER BY score DESC, span_id ASC LIMIT 5";
        assert_eq!(
            db.query(sql).unwrap().rows[0][0].as_str(),
            Some("near"),
            "{phase}"
        );
    }
    drop(db);
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn lightweight_rows_respect_computed_alias_and_shadowed_column() {
    let path = std::env::temp_dir().join(format!("tra236_fast_{}", SpanId::new_random().to_hex()));
    let mut cfg = DbConfig::new(&path);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    for offset in [0, 50] {
        db.ingest_spans((1..=50).map(|id| make(id + offset, false)).collect())
            .unwrap();
        db.flush().unwrap();
        for alias in ["sorted", "start_ns"] {
            let sql = format!(
                "SELECT span_id, duration_ns AS {alias} FROM spans ORDER BY {alias} ASC LIMIT 1"
            );
            let rows = db.query(&sql).unwrap().rows;
            assert_eq!(
                rows[0][0].as_str(),
                Some(format!("{:016x}", offset + 50).as_str()),
                "{sql}"
            );
        }
    }
    drop(db);
    fs::remove_dir_all(path).unwrap();
}
