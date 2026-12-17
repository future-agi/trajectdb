//! Wide spans must remain queryable when either attribute skip index reaches its budget.
use std::{collections::BTreeMap, fs, path::PathBuf};

use trajectdb::codec::json::JsonValue::{self, Array, Int, Null, Object, String as Str};
use trajectdb::storage::attr_store::{DEFAULT_MAX_DYNAMIC_PATHS, ShreddedAttrBlock};
use trajectdb::{DbConfig, Span, SpanId, TraceId, TrajectDb};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("wide_{}", SpanId::new_random().to_hex())))
    }

    fn open(&self) -> TrajectDb {
        let mut cfg = DbConfig::new(&self.0);
        cfg.enable_query_cache = false;
        TrajectDb::open(cfg).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn span(attributes: BTreeMap<String, JsonValue>) -> Span {
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        start_ns: 1_790_000_000_000_000_000,
        end_ns: 1_790_000_000_000_000_100,
        attributes,
        ..Span::default()
    }
}

fn llm() -> Span {
    span(BTreeMap::from([(
        "llm".into(),
        Object(BTreeMap::from([
            ("model".into(), Str("gpt-4o".into())),
            ("temperature".into(), JsonValue::Float(0.2)),
        ])),
    )]))
}

fn check_llm(db: &TrajectDb) {
    for sql in [
        "SELECT count(*) FROM spans WHERE attributes->'llm' IS NOT NULL",
        "SELECT count(attributes->'llm') FROM spans",
        "SELECT count(*) FROM spans WHERE attributes->'llm.model' = 'gpt-4o'",
    ] {
        assert_eq!(db.query(sql).unwrap().rows, vec![vec![Int(1)]], "{sql}");
    }
    let filtered = db
        .query("SELECT span_id FROM spans WHERE attributes->'llm' IS NOT NULL LIMIT 2")
        .unwrap();
    assert_eq!(filtered.rows.len(), 1);
}

#[test]
fn parent_attributes_survive_exception_budget_and_reopen() {
    for width in [10, 300] {
        let dir = Fixture::new();
        let db = dir.open();
        let arrays = span(
            (0..width)
                .map(|i| (format!("array_{i}"), Array(vec![Int(i)])))
                .collect(),
        );
        let item = llm();
        let (_, bloom, _, _) = ShreddedAttrBlock::build_with_skip_indexes(
            &[&item.attributes, &arrays.attributes],
            DEFAULT_MAX_DYNAMIC_PATHS,
        );
        assert_eq!(bloom.is_some(), width == 10);
        db.ingest_spans(vec![item, arrays]).unwrap();
        check_llm(&db);
        db.flush().unwrap();
        check_llm(&db);
        let rows = db
            .query("SELECT attributes->'llm' AS v, count(*) AS c FROM spans GROUP BY v")
            .unwrap()
            .rows;
        assert_eq!(rows.len(), 2);
        assert!(rows.contains(&vec![Null, Int(1)]));
        assert!(rows.iter().any(|r| r[0] != Null && r[1] == Int(1)));
        drop(db);
        check_llm(&dir.open());
    }
}

#[test]
fn parent_attributes_survive_value_pair_budget() {
    let dir = Fixture::new();
    let db = dir.open();
    let mut batch: Vec<_> = (1..=1_000)
        .map(|i| span((0..66).map(|k| (format!("m_{k:02}"), Int(i))).collect()))
        .collect();
    batch.push(llm());
    db.ingest_spans(batch).unwrap();
    db.flush().unwrap();
    check_llm(&db);
}

fn flat(n: usize) -> BTreeMap<String, JsonValue> {
    (0..n)
        .map(|k| (format!("k{k:04}"), Str("v".into())))
        .collect()
}

#[test]
fn flat_and_nested_paths_survive_shredding_budget() {
    for prefix in ["", "nested."] {
        let attrs = if prefix.is_empty() {
            flat(5000)
        } else {
            BTreeMap::from([("nested".into(), Object(flat(5000)))])
        };
        let dir = Fixture::new();
        let db = dir.open();
        db.ingest_span(span(attrs)).unwrap();
        let check = |db: &TrajectDb| {
            for key in ["k0001", "k4095", "k4999"] {
                let sql =
                    format!("SELECT count() FROM spans WHERE attributes->'{prefix}{key}' = 'v'");
                assert_eq!(db.query(&sql).unwrap().rows, vec![vec![Int(1)]], "{sql}");
            }
            assert_eq!(
                db.query(&format!(
                    "SELECT count(attributes->'{prefix}k4500') FROM spans"
                ))
                .unwrap()
                .rows,
                vec![vec![Int(1)]]
            );
            let sql = format!(
                "SELECT attributes->'{prefix}k4999' AS k, count() AS c FROM spans GROUP BY k"
            );
            assert_eq!(
                db.query(&sql).unwrap().rows,
                vec![vec![Str("v".into()), Int(1)]]
            );
        };
        check(&db);
        db.flush().unwrap();
        check(&db);
        drop(db);
        check(&dir.open());
    }
}

#[test]
fn overflow_round_trip_via_encoded_block_and_direct_reader() {
    for n in [4096, 5000] {
        for nested in [false, true] {
            let attrs = if nested {
                BTreeMap::from([("obj".into(), Object(flat(n)))])
            } else {
                flat(n)
            };
            let key = format!("{}k{:04}", if nested { "obj." } else { "" }, n - 1);
            let block = ShreddedAttrBlock::build(&[&attrs], DEFAULT_MAX_DYNAMIC_PATHS);
            assert_eq!(block.paths_truncated, n > 4096);
            let encoded = block.encode();
            let decoded = ShreddedAttrBlock::decode(&encoded).unwrap();
            assert_eq!(decoded.paths_truncated, n > 4096);
            if decoded.paths_truncated {
                assert!(decoded.may_contain_key(&key));
                assert!(decoded.read_attribute(&key).is_err());
                assert!(ShreddedAttrBlock::read_attributes_from_bytes(&encoded, &[&key]).is_err());
                continue;
            }
            assert_eq!(
                decoded.read_attribute(&key).unwrap().get_row(0),
                Some(Str("v".into()))
            );
            let direct = ShreddedAttrBlock::read_attributes_from_bytes(&encoded, &[&key]).unwrap();
            assert_eq!(direct[&key].get_row(0), Some(Str("v".into())));
        }
    }
}

#[test]
fn incomplete_segment_uses_row_payload_for_full_cached_and_point_reads() {
    use trajectdb::storage::columnar_seg::ColumnarSegment;

    let dir = Fixture::new();
    let mut wide = flat(5000);
    wide.insert("k4999".into(), Str("overbudget".into()));
    let segment = ColumnarSegment::write(&dir.0, 1, 1, 1, &[span(wide)]).unwrap();
    let keys = ["k4999".to_string()];
    let expected = Some(Str("overbudget".into()));
    assert!(segment.attr_requires_hydration(&keys[0]));
    assert_eq!(
        segment.read_shredded_attributes(&keys).unwrap()["k4999"].get_row(0),
        expected
    );
    assert_eq!(
        segment.read_shredded_attributes_cached(&keys).unwrap()["k4999"].get_row(0),
        expected
    );
    assert_eq!(
        segment
            .read_shredded_attributes_at_rows(&keys, &[0])
            .unwrap()["k4999"]
            .get_row(0),
        expected
    );
    let mut mask = [0u64];
    segment
        .eval_any_attr_contains_mask("overbudget", &mut mask)
        .unwrap();
    assert_eq!(mask, [1]);
    // Per-segment fast-path check must not force normal segments off the vectorized path when
    // only an incomplete wide-span segment exists (no FastCDC / nested-object unindexed key).
    assert!(!segment.attr_requires_fast_path_fallback("tenant"));
}

#[test]
fn exact_4096_key_span_keeps_value_bloom_and_queries_last_key_after_flush() {
    let dir = Fixture::new();
    let db = dir.open();
    let mut attrs = flat(4096);
    attrs.insert("k4095".into(), Str("exact_edge".into()));
    db.ingest_span(span(attrs)).unwrap();
    db.flush().unwrap();
    let sql = "SELECT count() FROM spans WHERE attributes->'k4095' = 'exact_edge'";
    assert_eq!(db.query(sql).unwrap().rows, vec![vec![Int(1)]]);
    // Verify the flushed .tseg kept its value Bloom (4,096 keys is within cap, not truncated).
    let seg_dir = dir.0.join("segments");
    let tseg = std::fs::read_dir(&seg_dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("tseg"))
        .expect("flushed .tseg");
    let seg = trajectdb::storage::columnar_seg::ColumnarSegment::open(&tseg).unwrap();
    assert!(
        seg.zonemap.attr_val_bloom.is_some(),
        "4,096-key span must retain its value Bloom filter"
    );
}

/// TRA-321: one over-budget span flushed into its own segment must not take an attribute
/// aggregate over the other segments off the columnar fast path. The row path charges at least
/// 512 B per span against the query budget, so with 1 MiB it fails on 3,000 spans; the fast path
/// answers the complete segment from its columnar index and only the incomplete one from rows.
#[test]
fn wide_span_segment_keeps_attribute_group_by_on_fast_path_under_budget() {
    let dir = Fixture::new();
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    cfg.max_query_memory_bytes = 1024 * 1024;
    let db = TrajectDb::open(cfg).unwrap();
    let tenants = ["acme", "globex", "initech"];
    let normal: Vec<Span> = (0..3_000)
        .map(|i| {
            span(BTreeMap::from([(
                "tenant".to_string(),
                Str(tenants[i % tenants.len()].into()),
            )]))
        })
        .collect();
    db.ingest_spans(normal).unwrap();
    db.flush().unwrap();
    db.ingest_span(span(flat(5000))).unwrap();
    db.flush().unwrap();

    let rows = db
        .query("SELECT attributes->'tenant' AS t, count() AS c FROM spans GROUP BY t")
        .expect("attribute GROUP BY must stay on the columnar path next to a wide-span segment")
        .rows;
    let got: BTreeMap<String, i64> = rows
        .iter()
        .map(|r| {
            let key = match &r[0] {
                Str(s) => s.clone(),
                Null => "NULL".to_string(),
                other => panic!("unexpected group key {other:?}"),
            };
            (key, r[1].as_i64().expect("integer count"))
        })
        .collect();
    let expected: BTreeMap<String, i64> = [
        ("NULL", 1),
        ("acme", 1_000),
        ("globex", 1_000),
        ("initech", 1_000),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    assert_eq!(got, expected, "rows: {rows:?}");
}
