//! Regression & round-trip tests:
//! Float-to-text conversions (`toString`, `CAST`, `::String`, `accurateCastOrNull`, `concat`, `||`)
//! and string predicates (`LIKE`/`ILIKE`/`CONTAINS`/`POSITION`) must use shortest round-trip IEEE-754
//! formatting rather than 4-decimal rounding, and must agree with `.tidx` / attribute bloom pruning
//! before and after `FLUSH`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind};
use trajectdb::storage::columnar_seg::ColumnarStore;

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra49_{label}_{}",
        SpanId::new_random().to_hex()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_span(idx: u32, cost_usd: f64, attributes: BTreeMap<String, JsonValue>) -> Span {
    let mut tb = [0u8; 16];
    tb[0..4].copy_from_slice(&0x7A49_0001u32.to_le_bytes());
    let mut sb = [0u8; 8];
    sb[0..4].copy_from_slice(&idx.to_le_bytes());
    sb[4..8].copy_from_slice(&0x7A49_0002u32.to_le_bytes());
    Span {
        trace_id: TraceId(tb),
        span_id: SpanId(sb),
        name: format!("span_{idx}"),
        kind: SpanKind::Llm,
        start_ns: 1_750_000_000_000_000_000 + (idx as u64) * 1_000,
        end_ns: 1_750_000_000_000_000_500 + (idx as u64) * 1_000,
        cost_usd,
        attributes,
        ..Span::default()
    }
}

fn query_ids(db: &TrajectDb, sql: &str) -> BTreeSet<String> {
    let res = db.query(sql).unwrap_or_else(|e| panic!("SQL failed: {sql}: {e}"));
    res.rows
        .iter()
        .map(|r| r[0].as_str().expect("span_id string").to_string())
        .collect()
}

#[test]
fn test_repro_conversions_and_group_by() {
    let dir = temp_dir("repro");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // Repro 1: scalar float-to-text conversions.
    let res = db
        .query(
            "SELECT toString(0.5) AS a, \
                    CAST(0.00003 AS String) AS b, \
                    0.00003::String AS b2, \
                    accurateCastOrNull(0.00003, 'String') AS b3, \
                    concat('x', 1.23456789) AS c, \
                    'cost=' || 0.00003 AS d, \
                    toString(0.5) = '0.5' AS e",
        )
        .unwrap();
    let row = &res.rows[0];
    assert_eq!(row[0].as_str(), Some("0.5"), "toString(0.5) must be '0.5'");
    assert_eq!(
        row[1].as_str().unwrap().parse::<f64>().unwrap(),
        0.00003,
        "CAST(0.00003 AS String) must round-trip exactly"
    );
    assert_eq!(
        row[2].as_str().unwrap().parse::<f64>().unwrap(),
        0.00003,
        "0.00003::String must round-trip exactly"
    );
    assert_eq!(
        row[3].as_str().unwrap().parse::<f64>().unwrap(),
        0.00003,
        "accurateCastOrNull(0.00003, 'String') must round-trip exactly"
    );
    let c_str = row[4].as_str().unwrap();
    assert!(c_str.starts_with('x'));
    assert_eq!(
        c_str[1..].parse::<f64>().unwrap(),
        1.23456789,
        "concat('x', 1.23456789) must preserve full precision"
    );
    let d_str = row[5].as_str().unwrap();
    assert!(d_str.starts_with("cost="));
    assert_eq!(
        d_str[5..].parse::<f64>().unwrap(),
        0.00003,
        "'cost=' || 0.00003 must preserve full precision"
    );
    assert_eq!(row[6], JsonValue::Bool(true), "toString(0.5) = '0.5' must be true");

    // Repro 2: GROUP BY toString(cost_usd) must distinguish 0.000015 and 0.000020.
    db.ingest_spans(vec![
        make_span(1, 0.000015, BTreeMap::new()),
        make_span(2, 0.000020, BTreeMap::new()),
    ])
    .unwrap();
    let grp = db
        .query("SELECT toString(cost_usd) AS s, count() FROM spans GROUP BY s")
        .unwrap();
    assert_eq!(
        grp.rows.len(),
        2,
        "0.000015 and 0.000020 must form 2 distinct groups, got {:?}",
        grp.rows
    );

    let aggregate = db
        .query(
            "SELECT toString(max(cost_usd)), CAST(max(cost_usd) AS String), \
         concat('', max(cost_usd)), '' || max(cost_usd) FROM spans",
        )
        .unwrap();
    assert_eq!(aggregate.rows.len(), 1);
    for cell in &aggregate.rows[0] {
        assert_eq!(
            cell.as_str().unwrap().parse::<f64>().unwrap().to_bits(),
            0.000020_f64.to_bits()
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_flush_differential_float_attributes() {
    let dir = temp_dir("flush_diff");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // Deterministic PRNG for mixed int/float/bool attributes + repro cases 0.5 and 1.0.
    let mut seed: u64 = 0x5EED_7A49_DEAD_BEEF;
    let mut next_u64 = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    let mut spans = Vec::new();
    let mut a0 = BTreeMap::new();
    a0.insert("score".into(), JsonValue::Float(0.5));
    spans.push(make_span(1, 0.5, a0));

    let mut a1 = BTreeMap::new();
    a1.insert("score".into(), JsonValue::Float(1.0));
    spans.push(make_span(2, 1.0, a1));

    for i in 3..=40u32 {
        let mut attrs = BTreeMap::new();
        let kind = i % 3;
        if kind == 0 {
            let f = ((next_u64() % 1_000_000) as f64) / 10_000_000.0;
            attrs.insert("score".into(), JsonValue::Float(f));
        } else if kind == 1 {
            attrs.insert("score".into(), JsonValue::Int((next_u64() % 100_000) as i64));
        } else {
            attrs.insert("score".into(), JsonValue::Bool(next_u64() % 2 == 0));
        }
        spans.push(make_span(i, 0.0001 * (i as f64), attrs));
    }
    db.ingest_spans(spans).unwrap();

    // Positive control & exact repro predicates (before FLUSH).
    let mut sqls: Vec<String> = vec![
        "SELECT span_id FROM spans WHERE attributes.score LIKE '%.50%'".into(),
        "SELECT span_id FROM spans WHERE attributes.score LIKE '1.0%'".into(),
        "SELECT span_id FROM spans WHERE attributes.score LIKE '%0.5%'".into(),
        "SELECT span_id FROM spans WHERE attributes.score ILIKE '%0.5%'".into(),
        "SELECT span_id FROM spans WHERE CONTAINS(attributes.score, '0.5')".into(),
        "SELECT span_id FROM spans WHERE POSITION(attributes.score, '0.5') > 0".into(),
    ];

    // Also derive needles from the engine's own rendering of stored attribute values.
    let rendered = db
        .query("SELECT toString(attributes.score) FROM spans ORDER BY span_id LIMIT 25")
        .unwrap();
    for r in &rendered.rows {
        if let Some(s) = r[0].as_str()
            && s.len() >= 3
        {
            let needle = &s[..s.len().min(6)];
            sqls.push(format!(
                "SELECT span_id FROM spans WHERE attributes.score LIKE '%{needle}%'"
            ));
            for predicate in [
                format!("attributes.score ILIKE '%{needle}%'"),
                format!("CONTAINS(attributes.score, '{needle}')"),
                format!("POSITION(attributes.score, '{needle}') > 0"),
                format!("positionCaseInsensitive(attributes.score, '{needle}') > 0"),
            ] {
                sqls.push(format!("SELECT span_id FROM spans WHERE {predicate}"));
            }
        }
    }

    let pre: Vec<BTreeSet<String>> = sqls.iter().map(|q| query_ids(&db, q)).collect();
    assert_eq!(
        pre[2].len(),
        1,
        "positive control `attributes.score LIKE '%0.5%'` must match 1 row before FLUSH"
    );

    assert!(pre[6..].iter().all(|hits| !hits.is_empty()));
    db.flush().unwrap();
    drop(db);

    let seg_store = ColumnarStore::open(dir.join("segments")).unwrap();
    assert!(!seg_store.segments.is_empty());
    assert!(seg_store.segments[0].has_fst_index());
    drop(seg_store);

    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    for (idx, (sql, expected)) in sqls.iter().zip(pre.iter()).enumerate() {
        let actual = query_ids(&db, sql);
        assert_eq!(
            &actual, expected,
            "row set mismatch before vs after FLUSH for query #{idx} `{sql}`"
        );
    }
    assert_eq!(
        query_ids(&db, &sqls[2]).len(),
        1,
        "positive control `attributes.score LIKE '%0.5%'` must match 1 row after FLUSH"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_100k_f64_roundtrip_all_conversions() {
    let dir = temp_dir("100k_rt");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // Generate 100,000 diverse finite f64 values: subnormals, 1e-12..1e300, integers, negatives.
    let mut seed: u64 = 0x1234_5678_9ABC_DEF0;
    let mut next_u64 = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    let mut vals: Vec<f64> = Vec::with_capacity(100_000);
    // Edge cases first:
    vals.extend_from_slice(&[
        0.5,
        -0.5,
        0.0,
        -0.0,
        1.0,
        -1.0,
        0.00003,
        1e-12,
        -1e-12,
        1e300,
        -1e300,
        f64::MIN_POSITIVE,
        f64::from_bits(1),      // smallest positive subnormal (5e-324)
        f64::from_bits(1u64 << 63 | 1), // smallest negative subnormal
        f64::MAX,
        f64::MIN,
        std::f64::consts::PI,
    ]);
    while vals.len() < 100_000 {
        let bucket = vals.len() % 5;
        let v = match bucket {
            0 => {
                // Subnormals
                let mant = (next_u64() & ((1u64 << 52) - 1)).max(1);
                let sign = (next_u64() & 1) << 63;
                f64::from_bits(sign | mant)
            }
            1 => {
                // Wide exponent range 1e-12 .. 1e300 (IEEE exponents ~983..2019)
                let exp = 983 + (next_u64() % (2019 - 983));
                let mant = next_u64() & ((1u64 << 52) - 1);
                let sign = (next_u64() & 1) << 63;
                f64::from_bits(sign | (exp << 52) | mant)
            }
            2 => {
                // Integers (positive & negative)
                let n = (next_u64() % 10_000_000) as i64 - 5_000_000;
                n as f64
            }
            3 => {
                // Small fractions (typical costs / probabilities)
                let sign = if next_u64() % 2 == 0 { 1.0 } else { -1.0 };
                sign * ((next_u64() % 1_000_000) as f64) * 1e-9
            }
            _ => {
                // Arbitrary finite IEEE-754 bits
                let mut bits = next_u64();
                let exp = (bits >> 52) & 0x7FF;
                if exp == 0x7FF {
                    bits &= !(1u64 << 52); // clear NaN/Inf exponent bit
                }
                f64::from_bits(bits)
            }
        };
        if v.is_finite() {
            vals.push(v);
        }
    }

    // Store all 100,000 floats in a custom table and round-trip through all 5 SQL conversions in ONE scan!
    db.query("CREATE TABLE rt_f64 (id Int64, x Float64) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    let rows: Vec<BTreeMap<String, JsonValue>> = vals
        .iter()
        .enumerate()
        .map(|(i, &v)| {
            let mut m = BTreeMap::new();
            m.insert("id".to_string(), JsonValue::Int(i as i64));
            m.insert("x".to_string(), JsonValue::Float(v));
            m
        })
        .collect();
    db.custom_tables().insert_rows("rt_f64", rows).unwrap();

    let res = db
        .query(
            "SELECT x, toString(x), CAST(x AS String), x::String, concat('', x), '' || x \
             FROM rt_f64 ORDER BY id",
        )
        .unwrap();
    assert_eq!(res.rows.len(), 100_000);

    for (idx, row) in res.rows.iter().enumerate() {
        let orig = row[0].as_f64().expect("original Float64");
        for (offset, cell) in row[1..=5].iter().enumerate() {
            let col = offset + 1;
            let s = cell
                .as_str()
                .unwrap_or_else(|| panic!("row {idx} col {col} expected String, got {cell:?}"));
            let parsed: f64 = s.parse().unwrap_or_else(|e| {
                panic!("row {idx} col {col} failed to parse `{s}`: {e}")
            });
            assert_eq!(
                parsed.to_bits(), orig.to_bits(),
                "row {idx} col {col} float-to-text round-trip mismatch: orig={orig:?}, str=`{s}`, parsed={parsed:?}"
            );
        }
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rendered_float_matches_fst_bloom_and_both_attribute_masks() -> trajectdb::error::Result<()>
{
    use trajectdb::storage::attr_store::ShreddedAttrBlock;
    use trajectdb::storage::fst_index::{FstQueryScope, SegmentFstIndex};

    let span = make_span(
        1,
        0.0,
        BTreeMap::from([("score".into(), JsonValue::Float(0.123456789))]),
    );
    let dir = temp_dir("masks");
    let db = TrajectDb::open(DbConfig::new(&dir))?;
    db.ingest_span(span.clone())?;
    let rendered = db.query("SELECT toString(attributes.score) FROM spans")?;
    let text = rendered.rows[0][0].as_str().unwrap();
    assert_eq!(
        text.parse::<f64>().unwrap().to_bits(),
        0.123456789_f64.to_bits()
    );
    let idx = SegmentFstIndex::from_bytes(SegmentFstIndex::build_bytes(1, &[&span], None)?)?;
    assert_eq!(
        idx.search_substring_rows(text, FstQueryScope::AttributesOnly)?,
        Some(vec![0])
    );

    // Force both the overflow map and the dedicated Float64 subcolumn.
    for paths in [0, 1] {
        let (block, _, trigrams, _) =
            ShreddedAttrBlock::build_with_skip_indexes(&[&span.attributes], paths);
        assert!(trigrams.is_some_and(|b| b.may_contain_trigrams(text)));
        let column = block.read_attribute("score")?;
        let mut mask = [0];
        column.eval_str_starts_with_mask(text, false, 1, &mut mask);
        assert_eq!(mask, [1]);
        let mut miss = [0];
        column.eval_str_starts_with_mask("99", false, 1, &mut miss);
        assert_eq!(miss, [0]);
    }
    drop(db);
    fs::remove_dir_all(dir).unwrap();
    Ok(())
}

#[test]
fn legacy_negative_zero_value_bloom() {
    use trajectdb::storage::bloom::BloomFilter;

    let dir = temp_dir("legacy_neg_zero");
    let mut store = ColumnarStore::open(&dir).unwrap();
    let attrs = BTreeMap::from([("score".into(), JsonValue::Float(-0.0))]);
    let mut zm = store
        .flush_spans(&[make_span(1, 0.0, attrs)], 1, 1)
        .unwrap()
        .zonemap
        .clone();
    zm.unindexed_attr_val_keys.clear();
    // Value Blooms flushed before the shortest round-trip change held only "0" and "0.0000".
    let mut legacy = BloomFilter::with_capacity(32, 12);
    legacy.insert(b"score\x000");
    legacy.insert(b"score\x000.0000");
    zm.attr_val_bloom = Some(legacy);
    assert!(!zm.may_match_attr_value("score", "42"));
    assert!(zm.may_match_attr_value("score", "0"));
    assert!(zm.may_match_attr_value("score", "-0"));
    drop(store);
    let _ = fs::remove_dir_all(&dir);
}
