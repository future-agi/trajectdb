//! Edge SQL loads only the text that a query returns, within a fixed budget.

use std::collections::BTreeMap;

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::edge::{EdgeSpan, TrajectEdgeDb};

const TEXT_BYTES: usize = 1 << 20;

fn rows(db: &TrajectEdgeDb, sql: &str) -> Vec<Vec<JsonValue>> {
    db.query_sql(sql).unwrap_or_else(|e| panic!("{sql}: {e}")).rows
}

/// `count` spans that share one stored 1 MiB text.
fn store_with_shared_text(count: usize) -> TrajectEdgeDb {
    let mut db = TrajectEdgeDb::new();
    let text = "x".repeat(TEXT_BYTES);
    for i in 0..count {
        db.ingest_span(EdgeSpan {
            span_id: format!("s{i:03}"),
            trace_id: "t".into(),
            timestamp_ms: 1_000 + i as u64,
            output_text: Some(text.clone()),
            ..Default::default()
        })
        .unwrap();
    }
    db
}

#[test]
fn edge_sql_count_does_not_load_text_and_large_results_are_refused() {
    let db = store_with_shared_text(200);
    for sql in [
        "SELECT COUNT(*) AS n FROM spans",
        "SELECT COUNT(output_text) AS n FROM spans",
        "SELECT COUNT(*) AS n FROM spans WHERE output_text LIKE 'x%'",
    ] {
        assert_eq!(rows(&db, sql), [[JsonValue::Int(200)]], "{sql}");
    }
    // A column that is named more than once is kept once: 70 MiB here.
    let sql = "SELECT output_text, COUNT(*), MAX(output_text) FROM spans WHERE timestamp_ms < 1070 GROUP BY output_text";
    let group = rows(&db, sql);
    assert_eq!((group.len(), &group[0][1]), (1, &JsonValue::Int(70)));
    let one = rows(&db, "SELECT output_text FROM spans LIMIT 1");
    assert_eq!(one.len(), 1);
    assert_eq!(one[0][0].as_str().unwrap().len(), TEXT_BYTES);
    // The rows are cut before their text is loaded.
    let newest = rows(&db, "SELECT * FROM spans ORDER BY timestamp_ms DESC LIMIT 10");
    assert_eq!(newest.len(), 10);
    assert_eq!(newest[0][0].as_str(), Some("s199"));

    for sql in [
        "SELECT output_text FROM spans",
        "SELECT span_id FROM spans ORDER BY output_text LIMIT 1",
        "SELECT MAX(output_text) FROM spans",
        "SELECT trace_id, output_text FROM spans GROUP BY span_id",
    ] {
        let err = db.query_sql(sql).expect_err(sql);
        assert_eq!(err.error_code(), "ERR_PAYLOAD_TOO_LARGE", "{sql}: {err}");
    }
}

#[test]
fn edge_sql_results_do_not_depend_on_which_columns_are_loaded() {
    let mut db = TrajectEdgeDb::new();
    for (i, attrs) in [r#"{"k":1,"o":{"a":[1]}}"#, r#"{"k":2}"#, r#"{"n":null}"#].iter().enumerate()
    {
        let Ok(JsonValue::Object(attrs)) = json::parse(attrs) else { unreachable!() };
        db.ingest_span(EdgeSpan {
            span_id: format!("s{i}"),
            trace_id: "t".into(),
            kind: "llm".into(),
            output_text: (i != 1).then(|| format!("text {i}")),
            attrs,
            ..Default::default()
        })
        .unwrap();
    }
    let metadata: BTreeMap<String, JsonValue> =
        [("tag", JsonValue::Int(7)), ("dim", JsonValue::Int(99))]
            .map(|(k, v)| (k.to_string(), v))
            .into();
    db.upsert_vector("v", "ns", &[3.0, 4.0], Some("doc"), metadata).unwrap();
    db.remember("m", "u", "note", None, 5, 0.5).unwrap();

    for (sql, want) in [
        ("SELECT span_id, output_text, attrs.o FROM spans", r#"[["s0","text 0",{"a":[1]}],["s1",null,null],["s2","text 2",null]]"#),
        ("SELECT COUNT(output_text), COUNT(attrs.k), COUNT(attrs.n), COUNT(Kind) FROM spans", "[[2,2,0,0]]"),
        ("SELECT span_id FROM spans WHERE attrs.k >= 1 ORDER BY attrs.k DESC", r#"[["s1"],["s0"]]"#),
        ("SELECT output_text AS o FROM spans ORDER BY o DESC LIMIT 1", r#"[["text 2"]]"#),
        ("SELECT kind, COUNT(*) FROM spans GROUP BY kind ORDER BY SUM(attrs.k)", r#"[["llm",3]]"#),
        ("SELECT attrs.k, COUNT(output_text) FROM spans GROUP BY attrs.k ORDER BY attrs.k", "[[null,1],[1,1],[2,0]]"),
        ("SELECT id, dim, norm, text, tag FROM vectors", r#"[["v",2,5.0,"doc",7]]"#),
        ("SELECT * FROM memories", r#"[["m","u","note",5,null,0.5,true]]"#),
    ] {
        let got = JsonValue::Array(rows(&db, sql).into_iter().map(JsonValue::Array).collect());
        assert_eq!(got.to_canonical_string(), want, "{sql}");
    }
}

#[test]
fn edge_sql_charges_nested_attributes_by_their_size_in_memory() {
    let mut db = TrajectEdgeDb::new();
    let list = format!("[{}]", vec![r#"{"a":1}"#; 20_000].join(","));
    let attrs: BTreeMap<String, JsonValue> =
        [("o".to_string(), json::parse(&list).unwrap())].into();
    for i in 0..60 {
        db.ingest_span(EdgeSpan {
            span_id: format!("s{i:02}"),
            attrs: attrs.clone(),
            ..Default::default()
        })
        .unwrap();
    }
    // 160 KB of JSON for each row, but about 7 MB in memory.
    assert_eq!(rows(&db, "SELECT attrs.o FROM spans LIMIT 5").len(), 5);
    let err = db.query_sql("SELECT attrs.o FROM spans").unwrap_err();
    assert_eq!(err.error_code(), "ERR_PAYLOAD_TOO_LARGE");
    assert_eq!(rows(&db, "SELECT COUNT(attrs.o) FROM spans"), [[JsonValue::Int(60)]]);
}

#[test]
fn edge_sql_rejects_oversized_where_and_count_text_or_attributes() {
    let oversized = "x".repeat((128 * 1024 * 1024) + 1);

    let mut text_db = TrajectEdgeDb::new();
    text_db.ingest_span(EdgeSpan {
        span_id: "oversized-text".into(),
        output_text: Some(oversized.clone()),
        ..Default::default()
    }).unwrap();
    for sql in [
        "SELECT span_id FROM spans WHERE output_text LIKE 'x%'",
        "SELECT COUNT(output_text) FROM spans WHERE output_text LIKE 'x%'",
        "SELECT COUNT(output_text) FROM spans GROUP BY output_text",
    ] {
        let err = text_db.query_sql(sql).expect_err(sql);
        assert_eq!(err.error_code(), "ERR_PAYLOAD_TOO_LARGE", "{sql}: {err}");
    }
    drop(text_db);

    let mut attrs_db = TrajectEdgeDb::new();
    attrs_db.ingest_span(EdgeSpan {
        span_id: "oversized-attrs".into(),
        attrs: [("large".to_string(), JsonValue::String(oversized))].into(),
        ..Default::default()
    }).unwrap();
    for sql in [
        "SELECT span_id FROM spans WHERE attrs.large LIKE 'x%'",
        "SELECT COUNT(attrs.large) FROM spans WHERE attrs.large LIKE 'x%'",
        "SELECT COUNT(attrs.large) FROM spans GROUP BY attrs.large",
    ] {
        let err = attrs_db.query_sql(sql).expect_err(sql);
        assert_eq!(err.error_code(), "ERR_PAYLOAD_TOO_LARGE", "{sql}: {err}");
    }
}

/// `count` spans that share one attribute blob: a 1 MiB value and a short one.
fn store_with_large_attribute(count: usize) -> TrajectEdgeDb {
    let mut db = TrajectEdgeDb::new();
    let attrs: BTreeMap<String, JsonValue> = [
        ("big".to_string(), JsonValue::String("x".repeat(TEXT_BYTES))),
        ("env".to_string(), JsonValue::String("prod".into())),
    ]
    .into();
    for i in 0..count {
        db.ingest_span(EdgeSpan {
            span_id: format!("s{i:03}"),
            attrs: attrs.clone(),
            ..Default::default()
        })
        .unwrap();
    }
    db
}

#[test]
fn edge_sql_charges_an_attribute_for_each_column_that_returns_it() {
    let db = store_with_large_attribute(70);
    let once = rows(&db, "SELECT attrs.big FROM spans");
    assert_eq!((once.len(), once[0][0].as_str().unwrap().len()), (70, TEXT_BYTES));
    let few = rows(&db, "SELECT attrs.big, attrs.big FROM spans LIMIT 30");
    assert_eq!((few.len(), few[0].len()), (30, 2));

    let many_copies = format!("SELECT {} FROM spans LIMIT 1", vec!["attrs.big"; 130].join(", "));
    for sql in ["SELECT attrs.big, attrs.big FROM spans", many_copies.as_str()] {
        let err = db.query_sql(sql).expect_err(sql);
        assert_eq!(err.error_code(), "ERR_PAYLOAD_TOO_LARGE", "{sql}: {err}");
    }
}

#[test]
fn edge_sql_does_not_charge_attributes_that_are_not_selected() {
    let db = store_with_large_attribute(140);
    let prod = || JsonValue::String("prod".into());
    let count = JsonValue::Int(140);
    for sql in [
        "SELECT attrs.env, COUNT(*) FROM spans GROUP BY attrs.env",
        "SELECT attrs.env, COUNT(attrs.big) FROM spans GROUP BY attrs.env",
        "SELECT attrs.env, COUNT(*) FROM spans WHERE attrs.big LIKE 'x%' GROUP BY attrs.env",
    ] {
        assert_eq!(rows(&db, sql), [[prod(), count.clone()]], "{sql}");
    }
    for sql in [
        "SELECT attrs.env FROM spans",
        "SELECT attrs.env FROM spans WHERE attrs.env = 'prod' ORDER BY attrs.env",
    ] {
        assert_eq!(rows(&db, sql), vec![[prod()]; 140], "{sql}");
    }
    let sql = "SELECT attrs.big, COUNT(*) FROM spans GROUP BY attrs.big";
    let err = db.query_sql(sql).expect_err(sql);
    assert_eq!(err.error_code(), "ERR_PAYLOAD_TOO_LARGE", "{sql}: {err}");
}
