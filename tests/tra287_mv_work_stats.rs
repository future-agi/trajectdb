use std::collections::HashMap;
use std::fs;
use std::path::Path;
use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::server::http::HttpRequest;
use trajectdb::server::routes::handle_request;
use trajectdb::storage::materialized_views::*;

fn span() -> Span {
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        model: "model".into(),
        ..Span::default()
    }
}

#[test]
fn indexed_sources_drop_and_dirty_retry() {
    let path = std::env::temp_dir().join(format!("mv_stats_{}", SpanId::new_random().to_hex()));
    {
        let db = TrajectDb::open(DbConfig::new(&path)).unwrap();
        let cat = db.mv_catalog();
        db.query("CREATE TABLE events (k String) ENGINE=MergeTree ORDER BY k")
            .unwrap();
        db.query("CREATE MATERIALIZED VIEW ev TO ev_target AS SELECT k, countState() AS c FROM events GROUP BY k").unwrap();
        db.query("CREATE MATERIALIZED VIEW sc TO sc_target AS SELECT name, countState() AS c FROM scores GROUP BY name").unwrap();
        db.query("CREATE MATERIALIZED VIEW sp TO sp_target AS SELECT model, countState() AS c FROM spans GROUP BY model").unwrap();
        assert!(cat.has_spans_mvs() && cat.has_scores_mvs() && cat.has_custom_mvs("events"));
        assert!(!cat.has_custom_mvs("other"));
        let before = cat.work_stats();
        db.query("INSERT INTO events VALUES ('a'), ('b')").unwrap();
        assert_eq!(cat.work_stats().views_visited - before.views_visited, 1);
        assert_eq!(
            cat.work_stats().custom_rows_shared - before.custom_rows_shared,
            2
        );
        cat.on_spans_ingested_with_sync(&[span()], false).unwrap();
        let wal = path.join("mv_states/sp.wal");
        let saved = wal.with_extension("saved");
        fs::rename(&wal, &saved).unwrap();
        assert!(cat.sync_all_wals().is_err());
        fs::rename(saved, wal).unwrap();
        cat.sync_all_wals().unwrap();
        cat.sync_all_wals().unwrap();
        assert_eq!(cat.work_stats().flush_wal_syncs, 1);
        cat.on_spans_ingested_with_sync(&[span()], false).unwrap();
        cat.flush().unwrap();
        cat.sync_all_wals().unwrap();
        assert_eq!(cat.work_stats().flush_wal_syncs, 1);
        assert!(cat.drop_mv("ev_target").unwrap());
        assert!(cat.drop_mv_checked("sc_target", None, true, None).unwrap());
        assert!(!cat.has_custom_mvs("events") && !cat.has_scores_mvs());
        assert!(cat.has_spans_mvs());
        cat.on_spans_ingested_with_sync(&[span()], false).unwrap();
        assert!(cat.drop_mv("sp").unwrap());
        assert!(!cat.has_spans_mvs());
        cat.sync_all_wals().unwrap();
        assert_eq!(cat.work_stats().flush_wal_syncs, 1);
    }
    fs::remove_dir_all(path).unwrap();
}

#[test]
#[ignore = "manual 2,001-view disk and 33,000-span integration workload"]
fn unrelated_sources_and_span_flush() {
    let path = std::env::temp_dir().join(format!("mv_2001_{}", SpanId::new_random().to_hex()));
    let check = |db: &TrajectDb| {
        for (name, expected) in [("1", 100), ("2000", 100), ("spans", 33000)] {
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
        db.query("CREATE TABLE unrelated (id Int64) ENGINE=MergeTree ORDER BY id")
            .unwrap();
        let cat = db.mv_catalog();
        // Restore all definitions in one operation to exclude DDL serialization.
        let views = (0..=2000)
            .map(|i| {
                let (name, table, key) = if i == 0 {
                    ("spans".to_owned(), MvSourceTable::Spans, "model")
                } else {
                    (i.to_string(), MvSourceTable::Custom("events".into()), "k")
                };
                let def = MaterializedViewDef::new(
                    format!("mv_{name}"),
                    table,
                    Some(format!("tgt_{name}")),
                    vec![MvGroupKey::Column(key.into())],
                    None,
                    vec![MvAggregateSpec::new("c", MvAggregateFunc::Count, "")],
                );
                JsonValue::Object([("def".into(), def.to_json())].into())
            })
            .collect();
        let bundle = JsonValue::Object([("views".into(), JsonValue::Array(views))].into());
        cat.import_state_bytes(bundle.to_canonical_string().as_bytes())
            .unwrap();
        assert_eq!(
            fs::read_dir(path.join("mv_states"))
                .unwrap()
                .flatten()
                .filter(|e| e.path().extension().is_some_and(|x| x == "wal"))
                .count(),
            2001
        );
        let before = cat.work_stats();
        for _ in 0..1000 {
            db.query("INSERT INTO unrelated VALUES (1)").unwrap();
        }
        assert_eq!(cat.work_stats(), before);
        println!("after 1,000 unrelated inserts {:?}", cat.work_stats());
        let values = vec!["('a')"; 100].join(",");
        db.query(&format!("INSERT INTO events VALUES {values}"))
            .unwrap();
        assert_eq!(cat.work_stats().views_visited - before.views_visited, 2000);
        assert_eq!(
            cat.work_stats().custom_rows_shared - before.custom_rows_shared,
            100
        );
        for _ in 0..11 {
            db.ingest_spans((0..3000).map(|_| span()).collect())
                .unwrap();
        }
        db.flush().unwrap();
        let after = cat.work_stats();
        println!("after 100 event rows, 33,000 spans and flush {after:?}");
        assert_eq!(after.views_visited - before.views_visited, 2011);
        assert_eq!(after.flush_wal_syncs - before.flush_wal_syncs, 1);
        db.flush().unwrap();
        assert_eq!(cat.work_stats().flush_wal_syncs, after.flush_wal_syncs);
        check(&db);
    }
    let db = TrajectDb::open(DbConfig::new(&path)).unwrap();
    assert!(db.mv_catalog().has_custom_mvs("events") && db.mv_catalog().has_spans_mvs());
    check(&db);
    drop(db);
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn failed_custom_feed_rolls_back_the_touched_groups() {
    let path = std::env::temp_dir().join(format!("mv_undo_{}", SpanId::new_random().to_hex()));
    let cat = MaterializedViewCatalog::open(&path).unwrap();
    cat.create_mv(
        MaterializedViewDef::new(
            "mv",
            MvSourceTable::Custom("events".into()),
            None,
            vec![MvGroupKey::Column("k".into())],
            None,
            vec![MvAggregateSpec::new("c", MvAggregateFunc::Count, "")],
        ),
        false,
    )
    .unwrap();
    let row = |key: &str| [("k".into(), JsonValue::String(key.into()))].into();
    cat.on_custom_rows_ingested("events", &[row("a"), row("b")])
        .unwrap();
    let wal = path.join("mv_states/mv.wal");
    let saved = wal.with_extension("saved");
    fs::rename(&wal, &saved).unwrap();
    fs::create_dir(&wal).unwrap();
    let batch = [row("b"), row("b"), row("c")];
    assert!(cat.on_custom_rows_ingested("events", &batch).is_err());
    let counts = || {
        cat.query_mv_rows("mv")
            .unwrap()
            .into_iter()
            .map(|r| r.values["c"].as_u64().unwrap())
            .collect::<Vec<_>>()
    };
    assert_eq!(counts(), [1, 1]);
    fs::remove_dir(&wal).unwrap();
    fs::rename(saved, wal).unwrap();
    cat.on_custom_rows_ingested("events", &batch).unwrap();
    assert_eq!(counts(), [1, 3, 1]);
    drop(cat);
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn unrelated_custom_insert_leaves_mv_work_stats_unchanged() {
    let path =
        std::env::temp_dir().join(format!("mv_unrelated_{}", SpanId::new_random().to_hex()));
    let cat = MaterializedViewCatalog::open(&path).unwrap();
    cat.create_mv(
        MaterializedViewDef::new(
            "mv_ev",
            MvSourceTable::Custom("events".into()),
            None,
            vec![MvGroupKey::Column("k".into())],
            None,
            vec![MvAggregateSpec::new("c", MvAggregateFunc::Count, "")],
        ),
        false,
    )
    .unwrap();
    let before = cat.work_stats();
    let row = [("k".into(), JsonValue::String("x".into()))].into();
    assert_eq!(cat.on_custom_rows_ingested("unrelated_table", &[row]).unwrap(), 0);
    assert_eq!(cat.work_stats(), before);
    drop(cat);
    fs::remove_dir_all(path).unwrap();
}

/// Acceptance check 1 through the engine: a SQL INSERT into a table that no MV reads must not
/// clone MV definitions, visit MVs or share rows with an MV, while MVs over other sources exist.
#[test]
fn sql_insert_into_unrelated_table_leaves_mv_work_stats_unchanged() {
    let path =
        std::env::temp_dir().join(format!("mv_sql_unrelated_{}", SpanId::new_random().to_hex()));
    {
        let db = TrajectDb::open(DbConfig::new(&path)).unwrap();
        db.query("CREATE TABLE events (k String) ENGINE=MergeTree ORDER BY k")
            .unwrap();
        db.query("CREATE TABLE unrelated (id Int64) ENGINE=MergeTree ORDER BY id")
            .unwrap();
        db.query("CREATE MATERIALIZED VIEW ev TO ev_target AS SELECT k, countState() AS c FROM events GROUP BY k").unwrap();
        db.query("CREATE MATERIALIZED VIEW sp TO sp_target AS SELECT model, countState() AS c FROM spans GROUP BY model").unwrap();
        let cat = db.mv_catalog();
        assert!(cat.has_custom_mvs("events") && cat.has_spans_mvs());
        assert!(!cat.has_custom_mvs("unrelated"));
        let before = cat.work_stats();
        db.query("INSERT INTO unrelated VALUES (1), (2), (3)").unwrap();
        assert_eq!(
            cat.work_stats(),
            before,
            "SQL INSERT into a table no MV reads must clone no MV definition, visit no MV and share no row with an MV"
        );
        assert_eq!(
            db.query("SELECT count() FROM unrelated").unwrap().rows[0][0].as_i64(),
            Some(3)
        );
        // Control: the same statement shape into the table the MV reads does move the counters,
        // so the equality above is not vacuous.
        db.query("INSERT INTO events VALUES ('a'), ('b')").unwrap();
        let after = cat.work_stats();
        assert_eq!(after.views_visited - before.views_visited, 1);
        assert_eq!(after.custom_rows_shared - before.custom_rows_shared, 2);
    }
    fs::remove_dir_all(path).unwrap();
}

fn ctseg_files(table_dir: &Path) -> usize {
    fs::read_dir(table_dir).map_or(0, |entries| {
        entries
            .flatten()
            .filter(|e| e.path().extension().is_some_and(|x| x == "ctseg"))
            .count()
    })
}

/// Acceptance check 4: a ClickHouse HTTP JSONEachRow insert into `unrelated` takes the direct
/// columnar route while the only MV reads another table. For a MergeTree batch of at least
/// 10,000 rows that route writes a `.ctseg` segment at once; the row route keeps the batch in
/// the memtable and WAL, so the segment file tells the two routes apart.
#[test]
fn clickhouse_http_json_each_row_into_unrelated_table_takes_columnar_route() {
    let path =
        std::env::temp_dir().join(format!("mv_http_fast_{}", SpanId::new_random().to_hex()));
    let rows = 10_000usize;
    {
        let db = TrajectDb::open(DbConfig::new(&path)).unwrap();
        db.query("CREATE TABLE events (k String) ENGINE=MergeTree ORDER BY k")
            .unwrap();
        db.query("CREATE TABLE unrelated (id Int64) ENGINE=MergeTree ORDER BY id")
            .unwrap();
        db.query("CREATE MATERIALIZED VIEW ev TO ev_target AS SELECT k, countState() AS c FROM events GROUP BY k").unwrap();
        let cat = db.mv_catalog();
        assert!(cat.has_mvs() && cat.has_custom_mvs("events"));
        assert!(!cat.has_custom_mvs("unrelated"));
        let ct_dir = path.join("custom_tables");
        let post = |table: &str, body: String| {
            let resp = handle_request(
                &db,
                &HttpRequest {
                    method: "POST".into(),
                    path: "/".into(),
                    query: format!("query=INSERT%20INTO%20{table}%20FORMAT%20JSONEachRow"),
                    headers: HashMap::new(),
                    body: body.into_bytes(),
                },
            );
            assert_eq!(
                resp.status,
                200,
                "JSONEachRow INSERT into {table} failed: {}",
                String::from_utf8_lossy(&resp.body)
            );
        };

        let mut unrelated_body = String::with_capacity(rows * 16);
        for i in 0..rows {
            unrelated_body.push_str("{\"id\":");
            unrelated_body.push_str(&i.to_string());
            unrelated_body.push_str("}\n");
        }
        let before = cat.work_stats();
        post("unrelated", unrelated_body);
        assert!(
            ctseg_files(&ct_dir.join("unrelated")) >= 1,
            "JSONEachRow into a table no MV reads did not take the direct columnar route"
        );
        assert_eq!(cat.work_stats(), before);
        assert_eq!(
            db.query("SELECT count() FROM unrelated").unwrap().rows[0][0].as_i64(),
            Some(rows as i64)
        );

        // Control: the same batch into `events`, which the MV reads, takes the row route.
        post("events", "{\"k\":\"a\"}\n".repeat(rows));
        assert_eq!(
            ctseg_files(&ct_dir.join("events")),
            0,
            "JSONEachRow into a table an MV reads must not take the direct columnar route"
        );
        assert_eq!(
            cat.work_stats().custom_rows_shared - before.custom_rows_shared,
            rows
        );
        assert_eq!(
            db.query("SELECT countMerge(c) FROM ev_target").unwrap().rows[0][0].as_u64(),
            Some(rows as u64)
        );
    }
    fs::remove_dir_all(path).unwrap();
}
