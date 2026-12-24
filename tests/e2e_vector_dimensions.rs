//! Vector dimensions must be checked before persistence and missing distances cannot win top-k.
use std::io::{Read, Write};
use std::net::TcpStream;
use trajectdb::codec::json::JsonValue::{Array, Int, String as Str};
use trajectdb::server::http::spawn_server;
use trajectdb::{DbConfig, Span, SpanId, TraceId, TrajectDb};

fn run(test: impl FnOnce(&TrajectDb)) {
    let dir = std::env::temp_dir().join(format!("tra238_{}", SpanId::new_random().to_hex()));
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    db.query("CREATE TABLE rag_chunks (chunk_id String, doc_title String, embedding Vector(4)) ENGINE = MergeTree ORDER BY chunk_id").unwrap();
    test(&db);
    drop(db);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn vector_dimensions_and_numeric_elements_are_enforced_atomically() {
    run(|db| {
        for (literal, why) in [
            ("[1,2,3]", "dimension"),
            ("'[1,2,3,4,5]'", "dimension"),
            ("[1,2,3,'bad']", "numeric"),
        ] {
            let sql = format!(
                "INSERT INTO rag_chunks VALUES ('good','A',[1,2,3,4]), ('bad','B',{literal})"
            );
            let err = db.query(&sql).expect_err("bad batch must fail");
            assert!(err.to_string().to_lowercase().contains(why), "{err}");
        }
        let row = std::collections::BTreeMap::from([
            ("chunk_id".into(), Str("short".into())),
            ("embedding".into(), Array(vec![Int(1)])),
        ]);
        assert!(
            db.custom_tables()
                .insert_rows_bulk_no_wal("rag_chunks", vec![row])
                .is_err()
        );
        assert_eq!(
            db.query("SELECT count(*) FROM rag_chunks").unwrap().rows,
            vec![vec![Int(0)]]
        );
        db.query("INSERT INTO rag_chunks VALUES ('valid','A',[1,2,3,4])")
            .unwrap();
        db.query("CREATE TABLE wrapped (embedding Nullable(Vector(4))) ENGINE = MergeTree ORDER BY tuple()").unwrap();
        db.query("INSERT INTO wrapped VALUES (NULL)").unwrap();
        assert!(db.query("INSERT INTO wrapped VALUES ([1,2])").is_err());
    });
}

#[test]
fn update_enforces_vector_dimensions() {
    run(|db| {
        db.query("INSERT INTO rag_chunks VALUES ('good','A',[1,2,3,4])")
            .unwrap();
        let read = || {
            db.query("SELECT chunk_id, doc_title, embedding FROM rag_chunks ORDER BY chunk_id")
                .unwrap()
                .rows
        };
        let before = read();
        for (phase, flush) in [("hot", false), ("cold", true)] {
            if flush {
                db.custom_tables().flush_table("rag_chunks").unwrap();
            }
            for (literal, why) in [
                ("[1,2,3]", "dimension"),
                ("'[1,2,3,4,5]'", "dimension"),
                ("[1,2,3,'bad']", "numeric"),
            ] {
                for sql in [
                    format!("UPDATE rag_chunks SET embedding = {literal} WHERE chunk_id = 'good'"),
                    format!(
                        "ALTER TABLE rag_chunks UPDATE embedding = {literal} WHERE chunk_id = 'good'"
                    ),
                ] {
                    let err = db.query(&sql).expect_err("bad vector update must fail");
                    assert!(err.to_string().to_lowercase().contains(why), "{phase} {sql}: {err}");
                    assert_eq!(read(), before, "{phase} {sql}");
                }
            }
        }
        // Positive controls: a correct-length vector and an update that
        // leaves the vector alone both succeed.
        db.query("UPDATE rag_chunks SET embedding = [4,3,2,1] WHERE chunk_id = 'good'")
            .unwrap();
        db.query("UPDATE rag_chunks SET doc_title = 'B' WHERE chunk_id = 'good'")
            .unwrap();
        let rows = read();
        assert_eq!(rows[0][1].as_str(), Some("B"), "{rows:?}");
        let stored = rows[0][2].as_array().unwrap_or_else(|| panic!("{rows:?}"));
        assert_eq!(stored.len(), 4, "{rows:?}");
        assert_eq!(stored[0].as_f64(), Some(4.0), "{rows:?}");
    });
}

#[test]
fn http_json_each_row_rejects_short_vector() {
    run(|db| {
        let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
        let body = r#"{"chunk_id":"short","doc_title":"A","embedding":[1,2,3]}"#;
        let req = format!(
            "POST /?query=INSERT%20INTO%20rag_chunks%20FORMAT%20JSONEachRow HTTP/1.1\r\nHost: {}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            srv.addr,
            body.len()
        );
        let mut sock = TcpStream::connect(&srv.addr).unwrap();
        sock.set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        sock.write_all(req.as_bytes()).unwrap();
        let mut response = String::new();
        sock.read_to_string(&mut response).unwrap();
        assert!(
            !response.starts_with("HTTP/1.1 200") && response.to_lowercase().contains("dimension"),
            "{response}"
        );
        assert_eq!(
            db.query("SELECT count(*) FROM rag_chunks").unwrap().rows,
            vec![vec![Int(0)]]
        );
        srv.stop();
    });
}

#[test]
fn undefined_distances_never_outrank_neighbors() {
    run(|db| {
        for row in [
            "('good','A',[0.12,-0.44,0.89,0.03])",
            "('ok','B',[0.1,-0.4,0.9,0.0])",
            "('zero','Z',[0,0,0,0])",
        ] {
            db.query(&format!("INSERT INTO rag_chunks VALUES {row}"))
                .unwrap();
        }
        db.query("INSERT INTO rag_chunks (chunk_id,doc_title) VALUES ('pending','P')")
            .unwrap();
        for phase in ["hot", "cold"] {
            if phase == "cold" {
                db.custom_tables().flush_table("rag_chunks").unwrap();
            }
            for expression in [
                "ROUND(cosineDistance(embedding,[0.12,-0.44,0.89,0.03]),4)",
                "L2_DISTANCE(embedding,[0.12,-0.44,0.89,0.03])",
            ] {
                for limit in [2, 10] {
                    let sql = format!(
                        "SELECT chunk_id,doc_title,{expression} AS dist FROM rag_chunks ORDER BY dist ASC LIMIT {limit}"
                    );
                    let rows = db.query(&sql).unwrap().rows;
                    assert_eq!(rows[0][0].as_str(), Some("good"), "{phase} {sql} {rows:?}");
                    assert_eq!(rows[1][0].as_str(), Some("ok"), "{phase} {sql} {rows:?}");
                }
                // Without LIMIT (derived tables, cursors, client-side paging)
                // every row is kept and undefined distances still rank last.
                let sql = format!(
                    "SELECT chunk_id,doc_title,{expression} AS dist FROM rag_chunks ORDER BY dist ASC"
                );
                let rows = db.query(&sql).unwrap().rows;
                assert_eq!(rows.len(), 4, "{phase} {sql} {rows:?}");
                assert_eq!(rows[0][0].as_str(), Some("good"), "{phase} {sql} {rows:?}");
                assert_eq!(rows[1][0].as_str(), Some("ok"), "{phase} {sql} {rows:?}");
                let null = trajectdb::codec::json::JsonValue::Null;
                let first_null = rows.iter().position(|r| r[2] == null).unwrap_or(rows.len());
                assert!(first_null >= 2, "{phase} {sql} {rows:?}");
                assert!(
                    rows[first_null..].iter().all(|r| r[2] == null),
                    "{phase} {sql} {rows:?}"
                );
            }
            let dot=db.query("SELECT chunk_id, INNER_PRODUCT(embedding,[1,0,0,0]) AS d FROM rag_chunks ORDER BY d DESC LIMIT 1").unwrap();
            assert_eq!(dot.rows[0][0].as_str(), Some("good"));
        }
        db.query("CREATE TABLE ordinary (x Nullable(Int64)) ENGINE = MergeTree ORDER BY tuple()")
            .unwrap();
        db.query("INSERT INTO ordinary VALUES (2),(NULL)").unwrap();
        assert_eq!(
            db.query("SELECT x FROM ordinary ORDER BY x ASC NULLS FIRST")
                .unwrap()
                .rows[0][0],
            trajectdb::codec::json::JsonValue::Null
        );
    });
}

#[test]
fn spans_with_and_without_table_alias_agree() {
    run(|db| {
        let rows = [
            None,
            Some(vec![0.0, 0.0]),
            Some(vec![1.0, 0.0]),
            Some(vec![0.0, 1.0]),
            Some(vec![1.0]),
        ];
        db.ingest_spans(
            rows.into_iter()
                .enumerate()
                .map(|(i, embedding)| Span {
                    trace_id: TraceId([2; 16]),
                    span_id: SpanId((i as u64 + 1).to_be_bytes()),
                    name: "span".into(),
                    embedding,
                    start_ns: 1760000000000000000 + i as u64,
                    end_ns: 1760000000000000100,
                    ..Span::default()
                })
                .collect(),
        )
        .unwrap();
        for phase in ["hot", "cold"] {
            if phase == "cold" {
                db.flush().unwrap();
            }
            for metric in ["COSINE_DISTANCE", "L2_DISTANCE"] {
                let query = |src: &str, tail: &str| {
                    db.query(&format!(
                        "SELECT span_id FROM {src} ORDER BY {metric}(embedding,[1,0]) ASC{tail}"
                    ))
                    .unwrap()
                    .rows
                };
                let rows = query("spans", " LIMIT 10");
                assert_eq!(rows[0][0].as_str(), Some("0000000000000003"));
                assert_eq!(query("spans AS s", " LIMIT 10"), rows, "{phase} {metric}");
                // A second sort key that is not span_id keeps the query off
                // the streaming top-k plan, so the generic sort must agree.
                for src in ["spans", "spans AS s"] {
                    assert_eq!(
                        query(src, ", name ASC LIMIT 10"),
                        rows,
                        "generic {src} {phase} {metric}"
                    );
                }
                // Without LIMIT no row is dropped and undefined distances
                // (missing, zero-norm for cosine, wrong length) rank last.
                for src in ["spans", "spans AS s"] {
                    let all = query(src, "");
                    assert_eq!(all.len(), 5, "{src} {phase} {metric} {all:?}");
                    assert_eq!(&all[..rows.len()], &rows[..], "{src} {phase} {metric} {all:?}");
                }
            }
        }
    });
}
