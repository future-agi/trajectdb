//! A flat run of `AND` or `OR` conditions is limited by its operand count (128),
//! independent of the statement's parser frames and each comparison's depth.
//! The parser and executor predicate rewrites build a balanced tree, so 128
//! operands add seven logical levels instead of 127.

use std::fs;
use std::path::PathBuf;

use trajectdb::codec::json::JsonValue;
use trajectdb::{DbConfig, DbError, Span, SpanId, TraceId, TrajectDb};

struct DirGuard(PathBuf);

impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn conditions(op: &str, mut term: impl FnMut(i64) -> String) -> String {
    (1..=128).map(&mut term).collect::<Vec<_>>().join(op)
}

fn with_table(run: impl FnOnce(&TrajectDb)) {
    let guard = DirGuard(std::env::temp_dir().join(format!(
        "trajectdb_flat_bool_{}",
        SpanId::new_random().to_hex()
    )));
    // Declared after `guard`, so the database closes before its directory is removed.
    let db = TrajectDb::open(DbConfig::new(&guard.0)).unwrap();
    db.query("CREATE TABLE entries (id Int64, val Int64)")
        .unwrap();
    db.query("INSERT INTO entries (id, val) VALUES (1, 1), (128, 128), (129, 129)")
        .unwrap();
    run(&db);
}

fn ids(db: &TrajectDb, sql: &str) -> Vec<i64> {
    db.query(sql)
        .unwrap()
        .rows
        .iter()
        .map(|row| row[0].as_i64().unwrap())
        .collect()
}

#[test]
fn flat_and_or_select_where_and_having() {
    with_table(|db| {
        let and = conditions(" AND ", |n| format!("id >= {n}"));
        let or = conditions(" OR ", |n| format!("id = {n}"));
        assert_eq!(
            ids(db, "SELECT id FROM entries WHERE id >= 128 ORDER BY id"),
            [128, 129]
        );
        assert_eq!(
            ids(db, &format!("SELECT id FROM entries WHERE {and} ORDER BY id")),
            [128, 129]
        );
        assert_eq!(
            ids(db, &format!("SELECT id FROM entries WHERE {or} ORDER BY id")),
            [1, 128]
        );
        assert_eq!(
            ids(db, &format!("SELECT id FROM entries WHERE ({or}) AND ({and})")),
            [128]
        );
        let right_side = conditions(" AND ", |n| format!("b.id >= {n}"));
        let join = format!(
            "SELECT a.id AS id FROM entries a INNER JOIN entries b ON a.id = b.id \
             WHERE {right_side} ORDER BY id"
        );
        assert_eq!(ids(db, &join), [128, 129]);
        let having = conditions(" AND ", |n| format!("sum(val) >= {n}"));
        assert_eq!(
            ids(
                db,
                &format!("SELECT id, sum(val) FROM entries GROUP BY id HAVING {having} ORDER BY id")
            ),
            [128, 129]
        );
        let projection = db
            .query(&format!("SELECT ({and}) AS matched FROM entries ORDER BY id"))
            .unwrap();
        assert_eq!(
            projection.rows,
            vec![
                vec![JsonValue::Bool(false)],
                vec![JsonValue::Bool(true)],
                vec![JsonValue::Bool(true)]
            ]
        );
    });
}

#[test]
fn flat_where_on_native_spans_before_and_after_flush() {
    with_table(|db| {
        db.ingest_spans(
            [1, 128, 129]
                .into_iter()
                .map(|step| Span {
                    trace_id: TraceId::new_random(),
                    span_id: SpanId::new_random(),
                    name: format!("step-{step}"),
                    step_index: step,
                    start_ns: 1_750_000_000_000_000_000,
                    end_ns: 1_750_000_000_000_000_010,
                    ..Span::default()
                })
                .collect(),
        )
        .unwrap();
        let and = conditions(" AND ", |n| format!("step_index >= {n}"));
        let or = conditions(" OR ", |n| format!("name = 'step-{n}'"));
        for after_flush in [false, true] {
            if after_flush {
                db.flush().unwrap();
            }
            for (pred, expected) in [(&and, [128, 129]), (&or, [1, 128])] {
                assert_eq!(
                    ids(
                        db,
                        &format!("SELECT step_index FROM spans WHERE {pred} ORDER BY step_index")
                    ),
                    expected,
                    "after_flush={after_flush}"
                );
            }
        }
    });
}

#[test]
fn flat_mutation_filters_validate_every_clause() {
    with_table(|db| {
        let and = conditions(" AND ", |n| format!("id >= {n}"));
        let or = conditions(" OR ", |n| format!("id = {n}"));
        db.query(&format!("UPDATE entries SET val = val + 10 WHERE {and}"))
            .unwrap();
        assert_eq!(
            ids(db, "SELECT val FROM entries ORDER BY id"),
            [1, 138, 139]
        );
        let invalid = conditions(" OR ", |n| {
            if n == 128 {
                "missing_predicate(id)".into()
            } else {
                format!("id = {n}")
            }
        });
        let error = db
            .query(&format!("DELETE FROM entries WHERE {invalid}"))
            .unwrap_err();
        assert!(
            error.to_string().to_lowercase().contains("missing_predicate"),
            "{error}"
        );
        assert_eq!(ids(db, "SELECT id FROM entries ORDER BY id"), [1, 128, 129]);
        db.query(&format!("DELETE FROM entries WHERE {or}"))
            .unwrap();
        assert_eq!(ids(db, "SELECT id FROM entries"), [129]);
    });
}

#[test]
fn nulls_precedence_and_operand_bound() {
    with_table(|db| {
        for (op, neutral, decisive) in [(" AND ", "1", "0"), (" OR ", "0", "1")] {
            let unknown = conditions(op, |n| {
                if n == 63 {
                    "NULL".into()
                } else {
                    neutral.into()
                }
            });
            let decided = conditions(op, |n| match n {
                63 => "NULL".into(),
                128 => decisive.into(),
                _ => neutral.into(),
            });
            let actual = db
                .query(&format!(
                    "SELECT ({unknown}) AS u, ({decided}) AS d FROM entries WHERE id = 1"
                ))
                .unwrap();
            assert_eq!(
                actual.rows,
                vec![vec![JsonValue::Null, JsonValue::Bool(decisive == "1")]]
            );
            let too_many = format!("SELECT id FROM entries WHERE {unknown}{op}1");
            let error = db.query(&too_many).unwrap_err();
            assert!(
                matches!(error, DbError::QueryParse(ref s) if s.contains("128")),
                "{error}"
            );
        }
        assert_eq!(
            ids(db, "SELECT id FROM entries WHERE id = 1 OR id = 128 AND val = 129"),
            [1]
        );
    });
}

#[test]
fn flat_predicates_keep_operand_order_at_odd_and_even_widths() {
    use trajectdb::query::ast::{Expr, Literal, Statement};
    use trajectdb::query::parser::parse_query;

    for width in [3, 7, 17, 127, 128] {
        for op in [" AND ", " OR "] {
            let terms = (1..=width)
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
                .join(op);
            let Statement::Select(query) =
                parse_query(&format!("SELECT id FROM entries WHERE {terms}")).unwrap()
            else {
                panic!("expected SELECT");
            };
            let mut pending = vec![(query.where_clause.as_ref().unwrap(), 0)];
            let mut values = Vec::new();
            while let Some((node, depth)) = pending.pop() {
                match node {
                    Expr::Binary { left, right, .. } => {
                        pending.push((right, depth + 1));
                        pending.push((left, depth + 1));
                    }
                    Expr::Literal(Literal::Int(n)) => {
                        assert!(depth <= 7, "width {width} had depth {depth}");
                        values.push(*n);
                    }
                    _ => panic!("unexpected operand {node:?}"),
                }
            }
            assert_eq!(values, (1..=width).collect::<Vec<_>>());
        }
    }
}
