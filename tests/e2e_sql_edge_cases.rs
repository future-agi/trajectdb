//! Exact results, stable column names and honest errors for less used SQL forms.
//!
//! Where a fix changes the value or text a statement can store, the test also runs the statement
//! as replicated apply and expects the earlier result, so replicas on different builds agree.
use trajectdb::cluster::apply_level::ApplyLevelScope;
use trajectdb::codec::json::JsonValue::{self, Array, Int};
use trajectdb::{DbConfig, QueryResult, SpanId, TrajectDb};

fn with_db(test: impl FnOnce(&TrajectDb)) {
    let dir = std::env::temp_dir().join(format!("low-sql-2-{}", SpanId::new_random().to_hex()));
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    test(&db);
    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}

fn rows(db: &TrajectDb, sql: &str) -> Vec<Vec<JsonValue>> {
    db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}")).rows
}

fn error(db: &TrajectDb, sql: &str) -> String {
    match db.query(sql) {
        Ok(r) => panic!("{sql}: expected an error, got {:?}", r.rows),
        Err(e) => e.to_string(),
    }
}

/// The result of `sql` run the way a replica applies it from the replicated log. The leader checks
/// a statement with only the apply level set before it proposes it, so that has to agree.
fn replicated(db: &TrajectDb, sql: &str) -> QueryResult {
    let applied = db
        .query_as_role_replicated_apply(sql, None)
        .unwrap_or_else(|e| panic!("replicated {sql}: {e}"));
    for level in 1..=3 {
        let _level = ApplyLevelScope::enter(level);
        let checked = db.query(sql).unwrap_or_else(|e| panic!("level {level} {sql}: {e}"));
        assert_eq!(
            (&checked.columns, &checked.rows),
            (&applied.columns, &applied.rows),
            "level {level}: {sql}"
        );
    }
    applied
}

#[test]
fn lambda_functions_refuse_arrays_of_different_lengths() {
    with_db(|db| {
        for (sql, name, arg) in [
            ("arrayMap((x,y) -> x+y, [1,2,3], [10])", "arrayMap", 3),
            ("arrayFilter((x,y) -> y>0, ['a','b','c'], [1])", "arrayFilter", 3),
            ("arrayFold((acc,x,y) -> acc+x+y, [1,2,3], [10], 0)", "arrayFold", 3),
            ("arrayExists((x,y) -> x=y, [1,2], [])", "arrayExists", 3),
            ("arrayCount((x,y,z) -> x=z, [1,2], [1,2], [1])", "arrayCount", 4),
            ("arraySort((x,y) -> y, ['a','b'], [2])", "arraySort", 3),
        ] {
            let msg = error(db, &format!("SELECT {sql}"));
            assert!(
                msg.contains("SIZES_OF_ARRAYS_DONT_MATCH")
                    && msg.contains(&format!("argument {arg} of function {name} ")),
                "{sql}: {msg}"
            );
        }
        assert!(error(db, "SELECT arrayZip([1,2],[1])").contains(
            "SIZES_OF_ARRAYS_DONT_MATCH: The argument 2 of function arrayZip has different array size (1 != 2)"
        ));

        // Arrays of one length, a single array and a NULL argument work as before.
        assert_eq!(
            rows(
                db,
                "SELECT arrayMap((x,y) -> x+y, [1,2], [10,20]), arrayFold((acc,x,y) -> acc+x*y, [1,2], [3,4], 0), arrayMap(x -> x*2, [1,2,3]), arrayMap((x,y) -> x, [1,2], NULL)"
            ),
            vec![vec![
                Array(vec![Int(11), Int(22)]),
                Int(11),
                Array(vec![Int(2), Int(4), Int(6)]),
                Array(vec![]),
            ]]
        );

        assert_eq!(
            replicated(
                db,
                "SELECT arrayMap((x,y) -> x+y, [1,2,3], [10]), arrayFold((acc,x,y) -> acc+x+y, [1,2,3], [10], 0)"
            )
                .rows,
            vec![vec![Array(vec![Int(11)]), Int(11)]]
        );
    });
}

#[test]
fn case_insensitive_position_counts_in_the_original_text() {
    with_db(|db| {
        // `İ` is one character in two bytes; its lowercase form is two characters in three bytes.
        let sql = "SELECT positionCaseInsensitiveUTF8('İzmir hata','HATA'), positionCaseInsensitive('İzmir hata','HATA'), positionUTF8('İzmir hata','hata'), position('İzmir hata','hata')";
        assert_eq!(rows(db, sql), vec![vec![Int(7), Int(8), Int(7), Int(8)]]);
        assert_eq!(replicated(db, sql).rows, vec![vec![Int(8), Int(9), Int(7), Int(8)]]);
        // A match on the character itself, a final sigma, an empty needle and no match.
        assert_eq!(
            rows(
                db,
                "SELECT positionCaseInsensitiveUTF8('aİb','i'), positionCaseInsensitiveUTF8('ΟΔΟΣ x','Σ X'), positionCaseInsensitiveUTF8('abc',''), positionCaseInsensitive('',''), positionCaseInsensitive('abc','z'), positionCaseInsensitive('xxABC','abc')"
            ),
            vec![vec![Int(2), Int(0), Int(1), Int(1), Int(0), Int(3)]]
        );
        // ASCII text before and after the first other character.
        assert_eq!(
            rows(
                db,
                "SELECT positionCaseInsensitive('abc İ xyz','XYZ'), positionCaseInsensitiveUTF8('abc İ xyz','XYZ'), positionCaseInsensitive('abc İ xyz','BC'), positionCaseInsensitiveUTF8('é É','É')"
            ),
            vec![vec![Int(8), Int(7), Int(2), Int(1)]]
        );
    });
}
