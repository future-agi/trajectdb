//! E2E test for TRA-98: equivalent URL-domain regex spellings must all use the
//! AST-selected fast path (`try_execute_multi_seg_derived_str_radix`) and return identical rows.

use trajectdb::storage::custom_tables::derived_str_radix_execution_count;
use trajectdb::{DbConfig, TrajectDb};

#[test]
fn tra98_q28_equivalent_regex_spellings_hit_radix_path_and_match_rows() {
    let dir = std::env::temp_dir().join(format!(
        "tra98_q28_ast_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    db.query(
        "CREATE TABLE hits (CounterID Int64, Referer String) ENGINE = MergeTree() ORDER BY CounterID",
    )
    .unwrap();

    // Insert two segments so multi-seg Q28 radix path is exercised.
    for seg in 0..2 {
        let mut rows_sql = Vec::new();
        for i in 0..200 {
            let url = match i % 5 {
                0 => format!("https://www.example.com/p/{seg}/{i}"),
                1 => format!("http://www.example.com/q/{i}"),
                2 => format!("http://sub.domain.org/item/{i}"),
                3 => format!("http://www./weird/{i}"),
                _ => format!("https://alpha.test/x\ny_{i}"),
            };
            rows_sql.push(format!("({}, '{}')", seg * 1000 + i, url));
        }
        let sql = format!("INSERT INTO hits (CounterID, Referer) VALUES {}", rows_sql.join(", "));
        db.query(&sql).unwrap();
        db.custom_tables().flush_table("hits").unwrap();
    }

    let variants = [
        (r"^https?://(?:www\.)?([^/]+)/.*$", r"\1"),
        (r"^(?:https?)://(?:www\.)?([^/]+)/.*$", r"\1"),
        (r"^http(?:s)?://(?:www[.])?([^/]+)/.*$", r"\1"),
        (r"^https?://(?:www[.])?([^/]+)/.*$", "${1}"),
    ];

    let mut baseline: Option<Vec<Vec<String>>> = None;
    for (pat, repl) in variants {
        let before = derived_str_radix_execution_count();
        let sql = format!(
            "SELECT REGEXP_REPLACE(Referer, '{pat}', '{repl}') AS d, \
             AVG(length(Referer)) AS l, COUNT(*) AS cnt, MIN(Referer) AS m \
             FROM hits WHERE Referer <> '' GROUP BY d ORDER BY cnt DESC, d ASC"
        );
        let res = db.query(&sql).unwrap();
        let after = derived_str_radix_execution_count();
        // The counter advances only when `try_execute_multi_seg_derived_str_radix` returns `Ok(Some(..))`,
        // so an entry that falls back to the generic path (`Ok(None)`) does not satisfy this.
        assert!(
            after > before,
            "expected Q28 radix engine to complete (not fall back) for pattern={pat} repl={repl} (before={before}, after={after})"
        );
        let norm: Vec<Vec<String>> = res
            .rows
            .iter()
            .map(|r| r.iter().map(|c| c.to_string()).collect())
            .collect();
        if let Some(ref base) = baseline {
            assert_eq!(&norm, base, "row mismatch for pattern={pat} repl={repl}");
        } else {
            assert!(!norm.is_empty());
            baseline = Some(norm);
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}
