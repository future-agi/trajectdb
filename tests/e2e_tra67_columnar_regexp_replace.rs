//! Regression tests for TRA-67:
//! Columnar `REGEXP_REPLACE(col, pat, repl)` GROUP BY keys must produce exact RE2 leftmost-greedy
//! capture results for `\0`-`\9`, `$0`-`$9`, `${N}`, optional greedy prefixes `(?:www\.)?`, and
//! unanchored patterns, both before and after `flush_table`, and when calling
//! `aggregate_columnar_fast_keys_topk` directly. Dictionary-encoded blocks memoize one result per
//! dictionary code; those keys must group rows exactly as the row evaluator does.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::SpanId;
use trajectdb::storage::custom_tables::{CustomFastAgg, CustomGroupKey};

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra67_{label}_{}",
        SpanId::new_random().to_hex()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Rewrite the literal replacement argument to `concat('<repl>', '')` so the SQL planner cannot
/// bind a columnar `REGEXP_REPLACE` group key and the query takes the row evaluator.
fn row_replacement(sql: &str, replacement: &str) -> String {
    let literal = format!("'{replacement}'");
    let modified = sql.replace(&literal, &format!("concat({literal}, '')"));
    assert_ne!(sql, modified);
    modified
}

fn list_ctsegs_sorted(dir: &Path, table: &str) -> Vec<PathBuf> {
    let tdir = dir.join("custom_tables").join(table);
    let mut segs: Vec<PathBuf> = fs::read_dir(&tdir)
        .expect("read table dir")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("ctseg"))
        .collect();
    segs.sort();
    segs
}

#[test]
fn test_tra67_columnar_regexp_replace_group_by_repro() -> trajectdb::error::Result<()> {
    let tmp = temp_dir("regexp_replace_group_keys");
    let mut cfg = DbConfig::new(&tmp);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg)?;
    db.query(
        "CREATE TABLE rr (id Int64, Referer Nullable(String)) ENGINE = MergeTree() ORDER BY id",
    )?;
    let references = [
        "https://www.example.com/a",
        "https://example.com/b",
        "http://www.x.org/c",
    ];
    db.custom_tables().insert_rows(
        "rr",
        references
            .iter()
            .enumerate()
            .map(|(i, &url)| {
                BTreeMap::from([
                    ("id".to_string(), JsonValue::Int(i as i64 + 1)),
                    ("Referer".to_string(), JsonValue::String(url.to_string())),
                ])
            })
            .collect(),
    )?;

    let row = |key: &str, count: i64| {
        vec![JsonValue::String(key.to_string()), JsonValue::Int(count)]
    };
    let hosts: &[Vec<JsonValue>] = &[
        row("example.com", 1),
        row("www.example.com", 1),
        row("www.x.org", 1),
    ];
    let domains: &[Vec<JsonValue>] = &[row("example.com", 2), row("x.org", 1)];
    let originals: &[Vec<JsonValue>] = &[
        row("http://www.x.org/c", 1),
        row("https://example.com/b", 1),
        row("https://www.example.com/a", 1),
    ];
    let urls: &[Vec<JsonValue>] = &[
        row("http://x.org/c", 1),
        row("https://example.com/a", 1),
        row("https://example.com/b", 1),
    ];
    let q28 = r"^https?://(?:www\.)?([^/]+)/.*$";
    let two_groups = r"^(https?)://([^/]+)/.*$";
    let nine_groups = r"^(h)(t)(t)(p)(s?)(:)(/)(/)([^/]+)/.*$";
    let cases = [
        (two_groups, r"\2", hosts),
        (two_groups, "$2", hosts),
        (two_groups, "${2}", hosts),
        (q28, "${1}", domains),
        (r"^https?://(?:www\.)?([^/]+)/.*", r"\1", domains),
        (r"^(?:https?)://(?:www\.)?([^/]+)/.*$", r"\1", domains),
        (nine_groups, r"\9", hosts),
        (nine_groups, "$9", hosts),
        (nine_groups, "${9}", hosts),
        (two_groups, r"\0", originals),
        (two_groups, "$0", originals),
        (two_groups, "${0}", originals),
        // An unanchored match must preserve both the scheme and the path.
        (r"(://)(?:www\.)?([^/]+)(/)", r"\1${2}$3", urls),
        (q28, r"\1", domains),
        (q28, "$1", domains),
    ];
    for flushed in [false, true] {
        if flushed {
            db.custom_tables().flush_table("rr")?;
        }
        // Post-flush checks must read a `.ctseg` segment, not the memtable.
        assert_eq!(list_ctsegs_sorted(&tmp, "rr").len(), usize::from(flushed));
        for (pattern, replacement, expected) in cases {
            let sql = format!(
                "SELECT REGEXP_REPLACE(Referer, '{pattern}', '{replacement}') AS k, \
                 COUNT(*) AS c FROM rr GROUP BY k ORDER BY k"
            );
            assert_eq!(
                db.query(&sql)?.rows.as_slice(),
                expected,
                "{sql}, flushed={flushed}"
            );

            let direct = db.custom_tables().aggregate_columnar_fast_keys_topk(
                "rr",
                false,
                &[],
                &[CustomGroupKey::RegexpReplace {
                    col: "Referer".to_string(),
                    pattern: pattern.to_string(),
                    replacement: replacement.to_string(),
                    dot_nl: false,
                }],
                &[CustomFastAgg::CountStar],
                None,
            )?;
            // Every literal pattern now has a columnar evaluator; none may fall back.
            let Some(mut groups) = direct else {
                panic!("{sql}: no columnar result, flushed={flushed}");
            };
            groups.sort_by(|(a, _), (b, _)| a[0].as_str().cmp(&b[0].as_str()));
            assert_eq!(groups.len(), expected.len(), "{sql}, flushed={flushed}");
            for ((key, counts), want) in groups.iter().zip(expected) {
                assert_eq!(key.as_slice(), &want[..1], "{sql}, flushed={flushed}");
                assert_eq!(counts.as_slice(), &want[1..], "{sql}, flushed={flushed}");
            }
        }
    }
    drop(db);
    fs::remove_dir_all(tmp).unwrap();
    Ok(())
}

/// A `REGEXP_REPLACE` result as a map key (`None` for SQL NULL).
fn regexp_key(v: &JsonValue) -> Option<String> {
    match v {
        JsonValue::String(s) => Some(s.clone()),
        JsonValue::Null => None,
        other => panic!("unexpected REGEXP_REPLACE result {other:?}"),
    }
}

/// The columnar `REGEXP_REPLACE` group key must group rows exactly as the row evaluator does: on
/// memtable rows, on dictionary-encoded (`Referer`) and plain (`Url`) segment blocks, on one and
/// on two segments, and with segments plus memtable rows.
#[test]
fn tra67_columnar_regexp_replace_matches_row_evaluator() -> trajectdb::error::Result<()> {
    let tmp = temp_dir("regexp_replace_columnar_vs_row");
    let mut cfg = DbConfig::new(&tmp);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg)?;
    db.query(
        "CREATE TABLE rp (id Int64, flag Int64, Referer Nullable(String), Url Nullable(String)) \
         ENGINE = MergeTree() ORDER BY id",
    )?;
    const BASES: [&str; 10] = [
        "https://www.example.com/a",
        "https://example.com/b",
        "http://www.x.org/c",
        "http://www./x",
        "https://www.example.com",
        "ftp://a/b",
        "",
        "https://www.ünï.org/p/q",
        "http://x.org/c/d/e",
        "https://sub.www.example.com/z",
    ];
    // `Referer` repeats 10 values (a dictionary block once flushed); `Url` is unique per row.
    let batch = |lo: usize, hi: usize| -> Vec<BTreeMap<String, JsonValue>> {
        (lo..hi)
            .map(|i| {
                let base = BASES[i % BASES.len()];
                let referer = if i % 11 == 10 {
                    JsonValue::Null
                } else {
                    JsonValue::String(base.to_string())
                };
                let url = if i % 13 == 12 {
                    JsonValue::Null
                } else {
                    JsonValue::String(format!("{base}?n={i}"))
                };
                BTreeMap::from([
                    ("id".to_string(), JsonValue::Int(i as i64)),
                    ("flag".to_string(), JsonValue::Int((i % 3) as i64)),
                    ("Referer".to_string(), referer),
                    ("Url".to_string(), url),
                ])
            })
            .collect()
    };
    let q28 = r"^https?://(?:www\.)?([^/]+)/.*$";
    let cases = [
        (q28, r"\1"),
        (q28, "${1}"),
        (r"^https?://([^/]+)/.*$", r"\1"),
        (r"^(https?)://([^/]+)/.*$", r"\2"),
        (r"^https?://(?:www\.)?([^/.]+)\..*$", r"\1"),
        (r"(://)(?:www\.)?([^/]+)(/)", r"\1${2}$3"),
        (r"^(h)(t)(t)(p)(s?)(:)(/)(/)([^/]+)/.*$", "$9-$5"),
        (r"(\w+)$", "[$1]"),
        (r"^(.*)/(.*)$", r"\2|\1"),
        (r"x|(y)", r"<\1>"),
        (r"zzz(\d)", r"\1"),
        (r"^https?://(?:www\.)??([^/]+)/.*$", "$1"),
        (r"^https?://(.*?)/(.*)$", "${2}:${1}"),
        (r"(a|ab)(b*)", "[$1:$2]"),
    ];
    for phase in 0..4 {
        match phase {
            0 => {
                db.custom_tables().insert_rows("rp", batch(0, 40))?;
            }
            2 => {
                db.custom_tables().insert_rows("rp", batch(40, 80))?;
            }
            _ => db.custom_tables().flush_table("rp")?,
        }
        let segs = [0, 1, 1, 2][phase];
        assert_eq!(list_ctsegs_sorted(&tmp, "rp").len(), segs, "phase {phase}");
        let rows: usize = if phase < 2 { 40 } else { 80 };
        let mut by_case: Vec<BTreeMap<Option<String>, i64>> = Vec::new();
        for (pattern, replacement) in cases {
            let label = format!("phase {phase}, {pattern:?} -> {replacement:?}");
            for col in ["Referer", "Url"] {
                let expr = format!("REGEXP_REPLACE({col}, '{pattern}', '{replacement}')");
                // Row evaluator: one projected value per row, counted here.
                let projected = db.query(&format!("SELECT {expr} AS k FROM rp"))?;
                assert_eq!(projected.rows.len(), rows, "{label}, {col}");
                let mut want: BTreeMap<Option<String>, i64> = BTreeMap::new();
                for r in &projected.rows {
                    *want.entry(regexp_key(&r[0])).or_insert(0) += 1;
                }

                // Columnar evaluator, called directly so a fallback cannot hide.
                let direct = db.custom_tables().aggregate_columnar_fast_keys_topk(
                    "rp",
                    true,
                    &[],
                    &[CustomGroupKey::RegexpReplace {
                        col: col.to_string(),
                        pattern: pattern.to_string(),
                        replacement: replacement.to_string(),
                        dot_nl: false,
                    }],
                    &[CustomFastAgg::CountStar],
                    None,
                )?;
                match direct {
                    Some(groups) => {
                        let mut got: BTreeMap<Option<String>, i64> = BTreeMap::new();
                        for (key, counts) in &groups {
                            let JsonValue::Int(n) = counts[0] else {
                                panic!("{label}, {col}: count {:?}", counts[0]);
                            };
                            *got.entry(regexp_key(&key[0])).or_insert(0) += n;
                        }
                        assert_eq!(got, want, "{label}, {col}");
                    }
                    // Segments plus memtable rows may take another route; the SQL checks
                    // below still compare it with the row evaluator.
                    None => assert_eq!(phase, 2, "{label}, {col}: no columnar result"),
                }
                if col == "Referer" {
                    by_case.push(want);
                }

                for sql in [
                    format!("SELECT {expr} AS k, COUNT(*) AS c FROM rp GROUP BY k ORDER BY k"),
                    format!(
                        "SELECT {expr} AS k, AVG(length({col})) AS l, COUNT(*) AS c, \
                         MIN({col}) AS m FROM rp WHERE {col} <> '' GROUP BY k ORDER BY k"
                    ),
                    format!(
                        "SELECT {expr} AS k, flag, COUNT(*) AS c FROM rp \
                         GROUP BY k, flag ORDER BY k, flag"
                    ),
                ] {
                    let fast = db.query(&sql)?;
                    let reference = db.query(&row_replacement(&sql, replacement))?;
                    assert!(!fast.rows.is_empty(), "{sql}");
                    assert_eq!(fast.rows, reference.rows, "{label}: {sql}");
                }
            }
            // Two string keys: each key keeps its own buffer.
            let sql = format!(
                "SELECT REGEXP_REPLACE(Referer, '{pattern}', '{replacement}') AS k1, \
                 REGEXP_REPLACE(Url, '{pattern}', '{replacement}') AS k2, COUNT(*) AS c \
                 FROM rp GROUP BY k1, k2 ORDER BY k1, k2"
            );
            let fast = db.query(&sql)?;
            let reference = db.query(&row_replacement(&sql, replacement))?;
            assert_eq!(fast.rows, reference.rows, "{label}: {sql}");
        }
        // Positive controls on the reference itself: `\2` really extracts the host (only
        // non-NULL rows of the first base URL give `www.example.com`), and a pattern that never
        // matches leaves every input as its own key.
        let www = (0..rows).filter(|i| i.is_multiple_of(10) && i % 11 != 10).count();
        assert_eq!(
            by_case[3].get(&Some("www.example.com".to_string())),
            Some(&(www as i64)),
            "phase {phase}: hosts {:?}",
            by_case[3]
        );
        let untouched = by_case[10]
            .keys()
            .flatten()
            .filter(|k| BASES.contains(&k.as_str()));
        assert_eq!(
            untouched.count(),
            BASES.len(),
            "phase {phase}: {:?}",
            by_case[10]
        );
    }
    drop(db);
    fs::remove_dir_all(tmp).unwrap();
    Ok(())
}
