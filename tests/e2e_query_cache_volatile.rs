//! E2E verification:
//! Engine query result cache must circumvention caching via AST walk whenever any volatile function
//! (`today`, `yesterday`, `now`, `now64`, `current_timestamp`, `current_date`,
//! `generateUUIDv4`, `uuid`, `rand`/`random`, `uptime`) appears anywhere in the statement
//! (SELECT, WHERE, HAVING, ORDER BY, CTEs, subqueries, JOINs, SetOps), regardless of case
//! or whitespace, while deterministic SELECTs remain cacheable.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(prefix: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("trajectdb_e2e_{prefix}_{pid}_{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn query_cache_bypasses_volatile_functions_via_ast_walk() {
    let g = DirGuard(temp_dir("cache_volatile"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    let volatile_queries: &[(&str, bool)] = &[
        ("SELECT today() AS v", false),
        ("SELECT yesterday() AS v", false),
        ("SELECT now64() AS v", true),
        ("SELECT NOW64(3) AS v", true),
        ("SELECT now () AS v", true),
        ("SELECT generateUUIDv4() AS v", true),
        ("SELECT v FROM (SELECT generateUUIDv4() AS v) s", true),
        ("WITH c AS (SELECT now64() AS v) SELECT v FROM c", true),
        ("SELECT now64() AS v UNION ALL SELECT now64() AS v", true),
    ];

    for &(q, expect_distinct) in volatile_queries {
        // Via db.query
        let h0 = db.stats().unwrap().query_cache_hits;
        let a = db.query(q).unwrap();
        if expect_distinct {
            std::thread::sleep(Duration::from_millis(5));
        }
        let b = db.query(q).unwrap();
        let h1 = db.stats().unwrap().query_cache_hits;
        assert_eq!(
            h1, h0,
            "db.query cache hit count must not increase for volatile query `{q}`"
        );
        if expect_distinct {
            assert_ne!(
                a.rows, b.rows,
                "db.query volatile query `{q}` returned identical cached rows"
            );
        }

        // Via db.query_as_role(q, None) (ClickHouse TCP path)
        let hr0 = db.stats().unwrap().query_cache_hits;
        let ra = db.query_as_role(q, None).unwrap();
        if expect_distinct {
            std::thread::sleep(Duration::from_millis(5));
        }
        let rb = db.query_as_role(q, None).unwrap();
        let hr1 = db.stats().unwrap().query_cache_hits;
        assert_eq!(
            hr1, hr0,
            "db.query_as_role cache hit count must not increase for volatile query `{q}`"
        );
        if expect_distinct {
            assert_ne!(
                ra.rows, rb.rows,
                "db.query_as_role volatile query `{q}` returned identical cached rows"
            );
        }
    }

    // Control: deterministic SELECT remains cacheable (hits rise by exactly 1)
    let raw = format!(
        r#"{{"trace_id":"{}","span_id":"{}","name":"det","kind":"LLM","status":"OK","start_ns":1710506096000000000,"end_ns":1710506097000000000}}"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex(),
    );
    let sp = Span::from_json(&trajectdb::codec::json::parse(&raw).unwrap()).unwrap();
    db.ingest_span(sp).unwrap();

    let hc0 = db.stats().unwrap().query_cache_hits;
    let c1 = db.query("SELECT COUNT(*) FROM spans").unwrap();
    let c2 = db.query("SELECT COUNT(*) FROM spans").unwrap();
    let hc1 = db.stats().unwrap().query_cache_hits;
    assert_eq!(c1.rows[0][0].as_i64(), Some(1));
    assert_eq!(c2.rows[0][0].as_i64(), Some(1));
    assert_eq!(
        hc1,
        hc0 + 1,
        "deterministic SELECT COUNT(*) FROM spans must produce exactly 1 cache hit"
    );
}
