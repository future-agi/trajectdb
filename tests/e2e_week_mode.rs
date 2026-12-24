//! E2E verification:
//! ClickHouse `toStartOfWeek(t[, mode[, tz]])` and `toLastDayOfWeek(t[, mode[, tz]])`
//! default to Sunday/Saturday (mode 0), support mode 1 (Monday/Sunday) and ClickHouse
//! even/odd modes 0..=9 across scalar, custom-table, and vectorized span GROUP BY / DISTINCT
//! paths (flushed & unflushed), reject non-constant/invalid modes and non-UTC time zones,
//! and preserve `toMonday` and `DATE_TRUNC('week', ...)` Monday semantics.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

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
    let dir = std::env::temp_dir().join(format!("trajectdb_tra233_{prefix}_{pid}_{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn week_modes_scalar_spans_custom_and_errors() {
    let g = DirGuard(temp_dir("week_modes"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    // 2024-11-17 (Sun) = 1_731_801_600_000_000_000
    // 2024-11-18 (Mon) = 1_731_888_000_000_000_000
    // 2024-11-23 (Sat) = 1_732_320_000_000_000_000
    // 2024-11-24 (Sun) = 1_732_406_400_000_000_000
    // 2024-11-11 (Mon) = 1_731_283_200_000_000_000
    let sun_nov17 = 1_731_801_600_000_000_000i64;
    let mon_nov18 = 1_731_888_000_000_000_000i64;
    let sat_nov23 = 1_732_320_000_000_000_000i64;
    let sun_nov24 = 1_732_406_400_000_000_000i64;
    let mon_nov11 = 1_731_283_200_000_000_000i64;

    // Check 1 & 2: scalar default (mode 0) and explicit modes 0, 1, 2, 3
    let r = db
        .query(
            "SELECT \
                toStartOfWeek(toDateTime('2024-11-20 10:00:00')), \
                toStartOfWeek(toDateTime('2024-11-20 10:00:00'), 0), \
                toStartOfWeek(toDateTime('2024-11-20 10:00:00'), 1), \
                toStartOfWeek(toDateTime('2024-11-20 10:00:00'), 2), \
                toStartOfWeek(toDateTime('2024-11-20 10:00:00'), 3), \
                toStartOfWeek(toDateTime('2024-11-17 09:00:00')), \
                toStartOfWeek(toDateTime('2024-11-17 09:00:00'), 0), \
                toLastDayOfWeek(toDateTime('2024-11-20 10:00:00')), \
                toLastDayOfWeek(toDateTime('2024-11-20 10:00:00'), 1), \
                toStartOfWeek(toDateTime('2024-11-20 10:00:00'), 0, 'UTC')",
        )
        .unwrap();
    assert_eq!(r.rows[0][0].as_i64(), Some(sun_nov17));
    assert_eq!(r.rows[0][1].as_i64(), Some(sun_nov17));
    assert_eq!(r.rows[0][2].as_i64(), Some(mon_nov18));
    assert_eq!(r.rows[0][3].as_i64(), Some(sun_nov17));
    assert_eq!(r.rows[0][4].as_i64(), Some(mon_nov18));
    assert_eq!(r.rows[0][5].as_i64(), Some(sun_nov17));
    assert_eq!(r.rows[0][6].as_i64(), Some(sun_nov17));
    assert_eq!(r.rows[0][7].as_i64(), Some(sat_nov23));
    assert_eq!(r.rows[0][8].as_i64(), Some(sun_nov24));
    assert_eq!(r.rows[0][9].as_i64(), Some(sun_nov17));

    // Check 6 (positive control): toMonday, DATE_TRUNC('week'), toStartOfWeek(t, 1) all return Monday
    let pc = db
        .query(
            "SELECT \
                toMonday(toDateTime('2024-11-20 10:00:00')), \
                DATE_TRUNC('week', toDateTime('2024-11-20 10:00:00')), \
                toStartOfWeek(toDateTime('2024-11-20 10:00:00'), 1)",
        )
        .unwrap();
    assert_eq!(pc.rows[0][0].as_i64(), Some(mon_nov18));
    assert_eq!(pc.rows[0][1].as_i64(), Some(mon_nov18));
    assert_eq!(pc.rows[0][2].as_i64(), Some(mon_nov18));

    // Check 3: Spans (vectorized path) — Sun 2024-11-17 09:00 and Wed 2024-11-20 10:00
    for start_ns in [1_731_834_000_000_000_000u64, 1_732_096_800_000_000_000u64] {
        let raw = format!(
            r#"{{"trace_id":"{}","span_id":"{}","name":"wk","kind":"LLM","status":"OK","start_ns":{start_ns},"end_ns":{}}}"#,
            TraceId::new_random().to_hex(),
            SpanId::new_random().to_hex(),
            start_ns + 1_000_000,
        );
        let sp = Span::from_json(&trajectdb::codec::json::parse(&raw).unwrap()).unwrap();
        db.ingest_span(sp).unwrap();
    }

    for flushed in [false, true] {
        if flushed {
            db.flush().unwrap();
        }
        for q in [
            "SELECT toStartOfWeek(start_time) AS w, count(*) FROM spans GROUP BY w ORDER BY w",
            "SELECT toStartOfWeek(start_time, 0) AS w, count(*) FROM spans GROUP BY w ORDER BY w",
        ] {
            let res = db.query(q).unwrap();
            assert_eq!(res.rows.len(), 1, "flushed={flushed} q={q}");
            assert_eq!(res.rows[0][0].as_i64(), Some(sun_nov17));
            assert_eq!(res.rows[0][1].as_i64(), Some(2));
        }
        let dist0 = db
            .query("SELECT DISTINCT toStartOfWeek(start_time) FROM spans")
            .unwrap();
        assert_eq!(dist0.rows.len(), 1);
        assert_eq!(dist0.rows[0][0].as_i64(), Some(sun_nov17));

        // Mode 1 splits Sunday into previous Monday week (2024-11-11) and Wednesday into 2024-11-18
        let m1 = db
            .query("SELECT toStartOfWeek(start_time, 1) AS w, count(*) FROM spans GROUP BY w ORDER BY w")
            .unwrap();
        assert_eq!(m1.rows.len(), 2, "flushed={flushed} mode 1");
        assert_eq!(m1.rows[0][0].as_i64(), Some(mon_nov11));
        assert_eq!(m1.rows[0][1].as_i64(), Some(1));
        assert_eq!(m1.rows[1][0].as_i64(), Some(mon_nov18));
        assert_eq!(m1.rows[1][1].as_i64(), Some(1));

        let dist1 = db
            .query("SELECT DISTINCT toStartOfWeek(start_time, 1) AS w FROM spans ORDER BY w")
            .unwrap();
        assert_eq!(dist1.rows.len(), 2);
        assert_eq!(dist1.rows[0][0].as_i64(), Some(mon_nov11));
        assert_eq!(dist1.rows[1][0].as_i64(), Some(mon_nov18));
    }

    // Check 4: Custom table weekly totals (both memtable and flushed)
    db.query("CREATE TABLE usage_ev (id Int64, ts Int64, cost Float64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO usage_ev VALUES (1, 1731834000000000000, 1.0), (2, 1732096800000000000, 2.0)")
        .unwrap();
    for flushed in [false, true] {
        if flushed {
            db.flush().unwrap();
        }
        let res = db
            .query("SELECT toStartOfWeek(ts) AS w, count(*) AS c, sum(cost) AS s FROM usage_ev GROUP BY w ORDER BY w")
            .unwrap();
        assert_eq!(res.rows.len(), 1, "custom table flushed={flushed}");
        assert_eq!(res.rows[0][0].as_i64(), Some(sun_nov17));
        assert_eq!(res.rows[0][1].as_i64(), Some(2));
        assert_eq!(res.rows[0][2].as_f64(), Some(3.0));
    }

    // Check 5: Time zone and invalid/non-constant mode errors
    for bad_sql in [
        "SELECT toStartOfWeek(toDateTime('2024-11-16 20:00:00'), 0, 'Asia/Tokyo')",
        "SELECT toLastDayOfWeek(toDateTime('2024-11-16 20:00:00'), 0, 'Asia/Tokyo')",
        "SELECT toStartOfWeek(toDateTime('2024-11-20 10:00:00'), 10)",
        "SELECT toStartOfWeek(toDateTime('2024-11-20 10:00:00'), -1)",
        "SELECT toStartOfWeek(toDateTime('2024-11-20 10:00:00'), 'monday')",
        "SELECT toStartOfWeek(ts, id) FROM usage_ev",
    ] {
        db.query(bad_sql)
            .expect_err(&format!("expected error for `{bad_sql}`"));
    }
}
